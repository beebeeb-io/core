//! Signing in on the account page or with another device, for the apps: thin objects over
//! `beebeeb_core::auth_flow::account_signin`, in the style of `auth_flow.rs`. No rule lives
//! here. The app's transport sends each [`AccountSigninRequest`] (a form when `form_body` is set,
//! with the session when `needs_session`, and `X-Confirm-Token` when `confirm_token` is set) and
//! passes the answer back as an [`AuthHttpResponse`].
//!
//! A 401 `{"error":"device_revoked"}` to a request with the session is its own error
//! ([`AccountSigninFfiError::DeviceRevoked`]): the approver raises it from the answer it is given, and
//! [`account_signin_is_device_revoked`] lets the app's transport check the answer to any other
//! signed-in request. Only it removes the local account. The new device's requests carry no
//! session, so no answer to them says that.
//! Never log a code, QR text, token, key or callback address.
use std::sync::{Arc, Mutex, PoisonError};

use beebeeb_core::auth_flow::account_signin::{
    self as asi, DenyReason, EndReason, FORM_CONTENT_TYPE, form_body, is_form_request,
};
use beebeeb_core::auth_flow::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};

use crate::MasterKeyHandle;
use crate::auth_flow::{AuthHttpResponse, into};

/// One request of the flow. `form_body` is set for `/oauth/...` (send it with `content_type`);
/// otherwise `body_json` is the JSON body.
#[derive(uniffi::Record)]
pub struct AccountSigninRequest {
    pub method: String,
    pub path: String,
    pub body_json: Option<String>,
    pub form_body: Option<String>,
    pub content_type: String,
    pub needs_session: bool,
    pub confirm_token: Option<String>,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AccountSigninFfiError {
    /// `code` is `AuthFlowError::code()` (`request_not_found`, `rate_limited`, `wrong_state`, …).
    #[error("{code}")]
    Flow {
        code: String,
        retry_after_secs: Option<u64>,
    },
    /// This device was removed from the account: remove the local account and keys.
    #[error("device_revoked")]
    DeviceRevoked,
}

impl From<AuthFlowError> for AccountSigninFfiError {
    fn from(e: AuthFlowError) -> Self {
        let retry_after_secs = match e {
            AuthFlowError::RateLimited { retry_after_secs } => Some(retry_after_secs),
            _ => None,
        };
        Self::Flow {
            code: e.code().to_owned(),
            retry_after_secs,
        }
    }
}

fn wrong_state() -> AccountSigninFfiError {
    AuthFlowError::WrongState.into()
}

fn revoked(response: &HttpResponse) -> bool {
    response.status == 401 && response.body.get("error").and_then(|v| v.as_str()) == Some("device_revoked")
}

/// Whether an answer is 401 `device_revoked`, for the app's transport to check on every signed-in
/// call. Any other 401, a 5xx or no network keeps everything on the device.
#[uniffi::export]
pub fn account_signin_is_device_revoked(status: u16, body_json: String) -> bool {
    revoked(&HttpResponse::from_text(status, &body_json, None))
}

fn out(req: HttpRequest) -> AccountSigninRequest {
    let form = form_body(&req).map(|f| f.to_string());
    let is_form = is_form_request(&req);
    AccountSigninRequest {
        method: req.method.as_str().to_owned(),
        path: req.path.clone(),
        body_json: if is_form {
            None
        } else {
            req.body.as_ref().map(|b| b.to_string())
        },
        form_body: form,
        content_type: if is_form { FORM_CONTENT_TYPE } else { "application/json" }.to_owned(),
        needs_session: req.auth == RequestAuth::Session,
        confirm_token: req.confirm_token_header().map(str::to_owned),
    }
}

/// The answer to a request that carried the session.
fn answer(response: AuthHttpResponse) -> Result<HttpResponse, AccountSigninFfiError> {
    let response = into(response);
    if revoked(&response) {
        return Err(AccountSigninFfiError::DeviceRevoked);
    }
    Ok(response)
}

fn end_code(reason: EndReason) -> String {
    reason.code().to_owned()
}

fn seal_key_bytes(bytes: Vec<u8>) -> Result<[u8; 32], AccountSigninFfiError> {
    bytes
        .try_into()
        .map_err(|_| AuthFlowError::InvalidInput("seal key").into())
}

// ── The new device ───────────────────────────────────────────────────────────

/// What the new device shows. None of it may be logged.
#[derive(uniffi::Record)]
pub struct AccountSigninShown {
    /// The QR text (`beebeeb-link:v3:…`): plain text, never a web address.
    pub qr_text: String,
    /// The 12 characters to type elsewhere (`ABCD-EFGH-JKLM`).
    pub typed_code: String,
    /// With a redirect address: the page to open on this device (the QR text follows `#`).
    pub authorize_url: Option<String>,
    /// Where to type the code: always `/device` on the app's own account page.
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// A finished sign-in. `session_token` is `None` only for the account page's cookie session.
#[derive(uniffi::Record)]
pub struct AccountSignedIn {
    pub session_token: Option<String>,
    pub session_id: String,
    pub account_id: String,
    pub email: String,
    pub master_key: Arc<MasterKeyHandle>,
}

#[derive(uniffi::Enum)]
pub enum AccountSignInStepFfi {
    /// Poll again after `secs`.
    Waiting {
        secs: u64,
    },
    Done {
        signed_in: AccountSignedIn,
    },
    /// `reason`: `denied`, `wrong_code` (start a fresh code at once), `product_off` (the account
    /// does not have this app's product), `expired` or `failed`.
    Ended {
        reason: String,
    },
}

#[derive(uniffi::Object)]
pub struct AccountSignInFlow {
    flow: Mutex<Option<asi::SignIn>>,
    first: Mutex<Option<HttpRequest>>,
}

impl AccountSignInFlow {
    fn new_with(flow: asi::SignIn, first: Option<HttpRequest>) -> Arc<Self> {
        Arc::new(Self {
            flow: Mutex::new(Some(flow)),
            first: Mutex::new(first),
        })
    }

    fn with_flow<T>(
        &self,
        f: impl FnOnce(&mut asi::SignIn) -> Result<T, AuthFlowError>,
    ) -> Result<T, AccountSigninFfiError> {
        let mut guard = self.flow.lock().map_err(|_| wrong_state())?;
        let flow = guard.as_mut().ok_or_else(wrong_state)?;
        Ok(f(flow)?)
    }
}

#[uniffi::export]
impl AccountSignInFlow {
    /// `client_id` is one the server knows (`drive-ios`, `drive-desktop`, …). `device_kind` is `web`, `extension`,
    /// `desktop` (a Mac or Windows app too), `ios`, `android`, `cli` or `app`. `redirect_uri`, for a
    /// client on the same device as the account page, makes the flow offer the redirect. `account_origin`
    /// is where that page is (`https://<host>[:port]`, `http` only on this device itself); without it the
    /// public one. It is a setting of the app: `on_started` refuses an `authorize_url` or a
    /// `verification_uri` on any other page (`protocol`).
    #[uniffi::constructor(default(account_origin = None))]
    pub fn new(
        client_id: String,
        device_name: String,
        device_kind: String,
        version: String,
        redirect_uri: Option<String>,
        account_origin: Option<String>,
    ) -> Result<Arc<Self>, AccountSigninFfiError> {
        let (flow, first) = asi::SignIn::start(asi::ClientInfo {
            client_id,
            device_name,
            device_kind,
            version,
            redirect_uri,
            account_origin,
        })?;
        Ok(Self::new_with(flow, Some(first)))
    }

    /// Picks a suspended sign-in up again (the app was away while the browser was open).
    #[uniffi::constructor]
    pub fn resume(blob: String, seal_key: Vec<u8>) -> Result<Arc<Self>, AccountSigninFfiError> {
        let flow = asi::SignIn::resume(&blob, &seal_key_bytes(seal_key)?)?;
        Ok(Self::new_with(flow, None))
    }

    /// The device-authorization request (once).
    pub fn start(&self) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    pub fn on_started(&self, response: AuthHttpResponse) -> Result<AccountSigninShown, AccountSigninFfiError> {
        let shown = self.with_flow(|flow| flow.on_started(into(response)))?;
        Ok(AccountSigninShown {
            qr_text: shown.qr_text.to_string(),
            typed_code: shown.typed_code.to_string(),
            authorize_url: shown.authorize_url.as_ref().map(|u| u.to_string()),
            verification_uri: shown.verification_uri.clone(),
            expires_in: shown.expires_in,
            interval: shown.interval,
        })
    }

    pub fn poll(&self) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.with_flow(|flow| flow.poll()).map(out)
    }

    /// The browser came back to the registered redirect address with `callback_url`: the request to
    /// send, then `on_token`. For a refusal that is an ordinary poll, whose answer ends the sign-in
    /// with `denied`. `invalid_input`: the callback is not this sign-in's, or came twice; the sign-in
    /// goes on. `wrong_state`: the sign-in is over.
    pub fn finish_redirect(&self, callback_url: String) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.with_flow(|flow| flow.finish_redirect(&callback_url)).map(out)
    }

    /// The answer to a poll or to `finish_redirect`.
    pub fn on_token(&self, response: AuthHttpResponse) -> Result<AccountSignInStepFfi, AccountSigninFfiError> {
        let step = self.with_flow(|flow| Ok(flow.on_token(into(response))))?;
        Ok(match step {
            asi::SignInStep::Waiting { secs } => AccountSignInStepFfi::Waiting { secs },
            asi::SignInStep::Ended(reason) => AccountSignInStepFfi::Ended {
                reason: end_code(reason),
            },
            asi::SignInStep::Done(done) => {
                let asi::SignedIn {
                    session_token,
                    session_id,
                    account_id,
                    email,
                    master_key,
                } = done;
                AccountSignInStepFfi::Done {
                    signed_in: AccountSignedIn {
                        session_token: session_token.map(|t| t.to_string()),
                        session_id,
                        account_id,
                        email,
                        master_key: MasterKeyHandle::new(master_key),
                    },
                }
            }
        })
    }

    /// Seals the state for the trip to the browser (the key is the app's, kept in its key store).
    pub fn suspend(&self, seal_key: Vec<u8>) -> Result<String, AccountSigninFfiError> {
        let key = seal_key_bytes(seal_key)?;
        self.with_flow(|flow| flow.suspend(&key))
    }
}

// ── The approver ─────────────────────────────────────────────────────────────

#[derive(uniffi::Enum)]
pub enum AccountDenyReason {
    Refused,
    WrongCode,
}

impl From<AccountDenyReason> for DenyReason {
    fn from(reason: AccountDenyReason) -> Self {
        match reason {
            AccountDenyReason::Refused => Self::Refused,
            AccountDenyReason::WrongCode => Self::WrongCode,
        }
    }
}

/// What the server measured, apart from what the device says.
#[derive(uniffi::Record)]
pub struct AccountMeasured {
    pub at: Option<String>,
    pub country: Option<String>,
    /// Masked by the server.
    pub address: Option<String>,
    /// `Some(false)`: warn that the request comes from another network.
    pub same_network: Option<bool>,
}

#[derive(uniffi::Record)]
pub struct AccountRequestFacts {
    pub request_id: String,
    pub client_id: String,
    pub client_label: String,
    /// `scan`, `redirect`, `typed` or `none`.
    pub via: String,
    pub device_name: String,
    pub device_kind: String,
    pub version: String,
    pub check_words: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
    pub measured: AccountMeasured,
    pub expires_in: u64,
    pub redirect: bool,
}

#[derive(uniffi::Enum)]
pub enum AccountApprovalStepFfi {
    /// Send this request and pass its answer to `on_response`.
    Send {
        request: AccountSigninRequest,
    },
    /// After `secs`, send `poll()`.
    WaitForDevice {
        secs: u64,
    },
    Review {
        facts: AccountRequestFacts,
    },
    /// Approved. With a redirect, send the browser to `redirect_to`.
    Approved {
        redirect_to: Option<String>,
    },
    /// `reason`: `denied`, `wrong_code`, `product_off` (the account does not have the product of the
    /// app that asks), `expired` or `failed`. Then `denied_redirect_to()`.
    Ended {
        reason: String,
    },
}

#[derive(uniffi::Object)]
pub struct AccountApprovalFlow {
    approval: Mutex<asi::Approval>,
    first: Mutex<Option<HttpRequest>>,
}

impl AccountApprovalFlow {
    fn new_with(pair: (asi::Approval, HttpRequest)) -> Arc<Self> {
        Arc::new(Self {
            approval: Mutex::new(pair.0),
            first: Mutex::new(Some(pair.1)),
        })
    }

    fn with_approval<T>(
        &self,
        f: impl FnOnce(&mut asi::Approval) -> Result<T, AuthFlowError>,
    ) -> Result<T, AccountSigninFfiError> {
        let mut guard = self.approval.lock().map_err(|_| wrong_state())?;
        Ok(f(&mut guard)?)
    }
}

fn step(step: asi::ApprovalStep) -> AccountApprovalStepFfi {
    match step {
        asi::ApprovalStep::Send(request) => AccountApprovalStepFfi::Send { request: out(request) },
        asi::ApprovalStep::WaitForDevice { secs } => AccountApprovalStepFfi::WaitForDevice { secs },
        asi::ApprovalStep::Review(facts) => AccountApprovalStepFfi::Review {
            facts: AccountRequestFacts {
                request_id: facts.request_id,
                client_id: facts.client_id,
                client_label: facts.client_label,
                via: facts.via.to_owned(),
                device_name: facts.device_name,
                device_kind: facts.device_kind,
                version: facts.version,
                check_words: facts.check_words,
                scopes: facts.scopes,
                measured: AccountMeasured {
                    at: facts.measured.at,
                    country: facts.measured.country,
                    address: facts.measured.address,
                    same_network: facts.measured.same_network,
                },
                expires_in: facts.expires_in,
                redirect: facts.redirect,
            },
        },
        asi::ApprovalStep::Approved { redirect_to } => AccountApprovalStepFfi::Approved { redirect_to },
        asi::ApprovalStep::Ended(reason) => AccountApprovalStepFfi::Ended {
            reason: end_code(reason),
        },
    }
}

#[uniffi::export]
impl AccountApprovalFlow {
    /// From a scanned QR (`beebeeb-link:v3:…`).
    #[uniffi::constructor]
    pub fn from_scan(scanned: String) -> Result<Arc<Self>, AccountSigninFfiError> {
        Ok(Self::new_with(asi::Approval::from_scan(&scanned)?))
    }

    /// From a typed code: only the first 4 of 12 characters (all 8 of a Station code) reach the server.
    /// `invalid_input` for 8 that no Station code has, and for any two groups of a code of 12.
    /// Ask whether the new device is a Station before giving 8.
    #[uniffi::constructor]
    pub fn from_typed(typed: String) -> Result<Arc<Self>, AccountSigninFfiError> {
        Ok(Self::new_with(asi::Approval::from_typed(&typed)?))
    }

    /// From an authorize address (`{page}/authorize?request=…#<QR text>`).
    #[uniffi::constructor]
    pub fn from_authorize_url(url: String) -> Result<Arc<Self>, AccountSigninFfiError> {
        Ok(Self::new_with(asi::Approval::from_authorize_url(&url)?))
    }

    /// The look-up request (once).
    pub fn start(&self) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    /// The answer to the last request this flow handed out. An error (but `request_not_found`,
    /// `already_handled` and `device_revoked`) leaves the approval where the person can go on: while a
    /// typed code is checked, `poll` again; after `approve`, `approve` or `deny` again (`wrong_state`:
    /// the approval was sent already and this object is done); after `deny` the refusal may not be
    /// stored, `deny` again. An error on the look-up ends this object: begin a new one with the same
    /// QR or code, because nothing was guessed yet. `protocol` ends it too; once the look-up was
    /// answered, a typed code is used up then and the new device has to show another.
    pub fn on_response(&self, response: AuthHttpResponse) -> Result<AccountApprovalStepFfi, AccountSigninFfiError> {
        // The flow does not see this answer, so its copy of the key goes here.
        let response = answer(response).inspect_err(|_| self.cancel())?;
        self.with_approval(|approval| approval.on_response(response)).map(step)
    }

    /// Ask again while a typed code is checked: after `WaitForDevice`, an error or no answer. Never
    /// type the code again for that: it would count as a second guess and end the request. After a wrong
    /// code this is the refusal once more, until the server has it.
    pub fn poll(&self) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.with_approval(|approval| approval.poll()).map(out)
    }

    /// Approve with the account key (after `Review` and the device's own user check). This object
    /// holds a copy of the key until the answer to this request is in: `cancel()` when none comes.
    pub fn approve(
        &self,
        master_key: Arc<MasterKeyHandle>,
        account_id: String,
    ) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        let request = master_key
            .with_key(|key| self.with_approval(|approval| approval.approve(key, &account_id)))
            .map_err(|_| wrong_state())??;
        Ok(out(request))
    }

    /// Wipes the copy of the account key at once and goes back to the review (`approve` or `deny`
    /// again). Call it when the request of `approve` could not be sent or got no answer, and when the
    /// person leaves the screen or the app is locked. Without a key in hand it changes nothing.
    pub fn cancel(&self) {
        self.approval.lock().unwrap_or_else(PoisonError::into_inner).cancel();
    }

    /// Approve a Station request (no key moves) with an `X-Confirm-Token` of purpose `device_approval`.
    pub fn approve_without_key(
        &self,
        confirm_token: String,
        name: Option<String>,
    ) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.with_approval(|approval| approval.approve_without_key(&confirm_token, name.as_deref()))
            .map(out)
    }

    /// Refuse. May be called again until its answer is in.
    pub fn deny(&self, reason: AccountDenyReason) -> Result<AccountSigninRequest, AccountSigninFfiError> {
        self.with_approval(|approval| approval.deny(reason.into())).map(out)
    }

    /// After `Ended` on a denial or `product_off`: where to send the browser, when the approval began
    /// at an authorize address with a return address.
    pub fn denied_redirect_to(&self) -> Option<String> {
        self.with_approval(|approval| Ok(approval.denied_redirect_to().map(str::to_owned)))
            .ok()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, body_json: String) -> AuthHttpResponse {
        AuthHttpResponse {
            status,
            body_json,
            retry_after_secs: None,
        }
    }

    fn code_of<T>(result: Result<T, AccountSigninFfiError>) -> String {
        match result {
            Err(AccountSigninFfiError::Flow { code, .. }) => code,
            Err(AccountSigninFfiError::DeviceRevoked) => "device_revoked".into(),
            Ok(_) => "ok".into(),
        }
    }

    /// The value of one field of a form body whose values need no decoding.
    fn field(form: &str, name: &str) -> Option<String> {
        form.split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_owned())
    }

    fn sign_in(account_origin: Option<&str>) -> Result<Arc<AccountSignInFlow>, AccountSigninFfiError> {
        AccountSignInFlow::new(
            "drive-android".into(),
            "Anna's phone".into(),
            "android".into(),
            "1.0.0".into(),
            Some("beebeeb-drive://signin".into()),
            account_origin.map(str::to_owned),
        )
    }

    fn started() -> (Arc<AccountSignInFlow>, String) {
        let flow = sign_in(Some("https://account.example")).unwrap();
        let first = flow.start().unwrap();
        assert_eq!(first.path, "/oauth/device_authorization");
        assert_eq!(first.content_type, FORM_CONTENT_TYPE);
        assert!(!first.needs_session && first.body_json.is_none());
        let handoff_id = field(first.form_body.as_deref().unwrap(), "handoff_id").unwrap();
        let answer = serde_json::json!({
            "device_code": "dc-1",
            "user_code": "K7QM",
            "verification_uri": "https://account.example/device",
            "authorization_uri": format!("https://account.example/authorize?request={handoff_id}&client_id=drive-android"),
            "expires_in": 600,
            "interval": 2,
        });
        let shown = flow.on_started(response(200, answer.to_string())).unwrap();
        assert!(
            shown
                .authorize_url
                .unwrap()
                .ends_with(&format!("&client_id=drive-android#{}", shown.qr_text))
        );
        assert_eq!(shown.expires_in, 600);
        (flow, handoff_id)
    }

    #[test]
    fn only_the_apps_own_account_page_is_opened() {
        assert_eq!(code_of(sign_in(Some("account.example"))), "invalid_input");
        for (account_origin, opened) in [(None, false), (Some("https://account.example"), true)] {
            let flow = sign_in(account_origin).unwrap();
            let form = flow.start().unwrap().form_body.unwrap();
            let handoff_id = field(&form, "handoff_id").unwrap();
            let answer = serde_json::json!({
                "device_code": "dc-1",
                "user_code": "K7QM",
                "verification_uri": "https://account.example/device",
                "authorization_uri": format!("https://account.example/authorize?request={handoff_id}"),
            });
            let code = code_of(flow.on_started(response(200, answer.to_string())));
            assert_eq!(code, if opened { "ok" } else { "protocol" });
        }
    }

    #[test]
    fn a_kept_sign_in_takes_only_its_own_callback_and_hears_the_refusal_from_the_server() {
        let (flow, state) = started();
        let blob = flow.suspend(vec![7; 32]).unwrap();
        let flow = AccountSignInFlow::resume(blob, vec![7; 32]).unwrap();
        for foreign in [
            "beebeeb-drive://signin".to_owned(),
            "beebeeb-drive://signin?error=access_denied".to_owned(),
            "beebeeb-drive://signin?error=access_denied&state=AAAA".to_owned(),
            format!("beebeeb-pass://signin?error=access_denied&state={state}"),
        ] {
            assert_eq!(code_of(flow.finish_redirect(foreign)), "invalid_input");
        }

        let callback = format!("beebeeb-drive://signin?error=access_denied&state={state}");
        let asked = flow.finish_redirect(callback).unwrap();
        let form = asked.form_body.unwrap();
        assert_eq!(asked.path, "/oauth/token");
        assert_eq!(field(&form, "device_code").as_deref(), Some("dc-1"));
        assert_eq!(field(&form, "code"), None);

        let slow = flow.on_token(response(400, r#"{"error":"slow_down"}"#.into())).unwrap();
        assert!(matches!(slow, AccountSignInStepFfi::Waiting { secs: 7 }));
        flow.poll().unwrap();
        let refused = r#"{"error":"access_denied","reason":"refused"}"#;
        let ended = flow.on_token(response(400, refused.into())).unwrap();
        assert!(matches!(ended, AccountSignInStepFfi::Ended { reason } if reason == "denied"));
        assert_eq!(code_of(flow.poll()), "wrong_state");
    }

    #[test]
    fn a_product_that_is_off_is_not_a_refusal() {
        let (flow, _) = started();
        let off = r#"{"error":"access_denied","reason":"product_off"}"#;
        let ended = flow.on_token(response(400, off.into())).unwrap();
        assert!(matches!(ended, AccountSignInStepFfi::Ended { reason } if reason == "product_off"));
    }

    /// An approval at the review.
    fn reviewed() -> Arc<AccountApprovalFlow> {
        let device = AccountSignInFlow::new(
            "drive-ios".into(),
            "Phone".into(),
            "ios".into(),
            "1".into(),
            None,
            Some("https://account.example".into()),
        )
        .unwrap();
        let form = device.start().unwrap().form_body.unwrap();
        let answer = serde_json::json!({
            "device_code": "dc-1",
            "user_code": "K7QM",
            "verification_uri": "https://account.example/device",
        });
        let shown = device.on_started(response(200, answer.to_string())).unwrap();
        let found = serde_json::json!({
            "request_id": "req-1",
            "handoff": "key",
            "handoff_id": field(&form, "handoff_id"),
            "handoff_key": field(&form, "handoff_key"),
            "device_name": "Phone",
        });
        let approval = AccountApprovalFlow::from_scan(shown.qr_text).unwrap();
        let review = approval.on_response(response(200, found.to_string())).unwrap();
        assert!(matches!(review, AccountApprovalStepFfi::Review { .. }));
        approval
    }

    fn master_key() -> Arc<MasterKeyHandle> {
        MasterKeyHandle::new(beebeeb_core::kdf::MasterKey::from_bytes([7; 32]))
    }

    #[test]
    fn cancel_takes_an_approval_without_an_answer_back_to_the_review() {
        let approval = reviewed();
        let key = master_key();
        approval.approve(key.clone(), "account-1".into()).unwrap();
        assert_eq!(code_of(approval.approve(key.clone(), "account-1".into())), "wrong_state");
        approval.cancel();
        assert_eq!(code_of(approval.approve(key, "account-1".into())), "ok");
        approval.cancel();
        assert_eq!(code_of(approval.deny(AccountDenyReason::Refused)), "ok");
        assert_eq!(code_of(approval.on_response(response(503, String::new()))), "server");
        assert_eq!(code_of(approval.deny(AccountDenyReason::Refused)), "ok");
    }

    #[test]
    fn a_callback_that_comes_twice_leaves_the_exchange_alone() {
        let (flow, state) = started();
        let callback = format!("beebeeb-drive://signin?code=c0de&state={state}");
        let form = flow.finish_redirect(callback.clone()).unwrap().form_body.unwrap();
        assert_eq!(field(&form, "code").as_deref(), Some("c0de"));
        assert_eq!(code_of(flow.finish_redirect(callback)), "invalid_input");
        let again = flow.poll().unwrap().form_body.unwrap();
        assert_eq!(field(&again, "code").as_deref(), Some("c0de"));
    }

    #[test]
    fn only_the_approvers_session_can_be_revoked() {
        let revoked = r#"{"error":"device_revoked"}"#;
        let (flow, _) = started();
        let step = flow.on_token(response(401, revoked.into())).unwrap();
        assert!(matches!(step, AccountSignInStepFfi::Ended { reason } if reason == "failed"));

        let approval = AccountApprovalFlow::from_typed("K7QM-2345-6789".into()).unwrap();
        assert!(approval.start().unwrap().needs_session);
        assert_eq!(code_of(approval.on_response(response(401, revoked.into()))), "device_revoked");
        assert!(account_signin_is_device_revoked(401, revoked.into()));
        assert!(!account_signin_is_device_revoked(401, r#"{"error":"unauthorized"}"#.into()));
        assert!(!account_signin_is_device_revoked(500, revoked.into()));

        // Said of the request of `approve`: the copy of the key is gone, and only a new `approve` has one.
        let approval = reviewed();
        approval.approve(master_key(), "account-1".into()).unwrap();
        assert_eq!(code_of(approval.on_response(response(401, revoked.into()))), "device_revoked");
        let late = serde_json::json!({ "nonce": "AAAA", "server_public_key": "AAAA" }).to_string();
        assert_eq!(code_of(approval.on_response(response(200, late))), "wrong_state");
        assert_eq!(code_of(approval.approve(master_key(), "account-1".into())), "ok");
    }

    #[test]
    fn the_code_is_typed_on_the_apps_own_account_page_only() {
        let answered = |verification_uri: &str| {
            let flow = AccountSignInFlow::new(
                "drive-ios".into(),
                "Phone".into(),
                "ios".into(),
                "1".into(),
                None,
                Some("https://account.example".into()),
            )
            .unwrap();
            let answer = serde_json::json!({
                "device_code": "dc-1",
                "user_code": "K7QM",
                "verification_uri": verification_uri,
            });
            code_of(flow.on_started(response(200, answer.to_string())))
        };
        assert_eq!(answered("https://account.example/device"), "ok");
        assert_eq!(answered("https://other.example/device"), "protocol");
        assert_eq!(answered("https://account.example/device/x"), "protocol");
    }
}
