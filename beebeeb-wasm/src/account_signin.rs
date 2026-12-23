//! `WasmSignIn` and `WasmApproval`: the web clients' handle on
//! `beebeeb_core::auth_flow::account_signin`. Thin: no rule lives here.
//!
//! A request is `{method, path, contentType, body?, form?, needsSession, confirmToken?}`: send
//! `form` (the `/oauth/...` requests, `application/x-www-form-urlencoded`) or `body` as JSON, add
//! the session for `needsSession` and `X-Confirm-Token` for `confirmToken`. A response goes back as
//! `(status, bodyText, retryAfterSecs?)`. Errors throw a `JsError` whose message is the core code.
//!
//! The master key never reaches JavaScript: a finished sign-in hands it over as a
//! `WasmAccountKey` (`takeAccountKey()`), and the approver seals with a `WasmAccountKey`. Never log
//! a request's `form` or `body`, a code, the QR text or a callback address.
use beebeeb_core::auth_flow::account_signin::{
    self as asi, Approval, ApprovalStep, ClientInfo, DenyReason, FORM_CONTENT_TYPE, SignIn, SignInStep,
};
use beebeeb_core::auth_flow::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};
use beebeeb_core::kdf::MasterKey;
use serde::Serialize;
use serde_json::json;
use wasm_bindgen::prelude::*;

use crate::account_key::{ACCOUNT_KEY_EXPIRED, WasmAccountKey, key_too_old};

/// No `Debug`: `form`, `body` and `confirm_token` hold codes and tokens as they are.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestJs {
    method: &'static str,
    path: String,
    content_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    form: Option<String>,
    needs_session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm_token: Option<String>,
}

fn request_js(req: &HttpRequest) -> RequestJs {
    let form = asi::form_body(req).map(|f| f.as_str().to_owned());
    RequestJs {
        method: req.method.as_str(),
        path: req.path.clone(),
        content_type: if form.is_some() {
            FORM_CONTENT_TYPE
        } else {
            "application/json"
        },
        body: if form.is_some() { None } else { req.body.clone() },
        form,
        needs_session: req.auth == RequestAuth::Session,
        confirm_token: req.confirm_token_header().map(str::to_owned),
    }
}

fn err(e: AuthFlowError) -> JsError {
    match e {
        AuthFlowError::RateLimited { retry_after_secs } => JsError::new(&format!("rate_limited:{retry_after_secs}")),
        other => JsError::new(other.code()),
    }
}

fn key32(key: &[u8]) -> Result<[u8; 32], JsError> {
    key.try_into().map_err(|_| JsError::new("invalid_input"))
}

fn wrong_state() -> JsError {
    err(AuthFlowError::WrongState)
}

fn to_js<T: Serialize>(v: &T) -> Result<JsValue, JsError> {
    v.serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|_| JsError::new("protocol"))
}

fn out(req: &HttpRequest) -> Result<JsValue, JsError> {
    to_js(&request_js(req))
}

fn resp(status: u16, body: &str, retry_after_secs: Option<u32>) -> HttpResponse {
    HttpResponse::from_text(status, body, retry_after_secs.map(u64::from))
}

/// The new device's side. `new WasmSignIn(clientId, deviceName, deviceKind, version, redirectUri?,
/// accountOrigin?)`, `start()`, `onStarted(...)` (what to show), then `poll()` / `onToken(...)` until
/// `{kind: "done"}` or `{kind: "ended", reason}`; with a redirect, `finishRedirect(callbackUrl)`.
///
/// `deviceKind` is `web`, `extension`, `desktop`, `ios`, `android`, `cli` or `app`.
/// `accountOrigin` is where the account page is (`https://<host>[:port]`, `http` only on this device
/// itself); without it the public one. It is a setting of the app: `onStarted` throws `protocol` for
/// an `authorizeUrl` or a `verificationUri` on any other page.
#[wasm_bindgen]
pub struct WasmSignIn {
    flow: SignIn,
    first: Option<HttpRequest>,
    key: Option<MasterKey>,
}

#[wasm_bindgen]
impl WasmSignIn {
    #[wasm_bindgen(constructor)]
    pub fn new(
        client_id: &str,
        device_name: &str,
        device_kind: &str,
        version: &str,
        redirect_uri: Option<String>,
        account_origin: Option<String>,
    ) -> Result<WasmSignIn, JsError> {
        let (flow, first) = SignIn::start(ClientInfo {
            client_id: client_id.to_owned(),
            device_name: device_name.to_owned(),
            device_kind: device_kind.to_owned(),
            version: version.to_owned(),
            redirect_uri,
            account_origin,
        })
        .map_err(err)?;
        Ok(Self {
            flow,
            first: Some(first),
            key: None,
        })
    }

    /// The `POST /oauth/device_authorization` request (once).
    pub fn start(&mut self) -> Result<JsValue, JsError> {
        out(&self.first.take().ok_or_else(wrong_state)?)
    }

    /// `{qrText, typedCode, authorizeUrl?, verificationUri, expiresIn, interval}`. Show the QR and
    /// the code, to type at `verificationUri` (always `/device` on the account page); open
    /// `authorizeUrl` for a same-device sign-in. Never log any of them.
    #[wasm_bindgen(js_name = onStarted)]
    pub fn on_started(&mut self, status: u16, body: &str, retry_after_secs: Option<u32>) -> Result<JsValue, JsError> {
        let shown = self
            .flow
            .on_started(resp(status, body, retry_after_secs))
            .map_err(err)?;
        let mut js = json!({
            "qrText": shown.qr_text.as_str(),
            "typedCode": shown.typed_code.as_str(),
            "verificationUri": shown.verification_uri,
            "expiresIn": shown.expires_in,
            "interval": shown.interval,
        });
        if let Some(url) = &shown.authorize_url {
            js["authorizeUrl"] = json!(url.as_str());
        }
        to_js(&js)
    }

    /// Seal this redirect sign-in for the trip to the account page (it started with a redirect address and
    /// `onStarted` ran): one opaque string, opened only with the same 32-byte `sealKey` the host keeps
    /// apart from it. Never the password or the account key.
    pub fn suspend(&self, seal_key: &[u8]) -> Result<String, JsError> {
        self.flow.suspend(&key32(seal_key)?).map_err(err)
    }

    /// Open a blob from `suspend`: the flow as it was, ready for `finishRedirect`. Throws `invalid_input` for a
    /// wrong key or a changed blob.
    pub fn resume(blob: &str, seal_key: &[u8]) -> Result<WasmSignIn, JsError> {
        Ok(Self {
            flow: SignIn::resume(blob, &key32(seal_key)?).map_err(err)?,
            first: None,
            key: None,
        })
    }

    /// The next `POST /oauth/token`.
    pub fn poll(&self) -> Result<JsValue, JsError> {
        out(&self.flow.poll().map_err(err)?)
    }

    /// The browser came back to the redirect address: the request to send, then `onToken`. For a
    /// refusal that is an ordinary poll, whose answer ends the sign-in with `denied`. Throws
    /// `invalid_input` for a callback that is not this sign-in's or came twice; the sign-in goes on.
    #[wasm_bindgen(js_name = finishRedirect)]
    pub fn finish_redirect(&mut self, callback_url: &str) -> Result<JsValue, JsError> {
        out(&self.flow.finish_redirect(callback_url).map_err(err)?)
    }

    /// `{kind: "waiting", secs}`, `{kind: "done", sessionToken?, sessionId, accountId, email}` (then
    /// `takeAccountKey()`) or `{kind: "ended", reason}` (`denied`, `wrong_code`, `product_off`,
    /// `expired`, `failed`).
    #[wasm_bindgen(js_name = onToken)]
    pub fn on_token(&mut self, status: u16, body: &str, retry_after_secs: Option<u32>) -> Result<JsValue, JsError> {
        match self.flow.on_token(resp(status, body, retry_after_secs)) {
            SignInStep::Waiting { secs } => to_js(&json!({ "kind": "waiting", "secs": secs })),
            SignInStep::Ended(reason) => to_js(&json!({ "kind": "ended", "reason": reason.code() })),
            SignInStep::Done(done) => {
                let mut js = json!({
                    "kind": "done",
                    "sessionId": done.session_id,
                    "accountId": done.account_id,
                    "email": done.email,
                });
                if let Some(token) = &done.session_token {
                    js["sessionToken"] = json!(token.as_str());
                }
                self.key = Some(done.master_key);
                to_js(&js)
            }
        }
    }

    /// The account key the sign-in brought, once, as an opaque handle (ten minutes): seal it
    /// for this device straight away.
    #[wasm_bindgen(js_name = takeAccountKey)]
    pub fn take_account_key(&mut self) -> Result<WasmAccountKey, JsError> {
        self.key.take().map(WasmAccountKey::new).ok_or_else(wrong_state)
    }
}

/// The approver's side. `WasmApproval.fromScan(text)`, `fromTyped(code)` or
/// `fromAuthorizeUrl(url)`, then `start()` and `onResponse(...)` until `approved` or `ended`.
///
/// Between `approve()` and its answer it holds a copy of the account key, for no longer than the
/// `WasmAccountKey` it came from: the first call after those ten minutes wipes it. `cancel()`
/// wipes it at once.
#[wasm_bindgen]
pub struct WasmApproval {
    flow: Approval,
    first: Option<HttpRequest>,
    /// When the key that `flow` holds a copy of was opened.
    key_opened_at_ms: Option<f64>,
}

impl WasmApproval {
    /// Wipes the copy of a key that is past its ten minutes, and says so.
    fn drop_old_key(&mut self) -> bool {
        let old = self.key_opened_at_ms.is_some_and(key_too_old);
        if old {
            self.cancel();
        }
        old
    }
}

fn approval(made: Result<(Approval, HttpRequest), AuthFlowError>) -> Result<WasmApproval, JsError> {
    let (flow, first) = made.map_err(err)?;
    Ok(WasmApproval {
        flow,
        first: Some(first),
        key_opened_at_ms: None,
    })
}

#[wasm_bindgen]
impl WasmApproval {
    /// The text the in-app scanner read.
    #[wasm_bindgen(js_name = fromScan)]
    pub fn from_scan(scanned: &str) -> Result<WasmApproval, JsError> {
        approval(Approval::from_scan(scanned))
    }

    /// A typed code: 12 characters (only 4 are sent) or a Station code of 8. Throws `invalid_input`
    /// for 8 that no Station code has, and for any two groups of a code of 12.
    /// Ask whether the new device is a Station before giving 8.
    #[wasm_bindgen(js_name = fromTyped)]
    pub fn from_typed(typed: &str) -> Result<WasmApproval, JsError> {
        approval(Approval::from_typed(typed))
    }

    /// The account page's own address (`/authorize?request=…#…`), on the new device.
    #[wasm_bindgen(js_name = fromAuthorizeUrl)]
    pub fn from_authorize_url(url: &str) -> Result<WasmApproval, JsError> {
        approval(Approval::from_authorize_url(url))
    }

    /// The lookup request (once).
    pub fn start(&mut self) -> Result<JsValue, JsError> {
        out(&self.first.take().ok_or_else(wrong_state)?)
    }

    /// `{kind: "send", request}`, `{kind: "wait_for_device", secs}` (then `poll()`),
    /// `{kind: "review", facts}`, `{kind: "approved", redirectTo?}` or
    /// `{kind: "ended", reason, redirectTo?}`. After a denial, and after `product_off` (the account
    /// does not have the app's product), `redirectTo` takes the browser back to the app that asked.
    /// Throws `account_key_expired` when the key of `approve` is past its ten minutes: open it and
    /// approve again. Any other error but `request_not_found` and `already_handled` leaves the approval
    /// where the person can go on: while a typed code is checked, `poll()` again; after `approve`,
    /// `approve` or `deny` again (`wrong_state`: the approval was sent already and this object is
    /// done); after `deny` the refusal may not be stored, `deny` again. An error on the look-up
    /// ends this object: begin a new one with the same QR or code, because nothing was guessed yet.
    /// `protocol` ends it too; once the look-up was answered, a typed code is used up then and the new
    /// device has to show another.
    #[wasm_bindgen(js_name = onResponse)]
    pub fn on_response(&mut self, status: u16, body: &str, retry_after_secs: Option<u32>) -> Result<JsValue, JsError> {
        if self.drop_old_key() {
            return Err(JsError::new(ACCOUNT_KEY_EXPIRED));
        }
        // Any answer uses the key up.
        self.key_opened_at_ms = None;
        match self
            .flow
            .on_response(resp(status, body, retry_after_secs))
            .map_err(err)?
        {
            ApprovalStep::Send(req) => to_js(&json!({ "kind": "send", "request": request_js(&req) })),
            ApprovalStep::WaitForDevice { secs } => to_js(&json!({ "kind": "wait_for_device", "secs": secs })),
            ApprovalStep::Review(facts) => to_js(&json!({ "kind": "review", "facts": *facts })),
            ApprovalStep::Approved { redirect_to } => {
                let mut js = json!({ "kind": "approved" });
                if let Some(to) = redirect_to {
                    js["redirectTo"] = json!(to);
                }
                to_js(&js)
            }
            ApprovalStep::Ended(reason) => {
                let mut js = json!({ "kind": "ended", "reason": reason.code() });
                if let Some(to) = self.flow.denied_redirect_to() {
                    js["redirectTo"] = json!(to);
                }
                to_js(&js)
            }
        }
    }

    /// Ask again while a typed code is checked: after `wait_for_device`, an error or no answer. Never
    /// type the code again for that: it would count as a second guess and end the request. After a wrong
    /// code this is the refusal once more, until the server has it.
    pub fn poll(&mut self) -> Result<JsValue, JsError> {
        self.drop_old_key();
        out(&self.flow.poll().map_err(err)?)
    }

    /// The facts of the request, once looked up (`undefined` before).
    pub fn facts(&mut self) -> Result<JsValue, JsError> {
        self.drop_old_key();
        match self.flow.facts() {
            Some(facts) => to_js(facts),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// Approve with the account key (after the review and the device's own user check). The key
    /// stays in the handle; free it once approved. This object holds a copy until the answer to
    /// this request is in: `cancel()` when none comes.
    pub fn approve(&mut self, key: &mut WasmAccountKey, account_id: &str) -> Result<JsValue, JsError> {
        self.drop_old_key();
        let master_key = key.master_key()?;
        let request = self.flow.approve(master_key, account_id).map_err(err)?;
        self.key_opened_at_ms = Some(key.opened_at_ms());
        out(&request)
    }

    /// Wipe the copy of the account key at once and go back to the review (`approve` or `deny`
    /// again). Call it when the request of `approve` could not be sent or got no answer, and when
    /// the person leaves or hides the page or signs out. Without a key in hand it changes nothing.
    pub fn cancel(&mut self) {
        self.key_opened_at_ms = None;
        self.flow.cancel();
    }

    /// Approve a Station request (no key moves) with an `X-Confirm-Token` of purpose
    /// `device_approval` and the name the owner gives the device.
    #[wasm_bindgen(js_name = approveWithoutKey)]
    pub fn approve_without_key(&mut self, confirm_token: &str, name: Option<String>) -> Result<JsValue, JsError> {
        out(&self
            .flow
            .approve_without_key(confirm_token, name.as_deref())
            .map_err(err)?)
    }

    /// Deny: `"refused"` (the person said no) or `"wrong_code"`. May be called again until its
    /// answer is in.
    pub fn deny(&mut self, reason: &str) -> Result<JsValue, JsError> {
        self.drop_old_key();
        let reason = match reason {
            "refused" => DenyReason::Refused,
            "wrong_code" => DenyReason::WrongCode,
            _ => return Err(JsError::new("invalid_input")),
        };
        out(&self.flow.deny(reason).map_err(err)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_key::{ACCOUNT_KEY_MAX_AGE_MS, now_ms};

    #[test]
    fn oauth_requests_go_as_forms_and_approver_requests_as_json() {
        let (_flow, first) = SignIn::start(ClientInfo {
            client_id: "pass-web".into(),
            device_name: "Laptop".into(),
            device_kind: "web".into(),
            version: "1".into(),
            redirect_uri: None,
            account_origin: None,
        })
        .unwrap();
        let js = request_js(&first);
        assert_eq!(js.content_type, FORM_CONTENT_TYPE);
        assert!(js.body.is_none());
        assert!(js.form.as_deref().unwrap().contains("client_id=pass-web"));
        assert!(!js.needs_session);

        let (_approval, lookup) = Approval::from_typed("K7QM-2345-6789").unwrap();
        let js = request_js(&lookup);
        assert_eq!(js.content_type, "application/json");
        assert!(js.form.is_none());
        assert_eq!(js.body.unwrap()["user_code"], "K7QM");
        assert!(js.needs_session);
    }

    /// An approval that sent its proof request and holds the key copy.
    fn holding_the_key() -> WasmApproval {
        let (mut device, first) = SignIn::start(ClientInfo {
            client_id: "pass-web".into(),
            device_name: "Laptop".into(),
            device_kind: "web".into(),
            version: "1".into(),
            redirect_uri: None,
            account_origin: Some("http://localhost".into()),
        })
        .unwrap();
        let asked = first.body.as_ref().unwrap();
        let found = json!({
            "request_id": "req-1",
            "handoff": "key",
            "handoff_id": asked["handoff_id"],
            "handoff_key": asked["handoff_key"],
            "device_name": "Laptop",
        });
        let started = json!({ "device_code": "dc-1", "user_code": "K7QM", "verification_uri": "http://localhost/device" });
        let shown = device.on_started(HttpResponse::new(200, started)).unwrap();
        let (mut flow, _) = Approval::from_scan(&shown.qr_text).unwrap();
        let step = flow.on_response(HttpResponse::new(200, found)).unwrap();
        assert!(matches!(step, ApprovalStep::Review(_)), "{step:?}");
        flow.approve(&MasterKey::from_bytes([7; 32]), "account-1").unwrap();
        WasmApproval {
            flow,
            first: None,
            key_opened_at_ms: Some(now_ms()),
        }
    }

    #[test]
    fn the_copy_of_the_key_lives_no_longer_than_the_key() {
        let mut approval = holding_the_key();
        assert!(!approval.drop_old_key());
        assert!(approval.flow.deny(DenyReason::Refused).is_err(), "the approval is under way");
        for opened_at in [now_ms() - ACCOUNT_KEY_MAX_AGE_MS - 1.0, now_ms() + 60_000.0] {
            let mut approval = holding_the_key();
            approval.key_opened_at_ms = Some(opened_at);
            assert!(approval.drop_old_key());
            assert!(!approval.drop_old_key(), "wiped once");
            assert!(approval.flow.deny(DenyReason::Refused).is_ok(), "back at the review");
        }
    }

    #[test]
    fn cancel_wipes_the_copy_at_once() {
        let mut approval = holding_the_key();
        approval.cancel();
        assert!(approval.key_opened_at_ms.is_none());
        assert!(approval.flow.deny(DenyReason::Refused).is_ok(), "back at the review");
    }
}
