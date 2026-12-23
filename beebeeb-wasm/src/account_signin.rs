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

use crate::account_key::WasmAccountKey;

#[derive(Debug, Serialize)]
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

/// The new device's side. `new WasmSignIn(clientId, deviceName, deviceKind, version, redirectUri?)`,
/// `start()`, `onStarted(...)` (what to show), then `poll()` / `onToken(...)` until
/// `{kind: "done"}` or `{kind: "ended", reason}`; with a redirect, `finishRedirect(callbackUrl)`.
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
    ) -> Result<WasmSignIn, JsError> {
        let (flow, first) = SignIn::start(ClientInfo {
            client_id: client_id.to_owned(),
            device_name: device_name.to_owned(),
            device_kind: device_kind.to_owned(),
            version: version.to_owned(),
            redirect_uri,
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
    /// the code; open `authorizeUrl` for a same-device sign-in. Never log any of them.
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
    /// `takeAccountKey()`) or `{kind: "ended", reason}` (`denied`, `wrong_code`, `expired`, `failed`).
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
#[wasm_bindgen]
pub struct WasmApproval {
    flow: Approval,
    first: Option<HttpRequest>,
}

fn approval(made: Result<(Approval, HttpRequest), AuthFlowError>) -> Result<WasmApproval, JsError> {
    let (flow, first) = made.map_err(err)?;
    Ok(WasmApproval {
        flow,
        first: Some(first),
    })
}

#[wasm_bindgen]
impl WasmApproval {
    /// The text the in-app scanner read.
    #[wasm_bindgen(js_name = fromScan)]
    pub fn from_scan(scanned: &str) -> Result<WasmApproval, JsError> {
        approval(Approval::from_scan(scanned))
    }

    /// A typed code: 12 characters (only 4 are sent) or a Station code of 8.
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
    /// `{kind: "ended", reason, redirectTo?}`. After a denial `redirectTo` takes the browser back
    /// to the app that asked.
    #[wasm_bindgen(js_name = onResponse)]
    pub fn on_response(&mut self, status: u16, body: &str, retry_after_secs: Option<u32>) -> Result<JsValue, JsError> {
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

    /// Look again for the new device's answer (after `wait_for_device`).
    pub fn poll(&self) -> Result<JsValue, JsError> {
        out(&self.flow.poll().map_err(err)?)
    }

    /// The facts of the request, once looked up (`undefined` before).
    pub fn facts(&self) -> Result<JsValue, JsError> {
        match self.flow.facts() {
            Some(facts) => to_js(facts),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// Approve with the account key (after the review and the device's own user check). The key
    /// stays in the handle; free it once approved.
    pub fn approve(&mut self, key: &mut WasmAccountKey, account_id: &str) -> Result<JsValue, JsError> {
        let master_key = key.master_key()?;
        out(&self.flow.approve(master_key, account_id).map_err(err)?)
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

    /// Deny: `"refused"` (the person said no) or `"wrong_code"`.
    pub fn deny(&mut self, reason: &str) -> Result<JsValue, JsError> {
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

    #[test]
    fn oauth_requests_go_as_forms_and_approver_requests_as_json() {
        let (_flow, first) = SignIn::start(ClientInfo {
            client_id: "pass-web".into(),
            device_name: "Laptop".into(),
            device_kind: "browser".into(),
            version: "1".into(),
            redirect_uri: None,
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
}
