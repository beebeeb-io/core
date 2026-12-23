//! Sign in at the account page or with another device: the one flow every client calls, without
//! network code.
//!
//! **The new device** ([`SignIn`]) makes a one-time X25519 key and a random 16-byte handoff id
//! ([`crate::device_link::NewDeviceLink`]), asks `POST /oauth/device_authorization` for a request
//! and shows ([`Shown`]) the v3 QR text, the 12-character code and, for a client with a redirect
//! address, the authorize address with the QR text after `#`. Then it polls `POST /oauth/token`
//! ([`SignIn::poll`]) or, after the account page sent the browser back, exchanges the code with
//! the PKCE verifier it made ([`SignIn::finish_redirect`]). The answer carries a session and the
//! sealed master key, which only this device can open.
//!
//! **The approver** ([`Approval`]), signed in, starts from a scanned QR, a typed code or the
//! authorize address, looks the request up, shows the facts ([`RequestFacts`]), proves it holds
//! the account key for this request (`KeyProofBinding::Approval`), seals the master key to the
//! new device and approves. Station's 8-character code moves no key
//! ([`Approval::approve_without_key`]).
//!
//! The four ways (`via`):
//! - `scan` and `redirect`: the seal of [`crate::device_link::seal_scanned`], keyed by the
//!   32-byte secret in the QR, which never reaches the server (the redirect carries it after `#`).
//! - `typed`: the person types 12 characters. Only the first 4 (the server's `user_code`) go in
//!   a request; the other 8 key a SPAKE2 exchange the server relays but cannot read. Both groups of
//!   four in those 8 hold a character no Station code has, so a part of the code never passes for
//!   one. When the new device's answer does not confirm, the approver sends `deny(wrong_code)` by
//!   itself.
//! - `none`: Station's 8-character code, all sent; no key moves.
//!
//! Wire conventions, fixed here for the server: binary fields are unpadded base64url
//! (any base64 is read back); the `/oauth/...` bodies are forms ([`is_form_request`],
//! [`form_body`]); the redirect comes back as `<redirect_uri>?code=…&state=<handoff_id>`, or with
//! `error=access_denied` instead of the code when the person refused; the key proof binds `request_id` and `account_id` as the UTF-8 bytes of the id strings.
//!
//! What the flow itself holds and hands over of the secrets (QR text, typed code, device code, PKCE
//! verifier, session token, master key) is wiped on drop and redacted in `Debug`. The body of an
//! [`HttpRequest`] or [`HttpResponse`] is plain JSON and is not wiped, and some carry a device code, a
//! PKCE verifier or a session token: the caller sends a request and hands an answer over at once, and
//! keeps no copy of either. Never log a body, a code, QR text, token, key or callback address.
use std::fmt;

use rand::RngCore;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};
use crate::device_link::{NewDeviceLink, PakeSealedAccountKeyMaterial, SealedAccountKeyMaterial, TypedCodeReceiver};
use crate::kdf::MasterKey;

mod approval;
mod page;
pub(crate) mod suspend;
mod wire;

#[cfg(test)]
mod tests;

pub use approval::{Approval, ApprovalStep, DenyReason, Measured, RequestFacts};
pub use page::ACCOUNT_PAGE_ORIGIN;
pub(super) use page::is_origin;
pub use wire::{FORM_CONTENT_TYPE, form_body, is_form_request};

/// `POST` (form): a new request.
pub const DEVICE_AUTHORIZATION_PATH: &str = "/oauth/device_authorization";
/// `POST` (form): collect the session and the sealed key.
pub const TOKEN_PATH: &str = "/oauth/token";
/// The approver routes (JSON, signed in).
pub const SIGNIN_REQUESTS_PATH: &str = "/api/v1/auth/signin-requests";
/// The scope a key client asks for.
pub const SCOPE: &str = "account:session";
/// The account page: its session is set as the API cookie, so the token answer has no
/// `access_token`.
pub const ACCOUNT_WEB_CLIENT_ID: &str = "account-web";
pub(crate) const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub(crate) const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
/// Characters of the server's `user_code` for a key client.
pub const USER_CODE_LEN: usize = 4;
const DEFAULT_INTERVAL_SECS: u64 = 2;
const DEFAULT_EXPIRES_IN_SECS: u64 = 600;
const SLOW_DOWN_STEP_SECS: u64 = 5;
/// The longest pause between polls the server's first answer can ask for.
const MAX_INTERVAL_SECS: u64 = 60;

pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, AuthFlowError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| AuthFlowError::Protocol("os randomness unavailable"))?;
    Ok(bytes)
}

/// Who is signing in. `device_name` is what the device calls itself (canonicalised before it is
/// sent or put in the QR); `device_kind` is one of `web`, `extension`, `desktop` (a Mac or Windows
/// app too), `ios`, `android`, `cli` and `app`, or the server refuses the start; `redirect_uri` is
/// set by a client on the same device as the account page (a registered address), and makes the
/// flow offer the redirect. `account_origin` is where that page is (`None`:
/// [`ACCOUNT_PAGE_ORIGIN`]), as `https://<host>` or `https://<host>:<port>`, and `http` only for
/// `localhost`, `127.0.0.1` and `[::1]`. It is the app's own setting, never something the server
/// said: only this origin is opened with the QR text or shown as the place for the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInfo {
    pub client_id: String,
    pub device_name: String,
    pub device_kind: String,
    pub version: String,
    pub redirect_uri: Option<String>,
    pub account_origin: Option<String>,
}

/// What the new device shows. `qr_text` is the QR (never sent to the server); `typed_code` is
/// the 12 characters to type elsewhere (`ABCD-EFGH-JKLM`); `authorize_url`, with a redirect
/// address, is the page to open on this device, checked against `ClientInfo::account_origin`: open
/// it as it is. None of them may be logged.
pub struct Shown {
    pub qr_text: Zeroizing<String>,
    pub typed_code: Zeroizing<String>,
    pub authorize_url: Option<Zeroizing<String>>,
    /// Where to type the code: always `/device` on `ClientInfo::account_origin`.
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

impl fmt::Debug for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shown")
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Why a sign-in or an approval ended without a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The approver said no.
    Denied,
    /// The typed code did not match: start a fresh code at once.
    WrongCode,
    /// The account does not have the product of the app that asks.
    ProductOff,
    /// The request expired or is gone.
    Expired,
    /// Anything else: a key that did not open, a refused proof, an answer out of shape.
    Failed,
}

impl EndReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::WrongCode => "wrong_code",
            Self::ProductOff => "product_off",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }
}

/// A finished sign-in. `session_token` is `None` for the account page, whose session is the
/// API cookie.
pub struct SignedIn {
    pub session_token: Option<Zeroizing<String>>,
    pub session_id: String,
    pub account_id: String,
    pub email: String,
    pub master_key: MasterKey,
}

impl fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedIn")
            .field("session_id", &self.session_id)
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum SignInStep {
    /// Poll again after `secs`.
    Waiting {
        secs: u64,
    },
    Done(SignedIn),
    Ended(EndReason),
}

/// The new device's side. One request, one use.
pub struct SignIn {
    client_id: String,
    account_origin: String,
    redirect_uri: Option<String>,
    pkce_verifier: Option<Zeroizing<String>>,
    handoff_id: [u8; 16],
    /// Spent by the typed path's answer or by opening a scan seal.
    link: Option<NewDeviceLink>,
    receiver: Option<TypedCodeReceiver>,
    /// The new device's SPAKE2 answer, sent with every poll after it was made.
    pake_answer: Option<String>,
    device_code: Option<Zeroizing<String>>,
    /// The code from the redirect callback, once accepted.
    redirect_code: Option<Zeroizing<String>>,
    interval: u64,
    finished: bool,
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn")
            .field("client_id", &self.client_id)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl SignIn {
    /// Start: the request for `POST /oauth/device_authorization` (a form). With a redirect
    /// address the PKCE pair is made here and the verifier never leaves this value.
    pub fn start(info: ClientInfo) -> Result<(Self, HttpRequest), AuthFlowError> {
        if info.client_id.trim().is_empty() {
            return Err(AuthFlowError::InvalidInput("client id"));
        }
        let account_origin = page::origin(info.account_origin)?;
        let handoff_id = *random::<16>()?;
        let link = NewDeviceLink::generate_for_signin(handoff_id, &info.device_name)
            .map_err(|_| AuthFlowError::InvalidInput("device name"))?;
        let mut body = Map::new();
        body.insert("client_id".into(), json!(info.client_id));
        body.insert("scope".into(), json!(SCOPE));
        body.insert("handoff_id".into(), json!(wire::enc(&handoff_id)));
        body.insert("handoff_key".into(), json!(wire::enc(link.public_key())));
        body.insert("device_name".into(), json!(link.device_name()));
        body.insert("device_kind".into(), json!(info.device_kind));
        body.insert("version".into(), json!(info.version));
        let pkce_verifier = match &info.redirect_uri {
            Some(uri) => {
                if uri.is_empty() || uri.contains(['#', '?']) || uri.chars().any(char::is_whitespace) {
                    return Err(AuthFlowError::InvalidInput("redirect address"));
                }
                let verifier = Zeroizing::new(wire::enc(&*random::<32>()?));
                let challenge = wire::enc(&Sha256::digest(verifier.as_bytes()));
                body.insert("redirect_uri".into(), json!(uri));
                body.insert("code_challenge".into(), json!(challenge));
                body.insert("code_challenge_method".into(), json!("S256"));
                Some(verifier)
            }
            None => None,
        };
        let flow = Self {
            client_id: info.client_id,
            account_origin,
            redirect_uri: info.redirect_uri,
            pkce_verifier,
            handoff_id,
            link: Some(link),
            receiver: None,
            pake_answer: None,
            device_code: None,
            redirect_code: None,
            interval: DEFAULT_INTERVAL_SECS,
            finished: false,
        };
        let req = HttpRequest::post(DEVICE_AUTHORIZATION_PATH, Value::Object(body), RequestAuth::None);
        Ok((flow, req))
    }

    /// The server's answer to [`Self::start`]: what to show. An address to open, or to type the code
    /// at, on another page than the app's account page is refused (`Protocol`).
    pub fn on_started(&mut self, resp: HttpResponse) -> Result<Shown, AuthFlowError> {
        if self.finished || self.device_code.is_some() {
            return Err(AuthFlowError::WrongState);
        }
        if !resp.ok() {
            return Err(AuthFlowError::from_status(&resp));
        }
        let link = self.link.as_ref().ok_or(AuthFlowError::WrongState)?;
        let device_code = resp.str_field("device_code")?;
        if device_code.is_empty() {
            return Err(AuthFlowError::Protocol("device code"));
        }
        let user_code = wire::code_chars(resp.str_field("user_code")?);
        if user_code.len() != USER_CODE_LEN || !user_code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AuthFlowError::Protocol("user code"));
        }
        let verification_uri = resp.str_field("verification_uri")?.to_owned();
        if !page::is_device_page(&self.account_origin, &verification_uri) {
            return Err(AuthFlowError::Protocol("verification uri"));
        }
        let expires_in = resp
            .body
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_EXPIRES_IN_SECS);
        let interval = resp
            .body
            .get("interval")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_INTERVAL_SECS)
            .clamp(1, MAX_INTERVAL_SECS);
        let qr_text = Zeroizing::new(link.qr_payload_v3());
        let typed_code = Zeroizing::new(format!("{}-{}", user_code.as_str(), link.typed_code()));
        let authorize_url = match self.redirect_uri {
            Some(_) => {
                let page = resp.str_field("authorization_uri")?;
                if !page::is_authorize_page(&self.account_origin, page) {
                    return Err(AuthFlowError::Protocol("authorization uri"));
                }
                let parts = wire::split_url(page).ok_or(AuthFlowError::Protocol("authorization uri"))?;
                let handoff = wire::enc(&self.handoff_id);
                if parts.fragment.is_some() || parts.param("request") != Some(handoff.as_str()) {
                    return Err(AuthFlowError::Protocol("authorization uri"));
                }
                Some(Zeroizing::new(format!("{page}#{}", qr_text.as_str())))
            }
            None => None,
        };
        self.device_code = Some(Zeroizing::new(device_code.to_owned()));
        self.interval = interval;
        Ok(Shown {
            qr_text,
            typed_code,
            authorize_url,
            verification_uri,
            expires_in,
            interval,
        })
    }

    /// The next `POST /oauth/token` (a form): the device-code grant, or, once a redirect callback
    /// was accepted, the code exchange again.
    pub fn poll(&self) -> Result<HttpRequest, AuthFlowError> {
        if self.finished {
            return Err(AuthFlowError::WrongState);
        }
        let device_code = self.device_code.as_ref().ok_or(AuthFlowError::WrongState)?;
        let mut body = Map::new();
        body.insert("client_id".into(), json!(self.client_id));
        body.insert("device_code".into(), json!(device_code.as_str()));
        match (&self.redirect_code, &self.redirect_uri, &self.pkce_verifier) {
            (Some(code), Some(uri), Some(verifier)) => {
                body.insert("grant_type".into(), json!(GRANT_AUTHORIZATION_CODE));
                body.insert("code".into(), json!(code.as_str()));
                body.insert("code_verifier".into(), json!(verifier.as_str()));
                body.insert("redirect_uri".into(), json!(uri));
            }
            _ => {
                body.insert("grant_type".into(), json!(GRANT_DEVICE_CODE));
                if let Some(answer) = &self.pake_answer {
                    body.insert("pake_message".into(), json!(answer));
                }
            }
        }
        Ok(HttpRequest::post(TOKEN_PATH, Value::Object(body), RequestAuth::None))
    }

    /// The account page sent the browser back to the redirect address: check the callback is
    /// this client's address and this request's (`state` is the handoff id), then exchange the
    /// code with the PKCE verifier. Any app can open that address, so a callback that is not of
    /// this request, and a second one while the first is being exchanged, is `InvalidInput`:
    /// nothing is sent and the sign-in goes on.
    ///
    /// A callback with `error=access_denied` gives the ordinary poll. It is the server that says
    /// whether the person refused: its answer ends the sign-in ([`EndReason::Denied`]).
    pub fn finish_redirect(&mut self, callback_url: &str) -> Result<HttpRequest, AuthFlowError> {
        let uri = self.redirect_uri.as_deref().ok_or(AuthFlowError::WrongState)?;
        if self.finished || self.device_code.is_none() {
            return Err(AuthFlowError::WrongState);
        }
        if self.redirect_code.is_some() {
            return Err(AuthFlowError::InvalidInput("a callback was taken already"));
        }
        let parts = wire::split_url(callback_url).ok_or(AuthFlowError::InvalidInput("callback"))?;
        if parts.base != uri {
            return Err(AuthFlowError::InvalidInput("callback is not this client's address"));
        }
        if parts.param("state") != Some(wire::enc(&self.handoff_id).as_str()) {
            return Err(AuthFlowError::InvalidInput("callback is for another sign-in"));
        }
        match parts.param("error") {
            Some("access_denied") => return self.poll(),
            Some(_) => return Err(AuthFlowError::Protocol("callback error")),
            None => {}
        }
        let code = parts
            .param("code")
            .filter(|c| !c.is_empty())
            .ok_or(AuthFlowError::InvalidInput("callback has no code"))?;
        self.redirect_code = Some(Zeroizing::new(code.to_owned()));
        self.poll()
    }

    /// The answer to a poll or to the code exchange.
    pub fn on_token(&mut self, resp: HttpResponse) -> SignInStep {
        if self.finished || self.device_code.is_none() {
            return SignInStep::Ended(EndReason::Failed);
        }
        if resp.ok() {
            self.finished = true;
            return match self.collect(&resp) {
                Some(done) => SignInStep::Done(done),
                None => SignInStep::Ended(EndReason::Failed),
            };
        }
        let error = resp.body.get("error").and_then(Value::as_str);
        let end = |this: &mut Self, reason| {
            this.finished = true;
            SignInStep::Ended(reason)
        };
        match error {
            Some("authorization_pending") => {
                if let Some(message) = resp.body.get("pake_message").and_then(Value::as_str)
                    && !self.answer_pake(message)
                {
                    return end(self, EndReason::Failed);
                }
                SignInStep::Waiting { secs: self.interval }
            }
            Some("slow_down") => {
                self.interval += SLOW_DOWN_STEP_SECS;
                SignInStep::Waiting {
                    secs: resp.retry_after_secs.unwrap_or_default().max(self.interval),
                }
            }
            Some("access_denied") => {
                let reason = match resp.body.get("reason").and_then(Value::as_str) {
                    None | Some("refused") => EndReason::Denied,
                    Some("wrong_code") => EndReason::WrongCode,
                    Some("product_off") => EndReason::ProductOff,
                    Some(_) => EndReason::Failed,
                };
                end(self, reason)
            }
            Some("expired_token") => end(self, EndReason::Expired),
            _ if resp.status == 429 => SignInStep::Waiting {
                secs: resp.retry_after_secs.unwrap_or(self.interval).max(self.interval),
            },
            _ if resp.status >= 500 => SignInStep::Waiting { secs: self.interval },
            _ => end(self, EndReason::Failed),
        }
    }

    /// The approver's SPAKE2 message arrived with a pending answer: answer it once (the link is
    /// spent). A repeat of a message already answered is ignored.
    fn answer_pake(&mut self, message: &str) -> bool {
        if self.receiver.is_some() {
            return true;
        }
        let Some(link) = self.link.take() else { return false };
        let Some(bytes) = wire::dec(message) else { return false };
        match link.answer_typed_code(&bytes) {
            Ok((receiver, answer)) => {
                self.receiver = Some(receiver);
                self.pake_answer = Some(wire::enc(&answer));
                true
            }
            Err(_) => false,
        }
    }

    fn collect(&mut self, resp: &HttpResponse) -> Option<SignedIn> {
        let body = &resp.body;
        let session_token = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(|t| Zeroizing::new(t.to_owned()));
        if session_token.is_none() && self.client_id != ACCOUNT_WEB_CLIENT_ID {
            return None;
        }
        let session_id = body.get("session_id")?.as_str()?.to_owned();
        let account = body.get("account")?;
        let account_id = account.get("sub")?.as_str()?.to_owned();
        let email = account.get("email")?.as_str()?.to_owned();
        let handoff = body.get("handoff")?;
        let mode = handoff.get("mode")?.as_str()?;
        let nonce: [u8; 12] = wire::dec_array(handoff.get("nonce")?.as_str()?)?;
        let ciphertext = wire::dec(handoff.get("ciphertext")?.as_str()?)?.to_vec();
        // A redirect approval is collected only with the code and verifier, never by a poll.
        if (mode == "redirect") != self.redirect_code.is_some() {
            return None;
        }
        let material = match mode {
            "scan" | "redirect" => {
                let link = self.link.take()?;
                let approver: [u8; 32] = wire::dec_array(handoff.get("approver_key")?.as_str()?)?;
                let sealed = SealedAccountKeyMaterial::from_parts(
                    self.handoff_id,
                    *link.public_key(),
                    approver,
                    nonce,
                    ciphertext,
                )
                .ok()?;
                link.open_scanned(sealed).ok()?
            }
            "typed" => {
                let receiver = self.receiver.take()?;
                let sealed = PakeSealedAccountKeyMaterial::from_parts(nonce, ciphertext).ok()?;
                receiver.open(sealed).ok()?
            }
            _ => return None,
        };
        Some(SignedIn {
            session_token,
            session_id,
            account_id,
            email,
            master_key: material.into_master_key(),
        })
    }
}
