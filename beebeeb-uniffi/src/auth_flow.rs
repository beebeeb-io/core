//! Sign-in flows for mobile (`beebeeb_core::auth_flow`). Thin: each object wraps one core flow
//! and converts requests and responses; no rule lives here. The app's transport sends each
//! [`AuthHttpRequest`] (adding the session for `needs_session`, and `X-Confirm-Token` when
//! `confirm_token` is set) and passes the answer back as an [`AuthHttpResponse`].
use std::sync::{Arc, Mutex};

use crate::MasterKeyHandle;

use beebeeb_core::auth_flow::{self as af, AuthFlowError, HttpRequest, HttpResponse, RequestAuth};

#[derive(uniffi::Record)]
pub struct AuthHttpRequest {
    pub method: String,
    pub path: String,
    pub body_json: Option<String>,
    pub needs_session: bool,
    /// Single-use step-up token for the `X-Confirm-Token` header; only on a claim request.
    pub confirm_token: Option<String>,
    /// The value for the `X-Beebeeb-Capabilities` header, when it is set: what the app can handle in
    /// the answer. An app that leaves the header out gets the answer of an older app.
    #[uniffi(default = None)]
    pub capabilities: Option<String>,
}

#[derive(uniffi::Record)]
pub struct AuthHttpResponse {
    pub status: u16,
    pub body_json: String,
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AuthFlowFfiError {
    /// `code` is `AuthFlowError::code()` (`invalid_credentials`, `rate_limited`, …).
    #[error("{code}")]
    Flow {
        code: String,
        retry_after_secs: Option<u64>,
    },
}

impl From<AuthFlowError> for AuthFlowFfiError {
    fn from(e: AuthFlowError) -> Self {
        let retry_after_secs = match e {
            AuthFlowError::RateLimited { retry_after_secs } => Some(retry_after_secs),
            AuthFlowError::PasswordLocked { retry_after_secs } => retry_after_secs,
            _ => None,
        };
        Self::Flow {
            code: e.code().to_owned(),
            retry_after_secs,
        }
    }
}

fn wrong_state() -> AuthFlowFfiError {
    AuthFlowError::WrongState.into()
}

pub(crate) fn out(req: HttpRequest) -> AuthHttpRequest {
    AuthHttpRequest {
        method: req.method.as_str().to_owned(),
        path: req.path.clone(),
        body_json: req.body.as_ref().map(|b| b.to_string()),
        needs_session: req.auth == RequestAuth::Session,
        confirm_token: req.confirm_token_header().map(str::to_owned),
        capabilities: req.capabilities_header().map(str::to_owned),
    }
}

pub(crate) fn into(resp: AuthHttpResponse) -> HttpResponse {
    HttpResponse::from_text(resp.status, &resp.body_json, resp.retry_after_secs)
}

// ── Password sign-in ─────────────────────────────────────────────────────────

#[derive(uniffi::Enum)]
pub enum SignInStepFfi {
    Send {
        request: AuthHttpRequest,
    },
    SignedIn {
        session_token: String,
    },
    /// Two-factor is on: call `verify_request(code)`.
    SecondFactor,
}

#[derive(uniffi::Object)]
pub struct SignInFlow {
    flow: Mutex<Option<af::sign_in::SignIn>>,
    pending: Mutex<Option<af::sign_in::PendingSecondFactor>>,
    first: Mutex<Option<HttpRequest>>,
}

#[uniffi::export]
impl SignInFlow {
    #[uniffi::constructor]
    pub fn new(email: String, password: String) -> Result<Arc<Self>, AuthFlowFfiError> {
        let password = zeroize::Zeroizing::new(password);
        let (flow, first) = af::sign_in::SignIn::start(&email, password.as_bytes())?;
        Ok(Arc::new(Self {
            flow: Mutex::new(Some(flow)),
            pending: Mutex::new(None),
            first: Mutex::new(Some(first)),
        }))
    }

    /// The login-start request (once).
    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    pub fn on_response(&self, response: AuthHttpResponse) -> Result<SignInStepFfi, AuthFlowFfiError> {
        let mut guard = self.flow.lock().map_err(|_| wrong_state())?;
        let flow = guard.as_mut().ok_or_else(wrong_state)?;
        Ok(match flow.on_response(into(response))? {
            af::sign_in::SignInStep::Send(req) => SignInStepFfi::Send { request: out(req) },
            af::sign_in::SignInStep::SignedIn { session_token } => {
                *guard = None;
                SignInStepFfi::SignedIn {
                    session_token: session_token.as_str().to_owned(),
                }
            }
            af::sign_in::SignInStep::SecondFactor(p) => {
                *guard = None;
                *self.pending.lock().map_err(|_| wrong_state())? = Some(p);
                SignInStepFfi::SecondFactor
            }
        })
    }

    /// The verify request for a 6-digit authenticator or 8-digit backup code.
    pub fn verify_request(&self, code: String) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let guard = self.pending.lock().map_err(|_| wrong_state())?;
        Ok(out(guard.as_ref().ok_or_else(wrong_state)?.verify(&code)?))
    }

    /// The session token, or `wrong_code` (the flow stays ready for the next code).
    pub fn on_verify_response(&self, response: AuthHttpResponse) -> Result<String, AuthFlowFfiError> {
        let mut guard = self.pending.lock().map_err(|_| wrong_state())?;
        let token = guard
            .as_ref()
            .ok_or_else(wrong_state)?
            .on_verify_response(into(response))?;
        *guard = None;
        Ok(token.as_str().to_owned())
    }
}

// ── Step-up ──────────────────────────────────────────────────────────────────

#[derive(uniffi::Enum)]
pub enum StepUpStepFfi {
    Send {
        request: AuthHttpRequest,
    },
    /// The token is held inside; `attach_confirm_token` puts it on the consuming request.
    Confirmed,
}

#[derive(uniffi::Object)]
pub struct StepUpFlow {
    flow: Mutex<Option<af::step_up::StepUp>>,
    first: Mutex<Option<HttpRequest>>,
    token: Mutex<Option<af::step_up::ConfirmToken>>,
}

#[uniffi::export]
impl StepUpFlow {
    /// `purpose` empty: the generic grant; `cli_code` set: a device approval for that code. A
    /// `cli_code` with any purpose other than `cli_device_approval` is refused (`invalid_input`).
    #[uniffi::constructor]
    pub fn new(
        password: String,
        purpose: Option<String>,
        cli_code: Option<String>,
    ) -> Result<Arc<Self>, AuthFlowFfiError> {
        let password = zeroize::Zeroizing::new(password);
        let purpose = af::step_up::StepUpPurpose::from_parts(purpose, cli_code)?;
        let (flow, first) = af::step_up::StepUp::start(password.as_bytes(), purpose)?;
        Ok(Arc::new(Self {
            flow: Mutex::new(Some(flow)),
            first: Mutex::new(Some(first)),
            token: Mutex::new(None),
        }))
    }

    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    pub fn on_response(&self, response: AuthHttpResponse) -> Result<StepUpStepFfi, AuthFlowFfiError> {
        let mut guard = self.flow.lock().map_err(|_| wrong_state())?;
        let flow = guard.as_mut().ok_or_else(wrong_state)?;
        Ok(match flow.on_response(into(response))? {
            af::step_up::StepUpStep::Send(req) => StepUpStepFfi::Send { request: out(req) },
            af::step_up::StepUpStep::Confirmed(t) => {
                *guard = None;
                *self.token.lock().map_err(|_| wrong_state())? = Some(t);
                StepUpStepFfi::Confirmed
            }
        })
    }

    /// Spend the token on the consuming request (POST `path` with `body_json`, with the session).
    pub fn attach_confirm_token(&self, path: String, body_json: String) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let token = self
            .token
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .ok_or_else(wrong_state)?;
        let body = serde_json::from_str(&body_json)
            .map_err(|_| AuthFlowFfiError::from(AuthFlowError::InvalidInput("body")))?;
        let req = HttpRequest::session_post(path, body);
        Ok(out(token.attach(req)))
    }
}

// ── Sign in with another device ──────────────────────────────────────────────

/// Where a device that asks opens its socket, relative to the API base.
#[uniffi::export]
pub fn device_socket_path() -> String {
    af::device::DEVICE_SOCKET_PATH.to_owned()
}

/// Whether a scanned text is the QR of a device that asks to be signed in, on one of the web app's own
/// addresses (`https://<host>`, without a slash at the end). A yes opens the page where the code is typed.
#[uniffi::export]
pub fn is_device_request_qr(text: String, app_origins: Vec<String>) -> bool {
    // Another QR can hold a secret.
    let text = zeroize::Zeroizing::new(text);
    af::device::is_device_request_qr(&text, &app_origins)
}

/// A network address in short (`203.0.113.x`), empty for a text that is no address.
#[uniffi::export]
pub fn masked_address(address: String) -> String {
    af::device::masked_address(&address)
}

#[derive(uniffi::Enum)]
pub enum DeviceRequestEventFfi {
    Waiting {
        user_code: String,
        verification_uri: String,
        expires_in: u64,
    },
    /// The keys arrived; the app stores both in its secure store at once.
    Approved {
        session_token: String,
        master_key: Arc<MasterKeyHandle>,
        /// The name of the device that approved, ready to show, when the server says it. A hint, not proof.
        approved_by: Option<String>,
    },
}

#[derive(uniffi::Object)]
pub struct DeviceRequestFlow {
    inner: Mutex<af::device::DeviceRequest>,
}

#[uniffi::export]
impl DeviceRequestFlow {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(af::device::DeviceRequest::new()),
        })
    }

    pub fn init_frame(
        &self,
        device_name: Option<String>,
        client: String,
        client_version: String,
        os: String,
    ) -> String {
        let facts = af::device::DeviceFacts {
            device_name,
            client,
            client_version,
            os,
        };
        self.inner.lock().map(|r| r.init_frame(&facts)).unwrap_or_default()
    }

    pub fn on_frame(&self, text: String) -> Result<DeviceRequestEventFfi, AuthFlowFfiError> {
        let mut guard = self.inner.lock().map_err(|_| wrong_state())?;
        Ok(match guard.on_frame(&text)? {
            af::device::DeviceRequestEvent::Waiting {
                user_code,
                verification_uri,
                expires_in,
            } => DeviceRequestEventFfi::Waiting {
                user_code,
                verification_uri,
                expires_in,
            },
            af::device::DeviceRequestEvent::Approved(c) => DeviceRequestEventFfi::Approved {
                session_token: c.session_token.clone(),
                master_key: MasterKeyHandle::new(beebeeb_core::kdf::MasterKey::from_bytes(c.master_key)),
                approved_by: c.approved_by.clone(),
            },
        })
    }
}

#[derive(uniffi::Record)]
pub struct RequesterFactsFfi {
    pub requested_at: String,
    pub expires_at: String,
    pub ip: String,
    pub country: Option<String>,
    pub device_name: Option<String>,
    pub client: Option<String>,
    pub os: Option<String>,
    /// Reported by the device itself, as its name, app and system are.
    #[uniffi(default = None)]
    pub client_version: Option<String>,
    /// Measured by the server; none when it does not say.
    #[uniffi(default = None)]
    pub unusual_place: Option<bool>,
    /// Measured by the server; none when it does not say.
    #[uniffi(default = None)]
    pub same_network: Option<bool>,
}

#[derive(uniffi::Enum)]
pub enum ApproveStepFfi {
    Send { request: AuthHttpRequest },
    Approved,
}

/// One request, one object: a try that failed before the request was claimed can be repeated on it.
#[derive(uniffi::Object)]
pub struct ApprovalFlow {
    approver: Mutex<af::device::Approver>,
    first: Mutex<Option<HttpRequest>>,
}

#[uniffi::export]
impl ApprovalFlow {
    /// Look up a waiting request by the typed code (`request_not_found` for a malformed one).
    #[uniffi::constructor]
    pub fn new(code: String) -> Result<Arc<Self>, AuthFlowFfiError> {
        let (approver, first) = af::device::Approver::lookup(&code)?;
        Ok(Arc::new(Self {
            approver: Mutex::new(approver),
            first: Mutex::new(Some(first)),
        }))
    }

    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    pub fn on_lookup_response(&self, response: AuthHttpResponse) -> Result<RequesterFactsFfi, AuthFlowFfiError> {
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        let f = approver.on_lookup_response(into(response))?;
        Ok(RequesterFactsFfi {
            requested_at: f.requested_at,
            expires_at: f.expires_at,
            ip: f.ip,
            country: f.country,
            device_name: f.device_name,
            client: f.client,
            os: f.os,
            client_version: f.client_version,
            unusual_place: f.unusual_place,
            same_network: f.same_network,
        })
    }

    pub fn code_matches(&self, typed: String) -> bool {
        self.approver.lock().is_ok_and(|a| a.code_matches(&typed))
    }

    /// Approve after the app's own biometric prompt: step-up, claim, relay. After an error from here, or from
    /// `on_response` before the claim was sent, call it again or `deny`; an approval that is over answers
    /// `wrong_state`.
    pub fn approve(
        &self,
        typed_code: String,
        password: String,
        master_key: Arc<MasterKeyHandle>,
    ) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let password = zeroize::Zeroizing::new(password);
        let key = master_key
            .with_key(|k| k.to_bytes())
            .map_err(|_| AuthFlowFfiError::from(AuthFlowError::InvalidInput("master key")))?;
        let key: &[u8; 32] = &key;
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        Ok(out(approver.approve(&typed_code, password.as_bytes(), key)?))
    }

    /// Deny the request shown for review (DW-A09); send it, then `on_deny_response`.
    pub fn deny(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        Ok(out(approver.deny()?))
    }

    /// After an error other than `request_not_found` the request can be denied or approved again.
    pub fn on_deny_response(&self, response: AuthHttpResponse) -> Result<(), AuthFlowFfiError> {
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        Ok(approver.on_deny_response(into(response))?)
    }

    pub fn on_response(&self, response: AuthHttpResponse) -> Result<ApproveStepFfi, AuthFlowFfiError> {
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        Ok(match approver.on_response(into(response))? {
            af::device::ApproveStep::Send(req) => ApproveStepFfi::Send { request: out(req) },
            af::device::ApproveStep::Approved => ApproveStepFfi::Approved,
        })
    }

    /// No answer came to the last request of `approve` or `deny`. Returns when the request can be approved
    /// again or denied; `result_unknown` when the claim was sent: it is over, and the other device can have
    /// the keys.
    pub fn on_unanswered(&self) -> Result<(), AuthFlowFfiError> {
        let mut approver = self.approver.lock().map_err(|_| wrong_state())?;
        Ok(approver.on_unanswered()?)
    }
}
