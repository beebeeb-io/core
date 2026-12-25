//! "Continue as": a session of its own for another app on the same phone or Mac
//! (`POST /api/v1/auth/app-session`, `contracts/APPS-continue.md`).
//!
//! ```text
//! HandOver::start(app, device_name, account_id, master) ──► POST /api/v1/auth/app-session (holder's session)
//!   on_response ◄── 403 caller_not_proven ──► the key proof on the holder's session ([`super::key_proof_flow`])
//!                                                  ──► the same request again
//!   on_response ◄── 201 {session_id, session_token, key_state, user_id, email}
//!              → Handed, or Discard with the logout request when it may not be used
//!
//! TakeOver::start(account_id, master) ──► GET /api/v1/auth/me (the new session)
//!   on_response ◄── 200 {user_id}  ──► the key proof on the new session
//!   on_response ◄── 409 key_binding_missing ──► POST /api/v1/auth/verify-recovery-check
//!              → SignedIn, or Failed with the logout request
//! ```
//!
//! Every request goes on the session of the flow: the holder's for [`HandOver`], the new one for
//! [`TakeOver`]. The key is wiped as soon as the proof is made and on every end of either flow. A
//! token never appears in a `Debug` print.
use std::fmt;

use base64::Engine;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::key_proof_flow::{KeyProof, KeyProofStep};
use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth, b64};
use crate::kdf::MasterKey;
use crate::opaque::compute_recovery_check;

pub const APP_SESSION_PATH: &str = "/api/v1/auth/app-session";
pub const ME_PATH: &str = "/api/v1/auth/me";
pub const LOGOUT_PATH: &str = "/api/v1/auth/logout";
pub const VERIFY_RECOVERY_CHECK_PATH: &str = "/api/v1/auth/verify-recovery-check";

pub const MAX_APP_CHARS: usize = 40;
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// Why a continue-as did not end signed in. The codes are the ones of `APPS-continue.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinueError {
    /// 401 on the holder's session.
    SessionRefused,
    /// 404, or 400: this server does not do it for this app.
    ContinueNotOffered,
    /// 403 `product_off`: the app's product is not on for this account.
    ProductOff,
    /// Still after the proof, or the server wants a code by mail for it.
    CallerNotProven,
    AccountSuspended,
    AccountDeleted,
    RateLimited {
        retry_after_secs: u64,
    },
    /// The new session is of another account than the person saw.
    OtherAccount,
    /// The key is not this account's.
    WrongKey,
    /// Every other answer.
    Unexpected,
}

impl ContinueError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SessionRefused => "session_refused",
            Self::ContinueNotOffered => "continue_not_offered",
            Self::ProductOff => "product_off",
            Self::CallerNotProven => "caller_not_proven",
            Self::AccountSuspended => "account_suspended",
            Self::AccountDeleted => "account_deleted",
            Self::RateLimited { .. } => "rate_limited",
            Self::OtherAccount => "other_account",
            Self::WrongKey => "wrong_key",
            Self::Unexpected => "unexpected",
        }
    }
}

impl fmt::Display for ContinueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimited { retry_after_secs } => write!(f, "rate_limited ({retry_after_secs}s)"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for ContinueError {}

/// The request that ends the new session. Sent on that session, whatever it answers.
pub fn end_request() -> HttpRequest {
    HttpRequest::post(LOGOUT_PATH, json!({}), RequestAuth::Session)
}

fn rate_limited(resp: &HttpResponse) -> ContinueError {
    ContinueError::RateLimited {
        retry_after_secs: resp.retry_after().unwrap_or(30),
    }
}

fn canonical_account(account_id: &str) -> Option<String> {
    uuid::Uuid::parse_str(account_id)
        .ok()
        .map(|id| id.hyphenated().to_string())
}

fn valid_app(app: &str) -> bool {
    !app.is_empty()
        && app.chars().count() <= MAX_APP_CHARS
        && app
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && ["-ios", "-macos", "-android"]
            .iter()
            .any(|suffix| app.ends_with(suffix))
}

/// The device name as the server takes it: trimmed, cut off to 64 characters; an empty name or
/// one with a control character is refused.
fn clean_device_name(raw: &str) -> Result<String, AuthFlowError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AuthFlowError::InvalidInput("device name"));
    }
    Ok(trimmed.chars().take(MAX_DEVICE_NAME_CHARS).collect())
}

fn account_refusal(resp: &HttpResponse) -> ContinueError {
    match resp.status {
        400 | 404 => ContinueError::ContinueNotOffered,
        403 => match resp.error_code() {
            Some("caller_not_proven" | "email_code_required" | "hardware_identity_required") => {
                ContinueError::CallerNotProven
            }
            Some("account_suspended") => ContinueError::AccountSuspended,
            Some("account_deleted") => ContinueError::AccountDeleted,
            Some("product_off") => ContinueError::ProductOff,
            _ => ContinueError::Unexpected,
        },
        429 => rate_limited(resp),
        _ => ContinueError::Unexpected,
    }
}

/// The answer to `POST /api/v1/auth/app-session`, as the holder's session sees it.
fn app_session_refusal(resp: &HttpResponse) -> ContinueError {
    match resp.status {
        400 | 404 => ContinueError::ContinueNotOffered,
        401 => ContinueError::SessionRefused,
        403 => match resp.error_code() {
            Some("caller_not_proven" | "email_code_required" | "hardware_identity_required") => {
                ContinueError::CallerNotProven
            }
            Some("account_suspended") => ContinueError::AccountSuspended,
            Some("account_deleted") => ContinueError::AccountDeleted,
            Some("product_off") => ContinueError::ProductOff,
            _ => ContinueError::Unexpected,
        },
        429 => rate_limited(resp),
        _ => ContinueError::Unexpected,
    }
}

fn handover_proof_error(e: AuthFlowError, code: Option<&str>) -> ContinueError {
    match e {
        AuthFlowError::AccountDeleted => ContinueError::AccountDeleted,
        AuthFlowError::RateLimited { retry_after_secs } => ContinueError::RateLimited { retry_after_secs },
        AuthFlowError::PhraseNotAccepted => ContinueError::WrongKey,
        // The account has no public key to prove against: this cannot be done for it.
        AuthFlowError::KeyBindingMissing => ContinueError::ContinueNotOffered,
        AuthFlowError::Server { status: 400 | 404 } => ContinueError::ContinueNotOffered,
        AuthFlowError::Server { status: 401 } => ContinueError::SessionRefused,
        AuthFlowError::Server { status: 403 } => match code {
            Some("account_suspended") => ContinueError::AccountSuspended,
            Some("account_deleted") => ContinueError::AccountDeleted,
            Some("rate_limited") => ContinueError::RateLimited { retry_after_secs: 30 },
            // `email_code_required` and the like: the server wants a code by mail for it.
            _ => ContinueError::CallerNotProven,
        },
        AuthFlowError::Server { status: 429 } => ContinueError::RateLimited { retry_after_secs: 30 },
        _ => ContinueError::Unexpected,
    }
}

fn takeover_proof_error(e: AuthFlowError, code: Option<&str>) -> ContinueError {
    match e {
        AuthFlowError::AccountDeleted => ContinueError::AccountDeleted,
        AuthFlowError::RateLimited { retry_after_secs } => ContinueError::RateLimited { retry_after_secs },
        AuthFlowError::PhraseNotAccepted => ContinueError::WrongKey,
        AuthFlowError::Server { status: 400 | 404 } => ContinueError::ContinueNotOffered,
        AuthFlowError::Server { status: 403 } => match code {
            Some("caller_not_proven" | "email_code_required" | "hardware_identity_required") => {
                ContinueError::CallerNotProven
            }
            Some("account_suspended") => ContinueError::AccountSuspended,
            Some("account_deleted") => ContinueError::AccountDeleted,
            Some("rate_limited") => ContinueError::RateLimited { retry_after_secs: 30 },
            _ => ContinueError::Unexpected,
        },
        AuthFlowError::Server { status: 429 } => ContinueError::RateLimited { retry_after_secs: 30 },
        _ => ContinueError::Unexpected,
    }
}

/// The session a 201 made. No `Debug` that shows the token; the token is wiped on drop.
pub struct NewSession {
    pub session_id: String,
    pub token: Zeroizing<String>,
    pub account_id: String,
    pub email: String,
}

impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("session_id", &self.session_id)
            .field("token", &"<hidden>")
            .field("account_id", &self.account_id)
            .field("email", &self.email)
            .finish()
    }
}

/// A 201, read. On `Err` the token is handed back when there is one, so the session can be ended.
fn read_created(
    resp: &HttpResponse,
    expected_account: &str,
) -> Result<NewSession, (Option<Zeroizing<String>>, ContinueError)> {
    let Some(token) = resp
        .body
        .get("session_token")
        .and_then(Value::as_str)
        .map(|t| Zeroizing::new(t.to_owned()))
    else {
        return Err((None, ContinueError::Unexpected));
    };
    let Some(session_id) = resp
        .body
        .get("session_id")
        .and_then(Value::as_str)
        .and_then(canonical_account)
    else {
        return Err((Some(token), ContinueError::Unexpected));
    };
    let Some(user_id) = resp
        .body
        .get("user_id")
        .and_then(Value::as_str)
        .and_then(canonical_account)
    else {
        return Err((Some(token), ContinueError::Unexpected));
    };
    if user_id != expected_account {
        return Err((Some(token), ContinueError::OtherAccount));
    }
    let key_state = resp.body.get("key_state").and_then(Value::as_str).unwrap_or("");
    if key_state != "locked" && key_state != "legacy" {
        return Err((Some(token), ContinueError::Unexpected));
    }
    let Some(email) = resp.body.get("email").and_then(Value::as_str) else {
        return Err((Some(token), ContinueError::Unexpected));
    };
    Ok(NewSession {
        session_id,
        token,
        account_id: user_id,
        email: email.to_owned(),
    })
}

enum HandOverStage {
    AwaitSession { second_try: bool },
    AwaitProof,
    Done,
}

/// Asks for the session. Every request goes on the session of the holder.
pub struct HandOver {
    account_id: String,
    body: Value,
    master: Option<MasterKey>,
    proof: Option<KeyProof>,
    stage: HandOverStage,
}

pub enum HandOverStep {
    Send(HttpRequest),
    Handed(NewSession),
    /// A session was made that nobody may use. Send `end` with `token` as its session, whatever
    /// comes back, then show `error`.
    Discard {
        token: Zeroizing<String>,
        end: HttpRequest,
        error: ContinueError,
    },
}

impl HandOver {
    /// `account_id`: the account the person saw. Errors: `InvalidInput` for an app or a name the
    /// server would refuse.
    pub fn start(
        app: &str,
        device_name: &str,
        account_id: &str,
        master: MasterKey,
    ) -> Result<(Self, HttpRequest), AuthFlowError> {
        if !valid_app(app) {
            return Err(AuthFlowError::InvalidInput("app"));
        }
        let device_name = clean_device_name(device_name)?;
        let account_id = canonical_account(account_id).ok_or(AuthFlowError::InvalidInput("account id"))?;
        let body = json!({ "app": app, "device_name": device_name });
        let request = HttpRequest::post(APP_SESSION_PATH, body.clone(), RequestAuth::Session);
        Ok((
            Self {
                account_id,
                body,
                master: Some(master),
                proof: None,
                stage: HandOverStage::AwaitSession { second_try: false },
            },
            request,
        ))
    }

    fn wipe(&mut self) {
        self.master = None;
        self.proof = None;
    }

    pub fn on_response(&mut self, resp: HttpResponse) -> Result<HandOverStep, ContinueError> {
        let stage = std::mem::replace(&mut self.stage, HandOverStage::Done);
        match stage {
            HandOverStage::AwaitSession { second_try } => {
                if resp.status == 201 {
                    return match read_created(&resp, &self.account_id) {
                        Ok(session) => {
                            self.wipe();
                            Ok(HandOverStep::Handed(session))
                        }
                        Err((Some(token), error)) => {
                            self.wipe();
                            Ok(HandOverStep::Discard {
                                token,
                                end: end_request(),
                                error,
                            })
                        }
                        Err((None, error)) => {
                            self.wipe();
                            Err(error)
                        }
                    };
                }
                if resp.status == 403 && resp.error_code() == Some("caller_not_proven") {
                    if second_try {
                        self.wipe();
                        return Err(ContinueError::CallerNotProven);
                    }
                    let Some(master) = self.master.take() else {
                        self.wipe();
                        return Err(ContinueError::CallerNotProven);
                    };
                    let (proof, request) = KeyProof::start(master);
                    self.proof = Some(proof);
                    self.stage = HandOverStage::AwaitProof;
                    return Ok(HandOverStep::Send(request));
                }
                let error = app_session_refusal(&resp);
                self.wipe();
                Err(error)
            }
            HandOverStage::AwaitProof => {
                let code = resp.error_code().map(str::to_owned);
                let Some(mut proof) = self.proof.take() else {
                    self.wipe();
                    return Err(ContinueError::Unexpected);
                };
                match proof.on_response(resp) {
                    Ok(KeyProofStep::Send(request)) => {
                        self.proof = Some(proof);
                        self.stage = HandOverStage::AwaitProof;
                        Ok(HandOverStep::Send(request))
                    }
                    Ok(KeyProofStep::Proven) => {
                        self.wipe();
                        self.stage = HandOverStage::AwaitSession { second_try: true };
                        Ok(HandOverStep::Send(HttpRequest::post(
                            APP_SESSION_PATH,
                            self.body.clone(),
                            RequestAuth::Session,
                        )))
                    }
                    Err(e) => {
                        let error = handover_proof_error(e, code.as_deref());
                        self.wipe();
                        Err(error)
                    }
                }
            }
            HandOverStage::Done => {
                self.wipe();
                Err(ContinueError::Unexpected)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TakeOverStage {
    AwaitMe,
    AwaitProof,
    AwaitRecoveryCheck,
    SignedIn,
    Failed,
}

/// Checks and proves. Every request goes on the session of the new app.
pub struct TakeOver {
    account_id: String,
    master: Option<MasterKey>,
    proof: Option<KeyProof>,
    recovery_check: Option<Zeroizing<[u8; 32]>>,
    stage: TakeOverStage,
    gave_up: bool,
}

pub enum TakeOverStep {
    Send(HttpRequest),
    /// The key belongs to this account and the session is good. Store both now.
    SignedIn,
    /// Send `end` on the new session, whatever comes back, forget token and key, then show `error`.
    Failed {
        end: HttpRequest,
        error: ContinueError,
    },
}

impl TakeOver {
    /// `account_id`: the account the person saw.
    pub fn start(account_id: &str, master: MasterKey) -> (Self, HttpRequest) {
        let account_id = canonical_account(account_id).unwrap_or_else(|| account_id.to_owned());
        (
            Self {
                account_id,
                master: Some(master),
                proof: None,
                recovery_check: None,
                stage: TakeOverStage::AwaitMe,
                gave_up: false,
            },
            HttpRequest::get(ME_PATH.to_owned(), RequestAuth::Session),
        )
    }

    fn wipe(&mut self) {
        self.master = None;
        self.proof = None;
        self.recovery_check = None;
    }

    fn fail(&mut self, error: ContinueError) -> TakeOverStep {
        self.wipe();
        self.stage = TakeOverStage::Failed;
        TakeOverStep::Failed {
            end: end_request(),
            error,
        }
    }

    /// The recovery check of an account without a public key, instead of the key proof. The key
    /// itself went with the proof; only its recovery check was kept for this fallback.
    fn recovery_request(&mut self) -> TakeOverStep {
        let Some(check) = self.recovery_check.take() else {
            return self.fail(ContinueError::Unexpected);
        };
        let request = HttpRequest::post(
            VERIFY_RECOVERY_CHECK_PATH,
            json!({ "recovery_check": b64().encode(*check) }),
            RequestAuth::Session,
        );
        drop(check);
        self.stage = TakeOverStage::AwaitRecoveryCheck;
        TakeOverStep::Send(request)
    }

    pub fn on_response(&mut self, resp: HttpResponse) -> TakeOverStep {
        if self.stage == TakeOverStage::SignedIn {
            return TakeOverStep::SignedIn;
        }
        if self.stage == TakeOverStage::Failed && !self.gave_up {
            return TakeOverStep::Failed {
                end: end_request(),
                error: ContinueError::Unexpected,
            };
        }
        if self.gave_up {
            return self.fail(ContinueError::Unexpected);
        }
        match self.stage {
            TakeOverStage::AwaitMe => {
                if !resp.ok() {
                    let error = match resp.status {
                        401 => ContinueError::Unexpected,
                        _ => account_refusal(&resp),
                    };
                    return self.fail(error);
                }
                let me = resp
                    .body
                    .get("user_id")
                    .and_then(Value::as_str)
                    .and_then(canonical_account);
                match me.as_deref() {
                    Some(id) if id == self.account_id => {}
                    Some(_) => return self.fail(ContinueError::OtherAccount),
                    None => return self.fail(ContinueError::Unexpected),
                }
                let Some(master) = self.master.take() else {
                    return self.fail(ContinueError::Unexpected);
                };
                // The check of the fallback is taken now; the key itself goes into the proof,
                // which wipes it as soon as the proof is made or errors.
                self.recovery_check = Some(compute_recovery_check(&master));
                let (proof, request) = KeyProof::start(master);
                self.proof = Some(proof);
                self.stage = TakeOverStage::AwaitProof;
                TakeOverStep::Send(request)
            }
            TakeOverStage::AwaitProof => {
                let code = resp.error_code().map(str::to_owned);
                let Some(mut proof) = self.proof.take() else {
                    return self.fail(ContinueError::Unexpected);
                };
                match proof.on_response(resp) {
                    Ok(KeyProofStep::Send(request)) => {
                        self.proof = Some(proof);
                        TakeOverStep::Send(request)
                    }
                    Ok(KeyProofStep::Proven) => {
                        // The proof is made: the key goes.
                        self.wipe();
                        self.stage = TakeOverStage::SignedIn;
                        TakeOverStep::SignedIn
                    }
                    Err(AuthFlowError::KeyBindingMissing) => self.recovery_request(),
                    Err(e) => {
                        let error = takeover_proof_error(e, code.as_deref());
                        self.fail(error)
                    }
                }
            }
            TakeOverStage::AwaitRecoveryCheck => match resp.status {
                200 => {
                    self.wipe();
                    self.stage = TakeOverStage::SignedIn;
                    TakeOverStep::SignedIn
                }
                400 => self.fail(ContinueError::WrongKey),
                _ => {
                    let error = account_refusal(&resp);
                    self.fail(error)
                }
            },
            TakeOverStage::SignedIn => TakeOverStep::SignedIn,
            TakeOverStage::Failed => self.fail(ContinueError::Unexpected),
        }
    }

    /// No answer came, or the person stopped: the request that ends the new session. `None` when
    /// nothing is left to end.
    pub fn give_up(&mut self) -> Option<HttpRequest> {
        if self.gave_up || matches!(self.stage, TakeOverStage::SignedIn | TakeOverStage::Failed) {
            self.wipe();
            return None;
        }
        self.wipe();
        self.stage = TakeOverStage::Failed;
        self.gave_up = true;
        Some(end_request())
    }
}

#[cfg(test)]
#[path = "continue_as_tests.rs"]
mod continue_as_tests;
