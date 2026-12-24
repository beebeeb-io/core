//! The password copy of the master key ([`crate::password_wrap`]) in the sign-in flows: opening it
//! after a password sign-in, and storing a new one.
//!
//! ```text
//! open_request() ──► GET /api/v1/auth/password-wrap
//!   open ◄── {stored, password_counter, password_wrap?}  → the master key, or none
//!
//! StoreKeyCopy::start(master, password, account_id) ──► GET /api/v1/auth/password-wrap
//!   on_response ◄── {password_counter, …}  ──► the step-up's two requests ([`super::step_up`])
//!   on_response ◄── {confirmation_token}   ──► PUT {password_wrap, password_counter} + X-Confirm-Token
//!   on_response ◄── 204  → stored
//! ```
//!
//! The server releases the copy only within minutes of a password sign-in. It takes a new one only
//! for the password counter the flow read first, so an older device never overwrites a newer copy.
use base64::Engine;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::step_up::{StepUp, StepUpPurpose, StepUpStep};
use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth, b64, b64_decode};
use crate::CoreError;
use crate::account_flows::PATH_PASSWORD_WRAP;
use crate::kdf::MasterKey;
use crate::password_wrap::{self, PasswordWrap};

/// The answer says that this session is over, which is never a wrong password or a wrong key.
pub(super) fn signed_out(resp: &HttpResponse) -> bool {
    resp.status == 401 && resp.error_code() == Some("device_revoked")
}

/// A refusal of a request that carries only the session: its 401 is about the session, never about a password.
pub(super) fn session_refusal(resp: &HttpResponse) -> AuthFlowError {
    match AuthFlowError::from_status(resp) {
        AuthFlowError::InvalidCredentials => AuthFlowError::Server { status: resp.status },
        other => other,
    }
}

/// The account id as the copy is bound to it: the lowercase form with dashes, however an app wrote it.
fn canonical_account_id(account_id: &str) -> Result<String, AuthFlowError> {
    uuid::Uuid::parse_str(account_id)
        .map(|id| id.hyphenated().to_string())
        .map_err(|_| AuthFlowError::InvalidInput("account id"))
}

/// Asks for the state of the copy and, soon after a password sign-in, for the copy itself.
pub fn open_request() -> HttpRequest {
    HttpRequest::get(PATH_PASSWORD_WRAP.to_owned(), RequestAuth::Session)
}

/// The master key out of the answer to [`open_request`]. None: the server holds no copy, or does not
/// release it now. [`AuthFlowError::PasswordWrapUnreadable`]: there is one and it does not open with
/// this password for this account. Argon2id runs only when there is a copy.
pub fn open(resp: &HttpResponse, password: &str, account_id: &str) -> Result<Option<MasterKey>, AuthFlowError> {
    let account_id = canonical_account_id(account_id)?;
    if !resp.ok() {
        return Err(session_refusal(resp));
    }
    if resp.body.get("stored").and_then(Value::as_bool).is_none() {
        return Err(AuthFlowError::Protocol("missing field"));
    }
    let blob = match resp.body.get("password_wrap") {
        None | Some(Value::Null) => return Ok(None),
        Some(value) => value.as_str().ok_or(AuthFlowError::Protocol("password_wrap"))?,
    };
    let copy = PasswordWrap::from_bytes(&b64_decode(blob)?).map_err(|_| AuthFlowError::PasswordWrapUnreadable)?;
    match password_wrap::open_master_key(&copy, password, &account_id) {
        Ok(master) => Ok(Some(master)),
        Err(CoreError::Decryption) => Err(AuthFlowError::PasswordWrapUnreadable),
        Err(_) => Err(AuthFlowError::Protocol("the password copy could not be opened")),
    }
}

/// What the copy is made of. Wiped when it is dropped.
struct Secrets {
    master: MasterKey,
    password: Zeroizing<String>,
    account_id: String,
}

enum Stage {
    AwaitCounter(Secrets),
    Confirming {
        secrets: Secrets,
        counter: i64,
        step_up: StepUp,
    },
    AwaitStored,
    Done,
}

/// Stores a new password copy. An error ends the flow and wipes the password and the key; both are
/// also gone once the PUT is made.
pub struct StoreKeyCopy {
    stage: Stage,
}

pub enum StoreKeyCopyStep {
    Send(HttpRequest),
    Stored,
}

impl StoreKeyCopy {
    pub fn start(master: MasterKey, password: &str, account_id: &str) -> Result<(Self, HttpRequest), AuthFlowError> {
        if password.is_empty() {
            return Err(AuthFlowError::InvalidInput("password is required"));
        }
        let secrets = Secrets {
            master,
            password: Zeroizing::new(password.to_owned()),
            account_id: canonical_account_id(account_id)?,
        };
        Ok((
            Self {
                stage: Stage::AwaitCounter(secrets),
            },
            open_request(),
        ))
    }

    /// Slow twice: on the answer to the step-up's start and on the answer to its finish, each one
    /// Argon2id run.
    pub fn on_response(&mut self, resp: HttpResponse) -> Result<StoreKeyCopyStep, AuthFlowError> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::AwaitCounter(secrets) => {
                if !resp.ok() {
                    return Err(session_refusal(&resp));
                }
                let counter = resp
                    .body
                    .get("password_counter")
                    .and_then(Value::as_i64)
                    .ok_or(AuthFlowError::Protocol("missing field"))?;
                let (step_up, request) = StepUp::start(secrets.password.as_bytes(), StepUpPurpose::Generic)?;
                self.stage = Stage::Confirming {
                    secrets,
                    counter,
                    step_up,
                };
                Ok(StoreKeyCopyStep::Send(request))
            }
            Stage::Confirming {
                secrets,
                counter,
                mut step_up,
            } => {
                if signed_out(&resp) {
                    return Err(session_refusal(&resp));
                }
                match step_up.on_response(resp)? {
                    StepUpStep::Send(request) => {
                        self.stage = Stage::Confirming {
                            secrets,
                            counter,
                            step_up,
                        };
                        Ok(StoreKeyCopyStep::Send(request))
                    }
                    StepUpStep::Confirmed(token) => {
                        let copy =
                            password_wrap::wrap_master_key(&secrets.master, &secrets.password, &secrets.account_id)
                                .map_err(|_| AuthFlowError::Protocol("the password copy could not be made"))?;
                        let body = json!({
                            "password_wrap": b64().encode(copy.to_bytes()),
                            "password_counter": counter,
                        });
                        self.stage = Stage::AwaitStored;
                        Ok(StoreKeyCopyStep::Send(token.attach(HttpRequest::put(
                            PATH_PASSWORD_WRAP.to_owned(),
                            body,
                            RequestAuth::Session,
                        ))))
                    }
                }
            }
            Stage::AwaitStored => {
                if resp.ok() {
                    return Ok(StoreKeyCopyStep::Stored);
                }
                if resp.status == 409 && resp.error_code() == Some("password_wrap_stale") {
                    return Err(AuthFlowError::PasswordWrapStale);
                }
                Err(session_refusal(&resp))
            }
            Stage::Done => Err(AuthFlowError::WrongState),
        }
    }
}
