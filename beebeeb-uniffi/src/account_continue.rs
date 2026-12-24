//! "Continue as" for mobile (`beebeeb_core::auth_flow::continue_as`). Thin: each object wraps one
//! core flow and converts requests and responses; no rule lives here. The app's transport sends
//! each [`AuthHttpRequest`] (with the session for `needs_session`) and passes the answer back as an
//! [`AuthHttpResponse`]. Every request says `needs_session: true`; which session that is stands
//! with the flow: the holder's for [`HandOverFlow`], the new one for [`TakeOverFlow`], and `token`
//! for the `end` of a `Discard`. Never log a token or a key.
use std::sync::{Arc, Mutex};

use beebeeb_core::auth_flow::continue_as::{
    self as ca, ContinueError, HandOver, HandOverStep, NewSession, TakeOver, TakeOverStep,
};
use beebeeb_core::auth_flow::AuthFlowError;
use beebeeb_core::kdf::MasterKey;

use crate::MasterKeyHandle;
use crate::auth_flow::{AuthFlowFfiError, AuthHttpRequest, AuthHttpResponse, into, out};

fn own_copy(handle: &MasterKeyHandle) -> Result<MasterKey, AuthFlowFfiError> {
    handle
        .with_key(|key| MasterKey::from_bytes(*key.to_bytes()))
        .map_err(|_| AuthFlowFfiError::from(AuthFlowError::InvalidInput("master key")))
}

fn wrong_state() -> AuthFlowFfiError {
    AuthFlowFfiError::from(AuthFlowError::WrongState)
}

/// Why a continue-as did not end signed in: one case per code of `APPS-continue.md`. An error
/// ends a flow; a new try is a new object.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ContinueErrorFfi {
    #[error("session_refused")]
    SessionRefused,
    #[error("continue_not_offered")]
    ContinueNotOffered,
    #[error("product_off")]
    ProductOff,
    #[error("caller_not_proven")]
    CallerNotProven,
    #[error("account_suspended")]
    AccountSuspended,
    #[error("account_deleted")]
    AccountDeleted,
    #[error("rate_limited")]
    RateLimited { retry_after_secs: u64 },
    #[error("other_account")]
    OtherAccount,
    #[error("wrong_key")]
    WrongKey,
    #[error("unexpected")]
    Unexpected,
}

impl From<ContinueError> for ContinueErrorFfi {
    fn from(e: ContinueError) -> Self {
        match e {
            ContinueError::SessionRefused => Self::SessionRefused,
            ContinueError::ContinueNotOffered => Self::ContinueNotOffered,
            ContinueError::ProductOff => Self::ProductOff,
            ContinueError::CallerNotProven => Self::CallerNotProven,
            ContinueError::AccountSuspended => Self::AccountSuspended,
            ContinueError::AccountDeleted => Self::AccountDeleted,
            ContinueError::RateLimited { retry_after_secs } => Self::RateLimited { retry_after_secs },
            ContinueError::OtherAccount => Self::OtherAccount,
            ContinueError::WrongKey => Self::WrongKey,
            ContinueError::Unexpected => Self::Unexpected,
        }
    }
}

#[uniffi::export]
impl ContinueErrorFfi {
    /// The snake_case code of the error (`session_refused`, `rate_limited`, …).
    pub fn code(&self) -> String {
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
        .to_owned()
    }
}

#[derive(uniffi::Record)]
pub struct NewSessionFfi {
    pub session_id: String,
    pub token: String,
    pub account_id: String,
    pub email: String,
}

impl From<NewSession> for NewSessionFfi {
    fn from(session: NewSession) -> Self {
        Self {
            session_id: session.session_id,
            token: session.token.as_str().to_owned(),
            account_id: session.account_id,
            email: session.email,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum HandOverStepFfi {
    Send {
        request: AuthHttpRequest,
    },
    Handed {
        session: NewSessionFfi,
    },
    Discard {
        token: String,
        end: AuthHttpRequest,
        error: ContinueErrorFfi,
    },
}

struct HandOverState {
    flow: HandOver,
    first: Option<AuthHttpRequest>,
}

/// Asks the server for the session of the new app, on the session of the holder. `invalid_input`
/// when the app, the device name or the account id is refused before anything is sent.
#[derive(uniffi::Object)]
pub struct HandOverFlow {
    inner: Mutex<HandOverState>,
}

#[uniffi::export]
impl HandOverFlow {
    #[uniffi::constructor]
    pub fn new(
        app: String,
        device_name: String,
        account_id: String,
        master_key: Arc<MasterKeyHandle>,
    ) -> Result<Arc<Self>, AuthFlowFfiError> {
        let master = own_copy(&master_key)?;
        let (flow, first) = HandOver::start(&app, &device_name, &account_id, master)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(HandOverState {
                flow,
                first: Some(out(first)),
            }),
        }))
    }

    /// The first request (once), on the holder's session.
    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let mut state = self.inner.lock().map_err(|_| wrong_state())?;
        state.first.take().ok_or_else(wrong_state)
    }

    /// The next request, a session handed over, or a session to discard with `end` and `token`.
    pub fn on_response(&self, response: AuthHttpResponse) -> Result<HandOverStepFfi, ContinueErrorFfi> {
        let mut state = self.inner.lock().map_err(|_| ContinueErrorFfi::Unexpected)?;
        match state.flow.on_response(into(response)) {
            Ok(HandOverStep::Send(request)) => Ok(HandOverStepFfi::Send { request: out(request) }),
            Ok(HandOverStep::Handed(session)) => Ok(HandOverStepFfi::Handed {
                session: session.into(),
            }),
            Ok(HandOverStep::Discard { token, end, error }) => Ok(HandOverStepFfi::Discard {
                token: token.as_str().to_owned(),
                end: out(end),
                error: error.into(),
            }),
            Err(e) => Err(e.into()),
        }
    }
}

#[derive(uniffi::Enum)]
pub enum TakeOverStepFfi {
    Send {
        request: AuthHttpRequest,
    },
    /// The key belongs to this account and the session is good. Store both now.
    SignedIn,
    /// Send `end` on the new session, whatever comes back, forget token and key, then show `error`.
    Failed {
        end: AuthHttpRequest,
        error: ContinueErrorFfi,
    },
}

enum TakeOverState {
    New {
        account_id: String,
        master: Arc<MasterKeyHandle>,
    },
    Running {
        flow: TakeOver,
    },
    Over,
}

/// Checks the new session against the account the person saw and proves the key on it.
#[derive(uniffi::Object)]
pub struct TakeOverFlow {
    state: Mutex<TakeOverState>,
}

#[uniffi::export]
impl TakeOverFlow {
    #[uniffi::constructor]
    pub fn new(account_id: String, master_key: Arc<MasterKeyHandle>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TakeOverState::New {
                account_id,
                master: master_key,
            }),
        })
    }

    /// The first request (once), on the new session: `GET /api/v1/auth/me`. `invalid_input` when
    /// the key handle was cleared.
    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let mut state = self.state.lock().map_err(|_| wrong_state())?;
        match std::mem::replace(&mut *state, TakeOverState::Over) {
            TakeOverState::New { account_id, master } => {
                let copied = match own_copy(&master) {
                    Ok(key) => key,
                    Err(e) => {
                        *state = TakeOverState::New { account_id, master };
                        return Err(e);
                    }
                };
                let (flow, first) = TakeOver::start(&account_id, copied);
                *state = TakeOverState::Running { flow };
                Ok(out(first))
            }
            other => {
                *state = other;
                Err(wrong_state())
            }
        }
    }

    /// The next request, that it is signed in, or that it failed and must be ended with `end`.
    pub fn on_response(&self, response: AuthHttpResponse) -> TakeOverStepFfi {
        let Ok(mut state) = self.state.lock() else {
            return TakeOverStepFfi::Failed {
                end: out(ca::end_request()),
                error: ContinueErrorFfi::Unexpected,
            };
        };
        let TakeOverState::Running { flow } = &mut *state else {
            return TakeOverStepFfi::Failed {
                end: out(ca::end_request()),
                error: ContinueErrorFfi::Unexpected,
            };
        };
        match flow.on_response(into(response)) {
            TakeOverStep::Send(request) => TakeOverStepFfi::Send { request: out(request) },
            TakeOverStep::SignedIn => TakeOverStepFfi::SignedIn,
            TakeOverStep::Failed { end, error } => TakeOverStepFfi::Failed {
                end: out(end),
                error: error.into(),
            },
        }
    }

    /// No answer came, or the person stopped: the request that ends the new session, or none when
    /// nothing is left to end.
    pub fn give_up(&self) -> Option<AuthHttpRequest> {
        let mut state = self.state.lock().ok()?;
        match &mut *state {
            TakeOverState::Running { flow } => flow.give_up().map(out),
            TakeOverState::New { .. } => {
                *state = TakeOverState::Over;
                Some(out(ca::end_request()))
            }
            TakeOverState::Over => None,
        }
    }
}
