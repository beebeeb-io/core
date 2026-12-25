//! The password copy of the master key and the key proof (`beebeeb_core::auth_flow::{key_copy,
//! key_proof_flow}`). Thin: requests and responses are converted, no rule lives here. The app sends
//! each request on its signed-in session.
use std::sync::{Arc, Mutex};

use beebeeb_core::auth_flow::{AuthFlowError, HttpRequest, key_copy, key_proof_flow};
use beebeeb_core::kdf::MasterKey;
use zeroize::Zeroizing;

use crate::MasterKeyHandle;
use crate::auth_flow::{AuthFlowFfiError, AuthHttpRequest, AuthHttpResponse, into, out};

fn wrong_state() -> AuthFlowFfiError {
    AuthFlowError::WrongState.into()
}

fn own_copy(handle: &MasterKeyHandle) -> Result<MasterKey, AuthFlowFfiError> {
    handle
        .with_key(|key| MasterKey::from_bytes(*key.to_bytes()))
        .map_err(|_| AuthFlowError::InvalidInput("master key").into())
}

/// Asks for the password copy, soon after a password sign-in. The answer goes to `password_wrap_open`.
#[uniffi::export]
pub fn password_wrap_request() -> AuthHttpRequest {
    out(key_copy::open_request())
}

/// The master key out of the password copy. None: the server has no copy, or does not release it
/// now. `password_wrap_unreadable`: the copy does not open with this password. Slow (one Argon2id
/// run) when there is a copy: call it off the main thread.
#[uniffi::export]
pub fn password_wrap_open(
    response: AuthHttpResponse,
    password: String,
    account_id: String,
) -> Result<Option<Arc<MasterKeyHandle>>, AuthFlowFfiError> {
    let password = Zeroizing::new(password);
    let master = key_copy::open(&into(response), &password, &account_id)?;
    Ok(master.map(MasterKeyHandle::new))
}

/// Stores a new password copy of the master key. Send `start()`, then what each `on_response` gives,
/// until it gives none: stored. An error ends the flow; a new try is a new object.
#[derive(uniffi::Object)]
pub struct PasswordWrapFlow {
    flow: Mutex<key_copy::StoreKeyCopy>,
    first: Mutex<Option<HttpRequest>>,
}

#[uniffi::export]
impl PasswordWrapFlow {
    #[uniffi::constructor]
    pub fn new(
        master_key: Arc<MasterKeyHandle>,
        password: String,
        account_id: String,
    ) -> Result<Arc<Self>, AuthFlowFfiError> {
        let password = Zeroizing::new(password);
        let (flow, first) = key_copy::StoreKeyCopy::start(own_copy(&master_key)?, &password, &account_id)?;
        Ok(Arc::new(Self {
            flow: Mutex::new(flow),
            first: Mutex::new(Some(first)),
        }))
    }

    /// The first request (once).
    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    /// The next request, or none: stored. The second and the third call are slow: call it off the
    /// main thread. `password_wrap_stale`: the password changed meanwhile, nothing was stored.
    pub fn on_response(&self, response: AuthHttpResponse) -> Result<Option<AuthHttpRequest>, AuthFlowFfiError> {
        let mut flow = self.flow.lock().map_err(|_| wrong_state())?;
        Ok(match flow.on_response(into(response))? {
            key_copy::StoreKeyCopyStep::Send(request) => Some(out(request)),
            key_copy::StoreKeyCopyStep::Stored => None,
        })
    }
}

#[derive(uniffi::Enum)]
pub enum KeyProofStepFfi {
    Send {
        request: AuthHttpRequest,
    },
    /// The session is proven.
    Proven,
}

enum ProofState {
    New(Arc<MasterKeyHandle>),
    Running(key_proof_flow::KeyProof),
    Over,
}

/// Proves to the server that this session holds the account's master key. An error ends the flow; a
/// new try is a new object.
#[derive(uniffi::Object)]
pub struct KeyProofFlow {
    state: Mutex<ProofState>,
}

#[uniffi::export]
impl KeyProofFlow {
    #[uniffi::constructor]
    pub fn new(master_key: Arc<MasterKeyHandle>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ProofState::New(master_key)),
        })
    }

    /// The first request (once). `invalid_input`: the key handle was cleared.
    pub fn start(&self) -> Result<AuthHttpRequest, AuthFlowFfiError> {
        let mut state = self.state.lock().map_err(|_| wrong_state())?;
        match std::mem::replace(&mut *state, ProofState::Over) {
            ProofState::New(handle) => {
                let (flow, request) = key_proof_flow::KeyProof::start(own_copy(&handle)?);
                *state = ProofState::Running(flow);
                Ok(out(request))
            }
            other => {
                *state = other;
                Err(wrong_state())
            }
        }
    }

    /// The next request, or that the session is proven. `phrase_not_accepted`: this is not the
    /// account's key. `key_binding_missing`: the server has no public key of the account.
    pub fn on_response(&self, response: AuthHttpResponse) -> Result<KeyProofStepFfi, AuthFlowFfiError> {
        let mut state = self.state.lock().map_err(|_| wrong_state())?;
        let ProofState::Running(flow) = &mut *state else {
            return Err(wrong_state());
        };
        Ok(match flow.on_response(into(response))? {
            key_proof_flow::KeyProofStep::Send(request) => KeyProofStepFfi::Send { request: out(request) },
            key_proof_flow::KeyProofStep::Proven => KeyProofStepFfi::Proven,
        })
    }
}
