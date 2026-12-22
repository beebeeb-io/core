//! The two-level lock (`beebeeb_api::flows::LockFlow`) of a host that keeps the key itself and
//! hands it over with `adopt_session`. It is the client's own lock, so core refuses what the
//! lock refuses, and every step that closes it drops the adopted session and key.

use std::sync::{Arc, MutexGuard};

use beebeeb_api::flows::{self, FlowError, LockFlow, StartFacts};
use beebeeb_client::Session;

use crate::services::{NativeClientHandle, ServiceError, map_client_error};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LockState {
    SignedOut,
    Open,
    ScreenLocked,
    VaultClosed,
}

impl From<flows::LockState> for LockState {
    fn from(state: flows::LockState) -> Self {
        match state {
            flows::LockState::SignedOut => Self::SignedOut,
            flows::LockState::Open => Self::Open,
            flows::LockState::ScreenLocked => Self::ScreenLocked,
            flows::LockState::VaultClosed => Self::VaultClosed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LockLevel {
    Screen,
    Vault,
}

#[derive(uniffi::Object)]
pub struct LockFlowHandle {
    root: Arc<NativeClientHandle>,
}

impl LockFlowHandle {
    /// Held over every step that drops the session, so an `adopt_session` is before or after it.
    fn session(&self) -> Result<MutexGuard<'_, Option<Arc<Session>>>, ServiceError> {
        self.root.session.lock().map_err(|_| ServiceError::unavailable())
    }

    fn flow<R>(&self, step: impl FnOnce(&mut LockFlow) -> R) -> Result<R, ServiceError> {
        self.root.client.with_lock_flow(step).map_err(map_client_error)
    }

    fn step(&self, step: impl FnOnce(&mut LockFlow) -> Result<(), FlowError>) -> Result<(), ServiceError> {
        self.flow(step)?.map_err(|_| ServiceError::InvalidInput)
    }
}

#[uniffi::export]
impl LockFlowHandle {
    /// Once, at app start, before `adopt_session`. `None` is "could not be read".
    #[uniffi::constructor]
    pub fn at_start(
        client: Arc<NativeClientHandle>,
        session_stored: bool,
        ask_password_at_start: Option<bool>,
        vault_closed: Option<bool>,
        app_lock: Option<bool>,
    ) -> Result<Arc<Self>, ServiceError> {
        client
            .client
            .start_lock(StartFacts {
                session_stored,
                ask_password_at_start,
                vault_closed,
                app_lock,
            })
            .map_err(map_client_error)?;
        Ok(Arc::new(Self { root: client }))
    }

    pub fn state(&self) -> LockState {
        self.root.client.lock_state().into()
    }

    pub fn lock(&self, level: LockLevel) -> Result<(), ServiceError> {
        let mut session = self.session()?;
        let level_of_flow = match level {
            LockLevel::Screen => flows::LockLevel::Screen,
            LockLevel::Vault => flows::LockLevel::Vault,
        };
        self.step(|flow| flow.lock(level_of_flow))?;
        if level == LockLevel::Vault {
            self.root.client.clear_authentication().map_err(map_client_error)?;
            *session = None;
        }
        Ok(())
    }

    pub fn lock_after_away(&self, app_lock: Option<bool>) -> Result<LockState, ServiceError> {
        self.flow(|flow| {
            flow.lock_after_away(app_lock);
            flow.state().into()
        })
    }

    pub fn platform_verified(&self) -> Result<(), ServiceError> {
        self.step(LockFlow::platform_verified)
    }

    pub fn password_checked(&self) -> Result<(), ServiceError> {
        self.step(LockFlow::password_checked)
    }

    /// The server ended the session: the key is dropped and the vault is closed.
    pub fn session_ended(&self) -> Result<(), ServiceError> {
        let mut session = self.session()?;
        self.root.client.clear_authentication().map_err(map_client_error)?;
        *session = None;
        Ok(())
    }

    /// Drops the session and the key from memory. Nothing is sent and nothing stored is touched.
    pub fn signed_out(&self) -> Result<(), ServiceError> {
        let mut session = self.session()?;
        self.root.client.sign_out_authentication().map_err(map_client_error)?;
        *session = None;
        Ok(())
    }
}
