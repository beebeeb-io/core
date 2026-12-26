//! Keeping the vault equal with the account. The run makes the requests, the app only sends them.

use std::sync::Arc;

use beebeeb_otp::{self as otp, sync};
use beebeeb_records::{Answer, RecordsKey, Request};

use super::types::OtpError;
use super::vault::OtpVault;
use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse};
use crate::{MasterKeyHandle, SecretString};

#[uniffi::export]
impl OtpVault {
    pub fn sync_state(&self) -> OtpSyncState {
        self.inner.sync_state().into()
    }

    /// When `sync_state().user_id` is another account, ask the person first: everything of this phone goes there.
    pub fn sync_on(&self, user_id: String) -> Result<(), OtpError> {
        Ok(self.inner.sync_on(&user_id)?)
    }

    /// The codes stay on this phone and on the account.
    pub fn sync_off(&self) -> Result<(), OtpError> {
        Ok(self.inner.sync_off()?)
    }

    /// One run at a time: `SyncBusy` for a second one. `SyncOff` when sync is off or on for another account.
    pub fn sync_run(&self, user_id: String, master_key: Arc<MasterKeyHandle>) -> Result<Arc<OtpSyncRun>, OtpError> {
        let key = Arc::new(records_key(&master_key)?);
        let run = self.inner.sync_run(&user_id, key)?;
        Ok(Arc::new(OtpSyncRun { inner: run }))
    }

    /// The answer to `OtpSyncOutcome.EmptiedElsewhere`. True: the codes stay here and sync goes off.
    pub fn keep_after_emptied(&self, keep: bool) -> Result<(), OtpError> {
        Ok(self.inner.keep_after_emptied(keep)?)
    }

    /// The request that removes every code from the account. The token comes from the step-up. `SyncFirst`: this phone
    /// has not read the account to the end yet. Give `removed_from_account` the answer and the same `send_again`.
    pub fn remove_from_account_request(
        &self,
        confirm_token: SecretString,
        send_again: bool,
    ) -> Result<AuthHttpRequest, OtpError> {
        let token = confirm_token.into_zeroizing();
        Ok(request_out(self.inner.remove_from_account_request(&token, send_again)?))
    }

    /// `send_again` false: sync goes off and the codes stay here. True: everything on this phone is sent again with the
    /// next run. `SyncFirst`: another phone was first and nothing was removed; do a run and then the request again.
    pub fn removed_from_account(
        &self,
        master_key: Arc<MasterKeyHandle>,
        response: AuthHttpResponse,
        send_again: bool,
    ) -> Result<(), OtpError> {
        let key = records_key(&master_key)?;
        Ok(self
            .inner
            .removed_from_account(&key, &answer_in(response), send_again)?)
    }
}

/// One run. It may be dropped at any moment, for instance without internet: start a new one later.
#[derive(uniffi::Object)]
pub struct OtpSyncRun {
    inner: sync::OtpSyncRun,
}

#[uniffi::export]
impl OtpSyncRun {
    /// Nil the first time and after `Wait`, the answer to the request after `Send`.
    pub fn next(&self, response: Option<AuthHttpResponse>) -> OtpSyncStep {
        self.inner.next(response.map(answer_in)).into()
    }
}

#[derive(uniffi::Enum)]
pub enum OtpSyncStep {
    /// Send it with the session, then `next` with the answer.
    Send {
        request: AuthHttpRequest,
    },
    /// Wait this long, then `next` with nil.
    Wait {
        seconds: u32,
    },
    Done {
        report: OtpSyncReport,
    },
}

impl From<sync::OtpSyncStep> for OtpSyncStep {
    fn from(step: sync::OtpSyncStep) -> Self {
        match step {
            sync::OtpSyncStep::Send { request } => Self::Send {
                request: request_out(request),
            },
            sync::OtpSyncStep::Wait { seconds } => Self::Wait { seconds },
            sync::OtpSyncStep::Done { report } => Self::Done { report: report.into() },
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpSyncReport {
    pub outcome: OtpSyncOutcome,
    /// On this phone.
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    /// What the account took.
    pub sent: u32,
    /// What the account does not have yet.
    pub waiting: u32,
}

impl From<otp::OtpSyncReport> for OtpSyncReport {
    fn from(report: otp::OtpSyncReport) -> Self {
        Self {
            outcome: report.outcome.into(),
            added: report.added,
            changed: report.changed,
            removed: report.removed,
            sent: report.sent,
            waiting: report.waiting,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpSyncOutcome {
    UpToDate,
    ReadOnly {
        reason: String,
    },
    NotEnabled,
    /// Also when the account has a new key and this phone still holds the old one: signing in again gives it.
    SignedOut,
    /// Another phone removed the codes from the account: ask the person, then `keep_after_emptied`.
    EmptiedElsewhere,
    LimitReached,
    /// Not one record on the account opens with this key.
    KeyChanged,
    Trouble {
        code: String,
    },
}

impl From<otp::OtpSyncOutcome> for OtpSyncOutcome {
    fn from(outcome: otp::OtpSyncOutcome) -> Self {
        match outcome {
            otp::OtpSyncOutcome::UpToDate => Self::UpToDate,
            otp::OtpSyncOutcome::ReadOnly { reason } => Self::ReadOnly { reason },
            otp::OtpSyncOutcome::NotEnabled => Self::NotEnabled,
            otp::OtpSyncOutcome::SignedOut => Self::SignedOut,
            otp::OtpSyncOutcome::EmptiedElsewhere => Self::EmptiedElsewhere,
            otp::OtpSyncOutcome::LimitReached => Self::LimitReached,
            otp::OtpSyncOutcome::KeyChanged => Self::KeyChanged,
            otp::OtpSyncOutcome::Trouble { code } => Self::Trouble { code },
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpSyncState {
    pub on: bool,
    /// The account these codes last synced with; stays after `sync_off` and signing out.
    pub user_id: Option<String>,
    pub last_synced_ms: Option<i64>,
    pub waiting: u32,
    pub outcome: Option<OtpSyncOutcome>,
}

impl From<otp::OtpSyncState> for OtpSyncState {
    fn from(state: otp::OtpSyncState) -> Self {
        Self {
            on: state.on,
            user_id: state.user_id,
            last_synced_ms: state.last_synced_ms,
            waiting: state.waiting,
            outcome: state.outcome.map(Into::into),
        }
    }
}

/// A handle that was cleared gives no key.
fn records_key(master_key: &MasterKeyHandle) -> Result<RecordsKey, OtpError> {
    master_key
        .records_key(&otp::records_product())
        .map_err(|_| OtpError::Internal {
            detail: "no records key".into(),
        })
}

pub(super) fn request_out(request: Request) -> AuthHttpRequest {
    AuthHttpRequest {
        method: request.method.to_owned(),
        path: request.path,
        body_json: request.body_json,
        needs_session: true,
        confirm_token: request.confirm_token,
        capabilities: None,
        pilot_key: None,
    }
}

pub(super) fn answer_in(response: AuthHttpResponse) -> Answer {
    Answer {
        status: response.status,
        body_json: response.body_json,
        retry_after_secs: response.retry_after_secs,
    }
}
