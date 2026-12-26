//! The codes a person keeps in Beebeeb Pass, to see and copy. The run makes the requests, the app only sends them.

use std::sync::Arc;

use beebeeb_otp::pass;

use super::sync::{answer_in, request_out};
use super::types::OtpError;
use super::vault::OtpVault;
use crate::MasterKeyHandle;
use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse};

/// The slug of Pass, for its key.
const PASS: &str = "pass";

#[uniffi::export]
impl OtpVault {
    /// Reads the codes in Pass into `OtpSnapshot.from_pass`. What is here of another account goes first, and a run that
    /// was busy stores nothing any more.
    pub fn pass_run(&self, user_id: String, master_key: Arc<MasterKeyHandle>) -> Result<Arc<OtpPassRun>, OtpError> {
        // A handle that was cleared gives no key.
        let key = master_key.product_key(PASS).map_err(|_| OtpError::Internal {
            detail: "no pass key".into(),
        })?;
        let run = self.inner.pass_run(&user_id, key)?;
        Ok(Arc::new(OtpPassRun { inner: run }))
    }

    /// Takes the codes from Pass off this phone; they are still in Pass. After signing out, whatever the reason, and
    /// when the person does not want them here.
    pub fn forget_pass(&self) -> Result<(), OtpError> {
        Ok(self.inner.forget_pass()?)
    }
}

/// One run. It may be dropped at any moment, for instance without internet: start a new one later.
#[derive(uniffi::Object)]
pub struct OtpPassRun {
    inner: pass::OtpPassRun,
}

#[uniffi::export]
impl OtpPassRun {
    /// Nil the first time, then the answer to the request after `Send`.
    pub fn next(&self, response: Option<AuthHttpResponse>) -> OtpPassStep {
        self.inner.next(response.map(answer_in)).into()
    }
}

#[derive(uniffi::Enum)]
pub enum OtpPassStep {
    /// Send it with the session, then `next` with the answer.
    Send {
        request: AuthHttpRequest,
    },
    Done {
        outcome: OtpPassOutcome,
    },
}

impl From<pass::OtpPassStep> for OtpPassStep {
    fn from(step: pass::OtpPassStep) -> Self {
        match step {
            pass::OtpPassStep::Send { request } => Self::Send {
                request: request_out(request),
            },
            pass::OtpPassStep::Done { outcome } => Self::Done {
                outcome: outcome.into(),
            },
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpPassOutcome {
    UpToDate,
    SignedOut,
    /// Nothing is lost; run again later.
    Trouble {
        code: String,
    },
}

impl From<pass::OtpPassOutcome> for OtpPassOutcome {
    fn from(outcome: pass::OtpPassOutcome) -> Self {
        match outcome {
            pass::OtpPassOutcome::UpToDate => Self::UpToDate,
            pass::OtpPassOutcome::SignedOut => Self::SignedOut,
            pass::OtpPassOutcome::Trouble { code } => Self::Trouble { code },
        }
    }
}
