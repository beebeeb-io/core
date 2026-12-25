//! The account flows' host adapter for the bindings (UniFFI, WASM): a step in plain strings.

use zeroize::Zeroizing;

use super::{AccountFlow, AccountFlowError, AccountOutcome, ApiResponse, Step, TotpEnrollment, validate_code};
use crate::api_error::managing_store;

/// Serialize wiped strings as plain JSON strings (for WASM's `serde_wasm_bindgen`).
mod wiped {
    use serde::Serializer;
    use zeroize::Zeroizing;

    pub fn opt<S: Serializer>(v: &Option<Zeroizing<String>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(t) => s.serialize_some(t.as_str()),
            None => s.serialize_none(),
        }
    }

    pub fn string<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.as_str())
    }

    pub fn list<S: Serializer>(v: &Zeroizing<Vec<String>>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter())
    }
}

/// A step in strings, for UniFFI and WASM hosts that perform the HTTP call. Every field that can
/// carry a secret (the body, the confirm token, the outcome's session token, TOTP secret,
/// `otpauth` URI and backup codes) is wiped when the step is dropped; the copy a binding hands
/// across its boundary is the platform's. `confirm_token` must go straight into the
/// `X-Confirm-Token` header and nowhere else.
///
/// Limit: the flows build and parse JSON bodies with `serde_json::Value`, whose strings are not
/// wiped; `body_json` is wiped, the intermediate `Value` is not (`docs/agent-notes.md`).
#[derive(serde::Serialize)]
pub struct HostStep {
    pub done: bool,
    pub method: String,
    pub path: String,
    #[serde(serialize_with = "wiped::string")]
    pub body_json: Zeroizing<String>,
    #[serde(serialize_with = "wiped::opt")]
    pub confirm_token: Option<Zeroizing<String>>,
    pub outcome: Option<HostOutcome>,
}

/// A finished flow, flattened. `kind` is one of `done`, `password_changed`,
/// `email_changed`, `totp_enrollment`, `backup_codes`, `revoked`, `deletion_none`,
/// `deletion_requested`, `deletion_scheduled`, `deletion_cancelled`, `delete_link`, `erase_status`,
/// `subscription_cancelled`.
/// For `totp_enrollment` the backup codes stay in the [`HostSession`] until
/// [`HostSession::totp_confirm`] succeeds.
#[derive(serde::Serialize, Default)]
pub struct HostOutcome {
    pub kind: String,
    #[serde(serialize_with = "wiped::opt")]
    pub session_token: Option<Zeroizing<String>>,
    pub email: Option<String>,
    #[serde(serialize_with = "wiped::opt")]
    pub totp_secret: Option<Zeroizing<String>>,
    #[serde(serialize_with = "wiped::opt")]
    pub otpauth_uri: Option<Zeroizing<String>>,
    #[serde(serialize_with = "wiped::list")]
    pub backup_codes: Zeroizing<Vec<String>>,
    pub revoked: u32,
    pub shred_after: Option<String>,
    pub cancel_until: Option<String>,
    pub link_expires_at: Option<String>,
    pub not_restored: Vec<String>,
    /// With `password_changed`: whether the other sessions ended.
    pub others_ended: Option<bool>,
    /// The four of `delete_link`, with `store_subscription_active` also for `deletion_scheduled`.
    pub link_valid: Option<bool>,
    pub link_state: Option<String>,
    pub scheduled: Option<bool>,
    pub email_masked: Option<String>,
    pub store_subscription_active: Option<bool>,
    /// The four of `erase_status`.
    pub live_items: Option<u64>,
    pub verified: Option<bool>,
    pub due_at: Option<String>,
    pub cancellable: Option<bool>,
    /// With `subscription_cancelled`; none when it ended at once.
    pub cancel_at: Option<String>,
}

/// Why a step did not go on, with what the answer says beside the error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFailure {
    pub error: AccountFlowError,
    /// How long to wait, on a 429 and on a lock after too many tries. `None`: the server did not say.
    pub retry_after_secs: Option<u64>,
    /// The store that bills the plan (`apple`, `google_play`), when the refusal is about that.
    pub store: Option<&'static str>,
}

impl From<AccountFlowError> for HostFailure {
    fn from(error: AccountFlowError) -> Self {
        Self {
            error,
            retry_after_secs: None,
            store: None,
        }
    }
}

/// One flow at a time for a binding handle, plus the pending TOTP enrollment.
#[derive(Default)]
pub struct HostSession {
    flow: Option<AccountFlow>,
    enrollment: Option<TotpEnrollment>,
}

impl HostSession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the current flow (a pending enrollment survives) and return its first step.
    pub fn begin(&mut self, mut flow: AccountFlow) -> Result<HostStep, AccountFlowError> {
        self.end_flow();
        let step = flow.start();
        self.flow = Some(flow);
        self.convert(step)
    }

    /// Feed the reply to the last step.
    pub fn resume(&mut self, status: u16, body_text: &str) -> Result<HostStep, AccountFlowError> {
        self.resume_after(status, body_text, None)
            .map_err(|failure| failure.error)
    }

    /// [`Self::resume`] with the reply's `Retry-After` header, for a host that shows how long to wait.
    pub fn resume_after(
        &mut self,
        status: u16,
        body_text: &str,
        retry_after_secs: Option<u64>,
    ) -> Result<HostStep, HostFailure> {
        let flow = self.flow.as_mut().ok_or(AccountFlowError::OutOfOrder)?;
        let resp = ApiResponse::from_text(status, body_text);
        let wait = retry_after_secs.or_else(|| resp.wait_in_body());
        let store = managing_store(&resp.body);
        let step = flow.resume(resp);
        self.convert(step).map_err(|error| HostFailure {
            retry_after_secs: match error {
                AccountFlowError::RateLimited | AccountFlowError::PasswordLocked => wait,
                _ => None,
            },
            store: match error {
                AccountFlowError::StoreRenewalUnconfirmed
                | AccountFlowError::ManagedByApple
                | AccountFlowError::ManagedByGoogle => store,
                _ => None,
            },
            error,
        })
    }

    /// Confirm the pending TOTP enrollment with the first code. The enrollment stays until this
    /// succeeds or [`Self::abandon`]: after a wrong code, a refusal or no answer, call it again.
    pub fn totp_confirm(&mut self, code: &str) -> Result<HostStep, AccountFlowError> {
        validate_code(code, 6)?;
        self.end_flow();
        let enrollment = self.enrollment.take().ok_or(AccountFlowError::OutOfOrder)?;
        self.begin(AccountFlow::totp_confirm(enrollment, code)?)
    }

    /// Drop the flow and any pending enrollment (back, cancel, error exits).
    pub fn abandon(&mut self) {
        self.flow = None;
        self.enrollment = None;
    }

    /// Drop the flow; a TOTP enrollment that it did not confirm is pending again.
    fn end_flow(&mut self) {
        if let Some(enrollment) = self.flow.take().and_then(AccountFlow::into_enrollment) {
            self.enrollment = Some(enrollment);
        }
    }

    fn convert(&mut self, step: Result<Step, AccountFlowError>) -> Result<HostStep, AccountFlowError> {
        let step = match step {
            Ok(s) => s,
            Err(e) => {
                self.end_flow();
                return Err(e);
            }
        };
        Ok(match step {
            Step::Send(req) => HostStep {
                done: false,
                method: req.method.as_str().to_string(),
                path: req.path.clone(),
                body_json: Zeroizing::new(req.body_json()),
                confirm_token: req.confirm_token().map(|t| Zeroizing::new(t.to_owned())),
                outcome: None,
            },
            Step::Done(outcome) => {
                self.end_flow();
                let mut o = HostOutcome::default();
                match outcome {
                    AccountOutcome::Done => o.kind = "done".into(),
                    AccountOutcome::PasswordChanged {
                        session_token,
                        others_ended,
                    } => {
                        o.kind = "password_changed".into();
                        o.others_ended = others_ended;
                        o.session_token = Some(session_token);
                    }
                    AccountOutcome::EmailChanged { email } => {
                        o.kind = "email_changed".into();
                        o.email = Some(email);
                    }
                    AccountOutcome::TotpEnrollment(e) => {
                        o.kind = "totp_enrollment".into();
                        o.totp_secret = Some(Zeroizing::new(e.secret.to_string()));
                        o.otpauth_uri = Some(Zeroizing::new(e.otpauth_uri.to_string()));
                        self.enrollment = Some(e);
                    }
                    AccountOutcome::BackupCodes(codes) => {
                        o.kind = "backup_codes".into();
                        o.backup_codes = codes;
                    }
                    AccountOutcome::Revoked { count } => {
                        o.kind = "revoked".into();
                        o.revoked = count;
                    }
                    AccountOutcome::DeletionNone => o.kind = "deletion_none".into(),
                    AccountOutcome::DeletionRequested { link_expires_at } => {
                        o.kind = "deletion_requested".into();
                        o.link_expires_at = Some(link_expires_at);
                    }
                    AccountOutcome::DeletionScheduled {
                        shred_after,
                        cancel_until,
                        store_subscription_active,
                    } => {
                        o.kind = "deletion_scheduled".into();
                        o.shred_after = Some(shred_after);
                        o.cancel_until = cancel_until;
                        o.store_subscription_active = store_subscription_active;
                    }
                    AccountOutcome::DeletionCancelled { not_restored } => {
                        o.kind = "deletion_cancelled".into();
                        o.not_restored = not_restored;
                    }
                    AccountOutcome::DeleteLink(link) => {
                        o.kind = "delete_link".into();
                        o.link_valid = Some(link.valid);
                        o.link_state = Some(link.state);
                        o.scheduled = Some(link.scheduled);
                        o.store_subscription_active = link.store_subscription_active;
                        o.email_masked = link.email_masked;
                    }
                    AccountOutcome::EraseStatus(status) => {
                        o.kind = "erase_status".into();
                        o.live_items = status.live_items;
                        o.verified = Some(status.verified);
                        o.due_at = status.due_at;
                        o.cancellable = Some(status.cancellable);
                    }
                    AccountOutcome::SubscriptionCancelled { cancel_at } => {
                        o.kind = "subscription_cancelled".into();
                        o.cancel_at = cancel_at;
                    }
                }
                HostStep {
                    done: true,
                    method: String::new(),
                    path: String::new(),
                    body_json: Zeroizing::new(String::new()),
                    confirm_token: None,
                    outcome: Some(o),
                }
            }
        })
    }
}
