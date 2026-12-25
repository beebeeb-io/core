//! UniFFI surface for core's account flows (desktop v2 B14). Thin: every rule lives in
//! `beebeeb_core::account_flows`. The host performs each HTTP step and feeds the reply
//! back; `confirm_token` goes straight into the `X-Confirm-Token` header.

use std::sync::{Arc, Mutex};

use beebeeb_core::account_flows::{self as af, AccountBinding, AccountFlow, HostSession};
use beebeeb_core::auth_flow::HttpResponse;
use beebeeb_core::signup_flow::SignupPolicy;
use zeroize::Zeroizing;

use crate::{BreachCheckHandle, MasterKeyHandle};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AccountFlowFfiError {
    /// `code` is the stable error code (`wrong_password`, `invalid_code`, ...).
    #[error("account flow failed: {code}")]
    Failed {
        code: String,
        /// How long to wait, with `rate_limited` and `password_locked`, when the server says so.
        retry_after_secs: Option<u64>,
        /// The store that bills the plan, `apple` or `google_play`, with `store_renewal_unconfirmed`,
        /// `managed_by_apple` and `managed_by_google`.
        store: Option<String>,
    },
}

impl From<af::AccountFlowError> for AccountFlowFfiError {
    fn from(e: af::AccountFlowError) -> Self {
        af::HostFailure::from(e).into()
    }
}

impl From<af::HostFailure> for AccountFlowFfiError {
    fn from(failure: af::HostFailure) -> Self {
        Self::Failed {
            code: failure.error.code().to_string(),
            retry_after_secs: failure.retry_after_secs,
            store: failure.store.map(str::to_string),
        }
    }
}

fn failed(code: &str) -> AccountFlowFfiError {
    AccountFlowFfiError::Failed {
        code: code.to_string(),
        retry_after_secs: None,
        store: None,
    }
}

/// `kind` says what came out and which of the fields count.
#[derive(uniffi::Record)]
pub struct AccountFlowOutcome {
    /// `done`, `password_changed`, `email_changed`, `totp_enrollment`, `backup_codes`, `revoked`,
    /// `deletion_none`, `deletion_requested`, `deletion_scheduled`, `deletion_cancelled`, `delete_link`,
    /// `erase_status` or `subscription_cancelled`.
    pub kind: String,
    pub session_token: Option<String>,
    pub email: Option<String>,
    pub totp_secret: Option<String>,
    pub otpauth_uri: Option<String>,
    pub backup_codes: Vec<String>,
    pub revoked: u32,
    pub shred_after: Option<String>,
    pub cancel_until: Option<String>,
    pub link_expires_at: Option<String>,
    pub not_restored: Vec<String>,
    /// `password_changed`: whether the other sessions ended. None: the server did not say.
    #[uniffi(default = None)]
    pub others_ended: Option<bool>,
    /// `delete_link`: whether the link still confirms or cancels.
    #[uniffi(default = None)]
    pub link_valid: Option<bool>,
    /// `delete_link`: `requested` (the link confirms) or `scheduled` (it cancels).
    #[uniffi(default = None)]
    pub link_state: Option<String>,
    /// `delete_link`: whether the deletion has a date.
    #[uniffi(default = None)]
    pub scheduled: Option<bool>,
    /// `delete_link`: the masked address of the account that the link belongs to.
    #[uniffi(default = None)]
    pub email_masked: Option<String>,
    /// `delete_link` and `deletion_scheduled`: whether a store goes on charging for the plan.
    #[uniffi(default = None)]
    pub store_subscription_active: Option<bool>,
    /// `erase_status`: how many files and folders there are.
    #[uniffi(default = None)]
    pub live_items: Option<u64>,
    /// `erase_status`: the mailed link was opened, so the wait runs.
    #[uniffi(default = None)]
    pub verified: Option<bool>,
    /// `erase_status`: when the files move to the trash, once verified.
    #[uniffi(default = None)]
    pub due_at: Option<String>,
    /// `erase_status`: whether the request can still be taken back.
    #[uniffi(default = None)]
    pub cancellable: Option<bool>,
    /// `subscription_cancelled`: until when the plan works. None: it ended at once.
    #[uniffi(default = None)]
    pub cancel_at: Option<String>,
}

#[derive(uniffi::Record)]
pub struct AccountFlowStep {
    pub done: bool,
    pub method: String,
    pub path: String,
    pub body_json: String,
    pub confirm_token: Option<String>,
    pub outcome: Option<AccountFlowOutcome>,
}

fn step(s: af::HostStep) -> AccountFlowStep {
    AccountFlowStep {
        done: s.done,
        method: s.method,
        path: s.path,
        body_json: s.body_json.to_string(),
        confirm_token: s.confirm_token.map(|t| t.to_string()),
        outcome: s.outcome.map(|o| AccountFlowOutcome {
            kind: o.kind,
            session_token: o.session_token.map(|t| t.to_string()),
            email: o.email,
            totp_secret: o.totp_secret.map(|t| t.to_string()),
            otpauth_uri: o.otpauth_uri.map(|t| t.to_string()),
            backup_codes: o.backup_codes.to_vec(),
            revoked: o.revoked,
            shred_after: o.shred_after,
            cancel_until: o.cancel_until,
            link_expires_at: o.link_expires_at,
            not_restored: o.not_restored,
            others_ended: o.others_ended,
            link_valid: o.link_valid,
            link_state: o.link_state,
            scheduled: o.scheduled,
            email_masked: o.email_masked,
            store_subscription_active: o.store_subscription_active,
            live_items: o.live_items,
            verified: o.verified,
            due_at: o.due_at,
            cancellable: o.cancellable,
            cancel_at: o.cancel_at,
        }),
    }
}

/// One account flow at a time. Drive it from ONE sequence.
#[derive(uniffi::Object)]
pub struct AccountFlowHandle {
    inner: Mutex<HostSession>,
}

impl AccountFlowHandle {
    fn begin(&self, flow: Result<AccountFlow, af::AccountFlowError>) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let mut s = self.inner.lock().map_err(|_| failed("poisoned"))?;
        Ok(step(s.begin(flow?)?))
    }
}

fn binding(recovery_check_b64: String, x25519_public_b64: String) -> AccountBinding {
    AccountBinding {
        recovery_check_b64,
        x25519_public_b64,
    }
}

fn policy(status: u16, body: &str) -> Result<SignupPolicy, AccountFlowFfiError> {
    SignupPolicy::from_response(&HttpResponse::from_text(status, body, None)).map_err(|_| failed("policy_unavailable"))
}

#[uniffi::export]
impl AccountFlowHandle {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HostSession::new()),
        })
    }

    /// `onboarding_status` / `onboarding_body` are the server's `GET /api/v1/onboarding` answer
    /// (its password policy); `breach_check` is a [`BreachCheckHandle`] made for `new_password`
    /// and answered, required when that policy declares a breach check (sign-up's gate).
    #[allow(clippy::too_many_arguments)]
    pub fn change_password(
        &self,
        current: String,
        new_password: String,
        recovery_check_b64: String,
        x25519_public_b64: String,
        onboarding_status: u16,
        onboarding_body: String,
        breach_check: Option<Arc<BreachCheckHandle>>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let current = Zeroizing::new(current);
        let new_password = Zeroizing::new(new_password);
        let policy = policy(onboarding_status, &onboarding_body)?;
        let check = breach_check.as_ref().map(|h| crate::lock_tolerant(&h.check));
        self.begin(AccountFlow::change_password(
            &current,
            &new_password,
            binding(recovery_check_b64, x25519_public_b64),
            &policy,
            check.as_deref(),
        ))
    }

    /// [`Self::change_password`] that also stores a new password copy of the master key, sealed under
    /// the new password for `account_id` (the user id of the signed-in account). A wrong current password
    /// sends no copy. The `resume` that gives the last request is slow, as opening the keys is.
    #[allow(clippy::too_many_arguments)]
    pub fn change_password_wrapped(
        &self,
        current: String,
        new_password: String,
        master_key: Arc<MasterKeyHandle>,
        account_id: String,
        sign_out_others: bool,
        onboarding_status: u16,
        onboarding_body: String,
        breach_check: Option<Arc<BreachCheckHandle>>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let current = Zeroizing::new(current);
        let new_password = Zeroizing::new(new_password);
        let policy = policy(onboarding_status, &onboarding_body)?;
        let check = breach_check.as_ref().map(|h| crate::lock_tolerant(&h.check));
        let flow = master_key
            .with_key(|key| {
                AccountFlow::change_password_wrapped(
                    &current,
                    &new_password,
                    key,
                    &account_id,
                    sign_out_others,
                    &policy,
                    check.as_deref(),
                )
            })
            .map_err(|_| af::AccountFlowError::OutOfOrder)?;
        self.begin(flow)
    }

    pub fn change_email(
        &self,
        new_email: String,
        password: String,
        recovery_check_b64: String,
        x25519_public_b64: String,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = Zeroizing::new(password);
        self.begin(AccountFlow::change_email(
            &new_email,
            &password,
            binding(recovery_check_b64, x25519_public_b64),
        ))
    }

    /// Sends the code of the waiting email change again; outcome `email_changed` with the new address.
    /// `rate_limited` without a time to wait: it was sent as often as allowed, start the change again.
    pub fn resend_email_code(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::resend_email_code()))
    }

    pub fn verify_email(&self, code: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let code = Zeroizing::new(code);
        self.begin(AccountFlow::verify_email(&code))
    }

    pub fn totp_setup(
        &self,
        password: Option<String>,
        current_code: Option<String>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = password.map(Zeroizing::new);
        let current_code = current_code.map(Zeroizing::new);
        self.begin(AccountFlow::totp_setup(
            password.as_deref().map(String::as_str),
            current_code.as_deref().map(String::as_str),
        ))
    }

    /// The setup stays in this handle until this succeeds or [`Self::abandon`]: call it again after a
    /// wrong code, a refusal or no answer.
    pub fn totp_confirm(&self, code: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let mut s = self.inner.lock().map_err(|_| failed("poisoned"))?;
        let code = Zeroizing::new(code);
        Ok(step(s.totp_confirm(&code)?))
    }

    pub fn totp_disable(&self, code: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let code = Zeroizing::new(code);
        self.begin(AccountFlow::totp_disable(&code))
    }

    pub fn revoke_session(&self, session_id: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(AccountFlow::revoke_session(&session_id))
    }

    pub fn revoke_other_sessions(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::revoke_other_sessions()))
    }

    /// Signs a device out: every session on it ends. `device_id` is the `id` in the list of devices.
    pub fn revoke_device(&self, device_id: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(AccountFlow::revoke_device(&device_id))
    }

    pub fn set_display_name(&self, name: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(AccountFlow::set_display_name(&name))
    }

    /// Turning it off takes the password (a step-up inside); turning it on ignores it.
    pub fn set_activity_logging(
        &self,
        on: bool,
        password: Option<String>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = password.map(Zeroizing::new);
        self.begin(AccountFlow::set_activity_logging(
            on,
            password.as_deref().map(String::as_str),
        ))
    }

    /// New backup codes with the current authenticator code; the authenticator stays.
    pub fn regenerate_backup_codes(&self, code: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let code = Zeroizing::new(code);
        self.begin(AccountFlow::regenerate_backup_codes(&code))
    }

    pub fn verify_password(&self, password: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = Zeroizing::new(password);
        self.begin(AccountFlow::verify_password(&password))
    }

    /// Delete step 2: step-up + the second factor on a 2FA account; the server mails a link.
    pub fn delete_account(
        &self,
        password: String,
        code: Option<String>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = Zeroizing::new(password);
        let code = code.map(Zeroizing::new);
        self.begin(AccountFlow::delete_account(
            &password,
            code.as_deref().map(String::as_str),
        ))
    }

    /// `delete_account` for a person who was told that their plan renews through a store and goes
    /// on, after the error code `store_renewal_unconfirmed` (its `store` says which one).
    /// This gets past that refusal; others can follow. When the code is asked for after it, call
    /// this again with the code: it does a new step-up.
    pub fn delete_account_knowing_store_renewal(
        &self,
        password: String,
        code: Option<String>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = Zeroizing::new(password);
        let code = code.map(Zeroizing::new);
        self.begin(AccountFlow::delete_account_with(
            &password,
            code.as_deref().map(String::as_str),
            true,
        ))
    }

    /// Delete step 3: the mailed link's token (or the whole link).
    pub fn delete_confirm(&self, link_token: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let link_token = Zeroizing::new(link_token);
        self.begin(AccountFlow::delete_confirm(&link_token))
    }

    /// Undo a scheduled deletion with the same link.
    pub fn delete_cancel(&self, link_token: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let link_token = Zeroizing::new(link_token);
        self.begin(AccountFlow::delete_cancel(&link_token))
    }

    /// Mails the link of the open deletion request again; the link before it stops working.
    pub fn delete_resend(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::delete_resend()))
    }

    /// Where the deletion stands: `deletion_none`, `deletion_requested` or `deletion_scheduled`. Any
    /// error means "not known", never "none".
    pub fn deletion_state(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::deletion_state()))
    }

    /// What a mailed link (or its token) is for, without using it up. Works without a session.
    pub fn delete_link_info(&self, link_token: String) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let link_token = Zeroizing::new(link_token);
        self.begin(AccountFlow::delete_link_info(&link_token))
    }

    /// Asks to erase all files, with the number of items the person typed. The server mails a link first.
    pub fn erase_request(&self, password: String, confirm_count: u64) -> Result<AccountFlowStep, AccountFlowFfiError> {
        let password = Zeroizing::new(password);
        self.begin(AccountFlow::erase_request(&password, confirm_count))
    }

    pub fn erase_status(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::erase_status()))
    }

    pub fn erase_cancel(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::erase_cancel()))
    }

    /// Cancels the plan that is paid on the web. A plan of a store is refused with the store's code.
    pub fn cancel_subscription(&self) -> Result<AccountFlowStep, AccountFlowFfiError> {
        self.begin(Ok(AccountFlow::cancel_subscription()))
    }

    /// The answer to the last request. `retry_after_secs` is its `Retry-After` header.
    #[uniffi::method(default(retry_after_secs = None))]
    pub fn resume(
        &self,
        status: u16,
        body_text: String,
        retry_after_secs: Option<u64>,
    ) -> Result<AccountFlowStep, AccountFlowFfiError> {
        // It can hold a session token or backup codes.
        let body_text = Zeroizing::new(body_text);
        let mut s = self.inner.lock().map_err(|_| failed("poisoned"))?;
        Ok(step(s.resume_after(status, &body_text, retry_after_secs)?))
    }

    pub fn abandon(&self) {
        if let Ok(mut s) = self.inner.lock() {
            s.abandon();
        }
    }
}
