//! The refusals of the account flows, as stable codes.

use super::{ApiResponse, Value};
use crate::api_error::managing_store;

/// Errors map to stable codes; the server body is never echoed (crypto review rule 9).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountFlowError {
    #[error("incorrect password")]
    WrongPassword,
    #[error("this account cannot confirm with OPAQUE yet")]
    OpaqueUnavailable,
    #[error("incorrect code")]
    InvalidCode,
    #[error("the password does not meet the policy")]
    WeakPassword,
    #[error("the new password is the same as the current one")]
    SamePassword,
    #[error("the password appears in a known breach")]
    PasswordBreached,
    #[error("the breach check for this password has not been answered")]
    BreachCheckMissing,
    #[error("the breach check is unavailable and the server does not allow skipping it")]
    BreachCheckBlocked,
    #[error("a name can't be empty")]
    NameEmpty,
    #[error("the name is too long")]
    NameTooLong,
    #[error("invalid email address")]
    InvalidEmail,
    #[error("this email is already in use")]
    EmailInUse,
    #[error("too many attempts")]
    RateLimited,
    #[error("not signed in")]
    Unauthorized,
    #[error("server error {0}")]
    Server(u16),
    #[error("unexpected server reply")]
    Protocol,
    #[error("the flow was resumed out of order")]
    OutOfOrder,
    #[error("an authenticator or backup code is required")]
    SecondFactorRequired,
    #[error("the link is invalid or expired")]
    LinkInvalid,
    #[error("the request needs a confirmation")]
    ConfirmationRequired,
    /// The plan renews through a store and deleting the account does not stop it. Tell the
    /// person; when they go on, start [`super::AccountFlow::delete_account_with`] with
    /// `store_renewal_known`: that gets past this refusal, but others can follow. Only when the
    /// server lets them go on.
    #[error("the plan renews through a store")]
    StoreRenewalUnconfirmed,
    /// Apple bills the plan and the server does not go on: it is cancelled in the App Store.
    #[error("the plan is managed by Apple")]
    ManagedByApple,
    /// Google Play bills the plan and the server does not go on: it is cancelled there.
    #[error("the plan is managed by Google Play")]
    ManagedByGoogle,
    /// A plan paid on the web is still active: cancel it first ([`super::AccountFlow::cancel_subscription`]).
    #[error("the account still has a subscription")]
    DeleteSubscriptionActive,
    #[error("the account is already scheduled for deletion")]
    DeleteAlreadyScheduled,
    /// The email with the link was not accepted: nothing was asked for or scheduled.
    #[error("the email with the link could not be sent")]
    DeleteEmailFailed,
    #[error("there is no scheduled deletion to cancel")]
    DeleteNotScheduled,
    /// There were too many tries: a right password or code is refused as well for now. Only when the
    /// server says so; otherwise a lock reads as [`Self::WrongPassword`].
    #[error("too many tries, the account takes no password for now")]
    PasswordLocked,
    #[error("there is no subscription to cancel")]
    NothingToCancel,
    /// The device to sign out is the one that asks: that is a sign-out, not a removal.
    #[error("this is the device that asks")]
    CurrentDevice,
    /// The account has no such device with a live session: it was signed out already.
    #[error("no signed-in device with this id")]
    DeviceNotFound,
    /// No email change waits for a code: start the change again.
    #[error("no email change is waiting for a code")]
    NoEmailChange,
    /// A refusal of the erase requests, with one of the codes in [`ERASE_REFUSALS`].
    #[error("erase request refused: {0}")]
    EraseRefused(&'static str),
}

/// The server's refusals of the erase requests that an app has its own words for: no files; not the
/// number of items there are now; a request whose email is still being sent; an email that was not
/// accepted (nothing is asked for); nothing to cancel; and files that are being moved already.
pub const ERASE_REFUSALS: [&str; 6] = [
    "nothing_to_erase",
    "count_mismatch",
    "erase_request_in_progress",
    "erase_notice_failed",
    "no_pending_erase_request",
    "erase_already_started",
];

impl AccountFlowError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongPassword => "wrong_password",
            Self::OpaqueUnavailable => "opaque_unavailable",
            Self::InvalidCode => "invalid_code",
            Self::WeakPassword => "weak_password",
            Self::SamePassword => "same_password",
            Self::PasswordBreached => "password_breached",
            Self::BreachCheckMissing => "breach_check_missing",
            Self::BreachCheckBlocked => "breach_check_blocked",
            Self::NameEmpty => "name_empty",
            Self::NameTooLong => "name_too_long",
            Self::InvalidEmail => "invalid_email",
            Self::EmailInUse => "email_in_use",
            Self::RateLimited => "rate_limited",
            Self::Unauthorized => "unauthorized",
            Self::Server(_) => "server_error",
            Self::Protocol => "protocol",
            Self::OutOfOrder => "out_of_order",
            Self::SecondFactorRequired => "second_factor_required",
            Self::LinkInvalid => "link_invalid",
            Self::ConfirmationRequired => "confirmation_required",
            Self::StoreRenewalUnconfirmed => "store_renewal_unconfirmed",
            Self::ManagedByApple => "managed_by_apple",
            Self::ManagedByGoogle => "managed_by_google",
            Self::DeleteSubscriptionActive => "delete_subscription_active",
            Self::DeleteAlreadyScheduled => "delete_already_scheduled",
            Self::DeleteEmailFailed => "delete_email_failed",
            Self::DeleteNotScheduled => "delete_not_scheduled",
            Self::PasswordLocked => "password_locked",
            Self::NothingToCancel => "nothing_to_cancel",
            Self::CurrentDevice => "current_device",
            Self::DeviceNotFound => "device_not_found",
            Self::NoEmailChange => "no_email_change",
            Self::EraseRefused(code) => code,
        }
    }
}

pub(crate) fn generic_error(resp: &ApiResponse) -> AccountFlowError {
    match resp.status {
        401 => AccountFlowError::Unauthorized,
        429 => AccountFlowError::RateLimited,
        s => AccountFlowError::Server(s),
    }
}

/// A plan that a store bills, when the server does not let the person go on.
pub(super) fn store_error(resp: &ApiResponse) -> Option<AccountFlowError> {
    Some(match managing_store(&resp.body)? {
        "apple" => AccountFlowError::ManagedByApple,
        _ => AccountFlowError::ManagedByGoogle,
    })
}

impl ApiResponse {
    /// A refusal because of too many tries with a password or code, on any request of a flow.
    pub(super) fn says_locked(&self) -> bool {
        !self.ok() && matches!(self.error_code(), Some("password_locked" | "account_locked"))
    }

    /// The seconds to wait that the body names, for a host that did not pass the `Retry-After` header.
    pub(super) fn wait_in_body(&self) -> Option<u64> {
        ["retry_after", "retry_after_secs"]
            .iter()
            .find_map(|field| self.body.get(*field).and_then(Value::as_u64))
    }
}
