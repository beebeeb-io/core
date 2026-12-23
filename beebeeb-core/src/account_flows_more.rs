//! Deleting the account, erasing all files, and the smaller account requests around them.
//!
//! * `POST /api/v1/auth/account/delete-{request,confirm,cancel,resend,check}` and `GET .../deletion`:
//!   the three-step delete. The mailed link proves the last two steps, also without a session.
//! * `GET`/`POST /api/v1/account/erase-request` and `POST .../cancel`: all files to the trash, for a
//!   person who lost the keys. The server mails a link first and then waits some days.
//! * `POST /api/v1/me/email/resend`, `DELETE /api/v1/account/devices/{id}`, `POST /api/v1/billing/cancel`.

use zeroize::Zeroizing;

use super::error::store_error;
use super::*;

const PATH_DELETE_RESEND: &str = "/api/v1/auth/account/delete-resend";
const PATH_DELETE_CHECK: &str = "/api/v1/auth/account/delete-check";
const PATH_DELETION: &str = "/api/v1/auth/account/deletion";
const PATH_ERASE_REQUEST: &str = "/api/v1/account/erase-request";
const PATH_ERASE_CANCEL: &str = "/api/v1/account/erase-request/cancel";
const PATH_EMAIL_RESEND: &str = "/api/v1/me/email/resend";
const PATH_DEVICES: &str = "/api/v1/account/devices";
const PATH_BILLING_CANCEL: &str = "/api/v1/billing/cancel";
/// Longest delete-link token accepted (the server mints a short random token).
const MAX_LINK_TOKEN_CHARS: usize = 256;

/// What a delete link is for.
#[derive(Clone, PartialEq, Eq)]
pub struct DeleteLink {
    /// Whether it still confirms or cancels.
    pub valid: bool,
    /// The server's word when it has one, else `scheduled` (the link cancels) or `requested` (it confirms).
    pub state: String,
    pub scheduled: bool,
    /// Whether a store goes on charging for the plan after the deletion.
    pub store_subscription_active: Option<bool>,
    /// The masked address of the account the link belongs to, which can be another one than is signed in.
    pub email_masked: Option<String>,
}

/// Where erasing all files stands. There is a request when `verified` or `cancellable`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EraseStatus {
    /// The files and folders there are now: the number the person types. `None` after a cancel.
    pub live_items: Option<u64>,
    /// The mailed link was opened, so the wait runs.
    pub verified: bool,
    /// RFC 3339, only once verified: from then on the files move to the trash.
    pub due_at: Option<String>,
    /// Until the files start to move.
    pub cancellable: bool,
}

/// A delete-link token: what follows `#t=` in the mailed link. The whole link may be
/// pasted; the token is taken from its fragment.
fn validate_link_token(input: &str) -> Result<Zeroizing<String>, AccountFlowError> {
    let input = input.trim();
    let token = input.rsplit_once("#t=").map_or(input, |(_, t)| t);
    let token = token.split('&').next().unwrap_or_default();
    if token.is_empty()
        || token.len() > MAX_LINK_TOKEN_CHARS
        || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AccountFlowError::LinkInvalid);
    }
    Ok(Zeroizing::new(token.to_string()))
}

/// The refusals of the requests that a mailed link proves, and of sending that link again.
fn link_error(resp: &ApiResponse) -> AccountFlowError {
    match resp.status {
        404 if resp.error_code() == Some("delete_not_scheduled") => AccountFlowError::DeleteNotScheduled,
        400 | 404 | 410 => AccountFlowError::LinkInvalid,
        _ => delete_error(resp),
    }
}

/// The refusals that every delete request shares.
fn delete_error(resp: &ApiResponse) -> AccountFlowError {
    if let Some(error) = store_error(resp) {
        return error;
    }
    match resp.error_code() {
        Some("delete_subscription_active") => AccountFlowError::DeleteSubscriptionActive,
        Some("delete_already_scheduled") => AccountFlowError::DeleteAlreadyScheduled,
        Some("delete_email_failed") => AccountFlowError::DeleteEmailFailed,
        _ => generic_error(resp),
    }
}

/// Delete-request errors: a missing second factor, a wrong code, a plan that renews through
/// a store (when the person may go on), then what every delete request shares.
pub(super) fn delete_request_error(resp: &ApiResponse, sent_code: bool) -> AccountFlowError {
    let code = resp.error_code().unwrap_or_default();
    match resp.status {
        403 if code == "second_factor_required" => AccountFlowError::SecondFactorRequired,
        409 if crate::api_error::store_renewal_unconfirmed(&resp.body) => AccountFlowError::StoreRenewalUnconfirmed,
        400 | 401 | 422 if sent_code && code != "unauthorized" => AccountFlowError::InvalidCode,
        _ => delete_error(resp),
    }
}

pub(super) fn deletion_requested(resp: &ApiResponse) -> Result<AccountOutcome, AccountFlowError> {
    Ok(AccountOutcome::DeletionRequested {
        link_expires_at: resp.str_field("link_expires_at")?.to_string(),
    })
}

fn deletion_scheduled(resp: &ApiResponse) -> Result<AccountOutcome, AccountFlowError> {
    Ok(AccountOutcome::DeletionScheduled {
        shred_after: resp.str_field("shred_after")?.to_string(),
        cancel_until: resp.text("cancel_until"),
        store_subscription_active: resp.bool_field("store_subscription_active"),
    })
}

fn delete_link(resp: &ApiResponse) -> Result<AccountOutcome, AccountFlowError> {
    let valid = resp.bool_field("valid").ok_or(AccountFlowError::Protocol)?;
    let scheduled = resp.bool_field("scheduled").unwrap_or(false);
    let known = if scheduled { "scheduled" } else { "requested" };
    Ok(AccountOutcome::DeleteLink(DeleteLink {
        valid,
        state: resp.text("state").unwrap_or_else(|| known.to_string()),
        scheduled,
        store_subscription_active: resp.bool_field("store_subscription_active"),
        email_masked: resp.text("email_masked"),
    }))
}

/// The request in an answer. `null` is no request; an answer without the field is not one of ours.
fn erase_status(resp: &ApiResponse) -> Result<EraseStatus, AccountFlowError> {
    let live_items = resp.body.get("live_items").and_then(Value::as_u64);
    let request = resp.body.get("request").ok_or(AccountFlowError::Protocol)?;
    if request.is_null() {
        return Ok(EraseStatus {
            live_items,
            ..EraseStatus::default()
        });
    }
    let flag = |name: &str| {
        request
            .get(name)
            .and_then(Value::as_bool)
            .ok_or(AccountFlowError::Protocol)
    };
    Ok(EraseStatus {
        // The answer to the request itself has only the number that was confirmed.
        live_items: live_items.or_else(|| request.get("item_count").and_then(Value::as_u64)),
        verified: flag("verified")?,
        due_at: request.get("due_at").and_then(Value::as_str).map(str::to_string),
        cancellable: flag("cancellable")?,
    })
}

fn erase_error(resp: &ApiResponse) -> AccountFlowError {
    let known = resp
        .error_code()
        .and_then(|code| ERASE_REFUSALS.iter().copied().find(|known| *known == code));
    match known {
        Some(code) => AccountFlowError::EraseRefused(code),
        None => generic_error(resp),
    }
}

impl AccountFlow {
    /// Delete step 2 (DW-A59): a step-up with the password, then
    /// `POST /auth/account/delete-request` with the second factor on a 2FA account (`code`:
    /// a 6-digit authenticator code or an 8-digit backup code). The server mails a
    /// single-use link; nothing is scheduled until that link is confirmed.
    pub fn delete_account(password: &str, code: Option<&str>) -> Result<Self, AccountFlowError> {
        Self::delete_account_with(password, code, false)
    }

    /// [`Self::delete_account`]; `store_renewal_known` says the person was told that their plan
    /// renews through a store and goes on (after [`AccountFlowError::StoreRenewalUnconfirmed`]).
    /// Other refusals can follow, such as a missing second factor: start again with the code
    /// and `store_renewal_known` still true.
    pub fn delete_account_with(
        password: &str,
        code: Option<&str>,
        store_renewal_known: bool,
    ) -> Result<Self, AccountFlowError> {
        if password.is_empty() {
            return Err(AccountFlowError::WrongPassword);
        }
        let code = code
            .filter(|c| !c.trim().is_empty())
            .map(validate_second_factor)
            .transpose()?;
        Ok(Self::with(Kind::DeleteAccount {
            password: Zeroizing::new(password.as_bytes().to_vec()),
            code,
            store_renewal_known,
        }))
    }

    /// Delete step 3: confirm with the mailed link's token. Schedules the deletion.
    pub fn delete_confirm(link_token: &str) -> Result<Self, AccountFlowError> {
        let token = validate_link_token(link_token)?;
        Ok(Self::single(
            ApiRequest::new(
                Method::Post,
                PATH_DELETE_CONFIRM,
                Some(json!({ "token": token.as_str() })),
            ),
            deletion_scheduled,
            link_error,
        ))
    }

    /// Undo a scheduled deletion with the same link token (DW-A81 / A82).
    pub fn delete_cancel(link_token: &str) -> Result<Self, AccountFlowError> {
        let token = validate_link_token(link_token)?;
        Ok(Self::single(
            ApiRequest::new(
                Method::Post,
                PATH_DELETE_CANCEL,
                Some(json!({ "token": token.as_str() })),
            ),
            |r| {
                if r.bool_field("cancelled") != Some(true) {
                    return Err(AccountFlowError::Protocol);
                }
                let not_restored = r
                    .body
                    .get("not_restored")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                Ok(AccountOutcome::DeletionCancelled { not_restored })
            },
            link_error,
        ))
    }

    /// Mail the link of the deletion that was asked for again; the link before it stops working. The
    /// end of the link stays the same. [`AccountFlowError::LinkInvalid`]: there is no open request.
    pub fn delete_resend() -> Self {
        Self::single(
            ApiRequest::new(Method::Post, PATH_DELETE_RESEND, None),
            deletion_requested,
            link_error,
        )
    }

    /// Where the deletion stands. An answer it does not know is an error, never "none".
    pub fn deletion_state() -> Self {
        Self::single(
            ApiRequest::new(Method::Get, PATH_DELETION, None),
            |r| match r.str_field("state")? {
                "none" => Ok(AccountOutcome::DeletionNone),
                "requested" => deletion_requested(r),
                "scheduled" => deletion_scheduled(r),
                _ => Err(AccountFlowError::Protocol),
            },
            generic_error,
        )
    }

    /// What a mailed link is for, without using it up. It works without a session.
    pub fn delete_link_info(link_token: &str) -> Result<Self, AccountFlowError> {
        let token = validate_link_token(link_token)?;
        Ok(Self::single(
            ApiRequest::new(
                Method::Post,
                PATH_DELETE_CHECK,
                Some(json!({ "token": token.as_str() })),
            ),
            delete_link,
            link_error,
        ))
    }

    /// Ask to erase all files: a step-up, then the number of items the person typed. The server mails
    /// a link; nothing happens before that is opened and the wait after it is over.
    pub fn erase_request(password: &str, confirm_count: u64) -> Result<Self, AccountFlowError> {
        Self::confirmed(
            password,
            ApiRequest::new(
                Method::Post,
                PATH_ERASE_REQUEST,
                Some(json!({ "confirm_count": confirm_count })),
            ),
            |r| match erase_status(r)? {
                status if status.verified || status.cancellable => Ok(AccountOutcome::EraseStatus(status)),
                _ => Err(AccountFlowError::Protocol),
            },
            erase_error,
        )
    }

    pub fn erase_status() -> Self {
        Self::single(
            ApiRequest::new(Method::Get, PATH_ERASE_REQUEST, None),
            |r| Ok(AccountOutcome::EraseStatus(erase_status(r)?)),
            generic_error,
        )
    }

    /// Take the erase request back, until the files start to move.
    pub fn erase_cancel() -> Self {
        Self::single(
            ApiRequest::new(Method::Post, PATH_ERASE_CANCEL, None),
            |r| match r.bool_field("cancelled") {
                Some(true) => Ok(AccountOutcome::EraseStatus(EraseStatus::default())),
                _ => Err(AccountFlowError::Protocol),
            },
            erase_error,
        )
    }

    /// Send the code of the email change that is waiting again; the code before it stops working.
    /// [`AccountFlowError::RateLimited`] without a time to wait: that was the last one, start again.
    pub fn resend_email_code() -> Self {
        Self::single(
            ApiRequest::new(Method::Post, PATH_EMAIL_RESEND, None),
            |r| {
                Ok(AccountOutcome::EmailChanged {
                    email: r.str_field("pending_email")?.to_string(),
                })
            },
            |r| match r.status {
                404 => AccountFlowError::NoEmailChange,
                _ => generic_error(r),
            },
        )
    }

    /// Sign a device out: every session on it ends. `device_id` is the `id` in the list of devices.
    pub fn revoke_device(device_id: &str) -> Result<Self, AccountFlowError> {
        if device_id.is_empty() || !device_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AccountFlowError::Protocol);
        }
        Ok(Self::single(
            ApiRequest::new(Method::Delete, format!("{PATH_DEVICES}/{device_id}"), None),
            |r| {
                let count = r.body.get("revoked").and_then(Value::as_u64).unwrap_or(1);
                Ok(AccountOutcome::Revoked {
                    count: u32::try_from(count).unwrap_or(u32::MAX),
                })
            },
            |r| match r.status {
                404 => AccountFlowError::DeviceNotFound,
                409 if r.error_code() == Some("current_device") => AccountFlowError::CurrentDevice,
                _ => generic_error(r),
            },
        ))
    }

    /// Cancel the plan that is paid on the web. It works on until `cancel_at`; a trial ends at once.
    pub fn cancel_subscription() -> Self {
        Self::single(
            ApiRequest::new(Method::Post, PATH_BILLING_CANCEL, None),
            |r| {
                Ok(AccountOutcome::SubscriptionCancelled {
                    cancel_at: r.text("cancel_at"),
                })
            },
            |r| {
                if let Some(error) = store_error(r) {
                    return error;
                }
                match (r.status, r.error_code()) {
                    (404, _) | (409, Some("no_subscription_to_cancel")) => AccountFlowError::NothingToCancel,
                    _ => generic_error(r),
                }
            },
        )
    }
}
