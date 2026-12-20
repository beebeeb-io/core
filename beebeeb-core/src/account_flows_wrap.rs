//! The password copy's wire calls and the password change that carries a new copy.
//!
//! * `GET /api/v1/auth/password-wrap` -> `{ stored, password_counter, password_wrap? }` (the blob
//!   only within minutes of a password sign-in).
//! * `PUT` the same path `{ password_wrap, password_counter }` with `X-Confirm-Token` -> 204, or
//!   409 `password_wrap_stale` when the counter moved.
//! * [`AccountFlow::change_password_wrapped`]: the change-password flow whose finish body also
//!   holds `password_wrap` (sealed under the NEW password) and `sign_out_others`.

use zeroize::Zeroizing;

use super::*;
use crate::password_wrap::{self, PasswordWrap};

pub const PATH_PASSWORD_WRAP: &str = "/api/v1/auth/password-wrap";

/// What the server says about the stored copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordWrapState {
    /// Whether the server holds a copy.
    pub stored: bool,
    /// The count of password changes the copy is tied to.
    pub password_counter: i64,
    /// The blob, only when the server released it.
    pub password_wrap: Option<PasswordWrap>,
}

/// Why a `PUT` of the copy did not take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordWrapPutError {
    /// 409 `password_wrap_stale`: the password changed since the counter was read.
    Stale,
    Other(AccountFlowError),
}

/// `GET /api/v1/auth/password-wrap`.
pub fn password_wrap_get_request() -> ApiRequest {
    ApiRequest::new(Method::Get, PATH_PASSWORD_WRAP, None)
}

/// Reads the GET reply. A blob that is not a version-1 blob is a protocol error.
pub fn parse_password_wrap_response(resp: &ApiResponse) -> Result<PasswordWrapState, AccountFlowError> {
    if !resp.ok() {
        return Err(generic_error(resp));
    }
    let stored = resp
        .body
        .get("stored")
        .and_then(Value::as_bool)
        .ok_or(AccountFlowError::Protocol)?;
    let password_counter = resp
        .body
        .get("password_counter")
        .and_then(Value::as_i64)
        .ok_or(AccountFlowError::Protocol)?;
    let password_wrap = match resp.body.get("password_wrap") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let bytes = B64
                .decode(v.as_str().ok_or(AccountFlowError::Protocol)?)
                .map_err(|_| AccountFlowError::Protocol)?;
            Some(PasswordWrap::from_bytes(&bytes).map_err(|_| AccountFlowError::Protocol)?)
        }
    };
    Ok(PasswordWrapState {
        stored,
        password_counter,
        password_wrap,
    })
}

/// `PUT /api/v1/auth/password-wrap` spending a step-up `confirm_token` (the `X-Confirm-Token`).
pub fn password_wrap_put_request(wrap: &PasswordWrap, password_counter: i64, confirm_token: &str) -> ApiRequest {
    let mut request = ApiRequest::new(
        Method::Put,
        PATH_PASSWORD_WRAP,
        Some(json!({ "password_wrap": B64.encode(wrap.to_bytes()), "password_counter": password_counter })),
    );
    request.confirm_token = Some(Zeroizing::new(confirm_token.to_string()));
    request
}

/// Reads the PUT reply (204 is success).
pub fn parse_password_wrap_put(resp: &ApiResponse) -> Result<(), PasswordWrapPutError> {
    if resp.ok() {
        return Ok(());
    }
    if resp.status == 409 && resp.error_code() == Some("password_wrap_stale") {
        return Err(PasswordWrapPutError::Stale);
    }
    Err(PasswordWrapPutError::Other(generic_error(resp)))
}

/// The master key and account the finish leg seals under the new password.
pub(super) struct WrapPlan {
    master: MasterKey,
    account_id: String,
    sign_out_others: bool,
}

impl WrapPlan {
    /// Adds `password_wrap` (under `new`) and `sign_out_others` to the finish body. Runs only
    /// once the current password has passed its step-up, so a wrong one costs no Argon2id run and sends no copy.
    pub(super) fn add_to(&self, body: &mut Value, new: &[u8]) -> Result<(), AccountFlowError> {
        let new = std::str::from_utf8(new).map_err(|_| AccountFlowError::Protocol)?;
        let wrap = password_wrap::wrap_master_key(&self.master, new, &self.account_id)
            .map_err(|_| AccountFlowError::Protocol)?;
        body["password_wrap"] = json!(B64.encode(wrap.to_bytes()));
        body["sign_out_others"] = json!(self.sign_out_others);
        Ok(())
    }
}

impl AccountFlow {
    /// [`Self::change_password`] whose finish request also carries the master key sealed under
    /// the NEW password ([`password_wrap`], bound to `account_id`, the lowercase user id from
    /// `GET /auth/me`) and `sign_out_others`. The password gate is the same one.
    pub fn change_password_wrapped(
        current: &str,
        new: &str,
        master: &MasterKey,
        account_id: &str,
        sign_out_others: bool,
        policy: &SignupPolicy,
        breach: Option<&BreachCheck>,
    ) -> Result<Self, AccountFlowError> {
        if account_id.is_empty() {
            return Err(AccountFlowError::Protocol);
        }
        let binding = AccountBinding::from_master_key(master);
        let mut flow = Self::change_password(current, new, binding, policy, breach)?;
        if let Kind::ChangePassword { wrap, .. } = &mut flow.kind {
            *wrap = Some(WrapPlan {
                master: MasterKey::from_bytes(*master.to_bytes()),
                account_id: account_id.to_string(),
                sign_out_others,
            });
        }
        Ok(flow)
    }
}
