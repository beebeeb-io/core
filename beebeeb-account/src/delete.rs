//! Account deletion: the emailed-link request and the direct delete, both gated by a step-up token.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountError, AccountHttp};

const DELETE_PATH: &str = "/v1/auth/account/delete-request";

/// What `delete-request` answered: a link went out to the account's address. Nothing is scheduled and
/// nothing is signed out until the person opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRequested {
    /// RFC 3339; when the emailed link stops working.
    pub link_expires_at: Option<String>,
}

/// Refusals an app turns into its own screen, read by the server's code.
const DELETE_REFUSALS: &[&str] = &[
    "second_factor_required",
    "invalid_totp_code",
    "managed_by_apple",
    "delete_subscription_active",
    "delete_request_rate_limited",
    "delete_already_scheduled",
    "delete_email_failed",
];

/// The known refusal code in `error` or `code` of the body; a store-billed subscription reads as
/// `managed_by_apple`.
fn refusal(body: &str) -> Option<&'static str> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let store = v.get("store_subscription_active").and_then(|b| b.as_bool()) == Some(true);
    let code = ["error", "code"]
        .iter()
        .filter_map(|k| v.get(*k).and_then(|c| c.as_str()))
        .find_map(|c| DELETE_REFUSALS.iter().find(|k| **k == c).copied())?;
    match code {
        "delete_subscription_active" if store => Some("managed_by_apple"),
        c => Some(c),
    }
}

/// True when a store-billed plan is the only thing in the way and the server says the person may go on:
/// it then takes the same request with `store_renewal_known`. A server that does not say so means no.
fn can_continue(code: &str, body: &str) -> bool {
    code == "managed_by_apple"
        && serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|v| v.get("can_continue").and_then(|b| b.as_bool()) == Some(true))
}

/// What goes with a delete request beside the step-up token. The default sends nothing extra.
#[derive(Clone, Copy, Default)]
pub struct DeleteOptions<'a> {
    /// The authenticator or backup code of an account with two-step sign-in.
    pub code: Option<&'a str>,
    /// The person was told that their plan renews through a store and that deleting the account does not
    /// stop it, and goes on. Set it only after a refusal with [`DeleteRefused::can_continue`].
    pub store_renewal_known: bool,
}

/// A delete request that did not go through.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct DeleteRefused {
    /// The refusal by the server's code, or the failure.
    pub error: AccountError,
    /// Only with `managed_by_apple`: the same request with [`DeleteOptions::store_renewal_known`] goes
    /// through. The step-up token of the refused request was not used and still works until it expires.
    pub can_continue: bool,
}

impl From<AccountError> for DeleteRefused {
    fn from(error: AccountError) -> Self {
        Self {
            error,
            can_continue: false,
        }
    }
}

impl From<DeleteRefused> for AccountError {
    fn from(refused: DeleteRefused) -> Self {
        refused.error
    }
}

fn body(options: DeleteOptions<'_>) -> String {
    let mut body = serde_json::Map::new();
    if let Some(c) = options.code.map(str::trim).filter(|c| !c.is_empty()) {
        body.insert("code".into(), c.into());
    }
    if options.store_renewal_known {
        body.insert("store_renewal_known".into(), true.into());
    }
    serde_json::Value::Object(body).to_string()
}

async fn post<H: AccountHttp>(http: &H, token: &str, options: DeleteOptions<'_>) -> Result<String, DeleteRefused> {
    if token.trim().is_empty() {
        return Err(AccountError::Auth("confirm_token_required".into()).into());
    }
    let (status, text) = http
        .request_with_headers("POST", DELETE_PATH, Some(body(options)), &[("X-Confirm-Token", token)])
        .await?;
    if (200..300).contains(&status) {
        return Ok(text);
    }
    Err(match refusal(&text) {
        Some(c) => DeleteRefused {
            error: AccountError::Auth(c.to_string()),
            can_continue: can_continue(c, &text),
        },
        None => AccountError::Http { status, body: text }.into(),
    })
}

/// Asks the server to email the delete link, with a fresh step-up token (single use) and, for an
/// account with two-step sign-in, its authenticator or backup code in `options`.
pub async fn request_delete<H: AccountHttp>(
    http: &H,
    step_up_token: &str,
    options: DeleteOptions<'_>,
) -> Result<DeleteRequested, DeleteRefused> {
    let text = post(http, step_up_token, options).await?;
    let link_expires_at = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("link_expires_at")?.as_str().map(str::to_string));
    Ok(DeleteRequested { link_expires_at })
}

/// Requests the deletion directly with the step-up token as the confirm token.
pub async fn delete_account<H: AccountHttp>(http: &H, step_up_token: &str) -> crate::Result<()> {
    Ok(delete_account_with(http, step_up_token, DeleteOptions::default()).await?)
}

/// [`delete_account`] with options.
pub async fn delete_account_with<H: AccountHttp>(
    http: &H,
    step_up_token: &str,
    options: DeleteOptions<'_>,
) -> Result<(), DeleteRefused> {
    post(http, step_up_token, options).await.map(|_| ())
}
