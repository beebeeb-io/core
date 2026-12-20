//! Account deletion: the emailed-link request and the direct delete, both gated by a step-up token.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountError, AccountHttp, Result};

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

fn body(code: Option<&str>) -> String {
    match code.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => serde_json::json!({ "code": c }).to_string(),
        None => "{}".to_string(),
    }
}

async fn post<H: AccountHttp>(http: &H, token: &str, code: Option<&str>) -> Result<String> {
    if token.trim().is_empty() {
        return Err(AccountError::Auth("confirm_token_required".into()));
    }
    let (status, text) = http
        .request_with_headers("POST", DELETE_PATH, Some(body(code)), &[("X-Confirm-Token", token)])
        .await?;
    if (200..300).contains(&status) {
        return Ok(text);
    }
    Err(match refusal(&text) {
        Some(c) => AccountError::Auth(c.to_string()),
        None => AccountError::Http { status, body: text },
    })
}

/// Asks the server to email the delete link, with a fresh step-up token (single use) and, for an
/// account with two-step sign-in, its authenticator or backup `code`.
pub async fn request_delete<H: AccountHttp>(
    http: &H,
    step_up_token: &str,
    code: Option<&str>,
) -> Result<DeleteRequested> {
    let text = post(http, step_up_token, code).await?;
    let link_expires_at = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("link_expires_at")?.as_str().map(str::to_string));
    Ok(DeleteRequested { link_expires_at })
}

/// Requests the deletion directly with the step-up token as the confirm token.
pub async fn delete_account<H: AccountHttp>(http: &H, step_up_token: &str) -> Result<()> {
    post(http, step_up_token, None).await.map(|_| ())
}
