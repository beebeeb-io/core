//! Account deletion: the emailed-link request and the direct delete, both gated by a step-up token.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use beebeeb_core::api_error::ServerError;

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
    "managed_by_google",
    "delete_subscription_active",
    "delete_request_rate_limited",
    "delete_already_scheduled",
    "delete_email_failed",
];

/// The known refusal code in `error` or `code` of the body; a store-billed subscription without the
/// name of its store reads as `managed_by_apple`.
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

/// What goes with a delete request beside the step-up token. The default sends nothing extra.
#[derive(Clone, Copy, Default)]
pub struct DeleteOptions<'a> {
    /// The authenticator or backup code of an account with two-step sign-in.
    pub code: Option<&'a str>,
    /// The person was told that their plan renews through a store and that deleting the account does not
    /// stop it, and goes on. Set it only after a refusal with [`DeleteRefused::can_continue`],
    /// and keep it set when a later try adds the code.
    pub store_renewal_known: bool,
}

/// A delete request that did not go through.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct DeleteRefused {
    /// The refusal by the server's code, or the failure.
    pub error: AccountError,
    /// Only with `managed_by_apple` or `managed_by_google`: the same request with [`DeleteOptions::store_renewal_known`] gets
    /// past this refusal. Its step-up token was not used and still works until it expires. The server asks
    /// this first, so other refusals can follow (a missing second factor, a plan paid on the web, a
    /// deletion already scheduled, a link sent a moment ago): the try after such a one needs a new step-up
    /// and still `store_renewal_known`. False when the server does not say the person may go on.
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
    let refused = ServerError::parse_body(status, &text);
    if refused.is_store_renewal_unconfirmed() {
        let code = match refused.managing_store() {
            Some("google_play") => "managed_by_google",
            _ => "managed_by_apple",
        };
        return Err(DeleteRefused {
            error: AccountError::Auth(code.into()),
            can_continue: true,
        });
    }
    Err(match refusal(&text) {
        Some(c) => AccountError::Auth(c.to_string()).into(),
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
