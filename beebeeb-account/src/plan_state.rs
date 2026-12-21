//! The account's plan state (`GET /v1/account/plan`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use serde::{Deserialize, Serialize};

use crate::{AccountError, AccountHttp, Result};

/// What the server says about the plan and who bills it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanState {
    pub plan: String,
    /// `apple`, `web` or `none`; anything else the server may add later reads as `none`.
    pub billing_source: String,
    pub apple_product_id: Option<String>,
    pub renews: bool,
    /// RFC 3339, Apple plans only.
    pub expires_at: Option<String>,
}

impl PlanState {
    /// Reads the server's JSON body; `None` when it has no `plan`.
    pub fn parse(body: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(body).ok()?;
        let plan = v.get("plan")?.as_str()?.to_string();
        let source = v
            .get("billing_source")
            .and_then(|s| s.as_str())
            .filter(|s| matches!(*s, "apple" | "web"))
            .unwrap_or("none");
        let apple = v.get("apple").filter(|_| source == "apple");
        let text = |k: &str| {
            apple
                .and_then(|a| a.get(k))
                .and_then(|s| s.as_str())
                .map(str::to_string)
        };
        Some(Self {
            plan,
            billing_source: source.to_string(),
            apple_product_id: text("product_id"),
            renews: apple
                .and_then(|a| a.get("renews"))
                .and_then(|b| b.as_bool())
                .unwrap_or(false),
            expires_at: text("expires_at"),
        })
    }
}

pub async fn plan_state<H: AccountHttp>(http: &H) -> Result<PlanState> {
    let (status, body) = http.request("GET", "/v1/account/plan", None).await?;
    if !(200..300).contains(&status) {
        return Err(AccountError::Http { status, body });
    }
    PlanState::parse(&body).ok_or_else(|| AccountError::Format("no plan".into()))
}
