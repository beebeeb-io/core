//! The account's plan state (`GET /v1/account/plan`), what the account may do with it
//! ([`plan_answer`]) and which account step the server asks for ([`account_step`]).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// What the app may do with this account. The server enforces it either way; this says why.
/// No sentence names a price or a way to buy: the iOS builds sell nothing (App Review 3.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAnswer {
    pub may_upload: bool,
    pub read_only: bool,
    pub needs_plan: bool,
    /// Ready to show; `None` when nothing is refused.
    pub reason: Option<String>,
    /// The plan the account is entitled to; only the subscription answer names one.
    pub plan_name: Option<String>,
}

impl PlanAnswer {
    fn open() -> Self {
        Self {
            may_upload: true,
            read_only: false,
            needs_plan: false,
            reason: None,
            plan_name: None,
        }
    }

    fn needs_plan() -> Self {
        Self {
            may_upload: false,
            needs_plan: true,
            reason: Some(PAUSED.into()),
            ..Self::open()
        }
    }

    fn read_only(reason: String) -> Self {
        Self {
            may_upload: false,
            read_only: true,
            reason: Some(reason),
            ..Self::open()
        }
    }
}

const PAUSED: &str = "Uploads are paused on this account.";
const CANCELLED: &str =
    "This trial was cancelled, so uploads and backup are off. You can still browse and download your files.";

/// `document` is `GET /api/v1/onboarding` (signed in), `subscription` is
/// `GET /api/v1/billing/subscription`; pass what answered. The document decides what the account
/// may do (the subscription cannot tell a working allowance vault from one that needs a plan);
/// only the subscription names the plan. `None` means neither says anything usable: keep the last
/// answer, so a bad answer never locks anyone out or opens a read-only vault.
pub fn plan_answer(document: Option<&str>, subscription: Option<&str>) -> Option<PlanAnswer> {
    let parse = |body: Option<&str>| serde_json::from_str::<Value>(body?).ok();
    let plan = parse(subscription).as_ref().and_then(subscription_answer);
    match parse(document).as_ref().and_then(document_answer) {
        Some(answer) => Some(PlanAnswer {
            plan_name: plan.and_then(|plan| plan.plan_name),
            ..answer
        }),
        None => plan,
    }
}

fn document_answer(v: &Value) -> Option<PlanAnswer> {
    if v["schema"].as_u64() != Some(1) || v["stage"] != "account" {
        return None;
    }
    let account = &v["account"];
    let capabilities = &account["capabilities"];
    if !["download", "upload", "share", "delete"]
        .iter()
        .any(|name| capabilities[*name]["allowed"].is_boolean())
    {
        return None;
    }
    let upload = &capabilities["upload"];
    if upload["allowed"] == true {
        return Some(PlanAnswer::open());
    }
    let deletion = account["lifecycle"]["data_deletion_at"].as_str();
    Some(match upload["reason"].as_str() {
        Some("plan_required" | "email_unverified") => PlanAnswer::needs_plan(),
        Some("trial_cancelled_read_only") => PlanAnswer::read_only(CANCELLED.into()),
        Some("trial_ended") => {
            // Only explicit evidence keeps the files; unknown stays the read-only sentence.
            let storage = &account["storage"];
            PlanAnswer::read_only(if storage["over_allowance"] == false && deletion.is_none() {
                let allowance = storage["allowance_bytes"].as_u64().map(|b| format!("{} ", size(b)));
                format!(
                    "Your trial ended. Your files are kept, within your {}allowance.",
                    allowance.unwrap_or_default()
                )
            } else {
                v["copy"]["trial_ended_over_allowance"]
                    .as_str()
                    .and_then(no_purchase_copy)
                    .unwrap_or_else(|| match day(deletion) {
                        Some(d) => format!(
                            "Your trial ended. Files above your allowance are read-only and will be deleted on {d} \
                             unless you free up space."
                        ),
                        None => "Your trial ended. Files above your allowance are read-only.".into(),
                    })
            })
        }
        Some("account_lapsed") => lapsed(deletion),
        // Frozen, billing read-only or suspended: nothing about a trial.
        _ => PlanAnswer::read_only("Your vault is read-only.".into()),
    })
}

fn subscription_answer(v: &Value) -> Option<PlanAnswer> {
    if v.get("plan").is_none() && v.get("account_state").is_none() {
        return None;
    }
    let answer = match v["account_state"].as_str() {
        Some("needs_plan") => PlanAnswer::needs_plan(),
        Some("lapsed") => lapsed(v["data_deletion_at"].as_str()),
        // A never-paid trial cancelled early keeps `ok`; this field is the server's signal.
        _ if v["uploads_blocked_at"].as_str().is_some_and(|s| !s.is_empty()) => PlanAnswer::read_only(CANCELLED.into()),
        _ => PlanAnswer::open(),
    };
    Some(PlanAnswer {
        plan_name: Some(plan_name(v)),
        ..answer
    })
}

fn lapsed(deletion: Option<&str>) -> PlanAnswer {
    PlanAnswer::read_only(match day(deletion) {
        Some(d) => format!("Your trial has ended. Your vault is read-only and will be deleted on {d}."),
        None => "Your trial has ended. Your vault is read-only.".into(),
    })
}

/// The name of the plan the account is entitled to, not the one on the row: a cancelled
/// subscription keeps its old `plan`.
fn plan_name(v: &Value) -> String {
    let slug = v["effective_plan"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let status = v["status"].as_str().unwrap_or_default().to_lowercase();
            if status == "cancelled" || status == "canceled" {
                "free"
            } else {
                v["plan"].as_str().unwrap_or("free")
            }
        });
    match slug.to_lowercase().as_str() {
        "none" => "No plan",
        "free" => "Free",
        "starter" => "Starter",
        "basic" | "personal" => "Basic",
        "pro" => "Pro",
        "business" | "data_hoarder" => "Business",
        "team" => "Team",
        _ => slug,
    }
    .to_string()
}

/// The sentence for a refusal code (`share_flow::SHARE_REFUSAL_CODES`); `None` for any other.
pub fn plan_refusal(code: &str) -> Option<&'static str> {
    Some(match code {
        "plan_required" => PAUSED,
        "account_lapsed" => {
            "Your trial has ended, so your vault is read-only: uploads and backup are off. You can still browse \
             and download your files."
        }
        "trial_cancelled_read_only" => CANCELLED,
        "trial_ended" => {
            "Your trial has ended, so files above your allowance are read-only: uploads and backup are off. You \
             can still browse, download and delete your files."
        }
        "trial_sharing_unavailable" => "Sharing is not available during a trial. Your files stay private.",
        "trial_share_limit_reached" => "A trial can hold 5 active share links. Revoke one to create another.",
        _ => return None,
    })
}

/// A server sentence, or nothing when it speaks of buying. The server writes one sentence per
/// account state, not per client.
fn no_purchase_copy(sentence: &str) -> Option<String> {
    const BUYING: [&str; 15] = [
        "subscri",
        "upgrade",
        "buy",
        "purchase",
        "checkout",
        "price",
        "pricing",
        "€",
        "$",
        "per month",
        "per year",
        "plan",
        "start a",
        "start your",
        "pay now",
    ];
    let s = sentence.replace("subscribe or free up space", "free up space");
    let low = s.to_lowercase();
    (!s.is_empty() && !BUYING.iter().any(|w| low.contains(w))).then_some(s)
}

/// "6 Oct 2026" from an RFC 3339 time, by its own calendar day.
fn day(iso: Option<&str>) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = iso?.get(..10)?.split('-');
    let year: u16 = parts.next()?.parse().ok()?;
    let month: usize = parts.next()?.parse().ok()?;
    let day: u8 = parts.next()?.parse().ok()?;
    Some(format!("{day} {} {year}", MONTHS.get(month.checked_sub(1)?)?))
}

/// Decimal units, as the server counts: "2 GB" is 2 000 000 000.
fn size(bytes: u64) -> String {
    let (unit, name) = match bytes {
        1_000_000_000_000.. => (1e12, "TB"),
        1_000_000_000.. => (1e9, "GB"),
        _ => (1e6, "MB"),
    };
    format!("{} {name}", (bytes as f64 / unit * 10.0).round() / 10.0)
}

/// The step a signed-in account must take before the files show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStep {
    ConfirmEmail,
    /// `version` is what accepting the terms sends back.
    AcceptTerms {
        version: String,
    },
    UpdateNeeded,
    /// A required step this build cannot do, or one the server holds blocked.
    Unknown,
}

/// Reads the signed-in `GET /api/v1/onboarding`; `None` when nothing has to come first.
pub fn account_step(document: &str) -> Option<AccountStep> {
    let v: Value = serde_json::from_str(document).ok()?;
    match v["schema"].as_u64()? {
        0 => return None,
        1 => {}
        _ => return Some(AccountStep::UpdateNeeded),
    }
    if v["stage"] != "account" || !v["account"].is_object() {
        return None;
    }
    if v["client"]["status"] == "update_required" {
        return Some(AccountStep::UpdateNeeded);
    }
    let mut next = None;
    for step in v["steps"].as_array()? {
        let Some(id) = step["id"].as_str() else { continue };
        let status = step["status"].as_str().unwrap_or_default();
        // A plan step is no screen in front of the files: `plan_answer` says why uploads are paused.
        if id == "done" || status == "done" || matches!(id, "choose_plan" | "start_trial" | "subscribe") {
            continue;
        }
        // An unknown status reads as blocked; a step that does not say it is optional is required.
        if !matches!(id, "verify_email" | "accept_terms") || !matches!(status, "todo" | "in_progress") {
            if step["required"] != false {
                return Some(AccountStep::Unknown);
            }
            continue;
        }
        next = next.or(Some(step));
    }
    let step = next.filter(|step| v["blocking"] == true && step["required"] != false)?;
    Some(if step["id"] == "verify_email" {
        AccountStep::ConfirmEmail
    } else {
        match step["params"]["version"].as_str() {
            Some(version) => AccountStep::AcceptTerms {
                version: version.into(),
            },
            None => AccountStep::Unknown,
        }
    })
}
