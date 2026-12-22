//! The plan answer for Swift (`beebeeb_account::plan_state`). Thin: no rule lives here.
use beebeeb_account::plan_state;

#[derive(uniffi::Record)]
pub struct PlanAnswer {
    pub may_upload: bool,
    pub read_only: bool,
    pub needs_plan: bool,
    /// Ready to show; `None` when nothing is refused.
    pub reason: Option<String>,
    /// The entitled plan's name; only the subscription answer has one.
    pub plan_name: Option<String>,
}

/// From the bodies of `GET /api/v1/onboarding` (`document`) and `GET /api/v1/billing/subscription`;
/// pass what answered. `None` means neither says anything usable: keep the last answer.
#[uniffi::export]
pub fn plan_answer(document: Option<String>, subscription: Option<String>) -> Option<PlanAnswer> {
    plan_state::plan_answer(document.as_deref(), subscription.as_deref()).map(|a| PlanAnswer {
        may_upload: a.may_upload,
        read_only: a.read_only,
        needs_plan: a.needs_plan,
        reason: a.reason,
        plan_name: a.plan_name,
    })
}

/// The sentence for a plan refusal code (`ShareRefused { code }`); `None` for any other code.
#[uniffi::export]
pub fn plan_refusal(code: String) -> Option<String> {
    plan_state::plan_refusal(&code).map(str::to_owned)
}
