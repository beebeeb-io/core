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

/// From the body of `GET /api/v1/onboarding` or `GET /api/v1/billing/subscription`. `None`
/// means the body says nothing usable: ask the other one, else keep the last answer.
#[uniffi::export]
pub fn plan_answer(body: String) -> Option<PlanAnswer> {
    plan_state::plan_answer(&body).map(|a| PlanAnswer {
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
