//! The account step for Swift (`beebeeb_account::plan_state::account_step`). Thin.
use beebeeb_account::plan_state::{self, AccountStep};

#[derive(uniffi::Enum)]
pub enum AccountStepAnswer {
    ConfirmEmail,
    /// `version` is what accepting the terms sends back.
    AcceptTerms {
        version: String,
    },
    UpdateNeeded,
    Unknown,
}

/// From the body of the signed-in `GET /api/v1/onboarding`; `None` when nothing has to come first.
#[uniffi::export]
pub fn account_step(document_json: String) -> Option<AccountStepAnswer> {
    plan_state::account_step(&document_json).map(|step| match step {
        AccountStep::ConfirmEmail => AccountStepAnswer::ConfirmEmail,
        AccountStep::AcceptTerms { version } => AccountStepAnswer::AcceptTerms { version },
        AccountStep::UpdateNeeded => AccountStepAnswer::UpdateNeeded,
        AccountStep::Unknown => AccountStepAnswer::Unknown,
    })
}
