//! The account's plan state (task 07).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanState {
    pub plan: String,
    pub active: bool,
}

pub async fn plan_state<H: AccountHttp>(_http: &H) -> Result<PlanState> {
    todo!()
}
