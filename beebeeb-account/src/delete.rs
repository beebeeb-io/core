//! Account deletion (task 07).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};

/// Answer of a delete request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRequested {
    pub confirm_token: Option<String>,
}

pub async fn request_delete<H: AccountHttp>(_http: &H, _step_up_token: &str) -> Result<DeleteRequested> {
    todo!()
}

pub async fn delete_account<H: AccountHttp>(_http: &H, _step_up_token: &str, _code: &str) -> Result<()> {
    todo!()
}
