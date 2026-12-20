//! Step-up re-authentication (task 07).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};
use zeroize::Zeroizing;

/// Prove the password again; returns the step-up token.
pub async fn step_up<H: AccountHttp>(_http: &H, _password: &str) -> Result<Zeroizing<String>> {
    todo!()
}
