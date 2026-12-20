//! Account recovery with the recovery words (task 06).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};

pub async fn recover_start<H: AccountHttp>(_http: &H, _email: &str, _words: &[String]) -> Result<()> {
    todo!()
}

pub async fn recover_finish<H: AccountHttp>(_http: &H, _new_password: &str) -> Result<()> {
    todo!()
}
