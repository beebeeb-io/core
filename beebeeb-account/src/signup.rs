//! Sign-up flow (task 06 fills the bodies).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::{AccountHttp, Result};
use beebeeb_core::kdf::MasterKey;
use zeroize::Zeroizing;

/// The created account.
pub struct Created {
    pub user_id: String,
    pub session_token: Zeroizing<String>,
    pub master_key: MasterKey,
}

/// Step-by-step sign-up state machine.
pub struct SignUp<H: AccountHttp> {
    _http: H,
}

impl<H: AccountHttp> SignUp<H> {
    pub fn new(_http: H) -> Self {
        todo!()
    }
    pub async fn start(&mut self, _email: &str) -> Result<()> {
        todo!()
    }
    pub async fn resend_code(&mut self) -> Result<()> {
        todo!()
    }
    pub async fn verify_email(&mut self, _code: &str) -> Result<()> {
        todo!()
    }
    pub async fn accept_terms(&mut self) -> Result<()> {
        todo!()
    }
    pub fn code_length(&self) -> usize {
        todo!()
    }
    pub fn min_length(&self) -> usize {
        todo!()
    }
    pub fn set_password(&mut self, _password: &str) -> Result<()> {
        todo!()
    }
    pub fn phrase(&self) -> Vec<String> {
        todo!()
    }
    pub fn challenge_positions(&self) -> Vec<usize> {
        todo!()
    }
    pub fn confirm_words(&mut self, _words: &[String]) -> Result<()> {
        todo!()
    }
    pub fn acknowledge_saved(&mut self) {
        todo!()
    }
    pub async fn finish(&mut self, _device_name: &str) -> Result<Created> {
        todo!()
    }
}

/// Create the account from an existing phrase and master key (was Pass `upgrade::create_account`).
pub async fn create_with_words<H: AccountHttp>(
    _http: &H,
    _email: &str,
    _password: &str,
    _email_code: &str,
    _phrase: &[String],
    _master_key: &MasterKey,
) -> Result<Created> {
    todo!()
}
