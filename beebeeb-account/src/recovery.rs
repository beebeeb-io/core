//! Account recovery with the recovery words (core `recovery_flow` over `AccountHttp`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use std::cell::RefCell;

use beebeeb_core::auth_flow::HttpRequest;
use beebeeb_core::recovery_flow::{PhraseRecovery, Recovered};
use beebeeb_core::signup_flow::SignupError;

use crate::flow::{check_breach, code_err, load_policy, send, su_err};
use crate::{AccountHttp, Result};

thread_local! {
    /// The recovery in progress: `recover_start` and `recover_finish` are two free calls with no
    /// handle between them (hosts are single-threaded; the phrase proof lives here, zeroized).
    static RECOVERY: RefCell<Option<PhraseRecovery>> = const { RefCell::new(None) };
}

/// Forgot password, step 1: proves the phrase for `email`.
pub async fn recover_start<H: AccountHttp>(http: &H, email: &str, phrase: &str) -> Result<()> {
    RECOVERY.with(|r| r.borrow_mut().take());
    let policy = load_policy(http).await?;
    let (mut flow, req) = PhraseRecovery::start(policy, email, phrase).map_err(su_err)?;
    let resp = send(http, &req).await?;
    flow.on_start_response(&resp).map_err(su_err)?;
    RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
    Ok(())
}

/// Forgot password, step 2: sets the new password; the vault key is re-wrapped from the phrase.
/// Signed in on success (the transport holds the session); the caller unlocks with the phrase. A
/// two-factor account answers `sign_in_required`: the password is changed, sign in normally.
pub async fn recover_finish<H: AccountHttp>(http: &H, new_password: &str) -> Result<()> {
    let mut flow = RECOVERY
        .with(|r| r.borrow_mut().take())
        .ok_or_else(|| su_err(SignupError::WrongState))?;
    let req = match recover_register(http, &mut flow, new_password).await {
        Ok(req) => req,
        Err(e) => {
            // A refused password (short, breached, mismatch) or a network error can be retried.
            RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
            return Err(e);
        }
    };
    let resp = send(http, &req).await?;
    match flow.on_finalize_response(&resp).map_err(su_err)? {
        Recovered::SignedIn { session_token, .. } => {
            http.set_session_token(Some(session_token.as_str()));
            Ok(())
        }
        Recovered::SignInRequired => Err(code_err("sign_in_required")),
    }
}

async fn recover_register<H: AccountHttp>(http: &H, flow: &mut PhraseRecovery, password: &str) -> Result<HttpRequest> {
    let req = flow.breach_request(password);
    if let Some((status, body)) = check_breach(http, req).await {
        flow.on_breach_response(status, &body);
    }
    let req = flow.set_password(password, password).map_err(su_err)?;
    let resp = send(http, &req).await?;
    flow.on_register_response(&resp).map_err(su_err)
}
