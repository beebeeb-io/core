//! Account recovery with the recovery words (core `recovery_flow` over `AccountHttp`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use std::cell::RefCell;

use beebeeb_core::auth_flow::HttpRequest;
use beebeeb_core::recovery_flow::{PhraseRecovery, Recovered};
use beebeeb_core::signup_flow::SignupError;

use crate::flow::{check_breach, code_err, load_policy, send, su_err};
use crate::{AccountHttp, Result};

thread_local! {
    /// The recovery in progress: `recover_start`, `recover_finish` and `recover_verify` are free calls
    /// with no handle between them (hosts are single-threaded; the phrase proof lives here, zeroized).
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
/// Signed in on success (the transport holds the session); the caller unlocks with the phrase. For a
/// two-factor account the password is changed and the error is `second_factor_required`: go on with
/// [`recover_verify`]. It is `sign_in_required` (sign in normally) from an older server and on a
/// transport without [`AccountHttp::declares_capabilities`].
/// After a network error this can be called again; `recovery_expired` then means that the server had
/// finished: the new password may already hold.
pub async fn recover_finish<H: AccountHttp>(http: &H, new_password: &str) -> Result<()> {
    let mut flow = RECOVERY
        .with(|r| r.borrow_mut().take())
        .ok_or_else(|| su_err(SignupError::WrongState))?;
    let req = match recover_register(http, &mut flow, new_password).await {
        Ok(req) => req,
        Err(e) => {
            // A refused password (short, breached, mismatch) or a network error can be retried.
            let _ = flow.on_finalize_unanswered(None);
            RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
            return Err(e);
        }
    };
    let resp = match send(http, &req).await {
        Ok(resp) => resp,
        Err(e) => {
            let _ = flow.on_finalize_unanswered(None);
            RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
            return Err(e);
        }
    };
    match flow.on_finalize_response(&resp) {
        Ok(Recovered::SignedIn { session_token, .. }) => {
            http.set_session_token(Some(session_token.as_str()));
            Ok(())
        }
        Ok(Recovered::SecondFactor) if http.declares_capabilities() => {
            RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
            Err(code_err("second_factor_required"))
        }
        Ok(Recovered::SecondFactor | Recovered::SignInRequired) => Err(code_err("sign_in_required")),
        Err(e) => {
            // An ended flow answers `wrong_state` and holds nothing.
            RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
            Err(su_err(e))
        }
    }
}

/// Forgot password, step 3, after `second_factor_required`: a 6-digit authenticator or 8-digit backup
/// code. Signed in on success. After `wrong_code`, `rate_limited` or a network error the next code can
/// follow; `partial_token_expired` and `account_deleted` end the recovery (the new password holds).
pub async fn recover_verify<H: AccountHttp>(http: &H, code: &str) -> Result<()> {
    let mut flow = RECOVERY
        .with(|r| r.borrow_mut().take())
        .ok_or_else(|| su_err(SignupError::WrongState))?;
    let result = verify(http, &mut flow, code).await;
    if result.is_err() {
        RECOVERY.with(|r| *r.borrow_mut() = Some(flow));
    }
    result
}

async fn verify<H: AccountHttp>(http: &H, flow: &mut PhraseRecovery, code: &str) -> Result<()> {
    let req = flow.verify_request(code).map_err(su_err)?;
    let resp = send(http, &req).await?;
    match flow.on_verify_response(resp).map_err(su_err)? {
        Recovered::SignedIn { session_token, .. } => {
            http.set_session_token(Some(session_token.as_str()));
            Ok(())
        }
        Recovered::SecondFactor | Recovered::SignInRequired => Err(code_err("sign_in_required")),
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
