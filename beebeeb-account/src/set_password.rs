//! A new password from an emailed link (core `set_password_flow` over `AccountHttp`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use std::cell::RefCell;

use beebeeb_core::auth_flow::HttpRequest;
use beebeeb_core::set_password_flow::{SetPasswordDone, SetPasswordFlow};
use beebeeb_core::signup_flow::SignupError;

use crate::flow::{check_breach, code_err, load_policy, send, su_err};
use crate::{AccountHttp, Result};

thread_local! {
    /// The new password being set: `set_password_begin`, `set_password_finish` and
    /// `set_password_verify` are free calls with no handle between them (hosts are single-threaded;
    /// the link token and the password live here, zeroized).
    static SET_PASSWORD: RefCell<Option<SetPasswordFlow>> = const { RefCell::new(None) };
}

/// Step 1: takes the link's `token` and the account's `email` and loads the server's password rules.
pub async fn set_password_begin<H: AccountHttp>(http: &H, email: &str, token: &str) -> Result<()> {
    SET_PASSWORD.with(|r| r.borrow_mut().take());
    let policy = load_policy(http).await?;
    let flow = SetPasswordFlow::new(policy, email, token);
    SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
    Ok(())
}

/// Step 2: sets the new password. Signed in on success (the transport holds the session). For a
/// two-factor account the password is changed and the error is `second_factor_required`: go on with
/// [`set_password_verify`]. It is `sign_in_required` (sign in normally) from an older server and on a
/// transport without [`AccountHttp::declares_capabilities`].
/// After a network error this can be called again; `recovery_expired` then means that the server had
/// finished: the new password may already hold. A rate limit keeps the link usable: wait, then call
/// again. No master key takes part: the vault unlocks with the phrase or a sign-in on a device that
/// holds the key.
pub async fn set_password_finish<H: AccountHttp>(http: &H, new_password: &str) -> Result<()> {
    let mut flow = SET_PASSWORD
        .with(|r| r.borrow_mut().take())
        .ok_or_else(|| su_err(SignupError::WrongState))?;
    let req = match set_password_register(http, &mut flow, new_password).await {
        Ok(req) => req,
        Err(e) => {
            // A refused password (short, breached, mismatch), an expired link or a network error.
            let _ = flow.on_finalize_unanswered(None);
            SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
            return Err(e);
        }
    };
    let resp = match send(http, &req).await {
        Ok(resp) => resp,
        Err(e) => {
            let _ = flow.on_finalize_unanswered(None);
            SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
            return Err(e);
        }
    };
    match flow.on_finalize_response(&resp) {
        Ok(SetPasswordDone::SignedIn { session_token }) => {
            http.set_session_token(Some(session_token.as_str()));
            Ok(())
        }
        Ok(SetPasswordDone::SecondFactor) if http.declares_capabilities() => {
            SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
            Err(code_err("second_factor_required"))
        }
        Ok(SetPasswordDone::SecondFactor | SetPasswordDone::SignInRequired) => {
            Err(code_err("sign_in_required"))
        }
        Err(e) => {
            // An ended flow answers `wrong_state` and holds nothing.
            SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
            Err(su_err(e))
        }
    }
}

/// Step 3, after `second_factor_required`: a 6-digit authenticator or 8-digit backup code. Signed in on
/// success. After `wrong_code`, `rate_limited` or a network error the next code can follow;
/// `partial_token_expired` and `account_deleted` end the flow (the new password holds).
pub async fn set_password_verify<H: AccountHttp>(http: &H, code: &str) -> Result<()> {
    let mut flow = SET_PASSWORD
        .with(|r| r.borrow_mut().take())
        .ok_or_else(|| su_err(SignupError::WrongState))?;
    let result = verify(http, &mut flow, code).await;
    if result.is_err() {
        SET_PASSWORD.with(|r| *r.borrow_mut() = Some(flow));
    }
    result
}

/// Forget the flow (the person left the page); the token and the password are wiped.
pub fn set_password_abandon() {
    SET_PASSWORD.with(|r| r.borrow_mut().take());
}

async fn verify<H: AccountHttp>(http: &H, flow: &mut SetPasswordFlow, code: &str) -> Result<()> {
    let req = flow.verify_request(code).map_err(su_err)?;
    let resp = send(http, &req).await?;
    match flow.on_verify_response(resp).map_err(su_err)? {
        SetPasswordDone::SignedIn { session_token } => {
            http.set_session_token(Some(session_token.as_str()));
            Ok(())
        }
        SetPasswordDone::SecondFactor | SetPasswordDone::SignInRequired => Err(code_err("sign_in_required")),
    }
}

async fn set_password_register<H: AccountHttp>(
    http: &H,
    flow: &mut SetPasswordFlow,
    password: &str,
) -> Result<HttpRequest> {
    let req = flow.breach_request(password);
    if let Some((status, body)) = check_breach(http, req).await {
        flow.on_breach_response(status, &body);
    }
    let req = flow.set_password(password, password).map_err(su_err)?;
    let resp = send(http, &req).await?;
    flow.on_register_response(&resp).map_err(su_err)
}
