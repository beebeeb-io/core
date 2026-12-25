//! Setting a new password from a link sent by email, sans-IO like [`crate::signup_flow`] and
//! [`crate::recovery_flow`]: no phrase and no master key take part. The link carries a token the
//! server checks; only the OPAQUE password file changes, and every session of the account ends.
//!
//! ```text
//! SetPasswordFlow::new(policy, email, token)
//! set_password(pw, pw2)                 POST /api/v1/auth/set-password-opaque-register {token, client_message}
//!   on_register_response ◄── {server_message}
//!                                       POST /api/v1/auth/set-password-finish
//!                                            {token, opaque_registration}
//!   on_finalize_response ◄── {session_token} → SetPasswordDone::SignedIn
//!                        ◄── {requires_2fa, partial_token} → SetPasswordDone::SecondFactor
//!                        ◄── {requires_2fa} or 409 password_set_sign_in_required → SetPasswordDone::SignInRequired
//! verify_request(code)                  POST /api/v1/auth/2fa/verify {partial_token, code}
//!   on_verify_response ◄── {session_token} → SetPasswordDone::SignedIn
//! ```
//!
//! The finish request declares [`CAPABILITY_RESET_2FA`]: without that header the server answers an
//! account with two-factor on with the 409, and the person signs in anew.
//!
//! The token and the password are [`Zeroizing`]. The token stays usable after a rate limit (429):
//! the server refuses before it uses the token, so [`SetPasswordFlow::set_password`] can be called
//! again once the wait is over.
use std::fmt;

use base64::Engine;
use serde_json::json;
use zeroize::Zeroizing;

use crate::auth_flow::sign_in::PendingSecondFactor;
use crate::auth_flow::{AuthFlowError, CAPABILITY_RESET_2FA, HttpRequest, HttpResponse, RequestAuth, b64, b64_decode};
use crate::onboarding::{BreachVerdict, PasswordEvaluation};
use crate::opaque_protocol;
use crate::signup_flow::{BreachSlot, SignupError, SignupPolicy, evaluate};

pub const SET_PASSWORD_REGISTER_PATH: &str = "/api/v1/auth/set-password-opaque-register";
pub const SET_PASSWORD_FINISH_PATH: &str = "/api/v1/auth/set-password-finish";

/// What came of the new password. No master key: the password alone does not open the vault, so the
/// person unlocks with the phrase or signs in on a device that holds the key.
pub enum SetPasswordDone {
    /// Signed in with the new password: the session for the caller to store.
    SignedIn { session_token: Zeroizing<String> },
    /// The password was changed and two-factor is on: [`SetPasswordFlow::verify_request`] comes next.
    SecondFactor,
    /// The password was changed, and the server wants a normal sign-in next (an older server, or a
    /// request that went without its capability).
    SignInRequired,
}

impl fmt::Debug for SetPasswordDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SignedIn { .. } => "SetPasswordDone::SignedIn",
            Self::SecondFactor => "SetPasswordDone::SecondFactor",
            Self::SignInRequired => "SetPasswordDone::SignInRequired",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Ready,
    AwaitRegister,
    AwaitFinalize,
    AwaitSecondFactor,
    Done,
}

pub struct SetPasswordFlow {
    policy: SignupPolicy,
    email: String,
    token: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
    client_state: Option<Zeroizing<Vec<u8>>>,
    second_factor: Option<PendingSecondFactor>,
    breach: BreachSlot,
    stage: Stage,
}

impl fmt::Debug for SetPasswordFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetPasswordFlow")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl SetPasswordFlow {
    /// One link: its token and the account's email (for the second-factor step).
    pub fn new(policy: SignupPolicy, email: &str, token: &str) -> Self {
        Self {
            policy,
            email: email.trim().to_lowercase(),
            token: Some(Zeroizing::new(token.to_owned())),
            password: None,
            client_state: None,
            second_factor: None,
            breach: BreachSlot::default(),
            stage: Stage::Ready,
        }
    }

    pub fn evaluate(&self, password: &str) -> PasswordEvaluation {
        evaluate(&self.policy, password)
    }

    pub fn breach_request(&mut self, password: &str) -> Option<HttpRequest> {
        self.breach.request(&self.policy, password)
    }

    pub fn on_breach_response(&mut self, status: Option<u16>, body: &str) -> Option<BreachVerdict> {
        self.breach.record(&self.policy, status, body)
    }

    /// The same length and breach rules as sign-up, then the OPAQUE re-registration.
    pub fn set_password(&mut self, password: &str, confirmation: &str) -> Result<HttpRequest, SignupError> {
        if self.stage != Stage::Ready {
            return Err(SignupError::WrongState);
        }
        crate::signup_flow::check_typed_password(&self.policy, self.breach.get(), password, confirmation)?;
        let token = self.token.as_ref().ok_or(SignupError::WrongState)?;
        let start = opaque_protocol::client_registration_start(password.as_bytes())
            .map_err(|_| SignupError::Protocol("opaque start"))?;
        let req = HttpRequest::post(
            SET_PASSWORD_REGISTER_PATH,
            json!({ "token": token.as_str(), "client_message": b64().encode(&start.message) }),
            RequestAuth::None,
        );
        self.password = Some(Zeroizing::new(password.to_owned()));
        self.client_state = Some(Zeroizing::new(start.state));
        self.stage = Stage::AwaitRegister;
        Ok(req)
    }

    fn token_refused(&mut self, resp: &HttpResponse) -> SignupError {
        self.password = None;
        self.client_state = None;
        if resp.status == 429 {
            // The server checked the token and refused on rate before using it up.
            self.stage = Stage::Ready;
            return SignupError::from_status(resp);
        }
        if matches!(resp.status, 400 | 401 | 403 | 404 | 410) {
            self.end();
            return SignupError::RecoveryExpired;
        }
        self.stage = Stage::Ready;
        SignupError::from_status(resp)
    }

    /// Over: the token and everything else the flow held is wiped.
    fn end(&mut self) {
        self.token = None;
        self.password = None;
        self.client_state = None;
        self.second_factor = None;
        self.stage = Stage::Done;
    }

    pub fn on_register_response(&mut self, resp: &HttpResponse) -> Result<HttpRequest, SignupError> {
        if self.stage != Stage::AwaitRegister {
            return Err(SignupError::WrongState);
        }
        if !resp.ok() {
            return Err(self.token_refused(resp));
        }
        let server_message = b64_decode(
            resp.str_field("server_message")
                .map_err(|_| SignupError::Protocol("missing server_message"))?,
        )
        .map_err(|_| SignupError::Protocol("invalid base64"))?;
        let state = self.client_state.take().ok_or(SignupError::WrongState)?;
        let password = self.password.take().ok_or(SignupError::WrongState)?;
        let upload = opaque_protocol::client_registration_finish(&state, password.as_bytes(), &server_message)
            .map_err(|_| SignupError::Protocol("opaque finish"))?;
        let token = self.token.as_ref().ok_or(SignupError::WrongState)?;
        self.stage = Stage::AwaitFinalize;
        Ok(HttpRequest::post(
            SET_PASSWORD_FINISH_PATH,
            json!({ "token": token.as_str(), "opaque_registration": b64().encode(&upload) }),
            RequestAuth::None,
        )
        .declaring(CAPABILITY_RESET_2FA))
    }

    /// The password is changed. The flow goes on only after [`SetPasswordDone::SecondFactor`]; after a
    /// refusal other than [`SignupError::RecoveryExpired`] a new password can be set again.
    pub fn on_finalize_response(&mut self, resp: &HttpResponse) -> Result<SetPasswordDone, SignupError> {
        if self.stage != Stage::AwaitFinalize {
            return Err(SignupError::WrongState);
        }
        if resp.status == 409 && resp.error_code() == Some("password_set_sign_in_required") {
            self.end();
            return Ok(SetPasswordDone::SignInRequired);
        }
        if !resp.ok() {
            return Err(self.token_refused(resp));
        }
        self.password_changed(resp)
    }

    /// No answer came to the last request, so the password may be changed. `session`: the answer of a
    /// sign-in with the new password that worked, also one that asks for the second factor; it ends as
    /// [`Self::on_finalize_response`] does, and one that failed changes nothing. `None`: back to the new
    /// password (also after a lost answer to the request before). When the server did finish, the next
    /// try is [`SignupError::RecoveryExpired`]: its token is used up.
    pub fn on_finalize_unanswered(
        &mut self,
        session: Option<&HttpResponse>,
    ) -> Result<Option<SetPasswordDone>, SignupError> {
        let Some(resp) = session else {
            if !matches!(self.stage, Stage::AwaitRegister | Stage::AwaitFinalize) {
                return Err(SignupError::WrongState);
            }
            self.password = None;
            self.client_state = None;
            self.stage = Stage::Ready;
            return Ok(None);
        };
        if self.stage != Stage::AwaitFinalize {
            return Err(SignupError::WrongState);
        }
        if !resp.ok() {
            return Err(SignupError::from_status(resp));
        }
        self.password_changed(resp).map(Some)
    }

    fn password_changed(&mut self, resp: &HttpResponse) -> Result<SetPasswordDone, SignupError> {
        if resp.body.get("requires_2fa").and_then(|v| v.as_bool()) == Some(true) {
            let Ok(partial) = resp.str_field("partial_token") else {
                self.end();
                return Ok(SetPasswordDone::SignInRequired);
            };
            let partial = Zeroizing::new(partial.to_owned());
            let email = match resp.str_field("email") {
                Ok(e) if !e.trim().is_empty() => e.trim().to_lowercase(),
                _ => self.email.clone(),
            };
            self.second_factor = Some(PendingSecondFactor::new(email, partial));
            self.token = None;
            self.stage = Stage::AwaitSecondFactor;
            return Ok(SetPasswordDone::SecondFactor);
        }
        let session_token = Zeroizing::new(
            resp.str_field("session_token")
                .map_err(|_| SignupError::Protocol("missing session_token"))?
                .to_owned(),
        );
        self.signed_in(session_token)
    }

    fn signed_in(&mut self, session_token: Zeroizing<String>) -> Result<SetPasswordDone, SignupError> {
        self.end();
        Ok(SetPasswordDone::SignedIn { session_token })
    }

    /// The request for a typed code: 6 digits (authenticator) or 8 (backup code).
    pub fn verify_request(&self, code: &str) -> Result<HttpRequest, SignupError> {
        let pending = self.second_factor.as_ref().ok_or(SignupError::WrongState)?;
        Ok(pending.verify(code)?)
    }

    /// The answer to [`Self::verify_request`], read as signing in reads it. After a wrong code, a rate
    /// limit or a server failure the next code can follow; an expired step (`partial_token_expired`)
    /// or a deleted account ends the flow. The password stays changed: signing in is the way on.
    pub fn on_verify_response(&mut self, resp: HttpResponse) -> Result<SetPasswordDone, SignupError> {
        let pending = self.second_factor.as_ref().ok_or(SignupError::WrongState)?;
        match pending.on_verify_response(resp) {
            Ok(session_token) => self.signed_in(session_token),
            Err(e) => {
                if matches!(e, AuthFlowError::PartialTokenExpired | AuthFlowError::AccountDeleted) {
                    self.end();
                }
                Err(e.into())
            }
        }
    }
}

#[cfg(test)]
#[path = "set_password_flow_tests.rs"]
mod tests;
