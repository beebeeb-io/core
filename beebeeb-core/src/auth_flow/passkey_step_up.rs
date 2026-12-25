//! The step-up with a passkey: prove the signed-in account with one of its own passkeys and mint one
//! single-use `X-Confirm-Token`, the same [`ConfirmToken`] a password mints.
//!
//! ```text
//! PasskeyStepUp::start(expected) ──► POST /api/v1/auth/confirm-passkey-start {}
//!   on_start_response ◄── {publicKey, auth_state}      → the options for the platform's passkey call
//!   finish(assertion) ──► POST /api/v1/auth/confirm-passkey-finish {credential, auth_state}
//!   on_finish_response ◄── {confirmation_token, expires_at}
//! ```
//!
//! Both legs carry the signed-in session. The server's relying party must be the one the host
//! expects, as for a sign-in, before anything reaches the platform.
use serde_json::json;

use super::step_up::ConfirmToken;
use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};
use crate::passkey::ceremony::{self, AssertionStart, ExpectedRp, NativeAssertion, PasskeyError};

pub const CONFIRM_PASSKEY_START_PATH: &str = "/api/v1/auth/confirm-passkey-start";
pub const CONFIRM_PASSKEY_FINISH_PATH: &str = "/api/v1/auth/confirm-passkey-finish";

// One value per sign-in, moved a few times: a box would only add an allocation.
#[allow(clippy::large_enum_variant)]
enum Stage {
    AwaitStart,
    AwaitAssertion(AssertionStart),
    AwaitFinish,
    Done,
}

/// One confirmation with a passkey. After an error of the server it is over: begin again.
pub struct PasskeyStepUp {
    expected: ExpectedRp,
    stage: Stage,
}

impl PasskeyStepUp {
    pub fn start(expected: ExpectedRp) -> (Self, HttpRequest) {
        let request = HttpRequest::post(CONFIRM_PASSKEY_START_PATH, json!({}), RequestAuth::Session);
        let flow = Self {
            expected,
            stage: Stage::AwaitStart,
        };
        (flow, request)
    }

    /// The options for the platform's passkey call. `user_id` in it is empty: the session says whose
    /// passkeys count.
    pub fn on_start_response(&mut self, resp: HttpResponse) -> Result<AssertionStart, AuthFlowError> {
        let Stage::AwaitStart = std::mem::replace(&mut self.stage, Stage::Done) else {
            return Err(AuthFlowError::WrongState);
        };
        if !resp.ok() {
            return Err(AuthFlowError::from_status(&resp));
        }
        let start = ceremony::parse_confirm_start(&resp.body, &self.expected).map_err(|e| match e {
            PasskeyError::RpMismatch => AuthFlowError::Protocol("unexpected relying party"),
            PasskeyError::Malformed(what) => AuthFlowError::Protocol(what),
            _ => AuthFlowError::Protocol("passkey options"),
        })?;
        self.stage = Stage::AwaitAssertion(start.clone());
        Ok(start)
    }

    /// The finish request for the platform's answer.
    pub fn finish(&mut self, assertion: &NativeAssertion) -> Result<HttpRequest, AuthFlowError> {
        let Stage::AwaitAssertion(start) = &self.stage else {
            return Err(AuthFlowError::WrongState);
        };
        let body = ceremony::confirm_finish_body(start, assertion);
        self.stage = Stage::AwaitFinish;
        Ok(HttpRequest::post(
            CONFIRM_PASSKEY_FINISH_PATH,
            body,
            RequestAuth::Session,
        ))
    }

    /// The token. A passkey the server does not accept is [`AuthFlowError::InvalidCredentials`].
    pub fn on_finish_response(&mut self, resp: HttpResponse) -> Result<ConfirmToken, AuthFlowError> {
        let Stage::AwaitFinish = std::mem::replace(&mut self.stage, Stage::Done) else {
            return Err(AuthFlowError::WrongState);
        };
        ConfirmToken::from_answer(&resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begun() -> PasskeyStepUp {
        PasskeyStepUp::start(ExpectedRp::new("beebeeb.io")).0
    }

    fn options(rp_id: &str) -> HttpResponse {
        HttpResponse::new(
            200,
            json!({ "publicKey": { "challenge": "BQU", "rpId": rp_id }, "auth_state": "state" }),
        )
    }

    fn assertion() -> NativeAssertion {
        NativeAssertion {
            credential_id: vec![1],
            authenticator_data: vec![2],
            client_data_json: b"{}".to_vec(),
            signature: vec![3],
            user_handle: None,
        }
    }

    #[test]
    fn a_passkey_mints_the_token_of_a_step_up() {
        let (mut flow, first) = PasskeyStepUp::start(ExpectedRp::new("beebeeb.io"));
        assert_eq!(
            (first.path.as_str(), first.auth),
            (CONFIRM_PASSKEY_START_PATH, RequestAuth::Session)
        );
        flow.on_start_response(options("beebeeb.io")).unwrap();
        let finish = flow.finish(&assertion()).unwrap();
        assert_eq!(finish.path, CONFIRM_PASSKEY_FINISH_PATH);
        let body = finish.body.as_ref().unwrap();
        assert_eq!(
            (&body["auth_state"], &body["credential"]["id"]),
            (&json!("state"), &json!("AQ"))
        );
        assert!(body.get("user_id").is_none());
        let token = flow
            .on_finish_response(HttpResponse::new(200, json!({ "confirmation_token": "ct" })))
            .unwrap();
        assert_eq!(token.into_header_value().as_str(), "ct");
    }

    #[test]
    fn another_relying_party_is_refused_before_the_platform_sees_it() {
        let mut flow = begun();
        assert_eq!(
            flow.on_start_response(options("other.example")).err(),
            Some(AuthFlowError::Protocol("unexpected relying party"))
        );
        assert_eq!(flow.finish(&assertion()).err(), Some(AuthFlowError::WrongState));
    }

    #[test]
    fn a_refusal_says_too_many_tries_only_when_the_server_does() {
        for (body, want) in [
            (json!({ "error": "unauthorized" }), AuthFlowError::InvalidCredentials),
            (
                json!({ "error": "password_locked", "retry_after_secs": 60 }),
                AuthFlowError::PasswordLocked {
                    retry_after_secs: Some(60),
                },
            ),
        ] {
            let mut flow = begun();
            flow.on_start_response(options("beebeeb.io")).unwrap();
            flow.finish(&assertion()).unwrap();
            assert_eq!(flow.on_finish_response(HttpResponse::new(401, body)).err(), Some(want));
        }
    }
}
