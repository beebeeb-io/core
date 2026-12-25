//! SetPasswordFlow against a mock server built on core's own OPAQUE server half.
use base64::Engine;
use serde_json::json;

use super::*;
use crate::opaque_protocol;

fn ok(body: serde_json::Value) -> HttpResponse {
    HttpResponse::new(200, body)
}

fn flow() -> SetPasswordFlow {
    SetPasswordFlow::new(SignupPolicy::default(), "Anna@example.eu", "link-token")
}

/// A set-password flow whose finish request was just sent.
fn to_finalize() -> SetPasswordFlow {
    let setup = opaque_protocol::create_server_setup();
    let mut f = flow();
    assert_eq!(
        f.set_password("short", "short").unwrap_err(),
        SignupError::PasswordTooShort { missing: 7 }
    );
    assert_eq!(
        f.set_password("a brand new password", "another one").unwrap_err(),
        SignupError::PasswordMismatch
    );
    let req = f.set_password("a brand new password", "a brand new password").unwrap();
    assert_eq!(req.path, SET_PASSWORD_REGISTER_PATH);
    let body = req.body.unwrap();
    assert_eq!(body["token"], "link-token");
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let sm = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    let req = f
        .on_register_response(&ok(json!({ "server_message": b64().encode(sm) })))
        .unwrap();
    assert_eq!(req.path, SET_PASSWORD_FINISH_PATH);
    assert_eq!(req.capabilities_header(), Some(CAPABILITY_RESET_2FA));
    let body = req.body.unwrap();
    assert_eq!(body["token"], "link-token");
    opaque_protocol::server_registration_finish(&b64().decode(body["opaque_registration"].as_str().unwrap()).unwrap())
        .unwrap();
    f
}

#[test]
fn the_link_token_and_password_stay_in_the_flow() {
    let mut f = flow();
    let req = f.set_password("a brand new password", "a brand new password").unwrap();
    let body = req.body.unwrap();
    assert_eq!(body["token"], "link-token");
    assert!(body["client_message"].is_string());
    assert!(!body.to_string().contains("a brand new password"));
    assert_eq!(f.stage, Stage::AwaitRegister);
    assert_eq!(
        f.set_password("a brand new password", "a brand new password")
            .unwrap_err(),
        SignupError::WrongState
    );
}

#[test]
fn full_set_password_signs_in() {
    let mut f = to_finalize();
    match f.on_finalize_response(&ok(json!({ "session_token": "s9" }))).unwrap() {
        SetPasswordDone::SignedIn { session_token } => assert_eq!(session_token.as_str(), "s9"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.stage, Stage::Done);
    assert!(f.token.is_none());
    assert_eq!(
        f.set_password("a brand new password", "a brand new password")
            .unwrap_err(),
        SignupError::WrongState
    );
}

#[test]
fn an_older_server_asks_for_a_sign_in() {
    let mut f = to_finalize();
    assert!(matches!(
        f.on_finalize_response(&ok(json!({ "requires_2fa": true }))).unwrap(),
        SetPasswordDone::SignInRequired
    ));
    assert_eq!(f.stage, Stage::Done);
    let mut f = to_finalize();
    let r = HttpResponse::new(409, json!({ "error": "password_set_sign_in_required" }));
    assert!(matches!(
        f.on_finalize_response(&r).unwrap(),
        SetPasswordDone::SignInRequired
    ));
}

#[test]
fn an_expired_link_is_refused_at_either_step() {
    let mut f = to_finalize();
    assert_eq!(
        f.on_finalize_response(&HttpResponse::new(400, json!({}))).unwrap_err(),
        SignupError::RecoveryExpired
    );
    assert_eq!(f.stage, Stage::Done);
    let mut f = flow();
    f.set_password("a brand new password", "a brand new password").unwrap();
    assert_eq!(
        f.on_register_response(&HttpResponse::new(400, json!({}))).unwrap_err(),
        SignupError::RecoveryExpired
    );
    assert_eq!(f.stage, Stage::Done);
}

#[test]
fn a_rate_limit_keeps_the_link_usable() {
    let mut f = to_finalize();
    assert!(matches!(
        f.on_finalize_response(&HttpResponse::new(429, json!({}))).unwrap_err(),
        SignupError::RateLimited { .. }
    ));
    assert_eq!(f.stage, Stage::Ready);
    f.set_password("a brand new password", "a brand new password").unwrap();

    let mut f = flow();
    f.set_password("a brand new password", "a brand new password").unwrap();
    assert!(matches!(
        f.on_register_response(&HttpResponse::new(429, json!({}))).unwrap_err(),
        SignupError::RateLimited { .. }
    ));
    assert_eq!(f.stage, Stage::Ready);
    f.set_password("a brand new password", "a brand new password").unwrap();
}

fn to_second_factor() -> SetPasswordFlow {
    let mut f = to_finalize();
    let r = f.on_finalize_response(&ok(json!({ "requires_2fa": true, "partial_token": "pt" })));
    assert!(matches!(r.unwrap(), SetPasswordDone::SecondFactor));
    f
}

#[test]
fn the_second_factor_ends_with_the_session() {
    let mut f = to_second_factor();
    let req = f.verify_request("123 456").unwrap();
    assert_eq!(req.path, "/api/v1/auth/2fa/verify");
    assert_eq!(req.body.unwrap(), json!({ "partial_token": "pt", "code": "123456" }));
    assert_eq!(
        f.verify_request("12345").unwrap_err(),
        SignupError::SecondFactor(AuthFlowError::InvalidInput("code must be 6 or 8 digits"))
    );
    // A wrong code and too many tries keep the step.
    assert_eq!(
        f.on_verify_response(HttpResponse::new(401, json!({}))).unwrap_err(),
        SignupError::WrongCode
    );
    assert!(matches!(
        f.on_verify_response(HttpResponse::new(429, json!({}))).unwrap_err(),
        SignupError::RateLimited { .. }
    ));
    match f.on_verify_response(ok(json!({ "session_token": "s2" }))).unwrap() {
        SetPasswordDone::SignedIn { session_token } => assert_eq!(session_token.as_str(), "s2"),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.verify_request("123456").unwrap_err(), SignupError::WrongState);
}

#[test]
fn an_expired_step_and_a_deleted_account_end_the_second_factor() {
    let mut f = to_second_factor();
    let expired = HttpResponse::new(401, json!({ "error": "partial_token_expired" }));
    assert_eq!(
        f.on_verify_response(expired).unwrap_err().code(),
        "partial_token_expired"
    );
    assert_eq!(f.stage, Stage::Done);
    assert_eq!(f.verify_request("123456").unwrap_err(), SignupError::WrongState);

    let mut f = to_second_factor();
    let gone = HttpResponse::new(403, json!({ "error": "account_deleted" }));
    assert_eq!(f.on_verify_response(gone).unwrap_err().code(), "account_deleted");
    assert_eq!(f.stage, Stage::Done);
}

#[test]
fn a_finalize_without_an_answer_can_go_both_ways() {
    // A sign-in with the new password found it changed.
    let mut f = to_finalize();
    let failed = HttpResponse::new(503, json!({}));
    assert!(f.on_finalize_unanswered(Some(&failed)).is_err());
    assert!(matches!(
        f.on_finalize_unanswered(Some(&ok(json!({ "session_token": "s3" }))))
            .unwrap(),
        Some(SetPasswordDone::SignedIn { .. })
    ));
    // It did not: a new password can be set again.
    let mut f = to_finalize();
    assert!(f.on_finalize_unanswered(None).unwrap().is_none());
    assert_eq!(f.stage, Stage::Ready);
    f.set_password("a brand new password", "a brand new password").unwrap();
    // The token was used up after all.
    assert_eq!(
        f.on_register_response(&HttpResponse::new(400, json!({}))).unwrap_err(),
        SignupError::RecoveryExpired
    );
    assert_eq!(f.stage, Stage::Done);
}
