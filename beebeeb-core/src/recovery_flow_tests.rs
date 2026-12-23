//! PhraseRecovery against a mock server built on core's own OPAQUE server half.
use base64::Engine;
use serde_json::json;

use super::*;
use crate::opaque_protocol;

fn ok(body: serde_json::Value) -> HttpResponse {
    HttpResponse::new(200, body)
}

fn phrase() -> (String, [u8; 32]) {
    let (p, mk) = recovery::generate_recovery_phrase().unwrap();
    (p, *opaque::compute_recovery_check(&mk))
}

#[test]
fn only_the_check_leaves_the_device() {
    let (p, check) = phrase();
    let (_, req) = PhraseRecovery::start(SignupPolicy::default(), "Anna@example.eu", &p.to_uppercase()).unwrap();
    assert_eq!(req.path, RECOVER_START_PATH);
    let body = req.body.unwrap();
    assert_eq!(body["email"], "anna@example.eu");
    assert_eq!(b64().decode(body["recovery_check"].as_str().unwrap()).unwrap(), check);
    let first = p.split_whitespace().next().unwrap();
    assert!(!body.to_string().contains(first));
}

#[test]
fn a_bad_phrase_is_refused_before_sending() {
    let words = "abandon ".repeat(12);
    assert_eq!(
        PhraseRecovery::start(SignupPolicy::default(), "anna@example.eu", &words).unwrap_err(),
        SignupError::InvalidPhrase
    );
    assert_eq!(
        PhraseRecovery::start(SignupPolicy::default(), "anna@example.eu", "abandon ability").unwrap_err(),
        SignupError::InvalidPhrase
    );
    assert_eq!(unknown_word_positions(&["abandon", "abel", "", "Zoo"]), vec![1]);
}

#[test]
fn a_refused_phrase_is_one_answer() {
    let (p, _) = phrase();
    for status in [400, 401, 404] {
        let (mut f, _) = PhraseRecovery::start(SignupPolicy::default(), "anna@example.eu", &p).unwrap();
        assert_eq!(
            f.on_start_response(&HttpResponse::new(status, json!({}))).unwrap_err(),
            SignupError::PhraseNotAccepted
        );
    }
    let (mut f, _) = PhraseRecovery::start(SignupPolicy::default(), "anna@example.eu", &p).unwrap();
    assert!(matches!(
        f.on_start_response(&HttpResponse::new(429, json!({}))).unwrap_err(),
        SignupError::RateLimited { .. }
    ));
    assert_eq!(
        f.set_password("long enough pass", "long enough pass").unwrap_err(),
        SignupError::WrongState
    );
}

fn recover(final_resp: HttpResponse) -> Result<Recovered, SignupError> {
    to_finalize().on_finalize_response(&final_resp)
}

/// A recovery whose finalize request was just sent.
fn to_finalize() -> PhraseRecovery {
    let setup = opaque_protocol::create_server_setup();
    let (p, check) = phrase();
    let (mut f, _) = PhraseRecovery::start(SignupPolicy::default(), "anna@example.eu", &p).unwrap();
    f.on_start_response(&ok(json!({ "recovery_token": "rt" }))).unwrap();
    assert_eq!(
        f.set_password("short", "short").unwrap_err(),
        SignupError::PasswordTooShort { missing: 7 }
    );
    let req = f.set_password("a brand new password", "a brand new password").unwrap();
    assert_eq!(req.path, RECOVER_REGISTER_PATH);
    let body = req.body.unwrap();
    assert_eq!(body["recovery_token"], "rt");
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let sm = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    let req = f
        .on_register_response(&ok(json!({ "server_message": b64().encode(sm) })))
        .unwrap();
    assert_eq!(req.path, RECOVER_FINALIZE_PATH);
    assert_eq!(req.capabilities_header(), Some(CAPABILITY_RESET_2FA));
    let body = req.body.unwrap();
    opaque_protocol::server_registration_finish(&b64().decode(body["opaque_registration"].as_str().unwrap()).unwrap())
        .unwrap();
    assert_eq!(b64().decode(body["recovery_check"].as_str().unwrap()).unwrap(), check);
    f
}

#[test]
fn full_recovery_signs_in_with_the_same_master_key() {
    match recover(ok(json!({ "session_token": "s9" }))).unwrap() {
        Recovered::SignedIn { session_token, .. } => assert_eq!(session_token.as_str(), "s9"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_older_server_asks_for_a_sign_in() {
    assert!(matches!(
        recover(ok(json!({ "requires_2fa": true }))).unwrap(),
        Recovered::SignInRequired
    ));
    let r = HttpResponse::new(409, json!({ "error": "password_set_sign_in_required" }));
    assert!(matches!(recover(r).unwrap(), Recovered::SignInRequired));
    assert_eq!(
        recover(HttpResponse::new(410, json!({}))).unwrap_err(),
        SignupError::RecoveryExpired
    );
}

fn to_second_factor() -> PhraseRecovery {
    let mut f = to_finalize();
    let r = f.on_finalize_response(&ok(json!({ "requires_2fa": true, "partial_token": "pt" })));
    assert!(matches!(r.unwrap(), Recovered::SecondFactor));
    f
}

#[test]
fn the_second_factor_ends_with_the_session_and_the_key() {
    let mut f = to_second_factor();
    let check = *f.recovery_check;
    let req = f.verify_request("123 456").unwrap();
    assert_eq!(req.path, "/api/v1/auth/2fa/verify");
    assert_eq!(req.body.unwrap(), json!({ "partial_token": "pt", "code": "123456" }));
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
        Recovered::SignedIn {
            session_token,
            master_key,
        } => {
            assert_eq!(session_token.as_str(), "s2");
            assert_eq!(*opaque::compute_recovery_check(&master_key), check);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(f.verify_request("123456").unwrap_err(), SignupError::WrongState);
}

#[test]
fn a_deleted_account_ends_the_second_factor_and_wipes_the_key() {
    let mut f = to_second_factor();
    let gone = HttpResponse::new(403, json!({ "error": "account_deleted" }));
    assert_eq!(f.on_verify_response(gone).unwrap_err().code(), "account_deleted");
    assert!(f.master_key.is_none());
    assert_eq!(f.verify_request("123456").unwrap_err(), SignupError::WrongState);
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
        Some(Recovered::SignedIn { .. })
    ));
    // It did not: the key is kept and a new password can be set.
    let mut f = to_finalize();
    assert!(f.on_finalize_unanswered(None).unwrap().is_none());
    assert!(f.master_key.is_some());
    f.set_password("a brand new password", "a brand new password").unwrap();
    // The token was used up after all.
    assert_eq!(
        f.on_register_response(&HttpResponse::new(400, json!({}))).unwrap_err(),
        SignupError::RecoveryExpired
    );
    assert!(f.master_key.is_none());
}
