//! The rules of `continue_as`: each code of the table of `APPS-continue.md`, `give_up` at every
//! step, and the second try after `caller_not_proven`. No network: the server half is answered here.
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde_json::json;

use super::*;
use crate::auth_flow::{
    Method, b64,
    key_proof_flow::{KEY_PROOF_FINISH_PATH, KEY_PROOF_START_PATH},
};
use crate::key_proof::{KeyProofBinding, KeyProofChallenge, KeyProofResponse, KeyProofVerifier, create_challenge};
use crate::opaque::{compute_recovery_check, derive_x25519_private, derive_x25519_public};

const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
const OTHER: &str = "11111111-2222-3333-4444-555555555555";
const SESSION: &str = "5b1f0c3e-7a42-4d19-8c55-2f6e9a0b7d11";
const APP: &str = "pass-ios";
const DEVICE: &str = "Anna's iPhone";

fn master() -> MasterKey {
    MasterKey::from_bytes([0x41; 32])
}

fn account_public(key: &MasterKey) -> [u8; 32] {
    derive_x25519_public(&derive_x25519_private(key))
}

fn created(user_id: &str, key_state: &str) -> HttpResponse {
    HttpResponse::new(
        201,
        json!({
            "session_id": SESSION,
            "session_token": "tok-new",
            "expires_at": "2027-01-01T00:00:00Z",
            "key_state": key_state,
            "user_id": user_id,
            "email": "anna@northwind.studio",
        }),
    )
}

fn handover() -> (HandOver, HttpRequest) {
    HandOver::start(APP, DEVICE, ACCOUNT, master()).unwrap()
}

fn takeover() -> (TakeOver, HttpRequest) {
    TakeOver::start(ACCOUNT, master())
}

fn challenge_answer(challenge: &KeyProofChallenge) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({
            "session_id": SESSION,
            "account_id": ACCOUNT,
            "nonce": STANDARD_NO_PAD.encode(challenge.nonce()),
            "server_public_key": STANDARD_NO_PAD.encode(challenge.server_public()),
            "expires_in_seconds": 60,
        }),
    )
}

fn tag_of(finish: &HttpRequest) -> [u8; 32] {
    STANDARD_NO_PAD
        .decode(finish.body.as_ref().unwrap()["response"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn verify(verifier: KeyProofVerifier, key: &MasterKey, finish: &HttpRequest) {
    verifier
        .verify(
            &account_public(key),
            KeyProofBinding::Session {
                session_id: uuid::Uuid::parse_str(SESSION).unwrap().as_bytes(),
                account_id: uuid::Uuid::parse_str(ACCOUNT).unwrap().as_bytes(),
            },
            &KeyProofResponse::from_bytes(tag_of(finish)),
        )
        .unwrap();
}

fn ho_send(step: Result<HandOverStep, ContinueError>) -> HttpRequest {
    match step {
        Ok(HandOverStep::Send(request)) => request,
        Ok(_) => panic!("expected Send"),
        Err(e) => panic!("expected Send, got {e}"),
    }
}

fn to_send(step: TakeOverStep) -> HttpRequest {
    match step {
        TakeOverStep::Send(request) => request,
        TakeOverStep::SignedIn => panic!("expected Send, got SignedIn"),
        TakeOverStep::Failed { error, .. } => panic!("expected Send, got Failed({error})"),
    }
}

fn to_failed(step: TakeOverStep) -> (HttpRequest, ContinueError) {
    match step {
        TakeOverStep::Failed { end, error } => (end, error),
        TakeOverStep::Send(_) => panic!("expected Failed, got Send"),
        TakeOverStep::SignedIn => panic!("expected Failed, got SignedIn"),
    }
}

fn assert_end(req: &HttpRequest) {
    assert_eq!(
        (req.method, req.path.as_str(), req.auth),
        (Method::Post, LOGOUT_PATH, RequestAuth::Session)
    );
}

fn good_challenge_answer() -> HttpResponse {
    HttpResponse::new(200, json!({ "key_state": "proven" }))
}

// ── HandOver ────────────────────────────────────────────────────────────────

#[test]
fn handover_starts_on_the_holder_session_and_hands_a_session_over() {
    let (mut flow, first) = handover();
    assert_eq!(
        (first.method, first.path.as_str(), first.auth),
        (Method::Post, APP_SESSION_PATH, RequestAuth::Session)
    );
    assert_eq!(first.body.as_ref().unwrap()["app"], APP);
    assert_eq!(first.body.as_ref().unwrap()["device_name"], DEVICE);

    let session = match flow.on_response(created(ACCOUNT, "locked")).unwrap() {
        HandOverStep::Handed(session) => session,
        _ => panic!("expected Handed"),
    };
    assert_eq!(session.session_id, SESSION);
    assert_eq!(session.token.as_str(), "tok-new");
    assert_eq!(session.account_id, ACCOUNT);
    assert_eq!(session.email, "anna@northwind.studio");
    assert!(!format!("{session:?}").contains("tok-new"));
    // A late answer after Handed is unexpected, never another Handed.
    assert_eq!(
        flow.on_response(created(ACCOUNT, "locked")).err(),
        Some(ContinueError::Unexpected)
    );
}

#[test]
fn handover_takes_an_uppercase_account_id_and_cuts_the_device_name() {
    let long_name = format!("  {}  ", "x".repeat(80));
    let (mut flow, first) = HandOver::start(APP, &long_name, &ACCOUNT.to_uppercase(), master()).unwrap();
    assert_eq!(
        first.body.as_ref().unwrap()["device_name"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        MAX_DEVICE_NAME_CHARS
    );
    assert!(matches!(
        flow.on_response(created(ACCOUNT, "legacy")),
        Ok(HandOverStep::Handed(_))
    ));
}

#[test]
fn handover_refuses_an_app_or_name_the_server_would_refuse() {
    assert_eq!(
        HandOver::start("", DEVICE, ACCOUNT, master()).err(),
        Some(AuthFlowError::InvalidInput("app"))
    );
    assert_eq!(
        HandOver::start("bad app", DEVICE, ACCOUNT, master()).err(),
        Some(AuthFlowError::InvalidInput("app"))
    );
    assert_eq!(
        HandOver::start("browser", DEVICE, ACCOUNT, master()).err(),
        Some(AuthFlowError::InvalidInput("app"))
    );
    assert_eq!(
        HandOver::start(&"a".repeat(MAX_APP_CHARS + 1), DEVICE, ACCOUNT, master()).err(),
        Some(AuthFlowError::InvalidInput("app"))
    );
    for name in ["", "   ", "Phone\nname", "tab\there"] {
        assert_eq!(
            HandOver::start(APP, name, ACCOUNT, master()).err(),
            Some(AuthFlowError::InvalidInput("device name"))
        );
    }
    assert_eq!(
        HandOver::start(APP, DEVICE, "not-an-id", master()).err(),
        Some(AuthFlowError::InvalidInput("account id"))
    );
}

#[test]
fn handover_discards_another_account_and_a_key_state_that_may_not_be_used() {
    let (mut flow, _) = handover();
    match flow.on_response(created(OTHER, "locked")).unwrap() {
        HandOverStep::Discard { token, end, error } => {
            assert_eq!(token.as_str(), "tok-new");
            assert_end(&end);
            assert_eq!(error, ContinueError::OtherAccount);
        }
        _ => panic!("expected Discard"),
    }
    for key_state in ["proven", "other", ""] {
        let (mut flow, _) = handover();
        match flow.on_response(created(ACCOUNT, key_state)).unwrap() {
            HandOverStep::Discard { token, end, error } => {
                assert_eq!(token.as_str(), "tok-new");
                assert_end(&end);
                assert_eq!(error, ContinueError::Unexpected);
            }
            _ => panic!("expected Discard for key_state {key_state}"),
        }
    }
    // No token, no session known: plain error.
    let (mut flow, _) = handover();
    assert_eq!(
        flow.on_response(HttpResponse::new(201, json!({ "user_id": ACCOUNT })))
            .err(),
        Some(ContinueError::Unexpected)
    );
    // A token, but another field missing: still discard it.
    let (mut flow, _) = handover();
    match flow
        .on_response(HttpResponse::new(201, json!({ "session_token": "tok-new" })))
        .unwrap()
    {
        HandOverStep::Discard { token, end, error } => {
            assert_eq!(token.as_str(), "tok-new");
            assert_end(&end);
            assert_eq!(error, ContinueError::Unexpected);
        }
        _ => panic!("expected Discard"),
    }
}

#[test]
fn every_handover_refusal_has_its_code() {
    let cases: Vec<(HttpResponse, ContinueError)> = vec![
        (
            HttpResponse::new(401, json!({ "error": "unauthorized" })),
            ContinueError::SessionRefused,
        ),
        (
            HttpResponse::new(404, json!({ "error": "not_found" })),
            ContinueError::ContinueNotOffered,
        ),
        (
            HttpResponse::new(400, json!({ "error": "bad_request" })),
            ContinueError::ContinueNotOffered,
        ),
        (
            HttpResponse::new(403, json!({ "error": "product_off" })),
            ContinueError::ProductOff,
        ),
        (
            HttpResponse::new(403, json!({ "error": "account_suspended" })),
            ContinueError::AccountSuspended,
        ),
        (
            HttpResponse::new(403, json!({ "error": "account_deleted" })),
            ContinueError::AccountDeleted,
        ),
        (
            HttpResponse::new(429, json!({ "error": "rate_limited", "retry_after_secs": 45 })),
            ContinueError::RateLimited { retry_after_secs: 45 },
        ),
        (
            HttpResponse::new(403, json!({ "error": "forbidden" })),
            ContinueError::Unexpected,
        ),
        (
            HttpResponse::new(500, json!({ "error": "internal" })),
            ContinueError::Unexpected,
        ),
    ];
    for (resp, expected) in cases {
        let (mut flow, _) = handover();
        assert_eq!(flow.on_response(resp).err(), Some(expected));
        // A late answer after an error is unexpected.
        assert_eq!(
            flow.on_response(created(ACCOUNT, "locked")).err(),
            Some(ContinueError::Unexpected)
        );
    }
    // The Retry-After header wins over the body.
    let (mut flow, _) = handover();
    let mut resp = HttpResponse::new(429, json!({ "error": "rate_limited", "retry_after_secs": 5 }));
    resp.retry_after_secs = Some(12);
    assert_eq!(
        flow.on_response(resp).err(),
        Some(ContinueError::RateLimited { retry_after_secs: 12 })
    );
}

#[test]
fn caller_not_proven_makes_the_proof_once_and_sends_the_same_request_again() {
    let (mut flow, first) = handover();
    let not_proven = || HttpResponse::new(403, json!({ "error": "caller_not_proven" }));
    let start = ho_send(flow.on_response(not_proven()));
    assert_eq!(
        (start.method, start.path.as_str(), start.auth),
        (Method::Post, KEY_PROOF_START_PATH, RequestAuth::Session)
    );
    let (challenge, verifier) = create_challenge().unwrap();
    let finish = ho_send(flow.on_response(challenge_answer(&challenge)));
    assert_eq!(
        (finish.method, finish.path.as_str()),
        (Method::Post, KEY_PROOF_FINISH_PATH)
    );
    verify(verifier, &master(), &finish);
    let again = ho_send(flow.on_response(good_challenge_answer()));
    assert_eq!(
        (again.method, again.path.as_str(), again.auth),
        (Method::Post, APP_SESSION_PATH, RequestAuth::Session)
    );
    assert_eq!(again.body.unwrap(), first.body.unwrap());
    assert!(matches!(
        flow.on_response(created(ACCOUNT, "locked")),
        Ok(HandOverStep::Handed(_))
    ));

    // A second caller_not_proven after the proof is final: no third try.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    let (challenge, _) = create_challenge().unwrap();
    let _ = ho_send(flow.on_response(challenge_answer(&challenge)));
    let _ = ho_send(flow.on_response(good_challenge_answer()));
    assert_eq!(
        flow.on_response(not_proven()).err(),
        Some(ContinueError::CallerNotProven)
    );
}

#[test]
fn handover_proof_failures_have_their_codes() {
    let not_proven = || HttpResponse::new(403, json!({ "error": "caller_not_proven" }));

    // No public key to prove against.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    assert_eq!(
        flow.on_response(HttpResponse::new(409, json!({ "error": "key_binding_missing" })))
            .err(),
        Some(ContinueError::ContinueNotOffered)
    );

    // The server wants a code by mail for the proof.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    let (challenge, _) = create_challenge().unwrap();
    let _ = ho_send(flow.on_response(challenge_answer(&challenge)));
    assert_eq!(
        flow.on_response(HttpResponse::new(403, json!({ "error": "email_code_required" })))
            .err(),
        Some(ContinueError::CallerNotProven)
    );

    // A wrong proof: 401 on finish with a session that is still good.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    let (challenge, _) = create_challenge().unwrap();
    let _ = ho_send(flow.on_response(challenge_answer(&challenge)));
    assert_eq!(
        flow.on_response(HttpResponse::new(401, json!({ "error": "unauthorized" })))
            .err(),
        Some(ContinueError::WrongKey)
    );

    // The holder's session ended before the proof started.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    assert_eq!(
        flow.on_response(HttpResponse::new(401, json!({ "error": "unauthorized" })))
            .err(),
        Some(ContinueError::SessionRefused)
    );

    // Rate-limited during the proof.
    let (mut flow, _) = handover();
    let _ = ho_send(flow.on_response(not_proven()));
    assert_eq!(
        flow.on_response(HttpResponse::new(
            429,
            json!({ "error": "rate_limited", "retry_after_secs": 8 })
        ))
        .err(),
        Some(ContinueError::RateLimited { retry_after_secs: 8 })
    );
}

// ── TakeOver ────────────────────────────────────────────────────────────────

fn takeover_after_me() -> (TakeOver, HttpRequest) {
    let (mut flow, first) = takeover();
    assert_eq!(
        (first.method, first.path.as_str(), first.auth),
        (Method::Get, ME_PATH, RequestAuth::Session)
    );
    let start = to_send(flow.on_response(HttpResponse::new(200, json!({ "user_id": ACCOUNT }))));
    assert_eq!(
        (start.method, start.path.as_str(), start.auth),
        (Method::Post, KEY_PROOF_START_PATH, RequestAuth::Session)
    );
    (flow, start)
}

#[test]
fn takeover_checks_the_account_proves_the_key_and_signs_in() {
    let (mut flow, _) = takeover_after_me();
    let (challenge, verifier) = create_challenge().unwrap();
    let finish = to_send(flow.on_response(challenge_answer(&challenge)));
    assert_eq!(finish.path, KEY_PROOF_FINISH_PATH);
    verify(verifier, &master(), &finish);
    assert!(matches!(
        flow.on_response(good_challenge_answer()),
        TakeOverStep::SignedIn
    ));
    // After SignedIn: nothing to end, and a late answer keeps it SignedIn.
    assert!(flow.give_up().is_none());
    assert!(matches!(
        flow.on_response(good_challenge_answer()),
        TakeOverStep::SignedIn
    ));
}

#[test]
fn takeover_fails_with_another_account_and_still_ends_the_new_session() {
    let (mut flow, _) = takeover();
    let (end, error) = to_failed(flow.on_response(HttpResponse::new(200, json!({ "user_id": OTHER }))));
    assert_end(&end);
    assert_eq!(error, ContinueError::OtherAccount);
    // A late answer after Failed ends it and is unexpected.
    let (end, error) = to_failed(flow.on_response(HttpResponse::new(200, json!({ "user_id": ACCOUNT }))));
    assert_end(&end);
    assert_eq!(error, ContinueError::Unexpected);
}

#[test]
fn takeover_falls_back_to_the_recovery_check_on_an_account_without_a_key() {
    let (mut flow, _) = takeover_after_me();
    let recovery = to_send(flow.on_response(HttpResponse::new(409, json!({ "error": "key_binding_missing" }))));
    assert_eq!(
        (recovery.method, recovery.path.as_str(), recovery.auth),
        (Method::Post, VERIFY_RECOVERY_CHECK_PATH, RequestAuth::Session)
    );
    let expected = b64().encode(*compute_recovery_check(&master()));
    assert_eq!(
        recovery.body.as_ref().unwrap()["recovery_check"].as_str(),
        Some(expected.as_str())
    );
    assert!(matches!(
        flow.on_response(HttpResponse::new(200, json!({ "valid": true }))),
        TakeOverStep::SignedIn
    ));

    // 400 is the wrong key.
    let (mut flow, _) = takeover_after_me();
    let _ = to_send(flow.on_response(HttpResponse::new(409, json!({ "error": "key_binding_missing" }))));
    let (end, error) =
        to_failed(flow.on_response(HttpResponse::new(400, json!({ "error": "invalid_recovery_phrase" }))));
    assert_end(&end);
    assert_eq!(error, ContinueError::WrongKey);
}

#[test]
fn every_takeover_refusal_ends_the_session_with_its_code() {
    let me_cases: Vec<(HttpResponse, ContinueError)> = vec![
        (
            HttpResponse::new(401, json!({ "error": "unauthorized" })),
            ContinueError::Unexpected,
        ),
        (
            HttpResponse::new(401, json!({ "error": "device_revoked" })),
            ContinueError::Unexpected,
        ),
        (
            HttpResponse::new(403, json!({ "error": "account_suspended" })),
            ContinueError::AccountSuspended,
        ),
        (
            HttpResponse::new(403, json!({ "error": "account_deleted" })),
            ContinueError::AccountDeleted,
        ),
        (
            HttpResponse::new(429, json!({ "error": "rate_limited", "retry_after_secs": 12 })),
            ContinueError::RateLimited { retry_after_secs: 12 },
        ),
        (HttpResponse::new(500, json!({})), ContinueError::Unexpected),
        (HttpResponse::new(200, json!({})), ContinueError::Unexpected),
    ];
    for (resp, expected) in me_cases {
        let (mut flow, _) = takeover();
        let (end, error) = to_failed(flow.on_response(resp));
        assert_end(&end);
        assert_eq!(error, expected);
    }

    let proof_cases: Vec<(HttpResponse, ContinueError)> = vec![
        (
            HttpResponse::new(403, json!({ "error": "account_suspended" })),
            ContinueError::AccountSuspended,
        ),
        (
            HttpResponse::new(429, json!({ "error": "rate_limited" })),
            ContinueError::RateLimited { retry_after_secs: 30 },
        ),
        (HttpResponse::new(500, json!({})), ContinueError::Unexpected),
    ];
    for (resp, expected) in proof_cases {
        let (mut flow, _) = takeover_after_me();
        let (end, error) = to_failed(flow.on_response(resp));
        assert_end(&end);
        assert_eq!(error, expected);
    }

    // 401 on the proof's finish with a good session: the key is not this account's.
    let (mut flow, _) = takeover_after_me();
    let (challenge, _) = create_challenge().unwrap();
    let _ = to_send(flow.on_response(challenge_answer(&challenge)));
    let (end, error) = to_failed(flow.on_response(HttpResponse::new(401, json!({ "error": "unauthorized" }))));
    assert_end(&end);
    assert_eq!(error, ContinueError::WrongKey);

    // Recovery check: rate limit and a server error end the session too.
    for (resp, expected) in [
        (
            HttpResponse::new(429, json!({ "error": "rate_limited" })),
            ContinueError::RateLimited { retry_after_secs: 30 },
        ),
        (HttpResponse::new(500, json!({})), ContinueError::Unexpected),
    ] {
        let (mut flow, _) = takeover_after_me();
        let _ = to_send(flow.on_response(HttpResponse::new(409, json!({ "error": "key_binding_missing" }))));
        let (end, error) = to_failed(flow.on_response(resp));
        assert_end(&end);
        assert_eq!(error, expected);
    }
}

#[test]
fn give_up_gives_the_end_request_once_at_every_step() {
    let end = |req: Option<HttpRequest>| {
        let req = req.expect("expected an end request");
        assert_end(&req);
    };

    // Right after start, before any answer.
    let (mut flow, _) = takeover();
    end(flow.give_up());
    assert!(flow.give_up().is_none());
    // A late answer after give_up fails and ends again.
    let (e, error) = to_failed(flow.on_response(HttpResponse::new(200, json!({ "user_id": ACCOUNT }))));
    assert_end(&e);
    assert_eq!(error, ContinueError::Unexpected);

    // After the answer to /auth/me (the key proof has started).
    let (mut flow, _) = takeover_after_me();
    end(flow.give_up());
    assert!(flow.give_up().is_none());

    // After the key proof's start answer (the finish request went out).
    let (mut flow, _) = takeover_after_me();
    let (challenge, _) = create_challenge().unwrap();
    let _ = to_send(flow.on_response(challenge_answer(&challenge)));
    end(flow.give_up());
    assert!(flow.give_up().is_none());

    // After the recovery check request went out.
    let (mut flow, _) = takeover_after_me();
    let _ = to_send(flow.on_response(HttpResponse::new(409, json!({ "error": "key_binding_missing" }))));
    end(flow.give_up());
    assert!(flow.give_up().is_none());

    // After SignedIn: nothing is left to end.
    let (mut flow, _) = takeover_after_me();
    let (challenge, _) = create_challenge().unwrap();
    let _ = to_send(flow.on_response(challenge_answer(&challenge)));
    assert!(matches!(
        flow.on_response(good_challenge_answer()),
        TakeOverStep::SignedIn
    ));
    assert!(flow.give_up().is_none());

    // After Failed: the end request was already given.
    let (mut flow, _) = takeover();
    let (e, _) = to_failed(flow.on_response(HttpResponse::new(403, json!({ "error": "account_deleted" }))));
    assert_end(&e);
    assert!(flow.give_up().is_none());
}
