//! The form of both items as the Swift apps write them, and every way through `walk`. No network and
//! no keychain: the server is a list of answers.
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use beebeeb_core::auth_flow::HttpResponse;
use beebeeb_core::auth_flow::continue_as::{
    APP_SESSION_PATH, ContinueError, LOGOUT_PATH, ME_PATH, VERIFY_RECOVERY_CHECK_PATH,
};
use beebeeb_core::auth_flow::key_proof_flow::{KEY_PROOF_FINISH_PATH, KEY_PROOF_START_PATH};
use beebeeb_core::kdf::MasterKey;
use beebeeb_core::key_proof::create_challenge;
use serde_json::{Value, json};

use crate::card::{Card, Handover, mark, now};
use crate::{NewSession, Walked, open, origin, seal, walk};

const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
const OTHER: &str = "11111111-2222-3333-4444-555555555555";
const SESSION: &str = "5b1f0c3e-7a42-4d19-8c55-2f6e9a0b7d11";
const HOLDER: &str = "tok-holder";
const NEW: &str = "tok-new";

fn master() -> MasterKey {
    MasterKey::from_bytes([0x41; 32])
}

// ── The form ────────────────────────────────────────────────────────────────

const SWIFT_CARD: &str = r#"{"stamp":"7D0F3C52-9A1B-4E6D-8C2F-0A1B2C3D4E5F","email":"anna@northwind.studio","later":{"a":[1]},"at":820454400.123456,"origin":"https:\/\/api.beebeeb.io:443","mark":"\/+8BAgMEBQY=","userId":"0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01","session":"5b1f0c3e-7a42-4d19-8c55-2f6e9a0b7d11","personName":"Anna","name":"Pass","app":"io.beebeeb.pass"}"#;

const SWIFT_CARD_SMALL: &str = r#"{"name":"Drive","app":"io.beebeeb.drive","at":820454400,"userId":"0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01","origin":"https:\/\/api.beebeeb.io:443","stamp":"7D0F3C52-9A1B-4E6D-8C2F-0A1B2C3D4E5F","email":"anna@northwind.studio"}"#;

const SWIFT_HANDOVER: &str = r#"{"token":"tok-holder","key":{"seal":"\/+8B","later":true,"secret":"AP\/\/AQ=="},"origin":"https:\/\/api.beebeeb.io:443","userId":"0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01"}"#;

const SWIFT_HANDOVER_OLDER: &str = r#"{"origin":"https:\/\/api.beebeeb.io:443","userId":"0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01","key":{"blob":"\/+8B","secret":"AP\/\/AQ=="},"token":"tok-holder"}"#;

/// What Swift wrote as values, without the field this version does not know and without `at`, which
/// is compared by itself.
fn expected(text: &str) -> Value {
    let mut value: Value = serde_json::from_str(text).unwrap();
    let fields = value.as_object_mut().unwrap();
    fields.remove("later");
    fields.remove("at");
    if let Some(key) = fields.get_mut("key").and_then(Value::as_object_mut) {
        key.remove("later");
    }
    value
}

#[test]
fn a_card_of_swift_is_read_written_and_read_again() {
    for (text, at) in [(SWIFT_CARD, 820_454_400.123_456), (SWIFT_CARD_SMALL, 820_454_400.0)] {
        let card: Card = serde_json::from_str(text).unwrap();
        let written = serde_json::to_string(&card).unwrap();
        let again: Card = serde_json::from_str(&written).unwrap();
        assert!((card.at - at).abs() < 0.001);
        assert!((again.at - at).abs() < 0.001);
        assert!(serde_json::from_str::<Value>(&written).unwrap()["at"].is_number());
        assert_eq!(expected(&written), expected(text));
        assert_eq!(expected(&serde_json::to_string(&again).unwrap()), expected(text));
    }
    let small: Card = serde_json::from_str(SWIFT_CARD_SMALL).unwrap();
    assert!(small.person_name.is_none() && small.session.is_none() && small.mark.is_none());
}

#[test]
fn a_handover_of_swift_is_read_written_and_read_again() {
    for text in [SWIFT_HANDOVER, SWIFT_HANDOVER_OLDER] {
        let handover: Handover = serde_json::from_str(text).unwrap();
        assert_eq!(handover.key.secret.0, [0x00, 0xff, 0xff, 0x01]);
        let written = handover.encode().unwrap();
        let written = std::str::from_utf8(&written).unwrap();
        assert_eq!(expected(written), expected(text));
        let again: Handover = serde_json::from_str(written).unwrap();
        assert_eq!(again.key.secret.0, handover.key.secret.0);
        assert_eq!(again.token, HOLDER);
    }
    // Without a seal, and with one that does not open, there is no key.
    let read = |text| serde_json::from_str::<Handover>(text).unwrap();
    assert!(read(SWIFT_HANDOVER).master().is_none());
    assert!(read(SWIFT_HANDOVER_OLDER).master().is_none());
}

#[test]
fn a_handover_opens_for_its_own_account_only() {
    let written = Handover::new(&master(), &ACCOUNT.to_uppercase(), "https://api.beebeeb.io:443", HOLDER)
        .unwrap()
        .encode()
        .unwrap();
    let handover: Handover = serde_json::from_slice(&written).unwrap();
    assert!(handover.master().unwrap().is_same_key(&master().to_bytes()));

    let (secret, sealed) = seal(&master(), ACCOUNT).unwrap();
    assert!(open(&*secret, &sealed, &ACCOUNT.to_uppercase()).is_ok());
    assert!(open(&*secret, &sealed, OTHER).is_err());
    assert!(open(&[7; 32], &sealed, ACCOUNT).is_err());
}

#[test]
fn an_origin_always_has_its_port() {
    let ours = Some("https://api.beebeeb.io:443".to_owned());
    for address in [
        "https://api.beebeeb.io",
        "https://api.beebeeb.io/api",
        "https://api.beebeeb.io:443",
    ] {
        assert_eq!(origin(address), ours, "{address}");
    }
    assert_eq!(origin(&"https://api.beebeeb.io/".to_uppercase()), ours);
    assert_eq!(origin("http://localhost").as_deref(), Some("http://localhost:80"));
    assert_eq!(origin("http://[::1]:3001").as_deref(), Some("http://::1:3001"));
    assert_eq!(
        origin("http://localhost:3001/api").as_deref(),
        Some("http://localhost:3001")
    );
    assert_eq!(origin("api.beebeeb.io"), None);
    assert_eq!(origin(""), None);
}

#[test]
fn a_mark_and_a_moment_have_the_form_of_swift() {
    // The first 8 bytes of SHA-256("abc"): ba 78 16 bf 8f 01 cf ea.
    assert_eq!(mark("abc"), "ungWv48Bz+o=");
    // After 1 December 2026, counted from 2001.
    assert!(now() > 817_776_000.0 && now() < 10_000_000_000.0);
}

// ── The walk ────────────────────────────────────────────────────────────────

fn created(user_id: &str) -> HttpResponse {
    HttpResponse::new(
        201,
        json!({
            "session_id": SESSION,
            "session_token": NEW,
            "key_state": "locked",
            "user_id": user_id,
            "email": "anna@northwind.studio",
        }),
    )
}

fn me(user_id: &str) -> HttpResponse {
    HttpResponse::new(200, json!({ "user_id": user_id }))
}

fn challenge() -> HttpResponse {
    let (challenge, _) = create_challenge().unwrap();
    HttpResponse::new(
        200,
        json!({
            "session_id": SESSION,
            "account_id": ACCOUNT,
            "nonce": STANDARD_NO_PAD.encode(challenge.nonce()),
            "server_public_key": STANDARD_NO_PAD.encode(challenge.server_public()),
        }),
    )
}

fn proven() -> HttpResponse {
    HttpResponse::new(200, json!({ "key_state": "proven" }))
}

fn refusal(status: u16, code: &str) -> HttpResponse {
    HttpResponse::new(status, json!({ "error": code }))
}

fn ok() -> HttpResponse {
    HttpResponse::new(200, json!({}))
}

type Sent = Vec<(String, String)>;

/// Walks with these answers, `None` for no answer, and gives every request with the token it was on.
/// All answers must be used, and no more than those.
fn run_as(app: &str, answers: Vec<Option<HttpResponse>>) -> (Result<NewSession, Walked>, Sent) {
    let mut answers = answers.into_iter();
    let mut sent = Sent::new();
    let end = walk(app, "Anna's Mac", ACCOUNT, HOLDER, &master(), &mut |request, token| {
        sent.push((request.path.clone(), token.to_owned()));
        answers.next().expect("one request too many")
    });
    assert!(answers.next().is_none(), "one request too few");
    (end, sent)
}

fn run(answers: Vec<Option<HttpResponse>>) -> (Result<NewSession, Walked>, Sent) {
    run_as("drive-macos", answers)
}

fn on(token: &str, paths: &[&str]) -> Sent {
    paths
        .iter()
        .map(|path| ((*path).to_owned(), token.to_owned()))
        .collect()
}

/// How often a session was ended, and always the new one.
fn ends(sent: &[(String, String)]) -> usize {
    let ends: Vec<_> = sent.iter().filter(|(path, _)| path == LOGOUT_PATH).collect();
    assert!(ends.iter().all(|(_, token)| token == NEW));
    ends.len()
}

/// The whole way, with the proof on the session of the holder in it.
fn whole_way() -> Vec<Option<HttpResponse>> {
    [
        refusal(403, "caller_not_proven"),
        challenge(),
        proven(),
        created(ACCOUNT),
        me(ACCOUNT),
        challenge(),
        proven(),
    ]
    .map(Some)
    .into()
}

#[test]
fn signs_in() {
    let (end, sent) = run(vec![
        Some(created(ACCOUNT)),
        Some(me(ACCOUNT)),
        Some(challenge()),
        Some(proven()),
    ]);
    let session = end.unwrap();
    assert_eq!(session.token.as_str(), NEW);
    assert_eq!(
        (session.account_id.as_str(), session.session_id.as_str()),
        (ACCOUNT, SESSION)
    );
    let mut expected = on(HOLDER, &[APP_SESSION_PATH]);
    expected.extend(on(NEW, &[ME_PATH, KEY_PROOF_START_PATH, KEY_PROOF_FINISH_PATH]));
    assert_eq!(sent, expected);
}

#[test]
fn signs_in_after_the_proof_on_the_session_of_the_holder() {
    let (end, sent) = run(whole_way());
    assert_eq!(end.unwrap().token.as_str(), NEW);
    let mut expected = on(
        HOLDER,
        &[
            APP_SESSION_PATH,
            KEY_PROOF_START_PATH,
            KEY_PROOF_FINISH_PATH,
            APP_SESSION_PATH,
        ],
    );
    expected.extend(on(NEW, &[ME_PATH, KEY_PROOF_START_PATH, KEY_PROOF_FINISH_PATH]));
    assert_eq!(sent, expected);
}

#[test]
fn an_unused_session_is_ended_once_on_its_own_token() {
    let cases = [
        (vec![created(OTHER)], ContinueError::OtherAccount),
        (vec![created(ACCOUNT), me(OTHER)], ContinueError::OtherAccount),
        // The server does not take the proof of this key.
        (
            vec![
                created(ACCOUNT),
                me(ACCOUNT),
                challenge(),
                refusal(401, "key_proof_failed"),
            ],
            ContinueError::WrongKey,
        ),
        // Nor its recovery check, for an account without a public key.
        (
            vec![
                created(ACCOUNT),
                me(ACCOUNT),
                refusal(409, "key_binding_missing"),
                refusal(400, "invalid_recovery_check"),
            ],
            ContinueError::WrongKey,
        ),
    ];
    for (answers, error) in cases {
        // Any answer to the end is good, also a refusal.
        for last in [Some(ok()), Some(refusal(500, "internal")), None] {
            let is_open = last.is_none();
            let mut answers: Vec<_> = answers.iter().cloned().map(Some).collect();
            answers.push(last);
            let (end, sent) = run(answers);
            let walked = end.unwrap_err();
            assert_eq!(walked.error, Some(error));
            assert_eq!(
                walked.still_open.as_ref().map(|token| token.as_str()),
                is_open.then_some(NEW)
            );
            assert_eq!(ends(&sent), 1);
            assert_eq!(sent.last().unwrap().0, LOGOUT_PATH);
            assert!(!format!("{walked:?}").contains(NEW));
        }
    }
}

#[test]
fn the_recovery_check_is_enough_without_a_public_key() {
    let (end, sent) = run(vec![
        Some(created(ACCOUNT)),
        Some(me(ACCOUNT)),
        Some(refusal(409, "key_binding_missing")),
        Some(ok()),
    ]);
    assert!(end.is_ok());
    assert_eq!(
        sent.last().unwrap(),
        &(VERIFY_RECOVERY_CHECK_PATH.to_owned(), NEW.to_owned())
    );
}

#[test]
fn no_answer_at_any_step() {
    let steps = whole_way().len();
    for step in 0..steps {
        let mut answers = whole_way();
        answers.truncate(step);
        answers.push(None);
        // The first four requests are on the session of the holder: there is nothing to end yet.
        if step < 4 {
            let (end, sent) = run(answers);
            let walked = end.unwrap_err();
            assert!(walked.error.is_none() && walked.still_open.is_none());
            assert_eq!(ends(&sent), 0);
            continue;
        }
        for last in [Some(ok()), None] {
            let is_open = last.is_none();
            let mut answers = answers.clone();
            answers.push(last);
            let (end, sent) = run(answers);
            let walked = end.unwrap_err();
            assert!(walked.error.is_none());
            assert_eq!(
                walked.still_open.as_ref().map(|token| token.as_str()),
                is_open.then_some(NEW)
            );
            assert_eq!(ends(&sent), 1);
        }
    }
}

#[test]
fn a_refusal_before_there_is_a_session_ends_nothing() {
    let (end, sent) = run(vec![Some(refusal(401, "unauthorized"))]);
    let walked = end.unwrap_err();
    assert_eq!(walked.error, Some(ContinueError::SessionRefused));
    assert!(walked.still_open.is_none());
    assert_eq!(ends(&sent), 0);

    // An app the server does not know is not even asked for.
    let (end, sent) = run_as("drive", Vec::new());
    let walked = end.unwrap_err();
    assert_eq!(walked.error, Some(ContinueError::Unexpected));
    assert!(walked.still_open.is_none() && sent.is_empty());
}
