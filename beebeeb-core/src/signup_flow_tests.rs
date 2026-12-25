//! SignupFlow against a mock server built on core's own OPAQUE server half.
use base64::Engine;
use serde_json::json;

use super::*;
use crate::opaque_protocol;

fn ok(body: serde_json::Value) -> HttpResponse {
    HttpResponse::new(200, body)
}

fn policy(breach: bool) -> SignupPolicy {
    let mut doc = json!({ "policy": {
        "password": { "min_length": 12 },
        "recovery_phrase": { "verify_word_count": 3 },
        "email_code": { "length": 8, "ttl_seconds": 900, "resend_after_seconds": 60 },
        "terms": { "version": "2026-10", "url": "https://beebeeb.io/terms", "privacy_url": "https://evil.example/p" }
    }});
    if breach {
        doc["policy"]["password"]["breach_check"] =
            json!({ "endpoint": "/api/v1/breach/range/{prefix}", "fail_open": false });
    }
    SignupPolicy::from_response(&ok(doc)).unwrap()
}

/// Drive the flow to a verified email: the master key (12 words) comes next.
fn to_verified(breach: bool) -> SignupFlow {
    let mut f = SignupFlow::new(policy(breach));
    let req = f.send_code(" Anna@Example.EU ").unwrap();
    assert_eq!(req.path, EMAIL_START_PATH);
    assert_eq!(req.body.as_ref().unwrap()["email"], "anna@example.eu");
    f.on_code_sent(&HttpResponse::new(202, json!({}))).unwrap();
    let req = f.verify_code("1234 5678").unwrap();
    assert_eq!(req.body.as_ref().unwrap()["code"], "12345678");
    f.on_code_verified(&ok(json!({ "signup_ticket": "tkt" }))).unwrap();
    f
}

/// The password step, after the master key is confirmed or adopted.
fn set_password(f: &mut SignupFlow, breach: bool) {
    let pw = "correct horse battery staple";
    if breach {
        let req = f.breach_request(pw).unwrap();
        assert!(req.path.starts_with("/api/v1/breach/range/"));
        assert_eq!(
            f.on_breach_response(Some(200), "0000000000000000000000000000000000A:1\n"),
            Some(BreachVerdict::Clean)
        );
    }
    f.set_password(pw, pw).unwrap();
}

/// Verified email, confirmed words, accepted password.
fn to_password(breach: bool) -> SignupFlow {
    let mut f = to_verified(breach);
    confirm(&mut f);
    set_password(&mut f, breach);
    f
}

fn confirm(f: &mut SignupFlow) {
    let words = f.phrase_words().unwrap();
    assert_eq!(words.len(), 12);
    f.acknowledge_phrase().unwrap();
    let pos = f.challenge_positions().unwrap();
    assert_eq!(pos.len(), 3);
    let answers: Vec<String> = pos
        .iter()
        .map(|p| format!(" {} ", words[*p as usize - 1].to_uppercase()))
        .collect();
    f.confirm_phrase(&answers).unwrap();
}

#[test]
fn policy_reads_the_servers_numbers_and_keeps_the_floor() {
    let p = SignupPolicy::from_response(&ok(
        json!({ "policy": { "password": { "min_length": 4 }, "email_code": { "length": 6 } } }),
    ))
    .unwrap();
    assert_eq!(p.min_length, 12);
    assert_eq!(p.code_length, 6);
    assert_eq!(p.resend_after_secs, 60);
    let q = policy(true);
    assert_eq!(q.breach_endpoint.as_deref(), Some("/api/v1/breach/range/{prefix}"));
    assert_eq!(q.terms_url.as_deref(), Some("https://beebeeb.io/terms"));
    assert_eq!(q.privacy_url, None, "a foreign link is dropped");
    let bad = SignupPolicy::from_response(&ok(
        json!({ "password": { "breach_check": { "endpoint": "https://x.example/{prefix}" } } }),
    ))
    .unwrap();
    assert_eq!(bad.breach_endpoint, None);
}

#[test]
fn bad_email_and_code_are_refused_before_sending() {
    let mut f = SignupFlow::new(policy(false));
    assert_eq!(f.send_code("anna").unwrap_err(), SignupError::InvalidEmail);
    assert_eq!(f.verify_code("12345678").unwrap_err(), SignupError::WrongState);
    f.send_code("anna@example.eu").unwrap();
    assert_eq!(f.verify_code("1234").unwrap_err(), SignupError::WrongCode);
    assert_eq!(f.verify_code("1234567a").unwrap_err(), SignupError::WrongCode);
}

#[test]
fn wrong_code_and_rate_limit_map_to_codes() {
    let mut f = SignupFlow::new(policy(false));
    f.send_code("anna@example.eu").unwrap();
    let mut r = HttpResponse::new(429, json!({}));
    r.retry_after_secs = Some(42);
    assert_eq!(
        f.on_code_sent(&r).unwrap_err(),
        SignupError::RateLimited { retry_after_secs: 42 }
    );
    assert_eq!(
        f.on_code_verified(&HttpResponse::new(400, json!({ "message": "invalid or expired code" })))
            .unwrap_err(),
        SignupError::WrongCode
    );
    assert!(!f.email_verified());
}

#[test]
fn password_rules_come_from_the_ceremony() {
    let mut f = SignupFlow::new(policy(true));
    f.send_code("anna@example.eu").unwrap();
    f.on_code_verified(&ok(json!({ "signup_ticket": "t" }))).unwrap();
    // The master key comes first: the password step is closed until the words are confirmed.
    assert_eq!(
        f.set_password("long enough pass", "long enough pass").unwrap_err(),
        SignupError::WrongState
    );
    confirm(&mut f);
    assert_eq!(
        f.set_password("short pw", "short pw").unwrap_err(),
        SignupError::PasswordTooShort { missing: 4 }
    );
    assert_eq!(
        f.set_password("long enough pass", "long enough pasS").unwrap_err(),
        SignupError::PasswordMismatch
    );
    assert_eq!(
        f.set_password("long enough pass", "long enough pass").unwrap_err(),
        SignupError::BreachCheckMissing
    );
    // An outage with fail_open false keeps the person here.
    f.breach_request("long enough pass").unwrap();
    assert_eq!(f.on_breach_response(None, ""), Some(BreachVerdict::CheckFailedBlocked));
    assert_eq!(
        f.set_password("long enough pass", "long enough pass").unwrap_err(),
        SignupError::BreachCheckBlocked
    );
    // A check made for another password does not count.
    f.breach_request("another long one").unwrap();
    let _ = f.on_breach_response(Some(200), "");
    assert_eq!(
        f.set_password("long enough pass", "long enough pass").unwrap_err(),
        SignupError::BreachCheckMissing
    );
    assert_eq!(f.evaluate("abc").missing_characters, 9);
}

#[test]
fn wrong_words_do_not_pass() {
    let mut f = to_verified(false);
    f.phrase_words().unwrap();
    f.acknowledge_phrase().unwrap();
    assert_eq!(
        f.confirm_phrase(&["zoo", "zoo", "zoo"]).unwrap_err(),
        SignupError::PhraseWordMismatch
    );
    // The same words come back after Show the words again.
    let a: Vec<String> = f.phrase_words().unwrap().iter().map(|w| w.to_string()).collect();
    let b: Vec<String> = f.phrase_words().unwrap().iter().map(|w| w.to_string()).collect();
    assert_eq!(a, b);
}

#[test]
fn registration_needs_the_master_key_confirmed() {
    let mut f = to_verified(false);
    assert!(f.register_start().is_err());
    f.phrase_words().unwrap();
    f.acknowledge_phrase().unwrap();
    assert!(f.register_start().is_err());
}

#[test]
fn full_signup_against_a_mock_server() {
    let setup = opaque_protocol::create_server_setup();
    let mut f = to_password(true);
    let req = f.register_start().unwrap();
    assert_eq!(req.path, REGISTER_START_PATH);
    let body = req.body.unwrap();
    assert_eq!(body["signup_ticket"], "tkt");
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let server_message = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    let req = f
        .on_register_start(&ok(json!({ "server_message": b64().encode(server_message) })))
        .unwrap();
    assert_eq!(req.path, REGISTER_FINISH_PATH);
    let body = req.body.unwrap();
    let upload = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    opaque_protocol::server_registration_finish(&upload).unwrap();
    // The accepted terms version travels in the register-finish body (the server requires it).
    assert_eq!(body["terms_version"], "2026-10");
    assert_eq!(
        b64().decode(body["x25519_public_key"].as_str().unwrap()).unwrap().len(),
        32
    );
    assert_eq!(
        b64().decode(body["recovery_check"].as_str().unwrap()).unwrap().len(),
        32
    );
    let created = f
        .on_register_finish(&ok(json!({ "user_id": "u1", "session_token": "s1" })))
        .unwrap();
    assert_eq!(created.session_token.as_str(), "s1");
    assert_eq!(created.user_id, "u1");
    assert!(!format!("{created:?}").contains("s1"));
    let terms = f.terms_request().unwrap();
    assert_eq!(terms.body.unwrap()["version"], "2026-10");
    assert_eq!(terms.auth, RequestAuth::Session);
}

#[test]
fn an_expired_ticket_goes_back_to_verify_and_keeps_the_phrase() {
    let mut f = to_password(false);
    f.register_start().unwrap();
    let refused = HttpResponse::new(403, json!({ "error": "signup_ticket_invalid" }));
    assert_eq!(f.on_register_start(&refused).unwrap_err(), SignupError::TicketExpired);
    assert!(!f.email_verified());
    assert_eq!(f.register_start().unwrap_err(), SignupError::TicketExpired);
    f.send_code("anna@example.eu").unwrap();
    f.on_code_verified(&ok(json!({ "signup_ticket": "t2" }))).unwrap();
    let req = f.register_start().unwrap();
    assert_eq!(req.body.unwrap()["signup_ticket"], "t2");
}

#[test]
fn a_server_failure_lets_the_person_try_again() {
    let mut f = to_password(false);
    f.register_start().unwrap();
    assert_eq!(
        f.on_register_start(&HttpResponse::new(500, json!({}))).unwrap_err(),
        SignupError::RegistrationFailed
    );
    assert!(f.register_start().is_ok());
}

#[test]
fn debug_prints_hold_no_secret() {
    let mut f = to_verified(false);
    let words = f.phrase_words().unwrap();
    let dbg = format!("{f:?}");
    assert!(!dbg.contains("tkt"));
    // A short BIP39 word (act, art, step...) can appear in a field name by chance, so check
    // what a leak would look like: the whole phrase, and each word as a quoted string value.
    let phrase: Vec<&str> = words.iter().map(|w| w.as_str()).collect();
    assert!(!dbg.contains(&phrase.join(" ")));
    for w in &phrase {
        assert!(!dbg.contains(&format!("\"{w}\"")), "Debug leaks a phrase word");
    }
    assert!(!dbg.contains("correct horse"));
}

#[test]
fn the_terms_url_host_is_parsed_and_compared_exactly() {
    let own = |u: &str| super::own_https_url(Some(&json!(u)));
    for bad in [
        "https://evil.example?.beebeeb.io",
        "https://evil.example#.beebeeb.io",
        "https://evil.example\\.beebeeb.io",
        "https://evil.example\\@app.beebeeb.io",
        "https://beebeeb.io@evil.example/terms",
        "https://evil.example/.beebeeb.io",
        "https://beebeeb.io.evil.example/terms",
        "http://beebeeb.io/terms",
        "https://beebeeb.io:8443/terms",
    ] {
        assert_eq!(own(bad), None, "{bad} must be refused");
    }
    assert_eq!(
        own("https://beebeeb.io/terms").as_deref(),
        Some("https://beebeeb.io/terms")
    );
    assert_eq!(
        own("https://app.beebeeb.io/legal?v=2").as_deref(),
        Some("https://app.beebeeb.io/legal?v=2")
    );
}

#[test]
fn adopted_phrase_registers_with_the_keys_that_phrase_gives() {
    let (phrase, _) = crate::recovery::generate_recovery_phrase().unwrap();
    let want = crate::recovery::recover_from_phrase(&phrase).unwrap();
    let setup = opaque_protocol::create_server_setup();
    let mut f = to_verified(false);
    f.adopt_phrase(&phrase).unwrap();
    set_password(&mut f, false);
    let req = f.register_start().unwrap();
    let body = req.body.unwrap();
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let sm = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    let req = f
        .on_register_start(&ok(json!({ "server_message": b64().encode(sm) })))
        .unwrap();
    let body = req.body.unwrap();
    let check = b64().decode(body["recovery_check"].as_str().unwrap()).unwrap();
    assert_eq!(
        check.as_slice(),
        crate::opaque::compute_recovery_check(&want).as_slice()
    );
    let created = f
        .on_register_finish(&ok(json!({ "user_id": "u1", "session_token": "s1" })))
        .unwrap();
    assert_eq!(created.master_key.as_bytes(), want.as_bytes());
}

#[test]
fn adopt_accepts_capitals_newline_and_nbsp() {
    let (phrase, _) = crate::recovery::generate_recovery_phrase().unwrap();
    let messy = phrase.to_uppercase().replacen(' ', "\n", 1).replacen(' ', "\u{a0}", 1);
    to_verified(false).adopt_phrase(&messy).unwrap();
}

#[test]
fn adopt_refuses_a_bad_checksum() {
    let bad = ["abandon"; 12].join(" ");
    assert!(matches!(
        to_verified(false).adopt_phrase(&bad),
        Err(SignupError::InvalidPhrase)
    ));
}

#[test]
fn adopt_after_confirm_is_refused() {
    let (phrase, _) = crate::recovery::generate_recovery_phrase().unwrap();
    let mut f = to_password(false);
    assert!(matches!(f.adopt_phrase(&phrase), Err(SignupError::WrongState)));
}

/// Password set and the register-finish request sent; its body comes back.
fn to_finishing(f: &mut SignupFlow) -> serde_json::Value {
    let setup = opaque_protocol::create_server_setup();
    let body = f.register_start().unwrap().body.unwrap();
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let sm = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    f.on_register_start(&ok(json!({ "server_message": b64().encode(sm) })))
        .unwrap()
        .body
        .unwrap()
}

#[test]
fn a_password_is_checked_in_any_step_and_not_kept() {
    let mut f = SignupFlow::new(policy(true));
    let pw = "long enough pass";
    assert_eq!(f.check_password(pw, "x").unwrap_err(), SignupError::PasswordMismatch);
    assert_eq!(
        f.check_password("short pw", "short pw").unwrap_err(),
        SignupError::PasswordTooShort { missing: 4 }
    );
    assert_eq!(f.check_password(pw, pw).unwrap_err(), SignupError::BreachCheckMissing);
    f.breach_request(pw).unwrap();
    f.on_breach_response(Some(200), "0000000000000000000000000000000000A:1\n");
    assert!(f.check_password(pw, pw).unwrap().meets_minimum);
    // It did not count as the password step.
    f.send_code("anna@example.eu").unwrap();
    f.on_code_verified(&ok(json!({ "signup_ticket": "t" }))).unwrap();
    confirm(&mut f);
    assert!(f.register_start().is_err());
}

#[test]
fn a_registration_without_an_answer_can_go_both_ways() {
    let mut f = to_password(false);
    assert_eq!(f.on_register_unanswered(None).unwrap_err(), SignupError::WrongState);
    to_finishing(&mut f);
    // No account: the same words and password register again.
    assert!(f.on_register_unanswered(None).unwrap().is_none());
    to_finishing(&mut f);
    assert!(
        f.on_register_unanswered(Some(&HttpResponse::new(503, json!({}))))
            .is_err()
    );
    // The sign-in found it.
    let session = ok(json!({ "user_id": "u1", "session_token": "s1" }));
    let created = f.on_register_unanswered(Some(&session)).unwrap().unwrap();
    assert_eq!((created.session_token.as_str(), created.user_id.as_str()), ("s1", "u1"));
}

#[test]
fn the_hardware_id_goes_with_the_last_request() {
    let mut f = to_password(false);
    assert!(to_finishing(&mut f).get("hardware_id").is_none());
    for bad in ["", "  ", "my phone"] {
        assert_eq!(f.set_hardware_id(bad).unwrap_err(), SignupError::InvalidHardwareId);
    }
    f.set_hardware_id(" 6F9619FF-8B86-4D01-B42D-00CF4FC964FF ").unwrap();
    assert_eq!(
        to_finishing(&mut f)["hardware_id"],
        "6f9619ff-8b86-4d01-b42d-00cf4fc964ff"
    );
}

#[test]
fn a_refusal_that_trying_again_does_not_change_has_its_own_code() {
    for (status, code) in [
        (403, "signup_web_only"),
        (403, "region_unavailable"),
        (422, "disposable_email"),
        (409, "account_exists"),
        (409, "terms_version_stale"),
        (403, "pilot_key_required"),
    ] {
        let refused = HttpResponse::new(status, json!({ "error": code }));
        let mut f = to_password(false);
        assert_eq!(f.on_code_sent(&refused).unwrap_err().code(), code);
        f.register_start().unwrap();
        assert_eq!(f.on_register_start(&refused).unwrap_err().code(), code);
        to_finishing(&mut f);
        assert_eq!(f.on_register_finish(&refused).unwrap_err().code(), code);
    }
}

/// Finishes registration against core's own OPAQUE server half.
fn register(f: &mut SignupFlow) -> Created {
    let setup = opaque_protocol::create_server_setup();
    let body = f.register_start().unwrap().body.unwrap();
    let msg = b64().decode(body["client_message"].as_str().unwrap()).unwrap();
    let sm = opaque_protocol::server_registration_start(&setup, &msg, b"anna@example.eu").unwrap();
    f.on_register_start(&ok(json!({ "server_message": b64().encode(sm) })))
        .unwrap();
    f.on_register_finish(&ok(json!({ "user_id": "u1", "session_token": "s1" })))
        .unwrap()
}

/// The draft opened the way a client of this account would.
fn open_draft(draft: &KeyEntryDraft, master: &MasterKey) -> KeyEntry {
    let root = crate::product_keys::derive_product_key(master, crate::product_keys::Product::Pass).unwrap();
    let key = crate::key_entry::unwrap_vault_key(&root, &draft.vault_id, &draft.wrapped_key).unwrap();
    let ids = FixedIds::derive(&root);
    assert_eq!((draft.vault_id, draft.item_id), (ids.vault_id(), ids.item_id()));
    let meta = crate::key_entry::open_vault_meta(&key, &draft.vault_id, &draft.encrypted_meta).unwrap();
    assert_eq!(meta.name, "Personal");
    crate::key_entry::open_item(&key, &draft.vault_id, &draft.item_id, &draft.ciphertext)
        .unwrap()
        .0
}

#[test]
fn the_key_entry_draft_is_given_once_and_only_when_the_account_exists() {
    let mut f = to_verified(false);
    let words = Zeroizing::new(
        f.phrase_words()
            .unwrap()
            .iter()
            .map(|w| w.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );
    f.acknowledge_phrase_saved().unwrap();
    assert!(f.ceremony.phrase().is_err(), "unreadable after the tick");
    assert!(f.key_entry_draft("https://api.example", 5).unwrap().is_none());
    set_password(&mut f, false);
    assert!(f.key_entry_draft("https://api.example", 5).unwrap().is_none());
    let created = register(&mut f);

    let draft = f.key_entry_draft("https://api.example", 5).unwrap().unwrap();
    assert!(f.key_entry_draft("https://api.example", 5).unwrap().is_none());

    let entry = open_draft(&draft, &created.master_key);
    assert!(
        entry.field("Master key") == Some(words.as_str()),
        "the words of this sign-up"
    );
    assert_eq!(entry.field("Email"), Some("anna@example.eu"));
    assert_eq!(entry.field("User ID"), Some("u1"));
    assert_eq!(entry.field("API base"), Some("https://api.example"));
    assert_eq!(entry.field("Password"), None);

    let bytes = draft.to_bytes();
    assert!(KeyEntryDraft::from_bytes(&bytes).unwrap() == draft);
    let dbg = format!("{draft:?} {f:?} {entry:?}");
    assert!(!dbg.contains(words.as_str()) && !dbg.contains("anna@"));
    assert!(!String::from_utf8(bytes).unwrap().contains(words.as_str()));
}

#[test]
fn typed_existing_words_give_a_draft_and_a_wipe_leaves_none() {
    let (phrase, master) = crate::recovery::generate_recovery_phrase().unwrap();
    for wiped in [false, true] {
        let mut f = to_verified(false);
        f.adopt_phrase(&phrase).unwrap();
        set_password(&mut f, false);
        register(&mut f);
        if wiped {
            f.wipe();
        }
        let draft = f.key_entry_draft("https://api.example", 5).unwrap();
        assert_eq!(draft.is_none(), wiped);
        if let Some(d) = draft {
            assert!(open_draft(&d, &master).proven_words(&master).is_some());
        }
    }
}

#[test]
fn typed_back_words_give_a_draft_too() {
    let mut f = to_password(false);
    let created = register(&mut f);
    let draft = f.key_entry_draft("https://api.example", 5).unwrap().unwrap();
    assert!(
        open_draft(&draft, &created.master_key)
            .proven_words(&created.master_key)
            .is_some()
    );
}
