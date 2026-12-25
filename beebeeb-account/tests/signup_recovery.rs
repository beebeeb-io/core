//! Sign-up, create-on-adopted-words and recovery against a fake server that runs core's own OPAQUE
//! server half (moved from Pass `tests/account.rs`).

use std::cell::RefCell;
use std::rc::Rc;

use beebeeb_account::recovery::{recover_finish, recover_start, recover_verify};
use beebeeb_account::signup::{Created, SignUp, create_with_words};
use beebeeb_account::{AccountError, AccountHttp};
use beebeeb_core::auth_flow::step_up::{StepUp, StepUpPurpose, StepUpStep};
use beebeeb_core::auth_flow::{HttpResponse, Method};
use beebeeb_core::onboarding::breach::BreachQuery;
use beebeeb_core::opaque_protocol as op;
use beebeeb_core::recovery::{generate_recovery_phrase, recover_from_phrase};
use serde_json::{Value, json};

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut f = std::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (the fake server's side of core's wire format).
fn b64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
fn unb64(v: &Value) -> Vec<u8> {
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::new();
    for ch in v.as_str().unwrap().bytes().filter(|b| *b != b'=') {
        bits = bits << 6 | B64.iter().position(|b| *b == ch).expect("base64") as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

const EMAIL: &str = "anna@example.eu";
const GOOD_CODE: &str = "12345678";
const PW: &str = "a long fresh password 4711";
const PAD: &str = "00000000000000000000000000000000001";
const BREACHED: &str = "correct horse battery staple";

struct Server {
    setup: Vec<u8>,
    token: Option<String>,
    password_file: Option<Vec<u8>>,
    recovery_check: Option<String>,
    login_state: Option<Vec<u8>>,
    reg_email: String,
    calls: Vec<String>,
    breach_prefixes: Vec<String>,
    /// Finalize answers without a session (a two-step account).
    finalize_without_session: bool,
    /// The transport sends the capabilities; a two-step account then gets a second step.
    declares: bool,
}

#[derive(Clone)]
struct Fake {
    s: Rc<RefCell<Server>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            s: Rc::new(RefCell::new(Server {
                setup: op::create_server_setup(),
                token: None,
                password_file: None,
                recovery_check: None,
                login_state: None,
                reg_email: String::new(),
                calls: vec![],
                breach_prefixes: vec![],
                finalize_without_session: false,
                declares: false,
            })),
        }
    }
    fn called(&self, path: &str) -> bool {
        self.s.borrow().calls.iter().any(|c| c == path)
    }
}

impl AccountHttp for Fake {
    fn declares_capabilities(&self) -> bool {
        self.s.borrow().declares
    }

    async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        headers: &[(&str, &str)],
    ) -> Result<(u16, String), AccountError> {
        assert_eq!(path, "/v1/auth/recover-with-phrase-finalize");
        assert_eq!(headers, [("X-Beebeeb-Capabilities", "reset-2fa")]);
        let (status, _) = self.request(method, path, body).await?;
        Ok((
            status,
            json!({ "requires_2fa": true, "partial_token": "pt" }).to_string(),
        ))
    }

    async fn request(&self, method: &str, path: &str, body: Option<String>) -> Result<(u16, String), AccountError> {
        let mut s = self.s.borrow_mut();
        s.calls.push(path.to_string());
        let b: Value = body
            .as_deref()
            .map(|b| serde_json::from_str(b).unwrap())
            .unwrap_or(Value::Null);
        let ok = |v: Value| Ok((200, v.to_string()));
        let no = |st: u16, code: &str| Ok((st, json!({ "error": code }).to_string()));
        if let Some(prefix) = path.strip_prefix("/v1/auth/pwned-range/") {
            assert_eq!(method, "GET");
            s.breach_prefixes.push(prefix.to_string());
            let h = BreachQuery::from_password(BREACHED);
            let text = if prefix == h.prefix() {
                format!("{}:9\n{PAD}:1\n", h.suffix())
            } else {
                format!("{PAD}:1\n")
            };
            return Ok((200, text));
        }
        match path {
            "/v1/onboarding" => ok(json!({ "policy": {
                "password": { "min_length": 12, "breach_check": { "endpoint": "/api/v1/auth/pwned-range/{prefix}", "fail_open": false } },
                "recovery_phrase": { "verify_word_count": 3 },
                "email_code": { "length": 8, "ttl_seconds": 900, "resend_after_seconds": 60 },
                "terms": { "version": "2026-10" }
            }})),
            "/v1/auth/signup/email-start" => Ok((202, "{}".into())),
            "/v1/auth/signup/email-verify" => {
                if b["code"] == GOOD_CODE {
                    ok(json!({ "signup_ticket": "tkt" }))
                } else {
                    no(400, "invalid_code")
                }
            }
            "/v1/opaque/register-start" => {
                assert_eq!(b["signup_ticket"], "tkt");
                s.reg_email = b["email"].as_str().unwrap().to_string();
                let m = op::server_registration_start(&s.setup, &unb64(&b["client_message"]), s.reg_email.as_bytes())
                    .unwrap();
                ok(json!({ "server_message": b64(&m) }))
            }
            "/v1/opaque/register-finish" => {
                s.password_file = Some(op::server_registration_finish(&unb64(&b["client_message"])).unwrap());
                s.recovery_check = Some(b["recovery_check"].as_str().unwrap().to_string());
                s.token = Some("sess-1".into());
                ok(json!({ "user_id": "u1", "session_token": "sess-1" }))
            }
            "/v1/account/terms-acceptance" => {
                assert_eq!(b["version"], "2026-10");
                ok(json!({}))
            }
            "/v1/auth/recover-with-phrase-start" => {
                if Some(b["recovery_check"].as_str().unwrap().to_string()) == s.recovery_check {
                    ok(json!({ "recovery_token": "rt" }))
                } else {
                    no(401, "invalid_recovery")
                }
            }
            "/v1/auth/recover-opaque-register" => {
                assert_eq!(b["recovery_token"], "rt");
                let m =
                    op::server_registration_start(&s.setup, &unb64(&b["client_message"]), EMAIL.as_bytes()).unwrap();
                ok(json!({ "server_message": b64(&m) }))
            }
            "/v1/auth/recover-with-phrase-finalize" => {
                s.password_file = Some(op::server_registration_finish(&unb64(&b["opaque_registration"])).unwrap());
                if s.finalize_without_session {
                    return ok(json!({ "requires_2fa": true }));
                }
                s.token = Some("sess-2".into());
                ok(json!({ "session_token": "sess-2" }))
            }
            "/v1/auth/2fa/verify" => {
                assert_eq!(b["partial_token"], "pt");
                if b["code"] == "123456" {
                    ok(json!({ "session_token": "sess-3" }))
                } else {
                    no(401, "unauthorized")
                }
            }
            "/v1/auth/confirm-opaque-start" => {
                let file = s.password_file.clone().unwrap();
                let r =
                    op::server_login_start(&s.setup, &file, &unb64(&b["client_message"]), EMAIL.as_bytes()).unwrap();
                s.login_state = Some(r.state.clone());
                ok(json!({ "server_message": b64(&r.message), "server_state": "st", "ksf_version": 1 }))
            }
            "/v1/auth/confirm-opaque-finish" => {
                let st = s.login_state.take().unwrap();
                match op::server_login_finish(&st, &unb64(&b["client_message"])) {
                    Ok(_) => ok(json!({ "confirmation_token": "confirm-xyz", "expires_at": 0 })),
                    Err(_) => no(401, "invalid_credentials"),
                }
            }
            other => panic!("unexpected call {method} {other}"),
        }
    }
    fn set_session_token(&self, token: Option<&str>) {
        self.s.borrow_mut().token = token.map(str::to_string);
    }
}

/// Email, code and terms done: the master key comes next.
async fn to_words(fake: &Fake) -> SignUp<Fake> {
    let mut su = SignUp::start(fake.clone(), EMAIL).await.unwrap();
    su.verify_email("1234 5678").await.unwrap();
    su.accept_terms();
    su
}

fn answers(su: &SignUp<Fake>, words: &[String]) -> Vec<(usize, String)> {
    su.challenge_positions()
        .into_iter()
        .map(|p| (p, words[p - 1].to_uppercase()))
        .collect()
}

async fn signed_up(fake: &Fake) -> (Created, Vec<String>) {
    let mut su = to_words(fake).await;
    let words = su.phrase();
    assert!(su.confirm_words(&answers(&su, &words)));
    su.set_password(PW).await.unwrap();
    (su.finish("Anna's laptop").await.unwrap(), words)
}

#[test]
fn signup_happy_path_signs_in_and_unlocks() {
    block_on(async {
        let fake = Fake::new();
        let (created, words) = signed_up(&fake).await;
        assert_eq!(words.len(), 12);
        assert_eq!(created.user_id, "u1");
        assert_eq!(created.session_token.as_str(), "sess-1");
        assert_eq!(fake.s.borrow().token.as_deref(), Some("sess-1"));
        assert!(fake.called("/v1/account/terms-acceptance"));
        // The breach check sent a 5-hex prefix, never the password.
        let prefixes = fake.s.borrow().breach_prefixes.clone();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].len(), 5);
        // The words shown are the master key the account was made on.
        let from_words = recover_from_phrase(&words.join(" ")).unwrap();
        assert_eq!(*from_words.to_bytes(), *created.master_key.to_bytes());
        // The new password signs in.
        assert!(step_up(&fake, PW).await.is_ok());
    });
}

#[test]
fn wrong_verify_code_is_refused() {
    block_on(async {
        let fake = Fake::new();
        let mut su = SignUp::start(fake.clone(), EMAIL).await.unwrap();
        let e = su.verify_email("00000000").await.unwrap_err();
        assert_eq!(e.to_string(), "auth: wrong_code");
        // A malformed code never reaches the server.
        let before = fake.s.borrow().calls.len();
        assert!(su.verify_email("12").await.is_err());
        assert_eq!(fake.s.borrow().calls.len(), before);
        // The password step stays closed without a verified email.
        su.accept_terms();
        assert!(su.set_password(PW).await.is_err());
        su.verify_email(GOOD_CODE).await.unwrap();
        su.resend_code().await.unwrap();
    });
}

#[test]
fn breached_and_short_passwords_are_refused() {
    block_on(async {
        let fake = Fake::new();
        let mut su = to_words(&fake).await;
        let words = su.phrase();
        assert!(su.confirm_words(&answers(&su, &words)));
        assert_eq!(
            su.set_password(BREACHED).await.unwrap_err().to_string(),
            "auth: password_breached"
        );
        let short = su.set_password("short").await.unwrap_err().to_string();
        assert!(short.starts_with("auth: password_too_short"), "{short}");
        su.set_password(PW).await.unwrap();
    });
}

#[test]
fn password_needs_the_terms() {
    block_on(async {
        let fake = Fake::new();
        let mut su = SignUp::start(fake.clone(), EMAIL).await.unwrap();
        su.verify_email(GOOD_CODE).await.unwrap();
        // No words before the terms are accepted either.
        assert!(su.phrase().is_empty());
        assert_eq!(
            su.set_password(PW).await.unwrap_err().to_string(),
            "auth: terms_not_accepted"
        );
    });
}

#[test]
fn password_before_the_words_are_confirmed_is_refused() {
    block_on(async {
        let fake = Fake::new();
        let mut su = to_words(&fake).await;
        assert_eq!(su.phrase().len(), 12);
        assert_eq!(
            su.set_password(PW).await.unwrap_err().to_string(),
            "auth: master_key_first"
        );
        // Wrong words do not open it either.
        let wrong: Vec<(usize, String)> = su
            .challenge_positions()
            .into_iter()
            .map(|p| (p, "zebra".into()))
            .collect();
        assert!(!su.confirm_words(&wrong));
        assert_eq!(
            su.set_password(PW).await.unwrap_err().to_string(),
            "auth: master_key_first"
        );
        assert!(fake.s.borrow().breach_prefixes.is_empty());
    });
}

#[test]
fn wrong_confirm_words_block_the_account() {
    block_on(async {
        let fake = Fake::new();
        let mut su = to_words(&fake).await;
        let words = su.phrase();
        assert_eq!(su.challenge_positions().len(), 3);
        let wrong: Vec<(usize, String)> = su
            .challenge_positions()
            .into_iter()
            .map(|p| (p, "zebra".into()))
            .collect();
        assert!(!su.confirm_words(&wrong));
        // A missing position is wrong too.
        assert!(!su.confirm_words(&answers(&su, &words)[..2]));
        // Finishing without the words must not create an account.
        assert!(su.finish("laptop").await.is_err());
        assert!(!fake.called("/v1/opaque/register-start"));
    });
}

#[test]
fn wrong_confirm_words_can_be_retried() {
    block_on(async {
        let fake = Fake::new();
        let mut su = to_words(&fake).await;
        let words = su.phrase();
        let wrong: Vec<(usize, String)> = su
            .challenge_positions()
            .into_iter()
            .map(|p| (p, "zebra".into()))
            .collect();
        assert!(!su.confirm_words(&wrong));
        assert!(su.confirm_words(&answers(&su, &words)));
        su.set_password(PW).await.unwrap();
        su.finish("laptop").await.unwrap();
    });
}

#[test]
fn recovery_with_a_wrong_phrase_changes_nothing() {
    block_on(async {
        let fake = Fake::new();
        let (_auth, words) = signed_up(&fake).await;
        let (other, _) = generate_recovery_phrase().unwrap();
        let e = recover_start(&fake, EMAIL, &other).await.unwrap_err();
        assert_eq!(e.to_string(), "auth: phrase_not_accepted");
        // Nothing to finish.
        assert!(recover_finish(&fake, PW).await.is_err());
        assert!(!fake.called("/v1/auth/recover-opaque-register"));
        // Not 12 words never reaches the server.
        let _ = words;
        assert!(recover_start(&fake, EMAIL, "one two three").await.is_err());
        let calls = fake
            .s
            .borrow()
            .calls
            .iter()
            .filter(|c| c.ends_with("recover-with-phrase-start"))
            .count();
        assert_eq!(calls, 1);
    });
}

#[test]
fn recovery_with_the_phrase_sets_a_new_password_and_signs_in() {
    block_on(async {
        let fake = Fake::new();
        let (_auth, words) = signed_up(&fake).await;
        fake.s.borrow_mut().token = None;
        recover_start(&fake, EMAIL, &words.join(" ")).await.unwrap();
        // A breached new password is refused and the recovery stays open for a retry.
        let e = recover_finish(&fake, BREACHED).await.unwrap_err();
        assert_eq!(e.to_string(), "auth: password_breached");
        let new_pw = "another fresh password 9";
        recover_finish(&fake, new_pw).await.unwrap();
        assert_eq!(fake.s.borrow().token.as_deref(), Some("sess-2"));
        // The new password now answers a step-up; the old one does not.
        assert!(step_up(&fake, new_pw).await.is_ok());
        assert!(step_up(&fake, PW).await.is_err());
        // A finished recovery leaves nothing to finish again.
        assert!(recover_finish(&fake, new_pw).await.is_err());
    });
}

/// Proves `password` against the fake's password file with core's step-up (the step-up module of
/// this crate is another task's): Ok when the server confirms.
async fn step_up(fake: &Fake, password: &str) -> Result<(), String> {
    let (mut flow, mut req) = StepUp::start(password.as_bytes(), StepUpPurpose::Generic).map_err(|e| e.to_string())?;
    loop {
        let method = match req.method {
            Method::Post => "POST",
            _ => panic!("step-up only posts"),
        };
        let path = req.path.strip_prefix("/api").unwrap_or(&req.path).to_string();
        let (status, text) = fake
            .request(method, &path, req.body.as_ref().map(|b| b.to_string()))
            .await
            .unwrap();
        match flow
            .on_response(HttpResponse::from_text(status, &text, None))
            .map_err(|e| e.to_string())?
        {
            StepUpStep::Send(next) => req = next,
            StepUpStep::Confirmed(_) => return Ok(()),
        }
    }
}

#[test]
fn create_with_words_refuses_a_wrong_word_before_any_request() {
    block_on(async {
        let fake = Fake::new();
        let (phrase, master) = generate_recovery_phrase().unwrap();
        // Another key's words, and the right words with one word swapped: no request, no account.
        let (other, _) = generate_recovery_phrase().unwrap();
        let mut swapped: Vec<&str> = phrase.split(' ').collect();
        swapped[4] = if swapped[4] == "zebra" { "abandon" } else { "zebra" };
        for words in [other, swapped.join(" ")] {
            let e = create_with_words(&fake, EMAIL, PW, GOOD_CODE, &words, &master)
                .await
                .err()
                .expect("refused");
            assert!(e.to_string().starts_with("auth: "), "{e}");
        }
        let e = create_with_words(
            &fake,
            EMAIL,
            PW,
            GOOD_CODE,
            &generate_recovery_phrase().unwrap().0,
            &master,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(e.to_string(), "auth: wrong_key");
        assert!(fake.s.borrow().calls.is_empty());
        assert!(fake.s.borrow().token.is_none());
    });
}

#[test]
fn create_with_words_makes_the_account_on_the_given_key() {
    block_on(async {
        let fake = Fake::new();
        let (phrase, master) = generate_recovery_phrase().unwrap();
        // Messy input (case, extra spaces) is the same words.
        let messy = format!("  {}  ", phrase.to_uppercase().replacen(' ', "   ", 2));
        let created = create_with_words(&fake, EMAIL, PW, GOOD_CODE, &messy, &master)
            .await
            .unwrap();
        assert_eq!(*created.master_key.to_bytes(), *master.to_bytes());
        assert_eq!(created.user_id, "u1");
        assert_eq!(fake.s.borrow().token.as_deref(), Some("sess-1"));
        // The code was mailed before: no new mail; the terms are recorded.
        assert!(!fake.called("/v1/auth/signup/email-start"));
        assert!(fake.called("/v1/account/terms-acceptance"));
        assert_eq!(fake.s.borrow().breach_prefixes.len(), 1);
        // The words recover this account.
        fake.s.borrow_mut().token = None;
        recover_start(&fake, EMAIL, &phrase).await.unwrap();
        recover_finish(&fake, "another fresh password 9").await.unwrap();
        assert_eq!(fake.s.borrow().token.as_deref(), Some("sess-2"));
    });
}

#[test]
fn create_with_words_refuses_a_breached_password_and_a_wrong_code() {
    block_on(async {
        let fake = Fake::new();
        let (phrase, master) = generate_recovery_phrase().unwrap();
        let e = create_with_words(&fake, EMAIL, BREACHED, GOOD_CODE, &phrase, &master)
            .await
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "auth: password_breached");
        let e = create_with_words(&fake, EMAIL, PW, "00000000", &phrase, &master)
            .await
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "auth: wrong_code");
        assert!(!fake.called("/v1/opaque/register-start"));
    });
}

#[test]
fn a_two_step_account_is_told_to_sign_in() {
    block_on(async {
        let fake = Fake::new();
        let (_created, words) = signed_up(&fake).await;
        fake.s.borrow_mut().token = None;
        fake.s.borrow_mut().finalize_without_session = true;
        recover_start(&fake, EMAIL, &words.join(" ")).await.unwrap();
        let e = recover_finish(&fake, "another fresh password 9").await.unwrap_err();
        assert_eq!(e.to_string(), "auth: sign_in_required");
        assert!(fake.s.borrow().token.is_none());
    });
}

#[test]
fn a_transport_that_declares_goes_on_to_the_second_step() {
    block_on(async {
        let fake = Fake::new();
        let (_created, words) = signed_up(&fake).await;
        {
            let mut s = fake.s.borrow_mut();
            s.token = None;
            s.finalize_without_session = true;
            s.declares = true;
        }
        recover_start(&fake, EMAIL, &words.join(" ")).await.unwrap();
        let e = recover_finish(&fake, "another fresh password 9").await.unwrap_err();
        assert_eq!(e.to_string(), "auth: second_factor_required");
        let e = recover_verify(&fake, "000000").await.unwrap_err();
        assert_eq!(e.to_string(), "auth: wrong_code");
        recover_verify(&fake, "123 456").await.unwrap();
        assert_eq!(fake.s.borrow().token.as_deref(), Some("sess-3"));
        assert!(recover_verify(&fake, "123456").await.is_err());
    });
}
