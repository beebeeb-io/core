//! Account creation, phrase recovery and a new password from an emailed link for mobile
//! (`beebeeb_core::signup_flow`, `beebeeb_core::recovery_flow`, `beebeeb_core::set_password_flow`),
//! in the style of [`crate::auth_flow`]. Thin: each object wraps
//! one core flow and converts requests and responses; no rule lives here. The app's transport
//! sends each [`AuthHttpRequest`] and passes the answer back as an [`AuthHttpResponse`].
//!
//! Secrets: the password, the phrase and the email ticket stay inside core. The 12 words leave
//! once, for the one-time display (`phrase_words`); the session token and the master key leave
//! once, at the end, for the app's credential store.
use std::sync::{Arc, Mutex};

use beebeeb_core::auth_flow::{HttpRequest, HttpResponse};
use beebeeb_core::recovery_flow::{self as rf, PhraseRecovery, Recovered};
use beebeeb_core::set_password_flow::{SetPasswordDone, SetPasswordFlow};
use beebeeb_core::signup_flow::{Created, SignupError, SignupFlow, SignupPolicy};
use zeroize::Zeroizing;

use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse, into, out};
use crate::{BreachVerdictDto, MasterKeyHandle, PasswordEvaluationDto};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SignupFlowFfiError {
    /// `code` is `SignupError::code()` (`wrong_code`, `password_breached`, …).
    #[error("{code}")]
    Flow {
        code: String,
        retry_after_secs: Option<u64>,
    },
}

impl From<SignupError> for SignupFlowFfiError {
    fn from(e: SignupError) -> Self {
        Self::Flow {
            code: e.code().to_owned(),
            retry_after_secs: e.retry_after_secs(),
        }
    }
}

fn wrong_state() -> SignupFlowFfiError {
    SignupError::WrongState.into()
}

/// The request for the server's sign-up policy (`GET /api/v1/onboarding`).
#[uniffi::export]
pub fn signup_policy_request() -> AuthHttpRequest {
    out(SignupPolicy::request())
}

/// 0-based positions of words that are not BIP39 words (DW-A47's per-word hint).
#[uniffi::export]
pub fn recovery_unknown_word_positions(words: Vec<String>) -> Vec<u32> {
    let words: Vec<Zeroizing<String>> = words.into_iter().map(Zeroizing::new).collect();
    rf::unknown_word_positions(&words)
}

fn policy(response: AuthHttpResponse) -> Result<SignupPolicy, SignupFlowFfiError> {
    Ok(SignupPolicy::from_response(&into(response))?)
}

/// The numbers and links of the sign-up screens. A link that is not Beebeeb's own is left out.
#[derive(uniffi::Record)]
pub struct SignupPolicyFfi {
    pub min_length: u32,
    pub code_length: u32,
    pub code_ttl_secs: u32,
    pub resend_after_secs: u32,
    pub terms_version: Option<String>,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
}

/// Read the answer to [`signup_policy_request`] for the screens. The flows take the answer itself.
#[uniffi::export]
pub fn signup_policy_parse(response: AuthHttpResponse) -> Result<SignupPolicyFfi, SignupFlowFfiError> {
    let p = policy(response)?;
    Ok(SignupPolicyFfi {
        min_length: p.min_length,
        code_length: p.code_length,
        code_ttl_secs: p.code_ttl_secs,
        resend_after_secs: p.resend_after_secs,
        terms_version: p.terms_version,
        terms_url: p.terms_url,
        privacy_url: p.privacy_url,
    })
}

/// The account exists: store both in the credential store, then drop them.
#[derive(uniffi::Record)]
pub struct SignupCreatedFfi {
    pub session_token: String,
    pub user_id: String,
    /// The master key as a handle; `seal_for_device` once, to persist it.
    pub master_key: Arc<MasterKeyHandle>,
}

impl From<Created> for SignupCreatedFfi {
    fn from(created: Created) -> Self {
        Self {
            session_token: created.session_token.to_string(),
            user_id: created.user_id,
            master_key: MasterKeyHandle::new(created.master_key),
        }
    }
}

// ── Sign-up ──────────────────────────────────────────────────────────────────

/// One account creation, from the email to the first session.
#[derive(uniffi::Object)]
pub struct SignupFlowHandle {
    inner: Mutex<SignupFlow>,
}

impl SignupFlowHandle {
    fn with<T>(&self, f: impl FnOnce(&mut SignupFlow) -> Result<T, SignupError>) -> Result<T, SignupFlowFfiError> {
        let mut flow = self.inner.lock().map_err(|_| wrong_state())?;
        Ok(f(&mut flow)?)
    }
}

#[uniffi::export]
impl SignupFlowHandle {
    /// Start from the answer to [`signup_policy_request`].
    #[uniffi::constructor]
    pub fn new(policy_response: AuthHttpResponse) -> Result<Arc<Self>, SignupFlowFfiError> {
        Ok(Arc::new(Self {
            inner: Mutex::new(SignupFlow::new(policy(policy_response)?)),
        }))
    }

    /// Whether sign-up on this server needs a pilot key: ask for it before the email.
    pub fn pilot_key_required(&self) -> Result<bool, SignupFlowFfiError> {
        self.with(|f| Ok(f.policy().pilot_key_required))
    }

    /// The pilot key the person typed; empty takes it back. A wrong or missing one is refused with
    /// the code `pilot_key_required` at `on_code_sent`.
    pub fn set_pilot_key(&self, key: String) -> Result<(), SignupFlowFfiError> {
        let key = Zeroizing::new(key);
        self.with(|f| {
            f.set_pilot_key(&key);
            Ok(())
        })
    }

    pub fn send_code(&self, email: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.with(|f| f.send_code(&email)).map(out)
    }

    pub fn on_code_sent(&self, response: AuthHttpResponse) -> Result<(), SignupFlowFfiError> {
        self.with(|f| f.on_code_sent(&into(response)))
    }

    pub fn verify_code(&self, code: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        let code = Zeroizing::new(code);
        self.with(|f| f.verify_code(&code)).map(out)
    }

    pub fn on_code_verified(&self, response: AuthHttpResponse) -> Result<(), SignupFlowFfiError> {
        self.with(|f| f.on_code_verified(&into(response)))
    }

    pub fn evaluate(&self, password: String) -> Result<PasswordEvaluationDto, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.evaluate(&password).into()))
    }

    /// The breach request for this password; `None` when the policy declares no check.
    pub fn breach_request(&self, password: String) -> Result<Option<AuthHttpRequest>, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.breach_request(&password).map(out)))
    }

    /// `status` is `None` when the breach endpoint gave no answer at all.
    pub fn on_breach_response(
        &self,
        status: Option<u16>,
        body: String,
    ) -> Result<Option<BreachVerdictDto>, SignupFlowFfiError> {
        self.with(|f| Ok(f.on_breach_response(status, &body).map(Into::into)))
    }

    pub fn set_password(
        &self,
        password: String,
        confirmation: String,
    ) -> Result<PasswordEvaluationDto, SignupFlowFfiError> {
        let (password, confirmation) = (Zeroizing::new(password), Zeroizing::new(confirmation));
        self.with(|f| f.set_password(&password, &confirmation).map(Into::into))
    }

    /// The gate of `set_password`, in whatever step the words are. Nothing is kept: `set_password`
    /// with the same password comes once the words are saved.
    pub fn check_password(
        &self,
        password: String,
        confirmation: String,
    ) -> Result<PasswordEvaluationDto, SignupFlowFfiError> {
        let (password, confirmation) = (Zeroizing::new(password), Zeroizing::new(confirmation));
        self.with(|f| f.check_password(&password, &confirmation).map(Into::into))
    }

    /// The device's stable hardware id (a UUID), before `on_register_start`.
    pub fn set_hardware_id(&self, hardware_id: String) -> Result<(), SignupFlowFfiError> {
        self.with(|f| f.set_hardware_id(&hardware_id))
    }

    /// The 12 words, for the one-time display. The same words on every call.
    pub fn phrase_words(&self) -> Result<Vec<String>, SignupFlowFfiError> {
        self.with(|f| Ok(f.phrase_words()?.iter().map(|w| w.to_string()).collect()))
    }

    /// Take an existing master key instead of a new one; counts as confirmed.
    pub fn adopt_phrase(&self, phrase: String) -> Result<(), SignupFlowFfiError> {
        let phrase = Zeroizing::new(phrase);
        self.with(|f| f.adopt_phrase(&phrase))
    }

    pub fn acknowledge_phrase(&self) -> Result<(), SignupFlowFfiError> {
        self.with(SignupFlow::acknowledge_phrase)
    }

    /// The "I saved it" tick in place of confirming words. Refused until the phrase was read;
    /// the phrase is unavailable afterwards.
    pub fn acknowledge_phrase_saved(&self) -> Result<(), SignupFlowFfiError> {
        self.with(SignupFlow::acknowledge_phrase_saved)
    }

    /// 1-based word positions to ask for.
    pub fn challenge_positions(&self) -> Result<Vec<u32>, SignupFlowFfiError> {
        self.with(|f| f.challenge_positions())
    }

    pub fn confirm_phrase(&self, answers: Vec<String>) -> Result<(), SignupFlowFfiError> {
        let answers: Vec<Zeroizing<String>> = answers.into_iter().map(Zeroizing::new).collect();
        self.with(|f| f.confirm_phrase(&answers))
    }

    pub fn register_start(&self) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.with(SignupFlow::register_start).map(out)
    }

    pub fn on_register_start(&self, response: AuthHttpResponse) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.with(|f| f.on_register_start(&into(response))).map(out)
    }

    pub fn on_register_finish(&self, response: AuthHttpResponse) -> Result<SignupCreatedFfi, SignupFlowFfiError> {
        self.with(|f| f.on_register_finish(&into(response)).map(Into::into))
    }

    /// In place of `on_register_finish` when no answer came: the answer of the sign-in with the new
    /// password that found the account, or `None` when there is none, after which `register_start`
    /// can be asked for again.
    pub fn on_register_unanswered(
        &self,
        session: Option<AuthHttpResponse>,
    ) -> Result<Option<SignupCreatedFfi>, SignupFlowFfiError> {
        let session: Option<HttpResponse> = session.map(into);
        self.with(|f| Ok(f.on_register_unanswered(session.as_ref())?.map(Into::into)))
    }

    /// Record the accepted terms version once signed in; `None` when the policy names none.
    pub fn terms_request(&self) -> Result<Option<AuthHttpRequest>, SignupFlowFfiError> {
        self.with(|f| Ok(f.terms_request().map(out)))
    }

    /// The new account's key entry, sealed, for `KeyEntryFlowHandle.store_draft`. Given once,
    /// after `on_register_finish`; `None` before that and on every later call. It holds no
    /// readable word.
    pub fn key_entry_draft(&self, api_base: String, now_ms: i64) -> Result<Option<Vec<u8>>, SignupFlowFfiError> {
        self.with(|f| Ok(f.key_entry_draft(&api_base, now_ms)?.map(|d| d.to_bytes())))
    }

    /// Forget everything (the person left the flow).
    pub fn wipe(&self) {
        if let Ok(mut f) = self.inner.lock() {
            f.wipe();
        }
    }
}

// ── Recovery with the 12 words ───────────────────────────────────────────────

#[derive(uniffi::Enum)]
pub enum RecoveredFfi {
    /// Signed in with the new password: store both, then drop them.
    SignedIn {
        session_token: String,
        master_key: Arc<MasterKeyHandle>,
    },
    /// The password changed and two-factor is on: call `verify_request(code)`.
    SecondFactor,
    /// The password changed; a normal sign-in comes next (an older server, or a request that was sent
    /// without its `capabilities`).
    SignInRequired,
}

impl From<Recovered> for RecoveredFfi {
    fn from(recovered: Recovered) -> Self {
        match recovered {
            Recovered::SignedIn {
                session_token,
                master_key,
            } => Self::SignedIn {
                session_token: session_token.to_string(),
                master_key: MasterKeyHandle::new(master_key),
            },
            Recovered::SecondFactor => Self::SecondFactor,
            Recovered::SignInRequired => Self::SignInRequired,
        }
    }
}

/// One recovery: the phrase is checked by the server, then a new password is registered.
#[derive(uniffi::Object)]
pub struct PhraseRecoveryHandle {
    inner: Mutex<PhraseRecovery>,
    first: Mutex<Option<HttpRequest>>,
}

impl PhraseRecoveryHandle {
    fn with<T>(&self, f: impl FnOnce(&mut PhraseRecovery) -> Result<T, SignupError>) -> Result<T, SignupFlowFfiError> {
        let mut flow = self.inner.lock().map_err(|_| wrong_state())?;
        Ok(f(&mut flow)?)
    }
}

#[uniffi::export]
impl PhraseRecoveryHandle {
    /// DW-A47: the master key is derived from the phrase here; `start()` gives the check request.
    #[uniffi::constructor]
    pub fn new(
        policy_response: AuthHttpResponse,
        email: String,
        phrase: String,
    ) -> Result<Arc<Self>, SignupFlowFfiError> {
        let phrase = Zeroizing::new(phrase);
        let (flow, first) = PhraseRecovery::start(policy(policy_response)?, &email, &phrase)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(flow),
            first: Mutex::new(Some(first)),
        }))
    }

    pub fn start(&self) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.first
            .lock()
            .map_err(|_| wrong_state())?
            .take()
            .map(out)
            .ok_or_else(wrong_state)
    }

    pub fn on_start_response(&self, response: AuthHttpResponse) -> Result<(), SignupFlowFfiError> {
        self.with(|f| f.on_start_response(&into(response)))
    }

    pub fn evaluate(&self, password: String) -> Result<PasswordEvaluationDto, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.evaluate(&password).into()))
    }

    pub fn breach_request(&self, password: String) -> Result<Option<AuthHttpRequest>, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.breach_request(&password).map(out)))
    }

    pub fn on_breach_response(
        &self,
        status: Option<u16>,
        body: String,
    ) -> Result<Option<BreachVerdictDto>, SignupFlowFfiError> {
        self.with(|f| Ok(f.on_breach_response(status, &body).map(Into::into)))
    }

    /// DW-A49: the same rules as sign-up, then the re-registration request.
    pub fn set_password(&self, password: String, confirmation: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        let (password, confirmation) = (Zeroizing::new(password), Zeroizing::new(confirmation));
        self.with(|f| f.set_password(&password, &confirmation)).map(out)
    }

    /// The finalize request: send its `capabilities`, or an account with two-factor on ends in
    /// `SignInRequired`.
    pub fn on_register_response(&self, response: AuthHttpResponse) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.with(|f| f.on_register_response(&into(response))).map(out)
    }

    /// The last step without two-factor; the handle is spent after `SignedIn` and `SignInRequired`.
    pub fn on_finalize_response(&self, response: AuthHttpResponse) -> Result<RecoveredFfi, SignupFlowFfiError> {
        self.with(|f| f.on_finalize_response(&into(response)).map(Into::into))
    }

    /// In place of `on_finalize_response` when no answer came: the answer of the sign-in with the new
    /// password that worked, or `None` to go back to `set_password`.
    pub fn on_finalize_unanswered(
        &self,
        session: Option<AuthHttpResponse>,
    ) -> Result<Option<RecoveredFfi>, SignupFlowFfiError> {
        let session: Option<HttpResponse> = session.map(into);
        self.with(|f| Ok(f.on_finalize_unanswered(session.as_ref())?.map(Into::into)))
    }

    /// After `SecondFactor`: the request for a 6-digit authenticator or 8-digit backup code.
    pub fn verify_request(&self, code: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        let code = Zeroizing::new(code);
        self.with(|f| f.verify_request(&code)).map(out)
    }

    /// `SignedIn`, or `wrong_code` (ready for the next code). `partial_token_expired` and
    /// `account_deleted` end the recovery; the new password holds, so signing in is the way on.
    pub fn on_verify_response(&self, response: AuthHttpResponse) -> Result<RecoveredFfi, SignupFlowFfiError> {
        self.with(|f| f.on_verify_response(into(response)).map(Into::into))
    }
}

// ── A new password from an emailed link ─────────────────────────────────────

#[derive(uniffi::Enum)]
pub enum SetPasswordDoneFfi {
    /// Signed in with the new password: store the session token, then drop it.
    SignedIn { session_token: String },
    /// The password changed and two-factor is on: call `verify_request(code)`.
    SecondFactor,
    /// The password changed; a normal sign-in comes next (an older server, or a request that was sent
    /// without its `capabilities`).
    SignInRequired,
}

impl From<SetPasswordDone> for SetPasswordDoneFfi {
    fn from(done: SetPasswordDone) -> Self {
        match done {
            SetPasswordDone::SignedIn { session_token } => Self::SignedIn {
                session_token: session_token.to_string(),
            },
            SetPasswordDone::SecondFactor => Self::SecondFactor,
            SetPasswordDone::SignInRequired => Self::SignInRequired,
        }
    }
}

/// One new password set from an emailed link: no phrase and no master key take part.
#[derive(uniffi::Object)]
pub struct SetPasswordFlowHandle {
    inner: Mutex<SetPasswordFlow>,
}

impl SetPasswordFlowHandle {
    fn with<T>(&self, f: impl FnOnce(&mut SetPasswordFlow) -> Result<T, SignupError>) -> Result<T, SignupFlowFfiError> {
        let mut flow = self.inner.lock().map_err(|_| wrong_state())?;
        Ok(f(&mut flow)?)
    }
}

#[uniffi::export]
impl SetPasswordFlowHandle {
    /// `email` is the account's email (for the second-factor step); `token` comes from the link.
    #[uniffi::constructor]
    pub fn new(
        policy_response: AuthHttpResponse,
        email: String,
        token: String,
    ) -> Result<Arc<Self>, SignupFlowFfiError> {
        let token = Zeroizing::new(token);
        let flow = SetPasswordFlow::new(policy(policy_response)?, &email, &token);
        Ok(Arc::new(Self {
            inner: Mutex::new(flow),
        }))
    }

    pub fn evaluate(&self, password: String) -> Result<PasswordEvaluationDto, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.evaluate(&password).into()))
    }

    pub fn breach_request(&self, password: String) -> Result<Option<AuthHttpRequest>, SignupFlowFfiError> {
        let password = Zeroizing::new(password);
        self.with(|f| Ok(f.breach_request(&password).map(out)))
    }

    pub fn on_breach_response(
        &self,
        status: Option<u16>,
        body: String,
    ) -> Result<Option<BreachVerdictDto>, SignupFlowFfiError> {
        self.with(|f| Ok(f.on_breach_response(status, &body).map(Into::into)))
    }

    /// The same rules as sign-up, then the re-registration request.
    pub fn set_password(&self, password: String, confirmation: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        let (password, confirmation) = (Zeroizing::new(password), Zeroizing::new(confirmation));
        self.with(|f| f.set_password(&password, &confirmation)).map(out)
    }

    /// The finish request: send its `capabilities`, or an account with two-factor on ends in
    /// `SignInRequired`.
    pub fn on_register_response(&self, response: AuthHttpResponse) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        self.with(|f| f.on_register_response(&into(response))).map(out)
    }

    /// The last step without two-factor; the handle is spent after `SignedIn` and `SignInRequired`.
    pub fn on_finalize_response(&self, response: AuthHttpResponse) -> Result<SetPasswordDoneFfi, SignupFlowFfiError> {
        self.with(|f| f.on_finalize_response(&into(response)).map(Into::into))
    }

    /// In place of `on_finalize_response` when no answer came: the answer of the sign-in with the new
    /// password that worked, or `None` to go back to `set_password`.
    pub fn on_finalize_unanswered(
        &self,
        session: Option<AuthHttpResponse>,
    ) -> Result<Option<SetPasswordDoneFfi>, SignupFlowFfiError> {
        let session: Option<HttpResponse> = session.map(into);
        self.with(|f| Ok(f.on_finalize_unanswered(session.as_ref())?.map(Into::into)))
    }

    /// After `SecondFactor`: the request for a 6-digit authenticator or 8-digit backup code.
    pub fn verify_request(&self, code: String) -> Result<AuthHttpRequest, SignupFlowFfiError> {
        let code = Zeroizing::new(code);
        self.with(|f| f.verify_request(&code)).map(out)
    }

    /// `SignedIn`, or `wrong_code` (ready for the next code). `partial_token_expired` and
    /// `account_deleted` end the flow; the new password holds, so signing in is the way on.
    pub fn on_verify_response(&self, response: AuthHttpResponse) -> Result<SetPasswordDoneFfi, SignupFlowFfiError> {
        self.with(|f| f.on_verify_response(into(response)).map(Into::into))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(body: &str) -> AuthHttpResponse {
        AuthHttpResponse {
            status: 200,
            body_json: body.into(),
            retry_after_secs: None,
        }
    }

    #[test]
    fn signup_handle_runs_the_core_steps() {
        let flow = SignupFlowHandle::new(ok(r#"{"policy":{"password":{"min_length":12}}}"#)).unwrap();
        let req = flow.send_code("anna@example.eu".into()).unwrap();
        assert_eq!(
            (req.method.as_str(), req.path.as_str()),
            ("POST", "/api/v1/auth/signup/email-start")
        );
        assert!(!req.needs_session);
        flow.on_code_sent(ok("{}")).unwrap();
        // Ceremony order: the master key is confirmed before the password is taken.
        let words = flow.phrase_words().unwrap();
        assert_eq!(words.len(), 12);
        flow.acknowledge_phrase().unwrap();
        let answers = flow
            .challenge_positions()
            .unwrap()
            .iter()
            .map(|p| words[*p as usize - 1].clone())
            .collect();
        flow.confirm_phrase(answers).unwrap();
        let Err(SignupFlowFfiError::Flow { code, .. }) = flow.set_password("short".into(), "short".into()) else {
            panic!("a short password must be refused")
        };
        assert!(!code.is_empty());
        assert_eq!(signup_policy_request().path, "/api/v1/onboarding");
    }

    #[test]
    fn acknowledge_phrase_saved_needs_the_phrase_read_and_wipes_it() {
        let flow = SignupFlowHandle::new(ok(r#"{"policy":{"password":{"min_length":12}}}"#)).unwrap();
        flow.send_code("anna@example.eu".into()).unwrap();
        flow.on_code_sent(ok("{}")).unwrap();
        assert!(flow.set_password("short".into(), "short".into()).is_err());
        assert!(flow.acknowledge_phrase_saved().is_err());
        assert_eq!(flow.phrase_words().unwrap().len(), 12);
        flow.acknowledge_phrase_saved().unwrap();
        assert!(flow.phrase_words().is_err());
    }

    #[test]
    fn the_policy_gives_the_screens_their_numbers_and_own_links() {
        let body = r#"{"policy":{"password":{"min_length":4},
            "email_code":{"length":6,"ttl_seconds":600,"resend_after_seconds":30},
            "terms":{"version":"2026-10-01","url":"https://beebeeb.io/terms",
                "privacy_url":"https://evil.example/p"}}}"#;
        let p = signup_policy_parse(ok(body)).unwrap();
        assert_eq!(
            (p.min_length, p.code_length, p.code_ttl_secs, p.resend_after_secs),
            (12, 6, 600, 30)
        );
        assert_eq!(p.terms_version.as_deref(), Some("2026-10-01"));
        assert_eq!(p.terms_url.as_deref(), Some("https://beebeeb.io/terms"));
        assert_eq!(p.privacy_url, None);
    }

    #[test]
    fn a_password_is_checked_before_the_words() {
        let flow = SignupFlowHandle::new(ok("{}")).unwrap();
        let pw = "a long enough password";
        assert!(flow.check_password(pw.into(), pw.into()).unwrap().meets_minimum);
        let Err(SignupFlowFfiError::Flow { code, .. }) = flow.check_password(pw.into(), "other".into()) else {
            panic!("two different entries must be refused")
        };
        assert_eq!(code, "password_mismatch");
        assert!(flow.register_start().is_err(), "nothing was kept");
    }

    #[test]
    fn recovery_handle_refuses_a_bad_phrase_and_flags_unknown_words() {
        let bad = PhraseRecoveryHandle::new(ok("{}"), "anna@example.eu".into(), "not twelve words".into());
        assert!(bad.is_err());
        let words = ["abandon", "zzzz", "ability"].map(String::from).to_vec();
        assert_eq!(recovery_unknown_word_positions(words), [1]);
    }

    #[test]
    fn set_password_handle_runs_the_core_steps() {
        let flow = SetPasswordFlowHandle::new(ok("{}"), "anna@example.eu".into(), "link-token".into()).unwrap();
        let Err(SignupFlowFfiError::Flow { code, .. }) =
            flow.set_password("a brand new password".into(), "another one".into())
        else {
            panic!("two different entries must be refused")
        };
        assert_eq!(code, "password_mismatch");
        let req = flow
            .set_password("a brand new password".into(), "a brand new password".into())
            .unwrap();
        assert_eq!(
            (req.method.as_str(), req.path.as_str()),
            ("POST", "/api/v1/auth/set-password-opaque-register")
        );
        // Without the server's answer to the register request the next step is refused.
        let early = flow.on_finalize_response(AuthHttpResponse {
            status: 409,
            body_json: r#"{"error":"password_set_sign_in_required"}"#.into(),
            retry_after_secs: None,
        });
        let Err(SignupFlowFfiError::Flow { code, .. }) = early else {
            panic!("the finish step must follow the register step")
        };
        assert_eq!(code, "wrong_state");
        assert!(flow.verify_request("123456".into()).is_err());
    }
}
