//! Creating an account, as plain sans-IO logic shared by desktop (Rust), mobile (UniFFI) and web
//! (WASM), in the style of [`crate::auth_flow`]: each step hands the caller an [`HttpRequest`] and
//! takes the [`HttpResponse`] back, so each platform keeps its own transport.
//!
//! ```text
//! SignupPolicy::request()            GET  /api/v1/onboarding           → SignupPolicy::from_response
//! SignupFlow::send_code(email)       POST /api/v1/auth/signup/email-start  {email}          (202, same for any address)
//! SignupFlow::verify_code(code)      POST /api/v1/auth/signup/email-verify {email, code}    → signup_ticket (kept here)
//! SignupFlow::begin_phrase()         the master key's 12 BIP39 words generated here; confirm_phrase(answers) checks 3 of them
//! SignupFlow::breach_request(pw)     GET  <policy.password.breach_check.endpoint, {prefix}> (k-anonymity, text body)
//! SignupFlow::set_password(pw, pw2)  the ceremony's gate: only after the words are confirmed; length, match, breach verdict
//! SignupFlow::register_start()       POST /api/v1/opaque/register-start  {email, client_message, signup_ticket}
//! SignupFlow::on_register_start(r)   POST /api/v1/opaque/register-finish {email, client_message, x25519_public_key,
//!                                                                         recovery_check, signup_ticket}
//! SignupFlow::on_register_finish(r)  → Created { session_token, user_id, master_key }
//! SignupFlow::terms_request()        POST /api/v1/account/terms-acceptance {version} (signed in)
//! SignupFlow::key_entry_draft(..)    → the sealed key entry of the new account, once
//! ```
//!
//! The password, the phrase, the signup ticket and the master key live in [`Zeroizing`] buffers
//! (inside [`SignupCeremony`] for the first two) and never appear in a `Debug` print or an error.
//! Errors are codes ([`SignupError::code`]); a server body is never echoed.
use std::fmt;

use base64::Engine;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth_flow::sign_in::{can_submit, canonical_email};
use crate::auth_flow::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth, b64, b64_decode};
use crate::error::CoreError;
use crate::kdf::MasterKey;
use crate::key_entry::{
    FixedIds, ItemKey, KeyEntry, KeyEntryError, KeyEntryUpdate, KeyVaultMeta, VaultKey, seal_item, seal_vault_meta,
    wrap_vault_key,
};
use crate::onboarding::{
    BreachCheck, BreachPolicy, BreachResponse, BreachVerdict, CeremonyConfig, CeremonyError, PasswordEvaluation,
    PasswordPolicy, SignupCeremony, evaluate_password,
};
use crate::product_keys::ProductKey;

pub const ONBOARDING_PATH: &str = "/api/v1/onboarding";
pub const EMAIL_START_PATH: &str = "/api/v1/auth/signup/email-start";
pub const EMAIL_VERIFY_PATH: &str = "/api/v1/auth/signup/email-verify";
pub const REGISTER_START_PATH: &str = "/api/v1/opaque/register-start";
pub const REGISTER_FINISH_PATH: &str = "/api/v1/opaque/register-finish";
pub const TERMS_ACCEPTANCE_PATH: &str = "/api/v1/account/terms-acceptance";

/// The numbers the server declares for sign-up (`policy` in `GET /api/v1/onboarding`). The client
/// reads them, never hard-codes them (DW-A32, DW-A36).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignupPolicy {
    /// Effective minimum, never below [`crate::onboarding::MIN_LENGTH_FLOOR`].
    pub min_length: u32,
    /// Same-origin path template with exactly one `{prefix}`; `None` = no breach check declared.
    pub breach_endpoint: Option<String>,
    pub breach_fail_open: bool,
    pub verify_word_count: u32,
    pub code_length: u32,
    pub code_ttl_secs: u32,
    pub resend_after_secs: u32,
    pub terms_version: Option<String>,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
    /// Sign-up needs a pilot key ([`SignupFlow::set_pilot_key`]).
    pub pilot_key_required: bool,
}

impl Default for SignupPolicy {
    fn default() -> Self {
        Self {
            min_length: PasswordPolicy::from_server(0).min_length(),
            breach_endpoint: None,
            breach_fail_open: false,
            verify_word_count: crate::onboarding::VERIFY_WORD_COUNT_FLOOR,
            code_length: 8,
            code_ttl_secs: 900,
            resend_after_secs: 60,
            terms_version: None,
            terms_url: None,
            privacy_url: None,
            pilot_key_required: false,
        }
    }
}

/// An `https` URL on Beebeeb's own domain. The authority ends at the first `/`, `?`, `#` or `\\`
/// (WHATWG reads `\\` as `/` in an `https` URL), must be a plain host (no `@` credentials, no port,
/// only ASCII letters, digits, `-` and `.`), and the HOST is compared exactly: `beebeeb.io` or a
/// subdomain. A URL with whitespace, a control character or a `\\` anywhere is refused outright (browsers
/// and Android's `Uri` read `\\` differently from this parser).
pub(crate) fn own_https_url(v: Option<&serde_json::Value>) -> Option<String> {
    let s = v?.as_str()?;
    if s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return None;
    }
    let rest = s.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let host = rest[..end].to_ascii_lowercase();
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    (plain && (host == "beebeeb.io" || host.ends_with(".beebeeb.io"))).then(|| s.to_owned())
}

fn breach_path(v: Option<&serde_json::Value>) -> Option<String> {
    let s = v?.as_str()?;
    let ok = s.starts_with("/api/") && s.matches("{prefix}").count() == 1 && !s.contains("//") && !s.contains("..");
    ok.then(|| s.to_owned())
}

impl SignupPolicy {
    /// `GET /api/v1/onboarding` (no session).
    pub fn request() -> HttpRequest {
        HttpRequest::get(ONBOARDING_PATH.to_owned(), RequestAuth::None)
    }

    /// Parse the document's `policy`. Missing numbers fall back to the defaults the server
    /// documents; a minimum below the floor is raised to it.
    pub fn from_response(resp: &HttpResponse) -> Result<Self, SignupError> {
        if !resp.ok() {
            return Err(SignupError::from_status(resp));
        }
        let p = resp.body.get("policy").unwrap_or(&resp.body);
        let d = Self::default();
        let num = |v: Option<&serde_json::Value>, def: u32| {
            v.and_then(|v| v.as_u64())
                .map(|n| n.min(u32::MAX as u64) as u32)
                .unwrap_or(def)
        };
        let pw = p.get("password");
        let bc = pw.and_then(|pw| pw.get("breach_check"));
        let rp = p.get("recovery_phrase");
        let ec = p.get("email_code");
        let terms = p.get("terms");
        Ok(Self {
            min_length: PasswordPolicy::from_server(num(pw.and_then(|v| v.get("min_length")), d.min_length))
                .min_length(),
            breach_endpoint: breach_path(bc.and_then(|b| b.get("endpoint"))),
            breach_fail_open: bc
                .and_then(|b| b.get("fail_open"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            verify_word_count: num(rp.and_then(|v| v.get("verify_word_count")), d.verify_word_count)
                .max(crate::onboarding::VERIFY_WORD_COUNT_FLOOR),
            code_length: num(ec.and_then(|v| v.get("length")), d.code_length),
            code_ttl_secs: num(ec.and_then(|v| v.get("ttl_seconds")), d.code_ttl_secs),
            resend_after_secs: num(ec.and_then(|v| v.get("resend_after_seconds")), d.resend_after_secs),
            terms_version: terms
                .and_then(|t| t.get("version"))
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            terms_url: own_https_url(terms.and_then(|t| t.get("url"))),
            privacy_url: own_https_url(terms.and_then(|t| t.get("privacy_url"))),
            pilot_key_required: p
                .get("pilot_key")
                .and_then(|v| v.get("required"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }

    pub(crate) fn password_policy(&self) -> PasswordPolicy {
        PasswordPolicy::from_server(self.min_length)
    }

    pub(crate) fn breach_policy(&self) -> BreachPolicy {
        match self.breach_endpoint {
            Some(_) => BreachPolicy::Required {
                fail_open: self.breach_fail_open,
            },
            None => BreachPolicy::NotRequired,
        }
    }

    fn ceremony_config(&self) -> CeremonyConfig {
        CeremonyConfig {
            password_policy: self.password_policy(),
            email_verification_required: true,
            verify_word_count: self.verify_word_count,
            breach: self.breach_policy(),
        }
    }
}

/// What can go wrong while creating an account or recovering one, as codes the apps map to
/// their own words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignupError {
    InvalidEmail,
    /// HTTP 429: too many requests for this address or network.
    RateLimited {
        retry_after_secs: u64,
    },
    /// The email code was wrong or expired: one answer for both (DW-A33).
    WrongCode,
    /// The signup ticket from the email code expired or was used before the account was made
    /// (DW-A43): back to Verify, the password and phrase are kept.
    TicketExpired,
    /// Sign-up is by invitation on this server and no pilot key was given.
    PilotKeyRequired,
    /// This server makes accounts in the web app only.
    SignupWebOnly,
    /// No account can be made from this country.
    RegionUnavailable,
    /// The address is of a provider of throwaway addresses.
    DisposableEmail,
    /// There is an account with this address: sign in.
    AccountExists,
    /// The terms changed since the policy was read: read it again and show the new text.
    TermsVersionStale,
    /// The hardware id is not a UUID.
    InvalidHardwareId,
    PasswordMismatch,
    PasswordTooShort {
        missing: u32,
    },
    PasswordBreached,
    /// The breach check could not run and the policy does not let the person through.
    BreachCheckBlocked,
    /// The breach check for this exact password has not been answered yet.
    BreachCheckMissing,
    /// The typed-back words do not match (DW-A41). Does not say which.
    PhraseWordMismatch,
    /// Not 12 valid master key words (checksum included).
    InvalidPhrase,
    /// The server did not accept the phrase for this email (DW-A48). Nothing changed.
    PhraseNotAccepted,
    /// The recovery token expired between verifying the phrase and setting the password.
    RecoveryExpired,
    /// Registration failed before anything was stored (DW-A43's Try again).
    RegistrationFailed,
    /// The second factor after a recovery was refused, with the code signing in gives.
    SecondFactor(AuthFlowError),
    WrongState,
    Server {
        status: u16,
    },
    Protocol(&'static str),
}

impl SignupError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidEmail => "invalid_email",
            Self::RateLimited { .. } => "rate_limited",
            Self::WrongCode => "wrong_code",
            Self::TicketExpired => "ticket_expired",
            Self::PilotKeyRequired => "pilot_key_required",
            Self::SignupWebOnly => "signup_web_only",
            Self::RegionUnavailable => "region_unavailable",
            Self::DisposableEmail => "disposable_email",
            Self::AccountExists => "account_exists",
            Self::TermsVersionStale => "terms_version_stale",
            Self::InvalidHardwareId => "invalid_hardware_id",
            Self::PasswordMismatch => "password_mismatch",
            Self::PasswordTooShort { .. } => "password_too_short",
            Self::PasswordBreached => "password_breached",
            Self::BreachCheckBlocked => "breach_check_blocked",
            Self::BreachCheckMissing => "breach_check_missing",
            Self::PhraseWordMismatch => "phrase_word_mismatch",
            Self::InvalidPhrase => "invalid_phrase",
            Self::PhraseNotAccepted => "phrase_not_accepted",
            Self::RecoveryExpired => "recovery_expired",
            Self::RegistrationFailed => "registration_failed",
            Self::SecondFactor(e) => e.code(),
            Self::WrongState => "wrong_state",
            Self::Server { .. } => "server",
            Self::Protocol(_) => "protocol",
        }
    }

    /// How long to wait, for the codes that say so.
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_secs } => Some(*retry_after_secs),
            Self::SecondFactor(AuthFlowError::PasswordLocked { retry_after_secs }) => *retry_after_secs,
            _ => None,
        }
    }

    pub(crate) fn from_status(resp: &HttpResponse) -> Self {
        match resp.status {
            429 => Self::RateLimited {
                retry_after_secs: resp.retry_after_secs.unwrap_or(60),
            },
            status => Self::Server { status },
        }
    }

    /// Why no account can be made, when the server names a reason that trying again does not change.
    fn refusal(resp: &HttpResponse) -> Option<Self> {
        Some(match resp.error_code()? {
            "pilot_key_required" => Self::PilotKeyRequired,
            "signup_web_only" => Self::SignupWebOnly,
            "region_unavailable" => Self::RegionUnavailable,
            "disposable_email" => Self::DisposableEmail,
            "account_exists" => Self::AccountExists,
            "terms_version_stale" => Self::TermsVersionStale,
            _ => return None,
        })
    }
}

impl From<AuthFlowError> for SignupError {
    fn from(e: AuthFlowError) -> Self {
        match e {
            AuthFlowError::WrongCode => Self::WrongCode,
            AuthFlowError::RateLimited { retry_after_secs } => Self::RateLimited { retry_after_secs },
            AuthFlowError::WrongState => Self::WrongState,
            other => Self::SecondFactor(other),
        }
    }
}

impl fmt::Display for SignupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SignupError {}

impl From<CeremonyError> for SignupError {
    fn from(e: CeremonyError) -> Self {
        match e {
            CeremonyError::PasswordMismatch => Self::PasswordMismatch,
            CeremonyError::PasswordTooShort { length, min_length } => Self::PasswordTooShort {
                missing: min_length.saturating_sub(length),
            },
            CeremonyError::PasswordBreached { .. } => Self::PasswordBreached,
            CeremonyError::BreachCheckBlocked => Self::BreachCheckBlocked,
            CeremonyError::BreachCheckMissing | CeremonyError::BreachCheckStale => Self::BreachCheckMissing,
            CeremonyError::PhraseWordMismatch | CeremonyError::PhraseAnswerCount { .. } => Self::PhraseWordMismatch,
            CeremonyError::Crypto(_) => Self::Protocol("crypto"),
            _ => Self::WrongState,
        }
    }
}

/// One k-anonymity breach check, shared by sign-up and recovery: the request for the password's
/// prefix, then the answer recorded against that same password.
#[derive(Default)]
pub(crate) struct BreachSlot {
    check: Option<BreachCheck>,
}

impl BreachSlot {
    pub(crate) fn request(&mut self, policy: &SignupPolicy, password: &str) -> Option<HttpRequest> {
        let endpoint = policy.breach_endpoint.as_ref()?;
        let check = BreachCheck::new(password);
        let path = endpoint.replace("{prefix}", check.prefix());
        self.check = Some(check);
        Some(HttpRequest::get(path, RequestAuth::None))
    }

    /// `status` None is a network failure; a non-2xx status or a refused body is an outage too.
    pub(crate) fn record(&mut self, policy: &SignupPolicy, status: Option<u16>, body: &str) -> Option<BreachVerdict> {
        let check = self.check.as_mut()?;
        let response = match status {
            Some(s) if (200..300).contains(&s) => BreachResponse::Body(body),
            _ => BreachResponse::Unavailable,
        };
        let prefix = check.prefix().to_owned();
        if check.record(&prefix, response).is_err() {
            let _ = check.record(&prefix, BreachResponse::Unavailable);
        }
        check.verdict(policy.breach_fail_open)
    }

    pub(crate) fn get(&self) -> Option<&BreachCheck> {
        self.check.as_ref()
    }
}

/// [`password_gate`] on a password that was typed twice.
pub(crate) fn check_typed_password(
    policy: &SignupPolicy,
    breach: Option<&BreachCheck>,
    password: &str,
    confirmation: &str,
) -> Result<(), SignupError> {
    if password != confirmation {
        return Err(SignupError::PasswordMismatch);
    }
    password_gate(policy, breach, password)
}

/// The password gate every flow that sets a password runs (sign-up's rules, DW-A49/A67): the
/// server's minimum (`policy`, already floored by `from_server`), then, when the policy declares a
/// breach check, the verdict of a `breach` check made for THIS password. `fail_open` is the
/// policy's: an outage passes only when the server says so, and a check never answered is missing.
pub fn password_gate(
    policy: &SignupPolicy,
    breach: Option<&crate::onboarding::BreachCheck>,
    password: &str,
) -> Result<(), SignupError> {
    let eval = evaluate(policy, password);
    if !eval.meets_minimum {
        return Err(SignupError::PasswordTooShort {
            missing: eval.missing_characters,
        });
    }
    if policy.breach_endpoint.is_some() {
        let check = breach.ok_or(SignupError::BreachCheckMissing)?;
        if !check.matches_password(password) {
            return Err(SignupError::BreachCheckMissing);
        }
        match check.verdict(policy.breach_fail_open) {
            None => return Err(SignupError::BreachCheckMissing),
            Some(BreachVerdict::Breached { .. }) => return Err(SignupError::PasswordBreached),
            Some(BreachVerdict::CheckFailedBlocked) => return Err(SignupError::BreachCheckBlocked),
            Some(_) => {}
        }
    }
    Ok(())
}

/// The meter and its hint while typing (DW-A36/A37): core's evaluator, so every client agrees.
pub fn evaluate(policy: &SignupPolicy, password: &str) -> PasswordEvaluation {
    evaluate_password(password, &policy.password_policy())
}

/// The account fields of the key entry, known once the account exists.
#[derive(Clone, Copy)]
pub struct KeyEntryAccount<'a> {
    pub email: &'a str,
    pub api_base: &'a str,
    pub user_id: &'a str,
    /// Unix milliseconds (core has no clock on every platform).
    pub now_ms: i64,
}

impl fmt::Debug for KeyEntryAccount<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyEntryAccount([REDACTED])")
    }
}

/// The key entry of a new account, already sealed: the vault "Personal" (its wrapped key and sealed
/// name) and the item. It holds no readable word, so a client may keep
/// [`to_bytes`](Self::to_bytes) on the device until the write succeeds.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyEntryDraft {
    pub vault_id: Uuid,
    pub item_id: Uuid,
    pub wrapped_key: Vec<u8>,
    pub encrypted_meta: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for KeyEntryDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyEntryDraft([SEALED])")
    }
}

impl KeyEntryDraft {
    /// Only the sign-up ceremony makes one: it holds the words.
    pub(crate) fn seal(root: &ProductKey, words: &str, account: &KeyEntryAccount<'_>) -> Result<Self, KeyEntryError> {
        let ids = FixedIds::derive(root);
        let (vault_id, item_id) = (ids.vault_id(), ids.item_id());
        let vault_key = VaultKey::generate();
        let entry = KeyEntry::new(
            &KeyEntryUpdate {
                words: Some(words),
                email: Some(account.email),
                password: None,
                api_base: Some(account.api_base),
                user_id: Some(account.user_id),
            },
            &ids,
            account.now_ms,
        );
        let meta = KeyVaultMeta {
            name: "Personal".into(),
            icon: String::new(),
            color: String::new(),
            extra: Map::new(),
        };
        Ok(Self {
            vault_id,
            item_id,
            wrapped_key: wrap_vault_key(root, &vault_id, &vault_key)?,
            encrypted_meta: seal_vault_meta(&vault_key, &vault_id, &meta)?,
            ciphertext: seal_item(&vault_key, &ItemKey::generate(), &vault_id, &item_id, &entry)?,
        })
    }

    /// For keeping on the device until it is stored.
    pub fn to_bytes(&self) -> Vec<u8> {
        json!({
            "v": 1,
            "vault_id": self.vault_id.to_string(),
            "item_id": self.item_id.to_string(),
            "wrapped_key": b64().encode(&self.wrapped_key),
            "encrypted_meta": b64().encode(&self.encrypted_meta),
            "ciphertext": b64().encode(&self.ciphertext),
        })
        .to_string()
        .into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyEntryError> {
        let v: Value = serde_json::from_slice(bytes).map_err(|_| KeyEntryError::Format)?;
        if v["v"] != 1 {
            return Err(KeyEntryError::Format);
        }
        let text = |k: &str| v[k].as_str().ok_or(KeyEntryError::Format);
        let id = |k: &str| Uuid::parse_str(text(k)?).map_err(|_| KeyEntryError::Format);
        let raw = |k: &str| b64_decode(text(k)?).map_err(|_| KeyEntryError::Format);
        Ok(Self {
            vault_id: id("vault_id")?,
            item_id: id("item_id")?,
            wrapped_key: raw("wrapped_key")?,
            encrypted_meta: raw("encrypted_meta")?,
            ciphertext: raw("ciphertext")?,
        })
    }
}

/// The account exists: what the caller stores (credential store, vault) and then wipes.
pub struct Created {
    pub session_token: Zeroizing<String>,
    pub user_id: String,
    pub master_key: MasterKey,
}

impl fmt::Debug for Created {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Created")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Registering {
    No,
    Started,
    Finishing,
}

/// One account creation, from the email to the first session.
pub struct SignupFlow {
    policy: SignupPolicy,
    ceremony: SignupCeremony,
    email: Option<String>,
    ticket: Option<Zeroizing<String>>,
    breach: BreachSlot,
    hardware_id: Option<String>,
    registering: Registering,
    /// Of the account that was made, for the key entry.
    user_id: String,
    pilot_key: Option<Zeroizing<String>>,
}

impl fmt::Debug for SignupFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignupFlow")
            .field("email_verified", &self.ticket.is_some())
            .field("registering", &self.registering)
            .finish_non_exhaustive()
    }
}

impl SignupFlow {
    pub fn new(policy: SignupPolicy) -> Self {
        let ceremony = SignupCeremony::new(policy.ceremony_config());
        Self {
            policy,
            ceremony,
            email: None,
            ticket: None,
            breach: BreachSlot::default(),
            hardware_id: None,
            registering: Registering::No,
            user_id: String::new(),
            pilot_key: None,
        }
    }

    /// The pilot key the person typed, for the three requests that need it. Empty takes it back.
    pub fn set_pilot_key(&mut self, key: &str) {
        let key = key.trim();
        self.pilot_key = (!key.is_empty()).then(|| Zeroizing::new(key.to_owned()));
    }

    fn with_pilot_key(&self, request: HttpRequest) -> HttpRequest {
        request.with_pilot_key(self.pilot_key.clone().filter(|_| self.policy.pilot_key_required))
    }

    pub fn policy(&self) -> &SignupPolicy {
        &self.policy
    }

    /// The canonical email, once a code was asked for.
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// Step 1 (DW-A31). A different address than before forgets the earlier code.
    pub fn send_code(&mut self, email: &str) -> Result<HttpRequest, SignupError> {
        let email = canonical_email(email);
        if !can_submit(&email, 1) {
            return Err(SignupError::InvalidEmail);
        }
        if self.email.as_deref() != Some(email.as_str()) {
            if self.email.is_some() {
                self.ceremony.email_changed();
            }
            self.ticket = None;
        }
        let req = HttpRequest::post(EMAIL_START_PATH, json!({ "email": email }), RequestAuth::None);
        self.email = Some(email);
        Ok(self.with_pilot_key(req))
    }

    /// The same answer for any address (anti-enumeration): only a rate limit, a failure or a refusal
    /// that says nothing about the account differs.
    pub fn on_code_sent(&self, resp: &HttpResponse) -> Result<(), SignupError> {
        if !resp.ok()
            && let Some(refusal) = SignupError::refusal(resp)
        {
            return Err(refusal);
        }
        match resp.status {
            s if (200..300).contains(&s) => Ok(()),
            400 | 422 => Err(SignupError::InvalidEmail),
            403 if resp.error_code() == Some("pilot_key_required") => Err(SignupError::PilotKeyRequired),
            _ => Err(SignupError::from_status(resp)),
        }
    }

    /// Step 2 (DW-A32): digits only, spaces stripped, exactly the policy's length.
    pub fn verify_code(&self, code: &str) -> Result<HttpRequest, SignupError> {
        let email = self.email.as_ref().ok_or(SignupError::WrongState)?;
        let digits: Zeroizing<String> =
            Zeroizing::new(code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect());
        if digits.len() != self.policy.code_length as usize || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(SignupError::WrongCode);
        }
        Ok(HttpRequest::post(
            EMAIL_VERIFY_PATH,
            json!({ "email": email, "code": digits.as_str() }),
            RequestAuth::None,
        ))
    }

    pub fn on_code_verified(&mut self, resp: &HttpResponse) -> Result<(), SignupError> {
        if resp.status == 400 || resp.status == 401 || resp.status == 404 {
            return Err(SignupError::WrongCode);
        }
        if !resp.ok() {
            return Err(SignupError::refusal(resp).unwrap_or_else(|| SignupError::from_status(resp)));
        }
        let ticket = resp
            .str_field("signup_ticket")
            .map_err(|_| SignupError::Protocol("missing signup_ticket"))?;
        self.ticket = Some(Zeroizing::new(ticket.to_owned()));
        self.ceremony.email_verified();
        Ok(())
    }

    pub fn email_verified(&self) -> bool {
        self.ticket.is_some()
    }

    pub fn evaluate(&self, password: &str) -> PasswordEvaluation {
        evaluate(&self.policy, password)
    }

    /// The breach request for this password, or `None` when the policy declares no check.
    pub fn breach_request(&mut self, password: &str) -> Option<HttpRequest> {
        self.breach.request(&self.policy, password)
    }

    /// Record the breach endpoint's answer (`status` None: no answer at all).
    pub fn on_breach_response(&mut self, status: Option<u16>, body: &str) -> Option<BreachVerdict> {
        self.breach.record(&self.policy, status, body)
    }

    /// The gate of [`Self::set_password`] without the step: for an app that asks for the password before
    /// the 12 words. It holds in every step and keeps nothing; `set_password` still comes after the words.
    pub fn check_password(&self, password: &str, confirmation: &str) -> Result<PasswordEvaluation, SignupError> {
        check_typed_password(&self.policy, self.breach.get(), password, confirmation)?;
        Ok(self.evaluate(password))
    }

    /// The device's stable hardware id (a UUID), sent with the last request. A server can refuse to
    /// make an account without it.
    pub fn set_hardware_id(&mut self, hardware_id: &str) -> Result<(), SignupError> {
        let id = uuid::Uuid::parse_str(hardware_id.trim()).map_err(|_| SignupError::InvalidHardwareId)?;
        self.hardware_id = Some(id.to_string());
        Ok(())
    }

    /// The password step's gate (DW-A36). The master key comes first: `WrongState` until the 12 words
    /// are confirmed or adopted. Then the ceremony checks the match, the length and the breach verdict.
    pub fn set_password(&mut self, password: &str, confirmation: &str) -> Result<PasswordEvaluation, SignupError> {
        let eval = self.ceremony.set_password(password, confirmation, self.breach.get())?;
        self.registering = Registering::No;
        Ok(eval)
    }

    /// The master key's 12 words (DW-A39), generated here once; calling again returns the same words.
    pub fn phrase_words(&mut self) -> Result<Vec<Zeroizing<String>>, SignupError> {
        self.ceremony.begin_phrase()?;
        let phrase = self.ceremony.phrase()?;
        Ok(phrase
            .split_whitespace()
            .map(|w| Zeroizing::new(w.to_owned()))
            .collect())
    }

    /// Take an existing master key (an offline Pass vault's) instead of a new one. Counts as
    /// confirmed; `InvalidPhrase` for anything but 12 valid words.
    pub fn adopt_phrase(&mut self, phrase: &str) -> Result<(), SignupError> {
        self.ceremony.adopt_phrase(phrase).map_err(|e| match e {
            CeremonyError::Crypto(CoreError::InvalidRecoveryPhrase) => SignupError::InvalidPhrase,
            e => e.into(),
        })
    }

    pub fn acknowledge_phrase(&mut self) -> Result<(), SignupError> {
        Ok(self.ceremony.acknowledge_phrase()?)
    }

    /// The "I saved it" tick in place of confirming words.
    pub fn acknowledge_phrase_saved(&mut self) -> Result<(), SignupError> {
        Ok(self.ceremony.acknowledge_phrase_saved()?)
    }

    /// 1-based positions to ask for (DW-A40), stable for the life of the phrase.
    pub fn challenge_positions(&self) -> Result<Vec<u32>, SignupError> {
        Ok(self.ceremony.challenge_positions()?)
    }

    pub fn confirm_phrase<S: AsRef<str>>(&mut self, answers: &[S]) -> Result<(), SignupError> {
        Ok(self.ceremony.confirm_phrase(answers)?)
    }

    /// Step 6 (DW-A43), leg 1.
    pub fn register_start(&mut self) -> Result<HttpRequest, SignupError> {
        let email = self.email.clone().ok_or(SignupError::WrongState)?;
        let ticket = self.ticket.as_ref().ok_or(SignupError::TicketExpired)?;
        let start = self.ceremony.start_registration()?;
        self.registering = Registering::Started;
        let request = HttpRequest::post(
            REGISTER_START_PATH,
            json!({
                "email": email,
                "client_message": b64().encode(&start.message),
                "signup_ticket": ticket.as_str(),
            }),
            RequestAuth::None,
        );
        Ok(self.with_pilot_key(request))
    }

    fn registration_refused(&mut self, resp: &HttpResponse) -> SignupError {
        self.registering = Registering::No;
        match resp.error_code() {
            Some("signup_ticket_invalid") => {
                self.ticket = None;
                self.ceremony.email_ticket_invalidated();
                SignupError::TicketExpired
            }
            _ => {
                self.ceremony.registration_failed();
                match SignupError::refusal(resp) {
                    Some(refusal) => refusal,
                    None if resp.status == 429 => SignupError::from_status(resp),
                    None => SignupError::RegistrationFailed,
                }
            }
        }
    }

    /// Leg 2: the register-finish request (keys derived from the phrase's master key).
    pub fn on_register_start(&mut self, resp: &HttpResponse) -> Result<HttpRequest, SignupError> {
        if self.registering != Registering::Started {
            return Err(SignupError::WrongState);
        }
        if !resp.ok() {
            return Err(self.registration_refused(resp));
        }
        let server_message = b64_decode(
            resp.str_field("server_message")
                .map_err(|_| SignupError::Protocol("missing server_message"))?,
        )
        .map_err(|_| SignupError::Protocol("invalid base64"))?;
        let finish = match self.ceremony.finish_registration(&server_message) {
            Ok(f) => f,
            Err(_) => {
                self.registering = Registering::No;
                self.ceremony.registration_failed();
                return Err(SignupError::RegistrationFailed);
            }
        };
        let email = self.email.clone().ok_or(SignupError::WrongState)?;
        let ticket = self.ticket.as_ref().ok_or(SignupError::TicketExpired)?;
        self.registering = Registering::Finishing;
        let mut body = json!({
            "email": email,
            "client_message": b64().encode(&finish.upload),
            "x25519_public_key": b64().encode(finish.x25519_public),
            "recovery_check": b64().encode(finish.recovery_check),
            "signup_ticket": ticket.as_str(),
        });
        // The terms version the person accepted: the server requires it with the email code on.
        if let (Some(version), Some(map)) = (self.policy.terms_version.as_ref(), body.as_object_mut()) {
            map.insert("terms_version".to_string(), json!(version));
        }
        if let (Some(id), Some(map)) = (self.hardware_id.as_ref(), body.as_object_mut()) {
            map.insert("hardware_id".to_string(), json!(id));
        }
        Ok(self.with_pilot_key(HttpRequest::post(REGISTER_FINISH_PATH, body, RequestAuth::None)))
    }

    /// The account exists: the session and the master key for the caller to store.
    pub fn on_register_finish(&mut self, resp: &HttpResponse) -> Result<Created, SignupError> {
        if self.registering != Registering::Finishing {
            return Err(SignupError::WrongState);
        }
        if !resp.ok() {
            return Err(self.registration_refused(resp));
        }
        self.created(resp)
    }

    /// No answer came to the last request, so the account may exist. `session`: the answer of a sign-in
    /// with the new password that found it, which ends the flow as [`Self::on_register_finish`] does;
    /// one without a session changes nothing. `None`: there is no account, and [`Self::register_start`]
    /// may be asked for again with the same password and master key (also after a lost answer to it).
    pub fn on_register_unanswered(&mut self, session: Option<&HttpResponse>) -> Result<Option<Created>, SignupError> {
        let Some(resp) = session else {
            if self.registering == Registering::No {
                return Err(SignupError::WrongState);
            }
            self.registering = Registering::No;
            self.ceremony.registration_failed();
            return Ok(None);
        };
        if self.registering != Registering::Finishing {
            return Err(SignupError::WrongState);
        }
        if !resp.ok() {
            return Err(SignupError::from_status(resp));
        }
        self.created(resp).map(Some)
    }

    fn created(&mut self, resp: &HttpResponse) -> Result<Created, SignupError> {
        let session_token = Zeroizing::new(
            resp.str_field("session_token")
                .map_err(|_| SignupError::Protocol("missing session_token"))?
                .to_owned(),
        );
        let user_id = resp
            .body
            .get("user_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let master_key = self.ceremony.account_created()?;
        self.ticket = None;
        self.pilot_key = None;
        self.registering = Registering::No;
        self.user_id = user_id.clone();
        Ok(Created {
            session_token,
            user_id,
            master_key,
        })
    }

    /// Record the accepted terms version once signed in (DW-A35's rule). `None` when the policy
    /// names no version.
    pub fn terms_request(&self) -> Option<HttpRequest> {
        let version = self.policy.terms_version.as_ref()?;
        Some(HttpRequest::post(
            TERMS_ACCEPTANCE_PATH,
            json!({ "version": version }),
            RequestAuth::Session,
        ))
    }

    /// The sealed key entry of the account just made, once: `None` before the account exists, after
    /// [`wipe`](Self::wipe) and on every later call. See [`SignupCeremony::key_entry_draft`].
    pub fn key_entry_draft(&mut self, api_base: &str, now_ms: i64) -> Result<Option<KeyEntryDraft>, SignupError> {
        let account = KeyEntryAccount {
            email: self.email.as_deref().unwrap_or_default(),
            api_base,
            user_id: &self.user_id,
            now_ms,
        };
        Ok(self.ceremony.key_entry_draft(&account)?)
    }

    /// For a client that makes no key entry: wipes what is kept for [`Self::key_entry_draft`].
    pub fn skip_key_entry(&mut self) {
        self.ceremony.skip_key_entry();
    }

    /// Forget everything (the person left the flow).
    pub fn wipe(&mut self) {
        self.ceremony.wipe();
        self.ticket = None;
        self.breach = BreachSlot::default();
        self.hardware_id = None;
        self.registering = Registering::No;
        self.user_id.clear();
        self.pilot_key = None;
    }
}

#[cfg(test)]
#[path = "signup_flow_tests.rs"]
mod tests;
