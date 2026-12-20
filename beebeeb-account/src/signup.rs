//! Sign-up: the master key first, then the password (core `signup_flow` over `AccountHttp`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use beebeeb_core::kdf::MasterKey;
use beebeeb_core::signup_flow::{SignupError, SignupFlow};
use zeroize::Zeroizing;

use crate::flow::{check_breach, code_err, load_policy, send, su_err};
use crate::{AccountError, AccountHttp, Result};

/// The created account. The transport already carries `session_token` (`set_session_token`).
pub struct Created {
    pub user_id: String,
    pub session_token: Zeroizing<String>,
    pub master_key: MasterKey,
}

impl From<beebeeb_core::signup_flow::Created> for Created {
    fn from(c: beebeeb_core::signup_flow::Created) -> Self {
        Self {
            user_id: c.user_id,
            session_token: c.session_token,
            master_key: c.master_key,
        }
    }
}

/// The sign-up steps (master key first, then the password), driven one call at a time by the host.
pub struct SignUp<H: AccountHttp> {
    http: H,
    email: String,
    flow: SignupFlow,
    terms: bool,
    /// The 12 words were re-typed correctly (`confirm_words`) or ticked saved: the password step opens.
    phrase_confirmed: bool,
}

impl<H: AccountHttp> SignUp<H> {
    /// Step 1: starts sign-up for `email` (sends the verification mail).
    pub async fn start(http: H, email: &str) -> Result<Self> {
        let policy = load_policy(&http).await?;
        let mut flow = SignupFlow::new(policy);
        let req = flow.send_code(email).map_err(su_err)?;
        let resp = send(&http, &req).await?;
        flow.on_code_sent(&resp).map_err(su_err)?;
        let email = flow.email().unwrap_or(email).to_string();
        Ok(Self {
            http,
            email,
            flow,
            terms: false,
            phrase_confirmed: false,
        })
    }

    /// Mails a new code (the UI paces it by the policy's resend delay).
    pub async fn resend_code(&mut self) -> Result<()> {
        let req = self.flow.send_code(&self.email).map_err(su_err)?;
        let resp = send(&self.http, &req).await?;
        self.flow.on_code_sent(&resp).map_err(su_err)
    }

    pub async fn verify_email(&mut self, code: &str) -> Result<()> {
        let req = self.flow.verify_code(code).map_err(su_err)?;
        let resp = send(&self.http, &req).await?;
        self.flow.on_code_verified(&resp).map_err(su_err)
    }

    pub fn accept_terms(&mut self) {
        self.terms = true;
    }

    /// Digits in the e-mail code (core's sign-up policy, from the server's `/v1/onboarding`).
    pub fn code_length(&self) -> u32 {
        self.flow.policy().code_length
    }

    /// The server's minimum password length.
    pub fn min_length(&self) -> u32 {
        self.flow.policy().min_length
    }

    /// Step after the master key is confirmed: checks the password against the server's minimum
    /// length and the breach range endpoint (core's gate), and keeps it for the registration.
    /// Refuses a breached password.
    pub async fn set_password(&mut self, password: &str) -> Result<()> {
        if !self.terms {
            return Err(code_err("terms_not_accepted"));
        }
        if !self.flow.email_verified() {
            return Err(su_err(SignupError::WrongState));
        }
        if !self.phrase_confirmed {
            return Err(code_err("master_key_first"));
        }
        let req = self.flow.breach_request(password);
        if let Some((status, body)) = check_breach(&self.http, req).await {
            self.flow.on_breach_response(status, &body);
        }
        self.flow.set_password(password, password).map_err(su_err)?;
        Ok(())
    }

    /// The 12 words of the master key, shown once. Empty until the email is verified and the terms
    /// are accepted.
    pub fn phrase(&mut self) -> Vec<String> {
        if !self.terms || !self.flow.email_verified() {
            return Vec::new();
        }
        match self.flow.phrase_words() {
            Ok(words) => words.iter().map(|w| w.to_string()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The 1-based word positions `confirm_words` asks for.
    pub fn challenge_positions(&self) -> Vec<usize> {
        self.flow
            .challenge_positions()
            .map(|p| p.into_iter().map(|n| n as usize).collect())
            .unwrap_or_default()
    }

    /// The user re-typed the asked word positions (1-based); false = wrong words.
    pub fn confirm_words(&mut self, words: &[(usize, String)]) -> bool {
        let Ok(positions) = self.flow.challenge_positions() else {
            return false;
        };
        let mut answers = Vec::with_capacity(positions.len());
        for p in &positions {
            match words.iter().find(|(i, _)| *i == *p as usize) {
                Some((_, w)) => answers.push(w.clone()),
                None => return false,
            }
        }
        if self.flow.acknowledge_phrase().is_err() {
            return false;
        }
        let ok = self.flow.confirm_phrase(&answers).is_ok();
        self.phrase_confirmed = ok;
        ok
    }

    /// The "I saved it" tick, in place of `confirm_words`. Needs the phrase shown first (`phrase`).
    pub fn acknowledge_saved(&mut self) -> Result<()> {
        if !self.terms || !self.flow.email_verified() {
            return Err(code_err("wrong_state"));
        }
        self.flow.acknowledge_phrase_saved().map_err(su_err)?;
        self.phrase_confirmed = true; // the tick stands in for the re-type: the password step opens
        Ok(())
    }

    /// Finishes: creates the account and sets the session on the transport. The host unlocks with
    /// `Created::master_key`.
    pub async fn finish(self, device_name: &str) -> Result<Created> {
        let Self {
            http,
            email: _,
            mut flow,
            terms,
            phrase_confirmed: _,
        } = self;
        let device_name = device_name.trim();
        if device_name.is_empty() || device_name.chars().count() > 64 {
            return Err(code_err("invalid_device_name"));
        }
        let created = register(&http, &mut flow, terms).await?;
        Ok(created.into())
    }
}

/// Register start and finish (core puts the policy's `terms_version` on register-finish), then the
/// session onto the transport and, when `record_terms`, the terms record.
async fn register<H: AccountHttp>(
    http: &H,
    flow: &mut SignupFlow,
    record_terms: bool,
) -> Result<beebeeb_core::signup_flow::Created> {
    let req = flow.register_start().map_err(su_err)?;
    let resp = send(http, &req).await?;
    let req = flow.on_register_start(&resp).map_err(su_err)?;
    let resp = send(http, &req).await?;
    let created = flow.on_register_finish(&resp).map_err(su_err)?;
    http.set_session_token(Some(created.session_token.as_str()));
    if record_terms && let Some(req) = flow.terms_request() {
        // The account exists already: a failed terms record must not undo the sign-up.
        let _ = send(http, &req).await;
    }
    Ok(created)
}

/// Creates the account for `email` on an existing master key: core's sign-up with the 12 words adopted
/// (no new phrase, no prove step). `email_code` is the code the host already asked for; its ticket is
/// taken here (the first verify leg), so no mail is sent. Fails with `wrong_key` if `phrase` is not
/// `master_key`'s words (checked first: no request is sent, no account is made). The transport holds
/// the session afterwards.
pub async fn create_with_words<H: AccountHttp>(
    http: &H,
    email: &str,
    password: &str,
    email_code: &str,
    phrase: &str,
    master_key: &MasterKey,
) -> Result<Created> {
    // Before any request: the words must be `master_key`, so a wrong key creates no account.
    let normalized = beebeeb_core::recovery::normalize_phrase(phrase);
    let from_words =
        beebeeb_core::recovery::recover_from_phrase(&normalized).map_err(|e| AccountError::Auth(e.to_string()))?;
    if *from_words.to_bytes() != *master_key.to_bytes() {
        return Err(code_err("wrong_key"));
    }
    let policy = load_policy(http).await?;
    let mut flow = SignupFlow::new(policy);
    // Only sets the address: the code was mailed before this call, the request is dropped unsent.
    flow.send_code(email).map_err(su_err)?;
    let req = flow.verify_code(email_code).map_err(su_err)?;
    let resp = send(http, &req).await?;
    flow.on_code_verified(&resp).map_err(su_err)?;
    // The master key comes first: adopting the words counts as confirmed, then the password opens.
    flow.adopt_phrase(phrase).map_err(su_err)?;
    let req = flow.breach_request(password);
    if let Some((status, body)) = check_breach(http, req).await {
        flow.on_breach_response(status, &body);
    }
    flow.set_password(password, password).map_err(su_err)?;
    let created = register(http, &mut flow, true).await?;
    debug_assert_eq!(*created.master_key.to_bytes(), *master_key.to_bytes());
    Ok(created.into())
}
