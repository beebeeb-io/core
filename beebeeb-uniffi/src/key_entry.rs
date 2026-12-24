//! The key entry (`beebeeb_account::key_entry`) for Swift: the 12 words, kept where Beebeeb Pass
//! keeps them. Thin: no rule lives here. [`KeyEntryFlowHandle`] starts `status`, `store_draft`,
//! `store_words` or `reveal`; while a step is not done the app's transport sends its request and
//! passes the answer to `resume`.
//!
//! Secrets: the words leave once, in the done step of `reveal`; nothing here prints or keeps them.
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use beebeeb_account::key_entry as account;
use beebeeb_account::{AccountError, AccountHttp};
use beebeeb_core::kdf::MasterKey;
use zeroize::Zeroizing;

use crate::MasterKeyHandle;
use crate::auth_flow::AuthHttpRequest;

const FAILED: &str = "failed";

/// The one request on its way, and the host's answer to it.
#[derive(Default)]
struct Wire {
    request: Option<(String, String, Option<String>)>,
    /// `Some(None)`: the host got no answer at all.
    reply: Option<Option<(u16, String)>>,
}

fn wire(w: &Mutex<Wire>) -> MutexGuard<'_, Wire> {
    w.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The flow's transport: it parks each request and waits for [`Driver::resume`].
struct Relay(Arc<Mutex<Wire>>);

impl AccountHttp for Relay {
    async fn request(&self, method: &str, path: &str, body: Option<String>) -> Result<(u16, String), AccountError> {
        // The flow's paths come without `/api`; the host gets them as the other flows give them.
        wire(&self.0).request = Some((method.to_owned(), format!("/api{path}"), body));
        poll_fn(|_| wire(&self.0).reply.take().map_or(Poll::Pending, Poll::Ready))
            .await
            .ok_or_else(|| AccountError::Network("no answer".into()))
    }

    /// The host adds its own session to every request.
    fn set_session_token(&self, _token: Option<&str>) {}
}

enum Done {
    Status(account::KeyEntryStatus),
    Words(Option<Zeroizing<String>>),
}

enum Next {
    Send {
        method: String,
        path: String,
        body: Option<String>,
    },
    Done(Done),
}

type Call = Pin<Box<dyn Future<Output = Result<Done, AccountError>> + Send>>;

/// One call of the flow, polled by hand: it can only wake up when the host answers.
#[derive(Default)]
struct Driver {
    wire: Arc<Mutex<Wire>>,
    call: Option<Call>,
}

impl Driver {
    /// Drops whatever was running.
    fn start(&mut self, call: impl FnOnce(Relay) -> Call) -> Result<Next, String> {
        self.wire = Arc::default();
        self.call = Some(call(Relay(self.wire.clone())));
        self.poll()
    }

    fn status(&mut self, master: MasterKey, now_ms: i64) -> Result<Next, String> {
        self.start(|http| Box::pin(async move { account::status(&http, &master, now_ms).await.map(Done::Status) }))
    }

    fn store_draft(&mut self, master: MasterKey, draft: &[u8], now_ms: i64) -> Result<Next, String> {
        self.abandon();
        let draft = account::KeyEntryDraft::from_bytes(draft).map_err(|_| FAILED.to_owned())?;
        self.start(|http| {
            Box::pin(async move {
                account::store_draft(&http, &master, &draft, now_ms)
                    .await
                    .map(Done::Status)
            })
        })
    }

    fn store_words(
        &mut self,
        master: MasterKey,
        words: Zeroizing<String>,
        email: String,
        api_base: String,
        user_id: String,
        now_ms: i64,
    ) -> Result<Next, String> {
        self.start(|http| {
            Box::pin(async move {
                let owner = account::KeyEntryAccount {
                    email: &email,
                    api_base: &api_base,
                    user_id: &user_id,
                    now_ms,
                };
                account::store_words(&http, &master, &words, &owner)
                    .await
                    .map(Done::Status)
            })
        })
    }

    fn reveal(&mut self, master: MasterKey) -> Result<Next, String> {
        self.start(|http| Box::pin(async move { account::reveal(&http, &master).await.map(Done::Words) }))
    }

    fn resume(&mut self, reply: Option<(u16, String)>) -> Result<Next, String> {
        if self.call.is_none() {
            return Err(FAILED.to_owned());
        }
        wire(&self.wire).reply = Some(reply);
        self.poll()
    }

    fn abandon(&mut self) {
        self.call = None;
        self.wire = Arc::default();
    }

    fn poll(&mut self) -> Result<Next, String> {
        let call = self.call.as_mut().ok_or_else(|| FAILED.to_owned())?;
        match call.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => {
                self.abandon();
                result.map(Next::Done).map_err(|e| e.code().to_owned())
            }
            Poll::Pending => match wire(&self.wire).request.take() {
                Some((method, path, body)) => Ok(Next::Send { method, path, body }),
                None => Err(FAILED.to_owned()),
            },
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeyEntryFfiError {
    /// `code` is `words_do_not_match`, `pass_not_enabled`, `offline`, `busy` or `failed`.
    #[error("{code}")]
    KeyEntry { code: String },
}

fn fail(code: String) -> KeyEntryFfiError {
    KeyEntryFfiError::KeyEntry { code }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyEntryStatus {
    Stored,
    NotStored,
    /// Travel mode hides vaults, or it could not be learned whether it does.
    Hidden,
}

impl From<account::KeyEntryStatus> for KeyEntryStatus {
    fn from(s: account::KeyEntryStatus) -> Self {
        match s {
            account::KeyEntryStatus::Stored => Self::Stored,
            account::KeyEntryStatus::NotStored => Self::NotStored,
            account::KeyEntryStatus::Hidden => Self::Hidden,
        }
    }
}

/// Not done: send `request`. Done: `status`, or `words` after `reveal`.
#[derive(uniffi::Record)]
pub struct KeyEntryStep {
    pub done: bool,
    pub request: Option<AuthHttpRequest>,
    pub status: Option<KeyEntryStatus>,
    /// The 12 words; `None` after `reveal` when none are stored or travel mode hides them.
    pub words: Option<Vec<String>>,
}

fn step(next: Result<Next, String>) -> Result<KeyEntryStep, KeyEntryFfiError> {
    let mut step = KeyEntryStep {
        done: true,
        request: None,
        status: None,
        words: None,
    };
    match next.map_err(fail)? {
        Next::Send { method, path, body } => {
            step.done = false;
            step.request = Some(AuthHttpRequest {
                method,
                path,
                body_json: body,
                needs_session: true,
                confirm_token: None,
                capabilities: None,
                pilot_key: None,
            });
        }
        Next::Done(Done::Status(status)) => step.status = Some(status.into()),
        Next::Done(Done::Words(words)) => {
            step.words = words.map(|w| w.split_whitespace().map(str::to_owned).collect());
        }
    }
    Ok(step)
}

fn key(master: &MasterKeyHandle) -> Result<MasterKey, KeyEntryFfiError> {
    master
        .with_key(|mk| MasterKey::from_bytes(*mk.to_bytes()))
        .map_err(|_| fail(FAILED.to_owned()))
}

/// One call at a time; a new one drops the one before. Drive it from ONE sequence.
#[derive(uniffi::Object)]
pub struct KeyEntryFlowHandle {
    inner: Mutex<Driver>,
}

impl KeyEntryFlowHandle {
    fn driver(&self) -> Result<MutexGuard<'_, Driver>, KeyEntryFfiError> {
        self.inner.lock().map_err(|_| fail(FAILED.to_owned()))
    }
}

#[uniffi::export]
impl KeyEntryFlowHandle {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Driver::default()),
        })
    }

    pub fn status(&self, master: Arc<MasterKeyHandle>, now_ms: i64) -> Result<KeyEntryStep, KeyEntryFfiError> {
        step(self.driver()?.status(key(&master)?, now_ms))
    }

    /// `draft`: the bytes of `SignupFlowHandle.key_entry_draft`.
    pub fn store_draft(
        &self,
        master: Arc<MasterKeyHandle>,
        draft: Vec<u8>,
        now_ms: i64,
    ) -> Result<KeyEntryStep, KeyEntryFfiError> {
        step(self.driver()?.store_draft(key(&master)?, &draft, now_ms))
    }

    pub fn store_words(
        &self,
        master: Arc<MasterKeyHandle>,
        words: String,
        email: String,
        api_base: String,
        user_id: String,
        now_ms: i64,
    ) -> Result<KeyEntryStep, KeyEntryFfiError> {
        let words = Zeroizing::new(words);
        step(
            self.driver()?
                .store_words(key(&master)?, words, email, api_base, user_id, now_ms),
        )
    }

    pub fn reveal(&self, master: Arc<MasterKeyHandle>) -> Result<KeyEntryStep, KeyEntryFfiError> {
        step(self.driver()?.reveal(key(&master)?))
    }

    /// The answer to the last request; `status` is `None` when no answer came.
    pub fn resume(&self, status: Option<u16>, body_json: String) -> Result<KeyEntryStep, KeyEntryFfiError> {
        step(self.driver()?.resume(status.map(|s| (s, body_json))))
    }

    pub fn abandon(&self) {
        if let Ok(mut d) = self.inner.lock() {
            d.abandon();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code<T>(r: Result<T, KeyEntryFfiError>) -> String {
        match r {
            Err(KeyEntryFfiError::KeyEntry { code }) => code,
            Ok(_) => panic!("an error was expected"),
        }
    }

    /// Words made for this run, compared with `assert!` and never printed.
    #[test]
    fn words_stored_over_the_hosts_requests_are_revealed() {
        let (words, master) = beebeeb_core::recovery::generate_recovery_phrase().unwrap();
        let master = MasterKeyHandle::new(master);
        let flow = KeyEntryFlowHandle::new();
        let mut vaults: Vec<serde_json::Value> = Vec::new();
        let mut items: Vec<serde_json::Value> = Vec::new();
        // A server with room for one vault and one item.
        let mut run = |mut step: KeyEntryStep| {
            while !step.done {
                let req = step.request.take().unwrap();
                assert!(req.needs_session);
                let body: serde_json::Value = req
                    .body_json
                    .map_or_else(Default::default, |b| serde_json::from_str(&b).unwrap());
                let path = req.path.split('?').next().unwrap();
                let answer = match (req.method.as_str(), path.rsplit('/').next().unwrap()) {
                    ("GET", "settings") => serde_json::json!({"travel_mode": false}),
                    ("GET", "vaults") => serde_json::json!({"vaults": vaults}),
                    ("GET", "items") => serde_json::json!({"items": items}),
                    ("POST", "vaults") => {
                        vaults.push(serde_json::json!({
                            "id": body["id"], "role": "owner", "wrapped_key": body["wrapped_key"],
                        }));
                        serde_json::json!({})
                    }
                    ("PUT", id) => {
                        items.push(serde_json::json!({
                            "id": id, "revision": 1, "deleted": false, "ciphertext": body["ciphertext"],
                        }));
                        serde_json::json!({})
                    }
                    _ => panic!("unexpected request {} {path}", req.method),
                };
                step = flow.resume(Some(200), answer.to_string()).unwrap();
            }
            step
        };

        let stored = run(flow
            .store_words(
                master.clone(),
                words.to_string(),
                "anna@example.eu".into(),
                "https://api.example.eu".into(),
                "user".into(),
                1,
            )
            .unwrap());
        assert_eq!(stored.status, Some(KeyEntryStatus::Stored));
        let shown = run(flow.reveal(master.clone()).unwrap()).words.unwrap();
        assert!(shown.len() == 12 && shown.join(" ") == words.as_str());
    }

    #[test]
    fn errors_are_codes_and_abandon_ends_the_call() {
        let (_, master) = beebeeb_core::recovery::generate_recovery_phrase().unwrap();
        let master = MasterKeyHandle::new(master);
        let flow = KeyEntryFlowHandle::new();
        let (other, _) = beebeeb_core::recovery::generate_recovery_phrase().unwrap();
        let refused = flow.store_words(
            master.clone(),
            other.to_string(),
            String::new(),
            String::new(),
            String::new(),
            0,
        );
        assert_eq!(code(refused), "words_do_not_match");

        assert!(!flow.status(master.clone(), 0).unwrap().done);
        let gate = r#"{"code":"pass_not_enabled"}"#;
        assert_eq!(code(flow.resume(Some(403), gate.into())), "pass_not_enabled");

        flow.status(master.clone(), 0).unwrap();
        assert_eq!(code(flow.resume(None, String::new())), "offline");

        flow.status(master, 0).unwrap();
        flow.abandon();
        assert_eq!(code(flow.resume(Some(200), "{}".into())), "failed");
    }
}
