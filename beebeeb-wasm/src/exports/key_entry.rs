//! WASM surface for the key entry (`beebeeb_account::key_entry`): the 12 words, kept where Beebeeb
//! Pass keeps them. Thin: no rule lives here. `new KeyEntryFlow()`, then `status`, `storeDraft`,
//! `storeWords` or `reveal`; each answers a step. While `done` is false, JS sends `request`
//! (`{method, path, body, needsSession}`) with `fetch` and feeds the answer to `resume`, with
//! `undefined` as the status when no answer came. A done step holds `status` (`"stored"`,
//! `"not_stored"`, `"hidden"`) or, after `reveal`, `words` (the 12 words, or `null`).
//!
//! Errors are thrown as the code string only: `words_do_not_match`, `pass_not_enabled`, `offline`,
//! `busy`, `failed`.
//!
//! Secrets: the words leave once, in the done step of `reveal`; nothing here prints or keeps them.
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use beebeeb_account::key_entry as account;
use beebeeb_account::{AccountError, AccountHttp};
use beebeeb_core::kdf::MasterKey;
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use super::auth_flow::to_js;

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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestJs<'a> {
    method: &'a str,
    path: &'a str,
    body: Option<serde_json::Value>,
    needs_session: bool,
}

#[derive(Serialize)]
struct StepJs<'a> {
    done: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<RequestJs<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    /// Absent unless this ends a `reveal`; then `null` when there is nothing to show.
    #[serde(skip_serializing_if = "Option::is_none")]
    words: Option<Option<Vec<&'a str>>>,
}

fn thrown(code: String) -> JsValue {
    JsValue::from_str(&code)
}

fn step(next: Result<Next, String>) -> Result<JsValue, JsValue> {
    let next = next.map_err(thrown)?;
    let mut js = StepJs {
        done: true,
        request: None,
        status: None,
        words: None,
    };
    match &next {
        Next::Send { method, path, body } => {
            js.done = false;
            js.request = Some(RequestJs {
                method,
                path,
                body: body.as_deref().and_then(|b| serde_json::from_str(b).ok()),
                needs_session: true,
            });
        }
        Next::Done(Done::Status(status)) => js.status = Some(status.as_str()),
        Next::Done(Done::Words(words)) => {
            js.words = Some(words.as_ref().map(|w| w.split_whitespace().collect()));
        }
    }
    to_js(&js).map_err(|_| thrown(FAILED.to_owned()))
}

fn master(key: &[u8]) -> Result<MasterKey, JsValue> {
    let bytes = Zeroizing::new(<[u8; 32]>::try_from(key).map_err(|_| thrown(FAILED.to_owned()))?);
    Ok(MasterKey::from_bytes(*bytes))
}

/// One call at a time. `masterKey` is the 32-byte account key; `nowMs` is `Date.now()`.
#[wasm_bindgen(js_name = KeyEntryFlow)]
#[derive(Default)]
pub struct KeyEntryFlowJs {
    inner: Driver,
}

#[wasm_bindgen(js_class = KeyEntryFlow)]
impl KeyEntryFlowJs {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&mut self, master_key: &[u8], now_ms: f64) -> Result<JsValue, JsValue> {
        step(self.inner.status(master(master_key)?, now_ms as i64))
    }

    /// `draft`: the bytes of `WasmSignupCeremony.keyEntryDraft`.
    #[wasm_bindgen(js_name = storeDraft)]
    pub fn store_draft(&mut self, master_key: &[u8], draft: &[u8], now_ms: f64) -> Result<JsValue, JsValue> {
        step(self.inner.store_draft(master(master_key)?, draft, now_ms as i64))
    }

    #[wasm_bindgen(js_name = storeWords)]
    pub fn store_words(
        &mut self,
        master_key: &[u8],
        words: String,
        email: String,
        api_base: String,
        user_id: String,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let words = Zeroizing::new(words);
        step(
            self.inner
                .store_words(master(master_key)?, words, email, api_base, user_id, now_ms as i64),
        )
    }

    pub fn reveal(&mut self, master_key: &[u8]) -> Result<JsValue, JsValue> {
        step(self.inner.reveal(master(master_key)?))
    }

    pub fn resume(&mut self, status: Option<u16>, body_text: String) -> Result<JsValue, JsValue> {
        step(self.inner.resume(status.map(|s| (s, body_text))))
    }

    pub fn abandon(&mut self) {
        self.inner.abandon();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_hands_its_requests_to_the_host_and_ends_in_a_code() {
        let mut d = Driver::default();
        let Ok(Next::Send { method, path, .. }) = d.reveal(MasterKey::from_bytes([7; 32])) else {
            panic!("a request first")
        };
        assert_eq!((method.as_str(), path.as_str()), ("GET", "/api/v1/pass/vaults"));
        assert_eq!(d.resume(None).err().as_deref(), Some("offline"));
        // Ended: nothing to resume.
        assert_eq!(d.resume(None).err().as_deref(), Some("failed"));

        let refused = d.store_words(
            MasterKey::from_bytes([7; 32]),
            Zeroizing::new("not twelve words".to_owned()),
            String::new(),
            String::new(),
            String::new(),
            0,
        );
        assert_eq!(refused.err().as_deref(), Some("words_do_not_match"));
        assert_eq!(
            d.store_draft(MasterKey::from_bytes([7; 32]), b"{}", 0).err().as_deref(),
            Some("failed")
        );
    }
}
