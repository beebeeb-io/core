//! The live socket of the products: `Client::product_live`.
//!
//! One socket per app says that something changed and never what. It opens on the session of this app, in the
//! `Authorization` header and never in the address. Frames come out of [`ProductLive::next`] until it ends, and
//! [`LiveEnd`] says why, so that the caller knows whether to come back.
//!
//! - Nothing runs beside it: no task, no timer. Dropping a [`ProductLive`] closes the connection, and
//!   [`ProductLive::close`] says goodbye first.
//! - It answers the server's pings while `next` is waited for. When nothing at all came for 75 seconds (9 minutes when
//!   idle), it is dead and ends. The time the device slept counts.
//! - It belongs to the session it opened on. A switch of account, a new session, a sign-out or a closed vault ends it.
//! - Coming back is for the caller, who knows when the network or the window came back. After connecting it reads once:
//!   signals other than `wake` are not kept.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use beebeeb_api::{Answer, ApiError, Header, Method};
use beebeeb_core::product_keys::is_product_slug;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::broadcast::{self, error::RecvError},
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error as SocketError, Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{CloseFrame, Role, WebSocketConfig, frame::coding::CloseCode},
    },
};

use crate::{Client, ClientError, EngineEvent, ProductCall, TransportError};

/// How long opening may take, once the connection is there.
pub(crate) const LIVE_OPEN_WAIT: Duration = Duration::from_secs(20);
/// The server pings every 30 seconds.
const SILENCE: Duration = Duration::from_secs(75);
/// With `idle` it pings every 4 minutes.
const SILENCE_IDLE: Duration = Duration::from_secs(9 * 60);
/// What waited while the caller was away is read before a socket counts as dead.
const CATCHING_UP: Duration = Duration::from_secs(5);
/// How often a wait looks whether the device slept meanwhile.
const LOOK_AGAIN: Duration = Duration::from_secs(15);
const ACK_WAIT: Duration = Duration::from_secs(20);
const CLOSE_WAIT: Duration = Duration::from_secs(2);
/// A frame has numbers and ids only.
const MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_PRODUCTS: usize = 6;

const SESSION_ENDED: u16 = 4001;
const SIGNALS_MISSED: u16 = 4002;
const REPLACED: u16 = 4003;
const REFUSED: u16 = 1008;

/// What to listen to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveRequest {
    /// The slugs of the products to hear, one to six.
    pub products: Vec<String>,
    /// The id the server gave this install; it turns on `wake` for it.
    pub device_id: Option<String>,
    /// For a phone in the background: the server pings seldom, so that the phone sleeps.
    pub idle: bool,
}

/// One signal. `Debug` shows its kind alone.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveFrame {
    /// `<product or area>.<name>`, or `wake`. One you do not know is nothing to act on.
    pub kind: String,
    /// The numbers and ids that belong to it; `Null` when there are none.
    pub data: serde_json::Value,
    /// The whole frame as it came, JSON.
    pub text: String,
}

impl LiveFrame {
    fn read(text: String) -> Option<Self> {
        let mut frame: serde_json::Value = serde_json::from_str(&text).ok()?;
        let kind = frame.get("type")?.as_str()?.to_owned();
        let data = frame.get_mut("data").map(serde_json::Value::take).unwrap_or_default();
        Some(Self { kind, data, text })
    }
}

impl std::fmt::Debug for LiveFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveFrame")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Why a socket ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveEndReason {
    /// 4001: the session ended or the account is suspended. Do not come back. One request (`GET /api/v1/products`) tells
    /// which it is; when that is simply answered, this app has a new session by now and may connect.
    SessionEnded,
    /// 4002: signals were missed. Come back and read everything again.
    SignalsMissed,
    /// 4003: a newer socket of this install took over. Connect again when this app is used again.
    Replaced,
    /// 1008: the server did not take what this client sent. Come back as after a broken connection.
    Refused,
    /// Nothing came for too long. Come back and read once.
    Silent,
    /// The connection broke, or the server closed it for another reason. Come back after 1, 2, 4 … 60 seconds and a
    /// random part.
    Broken,
    /// In this app the session changed: another account, a new session, a sign-out or a closed vault. Connect again on
    /// what is signed in now, if anything is.
    SessionChanged,
}

/// The end of a socket, the same every time it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the live socket ended")]
pub struct LiveEnd {
    pub reason: LiveEndReason,
    /// The close code of the server, when it sent one.
    pub code: Option<u16>,
}

impl LiveEnd {
    fn from_server(code: Option<u16>) -> Self {
        let reason = match code {
            Some(SESSION_ENDED) => LiveEndReason::SessionEnded,
            Some(SIGNALS_MISSED) => LiveEndReason::SignalsMissed,
            Some(REPLACED) => LiveEndReason::Replaced,
            Some(REFUSED) => LiveEndReason::Refused,
            _ => LiveEndReason::Broken,
        };
        Self { reason, code }
    }

    fn here(reason: LiveEndReason) -> Self {
        Self { reason, code: None }
    }

    /// Whether to connect again without anything else happening first.
    pub fn comes_back(&self) -> bool {
        matches!(
            self.reason,
            LiveEndReason::SignalsMissed | LiveEndReason::Refused | LiveEndReason::Silent | LiveEndReason::Broken
        )
    }
}

pub type LiveSocketFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;
pub type LiveOpeningFuture<'a> = LiveSocketFuture<'a, LiveOpening>;

/// What came over a socket.
#[derive(Clone, PartialEq, Eq)]
pub enum LiveEvent {
    Text(String),
    /// A ping or a pong: nothing to read, but the other side is there.
    Alive,
    /// The other side closed it, with its code when it gave one. Nothing follows.
    Closed(Option<u16>),
}

/// One open socket of a [`crate::Transport`].
pub trait LiveSocket: Send {
    /// The next thing that came. Pings are answered here. A call that is dropped halfway loses nothing.
    fn next(&mut self) -> LiveSocketFuture<'_, LiveEvent>;

    fn send_text(&mut self, text: String) -> LiveSocketFuture<'_, ()>;

    /// Says goodbye and waits until the other side did. Dropping a socket closes it as well.
    fn close(&mut self) -> LiveSocketFuture<'_, ()>;
}

/// What came of opening a socket.
pub enum LiveOpening {
    Open(Box<dyn LiveSocket>),
    /// An answer instead of a socket: a refusal.
    Http(Answer),
}

/// An open live socket. One owner reads and acknowledges.
pub struct ProductLive {
    socket: Option<Box<dyn LiveSocket>>,
    end: Option<LiveEnd>,
    silence: Duration,
    /// When it counts as dead, unless something comes. This clock stands still while the device sleeps.
    dead_at: Instant,
    /// When something came last, on the clock that goes on while the device sleeps.
    heard_at: SystemTime,
    /// Whether `dead_at` was set by [`Self::catch_up`] since something came.
    put_off: bool,
    account: broadcast::Receiver<EngineEvent>,
    generation: Arc<AtomicU64>,
    opened_for: u64,
}

impl std::fmt::Debug for ProductLive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductLive")
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl ProductLive {
    /// The next signal, or why there are no more; after the end the same [`LiveEnd`] every time. Waiting for it may be
    /// given up at any point, no frame is lost by that. A frame without a type is passed over.
    pub async fn next(&mut self) -> Result<LiveFrame, LiveEnd> {
        if self.dead_at < Instant::now() + CATCHING_UP {
            self.catch_up();
        }
        loop {
            self.check_standing()?;
            // A clock that was set back says nothing here; one that jumped ahead costs one reconnect.
            if self.heard_at.elapsed().is_ok_and(|silent| silent > self.silence) {
                self.catch_up();
            }
            let Some(socket) = self.socket.as_mut() else {
                return Err(self.ended(LiveEnd::here(LiveEndReason::Broken)));
            };
            let until = self.dead_at.min(Instant::now() + LOOK_AGAIN);
            // The account first: once it moved, nothing of the old one is handed out any more.
            let came = tokio::select! {
                biased;
                event = self.account.recv() => Err(event),
                came = timeout_at(until, socket.next()) => Ok(came),
            };
            match came {
                // Every client is gone, and so is the session.
                Err(Err(RecvError::Closed)) => return Err(self.ended(LiveEnd::here(LiveEndReason::SessionChanged))),
                Err(_) => continue,
                Ok(Err(_)) if until < self.dead_at => continue,
                Ok(Err(_)) => return Err(self.ended(LiveEnd::here(LiveEndReason::Silent))),
                Ok(Ok(Err(_))) => return Err(self.ended(LiveEnd::here(LiveEndReason::Broken))),
                Ok(Ok(Ok(LiveEvent::Closed(code)))) => {
                    let end = LiveEnd::from_server(code);
                    let socket = self.socket.take();
                    self.end = Some(end);
                    say_goodbye(socket).await;
                    return Err(end);
                }
                Ok(Ok(Ok(LiveEvent::Alive))) => self.heard(),
                Ok(Ok(Ok(LiveEvent::Text(text)))) => {
                    self.heard();
                    if let Some(frame) = LiveFrame::read(text) {
                        return Ok(frame);
                    }
                }
            }
        }
    }

    /// Says that what `wake` number `seq` stood for was fetched. When this fails the socket is over, and
    /// [`Self::next`] says why; the server sends the wake again on the next one.
    pub async fn ack(&mut self, seq: i64) -> Result<(), LiveEnd> {
        self.check_standing()?;
        let Some(socket) = self.socket.as_mut() else {
            return Err(LiveEnd::here(LiveEndReason::Broken));
        };
        let said = socket.send_text(format!(r#"{{"type":"ack","seq":{seq}}}"#));
        match timeout(ACK_WAIT, said).await {
            Ok(Ok(())) => Ok(()),
            // Not written down as the end: the code the server closed with may still be waiting to be read.
            _ => Err(LiveEnd::here(LiveEndReason::Broken)),
        }
    }

    /// Closes the socket and waits two seconds at most for the server to do so too. An error is the end it already had.
    pub async fn close(mut self) -> Result<(), LiveEnd> {
        if let Some(end) = self.end {
            return Err(end);
        }
        say_goodbye(self.socket.take()).await;
        Ok(())
    }

    /// Whether it stands and the session it opened on is still the one of this app.
    fn check_standing(&mut self) -> Result<(), LiveEnd> {
        if self.end.is_none() && self.generation.load(Ordering::Acquire) != self.opened_for {
            self.ended(LiveEnd::here(LiveEndReason::SessionChanged));
        }
        self.end.map_or(Ok(()), Err)
    }

    fn heard(&mut self) {
        self.dead_at = Instant::now() + self.silence;
        self.heard_at = SystemTime::now();
        self.put_off = false;
    }

    /// The caller or the device was away: what waited meanwhile has a moment to be read, and then it is dead. Once, until
    /// something comes.
    fn catch_up(&mut self) {
        if !self.put_off {
            self.dead_at = Instant::now() + CATCHING_UP;
            self.put_off = true;
        }
    }

    /// As if the device had slept for so long just now.
    #[cfg(test)]
    pub(crate) fn sleep_for_test(&mut self, slept: Duration) {
        self.heard_at -= slept;
    }

    /// Writes the end down and drops the connection.
    fn ended(&mut self, end: LiveEnd) -> LiveEnd {
        self.socket = None;
        *self.end.get_or_insert(end)
    }
}

async fn say_goodbye(socket: Option<Box<dyn LiveSocket>>) {
    if let Some(mut socket) = socket {
        let _ = timeout(CLOSE_WAIT, socket.close()).await;
    }
}

impl Client {
    /// Opens the live socket on the session of this app. A refusal of the server is `ApiError::Server`, with its code and
    /// its `Retry-After`; a 401 is acted on as on every other request ([`Client::device_revoked`]). Work, like
    /// [`Client::product_request`]: it runs while the screen is locked, and not on a closed vault.
    pub async fn product_live(&self, request: LiveRequest) -> Result<ProductLive, ClientError> {
        self.work_call()?;
        self.connect_live(request, None).await
    }

    /// [`Self::product_live`] for work that belongs to one account: `StaleAccount` when another one is signed in.
    pub async fn product_live_for(&self, account_id: &str, request: LiveRequest) -> Result<ProductLive, ClientError> {
        self.work_call()?;
        self.connect_live(request, Some(account_id)).await
    }

    async fn connect_live(&self, request: LiveRequest, account: Option<&str>) -> Result<ProductLive, ClientError> {
        let path = live_path(&request).ok_or(TransportError::Configuration)?;
        // Listening begins before the session is read, so no change falls in between.
        let (account_events, generation) = self.watch_account();
        let (session, sent_on) = self.session_headers(account)?;
        let opened_for = sent_on.generation;
        let call = ProductCall::new(Method::Get, path, session, Vec::new());
        let opening = self.transport().open_live(call, MAX_FRAME_BYTES).await?;
        if opened_for != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        match opening {
            LiveOpening::Open(socket) => {
                let silence = if request.idle { SILENCE_IDLE } else { SILENCE };
                Ok(ProductLive {
                    socket: Some(socket),
                    end: None,
                    silence,
                    dead_at: Instant::now() + silence,
                    heard_at: SystemTime::now(),
                    put_off: false,
                    account: account_events,
                    generation,
                    opened_for,
                })
            }
            LiveOpening::Http(answer) => Err(match self.heed_answer(&answer, sent_on) {
                Some(refusal) => {
                    let wait = answer
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("retry-after"));
                    ApiError::Server(match wait {
                        Some(header) => refusal.with_retry_after_header(&header.value),
                        None => refusal,
                    })
                    .into()
                }
                // Something on the way answered that knows no sockets.
                None => TransportError::InvalidStream.into(),
            }),
        }
    }
}

/// The address of the socket. Everything in it is a slug, an id or a digit; the session never is.
fn live_path(request: &LiveRequest) -> Option<String> {
    let products = &request.products;
    if products.is_empty() || products.len() > MAX_PRODUCTS || !products.iter().all(|slug| is_product_slug(slug)) {
        return None;
    }
    let mut path = format!("/api/v1/live?products={}", products.join(","));
    if let Some(device_id) = &request.device_id {
        let device_id = uuid::Uuid::parse_str(device_id).ok()?;
        path.push_str(&format!("&device={}", device_id.hyphenated()));
    }
    if request.idle {
        path.push_str("&idle=1");
    }
    Some(path)
}

/// A fresh `Sec-WebSocket-Key`.
pub(crate) fn websocket_key() -> String {
    generate_key()
}

/// Whether a 101 really opened the socket that was asked for: a WebSocket, the answer to this very key, and no extension
/// or subprotocol, because none was asked for.
pub(crate) fn websocket_was_opened(headers: &[Header], key: &str) -> bool {
    let named = |name: &'static str| {
        headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    };
    let says = |name: &'static str, word: &str| {
        named(name)
            .flat_map(|value| value.split(','))
            .any(|part| part.trim().eq_ignore_ascii_case(word))
    };
    says("upgrade", "websocket")
        && says("connection", "upgrade")
        && named("sec-websocket-accept").eq([derive_accept_key(key.as_bytes()).as_str()])
        && named("sec-websocket-extensions").next().is_none()
        && named("sec-websocket-protocol").next().is_none()
}

/// The WebSocket frames over a connection that was upgraded already.
pub(crate) struct WebSocketLive<S> {
    frames: WebSocketStream<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> WebSocketLive<S> {
    pub(crate) async fn over(connection: S, max_frame_bytes: usize) -> Self {
        let bounds = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(0)
            .max_write_buffer_size(16 * 1024)
            .max_message_size(Some(max_frame_bytes))
            .max_frame_size(Some(max_frame_bytes));
        Self {
            frames: WebSocketStream::from_raw_socket(connection, Role::Client, Some(bounds)).await,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> LiveSocket for WebSocketLive<S> {
    fn next(&mut self) -> LiveSocketFuture<'_, LiveEvent> {
        Box::pin(async move {
            // The pong to a ping leaves with the read that follows.
            match self.frames.next().await {
                Some(Ok(Message::Text(text))) => Ok(LiveEvent::Text(text.as_str().to_owned())),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => Ok(LiveEvent::Alive),
                Some(Ok(Message::Close(frame))) => Ok(LiveEvent::Closed(frame.map(|frame| u16::from(frame.code)))),
                Some(Ok(Message::Binary(_) | Message::Frame(_))) => Err(TransportError::InvalidStream),
                Some(Err(SocketError::Capacity(_))) => Err(TransportError::EventTooLarge),
                Some(Err(SocketError::Utf8(_))) => Err(TransportError::InvalidStream),
                Some(Err(_)) => Err(TransportError::Network),
                None => Ok(LiveEvent::Closed(None)),
            }
        })
    }

    fn send_text(&mut self, text: String) -> LiveSocketFuture<'_, ()> {
        Box::pin(async move {
            self.frames
                .send(Message::text(text))
                .await
                .map_err(|_| TransportError::Network)
        })
    }

    fn close(&mut self) -> LiveSocketFuture<'_, ()> {
        Box::pin(async move {
            // When the other side closed it, this sends the answer that is waiting instead.
            let goodbye = CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            };
            self.frames
                .close(Some(goodbye))
                .await
                .map_err(|_| TransportError::Network)?;
            while let Some(Ok(_)) = self.frames.next().await {}
            Ok(())
        })
    }
}
