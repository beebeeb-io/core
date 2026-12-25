use std::{future::Future, pin::Pin, time::Duration};

use beebeeb_api::{Answer, Header, Method, Request};
use zeroize::Zeroize;

#[cfg(feature = "uploads")]
use crate::TransferCall;
#[cfg(feature = "native-transport")]
use crate::live::{LIVE_OPEN_WAIT, LiveOpening, LiveOpeningFuture, WebSocketLive, websocket_key, websocket_was_opened};

pub(crate) fn validate_api_base(api_base: &str) -> Result<url::Url, TransportError> {
    let base = url::Url::parse(api_base).map_err(|_| TransportError::Configuration)?;
    let host = base.host_str().ok_or(TransportError::Configuration)?;
    let loopback_http = base.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    if base.scheme() == "https" || loopback_http {
        Ok(base)
    } else {
        Err(TransportError::Configuration)
    }
}

/// Whether `path` stays under `/api/v1/` exactly as written: nothing a URL parser would rewrite
/// (dot segments, also percent-encoded, backslashes, tabs) and no fragment.
pub(crate) fn is_api_path(path: &str) -> bool {
    let route = path.split_once('?').map_or(path, |(route, _)| route);
    route.starts_with("/api/v1/")
        && !path.contains('#')
        && url::Url::parse("https://localhost")
            .and_then(|base| base.join(route))
            .is_ok_and(|url| url.path() == route)
}

pub type TransportFuture<'a> = Pin<Box<dyn Future<Output = Result<Answer, TransportError>> + Send + 'a>>;
pub type TransportStreamFuture<'a> = Pin<Box<dyn Future<Output = Result<StreamResponse, TransportError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    pub max_event_bytes: usize,
    pub max_events: usize,
    pub max_stream_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamBatch {
    pub events: Vec<Vec<u8>>,
    /// `false` means the transport returned after reaching `max_events` while
    /// the server stream was still open.
    pub ended: bool,
}

/// A stream transport must preserve a non-success HTTP answer so the common
/// client layer can apply account-mismatch and session-expiry policy.
#[derive(Debug)]
pub enum StreamResponse {
    Batch(StreamBatch),
    Http(Answer),
}

/// A refusal says why in a few lines; no more of it is read, whatever the caller allows for an answer.
pub(crate) const MAX_REFUSAL_BYTES: usize = 64 * 1024;
/// The longest an answer may be silent between two pieces.
#[cfg(feature = "native-transport")]
const ANSWER_IDLE: Duration = Duration::from_secs(30);
/// The slowest connection a body is given time for, in bytes per second.
#[cfg(feature = "native-transport")]
const SLOWEST_UPLOAD: u64 = 8 * 1024;

/// A request outside the typed routes: one to a product ([`crate::ProductRequest`]) or the opening of the live socket.
/// Core made it: the path and the headers are checked and the session is the client's own. A transport sends it as it
/// is, to its own server, and follows no redirect with it. Wiped on drop; `Debug` shows neither the body nor the path.
pub struct ProductCall {
    method: Method,
    path: String,
    headers: Vec<Header>,
    body: Vec<u8>,
}

impl ProductCall {
    pub(crate) fn new(method: Method, path: String, headers: Vec<Header>, body: Vec<u8>) -> Self {
        Self {
            method,
            path,
            headers,
            body,
        }
    }

    pub(crate) fn add_headers(&mut self, headers: impl IntoIterator<Item = Header>) {
        self.headers.extend(headers);
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// The path with its query, as it goes to the server.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

impl Drop for ProductCall {
    fn drop(&mut self) {
        self.path.zeroize();
        self.body.zeroize();
        for header in &mut self.headers {
            header.value.zeroize();
        }
    }
}

impl std::fmt::Debug for ProductCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductCall")
            .field("method", &self.method)
            .field("path", &"[REDACTED]")
            .field("headers", &self.headers)
            .field("body", &format_args!("[REDACTED; {} bytes]", self.body.len()))
            .finish()
    }
}

pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, request: Request, max_response_bytes: usize) -> TransportFuture<'a>;

    /// A body whose total duration is unbounded while bytes keep arriving.
    /// Native transports enforce `idle_timeout` between body chunks.
    fn send_progress<'a>(
        &'a self,
        request: Request,
        max_response_bytes: usize,
        _idle_timeout: Duration,
    ) -> TransportFuture<'a> {
        self.send(request, max_response_bytes)
    }

    fn stream<'a>(&'a self, request: Request, limits: StreamLimits) -> TransportStreamFuture<'a> {
        Box::pin(async move {
            let answer = self.send(request, limits.max_stream_bytes).await?;
            if !(200..=299).contains(&answer.status) {
                return Ok(StreamResponse::Http(answer));
            }
            decode_sse(&answer.body, limits).map(StreamResponse::Batch)
        })
    }

    /// One request to a product. Whatever the server answers is the answer, a redirect too; it is sent once. A
    /// transport that does not carry products refuses.
    fn send_product<'a>(&'a self, _call: ProductCall, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async { Err(TransportError::Configuration) })
    }

    /// Sends one piece of an upload, a `PUT` whose body is read from its file while it goes out. Whatever is answered is
    /// the answer, a redirect too; it is sent once. A transport that does not carry uploads refuses.
    #[cfg(feature = "uploads")]
    fn send_transfer<'a>(&'a self, _call: TransferCall, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async { Err(TransportError::Configuration) })
    }

    /// Opens the live socket. An answer that is no socket is given back as it is. A transport that has none refuses.
    #[cfg(feature = "native-transport")]
    fn open_live<'a>(&'a self, _call: ProductCall, _max_frame_bytes: usize) -> LiveOpeningFuture<'a> {
        Box::pin(async { Err(TransportError::Configuration) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("transport configuration is invalid")]
    Configuration,
    #[error("the request could not be sent")]
    Network,
    #[error("the response exceeded its size limit")]
    ResponseTooLarge,
    #[error("the response contained an invalid header")]
    InvalidHeader,
    #[error("a stream event exceeded its size limit")]
    EventTooLarge,
    #[error("the stream exceeded its size limit")]
    StreamTooLarge,
    #[error("the stream framing was invalid")]
    InvalidStream,
}

pub fn decode_sse(body: &[u8], limits: StreamLimits) -> Result<StreamBatch, TransportError> {
    if limits.max_event_bytes == 0 || limits.max_events == 0 || limits.max_stream_bytes == 0 {
        return Err(TransportError::Configuration);
    }
    if body.len() > limits.max_stream_bytes {
        return Err(TransportError::StreamTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| TransportError::InvalidStream)?;
    let ended_cleanly = text.is_empty() || text.ends_with("\n\n") || text.ends_with("\r\n\r\n");
    if !ended_cleanly {
        return Err(TransportError::InvalidStream);
    }
    let normalized = text.replace("\r\n", "\n");
    let mut events = Vec::new();
    for frame in normalized.split("\n\n") {
        if frame.is_empty() {
            continue;
        }
        let mut data = Vec::new();
        for line in frame.lines() {
            let Some(value) = line.strip_prefix("data:") else {
                continue;
            };
            let value = value.strip_prefix(' ').unwrap_or(value).as_bytes();
            let joined = data
                .len()
                .checked_add(value.len())
                .ok_or(TransportError::EventTooLarge)?;
            if joined > limits.max_event_bytes {
                return Err(TransportError::EventTooLarge);
            }
            if !data.is_empty() {
                data.push(b'\n');
            }
            data.extend_from_slice(value);
        }
        if data.is_empty() {
            continue;
        }
        events.push(data);
        if events.len() == limits.max_events {
            return Ok(StreamBatch { events, ended: false });
        }
    }
    Ok(StreamBatch { events, ended: true })
}

#[cfg(feature = "native-transport")]
pub struct ReqwestTransport {
    base: reqwest::Url,
    client: reqwest::Client,
    progress_client: reqwest::Client,
    /// Made at the first live socket: most apps never open one.
    live_client: std::sync::OnceLock<reqwest::Client>,
}

#[cfg(feature = "native-transport")]
impl ReqwestTransport {
    pub fn new(api_base: &str) -> Result<Self, TransportError> {
        let mut base = validate_api_base(api_base)?;
        base.set_path("/");
        base.set_query(None);
        base.set_fragment(None);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| TransportError::Configuration)?;
        let progress_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| TransportError::Configuration)?;
        Ok(Self {
            base,
            client,
            progress_client,
            live_client: std::sync::OnceLock::new(),
        })
    }

    fn outgoing(&self, request: &Request) -> Result<reqwest::RequestBuilder, TransportError> {
        self.outgoing_with(&self.client, request)
    }

    fn outgoing_with(
        &self,
        client: &reqwest::Client,
        request: &Request,
    ) -> Result<reqwest::RequestBuilder, TransportError> {
        let path = request.path().strip_prefix('/').ok_or(TransportError::Configuration)?;
        let url = self.base.join(path).map_err(|_| TransportError::Configuration)?;
        let mut outgoing = client.request(http_method(request.method()), url);
        for header in request.headers() {
            outgoing = outgoing.header(&header.name, &header.value);
        }
        Ok(outgoing.body(request.body().to_vec()))
    }

    fn outgoing_call(
        &self,
        client: &reqwest::Client,
        call: &ProductCall,
    ) -> Result<reqwest::RequestBuilder, TransportError> {
        let path = call.path().strip_prefix('/').ok_or(TransportError::Configuration)?;
        let url = self.base.join(path).map_err(|_| TransportError::Configuration)?;
        // The path was checked when the call was made. This is the last look before the session leaves the device: the
        // address is on our own server, and it is the path that was checked, letter for letter.
        if url.origin() != self.base.origin() || &url[url::Position::BeforePath..] != call.path() {
            return Err(TransportError::Configuration);
        }
        let mut outgoing = client.request(http_method(call.method()), url);
        for header in call.headers() {
            let mut value =
                reqwest::header::HeaderValue::from_str(&header.value).map_err(|_| TransportError::Configuration)?;
            value.set_sensitive(!header.value_is_printable());
            outgoing = outgoing.header(header.name.as_str(), value);
        }
        Ok(outgoing)
    }

    #[cfg(feature = "uploads")]
    fn outgoing_transfer(&self, call: &TransferCall) -> Result<reqwest::RequestBuilder, TransportError> {
        let url = match call.url().strip_prefix('/') {
            Some(path) => {
                let url = self.base.join(path).map_err(|_| TransportError::Configuration)?;
                // As in `outgoing_call`: the last look before the token of the upload leaves the device.
                if url.origin() != self.base.origin() || &url[url::Position::BeforePath..] != call.url() {
                    return Err(TransportError::Configuration);
                }
                url
            }
            None => validate_api_base(call.url())?,
        };
        let mut outgoing = self.progress_client.put(url);
        for header in call.headers() {
            let mut value =
                reqwest::header::HeaderValue::from_str(&header.value).map_err(|_| TransportError::Configuration)?;
            value.set_sensitive(!header.value_is_printable());
            outgoing = outgoing.header(header.name.as_str(), value);
        }
        Ok(outgoing)
    }

    /// A socket is an upgrade of HTTP/1.1, so this client speaks nothing else, and it has no limit on the whole.
    fn live_client(&self) -> Result<&reqwest::Client, TransportError> {
        if let Some(client) = self.live_client.get() {
            return Ok(client);
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .http1_only()
            .build()
            .map_err(|_| TransportError::Configuration)?;
        Ok(self.live_client.get_or_init(|| client))
    }
}

#[cfg(feature = "native-transport")]
fn http_method(method: Method) -> reqwest::Method {
    match method {
        Method::Get => reqwest::Method::GET,
        Method::Post => reqwest::Method::POST,
        Method::Put => reqwest::Method::PUT,
        Method::Patch => reqwest::Method::PATCH,
        Method::Delete => reqwest::Method::DELETE,
    }
}

/// The headers that are text. One that is not is left out: it is none that anybody reads here.
#[cfg(feature = "native-transport")]
pub(crate) fn text_headers(headers: &reqwest::header::HeaderMap) -> Vec<Header> {
    headers
        .iter()
        .filter_map(|(name, value)| Some(Header::new(name.as_str(), value.to_str().ok()?)))
        .collect()
}

#[cfg(feature = "native-transport")]
pub(crate) async fn bounded_body(
    response: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut body = Vec::new();
    loop {
        let chunk = tokio::time::timeout(ANSWER_IDLE, response.chunk())
            .await
            .map_err(|_| TransportError::Network)?
            .map_err(|_| TransportError::Network)?;
        let Some(chunk) = chunk else { return Ok(body) };
        let new_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or(TransportError::ResponseTooLarge)?;
        if new_len > max_bytes {
            return Err(TransportError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
}

/// How long a product may take until it begins to answer: half a minute, and time for the body to leave on a slow
/// connection. A caller that wants less stops waiting itself.
#[cfg(feature = "native-transport")]
pub(crate) fn answer_wait(body_len: usize) -> Duration {
    let leaving = u64::try_from(body_len).unwrap_or(u64::MAX) / SLOWEST_UPLOAD;
    Duration::from_secs(leaving.saturating_add(30))
}

#[cfg(feature = "native-transport")]
impl Transport for ReqwestTransport {
    fn send<'a>(&'a self, request: Request, max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move {
            let mut response = self
                .outgoing(&request)?
                .send()
                .await
                .map_err(|_| TransportError::Network)?;
            let status = response.status().as_u16();
            let mut headers = Vec::with_capacity(response.headers().len());
            for (name, value) in response.headers() {
                headers.push(Header::new(
                    name.as_str(),
                    value.to_str().map_err(|_| TransportError::InvalidHeader)?,
                ));
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| TransportError::Network)? {
                let new_len = body
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(TransportError::ResponseTooLarge)?;
                if new_len > max_response_bytes {
                    return Err(TransportError::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Answer::new(status, headers, body))
        })
    }

    fn send_progress<'a>(
        &'a self,
        request: Request,
        max_response_bytes: usize,
        idle_timeout: Duration,
    ) -> TransportFuture<'a> {
        Box::pin(async move {
            let mut response = self
                .outgoing_with(&self.progress_client, &request)?
                .send()
                .await
                .map_err(|_| TransportError::Network)?;
            let status = response.status().as_u16();
            let mut headers = Vec::with_capacity(response.headers().len());
            for (name, value) in response.headers() {
                headers.push(Header::new(
                    name.as_str(),
                    value.to_str().map_err(|_| TransportError::InvalidHeader)?,
                ));
            }
            let mut body = Vec::new();
            loop {
                let chunk = tokio::time::timeout(idle_timeout, response.chunk())
                    .await
                    .map_err(|_| TransportError::Network)?
                    .map_err(|_| TransportError::Network)?;
                let Some(chunk) = chunk else { break };
                let new_len = body
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(TransportError::ResponseTooLarge)?;
                if new_len > max_response_bytes {
                    return Err(TransportError::ResponseTooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Answer::new(status, headers, body))
        })
    }

    fn stream<'a>(&'a self, request: Request, limits: StreamLimits) -> TransportStreamFuture<'a> {
        Box::pin(async move {
            if limits.max_event_bytes == 0 || limits.max_events == 0 || limits.max_stream_bytes == 0 {
                return Err(TransportError::Configuration);
            }
            let mut response = self
                .outgoing_with(&self.progress_client, &request)?
                .send()
                .await
                .map_err(|_| TransportError::Network)?;
            if !response.status().is_success() {
                let status = response.status().as_u16();
                let mut headers = Vec::with_capacity(response.headers().len());
                for (name, value) in response.headers() {
                    headers.push(Header::new(
                        name.as_str(),
                        value.to_str().map_err(|_| TransportError::InvalidHeader)?,
                    ));
                }
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|_| TransportError::Network)? {
                    let new_len = body
                        .len()
                        .checked_add(chunk.len())
                        .ok_or(TransportError::StreamTooLarge)?;
                    if new_len > limits.max_stream_bytes {
                        return Err(TransportError::StreamTooLarge);
                    }
                    body.extend_from_slice(&chunk);
                }
                return Ok(StreamResponse::Http(Answer::new(status, headers, body)));
            }
            let mut seen = 0usize;
            let mut pending = Vec::new();
            let mut events = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| TransportError::Network)? {
                seen = seen.checked_add(chunk.len()).ok_or(TransportError::StreamTooLarge)?;
                if seen > limits.max_stream_bytes {
                    return Err(TransportError::StreamTooLarge);
                }
                pending.extend_from_slice(&chunk);
                while let Some(frame_end) = sse_frame_end(&pending) {
                    let frame: Vec<u8> = pending.drain(..frame_end).collect();
                    let batch = decode_sse(
                        &frame,
                        StreamLimits {
                            max_event_bytes: limits.max_event_bytes,
                            max_events: 1,
                            max_stream_bytes: frame_end,
                        },
                    )?;
                    events.extend(batch.events);
                    if events.len() >= limits.max_events {
                        events.truncate(limits.max_events);
                        return Ok(StreamResponse::Batch(StreamBatch { events, ended: false }));
                    }
                }
                if pending.len() > limits.max_event_bytes.saturating_add(4096) {
                    return Err(TransportError::EventTooLarge);
                }
            }
            if !pending.is_empty() {
                return Err(TransportError::InvalidStream);
            }
            Ok(StreamResponse::Batch(StreamBatch { events, ended: true }))
        })
    }

    fn send_product<'a>(&'a self, call: ProductCall, max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move {
            let outgoing = self
                .outgoing_call(&self.progress_client, &call)?
                .body(call.body().to_vec());
            let mut response = tokio::time::timeout(answer_wait(call.body().len()), outgoing.send())
                .await
                .map_err(|_| TransportError::Network)?
                .map_err(|_| TransportError::Network)?;
            let status = response.status().as_u16();
            let headers = text_headers(response.headers());
            let body = bounded_body(&mut response, max_response_bytes).await?;
            Ok(Answer::new(status, headers, body))
        })
    }

    #[cfg(feature = "uploads")]
    fn send_transfer<'a>(&'a self, call: TransferCall, max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move {
            crate::transfers::send_file(self.outgoing_transfer(&call)?, call.body_path(), max_response_bytes).await
        })
    }

    /// The socket is the connection of this client, upgraded: the TLS, the certificates and the proxy rules are those of
    /// every other request.
    fn open_live<'a>(&'a self, call: ProductCall, max_frame_bytes: usize) -> LiveOpeningFuture<'a> {
        Box::pin(async move {
            let key = websocket_key();
            let outgoing = self
                .outgoing_call(self.live_client()?, &call)?
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", key.as_str());
            let mut response = tokio::time::timeout(LIVE_OPEN_WAIT, outgoing.send())
                .await
                .map_err(|_| TransportError::Network)?
                .map_err(|_| TransportError::Network)?;
            if response.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
                let status = response.status().as_u16();
                let headers = text_headers(response.headers());
                // The status says enough when the text cannot be read.
                let body = bounded_body(&mut response, MAX_REFUSAL_BYTES).await.unwrap_or_default();
                return Ok(LiveOpening::Http(Answer::new(status, headers, body)));
            }
            if !websocket_was_opened(&text_headers(response.headers()), &key) {
                return Err(TransportError::InvalidStream);
            }
            let connection = tokio::time::timeout(LIVE_OPEN_WAIT, response.upgrade())
                .await
                .map_err(|_| TransportError::Network)?
                .map_err(|_| TransportError::Network)?;
            Ok(LiveOpening::Open(Box::new(
                WebSocketLive::over(connection, max_frame_bytes).await,
            )))
        })
    }
}

fn sse_frame_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|index| index + 2)
        .or_else(|| {
            bytes
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|index| index + 4)
        })
}
