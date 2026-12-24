//! Sending one piece of an upload from Rust: `Client::send_transfer`.
//!
//! A phone hands the requests of `UploadService::next_transfers` to the queue of its system. A Rust crate sends them
//! here, and gives the answer to `UploadService::transfer_finished`.
//!
//! - **What goes along.** The headers of the request and nothing else: for our own server the token that opens this one
//!   upload, for a storage address none. The session of the app never goes with it, so a 401 says nothing about the
//!   session either: the token of the upload ran out, and `next_transfers` gets a new one.
//! - **Where it goes.** To the route of a piece on our own server, or straight to the storage address in the request. No
//!   redirect is followed; it comes back as an answer.
//! - **The body** is read from its file while it goes out. A slow line has all the time it needs, a line on which nothing
//!   moves has not.
//! - **Sent once.** An error means that no answer came: say `transfer_finished` the status 0, and the queue tries again.
//! - **Broken off.** The queue is told that this process sends the pieces of that upload itself. When nobody can answer for
//!   one any more, because the process was ended or the call was dropped, the queue hands it out again.
//! - **The lock.** This is work: it runs while the screen is locked and not on a closed vault. It ends when the account
//!   changes or signs out.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use beebeeb_api::{ApiError, Header};
use beebeeb_transfer::background::TransferRequest;
use tokio::sync::broadcast::{Receiver, error::RecvError};
use zeroize::Zeroize;

use crate::products::shown_headers;
use crate::transport::{MAX_REFUSAL_BYTES, validate_api_base};
use crate::{Client, ClientError, EngineEvent, ProductAnswer, TransportError};

/// What a request to our own server may carry. Its `Authorization` is the token of the one upload.
const UPLOAD_HEADERS: [&str; 6] = [
    "authorization",
    "content-type",
    "x-beebeeb-capabilities",
    "x-beebeeb-client",
    "x-beebeeb-client-os",
    "x-beebeeb-client-version",
];

/// What never goes to a storage address: a credential, and what the connection itself decides.
const NOT_FOR_STORAGE: [&str; 12] = [
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "expect",
    "host",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
    "x-beebeeb-expected-user",
    "x-confirm-token",
];

/// One piece of an upload on its way: a `PUT` of a file. Core made it, so its address and headers are checked. A
/// transport sends it as it is, reads the body from the file while it sends, adds no credential and follows no redirect.
/// Wiped on drop; `Debug` shows no address, no value and no path.
pub struct TransferCall {
    url: String,
    headers: Vec<Header>,
    body_path: PathBuf,
}

impl TransferCall {
    /// A path that begins with `/` is on the transport's own server; anything else is the address of a storage.
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    /// The sealed piece.
    pub fn body_path(&self) -> &Path {
        &self.body_path
    }
}

impl Drop for TransferCall {
    fn drop(&mut self) {
        self.url.zeroize();
        for header in &mut self.headers {
            header.value.zeroize();
        }
    }
}

impl fmt::Debug for TransferCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferCall")
            .field("url", &"[REDACTED]")
            .field(
                "header_names",
                &self.headers.iter().map(|header| &header.name).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// Told of every piece just before it goes out from this process.
pub(crate) trait SentHere: Send + Sync {
    fn sent_here(&self, request: &TransferRequest);
}

/// The pieces that go out from this process now, and the queues that want to know of them.
#[derive(Default)]
pub(crate) struct Sending {
    pieces: Mutex<HashSet<(PathBuf, String)>>,
    queues: Mutex<Vec<Weak<dyn SentHere>>>,
}

fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sending {
    #[cfg(feature = "store")]
    pub(crate) fn tell(&self, queue: Weak<dyn SentHere>) {
        let mut queues = held(&self.queues);
        queues.retain(|queue| queue.strong_count() > 0);
        queues.push(queue);
    }

    #[cfg(feature = "store")]
    pub(crate) fn is_going_out(&self, body_path: &Path, ticket: &str) -> bool {
        held(&self.pieces).contains(&(body_path.to_owned(), ticket.to_owned()))
    }

    fn begin(&self, request: &TransferRequest) -> GoingOut<'_> {
        let queues: Vec<Arc<dyn SentHere>> = held(&self.queues).iter().filter_map(Weak::upgrade).collect();
        for queue in queues {
            queue.sent_here(request);
        }
        let piece = (request.body_path.clone(), request.ticket.clone());
        held(&self.pieces).insert(piece.clone());
        GoingOut { sending: self, piece }
    }
}

/// One piece on its way, for as long as this lives.
struct GoingOut<'a> {
    sending: &'a Sending,
    piece: (PathBuf, String),
}

impl Drop for GoingOut<'_> {
    fn drop(&mut self) {
        held(&self.sending.pieces).remove(&self.piece);
    }
}

impl Client {
    /// Sends one request of `UploadService::next_transfers` and gives back what was answered, whatever its status:
    /// `status`, `header("content-type")`, `header("retry-after")` and `body` are what `transfer_finished` asks for. A
    /// body that is too long (64 KiB) or that breaks off is left empty; the status says enough.
    ///
    /// Refused before anything is sent: a closed vault, nobody signed in (`InvalidAuthentication`), an address that is
    /// none of an upload or a file that cannot be read (`TransportError::Configuration`), a header that does not belong
    /// there (`ApiError::InvalidHeaderValue`). `StaleAccount` when the account changed while it was going out.
    pub async fn send_transfer(&self, request: &TransferRequest) -> Result<ProductAnswer, ClientError> {
        self.work_call()?;
        self.put_transfer(request, None).await
    }

    /// [`Self::send_transfer`] for work that belongs to one account, as every backup does: with another account signed
    /// in, nothing is sent and the answer is `StaleAccount`.
    pub async fn send_transfer_for(
        &self,
        account_id: &str,
        request: &TransferRequest,
    ) -> Result<ProductAnswer, ClientError> {
        self.work_call()?;
        self.put_transfer(request, Some(account_id)).await
    }

    async fn put_transfer(
        &self,
        request: &TransferRequest,
        account: Option<&str>,
    ) -> Result<ProductAnswer, ClientError> {
        // The events first: a change after this line is heard, one before it is in the generation.
        let events = self.events().subscribe();
        let generation = self.generation();
        let signed_in = self.account_id()?;
        if generation != self.generation() || account.is_some_and(|account| account != signed_in) {
            return Err(ClientError::StaleAccount);
        }
        let call = checked_call(request)?;
        // Before the first byte: after a crash only what the queue has saved is left.
        let _going_out = self.sending.begin(request);
        let mut answer = tokio::select! {
            biased;
            () = self.account_moved(events, generation) => return Err(ClientError::StaleAccount),
            answer = self.transport().send_transfer(call, MAX_REFUSAL_BYTES) => answer?,
        };
        if generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        Ok(ProductAnswer {
            status: answer.status,
            headers: shown_headers(&answer),
            body: std::mem::take(&mut answer.body),
        })
    }

    /// Returns once `generation` is no longer the one of this client.
    async fn account_moved(&self, mut events: Receiver<EngineEvent>, generation: u64) {
        while generation == self.generation() {
            if let Err(RecvError::Closed) = events.recv().await {
                return;
            }
        }
    }
}

/// The request as core lets it out: to one of the two places a piece may go, with only what belongs there.
fn checked_call(request: &TransferRequest) -> Result<TransferCall, ClientError> {
    let call = TransferCall {
        url: request.url.clone(),
        headers: request
            .headers
            .iter()
            .map(|(name, value)| Header::new(name.clone(), value.clone()))
            .collect(),
        body_path: request.body_path.clone(),
    };
    let ours = call.url.starts_with('/');
    let is_a_place = if ours {
        is_upload_path(&call.url)
    } else {
        is_storage_address(&call.url)
    };
    if !is_a_place {
        return Err(TransportError::Configuration.into());
    }
    let listed = |names: &[&str], name: &str| names.iter().any(|known| name.eq_ignore_ascii_case(known));
    let fits = call.headers.iter().enumerate().all(|(at, header)| {
        let may_go = if ours {
            listed(&UPLOAD_HEADERS, &header.name)
        } else {
            !listed(&NOT_FOR_STORAGE, &header.name)
        };
        may_go
            && !call.headers[..at]
                .iter()
                .any(|earlier| earlier.name.eq_ignore_ascii_case(&header.name))
            && header.value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
    });
    if !fits {
        return Err(ApiError::InvalidHeaderValue.into());
    }
    Ok(call)
}

/// `/api/v1/uploads/{session}/chunks/{index}` and nothing else, with no way to write another path in it.
fn is_upload_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/v1/uploads/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (session, chunks, index, end) = (parts.next(), parts.next(), parts.next(), parts.next());
    session.is_some_and(|session| {
        !session.is_empty()
            && session
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) && chunks == Some("chunks")
        && index.is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
        && end.is_none()
}

/// An `https` address (`http` only on this machine) without a name, a password or a fragment in it.
fn is_storage_address(address: &str) -> bool {
    validate_api_base(address)
        .is_ok_and(|url| url.username().is_empty() && url.password().is_none() && url.fragment().is_none())
}

#[cfg(feature = "native-transport")]
pub(crate) use over_http::send_file;

/// The body of a piece, streamed from its file, with an eye on whether it still moves.
#[cfg(feature = "native-transport")]
mod over_http {
    use std::future::Future;
    use std::io;
    use std::path::Path;
    use std::pin::{Pin, pin};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use beebeeb_api::Answer;
    use bytes::Bytes;
    use http_body::{Body, Frame, SizeHint};
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::time::{Instant, timeout_at};

    use crate::TransportError;
    use crate::transport::{answer_wait, bounded_body, text_headers};

    const PIECE: usize = 64 * 1024;
    /// The longest that nothing of the body may leave. The system takes a good part of it at once, so a slow line is
    /// silent here for a while too.
    const SILENCE: Duration = Duration::from_secs(120);
    /// What may still wait inside the system when the last byte was handed to it.
    const STILL_UNDERWAY: u64 = 2 * 1024 * 1024;

    /// Until when the line may be silent, moved on with every piece that leaves.
    struct Patience(Mutex<Instant>);

    impl Patience {
        fn new() -> Self {
            Self(Mutex::new(Instant::now() + SILENCE))
        }

        fn ends(&self) -> Instant {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn wait(&self, time: Duration) {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now() + time;
        }
    }

    struct FileBody {
        file: tokio::fs::File,
        buffer: Vec<u8>,
        left: u64,
        /// How long the answer may take once everything is out.
        for_the_answer: Duration,
        patience: Arc<Patience>,
    }

    impl Body for FileBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            let this = self.get_mut();
            if this.left == 0 {
                return Poll::Ready(None);
            }
            let wanted = usize::try_from(this.left).unwrap_or(PIECE).min(PIECE);
            let mut read = ReadBuf::new(&mut this.buffer[..wanted]);
            match Pin::new(&mut this.file).poll_read(context, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(Ok(())) => {}
            }
            let piece = read.filled();
            if piece.is_empty() {
                // The file became shorter than it was: what the server has is no piece.
                return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
            }
            this.left -= piece.len() as u64;
            this.patience
                .wait(if this.left == 0 { this.for_the_answer } else { SILENCE });
            Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(piece)))))
        }

        fn is_end_stream(&self) -> bool {
            self.left == 0
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::with_exact(self.left)
        }
    }

    /// Waits for `sending` for as long as something of its body moves.
    async fn while_it_moves<T>(
        sending: impl Future<Output = Result<T, reqwest::Error>>,
        patience: &Patience,
    ) -> Result<T, TransportError> {
        let mut sending = pin!(sending);
        loop {
            let until = patience.ends();
            match timeout_at(until, sending.as_mut()).await {
                Ok(answer) => return answer.map_err(|_| TransportError::Network),
                Err(_) if patience.ends() > until => {}
                Err(_) => return Err(TransportError::Network),
            }
        }
    }

    pub(crate) async fn send_file(
        outgoing: reqwest::RequestBuilder,
        path: &Path,
        max_response_bytes: usize,
    ) -> Result<Answer, TransportError> {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|_| TransportError::Configuration)?;
        let about = file.metadata().await.map_err(|_| TransportError::Configuration)?;
        if !about.is_file() {
            return Err(TransportError::Configuration);
        }
        let patience = Arc::new(Patience::new());
        let body = FileBody {
            file,
            buffer: vec![0; PIECE],
            left: about.len(),
            for_the_answer: answer_wait(usize::try_from(about.len().min(STILL_UNDERWAY)).unwrap_or(usize::MAX)),
            patience: patience.clone(),
        };
        let sending = outgoing
            .header(reqwest::header::CONTENT_LENGTH, about.len())
            .body(reqwest::Body::wrap(body))
            .send();
        let mut response = while_it_moves(sending, &patience).await?;
        let status = response.status().as_u16();
        let headers = text_headers(response.headers());
        // The server has said what became of the piece; it is not sent again for a text nobody could read.
        let body = bounded_body(&mut response, max_response_bytes)
            .await
            .unwrap_or_default();
        Ok(Answer::new(status, headers, body))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test(start_paused = true)]
        async fn a_line_that_moves_is_given_time_and_a_silent_one_is_not() {
            let patience = Patience::new();
            let slow = async {
                for _ in 0..20 {
                    tokio::time::sleep(SILENCE / 2).await;
                    patience.wait(SILENCE);
                }
                Ok(204)
            };
            assert_eq!(while_it_moves(slow, &patience).await, Ok(204));

            let patience = Patience::new();
            let began = Instant::now();
            let stalled = std::future::pending::<Result<u16, reqwest::Error>>();
            assert_eq!(while_it_moves(stalled, &patience).await, Err(TransportError::Network));
            assert_eq!(began.elapsed().as_secs(), SILENCE.as_secs());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(url: &str, headers: &[(&str, &str)]) -> TransferRequest {
        TransferRequest {
            ticket: "1:0:1".into(),
            url: url.into(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body_path: PathBuf::from("piece"),
        }
    }

    #[test]
    fn a_piece_goes_to_its_route_or_to_a_storage_address_and_nowhere_else() {
        for url in [
            "/api/v1/uploads/0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e02/chunks/0",
            "https://storage.example/bucket/piece?signature=a%2Fb",
            "http://127.0.0.1:9000/bucket/piece",
        ] {
            assert!(checked_call(&request(url, &[])).is_ok(), "{url}");
        }
        for url in [
            "",
            "/",
            "//elsewhere.example/api/v1/uploads/x/chunks/0",
            "/api/v1/uploads/x/complete",
            "/api/v1/uploads/x/chunks/",
            "/api/v1/uploads/x/chunks/-1",
            "/api/v1/uploads/x/chunks/0/y",
            "/api/v1/uploads/x/chunks/0?a=b",
            "/api/v1/uploads/../chunks/0",
            "/api/v1/uploads/%2e%2e/chunks/0",
            "/api/v1/uploads//chunks/0",
            "/api/v1/auth/logout",
            "api/v1/uploads/x/chunks/0",
            "http://storage.example/piece",
            "ftp://storage.example/piece",
            "file:///etc/hosts",
            "https://name:word@storage.example/piece",
            "https://storage.example/piece#part",
        ] {
            assert!(
                matches!(
                    checked_call(&request(url, &[])),
                    Err(ClientError::Transport(TransportError::Configuration))
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn a_storage_address_gets_no_credential_and_our_server_only_what_belongs_to_an_upload() {
        let ours = "/api/v1/uploads/x/chunks/0";
        let storage = "https://storage.example/piece";
        let checked = |url: &str, headers: &[(&str, &str)]| checked_call(&request(url, headers));
        assert!(checked(ours, &[("Authorization", "Bearer upload"), ("Content-Type", "a/b")]).is_ok());
        assert!(checked(storage, &[("Content-Type", "a/b"), ("x-amz-acl", "private")]).is_ok());
        for (url, headers) in [
            (storage, &[("Authorization", "Bearer upload")][..]),
            (storage, &[("cookie", "a=b")][..]),
            (storage, &[("Host", "elsewhere.example")][..]),
            (storage, &[("Content-Length", "1")][..]),
            (storage, &[("x-amz-acl", "a\r\nCookie: a=b")][..]),
            (ours, &[("Cookie", "a=b")][..]),
            (ours, &[("X-Beebeeb-Expected-User", "x")][..]),
            (ours, &[("X-Forwarded-For", "x")][..]),
            (
                ours,
                &[("Authorization", "Bearer a"), ("authorization", "Bearer b")][..],
            ),
        ] {
            assert!(
                matches!(
                    checked(url, headers),
                    Err(ClientError::Api(ApiError::InvalidHeaderValue))
                ),
                "{url} {headers:?}"
            );
        }
    }

    #[test]
    fn debug_shows_no_address_no_value_and_no_path() {
        let mut hidden = request(
            "https://storage.example/hidden?signature=hidden",
            &[("x-amz-acl", "hidden")],
        );
        hidden.body_path = PathBuf::from("/hidden/piece");
        let call = checked_call(&hidden).unwrap();
        assert!(!format!("{call:?}").contains("hidden"), "{call:?}");
    }
}
