//! Requests to the products on the session of this app: `Client::product_request`.
//!
//! A product brings its own paths and bodies and nothing else. The session, the labels of the app and the address of
//! the server are the client's, so a product never holds a token and cannot send one anywhere.
//!
//! - **What is an answer.** Every status, a refusal and a redirect too. An error means that there is no answer (nothing
//!   was sent, or none came), that the vault is closed or that nobody is signed in.
//! - **One account.** A request goes out on the session it began under, or not at all: after a switch of account the
//!   caller hears `StaleAccount`. Work that belongs to one account names it ([`Client::product_request_for`]).
//! - **Sent once.** Nothing here repeats a request. After an error a write may have arrived or not; sending the same one
//!   again is for the caller, who knows its id.
//! - **401.** An answer like any other, and the client acts on it as on every other request: an app that runs core's lock
//!   is left with a closed vault, and `EngineEvent::SessionExpired` goes out. [`Client::device_revoked`] says whether
//!   somebody signed this device out, and what to do then. Being suspended (403 `account_suspended`) is for the app to
//!   act on.
//! - **The lock.** These calls are work: they run while the screen is locked, and not on a closed vault. For what a
//!   person does in the window the app asks [`Client::check_call`] first.

use beebeeb_api::{Answer, ApiError, Header, Method};
use beebeeb_core::api_error::ServerError;
use beebeeb_core::product_keys::is_product_slug;

use crate::transport::MAX_REFUSAL_BYTES;
use crate::{Client, ClientError, ProductCall, TransportError};

/// The largest body one request may have. Larger things go up in pieces.
pub const MAX_PRODUCT_BODY_BYTES: usize = 16 * 1024 * 1024;
/// The largest answer, whatever a caller allows. Larger things come down in ranges.
pub const MAX_PRODUCT_ANSWER_BYTES: usize = 64 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 2048;
const MAX_HEADER_BYTES: usize = 1024;

/// What a caller may say in a header. Who asks, from which app and on which session is the client's.
const CALLER_HEADERS: [&str; 8] = [
    "accept",
    "content-type",
    "if-match",
    "if-none-match",
    "range",
    "x-chunk-sha256",
    "x-confirm-token",
    "x-download-key",
];

/// What an answer shows. A cookie, the address of a redirect and what a server adds later stay here.
const ANSWER_HEADERS: [&str; 10] = [
    "accept-ranges",
    "cache-control",
    "content-length",
    "content-range",
    "content-type",
    "date",
    "etag",
    "last-modified",
    "retry-after",
    "x-request-id",
];

/// The parts of the API that are not a product. A bare request there would go around the rules of the calls this crate
/// has for them: the step-up, the lock, the backups folder. The routes of an administrator are refused by their word, see
/// [`is_product_path`].
const OTHER_AREAS: [&str; 46] = [
    "account",
    "activity",
    "announcements",
    "auth",
    "backups",
    "billing",
    "breach",
    "clients",
    "contacts",
    "coupons",
    "devices",
    "f",
    "feature-flags",
    "file-requests",
    "files",
    "folder-digests",
    "import",
    "index",
    "legal",
    "live",
    "me",
    "notifications",
    "onboarding",
    "opaque",
    "p",
    "preferences",
    "products",
    "r",
    "records",
    "recovery",
    "referrals",
    "reports",
    "search-index",
    "services",
    "shared-folders",
    "shares",
    "storage-regions",
    "support",
    "surveys",
    "sync",
    "tokens",
    "transfer",
    "uploads",
    "version-settings",
    "webhooks",
    "workspaces",
];

/// One request to a product.
#[derive(Clone)]
pub struct ProductRequest {
    pub method: Method,
    /// From `/api/v1/` on, with its query: `/api/v1/example/…`, `/api/v1/records/…`, `/api/v1/devices…`,
    /// `/api/v1/products` or `/api/v1/live/ticket`. Never an address. Values in the query are percent-encoded; a part of
    /// the path has only letters, digits, `-`, `_`, `.` and `~`, and is never `admin`.
    pub path: String,
    /// `Accept`, `Content-Type`, `If-Match`, `If-None-Match`, `Range`, `X-Chunk-Sha256`, `X-Confirm-Token` and
    /// `X-Download-Key`, each once. A body without a `Content-Type` is JSON.
    pub headers: Vec<(String, String)>,
    /// At most [`MAX_PRODUCT_BODY_BYTES`]; empty with `GET`.
    pub body: Vec<u8>,
    /// More than this is no answer (`TransportError::ResponseTooLarge`); never more than [`MAX_PRODUCT_ANSWER_BYTES`]. A
    /// refusal comes through with up to 64 KiB, however small this is.
    pub max_answer_bytes: usize,
}

impl std::fmt::Debug for ProductRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductRequest")
            .field("method", &self.method)
            .field("path", &"[REDACTED]")
            .field(
                "header_names",
                &self.headers.iter().map(|(name, _)| name).collect::<Vec<_>>(),
            )
            .field("body", &format_args!("[REDACTED; {} bytes]", self.body.len()))
            .field("max_answer_bytes", &self.max_answer_bytes)
            .finish()
    }
}

/// What a product answered.
#[derive(Clone, PartialEq, Eq)]
pub struct ProductAnswer {
    pub status: u16,
    /// Names in lower case: `accept-ranges`, `cache-control`, `content-length`, `content-range`, `content-type`, `date`,
    /// `etag`, `last-modified`, `retry-after` and `x-request-id`, as far as the server sent them.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ProductAnswer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The stable code of a refusal (`error` in its body); `None` when it is none or names none.
    pub fn error_code(&self) -> Option<String> {
        if (200..=299).contains(&self.status) {
            return None;
        }
        ServerError::parse_body(self.status, &String::from_utf8_lossy(&self.body)).code
    }

    /// The seconds of `Retry-After`, at most five minutes; the header has what the server really said.
    pub fn retry_after(&self) -> Option<u64> {
        self.header("retry-after")
            .and_then(beebeeb_core::retry::parse_retry_after)
    }
}

impl std::fmt::Debug for ProductAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductAnswer")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body", &format_args!("[REDACTED; {} bytes]", self.body.len()))
            .finish()
    }
}

impl Client {
    /// Sends one request to a product on the session of this app and gives back what the server answered, whatever its
    /// status. Refused before anything is sent: a path or a header that is not the caller's to choose
    /// (`TransportError::Configuration`, `ApiError::InvalidHeaderValue`), a body that is too large
    /// (`ApiError::RequestBodyTooLarge`), a closed vault, nobody signed in (`InvalidAuthentication`).
    pub async fn product_request(&self, request: ProductRequest) -> Result<ProductAnswer, ClientError> {
        self.work_call()?;
        self.ask_product(request, None).await
    }

    /// [`Self::product_request`] for work that belongs to one account: with another account signed in, nothing is sent
    /// and the answer is `StaleAccount`. A new session of the same account is fine.
    pub async fn product_request_for(
        &self,
        account_id: &str,
        request: ProductRequest,
    ) -> Result<ProductAnswer, ClientError> {
        self.work_call()?;
        self.ask_product(request, Some(account_id)).await
    }

    async fn ask_product(&self, request: ProductRequest, account: Option<&str>) -> Result<ProductAnswer, ClientError> {
        let max_answer_bytes = request.max_answer_bytes.min(MAX_PRODUCT_ANSWER_BYTES);
        let mut call = checked_call(request)?;
        let (session, sent_on) = self.session_headers(account)?;
        call.add_headers(session);
        let mut answer = self
            .transport()
            .send_product(call, max_answer_bytes.max(MAX_REFUSAL_BYTES))
            .await?;
        if sent_on.generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        self.heed_answer(&answer, sent_on);
        if (200..=299).contains(&answer.status) && answer.body.len() > max_answer_bytes {
            return Err(TransportError::ResponseTooLarge.into());
        }
        Ok(ProductAnswer {
            status: answer.status,
            headers: shown_headers(&answer),
            body: std::mem::take(&mut answer.body),
        })
    }
}

/// The request as the caller made it, once it is one a product may make. The session is not in it yet.
fn checked_call(request: ProductRequest) -> Result<ProductCall, ClientError> {
    // A call from the first line on: what is refused is wiped too.
    let mut call = ProductCall::new(
        request.method,
        request.path,
        request
            .headers
            .into_iter()
            .map(|(name, value)| Header::new(name, value))
            .collect(),
        request.body,
    );
    if !is_product_path(call.path()) || (call.method() == Method::Get && !call.body().is_empty()) {
        return Err(TransportError::Configuration.into());
    }
    if call.body().len() > MAX_PRODUCT_BODY_BYTES {
        return Err(ApiError::RequestBodyTooLarge {
            limit: MAX_PRODUCT_BODY_BYTES,
            actual: call.body().len(),
        }
        .into());
    }
    if !are_caller_headers(call.headers()) {
        return Err(ApiError::InvalidHeaderValue.into());
    }
    if !call.body().is_empty() && call.header("content-type").is_none() {
        call.add_headers([Header::new("Content-Type", "application/json")]);
    }
    Ok(call)
}

fn are_caller_headers(headers: &[Header]) -> bool {
    headers.iter().enumerate().all(|(at, header)| {
        CALLER_HEADERS
            .iter()
            .any(|allowed| header.name.eq_ignore_ascii_case(allowed))
            && !headers[..at]
                .iter()
                .any(|earlier| earlier.name.eq_ignore_ascii_case(&header.name))
            && !header.value.is_empty()
            && header.value.len() <= MAX_HEADER_BYTES
            && header.value.trim() == header.value
            && header.value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
    })
}

/// Whether this is a path of a product, and one that every server on the way reads the same: no address, no step up,
/// no empty part, no backslash, and nothing percent-encoded in the path, so no slash or dot in disguise. Never one for an
/// administrator either, whichever area it is in.
fn is_product_path(whole: &str) -> bool {
    if whole.len() > MAX_PATH_BYTES {
        return false;
    }
    let (path, query) = match whole.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (whole, None),
    };
    let Some(path) = path.strip_prefix("/api/v1/") else {
        return false;
    };
    let parts: Vec<&str> = path.split('/').collect();
    parts.iter().all(|part| is_plain_part(part) && *part != "admin")
        && query.is_none_or(is_plain_query)
        && match parts.as_slice() {
            ["products"] | ["live", "ticket"] | ["devices", ..] | ["records", _, ..] => true,
            [area, _, ..] => is_product_slug(area) && !OTHER_AREAS.contains(area),
            _ => false,
        }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

fn is_plain_part(part: &str) -> bool {
    !part.is_empty() && part != "." && part != ".." && part.bytes().all(is_unreserved)
}

/// Letters, digits and the signs that separate; everything else is percent-encoded, and never a control character.
fn is_plain_query(query: &str) -> bool {
    let mut rest = query.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = if byte == b'%' {
            let Some((hex, after)) = after.split_at_checked(2) else {
                return false;
            };
            let digit = |digit: u8| char::from(digit).to_digit(16);
            let (Some(high), Some(low)) = (digit(hex[0]), digit(hex[1])) else {
                return false;
            };
            if matches!(high * 16 + low, 0..=0x1f | 0x7f) {
                return false;
            }
            after
        } else if is_unreserved(byte) || matches!(byte, b'=' | b'&' | b',' | b':' | b'+' | b'/' | b'*') {
            after
        } else {
            return false;
        };
    }
    true
}

pub(crate) fn shown_headers(answer: &Answer) -> Vec<(String, String)> {
    answer
        .headers
        .iter()
        .filter(|header| header.value.len() <= MAX_HEADER_BYTES)
        .filter_map(|header| {
            let name = header.name.to_ascii_lowercase();
            ANSWER_HEADERS
                .contains(&name.as_str())
                .then(|| (name, header.value.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_of_a_product_passes() {
        for path in [
            "/api/v1/products",
            "/api/v1/live/ticket",
            "/api/v1/devices",
            "/api/v1/devices/this",
            "/api/v1/devices?product=example",
            "/api/v1/records/example?since=0&limit=200",
            "/api/v1/records/example/0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e02",
            "/api/v1/example/things/a_B~1.2",
            "/api/v1/example/things?name=a%20b%2Fc&ids=1,2",
        ] {
            assert!(is_product_path(path), "{path}");
        }
    }

    #[test]
    fn every_other_path_is_refused() {
        for path in [
            "",
            "/",
            "https://elsewhere.example/api/v1/example/x",
            "//elsewhere.example/api/v1/example/x",
            "api/v1/example/x",
            "/api/v2/example/x",
            "/API/v1/example/x",
            "/api/v1/",
            "/api/v1/example",
            "/api/v1/example/",
            "/api/v1//x",
            "/api/v1/example//x",
            "/api/v1/example/../auth/me",
            "/api/v1/example/./x",
            "/api/v1/example/%2e%2e/auth/me",
            "/api/v1/example/..%2fauth",
            "/api/v1/example/a%2Fb",
            "/api/v1/example/a\\b",
            "/api/v1/example/a;b",
            "/api/v1/example/x#y",
            "/api/v1/example/x y",
            "/api/v1/example/x\r\nHost: elsewhere.example",
            "/api/v1/example/x?a=b?c",
            "/api/v1/example/x?a=%0d%0a",
            "/api/v1/example/x?a=%7F",
            "/api/v1/example/x?a=%2",
            "/api/v1/example/x?a=%+1",
            "/api/v1/example/x?a=b#c",
            "/api/v1/example/x?a=\u{e9}",
            "/api/v1/Example/x",
            "/api/v1/live",
            "/api/v1/live/ticket/x",
            "/api/v1/live?products=example",
            "/api/v1/products/example/switch",
            "/api/v1/records",
            "/api/v1/auth/logout",
            "/api/v1/account/devices",
            "/api/v1/admin/example/overview",
            "/api/v1/example/admin/x",
            "/api/v1/devices/admin",
            "/api/v1/legal/admin/x",
            "/api/v1/contacts/resolve",
            "/api/v1/version-settings/x",
            "/api/v1/files/x",
            "/api/v1/uploads/x",
        ] {
            assert!(!is_product_path(path), "{path}");
        }
        let long = format!("/api/v1/example/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(!is_product_path(&long));
    }

    #[test]
    fn only_the_headers_of_a_caller_pass_and_each_once() {
        let headers = |pairs: &[(&str, &str)]| -> Vec<Header> {
            pairs.iter().map(|(name, value)| Header::new(*name, *value)).collect()
        };
        assert!(are_caller_headers(&headers(&[
            ("Content-Type", "application/octet-stream"),
            ("RANGE", "bytes=0-10"),
            ("X-Confirm-Token", "once"),
        ])));
        for refused in [
            &[("Authorization", "Bearer x")][..],
            &[("Cookie", "a=b")],
            &[("Host", "elsewhere.example")],
            &[("Connection", "Upgrade")],
            &[("X-Beebeeb-Expected-User", "x")],
            &[("X-Forwarded-For", "x")],
            &[("Content-Length", "1")],
            &[("Range", "")],
            &[("Range", " bytes=0-1")],
            &[("Range", "bytes=0-1\r\nCookie: a=b")],
            &[("Range", "bytes=0-\u{e9}")],
            &[("Range", "bytes=0-1"), ("range", "bytes=2-3")],
        ] {
            assert!(!are_caller_headers(&headers(refused)), "{refused:?}");
        }
        let long = "a".repeat(MAX_HEADER_BYTES + 1);
        assert!(!are_caller_headers(&headers(&[("Accept", long.as_str())])));
    }

    #[test]
    fn an_answer_shows_the_listed_headers_in_lower_case() {
        let answer = Answer::new(
            302,
            vec![
                Header::new("Content-Type", "application/json"),
                Header::new("Set-Cookie", "session=secret"),
                Header::new("Location", "https://elsewhere.example/"),
                Header::new("Retry-After", "17"),
            ],
            Vec::new(),
        );
        assert_eq!(
            shown_headers(&answer),
            [
                ("content-type".to_owned(), "application/json".to_owned()),
                ("retry-after".to_owned(), "17".to_owned()),
            ]
        );
    }
}
