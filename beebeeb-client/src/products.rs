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
//! - **Drive.** Its areas are closed to a product. An app that sends files as key links may make the few whole calls of
//!   [`DRIVE_CALLS`], and nothing beside them.

use beebeeb_api::{Answer, ApiError, Header, Method};
use beebeeb_core::api_error::ServerError;
use beebeeb_core::chunk_stream::CHUNK_OVERHEAD;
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

/// The secret of a key link. Its value is never shown: `Debug` of a header prints only what is on the list in `beebeeb-api`.
const LINK_KEY: &str = "x-link-key";
/// What the app can handle, for the steps of an upload to Drive.
const CAPABILITIES: &str = "x-beebeeb-capabilities";

/// The apps that send files as key links, by the id they give in `ClientConfig::app_id`.
const KEY_LINK_APPS: [&str; 1] = ["io.beebeeb.chat"];

/// One call of Drive.
struct DriveCall {
    method: Method,
    /// From `/api/v1/` on: `{id}` is a UUID, `{number}` has only digits, `{token}` is the token of a public link.
    at: &'static str,
    /// A header that a caller may send with this call and with no call that does not name it.
    header: Option<&'static str>,
}

const fn drive(method: Method, at: &'static str, header: Option<&'static str>) -> DriveCall {
    DriveCall { method, at, header }
}

/// What an app of [`KEY_LINK_APPS`] may ask of Drive, method and form together. The areas themselves stay closed
/// ([`OTHER_AREAS`]).
const DRIVE_CALLS: [DriveCall; 15] = [
    drive(Method::Get, "key-links", None),
    drive(Method::Post, "key-links", None),
    drive(Method::Get, "key-links/{id}/content", Some(LINK_KEY)),
    drive(Method::Delete, "key-links/{id}", None),
    drive(Method::Post, "key-links/stop", None),
    drive(Method::Get, "key-links/received", None),
    drive(Method::Post, "key-links/received", None),
    drive(Method::Post, "files/folder", None),
    drive(Method::Post, "files/{id}/upload/abandon", None),
    drive(Method::Post, "uploads/init", Some(CAPABILITIES)),
    drive(Method::Put, UPLOAD_PIECE, Some(CAPABILITIES)),
    drive(Method::Post, "uploads/{id}/complete", Some(CAPABILITIES)),
    drive(Method::Post, "uploads/{id}/heartbeat", Some(CAPABILITIES)),
    drive(Method::Post, "uploads/{id}/token", Some(CAPABILITIES)),
    drive(Method::Get, "shares/{token}", None),
];
const UPLOAD_PIECE: &str = "uploads/{id}/chunks/{number}";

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
/// [`plain_parts`].
const OTHER_AREAS: [&str; 47] = [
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
    "key-links",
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
    /// the path has only letters, digits, `-`, `_`, `.` and `~`, and is never `admin`. An app that sends files as key
    /// links may also make the calls of Drive for that: its uploads, `/api/v1/key-links…` and looking at a public link.
    pub path: String,
    /// `Accept`, `Content-Type`, `If-Match`, `If-None-Match`, `Range`, `X-Chunk-Sha256`, `X-Confirm-Token` and
    /// `X-Download-Key`, each once. A body without a `Content-Type` is JSON. `X-Link-Key` only to fetch the content of a key
    /// link, `X-Beebeeb-Capabilities` only with a step of an upload to Drive.
    pub headers: Vec<(String, String)>,
    /// At most [`MAX_PRODUCT_BODY_BYTES`], a piece of an upload to Drive that much before it was sealed; empty with `GET`.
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
        let mut call = checked_call(request, self.app_id())?;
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

/// The request as the caller made it, once it is one a product of this app may make. The session is not in it yet.
fn checked_call(request: ProductRequest, app_id: &str) -> Result<ProductCall, ClientError> {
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
    let of_drive = drive_call(app_id, call.method(), call.path());
    if (of_drive.is_none() && !is_product_path(call.path()))
        || (call.method() == Method::Get && !call.body().is_empty())
    {
        return Err(TransportError::Configuration.into());
    }
    let limit = match of_drive {
        Some(piece) if piece.at == UPLOAD_PIECE => MAX_PRODUCT_BODY_BYTES + CHUNK_OVERHEAD as usize,
        _ => MAX_PRODUCT_BODY_BYTES,
    };
    if call.body().len() > limit {
        return Err(ApiError::RequestBodyTooLarge {
            limit,
            actual: call.body().len(),
        }
        .into());
    }
    if !are_caller_headers(call.headers(), of_drive.and_then(|known| known.header)) {
        return Err(ApiError::InvalidHeaderValue.into());
    }
    if !call.body().is_empty() && call.header("content-type").is_none() {
        call.add_headers([Header::new("Content-Type", "application/json")]);
    }
    Ok(call)
}

/// `also`: the one header that goes with this call only.
fn are_caller_headers(headers: &[Header], also: Option<&str>) -> bool {
    headers.iter().enumerate().all(|(at, header)| {
        CALLER_HEADERS
            .iter()
            .copied()
            .chain(also)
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

/// Whether this is a path of a product: a plain one ([`plain_parts`]) in an area that is not one of the others.
fn is_product_path(whole: &str) -> bool {
    plain_parts(whole).is_some_and(|parts| match parts.as_slice() {
        ["products"] | ["live", "ticket"] | ["devices", ..] | ["records", _, ..] => true,
        [area, _, ..] => is_product_slug(area) && !OTHER_AREAS.contains(area),
        _ => false,
    })
}

/// The call of [`DRIVE_CALLS`] that this is; `None` too in an app that sends no key links.
fn drive_call(app_id: &str, method: Method, whole: &str) -> Option<&'static DriveCall> {
    if !KEY_LINK_APPS.contains(&app_id) {
        return None;
    }
    let parts = plain_parts(whole)?;
    DRIVE_CALLS
        .iter()
        .find(|known| known.method == method && is_at(known.at, &parts))
}

fn is_at(at: &str, parts: &[&str]) -> bool {
    at.split('/').count() == parts.len()
        && at.split('/').zip(parts).all(|(wanted, part)| match wanted {
            "{id}" => is_uuid(part),
            "{number}" => part.len() <= MAX_NUMBER && part.bytes().all(|byte| byte.is_ascii_digit()),
            "{token}" => is_share_token(part),
            word => word == *part,
        })
}

/// The digits of the largest number a piece can have.
const MAX_NUMBER: usize = 10;

/// Written with its four dashes, as every id goes over the line.
fn is_uuid(part: &str) -> bool {
    part.len() == 36
        && part.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// 20 bytes in base64url. By its length alone it is none of the words that stand in the same place (`mine`, `stats`).
fn is_share_token(part: &str) -> bool {
    part.len() == 27
        && part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// The parts of a path after `/api/v1/`, when every server on the way reads it the same: no address, no step up, no empty
/// part, no backslash, and nothing percent-encoded in the path, so no slash or dot in disguise. Never one for an
/// administrator either, whichever area it is in.
fn plain_parts(whole: &str) -> Option<Vec<&str>> {
    if whole.len() > MAX_PATH_BYTES {
        return None;
    }
    let (path, query) = match whole.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (whole, None),
    };
    let parts: Vec<&str> = path.strip_prefix("/api/v1/")?.split('/').collect();
    let is_plain = parts.iter().all(|part| is_plain_part(part) && *part != "admin") && query.is_none_or(is_plain_query);
    is_plain.then_some(parts)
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
            "/api/v1/files/trash",
            "/api/v1/shares",
            "/api/v1/key-links",
            "/api/v1/key-links/received",
        ] {
            assert!(!is_product_path(path), "{path}");
        }
        let long = format!("/api/v1/example/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(!is_product_path(&long));
    }

    const LINKS: &str = "io.beebeeb.chat";
    const ID: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e02";
    const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUv-_012";

    /// `{id}` and `{token}` filled in.
    fn filled(at: &str) -> String {
        format!("/api/v1/{}", at.replace("{id}", ID).replace("{token}", TOKEN))
    }

    /// Every call of Drive that is open.
    const OPEN: [(Method, &str); 17] = [
        (Method::Get, "key-links?limit=200&cursor=a%2Bb"),
        (Method::Get, "key-links?limit=200&file_id={id}"),
        (Method::Post, "key-links"),
        (Method::Get, "key-links/{id}/content"),
        (Method::Delete, "key-links/{id}"),
        (Method::Post, "key-links/stop"),
        (Method::Get, "key-links/received?limit=200"),
        (Method::Post, "key-links/received"),
        (Method::Post, "files/folder"),
        (Method::Post, "files/{id}/upload/abandon"),
        (Method::Post, "uploads/init"),
        (Method::Put, "uploads/{id}/chunks/0"),
        (Method::Put, "uploads/{id}/chunks/1023"),
        (Method::Post, "uploads/{id}/complete"),
        (Method::Post, "uploads/{id}/heartbeat"),
        (Method::Post, "uploads/{id}/token"),
        (Method::Get, "shares/{token}"),
    ];

    #[test]
    fn an_app_with_key_links_makes_its_calls_of_drive_and_no_other_app_does() {
        for (method, at) in OPEN {
            let path = filled(at);
            assert!(drive_call(LINKS, method, &path).is_some(), "{method:?} {path}");
            assert!(!is_product_path(&path), "{path}");
            for other in ["io.beebeeb.example", "io.beebeeb.chat.x", "chat", ""] {
                assert!(drive_call(other, method, &path).is_none(), "{other} {path}");
            }
        }
    }

    #[test]
    fn the_neighbours_of_an_open_call_stay_closed() {
        for (method, at) in [
            (Method::Put, "key-links"),
            (Method::Delete, "key-links"),
            (Method::Get, "key-links/{id}"),
            (Method::Put, "key-links/{id}"),
            (Method::Put, "key-links/{id}/label"),
            (Method::Post, "key-links/{id}/content"),
            (Method::Get, "key-links/{id}/content/x"),
            (Method::Get, "key-links/x/content"),
            (Method::Get, "key-links/{id}x/content"),
            (Method::Get, "key-links/0b3c7a525d0e4f1a9d2e1c6f3a8b9e02/content"),
            (Method::Delete, "key-links/x"),
            (Method::Delete, "key-links/received"),
            (Method::Get, "key-links/stop"),
            (Method::Get, "files"),
            (Method::Get, "files/x"),
            (Method::Get, "files/{id}"),
            (Method::Delete, "files/{id}"),
            (Method::Get, "files/trash"),
            (Method::Get, "files/folder"),
            (Method::Post, "files/folder/{id}"),
            (Method::Post, "files/x/upload/abandon"),
            (Method::Get, "files/{id}/upload/abandon"),
            (Method::Post, "files/{id}/upload"),
            (Method::Get, "uploads/init"),
            (Method::Get, "uploads/{id}"),
            (Method::Post, "uploads/{id}"),
            (Method::Delete, "uploads/{id}"),
            (Method::Get, "uploads/{id}/chunks/0"),
            (Method::Put, "uploads/{id}/chunks"),
            (Method::Put, "uploads/{id}/chunks/x"),
            (Method::Put, "uploads/{id}/chunks/-1"),
            (Method::Put, "uploads/{id}/chunks/12345678901"),
            (Method::Post, "uploads/{id}/chunks/0/grant"),
            (Method::Get, "uploads/{id}/token"),
            (Method::Post, "uploads/x/complete"),
            (Method::Get, "shares"),
            (Method::Post, "shares"),
            (Method::Get, "shares/mine"),
            (Method::Get, "shares/stats"),
            (Method::Get, "shares/{token}x"),
            (Method::Get, "shares/{token}/chunks"),
            (Method::Delete, "shares/{token}"),
            (Method::Get, "shares/AbCdEfGhIjKlMnOpQrStUv.~012"),
            // The checks on every path come first.
            (Method::Post, "files/../files/folder"),
            (Method::Post, "files/%2e%2e/folder"),
            (Method::Post, "files//folder"),
            (Method::Post, "files/folder/"),
            (Method::Post, "files/admin/upload/abandon"),
            (Method::Get, "key-links?cursor=%0d%0a"),
        ] {
            let path = filled(at);
            assert!(drive_call(LINKS, method, &path).is_none(), "{method:?} {path}");
            assert!(!is_product_path(&path), "{path}");
        }
        let long = format!("/api/v1/key-links?cursor={}", "a".repeat(MAX_PATH_BYTES));
        assert!(drive_call(LINKS, Method::Get, &long).is_none());
    }

    fn asked(method: Method, path: &str, header: (&str, &str), body: Vec<u8>) -> ProductRequest {
        ProductRequest {
            method,
            path: path.to_owned(),
            headers: vec![(header.0.to_owned(), header.1.to_owned())],
            body,
            max_answer_bytes: 1,
        }
    }

    #[test]
    fn the_headers_of_drive_go_only_with_their_own_calls() {
        let example = (Method::Get, "example/x");
        for (method, at) in OPEN.into_iter().chain([example]) {
            let path = filled(at);
            let passes = |header| checked_call(asked(method, &path, header, Vec::new()), LINKS).is_ok();
            assert!(passes(("Accept", "*/*")), "{path}");
            assert_eq!(passes(("X-Link-Key", "x")), at.ends_with("/content"), "{path}");
            assert_eq!(
                passes(("X-Beebeeb-Capabilities", "file-write-v2")),
                at.starts_with("uploads/"),
                "{path}"
            );
        }
    }

    #[test]
    fn the_secret_of_a_link_is_never_shown() {
        let request = asked(
            Method::Get,
            &filled("key-links/{id}/content"),
            ("X-Link-Key", "hidden-secret"),
            Vec::new(),
        );
        let refused = asked(
            Method::Get,
            "/api/v1/example/x",
            ("X-Link-Key", "hidden-secret"),
            Vec::new(),
        );
        let asked = format!("{request:?}");
        let call = checked_call(request, LINKS).unwrap();
        assert_eq!(call.header("X-Link-Key"), Some("hidden-secret"));
        let error = checked_call(refused, LINKS).err().unwrap();
        for shown in [asked, format!("{call:?}"), format!("{error:?} {error}")] {
            assert!(!shown.contains("hidden"), "{shown}");
        }
    }

    #[test]
    fn a_sealed_piece_of_the_largest_size_passes_and_nothing_else_of_that_size() {
        let sealed = MAX_PRODUCT_BODY_BYTES + CHUNK_OVERHEAD as usize;
        let sends = |method, at: &str, bytes: usize| {
            let kind = ("Content-Type", "application/octet-stream");
            checked_call(asked(method, &filled(at), kind, vec![0; bytes]), LINKS).is_ok()
        };
        assert!(sends(Method::Put, "uploads/{id}/chunks/0", sealed));
        assert!(!sends(Method::Put, "uploads/{id}/chunks/0", sealed + 1));
        assert!(!sends(Method::Post, "uploads/{id}/complete", sealed));
        assert!(!sends(Method::Put, "example/x", sealed));
    }

    #[test]
    fn only_the_headers_of_a_caller_pass_and_each_once() {
        let headers = |pairs: &[(&str, &str)]| -> Vec<Header> {
            pairs.iter().map(|(name, value)| Header::new(*name, *value)).collect()
        };
        assert!(are_caller_headers(
            &headers(&[
                ("Content-Type", "application/octet-stream"),
                ("RANGE", "bytes=0-10"),
                ("X-Confirm-Token", "once"),
            ]),
            None
        ));
        for refused in [
            &[("Authorization", "Bearer x")][..],
            &[("Cookie", "a=b")],
            &[("Host", "elsewhere.example")],
            &[("Connection", "Upgrade")],
            &[("X-Beebeeb-Expected-User", "x")],
            &[("X-Forwarded-For", "x")],
            &[("Content-Length", "1")],
            &[("X-Link-Key", "x")],
            &[("X-Beebeeb-Capabilities", "file-write-v2")],
            &[("Range", "")],
            &[("Range", " bytes=0-1")],
            &[("Range", "bytes=0-1\r\nCookie: a=b")],
            &[("Range", "bytes=0-\u{e9}")],
            &[("Range", "bytes=0-1"), ("range", "bytes=2-3")],
        ] {
            assert!(!are_caller_headers(&headers(refused), None), "{refused:?}");
        }
        let long = "a".repeat(MAX_HEADER_BYTES + 1);
        assert!(!are_caller_headers(&headers(&[("Accept", long.as_str())]), None));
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
