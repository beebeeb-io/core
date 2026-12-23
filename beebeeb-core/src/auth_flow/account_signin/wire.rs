//! Wire helpers of the account sign-in flow: the base64 form of binary fields, the form body of
//! the `/oauth/...` requests, and the small URL reading the redirect and the authorize page need.
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::auth_flow::{AuthFlowError, HttpRequest};

/// Content type of a request [`is_form_request`] says yes to.
pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// Binary fields go out as unpadded base64url (the QR's own alphabet, safe in a URL).
pub(crate) fn enc(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Binary fields come in as base64url or standard base64, padded or not.
pub(crate) fn dec(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .ok()
        .map(Zeroizing::new)
}

pub(crate) fn dec_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    dec(s)?.as_slice().try_into().ok()
}

/// Whether the transport sends this request's body as a form (`/oauth/device_authorization` and
/// `/oauth/token`, as OAuth requires) instead of JSON. Send it with [`FORM_CONTENT_TYPE`] and
/// [`form_body`].
pub fn is_form_request(req: &HttpRequest) -> bool {
    req.path.starts_with("/oauth/")
}

/// The form body of a request [`is_form_request`] says yes to: the body's string fields,
/// percent-encoded, joined with `&`. `None` for any other request. It can hold a device code
/// or a PKCE verifier: never log it.
pub fn form_body(req: &HttpRequest) -> Option<Zeroizing<String>> {
    if !is_form_request(req) {
        return None;
    }
    let fields = req.body.as_ref()?.as_object()?;
    let mut out = Zeroizing::new(String::new());
    for (key, value) in fields {
        let Some(value) = value.as_str() else { continue };
        if !out.is_empty() {
            out.push('&');
        }
        percent_encode(&mut out, key);
        out.push('=');
        percent_encode(&mut out, value);
    }
    Some(out)
}

fn percent_encode(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        }
    }
}

/// `%XX` and `+` decoded; `None` for a bad escape or bytes that are not UTF-8.
pub(crate) fn percent_decode(s: &str) -> Option<Zeroizing<String>> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out.to_vec()).ok().map(Zeroizing::new)
}

/// A URL cut into the part before `?`, its query pairs and the text after `#`.
pub(crate) struct UrlParts<'a> {
    pub base: &'a str,
    pub query: Vec<(Zeroizing<String>, Zeroizing<String>)>,
    pub fragment: Option<&'a str>,
}

impl UrlParts<'_> {
    /// The value of a query field that appears exactly once (a repeated field is refused).
    pub fn param(&self, key: &str) -> Option<&str> {
        let mut found = self.query.iter().filter(|(k, _)| k.as_str() == key);
        let first = found.next()?;
        if found.next().is_some() {
            return None;
        }
        Some(first.1.as_str())
    }
}

pub(crate) fn split_url(url: &str) -> Option<UrlParts<'_>> {
    let url = url.trim();
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let (base, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut pairs = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((percent_decode(k)?, percent_decode(v)?));
    }
    Some(UrlParts {
        base,
        query: pairs,
        fragment,
    })
}

/// Whether the browser may be sent to `to` after request `handoff_id` was approved, or `denied`:
/// an address as apps register them (a web address, a local one, or `beebeeb-<product>://`) with
/// this request's `state`, and the code or `error=access_denied`.
pub(crate) fn is_return_address(to: &str, handoff_id: &[u8; 16], denied: bool) -> bool {
    if to.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return false;
    }
    let Some(parts) = split_url(to) else { return false };
    let Some((scheme, rest)) = parts.base.split_once("://") else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    let registered = match scheme {
        "https" => true,
        "http" => matches!(host.split(':').next(), Some("127.0.0.1" | "localhost")),
        _ => scheme.starts_with("beebeeb-"),
    };
    let outcome = if denied {
        parts.param("error") == Some("access_denied")
    } else {
        parts.param("code").is_some_and(|code| !code.is_empty())
    };
    registered
        && !host.is_empty()
        && !host.contains('@')
        && outcome
        && parts.param("state") == Some(enc(handoff_id).as_str())
}

/// A request id the server gave, checked before it goes into a path.
pub(crate) fn path_id(id: &str) -> Result<&str, AuthFlowError> {
    let ok =
        !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(id)
    } else {
        Err(AuthFlowError::Protocol("request id"))
    }
}

/// A code as typed: white space and dashes dropped, letters upper case.
pub(crate) fn code_chars(input: &str) -> Zeroizing<String> {
    Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    )
}
