//! Which pages a sign-in may name. The addresses come from the server: one gets the QR text after `#`,
//! on the other the person types the code. Both are held against an origin that the app knows by itself.
use super::AuthFlowError;

/// The account page of an app that names none.
pub const ACCOUNT_PAGE_ORIGIN: &str = "https://account.beebeeb.io";
const AUTHORIZE_PATH: &str = "/authorize";
const DEVICE_PATH: &str = "/device";

/// The origin the app gave, or [`ACCOUNT_PAGE_ORIGIN`]: `https://<host>` or `https://<host>:<port>`, in
/// lower case and with nothing after it. `http` only for this device itself (`localhost`, `127.0.0.1`, `[::1]`).
pub(super) fn origin(given: Option<String>) -> Result<String, AuthFlowError> {
    match given {
        None => Ok(ACCOUNT_PAGE_ORIGIN.to_owned()),
        Some(origin) if is_origin(&origin) => Ok(origin),
        Some(_) => Err(AuthFlowError::InvalidInput("account page")),
    }
}

/// Whether an app may name `origin` as a page of ours. The device request's QR is held against it too.
pub(in crate::auth_flow) fn is_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => (host, Some(port)),
        _ => (authority, None),
    };
    if let Some(port) = port
        && !(port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p != 0))
    {
        return false;
    }
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    let named = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    match scheme {
        "https" => local || named,
        "http" => local,
        _ => false,
    }
}

/// Whether `url` is the authorize page of `origin`, one that [`origin`] let through. The bytes are
/// compared, not a parsed address: right after the origin comes the path, so no user info, port or
/// longer host name fits in between. White space, control characters and `\`, which browsers drop or
/// read as `/`, are refused.
pub(super) fn is_authorize_page(origin: &str, url: &str) -> bool {
    url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
        && url
            .strip_prefix(origin)
            .and_then(|rest| rest.strip_prefix(AUTHORIZE_PATH))
            .is_some_and(|rest| rest.starts_with('?'))
}

/// Whether `url` is the page of `origin` where the code is typed: that address and nothing else.
pub(super) fn is_device_page(origin: &str, url: &str) -> bool {
    url.strip_prefix(origin) == Some(DEVICE_PATH)
}
