//! `otpauth://` links: reading them strictly and writing them.

use zeroize::Zeroizing;

use crate::OtpError;
use crate::base32;
use crate::code::{MAX_DIGITS, MAX_PERIOD_SECS, MIN_DIGITS};
use crate::import::SkipReason;
use crate::item::{OtpAlgorithm, OtpKind, OtpOptions, clean_label, clean_line};

const SCHEME: &str = "otpauth://";
/// A link longer than this is not one.
pub const MAX_LINK_BYTES: usize = 16 * 1024;

/// What a link says. `service` is the issuer; empty when the link names none.
pub struct Link {
    pub service: String,
    pub account: String,
    pub options: OtpOptions,
    pub secret: Zeroizing<Vec<u8>>,
}

/// Why a link cannot be used. `name` is what it calls itself, for the list of skipped codes; never a part of the key.
pub(crate) struct LinkFailure {
    pub(crate) fault: LinkFault,
    pub(crate) name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkFault {
    NotALink,
    Steam,
    UnknownKind,
    UnknownAlgorithm,
    Digits,
    Period,
    NoKey,
    BadKey,
}

impl LinkFault {
    pub(crate) fn error(self) -> OtpError {
        match self {
            Self::NotALink => OtpError::BadLink,
            Self::Steam | Self::UnknownKind => OtpError::UnsupportedKind,
            Self::UnknownAlgorithm | Self::Digits | Self::Period => OtpError::UnsupportedOptions,
            Self::NoKey | Self::BadKey => OtpError::BadKey,
        }
    }

    /// The reason for the list of skipped codes; a text that is no link at all counts as a kind we do not know.
    pub(crate) fn skip_reason(self) -> SkipReason {
        match self {
            Self::Steam => SkipReason::SteamCode,
            Self::NotALink | Self::UnknownKind | Self::Period => SkipReason::UnknownKind,
            Self::UnknownAlgorithm => SkipReason::UnknownAlgorithm,
            Self::Digits => SkipReason::DigitsNotSupported,
            Self::NoKey => SkipReason::NoKey,
            Self::BadKey => SkipReason::BadKey,
        }
    }
}

/// Whether the text starts like an `otpauth://` link (not `otpauth-migration://`).
pub fn is_link(text: &str) -> bool {
    text.trim_start()
        .get(..SCHEME.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(SCHEME))
}

/// Reads `otpauth://totp/Issuer:account?secret=…` or the same with `hotp`.
pub fn parse(link: &str) -> Result<Link, OtpError> {
    read(link).map_err(|failure| failure.fault.error())
}

/// As `parse`, and says which code it was when it fails.
pub(crate) fn read(link: &str) -> Result<Link, LinkFailure> {
    let link = link.trim();
    if !is_link(link) || link.len() > MAX_LINK_BYTES {
        return Err(LinkFailure {
            fault: LinkFault::NotALink,
            name: String::new(),
        });
    }
    let rest = &link[SCHEME.len()..];
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (kind, label) = path.split_once('/').unwrap_or((path, ""));

    let query = Query::read(query);
    let (service, account) = names(&decode(label, false), query.issuer.as_deref().map(String::as_str));
    let failure = |fault| LinkFailure {
        fault,
        name: [&service, &account]
            .into_iter()
            // A link without its question mark has the key in the label.
            .find(|name| !name.is_empty() && !name.to_ascii_lowercase().contains("secret="))
            .cloned()
            .unwrap_or_default(),
    };
    if query.repeated {
        return Err(failure(LinkFault::NotALink));
    }

    // Steam codes also travel as "totp": with a mark, with five digits or, in Steam's own link, without digits.
    let says_steam = kind.eq_ignore_ascii_case("steam")
        || query.text("encoder").eq_ignore_ascii_case("steam")
        || (service.eq_ignore_ascii_case("steam") && matches!(query.text("digits"), "" | "5"));
    if says_steam {
        return Err(failure(LinkFault::Steam));
    }
    let kind = if kind.eq_ignore_ascii_case("totp") {
        let period_secs = match query.text("period") {
            "" => 30,
            text => match text.parse::<u32>() {
                Ok(period) if (1..=MAX_PERIOD_SECS).contains(&period) => period,
                _ => return Err(failure(LinkFault::Period)),
            },
        };
        OtpKind::Totp { period_secs }
    } else if kind.eq_ignore_ascii_case("hotp") {
        let counter = match query.text("counter") {
            // Such links come from google-authenticator-libpam, whose server starts at 1. The first code of Google
            // Authenticator is also that of counter 1.
            "" => 1,
            text => text.parse::<u64>().map_err(|_| failure(LinkFault::NotALink))?,
        };
        OtpKind::Hotp { counter }
    } else {
        return Err(failure(LinkFault::UnknownKind));
    };
    let algorithm = match query.text("algorithm") {
        "" => OtpAlgorithm::Sha1,
        text => OtpAlgorithm::from_name(text).ok_or_else(|| failure(LinkFault::UnknownAlgorithm))?,
    };
    let digits = match query.text("digits") {
        "" => MIN_DIGITS,
        text => match text.parse::<u8>() {
            Ok(digits) if (MIN_DIGITS..=MAX_DIGITS).contains(&digits) => digits,
            _ => return Err(failure(LinkFault::Digits)),
        },
    };
    let key = query.text("secret");
    if key.trim().is_empty() {
        return Err(failure(LinkFault::NoKey));
    }
    let secret = base32::decode(key).map_err(|_| failure(LinkFault::BadKey))?;
    Ok(Link {
        service,
        account,
        options: OtpOptions {
            kind,
            algorithm,
            digits,
        },
        secret,
    })
}

/// Issuer and account. The parameter goes before the label; a label that starts with another name than the issuer
/// (a company at Microsoft, for example) stays whole as the account, so that nothing is lost.
fn names(label: &str, issuer: Option<&str>) -> (String, String) {
    let label = clean_label(label);
    let issuer = clean_line(issuer.unwrap_or_default());
    if issuer.is_empty() {
        return match label.split_once(':') {
            Some((service, account)) => (clean_line(service), clean_line(account)),
            None => (String::new(), clean_line(&label)),
        };
    }
    if label.to_lowercase() == issuer.to_lowercase() {
        return (issuer, String::new());
    }
    let account = match label.get(..issuer.len()) {
        Some(start) if start.to_lowercase() == issuer.to_lowercase() => {
            label[issuer.len()..].trim_start().strip_prefix(':').map(clean_line)
        }
        _ => None,
    };
    // "Name : account" where the name only differs in the spaces around it, or an empty name.
    let account = account.unwrap_or_else(|| match label.split_once(':') {
        Some((start, rest)) if start.trim().is_empty() => clean_line(rest),
        _ => clean_line(&label),
    });
    (issuer, account)
}

/// The parameters we know; all others are ignored.
struct Query {
    issuer: Option<Zeroizing<String>>,
    known: Vec<(&'static str, Zeroizing<String>)>,
    /// The same parameter twice with different values: nobody can say which one is meant.
    repeated: bool,
}

impl Query {
    const KNOWN: [&'static str; 6] = ["secret", "algorithm", "digits", "period", "counter", "encoder"];

    fn read(query: &str) -> Self {
        let mut found = Self {
            issuer: None,
            known: Vec::with_capacity(Self::KNOWN.len()),
            repeated: false,
        };
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            if name.eq_ignore_ascii_case("issuer") {
                if found.issuer.as_ref().is_none_or(|issuer| issuer.trim().is_empty()) {
                    found.issuer = Some(decode(value, true));
                }
                continue;
            }
            let Some(name) = Self::KNOWN.into_iter().find(|known| name.eq_ignore_ascii_case(known)) else {
                continue;
            };
            let value = decode(value, true);
            match found.known.iter().find(|(known, _)| *known == name) {
                Some((_, before)) if **before != *value => found.repeated = true,
                Some(_) => {}
                None => found.known.push((name, value)),
            }
        }
        found
    }

    /// Empty when the parameter is not there.
    fn text(&self, name: &str) -> &str {
        self.known
            .iter()
            .find(|(known, _)| *known == name)
            .map_or("", |(_, value)| value.trim())
    }
}

/// Percent-decoding. In a query `+` is a space, in a label it is a plus ("anna+work@…"). A `%` that starts no
/// escape stays: apps write such labels.
fn decode(text: &str, plus_is_space: bool) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escape = match (byte, bytes.get(at + 1), bytes.get(at + 2)) {
            (b'%', Some(&high), Some(&low)) => hex(high).zip(hex(low)).map(|(high, low)| (high << 4) | low),
            _ => None,
        };
        match (escape, byte) {
            (Some(value), _) => {
                out.push(value);
                at += 3;
                continue;
            }
            (None, b'+') if plus_is_space => out.push(b' '),
            (None, _) => out.push(byte),
        }
        at += 1;
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// The link of a code, for the QR code that puts it in another app.
pub fn write(service: &str, account: &str, options: &OtpOptions, secret: &[u8]) -> Zeroizing<String> {
    let key = base32::encode(secret);
    // Large enough for all escapes, so that the text with the key in it never moves.
    let size = 160 + key.len() + 6 * service.len() + 3 * account.len();
    let mut link = Zeroizing::new(String::with_capacity(size));
    let kind = match options.kind {
        OtpKind::Totp { .. } => "totp/",
        OtpKind::Hotp { .. } => "hotp/",
    };
    link.push_str(SCHEME);
    link.push_str(kind);
    push_encoded(&mut link, service);
    if !service.is_empty() && !account.is_empty() {
        link.push(':');
    }
    push_encoded(&mut link, account);
    link.push_str("?secret=");
    link.push_str(&key);
    if !service.is_empty() {
        link.push_str("&issuer=");
        push_encoded(&mut link, service);
    }
    link.push_str("&algorithm=");
    link.push_str(options.algorithm.link_name());
    link.push_str(&format!("&digits={}", options.digits));
    link.push_str(&match options.kind {
        OtpKind::Totp { period_secs } => format!("&period={period_secs}"),
        OtpKind::Hotp { counter } => format!("&counter={counter}"),
    });
    link
}

fn push_encoded(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
}
