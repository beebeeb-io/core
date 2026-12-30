//! The export of Google Authenticator: `otpauth-migration://offline?data=…`, with a protobuf message in base64.
//! A long export is a batch of several links, one in each QR code.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use zeroize::Zeroizing;

use super::{Parsed, ParsedCode, SkipReason, Skipped, UNNAMED, plain};
use crate::OtpError;
use crate::base32::MAX_SECRET_BYTES;
use crate::item::{MAX_RECORDS, OtpAlgorithm, OtpKind, OtpOptions, clean_line};

const SCHEME: &str = "otpauth-migration://";
/// A QR code holds 3 KB; tools that write one link for a whole export go above that.
const MAX_LINK_BYTES: usize = 1024 * 1024;
const MAX_PARTS: u32 = 1_000;
/// The newest version of the message we have seen.
const KNOWN_VERSION: u64 = 2;

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    plain::lines(bytes).any(|(_, line)| plain::starts_with(line, SCHEME.as_bytes()))
}

/// Reads a text with one or more export links. Other lines are read as in a plain list of links.
pub(crate) fn read(bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    let mut batches: Vec<Batch> = Vec::new();
    let mut others = Parsed::default();
    let mut fault = None;
    let mut links = 0usize;
    for (number, line) in plain::lines(bytes) {
        if !plain::starts_with(line, SCHEME.as_bytes()) {
            plain::read_line(number, line, &mut others)?;
            continue;
        }
        links += 1;
        if links > MAX_RECORDS {
            return Err(OtpError::TooMany);
        }
        match read_link(&plain::text(line)) {
            Ok(part) => match batches.iter_mut().find(|batch| batch.fits(&part)) {
                Some(batch) => {
                    batch.add(part);
                }
                None => batches.push(Batch::new(part)),
            },
            Err(error) => {
                others
                    .skipped
                    .push(plain::skipped_line(number, SkipReason::UnknownKind));
                fault.get_or_insert(error);
            }
        }
    }
    if batches.is_empty()
        && others.codes.is_empty()
        && let Some(fault) = fault
    {
        return Err(fault);
    }

    let mut parsed = Parsed::default();
    for batch in &batches {
        append(&mut parsed, batch.read()?);
        // A file cannot be completed by scanning on, so the person must see that something is missing.
        for number in batch.missing() {
            let name = format!("QR code {number} of {}, not in this file", batch.total());
            parsed.skipped.push(Skipped::new(&name, SkipReason::NoKey));
        }
        check_count(&parsed)?;
    }
    append(&mut parsed, others);
    check_count(&parsed)?;
    Ok(parsed)
}

/// `TooMany` for more than an account holds.
fn check_count(parsed: &Parsed) -> Result<(), OtpError> {
    if parsed.codes.len() + parsed.skipped.len() > MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    Ok(())
}

pub(crate) fn append(to: &mut Parsed, from: Parsed) {
    to.codes.extend(from.codes);
    to.skipped.extend(from.skipped);
    to.group_order.extend(from.group_order);
}

pub(crate) fn is_export_link(text: &str) -> bool {
    plain::starts_with(text.as_bytes(), SCHEME.as_bytes())
}

/// Reads one link and checks everything in it. `BadLink` when it is another kind of link.
pub(crate) fn read_link(link: &str) -> Result<Part, OtpError> {
    if link.len() > MAX_LINK_BYTES {
        return Err(OtpError::TooLarge);
    }
    if !is_export_link(link) {
        return Err(OtpError::BadLink);
    }
    let (_, query) = link.split_once('?').ok_or(OtpError::Damaged)?;
    let data = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| name.eq_ignore_ascii_case("data"))
        .map(|(_, value)| value)
        .ok_or(OtpError::Damaged)?;
    let raw = decode_data(data).ok_or(OtpError::Damaged)?;
    let payload = read_payload(&raw)?;
    Ok(Part {
        batch_id: payload.batch_id,
        total: payload.total,
        index: payload.index,
        raw,
    })
}

/// One QR code of an export, checked.
pub(crate) struct Part {
    batch_id: u64,
    total: u32,
    index: u32,
    raw: Zeroizing<Vec<u8>>,
}

/// The parts of one export, in any order.
pub(crate) struct Batch {
    id: u64,
    total: u32,
    parts: BTreeMap<u32, Zeroizing<Vec<u8>>>,
}

impl Batch {
    pub(crate) fn new(part: Part) -> Self {
        Self {
            id: part.batch_id,
            total: part.total,
            parts: BTreeMap::from([(part.index, part.raw)]),
        }
    }

    /// Whether the part belongs to this export. The same place with other content is another export: some tools
    /// give every export the same id.
    pub(crate) fn fits(&self, part: &Part) -> bool {
        self.id == part.batch_id
            && self.total == part.total
            && self.parts.get(&part.index).is_none_or(|raw| *raw == part.raw)
    }

    /// False when the part was here already.
    pub(crate) fn add(&mut self, part: Part) -> bool {
        self.parts.insert(part.index, part.raw).is_none()
    }

    pub(crate) fn have(&self) -> u32 {
        u32::try_from(self.parts.len()).unwrap_or(self.total)
    }

    pub(crate) fn total(&self) -> u32 {
        self.total
    }

    pub(crate) fn is_whole(&self) -> bool {
        self.have() >= self.total
    }

    /// The numbers of the parts that are not here, from 1.
    fn missing(&self) -> impl Iterator<Item = u32> {
        (0..self.total)
            .filter(move |index| !self.parts.contains_key(index))
            .map(|index| index + 1)
    }

    /// The codes of the parts that are here, in the order of the other app. `TooMany` counts all parts together.
    pub(crate) fn read(&self) -> Result<Parsed, OtpError> {
        let mut parsed = Parsed::default();
        for raw in self.parts.values() {
            append(&mut parsed, read_payload(raw)?.parsed);
            check_count(&parsed)?;
        }
        Ok(parsed)
    }
}

/// Percent-encoded base64. Readers of QR codes turn `+` into a space at times, and some tools write the URL alphabet.
fn decode_data(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'%' {
            let high = hex(bytes.next()?)?;
            let low = hex(bytes.next()?)?;
            (high << 4) | low
        } else {
            byte
        };
        plain.push(match byte {
            b' ' | b'-' => b'+',
            b'_' => b'/',
            byte => byte,
        });
    }
    while plain.last() == Some(&b'=') {
        plain.pop();
    }
    let mut raw = Zeroizing::new(Vec::new());
    STANDARD_NO_PAD.decode_vec(plain.as_slice(), &mut raw).ok()?;
    Some(raw)
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// The message `MigrationPayload`.
struct Payload {
    batch_id: u64,
    total: u32,
    index: u32,
    parsed: Parsed,
}

fn read_payload(raw: &[u8]) -> Result<Payload, OtpError> {
    let (mut version, mut total, mut index, mut batch_id) = (0u64, 0u64, 0u64, 0u64);
    let mut parsed = Parsed::default();
    let mut fields = Fields { rest: raw };
    while let Some(field) = fields.next_field()? {
        match field {
            (1, Value::Bytes(entry)) => {
                if parsed.codes.len() + parsed.skipped.len() >= MAX_RECORDS {
                    return Err(OtpError::TooMany);
                }
                read_entry(entry, &mut parsed)?;
            }
            (2, Value::Number(value)) => version = value,
            (3, Value::Number(value)) => total = value,
            (4, Value::Number(value)) => index = value,
            (5, Value::Number(value)) => batch_id = value,
            _ => {}
        }
    }
    // A newer message with a code that we can read is fine: what we do not know in it is told one by one.
    if version > KNOWN_VERSION && parsed.codes.is_empty() {
        return Err(OtpError::NewerVersion);
    }
    let total = u32::try_from(total.max(1)).map_err(|_| OtpError::Damaged)?;
    let index = u32::try_from(index).map_err(|_| OtpError::Damaged)?;
    if total > MAX_PARTS || index >= total {
        return Err(OtpError::Damaged);
    }
    Ok(Payload {
        batch_id,
        total,
        index,
        parsed,
    })
}

/// The message `OtpParameters`: one code.
fn read_entry(raw: &[u8], parsed: &mut Parsed) -> Result<(), OtpError> {
    let (mut secret, mut name, mut issuer): (&[u8], &[u8], &[u8]) = (&[], &[], &[]);
    let (mut algorithm, mut digits, mut kind, mut counter) = (0u64, 0u64, 0u64, 0u64);
    let mut fields = Fields { rest: raw };
    while let Some(field) = fields.next_field()? {
        match field {
            (1, Value::Bytes(value)) => secret = value,
            (2, Value::Bytes(value)) => name = value,
            (3, Value::Bytes(value)) => issuer = value,
            (4, Value::Number(value)) => algorithm = value,
            (5, Value::Number(value)) => digits = value,
            (6, Value::Number(value)) => kind = value,
            (7, Value::Number(value)) => counter = value,
            _ => {}
        }
    }

    let (service, account) = names(&String::from_utf8_lossy(issuer), &String::from_utf8_lossy(name));
    let options = if secret.is_empty() {
        Err(SkipReason::NoKey)
    } else if secret.len() > MAX_SECRET_BYTES {
        Err(SkipReason::BadKey)
    } else {
        options(kind, algorithm, digits, counter)
    };
    match options {
        Ok(options) => parsed.codes.push(ParsedCode {
            service,
            account,
            options,
            secret: Zeroizing::new(secret.to_vec()),
            ..ParsedCode::default()
        }),
        Err(reason) => {
            let name = [service.as_str(), account.as_str()]
                .into_iter()
                .find(|name| !name.is_empty())
                .unwrap_or(UNNAMED);
            parsed.skipped.push(Skipped::new(name, reason));
        }
    }
    Ok(())
}

/// 0 is "not said" everywhere, and then the usual value counts. The export has no period: that app only knows 30.
fn options(kind: u64, algorithm: u64, digits: u64, counter: u64) -> Result<OtpOptions, SkipReason> {
    let kind = match kind {
        // The counter is signed in the message.
        1 if i64::try_from(counter).is_ok() => OtpKind::Hotp { counter },
        0 | 2 => OtpKind::Totp { period_secs: 30 },
        _ => return Err(SkipReason::UnknownKind),
    };
    let algorithm = match algorithm {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        // 4 is MD5.
        _ => return Err(SkipReason::UnknownAlgorithm),
    };
    let digits = match digits {
        0 | 1 => 6,
        2 => 8,
        _ => return Err(SkipReason::DigitsNotSupported),
    };
    Ok(OtpOptions {
        kind,
        algorithm,
        digits,
    })
}

/// Service and account. The name often is "Issuer:account"; a name that starts with something else stays whole.
fn names(issuer: &str, name: &str) -> (String, String) {
    let (issuer, name) = (clean_line(issuer), clean_line(name));
    if issuer.is_empty() {
        return match name.split_once(':') {
            Some((service, account)) => (clean_line(service), clean_line(account)),
            None => (String::new(), name),
        };
    }
    let same = |text: &str| text.to_lowercase() == issuer.to_lowercase();
    if same(&name) {
        return (issuer, String::new());
    }
    let account = name
        .split_at_checked(issuer.len())
        .filter(|(start, _)| same(start))
        .and_then(|(_, rest)| rest.trim_start().strip_prefix(':'))
        .map(clean_line)
        .unwrap_or(name);
    (issuer, account)
}

/// Reads the fields of a protobuf message one by one. Every length is checked against what is left.
struct Fields<'a> {
    rest: &'a [u8],
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
    /// A fixed 32 or 64 bits number; the export has none that we know.
    Fixed,
}

impl<'a> Fields<'a> {
    /// The number of the field and its value; `None` at the end.
    fn next_field(&mut self) -> Result<Option<(u64, Value<'a>)>, OtpError> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 {
            return Err(OtpError::Damaged);
        }
        let value = match key & 7 {
            0 => Value::Number(self.varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed
            }
            2 => {
                let length = self.varint()?;
                Value::Bytes(self.take(length)?)
            }
            5 => {
                self.take(4)?;
                Value::Fixed
            }
            _ => return Err(OtpError::Damaged),
        };
        Ok(Some((number, value)))
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], OtpError> {
        let rest = self.rest;
        let (taken, rest) = usize::try_from(length)
            .ok()
            .and_then(|length| rest.split_at_checked(length))
            .ok_or(OtpError::Damaged)?;
        self.rest = rest;
        Ok(taken)
    }

    fn varint(&mut self) -> Result<u64, OtpError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.rest.split_first().ok_or(OtpError::Damaged)?;
            self.rest = rest;
            let bits = u64::from(byte & 0x7f);
            // Of the tenth byte only one bit fits.
            if shift == 63 && bits > 1 {
                return Err(OtpError::Damaged);
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(OtpError::Damaged)
    }
}
