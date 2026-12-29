//! The export of andOTP, plain or encrypted.
//!
//! Plain is a JSON array of codes. Locked is a binary file with no header: four bytes with the number of rounds,
//! highest byte first, then a salt of 12 bytes, a nonce of 12, the sealed text and its tag of 16. The key is
//! PBKDF2-HMAC-SHA1 of the password, 32 bytes; the cipher is AES-256-GCM.
//!
//! Older versions of andOTP wrote no issuer: the issuer and the account then stand together in the label, with
//! ` - ` between them.

use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha1::Sha1;
use zeroize::Zeroizing;

use super::aegis::{FoundCode, Text, from_json, json_start, mentions, open_gcm};
use super::Parsed;
use crate::OtpError;

const ROUNDS_BYTES: usize = 4;
const SALT_BYTES: usize = 12;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// The shortest sealed text is an empty JSON array.
const MIN_SEALED: usize = 2;
const PREFIX_BYTES: usize = ROUNDS_BYTES + SALT_BYTES + NONCE_BYTES;
const MIN_LOCKED_BYTES: usize = PREFIX_BYTES + TAG_BYTES + MIN_SEALED;
const MIN_ROUNDS: u32 = 100_000;
const MAX_ROUNDS: u32 = 200_000;
/// A text file is told apart by its first bytes: UTF-8 without control characters under a tab.
const TEXT_HEAD_BYTES: usize = 64;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    secret: Text,
    issuer: Option<Text>,
    label: Text,
    digits: Text,
    #[serde(rename = "type")]
    kind: Text,
    algorithm: Text,
    period: Text,
    counter: Text,
    tags: Option<Vec<Text>>,
}

pub(super) fn sniff(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"[")
        && ["secret", "label", "type"].iter().all(|name| mentions(bytes, name))
        && !mentions(bytes, "timer")
}

pub(super) fn read(bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    let entries: Vec<Entry> = from_json(bytes)?;
    Ok(collect(&entries))
}

/// Whether the file may be an export of andOTP that is locked with a password.
pub(super) fn could_be_locked(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_LOCKED_BYTES || looks_like_text(bytes) {
        return false;
    }
    (MIN_ROUNDS..=MAX_ROUNDS).contains(&rounds_of(bytes))
}

pub(super) fn read_locked(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    if bytes.len() < MIN_LOCKED_BYTES || !(MIN_ROUNDS..=MAX_ROUNDS).contains(&rounds_of(bytes)) {
        return Err(OtpError::Damaged);
    }
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let salt = &bytes[ROUNDS_BYTES..ROUNDS_BYTES + SALT_BYTES];
    let nonce = &bytes[ROUNDS_BYTES + SALT_BYTES..PREFIX_BYTES];
    let tag_at = bytes.len() - TAG_BYTES;
    let (sealed, tag) = (&bytes[PREFIX_BYTES..tag_at], &bytes[tag_at..]);
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(
        password.as_bytes(),
        salt,
        rounds_of(bytes),
        key.as_mut_slice(),
    );
    let opened = open_gcm(key.as_slice(), nonce, sealed.to_vec(), tag)?;
    let entries: Vec<Entry> = from_json(opened.as_slice()).map_err(|_| OtpError::Damaged)?;
    Ok(collect(&entries))
}

fn rounds_of(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The first bytes are UTF-8 and hold no byte under 9: a text, never a locked export.
fn looks_like_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(TEXT_HEAD_BYTES)];
    std::str::from_utf8(head).is_ok() && !head.iter().any(|byte| *byte < 9)
}

fn collect(entries: &[Entry]) -> Parsed {
    let mut parsed = Parsed::default();
    for entry in entries {
        let label = entry.label.as_str();
        let (service, account) = match entry.issuer.as_ref().map(Text::as_str) {
            Some(issuer) => (issuer, label),
            None => match label.split_once(" - ") {
                Some((issuer, account)) => (issuer.trim(), account.trim()),
                None => ("", label),
            },
        };
        let group = entry
            .tags
            .as_ref()
            .and_then(|tags| tags.first())
            .map(Text::as_str)
            .filter(|name| !name.is_empty())
            .map(ToOwned::to_owned);
        if let Some(name) = &group
            && !parsed.group_order.contains(name)
        {
            parsed.group_order.push(name.clone());
        }
        FoundCode {
            service,
            account,
            group,
            kind: entry.kind.as_str(),
            secret: entry.secret.as_str(),
            algorithm: entry.algorithm.as_str(),
            digits: entry.digits.as_str(),
            period: entry.period.as_str(),
            counter: entry.counter.as_str(),
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    parsed
}
