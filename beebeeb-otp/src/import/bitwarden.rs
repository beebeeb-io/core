//! The export of Bitwarden: its vault as JSON or CSV.
//!
//! In the JSON the codes are items whose `login.totp` holds an `otpauth://` link, a key in base32 or a `steam://`
//! key; the item's `name` and `login.username` are the service and the account, and `folders` give the groups. An
//! item without `login.totp` is a password and is passed over.
//!
//! An export with a password on it says `"encrypted": true` and `"passwordProtected": true`. The key is PBKDF2 with
//! SHA-256 of the password and the text of `salt`, or Argon2id with the SHA-256 of that text; HKDF makes two keys of it,
//! for AES-256-CBC and for HMAC-SHA256. Two texts are sealed with them: a short one that only tells whether the password
//! is right, and in `data` the JSON as above. An export that is encrypted without a password is bound to the account it
//! came from, and nothing else can open it: `NotRecognized`.
//!
//! The CSV is read in `bitwarden_csv.rs`.

use std::collections::HashMap;

use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::aegis::{FoundCode, Text, argon2id, from_base64, from_json, json_start, mentions};
use super::bitwarden_csv::{read_csv, sniff_csv};
use super::cbc::open_cbc_checked;
use super::{Parsed, ParsedCode, SkipReason, Skipped};
use crate::OtpError;
use crate::item::{MAX_RECORDS, clean_line};
use crate::uri;

pub(super) const STEAM_SCHEME: &str = "steam://";
/// A bare key in base32 is a time-based code with SHA-1, six digits and thirty seconds.
const KEY_ALGORITHM: &str = "SHA1";
const KEY_DIGITS: &str = "6";
const KEY_PERIOD: &str = "30";
/// `kdfType` of an export with a password on it.
const KDF_PBKDF2: u32 = 0;
const KDF_ARGON2ID: u32 = 1;
/// AES-256-CBC with HMAC-SHA256: the number in front of a sealed text.
const SEALED_KIND: &str = "2";
/// More than Bitwarden lets anybody set, and low enough that a made-up file cannot keep a phone busy for long.
const MAX_PBKDF2_ROUNDS: u32 = 10_000_000;
const MAX_ARGON2_ROUNDS: u32 = 20;
const MAX_ARGON2_LANES: u32 = 16;
/// The most that Bitwarden lets anybody set. A phone that says what it has can refuse less.
const MAX_ARGON2_MIB: u32 = 1024;
const MAX_SALT_BYTES: usize = 1024;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Envelope {
    encrypted: Text,
}

/// An export with a password on it.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Locked {
    encrypted: Text,
    password_protected: Text,
    salt: Text,
    kdf_type: Text,
    kdf_iterations: Text,
    kdf_memory: Text,
    kdf_parallelism: Text,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    key_check: Text,
    data: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Backup {
    folders: Option<Vec<Folder>>,
    items: Option<Vec<Item>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Folder {
    id: Text,
    name: Text,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Item {
    name: Text,
    favorite: Text,
    folder_id: Text,
    deleted_date: Text,
    login: Option<Login>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Login {
    username: Text,
    totp: Text,
}

pub(super) fn sniff(bytes: &[u8]) -> bool {
    is_json(bytes) || sniff_csv(bytes)
}

pub(super) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    if !is_json(bytes) {
        return read_csv(bytes);
    }
    if mentions(bytes, "passwordProtected") {
        let locked: Locked = from_json(bytes)?;
        if locked.encrypted.is_true() && locked.password_protected.is_true() {
            return read_json(&unlock(&locked, password)?);
        }
    }
    read_json(bytes)
}

/// JSON with `encrypted`, and with `items` or the flag of a password. Also when the last part of it is cut off.
fn is_json(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"{")
        && mentions(bytes, "encrypted")
        && (mentions(bytes, "items") || mentions(bytes, "passwordProtected"))
}

/// The JSON inside an export with a password on it. What can be seen to be wrong without a password is said first.
fn unlock(locked: &Locked, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let kdf = Kdf::read(locked)?;
    let key_check = Sealed::read(locked.key_check.as_str())?;
    let data = Sealed::read(locked.data.as_str())?;
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let key = kdf.key(password.as_bytes(), locked.salt.as_str().as_bytes())?;
    let stretched = Hkdf::<Sha256>::from_prk(key.as_slice()).map_err(|_| OtpError::Damaged)?;
    let (mut open_key, mut mac_key) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    for (name, half) in [("enc", &mut open_key), ("mac", &mut mac_key)] {
        stretched
            .expand(name.as_bytes(), half.as_mut_slice())
            .map_err(|_| OtpError::Damaged)?;
    }
    key_check.open(&open_key, &mac_key)?;
    // The password is right by now, so what does not open is damaged.
    data.open(&open_key, &mac_key).map_err(|_| OtpError::Damaged)
}

/// How the key is made of the password, with numbers that a phone can count to.
enum Kdf {
    Pbkdf2 { rounds: u32 },
    Argon2id { kib: u32, rounds: u32, lanes: u32 },
}

impl Kdf {
    fn read(locked: &Locked) -> Result<Self, OtpError> {
        let within = |number: &Text, most: u32| {
            number
                .number::<u32>()
                .filter(|number| (1..=most).contains(number))
                .ok_or(OtpError::Damaged)
        };
        if !(1..=MAX_SALT_BYTES).contains(&locked.salt.as_str().len()) {
            return Err(OtpError::Damaged);
        }
        match locked.kdf_type.number() {
            Some(KDF_PBKDF2) => Ok(Self::Pbkdf2 {
                rounds: within(&locked.kdf_iterations, MAX_PBKDF2_ROUNDS)?,
            }),
            Some(KDF_ARGON2ID) => Ok(Self::Argon2id {
                kib: within(&locked.kdf_memory, MAX_ARGON2_MIB)? * 1024,
                rounds: within(&locked.kdf_iterations, MAX_ARGON2_ROUNDS)?,
                lanes: within(&locked.kdf_parallelism, MAX_ARGON2_LANES)?,
            }),
            _ => Err(OtpError::Damaged),
        }
    }

    /// The salt is the text as it stands in the file, not the bytes that its base64 stands for.
    fn key(&self, password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, OtpError> {
        match *self {
            Self::Pbkdf2 { rounds } => {
                let mut key = Zeroizing::new([0u8; 32]);
                pbkdf2_hmac::<Sha256>(password, salt, rounds, key.as_mut_slice());
                Ok(key)
            }
            Self::Argon2id { kib, rounds, lanes } => argon2id(password, &Sha256::digest(salt), kib, rounds, lanes),
        }
    }
}

/// A sealed text, `2.<iv>|<sealed>|<mac>` with the three parts in base64.
struct Sealed {
    iv: Vec<u8>,
    sealed: Vec<u8>,
    mac: Vec<u8>,
}

impl Sealed {
    fn read(text: &str) -> Result<Self, OtpError> {
        let (kind, parts) = text.split_once('.').ok_or(OtpError::Damaged)?;
        let parts: Vec<&str> = parts.splitn(4, '|').collect();
        let [iv, sealed, mac] = parts[..] else {
            return Err(OtpError::Damaged);
        };
        if kind != SEALED_KIND {
            return Err(OtpError::Damaged);
        }
        Ok(Self {
            iv: from_base64(iv)?,
            sealed: from_base64(sealed)?,
            mac: from_base64(mac)?,
        })
    }

    fn open(self, key: &[u8; 32], mac_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        open_cbc_checked(key, mac_key, &self.iv, self.sealed, &self.mac)
    }
}

fn read_json(bytes: &[u8]) -> Result<Parsed, OtpError> {
    // The flag is read on its own first, so an encrypted file of any shape is answered the same way.
    let envelope: Envelope = from_json(bytes)?;
    if envelope.encrypted.is_true() {
        return Err(OtpError::NotRecognized);
    }
    let backup: Backup = from_json(bytes)?;
    let folders = backup.folders.unwrap_or_default();
    let mut parsed = Parsed::default();
    let mut names: HashMap<&str, String> = HashMap::new();
    for folder in &folders {
        // Cleaned before it is copied into every code of the folder: a made-up file can have a name of megabytes.
        let name = clean_line(folder.name.as_str());
        if name.is_empty() {
            continue;
        }
        parsed.group_order.push(name.clone());
        names.entry(folder.id.as_str()).or_insert(name);
    }
    // "items" only deeper in the file: the export of another app, Proton Pass for example.
    let items = backup.items.ok_or(OtpError::NotRecognized)?;
    for item in &items {
        let Some(login) = item.login.as_ref() else {
            continue;
        };
        let totp = login.totp.as_str();
        if totp.is_empty() {
            continue;
        }
        let service = item.name.as_str();
        let account = login.username.as_str();
        if !item.deleted_date.as_str().is_empty() {
            let name = if service.is_empty() { account } else { service };
            skip(&mut parsed, name, SkipReason::DeletedThere)?;
            continue;
        }
        let group = names.get(item.folder_id.as_str()).cloned();
        let entry = Entry {
            service,
            account,
            favorite: item.favorite.is_true(),
            group,
        };
        add_totp(&mut parsed, entry, totp)?;
    }
    Ok(parsed)
}

/// One item of the export, as it is used to add its code.
pub(super) struct Entry<'a> {
    pub(super) service: &'a str,
    pub(super) account: &'a str,
    pub(super) favorite: bool,
    pub(super) group: Option<String>,
}

pub(super) fn skip(parsed: &mut Parsed, name: &str, reason: SkipReason) -> Result<(), OtpError> {
    if parsed.codes.len() + parsed.skipped.len() >= MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    parsed.skipped.push(Skipped::new(name, reason));
    Ok(())
}

/// Adds the code of `totp`: an `otpauth://` link, a `steam://` key or a bare key in base32.
pub(super) fn add_totp(parsed: &mut Parsed, entry: Entry<'_>, totp: &str) -> Result<(), OtpError> {
    if parsed.codes.len() + parsed.skipped.len() >= MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    if uri::is_link(totp) {
        match uri::read(totp) {
            // The names are the item's. Bitwarden Authenticator on Android writes no username: there the account is only
            // in the link.
            Ok(link) => {
                let service = if entry.service.trim().is_empty() {
                    link.service
                } else {
                    entry.service.to_owned()
                };
                let account = if !entry.account.trim().is_empty() {
                    entry.account.to_owned()
                } else {
                    account_in_link(link.account, service.trim())
                };
                parsed.codes.push(ParsedCode {
                    service,
                    account,
                    group: entry.group.clone(),
                    favorite: entry.favorite,
                    options: link.options,
                    secret: link.secret,
                    ..ParsedCode::default()
                });
            }
            Err(failure) => {
                let name = [entry.service, entry.account]
                    .into_iter()
                    .find(|name| !name.trim().is_empty())
                    .unwrap_or(failure.name.as_str());
                parsed
                    .skipped
                    .push(Skipped::new(name, failure.fault.skip_reason()));
            }
        }
        return Ok(());
    }
    if let Some(key) = strip_prefix_ignore_case(totp, STEAM_SCHEME) {
        let key = key
            .trim()
            .split(|c| matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("");
        return add_found(parsed, entry, "steam", key, "", "", "");
    }
    add_found(parsed, entry, "totp", totp, KEY_ALGORITHM, KEY_DIGITS, KEY_PERIOD)
}

/// Bitwarden Authenticator on Android writes the label of its link with the escapes of HTML, and the issuer without.
fn account_in_link(account: String, service: &str) -> String {
    let plain = account
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    if plain.eq_ignore_ascii_case(service) {
        return String::new();
    }
    if plain == account || service.is_empty() {
        return plain;
    }
    // With the escapes the label did not start with the issuer, so the issuer is still in front.
    let rest = plain
        .get(..service.len())
        .filter(|start| start.eq_ignore_ascii_case(service))
        .and_then(|_| plain.get(service.len()..)?.strip_prefix(':'))
        .map(|rest| rest.trim().to_owned());
    rest.unwrap_or(plain)
}

fn add_found(
    parsed: &mut Parsed,
    entry: Entry<'_>,
    kind: &str,
    secret: &str,
    algorithm: &str,
    digits: &str,
    period: &str,
) -> Result<(), OtpError> {
    FoundCode {
        service: entry.service,
        issuer: "",
        account: entry.account,
        group: entry.group,
        favorite: entry.favorite,
        kind,
        secret,
        algorithm,
        digits,
        period,
        ..FoundCode::default()
    }
    .add_to(parsed);
    Ok(())
}

pub(super) fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())
        .filter(|start| start.eq_ignore_ascii_case(prefix))
        .and_then(|_| text.get(prefix.len()..))
}
