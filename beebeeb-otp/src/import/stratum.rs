//! The export of Stratum (`.stratum`), plain JSON or locked.
//!
//! The plain form is a JSON object whose fields start with a capital: the codes in `Authenticators`, the groups in
//! `Categories` and which code is in which group in `AuthenticatorCategories`. A locked file starts with the 16 bytes
//! `AUTHENTICATORPRO`, then a salt of 16 and a nonce of 12 bytes, the sealed JSON and a tag of 16 bytes. The key is
//! Argon2id of the password, 64 MiB, 3 passes and 4 lanes; the cipher AES-256-GCM.
//!
//! The older locked file starts with the 16 bytes `AuthenticatorPro`, then a salt of 20 and an IV of 16 bytes and the
//! sealed JSON. The key is PBKDF2 with SHA-1 of the password, 64,000 rounds; the cipher AES-256-CBC with PKCS#7. It has
//! no check of its own: what does not open, or opens to something else than JSON, is `WrongPassword`.

use std::collections::HashMap;

use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha1::Sha1;
use zeroize::Zeroizing;

use super::Parsed;
use super::aegis::{FoundCode, Text, argon2id, from_json, json_start, mentions, open_gcm};
use super::cbc::open_cbc;
use crate::OtpError;
use crate::item::clean_line;

const HEADER: &[u8; 16] = b"AUTHENTICATORPRO";
const OLD_HEADER: &[u8; 16] = b"AuthenticatorPro";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const KEY_KIB: u32 = 65_536;
const KEY_ROUNDS: u32 = 3;
const KEY_LANES: u32 = 4;
const OLD_SALT_BYTES: usize = 20;
const OLD_IV_BYTES: usize = 16;
const OLD_ROUNDS: u32 = 64_000;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Backup {
    #[serde(rename = "Authenticators")]
    authenticators: Option<Vec<Authenticator>>,
    #[serde(rename = "Categories")]
    categories: Option<Vec<Category>>,
    #[serde(rename = "AuthenticatorCategories")]
    authenticator_categories: Option<Vec<AuthenticatorCategory>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Authenticator {
    #[serde(rename = "Type")]
    kind: Text,
    #[serde(rename = "Issuer")]
    issuer: Text,
    #[serde(rename = "Username")]
    username: Text,
    #[serde(rename = "Secret")]
    secret: Text,
    #[serde(rename = "Algorithm")]
    algorithm: Text,
    #[serde(rename = "Digits")]
    digits: Text,
    #[serde(rename = "Period")]
    period: Text,
    #[serde(rename = "Counter")]
    counter: Text,
    #[serde(rename = "Ranking")]
    ranking: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Category {
    #[serde(rename = "Id")]
    id: Text,
    #[serde(rename = "Name")]
    name: Text,
    #[serde(rename = "Ranking")]
    ranking: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct AuthenticatorCategory {
    #[serde(rename = "CategoryId")]
    category_id: Text,
    #[serde(rename = "AuthenticatorSecret")]
    authenticator_secret: Text,
}

pub(super) fn sniff(bytes: &[u8]) -> bool {
    bytes.starts_with(HEADER)
        || bytes.starts_with(OLD_HEADER)
        || (json_start(bytes).starts_with(b"{") && mentions(bytes, "Authenticators"))
}

pub(super) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let backup: Backup = if bytes.starts_with(OLD_HEADER) {
        read_old(&bytes[OLD_HEADER.len()..], password)?
    } else if bytes.starts_with(HEADER) {
        let opened = unlock(&bytes[HEADER.len()..], password)?;
        from_json(&opened)?
    } else {
        from_json(bytes)?
    };
    collect(backup)
}

fn unlock(rest: &[u8], password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    if rest.len() < SALT_BYTES + NONCE_BYTES + TAG_BYTES {
        return Err(OtpError::Damaged);
    }
    let (salt, rest) = rest.split_at(SALT_BYTES);
    let (nonce, rest) = rest.split_at(NONCE_BYTES);
    let (sealed, tag) = rest.split_at(rest.len() - TAG_BYTES);
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let key = argon2id(password.as_bytes(), salt, KEY_KIB, KEY_ROUNDS, KEY_LANES)?;
    open_gcm(key.as_slice(), nonce, sealed.to_vec(), tag)
}

/// The older locked file. What does not even start as a backup after opening was opened with a wrong password; one that
/// starts well and goes wrong later is damaged.
fn read_old(rest: &[u8], password: Option<&str>) -> Result<Backup, OtpError> {
    if rest.len() <= OLD_SALT_BYTES + OLD_IV_BYTES {
        return Err(OtpError::Damaged);
    }
    let (salt, rest) = rest.split_at(OLD_SALT_BYTES);
    let (iv, sealed) = rest.split_at(OLD_IV_BYTES);
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, OLD_ROUNDS, key.as_mut_slice());
    let opened = open_cbc(&key, iv, sealed.to_vec())?;
    from_json(&opened).map_err(|error| match error {
        OtpError::Damaged | OtpError::TooLarge if !opened.starts_with(b"{\"") => OtpError::WrongPassword,
        error => error,
    })
}

fn collect(backup: Backup) -> Result<Parsed, OtpError> {
    let mut parsed = Parsed::default();
    let mut categories = backup.categories.unwrap_or_default();
    categories.sort_by_cached_key(|category| ranking(&category.ranking));
    // The place of each category in the order of the person, with its name. Cleaned before it is copied into every code
    // of the category: a made-up file can have a name of megabytes.
    let mut names: HashMap<&str, (usize, String)> = HashMap::new();
    for (place, category) in categories.iter().enumerate() {
        let name = clean_line(category.name.as_str());
        if name.is_empty() {
            continue;
        }
        parsed.group_order.push(name.clone());
        names.entry(category.id.as_str()).or_insert((place, name));
    }
    let mut links = backup.authenticator_categories.unwrap_or_default();
    // The ranking of a link is the place of the code inside that category; here the order of the categories counts.
    links.sort_by_cached_key(|link| names.get(link.category_id.as_str()).map(|(place, _)| *place));
    // The group of a code is the first category, in that order, that names its secret.
    let mut group_of: HashMap<&str, &str> = HashMap::new();
    for link in &links {
        if let Some((_, name)) = names.get(link.category_id.as_str()) {
            group_of.entry(link.authenticator_secret.as_str()).or_insert(name.as_str());
        }
    }
    let mut authenticators = backup.authenticators.ok_or(OtpError::Damaged)?;
    authenticators.sort_by_cached_key(|authenticator| ranking(&authenticator.ranking));
    for authenticator in &authenticators {
        let kind = kind_of(&authenticator.kind);
        FoundCode {
            service: authenticator.issuer.as_str(),
            account: authenticator.username.as_str(),
            group: group_of
                .get(authenticator.secret.as_str())
                .map(|name| (*name).to_owned()),
            kind: kind.as_str(),
            secret: authenticator.secret.as_str(),
            algorithm: algorithm_of(&authenticator.algorithm),
            digits: authenticator.digits.as_str(),
            period: authenticator.period.as_str(),
            counter: authenticator.counter.as_str(),
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    Ok(parsed)
}

fn ranking(ranking: &Text) -> i64 {
    ranking.number::<i64>().unwrap_or(i64::MAX)
}

/// The kind of code; one we do not have keeps its name, so that it lands in the skipped list with its reason.
fn kind_of(kind: &Text) -> String {
    match kind.as_str() {
        "" | "2" => "totp",
        "1" => "hotp",
        "3" => "motp",
        "4" => "steam",
        "5" => "yandex",
        other => other,
    }
    .to_owned()
}

fn algorithm_of(algorithm: &Text) -> &str {
    match algorithm.as_str() {
        "0" => "SHA1",
        "1" => "SHA256",
        "2" => "SHA512",
        "" => "",
        other => other,
    }
}
