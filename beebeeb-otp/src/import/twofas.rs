//! The backup file of 2FAS (`.2fas` or `.json`), schema 4 and older, plain or encrypted.
//!
//! In an encrypted file `servicesEncrypted` takes the place of `services`: ciphertext with its tag, salt and nonce,
//! each in base64 with a colon between them. The key is PBKDF2-HMAC-SHA256 of the password, the cipher AES-256-GCM.
//! The groups are never encrypted.

use std::collections::HashMap;

use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::Parsed;
use super::aegis::{FoundCode, Text, check_version, from_base64, from_json, json_start, mentions, open_gcm};
use crate::OtpError;

const SCHEMA: u32 = 4;
const ROUNDS: u32 = 10_000;
const TAG_BYTES: usize = 16;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Backup {
    schema_version: Text,
    services: Option<Vec<Service>>,
    services_encrypted: Text,
    groups: Option<Vec<Group>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Service {
    name: Text,
    secret: Text,
    otp: Option<Otp>,
    order: Option<Order>,
    group_id: Text,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Otp {
    account: Text,
    label: Text,
    issuer: Text,
    digits: Text,
    period: Text,
    algorithm: Text,
    counter: Text,
    token_type: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Order {
    position: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Group {
    id: Text,
    name: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"{")
        && mentions(bytes, "schemaVersion")
        && (mentions(bytes, "services") || mentions(bytes, "servicesEncrypted"))
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let backup: Backup = from_json(bytes)?;
    check_version(&backup.schema_version, SCHEMA)?;
    let sealed = backup.services_encrypted.as_str();
    let services = if sealed.is_empty() {
        backup.services.ok_or(OtpError::Damaged)?
    } else {
        from_json(&unlock(sealed, password)?)?
    };
    Ok(collect(services, &backup.groups.unwrap_or_default()))
}

fn unlock(sealed: &str, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let parts: Vec<&str> = sealed.split(':').collect();
    let [text, salt, nonce] = parts[..] else {
        return Err(OtpError::Damaged);
    };
    let (mut text, salt, nonce) = (from_base64(text)?, from_base64(salt)?, from_base64(nonce)?);
    let tag_at = text.len().checked_sub(TAG_BYTES).ok_or(OtpError::Damaged)?;
    let tag = text.split_off(tag_at);
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ROUNDS, key.as_mut_slice());
    open_gcm(key.as_slice(), &nonce, text, &tag)
}

fn collect(mut services: Vec<Service>, groups: &[Group]) -> Parsed {
    let mut parsed = Parsed::default();
    let mut names = HashMap::new();
    for group in groups {
        parsed.group_order.push(group.name.as_str().to_owned());
        names.insert(group.id.as_str().to_ascii_lowercase(), group.name.as_str());
    }
    // One without a position goes last; the others keep the order of the file when the positions are equal.
    services.sort_by_key(|service| {
        service
            .order
            .as_ref()
            .and_then(|order| order.position.number::<i64>())
            .unwrap_or(i64::MAX)
    });
    for service in &services {
        let no_otp = Otp::default();
        let otp = service.otp.as_ref().unwrap_or(&no_otp);
        let (name, issuer) = (service.name.as_str(), otp.issuer.as_str());
        // The label is that of the link, "Issuer:account", or the account alone.
        let label = otp.label.as_str();
        let account = match otp.account.as_str() {
            "" => label.split_once(':').map_or(label, |(_, account)| account),
            account => account,
        };
        FoundCode {
            service: if name.is_empty() { issuer } else { name },
            account,
            group: names
                .get(&service.group_id.as_str().to_ascii_lowercase())
                .map(|name| (*name).to_owned()),
            // The first versions had time-based codes only and did not write a kind.
            kind: match otp.token_type.as_str() {
                "" => "totp",
                kind => kind,
            },
            secret: service.secret.as_str(),
            algorithm: otp.algorithm.as_str(),
            digits: otp.digits.as_str(),
            period: otp.period.as_str(),
            counter: otp.counter.as_str(),
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    parsed
}
