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
use crate::item::clean_line;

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
    let parts: Vec<&str> = sealed.splitn(4, ':').collect();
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
    // Cleaned before they are copied into every code of their group: a made-up file can have a name of megabytes.
    let names: Vec<String> = groups.iter().map(|group| clean_line(group.name.as_str())).collect();
    // The place of each group, from 1, with its name.
    let mut places: HashMap<String, (usize, &str)> = HashMap::new();
    for (index, (group, name)) in groups.iter().zip(&names).enumerate() {
        parsed.group_order.push(name.clone());
        places
            .entry(group.id.as_str().to_ascii_lowercase())
            .or_insert((index + 1, name.as_str()));
    }
    let place_of = |service: &Service| places.get(&service.group_id.as_str().to_ascii_lowercase()).copied();
    // As 2FAS shows them: first the codes without a group, then group by group, because on the iPhone the positions
    // start again in every group. One without a position goes last in its group; equal ones keep the order of the file.
    services.sort_by_cached_key(|service| {
        let position = service
            .order
            .as_ref()
            .and_then(|order| order.position.number::<i64>())
            .unwrap_or(i64::MAX);
        (place_of(service).map_or(0, |(place, _)| place), position)
    });
    for service in &services {
        let no_otp = Otp::default();
        let otp = service.otp.as_ref().unwrap_or(&no_otp);
        // The person can change the name; the issuer stays what the link said.
        let (name, issuer) = match service.name.as_str() {
            "" => (otp.issuer.as_str(), ""),
            name => (name, otp.issuer.as_str()),
        };
        // The label is that of the link, "Issuer:account", or the account alone.
        let label = otp.label.as_str();
        let account = match otp.account.as_str() {
            "" => label.split_once(':').map_or(label, |(_, account)| account),
            account => account,
        };
        FoundCode {
            service: name,
            issuer,
            account,
            group: place_of(service).map(|(_, name)| name.to_owned()),
            // The first versions had time-based codes only and did not write a kind.
            kind: match otp.token_type.as_str() {
                "" => "totp",
                kind => kind,
            },
            secret: service.secret.as_str(),
            algorithm: otp.algorithm.as_str(),
            digits: otp.digits.as_str(),
            period: otp.period.as_str(),
            // 2FAS on Android writes no counter for a code that never got one, and shows the code of counter 1.
            counter: match otp.counter.as_str() {
                "" => "1",
                counter => counter,
            },
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    parsed
}
