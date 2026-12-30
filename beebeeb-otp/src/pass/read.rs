//! What the server answers, and what is read out of an item of Pass: whether it has a time-based code, and its names.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::FileKey;
use beebeeb_records::Answer;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Deserializer};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::run::{OtpPassOutcome, trouble};
use super::{PassCode, sealed};
use crate::OtpNewCode;
use crate::item::{OtpKind, OtpOptions, clean_line};

/// The name of a code whose item and link both have none.
const NO_NAME: &str = "Pass";

#[derive(Deserialize)]
pub(super) struct VaultList {
    pub vaults: Vec<VaultRow>,
}

#[derive(Deserialize)]
pub(super) struct VaultRow {
    pub id: String,
    pub wrapped_key: String,
}

#[derive(Deserialize)]
pub(super) struct ItemPage {
    pub items: Vec<ItemRow>,
    pub revision: i64,
}

#[derive(Deserialize)]
pub(super) struct ItemRow {
    id: String,
    #[serde(default)]
    deleted: bool,
    ciphertext: Option<String>,
}

/// What is read out of an item; the rest is skipped. No `Debug`: a field can be a password.
#[derive(Deserialize)]
struct Item {
    #[serde(deserialize_with = "wiped")]
    title: Zeroizing<String>,
    #[serde(default, deserialize_with = "wiped_if_any")]
    totp: Option<Zeroizing<String>>,
    trashed: Option<IgnoredAny>,
    archived: Option<IgnoredAny>,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    #[serde(deserialize_with = "wiped")]
    name: Zeroizing<String>,
    #[serde(deserialize_with = "wiped")]
    value: Zeroizing<String>,
}

fn wiped<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn wiped_if_any<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.map(Zeroizing::new))
}

/// What one row of an answer says about a code.
pub(super) enum Found {
    /// Deleted, in the Trash or the archive, or without a code this app can make.
    NoCode,
    Code(Box<PassCode>),
    /// It cannot be opened: what was known stays.
    Closed,
}

/// Reads one row. What was opened is wiped before this returns, so before the next one is opened.
pub(super) fn find(key: &FileKey, vault: Uuid, row: &ItemRow) -> Result<(String, Found), OtpPassOutcome> {
    let item = read_id(&row.id)?;
    let found = if row.deleted {
        Found::NoCode
    } else {
        // The text of an error of serde can hold what it read, so it stops here.
        let read = row
            .ciphertext
            .as_deref()
            .and_then(|sealed| BASE64.decode(sealed).ok())
            .and_then(|sealed| sealed::open_item(key, vault, item, &sealed))
            .and_then(|json| serde_json::from_slice::<Item>(&json).ok());
        match read {
            Some(read) => code_of(&read, vault, item).map_or(Found::NoCode, |code| Found::Code(Box::new(code))),
            None => Found::Closed,
        }
    };
    Ok((item.to_string(), found))
}

fn code_of(item: &Item, vault_id: Uuid, item_id: Uuid) -> Option<PassCode> {
    if item.trashed.is_some() || item.archived.is_some() {
        return None;
    }
    let code = OtpNewCode::from_key(item.totp.as_deref()?, OtpOptions::default()).ok()?;
    if !matches!(code.options().kind, OtpKind::Totp { .. }) {
        return None;
    }
    let of_link = code.details();
    let service = [item.title.as_str(), &of_link.service, NO_NAME]
        .into_iter()
        .map(clean_line)
        .find(|name| !name.is_empty())?;
    let account = field(item, "username")
        .or_else(|| field(item, "email"))
        .unwrap_or_else(|| clean_line(&of_link.account));
    Some(PassCode {
        vault_id: vault_id.to_string(),
        item_id: item_id.to_string(),
        service,
        account,
        secret: code.secret().clone(),
        options: code.options(),
    })
}

/// The first field with this name that is filled in.
fn field(item: &Item, name: &str) -> Option<String> {
    item.fields
        .iter()
        .filter(|field| field.name.trim().eq_ignore_ascii_case(name))
        .map(|field| clean_line(&field.value))
        .find(|value| !value.is_empty())
}

pub(super) fn read<T: DeserializeOwned>(answer: &Answer) -> Result<T, OtpPassOutcome> {
    match answer.status {
        200 => serde_json::from_str(&answer.body_json).map_err(|_| trouble("answer")),
        401 => Err(OtpPassOutcome::SignedOut),
        429 => Err(trouble("busy")),
        500..=599 => Err(trouble("server")),
        _ => Err(trouble("refused")),
    }
}

/// An id is written back by us, never pasted from an answer.
pub(super) fn read_id(text: &str) -> Result<Uuid, OtpPassOutcome> {
    Uuid::try_parse(text).map_err(|_| trouble("answer"))
}
