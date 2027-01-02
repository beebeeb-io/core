//! The export of LastPass Authenticator: one JSON file, never locked, with the codes under `accounts` and the names of
//! their folders under `folders`. The codes of the password manager LastPass come as a CSV, read in `password_csv.rs`.

use std::collections::HashMap;

use serde::Deserialize;

use super::Parsed;
use super::aegis::{FoundCode, Text, from_json, json_start, mentions};
use crate::OtpError;
use crate::item::clean_line;

#[derive(Default, Deserialize)]
#[serde(default)]
struct File {
    accounts: Vec<Account>,
    folders: Option<Vec<Folder>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Account {
    issuer_name: Text,
    original_issuer_name: Text,
    user_name: Text,
    original_user_name: Text,
    secret: Text,
    time_step: Text,
    digits: Text,
    algorithm: Text,
    is_favorite: Text,
    folder_data: Option<FolderData>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct FolderData {
    folder_id: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Folder {
    id: Text,
    name: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"{")
        && ["accounts", "secret", "timeStep"]
            .iter()
            .all(|name| mentions(bytes, name))
        && (mentions(bytes, "issuerName") || mentions(bytes, "originalIssuerName"))
}

pub(crate) fn read(bytes: &[u8]) -> Result<Parsed, OtpError> {
    let file: File = from_json(bytes)?;
    let mut parsed = Parsed::default();
    let mut folders: HashMap<&str, String> = HashMap::new();
    for folder in file.folders.iter().flatten() {
        // Cleaned before it is copied into every code of the folder: a made-up file can have a name of megabytes.
        let name = clean_line(folder.name.as_str());
        parsed.group_order.push(name.clone());
        folders.entry(folder.id.as_str()).or_insert(name);
    }
    for account in &file.accounts {
        FoundCode {
            service: first_of(&account.issuer_name, &account.original_issuer_name),
            account: first_of(&account.user_name, &account.original_user_name),
            group: account
                .folder_data
                .as_ref()
                .and_then(|data| folders.get(data.folder_id.as_str()))
                .cloned(),
            favorite: account.is_favorite.is_true(),
            // The app has time codes only.
            kind: "totp",
            secret: account.secret.as_str(),
            algorithm: account.algorithm.as_str(),
            digits: account.digits.as_str(),
            period: account.time_step.as_str(),
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    Ok(parsed)
}

/// The name as the person has it now; the one from the QR code only when that is empty.
fn first_of<'a>(current: &'a Text, original: &'a Text) -> &'a str {
    if current.as_str().is_empty() {
        original.as_str()
    } else {
        current.as_str()
    }
}
