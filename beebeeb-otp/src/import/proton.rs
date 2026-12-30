//! The export of Proton Authenticator, plain or locked.
//!
//! Open: `{"version":1,"entries":[{"content":{"uri":"…","entry_type":"Totp","name":"…"},"note":null}]}`.
//! Locked: `{"version":1,"salt":"<base64>","content":"<base64>"}`. The key comes from Argon2id over the password;
//! `content` is a nonce, the sealed text of the same export and its tag, with AES-256-GCM.

use serde::Deserialize;
use zeroize::Zeroizing;

use super::aegis::{
    FoundCode, Text, argon2id, check_version, contains, from_base64, from_json, json_start, mentions, open_gcm_with,
};
use super::{Parsed, ParsedCode, Skipped};
use crate::{OtpError, uri};

const VERSION: u32 = 1;
const KIB: u32 = 19_456;
const ROUNDS: u32 = 2;
const LANES: u32 = 1;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// The associated data of the cipher.
const AAD: &[u8] = b"proton.authenticator.export.v1";
const STEAM_SCHEME: &str = "steam://";

#[derive(Default, Deserialize)]
#[serde(default)]
struct Export {
    version: Text,
    entries: Option<Vec<Entry>>,
    salt: Text,
    content: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    content: Option<EntryContent>,
    note: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct EntryContent {
    uri: Text,
    entry_type: Text,
    name: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    let start = json_start(bytes);
    if !start.starts_with(b"{") {
        return false;
    }
    // Aegis, 2FAS and our own backup file also have a version and a list.
    if (contains_all(bytes, &[b"\"header\"", b"\"db\""]))
        || mentions(bytes, "services")
        || contains(bytes, b"beebeeb-2fa-backup")
    {
        return false;
    }
    let Ok(export) = from_json::<Export>(bytes) else {
        // Cut off or torn: the names of its fields still say which export it was, so that it can be called damaged.
        return mentions(bytes, "version")
            && mentions(bytes, "content")
            && (mentions(bytes, "salt") || (mentions(bytes, "entries") && mentions(bytes, "entry_type")));
    };
    if export.version.as_str().is_empty() {
        return false;
    }
    let open = export
        .entries
        .is_some_and(|entries| entries.first().is_none_or(|entry| entry.content.is_some()));
    let locked = !export.salt.as_str().is_empty() && !export.content.as_str().is_empty();
    open || locked
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let export: Export = from_json(bytes)?;
    check_version(&export.version, VERSION)?;
    let entries = if export.salt.as_str().is_empty() && export.content.as_str().is_empty() {
        export.entries.ok_or(OtpError::Damaged)?
    } else {
        let opened = unlock(&export, password)?;
        let inside: Export = from_json(&opened)?;
        check_version(&inside.version, VERSION)?;
        inside.entries.ok_or(OtpError::Damaged)?
    };
    let mut parsed = Parsed::default();
    for entry in &entries {
        add_entry(entry, &mut parsed);
    }
    Ok(parsed)
}

fn unlock(export: &Export, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let salt = from_base64(export.salt.as_str())?;
    let mut sealed = from_base64(export.content.as_str())?;
    if sealed.len() < NONCE_BYTES + TAG_BYTES {
        return Err(OtpError::Damaged);
    }
    let tag_at = sealed.len() - TAG_BYTES;
    let tag = sealed.split_off(tag_at);
    let nonce: Vec<u8> = sealed.drain(..NONCE_BYTES).collect();
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let key = argon2id(password.as_bytes(), &salt, KIB, ROUNDS, LANES)?;
    open_gcm_with(key.as_slice(), &nonce, AAD, sealed, &tag)
}

fn add_entry(entry: &Entry, parsed: &mut Parsed) {
    let no_content = EntryContent::default();
    let content = entry.content.as_ref().unwrap_or(&no_content);
    let link = content.uri.as_str();
    let name = content.name.as_str();
    let note = entry.note.as_str();
    if content.entry_type.as_str().eq_ignore_ascii_case("steam") || starts_with_steam(link) {
        FoundCode {
            service: "Steam",
            account: name,
            note,
            kind: "steam",
            secret: strip_steam(link),
            ..FoundCode::default()
        }
        .add_to(parsed);
        return;
    }
    match uri::read(link) {
        Ok(link) => {
            // Proton gives a code without an account the name of its issuer.
            let is_issuer = link.account.is_empty() && name.eq_ignore_ascii_case(&link.service);
            let account = if name.is_empty() || is_issuer {
                link.account
            } else {
                name.to_owned()
            };
            parsed.codes.push(ParsedCode {
                service: link.service,
                account,
                note: note.to_owned(),
                options: link.options,
                secret: link.secret,
                ..ParsedCode::default()
            });
        }
        Err(failure) => {
            let skipped_name = if name.is_empty() { failure.name.as_str() } else { name };
            parsed
                .skipped
                .push(Skipped::new(skipped_name, failure.fault.skip_reason()));
        }
    }
}

fn starts_with_steam(link: &str) -> bool {
    link.get(..STEAM_SCHEME.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(STEAM_SCHEME))
}

/// The key of a `steam://` link; empty when the link has no such start. As in a Bitwarden export, the key ends where
/// a path, a query or a fragment of the link begins.
fn strip_steam(link: &str) -> &str {
    if starts_with_steam(link) {
        link[STEAM_SCHEME.len()..]
            .trim()
            .split(|c| matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("")
    } else {
        ""
    }
}

fn contains_all(bytes: &[u8], parts: &[&[u8]]) -> bool {
    parts.iter().all(|part| bytes.windows(part.len()).any(|window| window == *part))
}
