//! The export of Raivo: a zip, locked with a password (WinZip AES), that holds `raivo-otp-export.json` and the same
//! as a web page. The JSON file on its own is fine too: a list of codes in which every value is text.

use std::io::Cursor;

use beebeeb_core::archives::{
    ArchivePassword, ArchivePlatform, ArchiveRefusal, ArchiveSession, EntryCipher, EntryKind, PieceStep,
    ReadSeekSource, SessionStep,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::aegis::{FoundCode, Text, contains, from_json, json_start, mentions};
use super::{MAX_FILE_BYTES, Parsed};
use crate::OtpError;

const ZIP_START: &[u8] = b"PK\x03\x04";
const JSON_NAME: &str = "raivo-otp-export.json";

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    issuer: Text,
    account: Text,
    secret: Text,
    algorithm: Text,
    digits: Text,
    kind: Text,
    timer: Text,
    counter: Text,
    pinned: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    if bytes.starts_with(ZIP_START) {
        // The names in a zip are readable, also when the files are locked.
        return contains(bytes, JSON_NAME.as_bytes());
    }
    json_start(bytes).starts_with(b"[")
        && ["issuer", "secret", "kind", "timer"]
            .iter()
            .all(|name| mentions(bytes, name))
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let entries: Vec<Entry> = if bytes.starts_with(ZIP_START) {
        from_json(&unzip(bytes, password)?)?
    } else {
        from_json(bytes)?
    };
    let mut parsed = Parsed::default();
    for entry in &entries {
        FoundCode {
            service: entry.issuer.as_str(),
            account: entry.account.as_str(),
            favorite: entry.pinned.is_true(),
            kind: entry.kind.as_str(),
            secret: entry.secret.as_str(),
            algorithm: entry.algorithm.as_str(),
            digits: entry.digits.as_str(),
            period: entry.timer.as_str(),
            counter: entry.counter.as_str(),
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    Ok(parsed)
}

/// The JSON file out of the zip, in memory only.
fn unzip(bytes: &[u8], password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let source = ReadSeekSource::new(Cursor::new(bytes))?;
    let mut session = ArchiveSession::open(source, ArchivePlatform::Native);
    match session.step() {
        SessionStep::Listed => {}
        SessionStep::Refused(ArchiveRefusal::TooMany | ArchiveRefusal::Bomb) => return Err(OtpError::TooLarge),
        SessionStep::Refused(_) | SessionStep::NeedBytes(_) | SessionStep::Io(_) => return Err(OtpError::Damaged),
    }
    let (index, cipher, size) = session
        .listing()
        .into_iter()
        .flat_map(|listing| &listing.entries)
        .find(|entry| {
            let name = entry.display_path.rsplit(['/', '\\']).next().unwrap_or_default();
            entry.kind == EntryKind::File && entry.skip.is_none() && name.eq_ignore_ascii_case(JSON_NAME)
        })
        .map(|entry| (entry.index, entry.cipher, entry.size))
        .ok_or(OtpError::Damaged)?;
    let size = usize::try_from(size)
        .ok()
        .filter(|size| *size <= MAX_FILE_BYTES)
        .ok_or(OtpError::TooLarge)?;
    let password = match password {
        Some(password) if cipher.is_encrypted() => Some(ArchivePassword::new(password.to_owned())),
        None if cipher.is_encrypted() => return Err(OtpError::NeedsPassword),
        _ => None,
    };

    // The full size up front: a vector that grows leaves copies of the keys behind.
    let mut text: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(size));
    let mut reader = session
        .entry_reader(index, password.as_ref())
        .map_err(|_| OtpError::Damaged)?;
    loop {
        match reader.next_piece() {
            PieceStep::Data(piece) => {
                let piece = Zeroizing::new(piece);
                if text.len().saturating_add(piece.len()) > size {
                    return Err(OtpError::Damaged);
                }
                text.extend_from_slice(&piece);
            }
            PieceStep::Verified => return Ok(text),
            PieceStep::WrongPassword => return Err(OtpError::WrongPassword),
            // The old zip cipher lets one wrong password in 256 through; the checksum then finds it.
            PieceStep::Corrupt if cipher == EntryCipher::ZipCrypto => return Err(OtpError::WrongPassword),
            PieceStep::Corrupt | PieceStep::Skipped(_) | PieceStep::NeedBytes(_) | PieceStep::Io(_) => {
                return Err(OtpError::Damaged);
            }
        }
    }
}
