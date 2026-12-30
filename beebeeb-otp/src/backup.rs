//! The encrypted backup file: all codes and groups, locked with a password the person chooses.
//!
//! The file is JSON, so that it survives mail and cloud drives and says what it is:
//!
//! ```json
//! {
//!   "format": "beebeeb-2fa-backup",
//!   "version": 1,
//!   "kdf": { "name": "argon2id", "memory_kib": 65536, "passes": 3, "lanes": 1, "salt": "<16 bytes, base64>" },
//!   "cipher": { "name": "xchacha20-poly1305", "nonce": "<24 bytes, base64>" },
//!   "sealed": "<base64>"
//! }
//! ```
//!
//! The key is Argon2id (version 0x13, 32 bytes) of the password in Unicode form NFC. Everything outside `sealed` is
//! authenticated by its values, not by its spelling: see `Header::associated_data`. What a reader of version 1 cannot
//! read, a new kind of code for example, needs a new version number.

use std::collections::{BTreeMap, HashMap};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::onboarding::{MIN_LENGTH_FLOOR, PasswordPolicy, evaluate_password};
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::OtpError;
use crate::import::{MAX_FILE_BYTES, OurParts, Parsed, ParsedCode, SkipReason, Skipped, phone_can_hold};
use crate::item::{Bytes, GroupBody, ItemBody, Record, VaultData, clean_line, to_json};
use crate::time::now_ms;
use crate::vault::OtpVault;

const FORMAT: &str = "beebeeb-2fa-backup";
const VERSION: u32 = 1;
const KDF_NAME: &str = "argon2id";
const CIPHER_NAME: &str = "xchacha20-poly1305";

const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;

/// How the content of every backup file starts; see `Content`.
const CONTENT_START: [u8; 10] = *b"{\"codes\":[";

const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
const LANES: u32 = 1;

// What a file may ask of the phone that reads it.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_PASSES: u32 = 10;
/// The same comma count as for the other JSON files.
const MAX_COMMAS: usize = 500_000;
const MAX_LANES: u32 = 4;

/// How far into a file the name of the format is looked for.
const SNIFF_BYTES: usize = 1024;

// ---- What the apps see ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpPasswordCheck {
    pub ok: bool,
    /// 0 for nothing typed yet, 1 for too short, 4 for strong.
    pub strength: u8,
    pub min_length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OtpBackupState {
    /// Also the time of a backup file that was restored here.
    pub last_saved_ms: Option<i64>,
    /// Codes that were changed or added since the last backup file; all of them when there is none.
    pub changed_since: u32,
    /// Codes outside the Trash.
    pub codes: u32,
}

/// The rule for a new backup password is the one for the password of an account.
pub fn check_backup_password(password: &str) -> OtpPasswordCheck {
    let evaluation = evaluate_password(&normalized(password), &PasswordPolicy::from_server(MIN_LENGTH_FLOOR));
    OtpPasswordCheck {
        ok: evaluation.meets_minimum,
        strength: if evaluation.length == 0 {
            0
        } else {
            evaluation.strength.level()
        },
        min_length: evaluation.min_length,
    }
}

impl OtpVault {
    /// The bytes of a new backup file. `NothingFound` when there are no codes to put in it, not even ones that
    /// only a newer version can read.
    pub fn make_backup(&self, password: &str) -> Result<Vec<u8>, OtpError> {
        if !check_backup_password(password).ok {
            return Err(OtpError::WeakPassword);
        }
        let header = Header::new();
        // The slow part comes first, so that the vault is not locked meanwhile.
        let key = header.derive_key(password)?;
        let content = self.with_data(|data| {
            let content = content_of(data)?;
            data.backup.pending = Some(held_now(data));
            Ok(content)
        })?;
        let file = header.seal(&key, &content)?;
        if file.len() > MAX_FILE_BYTES {
            // We would refuse to read it ourselves.
            return Err(OtpError::TooLarge);
        }
        Ok(file)
    }

    /// Call once the last file of `make_backup` is really written. `NotFound` when there is no such file.
    pub fn backup_saved(&self) -> Result<(), OtpError> {
        self.with_data(|data| {
            data.backup.holds = data.backup.pending.take().ok_or(OtpError::NotFound)?;
            data.backup.last_saved_ms = Some(now_ms());
            Ok(())
        })
    }

    pub fn backup_state(&self) -> OtpBackupState {
        self.look(state_of).unwrap_or_default()
    }
}

fn state_of(data: &VaultData) -> OtpBackupState {
    let mut state = OtpBackupState {
        last_saved_ms: data.backup.last_saved_ms,
        ..OtpBackupState::default()
    };
    for item in data.items.iter().filter(|item| !item.in_trash()) {
        state.codes = state.codes.saturating_add(1);
        if data.backup.holds.get(&item.id) != Some(&item.edits) {
            state.changed_since = state.changed_since.saturating_add(1);
        }
    }
    state
}

fn held_now(data: &VaultData) -> BTreeMap<String, u64> {
    data.items
        .iter()
        .filter(|item| !item.in_trash())
        .map(|item| (item.id.clone(), item.edits))
        .collect()
}

// ---- The content ----

/// What is sealed: codes and groups in the order of the list, without what only concerns this phone.
#[derive(Serialize, Deserialize)]
struct Content<I, G> {
    /// Always the first field, also when there are none: `Header::key_fits` knows a right password by it.
    codes: Vec<Entry<I>>,
    groups: Vec<Entry<G>>,
    /// Records of a newer version of the app that this one cannot read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    others: Vec<Other>,
    #[serde(default)]
    made_at_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct Entry<T> {
    id: String,
    body: T,
}

/// A record as the account has it.
#[derive(Serialize, Deserialize)]
struct Other {
    id: String,
    record: Bytes,
}

fn content_of(data: &VaultData) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let codes: Vec<Entry<&ItemBody>> = data
        .listed()
        .into_iter()
        .map(|item| Entry {
            id: item.id.clone(),
            body: &item.body,
        })
        .collect();
    let others: Vec<Other> = data
        .sync
        .others
        .iter()
        .filter(|other| other.gone_at_ms.is_none())
        .map(|other| Other {
            id: other.id.clone(),
            record: other.record.clone(),
        })
        .collect();
    if codes.is_empty() && others.is_empty() {
        return Err(OtpError::NothingFound);
    }
    let groups: Vec<Entry<&GroupBody>> = data
        .listed_groups()
        .into_iter()
        .map(|group| Entry {
            id: group.id.clone(),
            body: &group.body,
        })
        .collect();
    to_json(&Content {
        codes,
        groups,
        others,
        made_at_ms: now_ms(),
    })
}

fn parsed(content: Content<ItemBody, GroupBody>) -> Parsed {
    let Content {
        mut codes,
        mut groups,
        others,
        made_at_ms,
    } = content;
    // The app can have been updated since the file was made.
    let mut unread = Vec::new();
    let mut skipped = Vec::new();
    for Other { id, record } in others {
        match Record::read(&record) {
            // The Trash is not restored, and a person sees that something was left out.
            Record::Item(body) if body.trashed_at_ms.is_some() => {
                let name = if body.service.is_empty() { body.account.as_str() } else { body.service.as_str() };
                skipped.push(Skipped::new(name, SkipReason::DeletedThere));
            }
            Record::Item(body) => codes.push(Entry { id, body }),
            Record::Group(body) => groups.push(Entry { id, body }),
            Record::Other => unread.push((id, record)),
        }
    }
    // The kind of the record is written next to these fields, so it can never be one of them.
    for code in &mut codes {
        code.body.extra.0.remove("t");
    }
    for group in &mut groups {
        group.body.extra.0.remove("t");
    }
    // Cleaned before it is copied into every code of the group: a made-up file can have a name of megabytes.
    let names: HashMap<&str, String> = groups
        .iter()
        .map(|group| (group.id.as_str(), clean_line(&group.body.name)))
        .collect();
    let codes = codes
        .into_iter()
        .map(|Entry { id, body }| {
            let group = body.group_id.as_deref().and_then(|group_id| names.get(group_id));
            ParsedCode {
                group: group.cloned(),
                favorite: body.favorite,
                options: body.options,
                secret: Zeroizing::new(body.secret.bytes().to_vec()),
                trashed_at_ms: body.trashed_at_ms,
                service: body.service,
                issuer: String::new(),
                account: body.account,
                note: body.note,
                ours: Some(OurParts {
                    id,
                    issuer: body.issuer,
                    sites: body.sites,
                    created_at_ms: body.created_at_ms,
                    changed_at_ms: body.changed_at_ms,
                    text_times: body.text_times,
                    earlier: body.earlier,
                    extra: body.extra,
                }),
            }
        })
        .collect();
    Parsed {
        codes,
        skipped,
        group_order: groups.iter().map(|group| group.body.name.clone()).collect(),
        made_at_ms: Some(made_at_ms).filter(|at| *at > 0),
        our_groups: groups.into_iter().map(|Entry { id, body }| (id, body)).collect(),
        others: unread,
    }
}

// ---- The file ----

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    version: u32,
    kdf: Kdf,
    cipher: Cipher,
    sealed: String,
}

#[derive(Serialize, Deserialize)]
struct Kdf {
    name: String,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: String,
}

#[derive(Serialize, Deserialize)]
struct Cipher {
    name: String,
    nonce: String,
}

/// Only what tells whether this version can read the rest.
#[derive(Deserialize)]
struct Tag {
    format: String,
    version: u64,
}

/// Everything in the file outside `sealed`, within the limits.
struct Header {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: [u8; SALT_BYTES],
    nonce: [u8; NONCE_BYTES],
}

impl Header {
    fn new() -> Self {
        let mut header = Self {
            memory_kib: MEMORY_KIB,
            passes: PASSES,
            lanes: LANES,
            salt: [0; SALT_BYTES],
            nonce: [0; NONCE_BYTES],
        };
        OsRng.fill_bytes(&mut header.salt);
        OsRng.fill_bytes(&mut header.nonce);
        header
    }

    /// `Damaged` for a name we do not know, a wrong length or settings above the limits.
    fn read(file: &File) -> Result<Self, OtpError> {
        let Kdf {
            memory_kib,
            passes,
            lanes,
            ..
        } = file.kdf;
        let fits = file.kdf.name == KDF_NAME
            && file.cipher.name == CIPHER_NAME
            && (1..=MAX_LANES).contains(&lanes)
            && (1..=MAX_PASSES).contains(&passes)
            && (Params::MIN_M_COST.saturating_mul(lanes)..=MAX_MEMORY_KIB).contains(&memory_kib);
        if !fits {
            return Err(OtpError::Damaged);
        }
        Ok(Self {
            memory_kib,
            passes,
            lanes,
            salt: fixed(&file.kdf.salt)?,
            nonce: fixed(&file.cipher.nonce)?,
        })
    }

    /// The values joined with colons, for example
    /// `beebeeb-2fa-backup:1:argon2id:65536:3:1:<salt>:xchacha20-poly1305:<nonce>`, salt and nonce in base64.
    fn associated_data(&self) -> String {
        format!(
            "{FORMAT}:{VERSION}:{KDF_NAME}:{}:{}:{}:{}:{CIPHER_NAME}:{}",
            self.memory_kib,
            self.passes,
            self.lanes,
            BASE64.encode(self.salt),
            BASE64.encode(self.nonce),
        )
    }

    fn derive_key(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, OtpError> {
        let password = normalized(password);
        let mut key = Zeroizing::new([0u8; 32]);
        let params = Params::new(self.memory_kib, self.passes, self.lanes, Some(key.len()))
            .map_err(|_| OtpError::internal("argon2 settings"))?;
        // A phone that is short of memory gives an error here instead of ending the app.
        if !phone_can_hold(u64::from(self.memory_kib) * 1024) {
            return Err(OtpError::internal("memory"));
        }
        let blocks = params.block_count();
        let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| OtpError::internal("memory"))?;
        memory.resize(blocks, Block::default());
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password.as_bytes(), &self.salt, &mut *key, memory.as_mut_slice())
            .map_err(|_| OtpError::internal("argon2"))?;
        Ok(key)
    }

    fn seal(&self, key: &Zeroizing<[u8; 32]>, content: &[u8]) -> Result<Vec<u8>, OtpError> {
        let associated_data = self.associated_data();
        let payload = Payload {
            msg: content,
            aad: associated_data.as_bytes(),
        };
        let sealed = cipher(key)?
            .encrypt(XNonce::from_slice(&self.nonce), payload)
            .map_err(|_| OtpError::internal("sealing the backup"))?;
        let file = File {
            format: FORMAT.to_owned(),
            version: VERSION,
            kdf: Kdf {
                name: KDF_NAME.to_owned(),
                memory_kib: self.memory_kib,
                passes: self.passes,
                lanes: self.lanes,
                salt: BASE64.encode(self.salt),
            },
            cipher: Cipher {
                name: CIPHER_NAME.to_owned(),
                nonce: BASE64.encode(self.nonce),
            },
            sealed: BASE64.encode(sealed),
        };
        serde_json::to_vec_pretty(&file).map_err(|_| OtpError::internal("json"))
    }

    /// A wrong password and changed bytes both fail the check; `key_fits` tells them apart.
    fn open(&self, key: &Zeroizing<[u8; 32]>, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        let associated_data = self.associated_data();
        let payload = Payload {
            msg: sealed,
            aad: associated_data.as_bytes(),
        };
        cipher(key)?
            .decrypt(XNonce::from_slice(&self.nonce), payload)
            .map(Zeroizing::new)
            .map_err(|_| {
                if self.key_fits(key, sealed) {
                    OtpError::Damaged
                } else {
                    OtpError::WrongPassword
                }
            })
    }

    /// Only to name the fault of a file that failed its check: with the right key damaged content still starts as ours.
    /// Nothing that is read here is used.
    fn key_fits(&self, key: &Zeroizing<[u8; 32]>, sealed: &[u8]) -> bool {
        let Some(start) = sealed.first_chunk::<{ CONTENT_START.len() }>() else {
            return false;
        };
        let Ok(mut stream) = XChaCha20::new_from_slices(key.as_slice(), &self.nonce) else {
            return false;
        };
        let mut start = *start;
        // The first block of 64 bytes is the key of the check, the content starts at the second.
        stream.seek(64u32);
        stream.apply_keystream(&mut start);
        start == CONTENT_START
    }
}

fn cipher(key: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, OtpError> {
    XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| OtpError::internal("key length"))
}

/// Exactly `N` bytes of base64.
fn fixed<const N: usize>(text: &str) -> Result<[u8; N], OtpError> {
    BASE64
        .decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(OtpError::Damaged)
}

/// NFC, so that a password typed on another keyboard is the same one.
fn normalized(password: &str) -> Zeroizing<String> {
    // NFC makes a text at most three times as long. A buffer that grows would leave copies behind.
    let mut out = Zeroizing::new(String::with_capacity(password.len().saturating_mul(3)));
    for c in password.nfc() {
        out.push(c);
    }
    out
}

// ---- Reading, for the import ----

/// The error of the parser can name a part of a key, so it is dropped here.
fn read_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, OtpError> {
    serde_json::from_slice(bytes).map_err(|_| OtpError::Damaged)
}

/// Some mail and text programs put a byte order mark in front.
fn without_mark(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

/// Looks for the name of the format near the start, so that a file that was cut off is still known as ours.
pub(crate) fn sniff(bytes: &[u8]) -> bool {
    let start = without_mark(bytes).trim_ascii_start();
    let head = start.get(..SNIFF_BYTES).unwrap_or(start);
    let name = format!("\"{FORMAT}\"");
    head.starts_with(b"{") && head.windows(name.len()).any(|part| part == name.as_bytes())
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let bytes = without_mark(bytes);
    if bytes.iter().filter(|byte| **byte == b',').count() > MAX_COMMAS {
        return Err(OtpError::TooLarge);
    }
    let tag: Tag = read_json(bytes)?;
    if tag.format != FORMAT || tag.version == 0 {
        return Err(OtpError::Damaged);
    }
    if tag.version > u64::from(VERSION) {
        return Err(OtpError::NewerVersion);
    }
    let file: File = read_json(bytes)?;
    let header = Header::read(&file)?;
    let sealed = BASE64.decode(&file.sealed).map_err(|_| OtpError::Damaged)?;
    if sealed.len() < TAG_BYTES {
        return Err(OtpError::Damaged);
    }
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let key = header.derive_key(password)?;
    let content = header.open(&key, &sealed)?;
    // These bytes are whole and made with this password: what we cannot read in them was written by a newer version.
    let content: Content<ItemBody, GroupBody> = serde_json::from_slice(&content).map_err(|_| OtpError::NewerVersion)?;
    Ok(parsed(content))
}
