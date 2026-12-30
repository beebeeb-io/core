//! The export of Aegis, plain or encrypted.
//!
//! The format is in Aegis' `docs/vault.md`: a file (version 1) with a header and the vault (version 3). In an
//! encrypted file a slot holds the master key, sealed with a key that scrypt makes of the password; the master key
//! seals the vault. Both with AES-256-GCM.
//!
//! What the readers of JSON exports share is at the end of this file.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT as BASE64;
use serde::de::{self, DeserializeOwned, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use super::{Parsed, ParsedCode, SkipReason, Skipped};
use crate::OtpError;
use crate::base32;
use crate::code::{MAX_DIGITS, MAX_PERIOD_SECS, MIN_DIGITS};
use crate::item::{OtpAlgorithm, OtpKind, OtpOptions, clean_line};

const FILE_VERSION: u32 = 1;
const VAULT_VERSION: u32 = 3;
const PASSWORD_SLOT: &str = "1";

/// Aegis itself uses n = 32768, r = 8 and p = 1, which is 32 MiB. The numbers come from the file, so they are held
/// to four times that memory, and to sixteen times that work for all slots together.
const MAX_SCRYPT_MEMORY: u64 = 128 * 1024 * 1024;
const MAX_SCRYPT_WORK: u64 = 16 * 32_768 * 8;
/// Aegis writes 32 bytes. scrypt hashes the whole salt again for every 32 bytes of r * p * 128.
const MAX_SALT_BYTES: usize = 64;

/// Far more than an export of as many codes as an account holds.
const MAX_COMMAS: usize = 500_000;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Envelope {
    version: Text,
    header: Option<Header>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Header {
    slots: Option<Vec<Slot>>,
    params: Option<SealParams>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Slot {
    #[serde(rename = "type")]
    kind: Text,
    key: Text,
    key_params: SealParams,
    n: Text,
    r: Text,
    p: Text,
    salt: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SealParams {
    nonce: Text,
    tag: Text,
}

#[derive(Deserialize)]
struct LockedFile {
    db: String,
}

#[derive(Deserialize)]
struct PlainFile {
    db: Vault,
}

#[derive(Deserialize)]
struct Vault {
    #[serde(default)]
    version: Text,
    entries: Vec<Entry>,
    #[serde(default)]
    groups: Option<Vec<Group>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    #[serde(rename = "type")]
    kind: Text,
    name: Text,
    issuer: Text,
    note: Text,
    favorite: Text,
    info: Option<Info>,
    groups: Option<Vec<Text>>,
    /// Before version 3 of the vault: the name of its one group.
    group: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Info {
    secret: Text,
    algo: Text,
    digits: Text,
    period: Text,
    counter: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Group {
    uuid: Text,
    name: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"{") && ["header", "slots", "db"].iter().all(|name| mentions(bytes, name))
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let file: Envelope = from_json(bytes)?;
    check_version(&file.version, FILE_VERSION)?;
    let header = file.header.unwrap_or_default();
    let vault: Vault = if header.slots.is_none() && header.params.is_none() {
        from_json::<PlainFile>(bytes)?.db
    } else {
        let locked: LockedFile = from_json(bytes)?;
        from_json(&unlock(header, &locked.db, password)?)?
    };
    check_version(&vault.version, VAULT_VERSION)?;
    Ok(collect(vault))
}

/// Every slot of the password kind is tried: a vault can have a second password for its backups.
fn unlock(header: Header, db: &str, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let (Some(slots), Some(params)) = (header.slots, header.params) else {
        return Err(OtpError::Damaged);
    };
    let slots: Vec<Slot> = slots
        .into_iter()
        .filter(|slot| slot.kind.as_str() == PASSWORD_SLOT)
        .collect();
    if slots.is_empty() {
        return Err(OtpError::Damaged);
    }
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let mut work_left = MAX_SCRYPT_WORK;
    let mut answer = OtpError::Damaged;
    for slot in &slots {
        match slot.master_key(password, &mut work_left) {
            // The password was right, so what fails from here on is not the password.
            Ok(master_key) => {
                return params
                    .open(&master_key, from_base64(db)?)
                    .map_err(|_| OtpError::Damaged);
            }
            Err(OtpError::WrongPassword) => answer = OtpError::WrongPassword,
            Err(_) => {}
        }
    }
    Err(answer)
}

impl Slot {
    fn master_key(&self, password: &str, work_left: &mut u64) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        let params = self.scrypt_params(work_left).ok_or(OtpError::Damaged)?;
        let salt = from_hex(self.salt.as_str())?;
        if salt.len() > MAX_SALT_BYTES {
            return Err(OtpError::Damaged);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(password.as_bytes(), &salt, &params, key.as_mut_slice()).map_err(|_| OtpError::Damaged)?;
        self.key_params.open(key.as_slice(), from_hex(self.key.as_str())?)
    }

    /// `None` when the numbers are wrong or ask for more than we give.
    fn scrypt_params(&self, work_left: &mut u64) -> Option<scrypt::Params> {
        let (n, r, p): (u64, u32, u32) = (self.n.number()?, self.r.number()?, self.p.number()?);
        if n < 2 || !n.is_power_of_two() {
            return None;
        }
        let blocks = n.checked_mul(u64::from(r))?;
        if blocks.checked_mul(128)? > MAX_SCRYPT_MEMORY {
            return None;
        }
        // scrypt also keeps r * p * 128 bytes, and fills them from the salt.
        if u64::from(r).checked_mul(u64::from(p))?.checked_mul(128)? > MAX_SCRYPT_MEMORY {
            return None;
        }
        *work_left = work_left.checked_sub(blocks.checked_mul(u64::from(p))?)?;
        scrypt::Params::new(u8::try_from(n.ilog2()).ok()?, r, p, 32).ok()
    }
}

impl SealParams {
    fn open(&self, key: &[u8], sealed: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        let (nonce, tag) = (from_hex(self.nonce.as_str())?, from_hex(self.tag.as_str())?);
        open_gcm(key, &nonce, sealed, &tag)
    }
}

/// A code has one group here. One that is in several gets the first of them, in the order of Aegis.
fn collect(vault: Vault) -> Parsed {
    let mut parsed = Parsed::default();
    let mut places = HashMap::new();
    for (place, group) in vault.groups.unwrap_or_default().iter().enumerate() {
        // Cleaned before it is copied into every code of the group: a made-up file can have a name of megabytes.
        parsed.group_order.push(clean_line(group.name.as_str()));
        places.entry(group.uuid.as_str().to_ascii_lowercase()).or_insert(place);
    }
    for entry in &vault.entries {
        let place = entry
            .groups
            .iter()
            .flatten()
            .filter_map(|uuid| places.get(&uuid.as_str().to_ascii_lowercase()).copied())
            .min();
        let old_group = entry.group.as_str();
        let group = match place {
            Some(place) => parsed.group_order.get(place).cloned(),
            None if entry.groups.is_none() && !old_group.is_empty() => {
                parsed.group_order.push(old_group.to_owned());
                Some(old_group.to_owned())
            }
            None => None,
        };
        let no_info = Info::default();
        let info = entry.info.as_ref().unwrap_or(&no_info);
        // Aegis could store "MD5" with an ordinary code by mistake. It makes such a code with SHA-1, so we do too.
        let algorithm = match info.algo.as_str() {
            "MD5" => "SHA1",
            algorithm => algorithm,
        };
        FoundCode {
            service: entry.issuer.as_str(),
            issuer: "",
            account: entry.name.as_str(),
            note: entry.note.as_str(),
            group,
            favorite: entry.favorite.is_true(),
            kind: entry.kind.as_str(),
            secret: info.secret.as_str(),
            algorithm,
            digits: info.digits.as_str(),
            period: info.period.as_str(),
            counter: info.counter.as_str(),
        }
        .add_to(&mut parsed);
    }
    parsed
}

// ---- For every reader of a JSON export ----

/// One code as the other app wrote it down, before it is checked. An empty option means the usual one.
#[derive(Default)]
pub(super) struct FoundCode<'a> {
    pub(super) service: &'a str,
    /// Empty when the export says no more than the service.
    pub(super) issuer: &'a str,
    pub(super) account: &'a str,
    pub(super) note: &'a str,
    pub(super) group: Option<String>,
    pub(super) favorite: bool,
    pub(super) kind: &'a str,
    pub(super) secret: &'a str,
    pub(super) algorithm: &'a str,
    pub(super) digits: &'a str,
    pub(super) period: &'a str,
    pub(super) counter: &'a str,
}

impl FoundCode<'_> {
    /// Adds it to the codes, or to the skipped ones with the reason.
    pub(super) fn add_to(self, parsed: &mut Parsed) {
        match self.options().and_then(|options| Ok((options, self.key()?))) {
            Ok((options, secret)) => parsed.codes.push(ParsedCode {
                service: self.service.to_owned(),
                issuer: self.issuer.to_owned(),
                account: self.account.to_owned(),
                note: self.note.to_owned(),
                group: self.group,
                favorite: self.favorite,
                options,
                secret,
                ..ParsedCode::default()
            }),
            Err(reason) => {
                let name = if self.service.is_empty() {
                    self.account
                } else {
                    self.service
                };
                parsed.skipped.push(Skipped::new(name, reason));
            }
        }
    }

    fn options(&self) -> Result<OtpOptions, SkipReason> {
        let kind = match self.kind.to_ascii_lowercase().as_str() {
            "totp" => {
                let period_secs = number_or(self.period, 30)
                    .filter(|period| (1..=MAX_PERIOD_SECS).contains(period))
                    .ok_or(SkipReason::UnknownKind)?;
                OtpKind::Totp { period_secs }
            }
            "hotp" => OtpKind::Hotp {
                counter: number_or(self.counter, 0).ok_or(SkipReason::UnknownKind)?,
            },
            "steam" => return Err(SkipReason::SteamCode),
            _ => return Err(SkipReason::UnknownKind),
        };
        let algorithm = match self.algorithm {
            "" => OtpAlgorithm::Sha1,
            name => OtpAlgorithm::from_name(name).ok_or(SkipReason::UnknownAlgorithm)?,
        };
        let digits = number_or(self.digits, MIN_DIGITS)
            .filter(|digits| (MIN_DIGITS..=MAX_DIGITS).contains(digits))
            .ok_or(SkipReason::DigitsNotSupported)?;
        Ok(OtpOptions {
            kind,
            algorithm,
            digits,
        })
    }

    fn key(&self) -> Result<Zeroizing<Vec<u8>>, SkipReason> {
        if self.secret.is_empty() {
            return Err(SkipReason::NoKey);
        }
        base32::decode(self.secret).map_err(|_| SkipReason::BadKey)
    }
}

/// `None` when there is a text that is no such number.
fn number_or<T: FromStr>(text: &str, usual: T) -> Option<T> {
    if text.is_empty() {
        Some(usual)
    } else {
        text.parse().ok()
    }
}

/// Any value of a JSON file as text, wiped when dropped: apps write the same field as a number, as text or not at
/// all, and one odd field may not make the whole export unreadable. `null`, a list and an object are empty.
#[derive(Default)]
pub(super) struct Text(Zeroizing<String>);

impl Text {
    pub(super) fn as_str(&self) -> &str {
        self.0.trim()
    }

    pub(super) fn is_true(&self) -> bool {
        self.as_str().eq_ignore_ascii_case("true")
    }

    pub(super) fn number<T: FromStr>(&self) -> Option<T> {
        self.as_str().parse().ok()
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AnyValue;

        impl<'de> Visitor<'de> for AnyValue {
            type Value = Text;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a value")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(value.to_owned())))
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(value.to_string())))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(value.to_string())))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(value.to_string())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Text, E> {
                Ok(Text(Zeroizing::new(value.to_string())))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Text, E> {
                Ok(Text::default())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Text, A::Error> {
                while list.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Text::default())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Text, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Text::default())
            }
        }

        deserializer.deserialize_any(AnyValue)
    }
}

/// `NewerVersion` for a number above the one we know. Without a number the fields themselves decide.
pub(super) fn check_version(version: &Text, known: u32) -> Result<(), OtpError> {
    match version.number::<u32>() {
        Some(version) if version > known => Err(OtpError::NewerVersion),
        _ => Ok(()),
    }
}

/// The error of the parser can name a part of a key, so it is dropped here. Every element of a list after the first
/// needs a comma, and an empty one takes far more memory than text, so the commas are counted first.
pub(super) fn from_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, OtpError> {
    if bytes.iter().filter(|byte| **byte == b',').count() > MAX_COMMAS {
        return Err(OtpError::TooLarge);
    }
    serde_json::from_slice(json_start(bytes)).map_err(|_| OtpError::Damaged)
}

/// The file without a byte order mark and white space before it.
pub(super) fn json_start(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes).trim_ascii_start()
}

/// Whether a field with this name is somewhere in the text, as a name and not as the text of a value: a quote, the
/// name, a quote, then white space and a colon. So a file that was cut off is still known as the one it was, and a
/// name that merely appears in a note or a label does not make a file of another app ours.
pub(super) fn mentions(bytes: &[u8], field: &str) -> bool {
    let name = format!("\"{field}\"");
    let name = name.as_bytes();
    bytes.windows(name.len()).enumerate().any(|(at, window)| {
        window == name
            && bytes[at + name.len()..]
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                .is_some_and(|byte| *byte == b':')
    })
}

pub(super) fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

pub(super) fn from_base64(text: &str) -> Result<Vec<u8>, OtpError> {
    let text: Vec<u8> = text.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    BASE64.decode(text).map_err(|_| OtpError::Damaged)
}

fn from_hex(text: &str) -> Result<Vec<u8>, OtpError> {
    let digit = |byte: u8| char::from(byte).to_digit(16).and_then(|value| u8::try_from(value).ok());
    text.as_bytes()
        .chunks(2)
        .map(|pair| match *pair {
            [high, low] => digit(high).zip(digit(low)).map(|(high, low)| (high << 4) | low),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(OtpError::Damaged)
}

/// AES-256-GCM. `WrongPassword` when the key does not open it, `Damaged` when a part has the wrong length.
pub(super) fn open_gcm(key: &[u8], nonce: &[u8], sealed: Vec<u8>, tag: &[u8]) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    open_gcm_with(key, nonce, &[], sealed, tag)
}

/// AES-256-GCM with associated data. `WrongPassword` when the key does not open it, `Damaged` when a part has the wrong
/// length.
pub(super) fn open_gcm_with(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: Vec<u8>,
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| OtpError::Damaged)?;
    if nonce.len() != 12 || tag.len() != 16 {
        return Err(OtpError::Damaged);
    }
    let mut text = Zeroizing::new(sealed);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, text.as_mut_slice(), Tag::from_slice(tag))
        .map_err(|_| OtpError::WrongPassword)?;
    Ok(text)
}

/// Argon2id, as libsodium's `crypto_pwhash`: `kib` KiB of memory, `rounds` passes and `lanes` lanes. A phone that cannot
/// hold the memory gets `internal("memory")` instead of a crash; when the numbers or the salt do not fit: `Damaged`.
pub(super) fn argon2id(
    password: &[u8],
    salt: &[u8],
    kib: u32,
    rounds: u32,
    lanes: u32,
) -> Result<Zeroizing<[u8; 32]>, OtpError> {
    let params = Params::new(kib, rounds, lanes, Some(32)).map_err(|_| OtpError::Damaged)?;
    let bytes = u64::from(kib) * 1024;
    if !phone_can_hold(bytes) {
        return Err(OtpError::internal("memory"));
    }
    // Reserved by hand: a phone that cannot give this much must get an answer, not a crash.
    let count = params.block_count();
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(count)
        .map_err(|_| OtpError::internal("memory"))?;
    blocks.resize(count, Block::new());

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, key.as_mut_slice(), blocks.as_mut_slice())
        .map_err(|_| OtpError::Damaged)?;
    Ok(key)
}

/// Android promises memory it does not have and ends the app once it is used, so a reservation says nothing there.
/// More than half of what the phone has is too much. When the phone does not say what it has, we try.
#[cfg(target_os = "android")]
pub(crate) fn phone_can_hold(bytes: u64) -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return true;
    };
    let total_kib = text.lines().find_map(|line| {
        let total = line.strip_prefix("MemTotal:")?.trim().strip_suffix("kB")?;
        total.trim().parse::<u64>().ok()
    });
    total_kib.is_none_or(|kib| bytes / 1024 <= kib / 2)
}

#[cfg(not(target_os = "android"))]
pub(crate) fn phone_can_hold(_bytes: u64) -> bool {
    true
}
