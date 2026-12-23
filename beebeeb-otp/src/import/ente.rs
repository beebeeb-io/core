//! The export of Ente Auth, plain or encrypted.
//!
//! Plain: one `otpauth://` link on a line, with what only Ente knows (pinned, trashed, tags, note, position) as JSON
//! in the parameter `codeDisplay`. Encrypted: that same list, sealed as the one message of a libsodium
//! `crypto_secretstream_xchacha20poly1305`, with a key that Argon2id makes of the password.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20::cipher::consts::U10;
use chacha20::cipher::generic_array::GenericArray;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::{ChaCha20, hchacha};
use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::aegis::{Text, check_version, contains, from_base64, from_json, json_start, mentions};
use super::{Parsed, ParsedCode, SkipReason, Skipped};
use crate::item::{MAX_RECORDS, OtpAlgorithm};
use crate::{OtpError, uri};

const VERSION: u32 = 1;
const LINK_START: &str = "otpauth://";
const DISPLAY_PARAMETER: &str = "codeDisplay=";

/// Ente uses 1 GiB with 4 passes, or less memory with as many more passes on a device that cannot give that.
const MIN_MEMORY: u64 = 8 * 1024;
const MAX_MEMORY: u64 = 1024 * 1024 * 1024;
/// Memory times passes.
const MAX_WORK: u64 = 4 * MAX_MEMORY;
const SALT_BYTES: usize = 16;

/// The first byte says what kind of message it is, the last 16 are the authentication code.
const STREAM_TAG_BYTES: usize = 1;
const STREAM_MAC_BYTES: usize = 16;
const STREAM_BLOCK: usize = 64;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct LockedExport {
    version: Text,
    kdf_params: KdfParams,
    encrypted_data: Text,
    encryption_nonce: Text,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct KdfParams {
    mem_limit: Text,
    ops_limit: Text,
    salt: Text,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Display {
    pinned: Text,
    trashed: Text,
    note: Text,
    tags: Option<Vec<Text>>,
    position: Text,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    let start = json_start(bytes);
    if start.starts_with(b"{") {
        return ["kdfParams", "encryptedData", "encryptionNonce"]
            .iter()
            .all(|name| mentions(bytes, name));
    }
    start.starts_with(LINK_START.as_bytes()) && contains(bytes, DISPLAY_PARAMETER.as_bytes())
}

pub(crate) fn read(bytes: &[u8], password: Option<&str>) -> Result<Parsed, OtpError> {
    let start = json_start(bytes);
    if start.starts_with(b"{") {
        read_links(&unlock(start, password)?)
    } else {
        read_links(start)
    }
}

// ---- The list of links ----

fn read_links(bytes: &[u8]) -> Result<Parsed, OtpError> {
    let text = std::str::from_utf8(bytes).map_err(|_| OtpError::Damaged)?;
    let mut found: Vec<(i64, Result<ParsedCode, Skipped>)> = split_links(text)?.into_iter().map(read_link).collect();
    // The position is 0 for all until the person moves one; the order of the file then stays.
    found.sort_by_key(|(position, _)| *position);

    let mut parsed = Parsed::default();
    for (_, result) in found {
        match result {
            Ok(code) => {
                parsed.group_order.extend(code.group.clone());
                parsed.codes.push(code);
            }
            Err(skipped) => parsed.skipped.push(skipped),
        }
    }
    Ok(parsed)
}

/// Older exports put commas between the links instead of line ends. `TooMany` for more than an account holds.
fn split_links(text: &str) -> Result<Vec<&str>, OtpError> {
    let mut links = Vec::new();
    let mut add = |link| {
        let link = str::trim(link);
        if link.is_empty() {
            return Ok(());
        }
        if links.len() >= MAX_RECORDS {
            return Err(OtpError::TooMany);
        }
        links.push(link);
        Ok(())
    };
    for line in text.split(['\r', '\n']) {
        let mut start = 0;
        for (comma, _) in line.match_indices(',') {
            if line[comma + 1..].trim_start().starts_with(LINK_START) {
                add(&line[start..comma])?;
                start = comma + 1;
            }
        }
        add(&line[start..])?;
    }
    Ok(links)
}

/// The code with its position. A code has one group here, so of several tags the first counts.
fn read_link(link: &str) -> (i64, Result<ParsedCode, Skipped>) {
    let (link, display) = split_display(link);
    let trashed = display.trashed.is_true();
    let result = match uri::read(&link) {
        Ok(link) if trashed => {
            let name = if link.service.is_empty() {
                &link.account
            } else {
                &link.service
            };
            Err(Skipped::new(name, SkipReason::DeletedThere))
        }
        // Ente makes a Steam code of everything with this issuer, whatever else the link says.
        Ok(link) if is_steam(&link.service) => Err(Skipped::new(&link.service, SkipReason::SteamCode)),
        Ok(link) => Ok(ParsedCode {
            service: link.service,
            account: link.account,
            note: display.note.as_str().to_owned(),
            group: display
                .tags
                .iter()
                .flatten()
                .map(Text::as_str)
                .find(|tag| !tag.is_empty())
                .map(str::to_owned),
            favorite: display.pinned.is_true(),
            options: link.options,
            secret: link.secret,
            ..ParsedCode::default()
        }),
        Err(failure) if trashed => Err(Skipped::new(&failure.name, SkipReason::DeletedThere)),
        Err(failure) if is_steam(&failure.name) => Err(Skipped::new(&failure.name, SkipReason::SteamCode)),
        Err(failure) => Err(Skipped::new(&failure.name, failure.fault.skip_reason())),
    };
    (display.position.number().unwrap_or(0), result)
}

fn is_steam(service: &str) -> bool {
    service.eq_ignore_ascii_case("steam")
}

/// Takes `codeDisplay` out of the link: a long note would make the link longer than one may be. Options that Ente
/// itself cannot read go too.
fn split_display(link: &str) -> (Zeroizing<String>, Display) {
    let (path, query) = link.split_once('?').unwrap_or((link, ""));
    // The full size up front, so that the text with the key in it never moves.
    let mut bare = Zeroizing::new(String::with_capacity(link.len() + 1));
    bare.push_str(path);
    let mut display = Display::default();
    let mut separator = '?';
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix(DISPLAY_PARAMETER) {
            display = read_display(value);
        } else if is_readable(pair) {
            bare.push(separator);
            bare.push_str(pair);
            separator = '&';
        }
    }
    (bare, display)
}

/// Ente once wrote "null" for the options that an export of 2FAS leaves out, and makes such codes with the usual
/// ones. A number that we do not support stays, so that its code is told as skipped.
fn is_readable(pair: &str) -> bool {
    let Some((name, value)) = pair.split_once('=') else {
        return true;
    };
    let is = |known: &str| name.eq_ignore_ascii_case(known);
    if is("digits") || is("period") || is("counter") {
        let value = decode(value);
        let value = value.trim_ascii();
        let number = value.strip_prefix(b"-").unwrap_or(value);
        !number.is_empty() && number.iter().all(u8::is_ascii_digit)
    } else if is("algorithm") {
        OtpAlgorithm::from_name(&String::from_utf8_lossy(&decode(value))).is_some()
    } else {
        true
    }
}

/// A code with unreadable extras is still a code, so this never fails.
fn read_display(value: &str) -> Display {
    let json = decode(value);
    from_json(&json)
        .or_else(|_| {
            // An old fault of Ente: the rest of an unescaped "#" in the link came after the JSON.
            let end = json
                .windows(2)
                .rposition(|pair| pair == b"}#")
                .ok_or(OtpError::Damaged)?;
            from_json(&json[..=end])
        })
        .unwrap_or_default()
}

/// Percent-decoding of a query value, where `+` is a space.
fn decode(value: &str) -> Zeroizing<Vec<u8>> {
    let digit = |byte: Option<&u8>| {
        byte.and_then(|byte| char::from(*byte).to_digit(16))
            .and_then(|value| u8::try_from(value).ok())
    };
    let bytes = value.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escaped = match byte {
            b'%' => digit(bytes.get(at + 1)).zip(digit(bytes.get(at + 2))),
            _ => None,
        };
        if let Some((high, low)) = escaped {
            out.push((high << 4) | low);
            at += 3;
        } else {
            out.push(if byte == b'+' { b' ' } else { byte });
            at += 1;
        }
    }
    out
}

// ---- The encrypted export ----

fn unlock(bytes: &[u8], password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let export: LockedExport = from_json(bytes)?;
    check_version(&export.version, VERSION)?;
    let header: [u8; 24] = from_base64(export.encryption_nonce.as_str())?
        .try_into()
        .map_err(|_| OtpError::Damaged)?;
    let sealed = from_base64(export.encrypted_data.as_str())?;
    if sealed.len() < STREAM_TAG_BYTES + STREAM_MAC_BYTES {
        return Err(OtpError::Damaged);
    }
    let password = password.ok_or(OtpError::NeedsPassword)?;
    let key = export.kdf_params.derive(password)?;
    open_first_message(&key, &header, &sealed)
}

impl KdfParams {
    /// Argon2id as libsodium's `crypto_pwhash`: the memory in bytes and one lane. The numbers come from the file, so
    /// they are held to what Ente itself uses.
    fn derive(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, OtpError> {
        let memory: u64 = self.mem_limit.number().ok_or(OtpError::Damaged)?;
        let passes: u32 = self.ops_limit.number().ok_or(OtpError::Damaged)?;
        let salt = from_base64(self.salt.as_str())?;
        let work = memory.checked_mul(u64::from(passes)).ok_or(OtpError::Damaged)?;
        if !(MIN_MEMORY..=MAX_MEMORY).contains(&memory) || work > MAX_WORK || salt.len() != SALT_BYTES {
            return Err(OtpError::Damaged);
        }
        let memory_kib = u32::try_from(memory / 1024).map_err(|_| OtpError::Damaged)?;
        let params = Params::new(memory_kib, passes, 1, Some(32)).map_err(|_| OtpError::Damaged)?;

        if !phone_can_hold(memory) {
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
            .hash_password_into_with_memory(password.as_bytes(), &salt, key.as_mut_slice(), blocks.as_mut_slice())
            .map_err(|_| OtpError::Damaged)?;
        Ok(key)
    }
}

/// Android promises memory it does not have and ends the app once it is used, so a reservation says nothing there.
/// More than half of what the phone has is too much. When the phone does not say what it has, we try.
#[cfg(target_os = "android")]
fn phone_can_hold(bytes: u64) -> bool {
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
fn phone_can_hold(_bytes: u64) -> bool {
    true
}

/// The first message of a `crypto_secretstream_xchacha20poly1305`, without associated data. As in libsodium:
///
/// - The key of the stream is HChaCha20 of the key and the first 16 bytes of the header. The nonce is the number of
///   the message (1, four bytes, little endian) and the last 8 bytes of the header.
/// - ChaCha20 gives block 0 for the key of Poly1305, block 1 for the tag of the message, and the text from block 2.
/// - Poly1305 runs over block 1 with the sealed tag in its first byte, the ciphertext, the padding, and the lengths
///   of the associated data and of block 1 with the ciphertext.
///
/// The tag of the message is not looked at: the authentication code covers the whole message, so nothing can be cut
/// off without it failing, and Ente does not look at it either.
fn open_first_message(key: &[u8; 32], header: &[u8; 24], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let (sealed_tag, rest) = sealed.split_first().ok_or(OtpError::Damaged)?;
    let mac_at = rest.len().checked_sub(STREAM_MAC_BYTES).ok_or(OtpError::Damaged)?;
    let (sealed_text, mac) = rest.split_at(mac_at);
    let (key_input, nonce_end) = header.split_at(16);

    let mut stream_key = hchacha::<U10>(GenericArray::from_slice(key), GenericArray::from_slice(key_input));
    let mut nonce = [0u8; 12];
    nonce[0] = 1;
    nonce[4..].copy_from_slice(nonce_end);
    let mut cipher = ChaCha20::new(&stream_key, GenericArray::from_slice(&nonce));
    stream_key.as_mut_slice().zeroize();

    let mut mac_key = Zeroizing::new([0u8; STREAM_BLOCK]);
    cipher.apply_keystream(mac_key.as_mut_slice());
    let mut tag_block = [0u8; STREAM_BLOCK];
    tag_block[0] = *sealed_tag;
    cipher.apply_keystream(&mut tag_block);
    tag_block[0] = *sealed_tag;

    // libsodium pads with the length modulo 16, not up to the next multiple of 16; that is now a part of the format.
    let padding = sealed_text.len() % 16;
    let covered = STREAM_BLOCK + sealed_text.len();
    let mut input = Vec::with_capacity(covered + padding + 16);
    input.extend_from_slice(&tag_block);
    input.extend_from_slice(sealed_text);
    input.resize(covered + padding, 0);
    input.extend_from_slice(&0u64.to_le_bytes());
    input.extend_from_slice(&(covered as u64).to_le_bytes());
    let expected = Poly1305::new(GenericArray::from_slice(&mac_key[..32])).compute_unpadded(&input);
    if !bool::from(expected.as_slice().ct_eq(mac)) {
        return Err(OtpError::WrongPassword);
    }

    let mut text = Zeroizing::new(sealed_text.to_vec());
    cipher.apply_keystream(text.as_mut_slice());
    Ok(text)
}
