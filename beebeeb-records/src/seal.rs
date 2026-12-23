//! The key of a product's records, and the envelope one record travels in.
//!
//! Owns: the byte formats of the contract. They are frozen: a change is a new version byte and a new label, never
//! other bytes under these. Must not: explain why something does not open, or keep a key or a plaintext unwiped.

use beebeeb_core::kdf::MasterKey;
use beebeeb_core::product_keys::{RECORDS_AAD_DOMAIN, derive_records_key, is_product_slug};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::RecordsError;

/// The highest envelope version this crate reads, and the one it writes.
pub(crate) const VERSION: u8 = 1;
const NONCE: usize = 24;
const TAG: usize = 16;
/// Plaintext is padded to a multiple of this, so that a size says little.
const PAD: usize = 256;
/// 64 KiB per envelope is the limit of the contract.
pub(crate) const MAX_ENVELOPE: usize = 64 * 1024;
const MAX_PLAIN: usize = (MAX_ENVELOPE - 1 - NONCE - TAG) / PAD * PAD;
/// How many versions below it an edit names, at most. A list with fewer holds every version there was, so what is not in it
/// was never below this edit; a full one may have dropped the oldest. Part of the format: every device has to use the same.
pub(crate) const MAX_BELOW: usize = 16;
const VERSION_ID: usize = 8;
/// Everything of the CBOR map around the body, with the longest counter, the longest list and the longest length.
const MAX_FRAME: usize = 1 + (2 + 9) + (2 + 1 + 16) + (2 + 2 + MAX_BELOW * VERSION_ID) + (2 + 3);
/// The largest body that fits in one record, whatever its edit counter and its past.
pub const MAX_BODY_BYTES: usize = MAX_PLAIN - MAX_FRAME - 1;

/// The slug of a product, as it stands in addresses, in the key and in the associated data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product(String);

impl Product {
    pub fn new(slug: &str) -> Result<Self, RecordsError> {
        if !is_product_slug(slug) {
            return Err(RecordsError::BadInput);
        }
        Ok(Self(slug.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The key of one product's records. Wiped on drop, not `Clone`, never handed out.
pub struct RecordsKey {
    key: Zeroizing<[u8; 32]>,
    product: Product,
}

impl std::fmt::Debug for RecordsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordsKey([REDACTED])")
    }
}

impl RecordsKey {
    pub fn derive(master_key: &MasterKey, product: &Product) -> Result<Self, RecordsError> {
        let key = derive_records_key(master_key, product.as_str()).map_err(|_| RecordsError::BadInput)?;
        Ok(Self::from_bytes(*key.as_bytes(), product))
    }

    /// For code that never gets the master key: the 32 bytes that `derive_records_key` of `beebeeb-core` gave for this
    /// product and account. This copy of `bytes` is wiped; the caller wipes its own. Nobody can tell wrong bytes from
    /// right ones here, and on an account without records a run seals with what it was given.
    pub fn from_bytes(mut bytes: [u8; 32], product: &Product) -> Self {
        let key = Self {
            key: Zeroizing::new(bytes),
            product: product.clone(),
        };
        bytes.zeroize();
        key
    }

    pub(crate) fn product(&self) -> &Product {
        &self.product
    }

    /// Tells a device that the account has another master key than last time. One-way and of a 256-bit random key,
    /// so it may stand in the local state; it never leaves the device.
    pub(crate) fn check(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"records key check v1");
        hash.update(self.key.as_slice());
        let digest = hash.finalize();
        digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, RecordsError> {
        XChaCha20Poly1305::new_from_slice(self.key.as_slice()).map_err(|_| RecordsError::Trouble)
    }
}

/// Names one version of one record: the edit counter and the body, so that a version keeps its name when another device
/// sends it again. The first 8 bytes of a SHA-256. It only stands inside an envelope and beside the bodies on a device.
pub type VersionId = [u8; VERSION_ID];

/// What is inside an envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct Edit {
    /// Goes up with every edit.
    pub counter: u64,
    /// The device that made the edit.
    pub device: Uuid,
    /// The versions this edit was built on, the nearest first, 16 at most: everything in them was seen by who made it.
    pub below: Vec<VersionId>,
    /// The product's own bytes.
    pub body: Zeroizing<Vec<u8>>,
}

impl Edit {
    pub fn version(&self) -> VersionId {
        version_id(self.counter, &self.body)
    }
}

pub(crate) fn version_id(counter: u64, body: &[u8]) -> VersionId {
    let mut hash = Sha256::new();
    hash.update(b"beebeeb/records/version/v1\0");
    hash.update(counter.to_be_bytes());
    hash.update(body);
    let digest = hash.finalize();
    let mut id = [0u8; VERSION_ID];
    id.copy_from_slice(&digest[..VERSION_ID]);
    id
}

impl std::fmt::Debug for Edit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Edit([REDACTED])")
    }
}

/// Why an envelope did not open. Nothing more is said on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// Another key, other bytes, another record or another product.
    #[error("record does not open")]
    Unreadable,
    /// A version this crate does not know: the app needs an update.
    #[error("record of a newer version")]
    Newer,
}

/// Seal one edit.
pub fn seal(key: &RecordsKey, id: Uuid, edit: &Edit) -> Result<Vec<u8>, RecordsError> {
    let mut nonce = [0u8; NONCE];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| RecordsError::Trouble)?;
    seal_with_nonce(key, id, edit, &nonce)
}

pub(crate) fn seal_with_nonce(
    key: &RecordsKey,
    id: Uuid,
    edit: &Edit,
    nonce: &[u8; NONCE],
) -> Result<Vec<u8>, RecordsError> {
    if edit.body.len() > MAX_BODY_BYTES || edit.below.len() > MAX_BELOW {
        return Err(RecordsError::BadInput);
    }
    seal_plain(key, id, &encode(edit), nonce)
}

fn seal_plain(key: &RecordsKey, id: Uuid, plain: &[u8], nonce: &[u8; NONCE]) -> Result<Vec<u8>, RecordsError> {
    // The whole envelope is reserved at once: growing would leave a copy of the plaintext behind.
    let mut out = Vec::with_capacity(1 + NONCE + plain.len() + TAG);
    out.push(VERSION);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plain);
    let sealed = key.cipher()?.encrypt_in_place_detached(
        XNonce::from_slice(nonce),
        &associated_data(&key.product, id, VERSION),
        &mut out[1 + NONCE..],
    );
    match sealed {
        Ok(tag) => {
            out.extend_from_slice(&tag);
            Ok(out)
        }
        Err(_) => {
            zeroize::Zeroize::zeroize(&mut out);
            Err(RecordsError::Trouble)
        }
    }
}

/// Open an envelope that the server gave for `id`.
pub fn open(key: &RecordsKey, id: Uuid, envelope: &[u8]) -> Result<Edit, OpenError> {
    match envelope.first() {
        Some(&VERSION) => {}
        Some(&version) if version > VERSION => return Err(OpenError::Newer),
        _ => return Err(OpenError::Unreadable),
    }
    let sealed = &envelope[1..];
    if envelope.len() > MAX_ENVELOPE
        || sealed.len() < NONCE + TAG + PAD
        || !(sealed.len() - NONCE - TAG).is_multiple_of(PAD)
    {
        return Err(OpenError::Unreadable);
    }
    let (nonce, rest) = sealed.split_at(NONCE);
    let (body, tag) = rest.split_at(rest.len() - TAG);
    let mut plain = Zeroizing::new(body.to_vec());
    key.cipher()
        .map_err(|_| OpenError::Unreadable)?
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            &associated_data(&key.product, id, VERSION),
            &mut plain,
            Tag::from_slice(tag),
        )
        .map_err(|_| OpenError::Unreadable)?;
    decode(&plain).ok_or(OpenError::Unreadable)
}

/// The size of the envelope for a body of this length, at most.
pub(crate) fn envelope_size(body: usize) -> usize {
    1 + NONCE + TAG + padded(body.saturating_add(MAX_FRAME))
}

fn padded(len: usize) -> usize {
    (len + 1).div_ceil(PAD) * PAD
}

fn associated_data(product: &Product, id: Uuid, version: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECORDS_AAD_DOMAIN.len() + product.0.len() + 19);
    aad.extend_from_slice(RECORDS_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(product.0.as_bytes());
    aad.push(0);
    aad.extend_from_slice(id.as_bytes());
    aad.push(version);
    aad
}

// The plaintext is one fixed CBOR shape, `{"s": uint, "d": bytes(16), "p": bytes(8 * n), "b": bytes}` in this order and in
// the shortest form, with `p` always there, also when it is empty. Writing and reading exactly that takes less than a CBOR library and leaves one form per edit.

const UINT: u8 = 0x00;
const BYTES: u8 = 0x40;

fn put_head(out: &mut Vec<u8>, major: u8, value: u64) {
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, value as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn encode(edit: &Edit) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(padded(edit.body.len() + MAX_FRAME)));
    out.extend_from_slice(&[0xa4, 0x61, b's']);
    put_head(&mut out, UINT, edit.counter);
    out.extend_from_slice(&[0x61, b'd']);
    put_head(&mut out, BYTES, 16);
    out.extend_from_slice(edit.device.as_bytes());
    out.extend_from_slice(&[0x61, b'p']);
    put_head(&mut out, BYTES, (edit.below.len() * VERSION_ID) as u64);
    for version in &edit.below {
        out.extend_from_slice(version);
    }
    out.extend_from_slice(&[0x61, b'b']);
    put_head(&mut out, BYTES, edit.body.len() as u64);
    out.extend_from_slice(&edit.body);
    let full = padded(out.len());
    out.push(0x80);
    out.resize(full, 0);
    out
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    if rest.len() < count {
        return None;
    }
    let (head, tail) = rest.split_at(count);
    *rest = tail;
    Some(head)
}

fn take_head(rest: &mut &[u8], major: u8) -> Option<u64> {
    let first = take(rest, 1)?[0];
    if first & 0xe0 != major {
        return None;
    }
    let (width, least) = match first & 0x1f {
        small @ 0..=23 => return Some(u64::from(small)),
        24 => (1, 24),
        25 => (2, 0x100),
        26 => (4, 0x1_0000),
        27 => (8, 0x1_0000_0000),
        _ => return None,
    };
    let value = take(rest, width)?
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    // Only the shortest form: one edit has one plaintext.
    (value >= least).then_some(value)
}

fn decode(plain: &[u8]) -> Option<Edit> {
    let end = plain.iter().rposition(|byte| *byte != 0)?;
    if plain[end] != 0x80 || plain.len() - end > PAD {
        return None;
    }
    let mut rest = &plain[..end];
    if take(&mut rest, 3)? != [0xa4, 0x61, b's'] {
        return None;
    }
    let counter = take_head(&mut rest, UINT)?;
    if take(&mut rest, 2)? != [0x61, b'd'] || take_head(&mut rest, BYTES)? != 16 {
        return None;
    }
    let device = Uuid::from_slice(take(&mut rest, 16)?).ok()?;
    if take(&mut rest, 2)? != [0x61, b'p'] {
        return None;
    }
    let length = usize::try_from(take_head(&mut rest, BYTES)?).ok()?;
    if length > MAX_BELOW * VERSION_ID || !length.is_multiple_of(VERSION_ID) {
        return None;
    }
    let below = take(&mut rest, length)?
        .chunks_exact(VERSION_ID)
        .map(|bytes| {
            let mut version = [0u8; VERSION_ID];
            version.copy_from_slice(bytes);
            version
        })
        .collect();
    if take(&mut rest, 2)? != [0x61, b'b'] {
        return None;
    }
    let length = usize::try_from(take_head(&mut rest, BYTES)?).ok()?;
    if rest.len() != length {
        return None;
    }
    Some(Edit {
        counter,
        device,
        below,
        body: Zeroizing::new(rest.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(slug: &str) -> RecordsKey {
        RecordsKey::derive(&MasterKey::from_bytes([7; 32]), &Product::new(slug).unwrap()).unwrap()
    }

    fn edit(counter: u64, body: &[u8]) -> Edit {
        Edit {
            counter,
            device: Uuid::from_bytes([3; 16]),
            below: Vec::new(),
            body: Zeroizing::new(body.to_vec()),
        }
    }

    #[test]
    fn every_counter_and_size_comes_back_and_the_size_is_padded() {
        let key = key("twofa");
        let id = Uuid::from_bytes([1; 16]);
        for counter in [
            0,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            1 << 32,
            u64::MAX,
        ] {
            for size in [0, 1, 23, 24, 219, 220, 255, 256, 1000, MAX_BODY_BYTES] {
                let edit = edit(counter, &vec![0xab; size]);
                let envelope = seal(&key, id, &edit).unwrap();
                assert_eq!((envelope.len() - 41) % PAD, 0);
                assert!(envelope.len() <= MAX_ENVELOPE);
                assert!(envelope.len() <= envelope_size(size));
                assert_eq!(open(&key, id, &envelope).unwrap(), edit);
            }
        }
    }

    #[test]
    fn the_versions_below_come_back_and_the_largest_body_still_fits() {
        let key = key("twofa");
        let id = Uuid::from_bytes([1; 16]);
        for count in 0..=MAX_BELOW {
            for size in [0, 200, MAX_BODY_BYTES] {
                let edit = Edit {
                    below: (0..count).map(|n| [n as u8; VERSION_ID]).collect(),
                    ..edit(u64::MAX, &vec![0xab; size])
                };
                let envelope = seal(&key, id, &edit).unwrap();
                assert!(envelope.len() <= MAX_ENVELOPE && envelope.len() <= envelope_size(size));
                assert_eq!(open(&key, id, &envelope).unwrap(), edit);
            }
        }
        let too_many = Edit {
            below: vec![[1; VERSION_ID]; MAX_BELOW + 1],
            ..edit(1, b"x")
        };
        assert_eq!(seal(&key, id, &too_many), Err(RecordsError::BadInput));
        let plain = encode(&too_many);
        let sealed = seal_plain(&key, id, &plain, &[9; NONCE]).unwrap();
        assert_eq!(open(&key, id, &sealed), Err(OpenError::Unreadable));
    }

    #[test]
    fn a_version_is_named_by_its_counter_and_body_and_not_by_who_sent_it() {
        let first = edit(4, b"abc");
        let again = Edit {
            device: Uuid::from_bytes([9; 16]),
            below: vec![[1; VERSION_ID]],
            ..first.clone()
        };
        assert_eq!(first.version(), again.version());
        assert_ne!(first.version(), edit(5, b"abc").version());
        assert_ne!(first.version(), edit(4, b"abd").version());
    }

    #[test]
    fn a_body_that_ends_like_the_padding_comes_back() {
        let key = key("twofa");
        let id = Uuid::from_bytes([1; 16]);
        for body in [&[0x80][..], &[0x80, 0, 0], &[0; 300], &[]] {
            let envelope = seal(&key, id, &edit(1, body)).unwrap();
            assert_eq!(open(&key, id, &envelope).unwrap().body.as_slice(), body);
        }
    }

    #[test]
    fn a_body_one_byte_too_large_is_refused() {
        let too_large = edit(1, &vec![0; MAX_BODY_BYTES + 1]);
        assert_eq!(seal(&key("twofa"), new(), &too_large), Err(RecordsError::BadInput));
    }

    fn new() -> Uuid {
        Uuid::new_v4()
    }

    #[test]
    fn another_id_product_key_or_byte_does_not_open() {
        let id = Uuid::from_bytes([1; 16]);
        let twofa = key("twofa");
        let envelope = seal(&twofa, id, &edit(1, b"x")).unwrap();
        assert_eq!(open(&twofa, new(), &envelope), Err(OpenError::Unreadable));
        assert_eq!(open(&key("chat"), id, &envelope), Err(OpenError::Unreadable));
        for at in [1, 25, envelope.len() - 1] {
            let mut changed = envelope.clone();
            changed[at] ^= 1;
            assert_eq!(open(&twofa, id, &changed), Err(OpenError::Unreadable));
        }
        for cut in [0, 1, 25, 41, envelope.len() - 1] {
            assert_eq!(open(&twofa, id, &envelope[..cut]), Err(OpenError::Unreadable));
        }
    }

    #[test]
    fn a_newer_version_says_so_and_version_zero_does_not() {
        let id = Uuid::from_bytes([1; 16]);
        let mut envelope = seal(&key("twofa"), id, &edit(1, b"x")).unwrap();
        envelope[0] = 2;
        assert_eq!(open(&key("twofa"), id, &envelope), Err(OpenError::Newer));
        envelope[0] = 0;
        assert_eq!(open(&key("twofa"), id, &envelope), Err(OpenError::Unreadable));
    }

    #[test]
    fn only_the_one_form_of_a_plaintext_is_read() {
        let key = key("twofa");
        let id = Uuid::from_bytes([1; 16]);
        let good = encode(&edit(5, b"abc"));
        let sealed = |plain: &[u8]| open(&key, id, &seal_plain(&key, id, plain, &[9; NONCE]).unwrap());
        assert!(sealed(&good).is_ok());

        // No padding mark, a whole block of padding too many, something after the body.
        let mut no_mark = good.to_vec();
        let mark = no_mark.iter().rposition(|b| *b != 0).unwrap();
        no_mark[mark] = 0;
        assert_eq!(sealed(&no_mark), Err(OpenError::Unreadable));
        let mut more = good.to_vec();
        more.resize(2 * PAD, 0);
        assert_eq!(sealed(&more), Err(OpenError::Unreadable));
        let mut longer = good.to_vec();
        longer[mark] = 1;
        longer[mark + 1] = 0x80;
        assert_eq!(sealed(&longer), Err(OpenError::Unreadable));

        // The counter 5 in two bytes instead of one, another key, no CBOR at all.
        let mut wide = vec![0xa4, 0x61, b's', 24, 5];
        wide.extend_from_slice(&good[4..]);
        wide.truncate(PAD);
        assert_eq!(sealed(&wide), Err(OpenError::Unreadable));
        let mut other = good.to_vec();
        other[2] = b't';
        assert_eq!(sealed(&other), Err(OpenError::Unreadable));
        assert_eq!(sealed(&[0; PAD]), Err(OpenError::Unreadable));
    }

    #[test]
    fn a_key_from_its_bytes_is_the_derived_key() {
        let product = Product::new("twofa").unwrap();
        let bytes = *derive_records_key(&MasterKey::from_bytes([7; 32]), "twofa")
            .unwrap()
            .as_bytes();
        let from_bytes = RecordsKey::from_bytes(bytes, &product);
        assert_eq!(from_bytes.check(), key("twofa").check());
        assert_eq!(from_bytes.product(), &product);
        let id = Uuid::from_bytes([1; 16]);
        let sealed = seal(&from_bytes, id, &edit(1, b"x")).unwrap();
        assert_eq!(open(&key("twofa"), id, &sealed).unwrap(), edit(1, b"x"));
    }

    #[test]
    fn nothing_secret_is_printed() {
        let printed = format!("{:?} {:?}", key("twofa"), edit(1, b"\xaa\xaa"));
        assert_eq!(printed, "RecordsKey([REDACTED]) Edit([REDACTED])");
    }

    #[test]
    fn the_key_check_changes_with_the_key() {
        assert_eq!(key("twofa").check(), key("twofa").check());
        assert_ne!(key("twofa").check(), key("chat").check());
        assert_eq!(key("twofa").check().len(), 16);
    }
}
