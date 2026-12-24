//! The sealed photo preview: a file's BlurHash (the short text a very blurred
//! picture is drawn from), encrypted on the device.
//!
//! It travels next to the thumbnail as `preview_sealed` and is a thumbnail in
//! every way that matters: it is written with it, read with it, and has to open
//! for everyone who holds the file key (owner, shared-folder member, share
//! recipient). So it uses the thumbnail's key and envelope, not the name's: a
//! name is sealed again on every rename and new version, a preview is not.
//!
//! ```text
//! key       = HKDF-SHA256(ikm = file key, salt = none, info = "beebeeb/thumb/v1")
//! AAD       = "beebeeb/preview/v1" || file id (16 UUID bytes)
//! plaintext = u8(length) || BlurHash || zeros            65 bytes, always
//! envelope  = nonce(12) || AES-256-GCM ciphertext || tag(16)      93 bytes
//! text      = base64url(envelope), no padding                124 characters
//! ```
//!
//! A thumbnail has no associated data and a name has its own key, so neither
//! opens as a preview, nor a preview as one of them, nor one file's preview on
//! another file. The file id never changes, so a preview survives a rename, a
//! move and a new version. There is no legacy form and no raw-key fallback.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::encrypt::{NONCE_LEN, TAG_LEN, derive_thumbnail_key, open_raw_with_aad, random_nonce, seal_raw_with_nonce};
use crate::item_id::parse_canonical;
use crate::kdf::FileKey;

/// AES-256-GCM associated data of a sealed preview; || the 16-byte file id.
pub const PREVIEW_AAD_DOMAIN: &[u8; 18] = b"beebeeb/preview/v1";

/// Longest BlurHash that can be sealed, in characters. The clients' 4x3 grid is
/// 28 characters.
pub const MAX_BLURHASH_LEN: usize = 64;

const PLAINTEXT_LEN: usize = 1 + MAX_BLURHASH_LEN;
const ENVELOPE_LEN: usize = NONCE_LEN + PLAINTEXT_LEN + TAG_LEN;

/// Length of every `preview_sealed` text. The envelope is a multiple of three
/// bytes, so the text has no padding and exactly one spelling.
pub const PREVIEW_SEALED_LEN: usize = ENVELOPE_LEN / 3 * 4;

const _: () = assert!(PREVIEW_SEALED_LEN == 124 && PREVIEW_SEALED_LEN / 4 * 3 == ENVELOPE_LEN);

const BASE83: &[u8; 83] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~";

/// Whether `text` is a well-formed BlurHash that fits: base83 characters, and
/// the length its first character (the grid size) asks for.
fn is_blurhash(text: &[u8]) -> bool {
    let digit = |c: &u8| BASE83.iter().position(|b| b == c);
    let Some(grid) = text.first().and_then(digit) else {
        return false;
    };
    let components = (grid % 9 + 1) * (grid / 9 + 1);
    grid < 81
        && text.len() == 4 + 2 * components
        && text.len() <= MAX_BLURHASH_LEN
        && text.iter().all(|c| digit(c).is_some())
}

fn preview_aad(file_id: &str) -> Result<Vec<u8>, CoreError> {
    Ok([PREVIEW_AAD_DOMAIN.as_slice(), &parse_canonical(file_id)?].concat())
}

/// Seal a file's BlurHash into the `preview_sealed` text
/// ([`PREVIEW_SEALED_LEN`] characters, whatever the picture).
///
/// `file_key` is the key the file's thumbnail is sealed with; `file_id` is the
/// server's id in canonical lowercase text. A text that is not a BlurHash of at
/// most [`MAX_BLURHASH_LEN`] characters, or an id in another form, is
/// [`CoreError::InvalidInput`].
pub fn seal_photo_preview(file_key: &FileKey, file_id: &str, blurhash: &str) -> Result<String, CoreError> {
    seal_with_nonce(file_key, file_id, blurhash, &random_nonce())
}

fn seal_with_nonce(
    file_key: &FileKey,
    file_id: &str,
    blurhash: &str,
    nonce: &[u8; NONCE_LEN],
) -> Result<String, CoreError> {
    let text = blurhash.as_bytes();
    if !is_blurhash(text) {
        return Err(CoreError::InvalidInput("the photo preview is not a BlurHash".into()));
    }
    let aad = preview_aad(file_id)?;
    let mut plaintext = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    plaintext[0] = text.len() as u8;
    plaintext[1..=text.len()].copy_from_slice(text);
    let envelope = seal_raw_with_nonce(&derive_thumbnail_key(file_key), nonce, plaintext.as_slice(), &aad)?;
    Ok(URL_SAFE_NO_PAD.encode(envelope))
}

/// Open a `preview_sealed` text and return the BlurHash.
///
/// Everything that is not this file's sealed preview (another file's, a
/// thumbnail, a readable BlurHash, a changed byte) is
/// [`CoreError::Decryption`]: show no preview.
pub fn open_photo_preview(file_key: &FileKey, file_id: &str, preview_sealed: &str) -> Result<String, CoreError> {
    let aad = preview_aad(file_id)?;
    if !is_preview_sealed(preview_sealed) {
        return Err(CoreError::Decryption);
    }
    let envelope = URL_SAFE_NO_PAD
        .decode(preview_sealed)
        .map_err(|_| CoreError::Decryption)?;
    let plaintext = Zeroizing::new(open_raw_with_aad(&derive_thumbnail_key(file_key), &envelope, &aad)?);
    let (len, rest) = plaintext.split_first().ok_or(CoreError::Decryption)?;
    let text = rest.get(..usize::from(*len)).ok_or(CoreError::Decryption)?;
    if !is_blurhash(text) {
        return Err(CoreError::Decryption);
    }
    String::from_utf8(text.to_vec()).map_err(|_| CoreError::Decryption)
}

/// Whether `text` has the shape of a `preview_sealed`: exactly
/// [`PREVIEW_SEALED_LEN`] characters of `A-Z a-z 0-9 - _`. Needs no key, so a
/// server can refuse anything else before it stores it. No BlurHash has this
/// length, so a readable one never passes. It does not prove that the text opens.
pub fn is_preview_sealed(text: &str) -> bool {
    text.len() == PREVIEW_SEALED_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encrypt::{decrypt_thumbnail, encrypt_thumbnail};

    const FILE: &str = "11111111-2222-4333-8444-555555555555";
    const OTHER_FILE: &str = "11111111-2222-4333-8444-555555555556";
    const BLURHASH: &str = "LEHV6nWB2yk8pyo0adR*.7kCMdnj";
    /// Written by an independent HKDF / AES-GCM implementation: file key
    /// 00..1f, nonce 12 x 0x24, [`FILE`], [`BLURHASH`].
    const KNOWN: &str = "JCQkJCQkJCQkJCQkfnt1KF05phkgyqsKqtmUEnIG8rpv8l4gmQrd-FkCepZ1grI4NOMhDZdWzNC_ql0Zal2VvvKsgbXO-MnZUmrl0z_S3NnGu6bZ5DfVqadVjj4y";

    fn key() -> FileKey {
        FileKey::from_bytes(std::array::from_fn(|i| i as u8))
    }

    #[test]
    fn known_answer() {
        assert_eq!(seal_with_nonce(&key(), FILE, BLURHASH, &[0x24; 12]).unwrap(), KNOWN);
        assert_eq!(open_photo_preview(&key(), FILE, KNOWN).unwrap(), BLURHASH);
    }

    #[test]
    fn every_grid_that_fits_has_the_same_length_and_opens() {
        let mut sealed_grids = 0;
        for (grid, first) in BASE83.iter().enumerate().take(81) {
            let len = 4 + 2 * (grid % 9 + 1) * (grid / 9 + 1);
            let hash = format!("{}{}", *first as char, "~".repeat(len - 1));
            assert!(!is_preview_sealed(&hash));
            let sealed = seal_photo_preview(&key(), FILE, &hash);
            if len > MAX_BLURHASH_LEN {
                assert!(matches!(sealed, Err(CoreError::InvalidInput(_))));
                continue;
            }
            let sealed = sealed.unwrap();
            assert_eq!(sealed.len(), 124);
            assert!(is_preview_sealed(&sealed));
            assert_eq!(open_photo_preview(&key(), FILE, &sealed).unwrap(), hash);
            sealed_grids += 1;
        }
        assert!(sealed_grids > 40);
        assert_ne!(
            seal_photo_preview(&key(), FILE, BLURHASH).unwrap(),
            seal_photo_preview(&key(), FILE, BLURHASH).unwrap()
        );
    }

    #[test]
    fn opens_only_for_its_own_file_key_and_purpose() {
        assert!(open_photo_preview(&key(), OTHER_FILE, KNOWN).is_err());
        assert!(open_photo_preview(&FileKey::from_bytes([9; 32]), FILE, KNOWN).is_err());

        // A thumbnail of the exact same size under the same key is not a preview, and the other way round.
        let thumbnail = encrypt_thumbnail(&key(), &[0; PLAINTEXT_LEN]).unwrap();
        assert!(open_photo_preview(&key(), FILE, &URL_SAFE_NO_PAD.encode(thumbnail)).is_err());
        assert!(decrypt_thumbnail(&key(), &URL_SAFE_NO_PAD.decode(KNOWN).unwrap()).is_err());

        let mut changed = KNOWN.to_string();
        changed.replace_range(60..61, if &KNOWN[60..61] == "A" { "B" } else { "A" });
        assert!(open_photo_preview(&key(), FILE, &changed).is_err());
    }

    #[test]
    fn refuses_what_is_not_a_blurhash_or_a_canonical_id() {
        for bad in ["", "L", "LEHV6nWB2yk8", "LEHV6nWB2yk8pyo0adR*.7kCMdn\"", "~~~~~~"] {
            assert!(matches!(
                seal_photo_preview(&key(), FILE, bad),
                Err(CoreError::InvalidInput(_))
            ));
        }
        let upper = "AAAAAAAA-2222-4333-8444-555555555555";
        assert!(seal_photo_preview(&key(), upper, BLURHASH).is_err());
        for bad in [
            "",
            BLURHASH,
            &KNOWN[1..],
            &format!("{KNOWN}="),
            &KNOWN.replace('-', "+"),
        ] {
            assert!(!is_preview_sealed(bad));
            assert!(open_photo_preview(&key(), FILE, bad).is_err());
        }
    }
}
