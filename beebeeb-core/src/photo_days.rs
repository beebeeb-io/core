//! The list of days of Photos that a browser keeps between two visits, sealed under a key of its own.
//!
//! `"BBPD" || version(1) || nonce(12) || ciphertext || tag(16)`, AES-256-GCM. The key comes from the account key and
//! the account id, and the account id is bound into the tag: a list of another account does not open. What the list
//! looks like inside is the client's; this module does no file I/O.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::encrypt::{NONCE_LEN, TAG_LEN, open_raw_with_aad, seal_raw_with_aad};
use crate::kdf::{FileKey, MasterKey};

/// HKDF `info` prefix of the key (`|| account id`, under the account key).
pub const PHOTO_DAYS_KEY_LABEL: &[u8] = b"beebeeb-photo-days-v1";
/// AES-GCM associated-data prefix of the list.
pub const PHOTO_DAYS_AAD_LABEL: &[u8] = b"beebeeb-photo-days-aad-v1";
/// Largest list, before it is sealed.
pub const MAX_PHOTO_DAYS_BYTES: usize = 16 * 1024 * 1024;

const MAGIC: &[u8; 4] = b"BBPD";
const VERSION: u8 = 1;
/// magic(4) || version(1)
const HEADER_LEN: usize = 5;
const MIN_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// `HKDF-SHA256(salt = none, ikm = account key, info = PHOTO_DAYS_KEY_LABEL || account id)`. A local key: `FileKey` is
/// only the carrier type the raw AEAD takes.
fn derive_photo_days_key(master: &MasterKey, account_id: &str) -> Result<FileKey, CoreError> {
    if account_id.is_empty() {
        return Err(CoreError::InvalidInput("the account id is empty".into()));
    }
    let hk = Hkdf::<Sha256>::new(None, master.as_bytes());
    let mut info = Vec::with_capacity(PHOTO_DAYS_KEY_LABEL.len() + account_id.len());
    info.extend_from_slice(PHOTO_DAYS_KEY_LABEL);
    info.extend_from_slice(account_id.as_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .expect("HKDF-SHA256 expand for 32 bytes cannot fail");
    Ok(FileKey::from_bytes(*okm))
}

fn photo_days_aad(account_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PHOTO_DAYS_AAD_LABEL.len() + 4 + account_id.len() + 1);
    aad.extend_from_slice(PHOTO_DAYS_AAD_LABEL);
    aad.extend_from_slice(&(account_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad.push(VERSION);
    aad
}

/// Seal the list of the account `account_id`: `plaintext.len() + 33` bytes. More than [`MAX_PHOTO_DAYS_BYTES`] is
/// `InvalidInput`.
pub fn seal_photo_days(master: &MasterKey, account_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    if plaintext.len() > MAX_PHOTO_DAYS_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "a list of {} bytes exceeds the {MAX_PHOTO_DAYS_BYTES}-byte limit",
            plaintext.len()
        )));
    }
    let key = derive_photo_days_key(master, account_id)?;
    let frame = seal_raw_with_aad(&key, plaintext, &photo_days_aad(account_id))?;
    let mut out = Vec::with_capacity(HEADER_LEN + frame.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&frame);
    Ok(out)
}

/// Open a list sealed for `account_id` under `master`. Another kind of blob, another version or one that is too large
/// is `InvalidInput`; a wrong key, another account, a changed byte or a list that is cut off is `Decryption`. Either
/// way the client makes the list again.
pub fn open_photo_days(master: &MasterKey, account_id: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if sealed.get(..4) != Some(&MAGIC[..]) {
        return Err(CoreError::InvalidInput("not a list of days".into()));
    }
    if sealed.get(4) != Some(&VERSION) {
        return Err(CoreError::InvalidInput("unknown version of the list of days".into()));
    }
    if sealed.len() < MIN_LEN {
        return Err(CoreError::Decryption);
    }
    if sealed.len() - MIN_LEN > MAX_PHOTO_DAYS_BYTES {
        return Err(CoreError::InvalidInput(
            "the list of days exceeds the size limit".into(),
        ));
    }
    let key = derive_photo_days_key(master, account_id)?;
    open_raw_with_aad(&key, &sealed[HEADER_LEN..], &photo_days_aad(account_id)).map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "0b9f0d5e-6a0c-4f3e-9a53-0d1f5c7b2e11";
    const OTHER: &str = "0b9f0d5e-6a0c-4f3e-9a53-0d1f5c7b2e12";

    fn master() -> MasterKey {
        MasterKey::from_bytes([7u8; 32])
    }

    #[test]
    fn a_sealed_list_opens_for_its_own_account_only() {
        let sealed = seal_photo_days(&master(), ACCOUNT, b"days").unwrap();
        assert_eq!(&sealed[..5], b"BBPD\x01");
        assert_eq!(sealed.len(), 4 + MIN_LEN);
        assert_eq!(
            open_photo_days(&master(), ACCOUNT, &sealed).unwrap().as_slice(),
            b"days"
        );
        assert!(matches!(
            open_photo_days(&master(), OTHER, &sealed),
            Err(CoreError::Decryption)
        ));
        assert!(matches!(
            open_photo_days(&MasterKey::from_bytes([8u8; 32]), ACCOUNT, &sealed),
            Err(CoreError::Decryption)
        ));
    }

    #[test]
    fn a_changed_or_cut_off_list_does_not_open() {
        let sealed = seal_photo_days(&master(), ACCOUNT, b"days").unwrap();
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open_photo_days(&master(), ACCOUNT, &changed).is_err(), "byte {at}");
            assert!(
                open_photo_days(&master(), ACCOUNT, &sealed[..at]).is_err(),
                "cut at {at}"
            );
        }
    }

    #[test]
    fn no_account_and_too_much_are_refused() {
        assert!(matches!(
            seal_photo_days(&master(), "", b"days"),
            Err(CoreError::InvalidInput(_))
        ));
        assert!(matches!(
            seal_photo_days(&master(), ACCOUNT, &vec![0u8; MAX_PHOTO_DAYS_BYTES + 1]),
            Err(CoreError::InvalidInput(_))
        ));
    }
}
