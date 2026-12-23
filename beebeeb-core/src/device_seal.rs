//! The master key sealed for one device: under a random secret the app keeps in the system's own
//! key store, bound to the account id, so the app stores a master key without ever holding its bytes.
//!
//! ```text
//! seal_key = HKDF-SHA256 (ikm = device secret (32 random bytes), no salt, info = "beebeeb/device-seal/v1/key")
//! sealed   = AES-256-GCM (seal_key, random 96-bit nonce, master key (32),
//!                         aad = "beebeeb/device-seal/v1" || version || u32 BE len || account id)
//! blob     = version (1) || nonce (12) || ciphertext (32) || tag (16)            = 61 bytes
//! ```
//!
//! The secret is random, not a password or a PIN: there is no slow derivation here. Another
//! secret, another account and an edited blob are the same error ([`CoreError::Decryption`]).
//! Pure functions: no I/O.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::kdf::MasterKey;

/// HKDF info that derives the sealing key from the device secret.
pub(crate) const DEVICE_SEAL_KEY_INFO: &[u8] = b"beebeeb/device-seal/v1/key";
/// AES-GCM associated-data domain of the sealed master key.
pub(crate) const DEVICE_SEAL_AAD_DOMAIN: &[u8] = b"beebeeb/device-seal/v1";

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// The exact size of the device secret.
pub const DEVICE_SECRET_LEN: usize = 32;
/// The exact size of a version-1 blob.
pub const SEALED_LEN: usize = 1 + NONCE_LEN + KEY_LEN + TAG_LEN;
const MAX_ACCOUNT_ID_LEN: usize = 4 * 1024;

/// `domain || version || u32 BE len || account id (UTF-8)`: the blob cannot move to another
/// account or be read as another version.
fn associated_data(account_id: &str) -> Result<Vec<u8>, CoreError> {
    if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_LEN {
        return Err(CoreError::InvalidInput(format!(
            "the account id must be 1 to {MAX_ACCOUNT_ID_LEN} bytes"
        )));
    }
    let len =
        u32::try_from(account_id.len()).map_err(|_| CoreError::InvalidInput("the account id is too long".into()))?;
    let mut aad = Vec::with_capacity(DEVICE_SEAL_AAD_DOMAIN.len() + 1 + 4 + account_id.len());
    aad.extend_from_slice(DEVICE_SEAL_AAD_DOMAIN);
    aad.push(VERSION);
    aad.extend_from_slice(&len.to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    Ok(aad)
}

fn seal_key(device_secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if device_secret.len() != DEVICE_SECRET_LEN {
        return Err(CoreError::InvalidInput(format!(
            "the device secret must be {DEVICE_SECRET_LEN} bytes"
        )));
    }
    // A buffer that was never filled is no secret.
    if device_secret.iter().fold(0u8, |all, byte| all | byte) == 0 {
        return Err(CoreError::InvalidInput("the device secret must be random bytes".into()));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, device_secret)
        .expand(DEVICE_SEAL_KEY_INFO, &mut *key)
        .map_err(|_| CoreError::Kdf("device-seal key derivation failed".into()))?;
    Ok(key)
}

/// Seals `master` under `device_secret`, bound to `account_id` (the lowercase user id from
/// `GET /auth/me`), with a fresh random nonce.
pub fn seal_master_key(master: &MasterKey, device_secret: &[u8], account_id: &str) -> Result<Vec<u8>, CoreError> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| CoreError::Encryption(format!("OS randomness unavailable: {e}")))?;
    seal_with(master, device_secret, account_id, &nonce)
}

fn seal_with(
    master: &MasterKey,
    device_secret: &[u8],
    account_id: &str,
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CoreError> {
    let aad = associated_data(account_id)?;
    let key = seal_key(device_secret)?;
    let cipher =
        Aes256Gcm::new_from_slice(&*key).map_err(|_| CoreError::Encryption("invalid device-seal key".into()))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: master.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Encryption("device sealing failed".into()))?;
    let mut bytes = Vec::with_capacity(SEALED_LEN);
    bytes.push(VERSION);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&sealed);
    if bytes.len() != SEALED_LEN {
        return Err(CoreError::Encryption("device-seal blob has the wrong size".into()));
    }
    Ok(bytes)
}

/// Opens a blob of [`seal_master_key`]. Every refusal is [`CoreError::Decryption`]: another
/// secret, another account, another version or length, or an edited blob.
pub fn open_master_key(sealed: &[u8], device_secret: &[u8], account_id: &str) -> Result<MasterKey, CoreError> {
    if sealed.len() != SEALED_LEN || sealed[0] != VERSION {
        return Err(CoreError::Decryption);
    }
    let (nonce, ciphertext) = sealed[1..].split_at(NONCE_LEN);
    let aad = associated_data(account_id).map_err(|_| CoreError::Decryption)?;
    let key = seal_key(device_secret).map_err(|_| CoreError::Decryption)?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| CoreError::Decryption)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Decryption)?,
    );
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    if plain.len() != KEY_LEN {
        return Err(CoreError::Decryption);
    }
    bytes.copy_from_slice(&plain);
    Ok(MasterKey::from_zeroizing(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS_JSON: &str = include_str!("../../test-vectors/device_keys.json");
    const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
    const SECRET: [u8; 32] = [0x22; 32];

    fn master() -> MasterKey {
        MasterKey::from_bytes([0x11; 32])
    }

    #[test]
    fn the_vectors_are_reproduced_and_opened() {
        let document: serde_json::Value = serde_json::from_str(VECTORS_JSON).unwrap();
        let rows = document["device_seals"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "a vector row was added or removed");
        assert_eq!(SEALED_LEN, 61);
        for row in rows {
            let hex_of = |field: &str| hex::decode(row[field].as_str().unwrap()).unwrap();
            let key: [u8; 32] = hex_of("master_key").try_into().unwrap();
            let nonce: [u8; NONCE_LEN] = hex_of("nonce").try_into().unwrap();
            let secret = hex_of("device_secret");
            let account = row["account_id"].as_str().unwrap();
            let sealed = seal_with(&MasterKey::from_bytes(key), &secret, account, &nonce).unwrap();
            assert_eq!(sealed, hex_of("sealed"));
            assert_eq!(*open_master_key(&sealed, &secret, account).unwrap().to_bytes(), key);
        }
    }

    #[test]
    fn every_refusal_to_open_is_one_error() {
        let sealed = seal_master_key(&master(), &SECRET, ACCOUNT).unwrap();
        assert_ne!(sealed, seal_master_key(&master(), &SECRET, ACCOUNT).unwrap());
        assert_eq!(
            *open_master_key(&sealed, &SECRET, ACCOUNT).unwrap().to_bytes(),
            [0x11; 32]
        );
        for (secret, account) in [
            (&[0x23u8; 32][..], ACCOUNT),
            (&[0u8; 32][..], ACCOUNT),
            (&SECRET[..31], ACCOUNT),
            (&SECRET[..], "another-account"),
            (&SECRET[..], ""),
        ] {
            assert!(matches!(
                open_master_key(&sealed, secret, account),
                Err(CoreError::Decryption)
            ));
        }
        for at in 0..SEALED_LEN {
            let mut edited = sealed.clone();
            edited[at] ^= 1;
            assert!(
                matches!(open_master_key(&edited, &SECRET, ACCOUNT), Err(CoreError::Decryption)),
                "byte {at} was accepted"
            );
        }
        for len in [0, 1, SEALED_LEN - 1, SEALED_LEN + 1] {
            let mut bytes = sealed.clone();
            bytes.resize(len, 0);
            assert!(matches!(
                open_master_key(&bytes, &SECRET, ACCOUNT),
                Err(CoreError::Decryption)
            ));
        }
    }

    #[test]
    fn a_secret_that_is_none_and_an_empty_account_are_refused() {
        for (secret, account) in [
            (&[0u8; 32][..], ACCOUNT),
            (&SECRET[..31], ACCOUNT),
            (&[0x22u8; 33][..], ACCOUNT),
            (&[0x22u8; 0][..], ACCOUNT),
            (&SECRET[..], ""),
        ] {
            assert!(matches!(
                seal_master_key(&master(), secret, account),
                Err(CoreError::InvalidInput(_))
            ));
        }
    }
}
