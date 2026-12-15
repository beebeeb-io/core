//! The password copy of the master key: the master key sealed under a key derived from the
//! account password, bound to the account id, so the server can keep a copy it cannot open.
//!
//! ```text
//! stretch = Argon2id v19 (password bytes, salt, 256 MiB, t = 4, p = 2, 32 bytes out,
//!                         associated data = "beebeeb/password-wrap/v1/stretch")
//! wrap_key = HKDF-SHA256 (ikm = stretch, no salt, info = "beebeeb/password-wrap/v1/key")
//! sealed  = AES-256-GCM (wrap_key, random 96-bit nonce, master key (32),
//!                        aad = "beebeeb/password-wrap/v1" || u32 BE len || account id || header)
//! header  = version (1) || salt (32)
//! blob    = header (33) || nonce (12) || ciphertext (32) || tag (16)            = 93 bytes
//! ```
//!
//! The cost is not stored: version 1 means these numbers, and a reader refuses any other version
//! or length. The version byte and the salt are authenticated. A wrong password, another account
//! and an edited blob are the same error ([`CoreError::Decryption`]). Whoever holds the blob can test
//! password guesses at the cost of one canonical Argon2id run per guess, so the server hands it
//! out only briefly after a password sign-in (see the wire calls in `account_flows`).
//! Pure functions: no I/O.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::kdf::MasterKey;
use crate::CoreError;

/// Argon2id associated data of the stretch: its own domain, so the output is never another
/// derivation's for the same password and salt.
pub(crate) const PASSWORD_WRAP_STRETCH_LABEL: &[u8] = b"beebeeb/password-wrap/v1/stretch";
/// HKDF info that derives the sealing key from the stretch.
pub(crate) const PASSWORD_WRAP_KEY_INFO: &[u8] = b"beebeeb/password-wrap/v1/key";
/// AES-GCM associated-data domain of the sealed master key.
pub(crate) const PASSWORD_WRAP_AAD_DOMAIN: &[u8] = b"beebeeb/password-wrap/v1";

const VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + SALT_LEN;
/// The exact size of a version-1 blob.
pub const WRAP_LEN: usize = HEADER_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;
const MAX_ACCOUNT_ID_LEN: usize = 4 * 1024;

/// The sealed copy: opaque bytes. `Debug` prints the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordWrap {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for PasswordWrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordWrap")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

impl PasswordWrap {
    /// The bytes to store or send.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Reads stored bytes. Only a version-1 length and version byte are accepted; anything else
    /// is [`CoreError::Decryption`], the same error as a wrong password.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != WRAP_LEN || bytes[0] != VERSION {
            return Err(CoreError::Decryption);
        }
        Ok(Self { bytes: bytes.to_vec() })
    }
}

/// `domain || u32 BE len || account id (UTF-8) || header`: the blob cannot move to another
/// account or have its version or salt edited.
fn associated_data(account_id: &str, header: &[u8]) -> Result<Vec<u8>, CoreError> {
    if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_LEN {
        return Err(CoreError::InvalidInput(format!(
            "the account id must be 1 to {MAX_ACCOUNT_ID_LEN} bytes"
        )));
    }
    let len =
        u32::try_from(account_id.len()).map_err(|_| CoreError::InvalidInput("the account id is too long".into()))?;
    let mut aad = Vec::with_capacity(PASSWORD_WRAP_AAD_DOMAIN.len() + 4 + account_id.len() + header.len());
    aad.extend_from_slice(PASSWORD_WRAP_AAD_DOMAIN);
    aad.extend_from_slice(&len.to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad.extend_from_slice(header);
    Ok(aad)
}

/// Argon2id v19 at core's canonical cost (256 MiB, 4 iterations, 2 lanes, 32 bytes out: the
/// master-key derivation's numbers, not a parameter here) with the wrap's own associated data.
fn stretch_bytes(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    use crate::kdf::{allocate_argon_memory, MK_ITERATIONS, MK_MEMORY_KIB, MK_PARALLELISM};
    let data = argon2::AssociatedData::new(PASSWORD_WRAP_STRETCH_LABEL)
        .map_err(|e| CoreError::Kdf(format!("invalid argon2 associated data: {e}")))?;
    let params = argon2::ParamsBuilder::new()
        .m_cost(MK_MEMORY_KIB)
        .t_cost(MK_ITERATIONS)
        .p_cost(MK_PARALLELISM)
        .output_len(32)
        .data(data)
        .build()
        .map_err(|e| CoreError::Kdf(format!("invalid argon2 params: {e}")))?;
    let mut memory = allocate_argon_memory(params.block_count())?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(password, salt, &mut *output, memory.as_mut_slice())
        .map_err(|e| CoreError::Kdf(format!("argon2 hashing failed: {e}")))?;
    Ok(output)
}

fn wrap_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    if password.is_empty() {
        return Err(CoreError::InvalidInput("the password must not be empty".into()));
    }
    // Exactly the bytes the sign-in hands to OPAQUE: no normalization.
    let stretched = stretch_bytes(password.as_bytes(), salt)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &*stretched)
        .expand(PASSWORD_WRAP_KEY_INFO, &mut *key)
        .map_err(|_| CoreError::Kdf("password-wrap key derivation failed".into()))?;
    Ok(key)
}

/// Seals `master` under `password`, bound to `account_id` (the lowercase user id from
/// `GET /auth/me`), with a fresh random salt and nonce. An `Err` means there is no copy: never retry
/// at a lower cost.
pub fn wrap_master_key(master: &MasterKey, password: &str, account_id: &str) -> Result<PasswordWrap, CoreError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let mut rng = rand::rngs::OsRng;
    rng.try_fill_bytes(&mut salt)
        .and_then(|()| rng.try_fill_bytes(&mut nonce))
        .map_err(|e| CoreError::Encryption(format!("OS randomness unavailable: {e}")))?;
    wrap_with(master, password, account_id, &salt, &nonce)
}

fn wrap_with(
    master: &MasterKey,
    password: &str,
    account_id: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<PasswordWrap, CoreError> {
    let mut bytes = Vec::with_capacity(WRAP_LEN);
    bytes.push(VERSION);
    bytes.extend_from_slice(salt);
    let aad = associated_data(account_id, &bytes)?;
    let key = wrap_key(password, salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&*key).map_err(|_| CoreError::Encryption("invalid password-wrap key".into()))?;
    let plain = master.to_bytes();
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plain.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Encryption("password-wrap sealing failed".into()))?;
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&sealed);
    if bytes.len() != WRAP_LEN {
        return Err(CoreError::Encryption("password-wrap blob has the wrong size".into()));
    }
    Ok(PasswordWrap { bytes })
}

/// Opens the copy. A wrong password, another account and an edited blob are one error
/// ([`CoreError::Decryption`]); an `Err(Kdf)` means Argon2id could not run (no memory).
pub fn open_master_key(wrap: &PasswordWrap, password: &str, account_id: &str) -> Result<MasterKey, CoreError> {
    if wrap.bytes.len() != WRAP_LEN || wrap.bytes[0] != VERSION {
        return Err(CoreError::Decryption);
    }
    let (header, rest) = wrap.bytes.split_at(HEADER_LEN);
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let aad = associated_data(account_id, header).map_err(|_| CoreError::Decryption)?;
    if password.is_empty() {
        return Err(CoreError::Decryption);
    }
    let key = wrap_key(password, &header[1..])?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| CoreError::Decryption)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: &aad })
            .map_err(|_| CoreError::Decryption)?,
    );
    let key_bytes: [u8; 32] = plain.as_slice().try_into().map_err(|_| CoreError::Decryption)?;
    Ok(MasterKey::from_zeroizing(Zeroizing::new(key_bytes)))
}

#[cfg(test)]
#[path = "password_wrap_tests.rs"]
mod tests;
