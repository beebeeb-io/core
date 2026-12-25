//! The PIN of an app's own lock: a salted, slow check record. It answers one question on the
//! device, "is this the PIN that was set here?", and unwraps nothing: no key is derived from a PIN.
//!
//! ```text
//! hash   = Argon2id v19 (PIN digits, salt, 64 MiB, t = 3, p = 1, 32 bytes out,
//!                        associated data = "beebeeb/app-pin/v1")
//! record = version (1) || salt (32) || hash (32)                                 = 65 bytes
//! ```
//!
//! The cost is not stored: version 1 means these numbers, and a reader accepts no others. A PIN
//! has few digits, so the record is stored only in the system's own key store, never in a plain
//! file, and every wrong try counts towards [`wait_after_ms`].

use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::CoreError;
pub use crate::screen_lock::wait_after_ms;

/// Argon2id associated data: its own domain, so the output is never another derivation's.
pub(crate) const APP_PIN_LABEL: &[u8] = b"beebeeb/app-pin/v1";

/// The fewest digits of a PIN.
pub const MIN_DIGITS: usize = 4;
/// The most digits of a PIN.
pub const MAX_DIGITS: usize = 12;

const VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const HASH_LEN: usize = 32;
/// The exact size of a version-1 record.
pub const RECORD_LEN: usize = 1 + SALT_LEN + HASH_LEN;
const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const LANES: u32 = 1;

fn is_pin(pin: &str) -> bool {
    (MIN_DIGITS..=MAX_DIGITS).contains(&pin.len()) && pin.bytes().all(|byte| byte.is_ascii_digit())
}

fn stretch(pin: &str, salt: &[u8]) -> Result<Zeroizing<[u8; HASH_LEN]>, CoreError> {
    let data = argon2::AssociatedData::new(APP_PIN_LABEL)
        .map_err(|e| CoreError::Kdf(format!("invalid argon2 associated data: {e}")))?;
    let params = argon2::ParamsBuilder::new()
        .m_cost(MEMORY_KIB)
        .t_cost(ITERATIONS)
        .p_cost(LANES)
        .output_len(HASH_LEN)
        .data(data)
        .build()
        .map_err(|e| CoreError::Kdf(format!("invalid argon2 params: {e}")))?;
    let mut memory = crate::kdf::allocate_argon_memory(params.block_count())?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut output = Zeroizing::new([0u8; HASH_LEN]);
    argon2
        .hash_password_into_with_memory(pin.as_bytes(), salt, &mut *output, memory.as_mut_slice())
        .map_err(|e| CoreError::Kdf(format!("argon2 hashing failed: {e}")))?;
    Ok(output)
}

/// Makes the record for a new PIN of 4 to 12 ASCII digits, under a fresh random salt. An
/// `Err(Kdf)` means "no record" (no memory for Argon2id): never retry at a lower cost.
pub fn hash(pin: &str) -> Result<Vec<u8>, CoreError> {
    let mut salt = [0u8; SALT_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|e| CoreError::Encryption(format!("OS randomness unavailable: {e}")))?;
    hash_with(pin, &salt)
}

fn hash_with(pin: &str, salt: &[u8; SALT_LEN]) -> Result<Vec<u8>, CoreError> {
    if !is_pin(pin) {
        return Err(CoreError::InvalidInput(format!(
            "a PIN is {MIN_DIGITS} to {MAX_DIGITS} digits"
        )));
    }
    let hash = stretch(pin, salt)?;
    let mut record = Vec::with_capacity(RECORD_LEN);
    record.push(VERSION);
    record.extend_from_slice(salt);
    record.extend_from_slice(&*hash);
    Ok(record)
}

/// Whether `pin` is the PIN of `record`, compared in constant time. Text that is no PIN is
/// `false`. A record of another length or version is [`CoreError::InvalidInput`]: the PIN has to
/// be set again, and that is not a wrong try. Neither is an `Err(Kdf)` (no memory for Argon2id).
pub fn matches(pin: &str, record: &[u8]) -> Result<bool, CoreError> {
    if record.len() != RECORD_LEN || record[0] != VERSION {
        return Err(CoreError::InvalidInput("the PIN record cannot be read".into()));
    }
    if !is_pin(pin) {
        return Ok(false);
    }
    let (salt, stored) = record[1..].split_at(SALT_LEN);
    let hash = stretch(pin, salt)?;
    Ok(bool::from(hash.as_slice().ct_eq(stored)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS_JSON: &str = include_str!("../../test-vectors/device_keys.json");

    #[test]
    fn the_vectors_are_reproduced_and_matched() {
        let document: serde_json::Value = serde_json::from_str(VECTORS_JSON).unwrap();
        let rows = document["app_pins"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "a vector row was added or removed");
        assert_eq!(RECORD_LEN, 65);
        for row in rows {
            let hex_of = |field: &str| hex::decode(row[field].as_str().unwrap()).unwrap();
            let salt: [u8; SALT_LEN] = hex_of("salt").try_into().unwrap();
            let pin = row["pin"].as_str().unwrap();
            let record = hash_with(pin, &salt).unwrap();
            assert_eq!(record, hex_of("record"));
            assert!(matches(pin, &record).unwrap());
        }
    }

    #[test]
    fn another_pin_does_not_match_and_two_records_differ() {
        let record = hash("0420").unwrap();
        assert_ne!(record, hash("0420").unwrap(), "the salt is random");
        assert!(!matches("0421", &record).unwrap());
        assert!(!matches("420", &record).unwrap());
        assert!(!matches("", &record).unwrap());
    }

    #[test]
    fn only_4_to_12_ascii_digits_are_a_pin() {
        for pin in [
            "",
            "123",
            "1234567890123",
            "12a4",
            "12 34",
            "-1234",
            "\u{661}\u{662}\u{663}\u{664}",
        ] {
            let error = hash(pin).unwrap_err();
            assert!(matches!(&error, CoreError::InvalidInput(_)));
            assert_eq!(error.to_string(), "invalid input: a PIN is 4 to 12 digits");
        }
        assert!(is_pin("1234") && is_pin("123456789012"));
    }

    #[test]
    fn another_version_or_length_is_an_error_and_not_a_wrong_pin() {
        let mut record = vec![0u8; RECORD_LEN];
        assert!(matches("1234", &record).is_err());
        record[0] = 2;
        assert!(matches("1234", &record).is_err());
        record[0] = VERSION;
        assert!(matches("1234", &record[..RECORD_LEN - 1]).is_err());
        record.push(0);
        assert!(matches("1234", &record).is_err());
        assert!(matches("1234", &[]).is_err());
    }
}
