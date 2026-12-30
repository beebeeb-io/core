//! Two-factor codes for the Beebeeb 2FA app (`beebeeb_otp`), behind the feature `otp`. Thin: every rule and the
//! promises to the apps are in `beebeeb-otp/README.md`; this module converts, calls and hands the errors on.
//!
//! Setup keys, links, codes, passwords, the vault key and the bytes of files cross as [`SecretString`] and
//! [`SecretBytes`]: plain `String` and `Data` (`ByteArray`) for the apps, wiped on this side.

mod import;
mod pass;
mod sync;
mod types;
mod vault;

use beebeeb_otp as otp;

use self::types::OtpOptions;
use crate::{SecretBytes, SecretString};

/// 32 random bytes, for the Keychain or the Keystore.
#[uniffi::export]
pub fn otp_new_vault_key() -> SecretBytes {
    let mut key = otp::new_vault_key();
    std::mem::take(&mut *key).into()
}

/// A random UUID. Keep it where no backup and no move to another phone brings it along.
#[uniffi::export]
pub fn otp_new_device_id() -> String {
    otp::new_device_id()
}

/// Time-based, 30 seconds, SHA-1, 6 digits.
#[uniffi::export]
pub fn otp_default_options() -> OtpOptions {
    otp::default_options().into()
}

/// A code the way it is shown: "482 916", "482 9167", "4829 1673".
#[uniffi::export]
pub fn otp_spaced(code: SecretString) -> SecretString {
    otp::spaced(&code.into_zeroizing()).into()
}
