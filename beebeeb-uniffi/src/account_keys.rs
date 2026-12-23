//! The master key on one device: sealed for the app's own storage, compared, and its public key;
//! the word check of the 12 words; and the PIN of an app's own lock. The rules are core's
//! `device_seal`, `recovery` and `app_pin`.

use super::*;
use beebeeb_core::{app_pin, device_seal, opaque};

#[uniffi::export]
impl MasterKeyHandle {
    /// The master key sealed for this device, for the app to store. `device_secret` is 32 random
    /// bytes the app makes once and keeps in the system's own key store, apart from the blob;
    /// `account_id` is the lowercase user id from `GET /auth/me`.
    pub fn seal_for_device(&self, device_secret: Vec<u8>, account_id: String) -> Result<Vec<u8>, CryptoError> {
        let secret = Zeroizing::new(device_secret);
        self.with_key(|mk| device_seal::seal_master_key(mk, &secret, &account_id))?
            .map_err(Into::into)
    }

    /// Opens what `seal_for_device` made. Another secret, another account and changed bytes are
    /// one error, `Decryption`.
    #[uniffi::constructor]
    pub fn open_device_seal(
        sealed: Vec<u8>,
        device_secret: Vec<u8>,
        account_id: String,
    ) -> Result<Arc<Self>, CryptoError> {
        let secret = Zeroizing::new(device_secret);
        Ok(Self::new(device_seal::open_master_key(&sealed, &secret, &account_id)?))
    }

    /// The account's X25519 public key, 32 bytes. Not secret: the server and the people who share
    /// with this account have it too.
    pub fn x25519_public_key(&self) -> Result<Vec<u8>, CryptoError> {
        self.with_key(|mk| opaque::derive_x25519_public(&opaque::derive_x25519_private(mk)).to_vec())
    }

    /// Whether both handles hold the same master key, compared in constant time.
    pub fn is_same_key(&self, other: Arc<MasterKeyHandle>) -> Result<bool, CryptoError> {
        // One lock at a time: `other` may be this very handle.
        let mine = self.with_key(|mk| mk.to_bytes())?;
        other.with_key(|mk| mk.is_same_key(&mine))
    }
}

/// Whether `word` is one of the words a master key is made of: spaces around it and capitals do
/// not matter. The start of a word is not a word.
#[uniffi::export]
pub fn is_master_key_word(word: String) -> bool {
    recovery::is_phrase_word(&Zeroizing::new(word))
}

/// The record of a new app PIN (4 to 12 digits), for the system's own key store. Slow on purpose:
/// call it off the main thread.
#[uniffi::export]
pub fn app_pin_hash(pin: String) -> Result<Vec<u8>, CryptoError> {
    Ok(app_pin::hash(&Zeroizing::new(pin))?)
}

/// Whether `pin` is the PIN of the record `hash`. An error is not a wrong PIN: `InvalidInput` is a
/// record that cannot be read, `Kdf` a phone without enough free memory. Slow on purpose.
#[uniffi::export]
pub fn app_pin_matches(pin: String, hash: Vec<u8>) -> Result<bool, CryptoError> {
    Ok(app_pin::matches(&Zeroizing::new(pin), &hash)?)
}

/// How long to wait after this many wrong PINs in a row, in milliseconds, counted from the last one.
#[uniffi::export]
pub fn app_pin_wait_ms(failures: u32) -> u64 {
    app_pin::wait_after_ms(failures)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn handle(byte: u8) -> Arc<MasterKeyHandle> {
        MasterKeyHandle::new(kdf::MasterKey::from_bytes([byte; 32]))
    }

    #[test]
    fn a_sealed_key_opens_as_the_same_key() {
        let key = handle(7);
        let sealed = key.seal_for_device(vec![1; 32], ACCOUNT.into()).unwrap();
        let opened = MasterKeyHandle::open_device_seal(sealed.clone(), vec![1; 32], ACCOUNT.into()).unwrap();
        assert!(key.is_same_key(opened).unwrap());
        assert!(matches!(
            MasterKeyHandle::open_device_seal(sealed, vec![2; 32], ACCOUNT.into()),
            Err(CryptoError::Decryption)
        ));
        assert!(key.seal_for_device(vec![0; 32], ACCOUNT.into()).is_err());
    }

    #[test]
    fn a_handle_compares_with_itself_and_with_another() {
        let key = handle(7);
        assert!(key.is_same_key(Arc::clone(&key)).unwrap());
        assert!(key.is_same_key(handle(7)).unwrap());
        assert!(!key.is_same_key(handle(8)).unwrap());
    }

    #[test]
    fn the_public_key_belongs_to_the_private_one() {
        let key = handle(7);
        let private = key.derive_x25519_private().unwrap();
        assert_eq!(key.x25519_public_key().unwrap(), derive_x25519_public(private).unwrap());
    }

    #[test]
    fn the_12_words_are_read_with_capitals_and_spaces() {
        let typed = format!("  {}\n", PHRASE.to_uppercase().replace(' ', "\u{a0} "));
        let exact = MasterKeyHandle::from_recovery_phrase(PHRASE.into()).unwrap();
        assert!(
            exact
                .is_same_key(MasterKeyHandle::from_recovery_phrase(typed).unwrap())
                .unwrap()
        );
        assert!(is_master_key_word(" Abandon ".into()));
        assert!(!is_master_key_word("aband".into()));
    }
}
