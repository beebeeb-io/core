//! `WasmProductKeys`: the keys of one app for one account, made by `WasmAccountKey.productKeys`
//! (`crate::account_key`). The master key is inside only when the app asked for Drive's files
//! (`withDrive`); without it the handle holds the app's own product key and records key and opens
//! nothing of Drive.
//!
//! `seal` encrypts the keys under a 32-byte key the host keeps apart from the blob (AES-256-GCM,
//! random nonce; core's `encrypt::seal_raw_with_aad`), with the slug, the account id and the format
//! version as associated data. `open` checks all of them and reads `withDrive` from the sealed
//! bytes; every fault is `keys_did_not_open`.
//!
//! The keys are wiped when the handle is freed (`free()`) or dropped. No age limit: it lives as
//! long as the app keeps it. No `Debug`.

use beebeeb_core::encrypt::{open_raw_with_aad, seal_raw_with_aad};
use beebeeb_core::kdf::{FileKey, MasterKey};
use beebeeb_core::product_keys::{derive_product_key_for, derive_records_key, is_product_slug};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::account_key::WasmAccountKey;

/// Stable error text: a blob of another seal key, another slug or account, another version, or one
/// whose bytes changed (one error).
pub const KEYS_DID_NOT_OPEN: &str = "keys_did_not_open";
/// Stable error text: `driveKey()` on a handle made without `withDrive`; the master key is not in it.
pub const DRIVE_NOT_ASKED: &str = "drive_not_asked";

/// Version of the sealed format, bound both in the associated data and as the first byte inside.
const SEAL_VERSION: u8 = 1;
/// Associated-data domain of a sealed `WasmProductKeys` payload: this, the version, the slug and
/// the account id, each with its length.
const SEAL_AAD: &[u8] = b"beebeeb.web-keys.seal.v1";
/// Flag bit in the second payload byte: the master key is inside.
const FLAG_WITH_DRIVE: u8 = 1;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 2;
const WITHOUT_DRIVE_LEN: usize = HEADER_LEN + 2 * KEY_LEN;
const WITH_DRIVE_LEN: usize = HEADER_LEN + 3 * KEY_LEN;
/// Longest account id, as the password copy takes it.
const MAX_ACCOUNT_ID_LEN: usize = 4 * 1024;

/// The keys of one app for one account: the product key, the records key and, only with
/// `withDrive`, the master key. Wiped on `free()` and drop. No `Debug`.
#[wasm_bindgen]
pub struct WasmProductKeys {
    product: Zeroizing<[u8; KEY_LEN]>,
    records: Zeroizing<[u8; KEY_LEN]>,
    drive: Option<Zeroizing<[u8; KEY_LEN]>>,
    slug: String,
    account_id: String,
}

fn valid_names(slug: &str, account_id: &str) -> bool {
    is_product_slug(slug) && !account_id.is_empty() && account_id.len() <= MAX_ACCOUNT_ID_LEN
}

/// `domain || version || u8 slug len || slug || u32 BE account id len || account id`.
fn associated_data(slug: &str, account_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SEAL_AAD.len() + 1 + 1 + slug.len() + 4 + account_id.len());
    aad.extend_from_slice(SEAL_AAD);
    aad.push(SEAL_VERSION);
    aad.push(slug.len() as u8);
    aad.extend_from_slice(slug.as_bytes());
    aad.extend_from_slice(&(account_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad
}

impl WasmProductKeys {
    fn from_master(master: &MasterKey, slug: &str, account_id: &str, with_drive: bool) -> Result<Self, &'static str> {
        if !valid_names(slug, account_id) {
            return Err("bad_input");
        }
        let product = derive_product_key_for(master, slug).map_err(|_| "trouble")?;
        let records = derive_records_key(master, slug).map_err(|_| "trouble")?;
        let mut product_bytes = Zeroizing::new([0u8; KEY_LEN]);
        product_bytes.copy_from_slice(product.as_bytes());
        let mut records_bytes = Zeroizing::new([0u8; KEY_LEN]);
        records_bytes.copy_from_slice(records.as_bytes());
        Ok(Self {
            product: product_bytes,
            records: records_bytes,
            drive: if with_drive { Some(master.to_bytes()) } else { None },
            slug: slug.to_owned(),
            account_id: account_id.to_owned(),
        })
    }

    fn drive_inner(&self) -> Result<Vec<u8>, &'static str> {
        self.drive
            .as_ref()
            .map(|key| key.as_slice().to_vec())
            .ok_or(DRIVE_NOT_ASKED)
    }

    fn seal_inner(&self, seal_key: &[u8]) -> Result<Vec<u8>, &'static str> {
        let key_bytes: [u8; KEY_LEN] = seal_key.try_into().map_err(|_| "invalid_input")?;
        let key = FileKey::from_bytes(key_bytes);
        let with_drive = self.drive.is_some();
        // A buffer that never grows: growing would leave the old one behind.
        let mut plain = Zeroizing::new(Vec::with_capacity(if with_drive {
            WITH_DRIVE_LEN
        } else {
            WITHOUT_DRIVE_LEN
        }));
        plain.push(SEAL_VERSION);
        plain.push(if with_drive { FLAG_WITH_DRIVE } else { 0 });
        plain.extend_from_slice(self.product.as_slice());
        plain.extend_from_slice(self.records.as_slice());
        if let Some(drive) = &self.drive {
            plain.extend_from_slice(drive.as_slice());
        }
        let aad = associated_data(&self.slug, &self.account_id);
        seal_raw_with_aad(&key, &plain, &aad).map_err(|_| "trouble")
    }

    fn open_inner(sealed: &[u8], seal_key: &[u8], slug: &str, account_id: &str) -> Result<Self, &'static str> {
        let key_bytes: [u8; KEY_LEN] = seal_key.try_into().map_err(|_| KEYS_DID_NOT_OPEN)?;
        if !valid_names(slug, account_id) {
            return Err(KEYS_DID_NOT_OPEN);
        }
        let key = FileKey::from_bytes(key_bytes);
        let aad = associated_data(slug, account_id);
        let plain = Zeroizing::new(open_raw_with_aad(&key, sealed, &aad).map_err(|_| KEYS_DID_NOT_OPEN)?);
        if plain.len() < HEADER_LEN || plain[0] != SEAL_VERSION {
            return Err(KEYS_DID_NOT_OPEN);
        }
        let flags = plain[1];
        if flags & !FLAG_WITH_DRIVE != 0 {
            return Err(KEYS_DID_NOT_OPEN);
        }
        let with_drive = flags & FLAG_WITH_DRIVE != 0;
        let expected = if with_drive { WITH_DRIVE_LEN } else { WITHOUT_DRIVE_LEN };
        if plain.len() != expected {
            return Err(KEYS_DID_NOT_OPEN);
        }
        let mut product = Zeroizing::new([0u8; KEY_LEN]);
        product.copy_from_slice(&plain[HEADER_LEN..HEADER_LEN + KEY_LEN]);
        let mut records = Zeroizing::new([0u8; KEY_LEN]);
        records.copy_from_slice(&plain[HEADER_LEN + KEY_LEN..HEADER_LEN + 2 * KEY_LEN]);
        let drive = with_drive.then(|| {
            let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
            bytes.copy_from_slice(&plain[HEADER_LEN + 2 * KEY_LEN..WITH_DRIVE_LEN]);
            bytes
        });
        Ok(Self {
            product,
            records,
            drive,
            slug: slug.to_owned(),
            account_id: account_id.to_owned(),
        })
    }
}

/// `WasmAccountKey.productKeys`: derive the keys of the app named by `slug` for `account_id`, with
/// the master key inside only when `withDrive` is true. Throws `bad_input` for a slug that cannot
/// name an app or an empty or over-long account id, and `account_key_expired` when the handle is
/// past its ten minutes.
pub(crate) fn product_keys(
    account: &mut WasmAccountKey,
    slug: &str,
    account_id: &str,
    with_drive: bool,
) -> Result<WasmProductKeys, JsError> {
    let master = account.master_key()?;
    WasmProductKeys::from_master(master, slug, account_id, with_drive).map_err(JsError::new)
}

#[wasm_bindgen]
impl WasmProductKeys {
    /// The 32-byte product key of this app, the same in every app of that slug
    /// (`beebeeb_core::product_keys::derive_product_key_for`).
    #[wasm_bindgen(js_name = productKey)]
    pub fn product_key(&self) -> Vec<u8> {
        self.product.as_slice().to_vec()
    }

    /// The 32-byte key that seals this app's encrypted records
    /// (`beebeeb_core::product_keys::derive_records_key`).
    #[wasm_bindgen(js_name = recordsKey)]
    pub fn records_key(&self) -> Vec<u8> {
        self.records.as_slice().to_vec()
    }

    /// The 32-byte master key, for Drive's own functions. Throws `drive_not_asked` when the handle
    /// was made without `withDrive`: the master key is not inside it.
    #[wasm_bindgen(js_name = driveKey)]
    pub fn drive_key(&self) -> Result<Vec<u8>, JsError> {
        self.drive_inner().map_err(JsError::new)
    }

    /// Seal these keys under a 32-byte `sealKey` the host keeps apart from the blob: AES-256-GCM
    /// with a random nonce, bound to this app's slug, its account id and the format version.
    /// Throws `invalid_input` for a seal key that is not 32 bytes.
    pub fn seal(&self, seal_key: &[u8]) -> Result<Vec<u8>, JsError> {
        self.seal_inner(seal_key).map_err(JsError::new)
    }

    /// Open a blob made by `seal` for this `slug` and `accountId` with the same 32-byte `sealKey`.
    /// `withDrive` is read from inside the blob. Throws `keys_did_not_open` for another seal key,
    /// slug, account or version, or for changed or shortened bytes.
    #[wasm_bindgen(js_name = open)]
    pub fn open(sealed: &[u8], seal_key: &[u8], slug: &str, account_id: &str) -> Result<WasmProductKeys, JsError> {
        Self::open_inner(sealed, seal_key, slug, account_id).map_err(JsError::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: [u8; KEY_LEN] = [7u8; KEY_LEN];
    const SEAL: [u8; KEY_LEN] = [9u8; KEY_LEN];

    fn handle(with_drive: bool) -> WasmProductKeys {
        let master = MasterKey::from_bytes(MASTER);
        WasmProductKeys::from_master(&master, "drive", "acct-1", with_drive).unwrap()
    }

    #[test]
    fn keys_seal_and_open_again_for_the_same_slug_and_account() {
        let master = MasterKey::from_bytes(MASTER);
        let product = derive_product_key_for(&master, "drive").unwrap();
        let records = derive_records_key(&master, "drive").unwrap();
        for with_drive in [false, true] {
            let keys = handle(with_drive);
            assert_eq!(keys.product_key(), product.as_bytes().to_vec());
            assert_eq!(keys.records_key(), records.as_bytes().to_vec());
            let sealed = keys.seal_inner(&SEAL).unwrap();
            let opened = WasmProductKeys::open_inner(&sealed, &SEAL, "drive", "acct-1").unwrap();
            assert_eq!(opened.product_key(), keys.product_key());
            assert_eq!(opened.records_key(), keys.records_key());
            if with_drive {
                assert_eq!(opened.drive_inner().unwrap(), MASTER.to_vec());
            } else {
                assert_eq!(opened.drive_inner().err(), Some(DRIVE_NOT_ASKED));
                assert!(opened.drive.is_none(), "the master key is not inside without withDrive");
            }
        }
        // Two seals of the same keys differ: the nonce is fresh.
        let keys = handle(true);
        assert_ne!(keys.seal_inner(&SEAL).unwrap(), keys.seal_inner(&SEAL).unwrap());
    }

    #[test]
    fn another_slug_account_or_seal_key_does_not_open() {
        let sealed = handle(true).seal_inner(&SEAL).unwrap();
        let seal: &[u8] = &SEAL;
        let other_key = [8u8; KEY_LEN];
        let short_key = [9u8; KEY_LEN - 1];
        let cases: [(&[u8], &str, &str); 5] = [
            (seal, "pass", "acct-1"),
            (seal, "drive", "acct-2"),
            (&other_key[..], "drive", "acct-1"),
            (&short_key[..], "drive", "acct-1"),
            (seal, "Drive", "acct-1"),
        ];
        for (key, slug, account_id) in cases {
            assert_eq!(
                WasmProductKeys::open_inner(&sealed, key, slug, account_id).err(),
                Some(KEYS_DID_NOT_OPEN),
                "{slug} / {account_id}"
            );
        }
    }

    #[test]
    fn changed_bytes_do_not_open() {
        let sealed = handle(false).seal_inner(&SEAL).unwrap();
        for index in [0, sealed.len() / 2, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[index] ^= 1;
            assert_eq!(
                WasmProductKeys::open_inner(&changed, &SEAL, "drive", "acct-1").err(),
                Some(KEYS_DID_NOT_OPEN),
                "byte {index}"
            );
        }
        assert_eq!(
            WasmProductKeys::open_inner(&sealed[..sealed.len() - 1], &SEAL, "drive", "acct-1").err(),
            Some(KEYS_DID_NOT_OPEN),
            "shortened"
        );
        let mut longer = sealed.clone();
        longer.push(0);
        assert_eq!(
            WasmProductKeys::open_inner(&longer, &SEAL, "drive", "acct-1").err(),
            Some(KEYS_DID_NOT_OPEN),
            "extended"
        );
    }
}
