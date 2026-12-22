//! Sealing records for the account. The key, the envelope and its padding belong to `beebeeb-records`; this file only
//! puts our own content in and takes it out.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::MasterKey;
use beebeeb_records::{Edit, OpenError, Product, RecordsKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::OtpError;
use crate::item::Record;

/// Our name on the server: in the addresses, in the key and in every envelope.
pub(crate) const PRODUCT: &str = "twofa";

/// The largest content that fits in one record.
pub(crate) const MAX_BODY_BYTES: usize = beebeeb_records::MAX_BODY_BYTES;

/// What a sealed record turned out to be.
pub(crate) enum Opened {
    /// `s` is its edit counter; `mine`: this phone made that edit.
    Record { s: u64, mine: bool, record: Box<Record> },
    /// Sealed by a newer version of the app, in a way we do not know.
    Newer,
    /// Sealed with our key, but what is in it is not ours.
    Damaged,
    /// Another key, or other bytes than were sealed.
    Unreadable,
}

/// Seals and opens the records of one account for this phone.
pub(crate) struct Sealer {
    key: RecordsKey,
    device: Uuid,
}

impl Sealer {
    pub(crate) fn new(master_key: &MasterKey, device_id: &str) -> Result<Self, OtpError> {
        let product = Product::new(PRODUCT).map_err(|_| OtpError::internal("product"))?;
        Ok(Self {
            key: RecordsKey::derive(master_key, &product).map_err(|_| OtpError::internal("records key"))?,
            device: Uuid::parse_str(device_id).map_err(|_| OtpError::internal("device id"))?,
        })
    }

    /// `body` must not be longer than `MAX_BODY_BYTES`.
    pub(crate) fn seal(&self, id: &str, s: u64, body: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, OtpError> {
        let id = Uuid::parse_str(id).map_err(|_| OtpError::internal("record id"))?;
        let edit = Edit {
            counter: s,
            device: self.device,
            body,
        };
        beebeeb_records::seal(&self.key, id, &edit).map_err(|_| OtpError::internal("sealing a record"))
    }

    /// Opens what the account holds for `id`, in base64.
    pub(crate) fn open(&self, id: Uuid, ciphertext: &str) -> Opened {
        let Ok(envelope) = BASE64.decode(ciphertext) else {
            return Opened::Unreadable;
        };
        match beebeeb_records::open(&self.key, id, &envelope) {
            Ok(edit) => match Record::read(&edit.body) {
                Ok(record) => Opened::Record {
                    s: edit.counter,
                    mine: edit.device == self.device,
                    record: Box::new(record),
                },
                Err(_) => Opened::Damaged,
            },
            Err(OpenError::Newer) => Opened::Newer,
            Err(OpenError::Unreadable) => Opened::Unreadable,
        }
    }

    /// Something only this key opens, to keep in the vault: with it the phone notices that the account has another
    /// master key than last time. It holds nothing.
    pub(crate) fn key_check(&self) -> Result<String, OtpError> {
        let nothing = Edit {
            counter: 0,
            device: self.device,
            body: Zeroizing::new(Vec::new()),
        };
        beebeeb_records::seal(&self.key, Uuid::nil(), &nothing)
            .map(|envelope| BASE64.encode(envelope))
            .map_err(|_| OtpError::internal("sealing the key check"))
    }

    /// Whether this key made that check.
    pub(crate) fn made(&self, key_check: &str) -> bool {
        BASE64
            .decode(key_check)
            .is_ok_and(|envelope| beebeeb_records::open(&self.key, Uuid::nil(), &envelope).is_ok())
    }
}
