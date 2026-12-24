//! The key entry of Beebeeb Pass: the item titled "Beebeeb Pass" that holds an account's 12 words.
//!
//! The format is Pass's (`crates/beebeeb-pass` in the pass repo, `model.rs`, `envelope.rs`, `upgrade.rs`
//! at commit 385fabcd), byte for byte. Only what this one entry needs is here. No new format, label or
//! AAD is invented for the bytes Pass already writes; the three labels below derive the ids of things
//! made from now on.
//!
//! Order of use: find the entries among the items of the person's own vaults, [`pick`] one that already
//! holds proven words ([`KeyEntry::proven_words`]) or make a new one in a new vault, [`fold`] the others
//! into it, [`KeyEntry::apply`] an update, seal it with [`seal_item`]. The words never go into a vault or
//! an entry that was there without them. [`FixedIds`] gives the ids of a new vault, entry and field, so two clients that create
//! at the same moment meet on one id instead of leaving two.
//!
//! Nothing here prints a word, a password or a key, and errors carry none.

mod item;
mod merge;
mod seal;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use seal::{AAD_ITEM_KEY_V1, AAD_ITEM_V1, AAD_ITEM_V2, AAD_VAULT_KEY_V1, AAD_VAULT_META_V1};

pub use item::{Attachment, Field, KeyEntry, KeyEntryUpdate, KeyVaultMeta, Passkey, Section};
pub use merge::{Candidate, FoldReport, fold, pick};
pub use seal::{
    ItemKey, MAX_CIPHERTEXT, VaultKey, open_item, open_vault_meta, seal_item, seal_vault_meta, unwrap_vault_key,
    wrap_vault_key,
};

use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::kdf::MasterKey;
use crate::product_keys::ProductKey;
use crate::recovery::{normalize_phrase, recover_from_phrase};

/// Title of the key entry.
pub const KEY_ENTRY_TITLE: &str = "Beebeeb Pass";

/// The field holding the 12 words.
pub const FIELD_WORDS: &str = "Master key";
pub const FIELD_EMAIL: &str = "Email";
pub const FIELD_PASSWORD: &str = "Password";
pub const FIELD_API_BASE: &str = "API base";
pub const FIELD_USER_ID: &str = "User ID";
pub const FIELD_CREATED: &str = "Created";

// HKDF-SHA256 labels under the Pass subkey (no salt). Never change one: a new derivation gets `/v2`.
pub(crate) const VAULT_ID_LABEL: &[u8] = b"beebeeb/pass/key-entry/vault-id/v1";
pub(crate) const ITEM_ID_LABEL: &[u8] = b"beebeeb/pass/key-entry/item-id/v1";
/// `info = label || field name` (UTF-8).
pub(crate) const FIELD_ID_LABEL: &[u8] = b"beebeeb/pass/key-entry/field-id/v1";

/// Why a key-entry call failed. Carries no data, so it cannot carry a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyEntryError {
    #[error("words_do_not_match")]
    WordsDoNotMatch,
    #[error("key entry does not open")]
    Open,
    #[error("key entry has an unknown format")]
    Format,
    #[error("key entry is too large")]
    TooLarge,
    #[error("key entry could not be sealed")]
    Seal,
}

/// The ids of a key vault, entry and fields made from now on, derived from the Pass subkey. Valid
/// version 8 UUIDs. The server cannot link them to the key. A vault, entry or field that already
/// exists keeps its id.
pub struct FixedIds {
    pass_root: Zeroizing<[u8; 32]>,
}

impl FixedIds {
    /// `pass_root` is `derive_product_key(master, Product::Pass)`.
    pub fn derive(pass_root: &ProductKey) -> Self {
        Self {
            pass_root: Zeroizing::new(*pass_root.as_bytes()),
        }
    }

    /// The id of the vault made for the entry, unless the account has a vault with this id already.
    pub fn vault_id(&self) -> Uuid {
        self.id(&[VAULT_ID_LABEL])
    }

    pub fn item_id(&self) -> Uuid {
        self.id(&[ITEM_ID_LABEL])
    }

    /// The id of the field named `name` when it is added to the entry.
    pub fn field_id(&self, name: &str) -> Uuid {
        self.id(&[FIELD_ID_LABEL, name.as_bytes()])
    }

    fn id(&self, info: &[&[u8]]) -> Uuid {
        let mut b = [0u8; 16];
        Hkdf::<Sha256>::new(None, &self.pass_root[..])
            .expand_multi_info(info, &mut b)
            .expect("16 bytes is a valid HKDF-SHA256 length");
        b[6] = (b[6] & 0x0f) | 0x80; // version 8
        b[8] = (b[8] & 0x3f) | 0x80; // RFC 9562 variant
        Uuid::from_bytes(b)
    }
}

impl std::fmt::Debug for FixedIds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixedIds([REDACTED])")
    }
}

/// The 12 words open `master`: core's derivation after normalising, compared in constant time. A
/// malformed phrase is a mismatch too.
pub fn prove_words(master: &MasterKey, words: &str) -> Result<(), KeyEntryError> {
    use subtle::ConstantTimeEq;
    let typed = recover_from_phrase(&normalize_phrase(words)).map_err(|_| KeyEntryError::WordsDoNotMatch)?;
    if bool::from(typed.as_bytes().ct_eq(master.as_bytes())) {
        Ok(())
    } else {
        Err(KeyEntryError::WordsDoNotMatch)
    }
}
