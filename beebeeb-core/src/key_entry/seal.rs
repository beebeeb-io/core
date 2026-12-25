//! Pass's envelopes for the key entry's item, its vault's name and its vault key.
//!
//! - item, v2: `0x02 || u16 BE length || wrapped item key || item frame`; v1: `0x01 || item frame`
//! - vault name and vault key: `0x01 || frame`
//!
//! A frame is core's `nonce || ciphertext || tag` (AES-256-GCM). Each AAD is a label followed by the
//! raw bytes of the vault id (and item id), so an envelope moved to another vault or item does not open.

use rand::RngCore;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::KeyEntryError;
use super::item::{KeyEntry, KeyVaultMeta, to_secret_json};
use crate::encrypt::{open_raw_with_aad, seal_raw_with_aad};
use crate::kdf::FileKey;
use crate::product_keys::ProductKey;

// Pass's labels. Never change one.
pub(crate) const AAD_ITEM_V1: &[u8] = b"beebeeb/pass/item/v1";
pub(crate) const AAD_ITEM_V2: &[u8] = b"beebeeb/pass/item/v2";
pub(crate) const AAD_ITEM_KEY_V1: &[u8] = b"beebeeb/pass/item-key/v1";
pub(crate) const AAD_VAULT_META_V1: &[u8] = b"beebeeb/pass/vault-meta/v1";
pub(crate) const AAD_VAULT_KEY_V1: &[u8] = b"beebeeb/pass/vault-key/v1";

const V1: u8 = 1;
const V2: u8 = 2;
/// Server limit on one item's envelope.
pub const MAX_CIPHERTEXT: usize = 64 * 1024;

macro_rules! secret_key {
    ($name:ident, $debug:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            pub fn generate() -> Self {
                let mut key = Self([0u8; 32]);
                rand::rngs::OsRng.fill_bytes(&mut key.0);
                key
            }

            pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
                let key = Self(bytes);
                bytes.zeroize();
                key
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str($debug)
            }
        }
    };
}

secret_key!(VaultKey, "VaultKey([REDACTED])", "Random per-vault key.");
secret_key!(
    ItemKey,
    "ItemKey([REDACTED])",
    "Random per-item key (envelope v2). Keep it across edits: the item's attachments use it."
);

fn aad(label: &[u8], ids: &[&Uuid]) -> Vec<u8> {
    let mut a = label.to_vec();
    for id in ids {
        a.extend_from_slice(id.as_bytes());
    }
    a
}

fn frame(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyEntryError> {
    seal_raw_with_aad(&FileKey::from_bytes(*key), plaintext, aad).map_err(|_| KeyEntryError::Seal)
}

fn unframe(key: &[u8; 32], frame: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyEntryError> {
    open_raw_with_aad(&FileKey::from_bytes(*key), frame, aad)
        .map(Zeroizing::new)
        .map_err(|_| KeyEntryError::Open)
}

fn seal_v1(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyEntryError> {
    let mut out = vec![V1];
    out.extend_from_slice(&frame(key, plaintext, aad)?);
    Ok(out)
}

fn open_v1(key: &[u8; 32], envelope: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyEntryError> {
    match envelope.split_first() {
        Some((&V1, rest)) => unframe(key, rest, aad),
        _ => Err(KeyEntryError::Format),
    }
}

fn key_from(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyEntryError> {
    let mut key = Zeroizing::new([0u8; 32]);
    if raw.len() != key.len() {
        return Err(KeyEntryError::Format);
    }
    key.copy_from_slice(raw);
    Ok(key)
}

/// Seals the entry as a v2 envelope. Pass the item key [`open_item`] returned; a new item (or a v1
/// one) takes [`ItemKey::generate`].
pub fn seal_item(
    vault_key: &VaultKey,
    item_key: &ItemKey,
    vault_id: &Uuid,
    item_id: &Uuid,
    entry: &KeyEntry,
) -> Result<Vec<u8>, KeyEntryError> {
    let json = to_secret_json(entry)?;
    let ids = [vault_id, item_id];
    let wrapped = frame(vault_key.as_bytes(), item_key.as_bytes(), &aad(AAD_ITEM_KEY_V1, &ids))?;
    let body = frame(item_key.as_bytes(), &json, &aad(AAD_ITEM_V2, &ids))?;
    let len = u16::try_from(wrapped.len()).map_err(|_| KeyEntryError::Seal)?;
    let mut out = Vec::with_capacity(3 + wrapped.len() + body.len());
    out.push(V2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&body);
    if out.len() > MAX_CIPHERTEXT {
        return Err(KeyEntryError::TooLarge);
    }
    Ok(out)
}

/// Opens a v1 or v2 item envelope. The item key is `None` for v1. A wrong key, vault id or item id is
/// [`KeyEntryError::Open`].
pub fn open_item(
    vault_key: &VaultKey,
    vault_id: &Uuid,
    item_id: &Uuid,
    envelope: &[u8],
) -> Result<(KeyEntry, Option<ItemKey>), KeyEntryError> {
    let ids = [vault_id, item_id];
    if envelope.first() != Some(&V2) {
        let json = open_v1(vault_key.as_bytes(), envelope, &aad(AAD_ITEM_V1, &ids))?;
        return Ok((KeyEntry::from_json(&json)?, None));
    }
    let len = envelope.get(1..3).ok_or(KeyEntryError::Format)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let wrapped = envelope.get(3..3 + len).ok_or(KeyEntryError::Format)?;
    let raw = unframe(vault_key.as_bytes(), wrapped, &aad(AAD_ITEM_KEY_V1, &ids))?;
    let item_key = ItemKey::from_bytes(*key_from(&raw)?);
    let json = unframe(item_key.as_bytes(), &envelope[3 + len..], &aad(AAD_ITEM_V2, &ids))?;
    Ok((KeyEntry::from_json(&json)?, Some(item_key)))
}

pub fn seal_vault_meta(key: &VaultKey, vault_id: &Uuid, meta: &KeyVaultMeta) -> Result<Vec<u8>, KeyEntryError> {
    seal_v1(
        key.as_bytes(),
        &to_secret_json(meta)?,
        &aad(AAD_VAULT_META_V1, &[vault_id]),
    )
}

pub fn open_vault_meta(key: &VaultKey, vault_id: &Uuid, envelope: &[u8]) -> Result<KeyVaultMeta, KeyEntryError> {
    let json = open_v1(key.as_bytes(), envelope, &aad(AAD_VAULT_META_V1, &[vault_id]))?;
    serde_json::from_slice(&json).map_err(|_| KeyEntryError::Format)
}

/// Wraps a vault key for its owner. `pass_root` is `derive_product_key(master, Product::Pass)`.
pub fn wrap_vault_key(pass_root: &ProductKey, vault_id: &Uuid, key: &VaultKey) -> Result<Vec<u8>, KeyEntryError> {
    seal_v1(
        pass_root.as_bytes(),
        key.as_bytes(),
        &aad(AAD_VAULT_KEY_V1, &[vault_id]),
    )
}

pub fn unwrap_vault_key(pass_root: &ProductKey, vault_id: &Uuid, wrapped: &[u8]) -> Result<VaultKey, KeyEntryError> {
    let raw = open_v1(pass_root.as_bytes(), wrapped, &aad(AAD_VAULT_KEY_V1, &[vault_id]))?;
    Ok(VaultKey::from_bytes(*key_from(&raw)?))
}
