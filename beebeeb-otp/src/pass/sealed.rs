//! Opening what Beebeeb Pass seals: the key of a vault and an item. The labels and the layout are those of Pass; every
//! frame inside is core's `nonce(12) || AES-256-GCM || tag(16)`.

use beebeeb_core::encrypt::open_raw_with_aad;
use beebeeb_core::kdf::FileKey;
use beebeeb_core::product_keys::ProductKey;
use uuid::Uuid;
use zeroize::Zeroizing;

const VERSION_1: u8 = 1;
const VERSION_2: u8 = 2;

const VAULT_KEY: &[u8] = b"beebeeb/pass/vault-key/v1";
const ITEM_1: &[u8] = b"beebeeb/pass/item/v1";
const ITEM_2: &[u8] = b"beebeeb/pass/item/v2";
const ITEM_KEY: &[u8] = b"beebeeb/pass/item-key/v1";

/// The key of a vault: `0x01 || frame` under the key of Pass. `None`: it cannot be opened.
pub(super) fn open_vault_key(root: &ProductKey, vault: Uuid, sealed: &[u8]) -> Option<FileKey> {
    let (&VERSION_1, frame) = sealed.split_first()? else {
        return None;
    };
    open_key(
        &FileKey::from_bytes(*root.as_bytes()),
        frame,
        &label(VAULT_KEY, &[vault]),
    )
}

/// The JSON of an item. Version 1 is `0x01 || frame` under the key of the vault. Version 2 is
/// `0x02 || length (2 bytes, high one first) || frame with the item's own key || frame under that key`.
/// `None`: it cannot be opened, also when it is of another version.
pub(super) fn open_item(key: &FileKey, vault: Uuid, item: Uuid, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let ids = [vault, item];
    match sealed.split_first()? {
        (&VERSION_1, frame) => open(key, frame, &label(ITEM_1, &ids)),
        (&VERSION_2, rest) => {
            let (length, rest) = rest.split_first_chunk::<2>()?;
            let (own_key, frame) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
            let own_key = open_key(key, own_key, &label(ITEM_KEY, &ids))?;
            open(&own_key, frame, &label(ITEM_2, &ids))
        }
        _ => None,
    }
}

fn open_key(key: &FileKey, frame: &[u8], aad: &[u8]) -> Option<FileKey> {
    let opened = open(key, frame, aad)?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    if opened.len() != bytes.len() {
        return None;
    }
    bytes.copy_from_slice(&opened);
    Some(FileKey::from_bytes(*bytes))
}

/// Core refuses a frame that is too short before it cuts it.
fn open(key: &FileKey, frame: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    open_raw_with_aad(key, frame, aad).ok().map(Zeroizing::new)
}

/// The associated data: the label and the bytes of the ids.
fn label(name: &[u8], ids: &[Uuid]) -> Vec<u8> {
    let mut label = name.to_vec();
    for id in ids {
        label.extend_from_slice(id.as_bytes());
    }
    label
}

#[cfg(test)]
pub(super) mod tests {
    use beebeeb_core::encrypt::seal_raw_with_aad;
    use beebeeb_core::kdf::MasterKey;
    use beebeeb_core::product_keys::{Product, derive_product_key};

    use super::*;

    // Made with the AES-256-GCM and HKDF of OpenSSL, not by this crate: nonce 00 01 .. 0b, vault id 1, item id 2. The
    // item of version 1 is also the known answer of Pass itself.
    /// 32 times 42, under the key of Pass that belongs to the master key of 32 times 7.
    const KNOWN_VAULT_KEY: &str = "01000102030405060708090a0bd212f6e8908aa9bf01bd14a420cd3c7cf04ab7d2a442457a23c1e951464bc5ebc7633a76eb74b0bfe6032d0f25269f4b";
    /// `{"hello":"pass"}` under 32 times 7.
    const KNOWN_ITEM_1: &str =
        "01000102030405060708090a0b63a381157165b66b4d9095fd912b4e87e6a93c9f7d0b99c97cc99b32573be78f";
    /// The same under a key of its own, 32 times 9.
    const KNOWN_ITEM_2: &str = "02003c000102030405060708090a0b1188e0791400d0407ebbec95eb5165f3e835bf87116b7e381fc76ab387de640c36c98aabd9a1e95877f990cd215d1bbd000102030405060708090a0b9173f3a7502345c7a5745cfea3b0e749d022f018230af12e1ae753791478201b";
    const KNOWN_JSON: &[u8] = br#"{"hello":"pass"}"#;

    pub(in crate::pass) fn seal_vault_key(root: &ProductKey, vault: Uuid, key: &[u8; 32]) -> Vec<u8> {
        let root = FileKey::from_bytes(*root.as_bytes());
        let mut sealed = vec![VERSION_1];
        sealed.extend(seal_raw_with_aad(&root, key, &label(VAULT_KEY, &[vault])).unwrap());
        sealed
    }

    pub(in crate::pass) fn seal_item(key: &[u8; 32], vault: Uuid, item: Uuid, json: &[u8]) -> Vec<u8> {
        let own_key = [9u8; 32];
        let ids = [vault, item];
        let wrapped = seal_raw_with_aad(&FileKey::from_bytes(*key), &own_key, &label(ITEM_KEY, &ids)).unwrap();
        let mut sealed = vec![VERSION_2];
        sealed.extend(u16::try_from(wrapped.len()).unwrap().to_be_bytes());
        sealed.extend(wrapped);
        sealed.extend(seal_raw_with_aad(&FileKey::from_bytes(own_key), json, &label(ITEM_2, &ids)).unwrap());
        sealed
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn id(number: u128) -> Uuid {
        Uuid::from_u128(number)
    }

    #[test]
    fn the_known_vault_key_opens() {
        let root = derive_product_key(&MasterKey::from_bytes([7; 32]), Product::Pass).unwrap();
        let sealed = unhex(KNOWN_VAULT_KEY);
        assert_eq!(open_vault_key(&root, id(1), &sealed).unwrap().as_bytes(), &[42; 32]);
        assert!(open_vault_key(&root, id(2), &sealed).is_none());
        let other = derive_product_key(&MasterKey::from_bytes([8; 32]), Product::Pass).unwrap();
        assert!(open_vault_key(&other, id(1), &sealed).is_none());
    }

    #[test]
    fn the_known_items_open() {
        let key = FileKey::from_bytes([7; 32]);
        for known in [KNOWN_ITEM_1, KNOWN_ITEM_2] {
            let sealed = unhex(known);
            assert_eq!(open_item(&key, id(1), id(2), &sealed).unwrap().as_slice(), KNOWN_JSON);
            assert!(open_item(&key, id(2), id(1), &sealed).is_none());
            for length in 0..sealed.len() {
                assert!(open_item(&key, id(1), id(2), &sealed[..length]).is_none());
            }
            let mut other_version = sealed;
            other_version[0] = 3;
            assert!(open_item(&key, id(1), id(2), &other_version).is_none());
        }
    }
}
