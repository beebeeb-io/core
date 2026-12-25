//! Fixed-label subkeys for products that store data outside the file tree.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CoreError;
use crate::kdf::MasterKey;

pub(crate) const PASS_KEY_INFO: &[u8] = b"beebeeb/product/pass/v1";
pub(crate) const CHAT_KEY_INFO: &[u8] = b"beebeeb/product/chat/v1";
/// HKDF `info` of a product key made from the slug: this, then the slug, then [`PRODUCT_KEY_INFO_END`]. The two labels
/// above are this pattern written out, so a product has one key whichever way it is asked for.
pub(crate) const PRODUCT_KEY_INFO: &[u8] = b"beebeeb/product/";
pub(crate) const PRODUCT_KEY_INFO_END: &[u8] = b"/v1";
/// HKDF `info` of the key that seals a product's encrypted records: this label, then the product slug.
pub(crate) const RECORDS_KEY_INFO: &[u8] = b"beebeeb/records/v1/";
/// The start of the associated data of a sealed record (`beebeeb-records` adds the product, the id and the version).
pub const RECORDS_AAD_DOMAIN: &[u8] = b"beebeeb/records/v1";
/// Longest product slug.
const MAX_SLUG: usize = 32;

/// A product whose non-file-tree data has its own fixed-label subkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Pass,
    Chat,
}

impl Product {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Pass => PASS_KEY_INFO,
            Self::Chat => CHAT_KEY_INFO,
        }
    }
}

/// Opaque product key. It is wiped on drop and cannot be cloned.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ProductKey {
    bytes: [u8; 32],
}

impl ProductKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl std::fmt::Debug for ProductKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProductKey([REDACTED])")
    }
}

/// Derive a product-specific subkey from the account master key.
pub fn derive_product_key(master_key: &MasterKey, product: Product) -> Result<ProductKey, CoreError> {
    let hk = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(product.label(), &mut *key)
        .map_err(|_| CoreError::Kdf("product-key derivation failed".into()))?;
    Ok(ProductKey { bytes: *key })
}

/// Derive the key of the product named by `slug`, from which the product derives its own keys.
///
/// The same bytes as [`derive_product_key`] for the products that have a fixed label, so a new product needs no change
/// here. A slug holds no `/`, so no slug gives the label of another product or of another purpose.
pub fn derive_product_key_for(master_key: &MasterKey, slug: &str) -> Result<ProductKey, CoreError> {
    if !is_product_slug(slug) {
        return Err(CoreError::InvalidInput("product slug".into()));
    }
    let hk = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[PRODUCT_KEY_INFO, slug.as_bytes(), PRODUCT_KEY_INFO_END], &mut *key)
        .map_err(|_| CoreError::Kdf("product-key derivation failed".into()))?;
    Ok(ProductKey { bytes: *key })
}

/// Whether `slug` can name a product: a lower-case letter, then lower-case letters, digits and dashes; 32 at most.
pub fn is_product_slug(slug: &str) -> bool {
    slug.len() <= MAX_SLUG
        && slug.starts_with(|c: char| c.is_ascii_lowercase())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Derive the key that seals the encrypted records of one product.
///
/// The product is a slug, not a [`Product`]: a new product needs no change here.
pub fn derive_records_key(master_key: &MasterKey, slug: &str) -> Result<ProductKey, CoreError> {
    if !is_product_slug(slug) {
        return Err(CoreError::InvalidInput("product slug".into()));
    }
    let hk = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[RECORDS_KEY_INFO, slug.as_bytes()], &mut *key)
        .map_err(|_| CoreError::Kdf("records-key derivation failed".into()))?;
    Ok(ProductKey { bytes: *key })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::MasterKey;

    #[test]
    fn product_subkeys_are_fixed_and_separated() {
        let master = MasterKey::from_bytes([7u8; 32]);
        let pass = derive_product_key(&master, Product::Pass).unwrap();
        let chat = derive_product_key(&master, Product::Chat).unwrap();
        assert_ne!(pass.as_bytes(), chat.as_bytes());
        assert_eq!(
            pass.as_bytes(),
            derive_product_key(&master, Product::Pass).unwrap().as_bytes()
        );
    }

    /// Known answers computed outside Rust (crypto review, P3), with
    /// Python's `hmac`/`hashlib` as RFC 5869 HKDF-SHA256, no salt:
    /// `hkdf(ikm=bytes([7])*32, info=b"beebeeb/product/pass/v1", L=32)`, and
    /// the same for `chat`. A changed label or derivation fails here.
    #[test]
    fn product_subkeys_match_the_known_answers() {
        let master = MasterKey::from_bytes([7u8; 32]);
        let hex = |key: ProductKey| key.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(derive_product_key(&master, Product::Pass).unwrap()),
            "c92036abc16bf2d550a6a140f8c2b5c2eacb0fe7b5f686c3adc75f17f1cd8cc8"
        );
        assert_eq!(
            hex(derive_product_key(&master, Product::Chat).unwrap()),
            "982ab04e45602d584d3e9b958286d25993d84e965f123f866a9582e349ad7cad"
        );
    }

    #[test]
    fn a_slug_gives_the_same_key_as_the_fixed_label() {
        let master = MasterKey::from_bytes([7u8; 32]);
        for (product, slug) in [(Product::Pass, "pass"), (Product::Chat, "chat")] {
            assert_eq!(
                derive_product_key(&master, product).unwrap().as_bytes(),
                derive_product_key_for(&master, slug).unwrap().as_bytes(),
                "{slug}"
            );
        }
    }

    /// Computed outside Rust, as the known answers above, with the label `beebeeb/product/example/v1`.
    #[test]
    fn a_product_without_a_fixed_label_matches_the_known_answer() {
        let key = derive_product_key_for(&MasterKey::from_bytes([7u8; 32]), "example").unwrap();
        let hex: String = key.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5c885840fc2ef86fc02fbfac96d20b0097388281211210e052b619e4be58b46e");
    }

    #[test]
    fn records_keys_are_separated_per_product_and_from_the_product_keys() {
        let master = MasterKey::from_bytes([7u8; 32]);
        let one = derive_records_key(&master, "example").unwrap();
        let two = derive_records_key(&master, "chat").unwrap();
        assert_ne!(one.as_bytes(), two.as_bytes());
        assert_ne!(
            two.as_bytes(),
            derive_product_key(&master, Product::Chat).unwrap().as_bytes()
        );
        assert_eq!(
            one.as_bytes(),
            derive_records_key(&master, "example").unwrap().as_bytes()
        );
        assert_ne!(
            one.as_bytes(),
            derive_product_key_for(&master, "example").unwrap().as_bytes()
        );
    }

    #[test]
    fn only_a_plain_slug_names_a_product() {
        let master = MasterKey::from_bytes([7u8; 32]);
        for good in ["a", "example", "two-fa2", &"a".repeat(32)] {
            assert!(is_product_slug(good), "{good}");
        }
        for bad in ["", "Example", "2fa", "-a", "a/b", "a b", "a\0", "é", &"a".repeat(33)] {
            assert!(!is_product_slug(bad), "{bad:?}");
            assert!(derive_records_key(&master, bad).is_err(), "{bad:?}");
            assert!(derive_product_key_for(&master, bad).is_err(), "{bad:?}");
        }
    }
}
