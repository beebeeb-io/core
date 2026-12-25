//! The keys of one product, for a page that hands them to the product's own wasm module (`beebeeb_core::product_keys`).
//! The page keeps the master key: a product's module gets a key that opens nothing of Drive or of another product.
//!
//! Both functions copy the master key, derive, and wipe their copies; the bytes that go back to the page are wiped here
//! when the call returns (`zeroing_alloc`). The page does the same with its copy, `key.fill(0)`, as soon as the module
//! has it. A master key that is not 32 bytes or a slug that cannot name a product throws `bad_input`.
use beebeeb_core::CoreError;
use beebeeb_core::kdf::MasterKey;
use beebeeb_core::product_keys::{ProductKey, derive_product_key_for, derive_records_key};
use wasm_bindgen::prelude::*;

fn derived(
    master_key: &[u8],
    slug: &str,
    derive: fn(&MasterKey, &str) -> Result<ProductKey, CoreError>,
) -> Result<Vec<u8>, JsError> {
    let master = crate::master_key_from_slice(master_key).map_err(|_| JsError::new("bad_input"))?;
    let key = derive(&master, slug).map_err(|error| {
        JsError::new(match error {
            CoreError::InvalidInput(_) => "bad_input",
            _ => "trouble",
        })
    })?;
    Ok(key.as_bytes().to_vec())
}

/// The 32-byte key of the product `slug`, from which that product derives its own keys. The same key as in the apps.
/// Not the key of its records: that is `deriveRecordsKey`.
#[wasm_bindgen(js_name = deriveProductKey)]
pub fn derive_product_key_js(
    #[wasm_bindgen(js_name = masterKey)] master_key: &[u8],
    slug: &str,
) -> Result<Vec<u8>, JsError> {
    derived(master_key, slug, derive_product_key_for)
}

/// The 32-byte key that seals the records of the product `slug`: `RecordsKey::from_bytes` of `beebeeb-records` in the
/// product's own module. A page that uses `RecordsRun` of this module does not need it.
#[wasm_bindgen(js_name = deriveRecordsKey)]
pub fn derive_records_key_js(
    #[wasm_bindgen(js_name = masterKey)] master_key: &[u8],
    slug: &str,
) -> Result<Vec<u8>, JsError> {
    derived(master_key, slug, derive_records_key)
}
