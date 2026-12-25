//! Name sealers for the web that keep what the current record holds
//! (client-version-commitment 01). Wrappers only: the rules are
//! `beebeeb_core::encrypt::encrypt_name_carrying_version`, `add_name_day` and
//! `beebeeb_core::restore_seal::seal_restored_name`.

use super::*;

/// Rename through the item key alone (shared-folder members): open the current
/// name with `file_key`, then seal the new name carrying its chunk format,
/// version commitment and its day. A legacy name stays a plain seal.
#[wasm_bindgen(js_name = encryptNameCarryingVersion)]
pub fn encrypt_name_carrying_version(
    file_key: &[u8],
    filename: &str,
    mime_type: Option<String>,
    current_name_encrypted: &str,
) -> Result<String, JsError> {
    let key = file_key_from_slice(file_key)?;
    let current = encrypt::decrypt_name_metadata_with_key(&key, current_name_encrypted)
        .map_err(|e| JsError::new(&e.to_string()))?;
    encrypt::encrypt_name_carrying_version(&key, filename, mime_type.as_deref(), &current)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// A day from JS as whole milliseconds. NaN and infinity are refused: as an
/// integer they would read as a real moment.
pub(crate) fn taken_ms_from_js(taken_ms: f64) -> Result<i64, JsError> {
    if !taken_ms.is_finite() {
        return Err(JsError::new("the day must be a number of milliseconds"));
    }
    Ok(taken_ms.floor() as i64)
}

/// Put the day a photo was taken (milliseconds since 1970, UTC) into a sealed
/// name that has none; every other field stays. A name that has a day comes back
/// unchanged. Throws on a name that was never sealed, one this key does not open
/// and a day outside the years 1900 to 2200.
#[wasm_bindgen(js_name = addNameDay)]
pub fn add_name_day(file_key: &[u8], name_encrypted: &str, taken_ms: f64) -> Result<String, JsError> {
    let key = file_key_from_slice(file_key)?;
    encrypt::add_name_day(&key, name_encrypted, taken_ms_from_js(taken_ms)?).map_err(|e| JsError::new(&e.to_string()))
}

/// The name to publish when restoring a version, or `undefined` when nothing is
/// protected. Throws when the restored version is unprotected but the row has a
/// commitment. `listedMetadataEncrypted` are the sealed names of every listed
/// version.
#[wasm_bindgen(js_name = encryptNameForRestore)]
pub fn encrypt_name_for_restore(
    target: &WasmWriteTarget,
    filename: &str,
    mime_type: Option<String>,
    restored_metadata_encrypted: &str,
    listed_metadata_encrypted: Vec<String>,
) -> Result<Option<String>, JsError> {
    beebeeb_core::restore_seal::seal_restored_name(
        &target.inner,
        filename,
        mime_type.as_deref(),
        restored_metadata_encrypted,
        &listed_metadata_encrypted,
    )
    .map_err(|e| JsError::new(&e.to_string()))
}
