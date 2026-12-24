//! The sealed photo preview (`preview_sealed`). The format is
//! `beebeeb_core::photo_preview`; this module only converts.

use beebeeb_core::photo_preview;
use wasm_bindgen::prelude::*;

use crate::file_key_from_slice;

/// Seal a file's BlurHash into the text for `preview_sealed`: always 124
/// base64url characters. `fileKey` is the 32-byte key the thumbnail is sealed
/// with, `fileId` the server's id (lowercase). Throws when `blurhash` is not a
/// BlurHash of at most 64 characters: upload the thumbnail without a preview.
#[wasm_bindgen(js_name = sealPhotoPreview)]
pub fn seal_photo_preview(file_key: &[u8], file_id: &str, blurhash: &str) -> Result<String, JsError> {
    let key = file_key_from_slice(file_key)?;
    photo_preview::seal_photo_preview(&key, file_id, blurhash).map_err(|e| JsError::new(&e.to_string()))
}

/// Open a `preview_sealed` text and return the BlurHash. Throws when it is not
/// this file's preview: show none.
#[wasm_bindgen(js_name = openPhotoPreview)]
pub fn open_photo_preview(file_key: &[u8], file_id: &str, preview_sealed: &str) -> Result<String, JsError> {
    let key = file_key_from_slice(file_key)?;
    photo_preview::open_photo_preview(&key, file_id, preview_sealed).map_err(|e| JsError::new(&e.to_string()))
}
