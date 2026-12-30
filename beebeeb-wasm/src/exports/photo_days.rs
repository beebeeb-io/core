//! The day a photo was taken (`beebeeb_core::taken_day`) and the sealed list of days that the browser keeps
//! (`beebeeb_core::photo_days`). This module only converts.

use beebeeb_core::taken_day::{self, TakenDay};
use beebeeb_core::{CoreError, photo_days};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** When a photo or video was taken: one of `ms` and `local`, or neither when only `moov` is there. */
export interface TakenDayFound {
  /** The moment, in milliseconds since 1970 in UTC. */
  ms?: number;
  /** What the clock said, without a zone: "2025-06-15T15:06:40". Read it in the zone of this device. */
  local?: string;
  /** A video: its day stands in its `moov` box, for `takenDayFromMoov`. `ms` or `local` is then what the name says. */
  moov?: true;
}
"#;

#[derive(Default, Serialize)]
struct TakenDayFound {
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    moov: bool,
}

fn found(day: Option<TakenDay>, moov: bool) -> Result<JsValue, JsError> {
    let mut found = TakenDayFound {
        moov,
        ..TakenDayFound::default()
    };
    match day {
        Some(TakenDay::At(ms)) => found.ms = Some(ms as f64),
        Some(TakenDay::Local(time)) => found.local = Some(time.format("%Y-%m-%dT%H:%M:%S").to_string()),
        None if !moov => return Ok(JsValue::UNDEFINED),
        None => {}
    }
    serde_wasm_bindgen::to_value(&found).map_err(|_| JsError::new("trouble"))
}

/// The day in the first 262,144 bytes of a file, else in its name; `undefined` when neither has one. `nowMs` is
/// `Date.now()`: a day after tomorrow is no day.
#[wasm_bindgen(js_name = takenDayFromHead, unchecked_return_type = "TakenDayFound | undefined")]
pub fn taken_day_from_head(
    head: &[u8],
    name: &str,
    #[wasm_bindgen(js_name = nowMs)] now_ms: f64,
) -> Result<JsValue, JsError> {
    let now_ms = now_ms as i64;
    let day = taken_day::from_head(head, now_ms).or_else(|| taken_day::from_name(name, now_ms));
    found(day, taken_day::is_video_head(head))
}

/// The day in the `moov` box of a video, given from the box's own header on; `undefined` when it has none.
#[wasm_bindgen(js_name = takenDayFromMoov, unchecked_return_type = "TakenDayFound | undefined")]
pub fn taken_day_from_moov(moov: &[u8], #[wasm_bindgen(js_name = nowMs)] now_ms: f64) -> Result<JsValue, JsError> {
    found(taken_day::from_moov(moov, now_ms as i64), false)
}

fn refused(error: CoreError) -> JsError {
    JsError::new(&error.to_string())
}

/// Seal the list of days of this account, to keep it in the browser. At most 16 MB.
#[wasm_bindgen(js_name = sealPhotoDays)]
pub fn seal_photo_days(
    #[wasm_bindgen(js_name = masterKey)] master_key: &[u8],
    #[wasm_bindgen(js_name = accountId)] account_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let master = crate::master_key_from_slice(master_key)?;
    photo_days::seal_photo_days(&master, account_id, plaintext).map_err(refused)
}

/// Open the list of days of this account. Throws when it is not this account's list or was changed: make it again.
#[wasm_bindgen(js_name = openPhotoDays)]
pub fn open_photo_days(
    #[wasm_bindgen(js_name = masterKey)] master_key: &[u8],
    #[wasm_bindgen(js_name = accountId)] account_id: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let master = crate::master_key_from_slice(master_key)?;
    let opened = photo_days::open_photo_days(&master, account_id, sealed).map_err(refused)?;
    Ok(opened.to_vec())
}
