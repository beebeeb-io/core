//! The keys of a shared folder: its own (custody) and those of the items in it.

use crate::{Endpoint, Method, request::component};
use serde::{Deserialize, Serialize};

/// The most item keys one read or one publication carries.
pub const KEYS_PER_CALL: usize = 1000;

/// The folder's key, sealed for the reader; `owner_wrapped_folder_key` is the owner's.
#[derive(Clone, Deserialize)]
pub struct Custody {
    #[serde(default)]
    pub owner_wrapped_folder_key: Option<String>,
    #[serde(flatten)]
    pub extra: super::ExtraFields,
}
crate::redacted_debug!(Custody; show: []; hide: [owner_wrapped_folder_key, extra]);

/// One item's key, sealed under the folder key (base64).
#[derive(Clone, Serialize, Deserialize)]
pub struct ItemKey {
    pub file_id: String,
    pub encrypted_file_key: String,
}
crate::redacted_debug!(ItemKey; show: [file_id]; hide: [encrypted_file_key]);

#[derive(Debug, Clone, Deserialize)]
pub struct KeyPage {
    pub keys: Vec<ItemKey>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Publish {
    pub format: &'static str,
    pub keys: Vec<ItemKey>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Published {
    pub written: u64,
    pub skipped: u64,
}

/// The owner's own copy of the key of an item somebody else added (base64).
#[derive(Clone, Serialize)]
pub struct OwnerKey {
    pub owner_wrapped_file_key: String,
}
crate::redacted_debug!(OwnerKey; show: []; hide: [owner_wrapped_file_key]);

/// `adopted` is false when the item has an owner's copy already: that one stays.
#[derive(Debug, Clone, Deserialize)]
pub struct OwnerKeyKept {
    pub adopted: bool,
}

pub fn custody(folder_id: &str) -> Endpoint<(), Custody> {
    Endpoint::new(
        Method::Get,
        format!("/api/v1/shared-folders/{}", component(folder_id)),
        false,
    )
}

pub fn keys(folder_id: &str, cursor: Option<&str>) -> Endpoint<(), KeyPage> {
    let mut path = format!(
        "/api/v1/shared-folders/{}/keys?limit={KEYS_PER_CALL}",
        component(folder_id)
    );
    if let Some(cursor) = cursor {
        path.push_str("&cursor=");
        path.push_str(&component(cursor));
    }
    Endpoint::new(Method::Get, path, false)
}

pub fn keep_owner_key(file_id: &str) -> Endpoint<OwnerKey, OwnerKeyKept> {
    Endpoint::new(
        Method::Post,
        format!("/api/v1/files/{}/owner-key", component(file_id)),
        true,
    )
}

/// Insert-only: a key the folder already holds for an item stays as it is.
pub fn publish(folder_id: &str) -> Endpoint<Publish, Published> {
    Endpoint::new(
        Method::Post,
        format!("/api/v1/shared-folders/{}/keys", component(folder_id)),
        true,
    )
}
