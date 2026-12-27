//! Key links: the owner's list, stopping one, the reader's sealed list, and the sealed bytes behind a link.

use crate::{Endpoint, Method, RawEndpoint, request::component};
use serde::Deserialize;

/// Room for the words of a refusal, however few bytes were asked.
const MAX_REFUSAL_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct KeyLink {
    pub link_id: String,
    pub file_id: String,
    pub product: String,
    /// Base64; sealed for the owner (core `key_links::open_label`).
    #[serde(default)]
    pub label_sealed: Option<String>,
    pub created_at: super::Timestamp,
    /// False: the file is in the Trash or being deleted.
    pub available: bool,
    pub file: LinkedFile,
}
#[derive(Debug, Clone, Deserialize)]
pub struct LinkedFile {
    pub name_encrypted: String,
    /// Opened bytes of the version the link is on.
    pub size_bytes: u64,
}
#[derive(Debug, Clone, Deserialize)]
pub struct List {
    pub rows: Vec<KeyLink>,
    #[serde(default)]
    pub next: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct ReceivedRow {
    /// Base64, 16 bytes.
    pub id: String,
    /// Base64; sealed for the reader (core `key_links::open_received`).
    pub sealed: String,
    pub day: String,
}
#[derive(Debug, Clone, Deserialize)]
pub struct ReceivedList {
    pub rows: Vec<ReceivedRow>,
    #[serde(default)]
    pub next: Option<String>,
}

pub fn mine(file_id: Option<&str>, cursor: Option<&str>, limit: u32) -> Endpoint<(), List> {
    let mut path = page("/api/v1/key-links", cursor, limit);
    if let Some(file_id) = file_id {
        path.push_str("&file_id=");
        path.push_str(&component(file_id));
    }
    Endpoint::new(Method::Get, path, false)
}
pub fn stop(link_id: &str) -> Endpoint<(), ()> {
    Endpoint::new(
        Method::Delete,
        format!("/api/v1/key-links/{}", component(link_id)),
        false,
    )
}
pub fn received(cursor: Option<&str>, limit: u32) -> Endpoint<(), ReceivedList> {
    Endpoint::new(Method::Get, page("/api/v1/key-links/received", cursor, limit), false)
}
/// `length` sealed bytes from `start` on; the caller compares the length of the answer. `secret` is base64url without padding.
pub fn content(link_id: &str, secret: &str, start: u64, length: u32) -> RawEndpoint<()> {
    let last = start.saturating_add(u64::from(length)).saturating_sub(1);
    RawEndpoint::new(
        Endpoint::new(
            Method::Get,
            format!("/api/v1/key-links/{}/content", component(link_id)),
            false,
        )
        .header("X-Link-Key", secret)
        .header("Range", format!("bytes={start}-{last}"))
        .limits(0, (length as usize).max(MAX_REFUSAL_BYTES)),
    )
}

fn page(path: &str, cursor: Option<&str>, limit: u32) -> String {
    let mut path = format!("{path}?limit={limit}");
    if let Some(cursor) = cursor {
        path.push_str("&cursor=");
        path.push_str(&component(cursor));
    }
    path
}
