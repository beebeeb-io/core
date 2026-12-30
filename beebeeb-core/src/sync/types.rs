use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Both server cursors known to describe the same account state.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncPosition {
    pub seq_id: i64,
    pub user_seq: i64,
}

impl SyncPosition {
    pub fn new(seq_id: i64, user_seq: i64) -> Self {
        Self { seq_id, user_seq }
    }

    pub fn is_known(self) -> bool {
        self.seq_id >= 0 && self.user_seq >= 0
    }
}

/// A single node in the file tree — folder or file.
///
/// `name` is the decrypted filename (client-only). `name_encrypted` is the
/// ciphertext as stored on the server. The server never sees `name`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeNode {
    pub id: Uuid,
    pub name: String,
    /// The operation was retained, but its encrypted display name could not
    /// be opened on this device.
    #[serde(default)]
    pub name_undecryptable: bool,
    pub name_encrypted: String,
    pub parent_id: Option<Uuid>,
    pub is_folder: bool,
    pub size_bytes: i64,
    pub mime_type: Option<String>,
    /// BLAKE3 of the encrypted blob — `None` for folders and unuploaded files.
    pub content_hash: Option<String>,
    pub version_number: i32,
    pub has_thumbnail: bool,
    pub storage_pool_id: Option<Uuid>,
    pub is_trashed: bool,
    pub is_starred: bool,
    pub updated_at: DateTime<Utc>,
    /// The server's creation date (a camera roll upload sends the photo's own).
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    /// `backups_root` on the account's Backups folder.
    #[serde(default)]
    pub system_role: Option<String>,
    /// The large photo preview kept for this file, if any.
    #[serde(default)]
    pub has_preview: bool,
    #[serde(default)]
    pub preview_format: Option<String>,
    #[serde(default)]
    pub preview_px: Option<i32>,
    /// The sealed BlurHash next to the thumbnail ([`crate::photo_preview`]).
    #[serde(default)]
    pub preview_sealed: Option<String>,
    /// When the photo or video was taken, in milliseconds since 1970, from the file's encrypted
    /// name record. `None` when the record has no day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_ms: Option<i64>,
}

/// A server-assigned op streamed via SSE or fetched via `GET /sync/ops`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncOp {
    pub seq_id: i64,
    /// Gap-free cursor for this account. Global `seq_id` may skip because it
    /// interleaves operations from other accounts.
    #[serde(default)]
    pub user_seq: Option<i64>,
    pub op_type: String,
    pub client_op_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub device_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// A locally-applied op awaiting server confirmation. Holds a pre-mutation
/// snapshot for rollback if the server rejects the op.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingOp {
    pub client_op_id: Uuid,
    pub op_type: String,
    pub payload: serde_json::Value,
    pub rollback: Option<TreeNode>,
}
