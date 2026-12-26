//! Give a folder that was shared by an earlier invite its custody record (web
//! `folder-custody-upgrade.ts`, decision L7b). Run before [`super::folder::FolderShare`] when that
//! flow answers [`ShareFlowError::FolderNeedsUpgrade`].
//!
//! ```mermaid
//! flowchart TD
//!   S[FolderUpgrade::start] --> A[ancestor walk: GET /files/id]
//!   S -->|this folder was seen with a record| C
//!   A --> L[GET /shared-folders/id/legacy-keys]
//!   L -->|rows| I[GET /shares/invites/sent]
//!   I -->|an owner copy opens with proof| P[PUT /shared-folders/id/key with every row re-sealed]
//!   I -->|none opens| X[refuse: folder_key_unverified]
//!   I -->|a row does not open| R[refuse: folder_rows_unopened]
//!   P -->|rewrap_incomplete, once| L
//!   L -->|custody_exists| C[GET /shared-folders/id, open the record]
//!   P -->|custody_exists| C
//!   P -->|stored| D[done]
//!   C --> D
//! ```
//!
//! The rules that cost data:
//! - the folder keeps the key its members hold: it comes from an owner copy that opens with proof,
//!   or from the record another device stored; no key is made here;
//! - every row is sealed again or nothing is sent: a row under another key may be one a member
//!   still reads;
//! - no upgrade of a folder that this device has seen with a custody record, or that lies below one:
//!   the first is only read again, and refused when the server has no record for it.
use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::folder::FolderSend;
use super::folder_keys::{
    CustodyMemory, FolderWrapFormat, MAX_ANCESTOR_WALK, OwnerCopyOpen, canonical_folder_id, open_owner_copy,
    seal_folder_child,
};
use super::{ShareFlowError, b64, b64_decode, body_code, frame, own_master, path_id, require_ok, split};
use crate::auth_flow::{HttpRequest, HttpResponse, RequestAuth};
use crate::kdf::{self, FileKey, MasterKey};

/// The code of a refusal because a row does not open under the folder's key. Nothing was sent.
pub const FOLDER_ROWS_UNOPENED: &str = "folder_rows_unopened";

/// How often the rows are listed when they change underneath (409 `rewrap_incomplete`).
const UPGRADE_ATTEMPTS: u32 = 2;

pub enum UpgradeStep {
    Send(FolderSend),
    /// The folder has its record. The host adds `mark_custody_seen` to its durable custody memory
    /// BEFORE it uses `folder_key` (L7d).
    Done {
        folder_key: FileKey,
        mark_custody_seen: String,
    },
}

impl std::fmt::Debug for UpgradeStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(send) => f
                .debug_struct("Send")
                .field("method", &send.request.method)
                .field("path", &send.request.path)
                .finish_non_exhaustive(),
            Self::Done { mark_custody_seen, .. } => f
                .debug_struct("Done")
                .field("mark_custody_seen", mark_custody_seen)
                .finish_non_exhaustive(),
        }
    }
}

/// One row of `GET /shared-folders/{id}/legacy-keys`. A wrap that is no base64 is empty: it opens
/// under no key.
struct LegacyRow {
    file_id: String,
    wrap: Vec<u8>,
    is_folder: bool,
}

enum Stage {
    Ancestor { depth: usize },
    Rows { attempt: u32 },
    Sent { attempt: u32, rows: Vec<LegacyRow> },
    Register { attempt: u32, folder_key: FileKey },
    Reread,
    Done,
}

pub struct FolderUpgrade {
    folder_id: String,
    master: MasterKey,
    custody: CustodyMemory,
    stage: Stage,
}

impl std::fmt::Debug for FolderUpgrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderUpgrade")
            .field("folder_id", &self.folder_id)
            .finish_non_exhaustive()
    }
}

fn send(request: HttpRequest) -> UpgradeStep {
    UpgradeStep::Send(FolderSend {
        request,
        mark_custody_seen: None,
    })
}

fn get(path: String) -> UpgradeStep {
    send(HttpRequest::get(path, RequestAuth::Session))
}

fn is_conflict(resp: &HttpResponse, code: &str) -> bool {
    resp.status == 409 && body_code(resp) == Some(code)
}

fn refusal(resp: &HttpResponse) -> ShareFlowError {
    if resp.status == 413 {
        ShareFlowError::FolderTooLarge
    } else {
        ShareFlowError::from_status(resp)
    }
}

impl FolderUpgrade {
    /// `custody` is the device's custody memory, as for a folder invite.
    pub fn start(
        folder_id: &str,
        master: &MasterKey,
        custody: CustodyMemory,
    ) -> Result<(Self, UpgradeStep), ShareFlowError> {
        // As `FolderShare`: an id that is no UUID counts as seen, one that is not canonical is
        // refused, never normalized.
        canonical_folder_id(folder_id).ok_or(ShareFlowError::FolderKeysUnavailable)?;
        let folder_id = super::canonical_item_id(folder_id, "folder id")?.to_owned();
        let mut flow = Self {
            folder_id,
            master: own_master(master),
            custody,
            stage: Stage::Done,
        };
        let step = if flow.custody.has_seen(&flow.folder_id) {
            flow.reread()
        } else {
            flow.ancestor_walk(flow.folder_id.clone(), 0)?
        };
        Ok((flow, step))
    }

    /// After an error the flow is over: every later answer is [`ShareFlowError::WrongState`].
    pub fn on_response(&mut self, resp: HttpResponse) -> Result<UpgradeStep, ShareFlowError> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Ancestor { depth } => {
                let next = if resp.ok() {
                    resp.body.get("parent_id").and_then(Value::as_str).map(str::to_owned)
                } else if matches!(resp.status, 403 | 404) {
                    None
                } else {
                    return Err(ShareFlowError::from_status(&resp));
                };
                match next {
                    Some(parent) => self.ancestor_walk(parent, depth + 1),
                    None => Ok(self.list_rows(1)),
                }
            }
            Stage::Rows { attempt } => {
                if is_conflict(&resp, "custody_exists") {
                    return Ok(self.reread());
                }
                if !resp.ok() {
                    return Err(refusal(&resp));
                }
                let rows = legacy_rows(&resp.body)?;
                self.stage = Stage::Sent { attempt, rows };
                Ok(get("/api/v1/shares/invites/sent".to_owned()))
            }
            Stage::Sent { attempt, rows } => {
                require_ok(&resp)?;
                let folder_key = self.prove(&owner_copies(&resp.body, &self.folder_id)?, &rows)?;
                let request = self.register_request(&folder_key, &rows)?;
                self.stage = Stage::Register { attempt, folder_key };
                Ok(send(request))
            }
            Stage::Register { attempt, folder_key } => {
                if resp.ok() {
                    return self.done(folder_key);
                }
                drop(folder_key);
                // Another device was first: its record is the truth, never overwritten.
                if is_conflict(&resp, "custody_exists") {
                    return Ok(self.reread());
                }
                // A row came or went between the listing and the call; nothing changed.
                if is_conflict(&resp, "rewrap_incomplete") && attempt < UPGRADE_ATTEMPTS {
                    return Ok(self.list_rows(attempt + 1));
                }
                Err(refusal(&resp))
            }
            Stage::Reread => {
                let seen = self.custody.has_seen(&self.folder_id);
                // L7c: "no record" for a folder seen with one is a refusal, as in `FolderShare`.
                if seen && (resp.status == 404 || body_code(&resp) == Some("not_found")) {
                    return Err(ShareFlowError::FolderKeysUnavailable);
                }
                require_ok(&resp)?;
                let blob = resp
                    .body
                    .get("owner_wrapped_folder_key")
                    .and_then(Value::as_str)
                    .filter(|b| !b.is_empty())
                    .ok_or(if seen {
                        ShareFlowError::FolderKeysUnavailable
                    } else {
                        ShareFlowError::Server { status: 409 }
                    })?;
                let bytes = b64_decode(blob)?;
                if bytes.len() != super::WRAPPED_KEY_LEN {
                    return Err(ShareFlowError::Crypto);
                }
                let folder_key = kdf::unwrap_folder_custody(&self.master, self.folder_id.as_bytes(), &split(&bytes)?)
                    .map_err(|_| ShareFlowError::Crypto)?;
                self.done(folder_key)
            }
            Stage::Done => Err(ShareFlowError::WrongState),
        }
    }

    /// Web `assertNoSeenAncestor`, as `FolderShare` walks it: a 403/404 parent read ends the walk.
    fn ancestor_walk(&mut self, cursor: String, depth: usize) -> Result<UpgradeStep, ShareFlowError> {
        if !self.custody.has_any() {
            return Ok(self.list_rows(1));
        }
        if depth >= MAX_ANCESTOR_WALK || self.custody.has_seen(&cursor) {
            return Err(ShareFlowError::FolderKeysUnavailable);
        }
        let step = get(format!("/api/v1/files/{}", path_id(&cursor)?));
        self.stage = Stage::Ancestor { depth };
        Ok(step)
    }

    fn list_rows(&mut self, attempt: u32) -> UpgradeStep {
        self.stage = Stage::Rows { attempt };
        get(format!("/api/v1/shared-folders/{}/legacy-keys", self.folder_id))
    }

    fn reread(&mut self) -> UpgradeStep {
        self.stage = Stage::Reread;
        get(format!("/api/v1/shared-folders/{}", self.folder_id))
    }

    fn done(&mut self, folder_key: FileKey) -> Result<UpgradeStep, ShareFlowError> {
        Ok(UpgradeStep::Done {
            folder_key,
            mark_custody_seen: self.custody.mark(&self.folder_id)?,
        })
    }

    /// The newest copy that opens is the folder's key: in the purpose-bound format, or, only after
    /// an authentication failure there, in the legacy one with core's proof over the rows.
    fn prove(&self, copies: &[String], rows: &[LegacyRow]) -> Result<FileKey, ShareFlowError> {
        for copy in copies {
            let bytes = b64_decode(copy)?;
            let key = match open_owner_copy(&self.master, &self.folder_id, &bytes)? {
                OwnerCopyOpen::Opened(key) => Some(key),
                OwnerCopyOpen::AuthFailed => kdf::open_legacy_invite_owner_copy(
                    &self.master,
                    self.folder_id.as_bytes(),
                    &bytes,
                    rows.iter().map(|r| (r.file_id.as_bytes(), r.wrap.as_slice())),
                ),
            };
            if let Some(key) = key {
                return Ok(key);
            }
        }
        Err(ShareFlowError::FolderKeyUnverified)
    }

    /// The record and every row in one call. `rewrap` is always there, also without rows.
    fn register_request(&self, folder_key: &FileKey, rows: &[LegacyRow]) -> Result<HttpRequest, ShareFlowError> {
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            let child_key = kdf::open_legacy_child_key(folder_key, &row.wrap)
                .ok_or(ShareFlowError::Refused(FOLDER_ROWS_UNOPENED))?;
            let wrap = seal_folder_child(
                FolderWrapFormat::L7,
                folder_key,
                &self.folder_id,
                &row.file_id,
                row.is_folder,
                &child_key,
            )?;
            keys.push(json!({ "file_id": row.file_id, "encrypted_file_key": wrap }));
        }
        let record = kdf::wrap_folder_custody(&self.master, self.folder_id.as_bytes(), folder_key)
            .map(|b| b64(&frame(b)))
            .map_err(|_| ShareFlowError::Crypto)?;
        Ok(HttpRequest::put(
            format!("/api/v1/shared-folders/{}/key", self.folder_id),
            json!({
                "owner_wrapped_folder_key": record,
                "key_version": 1,
                "format": "l7",
                "rewrap": { "keys": keys },
            }),
            RequestAuth::Session,
        ))
    }
}

fn legacy_rows(body: &Value) -> Result<Vec<LegacyRow>, ShareFlowError> {
    body.get("keys")
        .and_then(Value::as_array)
        .ok_or(ShareFlowError::Protocol("legacy keys"))?
        .iter()
        .map(|row| {
            let file_id = row
                .get("file_id")
                .and_then(Value::as_str)
                .ok_or(ShareFlowError::Protocol("file id"))?;
            Ok(LegacyRow {
                file_id: super::canonical_item_id(file_id, "child id")?.to_owned(),
                wrap: row
                    .get("encrypted_file_key")
                    .and_then(Value::as_str)
                    .and_then(|w| b64_decode(w).ok())
                    .unwrap_or_default(),
                // The kind is bound into the new wrap: never guessed.
                is_folder: row
                    .get("is_folder")
                    .and_then(Value::as_bool)
                    .ok_or(ShareFlowError::Protocol("row kind"))?,
            })
        })
        .collect()
}

/// The owner copies of this folder's invites, newest first, each once. Of any status: the proof
/// decides, and the copy on a denied invite still holds the folder's key.
fn owner_copies(body: &Value, folder_id: &str) -> Result<Vec<String>, ShareFlowError> {
    let text = |invite: &Value, name: &str| invite.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
    let mut copies: Vec<(String, String)> = body
        .get("invites")
        .and_then(Value::as_array)
        .ok_or(ShareFlowError::Protocol("invites list"))?
        .iter()
        .filter(|i| i.get("is_folder_share").and_then(Value::as_bool) == Some(true))
        .filter(|i| i.get("file_id").and_then(Value::as_str) == Some(folder_id))
        .map(|i| (text(i, "created_at"), text(i, "encrypted_owner_folder_key")))
        .filter(|(_, copy)| !copy.is_empty())
        .collect();
    // A stable sort keeps the server's order for equal timestamps, as `active_folder_invites` does.
    copies.sort_by(|x, y| y.0.cmp(&x.0));
    let mut seen = BTreeSet::new();
    Ok(copies
        .into_iter()
        .map(|(_, copy)| copy)
        .filter(|copy| seen.insert(copy.clone()))
        .collect())
}
