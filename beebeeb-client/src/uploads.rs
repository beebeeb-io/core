use std::{
    fs::File,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use beebeeb_api::routes::uploads::{CompleteRequest, InitRequest};
use beebeeb_core::{
    chunk_stream::{ChunkEncryptor, ExpectedChunkFormat, MAX_CHUNK_SIZE},
    encrypt::{decrypt_file_metadata, encrypt_name_for_new_item, encrypt_name_for_new_item_version},
    item_id::NewItemId,
};
use beebeeb_store::{Store, TransferState};
use beebeeb_transfer::background::BackgroundError;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::{Client, ClientError};

mod moved;
mod publish;
mod queue;
pub(crate) mod run;
mod steps;

pub use beebeeb_transfer::background::{
    BackgroundFailure, BackgroundGrant, BackgroundRestartPlan, BackgroundRestore, BackgroundUploadPlanner, SignOutPlan,
    StageProgress, TransferFinished, TransferRequest, UploadSourceIdentity,
};
pub use beebeeb_transfer::upload::{UploadOutcome, UploadSession, upload};
pub use run::UploadRun;

const UPLOAD_KIND: &str = "upload-v1";
const DEFAULT_MAX_ATTEMPTS: u32 = 5;
const DEFAULT_DISK_LIMIT: u64 = 512 * 1024 * 1024;
const LEASE_MS: i64 = 10 * 60 * 1000;
/// `last_error` of an upload the server refused because the file has a newer version than the
/// one it was made from ([`UploadServiceError::StaleBaseVersion`]).
pub const STALE_BASE_VERSION: &str = "stale_base_version";
/// `last_error` of an upload that does not fit in the account's storage; it ends the text when the
/// refusal came at the completion.
pub const QUOTA_EXCEEDED: &str = "quota_exceeded";
/// `last_error` of an upload whose file was deleted, or whose session was ended, somewhere else
/// while it was sent. Only a person's retry starts it over.
pub const ENDED_ELSEWHERE: &str = "ended_elsewhere";
/// So long the server keeps a session after it last heard of it.
const SERVER_LEASE_MS: i64 = 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Offline,
    Cellular,
    WiFi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferRule {
    pub wifi_only: bool,
}

impl TransferRule {
    pub fn allows(self, network: NetworkKind) -> bool {
        matches!(network, NetworkKind::WiFi) || (!self.wifi_only && matches!(network, NetworkKind::Cellular))
    }
}

/// Claims the oldest transfer of `kind` that may go over `network`: one kept for Wi-Fi does not
/// hold up the ones behind it.
pub(crate) fn claim_on(
    store: &mut Store,
    kind: &str,
    network: NetworkKind,
    now_ms: i64,
    lease_until: i64,
) -> beebeeb_store::Result<Option<beebeeb_store::Transfer>> {
    if (TransferRule { wifi_only: true }).allows(network) {
        store.claim_transfer_kind(kind, now_ms, lease_until)
    } else {
        store.claim_transfer_kind_without_wifi(kind, now_ms, lease_until)
    }
}

#[derive(Debug, Clone)]
pub struct UploadRequest {
    pub source_path: PathBuf,
    pub name: String,
    pub mime_type: Option<String>,
    pub parent_id: Option<String>,
    /// The shared folder the person was shown when they added the file: that folder itself or one
    /// above `parent_id`. The file's key goes to its members only when this says so.
    pub shared_folder_id: Option<String>,
    /// The folders between the two as the person was shown them; `None` reads them when the file is
    /// queued.
    pub(crate) shared_way: Option<Vec<String>>,
    pub wifi_only: bool,
    pub disk_limit: u64,
    pub(crate) backup_local_identifier: Option<String>,
    replacement: Option<ReplacementUpload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplacementUpload {
    file_id: String,
    base_version_number: i32,
    current_version_metadata_encrypted: String,
    #[serde(default)]
    previous_version_counter: Option<u64>,
}

impl UploadRequest {
    pub fn new(
        source_path: impl Into<PathBuf>,
        name: impl Into<String>,
        mime_type: Option<String>,
        parent_id: Option<String>,
    ) -> Self {
        Self {
            source_path: source_path.into(),
            name: name.into(),
            mime_type,
            parent_id,
            shared_folder_id: None,
            shared_way: None,
            wifi_only: true,
            disk_limit: DEFAULT_DISK_LIMIT,
            backup_local_identifier: None,
            replacement: None,
        }
    }

    pub fn replacement(
        source_path: impl Into<PathBuf>,
        name: impl Into<String>,
        mime_type: Option<String>,
        file_id: impl Into<String>,
        base_version_number: i32,
        current_version_metadata_encrypted: impl Into<String>,
    ) -> Self {
        Self {
            source_path: source_path.into(),
            name: name.into(),
            mime_type,
            parent_id: None,
            shared_folder_id: None,
            shared_way: None,
            wifi_only: true,
            disk_limit: DEFAULT_DISK_LIMIT,
            backup_local_identifier: None,
            replacement: Some(ReplacementUpload {
                file_id: file_id.into(),
                base_version_number,
                current_version_metadata_encrypted: current_version_metadata_encrypted.into(),
                previous_version_counter: None,
            }),
        }
    }

    pub(crate) fn for_backup(mut self, local_identifier: &str) -> Self {
        self.backup_local_identifier = Some(local_identifier.to_owned());
        self
    }
}

pub trait UploadCompletionHandler: Send + Sync {
    fn completed<'a>(
        &'a self,
        local_identifier: &'a str,
        file_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), ()>> + Send + 'a>>;
}

pub fn transfer_now_ms() -> Result<i64, UploadServiceError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UploadServiceError::State)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| UploadServiceError::State)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadSummary {
    pub id: i64,
    pub file_id: String,
    pub name: String,
    pub state: TransferState,
    pub attempts: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadEvent {
    Changed {
        id: i64,
        state: TransferState,
    },
    TokenExpired {
        id: i64,
    },
    SourceChanged {
        id: i64,
    },
    QuotaFull {
        id: i64,
    },
    Progress {
        id: i64,
        chunks_done: u32,
        chunk_count: u32,
    },
}

/// How many chunks of upload `id` the server has, of how many. `None` before
/// its session is planned.
pub fn upload_progress(store: &Store, id: i64) -> Option<(u32, u32)> {
    #[derive(Deserialize)]
    struct Planned {
        chunk_count: u32,
        next_encrypt_index: u32,
        chunks: Vec<serde::de::IgnoredAny>,
    }
    let transfer = store.transfer(id).ok()??;
    let planner = decode_record(&transfer.payload).ok()?.planner?;
    let planned: Planned = serde_json::from_slice(&planner).ok()?;
    let waiting = u32::try_from(planned.chunks.len()).ok()?;
    Some((planned.next_encrypt_index.saturating_sub(waiting), planned.chunk_count))
}

/// Tells the observers how far upload `id` is, after one of its chunks.
pub fn report_progress(service: &UploadService, id: i64) {
    let progress = service.store.lock().ok().and_then(|store| upload_progress(&store, id));
    if let Some((chunks_done, chunk_count)) = progress {
        service.emit(UploadEvent::Progress {
            id,
            chunks_done,
            chunk_count,
        });
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UploadServiceError {
    #[error("upload state is unavailable")]
    State,
    #[error("the upload source is unavailable")]
    Source,
    #[error("the server returned a hostile chunk plan")]
    HostileChunkPlan,
    #[error("the account has no storage space for this upload")]
    QuotaFull,
    #[error("the upload source changed; the old session was abandoned")]
    SourceChangedRestarted,
    #[error("upload encryption failed")]
    Encryption,
    #[error("the upload is not in an active state")]
    NotActive,
    /// The file has a newer version than the one this upload replaces. Nothing was sent.
    #[error("a newer version of the file was saved")]
    StaleBaseVersion,
    /// Core's Backups rule refused the upload; the words are core's (backup
    /// spec Amendment 8). Nothing was sent.
    #[error("{0}")]
    Protected(beebeeb_core::backup::Protected),
    /// The folder is one that somebody else shares with this account. Nothing was sent.
    #[error("nothing is added to a folder that somebody else shares")]
    SharedWithMe,
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl From<crate::backup_guard::GuardError> for UploadServiceError {
    fn from(error: crate::backup_guard::GuardError) -> Self {
        match error {
            crate::backup_guard::GuardError::Refused(protected) => Self::Protected(protected),
            // Where the destination is cannot be told: nothing is sent.
            crate::backup_guard::GuardError::Unknown => Self::State,
            crate::backup_guard::GuardError::SharedWithMe => Self::SharedWithMe,
            crate::backup_guard::GuardError::Client(error) => Self::Client(error),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRecord {
    source_path: PathBuf,
    source_identity: UploadSourceIdentity,
    name: String,
    mime_type: Option<String>,
    parent_id: Option<String>,
    /// [`UploadRequest::shared_folder_id`], or the one its folder moved to since.
    #[serde(default)]
    shared_folder_id: Option<String>,
    /// The folders from `parent_id` up to that one, as the person was shown them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    shared_way: Vec<String>,
    wifi_only: bool,
    disk_limit: u64,
    file_id: String,
    item_tag: Vec<u8>,
    session_id: Option<String>,
    chunk_size: Option<u64>,
    chunk_count: Option<u32>,
    planner: Option<Vec<u8>>,
    #[serde(default)]
    backup_local_identifier: Option<String>,
    #[serde(default)]
    replacement: Option<ReplacementUpload>,
    #[serde(default)]
    restart_intent: Option<RestartIntent>,
    #[serde(default)]
    remote_completed: bool,
    /// The sealed name and version metadata `complete` sends, persisted
    /// before the request (ciphertext). Once set, the upload finishes by
    /// sending the same request again, which the server answers
    /// `already_completed` for a session it completed: never a restart of an
    /// upload the server may already have published.
    #[serde(default)]
    complete_name_encrypted: Option<String>,
    #[serde(default)]
    backup_outcome_applied: bool,
    /// How often in a row the upload was put off ([`run`]).
    #[serde(default)]
    waits: u32,
    /// What those waits say about the upload itself: a server that cannot be reached adds nothing.
    #[serde(default)]
    stuck: u32,
    /// The server gives out no upload tokens: this session's chunks carry the session token.
    #[serde(default)]
    session_token: bool,
    /// A chunk was cut off after a long time: the next session asks for the smallest chunks.
    #[serde(default)]
    small_chunks: bool,
    /// The furthest point, in bytes, at which the upload got its tries back: a restart goes back
    /// to 0, this does not.
    #[serde(default)]
    furthest: u64,
    /// How many of its sessions the server refused.
    #[serde(default)]
    refusals: u32,
    /// When the server surely still held the session: never later than it was.
    #[serde(default)]
    alive_ms: Option<i64>,
}

impl UploadRecord {
    fn set_place(&mut self, place: SharedPlace) {
        self.parent_id = place.parent_id;
        self.shared_folder_id = place.shared_folder_id;
        self.shared_way = place.shared_way;
    }

    /// Whether a session that is gone now cannot have run out by itself.
    fn within_lease(&self, now_ms: i64) -> bool {
        self.alive_ms
            .is_some_and(|alive| (0..SERVER_LEASE_MS).contains(&now_ms.saturating_sub(alive)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupUploadOutcomeKind {
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupUploadOutcome {
    pub upload_id: i64,
    pub local_identifier: String,
    pub file_id: String,
    pub kind: BackupUploadOutcomeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestartIntent {
    source_identity: UploadSourceIdentity,
    file_id: String,
    upload_session_id: String,
    delete_files: Vec<PathBuf>,
    /// The server lost or refused the session. Already counted as a try, and the run that ends
    /// the old session goes on with the new one.
    #[serde(default)]
    counted: bool,
}

pub struct UploadService {
    client: Arc<Client>,
    store: Arc<Mutex<Store>>,
    staging_root: PathBuf,
    events: broadcast::Sender<UploadEvent>,
    completion_handler: Mutex<Option<Arc<dyn UploadCompletionHandler>>>,
    /// The live backup service's lease ([`Self::lease_backup`]).
    backup_lease: Mutex<std::sync::Weak<()>>,
    /// Whether a host's run goes on ([`UploadRun`]).
    running: std::sync::atomic::AtomicBool,
}

fn source_identity(path: &Path) -> Result<UploadSourceIdentity, UploadServiceError> {
    let metadata = std::fs::metadata(path).map_err(|_| UploadServiceError::Source)?;
    if !metadata.is_file() {
        return Err(UploadServiceError::Source);
    }
    let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let modified_unix_ms = match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    };
    Ok(UploadSourceIdentity {
        size_bytes: metadata.len(),
        modified_unix_ms,
        content_hash: None,
    })
}

fn staged_files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect()
}

fn validate_geometry(file_size: u64, chunk_size: u64, chunk_count: u64) -> Result<u32, UploadServiceError> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(UploadServiceError::HostileChunkPlan);
    }
    let expected = if file_size == 0 {
        1
    } else {
        file_size
            .checked_sub(1)
            .and_then(|value| value.checked_div(chunk_size))
            .and_then(|value| value.checked_add(1))
            .ok_or(UploadServiceError::HostileChunkPlan)?
    };
    if chunk_count != expected {
        return Err(UploadServiceError::HostileChunkPlan);
    }
    u32::try_from(chunk_count).map_err(|_| UploadServiceError::HostileChunkPlan)
}

fn encode_record(record: &UploadRecord) -> Result<Vec<u8>, UploadServiceError> {
    serde_json::to_vec(record).map_err(|_| UploadServiceError::State)
}
fn decode_record(bytes: &[u8]) -> Result<UploadRecord, UploadServiceError> {
    serde_json::from_slice(bytes).map_err(|_| UploadServiceError::State)
}
/// The folder an upload goes to, the shared folder that is in, and the way to it.
#[derive(Deserialize)]
struct SharedPlace {
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(default)]
    shared_folder_id: Option<String>,
    #[serde(default)]
    shared_way: Vec<String>,
}

/// The [`SharedPlace`] of the upload `id` as the store has it now.
fn stored_place(store: &Store, id: i64) -> Result<SharedPlace, UploadServiceError> {
    let transfer = store.transfer(id).map_err(|_| UploadServiceError::State)?;
    let transfer = transfer.ok_or(UploadServiceError::NotActive)?;
    serde_json::from_slice(&transfer.payload).map_err(|_| UploadServiceError::State)
}
fn map_background(_error: BackgroundError) -> UploadServiceError {
    UploadServiceError::State
}

fn client_upgrade_required(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 426
    )
}

/// The account cannot take these bytes.
fn out_of_space(error: &beebeeb_api::ApiError) -> bool {
    matches!(
        error,
        beebeeb_api::ApiError::Server(server)
            if server.is_code(QUOTA_EXCEEDED) || server.is_trial_cap() || server.status == 507
    )
}

fn remove_planned_files(plan: &SignOutPlan) {
    for path in &plan.delete_files {
        let _ = std::fs::remove_file(path);
    }
}
