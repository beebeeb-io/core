use std::{
    fs::File,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Condvar, Mutex},
    task::{Context, Poll, Waker},
    time::{SystemTime, UNIX_EPOCH},
};

use beebeeb_api::routes::uploads::{CompleteRequest, InitRequest};
use beebeeb_core::{
    chunk_stream::{CHUNK_OVERHEAD, ChunkEncryptor, ExpectedChunkFormat, MAX_CHUNK_SIZE},
    encrypt::{encrypt_name_for_new_item, encrypt_name_for_new_item_version},
    item_id::NewItemId,
};
use beebeeb_store::{Store, TransferState};
use beebeeb_transfer::background::BackgroundError;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::{Client, ClientError};

mod in_process;
mod queue;
mod steps;

pub use beebeeb_transfer::background::{
    BackgroundFailure, BackgroundGrant, BackgroundRestartPlan, BackgroundRestore, BackgroundUploadPlanner, SignOutPlan,
    StageProgress, TransferFinished, TransferRequest, UploadSourceIdentity,
};
pub use beebeeb_transfer::upload::{UploadOutcome, UploadSession, upload};

const UPLOAD_KIND: &str = "upload-v1";
const DEFAULT_MAX_ATTEMPTS: u32 = 5;
const DEFAULT_DISK_LIMIT: u64 = 512 * 1024 * 1024;
const LEASE_MS: i64 = 10 * 60 * 1000;
/// How often one upload begins again because the server no longer has its session.
const MAX_LOST_SESSIONS: u32 = 5;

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

#[derive(Debug, Clone)]
pub struct UploadRequest {
    pub source_path: PathBuf,
    pub name: String,
    pub mime_type: Option<String>,
    pub parent_id: Option<String>,
    pub wifi_only: bool,
    pub disk_limit: u64,
    /// This process sends the pieces itself, with [`Client::send_transfer`] or a sender of its own, and not the queue of
    /// the operating system. Then a piece whose sender is gone is handed out again: after a start, or ten minutes after
    /// the last sign of life. `send_transfer` sets this too; set here it holds from the first piece that is handed out.
    pub in_process: bool,
    pub(crate) backup_local_identifier: Option<String>,
    /// The file to replace must still be in this folder when the upload begins and when it is completed
    /// ([`crate::work_files`]).
    pub(crate) only_in_folder: Option<String>,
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
            wifi_only: true,
            disk_limit: DEFAULT_DISK_LIMIT,
            in_process: false,
            backup_local_identifier: None,
            only_in_folder: None,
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
            wifi_only: true,
            disk_limit: DEFAULT_DISK_LIMIT,
            in_process: false,
            backup_local_identifier: None,
            only_in_folder: None,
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
    Changed { id: i64, state: TransferState },
    TokenExpired { id: i64 },
    SourceChanged { id: i64 },
    QuotaFull { id: i64 },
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
    /// The next call goes on with a new session for the same file. Its source changed, or the server no longer had the
    /// session. No failure, and no attempt lost.
    #[error("the upload begins again")]
    SourceChangedRestarted,
    #[error("upload encryption failed")]
    Encryption,
    #[error("the upload is not in an active state")]
    NotActive,
    /// Core's Backups rule refused the upload; the words are core's (backup
    /// spec Amendment 8). Nothing was sent.
    #[error("{0}")]
    Protected(beebeeb_core::backup::Protected),
    /// The file to replace left the folder this work may write in ([`crate::work_files::WorkFiles::replace`]). It keeps
    /// the version it had, and the upload is over.
    #[error("the file is outside the folder of this work")]
    OutsideFolder,
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl From<crate::backup_guard::GuardError> for UploadServiceError {
    fn from(error: crate::backup_guard::GuardError) -> Self {
        match error {
            crate::backup_guard::GuardError::Refused(protected) => Self::Protected(protected),
            // Where the destination is cannot be told: nothing is sent.
            crate::backup_guard::GuardError::Unknown => Self::State,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    only_in_folder: Option<String>,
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
    /// [`UploadRequest::in_process`], or a piece of it went out through [`Client::send_transfer`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    in_process: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handed_out: Option<HandedOut>,
    /// How often it began again, for any reason. The tickets carry it, so an answer to an earlier session fits none.
    #[serde(default, skip_serializing_if = "is_zero")]
    restarts: u32,
    /// How often the server no longer had the session.
    #[serde(default, skip_serializing_if = "is_zero")]
    lost_sessions: u32,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Who handed out the pieces that wait for an answer, and until when their sender is believed to be at work.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandedOut {
    /// [`UploadService::run`]
    run: String,
    until_ms: i64,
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
}

pub struct UploadService {
    client: Arc<Client>,
    store: Arc<Mutex<Store>>,
    staging_root: PathBuf,
    events: broadcast::Sender<UploadEvent>,
    completion_handler: Mutex<Option<Arc<dyn UploadCompletionHandler>>>,
    /// The live backup service's lease ([`Self::lease_backup`]).
    backup_lease: Mutex<std::sync::Weak<()>>,
    /// Another one for every service, so that what an earlier run handed out is known as such.
    run: String,
    /// Whether the uploads an earlier run was busy with were taken over. Held while that is done.
    taken_over: Mutex<bool>,
    /// One lock per service around reading, changing and writing an upload's saved plan.
    plan_lock: PlanLock,
    /// The client keeps it weakly and tells it what it sends.
    _marks: Arc<in_process::Marks>,
}

struct PlanLockState {
    held: bool,
    waiters: Vec<Waker>,
}

/// One lock for the saved plans of one `UploadService`. The async calls wait without blocking a
/// thread; a synchronous cancel waits on the condition variable.
pub(crate) struct PlanLock {
    state: Mutex<PlanLockState>,
    released: Condvar,
}

pub(crate) struct PlanLockGuard<'a> {
    lock: &'a PlanLock,
}

pub(crate) struct PlanLockFuture<'a> {
    lock: &'a PlanLock,
}

impl PlanLock {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(PlanLockState {
                held: false,
                waiters: Vec::new(),
            }),
            released: Condvar::new(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PlanLockState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Waits for the lock (a synchronous caller: never hold it across an await).
    pub(crate) fn lock(&self) -> PlanLockGuard<'_> {
        let mut state = self.state();
        while state.held {
            state = self
                .released
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.held = true;
        PlanLockGuard { lock: self }
    }

    /// Waits for the lock without blocking the thread an async caller runs on.
    pub(crate) fn lock_async(&self) -> PlanLockFuture<'_> {
        PlanLockFuture { lock: self }
    }
}

impl Drop for PlanLockGuard<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut state = self.lock.state();
            state.held = false;
            self.lock.released.notify_all();
            std::mem::take(&mut state.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }
}

impl<'a> Future for PlanLockFuture<'a> {
    type Output = PlanLockGuard<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let lock: &'a PlanLock = self.get_mut().lock;
        let mut state = lock.state();
        if !state.held {
            state.held = true;
            return Poll::Ready(PlanLockGuard { lock });
        }
        state.waiters.push(cx.waker().clone());
        Poll::Pending
    }
}

/// The part of a planner's state that says how far it is; the planner itself reads the rest.
#[derive(Deserialize)]
struct PlannerProgress {
    chunk_size_bytes: u64,
    next_encrypt_index: u32,
    /// Encrypted and not yet accepted by the server; an accepted chunk is gone from here.
    chunks: Vec<PlannerChunk>,
}

#[derive(Deserialize)]
struct PlannerChunk {
    len: u64,
}

impl PlannerProgress {
    fn bytes_sent(&self, total: u64) -> u64 {
        let encrypted = u64::from(self.next_encrypt_index)
            .saturating_mul(self.chunk_size_bytes)
            .min(total);
        self.chunks.iter().fold(encrypted, |sent, chunk| {
            sent.saturating_sub(chunk.len.saturating_sub(CHUNK_OVERHEAD))
        })
    }
}

impl UploadService {
    /// Whether this queue works for `client` itself.
    #[cfg(all(feature = "downloads", feature = "files"))]
    pub(crate) fn is_of(&self, client: &Arc<Client>) -> bool {
        Arc::ptr_eq(&self.client, client)
    }

    /// How far an upload is: the bytes of the file that the server has, and those of the whole file. It moves by whole
    /// chunks. `None` for an upload that is not there, failed or was cancelled, and while the screen is locked, as for
    /// [`Self::list`].
    pub fn upload_progress(&self, id: i64) -> Option<(u64, u64)> {
        self.client.person_call(crate::LockedAction::ViewFiles).ok()?;
        let transfer = self.store.lock().ok()?.transfer(id).ok()??;
        if transfer.kind != UPLOAD_KIND || matches!(transfer.state, TransferState::Failed | TransferState::Cancelled) {
            return None;
        }
        let record = decode_record(&transfer.payload).ok()?;
        let total = record.source_identity.size_bytes;
        if record.remote_completed || transfer.state == TransferState::Succeeded {
            return Some((total, total));
        }
        let Some(planner) = record.planner else {
            return Some((0, total));
        };
        let progress: PlannerProgress = serde_json::from_slice(&planner).ok()?;
        Some((progress.bytes_sent(total), total))
    }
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
fn map_background(_error: BackgroundError) -> UploadServiceError {
    UploadServiceError::State
}

fn client_upgrade_required(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 426
    )
}

/// The server answers it for a session that is over, and for a file it has nothing of.
fn client_not_found(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 404
    )
}

fn upload_upgrade_required(error: &UploadServiceError) -> bool {
    matches!(error, UploadServiceError::Client(error) if client_upgrade_required(error))
}
fn remove_planned_files(plan: &SignOutPlan) {
    for path in &plan.delete_files {
        let _ = std::fs::remove_file(path);
    }
}
