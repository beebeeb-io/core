use beebeeb_client::downloads::DownloadEvent;
use beebeeb_client::uploads::{UploadEvent, report_progress, upload_progress};
use beebeeb_core::path_safety::TrustedDirectory;
use beebeeb_store::TransferState;
use tokio::sync::broadcast::{Receiver, error::RecvError};

use super::*;

/// The next event within `timeout_ms`. A reader that fell behind goes on with
/// the oldest one still held.
fn next_event<E: Clone>(
    runtime: &ClientRuntime,
    receiver: &Mutex<Receiver<E>>,
    timeout_ms: u64,
) -> Result<Option<E>, ServiceError> {
    let mut receiver = receiver.lock().map_err(|_| ServiceError::unavailable())?;
    Ok(runtime.block_on(async {
        let wait = async {
            loop {
                match receiver.recv().await {
                    Ok(event) => return Some(event),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return None,
                }
            }
        };
        tokio::time::timeout(Duration::from_millis(timeout_ms), wait)
            .await
            .ok()
            .flatten()
    }))
}

#[uniffi::export(callback_interface)]
pub trait ImageCodecCallback: Send + Sync {
    fn encode(&self, source_path: String, max_dimension: u32, quality: f32, format: String) -> Option<Vec<u8>>;
}

pub(super) struct ImageCodecAdapter {
    pub(super) callback: Box<dyn ImageCodecCallback>,
}

impl ImageCodec for ImageCodecAdapter {
    fn encode(
        &self,
        source_path: &std::path::Path,
        max_dimension: u32,
        quality: f32,
        format: ThumbnailFormat,
    ) -> Result<Vec<u8>, ImageCodecError> {
        self.callback
            .encode(
                source_path.to_string_lossy().into_owned(),
                max_dimension,
                quality,
                format.as_str().into(),
            )
            .ok_or(ImageCodecError::Encode)
    }
}

#[uniffi::export(callback_interface)]
pub trait ChunkTransport: Send + Sync {
    fn upload_file(&self, location: String, headers: Vec<String>, body_path: String) -> u16;
    fn download_range(&self, location: String, start: Option<u64>, end: Option<u64>, max_bytes: u64)
    -> Option<Vec<u8>>;
    fn cancel_background(&self, tickets: Vec<String>) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkSignal {
    Offline,
    Cellular,
    Wifi,
}

impl From<NetworkSignal> for NetworkKind {
    fn from(value: NetworkSignal) -> Self {
        match value {
            NetworkSignal::Offline => NetworkKind::Offline,
            NetworkSignal::Cellular => NetworkKind::Cellular,
            NetworkSignal::Wifi => NetworkKind::WiFi,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadData {
    pub id: i64,
    pub file_id: String,
    pub name: String,
    pub state: String,
    pub attempts: u32,
    /// Why the upload failed, or what put it off last. "stale_base_version": a newer version of the
    /// file was saved than the one this replaces. "quota_exceeded", or a text that ends in it: the
    /// storage is full. "ended_elsewhere": the file was deleted, or its upload ended, somewhere else
    /// while it was sent; only `retry` starts it over. Others name what failed and end in the
    /// server's code or "http_" and the status ("upload initialization failed: billing_read_only"),
    /// or in "no_answer".
    pub last_error: Option<String>,
    /// 0 to 1: the share of its chunks the server has.
    pub progress: f64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadEnqueueData {
    pub source_path: String,
    pub name: String,
    pub mime_type: Option<String>,
    pub parent_id: Option<String>,
    /// The shared folder the person was shown when they added the file: `parent_id` itself or a
    /// folder above it. The file's key goes to its members only when this says so.
    #[uniffi(default = None)]
    pub shared_folder_id: Option<String>,
    /// The app's own contacts or calendar backup: the upload is of Backups itself, so the
    /// guard for folders inside Backups is not asked. Only `CategoryBackup` sets this.
    #[uniffi(default = false)]
    pub own_backup: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadReplacementData {
    pub source_path: String,
    pub name: String,
    pub mime_type: Option<String>,
    pub file_id: String,
    /// The current version's number and `name_encrypted`, from `files().get`.
    pub base_version_number: i32,
    pub current_name_encrypted: String,
    /// As [`UploadEnqueueData::own_backup`]: only `CategoryBackup` sets this.
    #[uniffi(default = false)]
    pub own_backup: bool,
}

/// `kind`: "changed" (with `state`), "progress" (with the chunks),
/// "token_expired", "source_changed" or "quota_full".
#[derive(Debug, Clone, uniffi::Record)]
pub struct UploadEventData {
    pub kind: String,
    pub id: i64,
    pub state: Option<String>,
    pub chunks_done: u32,
    pub chunk_count: u32,
}

impl From<UploadEvent> for UploadEventData {
    fn from(value: UploadEvent) -> Self {
        let (kind, id, state, chunks_done, chunk_count) = match value {
            UploadEvent::Changed { id, state } => ("changed", id, Some(format!("{state:?}").to_lowercase()), 0, 0),
            UploadEvent::Progress {
                id,
                chunks_done,
                chunk_count,
            } => ("progress", id, None, chunks_done, chunk_count),
            UploadEvent::TokenExpired { id } => ("token_expired", id, None, 0, 0),
            UploadEvent::SourceChanged { id } => ("source_changed", id, None, 0, 0),
            UploadEvent::QuotaFull { id } => ("quota_full", id, None, 0, 0),
        };
        Self {
            kind: kind.into(),
            id,
            state,
            chunks_done,
            chunk_count,
        }
    }
}

#[derive(uniffi::Object)]
pub struct UploadEventStreamHandle {
    runtime: ClientRuntime,
    receiver: Mutex<Receiver<UploadEvent>>,
}

#[uniffi::export]
impl UploadEventStreamHandle {
    pub fn next(&self, timeout_ms: u64) -> Result<Option<UploadEventData>, ServiceError> {
        Ok(next_event(&self.runtime, &self.receiver, timeout_ms)?.map(Into::into))
    }
}

#[derive(uniffi::Object)]
pub struct UploadServiceHandle {
    pub(crate) root: Arc<NativeClientHandle>,
    pub(crate) service: Arc<UploadService>,
    pub(crate) store: Arc<StoreHandle>,
    pub(crate) device_id: String,
    pub(crate) product: String,
}

impl UploadServiceHandle {
    /// The device's upload settings: (Wi-Fi only, per-file staging bytes).
    pub(crate) fn upload_settings(&self) -> Result<(bool, u64), ServiceError> {
        let session = self.root.session()?;
        let store = self.store.store.lock().map_err(|_| ServiceError::unavailable())?;
        let settings = beebeeb_client::settings::load_local_settings(&store, &session, &self.device_id, &self.product)
            .map_err(map_client_error)?
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::InvalidInput))?;
        if settings.upload_staging_bytes == 0 {
            return Err(ServiceError::new(ServiceErrorKind::InvalidInput));
        }
        Ok((settings.wifi_only, settings.upload_staging_bytes))
    }

    pub(crate) fn configured_request(&self, data: UploadEnqueueData) -> Result<(UploadRequest, i64), ServiceError> {
        let mut request = UploadRequest::new(data.source_path, data.name, data.mime_type, data.parent_id);
        request.shared_folder_id = data.shared_folder_id;
        request.own_backup = data.own_backup;
        self.configured(request)
    }

    fn configured(&self, mut request: UploadRequest) -> Result<(UploadRequest, i64), ServiceError> {
        let (wifi_only, disk_limit) = self.upload_settings()?;
        request.wifi_only = wifi_only;
        request.disk_limit = disk_limit;
        Ok((request, transfer_now_ms().map_err(map_client_error)?))
    }
}

#[uniffi::export]
impl UploadServiceHandle {
    pub fn enqueue(&self, data: UploadEnqueueData) -> Result<i64, ServiceError> {
        let (request, now_ms) = self.configured_request(data)?;
        self.service.enqueue(request, now_ms).map_err(map_client_error)
    }

    /// Queues a new version of a file.
    pub fn enqueue_replacement(&self, data: UploadReplacementData) -> Result<i64, ServiceError> {
        let own_backup = data.own_backup;
        let mut request = UploadRequest::replacement(
            data.source_path,
            data.name,
            data.mime_type,
            data.file_id,
            data.base_version_number,
            data.current_name_encrypted,
        );
        request.own_backup = own_backup;
        let (request, now_ms) = self.configured(request)?;
        self.service.enqueue(request, now_ms).map_err(map_client_error)
    }

    pub fn events(&self) -> Arc<UploadEventStreamHandle> {
        Arc::new(UploadEventStreamHandle {
            runtime: self.root.runtime.clone(),
            receiver: Mutex::new(self.service.observe()),
        })
    }

    pub fn pause(&self, id: i64) -> Result<bool, ServiceError> {
        self.service
            .pause(id, transfer_now_ms().map_err(map_client_error)?)
            .map_err(map_client_error)
    }

    pub fn resume(&self, id: i64) -> Result<bool, ServiceError> {
        self.service
            .resume(id, transfer_now_ms().map_err(map_client_error)?)
            .map_err(map_client_error)
    }

    /// Cancels the upload, deletes its staged chunks and tells the server to abandon it.
    pub fn cancel(&self, id: i64) -> Result<(), ServiceError> {
        let now_ms = transfer_now_ms().map_err(map_client_error)?;
        self.root
            .runtime
            .block_on(self.service.cancel_and_abandon(id, now_ms))
            .map_err(map_client_error)
    }

    /// Queues a failed upload again without a new entry; `false` when it has not failed.
    pub fn retry(&self, id: i64) -> Result<bool, ServiceError> {
        self.service
            .retry(id, transfer_now_ms().map_err(map_client_error)?)
            .map_err(map_client_error)
    }

    pub fn list(&self) -> Result<Vec<UploadData>, ServiceError> {
        let items = self.service.list().map_err(map_client_error)?;
        let store = self.store.store.lock().map_err(|_| ServiceError::unavailable())?;
        Ok(items
            .into_iter()
            .map(|item| UploadData {
                progress: match item.state {
                    TransferState::Succeeded => 1.0,
                    _ => upload_progress(&store, item.id)
                        .map_or(0.0, |(done, count)| f64::from(done) / f64::from(count.max(1))),
                },
                id: item.id,
                file_id: item.file_id,
                name: item.name,
                state: format!("{:?}", item.state).to_lowercase(),
                attempts: item.attempts,
                last_error: item.last_error,
            })
            .collect())
    }

    /// Sends up to `limit` chunks of the oldest upload whose turn it is, and says how many the
    /// server took. One run at a time: a second call while one goes on answers 0. An upload that
    /// met no network or a busy server waits a while by itself, without a counted try. One whose
    /// session ran out at the server, or that gets nowhere for some twenty waits, starts over from
    /// its source as one counted try; one the server refuses starts over once. The entry's
    /// `file_id` may change then, for a file added to someone else's folder.
    pub fn run_next(
        &self,
        limit: u32,
        network: NetworkSignal,
        transport: Box<dyn ChunkTransport>,
    ) -> Result<u32, ServiceError> {
        let Some(run) = self.service.begin_run().map_err(map_client_error)? else {
            return Ok(0);
        };
        let next = transfer_now_ms().and_then(|now_ms| {
            self.root
                .runtime
                .block_on(run.next(limit as usize, network.into(), now_ms))
        });
        let (id, requests, mut outcome) = match next {
            Ok(Some((id, requests))) => (Some(id), requests, Ok(())),
            Ok(None) => (None, Vec::new(), Ok(())),
            Err(error) => (None, Vec::new(), Err(map_client_error(error))),
        };
        let mut completed = 0u32;
        for request in requests {
            let Some(id) = id.filter(|id| run.goes_on(*id)) else {
                break;
            };
            let headers = request
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect();
            let status = transport.upload_file(request.url, headers, request.body_path.to_string_lossy().into_owned());
            let reported = transfer_now_ms().and_then(|now_ms| {
                self.root
                    .runtime
                    .block_on(run.finished(id, &request.ticket, status, now_ms))
            });
            match reported {
                Ok(true) => {
                    report_progress(&self.service, id);
                    completed = completed.saturating_add(1);
                }
                Ok(false) => {}
                // The other requests are of the session that is over. The next call begins the new one.
                Err(UploadServiceError::SourceChangedRestarted) => break,
                Err(error) => {
                    outcome = Err(map_client_error(error));
                    break;
                }
            }
        }
        let ended = transfer_now_ms().and_then(|now_ms| self.root.runtime.block_on(run.end(id, now_ms)));
        outcome?;
        ended.map_err(map_client_error)?;
        Ok(completed)
    }

    /// Sends the keys of files added to a shared folder that still wait to reach its members.
    /// [`Self::run_next`] ends with it; call it when the app starts and when the network returns,
    /// so what a restart or a lost connection left behind goes out without a new upload.
    pub fn publish_pending(&self) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(
                self.service
                    .publish_pending(transfer_now_ms().map_err(map_client_error)?),
            )
            .map_err(map_client_error)
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DownloadData {
    pub file_id: String,
    pub name_encrypted: String,
    pub size_bytes: u64,
    pub chunk_size_bytes: u64,
    pub chunk_count: u32,
    pub object_version_id: String,
    /// True for a file the person opens from what others share with this account, read with
    /// `files().get_shared`. Only then it opens with the key it was shared with.
    #[uniffi(default = false)]
    pub shared_with_me: bool,
}

impl From<DownloadData> for DownloadFile {
    fn from(value: DownloadData) -> Self {
        Self {
            file_id: value.file_id,
            name_encrypted: value.name_encrypted,
            size_bytes: value.size_bytes,
            chunk_size_bytes: value.chunk_size_bytes,
            chunk_count: value.chunk_count,
            object_version_id: value.object_version_id,
            shared_with_me: value.shared_with_me,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DownloadOutcomeData {
    pub kind: String,
    pub path: Option<String>,
    pub frame_size: Option<u64>,
    pub context_limit: Option<u64>,
}

fn download_outcome(value: DownloadResult) -> DownloadOutcomeData {
    match value {
        DownloadResult::Ready(path) => DownloadOutcomeData {
            kind: "ready".into(),
            path: Some(path.to_string_lossy().into_owned()),
            frame_size: None,
            context_limit: None,
        },
        DownloadResult::Saved => DownloadOutcomeData {
            kind: "saved".into(),
            path: None,
            frame_size: None,
            context_limit: None,
        },
        DownloadResult::HandOff {
            frame_size,
            context_limit,
        } => DownloadOutcomeData {
            kind: "hand_off".into(),
            path: None,
            frame_size: Some(frame_size),
            context_limit: Some(context_limit),
        },
    }
}

/// `kind`: "started", "progress" (with the chunks), "ready", "cancelled" or
/// "hand_off" (too large for this process).
#[derive(Debug, Clone, uniffi::Record)]
pub struct DownloadEventData {
    pub kind: String,
    pub file_id: String,
    pub chunks_done: u32,
    pub chunk_count: u32,
}

impl From<DownloadEvent> for DownloadEventData {
    fn from(value: DownloadEvent) -> Self {
        let (kind, file_id, chunks_done, chunk_count) = match value {
            DownloadEvent::Started { file_id } => ("started", file_id, 0, 0),
            DownloadEvent::Progress {
                file_id,
                chunks_done,
                chunk_count,
            } => ("progress", file_id, chunks_done, chunk_count),
            DownloadEvent::Ready { file_id, .. } => ("ready", file_id, 0, 0),
            DownloadEvent::Cancelled { file_id } => ("cancelled", file_id, 0, 0),
            DownloadEvent::HandOff { file_id, .. } => ("hand_off", file_id, 0, 0),
        };
        Self {
            kind: kind.into(),
            file_id,
            chunks_done,
            chunk_count,
        }
    }
}

#[derive(uniffi::Object)]
pub struct DownloadEventStreamHandle {
    runtime: ClientRuntime,
    receiver: Mutex<Receiver<DownloadEvent>>,
}

#[uniffi::export]
impl DownloadEventStreamHandle {
    pub fn next(&self, timeout_ms: u64) -> Result<Option<DownloadEventData>, ServiceError> {
        Ok(next_event(&self.runtime, &self.receiver, timeout_ms)?.map(Into::into))
    }
}

#[derive(uniffi::Object)]
pub struct RangeReaderHandle {
    root: Arc<NativeClientHandle>,
    service: Arc<DownloadService>,
    reader: Mutex<beebeeb_client::downloads::RangeReader>,
}

#[uniffi::export]
impl RangeReaderHandle {
    /// The plaintext bytes from `start` up to `end`.
    pub fn read(&self, start: u64, end: u64) -> Result<Vec<u8>, ServiceError> {
        let mut reader = self.reader.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .runtime
            .block_on(self.service.read_with(&mut reader, start..end))
            .map_err(map_client_error)
    }
}

#[derive(uniffi::Object)]
pub struct DownloadServiceHandle {
    pub(crate) root: Arc<NativeClientHandle>,
    pub(crate) service: Arc<DownloadService>,
}

impl DownloadServiceHandle {
    /// `file` with its key ready: one kept over a restart may have come through a file request
    /// or a shared folder.
    fn prepared(&self, file: DownloadData) -> Result<DownloadFile, ServiceError> {
        let file = file.into();
        self.root
            .runtime
            .block_on(self.service.prepare_row(&file))
            .map_err(map_client_error)?;
        Ok(file)
    }
}

#[uniffi::export]
impl DownloadServiceHandle {
    pub fn open(&self, file: DownloadData) -> Result<DownloadOutcomeData, ServiceError> {
        let file = self.prepared(file)?;
        self.root
            .runtime
            .block_on(self.service.open(&file, transfer_now_ms().map_err(map_client_error)?))
            .map(download_outcome)
            .map_err(map_client_error)
    }

    /// Downloads into `directory/name`, never into the preview cache.
    pub fn save_to(
        &self,
        file: DownloadData,
        directory: String,
        name: String,
    ) -> Result<DownloadOutcomeData, ServiceError> {
        let directory = TrustedDirectory::open(std::path::Path::new(&directory))
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?;
        let file = self.prepared(file)?;
        self.root
            .runtime
            .block_on(self.service.save_to(&file, &directory, &name))
            .map(download_outcome)
            .map_err(map_client_error)
    }

    /// A reader of one file for a player: it keeps what it has opened, so frame 0 is not fetched
    /// again for every span.
    pub fn range_reader(&self, file: DownloadData) -> Result<Arc<RangeReaderHandle>, ServiceError> {
        let file = self.prepared(file)?;
        let reader = self.service.range_reader(&file).map_err(map_client_error)?;
        Ok(Arc::new(RangeReaderHandle {
            root: self.root.clone(),
            service: self.service.clone(),
            reader: Mutex::new(reader),
        }))
    }

    /// The plaintext bytes from `start` up to `end`, for one read ([`Self::range_reader`] for more).
    pub fn read_range(&self, file: DownloadData, start: u64, end: u64) -> Result<Vec<u8>, ServiceError> {
        let file = self.prepared(file)?;
        self.root
            .runtime
            .block_on(self.service.read_range(&file, start..end))
            .map_err(map_client_error)
    }

    pub fn events(&self) -> Arc<DownloadEventStreamHandle> {
        Arc::new(DownloadEventStreamHandle {
            runtime: self.root.runtime.clone(),
            receiver: Mutex::new(self.service.observe()),
        })
    }

    pub fn cancel(&self, file_id: String) -> Result<(), ServiceError> {
        self.service.cancel(&file_id).map_err(map_client_error)
    }

    pub fn clear_cache(&self) -> Result<(), ServiceError> {
        self.service.clear_cache().map_err(map_client_error)
    }
}

fn thumbnail_variant(value: &str) -> Result<ThumbnailVariant, ServiceError> {
    match value {
        "small" => Ok(ThumbnailVariant::Small),
        "medium" => Ok(ThumbnailVariant::Medium),
        "large" => Ok(ThumbnailVariant::Large),
        _ => Err(ServiceError::new(ServiceErrorKind::InvalidInput)),
    }
}

pub(super) fn platform(value: &str) -> Platform {
    match value {
        "ios" => Platform::Ios,
        "macos" => Platform::MacOs,
        "android" => Platform::Android,
        "windows" => Platform::Windows,
        "linux" => Platform::Linux,
        "web" => Platform::Web,
        _ => Platform::Unknown,
    }
}

#[derive(uniffi::Object)]
pub struct ThumbnailServiceHandle {
    pub(crate) root: Arc<NativeClientHandle>,
    pub(crate) service: Arc<ThumbnailService>,
    pub(crate) store: Arc<StoreHandle>,
    pub(crate) device_id: String,
    pub(crate) product: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ThumbnailEnqueueData {
    pub file_id: String,
    pub name_encrypted: String,
    pub source_path: String,
    pub variant: String,
    pub created_at_ms: i64,
    /// The picture's BlurHash from `FileKeyHandle.seal_photo_preview`, sent with the medium variant.
    #[uniffi(default = None)]
    pub preview_sealed: Option<String>,
}

#[uniffi::export]
impl ThumbnailServiceHandle {
    pub fn enqueue(&self, data: ThumbnailEnqueueData) -> Result<i64, ServiceError> {
        let session = self.root.session()?;
        // The store is free again before the job is queued: the queue takes it itself.
        let settings = {
            let store = self.store.store.lock().map_err(|_| ServiceError::unavailable())?;
            beebeeb_client::settings::load_local_settings(&store, &session, &self.device_id, &self.product)
                .map_err(map_client_error)?
                .ok_or_else(|| ServiceError::new(ServiceErrorKind::InvalidInput))?
        };
        self.service
            .enqueue_generation(
                ThumbnailJob {
                    file_id: data.file_id,
                    name_encrypted: data.name_encrypted,
                    source_path: data.source_path.into(),
                    variant: thumbnail_variant(&data.variant)?,
                    created_at_ms: data.created_at_ms,
                    wifi_only: settings.wifi_only,
                    preview_sealed: data.preview_sealed,
                },
                transfer_now_ms().map_err(map_client_error)?,
            )
            .map_err(map_client_error)
    }

    /// The next thumbnail of this device's own uploads, never one to fetch; `None` when none is left.
    /// Call it before the next upload, and `run_next` for the rest beside it.
    pub fn run_next_own(&self, network: NetworkSignal) -> Result<Option<String>, ServiceError> {
        self.root
            .runtime
            .block_on(
                self.service
                    .run_next_own(network.into(), transfer_now_ms().map_err(map_client_error)?),
            )
            .map(|path| path.map(|value| value.to_string_lossy().into_owned()))
            .map_err(map_client_error)
    }

    /// The next thumbnail to make or to fetch, those of this device's own uploads first.
    pub fn run_next(&self, network: NetworkSignal) -> Result<Option<String>, ServiceError> {
        self.root
            .runtime
            .block_on(
                self.service
                    .run_next(network.into(), transfer_now_ms().map_err(map_client_error)?),
            )
            .map(|path| path.map(|value| value.to_string_lossy().into_owned()))
            .map_err(map_client_error)
    }

    pub fn get(&self, file_id: String, name_encrypted: String, variant: String) -> Result<String, ServiceError> {
        self.root
            .runtime
            .block_on(self.service.get(
                &file_id,
                &name_encrypted,
                thumbnail_variant(&variant)?,
                transfer_now_ms().map_err(map_client_error)?,
            ))
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(map_client_error)
    }

    pub fn clear(&self) -> Result<(), ServiceError> {
        self.service.clear().map_err(map_client_error)
    }
}
