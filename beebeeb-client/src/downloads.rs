use std::{
    collections::HashSet,
    io::Write,
    ops::Range,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use beebeeb_core::{
    chunk_stream::{ChunkDecryptor, ExpectedChunkFormat, RangeOpener, VersionCounterStatus, check_version_counter},
    direct_transfer::{Geometry, Outcome, PinnedRetry, RetryDecision},
    download::{DownloadFailure, checked_frame_size_with_budget},
    encrypt::{NameMetadata, decrypt_file_metadata},
    kdf::{FileKey, derive_file_key},
    path_safety::{Rules, TrustedDirectory},
};
use beebeeb_store::{AssetClass, BoundedInsert, CacheEntry, Store, VersionObservation};
use beebeeb_types::limits::MemoryBudget;
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::{
    Client, ClientError, EngineEvent, EngineEvents, SessionKey,
    row_keys::{self, RowKeyError, RowKeyMaterial},
};

pub use beebeeb_transfer::{DownloadOutcome, download};

mod sealed_file;
pub use sealed_file::SealedFile;

#[derive(Debug, Clone)]
pub struct DownloadFile {
    pub file_id: String,
    pub name_encrypted: String,
    pub size_bytes: u64,
    pub chunk_size_bytes: u64,
    pub chunk_count: u32,
    pub object_version_id: String,
    /// The person opens it from what others share with this account: only then it opens with the key
    /// it was shared with. A file of the account's own drive never does.
    pub shared_with_me: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadEvent {
    Started {
        file_id: String,
    },
    Progress {
        file_id: String,
        chunks_done: u32,
        chunk_count: u32,
    },
    Ready {
        file_id: String,
        path: PathBuf,
    },
    Cancelled {
        file_id: String,
    },
    HandOff {
        file_id: String,
        frame_size: u64,
        context_limit: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadResult {
    Ready(PathBuf),
    Saved,
    HandOff { frame_size: u64, context_limit: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum DownloadServiceError {
    #[error("download state is unavailable")]
    State,
    #[error("the download was cancelled")]
    Cancelled,
    #[error("the downloaded content was truncated or unauthentic")]
    Truncated,
    #[error("an older file version was observed")]
    VersionRollback,
    #[error("protected file metadata has no version commitment")]
    MissingVersionCommitment,
    #[error("the download description is invalid")]
    InvalidDescription,
    #[error("the valid file needs a less constrained execution context")]
    HandOff { frame_size: u64, context_limit: u64 },
    #[error("publishing the downloaded file failed")]
    Publish,
    /// The file came through a file request or a shared folder and the key it was sealed with
    /// cannot be read. No other key is tried.
    #[error("the key of this file is not available")]
    KeyUnavailable,
    /// The person who shares the file has another key than the one this device remembers, so it is
    /// not opened. The person can accept the new key (`Client::accept_sender_key`).
    #[error("the key of the person who shares this file changed")]
    SenderKeyChanged,
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl From<RowKeyError> for DownloadServiceError {
    fn from(error: RowKeyError) -> Self {
        match error {
            RowKeyError::Unavailable => Self::KeyUnavailable,
            RowKeyError::SenderKeyChanged => Self::SenderKeyChanged,
            RowKeyError::Client(error) => Self::Client(error),
        }
    }
}

/// The authenticated metadata of a file, with the key its content is under.
struct FileKeys {
    metadata: NameMetadata,
    content_key: FileKey,
}

pub struct DownloadService {
    client: Arc<Client>,
    store: Arc<Mutex<Store>>,
    cache_root: PathBuf,
    budget: MemoryBudget,
    cancelled: Mutex<HashSet<String>>,
    events: broadcast::Sender<DownloadEvent>,
    engine_events: EngineEvents,
}

impl DownloadService {
    pub fn new(
        client: Arc<Client>,
        store: Arc<Mutex<Store>>,
        cache_root: impl Into<PathBuf>,
        cache_limit_bytes: u64,
        budget: MemoryBudget,
    ) -> Result<Self, DownloadServiceError> {
        let cache_root = cache_root.into();
        std::fs::create_dir_all(&cache_root).map_err(|_| DownloadServiceError::State)?;
        store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .set_asset_limit(AssetClass::Cache, cache_limit_bytes)
            .map_err(|_| DownloadServiceError::State)?;
        let (events, _) = broadcast::channel(64);
        let engine_events = client.events();
        Ok(Self {
            client,
            store,
            cache_root,
            budget,
            cancelled: Mutex::new(HashSet::new()),
            events,
            engine_events,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        client: Arc<Client>,
        store: Arc<Mutex<Store>>,
        master_key: Arc<beebeeb_core::kdf::MasterKey>,
        cache_root: impl Into<PathBuf>,
        cache_limit_bytes: u64,
        budget: MemoryBudget,
    ) -> Result<Self, DownloadServiceError> {
        client.set_session_key_for_test(master_key)?;
        Self::new(client, store, cache_root, cache_limit_bytes, budget)
    }

    /// Whether this service works for `client` itself.
    #[cfg(all(feature = "uploads", feature = "files"))]
    pub(crate) fn is_of(&self, client: &Arc<Client>) -> bool {
        Arc::ptr_eq(&self.client, client)
    }

    /// The lock's gates for the free functions and services that work through this service.
    pub(crate) fn person_call(&self, action: crate::LockedAction) -> Result<(), ClientError> {
        self.client.person_call(action)
    }

    pub(crate) fn work_call(&self) -> Result<(), ClientError> {
        self.client.work_call()
    }

    pub fn observe(&self) -> broadcast::Receiver<DownloadEvent> {
        self.events.subscribe()
    }

    pub fn cancel(&self, file_id: &str) -> Result<(), DownloadServiceError> {
        self.cancelled
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .insert(file_id.to_owned());
        Ok(())
    }

    pub async fn open(&self, file: &DownloadFile, now_ms: i64) -> Result<DownloadResult, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        self.open_inner(file, now_ms).await
    }

    pub(crate) async fn open_inner(
        &self,
        file: &DownloadFile,
        now_ms: i64,
    ) -> Result<DownloadResult, DownloadServiceError> {
        let session_key = self.client.held_key()?;
        self.make_row_ready(file, &session_key).await?;
        let FileKeys { metadata, content_key } = self.file_keys(file, &session_key)?;
        self.check_counter_before_authentication(file, &metadata)?;
        let (cache_key, version_id) = cache_identity(file, &metadata);
        let cached = {
            self.store
                .lock()
                .map_err(|_| DownloadServiceError::State)?
                .cache_entry(AssetClass::Cache, &cache_key)
                .map_err(|_| DownloadServiceError::State)?
        };
        if let Some(entry) = cached {
            let path = PathBuf::from(&entry.path);
            if path.is_file() {
                if !session_key.is_current(&self.client) {
                    return Err(ClientError::StaleAccount.into());
                }
                self.store
                    .lock()
                    .map_err(|_| DownloadServiceError::State)?
                    .touch_cache_entry(AssetClass::Cache, &cache_key, now_ms)
                    .map_err(|_| DownloadServiceError::State)?;
                self.observe_authenticated_counter(file, &metadata)?;
                return Ok(DownloadResult::Ready(path));
            }
        }
        let directory = TrustedDirectory::open(&self.cache_root).map_err(|_| DownloadServiceError::Publish)?;
        let name = format!("{}.bbcache", cache_key.replace(':', "-"));
        let outcome = self
            .save_internal(
                file,
                FileKeys {
                    metadata: metadata.clone(),
                    content_key,
                },
                &session_key,
                &directory,
                &name,
                Some(self.cache_root.join(&name)),
            )
            .await?;
        let DownloadResult::Ready(path) = outcome else {
            return Ok(outcome);
        };
        let entry = CacheEntry {
            key: cache_key,
            file_id: Some(file.file_id.clone()),
            version_id: Some(version_id),
            path: path.to_string_lossy().into_owned(),
            size_bytes: std::fs::metadata(&path).map_err(|_| DownloadServiceError::State)?.len(),
            last_accessed: now_ms,
        };
        if !session_key.is_current(&self.client) {
            let _ = std::fs::remove_file(&path);
            return Err(ClientError::StaleAccount.into());
        }
        let evicted = self
            .store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .put_cache_entry(AssetClass::Cache, &entry, BoundedInsert::EvictOldest)
            .map_err(|_| DownloadServiceError::State)?;
        if !evicted.accepted {
            let _ = std::fs::remove_file(&path);
            return Err(DownloadServiceError::Publish);
        }
        for old in evicted.paths_to_remove {
            let _ = std::fs::remove_file(old);
        }
        Ok(DownloadResult::Ready(path))
    }

    pub async fn save_to(
        &self,
        file: &DownloadFile,
        directory: &TrustedDirectory,
        output_name: &str,
    ) -> Result<DownloadResult, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        let session_key = self.client.held_key()?;
        self.make_row_ready(file, &session_key).await?;
        let keys = self.file_keys(file, &session_key)?;
        self.save_internal(file, keys, &session_key, directory, output_name, None)
            .await
    }

    /// Reads from the server how `file` is sealed, when neither this process nor the store knows
    /// its row: a caller that kept a [`DownloadFile`] over a restart asks this before it opens
    /// it. A file whose content is on this device already needs nothing.
    pub async fn prepare_row(&self, file: &DownloadFile) -> Result<(), DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        let session_key = self.client.held_key()?;
        let known = file.shared_with_me || self.client.row_is_known(&file.file_id);
        if !known && self.row_material(file)?.is_none() {
            let cached = decrypt_file_metadata(session_key.master_key(), &file.file_id, &file.name_encrypted)
                .is_ok_and(|metadata| self.is_cached(&cache_identity(file, &metadata).0));
            if cached {
                return Ok(());
            }
            self.client.get_file_inner(&file.file_id).await?;
        }
        self.make_row_ready(file, &session_key).await
    }

    fn is_cached(&self, cache_key: &str) -> bool {
        self.store
            .lock()
            .ok()
            .and_then(|store| store.cache_entry(AssetClass::Cache, cache_key).ok().flatten())
            .is_some_and(|entry| std::path::Path::new(&entry.path).is_file())
    }

    /// The sealed key of a row that is not under the account key, as this device holds it. What an
    /// item was shared with is kept apart, for a file opened as shared only.
    fn row_material(&self, file: &DownloadFile) -> Result<Option<RowKeyMaterial>, DownloadServiceError> {
        let held = if file.shared_with_me {
            self.client.held_shared_material(&file.file_id)
        } else {
            self.client.held_row_material(&file.file_id)
        };
        if held.is_some() {
            return Ok(held);
        }
        let stored = self
            .store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .sync_position(&row_key_scope(file))
            .map_err(|_| DownloadServiceError::State)?;
        Ok(stored
            .and_then(|stored| serde_json::from_slice::<RowKeyMaterial>(&stored).ok())
            .filter(|stored| stored.is_shared() == file.shared_with_me))
    }

    /// Asks the server how a file of somebody else was shared with this account.
    #[cfg(all(feature = "shares", feature = "contacts"))]
    async fn shared_material(
        &self,
        file: &DownloadFile,
        session_key: &SessionKey,
    ) -> Result<RowKeyMaterial, DownloadServiceError> {
        let read = self
            .client
            .shared_material(
                session_key.master_key(),
                &self.store,
                &file.file_id,
                &file.name_encrypted,
            )
            .await;
        Ok(read?)
    }

    #[cfg(not(all(feature = "shares", feature = "contacts")))]
    async fn shared_material(&self, _: &DownloadFile, _: &SessionKey) -> Result<RowKeyMaterial, DownloadServiceError> {
        Err(DownloadServiceError::KeyUnavailable)
    }

    /// Has the key of a row that is not under the account key ready, and keeps it (sealed) in the
    /// store, so a file kept on this device opens without a network after a restart.
    pub(crate) async fn make_row_ready(
        &self,
        file: &DownloadFile,
        session_key: &SessionKey,
    ) -> Result<(), DownloadServiceError> {
        let id = &file.file_id;
        let held = self.row_material(file)?;
        let master = session_key.master_key();
        let material = match held {
            Some(held) if row_keys::open(master, id, &file.name_encrypted, &held).is_ok() => held,
            _ if file.shared_with_me => self.shared_material(file, session_key).await?,
            None if !self.client.row_is_special(id) => return Ok(()),
            _ => self.client.row_material(master, id, &file.name_encrypted).await?,
        };
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        let bytes = serde_json::to_vec(&material).map_err(|_| DownloadServiceError::State)?;
        let scope = row_key_scope(file);
        let mut store = self.store.lock().map_err(|_| DownloadServiceError::State)?;
        if store.sync_position(&scope).ok().flatten().as_ref() != Some(&bytes) {
            store
                .set_sync_position(&scope, &bytes)
                .map_err(|_| DownloadServiceError::State)?;
        }
        Ok(())
    }

    /// Plaintext bytes `range` of a v2 file for a video player, up to the
    /// archive output budget. The one release path of [`Self::read_range`]
    /// (core Never break): core's `RangeOpener` opens frame 0 first (I3),
    /// refuses a geometry no real version has before anything is fetched (I2)
    /// and releases only frames it authenticated at their index, for the one
    /// version the file's authenticated metadata commits to.
    pub async fn video_range(&self, file: &DownloadFile, range: Range<u64>) -> Result<Vec<u8>, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        validate_description(file)?;
        if range.start > range.end || range.end > file.size_bytes {
            return Err(DownloadServiceError::InvalidDescription);
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        if file.chunk_size_bytes == 0 || file.chunk_count == 0 {
            return Err(DownloadServiceError::InvalidDescription);
        }
        self.make_row_ready(file, &self.client.held_key()?).await?;
        let mut reader = self.range_reader_inner(file)?;
        if reader.metadata.chunk_format != ExpectedChunkFormat::V2 || reader.metadata.version.is_none() {
            return Err(DownloadServiceError::InvalidDescription);
        }
        self.read_with_cap(&mut reader, range, self.budget.archive_output_bytes)
            .await
    }

    /// Plaintext bytes `range` of `file`, v1 or v2, through core's `RangeOpener` (core Never
    /// break: plaintext before `finish()` only from frames `RangeOpener` authenticated at the
    /// requested index, for one recorded version). Each call is its own session: frame 0 opens
    /// first (I3), so a range that does not start in chunk 0 also fetches chunk 0. A caller that
    /// reads one file many times keeps a [`RangeReader`] instead ([`Self::read_with`]).
    ///
    /// v1 frames carry no position or version binding (I9): the same gap the whole-file read has.
    pub async fn read_range(&self, file: &DownloadFile, range: Range<u64>) -> Result<Vec<u8>, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        self.make_row_ready(file, &self.client.held_key()?).await?;
        let mut reader = self.range_reader_inner(file)?;
        self.read_with_inner(&mut reader, range).await
    }

    /// A reader of one recorded version of `file`: its pin and commitment come from the file's
    /// authenticated metadata, never a server field. The key of a file from a file request or a
    /// shared folder has to be on this device: [`Self::prepare_row`] reads it.
    pub fn range_reader(&self, file: &DownloadFile) -> Result<RangeReader, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        self.range_reader_inner(file)
    }

    pub(crate) fn range_reader_inner(&self, file: &DownloadFile) -> Result<RangeReader, DownloadServiceError> {
        if let Some(DownloadResult::HandOff {
            frame_size,
            context_limit,
        }) = self.check_budget(file)?
        {
            return Err(DownloadServiceError::HandOff {
                frame_size,
                context_limit,
            });
        }
        let session_key = self.client.held_key()?;
        let FileKeys { metadata, content_key } = self.file_keys(file, &session_key)?;
        self.check_counter_before_authentication(file, &metadata)?;
        let overhead = u64::from(file.chunk_count)
            .checked_mul(28)
            .ok_or(DownloadServiceError::InvalidDescription)?;
        let geometry = Geometry {
            chunk_count: file.chunk_count,
            chunk_size: file.chunk_size_bytes,
            encrypted_size: file
                .size_bytes
                .checked_add(overhead)
                .ok_or(DownloadServiceError::InvalidDescription)?,
            original_size: file.size_bytes,
        };
        let mut reader = RangeReader {
            file: file.clone(),
            metadata,
            geometry,
            generation: session_key.generation(),
            content_key,
            opener: None,
        };
        // A geometry no real version has is refused before anything is fetched (I2).
        reader.opener = Some(reader.new_opener()?);
        Ok(reader)
    }

    /// Plaintext bytes `range` through `reader`. A chunk this reader's opener already opened
    /// starts a new opener (frame 0 again): `RangeOpener` opens each index once per session.
    pub async fn read_with(
        &self,
        reader: &mut RangeReader,
        range: Range<u64>,
    ) -> Result<Vec<u8>, DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        self.read_with_inner(reader, range).await
    }

    pub(crate) async fn read_with_inner(
        &self,
        reader: &mut RangeReader,
        range: Range<u64>,
    ) -> Result<Vec<u8>, DownloadServiceError> {
        let cap = range_read_cap(&reader.file);
        self.read_with_cap(reader, range, cap).await
    }

    /// [`Self::read_with`] for a range of at most `cap` bytes.
    async fn read_with_cap(
        &self,
        reader: &mut RangeReader,
        range: Range<u64>,
        cap: u64,
    ) -> Result<Vec<u8>, DownloadServiceError> {
        let file = reader.file.clone();
        if range.start > range.end || range.end > file.size_bytes {
            return Err(DownloadServiceError::InvalidDescription);
        }
        if range.is_empty() {
            return Ok(Vec::new());
        }
        if range.end - range.start > cap {
            return Err(DownloadServiceError::InvalidDescription);
        }
        let session_key = self.client.held_key()?;
        if session_key.generation() != reader.generation {
            return Err(ClientError::StaleAccount.into());
        }
        let stride = file.chunk_size_bytes;
        let first = u32::try_from(range.start / stride).map_err(|_| DownloadServiceError::InvalidDescription)?;
        let last = u32::try_from((range.end - 1) / stride).map_err(|_| DownloadServiceError::InvalidDescription)?;
        let reopened = reader
            .opener
            .as_ref()
            .is_none_or(|opener| (first..=last).any(|index| opener.is_opened(index)));
        if reopened {
            reader.opener = Some(reader.new_opener()?);
        }
        let mut opener = reader.opener.take().ok_or(DownloadServiceError::State)?;
        let result = self
            .open_span(&file, &mut opener, first, last, session_key.generation())
            .await;
        reader.opener = Some(opener);
        let selected = result?;
        let start = usize::try_from(range.start - u64::from(first) * stride)
            .map_err(|_| DownloadServiceError::InvalidDescription)?;
        let end = usize::try_from(range.end - range.start)
            .ok()
            .and_then(|len| start.checked_add(len))
            .ok_or(DownloadServiceError::InvalidDescription)?;
        if end > selected.len() {
            return Err(DownloadServiceError::Truncated);
        }
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        self.observe_authenticated_counter(&file, &reader.metadata)?;
        Ok(selected[start..end].to_vec())
    }

    /// Fetch and open chunks `first..=last` (frame 0 first when the opener has not opened it).
    async fn open_span(
        &self,
        file: &DownloadFile,
        opener: &mut RangeOpener,
        first: u32,
        last: u32,
        generation: u64,
    ) -> Result<Zeroizing<Vec<u8>>, DownloadServiceError> {
        if opener.format().is_none() && first != 0 {
            drop(self.open_chunk(file, opener, 0, generation).await?);
        }
        let mut selected = Zeroizing::new(Vec::new());
        for index in first..=last {
            let plain = self.open_chunk(file, opener, index, generation).await?;
            selected.extend_from_slice(&plain);
        }
        Ok(selected)
    }

    async fn open_chunk(
        &self,
        file: &DownloadFile,
        opener: &mut RangeOpener,
        index: u32,
        generation: u64,
    ) -> Result<Zeroizing<Vec<u8>>, DownloadServiceError> {
        let expected = opener
            .geometry()
            .chunk_length(index)
            .ok_or(DownloadServiceError::InvalidDescription)?;
        let frame = self.fetch_chunk(file, index, expected, generation).await?;
        if frame.len() as u64 != expected {
            return Err(DownloadServiceError::Truncated);
        }
        opener.open(index, &frame).map_err(|_| DownloadServiceError::Truncated)
    }

    /// Account-free share-view download. The caller supplies the opaque share
    /// file key and the metadata already authenticated under that key.
    #[allow(clippy::too_many_arguments)]
    pub async fn share_view_download(
        &self,
        token: &str,
        passphrase: Option<&str>,
        file_id: &str,
        file_key: &FileKey,
        metadata: &NameMetadata,
        chunk_count: u32,
        size_bytes: u64,
        chunk_size_bytes: u64,
        directory: &TrustedDirectory,
        output_name: &str,
    ) -> Result<DownloadResult, DownloadServiceError> {
        let description = DownloadFile {
            file_id: file_id.to_owned(),
            name_encrypted: String::new(),
            size_bytes,
            chunk_size_bytes,
            chunk_count,
            object_version_id: String::new(),
            shared_with_me: false,
        };
        if let Some(outcome) = self.check_budget(&description)? {
            return Ok(outcome);
        }
        let (pending, mut output) = directory
            .begin_publish(output_name, Rules::Host)
            .map_err(|_| DownloadServiceError::Publish)?;
        let key = FileKey::from_bytes(*file_key.as_bytes());
        let mut decryptor =
            ChunkDecryptor::for_version_with_file_key(key, file_id, metadata.chunk_format, metadata.version);
        let expected_ciphertext = size_bytes
            .checked_add(
                u64::from(chunk_count)
                    .checked_mul(28)
                    .ok_or(DownloadServiceError::InvalidDescription)?,
            )
            .ok_or(DownloadServiceError::InvalidDescription)?;
        let mut written = 0u64;
        let manifest = self
            .client
            .execute(&beebeeb_api::routes::shares::chunk_manifest(token, passphrase), &())
            .await;
        if let Ok(manifest) = manifest {
            if manifest.chunk_count != chunk_count
                || manifest.size_bytes != size_bytes
                || manifest.chunks.len() != chunk_count as usize
            {
                return Err(DownloadServiceError::InvalidDescription);
            }
            for index in 0..chunk_count {
                let description = manifest
                    .chunks
                    .get(index as usize)
                    .ok_or(DownloadServiceError::InvalidDescription)?;
                let expected = share_frame_len(index, chunk_count, size_bytes, chunk_size_bytes)?;
                if description.index != index || description.size_bytes != expected {
                    return Err(DownloadServiceError::InvalidDescription);
                }
                let frame = self
                    .client
                    .execute_raw(
                        &beebeeb_api::routes::shares::chunk(token, index, &manifest.download_token, passphrase),
                        &(),
                    )
                    .await?;
                if frame.len() as u64 != expected {
                    return Err(DownloadServiceError::Truncated);
                }
                let plain = decryptor
                    .push_frame(&frame)
                    .map_err(|_| DownloadServiceError::Truncated)?;
                output
                    .write_all(&plain.data)
                    .map_err(|_| DownloadServiceError::Publish)?;
                written = written
                    .checked_add(plain.data.len() as u64)
                    .ok_or(DownloadServiceError::InvalidDescription)?;
            }
        } else {
            let error = manifest.unwrap_err();
            const WHOLE_FILE_LIMIT: u64 = 256 * 1024 * 1024 + 28;
            if !is_not_found(&error) || expected_ciphertext > WHOLE_FILE_LIMIT {
                return Err(DownloadServiceError::Client(error));
            }
            let encrypted = self
                .client
                .execute_raw(&beebeeb_api::routes::downloads::share_file(token), &())
                .await?;
            if encrypted.len() as u64 != expected_ciphertext {
                return Err(DownloadServiceError::Truncated);
            }
            let mut offset = 0usize;
            for index in 0..chunk_count {
                let frame_len = usize::try_from(share_frame_len(index, chunk_count, size_bytes, chunk_size_bytes)?)
                    .map_err(|_| DownloadServiceError::InvalidDescription)?;
                let end = offset
                    .checked_add(frame_len)
                    .ok_or(DownloadServiceError::InvalidDescription)?;
                let frame = encrypted.get(offset..end).ok_or(DownloadServiceError::Truncated)?;
                let plain = decryptor
                    .push_frame(frame)
                    .map_err(|_| DownloadServiceError::Truncated)?;
                output
                    .write_all(&plain.data)
                    .map_err(|_| DownloadServiceError::Publish)?;
                written = written
                    .checked_add(plain.data.len() as u64)
                    .ok_or(DownloadServiceError::InvalidDescription)?;
                offset = end;
            }
        }
        decryptor.finish().map_err(|_| DownloadServiceError::Truncated)?;
        if written != size_bytes {
            return Err(DownloadServiceError::Truncated);
        }
        output.sync_all().map_err(|_| DownloadServiceError::Publish)?;
        drop(output);
        pending.commit().map_err(|_| DownloadServiceError::Publish)?;
        Ok(DownloadResult::Saved)
    }

    pub fn clear_cache(&self) -> Result<(), DownloadServiceError> {
        let paths = self
            .store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .clear_cache_index(AssetClass::Cache)
            .map_err(|_| DownloadServiceError::State)?;
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }

    pub fn observe_file_version(
        &self,
        file_id: &str,
        counter: u64,
    ) -> Result<VersionObservation, DownloadServiceError> {
        self.observe_version(file_id, file_id, counter)
    }

    /// `scope` is where the highest version of the file `file_id` is remembered.
    fn observe_version(
        &self,
        scope: &str,
        file_id: &str,
        counter: u64,
    ) -> Result<VersionObservation, DownloadServiceError> {
        let observed = self
            .store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .observe_file_version(scope, counter)
            .map_err(|_| DownloadServiceError::State)?;
        if let VersionObservation::Older { highest } = observed {
            self.engine_events.emit(EngineEvent::VersionRollback {
                file_id: file_id.to_owned(),
                observed: counter,
                highest,
            });
        }
        Ok(observed)
    }

    async fn save_internal(
        &self,
        file: &DownloadFile,
        keys: FileKeys,
        session_key: &SessionKey,
        directory: &TrustedDirectory,
        output_name: &str,
        published_path: Option<PathBuf>,
    ) -> Result<DownloadResult, DownloadServiceError> {
        if let Some(outcome) = self.check_budget(file)? {
            return Ok(outcome);
        }
        let FileKeys { metadata, content_key } = keys;
        self.check_counter_before_authentication(file, &metadata)?;
        self.cancelled
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .remove(&file.file_id);
        let (pending, mut output) = directory
            .begin_publish(output_name, Rules::Host)
            .map_err(|_| DownloadServiceError::Publish)?;
        self.emit(DownloadEvent::Started {
            file_id: file.file_id.clone(),
        });
        let mut decryptor = ChunkDecryptor::for_version_with_file_key(
            content_key,
            &file.file_id,
            metadata.chunk_format,
            metadata.version,
        );
        let mut written = 0u64;
        for index in 0..file.chunk_count {
            if self
                .cancelled
                .lock()
                .map_err(|_| DownloadServiceError::State)?
                .contains(&file.file_id)
            {
                self.emit(DownloadEvent::Cancelled {
                    file_id: file.file_id.clone(),
                });
                return Err(DownloadServiceError::Cancelled);
            }
            let expected_frame = share_frame_len(index, file.chunk_count, file.size_bytes, file.chunk_size_bytes)?;
            let frame = self
                .fetch_chunk(file, index, expected_frame, session_key.generation())
                .await?;
            if frame.len() as u64 != expected_frame {
                return Err(DownloadServiceError::Truncated);
            }
            let plain = decryptor
                .push_frame(&frame)
                .map_err(|_| DownloadServiceError::Truncated)?;
            output
                .write_all(&plain.data)
                .map_err(|_| DownloadServiceError::Publish)?;
            written = written
                .checked_add(plain.data.len() as u64)
                .ok_or(DownloadServiceError::InvalidDescription)?;
            self.emit(DownloadEvent::Progress {
                file_id: file.file_id.clone(),
                chunks_done: index + 1,
                chunk_count: file.chunk_count,
            });
        }
        decryptor.finish().map_err(|_| DownloadServiceError::Truncated)?;
        if written != file.size_bytes {
            return Err(DownloadServiceError::Truncated);
        }
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        self.observe_authenticated_counter(file, &metadata)?;
        output.sync_all().map_err(|_| DownloadServiceError::Publish)?;
        drop(output);
        pending.commit().map_err(|_| DownloadServiceError::Publish)?;
        match published_path {
            Some(path) => {
                self.emit(DownloadEvent::Ready {
                    file_id: file.file_id.clone(),
                    path: path.clone(),
                });
                Ok(DownloadResult::Ready(path))
            }
            None => Ok(DownloadResult::Saved),
        }
    }

    fn check_budget(&self, file: &DownloadFile) -> Result<Option<DownloadResult>, DownloadServiceError> {
        validate_description(file)?;
        match checked_frame_size_with_budget(
            file.size_bytes,
            file.chunk_count,
            Some(file.chunk_size_bytes),
            self.budget,
        ) {
            Ok(_) => Ok(None),
            Err(DownloadFailure::TooLargeForContext {
                frame_size,
                context_limit,
            }) => {
                self.emit(DownloadEvent::HandOff {
                    file_id: file.file_id.clone(),
                    frame_size,
                    context_limit,
                });
                self.engine_events.emit(EngineEvent::HandOff {
                    ticket: file.file_id.clone(),
                });
                Ok(Some(DownloadResult::HandOff {
                    frame_size,
                    context_limit,
                }))
            }
            Err(_) => Err(DownloadServiceError::InvalidDescription),
        }
    }

    /// A row's own key where it has one, else the account's. A row that is known to have its own
    /// is never opened with the account's.
    fn file_keys(&self, file: &DownloadFile, session_key: &SessionKey) -> Result<FileKeys, DownloadServiceError> {
        let id = &file.file_id;
        if let Some(material) = self.row_material(file)? {
            let row = row_keys::open(session_key.master_key(), id, &file.name_encrypted, &material)?;
            return Ok(FileKeys {
                metadata: row.metadata,
                content_key: row.content_key,
            });
        }
        if file.shared_with_me || self.client.row_is_special(id) {
            return Err(DownloadServiceError::KeyUnavailable);
        }
        let metadata = decrypt_file_metadata(session_key.master_key(), id, &file.name_encrypted)
            .map_err(|_| DownloadServiceError::InvalidDescription)?;
        Ok(FileKeys {
            metadata,
            content_key: derive_file_key(session_key.master_key(), id.as_bytes()),
        })
    }

    fn check_counter_before_authentication(
        &self,
        file: &DownloadFile,
        metadata: &NameMetadata,
    ) -> Result<(), DownloadServiceError> {
        // Guus's ruling of 2026-11-07: a v2 record without a commitment opens
        // nothing (core refuses its frame 0), so it is refused before a fetch.
        if metadata.chunk_format == ExpectedChunkFormat::V2 && metadata.version.is_none() {
            return Err(DownloadServiceError::MissingVersionCommitment);
        }
        let highest = self
            .store
            .lock()
            .map_err(|_| DownloadServiceError::State)?
            .highest_file_version(&local_id(file))
            .map_err(|_| DownloadServiceError::State)?;
        let Some(version) = metadata.version else {
            if let Some(highest) = highest {
                self.engine_events.emit(EngineEvent::VersionRollback {
                    file_id: file.file_id.clone(),
                    observed: 0,
                    highest,
                });
                return Err(DownloadServiceError::VersionRollback);
            }
            return Ok(());
        };
        if check_version_counter(version.counter, highest) == VersionCounterStatus::Rollback {
            self.engine_events.emit(EngineEvent::VersionRollback {
                file_id: file.file_id.clone(),
                observed: version.counter,
                highest: highest.unwrap_or(version.counter),
            });
            return Err(DownloadServiceError::VersionRollback);
        }
        Ok(())
    }

    fn observe_authenticated_counter(
        &self,
        file: &DownloadFile,
        metadata: &NameMetadata,
    ) -> Result<(), DownloadServiceError> {
        let Some(version) = metadata.version else {
            return Ok(());
        };
        if matches!(
            self.observe_version(&local_id(file), &file.file_id, version.counter)?,
            VersionObservation::Older { .. }
        ) {
            return Err(DownloadServiceError::VersionRollback);
        }
        Ok(())
    }

    async fn fetch_chunk(
        &self,
        file: &DownloadFile,
        index: u32,
        expected_frame: u64,
        generation: u64,
    ) -> Result<Vec<u8>, DownloadServiceError> {
        let max_bytes = usize::try_from(expected_frame).map_err(|_| DownloadServiceError::InvalidDescription)?;
        let retry = PinnedRetry::default();
        let mut waited = Duration::ZERO;
        let mut attempt = 1;
        loop {
            match self
                .client
                .execute_raw_bounded_for_generation(
                    &beebeeb_api::routes::downloads::chunk(&file.file_id, index, &file.object_version_id),
                    &(),
                    max_bytes,
                    generation,
                )
                .await
            {
                Ok(frame) => return Ok(frame),
                Err(error) => {
                    let outcome = retry_outcome(&error);
                    match retry.decide(attempt, waited, &outcome) {
                        RetryDecision::Wait(delay) => {
                            tokio::time::sleep(delay).await;
                            waited = waited.saturating_add(delay);
                            attempt = attempt.saturating_add(1);
                        }
                        RetryDecision::GiveUp => return Err(DownloadServiceError::Client(error)),
                    }
                }
            }
        }
    }

    fn emit(&self, event: DownloadEvent) {
        let _ = self.events.send(event);
    }
}

/// One recorded version of one file, read at any offset ([`DownloadService::read_with`]).
pub struct RangeReader {
    file: DownloadFile,
    metadata: NameMetadata,
    geometry: Geometry,
    generation: u64,
    content_key: FileKey,
    opener: Option<RangeOpener>,
}

impl std::fmt::Debug for RangeReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RangeReader")
            .field("geometry", &self.geometry)
            .field("pin", &self.metadata.chunk_format)
            .finish_non_exhaustive()
    }
}

impl RangeReader {
    pub fn file(&self) -> &DownloadFile {
        &self.file
    }

    fn new_opener(&self) -> Result<RangeOpener, DownloadServiceError> {
        RangeOpener::new(
            FileKey::from_bytes(*self.content_key.as_bytes()),
            &self.file.file_id,
            self.metadata.chunk_format,
            self.metadata.version,
            self.geometry,
            self.file.size_bytes,
        )
        .map_err(|_| DownloadServiceError::InvalidDescription)
    }
}

/// The longest read [`DownloadService::read_with`] serves: a zip's whole central directory
/// (core's archive limit) across two partial chunks.
pub fn range_read_cap(file: &DownloadFile) -> u64 {
    beebeeb_core::archives::limits::MAX_CENTRAL_DIRECTORY_BYTES.saturating_add(file.chunk_size_bytes.saturating_mul(2))
}

/// The name this device keeps what it knows of the file under. A file opened as shared has one of
/// its own: nothing of it, its content or its version, is ever taken for a file of the account's
/// own drive.
fn local_id(file: &DownloadFile) -> String {
    if file.shared_with_me {
        row_keys::shared_local_id(&file.file_id)
    } else {
        file.file_id.clone()
    }
}

/// Where the store keeps the sealed key of a row that is not under the account key.
fn row_key_scope(file: &DownloadFile) -> String {
    row_keys::row_key_scope(&local_id(file))
}

fn cache_identity(file: &DownloadFile, metadata: &NameMetadata) -> (String, Vec<u8>) {
    let version_id = metadata
        .version
        .map(|version| version.version_id.to_vec())
        .unwrap_or_else(|| beebeeb_core::hash::sha256(file.name_encrypted.as_bytes()));
    let key = format!("{}:{}", local_id(file), cache_suffix(&version_id));
    (key, version_id)
}

fn cache_suffix(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn retry_outcome(error: &ClientError) -> Outcome {
    match error {
        ClientError::Transport(crate::TransportError::Network) => Outcome::Retry,
        ClientError::Transport(_) => Outcome::ApiForThisFile,
        ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 429 || server.status >= 500 => {
            Outcome::Retry
        }
        _ => Outcome::ApiForThisFile,
    }
}

fn validate_description(file: &DownloadFile) -> Result<(), DownloadServiceError> {
    if file.chunk_size_bytes == 0 || file.chunk_count == 0 {
        return Err(DownloadServiceError::InvalidDescription);
    }
    let expected = if file.size_bytes == 0 {
        1
    } else {
        file.size_bytes
            .checked_sub(1)
            .and_then(|value| value.checked_div(file.chunk_size_bytes))
            .and_then(|value| value.checked_add(1))
            .ok_or(DownloadServiceError::InvalidDescription)?
    };
    if expected != u64::from(file.chunk_count) {
        return Err(DownloadServiceError::InvalidDescription);
    }
    Ok(())
}

fn share_frame_len(
    index: u32,
    chunk_count: u32,
    size_bytes: u64,
    chunk_size_bytes: u64,
) -> Result<u64, DownloadServiceError> {
    let plain_len = if index + 1 == chunk_count {
        size_bytes
            .checked_sub(
                u64::from(index)
                    .checked_mul(chunk_size_bytes)
                    .ok_or(DownloadServiceError::InvalidDescription)?,
            )
            .ok_or(DownloadServiceError::InvalidDescription)?
    } else {
        chunk_size_bytes
    };
    plain_len
        .checked_add(28)
        .ok_or(DownloadServiceError::InvalidDescription)
}

fn is_not_found(error: &ClientError) -> bool {
    matches!(error, ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 404)
}

pub fn observe_version_counter(
    events: &EngineEvents,
    file_id: &str,
    observed: u64,
    remembered_highest: Option<u64>,
) -> VersionCounterStatus {
    let status = check_version_counter(observed, remembered_highest);
    if status == VersionCounterStatus::Rollback {
        events.emit(EngineEvent::VersionRollback {
            file_id: file_id.to_owned(),
            observed,
            highest: remembered_highest.unwrap_or(observed),
        });
    }
    status
}
