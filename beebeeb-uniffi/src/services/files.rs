use beebeeb_client::files::SharedFolderKey;
use beebeeb_client::files::{
    FILE_LIST_PAGE_CAP, delete_forever_confirmed, empty_trash, local_child_names, local_file_page, local_kind_totals,
    local_media_days, local_media_page, local_remember_listed, timestamp_ms,
};
use beebeeb_client::photo_dates::DatesStep;
use beebeeb_client::sync::conflict_state;
use beebeeb_core::share_flow::folder_keys::CustodyMemory;
use beebeeb_core::sync::conflict::{AuthenticatedVersionId, VersionInfo};
use beebeeb_store::{Node, NodeScope, NodeSort};
use serde_json::Value;

use super::*;
use crate::drive_rules::{NewItemKind, NewNameCheck, PreviewKind, check_new_name, keep_both_name, kind_of};

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileData {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub mime_type: Option<String>,
    pub is_folder: bool,
    pub is_trashed: bool,
    pub size_bytes: u64,
    pub managed_by: Option<String>,
    pub storage_country: Option<String>,
    pub system_role: Option<String>,
    pub name_encrypted: String,
    pub created_at_ms: Option<i64>,
    pub modified_at_ms: Option<i64>,
    pub version_number: Option<i32>,
    /// The chunk facts and `object_version_id` a download needs. A page of the
    /// local store has none: `get` the file first.
    pub object_version_id: Option<String>,
    pub chunk_size_bytes: Option<u64>,
    pub chunk_count: Option<u32>,
    pub share_count: u64,
    pub is_starred: bool,
    pub has_thumbnail: bool,
    /// The large photo preview: whether there is one, its image type and its longest edge.
    pub has_preview: bool,
    pub preview_format: Option<String>,
    pub preview_px: Option<u32>,
    /// For an item somebody else shares with this account: what they shared, that item itself or
    /// the folder it is in. Such an item is read-only here: nothing is added to it, and it is not
    /// renamed, moved or deleted. `None` for the account's own.
    #[uniffi(default = None)]
    pub shared_root_id: Option<String>,
    /// The sealed BlurHash next to the thumbnail: open it with `FileKeyHandle.open_photo_preview`.
    #[uniffi(default = None)]
    pub preview_sealed: Option<String>,
    /// When it was taken; `created_at_ms` is the day of the upload.
    #[uniffi(default = None)]
    pub taken_ms: Option<i64>,
}

/// One day of the photo grid: its newest creation time and how many items it has.
#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct PhotoDayData {
    pub newest_ms: i64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct StorageKindData {
    pub bytes: u64,
    pub count: u64,
}

impl From<beebeeb_store::Tally> for StorageKindData {
    fn from(value: beebeeb_store::Tally) -> Self {
        Self {
            bytes: value.bytes,
            count: value.count,
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Record)]
pub struct StorageByKindData {
    pub photos: StorageKindData,
    pub videos: StorageKindData,
    pub documents: StorageKindData,
    pub backups: StorageKindData,
    pub other: StorageKindData,
}

impl FileData {
    pub(crate) fn download_data(&self) -> Option<DownloadData> {
        Some(DownloadData {
            file_id: self.id.clone(),
            name_encrypted: self.name_encrypted.clone(),
            size_bytes: self.size_bytes,
            chunk_size_bytes: self.chunk_size_bytes?,
            chunk_count: self.chunk_count?,
            object_version_id: self.object_version_id.clone()?,
            shared_with_me: self.shared_root_id.is_some(),
        })
    }
}

impl From<&FileRecord> for FileData {
    fn from(value: &FileRecord) -> Self {
        let extra = &value.wire().extra;
        let version = extra.get("download_version");
        let fact = |key: &str| version.and_then(|version| version.get(key)).or_else(|| extra.get(key));
        let text = |key: &str| extra.get(key).and_then(Value::as_str);
        let flag = |key: &str| extra.get(key).and_then(Value::as_bool).unwrap_or(false);
        Self {
            // A version still being read states its own plain size; the row's is the sealed one.
            size_bytes: version
                .and_then(|version| version.get("plaintext_size_bytes"))
                .and_then(Value::as_u64)
                .unwrap_or(value.size_bytes),
            system_role: text("system_role").map(str::to_owned),
            name_encrypted: value.wire().name_encrypted.clone().unwrap_or_default(),
            created_at_ms: text("created_at").and_then(timestamp_ms),
            modified_at_ms: text("updated_at").and_then(timestamp_ms),
            version_number: fact("version_number")
                .and_then(Value::as_i64)
                .and_then(|number| i32::try_from(number).ok()),
            object_version_id: fact("object_version_id").and_then(Value::as_str).map(str::to_owned),
            chunk_size_bytes: fact("chunk_size_bytes").and_then(Value::as_u64),
            chunk_count: fact("chunk_count")
                .and_then(Value::as_u64)
                .and_then(|count| u32::try_from(count).ok()),
            share_count: extra.get("share_count").and_then(Value::as_u64).unwrap_or(0),
            is_starred: flag("is_starred"),
            has_preview: flag("has_preview"),
            preview_format: text("preview_format").map(str::to_owned),
            preview_px: extra
                .get("preview_px")
                .and_then(Value::as_u64)
                .and_then(|px| u32::try_from(px).ok()),
            // A server file answer states the thumbnails' sizes instead of `has_thumbnail`.
            has_thumbnail: flag("has_thumbnail")
                || flag("has_large_thumbnail")
                || extra.get("thumbnail_bytes").and_then(Value::as_u64).unwrap_or(0) > 0,
            id: value.id.clone(),
            parent_id: value.parent_id.clone(),
            name: value.name.clone(),
            mime_type: value.mime_type.clone(),
            is_folder: value.is_folder,
            is_trashed: value.is_trashed,
            managed_by: value.managed_by.clone(),
            storage_country: value.storage_country.clone(),
            shared_root_id: value.shared_root_id.clone(),
            preview_sealed: text("preview_sealed").map(str::to_owned),
            taken_ms: value.taken_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FileSortKind {
    Name,
    Modified,
    Size,
    Kind,
}

impl From<FileSortKind> for NodeSort {
    fn from(value: FileSortKind) -> Self {
        match value {
            FileSortKind::Name => Self::Name,
            FileSortKind::Modified => Self::Modified,
            FileSortKind::Size => Self::Size,
            FileSortKind::Kind => Self::Kind,
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum SearchFilterKind {
    All,
    Folders,
    Photos,
    Videos,
    Documents,
}

impl SearchFilterKind {
    fn matches(self, node: &Node, name: &str) -> bool {
        if node.is_folder {
            return matches!(self, Self::All | Self::Folders);
        }
        let kind = kind_of(name, node.mime_type.as_deref());
        let photo = matches!(kind, PreviewKind::Image | PreviewKind::Raw | PreviewKind::Svg);
        match self {
            Self::All => true,
            Self::Folders => false,
            Self::Photos => photo,
            Self::Videos => kind == PreviewKind::Video,
            Self::Documents => !photo && kind != PreviewKind::Video,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BulkFileData {
    pub completed: Vec<String>,
    pub already_done: Vec<String>,
    pub missing: Vec<String>,
    pub refused: Vec<String>,
    /// Trash is left: get a new token and empty it again.
    pub more: bool,
}

impl BulkFileData {
    fn new(result: beebeeb_client::files::BulkFileResult, more: bool) -> Self {
        Self {
            completed: result.completed,
            already_done: result.already_done,
            missing: result.missing,
            refused: result.refused,
            more,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DuplicateData {
    pub upload_id: i64,
    pub file_id: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileVersionData {
    pub id: String,
    pub number: i32,
    pub created_at_ms: Option<i64>,
    pub size_bytes: u64,
    pub current: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct StorageUsageData {
    pub used_bytes: i64,
    pub limit_bytes: i64,
    pub plan_name: String,
}

/// One side of a file that may be in conflict: the version from its
/// authenticated metadata and when it changed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VersionData {
    pub version: String,
    pub modified_at: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConflictData {
    pub status: String,
    pub decision_deadline: Option<u64>,
}

#[derive(uniffi::Object)]
pub struct FilePageHandle {
    pub(crate) page: FileRecordPage,
}

#[uniffi::export]
impl FilePageHandle {
    pub fn records(&self) -> Vec<FileData> {
        self.page.files.iter().map(FileData::from).collect()
    }

    pub fn next_cursor(&self) -> Option<String> {
        self.page.next_cursor.clone()
    }
}

/// One page of a folder somebody shares with this account. Not a [`FilePageHandle`]: these rows are
/// not the account's own, and never go into its search or its local store.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderPageData {
    pub files: Vec<FileData>,
    pub next_cursor: Option<String>,
    /// What the share allows now: `read`, `add`, `write` or `admin`. This service only reads.
    pub permission: String,
    /// Not `Opened`: no row has a name, and the folder has to be shared again.
    pub key: SharedFolderKey,
}

/// How the key of a folder that others share opened. `DoesNotOpen`: none of the keys shared with
/// this account is the folder's. `FormatRefused`: the folder's keys are not in the format this
/// device knows it has.
#[uniffi::remote(Enum)]
pub enum SharedFolderKey {
    Opened,
    DoesNotOpen,
    FormatRefused,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchResultData {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub is_folder: bool,
    pub mime_type: Option<String>,
}

#[derive(uniffi::Object)]
pub struct SearchServiceHandle {
    pub(crate) service: Arc<SearchService>,
}

#[uniffi::export]
impl SearchServiceHandle {
    #[uniffi::constructor]
    pub fn new(capacity: u32) -> Arc<Self> {
        Arc::new(Self {
            service: Arc::new(SearchService::new(capacity as usize)),
        })
    }

    pub fn index_page(&self, page: &FilePageHandle) {
        for record in &page.page.files {
            self.service.upsert(record.clone());
        }
    }

    pub fn remove(&self, id: String) {
        self.service.remove(&id);
    }

    pub fn query(&self, query: String) -> Vec<SearchResultData> {
        self.service
            .query(&query)
            .into_iter()
            .map(|value| SearchResultData {
                id: value.id,
                name: value.name,
                parent_id: value.parent_id,
                is_folder: value.is_folder,
                mime_type: value.mime_type,
            })
            .collect()
    }
}

/// What one step of [`SyncServiceHandle::move_photo_dates`] ended with.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DatesStepData {
    /// "done", "more" or "waits".
    pub state: String,
    /// Give this to the next step.
    pub after: Option<String>,
}

#[derive(uniffi::Object)]
pub struct SyncServiceHandle {
    pub(super) root: Arc<NativeClientHandle>,
    pub(super) engine: Mutex<beebeeb_client::sync::SyncEngine>,
}

#[uniffi::export]
impl SyncServiceHandle {
    /// First sync, and the authoritative rebase used after an expired local
    /// change window.
    pub fn refresh_snapshot(&self) -> Result<(), ServiceError> {
        let session = self.root.session()?;
        let mut engine = self.engine.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .runtime
            .block_on(self.root.client.refresh_sync_snapshot(&session, &mut engine))
            .map_err(map_client_error)
    }

    pub fn recover_gap(&self, catch_up_limit: u16) -> Result<(), ServiceError> {
        let session = self.root.session()?;
        let mut engine = self.engine.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .runtime
            .block_on(self.root.client.recover_sync_gap(&session, &mut engine, catch_up_limit))
            .map_err(map_client_error)
    }

    pub fn catch_up(&self, limit: u16) -> Result<(), ServiceError> {
        let session = self.root.session()?;
        let mut engine = self.engine.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .runtime
            .block_on(self.root.client.catch_up_sync(&session, &mut engine, limit))
            .map_err(map_client_error)
    }

    pub fn foreground_once(&self, catch_up_limit: u16) -> Result<bool, ServiceError> {
        let session = self.root.session()?;
        let mut engine = self.engine.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .runtime
            .block_on(
                self.root
                    .client
                    .foreground_sync_once(&session, &mut engine, catch_up_limit),
            )
            .map_err(map_client_error)
    }

    /// One step of putting the day of older photos into their own record: at most one page.
    ///
    /// Call it once after each start, when the list is up to date and nothing the person asked for
    /// is waiting, with `after` as `None`. Then go on with the `after` of the last answer: 5 seconds
    /// after "more", 60 after "waits", and stop at "done". Stop also at a lock, a sign-out or when
    /// the app closes. Nothing has to be kept for the next start: the server's list holds only
    /// what is left. The list of files changes through sync, which can run beside this.
    pub fn move_photo_dates(
        &self,
        store: Arc<StoreHandle>,
        after: Option<String>,
    ) -> Result<DatesStepData, ServiceError> {
        let session = self.root.session()?;
        let mut after = after;
        let step = self
            .root
            .runtime
            .block_on(
                self.root
                    .client
                    .move_photo_dates_step(&session, &store.store, &mut after),
            )
            .map_err(map_client_error)?;
        let state = match step {
            DatesStep::Done => "done",
            DatesStep::More => "more",
            DatesStep::Waits => "waits",
        };
        Ok(DatesStepData {
            state: state.to_owned(),
            after,
        })
    }
}

#[derive(uniffi::Object)]
pub struct FileServiceHandle {
    pub(super) root: Arc<NativeClientHandle>,
}

impl FileServiceHandle {
    #[allow(clippy::too_many_arguments)]
    fn local_page(
        &self,
        store: &StoreHandle,
        scope: NodeScope<'_>,
        sort: NodeSort,
        after: Option<String>,
        limit: u16,
        keep: impl Fn(&Node) -> bool,
    ) -> Result<Arc<FilePageHandle>, ServiceError> {
        let page = local_file_page(
            &self.root.client,
            &store.store,
            scope,
            sort,
            after.as_deref(),
            limit.min(FILE_LIST_PAGE_CAP),
            keep,
        )
        .map_err(map_client_error)?;
        Ok(Arc::new(FilePageHandle { page }))
    }
}

#[uniffi::export]
impl FileServiceHandle {
    /// One page of a folder from the local store the sync handle fills.
    pub fn children_page(
        &self,
        store: Arc<StoreHandle>,
        parent_id: Option<String>,
        sort: FileSortKind,
        after: Option<String>,
        limit: u16,
    ) -> Result<Arc<FilePageHandle>, ServiceError> {
        let scope = NodeScope::Children(parent_id.as_deref());
        self.local_page(&store, scope, sort.into(), after, limit, |_| true)
    }

    /// One page of photos and videos, newest creation date first, under `folder_ids` (empty: the
    /// whole Drive), created inside `from_ms..until_ms`. Works offline.
    pub fn photos_page(
        &self,
        store: Arc<StoreHandle>,
        folder_ids: Vec<String>,
        from_ms: Option<i64>,
        until_ms: Option<i64>,
        after: Option<String>,
        limit: u16,
    ) -> Result<Arc<FilePageHandle>, ServiceError> {
        let page = local_media_page(
            &self.root.client,
            &store.store,
            &folder_ids,
            from_ms,
            until_ms,
            after.as_deref(),
            limit.min(FILE_LIST_PAGE_CAP),
        )
        .map_err(map_client_error)?;
        Ok(Arc::new(FilePageHandle { page }))
    }

    /// The days [`Self::photos_page`] has something in, newest first, in the phone's time zone.
    pub fn photo_days(
        &self,
        store: Arc<StoreHandle>,
        folder_ids: Vec<String>,
    ) -> Result<Vec<PhotoDayData>, ServiceError> {
        let days = local_media_days(&self.root.client, &store.store, &folder_ids).map_err(map_client_error)?;
        Ok(days
            .into_iter()
            .map(|day| PhotoDayData {
                newest_ms: day.newest_ms,
                count: day.count,
            })
            .collect())
    }

    /// What the files of the local store take up, by kind. The Trash and uploads that are not
    /// finished are not in it: the rest of [`Self::storage_usage`] is theirs.
    pub fn storage_by_kind(&self, store: Arc<StoreHandle>) -> Result<StorageByKindData, ServiceError> {
        let totals = local_kind_totals(&self.root.client, &store.store).map_err(map_client_error)?;
        Ok(StorageByKindData {
            photos: totals.photos.into(),
            videos: totals.videos.into(),
            documents: totals.documents.into(),
            backups: totals.backups.into(),
            other: totals.other.into(),
        })
    }

    /// Keeps the share counts and managing services of a server page (`list_page`) in the local
    /// store, so its own pages carry them: the sync answers give neither.
    pub fn remember(&self, store: Arc<StoreHandle>, page: Arc<FilePageHandle>) -> Result<(), ServiceError> {
        local_remember_listed(&self.root.client, &store.store, &page.page.files).map_err(map_client_error)
    }

    /// [`check_new_name`] against the names a folder of the local store holds, without `except`
    /// (the item being renamed).
    pub fn check_name_in(
        &self,
        store: Arc<StoreHandle>,
        parent_id: Option<String>,
        except: Option<String>,
        name: String,
        extension: Option<String>,
        kind: NewItemKind,
    ) -> Result<NewNameCheck, ServiceError> {
        let taken = local_child_names(&self.root.client, &store.store, parent_id.as_deref(), except.as_deref())
            .map_err(map_client_error)?;
        Ok(check_new_name(name, extension, kind, taken))
    }

    /// [`keep_both_name`] against the names a folder of the local store holds.
    pub fn keep_both_name_in(
        &self,
        store: Arc<StoreHandle>,
        parent_id: Option<String>,
        name: String,
        is_folder: bool,
    ) -> Result<String, ServiceError> {
        let taken =
            local_child_names(&self.root.client, &store.store, parent_id.as_deref(), None).map_err(map_client_error)?;
        Ok(keep_both_name(name, is_folder, taken))
    }

    /// A page may be empty and still have a next one.
    pub fn search_page(
        &self,
        store: Arc<StoreHandle>,
        query: String,
        filter: SearchFilterKind,
        after: Option<String>,
        limit: u16,
    ) -> Result<Arc<FilePageHandle>, ServiceError> {
        let needle = query.to_lowercase();
        self.local_page(
            &store,
            NodeScope::Everywhere,
            NodeSort::Name,
            after,
            limit,
            move |node| {
                let name = node.decrypted_name.as_deref().unwrap_or_default();
                name.to_lowercase().contains(&needle) && filter.matches(node, name)
            },
        )
    }

    /// `confirm_token` is the step-up or device-owner token; it pays for one call.
    pub fn delete_entries_forever(
        &self,
        ids: Vec<String>,
        confirm_token: String,
    ) -> Result<BulkFileData, ServiceError> {
        self.root.session()?;
        let entries = ids
            .iter()
            .map(|id| self.root.runtime.block_on(self.root.client.get_file(id)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_client_error)?;
        self.root
            .runtime
            .block_on(delete_forever_confirmed(&self.root.client, &entries, &confirm_token))
            .map(|result| BulkFileData::new(result, false))
            .map_err(map_client_error)
    }

    /// Deletes one batch of the Trash; see `more`.
    pub fn empty_trash(&self, confirm_token: String) -> Result<BulkFileData, ServiceError> {
        self.root.session()?;
        self.root
            .runtime
            .block_on(empty_trash(&self.root.client, &confirm_token))
            .map(|(result, more)| BulkFileData::new(result, more))
            .map_err(map_client_error)
    }

    /// Queues a copy of the file beside it, under the next free name. `None`:
    /// the file is too large to copy in this process. `shared_folder_id` as for
    /// `create_folder`: the shared folder the person was shown the file in.
    #[uniffi::method(default(shared_folder_id = None))]
    pub fn duplicate(
        &self,
        store: Arc<StoreHandle>,
        downloads: Arc<DownloadServiceHandle>,
        uploads: Arc<UploadServiceHandle>,
        id: String,
        shared_folder_id: Option<String>,
    ) -> Result<Option<DuplicateData>, ServiceError> {
        let file = self.get(id)?;
        let source = file
            .download_data()
            .filter(|_| !file.is_folder)
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::InvalidInput))?;
        let Some(source_path) = downloads.open(source)?.path else {
            return Ok(None);
        };
        let taken = store
            .store
            .lock()
            .map_err(|_| ServiceError::unavailable())?
            .child_names(file.parent_id.as_deref(), None)
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?;
        let upload_id = uploads.enqueue(UploadEnqueueData {
            source_path,
            name: keep_both_name(file.name, false, taken),
            mime_type: file.mime_type,
            parent_id: file.parent_id,
            shared_folder_id,
            taken_ms: file.taken_ms,
        })?;
        let file_id = uploads
            .list()?
            .into_iter()
            .find(|upload| upload.id == upload_id)
            .ok_or_else(ServiceError::unavailable)?
            .file_id;
        Ok(Some(DuplicateData { upload_id, file_id }))
    }

    pub fn versions(&self, id: String) -> Result<Vec<FileVersionData>, ServiceError> {
        self.root.session()?;
        let answer = self
            .root
            .runtime
            .block_on(self.root.client.file_versions(&id))
            .map_err(map_client_error)?;
        Ok(answer
            .versions
            .into_iter()
            .map(|version| FileVersionData {
                current: version.version_number == answer.current_version,
                id: version.id,
                number: version.version_number,
                created_at_ms: timestamp_ms(&version.created_at),
                size_bytes: version.size_bytes,
            })
            .collect())
    }

    pub fn storage_usage(&self) -> Result<StorageUsageData, ServiceError> {
        self.root.session()?;
        let usage = self
            .root
            .runtime
            .block_on(self.root.client.storage_usage())
            .map_err(map_client_error)?;
        Ok(StorageUsageData {
            used_bytes: usage.used_bytes,
            limit_bytes: usage.plan_limit_bytes,
            plan_name: usage.plan_name,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn conflict_state(
        &self,
        file_id: String,
        local: VersionData,
        remote: VersionData,
        base: Option<VersionData>,
        detected_at: u64,
        now: u64,
    ) -> Result<ConflictData, ServiceError> {
        let info = |data: VersionData| {
            AuthenticatedVersionId::new(data.version)
                .map(|authenticated_version| VersionInfo {
                    authenticated_version,
                    modified_at: data.modified_at,
                })
                .map_err(|_| ServiceError::new(ServiceErrorKind::InvalidInput))
        };
        let base = base.map(info).transpose()?;
        let state = conflict_state(file_id, &info(local)?, &info(remote)?, base.as_ref(), detected_at, now);
        Ok(ConflictData {
            status: state.status.to_owned(),
            decision_deadline: state.decision_deadline,
        })
    }

    pub fn list_page(
        &self,
        parent_id: Option<String>,
        trashed: bool,
        cursor: Option<String>,
        limit: u16,
    ) -> Result<Arc<FilePageHandle>, ServiceError> {
        let session = self.root.session()?;
        let page = self
            .root
            .runtime
            .block_on(self.root.client.list_file_records_page(
                &session,
                parent_id.as_deref(),
                trashed,
                cursor.as_deref(),
                limit,
            ))
            .map_err(map_client_error)?;
        Ok(Arc::new(FilePageHandle { page }))
    }

    /// One page of a folder somebody shares with this account, folders first, then newest first.
    /// `shared_folder_id` is the `item_id` of the approved incoming invite; `folder_id` a folder
    /// inside it at any depth, `None` for the shared folder itself. A row that does not open is
    /// named "Encrypted file" or "Encrypted folder". `custody_seen`, `custody_unreadable` and
    /// `custody` are the device's custody memory, as for a folder link.
    ///
    /// `ShareRefused` with `share_ended`: the folder is not shared with this account any more;
    /// with `folder_gone`: `folder_id` is not in it any more.
    #[allow(clippy::too_many_arguments)]
    pub fn shared_folder_page(
        &self,
        store: Arc<StoreHandle>,
        shared_folder_id: String,
        folder_id: Option<String>,
        cursor: Option<String>,
        limit: u16,
        custody_seen: Vec<String>,
        custody_unreadable: bool,
        custody: Box<dyn FolderCustodyCallback>,
    ) -> Result<SharedFolderPageData, ServiceError> {
        let page = self
            .root
            .runtime
            .block_on(self.root.client.shared_folder_page(
                &store.store,
                &shared_folder_id,
                folder_id.as_deref(),
                cursor.as_deref(),
                limit,
                CustodyMemory::new(custody_seen, custody_unreadable),
                |id| custody.record_custody_seen(id.to_owned()),
            ))
            .map_err(map_client_error)?;
        Ok(SharedFolderPageData {
            files: page.files.iter().map(FileData::from).collect(),
            next_cursor: page.next_cursor,
            permission: page.permission,
            key: page.key,
        })
    }

    pub fn get(&self, id: String) -> Result<FileData, ServiceError> {
        let session = self.root.session()?;
        let record = self
            .root
            .runtime
            .block_on(self.root.client.get_file_record(&session, &id))
            .map_err(map_client_error)?;
        Ok(FileData::from(&record))
    }

    /// An item the person opens from what others share with this account, itself or in a shared
    /// folder. `get` never opens one. `store` holds the keys this device remembers of people: when
    /// the sender has another one, the item is refused with `ShareRefused` `peer_key_changed`.
    pub fn get_shared(&self, store: Arc<StoreHandle>, id: String) -> Result<FileData, ServiceError> {
        let session = self.root.session()?;
        let record = self
            .root
            .runtime
            .block_on(self.root.client.shared_file_record(&session, &store.store, &id))
            .map_err(map_client_error)?;
        Ok(FileData::from(&record))
    }

    /// `shared_folder_id` is the shared folder the person was shown: `parent_id` itself or a folder
    /// above it. The new folder's key goes to its members only when this says so.
    #[uniffi::method(default(shared_folder_id = None))]
    pub fn create_folder(
        &self,
        name: String,
        parent_id: Option<String>,
        shared_folder_id: Option<String>,
    ) -> Result<FileData, ServiceError> {
        let session = self.root.session()?;
        let record = self
            .root
            .runtime
            .block_on(
                self.root
                    .client
                    .create_folder(&session, &name, parent_id, shared_folder_id.as_deref()),
            )
            .map_err(map_client_error)?;
        Ok(FileData::from(&record))
    }

    // Rename and move read the file first: a page of the local store can hold
    // an older sealed name, and a rename from it would record an older version.
    pub fn rename(&self, id: String, new_name: String) -> Result<FileData, ServiceError> {
        let session = self.root.session()?;
        let entry = self
            .root
            .runtime
            .block_on(self.root.client.get_file(&id))
            .map_err(map_client_error)?;
        let record = self
            .root
            .runtime
            .block_on(self.root.client.rename_entry(&session, &entry, &new_name))
            .map_err(map_client_error)?;
        Ok(FileData::from(&record))
    }

    /// `shared_folder_id` is the shared folder the person was shown as the destination: `parent_id`
    /// itself or a folder above it. The keys of what moved go to its members only when this says so.
    #[uniffi::method(default(shared_folder_id = None))]
    pub fn move_entry(
        &self,
        id: String,
        parent_id: Option<String>,
        shared_folder_id: Option<String>,
    ) -> Result<FileData, ServiceError> {
        let session = self.root.session()?;
        let entry = self
            .root
            .runtime
            .block_on(self.root.client.get_file(&id))
            .map_err(map_client_error)?;
        let record = self
            .root
            .runtime
            .block_on(
                self.root
                    .client
                    .move_entry(&session, &entry, parent_id, shared_folder_id.as_deref()),
            )
            .map_err(map_client_error)?;
        Ok(FileData::from(&record))
    }

    pub fn trash(&self, id: String) -> Result<(), ServiceError> {
        self.root.session()?;
        let entry = self
            .root
            .runtime
            .block_on(self.root.client.get_file(&id))
            .map_err(map_client_error)?;
        self.root
            .runtime
            .block_on(self.root.client.trash_entry(&entry))
            .map_err(map_client_error)
    }

    pub fn restore(&self, id: String) -> Result<(), ServiceError> {
        self.root.session()?;
        let entry = self
            .root
            .runtime
            .block_on(self.root.client.get_file(&id))
            .map_err(map_client_error)?;
        self.root
            .runtime
            .block_on(self.root.client.restore_entry(&entry))
            .map_err(map_client_error)
    }

    pub fn restore_version(
        &self,
        store: Arc<StoreHandle>,
        file_id: String,
        version_id: String,
    ) -> Result<Option<u64>, ServiceError> {
        let session = self.root.session()?;
        self.root
            .runtime
            .block_on(
                self.root
                    .client
                    .restore_version(&session, &store.store, &file_id, &version_id),
            )
            .map(|result| result.counter)
            .map_err(map_client_error)
    }

    pub fn delete_forever(&self, id: String) -> Result<(), ServiceError> {
        self.root.session()?;
        let entry = self
            .root
            .runtime
            .block_on(self.root.client.get_file(&id))
            .map_err(map_client_error)?;
        self.root
            .runtime
            .block_on(self.root.client.delete_entry_forever(&entry))
            .map_err(map_client_error)
    }
}
