//! The files of one folder, for the work of a product: a backup that is made at night, or read back.
//!
//! **For Rust crates only.** Nothing here is exported over UniFFI or WebAssembly, and it must stay so: these calls run
//! while the screen is locked. The window of an app never uses them. For what a person does there are the calls of
//! [`crate::files`], which refuse on a locked screen.
//!
//! - **One folder.** A [`WorkFiles`] is made for the account that is signed in and one folder of it. It sees what lies in
//!   that folder itself, not what lies deeper. The server is asked where a file is before anything of it is opened,
//!   written or trashed, so a file that was moved out is refused ([`WorkFilesError::OutsideFolder`]); a file that is
//!   being read is looked up again every minute, and one that waits to be replaced when its upload begins and once more
//!   before the new version becomes the current one.
//! - **One session.** Every call asks the lock first: a closed vault answers `VaultClosed`. After a sign-out, another
//!   account or another sign-in the answer is `StaleAccount`, and the product makes a new one.
//! - **No key.** It gives out no key and no session, only what it read.
//! - **The rules of a person's calls hold here too:** the backups of the devices, folders that a service manages, and the
//!   counter of a file's versions.

// The errors carry their whole cause; they are rare, so their size on the stack does not matter.
#![allow(clippy::result_large_err)]

use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use beebeeb_api::routes::files::{self as api, FileEntry, ListResponse};
use beebeeb_core::backup::Mutation;
use serde_json::Value;
use tokio::time::Instant;

use crate::backup_guard::Rule;
use crate::downloads::{DownloadFile, DownloadService, DownloadServiceError, RangeReader};
use crate::files::{
    FILE_LIST_PAGE_CAP, FileRecord, FileRecordPage, FileServiceError, map_client_error, open_record_with,
    refuse_managed,
};
use crate::uploads::{UploadRequest, UploadService, UploadServiceError};
use crate::{Client, ClientError};

/// How long a file that is being read may go without another look at where it is.
const LOOK_AGAIN: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum WorkFilesError {
    /// The file is not in the folder of this work, or not any more. Nothing of it was opened or changed.
    #[error("the file is outside the folder of this work")]
    OutsideFolder,
    /// A folder, or a file in the Trash, where only a file will do.
    #[error("this is no file that can be read or written")]
    NotAFile,
    /// No answer, a refusal of the server, or of the lock.
    #[error(transparent)]
    Client(ClientError),
    #[error(transparent)]
    File(FileServiceError),
    #[error(transparent)]
    Download(DownloadServiceError),
    #[error(transparent)]
    Upload(UploadServiceError),
}

impl From<ClientError> for WorkFilesError {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<FileServiceError> for WorkFilesError {
    fn from(error: FileServiceError) -> Self {
        match error {
            FileServiceError::Client(error) => Self::Client(error),
            error => Self::File(error),
        }
    }
}

impl From<DownloadServiceError> for WorkFilesError {
    fn from(error: DownloadServiceError) -> Self {
        match error {
            DownloadServiceError::Client(error) => Self::Client(error),
            error => Self::Download(error),
        }
    }
}

impl From<UploadServiceError> for WorkFilesError {
    fn from(error: UploadServiceError) -> Self {
        match error {
            UploadServiceError::Client(error) => Self::Client(error),
            UploadServiceError::OutsideFolder => Self::OutsideFolder,
            error => Self::Upload(error),
        }
    }
}

/// What goes up: a file on this device, which stays there until the upload is done.
#[derive(Debug, Clone)]
pub struct WorkSource {
    pub path: PathBuf,
    /// Only over Wi-Fi.
    pub wifi_only: bool,
    /// How many bytes of sealed pieces may lie on the disk at the same time.
    pub disk_limit: u64,
}

impl WorkSource {
    fn request(self, replacing: impl FnOnce(PathBuf) -> UploadRequest) -> UploadRequest {
        let mut request = replacing(self.path);
        request.wifi_only = self.wifi_only;
        request.disk_limit = self.disk_limit;
        request.in_process = true;
        request
    }
}

/// An upload that was queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkUpload {
    /// For the calls of [`UploadService`].
    pub upload_id: i64,
    /// The file it writes: a new one, or the one that is replaced.
    pub file_id: String,
}

/// One version of one file, open for reading with [`WorkFiles::read`].
#[derive(Debug)]
pub struct WorkReader {
    reader: RangeReader,
    folder_id: String,
    seen_at: Instant,
}

impl WorkReader {
    /// The version that is being read: its size, and the size of its pieces.
    pub fn file(&self) -> &DownloadFile {
        self.reader.file()
    }
}

/// The files of one folder, for the work of a product (see the [module](self)).
pub struct WorkFiles {
    client: Arc<Client>,
    /// The session it was made for, as the client counts them.
    generation: u64,
    account_id: String,
    folder_id: String,
}

impl std::fmt::Debug for WorkFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkFiles")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl WorkFiles {
    /// For the account that is signed in now and one folder of it. Nothing is sent. `VaultClosed` on a closed vault,
    /// `InvalidAuthentication` when nobody is signed in, `State` without a folder: the top of the Drive is none.
    pub fn new(client: Arc<Client>, folder_id: impl Into<String>) -> Result<Self, ClientError> {
        client.work_call()?;
        let folder_id = folder_id.into();
        if folder_id.is_empty() {
            return Err(ClientError::State);
        }
        let key = client.held_key()?;
        let account_id = client.account_id()?;
        // Read after the key: when the account changed in between, the two are not of one session.
        if !key.is_current(&client) {
            return Err(ClientError::StaleAccount);
        }
        Ok(Self {
            generation: key.generation(),
            client,
            account_id,
            folder_id,
        })
    }

    /// The account it was made for.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn folder_id(&self) -> &str {
        &self.folder_id
    }

    /// The record of a file in the folder, a trashed one too (`is_trashed`).
    pub async fn record(&self, file_id: &str) -> Result<FileRecord, WorkFilesError> {
        self.work_call()?;
        let entry = self.entry(file_id).await?;
        self.opened(entry)
    }

    /// What lies in the folder, a page at a time and without the Trash. `cursor` is the `next_cursor` of the page
    /// before; `limit` is at most [`FILE_LIST_PAGE_CAP`].
    pub async fn list_page(&self, cursor: Option<&str>, limit: u16) -> Result<FileRecordPage, WorkFilesError> {
        self.work_call()?;
        if limit == 0 || limit > FILE_LIST_PAGE_CAP {
            return Err(FileServiceError::ListingTooLarge.into());
        }
        let page: ListResponse = self
            .client
            .execute_for_generation(
                &api::list_page(Some(&self.folder_id), false, cursor, Some(limit)),
                &(),
                self.generation,
            )
            .await?;
        self.work_call()?;
        if page.files.len() > usize::from(limit) {
            return Err(FileServiceError::ListingTooLarge.into());
        }
        let files = page
            .files
            .into_iter()
            .map(|mut entry| {
                // A row of a listing may leave out the folder that was asked for. It never names another.
                entry.parent_id.get_or_insert_with(|| self.folder_id.clone());
                self.check_place(&entry)?;
                self.opened(entry)
            })
            .collect::<Result<_, _>>()?;
        Ok(FileRecordPage {
            files,
            next_cursor: page.next_cursor,
        })
    }

    /// Opens the version of a file that is the current one now. `downloads` is a service of the same client; its store
    /// remembers the highest version that was seen, so an older one is refused.
    pub async fn open(&self, downloads: &DownloadService, file_id: &str) -> Result<WorkReader, WorkFilesError> {
        self.work_call()?;
        check_client(downloads.is_of(&self.client))?;
        let entry = self.entry(file_id).await?;
        Ok(WorkReader {
            reader: downloads.range_reader_inner(&current_version(&entry)?)?,
            folder_id: self.folder_id.clone(),
            seen_at: Instant::now(),
        })
    }

    /// The bytes `range` of what `reader` has open, as `DownloadService::read_with` reads them for a person: whole
    /// pieces are fetched, so a caller that goes through a file asks for a piece at a time.
    pub async fn read(
        &self,
        downloads: &DownloadService,
        reader: &mut WorkReader,
        range: Range<u64>,
    ) -> Result<Vec<u8>, WorkFilesError> {
        self.work_call()?;
        check_client(downloads.is_of(&self.client))?;
        if reader.folder_id != self.folder_id {
            return Err(WorkFilesError::OutsideFolder);
        }
        if reader.seen_at.elapsed() >= LOOK_AGAIN {
            self.entry(&reader.reader.file().file_id).await?;
            reader.seen_at = Instant::now();
        }
        Ok(downloads.read_with_inner(&mut reader.reader, range).await?)
    }

    /// Queues a new file in the folder. `uploads` is a service of the same client: its `next_transfers`,
    /// [`Client::send_transfer_for`] and its `transfer_finished` do the rest, on a locked screen too. A night that is cut
    /// off goes on where it was, and [`UploadService::abandon`] ends an upload that is no longer wanted.
    pub fn put(
        &self,
        uploads: &UploadService,
        name: &str,
        mime_type: Option<String>,
        source: WorkSource,
        now_ms: i64,
    ) -> Result<WorkUpload, WorkFilesError> {
        self.work_call()?;
        check_client(uploads.is_of(&self.client))?;
        let request = source.request(|path| UploadRequest::new(path, name, mime_type, Some(self.folder_id.clone())));
        self.queue(uploads, request, now_ms)
    }

    /// Queues a new version of a file in the folder; it keeps its id, name and type. The old version stays the current
    /// one until the new one is complete. When the file has left the folder before that, `next_transfers` or
    /// `transfer_finished` answers `UploadServiceError::OutsideFolder` and the upload is over.
    pub async fn replace(
        &self,
        uploads: &UploadService,
        file_id: &str,
        source: WorkSource,
        now_ms: i64,
    ) -> Result<WorkUpload, WorkFilesError> {
        self.work_call()?;
        check_client(uploads.is_of(&self.client))?;
        let entry = self.entry(file_id).await?;
        refuse_managed(&entry)?;
        let version = version_of(&entry)?
            .get("version_number")
            .and_then(Value::as_i64)
            .and_then(|number| i32::try_from(number).ok())
            .ok_or(FileServiceError::InvalidRecord)?;
        let sealed = entry.name_encrypted.clone().ok_or(FileServiceError::InvalidRecord)?;
        let current = self.opened(entry)?;
        let mut request = source.request(|path| {
            UploadRequest::replacement(path, current.name, current.mime_type, current.id, version, sealed)
        });
        request.only_in_folder = Some(self.folder_id.clone());
        self.queue(uploads, request, now_ms)
    }

    /// Moves a file of the folder to the Trash. One that lies there already is fine.
    pub async fn trash(&self, file_id: &str) -> Result<(), WorkFilesError> {
        self.work_call()?;
        let entry = self.entry(file_id).await?;
        if entry.is_folder {
            return Err(WorkFilesError::NotAFile);
        }
        if entry.is_trashed {
            return Ok(());
        }
        refuse_managed(&entry)?;
        let allowed = self.client.check_backup_row(Rule::App, &entry, Mutation::Trash).await;
        // That asked for every folder above it. An answer to another session says nothing, and the file may have been
        // moved meanwhile: it is looked up once more, right before it goes.
        self.work_call()?;
        allowed.map_err(FileServiceError::from)?;
        if self.entry(file_id).await?.is_trashed {
            return Ok(());
        }
        self.client
            .execute_for_generation(&api::trash(&entry.id), &(), self.generation)
            .await
            .map_err(map_client_error)?;
        Ok(())
    }

    /// The gate of every call here: the lock, and the session this was made for.
    fn work_call(&self) -> Result<(), ClientError> {
        self.client.work_call()?;
        if self.generation != self.client.generation() {
            return Err(ClientError::StaleAccount);
        }
        Ok(())
    }

    /// Asks the server for a file and refuses one that is not in the folder. Nothing of it is opened yet.
    async fn entry(&self, file_id: &str) -> Result<FileEntry, WorkFilesError> {
        let entry: FileEntry = self
            .client
            .execute_for_generation(&api::get(file_id), &(), self.generation)
            .await?;
        // The vault may have been closed while the answer was on its way.
        self.work_call()?;
        if !entry.id.eq_ignore_ascii_case(file_id) {
            return Err(FileServiceError::InvalidRecord.into());
        }
        self.check_place(&entry)?;
        Ok(entry)
    }

    fn check_place(&self, entry: &FileEntry) -> Result<(), WorkFilesError> {
        let inside = entry
            .parent_id
            .as_deref()
            .is_some_and(|parent| parent.eq_ignore_ascii_case(&self.folder_id));
        if inside {
            Ok(())
        } else {
            Err(WorkFilesError::OutsideFolder)
        }
    }

    fn opened(&self, entry: FileEntry) -> Result<FileRecord, WorkFilesError> {
        let key = self.client.held_key()?;
        if key.generation() != self.generation {
            return Err(ClientError::StaleAccount.into());
        }
        Ok(open_record_with(key.master_key(), entry)?)
    }

    fn queue(
        &self,
        uploads: &UploadService,
        request: UploadRequest,
        now_ms: i64,
    ) -> Result<WorkUpload, WorkFilesError> {
        let (upload_id, file_id) = uploads.enqueue_item(request, now_ms)?;
        Ok(WorkUpload { upload_id, file_id })
    }
}

/// A service of another client works for another session.
fn check_client(same: bool) -> Result<(), ClientError> {
    if same { Ok(()) } else { Err(ClientError::StaleAccount) }
}

/// What the server says of the current version of a file that can be read or written.
fn version_of(entry: &FileEntry) -> Result<&Value, WorkFilesError> {
    if entry.is_folder || entry.is_trashed {
        return Err(WorkFilesError::NotAFile);
    }
    entry
        .extra
        .get("download_version")
        .filter(|version| !version.is_null())
        .ok_or_else(|| FileServiceError::InvalidRecord.into())
}

fn current_version(entry: &FileEntry) -> Result<DownloadFile, WorkFilesError> {
    let version = version_of(entry)?;
    let number = |name: &str| {
        version
            .get(name)
            .and_then(Value::as_u64)
            .ok_or(FileServiceError::InvalidRecord)
    };
    Ok(DownloadFile {
        file_id: entry.id.clone(),
        name_encrypted: entry.name_encrypted.clone().ok_or(FileServiceError::InvalidRecord)?,
        size_bytes: number("plaintext_size_bytes")?,
        chunk_size_bytes: number("chunk_size_bytes")?,
        chunk_count: u32::try_from(number("chunk_count")?).map_err(|_| FileServiceError::InvalidRecord)?,
        object_version_id: version
            .get("object_version_id")
            .and_then(Value::as_str)
            .ok_or(FileServiceError::InvalidRecord)?
            .to_owned(),
        shared_with_me: false,
    })
}
