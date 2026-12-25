//! The files of one folder for the work of a product: what runs while the screen is locked, and that nothing outside the
//! folder, no closed vault and no other account is reached with it.

use beebeeb_api::Method;
use beebeeb_core::chunk_stream::{ExpectedChunkFormat, VersionCommitment};
use beebeeb_core::encrypt::encrypt_name_with_version;
use serde_json::{Value, json};

use super::lock::*;
use super::*;
use crate::downloads::DownloadService;
use crate::files::FileServiceError;
use crate::uploads::{NetworkKind, UploadService, UploadServiceError};
use crate::work_files::{WorkFiles, WorkFilesError, WorkSource};

const FOLDER: &str = "3f6d1c1e-52b0-4d43-8a38-6e1f4f0f7a10";
const ELSEWHERE: &str = "77b8a1f0-0a68-4f3b-9c55-2f0f0a0d9b21";
const FILE: &str = "8426867a-a17a-4a56-a05d-ddff0afa15f7";
const FILE_ROUTE: &str = "/api/v1/files/8426867a-a17a-4a56-a05d-ddff0afa15f7";
const FOLDER_ROUTE: &str = "/api/v1/files/3f6d1c1e-52b0-4d43-8a38-6e1f4f0f7a10";
const INIT: &str = "/api/v1/uploads/init";
const COMPLETE: &str = "/api/v1/uploads/session/complete";
const ABANDON: &str = "/api/v1/files/8426867a-a17a-4a56-a05d-ddff0afa15f7/upload/abandon";
const LIST_ROUTE: &str = "/api/v1/files?trashed=false&parent_id=3f6d1c1e-52b0-4d43-8a38-6e1f4f0f7a10&limit=10";

/// The file as the server tells it, under the key of [`store_with_session`].
fn a_file(parent: Option<&str>) -> Value {
    let sealed = encrypt_name_with_version(
        &MasterKey::from_bytes([1; 32]),
        FILE,
        "backup.bin",
        Some("application/octet-stream"),
        ExpectedChunkFormat::V2,
        VersionCommitment::new([9; 12], 4).unwrap(),
    )
    .unwrap();
    let mut file = json!({
        "id": FILE,
        "name_encrypted": sealed,
        "is_folder": false,
        "is_trashed": false,
        "size_bytes": 4,
        "download_version": {
            "object_version_id": "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e02",
            "version_number": 3,
            "chunk_count": 1,
            "chunk_size_bytes": 1024,
            "plaintext_size_bytes": 4,
        },
    });
    if let Some(parent) = parent {
        file["parent_id"] = parent.into();
    }
    file
}

struct Night {
    server: Arc<LockServer>,
    store: crate::MemorySecretStore,
    client: Arc<Client>,
    downloads: DownloadService,
    uploads: UploadService,
    root: tempfile::TempDir,
}

/// An app whose screen is locked, with the file in the folder.
fn night() -> Night {
    let server = LockServer::new();
    server.reply(FILE_ROUTE, Reply::Status(200, a_file(Some(FOLDER)), Vec::new()));
    let store = store_with_session();
    let client = Arc::new(screen_locked(&server, &store, false));
    let root = tempfile::tempdir().unwrap();
    let (downloads, uploads) = services(&client, root.path());
    std::fs::write(root.path().join("backup"), b"sealed by the product").unwrap();
    Night {
        server,
        store,
        client,
        downloads,
        uploads,
        root,
    }
}

fn services(client: &Arc<Client>, root: &std::path::Path) -> (DownloadService, UploadService) {
    let local = Arc::new(Mutex::new(beebeeb_store::Store::open_in_memory().unwrap()));
    let budget = beebeeb_types::limits::MemoryBudget::NATIVE;
    (
        DownloadService::new(client.clone(), local.clone(), root.join("cache"), 1024, budget).unwrap(),
        UploadService::new(client.clone(), local, root.join("staging")).unwrap(),
    )
}

impl Night {
    fn work(&self) -> WorkFiles {
        WorkFiles::new(self.client.clone(), FOLDER).unwrap()
    }

    fn source(&self) -> WorkSource {
        WorkSource {
            path: self.root.path().join("backup"),
            wifi_only: false,
            disk_limit: 1024 * 1024,
        }
    }

    /// Every piece of a new version is at the server but the answer to the last one: its upload and its ticket.
    async fn almost_replaced(&self) -> (i64, String) {
        self.server.reply(
            INIT,
            Reply::Status(
                200,
                json!({"upload_session_id": "session", "file_id": FILE, "chunk_size_bytes": 1024, "chunk_count": 1}),
                Vec::new(),
            ),
        );
        self.server.reply(
            "/api/v1/uploads/session/token",
            Reply::Status(
                200,
                json!({"token": "scoped", "upload_session_id": "session", "expires_at": "2099-01-01T00:00:00Z"}),
                Vec::new(),
            ),
        );
        let queued = self
            .work()
            .replace(&self.uploads, FILE, self.source(), 1)
            .await
            .unwrap();
        let (id, requests) = self
            .uploads
            .next_transfers(1, NetworkKind::WiFi, 2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((id, requests.len()), (queued.upload_id, 1));
        (id, requests[0].ticket.clone())
    }

    fn upload_state(&self) -> beebeeb_store::TransferState {
        self.uploads.list_inner().unwrap().pop().unwrap().state
    }

    fn trashed(&self) -> usize {
        self.server
            .requests()
            .iter()
            .filter(|request| request.method() == Method::Delete)
            .count()
    }

    fn move_the_file(&self, parent: Option<&str>) {
        self.server
            .reply(FILE_ROUTE, Reply::Status(200, a_file(parent), Vec::new()));
    }
}

fn is_client(error: &WorkFilesError, wanted: &ClientError) -> bool {
    matches!(error, WorkFilesError::Client(error) if format!("{error:?}") == format!("{wanted:?}"))
}

#[tokio::test]
async fn the_work_reads_lists_and_writes_its_folder_on_a_locked_screen_and_a_person_does_not() {
    let night = night();
    let work = night.work();
    assert_eq!((work.account_id(), work.folder_id()), (OWNER, FOLDER));

    let record = work.record(FILE).await.unwrap();
    assert_eq!(record.name, "backup.bin");
    night.server.reply(
        LIST_ROUTE,
        Reply::Status(200, json!({"files": [a_file(None)], "next_cursor": "more"}), Vec::new()),
    );
    let page = work.list_page(None, 10).await.unwrap();
    assert_eq!(page.files[0].name, "backup.bin");
    assert_eq!(page.files[0].parent_id.as_deref(), Some(FOLDER));
    assert_eq!(page.next_cursor.as_deref(), Some("more"));

    let mut reader = work.open(&night.downloads, FILE).await.unwrap();
    assert_eq!(reader.file().size_bytes, 4);
    let asked = night.server.requests().len();
    // The test server has no pieces: that it was asked for one is what counts.
    let read = work.read(&night.downloads, &mut reader, 0..4).await;
    assert!(
        matches!(read, Err(WorkFilesError::Client(ClientError::Api(_)))),
        "{read:?}"
    );
    assert_eq!(night.server.requests().len(), asked + 1);

    let new = work.put(&night.uploads, "new.bin", None, night.source(), 1).unwrap();
    let again = work.replace(&night.uploads, FILE, night.source(), 1).await.unwrap();
    let queued = night.uploads.list_inner().unwrap();
    let of = |id| queued.iter().find(|item| item.id == id).unwrap();
    assert_eq!(of(new.upload_id).file_id, new.file_id);
    assert_ne!(new.file_id, FILE);
    assert_eq!(again.file_id, FILE);
    assert_eq!(of(again.upload_id).name, "backup.bin", "a new version keeps the name");

    // The same questions of a person are refused, as ever.
    let session = session(OWNER, STORED_TOKEN, 1);
    assert!(matches!(
        night.client.get_file_record(&session, FILE).await,
        Err(FileServiceError::Client(ClientError::ScreenLocked))
    ));
    assert!(matches!(
        night.uploads.list(),
        Err(UploadServiceError::Client(ClientError::ScreenLocked))
    ));
    assert!(matches!(night.client.session_key(), Err(ClientError::ScreenLocked)));
}

#[tokio::test]
async fn a_file_outside_the_folder_is_refused_before_anything_of_it_is_opened() {
    let night = night();
    let work = night.work();
    // Its name opens under no key: whoever tried to open it would say so.
    for parent in [Some(ELSEWHERE), None] {
        let mut file = a_file(parent);
        file["name_encrypted"] = "{opens under no key".into();
        night
            .server
            .reply(FILE_ROUTE, Reply::Status(200, file.clone(), Vec::new()));
        let before = night.server.requests().len();
        macro_rules! outside {
            ($($call:expr),+ $(,)?) => {$(
                let answer = $call;
                assert!(matches!(answer, Err(WorkFilesError::OutsideFolder)), "{}", stringify!($call));
            )+};
        }
        outside!(
            work.record(FILE).await,
            work.open(&night.downloads, FILE).await,
            work.replace(&night.uploads, FILE, night.source(), 1).await,
            work.trash(FILE).await,
        );
        assert_eq!(
            night.server.requests().len(),
            before + 4,
            "only its record was asked for"
        );
    }
    let mut elsewhere = a_file(Some(ELSEWHERE));
    elsewhere["name_encrypted"] = "{opens under no key".into();
    night.server.reply(
        LIST_ROUTE,
        Reply::Status(200, json!({ "files": [elsewhere] }), Vec::new()),
    );
    assert!(matches!(
        work.list_page(None, 10).await,
        Err(WorkFilesError::OutsideFolder)
    ));
    assert!(night.uploads.list_inner().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_file_that_is_moved_away_is_not_read_on_and_not_replaced() {
    let night = night();
    let work = night.work();
    let mut reader = work.open(&night.downloads, FILE).await.unwrap();
    let queued = work.replace(&night.uploads, FILE, night.source(), 1).await.unwrap();
    night.move_the_file(Some(ELSEWHERE));

    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    assert!(matches!(
        work.read(&night.downloads, &mut reader, 0..4).await,
        Err(WorkFilesError::OutsideFolder)
    ));

    assert!(matches!(
        night.uploads.next_transfers(1, NetworkKind::WiFi, 2).await,
        Err(UploadServiceError::OutsideFolder)
    ));
    assert_eq!(night.server.count("/api/v1/uploads/init"), 0);
    let upload = night.uploads.list_inner().unwrap().pop().unwrap();
    assert_eq!(upload.id, queued.upload_id);
    assert_eq!(
        upload.state,
        beebeeb_store::TransferState::Failed,
        "it is not tried again"
    );
}

#[tokio::test]
async fn a_file_that_leaves_while_its_new_version_goes_up_keeps_the_version_it_had() {
    let night = night();
    let (id, ticket) = night.almost_replaced().await;
    night.move_the_file(Some(ELSEWHERE));

    // The session is given up at the server first. As long as that fails, the upload is not over.
    night.server.reply(ABANDON, Reply::Offline);
    let answer = night
        .uploads
        .transfer_finished(id, &ticket, 200, None, None, &[], 3)
        .await;
    assert!(
        matches!(answer, Err(UploadServiceError::Client(ClientError::Transport(_)))),
        "{answer:?}"
    );
    assert_eq!(night.upload_state(), beebeeb_store::TransferState::Queued);

    night.server.reply(
        ABANDON,
        Reply::Status(
            200,
            json!({"id": FILE, "status": "reverted", "previous_version_number": 3, "deleted": false}),
            Vec::new(),
        ),
    );
    assert!(matches!(
        night.uploads.next_transfers(1, NetworkKind::WiFi, 4).await,
        Err(UploadServiceError::OutsideFolder)
    ));
    assert_eq!(night.server.count(ABANDON), 2);
    assert_eq!(night.server.count(COMPLETE), 0);
    assert_eq!(night.upload_state(), beebeeb_store::TransferState::Failed);
    assert!(!night.root.path().join("staging").join(format!("upload-{id}")).exists());
}

#[tokio::test]
async fn a_new_version_the_server_may_have_is_finished_wherever_the_file_is() {
    let night = night();
    let (id, ticket) = night.almost_replaced().await;
    night.server.reply(COMPLETE, Reply::Offline);
    let answer = night
        .uploads
        .transfer_finished(id, &ticket, 200, None, None, &[], 3)
        .await;
    assert!(answer.is_err(), "{answer:?}");

    night.move_the_file(Some(ELSEWHERE));
    night
        .server
        .reply(COMPLETE, Reply::Status(200, json!({ "id": FILE }), Vec::new()));
    night.uploads.next_transfers(1, NetworkKind::WiFi, 4).await.unwrap();
    assert_eq!(night.server.count(ABANDON), 0);
    assert_eq!(night.upload_state(), beebeeb_store::TransferState::Succeeded);
}

#[tokio::test]
async fn a_file_that_leaves_while_its_place_is_checked_is_not_trashed() {
    let night = night();
    let work = night.work();
    // The answer of the test server to the removal itself is no real one: that it was asked for is what counts.
    let _ = work.trash(FILE).await;
    assert_eq!(night.trashed(), 1);
    assert_eq!(night.server.count(FOLDER_ROUTE), 1);

    let server = night.server.clone();
    night.server.on_request(move |path| {
        if path == FOLDER_ROUTE {
            server.reply(FILE_ROUTE, Reply::Status(200, a_file(Some(ELSEWHERE)), Vec::new()));
        }
    });
    assert!(matches!(work.trash(FILE).await, Err(WorkFilesError::OutsideFolder)));
    assert_eq!(night.trashed(), 1);
}

#[tokio::test]
async fn another_account_that_signs_in_while_a_place_is_checked_trashes_nothing() {
    let night = night();
    let work = night.work();
    let client = night.client.clone();
    night.server.on_request(move |path| {
        if path == FOLDER_ROUTE {
            client.set_session(&session("another-owner", NEW_TOKEN, 2)).unwrap();
        }
    });
    let answer = work.trash(FILE).await.unwrap_err();
    assert!(is_client(&answer, &ClientError::StaleAccount), "{answer:?}");
    assert_eq!(night.trashed(), 0);
}

#[tokio::test]
async fn a_folder_a_trashed_file_and_a_managed_one_are_not_written() {
    let night = night();
    let work = night.work();
    let change = |name: &str, value: Value| {
        let mut file = a_file(Some(FOLDER));
        file[name] = value;
        night.server.reply(FILE_ROUTE, Reply::Status(200, file, Vec::new()));
    };

    change("is_folder", true.into());
    assert!(matches!(
        work.open(&night.downloads, FILE).await,
        Err(WorkFilesError::NotAFile)
    ));
    assert!(matches!(work.trash(FILE).await, Err(WorkFilesError::NotAFile)));

    change("is_trashed", true.into());
    assert!(work.record(FILE).await.unwrap().is_trashed);
    assert!(matches!(
        work.replace(&night.uploads, FILE, night.source(), 1).await,
        Err(WorkFilesError::NotAFile)
    ));
    let before = night.server.requests().len();
    work.trash(FILE).await.unwrap();
    assert_eq!(night.server.requests().len(), before + 1, "it lies there already");

    change("managed_by", "a_service".into());
    for refused in [
        work.trash(FILE).await,
        work.replace(&night.uploads, FILE, night.source(), 1).await.map(|_| ()),
    ] {
        assert!(
            matches!(
                refused,
                Err(WorkFilesError::File(FileServiceError::ManagedByService { .. }))
            ),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_closed_vault_refuses_the_work_and_sends_nothing() {
    let night = night();
    let work = night.work();
    let mut reader = work.open(&night.downloads, FILE).await.unwrap();
    night.client.lock_vault(&night.store).await.unwrap();
    let asked = night.server.requests().len();

    let closed = ClientError::VaultClosed;
    assert!(is_client(&work.record(FILE).await.unwrap_err(), &closed));
    assert!(is_client(&work.list_page(None, 10).await.unwrap_err(), &closed));
    assert!(is_client(
        &work.open(&night.downloads, FILE).await.unwrap_err(),
        &closed
    ));
    assert!(is_client(
        &work.read(&night.downloads, &mut reader, 0..4).await.unwrap_err(),
        &closed
    ));
    assert!(is_client(
        &work.put(&night.uploads, "new", None, night.source(), 1).unwrap_err(),
        &closed
    ));
    assert!(is_client(
        &work.replace(&night.uploads, FILE, night.source(), 1).await.unwrap_err(),
        &closed
    ));
    assert!(is_client(&work.trash(FILE).await.unwrap_err(), &closed));
    assert!(matches!(
        WorkFiles::new(night.client.clone(), FOLDER),
        Err(ClientError::VaultClosed)
    ));
    assert_eq!(night.server.requests().len(), asked);
}

#[tokio::test]
async fn another_account_another_client_and_nobody_get_nothing() {
    let night = night();
    let work = night.work();
    let stale = ClientError::StaleAccount;

    // A service of another client works for another session.
    let other = night.root.path().join("other");
    let client = Arc::new(screen_locked(&night.server, &night.store, false));
    let (downloads, uploads) = services(&client, &other);
    assert!(is_client(&work.open(&downloads, FILE).await.unwrap_err(), &stale));
    assert!(is_client(
        &work.put(&uploads, "new", None, night.source(), 1).unwrap_err(),
        &stale
    ));

    night
        .client
        .set_session(&session("another-owner", NEW_TOKEN, 2))
        .unwrap();
    let asked = night.server.requests().len();
    assert!(is_client(&work.record(FILE).await.unwrap_err(), &stale));
    assert!(is_client(
        &work.put(&night.uploads, "new", None, night.source(), 1).unwrap_err(),
        &stale
    ));
    assert_eq!(night.server.requests().len(), asked);

    let nobody = Arc::new(Client::new(config(false), night.server.clone()).unwrap());
    assert!(matches!(
        WorkFiles::new(nobody, FOLDER),
        Err(ClientError::InvalidAuthentication)
    ));
    assert!(matches!(
        WorkFiles::new(night.client.clone(), ""),
        Err(ClientError::State)
    ));
    assert!(!format!("{work:?}").contains(OWNER));
}
