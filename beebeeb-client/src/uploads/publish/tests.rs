use beebeeb_api::{Method, Request};
use beebeeb_core::{
    encrypt::encrypt_name_for_new_item, item_id::NewItemId, owned_keys::wrap_folder_custody, sync::TreeNode,
};
use beebeeb_store::Node;
use serde_json::json;

use super::*;
use crate::{
    ClientConfig,
    test_support::{RouteAnswer, RoutedTransport, ScriptedTransport, json_answer},
};

fn put_folder(store: &mut Store, id: &str, parent_id: &str) {
    let node: TreeNode = serde_json::from_value(json!({
        "id": id, "name": "Folder", "name_encrypted": "sealed", "parent_id": parent_id, "is_folder": true,
        "size_bytes": 0, "mime_type": null, "content_hash": null, "version_number": 1, "has_thumbnail": false,
        "storage_pool_id": null, "is_trashed": false, "is_starred": false, "updated_at": "2026-01-01T00:00:00Z",
    }))
    .unwrap();
    store
        .upsert_nodes(&[Node {
            id: id.into(),
            parent_id: Some(parent_id.into()),
            encrypted_name: None,
            decrypted_name: Some("Folder".into()),
            mime_type: None,
            size_bytes: 0,
            is_folder: true,
            created_at: None,
            updated_at: None,
            payload: serde_json::to_vec(&node).unwrap(),
            share_count: 0,
            managed_by: None,
        }])
        .unwrap();
}

/// A folder that came between the shared folder and the item after the person added it gets no key.
#[tokio::test]
async fn only_the_folders_the_person_was_shown_on_the_way_get_a_key() {
    let staging = tempfile::tempdir().unwrap();
    let master = Arc::new(MasterKey::from_bytes([7; 32]));
    let [shared, inside, between, item] = std::array::from_fn(|_| NewItemId::owner(&master).unwrap());
    let mut store = Store::open_in_memory().unwrap();
    put_folder(&mut store, inside.as_str(), shared.as_str());
    let way = shown_way(&store, Some(inside.as_str()), Some(shared.as_str()));
    assert_eq!(way, [inside.as_str()]);
    let pending = PendingKey::new(item.as_str(), inside.as_str(), shared.as_str(), way, false);
    put_folder(&mut store, inside.as_str(), between.as_str());
    put_folder(&mut store, between.as_str(), shared.as_str());

    let name = encrypt_name_for_new_item(&master, &inside, "Inside", None, ExpectedChunkFormat::Unrecorded).unwrap();
    let row = json!({
        "id": inside.as_str(), "parent_id": between.as_str(), "is_folder": true, "name_encrypted": name,
    });
    let transport = Arc::new(ScriptedTransport::json(200, row.to_string().into_bytes()));
    transport.push_json(200, br#"{"keys":[],"next_cursor":null}"#.to_vec());
    let client = Arc::new(Client::new(ClientConfig::for_tests(), transport.clone()).unwrap());
    let store = Arc::new(Mutex::new(store));
    let service = UploadService::new_for_test(client, store, Arc::clone(&master), staging.path()).unwrap();
    let held = service.client.held_key().unwrap();
    let root = SharedRoot {
        id: shared.as_str().to_owned(),
        key: FileKey::from_bytes([3; 32]),
        master: &master,
        generation: held.generation(),
        entry: 1,
    };
    let mut keys = Vec::new();
    assert!(service.open_way(&root, &pending, &mut keys).await.unwrap());
    let sealed: Vec<&str> = keys.iter().map(|key| key.file_id.as_str()).collect();
    assert_eq!(sealed, [inside.as_str()]);
    assert_eq!(transport.request_count(), 2);
}

const NOW: i64 = 1_700_000_000_000;

/// What the server says of the shared folder, for the test to change.
#[derive(Default)]
struct Folder {
    record: Option<String>,
    is_shared: bool,
    must_convert: bool,
    links_off: bool,
}

/// A file this account added to a folder it shares, whose key waits to be published.
struct Waiting {
    service: UploadService,
    server: RoutedTransport,
    folder: Arc<Mutex<Folder>>,
    record: String,
    item: String,
    _staging: tempfile::TempDir,
}

impl Waiting {
    fn new(folder: Folder) -> Self {
        let staging = tempfile::tempdir().unwrap();
        let master = Arc::new(MasterKey::from_bytes([7; 32]));
        let [shared, item] = std::array::from_fn(|_| NewItemId::owner(&master).unwrap());
        let record =
            STANDARD.encode(wrap_folder_custody(&master, shared.as_str(), &FileKey::from_bytes([3; 32])).unwrap());
        let name = encrypt_name_for_new_item(&master, &item, "File", None, ExpectedChunkFormat::Unrecorded).unwrap();
        let row = json!({
            "id": item.as_str(), "parent_id": shared.as_str(), "is_folder": false, "name_encrypted": name,
        });
        let folder = Arc::new(Mutex::new(folder));
        let server = folder_server(shared.as_str().to_owned(), row, Arc::clone(&folder));
        let mut store = Store::open_in_memory().unwrap();
        let pending = PendingKey::new(item.as_str(), shared.as_str(), shared.as_str(), Vec::new(), false);
        enqueue(&mut store, &pending, NOW).unwrap();
        let client = Arc::new(Client::new(ClientConfig::for_tests(), Arc::new(server.clone())).unwrap());
        let store = Arc::new(Mutex::new(store));
        Self {
            service: UploadService::new_for_test(client, store, master, staging.path()).unwrap(),
            server,
            folder,
            record,
            item: item.as_str().to_owned(),
            _staging: staging,
        }
    }

    fn state(&self) -> TransferState {
        let store = self.service.store.lock().unwrap();
        store.transfers(Some(PUBLISH_KIND)).unwrap()[0].state
    }

    /// The ids of the items whose keys were sent, a list for each call.
    fn sent(&self) -> Vec<Vec<String>> {
        let posts = self.server.routed();
        let posts = posts.iter().filter(|request| request.method() == Method::Post);
        posts
            .map(|request| {
                let body: Value = serde_json::from_slice(request.body()).unwrap();
                assert_eq!(body["format"], "l7");
                let keys = body["keys"].as_array().unwrap().iter();
                keys.map(|key| key["file_id"].as_str().unwrap().to_owned()).collect()
            })
            .collect()
    }
}

fn folder_server(shared: String, row: Value, folder: Arc<Mutex<Folder>>) -> RoutedTransport {
    let item_path = format!("/api/v1/files/{}", row["id"].as_str().unwrap());
    let route = Arc::new(move |request: &Request| -> Option<RouteAnswer> {
        let folder = folder.lock().unwrap();
        let folder_path = format!("/api/v1/shared-folders/{shared}");
        let (status, body) = match (request.method(), request.path()) {
            (Method::Get, path) if path == item_path => (200, row.clone()),
            (Method::Get, path) if path == folder_path => match &folder.record {
                Some(record) => (200, json!({"owner_wrapped_folder_key": record})),
                None => (404, json!({"error": "not_found"})),
            },
            (Method::Get, path) if path.starts_with("/api/v1/shares/folder-links") && folder.links_off => {
                (501, json!({"error": "not_implemented"}))
            }
            (Method::Get, path) if path.starts_with("/api/v1/shares/folder-links") => (200, json!({"links": []})),
            (Method::Get, "/api/v1/shares/invites/sent") => {
                let status = if folder.is_shared { "approved" } else { "denied" };
                let invite = json!({"id": "invite", "status": status, "file_id": shared, "is_folder_share": true});
                (200, json!({"invites": [invite]}))
            }
            (Method::Post, path) if path == format!("{folder_path}/keys") => {
                if folder.must_convert {
                    (409, json!({"error": "upgrade_required", "code": "upgrade_required"}))
                } else {
                    (200, json!({"written": 1, "skipped": 0}))
                }
            }
            _ => return None,
        };
        Some(Ok(json_answer(status, &[], body.to_string().into_bytes())))
    });
    RoutedTransport::new(route, ScriptedTransport::json(500, Vec::new()))
}

#[tokio::test]
async fn a_folder_shared_by_an_earlier_invite_keeps_the_entry_until_it_is_converted() {
    let waiting = Waiting::new(Folder {
        is_shared: true,
        ..Folder::default()
    });
    waiting.service.publish_pending(NOW).await.unwrap();
    assert_eq!(waiting.service.waiting_keys().unwrap(), 1);
    assert!(waiting.sent().is_empty());

    waiting.folder.lock().unwrap().record = Some(waiting.record.clone());
    waiting.service.publish_pending(NOW + 60_000).await.unwrap();
    assert_eq!(waiting.sent(), [[waiting.item.clone()]]);
    assert_eq!(waiting.state(), TransferState::Succeeded);
}

/// However long the conversion takes: a week ends only what the server refuses.
#[tokio::test]
async fn a_key_that_waits_for_a_conversion_is_not_given_up_after_a_week() {
    let waiting = Waiting::new(Folder {
        is_shared: true,
        ..Folder::default()
    });
    waiting.service.publish_pending(NOW + PUBLISH_FOR_MS).await.unwrap();
    assert_eq!(waiting.state(), TransferState::Queued);
    assert_eq!(waiting.service.waiting_keys().unwrap(), 1);

    waiting.folder.lock().unwrap().record = Some(waiting.record.clone());
    let later = NOW + PUBLISH_FOR_MS + 60_000;
    waiting.service.publish_pending(later).await.unwrap();
    assert_eq!(waiting.sent(), [[waiting.item.clone()]]);
    assert_eq!(waiting.state(), TransferState::Succeeded);
}

#[tokio::test]
async fn a_converted_folder_gives_its_waiting_keys_their_turn() {
    let waiting = Waiting::new(Folder {
        is_shared: true,
        ..Folder::default()
    });
    waiting.service.publish_pending(NOW).await.unwrap();
    assert_eq!(waiting.state(), TransferState::Queued);
    let folder_id = {
        let store = waiting.service.store.lock().unwrap();
        let transfer = store.transfers(Some(PUBLISH_KIND)).unwrap().remove(0);
        serde_json::from_slice::<PendingKey>(&transfer.payload)
            .unwrap()
            .shared_folder_id
    };

    waiting.folder.lock().unwrap().record = Some(waiting.record.clone());
    waiting.service.publish_for_client().unwrap();
    waiting.service.client.wake_folder_keys(&folder_id);
    waiting.service.publish_pending(NOW + 1).await.unwrap();
    assert_eq!(waiting.sent(), [[waiting.item.clone()]]);
    assert_eq!(waiting.state(), TransferState::Succeeded);
}

#[tokio::test]
async fn an_answer_that_the_folder_must_be_converted_keeps_the_entry() {
    let waiting = Waiting::new(Folder {
        is_shared: true,
        must_convert: true,
        ..Folder::default()
    });
    waiting.folder.lock().unwrap().record = Some(waiting.record.clone());
    waiting.service.publish_pending(NOW).await.unwrap();
    assert_eq!(waiting.sent().len(), 1);
    assert_eq!(waiting.service.waiting_keys().unwrap(), 1);

    waiting.folder.lock().unwrap().must_convert = false;
    waiting.service.publish_pending(NOW + 60_000).await.unwrap();
    assert_eq!(waiting.sent().len(), 2);
    assert_eq!(waiting.state(), TransferState::Succeeded);
}

#[tokio::test]
async fn a_folder_that_is_not_shared_any_more_ends_the_entry() {
    let waiting = Waiting::new(Folder::default());
    waiting.service.publish_pending(NOW).await.unwrap();
    assert_eq!(waiting.state(), TransferState::Succeeded);
    assert!(waiting.sent().is_empty());
}

#[tokio::test]
async fn a_folder_without_a_record_is_not_asked_for_links() {
    for (is_shared, state) in [(true, TransferState::Queued), (false, TransferState::Succeeded)] {
        let waiting = Waiting::new(Folder {
            is_shared,
            links_off: true,
            ..Folder::default()
        });
        waiting.service.publish_pending(NOW).await.unwrap();
        assert_eq!(waiting.state(), state);
    }
}

/// The first says that the folder must be converted; the others are put off without a request.
#[tokio::test]
async fn keys_that_wait_for_a_conversion_take_no_turn_from_others() {
    let waiting = Waiting::new(Folder {
        is_shared: true,
        ..Folder::default()
    });
    {
        let mut store = waiting.service.store.lock().unwrap();
        let first = store.transfers(Some(PUBLISH_KIND)).unwrap().remove(0);
        let folder_id = serde_json::from_slice::<PendingKey>(&first.payload)
            .unwrap()
            .shared_folder_id;
        for _ in 0..PUBLISH_PER_CALL + 5 {
            let item = uuid::Uuid::new_v4().to_string();
            enqueue(
                &mut store,
                &PendingKey::new(&item, &folder_id, &folder_id, Vec::new(), false),
                NOW,
            )
            .unwrap();
        }
    }
    waiting.service.publish_pending(NOW).await.unwrap();
    // The item, the folder's record and the invites, once.
    assert_eq!(waiting.server.routed().len(), 3);
    let store = waiting.service.store.lock().unwrap();
    for transfer in store.transfers(Some(PUBLISH_KIND)).unwrap() {
        assert_eq!(transfer.state, TransferState::Queued);
        assert_eq!(
            serde_json::from_slice::<PendingKey>(&transfer.payload).unwrap().waits,
            1
        );
    }
}
