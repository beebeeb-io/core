use beebeeb_core::{encrypt::encrypt_name_for_new_item, item_id::NewItemId, sync::TreeNode};
use beebeeb_store::Node;
use serde_json::json;

use super::*;
use crate::{ClientConfig, test_support::ScriptedTransport};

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
