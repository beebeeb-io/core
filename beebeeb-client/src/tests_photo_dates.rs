//! The day of older photos goes into their record: what is sent, and what leaves the local list.

use std::sync::{Arc, Mutex};

use beebeeb_core::{
    chunk_stream::ExpectedChunkFormat,
    encrypt::{add_owner_name_day, decrypt_name_metadata, encrypt_name_for_new_item},
    hash::sha256,
    item_id::NewItemId,
    kdf::MasterKey,
    sync::{SyncStore, SyncStoreChanges, TreeNode},
};
use beebeeb_store::Store;
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Client, ClientConfig, ClientError, Session, TransportError, photo_dates::DatesStep, test_support::ScriptedTransport,
};

const KEY: [u8; 32] = [41; 32];
/// 15 June 2025, 15:06:40 UTC.
const DAY: i64 = 1_750_000_000_000;
const CREATED: &str = "2025-06-15T15:06:40.500Z";
const CALL: &str = "/api/v1/files/client-dates";

fn sealed(key: [u8; 32], name: &str) -> (String, String) {
    let master = MasterKey::from_bytes(key);
    let item = NewItemId::owner(&master).unwrap();
    let text = encrypt_name_for_new_item(&master, &item, name, None, ExpectedChunkFormat::V2).unwrap();
    (item.as_str().to_owned(), text)
}

fn with_day(id: &str, name: &str) -> String {
    add_owner_name_day(&MasterKey::from_bytes(KEY), id, name, DAY).unwrap()
}

fn day_of(id: &str, name: &str) -> Option<i64> {
    decrypt_name_metadata(&MasterKey::from_bytes(KEY), id, name)
        .unwrap()
        .taken_ms
}

fn hash(name: &str) -> String {
    sha256(name.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn session() -> Session {
    Session::from_parts_for_test("https://api.example", "token", "user-1", KEY, 1).unwrap()
}

/// A client whose server gives `answers` in this order.
fn client(answers: Vec<(u16, Value)>) -> (Client, ScriptedTransport) {
    let mut answers = answers
        .into_iter()
        .map(|(status, body)| (status, serde_json::to_vec(&body).unwrap()));
    let (status, body) = answers.next().unwrap();
    let transport = ScriptedTransport::json(status, body);
    for (status, body) in answers {
        transport.push_json(status, body);
    }
    let client = Client::new(ClientConfig::for_tests(), Arc::new(transport.clone())).unwrap();
    client.set_authentication("token", "user-1").unwrap();
    (client, transport)
}

fn empty_store() -> Mutex<Store> {
    Mutex::new(Store::open_in_memory().unwrap())
}

/// A store that knows the day of `id` and noted that its record lost it.
fn store_with_lost_day(id: &str, name: &str) -> Mutex<Store> {
    let mut store = Store::open_in_memory().unwrap();
    store
        .apply(&SyncStoreChanges {
            upserted_nodes: vec![TreeNode {
                id: Uuid::parse_str(id).unwrap(),
                name: "a.jpg".into(),
                name_undecryptable: false,
                name_encrypted: name.into(),
                parent_id: None,
                is_folder: false,
                size_bytes: 1,
                mime_type: None,
                content_hash: None,
                version_number: 1,
                has_thumbnail: false,
                storage_pool_id: None,
                is_trashed: false,
                is_starred: false,
                updated_at: Utc::now(),
                created_at: None,
                system_role: None,
                has_preview: false,
                preview_format: None,
                preview_px: None,
                preview_sealed: None,
                taken_ms: Some(DAY),
            }],
            ..SyncStoreChanges::default()
        })
        .unwrap();
    store.set_sync_position(&format!("day-lost:{id}"), b"1").unwrap();
    Mutex::new(store)
}

fn lost(store: &Mutex<Store>) -> usize {
    store.lock().unwrap().sync_positions("day-lost:").unwrap().len()
}

fn sent(transport: &ScriptedTransport, index: usize) -> Value {
    serde_json::from_slice(transport.requests()[index].body()).unwrap()
}

fn paths(transport: &ScriptedTransport) -> Vec<String> {
    transport
        .requests()
        .iter()
        .map(|request| request.path().to_owned())
        .collect()
}

#[tokio::test]
async fn a_page_sends_the_rows_that_open_and_moves_on_behind_the_last_one() {
    let (plain_id, plain) = sealed(KEY, "a.jpg");
    let (dated_id, dated) = sealed(KEY, "b.jpg");
    let dated = with_day(&dated_id, &dated);
    let (other_id, other) = sealed([7; 32], "c.jpg");
    let (client, transport) = client(vec![
        (
            200,
            json!({"rows": [
                {"id": plain_id, "name_encrypted": plain, "created_at": CREATED},
                {"id": dated_id, "name_encrypted": dated, "created_at": "2020-01-01T00:00:00Z"},
                {"id": other_id, "name_encrypted": other, "created_at": CREATED},
            ]}),
        ),
        (200, json!({"done": [plain_id], "skipped": [dated_id]})),
        (200, json!({"rows": []})),
    ]);
    let (store, mut after) = (empty_store(), None);

    let step = client.move_photo_dates_step(&session(), &store, &mut after).await;
    assert_eq!(step.unwrap(), DatesStep::More);
    assert_eq!(after.as_deref(), Some(other_id.as_str()));

    let body = sent(&transport, 1);
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], json!(plain_id));
    assert_eq!(rows[0]["was"], json!(hash(&plain)));
    let new_name = rows[0]["name_encrypted"].as_str().unwrap();
    assert_eq!(day_of(&plain_id, new_name), Some(DAY));
    assert_eq!(rows[1], json!({"id": dated_id, "was": hash(&dated)}));

    let step = client.move_photo_dates_step(&session(), &store, &mut after).await;
    assert_eq!(step.unwrap(), DatesStep::Done);
    assert_eq!(
        paths(&transport),
        [CALL.to_owned(), CALL.to_owned(), format!("{CALL}?after={other_id}")]
    );
}

#[tokio::test]
async fn a_page_without_a_row_that_opens_is_not_sent() {
    let (id, name) = sealed([7; 32], "a.jpg");
    let (client, transport) = client(vec![(
        200,
        json!({"rows": [{"id": id, "name_encrypted": name, "created_at": CREATED}]}),
    )]);
    let mut after = None;

    let step = client
        .move_photo_dates_step(&session(), &empty_store(), &mut after)
        .await;

    assert_eq!(step.unwrap(), DatesStep::More);
    assert_eq!(after, Some(id));
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn a_busy_server_is_asked_again_from_the_same_place() {
    let (id, name) = sealed(KEY, "a.jpg");
    let page = json!({"rows": [{"id": id, "name_encrypted": name, "created_at": CREATED}]});
    for status in [429, 503] {
        let (client, _) = client(vec![(200, page.clone()), (status, json!({"error": "busy"}))]);
        let mut after = Some("0".to_owned());
        let step = client
            .move_photo_dates_step(&session(), &empty_store(), &mut after)
            .await;
        assert_eq!(step.unwrap(), DatesStep::Waits);
        assert_eq!(after.as_deref(), Some("0"));
    }

    let (client, transport) = client(vec![(200, page)]);
    transport.fail_next(TransportError::Network);
    let mut after = None;
    let step = client
        .move_photo_dates_step(&session(), &empty_store(), &mut after)
        .await;
    assert_eq!(step.unwrap(), DatesStep::Waits);
    assert_eq!(after, None);
}

#[tokio::test]
async fn a_server_without_the_call_is_done() {
    for status in [400, 404, 405] {
        let (client, transport) = client(vec![(status, json!({"error": "no such file"}))]);
        let step = client
            .move_photo_dates_step(&session(), &empty_store(), &mut None)
            .await;
        assert_eq!(step.unwrap(), DatesStep::Done);
        assert_eq!(transport.request_count(), 1);
    }
}

#[tokio::test]
async fn another_account_than_at_the_start_sends_nothing() {
    let (client, transport) = client(vec![(200, json!({"rows": []}))]);
    let step = {
        client.set_authentication("token", "user-2").unwrap();
        client
            .move_photo_dates_step(&session(), &empty_store(), &mut None)
            .await
    };
    assert!(matches!(step, Err(ClientError::StaleAccount)));
    assert_eq!(transport.request_count(), 0);
}

#[tokio::test]
async fn a_lost_day_leaves_the_list_only_after_a_yes() {
    let (id, name) = sealed(KEY, "a.jpg");
    let store = store_with_lost_day(&id, &name);
    let file = json!({"id": id, "name_encrypted": name});

    let (busy, _) = client(vec![(200, file.clone()), (503, json!({"error": "busy"}))]);
    let step = busy.move_photo_dates_step(&session(), &store, &mut None).await;
    assert_eq!(step.unwrap(), DatesStep::Waits);
    assert_eq!(lost(&store), 1);

    let (client, transport) = client(vec![
        (200, file),
        (200, json!({"done": [id], "skipped": []})),
        (200, json!({"rows": []})),
    ]);
    let step = client.move_photo_dates_step(&session(), &store, &mut None).await;
    assert_eq!(step.unwrap(), DatesStep::Done);
    assert_eq!(lost(&store), 0);

    let body = sent(&transport, 1);
    assert_eq!(body["rows"][0]["was"], json!(hash(&name)));
    let new_name = body["rows"][0]["name_encrypted"].as_str().unwrap();
    assert_eq!(day_of(&id, new_name), Some(DAY));
}

#[tokio::test]
async fn a_lost_day_leaves_the_list_when_the_server_skips_it_twice() {
    let (id, name) = sealed(KEY, "a.jpg");
    let store = store_with_lost_day(&id, &name);
    for left in [1, 0] {
        let (client, _) = client(vec![
            (200, json!({"id": id, "name_encrypted": name})),
            (200, json!({"done": [], "skipped": [id]})),
            (200, json!({"rows": []})),
        ]);
        let step = client.move_photo_dates_step(&session(), &store, &mut None).await;
        assert_eq!(step.unwrap(), DatesStep::Done);
        assert_eq!(lost(&store), left);
    }
}

#[tokio::test]
async fn a_file_that_is_gone_or_has_a_day_leaves_the_list_without_a_call() {
    let (id, name) = sealed(KEY, "a.jpg");
    let answers = [
        (404, json!({"error": "not found"})),
        (200, json!({"id": id, "name_encrypted": with_day(&id, &name)})),
    ];
    for answer in answers {
        let store = store_with_lost_day(&id, &name);
        let (client, transport) = client(vec![answer, (200, json!({"rows": []}))]);
        let step = client.move_photo_dates_step(&session(), &store, &mut None).await;
        assert_eq!(step.unwrap(), DatesStep::Done);
        assert_eq!(lost(&store), 0);
        assert_eq!(paths(&transport), [format!("/api/v1/files/{id}"), CALL.to_owned()]);
    }
}

#[tokio::test]
async fn a_lost_day_the_server_refuses_stays_and_the_page_is_next() {
    let (id, name) = sealed(KEY, "a.jpg");
    let refusal = (403, json!({"error": "not allowed"}));
    let file = (200, json!({"id": id, "name_encrypted": name}));
    for (answers, noted) in [
        (vec![refusal.clone()], b"3".as_slice()),
        (vec![file, refusal], b"1".as_slice()),
    ] {
        let store = store_with_lost_day(&id, &name);
        let (client, transport) = client(answers.into_iter().chain([(200, json!({"rows": []}))]).collect());
        let step = client.move_photo_dates_step(&session(), &store, &mut None).await;
        assert_eq!(step.unwrap(), DatesStep::Done);
        assert_eq!(paths(&transport).last().map(String::as_str), Some(CALL));
        let noted = [(format!("day-lost:{id}"), noted.to_vec())];
        assert_eq!(store.lock().unwrap().sync_positions("day-lost:").unwrap(), noted);
    }
}
