//! The custody upgrade of a folder shared by an earlier invite, ported from web
//! `folder-custody-upgrade.ts` behaviour.
use serde_json::{Value, json};

use super::folder_keys::*;
use super::folder_upgrade::{FOLDER_ROWS_UNOPENED, FolderUpgrade, UpgradeStep};
use super::*;
use crate::auth_flow::Method;
use crate::kdf;

const FOLDER: &str = "2237c000-0000-4000-8000-000000000001";
const CHILD_FILE: &str = "2237c000-0000-4000-8000-000000000002";
const CHILD_DIR: &str = "2237c000-0000-4000-8000-000000000003";
const PARENT: &str = "2237c000-0000-4000-8000-0000000000aa";

fn master() -> MasterKey {
    MasterKey::from_bytes([3; 32])
}

fn key(byte: u8) -> FileKey {
    let mut k = [byte; 32];
    k[0] = 0x80;
    FileKey::from_bytes(k)
}

fn resp(status: u16, body: Value) -> HttpResponse {
    HttpResponse::new(status, body)
}

fn conflict(code: &str) -> HttpResponse {
    resp(409, json!({ "error": code, "message": "" }))
}

fn sent(step: UpgradeStep) -> (Method, String, Option<Value>) {
    match step {
        UpgradeStep::Send(s) => (s.request.method, s.request.path, s.request.body),
        other => panic!("expected a request, got {other:?}"),
    }
}

fn done(step: UpgradeStep) -> (FileKey, String) {
    match step {
        UpgradeStep::Done {
            folder_key,
            mark_custody_seen,
        } => (folder_key, mark_custody_seen),
        other => panic!("expected the end, got {other:?}"),
    }
}

fn child_key(id: &str) -> FileKey {
    kdf::derive_file_key(&master(), id.as_bytes())
}

fn row(folder_key: &FileKey, id: &str, is_folder: bool) -> Value {
    let wrap = seal_folder_child(
        FolderWrapFormat::LegacyInvite,
        folder_key,
        FOLDER,
        id,
        is_folder,
        &child_key(id),
    )
    .unwrap();
    json!({ "file_id": id, "encrypted_file_key": wrap, "is_folder": is_folder })
}

fn rows(folder_key: &FileKey) -> Value {
    json!({ "keys": [row(folder_key, CHILD_FILE, false), row(folder_key, CHILD_DIR, true)] })
}

/// An owner copy as an earlier invite carries it: sealed under the folder's own file key.
fn legacy_copy(folder_key: &FileKey) -> String {
    b64(&wrap_key_for_share(child_key(FOLDER).as_bytes(), folder_key.as_bytes()).unwrap())
}

fn invite(status: &str, created: &str, copy: Option<String>) -> Value {
    json!({ "id": "bb01", "file_id": FOLDER, "is_folder_share": true, "status": status,
            "created_at": created, "encrypted_owner_folder_key": copy })
}

fn invites(folder_key: &FileKey) -> Value {
    json!({ "invites": [invite("approved", "2026-11-01", Some(legacy_copy(folder_key)))] })
}

fn start() -> FolderUpgrade {
    let (flow, step) = FolderUpgrade::start(FOLDER, &master(), CustodyMemory::default()).unwrap();
    assert_lists_rows(step);
    flow
}

fn assert_lists_rows(step: UpgradeStep) {
    let (method, path, _) = sent(step);
    assert_eq!(method, Method::Get);
    assert_eq!(path, format!("/api/v1/shared-folders/{FOLDER}/legacy-keys"));
}

/// Answer the listing and the invites; the step that follows.
fn answer(flow: &mut FolderUpgrade, rows: Value, invites: Value) -> Result<UpgradeStep, ShareFlowError> {
    let (method, path, _) = sent(flow.on_response(resp(200, rows)).unwrap());
    assert_eq!((method, path.as_str()), (Method::Get, "/api/v1/shares/invites/sent"));
    flow.on_response(resp(200, invites))
}

fn record(folder_key: &FileKey) -> Value {
    let blob = kdf::wrap_folder_custody(&master(), FOLDER.as_bytes(), folder_key).unwrap();
    json!({ "folder_id": FOLDER, "owner_wrapped_folder_key": b64(&frame(blob)), "key_version": 1 })
}

/// The PUT holds the record of `folder_key` and each listed row, bound to its place in the folder.
fn assert_registers(step: UpgradeStep, folder_key: &FileKey) {
    let (method, path, body) = sent(step);
    let body = body.expect("upgrade body");
    assert_eq!(method, Method::Put);
    assert_eq!(path, format!("/api/v1/shared-folders/{FOLDER}/key"));
    assert_eq!((&body["key_version"], &body["format"]), (&json!(1), &json!("l7")));

    let stored = split(&b64_decode(body["owner_wrapped_folder_key"].as_str().unwrap()).unwrap()).unwrap();
    let opened = kdf::unwrap_folder_custody(&master(), FOLDER.as_bytes(), &stored).unwrap();
    assert_eq!(opened.as_bytes(), folder_key.as_bytes());

    let keys = body["rewrap"]["keys"].as_array().unwrap();
    let expected = [(CHILD_FILE, FOLDER_CHILD_FILE), (CHILD_DIR, FOLDER_CHILD_FOLDER)];
    assert_eq!(keys.len(), expected.len());
    let root = *uuid::Uuid::parse_str(FOLDER).unwrap().as_bytes();
    for (sealed, (id, kind)) in keys.iter().zip(expected) {
        assert_eq!(sealed["file_id"], id);
        let item = *uuid::Uuid::parse_str(id).unwrap().as_bytes();
        let blob = split(&b64_decode(sealed["encrypted_file_key"].as_str().unwrap()).unwrap()).unwrap();
        let opened = kdf::unwrap_folder_child(folder_key, &root, &item, kind, &blob).unwrap();
        assert_eq!(opened.as_bytes(), child_key(id).as_bytes());
    }
}

#[test]
fn every_row_is_sent_again_and_opens_under_the_same_folder_key() {
    let k = key(5);
    let mut flow = start();
    let step = answer(&mut flow, rows(&k), invites(&k)).unwrap();
    assert_registers(step, &k);
    let stored = json!({ "created": true, "key_version": 1, "rewrapped": 2 });
    let (folder_key, seen) = done(flow.on_response(resp(200, stored)).unwrap());
    assert_eq!(folder_key.as_bytes(), k.as_bytes());
    assert_eq!(seen, FOLDER);
    assert_eq!(
        flow.on_response(resp(200, json!({}))).unwrap_err(),
        ShareFlowError::WrongState
    );
}

#[test]
fn a_purpose_bound_copy_needs_no_rows() {
    let k = key(5);
    let copy = owner_copy_b64(&master(), FOLDER, &k).unwrap();
    let mut flow = start();
    let sent_invites = json!({ "invites": [invite("invited", "2026-11-01", Some(copy))] });
    let (_, _, body) = sent(answer(&mut flow, json!({ "keys": [] }), sent_invites).unwrap());
    assert_eq!(body.unwrap()["rewrap"], json!({ "keys": [] }));
}

#[test]
fn one_row_under_another_key_sends_nothing() {
    let k = key(5);
    let mixed = json!({ "keys": [row(&k, CHILD_FILE, false), row(&key(6), CHILD_DIR, true)] });
    let mut flow = start();
    let err = answer(&mut flow, mixed, invites(&k)).unwrap_err();
    assert_eq!(err, ShareFlowError::Refused(FOLDER_ROWS_UNOPENED));
    assert_eq!(err.code(), "folder_rows_unopened");
    assert_eq!(
        flow.on_response(resp(200, json!({}))).unwrap_err(),
        ShareFlowError::WrongState
    );
}

#[test]
fn the_copy_of_a_denied_invite_is_used() {
    let k = key(5);
    let sent_invites = json!({ "invites": [
        invite("denied", "2026-11-01", Some(legacy_copy(&k))),
        invite("invited", "2026-11-02", None),
    ]});
    let mut flow = start();
    assert_registers(answer(&mut flow, rows(&k), sent_invites).unwrap(), &k);
}

#[test]
fn a_newer_copy_without_proof_is_passed_over() {
    let k = key(5);
    let sent_invites = json!({ "invites": [
        invite("approved", "2026-11-01", Some(legacy_copy(&k))),
        invite("approved", "2026-11-02", Some(legacy_copy(&key(6)))),
    ]});
    let mut flow = start();
    assert_registers(answer(&mut flow, rows(&k), sent_invites).unwrap(), &k);
}

#[test]
fn no_copy_with_proof_is_refused() {
    let k = key(5);
    let other_folder = {
        let mut i = invite("approved", "2026-11-01", Some(legacy_copy(&k)));
        i["file_id"] = json!(PARENT);
        i
    };
    for list in [
        json!([]),
        json!([other_folder]),
        json!([invite("approved", "2026-11-01", Some(legacy_copy(&key(6))))]),
    ] {
        let mut flow = start();
        assert_eq!(
            answer(&mut flow, rows(&k), json!({ "invites": list })).unwrap_err(),
            ShareFlowError::FolderKeyUnverified
        );
    }
}

#[test]
fn custody_exists_gives_the_existing_key() {
    let theirs = key(7);
    // On the listing.
    let mut flow = start();
    let (method, path, _) = sent(flow.on_response(conflict("custody_exists")).unwrap());
    assert_eq!(
        (method, path),
        (Method::Get, format!("/api/v1/shared-folders/{FOLDER}"))
    );
    let (folder_key, seen) = done(flow.on_response(resp(200, record(&theirs))).unwrap());
    assert_eq!((folder_key.as_bytes(), seen.as_str()), (theirs.as_bytes(), FOLDER));

    // On the PUT.
    let k = key(5);
    let mut flow = start();
    answer(&mut flow, rows(&k), invites(&k)).unwrap();
    let (method, path, _) = sent(flow.on_response(conflict("custody_exists")).unwrap());
    assert_eq!(
        (method, path),
        (Method::Get, format!("/api/v1/shared-folders/{FOLDER}"))
    );
    let (folder_key, _) = done(flow.on_response(resp(200, record(&theirs))).unwrap());
    assert_eq!(folder_key.as_bytes(), theirs.as_bytes());
}

#[test]
fn rewrap_incomplete_lists_again_once() {
    let k = key(5);
    let mut flow = start();
    answer(&mut flow, json!({ "keys": [row(&k, CHILD_FILE, false)] }), invites(&k)).unwrap();
    assert_lists_rows(flow.on_response(conflict("rewrap_incomplete")).unwrap());
    // The second call carries the rows of the second listing.
    assert_registers(answer(&mut flow, rows(&k), invites(&k)).unwrap(), &k);
    assert_eq!(
        flow.on_response(conflict("rewrap_incomplete")).unwrap_err(),
        ShareFlowError::Server { status: 409 }
    );
}

#[test]
fn too_many_rows_and_other_answers_are_errors() {
    let k = key(5);
    let mut flow = start();
    assert_eq!(
        flow.on_response(resp(413, json!({}))).unwrap_err(),
        ShareFlowError::FolderTooLarge
    );
    let mut flow = start();
    answer(&mut flow, rows(&k), invites(&k)).unwrap();
    assert_eq!(
        flow.on_response(resp(413, json!({}))).unwrap_err(),
        ShareFlowError::FolderTooLarge
    );
    let mut flow = start();
    assert_eq!(
        flow.on_response(resp(401, json!({}))).unwrap_err(),
        ShareFlowError::Unauthorized
    );
}

#[test]
fn a_folder_seen_with_a_record_above_it_refuses() {
    let seen = |id: &str| CustodyMemory::new([id.to_owned()], false);
    let (mut flow, step) = FolderUpgrade::start(FOLDER, &master(), seen(PARENT)).unwrap();
    assert_eq!(sent(step).1, format!("/api/v1/files/{FOLDER}"));
    assert_eq!(
        flow.on_response(resp(200, json!({ "parent_id": PARENT }))).unwrap_err(),
        ShareFlowError::FolderKeysUnavailable
    );
    // Nothing seen on the way up: the rows are listed.
    let (mut flow, _) = FolderUpgrade::start(FOLDER, &master(), seen(CHILD_DIR)).unwrap();
    assert_lists_rows(flow.on_response(resp(200, json!({ "parent_id": null }))).unwrap());
}

#[test]
fn a_folder_seen_with_a_record_is_only_read_again() {
    let theirs = key(7);
    for memory in [
        CustodyMemory::new([FOLDER.to_owned()], false),
        CustodyMemory::new([], true),
    ] {
        let start = || {
            let (flow, step) = FolderUpgrade::start(FOLDER, &master(), memory.clone()).unwrap();
            let (method, path, _) = sent(step);
            assert_eq!(
                (method, path),
                (Method::Get, format!("/api/v1/shared-folders/{FOLDER}"))
            );
            flow
        };
        let (folder_key, seen) = done(start().on_response(resp(200, record(&theirs))).unwrap());
        assert_eq!((folder_key.as_bytes(), seen.as_str()), (theirs.as_bytes(), FOLDER));
        for none in [
            resp(404, json!({ "error": "not_found" })),
            resp(200, json!({ "owner_wrapped_folder_key": null })),
        ] {
            assert_eq!(
                start().on_response(none).unwrap_err(),
                ShareFlowError::FolderKeysUnavailable
            );
        }
    }
}

#[test]
fn debug_shows_the_folder_id_only() {
    assert_eq!(
        format!("{:?}", start()),
        format!("FolderUpgrade {{ folder_id: \"{FOLDER}\", .. }}")
    );
}
