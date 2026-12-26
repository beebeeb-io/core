//! Whole runs against made-up answers.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::MasterKey;
use beebeeb_core::product_keys::{Product, ProductKey, derive_product_key};
use beebeeb_records::Answer;
use serde_json::{Value, json};
use uuid::Uuid;

use super::run::trouble;
use super::sealed::tests::{seal_item, seal_vault_key};
use super::{OtpPassOutcome, OtpPassRun, OtpPassStep};
use crate::item::{OtpDetails, OtpOptions, to_json};
use crate::vault::{OtpAccountRisk, OtpVault};
use crate::{OtpError, OtpNewCode, new_device_id, read_file};

/// "12345678901234567890", the key of RFC 6238; its code at 59 seconds is 287082.
const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const AT_59_SECONDS: i64 = 59_000;
const VAULT_KEY: [u8; 32] = [42; 32];
const PASSWORD: &str = "a-password-that-stays-in-pass";
const ANNA: &str = "anna";
const HOME: u128 = 1;
const WORK: u128 = 2;

/// A folder of its own for every test, gone when the test ends.
struct Phone {
    folder: PathBuf,
    vault: Arc<OtpVault>,
}

impl Phone {
    fn new() -> Self {
        let folder = std::env::temp_dir().join(format!("beebeeb-otp-pass-{}", new_device_id()));
        fs::create_dir(&folder).unwrap();
        let vault = open(&folder);
        Self { folder, vault }
    }

    fn run(&self) -> OtpPassRun {
        self.run_of(ANNA)
    }

    fn run_of(&self, user_id: &str) -> OtpPassRun {
        self.vault.pass_run(user_id, root()).unwrap()
    }

    fn names(&self) -> Vec<(String, String)> {
        let list = self.vault.snapshot().from_pass;
        list.into_iter().map(|item| (item.service, item.account)).collect()
    }

    /// What is inside the encrypted file.
    fn content(&self) -> String {
        let json = self.vault.look(|data| to_json(data)).unwrap().unwrap();
        String::from_utf8(json.to_vec()).unwrap()
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

fn open(folder: &Path) -> Arc<OtpVault> {
    let path = folder.join("codes.vault");
    Arc::new(OtpVault::open(path.to_str().unwrap(), &[3; 32], &new_device_id()).unwrap())
}

fn root() -> ProductKey {
    derive_product_key(&MasterKey::from_bytes([7; 32]), Product::Pass).unwrap()
}

fn id(number: u128) -> Uuid {
    Uuid::from_u128(number)
}

fn answer(status: u16, body: &Value) -> Answer {
    Answer {
        status,
        body_json: body.to_string(),
        retry_after_secs: None,
    }
}

fn vaults(ids: &[u128]) -> Answer {
    let rows: Vec<_> = ids
        .iter()
        .map(|vault| {
            let sealed = seal_vault_key(&root(), id(*vault), &VAULT_KEY);
            json!({ "id": id(*vault).to_string(), "role": "owner", "wrapped_key": BASE64.encode(sealed), "encrypted_meta": "", "revision": 9 })
        })
        .collect();
    answer(200, &json!({ "vaults": rows }))
}

fn items(revision: i64, rows: &[Value]) -> Answer {
    answer(200, &json!({ "items": rows, "revision": revision }))
}

fn row(vault: u128, item: u128, content: &Value) -> Value {
    let sealed = seal_item(&VAULT_KEY, id(vault), id(item), content.to_string().as_bytes());
    json!({ "id": id(item).to_string(), "revision": 1, "deleted": false, "ciphertext": BASE64.encode(sealed) })
}

fn deleted(item: u128) -> Value {
    json!({ "id": id(item).to_string(), "revision": 2, "deleted": true })
}

fn login(title: &str, username: &str, totp: Option<&str>) -> Value {
    json!({
        "v": 2, "type": "login", "title": title, "totp": totp, "notes": PASSWORD, "urls": ["https://example.com"],
        "fields": [
            { "id": "1", "name": "Username", "kind": "text", "value": username },
            { "id": "2", "name": "Password", "kind": "hidden", "value": PASSWORD },
        ],
    })
}

/// Takes the next request, looks whether it is this one, and gives the answer.
fn sends(run: &OtpPassRun, path: &str, answer: Answer) -> OtpPassStep {
    match run.next(None) {
        OtpPassStep::Send { request } => assert_eq!((request.method, request.path.as_str()), ("GET", path)),
        OtpPassStep::Done { outcome } => panic!("done with {outcome:?} before {path}"),
    }
    run.next(Some(answer))
}

fn list_path() -> &'static str {
    "/api/v1/pass/vaults"
}

fn items_path(vault: u128, since: i64) -> String {
    format!("/api/v1/pass/vaults/{}/items?since={since}", id(vault))
}

fn ends(step: OtpPassStep, expected: &OtpPassOutcome) {
    match step {
        OtpPassStep::Done { outcome } => assert_eq!(&outcome, expected),
        OtpPassStep::Send { request } => panic!("asks for {}", request.path),
    }
}

/// Two vaults, each with one item with a code and one without, and one in the Trash.
fn first_run(phone: &Phone) {
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME, WORK]));
    let mut in_trash = login("Old", "anna", Some(KEY));
    in_trash["trashed"] = json!(1_700_000_000_000_i64);
    let home = [
        row(HOME, 10, &login("webshop", "anna", Some(KEY))),
        row(HOME, 11, &login("No code", "anna", None)),
        row(HOME, 12, &in_trash),
    ];
    sends(&run, &items_path(HOME, 0), items(5, &home));
    let link = format!("otpauth://totp/Mail:anna%40example.com?secret={KEY}&issuer=Mail");
    let work = [
        row(WORK, 20, &login("", "", Some(&link))),
        row(WORK, 21, &login("No code either", "anna", Some(""))),
    ];
    let last = sends(&run, &items_path(WORK, 0), items(7, &work));
    ends(last, &OtpPassOutcome::UpToDate);
    ends(run.next(None), &OtpPassOutcome::UpToDate);
}

fn first_names() -> Vec<(String, String)> {
    vec![
        ("Mail".to_owned(), "anna@example.com".to_owned()),
        ("webshop".to_owned(), "anna".to_owned()),
    ]
}

#[test]
fn a_run_brings_the_codes_and_nothing_else() {
    let phone = Phone::new();
    assert_eq!(phone.vault.snapshot().pass_user_id, None);
    first_run(&phone);
    assert_eq!(phone.names(), first_names());

    // Also after the app was closed.
    let again = open(&phone.folder);
    let snapshot = again.snapshot();
    assert_eq!(snapshot.pass_user_id.as_deref(), Some(ANNA));
    assert!(snapshot.items.is_empty() && snapshot.trash.is_empty());
    let ids: Vec<_> = snapshot.from_pass.iter().map(|item| item.id.clone()).collect();
    assert_eq!(ids[1], format!("pass:{}:{}", id(HOME), id(10)));
    let codes = again.codes_at(AT_59_SECONDS);
    assert_eq!(codes.iter().map(|code| code.id.clone()).collect::<Vec<_>>(), ids);
    for code in codes {
        assert_eq!(code.code, "287082");
        assert_eq!(again.code_at(&code.id, AT_59_SECONDS).unwrap().code, "287082");
    }

    let content = phone.content();
    assert!(content.contains("webshop"));
    for other in [PASSWORD, "No code", "Old", "example.com\""] {
        // The address in the link is the account of a code; the site of an item is nothing of ours.
        let count = if other == "example.com\"" { 1 } else { 0 };
        assert_eq!(content.matches(other).count(), count, "{other}");
    }
}

#[test]
fn a_second_run_follows_what_changed() {
    let phone = Phone::new();
    first_run(&phone);
    let before = phone.vault.snapshot().version;

    // Nothing new: nothing is written.
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME, WORK]));
    sends(&run, &items_path(HOME, 5), items(5, &[]));
    ends(
        sends(&run, &items_path(WORK, 7), items(7, &[])),
        &OtpPassOutcome::UpToDate,
    );
    assert_eq!(phone.vault.snapshot().version, before);

    // One changed, one new, one that cannot be opened, and a vault that is gone.
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME]));
    assert_eq!(phone.names(), [("webshop".to_owned(), "anna".to_owned())]);
    let closed =
        json!({ "id": id(10).to_string(), "revision": 7, "deleted": false, "ciphertext": BASE64.encode([3u8; 60]) });
    let rows = [
        row(HOME, 10, &login("Webshop", "bob", Some(KEY))),
        row(HOME, 13, &login("Bank", "anna", Some(KEY))),
        closed,
    ];
    ends(
        sends(&run, &items_path(HOME, 5), items(8, &rows)),
        &OtpPassOutcome::UpToDate,
    );
    let bank = ("Bank".to_owned(), "anna".to_owned());
    assert_eq!(phone.names(), [bank.clone(), ("Webshop".to_owned(), "bob".to_owned())]);

    // One deleted.
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME]));
    ends(
        sends(&run, &items_path(HOME, 8), items(9, &[deleted(10)])),
        &OtpPassOutcome::UpToDate,
    );
    assert_eq!(phone.names(), [bank]);

    // The vault went between the list and its items.
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME]));
    ends(
        sends(&run, &items_path(HOME, 9), answer(404, &json!({}))),
        &OtpPassOutcome::UpToDate,
    );
    assert!(phone.names().is_empty());
}

#[test]
fn a_server_that_went_back_is_read_from_the_start() {
    let phone = Phone::new();
    first_run(&phone);
    let run = phone.run();
    sends(&run, list_path(), vaults(&[HOME, WORK]));
    sends(&run, &items_path(HOME, 5), items(2, &[]));
    let rows = [row(HOME, 14, &login("Before", "anna", Some(KEY)))];
    sends(&run, &items_path(HOME, 0), items(2, &rows));
    ends(
        sends(&run, &items_path(WORK, 7), items(7, &[])),
        &OtpPassOutcome::UpToDate,
    );
    assert_eq!(
        phone.names(),
        [
            ("Before".to_owned(), "anna".to_owned()),
            ("Mail".to_owned(), "anna@example.com".to_owned())
        ]
    );
}

#[test]
fn trouble_takes_nothing_away() {
    let phone = Phone::new();
    first_run(&phone);
    let broken = Answer {
        body_json: "<html>".to_owned(),
        ..vaults(&[])
    };
    for (bad, outcome) in [
        (answer(401, &json!({})), OtpPassOutcome::SignedOut),
        (answer(503, &json!({})), trouble("server")),
        (answer(403, &json!({})), trouble("refused")),
        (broken, trouble("answer")),
    ] {
        let run = phone.run();
        ends(sends(&run, list_path(), bad), &outcome);
        assert_eq!(phone.names(), first_names());
    }

    // The key of one vault does not open; the other one is still read.
    let run = phone.run();
    let mut list: Value = serde_json::from_str(&vaults(&[HOME, WORK]).body_json).unwrap();
    list["vaults"][0]["wrapped_key"] = json!(BASE64.encode([1u8; 61]));
    sends(&run, list_path(), answer(200, &list));
    ends(sends(&run, &items_path(WORK, 7), items(7, &[])), &trouble("key"));
    assert_eq!(phone.names(), first_names());
}

#[test]
fn what_is_forgotten_stays_away() {
    for erase in [false, true] {
        let phone = Phone::new();
        first_run(&phone);
        let run = phone.run();
        sends(&run, list_path(), vaults(&[HOME, WORK]));
        if erase {
            phone.vault.erase_all().unwrap();
        } else {
            phone.vault.forget_pass().unwrap();
        }
        let rows = [row(HOME, 10, &login("webshop", "anna", Some(KEY)))];
        ends(sends(&run, &items_path(HOME, 5), items(6, &rows)), &trouble("replaced"));
        assert_eq!(phone.vault.snapshot().pass_user_id, None);
        assert!(phone.names().is_empty() && !phone.content().contains("webshop"));
        // A new run begins at the start.
        first_run(&phone);
        assert_eq!(phone.names(), first_names());
    }
}

#[test]
fn another_account_begins_with_nothing() {
    let phone = Phone::new();
    first_run(&phone);
    let old = phone.run();
    let new = phone.run_of("bob");
    assert!(phone.names().is_empty());
    ends(sends(&old, list_path(), vaults(&[HOME])), &trouble("replaced"));
    ends(sends(&new, list_path(), vaults(&[])), &OtpPassOutcome::UpToDate);
    assert_eq!(phone.vault.snapshot().pass_user_id.as_deref(), Some("bob"));
}

#[test]
fn they_are_never_among_the_own_codes() {
    let phone = Phone::new();
    let vault = &phone.vault;
    let own = OtpNewCode::from_key("MFRGGZDFMZTWQ2LK", OtpOptions::default()).unwrap();
    let details = OtpDetails {
        service: "Own".to_owned(),
        ..OtpDetails::default()
    };
    vault.add(&own, &details, false).unwrap();
    vault.sync_on(ANNA).unwrap();
    let waiting = vault.sync_state().waiting;
    first_run(&phone);

    assert_eq!(vault.sync_state().waiting, waiting);
    assert_eq!(vault.look(|data| data.record_count()).unwrap(), 1);
    assert_eq!(vault.account_risk(None), OtpAccountRisk::None);
    let file = vault.make_backup("a long enough password 48213").unwrap();
    let import = read_file("codes", &file, Some("a long enough password 48213")).unwrap();
    let names: Vec<_> = import.rows(vault).into_iter().map(|row| row.service).collect();
    assert_eq!(names, ["Own"]);

    let id = vault.snapshot().from_pass[0].id.clone();
    let ids = [id.clone()];
    assert_eq!(vault.setup_key(&id).unwrap_err(), OtpError::NotFound);
    assert_eq!(vault.next_counter_code(&id).unwrap_err(), OtpError::NotFound);
    assert_eq!(vault.edit(&id, &details).unwrap_err(), OtpError::NotFound);
    assert_eq!(vault.set_favorite(&id, true).unwrap_err(), OtpError::NotFound);
    assert_eq!(vault.move_to_trash(&ids).unwrap_err(), OtpError::NotFound);
    assert_eq!(vault.set_group(&ids, None).unwrap_err(), OtpError::NotFound);
    assert_eq!(phone.names(), first_names());
}
