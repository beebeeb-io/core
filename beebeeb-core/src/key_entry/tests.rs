use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use uuid::Uuid;

use super::*;
use crate::product_keys::{Product, ProductKey, derive_product_key};

/// Entries written by Pass's own code; the throwaway words open no account.
const VECTORS: &str = include_str!("../../../test-vectors/key_entry_v1.json");

struct Fixture {
    doc: Value,
    words: String,
    master: MasterKey,
    root: ProductKey,
    ids: FixedIds,
    vault: Uuid,
    key: VaultKey,
}

fn text(v: &Value) -> &str {
    v.as_str().expect("string")
}

fn bytes(v: &Value) -> Vec<u8> {
    B64.decode(text(v)).unwrap()
}

fn fixture() -> Fixture {
    let doc: Value = serde_json::from_str(VECTORS).unwrap();
    let words = text(&doc["words"]).to_string();
    let master = recover_from_phrase(&words).unwrap();
    let root = derive_product_key(&master, Product::Pass).unwrap();
    let ids = FixedIds::derive(&root);
    let vault = text(&doc["vault_id"]).parse().unwrap();
    let key = unwrap_vault_key(&root, &vault, &bytes(&doc["wrapped_vault_key_b64"])).unwrap();
    Fixture {
        doc,
        words,
        master,
        root,
        ids,
        vault,
        key,
    }
}

fn vector(f: &Fixture, name: &str) -> KeyEntry {
    let e = f.doc["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap();
    let id = text(&e["item_id"]).parse().unwrap();
    open_item(&f.key, &f.vault, &id, &bytes(&e["envelope_b64"])).unwrap().0
}

fn json_of(e: &KeyEntry) -> Value {
    serde_json::from_slice(&e.to_json().unwrap()).unwrap()
}

fn account() -> KeyEntryUpdate<'static> {
    KeyEntryUpdate {
        email: Some("vectors@beebeeb.io"),
        api_base: Some("http://localhost:3001"),
        user_id: Some("00000000-0000-4000-8000-000000000001"),
        ..Default::default()
    }
}

#[test]
fn every_entry_of_pass_opens_and_is_written_back_unchanged() {
    let f = fixture();
    assert_eq!(
        *f.master.to_bytes(),
        *hex::decode(text(&f.doc["master_key_hex"])).unwrap()
    );
    let meta = open_vault_meta(&f.key, &f.vault, &bytes(&f.doc["vault_meta_envelope_b64"])).unwrap();
    assert_eq!(serde_json::to_string(&meta).unwrap(), text(&f.doc["vault_meta_json"]));
    let sealed = seal_vault_meta(&f.key, &f.vault, &meta).unwrap();
    assert!(open_vault_meta(&f.key, &f.vault, &sealed).unwrap() == meta);

    let entries = f.doc["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    for e in entries {
        let id = text(&e["item_id"]).parse().unwrap();
        let (entry, item_key) = open_item(&f.key, &f.vault, &id, &bytes(&e["envelope_b64"])).unwrap();
        assert_eq!(item_key.is_some(), e["envelope_version"] == 2, "{}", e["name"]);
        assert!(entry.is_key_entry());
        assert_eq!(
            &**entry.to_json().unwrap(),
            text(&e["item_json"]).as_bytes(),
            "{}",
            e["name"]
        );
        let item_key = item_key.unwrap_or_else(ItemKey::generate);
        let sealed = seal_item(&f.key, &item_key, &f.vault, &id, &entry).unwrap();
        let (again, kept) = open_item(&f.key, &f.vault, &id, &sealed).unwrap();
        assert!(again == entry);
        assert_eq!(kept.unwrap().as_bytes(), item_key.as_bytes());
    }
    assert!(!vector(&f, "without_words").has_words());
    assert_eq!(
        vector(&f, "with_password").field(FIELD_PASSWORD),
        Some("throwaway vector password")
    );
    assert_eq!(vector(&f, "full").proven_words(&f.master).unwrap().as_str(), f.words);
}

#[test]
fn a_new_entry_has_pass_shape() {
    let f = fixture();
    let words = f.words.clone();
    let new = KeyEntry::new(
        &KeyEntryUpdate {
            words: Some(&words),
            ..account()
        },
        &f.ids,
        1_766_400_000_000,
    );
    let mut mine = json_of(&new);
    let mut pass = json_of(&vector(&f, "full"));
    for v in [&mut mine, &mut pass] {
        for field in v["fields"].as_array_mut().unwrap() {
            field["id"] = Value::Null;
        }
    }
    assert_eq!(mine, pass);
    for field in new.fields() {
        assert_eq!(field.id, f.ids.field_id(&field.name).to_string());
    }
}

#[test]
fn an_update_keeps_ids_and_leaves_none_alone() {
    let f = fixture();
    let mut entry = vector(&f, "without_words");
    let before: Vec<String> = entry.fields().iter().map(|x| x.id.clone()).collect();
    let updated = entry.updated_ms();
    assert!(!entry.apply(&KeyEntryUpdate::default(), &f.ids, updated + 5));
    assert!(!entry.apply(&account(), &f.ids, updated + 5));
    assert_eq!(entry.updated_ms(), updated);

    let messy = format!("  {}\n", f.words.to_uppercase());
    assert!(entry.apply(
        &KeyEntryUpdate {
            words: Some(&messy),
            password: Some(""),
            ..Default::default()
        },
        &f.ids,
        updated + 9,
    ));
    assert_eq!(entry.updated_ms(), updated + 9);
    assert_eq!(entry.field(FIELD_WORDS), Some(f.words.as_str()));
    assert_eq!(entry.field(FIELD_PASSWORD), None);
    assert_eq!(entry.fields()[0].name, FIELD_WORDS);
    assert_eq!(entry.fields()[0].id, f.ids.field_id(FIELD_WORDS).to_string());
    let after: Vec<String> = entry.fields()[1..].iter().map(|x| x.id.clone()).collect();
    assert_eq!(before, after);
}

#[test]
fn wrong_words_are_refused() {
    let f = fixture();
    let (other, _) = crate::recovery::generate_recovery_phrase().unwrap();
    assert_eq!(prove_words(&f.master, &f.words), Ok(()));
    assert_eq!(prove_words(&f.master, &f.words.to_uppercase()), Ok(()));
    for wrong in [
        other.as_str(),
        "",
        "one two three",
        "not twelve real words at all here no no no no no",
    ] {
        assert_eq!(prove_words(&f.master, wrong), Err(KeyEntryError::WordsDoNotMatch));
    }
}

#[test]
fn a_changed_vault_or_item_id_does_not_open() {
    let f = fixture();
    let other = Uuid::from_u128(7);
    for e in f.doc["entries"].as_array().unwrap() {
        let id: Uuid = text(&e["item_id"]).parse().unwrap();
        let env = bytes(&e["envelope_b64"]);
        assert_eq!(open_item(&f.key, &other, &id, &env).err(), Some(KeyEntryError::Open));
        assert_eq!(
            open_item(&f.key, &f.vault, &other, &env).err(),
            Some(KeyEntryError::Open)
        );
        assert_eq!(
            open_item(&VaultKey::generate(), &f.vault, &id, &env).err(),
            Some(KeyEntryError::Open)
        );
        assert!(open_item(&f.key, &f.vault, &id, &env[..20]).is_err());
        let mut unknown = env.clone();
        unknown[0] = 9;
        assert_eq!(
            open_item(&f.key, &f.vault, &id, &unknown).err(),
            Some(KeyEntryError::Format)
        );
    }
    let meta = bytes(&f.doc["vault_meta_envelope_b64"]);
    assert!(open_vault_meta(&f.key, &other, &meta).is_err());
    let wrapped = bytes(&f.doc["wrapped_vault_key_b64"]);
    assert!(unwrap_vault_key(&f.root, &other, &wrapped).is_err());
    let fresh = wrap_vault_key(&f.root, &f.vault, &f.key).unwrap();
    assert_eq!(
        unwrap_vault_key(&f.root, &f.vault, &fresh).unwrap().as_bytes(),
        f.key.as_bytes()
    );

    let mut big = vector(&f, "full");
    big.notes = "x".repeat(MAX_CIPHERTEXT);
    let sealed = seal_item(&f.key, &ItemKey::generate(), &f.vault, &other, &big);
    assert_eq!(sealed.err(), Some(KeyEntryError::TooLarge));
}

/// Known answers, computed outside Rust by scripts/check-test-vectors.sh. Pass runs the same ones.
#[test]
fn two_clients_derive_the_same_ids() {
    let f = fixture();
    let second = FixedIds::derive(&derive_product_key(&recover_from_phrase(&f.words).unwrap(), Product::Pass).unwrap());
    let want = &f.doc["fixed_ids"];
    for ids in [&f.ids, &second] {
        assert_eq!(ids.vault_id().to_string(), text(&want["vault_id"]));
        assert_eq!(ids.item_id().to_string(), text(&want["item_id"]));
        let fields = want["field_ids"].as_object().unwrap();
        assert_eq!(fields.len(), 6);
        for (name, id) in fields {
            assert_eq!(ids.field_id(name).to_string(), text(id), "{name}");
        }
    }
    for id in [f.ids.vault_id(), f.ids.item_id(), f.ids.field_id(FIELD_WORDS)] {
        assert_eq!(id.get_version_num(), 8);
        assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
    }
    let other = FixedIds::derive(&derive_product_key(&MasterKey::from_bytes([8; 32]), Product::Pass).unwrap());
    assert_ne!(other.item_id(), f.ids.item_id());
    assert_ne!(f.ids.vault_id(), f.ids.item_id());
}

/// Every string a person or a client put into an entry, except ids and the structural keys.
fn values(v: &Value, key: &str, out: &mut Vec<String>) {
    match v {
        Value::String(s) if !s.is_empty() && !matches!(key, "id" | "type" | "name" | "kind") => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| values(x, key, out)),
        Value::Object(m) => m.iter().for_each(|(k, x)| values(x, k, out)),
        _ => {}
    }
}

fn entry_from(mut base: Value, edit: impl FnOnce(&mut Value)) -> KeyEntry {
    edit(&mut base);
    KeyEntry::from_json(&serde_json::to_vec(&base).unwrap()).unwrap()
}

fn two_that_differ(f: &Fixture) -> (KeyEntry, KeyEntry) {
    let base = json_of(&vector(f, "full"));
    let winner = entry_from(base.clone(), |v| {
        v["notes"] = json!("mine");
        v["totp"] = json!("totp-mine");
        v["urls"] = json!(["https://mine.example"]);
    });
    let loser = entry_from(json_of(&vector(f, "unknown_fields")), |v| {
        v["fields"][1]["value"] = json!("other@beebeeb.io");
        v["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "p", "name": "Password", "kind": "hidden", "value": "their password"}));
        v["notes"] = json!("theirs");
        v["urls"] = json!(["https://theirs.example"]);
        v["expires"] = json!("2030-01");
        v["title"] = json!("Renamed");
        v["sections"][0]["fields"][0]["value"] = json!("9999");
    });
    (winner, loser)
}

#[test]
fn fold_loses_no_value_and_reports_two_different_ones() {
    let f = fixture();
    let (mut winner, loser) = two_that_differ(&f);
    let candidate = [Candidate {
        vault: f.vault,
        id: Uuid::from_u128(2),
        entry: &loser,
    }];
    let report = fold(&mut winner, &candidate, &f.ids, 5);
    assert!(report.changed);
    assert!(report.keep.is_empty(), "{report:?}");
    for name in [FIELD_EMAIL, "Notes"] {
        assert!(report.conflicts.iter().any(|c| c == name), "{name}");
    }
    let mut kept = Vec::new();
    values(&json_of(&winner), "", &mut kept);
    let mut theirs = Vec::new();
    values(&json_of(&loser), "", &mut theirs);
    theirs.retain(|v| *v != loser.created_ms().to_string());
    for value in theirs {
        assert!(kept.iter().any(|k| k.contains(&value)), "lost: {value}");
    }
    assert_eq!(winner.field(FIELD_EMAIL), Some("vectors@beebeeb.io"));
    assert_eq!(winner.field("Email (2)"), Some("other@beebeeb.io"));
    assert_eq!(winner.field(FIELD_PASSWORD), Some("their password"));
    assert_eq!(winner.fields()[2].id, f.ids.field_id(FIELD_PASSWORD).to_string());
    let mut ids: Vec<&str> = winner.fields().iter().map(|x| x.id.as_str()).collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n, "field ids are unique");

    let mut section = two_that_differ(&f).1;
    section.sections[0].fields[0].value = "1111".into();
    fold(
        &mut section,
        &[Candidate {
            vault: f.vault,
            id: Uuid::from_u128(3),
            entry: &loser,
        }],
        &f.ids,
        5,
    );
    let in_section = &section.sections[0].fields;
    assert_eq!(in_section.len(), 2);
    assert_ne!(in_section[0].id, in_section[1].id);

    let again = fold(&mut winner, &candidate, &f.ids, 9);
    assert!(!again.changed && again.conflicts.is_empty(), "{again:?}");
    assert_eq!(winner.updated_ms(), 5);
}

#[test]
fn fold_is_the_same_in_any_order_and_keeps_what_cannot_move() {
    let f = fixture();
    let (_, loser) = two_that_differ(&f);
    let attached = entry_from(json_of(&vector(&f, "full")), |v| {
        v["attachments"] =
            json!([{"id": "a", "name": "scan", "mime": "text/plain", "size": 1, "chunks": 1, "key": "k"}]);
    });
    let note = entry_from(
        json!({"type": "note", "title": "n", "created": 1, "updated": 1}),
        |_| {},
    );
    let c = |n, entry| Candidate {
        vault: f.vault,
        id: Uuid::from_u128(n),
        entry,
    };
    let mut results = Vec::new();
    for order in [
        [c(2, &loser), c(3, &attached), c(4, &note)],
        [c(4, &note), c(3, &attached), c(2, &loser)],
    ] {
        let mut winner = vector(&f, "without_words");
        let report = fold(&mut winner, &order, &f.ids, 5);
        assert_eq!(report.keep.len(), 2);
        assert!(report.keep.contains(&(f.vault, Uuid::from_u128(3))));
        assert!(winner.has_words());
        results.push(json_of(&winner));
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn fold_keeps_the_oldest_creation_time_once() {
    let f = fixture();
    let oldest = vector(&f, "full");
    let newer = vector(&f, "with_password");
    assert!(oldest.created_ms() < newer.created_ms());
    for (into, from) in [("with_password", &oldest), ("full", &newer)] {
        let mut winner = vector(&f, into);
        let candidate = [Candidate {
            vault: f.vault,
            id: Uuid::from_u128(2),
            entry: from,
        }];
        let report = fold(&mut winner, &candidate, &f.ids, 5);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert_eq!(winner.created_ms(), oldest.created_ms());
        assert_eq!(json_of(&winner)["created"], json!(oldest.created_ms()));
        let created = winner.fields().iter().filter(|x| x.name.starts_with(FIELD_CREATED));
        assert_eq!(created.count(), 1);
        assert!(!fold(&mut winner, &candidate, &f.ids, 9).changed);
    }
}

#[test]
fn a_fold_beside_wrong_words_still_finds_the_right_ones() {
    let f = fixture();
    let (other, _) = crate::recovery::generate_recovery_phrase().unwrap();
    let mut winner = vector(&f, "without_words");
    winner.apply(
        &KeyEntryUpdate {
            words: Some(&other),
            ..Default::default()
        },
        &f.ids,
        1,
    );
    let right = vector(&f, "full");
    let report = fold(
        &mut winner,
        &[Candidate {
            vault: f.vault,
            id: Uuid::from_u128(2),
            entry: &right,
        }],
        &f.ids,
        2,
    );
    assert!(report.conflicts.iter().any(|c| c == FIELD_WORDS));
    assert_eq!(winner.proven_words(&f.master).unwrap().as_str(), f.words);
}

#[test]
fn pick_follows_pass_then_the_lowest_ids() {
    let f = fixture();
    let full = vector(&f, "full");
    let no_words = vector(&f, "without_words"); // newer than "full", but without words
    let newer = vector(&f, "with_password");
    let note = entry_from(
        json!({"type": "note", "title": "n", "created": 1, "updated": 1}),
        |_| {},
    );
    let c = |v, n, entry| Candidate {
        vault: Uuid::from_u128(v),
        id: Uuid::from_u128(n),
        entry,
    };
    assert_eq!(pick(&[c(1, 1, &no_words), c(1, 2, &full)]), Some(1));
    assert_eq!(pick(&[c(1, 1, &newer), c(1, 2, &full)]), Some(0));
    assert_eq!(pick(&[c(2, 1, &full), c(1, 9, &full), c(1, 3, &full)]), Some(2));
    assert_eq!(pick(&[c(1, 1, &note)]), None);
}

#[test]
fn unknown_keys_survive_at_every_level_and_debug_shows_nothing() {
    let f = fixture();
    let entry = entry_from(json_of(&vector(&f, "unknown_fields")), |v| {
        v["fields"][0]["future"] = json!({"x": 1});
        v["fields"][0]["kind"] = json!("future_kind");
        v["sections"][0]["future"] = json!("s");
        v["sections"][0]["fields"][0]["future"] = json!("sf");
    });
    let json = json_of(&entry);
    assert_eq!(json["fields"][0]["future"], json!({"x": 1}));
    assert_eq!(json["fields"][0]["kind"], "future_kind");
    assert_eq!(json["sections"][0]["future"], "s");
    assert_eq!(json["sections"][0]["fields"][0]["future"], "sf");
    assert_eq!(json["zz_future_key"]["a"], "kept");

    let shown = format!(
        "{entry:?} {:?} {:?} {:?} {:?}",
        entry.fields(),
        KeyEntryUpdate {
            words: Some(&f.words),
            ..Default::default()
        },
        f.ids,
        f.key
    );
    assert!(
        !shown.contains(f.words.split(' ').next().unwrap()) && !shown.contains("vectors@"),
        "{shown}"
    );
    assert_eq!(
        KeyEntry::from_json(b"{\"type\": \"secret words\"}").err(),
        Some(KeyEntryError::Format)
    );
}

/// Writes what core sealed, for Pass's code to open: run with `--ignored` and `BB_KEY_ENTRY_OUT=<file>`.
#[test]
#[ignore = "writes a file for the cross-check against Pass"]
fn write_entries_for_pass() {
    let f = fixture();
    let path = std::env::var("BB_KEY_ENTRY_OUT").expect("BB_KEY_ENTRY_OUT");
    let vault = f.ids.vault_id();
    let key = VaultKey::generate();
    let meta = open_vault_meta(&f.key, &f.vault, &bytes(&f.doc["vault_meta_envelope_b64"])).unwrap();
    let new = KeyEntry::new(
        &KeyEntryUpdate {
            words: Some(&f.words),
            ..account()
        },
        &f.ids,
        1_766_400_000_000,
    );
    let mut added = vector(&f, "without_words");
    added.apply(
        &KeyEntryUpdate {
            words: Some(&f.words),
            ..Default::default()
        },
        &f.ids,
        1_766_400_000_100,
    );
    let (mut folded, loser) = two_that_differ(&f);
    fold(
        &mut folded,
        &[Candidate {
            vault: f.vault,
            id: Uuid::from_u128(2),
            entry: &loser,
        }],
        &f.ids,
        1_766_400_000_200,
    );
    let unknown = vector(&f, "unknown_fields");
    let entries: Vec<Value> = [
        ("new", f.ids.item_id(), &new),
        ("words_added", Uuid::from_u128(11), &added),
        ("folded", Uuid::from_u128(12), &folded),
        ("unknown_fields", Uuid::from_u128(13), &unknown),
    ]
    .into_iter()
    .map(|(name, id, entry)| {
        let sealed = seal_item(&key, &ItemKey::generate(), &vault, &id, entry).unwrap();
        json!({
            "name": name,
            "item_id": id,
            "envelope_b64": B64.encode(sealed),
            "item_json": String::from_utf8(entry.to_json().unwrap().to_vec()).unwrap(),
        })
    })
    .collect();
    let doc = json!({
        "words": f.words,
        "vault_id": vault,
        "wrapped_vault_key_b64": B64.encode(wrap_vault_key(&f.root, &vault, &key).unwrap()),
        "vault_meta_envelope_b64": B64.encode(seal_vault_meta(&key, &vault, &meta).unwrap()),
        "entries": entries,
    });
    std::fs::write(path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
}
