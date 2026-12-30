//! The day a photo was taken, in the record beside the name.

use super::*;
use crate::chunk_stream::{ExpectedChunkFormat, VersionCommitment};
use crate::kdf::{MasterKey, derive_file_key};
use crate::owned_keys::{ItemKind, resolve_owned_key};

const ID: &str = "66666666-6666-4666-8666-666666666666";
const DAY: i64 = 1_750_000_000_000;
const DAY_TEXT: &str = "2025-06-15T15:06:40Z";

fn vc(counter: u64) -> VersionCommitment {
    VersionCommitment::new([7; 12], counter).unwrap()
}

fn seal_text(key: &FileKey, text: &str) -> String {
    seal_name_text(key, text, MetadataSeal::Subkey, random_nonce()).unwrap()
}

fn text_of(key: &FileKey, sealed: &str) -> serde_json::Value {
    let text = decrypt_envelope_plaintext_under(&derive_name_key(key), sealed).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn open(key: &FileKey, sealed: &str) -> NameMetadata {
    decrypt_file_metadata_with_key(key, sealed).unwrap()
}

#[test]
fn the_day_is_kept_through_a_rename_and_a_next_version_with_extras() {
    let key = FileKey::from_bytes([0x41; 32]);
    let first = encrypt_name_for_next_version(&key, "a.jpg", None, None, vc(1)).unwrap();
    let first = open(&key, &add_name_day(&key, &first, DAY + 999).unwrap());
    assert_eq!(first.taken_ms, Some(DAY));

    let renamed = encrypt_name_carrying_version(&key, "b.jpg", None, &first).unwrap();
    assert_eq!(text_of(&key, &renamed)[METADATA_TAKEN_AT_FIELD], DAY_TEXT);
    assert_eq!(open(&key, &renamed).version, first.version);

    let extras = serde_json::json!({"note": "n"}).as_object().unwrap().clone();
    let next =
        encrypt_name_for_next_version_with_extras(&key, "b.jpg", None, Some(&first), vc(2), Some(&extras)).unwrap();
    assert_eq!(text_of(&key, &next)["note"], "n");
    assert_eq!(open(&key, &next).taken_ms, Some(DAY));
}

#[test]
fn the_day_is_kept_through_a_target_and_a_restore() {
    let master = MasterKey::from_bytes([0x42; 32]);
    let key = derive_file_key(&master, ID.as_bytes());
    let plain = encrypt_name_for_version(&key, "a.jpg", None, ExpectedChunkFormat::V2, vc(1)).unwrap();
    let dated = add_owner_name_day(&master, ID, &plain, DAY).unwrap();
    let target_of = |name: &str| {
        resolve_owned_key(&master, ID, ItemKind::File, None, None, name, None)
            .unwrap()
            .write_target
            .unwrap()
    };

    let target = target_of(&dated);
    assert_eq!(target.taken_ms(), Some(DAY));
    let renamed = encrypt_name_for_target(&target, "b.jpg", None).unwrap();
    assert_eq!(open(&key, &renamed).taken_ms, Some(DAY));
    let replaced = encrypt_name_for_target_version(&target, "b.jpg", None, vc(2)).unwrap();
    assert_eq!(open(&key, &replaced).taken_ms, Some(DAY));

    let other = add_name_day(&key, &plain, DAY + 86_400_000).unwrap();
    let restored = crate::restore_seal::seal_restored_name(&target, "a.jpg", None, &other, &[])
        .unwrap()
        .unwrap();
    assert_eq!(open(&key, &restored).taken_ms, Some(DAY), "the current day wins");
    let restored = crate::restore_seal::seal_restored_name(&target_of(&plain), "a.jpg", None, &dated, &[])
        .unwrap()
        .unwrap();
    assert_eq!(open(&key, &restored).taken_ms, Some(DAY), "else the restored version's");
}

#[test]
fn a_record_without_a_day_is_what_it_was() {
    assert_eq!(
        name_plaintext("a", None, ExpectedChunkFormat::Unrecorded, None, None, None),
        r#"{"mime_type":null,"name":"a"}"#
    );
    let with = name_plaintext("a", None, ExpectedChunkFormat::V2, Some(vc(1)), None, None);
    assert_eq!(
        with,
        r#"{"chunk_format":2,"mime_type":null,"name":"a","version_counter":1,"version_id":"070707070707070707070707"}"#
    );
}

#[test]
fn a_wrong_day_opens_as_no_day() {
    let key = FileKey::from_bytes([0x43; 32]);
    for wrong in [
        serde_json::json!(DAY),
        serde_json::json!(""),
        serde_json::json!("9999-06-15T15:06:40Z"),
        serde_json::json!("2025-06-15T15:06:40.5Z"),
        serde_json::json!("2025-13-15T15:06:40Z"),
        serde_json::json!(null),
    ] {
        let sealed = seal_text(
            &key,
            &serde_json::json!({"name": "a.jpg", "taken_at": wrong}).to_string(),
        );
        let record = open(&key, &sealed);
        assert_eq!((record.name.as_str(), record.taken_ms), ("a.jpg", None), "{wrong}");
    }
    assert_eq!(taken_text(i64::MAX), None);
    assert_eq!(taken_text(-1).as_deref(), Some("1969-12-31T23:59:59Z"));
}

#[test]
fn add_name_day_keeps_every_other_field_and_a_day_that_is_there() {
    let key = FileKey::from_bytes([0x44; 32]);
    let before = serde_json::json!({
        "name": "a.jpg", "mime_type": "image/jpeg", "chunk_format": 2, "note": "n", "later": {"x": [1, 2]},
    });
    let sealed = add_name_day(&key, &seal_text(&key, &before.to_string()), DAY).unwrap();
    let mut expected = before;
    expected["taken_at"] = DAY_TEXT.into();
    assert_eq!(text_of(&key, &sealed), expected);
    assert_eq!(add_name_day(&key, &sealed, DAY + 86_400_000).unwrap(), sealed);
    assert_eq!(add_name_day(&key, &sealed, i64::MAX).unwrap(), sealed);
}

#[test]
fn add_name_day_makes_a_record_of_a_bare_name() {
    let key = FileKey::from_bytes([0x45; 32]);
    for bare in ["photo.jpg", "2024", "[1]", "null"] {
        let sealed = add_name_day(&key, &seal_text(&key, bare), DAY).unwrap();
        assert_eq!(
            text_of(&key, &sealed),
            serde_json::json!({"name": bare, "mime_type": null, "taken_at": DAY_TEXT})
        );
    }
}

#[test]
fn add_name_day_refuses_what_it_cannot_seal_again() {
    let key = FileKey::from_bytes([0x46; 32]);
    let sealed = seal_text(&key, r#"{"name":"a.jpg"}"#);
    let other = FileKey::from_bytes([0x47; 32]);
    for refused in [
        add_name_day(&key, "a.jpg", DAY),
        add_name_day(&other, &sealed, DAY),
        add_name_day(&key, &sealed, i64::MAX),
        add_owner_name_day(&MasterKey::from_bytes([1; 32]), ID, &sealed, DAY),
    ] {
        assert!(matches!(refused, Err(CoreError::InvalidInput(_))));
    }
}

#[test]
fn an_owner_row_keeps_the_key_that_opened_it() {
    let master = MasterKey::from_bytes([0x48; 32]);
    let binary = derive_file_key(&master, ID.parse::<uuid::Uuid>().unwrap().as_bytes());
    let sealed = add_owner_name_day(&master, ID, &seal_text(&binary, r#"{"name":"a.jpg"}"#), DAY).unwrap();
    assert_eq!(open(&binary, &sealed).taken_ms, Some(DAY));
}
