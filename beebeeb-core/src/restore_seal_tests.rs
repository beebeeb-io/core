use super::seal_restored_name;
use crate::chunk_stream::{ExpectedChunkFormat, VersionCommitment};
use crate::encrypt::{add_name_day, decrypt_name_metadata_with_key, encrypt_name_for, encrypt_name_with_version};
use crate::kdf::{MasterKey, derive_file_key};
use crate::owned_keys::{ItemKind, WriteTarget, resolve_owned_key};

const ID: &str = "66666666-6666-4666-8666-666666666666";

fn mk() -> MasterKey {
    MasterKey::from_bytes(std::array::from_fn(|i| i as u8))
}

fn protected(id_byte: u8, counter: u64) -> String {
    let vc = VersionCommitment::new([id_byte; 12], counter).unwrap();
    encrypt_name_with_version(&mk(), ID, "a.txt", None, ExpectedChunkFormat::V2, vc).unwrap()
}

fn unprotected() -> String {
    let key = derive_file_key(&mk(), ID.as_bytes());
    encrypt_name_for(&key, "a.txt", None, ExpectedChunkFormat::Unrecorded).unwrap()
}

fn target_of(current: &str) -> WriteTarget {
    resolve_owned_key(&mk(), ID, ItemKind::File, None, None, current, None)
        .unwrap()
        .write_target
        .expect("owner row is writable")
}

fn opened(sealed: &str) -> crate::encrypt::NameMetadata {
    decrypt_name_metadata_with_key(&derive_file_key(&mk(), ID.as_bytes()), sealed).unwrap()
}

#[test]
fn restore_takes_the_restored_id_and_one_above_the_highest_counter() {
    let target = target_of(&protected(0xaa, 3));
    let listed = vec![protected(0xbb, 2), protected(0xcc, 5), unprotected()];
    let sealed = seal_restored_name(&target, "renamed.txt", Some("text/plain"), &protected(0xbb, 2), &listed)
        .unwrap()
        .expect("protected history seals a name");
    let meta = opened(&sealed);
    let v = meta.version.expect("sealed name is protected");
    assert_eq!(v.version_id, [0xbb; 12]);
    assert_eq!(v.counter, 6);
    assert_eq!(meta.name, "renamed.txt");
    assert_eq!(meta.mime_type.as_deref(), Some("text/plain"));
    assert_eq!(meta.chunk_format, ExpectedChunkFormat::V2);
}

#[test]
fn current_counter_counts_when_the_listed_versions_are_lower() {
    let target = target_of(&protected(0xaa, 9));
    let sealed = seal_restored_name(&target, "a.txt", None, &protected(0xbb, 1), &[protected(0xbb, 1)])
        .unwrap()
        .unwrap();
    assert_eq!(opened(&sealed).version.unwrap().counter, 10);
}

#[test]
fn restored_protected_over_unprotected_history_starts_above_its_own_counter() {
    let target = target_of(&unprotected());
    let sealed = seal_restored_name(&target, "a.txt", None, &protected(0xbb, 4), &[])
        .unwrap()
        .unwrap();
    let v = opened(&sealed).version.unwrap();
    assert_eq!((v.version_id, v.counter), ([0xbb; 12], 5));
}

#[test]
fn nothing_protected_gives_none() {
    let target = target_of(&unprotected());
    let out = seal_restored_name(&target, "a.txt", None, &unprotected(), &[unprotected()]).unwrap();
    assert!(out.is_none());
}

#[test]
fn unprotected_restore_over_a_protected_current_is_refused() {
    let target = target_of(&protected(0xaa, 3));
    assert!(seal_restored_name(&target, "a.txt", None, &unprotected(), &[]).is_err());
}

#[test]
fn unprotected_restore_beside_a_protected_listed_version_is_refused() {
    let target = target_of(&unprotected());
    assert!(seal_restored_name(&target, "a.txt", None, &unprotected(), &[protected(0xcc, 2)]).is_err());
}

#[test]
fn a_listed_name_that_does_not_open_is_an_error_not_skipped() {
    let target = target_of(&protected(0xaa, 3));
    assert!(
        seal_restored_name(
            &target,
            "a.txt",
            None,
            &protected(0xbb, 2),
            &["{\"bad\":1}".to_string()]
        )
        .is_err()
    );
}

#[test]
fn the_current_day_is_kept_and_the_restored_one_fills_in() {
    const DAY: i64 = 1_750_000_000_000;
    let key = derive_file_key(&mk(), ID.as_bytes());
    let old = add_name_day(&key, &protected(0xbb, 1), DAY).unwrap();
    let current = add_name_day(&key, &protected(0xaa, 2), DAY + 86_400_000).unwrap();
    for (current, day) in [(current, Some(DAY + 86_400_000)), (protected(0xaa, 2), Some(DAY))] {
        let sealed = seal_restored_name(&target_of(&current), "a.txt", None, &old, &[])
            .unwrap()
            .unwrap();
        assert_eq!(opened(&sealed).taken_ms, day);
    }
    let sealed = seal_restored_name(&target_of(&protected(0xaa, 2)), "a.txt", None, &protected(0xbb, 1), &[])
        .unwrap()
        .unwrap();
    assert_eq!(opened(&sealed).taken_ms, None);
}
