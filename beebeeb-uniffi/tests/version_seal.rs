//! Key-based version seals for mobile (client-version-commitment 26).

use beebeeb_core::chunk_stream::{ChunkDecryptor, ExpectedChunkFormat, VersionCommitment};
use beebeeb_core::kdf::FileKey;
use beebeeb_uniffi::{ChunkEncryptorHandle, FileKeyHandle};

const KEY: [u8; 32] = [0x5a; 32];
const ID: &str = "77777777-7777-4777-8777-777777777777";
const CHUNK: u64 = 64 * 1024;

fn handle() -> std::sync::Arc<FileKeyHandle> {
    FileKeyHandle::from_key_bytes(KEY.to_vec()).unwrap()
}

/// Write `data` with the key-based encryptor; returns the frames and the sealed next-version name.
fn write_file(h: &FileKeyHandle, data: &[u8], current: Option<String>, counter: u64) -> (Vec<Vec<u8>>, String) {
    let enc = ChunkEncryptorHandle::for_push_with_file_key(h, ID.into(), data.len() as u64, CHUNK).unwrap();
    let mut frames = Vec::new();
    for piece in data.chunks(CHUNK as usize) {
        frames.push(enc.push_chunk(piece.to_vec()).unwrap().data);
    }
    let vc = enc.version_commitment(counter.checked_sub(1)).unwrap();
    let name = h
        .encrypt_name_for_next_version("f.bin".into(), None, current, vc.version_id, vc.version_counter, None)
        .unwrap();
    (frames, name)
}

#[test]
fn key_written_file_opens_with_core_reader_and_reports_the_counter() {
    let h = handle();
    let data: Vec<u8> = (0..(CHUNK as usize * 2 + 100)).map(|i| (i % 251) as u8).collect();
    let (frames, name) = write_file(&h, &data, None, 1);
    let meta = h.decrypt_file_metadata(name).unwrap();
    assert_eq!(meta.chunk_format, 2);
    assert_eq!(meta.version_counter, Some(1));

    let commitment = VersionCommitment::new(
        meta.version_id.unwrap().try_into().unwrap(),
        meta.version_counter.unwrap(),
    )
    .unwrap();
    let mut dec = ChunkDecryptor::for_version_with_file_key(
        FileKey::from_bytes(KEY),
        ID,
        ExpectedChunkFormat::V2,
        Some(commitment),
    );
    let mut out = Vec::new();
    for f in &frames {
        out.extend(dec.push_frame(f).unwrap().data);
    }
    assert_eq!(out, data);
}

#[test]
fn carry_keeps_id_and_counter_and_legacy_stays_plain() {
    let h = handle();
    let (_, name) = write_file(&h, b"hello", None, 1);
    let before = h.decrypt_file_metadata(name.clone()).unwrap();
    let renamed = h.encrypt_name_carrying_version("new.bin".into(), None, name).unwrap();
    let after = h.decrypt_file_metadata(renamed).unwrap();
    assert_eq!(after.name, "new.bin");
    assert_eq!(after.version_id, before.version_id);
    assert_eq!(after.version_counter, before.version_counter);
    assert_eq!(after.chunk_format, 2);

    let legacy = h.encrypt_name_for("old".into(), None, 0).unwrap();
    let plain = h.encrypt_name_carrying_version("x".into(), None, legacy).unwrap();
    let m = h.decrypt_file_metadata(plain).unwrap();
    assert_eq!((m.name.as_str(), m.chunk_format, m.version_counter), ("x", 0, None));
}

#[test]
fn next_version_accepts_current_plus_one_and_one_for_new_and_refuses_the_rest() {
    let h = handle();
    let id = vec![9u8; 12];
    let n1 = h
        .encrypt_name_for_next_version("a".into(), None, None, id.clone(), 1, None)
        .unwrap();
    for bad in [0u64, 2, 3] {
        assert!(
            h.encrypt_name_for_next_version("a".into(), None, None, id.clone(), bad, None)
                .is_err()
        );
    }
    for bad in [0u64, 1, 3, 7] {
        assert!(
            h.encrypt_name_for_next_version("a".into(), None, Some(n1.clone()), id.clone(), bad, None)
                .is_err()
        );
    }
    let n2 = h
        .encrypt_name_for_next_version("a".into(), None, Some(n1), id.clone(), 2, None)
        .unwrap();
    assert_eq!(h.decrypt_file_metadata(n2).unwrap().version_counter, Some(2));
    // a legacy current name has no commitment: next is 1
    let legacy = h.encrypt_name_for("old".into(), None, 0).unwrap();
    assert!(
        h.encrypt_name_for_next_version("a".into(), None, Some(legacy.clone()), id.clone(), 2, None)
            .is_err()
    );
    assert!(
        h.encrypt_name_for_next_version("a".into(), None, Some(legacy), id, 1, None)
            .is_ok()
    );
}

#[test]
fn unreadable_current_name_is_an_error_for_both_seals() {
    let h = handle();
    let other = FileKeyHandle::from_key_bytes(vec![0x11; 32]).unwrap();
    let foreign = other
        .encrypt_name_for_next_version("a".into(), None, None, vec![9; 12], 1, None)
        .unwrap();
    assert!(
        h.encrypt_name_carrying_version("b".into(), None, foreign.clone())
            .is_err()
    );
    assert!(
        h.encrypt_name_for_next_version("b".into(), None, Some(foreign), vec![9; 12], 2, None)
            .is_err()
    );
}

#[test]
fn ocr_extras_are_sealed_with_the_name_and_bad_extras_are_refused() {
    let h = handle();
    let id = vec![9u8; 12];
    let extras = r#"{"note":"Invoice 42","ai_summary":"An invoice","ai_doc_type":"invoice","ai":true}"#;
    let sealed = h
        .encrypt_name_for_next_version(
            "scan.pdf".into(),
            Some("application/pdf".into()),
            None,
            id.clone(),
            1,
            Some(extras.into()),
        )
        .unwrap();
    // The envelope still opens as a versioned v2 name.
    let meta = h.decrypt_file_metadata(sealed.clone()).unwrap();
    assert_eq!((meta.name.as_str(), meta.version_counter), ("scan.pdf", Some(1)));
    // The OCR text is inside the sealed envelope, not in the clear.
    assert!(!sealed.contains("Invoice"));
    let plain = h
        .encrypt_name_for_next_version("scan.pdf".into(), None, None, id.clone(), 1, None)
        .unwrap();
    assert!(sealed.len() > plain.len());
    for bad in [
        "[1]",
        "\"s\"",
        "not json",
        r#"{"name":"evil"}"#,
        r#"{"version_counter":9}"#,
    ] {
        assert!(
            h.encrypt_name_for_next_version("a".into(), None, None, id.clone(), 1, Some(bad.into()))
                .is_err(),
            "{bad}"
        );
    }
    // empty extras = a plain seal
    assert!(
        h.encrypt_name_for_next_version("a".into(), None, None, id, 1, Some("{}".into()))
            .is_ok()
    );
}
