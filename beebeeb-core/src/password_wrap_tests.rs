//! [`super`] against `test-vectors/password_wrap.json` (written by
//! `test-vectors/tools/make_password_wrap_vectors.py`, an independent implementation), and the refusals
//! of a wrong password, another account and an edited blob.
//!
//! Every seal and open is a real canonical Argon2id run (256 MiB): the number of runs is kept small.

use super::*;

const VECTORS_JSON: &str = include_str!("../../test-vectors/password_wrap.json");

struct Row {
    password: String,
    account_id: String,
    master: [u8; 32],
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    blob: Vec<u8>,
}

fn rows() -> Vec<Row> {
    let document: serde_json::Value = serde_json::from_str(VECTORS_JSON).unwrap();
    assert_eq!(document["format"], "beebeeb/password-wrap/v1");
    assert_eq!(document["argon2id"]["memory_kib"], 256 * 1024);
    assert_eq!(document["argon2id"]["iterations"], 4);
    assert_eq!(document["argon2id"]["lanes"], 2);
    let hex_of = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
    document["wraps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| Row {
            password: row["password"].as_str().unwrap().to_owned(),
            account_id: row["account_id"].as_str().unwrap().to_owned(),
            master: hex_of(&row["master_key"]).try_into().unwrap(),
            salt: hex_of(&row["salt"]).try_into().unwrap(),
            nonce: hex_of(&row["nonce"]).try_into().unwrap(),
            blob: hex_of(&row["blob"]),
        })
        .collect()
}

const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
const PASSWORD: &str = "correct horse battery staple";

fn master() -> MasterKey {
    MasterKey::from_bytes([0x11; 32])
}

#[test]
fn the_vectors_are_reproduced_and_opened() {
    let rows = rows();
    assert_eq!(rows.len(), 2, "a vector row was added or removed");
    assert_eq!(WRAP_LEN, 93);
    for row in &rows {
        let wrap = wrap_with(
            &MasterKey::from_bytes(row.master),
            &row.password,
            &row.account_id,
            &row.salt,
            &row.nonce,
        )
        .unwrap();
        assert_eq!(wrap.to_bytes(), row.blob);
        let opened = open_master_key(
            &PasswordWrap::from_bytes(&row.blob).unwrap(),
            &row.password,
            &row.account_id,
        )
        .unwrap();
        assert_eq!(*opened.to_bytes(), row.master);
    }
}

#[test]
fn round_trip_with_fresh_salt_and_nonce_and_one_error_for_every_refusal() {
    let wrap = wrap_master_key(&master(), PASSWORD, ACCOUNT).unwrap();
    let again = wrap_master_key(&master(), PASSWORD, ACCOUNT).unwrap();
    assert_ne!(wrap.to_bytes(), again.to_bytes(), "salt and nonce are random");
    assert_eq!(wrap.to_bytes().len(), WRAP_LEN);
    let opened = open_master_key(&wrap, PASSWORD, ACCOUNT).unwrap();
    assert_eq!(*opened.to_bytes(), [0x11; 32]);

    for (password, account) in [
        ("another password", ACCOUNT),
        (PASSWORD, "another-account"),
        (PASSWORD, ""),
    ] {
        assert!(matches!(
            open_master_key(&wrap, password, account),
            Err(CoreError::Decryption)
        ));
    }
    assert!(matches!(
        open_master_key(&wrap, "", ACCOUNT),
        Err(CoreError::Decryption)
    ));
}

#[test]
fn every_edited_header_byte_and_a_sample_of_the_body_is_refused() {
    let row = &rows()[0];
    for at in (0..HEADER_LEN).chain([HEADER_LEN, HEADER_LEN + NONCE_LEN, WRAP_LEN - TAG_LEN, WRAP_LEN - 1]) {
        let mut edited = row.blob.clone();
        edited[at] ^= 0x01;
        let result =
            PasswordWrap::from_bytes(&edited).and_then(|w| open_master_key(&w, &row.password, &row.account_id));
        assert!(matches!(result, Err(CoreError::Decryption)), "byte {at} was accepted");
    }
}

#[test]
fn another_version_or_length_is_refused_before_any_work() {
    let blob = rows()[0].blob.clone();
    for len in [0, 1, HEADER_LEN, WRAP_LEN - 1, WRAP_LEN + 1, 2 * WRAP_LEN] {
        let mut bytes = blob.clone();
        bytes.resize(len, 0);
        assert!(
            matches!(PasswordWrap::from_bytes(&bytes), Err(CoreError::Decryption)),
            "len {len}"
        );
    }
    for version in [0u8, 2, 255] {
        let mut bytes = blob.clone();
        bytes[0] = version;
        assert!(matches!(PasswordWrap::from_bytes(&bytes), Err(CoreError::Decryption)));
    }
}

#[test]
fn nothing_secret_appears_in_debug_output_or_errors() {
    let wrap = wrap_master_key(&master(), PASSWORD, ACCOUNT).unwrap();
    let blob_hex = hex::encode(wrap.to_bytes());
    let blob_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, wrap.to_bytes());
    let mut shown = vec![format!("{wrap:?}"), format!("{:#?}", wrap)];
    shown.push(
        open_master_key(&wrap, "wrong password!", ACCOUNT)
            .err()
            .unwrap()
            .to_string(),
    );
    shown.push(format!(
        "{:?}",
        open_master_key(&wrap, "wrong password!", ACCOUNT).err().unwrap()
    ));
    shown.push(format!("{:?}", wrap_master_key(&master(), "", ACCOUNT).unwrap_err()));
    shown.push(format!("{:?}", wrap_master_key(&master(), PASSWORD, "").unwrap_err()));
    for text in &shown {
        for secret in [
            PASSWORD,
            "wrong password!",
            &blob_hex,
            &blob_b64,
            "17, 17",
            "0x11",
            "1111111111",
        ] {
            assert!(!text.contains(secret), "{text} shows a secret");
        }
    }
    assert_eq!(shown[0], "PasswordWrap { bytes: 93 }");
}
