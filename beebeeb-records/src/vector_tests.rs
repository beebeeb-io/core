//! `seal` against `test-vectors/records_v1.json`, written by `test-vectors/tools/make_records_vectors.py`: another
//! implementation of the same text, so a change of the bytes in either of the two is noticed here.

use beebeeb_core::kdf::MasterKey;
use beebeeb_core::product_keys::derive_records_key;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::seal::{Edit, MAX_BODY_BYTES, OpenError, Product, RecordsKey, open, seal_with_nonce};

const VECTORS_JSON: &str = include_str!("../../test-vectors/records_v1.json");

#[derive(Deserialize)]
struct Vectors {
    format: String,
    master_key: String,
    max_body_len: usize,
    keys: Vec<Key>,
    records: Vec<Record>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
struct Key {
    product: String,
    key: String,
}

#[derive(Deserialize)]
struct Record {
    name: String,
    product: String,
    id: String,
    counter: String,
    device: String,
    /// The version ids below it, the nearest first.
    below: Vec<String>,
    /// Its own version id: random in real life.
    version: String,
    nonce: String,
    envelope_len: usize,
    envelope_sha256: String,
    body: Option<String>,
    body_pattern_len: Option<usize>,
    envelope: Option<String>,
}

#[derive(Deserialize)]
struct Refused {
    name: String,
    product: String,
    id: String,
    envelope: String,
    says: String,
}

fn vectors() -> Vectors {
    let vectors: Vectors = serde_json::from_str(VECTORS_JSON).unwrap();
    assert_eq!(vectors.format, "beebeeb/records/v1");
    vectors
}

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn uuid(hex: &str) -> Uuid {
    Uuid::from_slice(&bytes(hex)).unwrap()
}

fn master(vectors: &Vectors) -> MasterKey {
    MasterKey::from_bytes(bytes(&vectors.master_key).try_into().unwrap())
}

fn key(vectors: &Vectors, product: &str) -> RecordsKey {
    RecordsKey::derive(&master(vectors), &Product::new(product).unwrap()).unwrap()
}

#[test]
fn the_keys_are_the_same() {
    let vectors = vectors();
    for row in &vectors.keys {
        let derived = derive_records_key(&master(&vectors), &row.product).unwrap();
        assert_eq!(hex(derived.as_bytes()), row.key, "{}", row.product);
    }
}

#[test]
fn every_record_seals_to_the_same_bytes_and_opens() {
    let vectors = vectors();
    assert_eq!(vectors.max_body_len, MAX_BODY_BYTES);
    assert!(!vectors.records.is_empty());
    for row in &vectors.records {
        let body = match (&row.body, row.body_pattern_len) {
            (Some(body), None) => bytes(body),
            (None, Some(length)) => (0..length).map(|i| ((i * 7 + 3) % 251) as u8).collect(),
            _ => panic!("{}: one body", row.name),
        };
        let edit = Edit {
            counter: row.counter.parse().unwrap(),
            device: uuid(&row.device),
            version: bytes(&row.version).try_into().unwrap(),
            below: row.below.iter().map(|id| bytes(id).try_into().unwrap()).collect(),
            body: Zeroizing::new(body),
        };
        let key = key(&vectors, &row.product);
        let nonce: [u8; 24] = bytes(&row.nonce).try_into().unwrap();
        let sealed = seal_with_nonce(&key, uuid(&row.id), &edit, &nonce).unwrap();
        assert_eq!(sealed.len(), row.envelope_len, "{}", row.name);
        if let Some(envelope) = &row.envelope {
            assert_eq!(&hex(&sealed), envelope, "{}", row.name);
        }
        assert_eq!(hex(&Sha256::digest(&sealed)), row.envelope_sha256, "{}", row.name);
        assert!(open(&key, uuid(&row.id), &sealed) == Ok(edit), "{}", row.name);
    }
}

#[test]
fn what_has_to_be_refused_is_refused() {
    let vectors = vectors();
    assert!(!vectors.refused.is_empty());
    for row in &vectors.refused {
        let says = match row.says.as_str() {
            "unreadable" => OpenError::Unreadable,
            "newer" => OpenError::Newer,
            other => panic!("{other}"),
        };
        let opened = open(&key(&vectors, &row.product), uuid(&row.id), &bytes(&row.envelope));
        assert!(opened == Err(says), "{}", row.name);
    }
}
