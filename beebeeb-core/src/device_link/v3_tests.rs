//! The v3 QR and scan seal ([`super::scan`]) against `test-vectors/device_link_v3.json` (written by
//! `test-vectors/tools/make_device_link_v3_vectors.py`, an independent implementation), and the
//! refusals: a wrong scan secret, a swapped key, another name, another handoff id.

use super::scan::seal_scanned_with;
use super::*;
use crate::key_proof::{KeyProofBinding, KeyProofVerifier, answer_challenge};

const VECTORS_JSON: &str = include_str!("../../../test-vectors/device_link_v3.json");

fn document() -> serde_json::Value {
    let document: serde_json::Value = serde_json::from_str(VECTORS_JSON).unwrap();
    assert_eq!(document["format"], "beebeeb/device-link/scan-seal/v3");
    assert_eq!(document["qr_prefix"], QR_V3_PAYLOAD_PREFIX);
    document
}

fn bytes(row: &serde_json::Value, field: &str) -> Vec<u8> {
    hex::decode(row[field].as_str().unwrap()).unwrap()
}

fn array<const N: usize>(row: &serde_json::Value, field: &str) -> [u8; N] {
    bytes(row, field).try_into().unwrap()
}

/// The new device of a vector row, from its fixed private key and scan secret.
fn link_of(row: &serde_json::Value) -> NewDeviceLink {
    NewDeviceLink::from_secrets(
        array(row, "handoff_id"),
        row["device_name"].as_str().unwrap().to_owned(),
        Zeroizing::new(array(row, "device_private")),
        Zeroizing::new(array(row, "scan_secret")),
    )
    .unwrap()
}

fn material(byte: u8) -> AccountKeyMaterial {
    AccountKeyMaterial::from_master_key(MasterKey::from_bytes([byte; 32]))
}

#[test]
fn qr_text_seal_and_open_match_the_independent_vectors() {
    let document = document();
    let seals = document["seals"].as_array().unwrap();
    assert!(seals.len() >= 2);
    for row in seals {
        let name = row["device_name"].as_str().unwrap();
        assert_eq!(canonical_device_name(name).unwrap(), name, "vector names are canonical");
        let link = link_of(row);
        assert_eq!(link.public_key(), &array::<32>(row, "device_public"));
        assert_eq!(fingerprint(link.public_key()), array::<32>(row, "fingerprint"));
        let qr = row["qr_text"].as_str().unwrap();
        assert_eq!(link.qr_payload_v3(), qr);

        let scanned = ScannedLink::parse(qr).unwrap();
        assert_eq!(scanned.handoff_id(), &array::<16>(row, "handoff_id"));
        assert_eq!(scanned.device_name(), name);
        let sealed = seal_scanned_with(
            &scanned,
            link.public_key(),
            name,
            AccountKeyMaterial::from_master_key(MasterKey::from_bytes(array(row, "master_key"))),
            Zeroizing::new(array(row, "approver_private")),
            array(row, "nonce"),
        )
        .unwrap();
        assert_eq!(sealed.approver_public(), &array::<32>(row, "approver_public"));
        assert_eq!(
            sealed.ciphertext(),
            bytes(row, "ciphertext").as_slice(),
            "{}",
            row["name"]
        );

        // The new device opens the vector's own bytes, as relayed.
        let relayed = SealedAccountKeyMaterial::from_parts(
            *link.qr().session_id(),
            *link.public_key(),
            array(row, "approver_public"),
            array(row, "nonce"),
            bytes(row, "ciphertext"),
        )
        .unwrap();
        let opened = link.open_scanned(relayed).unwrap().into_master_key();
        assert_eq!(*opened.to_bytes(), array::<32>(row, "master_key"));
    }
}

#[test]
fn the_new_device_refuses_every_vector_seal_it_must_not_open() {
    let document = document();
    let refused = &document["refused_opens"];
    let base = document["seals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == refused["seal"])
        .unwrap();
    let rows = refused["rows"].as_array().unwrap();
    assert!(rows.len() >= 6);
    for row in rows {
        let link = link_of(base);
        let sealed = SealedAccountKeyMaterial::from_parts(
            array(base, "handoff_id"),
            array(base, "device_public"),
            array(row, "approver_public"),
            array(row, "nonce"),
            bytes(row, "ciphertext"),
        )
        .unwrap();
        assert!(
            matches!(link.open_scanned(sealed), Err(CoreError::Decryption)),
            "{} was opened",
            row["why"]
        );
    }
}

#[test]
fn vector_qr_texts_that_are_not_v3_are_refused() {
    let document = document();
    let rows = document["refused_qr"].as_array().unwrap();
    assert!(rows.len() >= 10);
    for row in rows {
        let text = row["text"].as_str().unwrap();
        assert!(ScannedLink::parse(text).is_err(), "{} was accepted", row["why"]);
    }
    // And the other way round: a v3 text is not a v2 QR.
    let qr = document["seals"][0]["qr_text"].as_str().unwrap();
    assert!(DeviceLinkQr::parse(qr).is_err());
    assert!(ScannedLink::parse(&format!(" {qr}\n")).is_ok());
}

#[test]
fn approval_key_proofs_match_the_independent_vectors() {
    let document = document();
    for row in document["approval_key_proofs"].as_array().unwrap() {
        let master = MasterKey::from_bytes(array(row, "master_key"));
        let (challenge, verifier) =
            KeyProofVerifier::from_test_parts(array(row, "server_private"), array(row, "nonce")).unwrap();
        assert_eq!(challenge.server_public(), &array::<32>(row, "server_public"));
        let request_id = bytes(row, "request_id");
        let account_id = bytes(row, "account_id");
        let binding = KeyProofBinding::Approval {
            request_id: &request_id,
            account_id: &account_id,
        };
        let response = answer_challenge(&master, binding, &challenge).unwrap();
        assert_eq!(response.as_bytes(), &array::<32>(row, "response"), "{}", row["name"]);
        verifier
            .verify(&array(row, "account_public"), binding, &response)
            .unwrap();
    }
}

#[test]
fn a_fresh_link_round_trips_and_the_scan_secret_stays_out_of_the_relayed_parts() {
    let link = NewDeviceLink::generate([9u8; 16], "  Pass on Firefox ").unwrap();
    let qr = link.qr_payload_v3();
    assert!(qr.starts_with("beebeeb-link:v3:"));
    let scanned = ScannedLink::parse(&qr).unwrap();
    assert_eq!(scanned.device_name(), "Pass on Firefox");
    assert_eq!(scanned.handoff_id(), &[9u8; 16]);
    let secret = *scanned.scan_secret;
    assert_eq!(secret, link.secrets.scan_secret);
    // What the new device sends to the relay (v2 QR text, key, name) and what the approver
    // relays back carry no scan-secret bytes.
    let sealed = seal_scanned(&scanned, link.public_key(), link.device_name(), material(7)).unwrap();
    let mut relayed = Vec::new();
    relayed.extend_from_slice(link.qr_payload().as_bytes());
    relayed.extend_from_slice(link.public_key());
    relayed.extend_from_slice(link.device_name().as_bytes());
    relayed.extend_from_slice(sealed.approver_public());
    relayed.extend_from_slice(sealed.nonce());
    relayed.extend_from_slice(sealed.ciphertext());
    assert!(!relayed.windows(8).any(|w| secret.windows(8).any(|s| s == w)));
    assert!(!format!("{scanned:?}").contains(&hex::encode(secret)));
    assert!(format!("{scanned:?}").contains("[REDACTED]"));
    assert!(format!("{link:?}").contains("[REDACTED]"));
    let opened = link.open_scanned(sealed).unwrap().into_master_key();
    assert_eq!(*opened.to_bytes(), [7u8; 32]);
}

#[test]
fn the_seal_refuses_another_name_and_a_swapped_key_before_sealing() {
    let link = NewDeviceLink::generate([9u8; 16], "Pass on Firefox").unwrap();
    let scanned = ScannedLink::parse(&link.qr_payload_v3()).unwrap();
    for name in ["Attacker phone", "Pass on Firefox ", "pass on firefox", ""] {
        assert!(matches!(
            seal_scanned(&scanned, link.public_key(), name, material(7)),
            Err(CoreError::InvalidInput(_))
        ));
    }
    let attacker = NewDeviceLink::generate([9u8; 16], "Pass on Firefox").unwrap();
    assert!(matches!(
        seal_scanned(&scanned, attacker.public_key(), "Pass on Firefox", material(7)),
        Err(CoreError::InvalidInput(_))
    ));
}

/// A QR text with the new device's real key but another handoff id or another scan secret: the
/// seal goes through (the fingerprint matches), and the new device refuses to open it.
#[test]
fn another_handoff_id_or_scan_secret_does_not_open() {
    let edits: [fn(&mut [u8]); 2] = [|body| body[0] ^= 1, |body| body[48] ^= 1];
    for edit in edits {
        let link = NewDeviceLink::generate([9u8; 16], "Pass on Firefox").unwrap();
        let qr = link.qr_payload_v3();
        let mut body = URL_SAFE_NO_PAD.decode(&qr[QR_V3_PAYLOAD_PREFIX.len()..]).unwrap();
        edit(&mut body);
        let edited = ScannedLink::parse(&format!("{QR_V3_PAYLOAD_PREFIX}{}", URL_SAFE_NO_PAD.encode(&body))).unwrap();
        let sealed = seal_scanned(&edited, link.public_key(), link.device_name(), material(7)).unwrap();
        // Relayed under the device's own handoff id, as the WASM and native callers do.
        let relayed = SealedAccountKeyMaterial::from_parts(
            *link.qr().session_id(),
            *link.public_key(),
            *sealed.approver_public(),
            *sealed.nonce(),
            sealed.ciphertext().to_vec(),
        )
        .unwrap();
        assert!(matches!(link.open_scanned(relayed), Err(CoreError::Decryption)));
    }
}

#[test]
fn a_v2_qr_seal_never_opens_on_the_v3_path_or_back() {
    let link = NewDeviceLink::generate([9u8; 16], "Pass on Firefox").unwrap();
    let v2 = DeviceLinkQr::parse(&link.qr_payload()).unwrap();
    let sealed = seal_for_new_device(
        &v2,
        link.public_key(),
        link.device_name(),
        link.typed_code(),
        material(7),
    )
    .unwrap();
    assert!(matches!(link.open_scanned(sealed), Err(CoreError::Decryption)));

    let link = NewDeviceLink::generate([9u8; 16], "Pass on Firefox").unwrap();
    let scanned = ScannedLink::parse(&link.qr_payload_v3()).unwrap();
    let sealed = seal_scanned(&scanned, link.public_key(), link.device_name(), material(7)).unwrap();
    assert!(matches!(link.open(sealed), Err(CoreError::Decryption)));
}

#[test]
fn a_low_order_device_key_is_refused() {
    let mut body = vec![1u8; 16];
    body.extend_from_slice(&fingerprint(&[0u8; 32]));
    body.extend_from_slice(&[5u8; 32]);
    body.extend_from_slice(b"Laptop");
    let scanned = ScannedLink::parse(&format!("{QR_V3_PAYLOAD_PREFIX}{}", URL_SAFE_NO_PAD.encode(&body))).unwrap();
    assert!(seal_scanned(&scanned, &[0u8; 32], "Laptop", material(7)).is_err());
}

#[test]
fn every_link_has_its_own_scan_secret() {
    let a = NewDeviceLink::generate([9u8; 16], "Laptop").unwrap();
    let b = NewDeviceLink::generate([9u8; 16], "Laptop").unwrap();
    assert_ne!(a.secrets.scan_secret, b.secrets.scan_secret);
    assert_ne!(a.secrets.scan_secret, [0u8; 32]);
}
