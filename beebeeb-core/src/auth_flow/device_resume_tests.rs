//! One request of a device that asks to be signed in, over more than one line.
use serde_json::{Value, json};

use super::super::AuthFlowError;
use super::super::device::{DeviceFacts, DeviceRequest, DeviceRequestEvent, RECEIVED_FRAME, approval_plaintext};
use super::enc;
use crate::cli_auth::encrypt_for_requester;

const CODE: &str = "K7QM-4WTD";
const OTHER_CODE: &str = "M3XR-9HPA";

fn token(c: char) -> String {
    c.to_string().repeat(43)
}

fn init(request: &DeviceRequest) -> Value {
    let facts = DeviceFacts {
        device_name: Some("Anna's phone".into()),
        client: "ios".into(),
        client_version: "1.1.0".into(),
        os: "ios".into(),
    };
    serde_json::from_str(&request.init_frame(&facts)).unwrap()
}

/// Gives the request a frame with a code and returns the code it shows.
fn wait(request: &mut DeviceRequest, code: &str, resume_token: Option<&str>) -> String {
    let mut frame = json!({ "user_code": code, "verification_uri": "u", "expires_in": 200 });
    if let Some(token) = resume_token {
        frame["resume_token"] = json!(token);
    }
    match request.on_frame(&frame.to_string()).unwrap() {
        DeviceRequestEvent::Waiting { user_code, .. } => user_code,
        DeviceRequestEvent::Approved(_) => panic!("waiting"),
    }
}

/// The keys, sealed to the public key of the first frame.
fn keys_for(first: &Value) -> String {
    let public = super::b64_decode(first["ecdh_public_key_b64"].as_str().unwrap()).unwrap();
    let sealed = encrypt_for_requester(&public, &approval_plaintext("session-1", &[7u8; 32], None).unwrap()).unwrap();
    json!({
        "nonce_b64": enc(&sealed.nonce),
        "encrypted_payload_b64": enc(&sealed.ciphertext),
        "browser_ecdh_public_b64": enc(&sealed.approver_public),
    })
    .to_string()
}

fn assert_keys_open(request: &mut DeviceRequest, first: &Value) {
    match request.on_frame(&keys_for(first)).unwrap() {
        DeviceRequestEvent::Approved(creds) => {
            assert_eq!(
                (creds.session_token.as_str(), creds.master_key),
                ("session-1", [7u8; 32])
            );
        }
        DeviceRequestEvent::Waiting { .. } => panic!("approved"),
    }
}

#[test]
fn a_second_line_gives_the_same_code_and_then_the_keys() {
    let mut request = DeviceRequest::new();
    let first = init(&request);
    assert_eq!(first["resumable"], true);
    assert!(first.get("resume").is_none());
    assert_eq!(wait(&mut request, CODE, Some(&token('a'))), CODE);

    let second = init(&request);
    assert_eq!(second["ecdh_public_key_b64"], first["ecdh_public_key_b64"]);
    assert_eq!(second["resumable"], true);
    assert_eq!(second["resume"], json!({ "user_code": CODE, "token": token('a') }));
    assert_eq!(wait(&mut request, CODE, Some(&token('a'))), CODE);
    assert_keys_open(&mut request, &first);
}

#[test]
fn a_second_line_with_another_code_gives_that_code_and_its_keys_open() {
    let mut request = DeviceRequest::new();
    wait(&mut request, CODE, Some(&token('a')));
    let second = init(&request);
    assert_eq!(wait(&mut request, OTHER_CODE, Some(&token('b'))), OTHER_CODE);
    assert_eq!(request.user_code(), Some(OTHER_CODE));
    assert_eq!(
        init(&request)["resume"],
        json!({ "user_code": OTHER_CODE, "token": token('b') })
    );
    assert_keys_open(&mut request, &second);
}

#[test]
fn without_a_good_token_the_next_first_frame_has_no_resume() {
    let mut request = DeviceRequest::new();
    wait(&mut request, CODE, None);
    assert!(init(&request).get("resume").is_none());

    // A frame without a token, or with one of another form, also clears the token from before.
    let (short, padded, plus) = (
        "a".repeat(42),
        format!("{}=", "a".repeat(42)),
        format!("{}+", "a".repeat(42)),
    );
    for bad in [None, Some(short.as_str()), Some(padded.as_str()), Some(plus.as_str())] {
        wait(&mut request, CODE, Some(&token('a')));
        assert!(init(&request).get("resume").is_some());
        wait(&mut request, CODE, bad);
        assert!(init(&request).get("resume").is_none(), "{bad:?}");
    }
}

#[test]
fn a_frame_that_says_nothing_known_never_ends_in_keys() {
    let mut request = DeviceRequest::new();
    let first = init(&request);
    let protocol = |r: &mut DeviceRequest, text: &str| matches!(r.on_frame(text), Err(AuthFlowError::Protocol(_)));
    assert!(protocol(&mut request, "{}"));
    assert!(protocol(&mut request, &keys_for(&first)), "keys before any code");
    wait(&mut request, CODE, Some(&token('a')));
    assert!(protocol(&mut request, r#"{"hello":1}"#));
    assert_keys_open(&mut request, &first);
}

#[test]
fn the_received_frame_is_the_one_of_the_contract() {
    assert_eq!(
        serde_json::from_str::<Value>(RECEIVED_FRAME).unwrap(),
        json!({ "received": true })
    );
}
