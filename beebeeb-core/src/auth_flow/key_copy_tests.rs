//! The password copy against the mock server of [`super`]. Every seal, open and password check is a
//! real Argon2id run: the number of runs is kept small.
use super::key_copy::{StoreKeyCopy, StoreKeyCopyStep, open, open_request};
use super::*;
use crate::account_flows::PATH_PASSWORD_WRAP;
use crate::kdf::MasterKey;

const ACCOUNT_ID: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";
const PASSWORD_TEXT: &str = "correct horse battery staple";

fn sent(step: Result<StoreKeyCopyStep, AuthFlowError>) -> HttpRequest {
    match step.map_err(|e| e.code()) {
        Ok(StoreKeyCopyStep::Send(request)) => request,
        Ok(StoreKeyCopyStep::Stored) => panic!("expected a request"),
        Err(code) => panic!("expected a request, got {code}"),
    }
}

fn state(password_wrap: Value) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({ "stored": true, "password_counter": 7, "password_wrap": password_wrap }),
    )
}

/// A flow that has sent its PUT.
fn sealed() -> (StoreKeyCopy, HttpRequest) {
    let master = MasterKey::from_bytes([0x11; 32]);
    // An app may write the id in capitals; the copy is bound to the lowercase form.
    let (mut flow, first) = StoreKeyCopy::start(master, PASSWORD_TEXT, &ACCOUNT_ID.to_uppercase()).unwrap();
    assert_eq!((first.method, first.path.as_str()), (Method::Get, PATH_PASSWORD_WRAP));
    let start = sent(flow.on_response(HttpResponse::new(
        200,
        json!({ "stored": false, "password_counter": 7 }),
    )));
    assert_eq!(start.path, step_up::CONFIRM_START_PATH);
    let finish = sent(flow.on_response(opaque_start(&start)));
    assert!(opaque_finish(&finish).is_ok());
    let put = sent(flow.on_response(HttpResponse::new(200, json!({ "confirmation_token": "ct-1" }))));
    (flow, put)
}

#[test]
fn a_stored_copy_opens_with_its_password_only() {
    let (mut flow, put) = sealed();
    assert_eq!((put.method, put.path.as_str()), (Method::Put, PATH_PASSWORD_WRAP));
    assert_eq!(put.confirm_token_header(), Some("ct-1"));
    let body = put.body.unwrap();
    assert_eq!(body["password_counter"], 7);
    let answer = state(body["password_wrap"].clone());
    let opened = open(&answer, PASSWORD_TEXT, ACCOUNT_ID).unwrap().unwrap();
    assert_eq!(*opened.to_bytes(), [0x11; 32]);
    assert_eq!(
        open(&answer, "another password", ACCOUNT_ID).err(),
        Some(AuthFlowError::PasswordWrapUnreadable)
    );
    assert!(matches!(
        flow.on_response(HttpResponse::new(204, Value::Null)),
        Ok(StoreKeyCopyStep::Stored)
    ));
}

#[test]
fn a_password_that_changed_meanwhile_is_stale() {
    let (mut flow, _) = sealed();
    let stale = HttpResponse::new(409, json!({ "error": "password_wrap_stale" }));
    assert_eq!(flow.on_response(stale).err(), Some(AuthFlowError::PasswordWrapStale));
}

#[test]
fn a_wrong_password_ends_the_flow() {
    let master = MasterKey::from_bytes([0x11; 32]);
    let (mut flow, _) = StoreKeyCopy::start(master, "wrong password!!", ACCOUNT_ID).unwrap();
    let start = sent(flow.on_response(HttpResponse::new(
        200,
        json!({ "stored": false, "password_counter": 7 }),
    )));
    assert_eq!(
        flow.on_response(opaque_start(&start)).err(),
        Some(AuthFlowError::InvalidCredentials)
    );
    assert_eq!(
        flow.on_response(HttpResponse::new(200, Value::Null)).err(),
        Some(AuthFlowError::WrongState)
    );
}

#[test]
fn no_copy_is_none_and_an_ended_session_is_no_wrong_password() {
    assert_eq!(open_request().auth, RequestAuth::Session);
    let code = |resp: HttpResponse| {
        open(&resp, PASSWORD_TEXT, ACCOUNT_ID)
            .map(|key| key.is_some())
            .map_err(|e| e.code())
    };
    assert_eq!(code(state(Value::Null)), Ok(false));
    assert_eq!(
        code(HttpResponse::new(
            200,
            json!({ "stored": false, "password_counter": 0 })
        )),
        Ok(false)
    );
    assert_eq!(code(state(json!(enc(&[9u8; 93])))), Err("password_wrap_unreadable"));
    assert_eq!(code(HttpResponse::new(200, Value::Null)), Err("protocol"));
    assert_eq!(code(HttpResponse::new(401, Value::Null)), Err("server"));
}
