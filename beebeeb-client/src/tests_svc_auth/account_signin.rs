use super::lock::*;
use super::*;
use crate::auth::account_signin::{
    AccountApprovalProgress, AccountSigninError, ClientInfo, DenyReason, EndReason, SignInStep, SignedIn,
};
use crate::test_support::{Route, RoutedTransport, json_answer};
use beebeeb_core::auth_flow::AuthFlowError;

fn info() -> ClientInfo {
    ClientInfo {
        client_id: "drive-desktop".into(),
        device_name: "Anna's laptop".into(),
        device_kind: "desktop".into(),
        version: "1.0.0".into(),
        redirect_uri: None,
        account_origin: Some("http://localhost:5176".into()),
    }
}

const STARTED: &[u8] = br#"{"device_code":"dc-secret-value","user_code":"K7QM","verification_uri":"http://localhost:5176/device","expires_in":600,"interval":2}"#;

#[tokio::test]
async fn a_sign_in_goes_out_as_forms_with_no_credential() {
    let transport = Arc::new(ScriptedTransport::json(200, STARTED.to_vec()));
    transport.push_json(400, br#"{"error":"authorization_pending"}"#.to_vec());
    let client = Client::new(ClientConfig::for_tests(), transport.clone()).unwrap();

    let (mut run, shown) = client.account_signin_start(info()).await.unwrap();
    assert!(shown.qr_text.starts_with("beebeeb-link:v3:"));
    assert_eq!(shown.typed_code.replace('-', "").len(), 12);
    let step = client.account_signin_poll(&mut run).await.unwrap();
    assert!(matches!(step, SignInStep::Waiting { secs: 2 }), "{step:?}");

    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].path(), "/oauth/device_authorization");
    assert_eq!(requests[1].path(), "/oauth/token");
    for request in &requests {
        assert_eq!(
            request.header("Content-Type"),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!(request.header("Authorization"), None);
        assert!(!request.body().starts_with(b"{"));
    }
    let first = String::from_utf8(requests[0].body().to_vec()).unwrap();
    assert!(first.contains("client_id=drive-desktop"), "{first}");
    let poll = String::from_utf8(requests[1].body().to_vec()).unwrap();
    assert!(poll.contains("device_code=dc-secret-value"), "{poll}");
}

#[tokio::test]
async fn a_finished_sign_in_installs_the_session_and_key_like_a_password_one() {
    let master_key = MasterKey::from_bytes([0x52; 32]);
    let (challenge, _) = create_challenge().unwrap();
    let account_id = uuid::Uuid::new_v4();
    let transport = Arc::new(ScriptedTransport::json(
        200,
        serde_json::to_vec(&serde_json::json!({
            "session_id": uuid::Uuid::new_v4(),
            "account_id": account_id,
            "nonce": STANDARD_NO_PAD.encode(challenge.nonce()),
            "server_public_key": STANDARD_NO_PAD.encode(challenge.server_public()),
            "expires_in_seconds": 60,
        }))
        .unwrap(),
    ));
    transport.push_json(200, br#"{"key_state":"proven"}"#.to_vec());
    transport.push_json(
        200,
        br#"{"id":"device-id","client_key":null,"hostname_encrypted":null,"hostname":"","platform":"macos","bb_version":"1","last_seen":"2026-11-04T12:00:00Z","created_at":"2026-11-04T12:00:00Z","hardware_id":"00000000-0000-4000-8000-000000000001","reported_name":"test-client","reported_by_device":true,"holds_key":true}"#.to_vec(),
    );
    let client = Client::new(ClientConfig::for_tests(), transport.clone()).unwrap();
    let store = crate::MemorySecretStore::default();
    let signed_in = SignedIn {
        session_token: Some(Zeroizing::new("session-token".into())),
        session_id: uuid::Uuid::new_v4().to_string(),
        account_id: account_id.to_string(),
        email: " Anna@Beebeeb.io ".into(),
        master_key,
    };

    let installed = client
        .account_signin_install(signed_in, "http://localhost:8080", &store)
        .await
        .unwrap();

    assert_eq!(installed.owner(), account_id.to_string());
    assert_eq!(
        transport.request_count(),
        3,
        "the key is proven and the device reported"
    );
    assert!(
        Session::load_for_user(&store, &account_id.to_string(), "test-app")
            .unwrap()
            .is_some()
    );
    assert!(client.session_key().is_ok());
}

#[tokio::test]
async fn a_cookie_session_cannot_be_installed_by_a_key_client() {
    let client = Client::new(
        ClientConfig::for_tests(),
        Arc::new(ScriptedTransport::json(500, Vec::new())),
    )
    .unwrap();
    let store = crate::MemorySecretStore::default();
    let signed_in = SignedIn {
        session_token: None,
        session_id: "s".into(),
        account_id: uuid::Uuid::new_v4().to_string(),
        email: "anna@beebeeb.io".into(),
        master_key: MasterKey::from_bytes([1; 32]),
    };
    let error = client
        .account_signin_install(signed_in, "http://localhost:8080", &store)
        .await
        .unwrap_err();
    assert!(matches!(error, AccountSigninError::NoSessionToken));
}

#[tokio::test]
async fn only_device_revoked_makes_the_device_leave() {
    let account_id = uuid::Uuid::new_v4().to_string();
    let transport = Arc::new(ScriptedTransport::json(401, br#"{"error":"unauthorized"}"#.to_vec()));
    transport.push_json(401, br#"{"error":"device_revoked"}"#.to_vec());
    let store = crate::MemorySecretStore::default();
    session(&account_id, "token", 1).save(&store, "test-app").unwrap();
    let client = Client::new(ClientConfig::for_tests(), transport.clone()).unwrap();
    let stored = || {
        Session::load_for_user(&store, &account_id, "test-app")
            .unwrap()
            .is_some()
    };

    client.set_authentication("token", account_id.clone()).unwrap();
    let plain = client.account_approval_from_typed("K7QMW4TDP9XZ").await.unwrap_err();
    assert!(matches!(plain, AccountSigninError::Client(_)), "{plain:?}");
    assert!(!client.device_revoked());
    assert!(stored(), "a session that ended keeps everything");

    client.set_authentication("token", account_id.clone()).unwrap();
    let revoked = client.account_approval_from_typed("K7QMW4TDP9XZ").await.unwrap_err();
    assert!(matches!(revoked, AccountSigninError::DeviceRevoked), "{revoked:?}");
    assert!(client.device_revoked(), "the same answer as for every other call");
    client.leave_revoked_device(&store).unwrap();
    assert!(!client.device_revoked());
    assert!(!stored());
    assert!(store.get(KEY_ENTRY).unwrap().is_none(), "no account key stays behind");
}

#[tokio::test]
async fn no_answer_to_the_new_device_says_that_this_one_was_signed_out() {
    let transport = Arc::new(ScriptedTransport::json(200, STARTED.to_vec()));
    transport.push_json(401, br#"{"error":"device_revoked"}"#.to_vec());
    let client = Client::new(ClientConfig::for_tests(), transport).unwrap();
    client.set_authentication("token", "account-a").unwrap();
    let (mut run, _) = client.account_signin_start(info()).await.unwrap();
    let step = client.account_signin_poll(&mut run).await.unwrap();
    assert!(matches!(step, SignInStep::Ended(EndReason::Failed)), "{step:?}");
    assert!(!client.device_revoked());
}

#[tokio::test]
async fn a_locked_screen_approves_and_denies_nothing() {
    let store = store_with_session();
    let client = screen_locked(&LockServer::new(), &store, false);
    let refused = client.account_approval_from_typed("K7QMW4TDP9XZ").await.unwrap_err();
    assert!(
        matches!(refused, AccountSigninError::Client(ClientError::ScreenLocked)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_refusal_in_the_browser_is_heard_from_the_server() {
    let state = Arc::new(Mutex::new(String::new()));
    let seen = state.clone();
    let route: Route = Arc::new(move |request| {
        if request.path() != "/oauth/device_authorization" {
            return None;
        }
        let form = String::from_utf8(request.body().to_vec()).unwrap();
        let id = form
            .split('&')
            .find_map(|pair| pair.strip_prefix("handoff_id="))
            .unwrap();
        *seen.lock().unwrap() = id.to_owned();
        let started = serde_json::json!({
            "device_code": "dc-secret-value",
            "user_code": "K7QM",
            "verification_uri": "http://localhost:5176/device",
            "authorization_uri": format!("http://localhost:5176/authorize?request={id}"),
        });
        Some(Ok(json_answer(200, &[], serde_json::to_vec(&started).unwrap())))
    });
    let polls = ScriptedTransport::json(400, br#"{"error":"access_denied","reason":"refused"}"#.to_vec());
    let transport = Arc::new(RoutedTransport::new(route, polls.clone()));
    let client = Client::new(ClientConfig::for_tests(), transport).unwrap();
    let with_return = ClientInfo {
        redirect_uri: Some("http://127.0.0.1:53111/signin".into()),
        ..info()
    };
    let (mut run, _) = client.account_signin_start(with_return).await.unwrap();

    let forged = "http://127.0.0.1:53111/signin?error=access_denied&state=AAAA";
    let error = client
        .account_signin_finish_redirect(&mut run, forged)
        .await
        .unwrap_err();
    assert!(matches!(error, AccountSigninError::Flow(_)), "{error:?}");
    assert_eq!(polls.request_count(), 0, "a callback of another app sends nothing");

    let callback = format!(
        "http://127.0.0.1:53111/signin?error=access_denied&state={}",
        state.lock().unwrap()
    );
    let step = client
        .account_signin_finish_redirect(&mut run, &callback)
        .await
        .unwrap();
    assert!(matches!(step, SignInStep::Ended(EndReason::Denied)), "{step:?}");
}

/// Starts a sign-in and finds it again by its look-up; every other request goes to the script.
fn found_request() -> Route {
    let form = Arc::new(Mutex::new(String::new()));
    Arc::new(move |request| {
        if request.path() == "/oauth/device_authorization" {
            *form.lock().unwrap() = String::from_utf8(request.body().to_vec()).unwrap();
            return Some(Ok(json_answer(200, &[], STARTED.to_vec())));
        }
        if !request.path().ends_with("/lookup") {
            return None;
        }
        let form = form.lock().unwrap();
        let field = |name: &str| form.split('&').find_map(|pair| pair.strip_prefix(name)).unwrap();
        let found = serde_json::json!({
            "request_id": "req-1",
            "handoff": "key",
            "handoff_id": field("handoff_id="),
            "handoff_key": field("handoff_key="),
            "device_name": "Laptop",
        });
        Some(Ok(json_answer(200, &[], serde_json::to_vec(&found).unwrap())))
    })
}

#[tokio::test]
async fn a_typed_code_survives_a_server_error_and_no_network() {
    let answers = ScriptedTransport::json(503, b"{}".to_vec());
    answers.push_json(200, br#"{"ok":true}"#.to_vec());
    answers.push_json(502, b"{}".to_vec());
    answers.push_json(200, br#"{"message":null}"#.to_vec());
    let client = Client::new(
        ClientConfig::for_tests(),
        Arc::new(RoutedTransport::new(found_request(), answers.clone())),
    )
    .unwrap();
    client.set_session(&session("account-a", "token", 1)).unwrap();
    let device = ClientInfo {
        device_name: "Laptop".into(),
        ..info()
    };
    let (_, shown) = client.account_signin_start(device).await.unwrap();

    let (mut run, progress) = client.account_approval_from_typed(&shown.typed_code).await.unwrap();
    assert!(
        matches!(progress, AccountApprovalProgress::WaitForDevice { .. }),
        "{progress:?}"
    );
    // The same message is stored now, and the look after it fails.
    let error = client.account_approval_poll(&mut run).await.unwrap_err();
    assert!(
        matches!(error, AccountSigninError::Flow(AuthFlowError::Server { status: 502 })),
        "{error:?}"
    );
    answers.fail_next(TransportError::Network);
    let error = client.account_approval_poll(&mut run).await.unwrap_err();
    assert!(matches!(error, AccountSigninError::Client(_)), "{error:?}");
    let progress = client.account_approval_poll(&mut run).await.unwrap();
    assert!(
        matches!(progress, AccountApprovalProgress::WaitForDevice { .. }),
        "{progress:?}"
    );
    let requests = answers.requests();
    assert_eq!(requests.len(), 5);
    assert!(requests.iter().all(|r| r.path().ends_with("/req-1/pake")));
    assert!(!requests[0].body().is_empty());
    assert_eq!(requests[0].body(), requests[1].body(), "one guess, sent twice");
    assert!(requests[2..].iter().all(|r| r.body().is_empty()), "then only looks");
}

#[tokio::test]
async fn an_approval_without_an_answer_drops_the_key_and_a_refusal_is_sent_until_it_is_stored() {
    let answers = ScriptedTransport::json(503, b"{}".to_vec());
    answers.fail_next(TransportError::Network);
    answers.push_json(200, br#"{"denied":true}"#.to_vec());
    let client = Client::new(
        ClientConfig::for_tests(),
        Arc::new(RoutedTransport::new(found_request(), answers.clone())),
    )
    .unwrap();
    client.set_session(&session("account-a", "token", 1)).unwrap();
    let device = ClientInfo {
        device_name: "Laptop".into(),
        ..info()
    };
    let (_, shown) = client.account_signin_start(device).await.unwrap();
    let (mut run, progress) = client.account_approval_from_scan(&shown.qr_text).await.unwrap();
    assert!(matches!(progress, AccountApprovalProgress::Review(_)), "{progress:?}");

    let unsent = client.account_approval_approve(&mut run).await.unwrap_err();
    assert!(matches!(unsent, AccountSigninError::Client(_)), "{unsent:?}");
    // Back at the review: the key is gone, and the person can still refuse.
    let error = client
        .account_approval_deny(&mut run, DenyReason::Refused)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AccountSigninError::Flow(AuthFlowError::Server { status: 503 })),
        "{error:?}"
    );
    let ended = client
        .account_approval_deny(&mut run, DenyReason::Refused)
        .await
        .unwrap();
    assert!(
        matches!(ended, AccountApprovalProgress::Ended(EndReason::Denied)),
        "{ended:?}"
    );
    let paths: Vec<_> = answers.requests().iter().map(|r| r.path().to_owned()).collect();
    let base = "/api/v1/auth/signin-requests/req-1";
    assert_eq!(
        paths,
        [
            format!("{base}/proof/start"),
            format!("{base}/deny"),
            format!("{base}/deny")
        ]
    );
}
