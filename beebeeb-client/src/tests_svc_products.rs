//! The requests of the products: what goes out, what comes back, and what it does to the session.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use beebeeb_api::{Answer, ApiError, Method, Request};
use serde_json::json;

use crate::{
    Client, ClientConfig, ClientError, EngineEvent, ProductCall, ProductRequest, Transport, TransportError,
    TransportFuture, test_support::json_answer,
};

/// What went out, as far as a test looks at it.
struct Sent {
    method: Method,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Sent {
    fn header(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

type Meanwhile = Box<dyn FnOnce() + Send>;

/// Answers product requests from a list and keeps what was sent.
#[derive(Default)]
struct Products {
    answers: Mutex<VecDeque<Result<Answer, TransportError>>>,
    sent: Mutex<Vec<Sent>>,
    /// Happens while the request is on its way.
    meanwhile: Mutex<Option<Meanwhile>>,
}

impl Transport for Products {
    fn send<'a>(&'a self, _request: Request, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async { Err(TransportError::Network) })
    }

    fn send_product<'a>(&'a self, call: ProductCall, max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move {
            self.sent.lock().unwrap().push(Sent {
                method: call.method(),
                path: call.path().to_owned(),
                headers: call
                    .headers()
                    .iter()
                    .map(|header| (header.name.clone(), header.value.clone()))
                    .collect(),
                body: call.body().to_vec(),
            });
            if let Some(meanwhile) = self.meanwhile.lock().unwrap().take() {
                meanwhile();
            }
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(TransportError::Network))?;
            if answer.body.len() > max_response_bytes {
                return Err(TransportError::ResponseTooLarge);
            }
            Ok(answer)
        })
    }
}

/// A client whose app is open on `account-a`, with these answers waiting.
fn open_app(answers: Vec<Result<Answer, TransportError>>) -> (Arc<Client>, Arc<Products>) {
    let products = Arc::new(Products {
        answers: Mutex::new(answers.into()),
        ..Products::default()
    });
    let client = Arc::new(Client::new(ClientConfig::for_tests(), products.clone()).unwrap());
    client.set_authentication("session-token", "account-a").unwrap();
    client
        .with_lock_flow(|flow| flow.known_device_unlocked())
        .unwrap()
        .unwrap();
    (client, products)
}

fn answer(status: u16, body: serde_json::Value) -> Result<Answer, TransportError> {
    Ok(json_answer(status, &[], serde_json::to_vec(&body).unwrap()))
}

fn get(path: &str) -> ProductRequest {
    ProductRequest {
        method: Method::Get,
        path: path.to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        max_answer_bytes: 1024,
    }
}

#[tokio::test]
async fn a_request_goes_out_on_the_session_of_the_app_and_with_its_labels() {
    let (client, products) = open_app(vec![answer(200, json!({"id": 1}))]);

    let answer = client
        .product_request(ProductRequest {
            method: Method::Post,
            path: "/api/v1/example/things?a=b".into(),
            headers: vec![("If-Match".into(), "\"3\"".into())],
            body: b"{}".to_vec(),
            max_answer_bytes: 1024,
        })
        .await
        .unwrap();

    assert_eq!((answer.status, answer.body.as_slice()), (200, &b"{\"id\":1}"[..]));
    assert_eq!(answer.header("Content-Type"), Some("application/json"));
    assert_eq!(answer.error_code(), None);
    let sent = products.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].method, sent[0].path.as_str()),
        (Method::Post, "/api/v1/example/things?a=b")
    );
    assert_eq!(sent[0].body, b"{}");
    assert_eq!(sent[0].header("Authorization"), ["Bearer session-token"]);
    assert_eq!(sent[0].header("X-Beebeeb-Expected-User"), ["account-a"]);
    assert_eq!(sent[0].header("If-Match"), ["\"3\""]);
    assert_eq!(sent[0].header("Content-Type"), ["application/json"]);
}

#[tokio::test]
async fn a_refusal_and_a_redirect_are_answers_and_nothing_is_sent_twice() {
    let refusal = json_answer(429, &[("Retry-After", "17")], br#"{"error":"busy"}"#.to_vec());
    let redirect = json_answer(307, &[("Location", "https://elsewhere.example/")], Vec::new());
    let (client, products) = open_app(vec![Ok(refusal), Ok(redirect), Err(TransportError::Network)]);

    let refused = client.product_request(get("/api/v1/example/x")).await.unwrap();
    assert_eq!((refused.status, refused.retry_after()), (429, Some(17)));
    assert_eq!(refused.error_code().as_deref(), Some("busy"));

    let redirected = client.product_request(get("/api/v1/example/x")).await.unwrap();
    assert_eq!((redirected.status, redirected.header("location")), (307, None));

    let broken = client.product_request(get("/api/v1/example/x")).await;
    assert!(matches!(broken, Err(ClientError::Transport(TransportError::Network))));
    assert_eq!(products.sent.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn an_answer_larger_than_the_caller_allows_is_none_but_a_refusal_comes_through() {
    let long = json!({"error": "busy", "message": "a".repeat(200)});
    let (client, _) = open_app(vec![answer(200, long.clone()), answer(503, long)]);
    let small = ProductRequest {
        max_answer_bytes: 100,
        ..get("/api/v1/example/x")
    };

    let too_large = client.product_request(small.clone()).await;
    assert!(matches!(
        too_large,
        Err(ClientError::Transport(TransportError::ResponseTooLarge))
    ));
    assert_eq!(client.product_request(small).await.unwrap().status, 503);
}

#[tokio::test]
async fn what_a_product_may_not_ask_is_refused_before_anything_is_sent() {
    let (client, products) = open_app(Vec::new());

    let path = client.product_request(get("/api/v1/auth/me")).await;
    assert!(matches!(
        path,
        Err(ClientError::Transport(TransportError::Configuration))
    ));
    let header = client
        .product_request(ProductRequest {
            headers: vec![("Authorization".into(), "Bearer other".into())],
            ..get("/api/v1/example/x")
        })
        .await;
    assert!(matches!(header, Err(ClientError::Api(ApiError::InvalidHeaderValue))));
    let body = client
        .product_request(ProductRequest {
            body: b"{}".to_vec(),
            ..get("/api/v1/example/x")
        })
        .await;
    assert!(matches!(
        body,
        Err(ClientError::Transport(TransportError::Configuration))
    ));
    let large = client
        .product_request(ProductRequest {
            method: Method::Put,
            body: vec![0; crate::MAX_PRODUCT_BODY_BYTES + 1],
            ..get("/api/v1/example/x")
        })
        .await;
    assert!(matches!(
        large,
        Err(ClientError::Api(ApiError::RequestBodyTooLarge { .. }))
    ));
    assert!(products.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_request_of_one_account_never_goes_out_under_another() {
    let (client, products) = open_app(vec![answer(200, json!({})), answer(200, json!({}))]);

    let other = client.product_request_for("account-b", get("/api/v1/example/x")).await;
    assert!(matches!(other, Err(ClientError::StaleAccount)));
    assert!(products.sent.lock().unwrap().is_empty());
    assert!(
        client
            .product_request_for("account-a", get("/api/v1/example/x"))
            .await
            .is_ok()
    );

    // The account changes while the answer is on its way: it is not handed out.
    let changing = client.clone();
    *products.meanwhile.lock().unwrap() = Some(Box::new(move || {
        changing.set_authentication("other-token", "account-b").unwrap();
    }));
    let late = client.product_request(get("/api/v1/example/x")).await;
    assert!(matches!(late, Err(ClientError::StaleAccount)));
}

#[tokio::test]
async fn nobody_signed_in_and_a_closed_vault_send_nothing_and_a_locked_screen_does() {
    let (client, products) = open_app(vec![answer(200, json!({}))]);
    client
        .with_lock_flow(|flow| flow.lock(beebeeb_api::flows::LockLevel::Screen))
        .unwrap()
        .unwrap();
    assert!(client.product_request(get("/api/v1/example/x")).await.is_ok());

    client.with_lock_flow(|flow| flow.session_ended()).unwrap();
    let closed = client.product_request(get("/api/v1/example/x")).await;
    assert!(matches!(closed, Err(ClientError::VaultClosed)));

    client.sign_out_authentication().unwrap();
    let signed_out = client.product_request(get("/api/v1/example/x")).await;
    assert!(matches!(signed_out, Err(ClientError::InvalidAuthentication)));
    assert_eq!(products.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_401_ends_the_session_and_says_whether_the_device_was_signed_out() {
    for (code, revoked) in [("unauthorized", false), ("device_revoked", true)] {
        let (client, _) = open_app(vec![answer(401, json!({"error": code}))]);
        let mut events = client.events().subscribe();

        let refused = client.product_request(get("/api/v1/example/x")).await.unwrap();

        assert_eq!(refused.error_code().as_deref(), Some(code));
        let mut said = Vec::new();
        while let Ok(event) = events.try_recv() {
            said.push(event);
        }
        assert_eq!(said.last(), Some(&EngineEvent::SessionExpired), "{code}");
        assert_eq!(client.device_revoked(), revoked, "{code}");
        let after = client.product_request(get("/api/v1/example/x")).await;
        assert!(matches!(after, Err(ClientError::VaultClosed)), "{code}");

        client.sign_out_authentication().unwrap();
        assert!(!client.device_revoked(), "a sign-out answers it");
    }
}

#[tokio::test]
async fn a_late_refusal_of_an_older_session_says_nothing_about_this_one() {
    let (client, products) = open_app(vec![answer(401, json!({"error": "device_revoked"}))]);
    let changing = client.clone();
    *products.meanwhile.lock().unwrap() = Some(Box::new(move || {
        changing.set_authentication("newer-token", "account-a").unwrap();
    }));

    let late = client.product_request(get("/api/v1/example/x")).await;

    assert!(matches!(late, Err(ClientError::StaleAccount)));
    assert!(!client.device_revoked());
}

#[test]
fn debug_shows_neither_the_path_nor_a_body_nor_the_session() {
    let request = ProductRequest {
        method: Method::Post,
        path: "/api/v1/example/hidden-id".into(),
        headers: vec![("X-Confirm-Token".into(), "hidden-token".into())],
        body: b"hidden-body".to_vec(),
        max_answer_bytes: 1,
    };
    let call = ProductCall::new(
        Method::Post,
        "/api/v1/example/hidden-id".into(),
        vec![beebeeb_api::Header::new("Authorization", "Bearer hidden-token")],
        b"hidden-body".to_vec(),
    );
    for shown in [format!("{request:?}"), format!("{call:?}")] {
        assert!(!shown.contains("hidden"), "{shown}");
    }
}

/// The real transport, against a server on this machine.
#[cfg(feature = "native-transport")]
mod over_http {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::ReqwestTransport;

    #[tokio::test]
    async fn a_redirect_is_given_back_and_never_followed() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        let location = format!("http://{}/api/v1/example/x", elsewhere.local_addr().unwrap());
        let answering = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|end| end == b"\r\n\r\n") {
                let mut piece = [0; 1024];
                let read = stream.read(&mut piece).await.unwrap();
                assert_ne!(read, 0, "the request was cut off");
                head.extend_from_slice(&piece[..read]);
            }
            let answer = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8(head).unwrap()
        });
        let client = Client::new(
            ClientConfig::for_tests(),
            Arc::new(ReqwestTransport::new(&base).unwrap()),
        )
        .unwrap();
        client.set_authentication("session-token", "account-a").unwrap();

        let answer = client.product_request(get("/api/v1/example/x?a=b%20c")).await.unwrap();

        assert_eq!(answer.status, 307);
        let head = answering.await.unwrap();
        assert!(head.starts_with("GET /api/v1/example/x?a=b%20c HTTP/1.1\r\n"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("authorization: bearer session-token")
        );
        let followed = tokio::time::timeout(std::time::Duration::from_millis(200), elsewhere.accept()).await;
        assert!(followed.is_err(), "nothing went to the other server");
    }
}
