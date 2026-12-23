//! One piece of an upload, sent from Rust: what goes along, what comes back, and when it ends.

use std::sync::{Arc, Mutex};

use beebeeb_api::{Answer, Request};

use crate::uploads::TransferRequest;
use crate::{
    Client, ClientConfig, ClientError, EngineEvent, TransferCall, Transport, TransportError, TransportFuture,
    test_support::json_answer,
};

#[derive(Default)]
struct Pieces {
    answer: Mutex<Option<Answer>>,
    /// The headers of every piece that went out.
    sent: Mutex<Vec<Vec<(String, String)>>>,
}

impl Transport for Pieces {
    fn send<'a>(&'a self, _request: Request, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async { Err(TransportError::Network) })
    }

    /// Without an answer in store the line stays silent.
    fn send_transfer<'a>(&'a self, call: TransferCall, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move {
            self.sent.lock().unwrap().push(
                call.headers()
                    .iter()
                    .map(|header| (header.name.clone(), header.value.clone()))
                    .collect(),
            );
            let answer = self.answer.lock().unwrap().take();
            match answer {
                Some(answer) => Ok(answer),
                None => std::future::pending().await,
            }
        })
    }
}

fn open_app(answer: Option<Answer>) -> (Arc<Client>, Arc<Pieces>) {
    let pieces = Arc::new(Pieces {
        answer: Mutex::new(answer),
        ..Pieces::default()
    });
    let client = Arc::new(Client::new(ClientConfig::for_tests(), pieces.clone()).unwrap());
    client.set_authentication("session-token", "account-a").unwrap();
    client
        .with_lock_flow(|flow| flow.known_device_unlocked())
        .unwrap()
        .unwrap();
    (client, pieces)
}

fn a_piece() -> TransferRequest {
    TransferRequest {
        ticket: "hidden-ticket".into(),
        url: "/api/v1/uploads/hidden-session/chunks/0".into(),
        headers: vec![
            ("Content-Type".into(), "application/octet-stream".into()),
            ("Authorization".into(), "Bearer hidden-token".into()),
        ],
        body_path: "piece".into(),
    }
}

#[tokio::test]
async fn a_piece_goes_out_with_its_own_headers_only_and_its_answer_comes_back() {
    let refusal = json_answer(429, &[("Retry-After", "17")], br#"{"error":"busy"}"#.to_vec());
    let (client, pieces) = open_app(Some(refusal));

    let answer = client.send_transfer(&a_piece()).await.unwrap();

    assert_eq!((answer.status, answer.retry_after()), (429, Some(17)));
    assert_eq!(answer.header("content-type"), Some("application/json"));
    assert_eq!(answer.body, br#"{"error":"busy"}"#);
    assert_eq!(*pieces.sent.lock().unwrap(), [a_piece().headers]);
    assert!(!format!("{:?}", a_piece()).contains("hidden"));
}

/// The token of the upload ran out. That says nothing about the session of the app.
#[tokio::test]
async fn a_401_is_an_answer_and_leaves_the_session_alone() {
    let (client, _) = open_app(Some(json_answer(401, &[], br#"{"error":"device_revoked"}"#.to_vec())));
    let mut events = client.events().subscribe();

    assert_eq!(client.send_transfer(&a_piece()).await.unwrap().status, 401);

    assert!(events.try_recv().is_err());
    assert!(!client.device_revoked());
    assert_eq!(client.account_id().unwrap(), "account-a");
}

#[tokio::test]
async fn it_runs_on_a_locked_screen_and_not_on_a_closed_vault_for_nobody_or_for_another_account() {
    let (client, pieces) = open_app(Some(json_answer(204, &[], Vec::new())));
    client
        .with_lock_flow(|flow| flow.lock(beebeeb_api::flows::LockLevel::Screen))
        .unwrap()
        .unwrap();
    assert!(matches!(
        client.send_transfer_for("account-b", &a_piece()).await,
        Err(ClientError::StaleAccount)
    ));
    assert_eq!(
        client.send_transfer_for("account-a", &a_piece()).await.unwrap().status,
        204
    );

    client.with_lock_flow(|flow| flow.session_ended()).unwrap();
    assert!(matches!(
        client.send_transfer(&a_piece()).await,
        Err(ClientError::VaultClosed)
    ));
    client.sign_out_authentication().unwrap();
    assert!(matches!(
        client.send_transfer(&a_piece()).await,
        Err(ClientError::InvalidAuthentication)
    ));
    assert_eq!(pieces.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_sign_out_ends_a_piece_that_is_going_out() {
    let (client, pieces) = open_app(None);
    let sending = tokio::spawn({
        let client = client.clone();
        async move { client.send_transfer(&a_piece()).await }
    });
    while pieces.sent.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }
    // Any other event leaves it going.
    client.events().emit(EngineEvent::WorkStopped);
    tokio::task::yield_now().await;
    assert!(!sending.is_finished());

    client.sign_out_authentication().unwrap();
    assert!(matches!(sending.await.unwrap(), Err(ClientError::StaleAccount)));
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

    fn app(base: &str) -> Client {
        let client = Client::new(
            ClientConfig::for_tests(),
            Arc::new(ReqwestTransport::new(base).unwrap()),
        )
        .unwrap();
        client.set_authentication("session-token", "account-a").unwrap();
        client
    }

    /// Takes one request and answers it: its head, and how many bytes of body came.
    async fn take_one(server: TcpListener, answer: String) -> (String, usize) {
        let (mut stream, _) = server.accept().await.unwrap();
        let mut seen = Vec::new();
        let mut piece = vec![0; 64 * 1024];
        loop {
            let read = stream.read(&mut piece).await.unwrap();
            assert_ne!(read, 0, "the request was cut off");
            seen.extend_from_slice(&piece[..read]);
            let Some(end) = seen.windows(4).position(|end| end == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8(seen[..end].to_vec()).unwrap().to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .expect("a length, no chunks: a storage takes nothing else")
                .parse()
                .unwrap();
            if seen.len() - end - 4 == length {
                // Whoever has read enough hangs up.
                let _ = stream.write_all(answer.as_bytes()).await;
                return (head, length);
            }
        }
    }

    #[tokio::test]
    async fn the_file_is_the_body_and_a_redirect_is_not_followed() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = app(&format!("http://{}", server.local_addr().unwrap()));
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("piece");
        std::fs::write(&path, vec![7; 300_000]).unwrap();
        let answering = tokio::spawn(take_one(
            server,
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                elsewhere.local_addr().unwrap()
            ),
        ));

        let answer = client
            .send_transfer(&TransferRequest {
                body_path: path,
                ..a_piece()
            })
            .await
            .unwrap();

        assert_eq!(answer.status, 307);
        let (head, length) = answering.await.unwrap();
        assert_eq!(length, 300_000);
        assert!(
            head.starts_with("put /api/v1/uploads/hidden-session/chunks/0 http/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("authorization: bearer hidden-token"));
        assert!(!head.contains("session-token") && !head.contains("cookie") && !head.contains("expected-user"));
        let followed = tokio::time::timeout(std::time::Duration::from_millis(200), elsewhere.accept()).await;
        assert!(followed.is_err(), "nothing went to the other server");
    }

    #[tokio::test]
    async fn a_storage_address_gets_the_file_and_an_answer_that_is_too_long_keeps_its_status() {
        let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}/bucket/piece?signature=a%2Fb", storage.local_addr().unwrap());
        // Nobody listens at the server of the app itself.
        let client = app("http://127.0.0.1:1");
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("piece");
        std::fs::write(&path, b"sealed").unwrap();
        let long = "a".repeat(100_000);
        let answering = tokio::spawn(take_one(
            storage,
            format!("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n{long}"),
        ));

        let answer = client
            .send_transfer(&TransferRequest {
                url: address,
                headers: Vec::new(),
                body_path: path,
                ..a_piece()
            })
            .await
            .unwrap();

        assert_eq!((answer.status, answer.body.len()), (200, 0));
        let (head, length) = answering.await.unwrap();
        assert_eq!(length, 6);
        assert!(
            head.starts_with("put /bucket/piece?signature=a%2fb http/1.1\r\n"),
            "{head}"
        );
        assert!(!head.contains("authorization"));
    }

    #[tokio::test]
    async fn a_file_that_is_gone_sends_nothing() {
        let client = app("http://127.0.0.1:1");
        let gone = client
            .send_transfer(&TransferRequest {
                body_path: "/nowhere/piece".into(),
                ..a_piece()
            })
            .await;
        assert!(matches!(
            gone,
            Err(ClientError::Transport(TransportError::Configuration))
        ));
    }
}
