//! The live socket: what it hands out, why it ends, and that it ends with the session.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use beebeeb_api::{Answer, ApiError, Header, Request};
use futures_util::{SinkExt, StreamExt};
use tokio::{net::TcpListener, sync::Notify, time::Instant};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{ErrorResponse, Request as Opening, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};

use crate::{
    Client, ClientConfig, ClientError, EngineEvent, LiveEnd, LiveEndReason, LiveEvent, LiveOpening, LiveOpeningFuture,
    LiveRequest, LiveSocket, LiveSocketFuture, ProductCall, ProductLive, ReqwestTransport, Transport, TransportError,
    TransportFuture,
    live::{websocket_key, websocket_was_opened},
    test_support::json_answer,
};

/// The other side of a scripted socket.
#[derive(Default)]
struct Line {
    waiting: Mutex<VecDeque<Result<LiveEvent, TransportError>>>,
    came: Notify,
    sent: Mutex<Vec<String>>,
    write_fails: Mutex<bool>,
    said_goodbye: Mutex<bool>,
}

impl Line {
    fn say(&self, event: Result<LiveEvent, TransportError>) {
        self.waiting.lock().unwrap().push_back(event);
        self.came.notify_one();
    }

    fn say_text(&self, text: &str) {
        self.say(Ok(LiveEvent::Text(text.to_owned())));
    }
}

struct ScriptedSocket(Arc<Line>);

impl LiveSocket for ScriptedSocket {
    fn next(&mut self) -> LiveSocketFuture<'_, LiveEvent> {
        Box::pin(async move {
            loop {
                if let Some(event) = self.0.waiting.lock().unwrap().pop_front() {
                    return event;
                }
                self.0.came.notified().await;
            }
        })
    }

    fn send_text(&mut self, text: String) -> LiveSocketFuture<'_, ()> {
        Box::pin(async move {
            if *self.0.write_fails.lock().unwrap() {
                return Err(TransportError::Network);
            }
            self.0.sent.lock().unwrap().push(text);
            Ok(())
        })
    }

    fn close(&mut self) -> LiveSocketFuture<'_, ()> {
        Box::pin(async move {
            *self.0.said_goodbye.lock().unwrap() = true;
            Ok(())
        })
    }
}

/// Opens scripted sockets, or answers with what `refusal` holds.
#[derive(Default)]
struct Lines {
    line: Arc<Line>,
    refusal: Mutex<Option<Answer>>,
    paths: Mutex<Vec<String>>,
}

impl Transport for Lines {
    fn send<'a>(&'a self, _request: Request, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async { Err(TransportError::Network) })
    }

    fn open_live<'a>(&'a self, call: ProductCall, _max_frame_bytes: usize) -> LiveOpeningFuture<'a> {
        Box::pin(async move {
            assert_eq!(call.header("Authorization"), Some("Bearer session-token"));
            self.paths.lock().unwrap().push(call.path().to_owned());
            Ok(match self.refusal.lock().unwrap().take() {
                Some(answer) => LiveOpening::Http(answer),
                None => LiveOpening::Open(Box::new(ScriptedSocket(self.line.clone()))),
            })
        })
    }
}

fn listen() -> LiveRequest {
    LiveRequest {
        products: vec!["example".into()],
        ..LiveRequest::default()
    }
}

fn open_app(transport: Arc<dyn Transport>) -> Client {
    let client = Client::new(ClientConfig::for_tests(), transport).unwrap();
    client.set_authentication("session-token", "account-a").unwrap();
    client
        .with_lock_flow(|flow| flow.known_device_unlocked())
        .unwrap()
        .unwrap();
    client
}

async fn connected() -> (Client, Arc<Line>, ProductLive) {
    let lines = Arc::new(Lines::default());
    let client = open_app(lines.clone());
    let live = client.product_live(listen()).await.unwrap();
    (client, lines.line.clone(), live)
}

fn ended(reason: LiveEndReason, code: Option<u16>) -> LiveEnd {
    LiveEnd { reason, code }
}

#[tokio::test]
async fn the_address_says_what_to_hear_and_never_the_session() {
    let lines = Arc::new(Lines::default());
    let client = open_app(lines.clone());

    client.product_live(listen()).await.unwrap();
    client
        .product_live(LiveRequest {
            products: vec!["example".into(), "other-one".into()],
            device_id: Some("0B3C7A52-5D0E-4F1A-9D2E-1C6F3A8B9E02".into()),
            idle: true,
        })
        .await
        .unwrap();

    assert_eq!(
        *lines.paths.lock().unwrap(),
        [
            "/api/v1/live?products=example",
            "/api/v1/live?products=example,other-one&device=0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e02&idle=1",
        ]
    );
}

#[tokio::test]
async fn a_request_that_makes_no_sense_opens_nothing() {
    let lines = Arc::new(Lines::default());
    let client = open_app(lines.clone());
    let with = |products: &[&str], device_id: Option<&str>| LiveRequest {
        products: products.iter().map(|slug| (*slug).to_owned()).collect(),
        device_id: device_id.map(str::to_owned),
        idle: false,
    };

    for request in [
        with(&[], None),
        with(&["Example"], None),
        with(&["example&idle=1"], None),
        with(&["a", "b", "c", "d", "e", "f", "g"], None),
        with(&["example"], Some("this")),
    ] {
        let shown = format!("{request:?}");
        let refused = client.product_live(request).await;
        assert!(
            matches!(refused, Err(ClientError::Transport(TransportError::Configuration))),
            "{shown}"
        );
    }
    let other = client.product_live_for("account-b", listen()).await;
    assert!(matches!(other, Err(ClientError::StaleAccount)));
    assert!(lines.paths.lock().unwrap().is_empty());
}

#[tokio::test]
async fn signals_come_out_in_order_and_what_has_no_type_is_passed_over() {
    let (_client, line, mut live) = connected().await;
    line.say_text("no json");
    line.say_text(r#"{"data":{}}"#);
    line.say(Ok(LiveEvent::Alive));
    line.say_text(r#"{"type":"records.changed","data":{"product":"example","seq":7}}"#);
    line.say_text(r#"{"type":"products.changed"}"#);

    let changed = live.next().await.unwrap();
    assert_eq!(changed.kind, "records.changed");
    assert_eq!(changed.data["seq"], 7);
    assert!(changed.text.contains(r#""seq":7"#));
    assert!(!format!("{changed:?}").contains("example"));
    let bare = live.next().await.unwrap();
    assert_eq!((bare.kind.as_str(), bare.data.is_null()), ("products.changed", true));
}

#[tokio::test]
async fn every_close_code_says_what_to_do() {
    for (code, reason, comes_back) in [
        (Some(4001), LiveEndReason::SessionEnded, false),
        (Some(4002), LiveEndReason::SignalsMissed, true),
        (Some(4003), LiveEndReason::Replaced, false),
        (Some(1008), LiveEndReason::Refused, true),
        (Some(1001), LiveEndReason::Broken, true),
        (None, LiveEndReason::Broken, true),
    ] {
        let (_client, line, mut live) = connected().await;
        line.say(Ok(LiveEvent::Closed(code)));

        let end = live.next().await.unwrap_err();

        assert_eq!(end, ended(reason, code));
        assert_eq!(end.comes_back(), comes_back, "{code:?}");
        assert!(*line.said_goodbye.lock().unwrap(), "the close is answered");
        assert_eq!(live.next().await.unwrap_err(), end, "the same end again");
        assert_eq!(live.ack(1).await.unwrap_err(), end);
        assert_eq!(live.close().await.unwrap_err(), end);
    }
}

#[tokio::test(start_paused = true)]
async fn silence_ends_it_and_a_ping_is_no_silence() {
    let (_client, line, mut live) = connected().await;
    let began = Instant::now();
    let pinging = tokio::spawn({
        let line = line.clone();
        async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_secs(30)).await;
                line.say(Ok(LiveEvent::Alive));
            }
        }
    });

    assert_eq!(live.next().await.unwrap_err(), ended(LiveEndReason::Silent, None));
    pinging.await.unwrap();
    assert_eq!(began.elapsed().as_secs(), 120 + 75);
}

#[tokio::test(start_paused = true)]
async fn what_waited_while_the_caller_was_away_is_read_first() {
    let (_client, line, mut live) = connected().await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    let speaking = tokio::spawn({
        let line = line.clone();
        async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            line.say_text(r#"{"type":"wake","data":{"seq":3}}"#);
        }
    });
    assert_eq!(live.next().await.unwrap().kind, "wake");
    speaking.await.unwrap();

    // Asking again and again does not put the end off again and again.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let began = Instant::now();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(2), live.next()).await {
            Ok(came) => break came.unwrap_err(),
            Err(_) => assert!(began.elapsed() < Duration::from_secs(60)),
        }
    };
    assert_eq!(end.reason, LiveEndReason::Silent);
}

#[tokio::test(start_paused = true)]
async fn the_time_the_device_slept_is_silence_too() {
    let night = Duration::from_secs(8 * 60 * 60);
    let (_client, line, mut live) = connected().await;
    live.sleep_for_test(night);
    let speaking = tokio::spawn({
        let line = line.clone();
        async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            line.say_text(r#"{"type":"wake","data":{"seq":3}}"#);
        }
    });
    assert_eq!(live.next().await.unwrap().kind, "wake", "what waited is read first");
    speaking.await.unwrap();

    // It was heard, so it is alive for as long as ever.
    let waiting = tokio::time::timeout(Duration::from_secs(60), live.next()).await;
    assert!(waiting.is_err());

    live.sleep_for_test(night);
    let began = Instant::now();
    assert_eq!(live.next().await.unwrap_err(), ended(LiveEndReason::Silent, None));
    assert_eq!(began.elapsed().as_secs(), 5);
}

#[tokio::test]
async fn a_change_of_session_ends_it_and_hands_out_nothing_more() {
    let (client, line, mut live) = connected().await;
    let changing = async {
        tokio::task::yield_now().await;
        client.set_authentication("other-token", "account-b").unwrap();
        line.say_text(r#"{"type":"records.changed"}"#);
    };

    let (came, ()) = tokio::join!(live.next(), changing);

    assert_eq!(came.unwrap_err(), ended(LiveEndReason::SessionChanged, None));
    assert_eq!(
        Arc::strong_count(&line),
        2,
        "the socket is gone: the transport and this test are left"
    );
}

#[tokio::test]
async fn an_acknowledgement_that_cannot_leave_does_not_hide_why_it_ended() {
    let (_client, line, mut live) = connected().await;
    live.ack(41).await.unwrap();
    assert_eq!(*line.sent.lock().unwrap(), [r#"{"type":"ack","seq":41}"#]);

    *line.write_fails.lock().unwrap() = true;
    line.say(Ok(LiveEvent::Closed(Some(4003))));
    assert_eq!(live.ack(42).await.unwrap_err().reason, LiveEndReason::Broken);
    assert_eq!(live.next().await.unwrap_err().reason, LiveEndReason::Replaced);
}

#[tokio::test]
async fn closing_says_goodbye() {
    let (_client, line, live) = connected().await;
    live.close().await.unwrap();
    assert!(*line.said_goodbye.lock().unwrap());
}

#[tokio::test]
async fn a_refused_socket_is_an_error_with_its_code_and_a_401_ends_the_session() {
    let lines = Arc::new(Lines::default());
    let client = open_app(lines.clone());
    let refuse = |answer| *lines.refusal.lock().unwrap() = Some(answer);

    refuse(json_answer(
        429,
        &[("Retry-After", "9")],
        br#"{"error":"too_many_sockets"}"#.to_vec(),
    ));
    match client.product_live(listen()).await {
        Err(ClientError::Api(ApiError::Server(error))) => {
            assert!(error.is_code("too_many_sockets"));
            assert_eq!((error.status, error.retry_after()), (429, Some(9)));
        }
        other => panic!("{other:?}"),
    }

    refuse(json_answer(200, &[], b"{}".to_vec()));
    let no_socket = client.product_live(listen()).await;
    assert!(matches!(
        no_socket,
        Err(ClientError::Transport(TransportError::InvalidStream))
    ));

    let mut events = client.events().subscribe();
    refuse(json_answer(401, &[], br#"{"error":"device_revoked"}"#.to_vec()));
    let revoked = client.product_live(listen()).await;
    assert!(matches!(revoked, Err(ClientError::Api(ApiError::Server(_)))));
    assert!(client.device_revoked());
    let mut last = None;
    while let Ok(event) = events.try_recv() {
        last = Some(event);
    }
    assert_eq!(last, Some(EngineEvent::SessionExpired));
}

#[test]
fn only_the_answer_to_this_very_key_opens_a_socket() {
    // The example of RFC 6455, section 1.3.
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let answer = |accept: &str, more: &[(&str, &str)]| {
        let mut headers = vec![
            Header::new("upgrade", "WebSocket"),
            Header::new("connection", "keep-alive, Upgrade"),
            Header::new("sec-websocket-accept", accept),
        ];
        headers.extend(more.iter().map(|(name, value)| Header::new(*name, *value)));
        headers
    };
    let right = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    assert!(websocket_was_opened(&answer(right, &[]), key));
    assert!(!websocket_was_opened(&answer(right, &[]), &websocket_key()));
    assert!(!websocket_was_opened(&answer("other", &[]), key));
    assert!(!websocket_was_opened(
        &answer(right, &[("sec-websocket-accept", right)]),
        key
    ));
    assert!(!websocket_was_opened(
        &answer(right, &[("sec-websocket-extensions", "permessage-deflate")]),
        key
    ));
    assert!(!websocket_was_opened(&answer(right, &[])[1..], key));
}

/// The real transport and a real WebSocket server on this machine: the opening, a signal, a ping that is answered, an
/// acknowledgement and a close code.
#[tokio::test]
async fn a_real_socket_opens_speaks_and_closes() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let serving = tokio::spawn(async move {
        let (stream, _) = server.accept().await.unwrap();
        let mut opening = None;
        // The shape of the answer is the library's.
        #[allow(clippy::result_large_err)]
        let look = |request: &Opening, response: Response| -> Result<Response, ErrorResponse> {
            let session = request.headers().get("authorization").cloned();
            opening = Some((request.uri().to_string(), session));
            Ok(response)
        };
        let mut socket = accept_hdr_async(stream, look).await.unwrap();
        socket
            .send(Message::text(r#"{"type":"wake","data":{"seq":5}}"#))
            .await
            .unwrap();
        socket.send(Message::Ping(b"there?".to_vec().into())).await.unwrap();
        let mut heard = Vec::new();
        while heard.len() < 2 {
            heard.push(socket.next().await.unwrap().unwrap());
        }
        socket
            .close(Some(CloseFrame {
                code: CloseCode::from(4002),
                reason: "behind".into(),
            }))
            .await
            .unwrap();
        while let Some(Ok(_)) = socket.next().await {}
        (opening.unwrap(), heard)
    });
    let client = open_app(Arc::new(ReqwestTransport::new(&base).unwrap()));

    let mut live = client.product_live(listen()).await.unwrap();
    assert_eq!(live.next().await.unwrap().data["seq"], 5);
    live.ack(5).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), live.next())
        .await
        .unwrap();

    assert_eq!(end.unwrap_err(), ended(LiveEndReason::SignalsMissed, Some(4002)));
    let ((address, session), heard) = serving.await.unwrap();
    assert_eq!(address, "/api/v1/live?products=example");
    assert_eq!(session.unwrap(), "Bearer session-token");
    assert!(heard.contains(&Message::text(r#"{"type":"ack","seq":5}"#)));
    assert!(heard.contains(&Message::Pong(b"there?".to_vec().into())));
}
