//! Uploads whose sender breaks off, whose session is gone at the server, or that are ended.

use std::sync::{Arc, Mutex};

use beebeeb_api::{Answer, Request};
use beebeeb_core::kdf::MasterKey;
use beebeeb_store::{Store, TransferState};
use serde_json::{Value, json};

use crate::test_support::json_answer;
use crate::uploads::{
    BackgroundFailure, NetworkKind, TransferFinished, TransferRequest, UploadRequest, UploadService, UploadServiceError,
};
use crate::{Client, ClientConfig, TransferCall, Transport, TransportError, TransportFuture};

/// Longer than nothing may be heard of a sender.
const LATER: i64 = 700_000;

#[derive(Default)]
struct Server {
    sessions: Mutex<Vec<String>>,
    paths: Mutex<Vec<String>>,
    /// Every session is gone by the time its token is asked for.
    forgets: Mutex<bool>,
    offline: Mutex<bool>,
}

impl Server {
    fn count(&self, end: &str) -> usize {
        self.paths
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.ends_with(end))
            .count()
    }

    fn answer(&self, request: &Request) -> Result<Answer, TransportError> {
        let path = request.path();
        self.paths.lock().unwrap().push(path.to_owned());
        if *self.offline.lock().unwrap() {
            return Err(TransportError::Network);
        }
        let ok = |body: Value| Ok(json_answer(200, &[], serde_json::to_vec(&body).unwrap()));
        let gone = || Ok(json_answer(404, &[], br#"{"error":"not_found"}"#.to_vec()));
        if path == "/api/v1/uploads/init" {
            let body: Value = serde_json::from_slice(request.body()).unwrap();
            let mut sessions = self.sessions.lock().unwrap();
            sessions.push(body["file_id"].as_str().unwrap().to_owned());
            return ok(json!({
                "upload_session_id": format!("session-{}", sessions.len()),
                "file_id": body["file_id"],
                "chunk_size_bytes": 8,
                "chunk_count": body["file_size_bytes"].as_u64().unwrap().div_ceil(8),
            }));
        }
        if let Some(session) = path
            .strip_prefix("/api/v1/uploads/")
            .and_then(|rest| rest.strip_suffix("/token"))
        {
            if *self.forgets.lock().unwrap() {
                return gone();
            }
            return ok(json!({
                "token": "scoped", "upload_session_id": session, "expires_at": "2099-01-01T00:00:00Z"
            }));
        }
        if path.ends_with("/complete") {
            return ok(json!({}));
        }
        // An abandon too: what is not there can't be ended.
        gone()
    }
}

impl Transport for Server {
    fn send<'a>(&'a self, request: Request, _max_response_bytes: usize) -> TransportFuture<'a> {
        Box::pin(async move { self.answer(&request) })
    }

    /// A line on which no answer ever comes.
    fn send_transfer<'a>(&'a self, call: TransferCall, _max_response_bytes: usize) -> TransportFuture<'a> {
        self.paths.lock().unwrap().push(call.url().to_owned());
        Box::pin(std::future::pending())
    }
}

struct App {
    server: Arc<Server>,
    client: Arc<Client>,
    store: Arc<Mutex<Store>>,
    uploads: UploadService,
    root: tempfile::TempDir,
}

fn app() -> App {
    let server = Arc::new(Server::default());
    let client = Arc::new(Client::new(ClientConfig::for_tests(), server.clone()).unwrap());
    client.set_authentication("token", "owner").unwrap();
    let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
    let root = tempfile::tempdir().unwrap();
    let uploads = UploadService::new_for_test(
        client.clone(),
        store.clone(),
        Arc::new(MasterKey::from_bytes([7; 32])),
        root.path().join("staging"),
    )
    .unwrap();
    App {
        server,
        client,
        store,
        uploads,
        root,
    }
}

impl App {
    /// Two pieces.
    fn queue(&self, name: &str, in_process: bool) -> i64 {
        let source = self.root.path().join(name);
        std::fs::write(&source, b"sixteen bytes ok").unwrap();
        let mut request = UploadRequest::new(source, name, None, None);
        request.in_process = in_process;
        self.uploads.enqueue_work(request, 1).unwrap()
    }

    /// What is left of the app when its process was ended.
    fn start_again(&mut self) {
        self.uploads = UploadService::new(
            self.client.clone(),
            self.store.clone(),
            self.root.path().join("staging"),
        )
        .unwrap();
    }

    async fn next(&self, now_ms: i64) -> Option<(i64, Vec<TransferRequest>)> {
        self.uploads.next_transfers(8, NetworkKind::WiFi, now_ms).await.unwrap()
    }

    async fn answered(&self, id: i64, piece: &TransferRequest, status: u16, now_ms: i64) -> TransferFinished {
        self.uploads
            .transfer_finished(id, &piece.ticket, status, None, None, &[], now_ms)
            .await
            .unwrap()
    }

    fn state(&self, id: i64) -> (TransferState, u32) {
        let transfer = self.store.lock().unwrap().transfer(id).unwrap().unwrap();
        (transfer.state, transfer.attempts)
    }

    fn saved(&self, id: i64) -> Value {
        let transfer = self.store.lock().unwrap().transfer(id).unwrap().unwrap();
        serde_json::from_slice(&transfer.payload).unwrap()
    }
}

fn paths(pieces: &[TransferRequest]) -> Vec<std::path::PathBuf> {
    pieces.iter().map(|piece| piece.body_path.clone()).collect()
}

#[tokio::test]
async fn an_upload_of_this_process_goes_on_after_a_start() {
    let mut app = app();
    let id = app.queue("backup", true);
    let (_, before) = app.next(2).await.unwrap();
    assert_eq!(before.len(), 2);

    app.start_again();
    let (again, pieces) = app.next(3).await.unwrap();
    assert_eq!((again, paths(&pieces)), (id, paths(&before)));

    assert_eq!(app.answered(id, &before[0], 200, 4).await, TransferFinished::Ignored);
    for piece in &pieces {
        assert!(matches!(
            app.answered(id, piece, 200, 4).await,
            TransferFinished::Committed { .. }
        ));
    }
    app.next(5).await;
    assert_eq!(app.state(id), (TransferState::Succeeded, 0));
    assert_eq!(app.server.count("/init"), 1, "it went on, it did not begin again");
}

#[tokio::test]
async fn a_sender_that_stops_within_a_run_is_given_up_when_nothing_is_heard() {
    let app = app();
    let id = app.queue("backup", true);
    let (_, before) = app.next(2).await.unwrap();
    app.answered(id, &before[0], 200, 3).await;
    let (_, waiting) = app.next(4).await.unwrap();
    assert!(waiting.is_empty(), "the sender may still be at it");

    let (_, pieces) = app.next(LATER).await.unwrap();
    assert_eq!(paths(&pieces), paths(&before[1..]));
    assert_ne!(pieces[0].ticket, before[1].ticket);
}

#[tokio::test]
async fn the_queue_of_a_phone_keeps_its_tickets_over_a_start() {
    let mut app = app();
    let id = app.queue("photo", false);
    let (_, pieces) = app.next(2).await.unwrap();
    let saved = app.saved(id);
    for added in ["in_process", "restarts", "lost_sessions"] {
        assert!(saved.get(added).is_none(), "{added}: written as before");
    }

    app.start_again();
    assert!(app.next(3).await.is_none());
    let (_, again) = app.next(LATER).await.unwrap();
    assert!(again.is_empty());
    assert!(matches!(
        app.answered(id, &pieces[1], 200, LATER).await,
        TransferFinished::Committed { index: 1 }
    ));
}

/// Without the mark on the request: sending it is enough.
#[tokio::test]
async fn a_piece_that_the_client_sends_marks_its_upload_and_is_not_handed_out_twice() {
    let mut app = app();
    let id = app.queue("backup", false);
    let (_, pieces) = app.next(2).await.unwrap();
    let sending = tokio::spawn({
        let (client, piece) = (app.client.clone(), pieces[0].clone());
        async move { client.send_transfer(&piece).await }
    });
    while app.server.count("/chunks/0") == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(app.saved(id)["in_process"], true);

    let (_, again) = app.next(LATER).await.unwrap();
    assert_eq!(paths(&again), paths(&pieces[1..]), "the first one is still on its way");

    sending.abort();
    let _ = sending.await;
    app.start_again();
    let (_, again) = app.next(LATER + 1).await.unwrap();
    assert_eq!(paths(&again), paths(&pieces));
}

#[tokio::test]
async fn an_upload_that_waits_lets_the_next_one_go() {
    let app = app();
    let first = app.queue("first", false);
    let second = app.queue("second", false);
    let (_, pieces) = app.next(2).await.unwrap();
    app.answered(first, &pieces[0], 200, 3).await;

    let (id, pieces) = app.next(4).await.unwrap();
    assert_eq!((id, pieces.len()), (second, 2));
    app.answered(second, &pieces[0], 200, 5).await;

    let tokens = app.server.count("/token");
    let (id, pieces) = app.next(6).await.unwrap();
    assert_eq!((id, pieces.len()), (first, 0), "all of them wait");
    assert_eq!(app.server.count("/token"), tokens);
}

#[tokio::test]
async fn a_session_that_is_gone_when_its_token_is_asked_for_begins_again_and_not_for_ever() {
    let app = app();
    let id = app.queue("backup", true);
    *app.server.forgets.lock().unwrap() = true;
    for again in 1..=5 {
        assert!(matches!(
            app.uploads.next_transfers(8, NetworkKind::WiFi, 1 + again).await,
            Err(UploadServiceError::SourceChangedRestarted)
        ));
        assert_eq!(app.state(id), (TransferState::Queued, 0));
    }
    assert!(matches!(
        app.uploads.next_transfers(8, NetworkKind::WiFi, 10).await,
        Err(UploadServiceError::Client(_))
    ));
    assert_eq!(app.state(id).0, TransferState::Failed);
    let sessions = app.server.sessions.lock().unwrap().clone();
    assert_eq!(sessions.len(), 6);
    assert!(sessions.iter().all(|file_id| *file_id == sessions[0]));
}

#[tokio::test]
async fn a_piece_without_a_session_begins_the_upload_again_and_old_answers_are_ignored() {
    let app = app();
    let id = app.queue("backup", true);
    let (_, before) = app.next(2).await.unwrap();
    assert!(matches!(
        app.uploads
            .transfer_finished(id, &before[0].ticket, 404, None, None, &[], 3)
            .await,
        Err(UploadServiceError::SourceChangedRestarted)
    ));
    assert_eq!(app.server.count("/upload/abandon"), 1);
    assert_eq!(app.answered(id, &before[1], 404, 3).await, TransferFinished::Ignored);

    let (_, pieces) = app.next(4).await.unwrap();
    assert_eq!(pieces.len(), 2);
    assert!(pieces[0].url.contains("session-2"));
    for old in &before {
        assert_eq!(app.answered(id, old, 200, 5).await, TransferFinished::Ignored);
    }
    assert_eq!(app.state(id), (TransferState::Running, 0));
    for piece in &pieces {
        app.answered(id, piece, 200, 6).await;
    }
    app.next(7).await;
    assert_eq!(app.state(id).0, TransferState::Succeeded);
}

#[tokio::test]
async fn a_piece_that_finds_no_session_time_after_time_fails_the_upload() {
    let app = app();
    let id = app.queue("backup", true);
    for again in 1..=6 {
        let (_, pieces) = app.next(1 + again).await.unwrap();
        let answer = app
            .uploads
            .transfer_finished(id, &pieces[0].ticket, 404, None, None, &[], 1 + again)
            .await;
        if again < 6 {
            assert!(matches!(answer, Err(UploadServiceError::SourceChangedRestarted)));
        } else {
            assert_eq!(
                answer.unwrap(),
                TransferFinished::Failed {
                    index: 0,
                    reason: BackgroundFailure::SessionExpired
                }
            );
        }
    }
    assert_eq!(app.state(id).0, TransferState::Failed);
}

#[tokio::test]
async fn an_abandoned_upload_is_over_here_first_and_then_at_the_server() {
    let app = app();
    let id = app.queue("backup", true);
    let (_, pieces) = app.next(2).await.unwrap();
    let file_id = app.server.sessions.lock().unwrap()[0].clone();

    *app.server.offline.lock().unwrap() = true;
    assert!(app.uploads.abandon(&file_id).await.is_err());
    assert_eq!(app.state(id).0, TransferState::Cancelled);
    assert!(!pieces[0].body_path.exists());
    assert_eq!(app.answered(id, &pieces[0], 200, 3).await, TransferFinished::Ignored);
    assert!(app.next(LATER).await.is_none());

    // Nothing is known of it here any more, and the server has nothing left of it either.
    *app.server.offline.lock().unwrap() = false;
    app.uploads.abandon(&file_id).await.unwrap();
    assert_eq!(app.server.count(&format!("/files/{file_id}/upload/abandon")), 2);
}

/// Three answers at the same time: the plan is read and written once each time, so no answer is lost.
#[tokio::test]
async fn three_answers_at_the_same_time_keep_every_piece() {
    let app = app();
    let source = app.root.path().join("three");
    std::fs::write(&source, b"0123456789abcdef01234567").unwrap();
    let mut request = UploadRequest::new(source, "three", None, None);
    request.in_process = true;
    let id = app.uploads.enqueue_work(request, 1).unwrap();
    let (_, pieces) = app.next(2).await.unwrap();
    assert_eq!(pieces.len(), 3);

    let (a, b, c) = tokio::join!(
        app.answered(id, &pieces[0], 200, 3),
        app.answered(id, &pieces[1], 200, 3),
        app.answered(id, &pieces[2], 200, 3),
    );
    let mut indices = Vec::new();
    for answer in [a, b, c] {
        match answer {
            TransferFinished::Committed { index } => indices.push(index),
            other => panic!("an answer was lost: {other:?}"),
        }
    }
    indices.sort_unstable();
    assert_eq!(indices, [0, 1, 2]);
    app.next(5).await;
    assert_eq!(app.state(id).0, TransferState::Succeeded);
}
