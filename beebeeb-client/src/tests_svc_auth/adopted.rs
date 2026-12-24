//! A session the host keeps itself: in and out of the process without a store, and a renewed token that ends nothing.

use beebeeb_api::flows::LockState;

use super::lock::*;
use super::*;
use crate::session::LOCK_VAULT_CLOSED;
use crate::work_files::WorkFiles;

const API: &str = "https://api.example";
const OTHER: &str = "7f9e2d14-3a6b-4c8d-8e1f-2b4a6c8d0e12";

fn adopt(client: &Client, account: &str, token: &str, key: u8) -> Result<u64, ClientError> {
    client
        .adopt_session(
            API,
            account,
            Zeroizing::new(token.to_owned()),
            MasterKey::from_bytes([key; 32]),
        )
        .map(|(session, generation)| {
            assert_eq!((session.owner(), session.generation()), (account, generation));
            generation
        })
}

fn app(server: &Arc<LockServer>) -> Arc<Client> {
    Arc::new(Client::new(config(false), server.clone()).unwrap())
}

fn tokens_sent(server: &LockServer) -> Vec<String> {
    server
        .requests()
        .iter()
        .map(|request| request.header("Authorization").unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test]
async fn an_adopted_session_works_until_it_is_dropped_and_then_all_its_work_has_ended() {
    let server = LockServer::new();
    let client = app(&server);
    let generation = adopt(&client, OWNER, STORED_TOKEN, 1).unwrap();
    assert_eq!(client.generation(), generation);
    let key = client.session_key().unwrap();
    let work = WorkFiles::new(client.clone(), "folder").unwrap();
    client.execute(&beebeeb_api::routes::auth::me(), &()).await.unwrap();
    assert_eq!(tokens_sent(&server), [format!("Bearer {STORED_TOKEN}")]);

    let mut events = client.events().subscribe();
    let after = client.drop_adopted_session().unwrap();
    assert!(after > generation);
    assert!(!key.is_current(&client));
    assert!(matches!(client.session_key(), Err(ClientError::InvalidAuthentication)));
    let refused = work.list_page(None, 10).await;
    assert!(
        matches!(
            refused,
            Err(crate::work_files::WorkFilesError::Client(ClientError::StaleAccount))
        ),
        "{refused:?}"
    );
    let events = drained(&mut events);
    assert_eq!(count_of(&events, &EngineEvent::WorkStopped), 1);
    assert_eq!(count_of(&events, &EngineEvent::AccountChanged { generation: after }), 1);
    assert_eq!(server.requests().len(), 1, "dropping it sends nothing");
}

/// The refusal of the old token comes in after the new one is there. It says nothing about the session, not even when it
/// says that the device was signed out.
#[tokio::test]
async fn a_renewed_token_keeps_the_work_and_a_late_refusal_of_the_old_one_ends_nothing() {
    let server = LockServer::new();
    server.refuse(ME, 401, "device_revoked");
    let client = app(&server);
    let generation = adopt(&client, OWNER, STORED_TOKEN, 1).unwrap();
    let key = client.session_key().unwrap();
    let work = WorkFiles::new(client.clone(), "folder").unwrap();
    let mut events = client.events().subscribe();
    let renewing = client.clone();
    server.on_request(move |_| {
        assert_eq!(adopt(&renewing, OWNER, NEW_TOKEN, 1).unwrap(), generation);
    });

    assert!(client.execute(&beebeeb_api::routes::auth::me(), &()).await.is_err());
    assert!(!client.device_revoked());
    assert!(drained(&mut events).is_empty());
    assert!(key.is_current(&client));
    // The work goes on, with the new token. This server knows no folders.
    assert!(!matches!(
        work.list_page(None, 10).await,
        Err(crate::work_files::WorkFilesError::Client(ClientError::StaleAccount))
    ));

    // From here on the token in the process is the one that is refused, and that is news.
    assert!(client.execute(&beebeeb_api::routes::auth::me(), &()).await.is_err());
    assert_eq!(
        tokens_sent(&server),
        [
            format!("Bearer {STORED_TOKEN}"),
            format!("Bearer {NEW_TOKEN}"),
            format!("Bearer {NEW_TOKEN}")
        ]
    );
    assert!(client.device_revoked());
    assert_eq!(count_of(&drained(&mut events), &EngineEvent::SessionExpired), 1);

    // Signing in again after that is a renewal as well.
    assert_eq!(adopt(&client, OWNER, "signed-in-again", 1).unwrap(), generation);
    assert!(!client.device_revoked());
    assert!(key.is_current(&client));
}

#[test]
fn another_account_or_another_key_is_a_new_session() {
    let client = app(&LockServer::new());
    let first = adopt(&client, OWNER, STORED_TOKEN, 1).unwrap();
    let another_key = adopt(&client, OWNER, STORED_TOKEN, 2).unwrap();
    assert!(another_key > first);
    let another_account = adopt(&client, OTHER, STORED_TOKEN, 2).unwrap();
    assert!(another_account > another_key);
    assert_eq!(client.account_id().unwrap(), OTHER);

    for (account, token) in [("", STORED_TOKEN), (OWNER, "")] {
        assert!(matches!(
            adopt(&client, account, token, 1),
            Err(ClientError::InvalidAuthentication)
        ));
    }
    assert_eq!(client.generation(), another_account);
}

#[test]
fn a_closed_vault_adopts_nothing() {
    let store = store_with_session();
    store.set(LOCK_VAULT_CLOSED, b"1").unwrap();
    let client = app(&LockServer::new());
    assert_eq!(client.start_from_store(&store).unwrap(), LockState::VaultClosed);
    assert!(matches!(
        adopt(&client, OWNER, NEW_TOKEN, 1),
        Err(ClientError::VaultClosed)
    ));
    assert!(client.held_key().is_err());
}

/// The caller took the session of one account, and another one came in before its request went out.
#[tokio::test]
async fn a_call_with_the_key_of_the_account_before_never_goes_out_on_the_next_one() {
    let server = LockServer::new();
    let client = app(&server);
    let (before, _) = client
        .adopt_session(
            API,
            OWNER,
            Zeroizing::new(STORED_TOKEN.to_owned()),
            MasterKey::from_bytes([1; 32]),
        )
        .unwrap();
    adopt(&client, OTHER, "the-other-token", 2).unwrap();

    let refused = client.create_folder(&before, "folder", None, None).await;
    assert!(
        matches!(
            refused,
            Err(crate::files::FileServiceError::Client(ClientError::StaleAccount))
        ),
        "{refused:?}"
    );
    let mut engine = beebeeb_core::sync::SyncEngine::new("device-1".into());
    let refused = client.refresh_sync_snapshot(&before, &mut engine).await;
    assert!(
        matches!(
            refused,
            Err(crate::sync::SyncLoopError::Client(ClientError::StaleAccount))
        ),
        "{refused:?}"
    );
    assert!(server.requests().is_empty(), "nothing went out");
}
