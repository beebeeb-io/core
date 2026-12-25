//! What the crate of a product takes from this one: the client, its runtime, the keys of that product, and the way to
//! the files of the person.
//!
//! For Rust only. Nothing here is exported, so no key and no client reaches Swift or Kotlin, and the master key does not
//! reach the product either. Every key wipes itself when it is dropped.
//!
//! **Another account in between.** A key belongs to the account that was signed in when it was asked for. A product
//! reads [`NativeClientHandle::generation`] first and the key after it, and compares the generation again before it
//! sends or stores something made with that key. When it changed (a sign-out, a closed vault, another sign-in), the
//! product drops the key and asks for a new one.

use std::sync::Arc;

use beebeeb_client::work_files::WorkFiles;
use beebeeb_client::{Call, Client, ClientError, ClientRuntime, LockedAction, Session};
use beebeeb_core::CoreError;
use beebeeb_core::kdf::MasterKey;
use beebeeb_core::product_keys::{ProductKey, derive_product_key_for};
use beebeeb_records::{Product, RecordsError, RecordsKey};

use crate::services::map_client_error;
use crate::{CryptoError, MasterKeyHandle, NativeClientHandle, ServiceError, ServiceErrorKind};

impl MasterKeyHandle {
    /// The key of the product named by `slug` (`derive_product_key_for`). `InvalidInput`: no slug, or a handle that was
    /// cleared. An app that signs in through [`NativeClientHandle`] asks that one: it knows whether the app is locked.
    pub fn product_key(&self, slug: &str) -> Result<ProductKey, CryptoError> {
        self.with_key(|master| derive_product_key_for(master, slug))?
            .map_err(Into::into)
    }

    /// The key that seals the records of `product`, for `beebeeb_records::RunConfig`. `InvalidInput` for a handle that
    /// was cleared.
    pub fn records_key(&self, product: &Product) -> Result<RecordsKey, CryptoError> {
        self.with_key(|master| RecordsKey::derive(master, product))?
            .map_err(|error| CryptoError::InvalidInput {
                detail: error.code().into(),
            })
    }
}

impl NativeClientHandle {
    /// The client of this app, with its session, its lock and its account generation.
    pub fn client(&self) -> Arc<Client> {
        self.client.clone()
    }

    /// The runtime the client's calls run on. A task that runs on it keeps `runtime().handle()` and never the runtime
    /// itself: the last one to drop a runtime may not be one of its own tasks.
    pub fn runtime(&self) -> ClientRuntime {
        self.runtime.clone()
    }

    /// The key of the product named by `slug` for the account that is signed in. No key, but `SessionRequired` when
    /// nobody is, `ScreenLocked` or `VaultClosed` when the app is locked, `InvalidInput` for what is no slug, and
    /// `Unavailable` when the account changed meanwhile.
    pub fn product_key(&self, slug: &str) -> Result<ProductKey, ServiceError> {
        self.key_of_account(|master| {
            derive_product_key_for(master, slug).map_err(|error| match error {
                CoreError::InvalidInput(_) => ServiceErrorKind::InvalidInput,
                _ => ServiceErrorKind::Crypto,
            })
        })
    }

    /// The key that seals the records of `product`, for `beebeeb_records::RunConfig`. The errors are those of
    /// [`Self::product_key`].
    pub fn records_key(&self, product: &Product) -> Result<RecordsKey, ServiceError> {
        self.key_of_account(|master| {
            RecordsKey::derive(master, product).map_err(|error| match error {
                RecordsError::BadInput => ServiceErrorKind::InvalidInput,
                _ => ServiceErrorKind::Crypto,
            })
        })
    }

    /// The session for the calls a person drives, such as `Client::get_file_record`. A session holds the account key, so it
    /// is given out as `Client::session_key` is: `ScreenLocked` or `VaultClosed` while the app is locked,
    /// `SessionRequired` when nobody is signed in, `Unavailable` when another account is on its way in. Ask for it at
    /// every call and keep none: one that is kept outlives the lock. The work of a product has [`Self::work_files`].
    pub fn person_session(&self) -> Result<Arc<Session>, ServiceError> {
        self.client
            .check_call(Call::Person(LockedAction::UseKey))
            .map_err(map_client_error)?;
        let session = self.session()?;
        let account = self.client.account_id().map_err(session_error)?;
        if account != session.owner() {
            return Err(map_client_error(ClientError::StaleAccount));
        }
        Ok(session)
    }

    /// The files of one folder for the work of a product: a backup at night, while the screen is locked. It gives out no
    /// key and no session, and never reaches Swift or Kotlin; see `beebeeb_client::work_files` for what it may. For one
    /// run: after a sign-out or another sign-in it answers `StaleAccount`. `SessionRequired` when nobody is signed in,
    /// `VaultClosed` on a closed vault, `InvalidInput` without a folder.
    pub fn work_files(&self, folder_id: &str) -> Result<WorkFiles, ServiceError> {
        if folder_id.is_empty() {
            return Err(ServiceError::new(ServiceErrorKind::InvalidInput));
        }
        WorkFiles::new(self.client.clone(), folder_id).map_err(session_error)
    }

    /// `session_key` asks the lock and copies the key of one account in one step; the copy is wiped at the end.
    fn key_of_account<K>(
        &self,
        derive: impl FnOnce(&MasterKey) -> Result<K, ServiceErrorKind>,
    ) -> Result<K, ServiceError> {
        let session = self.client.session_key().map_err(session_error)?;
        let key = derive(session.master_key()).map_err(ServiceError::new)?;
        if !session.is_current(&self.client) {
            return Err(map_client_error(ClientError::StaleAccount));
        }
        Ok(key)
    }
}

/// Nobody signed in is no refused sign-in here.
fn session_error(error: ClientError) -> ServiceError {
    match error {
        ClientError::InvalidAuthentication => ServiceError::new(ServiceErrorKind::SessionRequired),
        error => map_client_error(error),
    }
}

#[cfg(test)]
mod tests {
    use beebeeb_client::{MemorySecretStore, SecretStore};

    use super::*;
    use crate::{NativeClientConfiguration, RuntimeProfile};

    const APP: &str = "io.beebeeb.test";

    fn native() -> Arc<NativeClientHandle> {
        NativeClientHandle::new(
            NativeClientConfiguration {
                api_base: "http://127.0.0.1:1".into(),
                client_name: "test".into(),
                client_version: "0".into(),
                app_id: APP.into(),
                keychain_service: APP.into(),
                keychain_access_group: String::new(),
                runtime_profile: RuntimeProfile::Lightweight,
            },
            None,
        )
        .unwrap()
    }

    /// The store of a device after a sign-in.
    fn signed_in(owner: &str, master: u8) -> MemorySecretStore {
        let store = MemorySecretStore::default();
        let entries: [(&str, &[u8]); 5] = [
            ("session.owner", owner.as_bytes()),
            ("session.app_ids", br#"["io.beebeeb.test"]"#),
            ("session.token.io.beebeeb.test", b"token"),
            ("session.api_url", b"http://127.0.0.1:1"),
            ("session.master_key", &[master; 32]),
        ];
        for (name, value) in entries {
            store.set(name, value).unwrap();
        }
        store
    }

    fn session(owner: &str, master: u8) -> Session {
        Session::load_for_user(&signed_in(owner, master), owner, APP)
            .unwrap()
            .unwrap()
    }

    fn handle(master: u8) -> Arc<MasterKeyHandle> {
        MasterKeyHandle::from_keychain_bytes(vec![master; 32]).unwrap()
    }

    #[test]
    fn a_handle_that_was_cleared_gives_no_records_key() {
        let product = Product::new("example").unwrap();
        let handle = handle(7);
        assert!(handle.records_key(&product).is_ok());
        *handle.inner.lock().unwrap() = None;
        assert!(matches!(
            handle.records_key(&product),
            Err(CryptoError::InvalidInput { .. })
        ));
    }

    #[test]
    fn a_handle_gives_the_key_of_a_product_and_refuses_what_is_no_slug() {
        let key = handle(7).product_key("example").unwrap();
        let expected = derive_product_key_for(&MasterKey::from_bytes([7; 32]), "example").unwrap();
        assert_eq!(key.as_bytes(), expected.as_bytes());
        assert!(matches!(
            handle(7).product_key("a/b"),
            Err(CryptoError::InvalidInput { .. })
        ));
    }

    #[test]
    fn nobody_signed_in_gives_no_key() {
        let native = native();
        let product = Product::new("example").unwrap();
        assert!(matches!(
            native.product_key("example"),
            Err(ServiceError::SessionRequired)
        ));
        assert!(matches!(
            native.records_key(&product),
            Err(ServiceError::SessionRequired)
        ));
    }

    #[test]
    fn the_key_is_of_the_account_that_is_signed_in_and_the_generation_tells_a_switch() {
        let native = native();
        native.client().set_session(&session("one", 7)).unwrap();
        let generation = native.generation();
        let one = native.product_key("example").unwrap();
        assert_eq!(one.as_bytes(), handle(7).product_key("example").unwrap().as_bytes());
        assert!(native.records_key(&Product::new("example").unwrap()).is_ok());
        assert!(matches!(native.product_key("2fa"), Err(ServiceError::InvalidInput)));
        assert_eq!(native.generation(), generation);

        native.client().set_session(&session("two", 8)).unwrap();
        assert_ne!(native.generation(), generation);
        let two = native.product_key("example").unwrap();
        assert_eq!(two.as_bytes(), handle(8).product_key("example").unwrap().as_bytes());
    }

    #[test]
    fn a_locked_screen_gives_no_session_to_a_person_and_lets_the_work_go_on() {
        let native = native();
        let store = signed_in("one", 7);
        assert!(matches!(native.person_session(), Err(ServiceError::SessionRequired)));
        assert!(matches!(
            native.work_files("folder"),
            Err(ServiceError::SessionRequired)
        ));

        let state = native.client().start_from_store(&store).unwrap();
        assert_eq!(state, beebeeb_api::flows::LockState::ScreenLocked);
        *native.session.lock().unwrap() = Some(Arc::new(session("one", 7)));
        assert!(matches!(native.person_session(), Err(ServiceError::ScreenLocked)));
        assert_eq!(native.work_files("folder").unwrap().account_id(), "one");
        assert!(matches!(native.work_files(""), Err(ServiceError::InvalidInput)));

        native.client().unlock_screen_platform_verified(&store).unwrap();
        assert_eq!(native.person_session().unwrap().owner(), "one");

        // The client has another account already, the session that is kept here is still the old one.
        native.client().set_session(&session("two", 8)).unwrap();
        assert!(matches!(native.person_session(), Err(ServiceError::Unavailable)));
    }

    #[test]
    fn a_locked_screen_of_an_adopted_session_gives_no_key_to_a_person_and_lets_the_work_go_on() {
        // The store of this handle fails off Apple, and nothing asks for it.
        let native = native();
        native.adopt_session("one".into(), "token".into(), handle(7)).unwrap();
        assert!(native.product_key("example").is_ok());
        assert!(native.records_key(&Product::new("example").unwrap()).is_ok());
        assert_eq!(native.person_session().unwrap().owner(), "one");

        native.lock_screen().unwrap();
        assert_eq!(
            native.client().lock_state(),
            beebeeb_api::flows::LockState::ScreenLocked
        );
        assert!(matches!(native.product_key("example"), Err(ServiceError::ScreenLocked)));
        assert!(matches!(
            native.records_key(&Product::new("example").unwrap()),
            Err(ServiceError::ScreenLocked)
        ));
        assert!(matches!(native.person_session(), Err(ServiceError::ScreenLocked)));
        assert_eq!(native.work_files("folder").unwrap().account_id(), "one");

        // A new token of the same session leaves the lock as it is.
        native.adopt_session("one".into(), "renewed".into(), handle(7)).unwrap();
        assert_eq!(
            native.client().lock_state(),
            beebeeb_api::flows::LockState::ScreenLocked
        );
        assert!(matches!(native.product_key("example"), Err(ServiceError::ScreenLocked)));

        native.unlock_screen_platform_verified().unwrap();
        assert_eq!(native.client().lock_state(), beebeeb_api::flows::LockState::Open);
        assert!(native.product_key("example").is_ok());
        assert_eq!(native.person_session().unwrap().owner(), "one");

        // Again from Open is refused and changes nothing; a dropped session locks nothing.
        assert!(matches!(
            native.unlock_screen_platform_verified(),
            Err(ServiceError::Unavailable)
        ));
        native.drop_adopted_session().unwrap();
        assert_eq!(native.client().lock_state(), beebeeb_api::flows::LockState::SignedOut);
        assert!(matches!(native.lock_screen(), Err(ServiceError::Unavailable)));
        assert!(matches!(
            native.unlock_screen_platform_verified(),
            Err(ServiceError::Unavailable)
        ));
    }

    #[test]
    fn a_session_the_app_keeps_itself_signs_in_and_a_new_token_of_it_ends_nothing() {
        // The store of this handle fails off Apple, and nothing asks for it.
        let native = native();
        let adopt =
            |account: &str, token: &str, master: u8| native.adopt_session(account.into(), token.into(), handle(master));
        let generation = adopt("one", "token", 7).unwrap();
        assert_eq!(native.generation(), generation);
        assert_eq!(native.person_session().unwrap().owner(), "one");
        assert!(native.product_key("example").is_ok());
        assert!(native.records_key(&Product::new("example").unwrap()).is_ok());
        assert_eq!(native.work_files("folder").unwrap().account_id(), "one");

        assert_eq!(adopt("one", "renewed", 7).unwrap(), generation);
        assert_eq!(native.person_session().unwrap().owner(), "one");
        assert_ne!(adopt("one", "renewed", 8).unwrap(), generation, "another key");
        assert_ne!(adopt("two", "renewed", 8).unwrap(), generation, "another account");
        assert_eq!(native.person_session().unwrap().owner(), "two");
    }

    #[test]
    fn a_session_without_an_account_a_token_or_a_key_is_refused_and_changes_nothing() {
        let native = native();
        let cleared = handle(7);
        *cleared.inner.lock().unwrap() = None;
        for (account, token, key) in [
            ("", "token", handle(7)),
            ("one", "", handle(7)),
            ("one", "token", cleared),
        ] {
            assert!(matches!(
                native.adopt_session(account.into(), token.into(), key),
                Err(ServiceError::InvalidInput)
            ));
        }
        assert_eq!(native.generation(), 0);
        assert!(matches!(native.person_session(), Err(ServiceError::SessionRequired)));
    }

    #[test]
    fn dropping_that_session_leaves_nothing_of_it_here() {
        let native = native();
        let generation = native.adopt_session("one".into(), "token".into(), handle(7)).unwrap();
        assert!(native.drop_adopted_session().unwrap() > generation);
        assert!(matches!(native.person_session(), Err(ServiceError::SessionRequired)));
        assert!(matches!(
            native.product_key("example"),
            Err(ServiceError::SessionRequired)
        ));
        assert!(matches!(
            native.work_files("folder"),
            Err(ServiceError::SessionRequired)
        ));
        // Again does no harm, and the same session can come back.
        native.drop_adopted_session().unwrap();
        native.adopt_session("one".into(), "token".into(), handle(7)).unwrap();
        assert!(native.product_key("example").is_ok());
    }
}
