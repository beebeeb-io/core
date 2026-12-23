//! What the crate of a product takes from this one: the client, its runtime, and the keys of that product.
//!
//! For Rust only. Nothing here is exported, so no key and no client reaches Swift or Kotlin, and the master key does not
//! reach the product either. Every key wipes itself when it is dropped.
//!
//! **Another account in between.** A key belongs to the account that was signed in when it was asked for. A product
//! reads [`NativeClientHandle::generation`] first and the key after it, and compares the generation again before it
//! sends or stores something made with that key. When it changed (a sign-out, a closed vault, another sign-in), the
//! product drops the key and asks for a new one.

use std::sync::Arc;

use beebeeb_client::{Client, ClientError, ClientRuntime};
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

    /// `session_key` asks the lock and copies the key of one account in one step; the copy is wiped at the end.
    fn key_of_account<K>(
        &self,
        derive: impl FnOnce(&MasterKey) -> Result<K, ServiceErrorKind>,
    ) -> Result<K, ServiceError> {
        let session = self.client.session_key().map_err(|error| match error {
            ClientError::InvalidAuthentication => ServiceError::new(ServiceErrorKind::SessionRequired),
            error => map_client_error(error),
        })?;
        let key = derive(session.master_key()).map_err(ServiceError::new)?;
        if !session.is_current(&self.client) {
            return Err(map_client_error(ClientError::StaleAccount));
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use beebeeb_client::{MemorySecretStore, SecretStore, Session};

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

    /// A session as a sign-in leaves it in the store of the device.
    fn session(owner: &str, master: u8) -> Session {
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
        Session::load_for_user(&store, owner, APP).unwrap().unwrap()
    }

    fn handle(master: u8) -> Arc<MasterKeyHandle> {
        MasterKeyHandle::from_keychain_bytes(vec![master; 32]).unwrap()
    }

    #[test]
    fn a_handle_that_was_cleared_gives_no_records_key() {
        let product = Product::new("twofa").unwrap();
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
        let key = handle(7).product_key("twofa").unwrap();
        let expected = derive_product_key_for(&MasterKey::from_bytes([7; 32]), "twofa").unwrap();
        assert_eq!(key.as_bytes(), expected.as_bytes());
        assert!(matches!(
            handle(7).product_key("a/b"),
            Err(CryptoError::InvalidInput { .. })
        ));
    }

    #[test]
    fn nobody_signed_in_gives_no_key() {
        let native = native();
        let product = Product::new("twofa").unwrap();
        assert!(matches!(
            native.product_key("twofa"),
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
        let one = native.product_key("twofa").unwrap();
        assert_eq!(one.as_bytes(), handle(7).product_key("twofa").unwrap().as_bytes());
        assert!(native.records_key(&Product::new("twofa").unwrap()).is_ok());
        assert!(matches!(native.product_key("2fa"), Err(ServiceError::InvalidInput)));
        assert_eq!(native.generation(), generation);

        native.client().set_session(&session("two", 8)).unwrap();
        assert_ne!(native.generation(), generation);
        let two = native.product_key("twofa").unwrap();
        assert_eq!(two.as_bytes(), handle(8).product_key("twofa").unwrap().as_bytes());
    }
}
