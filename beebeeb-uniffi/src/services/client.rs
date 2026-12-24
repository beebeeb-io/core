use super::*;

#[derive(Debug, Clone, uniffi::Record)]
pub struct EngineEventData {
    pub kind: String,
    pub generation: Option<u64>,
    pub file_id: Option<String>,
    pub observed: Option<u64>,
    pub highest: Option<u64>,
    pub sequence_id: Option<i64>,
    pub user_sequence: Option<i64>,
}

impl From<EngineEvent> for EngineEventData {
    fn from(value: EngineEvent) -> Self {
        let mut data = Self {
            kind: String::new(),
            generation: None,
            file_id: None,
            observed: None,
            highest: None,
            sequence_id: None,
            user_sequence: None,
        };
        match value {
            EngineEvent::AccountChanged { generation } => {
                data.kind = "account_changed".into();
                data.generation = Some(generation);
            }
            EngineEvent::AccountMismatch => data.kind = "account_mismatch".into(),
            EngineEvent::SessionExpired => data.kind = "session_expired".into(),
            EngineEvent::HandOff { .. } => data.kind = "hand_off".into(),
            EngineEvent::VersionRollback {
                file_id,
                observed,
                highest,
            } => {
                data.kind = "version_rollback".into();
                data.file_id = Some(file_id);
                data.observed = Some(observed);
                data.highest = Some(highest);
            }
            EngineEvent::SyncCaughtUp { seq_id, user_seq } => {
                data.kind = "sync_caught_up".into();
                data.sequence_id = Some(seq_id);
                data.user_sequence = Some(user_seq);
            }
            EngineEvent::WorkStopped => data.kind = "work_stopped".into(),
        }
        data
    }
}

#[derive(uniffi::Object)]
pub struct EventStreamHandle {
    runtime: ClientRuntime,
    receiver: Mutex<tokio::sync::broadcast::Receiver<EngineEvent>>,
}

#[uniffi::export]
impl EventStreamHandle {
    pub fn next(&self, timeout_ms: u64) -> Result<Option<EngineEventData>, ServiceError> {
        let mut receiver = self.receiver.lock().map_err(|_| ServiceError::unavailable())?;
        let wait = async {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), receiver.recv()).await {
                Ok(Ok(event)) => Ok(Some(event.into())),
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => Err(ServiceError::unavailable()),
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => Ok(None),
                Err(_) => Ok(None),
            }
        };
        self.runtime.block_on(wait)
    }
}

#[derive(uniffi::Object)]
pub struct NativeClientHandle {
    pub(crate) client: Arc<Client>,
    pub(crate) runtime: ClientRuntime,
    pub(crate) api_base: String,
    pub(crate) app_id: String,
    pub(crate) secret_store: Arc<KeychainSecretStore>,
    pub(crate) secret_access: Option<Box<dyn SecretStoreCallback>>,
    pub(crate) session: Mutex<Option<Arc<Session>>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NativeClientConfiguration {
    pub api_base: String,
    pub client_name: String,
    pub client_version: String,
    pub app_id: String,
    pub keychain_service: String,
    pub keychain_access_group: String,
    pub runtime_profile: RuntimeProfile,
}

impl NativeClientHandle {
    pub(crate) fn session(&self) -> Result<Arc<Session>, ServiceError> {
        self.session
            .lock()
            .map_err(|_| ServiceError::unavailable())?
            .clone()
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::SessionRequired))
    }

    /// Copies the key out of a handle for a session the host keeps itself. A cleared handle is
    /// `SessionRequired`.
    fn host_key(master_key: &MasterKeyHandle) -> Result<MasterKey, ServiceError> {
        master_key
            .with_key(|key| MasterKey::from_bytes(*key.to_bytes()))
            .map_err(|_| ServiceError::new(ServiceErrorKind::SessionRequired))
    }

    pub(crate) fn load_installed_session(&self, owner: &str) -> Result<(), ServiceError> {
        let session = Session::load_for_user(self.secret_store.as_ref(), owner, &self.app_id)
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::Storage))?;
        self.client.set_session(&session).map_err(map_client_error)?;
        *self.session.lock().map_err(|_| ServiceError::unavailable())? = Some(Arc::new(session));
        Ok(())
    }
}

#[uniffi::export]
impl NativeClientHandle {
    #[uniffi::constructor]
    pub fn new(
        configuration: NativeClientConfiguration,
        secret_access: Option<Box<dyn SecretStoreCallback>>,
    ) -> Result<Arc<Self>, ServiceError> {
        let app_id = configuration.app_id;
        let api_base = configuration.api_base;
        let config = ClientConfig::new(configuration.client_name, configuration.client_version, app_id.clone());
        let client = Arc::new(Client::with_reqwest(config, &api_base).map_err(map_client_error)?);
        let runtime = match configuration.runtime_profile {
            RuntimeProfile::Application => ClientRuntime::multi_thread(),
            RuntimeProfile::Lightweight => ClientRuntime::lightweight(),
        }
        .map_err(map_client_error)?;
        Ok(Arc::new(Self {
            client,
            runtime,
            api_base,
            app_id,
            secret_store: Arc::new(KeychainSecretStore::new(
                configuration.keychain_service,
                configuration.keychain_access_group,
            )),
            secret_access,
            session: Mutex::new(None),
        }))
    }

    /// A handle already signed in with a session that the host keeps itself, in a store of its
    /// own: built as [`Self::new`] with no secret access, then signed in with `set_session`, and
    /// the session kept here. The Keychain is never touched. The same rules as
    /// [`Self::adopt_session`] apply to the account, the token and the key.
    ///
    /// `SessionRequired`: an empty account or token, or a key handle that was cleared.
    #[uniffi::constructor]
    pub fn with_session(
        configuration: NativeClientConfiguration,
        user_id: String,
        token: String,
        master_key: Arc<MasterKeyHandle>,
    ) -> Result<Arc<Self>, ServiceError> {
        let token = Zeroizing::new(token);
        if user_id.is_empty() || token.is_empty() {
            return Err(ServiceError::new(ServiceErrorKind::SessionRequired));
        }
        let key = Self::host_key(master_key.as_ref())?;
        let handle = Self::new(configuration, None)?;
        let session = Session::from_host(&handle.api_base, token.to_string(), user_id, key)
            .map_err(|_| ServiceError::new(ServiceErrorKind::SessionRequired))?;
        handle.client.set_session(&session).map_err(map_client_error)?;
        *handle.session.lock().map_err(|_| ServiceError::unavailable())? = Some(Arc::new(session));
        Ok(handle)
    }

    /// A new token for the session of [`Self::with_session`], after a changed password. The same
    /// rules as [`Self::with_session`] apply to the token and the key, and another `user_id` than
    /// the one inside gives `SessionRequired`. Nothing changes on any refusal.
    pub fn replace_session(
        &self,
        user_id: String,
        token: String,
        master_key: Arc<MasterKeyHandle>,
    ) -> Result<(), ServiceError> {
        let token = Zeroizing::new(token);
        if user_id.is_empty() || token.is_empty() {
            return Err(ServiceError::new(ServiceErrorKind::SessionRequired));
        }
        let key = Self::host_key(master_key.as_ref())?;
        // Held to the end, so that the session here and the one in the client are never of two calls.
        let mut kept = self.session.lock().map_err(|_| ServiceError::unavailable())?;
        let current = kept
            .as_ref()
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::SessionRequired))?;
        if current.owner() != user_id {
            return Err(ServiceError::new(ServiceErrorKind::SessionRequired));
        }
        let session = Session::from_host(&self.api_base, token.to_string(), user_id, key)
            .map_err(|_| ServiceError::new(ServiceErrorKind::SessionRequired))?;
        self.client.set_session(&session).map_err(map_client_error)?;
        *kept = Some(Arc::new(session));
        Ok(())
    }

    pub fn load_session(&self, expected_user: String, app_id: String) -> Result<bool, ServiceError> {
        if self
            .secret_access
            .as_ref()
            .is_some_and(|callback| !callback.authorize_access("session".into()))
        {
            return Err(ServiceError::new(ServiceErrorKind::Storage));
        }
        let session = Session::load_for_user(self.secret_store.as_ref(), &expected_user, &app_id)
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?;
        let Some(session) = session else {
            return Ok(false);
        };
        self.client.set_session(&session).map_err(map_client_error)?;
        *self.session.lock().map_err(|_| ServiceError::unavailable())? = Some(Arc::new(session));
        Ok(true)
    }

    /// Signs this handle in with a session that the app keeps itself, in a store of its own, and returns the account
    /// generation. For an account package that does not use core's store: it calls this at every start and after every
    /// sign-in, and [`Self::drop_adopted_session`] when the session ends. Nothing is written to a store, and
    /// `secret_access` is not asked. `master_key` is copied; the caller may clear its handle afterwards.
    ///
    /// Call it again with each new token. With the same account and key the generation stays and all work goes on, on
    /// the new token. Another account or another key is a new generation, and work of the session before it ends.
    ///
    /// `InvalidInput`: an empty account or token, or a key handle that was cleared. `VaultClosed` on a closed vault.
    pub fn adopt_session(
        &self,
        account_id: String,
        token: String,
        master_key: Arc<MasterKeyHandle>,
    ) -> Result<u64, ServiceError> {
        let token = Zeroizing::new(token);
        if account_id.is_empty() || token.is_empty() {
            return Err(ServiceError::new(ServiceErrorKind::InvalidInput));
        }
        let key = master_key
            .with_key(|key| MasterKey::from_bytes(*key.to_bytes()))
            .map_err(|_| ServiceError::new(ServiceErrorKind::InvalidInput))?;
        // Held to the end, so that the session here and the one in the client are never of two calls.
        let mut kept = self.session.lock().map_err(|_| ServiceError::unavailable())?;
        let (session, generation) = self
            .client
            .adopt_session(&self.api_base, &account_id, token, key)
            .map_err(map_client_error)?;
        *kept = Some(Arc::new(session));
        Ok(generation)
    }

    /// Takes a session of [`Self::adopt_session`] out of this process, and returns the new account generation: the key
    /// is wiped, the event `work_stopped` goes out, and every `WorkFiles`, live socket and transfer of it ends. Nothing in
    /// a store is touched and nothing is sent: the app ends the session at the server and deletes what it keeps. It is
    /// the last step here on a device that somebody signed out, too, in place of [`Self::leave_revoked_device`].
    pub fn drop_adopted_session(&self) -> Result<u64, ServiceError> {
        let mut kept = self.session.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dropped = self.client.drop_adopted_session();
        // The session here holds the account key too. It goes whatever the client said.
        *kept = None;
        dropped.map_err(map_client_error)
    }

    pub fn generation(&self) -> u64 {
        self.client.generation()
    }

    /// Whether somebody signed this device out (`Client::device_revoked`). Read it when the event `session_expired` comes.
    /// True: what belongs to the account leaves this device: delete the data of the app, then call
    /// [`Self::leave_revoked_device`], or [`Self::drop_adopted_session`] for a session the app keeps itself. False: the session just ended; keep everything and ask to sign in. False again from
    /// the next sign-in or sign-out on.
    pub fn device_revoked(&self) -> bool {
        self.client.device_revoked()
    }

    /// The last step on a device that somebody signed out: call it when [`Self::device_revoked`] was true and the app
    /// deleted its own data of the account, then show signing in. It sends nothing. The session of this app goes, and
    /// with the last app on the device also the account key and the owner (`Client::leave_revoked_device`).
    ///
    /// After an error something may be left: call it again, also when `device_revoked` is false by then.
    pub fn leave_revoked_device(&self) -> Result<(), ServiceError> {
        // `secret_access` is not asked: a prompt that is refused may not keep the key on a device that may be lost.
        let left = self.client.leave_revoked_device(self.secret_store.as_ref());
        // The session here holds the account key too. It goes whatever the store said.
        *self.session.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        left.map_err(|_| ServiceError::new(ServiceErrorKind::Storage))
    }

    pub fn events(&self) -> Arc<EventStreamHandle> {
        Arc::new(EventStreamHandle {
            runtime: self.runtime.clone(),
            receiver: Mutex::new(self.client.events().subscribe()),
        })
    }

    pub fn auth(self: &Arc<Self>) -> Arc<AuthServiceHandle> {
        Arc::new(AuthServiceHandle { root: self.clone() })
    }

    pub fn files(self: &Arc<Self>) -> Arc<FileServiceHandle> {
        Arc::new(FileServiceHandle { root: self.clone() })
    }
}

#[derive(uniffi::Object)]
pub struct StoreHandle {
    pub(crate) store: Arc<Mutex<Store>>,
}

#[uniffi::export]
impl StoreHandle {
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, ServiceError> {
        let store = Store::open(path).map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?;
        Ok(Arc::new(Self {
            store: Arc::new(Mutex::new(store)),
        }))
    }

    pub fn prepare_for_suspension(&self) -> Result<(), ServiceError> {
        self.store
            .lock()
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?
            .prepare_for_suspension()
            .map_err(|_| ServiceError::new(ServiceErrorKind::Storage))
    }
}

pub(crate) fn copy_master_key(handle: &MasterKeyHandle) -> Result<Arc<MasterKey>, ServiceError> {
    handle
        .with_key(|key| {
            let bytes = Zeroizing::new(*key.to_bytes());
            Arc::new(MasterKey::from_bytes(*bytes))
        })
        .map_err(|_| ServiceError::new(ServiceErrorKind::Crypto))
}

#[uniffi::export]
impl NativeClientHandle {
    pub fn uploads(
        self: &Arc<Self>,
        store: Arc<StoreHandle>,
        staging_root: String,
        device_id: String,
        product: String,
    ) -> Result<Arc<UploadServiceHandle>, ServiceError> {
        let service =
            UploadService::new(self.client.clone(), store.store.clone(), staging_root).map_err(map_client_error)?;
        Ok(Arc::new(UploadServiceHandle {
            root: self.clone(),
            service: Arc::new(service),
            store,
            device_id,
            product,
        }))
    }

    pub fn downloads(
        self: &Arc<Self>,
        store: Arc<StoreHandle>,
        cache_root: String,
        cache_limit_bytes: u64,
        memory_class: String,
    ) -> Result<Arc<DownloadServiceHandle>, ServiceError> {
        let budget = MemoryBudget::for_class_code(&memory_class)
            .ok_or_else(|| ServiceError::new(ServiceErrorKind::InvalidInput))?;
        let service = DownloadService::new(
            self.client.clone(),
            store.store.clone(),
            cache_root,
            cache_limit_bytes,
            budget,
        )
        .map_err(map_client_error)?;
        Ok(Arc::new(DownloadServiceHandle {
            root: self.clone(),
            service: Arc::new(service),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn thumbnails(
        self: &Arc<Self>,
        store: Arc<StoreHandle>,
        codec: Box<dyn ImageCodecCallback>,
        cache_root: String,
        cache_limit_bytes: u64,
        platform_name: String,
        device_id: String,
        product: String,
    ) -> Result<Arc<ThumbnailServiceHandle>, ServiceError> {
        let codec: Arc<dyn ImageCodec> = Arc::new(ImageCodecAdapter { callback: codec });
        let service = ThumbnailService::new(
            self.client.clone(),
            store.store.clone(),
            codec,
            cache_root,
            cache_limit_bytes,
            platform(&platform_name),
        )
        .map_err(map_client_error)?;
        Ok(Arc::new(ThumbnailServiceHandle {
            root: self.clone(),
            service: Arc::new(service),
            store,
            device_id,
            product,
        }))
    }

    pub fn shares(self: &Arc<Self>) -> Arc<ShareServiceHandle> {
        Arc::new(ShareServiceHandle { root: self.clone() })
    }

    pub fn devices(self: &Arc<Self>) -> Arc<DeviceServiceHandle> {
        Arc::new(DeviceServiceHandle { root: self.clone() })
    }

    pub fn contacts(self: &Arc<Self>, store: Arc<StoreHandle>) -> Arc<ContactServiceHandle> {
        Arc::new(ContactServiceHandle {
            root: self.clone(),
            store,
        })
    }

    pub fn settings(self: &Arc<Self>, store: Arc<StoreHandle>) -> Arc<SettingsServiceHandle> {
        Arc::new(SettingsServiceHandle {
            root: self.clone(),
            store,
        })
    }

    pub fn sync(
        self: &Arc<Self>,
        store_path: String,
        device_id: String,
    ) -> Result<Arc<SyncServiceHandle>, ServiceError> {
        let store = Store::open(store_path).map_err(map_client_error)?;
        let engine = beebeeb_client::sync::SyncEngine::with_store_backed(device_id, store).map_err(map_client_error)?;
        Ok(Arc::new(SyncServiceHandle {
            root: self.clone(),
            engine: Mutex::new(engine),
        }))
    }
}
