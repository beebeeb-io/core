use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
#[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
use std::time::Duration;

#[cfg(any(
    feature = "sync",
    all(feature = "store", any(feature = "downloads", feature = "thumbnails"))
))]
use beebeeb_api::RawEndpoint;
use beebeeb_api::flows::{AppLockDevice, CallRefused, LockFlow, LockState, StartFacts, call_may_run};
pub use beebeeb_api::flows::{Call, LockedAction};
use beebeeb_api::{Answer, ApiError, ClientIdentity, Endpoint, FlowRequest, Header, RequestBuilder};
use beebeeb_core::api_error::ServerError;
use beebeeb_core::auth_flow::{HttpRequest, HttpResponse, RequestAuth};
use beebeeb_core::kdf::MasterKey;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::Session;
use crate::{EngineEvent, EngineEvents, Transport, TransportError};
#[cfg(feature = "sync")]
use crate::{StreamBatch, StreamLimits, StreamResponse};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub identity: ClientIdentity,
    pub app_id: String,
    pub event_capacity: usize,
    /// The password path of the screen lock: the offline check record, the online password
    /// check and the "ask for my password at start" setting. Off by default, and to be turned
    /// on only for a server that has the grant-nothing password proof and reports the password
    /// counter. While off, no record is enrolled and no proof route is called; the screen lock
    /// (platform verification) and the vault lock work without it.
    pub lock_password_path: bool,
}

impl ClientConfig {
    pub fn new(name: impl Into<String>, version: impl Into<String>, app_id: impl Into<String>) -> Self {
        Self {
            identity: ClientIdentity::new(name, version),
            app_id: app_id.into(),
            event_capacity: 64,
            lock_password_path: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::new("test-client", "1", "test-app")
    }
}

mod adopted;
pub(crate) use adopted::SentOn;
#[cfg(feature = "auth")]
mod retired;

struct Authentication {
    token: Zeroizing<String>,
    expected_user: String,
    master_key: Option<MasterKey>,
    generation: u64,
    /// How often the token was renewed within this generation ([`Client::adopt_session`]).
    renewal: u64,
}

/// A zeroizing snapshot of the installed account key and the account
/// generation it belongs to.
pub struct SessionKey {
    master_key: MasterKey,
    generation: u64,
}

impl SessionKey {
    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_current(&self, client: &Client) -> bool {
        self.generation == client.generation()
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("master_key", &"[REDACTED]")
            .field("generation", &self.generation)
            .finish()
    }
}

/// The token of a session this process stopped using, with its account. Its only use is
/// ending that session at the server.
#[cfg(feature = "auth")]
pub(crate) struct RetiredSession {
    pub(crate) token: Zeroizing<String>,
    pub(crate) owner: String,
}

enum RequestAuthentication<'a> {
    CurrentSession,
    Bearer(&'a str),
}

/// Held by a password change from its last request to its return.
#[cfg(feature = "auth")]
pub(crate) struct PasswordChangeFinishing<'a>(&'a Client);

#[cfg(feature = "auth")]
impl Drop for PasswordChangeFinishing<'_> {
    fn drop(&mut self) {
        self.0.password_change_in_flight.store(false, Ordering::Release);
    }
}

/// What the lock mutex guards: the lock itself and the one request that may be waiting on it.
/// They share the mutex so that taking a request, recording it and applying it can never be
/// done outside the step that reads or moves the lock.
struct LockCell {
    flow: LockFlow,
    /// The host started the lock itself ([`Client::start_lock`]): a session it hands over opens a signed-out app.
    host_started: bool,
    /// The screen lock was opened for a session the host keeps itself, and that host never started the lock: a refused session does not close the vault.
    kept_by_host: bool,
    /// A screen lock that was asked for while an install held the app closed, as the account
    /// generation it was asked at. The install of that generation applies it
    /// ([`Client::install_session_at`]); no install of another generation ever does.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    screen_lock_pending: Option<u64>,
}

pub struct Client {
    config: ClientConfig,
    transport: Arc<dyn Transport>,
    authentication: Mutex<Option<Authentication>>,
    /// Shared with the live sockets, which end when it moves.
    generation: Arc<AtomicU64>,
    /// How often this process signed out: of the app, and of the whole device. An install
    /// that was refused reads them to learn whether a sign-out is what overtook it.
    sign_outs: AtomicU64,
    device_sign_outs: AtomicU64,
    /// True while a password change is between sending its last request and its install. The
    /// server ends every session of the account in that request, the old token included, so a
    /// refusal of the old session that arrives in that window (a sync poll, an upload chunk)
    /// is the change's own doing and must not close the vault under it.
    password_change_in_flight: std::sync::atomic::AtomicBool,
    /// Whether the session this app held last was ended on purpose, from another device
    /// ([`Client::device_revoked`]).
    device_revoked: std::sync::atomic::AtomicBool,
    /// The host's statement that this device is a Mac without Touch ID
    /// ([`Client::set_app_lock_device`]): what an absent app lock entry reads as follows it.
    mac_without_touch_id: std::sync::atomic::AtomicBool,
    /// [`Client::session_revoked`]. Written under `authentication`.
    session_revoked: std::sync::atomic::AtomicBool,
    events: EngineEvents,
    #[cfg(feature = "uploads")]
    pub(crate) sending: crate::transfers::Sending,
    /// The two-level lock of this app process. Taken alone, or after `authentication` by the
    /// steps that change the session and the lock as one ([`Client::with_session`]); never
    /// before it.
    lock: Mutex<LockCell>,
    /// One password check of the lock at a time: its wrong-try count is read, written and
    /// restored around requests, and two overlapping tries would share one count.
    #[cfg(feature = "auth")]
    pub(crate) password_check: tokio::sync::Mutex<()>,
    /// One key sealed for a person at a time, from reading the key this device remembers for them
    /// to remembering the one it was sealed for ([`Client::sealing_turn`]).
    #[cfg(feature = "shares")]
    pub(crate) sealing: tokio::sync::Mutex<()>,
    /// The sealed keys of rows that are not under the account key, for one account generation.
    #[cfg(any(feature = "files", feature = "store"))]
    pub(crate) row_keys: Mutex<crate::row_keys::RowKeyMemory>,
    /// Where a host's upload service keeps the keys that wait for the members of a shared folder.
    #[cfg(all(feature = "store", feature = "uploads"))]
    pub(crate) waiting_keys: Mutex<std::sync::Weak<Mutex<beebeeb_store::Store>>>,
    /// Goes up with every shared folder that was converted, for a run of those keys under way.
    #[cfg(all(feature = "store", feature = "uploads"))]
    pub(crate) conversions: AtomicU64,
}

/// What a native client declares. The request builder attaches it only to the
/// routes whose server behaviour it gates (`Endpoint::capabilities`), never to
/// every request.
const NATIVE_CAPABILITIES: [&str; 2] = ["file-write-v2", "version-metadata-v1"];

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("the account changed while work was running")]
    StaleAccount,
    #[error("client state is unavailable")]
    State,
    #[error("authentication values are invalid")]
    InvalidAuthentication,
    #[error("the application identifier is invalid")]
    InvalidAppId,
    /// The vault is closed: only the strong unlock installs a session.
    #[error("the vault is closed until the account password is proven")]
    VaultClosed,
    /// The screen is locked: core refuses every call a person drives except unlock, lock the
    /// vault and sign out (`beebeeb_api::flows::call_may_run`). Nothing was sent.
    #[error("the app is locked on this device")]
    ScreenLocked,
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Api(#[from] ApiError),
}

/// The onboarding document version core reads.
const ONBOARDING_SCHEMA: u32 = 1;
/// The code of a 401 for a session its owner ended from another device.
const DEVICE_REVOKED: &str = "device_revoked";
const BREACH_RANGE_PATH: &str = "/api/v1/auth/pwned-range/";

/// The sign-up calls whose answer depends on the onboarding headers.
fn is_onboarding_path(path: &str) -> bool {
    path == "/api/v1/onboarding"
        || path.starts_with("/api/v1/auth/signup/email-")
        || path.starts_with("/api/v1/opaque/register-")
        || path.starts_with(BREACH_RANGE_PATH)
}

impl Client {
    /// The client labels every request carries.
    pub(crate) fn identity(&self) -> &beebeeb_api::ClientIdentity {
        &self.config.identity
    }

    fn request_builder(&self) -> RequestBuilder {
        RequestBuilder::new(self.config.identity.clone()).with_capabilities(NATIVE_CAPABILITIES)
    }

    pub fn new(config: ClientConfig, transport: Arc<dyn Transport>) -> Result<Self, ClientError> {
        if !crate::session::valid_app_id(&config.app_id) {
            return Err(ClientError::InvalidAppId);
        }
        Ok(Self {
            events: EngineEvents::new(config.event_capacity),
            config,
            transport,
            authentication: Mutex::new(None),
            generation: Arc::new(AtomicU64::new(0)),
            sign_outs: AtomicU64::new(0),
            device_sign_outs: AtomicU64::new(0),
            password_change_in_flight: std::sync::atomic::AtomicBool::new(false),
            device_revoked: std::sync::atomic::AtomicBool::new(false),
            mac_without_touch_id: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "uploads")]
            sending: Default::default(),
            session_revoked: std::sync::atomic::AtomicBool::new(false),
            lock: Mutex::new(LockCell {
                flow: LockFlow::at_start(StartFacts {
                    session_stored: false,
                    ask_password_at_start: Some(false),
                    vault_closed: Some(false),
                    app_lock: Some(true),
                }),
                host_started: false,
                kept_by_host: false,
                screen_lock_pending: None,
            }),
            #[cfg(feature = "auth")]
            password_check: tokio::sync::Mutex::new(()),
            #[cfg(feature = "shares")]
            sealing: tokio::sync::Mutex::new(()),
            #[cfg(any(feature = "files", feature = "store"))]
            row_keys: Mutex::default(),
            #[cfg(all(feature = "store", feature = "uploads"))]
            waiting_keys: Mutex::default(),
            #[cfg(all(feature = "store", feature = "uploads"))]
            conversions: AtomicU64::new(0),
        })
    }

    #[cfg(feature = "native-transport")]
    pub fn with_reqwest(config: ClientConfig, api_base: &str) -> Result<Self, ClientError> {
        Self::new(config, Arc::new(crate::ReqwestTransport::new(api_base)?))
    }

    pub fn events(&self) -> EngineEvents {
        self.events.clone()
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn app_id(&self) -> &str {
        &self.config.app_id
    }

    pub(crate) fn reported_device_name(&self) -> &str {
        self.config.identity.name()
    }

    pub(crate) fn reported_client_version(&self) -> &str {
        self.config.identity.version()
    }

    pub(crate) fn reported_platform(&self) -> &str {
        self.config.identity.os().unwrap_or(std::env::consts::OS)
    }

    pub(crate) fn set_authentication(
        &self,
        token: impl Into<String>,
        expected_user: impl Into<String>,
    ) -> Result<u64, ClientError> {
        self.set_authentication_reading_lock(token, expected_user, None)
            .map(|(generation, _)| generation)
    }

    /// Asks for the screen lock, in one step over the session and the lock. When the lock
    /// refuses because the app is closed while it holds credentials (an install is on its
    /// way), the request is recorded for the account generation it was asked at, in the same
    /// hold and in the same cell as the lock. Nothing can land between the refusal and the
    /// record: an install that is on its way either sees the screen already locked (and puts
    /// that state back) or finds the request and applies it. A closed app without
    /// credentials has no install on its way; a later proof is the newer and stronger word,
    /// and nothing is recorded for it.
    #[cfg(feature = "auth")]
    pub(crate) fn ask_screen_lock(&self) -> Result<Result<(), beebeeb_api::flows::FlowError>, ClientError> {
        self.with_session_cell(|authentication, cell| {
            let answer = cell.flow.lock(beebeeb_api::flows::LockLevel::Screen);
            if answer.is_err() && cell.flow.state() == LockState::VaultClosed && authentication.is_some() {
                cell.screen_lock_pending = Some(self.generation());
            }
            answer
        })
    }

    /// [`Self::ask_screen_lock`] for a session the host keeps itself: a host that never started the lock has it opened here first.
    #[cfg(feature = "auth")]
    pub(crate) fn ask_screen_lock_of_adopted(&self) -> Result<Result<(), beebeeb_api::flows::FlowError>, ClientError> {
        self.with_session_cell(|authentication, cell| {
            let holds = authentication
                .as_ref()
                .is_some_and(|held| held.master_key.is_some() && held.generation == self.generation());
            if holds && !cell.host_started && cell.flow.state() == LockState::SignedOut {
                let _ = cell.flow.known_device_unlocked();
                cell.kept_by_host = true;
            }
            let answer = cell.flow.lock(beebeeb_api::flows::LockLevel::Screen);
            if answer.is_err() && cell.flow.state() == LockState::VaultClosed && authentication.is_some() {
                cell.screen_lock_pending = Some(self.generation());
            }
            answer
        })
    }

    /// [`Self::set_authentication`], with the lock as it was just before these credentials
    /// closed it: read in the same step, so nothing lands between the read and the close.
    /// With `only_at`, the credentials are set only while the account generation is still
    /// that one: whatever landed since it was read (a vault lock, a sign-out, an ended
    /// session) wins, nothing is set, and the answer is `StaleAccount`.
    pub(crate) fn set_authentication_reading_lock(
        &self,
        token: impl Into<String>,
        expected_user: impl Into<String>,
        only_at: Option<u64>,
    ) -> Result<(u64, LockFlow), ClientError> {
        let token = token.into();
        let expected_user = expected_user.into();
        if token.is_empty() || expected_user.is_empty() {
            return Err(ClientError::InvalidAuthentication);
        }
        self.with_session(|authentication, flow| {
            if only_at.is_some_and(|expected| self.generation() != expected) {
                return Err(ClientError::StaleAccount);
            }
            let before = flow.clone();
            let generation = self.advance_generation();
            self.device_revoked.store(false, Ordering::Release);
            self.session_revoked.store(false, Ordering::Release);
            *authentication = Some(Authentication {
                token: Zeroizing::new(token),
                expected_user,
                master_key: None,
                generation,
                renewal: 0,
            });
            // These credentials carry no key and may belong to another account: an app that
            // held the key no longer does, so its lock state must not keep describing the old
            // session. A strong install that follows opens it again; nothing weaker does.
            flow.session_ended();
            Ok((generation, before))
        })?
    }

    /// One step over the session and the lock together. Every step that drops, replaces or
    /// installs the session moves the generation and the lock inside it, so the three never
    /// disagree for another thread: a generation read under the session mutex is the session's.
    fn with_session<R>(
        &self,
        step: impl FnOnce(&mut Option<Authentication>, &mut LockFlow) -> R,
    ) -> Result<R, ClientError> {
        self.with_session_cell(|authentication, cell| step(authentication, &mut cell.flow))
    }

    /// [`Self::with_session`], with the request that may be waiting on the lock.
    fn with_session_cell<R>(
        &self,
        step: impl FnOnce(&mut Option<Authentication>, &mut LockCell) -> R,
    ) -> Result<R, ClientError> {
        let mut authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        let mut cell = self.lock.lock().map_err(|_| ClientError::State)?;
        Ok(step(&mut authentication, &mut cell))
    }

    /// The lock state of this app process. A host that installs sessions itself with
    /// [`Self::set_session`] and never starts the lock (`start_from_store`) reads `SignedOut`
    /// here until a sign-in or unlock runs through core. A poisoned state reads as closed.
    pub fn lock_state(&self) -> LockState {
        self.lock
            .lock()
            .map(|cell| cell.flow.state())
            .unwrap_or(LockState::VaultClosed)
    }

    /// Asks the two-level lock whether a call may run now. Core asks it itself at the start
    /// of every call it gates (the list is in `docs/agent-notes.md`, "What the screen lock
    /// refuses"); a host asks it for the paths core cannot see, such as a read of the local
    /// store that would show a name. The screen lock answers `ScreenLocked` to what a person
    /// drives, a closed vault answers `VaultClosed` to the work.
    pub fn check_call(&self, call: Call) -> Result<(), ClientError> {
        call_may_run(self.lock_state(), call).map_err(|refused| match refused {
            CallRefused::ScreenLocked => ClientError::ScreenLocked,
            CallRefused::VaultClosed => ClientError::VaultClosed,
        })
    }

    /// The gate of a call a person drives. Asked once, where the call enters core: a call
    /// that was let in finishes when the screen locks under it.
    pub(crate) fn person_call(&self, action: LockedAction) -> Result<(), ClientError> {
        self.check_call(Call::Person(action))
    }

    /// The gate of the work: it runs while the screen is locked, and not on a closed vault.
    pub(crate) fn work_call(&self) -> Result<(), ClientError> {
        self.check_call(Call::Work)
    }

    pub(crate) fn lock_password_path(&self) -> bool {
        self.config.lock_password_path
    }

    /// The host states what this device is for the app lock of an owner who never chose
    /// (`beebeeb_api::flows::app_lock_default`): an absent `lock.app_lock` entry reads as that
    /// default from now on. Say it before [`Client::start_from_store`], and again whenever it
    /// changes (a finger added to Touch ID). A Mac's host makes the statement with
    /// `beebeeb_api::flows::mac_app_lock_device` and remembers that Touch ID could confirm: a
    /// Mac that has had it never becomes one without it by a closed lid or a keyboard switched
    /// off. A client nobody told is [`AppLockDevice::Other`]: absent is on. It changes no
    /// stored choice and opens nothing by itself: the next start, the next automatic lock and
    /// [`Client::app_lock`] read it.
    pub fn set_app_lock_device(&self, device: AppLockDevice) {
        self.mac_without_touch_id.store(
            matches!(device, AppLockDevice::MacWithoutTouchId),
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// The device as the host last stated it ([`Client::set_app_lock_device`]).
    pub(crate) fn app_lock_device(&self) -> AppLockDevice {
        if self.mac_without_touch_id.load(std::sync::atomic::Ordering::SeqCst) {
            AppLockDevice::MacWithoutTouchId
        } else {
            AppLockDevice::Other
        }
    }

    pub fn with_lock_flow<R>(&self, step: impl FnOnce(&mut LockFlow) -> R) -> Result<R, ClientError> {
        let mut cell = self.lock.lock().map_err(|_| ClientError::State)?;
        Ok(step(&mut cell.flow))
    }

    /// Installs a restored session. Refused while the vault is closed: a closed vault is
    /// opened only by the strong unlock (`unlock_known_device`), never by a restore.
    ///
    /// A host that uses the two-level lock does not call this at start (nor
    /// `Session::load_for_user` before it): it starts with `start_from_store`, which applies
    /// the "ask for my password at start" setting. This pair does not read that setting.
    pub fn set_session(&self, session: &Session) -> Result<u64, ClientError> {
        // The lock is read and the session installed in one step: a vault lock cannot land
        // between the two. A lock that cannot be read refuses.
        self.with_session(|authentication, flow| {
            if flow.state() == LockState::VaultClosed {
                return Err(ClientError::VaultClosed);
            }
            Ok(self.put_session(authentication, session))
        })?
    }

    /// The start of the lock for a host that keeps the key itself ([`Self::adopt_session`]);
    /// `start_from_store` is the one for core's store. Once, before any session is installed.
    pub fn start_lock(&self, facts: StartFacts) -> Result<(), ClientError> {
        self.with_session_cell(|authentication, cell| {
            if cell.flow.state() != LockState::SignedOut || authentication.is_some() {
                return Err(ClientError::InvalidAuthentication);
            }
            cell.flow = LockFlow::at_start(facts);
            cell.host_started = true;
            cell.kept_by_host = false;
            Ok(())
        })?
    }

    /// The one request door of a host: the step flows' requests, and the calls core has no typed
    /// function for. Only the configured server, only `/api/v1/` paths. The answer is returned
    /// whatever its status. A request on the session is work: a closed vault refuses it.
    pub async fn send_flow(
        &self,
        request: HttpRequest,
        confirm_token: Option<&str>,
    ) -> Result<HttpResponse, ClientError> {
        if !crate::transport::is_api_path(&request.path) {
            return Err(TransportError::Configuration.into());
        }
        let on_session = request.auth == RequestAuth::Session;
        if on_session {
            self.work_call()?;
        }
        // These answer 401 to a refused password as they do to a dead session.
        let step_up = request.path.starts_with("/api/v1/auth/confirm")
            || request.path.starts_with("/api/v1/auth/password-proof/");
        let generation = self.generation();
        let mut sent_on = SentOn::first(generation);
        let mut builder = self.request_builder();
        if on_session {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            let authentication = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
            if authentication.generation != generation {
                return Err(ClientError::StaleAccount);
            }
            sent_on = authentication.sent_on();
            builder = builder.with_auth(authentication.token.as_str(), authentication.expected_user.clone());
        }
        if let Some(confirm_token) = confirm_token {
            builder = builder.with_confirmation(confirm_token);
        }
        // A password change ends this session at the server before the new one is installed: until
        // then a refusal of the old one says nothing ([`Self::session_expired`]). The new token
        // (`adopt_session`) or the next account generation (a sign-out, a lock) ends the wait.
        let changes_password = request.path == "/api/v1/auth/change-password-finish";
        let onboarding = is_onboarding_path(&request.path);
        let breach_range = request.path.starts_with(BREACH_RANGE_PATH);
        let flow = self.with_onboarding_headers(FlowRequest::new(request), onboarding);
        let request = flow.build(builder)?;
        if changes_password {
            self.password_change_in_flight.store(true, Ordering::Release);
        }
        let answer = self.transport.send(request, flow.max_response_bytes()).await;
        if changes_password && !matches!(&answer, Ok(answer) if (200..=299).contains(&answer.status)) {
            self.password_change_in_flight.store(false, Ordering::Release);
        }
        let answer = answer?;
        if generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        if on_session && !(200..=299).contains(&answer.status) {
            let error =
                beebeeb_core::api_error::ServerError::parse_body(answer.status, &String::from_utf8_lossy(&answer.body));
            if error.is_code("account_mismatch") {
                self.events.emit(EngineEvent::AccountMismatch);
                return Err(ClientError::Api(ApiError::Server(error)));
            }
            // Some routes answer 401 to a wrong code: only the session's own refusal ends it.
            // `device_revoked` is only ever said of a dead session, also on a step-up route. Not the
            // session's: `session_too_old_for_confirmation`, `passphrase_required`, `invalid_token`,
            // `invalid_or_expired_impersonation_token` and any code not known here.
            let revoked = error.is_code(DEVICE_REVOKED);
            let refused = error.is_code("unauthorized") || error.is_code("session_expired");
            if error.status == 401 && (revoked || (refused && !step_up)) {
                self.session_refused(&error, sent_on);
            }
        }
        // The one answer that is text, not JSON.
        let range = (breach_range && (200..=299).contains(&answer.status))
            .then(|| String::from_utf8_lossy(&answer.body).into_owned());
        let mut response = flow.answer(answer).map_err(ClientError::Api)?;
        if let Some(range) = range {
            response.body = serde_json::Value::String(range);
        }
        Ok(response)
    }

    fn with_onboarding_headers(&self, flow: FlowRequest, onboarding: bool) -> FlowRequest {
        if !onboarding {
            return flow;
        }
        let os = self.config.identity.os().is_none().then(|| self.reported_platform());
        flow.onboarding(ONBOARDING_SCHEMA, os)
    }

    /// [`Client::send_flow`] with a token the host holds and no session does: who it belongs to,
    /// before `adopt_session`, and its logout when the key never arrived.
    pub async fn send_flow_with_token(&self, request: HttpRequest, token: &str) -> Result<HttpResponse, ClientError> {
        if !crate::transport::is_api_path(&request.path) {
            return Err(TransportError::Configuration.into());
        }
        let builder = self.request_builder().with_bearer(token);
        // A request the flow built as public stays without the token.
        let on_session = request.auth == RequestAuth::Session;
        let onboarding = is_onboarding_path(&request.path);
        let flow = self.with_onboarding_headers(FlowRequest::new(request), onboarding);
        let flow = if on_session { flow.bearer_only() } else { flow };
        let answer = self
            .transport
            .send(flow.build(builder)?, flow.max_response_bytes())
            .await?;
        flow.answer(answer).map_err(ClientError::Api)
    }

    pub(crate) fn install_session(&self, session: &Session) -> Result<u64, ClientError> {
        let mut authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        Ok(self.put_session(&mut authentication, session))
    }

    fn put_session(&self, authentication: &mut Option<Authentication>, session: &Session) -> u64 {
        let generation = self.advance_generation();
        self.device_revoked.store(false, Ordering::Release);
        self.session_revoked.store(false, Ordering::Release);
        let key_bytes = Zeroizing::new(*session.master_key().to_bytes());
        *authentication = Some(Authentication {
            token: Zeroizing::new(session.token().to_owned()),
            expected_user: session.owner().to_owned(),
            master_key: Some(MasterKey::from_bytes(*key_bytes)),
            generation,
            renewal: 0,
        });
        generation
    }

    /// Installs `session` only while the account generation is still `expected`, and moves
    /// the lock with `opened` in the same step. Anything that landed since `expected` was
    /// read (a vault lock, a sign-out, an ended session, another sign-in) advanced the
    /// generation under the same mutex, so it wins: nothing is installed, the lock is not
    /// touched, and the answer is `StaleAccount`.
    #[cfg(feature = "auth")]
    pub(crate) fn install_session_at(
        &self,
        session: &Session,
        expected: u64,
        opened: impl FnOnce(&mut LockFlow),
    ) -> Result<u64, ClientError> {
        self.with_session_cell(|authentication, cell| {
            if self.generation() != expected {
                return Err(ClientError::StaleAccount);
            }
            cell.kept_by_host = false;
            let generation = self.put_session(authentication, session);
            opened(&mut cell.flow);
            // A screen lock asked for while these credentials held the app closed
            // ([`Self::ask_screen_lock`]) is applied with the install, in the same hold: the
            // app comes back screen-locked. A request recorded for another generation is
            // dropped: this install is the newer proof.
            if cell.screen_lock_pending.take() == Some(expected) && cell.flow.state() == LockState::Open {
                let _ = cell.flow.lock(beebeeb_api::flows::LockLevel::Screen);
            }
            Ok(generation)
        })?
    }

    /// A copy of the installed account key for a host. Refused while the screen is locked
    /// (`ScreenLocked`): the key stays in core, and core's own work keeps using it.
    pub fn session_key(&self) -> Result<SessionKey, ClientError> {
        self.person_call(LockedAction::UseKey)?;
        self.held_key()
    }

    /// The installed account key for core's own calls and work: whatever let the caller in
    /// has already asked the lock.
    pub(crate) fn held_key(&self) -> Result<SessionKey, ClientError> {
        let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        let authentication = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
        if authentication.generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        let master_key = authentication
            .master_key
            .as_ref()
            .ok_or(ClientError::InvalidAuthentication)?;
        let key_bytes = Zeroizing::new(*master_key.to_bytes());
        Ok(SessionKey {
            master_key: MasterKey::from_bytes(*key_bytes),
            generation: authentication.generation,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_session_key_for_test(&self, key: Arc<MasterKey>) -> Result<(), ClientError> {
        let key_bytes = Zeroizing::new(*key.to_bytes());
        let mut authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        match authentication.as_mut() {
            Some(authentication) => {
                authentication.master_key = Some(MasterKey::from_bytes(*key_bytes));
                authentication.generation = self.generation();
            }
            None => {
                *authentication = Some(Authentication {
                    token: Zeroizing::new("test-token".into()),
                    expected_user: "test-owner".into(),
                    master_key: Some(MasterKey::from_bytes(*key_bytes)),
                    generation: self.generation(),
                    renewal: 0,
                });
            }
        }
        Ok(())
    }

    pub(crate) fn authenticated_owner(&self) -> Result<String, ClientError> {
        self.authentication
            .lock()
            .map_err(|_| ClientError::State)?
            .as_ref()
            .map(|authentication| authentication.expected_user.clone())
            .ok_or(ClientError::InvalidAuthentication)
    }

    /// The token of the session of `generation`, for the chunks a host sends itself to a server
    /// that gives out no upload tokens. Never stored: it goes only on the requests handed out.
    #[cfg(all(feature = "uploads", feature = "store"))]
    pub(crate) fn chunk_token(&self, generation: u64) -> Result<Zeroizing<String>, ClientError> {
        let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        let authentication = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
        if authentication.generation != generation {
            return Err(ClientError::StaleAccount);
        }
        Ok(authentication.token.clone())
    }

    pub fn account_id(&self) -> Result<String, ClientError> {
        self.authenticated_owner()
    }

    /// Drops the key and the token. An app that held the key (`Open`, `ScreenLocked`) is left
    /// with a closed vault: the stored session is still there, and only the strong unlock
    /// loads its key again. A sign-out follows with [`Self::sign_out_authentication`].
    pub fn clear_authentication(&self) -> Result<u64, ClientError> {
        self.drop_session(LockFlow::session_ended)
    }

    /// [`Self::clear_authentication`] for a sign-out: the app is signed out, not closed.
    pub fn sign_out_authentication(&self) -> Result<u64, ClientError> {
        let generation = self.drop_session(|flow| {
            self.sign_outs.fetch_add(1, Ordering::AcqRel);
            self.device_revoked.store(false, Ordering::Release);
            flow.signed_out();
        });
        if generation.is_err() {
            // The session state is unusable; the lock still leaves the account.
            self.with_lock_flow(LockFlow::signed_out)?;
        }
        generation
    }

    /// [`Self::sign_out_authentication`] for a sign-out of the whole device: the stored
    /// session, the key entry included, goes with it.
    pub(crate) fn sign_out_device_authentication(&self) -> Result<u64, ClientError> {
        self.device_sign_outs.fetch_add(1, Ordering::AcqRel);
        self.sign_out_authentication()
    }

    /// Marks a password change as finishing, until the returned guard is dropped
    /// ([`Self::session_expired`] reads it).
    #[cfg(feature = "auth")]
    pub(crate) fn password_change_finishing(&self) -> PasswordChangeFinishing<'_> {
        self.password_change_in_flight.store(true, Ordering::Release);
        PasswordChangeFinishing(self)
    }

    /// The sign-outs of this process so far: (all, of the whole device).
    #[cfg(feature = "auth")]
    pub(crate) fn sign_outs(&self) -> (u64, u64) {
        (
            self.sign_outs.load(Ordering::Acquire),
            self.device_sign_outs.load(Ordering::Acquire),
        )
    }

    fn drop_session(&self, lock: impl FnOnce(&mut LockFlow)) -> Result<u64, ClientError> {
        let generation = self.with_session_cell(|authentication, cell| {
            *authentication = None;
            let generation = self.advance_generation();
            cell.kept_by_host = false;
            lock(&mut cell.flow);
            generation
        })?;
        self.events.emit(EngineEvent::WorkStopped);
        Ok(generation)
    }

    /// Takes the session out of this process for a vault lock, and closes the lock in the
    /// same step: the key is wiped here, the generation advances (every key copy handed out
    /// is stale and wiped when its holder drops it), work stops. Returns the new generation
    /// and the retired token with its account, which the caller may use for one request only:
    /// ending that session at the server ([`Self::end_replaced_session`]). A signed-out app
    /// has nothing to close: the refusal is returned and nothing is taken.
    #[cfg(feature = "auth")]
    pub(crate) fn drop_key_for_vault_lock(
        &self,
    ) -> Result<Result<(u64, Option<RetiredSession>), beebeeb_api::flows::FlowError>, ClientError> {
        let closed = self.with_session(|authentication, flow| {
            flow.lock(beebeeb_api::flows::LockLevel::Vault)?;
            let retired = authentication.take().map(|mut authentication| {
                authentication.master_key = None;
                RetiredSession {
                    token: std::mem::take(&mut authentication.token),
                    owner: std::mem::take(&mut authentication.expected_user),
                }
            });
            Ok((self.advance_generation(), retired))
        })?;
        if closed.is_ok() {
            self.events.emit(EngineEvent::WorkStopped);
        }
        Ok(closed)
    }

    /// The server no longer accepts the session a request was sent with. The
    /// event is the host's signal; the arrow is core's: an app that held the key drops it and
    /// is left with a closed vault. A host that never ran a sign-in or the lock start through
    /// core (`SignedOut`) is left as it is. The refusal of an older session never drops a
    /// newer one, and that of a token renewed since is no news: both are compared under the lock
    /// that guards the session.
    ///
    /// This closes the vault in this process only. The store is not at hand here, so the
    /// host records it with `Client::session_ended` (core's own lock calls do it themselves);
    /// until then a restart starts screen-locked and closes again at the first refusal.
    #[cfg(test)]
    pub(crate) fn session_expired(&self, sent_on: SentOn) {
        self.session_expired_with(sent_on, false)
    }

    /// The session was refused by the server, or its owner ended it from another device
    /// (`revoked`, [`Self::session_revoked`]).
    fn session_expired_with(&self, sent_on: SentOn, revoked: bool) {
        // A password change ends the old session at the server before its answer is back: a
        // refusal that arrives while the change is finishing is expected and says nothing new.
        // The change installs the new session or fails; if the session really is gone, the
        // next request says so again.
        if self.password_change_in_flight.load(Ordering::Acquire) {
            return;
        }
        let dropped = self.with_session_cell(|authentication, cell| {
            let held = authentication.as_ref().map(Authentication::sent_on);
            let held = held.filter(|held| held.generation == sent_on.generation);
            if held.is_some_and(|held| held != sent_on) {
                return None;
            }
            if held.is_some() && revoked {
                self.session_revoked.store(true, Ordering::Release);
            }
            let current = !cell.kept_by_host
                && matches!(cell.flow.state(), LockState::Open | LockState::ScreenLocked)
                && held.is_some();
            if current {
                *authentication = None;
                self.advance_generation();
                cell.flow.session_ended();
            }
            Some(current)
        });
        match dropped {
            Ok(None) => return,
            Ok(Some(true)) => self.events.emit(EngineEvent::WorkStopped),
            _ => {}
        }
        self.events.emit(EngineEvent::SessionExpired);
    }

    /// Whether somebody signed this device out: the server refused the session this process held last with
    /// `device_revoked`. It is set before the `EngineEvent::SessionExpired` that every ended session raises, so a host
    /// reads it when that event comes, and once more right after `start_from_store`. True: what belongs to the account
    /// leaves this device (the app deletes its own data, then calls `leave_revoked_device`), and the app shows signing
    /// in. False: the session just ended; the app stays locked, keeps everything and asks to sign in. False again from
    /// the next sign-in or sign-out on.
    ///
    /// `session_ended` stores it for this app, so that it is still true after a restart. When nothing was stored, or the
    /// app does not start with `start_from_store`, the first request after a restart says it again.
    pub fn device_revoked(&self) -> bool {
        self.device_revoked.load(Ordering::Acquire)
    }

    /// [`Self::device_revoked`] as an earlier run of this app stored it.
    #[cfg(feature = "auth")]
    pub(crate) fn remember_device_revoked(&self) {
        self.device_revoked.store(true, Ordering::Release);
    }

    /// [`Self::session_expired`], for a 401 whose answer is at hand: it says whether the device was signed out on
    /// purpose. The refusal of an older session, or one that a password change caused itself, says nothing about this one.
    fn session_refused(&self, error: &ServerError, sent_on: SentOn) {
        let revoked = error.is_code(DEVICE_REVOKED);
        if revoked && !self.password_change_in_flight.load(Ordering::Acquire) {
            let _ = self.with_session(|authentication, _| {
                if authentication.as_ref().is_some_and(|held| held.sent_on() == sent_on) {
                    self.device_revoked.store(true, Ordering::Release);
                }
            });
        }
        self.session_expired_with(sent_on, revoked);
    }

    pub(crate) fn transport(&self) -> &dyn Transport {
        self.transport.as_ref()
    }

    /// What tells a live socket that the account moved: the events that wake it, and the generation it compares.
    #[cfg(feature = "native-transport")]
    pub(crate) fn watch_account(&self) -> (tokio::sync::broadcast::Receiver<EngineEvent>, Arc<AtomicU64>) {
        (self.events.subscribe(), self.generation.clone())
    }

    /// The session and the labels of this app, for a request outside the typed routes, with the session and token they
    /// belong to. With `account`, only while that is the account signed in. They are taken from a typed request, so
    /// both kinds go out with the same headers, checked in the same place.
    pub(crate) fn session_headers(&self, account: Option<&str>) -> Result<(Vec<Header>, SentOn), ClientError> {
        let (builder, sent_on) = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            let authentication = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
            if authentication.generation != self.generation()
                || account.is_some_and(|account| account != authentication.expected_user)
            {
                return Err(ClientError::StaleAccount);
            }
            (
                self.request_builder()
                    .with_auth(authentication.token.as_str(), authentication.expected_user.clone()),
                authentication.sent_on(),
            )
        };
        let typed = beebeeb_api::routes::auth::me().build(&builder, &())?;
        let headers = typed
            .headers()
            .iter()
            .filter(|header| !header.name.eq_ignore_ascii_case("content-type"))
            .cloned()
            .collect();
        Ok((headers, sent_on))
    }

    /// What an answer outside the typed routes says about the session it was asked with: the same steps as for every
    /// other request. The refusal, when it is one.
    pub(crate) fn heed_answer(&self, answer: &Answer, sent_on: SentOn) -> Option<ServerError> {
        if (200..=299).contains(&answer.status) {
            return None;
        }
        let error = ServerError::parse_body(answer.status, &String::from_utf8_lossy(&answer.body));
        if error.is_code("account_mismatch") {
            self.events.emit(EngineEvent::AccountMismatch);
        } else if error.status == 401 {
            self.session_refused(&error, sent_on);
        }
        Some(error)
    }

    /// Whether the session this client last held was ended by its owner from another device: a sign
    /// out there, a password change or a recovery. Read it at `SessionExpired`, the event or the
    /// error: when true the host signs out and removes what it keeps of the account, not only the
    /// session. False for a session that ended any other way, and again once the next is installed.
    pub fn session_revoked(&self) -> bool {
        self.session_revoked.load(Ordering::Acquire)
    }

    /// Invalidate in-flight work while retaining the current credentials long
    /// enough to finish the server-side sign-out request.
    #[cfg(all(
        feature = "store",
        feature = "uploads",
        feature = "downloads",
        feature = "thumbnails",
        feature = "backup",
        feature = "search",
        feature = "auth"
    ))]
    pub(crate) fn stop_account_work(&self) -> u64 {
        // Under the session mutex, as every other advance: a conditional install never
        // compares against a generation that is about to move.
        let _session = self.authentication.lock();
        let generation = self.advance_generation();
        self.events.emit(EngineEvent::WorkStopped);
        generation
    }

    fn advance_generation(&self) -> u64 {
        self.password_change_in_flight.store(false, Ordering::Release);
        let generation = self.generation.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        self.events.emit(EngineEvent::AccountChanged { generation });
        generation
    }

    pub(crate) async fn execute<Req, Res>(&self, endpoint: &Endpoint<Req, Res>, body: &Req) -> Result<Res, ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        self.execute_inner(endpoint, body, None, RequestAuthentication::CurrentSession, None)
            .await
    }

    pub(crate) async fn execute_for_generation<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
        generation: u64,
    ) -> Result<Res, ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        self.execute_inner(
            endpoint,
            body,
            None,
            RequestAuthentication::CurrentSession,
            Some(generation),
        )
        .await
    }

    /// Sends only the server-side logout after account work has already been
    /// invalidated. No other request may use retired credentials.
    #[cfg(any(feature = "auth", feature = "devices"))]
    pub(crate) async fn execute_retired_logout(
        &self,
    ) -> Result<beebeeb_api::routes::auth::LogoutResponse, ClientError> {
        let endpoint = beebeeb_api::routes::auth::logout();
        let builder = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            let authentication = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
            self.request_builder()
                .with_auth(authentication.token.as_str(), authentication.expected_user.clone())
        };
        let request = endpoint.build(&builder, &())?;
        let answer = self.transport.send(request, endpoint.max_response_bytes()).await?;
        endpoint.parse(answer).map_err(ClientError::Api)
    }

    pub(crate) async fn execute_confirmed<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
        confirmation: &str,
    ) -> Result<Res, ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        self.execute_inner(
            endpoint,
            body,
            Some(confirmation),
            RequestAuthentication::CurrentSession,
            None,
        )
        .await
    }

    pub(crate) async fn execute_bearer<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
        bearer: &str,
    ) -> Result<Res, ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        self.execute_inner(endpoint, body, None, RequestAuthentication::Bearer(bearer), None)
            .await
    }

    /// [`Self::execute`], with the answer's `Date` header: the server's clock
    /// when it answered (second precision), `None` when the answer had none.
    #[cfg(feature = "backup")]
    pub(crate) async fn execute_with_date<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
    ) -> Result<(Res, Option<String>), ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        let (answer, headers) = self
            .execute_inner_with_headers(endpoint, body, None, RequestAuthentication::CurrentSession, None)
            .await?;
        let date = headers
            .into_iter()
            .find(|header| header.name.eq_ignore_ascii_case("date"))
            .map(|header| header.value);
        Ok((answer, date))
    }

    async fn execute_inner<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
        confirmation: Option<&str>,
        request_authentication: RequestAuthentication<'_>,
        required_generation: Option<u64>,
    ) -> Result<Res, ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        self.execute_inner_with_headers(
            endpoint,
            body,
            confirmation,
            request_authentication,
            required_generation,
        )
        .await
        .map(|(answer, _)| answer)
    }

    async fn execute_inner_with_headers<Req, Res>(
        &self,
        endpoint: &Endpoint<Req, Res>,
        body: &Req,
        confirmation: Option<&str>,
        request_authentication: RequestAuthentication<'_>,
        required_generation: Option<u64>,
    ) -> Result<(Res, Vec<beebeeb_api::Header>), ClientError>
    where
        Req: Serialize,
        Res: DeserializeOwned,
    {
        let captured_generation = required_generation.unwrap_or_else(|| self.generation());
        let mut sent_on = SentOn::first(captured_generation);
        let (mut builder, session_credentials_present) = match request_authentication {
            RequestAuthentication::CurrentSession => {
                let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
                match authentication.as_ref() {
                    Some(authentication) if authentication.generation != captured_generation => {
                        return Err(ClientError::StaleAccount);
                    }
                    Some(authentication) => {
                        sent_on = authentication.sent_on();
                        (
                            self.request_builder()
                                .with_auth(authentication.token.as_str(), authentication.expected_user.clone()),
                            true,
                        )
                    }
                    None => (self.request_builder(), false),
                }
            }
            RequestAuthentication::Bearer(token) => (self.request_builder().with_bearer(token), false),
        };
        if let Some(confirmation) = confirmation {
            builder = builder.with_confirmation(confirmation);
        }
        let request = endpoint.build(&builder, body)?;
        let carried_session_authentication = session_credentials_present && request.header("Authorization").is_some();
        let answer = self.transport.send(request, endpoint.max_response_bytes()).await?;
        if captured_generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        let headers = answer.headers.clone();
        match endpoint.parse(answer) {
            Err(ApiError::Server(error)) if error.is_code("account_mismatch") => {
                self.events.emit(EngineEvent::AccountMismatch);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            Err(ApiError::Server(error))
                if error.status == 401 && carried_session_authentication && !endpoint.is_step_up() =>
            {
                self.session_refused(&error, sent_on);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            result => result.map(|parsed| (parsed, headers)).map_err(ClientError::Api),
        }
    }

    /// Send one request of a core share flow (`beebeeb_core::share_flow`) as the flow built it, on
    /// the session of account `generation`, and give the flow the server's answer whatever its
    /// status: the flow reads its own refusals. An account mismatch, or a 401 to the session's
    /// credentials, is the client's to report as on every other request, and never reaches the flow.
    #[cfg(feature = "shares")]
    pub(crate) async fn execute_share_flow(
        &self,
        request: beebeeb_core::auth_flow::HttpRequest,
        generation: u64,
    ) -> Result<beebeeb_core::auth_flow::HttpResponse, ClientError> {
        #[cfg(any(feature = "files", feature = "store"))]
        let changes = request.method != beebeeb_core::auth_flow::Method::Get;
        let flow = beebeeb_api::FlowRequest::new(request);
        let mut sent_on = SentOn::first(generation);
        let (builder, session_credentials_present) = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            match authentication.as_ref() {
                Some(authentication) if authentication.generation != generation => {
                    return Err(ClientError::StaleAccount);
                }
                Some(authentication) => {
                    sent_on = authentication.sent_on();
                    (
                        self.request_builder()
                            .with_auth(authentication.token.as_str(), authentication.expected_user.clone()),
                        true,
                    )
                }
                None => (self.request_builder(), false),
            }
        };
        let request = flow.build(builder)?;
        let carried_session_authentication = session_credentials_present && request.header("Authorization").is_some();
        let answer = self.transport.send(request, flow.max_response_bytes()).await?;
        if generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        if !(200..=299).contains(&answer.status) {
            let error =
                beebeeb_core::api_error::ServerError::parse_body(answer.status, &String::from_utf8_lossy(&answer.body));
            if error.is_code("account_mismatch") {
                self.events.emit(EngineEvent::AccountMismatch);
                return Err(ClientError::Api(ApiError::Server(error)));
            }
            if error.status == 401 && carried_session_authentication {
                self.session_refused(&error, sent_on);
                return Err(ClientError::Api(ApiError::Server(error)));
            }
        }
        // A folder may just have got or lost a key of its own.
        #[cfg(any(feature = "files", feature = "store"))]
        if changes {
            self.forget_folders(generation);
        }
        flow.answer(answer).map_err(ClientError::Api)
    }

    #[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
    pub(crate) async fn execute_raw<Req>(&self, endpoint: &RawEndpoint<Req>, body: &Req) -> Result<Vec<u8>, ClientError>
    where
        RawEndpoint<Req>: RawRequest<Req>,
    {
        self.execute_raw_inner(endpoint, body, None).await
    }

    #[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
    pub(crate) async fn execute_raw_for_generation<Req>(
        &self,
        endpoint: &RawEndpoint<Req>,
        body: &Req,
        generation: u64,
    ) -> Result<Vec<u8>, ClientError>
    where
        RawEndpoint<Req>: RawRequest<Req>,
    {
        self.execute_raw_inner(endpoint, body, Some(generation)).await
    }

    #[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
    async fn execute_raw_inner<Req>(
        &self,
        endpoint: &RawEndpoint<Req>,
        body: &Req,
        required_generation: Option<u64>,
    ) -> Result<Vec<u8>, ClientError>
    where
        RawEndpoint<Req>: RawRequest<Req>,
    {
        let captured_generation = required_generation.unwrap_or_else(|| self.generation());
        let mut sent_on = SentOn::first(captured_generation);
        let builder = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            match authentication.as_ref() {
                Some(authentication) if authentication.generation != captured_generation => {
                    return Err(ClientError::StaleAccount);
                }
                Some(authentication) => {
                    sent_on = authentication.sent_on();
                    self.request_builder()
                        .with_auth(authentication.token.as_str(), authentication.expected_user.clone())
                }
                None => self.request_builder(),
            }
        };
        let request = endpoint.build_raw(&builder, body)?;
        let answer = self.transport.send(request, endpoint.max_response_bytes()).await?;
        if captured_generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        match endpoint.parse(answer) {
            Err(ApiError::Server(error)) if error.is_code("account_mismatch") => {
                self.events.emit(EngineEvent::AccountMismatch);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            Err(ApiError::Server(error)) if error.status == 401 => {
                self.session_refused(&error, sent_on);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            result => result.map_err(ClientError::Api),
        }
    }

    #[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
    pub(crate) async fn execute_raw_bounded_for_generation<Req>(
        &self,
        endpoint: &RawEndpoint<Req>,
        body: &Req,
        max_response_bytes: usize,
        generation: u64,
    ) -> Result<Vec<u8>, ClientError>
    where
        RawEndpoint<Req>: RawRequest<Req>,
    {
        let captured_generation = generation;
        let mut sent_on = SentOn::first(captured_generation);
        let builder = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            match authentication.as_ref() {
                Some(authentication) if authentication.generation != captured_generation => {
                    return Err(ClientError::StaleAccount);
                }
                Some(authentication) => {
                    sent_on = authentication.sent_on();
                    self.request_builder()
                        .with_auth(authentication.token.as_str(), authentication.expected_user.clone())
                }
                None => self.request_builder(),
            }
        };
        let request = endpoint.build_raw(&builder, body)?;
        let answer = self
            .transport
            .send_progress(request, max_response_bytes, Duration::from_secs(30))
            .await?;
        if captured_generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        match endpoint.parse(answer) {
            Err(ApiError::Server(error)) if error.is_code("account_mismatch") => {
                self.events.emit(EngineEvent::AccountMismatch);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            Err(ApiError::Server(error)) if error.status == 401 => {
                self.session_refused(&error, sent_on);
                Err(ClientError::Api(ApiError::Server(error)))
            }
            result => result.map_err(ClientError::Api),
        }
    }

    #[cfg(feature = "sync")]
    pub(crate) async fn execute_stream(
        &self,
        endpoint: &RawEndpoint<()>,
        limits: StreamLimits,
    ) -> Result<StreamBatch, ClientError> {
        let captured_generation = self.generation();
        let mut sent_on = SentOn::first(captured_generation);
        let builder = {
            let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
            match authentication.as_ref() {
                Some(authentication) if authentication.generation != captured_generation => {
                    return Err(ClientError::StaleAccount);
                }
                Some(authentication) => {
                    sent_on = authentication.sent_on();
                    self.request_builder()
                        .with_auth(authentication.token.as_str(), authentication.expected_user.clone())
                }
                None => self.request_builder(),
            }
        };
        let request = endpoint.build(&builder, &())?;
        let carried_session_authentication = request.header("Authorization").is_some();
        let response = self.transport.stream(request, limits).await?;
        if captured_generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        match response {
            StreamResponse::Batch(batch) => Ok(batch),
            StreamResponse::Http(answer) => match endpoint.parse(answer) {
                Err(ApiError::Server(error)) if error.is_code("account_mismatch") => {
                    self.events.emit(EngineEvent::AccountMismatch);
                    Err(ClientError::Api(ApiError::Server(error)))
                }
                Err(ApiError::Server(error)) if error.status == 401 && carried_session_authentication => {
                    self.session_refused(&error, sent_on);
                    Err(ClientError::Api(ApiError::Server(error)))
                }
                Err(error) => Err(ClientError::Api(error)),
                Ok(_) => Err(ClientError::State),
            },
        }
    }
}

#[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
pub(crate) trait RawRequest<Req> {
    fn build_raw(&self, builder: &RequestBuilder, body: &Req) -> Result<beebeeb_api::Request, ApiError>;
}

#[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
impl RawRequest<()> for RawEndpoint<()> {
    fn build_raw(&self, builder: &RequestBuilder, body: &()) -> Result<beebeeb_api::Request, ApiError> {
        self.build(builder, body)
    }
}

#[cfg(all(feature = "store", any(feature = "downloads", feature = "thumbnails")))]
impl RawRequest<Vec<u8>> for RawEndpoint<Vec<u8>> {
    fn build_raw(&self, builder: &RequestBuilder, body: &Vec<u8>) -> Result<beebeeb_api::Request, ApiError> {
        self.build(builder, body)
    }
}
