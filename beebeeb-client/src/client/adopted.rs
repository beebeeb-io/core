//! A session that the host keeps itself: it goes into this process and out of it, and no store is read or written.

use std::sync::atomic::Ordering;

use beebeeb_api::flows::LockState;
use beebeeb_core::kdf::MasterKey;
use zeroize::Zeroizing;

use super::{Authentication, Client, ClientError};
use crate::Session;

/// The session a request went out with, down to the token: a refusal of a token that was renewed since says nothing
/// about the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SentOn {
    pub(crate) generation: u64,
    renewal: u64,
}

impl SentOn {
    /// With the token the session of this generation began with, or with none.
    pub(super) fn first(generation: u64) -> Self {
        Self { generation, renewal: 0 }
    }
}

impl Client {
    /// Puts a session that the host keeps in a store of its own into this process, and returns it with its account
    /// generation. Nothing is written to a [`crate::SecretStore`], so the host does this at every start and after every
    /// sign-in, and takes the session out again with [`Client::drop_adopted_session`].
    ///
    /// - **A renewed token.** With the account and the key that are in the process already, only the token changes. The
    ///   generation stays and all work goes on, with the new token from its next request. A request that was sent with
    ///   the old one may still be refused; that refusal ends nothing and raises no event. A live socket keeps the
    ///   session it was opened on until the server closes it.
    /// - **Another account, or another key** is a new session with a new generation: work of the one before it ends.
    /// - **The lock** stays as it is, whatever happened elsewhere: a screen that was locked stays locked, and a fresh
    ///   adopt with nobody signed in opens it (`SignedOut` to `Open`) for a host that started the lock itself; for every
    ///   other host [`Client::lock_screen_of_adopted_session`] works from the first adopted session on.
    ///
    /// Refused on a closed vault (`VaultClosed`), as [`Client::set_session`] is, and for an empty account or token and an
    /// `api_url` that is none (`InvalidAuthentication`).
    ///
    /// With a lock the host started itself ([`Client::start_lock`]) a signed-out app is open afterwards; every other
    /// lock state stays as it is.
    pub fn adopt_session(
        &self,
        api_url: &str,
        account_id: &str,
        token: Zeroizing<String>,
        master_key: MasterKey,
    ) -> Result<(Session, u64), ClientError> {
        let session = Session::from_authenticated(api_url, token.to_string(), account_id.to_owned(), master_key, 0)
            .map_err(|_| ClientError::InvalidAuthentication)?;
        let generation = self.with_session_cell(|authentication, cell| {
            if cell.flow.state() == LockState::VaultClosed {
                return Err(ClientError::VaultClosed);
            }
            let current = self.generation();
            let generation = match authentication
                .as_mut()
                .filter(|held| held.generation == current && held.is_same_account_and_key(&session))
            {
                Some(held) => {
                    if held.token.as_str() != session.token() {
                        held.token = Zeroizing::new(session.token().to_owned());
                        held.renewal += 1;
                        self.device_revoked.store(false, Ordering::Release);
                        self.session_revoked.store(false, Ordering::Release);
                        // The new token ends the wait of a password change ([`Client::send_flow`]): a late refusal
                        // of the old one is told apart by its renewal.
                        self.password_change_in_flight.store(false, Ordering::Release);
                    }
                    current
                }
                None => self.put_session(authentication, &session),
            };
            if cell.host_started && cell.flow.state() == LockState::SignedOut {
                let _ = cell.flow.known_device_unlocked();
            }
            Ok(generation)
        })??;
        Ok((session.at_generation(generation), generation))
    }

    /// The account generation a call sends on when it works with the key of `session`. `StaleAccount` when another account
    /// or another key came in since the caller took it: the token would be the new one's. Credentials without a key are a step
    /// on the way to a session, and only their account is compared.
    pub(crate) fn generation_of(&self, session: &Session) -> Result<u64, ClientError> {
        let authentication = self.authentication.lock().map_err(|_| ClientError::State)?;
        let held = authentication.as_ref().ok_or(ClientError::InvalidAuthentication)?;
        let same =
            held.master_key.is_none() && held.expected_user == session.owner() || held.is_same_account_and_key(session);
        if held.generation != self.generation() || !same {
            return Err(ClientError::StaleAccount);
        }
        Ok(held.generation)
    }

    /// Takes the session out of this process: the part of a sign-out that happens here. The key is wiped, the account
    /// generation moves, `WorkStopped` goes out, and everything that ran on the session ends: every
    /// [`crate::work_files::WorkFiles`], the live socket, the transfers. No store is touched and nothing is sent: the
    /// host ends the session at the server first, when it wants that, and deletes what it keeps itself. Returns the new
    /// generation. Without a session it does no harm.
    pub fn drop_adopted_session(&self) -> Result<u64, ClientError> {
        self.sign_out_authentication()
    }
}

impl Authentication {
    pub(super) fn sent_on(&self) -> SentOn {
        SentOn {
            generation: self.generation,
            renewal: self.renewal,
        }
    }

    /// False without a key: such credentials are a step on the way to a session.
    fn is_same_account_and_key(&self, session: &Session) -> bool {
        self.expected_user == session.owner()
            && self
                .master_key
                .as_ref()
                .is_some_and(|key| *key.to_bytes() == *session.master_key().to_bytes())
    }
}
