use base64::Engine;
#[cfg(feature = "shares")]
use beebeeb_core::share_flow::{member::PeerKeyExpectation, safety::key_fingerprint};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{Client, ClientError, Session};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactTrust {
    FirstUse,
    Trusted,
    KeyChanged,
}

pub fn observe_contact_key(
    store: &mut beebeeb_store::Store,
    contact_id: &str,
    public_key: &[u8],
    observed_at: i64,
) -> Result<ContactTrust, beebeeb_store::StoreError> {
    let remembered = store.contact_key(contact_id)?;
    match remembered {
        None => {
            store.put_contact_key(&beebeeb_store::ContactKey {
                contact_id: contact_id.to_string(),
                public_key: public_key.to_vec(),
                observed_at,
            })?;
            Ok(ContactTrust::FirstUse)
        }
        Some(remembered) if remembered.public_key == public_key => Ok(ContactTrust::Trusted),
        Some(_) => Ok(ContactTrust::KeyChanged),
    }
}

/// [`observe_contact_key`] for the contact the server names for an address. Which contact an address
/// is, only the server says, so the key is remembered for the address too, and both have to agree.
#[cfg(feature = "shares")]
pub(crate) fn observe_named_contact(
    store: &mut beebeeb_store::Store,
    email: &str,
    contact_id: &str,
    public_key: &[u8],
    observed_at: i64,
) -> Result<ContactTrust, beebeeb_store::StoreError> {
    let names = [contact_id.to_owned(), address_pin(email)];
    let mut known = false;
    for name in &names {
        match store.contact_key(name)? {
            Some(remembered) if remembered.public_key != public_key => return Ok(ContactTrust::KeyChanged),
            remembered => known |= remembered.is_some(),
        }
    }
    for name in &names {
        observe_contact_key(store, name, public_key, observed_at)?;
    }
    Ok(if known {
        ContactTrust::Trusted
    } else {
        ContactTrust::FirstUse
    })
}

/// The name the key of an address is remembered under, beside the contact's id.
#[cfg(feature = "shares")]
fn address_pin(email: &str) -> String {
    format!("email:{}", beebeeb_core::contact_keys::normalize_email(email))
}

/// [`observe_contact_key`] for an address alone, before a share is sealed or sent under `public_key`:
/// one that cannot be remembered is an error, and then nothing goes out.
#[cfg(feature = "shares")]
pub(crate) fn observe_address_key(
    store: &std::sync::Mutex<beebeeb_store::Store>,
    email: &str,
    public_key: &[u8],
) -> Result<ContactTrust, ContactServiceError> {
    let mut store = store.lock().map_err(|_| ClientError::State)?;
    let now = chrono::Utc::now().timestamp();
    Ok(observe_contact_key(&mut store, &address_pin(email), public_key, now)?)
}

/// Persist a key change only after the app has shown the warning and the
/// person explicitly accepts the new identity.
pub fn accept_contact_key(
    store: &mut beebeeb_store::Store,
    contact_id: &str,
    public_key: &[u8],
    observed_at: i64,
) -> Result<(), beebeeb_store::StoreError> {
    store.put_contact_key(&beebeeb_store::ContactKey {
        contact_id: contact_id.to_string(),
        public_key: public_key.to_vec(),
        observed_at,
    })
}

/// What may be sealed for a person, by the key this device remembers for them.
#[cfg(feature = "shares")]
#[derive(Debug)]
pub enum PinnedPeer {
    /// `contact_id` is `None` for someone who is not a contact yet: there is nothing to compare.
    Seal {
        contact_id: Option<String>,
        peer_key: PeerKeyExpectation,
    },
    /// The server's key is not the remembered one: seal nothing until the person accepts it
    /// ([`Client::accept_sender_key`]).
    KeyChanged { contact_id: String, public_key: Vec<u8> },
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncedContactKey {
    public_key: String,
    observed_at: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum ContactServiceError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Store(#[from] beebeeb_store::StoreError),
    #[error(transparent)]
    Core(#[from] beebeeb_core::CoreError),
    #[error("the contact or device id is invalid")]
    InvalidId,
    #[error("the synced contact record is invalid")]
    InvalidRecord,
}

impl Client {
    pub async fn fetch_contact_public_key(&self, contact_id: &str) -> Result<Vec<u8>, ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.fetch_contact_public_key_inner(contact_id).await
    }

    pub(crate) async fn fetch_contact_public_key_inner(
        &self,
        contact_id: &str,
    ) -> Result<Vec<u8>, ContactServiceError> {
        Uuid::parse_str(contact_id).map_err(|_| ContactServiceError::InvalidId)?;
        let answer: beebeeb_api::routes::auth::PublicKey = self
            .execute(&beebeeb_api::routes::auth::public_key(contact_id), &())
            .await?;
        if answer.user_id != contact_id {
            return Err(ContactServiceError::InvalidRecord);
        }
        let key = base64::engine::general_purpose::STANDARD
            .decode(answer.public_key)
            .map_err(|_| ContactServiceError::InvalidRecord)?;
        if key.len() != 32 {
            return Err(ContactServiceError::InvalidRecord);
        }
        Ok(key)
    }

    /// The pin of the contact `email` names (`GET /contacts/resolve`); a first key is remembered.
    /// An address this device knows keeps its key when the server names no contact for it: then
    /// only that key is sealed for.
    #[cfg(feature = "shares")]
    pub(crate) async fn pinned_peer(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
    ) -> Result<PinnedPeer, ContactServiceError> {
        let contact = self.resolve_contact(email).await?;
        let mut store = store.lock().map_err(|_| ClientError::State)?;
        let Some((contact_id, key)) = contact else {
            let peer_key = match store.contact_key(&address_pin(email))? {
                Some(pin) => PeerKeyExpectation::Compared(
                    key_fingerprint(&pin.public_key).map_err(|_| ContactServiceError::InvalidRecord)?,
                ),
                None => PeerKeyExpectation::NotCompared,
            };
            return Ok(PinnedPeer::Seal {
                contact_id: None,
                peer_key,
            });
        };
        let fingerprint = key_fingerprint(&key).map_err(|_| ContactServiceError::InvalidRecord)?;
        let observed_at = chrono::Utc::now().timestamp();
        Ok(
            match observe_named_contact(&mut store, email, &contact_id, &key, observed_at)? {
                ContactTrust::KeyChanged => PinnedPeer::KeyChanged {
                    contact_id,
                    public_key: key,
                },
                ContactTrust::FirstUse | ContactTrust::Trusted => PinnedPeer::Seal {
                    contact_id: Some(contact_id),
                    peer_key: PeerKeyExpectation::Compared(fingerprint),
                },
            },
        )
    }

    /// What `public_key` is to this device as the key of the person who shares something under the
    /// address `email`; `None` when there is nothing to compare it with, which an approved share
    /// never has: who made it is a contact.
    ///
    /// It has to be the key the server names for the contact and the one remembered for them. An
    /// address this device knows keeps its key when the server does not name it any more.
    #[cfg(feature = "shares")]
    pub(crate) async fn sender_trust(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
        public_key: &[u8],
    ) -> Result<Option<ContactTrust>, ClientError> {
        let failed = |error| match error {
            ContactServiceError::Client(error) => error,
            _ => ClientError::State,
        };
        let email = beebeeb_core::contact_keys::normalize_email(email);
        let contact = self.resolve_contact(&email).await.map_err(failed)?;
        let mut store = store.lock().map_err(|_| ClientError::State)?;
        let Some((contact_id, key)) = contact else {
            let pin = store
                .contact_key(&address_pin(&email))
                .map_err(|_| ClientError::State)?;
            return Ok(pin.map(|pin| {
                if pin.public_key == public_key {
                    ContactTrust::Trusted
                } else {
                    ContactTrust::KeyChanged
                }
            }));
        };
        if key != public_key {
            return Ok(Some(ContactTrust::KeyChanged));
        }
        let now = chrono::Utc::now().timestamp();
        observe_named_contact(&mut store, &email, &contact_id, &key, now)
            .map(Some)
            .map_err(|_| ClientError::State)
    }

    /// Remembers the key a share was just sealed for under the address, and under the contact the
    /// server names for it now. The share is made: best effort. `Err` when another key is remembered
    /// for them, with the contact the server names.
    #[cfg(feature = "shares")]
    pub(crate) async fn pin_sealed_key(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
        key: &[u8; 32],
    ) -> Result<(), Option<String>> {
        let contact_id = self.resolve_contact(email).await.ok().flatten().map(|(id, _)| id);
        let now = chrono::Utc::now().timestamp();
        let Ok(mut store) = store.lock() else { return Ok(()) };
        let trust = match &contact_id {
            Some(contact_id) => observe_named_contact(&mut store, email, contact_id, key, now),
            None => observe_contact_key(&mut store, &address_pin(email), key, now),
        };
        match trust {
            Ok(ContactTrust::KeyChanged) => Err(contact_id),
            _ => Ok(()),
        }
    }

    /// The person saw the warning about the key of an address, and said yes: of who shares something
    /// with them, or of who they invite. `public_key` is the key the warning was about; one that is
    /// not the contact's by now is refused. For someone the server names no contact for, such as a
    /// person with a new account, it is remembered for the address alone.
    #[cfg(feature = "shares")]
    pub async fn accept_sender_key(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
        public_key: &[u8],
        observed_at: i64,
    ) -> Result<(), ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        if public_key.len() != 32 {
            return Err(ContactServiceError::InvalidRecord);
        }
        let email = beebeeb_core::contact_keys::normalize_email(email);
        let contact = self.resolve_contact(&email).await?;
        if contact.as_ref().is_some_and(|(_, key)| key != public_key) {
            return Err(ContactServiceError::InvalidRecord);
        }
        let mut store = store.lock().map_err(|_| ClientError::State)?;
        for name in contact.map(|(id, _)| id).into_iter().chain([address_pin(&email)]) {
            accept_contact_key(&mut store, &name, public_key, observed_at)?;
        }
        Ok(())
    }

    /// The contact `email` names and their key, as the server has them now; `None` for someone who
    /// is not a contact.
    #[cfg(feature = "shares")]
    async fn resolve_contact(&self, email: &str) -> Result<Option<(String, Vec<u8>)>, ContactServiceError> {
        let query: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
        let request = crate::shares::share_request(
            beebeeb_core::auth_flow::Method::Get,
            format!("/api/v1/contacts/resolve?query={query}"),
        );
        let response = self.execute_share_flow(request, self.generation()).await?;
        if !response.ok() {
            return Err(ContactServiceError::InvalidRecord);
        }
        let contact = &response.body["contact"];
        let (Some(contact_id), Some(key)) = (contact["user_id"].as_str(), contact["x25519_public_key"].as_str()) else {
            return Ok(None);
        };
        // Keys are remembered by this id, beside those remembered by address.
        let contact_id = Uuid::parse_str(contact_id).map_err(|_| ContactServiceError::InvalidRecord)?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(key)
            .ok()
            .filter(|key| key.len() == 32)
            .ok_or(ContactServiceError::InvalidRecord)?;
        Ok(Some((contact_id.to_string(), key)))
    }

    pub async fn observe_contact_key_from_server(
        &self,
        store: &mut beebeeb_store::Store,
        contact_id: &str,
        observed_at: i64,
    ) -> Result<ContactTrust, ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let public_key = self.fetch_contact_public_key_inner(contact_id).await?;
        observe_contact_key(store, contact_id, &public_key, observed_at).map_err(Into::into)
    }

    /// The person saw the warning and said yes. `public_key` is the key the warning showed, never
    /// whatever the server answers by now.
    pub fn accept_shown_contact_key(
        &self,
        store: &mut beebeeb_store::Store,
        contact_id: &str,
        public_key: &[u8],
        observed_at: i64,
    ) -> Result<(), ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        if public_key.len() != 32 {
            return Err(ContactServiceError::InvalidRecord);
        }
        accept_contact_key(store, contact_id, public_key, observed_at).map_err(Into::into)
    }

    pub async fn observe_and_sync_contact_key(
        &self,
        store: &mut beebeeb_store::Store,
        session: &Session,
        device_id: &str,
        contact_id: &str,
        public_key: &[u8],
        observed_at: i64,
    ) -> Result<ContactTrust, ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let trust = observe_contact_key(store, contact_id, public_key, observed_at)?;
        if trust == ContactTrust::KeyChanged {
            return Ok(trust);
        }
        let contact = Uuid::parse_str(contact_id).map_err(|_| ContactServiceError::InvalidId)?;
        Uuid::parse_str(device_id).map_err(|_| ContactServiceError::InvalidId)?;
        let plaintext = serde_json::to_string(&SyncedContactKey {
            public_key: base64::engine::general_purpose::STANDARD.encode(public_key),
            observed_at,
        })
        .map_err(|_| ContactServiceError::InvalidRecord)?;
        let envelope = session.seal_contact_key(&contact, &plaintext)?;
        self.execute_for_generation(
            &beebeeb_api::routes::settings::set_preference(&format!("client_meta.contact.{contact_id}")),
            &beebeeb_api::routes::settings::SetPreference {
                value: Value::String(envelope),
            },
            self.generation_of(session)?,
        )
        .await?;
        Ok(trust)
    }

    pub async fn refresh_contact_key(
        &self,
        store: &mut beebeeb_store::Store,
        session: &Session,
        device_id: &str,
        contact_id: &str,
    ) -> Result<Option<ContactTrust>, ContactServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let preference: beebeeb_api::routes::settings::Preference = self
            .execute(
                &beebeeb_api::routes::settings::preference(&format!("client_meta.contact.{contact_id}")),
                &(),
            )
            .await?;
        let Some(envelope) = preference.value.as_str() else {
            return Ok(None);
        };
        let contact = Uuid::parse_str(contact_id).map_err(|_| ContactServiceError::InvalidId)?;
        Uuid::parse_str(device_id).map_err(|_| ContactServiceError::InvalidId)?;
        let plaintext = session.open_contact_key(&contact, envelope)?;
        let record: SyncedContactKey =
            serde_json::from_str(&plaintext).map_err(|_| ContactServiceError::InvalidRecord)?;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(record.public_key)
            .map_err(|_| ContactServiceError::InvalidRecord)?;
        observe_contact_key(store, contact_id, &public_key, record.observed_at)
            .map(Some)
            .map_err(Into::into)
    }
}
