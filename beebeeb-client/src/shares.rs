//! The account's shares: links to a file or a folder, person shares of a file or a folder, file
//! requests, and the lists and revocations around them. Links and person shares are made by core's
//! sans-IO `share_flow`, sent over this client's transport as the flow built them, so a native app
//! and the web send the same bodies; this module adds the account's session and the key of the item.
//! A received link is read and saved on a client of its own ([`Client::anonymous`]).

use base64::Engine;
use beebeeb_api::{
    ApiError,
    routes::{file_requests, folder_links, invites, shares},
};
use beebeeb_core::{
    auth_flow::{HttpRequest, HttpResponse, Method, RequestAuth},
    contact_keys::normalize_email,
    item_id::{ItemClass, item_class},
    kdf::{FileKey, MasterKey, derive_file_key},
    share_flow::{
        ShareFlowError, cancel_invite_request,
        folder::{
            CreatedFolderLink, FolderInviteInput, FolderLinkInput, FolderRows, FolderSend, FolderShare, FolderStep,
        },
        folder_keys::{CustodyMemory, canonical_folder_id},
        folder_upgrade::{FolderUpgrade, UpgradeStep},
        link::{CreateLink, CreatedLink, LinkOptions, LinkStep},
        member::{self, InviteOutcome, InviteStep, MemberInvite, PeerKeyExpectation, SealedApproval, ShareTarget},
        request::{CreateRequest, CreatedRequest, RequestOptions},
        safety::key_fingerprint,
    },
};
use serde_json::Value;

use crate::contacts::{ContactServiceError, ContactTrust, PinnedPeer, observe_address_key};
use crate::{Client, ClientError, SessionKey, TransportError};

/// The expiry a file request gets when its caller sets none. A link has no default: one created
/// without `expires_in_hours` does not expire.
pub const DEFAULT_LINK_EXPIRY_HOURS: i64 = 30 * 24;

#[derive(Debug, thiserror::Error)]
pub enum ShareServiceError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Store(#[from] beebeeb_store::StoreError),
    /// Core's share flow stopped; `code()` is the stable string an app maps to its words.
    #[error(transparent)]
    Flow(#[from] ShareFlowError),
    #[error("the contact key changed; confirm the new identity before sharing")]
    ContactKeyChanged,
    /// The item is not under the account's own key: a foreign item's key comes from its owner envelope
    /// or a folder wrap and is never derived, and the content of a file request's file, renamed or
    /// not, is under its sender's. It is not shared from here, and nothing was sent.
    #[error("the key of this item is not available to share it")]
    KeyUnavailable,
    /// The app could not record that it saw a folder's custody record, so no request that would use
    /// the folder's key was sent after it. A conversion is stored on the server by then.
    #[error("the folder's custody could not be recorded on this device")]
    CustodyNotRecorded,
    /// The recipient's key could not be checked against the remembered one, so nothing was sealed.
    #[error(transparent)]
    Contact(#[from] ContactServiceError),
    /// The server's limit of links on one folder.
    #[error("this folder has as many links as it can have")]
    TooManyLinks,
    /// A claimed folder invite needs the folder's key, which this service does not seal.
    #[error("a folder invite is not approved from here")]
    FolderApproval,
    #[error("the received file could not be written")]
    Output,
}

/// The state a link, a person share or a file request shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Active,
    Expired,
    Revoked,
    Pending,
    Claimed,
    Approved,
    Denied,
}

impl LinkState {
    /// A link or a file request. `revoked` includes a closed request; `used_up` is a link that has
    /// had all its opens.
    pub fn of_link(revoked: bool, expires_at: Option<&str>, used_up: bool) -> Self {
        if revoked {
            Self::Revoked
        } else if used_up || is_past(expires_at) {
            Self::Expired
        } else {
            Self::Active
        }
    }

    /// A person share, from the server's status.
    pub fn of_invite(status: &str, expires_at: Option<&str>) -> Self {
        match status {
            "denied" | "declined" => Self::Denied,
            _ if is_past(expires_at) => Self::Expired,
            "claimed" => Self::Claimed,
            "approved" => Self::Approved,
            _ => Self::Pending,
        }
    }
}

/// A server time (RFC 3339) as Unix seconds.
pub fn unix_time(at: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(at).ok().map(|t| t.timestamp())
}

fn is_past(at: Option<&str>) -> bool {
    at.and_then(unix_time)
        .is_some_and(|t| t <= chrono::Utc::now().timestamp())
}

/// What became of an invite that was made or answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteAnswer {
    /// `left_out`: how many items in a shared folder got no key, because this device does not show
    /// them there or because they came through a file request.
    Stored {
        invite_id: String,
        state: LinkState,
        left_out: u32,
    },
    /// The person's key, `public_key`, is not the one remembered for their address: nothing is
    /// shared. Show the warning; [`Client::accept_sender_key`] is the only way on. `contact_id` is
    /// `None` when the server names no contact for the address.
    ContactKeyChanged {
        contact_id: Option<String>,
        public_key: Vec<u8>,
    },
}

impl Client {
    /// A public link to one of the account's files (core `share_flow::link`). A random link key
    /// `K_c` wraps the file key; the token and `K_c` are also wrapped under the account key, so the
    /// owner can copy the link again later (`share_flow::link::rebuild_link`). `app_url` is the web
    /// origin the link opens. A link without `options.expires_in_hours` does not expire. The
    /// returned `link` carries `K_c` after `#key=`: copy it, show `share_flow::display_form` of it.
    pub async fn create_share_link(
        &self,
        app_url: &str,
        file_id: &str,
        options: &LinkOptions,
    ) -> Result<CreatedLink, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let session_key = self.held_key()?;
        self.require_own_key(session_key.generation(), file_id).await?;
        let (mut flow, mut request) = {
            let file_key = owned_file_key(session_key.master_key(), file_id)?;
            CreateLink::start(app_url, file_id, session_key.master_key(), &file_key, options)?
        };
        loop {
            let response = self.execute_share_flow(request, session_key.generation()).await?;
            match flow.on_response(response)? {
                LinkStep::Send(next) => request = next,
                LinkStep::Created(created) => return Ok(created),
            }
        }
    }

    /// Refuses a file whose content is not under the key derived for it. What a list or a sync said
    /// about the row counts; one this process has not read yet is read first.
    async fn require_own_key(&self, generation: u64, file_id: &str) -> Result<(), ShareServiceError> {
        if matches!(item_class(file_id), Ok(ItemClass::Owner)) && !self.row_is_known(file_id) {
            self.read_file_row(generation, file_id).await?;
        }
        if self.row_is_special(file_id) {
            return Err(ShareServiceError::KeyUnavailable);
        }
        Ok(())
    }

    pub async fn my_share_links(&self) -> Result<shares::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&shares::mine(), &()).await
    }

    pub async fn revoke_share_link(&self, id: &str) -> Result<(), ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&shares::revoke(id), &()).await.map(|_| ())
    }

    pub async fn incoming_invites(&self) -> Result<invites::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&invites::incoming(), &()).await
    }

    pub async fn sent_invites(&self) -> Result<invites::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&invites::sent(), &()).await
    }

    /// A person share of one of the account's files (core `share_flow::member`). The invite names
    /// the recipient by `email`; when the server answers that the recipient already has a key, the
    /// file key is sealed for that key and the invite approved (`Shared`). `peer_key` is required:
    /// with `Compared(fingerprint)` (`share_flow::safety::key_fingerprint`) a server key with another
    /// fingerprint has nothing sealed for it, and the outcome is `PeerKeyChanged`.
    pub async fn create_invite(
        &self,
        file_id: &str,
        email: &str,
        peer_key: PeerKeyExpectation,
    ) -> Result<InviteOutcome, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.create_invite_inner(file_id, email, peer_key, |_| Ok(ContactTrust::Trusted))
            .await
    }

    /// `remember` gets the key an approval is sealed for before that approval is sent.
    pub(crate) async fn create_invite_inner(
        &self,
        file_id: &str,
        email: &str,
        peer_key: PeerKeyExpectation,
        remember: impl Fn(&[u8; 32]) -> Result<ContactTrust, ContactServiceError>,
    ) -> Result<InviteOutcome, ShareServiceError> {
        let session_key = self.held_key()?;
        self.require_own_key(session_key.generation(), file_id).await?;
        let (mut flow, mut request) = {
            let file_key = owned_file_key(session_key.master_key(), file_id)?;
            let target = ShareTarget {
                item_id: file_id.to_owned(),
                is_folder: false,
            };
            MemberInvite::start(&target, email, session_key.master_key(), &file_key, peer_key)?
        };
        loop {
            if let Some(changed) = refused_key(flow.approving(), &remember)? {
                return Ok(changed);
            }
            let response = self.execute_share_flow(request, session_key.generation()).await?;
            match flow.on_response(response)? {
                InviteStep::Send(next) => request = next,
                InviteStep::Done(outcome) => return Ok(outcome),
            }
        }
    }

    /// [`Self::create_invite`] to a contact whose key this device remembers (`contacts`). A key that
    /// differs from the remembered one is refused before anything is sent
    /// ([`ShareServiceError::ContactKeyChanged`]); a first key is remembered. The file key is then
    /// sealed only for `presented_public_key`: when the server answers with another key for `email`,
    /// nothing is sealed and the outcome is `PeerKeyChanged`.
    pub async fn create_trusted_invite(
        &self,
        store: &mut beebeeb_store::Store,
        file_id: &str,
        email: &str,
        contact_id: &str,
        presented_public_key: &[u8],
        observed_at: i64,
    ) -> Result<InviteOutcome, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let fingerprint = key_fingerprint(presented_public_key)?;
        let trust = crate::contacts::observe_contact_key(store, contact_id, presented_public_key, observed_at)?;
        if trust == crate::contacts::ContactTrust::KeyChanged {
            return Err(ShareServiceError::ContactKeyChanged);
        }
        self.create_invite_inner(file_id, email, PeerKeyExpectation::Compared(fingerprint), |_| Ok(trust))
            .await
    }

    /// A person share of one of the account's files by email. The key of someone this device knows,
    /// as a contact or by their address, must be the one it remembers.
    pub async fn invite_by_email(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        file_id: &str,
        email: &str,
    ) -> Result<InviteAnswer, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let email = normalize_email(email);
        let _turn = self.sealing_turn().await?;
        let (contact_id, peer_key) = match self.pinned_peer(store, &email).await? {
            PinnedPeer::Seal { contact_id, peer_key } => (contact_id, peer_key),
            PinnedPeer::KeyChanged { contact_id, public_key } => return Ok(key_changed(contact_id, public_key)),
        };
        let outcome = self
            .create_invite_inner(file_id, &email, peer_key, |key| observe_address_key(store, &email, key))
            .await?;
        self.settle_invite(store, &email, outcome, contact_id, 0).await
    }

    /// Waits until no other share is sealed for a person, and holds that turn: of two shares for
    /// somebody new, the second finds the key the first was sealed for. The account and the lock are
    /// asked again after the wait. Nothing that runs in a turn asks for another.
    async fn sealing_turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ClientError> {
        let generation = self.generation();
        let turn = self.sealing.lock().await;
        if self.generation() != generation {
            return Err(ClientError::StaleAccount);
        }
        self.person_call(crate::LockedAction::ShareFiles)?;
        Ok(turn)
    }

    /// Takes back an invite whose key was refused, so the person can be invited again once their new
    /// key is accepted. Best effort: it opens nothing.
    async fn withdraw_invite(&self, invite_id: &str) {
        if let Ok(request) = cancel_invite_request(invite_id) {
            let _ = self.execute_share_flow(request, self.generation()).await;
        }
    }

    /// After a key was sealed for someone who was no contact yet, and remembered for their address:
    /// remembers it for the contact they are now, so a later change warns. `Some` when this device
    /// remembers another key for them: the invite is taken back.
    async fn pin_first_key(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
        invite_id: &str,
        key: &[u8; 32],
    ) -> Option<InviteAnswer> {
        let contact_id = self.pin_sealed_key(store, email, key).await.err()?;
        self.withdraw_invite(invite_id).await;
        Some(InviteAnswer::ContactKeyChanged {
            contact_id,
            public_key: key.to_vec(),
        })
    }

    /// What an invite that was made comes to: the key it was sealed for is remembered, and one whose
    /// key was refused is taken back.
    async fn settle_invite(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        email: &str,
        outcome: InviteOutcome,
        contact_id: Option<String>,
        left_out: u32,
    ) -> Result<InviteAnswer, ShareServiceError> {
        match &outcome {
            InviteOutcome::Shared {
                invite_id,
                recipient_public_key,
            }
            | InviteOutcome::AwaitingApproval {
                invite_id,
                recipient_public_key: Some(recipient_public_key),
            } if contact_id.is_none() => {
                if let Some(changed) = self.pin_first_key(store, email, invite_id, recipient_public_key).await {
                    return Ok(changed);
                }
            }
            InviteOutcome::PeerKeyChanged { invite_id, .. } => self.withdraw_invite(invite_id).await,
            _ => {}
        }
        invite_answer(outcome, contact_id, left_out)
    }

    /// A person share of a folder by email: the contact's key as for [`Self::invite_by_email`], the
    /// custody arguments as for [`Self::create_folder_link`]. Only what this device shows in the folder
    /// is shared; before its first sync ended nothing is ([`ClientError::State`]). A folder shared by
    /// an earlier invite is converted on the way, as [`Self::convert_shared_folder`] does.
    pub async fn invite_to_folder(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        folder_id: &str,
        email: &str,
        shared_folders_write: bool,
        custody: CustodyMemory,
        mut record_custody_seen: impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<InviteAnswer, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let email = normalize_email(email);
        let _turn = self.sealing_turn().await?;
        let (contact_id, peer_key) = match self.pinned_peer(store, &email).await? {
            PinnedPeer::Seal { contact_id, peer_key } => (contact_id, peer_key),
            PinnedPeer::KeyChanged { contact_id, public_key } => return Ok(key_changed(contact_id, public_key)),
        };
        let session_key = self.held_key()?;
        let rows = {
            let store = store.lock().map_err(|_| ClientError::State)?;
            shown_rows(&store, folder_id)?
        };
        let start = |custody| {
            let input = FolderInviteInput {
                folder_id,
                email: &email,
                shared_folders_write,
                custody,
                peer_key,
            };
            FolderShare::invite(input, session_key.master_key())
        };
        let folder = FolderToShare {
            folder_id,
            rows,
            custody,
        };
        let (flow, ended) = self
            .share_folder(folder, &session_key, start, &mut record_custody_seen, |key| {
                observe_address_key(store, &email, key)
            })
            .await?;
        match ended {
            FolderStep::Done(outcome) => {
                self.settle_invite(store, &email, outcome, contact_id, left_out(&flow))
                    .await
            }
            _ => Err(ShareFlowError::WrongState.into()),
        }
    }

    /// Approve a person share its recipient claimed after it was made
    /// (core `share_flow::member::approve_request`): the file key is sealed for
    /// `recipient_public_key_b64`, the key the server lists with the claim. `peer_key` as for
    /// [`Self::create_invite`]; a key it does not match is `ShareFlowError::PeerKeyChanged`, with
    /// nothing sealed. Returns the key the file key was sealed for.
    pub async fn approve_invite(
        &self,
        invite_id: &str,
        file_id: &str,
        recipient_public_key_b64: &str,
        peer_key: PeerKeyExpectation,
    ) -> Result<[u8; 32], ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let session_key = self.held_key()?;
        self.require_own_key(session_key.generation(), file_id).await?;
        let SealedApproval {
            request,
            recipient_public_key,
        } = {
            let file_key = owned_file_key(session_key.master_key(), file_id)?;
            member::approve_request(
                invite_id,
                file_id,
                recipient_public_key_b64,
                session_key.master_key(),
                &file_key,
                peer_key,
            )?
        };
        let response = self.execute_share_flow(request, session_key.generation()).await?;
        if !response.ok() {
            return Err(ShareFlowError::from_status(&response).into());
        }
        Ok(recipient_public_key)
    }

    pub async fn deny_invite(&self, id: &str) -> Result<(), ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&invites::deny(id), &()).await.map(|_| ())
    }

    /// Yes or no to an invite. A claim that waits for this account is approved (the file key sealed
    /// for the claimer) or denied; an invite sent to this account is claimed or declined.
    ///
    /// `item_id` and `email` are the item and the address the person was shown with the invite.
    /// Only that item's key is ever sealed, and only for that address: a claim the server lists
    /// for another one is refused, and so is a yes to a claim without them.
    pub async fn answer_invite(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        invite_id: &str,
        item_id: Option<&str>,
        email: Option<&str>,
        accept: bool,
    ) -> Result<InviteAnswer, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        uuid::Uuid::parse_str(invite_id).map_err(|_| ShareFlowError::InvalidInput("invite id"))?;
        let stored = |state| InviteAnswer::Stored {
            invite_id: invite_id.to_owned(),
            state,
            left_out: 0,
        };
        let claims = self
            .share_ok(share_request(
                Method::Get,
                "/api/v1/shares/invites/pending-approval".into(),
            ))
            .await?;
        let claim = claims["invites"]
            .as_array()
            .and_then(|list| list.iter().find(|row| row["id"] == invite_id));
        let Some(claim) = claim else {
            let (verb, state) = if accept {
                ("claim", LinkState::Claimed)
            } else {
                ("decline", LinkState::Denied)
            };
            let path = format!("/api/v1/shares/invites/{invite_id}/{verb}");
            self.share_ok(share_request(Method::Post, path)).await?;
            return Ok(stored(state));
        };
        if !accept {
            self.deny_invite(invite_id).await?;
            return Ok(stored(LinkState::Denied));
        }
        let folder = self
            .sent_invites()
            .await?
            .invites
            .iter()
            .any(|row| row.id == invite_id && row.extra.get("is_folder_share") == Some(&Value::Bool(true)));
        if folder {
            return Err(ShareServiceError::FolderApproval);
        }
        let field = |name: &str| claim[name].as_str().ok_or(ShareFlowError::Protocol("claim"));
        let item_id = item_id.ok_or(ShareFlowError::InvalidInput("item id"))?;
        let email = normalize_email(email.ok_or(ShareFlowError::InvalidInput("email"))?);
        if !field("file_id")?.eq_ignore_ascii_case(item_id) || normalize_email(field("recipient_email")?) != email {
            return Err(ShareFlowError::Protocol("claim").into());
        }
        let _turn = self.sealing_turn().await?;
        let (contact_id, peer_key) = match self.pinned_peer(store, &email).await? {
            PinnedPeer::Seal { contact_id, peer_key } => (contact_id, peer_key),
            PinnedPeer::KeyChanged { contact_id, public_key } => return Ok(key_changed(contact_id, public_key)),
        };
        let listed = field("recipient_public_key")?;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(listed.trim())
            .map_err(|_| ShareFlowError::Protocol("claim"))?;
        // Only a key that can be sealed for is remembered, and before the approval is sent.
        key_fingerprint(&public_key)?;
        if observe_address_key(store, &email, &public_key)? == ContactTrust::KeyChanged {
            return Ok(InviteAnswer::ContactKeyChanged { contact_id, public_key });
        }
        match self
            .approve_invite(invite_id, field("file_id")?, listed, peer_key)
            .await
        {
            Ok(key) => {
                if contact_id.is_none()
                    && let Some(changed) = self.pin_first_key(store, &email, invite_id, &key).await
                {
                    return Ok(changed);
                }
                Ok(stored(LinkState::Approved))
            }
            Err(ShareServiceError::Flow(ShareFlowError::PeerKeyChanged)) => {
                Ok(InviteAnswer::ContactKeyChanged { contact_id, public_key })
            }
            Err(error) => Err(error),
        }
    }

    /// Lends the account key to `read`, which opens the names and rebuilds the links of the lists.
    /// A person's call, and the key never leaves Rust.
    pub fn with_share_key<R>(&self, read: impl FnOnce(&MasterKey) -> R) -> Result<R, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        Ok(read(self.held_key()?.master_key()))
    }

    /// One share request that has no typed route, on this client's session, answered whatever its
    /// status. A request on the session is a person's: the screen lock refuses it.
    pub async fn share_call(&self, request: HttpRequest) -> Result<HttpResponse, ShareServiceError> {
        if request.auth != RequestAuth::None {
            self.person_call(crate::LockedAction::ShareFiles)?;
        }
        let generation = self.generation();
        Ok(self.execute_share_flow(request, generation).await?)
    }

    /// [`Self::share_call`] for a request whose only good answer is a 2xx: its body.
    pub async fn share_ok(&self, request: HttpRequest) -> Result<Value, ShareServiceError> {
        let response = self.share_call(request).await?;
        if !response.ok() {
            return Err(ShareFlowError::from_status(&response).into());
        }
        Ok(response.body)
    }

    /// A live folder link (core `share_flow::folder::FolderShare::link`): the folder key from its
    /// custody record (minted and registered when the folder has none and no active invite), every
    /// descendant's key wrapped under it, and the link's owner copies sealed under the share id the
    /// flow proposes. `input.custody` is this device's custody memory. `record_custody_seen` gets
    /// every folder the flow sees with a custody record BEFORE the request that uses its key is sent:
    /// persist the id durably there, or return an error (such as
    /// [`ShareServiceError::CustodyNotRecorded`]) to stop with that request unsent. The returned
    /// `link` carries the link key after `#key=`.
    ///
    /// Every row the server lists below the folder is shared: for a host that keeps no tree. One
    /// that does uses [`Self::create_shown_folder_link`]. A folder shared by an earlier invite is
    /// converted on the way, as [`Self::convert_shared_folder`] does.
    pub async fn create_folder_link(
        &self,
        input: FolderLinkInput<'_>,
        record_custody_seen: impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<CreatedFolderLink, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.folder_link(input, FolderRows::AsListed, record_custody_seen)
            .await
            .map(|(link, _)| link)
    }

    /// [`Self::create_folder_link`] for only what this device shows in the folder, and how many
    /// items the server listed there that are left out. Before the device's first sync ended
    /// nothing is shared ([`ClientError::State`]).
    pub async fn create_shown_folder_link(
        &self,
        store: &std::sync::Mutex<beebeeb_store::Store>,
        input: FolderLinkInput<'_>,
        record_custody_seen: impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<(CreatedFolderLink, u32), ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let rows = {
            let store = store.lock().map_err(|_| ClientError::State)?;
            shown_rows(&store, input.folder_id)?
        };
        self.folder_link(input, rows, record_custody_seen).await
    }

    async fn folder_link(
        &self,
        input: FolderLinkInput<'_>,
        rows: FolderRows,
        mut record_custody_seen: impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<(CreatedFolderLink, u32), ShareServiceError> {
        let session_key = self.held_key()?;
        let folder = FolderToShare {
            folder_id: input.folder_id,
            rows,
            custody: input.custody.clone(),
        };
        let start = |custody| {
            let input = FolderLinkInput {
                custody,
                ..input.clone()
            };
            FolderShare::link(input, session_key.master_key())
        };
        let (flow, ended) = self
            .share_folder(folder, &session_key, start, &mut record_custody_seen, |_| {
                // A link is sealed for nobody.
                Ok(ContactTrust::Trusted)
            })
            .await?;
        match ended {
            FolderStep::LinkCreated(created) => Ok((created, left_out(&flow))),
            // A link flow never ends in an invite's outcome.
            _ => Err(ShareFlowError::WrongState.into()),
        }
    }

    /// Gives a folder shared by an earlier invite its custody record, with the key its members hold,
    /// and seals every key the folder has again under it (core
    /// `share_flow::folder_upgrade::FolderUpgrade`). From then on the folder takes the keys of what
    /// is added later. Nobody gets anything they did not have. A folder that has its record already
    /// ends well too. The custody arguments are as for [`Self::create_folder_link`]:
    /// `record_custody_seen` gets the folder before this returns.
    pub async fn convert_shared_folder(
        &self,
        folder_id: &str,
        custody: CustodyMemory,
        mut record_custody_seen: impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<(), ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let _turn = self.sealing_turn().await?;
        let session_key = self.held_key()?;
        self.upgrade_folder(folder_id, &session_key, custody, &mut record_custody_seen)
            .await
            .map(drop)
    }

    /// [`Self::convert_shared_folder`] for a caller that did the lock's check and may hold the
    /// sealing turn: it takes none. Returns the folder's id for the caller's own custody memory.
    async fn upgrade_folder(
        &self,
        folder_id: &str,
        session_key: &SessionKey,
        custody: CustodyMemory,
        record_custody_seen: &mut impl FnMut(&str) -> Result<(), ShareServiceError>,
    ) -> Result<String, ShareServiceError> {
        let generation = session_key.generation();
        let (mut flow, mut step) = FolderUpgrade::start(folder_id, session_key.master_key(), custody)?;
        loop {
            match step {
                UpgradeStep::Send(FolderSend {
                    request,
                    mark_custody_seen,
                }) => {
                    if let Some(seen) = mark_custody_seen {
                        record_custody_seen(&seen)?;
                    }
                    let has_rows = request.path.starts_with("/api/v1/shared-folders/");
                    let response = match self.execute_share_flow(request, generation).await {
                        // More rows than one call of this client carries: as the server's own 413.
                        Err(
                            ClientError::Api(ApiError::RequestBodyTooLarge { .. } | ApiError::ResponseTooLarge { .. })
                            | ClientError::Transport(TransportError::ResponseTooLarge),
                        ) if has_rows => return Err(ShareFlowError::FolderTooLarge.into()),
                        answer => answer?,
                    };
                    step = flow.on_response(response)?;
                }
                UpgradeStep::Done { mark_custody_seen, .. } => {
                    let recorded = record_custody_seen(&mark_custody_seen);
                    // The server has the record, whether or not this device could note it.
                    self.forget_folders(generation);
                    #[cfg(all(feature = "store", feature = "uploads"))]
                    self.wake_folder_keys(&mark_custody_seen);
                    return recorded.map(|()| mark_custody_seen);
                }
            }
        }
    }

    /// Runs a folder flow to its end. A folder that has to be converted first is, once, and the flow
    /// starts again once. `remember` as for [`Self::create_invite_inner`].
    async fn share_folder(
        &self,
        folder: FolderToShare<'_>,
        session_key: &SessionKey,
        start: impl Fn(CustodyMemory) -> Result<(FolderShare, FolderStep), ShareFlowError>,
        record_custody_seen: &mut impl FnMut(&str) -> Result<(), ShareServiceError>,
        remember: impl Fn(&[u8; 32]) -> Result<ContactTrust, ContactServiceError>,
    ) -> Result<(FolderShare, FolderStep), ShareServiceError> {
        let FolderToShare {
            folder_id,
            rows,
            mut custody,
        } = folder;
        let mut converted = false;
        loop {
            let (mut flow, step) = start(custody.clone())?;
            flow.take_only(rows.clone());
            let ended = self
                .run_folder_share(
                    &mut flow,
                    step,
                    session_key.generation(),
                    record_custody_seen,
                    &remember,
                )
                .await;
            match ended {
                Err(ShareServiceError::Flow(ShareFlowError::FolderNeedsUpgrade)) if !converted => {
                    converted = true;
                    let seen = self
                        .upgrade_folder(folder_id, session_key, custody.clone(), record_custody_seen)
                        .await?;
                    custody.seen.insert(seen);
                }
                ended => return ended.map(|step| (flow, step)),
            }
        }
    }

    /// Sends a folder flow's requests until it ends; `remember` as for [`Self::create_invite_inner`].
    async fn run_folder_share(
        &self,
        flow: &mut FolderShare,
        mut step: FolderStep,
        generation: u64,
        record_custody_seen: &mut impl FnMut(&str) -> Result<(), ShareServiceError>,
        remember: impl Fn(&[u8; 32]) -> Result<ContactTrust, ContactServiceError>,
    ) -> Result<FolderStep, ShareServiceError> {
        loop {
            let FolderStep::Send(FolderSend {
                request,
                mark_custody_seen,
            }) = step
            else {
                return Ok(step);
            };
            if let Some(changed) = refused_key(flow.approving(), &remember)? {
                return Ok(FolderStep::Done(changed));
            }
            if let Some(folder_id) = mark_custody_seen {
                record_custody_seen(&folder_id)?;
            }
            let response = self.execute_share_flow(request, generation).await?;
            let full = response.status == 409
                && [&response.body["code"], &response.body["error"]].contains(&&Value::from("too_many_links"));
            step = match flow.on_response(response) {
                Err(_) if full => return Err(ShareServiceError::TooManyLinks),
                next => next?,
            };
        }
    }

    pub async fn folder_links(&self, folder_id: Option<&str>) -> Result<folder_links::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&folder_links::list(folder_id), &()).await
    }

    pub async fn revoke_folder_link(&self, id: &str) -> Result<(), ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&folder_links::revoke(id), &()).await.map(|_| ())
    }

    /// The key of one of the account's shared folders, from its custody record; `None` when it has
    /// no record that opens. It reads the names of who did something in the folder.
    pub async fn shared_folder_key(&self, folder_id: &str) -> Result<Option<FileKey>, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let folder_id = canonical_folder_id(folder_id).ok_or(ShareFlowError::InvalidInput("folder id"))?;
        let path = format!("/api/v1/shared-folders/{folder_id}");
        let response = self.share_call(share_request(Method::Get, path)).await?;
        let Some(wrapped) = response.body["owner_wrapped_folder_key"]
            .as_str()
            .filter(|_| response.ok())
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
            .filter(|b| b.len() == beebeeb_core::share_flow::WRAPPED_KEY_LEN)
        else {
            return Ok(None);
        };
        let blob = beebeeb_types::EncryptedBlob {
            cipher_suite: beebeeb_types::CipherSuite::V1Aes256Gcm,
            nonce: wrapped[..12].to_vec(),
            ciphertext: wrapped[12..].to_vec(),
        };
        let session_key = self.held_key()?;
        Ok(beebeeb_core::kdf::unwrap_folder_custody(session_key.master_key(), folder_id.as_bytes(), &blob).ok())
    }

    pub async fn create_file_request(
        &self,
        mut request: file_requests::Create,
    ) -> Result<file_requests::Created, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        request
            .expires_in_secs
            .get_or_insert(DEFAULT_LINK_EXPIRY_HOURS.saturating_mul(3600));
        self.execute(&file_requests::create(), &request).await
    }

    /// A file request with its keypair made by core (`share_flow::request`); the link carries the
    /// request's public key after `#`. It expires only when `options` says so.
    pub async fn create_file_request_link(
        &self,
        app_url: &str,
        options: &RequestOptions,
    ) -> Result<CreatedRequest, ShareServiceError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let session_key = self.held_key()?;
        let (mut flow, request) = CreateRequest::start(app_url, options, session_key.master_key())?;
        let response = self.execute_share_flow(request, session_key.generation()).await?;
        Ok(flow.on_response(response)?)
    }

    pub async fn file_requests(&self) -> Result<file_requests::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&file_requests::list(), &()).await
    }

    pub async fn close_file_request(&self, id: &str) -> Result<file_requests::FileRequest, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        self.execute(&file_requests::close(id), &()).await
    }
}

#[cfg(all(feature = "downloads", feature = "native-transport"))]
impl Client {
    /// A client with no session, for a received link: its recipient is anonymous, and the 401 of a
    /// wrong passphrase must never end the account's session.
    pub fn anonymous(&self, api_base: &str) -> Result<Client, ClientError> {
        let config = crate::ClientConfig::new(
            self.reported_device_name(),
            self.reported_client_version(),
            self.app_id(),
        );
        Client::with_reqwest(config, api_base)
    }

    /// Writes a received link's file to `output`, decrypted. On an error the output is partial and
    /// must be thrown away.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_received_file(
        &self,
        api_base: &str,
        token: &str,
        passphrase: Option<&str>,
        file_id: &str,
        file_key: &FileKey,
        metadata: &beebeeb_core::encrypt::NameMetadata,
        size_bytes: u64,
        output: &mut std::fs::File,
    ) -> Result<(), ShareServiceError> {
        use std::io::Write;

        let mut decryptor = beebeeb_core::chunk_stream::ChunkDecryptor::for_version_with_file_key(
            FileKey::from_bytes(*file_key.as_bytes()),
            file_id,
            metadata.chunk_format,
            metadata.version,
        );
        let mut written = 0u64;
        let mut open = |frame: &[u8]| -> Result<(), ShareServiceError> {
            let plain = decryptor.push_frame(frame).map_err(|_| ShareFlowError::Crypto)?;
            written += plain.data.len() as u64;
            output.write_all(&plain.data).map_err(|_| ShareServiceError::Output)
        };
        match self.execute(&shares::chunk_manifest(token, passphrase), &()).await {
            Ok(manifest) => {
                for index in 0..manifest.chunk_count {
                    let chunk = shares::chunk(token, index, &manifest.download_token, passphrase);
                    open(&self.execute_raw(&chunk, &()).await?)?;
                }
            }
            // A server without the chunk routes: the whole file, cut as its header says.
            Err(ClientError::Api(beebeeb_api::ApiError::Server(error))) if error.status == 404 => {
                whole_download(api_base, token, passphrase, &mut open).await?;
            }
            Err(error) => return Err(error.into()),
        }
        decryptor.finish().map_err(|_| ShareFlowError::Crypto)?;
        if written != size_bytes {
            return Err(ShareFlowError::Protocol("the file is incomplete").into());
        }
        Ok(())
    }
}

/// `GET /shares/{token}/download` with the passphrase header, which the typed route cannot carry.
/// Holds one frame at a time.
#[cfg(all(feature = "downloads", feature = "native-transport"))]
async fn whole_download(
    api_base: &str,
    token: &str,
    passphrase: Option<&str>,
    open: &mut impl FnMut(&[u8]) -> Result<(), ShareServiceError>,
) -> Result<(), ShareServiceError> {
    const LARGEST_FRAME: usize = 256 * 1024 * 1024 + 28;
    let network = |_| ClientError::Transport(crate::TransportError::Network);
    let url = crate::transport::validate_api_base(api_base)
        .map_err(ClientError::Transport)?
        .join(&format!("/api/v1/shares/{token}/download"))
        .map_err(|_| ShareFlowError::InvalidInput("token"))?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(network)?;
    let mut request = http.get(url);
    if let Some(passphrase) = passphrase {
        request = request.header("X-Share-Passphrase", passphrase);
    }
    let mut response = request.send().await.map_err(network)?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        return Err(ShareFlowError::from_status(&HttpResponse::new(status, Value::Null)).into());
    }
    let frame = response
        .headers()
        .get("x-chunk-size")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|size| *size > 0)
        .map_or(LARGEST_FRAME, |size| size.saturating_add(28).min(LARGEST_FRAME));
    let mut buffer = Vec::new();
    while let Some(part) = response.chunk().await.map_err(network)? {
        buffer.extend_from_slice(&part);
        while buffer.len() > frame {
            open(&buffer[..frame])?;
            buffer.drain(..frame);
        }
    }
    open(&buffer)
}

/// A request on the session without a body, for a route no flow of core covers. Its fields are
/// public; core only builds it.
pub fn share_request(method: Method, path: String) -> HttpRequest {
    let mut request = HttpRequest::session_post(path, Value::Null);
    request.method = method;
    request.body = None;
    request
}

/// What an invite ends in when the key its approval is sealed for is not the remembered one; `None`
/// when there is no approval to send, or its key is remembered now and the approval may go.
fn refused_key(
    approving: Option<(&str, &[u8; 32])>,
    remember: impl Fn(&[u8; 32]) -> Result<ContactTrust, ContactServiceError>,
) -> Result<Option<InviteOutcome>, ShareServiceError> {
    let Some((invite_id, key)) = approving else {
        return Ok(None);
    };
    Ok(
        (remember(key)? == ContactTrust::KeyChanged).then(|| InviteOutcome::PeerKeyChanged {
            invite_id: invite_id.to_owned(),
            recipient_public_key: *key,
        }),
    )
}

fn key_changed(contact_id: String, public_key: Vec<u8>) -> InviteAnswer {
    InviteAnswer::ContactKeyChanged {
        contact_id: Some(contact_id),
        public_key,
    }
}

/// What each start of a folder flow gets.
struct FolderToShare<'a> {
    folder_id: &'a str,
    rows: FolderRows,
    custody: CustodyMemory,
}

/// What this device shows in the folder it shares.
fn shown_rows(store: &beebeeb_store::Store, folder_id: &str) -> Result<FolderRows, ShareServiceError> {
    let shown = store.shown_below(folder_id)?.ok_or(ClientError::State)?;
    Ok(FolderRows::Shown(shown.into_iter().collect()))
}

fn left_out(flow: &FolderShare) -> u32 {
    u32::try_from(flow.left_out()).unwrap_or(u32::MAX)
}

fn invite_answer(
    outcome: InviteOutcome,
    contact_id: Option<String>,
    left_out: u32,
) -> Result<InviteAnswer, ShareServiceError> {
    let (invite_id, state) = match outcome {
        InviteOutcome::Shared { invite_id, .. } => (invite_id, LinkState::Approved),
        InviteOutcome::Invited { invite_id, .. } => (invite_id, LinkState::Pending),
        InviteOutcome::AwaitingApproval { invite_id, .. } => (invite_id, LinkState::Claimed),
        InviteOutcome::PeerKeyChanged {
            recipient_public_key, ..
        } => {
            return Ok(InviteAnswer::ContactKeyChanged {
                contact_id,
                public_key: recipient_public_key.to_vec(),
            });
        }
    };
    Ok(InviteAnswer::Stored {
        invite_id,
        state,
        left_out,
    })
}

/// The key that opens one of the account's own files (web's `shareFileKey`). An owner id's key is
/// derived from the account key. A foreign (`F`) id's key comes from its owner envelope or a folder
/// wrap and is never derived (core's item-id rule), so it is refused.
fn owned_file_key(master: &MasterKey, file_id: &str) -> Result<FileKey, ShareServiceError> {
    match item_class(file_id) {
        Ok(ItemClass::Owner) => Ok(derive_file_key(master, file_id.as_bytes())),
        Ok(ItemClass::Foreign) => Err(ShareServiceError::KeyUnavailable),
        Err(_) => Err(ShareFlowError::InvalidInput("item id").into()),
    }
}

pub use beebeeb_core::{file_request, share_flow, share_link, share_token};
