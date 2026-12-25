//! The key of an item this account put in a folder it shares, published for the folder's members.
//!
//! A file, a new folder and what is moved in are under the account's own key, so members cannot
//! open them until that key is sealed under the folder's (L7) and sent. What is still to be sent is
//! kept in the store before any request, survives a restart, and is tried again for a week, or
//! for as long as its folder still has to be converted. It never fails the upload, the new folder or
//! the move.
//!
//! A key is sealed only for the shared folder the person was shown when they added the item, only
//! while this account shares it, and only into a place that is proven to be in it: the shared folder
//! itself, or a folder whose own key the shared folder holds. A folder on the way down to it that
//! has no key there yet, made by another app or an older version, gets it in the same call, when it
//! was on that way as the person added the item and this device still shows it there. Without a
//! shared folder shown nothing is kept and nothing is sent.
//!
//! An item somebody else added elsewhere and that is moved in goes by the owner's own copy of its key.
//! A file that came through a file request has no key to send, and nothing waits for it.

use std::{collections::HashSet, sync::atomic::Ordering};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use beebeeb_api::{
    ApiError,
    routes::{
        files::{self as files_api, FileEntry, ListResponse},
        folder_links, invites, shared_folders,
    },
};
use beebeeb_core::{
    kdf::{FileKey, MasterKey},
    owned_keys::{
        FolderWrap, ItemKind, KeyOrigin, ResolvedOwnedKey, child_wrap_matches, resolve_owned_key, unwrap_folder_custody,
    },
    share_flow::folder_keys::{FolderWrapFormat, seal_folder_child},
    sync::SyncStore,
};
use serde_json::Value;

use super::run::{RUN_LEASE_MS, later, passing, wait_ms};
use super::*;
use crate::{
    owner_keys::owner_copy,
    row_keys::{RowFacts, RowKeyError, is_foreign, not_shared},
};

#[cfg(test)]
mod tests;

pub(super) const PUBLISH_KIND: &str = "folder-key-publish-v1";
const PUBLISH_FOR_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const PUBLISH_PER_CALL: usize = 20;
const FIRST_WAIT_MS: u64 = 5_000;
const LONGEST_WAIT_MS: u64 = 60 * 60 * 1000;
/// The most folders of a moved one whose items are read, and the rows one read asks for.
const MAX_FOLDERS: usize = 10_000;
const LIST_PAGE: u16 = 500;
const MAX_ANCESTORS: usize = 64;

#[derive(Serialize, Deserialize)]
pub(super) struct PendingKey {
    #[serde(rename = "file_id")]
    pub(super) item_id: String,
    pub(super) parent_id: String,
    /// The shared folder the person was shown: only its key ever seals this one. An entry without
    /// it does not read, and is given up.
    pub(super) shared_folder_id: String,
    /// The folders from `parent_id` up to the shared folder when the person added the item there:
    /// what turns up between them later was not theirs to give. Without it none of them gets a key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) way: Vec<String>,
    is_folder: bool,
    /// What goes with a folder that was moved: the ids this device showed below it at that moment.
    /// What turns up there later was not the person's to give.
    #[serde(default)]
    pub(super) shown: HashSet<String>,
    #[serde(default)]
    pub(super) waits: u32,
    /// When it last waited for its folder to be converted: the week starts again from there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    converting_at: Option<i64>,
}

impl PendingKey {
    pub(super) fn new(
        item_id: &str,
        parent_id: &str,
        shared_folder_id: &str,
        way: Vec<String>,
        is_folder: bool,
    ) -> Self {
        Self {
            item_id: item_id.to_ascii_lowercase(),
            parent_id: parent_id.to_ascii_lowercase(),
            shared_folder_id: shared_folder_id.to_ascii_lowercase(),
            way,
            is_folder,
            shown: HashSet::new(),
            waits: 0,
            converting_at: None,
        }
    }
}

/// A shared folder and its key.
struct SharedRoot<'a> {
    id: String,
    key: FileKey,
    master: &'a MasterKey,
    generation: u64,
    /// The entry the keys are sent for.
    entry: i64,
}

/// What a folder is to the shared folder an item in it is published for.
enum Place {
    /// Proven to be in it.
    In,
    /// This account's own, and the shared folder holds no key for it.
    KeyMissing(FileEntry),
    Unproven,
}

/// The folders from `folder_id` up to the shared folder, without that one, where this device shows
/// `folder_id` in it.
pub(super) fn way_up(
    store: &Store,
    shared_folder_id: &str,
    folder_id: &str,
) -> Result<Option<Vec<String>>, ClientError> {
    let mut way = Vec::new();
    let mut at = folder_id.to_owned();
    while at != shared_folder_id {
        let id = uuid::Uuid::parse_str(&at).map_err(|_| ClientError::State)?;
        let node = SyncStore::get_node(store, id).map_err(|_| ClientError::State)?;
        let parent = node.filter(|node| node.is_folder && !node.is_trashed);
        let Some(parent) = parent.and_then(|node| node.parent_id) else {
            return Ok(None);
        };
        if way.len() >= MAX_ANCESTORS {
            return Ok(None);
        }
        way.push(at);
        at = parent.to_string();
    }
    Ok(Some(way))
}

/// The way of an item a person puts in `parent_id`, shown in that shared folder. Empty where this
/// device cannot tell: then only the item gets a key.
fn shown_way(store: &Store, parent_id: Option<&str>, shared_folder_id: Option<&str>) -> Vec<String> {
    let Some((parent_id, shared_folder_id)) = parent_id.zip(shared_folder_id) else {
        return Vec::new();
    };
    way_up(
        store,
        &shared_folder_id.to_ascii_lowercase(),
        &parent_id.to_ascii_lowercase(),
    )
    .ok()
    .flatten()
    .unwrap_or_default()
}

/// A sealed value or an answer that does not read, or a place that is not proven: tried again, as
/// a refusal is.
fn unread() -> ClientError {
    ClientError::State
}

fn client_error(error: RowKeyError) -> ClientError {
    match error {
        RowKeyError::Client(error) => error,
        RowKeyError::Unavailable | RowKeyError::SenderKeyChanged => unread(),
    }
}

/// `None` for the answer that means "not there"; every other error stays one.
fn there<T>(answer: Result<T, ClientError>) -> Result<Option<T>, ClientError> {
    match answer {
        Err(error) if not_shared(&error) => Ok(None),
        answer => answer.map(Some),
    }
}

pub(super) fn enqueue(store: &mut Store, pending: &PendingKey, now_ms: i64) -> Result<(), UploadServiceError> {
    let payload = serde_json::to_vec(pending).map_err(|_| UploadServiceError::State)?;
    store
        .enqueue_transfer(PUBLISH_KIND, &payload, 1, now_ms)
        .map_err(|_| UploadServiceError::State)?;
    Ok(())
}

/// The account's own key of a row, proven by the row's own name; `None` for a row that has another
/// key, or whose name proves nothing.
fn own_key(master: &MasterKey, row: &FileEntry) -> Option<ResolvedOwnedKey> {
    let name = row.name_encrypted.as_deref().filter(|name| name.starts_with('{'))?;
    if RowFacts::read(&row.id, None, row.is_folder, &row.extra).is_some() {
        return None;
    }
    let kind = if row.is_folder {
        ItemKind::Folder
    } else {
        ItemKind::File
    };
    resolve_owned_key(master, &row.id, kind, None, None, name, None)
        .ok()
        .filter(|row| matches!(row.origin, KeyOrigin::Derived | KeyOrigin::DerivedBinary))
}

/// What a row has for the members of a shared folder.
enum RowKey {
    /// The account's own key, or its copy of the key of who added the item.
    Known(FileKey),
    /// None that this account can read now.
    Missing,
    /// Its content is under the key of a file request's sender: it never has one.
    Never,
}

fn row_key(master: &MasterKey, row: &FileEntry) -> RowKey {
    let facts = RowFacts::read(&row.id, None, row.is_folder, &row.extra);
    if facts.is_some_and(|facts| facts.is_request()) {
        return RowKey::Never;
    }
    let key = if is_foreign(&row.id) {
        owner_copy(master, row)
    } else {
        own_key(master, row).map(|own| own.key)
    };
    key.map_or(RowKey::Missing, RowKey::Known)
}

/// How a try to publish a key went that was no error.
enum Published {
    /// The entry is done: the key was sent, or nobody waits for it.
    Ended,
    /// The folder is shared and has no key of its own on the server: its owner converts it first.
    MustConvert,
}

impl Client {
    /// The store a host publishes from ([`UploadService::publish_for_client`]).
    pub(super) fn waiting_key_store(&self) -> Option<Arc<Mutex<Store>>> {
        self.waiting_keys.lock().ok()?.upgrade()
    }

    /// The folders from `parent_id` up to the shared folder as this device shows them now, read
    /// before the first request of what the person does there.
    pub(crate) fn shown_way(&self, parent_id: Option<&str>, shared_folder_id: Option<&str>) -> Vec<String> {
        let Some(store) = self.waiting_key_store() else {
            return Vec::new();
        };
        store
            .lock()
            .map(|store| shown_way(&store, parent_id, shared_folder_id))
            .unwrap_or_default()
    }

    /// Remembers that the key of a new folder in `parent_id` has to go to the members of the shared
    /// folder `shared_folder_id`, `way` up from there.
    pub(crate) fn queue_folder_key(
        &self,
        folder_id: &str,
        parent_id: Option<&str>,
        shared_folder_id: Option<&str>,
        way: Vec<String>,
    ) {
        if let (Some(store), Some(parent_id), Some(shared_folder_id)) =
            (self.waiting_key_store(), parent_id, shared_folder_id)
            && let Ok(mut store) = store.lock()
        {
            let pending = PendingKey::new(folder_id, parent_id, shared_folder_id, way, true);
            // The folder exists: a store that cannot be written does not undo that.
            let _ = enqueue(&mut store, &pending, chrono::Utc::now().timestamp_millis());
        }
    }

    /// Gives every key that waits for the shared folder `folder_id` its turn now: the folder was
    /// just converted, so what put them off is over.
    pub(crate) fn wake_folder_keys(&self, folder_id: &str) {
        let Some(store) = self.waiting_key_store() else {
            return;
        };
        let Ok(mut store) = store.lock() else {
            return;
        };
        // A run that has one of them now sees this, and asks again instead of putting it off.
        self.conversions.fetch_add(1, Ordering::AcqRel);
        let now_ms = chrono::Utc::now().timestamp_millis();
        for transfer in store.transfers(Some(PUBLISH_KIND)).unwrap_or_default() {
            if transfer.state != TransferState::Queued {
                continue;
            }
            let Ok(mut pending) = serde_json::from_slice::<PendingKey>(&transfer.payload) else {
                continue;
            };
            if pending.shared_folder_id != folder_id {
                continue;
            }
            pending.waits = 0;
            pending.converting_at = pending.converting_at.map(|_| now_ms);
            if let Ok(payload) = serde_json::to_vec(&pending) {
                // The folder is converted: a store that cannot be written only leaves the key its wait.
                let _ = store.wake_transfer(transfer.id, &payload, now_ms);
            }
        }
    }
}

impl UploadService {
    /// [`Client::shown_way`] for a file.
    pub(crate) fn shown_way(&self, parent_id: Option<&str>, shared_folder_id: Option<&str>) -> Vec<String> {
        self.store
            .lock()
            .map(|store| shown_way(&store, parent_id, shared_folder_id))
            .unwrap_or_default()
    }

    /// Remembers that the key of a new file has to go to the members of the shared folder it was
    /// added to, or that it is in now.
    pub(super) fn queue_key_publication(
        &self,
        id: i64,
        record: &UploadRecord,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        if record.replacement.is_some() || !self.in_run() {
            return Ok(());
        }
        let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
        let place = stored_place(&store, id)?;
        let Some((parent_id, shared_folder_id)) = place.parent_id.zip(place.shared_folder_id) else {
            // Done under the same lock: a move from now on gives it an entry.
            store
                .mark_transfer_succeeded(id, now_ms)
                .map_err(|_| UploadServiceError::State)?;
            return Ok(());
        };
        let pending = PendingKey::new(&record.file_id, &parent_id, &shared_folder_id, place.shared_way, false);
        enqueue(&mut store, &pending, now_ms)
    }

    /// From now on this service also publishes the keys of the folders its client makes and of the
    /// items it moves. Its host has to call [`Self::publish_pending`].
    pub fn publish_for_client(&self) -> Result<(), UploadServiceError> {
        *self.client.waiting_keys.lock().map_err(|_| UploadServiceError::State)? = Arc::downgrade(&self.store);
        Ok(())
    }

    /// Sends the keys that wait to be published and whose turn it is. A host calls it when it
    /// starts, when the network returns, and after it made a folder or moved an item; every run
    /// ends with it.
    pub async fn publish_pending(&self, now_ms: i64) -> Result<(), UploadServiceError> {
        self.client.work_call()?;
        self.send_waiting(now_ms, now_ms, PUBLISH_PER_CALL).await
    }

    /// Tries every key that waits once, also one that was put off for a while, for as long as the
    /// server can be reached, and says how many still wait. For a host about to sign out: what
    /// waits is lost with the account's store.
    pub async fn publish_all(&self, now_ms: i64) -> Result<u32, UploadServiceError> {
        self.client.work_call()?;
        let longest = i64::try_from(LONGEST_WAIT_MS).map_err(|_| UploadServiceError::State)?;
        self.send_waiting(now_ms, now_ms.saturating_add(longest), usize::MAX)
            .await?;
        self.waiting_keys()
    }

    /// How many items have a key that members of a shared folder may still wait for.
    pub fn waiting_keys(&self) -> Result<u32, UploadServiceError> {
        let transfers = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(PUBLISH_KIND))
            .map_err(|_| UploadServiceError::State)?;
        // An item moved while it was uploaded can have two entries.
        let waiting: HashSet<String> = transfers
            .iter()
            .filter(|transfer| matches!(transfer.state, TransferState::Queued | TransferState::Running))
            .map(|transfer| {
                serde_json::from_slice::<PendingKey>(&transfer.payload)
                    .map_or_else(|_| transfer.id.to_string(), |pending| pending.item_id)
            })
            .collect();
        Ok(u32::try_from(waiting.len()).unwrap_or(u32::MAX))
    }

    /// Sends at most `limit` keys whose turn comes before `turn_ms`, each once.
    async fn send_waiting(&self, now_ms: i64, turn_ms: i64, limit: usize) -> Result<(), UploadServiceError> {
        let lease_until = turn_ms.checked_add(RUN_LEASE_MS).ok_or(UploadServiceError::State)?;
        // The rest of what waits for a folder that must be converted first is put off without a
        // request, and takes no turn from the keys of another folder.
        let mut unconverted = HashSet::new();
        let mut conversions = self.client.conversions.load(Ordering::Acquire);
        let mut tries = 0;
        while tries < limit {
            let claimed = {
                let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
                let converted = self.client.conversions.load(Ordering::Acquire);
                if converted != conversions {
                    conversions = converted;
                    unconverted.clear();
                }
                store
                    .claim_transfer_kind(PUBLISH_KIND, turn_ms, lease_until)
                    .map_err(|_| UploadServiceError::State)?
            };
            let Some(transfer) = claimed else {
                break;
            };
            let pending = serde_json::from_slice::<PendingKey>(&transfer.payload).ok();
            let mut must_convert = false;
            let outcome = match &pending {
                Some(pending) if unconverted.contains(&pending.shared_folder_id) => {
                    must_convert = true;
                    Err(unread())
                }
                Some(pending) => {
                    tries += 1;
                    match self.publish_key(transfer.id, pending).await {
                        Ok(Published::Ended) => Ok(()),
                        Ok(Published::MustConvert) => {
                            unconverted.insert(pending.shared_folder_id.clone());
                            must_convert = true;
                            Err(unread())
                        }
                        Err(error) => Err(error),
                    }
                }
                None => {
                    tries += 1;
                    Err(unread())
                }
            };
            let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
            let Err(error) = outcome else {
                store
                    .mark_transfer_succeeded(transfer.id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                continue;
            };
            let passes = passing(&error);
            let signed_out = matches!(error, ClientError::StaleAccount | ClientError::InvalidAuthentication)
                || matches!(&error, ClientError::Api(ApiError::Server(server)) if server.status == 401);
            let stops = passes.is_some() || signed_out;
            // Given up only after a try the server answered: a phone that was off for a week, or
            // that met a busy server or an ended session, has not tried yet. One that only waits for
            // its folder to be converted is not given up: it ends when the folder is not shared any more,
            // and its week starts when that wait is over.
            // The entry is read again: a move may have changed what it is for in the meantime.
            let pending = store
                .transfer(transfer.id)
                .map_err(|_| UploadServiceError::State)?
                .and_then(|transfer| serde_json::from_slice::<PendingKey>(&transfer.payload).ok());
            let converting_at = pending.as_ref().and_then(|pending| pending.converting_at);
            let since = converting_at.map_or(transfer.created_at, |at| at.max(transfer.created_at));
            let expired = !stops && !must_convert && now_ms.saturating_sub(since) >= PUBLISH_FOR_MS;
            let Some(mut pending) = pending.filter(|_| !expired) else {
                store
                    .mark_transfer_failed(transfer.id, "the key was not published", now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                continue;
            };
            if must_convert {
                pending.converting_at = Some(now_ms);
            }
            // Converted during this try: the answer is an old one, and it is asked for again.
            if must_convert && self.client.conversions.load(Ordering::Acquire) != conversions {
                pending.waits = 0;
                let payload = serde_json::to_vec(&pending).map_err(|_| UploadServiceError::State)?;
                store
                    .update_transfer_payload(transfer.id, &payload, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                store
                    .release_transfer(transfer.id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                continue;
            }
            let after_ms = wait_ms(pending.waits, passes.flatten(), FIRST_WAIT_MS, LONGEST_WAIT_MS);
            pending.waits = pending.waits.saturating_add(1);
            let payload = serde_json::to_vec(&pending).map_err(|_| UploadServiceError::State)?;
            store
                .update_transfer_payload(transfer.id, &payload, now_ms)
                .map_err(|_| UploadServiceError::State)?;
            store
                .postpone_transfer(transfer.id, later(turn_ms, after_ms), now_ms)
                .map_err(|_| UploadServiceError::State)?;
            // Without a network, or with an account that changed, the next one fares no better.
            if stops {
                break;
            }
        }
        Ok(())
    }

    /// Publishes the key of one item, and of what is in it for a folder that was moved. Done as
    /// well when the item is not in that folder any more, and when the shared folder it was added to
    /// is not shared any more. A folder that is shared and has no key of its own on the server, or
    /// that the server says must be converted, keeps the entry: the conversion renews only the keys
    /// that are there, and is started where the device's custody memory is, never from here.
    async fn publish_key(&self, entry: i64, pending: &PendingKey) -> Result<Published, ClientError> {
        let session_key = self.client.held_key()?;
        let generation = session_key.generation();
        // Every answer is asked for again: a share may have ended since the last one.
        self.client.forget_folders(generation);
        let Some(item) = there(self.client.read_file_row(generation, &pending.item_id).await)? else {
            return Ok(Published::Ended);
        };
        if item.is_folder != pending.is_folder {
            return Err(unread());
        }
        let still_there = item
            .parent_id
            .as_deref()
            .is_some_and(|parent| parent.eq_ignore_ascii_case(&pending.parent_id));
        if item.is_trashed || !still_there {
            return Ok(Published::Ended);
        }
        if self.is_shown_outside(pending)? {
            return Err(unread());
        }
        let id = pending.shared_folder_id.clone();
        let Some(custody) = self.client.custody_now(generation, &id).await? else {
            // A link is only made over the folder's own key, so an invite is all that can be there.
            return Ok(if self.is_invited_now(generation, &id).await? {
                Published::MustConvert
            } else {
                Published::Ended
            });
        };
        if !self.is_linked_now(generation, &id).await? && !self.is_invited_now(generation, &id).await? {
            return Ok(Published::Ended);
        }
        let master = session_key.master_key();
        let custody = STANDARD.decode(custody).map_err(|_| unread())?;
        let root = SharedRoot {
            key: unwrap_folder_custody(master, &id, &custody).map_err(|_| unread())?,
            id,
            master,
            generation,
            entry,
        };
        let mut keys = Vec::new();
        if !self.open_way(&root, pending, &mut keys).await? {
            return Err(unread());
        }
        // An item whose key this account cannot read waits until the folder holds one for it, so it
        // stays in the count.
        let mut complete = root.seal(&item, &mut keys)? || self.has_key(&root, &item.id).await?;
        if !pending.shown.is_empty()
            && !self
                .send_tree(&root, item.id, &pending.shown, &mut keys, &mut complete)
                .await?
        {
            return Ok(Published::Ended);
        }
        if !self.send_keys(&root, keys).await? || complete {
            return Ok(Published::Ended);
        }
        Err(unread())
    }

    /// Whether this device shows the item, or a folder above it, in another place than the shared
    /// folder. After a move that is so until the next sync; at any other time the server says two
    /// things. An item this device does not know yet is where the person put it.
    fn is_shown_outside(&self, pending: &PendingKey) -> Result<bool, ClientError> {
        let store = self.store.lock().map_err(|_| ClientError::State)?;
        let node = |id: &str| {
            let id = uuid::Uuid::parse_str(id).map_err(|_| ClientError::State)?;
            SyncStore::get_node(&*store, id).map_err(|_| ClientError::State)
        };
        if let Some(item) = node(&pending.item_id)?
            && (item.is_trashed || item.parent_id.map(|id| id.to_string()).as_ref() != Some(&pending.parent_id))
        {
            return Ok(true);
        }
        let mut above = pending.parent_id.clone();
        for _ in 0..MAX_ANCESTORS {
            if above == pending.shared_folder_id {
                return Ok(false);
            }
            let Some(folder) = node(&above)? else {
                return Ok(false);
            };
            match folder.parent_id.filter(|_| !folder.is_trashed) {
                Some(parent) => above = parent.to_string(),
                None => return Ok(true),
            }
        }
        Ok(true)
    }

    /// Whether this device shows the row where the server lists it: which items are in a moved
    /// folder is never the server's word alone.
    fn is_shown(&self, row: &FileEntry, folder_id: &str) -> Result<bool, ClientError> {
        let Ok(id) = uuid::Uuid::parse_str(&row.id) else {
            return Ok(false);
        };
        let store = self.store.lock().map_err(|_| ClientError::State)?;
        let node = SyncStore::get_node(&*store, id).map_err(|_| ClientError::State)?;
        Ok(node.is_some_and(|node| {
            let parent_id = node.parent_id.map(|parent| parent.to_string());
            node.is_folder == row.is_folder && !node.is_trashed && parent_id.as_deref() == Some(folder_id)
        }))
    }

    /// Whether the shared folder holds a key for the item.
    async fn has_key(&self, root: &SharedRoot<'_>, item_id: &str) -> Result<bool, ClientError> {
        let wrap = self.client.child_wrap(root.generation, &root.id, item_id).await;
        Ok(wrap.map_err(client_error)?.is_some())
    }

    /// The keys of everything below `folder_id` that is one of `shown`, sent as they fill a call;
    /// what is left over stays in `keys`. `complete` says when one of them still waits: this device
    /// does not show it there now, or nobody has sent its key yet. `false` once the shared folder
    /// takes none.
    async fn send_tree(
        &self,
        root: &SharedRoot<'_>,
        folder_id: String,
        shown: &HashSet<String>,
        keys: &mut Vec<shared_folders::ItemKey>,
        complete: &mut bool,
    ) -> Result<bool, ClientError> {
        let mut seen = HashSet::from([folder_id.clone()]);
        let mut folders = vec![folder_id];
        let mut missing = Vec::new();
        while let Some(folder) = folders.pop() {
            let mut cursor: Option<String> = None;
            loop {
                let endpoint = files_api::list_page(Some(&folder), false, cursor.as_deref(), Some(LIST_PAGE));
                let page: ListResponse = self
                    .client
                    .execute_for_generation(&endpoint, &(), root.generation)
                    .await?;
                for row in page.files.iter().filter(|row| shown.contains(&row.id)) {
                    if !self.is_shown(row, &folder)? {
                        *complete = false;
                        continue;
                    }
                    if !root.seal(row, keys)? {
                        missing.push(row.id.clone());
                    }
                    if row.is_folder && seen.insert(row.id.clone()) {
                        folders.push(row.id.clone());
                    }
                }
                if seen.len() > MAX_FOLDERS {
                    return Err(unread());
                }
                if keys.len() + usize::from(LIST_PAGE) > shared_folders::KEYS_PER_CALL
                    && !self.send_keys(root, std::mem::take(keys)).await?
                {
                    return Ok(false);
                }
                match page.next_cursor {
                    Some(next) if !page.files.is_empty() && cursor.as_ref() != Some(&next) => cursor = Some(next),
                    _ => break,
                }
            }
        }
        for id in &missing {
            if !self.has_key(root, id).await? {
                *complete = false;
                break;
            }
        }
        Ok(true)
    }

    /// Whether the entry the keys are sent for still goes on, asked right before they are sent: the
    /// person may have taken the item out, or something in it, while the server was asked. Leaves
    /// in `keys` only what the entry is for now.
    fn still_waits(&self, root: &SharedRoot<'_>, keys: &mut Vec<shared_folders::ItemKey>) -> Result<bool, ClientError> {
        let store = self.store.lock().map_err(|_| ClientError::State)?;
        let entry = store.transfer(root.entry).map_err(|_| ClientError::State)?;
        let pending = entry
            .filter(|entry| entry.state == TransferState::Running)
            .and_then(|entry| serde_json::from_slice::<PendingKey>(&entry.payload).ok());
        let Some(pending) = pending else {
            return Ok(false);
        };
        let way = way_up(&store, &pending.shared_folder_id, &pending.parent_id)?.unwrap_or_default();
        keys.retain(|key| {
            let id = &key.file_id;
            *id == pending.item_id || pending.shown.contains(id) || (pending.way.contains(id) && way.contains(id))
        });
        Ok(true)
    }

    /// Sends sealed keys to the shared folder. `false` when it takes none: it is not shared any
    /// more, or the entry ended. A folder that has to be converted first is an error, so the entry
    /// waits for that.
    async fn send_keys(
        &self,
        root: &SharedRoot<'_>,
        mut keys: Vec<shared_folders::ItemKey>,
    ) -> Result<bool, ClientError> {
        if !self.still_waits(root, &mut keys)? {
            return Ok(false);
        }
        if keys.is_empty() {
            return Ok(true);
        }
        let request = shared_folders::Publish { format: "l7", keys };
        let answer = self
            .client
            .execute_for_generation(&shared_folders::publish(&root.id), &request, root.generation)
            .await;
        match there(answer) {
            Err(ClientError::Api(ApiError::Server(error)))
                if error.status == 409 && error.is_code("upgrade_required") =>
            {
                Err(unread())
            }
            answer => answer.map(|published| published.is_some()),
        }
    }

    /// Whether members can open the folder the item is in once `keys` are sent. Adds the keys the
    /// shared folder misses on the way down to it, for folders of this account that the person was
    /// shown there and that this device still shows there.
    async fn open_way(
        &self,
        root: &SharedRoot<'_>,
        pending: &PendingKey,
        keys: &mut Vec<shared_folders::ItemKey>,
    ) -> Result<bool, ClientError> {
        let folder_id = &pending.parent_id;
        if root.id == *folder_id {
            return Ok(true);
        }
        let way = {
            let store = self.store.lock().map_err(|_| ClientError::State)?;
            way_up(&store, &root.id, folder_id)?
        };
        let place = self.place_of(root, folder_id).await?;
        let Some(way) = way else {
            return Ok(matches!(place, Place::In));
        };
        let is_shown_there = |row: &FileEntry, at: usize| {
            let parent = way.get(at + 1).unwrap_or(&root.id);
            pending.way.contains(&row.id) && !row.is_trashed && row.parent_id.as_deref() == Some(parent.as_str())
        };
        match place {
            Place::In => {}
            Place::KeyMissing(row) if is_shown_there(&row, 0) => {
                root.seal(&row, keys)?;
            }
            Place::KeyMissing(_) | Place::Unproven => return Ok(false),
        }
        // A folder higher up that is not the account's own does not hold back what is below it.
        for (at, above) in way.iter().enumerate().skip(1) {
            if pending.way.contains(above)
                && let Some(Place::KeyMissing(row)) = there(self.place_of(root, above).await)?
                && is_shown_there(&row, at)
            {
                root.seal(&row, keys)?;
            }
        }
        Ok(true)
    }

    /// Whether `folder_id` is proven to be in the shared folder: it is one of this account whose own
    /// key, proven by its own name, is the key the shared folder holds for it, or one a guest made
    /// whose own name opens with the key the shared folder holds for it. Where the server says a
    /// folder is proves nothing.
    async fn place_of(&self, root: &SharedRoot<'_>, folder_id: &str) -> Result<Place, ClientError> {
        let row = self.client.read_file_row(root.generation, folder_id).await?;
        if !row.is_folder {
            return Ok(Place::Unproven);
        }
        let own = own_key(root.master, &row);
        if own.is_none() && !is_foreign(folder_id) {
            return Ok(Place::Unproven);
        }
        let wrap = self
            .client
            .child_wrap(root.generation, &root.id, folder_id)
            .await
            .map_err(client_error)?;
        let Some(wrap) = wrap else {
            return Ok(own.map_or(Place::Unproven, |_| Place::KeyMissing(row)));
        };
        let Ok(wrap) = STANDARD.decode(wrap) else {
            return Ok(Place::Unproven);
        };
        let kind = ItemKind::Folder.as_u8();
        let proven = if let Some(own) = own {
            child_wrap_matches(&root.key, &root.id, folder_id, kind, &wrap, &own.key)
        } else {
            let guests = FolderWrap {
                shared_folder_id: &root.id,
                kind,
                folder_key: &root.key,
                wrapped_key: &wrap,
            };
            let name = row.name_encrypted.as_deref().unwrap_or_default();
            resolve_owned_key(root.master, folder_id, ItemKind::Folder, None, Some(guests), name, None)
                .is_ok_and(|folder| folder.name.metadata().is_some())
        };
        Ok(if proven { Place::In } else { Place::Unproven })
    }

    /// Whether the folder has a link that was not taken back. When one ends is the server's to say,
    /// never this device's clock.
    async fn is_linked_now(&self, generation: u64, folder_id: &str) -> Result<bool, ClientError> {
        let links = self
            .client
            .execute_for_generation(&folder_links::list(Some(folder_id)), &(), generation)
            .await;
        Ok(there(links)?.is_some_and(|answer| {
            answer
                .links
                .iter()
                .any(|link| link.folder_id == folder_id && link.extra.get("revoked_at").is_none_or(Value::is_null))
        }))
    }

    /// [`Self::is_linked_now`] for an invite.
    async fn is_invited_now(&self, generation: u64, folder_id: &str) -> Result<bool, ClientError> {
        let sent = self
            .client
            .execute_for_generation(&invites::sent(), &(), generation)
            .await;
        Ok(there(sent)?.is_some_and(|answer| {
            answer.invites.iter().any(|invite| {
                invite.file_id.as_deref() == Some(folder_id)
                    && invite.extra.get("is_folder_share").and_then(Value::as_bool) == Some(true)
                    && matches!(invite.status.as_str(), "invited" | "claimed" | "approved")
            })
        }))
    }
}

impl SharedRoot<'_> {
    /// Adds the key of a row to `keys`, sealed for the members. `false` for a row whose key this
    /// account cannot read: that one keeps what the folder has for it.
    fn seal(&self, row: &FileEntry, keys: &mut Vec<shared_folders::ItemKey>) -> Result<bool, ClientError> {
        let key = match row_key(self.master, row) {
            RowKey::Known(key) => key,
            RowKey::Missing => return Ok(false),
            RowKey::Never => return Ok(true),
        };
        let encrypted_file_key =
            seal_folder_child(FolderWrapFormat::L7, &self.key, &self.id, &row.id, row.is_folder, &key)
                .map_err(|_| unread())?;
        keys.push(shared_folders::ItemKey {
            file_id: row.id.clone(),
            encrypted_file_key,
        });
        Ok(true)
    }
}
