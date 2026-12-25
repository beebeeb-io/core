//! The key of a row in somebody else's drive that was shared with this account: the shared item's
//! key, sealed by its owner for this account, opens the row itself or its wrap in the shared
//! folder. A row opened this way is never written from here.
//!
//! Only a [`TrustedShare`] opens anything: its sender has the key this device remembers for them,
//! and what is shared is not an item of this account. What opens is kept apart from the account's
//! own rows, with the shared item it came from, and goes when that share ends.

#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
use std::{collections::BTreeSet, sync::Mutex};

use beebeeb_api::routes::invites;
use beebeeb_core::{
    encrypt::decrypt_file_metadata_with_key,
    kdf::{derive_file_key, open_legacy_child_key},
    share_flow::{folder_keys::FolderWrapFormat, open_member_file_key},
};
#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
use beebeeb_store::{AssetClass, Store};

use super::*;
#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
use crate::contacts::ContactTrust;

/// Where the store keeps the custody memory for folders others share with this account.
#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
const CUSTODY_SCOPE: &str = "shared-folder-custody-v1";

/// Where the store keeps the sealed key of the row that has `local_id` on this device.
pub(crate) fn row_key_scope(local_id: &str) -> String {
    format!("row-key-v1:{local_id}")
}

/// The name this device keeps what it knows of an item others share under: never the item's own.
pub(crate) fn shared_local_id(id: &str) -> String {
    format!("shared:{id}")
}

/// One approved invite of an item, or of a folder and all that is in it.
#[derive(Clone)]
pub(crate) struct IncomingShare {
    invite_id: String,
    item_id: String,
    of_folder: bool,
    /// The sealed name of the item.
    name_encrypted: Option<String>,
    /// `read`, `add`, `write` or `admin`.
    pub(crate) permission: String,
    sender_email: String,
    owner_public_key: String,
    /// The sealed keys to try, in this order; a wrong one opens nothing.
    sealed_keys: Vec<String>,
}

impl IncomingShare {
    fn read(invite: &invites::Invite) -> Option<Self> {
        let text = |name: &str| {
            let value = invite.extra.get(name).and_then(Value::as_str);
            value.filter(|value| !value.is_empty()).map(str::to_owned)
        };
        if invite.status != "approved" {
            return None;
        }
        let of_folder = invite.extra.get("is_folder_share").and_then(Value::as_bool) == Some(true);
        let folder_key = text("encrypted_folder_key").filter(|_| of_folder);
        Some(Self {
            invite_id: invite.id.clone(),
            item_id: invite.file_id.clone()?,
            of_folder,
            name_encrypted: text("file_name_encrypted"),
            permission: text("permission").unwrap_or_else(|| "read".to_owned()),
            sender_email: text("sender_email")?,
            owner_public_key: text("sender_public_key")?,
            sealed_keys: folder_key.into_iter().chain(text("encrypted_file_key")).collect(),
        })
    }

    pub(crate) fn is_of_folder(&self, folder_id: &str) -> bool {
        self.of_folder && self.item_id == folder_id
    }
}

/// A share whose sender has the key this device remembers for them, of an item that is not this
/// account's own. [`Client::trusted`] is the only way to one.
struct TrustedShare(IncomingShare);

impl TrustedShare {
    /// The row `id` opened with what this share holds, and the material that did it. `kinds` are
    /// the kinds (is it a folder) the row can have, `child` its key in the shared folder.
    fn open(
        &self,
        master: &MasterKey,
        id: &str,
        name_encrypted: &str,
        kinds: &[bool],
        child: Option<(&str, FolderWrapFormat)>,
    ) -> Option<(RowKeyMaterial, NameMetadata)> {
        self.0
            .sealed_keys
            .iter()
            .flat_map(|sealed_key| kinds.iter().map(move |is_folder| (sealed_key, *is_folder)))
            .find_map(|(sealed_key, is_folder)| {
                let material = RowKeyMaterial::Member(MemberMaterial {
                    is_folder,
                    owner_public_key: self.0.owner_public_key.clone(),
                    shared_id: self.0.item_id.clone(),
                    sealed_key: sealed_key.clone(),
                    child_wrap: child.map(|(wrap, _)| wrap.to_owned()),
                    legacy: matches!(child, Some((_, FolderWrapFormat::LegacyInvite))),
                });
                let row = open(master, id, name_encrypted, &material).ok()?;
                Some((material, row.metadata))
            })
    }

    /// This share with only the sealed key that is the folder's: the one that opens `proof`, an
    /// item of the folder and its key there. Without one the first that opens at all. `None` when
    /// the folder does not open.
    fn opening_folder(
        mut self,
        master: &MasterKey,
        proof: Option<(&str, &str)>,
        format: FolderWrapFormat,
    ) -> Option<Self> {
        let root_id = &self.0.item_id;
        let legacy = format == FolderWrapFormat::LegacyInvite;
        let sealed = self.0.sealed_keys.iter().find(|sealed| {
            let Ok(folder_key) = open_shared_key(master, &self.0.owner_public_key, root_id, sealed) else {
                return false;
            };
            let Some((id, wrap)) = proof else {
                return true;
            };
            // The kind of any other item than the folder itself is not in the list of keys.
            let kinds: &[ItemKind] = if id == root_id {
                &[ItemKind::Folder]
            } else {
                &[ItemKind::File, ItemKind::Folder]
            };
            kinds.iter().any(|kind| {
                child_key(&folder_key, root_id, id, *kind, wrap, legacy).is_ok_and(|key| !is_own_key(master, id, &key))
            })
        })?;
        self.0.sealed_keys = vec![sealed.clone()];
        Some(self)
    }
}

/// How the key of a folder that others share opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedFolderKey {
    Opened,
    /// None of the keys shared with this account is the folder's: its owner has to share it again.
    DoesNotOpen,
    /// The folder's keys are not in the format this device knows the folder has, or that cannot be
    /// said.
    FormatRefused,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemberMaterial {
    is_folder: bool,
    owner_public_key: String,
    /// The shared item, and its key as sealed for this account.
    shared_id: String,
    sealed_key: String,
    /// The row's own key under the shared folder's; `None` when the row itself was shared.
    child_wrap: Option<String>,
    /// The folder has no custody record, so its wraps are of the first format.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy: bool,
}

/// The key of the shared item `shared_id`, as its owner sealed it for this account.
fn open_shared_key(
    master: &MasterKey,
    owner_public_key: &str,
    shared_id: &str,
    sealed_key: &str,
) -> Result<FileKey, CoreError> {
    let owner: [u8; 32] = decode(owner_public_key)?
        .try_into()
        .map_err(|_| CoreError::Decryption)?;
    open_member_file_key(master, &owner, shared_id, &decode(sealed_key)?).map_err(|_| CoreError::Decryption)
}

/// The key of the item `id` in the shared folder `root_id`.
fn child_key(
    folder_key: &FileKey,
    root_id: &str,
    id: &str,
    kind: ItemKind,
    wrap: &str,
    legacy: bool,
) -> Result<FileKey, CoreError> {
    if legacy {
        open_legacy_child_key(folder_key, &decode(wrap)?).ok_or(CoreError::Decryption)
    } else {
        unwrap_child_key(folder_key, root_id, id, kind.as_u8(), &decode(wrap)?)
    }
}

/// Whether `key` is the one this account has for an item of its own: then nobody shares it with
/// this account, whoever is said to.
fn is_own_key(master: &MasterKey, id: &str, key: &FileKey) -> bool {
    derive_file_key(master, id.as_bytes()).as_bytes() == key.as_bytes()
}

impl MemberMaterial {
    /// The shared item this came from: the row itself, or the shared folder it is in.
    pub(crate) fn shared_id(&self) -> &str {
        &self.shared_id
    }

    pub(super) fn open_row(&self, master: &MasterKey, id: &str, name_encrypted: &str) -> Result<RowKeys, CoreError> {
        let shared = open_shared_key(master, &self.owner_public_key, &self.shared_id, &self.sealed_key)?;
        let kind = if self.is_folder {
            ItemKind::Folder
        } else {
            ItemKind::File
        };
        let key = match &self.child_wrap {
            Some(wrap) => child_key(&shared, &self.shared_id, id, kind, wrap, self.legacy)?,
            None if self.shared_id == id => shared,
            None => return Err(CoreError::Decryption),
        };
        if is_own_key(master, id, &key) {
            return Err(CoreError::Decryption);
        }
        Ok(RowKeys {
            metadata: decrypt_file_metadata_with_key(&key, name_encrypted)?,
            content_key: key,
            rename: RowRename::ReadOnly,
        })
    }
}

impl Client {
    /// Whether the row is one that somebody else shares with this account, itself or in a folder. The
    /// server is asked only about a row that this account's own keys do not open.
    #[cfg(feature = "files")]
    pub(crate) async fn is_shared_with_me(&self, row: &FileEntry) -> Result<bool, RowKeyError> {
        let (Ok(key), Some(name)) = (self.held_key(), row.name_encrypted.as_deref()) else {
            return Ok(false);
        };
        let master = key.master_key();
        if !is_foreign(&row.id) && beebeeb_core::encrypt::decrypt_name_metadata(master, &row.id, name).is_ok() {
            return Ok(false);
        }
        if self.row_is_special(&row.id) {
            match self.row_material(master, &row.id, name).await {
                Err(RowKeyError::Unavailable) => {}
                read => return read.map(|_| false),
            }
        }
        let shares = self.incoming_shares(key.generation()).await?;
        let mut at = Some(row.id.clone()).filter(|_| !shares.is_empty());
        for _ in 0..MAX_ANCESTORS {
            let Some(id) = at else {
                return Ok(false);
            };
            if shares.iter().any(|share| share.item_id.eq_ignore_ascii_case(&id)) {
                return Ok(true);
            }
            at = self.folder_parent(key.generation(), &id).await?;
        }
        Err(RowKeyError::Unavailable)
    }

    async fn incoming_shares(&self, generation: u64) -> Result<Vec<IncomingShare>, RowKeyError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.incoming.clone())? {
            return Ok(held);
        }
        match self.incoming_now(generation).await.map_err(refused) {
            Err(RowKeyError::Unavailable) => {
                self.folder_memory(generation, |folders| folders.incoming = Some(Vec::new()))?;
                Ok(Vec::new())
            }
            read => Ok(read?.1),
        }
    }

    async fn incoming_now(&self, generation: u64) -> Result<(invites::List, Vec<IncomingShare>), ClientError> {
        let answer = self
            .execute_for_generation(&invites::incoming(), &(), generation)
            .await?;
        let shares: Vec<_> = answer.invites.iter().filter_map(IncomingShare::read).collect();
        self.folder_memory(generation, |folders| folders.incoming = Some(shares.clone()))?;
        Ok((answer, shares))
    }

    /// How the item keys of the shared folder `root_id` are sealed: a fact of the folder, read
    /// from its custody record and never found by trying. A folder without one has the first
    /// format, but only where the device's custody memory is at hand and names neither the folder
    /// nor one above it or above `from_id`; `None` when that cannot be said.
    async fn wrap_format(
        &self,
        generation: u64,
        root_id: &str,
        from_id: &str,
    ) -> Result<Option<FolderWrapFormat>, RowKeyError> {
        if self.has_custody_record(generation, root_id).await? {
            return Ok(Some(FolderWrapFormat::L7));
        }
        let Some(memory) = self.row_memory(generation, |memory| memory.custody.clone())? else {
            return Ok(None);
        };
        if memory.has_any() {
            for start in [root_id, from_id] {
                let mut at = Some(start.to_owned());
                let mut depth = 0;
                while let Some(id) = at {
                    if depth >= MAX_ANCESTORS || memory.has_seen(&id) {
                        return Ok(None);
                    }
                    depth += 1;
                    at = self.folder_parent(generation, &id).await?;
                }
            }
        }
        Ok(Some(FolderWrapFormat::LegacyInvite))
    }

    async fn has_custody_record(&self, generation: u64, root_id: &str) -> Result<bool, RowKeyError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.recorded.get(root_id).copied())? {
            return Ok(held);
        }
        let read = self
            .execute_for_generation(&shared_folders::custody(root_id), &(), generation)
            .await;
        let recorded = match read {
            Ok(_) => true,
            Err(ClientError::Api(ApiError::Server(server))) if matches!(server.status, 404 | 405 | 501) => false,
            Err(error) => return Err(refused(error)),
        };
        self.folder_memory(generation, |folders| {
            folders.recorded.insert(root_id.to_owned(), recorded);
        })?;
        Ok(recorded)
    }

    /// Has the keys of the items in the folder of `share` at hand, sealed under the folder's. One
    /// that is missing stays so for as long as the folder is remembered.
    async fn read_member_wraps(&self, generation: u64, share: &IncomingShare) -> Result<(), RowKeyError> {
        if self.folder_memory(generation, |folders| folders.children.contains_key(&share.item_id))? {
            return Ok(());
        }
        let read = self
            .execute_for_generation(&invites::folder_keys(&share.invite_id), &(), generation)
            .await
            .map_err(refused);
        let wraps = match read {
            Ok(answer) => answer
                .keys
                .into_iter()
                .map(|key| (key.file_id, key.encrypted_file_key))
                .collect(),
            Err(RowKeyError::Unavailable) => HashMap::new(),
            Err(error) => return Err(error),
        };
        self.keep_wraps(generation, &share.item_id, wraps)?;
        Ok(())
    }

    /// The key of `item_id` in a folder shared with this account, sealed under the folder's.
    async fn member_wrap(
        &self,
        generation: u64,
        share: &IncomingShare,
        item_id: &str,
    ) -> Result<Option<String>, RowKeyError> {
        self.read_member_wraps(generation, share).await?;
        let found = self.folder_memory(generation, |folders| {
            let (_, wraps) = folders.children.get(&share.item_id)?;
            wraps.get(item_id).cloned()
        })?;
        Ok(found)
    }
}

/// What this device keeps of the folders others share that it saw with a custody record.
#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct StoredCustody {
    seen: BTreeSet<String>,
    /// What was here before could not be read.
    unreadable: bool,
    /// Whether the host's own memory, which was added to it, could be read; `None` until the host
    /// gave it. Only with it a folder that is not here was never seen with a record.
    host_readable: Option<bool>,
}

#[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
impl Client {
    /// `share` as one that may open something. [`RowKeyError::SenderKeyChanged`]: its sender has
    /// another key than the one this device remembers for them.
    async fn trusted(
        &self,
        generation: u64,
        store: &Mutex<Store>,
        share: &IncomingShare,
    ) -> Result<TrustedShare, RowKeyError> {
        let own = store
            .lock()
            .map_err(|_| ClientError::State)?
            .get_node(&share.item_id)
            .map_err(|_| ClientError::State)?;
        if own.is_some() {
            return Err(RowKeyError::Unavailable);
        }
        let sender = (share.sender_email.clone(), share.owner_public_key.clone());
        if !self.folder_memory(generation, |folders| folders.senders.contains(&sender))? {
            let key = decode(&sender.1).map_err(|_| RowKeyError::Unavailable)?;
            match self.sender_trust(store, &sender.0, &key).await? {
                Some(ContactTrust::FirstUse | ContactTrust::Trusted) => {}
                Some(ContactTrust::KeyChanged) => return Err(RowKeyError::SenderKeyChanged),
                None => return Err(RowKeyError::Unavailable),
            }
            self.folder_memory(generation, |folders| folders.senders.insert(sender))?;
        }
        Ok(TrustedShare(share.clone()))
    }

    /// The material of a row that somebody shared with this account, itself or a folder above it;
    /// `None` for a row no share covers.
    pub(super) async fn member_material(
        &self,
        master: &MasterKey,
        generation: u64,
        store: &Mutex<Store>,
        id: &str,
        name_encrypted: &str,
    ) -> Result<Option<RowKeyMaterial>, RowKeyError> {
        // After a lock or a restart the custody memory comes from the store.
        self.remember_custody(generation, store, CustodyMemory::default(), false)?;
        let held = self.folder_memory(generation, |folders| folders.incoming.clone())?;
        let shares = match held {
            Some(held) => held,
            None => match self.read_incoming(generation, store).await.map_err(refused) {
                Err(RowKeyError::Unavailable) => Vec::new(),
                read => read?.1,
            },
        };
        if shares.is_empty() {
            return Ok(None);
        }
        let mut refusal = None;
        let mut at = Some(id.to_owned());
        for _ in 0..MAX_ANCESTORS {
            let Some(shared_id) = at else {
                break;
            };
            for share in shares.iter().filter(|share| share.item_id == shared_id) {
                let trusted = match self.trusted(generation, store, share).await {
                    Ok(trusted) => trusted,
                    Err(RowKeyError::Client(error)) => return Err(error.into()),
                    Err(error) => {
                        if !matches!(refusal, Some(RowKeyError::SenderKeyChanged)) {
                            refusal = Some(error);
                        }
                        continue;
                    }
                };
                refusal.get_or_insert(RowKeyError::Unavailable);
                let child = if share.of_folder {
                    let Some(format) = self.wrap_format(generation, &shared_id, id).await? else {
                        continue;
                    };
                    self.member_wrap(generation, share, id)
                        .await?
                        .map(|wrap| (wrap, format))
                } else {
                    None
                };
                let child = child.as_ref().map(|(wrap, format)| (wrap.as_str(), *format));
                if let Some((material, _)) = trusted.open(master, id, name_encrypted, &[false, true], child) {
                    if matches!(child, Some((_, FolderWrapFormat::L7))) {
                        self.remember_custody(generation, store, CustodyMemory::new([shared_id], false), false)?;
                    }
                    return Ok(Some(material));
                }
            }
            at = self.folder_parent(generation, &shared_id).await?;
        }
        refusal.map_or(Ok(None), Err)
    }

    /// What others share with this account, as the server has it now. What this device kept of a
    /// share that is not in it any more is removed.
    pub(crate) async fn read_incoming(
        &self,
        generation: u64,
        store: &Mutex<Store>,
    ) -> Result<(invites::List, Vec<IncomingShare>), ClientError> {
        let (list, shares) = self.incoming_now(generation).await?;
        let approved: HashSet<&str> = list
            .invites
            .iter()
            .filter(|invite| invite.status == "approved")
            .filter_map(|invite| invite.file_id.as_deref())
            .collect();
        self.drop_shared(generation, store, |material| {
            !approved.contains(material.shared_id.as_str())
        })?;
        Ok((list, shares))
    }

    /// Removes what this device kept of the shared item `shared_id` and all that is in it.
    pub(crate) fn forget_share(
        &self,
        generation: u64,
        store: &Mutex<Store>,
        shared_id: &str,
    ) -> Result<(), ClientError> {
        self.folder_memory(generation, |folders| *folders = FolderMemory::default())?;
        self.drop_shared(generation, store, |material| material.shared_id == shared_id)
    }

    /// Removes the opened files, the sealed keys and the memory of the shared rows `gone` names. A
    /// file that cannot be removed keeps its entry, so the next call tries again.
    fn drop_shared(
        &self,
        generation: u64,
        store: &Mutex<Store>,
        gone: impl Fn(&MemberMaterial) -> bool,
    ) -> Result<(), ClientError> {
        self.row_memory(generation, |memory| {
            memory
                .shared
                .retain(|_, material| !matches!(material, RowKeyMaterial::Member(member) if gone(member)));
        })?;
        let mut store = store.lock().map_err(|_| ClientError::State)?;
        let stored = store
            .sync_positions(&row_key_scope(&shared_local_id("")))
            .map_err(|_| ClientError::State)?;
        let (kept, ended): (Vec<_>, Vec<_>) = stored.into_iter().partition(|(_, material)| {
            let material = serde_json::from_slice(material);
            matches!(&material, Ok(RowKeyMaterial::Member(member)) if !gone(member))
        });
        let kept: HashSet<String> = kept.into_iter().map(|(scope, _)| scope).collect();
        let mut stuck = HashSet::new();
        // A file is never kept without its key: one that has none came in while its share ended.
        let files = store
            .cache_entries(AssetClass::Cache, &shared_local_id(""))
            .map_err(|_| ClientError::State)?;
        for file in files {
            let scope = row_key_scope(file.key.rsplit_once(':').map_or(file.key.as_str(), |(id, _)| id));
            if kept.contains(&scope) {
                continue;
            }
            match std::fs::remove_file(&file.path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    stuck.insert(scope);
                }
                _ => {
                    store
                        .remove_cache_entry(AssetClass::Cache, &file.key)
                        .map_err(|_| ClientError::State)?;
                }
            }
        }
        for (scope, _) in ended.iter().filter(|(scope, _)| !stuck.contains(scope)) {
            store.remove_sync_position(scope).map_err(|_| ClientError::State)?;
        }
        Ok(())
    }

    /// Adds `seen` to the custody memory of what others share: in the store first, so it is there
    /// after a lock and a restart. `complete`: `seen` is the host's whole memory. Keys that were
    /// kept in the first format for a folder that is in it now are dropped.
    fn remember_custody(
        &self,
        generation: u64,
        store: &Mutex<Store>,
        seen: CustodyMemory,
        complete: bool,
    ) -> Result<(), ClientError> {
        // A stale account writes nothing.
        self.row_memory(generation, |_| ())?;
        let (custody, grew) = {
            let mut store = store.lock().map_err(|_| ClientError::State)?;
            let held = store.sync_position(CUSTODY_SCOPE).map_err(|_| ClientError::State)?;
            let held = match held {
                Some(held) => serde_json::from_slice(&held).unwrap_or(StoredCustody {
                    unreadable: true,
                    ..StoredCustody::default()
                }),
                None => StoredCustody::default(),
            };
            let mut custody = held.clone();
            custody.seen.extend(seen.seen);
            if complete {
                custody.host_readable = Some(!seen.unreadable);
            }
            let grew = custody != held;
            if grew {
                let bytes = serde_json::to_vec(&custody).map_err(|_| ClientError::State)?;
                store
                    .set_sync_position(CUSTODY_SCOPE, &bytes)
                    .map_err(|_| ClientError::State)?;
            }
            (custody, grew)
        };
        if grew {
            self.drop_shared(generation, store, |material| {
                material.legacy && custody.seen.contains(&material.shared_id)
            })?;
        }
        let memory = custody.host_readable.map(|readable| CustodyMemory {
            seen: custody.seen,
            unreadable: custody.unreadable || !readable,
        });
        self.row_memory(generation, |row_keys| row_keys.custody = memory)
    }

    /// The names of `rows`, listed from `folder_id` in the shared folder of `shares` (its approved
    /// shares, newest first; the first whose key opens the folder is used), in their order: `None`
    /// for one that does not open. `first_page`: a key that was not there yet may be by now.
    ///
    /// `custody` is the host's custody memory, and `record` adds a folder to it: when that fails
    /// nothing is handed out, and the answer is `None`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_shared_rows(
        &self,
        key: &SessionKey,
        store: &Mutex<Store>,
        shares: &[IncomingShare],
        folder_id: &str,
        rows: &[FileEntry],
        first_page: bool,
        custody: CustodyMemory,
        record: impl FnOnce(&str) -> bool,
    ) -> Result<Option<(SharedFolderKey, Vec<Option<NameMetadata>>)>, RowKeyError> {
        let generation = key.generation();
        let unopened = |state| Ok(Some((state, rows.iter().map(|_| None).collect())));
        let Some(root_id) = shares.first().map(|share| share.item_id.as_str()) else {
            return unopened(SharedFolderKey::DoesNotOpen);
        };
        let recorded = custody.has_seen(root_id);
        self.remember_custody(generation, store, custody, true)?;
        let format = match self.wrap_format(generation, root_id, folder_id).await {
            Err(RowKeyError::Unavailable) => None,
            read => read?,
        };
        let Some(format) = format else {
            return unopened(SharedFolderKey::FormatRefused);
        };
        if first_page {
            self.ask_keys_again(generation, root_id, rows)?;
        }
        let mut changed = false;
        let mut opening = None;
        for share in shares {
            match self.folder_share(key, store, share, format).await {
                Ok(Some(share)) => {
                    opening = Some(share);
                    break;
                }
                Err(RowKeyError::SenderKeyChanged) => changed = true,
                Ok(None) | Err(RowKeyError::Unavailable) => {}
                Err(error) => return Err(error),
            }
        }
        let Some(share) = opening else {
            if changed {
                return Err(RowKeyError::SenderKeyChanged);
            }
            return unopened(SharedFolderKey::DoesNotOpen);
        };
        if format == FolderWrapFormat::L7 {
            if !recorded && !record(root_id) {
                return Ok(None);
            }
            self.remember_custody(
                generation,
                store,
                CustodyMemory::new([root_id.to_owned()], false),
                false,
            )?;
        }
        let mut names = Vec::with_capacity(rows.len());
        let mut materials = Vec::with_capacity(rows.len());
        for row in rows {
            let wrap = self.member_wrap(generation, &share.0, &row.id).await?;
            let opened = wrap.zip(row.name_encrypted.as_deref()).and_then(|(wrap, name)| {
                share.open(key.master_key(), &row.id, name, &[row.is_folder], Some((&wrap, format)))
            });
            names.push(opened.map(|(material, name)| {
                materials.push((row.id.clone(), material));
                name
            }));
        }
        self.row_memory(generation, |memory| {
            if memory.shared.len() >= MAX_ROWS {
                memory.shared.clear();
            }
            memory.shared.extend(materials);
        })?;
        Ok(Some((SharedFolderKey::Opened, names)))
    }

    /// `share` of a folder with the key that opens the folder, or `None` when none does.
    async fn folder_share(
        &self,
        key: &SessionKey,
        store: &Mutex<Store>,
        share: &IncomingShare,
        format: FolderWrapFormat,
    ) -> Result<Option<TrustedShare>, RowKeyError> {
        let generation = key.generation();
        let trusted = self.trusted(generation, store, share).await?;
        self.read_member_wraps(generation, share).await?;
        // The folder's own entry proves its key best; any other does too.
        let proof = self.folder_memory(generation, |folders| {
            let (_, wraps) = folders.children.get(&share.item_id)?;
            let entry = wraps
                .get_key_value(&share.item_id)
                .or_else(|| wraps.iter().find(|(_, wrap)| !wrap.is_empty()))?;
            Some((entry.0.clone(), entry.1.clone()))
        })?;
        let proof = proof.as_ref().map(|(id, wrap)| (id.as_str(), wrap.as_str()));
        Ok(trusted.opening_folder(key.master_key(), proof, format))
    }

    /// Lets the keys of the folder `root_id` be read again when one of `rows` has none and was not
    /// asked for before: it may have been added since.
    fn ask_keys_again(&self, generation: u64, root_id: &str, rows: &[FileEntry]) -> Result<(), ClientError> {
        self.folder_memory(generation, |folders| {
            let Some((read, wraps)) = folders.children.get(root_id) else {
                return;
            };
            if read.elapsed() < LIST_AGE {
                return;
            }
            let mut again = false;
            for row in rows.iter().filter(|row| !wraps.contains_key(&row.id)) {
                again |= folders.missing.insert(row.id.clone());
            }
            if again {
                folders.children.remove(root_id);
            }
        })
    }

    /// The names of the shared items of `invite_ids`, by invite id; one that cannot be read is left
    /// out. A folder's name is under its own key, which the folder's key opens. The custody
    /// arguments as for [`Self::open_shared_rows`].
    pub async fn shared_item_names(
        &self,
        store: &Mutex<Store>,
        invite_ids: &[String],
        custody: CustodyMemory,
        mut record: impl FnMut(&str) -> bool,
    ) -> Result<HashMap<String, String>, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let key = self.held_key()?;
        let generation = key.generation();
        let host = custody.clone();
        self.remember_custody(generation, store, custody, true)?;
        let shares = match self.folder_memory(generation, |folders| folders.incoming.clone())? {
            Some(held) => held,
            None => self.read_incoming(generation, store).await?.1,
        };
        let mut names = HashMap::new();
        for share in shares.iter().filter(|share| invite_ids.contains(&share.invite_id)) {
            let Some(sealed_name) = share.name_encrypted.as_deref() else {
                continue;
            };
            match self.shared_item_name(&key, store, share, sealed_name).await {
                Ok(Some((name, of_record))) => {
                    if of_record && !host.has_seen(&share.item_id) && !record(&share.item_id) {
                        continue;
                    }
                    names.insert(share.invite_id.clone(), name);
                }
                Err(RowKeyError::Client(error)) if ends_every_read(&error) => return Err(error),
                Ok(None) | Err(_) => {}
            }
        }
        Ok(names)
    }

    /// The name of the item of `share`, and whether it is a folder with a custody record: then that
    /// is in the store before the name is out.
    async fn shared_item_name(
        &self,
        key: &SessionKey,
        store: &Mutex<Store>,
        share: &IncomingShare,
        sealed_name: &str,
    ) -> Result<Option<(String, bool)>, RowKeyError> {
        let (item_id, generation) = (&share.item_id, key.generation());
        let trusted = self.trusted(generation, store, share).await?;
        let master = key.master_key();
        if !share.of_folder {
            let opened = trusted.open(master, item_id, sealed_name, &[false], None);
            return Ok(opened.map(|(_, metadata)| (metadata.name, false)));
        }
        let Some(format) = self.wrap_format(generation, item_id, item_id).await? else {
            return Ok(None);
        };
        let wrap = self.member_wrap(generation, share, item_id).await?;
        let opened = wrap.and_then(|wrap| trusted.open(master, item_id, sealed_name, &[true], Some((&wrap, format))));
        let Some((_, metadata)) = opened else {
            return Ok(None);
        };
        let of_record = format == FolderWrapFormat::L7;
        if of_record {
            self.remember_custody(generation, store, CustodyMemory::new([item_id.clone()], false), false)?;
        }
        Ok(Some((metadata.name, of_record)))
    }
}
