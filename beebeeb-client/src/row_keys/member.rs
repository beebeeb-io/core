//! The key of a row in somebody else's drive that was shared with this account: the shared item's
//! key, sealed by its owner for this account, opens the row itself or its wrap in the shared
//! folder. A row opened this way is never written from here.

use beebeeb_api::routes::invites;
#[cfg(feature = "files")]
use beebeeb_core::share_flow::folder_keys::canonical_folder_id;
use beebeeb_core::{
    encrypt::{decrypt_file_metadata_with_key, decrypt_name_metadata},
    kdf::open_legacy_child_key,
    share_flow::{folder_keys::FolderWrapFormat, open_member_file_key},
};

use super::*;

/// One approved invite of an item, or of a folder and all that is in it.
#[derive(Clone)]
pub(crate) struct IncomingShare {
    invite_id: String,
    item_id: String,
    of_folder: bool,
    /// `read`, `add`, `write` or `admin`.
    #[cfg_attr(not(feature = "files"), allow(dead_code))]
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
            permission: text("permission").unwrap_or_else(|| "read".to_owned()),
            sender_email: text("sender_email")?,
            owner_public_key: text("sender_public_key")?,
            sealed_keys: folder_key.into_iter().chain(text("encrypted_file_key")).collect(),
        })
    }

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
        self.sealed_keys
            .iter()
            .flat_map(|sealed_key| kinds.iter().map(move |is_folder| (sealed_key, *is_folder)))
            .find_map(|(sealed_key, is_folder)| {
                let material = RowKeyMaterial::Member(MemberMaterial {
                    is_folder,
                    owner_public_key: self.owner_public_key.clone(),
                    shared_id: self.item_id.clone(),
                    sealed_key: sealed_key.clone(),
                    child_wrap: child.map(|(wrap, _)| wrap.to_owned()),
                    legacy: matches!(child, Some((_, FolderWrapFormat::LegacyInvite))),
                });
                let row = open(master, id, name_encrypted, &material).ok()?;
                Some((material, row.metadata))
            })
    }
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

impl MemberMaterial {
    #[cfg(feature = "files")]
    pub(super) fn is_of(&self, shared_id: &str) -> bool {
        self.shared_id == shared_id
    }

    pub(super) fn open_row(&self, master: &MasterKey, id: &str, name_encrypted: &str) -> Result<RowKeys, CoreError> {
        let owner: [u8; 32] = decode(&self.owner_public_key)?
            .try_into()
            .map_err(|_| CoreError::Decryption)?;
        let shared = open_member_file_key(master, &owner, &self.shared_id, &decode(&self.sealed_key)?)
            .map_err(|_| CoreError::Decryption)?;
        let kind = if self.is_folder {
            ItemKind::Folder
        } else {
            ItemKind::File
        };
        let key = match &self.child_wrap {
            Some(wrap) if self.legacy => open_legacy_child_key(&shared, &decode(wrap)?).ok_or(CoreError::Decryption)?,
            Some(wrap) => unwrap_child_key(&shared, &self.shared_id, id, kind.as_u8(), &decode(wrap)?)?,
            None if self.shared_id == id => shared,
            None => return Err(CoreError::Decryption),
        };
        Ok(RowKeys {
            metadata: decrypt_file_metadata_with_key(&key, name_encrypted)?,
            content_key: key,
            rename: RowRename::ReadOnly,
        })
    }
}

impl Client {
    /// The material of a row that somebody shared with this account, itself or a folder above it;
    /// `None` for a row no share covers.
    pub(super) async fn member_material(
        &self,
        master: &MasterKey,
        generation: u64,
        id: &str,
        name_encrypted: &str,
    ) -> Result<Option<RowKeyMaterial>, RowKeyError> {
        let shares = self.incoming_shares(generation).await?;
        if shares.is_empty() {
            return Ok(None);
        }
        let mut covered = false;
        let mut at = Some(id.to_owned());
        for _ in 0..MAX_ANCESTORS {
            let Some(shared_id) = at else {
                break;
            };
            for share in shares.iter().filter(|share| share.item_id == shared_id) {
                covered = true;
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
                if let Some((material, _)) = share.open(master, id, name_encrypted, &[false, true], child) {
                    return Ok(Some(material));
                }
            }
            at = self.folder_parent(generation, &shared_id).await?;
        }
        if covered {
            Err(RowKeyError::Unavailable)
        } else {
            Ok(None)
        }
    }

    /// Whether the row is one that somebody else shares with this account, itself or in a folder. The
    /// server is asked only about a row that this account's own keys do not open.
    #[cfg(feature = "files")]
    pub(crate) async fn is_shared_with_me(&self, row: &FileEntry) -> Result<bool, RowKeyError> {
        let (Ok(key), Some(name)) = (self.held_key(), row.name_encrypted.as_deref()) else {
            return Ok(false);
        };
        let master = key.master_key();
        if !is_foreign(&row.id) && decrypt_name_metadata(master, &row.id, name).is_ok() {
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

    /// Refuses the material of a share whose sender has another key than this device remembers for
    /// that contact.
    #[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
    pub(super) async fn check_sender(
        &self,
        generation: u64,
        contacts: &std::sync::Mutex<beebeeb_store::Store>,
        material: &RowKeyMaterial,
    ) -> Result<(), RowKeyError> {
        let RowKeyMaterial::Member(member) = material else {
            return Err(RowKeyError::Unavailable);
        };
        let key = decode(&member.owner_public_key).map_err(|_| RowKeyError::Unavailable)?;
        let shares = self.incoming_shares(generation).await?;
        let mut known = false;
        for share in shares
            .iter()
            .filter(|share| share.item_id == member.shared_id && share.owner_public_key == member.owner_public_key)
        {
            let sender = (share.sender_email.clone(), share.owner_public_key.clone());
            if !self.folder_memory(generation, |folders| folders.senders.contains(&sender))? {
                if !self.is_contact_key(contacts, &sender.0, &key).await? {
                    return Err(RowKeyError::SenderKeyChanged);
                }
                self.folder_memory(generation, |folders| folders.senders.insert(sender))?;
            }
            known = true;
        }
        if known { Ok(()) } else { Err(RowKeyError::Unavailable) }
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
            read => read,
        }
    }

    async fn incoming_now(&self, generation: u64) -> Result<Vec<IncomingShare>, ClientError> {
        let answer = self
            .execute_for_generation(&invites::incoming(), &(), generation)
            .await?;
        let shares: Vec<_> = answer.invites.iter().filter_map(IncomingShare::read).collect();
        self.folder_memory(generation, |folders| folders.incoming = Some(shares.clone()))?;
        Ok(shares)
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

    /// The key of `item_id` in a folder shared with this account, sealed under the folder's.
    async fn member_wrap(
        &self,
        generation: u64,
        share: &IncomingShare,
        item_id: &str,
    ) -> Result<Option<String>, RowKeyError> {
        if let Some(known) = self.held_wrap(generation, &share.item_id, item_id)? {
            return Ok(known);
        }
        let read = self
            .execute_for_generation(&invites::folder_keys(&share.invite_id), &(), generation)
            .await
            .map_err(refused);
        let wraps: HashMap<_, _> = match read {
            Ok(answer) => answer
                .keys
                .into_iter()
                .map(|key| (key.file_id, key.encrypted_file_key))
                .collect(),
            Err(RowKeyError::Unavailable) => HashMap::new(),
            Err(error) => return Err(error),
        };
        let found = wraps.get(item_id).cloned();
        self.keep_wraps(generation, &share.item_id, wraps)?;
        Ok(found)
    }

    /// The share of the folder `root_id` with this account as the server has it now, or `None`
    /// when there is none (any more).
    #[cfg(feature = "files")]
    pub(crate) async fn incoming_folder(
        &self,
        generation: u64,
        root_id: &str,
    ) -> Result<Option<IncomingShare>, ClientError> {
        let shares = self.incoming_now(generation).await?;
        Ok(shares
            .into_iter()
            .find(|share| share.of_folder && share.item_id == root_id))
    }

    /// Drops what is remembered of the rows of a share that ended.
    #[cfg(feature = "files")]
    pub(crate) fn forget_share(&self, generation: u64, root_id: &str) -> Result<(), ClientError> {
        self.row_memory(generation, |memory| {
            memory
                .material
                .retain(|_, material| !matches!(material, RowKeyMaterial::Member(member) if member.is_of(root_id)));
            memory.folders = FolderMemory::default();
        })
    }

    /// The names of `rows`, listed from `folder_id` in the shared folder of `share`, in their
    /// order; `None` for one that does not open. `custody` is the device's custody memory, and
    /// `record` adds a folder to it: when that fails nothing is handed out, and the answer is
    /// `None`.
    #[cfg(feature = "files")]
    pub(crate) async fn open_shared_rows(
        &self,
        key: &SessionKey,
        share: &IncomingShare,
        folder_id: &str,
        rows: &[FileEntry],
        custody: CustodyMemory,
        record: impl FnOnce(&str) -> bool,
    ) -> Result<Option<Vec<Option<NameMetadata>>>, RowKeyError> {
        let generation = key.generation();
        let root_id = &share.item_id;
        let seen = self.row_memory(generation, |memory| {
            let held = memory.custody.get_or_insert_with(CustodyMemory::default);
            held.seen.extend(custody.seen);
            held.unreadable |= custody.unreadable;
            held.has_seen(root_id)
        })?;
        let format = match self.wrap_format(generation, root_id, folder_id).await {
            Err(RowKeyError::Unavailable) => None,
            read => read?,
        };
        let Some(format) = format else {
            return Ok(Some(rows.iter().map(|_| None).collect()));
        };
        let mut names = Vec::with_capacity(rows.len());
        let mut materials = Vec::with_capacity(rows.len());
        for row in rows {
            let wrap = self.member_wrap(generation, share, &row.id).await?;
            let opened = wrap.zip(row.name_encrypted.as_deref()).and_then(|(wrap, name)| {
                share.open(key.master_key(), &row.id, name, &[row.is_folder], Some((&wrap, format)))
            });
            names.push(opened.map(|(material, name)| {
                materials.push((row.id.clone(), material));
                name
            }));
        }
        let newly_seen = format == FolderWrapFormat::L7 && !seen && !materials.is_empty();
        if newly_seen && !record(root_id) {
            return Ok(None);
        }
        self.row_memory(generation, |memory| {
            if newly_seen
                && let Some(id) = canonical_folder_id(root_id)
                && let Some(custody) = memory.custody.as_mut()
            {
                custody.seen.insert(id);
            }
            memory.material.extend(materials);
        })?;
        Ok(Some(names))
    }

    /// The names of the folders in `list` that others share with this account, by invite id. A
    /// folder's name is under its own key, which the folder's key opens; one that cannot be read
    /// is left out.
    #[cfg(feature = "shares")]
    pub async fn shared_folder_names(&self, list: &invites::List) -> Result<HashMap<String, String>, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        let key = self.held_key()?;
        let mut names = HashMap::new();
        for invite in &list.invites {
            let sealed_name = invite.extra.get("file_name_encrypted").and_then(Value::as_str);
            let share = IncomingShare::read(invite).filter(|share| share.of_folder);
            let Some((share, sealed_name)) = share.zip(sealed_name) else {
                continue;
            };
            match self.shared_folder_name(&key, &share, sealed_name).await {
                Ok(Some(name)) => {
                    names.insert(invite.id.clone(), name);
                }
                Err(RowKeyError::Client(error)) if ends_every_read(&error) => break,
                Ok(None) | Err(_) => {}
            }
        }
        Ok(names)
    }

    #[cfg(feature = "shares")]
    async fn shared_folder_name(
        &self,
        key: &SessionKey,
        share: &IncomingShare,
        sealed_name: &str,
    ) -> Result<Option<String>, RowKeyError> {
        let root_id = &share.item_id;
        let generation = key.generation();
        let Some(format) = self.wrap_format(generation, root_id, root_id).await? else {
            return Ok(None);
        };
        let wrap = self.member_wrap(generation, share, root_id).await?;
        let opened =
            wrap.and_then(|wrap| share.open(key.master_key(), root_id, sealed_name, &[true], Some((&wrap, format))));
        Ok(opened.map(|(_, metadata)| metadata.name))
    }
}
