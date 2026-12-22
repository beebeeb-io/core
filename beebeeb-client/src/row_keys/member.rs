//! The key of a row in somebody else's drive that was shared with this account: the shared item's
//! key, sealed by its owner for this account, opens the row itself or its wrap in the shared
//! folder. A row opened this way is never written from here.

use beebeeb_api::routes::invites;
#[cfg(feature = "files")]
use beebeeb_core::encrypt::decrypt_name_metadata;
use beebeeb_core::{encrypt::decrypt_file_metadata_with_key, share_flow::open_member_file_key};

use super::*;

/// One approved invite of an item, or of a folder and all that is in it.
#[derive(Clone)]
pub(super) struct IncomingShare {
    item_id: String,
    of_folder: bool,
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
            item_id: invite.file_id.clone()?,
            of_folder,
            sender_email: text("sender_email")?,
            owner_public_key: text("sender_public_key")?,
            sealed_keys: folder_key.into_iter().chain(text("encrypted_file_key")).collect(),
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
}

impl MemberMaterial {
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
                let child_wrap = if share.of_folder {
                    self.child_wrap(generation, &shared_id, id).await?
                } else {
                    None
                };
                for (sealed_key, is_folder) in share.sealed_keys.iter().flat_map(|key| [(key, false), (key, true)]) {
                    let material = RowKeyMaterial::Member(MemberMaterial {
                        is_folder,
                        owner_public_key: share.owner_public_key.clone(),
                        shared_id: shared_id.clone(),
                        sealed_key: sealed_key.clone(),
                        child_wrap: child_wrap.clone(),
                    });
                    if open(master, id, name_encrypted, &material).is_ok() {
                        return Ok(Some(material));
                    }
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
        let read = self
            .execute_for_generation(&invites::incoming(), &(), generation)
            .await
            .map_err(refused);
        let shares: Vec<IncomingShare> = match read {
            Ok(answer) => answer.invites.iter().filter_map(IncomingShare::read).collect(),
            Err(RowKeyError::Unavailable) => Vec::new(),
            Err(error) => return Err(error),
        };
        self.folder_memory(generation, |folders| folders.incoming = Some(shares.clone()))?;
        Ok(shares)
    }
}
