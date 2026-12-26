//! What others share with this account: the list, and the content of a shared folder, to read only.
//! Its rows are answered and not kept: no part of them enters the account's own tree or what is
//! remembered of its own rows. What was opened of a share goes when that share ends.

use std::sync::Mutex;

use beebeeb_api::routes::invites;
use beebeeb_core::share_flow::folder_keys::{CustodyMemory, canonical_folder_id};
use beebeeb_store::Store;

pub use crate::row_keys::SharedFolderKey;

use super::*;
use crate::row_keys::not_shared;

/// One page of a folder that is shared with this account.
#[derive(Debug, Clone)]
pub struct SharedFolderPage {
    pub files: Vec<FileRecord>,
    pub next_cursor: Option<String>,
    /// What the share allows, as the server has it now: `read`, `add`, `write` or `admin`.
    pub permission: String,
    /// Not [`SharedFolderKey::Opened`]: every row is listed as encrypted, and the folder has to be
    /// shared again.
    pub key: SharedFolderKey,
}

impl Client {
    /// The invites others sent to this account. `store` is the device's own: what it kept of a
    /// share that ended is removed. The names are read apart ([`Self::shared_item_names`]).
    pub async fn shared_with_me(&self, store: &Mutex<Store>) -> Result<invites::List, ClientError> {
        self.person_call(crate::LockedAction::ShareFiles)?;
        Ok(self.read_incoming(self.generation(), store).await?.0)
    }

    /// One page of `folder_id`, a folder at any depth in the shared folder `shared_folder_id`
    /// (`None`: that folder itself). A row whose key cannot be read is listed as encrypted beside
    /// the rest. The rows open and save like the account's own.
    ///
    /// `store` holds the keys this device remembers of people. `custody` is the host's custody
    /// memory and `record_custody` adds a folder to it, durably; `false` stops the call.
    ///
    /// [`FileServiceError::ShareEnded`]: the folder is not shared with this account (any more).
    /// [`FileServiceError::SharedFolderGone`]: `folder_id` is not in it (any more).
    /// [`FileServiceError::SenderKeyChanged`]: who shares it has another key than the remembered one.
    #[allow(clippy::too_many_arguments)]
    pub async fn shared_folder_page(
        &self,
        store: &Mutex<Store>,
        shared_folder_id: &str,
        folder_id: Option<&str>,
        cursor: Option<&str>,
        limit: u16,
        custody: CustodyMemory,
        record_custody: impl FnOnce(&str) -> bool,
    ) -> Result<SharedFolderPage, FileServiceError> {
        self.person_call(crate::LockedAction::ViewFiles)?;
        if limit == 0 || limit > FILE_LIST_PAGE_CAP {
            return Err(FileServiceError::ListingTooLarge);
        }
        let canonical = |id: &str| canonical_folder_id(id).ok_or(FileServiceError::InvalidRecord);
        let root_id = canonical(shared_folder_id)?;
        let folder_id = folder_id.map_or_else(|| Ok(root_id.clone()), canonical)?;
        let key = self.held_key()?;
        let generation = key.generation();
        let (_, mut shares) = self.read_incoming(generation, store).await?;
        shares.retain(|share| share.is_of_folder(&root_id));
        // The newest one says what is allowed, as for the server.
        let Some(permission) = shares.first().map(|share| share.permission.clone()) else {
            self.forget_share(generation, store, &root_id)?;
            return Err(FileServiceError::ShareEnded);
        };
        let listed = self
            .execute_for_generation(
                &api::list_shared_page(&root_id, &folder_id, cursor, limit),
                &(),
                generation,
            )
            .await;
        let mut answer = match listed {
            Err(error) if not_shared(&error) => {
                self.forget_share(generation, store, &root_id)?;
                return Err(if folder_id == root_id {
                    FileServiceError::ShareEnded
                } else {
                    FileServiceError::SharedFolderGone
                });
            }
            read => read?,
        };
        if answer.files.len() > usize::from(limit) {
            return Err(FileServiceError::ListingTooLarge);
        }
        for row in &mut answer.files {
            row.parent_id = Some(folder_id.clone());
            // The server hands the small images of a file to its owner alone.
            for image in ["has_thumbnail", "has_large_thumbnail", "has_preview", "thumbnail_bytes"] {
                row.extra.remove(image);
            }
        }
        let (state, names) = self
            .open_shared_rows(
                &key,
                store,
                &shares,
                &folder_id,
                &answer.files,
                cursor.is_none(),
                custody,
                record_custody,
            )
            .await?
            .ok_or(FileServiceError::CustodyNotRecorded)?;
        // A page without rows, or one that points at itself, is the last.
        let next_cursor = answer
            .next_cursor
            .filter(|next| !answer.files.is_empty() && cursor != Some(next.as_str()));
        let files = answer
            .files
            .into_iter()
            .zip(names)
            .map(|(entry, name)| FileRecord {
                shared_root_id: Some(root_id.clone()),
                ..match name {
                    Some(metadata) => file_record(entry, metadata.name, metadata.mime_type, metadata.taken_ms),
                    None => unopened_record(entry),
                }
            })
            .collect();
        Ok(SharedFolderPage {
            files,
            next_cursor,
            permission,
            key: state,
        })
    }
}
