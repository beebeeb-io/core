//! The content of a folder somebody else shares with this account, to read only. Its rows are
//! answered and not kept: no part of them enters the account's own tree or the local store.

use beebeeb_core::share_flow::folder_keys::{CustodyMemory, canonical_folder_id};

use super::*;
use crate::row_keys::not_shared;

/// One page of a folder that is shared with this account.
#[derive(Debug, Clone)]
pub struct SharedFolderPage {
    pub files: Vec<FileRecord>,
    pub next_cursor: Option<String>,
    /// What the share allows, as the server has it now: `read`, `add`, `write` or `admin`.
    pub permission: String,
}

impl Client {
    /// One page of `folder_id`, a folder at any depth in the shared folder `shared_folder_id`
    /// (`None`: that folder itself). A row whose key cannot be read is listed as encrypted beside
    /// the rest. The rows open and save like the account's own.
    ///
    /// `custody` is the device's custody memory and `record_custody` adds a folder to it, durably;
    /// `false` stops the call.
    ///
    /// [`FileServiceError::ShareEnded`]: the folder is not shared with this account (any more).
    /// [`FileServiceError::SharedFolderGone`]: `folder_id` is not in it (any more).
    #[allow(clippy::too_many_arguments)]
    pub async fn shared_folder_page(
        &self,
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
        let Some(share) = self.incoming_folder(generation, &root_id).await? else {
            self.forget_share(generation, &root_id)?;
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
            Err(error) if not_shared(&error) && folder_id != root_id => return Err(FileServiceError::SharedFolderGone),
            Err(error) if not_shared(&error) => {
                self.forget_share(generation, &root_id)?;
                return Err(FileServiceError::ShareEnded);
            }
            read => read?,
        };
        if answer.files.len() > usize::from(limit) {
            return Err(FileServiceError::ListingTooLarge);
        }
        name_parent(&mut answer.files, Some(&folder_id), false);
        for row in &mut answer.files {
            self.remember_row(generation, row);
            // The server hands the small images of a file to its owner alone.
            for image in ["has_thumbnail", "has_large_thumbnail", "has_preview", "thumbnail_bytes"] {
                row.extra.remove(image);
            }
        }
        let names = self
            .open_shared_rows(&key, &share, &folder_id, &answer.files, custody, record_custody)
            .await?
            .ok_or(FileServiceError::CustodyNotRecorded)?;
        let files = answer
            .files
            .into_iter()
            .zip(names)
            .map(|(entry, name)| match name {
                Some(metadata) => file_record(entry, metadata.name, metadata.mime_type),
                None => unopened_record(entry),
            })
            .collect();
        Ok(SharedFolderPage {
            files,
            next_cursor: answer.next_cursor,
            permission: share.permission,
        })
    }
}
