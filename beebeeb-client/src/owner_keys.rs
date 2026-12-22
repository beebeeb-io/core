//! The owner's own copy of the key of an item somebody else added to a shared folder.
//!
//! In the folder such an item opens with the folder's keys; anywhere else only the owner's copy
//! opens it. So the copy is stored, and read back, before the item leaves the folder, and an item
//! whose copy cannot be stored stays where it is.

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use beebeeb_api::routes::{
    files::{self as api, FileEntry, ListResponse},
    shared_folders,
};
use beebeeb_core::{
    kdf::{FileKey, MasterKey},
    owned_keys::{unwrap_owner_file_key, wrap_owner_file_key},
};
use serde_json::Value;

use crate::{
    Client,
    files::FILE_LIST_PAGE_CAP,
    row_keys::{RowKeyError, folder_item_key, is_folder_item_key, is_foreign, refused},
};

/// The most items of others one folder takes along, and the most items looked through for them.
const MAX_KEPT: usize = 10_000;
const MAX_WALKED: usize = 50_000;
const MAX_ANCESTORS: usize = 64;

/// How an item leaves the folder it is in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Leaving<'a> {
    /// To another folder, or to the top of the drive.
    Move(Option<&'a str>),
    /// To the Trash, where a folder's keys do not reach. An item that does not open now either has
    /// nothing to lose there.
    Trash,
}

fn owner_copy(master: &MasterKey, row: &FileEntry) -> Option<FileKey> {
    let sealed = row.extra.get("owner_wrapped_file_key").and_then(Value::as_str)?;
    unwrap_owner_file_key(master, &row.id, &STANDARD.decode(sealed).ok()?).ok()
}

impl Client {
    /// Stores the owner's copy of every key that `entry`, or what is in it, has from the shared
    /// folder it is about to leave. An error means the item must stay.
    pub(crate) async fn keep_keys_before_leaving(
        &self,
        entry: &FileEntry,
        leaving: Leaving<'_>,
    ) -> Result<(), RowKeyError> {
        let foreign = is_foreign(&entry.id);
        if !foreign && !entry.is_folder {
            return Ok(());
        }
        let generation = self.generation();
        let row = if foreign {
            Some(self.get_file_inner(&entry.id).await.map_err(refused)?)
        } else {
            None
        };
        let parent = match row.as_ref().unwrap_or(entry).parent_id.clone() {
            Some(parent) => Some(parent),
            None => self.parent_of(generation, &entry.id).await?,
        };
        let Some(parent) = parent else {
            return Ok(());
        };
        let Some(source) = self.nearest_shared_folder(generation, &parent).await? else {
            return Ok(());
        };
        if let Leaving::Move(Some(destination)) = leaving
            && self.nearest_shared_folder(generation, destination).await? == Some(source)
        {
            return Ok(());
        }
        let mut rows: Vec<FileEntry> = row.into_iter().collect();
        if entry.is_folder {
            rows.extend(self.foreign_rows_in(generation, &entry.id).await?);
        }
        for row in &rows {
            self.keep_key(row, leaving).await?;
        }
        Ok(())
    }

    /// Before `entry` comes back from the Trash: the server puts it at the top of the drive when
    /// the folder it was in is in the Trash too, and there only the owner's copy opens it.
    pub(crate) async fn keep_key_before_restore(&self, entry: &FileEntry) -> Result<(), RowKeyError> {
        if !is_foreign(&entry.id) {
            return Ok(());
        }
        let row = self.get_file_inner(&entry.id).await.map_err(refused)?;
        let Some(parent) = &row.parent_id else {
            return Ok(());
        };
        match self.get_file_inner(parent).await.map_err(refused) {
            Ok(parent) if parent.is_trashed => self.keep_key(&row, Leaving::Move(None)).await,
            // A folder that is gone does not come back, whatever is done here.
            Ok(_) | Err(RowKeyError::Unavailable) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The nearest folder from `folder_id` up that has a key of its own.
    async fn nearest_shared_folder(&self, generation: u64, folder_id: &str) -> Result<Option<String>, RowKeyError> {
        let mut at = Some(folder_id.to_owned());
        for _ in 0..MAX_ANCESTORS {
            let Some(folder_id) = at else {
                return Ok(None);
            };
            if self.custody_now(generation, &folder_id).await?.is_some() {
                return Ok(Some(folder_id));
            }
            at = self.parent_of(generation, &folder_id).await?;
        }
        Err(RowKeyError::Unavailable)
    }

    /// Every item below `folder_id` that somebody else added.
    async fn foreign_rows_in(&self, generation: u64, folder_id: &str) -> Result<Vec<FileEntry>, RowKeyError> {
        let mut found = Vec::new();
        let mut seen = HashSet::from([folder_id.to_owned()]);
        let mut folders = vec![folder_id.to_owned()];
        while let Some(folder) = folders.pop() {
            let mut cursor: Option<String> = None;
            loop {
                let endpoint = api::list_page(Some(&folder), false, cursor.as_deref(), Some(FILE_LIST_PAGE_CAP));
                let page: ListResponse = self
                    .execute_for_generation(&endpoint, &(), generation)
                    .await
                    .map_err(refused)?;
                let more = !page.files.is_empty();
                for mut row in page.files {
                    if !seen.insert(row.id.clone()) {
                        continue;
                    }
                    row.parent_id.get_or_insert_with(|| folder.clone());
                    self.remember_row(generation, &row);
                    if row.is_folder {
                        folders.push(row.id.clone());
                    }
                    if is_foreign(&row.id) {
                        found.push(row);
                    }
                }
                if seen.len() > MAX_WALKED || found.len() > MAX_KEPT {
                    return Err(RowKeyError::Unavailable);
                }
                match page.next_cursor {
                    Some(next) if more && cursor.as_ref() != Some(&next) => cursor = Some(next),
                    _ => break,
                }
            }
        }
        Ok(found)
    }

    /// Stores the owner's copy of one key, unless there is one, and reads it back.
    async fn keep_key(&self, row: &FileEntry, leaving: Leaving<'_>) -> Result<(), RowKeyError> {
        let session_key = self.held_key()?;
        let master = session_key.master_key();
        if owner_copy(master, row).is_some() {
            return Ok(());
        }
        let name = row.name_encrypted.as_deref().unwrap_or_default();
        let material = match self.row_material(master, &row.id, name).await {
            Err(RowKeyError::Unavailable) if leaving == Leaving::Trash => return Ok(()),
            read => read?,
        };
        let key = folder_item_key(master, &row.id, &material).ok_or(RowKeyError::Unavailable)?;
        let sealed = wrap_owner_file_key(master, &row.id, &key).map_err(|_| RowKeyError::Unavailable)?;
        let request = shared_folders::OwnerKey {
            owner_wrapped_file_key: STANDARD.encode(sealed),
        };
        let generation = session_key.generation();
        self.execute_for_generation(&shared_folders::keep_owner_key(&row.id), &request, generation)
            .await
            .map_err(refused)?;
        let stored = self
            .execute_for_generation(&api::get(&row.id), &(), generation)
            .await
            .map_err(refused)?;
        self.remember_read_row(generation, &stored);
        owner_copy(master, &stored)
            .filter(|stored| is_folder_item_key(master, &row.id, &material, stored))
            .map(|_| ())
            .ok_or(RowKeyError::Unavailable)
    }
}
