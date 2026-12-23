//! What a move or the Trash means for the keys that wait ([`super::publish`]).
//!
//! A key waits for the shared folder the person put the item in. Once they take the item out, or a
//! folder it is in, that is over, whatever the server still says about the item: the key goes to
//! the shared folder it is in now, or to nobody. An upload that still goes on takes over the folder
//! its file moved to, so one that starts over goes there. What is below the item is what this
//! device showed when the person moved it, read before the first request of the move.

use std::collections::{HashMap, HashSet};

use beebeeb_store::Transfer;

use super::publish::{PUBLISH_KIND, PendingKey, enqueue, way_up};
use super::*;

/// An item a person moves or puts in the Trash, as this device shows it at that moment.
pub(crate) struct ShownItem {
    id: String,
    is_folder: bool,
    /// Everything below it, and whether that is shown there: not what is in the Trash.
    below: HashMap<String, bool>,
}

fn state<E>(_: E) -> UploadServiceError {
    UploadServiceError::State
}

/// The way of what is in the folder `moved`, now that this one is where `above` starts: the part
/// from the item up to it stays as it was.
fn move_way(way: &mut Vec<String>, moved: &str, above: &[String]) {
    way.truncate(way.iter().position(|id| id == moved).map_or(0, |at| at + 1));
    way.extend_from_slice(above);
}

fn is_waiting(transfer: &Transfer) -> bool {
    matches!(transfer.state, TransferState::Queued | TransferState::Running)
}

impl Client {
    /// The item as this device shows it now; `None` where no host publishes keys. An error means
    /// the item must stay: what waits for it could not be taken back.
    pub(crate) fn shown_item(&self, id: &str, is_folder: bool) -> Result<Option<ShownItem>, ClientError> {
        let Some(store) = self.waiting_key_store() else {
            return Ok(None);
        };
        let store = store.lock().map_err(|_| ClientError::State)?;
        let id = id.to_ascii_lowercase();
        let node = store.get_node(&id).map_err(|_| ClientError::State)?;
        let below = store.ids_below(&id).map_err(|_| ClientError::State)?;
        Ok(Some(ShownItem {
            is_folder: node.map_or(is_folder, |node| node.is_folder),
            below: below.into_iter().map(|(id, trashed)| (id, !trashed)).collect(),
            id,
        }))
    }

    /// After the item moved to `parent_id`: its own upload goes there from now on. Its key, and
    /// those of what was shown in it, go to the members of the shared folder the person was shown
    /// there, `way` up from it, and to no other any more.
    pub(crate) fn queue_moved_keys(
        &self,
        item: Option<&ShownItem>,
        parent_id: Option<&str>,
        shared_folder_id: Option<&str>,
        way: Vec<String>,
    ) {
        let (Some(item), Some(store)) = (item, self.waiting_key_store()) else {
            return;
        };
        let Ok(mut store) = store.lock() else {
            return;
        };
        let now_ms = chrono::Utc::now().timestamp_millis();
        let place = parent_id.zip(shared_folder_id);
        // The item has moved: a store that cannot be written does not undo that.
        let _ = take_along(
            &mut store,
            item,
            place.map(|(_, shared)| (shared, way.as_slice())),
            Destination::Folder(parent_id),
            now_ms,
        );
        if let Some((parent_id, shared_folder_id)) = place {
            let mut pending = PendingKey::new(&item.id, parent_id, shared_folder_id, way, item.is_folder);
            let shown = item.below.iter().filter(|(_, shown)| **shown);
            pending.shown = shown.map(|(id, _)| id.clone()).collect();
            let _ = enqueue(&mut store, &pending, now_ms);
        }
    }

    /// After the item went to the Trash: nobody gets its key, or that of anything in it, any more.
    pub(crate) fn drop_trashed_keys(&self, item: Option<&ShownItem>) {
        if let (Some(item), Some(store)) = (item, self.waiting_key_store())
            && let Ok(mut store) = store.lock()
        {
            let _ = take_along(
                &mut store,
                item,
                None,
                Destination::Trash,
                chrono::Utc::now().timestamp_millis(),
            );
        }
    }
}

/// Where an item went.
#[derive(Clone, Copy)]
enum Destination<'a> {
    /// Into a folder; `None` is the top level.
    Folder(Option<&'a str>),
    Trash,
}

/// Gives every waiting key of what is in `item` to the shared folder `to` with the way up to it, or
/// to nobody, except the item's own: that one ends here. Uploads into it that still go on follow,
/// also those that were in no shared folder until now, and one that finished after `item` was read
/// gets an entry of its own.
/// The item's own upload takes the new folder and `to`, so its key goes there once more when it is
/// done: an upload that starts over makes a new row. A shared folder that moved along keeps what
/// waits for it.
fn take_along(
    store: &mut Store,
    item: &ShownItem,
    to: Option<(&str, &[String])>,
    destination: Destination<'_>,
    now_ms: i64,
) -> Result<(), UploadServiceError> {
    let mut waiting = Vec::new();
    for transfer in store.transfers(Some(PUBLISH_KIND)).map_err(state)? {
        if let Ok(pending) = serde_json::from_slice::<PendingKey>(&transfer.payload) {
            waiting.push((transfer, pending));
        }
    }
    let mut taken: HashSet<String> = item.below.keys().cloned().chain([item.id.clone()]).collect();
    // What was added a moment ago is not in the store before the next sync: its entry says where
    // it is, also once its key was sent.
    loop {
        let before = taken.len();
        for (transfer, pending) in &waiting {
            if taken.contains(&pending.parent_id)
                && !taken.contains(&pending.item_id)
                && (is_waiting(transfer) || store.get_node(&pending.item_id).map_err(state)?.is_none())
            {
                taken.insert(pending.item_id.clone());
                taken.extend(pending.shown.iter().cloned());
            }
        }
        if taken.len() == before {
            break;
        }
    }
    let stays = |shared_folder_id: &str| !matches!(destination, Destination::Trash) && taken.contains(shared_folder_id);
    let mut given = HashSet::new();
    for (transfer, mut pending) in waiting.into_iter().filter(|(transfer, _)| is_waiting(transfer)) {
        let is_item = pending.item_id == item.id;
        if is_item || taken.contains(&pending.item_id) || taken.contains(&pending.parent_id) {
            if !is_item && stays(&pending.shared_folder_id) {
                continue;
            }
            store.cancel_transfer(transfer.id, now_ms).map_err(state)?;
            if let Some((to, above)) = to.filter(|_| !is_item) {
                pending.shared_folder_id = to.to_ascii_lowercase();
                move_way(&mut pending.way, &item.id, above);
                pending.waits = 0;
                enqueue(store, &pending, now_ms)?;
                given.insert(pending.item_id);
            }
            continue;
        }
        // It was in a folder that moved here earlier and whose keys still wait, or on the way of
        // what stays.
        let before = pending.shown.len() + pending.way.len();
        pending.shown.retain(|id| !taken.contains(id));
        pending.way.retain(|id| !taken.contains(id));
        if pending.shown.len() + pending.way.len() != before {
            let payload = serde_json::to_vec(&pending).map_err(state)?;
            store
                .update_transfer_payload(transfer.id, &payload, now_ms)
                .map_err(state)?;
        }
    }
    for transfer in store.transfers(Some(UPLOAD_KIND)).map_err(state)? {
        let finished = transfer.state == TransferState::Succeeded;
        if transfer.state == TransferState::Cancelled || (finished && to.is_none()) {
            continue;
        }
        let Ok(mut record) = decode_record(&transfer.payload) else {
            continue;
        };
        let is_item = record.file_id == item.id;
        let is_in = is_item
            || record
                .parent_id
                .as_ref()
                .is_some_and(|parent| taken.contains(&parent.to_ascii_lowercase()));
        // The way up of a new file in the item, from its folder.
        let new_way = |store: &Store| {
            let (_, above) = to.filter(|_| is_in && !is_item && record.replacement.is_none())?;
            let parent = record.parent_id.as_ref()?.to_ascii_lowercase();
            let mut way = way_up(store, &item.id, &parent).ok().flatten()?;
            way.push(item.id.clone());
            way.extend_from_slice(above);
            Some((parent, way))
        };
        if finished {
            // What `item` lists goes with the item's own entry.
            let file_id = record.file_id.to_ascii_lowercase();
            if !item.below.contains_key(&file_id)
                && !given.contains(&file_id)
                && let Some((to, _)) = to
                && let Some((parent, way)) = new_way(store)
                && store
                    .get_node(&file_id)
                    .map_err(state)?
                    .is_none_or(|node| node.parent_id.as_ref() == Some(&parent))
            {
                enqueue(store, &PendingKey::new(&file_id, &parent, to, way, false), now_ms)?;
            }
            continue;
        }
        // A new version goes to its file, wherever that is.
        if let Destination::Folder(parent_id) = destination
            && is_item
            && record.replacement.is_none()
        {
            record.set_place(SharedPlace {
                parent_id: parent_id.map(str::to_owned),
                shared_folder_id: to.map(|(shared, _)| shared.to_owned()),
                shared_way: to.map(|(_, above)| above.to_vec()).unwrap_or_default(),
            });
            store_record(store, transfer.id, &record, now_ms)?;
            continue;
        }
        let Some(shared) = record.shared_folder_id.as_ref().map(|id| id.to_ascii_lowercase()) else {
            if let Some((to, _)) = to
                && let Some((_, way)) = new_way(store)
            {
                record.shared_folder_id = Some(to.to_owned());
                record.shared_way = way;
                store_record(store, transfer.id, &record, now_ms)?;
            }
            continue;
        };
        if is_in && !is_item && stays(&shared) {
            continue;
        }
        if !is_in {
            let before = record.shared_way.len();
            record.shared_way.retain(|id| !taken.contains(id));
            if record.shared_way.len() == before {
                continue;
            }
        } else if let Some((to, above)) = to.filter(|_| !is_item) {
            record.shared_folder_id = Some(to.to_owned());
            move_way(&mut record.shared_way, &item.id, above);
        } else {
            record.shared_folder_id = None;
            record.shared_way.clear();
        }
        store_record(store, transfer.id, &record, now_ms)?;
    }
    Ok(())
}

/// Writes the record of an upload, also of a failed one: that can still be tried again.
fn store_record(store: &mut Store, id: i64, record: &UploadRecord, now_ms: i64) -> Result<(), UploadServiceError> {
    let payload = encode_record(record)?;
    if !store.update_transfer_payload(id, &payload, now_ms).map_err(state)? {
        store
            .update_final_transfer_payload(id, &payload, now_ms)
            .map_err(state)?;
    }
    Ok(())
}
