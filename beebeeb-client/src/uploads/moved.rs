//! What a move or the Trash means for the keys that wait ([`super::publish`]).
//!
//! A key waits for the shared folder the person put the item in. Once they take the item out, or a
//! folder it is in, that is over, whatever the server still says about the item: the key goes to
//! the shared folder it is in now, or to nobody. What is below the item is what this device showed
//! when the person moved it, read before the first request of the move.

use std::collections::{HashMap, HashSet};

use beebeeb_store::Transfer;

use super::publish::{PUBLISH_KIND, PendingKey, enqueue};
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

    /// After the item moved to `parent_id`: its key, and those of what was shown in it, go to the
    /// members of the shared folder the person was shown there, `way` up from it, and to no other
    /// any more.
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
            false,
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
            let _ = take_along(&mut store, item, None, true, chrono::Utc::now().timestamp_millis());
        }
    }
}

/// Gives every waiting key of what is in `item` to the shared folder `to` with the way up to it, or
/// to nobody, except the item's own: that one ends here. Uploads into it that still go on follow. A shared folder that
/// moved along keeps what waits for it.
fn take_along(
    store: &mut Store,
    item: &ShownItem,
    to: Option<(&str, &[String])>,
    trashed: bool,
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
    let stays = |shared_folder_id: &str| !trashed && taken.contains(shared_folder_id);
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
        if matches!(transfer.state, TransferState::Succeeded | TransferState::Cancelled) {
            continue;
        }
        let Ok(mut record) = decode_record(&transfer.payload) else {
            continue;
        };
        let (Some(shared), Some(parent)) = (&record.shared_folder_id, &record.parent_id) else {
            continue;
        };
        let is_item = record.file_id == item.id;
        let is_in = is_item || taken.contains(&parent.to_ascii_lowercase());
        if is_in && !is_item && stays(&shared.to_ascii_lowercase()) {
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
        let payload = encode_record(&record)?;
        // A failed upload can still be tried again.
        if !store
            .update_transfer_payload(transfer.id, &payload, now_ms)
            .map_err(state)?
        {
            store
                .update_final_transfer_payload(transfer.id, &payload, now_ms)
                .map_err(state)?;
        }
    }
    Ok(())
}
