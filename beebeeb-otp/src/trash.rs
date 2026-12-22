//! The Trash: 30 days, then a code is gone for good.

use std::collections::BTreeSet;

use crate::OtpError;
use crate::edit::{change_items, leave_deletion};
use crate::item::{StoredItem, VaultData, new_id, trash_days_left};
use crate::time::now_ms;
use crate::vault::OtpVault;

impl OtpVault {
    /// Codes that are gone or in the Trash already are left out.
    pub fn move_to_trash(&self, ids: &[String]) -> Result<(), OtpError> {
        self.with_data(|data| {
            let now = now_ms();
            change_items(
                data,
                ids,
                |_| true,
                |item| {
                    if !item.in_trash() {
                        item.body.trashed_at_ms = Some(now);
                        item.edited(now);
                    }
                },
            )
        })
    }

    /// Back to the place they had. A copy that only this phone kept gets a new id.
    pub fn restore(&self, ids: &[String]) -> Result<(), OtpError> {
        self.with_data(|data| {
            let now = now_ms();
            change_items(
                data,
                ids,
                |_| true,
                |item| {
                    if item.in_trash() {
                        bring_back(item, now);
                    }
                },
            )
        })
    }

    /// Only what is in the Trash: `NotFound` when none of them is.
    pub fn delete_forever(&self, ids: &[String]) -> Result<(), OtpError> {
        let ids: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        self.with_data(|data| {
            let removed = remove_from_trash(data, |item| ids.contains(item.id.as_str()));
            if removed == 0 && !ids.is_empty() {
                return Err(OtpError::NotFound);
            }
            Ok(())
        })
    }

    pub fn empty_trash(&self) -> Result<(), OtpError> {
        self.with_data(|data| {
            remove_from_trash(data, |_| true);
            Ok(())
        })
    }

    /// Removes what is in the Trash for longer than 30 days and says how many. Call it when the app opens.
    pub fn clean_trash(&self) -> Result<u32, OtpError> {
        self.with_data(|data| {
            let now = now_ms();
            Ok(remove_from_trash(data, |item| {
                item.body
                    .trashed_at_ms
                    .is_some_and(|trashed_at| trash_days_left(trashed_at, now) == 0)
            }))
        })
    }

    /// Everything on this phone, nothing on the account: sync is off after it and no deletion is left to send.
    pub fn erase_all(&self) -> Result<(), OtpError> {
        self.with_data(|data| {
            *data = VaultData {
                version: data.version,
                ..VaultData::new(std::mem::take(&mut data.device_id))
            };
            Ok(())
        })
    }
}

/// Whether this is a copy in the Trash of a code that the account says is deleted. It stays on this phone and is never
/// sent. Sync makes one by setting `trashed_at_ms`, `revision` 0 and `dirty` false; no other code is like that, because
/// a code that was never sent is always `dirty`.
pub(crate) fn is_only_here(item: &StoredItem) -> bool {
    item.in_trash() && !item.was_sent() && !item.dirty
}

/// Takes a code out of the Trash; counts as one edit. A copy that only this phone kept becomes a new record, as its old
/// id is a deleted one on the account.
pub(crate) fn bring_back(item: &mut StoredItem, now_ms: i64) {
    if is_only_here(item) {
        *item = StoredItem::new(new_id(), item.body.clone());
    }
    item.body.trashed_at_ms = None;
    item.edited(now_ms);
}

fn remove_from_trash(data: &mut VaultData, is_chosen: impl Fn(&StoredItem) -> bool) -> u32 {
    let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut data.items)
        .into_iter()
        .partition(|item| item.in_trash() && is_chosen(item));
    data.items = kept;
    for item in &gone {
        leave_deletion(data, item);
    }
    u32::try_from(gone.len()).unwrap_or(u32::MAX)
}
