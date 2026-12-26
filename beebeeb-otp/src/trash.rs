//! The Trash: 30 days, then a code is gone for good.

use std::collections::BTreeSet;

use crate::OtpError;
use crate::edit::{change_items, leave_deletion, still_fits};
use crate::item::{StoredItem, VaultData, trash_days_left};
use crate::time::now_ms;
use crate::vault::OtpVault;

impl OtpVault {
    /// Codes that are gone or in the Trash already are left out. `NewerVersion`, and nothing moves, when a newer version
    /// changed one of them.
    pub fn move_to_trash(&self, ids: &[String]) -> Result<(), OtpError> {
        self.with_data(|data| {
            let is_newer = |item: &StoredItem| item.is_newer() && !item.in_trash() && ids.contains(&item.id);
            if data.items.iter().any(is_newer) {
                return Err(OtpError::NewerVersion);
            }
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

    /// Back to the place they had. A copy that only this phone kept is sent as a new code. `TooMany` when it does not fit.
    pub fn restore(&self, ids: &[String]) -> Result<(), OtpError> {
        self.with_data(|data| {
            let now = now_ms();
            let before = data.record_count();
            change_items(
                data,
                ids,
                |_| true,
                |item| {
                    if item.in_trash() {
                        bring_back(item, now);
                    }
                },
            )?;
            still_fits(data, before)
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
            let is_over = |since: Option<i64>| since.is_some_and(|since| trash_days_left(since, now) == 0);
            data.sync.others.retain(|other| !is_over(other.gone_at_ms));
            Ok(remove_from_trash(data, |item| is_over(item.body.trashed_at_ms)))
        })
    }

    /// Everything on this phone, nothing on the account: sync is off after it, no deletion is left to send and nothing
    /// is known of the account any more. The codes from Pass and the unreadable vault files that were kept go too.
    pub fn erase_all(&self) -> Result<(), OtpError> {
        self.take_pass_turn();
        self.with_data(|data| {
            *data = VaultData {
                version: data.version,
                ..VaultData::default()
            };
            Ok(())
        })?;
        self.remove_kept();
        Ok(())
    }
}

/// Takes a code out of the Trash; counts as one edit. A copy that only this phone kept becomes a record like any other,
/// under the new id it was given when it was put there.
pub(crate) fn bring_back(item: &mut StoredItem, now_ms: i64) {
    if item.only_here {
        item.only_here = false;
        item.unmet = true;
    }
    item.body.trashed_at_ms = None;
    item.edited(now_ms);
}

fn remove_from_trash(data: &mut VaultData, is_chosen: impl Fn(&StoredItem) -> bool) -> u32 {
    let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut data.items)
        .into_iter()
        .partition(|item| item.in_trash() && is_chosen(item));
    data.items = kept;
    let count = u32::try_from(gone.len()).unwrap_or(u32::MAX);
    for item in gone {
        leave_deletion(data, item.id, item.sync);
    }
    count
}
