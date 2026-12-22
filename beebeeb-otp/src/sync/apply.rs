//! What a sync does to the vault. Everything here runs while the vault is locked: no request, no sealing.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Value, json};

use crate::item::{Deletion, GroupBody, ItemBody, Stored, StoredOther, SyncData, VaultData};
use crate::merge::{Arrived, Body, arrive, deleted_there, in_question, is_kept_copy, put_away, send_as_new, take_in};

/// A record of the account, opened. Its id is written the way ours are.
pub(super) struct Arrival {
    pub id: String,
    pub revision: u64,
    pub what: What,
}

pub(super) enum What {
    Deleted,
    Item(Box<Arrived<ItemBody>>),
    Group(Box<Arrived<GroupBody>>),
    /// Of a newer version of the app.
    Unknown {
        s: u64,
    },
    /// It does not open, or holds nothing of ours.
    Bad,
}

/// One entry of a batch as it was sent.
pub(super) struct Sent {
    pub id: String,
    pub base_revision: u64,
    pub what: SentWhat,
}

pub(super) enum SentWhat {
    Delete,
    /// `row_s`: the edit counter of the record at that moment; `s`: the one it was sealed with.
    Item {
        row_s: u64,
        s: u64,
        body: Box<ItemBody>,
    },
    Group {
        row_s: u64,
        s: u64,
        body: Box<GroupBody>,
    },
}

#[derive(Default, Clone, Copy)]
pub(super) struct Counts {
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    pub sent: u32,
}

/// The last page of a read.
pub(super) struct End {
    pub next_since: u64,
    pub revision: u64,
    pub wiped_at: Option<String>,
}

/// Takes in what the account holds. `is_now`: it holds this at this moment, whatever revision is known here.
pub(super) fn apply(
    data: &mut VaultData,
    arrivals: Vec<Arrival>,
    is_now: bool,
    now_ms: i64,
    fresh: &mut BTreeSet<String>,
    counts: &mut Counts,
) {
    let items = places(&data.items);
    let groups = places(&data.groups);
    let mut gone = BTreeSet::new();
    let mut gone_groups = BTreeSet::new();

    for Arrival { id, revision, what } in arrivals {
        let item = items.get(&id).and_then(|at| data.items.get_mut(*at));
        let group = groups.get(&id).and_then(|at| data.groups.get_mut(*at));
        if !matches!(what, What::Bad | What::Unknown { .. }) {
            data.sync.others.retain(|other| other.id != id);
        }
        match what {
            What::Bad => {}
            What::Deleted => {
                data.sync.deletions.retain(|deletion| deletion.id != id);
                if item.is_some_and(|row| deleted_there(row, revision, is_now)) {
                    gone.insert(id);
                } else if group.is_some_and(|row| deleted_there(row, revision, is_now)) {
                    gone_groups.insert(id);
                }
            }
            What::Unknown { s } => {
                // Changed by a newer version of the app: a delete of what was there before does not go over it.
                data.sync.deletions.retain(|deletion| deletion.id != id);
                match data.sync.others.iter_mut().find(|other| other.id == id) {
                    Some(other) => {
                        other.revision = revision;
                        other.s = s;
                    }
                    None => data.sync.others.push(StoredOther { id, revision, s }),
                }
            }
            What::Item(arrived) => match (item, group) {
                (Some(row), _) => {
                    if take_in(row, *arrived, revision, is_now) {
                        counts.changed = counts.changed.saturating_add(1);
                    }
                }
                (None, None) if comes_in(&mut data.sync.deletions, &id, &arrived, revision, is_now) => {
                    data.items.push(arrive(id.clone(), *arrived, revision));
                    counts.added = counts.added.saturating_add(1);
                    fresh.insert(id);
                }
                _ => {}
            },
            What::Group(arrived) => match (item, group) {
                (None, Some(row)) => {
                    take_in(row, *arrived, revision, is_now);
                }
                (None, None) if comes_in(&mut data.sync.deletions, &id, &arrived, revision, is_now) => {
                    data.groups.push(arrive(id.clone(), *arrived, revision));
                    fresh.insert(id);
                }
                _ => {}
            },
        }
    }
    // Now that everything of the page is here: a code that became one with another is not put in the Trash.
    counts.removed = counts.removed.saturating_add(put_away(data, &gone, now_ms));
    data.groups.retain(|group| !gone_groups.contains(&group.id));
}

/// Where each record stands. New ones are only added at the end meanwhile, and none is removed.
fn places<T>(rows: &[Stored<T>]) -> HashMap<String, usize> {
    rows.iter().enumerate().map(|(at, row)| (row.id.clone(), at)).collect()
}

/// Whether a record that is not here comes in. Not when it was deleted here and nobody changed it since: then that
/// delete still has to be sent. A change of another phone wins from the delete.
fn comes_in<T>(deletions: &mut Vec<Deletion>, id: &str, arrived: &Arrived<T>, revision: u64, is_now: bool) -> bool {
    let Some(at) = deletions.iter().position(|deletion| deletion.id == id) else {
        return true;
    };
    let deletion = &mut deletions[at];
    if deletion.revision == revision || (!is_now && deletion.revision > revision) {
        return false;
    }
    if arrived.mine && arrived.s <= deletion.s {
        // Our own edit from before the delete, of which the answer got lost.
        deletion.revision = revision;
        return false;
    }
    deletions.remove(at);
    true
}

/// After everything was read: what about the records the account no longer has? Gives how many codes went, and
/// whether the person has to be asked first.
pub(super) fn settle(data: &mut VaultData, seen: &BTreeSet<String>, end: &End, now_ms: i64) -> (u32, bool) {
    data.sync.others.retain(|other| seen.contains(&other.id));
    data.sync.deletions.retain(|deletion| seen.contains(&deletion.id));

    let was_emptied = end.wiped_at.is_some() && end.wiped_at != data.sync.wiped_at;
    let was_there = data.items.iter().any(|item| item.revision > 0 || in_question(item));
    if was_emptied && seen.is_empty() && was_there {
        // Nothing goes and nothing is sent before the person said so. `base` stays: it says the account had it.
        for item in &mut data.items {
            item.revision = 0;
        }
        for group in &mut data.groups {
            group.revision = 0;
        }
        return (0, true);
    }

    // The counter of the account only goes up. When it is lower than what this phone saw, the server lost a part of
    // its past; what is missing was not deleted then.
    let went_back = data.sync.next_since > end.revision;
    let is_lost = |revision: u64| was_emptied || went_back || revision > end.revision;
    let gone: BTreeSet<String> = missing(&mut data.items, seen, is_lost);
    let gone_groups: BTreeSet<String> = missing(&mut data.groups, seen, is_lost);
    data.groups.retain(|group| !gone_groups.contains(&group.id));
    (put_away(data, &gone, now_ms), false)
}

/// The records that were deleted on the account. Those with a change of their own, or that got lost there, are set
/// to be sent as new.
fn missing<T>(rows: &mut [Stored<T>], seen: &BTreeSet<String>, is_lost: impl Fn(u64) -> bool) -> BTreeSet<String> {
    let mut gone = BTreeSet::new();
    for row in rows.iter_mut().filter(|row| !seen.contains(&row.id)) {
        if in_question(row) || (row.revision > 0 && (row.dirty || is_lost(row.revision))) {
            send_as_new(row);
        } else if row.revision > 0 {
            gone.insert(row.id.clone());
        }
    }
    gone
}

/// The account took an entry.
pub(super) fn confirm(data: &mut VaultData, sent: Sent, revision: u64) {
    fn taken<T: Body>(row: &mut Stored<T>, row_s: u64, s: u64, body: T, revision: u64) {
        row.revision = revision;
        row.seen_s = row.seen_s.max(s);
        row.base = Some(body);
        // Changed while it was on its way: that change still has to go.
        if row.s == row_s {
            row.dirty = false;
        }
    }

    let Sent { id, what, .. } = sent;
    let s = match what {
        SentWhat::Delete => {
            data.sync.deletions.retain(|deletion| deletion.id != id);
            return;
        }
        SentWhat::Item { row_s, s, body } => {
            if let Ok(row) = data.item_mut(&id) {
                return taken(row, row_s, s, *body, revision);
            }
            s
        }
        SentWhat::Group { row_s, s, body } => {
            if let Ok(row) = data.group_mut(&id) {
                return taken(row, row_s, s, *body, revision);
            }
            s
        }
    };
    // Deleted here while it was on its way.
    data.sync.deletions.retain(|deletion| deletion.id != id);
    data.sync.deletions.push(Deletion { id, revision, s });
}

/// What the account does not have yet: changes, new records and deletes.
pub(super) fn waiting(data: &VaultData) -> u32 {
    let items = data.items.iter().filter(|row| row.dirty).count();
    let groups = data.groups.iter().filter(|row| row.dirty).count();
    let all = items.saturating_add(groups).saturating_add(data.sync.deletions.len());
    u32::try_from(all).unwrap_or(u32::MAX)
}

/// Forgets what this phone knows of the account. Every code stays and counts as new; copies in the Trash of what
/// was deleted elsewhere stay on this phone.
pub(super) fn forget_account(data: &mut VaultData) {
    fn forget<T>(rows: &mut [Stored<T>]) {
        for row in rows.iter_mut().filter(|row| !is_kept_copy(row)) {
            send_as_new(row);
            row.seen_s = 0;
        }
    }

    forget(&mut data.items);
    forget(&mut data.groups);
    data.sync = SyncData {
        on: data.sync.on,
        user_id: data.sync.user_id.take(),
        ..SyncData::default()
    };
    data.extra.0.remove(Notes::NAME);
}

/// Two things a run remembers for the next one, in a field of the vault file of their own.
pub(super) struct Notes {
    /// `Sealer::key_check` of the key the account was last read with.
    pub key: Option<String>,
    /// `READS` of the version that last read everything.
    pub reads: u64,
}

impl Notes {
    const NAME: &'static str = "sync_notes";

    pub fn of(data: &VaultData) -> Self {
        let notes = data.extra.0.get(Self::NAME);
        let field = |name: &str| notes.and_then(|notes| notes.get(name));
        Self {
            key: field("key").and_then(Value::as_str).map(str::to_owned),
            reads: field("reads").and_then(Value::as_u64).unwrap_or(0),
        }
    }

    pub fn write(&self, data: &mut VaultData) {
        data.extra
            .0
            .insert(Self::NAME.to_owned(), json!({ "key": self.key, "reads": self.reads }));
    }
}
