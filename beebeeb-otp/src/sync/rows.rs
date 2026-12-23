//! The vault as the rows of `beebeeb-records`, and writing down what it decided. Everything here runs inside one
//! `with_data`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use beebeeb_records::{Commit, Row, row_waiting, start_over};
use uuid::Uuid;

use crate::OtpError;
use crate::item::{Bytes, Deletion, Record, RecordBody, Stored, StoredOther, SyncData, VaultData};
use crate::merge::{Pair, drop_copies, follow_groups, join_codes, join_groups, join_twins, put_away};

/// Codes, as the person sees them change. Groups are not counted.
#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub added: u32,
    pub changed: u32,
    /// To the Trash, because the account says they are deleted.
    pub removed: u32,
}

/// The rows with these ids, or all of them: also what is deleted here and not on the account. What only this phone
/// keeps is no row.
pub(super) fn rows(data: &VaultData, ids: Option<&[Uuid]>) -> Result<Vec<Row>, OtpError> {
    let ids: Option<HashSet<Uuid>> = ids.map(|ids| ids.iter().copied().collect());
    let wanted = |id: &str| -> Result<Option<Uuid>, OtpError> {
        let id = Uuid::parse_str(id).map_err(|_| OtpError::internal("record id"))?;
        Ok(ids.as_ref().is_none_or(|ids| ids.contains(&id)).then_some(id))
    };
    let mut rows = Vec::new();
    for item in data.items.iter().filter(|item| !item.only_here) {
        if let Some(id) = wanted(&item.id)? {
            rows.push(row(id, Some(item.on_account()?), &item.sync));
        }
    }
    for group in &data.groups {
        if let Some(id) = wanted(&group.id)? {
            rows.push(row(id, Some(group.on_account()?), &group.sync));
        }
    }
    for other in data.sync.others.iter().filter(|other| other.gone_at_ms.is_none()) {
        if let Some(id) = wanted(&other.id)? {
            rows.push(row(id, Some(other.record.clone()), &other.sync));
        }
    }
    for deletion in &data.sync.deletions {
        if let Some(id) = wanted(&deletion.id)? {
            rows.push(row(id, deletion.record.clone(), &deletion.sync));
        }
    }
    Ok(rows)
}

fn row(id: Uuid, body: Option<Bytes>, sync: &Bytes) -> Row {
    Row {
        id,
        body: body.map(Bytes::into_vec),
        sync: sync.to_vec(),
    }
}

/// How many changes and deletes of this phone the account does not have yet.
pub(super) fn waiting(data: &VaultData) -> Result<u32, OtpError> {
    let count = rows(data, None)?.iter().filter(|row| row_waiting(row)).count();
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

fn waits<T: RecordBody>(stored: &Stored<T>) -> Result<bool, OtpError> {
    Ok(row_waiting(&row(Uuid::nil(), Some(stored.on_account()?), &stored.sync)))
}

/// Records that were made here and are on the account by now. Once the account is read to the end after this, every
/// phone that adds the same thing later can know of them: see `now_met`.
pub(super) fn arrived_there(data: &VaultData) -> Result<BTreeSet<String>, OtpError> {
    fn collect<T: RecordBody>(stored: &[Stored<T>], ids: &mut BTreeSet<String>) -> Result<(), OtpError> {
        for one in stored.iter().filter(|one| one.unmet && !one.sync.is_empty()) {
            if !waits(one)? {
                ids.insert(one.id.clone());
            }
        }
        Ok(())
    }

    let mut ids = BTreeSet::new();
    collect(&data.items, &mut ids)?;
    collect(&data.groups, &mut ids)?;
    Ok(ids)
}

pub(super) fn now_met(data: &mut VaultData, ids: &BTreeSet<String>) {
    for item in data.items.iter_mut().filter(|item| ids.contains(&item.id)) {
        item.unmet = false;
    }
    for group in data.groups.iter_mut().filter(|group| ids.contains(&group.id)) {
        group.unmet = false;
    }
}

/// The account is another one than this phone knew, or was filled again: everything here can have been added there by
/// another phone, so twins are looked for as on a first sync.
pub(super) fn meet_anew(data: &mut VaultData) {
    for item in &mut data.items {
        item.unmet = !item.only_here;
    }
    for group in &mut data.groups {
        group.unmet = true;
    }
}

/// What is remembered of a record whose bytes are replaced.
struct Before {
    edits: u64,
    unmet: bool,
    /// The last form that this version could read.
    shown: Bytes,
    /// The account had it in a newer form than `shown` already.
    is_newer: bool,
}

/// Writes down what a step decided, state and rows together.
pub(super) fn write(data: &mut VaultData, commit: Commit, now_ms: i64, counts: &mut Counts) -> Result<(), OtpError> {
    let Commit {
        state,
        put,
        remove,
        gone,
    } = commit;
    data.sync.state = state.map(Bytes::new);
    let out: BTreeSet<String> = remove
        .iter()
        .copied()
        .chain(gone.iter().map(|row| row.id))
        .map(|id| id.to_string())
        .collect();
    let mut put: BTreeMap<String, Row> = put.into_iter().map(|row| (row.id.to_string(), row)).collect();
    let mut before = BTreeMap::new();

    // First what is here: a row that keeps its bytes only gets its new `sync`, and one with other bytes leaves its list,
    // because it can be of another kind now.
    take_out(&mut data.items, &out, &mut put, &mut before)?;
    take_out(&mut data.groups, &out, &mut put, &mut before)?;
    data.sync.others.retain_mut(|other| {
        other.gone_at_ms.is_some()
            || (!out.contains(&other.id) && stays_as_it_is(&other.id, Some(&*other.record), &mut other.sync, &mut put))
    });
    let mut deleted_here = BTreeSet::new();
    // What came back, and the record it went into before.
    let mut back = BTreeMap::new();
    let SyncData { deletions, went, .. } = &mut data.sync;
    deletions.retain_mut(|deletion| {
        if out.contains(&deletion.id) {
            deleted_here.insert(deletion.id.clone());
            if let Some(into) = deletion.into.take() {
                went.insert(deletion.id.clone(), into);
            }
            return false;
        }
        if stays_as_it_is(&deletion.id, deletion.record.as_deref(), &mut deletion.sync, &mut put) {
            return true;
        }
        // Changed on another phone, so it is back. What went into another record goes there once more, with the change.
        if let Some(into) = deletion.into.take() {
            back.insert(deletion.id.clone(), into);
        }
        false
    });

    let mut fresh = BTreeSet::new();
    for (id, row) in put {
        if place(data, &id, row, before.get(&id), counts) {
            // A phone that had not sent its change yet brought it back after the delete.
            if let Some(into) = data.sync.went.get(&id) {
                back.entry(id.clone()).or_insert_with(|| into.clone());
            }
            fresh.insert(id);
        }
    }
    let mut joined = 0u32;
    for (id, into) in &back {
        if join_codes(data, into, id, Pair::Again)? {
            joined = joined.saturating_add(1);
        } else {
            join_groups(data, into, id, Pair::Again)?;
        }
    }
    joined = joined.saturating_add(join_twins(data, &fresh)?);
    counts.added = counts.added.saturating_sub(joined);
    drop_copies(data, &fresh);

    for mut row in gone {
        let id = row.id.to_string();
        // One that was deleted here as well has its content in the record it went into.
        if deleted_here.contains(&id) {
            continue;
        }
        let Some(body) = row.body.take() else { continue };
        let mut record = Bytes::new(body);
        let mut edits = 0;
        if let Some(before) = before.get(&id) {
            edits = before.edits;
            if before.is_newer {
                // What the person saw goes to the Trash, not the bytes that nobody can read here.
                record = before.shown.clone();
            }
        }
        if put_away(data, &id, record, edits, now_ms) {
            counts.removed = counts.removed.saturating_add(1);
        }
    }
    follow_groups(data);
    forget_went(data);
    let_go(data)
}

/// Where a record went is of no use any more once the one it went into is gone as well.
fn forget_went(data: &mut VaultData) {
    let VaultData {
        items, groups, sync, ..
    } = data;
    if sync.went.is_empty() {
        return;
    }
    let here: HashSet<&str> = items
        .iter()
        .map(|item| item.id.as_str())
        .chain(groups.iter().map(|group| group.id.as_str()))
        .collect();
    sync.went.retain(|_, into| here.contains(into.as_str()));
}

/// Leaves out the rows that are gone and those that come back with other bytes.
fn take_out<T: RecordBody>(
    list: &mut Vec<Stored<T>>,
    out: &BTreeSet<String>,
    put: &mut BTreeMap<String, Row>,
    before: &mut BTreeMap<String, Before>,
) -> Result<(), OtpError> {
    let mut kept = Vec::with_capacity(list.len());
    for mut stored in std::mem::take(list) {
        if !stored.only_here {
            let is_out = out.contains(&stored.id);
            // The bytes are only needed for a row that the step has something to say about.
            let stays = !is_out
                && (!put.contains_key(&stored.id) || {
                    let record = stored.on_account()?;
                    stays_as_it_is(&stored.id, Some(&*record), &mut stored.sync, put)
                });
            if !stays {
                let shown = stored.record()?;
                let is_newer = stored.is_newer();
                let Stored { id, edits, unmet, .. } = stored;
                before.insert(
                    id,
                    Before {
                        edits,
                        unmet,
                        shown,
                        is_newer,
                    },
                );
                continue;
            }
        }
        kept.push(stored);
    }
    *list = kept;
    Ok(())
}

/// True when the step leaves the bytes of this record alone; it then gets its new `sync` and is done. `record` is `None`
/// for one that is deleted here.
fn stays_as_it_is(id: &str, record: Option<&[u8]>, sync: &mut Bytes, put: &mut BTreeMap<String, Row>) -> bool {
    match put.get_mut(id) {
        None => return true,
        Some(row) if row.body.as_deref() != record => return false,
        Some(row) => *sync = Bytes::new(std::mem::take(&mut row.sync)),
    }
    put.remove(id);
    true
}

/// Puts a row in its list. True when it was not here before.
fn place(data: &mut VaultData, id: &str, mut row: Row, before: Option<&Before>, counts: &mut Counts) -> bool {
    let id = id.to_owned();
    let sync = Bytes::new(std::mem::take(&mut row.sync));
    let Some(record) = row.body.take().map(Bytes::new) else {
        data.sync.deletions.push(Deletion {
            id,
            sync,
            into: None,
            record: None,
        });
        return false;
    };
    match Record::read(&record) {
        Record::Item(body) => {
            match before {
                Some(_) => counts.changed = counts.changed.saturating_add(1),
                None if body.trashed_at_ms.is_none() => counts.added = counts.added.saturating_add(1),
                None => {}
            }
            let mut item = continued(Stored::from_account(id, body, record, sync), before);
            // Codes were made here with the last form we could read: a counter that was used stays used.
            if let Some(before) = before.filter(|before| before.is_newer)
                && let Record::Item(shown) = Record::read(&before.shown)
                && item.body.raise_counter(&shown)
            {
                item.count_edit();
            }
            data.items.push(item);
        }
        Record::Group(body) => {
            data.groups
                .push(continued(Stored::from_account(id, body, record, sync), before));
        }
        // What was on the list stays there as we last could read it: it still makes good codes.
        Record::Other => match before.map(|before| (Record::read(&before.shown), before.shown.clone())) {
            Some((Record::Item(body), shown)) if body.trashed_at_ms.is_none() => {
                let item = Stored::from_account(id, body, shown, sync).with_newer(record);
                data.items.push(continued(item, before));
            }
            Some((Record::Group(body), shown)) => {
                let group = Stored::from_account(id, body, shown, sync).with_newer(record);
                data.groups.push(continued(group, before));
            }
            _ => data.sync.others.push(StoredOther {
                id,
                record,
                sync,
                gone_at_ms: None,
            }),
        },
    }
    before.is_none()
}

/// The same record with other content.
fn continued<T>(mut stored: Stored<T>, before: Option<&Before>) -> Stored<T> {
    if let Some(before) = before {
        stored.edits = before.edits.saturating_add(1);
        stored.unmet = before.unmet;
    }
    stored
}

/// The account keeps a record that went into another one until it has that other one as it is here. Without this there
/// would be a moment, or with an account that takes no changes a long time, in which the other phones have neither.
fn let_go(data: &mut VaultData) -> Result<(), OtpError> {
    let VaultData {
        items, groups, sync, ..
    } = data;
    for deletion in sync.deletions.iter_mut().filter(|deletion| deletion.record.is_some()) {
        let into = deletion.into.as_deref();
        let item = items.iter().find(|item| Some(item.id.as_str()) == into);
        let group = groups.iter().find(|group| Some(group.id.as_str()) == into);
        let must_wait = match (item, group) {
            (Some(item), _) => waits(item)?,
            (None, Some(group)) => waits(group)?,
            // Deleted here since, or only a newer version of the app can read it now, so the account has it.
            (None, None) => false,
        };
        if !must_wait {
            deletion.record = None;
        }
    }
    Ok(())
}

/// Forgets the account. Everything here stays and counts as never sent, also what an unfinished delete is about: that is
/// gone here and stays there. Whether sync is on and for whom is left to the caller.
pub(super) fn forget(data: &mut VaultData) -> Result<(), OtpError> {
    data.sync.deletions.clear();
    let commit = start_over(rows(data, None)?);
    write(data, commit, 0, &mut Counts::default())?;
    meet_anew(data);
    data.sync = SyncData {
        on: data.sync.on,
        user_id: data.sync.user_id.take(),
        others: std::mem::take(&mut data.sync.others),
        ..SyncData::default()
    };
    Ok(())
}
