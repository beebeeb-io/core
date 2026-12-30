//! Adding an export to the vault. A code is known here when a code in the vault has its key and its options, whatever
//! the counter. Names do not count, because people change them, but one code here answers for one of the export only.

use std::collections::{BTreeSet, HashMap, HashSet};

use sha2::{Digest, Sha256};

use super::{ImportReport, ImportRow, ImportState, OtpImport, ParsedCode, Source};
use crate::OtpError;
use crate::edit::{add_parsed, insert_group, insert_our_group, is_free_id, still_fits};
use crate::item::{
    Bytes, GroupBody, MAX_RECORDS, OtpKind, OtpOptions, StoredItem, StoredOther, VaultData, clean_line, letter, new_id,
    tone,
};
use crate::time::now_ms;
use crate::trash::bring_back;
use crate::vault::OtpVault;

/// Stands for a key with its options, to look many codes up at once. Only in memory.
type Mark = [u8; 32];

/// One code of the export; equal ones are one.
struct Entry<'a> {
    /// Its number in the export: that of the first of the equal ones.
    index: usize,
    code: &'a ParsedCode,
    /// As they are saved: with the highest counter that the export has for this key.
    options: OtpOptions,
    mark: Mark,
}

/// The code in the vault that answers for one of the export.
struct Known {
    id: String,
    in_trash: bool,
    options: OtpOptions,
}

impl OtpImport {
    /// The overview before importing, in the order of the export.
    pub fn rows(&self, vault: &OtpVault) -> Vec<ImportRow> {
        let (entries, _) = self.entries();
        let known = vault
            .look(|data| matches(data, &entries, self.is_ours()))
            .unwrap_or_default();
        let mut known = known.into_iter();
        entries
            .into_iter()
            .filter_map(|entry| {
                let code = entry.code;
                let known = known.next().flatten();
                Some(ImportRow {
                    index: u32::try_from(entry.index).ok()?,
                    service: code.service.clone(),
                    account: code.account.clone(),
                    letter: letter(&code.service, &code.account),
                    tone: tone(&code.service, &code.account),
                    group: code.group.clone(),
                    state: match known {
                        None => ImportState::New,
                        Some(known) if known.in_trash => ImportState::InTrash,
                        // There is something to bring over: the counter.
                        Some(known) if is_ahead(&entry.options, &known.options) => ImportState::New,
                        Some(_) => ImportState::AlreadyHere,
                    },
                })
            })
            .collect()
    }

    fn is_ours(&self) -> bool {
        self.source == Source::BeebeebBackup
    }

    /// The codes without the equal ones, and for every code of the export the place of its entry in that list.
    /// Two codes with one key but other names are both kept. In our own backup file only the id makes two codes equal:
    /// the person added the second one on purpose.
    fn entries(&self) -> (Vec<Entry<'_>>, Vec<usize>) {
        let is_ours = self.is_ours();
        let mut entries: Vec<Entry<'_>> = Vec::new();
        let mut places = Vec::with_capacity(self.parsed.codes.len());
        let mut seen: HashMap<(Mark, &str, &str), usize> = HashMap::new();
        // The service has one counter for a key, under whatever names it is in the export.
        let mut highest: HashMap<Mark, OtpOptions> = HashMap::new();
        for (index, code) in self.parsed.codes.iter().enumerate() {
            let mut options = code.options;
            // Other apps write down the counter of the code they showed last; ours is that of the next one. FreeOTP+ raises its
            // counter after it shows a code, so its file already has the next one.
            if let OtpKind::Hotp { counter } = &mut options.kind
                && !is_ours
                && self.source != Source::FreeOtp
            {
                *counter = counter.saturating_add(1);
            }
            let mark = mark(&code.secret, &options);
            raise_counter(highest.entry(mark).or_insert(options), &options);
            let (first, second) = match &code.ours {
                Some(ours) => (ours.id.as_str(), ""),
                None => (code.service.as_str(), code.account.as_str()),
            };
            let place = *seen.entry((mark, first, second)).or_insert(entries.len());
            if place == entries.len() {
                entries.push(Entry {
                    index,
                    code,
                    options,
                    mark,
                });
            }
            places.push(place);
        }
        for entry in &mut entries {
            if let Some(options) = highest.get(&entry.mark) {
                raise_counter(&mut entry.options, options);
            }
        }
        (entries, places)
    }
}

impl OtpVault {
    /// Adds the picked rows, and takes those that are in the Trash out of it, all in one write or not at all.
    /// A picked counter code that is here with a lower counter gets the higher one, and counts as added.
    /// `already_here` counts what the export has and the list had before, picked or not. `NotFound` for a pick that is
    /// not in the export, `TooMany` when it does not all fit.
    pub fn import(&self, import: &OtpImport, picks: &[u32], keep_groups: bool) -> Result<ImportReport, OtpError> {
        let (entries, places) = import.entries();
        let picks = picks
            .iter()
            .map(|pick| usize::try_from(*pick).ok().and_then(|pick| places.get(pick)).copied())
            .collect::<Option<BTreeSet<usize>>>()
            .ok_or(OtpError::NotFound)?;
        self.with_data(|data| apply(data, import, &entries, &picks, keep_groups))
    }
}

fn apply(
    data: &mut VaultData,
    import: &OtpImport,
    entries: &[Entry<'_>],
    picks: &BTreeSet<usize>,
    keep_groups: bool,
) -> Result<ImportReport, OtpError> {
    let now = now_ms();
    let is_ours = import.is_ours();
    let known = matches(data, entries, is_ours);
    let mut report = ImportReport::default();
    let mut new = Vec::new();
    let mut back = Vec::new();
    let mut ahead = Vec::new();
    for (place, (entry, known)) in entries.iter().zip(&known).enumerate() {
        let is_picked = picks.contains(&place);
        match known {
            None if is_picked => new.push(entry),
            Some(known) if known.in_trash && is_picked => back.push((known.id.as_str(), entry)),
            Some(known) if is_picked && is_ahead(&entry.options, &known.options) => {
                ahead.push((known.id.as_str(), entry));
            }
            Some(known) if !known.in_trash => report.already_here += 1,
            _ => {}
        }
    }

    let groups = if keep_groups {
        let wanted: Vec<&str> = new
            .iter()
            .copied()
            .chain(
                back.iter()
                    .filter(|(id, _)| !has_group(data, id))
                    .map(|(_, entry)| *entry),
            )
            .filter_map(|entry| entry.code.group.as_deref())
            .collect();
        make_groups(data, import, &wanted, !new.is_empty(), now)?
    } else {
        HashMap::new()
    };
    let group_of = |entry: &Entry<'_>| {
        let name = entry.code.group.as_deref()?;
        groups.get(&group_key(name)).cloned()
    };

    let before = data.record_count();
    for (id, entry) in back {
        let group_id = group_of(entry).filter(|_| !has_group(data, id));
        let item = data.item_mut(id)?;
        raise_counter(&mut item.body.options, &entry.options);
        if group_id.is_some() {
            item.body.group_id = group_id;
        }
        bring_back(item, now);
        report.restored += 1;
    }
    still_fits(data, before)?;
    for (id, entry) in ahead {
        let item = data.item_mut(id)?;
        raise_counter(&mut item.body.options, &entry.options);
        item.edited(now);
        report.added += 1;
    }
    let mut added = Vec::with_capacity(new.len());
    for entry in new {
        let code = ParsedCode {
            options: entry.options,
            ..entry.code.clone()
        };
        added.push(add_parsed(data, &code, group_of(entry), now)?);
        report.added += 1;
    }
    for id in &added {
        // A code that was deleted here can come back under its old id; no backup made here since holds it.
        data.backup.holds.remove(id);
        if let Some(pending) = &mut data.backup.pending {
            pending.remove(id);
        }
    }
    if is_ours {
        if !picks.is_empty() || entries.is_empty() {
            add_others(data, &import.parsed.others)?;
        }
        let known = known.iter().flatten().map(|known| known.id.as_str());
        let made_at_ms = import.parsed.made_at_ms.map(|at| at.min(now));
        let is_changed = report.added > 0 || report.restored > 0;
        hold_restored(data, made_at_ms, &added, known, is_changed);
    }
    Ok(report)
}

/// Takes over the records of a backup file that only a newer version can read, except those that are here.
/// `TooMany` for more than an account holds.
fn add_others(data: &mut VaultData, others: &[(String, Bytes)]) -> Result<(), OtpError> {
    if others.len() > MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    let before = data.record_count();
    for (id, record) in others {
        let is_here = data.item(id).is_ok()
            || data.group(id).is_ok()
            || data
                .sync
                .others
                .iter()
                .any(|other| other.gone_at_ms.is_none() && (other.id == *id || other.record == *record));
        if is_here {
            continue;
        }
        let id = if is_free_id(data, id) { id.clone() } else { new_id() };
        data.sync.others.push(StoredOther {
            id,
            record: record.clone(),
            sync: Bytes::default(),
            gone_at_ms: None,
        });
    }
    still_fits(data, before)
}

/// The file that was restored is a backup file too, so its codes are not only here. `made_at_ms` is when it was made.
fn hold_restored<'a>(
    data: &mut VaultData,
    made_at_ms: Option<i64>,
    added: &[String],
    known: impl Iterator<Item = &'a str>,
    is_changed: bool,
) {
    // 0 is no counter of ours: it is in a file, but it changed since.
    let is_newest = made_at_ms.is_some() && data.backup.last_saved_ms <= made_at_ms;
    for id in added {
        let edits = data.item(id).map_or(0, |item| item.edits);
        data.backup.holds.insert(id.clone(), if is_newest { edits } else { 0 });
    }
    for id in known {
        data.backup.holds.entry(id.to_owned()).or_insert(0);
    }
    if is_changed {
        data.backup.last_saved_ms = data.backup.last_saved_ms.max(made_at_ms);
    }
}

/// The groups of the vault by `group_key`, after making the missing ones that are wanted, in the order of the export.
/// From our own backup file its empty groups come along as well when `with_empty`.
fn make_groups(
    data: &mut VaultData,
    import: &OtpImport,
    wanted: &[&str],
    with_empty: bool,
    now_ms: i64,
) -> Result<HashMap<String, String>, OtpError> {
    let mut groups: HashMap<String, String> = HashMap::new();
    for group in data.listed_groups() {
        groups
            .entry(group_key(&group.body.name))
            .or_insert_with(|| group.id.clone());
    }
    let wanted_keys: HashSet<String> = wanted.iter().map(|name| group_key(name)).collect();
    let used_keys: HashSet<String> = import
        .parsed
        .codes
        .iter()
        .filter_map(|code| code.group.as_deref())
        .map(group_key)
        .collect();
    let mut ours: HashMap<String, &(String, GroupBody)> = HashMap::new();
    for group in &import.parsed.our_groups {
        ours.entry(group_key(&group.1.name)).or_insert(group);
    }
    let with_empty = with_empty && import.is_ours();
    let in_order = import.parsed.group_order.iter().map(String::as_str).filter(|name| {
        let key = group_key(name);
        wanted_keys.contains(&key) || (with_empty && !used_keys.contains(&key))
    });
    for name in in_order.chain(wanted.iter().copied()) {
        let key = group_key(name);
        if !key.is_empty() && !groups.contains_key(&key) {
            let id = match ours.get(&key) {
                Some((id, body)) => insert_our_group(data, id, body, now_ms)?,
                None => insert_group(data, name, now_ms)?,
            };
            groups.insert(key, id);
        }
    }
    Ok(groups)
}

/// Capitals do not count, as in `VaultData::group_named`.
fn group_key(name: &str) -> String {
    clean_line(name).to_lowercase()
}

/// Whether a code is in a group that is really there.
fn has_group(data: &VaultData, id: &str) -> bool {
    data.item(id)
        .ok()
        .and_then(|item| item.body.group_id.as_deref())
        .is_some_and(|group_id| data.group(group_id).is_ok())
}

/// Whether an entry and a code of the vault belong together, asked of two that have the same key and options.
type Fits = fn(&Entry<'_>, &StoredItem) -> bool;

/// In our own backup file a code has an id. One thrown away and added again has another id on the list.
const OUR_FITS: &[Fits] = &[
    |entry, item| !item.in_trash() && has_id(entry, item),
    |entry, item| !item.in_trash() && has_names(entry, item),
    has_id,
    has_names,
    |_, _| true,
];
const OTHER_FITS: &[Fits] = &[
    |entry, item| !item.in_trash() && has_names(entry, item),
    |_, item| !item.in_trash(),
    has_names,
    |_, _| true,
];

fn has_id(entry: &Entry<'_>, item: &StoredItem) -> bool {
    entry.code.ours.as_ref().is_some_and(|ours| ours.id == item.id)
}

fn has_names(entry: &Entry<'_>, item: &StoredItem) -> bool {
    entry.code.service == item.body.service && entry.code.account == item.body.account
}

/// For every entry the code of the vault that it is, if any. A code of the vault answers for one entry only, so all
/// entries get the best fit first. Between equal fits one on the list goes before one in the Trash, and there the last
/// thrown away goes first.
fn matches(data: &VaultData, entries: &[Entry<'_>], is_ours: bool) -> Vec<Option<Known>> {
    let mut free: HashMap<Mark, Vec<&StoredItem>> = HashMap::with_capacity(data.items.len());
    for item in data.listed().into_iter().chain(data.trashed()) {
        free.entry(mark(item.body.secret.bytes(), &item.body.options))
            .or_default()
            .push(item);
    }
    let mut found: Vec<Option<Known>> = entries.iter().map(|_| None).collect();
    let passes = if is_ours { OUR_FITS } else { OTHER_FITS };
    for fits in passes {
        for (entry, found) in entries.iter().zip(&mut found).filter(|(_, found)| found.is_none()) {
            let Some(free) = free.get_mut(&entry.mark) else {
                continue;
            };
            if let Some(place) = free.iter().position(|item| fits(entry, item)) {
                let item = free.remove(place);
                *found = Some(Known {
                    id: item.id.clone(),
                    in_trash: item.in_trash(),
                    options: item.body.options,
                });
            }
        }
    }
    found
}

/// Equal for exactly the codes that `ItemBody::same_code` calls the same.
fn mark(secret: &[u8], options: &OtpOptions) -> Mark {
    let (kind, period_secs) = match options.kind {
        OtpKind::Totp { period_secs } => (0u8, period_secs),
        OtpKind::Hotp { .. } => (1, 0),
    };
    Sha256::new()
        .chain_update(options.algorithm.link_name())
        .chain_update([0, kind, options.digits])
        .chain_update(period_secs.to_be_bytes())
        .chain_update(secret)
        .finalize()
        .into()
}

/// Whether the export has a higher counter than the code here: codes that this one still gives were used already.
fn is_ahead(options: &OtpOptions, known: &OtpOptions) -> bool {
    matches!(
        (options.kind, known.kind),
        (OtpKind::Hotp { counter }, OtpKind::Hotp { counter: known }) if counter > known
    )
}

/// A counter only ever goes up.
fn raise_counter(options: &mut OtpOptions, other: &OtpOptions) {
    if let (OtpKind::Hotp { counter }, OtpKind::Hotp { counter: other }) = (&mut options.kind, other.kind) {
        *counter = other.max(*counter);
    }
}
