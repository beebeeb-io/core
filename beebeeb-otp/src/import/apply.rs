//! Adding an export to the vault. A code is known here when a code in the vault has its key and its options; names do
//! not count, because people change them, and neither does the counter.

use std::collections::{BTreeSet, HashMap, HashSet};

use sha2::{Digest, Sha256};

use super::{ImportReport, ImportRow, ImportState, OtpImport, ParsedCode, Source};
use crate::OtpError;
use crate::edit::{add_parsed, insert_group, still_fits};
use crate::item::{OtpKind, OtpOptions, VaultData, clean_line, letter, tone};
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
    /// As they are saved: with the highest counter of the equal ones.
    options: OtpOptions,
    mark: Mark,
}

/// A code in the vault.
struct Known {
    id: String,
    in_trash: bool,
}

impl OtpImport {
    /// The overview before importing, in the order of the export.
    pub fn rows(&self, vault: &OtpVault) -> Vec<ImportRow> {
        let known = vault.look(known_codes).unwrap_or_default();
        self.entries()
            .0
            .into_iter()
            .filter_map(|Entry { index, code, mark, .. }| {
                Some(ImportRow {
                    index: u32::try_from(index).ok()?,
                    service: code.service.clone(),
                    account: code.account.clone(),
                    letter: letter(&code.service, &code.account),
                    tone: tone(&code.service, &code.account),
                    group: code.group.clone(),
                    state: match known.get(&mark) {
                        None => ImportState::New,
                        Some(known) if known.in_trash => ImportState::InTrash,
                        Some(_) => ImportState::AlreadyHere,
                    },
                })
            })
            .collect()
    }

    /// The codes without the equal ones, and for every code of the export the place of its entry in that list.
    /// In our own backup file two codes with one key but other names are both kept: the person added the second one
    /// on purpose.
    fn entries(&self) -> (Vec<Entry<'_>>, Vec<usize>) {
        let is_ours = self.source == Source::BeebeebBackup;
        let mut entries: Vec<Entry<'_>> = Vec::new();
        let mut places = Vec::with_capacity(self.parsed.codes.len());
        let mut seen: HashMap<(Mark, Option<(&str, &str)>), usize> = HashMap::new();
        for (index, code) in self.parsed.codes.iter().enumerate() {
            let mut options = code.options;
            if let OtpKind::Hotp { counter } = &mut options.kind
                && !is_ours
            {
                // Other apps write down the counter of the code they showed last; ours is that of the next one.
                *counter = counter.saturating_add(1);
            }
            let mark = mark(&code.secret, &options);
            let names = is_ours.then_some((code.service.as_str(), code.account.as_str()));
            let place = *seen.entry((mark, names)).or_insert(entries.len());
            match entries.get_mut(place) {
                Some(first) => raise_counter(&mut first.options, &options),
                None => entries.push(Entry {
                    index,
                    code,
                    options,
                    mark,
                }),
            }
            places.push(place);
        }
        (entries, places)
    }
}

impl OtpVault {
    /// Adds the picked rows, and takes those that are in the Trash out of it, all in one write or not at all.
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
    let known = known_codes(data);
    let mut report = ImportReport::default();
    let mut new = Vec::new();
    let mut back = Vec::new();
    for (place, entry) in entries.iter().enumerate() {
        match known.get(&entry.mark) {
            Some(known) if !known.in_trash => report.already_here += 1,
            Some(known) if picks.contains(&place) => back.push((known.id.as_str(), entry)),
            None if picks.contains(&place) => new.push(entry),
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
        if !item.in_trash() {
            // Two rows of our own backup file can mean the same code.
            continue;
        }
        raise_counter(&mut item.body.options, &entry.options);
        if group_id.is_some() {
            item.body.group_id = group_id;
        }
        bring_back(item, now);
        report.restored += 1;
    }
    still_fits(data, before)?;
    for entry in new {
        let code = ParsedCode {
            options: entry.options,
            ..entry.code.clone()
        };
        let id = add_parsed(data, &code, group_of(entry), now)?;
        // A code that was deleted here can come back under its old id; no backup made since holds it.
        data.backup.holds.remove(&id);
        if let Some(pending) = &mut data.backup.pending {
            pending.remove(&id);
        }
        report.added += 1;
    }
    Ok(report)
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
    let with_empty = with_empty && import.source == Source::BeebeebBackup;
    let in_order = import.parsed.group_order.iter().map(String::as_str).filter(|name| {
        let key = group_key(name);
        wanted_keys.contains(&key) || (with_empty && !used_keys.contains(&key))
    });
    for name in in_order.chain(wanted.iter().copied()) {
        let key = group_key(name);
        if !key.is_empty() && !groups.contains_key(&key) {
            let id = insert_group(data, name, now_ms)?;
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

/// The codes of the vault. One on the list goes before one in the Trash, and there the last thrown away goes first.
fn known_codes(data: &VaultData) -> HashMap<Mark, Known> {
    let mut known = HashMap::with_capacity(data.items.len());
    for item in data.listed().into_iter().chain(data.trashed()) {
        known
            .entry(mark(item.body.secret.bytes(), &item.body.options))
            .or_insert_with(|| Known {
                id: item.id.clone(),
                in_trash: item.in_trash(),
            });
    }
    known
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

/// A counter only ever goes up.
fn raise_counter(options: &mut OtpOptions, other: &OtpOptions) {
    if let (OtpKind::Hotp { counter }, OtpKind::Hotp { counter: other }) = (&mut options.kind, other.kind) {
        *counter = other.max(*counter);
    }
}
