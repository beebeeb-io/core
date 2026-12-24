//! Several key entries: which one wins, and how the others are folded into it without losing a value.

use uuid::Uuid;
use zeroize::Zeroizing;

use super::item::{ACCOUNT_MARK, Field, KEY_FIELDS, KeyEntry};
use super::{FIELD_CREATED, FIELD_EMAIL, FIELD_WORDS, FixedIds, KEY_ENTRY_TITLE};
use crate::recovery::normalize_phrase;

/// An opened item and where it is. Pass only items of vaults the person owns, never a received one.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    pub vault: Uuid,
    pub id: Uuid,
    pub entry: &'a KeyEntry,
}

/// Pass's order (has words, has account fields, newest), then the lowest vault and item id, so every
/// client picks the same one whatever order it read them in.
fn order(a: &Candidate<'_>, b: &Candidate<'_>) -> std::cmp::Ordering {
    let rank = |c: &Candidate<'_>| (c.entry.has_words(), c.entry.has_account(), c.entry.created_ms());
    rank(b).cmp(&rank(a)).then((a.vault, a.id).cmp(&(b.vault, b.id)))
}

/// The index of the winning key entry. Other items are ignored.
pub fn pick(candidates: &[Candidate<'_>]) -> Option<usize> {
    (0..candidates.len())
        .filter(|&i| candidates[i].entry.is_key_entry())
        .min_by(|&a, &b| order(&candidates[a], &candidates[b]))
}

/// What [`fold`] did.
#[derive(Default)]
pub struct FoldReport {
    /// The winner changed and must be written.
    pub changed: bool,
    /// Names of the fields (also "Notes") that had two different values. Both are in the winner.
    pub conflicts: Vec<String>,
    /// `(vault, item)` of losers holding something that cannot move to another item (attachments, a
    /// differing unknown key, not a key entry). They must not be deleted.
    pub keep: Vec<(Uuid, Uuid)>,
}

impl std::fmt::Debug for FoldReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Field names are a person's text: counted, not shown.
        write!(
            f,
            "FoldReport {{ changed: {}, conflicts: {}, keep: {} }}",
            self.changed,
            self.conflicts.len(),
            self.keep.len()
        )
    }
}

/// "Password (2)" → "Password", for the account fields only.
pub(super) fn base_name(name: &str) -> &str {
    KEY_FIELDS
        .iter()
        .map(|(k, _)| *k)
        .find(|k| is_copy_of(name, k))
        .unwrap_or(name)
}

/// `name` is `base` or `base (n)`.
fn is_copy_of(name: &str, base: &str) -> bool {
    name.strip_prefix(base).is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix(" (")
                .and_then(|r| r.strip_suffix(')'))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn same_value(base: &str, a: &str, b: &str) -> bool {
    match base {
        FIELD_WORDS => *normalize_phrase(a) == *normalize_phrase(b),
        FIELD_EMAIL => Zeroizing::new(a.trim().to_lowercase()) == Zeroizing::new(b.trim().to_lowercase()),
        _ => a == b,
    }
}

/// Puts the value of `theirs` into `fields`' owner: nothing when it is already there, into an empty
/// field, as a new field, or as "name (n)" beside a different value.
fn keep_field(winner: &mut KeyEntry, theirs: &Field, ids: &FixedIds, report: &mut FoldReport) {
    if theirs.value.is_empty() {
        return;
    }
    let base = base_name(&theirs.name).to_string();
    // The creation time is not kept twice: see `keep_oldest_creation`.
    if base == FIELD_CREATED {
        return;
    }
    if winner
        .fields
        .iter()
        .any(|f| is_copy_of(&f.name, &base) && same_value(&base, &f.value, &theirs.value))
    {
        return;
    }
    report.changed = true;
    if let Some(f) = winner.fields.iter_mut().find(|f| f.name == base && f.value.is_empty()) {
        f.value.clone_from(&theirs.value);
        return;
    }
    let mut field = theirs.clone();
    let fixed = KEY_FIELDS.iter().any(|(k, _)| *k == base);
    if !winner.fields.iter().any(|f| f.name == base) {
        field.name.clone_from(&base);
        let preferred = if fixed {
            ids.field_id(&base)
        } else {
            Uuid::parse_str(&theirs.id).unwrap_or_else(|_| ids.field_id(&base))
        };
        // A loser's own id is kept as the text it is.
        field.id = if !fixed && !winner.has_field_id(&theirs.id) {
            theirs.id.clone()
        } else {
            winner.free_id(preferred, &base, ids)
        };
        winner.insert_in_order(field);
        return;
    }
    let mut n = 2u32;
    while winner.fields.iter().any(|f| f.name == format!("{base} ({n})")) {
        n += 1;
    }
    field.name = format!("{base} ({n})");
    if winner.has_field_id(&field.id) {
        field.id = winner.free_id(ids.field_id(&field.name), &field.name, ids);
    }
    winner.fields.push(field);
    report.conflicts.push(base);
}

fn keep_text(winner: &mut KeyEntry, name: &str, kind: &str, value: &str, ids: &FixedIds, report: &mut FoldReport) {
    let field = Field {
        id: ids.field_id(name).to_string(),
        name: name.into(),
        kind: kind.into(),
        value: value.into(),
        requestable: false,
        extra: Default::default(),
    };
    keep_field(winner, &field, ids, report);
}

/// Merges what the `losers` hold and `winner` lacks into `winner`, in [`pick`]'s order. No value is
/// dropped: two different values for one field are both kept and reported. The one exception is the
/// creation time: the winner takes the oldest one and no second "Created" is added. Running it again
/// changes nothing. A loser not named in [`FoldReport::keep`] is fully held by the winner once it is written.
pub fn fold(winner: &mut KeyEntry, losers: &[Candidate<'_>], ids: &FixedIds, now_ms: i64) -> FoldReport {
    let mut report = FoldReport::default();
    let mut losers = losers.to_vec();
    losers.sort_by(order);
    for c in &losers {
        let l = c.entry;
        if !l.is_key_entry() {
            report.keep.push((c.vault, c.id));
            continue;
        }
        let mut stays = false;
        for f in &l.fields {
            keep_field(winner, f, ids, &mut report);
        }
        for s in &l.sections {
            keep_section(winner, s, ids, &mut report);
        }
        if l.title != KEY_ENTRY_TITLE && !l.title.is_empty() && l.title != winner.title {
            keep_text(winner, "Title", "text", &l.title, ids, &mut report);
        }
        if let Some(totp) = &l.totp {
            match &winner.totp {
                None => {
                    winner.totp = Some(totp.clone());
                    report.changed = true;
                }
                Some(mine) if mine != totp => keep_text(winner, "One-time code", "otp", totp, ids, &mut report),
                Some(_) => {}
            }
        }
        if let Some(expires) = &l.expires {
            match &winner.expires {
                None => {
                    winner.expires = Some(expires.clone());
                    report.changed = true;
                }
                Some(mine) if mine != expires => keep_text(winner, "Expires", "date", expires, ids, &mut report),
                Some(_) => {}
            }
        }
        if !l.notes.is_empty() && !winner.notes.contains(&l.notes) {
            if !winner.notes.is_empty() {
                winner.notes.push_str("\n\n");
                report.conflicts.push("Notes".into());
            }
            winner.notes.push_str(&l.notes);
            report.changed = true;
        }
        for (mine, theirs) in [(&mut winner.urls, &l.urls), (&mut winner.tags, &l.tags)] {
            for value in theirs {
                if !mine.contains(value) {
                    mine.push(value.clone());
                    report.changed = true;
                }
            }
        }
        for passkey in &l.passkeys {
            if !winner.passkeys.contains(passkey) {
                winner.passkeys.push(passkey.clone());
                report.changed = true;
            }
        }
        // An attachment's bytes are stored with its own item.
        stays |= l.attachments.iter().any(|a| !winner.attachments.contains(a));
        for (key, value) in l.extra.iter().filter(|(k, _)| *k != ACCOUNT_MARK) {
            match winner.extra.get(key) {
                None => {
                    winner.extra.insert(key.clone(), value.clone());
                    report.changed = true;
                }
                Some(mine) => stays |= mine != value,
            }
        }
        if (l.favorite && !winner.favorite) || (l.pinned && !winner.pinned) {
            winner.favorite |= l.favorite;
            winner.pinned |= l.pinned;
            report.changed = true;
        }
        // One of them was in use: the entry that remains is not left in the trash or the archive.
        if l.trashed.is_none() && winner.trashed.take().is_some() {
            report.changed = true;
        }
        if l.archived.is_none() && winner.archived.take().is_some() {
            report.changed = true;
        }
        if stays {
            report.keep.push((c.vault, c.id));
        }
    }
    keep_oldest_creation(winner, &losers, ids, &mut report);
    if report.changed {
        winner.updated = now_ms;
    }
    report
}

fn keep_oldest_creation(winner: &mut KeyEntry, losers: &[Candidate<'_>], ids: &FixedIds, report: &mut FoldReport) {
    let theirs = || losers.iter().map(|c| c.entry).filter(|l| l.is_key_entry());
    let Some(oldest) = theirs().map(KeyEntry::created_ms).min() else {
        return;
    };
    let oldest = oldest.min(winner.created_ms());
    report.changed |= winner.set(FIELD_CREATED, &oldest.to_string(), ids);
    if let Some(item) = theirs().map(|l| l.created).min().filter(|&c| c < winner.created) {
        winner.created = item;
        report.changed = true;
    }
}

fn keep_section(winner: &mut KeyEntry, theirs: &super::Section, ids: &FixedIds, report: &mut FoldReport) {
    let Some(mine) = winner.sections.iter_mut().find(|s| s.id == theirs.id) else {
        winner.sections.push(theirs.clone());
        report.changed = true;
        return;
    };
    for f in &theirs.fields {
        if mine
            .fields
            .iter()
            .any(|m| m.value == f.value && is_copy_of(&m.name, &f.name))
        {
            continue;
        }
        let mut field = f.clone();
        if mine.fields.iter().any(|m| m.name == f.name) {
            let mut n = 2u32;
            while mine.fields.iter().any(|m| m.name == format!("{} ({n})", f.name)) {
                n += 1;
            }
            field.name = format!("{} ({n})", f.name);
            report.conflicts.push(f.name.clone());
        }
        if mine.fields.iter().any(|m| m.id == field.id) {
            field.id = ids.field_id(&format!("{}\0{}", theirs.id, field.name)).to_string();
        }
        mine.fields.push(field);
        report.changed = true;
    }
}
