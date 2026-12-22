//! Joining what two phones changed.
//!
//! The first half joins two contents of one record field by field. It gives the same whichever phone does it: when
//! both sides changed a field the choice never depends on which side is "mine". The second half says what becomes of a
//! record here when the account shows its version of it. No change of either phone may get lost on the way.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::edit::leave_deletion;
use crate::item::{
    Extra, GroupBody, ItemBody, MAX_EARLIER, MAX_SITES, OtpEarlier, OtpKind, OtpOptions, OtpTextField, Secret, Stored,
    StoredItem, TextTimes, VaultData, new_id,
};

// ---- Two contents of one record ----

/// The content of a record that can be joined with what another phone made of it.
pub(crate) trait Body: Clone + PartialEq {
    /// `base` is what both started from; without it every difference counts as a change of both.
    /// Swapping `mine` and `theirs` gives the same.
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self) -> Self;

    fn created_at_ms(&self) -> i64;
}

impl Body for ItemBody {
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self) -> Self {
        let mut lost = Vec::new();
        let mut text = |field: OtpTextField| {
            let joined = merge_text(
                base.map(|base| base.text(field)),
                Said::of_item(mine, field),
                Said::of_item(theirs, field),
            );
            lost.extend(joined.lost.map(|(text, at_ms)| OtpEarlier { field, text, at_ms }));
            (joined.text, joined.time)
        };
        let (service, service_time) = text(OtpTextField::Service);
        let (account, account_time) = text(OtpTextField::Account);
        let (note, note_time) = text(OtpTextField::Note);

        let (secret, options) = merge_key(base, mine, theirs);
        // Another part of the list means another place: the two belong together.
        let favorite = three(
            base.map(|base| &base.favorite),
            &mine.favorite,
            &theirs.favorite,
            |a, b| *a || *b,
        );
        let position = if mine.favorite == theirs.favorite {
            three(
                base.map(|base| &base.position),
                &mine.position,
                &theirs.position,
                |a, b| later((a, mine.changed_at_ms), (b, theirs.changed_at_ms)),
            )
        } else if mine.favorite == favorite {
            mine.position.clone()
        } else {
            theirs.position.clone()
        };
        let group_id = three(
            base.map(|base| &base.group_id),
            &mine.group_id,
            &theirs.group_id,
            |a, b| match (a, b) {
                (None, one) | (one, None) => one.clone(),
                _ => later((a, mine.changed_at_ms), (b, theirs.changed_at_ms)),
            },
        );
        let issuer = three(base.map(|base| &base.issuer), &mine.issuer, &theirs.issuer, |a, b| {
            a.max(b).clone()
        });

        let mut joined = Self {
            service,
            account,
            note,
            issuer,
            secret,
            options,
            favorite,
            group_id,
            position,
            sites: merge_sites(mine, theirs),
            created_at_ms: oldest(mine.created_at_ms, theirs.created_at_ms),
            trashed_at_ms: merge_trashed(base, mine, theirs),
            text_times: TextTimes {
                service: service_time,
                account: account_time,
                note: note_time,
            },
            changed_at_ms: mine.changed_at_ms.max(theirs.changed_at_ms),
            earlier: Vec::new(),
            extra: merge_extra(
                base.map(|base| &base.extra),
                (&mine.extra, mine.changed_at_ms),
                (&theirs.extra, theirs.changed_at_ms),
            ),
        };
        joined.earlier = merge_earlier(base, mine, theirs, lost, &joined);
        joined
    }

    fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }
}

impl Body for GroupBody {
    /// The later name stands. The other one is not kept: a group has no place to show it.
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self) -> Self {
        let name = merge_text(
            base.map(|base| base.name.as_str()),
            Said::of_group(mine),
            Said::of_group(theirs),
        );
        Self {
            name: name.text,
            position: three(
                base.map(|base| &base.position),
                &mine.position,
                &theirs.position,
                |a, b| later((a, mine.changed_at_ms), (b, theirs.changed_at_ms)),
            ),
            created_at_ms: oldest(mine.created_at_ms, theirs.created_at_ms),
            name_time: name.time,
            changed_at_ms: mine.changed_at_ms.max(theirs.changed_at_ms),
            extra: merge_extra(
                base.map(|base| &base.extra),
                (&mine.extra, mine.changed_at_ms),
                (&theirs.extra, theirs.changed_at_ms),
            ),
        }
    }

    fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }
}

/// The side that changed a field stands. When both did, or when that is not known, `both` decides; it must give the
/// same for either order.
fn three<T: Clone + PartialEq>(base: Option<&T>, mine: &T, theirs: &T, both: impl FnOnce(&T, &T) -> T) -> T {
    if mine == theirs || base == Some(theirs) {
        mine.clone()
    } else if base == Some(mine) {
        theirs.clone()
    } else {
        both(mine, theirs)
    }
}

/// The value with the later time; at the same time the greater value, so that both phones choose the same one.
fn later<T: Clone + Ord>(mine: (&T, i64), theirs: (&T, i64)) -> T {
    if (mine.1, mine.0) >= (theirs.1, theirs.0) {
        mine.0.clone()
    } else {
        theirs.0.clone()
    }
}

/// The older of two times; 0 stands for not known.
fn oldest(a: i64, b: i64) -> i64 {
    [a, b].into_iter().filter(|time| *time > 0).min().unwrap_or(0)
}

/// A text of one side and when it was written.
#[derive(Clone, Copy)]
struct Said<'a> {
    text: &'a str,
    /// When it was last changed; 0 for never.
    time: i64,
    /// A text that was never changed is as old as its record.
    since: i64,
}

impl<'a> Said<'a> {
    fn new(text: &'a str, time: i64, created_at_ms: i64) -> Self {
        Self {
            text,
            time,
            since: if time > 0 { time } else { created_at_ms },
        }
    }

    fn of_item(body: &'a ItemBody, field: OtpTextField) -> Self {
        let time = match field {
            OtpTextField::Service => body.text_times.service,
            OtpTextField::Account => body.text_times.account,
            OtpTextField::Note => body.text_times.note,
        };
        Self::new(body.text(field), time, body.created_at_ms)
    }

    fn of_group(body: &'a GroupBody) -> Self {
        Self::new(&body.name, body.name_time, body.created_at_ms)
    }
}

struct JoinedText {
    text: String,
    time: i64,
    /// The text that has to make room, and when it was written.
    lost: Option<(String, i64)>,
}

fn merge_text(base: Option<&str>, mine: Said<'_>, theirs: Said<'_>) -> JoinedText {
    let keep = |said: Said<'_>| JoinedText {
        text: said.text.to_owned(),
        time: said.time,
        lost: None,
    };
    if mine.text == theirs.text {
        return JoinedText {
            time: mine.time.max(theirs.time),
            ..keep(mine)
        };
    }
    if base == Some(theirs.text) {
        return keep(mine);
    }
    if base == Some(mine.text) {
        return keep(theirs);
    }
    let (shown, other) = if (mine.since, mine.text) > (theirs.since, theirs.text) {
        (mine, theirs)
    } else {
        (theirs, mine)
    };
    JoinedText {
        lost: (!other.text.is_empty()).then(|| (other.text.to_owned(), other.since)),
        ..keep(shown)
    }
}

/// Key and options go together: half of one and half of the other would make wrong codes.
fn merge_key(base: Option<&ItemBody>, mine: &ItemBody, theirs: &ItemBody) -> (Secret, OtpOptions) {
    let same = |a: &ItemBody, b: &ItemBody| a.same_code(b.secret.bytes(), &b.options);
    if same(mine, theirs) {
        let mut options = mine.options;
        // The higher counter: the lower one was used already.
        if let (OtpKind::Hotp { counter }, OtpKind::Hotp { counter: other }) = (&mut options.kind, theirs.options.kind)
        {
            *counter = other.max(*counter);
        }
        return (mine.secret.clone(), options);
    }
    // No version of the app changes a key. Should a newer one do so, the change stands, and of two the later.
    let mine_stands = match base {
        Some(base) if same(base, theirs) => true,
        Some(base) if same(base, mine) => false,
        _ => (mine.changed_at_ms, mine.secret.bytes()) >= (theirs.changed_at_ms, theirs.secret.bytes()),
    };
    let side = if mine_stands { mine } else { theirs };
    (side.secret.clone(), side.options)
}

/// The sites of both, oldest first. Those of the side that changed last count as the newest.
fn merge_sites(mine: &ItemBody, theirs: &ItemBody) -> Vec<String> {
    let (older, newer) = if (mine.changed_at_ms, &mine.sites) <= (theirs.changed_at_ms, &theirs.sites) {
        (&mine.sites, &theirs.sites)
    } else {
        (&theirs.sites, &mine.sites)
    };
    let mut sites: Vec<String> = older.iter().filter(|site| !newer.contains(site)).cloned().collect();
    sites.extend(newer.iter().cloned());
    let too_many = sites.len().saturating_sub(MAX_SITES);
    sites.drain(..too_many);
    sites
}

fn merge_trashed(base: Option<&ItemBody>, mine: &ItemBody, theirs: &ItemBody) -> Option<i64> {
    let (at, listed) = match (mine.trashed_at_ms, theirs.trashed_at_ms) {
        (Some(_), Some(_)) => {
            return three(
                base.map(|base| &base.trashed_at_ms),
                &mine.trashed_at_ms,
                &theirs.trashed_at_ms,
                |a, b| *a.max(b),
            );
        }
        (Some(at), None) => (at, theirs),
        (None, Some(at)) => (at, mine),
        (None, None) => return None,
    };
    // On the list on one side: it stays in the Trash only when that side did nothing with it.
    base.is_some_and(|base| base.trashed_at_ms.is_none() && is_untouched(base, listed))
        .then_some(at)
}

/// Whether nobody did anything to this code itself. Another place in the list can come from moving its neighbours,
/// and losing its group from deleting that group.
fn is_untouched(base: &ItemBody, side: &ItemBody) -> bool {
    let mut side = side.clone();
    side.position.clone_from(&base.position);
    side.changed_at_ms = base.changed_at_ms;
    if side.group_id.is_none() {
        side.group_id.clone_from(&base.group_id);
    }
    side == *base
}

/// The earlier texts of both sides and the ones that lost now. One that a side cleared stays away.
fn merge_earlier(
    base: Option<&ItemBody>,
    mine: &ItemBody,
    theirs: &ItemBody,
    lost: Vec<OtpEarlier>,
    joined: &ItemBody,
) -> Vec<OtpEarlier> {
    let was_there = |earlier: &OtpEarlier| base.is_some_and(|base| base.earlier.contains(earlier));
    let of_one_side = |one: &ItemBody, other: &ItemBody| -> Vec<OtpEarlier> {
        one.earlier
            .iter()
            .filter(|earlier| other.earlier.contains(earlier) || !was_there(earlier))
            .cloned()
            .collect()
    };
    let mut all = of_one_side(mine, theirs);
    all.extend(of_one_side(theirs, mine));
    all.extend(lost);
    all.retain(|earlier| joined.text(earlier.field) != earlier.text);
    all.sort_by_key(|earlier| (Reverse(earlier.at_ms), earlier.field as u8, earlier.text.clone()));
    let mut kept: Vec<OtpEarlier> = Vec::new();
    for earlier in all {
        let is_known = kept
            .iter()
            .any(|known| known.field == earlier.field && known.text == earlier.text);
        if !is_known && kept.len() < MAX_EARLIER {
            kept.push(earlier);
        }
    }
    kept
}

/// Fields of a newer version of the app, each on its own.
fn merge_extra(base: Option<&Extra>, mine: (&Extra, i64), theirs: (&Extra, i64)) -> Extra {
    Extra(merge_map(
        base.map(|base| &base.0),
        (&mine.0.0, mine.1),
        (&theirs.0.0, theirs.1),
    ))
}

type Fields = Map<String, Value>;

fn merge_map(base: Option<&Fields>, mine: (&Fields, i64), theirs: (&Fields, i64)) -> Fields {
    let names: BTreeSet<&String> = mine.0.keys().chain(theirs.0.keys()).collect();
    let mut joined = Map::new();
    for name in names {
        let (a, b) = (mine.0.get(name), theirs.0.get(name));
        let before = base.map(|base| base.get(name));
        let value = if a == b || before == Some(b) {
            a.cloned()
        } else if before == Some(a) {
            b.cloned()
        } else {
            match (a, b) {
                (Some(Value::Object(a)), Some(Value::Object(b))) => Some(Value::Object(merge_map(
                    before.flatten().and_then(Value::as_object),
                    (a, mine.1),
                    (b, theirs.1),
                ))),
                (Some(a), Some(b)) => {
                    let mine_stands = (mine.1, a.to_string()) >= (theirs.1, b.to_string());
                    Some(if mine_stands { a } else { b }.clone())
                }
                (one, None) | (None, one) => one.cloned(),
            }
        };
        if let Some(value) = value {
            joined.insert(name.clone(), value);
        }
    }
    joined
}

// ---- A record here and what the account shows of it ----

/// The account's version of a record, opened.
pub(crate) struct Arrived<T> {
    /// Its edit counter.
    pub s: u64,
    /// This phone made that edit.
    pub mine: bool,
    pub body: T,
}

/// A record that was not here yet.
pub(crate) fn arrive<T: Body>(id: String, arrived: Arrived<T>, revision: u64) -> Stored<T> {
    Stored {
        id,
        base: Some(arrived.body.clone()),
        body: arrived.body,
        s: arrived.s,
        seen_s: arrived.s,
        revision,
        dirty: false,
    }
}

/// Brings a record here together with the version of the account; true when the person sees another content after it.
/// `is_now`: this is what the account holds at this moment, whatever revision the record remembers. Without it a
/// revision that is known already says nothing new.
pub(crate) fn take_in<T: Body>(row: &mut Stored<T>, arrived: Arrived<T>, revision: u64, is_now: bool) -> bool {
    if !is_now && row.revision >= revision {
        return false;
    }
    row.revision = revision;

    if row.body == arrived.body {
        row.seen_s = row.seen_s.max(arrived.s);
        row.base = Some(arrived.body);
        row.dirty = false;
        return false;
    }
    // An older edit than this phone has seen: a server that went back, or that lies. Ours stands and is sent again.
    if arrived.s < row.seen_s {
        row.dirty = true;
        return false;
    }
    row.seen_s = arrived.s;

    if !row.dirty {
        // One up even when their counter is not higher: a backup file tells by it that this code changed.
        row.s = row.s.saturating_add(1).max(arrived.s);
        row.base = Some(arrived.body.clone());
        row.body = arrived.body;
        return true;
    }
    // Our own edit, of which the answer got lost. What is here came after it, so there is nothing to join.
    if arrived.mine && arrived.s <= row.s {
        row.base = Some(arrived.body);
        return false;
    }
    // Only the revision is new; our change still stands on the same content.
    if row.base.as_ref() == Some(&arrived.body) {
        return false;
    }

    let joined = T::merge(row.base.as_ref(), &row.body, &arrived.body);
    let changed = joined != row.body;
    if changed || row.s <= arrived.s {
        row.s = row.s.max(arrived.s).saturating_add(1);
    }
    row.dirty = joined != arrived.body;
    row.body = joined;
    row.base = Some(arrived.body);
    changed
}

/// The account deleted this record. True when it has to go here too; a change that was not sent yet wins, and the
/// revision of the delete is what brings the record back there.
pub(crate) fn deleted_there<T>(row: &mut Stored<T>, revision: u64, is_now: bool) -> bool {
    if !is_now && row.revision >= revision {
        return false;
    }
    if row.dirty {
        row.revision = revision;
        row.base = None;
        return false;
    }
    row.revision > 0
}

/// The account had this record and was emptied since; the person has not said yet what should happen here.
pub(crate) fn in_question<T>(row: &Stored<T>) -> bool {
    row.revision == 0 && row.base.is_some()
}

/// A copy in the Trash of something the account says is deleted. It stays on this phone.
pub(crate) fn is_kept_copy<T>(row: &Stored<T>) -> bool {
    row.revision == 0 && row.base.is_none() && !row.dirty
}

/// The account does not have it (any more) and gets it as new.
pub(crate) fn send_as_new<T>(row: &mut Stored<T>) {
    row.revision = 0;
    row.base = None;
    row.dirty = true;
}

/// Takes away the codes that are gone on the account and gives their number. A delete carries no proof, so one that
/// was on the list goes to the Trash here, as a new record that is not sent. Not when the same code is still on the
/// list: then two became one.
pub(crate) fn put_away(data: &mut VaultData, gone: &BTreeSet<String>, now_ms: i64) -> u32 {
    if gone.is_empty() {
        return 0;
    }
    let (taken, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut data.items)
        .into_iter()
        .partition(|item| gone.contains(&item.id));
    data.items = kept;
    let count = u32::try_from(taken.len()).unwrap_or(u32::MAX);
    for item in taken {
        if item.in_trash() {
            continue;
        }
        let double = data
            .items
            .iter()
            .find(|other| !other.in_trash() && other.body.same_code(item.body.secret.bytes(), &item.body.options))
            .map(|other| other.id.clone());
        if let Some(stays) = double {
            hold_in_backup(data, &stays, &item);
            continue;
        }
        let mut body = item.body;
        body.trashed_at_ms = Some(now_ms);
        data.items.push(Stored {
            id: new_id(),
            body,
            s: item.s,
            seen_s: 0,
            revision: 0,
            dirty: false,
            base: None,
        });
    }
    count
}

// ---- The same thing added on two phones ----

/// A code or a group that was added on two phones before they met becomes one, and gives the number of codes that went
/// into another. `unmet`: what was here and what no other phone can have known yet; `fresh`: what came from the
/// account now. Two equal codes from one phone are left alone: somebody chose to have them twice.
pub(crate) fn join_twins(data: &mut VaultData, unmet: &BTreeSet<String>, fresh: &BTreeSet<String>, now_ms: i64) -> u32 {
    if fresh.is_empty() {
        return 0;
    }
    join_groups(data, unmet, fresh, now_ms);

    let mut there: BTreeMap<(&str, &str), Vec<&StoredItem>> = BTreeMap::new();
    for item in data.items.iter().filter(|item| fresh.contains(&item.id)) {
        there
            .entry((item.body.service.as_str(), item.body.account.as_str()))
            .or_default()
            .push(item);
    }
    let mut pairs = Vec::new();
    for here in data.items.iter().filter(|item| is_unmet(item, unmet, fresh)) {
        let body = &here.body;
        let Some(twins) = there.get_mut(&(body.service.as_str(), body.account.as_str())) else {
            continue;
        };
        if let Some(at) = twins
            .iter()
            .position(|twin| twin.body.same_code(body.secret.bytes(), &body.options))
        {
            pairs.push((here.id.clone(), twins.swap_remove(at).id.clone()));
        }
    }

    let mut joined = 0u32;
    for (here, there) in pairs {
        if let Some((stays, went)) = join_pair(&mut data.items, &here, &there) {
            leave_deletion(data, &went);
            hold_in_backup(data, &stays, &went);
            joined = joined.saturating_add(1);
        }
    }
    joined
}

fn join_groups(data: &mut VaultData, unmet: &BTreeSet<String>, fresh: &BTreeSet<String>, now_ms: i64) {
    let mut there: BTreeMap<String, String> = data
        .groups
        .iter()
        .filter(|group| fresh.contains(&group.id))
        .map(|group| (group.body.name.to_lowercase(), group.id.clone()))
        .collect();
    let pairs: Vec<(String, String)> = data
        .groups
        .iter()
        .filter(|group| is_unmet(group, unmet, fresh))
        .filter_map(|here| Some((here.id.clone(), there.remove(&here.body.name.to_lowercase())?)))
        .collect();
    for (here, there) in pairs {
        let Some((stays, went)) = join_pair(&mut data.groups, &here, &there) else {
            continue;
        };
        leave_deletion(data, &went);
        for item in &mut data.items {
            if item.body.group_id.as_deref() == Some(went.id.as_str()) {
                item.body.group_id = Some(stays.clone());
                item.edited(now_ms);
            }
        }
    }
}

fn is_unmet<T>(row: &Stored<T>, unmet: &BTreeSet<String>, fresh: &BTreeSet<String>) -> bool {
    !fresh.contains(&row.id) && (unmet.contains(&row.id) || (row.revision == 0 && row.dirty))
}

/// Makes one record of two: gives the id that stays and the record that went.
/// The one on the account stays when the other was never sent; else the oldest. So nothing is deleted there before its
/// replacement has arrived, and two phones that both see the pair choose the same one.
fn join_pair<T: Body>(rows: &mut Vec<Stored<T>>, here: &str, there: &str) -> Option<(String, Stored<T>)> {
    let row = |id: &str| rows.iter().find(|row| row.id == id);
    let (a, b) = (row(here)?, row(there)?);
    let here_stays = a.revision > 0 && (a.body.created_at_ms(), &a.id) < (b.body.created_at_ms(), &b.id);
    let (stays, goes) = if here_stays { (here, there) } else { (there, here) };

    let at = rows.iter().position(|row| row.id == goes)?;
    let went = rows.remove(at);
    let row = rows.iter_mut().find(|row| row.id == stays)?;
    let joined = T::merge(None, &row.body, &went.body);
    if joined != row.body {
        row.body = joined;
        row.s = row.s.max(row.seen_s).saturating_add(1);
        row.dirty = true;
    }
    Some((stays.to_owned(), went))
}

/// A backup file that held the code that went holds the one that stays: it is the same key.
fn hold_in_backup(data: &mut VaultData, stays: &str, went: &StoredItem) {
    let now = data.item(stays).map_or(0, |item| item.s);
    let pending = data.backup.pending.iter_mut();
    for held in std::iter::once(&mut data.backup.holds).chain(pending) {
        if let Some(s) = held.remove(&went.id) {
            // 0 is no counter of ours: it is in the file, but it changed since.
            held.entry(stays.to_owned())
                .or_insert(if s == went.s { now } else { 0 });
        }
    }
}
