//! Joining what two phones changed.
//!
//! The first half joins two contents of one record field by field. It gives the same whichever phone does it: when
//! both sides changed a field the choice never depends on which side is "mine". The second half makes one of a code that
//! two phones added, and keeps what the account says is deleted. When a record is joined, taken or sent is decided by
//! `beebeeb-records`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use uuid::Uuid;

use crate::OtpError;
use crate::edit::is_same_code;
use crate::item::{
    Bytes, Deletion, Extra, GroupBody, ItemBody, MAX_EARLIER, MAX_SITES, OtpEarlier, OtpKind, OtpOptions, OtpTextField,
    Record, RecordBody, Secret, Stored, StoredGroup, StoredItem, StoredOther, TextTimes, VaultData, new_id,
};
use crate::trash::bring_back;

// ---- Two contents of one record ----

/// The rule for a record that both sides changed: a `beebeeb_records::Merge`. `None` when one of the two is of a newer
/// version that we cannot read.
pub(crate) fn merge_records(_id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
    // A base we cannot read says nothing: every difference is then a change of both.
    let base = base.map(Record::read);
    match (Record::read(mine), Record::read(theirs)) {
        (Record::Item(a), Record::Item(b)) => {
            let base = base.and_then(ItemBody::of);
            merge_bytes(base.as_ref(), (&a, mine), (&b, theirs))
        }
        (Record::Group(a), Record::Group(b)) => {
            let base = base.and_then(GroupBody::of);
            merge_bytes(base.as_ref(), (&a, mine), (&b, theirs))
        }
        _ => None,
    }
}

/// When one side has everything already, its own bytes are the answer: then nothing is sent that is there already.
fn merge_bytes<T: Body>(base: Option<&T>, mine: (&T, &[u8]), theirs: (&T, &[u8])) -> Option<Vec<u8>> {
    let joined = T::merge(base, mine.0, theirs.0, false);
    if joined == *theirs.0 {
        Some(theirs.1.to_vec())
    } else if joined == *mine.0 {
        Some(mine.1.to_vec())
    } else {
        joined.to_record().ok().map(Bytes::into_vec)
    }
}

/// The content of a record that can be joined with what another phone made of it.
pub(crate) trait Body: RecordBody {
    /// `base` is what both started from; without it every difference counts as a change of both.
    /// `twins`: these are two records that never knew each other, not two contents of one.
    /// Swapping `mine` and `theirs` gives the same.
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self, twins: bool) -> Self;

    /// For two records that became this one: the record that stays decides its place.
    fn settle(&mut self, stays: &Self, goes: &Self);

    fn created_at_ms(&self) -> i64;
}

impl Body for ItemBody {
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self, twins: bool) -> Self {
        let mut lost = Vec::new();
        let mut text = |field: OtpTextField| {
            let joined = merge_text(
                base.map(|base| base.text(field)),
                Said::of_item(mine, field),
                Said::of_item(theirs, field),
                twins,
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

    fn settle(&mut self, stays: &Self, goes: &Self) {
        if stays.favorite == goes.favorite {
            self.position.clone_from(&stays.position);
        }
        if stays.group_id.is_some() {
            self.group_id.clone_from(&stays.group_id);
        }
    }

    fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }
}

impl Body for GroupBody {
    /// The later name stands. The other one is not kept: a group has no place to show it.
    fn merge(base: Option<&Self>, mine: &Self, theirs: &Self, twins: bool) -> Self {
        let name = merge_text(
            base.map(|base| base.name.as_str()),
            Said::of_group(mine),
            Said::of_group(theirs),
            twins,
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

    fn settle(&mut self, stays: &Self, goes: &Self) {
        self.position.clone_from(&stays.position);
        // Only the capitals differ. Another name is one that somebody gave to the one that goes.
        if stays.name.to_lowercase() == goes.name.to_lowercase() {
            self.name.clone_from(&stays.name);
            self.name_time = stays.name_time;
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
    /// When it was written: a text that was never changed is as old as its record.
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

fn merge_text(base: Option<&str>, mine: Said<'_>, theirs: Said<'_>, twins: bool) -> JoinedText {
    // Between twins a text that was never changed was still written by somebody, at the time its record was made.
    let when = |said: Said<'_>| if twins { said.since } else { said.time };
    let keep = |said: Said<'_>| JoinedText {
        text: said.text.to_owned(),
        time: when(said),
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
    // A text that was left empty when the record was made says nothing.
    let is_blank = |said: Said<'_>| said.text.is_empty() && said.time == 0;
    if is_blank(mine) {
        return keep(theirs);
    }
    if is_blank(theirs) {
        return keep(mine);
    }
    let (shown, other) = if (when(mine), mine.text) > (when(theirs), theirs.text) {
        (mine, theirs)
    } else {
        (theirs, mine)
    };
    // In one record a text that was never changed is the one it was made with, so the other one came after it. With a
    // base both sides differ from it, so both did change it.
    let is_successor = !twins && base.is_none() && other.time == 0 && shown.time > 0;
    JoinedText {
        lost: (!is_successor && !other.text.is_empty()).then(|| (other.text.to_owned(), other.since)),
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

// ---- The same thing added on two phones ----

/// What two records are to each other that become one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pair {
    /// Added on two phones that did not know of each other.
    Twins,
    /// They were one already, and the one that went came back with a change of a phone that did not know that yet.
    Again,
}

/// A code or a group that was added on two phones before they met becomes one; gives the number of codes that went into
/// another. `fresh`: what came from the account now. Two equal codes from one phone are left alone: somebody chose to
/// have them twice.
pub(crate) fn join_twins(data: &mut VaultData, fresh: &BTreeSet<String>) -> Result<u32, OtpError> {
    if fresh.is_empty() {
        return Ok(0);
    }
    for (here, there) in twin_groups(data, fresh) {
        join_groups(data, &here, &there, Pair::Twins)?;
    }
    let mut joined = 0u32;
    for (here, there) in twin_codes(data, fresh) {
        if join_codes(data, &here, &there, Pair::Twins)? {
            joined = joined.saturating_add(1);
        }
    }
    Ok(joined)
}

/// The codes that came from the account now, by service and account.
fn fresh_by_name<'a>(
    data: &'a VaultData,
    fresh: &BTreeSet<String>,
) -> BTreeMap<(&'a str, &'a str), Vec<&'a StoredItem>> {
    let mut by_name: BTreeMap<(&str, &str), Vec<&StoredItem>> = BTreeMap::new();
    for item in data.items.iter().filter(|item| fresh.contains(&item.id)) {
        by_name
            .entry((item.body.service.as_str(), item.body.account.as_str()))
            .or_default()
            .push(item);
    }
    by_name
}

/// The pairs, the one that was here first. Of several on the account one on the list goes before one in the Trash, and
/// then the oldest is taken: that is the one that stays when they are twins of each other as well.
fn twin_codes(data: &VaultData, fresh: &BTreeSet<String>) -> Vec<(String, String)> {
    let mut there = fresh_by_name(data, fresh);
    let mut pairs = Vec::new();
    for here in data.items.iter().filter(|item| is_unmet(item, fresh)) {
        let body = &here.body;
        let Some(twins) = there.get_mut(&(body.service.as_str(), body.account.as_str())) else {
            continue;
        };
        let oldest = twins
            .iter()
            .enumerate()
            .filter(|(_, twin)| twin.body.same_code(body.secret.bytes(), &body.options))
            .min_by(|(_, a), (_, b)| (a.in_trash(), age(a)).cmp(&(b.in_trash(), age(b))))
            .map(|(at, _)| at);
        if let Some(at) = oldest {
            pairs.push((here.id.clone(), twins.swap_remove(at).id.clone()));
        }
    }
    pairs
}

fn twin_groups(data: &VaultData, fresh: &BTreeSet<String>) -> Vec<(String, String)> {
    let mut there: BTreeMap<String, &StoredGroup> = BTreeMap::new();
    for group in data.groups.iter().filter(|group| fresh.contains(&group.id)) {
        let name = group.body.name.to_lowercase();
        if there.get(&name).is_none_or(|known| age(group) < age(known)) {
            there.insert(name, group);
        }
    }
    data.groups
        .iter()
        .filter(|group| is_unmet(group, fresh))
        .filter_map(|here| {
            let twin = there.remove(&here.body.name.to_lowercase())?;
            Some((here.id.clone(), twin.id.clone()))
        })
        .collect()
}

fn is_unmet<T: RecordBody>(row: &Stored<T>, fresh: &BTreeSet<String>) -> bool {
    row.unmet && !row.is_newer() && !fresh.contains(&row.id)
}

/// Makes one code of two. `there` came from the account. False when one of them is not here, when they do not make the
/// same codes, or when only a newer version of the app can read one of them.
pub(crate) fn join_codes(data: &mut VaultData, here: &str, there: &str, pair: Pair) -> Result<bool, OtpError> {
    let is_same = match (data.item(here), data.item(there)) {
        (Ok(here), Ok(there)) => here.body.same_code(there.body.secret.bytes(), &there.body.options),
        _ => false,
    };
    if !is_same {
        return Ok(false);
    }
    let Some((stays, went)) = join_pair(&mut data.items, here, there, pair) else {
        return Ok(false);
    };
    hold_in_backup(data, &stays, &went.id, went.edits);
    leave_twin(data, went, stays, there)?;
    Ok(true)
}

/// As `join_codes`, for groups. The codes of the one that goes come along.
pub(crate) fn join_groups(data: &mut VaultData, here: &str, there: &str, pair: Pair) -> Result<(), OtpError> {
    if let Some((stays, went)) = join_pair(&mut data.groups, here, there, pair) {
        move_codes(data, &went.id, &stays);
        leave_twin(data, went, stays, there)?;
    }
    Ok(())
}

/// Gives the id that stays and the record that went. The oldest stays, whatever this phone knows of the account: two
/// phones that both see the pair have to choose the same one, or each would delete what the other keeps.
fn join_pair<T: Body>(rows: &mut Vec<Stored<T>>, here: &str, there: &str, pair: Pair) -> Option<(String, Stored<T>)> {
    let place = |id: &str| rows.iter().position(|row| row.id == id);
    let (here, there) = (place(here)?, place(there)?);
    if here == there || rows[here].is_newer() || rows[there].is_newer() {
        return None;
    }
    let here_stays = age(&rows[here]) < age(&rows[there]);
    let (stays, goes) = if here_stays { (here, there) } else { (there, here) };
    let stays = rows[stays].id.clone();
    let went = rows.remove(goes);
    let row = rows.iter_mut().find(|row| row.id == stays)?;
    let mut joined = T::merge(None, &row.body, &went.body, pair == Pair::Twins);
    joined.settle(&row.body, &went.body);
    if joined != row.body {
        row.body = joined;
        row.count_edit();
    }
    Some((stays, went))
}

/// A record without a time comes last: it takes over the time of the other one when they are joined.
fn age<T: Body>(row: &Stored<T>) -> (i64, &str) {
    let created_at_ms = row.body.created_at_ms();
    (
        if created_at_ms > 0 { created_at_ms } else { i64::MAX },
        row.id.as_str(),
    )
}

/// The record that went has to go from the account as well, also when it is only on its way there. The one that `there`
/// names is what other phones have: it goes once the other one is on the account, see `let_go` in `sync/rows.rs`.
fn leave_twin<T: Body>(data: &mut VaultData, went: Stored<T>, stays: String, there: &str) -> Result<(), OtpError> {
    for deletion in &mut data.sync.deletions {
        if deletion.into.as_deref() == Some(went.id.as_str()) {
            deletion.into = Some(stays.clone());
        }
    }
    data.sync.went.remove(&stays);
    for into in data.sync.went.values_mut().filter(|into| **into == went.id) {
        into.clone_from(&stays);
    }
    if went.sync.is_empty() {
        return Ok(());
    }
    let record = if went.id == there { Some(went.record()?) } else { None };
    data.sync.deletions.push(Deletion {
        id: went.id,
        sync: went.sync,
        into: Some(stays),
        record,
    });
    Ok(())
}

/// Codes that name a group which went into another one: they can come from the account long after the two became one.
pub(crate) fn follow_groups(data: &mut VaultData) {
    let moves: Vec<(String, String)> = data
        .sync
        .deletions
        .iter()
        .filter_map(|deletion| Some((&deletion.id, deletion.into.as_ref()?)))
        .chain(&data.sync.went)
        .filter(|(from, into)| data.group(into).is_ok() && data.group(from).is_err())
        .map(|(from, into)| (from.clone(), into.clone()))
        .collect();
    for (from, into) in &moves {
        move_codes(data, from, into);
    }
}

/// Without a new time: every phone does this by itself and has to end with the same bytes.
fn move_codes(data: &mut VaultData, from: &str, to: &str) {
    for item in &mut data.items {
        if item.body.group_id.as_deref() == Some(from) {
            item.body.group_id = Some(to.to_owned());
            item.count_edit();
        }
    }
}

/// A backup file that held the code that went holds the one that stays: it is the same key.
fn hold_in_backup(data: &mut VaultData, stays: &str, went: &str, went_edits: u64) {
    let now = data.item(stays).map_or(0, |item| item.edits);
    let pending = data.backup.pending.iter_mut();
    for held in std::iter::once(&mut data.backup.holds).chain(pending) {
        if let Some(edits) = held.remove(went) {
            // 0 is no counter of ours: it is in the file, but it changed since.
            held.entry(stays.to_owned())
                .or_insert(if edits == went_edits { now } else { 0 });
        }
    }
}

/// Takes copies out of the Trash of codes that came from the account now. The delete of a code can arrive a page before
/// the one it went into. A copy with a note that the other one does not know stays.
pub(crate) fn drop_copies(data: &mut VaultData, fresh: &BTreeSet<String>) {
    let mut doubles = Vec::new();
    {
        let there = fresh_by_name(data, fresh);
        for copy in data.items.iter().filter(|item| item.only_here && item.in_trash()) {
            let body = &copy.body;
            let double = there
                .get(&(body.service.as_str(), body.account.as_str()))
                .into_iter()
                .flatten()
                .find(|item| {
                    !item.in_trash()
                        && item.body.same_code(body.secret.bytes(), &body.options)
                        && knows_note(&item.body, &body.note)
                });
            if let Some(item) = double {
                doubles.push((item.id.clone(), copy.id.clone(), copy.edits, copy.body.clone()));
            }
        }
    }
    for (stays, copy, edits, body) in &doubles {
        // An old export can have brought the code back with a counter that was used already.
        if let Ok(item) = data.item_mut(stays)
            && item.body.raise_counter(body)
        {
            item.count_edit();
        }
        hold_in_backup(data, stays, copy, *edits);
    }
    let copies: BTreeSet<&str> = doubles.iter().map(|(_, copy, ..)| copy.as_str()).collect();
    data.items.retain(|item| !copies.contains(item.id.as_str()));
}

fn knows_note(body: &ItemBody, note: &str) -> bool {
    let is_it = |earlier: &OtpEarlier| earlier.field == OtpTextField::Note && earlier.text == note;
    note.is_empty() || body.note == note || body.earlier.iter().any(is_it)
}

// ---- Deleted on the account ----

/// Keeps a record that the account says is deleted, with its last bytes; true when it goes to the Trash. A delete
/// carries no proof, so a code goes there as a copy that is not sent. Not when it was in the Trash already, nor when the
/// same code is still on the list: then two became one. When the equal one is in the Trash it comes back instead: the
/// one that went was still wanted. For after the rows and the twins of the same step.
pub(crate) fn put_away(data: &mut VaultData, id: &str, record: Bytes, edits: u64, now_ms: i64) -> bool {
    match Record::read(&record) {
        Record::Item(body) if body.trashed_at_ms.is_some() => false,
        Record::Item(body) => {
            let double = data
                .items
                .iter()
                .find(|other| !other.in_trash() && other.body.same_code(body.secret.bytes(), &body.options))
                .map(|other| other.id.clone());
            if double.is_none()
                && let Some(other) = data.items.iter_mut().find(|other| {
                    other.in_trash()
                        && !other.only_here
                        && is_same_code(
                            &other.body,
                            &body.service,
                            &body.account,
                            body.secret.bytes(),
                            &body.options,
                        )
                })
            {
                other.body.raise_counter(&body);
                bring_back(other, now_ms);
                let stays = other.id.clone();
                hold_in_backup(data, &stays, id, edits);
                return false;
            }
            let is_copy = double.is_none();
            let stays = double.unwrap_or_else(|| {
                let copy = StoredItem::kept_here(new_id(), body, now_ms, edits);
                let id = copy.id.clone();
                data.items.push(copy);
                id
            });
            hold_in_backup(data, &stays, id, edits);
            is_copy
        }
        // Costs nothing to make again. With another one of that name the codes stay together.
        Record::Group(body) => {
            if let Some(other) = data.group_named(&body.name).map(|group| group.id.clone()) {
                move_codes(data, id, &other);
            }
            false
        }
        // Nobody sees it, but a newer version of the app can show it later.
        Record::Other => {
            data.sync.others.push(StoredOther {
                id: new_id(),
                record,
                sync: Bytes::default(),
                gone_at_ms: Some(now_ms),
            });
            false
        }
    }
}
