//! What a device remembers: per record the mark beside its body, per account and product the state.
//!
//! Owns: both byte formats. They never leave the device, so a format change is a new version byte with a reader for
//! the old one. Must not: decide anything about a record (that is `reconcile`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::RecordsError;
use crate::seal::{Edit, MAX_BELOW, Product, VERSION, VersionId, new_version};

pub(crate) type Body = Zeroizing<Vec<u8>>;

/// One record as the app stores it. Body and mark are wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    pub id: Uuid,
    /// The product's own bytes; `None`: deleted here.
    pub body: Option<Vec<u8>>,
    /// Bytes of this crate; empty for a new row. They hold readable copies of the last body this device and the account
    /// agreed on and of what was sent since without an answer, also while `body` is `None`: protect them exactly like
    /// `body` (same encryption, same file protection, never in a log).
    pub sync: Vec<u8>,
}

impl Drop for Row {
    fn drop(&mut self) {
        self.body.zeroize();
        self.sync.zeroize();
    }
}

impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Row([REDACTED])")
    }
}

/// A version this device sent and that nobody has answered for: it may be on the account, and somebody may have built on it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Tried {
    pub version: VersionId,
    pub body: Body,
}

/// What this device knows about one record on the account.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The revision to build the next write on; 0: the account does not have it.
    pub revision: i64,
    /// The edit counter of the version on which this device and the account last agreed. Not the highest one ever: after a
    /// restore of the server that can be of another past, far above everything that is written now.
    pub seen: u64,
    /// The highest edit counter this device has sent, also when no answer came. Only to recognise an own write: it is no
    /// part of the next counter.
    pub used: u64,
    /// The body on which this device and the account last agreed.
    pub agreed: Option<Body>,
    /// Every version that what is here came after, the nearest first, `MAX_BELOW` at most. While `agreed` is there, the first
    /// one is its version. This alone tells an old copy from an edit that nobody here has seen, in every store.
    pub known: Vec<VersionId>,
    /// What went out since and got no answer, the newest last, `MAX_TRIED` at most.
    pub tried: Vec<Tried>,
    /// The account does not hold `agreed` (any more), or it has something this app could not take in: it has to be sent, also
    /// when nobody changes it here, and it wins from a delete.
    pub resend: bool,
    /// What the account has need not be built on `agreed`: whoever wrote it may never have seen that. It decides only when
    /// the list in a version is full and cannot say it. Never without `resend`.
    pub forked: bool,
    /// A delete went out and nobody has answered for it. When the person took it back, the account may still do it.
    pub delete_tried: bool,
}

const AGREED: u8 = 1;
const RESEND: u8 = 2;
const FORKED: u8 = 4;
const DELETE_TRIED: u8 = 8;

/// How many unanswered versions keep their body. A run reads before it sends, so one is enough unless a request is on its way
/// for longer than the run that sent it.
const MAX_TRIED: usize = 2;

/// 1 was never released.
const MARK_VERSION: u8 = 2;

/// Reads what `to_bytes` wrote, and nothing else.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], RecordsError> {
        if self.0.len() < count {
            return Err(RecordsError::BadState);
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RecordsError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn count(&mut self, most: usize) -> Result<usize, RecordsError> {
        let [count] = self.array()?;
        let count = usize::from(count);
        if count > most {
            return Err(RecordsError::BadState);
        }
        Ok(count)
    }
}

impl Mark {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, RecordsError> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let mut rest = Bytes(bytes);
        if rest.array()? != [MARK_VERSION] {
            return Err(RecordsError::BadState);
        }
        let revision = i64::from_be_bytes(rest.array()?);
        let seen = u64::from_be_bytes(rest.array()?);
        let used = u64::from_be_bytes(rest.array()?);
        let [flags] = rest.array()?;
        let mut known = Vec::new();
        for _ in 0..rest.count(MAX_BELOW)? {
            known.push(rest.array()?);
        }
        let mut tried = Vec::new();
        for _ in 0..rest.count(MAX_TRIED)? {
            let version = rest.array()?;
            let length = usize::try_from(u32::from_be_bytes(rest.array()?)).map_err(|_| RecordsError::BadState)?;
            tried.push(Tried {
                version,
                body: Zeroizing::new(rest.take(length)?.to_vec()),
            });
        }
        let agreed = (flags & AGREED != 0).then(|| Zeroizing::new(rest.0.to_vec()));
        if revision < 0
            || flags & !(AGREED | RESEND | FORKED | DELETE_TRIED) != 0
            || (agreed.is_none() && !rest.0.is_empty())
            || (agreed.is_some() && known.is_empty())
        {
            return Err(RecordsError::BadState);
        }
        Ok(Self {
            revision,
            seen,
            used,
            agreed,
            known,
            tried,
            resend: flags & RESEND != 0,
            forked: flags & FORKED != 0,
            delete_tried: flags & DELETE_TRIED != 0,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        if *self == Self::default() {
            return Vec::new();
        }
        let bodies: usize = self.tried.iter().map(|tried| 12 + tried.body.len()).sum();
        // Reserved at once: growing would leave a copy of a body behind.
        let mut out = Vec::with_capacity(
            28 + self.known.len() * size_of::<VersionId>() + bodies + self.agreed.as_ref().map_or(0, |body| body.len()),
        );
        out.push(MARK_VERSION);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.seen.to_be_bytes());
        out.extend_from_slice(&self.used.to_be_bytes());
        let flag = |on: bool, flag: u8| if on { flag } else { 0 };
        out.push(
            flag(self.agreed.is_some(), AGREED)
                | flag(self.resend, RESEND)
                | flag(self.forked, FORKED)
                | flag(self.delete_tried, DELETE_TRIED),
        );
        // Both lists are short: `MAX_BELOW` and `MAX_TRIED`. A body that was sent fits in an envelope.
        out.push(self.known.len() as u8);
        for version in &self.known {
            out.extend_from_slice(version);
        }
        out.push(self.tried.len() as u8);
        for tried in &self.tried {
            out.extend_from_slice(&tried.version);
            out.extend_from_slice(&(tried.body.len() as u32).to_be_bytes());
            out.extend_from_slice(&tried.body);
        }
        if let Some(body) = &self.agreed {
            out.extend_from_slice(body);
        }
        out
    }

    /// The version of `agreed`.
    pub(crate) fn agreed_version(&self) -> Option<VersionId> {
        self.agreed.as_ref().and(self.known.first().copied())
    }

    /// `edit` is on the account at this revision, and what is here came after it. Nothing older is waiting for an answer then:
    /// a write is only taken on top of the version it names.
    pub(crate) fn agree(&mut self, edit: &Edit, revision: i64) {
        let tried = self.tried.iter().rev().map(|tried| tried.version);
        let mut known = Vec::with_capacity(MAX_BELOW);
        let mut add = |id: VersionId| {
            if known.len() < MAX_BELOW && !known.contains(&id) {
                known.push(id);
            }
        };
        add(edit.version);
        tried.for_each(&mut add);
        // Two pasts can come together here, so the nearest of both go first.
        for at in 0..MAX_BELOW {
            for past in [&edit.below, &self.known] {
                if let Some(id) = past.get(at) {
                    add(*id);
                }
            }
        }
        self.known = known;
        self.tried.clear();
        self.revision = revision;
        self.seen = edit.counter;
        self.agreed = Some(edit.body.clone());
        self.resend = false;
        self.forked = false;
        self.delete_tried = false;
    }

    /// What `body` is sent as, and the mark remembers that it went out. `as_it_was`: it is `agreed`, nothing else went out
    /// since, and the account has nothing in its place. Then it is the same version again. In every other case it is a new
    /// one, also when it says what `agreed` says: sent over something older under its old name, it would be older than that
    /// for whoever took the other one in.
    pub(crate) fn send(
        &mut self,
        body: &Body,
        as_it_was: bool,
        account: i64,
        device: Uuid,
    ) -> Result<Edit, RecordsError> {
        // What went out last and is sent once more keeps its name: it may have arrived.
        let last = self.tried.last().filter(|tried| tried.body == *body);
        let (version, counter) = match (last, self.agreed_version()) {
            (Some(last), _) => (last.version, self.next_counter(account)),
            (None, Some(agreed)) if as_it_was => (agreed, self.seen.max(1)),
            _ => (new_version()?, self.next_counter(account)),
        };
        let tried = self.tried.iter().rev().map(|tried| &tried.version);
        let mut below: Vec<VersionId> = Vec::with_capacity(MAX_BELOW);
        for id in tried.chain(&self.known) {
            if below.len() < MAX_BELOW && *id != version && !below.contains(id) {
                below.push(*id);
            }
        }
        self.used = self.used.max(counter);
        if self.agreed_version() != Some(version) {
            self.tried.retain(|tried| tried.version != version);
            if self.tried.len() == MAX_TRIED {
                self.tried.remove(0);
            }
            self.tried.push(Tried {
                version,
                body: body.clone(),
            });
        }
        Ok(Edit {
            counter,
            device,
            version,
            below,
            body: body.clone(),
        })
    }

    /// The account did not take this version, and has `current`. When that is not built on it, it never was on the account:
    /// it must not push what may have arrived out of `tried`.
    pub(crate) fn refused(&mut self, version: VersionId, current: Option<&Edit>) {
        let arrived = current.is_some_and(|edit| {
            let agreed = self.agreed_version();
            edit.version == version
                || edit.below.contains(&version)
                // A full list may have dropped it, unless it still goes back to what both agreed on.
                || (edit.below.len() == MAX_BELOW && !agreed.is_some_and(|agreed| edit.below.contains(&agreed)))
        });
        if !arrived {
            self.tried.retain(|tried| tried.version != version);
        }
    }

    /// The counter of the next edit this device sends. `account` is the highest revision this device ever saw there: it
    /// keeps the counter going up when a record was deleted and comes back.
    ///
    /// `used` stays out of it. With it an edit that is refused again and again (read only, a full account) would get a
    /// higher counter in every run, far above the revision of the account; after a delete the real new edit of another
    /// device, which starts at that revision, would then look old. Without it a counter is never above the revision its
    /// version is stored at, so whatever is written later has a higher one.
    fn next_counter(&self, account: i64) -> u64 {
        let account = u64::try_from(account).unwrap_or(0);
        self.seen.max(account).saturating_add(1)
    }
}

/// A row with its mark read.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Local {
    pub body: Option<Body>,
    pub mark: Mark,
}

impl Local {
    pub(crate) fn from_row(row: &Row) -> Result<Self, RecordsError> {
        Ok(Self {
            body: row.body.clone().map(Zeroizing::new),
            mark: Mark::from_bytes(&row.sync)?,
        })
    }

    pub(crate) fn to_row(&self, id: Uuid) -> Row {
        Row {
            id,
            body: self.body.as_ref().map(|body| body.to_vec()),
            sync: self.mark.to_bytes(),
        }
    }

    /// Somebody changed or deleted it here since this device and the account agreed. A row without a body exists only to
    /// have its delete sent.
    pub(crate) fn edited(&self) -> bool {
        self.body.is_none() || self.body != self.mark.agreed
    }

    /// Changed or deleted here, or put back to what both agreed on after a change or a delete went out that nobody answered
    /// for. The account may have that change, so putting it back is a change too: it is sent, and the answer settles it.
    pub(crate) fn changed(&self) -> bool {
        self.edited()
            || self.mark.delete_tried
            || self
                .mark
                .tried
                .iter()
                .any(|tried| Some(&tried.body) != self.body.as_ref())
    }

    /// The account does not have this row as it is here, or nobody knows whether it does.
    pub(crate) fn waiting(&self) -> bool {
        self.changed() || self.mark.resend
    }

    /// Made and deleted here before the account ever heard of it. `resend` without anything agreed: the account has this
    /// record, only not in a form this app could take in, so the delete has to go out.
    pub(crate) fn never_left(&self) -> bool {
        self.body.is_none()
            && self.mark.revision == 0
            && self.mark.used == 0
            && self.mark.agreed.is_none()
            && !self.mark.resend
    }

    /// The account does not have it any more, and it should get it (again) as new. The counters stay, and so does the
    /// body both sides agreed on: it tells what was changed here since. When another device brings the record back
    /// first, only the list in that version can tell whether it is built on it.
    pub(crate) fn as_new(&mut self) {
        self.mark.revision = 0;
        self.mark.resend = self.mark.agreed.is_some();
        self.mark.forked = self.mark.resend;
        // A delete that is still on its way names a revision that is gone.
        self.mark.delete_tried = false;
    }
}

/// Whether the account does not have this row as it is now. A row whose mark cannot be read counts as waiting.
pub fn row_waiting(row: &Row) -> bool {
    Local::from_row(row).map_or(true, |local| local.waiting())
}

/// A store as a read from 0 found it: which one, and when the account was last emptied.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Found {
    /// `None`: the account never stored anything here.
    pub store: Option<Uuid>,
    pub wiped_at: Option<String>,
}

impl Found {
    /// Whether everything that was in `before` is gone and this is a new filling: somebody emptied the account since, or
    /// there was nothing in it.
    pub(crate) fn replaces(&self, before: &Self) -> bool {
        self.store != before.store && (before.store.is_none() || self.wiped_at != before.wiped_at)
    }
}

/// This device asked to empty the account and has no answer yet.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Emptying {
    /// Whether it wants to send its own again after it.
    pub send_again: bool,
    /// What it asked to empty.
    pub of: Found,
}

/// Per account and product. Holds no key and nothing a record says.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct State {
    v: u8,
    /// Random, made with the state: sync off and on again is another state, also when nothing else differs.
    tag: Uuid,
    /// Goes up with every write, so that a run sees that another one was here.
    turn: u64,
    pub account: String,
    pub product: String,
    /// The store the revisions in the marks belong to, and when it was emptied as far as this device knows. In a first
    /// read it is there from the first page that gave a row a mark.
    pub known: Found,
    /// What the last read that came to an end found, also when it ended in a question. The base for emptying the account.
    pub found: Option<Found>,
    /// `next_since` of the last page; `None`: everything has to be read (again). Only to send back.
    pub since: Option<i64>,
    /// The counter of the account at the end of the last complete read.
    pub read_to: i64,
    /// The highest counter of the account this device has ever seen, of any store.
    pub counter: i64,
    /// The highest counter this device has seen in the store `known`. A page of that store below it: the server went back
    /// in time and does not say so. Not `counter`: a read from 0 brings this one down to what the server has now.
    #[serde(default)]
    pub top: i64,
    /// The account was emptied elsewhere and the person has not answered yet.
    pub asks: bool,
    pub emptying: Option<Emptying>,
    /// `RecordsKey::check` of the key this state was made with.
    pub key: String,
    /// This key has opened or sealed something that is on the account.
    pub proven: bool,
    /// The newest envelope version the app could read when it last read.
    pub reads: u8,
    /// On the account and not opened, with their revision.
    pub unreadable: BTreeMap<Uuid, i64>,
    /// On the account and of a newer envelope version.
    pub newer: BTreeMap<Uuid, i64>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("State([REDACTED])")
    }
}

const STATE_VERSION: u8 = 1;

impl State {
    pub(crate) fn new(account: &str, product: &Product, key: String) -> Self {
        Self {
            v: STATE_VERSION,
            tag: Uuid::new_v4(),
            turn: 0,
            account: account.to_owned(),
            product: product.as_str().to_owned(),
            known: Found::default(),
            found: None,
            since: None,
            read_to: 0,
            counter: 0,
            top: 0,
            asks: false,
            emptying: None,
            key,
            proven: false,
            reads: VERSION,
            unreadable: BTreeMap::new(),
            newer: BTreeMap::new(),
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, RecordsError> {
        let state: Self = serde_json::from_slice(bytes).map_err(|_| RecordsError::BadState)?;
        if state.v != STATE_VERSION {
            return Err(RecordsError::BadState);
        }
        Ok(state)
    }

    fn to_bytes(&self) -> Result<Vec<u8>, RecordsError> {
        serde_json::to_vec(self).map_err(|_| RecordsError::Trouble)
    }

    /// The bytes to store. Every state that is stored differs from the one before it.
    pub(crate) fn next_bytes(&mut self) -> Result<Vec<u8>, RecordsError> {
        self.turn = self.turn.wrapping_add(1);
        self.to_bytes()
    }

    /// The store `known` says to be at this counter.
    pub(crate) fn saw(&mut self, revision: i64) {
        self.counter = self.counter.max(revision);
        self.top = self.top.max(revision);
    }

    /// `known` is another store from here on, or the same one after everything was read.
    pub(crate) fn starts_at(&mut self, revision: i64) {
        self.counter = self.counter.max(revision);
        self.top = revision;
    }

    /// Only everything from 0 tells what is on the account: before the first read, with another key, or when the app has
    /// learned to read what it could not read then.
    pub(crate) fn needs_everything(&self, key: &str) -> bool {
        self.known.store.is_none()
            || self.since.unwrap_or(0) <= 0
            || self.key != key
            || (self.reads < VERSION && !self.newer.is_empty())
    }

    pub(crate) fn belongs_to(&self, account: &str, product: &Product) -> bool {
        self.account == account && self.product == product.as_str()
    }

    /// Whether this record is on the account but closed to this app.
    pub(crate) fn closed(&self, id: Uuid) -> bool {
        self.unreadable.contains_key(&id) || self.newer.contains_key(&id)
    }

    pub(crate) fn forget_closed(&mut self, id: Uuid) {
        self.unreadable.remove(&id);
        self.newer.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(agreed: Option<&[u8]>) -> Mark {
        Mark {
            revision: 41,
            seen: 7,
            used: 9,
            agreed: agreed.map(|body| Zeroizing::new(body.to_vec())),
            known: vec![[7; 8], [5; 8]],
            ..Mark::default()
        }
    }

    fn body(text: &[u8]) -> Body {
        Zeroizing::new(text.to_vec())
    }

    fn tried(text: &[u8]) -> Tried {
        Tried {
            version: [8; 8],
            body: body(text),
        }
    }

    #[test]
    fn a_mark_comes_back_and_a_damaged_one_does_not() {
        let again = Mark {
            resend: true,
            ..mark(Some(b"body"))
        };
        let forked = Mark {
            forked: true,
            ..again.clone()
        };
        let out = Mark {
            tried: vec![tried(b""), tried(b"sent")],
            delete_tried: true,
            ..mark(Some(b"body"))
        };
        let full = Mark {
            known: (0..MAX_BELOW).map(|n| [n as u8; 8]).collect(),
            ..out.clone()
        };
        for mark in [
            out.clone(),
            full,
            mark(None),
            mark(Some(b"")),
            mark(Some(b"body")),
            again,
            forked,
            Mark::default(),
        ] {
            assert!(Mark::from_bytes(&mark.to_bytes()).unwrap() == mark);
        }
        assert!(Mark::default().to_bytes().is_empty());
        let good = mark(None).to_bytes();
        let mut version = good.clone();
        version[0] = 1;
        let mut flag = good.clone();
        flag[25] = 16;
        let mut many = good.clone();
        many[26] = 17;
        let mut nothing_known = good[..26].to_vec();
        nothing_known[25] = AGREED;
        nothing_known.extend_from_slice(&[0, 0, 1]);
        let mut cut = out.to_bytes();
        cut.truncate(28 + 16 + 12 + 5);
        let mut negative = good.clone();
        negative[1] = 0xff;
        let mut longer = good.clone();
        longer.push(1);
        for bad in [
            &good[..10],
            &version,
            &flag,
            &negative,
            &longer,
            &many,
            &nothing_known,
            &cut,
        ] {
            assert!(Mark::from_bytes(bad).is_err());
        }
    }

    #[test]
    fn the_next_counter_passes_what_was_seen_and_counted_and_not_what_was_only_tried() {
        assert_eq!(mark(None).used, 9);
        assert_eq!(mark(None).next_counter(0), 8);
        assert_eq!(mark(None).next_counter(40), 41);
        assert_eq!(Mark::default().next_counter(0), 1);
        let last = Mark {
            seen: u64::MAX,
            ..Mark::default()
        };
        assert_eq!(last.next_counter(0), u64::MAX);
    }

    #[test]
    fn what_is_sent_names_everything_below_it_and_is_remembered_until_an_answer() {
        let me = Uuid::from_bytes([1; 16]);
        let mut mark = mark(Some(b"a"));
        let past = mark.known.clone();
        let first = mark.send(&body(b"b"), false, 0, me).unwrap();
        assert_eq!((first.counter, &first.below), (8, &past));
        assert_eq!(mark.used, 9);
        // The same once more is the same version, a next one is built on it, and the oldest makes room.
        assert_eq!(mark.send(&body(b"b"), false, 0, me).unwrap(), first);
        assert_eq!(mark.tried.len(), 1);
        let second = mark.send(&body(b"c"), false, 20, me).unwrap();
        assert_eq!((second.counter, second.below[0]), (21, first.version));
        assert_eq!(second.below[1..], past);
        let third = mark.send(&body(b"d"), false, 20, me).unwrap();
        assert_eq!(mark.tried.len(), MAX_TRIED);
        assert!(mark.tried.iter().all(|tried| tried.version != first.version));

        mark.agree(&third, 50);
        assert!(mark.tried.is_empty());
        assert_eq!(mark.known[..2], [third.version, second.version]);
        assert!(past.iter().all(|id| mark.known.contains(id)));
        assert_eq!((mark.revision, mark.seen, mark.used), (50, 21, 21));
        // As it was: the same version, and no try that is worth remembering.
        let again = mark.send(&body(b"d"), true, 99, me).unwrap();
        assert_eq!((again.version, again.counter), (third.version, 21));
        assert!(!again.below.contains(&third.version) && mark.tried.is_empty());
        // Over something the account has: another version, on top of the first.
        let over = mark.send(&body(b"d"), false, 99, me).unwrap();
        assert_ne!(over.version, third.version);
        assert_eq!((over.counter, over.below[0]), (100, third.version));
        // And once more as it was: not the old name, because the new one is built on that.
        assert_eq!(mark.send(&body(b"d"), true, 99, me).unwrap().version, over.version);
    }

    #[test]
    fn two_edits_that_say_the_same_are_two_versions() {
        let me = Uuid::from_bytes([1; 16]);
        let send = || mark(Some(b"a")).send(&body(b"b"), false, 0, me).unwrap();
        let (one, other) = (send(), send());
        assert_eq!((one.counter, &one.body), (other.counter, &other.body));
        assert_ne!(one.version, other.version);
    }

    #[test]
    fn what_was_refused_makes_no_room_for_itself() {
        let me = Uuid::from_bytes([1; 16]);
        let current = |below: Vec<VersionId>| Edit {
            counter: 9,
            device: Uuid::nil(),
            version: [90; 8],
            below,
            body: body(b"theirs"),
        };
        let mut start = mark(Some(b"a"));
        let agreed = start.known[0];
        let arrived = start.send(&body(b"b"), false, 0, me).unwrap().version;
        let refused = start.send(&body(b"c"), false, 0, me).unwrap().version;
        let left = |current: Option<Edit>| {
            let mut mark = start.clone();
            mark.refused(refused, current.as_ref());
            mark.tried.iter().map(|tried| tried.version).collect::<Vec<_>>()
        };
        assert_eq!(left(None), [arrived]);
        assert_eq!(left(Some(current(vec![arrived, agreed]))), [arrived]);
        assert_eq!(left(Some(current(vec![refused, agreed]))), [arrived, refused]);
        // A list that is full and does not reach what both agreed on cannot say it.
        let mut full: Vec<VersionId> = (0..MAX_BELOW).map(|n| [200 + n as u8; 8]).collect();
        assert_eq!(left(Some(current(full.clone()))), [arrived, refused]);
        full[MAX_BELOW - 1] = agreed;
        assert_eq!(left(Some(current(full))), [arrived]);
    }

    #[test]
    fn two_pasts_come_together_with_the_nearest_of_both_first() {
        let past = |from: u8| (0..MAX_BELOW as u8).map(|n| [from + n; 8]).collect::<Vec<_>>();
        let mut mark = Mark {
            known: past(0),
            ..mark(Some(b"a"))
        };
        let edit = Edit {
            counter: 3,
            device: Uuid::nil(),
            version: [99; 8],
            below: past(100),
            body: body(b"x"),
        };
        mark.agree(&edit, 4);
        assert_eq!(mark.known.len(), MAX_BELOW);
        assert_eq!(mark.known[..5], [edit.version, [100; 8], [0; 8], [101; 8], [1; 8]]);
        // The counter of this version, also when an earlier one was higher.
        assert_eq!(mark.seen, 3);
    }

    #[test]
    fn what_was_put_back_after_an_unanswered_change_or_delete_waits() {
        let row = |mark: Mark| Local {
            body: Some(body(b"a")),
            mark,
        };
        assert!(!row(mark(Some(b"a"))).waiting());
        let changed = Mark {
            tried: vec![tried(b"b")],
            ..mark(Some(b"a"))
        };
        assert!(row(changed.clone()).changed() && !row(changed).edited());
        let deleted = Mark {
            delete_tried: true,
            ..mark(Some(b"a"))
        };
        assert!(row(deleted.clone()).changed() && !row(deleted).edited());
    }

    #[test]
    fn a_delete_of_what_this_app_could_not_take_in_is_sent() {
        let mut row = Local {
            body: None,
            mark: Mark::default(),
        };
        assert!(row.never_left());
        row.mark.resend = true;
        assert!(!row.never_left() && row.waiting());
    }

    #[test]
    fn what_the_account_lost_is_sent_again_also_when_an_edit_is_taken_back() {
        let body = |text: &[u8]| Some(Zeroizing::new(text.to_vec()));
        let mut row = Local {
            body: body(b"b"),
            mark: mark(Some(b"a")),
        };
        row.as_new();
        row.body = body(b"a");
        assert!(row.waiting() && !row.edited() && row.mark.forked);
        assert_eq!((row.mark.revision, row.mark.seen, row.mark.used), (0, 7, 9));
    }

    #[test]
    fn waiting_follows_from_the_bytes() {
        let row = |body: Option<&[u8]>, mark: Mark| Row {
            id: Uuid::nil(),
            body: body.map(<[u8]>::to_vec),
            sync: mark.to_bytes(),
        };
        assert!(!row_waiting(&row(Some(b"a"), mark(Some(b"a")))));
        assert!(row_waiting(&row(Some(b"b"), mark(Some(b"a")))));
        assert!(row_waiting(&row(Some(b"a"), mark(None))));
        assert!(row_waiting(&row(None, mark(Some(b"a")))));
        assert!(row_waiting(&row(None, mark(None))));
        let again = Mark {
            resend: true,
            ..mark(Some(b"a"))
        };
        assert!(row_waiting(&row(Some(b"a"), again)));
        let mut damaged = row(Some(b"a"), mark(Some(b"a")));
        damaged.sync = vec![9];
        assert!(row_waiting(&damaged));
    }

    #[test]
    fn a_state_comes_back_and_another_version_does_not() {
        let product = Product::new("example").unwrap();
        let mut state = State::new("account", &product, "k".into());
        state.unreadable.insert(Uuid::from_bytes([1; 16]), 4);
        state.since = Some(12);
        let bytes = state.next_bytes().unwrap();
        assert!(State::from_bytes(&bytes).unwrap() == state);
        assert_ne!(state.next_bytes().unwrap(), bytes);
        assert!(State::new("account", &product, "k".into()) != State::new("account", &product, "k".into()));
        assert!(state.belongs_to("account", &product));
        assert!(!state.belongs_to("other", &product));
        assert!(!state.belongs_to("account", &Product::new("chat").unwrap()));
        assert!(State::from_bytes(b"{}").is_err());
        state.v = 2;
        assert!(State::from_bytes(&state.to_bytes().unwrap()).is_err());
    }
}
