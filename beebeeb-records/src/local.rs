//! What a device remembers: per record the mark beside its body, per account and product the state.
//!
//! Owns: both byte formats. They never leave the device, so a format change is a new version byte with a reader for
//! the old one. Must not: decide anything about a record (that is `reconcile`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::RecordsError;
use crate::seal::{Product, VERSION};

pub(crate) type Body = Zeroizing<Vec<u8>>;

/// One record as the app stores it. Body and mark are wiped on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    pub id: Uuid,
    /// The product's own bytes; `None`: deleted here.
    pub body: Option<Vec<u8>>,
    /// Bytes of this crate; empty for a new row. They hold a readable copy of the last body this device and the account
    /// agreed on, also while `body` is `None`: protect them exactly like `body` (same encryption, same file protection,
    /// never in a log).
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

/// What this device knows about one record on the account.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The revision to build the next write on; 0: the account does not have it.
    pub revision: i64,
    /// The edit counter of the version on which this device and the account last agreed.
    pub seen: u64,
    /// The highest edit counter this device has sent, also when no answer came. Only to recognise an own write: it is no
    /// part of the next counter.
    pub used: u64,
    /// The body on which this device and the account last agreed.
    pub agreed: Option<Body>,
    /// The account does not hold `agreed` (any more): it has to be sent, also when nobody changes it here.
    pub resend: bool,
    /// What the account has need not be built on `agreed`: whoever wrote it may never have seen that. So it is no newer
    /// version of what is here, and `agreed` is no base for a merge. Never without `resend`.
    pub forked: bool,
}

const AGREED: u8 = 1;
const RESEND: u8 = 2;
const FORKED: u8 = 4;

const MARK_VERSION: u8 = 1;
const MARK_HEAD: usize = 1 + 8 + 8 + 8 + 1;

impl Mark {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, RecordsError> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        if bytes.len() < MARK_HEAD || bytes[0] != MARK_VERSION {
            return Err(RecordsError::BadState);
        }
        let number = |at: usize| {
            let mut value = [0u8; 8];
            value.copy_from_slice(&bytes[at..at + 8]);
            value
        };
        let revision = i64::from_be_bytes(number(1));
        let (flags, body) = (bytes[25], &bytes[MARK_HEAD..]);
        let agreed = (flags & AGREED != 0).then(|| Zeroizing::new(body.to_vec()));
        if revision < 0 || flags & !(AGREED | RESEND | FORKED) != 0 || (agreed.is_none() && !body.is_empty()) {
            return Err(RecordsError::BadState);
        }
        Ok(Self {
            revision,
            seen: u64::from_be_bytes(number(9)),
            used: u64::from_be_bytes(number(17)),
            agreed,
            resend: flags & RESEND != 0,
            forked: flags & FORKED != 0,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        if *self == Self::default() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(MARK_HEAD + self.agreed.as_ref().map_or(0, |body| body.len()));
        out.push(MARK_VERSION);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.seen.to_be_bytes());
        out.extend_from_slice(&self.used.to_be_bytes());
        let flag = |on: bool, flag: u8| if on { flag } else { 0 };
        out.push(flag(self.agreed.is_some(), AGREED) | flag(self.resend, RESEND) | flag(self.forked, FORKED));
        if let Some(body) = &self.agreed {
            out.extend_from_slice(body);
        }
        out
    }

    /// The counter of the next edit this device sends. `account` is the highest revision this device ever saw there: it
    /// keeps the counter going up when a record was deleted and comes back.
    ///
    /// `used` stays out of it. With it an edit that is refused again and again (read only, a full account) would get a
    /// higher counter in every run, far above the revision of the account; after a delete the real new edit of another
    /// device, which starts at that revision, would then look old. Without it a counter is never above the revision its
    /// version is stored at, so whatever is written later has a higher one.
    pub(crate) fn next_counter(&self, account: i64) -> u64 {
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

    /// The account does not have this row as it is here.
    pub(crate) fn waiting(&self) -> bool {
        self.edited() || self.mark.resend
    }

    /// Made and deleted here before the account ever heard of it.
    pub(crate) fn never_left(&self) -> bool {
        self.body.is_none() && self.mark.revision == 0 && self.mark.used == 0 && self.mark.agreed.is_none()
    }

    /// The account does not have it any more, and it should get it (again) as new. The counters stay, and so does the
    /// body both sides agreed on: it tells what was changed here since. When another device brings the record back
    /// first, nobody knows whether that is built on it.
    pub(crate) fn as_new(&mut self) {
        self.mark.revision = 0;
        self.mark.resend = self.mark.agreed.is_some();
        self.mark.forked = self.mark.resend;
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
            resend: false,
            forked: false,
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
        for mark in [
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
        version[0] = 2;
        let mut flag = good.clone();
        flag[25] = 8;
        let mut negative = good.clone();
        negative[1] = 0xff;
        let mut longer = good.clone();
        longer.push(1);
        for bad in [&good[..10], &version, &flag, &negative, &longer] {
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
        let product = Product::new("twofa").unwrap();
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
