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
    /// Bytes of this crate; empty for a new row.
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
    /// The highest edit counter the account has shown or confirmed.
    pub seen: u64,
    /// The highest edit counter this device has sent, also when no answer came.
    pub used: u64,
    /// The body on which this device and the account last agreed.
    pub agreed: Option<Body>,
}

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
        let agreed = match (bytes[25], &bytes[MARK_HEAD..]) {
            (0, []) => None,
            (1, body) => Some(Zeroizing::new(body.to_vec())),
            _ => return Err(RecordsError::BadState),
        };
        if revision < 0 {
            return Err(RecordsError::BadState);
        }
        Ok(Self {
            revision,
            seen: u64::from_be_bytes(number(9)),
            used: u64::from_be_bytes(number(17)),
            agreed,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MARK_HEAD + self.agreed.as_ref().map_or(0, |body| body.len()));
        out.push(MARK_VERSION);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.seen.to_be_bytes());
        out.extend_from_slice(&self.used.to_be_bytes());
        match &self.agreed {
            None => out.push(0),
            Some(body) => {
                out.push(1);
                out.extend_from_slice(body);
            }
        }
        out
    }

    /// The counter of the next edit this device sends.
    pub(crate) fn next_counter(&self) -> u64 {
        self.seen.max(self.used).saturating_add(1)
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

    /// The account does not have this row as it is here. A row without a body exists only to have its delete sent.
    pub(crate) fn waiting(&self) -> bool {
        self.body.is_none() || self.body != self.mark.agreed
    }

    /// The account had this row and was emptied since; the person has not said yet what should happen with it.
    pub(crate) fn in_question(&self) -> bool {
        self.mark.revision == 0 && !self.waiting()
    }

    /// Made and deleted here before the account ever heard of it.
    pub(crate) fn never_left(&self) -> bool {
        self.body.is_none() && self.mark.revision == 0 && self.mark.used == 0
    }

    /// The account does not have it any more, and it should get it (again) as new. The counters stay.
    pub(crate) fn as_new(&mut self) {
        self.mark.revision = 0;
        self.mark.agreed = None;
    }
}

/// Whether the account does not have this row as it is now. A row whose mark cannot be read counts as waiting.
pub fn row_waiting(row: &Row) -> bool {
    Local::from_row(row).map_or(true, |local| local.waiting())
}

/// Per account and product. Holds no key and nothing a record says.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub(crate) struct State {
    v: u8,
    pub account: String,
    pub product: String,
    /// `next_since` of the last page; `None`: everything has to be read (again).
    pub since: Option<i64>,
    /// The highest counter of the account this device has seen.
    pub counter: i64,
    pub wiped_at: Option<String>,
    /// Everything was read once. Before that this device cannot know what "missing" means.
    pub known: bool,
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

const STATE_VERSION: u8 = 1;

impl State {
    pub(crate) fn new(account: &str, product: &Product, key: String) -> Self {
        Self {
            v: STATE_VERSION,
            account: account.to_owned(),
            product: product.as_str().to_owned(),
            since: None,
            counter: 0,
            wiped_at: None,
            known: false,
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

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, RecordsError> {
        serde_json::to_vec(self).map_err(|_| RecordsError::Trouble)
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
        }
    }

    #[test]
    fn a_mark_comes_back_and_a_damaged_one_does_not() {
        for mark in [mark(None), mark(Some(b"")), mark(Some(b"body")), Mark::default()] {
            assert!(Mark::from_bytes(&mark.to_bytes()).unwrap() == mark);
        }
        assert!(Mark::from_bytes(&[]).unwrap() == Mark::default());
        let good = mark(None).to_bytes();
        let mut version = good.clone();
        version[0] = 2;
        let mut flag = good.clone();
        flag[25] = 2;
        let mut negative = good.clone();
        negative[1] = 0xff;
        let mut longer = good.clone();
        longer.push(1);
        for bad in [&good[..10], &version, &flag, &negative, &longer] {
            assert!(Mark::from_bytes(bad).is_err());
        }
    }

    #[test]
    fn the_next_counter_passes_what_was_seen_and_what_was_used() {
        assert_eq!(mark(None).next_counter(), 10);
        assert_eq!(Mark::default().next_counter(), 1);
        let last = Mark {
            seen: u64::MAX,
            ..Mark::default()
        };
        assert_eq!(last.next_counter(), u64::MAX);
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
        assert_eq!(State::from_bytes(&state.to_bytes().unwrap()).unwrap(), state);
        assert!(state.belongs_to("account", &product));
        assert!(!state.belongs_to("other", &product));
        assert!(!state.belongs_to("account", &Product::new("chat").unwrap()));
        assert!(State::from_bytes(b"{}").is_err());
        state.v = 2;
        assert!(State::from_bytes(&state.to_bytes().unwrap()).is_err());
    }
}
