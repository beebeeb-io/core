//! One run: read what changed on the account, take it in, send what changed here.
//!
//! Owns: the order of asking, storing and sending, and every limit on what an account or a server can make a run do.
//! Must not: change anything for good before the app says that it was stored. A `commit` works on a copy of what the run
//! knows, so it can be asked again after a transaction that failed, and a run that is dropped anywhere loses nothing:
//!
//! - what an answer said is stored together with the place to go on reading from;
//! - the counter of an edit is stored before the edit goes out, so a write whose answer got lost is recognised later;
//! - every state that is stored differs from the one before, so a run notices another process, a sign-out or another
//!   account before it stores or sends anything more.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use uuid::Uuid;

use crate::RecordsError;
use crate::local::{Emptying, Found, Local, Mark, Row, State};
use crate::reconcile::{Effect, Merge, Theirs, reconcile};
use crate::seal::{Edit, MAX_BODY_BYTES, Product, RecordsKey, VERSION, envelope_size, seal};
use crate::table::{Commit, Table};
use crate::wire::{self, Answer, Arrival, BatchAnswer, Entry, Page, Request, What};

/// How often everything is read again in one run.
const MAX_RESYNCS: u8 = 3;
/// How often one request is tried, and the waits in between.
const TRIES: usize = 4;
const WAITS: [u32; TRIES - 1] = [2, 5, 15];
/// How often a run waits because the server asked for it, and for how long.
const MAX_RATE_WAITS: u8 = 5;
const DEFAULT_WAIT_SECS: u64 = 30;
const MAX_WAIT_SECS: u64 = 300;
/// How often one record is sent in a run before it waits for the next one.
const MAX_ROUNDS: u8 = 5;
/// A server that keeps a run busy for ever is left at some point.
const MAX_REQUESTS: u32 = 1_000;
/// Ten times what an account can hold.
const MAX_READ: usize = 50_000;
/// The limits of one batch.
const MAX_ENTRIES: usize = 200;
const MAX_BATCH_BYTES: usize = 700 * 1024;

pub struct RunConfig {
    pub account_id: String,
    pub product: Product,
    /// A random id, made and kept on this device.
    pub device_id: Uuid,
    /// Shared, so that a product that runs often keeps one key and derives it once.
    pub key: Arc<RecordsKey>,
}

impl std::fmt::Debug for RunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunConfig([REDACTED])")
    }
}

/// What the app does next.
#[derive(Clone)]
pub enum Step {
    /// Send it on the session of this run's account, then `answer`, or `failed` when there was no answer. When another
    /// account is signed in by now, or nobody: do not send it, drop the run. Look every time, also after a `Wait`.
    Send(Request),
    /// Read the state and these rows (`None`: all of them), `commit`, write, then `stored`; in one transaction.
    Store {
        ids: Option<Vec<Uuid>>,
    },
    /// Wait, then `next`.
    Wait {
        seconds: u32,
    },
    Done(Report),
}

impl std::fmt::Debug for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(request) => write!(f, "Send({request:?})"),
            Self::Store { .. } => f.write_str("Store([REDACTED])"),
            Self::Wait { seconds } => write!(f, "Wait({seconds})"),
            Self::Done(report) => write!(f, "Done({report:?})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub outcome: Outcome,
    /// On this device. `removed` counts what came in `Commit::gone`.
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    /// Changed on both sides.
    pub merged: u32,
    /// Changes and deletes the account took.
    pub sent: u32,
    /// Changes of this device the account does not have yet.
    pub waiting: u32,
    /// On the account, not opened with this key.
    pub unreadable: u32,
    /// On the account, written by a newer app.
    pub needs_update: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    UpToDate,
    /// Read, but may not write: no plan, or a frozen account.
    ReadOnly {
        code: String,
    },
    /// May not even read.
    Refused {
        code: String,
    },
    SignedOut,
    /// Another device emptied the account; the person has to say what should happen here. Nothing was sent.
    EmptiedElsewhere {
        missing: u32,
    },
    /// This device asked to empty the account in order to stop using it, no answer came, and it was emptied. Nothing was
    /// sent, also when another device filled it again.
    Emptied,
    /// The account is full; what is waiting stays here.
    LimitReached,
    /// Nothing on the account opens with this key. Nothing was sent.
    KeyChanged,
    /// Tried several times.
    Offline,
    Trouble {
        code: String,
    },
}

impl Outcome {
    fn trouble(code: &str) -> Self {
        Self::Trouble { code: code.to_owned() }
    }
}

#[derive(Clone, Default)]
struct Counts {
    added: u32,
    changed: u32,
    removed: u32,
    merged: u32,
    sent: u32,
}

impl Counts {
    fn add(&mut self, effect: Effect) {
        match effect {
            Effect::Nothing | Effect::CannotMerge => {}
            Effect::Added => self.added += 1,
            Effect::Changed => self.changed += 1,
            Effect::Gone => self.removed += 1,
            Effect::Merged => self.merged += 1,
        }
    }
}

/// What a read from 0 has shown of a record so far.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Open,
    Deleted,
    Unreadable(i64),
    Newer(i64),
}

/// Where reading is.
#[derive(Clone, Default)]
struct Reading {
    /// From 0: at the end it is known what the account does not have.
    full: bool,
    since: i64,
    /// Of a read from 0: the store of its first page.
    found: Option<Found>,
    shown: BTreeMap<Uuid, Shown>,
    opened: bool,
    records: usize,
}

impl Reading {
    fn everything() -> Self {
        Self {
            full: true,
            ..Self::default()
        }
    }

    fn since(since: i64) -> Self {
        Self {
            since,
            ..Self::default()
        }
    }
}

/// A row that waits to be sent, as the last look at all rows saw it.
#[derive(Clone)]
struct Queued {
    id: Uuid,
    delete: bool,
    size: usize,
}

/// Everything a `commit` may change. It becomes true with `stored`.
#[derive(Clone)]
struct Progress {
    state: State,
    /// The state as it is in the storage of the app.
    stored: Option<Vec<u8>>,
    reading: Reading,
    queue: VecDeque<Queued>,
    waiting: BTreeSet<Uuid>,
    rounds: BTreeMap<Uuid, u8>,
    /// Records that wait for the next run.
    skipped: BTreeSet<Uuid>,
    max_entries: usize,
    counts: Counts,
    no_room: bool,
    trouble: Option<&'static str>,
}

/// One entry of a batch that was sent.
struct Sent {
    id: Uuid,
    /// `None`: a delete.
    edit: Option<Edit>,
}

enum Asked {
    Page,
    Batch(Vec<Sent>),
}

/// Where the run is.
enum At {
    /// Before anything: does the stored state still fit, and what is waiting here.
    Begin,
    Ask(Asked, Request),
    Wait {
        seconds: u32,
        told: bool,
        then: (Asked, Request),
    },
    Page(Page),
    /// Look at all rows for something to send.
    Plan,
    Batch(Vec<Sent>, BatchAnswer),
    Done(Report),
    /// While an answer is worked on; never seen from outside.
    Busy,
}

/// Where the run goes once a `commit` is stored.
enum Next {
    Read,
    Plan,
    Send(Vec<Sent>, Request),
    End(Outcome),
}

/// See `README.md`, "One run".
pub struct Run {
    product: Product,
    device_id: Uuid,
    key: Arc<RecordsKey>,
    progress: Progress,
    at: At,
    pending: Option<(Progress, Next)>,
    resyncs: u8,
    /// Tries of the open request that failed.
    failures: usize,
    rate_waits: u8,
    requests: u32,
}

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Run([REDACTED])")
    }
}

impl Run {
    /// `state` is what the app stored after the last run; `None` before the first one.
    pub fn new(config: RunConfig, state: Option<&[u8]>) -> Result<Self, RecordsError> {
        let RunConfig {
            account_id,
            product,
            device_id,
            key,
        } = config;
        if account_id.is_empty() || device_id.is_nil() || *key.product() != product {
            return Err(RecordsError::BadInput);
        }
        let check = key.check();
        let known = match state {
            Some(bytes) => {
                let known = State::from_bytes(bytes)?;
                if !known.belongs_to(&account_id, &product) {
                    return Err(RecordsError::OtherAccount);
                }
                known
            }
            None => State::new(&account_id, &product, check.clone()),
        };
        let reading = if known.needs_everything(&check) {
            Reading::everything()
        } else {
            Reading::since(known.since.unwrap_or(0))
        };
        Ok(Self {
            product,
            device_id,
            key,
            progress: Progress {
                state: known,
                stored: state.map(<[u8]>::to_vec),
                reading,
                queue: VecDeque::new(),
                waiting: BTreeSet::new(),
                rounds: BTreeMap::new(),
                skipped: BTreeSet::new(),
                max_entries: MAX_ENTRIES,
                counts: Counts::default(),
                no_room: false,
                trouble: None,
            },
            at: At::Begin,
            pending: None,
            resyncs: 0,
            failures: 0,
            rate_waits: 0,
            requests: 0,
        })
    }

    /// What to do now. The same step comes again until it was answered; after a `Wait` comes the request it was for.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Step {
        if let At::Wait { seconds, told, .. } = &mut self.at {
            if !*told {
                *told = true;
                return Step::Wait { seconds: *seconds };
            }
            if let At::Wait {
                then: (asked, request), ..
            } = std::mem::replace(&mut self.at, At::Busy)
            {
                self.at = At::Ask(asked, request);
            }
        }
        match &self.at {
            At::Begin | At::Plan => Step::Store { ids: None },
            At::Ask(_, request) => Step::Send(request.clone()),
            At::Page(page) if self.progress.reading.full && !page.has_more => Step::Store { ids: None },
            At::Page(page) => Step::Store {
                ids: Some(page.arrivals.iter().map(|arrival| arrival.id).collect()),
            },
            At::Batch(sent, _) => {
                let mut ids: BTreeSet<Uuid> = sent.iter().map(|sent| sent.id).collect();
                ids.extend(self.progress.next_ids());
                Step::Store {
                    ids: Some(ids.into_iter().collect()),
                }
            }
            At::Done(report) => Step::Done(report.clone()),
            At::Wait { .. } | At::Busy => Step::Done(self.report(Outcome::trouble("server"))),
        }
    }

    // ---- Answers ----

    fn open_request(&mut self) -> Result<(Asked, Request), RecordsError> {
        match std::mem::replace(&mut self.at, At::Busy) {
            At::Ask(asked, request) => Ok((asked, request)),
            other => {
                self.at = other;
                Err(RecordsError::WrongOrder)
            }
        }
    }

    /// The answer to the request of the last `Send`.
    pub fn answer(&mut self, answer: &Answer) -> Result<(), RecordsError> {
        let (asked, request) = self.open_request()?;
        match (answer.status, asked) {
            (429, asked) => self.wait_for_room(asked, request, answer.retry_after_secs),
            (408 | 500..=599, asked) => {
                self.try_again(asked, request, answer.retry_after_secs, Outcome::trouble("server"));
            }
            (200, Asked::Page) => self.on_page(answer),
            (200, Asked::Batch(sent)) => self.on_batch(sent, answer),
            (401, _) => self.end(Outcome::SignedOut),
            (403, asked) => self.on_refused(&asked, answer),
            (404, _) => self.end(Outcome::Refused {
                code: "not_found".to_owned(),
            }),
            (410, _) => self.read_everything(),
            (413, Asked::Batch(sent)) => self.send_less(&sent),
            (400, _) => self.end(Outcome::trouble("bad_request")),
            _ => self.end(Outcome::trouble("server")),
        }
        Ok(())
    }

    /// There was no answer to the request of the last `Send`. It may have arrived all the same.
    pub fn failed(&mut self) -> Result<(), RecordsError> {
        let (asked, request) = self.open_request()?;
        self.try_again(asked, request, None, Outcome::Offline);
        Ok(())
    }

    /// The very same request once more: a write that did arrive then answers `unchanged`.
    fn try_again(&mut self, asked: Asked, request: Request, retry_after: Option<u64>, last: Outcome) {
        let Some(pause) = WAITS.get(self.failures) else {
            return self.end(last);
        };
        self.failures += 1;
        let seconds = retry_after.map_or(*pause, |asked_for| bounded_wait(asked_for).max(*pause));
        self.wait(seconds, asked, request);
    }

    fn wait_for_room(&mut self, asked: Asked, request: Request, retry_after: Option<u64>) {
        if self.rate_waits == MAX_RATE_WAITS {
            return self.end(Outcome::trouble("rate_limited"));
        }
        self.rate_waits += 1;
        self.wait(bounded_wait(retry_after.unwrap_or(DEFAULT_WAIT_SECS)), asked, request);
    }

    fn wait(&mut self, seconds: u32, asked: Asked, request: Request) {
        if self.count_request() {
            self.at = At::Wait {
                seconds,
                told: false,
                then: (asked, request),
            };
        }
    }

    fn on_refused(&mut self, asked: &Asked, answer: &Answer) {
        let code = wire::error_code(answer).unwrap_or_else(|| "refused".to_owned());
        // Reading worked a moment ago. Without a plan the deletes went through before this, so what waits now are changes;
        // while the account is frozen the deletes wait too.
        let may_read =
            matches!(asked, Asked::Batch(_)) && matches!(code.as_str(), "product_not_enabled" | "account_frozen");
        self.end(if may_read {
            Outcome::ReadOnly { code }
        } else {
            Outcome::Refused { code }
        });
    }

    fn on_page(&mut self, answer: &Answer) {
        let Some(page) = wire::page(&self.key, answer) else {
            return self.end(Outcome::trouble("server"));
        };
        let Progress { state, reading, .. } = &mut self.progress;
        // Another store than the one this read is in: what was read before does not belong to it.
        let same_store = if reading.full {
            reading.found.get_or_insert_with(|| page.found.clone()).store == page.found.store
        } else {
            state.known.store == page.found.store
        };
        // The same store with a lower counter than this device saw in it: put back to an earlier moment. What was written after
        // that moment is missing there, and only a read from 0 shows it.
        let went_back = !reading.full && page.revision < state.top;
        if !same_store || went_back {
            return self.read_everything();
        }
        reading.records += page.arrivals.len();
        // The place to go on from has to move, and only a store has more than one page.
        let stuck = page.has_more && (page.next_since == reading.since || page.found.store.is_none());
        if stuck {
            return self.end(Outcome::trouble("server"));
        }
        if reading.records > MAX_READ || state.unreadable.len() + state.newer.len() > MAX_READ {
            return self.end(Outcome::trouble("too_much"));
        }
        self.at = At::Page(page);
    }

    fn on_batch(&mut self, sent: Vec<Sent>, answer: &Answer) {
        let asked: Vec<(Uuid, bool)> = sent.iter().map(|sent| (sent.id, sent.edit.is_none())).collect();
        let Some(answer) = wire::batch_answer(&self.key, answer, &asked) else {
            return self.end(Outcome::trouble("server"));
        };
        let store = self.progress.state.known.store;
        if store.is_some() && answer.store != store {
            return self.read_everything();
        }
        self.at = At::Batch(sent, answer);
    }

    /// 410, or an answer that says the same.
    fn read_everything(&mut self) {
        if self.resyncs == MAX_RESYNCS {
            return self.end(Outcome::trouble("resync"));
        }
        self.resyncs += 1;
        self.progress.reading = Reading::everything();
        self.progress.queue.clear();
        self.ask_page();
    }

    /// 413 for the whole request: something on the way takes less than the contract says.
    fn send_less(&mut self, sent: &[Sent]) {
        match sent {
            [only] => {
                self.progress.skipped.insert(only.id);
            }
            _ => {
                self.progress.max_entries = (sent.len() / 2).max(1);
                // Nobody looked at these: it is no round of theirs. It ends, because the batch gets smaller every time.
                for sent in sent {
                    if let Some(rounds) = self.progress.rounds.get_mut(&sent.id) {
                        *rounds = rounds.saturating_sub(1);
                    }
                }
            }
        }
        self.at = At::Plan;
    }

    // ---- Asking ----

    fn count_request(&mut self) -> bool {
        if self.requests == MAX_REQUESTS {
            self.end(Outcome::trouble("too_much"));
            return false;
        }
        self.requests += 1;
        true
    }

    fn ask(&mut self, asked: Asked, request: Request) {
        if self.count_request() {
            self.failures = 0;
            self.at = At::Ask(asked, request);
        }
    }

    fn ask_page(&mut self) {
        let Progress { state, reading, .. } = &self.progress;
        let store = match (reading.since, &reading.found) {
            (0, _) => None,
            (_, Some(found)) if reading.full => found.store,
            _ => state.known.store,
        };
        let request = wire::list(&self.product, reading.since, store);
        self.ask(Asked::Page, request);
    }

    fn report(&self, outcome: Outcome) -> Report {
        let Progress {
            state, waiting, counts, ..
        } = &self.progress;
        let size = |size: usize| u32::try_from(size).unwrap_or(u32::MAX);
        Report {
            outcome,
            added: counts.added,
            changed: counts.changed,
            removed: counts.removed,
            merged: counts.merged,
            sent: counts.sent,
            waiting: size(waiting.len()),
            unreadable: size(state.unreadable.len()),
            needs_update: size(state.newer.len()),
        }
    }

    fn end(&mut self, outcome: Outcome) {
        self.at = At::Done(self.report(outcome));
    }

    // ---- Storing ----

    /// Works out what to write for the last `Store`, from the state and the rows as they are in this transaction. It
    /// changes nothing by itself: call it again when the transaction failed.
    pub fn commit(&mut self, state: Option<&[u8]>, rows: Vec<Row>, merge: &dyn Merge) -> Result<Commit, RecordsError> {
        self.pending = None;
        if !matches!(self.at, At::Begin | At::Page(_) | At::Plan | At::Batch(..)) {
            return Err(RecordsError::WrongOrder);
        }
        if state != self.progress.stored.as_deref() {
            return Err(RecordsError::Superseded);
        }
        let mut progress = self.progress.clone();
        // Marks without a state are of an account that was forgotten, perhaps of another one: they say nothing here.
        let mut table = if progress.stored.is_none() {
            Table::forgotten(&rows)
        } else {
            Table::new(&rows)?
        };
        drop(rows);
        let mut all_rows = true;
        let next = match &self.at {
            At::Page(page) => {
                all_rows = progress.reading.full && !page.has_more;
                self.take_in(&mut progress, &mut table, page, merge)?
            }
            At::Plan => self.plan(&mut progress, &mut table)?,
            At::Batch(sent, answer) => {
                all_rows = false;
                self.settle(&mut progress, &mut table, sent, answer, merge)?
            }
            _ => Next::Read,
        };
        progress.count_waiting(&table, all_rows);
        let changed = table.has_changed() || progress.state != self.progress.state || progress.stored.is_none();
        if changed {
            progress.stored = Some(progress.state.next_bytes()?);
        }
        let commit = table.into_commit(progress.stored.clone());
        self.pending = Some((progress, next));
        Ok(commit)
    }

    /// The transaction of the last `commit` succeeded.
    pub fn stored(&mut self) -> Result<(), RecordsError> {
        let (progress, next) = self.pending.take().ok_or(RecordsError::WrongOrder)?;
        self.progress = progress;
        match next {
            Next::Read => self.ask_page(),
            Next::Plan => self.at = At::Plan,
            Next::Send(sent, request) => self.ask(Asked::Batch(sent), request),
            Next::End(outcome) => self.end(outcome),
        }
        Ok(())
    }

    fn take_in(
        &self,
        p: &mut Progress,
        table: &mut Table,
        page: &Page,
        merge: &dyn Merge,
    ) -> Result<Next, RecordsError> {
        let full = p.reading.full;
        let state = &mut p.state;
        // This device asked to empty the account in order to stop using it, and it was emptied. What is there now came from
        // another device after that: it is not taken in, and nothing of this device goes to it.
        let stopped = |asked: &Emptying| !asked.send_again && page.found.replaces(&asked.of);
        if full && state.emptying.as_ref().is_some_and(stopped) {
            state.found = Some(page.found.clone());
            return Ok(Next::End(Outcome::Emptied));
        }
        let other_past =
            full && state.known.store.is_some() && (page.found.store != state.known.store || page.revision < state.top);
        for arrival in &page.arrivals {
            let shown = Shown::from(arrival);
            if full {
                p.reading.shown.insert(arrival.id, shown);
                p.reading.opened |= shown == Shown::Open;
            } else {
                p.state.closed_or_not(arrival.id, shown);
                p.state.proven |= shown == Shown::Open;
            }
            if let Some(theirs) = theirs(arrival) {
                let row = table.get(arrival.id).cloned();
                let (row, effect) = reconcile(arrival.id, row, theirs, full, other_past, self.device_id, merge);
                p.counts.add(effect);
                if effect == Effect::CannotMerge {
                    p.skipped.insert(arrival.id);
                }
                table.apply(arrival.id, row, effect);
            } else if let Some(mut row) = table.get(arrival.id).filter(|row| row.mark == Mark::default()).cloned() {
                // The account has this record, closed to this app. A delete of it here is not one of a record nobody has.
                row.mark.resend = true;
                table.put(arrival.id, row);
            }
        }
        p.reading.since = page.next_since;
        if full {
            if !page.has_more {
                return self.everything_is_read(p, table, page);
            }
            // The state keeps its `since` until the last page, so a run that is dropped here starts at 0 again. But rows
            // have marks of this store now, and the next read has to know which one that was: without it an account that
            // was emptied meanwhile would look like one that never had them.
            if p.state.known.store.is_none() && p.reading.opened {
                p.state.known = page.found.clone();
                p.state.saw(page.revision);
            }
            return Ok(Next::Read);
        }
        // The answer was about the store this device knows, so an emptying that was asked for did not happen.
        p.state.emptying = None;
        p.state.asks = false;
        p.state.known.wiped_at.clone_from(&page.found.wiped_at);
        p.state.since = Some(page.next_since);
        p.state.saw(page.revision);
        if page.has_more {
            return Ok(Next::Read);
        }
        p.state.read_to = page.revision;
        p.state.found = Some(p.state.known.clone());
        Ok(Next::Plan)
    }

    /// The last page of a read from 0: what the account does not have is known now, and what that means.
    fn everything_is_read(&self, p: &mut Progress, table: &mut Table, page: &Page) -> Result<Next, RecordsError> {
        let check = self.key.check();
        let shown = std::mem::take(&mut p.reading.shown);
        let opened = p.reading.opened;
        let is_empty = shown.values().all(|shown| *shown == Shown::Deleted);
        let state = &mut p.state;
        let had_store = state.known.store.is_some();
        let other_store = had_store && page.found.store != state.known.store;
        // A counter below what this device has seen is a server that went back in time and does not say so.
        let same_past = had_store && !other_store && page.revision >= state.top;
        // Not `saw`: this can be another store than `known` until the end of this function.
        state.counter = state.counter.max(page.revision);
        state.found = Some(page.found.clone());
        state.unreadable.clear();
        state.newer.clear();
        for (id, shown) in &shown {
            state.closed_or_not(*id, *shown);
        }

        if !opened && !state.unreadable.is_empty() && state.newer.is_empty() {
            let worked_before = state.proven && state.key == check;
            state.asks = false;
            state.emptying = None;
            // A key that worked here before: another device has a new one. Emptying the account with the old key would
            // throw away what that device sent.
            return Ok(Next::End(if worked_before {
                Outcome::trouble("old_key")
            } else {
                Outcome::KeyChanged
            }));
        }
        if is_empty && state.emptying.as_ref().is_some_and(|asked| !asked.send_again) {
            return Ok(Next::End(Outcome::Emptied));
        }
        let emptied = other_store && is_empty && page.found.wiped_at != state.known.wiped_at;
        if emptied && state.emptying.is_none() && table.rows().any(|(_, row)| row.body.is_some()) {
            state.asks = true;
            let missing = table
                .rows()
                .filter(|(_, row)| row.body.is_some() && row.mark.agreed.is_some())
                .count();
            return Ok(Next::End(Outcome::EmptiedElsewhere {
                missing: u32::try_from(missing).unwrap_or(u32::MAX),
            }));
        }

        for id in table.ids() {
            let Some(row) = table.get(id).filter(|_| !shown.contains_key(&id)) else {
                continue;
            };
            if row.body.is_none() {
                // Deleted here, and the account does not have it.
                table.remove(id);
            } else if same_past && row.mark.revision > 0 && !row.changed() {
                // This account had it and it was deleted there.
                p.counts.add(Effect::Gone);
                table.gone(id);
            } else {
                let mut row = row.clone();
                row.as_new();
                table.put(id, row);
            }
        }
        state.known = page.found.clone();
        state.starts_at(page.revision);
        state.since = Some(page.next_since);
        state.read_to = page.revision;
        state.proven = opened || (state.proven && state.key == check);
        state.key = check;
        state.reads = VERSION;
        state.asks = false;
        state.emptying = None;
        // Not planned in this transaction: the product can first make one of two rows that turn out to be equal, and then
        // the one that goes is never sent.
        Ok(Next::Plan)
    }

    /// All rows are in the table: what is there to send, and the first batch of it.
    fn plan(&self, p: &mut Progress, table: &mut Table) -> Result<Next, RecordsError> {
        for id in table.ids() {
            if table.get(id).is_some_and(Local::never_left) {
                table.remove(id);
            }
        }
        let mut deletes = VecDeque::new();
        let mut puts = VecDeque::new();
        for (id, row) in table.rows() {
            if !row.waiting() || p.skipped.contains(&id) || p.state.closed(id) {
                continue;
            }
            match &row.body {
                None => deletes.push_back(Queued {
                    id,
                    delete: true,
                    size: 0,
                }),
                Some(body) => puts.push_back(Queued {
                    id,
                    delete: false,
                    size: envelope_size(body.len()),
                }),
            }
        }
        // Deletes make room, and they still work when changes do not.
        deletes.append(&mut puts);
        p.queue = deletes;
        Ok(match self.fill(p, table)? {
            Some((sent, request)) => Next::Send(sent, request),
            None => Next::End(p.outcome()),
        })
    }

    /// The next batch out of the queue, from the rows as they are now. What does not fit the queue any more is left out:
    /// the last look at all rows finds it.
    fn fill(&self, p: &mut Progress, table: &mut Table) -> Result<Option<(Vec<Sent>, Request)>, RecordsError> {
        let mut sent: Vec<Sent> = Vec::new();
        let mut entries: Vec<Entry> = Vec::new();
        let mut bytes = 0usize;
        let mut kind: Option<bool> = None;
        while let Some(queued) = p.queue.front().cloned() {
            if sent.len() >= p.max_entries || kind.is_some_and(|delete| delete != queued.delete) {
                break;
            }
            // Not one of the rows of this transaction: for the next one.
            let Some(row) = table.get(queued.id) else { break };
            if !row.waiting() || row.body.is_none() != queued.delete {
                p.queue.pop_front();
                continue;
            }
            let size = row.body.as_ref().map_or(0, |body| envelope_size(body.len()));
            if !sent.is_empty() && bytes.saturating_add(size) > MAX_BATCH_BYTES {
                break;
            }
            p.queue.pop_front();
            let rounds = p.rounds.entry(queued.id).or_default();
            if *rounds == MAX_ROUNDS || row.body.as_ref().is_some_and(|body| body.len() > MAX_BODY_BYTES) {
                p.skipped.insert(queued.id);
                continue;
            }
            *rounds += 1;
            let mut row = row.clone();
            let base = row.mark.revision;
            // Only as new: over something the account has, what is here has to be newer than that for everybody.
            let as_it_was = base == 0 && !row.changed();
            // What goes out is in the mark before it goes, so that it is known again when its answer gets lost.
            let edit = row
                .body
                .as_ref()
                .map(|body| row.mark.send(body, as_it_was, p.state.counter, self.device_id))
                .transpose()?;
            entries.push(match &edit {
                None => {
                    row.mark.delete_tried = true;
                    Entry::delete(queued.id, base)
                }
                Some(edit) => Entry::put(queued.id, base, &seal(&self.key, queued.id, edit)?),
            });
            sent.push(Sent { id: queued.id, edit });
            table.put(queued.id, row);
            bytes += size;
            kind = Some(queued.delete);
        }
        if sent.is_empty() {
            return Ok(None);
        }
        let request = wire::batch(&self.product, p.state.known.store, &entries).ok_or(RecordsError::Trouble)?;
        Ok(Some((sent, request)))
    }

    /// The answer to a batch, and the next batch.
    fn settle(
        &self,
        p: &mut Progress,
        table: &mut Table,
        sent: &[Sent],
        answer: &BatchAnswer,
        merge: &dyn Merge,
    ) -> Result<Next, RecordsError> {
        p.state.saw(answer.revision);
        if p.state.known.store.is_none() && answer.store.is_some() {
            // The first record of this account made it. `since` stays: only reading moves that.
            p.state.known.store = answer.store;
            p.state.found = Some(p.state.known.clone());
        }
        for (sent, outcome) in sent.iter().zip(&answer.outcomes) {
            let mut row = table.get(sent.id).cloned();
            match outcome {
                wire::Outcome::Stored(revision) => {
                    p.counts.sent += 1;
                    p.state.proven = true;
                    // The row may have changed while the request was on its way: then it differs from this and waits again.
                    if let (Some(mut row), Some(edit)) = (row, &sent.edit) {
                        row.mark.agree(edit, *revision);
                        table.put(sent.id, row);
                    }
                }
                wire::Outcome::Deleted(revision) => {
                    p.counts.sent += 1;
                    p.state.closed_or_not(sent.id, Shown::Deleted);
                    match row {
                        Some(mut row) if row.body.is_some() => {
                            // Put back here in the meantime: the revision of the delete is the base that brings it back.
                            row.mark.revision = *revision;
                            row.mark.agreed = None;
                            row.mark.resend = false;
                            row.mark.forked = false;
                            row.mark.delete_tried = false;
                            table.put(sent.id, row);
                        }
                        _ => table.remove(sent.id),
                    }
                }
                wire::Outcome::Conflict(current) => {
                    let shown = Shown::from(current);
                    p.state.closed_or_not(sent.id, shown);
                    p.state.proven |= shown == Shown::Open;
                    if let Some(theirs) = theirs(current) {
                        if let (Some(row), Some(edit)) = (&mut row, &sent.edit) {
                            row.mark.refused(edit.version, theirs.edit.as_ref());
                        }
                        let (row, effect) = reconcile(sent.id, row, theirs, true, false, self.device_id, merge);
                        p.counts.add(effect);
                        if effect == Effect::CannotMerge {
                            p.skipped.insert(sent.id);
                        }
                        table.apply(sent.id, row, effect);
                    }
                }
                wire::Outcome::TooLarge => {
                    p.skipped.insert(sent.id);
                }
                wire::Outcome::LimitReached => {
                    p.no_room = true;
                    p.skipped.insert(sent.id);
                }
                wire::Outcome::Invalid => {
                    p.trouble = Some("invalid");
                    p.skipped.insert(sent.id);
                }
            }
        }
        Ok(match self.fill(p, table)? {
            Some((sent, request)) => Next::Send(sent, request),
            None => Next::Plan,
        })
    }
}

impl From<&Arrival> for Shown {
    fn from(arrival: &Arrival) -> Self {
        match arrival.what {
            What::Edit(_) => Self::Open,
            What::Deleted => Self::Deleted,
            What::Unreadable => Self::Unreadable(arrival.revision),
            What::Newer => Self::Newer(arrival.revision),
        }
    }
}

/// `None`: it does not open, so there is nothing to compare; both sides stay as they are.
fn theirs(arrival: &Arrival) -> Option<Theirs> {
    let edit = match &arrival.what {
        What::Edit(edit) => Some(edit.clone()),
        What::Deleted => None,
        What::Unreadable | What::Newer => return None,
    };
    Some(Theirs {
        revision: arrival.revision,
        edit,
    })
}

fn bounded_wait(seconds: u64) -> u32 {
    u32::try_from(seconds.clamp(1, MAX_WAIT_SECS)).unwrap_or(u32::MAX)
}

impl State {
    /// Whether a record is on the account and closed to this app, as it was last shown.
    fn closed_or_not(&mut self, id: Uuid, shown: Shown) {
        self.forget_closed(id);
        match shown {
            Shown::Open | Shown::Deleted => {}
            Shown::Unreadable(revision) => {
                self.unreadable.insert(id, revision);
            }
            Shown::Newer(revision) => {
                self.newer.insert(id, revision);
            }
        }
    }
}

impl Progress {
    /// The rows the next batch is made of, as far as the queue knows.
    fn next_ids(&self) -> impl Iterator<Item = Uuid> {
        let kind = self.queue.front().map(|queued| queued.delete);
        let mut bytes = 0usize;
        self.queue
            .iter()
            .take(self.max_entries)
            .take_while(move |queued| {
                let first = bytes == 0;
                bytes = bytes.saturating_add(queued.size);
                Some(queued.delete) == kind && (first || bytes <= MAX_BATCH_BYTES)
            })
            .map(|queued| queued.id)
    }

    fn count_waiting(&mut self, table: &Table, all_rows: bool) {
        if all_rows {
            self.waiting.clear();
        }
        for id in table.left() {
            self.waiting.remove(&id);
        }
        for (id, row) in table.rows() {
            if row.waiting() && !row.never_left() {
                self.waiting.insert(id);
            } else {
                self.waiting.remove(&id);
            }
        }
    }

    /// How a run ends that did what it could.
    fn outcome(&self) -> Outcome {
        match self.trouble {
            Some(code) => Outcome::trouble(code),
            None if self.no_room => Outcome::LimitReached,
            None => Outcome::UpToDate,
        }
    }
}
