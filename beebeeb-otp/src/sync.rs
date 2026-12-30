//! Keeping the vault equal with the account.
//!
//! What to read, send, take and store is decided by `beebeeb_records::Run`. This file gives it the vault, one
//! `with_data` for every step that stores, and says in our words how a run ended; `rows` writes down what was decided. A
//! run can be dropped at any moment: what was not answered is simply done again.

mod rows;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use beebeeb_records::{
    Answer, Outcome, RecordsError, RecordsKey, Report, Request, Run, RunConfig, Step, after_wipe, answer_emptied,
    wipe_request,
};
use serde::Deserialize;
use uuid::Uuid;

use self::rows::{Counts, arrived_there, forget, meet_anew, now_met, rows, waiting, write};
use crate::item::{Bytes, OtpSyncOutcome, OtpSyncReport, OtpSyncState, VaultData};
use crate::merge::merge_records;
use crate::time::now_ms;
use crate::vault::OtpVault;
use crate::{OtpError, records_product};

/// The answer of the server when this account may not use the product, or not write.
const NOT_ENABLED: &str = "product_not_enabled";

/// What the app does next.
#[derive(Debug, Clone)]
pub enum OtpSyncStep {
    /// Send it with the session of the account, then call `next` with the answer. When there is none, drop the run.
    Send {
        request: Request,
    },
    /// Wait this long, then call `next(None)`.
    Wait {
        seconds: u32,
    },
    Done {
        report: OtpSyncReport,
    },
}

/// One sync. Call `next` without an answer first, then with the answer to every request.
pub struct OtpSyncRun {
    at: Mutex<At>,
}

enum At {
    Busy(Box<Busy>),
    Done(OtpSyncReport),
}

impl fmt::Debug for OtpSyncRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSyncRun(..)")
    }
}

impl OtpSyncRun {
    /// The next step. Without an answer the last request comes again. After `Done` it stays `Done`.
    pub fn next(&self, answer: Option<Answer>) -> OtpSyncStep {
        let mut at = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        // What stands here while the run works is what stays after a panic: the run is over and its turn given back.
        let broken = At::Done(report(trouble("internal"), Counts::default(), 0, 0));
        match std::mem::replace(&mut *at, broken) {
            At::Busy(mut busy) => {
                let step = busy.next(answer);
                *at = match &step {
                    OtpSyncStep::Done { report } => At::Done(report.clone()),
                    OtpSyncStep::Send { .. } | OtpSyncStep::Wait { .. } => At::Busy(busy),
                };
                step
            }
            At::Done(report) => {
                *at = At::Done(report.clone());
                OtpSyncStep::Done { report }
            }
        }
    }
}

/// A run that is not done.
struct Busy {
    turn: Turn,
    user_id: String,
    run: Run,
    /// The state this run stored last, or found when it began. Another one in the vault: somebody else was here.
    state: Option<Bytes>,
    /// The request that waits for its answer.
    open: Option<Asked>,
    /// The store the last page came from.
    store: Option<String>,
    /// The page to store next is the first one of a read from 0.
    is_first_page: bool,
    /// What `arrived_there` said when the run began.
    arrived_there: Option<BTreeSet<String>>,
    counts: Counts,
}

/// What a request is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// The first page of a read from 0.
    FirstPage,
    Page,
    Batch,
}

impl Asked {
    fn of(request: &Request) -> Self {
        if request.method != "GET" {
            Self::Batch
        } else if request.path.contains("?since=0&") {
            Self::FirstPage
        } else {
            Self::Page
        }
    }
}

/// Why a step was not stored.
enum Stop {
    /// Sync was turned off, another account came, or another run was here since. What is new goes with the next run.
    Replaced,
    /// The bytes of `beebeeb-records` in the vault cannot be used.
    BadState,
    With(&'static str),
}

impl From<OtpError> for Stop {
    fn from(error: OtpError) -> Self {
        match error {
            OtpError::SyncOff => Self::Replaced,
            OtpError::Storage { .. } => Self::With("storage"),
            _ => Self::With("vault"),
        }
    }
}

impl From<RecordsError> for Stop {
    fn from(error: RecordsError) -> Self {
        match error {
            RecordsError::Superseded | RecordsError::OtherAccount => Self::Replaced,
            RecordsError::BadState => Self::BadState,
            error => Self::With(error.code()),
        }
    }
}

impl Busy {
    fn next(&mut self, answer: Option<Answer>) -> OtpSyncStep {
        if let (Some(asked), Some(answer)) = (self.open, answer) {
            if let Err(error) = self.run.answer(&answer) {
                return self.stop(error.into());
            }
            self.open = None;
            if answer.status == 200 && asked != Asked::Batch {
                self.store = store_of(&answer);
                self.is_first_page = asked == Asked::FirstPage;
            }
        }
        loop {
            match self.run.next() {
                Step::Send(request) => {
                    self.open = Some(Asked::of(&request));
                    self.turn.keep(Duration::ZERO);
                    return OtpSyncStep::Send { request };
                }
                Step::Wait { seconds } => {
                    self.turn.keep(Duration::from_secs(u64::from(seconds)));
                    return OtpSyncStep::Wait { seconds };
                }
                Step::Store { ids } => {
                    if let Err(stop) = self.store(ids.as_deref()) {
                        return self.stop(stop);
                    }
                }
                Step::Done(done) => {
                    return match self.finish(&done) {
                        Ok(step) => step,
                        Err(stop) => self.stop(stop),
                    };
                }
            }
        }
    }

    /// Reads rows and state, lets the run decide and writes the answer, all in one write of the vault or not at all.
    fn store(&mut self, ids: Option<&[Uuid]>) -> Result<(), Stop> {
        let Self {
            turn,
            user_id,
            run,
            arrived_there: known,
            counts,
            store,
            is_first_page,
            ..
        } = self;
        let is_first_page = std::mem::take(is_first_page);
        let mut new_counts = *counts;
        let mut new_known = None;
        let stored = turn.vault.with_data(|data| {
            still_ours(data, user_id)?;
            let rows = rows(data, ids)?;
            if known.is_none() {
                new_known = Some(arrived_there(data)?);
            }
            // Nothing is changed yet, so nothing is written when the run refuses.
            let commit = match run.commit(data.sync.state.as_deref(), rows, &merge_records) {
                Ok(commit) => commit,
                Err(error) => return Ok(Err(error)),
            };
            // The account was emptied and filled again: what is here may be there under other ids, as on a first sync.
            // Once per read, or codes that came with an earlier page would count as added here.
            if is_first_page && data.sync.store.is_some() && store.is_some() && data.sync.store != *store {
                meet_anew(data);
                new_known = Some(BTreeSet::new());
            }
            write(data, commit, now_ms(), &mut new_counts)?;
            Ok(Ok(data.sync.state.clone()))
        })?;
        self.state = stored?;
        self.counts = new_counts;
        if new_known.is_some() {
            self.arrived_there = new_known;
        }
        self.run.stored()?;
        Ok(())
    }

    /// Writes down how the run ended.
    fn finish(&mut self, done: &Report) -> Result<OtpSyncStep, Stop> {
        let outcome = outcome_of(&done.outcome);
        let stopped_using = done.outcome == Outcome::Emptied;
        let is_synced = matches!(outcome, OtpSyncOutcome::UpToDate | OtpSyncOutcome::LimitReached);
        // The account was read to the end, so what became of a request to remove the codes is known.
        let is_read = is_synced
            || matches!(
                done.outcome,
                Outcome::ReadOnly { .. } | Outcome::KeyChanged | Outcome::EmptiedElsewhere { .. }
            );
        let waiting = self.turn.vault.with_data(|data| {
            still_ours(data, &self.user_id)?;
            if data.sync.state != self.state {
                return Err(OtpError::SyncOff);
            }
            if stopped_using {
                // This phone took its codes off the account, as the person asked; only the answer got lost. What it knows
                // of the account stays: with it the request can be made again, for what another phone put there since.
                meet_anew(data);
                data.sync.on = false;
                data.sync.outcome = None;
                data.sync.last_synced_ms = None;
                data.sync.leaving = true;
                return waiting(data);
            }
            if is_read {
                data.sync.leaving = false;
            }
            if is_synced {
                data.sync.last_synced_ms = Some(now_ms());
                if self.store.is_some() {
                    data.sync.store.clone_from(&self.store);
                }
                if let Some(ids) = &self.arrived_there {
                    now_met(data, ids);
                }
            }
            // Forgotten now, not when sync goes off: a later run that ends in trouble writes over this outcome.
            if matches!(outcome, OtpSyncOutcome::EmptiedElsewhere | OtpSyncOutcome::KeyChanged) {
                data.sync.last_synced_ms = None;
            }
            data.sync.outcome = Some(outcome.clone());
            waiting(data)
        })?;
        Ok(OtpSyncStep::Done {
            report: report(outcome, self.counts, done.sent, waiting),
        })
    }

    /// Ends a run that could not go on. How the last whole run ended stays what the vault says.
    fn stop(&mut self, stop: Stop) -> OtpSyncStep {
        let state = self.turn.vault.sync_state();
        let outcome = match stop {
            Stop::Replaced => state.outcome.unwrap_or(OtpSyncOutcome::UpToDate),
            Stop::BadState => {
                // The next run then joins this phone and the account as if they meet for the first time.
                let forgotten = self.turn.vault.with_data(|data| {
                    still_ours(data, &self.user_id)?;
                    forget(data)
                });
                trouble(if forgotten.is_ok() { "bad_state" } else { "vault" })
            }
            Stop::With(code) => trouble(code),
        };
        OtpSyncStep::Done {
            report: report(outcome, self.counts, 0, state.waiting),
        }
    }
}

/// `SyncOff` when sync was turned off or went to another account since the run began.
fn still_ours(data: &VaultData, user_id: &str) -> Result<(), OtpError> {
    if data.sync.on && data.sync.user_id.as_deref() == Some(user_id) {
        Ok(())
    } else {
        Err(OtpError::SyncOff)
    }
}

/// This phone goes on with the account after it asked to take its codes off, while nobody knows what became of that or
/// after nothing was removed. The request made here is never sent. Only its state counts: it says "send again", which is
/// what the next run follows, so that run does not stop and asks nothing when it finds the account emptied. A state that
/// cannot be read is left to that run.
fn stay(data: &mut VaultData) {
    data.sync.leaving = false;
    let state = data.sync.state.as_deref();
    if let Ok(wish) = wipe_request(&records_product(), state, true, String::new()) {
        data.sync.state = Some(Bytes::new(wish.state));
    }
}

/// The store a page came from, and nothing else of it. `None` when it names none.
fn store_of(answer: &Answer) -> Option<String> {
    #[derive(Deserialize)]
    struct Page {
        store: Option<String>,
    }

    let page: Page = serde_json::from_str(&answer.body_json).ok()?;
    Uuid::try_parse(&page.store?).ok().map(|store| store.to_string())
}

fn outcome_of(outcome: &Outcome) -> OtpSyncOutcome {
    match outcome {
        // After `Emptied` sync is off and nothing is asked, so there is nothing left to say.
        Outcome::UpToDate | Outcome::Emptied => OtpSyncOutcome::UpToDate,
        Outcome::ReadOnly { code } => OtpSyncOutcome::ReadOnly { reason: code.clone() },
        Outcome::Refused { code } if code == NOT_ENABLED => OtpSyncOutcome::NotEnabled,
        Outcome::Refused { code } => trouble(code),
        Outcome::SignedOut => OtpSyncOutcome::SignedOut,
        Outcome::EmptiedElsewhere { .. } => OtpSyncOutcome::EmptiedElsewhere,
        Outcome::LimitReached => OtpSyncOutcome::LimitReached,
        Outcome::KeyChanged => OtpSyncOutcome::KeyChanged,
        Outcome::Offline => trouble("offline"),
        // The account has a new key and this phone holds the old one: signing in again gives it.
        Outcome::Trouble { code } if code == "old_key" => OtpSyncOutcome::SignedOut,
        Outcome::Trouble { code } => trouble(code),
    }
}

fn trouble(code: &str) -> OtpSyncOutcome {
    OtpSyncOutcome::Trouble { code: code.to_owned() }
}

fn report(outcome: OtpSyncOutcome, counts: Counts, sent: u32, waiting: u32) -> OtpSyncReport {
    OtpSyncReport {
        outcome,
        added: counts.added,
        changed: counts.changed,
        removed: counts.removed,
        sent,
        waiting,
    }
}

// ---- One run at a time ----

/// A run that was silent for this long is taken for dropped: an app that leaves it to its garbage collector may never
/// tell us. Should it go on after all, no harm is done: the run that stores first stands and the other one stops.
const SILENT_FOR: Duration = Duration::from_secs(120);

/// Whose turn it is with a vault.
#[derive(Default)]
pub(crate) struct Turns {
    /// The number of the last run.
    number: u64,
    /// Until when it has the turn; `None` when it gave it back.
    until: Option<Instant>,
}

struct Turn {
    vault: Arc<OtpVault>,
    number: u64,
}

impl Turn {
    /// `SyncBusy` while another run is busy with this vault.
    fn take(vault: &Arc<OtpVault>) -> Result<Self, OtpError> {
        let now = Instant::now();
        let mut turns = turns(vault);
        if turns.until.is_some_and(|until| until > now) {
            return Err(OtpError::SyncBusy);
        }
        turns.number = turns.number.wrapping_add(1);
        turns.until = Some(now + SILENT_FOR);
        Ok(Self {
            vault: Arc::clone(vault),
            number: turns.number,
        })
    }

    /// The run is alive; `wait` is how long it will be silent on purpose.
    fn keep(&self, wait: Duration) {
        let mut turns = turns(&self.vault);
        if turns.number == self.number {
            turns.until = Some(Instant::now() + wait + SILENT_FOR);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut turns = turns(&self.vault);
        if turns.number == self.number {
            turns.until = None;
        }
    }
}

fn turns(vault: &OtpVault) -> MutexGuard<'_, Turns> {
    vault.turns.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- What the vault offers ----

impl OtpVault {
    pub fn sync_state(&self) -> OtpSyncState {
        self.look(|data| OtpSyncState {
            on: data.sync.on,
            user_id: data.sync.user_id.clone(),
            last_synced_ms: data.sync.last_synced_ms,
            waiting: waiting(data).unwrap_or_default(),
            outcome: data.sync.outcome.clone(),
        })
        .unwrap_or_default()
    }

    /// Turns sync on for this account. For the same account as last time it goes on where it was; for another one every
    /// code here counts as new and goes to that account too, so ask the person first. When this phone asked to take its
    /// codes off this account and never heard back, that no longer counts: the next run sends them again if need be.
    pub fn sync_on(&self, user_id: &str) -> Result<(), OtpError> {
        if user_id.is_empty() {
            return Err(OtpError::internal("no user id"));
        }
        self.with_data(|data| {
            if data.sync.user_id.as_deref() != Some(user_id) {
                forget(data)?;
                data.sync.user_id = Some(user_id.to_owned());
            }
            if !data.sync.on {
                if data.sync.leaving {
                    stay(data);
                }
                data.sync.on = true;
                data.sync.outcome = None;
            }
            Ok(())
        })
    }

    /// The codes stay on this phone and on the account, and so does what this phone knows of the account. `last_synced_ms` stays only while
    /// the account still has the codes of that time in a form this phone can open.
    pub fn sync_off(&self) -> Result<(), OtpError> {
        self.with_data(|data| {
            let has_none = matches!(
                data.sync.outcome,
                Some(OtpSyncOutcome::EmptiedElsewhere | OtpSyncOutcome::KeyChanged)
            );
            if data.sync.leaving || has_none {
                data.sync.last_synced_ms = None;
            }
            data.sync.on = false;
            data.sync.outcome = None;
            Ok(())
        })
    }

    /// Starts a run. `SyncOff` when sync is off or on for another account, `SyncBusy` while another run is busy. `key` is
    /// the one of this account and of `records_product`.
    pub fn sync_run(self: &Arc<Self>, user_id: &str, key: Arc<RecordsKey>) -> Result<OtpSyncRun, OtpError> {
        let device_id = Uuid::parse_str(self.device_id()).map_err(|_| OtpError::internal("device id"))?;
        let turn = Turn::take(self)?;
        let (run, state) = self.with_data(|data| {
            still_ours(data, user_id)?;
            let start = |state: Option<&[u8]>| {
                let config = RunConfig {
                    account_id: user_id.to_owned(),
                    product: records_product(),
                    device_id,
                    key: Arc::clone(&key),
                };
                Run::new(config, state)
            };
            let run = match start(data.sync.state.as_deref()) {
                // Of no use to us: what is here and what is on the account meet as if for the first time.
                Err(RecordsError::BadState | RecordsError::OtherAccount) => {
                    forget(data)?;
                    start(None)
                }
                started => started,
            };
            let run = run.map_err(|error| OtpError::internal(error.code()))?;
            Ok((run, data.sync.state.clone()))
        })?;
        Ok(OtpSyncRun {
            at: Mutex::new(At::Busy(Box::new(Busy {
                turn,
                user_id: user_id.to_owned(),
                run,
                state,
                open: None,
                store: None,
                is_first_page: false,
                arrived_there: None,
                counts: Counts::default(),
            }))),
        })
    }

    /// The answer to `OtpSyncOutcome::EmptiedElsewhere`. `keep`: everything stays here and sync goes off. Without it the
    /// codes the account had go here too, at once; what this phone never sent stays and goes with the next run.
    pub fn keep_after_emptied(&self, keep: bool) -> Result<(), OtpError> {
        self.with_data(|data| {
            if keep {
                forget(data)?;
                data.sync.on = false;
                return Ok(());
            }
            if data.sync.state.is_none() {
                clear_emptied(data);
                return Ok(());
            }
            let commit = match answer_emptied(data.sync.state.as_deref(), rows(data, None)?, false) {
                Ok(commit) => commit,
                // Nothing is asked any more: another run found codes on the account again, or this was answered before.
                Err(RecordsError::WrongOrder) => {
                    clear_emptied(data);
                    return Ok(());
                }
                Err(error) => return Err(OtpError::internal(error.code())),
            };
            write(data, commit, now_ms(), &mut Counts::default())?;
            data.sync.outcome = None;
            Ok(())
        })
    }

    /// The request that removes every code from the account, once it is written down that this phone is about to do it.
    /// The token comes from the proof the account itself asks. `SyncFirst`: do a run first.
    pub fn remove_from_account_request(&self, confirm_token: &str, send_again: bool) -> Result<Request, OtpError> {
        self.with_data(|data| {
            let wipe = wipe_request(
                &records_product(),
                data.sync.state.as_deref(),
                send_again,
                confirm_token.to_owned(),
            )
            .map_err(|error| match error {
                // Also what `beebeeb-records` says when this phone never read the account to the end.
                RecordsError::BadState => OtpError::SyncFirst,
                error => OtpError::internal(error.code()),
            })?;
            data.sync.state = Some(Bytes::new(wipe.state));
            data.sync.leaving = !send_again;
            Ok(wipe.request)
        })
    }

    /// Call with the answer to it and the same `send_again`. False: sync goes off, the codes stay here. True: everything
    /// on this phone goes to the account again with the next run. `SyncFirst`: another phone was first and nothing was
    /// removed; the run that has to follow joins both sides and leaves sync on. `Internal` with the code of
    /// `beebeeb-records` for every other refusal; nothing changed here then.
    pub fn removed_from_account(&self, key: &RecordsKey, answer: &Answer, send_again: bool) -> Result<(), OtpError> {
        let is_removed = self.with_data(|data| {
            // Everything was erased here since: there is no account left to do this for.
            let user_id = data.sync.user_id.clone().ok_or(OtpError::SyncOff)?;
            // When the answer is good the account has none of these any more.
            let deletions = std::mem::take(&mut data.sync.deletions);
            let commit = match after_wipe(
                &user_id,
                &records_product(),
                key,
                data.sync.state.as_deref(),
                rows(data, None)?,
                answer,
                send_again,
            ) {
                Ok(commit) => commit,
                Err(RecordsError::ResyncRequired) => {
                    data.sync.deletions = deletions;
                    // Nothing was removed for certain, so the run that follows must not take the account for emptied.
                    if !send_again {
                        stay(data);
                    }
                    return Ok(false);
                }
                Err(error) => return Err(OtpError::internal(error.code())),
            };
            if send_again {
                write(data, commit, now_ms(), &mut Counts::default())?;
                // Another phone can fill the account before this one does.
                meet_anew(data);
                data.sync.outcome = None;
                data.sync.leaving = false;
            } else {
                forget(data)?;
                data.sync.on = false;
            }
            Ok(true)
        })?;
        if is_removed { Ok(()) } else { Err(OtpError::SyncFirst) }
    }
}

/// The question is answered or gone. Any other outcome is news of a later run and stays.
fn clear_emptied(data: &mut VaultData) {
    if data.sync.outcome == Some(OtpSyncOutcome::EmptiedElsewhere) {
        data.sync.outcome = None;
    }
}
