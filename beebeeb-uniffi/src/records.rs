//! Records that stay the same on every device, for mobile (`beebeeb_records`). Thin: the run, its steps and the
//! promises to the app are in `beebeeb-records/README.md`; this file only converts, and it keeps the run in one
//! place while the app's own merge function is asked. No rule lives here.
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use beebeeb_records::{self as records, Answer, Commit, Merge, Product, RecordsError, RecordsKey, Request, Row, Run};
use uuid::Uuid;

use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse};
use crate::{MasterKeyHandle, SecretBytes};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RecordsFfiError {
    /// `code` is `RecordsError::code()` (`superseded`, `bad_state`, …), never anything of a record or an account.
    #[error("{code}")]
    Records { code: String },
}

impl From<RecordsError> for RecordsFfiError {
    fn from(e: RecordsError) -> Self {
        Self::Records {
            code: e.code().to_owned(),
        }
    }
}

/// What a [`RecordsMerger`] that fails gives: "cannot", the same as `nil`.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RecordsMergeError {
    #[error("cannot_merge")]
    Cannot,
}

/// An exception in the app's function that nobody declared. Its text may hold a record, so it is dropped unread.
impl From<uniffi::UnexpectedUniFFICallbackError> for RecordsMergeError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Cannot
    }
}

/// The app's own rule for a record that both sides changed. Called inside [`RecordsRun::commit`], so inside the app's
/// transaction: do not start another one here, and do not call the run (it answers `wrong_order` meanwhile).
#[uniffi::export(callback_interface)]
pub trait RecordsMerger: Send + Sync {
    /// Bytes in which nothing of either side is lost. `base` is what both started from; nil when that is not known.
    /// Nil or an error as the answer: "cannot" (a newer app wrote it); both stay where they are and the row waits.
    fn merge(
        &self,
        id: String,
        base: Option<Vec<u8>>,
        mine: Vec<u8>,
        theirs: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, RecordsMergeError>;
}

struct MergerAdapter<'a>(&'a dyn RecordsMerger);

impl Merge for MergerAdapter<'_> {
    fn merge(&self, id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
        self.0
            .merge(id.to_string(), base.map(<[u8]>::to_vec), mine.to_vec(), theirs.to_vec())
            .ok()
            .flatten()
    }
}

/// One record as the app stores it: a lower-case UUID (`records_new_id`), the product's bytes (nil: deleted here) and
/// the bytes of this crate (empty for a new row). `sync` holds readable copies of the last body this device and the
/// account agreed on and of what was sent since without an answer, also while `body` is nil: protect it exactly like
/// `body` (same encryption, same file protection, never in a log).
#[derive(uniffi::Record)]
pub struct RecordRow {
    pub id: String,
    pub body: Option<SecretBytes>,
    pub sync: SecretBytes,
}

/// What the app stores in one transaction. `state` nil: remove the state.
#[derive(uniffi::Record)]
pub struct RecordsCommit {
    pub state: Option<Vec<u8>>,
    pub put: Vec<RecordRow>,
    pub remove: Vec<String>,
    /// Deleted on the account and not here, with the last body and an empty `sync`. Take them out of the rows; the
    /// product keeps them in the Trash of this device for a while.
    pub gone: Vec<RecordRow>,
}

/// Emptying the account: store `state` first, then send `request`, while the account of that state is the one signed in.
#[derive(uniffi::Record)]
pub struct RecordsWipe {
    pub request: AuthHttpRequest,
    pub state: Vec<u8>,
}

#[derive(uniffi::Enum)]
pub enum RecordsStep {
    /// Send it with the session of this run's account, then `answer`, or `failed` when no answer came. Another account is
    /// signed in by now, or nobody: do not send it, drop the run. Look every time, also after a `Wait`.
    Send {
        request: AuthHttpRequest,
    },
    /// Read the state and these rows (nil: all rows of this account and product), `commit`, write, then `stored`.
    Store {
        ids: Option<Vec<String>>,
    },
    Wait {
        seconds: u32,
    },
    Done {
        report: RecordsReport,
    },
}

#[derive(uniffi::Record)]
pub struct RecordsReport {
    pub outcome: RecordsOutcome,
    /// On this device. `removed` counts what came in `RecordsCommit.gone`.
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

#[derive(uniffi::Enum)]
pub enum RecordsOutcome {
    UpToDate,
    /// Read, but may not write (`product_not_enabled`, `account_frozen`). What was not sent waits.
    ReadOnly {
        code: String,
    },
    /// May not even read.
    Refused {
        code: String,
    },
    SignedOut,
    /// Another device emptied the account: ask the person, then `records_answer_emptied`. Nothing was sent.
    EmptiedElsewhere {
        missing: u32,
    },
    /// This device asked to empty the account to stop using it, no answer came, and it was emptied: `records_start_over`.
    /// Nothing was sent, also when another device filled it again.
    Emptied,
    /// The account is full; what is waiting stays here.
    LimitReached,
    /// Nothing on the account opens with this key. Nothing was sent.
    KeyChanged,
    Offline,
    Trouble {
        code: String,
    },
}

// ── Conversions ──────────────────────────────────────────────────────────────

/// Only the text this binding itself hands out. An app looks a row up by this text, so another spelling of the same id
/// (upper case) would come back as a row it does not have.
fn id_in(text: &str) -> Result<Uuid, RecordsError> {
    let id = Uuid::try_parse(text).map_err(|_| RecordsError::BadInput)?;
    if id.to_string() == text {
        Ok(id)
    } else {
        Err(RecordsError::BadInput)
    }
}

fn row_in(row: RecordRow) -> Result<Row, RecordsError> {
    let id = id_in(&row.id)?;
    Ok(Row {
        id,
        body: row.body.map(Into::into),
        sync: row.sync.into(),
    })
}

fn rows_in(rows: Vec<RecordRow>) -> Result<Vec<Row>, RecordsError> {
    rows.into_iter().map(row_in).collect()
}

/// `Row` wipes itself on drop, so its bytes are taken out of it.
fn row_out(mut row: Row) -> RecordRow {
    RecordRow {
        id: row.id.to_string(),
        body: row.body.take().map(Into::into),
        sync: std::mem::take(&mut row.sync).into(),
    }
}

fn commit_out(commit: Commit) -> RecordsCommit {
    RecordsCommit {
        state: commit.state,
        put: commit.put.into_iter().map(row_out).collect(),
        remove: commit.remove.iter().map(Uuid::to_string).collect(),
        gone: commit.gone.into_iter().map(row_out).collect(),
    }
}

fn request_out(request: Request) -> AuthHttpRequest {
    AuthHttpRequest {
        method: request.method.to_owned(),
        path: request.path,
        body_json: request.body_json,
        needs_session: true,
        confirm_token: request.confirm_token,
        capabilities: None,
        pilot_key: None,
    }
}

fn answer_in(response: AuthHttpResponse) -> Answer {
    Answer {
        status: response.status,
        body_json: response.body_json,
        retry_after_secs: response.retry_after_secs,
    }
}

fn outcome_out(outcome: records::Outcome) -> RecordsOutcome {
    match outcome {
        records::Outcome::UpToDate => RecordsOutcome::UpToDate,
        records::Outcome::ReadOnly { code } => RecordsOutcome::ReadOnly { code },
        records::Outcome::Refused { code } => RecordsOutcome::Refused { code },
        records::Outcome::SignedOut => RecordsOutcome::SignedOut,
        records::Outcome::EmptiedElsewhere { missing } => RecordsOutcome::EmptiedElsewhere { missing },
        records::Outcome::Emptied => RecordsOutcome::Emptied,
        records::Outcome::LimitReached => RecordsOutcome::LimitReached,
        records::Outcome::KeyChanged => RecordsOutcome::KeyChanged,
        records::Outcome::Offline => RecordsOutcome::Offline,
        records::Outcome::Trouble { code } => RecordsOutcome::Trouble { code },
    }
}

fn step_out(step: records::Step) -> RecordsStep {
    match step {
        records::Step::Send(request) => RecordsStep::Send {
            request: request_out(request),
        },
        records::Step::Store { ids } => RecordsStep::Store {
            ids: ids.map(|ids| ids.iter().map(Uuid::to_string).collect()),
        },
        records::Step::Wait { seconds } => RecordsStep::Wait { seconds },
        records::Step::Done(report) => RecordsStep::Done {
            report: RecordsReport {
                added: report.added,
                changed: report.changed,
                removed: report.removed,
                merged: report.merged,
                sent: report.sent,
                waiting: report.waiting,
                unreadable: report.unreadable,
                needs_update: report.needs_update,
                outcome: outcome_out(report.outcome),
            },
        },
    }
}

/// The key of this product. A handle that was cleared is `bad_input`.
fn key_in(master_key: &MasterKeyHandle, product: &Product) -> Result<RecordsKey, RecordsError> {
    master_key
        .with_key(|master| RecordsKey::derive(master, product))
        .map_err(|_| RecordsError::BadInput)?
}

// ── The run ──────────────────────────────────────────────────────────────────

enum Place {
    /// In a box: moving it moves no copy of the key around.
    Here(Box<Run>),
    /// A `commit` has it. The lock is free meanwhile, so the app's merge function can never wait for it.
    Committing,
    /// A call broke off half-way: the run and its key are gone. The app starts a new one, and nothing is lost.
    Broken,
}

/// The run while a `commit` works with it; it goes back when this is dropped, on every way out.
struct Taken<'a> {
    home: &'a Mutex<Place>,
    run: Option<Box<Run>>,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let place = match self.run.take() {
            Some(run) if !std::thread::panicking() => Place::Here(run),
            _ => Place::Broken,
        };
        *lock(self.home) = place;
    }
}

/// A lock that was left by a panic holds a run that nobody may trust: it is dropped, and the lock works again.
fn lock(place: &Mutex<Place>) -> MutexGuard<'_, Place> {
    if place.is_poisoned() {
        *place.lock().unwrap_or_else(PoisonError::into_inner) = Place::Broken;
        place.clear_poison();
    }
    place.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One run: ask `next`, do what it says, tell it how that went. `beebeeb-records/README.md` has the loop. A run may be
/// dropped at any moment.
#[derive(uniffi::Object)]
pub struct RecordsRun {
    place: Mutex<Place>,
    merger: Box<dyn RecordsMerger>,
}

impl RecordsRun {
    fn with_run(&self, call: impl FnOnce(&mut Run) -> Result<(), RecordsError>) -> Result<(), RecordsFfiError> {
        match &mut *lock(&self.place) {
            Place::Here(run) => Ok(call(run)?),
            Place::Committing => Err(RecordsError::WrongOrder.into()),
            Place::Broken => Err(RecordsError::Trouble.into()),
        }
    }
}

#[uniffi::export]
impl RecordsRun {
    /// `device_id` is a random UUID the app keeps on this device; `state` is what the app stored, nil before the first
    /// run. A state of another account or product is refused (`other_account`).
    #[uniffi::constructor]
    pub fn new(
        account_id: String,
        product: String,
        device_id: String,
        master_key: Arc<MasterKeyHandle>,
        merger: Box<dyn RecordsMerger>,
        state: Option<Vec<u8>>,
    ) -> Result<Arc<Self>, RecordsFfiError> {
        let product = Product::new(&product)?;
        // Never handed back, so the upper-case text of Swift's `UUID` is fine here.
        let device_id = Uuid::try_parse(&device_id).map_err(|_| RecordsError::BadInput)?;
        let key = key_in(&master_key, &product)?;
        let run = Run::new(
            records::RunConfig {
                account_id,
                product,
                device_id,
                key: key.into(),
            },
            state.as_deref(),
        )?;
        Ok(Arc::new(Self {
            place: Mutex::new(Place::Here(Box::new(run))),
            merger,
        }))
    }

    /// What to do now; the same step again until it is answered. While a `commit` is going on: wait a second.
    pub fn next(&self) -> RecordsStep {
        match &mut *lock(&self.place) {
            Place::Here(run) => step_out(run.next()),
            Place::Committing => RecordsStep::Wait { seconds: 1 },
            Place::Broken => RecordsStep::Done {
                report: RecordsReport {
                    outcome: RecordsOutcome::Trouble {
                        code: RecordsError::Trouble.code().to_owned(),
                    },
                    added: 0,
                    changed: 0,
                    removed: 0,
                    merged: 0,
                    sent: 0,
                    waiting: 0,
                    unreadable: 0,
                    needs_update: 0,
                },
            },
        }
    }

    pub fn answer(&self, response: AuthHttpResponse) -> Result<(), RecordsFfiError> {
        let answer = answer_in(response);
        self.with_run(|run| run.answer(&answer))
    }

    /// No answer: no internet, a timeout.
    pub fn failed(&self) -> Result<(), RecordsFfiError> {
        self.with_run(|run| run.failed())
    }

    /// Call it inside the transaction, with the state and the rows read in that transaction. `superseded`: roll back
    /// and drop the run.
    pub fn commit(&self, state: Option<Vec<u8>>, rows: Vec<RecordRow>) -> Result<RecordsCommit, RecordsFfiError> {
        let rows = rows_in(rows)?;
        let run = {
            let mut place = lock(&self.place);
            match std::mem::replace(&mut *place, Place::Committing) {
                Place::Here(run) => run,
                Place::Committing => return Err(RecordsError::WrongOrder.into()),
                Place::Broken => {
                    *place = Place::Broken;
                    return Err(RecordsError::Trouble.into());
                }
            }
        };
        let mut taken = Taken {
            home: &self.place,
            run: Some(run),
        };
        let run = taken.run.as_mut().ok_or(RecordsError::Trouble)?;
        let commit = run.commit(state.as_deref(), rows, &MergerAdapter(&*self.merger))?;
        Ok(commit_out(commit))
    }

    /// The transaction of the last `commit` succeeded.
    pub fn stored(&self) -> Result<(), RecordsFfiError> {
        self.with_run(|run| run.stored())
    }
}

// ── Without a run ────────────────────────────────────────────────────────────

/// The id of a new record. Never use the id of a deleted record again.
#[uniffi::export]
pub fn records_new_id() -> String {
    records::new_id().to_string()
}

/// The longest body a record can have.
#[uniffi::export]
pub fn records_max_body_bytes() -> u32 {
    records::MAX_BODY_BYTES as u32
}

/// The account does not have this row as it is now. True as well for an id that is not one: such a row is never sent.
#[uniffi::export]
pub fn records_row_waiting(row: RecordRow) -> bool {
    row_in(row).map_or(true, |row| records::row_waiting(&row))
}

/// Whether `records.changed` with this revision tells this device something new.
#[uniffi::export]
pub fn records_behind(state: Option<Vec<u8>>, revision: i64) -> bool {
    records::behind(state.as_deref(), revision)
}

/// The person's answer to `EmptiedElsewhere`, over all rows. `send_again` false: remove here what was removed there
/// (own unsent changes stay).
#[uniffi::export]
pub fn records_answer_emptied(
    state: Option<Vec<u8>>,
    rows: Vec<RecordRow>,
    send_again: bool,
) -> Result<RecordsCommit, RecordsFfiError> {
    Ok(commit_out(records::answer_emptied(
        state.as_deref(),
        rows_in(rows)?,
        send_again,
    )?))
}

/// Forget the account and keep every body. A row whose id is not one was never on an account and is left as it is.
#[uniffi::export]
pub fn records_start_over(rows: Vec<RecordRow>) -> RecordsCommit {
    commit_out(records::start_over(
        rows.into_iter().filter_map(|row| row_in(row).ok()).collect(),
    ))
}

/// Remove everything of this product from the account, as the last complete run saw it. The token comes from the
/// step-up. Store the state first, then send the request. `bad_state`: no complete run yet. `send_again` is the same here
/// and in `records_after_wipe`.
#[uniffi::export]
pub fn records_wipe_request(
    product: String,
    state: Option<Vec<u8>>,
    send_again: bool,
    confirm_token: String,
) -> Result<RecordsWipe, RecordsFfiError> {
    let wipe = records::wipe_request(&Product::new(&product)?, state.as_deref(), send_again, confirm_token)?;
    Ok(RecordsWipe {
        request: request_out(wipe.request),
        state: wipe.state,
    })
}

/// After the answer to `records_wipe_request`, over all rows. `send_again`: everything of this device goes up again
/// with the next run; otherwise as `records_start_over`. `resync_required`: another device was first and nothing was
/// removed; start a run.
#[uniffi::export]
pub fn records_after_wipe(
    account_id: String,
    product: String,
    master_key: Arc<MasterKeyHandle>,
    state: Option<Vec<u8>>,
    rows: Vec<RecordRow>,
    response: AuthHttpResponse,
    send_again: bool,
) -> Result<RecordsCommit, RecordsFfiError> {
    let product = Product::new(&product)?;
    let key = key_in(&master_key, &product)?;
    Ok(commit_out(records::after_wipe(
        &account_id,
        &product,
        &key,
        state.as_deref(),
        rows_in(rows)?,
        &answer_in(response),
        send_again,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fails;
    impl RecordsMerger for Fails {
        fn merge(
            &self,
            _: String,
            _: Option<Vec<u8>>,
            _: Vec<u8>,
            _: Vec<u8>,
        ) -> Result<Option<Vec<u8>>, RecordsMergeError> {
            Err(uniffi::UnexpectedUniFFICallbackError::new("an exception with a body in it").into())
        }
    }

    fn run() -> Arc<RecordsRun> {
        RecordsRun::new(
            "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01".into(),
            "example".into(),
            records_new_id().to_uppercase(),
            MasterKeyHandle::from_keychain_bytes(vec![7u8; 32]).unwrap(),
            Box::new(Fails),
            None,
        )
        .unwrap()
    }

    #[test]
    fn a_failing_merger_is_cannot_and_says_nothing() {
        assert_eq!(MergerAdapter(&Fails).merge(Uuid::nil(), None, b"a", b"b"), None);
        assert_eq!(RecordsMergeError::Cannot.to_string(), "cannot_merge");
    }

    #[test]
    fn only_the_spelling_that_comes_back_is_an_id() {
        let id = records_new_id();
        assert!(id_in(&id).is_ok());
        for wrong in [id.to_uppercase(), id.replace('-', ""), String::new()] {
            assert_eq!(id_in(&wrong), Err(RecordsError::BadInput));
        }
    }

    #[test]
    fn a_busy_run_answers_at_once_and_a_broken_one_ends() {
        let run = run();
        *lock(&run.place) = Place::Committing;
        assert!(matches!(run.next(), RecordsStep::Wait { seconds: 1 }));
        assert_eq!(run.stored().unwrap_err().to_string(), "wrong_order");
        assert_eq!(run.commit(None, vec![]).err().unwrap().to_string(), "wrong_order");
        *lock(&run.place) = Place::Broken;
        assert_eq!(run.commit(None, vec![]).err().unwrap().to_string(), "trouble");
        assert!(matches!(run.next(), RecordsStep::Done { .. }));
    }

    #[test]
    fn a_run_comes_back_after_a_refused_commit() {
        let run = run();
        let wrong = RecordRow {
            id: "not an id".into(),
            body: None,
            sync: SecretBytes::default(),
        };
        assert_eq!(run.commit(None, vec![wrong]).err().unwrap().to_string(), "bad_input");
        assert!(matches!(&*lock(&run.place), Place::Here(_)));
        let _ = run.commit(None, vec![]);
        assert!(matches!(&*lock(&run.place), Place::Here(_)));
    }
}
