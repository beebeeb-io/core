//! The day of older photos goes into their own record, a page at a time.

use std::sync::{Mutex, MutexGuard};

use beebeeb_api::{
    ApiError,
    routes::files::{self as api, ClientDate, MoveClientDate, MoveClientDates, MovedClientDates},
};
use beebeeb_core::{encrypt::add_owner_name_day, hash::sha256, sync::SyncStore};
use beebeeb_store::{DAY_LOST_PREFIX, Store};
use uuid::Uuid;

use crate::{Client, ClientError, Session, TransportError, files::timestamp_ms};

/// The value of a [`DAY_LOST_PREFIX`] row once the server skipped the file, and once it refused to give it. The store
/// notes a file with `1`.
const SKIPPED_ONCE: &[u8] = b"2";
const REFUSED: &[u8] = b"3";
/// Files of that list one start looks at.
const LOST_ROWS: usize = 100;

/// What one call takes.
const BATCH_ROWS: usize = 200;
const BATCH_BYTES: usize = 512 * 1024;
/// A row in the call besides its id and its record: the hash, the field names and the punctuation.
const ROW_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatesStep {
    /// Nothing is left.
    Done,
    /// This page is done, there may be another one.
    More,
    /// The server gave no answer or is busy: the same step again, later.
    Waits,
}

/// The rows of one call.
#[derive(Default)]
struct Batch {
    rows: Vec<MoveClientDate>,
    bytes: usize,
}

impl Batch {
    /// `false` when the row does not fit any more. It is not added then.
    fn add(&mut self, row: MoveClientDate) -> bool {
        let bytes = ROW_BYTES + row.id.len() + row.name_encrypted.as_ref().map_or(0, String::len);
        if self.rows.len() == BATCH_ROWS || self.bytes + bytes > BATCH_BYTES {
            return false;
        }
        self.bytes += bytes;
        self.rows.push(row);
        true
    }
}

impl Client {
    /// Puts the day of older photos into their own record, for one page of the account's files.
    /// `after` is `None` at the first step after a start and moves by itself; it stays where it is
    /// at [`DatesStep::Waits`] and at an error. The first step also puts back the days this store
    /// knows and the records lost.
    ///
    /// Nothing changes in `store` but the list of those lost days: the new records come through sync.
    pub async fn move_photo_dates_step(
        &self,
        session: &Session,
        store: &Mutex<Store>,
        after: &mut Option<String>,
    ) -> Result<DatesStep, ClientError> {
        self.work_call()?;
        let generation = self.generation_of(session)?;
        if after.is_none() && self.put_back_lost_days(session, store, generation).await? == DatesStep::Waits {
            return Ok(DatesStep::Waits);
        }

        let page = match self
            .execute_for_generation(&api::client_dates(after.as_deref()), &(), generation)
            .await
        {
            Ok(page) => page,
            Err(error) if no_answer(&error) => return Ok(DatesStep::Waits),
            Err(error) if has_no_such_call(&error) => return Ok(DatesStep::Done),
            Err(error) => return Err(error),
        };
        if page.rows.is_empty() {
            return Ok(DatesStep::Done);
        }

        let mut batch = Batch::default();
        let mut looked_at = None;
        for row in page.rows {
            let id = row.id.clone();
            if let Some(dated) = dated_row(session, row)
                && !batch.add(dated)
                && !batch.rows.is_empty()
            {
                break;
            }
            looked_at = Some(id);
        }
        if !batch.rows.is_empty() {
            match self.send_dates(batch, generation).await {
                Ok(_) => {}
                Err(error) if no_answer(&error) => return Ok(DatesStep::Waits),
                Err(error) => return Err(error),
            }
        }
        *after = looked_at;
        Ok(DatesStep::More)
    }

    /// The days an older app dropped from a record while this store still knows them. A file that is
    /// settled leaves the list; one the server did not answer about stays for the next start.
    async fn put_back_lost_days(
        &self,
        session: &Session,
        store: &Mutex<Store>,
        generation: u64,
    ) -> Result<DatesStep, ClientError> {
        let mut noted = lock(store)?.sync_positions(DAY_LOST_PREFIX).map_err(local)?;
        // New ones first, so that files the server keeps refusing never hold up the rest.
        noted.sort_by(|one, other| one.1.cmp(&other.1));
        let mut batch = Batch::default();
        for (scope, _) in noted.iter().take(LOST_ROWS) {
            let id = &scope[DAY_LOST_PREFIX.len()..];
            let Some(day) = stored_day(store, id)? else {
                self.settle(store, generation, scope)?;
                continue;
            };
            let entry = match self.read_file_row(generation, id).await {
                Ok(entry) => entry,
                // The rest stays too; what was read so far is sent.
                Err(error) if no_answer(&error) => break,
                Err(error) => match status(&error) {
                    Some(404 | 410) => {
                        self.settle(store, generation, scope)?;
                        continue;
                    }
                    Some(status) if status != 401 => {
                        self.mark(store, generation, scope, REFUSED)?;
                        continue;
                    }
                    _ => return Err(error),
                },
            };
            let sealed = entry.name_encrypted.as_deref().and_then(|name| {
                let dated = add_owner_name_day(session.master_key(), id, name, day).ok()?;
                // The same text: the record has a day.
                (dated != name).then(|| (hash(name), dated))
            });
            let Some((was, dated)) = sealed else {
                self.settle(store, generation, scope)?;
                continue;
            };
            let row = MoveClientDate {
                id: id.to_owned(),
                was,
                name_encrypted: Some(dated),
            };
            // A row too large for a call by itself never keeps the others waiting.
            if !batch.add(row) && !batch.rows.is_empty() {
                break;
            }
        }
        if batch.rows.is_empty() {
            return Ok(DatesStep::More);
        }

        let answer = match self.send_dates(batch, generation).await {
            Ok(answer) => answer,
            Err(error) if no_answer(&error) => return Ok(DatesStep::Waits),
            // A refusal, also from a server without these calls: the list stays, and the page is next.
            Err(error) if status(&error).is_some_and(|status| status != 401) => return Ok(DatesStep::More),
            Err(error) => return Err(error),
        };
        for (scope, value) in noted.iter().take(LOST_ROWS) {
            let id = &scope[DAY_LOST_PREFIX.len()..];
            let names = |ids: &[String]| ids.iter().any(|named| named.eq_ignore_ascii_case(id));
            if names(&answer.done) || names(&answer.skipped) && value == SKIPPED_ONCE {
                self.settle(store, generation, scope)?;
            } else if names(&answer.skipped) {
                self.mark(store, generation, scope, SKIPPED_ONCE)?;
            }
        }
        Ok(DatesStep::More)
    }

    async fn send_dates(&self, batch: Batch, generation: u64) -> Result<MovedClientDates, ClientError> {
        let body = MoveClientDates { rows: batch.rows };
        self.execute_for_generation(&api::move_client_dates(), &body, generation)
            .await
    }

    /// Takes one file off the list of lost days.
    fn settle(&self, store: &Mutex<Store>, generation: u64, scope: &str) -> Result<(), ClientError> {
        let mut store = lock(store)?;
        self.same_account(generation)?;
        store.remove_sync_position(scope).map_err(local)?;
        Ok(())
    }

    fn mark(&self, store: &Mutex<Store>, generation: u64, scope: &str, value: &[u8]) -> Result<(), ClientError> {
        let mut store = lock(store)?;
        self.same_account(generation)?;
        store.set_sync_position(scope, value).map_err(local)
    }

    fn same_account(&self, generation: u64) -> Result<(), ClientError> {
        if generation == self.generation() {
            Ok(())
        } else {
            Err(ClientError::StaleAccount)
        }
    }
}

/// The row to send for a file of the page. `None` when its name does not open with a key of the
/// account (a file of a file request, or a member's file in a shared folder) or its date is no day a
/// record can hold.
fn dated_row(session: &Session, row: ClientDate) -> Option<MoveClientDate> {
    let name = row.name_encrypted?;
    let day = timestamp_ms(&row.created_at)?;
    let dated = add_owner_name_day(session.master_key(), &row.id, &name, day).ok()?;
    Some(MoveClientDate {
        id: row.id,
        was: hash(&name),
        name_encrypted: (dated != name).then_some(dated),
    })
}

/// The SHA-256 of a sealed name, in hex.
fn hash(name: &str) -> String {
    sha256(name.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn stored_day(store: &Mutex<Store>, id: &str) -> Result<Option<i64>, ClientError> {
    let Ok(id) = Uuid::parse_str(id) else {
        return Ok(None);
    };
    let store = lock(store)?;
    let node = SyncStore::get_node(&*store, id).map_err(local)?;
    Ok(node.and_then(|node| node.taken_ms))
}

fn lock(store: &Mutex<Store>) -> Result<MutexGuard<'_, Store>, ClientError> {
    store.lock().map_err(|_| ClientError::State)
}

/// The local store could not be read or written.
fn local<E>(_: E) -> ClientError {
    ClientError::State
}

fn status(error: &ClientError) -> Option<u16> {
    match error {
        ClientError::Api(ApiError::Server(error)) => Some(error.status),
        _ => None,
    }
}

fn no_answer(error: &ClientError) -> bool {
    matches!(error, ClientError::Transport(TransportError::Network))
        || status(error).is_some_and(|status| status == 429 || status >= 500)
}

/// A server from before these calls reads the last part of the path as the id of a file.
fn has_no_such_call(error: &ClientError) -> bool {
    matches!(status(error), Some(400 | 404 | 405))
}
