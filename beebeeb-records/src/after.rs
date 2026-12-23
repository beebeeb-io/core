//! What happens outside a run: the answer to a question, emptying the account, and forgetting it.
//!
//! Every function works on the state and all rows as they are in one local transaction, and gives what to write there.
//! Each changes the state, so a run that is busy meanwhile stops (`superseded`) before it stores or sends anything more.
//! Must not: remove a body the person did not ask to remove.

use uuid::Uuid;

use crate::RecordsError;
use crate::local::{Emptying, Found, Row, State};
use crate::seal::{Product, RecordsKey, VERSION};
use crate::table::{Commit, Table};
use crate::wire::{self, Answer, Request};

/// Emptying the account: store `state` first, then send `request`, while the account of that state is the one signed in.
pub struct Wipe {
    pub request: Request,
    pub state: Vec<u8>,
}

impl std::fmt::Debug for Wipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wipe([REDACTED])")
    }
}

/// Whether the account has changed since the last complete read, now that it says to be at `revision`. True as well when
/// that is not known.
pub fn behind(state: Option<&[u8]>, revision: i64) -> bool {
    let Some(state) = state.and_then(|bytes| State::from_bytes(bytes).ok()) else {
        return true;
    };
    state.since.is_none() || revision > state.read_to
}

/// The person's answer to `Outcome::EmptiedElsewhere`. `send_again` false: remove here what was removed there; what this
/// device changed and never sent stays, and goes up with the next run.
pub fn answer_emptied(state: Option<&[u8]>, rows: Vec<Row>, send_again: bool) -> Result<Commit, RecordsError> {
    let mut state = State::from_bytes(state.ok_or(RecordsError::BadState)?)?;
    if !state.asks {
        return Err(RecordsError::WrongOrder);
    }
    let mut table = Table::new(&rows)?;
    for id in table.ids() {
        let Some(row) = table.get(id) else { continue };
        if row.body.is_none() || (!send_again && !row.changed()) {
            table.remove(id);
        } else {
            let mut row = row.clone();
            row.as_new();
            table.put(id, row);
        }
    }
    state.known = state.found.clone().unwrap_or_default();
    // Of this store only the next run says how far it is.
    state.top = 0;
    // Another device can have filled it again since: the next run reads everything and joins it.
    state.since = None;
    state.asks = false;
    let bytes = state.next_bytes()?;
    Ok(table.into_commit(Some(bytes)))
}

/// Forget the account and keep every body. The state goes, and with it every delete that was not sent yet.
pub fn start_over(rows: Vec<Row>) -> Commit {
    Table::forgotten(&rows).into_commit(None)
}

/// Remove everything of this product from the account, as the last complete read found it. `BadState`: there was none yet.
/// `send_again`: what this device wants after it; the next run follows it when no answer comes.
pub fn wipe_request(
    product: &Product,
    state: Option<&[u8]>,
    send_again: bool,
    confirm_token: String,
) -> Result<Wipe, RecordsError> {
    let mut state = State::from_bytes(state.ok_or(RecordsError::BadState)?)?;
    if state.product != product.as_str() {
        return Err(RecordsError::OtherAccount);
    }
    let found = state.found.clone().ok_or(RecordsError::BadState)?;
    // An account without a store has nothing to remove, and the server says so whatever store is named. When another
    // device was first, this one does not exist and the answer is 410.
    let store = found.store.unwrap_or(Uuid::nil());
    state.emptying = Some(Emptying { send_again, of: found });
    Ok(Wipe {
        request: wire::wipe(product, store, confirm_token),
        state: state.next_bytes()?,
    })
}

/// After the answer to `wipe_request`. `send_again`: everything of this device goes up again with the next run, under
/// `key`; otherwise as `start_over`.
pub fn after_wipe(
    account_id: &str,
    product: &Product,
    key: &RecordsKey,
    state: Option<&[u8]>,
    rows: Vec<Row>,
    answer: &Answer,
    send_again: bool,
) -> Result<Commit, RecordsError> {
    if account_id.is_empty() || key.product() != product {
        return Err(RecordsError::BadInput);
    }
    let mut state = match state {
        Some(bytes) => State::from_bytes(bytes)?,
        None => State::new(account_id, product, key.check()),
    };
    if !state.belongs_to(account_id, product) {
        return Err(RecordsError::OtherAccount);
    }
    match answer.status {
        200 => {}
        401 => return Err(RecordsError::Unauthorized),
        403 => return Err(RecordsError::Refused),
        410 => return Err(RecordsError::ResyncRequired),
        429 => return Err(RecordsError::RateLimited),
        _ => return Err(RecordsError::Trouble),
    }
    let wiped = wire::wiped(answer).ok_or(RecordsError::Trouble)?;
    if !send_again {
        return Ok(start_over(rows));
    }
    let mut table = Table::new(&rows)?;
    for id in table.ids() {
        let Some(row) = table.get(id) else { continue };
        if row.body.is_none() {
            table.remove(id);
        } else {
            let mut row = row.clone();
            row.as_new();
            table.put(id, row);
        }
    }
    // The answer does not say when it was emptied; the next page does.
    let known = Found {
        store: wiped.store,
        wiped_at: state.known.wiped_at.take(),
    };
    state.known = known.clone();
    state.found = Some(known);
    state.since = Some(wiped.revision);
    state.read_to = wiped.revision;
    state.starts_at(wiped.revision);
    state.asks = false;
    state.emptying = None;
    state.key = key.check();
    state.proven = false;
    state.reads = VERSION;
    state.unreadable.clear();
    state.newer.clear();
    let bytes = state.next_bytes()?;
    Ok(table.into_commit(Some(bytes)))
}
