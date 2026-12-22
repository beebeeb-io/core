//! Keeping the vault equal with the account.
//!
//! A run makes the requests and reads the answers; the app only sends them. It first reads what changed on the
//! account, then sends what changed here. Every step is stored before the next request, so a run can be dropped at any
//! moment: what was not answered is simply done again. Nothing slow happens while the vault is locked: records are
//! opened and sealed before and after.

mod apply;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::MasterKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use self::apply::{Arrival, Counts, End, Notes, Sent, SentWhat, What, apply, confirm, forget_account, settle, waiting};
use crate::OtpError;
use crate::item::{OtpSyncOutcome, OtpSyncReport, OtpSyncState, Record, VaultData};
use crate::merge::{Arrived, in_question, join_twins};
use crate::seal::{MAX_BODY_BYTES, Opened, PRODUCT, Sealer};
use crate::time::now_ms;
use crate::vault::OtpVault;

const ACCESS_PATH: &str = "/api/v1/products";
const RECORDS_PATH: &str = "/api/v1/records/twofa";
/// How long the answer about access counts. "Read only" is asked again every time: somebody who just paid waits for it.
const ACCESS_FOR_MS: i64 = 60 * 60 * 1000;
/// The most records a page gives.
const PAGE: u32 = 500;
/// The limits of one batch.
const MAX_ENTRIES: usize = 200;
const MAX_BATCH_BYTES: usize = 700 * 1024;
/// How often one record is joined and sent again before it waits for the next run.
const MAX_ROUNDS: u8 = 5;
const MAX_WAITS: u8 = 5;
/// How often reading may start again in one run.
const MAX_RESTARTS: u8 = 3;
const MAX_REQUESTS: u32 = 2_000;
/// The longest wait we ask for; a server that says more is asked again then.
const MAX_WAIT_SECS: u64 = 300;
const DEFAULT_WAIT_SECS: u64 = 30;
/// A run that was given no answer for this long is taken for dropped.
const ABANDONED_AFTER: Duration = Duration::from_secs(120);
/// What this version can read. Higher when it learns a new kind of record: the ones it did not know are then read again.
const READS: u64 = 1;

/// The reason of the server for an account that this product is not open for yet.
const NOT_ENABLED: &str = "not_enabled";

/// One request to send with the session of the account. The path starts with `/api/v1`.
#[derive(Clone)]
pub struct OtpRequest {
    pub method: &'static str,
    pub path: String,
    pub body_json: Option<String>,
    /// For the `X-Confirm-Token` header, once.
    pub confirm_token: Option<Zeroizing<String>>,
}

impl OtpRequest {
    fn get(path: String) -> Self {
        Self {
            method: "GET",
            path,
            body_json: None,
            confirm_token: None,
        }
    }
}

impl fmt::Debug for OtpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// The answer to it. `body_json` is empty when there was none; `retry_after_secs` is the `Retry-After` header.
#[derive(Clone)]
pub struct OtpResponse {
    pub status: u16,
    pub body_json: String,
    pub retry_after_secs: Option<u64>,
}

impl fmt::Debug for OtpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum OtpSyncStep {
    Send {
        request: OtpRequest,
    },
    /// Wait this long, then call `next(None)`.
    Wait {
        seconds: u32,
    },
    Done {
        report: OtpSyncReport,
    },
}

// ---- On the wire ----

#[derive(Deserialize)]
struct Products {
    products: Vec<ProductAccess>,
}

#[derive(Deserialize)]
struct ProductAccess {
    product: String,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct WireRecord {
    id: String,
    revision: u64,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    ciphertext: Option<String>,
}

#[derive(Deserialize)]
struct Page {
    records: Vec<WireRecord>,
    /// Only to give back: while everything is read this is not always a plain revision.
    next_since: u64,
    has_more: bool,
    /// The counter of the account.
    revision: u64,
    #[serde(default)]
    wiped_at: Option<String>,
}

#[derive(Serialize)]
struct Batch {
    entries: Vec<Entry>,
}

#[derive(Serialize)]
struct Entry {
    id: String,
    base_revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delete: Option<bool>,
}

#[derive(Deserialize)]
struct BatchAnswer {
    results: Vec<EntryResult>,
}

#[derive(Deserialize)]
struct EntryResult {
    id: String,
    status: String,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    current: Option<WireRecord>,
}

// ---- The run ----

/// One sync. Call `next` without an answer first, then with the answer to every request.
pub struct OtpSyncRun {
    vault: Arc<OtpVault>,
    run: Mutex<Run>,
}

impl fmt::Debug for OtpSyncRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSyncRun(..)")
    }
}

impl OtpSyncRun {
    /// The next step. Without an answer the last request comes again. After `Done` it stays `Done`.
    pub fn next(&self, response: Option<OtpResponse>) -> OtpSyncStep {
        let mut run = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        run.next(&self.vault, response)
    }
}

struct Run {
    user_id: String,
    sealer: Sealer,
    /// Given back as soon as the run is done: an app can hold on to a finished run for a long time.
    turn: Option<Turn>,
    /// The request without an answer, and what it asks.
    open: Option<(Asked, OtpRequest)>,
    reading: Reading,
    /// Set while the account takes no changes: its reason.
    read_only: Option<String>,
    /// Access was read in this run.
    access_is_fresh: bool,
    /// What was here before reading and what no other phone can have known then.
    unmet: BTreeSet<String>,
    /// What came from the account in this run.
    fresh: BTreeSet<String>,
    rounds: BTreeMap<String, u8>,
    /// Records that wait for the next run.
    skipped: BTreeSet<String>,
    no_room: bool,
    trouble: Option<&'static str>,
    max_entries: usize,
    max_bytes: usize,
    waits: u8,
    restarts: u8,
    requests: u32,
    counts: Counts,
    report: Option<OtpSyncReport>,
}

#[derive(Default)]
struct Reading {
    /// From 0: at the end it is known what the account does not have any more.
    everything: bool,
    since: u64,
    /// The ids on the pages of this read.
    seen: BTreeSet<String>,
    opened: u32,
    unreadable: u32,
    /// The key is the one of the last time.
    key_is_known: bool,
}

enum Asked {
    Access,
    Page,
    Batch(Vec<Sent>),
}

/// Why a run ends before the end.
enum Stop {
    With(OtpSyncOutcome),
    Vault(OtpError),
}

impl From<OtpError> for Stop {
    fn from(error: OtpError) -> Self {
        Self::Vault(error)
    }
}

impl Stop {
    fn trouble(code: &str) -> Self {
        Self::With(OtpSyncOutcome::Trouble { code: code.to_owned() })
    }
}

type Flow = Result<OtpSyncStep, Stop>;

impl Run {
    fn next(&mut self, vault: &OtpVault, response: Option<OtpResponse>) -> OtpSyncStep {
        if let Some(report) = &self.report {
            return OtpSyncStep::Done { report: report.clone() };
        }
        let flow = match (response, self.open.take()) {
            _ if !self.turn.as_ref().is_some_and(Turn::is_ours) => Err(Stop::Vault(OtpError::SyncBusy)),
            (Some(response), Some((asked, request))) => self.answer(vault, asked, request, &response),
            (None, Some((asked, request))) => Ok(self.send(asked, request)),
            (_, None) => self.start(vault),
        };
        match flow {
            Ok(step) => {
                let wait = match &step {
                    OtpSyncStep::Wait { seconds } => Duration::from_secs(u64::from(*seconds)),
                    _ => Duration::ZERO,
                };
                if let Some(turn) = &self.turn {
                    turn.keep(wait);
                }
                step
            }
            Err(stop) => self.end(vault, stop),
        }
    }

    fn send(&mut self, asked: Asked, request: OtpRequest) -> OtpSyncStep {
        self.open = Some((asked, request.clone()));
        OtpSyncStep::Send { request }
    }

    /// As `send`, for a new request. A server that keeps a run busy for ever is left at some point.
    fn ask(&mut self, asked: Asked, request: OtpRequest) -> Flow {
        self.requests += 1;
        if self.requests > MAX_REQUESTS {
            return Err(Stop::trouble("too_long"));
        }
        Ok(self.send(asked, request))
    }

    fn answer(&mut self, vault: &OtpVault, asked: Asked, request: OtpRequest, response: &OtpResponse) -> Flow {
        match response.status {
            401 => return Err(Stop::With(OtpSyncOutcome::SignedOut)),
            429 => {
                self.waits += 1;
                if self.waits > MAX_WAITS {
                    return Err(Stop::trouble("rate_limited"));
                }
                let seconds = response
                    .retry_after_secs
                    .unwrap_or(DEFAULT_WAIT_SECS)
                    .clamp(1, MAX_WAIT_SECS);
                self.open = Some((asked, request));
                return Ok(OtpSyncStep::Wait {
                    seconds: u32::try_from(seconds).unwrap_or(u32::MAX),
                });
            }
            _ => {}
        }
        match asked {
            Asked::Access => self.on_access(vault, response),
            Asked::Page => self.on_page(vault, response),
            Asked::Batch(sent) => self.on_batch(vault, sent, response),
        }
    }

    // ---- Access ----

    fn start(&mut self, vault: &OtpVault) -> Flow {
        let (read_ms, reason) = self.read(vault, |data| {
            (data.sync.access_read_ms, data.sync.read_only_reason.clone())
        })?;
        self.read_only = reason;
        // A clock that was set back makes it old as well.
        let is_new = read_ms.is_some_and(|read| (0..ACCESS_FOR_MS).contains(&now_ms().saturating_sub(read)));
        if is_new && self.read_only.is_none() {
            self.start_reading(vault)
        } else {
            self.ask(Asked::Access, OtpRequest::get(ACCESS_PATH.to_owned()))
        }
    }

    fn on_access(&mut self, vault: &OtpVault, response: &OtpResponse) -> Flow {
        self.access_is_fresh = true;
        let products = match response.status {
            200 => serde_json::from_str::<Products>(&response.body_json).ok(),
            _ => None,
        };
        // Without an answer the last one counts; the records themselves are behind the same gate.
        let Some(products) = products else {
            return self.start_reading(vault);
        };
        let ours = products.products.into_iter().find(|access| access.product == PRODUCT);
        let is_there = ours.is_some();
        let reason = match ours {
            Some(access) if access.access.as_deref() == Some("full") => None,
            Some(access) => Some(
                access
                    .reason
                    .as_deref()
                    .and_then(plain_code)
                    .unwrap_or(NOT_ENABLED)
                    .to_owned(),
            ),
            None => Some(NOT_ENABLED.to_owned()),
        };
        self.read_only.clone_from(&reason);
        self.change(vault, |data| {
            data.sync.access_read_ms = Some(now_ms());
            data.sync.read_only_reason = reason;
        })?;
        if is_there {
            self.start_reading(vault)
        } else {
            Err(Stop::With(OtpSyncOutcome::NotEnabled))
        }
    }

    /// The gate refused a call. Access can have changed since it was read, so it is read once more.
    fn on_refused(&mut self, response: &OtpResponse) -> Flow {
        match error_code(response).as_deref() {
            Some("product_not_enabled") if !self.access_is_fresh => {
                self.ask(Asked::Access, OtpRequest::get(ACCESS_PATH.to_owned()))
            }
            Some("product_not_enabled") => Err(Stop::With(match &self.read_only {
                Some(reason) => read_only_outcome(reason),
                None => OtpSyncOutcome::NotEnabled,
            })),
            Some("session_required" | "unauthorized") => Err(Stop::With(OtpSyncOutcome::SignedOut)),
            _ => Err(Stop::trouble("refused")),
        }
    }

    // ---- Reading ----

    fn start_reading(&mut self, vault: &OtpVault) -> Flow {
        let (since, notes, others, unmet) = self.read(vault, |data| {
            let since = data.sync.next_since;
            // What was written after the last read, no other phone had seen when that read ended.
            let items = data.items.iter().map(|row| (&row.id, row.revision, row.dirty));
            let groups = data.groups.iter().map(|row| (&row.id, row.revision, row.dirty));
            let unmet = items
                .chain(groups)
                .filter(|(_, revision, dirty)| *revision > since || (*revision == 0 && *dirty))
                .map(|(id, ..)| id.clone())
                .collect::<BTreeSet<String>>();
            (since, Notes::of(data), !data.sync.others.is_empty(), unmet)
        })?;
        self.unmet.extend(unmet);
        let key_is_known = notes.key.is_some_and(|key| self.sealer.made(&key));
        let everything = since == 0 || !key_is_known || (others && notes.reads < READS);
        self.read_from(if everything { 0 } else { since }, key_is_known)
    }

    fn read_from(&mut self, since: u64, key_is_known: bool) -> Flow {
        self.reading = Reading {
            everything: since == 0,
            since,
            key_is_known,
            ..Reading::default()
        };
        self.ask_page()
    }

    /// Reads again from the start or from where the vault is now.
    fn restart(&mut self) -> Result<(), Stop> {
        self.restarts += 1;
        if self.restarts > MAX_RESTARTS {
            return Err(Stop::trouble("resync"));
        }
        Ok(())
    }

    fn ask_page(&mut self) -> Flow {
        let path = format!("{RECORDS_PATH}?since={}&limit={PAGE}", self.reading.since);
        self.ask(Asked::Page, OtpRequest::get(path))
    }

    fn on_page(&mut self, vault: &OtpVault, response: &OtpResponse) -> Flow {
        match response.status {
            200 => {}
            403 => return self.on_refused(response),
            404 => return Err(Stop::With(OtpSyncOutcome::NotEnabled)),
            410 => {
                self.restart()?;
                return self.read_from(0, self.reading.key_is_known);
            }
            _ => return Err(Stop::trouble("server")),
        }
        let page: Page = serde_json::from_str(&response.body_json).map_err(|_| Stop::trouble("answer"))?;
        if page.has_more && (page.records.is_empty() || page.next_since == self.reading.since) {
            return Err(Stop::trouble("answer"));
        }

        let mut arrivals = Vec::with_capacity(page.records.len());
        for record in &page.records {
            match self.open_record(record) {
                Some(arrival) => {
                    self.reading.seen.insert(arrival.id.clone());
                    arrivals.push(arrival);
                }
                None => self.trouble = Some("answer"),
            }
        }
        let is_last = !page.has_more;
        if is_last && self.reading.unreadable > 0 && self.reading.opened == 0 {
            if !self.reading.everything {
                // One bad record, or another key? Only all of them together can tell. Nothing of this page is stored.
                self.restart()?;
                return self.read_from(0, self.reading.key_is_known);
            }
            // With the key of the last time a single one is just damaged.
            if self.reading.unreadable > 1 || !self.reading.key_is_known {
                return Err(Stop::With(OtpSyncOutcome::KeyChanged));
            }
        }
        if self.reading.unreadable > 0 {
            self.trouble = Some("unreadable");
        }

        let end = is_last.then(|| End {
            next_since: page.next_since,
            revision: page.revision,
            wiped_at: page.wiped_at.clone(),
        });
        match self.store_page(vault, arrivals, page.next_since, end)? {
            PageStored::Superseded => {
                self.restart()?;
                self.start_reading(vault)
            }
            PageStored::Asks => Err(Stop::With(OtpSyncOutcome::EmptiedElsewhere)),
            PageStored::Yes if is_last => self.send_changes(vault),
            PageStored::Yes => {
                self.reading.since = page.next_since;
                self.ask_page()
            }
        }
    }

    /// Stores a page and the place where the next one starts in one step. While everything is read that place is only
    /// stored with the last page: what the account does not have any more is not known before.
    fn store_page(
        &mut self,
        vault: &OtpVault,
        arrivals: Vec<Arrival>,
        next_since: u64,
        end: Option<End>,
    ) -> Result<PageStored, Stop> {
        let user_id = self.user_id.clone();
        let Self { reading, unmet, .. } = &*self;
        let key_check = if end.is_some() && !reading.key_is_known {
            Some(self.sealer.key_check()?)
        } else {
            None
        };
        let mut fresh = self.fresh.clone();
        let mut counts = self.counts;
        let stored = vault.with_data(|data| {
            still_ours(data, &user_id)?;
            if !reading.everything && data.sync.next_since != reading.since {
                return Ok(PageStored::Superseded);
            }
            let now = now_ms();
            apply(data, arrivals, reading.everything, now, &mut fresh, &mut counts);
            if !reading.everything {
                data.sync.next_since = next_since;
            }
            let Some(end) = end else {
                return Ok(PageStored::Yes);
            };
            if reading.everything {
                let (removed, asks) = settle(data, &reading.seen, &end, now);
                counts.removed = counts.removed.saturating_add(removed);
                if asks {
                    return Ok(PageStored::Asks);
                }
                data.sync.next_since = end.next_since;
                data.sync.wiped_at = end.wiped_at;
                let notes = Notes {
                    key: key_check.or_else(|| Notes::of(data).key),
                    reads: READS,
                };
                notes.write(data);
            }
            let joined = join_twins(data, unmet, &fresh, now);
            counts.added = counts.added.saturating_sub(joined);
            Ok(PageStored::Yes)
        })?;
        self.fresh = fresh;
        self.counts = counts;
        Ok(stored)
    }

    /// `None` when it is no record at all.
    fn open_record(&mut self, record: &WireRecord) -> Option<Arrival> {
        let id = Uuid::parse_str(&record.id).ok()?;
        let what = if record.deleted {
            What::Deleted
        } else {
            let opened = match &record.ciphertext {
                Some(ciphertext) => self.sealer.open(id, ciphertext),
                None => Opened::Unreadable,
            };
            match opened {
                Opened::Unreadable => {
                    self.reading.unreadable = self.reading.unreadable.saturating_add(1);
                    What::Bad
                }
                Opened::Newer => What::Unknown { s: 0 },
                Opened::Damaged => {
                    self.reading.opened = self.reading.opened.saturating_add(1);
                    self.trouble = Some("unreadable");
                    What::Bad
                }
                Opened::Record { s, mine, record } => {
                    self.reading.opened = self.reading.opened.saturating_add(1);
                    match *record {
                        Record::Item(body) => What::Item(Box::new(Arrived { s, mine, body })),
                        Record::Group(body) => What::Group(Box::new(Arrived { s, mine, body })),
                        Record::Other => What::Unknown { s },
                    }
                }
            }
        };
        Some(Arrival {
            id: id.to_string(),
            revision: record.revision,
            what,
        })
    }

    // ---- Sending ----

    fn send_changes(&mut self, vault: &OtpVault) -> Flow {
        loop {
            let waiting = self.read(vault, |data| self.next_to_send(data))?;
            if waiting.is_empty() {
                return Ok(self.finish(vault));
            }
            let mut entries = Vec::with_capacity(waiting.len());
            let mut sent = Vec::with_capacity(waiting.len());
            let mut bytes = 0usize;
            for one in waiting {
                let ciphertext = match &one.what {
                    SentWhat::Delete => None,
                    SentWhat::Item { s, body, .. } => Some((*s, body.to_record()?)),
                    SentWhat::Group { s, body, .. } => Some((*s, body.to_record()?)),
                };
                let ciphertext = match ciphertext {
                    None => None,
                    Some((_, body)) if body.len() > MAX_BODY_BYTES => {
                        self.skip(&one.id, "too_large");
                        continue;
                    }
                    Some((s, body)) => {
                        let envelope = self.sealer.seal(&one.id, s, body)?;
                        bytes = bytes.saturating_add(envelope.len());
                        // The rest goes in the next batch.
                        if bytes > self.max_bytes && !sent.is_empty() {
                            break;
                        }
                        Some(BASE64.encode(envelope))
                    }
                };
                entries.push(Entry {
                    id: one.id.clone(),
                    base_revision: one.base_revision,
                    delete: ciphertext.is_none().then_some(true),
                    ciphertext,
                });
                sent.push(one);
            }
            if sent.is_empty() {
                // All of them were too large, and those are skipped now.
                continue;
            }
            let body = serde_json::to_string(&Batch { entries }).map_err(|_| Stop::trouble("json"))?;
            let request = OtpRequest {
                method: "POST",
                path: format!("{RECORDS_PATH}/batch"),
                body_json: Some(body),
                confirm_token: None,
            };
            return self.ask(Asked::Batch(sent), request);
        }
    }

    /// Deletes first, because they make room, then groups, then codes. Without access only deletes: the server takes
    /// those from everybody, but not together with something else.
    fn next_to_send(&self, data: &VaultData) -> Vec<Sent> {
        let is_free = |id: &str, revision: u64| {
            !self.skipped.contains(id)
                && !(self.no_room && revision == 0)
                // A newer version of the app wrote it: what we would send does not hold its change.
                && data.sync.others.iter().all(|other| other.id != id)
        };
        let deletions = data
            .sync
            .deletions
            .iter()
            .filter(|deletion| !self.skipped.contains(&deletion.id))
            .map(|deletion| Sent {
                id: deletion.id.clone(),
                base_revision: deletion.revision,
                what: SentWhat::Delete,
            });
        let groups = data
            .groups
            .iter()
            .filter(|row| row.dirty && is_free(&row.id, row.revision))
            .map(|row| Sent {
                id: row.id.clone(),
                base_revision: row.revision,
                what: SentWhat::Group {
                    row_s: row.s,
                    s: row.s.max(row.seen_s),
                    body: Box::new(row.body.clone()),
                },
            });
        let items = data
            .items
            .iter()
            .filter(|row| row.dirty && is_free(&row.id, row.revision))
            .map(|row| Sent {
                id: row.id.clone(),
                base_revision: row.revision,
                what: SentWhat::Item {
                    row_s: row.s,
                    s: row.s.max(row.seen_s),
                    body: Box::new(row.body.clone()),
                },
            });
        let mut ids = BTreeSet::new();
        let changes = groups.chain(items).filter(|_| self.read_only.is_none());
        deletions
            .chain(changes)
            // The server refuses a batch that names an id twice.
            .filter(|sent| ids.insert(sent.id.clone()))
            .take(self.max_entries)
            .collect()
    }

    fn on_batch(&mut self, vault: &OtpVault, sent: Vec<Sent>, response: &OtpResponse) -> Flow {
        match response.status {
            200 => {}
            403 => return self.on_refused(response),
            404 => return Err(Stop::With(OtpSyncOutcome::NotEnabled)),
            413 => {
                if let [one] = sent.as_slice() {
                    self.skip(&one.id, "too_large");
                } else {
                    self.max_entries = (sent.len() / 2).max(1);
                    self.max_bytes /= 2;
                }
                return self.send_changes(vault);
            }
            422 => {
                self.no_room = true;
                for one in sent.iter().filter(|one| one.base_revision > 0) {
                    self.skipped.insert(one.id.clone());
                }
                return self.send_changes(vault);
            }
            400 => return Err(Stop::trouble("bad_request")),
            _ => return Err(Stop::trouble("server")),
        }
        let answer: BatchAnswer = serde_json::from_str(&response.body_json).map_err(|_| Stop::trouble("answer"))?;
        let mut results: HashMap<String, EntryResult> = answer
            .results
            .into_iter()
            .filter_map(|result| Some((Uuid::parse_str(&result.id).ok()?.to_string(), result)))
            .collect();

        let mut taken = Vec::new();
        let mut arrivals = Vec::new();
        for one in sent {
            let is_delete = matches!(one.what, SentWhat::Delete);
            let Some(result) = results.remove(&one.id) else {
                self.skip(&one.id, "answer");
                continue;
            };
            match (result.status.as_str(), result.revision) {
                ("stored" | "unchanged", Some(revision)) if !is_delete => taken.push((one, revision)),
                ("deleted" | "not_found", revision) if is_delete => taken.push((one, revision.unwrap_or(0))),
                // It is gone there, and ours is a change of it: it goes again as new.
                ("deleted" | "not_found", _) => {
                    self.count_round(&one.id);
                    arrivals.push(Arrival {
                        id: one.id,
                        revision: 0,
                        what: What::Deleted,
                    });
                }
                ("conflict", _) => match result.current.and_then(|current| self.open_record(&current)) {
                    Some(arrival) if arrival.id == one.id => {
                        self.count_round(&one.id);
                        if matches!(arrival.what, What::Bad) {
                            // Nothing of ours goes over a record we cannot read.
                            self.skip(&one.id, "unreadable");
                        }
                        arrivals.push(arrival);
                    }
                    _ => self.skip(&one.id, "answer"),
                },
                ("limit_reached", _) => {
                    self.no_room = true;
                    self.skipped.insert(one.id);
                }
                ("too_large", _) => self.skip(&one.id, "too_large"),
                ("invalid", _) => self.skip(&one.id, "invalid"),
                _ => self.skip(&one.id, "answer"),
            }
        }

        let user_id = self.user_id.clone();
        let mut fresh = std::mem::take(&mut self.fresh);
        let mut counts = self.counts;
        vault.with_data(|data| {
            still_ours(data, &user_id)?;
            for (one, revision) in taken {
                counts.sent = counts.sent.saturating_add(1);
                confirm(data, one, revision);
            }
            apply(data, arrivals, true, now_ms(), &mut fresh, &mut counts);
            Ok(())
        })?;
        self.fresh = fresh;
        self.counts = counts;
        self.send_changes(vault)
    }

    /// Leaves a record for the next run and says why.
    fn skip(&mut self, id: &str, code: &'static str) {
        self.skipped.insert(id.to_owned());
        self.trouble = Some(code);
    }

    fn count_round(&mut self, id: &str) {
        let rounds = self.rounds.entry(id.to_owned()).or_default();
        *rounds = rounds.saturating_add(1);
        if *rounds > MAX_ROUNDS {
            self.skip(id, "conflict");
        }
    }

    // ---- The end ----

    fn finish(&mut self, vault: &OtpVault) -> OtpSyncStep {
        let outcome = if let Some(reason) = &self.read_only {
            read_only_outcome(reason)
        } else if self.no_room {
            OtpSyncOutcome::LimitReached
        } else if let Some(code) = self.trouble {
            OtpSyncOutcome::Trouble { code: code.to_owned() }
        } else {
            OtpSyncOutcome::UpToDate
        };
        // Everything was read and sent, apart from what cannot be.
        let is_synced = self.read_only.is_none();
        self.close(vault, outcome, is_synced)
    }

    fn end(&mut self, vault: &OtpVault, stop: Stop) -> OtpSyncStep {
        match stop {
            Stop::With(outcome) => self.close(vault, outcome, false),
            // Turned off, another account, or another run took over: the outcome of this one says nothing any more.
            Stop::Vault(OtpError::SyncOff) => self.done(OtpSyncOutcome::Trouble { code: "stopped".into() }, 0),
            Stop::Vault(OtpError::SyncBusy) => self.done(
                OtpSyncOutcome::Trouble {
                    code: "replaced".into(),
                },
                0,
            ),
            Stop::Vault(OtpError::Storage { .. }) => self.done(OtpSyncOutcome::Trouble { code: "storage".into() }, 0),
            Stop::Vault(_) => self.done(OtpSyncOutcome::Trouble { code: "vault".into() }, 0),
        }
    }

    fn close(&mut self, vault: &OtpVault, outcome: OtpSyncOutcome, is_synced: bool) -> OtpSyncStep {
        let kept = outcome.clone();
        let waiting = self.change(vault, |data| {
            data.sync.outcome = Some(kept);
            if is_synced {
                data.sync.last_synced_ms = Some(now_ms());
            }
            waiting(data)
        });
        match waiting {
            Ok(waiting) => self.done(outcome, waiting),
            Err(stop) => self.end(vault, stop),
        }
    }

    fn done(&mut self, outcome: OtpSyncOutcome, waiting: u32) -> OtpSyncStep {
        self.open = None;
        self.turn = None;
        let report = OtpSyncReport {
            outcome,
            added: self.counts.added,
            changed: self.counts.changed,
            removed: self.counts.removed,
            sent: self.counts.sent,
            waiting,
        };
        self.report = Some(report.clone());
        OtpSyncStep::Done { report }
    }

    // ---- The vault ----

    /// What stands in the file now, also when another process wrote it.
    fn read<T>(&self, vault: &OtpVault, read: impl FnOnce(&VaultData) -> T) -> Result<T, Stop> {
        Ok(vault.with_data(|data| {
            still_ours(data, &self.user_id)?;
            Ok(read(data))
        })?)
    }

    fn change<T>(&self, vault: &OtpVault, change: impl FnOnce(&mut VaultData) -> T) -> Result<T, Stop> {
        Ok(vault.with_data(|data| {
            still_ours(data, &self.user_id)?;
            Ok(change(data))
        })?)
    }
}

/// What became of storing a page.
enum PageStored {
    Yes,
    /// Another run read on from here meanwhile.
    Superseded,
    /// The account was emptied: the person has to say what happens here.
    Asks,
}

/// `SyncOff` when sync was turned off or went to another account since the run began.
fn still_ours(data: &VaultData, user_id: &str) -> Result<(), OtpError> {
    if data.sync.on && data.sync.user_id.as_deref() == Some(user_id) {
        Ok(())
    } else {
        Err(OtpError::SyncOff)
    }
}

fn read_only_outcome(reason: &str) -> OtpSyncOutcome {
    if reason == NOT_ENABLED {
        OtpSyncOutcome::NotEnabled
    } else {
        OtpSyncOutcome::ReadOnly {
            reason: reason.to_owned(),
        }
    }
}

/// A code of the server, when it looks like one. Nothing else of an answer is ever stored or shown.
fn plain_code(code: &str) -> Option<&str> {
    let is_plain = (1..=40).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_');
    is_plain.then_some(code)
}

fn error_code(response: &OtpResponse) -> Option<String> {
    let body: Value = serde_json::from_str(&response.body_json).ok()?;
    plain_code(body.get("error")?.as_str()?).map(str::to_owned)
}

// ---- One run at a time ----

/// Whose turn it is per vault, by its place in memory: a run keeps its vault alive, so no two share one.
static TURNS: Mutex<BTreeMap<usize, Held>> = Mutex::new(BTreeMap::new());

struct Held {
    run: Uuid,
    until: Instant,
}

struct Turn {
    vault: usize,
    run: Uuid,
}

impl Turn {
    /// `SyncBusy` while another run is busy with this vault. One that was dropped without telling us (an app that
    /// waits for its garbage collector) loses its turn after a while.
    fn take(vault: &Arc<OtpVault>) -> Result<Self, OtpError> {
        let vault = Arc::as_ptr(vault) as usize;
        let now = Instant::now();
        let mut turns = turns();
        if turns.get(&vault).is_some_and(|held| held.until > now) {
            return Err(OtpError::SyncBusy);
        }
        let run = Uuid::new_v4();
        turns.insert(
            vault,
            Held {
                run,
                until: now + ABANDONED_AFTER,
            },
        );
        Ok(Self { vault, run })
    }

    fn is_ours(&self) -> bool {
        turns().get(&self.vault).is_some_and(|held| held.run == self.run)
    }

    /// The run is alive; `wait` is how long it will be silent on purpose.
    fn keep(&self, wait: Duration) {
        if let Some(held) = turns().get_mut(&self.vault).filter(|held| held.run == self.run) {
            held.until = Instant::now() + wait + ABANDONED_AFTER;
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut turns = turns();
        if turns.get(&self.vault).is_some_and(|held| held.run == self.run) {
            turns.remove(&self.vault);
        }
    }
}

fn turns() -> MutexGuard<'static, BTreeMap<usize, Held>> {
    TURNS.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- What the vault offers ----

impl OtpVault {
    pub fn sync_state(&self) -> OtpSyncState {
        self.look(|data| OtpSyncState {
            on: data.sync.on,
            user_id: data.sync.user_id.clone(),
            last_synced_ms: data.sync.last_synced_ms,
            waiting: waiting(data),
            outcome: data.sync.outcome.clone(),
        })
        .unwrap_or_default()
    }

    /// Turns sync on for this account. For another account than last time every code here counts as new and goes to
    /// that account too: ask the person first.
    pub fn sync_on(&self, user_id: &str) -> Result<(), OtpError> {
        if user_id.is_empty() {
            return Err(OtpError::internal("no user id"));
        }
        self.with_data(|data| {
            if data.sync.user_id.as_deref() != Some(user_id) {
                forget_account(data);
                data.sync.user_id = Some(user_id.to_owned());
            }
            if !data.sync.on {
                data.sync.on = true;
                data.sync.outcome = None;
                data.sync.access_read_ms = None;
            }
            Ok(())
        })
    }

    /// The codes stay on this phone and on the account. What is known of the account is kept, for when it is turned
    /// on again.
    pub fn sync_off(&self) -> Result<(), OtpError> {
        self.with_data(|data| {
            data.sync.on = false;
            data.sync.outcome = None;
            Ok(())
        })
    }

    /// Starts a run. `SyncOff` when sync is off or on for another account, `SyncBusy` while another run is busy.
    pub fn sync_run(self: &Arc<Self>, user_id: &str, master_key: &MasterKey) -> Result<OtpSyncRun, OtpError> {
        let device_id = self.with_data(|data| {
            still_ours(data, user_id)?;
            Ok(data.device_id.clone())
        })?;
        let sealer = Sealer::new(master_key, &device_id)?;
        Ok(OtpSyncRun {
            run: Mutex::new(Run {
                user_id: user_id.to_owned(),
                sealer,
                turn: Some(Turn::take(self)?),
                open: None,
                reading: Reading::default(),
                read_only: None,
                access_is_fresh: false,
                unmet: BTreeSet::new(),
                fresh: BTreeSet::new(),
                rounds: BTreeMap::new(),
                skipped: BTreeSet::new(),
                no_room: false,
                trouble: None,
                max_entries: MAX_ENTRIES,
                max_bytes: MAX_BATCH_BYTES,
                waits: 0,
                restarts: 0,
                requests: 0,
                counts: Counts::default(),
                report: None,
            }),
            vault: Arc::clone(self),
        })
    }

    /// The answer to `OtpSyncOutcome::EmptiedElsewhere`. `keep`: everything stays here and sync goes off. Without it
    /// the codes the account had go here too, at once; what was never on the account stays.
    pub fn keep_after_emptied(&self, keep: bool) -> Result<(), OtpError> {
        self.with_data(|data| {
            if keep {
                data.sync.on = false;
                forget_account(data);
            } else {
                data.items.retain(|item| !in_question(item));
                data.groups.retain(|group| !in_question(group));
                data.sync.outcome = None;
            }
            Ok(())
        })
    }

    /// The request that removes every code from the account. The token comes from the proof the account itself asks.
    pub fn remove_from_account_request(&self, confirm_token: &str) -> OtpRequest {
        OtpRequest {
            method: "DELETE",
            path: RECORDS_PATH.to_owned(),
            body_json: None,
            confirm_token: Some(Zeroizing::new(confirm_token.to_owned())),
        }
    }

    /// Call with the answer to it. `send_again` false: sync goes off, the codes stay here. True: everything on this
    /// phone goes to the account again with the next run. `Internal` with the code of the server when it refused;
    /// nothing changed then.
    pub fn removed_from_account(&self, response: &OtpResponse, send_again: bool) -> Result<(), OtpError> {
        match response.status {
            200 => {}
            401 => return Err(OtpError::internal("unauthorized")),
            429 => return Err(OtpError::internal("rate_limited")),
            _ => {
                let code = error_code(response).unwrap_or_else(|| "server".to_owned());
                return Err(OtpError::Internal { detail: code });
            }
        }
        self.with_data(|data| {
            data.sync.on = data.sync.on && send_again;
            forget_account(data);
            Ok(())
        })
    }
}
