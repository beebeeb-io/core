//! Whole runs against a small server in memory that follows the contract: one test per line of `README.md`, "What
//! happens when", and a crash, a lost answer and a failed transaction at every step.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::MasterKey;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Answer, Commit, MAX_BODY_BYTES, Outcome, Product, RecordsError, RecordsKey, Report, Request, Row, Run, RunConfig,
    Step, after_wipe, answer_emptied, behind, new_id, open, row_waiting, start_over, wipe_request,
};

const ACCOUNT: &str = "account-1";
const FULL_READ: i64 = 1 << 52;

// ---- The server ----

#[derive(Clone)]
struct Stored {
    revision: i64,
    /// `None`: deleted.
    envelope: Option<Vec<u8>>,
}

#[derive(Clone)]
struct Server {
    store: Option<Uuid>,
    revision: i64,
    floor: i64,
    wipes: u32,
    records: BTreeMap<Uuid, Stored>,
    page: usize,
    limit: usize,
    read_only: bool,
    frozen: bool,
    down: bool,
    /// So many requests are told to wait.
    busy: u32,
    /// Requests that had a change in them.
    batches: u32,
    requests: u32,
}

impl Server {
    fn new() -> Self {
        Self {
            store: None,
            revision: 0,
            floor: 0,
            wipes: 0,
            records: BTreeMap::new(),
            page: 200,
            limit: 5_000,
            read_only: false,
            frozen: false,
            down: false,
            busy: 0,
            batches: 0,
            requests: 0,
        }
    }

    fn handle(&mut self, request: &Request) -> Answer {
        self.requests += 1;
        if self.down {
            return answer(503, &json!({}));
        }
        if self.busy > 0 {
            self.busy -= 1;
            return Answer {
                retry_after_secs: Some(7),
                ..answer(429, &json!({ "error": "rate_limited" }))
            };
        }
        let (path, query) = request.path.split_once('?').unwrap_or((request.path.as_str(), ""));
        let query: BTreeMap<&str, &str> = query.split('&').filter_map(|pair| pair.split_once('=')).collect();
        let store = query.get("store").map(|store| Uuid::parse_str(store).unwrap());
        match (request.method, path) {
            ("GET", "/api/v1/records/example") => self.list(query["since"].parse().unwrap(), store),
            ("POST", "/api/v1/records/example/batch") => {
                self.batch(&serde_json::from_str(request.body_json.as_deref().unwrap()).unwrap())
            }
            ("DELETE", "/api/v1/records/example") => {
                assert!(request.confirm_token.is_some());
                self.wipe(store.unwrap())
            }
            _ => panic!("no such route"),
        }
    }

    fn wiped_at(&self) -> Option<String> {
        (self.wipes > 0).then(|| format!("2026-12-22T21:{:02}:00Z", self.wipes))
    }

    fn list(&self, since: i64, store: Option<Uuid>) -> Answer {
        let mut after = 0;
        if since > 0 {
            after = since & !FULL_READ;
            let forgotten = since < self.floor;
            if store != self.store || forgotten || after > self.revision {
                return resync();
            }
        }
        let mut found: Vec<(&Uuid, &Stored)> = self
            .records
            .iter()
            .filter(|(_, stored)| stored.revision > after && (since > 0 || stored.envelope.is_some()))
            .collect();
        found.sort_by_key(|(_, stored)| stored.revision);
        let has_more = found.len() > self.page;
        found.truncate(self.page);
        let last = found.last().map_or(after, |(_, stored)| stored.revision);
        let opaque = since == 0 || since & FULL_READ != 0;
        answer(
            200,
            &json!({
                "records": found.iter().map(|(id, stored)| view(id, stored)).collect::<Vec<_>>(),
                "next_since": if !has_more { self.revision } else if opaque { FULL_READ | last } else { last },
                "has_more": has_more,
                "revision": self.revision,
                "store": self.store,
                "wiped_at": self.wiped_at(),
            }),
        )
    }

    fn batch(&mut self, body: &Value) -> Answer {
        let store = body.get("store").expect("a batch names the store");
        let store: Option<Uuid> = serde_json::from_value(store.clone()).unwrap();
        let entries = body["entries"].as_array().unwrap();
        assert!((1..=200).contains(&entries.len()));
        let puts = entries.iter().filter(|entry| entry.get("ciphertext").is_some()).count();
        // The promise of this crate: deletes are in a batch of their own.
        assert!(puts == 0 || puts == entries.len());
        if self.frozen {
            return answer(403, &json!({ "error": "account_frozen" }));
        }
        if self.read_only && puts > 0 {
            return answer(403, &json!({ "error": "product_not_enabled" }));
        }
        if store != self.store {
            return resync();
        }
        if puts > 0 {
            self.batches += 1;
            self.store.get_or_insert_with(Uuid::new_v4);
        }
        let results: Vec<Value> = entries.iter().map(|entry| self.write(entry)).collect();
        answer(
            200,
            &json!({ "revision": self.revision, "store": self.store, "results": results }),
        )
    }

    fn write(&mut self, entry: &Value) -> Value {
        let id = Uuid::parse_str(entry["id"].as_str().unwrap()).unwrap();
        let base = entry["base_revision"].as_i64().unwrap();
        let old = self.records.get(&id).cloned();
        let conflict = |old: &Option<Stored>| {
            let gone = Stored {
                revision: 0,
                envelope: None,
            };
            json!({ "id": id, "status": "conflict", "current": view(&id, old.as_ref().unwrap_or(&gone)) })
        };
        if entry.get("delete").is_some() {
            return match &old {
                None => json!({ "id": id, "status": "not_found" }),
                Some(old) if old.envelope.is_none() => {
                    json!({ "id": id, "status": "deleted", "revision": old.revision })
                }
                Some(current) if current.revision != base => conflict(&old),
                Some(_) => {
                    self.set(id, None);
                    json!({ "id": id, "status": "deleted", "revision": self.revision })
                }
            };
        }
        let envelope = BASE64.decode(entry["ciphertext"].as_str().unwrap()).unwrap();
        assert!(envelope.len() <= 64 * 1024);
        if let Some(old) = old.as_ref().filter(|old| old.envelope.as_ref() == Some(&envelope)) {
            return json!({ "id": id, "status": "unchanged", "revision": old.revision });
        }
        if base != old.as_ref().map_or(0, |old| old.revision) {
            return conflict(&old);
        }
        let is_new = old.is_none_or(|old| old.envelope.is_none());
        if is_new && self.live().count() >= self.limit {
            return json!({ "id": id, "status": "limit_reached" });
        }
        self.set(id, Some(envelope));
        json!({ "id": id, "status": "stored", "revision": self.revision })
    }

    fn set(&mut self, id: Uuid, envelope: Option<Vec<u8>>) {
        self.revision += 1;
        let revision = self.revision;
        self.records.insert(id, Stored { revision, envelope });
    }

    fn wipe(&mut self, store: Uuid) -> Answer {
        let removed = self.live().count();
        if removed > 0 {
            if Some(store) != self.store {
                return resync();
            }
            self.records.clear();
            self.revision += 1;
            self.floor = self.revision;
            self.wipes += 1;
            self.store = Some(Uuid::new_v4());
        }
        answer(
            200,
            &json!({ "removed": removed, "revision": self.revision, "store": self.store }),
        )
    }

    fn live(&self) -> impl Iterator<Item = (Uuid, &Vec<u8>)> {
        self.records
            .iter()
            .filter_map(|(id, stored)| Some((*id, stored.envelope.as_ref()?)))
    }

    /// Thirty days later.
    fn forget_deletes(&mut self) {
        self.records.retain(|_, stored| stored.envelope.is_some());
        self.floor = self.revision;
    }

    /// The database was put back to `earlier`, the way the contract asks for it.
    fn put_back(&mut self, earlier: Server) {
        *self = earlier;
        // An account that had no records then has no row to change: its next store starts at 1, without the jump.
        if self.store.is_some() {
            self.store = Some(Uuid::new_v4());
            self.revision += 1_000_000;
        }
    }

    fn texts(&self, key: &RecordsKey) -> BTreeMap<Uuid, String> {
        self.live()
            .map(|(id, envelope)| (id, text_of(&open(key, id, envelope).unwrap().body)))
            .collect()
    }
}

fn answer(status: u16, body: &Value) -> Answer {
    Answer {
        status,
        body_json: body.to_string(),
        retry_after_secs: None,
    }
}

fn resync() -> Answer {
    answer(410, &json!({ "error": "resync_required" }))
}

fn view(id: &Uuid, stored: &Stored) -> Value {
    let mut view = json!({
        "id": id,
        "revision": stored.revision,
        "size": stored.envelope.as_ref().map_or(0, Vec::len),
        "updated_at": "2026-12-22T21:04:00Z",
        "deleted": stored.envelope.is_none(),
    });
    if let Some(envelope) = &stored.envelope {
        view["ciphertext"] = json!(BASE64.encode(envelope));
    }
    view
}

// ---- The devices ----

type Rule = fn(Uuid, Option<&[u8]>, &[u8], &[u8]) -> Option<Vec<u8>>;

/// Every word of both sides, once; a side that has them all already stays as it is.
fn join(_: Uuid, _: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
    let (mine, theirs) = (text_of(mine), text_of(theirs));
    let (here, there): (BTreeSet<&str>, BTreeSet<&str>) = (mine.split(' ').collect(), theirs.split(' ').collect());
    let all: Vec<&str> = here.union(&there).copied().collect();
    let joined = match (here.len() == all.len(), there.len() == all.len()) {
        (true, false) => mine.clone(),
        (false, true) => theirs.clone(),
        _ => all.join(" "),
    };
    Some(joined.into_bytes())
}

fn never(_: Uuid, _: Option<&[u8]>, _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
    panic!("nothing to merge")
}

fn cannot(_: Uuid, _: Option<&[u8]>, _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
    None
}

fn text_of(body: &[u8]) -> String {
    String::from_utf8(body.to_vec()).unwrap()
}

/// What goes wrong at a step. A fault that does not fit the step changes nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    /// The app is gone before it does the step.
    StopBefore,
    /// The step is done (written, or arrived at the server) and then the app is gone.
    StopAfter,
    /// The request does not arrive.
    NoRequest,
    /// The request arrives, the answer does not.
    NoAnswer,
    /// The local transaction fails.
    RollBack,
}

const FAULTS: [Fault; 5] = [
    Fault::StopBefore,
    Fault::StopAfter,
    Fault::NoRequest,
    Fault::NoAnswer,
    Fault::RollBack,
];

#[derive(Clone)]
struct Device {
    id: Uuid,
    master: u8,
    rule: Rule,
    rows: BTreeMap<Uuid, Row>,
    state: Option<Vec<u8>>,
    /// What the account says is deleted.
    trash: BTreeMap<Uuid, String>,
    waits: Vec<u32>,
}

fn product() -> Product {
    Product::new("example").unwrap()
}

fn key(master: u8) -> RecordsKey {
    RecordsKey::derive(&MasterKey::from_bytes([master; 32]), &product()).unwrap()
}

impl Device {
    fn new() -> Self {
        Self {
            id: new_id(),
            master: 7,
            rule: join,
            rows: BTreeMap::new(),
            state: None,
            trash: BTreeMap::new(),
            waits: Vec::new(),
        }
    }

    fn add(&mut self, text: &str) -> Uuid {
        let id = new_id();
        self.rows.insert(
            id,
            Row {
                id,
                body: Some(text.as_bytes().to_vec()),
                sync: Vec::new(),
            },
        );
        id
    }

    fn set(&mut self, id: Uuid, text: &str) {
        self.rows.get_mut(&id).unwrap().body = Some(text.as_bytes().to_vec());
    }

    fn delete(&mut self, id: Uuid) {
        self.rows.get_mut(&id).unwrap().body = None;
    }

    fn texts(&self) -> BTreeMap<Uuid, String> {
        self.rows
            .iter()
            .filter_map(|(id, row)| Some((*id, text_of(row.body.as_ref()?))))
            .collect()
    }

    fn text(&self, id: Uuid) -> Option<String> {
        self.texts().remove(&id)
    }

    fn run(&self) -> Result<Run, RecordsError> {
        Run::new(
            RunConfig {
                account_id: ACCOUNT.into(),
                product: product(),
                device_id: self.id,
                key: Arc::new(key(self.master)),
            },
            self.state.as_deref(),
        )
    }

    fn all(&self) -> Vec<Row> {
        self.rows.values().cloned().collect()
    }

    fn rows_for(&self, ids: Option<&[Uuid]>) -> Vec<Row> {
        match ids {
            None => self.all(),
            Some(ids) => ids.iter().filter_map(|id| self.rows.get(id).cloned()).collect(),
        }
    }

    fn write(&mut self, commit: Commit) {
        self.state = commit.state;
        for row in commit.put {
            self.rows.insert(row.id, row);
        }
        for id in commit.remove {
            self.rows.remove(&id).expect("only a row can be removed");
        }
        for row in commit.gone {
            assert!(row.sync.is_empty());
            self.rows.remove(&row.id).expect("only a row can be gone");
            self.trash.insert(row.id, text_of(row.body.as_ref().unwrap()));
        }
    }

    /// One step. `Ok(None)`: go on.
    fn step(&mut self, run: &mut Run, server: &mut Server) -> Result<Option<Report>, RecordsError> {
        match run.next() {
            Step::Send(request) => run.answer(&server.handle(&request))?,
            Step::Store { ids } => {
                let commit = run.commit(self.state.as_deref(), self.rows_for(ids.as_deref()), &self.rule)?;
                self.write(commit);
                run.stored()?;
            }
            Step::Wait { seconds } => self.waits.push(seconds),
            Step::Done(report) => return Ok(Some(report)),
        }
        Ok(None)
    }

    /// A run with faults. `None`: the app was gone before the end.
    fn sync_with(&mut self, server: &mut Server, fault: &dyn Fn(usize, &Step) -> Fault) -> Option<Report> {
        let mut run = self.run().unwrap();
        for n in 0..10_000 {
            let step = run.next();
            let fault = fault(n, &step);
            if fault == Fault::StopBefore {
                return None;
            }
            match step {
                Step::Send(request) => {
                    if fault == Fault::NoRequest {
                        run.failed().unwrap();
                        continue;
                    }
                    let answer = server.handle(&request);
                    match fault {
                        Fault::NoAnswer => run.failed().unwrap(),
                        Fault::StopAfter => return None,
                        _ => run.answer(&answer).unwrap(),
                    }
                }
                Step::Store { ids } => {
                    let rows = self.rows_for(ids.as_deref());
                    let commit = run.commit(self.state.as_deref(), rows, &self.rule).unwrap();
                    if fault == Fault::RollBack {
                        continue;
                    }
                    self.write(commit);
                    if fault == Fault::StopAfter {
                        return None;
                    }
                    run.stored().unwrap();
                }
                Step::Wait { seconds } => self.waits.push(seconds),
                Step::Done(report) => return Some(report),
            }
        }
        panic!("a run without an end")
    }

    fn sync(&mut self, server: &mut Server) -> Report {
        self.sync_with(server, &|_, _| Fault::None).unwrap()
    }

    /// Everything went well and nothing is left to send.
    fn sync_fine(&mut self, server: &mut Server) -> Report {
        let report = self.sync(server);
        assert_eq!(report.outcome, Outcome::UpToDate);
        assert_eq!(report.waiting, 0);
        assert!(self.rows.values().all(|row| !row_waiting(row)));
        report
    }

    /// The request to empty the account arrives, and the answer too unless `lost`.
    fn wipe(&mut self, server: &mut Server, send_again: bool, lost: bool) -> Result<(), RecordsError> {
        let wipe = wipe_request(&product(), self.state.as_deref(), send_again, "token".into())?;
        self.state = Some(wipe.state);
        let answer = server.handle(&wipe.request);
        if !lost {
            let commit = after_wipe(
                ACCOUNT,
                &product(),
                &key(self.master),
                self.state.as_deref(),
                self.all(),
                &answer,
                send_again,
            )?;
            self.write(commit);
        }
        Ok(())
    }

    fn answer_emptied(&mut self, send_again: bool) {
        let commit = answer_emptied(self.state.as_deref(), self.all(), send_again).unwrap();
        self.write(commit);
    }
}

#[track_caller]
fn assert_equal(server: &Server, devices: &[&Device]) {
    for device in devices {
        assert_eq!(device.texts(), server.texts(&key(device.master)));
        assert!(device.rows.values().all(|row| !row_waiting(row)));
    }
}

/// Two devices of one account that both have these records.
fn pair<const N: usize>(texts: [&str; N]) -> (Server, Device, Device, [Uuid; N]) {
    let mut server = Server::new();
    let (mut a, mut b) = (Device::new(), Device::new());
    let ids = texts.map(|text| a.add(text));
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    (server, a, b, ids)
}

// ---- What happens when ----

#[test]
fn a_first_device_sends_and_a_second_one_gets_it() {
    let mut server = Server::new();
    let (mut a, mut b) = (Device::new(), Device::new());
    assert_eq!(a.sync_fine(&mut server).sent, 0);
    let one = a.add("one");
    assert_eq!(a.sync_fine(&mut server).sent, 1);
    let two = b.add("two");
    let report = b.sync_fine(&mut server);
    assert_eq!((report.added, report.sent), (1, 1));
    assert_eq!(a.sync_fine(&mut server).added, 1);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(two).as_deref(), Some("two"));
    assert_eq!(b.text(one).as_deref(), Some("one"));
    // Nothing new: nothing is written, here nor there.
    let (state, batches) = (a.state.clone(), server.batches);
    a.sync_fine(&mut server);
    assert_eq!((&a.state, server.batches), (&state, batches));
}

#[test]
fn an_equal_row_that_the_product_takes_away_after_the_first_read_is_never_sent() {
    let (mut server, _, _, [first]) = pair(["same"]);
    let mut c = Device::new();
    let own = c.add("same");
    let batches = server.batches;
    let mut run = c.run().unwrap();
    let report = loop {
        if let Some(report) = c.step(&mut run, &mut server).unwrap() {
            break report;
        }
        if c.rows.contains_key(&first) && c.rows.contains_key(&own) {
            c.delete(own);
        }
    };
    assert_eq!(report.outcome, Outcome::UpToDate);
    assert_eq!((report.sent, report.waiting), (0, 0));
    assert_eq!(server.batches, batches);
    assert_eq!(c.rows.keys().collect::<Vec<_>>(), [&first]);
}

#[test]
fn one_side_changed_stands_and_both_sides_are_joined() {
    let (mut server, mut a, mut b, [mine, yours, both]) = pair(["mine", "yours", "both"]);
    a.set(mine, "mine a");
    b.set(yours, "yours b");
    a.set(both, "both a");
    b.set(both, "both b");
    a.sync_fine(&mut server);
    let report = b.sync_fine(&mut server);
    assert_eq!((report.changed, report.merged, report.sent), (1, 1, 2));
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(mine).as_deref(), Some("mine a"));
    assert_eq!(a.text(yours).as_deref(), Some("yours b"));
    assert_eq!(a.text(both).as_deref(), Some("a b both"));
}

#[test]
fn a_change_between_reading_and_sending_comes_back_as_a_conflict_and_is_joined() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.set(one, "one a");
    b.set(one, "one b");
    let mut run = a.run().unwrap();
    while !matches!(run.next(), Step::Send(request) if request.method == "POST") {
        a.step(&mut run, &mut server).unwrap();
    }
    b.sync_fine(&mut server);
    let report = loop {
        if let Some(report) = a.step(&mut run, &mut server).unwrap() {
            break report;
        }
    };
    assert_eq!(
        (report.outcome, report.merged, report.waiting),
        (Outcome::UpToDate, 1, 0)
    );
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("a b one"));
}

#[test]
fn a_change_wins_from_a_delete_whichever_side_it_is_on() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    a.delete(one);
    b.set(one, "one b");
    a.set(two, "two a");
    b.delete(two);
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("one b"));
    assert_eq!(b.text(two).as_deref(), Some("two a"));
    assert!(a.trash.is_empty());
}

#[test]
fn a_delete_goes_through_and_the_other_device_gets_the_last_body() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    a.delete(one);
    let report = a.sync_fine(&mut server);
    assert_eq!((report.sent, report.removed), (1, 0));
    assert!(!a.rows.contains_key(&one) && a.trash.is_empty());
    let report = b.sync_fine(&mut server);
    assert_eq!(report.removed, 1);
    assert_eq!(b.trash.get(&one).map(String::as_str), Some("one"));
    assert_equal(&server, &[&a, &b]);
    assert!(a.text(two).is_some());
}

#[test]
fn an_own_write_whose_answer_got_lost_is_never_joined_with_the_next_edit() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.rule = never;
    b.rule = never;
    a.set(one, "one two");
    let lost = |_: usize, step: &Step| match step {
        Step::Send(request) if request.method == "POST" => Fault::StopAfter,
        _ => Fault::None,
    };
    assert!(a.sync_with(&mut server, &lost).is_none());
    assert_eq!(server.texts(&key(7))[&one], "one two");
    a.set(one, "one three");
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(one).as_deref(), Some("one three"));
}

#[test]
fn away_for_longer_than_the_deletes_are_remembered() {
    let (mut server, mut a, mut b, [stays, gone, changed, both]) = pair(["stays", "gone", "changed", "both"]);
    b.delete(gone);
    b.delete(changed);
    b.delete(both);
    let new = b.add("new");
    b.sync_fine(&mut server);
    server.forget_deletes();
    a.set(changed, "changed a");
    a.delete(both);
    let report = a.sync_fine(&mut server);
    assert_eq!((report.removed, report.added), (1, 1));
    assert_eq!(a.trash.keys().collect::<Vec<_>>(), [&gone]);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(changed).as_deref(), Some("changed a"));
    assert!(a.text(stays).is_some() && a.text(new).is_some() && a.text(both).is_none());
}

#[test]
fn a_device_that_was_emptied_elsewhere_asks_and_sends_nothing() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    b.wipe(&mut server, false, false).unwrap();
    assert!(b.state.is_none());
    assert_eq!(b.texts().len(), 2);
    let new = a.add("new");
    a.set(two, "two a");
    for _ in 0..2 {
        let report = a.sync(&mut server);
        assert_eq!(report.outcome, Outcome::EmptiedElsewhere { missing: 2 });
        assert_eq!((report.sent, report.removed), (0, 0));
        assert_eq!(a.texts().len(), 3);
        assert_eq!(server.live().count(), 0);
    }

    let mut again = a.clone();
    let mut other = server.clone();
    again.answer_emptied(true);
    again.sync_fine(&mut other);
    assert_equal(&other, &[&again]);
    assert_eq!(again.texts().len(), 3);

    a.answer_emptied(false);
    assert!(a.text(one).is_none());
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
    assert_eq!(a.texts().into_keys().collect::<Vec<_>>(), {
        let mut left = [two, new];
        left.sort_unstable();
        left
    });
}

#[test]
fn only_new_rows_are_also_a_reason_to_ask_and_no_rows_are_not() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.delete(one);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    a.add("two");
    a.sync_fine(&mut server);
    a.wipe(&mut server, false, false).unwrap();
    let mut empty = b.clone();
    assert_eq!(empty.sync(&mut server.clone()).outcome, Outcome::UpToDate);
    b.add("new");
    assert_eq!(b.sync(&mut server).outcome, Outcome::EmptiedElsewhere { missing: 0 });
    assert_eq!(server.live().count(), 0);
}

#[test]
fn emptied_and_filled_again_asks_nothing() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    b.wipe(&mut server, false, false).unwrap();
    // Another device: it only has one of the two.
    let mut c = Device::new();
    c.add("three");
    c.sync_fine(&mut server);
    a.sync_fine(&mut server);
    c.sync_fine(&mut server);
    assert_equal(&server, &[&a, &c]);
    assert_eq!(c.texts().len(), 3);
    assert!(c.text(one).is_some() && c.text(two).is_some());
    assert!(a.trash.is_empty());
}

#[test]
fn what_a_server_lost_of_its_past_is_sent_again() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    let earlier = server.clone();
    let three = a.add("three");
    a.set(one, "one a");
    b.delete(two);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    server.put_back(earlier.clone());
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(one).as_deref(), Some("one a"));
    assert!(b.text(three).is_some());

    // The same store with a lower counter: put back by somebody who did not follow the instructions.
    server = Server {
        store: server.store,
        ..earlier
    };
    let mut lonely = a.clone();
    lonely.sync_fine(&mut server);
    assert_eq!(lonely.text(one).as_deref(), Some("one a"));
    assert!(lonely.text(three).is_some());
    assert_equal(&server, &[&lonely]);
}

#[test]
fn what_this_device_wrote_last_is_sent_again_when_the_server_lost_it() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    // From here on it reads from where it was, and that place is not above the counter that comes back.
    a.sync_fine(&mut server);
    let earlier = server.clone();
    let two = a.add("two");
    a.sync_fine(&mut server);
    server = earlier;
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
    assert!(a.text(one).is_some() && a.text(two).is_some());
    assert!(a.trash.is_empty());
    // One read from 0 settles it.
    let requests = server.requests;
    a.sync_fine(&mut server);
    assert_eq!(server.requests, requests + 1);
}

#[test]
fn an_older_edit_than_this_device_has_seen_is_overruled() {
    let (mut server, mut a, mut b, [one]) = pair(["old"]);
    a.rule = never;
    b.rule = never;
    let old = server.records[&one].envelope.clone();
    a.set(one, "new");
    a.sync_fine(&mut server);
    server.set(one, old);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(one).as_deref(), Some("new"));
}

#[test]
fn an_old_copy_that_looks_like_the_record_of_today_does_not_let_an_older_one_in() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    b.rule = never;
    let mut old = vec![server.records[&one].envelope.clone()];
    a.set(one, "two");
    a.sync_fine(&mut server);
    old.push(server.records[&one].envelope.clone());
    a.set(one, "one");
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    for old in old {
        server.set(one, old);
        b.sync_fine(&mut server);
        assert_eq!(b.text(one).as_deref(), Some("one"));
        assert_equal(&server, &[&b]);
    }
}

#[test]
fn an_edit_on_top_of_an_old_copy_is_joined_with_what_overruled_that_copy() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    let earlier = server.clone();
    a.set(one, "one a");
    a.sync_fine(&mut server);
    server.put_back(earlier);
    let mut run = a.run().unwrap();
    while !matches!(run.next(), Step::Send(request) if request.method == "POST") {
        a.step(&mut run, &mut server).unwrap();
    }
    // Before "one a" is back on the account, a new device reads the old copy and changes it.
    let mut c = Device::new();
    c.sync_fine(&mut server);
    c.set(one, "one c");
    c.sync_fine(&mut server);
    while a.step(&mut run, &mut server).unwrap().is_none() {}
    c.sync_fine(&mut server);
    assert_equal(&server, &[&a, &c]);
    assert_eq!(c.text(one).as_deref(), Some("a c one"));
}

#[test]
fn a_change_the_account_lost_is_joined_with_what_was_sent_since() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    let earlier = server.clone();
    b.set(one, "one b");
    b.sync_fine(&mut server);
    server.put_back(earlier);
    a.set(one, "one a");
    a.sync_fine(&mut server);
    assert_eq!(b.sync_fine(&mut server).merged, 1);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("a b one"));
}

#[test]
fn an_edit_that_was_refused_many_times_does_not_make_later_edits_old() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    let mut c = Device::new();
    c.sync_fine(&mut server);
    a.set(one, "one a");
    server.read_only = true;
    for _ in 0..9 {
        let code = "product_not_enabled".to_owned();
        assert_eq!(a.sync(&mut server).outcome, Outcome::ReadOnly { code });
    }
    server.read_only = false;
    a.sync_fine(&mut server);
    // A later edit of somebody else is newer, whatever was refused before it.
    b.sync_fine(&mut server);
    b.set(one, "one b");
    b.sync_fine(&mut server);
    c.rule = never;
    assert_eq!(c.sync_fine(&mut server).changed, 1);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b, &c]);
    assert_eq!(c.text(one).as_deref(), Some("one b"));
}

#[test]
fn a_record_that_comes_back_without_the_last_edit_is_joined_with_it() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    let mut c = Device::new();
    a.set(one, "one a");
    a.sync_fine(&mut server);
    c.sync_fine(&mut server);
    a.delete(one);
    a.sync_fine(&mut server);
    // It never saw "one a" nor the delete, and a change wins from a delete.
    b.set(one, "one b");
    b.sync_fine(&mut server);
    assert_eq!(c.sync_fine(&mut server).merged, 1);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b, &c]);
    assert_eq!(b.text(one).as_deref(), Some("a b one"));
}

// ---- What the counter alone cannot tell ----

/// The app is gone after its first write has arrived and before the answer.
fn gone_after_the_write(_: usize, step: &Step) -> Fault {
    match step {
        Step::Send(request) if request.method == "POST" => Fault::StopAfter,
        _ => Fault::None,
    }
}

/// A merge by word that knows the base: what one side took out stays out.
fn with_base(_: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
    let (base, mine, theirs) = (text_of(base.unwrap_or_default()), text_of(mine), text_of(theirs));
    let words = |text: &str| text.split_whitespace().map(str::to_owned).collect::<BTreeSet<String>>();
    let (base, mine, theirs) = (words(&base), words(&mine), words(&theirs));
    let all = mine.union(&theirs).filter(|word| {
        let taken_out = base.contains(*word) && !(mine.contains(*word) && theirs.contains(*word));
        !taken_out
    });
    Some(all.cloned().collect::<Vec<_>>().join(" ").into_bytes())
}

#[test]
fn an_edit_with_a_lower_counter_survives_a_copy_from_before_the_first_record() {
    for a_first in [false, true] {
        let mut server = Server::new();
        let empty = server.clone();
        let (mut a, mut b) = (Device::new(), Device::new());
        let one = a.add("one");
        a.sync_fine(&mut server);
        b.sync_fine(&mut server);
        for text in ["one a", "one a c"] {
            a.set(one, text);
            a.sync_fine(&mut server);
        }
        b.set(one, "one b");
        server.put_back(empty);
        assert!(server.store.is_none());
        let (first, second) = if a_first { (&mut a, &mut b) } else { (&mut b, &mut a) };
        first.sync_fine(&mut server);
        assert_eq!(second.sync_fine(&mut server).merged, 1);
        // Nobody joins them twice.
        assert_eq!(first.sync_fine(&mut server).merged, 0);
        assert_equal(&server, &[&a, &b]);
        assert_eq!(a.text(one).as_deref(), Some("a b c one"));
    }
}

#[test]
fn edits_on_every_side_of_two_restores_or_two_wipes_all_survive() {
    for wiped in [false, true] {
        let (mut server, mut a, mut b, [one]) = pair(["one"]);
        let mut c = Device::new();
        c.sync_fine(&mut server);
        let earlier = server.clone();
        let lost_again = |server: &mut Server, by: &mut Device| {
            if wiped {
                by.wipe(server, true, false).unwrap();
                by.sync_fine(server);
            } else {
                server.put_back(earlier.clone());
            }
        };
        for text in ["one a", "one a a2", "one a a2 a3"] {
            a.set(one, text);
            a.sync_fine(&mut server);
        }
        let mut wiper = c.clone();
        lost_again(&mut server, &mut wiper);
        c.set(one, "one c");
        c.sync_fine(&mut server);
        let mut wiper = b.clone();
        wiper.sync_fine(&mut server);
        lost_again(&mut server, &mut wiper);
        b.set(one, "one b");
        for _ in 0..2 {
            for device in [&mut b, &mut c, &mut a] {
                device.sync_fine(&mut server);
            }
        }
        assert_equal(&server, &[&a, &b, &c]);
        assert_eq!(a.text(one).as_deref(), Some("a a2 a3 b c one"), "wiped: {wiped}");
    }
}

#[test]
fn a_delete_after_a_merge_that_cannot_is_sent_and_nothing_goes_without_a_word() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    b.write(start_over(b.all()));
    a.set(one, "one a");
    a.sync_fine(&mut server);
    b.rule = cannot;
    assert_eq!(b.sync(&mut server).waiting, 1);
    b.delete(one);
    // The account has something this device never took in: the change wins and is shown.
    b.sync_fine(&mut server);
    assert_eq!(b.text(one).as_deref(), Some("one a"));
    b.delete(one);
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert!(b.texts().is_empty());
}

#[test]
fn a_delete_of_a_record_that_is_closed_to_this_app_waits() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    let good = server.records[&one].envelope.clone();
    a.write(start_over(a.all()));
    let mut newer = good.clone().unwrap();
    newer[0] = 2;
    server.set(one, Some(newer));
    a.sync(&mut server);
    a.delete(one);
    for _ in 0..2 {
        let report = a.sync(&mut server);
        assert_eq!((report.waiting, report.needs_update), (1, 1));
        assert!(a.rows.contains_key(&one));
    }
    server.set(one, good);
    a.sync_fine(&mut server);
    assert_eq!(a.text(one).as_deref(), Some("one"));
}

#[test]
fn what_was_taken_back_stays_away_when_another_device_built_on_the_unanswered_edit() {
    // The other device edits once or twice on top of it.
    for edits in [&["one pin b"][..], &["one pin b", "one pin b b2"]] {
        let (mut server, mut a, mut b, [one]) = pair(["one"]);
        a.rule = with_base;
        b.rule = with_base;
        a.set(one, "one pin");
        assert!(a.sync_with(&mut server, &gone_after_the_write).is_none());
        b.sync_fine(&mut server);
        for text in edits {
            b.set(one, text);
            b.sync_fine(&mut server);
        }
        a.set(one, "one");
        assert!(a.rows.values().all(row_waiting));
        assert_eq!(a.sync_fine(&mut server).merged, 1);
        b.sync_fine(&mut server);
        assert_equal(&server, &[&a, &b]);
        let text = a.text(one).unwrap();
        assert!(
            !text.contains("pin") && text.contains('b') && text.contains("one"),
            "{text}"
        );
    }
}

#[test]
fn a_change_that_was_taken_back_before_it_arrived_costs_one_write_and_is_settled() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.rule = never;
    b.rule = never;
    a.set(one, "one a");
    let offline = |_: usize, step: &Step| match step {
        Step::Send(request) if request.method == "POST" => Fault::NoRequest,
        _ => Fault::None,
    };
    assert_eq!(a.sync_with(&mut server, &offline).unwrap().outcome, Outcome::Offline);
    a.set(one, "one");
    let batches = server.batches;
    a.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_eq!(server.batches, batches + 1);
    // Another version that says the same: for the other device nothing happened.
    assert_eq!(b.sync_fine(&mut server).changed, 0);
    assert_equal(&server, &[&a, &b]);
}

#[test]
fn a_delete_that_was_taken_back_before_its_answer_brings_the_record_back_everywhere() {
    for fault in FAULTS {
        for at in 0.. {
            let (mut server, mut a, mut b, [one]) = pair(["one"]);
            a.delete(one);
            let reached = Cell::new(false);
            let once = |n: usize, _: &Step| {
                if n == at {
                    reached.set(true);
                    fault
                } else {
                    Fault::None
                }
            };
            a.sync_with(&mut server, &once);
            if !reached.get() {
                break;
            }
            // Undo, as long as the row is there. After that a restore is a new record.
            if !a.rows.contains_key(&one) {
                continue;
            }
            a.set(one, "one");
            b.sync_fine(&mut server);
            a.sync_fine(&mut server);
            b.sync_fine(&mut server);
            assert_equal(&server, &[&a, &b]);
            assert_eq!(b.text(one).as_deref(), Some("one"), "{fault:?} at {at}");
            assert!(a.trash.is_empty());
        }
    }
}

#[test]
fn a_past_that_is_longer_than_the_list_loses_nothing() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    let old = server.records[&one].envelope.clone();
    for n in 0..40 {
        a.set(one, &format!("one {n}"));
        a.sync_fine(&mut server);
    }
    b.rule = never;
    assert_eq!(b.sync_fine(&mut server).changed, 1);
    // The list does not go back to this one, so it is joined.
    b.rule = join;
    server.set(one, old);
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("one 39"));
}

/// Runs until nothing is written any more, and says how many rounds that took.
fn rest(server: &mut Server, devices: &mut [&mut Device]) -> usize {
    for round in 0..6 {
        let before = server.revision;
        for device in devices.iter_mut() {
            device.sync_fine(server);
        }
        if server.revision == before {
            return round;
        }
    }
    panic!("they keep writing");
}

#[test]
fn an_undo_after_a_lost_answer_and_a_restore_comes_to_rest() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.rule = with_base;
    b.rule = with_base;
    let earlier = server.clone();
    a.set(one, "one pin");
    assert!(a.sync_with(&mut server, &gone_after_the_write).is_none());
    b.sync_fine(&mut server);
    server.put_back(earlier);
    a.set(one, "one");
    assert!(rest(&mut server, &mut [&mut a, &mut b]) <= 2);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(one).as_deref(), Some("one"));
}

#[test]
fn two_edits_that_say_the_same_with_one_counter_are_not_taken_for_one() {
    let mut server = Server::new();
    let empty = server.clone();
    let (mut a, mut b) = (Device::new(), Device::new());
    a.rule = with_base;
    b.rule = with_base;
    let one = a.add("one");
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    for text in ["one x", "one"] {
        a.set(one, text);
        a.sync_fine(&mut server);
    }
    server.put_back(empty);
    b.set(one, "one n");
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    b.set(one, "one");
    b.sync_fine(&mut server);
    rest(&mut server, &mut [&mut a, &mut b]);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("one"));
}

#[test]
fn many_edits_after_a_copy_from_before_the_first_record_all_arrive() {
    let mut server = Server::new();
    let empty = server.clone();
    let (mut a, mut b) = (Device::new(), Device::new());
    let one = a.add("one");
    a.sync_fine(&mut server);
    for n in 0..20 {
        a.set(one, &format!("one v{n}"));
        a.sync_fine(&mut server);
    }
    b.sync_fine(&mut server);
    // The counter of this product goes far above that of the store that comes after it.
    server.revision += 100;
    for text in ["one v19 x", "one"] {
        a.set(one, text);
        a.sync_fine(&mut server);
    }
    server.put_back(empty);
    b.set(one, "one v19 b");
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    let mut text = b.text(one).unwrap();
    for n in 0..17 {
        text = format!("{text} e{n}");
        b.set(one, &text);
        b.sync_fine(&mut server);
    }
    rest(&mut server, &mut [&mut a, &mut b]);
    assert_equal(&server, &[&a, &b]);
    let text = a.text(one).unwrap();
    assert!(
        (0..17).all(|n| text.split(' ').any(|word| word == format!("e{n}"))),
        "{text}"
    );
}

#[test]
fn a_restore_to_a_copy_that_remembers_an_older_delete_takes_nothing_away() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    a.set(one, "one a");
    b.delete(one);
    b.sync_fine(&mut server);
    let earlier = server.clone();
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    assert_eq!(b.text(one).as_deref(), Some("one a"));
    server.put_back(earlier);
    rest(&mut server, &mut [&mut a, &mut b]);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("one a"));
    assert!(a.trash.is_empty() && b.trash.is_empty());
}

#[test]
fn a_merge_that_cannot_in_another_store_writes_nothing_over_theirs() {
    let mut server = Server::new();
    let empty = server.clone();
    let (mut a, mut b) = (Device::new(), Device::new());
    let one = a.add("one");
    a.sync_fine(&mut server);
    b.sync_fine(&mut server);
    server.put_back(empty);
    // "one b" is at revision 1 of the new store, as "one" was in the old one.
    b.set(one, "one b");
    b.sync_fine(&mut server);
    a.set(one, "one a");
    a.rule = cannot;
    for _ in 0..3 {
        assert_eq!(a.sync(&mut server).waiting, 1);
        assert_eq!(server.texts(&key(7))[&one], "one b");
    }
    a.rule = join;
    rest(&mut server, &mut [&mut a, &mut b]);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.text(one).as_deref(), Some("a b one"));
}

#[test]
fn a_write_that_is_refused_again_and_again_does_not_push_out_the_one_that_arrived() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    b.rule = with_base;
    a.set(one, "one pin");
    assert!(a.sync_with(&mut server, &gone_after_the_write).is_none());
    b.sync_fine(&mut server);
    b.set(one, "one pin b");
    b.sync_fine(&mut server);
    a.rule = cannot;
    for text in ["one c", "one c d", "one c d e"] {
        a.set(one, text);
        assert_eq!(a.sync(&mut server).waiting, 1);
    }
    a.rule = with_base;
    rest(&mut server, &mut [&mut a, &mut b]);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("b c d e one"));
}

#[test]
fn a_record_that_does_not_open_stays_as_it_is_on_both_sides() {
    let (mut server, mut a, _, [one, two]) = pair(["one", "two"]);
    let mut damaged = server.records[&one].envelope.clone().unwrap();
    damaged[30] ^= 1;
    server.set(one, Some(damaged.clone()));
    a.set(one, "one a");
    a.set(two, "two a");
    for _ in 0..2 {
        let report = a.sync(&mut server);
        assert_eq!(report.outcome, Outcome::UpToDate);
        assert_eq!((report.waiting, report.unreadable), (1, 1));
        assert_eq!(a.text(one).as_deref(), Some("one a"));
        assert!(server.records[&one].envelope.as_ref() == Some(&damaged));
    }
    // A record of a newer app counts apart.
    damaged[0] = 2;
    server.set(one, Some(damaged));
    let report = a.sync(&mut server);
    assert_eq!((report.unreadable, report.needs_update), (0, 1));
}

#[test]
fn a_merge_that_cannot_waits_and_is_tried_again_later() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    b.set(one, "one b");
    b.sync_fine(&mut server);
    a.set(one, "one a");
    a.rule = cannot;
    for _ in 0..2 {
        let report = a.sync(&mut server);
        assert_eq!((report.outcome, report.waiting), (Outcome::UpToDate, 1));
        assert_eq!(a.text(one).as_deref(), Some("one a"));
        assert_eq!(server.texts(&key(7))[&one], "one b");
    }
    // Taken back here: then theirs stands.
    let mut back = a.clone();
    back.set(one, "one");
    back.sync_fine(&mut server);
    assert_eq!(back.text(one).as_deref(), Some("one b"));

    a.rule = join;
    a.sync_fine(&mut server);
    assert_eq!(server.texts(&key(7))[&one], "a b one");
}

#[test]
fn a_full_account_takes_the_deletes_first_and_the_rest_waits() {
    let (mut server, mut a, _, [one, two]) = pair(["one", "two"]);
    server.limit = 2;
    a.add("three");
    a.add("four");
    a.set(one, "one a");
    a.delete(two);
    let report = a.sync(&mut server);
    assert_eq!(report.outcome, Outcome::LimitReached);
    assert_eq!((report.sent, report.waiting), (3, 1));
    assert_eq!(a.texts().len(), 3);
    assert_eq!(server.texts(&key(7))[&one], "one a");
    server.limit = 10;
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
}

#[test]
fn a_record_that_is_too_large_waits_and_stops_nothing() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    let large = a.add(&"x".repeat(MAX_BODY_BYTES + 1));
    let fits = a.add(&"y".repeat(MAX_BODY_BYTES));
    a.set(one, "one a");
    let report = a.sync(&mut server);
    assert_eq!((report.outcome, report.sent, report.waiting), (Outcome::UpToDate, 2, 1));
    assert!(!server.records.contains_key(&large) && server.records.contains_key(&fits));
}

#[test]
fn read_only_still_takes_deletes() {
    let (mut server, mut a, _, [one, two]) = pair(["one", "two"]);
    server.read_only = true;
    a.delete(one);
    a.set(two, "two a");
    let report = a.sync(&mut server);
    let code = "product_not_enabled".to_owned();
    assert_eq!(report.outcome, Outcome::ReadOnly { code });
    assert_eq!((report.sent, report.waiting), (1, 1));
    assert_eq!(server.live().count(), 1);
    server.read_only = false;
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
}

#[test]
fn a_frozen_account_is_read_and_everything_else_waits() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    let three = b.add("three");
    b.sync_fine(&mut server);
    server.frozen = true;
    a.delete(one);
    a.set(two, "two a");
    let report = a.sync(&mut server);
    let code = "account_frozen".to_owned();
    assert_eq!(report.outcome, Outcome::ReadOnly { code });
    assert_eq!((report.added, report.sent, report.waiting), (1, 0, 2));
    assert!(a.text(three).is_some());
    server.frozen = false;
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
    assert!(a.text(one).is_none());
}

#[test]
fn no_internet_and_a_failing_server_are_tried_four_times() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    a.set(one, "one a");
    let before = server.requests;
    let offline = |_: usize, step: &Step| match step {
        Step::Send(_) => Fault::NoRequest,
        _ => Fault::None,
    };
    let report = a.sync_with(&mut server, &offline).unwrap();
    assert_eq!((report.outcome, report.waiting), (Outcome::Offline, 1));
    assert_eq!(a.waits, [2, 5, 15]);
    assert_eq!(server.requests, before);

    server.down = true;
    let report = a.sync(&mut server);
    let code = "server".to_owned();
    assert_eq!(report.outcome, Outcome::Trouble { code });
    assert_eq!(server.requests, before + 4);
    server.down = false;
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
}

#[test]
fn a_rate_limit_is_waited_for_a_few_times() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    a.set(one, "one a");
    server.busy = 5;
    a.sync_fine(&mut server);
    assert_eq!(a.waits, [7; 5]);
    a.set(one, "one b");
    server.busy = 6;
    let code = "rate_limited".to_owned();
    assert_eq!(a.sync(&mut server).outcome, Outcome::Trouble { code });
    a.sync_fine(&mut server);
}

// ---- Keys, accounts and emptying ----

#[test]
fn a_new_master_key_empties_the_account_and_everything_goes_up_again() {
    let (mut server, mut a, mut old, [one, two]) = pair(["one", "two"]);
    a.master = 8;
    a.set(one, "one a");
    old.set(two, "two b");
    let batches = server.batches;
    let report = a.sync(&mut server);
    assert_eq!(report.outcome, Outcome::KeyChanged);
    assert_eq!((report.unreadable, server.batches), (2, batches));
    a.wipe(&mut server, true, false).unwrap();
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
    assert_eq!(a.texts().len(), 2);

    // The other device still has the old key: it may not throw away what is there now.
    let code = "old_key".to_owned();
    assert_eq!(old.sync(&mut server).outcome, Outcome::Trouble { code });
    assert_equal(&server, &[&a]);
    old.master = 8;
    old.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &old]);
    assert_eq!(a.text(one).as_deref(), Some("one a"));
    assert_eq!(a.text(two).as_deref(), Some("two b"));
}

#[test]
fn a_change_the_device_with_the_new_key_never_saw_is_joined() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    b.set(one, "one b");
    b.sync_fine(&mut server);
    a.master = 8;
    assert_eq!(a.sync(&mut server).outcome, Outcome::KeyChanged);
    a.wipe(&mut server, true, false).unwrap();
    a.set(one, "one a");
    a.sync_fine(&mut server);
    b.master = 8;
    let report = b.sync_fine(&mut server);
    assert_eq!((report.changed, report.merged), (0, 1));
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(a.text(one).as_deref(), Some("a b one"));
}

#[test]
fn a_key_that_only_opened_what_came_later_is_known_to_have_worked() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    a.delete(one);
    a.sync_fine(&mut server);
    let mut d = Device::new();
    d.sync_fine(&mut server);
    a.add("two");
    a.sync_fine(&mut server);
    assert_eq!(d.sync_fine(&mut server).added, 1);
    a.master = 8;
    assert_eq!(a.sync(&mut server).outcome, Outcome::KeyChanged);
    a.wipe(&mut server, true, false).unwrap();
    a.sync_fine(&mut server);
    let code = "old_key".to_owned();
    assert_eq!(d.sync(&mut server).outcome, Outcome::Trouble { code });
}

#[test]
fn a_new_key_on_two_devices_empties_the_account_once() {
    let (mut server, mut a, mut b, _) = pair(["one", "two"]);
    a.master = 8;
    b.master = 8;
    b.add("three");
    assert_eq!(a.sync(&mut server).outcome, Outcome::KeyChanged);
    assert_eq!(b.sync(&mut server).outcome, Outcome::KeyChanged);
    a.wipe(&mut server, true, false).unwrap();
    a.sync_fine(&mut server);
    assert_eq!(b.wipe(&mut server, true, false), Err(RecordsError::ResyncRequired));
    b.sync_fine(&mut server);
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!((a.texts().len(), server.wipes), (3, 1));
}

#[test]
fn when_the_answer_to_emptying_gets_lost_the_next_run_does_what_was_meant() {
    let (server, a, _, _) = pair(["one", "two"]);

    let (mut there, mut stops) = (server.clone(), a.clone());
    stops.wipe(&mut there, false, true).unwrap();
    for _ in 0..2 {
        assert_eq!(stops.sync(&mut there).outcome, Outcome::Emptied);
        assert_eq!(there.live().count(), 0);
        assert_eq!(stops.texts(), a.texts());
    }

    let (mut there, mut goes_on) = (server.clone(), a.clone());
    goes_on.wipe(&mut there, true, true).unwrap();
    goes_on.sync_fine(&mut there);
    assert_equal(&there, &[&goes_on]);
    assert_eq!(goes_on.texts(), a.texts());

    // It never arrived: as if nothing was asked.
    let (mut there, mut a) = (server.clone(), a);
    let wipe = wipe_request(&product(), a.state.as_deref(), false, "token".into()).unwrap();
    a.state = Some(wipe.state);
    a.sync_fine(&mut there);
    assert_eq!(there.live().count(), 2);
}

#[test]
fn who_stopped_using_the_account_stays_out_of_it_when_another_device_fills_it_again() {
    let (mut server, mut a, mut b, _) = pair(["one", "two"]);
    a.add("three");
    a.wipe(&mut server, false, true).unwrap();
    assert_eq!(b.sync(&mut server).outcome, Outcome::EmptiedElsewhere { missing: 2 });
    b.answer_emptied(true);
    b.add("four");
    b.sync_fine(&mut server);
    for _ in 0..2 {
        let report = a.sync(&mut server);
        assert_eq!((report.outcome, report.added, report.sent), (Outcome::Emptied, 0, 0));
        assert_equal(&server, &[&b]);
        assert_eq!(a.texts().len(), 3);
    }
    // Asked again, it removes what is there now.
    a.wipe(&mut server, false, false).unwrap();
    assert_eq!(server.live().count(), 0);
    assert!(a.state.is_none());
}

#[test]
fn emptying_needs_a_complete_read_and_works_on_an_account_that_has_nothing() {
    let mut server = Server::new();
    let mut a = Device::new();
    assert_eq!(a.wipe(&mut server, false, false), Err(RecordsError::BadState));
    a.sync_fine(&mut server);
    a.add("one");
    a.wipe(&mut server, true, false).unwrap();
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
}

#[test]
fn another_account_or_product_is_refused_and_gets_nothing_of_the_old_marks() {
    let (_, mut a, _, [one]) = pair(["one"]);
    let config = |account: &str, product: &Product, key: RecordsKey| RunConfig {
        account_id: account.into(),
        product: product.clone(),
        device_id: a.id,
        key: Arc::new(key),
    };
    let run = Run::new(config("account-2", &product(), key(7)), a.state.as_deref());
    assert_eq!(run.err(), Some(RecordsError::OtherAccount));
    let chat = Product::new("chat").unwrap();
    let master = MasterKey::from_bytes([7; 32]);
    let run = Run::new(
        config(ACCOUNT, &chat, RecordsKey::derive(&master, &chat).unwrap()),
        a.state.as_deref(),
    );
    assert_eq!(run.err(), Some(RecordsError::OtherAccount));
    let run = Run::new(config(ACCOUNT, &chat, key(7)), None);
    assert_eq!(run.err(), Some(RecordsError::BadInput));

    // Only the state was thrown away and the marks were left: on another account they may not say "already there".
    a.state = None;
    let mut other = Server::new();
    a.sync_fine(&mut other);
    assert_eq!(other.texts(&key(7))[&one], "one");
}

#[test]
fn a_run_stops_when_sync_is_turned_off_or_on_again_meanwhile() {
    let texts = ["one", "two", "three"];
    for again in [false, true] {
        for stop_at in 1.. {
            let mut server = Server::new();
            let mut a = Device::new();
            for text in texts {
                a.add(text);
            }
            let mut run = a.run().unwrap();
            let mut n = 0;
            while n < stop_at && a.step(&mut run, &mut server).unwrap().is_none() {
                n += 1;
            }
            if n < stop_at {
                break;
            }
            a.write(start_over(a.all()));
            if again {
                a.step(&mut a.run().unwrap(), &mut server).unwrap();
            }
            let asked = server.requests;
            let end = loop {
                match a.step(&mut run, &mut server) {
                    Ok(None) => {}
                    Ok(Some(_)) => break None,
                    Err(error) => break Some(error),
                }
            };
            // One request can be on its way already; nothing follows it.
            assert!(server.requests <= asked + 1);
            assert!(matches!(end, None | Some(RecordsError::Superseded)));
            assert!(a.rows.values().all(|row| row.sync.is_empty()));
            assert_eq!(a.texts().len(), 3);
        }
    }
}

// ---- Everything that can break off ----

/// Everything at once on both devices; then `a` runs with one fault, goes on editing, and everybody runs again.
#[test]
fn no_step_can_break_off_in_a_way_that_loses_something() {
    for fault in FAULTS {
        for at in 0.. {
            let (mut server, mut a, mut b, ids) =
                pair(["mine", "yours", "both", "gone", "going", "back", "kept", "still"]);
            let [mine, yours, both, gone, going, back, kept, still] = ids;
            server.page = 3;
            b.set(yours, "yours b");
            b.set(both, "both b");
            b.delete(gone);
            b.set(back, "back b");
            b.delete(kept);
            let new_b = b.add("new_b");
            b.sync_fine(&mut server);

            a.set(mine, "mine a");
            a.set(both, "both a");
            a.delete(going);
            a.delete(back);
            a.set(kept, "kept a");
            let new_a = a.add("new_a");

            let reached = Cell::new(false);
            let once = |n: usize, _: &Step| {
                if n == at {
                    reached.set(true);
                    fault
                } else {
                    Fault::None
                }
            };
            a.sync_with(&mut server, &once);
            if !reached.get() {
                break;
            }
            // The person goes on.
            let more = |text: Option<String>| format!("{} later", text.unwrap());
            a.set(both, &more(a.text(both)));
            a.set(new_a, &more(a.text(new_a)));

            a.sync_fine(&mut server);
            b.sync_fine(&mut server);
            a.sync_fine(&mut server);
            assert_equal(&server, &[&a, &b]);
            let has = |id: Uuid, words: &[&str]| {
                let text = a.text(id).unwrap_or_default();
                let all = words.iter().all(|word| text.split(' ').any(|have| have == *word));
                assert!(all, "{fault:?} at {at}: {words:?} in {text:?}");
            };
            has(mine, &["mine", "a"]);
            has(yours, &["yours", "b"]);
            has(both, &["both", "a", "b", "later"]);
            has(back, &["back", "b"]);
            has(kept, &["kept", "a"]);
            has(still, &["still"]);
            has(new_a, &["new_a", "later"]);
            has(new_b, &["new_b"]);
            assert_eq!(a.texts().len(), 8, "{fault:?} at {at}");
            assert_eq!(a.trash.keys().collect::<Vec<_>>(), [&gone]);
            assert_eq!(b.trash.keys().collect::<Vec<_>>(), [&going]);
        }
    }
}

#[test]
fn a_new_record_that_is_deleted_after_any_fault_leaves_nothing_on_the_account() {
    for fault in FAULTS {
        for at in 0.. {
            let mut server = Server::new();
            let mut a = Device::new();
            let one = a.add("one");
            let reached = Cell::new(false);
            let once = |n: usize, _: &Step| {
                if n == at {
                    reached.set(true);
                    fault
                } else {
                    Fault::None
                }
            };
            a.sync_with(&mut server, &once);
            if !reached.get() {
                break;
            }
            a.delete(one);
            a.sync_fine(&mut server);
            assert_eq!(server.live().count(), 0, "{fault:?} at {at}");
            assert!(a.rows.is_empty() && a.trash.is_empty());
        }
    }
}

#[test]
fn a_long_read_that_breaks_off_anywhere_starts_again_and_misses_nothing() {
    for fault in FAULTS {
        for at in 0.. {
            let (mut server, mut a, mut b, ids) = pair(["1", "2", "3", "4", "5", "6", "7"]);
            b.delete(ids[1]);
            b.delete(ids[5]);
            b.sync_fine(&mut server);
            server.forget_deletes();
            server.page = 2;
            a.set(ids[5], "6 a");
            let reached = Cell::new(false);
            let once = |n: usize, _: &Step| {
                if n == at {
                    reached.set(true);
                    fault
                } else {
                    Fault::None
                }
            };
            a.sync_with(&mut server, &once);
            if !reached.get() {
                break;
            }
            a.sync_fine(&mut server);
            b.sync_fine(&mut server);
            assert_equal(&server, &[&a, &b]);
            assert_eq!(a.texts().len(), 6, "{fault:?} at {at}");
            assert_eq!(a.trash.keys().collect::<Vec<_>>(), [&ids[1]]);
        }
    }
}

/// A new device that is gone after the first page of its first read.
fn after_one_page() -> (Server, Device, Device) {
    let (mut server, a, _, _) = pair(["1", "2", "3", "4", "5"]);
    server.page = 2;
    let mut c = Device::new();
    // The look at the rows, the request, the page.
    let stop = |n: usize, _: &Step| if n == 2 { Fault::StopAfter } else { Fault::None };
    assert!(c.sync_with(&mut server, &stop).is_none());
    assert_eq!(c.rows.len(), 2);
    (server, a, c)
}

#[test]
fn a_first_read_that_broke_off_remembers_which_store_it_was_in() {
    let (mut server, mut a, mut c) = after_one_page();
    a.wipe(&mut server, false, false).unwrap();
    assert_eq!(c.sync(&mut server).outcome, Outcome::EmptiedElsewhere { missing: 2 });
    assert_eq!(server.live().count(), 0);

    let (mut server, mut a, mut c) = after_one_page();
    let gone = *c.rows.keys().next().unwrap();
    a.delete(gone);
    a.sync_fine(&mut server);
    server.forget_deletes();
    c.sync_fine(&mut server);
    assert_equal(&server, &[&a, &c]);
    assert_eq!(c.trash.keys().collect::<Vec<_>>(), [&gone]);
}

#[test]
fn two_processes_on_one_store_lose_nothing() {
    for first in 0.. {
        let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
        a.rule = never;
        a.set(one, "one a");
        a.add("three");
        b.delete(two);
        b.sync_fine(&mut server);
        let mut run = a.run().unwrap();
        let mut n = 0;
        while n < first && a.step(&mut run, &mut server).unwrap().is_none() {
            n += 1;
        }
        // The other process: an edit, and a whole run.
        a.set(one, "one later");
        a.sync_fine(&mut server);
        let end = loop {
            match a.step(&mut run, &mut server) {
                Ok(None) => {}
                Ok(Some(_)) => break None,
                Err(error) => break Some(error),
            }
        };
        assert!(matches!(end, None | Some(RecordsError::Superseded)));
        a.sync_fine(&mut server);
        b.sync_fine(&mut server);
        assert_equal(&server, &[&a, &b]);
        assert_eq!(b.text(one).as_deref(), Some("one later"));
        assert_eq!(b.texts().len(), 2);
        if n < first {
            break;
        }
    }
}

#[test]
fn an_edit_while_the_request_is_on_its_way_is_sent_after_it() {
    let (mut server, mut a, mut b, [one, two]) = pair(["one", "two"]);
    a.rule = never;
    a.set(one, "one a");
    a.set(two, "two a");
    let mut run = a.run().unwrap();
    let mut edited = false;
    let report = loop {
        if !edited && matches!(run.next(), Step::Send(request) if request.method == "POST") {
            a.set(one, "one b");
            a.delete(two);
            edited = true;
        }
        if let Some(report) = a.step(&mut run, &mut server).unwrap() {
            break report;
        }
    };
    assert_eq!((report.sent, report.waiting), (4, 0));
    b.sync_fine(&mut server);
    assert_equal(&server, &[&a, &b]);
    assert_eq!(b.texts().into_values().collect::<Vec<_>>(), ["one b"]);
}

// ---- Size, and a server that does not keep to the contract ----

#[test]
fn many_records_go_in_batches_and_come_in_pages() {
    let mut server = Server::new();
    let (mut a, mut b) = (Device::new(), Device::new());
    for n in 0..450 {
        a.add(&format!("record {n}"));
    }
    assert_eq!(a.sync_fine(&mut server).sent, 450);
    assert_eq!(server.batches, 3);
    assert_eq!(b.sync_fine(&mut server).added, 450);
    assert_equal(&server, &[&a, &b]);

    let mut large = Device::new();
    let mut other = Server::new();
    for _ in 0..25 {
        large.add(&"x".repeat(60_000));
    }
    assert_eq!(large.sync_fine(&mut other).sent, 25);
    assert_eq!(other.batches, 3);
}

/// Answers every request of a run with `reply`.
fn against(device: &mut Device, mut reply: impl FnMut(&Request) -> Answer) -> (Report, u32) {
    let mut run = device.run().unwrap();
    let mut requests = 0;
    loop {
        match run.next() {
            Step::Send(request) => {
                requests += 1;
                run.answer(&reply(&request)).unwrap();
            }
            Step::Store { ids } => {
                let rows = device.rows_for(ids.as_deref());
                let commit = run.commit(device.state.as_deref(), rows, &device.rule).unwrap();
                device.write(commit);
                run.stored().unwrap();
            }
            Step::Wait { .. } => {}
            Step::Done(report) => return (report, requests),
        }
    }
}

#[test]
fn a_server_cannot_keep_a_run_busy_for_ever() {
    let (_, a, _, _) = pair(["one"]);
    let trouble = |code: &str| Outcome::Trouble { code: code.into() };

    let (report, requests) = against(&mut a.clone(), |_| resync());
    assert_eq!((report.outcome, requests), (trouble("resync"), 4));

    // One more page, always.
    let store = Uuid::new_v4();
    let mut n = 0;
    let (report, requests) = against(&mut Device::new(), |_| {
        n += 1;
        answer(
            200,
            &json!({
                "records": [{ "id": new_id(), "revision": n, "deleted": true }],
                "next_since": n, "has_more": true, "revision": n, "store": store, "wiped_at": null,
            }),
        )
    });
    assert_eq!((report.outcome, requests), (trouble("too_much"), 1_000));

    // A page that does not move.
    let (report, requests) = against(&mut Device::new(), |request| {
        let since = if request.path.contains("since=0") { 5 } else { 4 };
        answer(
            200,
            &json!({
                "records": [{ "id": new_id(), "revision": since, "deleted": true }],
                "next_since": 9, "has_more": true, "revision": 9, "store": store, "wiped_at": null,
            }),
        )
    });
    assert_eq!((report.outcome, requests), (trouble("server"), 2));
}

#[test]
fn an_answer_that_makes_no_sense_changes_nothing() {
    let (server, a, _, [one]) = pair(["one"]);
    for body in ["", "{}", "[]", "null", "<html>"] {
        let mut device = a.clone();
        device.set(one, "one a");
        let (report, _) = against(&mut device, |_| Answer {
            status: 200,
            body_json: body.into(),
            retry_after_secs: None,
        });
        assert_eq!(report.outcome, Outcome::Trouble { code: "server".into() });
        assert_eq!(device.text(one).as_deref(), Some("one a"));
        let mut server = server.clone();
        device.sync_fine(&mut server);
        assert_equal(&server, &[&device]);
    }
}

#[test]
fn a_server_that_says_everything_is_deleted_removes_nothing_for_good() {
    let (mut server, mut a, _, [one, two]) = pair(["one", "two"]);
    a.set(two, "two a");
    server.set(one, None);
    server.set(two, None);
    a.sync_fine(&mut server);
    assert_eq!(a.trash[&one], "one");
    assert_eq!(server.texts(&key(7))[&two], "two a");
}

#[test]
fn refusals_end_the_run() {
    let (_, a, _, _) = pair(["one"]);
    let ends = |status: u16, error: &str| {
        let (report, requests) = against(&mut a.clone(), |_| answer(status, &json!({ "error": error })));
        assert_eq!(requests, 1);
        report.outcome
    };
    assert_eq!(ends(401, "unauthorized"), Outcome::SignedOut);
    assert_eq!(
        ends(403, "product_not_enabled"),
        Outcome::Refused {
            code: "product_not_enabled".into()
        }
    );
    assert_eq!(ends(403, "Not a code"), Outcome::Refused { code: "refused".into() });
    assert_eq!(
        ends(404, "not_found"),
        Outcome::Refused {
            code: "not_found".into()
        }
    );
    assert_eq!(
        ends(400, "bad_request"),
        Outcome::Trouble {
            code: "bad_request".into()
        }
    );
    assert_eq!(ends(302, ""), Outcome::Trouble { code: "server".into() });
}

#[test]
fn a_request_that_is_too_large_on_the_way_is_sent_in_smaller_ones() {
    let mut server = Server::new();
    let mut a = Device::new();
    for n in 0..200 {
        a.add(&n.to_string());
    }
    let (report, _) = against(&mut a, |request| {
        let entries = request
            .body_json
            .as_deref()
            .unwrap_or("")
            .matches("base_revision")
            .count();
        if entries > 2 {
            answer(413, &json!({ "error": "payload_too_large" }))
        } else {
            server.handle(request)
        }
    });
    assert_eq!(
        (report.outcome, report.sent, report.waiting),
        (Outcome::UpToDate, 200, 0)
    );
}

// ---- The calls themselves ----

#[test]
fn a_call_that_does_not_fit_the_step_is_refused_and_does_no_harm() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    a.set(one, "one a");
    let mut run = a.run().unwrap();
    let nothing = answer(200, &json!({}));
    assert_eq!(run.answer(&nothing), Err(RecordsError::WrongOrder));
    assert_eq!(run.failed(), Err(RecordsError::WrongOrder));
    assert_eq!(run.stored(), Err(RecordsError::WrongOrder));
    a.step(&mut run, &mut server).unwrap();
    let commit = run.commit(a.state.as_deref(), a.all(), &a.rule);
    assert_eq!(commit.err(), Some(RecordsError::WrongOrder));
    while a.step(&mut run, &mut server).unwrap().is_none() {}
    assert_equal(&server, &[&a]);
    assert!(matches!(run.next(), Step::Done(_)));
    assert_eq!(run.failed(), Err(RecordsError::WrongOrder));
}

#[test]
fn damaged_bytes_are_an_error_and_starting_over_heals_them() {
    let (mut server, mut a, _, [one]) = pair(["one"]);
    a.rows.get_mut(&one).unwrap().sync = vec![9, 9];
    let mut run = a.run().unwrap();
    let commit = run.commit(a.state.as_deref(), a.all(), &a.rule);
    assert_eq!(commit.err(), Some(RecordsError::BadState));
    let bad = a.state.replace(b"damaged".to_vec());
    assert!(bad.is_some());
    assert_eq!(a.run().err(), Some(RecordsError::BadState));
    a.write(start_over(a.all()));
    a.sync_fine(&mut server);
    assert_equal(&server, &[&a]);
}

#[test]
fn behind_follows_the_last_complete_read() {
    let (mut server, mut a, mut b, [one]) = pair(["one"]);
    assert!(behind(None, 0));
    assert!(behind(Some(b"damaged"), 0));
    assert!(!behind(b.state.as_deref(), server.revision));
    a.set(one, "one a");
    a.sync_fine(&mut server);
    assert!(behind(b.state.as_deref(), server.revision));
    b.sync_fine(&mut server);
    assert!(!behind(b.state.as_deref(), server.revision));
}

#[test]
fn an_answer_nobody_asked_for_is_refused() {
    let (_, a, _, _) = pair(["one"]);
    let answered = answer_emptied(a.state.as_deref(), a.all(), false);
    assert_eq!(answered.err(), Some(RecordsError::WrongOrder));
    assert_eq!(answer_emptied(None, a.all(), false).err(), Some(RecordsError::BadState));
}

#[test]
fn nothing_secret_is_printed() {
    let (_, a, _, [id]) = pair(["hidden"]);
    let mut run = a.run().unwrap();
    let step = run.next();
    let store = Step::Store { ids: Some(vec![id]) };
    let wipe = wipe_request(&product(), a.state.as_deref(), true, "secret-token".into()).unwrap();
    let printed = format!(
        "{run:?} {step:?} {store:?} {wipe:?} {:?} {:?} {:?}",
        wipe.request,
        start_over(a.all()),
        answer(200, &json!({ "secret": 1 })),
    );
    for secret in ["secret", "hidden", ACCOUNT, &a.id.to_string(), &id.to_string()] {
        assert!(!printed.contains(secret), "{secret} in {printed}");
    }
}
