//! The requests and answers of the contract.
//!
//! Owns: the JSON, base64 and addresses, and reading an answer strictly: what does not fit the contract is no answer.
//! Every number, list and text in it is bounded before it is used. Must not: decide what an answer means for a record.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::local::Found;
use crate::seal::{Edit, MAX_ENVELOPE, OpenError, Product, RecordsKey, open};

/// How many records a page is asked to hold.
const PAGE: usize = 200;
/// The most records an answer may hold, whatever was asked.
const MAX_PAGE: usize = 500;
/// 200 conflicts of the largest size fit in this; a page of 4 MiB easily.
const MAX_ANSWER: usize = 24 * 1024 * 1024;
/// Every number of the contract stays below this.
const MAX_NUMBER: i64 = 1 << 53;
/// A time in an answer is text to compare, nothing more.
const MAX_TIME: usize = 64;
const MAX_CODE: usize = 40;

/// One request, to be sent with the session of the account. The path starts with `/api/v1`.
#[derive(Clone)]
pub struct Request {
    pub method: &'static str,
    pub path: String,
    pub body_json: Option<String>,
    /// For the `X-Confirm-Token` header, once.
    pub confirm_token: Option<String>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Request({}, [REDACTED])", self.method)
    }
}

/// The answer to it. `retry_after_secs` is the `Retry-After` header.
#[derive(Clone)]
pub struct Answer {
    pub status: u16,
    pub body_json: String,
    pub retry_after_secs: Option<u64>,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Answer({}, [REDACTED])", self.status)
    }
}

// ---- Asking ----

fn address(product: &Product) -> String {
    format!("/api/v1/records/{}", product.as_str())
}

/// The next page. `store` names the store that `since` belongs to; a read from 0 has none.
pub(crate) fn list(product: &Product, since: i64, store: Option<Uuid>) -> Request {
    let mut path = format!("{}?since={since}", address(product));
    if let Some(store) = store {
        path.push_str(&format!("&store={store}"));
    }
    path.push_str(&format!("&limit={PAGE}"));
    Request {
        method: "GET",
        path,
        body_json: None,
        confirm_token: None,
    }
}

pub(crate) fn wipe(product: &Product, store: Uuid, confirm_token: String) -> Request {
    Request {
        method: "DELETE",
        path: format!("{}?store={store}", address(product)),
        body_json: None,
        confirm_token: Some(confirm_token),
    }
}

#[derive(Serialize)]
pub(crate) struct Entry {
    id: Uuid,
    base_revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delete: Option<bool>,
}

impl Entry {
    pub(crate) fn put(id: Uuid, base_revision: i64, envelope: &[u8]) -> Self {
        Self {
            id,
            base_revision,
            ciphertext: Some(BASE64.encode(envelope)),
            delete: None,
        }
    }

    pub(crate) fn delete(id: Uuid, base_revision: i64) -> Self {
        Self {
            id,
            base_revision,
            ciphertext: None,
            delete: Some(true),
        }
    }
}

#[derive(Serialize)]
struct Batch<'a> {
    /// Always there, also when it is null: a batch without it is refused.
    store: Option<Uuid>,
    entries: &'a [Entry],
}

/// `None` never happens: these types always become JSON.
pub(crate) fn batch(product: &Product, store: Option<Uuid>, entries: &[Entry]) -> Option<Request> {
    Some(Request {
        method: "POST",
        path: format!("{}/batch", address(product)),
        body_json: Some(serde_json::to_string(&Batch { store, entries }).ok()?),
        confirm_token: None,
    })
}

// ---- Reading ----

/// What the account says about one record.
pub(crate) struct Arrival {
    pub id: Uuid,
    pub revision: i64,
    pub what: What,
}

pub(crate) enum What {
    Edit(Edit),
    Deleted,
    Unreadable,
    Newer,
}

pub(crate) struct Page {
    pub arrivals: Vec<Arrival>,
    pub next_since: i64,
    pub has_more: bool,
    pub revision: i64,
    pub found: Found,
}

/// What became of one entry of a batch.
pub(crate) enum Outcome {
    /// Stored, or already exactly this, at this revision.
    Stored(i64),
    /// Gone, at this revision; 0: the account does not have it at all.
    Deleted(i64),
    Conflict(Arrival),
    TooLarge,
    LimitReached,
    /// The server cannot do anything with it.
    Invalid,
}

pub(crate) struct BatchAnswer {
    pub revision: i64,
    pub store: Option<Uuid>,
    pub outcomes: Vec<Outcome>,
}

pub(crate) struct Wiped {
    pub revision: i64,
    pub store: Option<Uuid>,
}

#[derive(Deserialize)]
struct WireRecord {
    id: String,
    revision: i64,
    deleted: bool,
    #[serde(default)]
    ciphertext: Option<String>,
}

#[derive(Deserialize)]
struct WirePage {
    records: Vec<WireRecord>,
    next_since: i64,
    has_more: bool,
    revision: i64,
    #[serde(deserialize_with = "may_be_null")]
    store: Option<String>,
    #[serde(deserialize_with = "may_be_null")]
    wiped_at: Option<String>,
}

#[derive(Deserialize)]
struct WireBatch {
    revision: i64,
    #[serde(deserialize_with = "may_be_null")]
    store: Option<String>,
    results: Vec<WireResult>,
}

#[derive(Deserialize)]
struct WireResult {
    id: String,
    status: String,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    current: Option<WireRecord>,
}

#[derive(Deserialize)]
struct WireWiped {
    revision: i64,
    #[serde(deserialize_with = "may_be_null")]
    store: Option<String>,
}

#[derive(Deserialize)]
struct WireError {
    error: String,
}

/// Null is fine, leaving it out is not (serde takes the two for the same without this).
fn may_be_null<'de, D: Deserializer<'de>>(field: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(field)
}

fn json<'a, T: Deserialize<'a>>(text: &'a str) -> Option<T> {
    if text.len() > MAX_ANSWER {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// Only the usual form: 32 digits in five groups.
fn id(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    Uuid::try_parse(text).ok()
}

/// The outer `None`: not an id.
fn store(text: Option<&str>) -> Option<Option<Uuid>> {
    text.map_or(Some(None), |text| id(text).map(Some))
}

fn number(value: i64) -> Option<i64> {
    (0..MAX_NUMBER).contains(&value).then_some(value)
}

fn arrival(key: &RecordsKey, record: &WireRecord) -> Option<Arrival> {
    let id = id(&record.id)?;
    let revision = number(record.revision)?;
    let what = if record.deleted {
        What::Deleted
    } else if revision == 0 {
        return None;
    } else {
        // One record without a usable envelope must not stop all others: it is a record that does not open.
        envelope(record.ciphertext.as_deref()).map_or(What::Unreadable, |bytes| match open(key, id, &bytes) {
            Ok(edit) => What::Edit(edit),
            Err(OpenError::Unreadable) => What::Unreadable,
            Err(OpenError::Newer) => What::Newer,
        })
    };
    Some(Arrival { id, revision, what })
}

fn envelope(text: Option<&str>) -> Option<Vec<u8>> {
    let text = text.filter(|text| text.len() <= MAX_ENVELOPE.div_ceil(3) * 4)?;
    BASE64.decode(text).ok()
}

pub(crate) fn page(key: &RecordsKey, answer: &Answer) -> Option<Page> {
    let page: WirePage = json(&answer.body_json)?;
    if page.records.len() > MAX_PAGE || (page.has_more && page.records.is_empty()) {
        return None;
    }
    let mut arrivals = Vec::with_capacity(page.records.len());
    let mut last = 0;
    for record in &page.records {
        let arrival = arrival(key, record)?;
        // Oldest first, each number once. So no record is in a page twice either: every record has one row there.
        if arrival.revision <= last {
            return None;
        }
        last = arrival.revision;
        arrivals.push(arrival);
    }
    let mut ids: Vec<Uuid> = arrivals.iter().map(|arrival| arrival.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    let wiped_at = page.wiped_at;
    if wiped_at.as_ref().is_some_and(|time| time.len() > MAX_TIME) {
        return None;
    }
    Some(Page {
        arrivals,
        next_since: number(page.next_since)?,
        has_more: page.has_more,
        revision: number(page.revision)?,
        found: Found {
            store: store(page.store.as_deref())?,
            wiped_at,
        },
    })
}

/// `asked`: the entries of the request in their order, and whether each was a delete.
pub(crate) fn batch_answer(key: &RecordsKey, answer: &Answer, asked: &[(Uuid, bool)]) -> Option<BatchAnswer> {
    let batch: WireBatch = json(&answer.body_json)?;
    if batch.results.len() != asked.len() {
        return None;
    }
    let mut outcomes = Vec::with_capacity(asked.len());
    for (result, (asked, delete)) in batch.results.iter().zip(asked) {
        if id(&result.id)? != *asked {
            return None;
        }
        outcomes.push(outcome(key, result, *asked, *delete)?);
    }
    let answer = BatchAnswer {
        revision: number(batch.revision)?,
        store: store(batch.store.as_deref())?,
        outcomes,
    };
    let stored = answer
        .outcomes
        .iter()
        .any(|outcome| matches!(outcome, Outcome::Stored(_)));
    // What was stored is in a store.
    (answer.store.is_some() || !stored).then_some(answer)
}

fn outcome(key: &RecordsKey, result: &WireResult, asked: Uuid, delete: bool) -> Option<Outcome> {
    let revision = || result.revision.and_then(number).filter(|revision| *revision > 0);
    Some(match (result.status.as_str(), delete) {
        ("stored" | "unchanged", false) => Outcome::Stored(revision()?),
        ("deleted", true) => Outcome::Deleted(revision()?),
        ("not_found", true) => Outcome::Deleted(0),
        ("conflict", _) => {
            let current = arrival(key, result.current.as_ref()?)?;
            if current.id != asked {
                return None;
            }
            Outcome::Conflict(current)
        }
        ("too_large", false) => Outcome::TooLarge,
        ("limit_reached", false) => Outcome::LimitReached,
        ("invalid", _) => Outcome::Invalid,
        // `not_applied` belongs to a kind of batch this crate never sends.
        _ => return None,
    })
}

pub(crate) fn wiped(answer: &Answer) -> Option<Wiped> {
    let wiped: WireWiped = json(&answer.body_json)?;
    Some(Wiped {
        revision: number(wiped.revision)?,
        store: store(wiped.store.as_deref())?,
    })
}

/// The code of a refusal, when it looks like one: it goes to the app, so nothing else gets through.
pub(crate) fn error_code(answer: &Answer) -> Option<String> {
    let WireError { error } = json(&answer.body_json)?;
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
    (!error.is_empty() && error.len() <= MAX_CODE && error.bytes().all(plain)).then_some(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use beebeeb_core::kdf::MasterKey;
    use serde_json::{Value, json};
    use zeroize::Zeroizing;

    const STORE: &str = "9a1d3c52-7f0e-4c1b-8a55-2f3f7f0f6e10";
    const ID: &str = "6d0c5a0e-4a53-4a0b-9f0b-3a1f6d1f7c11";
    const OTHER: &str = "0b7c4b7e-31f1-4f0e-8d4a-6b6f0f0b1d22";

    fn key() -> RecordsKey {
        RecordsKey::derive(&MasterKey::from_bytes([7; 32]), &Product::new("example").unwrap()).unwrap()
    }

    fn answer(body: &Value) -> Answer {
        Answer {
            status: 200,
            body_json: body.to_string(),
            retry_after_secs: None,
        }
    }

    fn sealed(text: &str) -> String {
        let edit = Edit {
            counter: 3,
            device: Uuid::from_bytes([2; 16]),
            version: [5; 8],
            below: Vec::new(),
            body: Zeroizing::new(b"body".to_vec()),
        };
        BASE64.encode(crate::seal::seal(&key(), id(text).unwrap(), &edit).unwrap())
    }

    fn good() -> Value {
        json!({
            "records": [
                { "id": ID, "revision": 42, "size": 297, "updated_at": "2026-12-22T21:04:00Z", "deleted": false, "ciphertext": sealed(ID) },
                { "id": OTHER, "revision": 43, "size": 0, "updated_at": "2026-12-22T21:05:00Z", "deleted": true },
            ],
            "next_since": 43, "has_more": false, "revision": 43, "store": STORE, "wiped_at": null, "later": { "new": 1 },
        })
    }

    #[test]
    fn a_page_is_read() {
        let page = page(&key(), &answer(&good())).unwrap();
        assert!(matches!(&page.arrivals[0].what, What::Edit(edit) if edit.body.as_slice() == b"body"));
        assert!(matches!(page.arrivals[1].what, What::Deleted));
        assert_eq!((page.next_since, page.has_more, page.revision), (43, false, 43));
        assert_eq!(page.found.store, id(STORE));
    }

    #[test]
    fn a_page_that_does_not_fit_the_contract_is_no_page() {
        let change = |at: &str, value: Value| {
            let mut page = good();
            *page.pointer_mut(at).unwrap() = value;
            page
        };
        let without = |field: &str| {
            let mut page = good();
            page.as_object_mut().unwrap().remove(field);
            page
        };
        let bad = [
            without("store"),
            without("wiped_at"),
            without("has_more"),
            change("/store", json!("x")),
            change("/store", json!(STORE.replace('-', ""))),
            change("/revision", json!(-1)),
            change("/next_since", json!(1u64 << 53)),
            change("/wiped_at", json!("9".repeat(65))),
            change("/records/0/revision", json!(0)),
            change("/records/0/revision", json!(43)),
            change("/records/1/revision", json!(41)),
            change("/records/1/id", json!(ID)),
            change("/records/1/id", json!("no")),
            json!({ "records": [], "next_since": 5, "has_more": true, "revision": 9, "store": STORE, "wiped_at": null }),
            json!([]),
        ];
        for page_json in &bad {
            assert!(page(&key(), &answer(page_json)).is_none(), "{page_json}");
        }
    }

    #[test]
    fn a_record_without_a_usable_envelope_does_not_stop_the_page() {
        for ciphertext in [
            json!(null),
            json!("%%"),
            json!("AQ=="),
            json!("A".repeat(90_000)),
            json!(sealed(OTHER)),
        ] {
            let mut body = good();
            body["records"][0]["ciphertext"] = ciphertext;
            let page = page(&key(), &answer(&body)).unwrap();
            assert!(matches!(page.arrivals[0].what, What::Unreadable));
        }
        let mut body = good();
        body["records"][0]["ciphertext"] = json!("Ag==");
        let page = page(&key(), &answer(&body)).unwrap();
        assert!(matches!(page.arrivals[0].what, What::Newer));
    }

    #[test]
    fn a_batch_answer_fits_what_was_asked_or_is_none() {
        let asked = [(id(ID).unwrap(), false), (id(OTHER).unwrap(), true)];
        let body = |first: Value, second: Value| {
            answer(&json!({ "revision": 45, "store": STORE, "results": [first, second] }))
        };
        let stored = json!({ "id": ID, "status": "stored", "revision": 45 });
        let deleted = json!({ "id": OTHER, "status": "deleted", "revision": 44 });
        let read = |first: &Value, second: &Value| batch_answer(&key(), &body(first.clone(), second.clone()), &asked);

        let good = read(&stored, &deleted).unwrap();
        assert!(matches!(good.outcomes[..], [Outcome::Stored(45), Outcome::Deleted(44)]));
        let absent = json!({ "id": OTHER, "status": "not_found" });
        assert!(matches!(
            read(&stored, &absent).unwrap().outcomes[1],
            Outcome::Deleted(0)
        ));
        let conflict =
            json!({ "id": OTHER, "status": "conflict", "current": { "id": OTHER, "revision": 0, "deleted": true } });
        assert!(read(&stored, &conflict).is_some());

        for bad in [
            json!({ "id": OTHER, "status": "deleted" }),
            json!({ "id": OTHER, "status": "stored", "revision": 44 }),
            json!({ "id": OTHER, "status": "conflict" }),
            json!({ "id": OTHER, "status": "conflict", "current": { "id": ID, "revision": 4, "deleted": true } }),
            json!({ "id": OTHER, "status": "not_applied" }),
            json!({ "id": OTHER, "status": "something" }),
        ] {
            assert!(read(&stored, &bad).is_none(), "{bad}");
        }
        assert!(read(&deleted, &stored).is_none());
        assert!(batch_answer(&key(), &body(stored.clone(), deleted.clone()), &asked[..1]).is_none());
        let nowhere = json!({ "revision": 45, "store": null, "results": [stored, deleted] });
        assert!(batch_answer(&key(), &answer(&nowhere), &asked).is_none());
    }

    #[test]
    fn requests_follow_the_contract() {
        let product = Product::new("example").unwrap();
        let store = id(STORE);
        assert_eq!(
            list(&product, 0, None).path,
            "/api/v1/records/example?since=0&limit=200"
        );
        assert_eq!(
            list(&product, 7, store).path,
            format!("/api/v1/records/example?since=7&store={STORE}&limit=200")
        );
        let entries = [
            Entry::delete(id(OTHER).unwrap(), 41),
            Entry::put(id(ID).unwrap(), 0, &[1]),
        ];
        let first = batch(&product, None, &entries).unwrap();
        assert_eq!(first.path, "/api/v1/records/example/batch");
        let body: Value = serde_json::from_str(first.body_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            body,
            json!({ "store": null, "entries": [
                { "id": OTHER, "base_revision": 41, "delete": true },
                { "id": ID, "base_revision": 0, "ciphertext": "AQ==" },
            ] })
        );
        let wipe = wipe(&product, store.unwrap(), "secret-token".into());
        assert_eq!(wipe.path, format!("/api/v1/records/example?store={STORE}"));
        assert_eq!(format!("{wipe:?}"), "Request(DELETE, [REDACTED])");
    }

    #[test]
    fn only_a_plain_code_reaches_the_app() {
        let code = |error: &str| error_code(&answer(&json!({ "error": error, "message": "x" })));
        assert_eq!(code("product_not_enabled").as_deref(), Some("product_not_enabled"));
        for bad in ["", "Hello there", "<b>", &"a".repeat(41)] {
            assert_eq!(code(bad), None);
        }
    }
}
