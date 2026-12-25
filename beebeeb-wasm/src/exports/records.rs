//! Records that stay the same on every device, for web (`beebeeb_records`). Thin: the run, its steps and the promises
//! to the app are in `beebeeb-records/README.md`; this file only converts. No rule lives here.
//!
//! A request is `{method, path, body?, needsSession, confirmToken?}` with `body` as JSON text; the answer goes back as
//! `(status, bodyText, retryAfterSecs?)`. Errors throw a `JsError` whose message is the core code (`superseded`,
//! `bad_state`, …), never anything of a record. The master key is copied, used to derive the key of the product, and
//! wiped.
use beebeeb_records::{self as records, Answer, Merge, Product, RecordsError, RecordsKey, Row, Run};
use js_sys::{Array, Function, Object, Uint8Array};
use serde::Serialize;
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

use super::auth_flow::to_js;

// What the functions below take and give, for the generated `.d.ts`.
#[wasm_bindgen(typescript_custom_section)]
const RECORDS_TS: &'static str = r#"
/** `id`: a lower-case UUID (`recordsNewId`). `body`: the product's own bytes, `null` for a record deleted here. `sync`: bytes of core, empty for a new row; store them unchanged. They hold readable copies of what was sent without an answer and of the last body this device and the account agreed on, also while `body` is `null`: protect them exactly like `body` (same encryption, never in a log). */
export type RecordRow = { id: string; body: Uint8Array | null; sync: Uint8Array };

/** `body` is JSON text. Send it with the session of the run's account, and `confirmToken` as `X-Confirm-Token`. Another account is signed in by now, or nobody: do not send it, drop the run. Look every time, also after a `wait`. */
export type RecordsRequest = { method: string; path: string; body?: string; needsSession: boolean; confirmToken?: string };

/** Write all of it in one transaction. `state` `null`: remove the state. `gone`: deleted on the account and not here, with the last body; take them out of the rows and keep them in the Trash of this device for a while. */
export type RecordsCommit = { state: Uint8Array | null; put: RecordRow[]; remove: string[]; gone: RecordRow[] };

/** Emptying the account: store `state` first, then send `request`, while the account of that state is the one signed in. */
export type RecordsWipe = { request: RecordsRequest; state: Uint8Array };

export type RecordsOutcome =
    | { kind: "upToDate" | "signedOut" | "emptied" | "limitReached" | "keyChanged" | "offline" }
    | { kind: "readOnly" | "refused" | "trouble"; code: string }
    | { kind: "emptiedElsewhere"; missing: number };

export type RecordsReport = {
    outcome: RecordsOutcome;
    added: number;
    changed: number;
    removed: number;
    merged: number;
    sent: number;
    waiting: number;
    unreadable: number;
    needsUpdate: number;
};

/** `ids` `null`: all rows of this account and product. */
export type RecordsStep =
    | { kind: "send"; request: RecordsRequest }
    | { kind: "store"; ids: string[] | null }
    | { kind: "wait"; seconds: number }
    | { kind: "done"; report: RecordsReport };

/** Bytes in which nothing of either side is lost; `null` or a throw: "cannot". Called inside `commit`: do not call the run from here. */
export type RecordsMerge = (id: string, base: Uint8Array | null, mine: Uint8Array, theirs: Uint8Array) => Uint8Array | null;
"#;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordsRequestJs {
    method: &'static str,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    needs_session: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm_token: Option<String>,
}

impl From<records::Request> for RecordsRequestJs {
    fn from(request: records::Request) -> Self {
        Self {
            method: request.method,
            path: request.path,
            body: request.body_json,
            needs_session: true,
            confirm_token: request.confirm_token,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum OutcomeJs {
    UpToDate,
    ReadOnly { code: String },
    Refused { code: String },
    SignedOut,
    EmptiedElsewhere { missing: u32 },
    Emptied,
    LimitReached,
    KeyChanged,
    Offline,
    Trouble { code: String },
}

impl From<records::Outcome> for OutcomeJs {
    fn from(outcome: records::Outcome) -> Self {
        match outcome {
            records::Outcome::UpToDate => Self::UpToDate,
            records::Outcome::ReadOnly { code } => Self::ReadOnly { code },
            records::Outcome::Refused { code } => Self::Refused { code },
            records::Outcome::SignedOut => Self::SignedOut,
            records::Outcome::EmptiedElsewhere { missing } => Self::EmptiedElsewhere { missing },
            records::Outcome::Emptied => Self::Emptied,
            records::Outcome::LimitReached => Self::LimitReached,
            records::Outcome::KeyChanged => Self::KeyChanged,
            records::Outcome::Offline => Self::Offline,
            records::Outcome::Trouble { code } => Self::Trouble { code },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportJs {
    outcome: OutcomeJs,
    added: u32,
    changed: u32,
    removed: u32,
    merged: u32,
    sent: u32,
    waiting: u32,
    unreadable: u32,
    needs_update: u32,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum StepJs {
    Send { request: RecordsRequestJs },
    Store { ids: Option<Vec<String>> },
    Wait { seconds: u32 },
    Done { report: ReportJs },
}

impl From<records::Step> for StepJs {
    fn from(step: records::Step) -> Self {
        match step {
            records::Step::Send(request) => Self::Send {
                request: request.into(),
            },
            records::Step::Store { ids } => Self::Store {
                ids: ids.map(|ids| ids.iter().map(Uuid::to_string).collect()),
            },
            records::Step::Wait { seconds } => Self::Wait { seconds },
            records::Step::Done(report) => Self::Done {
                report: ReportJs {
                    added: report.added,
                    changed: report.changed,
                    removed: report.removed,
                    merged: report.merged,
                    sent: report.sent,
                    waiting: report.waiting,
                    unreadable: report.unreadable,
                    needs_update: report.needs_update,
                    outcome: report.outcome.into(),
                },
            },
        }
    }
}

// ── Conversions ──────────────────────────────────────────────────────────────

fn err(e: RecordsError) -> JsError {
    JsError::new(e.code())
}

fn bad_input() -> JsError {
    err(RecordsError::BadInput)
}

/// Only the text this binding itself hands out. The app looks a row up by this text, so another spelling of the same
/// id (upper case) would come back as a row it does not have.
fn id_in(text: &str) -> Option<Uuid> {
    Uuid::try_parse(text).ok().filter(|id| id.to_string() == text)
}

fn field(row: &JsValue, name: &str) -> Result<JsValue, JsError> {
    js_sys::Reflect::get(row, &JsValue::from_str(name)).map_err(|_| bad_input())
}

fn bytes_in(value: &JsValue) -> Result<Vec<u8>, JsError> {
    value
        .dyn_ref::<Uint8Array>()
        .map(Uint8Array::to_vec)
        .ok_or_else(bad_input)
}

fn bytes_out(bytes: Option<&[u8]>) -> JsValue {
    bytes.map_or(JsValue::NULL, |bytes| Uint8Array::from(bytes).into())
}

/// `body` must be there: `null` is a delete, so a field that is only missing is refused and never taken for one.
fn row_in(row: &JsValue) -> Result<Row, JsError> {
    let id = field(row, "id")?
        .as_string()
        .and_then(|text| id_in(&text))
        .ok_or_else(bad_input)?;
    let body = field(row, "body")?;
    let body = if body.is_null() { None } else { Some(bytes_in(&body)?) };
    Ok(Row {
        id,
        body,
        sync: bytes_in(&field(row, "sync")?)?,
    })
}

fn rows_in(rows: &JsValue) -> Result<Vec<Row>, JsError> {
    if !Array::is_array(rows) {
        return Err(bad_input());
    }
    Array::from(rows).iter().map(|row| row_in(&row)).collect()
}

fn row_out(row: &Row) -> Result<JsValue, JsError> {
    let out = Object::new();
    crate::set(&out, "id", JsValue::from_str(&row.id.to_string()))?;
    crate::set(&out, "body", bytes_out(row.body.as_deref()))?;
    crate::set(&out, "sync", bytes_out(Some(&row.sync)))?;
    Ok(out.into())
}

fn rows_out(rows: &[Row]) -> Result<JsValue, JsError> {
    let out = Array::new();
    for row in rows {
        out.push(&row_out(row)?);
    }
    Ok(out.into())
}

fn commit_out(commit: records::Commit) -> Result<JsValue, JsError> {
    let remove = Array::new();
    for id in &commit.remove {
        remove.push(&JsValue::from_str(&id.to_string()));
    }
    let out = Object::new();
    crate::set(&out, "state", bytes_out(commit.state.as_deref()))?;
    crate::set(&out, "put", rows_out(&commit.put)?)?;
    crate::set(&out, "remove", remove.into())?;
    crate::set(&out, "gone", rows_out(&commit.gone)?)?;
    Ok(out.into())
}

fn answer_in(status: u16, body: &str, retry_after_secs: Option<u32>) -> Answer {
    Answer {
        status,
        body_json: body.to_owned(),
        retry_after_secs: retry_after_secs.map(u64::from),
    }
}

fn product_and_key(product: &str, master_key: &[u8]) -> Result<(Product, RecordsKey), JsError> {
    let product = Product::new(product).map_err(err)?;
    let master = crate::master_key_from_slice(master_key).map_err(|_| bad_input())?;
    let key = RecordsKey::derive(&master, &product).map_err(err)?;
    Ok((product, key))
}

/// The app's function. What it throws may hold a record, so it is dropped unread.
struct MergeJs<'a>(&'a Function);

impl Merge for MergeJs<'_> {
    fn merge(&self, id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
        let args = Array::new();
        args.push(&JsValue::from_str(&id.to_string()));
        args.push(&bytes_out(base));
        args.push(&bytes_out(Some(mine)));
        args.push(&bytes_out(Some(theirs)));
        let merged = self.0.apply(&JsValue::UNDEFINED, &args).ok()?;
        merged.dyn_ref::<Uint8Array>().map(Uint8Array::to_vec)
    }
}

// ── The run ──────────────────────────────────────────────────────────────────

/// One run: `next()`, do what it says, tell it how that went, until `{kind: "done"}`. `beebeeb-records/README.md` has
/// the loop. `free()` it afterwards; it may be dropped at any moment.
#[wasm_bindgen]
pub struct RecordsRun {
    run: Run,
    merge: Function,
}

#[wasm_bindgen]
impl RecordsRun {
    /// `deviceId` is a random UUID kept on this device; `state` is what the app stored, nothing before the first run.
    /// A state of another account or product is refused (`other_account`).
    #[wasm_bindgen(constructor)]
    pub fn new(
        account_id: String,
        product: &str,
        device_id: &str,
        master_key: &[u8],
        #[wasm_bindgen(unchecked_param_type = "RecordsMerge")] merge: Function,
        state: Option<Vec<u8>>,
    ) -> Result<RecordsRun, JsError> {
        let (product, key) = product_and_key(product, master_key)?;
        let device_id = Uuid::try_parse(device_id).map_err(|_| bad_input())?;
        let run = Run::new(
            records::RunConfig {
                account_id,
                product,
                device_id,
                key: key.into(),
            },
            state.as_deref(),
        )
        .map_err(err)?;
        Ok(Self { run, merge })
    }

    /// What to do now; the same step again until it is answered.
    #[allow(clippy::should_implement_trait)]
    #[wasm_bindgen(unchecked_return_type = "RecordsStep")]
    pub fn next(&mut self) -> Result<JsValue, JsError> {
        to_js(&StepJs::from(self.run.next()))
    }

    pub fn answer(&mut self, status: u16, body: &str, retry_after_secs: Option<u32>) -> Result<(), JsError> {
        self.run.answer(&answer_in(status, body, retry_after_secs)).map_err(err)
    }

    /// No answer: no internet, a timeout.
    pub fn failed(&mut self) -> Result<(), JsError> {
        self.run.failed().map_err(err)
    }

    /// Synchronous: call it inside the transaction, with the state and the rows read in that transaction. Throws
    /// `superseded` when another run took over: abort the transaction and drop this run.
    #[wasm_bindgen(unchecked_return_type = "RecordsCommit")]
    pub fn commit(
        &mut self,
        state: Option<Vec<u8>>,
        #[wasm_bindgen(unchecked_param_type = "RecordRow[]")] rows: JsValue,
    ) -> Result<JsValue, JsError> {
        let commit = self
            .run
            .commit(state.as_deref(), rows_in(&rows)?, &MergeJs(&self.merge))
            .map_err(err)?;
        commit_out(commit)
    }

    /// The transaction of the last `commit` succeeded.
    pub fn stored(&mut self) -> Result<(), JsError> {
        self.run.stored().map_err(err)
    }
}

// ── Without a run ────────────────────────────────────────────────────────────

/// The id of a new record. Never use the id of a deleted record again.
#[wasm_bindgen(js_name = recordsNewId)]
pub fn records_new_id() -> String {
    records::new_id().to_string()
}

/// The longest body a record can have.
#[wasm_bindgen(js_name = recordsMaxBodyBytes)]
pub fn records_max_body_bytes() -> u32 {
    records::MAX_BODY_BYTES as u32
}

/// The account does not have this row as it is now.
#[wasm_bindgen(js_name = recordsRowWaiting)]
pub fn records_row_waiting(#[wasm_bindgen(unchecked_param_type = "RecordRow")] row: JsValue) -> Result<bool, JsError> {
    Ok(records::row_waiting(&row_in(&row)?))
}

/// Whether `records.changed` with this revision tells this device something new. A revision that is no whole number a
/// JS number can hold exactly throws `bad_input`.
#[wasm_bindgen(js_name = recordsBehind)]
pub fn records_behind(state: Option<Vec<u8>>, revision: f64) -> Result<bool, JsError> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    if revision.fract() != 0.0 || !(0.0..=MAX_SAFE).contains(&revision) {
        return Err(bad_input());
    }
    Ok(records::behind(state.as_deref(), revision as i64))
}

/// The person's answer to `emptiedElsewhere`, over all rows. `sendAgain` false: remove here what was removed there (own
/// unsent changes stay).
#[wasm_bindgen(js_name = recordsAnswerEmptied, unchecked_return_type = "RecordsCommit")]
pub fn records_answer_emptied(
    state: Option<Vec<u8>>,
    #[wasm_bindgen(unchecked_param_type = "RecordRow[]")] rows: JsValue,
    send_again: bool,
) -> Result<JsValue, JsError> {
    commit_out(records::answer_emptied(state.as_deref(), rows_in(&rows)?, send_again).map_err(err)?)
}

/// Forget the account and keep every body.
#[wasm_bindgen(js_name = recordsStartOver, unchecked_return_type = "RecordsCommit")]
pub fn records_start_over(
    #[wasm_bindgen(unchecked_param_type = "RecordRow[]")] rows: JsValue,
) -> Result<JsValue, JsError> {
    commit_out(records::start_over(rows_in(&rows)?))
}

/// Remove everything of this product from the account, as the last complete run saw it. The token comes from the step-up.
/// Store the state first, then send the request. `bad_state`: no complete run yet. `sendAgain` is the same here and in
/// `recordsAfterWipe`.
#[wasm_bindgen(js_name = recordsWipeRequest, unchecked_return_type = "RecordsWipe")]
pub fn records_wipe_request(
    product: &str,
    state: Option<Vec<u8>>,
    send_again: bool,
    confirm_token: String,
) -> Result<JsValue, JsError> {
    let product = Product::new(product).map_err(err)?;
    let wipe = records::wipe_request(&product, state.as_deref(), send_again, confirm_token).map_err(err)?;
    let out = Object::new();
    crate::set(&out, "request", to_js(&RecordsRequestJs::from(wipe.request))?)?;
    crate::set(&out, "state", bytes_out(Some(&wipe.state)))?;
    Ok(out.into())
}

/// After the answer to `recordsWipeRequest`, over all rows. `sendAgain`: everything of this device goes up again with
/// the next run; otherwise as `recordsStartOver`. `resync_required`: another device was first and nothing was removed;
/// start a run.
#[wasm_bindgen(js_name = recordsAfterWipe, unchecked_return_type = "RecordsCommit")]
#[allow(clippy::too_many_arguments)]
pub fn records_after_wipe(
    account_id: &str,
    product: &str,
    master_key: &[u8],
    state: Option<Vec<u8>>,
    #[wasm_bindgen(unchecked_param_type = "RecordRow[]")] rows: JsValue,
    status: u16,
    body: &str,
    send_again: bool,
) -> Result<JsValue, JsError> {
    let (product, key) = product_and_key(product, master_key)?;
    let commit = records::after_wipe(
        account_id,
        &product,
        &key,
        state.as_deref(),
        rows_in(&rows)?,
        &answer_in(status, body, None),
        send_again,
    )
    .map_err(err)?;
    commit_out(commit)
}
