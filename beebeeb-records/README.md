# beebeeb-records

Small encrypted records that stay the same on every device of an account: settings, entries, keys. This crate is the client half: it seals
and opens records and it decides what to ask, what to send, what to store and what to merge. The server sees an id, a revision, a size and a
time, never the kind or the content.

It has no network, no storage and no clock of its own. The app sends the requests it is given, and stores what it is given in one local
transaction. The rules are here, once, for iPhone, Mac, Android and web.

`product` is a slug (`example` in the examples): a lower-case letter, then lower-case letters, digits and dashes, 32 at most. Every call blocks for a
short time; call from a background thread.

What a product writes itself: the format of `body`, the merge of two bodies, the storage, and sending. An app calls `RecordsRun` of the bindings and a
product crate gives it the body and the merge; a product crate that is Rust all the way drives `Run` itself. Both do the same.

**The key.** Records are sealed with a key of their own per product, made from the account master key. `RecordsRun` of the bindings takes the master key
and makes it. A product crate that drives `Run` itself never needs the master key: it takes the ready key (`RecordsKey`) from whoever holds the session,
on a phone or a Mac from the native client of the bindings, on the web from the page. The section of each language below says how.

## The three things an app stores

1. **Rows**: one per record, with three columns.

   | column | meaning |
   |---|---|
   | `id` | a UUID; `records_new_id()` for a new record. Never use the id of a deleted record again. In Swift, Kotlin and TypeScript it is text, in lower case with dashes; any other spelling is `bad_input` (Swift's `uuidString` is upper case). |
   | `body` | the product's own bytes; `NULL` means "deleted here, the account does not know it yet" |
   | `sync` | bytes that belong to this crate; empty for a new row. Store what you are given, never change it. It holds readable copies of the last body this device and the account agreed on and of what was sent since and got no answer (three bodies at most, one as a rule), also while `body` is `NULL`: protect it exactly like `body` (same encryption, same file protection, never in a log). |

2. **State**: one blob per account and product; absent before the first run.
3. Nothing else for this crate. There is no "changed" flag: this crate compares `body` with what the account has. So keep the exact bytes of
   `body` until a person changes something. Do not write them again in another order, or two versions of the app keep sending each other the
   same record.

A local edit is: write the new `body`. A local delete is: set `body` to `NULL` (keep the row and its `sync`). A new record is: a new row with
an empty `sync`. This may happen at any time, also in the middle of a run, also in another process. Then start a run.

"All rows" is always every row of this account and product, those with `body` `NULL` too: without them a delete is never sent. The list a person sees
leaves them out. **Undo of a delete**, as long as the row is there: write the old `body` back in the same row and keep its `sync`. Then the record comes back
everywhere, also when the delete had arrived already and its answer got lost. When the row is gone it is a new record with a new id. A body longer than `records_max_body_bytes()` is not refused here, but it is never sent and stays waiting: check before saving.

## One run

```text
run = RecordsRun(account, product, device, key, merger, state)
loop:
  step = run.next()
  Send(request)   -> is the account of this run still the one signed in? No: drop the run
                     yes: send it with the session of that account; run.answer(response), or run.failed() when there was no answer
  Store(ids)      -> one local transaction:
                        state = read the state; rows = read the rows (ids = nil: all rows)
                        commit = run.commit(state, rows)
                        write commit.put, delete commit.remove, take commit.gone out of the rows (see below), write commit.state
                     after the transaction succeeded: run.stored()
                     (when it failed: ask next() again, the same step comes back; or drop the run)
  Wait(seconds)   -> wait, then next()
  Done(report)    -> finished
```

A run can be dropped at any moment, also by a crash: nothing is lost, the next one goes on. Rows that `ids` names and that do not exist are
left out of `rows`; the order does not matter. The first step is always a `Store` of all rows. After the last page comes another one, before
anything is sent: a row that the product took away until then, because it equals one that came in, never goes out. `commit` throws `superseded`
when the stored state is no longer the one of this run (another process ran, sync was turned off, another account signed in): roll the
transaction back, drop the run, start a new one if still wanted. The same edit is never lost in this way: a run never stores a change it did
not read in the same transaction.

State and rows go together. Throw the state away only with `records_start_over`; with no state, every `sync` counts as empty.

`commit.gone` are records that were deleted on the account and not on this device, with their last body. A delete carries no proof, so nothing goes
for good on the word of the server: the product keeps such a body for 30 days in the Trash of this device and does not send it, unless it was in the
Trash already or is of a kind that costs nothing to make again. Restoring it makes a new record with a new id. `commit.remove` is what the person
deleted here, or asked to remove here too.

Start a run when the app opens, when the network returns, after a local change, and when `records.changed` (it holds `product` and `revision`) arrives
with a revision for which `records_behind(state, revision)` is true. One run at a time per account and product is enough; a second one does no harm.

**Sending.** `path` comes after the address of the API, and `body` is JSON (`Content-Type: application/json`). Send it with the session like every other
request of the app, and `confirm_token`, when there is one, as the header `X-Confirm-Token`. Give every answer to `answer`, whatever its status, with its
text unchanged and with `Retry-After` in seconds. Do not repeat a request in the network layer: the run does that and knows when. Renew a session that ran
out before giving a 401: a 401 ends the run with `SignedOut`.

**Only while the account of the run is the one signed in.** Compare before every `Send`, also after a `Wait`, which can take five minutes, and when it is
another one or nobody, drop the run: do not send, and do not call `failed()`. A request holds records of one account, sealed with its key; the first one of a
new account even names no store, so another account that has none yet would take it, and the records would be in the wrong account. The same holds
for the request of `records_wipe_request`.

**Merging.** `merge` gets the last body both sides had and the two that came of it. The result has to hold every change of both. Give the same bytes whichever
side is `mine`, and exactly `theirs` when `mine` adds nothing: then two devices that merge at the same time agree at once. `base` is what theirs was really built on,
also when that is an edit of this device that got no answer. Without a `base` nobody knows what
either side took out: keep everything of both. That happens after a restore of the server, after emptying, and when a deleted record comes back from a device that missed its last edit. Keep fields the app does not know. A record written by an app that is too new to merge: answer "cannot".

`Trouble` codes: `server` (an answer that makes no sense, or it keeps failing), `resync` (told to read everything again more than three times),
`rate_limited`, `too_much` (more than an account can hold), `invalid` (one record was refused, the rest went), `bad_request`, `old_key` (see "A new
master key"), and in Swift and Kotlin `trouble` (a call broke off inside the run). All of them: nothing is lost, run again later.

**Outside a run** there are `records_answer_emptied`, `records_after_wipe` and `records_start_over`. They too work on the state and all rows as read in one
local transaction and give a `commit` to write in it. A run that is busy meanwhile ends with `superseded`. Start a run afterwards, unless sync is off now.

## Swift and Kotlin

A product crate behind its own Swift or Kotlin functions takes a `NativeClientHandle` and asks it for the key: see "The key in a product crate" in the
section for Rust. No key of a product or of its records ever reaches Swift or Kotlin.

In the generated `beebeeb_uniffi`. Swift and Kotlin names are the usual camelCase forms (`records_new_id` is `recordsNewId`,
`retry_after_secs` is `retryAfterSecs`; an error type ends in `Exception` in Kotlin). `AuthHttpRequest`, `AuthHttpResponse` and `MasterKeyHandle` are
the existing types. The bytes (`Vec<u8>` below) are `Data` in Swift and `ByteArray` in Kotlin.

```rust
object RecordsRun {
    new(account_id: String, product: String, device_id: String /* a random UUID; see "The device id" */,
        master_key: Arc<MasterKeyHandle>, merger: Box<dyn RecordsMerger>, state: Option<Vec<u8>>) -> Result<Arc<RecordsRun>, RecordsFfiError>
    fn next() -> RecordsStep                                            // the same step again until it is answered
    fn answer(response: AuthHttpResponse) -> Result<(), RecordsFfiError>
    fn failed() -> Result<(), RecordsFfiError>                          // no answer: no internet, a timeout
    fn commit(state: Option<Vec<u8>>, rows: Vec<RecordRow>) -> Result<RecordsCommit, RecordsFfiError>
    fn stored() -> Result<(), RecordsFfiError>
}

callback interface RecordsMerger {
    // Both sides changed the record. Return bytes in which nothing of either side is lost. `base` is what both started from; nil when that
    // is not known. nil or an error as the answer: "cannot" (a newer app wrote it); both stay where they are and the row waits. What was
    // thrown is dropped unread, also an exception that is not declared. A merge that never throws needs no `throws` in Swift.
    // Do not call the run from here (it says `wrong_order`), and do not start a transaction: this is called inside `commit`.
    fn merge(id: String, base: Option<Vec<u8>>, mine: Vec<u8>, theirs: Vec<u8>) -> Result<Option<Vec<u8>>, RecordsMergeError>
}
enum RecordsMergeError { Cannot }

enum RecordsStep {
    Send { request: AuthHttpRequest },
    Store { ids: Option<Vec<String>> },      // nil: all rows of this account and product
    Wait { seconds: u32 },
    Done { report: RecordsReport },
}
struct RecordRow { id: String, body: Option<Vec<u8>>, sync: Vec<u8> }
struct RecordsCommit { state: Option<Vec<u8>> /* nil: remove the state */, put: Vec<RecordRow>, remove: Vec<String>,
                       gone: Vec<RecordRow> /* deleted on the account, not here: the last body, an empty sync */ }

struct RecordsReport {
    outcome: RecordsOutcome,
    added: u32, changed: u32, removed: u32,  // on this device; removed counts what came in `gone`
    merged: u32,                             // changed on both sides
    sent: u32,                               // changes and deletes the account took
    waiting: u32,                            // changes of this device the account does not have yet
    unreadable: u32,                         // on the account, not opened with this key
    needs_update: u32,                       // on the account, written by a newer app
}
enum RecordsOutcome {
    UpToDate,
    ReadOnly { code: String },               // read, but may not write: "product_not_enabled", "account_frozen"
    Refused { code: String },                // may not even read: "product_not_enabled", "not_found", or another code of the server
    SignedOut,
    EmptiedElsewhere { missing: u32 },       // another device emptied the account; ask, then records_answer_emptied. Nothing was sent
    Emptied,                                 // this device asked to empty the account to stop using it, no answer came, and it was emptied:
                                             // records_start_over. Nothing was sent, also when another device filled it again
    LimitReached,                            // the account is full; what is waiting stays here
    KeyChanged,                              // nothing on the account opens with this key; see "A new master key". Nothing was sent
    Offline,                                 // tried several times
    Trouble { code: String },                // "server", "resync", "rate_limited", "too_much", "invalid", "bad_request", "old_key"
}

fn records_new_id() -> String
fn records_max_body_bytes() -> u32                                      // 65,100
fn records_row_waiting(row: RecordRow) -> bool                          // the account does not have this row as it is now
fn records_behind(state: Option<Vec<u8>>, revision: i64) -> bool

// The answer to EmptiedElsewhere. send_again false: remove here what was removed there (own unsent changes stay). "wrong_order": nothing was asked.
fn records_answer_emptied(state: Option<Vec<u8>>, rows: Vec<RecordRow>, send_again: bool) -> Result<RecordsCommit, RecordsFfiError>

// Sync off on this device, or the same rows for another account: forgets the account, keeps every body. The state goes.
fn records_start_over(rows: Vec<RecordRow>) -> RecordsCommit

// Remove everything of this product from the account, as the last complete run saw it. The token comes from `StepUpFlow` without a
// purpose. Store `state` first, then
// send `request`. "bad_state": no complete run yet, so run once first. `send_again` is the same here and in records_after_wipe.
fn records_wipe_request(product: String, state: Option<Vec<u8>>, send_again: bool, confirm_token: String) -> Result<RecordsWipe, RecordsFfiError>
struct RecordsWipe { request: AuthHttpRequest, state: Vec<u8> }
// After its answer. send_again true: everything of this device goes up again with the next run. false: as records_start_over.
// "resync_required": the account changed since that run and nothing was removed. See "Emptying the account".
fn records_after_wipe(account_id: String, product: String, master_key: Arc<MasterKeyHandle>, state: Option<Vec<u8>>,
                      rows: Vec<RecordRow>, response: AuthHttpResponse, send_again: bool) -> Result<RecordsCommit, RecordsFfiError>

enum RecordsFfiError { Records { code: String } }
    // "bad_input", "bad_state" (state or sync bytes are damaged: records_start_over, then run), "other_account", "superseded", "wrong_order",
    // "resync_required", "unauthorized", "refused", "rate_limited", "trouble". Never anything secret.
```

## TypeScript

```ts
type RecordRow = { id: string; body: Uint8Array | null; sync: Uint8Array };
type RecordsRequest = { method: string; path: string; body?: string; needsSession: boolean; confirmToken?: string };
type RecordsCommit = { state: Uint8Array | null; put: RecordRow[]; remove: string[]; gone: RecordRow[] };
type RecordsWipe = { request: RecordsRequest; state: Uint8Array };
type RecordsOutcome =
  | { kind: 'upToDate' | 'signedOut' | 'emptied' | 'limitReached' | 'keyChanged' | 'offline' }
  | { kind: 'readOnly' | 'refused' | 'trouble'; code: string }
  | { kind: 'emptiedElsewhere'; missing: number };
type RecordsReport = { outcome: RecordsOutcome; added: number; changed: number; removed: number; merged: number; sent: number;
                       waiting: number; unreadable: number; needsUpdate: number };
type RecordsStep =
  | { kind: 'send'; request: RecordsRequest } | { kind: 'store'; ids: string[] | null }
  | { kind: 'wait'; seconds: number } | { kind: 'done'; report: RecordsReport };
type RecordsMerge = (id: string, base: Uint8Array | null, mine: Uint8Array, theirs: Uint8Array) => Uint8Array | null;

class RecordsRun {
  constructor(accountId: string, product: string, deviceId: string, masterKey: Uint8Array, merge: RecordsMerge, state?: Uint8Array | null);
  next(): RecordsStep;
  answer(status: number, body: string, retryAfterSecs?: number | null): void;
  failed(): void;
  commit(state: Uint8Array | null, rows: RecordRow[]): RecordsCommit;   // synchronous: call it inside the IndexedDB transaction
  stored(): void;
  free(): void;
}
function recordsNewId(): string;
function recordsMaxBodyBytes(): number;
function recordsRowWaiting(row: RecordRow): boolean;
function recordsBehind(state: Uint8Array | null, revision: number): boolean;
function recordsAnswerEmptied(state: Uint8Array | null, rows: RecordRow[], sendAgain: boolean): RecordsCommit;
function recordsStartOver(rows: RecordRow[]): RecordsCommit;
function recordsWipeRequest(product: string, state: Uint8Array | null, sendAgain: boolean, confirmToken: string): RecordsWipe;
function recordsAfterWipe(accountId: string, product: string, masterKey: Uint8Array, state: Uint8Array | null, rows: RecordRow[],
                          status: number, body: string, sendAgain: boolean): RecordsCommit;
```

A product with its own wasm module drives the run there. The page gives that module the key of its records and never the master key; the module makes a
`RecordsKey::from_bytes` of it.

```ts
function deriveRecordsKey(masterKey: Uint8Array, slug: string): Uint8Array;   // 32 bytes, for this product only

const key = deriveRecordsKey(masterKey, 'example');
try { engine.open(key); } finally { key.fill(0); }                            // `engine`: the product's own module
```

wasm-bindgen copies an argument into the memory of the module that takes it. `beebeeb-wasm` wipes such a copy when it is freed; a product's module does the
same with its own allocator, or takes the bytes as a `Vec<u8>` and wipes that.

Errors are thrown as an `Error` whose message is the code. A merge function that throws, or gives anything that is no `Uint8Array`, counts as "cannot".
A row has all three fields: `body: null` is a delete, a `body` that is missing is `bad_input`. `recordsBehind` throws `bad_input` for a revision that is no
whole number from 0 to 2^53 - 1. The confirm token comes from `AuthStepUp` without a purpose. A run has no clock and no promise in it: `await` between the calls, never inside the
IndexedDB transaction between reading the rows and writing the commit.

## Rust (a product crate that drives the run itself)

```toml
beebeeb-records = { path = "../beebeeb-records" }
beebeeb-uniffi = { path = "../beebeeb-uniffi" }                         # NativeClientHandle; not on the web
beebeeb-core = { path = "../beebeeb-core", default-features = false }   # MasterKey, only for `RecordsKey::derive`
uuid = { version = "1", features = ["v4"] }
```

On the web the crate that is built for `wasm32-unknown-unknown` turns on the randomness, as `beebeeb-wasm` does (`uuid` with `js`, `getrandom` 0.2 with `js`).

```rust
use std::sync::Arc;
use beebeeb_records::{Run, RunConfig, Step, Row, Commit, Merge, Request, Answer, Report, Outcome, Wipe, RecordsError, Product, RecordsKey};

let product = Product::new("example")?;
let key: Arc<RecordsKey> = account.records_key(&product)?.into();                  // see "The key in a product crate"; wiped with the last Arc
let mut run = Run::new(RunConfig { account_id: String, product, device_id: uuid::Uuid, key: key.clone() }, state /* Option<&[u8]> */)?;

run.next() -> Step                         // Step::Send(Request) | Step::Store { ids: Option<Vec<Uuid>> } | Step::Wait { seconds: u32 } | Step::Done(Report)
run.answer(&Answer) -> Result<(), RecordsError>
run.failed() -> Result<(), RecordsError>
run.commit(state: Option<&[u8]>, rows: Vec<Row>, merge: &dyn Merge) -> Result<Commit, RecordsError>
run.stored() -> Result<(), RecordsError>

struct Request { method: &'static str, path: String, body_json: Option<String>, confirm_token: Option<String> }   // path starts with /api/v1
struct Answer  { status: u16, body_json: String, retry_after_secs: Option<u64> }
struct Row     { id: Uuid, body: Option<Vec<u8>>, sync: Vec<u8> }                                                  // body is wiped on drop
struct Commit  { state: Option<Vec<u8>>, put: Vec<Row>, remove: Vec<Uuid>, gone: Vec<Row> }
struct Wipe    { request: Request, state: Vec<u8> }

trait Merge { fn merge(&self, id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>>; }

fn new_id() -> Uuid;                       const MAX_BODY_BYTES: usize;
fn row_waiting(&Row) -> bool;              fn behind(Option<&[u8]>, i64) -> bool;
fn answer_emptied(Option<&[u8]>, Vec<Row>, send_again: bool) -> Result<Commit, RecordsError>;
fn start_over(Vec<Row>) -> Commit;
fn wipe_request(&Product, Option<&[u8]>, send_again: bool, confirm_token: String) -> Result<Wipe, RecordsError>;
fn after_wipe(account_id: &str, &Product, &RecordsKey, Option<&[u8]>, Vec<Row>, &Answer, send_again: bool) -> Result<Commit, RecordsError>;
```

`Report` and `Outcome` have the fields and names of the section for Swift and Kotlin. A closure `|id, base, mine, theirs| ...` with these types is a `Merge`
too. `Run` can move to another thread. `Row` wipes itself, so its fields cannot be moved out: `row.body.take()`. `Row::sync` may live inside the product's
own file; `RecordsError::code()` gives the codes above. `seal`, `open`, `Edit` and `OpenError` are there for a tool that works on one envelope; a
product that uses `Run` needs none of them.

**The key in a product crate.** Four ways, the same key:

```rust
impl MasterKeyHandle {                                                              // beebeeb-uniffi, for Rust only; knows nothing of a lock
    fn records_key(&self, product: &Product) -> Result<RecordsKey, CryptoError>;
}
impl NativeClientHandle {                                                           // beebeeb-uniffi, for Rust only
    fn records_key(&self, product: &Product) -> Result<RecordsKey, ServiceError>;   // SessionRequired, ScreenLocked or VaultClosed: no key
}
impl RecordsKey {
    fn from_bytes(bytes: [u8; 32], product: &Product) -> RecordsKey;                // the web: the bytes of `deriveRecordsKey`; this copy is wiped
    fn derive(master_key: &MasterKey, product: &Product) -> Result<RecordsKey, RecordsError>;   // code that holds the master key anyway, and tests
}
```

`RunConfig.key` is an `Arc`: keep one while the account is open and give every run a clone (from a `RecordsKey`: `.into()`). Drop it when the person signs
out, when the vault closes and when another account signs in.

The key, `account_id` and the rows have to be of one account. Read `account.generation()` first, then `account.client().account_id()` and the key, and compare the generation
again before the run starts, before every `Send` (also after a `Wait`) and in every transaction that stores a `commit`: when it changed, drop the key and the run and begin again.

Send with `Client::product_request_for(account_id, ...)` of `beebeeb-client`, never with a request that only takes the session of the moment: it refuses with `StaleAccount` when
another account is signed in. That error, `InvalidAuthentication` (nobody is signed in) and `VaultClosed` drop the run; `failed()` is only for a request that got no answer.
`Request::confirm_token` goes in the header `X-Confirm-Token`; `status`, `body` as text and `retry_after()` of what comes back are the `Answer`.

The whole loop, with a `db` and a `http` of the product:

```rust
fn sync(db: &mut Db, http: &Http, config: RunConfig, merge: &dyn Merge) -> Result<Report, SyncError> {
    let account_id = config.account_id.clone();
    let mut run = Run::new(config, db.state()?.as_deref())?;
    loop {
        match run.next() {
            // On the session of this account or not at all (`product_request_for`). Another account is signed in: an error,
            // so the run ends here. `None` is only for "no answer".
            Step::Send(request) => match http.send(&account_id, &request)? {
                Some(answer) => run.answer(&answer)?,   // whatever its status
                None => run.failed()?,
            },
            Step::Store { ids } => {
                let tx = db.write_transaction()?;       // nobody else writes from here on; dropped without `commit` it rolls back
                let commit = run.commit(tx.state()?.as_deref(), tx.rows(ids.as_deref())?, merge)?;
                tx.write(&commit)?;                     // put, remove, gone to the Trash, state
                tx.commit()?;
                run.stored()?;
            }
            Step::Wait { seconds } => std::thread::sleep(std::time::Duration::from_secs(seconds.into())),
            Step::Done(report) => return Ok(report),
        }
    }
}
```

## What happens when

- **Only one side changed**: that change stands. **Both**: `merge`. The result is sent; nobody is asked.
- **Deleted here, changed there**: the change wins, the record is back here. **Deleted there, changed here**: the change wins and is sent again.
- **An answer got lost**: the record on the account that this device wrote itself is recognised and never merged with its own next edit. When another device already
  built on it, that write is the `base` of the merge.
- **A change or a delete was taken back before its answer came**: nobody knows whether the account has it, so taking it back is a change too. The row waits
  (`records_row_waiting` says true although nothing differs), goes out once, and that settles it.
- **Deleted there, not changed here**: it comes in `gone`, never away without a word.
- **Away for longer than 30 days, or more than 20,000 deletes ago** (`410`): everything is read again. What the account no longer has and was not changed here comes in `gone`;
  what was changed here is sent as new.
- **A record that is deleted here while the account has a version this device could not take in** (the merge said "cannot"): the delete is sent, the change over there
  wins and the record is shown here again. Closed to this app (a newer version, another key): the delete waits until it can be read.
- **The account was emptied from another device** and is still empty: nothing is sent, nothing is removed, also no new record, before the person
  answered (`EmptiedElsewhere`). When there are records again that open with this key, nobody is asked: both sides are joined. A record that is on both
  sides and differs is told apart by the list of versions inside it (see "Sealing"): built on this one, it is simply newer; one of those this one was built on, this one stands; anything
  else goes through `merge` without a `base`, also when nobody changed it here, because who sent it never saw this one. The edit counter does not decide that.
- **The database of the server was put back to an earlier moment** (another `store`, or a counter below what this device saw): nothing was deleted;
  what is missing there is sent again, and what was written there since is told apart in the same way. So an edit survives a restore whatever its counter is. A record that is deleted
  in the copy and waits here to be sent again comes back: that delete is from before what is here.
- **The server hands out an older version than this device has seen**: this device keeps its own and sends it again, as a new version on top of it, also when the old one happens to
  say the same. Older than the last 16 versions: it is joined, so what was taken out since can come back, and nothing is lost.
  A version that this device never saw and that is not built on what is here is merged without a `base`, whatever its counter, also when nobody changed the record here.
- **A record does not open**: the copy here stays, nothing of it is sent over the one on the account, and the report counts it.
- **The merge says it cannot**: both sides stay as they are, the row waits, and every run tries it once more. Nothing goes over theirs, and when it is deleted there meanwhile, the
  record here stays and is sent.
- **The account is full, or a record is too large**: it waits here; deletes always go first.
- **Read only** (`product_not_enabled`): deletes still go, changes wait. **A frozen account** (`account_frozen`): deletes wait too.
- **No internet, a server that fails**: the run asks for a `Wait` and sends the same request again, four times in all; then `Offline` or `Trouble`.

## The device id

A random UUID, made on this device and kept outside every backup and every move to another phone (upper or lower case). No id beside the rows (a phone
that was put back from a copy): make a new one. Two devices with the same id take each other's edits for their own and lose them.

## Emptying the account

1. A run that ended (any outcome in which the account was read to the end, `KeyChanged` and `EmptiedElsewhere` too).
2. `records_wipe_request`, store its `state`, send its `request`, `records_after_wipe`.
3. `resync_required`: another device was first. Start a run. To stop using the account: that run ends with `Emptied` when the account was emptied, and what
   is there now was sent after it. Do step 2 again to remove that too, the same token still works. For a new key: only when the outcome is `KeyChanged` again.
4. No answer: send the same request again. When the app was closed in between, the next run finds out: with `send_again` it goes on and sends. Without it
   the outcome is `Emptied` when the account was emptied, also when another device filled it again since: this device sends nothing and takes nothing in. When
   it was not done, the run goes on as if nothing was asked.

## A new master key

After an account recovery with a new master key, no old record opens: `KeyChanged`. Ask the person to prove who they are and empty the account with
`send_again: true`: everything this device has goes up again under the new key. Other devices join in without a question once there are records that
open; what they have and this device never saw is merged, not replaced. A record that was on no device any more is gone with the old key. When only some
records do not open, the outcome is not `KeyChanged` and nothing should be wiped.

A device that still has the old key gets `Trouble { "old_key" }`: this key opened the account before and opens nothing now. Sign in again; never empty
the account on it. A product crate that keeps a `RecordsKey` first asks for a new one: the device may have signed in again meanwhile.

## Another account

A state belongs to one account; `RecordsRun` refuses another (`other_account`) before anything is sent. `account_id` is the user id the server gives at
sign-in, always in the same spelling: it is compared as text. Signing out: drop the key, and remove rows and state, or
`records_start_over` when the product keeps its data on the device. Bodies then go to the next account only when the person turns sync on there.

## Sealing

- key: `HKDF-SHA256(ikm = account master key, no salt, info = "beebeeb/records/v1/" || product)`, 32 bytes; `derive_records_key` in
  `beebeeb_core::product_keys`. It is not the key of the product itself (`derive_product_key_for`): that one seals no record
- envelope: `0x01 || nonce (24 random bytes) || XChaCha20-Poly1305 ciphertext and tag`
- associated data: `"beebeeb/records/v1" || 0x00 || product || 0x00 || id (16 bytes) || 0x01`
- plaintext: CBOR `{ "s": edit counter, "d": device id (16 bytes), "v": version id (8 bytes), "p": the versions below it, "b": the body }`, in this order and in the shortest
  form, then `0x80` and zeros up to a multiple of 256 bytes. All five are always there
- version id: 8 random bytes, made when an edit is sealed for the first time. It stays the same when that very edit is sent once more: again after a lost answer, or as a new
  record when the account does not have it (any more), also by another device. An edit that says the same as an earlier one is another version with an id of its own, and so is
  what is sent over an older version that the account came back with. It is never sent outside the envelope
- versions below it: their ids one after the other in one byte string, the nearest first, 16 at most, empty for a new record: everything that who made this edit had
  seen of the record, own edits without an answer included. A merge names those of both sides. Of a full list the oldest may be missing: then "built on it" follows inside one store
  from a higher edit counter, and in any other case it counts as "not built on it". A list never makes a version old that is not in it
- edit counter: 1 + the highest of the counter of the version this device and the account last agreed on and the highest revision of the account this device
  ever saw. It says something only about versions of one store, and only next to a full list. An edit that is sealed again because it was not taken does not move it, so two edits
  can carry the same counter. A version that is sent again as a new record keeps its counter

Vectors: `test-vectors/records_v1.json`.
