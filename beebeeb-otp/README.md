# beebeeb-otp

Everything the Beebeeb 2FA app knows: making codes, reading `otpauth://` links and the files of other apps, the encrypted file on the phone,
the encrypted backup file, the Trash, and keeping two phones equal. The apps for iPhone and Android draw screens and call this; they hold no
rule of their own.

Pure Rust, no network, no clock of its own except for the time of an edit. The functions for Swift and Kotlin are in
`beebeeb-uniffi/src/otp/`, behind the feature `otp` (off by default, so other apps do not carry it). They come out in the same generated file
as the rest: `beebeeb_uniffi.swift` and `uniffi.beebeeb_uniffi`.

Build with it: `BEEBEEB_OTP=1 bash build-ios.sh`, `BEEBEEB_OTP=1 bash build-android.sh`.

## The functions

This list is the contract the two apps are written against. A change here is a commit of its own. Swift and Kotlin names are the usual
camelCase forms (`codes_at` is `codesAt`). Every call blocks; call from a background thread. Calls that take a password take about a second; an encrypted
Ente Auth export can take ten.

### Types

```rust
enum OtpAlgorithm { Sha1, Sha256, Sha512 }
enum OtpKind { Totp { period_secs: u32 }, Hotp { counter: u64 } }

struct OtpOptions { kind: OtpKind, algorithm: OtpAlgorithm, digits: u8 }          // otp_default_options(): Totp 30, SHA-1, 6

struct OtpDetails { service: String, account: String, note: String, group_id: Option<String>, favorite: bool }
    // At most 300 characters in service, account and the name of a group, 2,000 in a note, counted in Unicode code points. Core cuts off what is
    // longer and gives no error, so the field has to stop there.

struct OtpItem {
    id: String, service: String, account: String, note: String,
    letter: String,              // what stands on the tile: the chosen letter or emoji, else the letter of the name; never empty
    tone: u8,                    // 1 to 8, the colour of the tile: the chosen one, else that of the name; the same on every phone
    tile: OtpTile,               // only what was chosen
    favorite: bool, group_id: Option<String>,
    options: OtpOptions,
    sites: Vec<String>,          // where AutoFill used it, for the suggestion next time
    created_at_ms: i64,
    trashed_at_ms: Option<i64>, trash_days_left: Option<u32>,
    earlier: Vec<OtpEarlier>,    // text the other phone changed at the same moment; newest first, at most 5
    is_beebeeb_account: bool,    // this is the code of a Beebeeb account
}
struct OtpTile { letter: Option<String>, tone: Option<u8> }
    // letter: one character as a person sees it. The app cuts the text to one, core does not; at most 32 bytes. tone: 1 to 8, another number
    // counts as not chosen. A version without this keeps the choice as it came and shows the letter and colour of the name.
enum OtpTextField { Service, Account, Note }
struct OtpEarlier { field: OtpTextField, text: String, at_ms: i64 }
struct OtpGroup { id: String, name: String, count: u32 }                            // count: codes in it, without the Trash

struct OtpSnapshot { version: u64, items: Vec<OtpItem>, groups: Vec<OtpGroup>, trash: Vec<OtpItem>, from_pass: Vec<OtpItem>, pass_user_id: Option<String> }
    // items: favourites first, both parts in the person's own order. trash: last thrown away first.
    // from_pass, pass_user_id: see "The codes in Beebeeb Pass".

struct OtpCode { id: String, code: String, next: Option<String>, valid_from_ms: i64, valid_until_ms: i64 }
```

### Free functions

```rust
fn otp_new_vault_key() -> Vec<u8>                       // 32 random bytes, for the Keychain or the Keystore
fn otp_new_device_id() -> String                        // a random UUID; where it is kept: "The id of this phone"
fn otp_default_options() -> OtpOptions
fn otp_spaced(code: String) -> String                   // "482916" -> "482 916", "48291673" -> "4829 1673", 7 digits "482 9167"
fn otp_import_sources() -> Vec<OtpSource>               // the order of the import screen
fn otp_read_file(file_name: String, bytes: Vec<u8>, password: Option<String>) -> Result<Arc<OtpImport>, OtpError>
fn otp_check_backup_password(password: String) -> OtpPasswordCheck
fn otp_start_over(path: String, key: Vec<u8>, device_id: String, keep_old: bool) -> Result<Arc<OtpVault>, OtpError>
    // Only after `open` said WrongVaultKey or Damaged, or when the phone lost the key: puts the file out of the way (keep_old: renamed to
    // "<path>.unreadable", or "<path>.unreadable-2" and up when that name is taken; else removed, with the files kept earlier) and opens an empty
    // vault. Cut off halfway, the next `open` puts the old file back and gives the same error again. Refuses when the file does open with this
    // key, and for NewerVersion.
    // For a backup file: only after otp_read_file accepted its password.

enum OtpSource { GoogleAuthenticator, Aegis, TwoFas, EnteAuth, Raivo, PlainLinks, BeebeebBackup,
                 ProtonAuthenticator, Bitwarden, Stratum, AndOtp, FreeOtp,
                 ApplePasswords, OnePassword, KeePassXc, LastPass }
    // otp_import_sources: sixteen rows, the first seven above the heading "More apps". A file of any of them is recognised at every row,
    // and source() tells which one it was.
struct OtpPasswordCheck { ok: bool, strength: u8 /* 0 to 4 */, min_length: u32 }
```

### A new code, before it is saved

```rust
object OtpNewCode {
    from_key(key: String, options: OtpOptions) -> Result<Arc<OtpNewCode>, OtpError>     // typed in; spaces and dashes are fine; a whole otpauth link too
    from_link(link: String) -> Result<Arc<OtpNewCode>, OtpError>                         // otpauth://totp or hotp; hotp without a counter starts at 1
    fn details() -> OtpDetails                                                          // what the link said
    fn options() -> OtpOptions
    fn preview(now_ms: i64) -> OtpCode                                                  // id is empty; a Hotp preview changes nothing; never show it
}
```

### Scanning

One `OtpScan` lives as long as the camera screen. Give it every text the camera or the picture reader finds.

```rust
object OtpScan {
    new() -> Arc<OtpScan>
    fn feed(text: String) -> OtpScanResult
}
enum OtpScanResult {
    Code { code: Arc<OtpNewCode> },
    Part { have: u32, total: u32 },                   // Google Authenticator splits a long export over several QR codes
    // A part whose batch_id or total differs from the parts before it, or that has other content for a number that is already in, is from
    // a new export: the earlier parts are dropped and `have` is 1 again. batch_size 0 counts as 1.
    Seen,                                             // this part again; keep scanning
    Import { import: Arc<OtpImport> },                // all parts are in (also with one part)
    NotACode { reason: OtpNotACode },
}
enum OtpNotACode { OtherQrCode, UnsupportedKind, BadKey, NewerExport }
    // BadKey: also a part of a Google export that is damaged, and an export of more than 5,000 codes.
    // NewerExport: only when the payload says a version above 2 AND no code in it can be read. Versions 1 and 2 have the same fields; Google
    // Authenticator writes 2 today. Unknown fields are skipped, never a reason to refuse.
```

Several otpauth codes in one picture: join their texts with line breaks and call `otp_read_file("picture.txt", bytes, None)`.

### Import

```rust
object OtpImport {
    fn source() -> OtpSource
    fn rows(vault: Arc<OtpVault>) -> Vec<OtpImportRow>
    fn skipped() -> Vec<OtpSkipped>
}
struct OtpImportRow { index: u32, service: String, account: String, letter: String, tone: u8, group: Option<String>, state: OtpImportState }
enum OtpImportState { New, AlreadyHere, InTrash }
    // New: also a counter code that is here with a lower counter; importing it raises the counter, changes nothing else and counts as `added`.
struct OtpSkipped { name: String, reason: OtpSkipReason }
enum OtpSkipReason { SteamCode, UnknownKind, UnknownAlgorithm, DigitsNotSupported, NoKey, BadKey, DeletedThere }
struct OtpImportReport { added: u32, restored: u32, already_here: u32 }
```

### The vault

One file, encrypted with a key from the Keychain or the Keystore. Several processes may use it at once (the app, AutoFill, the widget): every
change takes a lock on a second file next to it (`<path>.lock`, made once, never replaced or removed: a lock on the vault file itself is worthless,
because replacing that file gives the next process another file to lock), reads what is there now, changes it, writes a temporary file in the same
folder, flushes it to disk and renames it over the vault file. When writing fails (full disk) the old file stays and the change is not kept in
memory either.

```rust
object OtpVault {
    open(path: String, key: Vec<u8>, device_id: String) -> Result<Arc<OtpVault>, OtpError>   // makes an empty one when there is no file
    fn refresh() -> Result<bool, OtpError>                      // true when another process or a sync changed it
    fn snapshot() -> OtpSnapshot

    fn codes_at(now_ms: i64) -> Vec<OtpCode>                    // every time-based code outside the Trash, with the next one; after them those
        // from Pass, whose ids start with "pass:". A place that shows only the person's own codes goes by the ids in `items`
    fn code_at(id: String, now_ms: i64) -> Result<OtpCode, OtpError>   // Hotp: the code the next tap will give, times 0. Never show, copy or fill it
    fn next_counter_code(id: String) -> Result<OtpCode, OtpError>   // Hotp: saves the new counter first, then answers; valid_until_ms is 0
    fn setup_key(id: String) -> Result<OtpSetupKey, OtpError>       // to show, only after the person proved who they are

    fn export_links() -> Result<Vec<u8>, OtpError>                  // every code outside the Trash as an otpauth link, one a line, in the order of
        // the list; not locked, so only after the person proved who they are. NothingFound without codes

    fn add(code: Arc<OtpNewCode>, details: OtpDetails, even_if_known: bool) -> Result<String, OtpError>   // AlreadyHere { id } otherwise,
        // also when it is in the Trash: the id is then in `trash`, offer `restore`
    fn edit(id: String, details: OtpDetails) -> Result<(), OtpError>
    fn set_favorite(id: String, on: bool) -> Result<(), OtpError>
    fn set_tile(id: String, tile: OtpTile) -> Result<(), OtpError>                // both None: those of the name again; Internal for a letter of
        // more than 32 bytes or with a control character, and nothing changes
    fn move_item(id: String, after: Option<String>) -> Result<(), OtpError>       // None: to the top of its part
    fn remember_site(id: String, site: String) -> Result<(), OtpError>            // AutoFill: a host name, lower case
    fn use_earlier(id: String, earlier: OtpEarlier) -> Result<(), OtpError>       // puts this text back in its field, takes only this one off the list
    fn clear_earlier(id: String) -> Result<(), OtpError>

    fn add_group(name: String) -> Result<String, OtpError>                        // GroupExists
    fn rename_group(id: String, name: String) -> Result<(), OtpError>
    fn move_group(id: String, after: Option<String>) -> Result<(), OtpError>
    fn delete_group(id: String) -> Result<(), OtpError>                           // its codes stay, without a group
    fn set_group(ids: Vec<String>, group_id: Option<String>) -> Result<(), OtpError>

    fn move_to_trash(ids: Vec<String>) -> Result<(), OtpError>
    fn restore(ids: Vec<String>) -> Result<(), OtpError>                          // TooMany when copies that only this phone keeps do not fit
    fn delete_forever(ids: Vec<String>) -> Result<(), OtpError>                   // only what is in the Trash
    fn empty_trash() -> Result<(), OtpError>
    fn clean_trash() -> Result<u32, OtpError>                                     // removes what is older than 30 days; call when the app opens
    fn erase_all() -> Result<(), OtpError>                                        // everything on this phone, nothing on the account;
        // also the codes from Pass and the vault files that were kept as unreadable

    fn import(import: Arc<OtpImport>, picks: Vec<u32>, keep_groups: bool) -> Result<OtpImportReport, OtpError>
        // Hotp from another app: its file holds the counter of the code shown last, so the counter plus one is saved. Not for BeebeebBackup and FreeOtp, whose files hold the next one

    fn make_backup(password: String) -> Result<Vec<u8>, OtpError>
    fn backup_saved() -> Result<(), OtpError>                                     // call once the file is really written
    fn backup_state() -> OtpBackupState
    fn account_risk(account_email: Option<String>) -> OtpAccountRisk

    fn sync_state() -> OtpSyncState
    fn sync_on(user_id: String) -> Result<(), OtpError>       // when sync_state().user_id is another account the app asks first
    fn sync_off() -> Result<(), OtpError>                                         // the codes stay on this phone and on the account; last_synced_ms goes when the account was emptied, has another key, or was asked to remove the codes
        // What this phone knows of the account stays too: on again for the same account goes on where it was, so what another phone deleted in
        // between is not sent again. On for another account forgets it and sends everything of this phone.
        // On again while nobody knows yet what came of `remove_from_account_request` is a new wish: when the account was emptied, the next run
        // sends the codes again and asks nothing.
    fn sync_run(user_id: String, master_key: Arc<MasterKeyHandle>) -> Result<Arc<OtpSyncRun>, OtpError>
        // SyncOff when sync is off or on for another user_id: nothing is sent
    fn keep_after_emptied(keep: bool) -> Result<(), OtpError>                      // the answer to SyncOutcome::EmptiedElsewhere; true turns sync off; false: also Ok when nothing is asked any more, and then the outcome is empty
    fn remove_from_account_request(confirm_token: String, send_again: bool) -> Result<AuthHttpRequest, OtpError>
        // DELETE /api/v1/records/twofa. Saves in the vault file first what this phone is about to do, so an answer that gets lost is found out
        // by the next run. SyncFirst: this phone has not read the account to the end yet
    fn removed_from_account(master_key: Arc<MasterKeyHandle>, response: AuthHttpResponse, send_again: bool) -> Result<(), OtpError>
        // the same send_again. false: sync goes off, the codes stay here. true (606): everything on this phone is sent again with the next run
        // SyncFirst: another phone changed the account since this one read it, and nothing was removed. Do a run and then the request again; the
        // same confirm token still works; the run in between joins both sides and leaves sync on. With send_again true only when that run ends in
        // KeyChanged again. Three times at most
}
struct OtpSetupKey { key: String /* base32 in groups of four */, link: String /* otpauth://, for the QR code */ }
struct OtpBackupState { last_saved_ms: Option<i64>, changed_since: u32, codes: u32 }
    // last_saved_ms: also the date of a backup file that codes were restored from here
enum OtpAccountRisk { None, NoOtherCopy { id: String } }
    // The code of the person's own Beebeeb account is in here, and there is no backup file that holds it: losing this phone means the
    // 12 words are the only way in. With sync on the copy on the account does not count, because it sits behind that same code.
    // A code with another address counts as somebody else's only when another Beebeeb code in here carries the address that is signed in: the
    // address of an account can change, the text of its code does not.
```

### Sync

Contract with the server: `contracts/records.yaml` in the server repository, product `twofa`. Sealing is done by the crate `beebeeb-records`.
The run makes the requests, the app only sends them (`AccountClient.send` on Android, the account kit on iPhone).

**Only on the session of the account the run was made for.** A request holds the codes of one account, sealed with its key. The app compares the
account that is signed in with that of the run before every `Send`, also after a `Wait`, and before the request that empties the account. Another one, or
nobody: do not send, drop the run.

What to read, send and store is decided by `beebeeb_records::Run`. This crate adds what is about codes: merging two versions of one, the 30 days in the
Trash, one code that was added on two phones, and what the person is asked. What a step stores goes into the vault file in one write.

```rust
object OtpSyncRun { fn next(response: Option<AuthHttpResponse>) -> OtpSyncStep }     // first call with None
enum OtpSyncStep { Send { request: AuthHttpRequest }, Wait { seconds: u32 }, Done { report: OtpSyncReport } }
    // After Wait, call next(None). When sending fails (no internet), drop the run: nothing is lost, start a new one later.
struct OtpSyncReport { outcome: OtpSyncOutcome, added: u32, changed: u32, removed: u32, sent: u32, waiting: u32 }
    // added, changed and removed are codes on this phone; removed: to the Trash, because the account says they are deleted.
    // sent and waiting are changes and deletes, those of groups too.
enum OtpSyncOutcome { UpToDate, ReadOnly { reason: String }, NotEnabled, SignedOut, EmptiedElsewhere, LimitReached, KeyChanged, Trouble { code: String } }
    // ReadOnly: codes come in, changes wait here. reason "product_not_enabled": the plan has ended, deletes still go. "account_frozen": the account is
    // frozen, by the person or by us; deletes wait too. Any other reason: the text of the first.
    // NotEnabled: sync is not open for this account, so nothing is read either.
    // KeyChanged: not one record on the account opens with this key. The 12 words give the same key, so recovery does not cause it.
    // When only some do not open it is not KeyChanged: they are left alone and nothing is wiped.
    // SignedOut: also when the account has a new key and this phone still holds the old one; signing in again gives it.
    // This phone took its codes off the account and the answer got lost: UpToDate, and sync is off afterwards. Nothing is asked.
    // The request can then be made again, for what another phone put there since.
    // Trouble: nothing is lost, run again later. The codes of beebeeb-records ("server": it kept failing after several tries),
    // "storage" (the vault file could not be written), and "vault", "bad_state" and "internal" for faults of our own.
    // A run that is overtaken (sync was turned off, or another process ran one) stops by itself and gives the outcome that stands in sync_state.
struct OtpSyncState { on: bool, user_id: Option<String>, last_synced_ms: Option<i64>, waiting: u32, outcome: Option<OtpSyncOutcome> }
    // last_synced_ms: empty as soon as a run finds the account emptied or under another key, until the next whole run
    // user_id: the account these codes last synced with; stays after sync_off and signing out, gone after erase_all
```

One run at a time per vault: a second `sync_run` while one is busy answers `SyncBusy`.

### The codes in Beebeeb Pass

The one-time codes the person keeps in Beebeeb Pass, to see and copy here. Only Pass changes them.

```rust
// on OtpVault
fn pass_run(user_id: String, master_key: Arc<MasterKeyHandle>) -> Result<Arc<OtpPassRun>, OtpError>
    // What is here of another account goes at once. A run that was busy stores nothing any more: it ends with Trouble "replaced".
fn forget_pass() -> Result<(), OtpError>        // everything of Pass off this phone; a busy run does not bring it back

object OtpPassRun { fn next(response: Option<AuthHttpResponse>) -> OtpPassStep }     // first call with None
enum OtpPassStep { Send { request: AuthHttpRequest }, Done { outcome: OtpPassOutcome } }
    // When sending fails (no internet), drop the run and start a new one later. A run never waits by itself, and after Done it stays Done.
enum OtpPassOutcome { UpToDate, SignedOut, Trouble { code: String } }
    // Trouble: what was read stays, and nothing else is taken away. "server", "busy" (429), "refused" (any other answer), "answer" (not one we
    // know), "key" (the key of a vault does not open; the others were read), "replaced", "storage", "vault", "internal".
```

- `snapshot().from_pass`: by service, then account, without looking at capitals. The id is `pass:<vault id>:<item id>`; service, account, letter,
  tone and options (always `Totp`) are filled in, the rest is empty, false or nil. `pass_user_id` is their account, and nil until the first vault, or
  an account without one, was read.
- `codes_at` and `code_at` know these ids. Every other call says `NotFound` for them; a list of ids that also holds codes of `items` leaves them out.
- They are never in `items`, a group, the Trash, sync, a backup file, `account_risk` or a count.
- **Only on the session of the account the run was made for**, as with sync. Call `forget_pass` after signing out, whatever the reason, and when the
  person does not want them here: `SignedOut` alone takes nothing away.
- It asks `GET /api/v1/pass/vaults` and `GET /api/v1/pass/vaults/{id}/items?since={revision}`. An item gives a code when it is not in the Trash or
  the archive of Pass and its `totp` is a key or link of a time-based code. The service is the title, else what the link says, else "Pass"; the
  account is the field "username", else "email", else what the link says.
- Of an item the vault file keeps only those two names, the key of the code and its options; of a vault its id and revision. What else was opened is
  wiped before the next item.
- An item that cannot be opened leaves what was known. It is read again when it changes in Pass.

### Errors

```rust
enum OtpError {
    BadKey, BadLink, UnsupportedKind, UnsupportedOptions, NameMissing,
    AlreadyHere { id: String }, GroupExists, NotFound,
    WrongVaultKey,            // the file is there, the key does not open it (a restored phone). Offer the backup file or signing in; never erase by itself
    Damaged, Storage { detail: String },
    NewerVersion,             // of a file, and of a change to a code that a newer version of the app saved ("How two phones stay equal")
    NeedsPassword, WrongPassword, WeakPassword, NotRecognized, TooLarge, NothingFound,
    TooMany,                  // 5,000 records is the most an account holds
    SyncBusy, SyncOff, SyncFirst,
    Internal { detail: String },   // never holds a secret
}
```

## The id of this phone

Sync tells two phones apart by it. Two phones with the same id, or one phone that went back to an older vault file and kept its id, take an edit they
have not seen for their own and lose it. So the id is kept where no backup and no move to another phone brings it along:

- iPhone: a small file next to the vault file with `isExcludedFromBackup`, never in the Keychain. The Keychain comes back from a backup of the same
  phone, together with the older vault file. Android: a file in the app's own folder; the whole app is kept out of backups.
- No file: make a new id. When it can't be stored (a full phone), go on with the new id for as long as this process runs. Codes never wait for it.
  A new vault key: remove the file first, so there is a new id too.
- A new id costs nothing. Nothing is read again or sent again for it: the phone counts as one that was offline since its vault file was written.

## How two phones stay equal

- Every code and every group is one record. A record remembers what it looked like when this phone last agreed with the account.
- Only one phone changed a field: that change stands. Both changed different fields: both stand.
- Both changed the same text: the later edit is shown and the other text is kept in `earlier`. A text that was never changed since the code was made
  gives way to a changed one without a question.
- A counter (Hotp) becomes the higher of the two. Sites are added together.
- One phone deleted, the other changed: the change wins and the code is back. One phone threw it in the Trash and the other changed it: it is
  back on the list with the change.
- The account says a code is deleted, or no longer has it after a 410, and it was not in the Trash on this phone: it goes to the Trash of this
  phone for 30 days from now, never gone at once. That copy stays on this phone and is not sent; Restore makes a new record with a new id. Two
  exceptions: the same code is still on the list under another id (two became one), or the person chose to remove them here too. When an equal code
  lies in the Trash here, that one comes back on the list instead of a copy. A delete carries no proof: a server, or a phone that was away for 40
  days, can send it for any code.
- `EmptiedElsewhere` only when the store was emptied after this phone's last sync AND is still empty. When it holds records again that open with
  this key, the run merges as on a first sync, sends what is missing there and asks nothing.
- The same code was added on both phones before they met: it becomes one code (the oldest stays), when key, service and account
  are equal and the options too, except the counter of a Hotp code: that is not compared and the higher one stays. `AlreadyHere` in `add` uses the
  same rule.
- In `import` the names do not count, because people change them: a code here with the same key and options answers for a row, but for one row only.
  A key that stands in the export under two names gives two rows. The codes of a backup file are matched by id first, then by name, then by key, and
  one on the list goes before one in the Trash. An import never lowers a counter.
- Of such a pair both phones choose the same one. The other one is deleted on the account only once the one that stays is there, so there is no moment
  in which the account has neither. The same goes for a group that both phones made; its codes come along.
  The one that stays decides the place in the list and, when it has one, the group; a text that was left empty when one of the two was made gives
  way to that of the other. This phone remembers which one went into which, so a change that another phone sends late does not bring the second one
  back for good.
- A field a newer version of the app wrote is kept, also when an older version changes the record. That only works at the top level of a record: a
  newer version never puts a new field inside `options`, `text_times` or `earlier`.
- A record in a form this version cannot read stays as it is, here and on the account. When this phone could read it before, the code stays on the list
  in the last form it could read and keeps making codes, a counter code too. `edit`, `set_favorite`, `set_tile`, `move_item`, `set_group`, `use_earlier`,
  `clear_earlier` and `move_to_trash` answer `NewerVersion` for it, until the app is updated; so do `rename_group` and `move_group` for a group.
  With several ids nothing changes when one of them is such a code. A record it never could read is not shown, but does go along in a backup file.
- What nobody changes here keeps the exact bytes it came with, in the vault file too. So two versions of the app that write their JSON in another way
  never send each other the same record.

## Files

- **Vault file:** `BB2FA` `0x01` (version), 24 random bytes, XChaCha20-Poly1305 over JSON, the first six bytes as associated data. Padded.
- **Backup file** `Beebeeb 2FA backup 2026-12-22.bb2fa`: JSON with the format name, version, Argon2id settings, salt, nonce and the sealed
  codes, groups, order and favourites (not the Trash, not the state of sync), and unread the records of a newer version that this one cannot show;
  those come back when at least one row is picked, or when the file has no rows. Every code and group keeps its id and the time of its last change,
  so an old file does not undo what is newer on the account. The settings are read from the file within fixed limits, so a made-up file cannot use up
  the memory of the phone. The password does not fit: `WrongPassword`; it fits but the content was changed: `Damaged`; the content is whole but this
  version cannot read it: `NewerVersion`.
- **Raivo:** `raivo-otp-export.zip`, WinZip AES-256, the master password of Raivo. Only `raivo-otp-export.json` in it is read. No password:
  `NeedsPassword`; the check bytes do not fit: `WrongPassword`; they fit but the HMAC does not: `Damaged`. The unpacked size has the same limit as
  a file. The loose .json is read too: an array in which every value is text, also `digits`, `timer` (the period), `counter` and `pinned` ("true" is
  favourite).
- **Ente Auth, encrypted:** Argon2id with the settings of the file, one lane; `memLimit` is in bytes. Normal is 1 GiB with 4 rounds; 256 MiB with 16
  and 128 MiB with 32 also occur. Up to 1 GiB and memory times rounds up to 4 GiB is accepted; above that `Damaged`. The memory is asked for with
  `try_reserve_exact`; when that is refused, or when it is more than half of the memory of an Android phone: `Internal { detail: "memory" }`, exactly
  that word, both apps compare it. An iPhone may still end the app when it runs out halfway. The text is sealed with libsodium's
  secretstream (one message, final tag); `encryptionNonce` is its header.

## What Pass can drop later

Pass has its own `totp.rs`. This crate starts from it and adds Hotp and stricter reading; Pass can call `beebeeb_otp::code` instead. Pass stays
as it is until its own session does that.
