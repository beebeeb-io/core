//! The flow against a fake Pass server with the real server's revision, tombstone and 409 rules.
//! Every request yields once, so two clients really interleave. Words are generated per run and
//! compared with `assert!`, never printed.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::OnceLock;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use beebeeb_core::key_entry::open_vault_meta;
use beebeeb_core::onboarding::{BreachPolicy, CeremonyConfig, PasswordPolicy, SignupCeremony};
use beebeeb_core::{opaque_protocol, recovery};

use super::*;

// -- executor -----------------------------------------------------------------------------------

fn waker() -> Waker {
    const VTABLE: RawWakerVTable = RawWakerVTable::new(|p| RawWaker::new(p, &VTABLE), |_| {}, |_| {}, |_| {});
    // SAFETY: every vtable entry is a no-op over a null pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = waker();
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// Runs both, one poll each in turn.
fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let waker = waker();
    let mut cx = Context::from_waker(&waker);
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut ra, mut rb) = (None, None);
    while ra.is_none() || rb.is_none() {
        if ra.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(&mut cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(&mut cx)
        {
            rb = Some(v);
        }
    }
    (ra.unwrap(), rb.unwrap())
}

struct Yield(bool);

impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        Poll::Pending
    }
}

// -- fake server --------------------------------------------------------------------------------

struct Vault {
    id: Uuid,
    role: &'static str,
    wrapped_key: String,
    meta: String,
    members: usize,
    revision: i64,
    items: BTreeMap<Uuid, (i64, String)>,
    tombstones: BTreeMap<Uuid, i64>,
}

#[derive(Default)]
struct Server {
    vaults: RefCell<Vec<Vault>>,
    log: RefCell<Vec<String>>,
    travel: Cell<bool>,
    settings_down: Cell<bool>,
    offline: Cell<bool>,
    deletes_down: Cell<bool>,
    puts_conflict: Cell<bool>,
    gated: Cell<bool>,
    /// The fixed vault id belongs to a vault this account does not see.
    fixed_taken: Cell<bool>,
}

impl Server {
    fn writes(&self) -> Vec<String> {
        self.log
            .borrow()
            .iter()
            .filter(|l| !l.starts_with("GET"))
            .cloned()
            .collect()
    }

    fn handle(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let parts: Vec<&str> = path.trim_start_matches("/v1/pass/").split('/').collect();
        let base_query = || query.strip_prefix("base_revision=").unwrap().parse::<i64>().unwrap();
        let mut vaults = self.vaults.borrow_mut();
        if method != "GET" && self.gated.get() {
            return (403, json!({"code": "pass_not_enabled"}));
        }
        match (method, parts.as_slice()) {
            ("GET", ["settings"]) if self.settings_down.get() => (500, Value::Null),
            ("GET", ["settings"]) => (200, json!({"travel_mode": self.travel.get()})),
            ("GET", ["vaults"]) => {
                let rows: Vec<Value> = vaults
                    .iter()
                    .map(
                        |v| json!({"id": v.id, "role": v.role, "wrapped_key": v.wrapped_key, "encrypted_meta": v.meta}),
                    )
                    .collect();
                (200, json!({ "vaults": rows }))
            }
            ("POST", ["vaults"]) => {
                let id = uuid(&body["id"]).unwrap();
                let taken = self.fixed_taken.get() && id == keys().ids.vault_id();
                if taken || vaults.iter().any(|v| v.id == id) {
                    return (409, Value::Null);
                }
                vaults.push(Vault {
                    id,
                    role: "owner",
                    wrapped_key: body["wrapped_key"].as_str().unwrap().into(),
                    meta: body["encrypted_meta"].as_str().unwrap().into(),
                    members: 1,
                    revision: 1,
                    items: BTreeMap::new(),
                    tombstones: BTreeMap::new(),
                });
                (201, json!({"revision": 1}))
            }
            (_, ["vaults", id, rest @ ..]) => {
                let id = Uuid::parse_str(id).unwrap();
                let Some(v) = vaults.iter_mut().find(|v| v.id == id) else {
                    return (404, Value::Null);
                };
                match (method, rest) {
                    ("GET", ["members"]) => (200, json!({"members": vec![Value::Null; v.members], "invites": []})),
                    ("GET", ["items"]) => {
                        let mut rows: Vec<Value> = v
                            .items
                            .iter()
                            .map(|(i, (r, c))| json!({"id": i, "revision": r, "deleted": false, "ciphertext": c}))
                            .collect();
                        rows.extend(
                            v.tombstones
                                .iter()
                                .map(|(i, r)| json!({"id": i, "revision": r, "deleted": true})),
                        );
                        (200, json!({"items": rows, "revision": v.revision}))
                    }
                    ("PUT", ["items", item]) => {
                        let item = Uuid::parse_str(item).unwrap();
                        let current = v.items.get(&item).map(|i| i.0).or(v.tombstones.get(&item).copied());
                        if self.puts_conflict.get() || body["base_revision"].as_i64().unwrap() != current.unwrap_or(0) {
                            return (409, Value::Null);
                        }
                        v.revision += 1;
                        v.tombstones.remove(&item);
                        let ct = body["ciphertext"].as_str().unwrap().to_string();
                        v.items.insert(item, (v.revision, ct));
                        (200, json!({"revision": v.revision}))
                    }
                    ("DELETE", ["items", item]) => {
                        let item = Uuid::parse_str(item).unwrap();
                        match v.items.get(&item) {
                            None => (404, Value::Null),
                            Some(i) if i.0 != base_query() => (409, Value::Null),
                            Some(_) => {
                                v.revision += 1;
                                v.items.remove(&item);
                                v.tombstones.insert(item, v.revision);
                                (200, json!({"revision": v.revision}))
                            }
                        }
                    }
                    _ => (404, Value::Null),
                }
            }
            _ => (404, Value::Null),
        }
    }
}

impl AccountHttp for &Server {
    async fn request(&self, method: &str, path: &str, body: Option<String>) -> Result<(u16, String)> {
        Yield(false).await;
        self.log.borrow_mut().push(format!("{method} {path}"));
        if self.offline.get() || (method == "DELETE" && self.deletes_down.get()) {
            return Err(AccountError::Network("down".into()));
        }
        let body = body.map_or(Value::Null, |b| serde_json::from_str(&b).unwrap());
        let (status, body) = self.handle(method, path, body);
        Ok((status, body.to_string()))
    }

    fn set_session_token(&self, _: Option<&str>) {}
}

// -- an account ---------------------------------------------------------------------------------

struct Account {
    words: Zeroizing<String>,
    master: MasterKey,
}

fn new_account() -> Account {
    let (words, master) = recovery::generate_recovery_phrase().unwrap();
    Account {
        words: Zeroizing::new(words),
        master,
    }
}

fn account() -> &'static Account {
    static ACCOUNT: OnceLock<Account> = OnceLock::new();
    ACCOUNT.get_or_init(new_account)
}

fn fields(email: &str) -> KeyEntryAccount<'_> {
    KeyEntryAccount {
        email,
        api_base: "https://api.example",
        user_id: "u1",
        now_ms: 1_000,
    }
}

/// A draft the way sign-up makes one: the ceremony, against core's OPAQUE server half.
fn draft() -> KeyEntryDraft {
    let mut c = SignupCeremony::new(CeremonyConfig {
        password_policy: PasswordPolicy::from_server(12),
        email_verification_required: false,
        verify_word_count: 3,
        breach: BreachPolicy::NotRequired,
    });
    c.adopt_phrase(&account().words).unwrap();
    let pw = "correct horse battery staple";
    c.set_password(pw, pw, None).unwrap();
    let setup = opaque_protocol::create_server_setup();
    let start = c.start_registration().unwrap();
    let reply = opaque_protocol::server_registration_start(&setup, &start.message, b"a@beebeeb.io").unwrap();
    c.finish_registration(&reply).unwrap();
    c.account_created().unwrap();
    c.key_entry_draft(&fields("a@beebeeb.io")).unwrap().unwrap()
}

fn keys() -> Keys {
    Keys::derive(&account().master).unwrap()
}

/// Every key entry on the server, opened with the key the server holds.
fn entries(s: &Server) -> Vec<(Uuid, Uuid, KeyEntry)> {
    let root = keys().root;
    let mut out = Vec::new();
    for v in s.vaults.borrow().iter() {
        let Ok(key) = unwrap_vault_key(&root, &v.id, &bytes(&json!(v.wrapped_key)).unwrap()) else {
            continue;
        };
        let meta = open_vault_meta(&key, &v.id, &bytes(&json!(v.meta)).unwrap()).unwrap();
        assert!(meta.name == VAULT_NAME || meta.name == "Mine");
        for (id, (_, c)) in &v.items {
            let (entry, _) = open_item(&key, &v.id, id, &bytes(&json!(c)).unwrap()).expect("every item opens");
            out.push((v.id, *id, entry));
        }
    }
    out
}

/// Puts a vault of this account on the server.
fn add_vault(s: &Server, id: Uuid, members: usize) {
    let root = keys().root;
    let key = VaultKey::generate();
    let meta = KeyVaultMeta {
        name: "Mine".into(),
        icon: String::new(),
        color: String::new(),
        extra: Default::default(),
    };
    s.vaults.borrow_mut().push(Vault {
        id,
        role: "owner",
        wrapped_key: b64(&wrap_vault_key(&root, &id, &key).unwrap()),
        meta: b64(&seal_vault_meta(&key, &id, &meta).unwrap()),
        members,
        revision: 1,
        items: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    });
}

/// Puts an item made from `json` into the vault `vault`.
fn add_item(s: &Server, vault: Uuid, item: Uuid, entry: &KeyEntry) {
    let root = keys().root;
    let mut vaults = s.vaults.borrow_mut();
    let v = vaults.iter_mut().find(|v| v.id == vault).unwrap();
    let key = unwrap_vault_key(&root, &vault, &bytes(&json!(v.wrapped_key)).unwrap()).unwrap();
    let sealed = seal_item(&key, &ItemKey::generate(), &vault, &item, entry).unwrap();
    v.revision += 1;
    v.items.insert(item, (v.revision, b64(&sealed)));
}

/// A key entry with a random-style (old Pass) id and the given account fields.
fn old_entry(words: bool, email: Option<&str>, password: Option<&str>) -> KeyEntry {
    KeyEntry::new(
        &KeyEntryUpdate {
            words: words.then(|| account().words.as_str()),
            email,
            password,
            ..Default::default()
        },
        &keys().ids,
        500,
    )
}

fn with_value(entry: &KeyEntry, extra: impl FnOnce(&mut Value)) -> KeyEntry {
    let mut v: Value = serde_json::from_slice(&entry.to_json().unwrap()).unwrap();
    extra(&mut v);
    KeyEntry::from_json(v.to_string().as_bytes()).unwrap()
}

fn count(entry: &KeyEntry, name: &str) -> usize {
    entry.fields().iter().filter(|f| f.name == name).count()
}

fn shown(s: &Server) -> bool {
    block_on(reveal(&s, &account().master))
        .unwrap()
        .is_some_and(|w| *w == *account().words)
}

fn code(r: Result<KeyEntryStatus>) -> String {
    r.unwrap_err().code().to_string()
}

fn put_draft(s: &Server, d: &KeyEntryDraft) -> Result<KeyEntryStatus> {
    block_on(store_draft(&s, &account().master, d, 2_000))
}

fn put_words(s: &Server, email: &str) -> Result<KeyEntryStatus> {
    block_on(store_words(&s, &account().master, &account().words, &fields(email)))
}

fn read_status(s: &Server) -> KeyEntryStatus {
    block_on(status(&s, &account().master, 3_000)).unwrap()
}

// -- tests --------------------------------------------------------------------------------------

#[test]
fn a_new_account_gets_one_vault_and_one_entry_with_the_fixed_ids() {
    let s = Server::default();
    assert_eq!(read_status(&s), KeyEntryStatus::NotStored);
    assert!(s.writes().is_empty(), "asking creates nothing");
    assert_eq!(put_draft(&s, &draft()).unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].0, all[0].1), (keys().ids.vault_id(), keys().ids.item_id()));
    assert_eq!(read_status(&s), KeyEntryStatus::Stored);
    assert!(shown(&s));
    let writes = s.writes().len();
    assert_eq!(put_draft(&s, &draft()).unwrap(), KeyEntryStatus::Stored);
    assert_eq!(s.writes().len(), writes, "storing again writes nothing");
}

#[test]
fn two_clients_at_once_end_with_one_entry_in_one_vault() {
    let s = Server::default();
    let (d1, d2) = (draft(), draft());
    let m = &account().master;
    let (a, b) = both(store_draft(&&s, m, &d1, 2_000), store_draft(&&s, m, &d2, 2_000));
    assert_eq!(a.unwrap(), KeyEntryStatus::Stored);
    assert_eq!(b.unwrap(), KeyEntryStatus::Stored);
    assert_eq!(s.vaults.borrow().len(), 1);
    assert_eq!(s.vaults.borrow()[0].id, keys().ids.vault_id());
    assert_eq!(entries(&s).len(), 1);
    assert_eq!(
        s.writes().iter().filter(|w| w.starts_with("POST")).count(),
        2,
        "they did race"
    );
}

#[test]
fn a_new_field_from_two_clients_is_one_field() {
    let s = Server::default();
    let vault = Uuid::new_v4();
    add_vault(&s, vault, 1);
    add_item(&s, vault, Uuid::new_v4(), &old_entry(false, None, Some("kept")));
    let m = &account().master;
    let account_fields = fields("a@beebeeb.io");
    let (a, b) = both(
        store_words(&&s, m, &account().words, &account_fields),
        store_words(&&s, m, &account().words, &account_fields),
    );
    assert_eq!(a.unwrap(), KeyEntryStatus::Stored);
    assert_eq!(b.unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 1);
    assert_eq!(
        all[0].0,
        keys().ids.vault_id(),
        "the words go into a vault of their own"
    );
    for name in ["Master key", "Email", "API base", "User ID", "Password"] {
        assert_eq!(count(&all[0].2, name), 1, "{name}");
    }
    assert_eq!(all[0].2.field("Password"), Some("kept"));
}

#[test]
fn values_of_an_entry_without_the_words_are_kept_in_the_new_one() {
    let s = Server::default();
    let vault = Uuid::new_v4();
    add_vault(&s, vault, 1);
    let other = with_value(&old_entry(true, Some("old@beebeeb.io"), Some("kept")), |v| {
        v["fields"][0]["value"] = json!("not the words");
    });
    add_item(&s, vault, Uuid::new_v4(), &other);
    assert_eq!(read_status(&s), KeyEntryStatus::NotStored);
    assert!(block_on(reveal(&&s, &account().master)).unwrap().is_none());
    assert_eq!(put_words(&s, "new@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let entry = &entries(&s)[0].2;
    assert_eq!(entry.field("Email"), Some("new@beebeeb.io"));
    assert_eq!(entry.field("Email (2)"), Some("old@beebeeb.io"));
    assert_eq!(entry.field("Password"), Some("kept"));
    assert_eq!(entry.field("Master key (2)"), Some("not the words"));
    assert!(shown(&s));
}

#[test]
fn wrong_words_make_no_request() {
    let s = Server::default();
    let other = new_account();
    for words in [other.words.as_str(), "zoo zoo", ""] {
        let r = block_on(store_words(&&s, &account().master, words, &fields("a@beebeeb.io")));
        assert_eq!(code(r), "words_do_not_match");
    }
    assert!(s.log.borrow().is_empty());
}

#[test]
fn the_words_go_into_no_vault_that_was_there() {
    let s = Server::default();
    let (shared_vault, own) = (Uuid::new_v4(), Uuid::new_v4());
    add_vault(&s, shared_vault, 2);
    add_vault(&s, own, 1);
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!((all.len(), all[0].0), (1, keys().ids.vault_id()));

    // Also not into one with the fixed id, whatever the role.
    for role in ["owner", "editor"] {
        let s = Server::default();
        add_vault(&s, keys().ids.vault_id(), 1);
        s.vaults.borrow_mut()[0].role = role;
        assert_eq!(put_draft(&s, &draft()).unwrap(), KeyEntryStatus::Stored);
        let all = entries(&s);
        assert_eq!(all.len(), 1);
        assert!(all[0].0 != keys().ids.vault_id());
    }

    // An entry without words in a shared vault stays; what it holds is in the new one too.
    let s = Server::default();
    add_vault(&s, shared_vault, 2);
    add_item(&s, shared_vault, Uuid::new_v4(), &old_entry(false, None, Some("kept")));
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 2);
    for (vault, _, entry) in &all {
        assert_eq!(entry.has_words(), *vault != shared_vault);
        assert_eq!(entry.field("Password"), Some("kept"));
    }
}

#[test]
fn words_stored_in_an_older_vault_stay_there() {
    let s = Server::default();
    let vault = Uuid::new_v4();
    add_vault(&s, vault, 1);
    add_item(&s, vault, Uuid::new_v4(), &old_entry(true, None, None));
    assert_eq!(put_draft(&s, &draft()).unwrap(), KeyEntryStatus::Stored);
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!((all.len(), all[0].0), (1, vault));
    assert_eq!(s.vaults.borrow().len(), 1);
}

#[test]
fn a_fixed_id_the_server_refuses_and_does_not_list_gives_way_to_a_random_one() {
    let s = Server::default();
    s.fixed_taken.set(true);
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    assert!(entries(&s)[0].0 != keys().ids.vault_id());
}

#[test]
fn travel_mode_on_or_unknown_creates_nothing() {
    for (on, down) in [(true, false), (false, true)] {
        let s = Server::default();
        s.travel.set(on);
        s.settings_down.set(down);
        assert_eq!(put_draft(&s, &draft()).unwrap(), KeyEntryStatus::Hidden);
        assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Hidden);
        assert_eq!(read_status(&s), KeyEntryStatus::Hidden);
        assert!(block_on(reveal(&&s, &account().master)).unwrap().is_none());
        assert!(s.writes().is_empty());
    }
}

fn two_old_entries(s: &Server) -> Uuid {
    let vault = Uuid::new_v4();
    add_vault(s, vault, 1);
    add_item(s, vault, Uuid::new_v4(), &old_entry(true, None, None));
    add_item(
        s,
        vault,
        Uuid::new_v4(),
        &old_entry(false, Some("a@beebeeb.io"), Some("kept")),
    );
    vault
}

#[test]
fn a_connection_lost_between_fold_and_removal_loses_no_value() {
    let s = Server::default();
    two_old_entries(&s);
    s.deletes_down.set(true);
    assert_eq!(read_status(&s), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 2, "nothing removed");
    assert!(all.iter().any(|e| e.2.has_words()
        && e.2.field("Email") == Some("a@beebeeb.io")
        && e.2.field("Password") == Some("kept")));
    s.deletes_down.set(false);
    assert_eq!(read_status(&s), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].2.field("Password"), Some("kept"));
    assert!(shown(&s));
}

#[test]
fn the_winner_is_written_before_any_removal_even_when_it_gains_nothing() {
    let s = Server::default();
    let vault = Uuid::new_v4();
    add_vault(&s, vault, 1);
    let same = old_entry(true, Some("a@beebeeb.io"), None);
    add_item(&s, vault, Uuid::new_v4(), &same);
    add_item(&s, vault, Uuid::new_v4(), &same);
    let m = &account().master;
    let (a, b) = both(status(&&s, m, 3_000), status(&&s, m, 3_000));
    assert_eq!(
        (a.unwrap(), b.unwrap()),
        (KeyEntryStatus::Stored, KeyEntryStatus::Stored)
    );
    assert_eq!(entries(&s).len(), 1, "never both removed");
    let writes = s.writes();
    let first_delete = writes.iter().position(|w| w.starts_with("DELETE")).unwrap();
    assert!(writes[..first_delete].iter().any(|w| w.starts_with("PUT")));
}

#[test]
fn an_entry_with_an_attachment_and_one_too_large_to_fold_stay() {
    let s = Server::default();
    let vault = two_old_entries(&s);
    let attached = with_value(&old_entry(false, None, None), |v| {
        v["attachments"] = json!([{"id":"a","name":"n","mime":"m","size":1,"chunks":1,"key":"k"}]);
    });
    let keep = Uuid::new_v4();
    add_item(&s, vault, keep, &attached);
    assert_eq!(read_status(&s), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|e| e.1 == keep));

    let s = Server::default();
    add_vault(&s, vault, 1);
    for (words, note) in [(true, "x"), (false, "y")] {
        let big = with_value(&old_entry(words, None, None), |v| {
            v["notes"] = json!(note.repeat(40_000));
        });
        add_item(&s, vault, Uuid::new_v4(), &big);
    }
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!(all.len(), 2);
    assert!(
        all.iter()
            .any(|e| e.2.has_words() && e.2.field("Email") == Some("a@beebeeb.io"))
    );
    assert!(!s.writes().iter().any(|w| w.starts_with("DELETE")));
}

#[test]
fn a_deleted_entry_comes_back_only_when_the_words_are_typed_again() {
    let s = Server::default();
    let d = draft();
    put_draft(&s, &d).unwrap();
    let (vault, item) = (d.vault_id, d.item_id);
    {
        let mut vaults = s.vaults.borrow_mut();
        let v = &mut vaults[0];
        v.items.remove(&item);
        v.revision += 1;
        v.tombstones.insert(item, v.revision);
    }
    let writes = s.writes().len();
    assert_eq!(put_draft(&s, &d).unwrap(), KeyEntryStatus::NotStored);
    assert_eq!(read_status(&s), KeyEntryStatus::NotStored);
    assert_eq!(s.writes().len(), writes);
    assert_eq!(put_words(&s, "a@beebeeb.io").unwrap(), KeyEntryStatus::Stored);
    let all = entries(&s);
    assert_eq!((all.len(), all[0].1), (1, item));
    assert!(all[0].0 != vault, "in a vault of its own");
}

#[test]
fn failures_reach_the_host_as_codes() {
    let s = Server::default();
    s.gated.set(true);
    assert_eq!(code(put_draft(&s, &draft())), "pass_not_enabled");
    s.gated.set(false);
    s.offline.set(true);
    assert_eq!(code(put_words(&s, "a@beebeeb.io")), "offline");
    s.offline.set(false);
    s.puts_conflict.set(true);
    assert_eq!(code(put_words(&s, "a@beebeeb.io")), "busy");
    assert_eq!(s.vaults.borrow().len(), 1, "one vault for every try of a call");
}

#[test]
fn no_debug_text_holds_a_word() {
    let s = Server::default();
    let d = draft();
    put_draft(&s, &d).unwrap();
    s.puts_conflict.set(true);
    let e = put_words(&Server::default(), "a@beebeeb.io");
    let dbg = format!(
        "{d:?} {:?} {e:?} {:?} {:?}",
        fields("a@beebeeb.io"),
        entries(&s)[0].2,
        s.log.borrow()
    );
    assert!(!dbg.contains(account().words.as_str()));
    for w in account().words.split_whitespace() {
        assert!(!dbg.contains(&format!("\"{w}\"")), "Debug leaks a word");
    }
}
