//! The key entry ("Beebeeb Pass") over `AccountHttp`: find it, store it, fold several into one and
//! read the 12 words back. The format, the sealing and the fold are core's [`beebeeb_core::key_entry`].
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.
//!
//! - Only vaults the person owns are read. Nothing is written into, or removed from, a vault with
//!   another member or an open invite.
//! - Travel mode on, or not known: nothing is created, the answer is `Hidden`.
//! - Another client was first (409, or a vault gone under our feet): load again, [`TRIES`] times,
//!   then `busy`.
//! - A deleted entry stays deleted unless the person adds the words again ([`store_words`]).
//! - The words go into a vault made here for them, with a key of its own, and into no other vault: not
//!   into one that was there already, and not into an entry without them. What such an entry holds is
//!   folded into the new one. Words an entry already holds stay where they are.
//! - The vault has the fixed id when the account has none under it, so two clients meet on one; else a
//!   random one. The entry in it has the fixed item id, which is how a deleted one is recognised.
//! - Before an entry is removed, the winner is written, also when nothing in it changed: its new
//!   revision refuses a client that is removing the winner at the same moment.

use beebeeb_core::kdf::MasterKey;
use beebeeb_core::key_entry::{
    Candidate, FIELD_API_BASE, FIELD_EMAIL, FIELD_USER_ID, FIELD_WORDS, FixedIds, ItemKey, KeyEntry, KeyEntryError,
    KeyEntryUpdate, KeyVaultMeta, VaultKey, fold, open_item, pick, prove_words, seal_item, seal_vault_meta,
    unwrap_vault_key, wrap_vault_key,
};
use beebeeb_core::product_keys::{Product, ProductKey, derive_product_key};
use beebeeb_core::recovery::normalize_phrase;
pub use beebeeb_core::signup_flow::{KeyEntryAccount, KeyEntryDraft};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{AccountError, AccountHttp, Result};

const VAULTS: &str = "/v1/pass/vaults";
const SETTINGS: &str = "/v1/pass/settings";
/// Rounds of load and write before the answer is `busy`.
pub const TRIES: usize = 4;
/// The name of the vault made for the entry.
const VAULT_NAME: &str = "Beebeeb";

/// What Settings shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEntryStatus {
    /// An own entry holds words that open this account.
    Stored,
    NotStored,
    /// Travel mode hides vaults, or it could not be learned whether it does.
    Hidden,
}

impl KeyEntryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::NotStored => "not_stored",
            Self::Hidden => "hidden",
        }
    }
}

const FAILED: AccountError = AccountError::KeyEntry("failed");
const BUSY: AccountError = AccountError::KeyEntry("busy");

fn failed<E>(_: E) -> AccountError {
    FAILED
}

/// Whether the entry is there. Several own entries are folded on the way into one that holds the
/// words, as far as that succeeds.
pub async fn status<H: AccountHttp>(http: &H, master: &MasterKey, now_ms: i64) -> Result<KeyEntryStatus> {
    let keys = Keys::derive(master)?;
    for _ in 0..TRIES {
        let state = match load(http, &keys, master, None).await? {
            Load::Hidden => return Ok(KeyEntryStatus::Hidden),
            Load::Moved => continue,
            Load::Ready(state) => state,
        };
        let Some(first) = pick_proven(&state.entries) else {
            return Ok(KeyEntryStatus::NotStored);
        };
        if state.entries.len() > 1 {
            // Best effort: the answer does not depend on it, and the next call folds what is left.
            let _ = update(http, &keys, state, first, None, now_ms).await;
        }
        return Ok(KeyEntryStatus::Stored);
    }
    Err(BUSY)
}

/// Stores the new account's draft, or completes the entry that is already there. `NotStored` when the
/// entry was deleted on purpose.
pub async fn store_draft<H: AccountHttp>(
    http: &H,
    master: &MasterKey,
    draft: &KeyEntryDraft,
    now_ms: i64,
) -> Result<KeyEntryStatus> {
    let keys = Keys::derive(master)?;
    let key = unwrap_vault_key(&keys.root, &draft.vault_id, &draft.wrapped_key).map_err(failed)?;
    let (entry, _) = open_item(&key, &draft.vault_id, &draft.item_id, &draft.ciphertext).map_err(failed)?;
    let words = entry.proven_words(master).ok_or(FAILED)?;
    let ours = Ours {
        entry: &entry,
        words,
        typed: false,
    };
    store(http, &keys, master, &ours, now_ms).await
}

/// The person typed their 12 words. Proven against `master` before any request
/// (`words_do_not_match`); no password is written. Also brings back a deleted entry.
pub async fn store_words<H: AccountHttp>(
    http: &H,
    master: &MasterKey,
    words: &str,
    account: &KeyEntryAccount<'_>,
) -> Result<KeyEntryStatus> {
    prove_words(master, words).map_err(|_| AccountError::KeyEntry("words_do_not_match"))?;
    let keys = Keys::derive(master)?;
    let words = normalize_phrase(words);
    let entry = KeyEntry::new(
        &KeyEntryUpdate {
            words: Some(&words),
            email: Some(account.email),
            password: None,
            api_base: Some(account.api_base),
            user_id: Some(account.user_id),
        },
        &keys.ids,
        account.now_ms,
    );
    let ours = Ours {
        entry: &entry,
        words,
        typed: true,
    };
    match store(http, &keys, master, &ours, account.now_ms).await? {
        KeyEntryStatus::NotStored => Err(FAILED),
        status => Ok(status),
    }
}

/// The 12 words, proven against `master` before they are returned. `None` when none are stored or
/// travel mode hides them ([`status`] says which).
pub async fn reveal<H: AccountHttp>(http: &H, master: &MasterKey) -> Result<Option<Zeroizing<String>>> {
    let keys = Keys::derive(master)?;
    for _ in 0..TRIES {
        let mut state = match load(http, &keys, master, None).await? {
            Load::Hidden => return Ok(None),
            Load::Moved => continue,
            Load::Ready(state) => state,
        };
        return Ok(pick_proven(&state.entries).and_then(|i| state.entries[i].words.take()));
    }
    Err(BUSY)
}

struct Keys {
    root: ProductKey,
    ids: FixedIds,
}

impl Keys {
    fn derive(master: &MasterKey) -> Result<Self> {
        let root = derive_product_key(master, Product::Pass).map_err(failed)?;
        let ids = FixedIds::derive(&root);
        Ok(Self { root, ids })
    }
}

/// What a store call brings. `words` are proven.
struct Ours<'a> {
    entry: &'a KeyEntry,
    words: Zeroizing<String>,
    /// The person typed them now: that also brings back a deleted entry.
    typed: bool,
}

/// What one store call did in its earlier rounds.
#[derive(Default)]
struct Made {
    /// The vault it made for the entry. A later round uses it again.
    vault: Option<(Uuid, VaultKey)>,
    /// Another client made the vault with the fixed id first.
    refused: bool,
    waited: bool,
}

struct OwnVault {
    id: Uuid,
    /// `None`: the stored key does not open under this account's root; never read or written.
    key: Option<VaultKey>,
}

struct Found {
    vault: Uuid,
    id: Uuid,
    revision: i64,
    entry: KeyEntry,
    item_key: Option<ItemKey>,
    /// Its words that open this account.
    words: Option<Zeroizing<String>>,
}

struct State {
    vaults: Vec<OwnVault>,
    entries: Vec<Found>,
    /// An entry with the fixed id was deleted.
    deleted: bool,
    /// The account has a vault with the fixed id, in any role.
    has_fixed_vault: bool,
}

impl State {
    fn key(&self, vault: Uuid) -> Result<&VaultKey> {
        self.vaults
            .iter()
            .find(|v| v.id == vault)
            .and_then(|v| v.key.as_ref())
            .ok_or(FAILED)
    }
}

enum Load {
    Hidden,
    Moved,
    Ready(State),
}

/// One request. A transport failure is `offline`; the plan gate is `pass_not_enabled`.
async fn call<H: AccountHttp>(http: &H, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
    let (status, text) = http
        .request(method, path, body.map(|b| b.to_string()))
        .await
        .map_err(|_| AccountError::KeyEntry("offline"))?;
    if status == 403 && text.contains("pass_not_enabled") {
        return Err(AccountError::KeyEntry("pass_not_enabled"));
    }
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

fn ok(status: u16) -> bool {
    (200..300).contains(&status)
}

fn list<'a>(body: &'a Value, name: &str) -> Result<&'a Vec<Value>> {
    body[name].as_array().ok_or(FAILED)
}

fn uuid(v: &Value) -> Result<Uuid> {
    Uuid::parse_str(v.as_str().ok_or(FAILED)?).map_err(failed)
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok()
}

fn b64(raw: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// `known` are words already proven, so the (slow) proof is not repeated for them.
async fn load<H: AccountHttp>(http: &H, keys: &Keys, master: &MasterKey, known: Option<&str>) -> Result<Load> {
    let (status, body) = call(http, "GET", VAULTS, None).await?;
    if !ok(status) {
        return Err(FAILED);
    }
    match call(http, "GET", SETTINGS, None).await {
        Ok((s, settings)) if ok(s) && settings["travel_mode"] == false => {}
        Err(e @ AccountError::KeyEntry("pass_not_enabled")) => return Err(e),
        _ => return Ok(Load::Hidden),
    }
    let mut state = State {
        vaults: Vec::new(),
        entries: Vec::new(),
        deleted: false,
        has_fixed_vault: false,
    };
    for row in list(&body, "vaults")? {
        let id = uuid(&row["id"])?;
        state.has_fixed_vault |= id == keys.ids.vault_id();
        if row["role"] != "owner" {
            continue;
        }
        let key = bytes(&row["wrapped_key"]).and_then(|w| unwrap_vault_key(&keys.root, &id, &w).ok());
        if let Some(key) = &key {
            let (status, items) = call(http, "GET", &format!("{VAULTS}/{id}/items?since=0"), None).await?;
            if status == 404 {
                return Ok(Load::Moved);
            }
            if !ok(status) {
                return Err(FAILED);
            }
            for item in list(&items, "items")? {
                let item_id = uuid(&item["id"])?;
                let revision = item["revision"].as_i64().ok_or(FAILED)?;
                if item["deleted"] == true {
                    state.deleted |= item_id == keys.ids.item_id();
                    continue;
                }
                // An item this build cannot open is not the entry it looks for.
                let Some(Ok((entry, item_key))) = bytes(&item["ciphertext"]).map(|c| open_item(key, &id, &item_id, &c))
                else {
                    continue;
                };
                if entry.is_key_entry() {
                    state.entries.push(Found {
                        vault: id,
                        id: item_id,
                        revision,
                        words: proven(&entry, master, known),
                        entry,
                        item_key,
                    });
                }
            }
        }
        state.vaults.push(OwnVault { id, key });
    }
    Ok(Load::Ready(state))
}

/// Another member, or an invite on its way.
async fn shared<H: AccountHttp>(http: &H, vault: Uuid) -> Result<bool> {
    let (status, body) = call(http, "GET", &format!("{VAULTS}/{vault}/members"), None).await?;
    if !ok(status) {
        return Err(FAILED);
    }
    Ok(list(&body, "members")?.len() > 1 || body["invites"].as_array().is_some_and(|i| !i.is_empty()))
}

fn candidate(f: &Found) -> Candidate<'_> {
    Candidate {
        vault: f.vault,
        id: f.id,
        entry: &f.entry,
    }
}

fn candidates(entries: &[Found]) -> Vec<Candidate<'_>> {
    entries.iter().map(candidate).collect()
}

/// Vault, id and revision of the entries that may be removed once another holds what they hold.
async fn removable<H: AccountHttp>(http: &H, entries: &[Found]) -> Result<Vec<(Uuid, Uuid, i64)>> {
    let mut free = Vec::new();
    for f in entries {
        if !shared(http, f.vault).await? {
            free.push((f.vault, f.id, f.revision));
        }
    }
    Ok(free)
}

/// Best effort: a removal that fails is done next time.
async fn remove<H: AccountHttp>(http: &H, entries: Vec<(Uuid, Uuid, i64)>) {
    for (vault, id, revision) in entries {
        let path = format!("{VAULTS}/{vault}/items/{id}?base_revision={revision}");
        let _ = call(http, "DELETE", &path, None).await;
    }
}

/// The entry's words that open the account. See [`load`] for `known`.
fn proven(entry: &KeyEntry, master: &MasterKey, known: Option<&str>) -> Option<Zeroizing<String>> {
    known
        .filter(|k| {
            entry
                .fields()
                .iter()
                .any(|f| f.name.starts_with(FIELD_WORDS) && normalize_phrase(&f.value).as_str() == *k)
        })
        .map(|k| Zeroizing::new(k.to_owned()))
        .or_else(|| entry.proven_words(master))
}

/// The index of the entry the others are folded into: [`pick`]'s order among those with proven words.
fn pick_proven(entries: &[Found]) -> Option<usize> {
    let proven: Vec<usize> = (0..entries.len()).filter(|&i| entries[i].words.is_some()).collect();
    let among: Vec<Candidate<'_>> = proven.iter().map(|&i| candidate(&entries[i])).collect();
    pick(&among).map(|i| proven[i])
}

/// Adds the account fields the entry lacks. A value that is there is never replaced.
fn complete(entry: &mut KeyEntry, ours: &KeyEntry, ids: &FixedIds, now_ms: i64) -> bool {
    let missing = |name: &'static str| match entry.field(name) {
        Some(_) => None,
        None => ours.field(name),
    };
    let up = KeyEntryUpdate {
        words: None,
        email: missing(FIELD_EMAIL),
        password: None,
        api_base: missing(FIELD_API_BASE),
        user_id: missing(FIELD_USER_ID),
    };
    entry.apply(&up, ids, now_ms)
}

async fn put<H: AccountHttp>(http: &H, vault: Uuid, item: Uuid, sealed: &[u8], base: i64) -> Result<Option<()>> {
    let body = json!({ "ciphertext": b64(sealed), "base_revision": base });
    let (status, _) = call(http, "PUT", &format!("{VAULTS}/{vault}/items/{item}"), Some(body)).await?;
    match status {
        s if ok(s) => Ok(Some(())),
        404 | 409 => Ok(None),
        _ => Err(FAILED),
    }
}

async fn store<H: AccountHttp>(
    http: &H,
    keys: &Keys,
    master: &MasterKey,
    ours: &Ours<'_>,
    now_ms: i64,
) -> Result<KeyEntryStatus> {
    let mut made = Made::default();
    for _ in 0..TRIES {
        let state = match load(http, keys, master, Some(&ours.words)).await? {
            Load::Hidden => return Ok(KeyEntryStatus::Hidden),
            Load::Moved => continue,
            Load::Ready(state) => state,
        };
        let done = match pick_proven(&state.entries) {
            Some(first) => update(http, keys, state, first, Some(ours), now_ms).await?,
            // Deleted on purpose: only the person typing the words again brings it back.
            None if state.deleted && !ours.typed => return Ok(KeyEntryStatus::NotStored),
            None => create(http, keys, &state, ours, &mut made, now_ms).await?,
        };
        if done.is_some() {
            return Ok(KeyEntryStatus::Stored);
        }
    }
    Err(BUSY)
}

/// Folds the others into the entry at `first`, which holds the words, and adds what it lacks of `ours`.
/// `None`: another client was first, load again.
async fn update<H: AccountHttp>(
    http: &H,
    keys: &Keys,
    mut state: State,
    first: usize,
    ours: Option<&Ours<'_>>,
    now_ms: i64,
) -> Result<Option<()>> {
    let mut winner = state.entries.swap_remove(first);
    if shared(http, winner.vault).await? {
        return Ok(Some(()));
    }
    let mut free = removable(http, &state.entries).await?;
    let before = winner.entry.to_json().map_err(failed)?;
    let report = fold(&mut winner.entry, &candidates(&state.entries), &keys.ids, now_ms);
    free.retain(|(v, i, _)| !report.keep.contains(&(*v, *i)));
    let mut changed = report.changed;
    if let Some(ours) = ours {
        changed |= complete(&mut winner.entry, ours.entry, &keys.ids, now_ms);
    }
    if changed || !free.is_empty() {
        let key = state.key(winner.vault)?;
        let item_key = winner.item_key.take().unwrap_or_else(ItemKey::generate);
        let seal = |entry: &KeyEntry| seal_item(key, &item_key, &winner.vault, &winner.id, entry);
        let sealed = match seal(&winner.entry) {
            Ok(sealed) => sealed,
            // Too large to hold everything: leave every other entry where it is.
            Err(KeyEntryError::TooLarge) => {
                free.clear();
                winner.entry = KeyEntry::from_json(&before).map_err(failed)?;
                let ours = ours.ok_or(FAILED)?;
                if !complete(&mut winner.entry, ours.entry, &keys.ids, now_ms) {
                    return Ok(Some(()));
                }
                seal(&winner.entry).map_err(failed)?
            }
            Err(e) => return Err(failed(e)),
        };
        if put(http, winner.vault, winner.id, &sealed, winner.revision)
            .await?
            .is_none()
        {
            return Ok(None);
        }
    }
    // The server holds the winner with all their values.
    remove(http, free).await;
    Ok(Some(()))
}

/// No entry holds the words: makes one in a new vault, with what the entries without them hold.
/// `None`: another client was first, load again.
async fn create<H: AccountHttp>(
    http: &H,
    keys: &Keys,
    state: &State,
    ours: &Ours<'_>,
    made: &mut Made,
    now_ms: i64,
) -> Result<Option<()>> {
    if made.vault.is_none() {
        // The other client's vault is there and its entry is on its way: look once more. Only an entry
        // with the words shows that the vault is this account's own; without one it is left alone.
        if made.refused && state.has_fixed_vault && !made.waited {
            made.waited = true;
            return Ok(None);
        }
        let id = if state.has_fixed_vault || made.refused {
            Uuid::new_v4()
        } else {
            keys.ids.vault_id()
        };
        let key = VaultKey::generate();
        let meta = KeyVaultMeta {
            name: VAULT_NAME.into(),
            icon: String::new(),
            color: String::new(),
            extra: Default::default(),
        };
        let wrapped = wrap_vault_key(&keys.root, &id, &key).map_err(failed)?;
        let meta = seal_vault_meta(&key, &id, &meta).map_err(failed)?;
        let body = json!({ "id": id, "wrapped_key": b64(&wrapped), "encrypted_meta": b64(&meta) });
        match call(http, "POST", VAULTS, Some(body)).await?.0 {
            s if ok(s) => made.vault = Some((id, key)),
            409 => {
                made.refused = true;
                return Ok(None);
            }
            _ => return Err(FAILED),
        }
    }
    let (vault, key) = made.vault.as_ref().ok_or(FAILED)?;
    let item = keys.ids.item_id();
    let item_key = ItemKey::generate();
    let seal = |entry: &KeyEntry| seal_item(key, &item_key, vault, &item, entry);

    let mut free = removable(http, &state.entries).await?;
    let mut entry = KeyEntry::from_json(&ours.entry.to_json().map_err(failed)?).map_err(failed)?;
    let report = fold(&mut entry, &candidates(&state.entries), &keys.ids, now_ms);
    free.retain(|(v, i, _)| !report.keep.contains(&(*v, *i)));
    let sealed = match seal(&entry) {
        // Too large to hold everything: leave every other entry where it is.
        Err(KeyEntryError::TooLarge) => {
            free.clear();
            seal(ours.entry).map_err(failed)?
        }
        sealed => sealed.map_err(failed)?,
    };
    if put(http, *vault, item, &sealed, 0).await?.is_none() {
        return Ok(None);
    }
    remove(http, free).await;
    Ok(Some(()))
}

#[cfg(test)]
#[path = "key_entry_tests.rs"]
mod tests;
