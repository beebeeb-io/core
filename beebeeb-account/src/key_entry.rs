//! The key entry ("Beebeeb Pass") over `AccountHttp`: find it, store it, fold several into one and
//! read the 12 words back. The format, the sealing and the fold are core's [`beebeeb_core::key_entry`].
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.
//!
//! - Only vaults the person owns are read. Nothing is written into, or removed from, a vault with
//!   another member or an open invite.
//! - Travel mode on, or not known: nothing is created, the answer is `Hidden`.
//! - Another client was first (409, or a vault gone under our feet): load again, [`TRIES`] times,
//!   then `busy`. A vault that exists keeps the key the server has.
//! - A deleted entry stays deleted unless the person adds the words again ([`store_words`]).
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

/// Whether the entry is there. Several own entries are folded on the way, as far as that succeeds.
pub async fn status<H: AccountHttp>(http: &H, master: &MasterKey, now_ms: i64) -> Result<KeyEntryStatus> {
    let keys = Keys::derive(master)?;
    for _ in 0..TRIES {
        let state = match load(http, &keys).await? {
            Load::Hidden => return Ok(KeyEntryStatus::Hidden),
            Load::Moved => continue,
            Load::Ready(state) => state,
        };
        let stored = state.entries.iter().any(|f| f.entry.proven_words(master).is_some());
        if state.entries.len() > 1 {
            // Best effort: the answer does not depend on it, and the next call folds what is left.
            let _ = write(http, &keys, master, state, None, now_ms).await;
        }
        return Ok(if stored {
            KeyEntryStatus::Stored
        } else {
            KeyEntryStatus::NotStored
        });
    }
    Err(BUSY)
}

/// Stores the new account's draft, or completes the entry that is already there. `NotStored` when the
/// entry was deleted on purpose (or sits, without words, in a vault others can open).
pub async fn store_draft<H: AccountHttp>(
    http: &H,
    master: &MasterKey,
    draft: &KeyEntryDraft,
    now_ms: i64,
) -> Result<KeyEntryStatus> {
    let keys = Keys::derive(master)?;
    let key = unwrap_vault_key(&keys.root, &draft.vault_id, &draft.wrapped_key).map_err(failed)?;
    let (entry, item_key) = open_item(&key, &draft.vault_id, &draft.item_id, &draft.ciphertext).map_err(failed)?;
    let words = entry.proven_words(master).ok_or(FAILED)?;
    let ours = Ours {
        entry: &entry,
        words,
        item_key,
        draft: Some(draft),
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
        item_key: None,
        draft: None,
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
        let state = match load(http, &keys).await? {
            Load::Hidden => return Ok(None),
            Load::Moved => continue,
            Load::Ready(state) => state,
        };
        let first = pick(&candidates(&state.entries));
        let winner = first.map(|i| &state.entries[i]);
        return Ok(winner
            .into_iter()
            .chain(&state.entries)
            .find_map(|f| f.entry.proven_words(master)));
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

/// What a store call brings: a draft, or typed words. `words` are proven.
struct Ours<'a> {
    entry: &'a KeyEntry,
    words: Zeroizing<String>,
    item_key: Option<ItemKey>,
    draft: Option<&'a KeyEntryDraft>,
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
}

struct State {
    vaults: Vec<OwnVault>,
    entries: Vec<Found>,
    /// Vault and revision of a deleted entry at the fixed id.
    tombstone: Option<(Uuid, i64)>,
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

async fn load<H: AccountHttp>(http: &H, keys: &Keys) -> Result<Load> {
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
        tombstone: None,
    };
    for row in list(&body, "vaults")? {
        if row["role"] != "owner" {
            continue;
        }
        let id = uuid(&row["id"])?;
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
                    if item_id == keys.ids.item_id() {
                        state.tombstone = Some((id, revision));
                    }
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

fn candidates(entries: &[Found]) -> Vec<Candidate<'_>> {
    entries
        .iter()
        .map(|f| Candidate {
            vault: f.vault,
            id: f.id,
            entry: &f.entry,
        })
        .collect()
}

/// Whether `entry` holds words that open the account. `known` are words already proven, so the
/// (slow) proof is not repeated for them.
fn has_proven(entry: &KeyEntry, master: &MasterKey, known: Option<&str>) -> bool {
    known.is_some_and(|k| {
        entry
            .fields()
            .iter()
            .any(|f| f.name.starts_with(FIELD_WORDS) && normalize_phrase(&f.value).as_str() == k)
    }) || entry.proven_words(master).is_some()
}

/// Adds what `ours` has and the entry lacks. A value that is there is never replaced: words that do
/// not open the account keep their place and the proven ones are added beside them.
fn complete(entry: &mut KeyEntry, ours: &Ours<'_>, master: &MasterKey, ids: &FixedIds, now_ms: i64) -> bool {
    let missing = |name: &'static str| match entry.field(name) {
        Some(_) => None,
        None => ours.entry.field(name),
    };
    let up = KeyEntryUpdate {
        words: None,
        email: missing(FIELD_EMAIL),
        password: None,
        api_base: missing(FIELD_API_BASE),
        user_id: missing(FIELD_USER_ID),
    };
    let mut changed = entry.apply(&up, ids, now_ms);
    if !has_proven(entry, master, Some(&ours.words)) {
        let words = KeyEntry::new(
            &KeyEntryUpdate {
                words: Some(&ours.words),
                ..Default::default()
            },
            ids,
            now_ms,
        );
        let beside = Candidate {
            vault: Uuid::nil(),
            id: Uuid::nil(),
            entry: &words,
        };
        changed |= fold(entry, &[beside], ids, now_ms).changed;
    }
    changed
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
    for _ in 0..TRIES {
        match load(http, keys).await? {
            Load::Hidden => return Ok(KeyEntryStatus::Hidden),
            Load::Moved => {}
            Load::Ready(state) => {
                if let Some(status) = write(http, keys, master, state, Some(ours), now_ms).await? {
                    return Ok(status);
                }
            }
        }
    }
    Err(BUSY)
}

/// One write on what was loaded. `None`: another client was first, load again.
async fn write<H: AccountHttp>(
    http: &H,
    keys: &Keys,
    master: &MasterKey,
    mut state: State,
    ours: Option<&Ours<'_>>,
    now_ms: i64,
) -> Result<Option<KeyEntryStatus>> {
    let known = ours.map(|o| o.words.as_str());
    let status = |stored: bool| {
        if stored {
            KeyEntryStatus::Stored
        } else {
            KeyEntryStatus::NotStored
        }
    };
    let Some(first) = pick(&candidates(&state.entries)) else {
        return match ours {
            Some(ours) => create(http, keys, state, ours).await,
            None => Ok(Some(KeyEntryStatus::NotStored)),
        };
    };
    let mut winner = state.entries.swap_remove(first);
    if shared(http, winner.vault).await? {
        let stored = std::iter::once(&winner)
            .chain(&state.entries)
            .any(|f| has_proven(&f.entry, master, known));
        return Ok(Some(status(stored)));
    }
    let mut removable = Vec::new();
    for loser in &state.entries {
        if !shared(http, loser.vault).await? {
            removable.push((loser.vault, loser.id, loser.revision));
        }
    }

    let before = winner.entry.to_json().map_err(failed)?;
    let report = fold(&mut winner.entry, &candidates(&state.entries), &keys.ids, now_ms);
    removable.retain(|(v, i, _)| !report.keep.contains(&(*v, *i)));
    let mut changed = report.changed;
    if let Some(ours) = ours {
        changed |= complete(&mut winner.entry, ours, master, &keys.ids, now_ms);
    }
    if changed || !removable.is_empty() {
        let key = state.key(winner.vault)?;
        let item_key = winner.item_key.take().unwrap_or_else(ItemKey::generate);
        let seal = |entry: &KeyEntry| seal_item(key, &item_key, &winner.vault, &winner.id, entry);
        let sealed = match seal(&winner.entry) {
            Ok(sealed) => sealed,
            // Too large to hold everything: leave every other entry where it is.
            Err(KeyEntryError::TooLarge) => {
                removable.clear();
                winner.entry = KeyEntry::from_json(&before).map_err(failed)?;
                let ours = ours.ok_or(FAILED)?;
                if !complete(&mut winner.entry, ours, master, &keys.ids, now_ms) {
                    return Ok(Some(status(has_proven(&winner.entry, master, known))));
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
    // The server holds the winner with all their values. A removal that fails is done next time.
    for (vault, id, revision) in removable {
        let path = format!("{VAULTS}/{vault}/items/{id}?base_revision={revision}");
        let _ = call(http, "DELETE", &path, None).await;
    }
    let stored =
        has_proven(&winner.entry, master, known) || state.entries.iter().any(|f| has_proven(&f.entry, master, known));
    Ok(Some(status(stored)))
}

/// No entry anywhere: add one to the first own vault without other members, else to a new "Personal".
async fn create<H: AccountHttp>(
    http: &H,
    keys: &Keys,
    state: State,
    ours: &Ours<'_>,
) -> Result<Option<KeyEntryStatus>> {
    // Deleted on purpose: only the person typing the words again brings it back.
    if ours.draft.is_some() && state.tombstone.is_some() {
        return Ok(Some(KeyEntryStatus::NotStored));
    }
    let mut target = None;
    // Where it was deleted first, so it comes back in its old place.
    let old = state.tombstone.map(|(v, _)| v);
    let order = state
        .vaults
        .iter()
        .filter(|v| Some(v.id) == old)
        .chain(state.vaults.iter().filter(|v| Some(v.id) != old));
    for vault in order {
        if vault.key.is_some() && !shared(http, vault.id).await? {
            target = Some(vault.id);
            break;
        }
    }
    let new_key;
    let (vault, key) = match target {
        Some(id) => (id, state.key(id)?),
        None => {
            // The fixed id is for a first vault only.
            let id = if state.vaults.is_empty() {
                keys.ids.vault_id()
            } else {
                Uuid::new_v4()
            };
            let (key, wrapped, meta) = match ours.draft.filter(|d| d.vault_id == id) {
                Some(d) => (
                    unwrap_vault_key(&keys.root, &id, &d.wrapped_key).map_err(failed)?,
                    d.wrapped_key.clone(),
                    d.encrypted_meta.clone(),
                ),
                None => {
                    let key = VaultKey::generate();
                    let meta = KeyVaultMeta {
                        name: "Personal".into(),
                        icon: String::new(),
                        color: String::new(),
                        extra: Default::default(),
                    };
                    let wrapped = wrap_vault_key(&keys.root, &id, &key).map_err(failed)?;
                    let meta = seal_vault_meta(&key, &id, &meta).map_err(failed)?;
                    (key, wrapped, meta)
                }
            };
            let body = json!({ "id": id, "wrapped_key": b64(&wrapped), "encrypted_meta": b64(&meta) });
            match call(http, "POST", VAULTS, Some(body)).await?.0 {
                s if ok(s) => {}
                // Another client made it: its key is the server's, read it from the list.
                409 => return Ok(None),
                _ => return Err(FAILED),
            }
            new_key = key;
            (id, &new_key)
        }
    };
    let item = keys.ids.item_id();
    let base = state.tombstone.filter(|(v, _)| *v == vault).map_or(0, |(_, r)| r);
    let fresh;
    let item_key = match &ours.item_key {
        Some(k) => k,
        None => {
            fresh = ItemKey::generate();
            &fresh
        }
    };
    let sealed = seal_item(key, item_key, &vault, &item, ours.entry).map_err(failed)?;
    Ok(put(http, vault, item, &sealed, base)
        .await?
        .map(|()| KeyEntryStatus::Stored))
}

#[cfg(test)]
#[path = "key_entry_tests.rs"]
mod tests;
