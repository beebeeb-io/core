//! The item's JSON, as Pass stores it, and the update that writes into it.
//!
//! The known keys are declared in Pass's order and unknown ones are kept at every level (item, field,
//! section, passkey, attachment), so an entry Pass wrote is written back byte for byte. The type and a
//! field's kind stay plain strings, so a newer client's value never fails the read.

use std::io::Write;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::{
    FIELD_API_BASE, FIELD_CREATED, FIELD_EMAIL, FIELD_PASSWORD, FIELD_USER_ID, FIELD_WORDS, FixedIds, KEY_ENTRY_TITLE,
    KeyEntryError, prove_words,
};
use crate::kdf::MasterKey;
use crate::recovery::normalize_phrase;

/// Marker of the key entry; its wire type is `login`, so builds that predate it still read the vault.
pub(super) const ACCOUNT_MARK: &str = "bb_account";

/// The key entry's fields in their order, with their kinds.
pub(super) const KEY_FIELDS: [(&str, &str); 6] = [
    (FIELD_WORDS, "hidden"),
    (FIELD_EMAIL, "email"),
    (FIELD_PASSWORD, "hidden"),
    (FIELD_API_BASE, "url"),
    (FIELD_USER_ID, "text"),
    (FIELD_CREATED, "text"),
];

fn is_false(b: &bool) -> bool {
    !*b
}

fn two() -> u8 {
    2
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requestable: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Passkey {
    pub id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_handle: String,
    pub credential_id: String,
    pub key: String,
    pub alg: i64,
    pub created: i64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub chunks: u32,
    pub key: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One vault item, read as the key entry. Find it by opening the items of the person's own vaults and
/// keeping the one [`KeyEntry::is_key_entry`] answers for. Its strings are wiped on drop.
#[derive(PartialEq, Serialize, Deserialize)]
pub struct KeyEntry {
    #[serde(default = "two")]
    pub(super) v: u8,
    #[serde(rename = "type")]
    pub(super) item_type: String,
    pub(super) title: String,
    #[serde(default)]
    pub(super) fields: Vec<Field>,
    #[serde(default)]
    pub(super) sections: Vec<Section>,
    #[serde(default)]
    pub(super) urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) totp: Option<String>,
    #[serde(default)]
    pub(super) notes: String,
    #[serde(default)]
    pub(super) tags: Vec<String>,
    #[serde(default)]
    pub(super) favorite: bool,
    #[serde(default)]
    pub(super) pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) archived: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) trashed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) expires: Option<String>,
    #[serde(default)]
    pub(super) passkeys: Vec<Passkey>,
    #[serde(default)]
    pub(super) attachments: Vec<Attachment>,
    pub(super) created: i64,
    pub(super) updated: i64,
    #[serde(flatten)]
    pub(super) extra: Map<String, Value>,
}

/// What a write into the key entry sets. `None` (and an empty value) leaves the field as it is:
/// nothing here removes a value.
#[derive(Default, Clone, Copy)]
pub struct KeyEntryUpdate<'a> {
    /// The 12 words, already proven with [`prove_words`]. Stored normalised.
    pub words: Option<&'a str>,
    pub email: Option<&'a str>,
    /// Drive passes `None`.
    pub password: Option<&'a str>,
    pub api_base: Option<&'a str>,
    pub user_id: Option<&'a str>,
}

struct Count(usize);

impl Write for Count {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// JSON into a buffer sized up front: a growing buffer would free unwiped copies of the secrets.
pub(super) fn to_secret_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, KeyEntryError> {
    // serde's error text can quote a value: it is dropped, never carried.
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| KeyEntryError::Format)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *out, value).map_err(|_| KeyEntryError::Format)?;
    Ok(out)
}

impl KeyEntry {
    /// Reads an item's plaintext JSON. Any item type parses.
    pub fn from_json(json: &[u8]) -> Result<Self, KeyEntryError> {
        serde_json::from_slice(json).map_err(|_| KeyEntryError::Format)
    }

    /// The item's plaintext JSON. It holds the secrets.
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, KeyEntryError> {
        to_secret_json(self)
    }

    /// A new entry made at `now_ms` (unix milliseconds) holding `up`, with the fixed field ids.
    pub fn new(up: &KeyEntryUpdate<'_>, ids: &FixedIds, now_ms: i64) -> Self {
        let mut entry = Self {
            v: 2,
            item_type: "login".into(),
            title: KEY_ENTRY_TITLE.into(),
            fields: Vec::new(),
            sections: Vec::new(),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            favorite: false,
            pinned: false,
            archived: None,
            trashed: None,
            expires: None,
            passkeys: Vec::new(),
            attachments: Vec::new(),
            created: now_ms,
            updated: now_ms,
            extra: Map::new(),
        };
        entry.extra.insert(ACCOUNT_MARK.into(), Value::Bool(true));
        entry.apply(up, ids, now_ms);
        entry
    }

    /// Writes `up` into the entry as Pass does: the title becomes "Beebeeb Pass", a missing "Created" is
    /// added and each `Some` value is set. An existing field keeps its id; an added one gets the fixed
    /// id. Returns whether anything changed; only then is `updated` set to `now_ms`.
    pub fn apply(&mut self, up: &KeyEntryUpdate<'_>, ids: &FixedIds, now_ms: i64) -> bool {
        let mut changed = !self.is_key_entry();
        if changed || self.item_type != "login" {
            self.item_type = "login".into();
            self.extra.insert(ACCOUNT_MARK.into(), Value::Bool(true));
        }
        if self.title != KEY_ENTRY_TITLE {
            self.title = KEY_ENTRY_TITLE.into();
            changed = true;
        }
        if let Some(words) = up.words {
            changed |= self.set(FIELD_WORDS, &normalize_phrase(words), ids);
        }
        if let Some(email) = up.email {
            changed |= self.set(FIELD_EMAIL, &Zeroizing::new(email.trim().to_lowercase()), ids);
        }
        for (name, value) in [
            (FIELD_PASSWORD, up.password),
            (FIELD_API_BASE, up.api_base),
            (FIELD_USER_ID, up.user_id),
        ] {
            if let Some(value) = value {
                changed |= self.set(name, value, ids);
            }
        }
        if self.field(FIELD_CREATED).is_none() {
            let created = self.created.to_string();
            changed |= self.set(FIELD_CREATED, &created, ids);
        }
        if changed {
            self.updated = now_ms;
        }
        changed
    }

    pub(super) fn set(&mut self, name: &str, value: &str, ids: &FixedIds) -> bool {
        if value.is_empty() {
            return false;
        }
        if let Some(f) = self.fields.iter_mut().find(|f| f.name == name) {
            if f.value == value {
                return false;
            }
            f.value.zeroize();
            f.value = value.to_string();
            return true;
        }
        let id = self.free_id(ids.field_id(name), name, ids);
        let kind = KEY_FIELDS.iter().find(|(k, _)| *k == name).map_or("text", |(_, k)| *k);
        self.insert_in_order(Field {
            id,
            name: name.into(),
            kind: kind.into(),
            value: value.into(),
            requestable: false,
            extra: Map::new(),
        });
        true
    }

    /// `preferred`, or, when another field already has it (a renamed field keeps its id), an id derived
    /// from the name and a counter, so two clients still choose the same one.
    pub(super) fn free_id(&self, preferred: Uuid, name: &str, ids: &FixedIds) -> String {
        let mut id = preferred.to_string();
        let mut n = 1u32;
        while self.has_field_id(&id) {
            n += 1;
            id = ids.field_id(&format!("{name}\0{n}")).to_string();
        }
        id
    }

    pub(super) fn has_field_id(&self, id: &str) -> bool {
        self.fields
            .iter()
            .chain(self.sections.iter().flat_map(|s| &s.fields))
            .any(|f| f.id == id)
    }

    /// The six account fields keep Pass's order; anything else goes last.
    pub(super) fn insert_in_order(&mut self, field: Field) {
        let rank = |n: &str| KEY_FIELDS.iter().position(|(k, _)| *k == n);
        let me = rank(&field.name).unwrap_or(KEY_FIELDS.len());
        let at = self
            .fields
            .iter()
            .position(|f| rank(&f.name).is_some_and(|r| r > me))
            .unwrap_or(self.fields.len());
        self.fields.insert(at, field);
    }

    /// The marked item (`login` with `bb_account`, or a plain `account` type).
    pub fn is_key_entry(&self) -> bool {
        self.item_type == "account"
            || (self.item_type == "login" && self.extra.get(ACCOUNT_MARK) == Some(&Value::Bool(true)))
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// The value of the first field named `name`, unless it is empty.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
            .filter(|v| !v.is_empty())
    }

    pub fn has_words(&self) -> bool {
        self.field(FIELD_WORDS).is_some()
    }

    pub fn has_account(&self) -> bool {
        self.field(FIELD_EMAIL).is_some()
    }

    /// The "Created" field, else the item's own time.
    pub fn created_ms(&self) -> i64 {
        self.field(FIELD_CREATED)
            .and_then(|c| c.parse().ok())
            .unwrap_or(self.created)
    }

    pub fn updated_ms(&self) -> i64 {
        self.updated
    }

    /// The stored words that open `master`, normalised: the "Master key" field first, then any other
    /// value [`super::fold`] kept beside it. `None` when none of them does.
    pub fn proven_words(&self, master: &MasterKey) -> Option<Zeroizing<String>> {
        self.fields
            .iter()
            .filter(|f| super::merge::base_name(&f.name) == FIELD_WORDS)
            .map(|f| normalize_phrase(&f.value))
            .find(|w| prove_words(master, w).is_ok())
    }
}

/// Pass's `VaultMeta`: a vault's sealed name.
#[derive(PartialEq, Serialize, Deserialize)]
pub struct KeyVaultMeta {
    pub name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub color: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn wipe_value(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(m) => wipe_map(m),
        _ => {}
    }
}

fn wipe_map(map: &mut Map<String, Value>) {
    for (mut key, mut value) in std::mem::take(map) {
        key.zeroize();
        wipe_value(&mut value);
    }
}

impl Drop for Field {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
        wipe_map(&mut self.extra);
    }
}

impl Drop for Section {
    fn drop(&mut self) {
        self.name.zeroize();
        wipe_map(&mut self.extra);
    }
}

impl Drop for Passkey {
    fn drop(&mut self) {
        self.user_name.zeroize();
        self.user_handle.zeroize();
        self.key.zeroize();
        wipe_map(&mut self.extra);
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.name.zeroize();
        self.key.zeroize();
        wipe_map(&mut self.extra);
    }
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        self.title.zeroize();
        self.urls.zeroize();
        self.totp.zeroize();
        self.notes.zeroize();
        self.tags.zeroize();
        self.expires.zeroize();
        wipe_map(&mut self.extra);
    }
}

impl Drop for KeyVaultMeta {
    fn drop(&mut self) {
        self.name.zeroize();
        wipe_map(&mut self.extra);
    }
}

// Debug shows no name and no value of anything a person typed.
macro_rules! redacted_debug {
    ($($t:ty => $s:literal),* $(,)?) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str($s)
            }
        }
    )*};
}

redacted_debug!(
    Field => "Field([REDACTED])",
    Section => "Section([REDACTED])",
    Passkey => "Passkey([REDACTED])",
    Attachment => "Attachment([REDACTED])",
    KeyEntry => "KeyEntry([REDACTED])",
    KeyVaultMeta => "KeyVaultMeta([REDACTED])",
    KeyEntryUpdate<'_> => "KeyEntryUpdate([REDACTED])",
);
