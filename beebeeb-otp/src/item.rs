//! The types of a code: what the apps see (`Otp…`) and what is stored in the vault and sent by sync.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::OtpError;
use crate::pass::PassData;
use crate::time::DAY_MS;

pub use crate::position::{key_between, keys};

/// The most records an account holds, codes and groups together.
pub const MAX_RECORDS: usize = 5_000;
/// How long a code stays in the Trash.
pub const TRASH_DAYS: u32 = 30;
/// Characters in a service, an account or the name of a group; what is longer is cut off.
pub const MAX_NAME_CHARS: usize = 300;
/// Characters in a note. With five earlier notes a record still fits in the 64 KiB of the server.
pub const MAX_NOTE_CHARS: usize = 2_000;
pub const MAX_SITES: usize = 20;
pub const MAX_EARLIER: usize = 5;
/// Bytes in the letter somebody chose for a tile: an emoji of several parts is one character to a person.
pub const MAX_LETTER_BYTES: usize = 32;
/// The colours of a tile are 1 to this.
const TONES: u8 = 8;
/// Where the chosen tile stands in `ItemBody::extra`.
const TILE: &str = "tile";

// ---- What the apps see ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    /// "SHA1", "sha-256", "HmacSHA512", "Algorithm.sha1" and the like; `None` for one we do not know.
    pub fn from_name(name: &str) -> Option<Self> {
        let name: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        let name = name.strip_prefix("algorithm").unwrap_or(&name);
        match name.strip_prefix("hmac").unwrap_or(name) {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The name in an `otpauth://` link.
    pub fn link_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum OtpKind {
    Totp {
        period_secs: u32,
    },
    /// `counter` is the one the next code is made with, as in an `otpauth://` link.
    Hotp {
        counter: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OtpOptions {
    pub kind: OtpKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
}

impl Default for OtpOptions {
    fn default() -> Self {
        Self {
            kind: OtpKind::Totp { period_secs: 30 },
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
        }
    }
}

impl OtpOptions {
    /// Whether both make the same codes from the same key. The counter does not count: it moves with every use.
    pub fn same_kind(&self, other: &Self) -> bool {
        let kind = match (self.kind, other.kind) {
            (OtpKind::Totp { period_secs: ours }, OtpKind::Totp { period_secs: theirs }) => ours == theirs,
            (OtpKind::Hotp { .. }, OtpKind::Hotp { .. }) => true,
            _ => false,
        };
        kind && self.algorithm == other.algorithm && self.digits == other.digits
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtpDetails {
    pub service: String,
    pub account: String,
    pub note: String,
    pub group_id: Option<String>,
    pub favorite: bool,
}

impl OtpDetails {
    /// The same details without spaces around them, without control characters and within our lengths.
    pub(crate) fn cleaned(&self) -> Self {
        Self {
            service: clean_line(&self.service),
            account: clean_line(&self.account),
            note: clean_note(&self.note),
            group_id: self.group_id.clone(),
            favorite: self.favorite,
        }
    }
}

/// What somebody chose for the tile of a code. Nothing chosen: the letter and the colour of the name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtpTile {
    /// One character as a person sees it, a letter or an emoji.
    pub letter: Option<String>,
    /// 1 to 8.
    pub tone: Option<u8>,
}

impl OtpTile {
    /// The same choice without spaces and characters that are not seen. An empty letter and a tone that does not exist
    /// count as not chosen; a letter that is too long or has a control character is an error.
    pub(crate) fn cleaned(&self) -> Result<Self, OtpError> {
        let letter = match &self.letter {
            Some(letter) => tile_letter(letter)?,
            None => None,
        };
        Ok(Self {
            letter,
            tone: self.tone.filter(|tone| (1..=TONES).contains(tone)),
        })
    }

    /// What stands in a record. Anything in another form counts as not chosen.
    fn read(value: &Value) -> Self {
        let letter = value.get("letter").and_then(Value::as_str);
        let tone = value.get("tone").and_then(Value::as_u64);
        Self {
            letter: letter.and_then(|letter| tile_letter(letter).ok().flatten()),
            tone: tone
                .and_then(|tone| u8::try_from(tone).ok())
                .filter(|tone| (1..=TONES).contains(tone)),
        }
    }

    /// As it stands in a record: only what was chosen, and `None` when that is nothing.
    fn to_value(&self) -> Option<Value> {
        let mut fields = Map::new();
        if let Some(letter) = &self.letter {
            fields.insert("letter".to_owned(), Value::from(letter.as_str()));
        }
        if let Some(tone) = self.tone {
            fields.insert("tone".to_owned(), Value::from(tone));
        }
        (!fields.is_empty()).then_some(Value::Object(fields))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpItem {
    pub id: String,
    pub service: String,
    pub account: String,
    pub note: String,
    /// The chosen one, else that of the name.
    pub letter: String,
    /// The chosen one, else that of the name.
    pub tone: u8,
    /// Only what was chosen.
    pub tile: OtpTile,
    pub favorite: bool,
    pub group_id: Option<String>,
    pub options: OtpOptions,
    pub sites: Vec<String>,
    pub created_at_ms: i64,
    pub trashed_at_ms: Option<i64>,
    pub trash_days_left: Option<u32>,
    pub earlier: Vec<OtpEarlier>,
    pub is_beebeeb_account: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpTextField {
    Service,
    Account,
    Note,
}

/// A text the other phone changed at the same moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpEarlier {
    pub field: OtpTextField,
    pub text: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpGroup {
    pub id: String,
    pub name: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtpSnapshot {
    pub version: u64,
    pub items: Vec<OtpItem>,
    pub groups: Vec<OtpGroup>,
    pub trash: Vec<OtpItem>,
    /// The codes the person keeps in Beebeeb Pass, to see and copy: by service, then account.
    pub from_pass: Vec<OtpItem>,
    /// The account they are of. `None` until they were read once.
    pub pass_user_id: Option<String>,
}

/// A code with the one after it. `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpCode {
    pub id: String,
    pub code: String,
    pub next: Option<String>,
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpCode")
            .field("id", &self.id)
            .field("valid_from_ms", &self.valid_from_ms)
            .field("valid_until_ms", &self.valid_until_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpSyncOutcome {
    UpToDate,
    ReadOnly { reason: String },
    NotEnabled,
    SignedOut,
    EmptiedElsewhere,
    LimitReached,
    KeyChanged,
    Trouble { code: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpSyncReport {
    pub outcome: OtpSyncOutcome,
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
    pub sent: u32,
    pub waiting: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtpSyncState {
    pub on: bool,
    pub user_id: Option<String>,
    pub last_synced_ms: Option<i64>,
    pub waiting: u32,
    pub outcome: Option<OtpSyncOutcome>,
}

// ---- What is stored ----

/// The bytes of a setup key: wiped when dropped, compared in constant time, never in `Debug`, base64 in JSON.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_base64(self.bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = read_base64(deserializer)?;
        if bytes.is_empty() {
            return Err(de::Error::custom("the setup key is empty"));
        }
        Ok(Self(bytes))
    }
}

/// Bytes that can hold a setup key somewhere inside: wiped when dropped, never in `Debug`, base64 in JSON.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Bytes(Zeroizing<Vec<u8>>);

impl Bytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes themselves; whoever takes them wipes them.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }
}

impl Deref for Bytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bytes(..)")
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_base64(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read_base64(deserializer).map(Self)
    }
}

fn write_base64<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&Zeroizing::new(BASE64.encode(bytes)))
}

fn read_base64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error> {
    struct Base64Text;

    impl de::Visitor<'_> for Base64Text {
        type Value = Zeroizing<Vec<u8>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("base64")
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
            // The error of the decoder can name a character of a key: say only that it is wrong.
            BASE64
                .decode(text)
                .map(Zeroizing::new)
                .map_err(|_| E::custom("not base64"))
        }
    }

    deserializer.deserialize_str(Base64Text)
}

/// What one code is: the part that every phone and the backup file agree on. Local matters of one phone stand in
/// `Stored`. Every edit goes with `Stored::edited`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemBody {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub note: String,
    /// The issuer the link or the export gave. Kept when the person renames the service.
    #[serde(default)]
    pub issuer: String,
    pub secret: Secret,
    pub options: OtpOptions,
    #[serde(default)]
    pub favorite: bool,
    /// The id of a group; it can name one that is gone.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Its place among the favourites or among the rest (`key_between`).
    #[serde(default)]
    pub position: String,
    #[serde(default)]
    pub sites: Vec<String>,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default)]
    pub trashed_at_ms: Option<i64>,
    /// When each text was last changed: this decides which one is shown when both phones changed it.
    #[serde(default)]
    pub text_times: TextTimes,
    /// When anything of this code was last changed.
    #[serde(default)]
    pub changed_at_ms: i64,
    #[serde(default)]
    pub earlier: Vec<OtpEarlier>,
    /// Fields of a newer version of the app, kept as they came.
    #[serde(flatten)]
    pub extra: Extra,
}

/// When each text was last changed; 0 for never.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TextTimes {
    #[serde(default)]
    pub service: i64,
    #[serde(default)]
    pub account: i64,
    #[serde(default)]
    pub note: i64,
}

/// Fields we do not know. `Debug` shows their number only: we cannot know what is in them.
#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Extra(pub Map<String, Value>);

impl fmt::Debug for Extra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Extra({} fields)", self.0.len())
    }
}

impl ItemBody {
    /// A code that is new here. `details` are cleaned first; `position` comes from `VaultData::end_position`.
    pub fn new(
        details: &OtpDetails,
        issuer: &str,
        options: OtpOptions,
        secret: Secret,
        position: String,
        now_ms: i64,
    ) -> Self {
        let details = details.cleaned();
        Self {
            service: details.service,
            account: details.account,
            note: details.note,
            issuer: clean_line(issuer),
            secret,
            options,
            favorite: details.favorite,
            group_id: details.group_id,
            position,
            sites: Vec::new(),
            created_at_ms: now_ms,
            trashed_at_ms: None,
            text_times: TextTimes::default(),
            changed_at_ms: now_ms,
            earlier: Vec::new(),
            extra: Extra::default(),
        }
    }

    /// Whether this makes the same codes as that key with those options, whatever the names are.
    pub fn same_code(&self, secret: &[u8], options: &OtpOptions) -> bool {
        bool::from(self.secret.bytes().ct_eq(secret)) && self.options.same_kind(options)
    }

    pub fn text(&self, field: OtpTextField) -> &str {
        match field {
            OtpTextField::Service => &self.service,
            OtpTextField::Account => &self.account,
            OtpTextField::Note => &self.note,
        }
    }

    /// The letter and the colour somebody chose. They stand among the fields that older versions keep as they came.
    pub fn tile(&self) -> OtpTile {
        self.extra.0.get(TILE).map(OtpTile::read).unwrap_or_default()
    }

    /// Puts the choice in place, or takes the field away when nothing is chosen; false when that changes nothing.
    /// `tile` is cleaned already.
    pub(crate) fn set_tile(&mut self, tile: &OtpTile) -> bool {
        let value = tile.to_value();
        if self.extra.0.get(TILE) == value.as_ref() {
            return false;
        }
        match value {
            Some(value) => self.extra.0.insert(TILE.to_owned(), value),
            None => self.extra.0.remove(TILE),
        };
        true
    }

    pub fn is_beebeeb_account(&self) -> bool {
        is_beebeeb(&self.issuer) || is_beebeeb(&self.service)
    }
}

/// What one group is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupBody {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub position: String,
    #[serde(default)]
    pub created_at_ms: i64,
    /// When the name was last changed; 0 for never.
    #[serde(default)]
    pub name_time: i64,
    #[serde(default)]
    pub changed_at_ms: i64,
    #[serde(flatten)]
    pub extra: Extra,
}

impl GroupBody {
    pub fn new(name: &str, position: String, now_ms: i64) -> Self {
        Self {
            name: clean_line(name),
            position,
            created_at_ms: now_ms,
            name_time: 0,
            changed_at_ms: now_ms,
            extra: Extra::default(),
        }
    }
}

/// One record in the vault: its content and what this phone knows about the copy on the account.
///
/// In the file the content stands as the exact bytes of the record. `beebeeb-records` compares bytes, so what nobody
/// changed here must never be written in another way, also not by a version of the app that would do so.
#[derive(Debug, Clone, PartialEq)]
pub struct Stored<T> {
    pub id: String,
    /// Every change of it goes with `edited`, or it is not saved.
    pub body: T,
    /// The bytes `body` was read from; none since a change here.
    record: Option<Bytes>,
    /// What the account has, when a newer version of the app wrote it in a form we cannot read. `body` is then the last
    /// form that we could: it stays on the list, and nothing that changes in it is sent.
    newer: Option<Bytes>,
    /// One up with every change of the content, by a person here or by a sync. Only this phone counts: a backup file
    /// tells by it what changed since.
    pub edits: u64,
    /// Made here, and another phone can have added the same thing without knowing of this one. See `join_twins`.
    pub unmet: bool,
    /// A copy in the Trash of something the account says is deleted: it stays on this phone and is never sent.
    pub only_here: bool,
    /// What `beebeeb-records` knows of this record; empty as long as the account never heard of it.
    pub sync: Bytes,
}

pub type StoredItem = Stored<ItemBody>;
pub type StoredGroup = Stored<GroupBody>;

impl<T: RecordBody> Stored<T> {
    /// A record that is made here.
    pub fn new(id: String, body: T) -> Self {
        Self {
            id,
            body,
            record: None,
            newer: None,
            edits: 1,
            unmet: true,
            only_here: false,
            sync: Bytes::default(),
        }
    }

    /// A record as the account has it: `body` is what `record` says.
    pub(crate) fn from_account(id: String, body: T, record: Bytes, sync: Bytes) -> Self {
        Self {
            record: Some(record),
            unmet: false,
            sync,
            ..Self::new(id, body)
        }
    }

    /// The same record, now that the account has it in a form this version cannot read.
    pub(crate) fn with_newer(mut self, newer: Bytes) -> Self {
        self.newer = Some(newer);
        self
    }

    /// Whether the account has this in a form that only a newer version of the app can read.
    pub(crate) fn is_newer(&self) -> bool {
        self.newer.is_some()
    }

    /// The bytes that sync compares and sends: those of a newer version go before what is shown here.
    pub(crate) fn on_account(&self) -> Result<Bytes, OtpError> {
        match &self.newer {
            Some(newer) => Ok(newer.clone()),
            None => self.record(),
        }
    }

    /// The exact bytes of `body`, in the vault file and, unless `is_newer`, on the account.
    pub fn record(&self) -> Result<Bytes, OtpError> {
        match &self.record {
            Some(record) => Ok(record.clone()),
            None => self.body.to_record(),
        }
    }

    /// Counts a change of the content. For an edit of a person `edited` does this. What a newer version wrote stays as it
    /// is.
    pub(crate) fn count_edit(&mut self) {
        self.edits = self.edits.saturating_add(1);
        self.record = None;
    }
}

#[derive(Serialize)]
struct ToFile<'a> {
    id: &'a str,
    record: Bytes,
    #[serde(skip_serializing_if = "Option::is_none")]
    newer: Option<&'a Bytes>,
    edits: u64,
    unmet: bool,
    only_here: bool,
    sync: &'a Bytes,
}

#[derive(Deserialize)]
struct FromFile {
    id: String,
    record: Bytes,
    #[serde(default)]
    newer: Option<Bytes>,
    #[serde(default)]
    edits: u64,
    #[serde(default)]
    unmet: bool,
    #[serde(default)]
    only_here: bool,
    #[serde(default)]
    sync: Bytes,
}

impl<T: RecordBody> Serialize for Stored<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ToFile {
            id: &self.id,
            record: self.record().map_err(<S::Error as ser::Error>::custom)?,
            newer: self.newer.as_ref(),
            edits: self.edits,
            unmet: self.unmet,
            only_here: self.only_here,
            sync: &self.sync,
        }
        .serialize(serializer)
    }
}

impl<'de, T: RecordBody> Deserialize<'de> for Stored<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = FromFile::deserialize(deserializer)?;
        let read = |record: &Bytes| T::of(Record::read(record));
        let known = read(&stored.record);
        let (body, record, newer, edits) = match stored.newer {
            None => (known, Some(stored.record), None, stored.edits),
            Some(newer) => match read(&newer) {
                // The app was updated since. A counter that was used here meanwhile is used.
                Some(mut body) => {
                    let is_raised = known.is_some_and(|known| body.raise_counter(&known));
                    let record = (!is_raised).then_some(newer);
                    (Some(body), record, None, stored.edits.saturating_add(1))
                }
                None => (known, Some(stored.record), Some(newer), stored.edits),
            },
        };
        let body = body.ok_or_else(|| <D::Error as de::Error>::custom("a record this version cannot read"))?;
        Ok(Self {
            id: stored.id,
            body,
            record,
            newer,
            edits,
            unmet: stored.unmet,
            only_here: stored.only_here,
            sync: stored.sync,
        })
    }
}

impl Stored<ItemBody> {
    /// A copy in the Trash of a code that the account says is deleted. The id is a new one, for when it is restored: a
    /// deleted id is not used again.
    pub(crate) fn kept_here(id: String, mut body: ItemBody, gone_at_ms: i64, edits: u64) -> Self {
        body.trashed_at_ms = Some(gone_at_ms);
        Self {
            edits,
            unmet: false,
            only_here: true,
            ..Self::new(id, body)
        }
    }

    /// Call once with every edit made by a person or an import.
    pub fn edited(&mut self, now_ms: i64) {
        self.count_edit();
        self.body.changed_at_ms = self.body.changed_at_ms.max(now_ms);
    }

    /// Changes one text and its time; false when it is the same. `edited` is still the caller's.
    pub fn set_text(&mut self, field: OtpTextField, text: &str, now_ms: i64) -> bool {
        let text = match field {
            OtpTextField::Service | OtpTextField::Account => clean_line(text),
            OtpTextField::Note => clean_note(text),
        };
        if self.body.text(field) == text {
            return false;
        }
        let times = &mut self.body.text_times;
        let (place, time) = match field {
            OtpTextField::Service => (&mut self.body.service, &mut times.service),
            OtpTextField::Account => (&mut self.body.account, &mut times.account),
            OtpTextField::Note => (&mut self.body.note, &mut times.note),
        };
        *place = text;
        // Always later than before, also with a clock that was set back, and never 0: that says it was never changed.
        *time = now_ms.max(time.saturating_add(1));
        true
    }

    pub fn in_trash(&self) -> bool {
        self.body.trashed_at_ms.is_some()
    }

    /// As the apps see it. `group_exists` answers whether the group is still there.
    pub fn view(&self, now_ms: i64, group_exists: impl Fn(&str) -> bool) -> OtpItem {
        let body = &self.body;
        let tile = body.tile();
        OtpItem {
            id: self.id.clone(),
            service: body.service.clone(),
            account: body.account.clone(),
            note: body.note.clone(),
            letter: tile
                .letter
                .clone()
                .unwrap_or_else(|| letter(&body.service, &body.account)),
            tone: tile.tone.unwrap_or_else(|| tone(&body.service, &body.account)),
            tile,
            favorite: body.favorite,
            group_id: body.group_id.clone().filter(|id| group_exists(id)),
            options: body.options,
            sites: body.sites.clone(),
            created_at_ms: body.created_at_ms,
            trashed_at_ms: body.trashed_at_ms,
            trash_days_left: body.trashed_at_ms.map(|at| trash_days_left(at, now_ms)),
            earlier: body.earlier.clone(),
            is_beebeeb_account: body.is_beebeeb_account(),
        }
    }
}

impl Stored<GroupBody> {
    /// Call once with every edit made by a person or an import.
    pub fn edited(&mut self, now_ms: i64) {
        self.count_edit();
        self.body.changed_at_ms = self.body.changed_at_ms.max(now_ms);
    }
}

/// A record that this version cannot read, from a newer one: never shown, never changed, never deleted here. One that
/// was on the list in a form we could read stays there, see `Stored::is_newer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredOther {
    pub id: String,
    pub record: Bytes,
    #[serde(default)]
    pub sync: Bytes,
    /// Deleted on the account since then: only this phone keeps it, for as long as something stays in the Trash.
    #[serde(default)]
    pub gone_at_ms: Option<i64>,
}

/// A record that is gone here and that the account still has, or may have.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Deletion {
    pub id: String,
    pub sync: Bytes,
    /// The record it went into, when two were the same code or the same group.
    #[serde(default)]
    pub into: Option<String>,
    /// Its bytes as long as `into` is not on the account: until then it stays there too.
    #[serde(default)]
    pub record: Option<Bytes>,
}

/// What this phone knows about sync.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SyncData {
    #[serde(default)]
    pub on: bool,
    #[serde(default)]
    pub user_id: Option<String>,
    /// What `beebeeb-records` knows of this account; none before the first run.
    #[serde(default)]
    pub state: Option<Bytes>,
    #[serde(default)]
    pub last_synced_ms: Option<i64>,
    #[serde(default)]
    pub outcome: Option<OtpSyncOutcome>,
    #[serde(default)]
    pub deletions: Vec<Deletion>,
    #[serde(default)]
    pub others: Vec<StoredOther>,
    /// Where records went that became one with another, once the account deleted them: the id that went and the one that
    /// stays. A phone that had an unsent change can bring such a record back.
    #[serde(default)]
    pub went: BTreeMap<String, String>,
    /// This phone asked to take its codes off the account, and nobody knows yet whether that happened.
    #[serde(default)]
    pub leaving: bool,
    /// The store of the account that this phone last read to the end.
    #[serde(default)]
    pub store: Option<String>,
}

/// What the backup files made on this phone hold: `edits` of each code at that moment, by id.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BackupData {
    #[serde(default)]
    pub last_saved_ms: Option<i64>,
    #[serde(default)]
    pub holds: BTreeMap<String, u64>,
    /// Of a file that is made but not reported as saved yet.
    #[serde(default)]
    pub pending: Option<BTreeMap<String, u64>>,
}

/// Everything in the vault file.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct VaultData {
    /// One up with every write; `OtpSnapshot::version`.
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub items: Vec<StoredItem>,
    #[serde(default)]
    pub groups: Vec<StoredGroup>,
    #[serde(default)]
    pub sync: SyncData,
    #[serde(default)]
    pub backup: BackupData,
    /// What was read from Beebeeb Pass; nothing but `pass.rs` and the showing of codes looks at it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<PassData>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl VaultData {
    /// Puts records of a newer version among the rest, now that this version can read them. For right after reading the
    /// file.
    pub(crate) fn read_others(&mut self) {
        for other in std::mem::take(&mut self.sync.others) {
            match (Record::read(&other.record), other.gone_at_ms) {
                (Record::Item(body), None) => {
                    self.items
                        .push(Stored::from_account(other.id, body, other.record, other.sync));
                }
                (Record::Item(body), Some(gone_at_ms)) => {
                    self.items.push(StoredItem::kept_here(other.id, body, gone_at_ms, 1));
                }
                (Record::Group(body), None) => {
                    self.groups
                        .push(Stored::from_account(other.id, body, other.record, other.sync));
                }
                (Record::Group(_), Some(_)) => {}
                (Record::Other, _) => self.sync.others.push(other),
            }
        }
    }

    pub fn item(&self, id: &str) -> Result<&StoredItem, OtpError> {
        self.items.iter().find(|item| item.id == id).ok_or(OtpError::NotFound)
    }

    pub fn item_mut(&mut self, id: &str) -> Result<&mut StoredItem, OtpError> {
        self.items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or(OtpError::NotFound)
    }

    pub fn group(&self, id: &str) -> Result<&StoredGroup, OtpError> {
        self.groups
            .iter()
            .find(|group| group.id == id)
            .ok_or(OtpError::NotFound)
    }

    pub fn group_mut(&mut self, id: &str) -> Result<&mut StoredGroup, OtpError> {
        self.groups
            .iter_mut()
            .find(|group| group.id == id)
            .ok_or(OtpError::NotFound)
    }

    /// Group names are compared without looking at capitals.
    pub fn group_named(&self, name: &str) -> Option<&StoredGroup> {
        let name = clean_line(name).to_lowercase();
        self.groups.iter().find(|group| group.body.name.to_lowercase() == name)
    }

    /// What takes a place on an account: codes, groups and records of a newer version together, without the copies that
    /// only this phone keeps.
    pub fn record_count(&self) -> usize {
        let items = self.items.iter().filter(|item| !item.only_here).count();
        let others = self.sync.others.iter().filter(|other| other.gone_at_ms.is_none());
        items + self.groups.len() + others.count()
    }

    /// The codes outside the Trash: favourites first, both parts in the person's order.
    pub fn listed(&self) -> Vec<&StoredItem> {
        let mut items: Vec<_> = self.items.iter().filter(|item| !item.in_trash()).collect();
        items.sort_by(|a, b| {
            b.body
                .favorite
                .cmp(&a.body.favorite)
                .then_with(|| by_position(&a.body.position, &a.id, &b.body.position, &b.id))
        });
        items
    }

    /// The Trash, last thrown away first.
    pub fn trashed(&self) -> Vec<&StoredItem> {
        let mut items: Vec<_> = self.items.iter().filter(|item| item.in_trash()).collect();
        items.sort_by(|a, b| {
            b.body
                .trashed_at_ms
                .cmp(&a.body.trashed_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn listed_groups(&self) -> Vec<&StoredGroup> {
        let mut groups: Vec<_> = self.groups.iter().collect();
        groups.sort_by(|a, b| by_position(&a.body.position, &a.id, &b.body.position, &b.id));
        groups
    }

    /// The place after the last code of a part of the list (favourites or the rest), the Trash included.
    /// `None` when the last position is not one of ours: give the part new ones with `keys` first.
    pub fn end_position(&self, favorite: bool) -> Option<String> {
        let last = self
            .items
            .iter()
            .filter(|item| item.body.favorite == favorite)
            .map(|item| &item.body.position)
            .max();
        key_between(last.map(String::as_str), None)
    }

    /// The place after the last group; `None` as in `end_position`.
    pub fn end_group_position(&self) -> Option<String> {
        key_between(self.groups.iter().map(|group| group.body.position.as_str()).max(), None)
    }

    pub fn snapshot(&self, now_ms: i64) -> OtpSnapshot {
        let listed = self.listed();
        let mut counts: BTreeMap<&str, u32> = self.groups.iter().map(|group| (group.id.as_str(), 0)).collect();
        for item in &listed {
            if let Some(count) = item.body.group_id.as_deref().and_then(|id| counts.get_mut(id)) {
                *count = count.saturating_add(1);
            }
        }
        let view = |item: &StoredItem| item.view(now_ms, |id| counts.contains_key(id));
        OtpSnapshot {
            version: self.version,
            items: listed.into_iter().map(view).collect(),
            groups: self
                .listed_groups()
                .into_iter()
                .map(|group| OtpGroup {
                    id: group.id.clone(),
                    name: group.body.name.clone(),
                    count: counts.get(group.id.as_str()).copied().unwrap_or(0),
                })
                .collect(),
            trash: self.trashed().into_iter().map(view).collect(),
            from_pass: self
                .pass
                .iter()
                .flat_map(|pass| pass.listed())
                .map(|code| code.view())
                .collect(),
            pass_user_id: self.pass.as_ref().map(|pass| pass.user_id.clone()),
        }
    }
}

/// Two phones can give out the same position; the id then decides, the same on both.
fn by_position(a: &str, a_id: &str, b: &str, b_id: &str) -> Ordering {
    a.cmp(b).then_with(|| a_id.cmp(b_id))
}

// ---- The content of a record on the account ----

/// The product's own bytes of a record (`b` in the envelope), read: JSON with the kind of the record in `t`.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Item(ItemBody),
    Group(GroupBody),
    /// Of a newer version of the app: a kind we do not know, or one of ours in a form we cannot read.
    Other,
}

const RECORD_ITEM: &str = "code";
const RECORD_GROUP: &str = "group";

#[derive(Serialize)]
struct Tagged<'a, T> {
    t: &'a str,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Deserialize)]
struct Tag {
    t: String,
}

/// The content of a kind of record that this version reads and writes.
pub trait RecordBody: Clone + PartialEq + Serialize {
    const KIND: &'static str;

    fn of(record: Record) -> Option<Self>;

    /// The same bytes for the same content, always: the fields stand in the order of the type and those we do not know
    /// after them, by name.
    fn to_record(&self) -> Result<Bytes, OtpError> {
        to_json(&Tagged {
            t: Self::KIND,
            body: self,
        })
        .map(Bytes)
    }

    /// Takes over the counter of an earlier form of this record when that one is further; true when it did.
    fn raise_counter(&mut self, _earlier: &Self) -> bool {
        false
    }
}

impl RecordBody for ItemBody {
    const KIND: &'static str = RECORD_ITEM;

    fn of(record: Record) -> Option<Self> {
        match record {
            Record::Item(body) => Some(body),
            Record::Group(_) | Record::Other => None,
        }
    }

    fn raise_counter(&mut self, earlier: &Self) -> bool {
        if let (OtpKind::Hotp { counter }, OtpKind::Hotp { counter: used }) =
            (&mut self.options.kind, earlier.options.kind)
            && *counter < used
            && self.secret == earlier.secret
        {
            *counter = used;
            return true;
        }
        false
    }
}

impl RecordBody for GroupBody {
    const KIND: &'static str = RECORD_GROUP;

    fn of(record: Record) -> Option<Self> {
        match record {
            Record::Group(body) => Some(body),
            Record::Item(_) | Record::Other => None,
        }
    }
}

impl Record {
    pub fn read(bytes: &[u8]) -> Self {
        let Ok(tag) = serde_json::from_slice::<Tag>(bytes) else {
            return Self::Other;
        };
        match tag.t.as_str() {
            RECORD_ITEM => serde_json::from_slice::<ItemBody>(bytes).map_or(Self::Other, |mut body| {
                body.extra.0.remove("t");
                Self::Item(body)
            }),
            RECORD_GROUP => serde_json::from_slice::<GroupBody>(bytes).map_or(Self::Other, |mut body| {
                body.extra.0.remove("t");
                Self::Group(body)
            }),
            _ => Self::Other,
        }
    }
}

/// JSON in memory that is wiped. It is measured first: a buffer that grows leaves copies of the keys behind.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    struct Count(usize);

    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let failed = |_| OtpError::internal("json");
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(failed)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *out, value).map_err(failed)?;
    Ok(out)
}

// ---- Names and texts ----

/// A random id for a code or a group.
pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// One line without spaces around it and without characters that are not seen or turn the text around.
pub fn clean_line(text: &str) -> String {
    clean(text, MAX_NAME_CHARS, false)
}

/// As `clean_line`, with room for two names and the colon between them, as in the label of a link.
pub(crate) fn clean_label(text: &str) -> String {
    clean(text, 2 * MAX_NAME_CHARS + 1, false)
}

/// As `clean_line`, with line breaks.
pub fn clean_note(text: &str) -> String {
    clean(text, MAX_NOTE_CHARS, true)
}

fn clean(text: &str, max_chars: usize, lines: bool) -> String {
    let kept = text.trim().chars().filter_map(|c| match c {
        '\n' | '\t' if lines => Some(c),
        '\n' | '\t' | '\u{2028}' | '\u{2029}' => Some(' '),
        '\u{feff}' | '\u{200b}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
        c if c.is_control() => None,
        c => Some(c),
    });
    let cut: String = kept.take(max_chars).collect();
    cut.trim().to_owned()
}

/// The letter somebody chose, cleaned as a name is and without any space; `None` when nothing is left. The app hands over
/// one character as a person sees it: what is longer than that can be is refused here.
fn tile_letter(text: &str) -> Result<Option<String>, OtpError> {
    if text.len() > MAX_LETTER_BYTES || text.chars().any(char::is_control) {
        return Err(OtpError::internal("letter of a tile"));
    }
    let letter: String = clean_line(text).chars().filter(|c| !c.is_whitespace()).collect();
    Ok((!letter.is_empty()).then_some(letter))
}

/// The letter of a name: the first letter or digit of the service, else of the account. Never empty.
pub fn letter(service: &str, account: &str) -> String {
    service
        .chars()
        .chain(account.chars())
        .find(|c| c.is_alphanumeric())
        .and_then(|c| c.to_uppercase().next())
        .unwrap_or('#')
        .to_string()
}

/// The colour of a name, 1 to 8: from the name alone, so that it is the same on every phone.
pub fn tone(service: &str, account: &str) -> u8 {
    let name = if service.trim().is_empty() { account } else { service };
    // FNV-1a, 32 bits.
    let hash = name.trim().to_lowercase().bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    u8::try_from(hash % 8).unwrap_or(0) + 1
}

/// Whether a service or an issuer is Beebeeb itself: also "beebeeb.io" and "Beebeeb Drive", not "Beebeebs".
pub fn is_beebeeb(name: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    name.strip_prefix("beebeeb")
        .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
}

/// Whole days left in the Trash, rounded up; 0 when the time is over.
pub fn trash_days_left(trashed_at_ms: i64, now_ms: i64) -> u32 {
    let end = trashed_at_ms.saturating_add(i64::from(TRASH_DAYS) * DAY_MS);
    let left = end.saturating_sub(now_ms).max(0);
    let days = left / DAY_MS + i64::from(left % DAY_MS > 0);
    // A clock that was set back must not show more than the whole time.
    u32::try_from(days).unwrap_or(TRASH_DAYS).min(TRASH_DAYS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OtpNewCode;
    use crate::merge::merge_records;

    fn body() -> ItemBody {
        let details = OtpDetails {
            service: "GitHub".to_owned(),
            ..OtpDetails::default()
        };
        let secret = OtpNewCode::from_key("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", OtpOptions::default())
            .unwrap()
            .secret()
            .clone();
        ItemBody::new(&details, "", OtpOptions::default(), secret, "a0".to_owned(), 1_000)
    }

    fn tile(letter: Option<&str>, tone: Option<u8>) -> OtpTile {
        OtpTile {
            letter: letter.map(str::to_owned),
            tone,
        }
    }

    /// The same code with another tile, changed at that time.
    fn with_tile(body: &ItemBody, tile: &OtpTile, at_ms: i64) -> ItemBody {
        let mut body = body.clone();
        assert!(body.set_tile(tile));
        body.changed_at_ms = at_ms;
        body
    }

    /// What two phones make of it, and that both make the same.
    fn joined(base: &ItemBody, a: &ItemBody, b: &ItemBody) -> ItemBody {
        let [base, a, b] = [base, a, b].map(|body| body.to_record().unwrap());
        let joined = merge_records(uuid::Uuid::nil(), Some(&*base), &a, &b).unwrap();
        assert_eq!(merge_records(uuid::Uuid::nil(), Some(&*base), &b, &a).unwrap(), joined);
        ItemBody::of(Record::read(&joined)).unwrap()
    }

    #[test]
    fn a_record_without_a_tile_keeps_its_bytes() {
        let mut body = body();
        body.extra.0.insert("later".to_owned(), Value::from("kept"));
        let record = body.to_record().unwrap();
        let mut read = ItemBody::of(Record::read(&record)).unwrap();
        assert_eq!(read.tile(), OtpTile::default());
        assert!(!read.set_tile(&OtpTile::default()));
        assert_eq!(*read.to_record().unwrap(), *record);
        // Chosen and taken back leaves nothing behind.
        assert!(read.set_tile(&tile(Some("G"), Some(3))));
        assert_ne!(*read.to_record().unwrap(), *record);
        assert!(read.set_tile(&OtpTile::default()));
        assert_eq!(*read.to_record().unwrap(), *record);
    }

    #[test]
    fn a_tile_goes_through_a_merge() {
        let base = body();
        let chosen = with_tile(&base, &tile(Some("G"), Some(3)), 2_000);
        // The other phone changed something else.
        let mut other = base.clone();
        other.favorite = true;
        other.changed_at_ms = 3_000;
        let both = joined(&base, &chosen, &other);
        assert!(both.favorite);
        assert_eq!(both.tile(), chosen.tile());

        // Both chose a letter and a colour: the later choice stands.
        let later = with_tile(&base, &tile(Some("W"), Some(5)), 3_000);
        assert_eq!(joined(&base, &chosen, &later).tile(), later.tile());

        // From one tile, one phone changed the letter and the other the colour: both changes stand.
        let letter = with_tile(&chosen, &tile(Some("W"), Some(3)), 3_000);
        let tone = with_tile(&chosen, &tile(Some("G"), Some(5)), 4_000);
        assert_eq!(joined(&chosen, &letter, &tone).tile(), tile(Some("W"), Some(5)));

        // Taken away on one phone, untouched on the other.
        let gone = with_tile(&chosen, &OtpTile::default(), 3_000);
        assert_eq!(joined(&chosen, &gone, &chosen), gone);
    }

    #[test]
    fn nonsense_in_the_field_counts_as_not_chosen() {
        let long = "G".repeat(MAX_LETTER_BYTES + 1);
        for nonsense in [
            Value::Null,
            Value::from("G"),
            serde_json::json!([1, 2]),
            serde_json::json!({}),
            serde_json::json!({ "letter": 7, "tone": "3" }),
            serde_json::json!({ "letter": " ", "tone": 0 }),
            serde_json::json!({ "letter": "\u{7}", "tone": 9 }),
            serde_json::json!({ "letter": long, "tone": 259 }),
            serde_json::json!({ "letter": null, "tone": -1 }),
        ] {
            let mut body = body();
            body.extra.0.insert(TILE.to_owned(), nonsense);
            let item = StoredItem::new("id".to_owned(), body).view(0, |_| false);
            assert_eq!(item.tile, OtpTile::default());
            assert_eq!(item.letter, "G");
            assert_eq!(item.tone, tone("GitHub", ""));
        }
        // One half of it is good.
        let mut body = body();
        body.extra
            .0
            .insert(TILE.to_owned(), serde_json::json!({ "letter": "W", "tone": 9 }));
        assert_eq!(body.tile(), tile(Some("W"), None));
    }
}
