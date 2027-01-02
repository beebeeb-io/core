//! What a code, a group and the list look like to the apps, and the one error of these functions.

use beebeeb_otp as otp;

use crate::SecretString;

/// `detail` is for a log, not for a person, and never holds a secret.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OtpError {
    #[error("not a setup key")]
    BadKey,
    #[error("not a two-factor link")]
    BadLink,
    #[error("this kind of code is not supported")]
    UnsupportedKind,
    #[error("these options are not supported")]
    UnsupportedOptions,
    #[error("the name is missing")]
    NameMissing,
    #[error("this code is already here")]
    AlreadyHere { id: String },
    #[error("a group with this name exists")]
    GroupExists,
    #[error("not found")]
    NotFound,
    /// The file is there and the key does not open it (a restored phone). Offer the backup file or signing in; never
    /// erase by itself.
    #[error("the vault key does not open this vault")]
    WrongVaultKey,
    #[error("the file is damaged")]
    Damaged,
    #[error("the file was written by a newer version")]
    NewerVersion,
    #[error("storage failed: {detail}")]
    Storage { detail: String },
    #[error("a password is needed")]
    NeedsPassword,
    #[error("the password does not open this file")]
    WrongPassword,
    #[error("the password is too weak")]
    WeakPassword,
    #[error("the file is not recognized")]
    NotRecognized,
    #[error("the file is too large")]
    TooLarge,
    #[error("the file holds no codes")]
    NothingFound,
    #[error("too many codes")]
    TooMany,
    #[error("a sync is already running")]
    SyncBusy,
    #[error("sync is off")]
    SyncOff,
    /// Do a run first, then ask again.
    #[error("this phone has to sync first")]
    SyncFirst,
    #[error("internal error: {detail}")]
    Internal { detail: String },
}

impl From<otp::OtpError> for OtpError {
    fn from(error: otp::OtpError) -> Self {
        match error {
            otp::OtpError::BadKey => Self::BadKey,
            otp::OtpError::BadLink => Self::BadLink,
            otp::OtpError::UnsupportedKind => Self::UnsupportedKind,
            otp::OtpError::UnsupportedOptions => Self::UnsupportedOptions,
            otp::OtpError::NameMissing => Self::NameMissing,
            otp::OtpError::AlreadyHere { id } => Self::AlreadyHere { id },
            otp::OtpError::GroupExists => Self::GroupExists,
            otp::OtpError::NotFound => Self::NotFound,
            otp::OtpError::WrongVaultKey => Self::WrongVaultKey,
            otp::OtpError::Damaged => Self::Damaged,
            otp::OtpError::NewerVersion => Self::NewerVersion,
            otp::OtpError::Storage { detail } => Self::Storage { detail },
            otp::OtpError::NeedsPassword => Self::NeedsPassword,
            otp::OtpError::WrongPassword => Self::WrongPassword,
            otp::OtpError::WeakPassword => Self::WeakPassword,
            otp::OtpError::NotRecognized => Self::NotRecognized,
            otp::OtpError::TooLarge => Self::TooLarge,
            otp::OtpError::NothingFound => Self::NothingFound,
            otp::OtpError::TooMany => Self::TooMany,
            otp::OtpError::SyncBusy => Self::SyncBusy,
            otp::OtpError::SyncOff => Self::SyncOff,
            otp::OtpError::SyncFirst => Self::SyncFirst,
            otp::OtpError::Internal { detail } => Self::Internal { detail },
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl From<otp::OtpAlgorithm> for OtpAlgorithm {
    fn from(algorithm: otp::OtpAlgorithm) -> Self {
        match algorithm {
            otp::OtpAlgorithm::Sha1 => Self::Sha1,
            otp::OtpAlgorithm::Sha256 => Self::Sha256,
            otp::OtpAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

impl From<OtpAlgorithm> for otp::OtpAlgorithm {
    fn from(algorithm: OtpAlgorithm) -> Self {
        match algorithm {
            OtpAlgorithm::Sha1 => Self::Sha1,
            OtpAlgorithm::Sha256 => Self::Sha256,
            OtpAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpKind {
    Totp {
        period_secs: u32,
    },
    /// `counter` is the one the next code is made with.
    Hotp {
        counter: u64,
    },
}

impl From<otp::OtpKind> for OtpKind {
    fn from(kind: otp::OtpKind) -> Self {
        match kind {
            otp::OtpKind::Totp { period_secs } => Self::Totp { period_secs },
            otp::OtpKind::Hotp { counter } => Self::Hotp { counter },
        }
    }
}

impl From<OtpKind> for otp::OtpKind {
    fn from(kind: OtpKind) -> Self {
        match kind {
            OtpKind::Totp { period_secs } => Self::Totp { period_secs },
            OtpKind::Hotp { counter } => Self::Hotp { counter },
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpOptions {
    pub kind: OtpKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
}

impl From<otp::OtpOptions> for OtpOptions {
    fn from(options: otp::OtpOptions) -> Self {
        Self {
            kind: options.kind.into(),
            algorithm: options.algorithm.into(),
            digits: options.digits,
        }
    }
}

impl From<OtpOptions> for otp::OtpOptions {
    fn from(options: OtpOptions) -> Self {
        Self {
            kind: options.kind.into(),
            algorithm: options.algorithm.into(),
            digits: options.digits,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpDetails {
    pub service: String,
    pub account: String,
    pub note: String,
    pub group_id: Option<String>,
    pub favorite: bool,
}

impl From<otp::OtpDetails> for OtpDetails {
    fn from(details: otp::OtpDetails) -> Self {
        Self {
            service: details.service,
            account: details.account,
            note: details.note,
            group_id: details.group_id,
            favorite: details.favorite,
        }
    }
}

impl From<OtpDetails> for otp::OtpDetails {
    fn from(details: OtpDetails) -> Self {
        Self {
            service: details.service,
            account: details.account,
            note: details.note,
            group_id: details.group_id,
            favorite: details.favorite,
        }
    }
}

/// What somebody chose for the tile of a code. Nothing chosen: the letter and the colour of the name.
#[derive(uniffi::Record)]
pub struct OtpTile {
    /// One character as a person sees it, a letter or an emoji: cut the text before handing it over. At most 32 bytes.
    pub letter: Option<String>,
    /// 1 to 8; another number counts as not chosen.
    pub tone: Option<u8>,
}

impl From<otp::OtpTile> for OtpTile {
    fn from(tile: otp::OtpTile) -> Self {
        Self {
            letter: tile.letter,
            tone: tile.tone,
        }
    }
}

impl From<OtpTile> for otp::OtpTile {
    fn from(tile: OtpTile) -> Self {
        Self {
            letter: tile.letter,
            tone: tile.tone,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpItem {
    pub id: String,
    pub service: String,
    pub account: String,
    pub note: String,
    /// What stands on the tile: the chosen letter or emoji, else the letter of the name. Never empty.
    pub letter: String,
    /// 1 to 8, the colour of the tile: the chosen one, else that of the name. The same on every phone.
    pub tone: u8,
    /// Only what was chosen, for the screen where it is chosen.
    pub tile: OtpTile,
    pub favorite: bool,
    pub group_id: Option<String>,
    pub options: OtpOptions,
    /// Where AutoFill used it, for the suggestion next time.
    pub sites: Vec<String>,
    pub created_at_ms: i64,
    pub trashed_at_ms: Option<i64>,
    pub trash_days_left: Option<u32>,
    /// Text the other phone changed at the same moment; newest first, at most 5.
    pub earlier: Vec<OtpEarlier>,
    /// This is the code of a Beebeeb account.
    pub is_beebeeb_account: bool,
}

impl From<otp::OtpItem> for OtpItem {
    fn from(item: otp::OtpItem) -> Self {
        Self {
            id: item.id,
            service: item.service,
            account: item.account,
            note: item.note,
            letter: item.letter,
            tone: item.tone,
            tile: item.tile.into(),
            favorite: item.favorite,
            group_id: item.group_id,
            options: item.options.into(),
            sites: item.sites,
            created_at_ms: item.created_at_ms,
            trashed_at_ms: item.trashed_at_ms,
            trash_days_left: item.trash_days_left,
            earlier: list(item.earlier),
            is_beebeeb_account: item.is_beebeeb_account,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpTextField {
    Service,
    Account,
    Note,
}

impl From<otp::OtpTextField> for OtpTextField {
    fn from(field: otp::OtpTextField) -> Self {
        match field {
            otp::OtpTextField::Service => Self::Service,
            otp::OtpTextField::Account => Self::Account,
            otp::OtpTextField::Note => Self::Note,
        }
    }
}

impl From<OtpTextField> for otp::OtpTextField {
    fn from(field: OtpTextField) -> Self {
        match field {
            OtpTextField::Service => Self::Service,
            OtpTextField::Account => Self::Account,
            OtpTextField::Note => Self::Note,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpEarlier {
    pub field: OtpTextField,
    pub text: String,
    pub at_ms: i64,
}

impl From<otp::OtpEarlier> for OtpEarlier {
    fn from(earlier: otp::OtpEarlier) -> Self {
        Self {
            field: earlier.field.into(),
            text: earlier.text,
            at_ms: earlier.at_ms,
        }
    }
}

impl From<OtpEarlier> for otp::OtpEarlier {
    fn from(earlier: OtpEarlier) -> Self {
        Self {
            field: earlier.field.into(),
            text: earlier.text,
            at_ms: earlier.at_ms,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpGroup {
    pub id: String,
    pub name: String,
    /// Codes in it, without the Trash.
    pub count: u32,
}

impl From<otp::OtpGroup> for OtpGroup {
    fn from(group: otp::OtpGroup) -> Self {
        Self {
            id: group.id,
            name: group.name,
            count: group.count,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpSnapshot {
    pub version: u64,
    /// Favourites first, both parts in the person's own order.
    pub items: Vec<OtpItem>,
    pub groups: Vec<OtpGroup>,
    /// Last thrown away first.
    pub trash: Vec<OtpItem>,
    /// Codes the person keeps in Beebeeb Pass, by service and then account: to see and copy, only Pass changes them. Their
    /// ids start with "pass:". Not in `items`, a group, the Trash, sync or a backup file.
    pub from_pass: Vec<OtpItem>,
    /// The account `from_pass` is of; nil until it was read once.
    pub pass_user_id: Option<String>,
}

impl From<otp::OtpSnapshot> for OtpSnapshot {
    fn from(snapshot: otp::OtpSnapshot) -> Self {
        Self {
            version: snapshot.version,
            items: list(snapshot.items),
            groups: list(snapshot.groups),
            trash: list(snapshot.trash),
            from_pass: list(snapshot.from_pass),
            pass_user_id: snapshot.pass_user_id,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpCode {
    pub id: String,
    pub code: SecretString,
    pub next: Option<SecretString>,
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
}

impl From<otp::OtpCode> for OtpCode {
    fn from(code: otp::OtpCode) -> Self {
        Self {
            id: code.id,
            code: code.code.into(),
            next: code.next.map(Into::into),
            valid_from_ms: code.valid_from_ms,
            valid_until_ms: code.valid_until_ms,
        }
    }
}

/// A list of the crate as a list of these types.
pub(super) fn list<T, U: From<T>>(items: Vec<T>) -> Vec<U> {
    items.into_iter().map(Into::into).collect()
}
