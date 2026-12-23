//! The one error type of this crate. No variant ever holds a key, a code or a password.

/// What can go wrong. `detail` is for a log, not for a person, and never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
    /// The file is there and whole, but this key does not open it (a restored phone).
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
    /// This phone does not know yet what is on the account now: do a run, then ask again.
    #[error("the account has to be read first")]
    SyncFirst,
    #[error("internal error: {detail}")]
    Internal { detail: String },
}

impl OtpError {
    pub(crate) fn internal(detail: impl Into<String>) -> Self {
        Self::Internal { detail: detail.into() }
    }
}

/// Only the kind of the failure: the full text of an I/O error can hold a path.
impl From<std::io::Error> for OtpError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage {
            detail: format!("{:?}", error.kind()),
        }
    }
}
