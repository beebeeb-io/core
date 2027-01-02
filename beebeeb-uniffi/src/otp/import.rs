//! Codes that are not in the vault yet: typed in, scanned, or read from the file of another app.

use std::sync::Arc;

use beebeeb_otp as otp;
use beebeeb_otp::scan;

use super::types::{OtpCode, OtpDetails, OtpError, OtpOptions, list};
use super::vault::OtpVault;
use crate::{SecretBytes, SecretString};

// ── A new code ───────────────────────────────────────────────────────────────

/// A code before it is saved. It can always make codes: key and options are checked when it is made.
#[derive(uniffi::Object)]
pub struct OtpNewCode {
    pub(super) inner: otp::OtpNewCode,
}

impl From<otp::OtpNewCode> for OtpNewCode {
    fn from(inner: otp::OtpNewCode) -> Self {
        Self { inner }
    }
}

#[uniffi::export]
impl OtpNewCode {
    /// A typed setup key; spaces and dashes are fine. A whole `otpauth://` link too: its own options then count.
    #[uniffi::constructor]
    pub fn from_key(key: SecretString, options: OtpOptions) -> Result<Arc<Self>, OtpError> {
        let code = otp::OtpNewCode::from_key(&key.into_zeroizing(), options.into())?;
        Ok(Arc::new(code.into()))
    }

    /// `otpauth://totp` or `otpauth://hotp`.
    #[uniffi::constructor]
    pub fn from_link(link: SecretString) -> Result<Arc<Self>, OtpError> {
        let code = otp::OtpNewCode::from_link(&link.into_zeroizing())?;
        Ok(Arc::new(code.into()))
    }

    /// What the link said.
    pub fn details(&self) -> OtpDetails {
        self.inner.details().into()
    }

    pub fn options(&self) -> OtpOptions {
        self.inner.options().into()
    }

    /// The live code, with an empty id. Of a counter code nothing moves: never show that one.
    pub fn preview(&self, now_ms: i64) -> OtpCode {
        self.inner.preview(now_ms).into()
    }
}

// ── Scanning ─────────────────────────────────────────────────────────────────

/// Lives as long as the camera screen: it remembers the parts of a long export.
#[derive(uniffi::Object)]
pub struct OtpScan {
    inner: scan::OtpScan,
}

#[uniffi::export]
impl OtpScan {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: scan::OtpScan::new(),
        })
    }

    /// Every text the camera or the picture reader finds.
    pub fn feed(&self, text: SecretString) -> OtpScanResult {
        self.inner.feed(&text.into_zeroizing()).into()
    }
}

#[derive(uniffi::Enum)]
pub enum OtpScanResult {
    Code {
        code: Arc<OtpNewCode>,
    },
    /// A part of a long export of Google Authenticator that was not here yet.
    Part {
        have: u32,
        total: u32,
    },
    /// This part again; keep scanning.
    Seen,
    /// All parts are in, also with one part.
    Import {
        import: Arc<OtpImport>,
    },
    NotACode {
        reason: OtpNotACode,
    },
}

impl From<scan::OtpScanResult> for OtpScanResult {
    fn from(result: scan::OtpScanResult) -> Self {
        match result {
            scan::OtpScanResult::Code { code } => Self::Code {
                code: Arc::new(code.into()),
            },
            scan::OtpScanResult::Part { have, total } => Self::Part { have, total },
            scan::OtpScanResult::Seen => Self::Seen,
            scan::OtpScanResult::Import { import } => Self::Import {
                import: Arc::new(import.into()),
            },
            scan::OtpScanResult::NotACode { reason } => Self::NotACode { reason: reason.into() },
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpNotACode {
    OtherQrCode,
    UnsupportedKind,
    BadKey,
    NewerExport,
}

impl From<scan::OtpNotACode> for OtpNotACode {
    fn from(reason: scan::OtpNotACode) -> Self {
        match reason {
            scan::OtpNotACode::OtherQrCode => Self::OtherQrCode,
            scan::OtpNotACode::UnsupportedKind => Self::UnsupportedKind,
            scan::OtpNotACode::BadKey => Self::BadKey,
            scan::OtpNotACode::NewerExport => Self::NewerExport,
        }
    }
}

// ── The files of other apps ──────────────────────────────────────────────────

/// The apps in the order of the import screen.
#[uniffi::export]
pub fn otp_import_sources() -> Vec<OtpSource> {
    list(otp::sources())
}

/// Reads an export of another app or a backup file of our own. `NeedsPassword`: ask for it and call again.
#[uniffi::export]
pub fn otp_read_file(
    file_name: String,
    bytes: SecretBytes,
    password: Option<SecretString>,
) -> Result<Arc<OtpImport>, OtpError> {
    let bytes = bytes.into_zeroizing();
    let password = password.map(SecretString::into_zeroizing);
    let import = otp::read_file(&file_name, &bytes, password.as_deref().map(String::as_str))?;
    Ok(Arc::new(import.into()))
}

#[derive(uniffi::Enum)]
pub enum OtpSource {
    GoogleAuthenticator,
    Aegis,
    TwoFas,
    EnteAuth,
    Raivo,
    PlainLinks,
    BeebeebBackup,
    ProtonAuthenticator,
    Bitwarden,
    Stratum,
    AndOtp,
    FreeOtp,
    ApplePasswords,
    OnePassword,
    KeePassXc,
    LastPass,
}

impl From<otp::OtpSource> for OtpSource {
    fn from(source: otp::OtpSource) -> Self {
        match source {
            otp::OtpSource::GoogleAuthenticator => Self::GoogleAuthenticator,
            otp::OtpSource::Aegis => Self::Aegis,
            otp::OtpSource::TwoFas => Self::TwoFas,
            otp::OtpSource::EnteAuth => Self::EnteAuth,
            otp::OtpSource::Raivo => Self::Raivo,
            otp::OtpSource::PlainLinks => Self::PlainLinks,
            otp::OtpSource::BeebeebBackup => Self::BeebeebBackup,
            otp::OtpSource::ProtonAuthenticator => Self::ProtonAuthenticator,
            otp::OtpSource::Bitwarden => Self::Bitwarden,
            otp::OtpSource::Stratum => Self::Stratum,
            otp::OtpSource::AndOtp => Self::AndOtp,
            otp::OtpSource::FreeOtp => Self::FreeOtp,
            otp::OtpSource::ApplePasswords => Self::ApplePasswords,
            otp::OtpSource::OnePassword => Self::OnePassword,
            otp::OtpSource::KeePassXc => Self::KeePassXc,
            otp::OtpSource::LastPass => Self::LastPass,
        }
    }
}

/// An export that was read, for `OtpVault.import`.
#[derive(uniffi::Object)]
pub struct OtpImport {
    pub(super) inner: otp::OtpImport,
}

impl From<otp::OtpImport> for OtpImport {
    fn from(inner: otp::OtpImport) -> Self {
        Self { inner }
    }
}

#[uniffi::export]
impl OtpImport {
    pub fn source(&self) -> OtpSource {
        self.inner.source().into()
    }

    /// The overview before importing, in the order of the export.
    pub fn rows(&self, vault: Arc<OtpVault>) -> Vec<OtpImportRow> {
        list(self.inner.rows(&vault.inner))
    }

    pub fn skipped(&self) -> Vec<OtpSkipped> {
        list(self.inner.skipped())
    }
}

#[derive(uniffi::Record)]
pub struct OtpImportRow {
    /// For the picks of `OtpVault.import`.
    pub index: u32,
    pub service: String,
    pub account: String,
    pub letter: String,
    pub tone: u8,
    pub group: Option<String>,
    pub state: OtpImportState,
}

impl From<otp::OtpImportRow> for OtpImportRow {
    fn from(row: otp::OtpImportRow) -> Self {
        Self {
            index: row.index,
            service: row.service,
            account: row.account,
            letter: row.letter,
            tone: row.tone,
            group: row.group,
            state: row.state.into(),
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpImportState {
    New,
    AlreadyHere,
    InTrash,
}

impl From<otp::OtpImportState> for OtpImportState {
    fn from(state: otp::OtpImportState) -> Self {
        match state {
            otp::OtpImportState::New => Self::New,
            otp::OtpImportState::AlreadyHere => Self::AlreadyHere,
            otp::OtpImportState::InTrash => Self::InTrash,
        }
    }
}

/// A code of the other app that was left out.
#[derive(uniffi::Record)]
pub struct OtpSkipped {
    pub name: String,
    pub reason: OtpSkipReason,
}

impl From<otp::OtpSkipped> for OtpSkipped {
    fn from(skipped: otp::OtpSkipped) -> Self {
        Self {
            name: skipped.name,
            reason: skipped.reason.into(),
        }
    }
}

#[derive(uniffi::Enum)]
pub enum OtpSkipReason {
    SteamCode,
    UnknownKind,
    UnknownAlgorithm,
    DigitsNotSupported,
    NoKey,
    BadKey,
    DeletedThere,
}

impl From<otp::OtpSkipReason> for OtpSkipReason {
    fn from(reason: otp::OtpSkipReason) -> Self {
        match reason {
            otp::OtpSkipReason::SteamCode => Self::SteamCode,
            otp::OtpSkipReason::UnknownKind => Self::UnknownKind,
            otp::OtpSkipReason::UnknownAlgorithm => Self::UnknownAlgorithm,
            otp::OtpSkipReason::DigitsNotSupported => Self::DigitsNotSupported,
            otp::OtpSkipReason::NoKey => Self::NoKey,
            otp::OtpSkipReason::BadKey => Self::BadKey,
            otp::OtpSkipReason::DeletedThere => Self::DeletedThere,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpImportReport {
    pub added: u32,
    pub restored: u32,
    pub already_here: u32,
}

impl From<otp::OtpImportReport> for OtpImportReport {
    fn from(report: otp::OtpImportReport) -> Self {
        Self {
            added: report.added,
            restored: report.restored,
            already_here: report.already_here,
        }
    }
}
