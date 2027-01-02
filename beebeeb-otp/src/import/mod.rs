//! Reading the files of other apps. Every format has its own file with `sniff` (is this mine?) and `read`.
//! The format is found by looking at the content, never by the name of the file.

mod aegis;
mod andotp;
mod apply;
mod bitwarden;
mod bitwarden_csv;
mod cbc;
mod csv;
mod ente;
mod freeotp;
pub(crate) mod google;
mod lastpass;
mod password_csv;
mod plain;
mod proton;
mod raivo;
mod stratum;
mod twofas;

use std::collections::HashSet;
use std::fmt;

use zeroize::Zeroizing;

use crate::item::{Bytes, Extra, GroupBody, OtpDetails, OtpEarlier, OtpOptions, TextTimes, clean_line, clean_note};
use crate::{OtpError, backup};

pub(crate) use aegis::phone_can_hold;

/// The largest file that is looked at.
pub const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;

/// The name of a code that has none.
pub(super) const UNNAMED: &str = "Code without a name";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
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

/// The apps in the order of the import screen. The first seven are the rows above the heading "More apps"; the rest
/// stand under it. A file of any of them is recognised at every row.
pub fn sources() -> Vec<Source> {
    vec![
        Source::GoogleAuthenticator,
        Source::Aegis,
        Source::TwoFas,
        Source::EnteAuth,
        Source::ProtonAuthenticator,
        Source::PlainLinks,
        Source::BeebeebBackup,
        Source::Bitwarden,
        Source::ApplePasswords,
        Source::OnePassword,
        Source::KeePassXc,
        Source::LastPass,
        Source::Raivo,
        Source::Stratum,
        Source::AndOtp,
        Source::FreeOtp,
    ]
}

/// Why a code of the other app was left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    SteamCode,
    UnknownKind,
    UnknownAlgorithm,
    DigitsNotSupported,
    NoKey,
    BadKey,
    DeletedThere,
}

/// A code that was left out. `name` is for a person and never holds a part of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub name: String,
    pub reason: SkipReason,
}

impl Skipped {
    pub(crate) fn new(name: &str, reason: SkipReason) -> Self {
        let name = clean_line(name);
        Self {
            name: if name.is_empty() { UNNAMED.to_owned() } else { name },
            reason,
        }
    }
}

/// One code of an export. Build it with `..ParsedCode::default()`; texts are cleaned by `OtpImport::new`.
#[derive(Clone, Default)]
pub struct ParsedCode {
    pub service: String,
    /// The issuer of the link, for a service that the person renamed. Empty when the source says no more than `service`.
    pub issuer: String,
    pub account: String,
    pub note: String,
    /// The name of its group.
    pub group: Option<String>,
    pub favorite: bool,
    pub options: OtpOptions,
    pub secret: Zeroizing<Vec<u8>>,
    /// In the Trash of the other app since then.
    pub trashed_at_ms: Option<i64>,
    /// Only from our own backup file.
    pub ours: Option<OurParts>,
}

/// What only our own backup file knows of a code.
#[derive(Debug, Clone, Default)]
pub struct OurParts {
    pub id: String,
    pub issuer: String,
    pub sites: Vec<String>,
    pub created_at_ms: i64,
    pub changed_at_ms: i64,
    pub text_times: TextTimes,
    pub earlier: Vec<OtpEarlier>,
    /// Fields of a newer version of the app.
    pub extra: Extra,
}

impl fmt::Debug for ParsedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCode")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// What a reader gives back: the codes in the order of the other app.
#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub(crate) codes: Vec<ParsedCode>,
    pub(crate) skipped: Vec<Skipped>,
    /// The names of the groups in the order of the other app; groups that are not in it come after.
    pub(crate) group_order: Vec<String>,
    /// Only from our own backup file: when it was made, when it says so.
    pub(crate) made_at_ms: Option<i64>,
    /// Only from our own backup file: its groups, with their ids.
    pub(crate) our_groups: Vec<(String, GroupBody)>,
    /// Only from our own backup file: records of a newer version that we cannot read, with their ids.
    pub(crate) others: Vec<(String, Bytes)>,
}

/// An export that was read and can be added to the vault. `rows` is in `apply.rs`.
#[derive(Debug, Clone)]
pub struct OtpImport {
    pub(crate) source: Source,
    pub(crate) parsed: Parsed,
}

impl OtpImport {
    /// Cleans the texts, and leaves out what can make no codes. `NothingFound` when there is nothing to show at all.
    pub(crate) fn new(source: Source, parsed: Parsed) -> Result<Self, OtpError> {
        let mut clean = Parsed {
            skipped: parsed.skipped,
            made_at_ms: parsed.made_at_ms,
            our_groups: parsed.our_groups,
            others: parsed.others,
            ..Parsed::default()
        };
        for mut code in parsed.codes {
            code.clean();
            match code.fault() {
                Some(reason) => clean.skipped.push(Skipped::new(code.name(), reason)),
                None => clean.codes.push(code),
            }
        }
        let mut groups: HashSet<String> = HashSet::new();
        for name in parsed.group_order {
            let name = clean_line(&name);
            if !name.is_empty() && groups.insert(name.clone()) {
                clean.group_order.push(name);
            }
        }
        if clean.codes.is_empty() && clean.skipped.is_empty() && clean.others.is_empty() {
            return Err(OtpError::NothingFound);
        }
        Ok(Self { source, parsed: clean })
    }

    pub fn source(&self) -> Source {
        self.source
    }

    pub fn skipped(&self) -> Vec<Skipped> {
        self.parsed.skipped.clone()
    }
}

impl ParsedCode {
    /// Its name for a list: the service, else the account.
    pub(crate) fn name(&self) -> &str {
        if self.service.is_empty() {
            &self.account
        } else {
            &self.service
        }
    }

    pub(crate) fn details(&self, group_id: Option<String>) -> OtpDetails {
        OtpDetails {
            service: self.service.clone(),
            account: self.account.clone(),
            note: self.note.clone(),
            group_id,
            favorite: self.favorite,
        }
    }

    /// Without a service the account becomes the name, and without both there is a fixed one, so that a row always says
    /// something.
    fn clean(&mut self) {
        self.service = clean_line(&self.service);
        self.issuer = clean_line(&self.issuer);
        self.account = clean_line(&self.account);
        self.note = clean_note(&self.note);
        self.group = self.group.as_deref().map(clean_line).filter(|name| !name.is_empty());
        if self.service.is_empty() {
            self.service = std::mem::take(&mut self.account);
        }
        if self.service.is_empty() {
            UNNAMED.clone_into(&mut self.service);
        }
    }

    fn fault(&self) -> Option<SkipReason> {
        if self.secret.is_empty() {
            return Some(SkipReason::NoKey);
        }
        if self.secret.len() > crate::base32::MAX_SECRET_BYTES {
            return Some(SkipReason::BadKey);
        }
        if !(crate::code::MIN_DIGITS..=crate::code::MAX_DIGITS).contains(&self.options.digits) {
            return Some(SkipReason::DigitsNotSupported);
        }
        crate::code::check_options(&self.options)
            .err()
            .map(|_| SkipReason::UnknownKind)
    }
}

/// How one code of an export stands to the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportState {
    New,
    AlreadyHere,
    InTrash,
}

/// One line of the overview before importing. `index` is what `picks` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    pub index: u32,
    pub service: String,
    pub account: String,
    pub letter: String,
    pub tone: u8,
    pub group: Option<String>,
    pub state: ImportState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportReport {
    pub added: u32,
    pub restored: u32,
    pub already_here: u32,
}

/// Reads an export of any app we know, or our own backup file. The name of the file decides nothing.
/// `NeedsPassword` when it is locked and there is no password; an empty one counts as none.
pub fn read_file(_file_name: &str, bytes: &[u8], password: Option<&str>) -> Result<OtpImport, OtpError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(OtpError::TooLarge);
    }
    let text = from_utf16(bytes);
    let bytes = text.as_ref().map_or(bytes, |text| text.as_bytes());
    if bytes.len() > MAX_FILE_BYTES {
        return Err(OtpError::TooLarge);
    }
    let password = password.filter(|password| !password.is_empty());
    if let Some(source) = read_file_without_locked(bytes, password)? {
        return Ok(source);
    }
    if andotp::could_be_locked(bytes) {
        return OtpImport::new(Source::AndOtp, andotp::read_locked(bytes, password)?);
    }
    Err(OtpError::NotRecognized)
}

/// What one of the plain readers takes the file for, or `None` when none of them does.
fn read_file_without_locked(bytes: &[u8], password: Option<&str>) -> Result<Option<OtpImport>, OtpError> {
    type Sniff = fn(&[u8]) -> bool;
    type Read = fn(&[u8], Option<&str>) -> Result<Parsed, OtpError>;
    // The narrow ones first: Ente's list also is a list of links, and that is last.
    const READERS: [(Source, Sniff, Read); 17] = [
        (Source::BeebeebBackup, backup::sniff, backup::read),
        (Source::Stratum, stratum::sniff, stratum::read),
        (Source::Aegis, aegis::sniff, aegis::read),
        (Source::TwoFas, twofas::sniff, twofas::read),
        (Source::Raivo, raivo::sniff, raivo::read),
        (Source::ProtonAuthenticator, proton::sniff, proton::read),
        (Source::Bitwarden, bitwarden::sniff, bitwarden::read),
        (
            Source::ApplePasswords,
            |bytes| password_csv::sniff(bytes, Source::ApplePasswords),
            |bytes, _| password_csv::read(bytes),
        ),
        (
            Source::OnePassword,
            |bytes| password_csv::sniff(bytes, Source::OnePassword),
            |bytes, _| password_csv::read(bytes),
        ),
        (
            Source::KeePassXc,
            |bytes| password_csv::sniff(bytes, Source::KeePassXc),
            |bytes, _| password_csv::read(bytes),
        ),
        (
            Source::LastPass,
            |bytes| password_csv::sniff(bytes, Source::LastPass),
            |bytes, _| password_csv::read(bytes),
        ),
        // The app of the same name writes another file than the password manager.
        (Source::LastPass, lastpass::sniff, |bytes, _| lastpass::read(bytes)),
        (Source::FreeOtp, freeotp::sniff, freeotp::read),
        (Source::AndOtp, andotp::sniff, andotp::read),
        (Source::GoogleAuthenticator, google::sniff, google::read),
        (Source::EnteAuth, ente::sniff, ente::read),
        (Source::PlainLinks, plain::sniff, plain::read),
    ];
    for (source, sniff, read) in READERS {
        if sniff(bytes) {
            return OtpImport::new(source, read(bytes, password)?).map(Some);
        }
    }
    Ok(None)
}

/// Some programs on Windows save a text as UTF-16, which starts with a mark of two bytes. `None` for any other file.
fn from_utf16(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let (rest, unit): (&[u8], fn([u8; 2]) -> u16) = if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        (rest, u16::from_le_bytes)
    } else {
        (bytes.strip_prefix(b"\xFE\xFF")?, u16::from_be_bytes)
    };
    let units = rest
        .chunks_exact(2)
        .filter_map(|pair| <[u8; 2]>::try_from(pair).ok())
        .map(unit);
    // Two bytes become three at most. A buffer that grows would leave copies of the keys behind.
    let mut text = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(3) / 2));
    for c in char::decode_utf16(units) {
        text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Some(text)
}
