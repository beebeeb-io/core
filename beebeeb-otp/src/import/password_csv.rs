//! The CSV of four password managers: Apple Passwords, 1Password, KeePassXC and LastPass.
//!
//! Such a file holds everything the person keeps there. Only the columns in `APPS` are read; passwords, notes and
//! addresses are checked and dropped. A row without a code is passed over, and a row with more or fewer fields than the
//! first line makes the file `Damaged`: its fields could stand in the wrong columns, with a password as a name.

use super::bitwarden::{Entry, add_totp};
use super::csv::{Csv, Field};
use super::{Parsed, Source};
use crate::OtpError;

/// More columns than any of these exports has.
const MAX_COLUMNS: usize = 1_000;
/// The group of KeePassXC that holds all others.
const KEEPASSXC_ROOT: &str = "Root";

/// The columns of one app, by name. Capitals, the order and other columns make no difference.
struct App {
    source: Source,
    /// A file with all of these is an export of this app.
    marks: &'static [&'static str],
    service: &'static str,
    account: &'static str,
    code: &'static str,
    folder: Option<&'static str>,
    favorite: Option<&'static str>,
}

/// The first app that fits counts. 1Password has every column of Apple Passwords, so it stands before it. What is archived
/// there comes along like any other code: one too many is better than one that is missed.
static APPS: [App; 4] = [
    App {
        source: Source::OnePassword,
        marks: &["title", "username", "password", "otpauth", "favorite", "archived"],
        service: "title",
        account: "username",
        code: "otpauth",
        folder: None,
        favorite: Some("favorite"),
    },
    App {
        source: Source::ApplePasswords,
        marks: &["title", "url", "username", "password", "otpauth"],
        service: "title",
        account: "username",
        code: "otpauth",
        folder: None,
        favorite: None,
    },
    App {
        source: Source::KeePassXc,
        marks: &["group", "title", "username", "password", "totp"],
        service: "title",
        account: "username",
        code: "totp",
        folder: Some("group"),
        favorite: None,
    },
    App {
        source: Source::LastPass,
        marks: &["url", "username", "password", "totp", "name", "grouping"],
        service: "name",
        account: "username",
        code: "totp",
        folder: Some("grouping"),
        favorite: Some("fav"),
    },
];

/// Whether the first line names the columns of this app.
pub(super) fn sniff(bytes: &[u8], source: Source) -> bool {
    let Some(line) = Csv::new(bytes).line() else {
        return false;
    };
    match Csv::new(line).record(&|_| true, MAX_COLUMNS) {
        Ok(Some(header)) => app_of(&header).is_some_and(|app| app.source == source),
        _ => false,
    }
}

pub(super) fn read(bytes: &[u8]) -> Result<Parsed, OtpError> {
    let mut csv = Csv::new(bytes);
    let header = csv.record(&|_| true, MAX_COLUMNS)?.ok_or(OtpError::Damaged)?;
    let app = app_of(&header).ok_or(OtpError::Damaged)?;
    let columns = Columns::read(app, &header)?;
    let mut parsed = Parsed::default();
    loop {
        let start = csv.at;
        let Some(record) = csv.record(&|index| columns.wanted(index), header.len())? else {
            break;
        };
        // Looked at in the file itself: a field that is dropped also reads as empty.
        let line = csv.bytes.get(start..csv.at).unwrap_or_default();
        if line.trim_ascii().is_empty() {
            continue;
        }
        if record.len() != header.len() {
            return Err(OtpError::Damaged);
        }
        columns.add(&record, app.source, &mut parsed)?;
    }
    Ok(parsed)
}

fn app_of(header: &[Field<'_>]) -> Option<&'static App> {
    APPS.iter()
        .find(|app| app.marks.iter().all(|name| place(header, name).is_some()))
}

fn place(header: &[Field<'_>], name: &str) -> Option<usize> {
    header
        .iter()
        .position(|field| field.as_str().trim().eq_ignore_ascii_case(name))
}

/// Where the columns of the app stand in this file.
struct Columns {
    service: usize,
    account: usize,
    code: usize,
    folder: Option<usize>,
    favorite: Option<usize>,
}

impl Columns {
    fn read(app: &App, header: &[Field<'_>]) -> Result<Self, OtpError> {
        let find = |name: &str| place(header, name);
        Ok(Self {
            service: find(app.service).ok_or(OtpError::Damaged)?,
            account: find(app.account).ok_or(OtpError::Damaged)?,
            code: find(app.code).ok_or(OtpError::Damaged)?,
            folder: app.folder.and_then(find),
            favorite: app.favorite.and_then(find),
        })
    }

    fn wanted(&self, index: usize) -> bool {
        [self.service, self.account, self.code].contains(&index) || [self.folder, self.favorite].contains(&Some(index))
    }

    fn add(&self, record: &[Field<'_>], source: Source, parsed: &mut Parsed) -> Result<(), OtpError> {
        let text = |column: Option<usize>| column.and_then(|index| record.get(index)).map_or("", Field::as_str);
        let code = text(Some(self.code)).trim();
        if code.is_empty() {
            return Ok(());
        }
        let (mut service, account) = (text(Some(self.service)), text(Some(self.account)));
        if source == Source::ApplePasswords {
            service = without_account(service, account);
        }
        let group = folder_name(text(self.folder), source).map(str::to_owned);
        parsed.group_order.extend(group.clone());
        let entry = Entry {
            service,
            account,
            favorite: is_yes(text(self.favorite)),
            group,
        };
        add_totp(parsed, entry, code)
    }
}

/// Apple Passwords can write the username behind the title, `example.com (anna)`. It has a place of its own here.
fn without_account<'a>(title: &'a str, account: &str) -> &'a str {
    let name = title
        .trim_end()
        .strip_suffix(')')
        .and_then(|rest| rest.strip_suffix(account.trim()))
        .and_then(|rest| rest.strip_suffix('('))
        .map_or("", str::trim_end);
    if account.trim().is_empty() || name.is_empty() {
        title
    } else {
        name
    }
}

/// LastPass writes `1`, 1Password `true`.
fn is_yes(text: &str) -> bool {
    let text = text.trim();
    text == "1" || text.eq_ignore_ascii_case("true")
}

/// KeePassXC writes the whole path, `Root/Work/Servers`; the last name counts.
fn folder_name(folder: &str, source: Source) -> Option<&str> {
    let folder = folder.trim();
    let name = match source {
        Source::KeePassXc if folder == KEEPASSXC_ROOT => "",
        Source::KeePassXc => folder.rsplit('/').next().unwrap_or_default().trim(),
        _ => folder,
    };
    (!name.is_empty()).then_some(name)
}
