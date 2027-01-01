//! The CSV of Bitwarden.
//!
//! The first line names the columns; `name`, `login_totp`, `folder`, `favorite` and `login_username` are read. A row
//! without `login_totp` is passed over, and the fields that are not read are checked and dropped.
//!
//! Bitwarden Authenticator puts no quotes around a name with a comma or a quote in it. On Android it has columns of its
//! own, and a row that is no good CSV because of such a name is read by `LooseRow`. On the iPhone it has the columns of
//! the vault, and there `LooseVaultRow` reads such a row.

use std::collections::HashSet;

use zeroize::Zeroizing;

use super::aegis::contains;
use super::bitwarden::{Entry, STEAM_SCHEME, add_totp, skip, strip_prefix_ignore_case};
use super::csv::{Csv, Field};
use super::{Parsed, SkipReason};
use crate::OtpError;
use crate::uri;

/// Far more columns than an export has, and low enough that one line cannot make a list of fields that takes memory.
const MAX_CSV_FIELDS: usize = 100_000;
/// Bitwarden Authenticator on Android names these six columns and writes nine values in every row: after them come the
/// issuer, the period and the digits once more.
const AUTHENTICATOR_COLUMNS: [&str; 6] = ["folder", "favorite", "type", "name", "login_uri", "login_totp"];
const AUTHENTICATOR_WIDTH: usize = 9;
/// The columns of a vault, which Bitwarden Authenticator on the iPhone writes as well.
const VAULT_COLUMNS: [&str; 11] = [
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];
/// What stands between the name and the username in every row of the iPhone app: no notes, no fields, no question for the
/// password and no address.
const VAULT_MIDDLE: &str = ",,,0,,";

/// The first line read as a header record: a column named `login_totp` makes it ours.
pub(super) fn sniff_csv(bytes: &[u8]) -> bool {
    let line = bytes.split(|&byte| byte == b'\n').next().unwrap_or(bytes);
    let mut csv = Csv::new(line);
    match csv.record(&|_| true, MAX_CSV_FIELDS) {
        Ok(Some(header)) => header
            .iter()
            .any(|field| field.as_str().trim().eq_ignore_ascii_case("login_totp")),
        Ok(None) => false,
        // A torn first line still says which export it was meant to be.
        Err(_) => contains(line, b"login_totp"),
    }
}

pub(super) fn read_csv(bytes: &[u8]) -> Result<Parsed, OtpError> {
    let mut csv = Csv::new(bytes);
    let header = csv.record(&|_| true, MAX_CSV_FIELDS)?.ok_or(OtpError::Damaged)?;
    let columns = Columns::read(&header)?;
    let width = header.len();
    if has_columns(&header, &AUTHENTICATOR_COLUMNS) {
        return read_authenticator(csv, &columns);
    }
    let is_vault = has_columns(&header, &VAULT_COLUMNS);
    let mut rows = Rows::default();
    loop {
        if is_vault && rows.add_loose(&mut csv, &columns, width)? {
            continue;
        }
        let Some(record) = csv.record(&|index| columns.wanted(index), width)? else {
            break;
        };
        if record.len() == 1 && record[0].as_str().is_empty() {
            continue;
        }
        if record.len() != width {
            return Err(OtpError::Damaged);
        }
        rows.add_record(&record, &columns)?;
    }
    Ok(rows.parsed)
}

fn has_columns(header: &[Field<'_>], names: &[&str]) -> bool {
    header.len() == names.len()
        && header
            .iter()
            .zip(names)
            .all(|(field, name)| field.as_str().trim().eq_ignore_ascii_case(name))
}

/// The list of Bitwarden Authenticator on Android, line by line: a row never runs on in the next line, and one that
/// cannot be read is skipped without the others.
fn read_authenticator(mut csv: Csv<'_>, columns: &Columns) -> Result<Parsed, OtpError> {
    let mut rows = Rows::default();
    while let Some(line) = csv.line() {
        if line.trim_ascii().is_empty() {
            continue;
        }
        let text = Zeroizing::new(String::from_utf8_lossy(line).into_owned());
        let record = Csv { bytes: line, at: 0 }.record(&|index| columns.wanted(index), AUTHENTICATOR_WIDTH);
        match record {
            Ok(Some(record))
                // A shorter row was cut off, and what is left of its link can hold half a key.
                if record.len() == AUTHENTICATOR_WIDTH
                    // A name with quotes can give a row of the right width with the link in the wrong place.
                    && (starts_link(record[columns.totp].as_str().trim()) || link_places(&text).next().is_none()) =>
            {
                rows.add_record(&record, columns)?;
            }
            _ => {
                let row = LooseRow::read(&text);
                match row.link {
                    Some(link) => rows.add(row.folder, row.favorite, row.name, "", link)?,
                    None => skip(&mut rows.parsed, row.name, SkipReason::BadKey)?,
                }
            }
        }
    }
    Ok(rows.parsed)
}

/// A row of Bitwarden Authenticator with a name that has a comma or a quote in it:
/// `folder,favorite,type,name,,link,name,period,digits`. The link is written with escapes, so it ends at the first comma.
struct LooseRow<'a> {
    folder: &'a str,
    favorite: &'a str,
    /// Empty when it is not certain: the names in the link count then. Without a link it is only there to say which row
    /// was skipped.
    name: &'a str,
    /// `None` when there is no link, more than one, or one that is cut off.
    link: Option<&'a str>,
}

impl<'a> LooseRow<'a> {
    fn read(line: &'a str) -> Self {
        let mut values = line.splitn(4, ',');
        let mut next = || values.next().unwrap_or_default();
        let (folder, favorite, kind, rest) = (next(), next(), next(), next());
        let mut places = link_places(rest);
        let place = places.next();
        let is_only_link = places.next().is_none()
            && [folder, favorite, kind]
                .into_iter()
                .all(|value| link_places(value).next().is_none());
        let found = place
            .filter(|_| is_only_link)
            .and_then(|at| Some((rest[..at].strip_suffix(",,")?, rest[at..].split_once(',')?)));
        let (name, link) = match found {
            // The name is in the row twice. When both are the same, neither was cut in the wrong place.
            Some((name, (link, after))) if name_after_link(after) == Some(name) => (name, Some(link)),
            Some((_, (link, _))) => ("", Some(link)),
            None => {
                // Not further than the column after the name: what comes there can be a part of a key.
                let before = &rest[..place.unwrap_or(rest.len())];
                let name = before.split_once(",,").or_else(|| before.split_once(','));
                (name.map_or(before, |(name, _)| name), None)
            }
        };
        Self {
            folder,
            favorite,
            name,
            link,
        }
    }
}

/// A row of Bitwarden Authenticator on the iPhone with a name that has a comma or a quote in it:
/// `,favorite,login,name,,,0,,username,,key`.
struct LooseVaultRow<'a> {
    favorite: &'a str,
    name: &'a str,
    username: &'a str,
    /// `None` when it is not certain where it starts.
    totp: Option<&'a str>,
}

impl<'a> LooseVaultRow<'a> {
    /// `None` when the line is not such a row.
    fn read(line: &'a str) -> Option<Self> {
        let (favorite, rest) = line.strip_prefix(',')?.split_once(',')?;
        let (name, rest) = rest.strip_prefix("login,")?.split_once(VAULT_MIDDLE)?;
        // A link may have commas of its own; a bare key has none.
        let (username, totp) = link_places(rest)
            .next()
            .and_then(|at| Some((rest[..at].strip_suffix(",,")?, &rest[at..])))
            .or_else(|| rest.rsplit_once(",,"))?;
        // A link before the last place, or the middle twice: the name could end somewhere else.
        let is_certain = !rest.contains(VAULT_MIDDLE)
            && link_places(line).nth(1).is_none()
            && [name, username]
                .into_iter()
                .all(|value| link_places(value).next().is_none());
        Some(Self {
            favorite,
            name: if link_places(name).next().is_none() { name } else { "" },
            username,
            totp: is_certain.then_some(totp),
        })
    }
}

/// The name in `name,period,digits`.
fn name_after_link(after: &str) -> Option<&str> {
    let mut values = after.rsplitn(3, ',');
    let (digits, period) = (values.next()?, values.next()?);
    let name = values.next()?;
    (digits.parse::<u32>().is_ok() && period.parse::<u32>().is_ok()).then_some(name)
}

/// Where a link starts in the text.
fn link_places(text: &str) -> impl Iterator<Item = usize> + '_ {
    text.char_indices()
        .filter(|&(at, first)| !first.is_whitespace() && starts_link(&text[at..]))
        .map(|(at, _)| at)
}

/// Whether the text starts like one of the links that Bitwarden Authenticator writes.
fn starts_link(text: &str) -> bool {
    uri::is_link(text) || strip_prefix_ignore_case(text, STEAM_SCHEME).is_some()
}

/// The codes of a CSV, and the folders that were seen.
#[derive(Default)]
struct Rows {
    parsed: Parsed,
    groups: HashSet<String>,
}

impl Rows {
    /// Reads the next line when it is a row of the iPhone app that is no good CSV. `false`, with nothing read, for any
    /// other line: a good row, or one of a vault with a line break inside its quotes. The iPhone app ends every row with a
    /// line break and puts an empty line between two rows, so a line without them is never taken for one of its rows.
    fn add_loose(&mut self, csv: &mut Csv<'_>, columns: &Columns, width: usize) -> Result<bool, OtpError> {
        let start = csv.at;
        let Some(line) = csv.line() else {
            return Ok(false);
        };
        let is_good = Csv { bytes: line, at: 0 }
            .record(&|index| columns.wanted(index), width)
            .is_ok_and(|record| record.is_none_or(|record| record.len() == width));
        let is_whole = csv.bytes.get(csv.at - 1) == Some(&b'\n') && matches!(csv.bytes.get(csv.at), None | Some(b'\n'));
        let row = if is_good || !is_whole {
            None
        } else {
            std::str::from_utf8(line).ok().and_then(LooseVaultRow::read)
        };
        let Some(row) = row else {
            csv.at = start;
            return Ok(false);
        };
        match row.totp {
            Some(totp) => self.add("", row.favorite, row.name, row.username, totp)?,
            None => skip(&mut self.parsed, row.name, SkipReason::BadKey)?,
        }
        Ok(true)
    }

    fn add_record(&mut self, record: &[Field<'_>], columns: &Columns) -> Result<(), OtpError> {
        let text = |column: Option<usize>| column.map_or("", |index| record[index].as_str());
        self.add(
            text(columns.folder),
            text(columns.favorite),
            text(Some(columns.name)),
            text(columns.username),
            text(Some(columns.totp)),
        )
    }

    fn add(&mut self, folder: &str, favorite: &str, service: &str, account: &str, totp: &str) -> Result<(), OtpError> {
        let totp = totp.trim();
        if totp.is_empty() {
            return Ok(());
        }
        let group = if folder.trim().is_empty() {
            None
        } else {
            if self.groups.insert(folder.to_owned()) {
                self.parsed.group_order.push(folder.to_owned());
            }
            Some(folder.to_owned())
        };
        let entry = Entry {
            service,
            account,
            favorite: favorite.trim() == "1",
            group,
        };
        add_totp(&mut self.parsed, entry, totp)
    }
}

/// The column places the reader needs from the header of a CSV export.
struct Columns {
    name: usize,
    totp: usize,
    folder: Option<usize>,
    favorite: Option<usize>,
    username: Option<usize>,
}

impl Columns {
    fn read(header: &[Field<'_>]) -> Result<Self, OtpError> {
        let (mut name, mut totp, mut folder, mut favorite, mut username) = (None, None, None, None, None);
        for (index, field) in header.iter().enumerate() {
            let column = field.as_str().trim();
            if column.eq_ignore_ascii_case("name") {
                name.get_or_insert(index);
            } else if column.eq_ignore_ascii_case("login_totp") {
                totp.get_or_insert(index);
            } else if column.eq_ignore_ascii_case("folder") {
                folder.get_or_insert(index);
            } else if column.eq_ignore_ascii_case("favorite") {
                favorite.get_or_insert(index);
            } else if column.eq_ignore_ascii_case("login_username") {
                username.get_or_insert(index);
            }
        }
        Ok(Self {
            name: name.ok_or(OtpError::Damaged)?,
            totp: totp.ok_or(OtpError::Damaged)?,
            folder,
            favorite,
            username,
        })
    }

    fn wanted(&self, index: usize) -> bool {
        index == self.name
            || index == self.totp
            || self.folder == Some(index)
            || self.favorite == Some(index)
            || self.username == Some(index)
    }
}
