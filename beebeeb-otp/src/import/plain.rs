//! A list of `otpauth://` links, one on each line.

use zeroize::Zeroizing;

use super::{Parsed, ParsedCode, SkipReason, Skipped};
use crate::OtpError;
use crate::item::MAX_RECORDS;
use crate::uri;

const SCHEME: &[u8] = b"otpauth://";
const BYTE_ORDER_MARK: &[u8; 3] = b"\xEF\xBB\xBF";
/// A damaged link still has one of these.
const LINK_PARTS: [&str; 3] = ["secret=", "otpauth", "://"];

/// One link is enough: a list can have a heading or a broken line above it.
pub(crate) fn sniff(bytes: &[u8]) -> bool {
    lines(bytes).any(|(_, line)| starts_with(line, SCHEME))
}

pub(crate) fn read(bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    let mut parsed = Parsed::default();
    for (number, line) in lines(bytes) {
        read_line(number, line, &mut parsed)?;
    }
    Ok(parsed)
}

/// Adds the code of one line, or the reason why it has none. A heading adds nothing. `TooMany` for more than an
/// account holds.
pub(super) fn read_line(number: usize, line: &[u8], parsed: &mut Parsed) -> Result<(), OtpError> {
    if !can_be_link(line) {
        return Ok(());
    }
    if parsed.codes.len() + parsed.skipped.len() >= MAX_RECORDS {
        return Err(OtpError::TooMany);
    }
    match uri::read(&text(line)) {
        Ok(link) => parsed.codes.push(ParsedCode {
            service: link.service,
            account: link.account,
            options: link.options,
            secret: link.secret,
            ..ParsedCode::default()
        }),
        Err(failure) => {
            let reason = failure.fault.skip_reason();
            parsed.skipped.push(if failure.name.is_empty() {
                skipped_line(number, reason)
            } else {
                Skipped::new(&failure.name, reason)
            });
        }
    }
    Ok(())
}

/// Whether something of a link is in the line, also when the link is damaged.
fn can_be_link(line: &[u8]) -> bool {
    LINK_PARTS.iter().any(|part| {
        line.windows(part.len())
            .any(|window| window.eq_ignore_ascii_case(part.as_bytes()))
    })
}

/// A line without a usable name. Its text can hold a key, so only its number is told.
pub(super) fn skipped_line(number: usize, reason: SkipReason) -> Skipped {
    Skipped::new(&format!("Line {number}"), reason)
}

/// The lines that say something, with their number from 1: no empty lines, no comments, no space around them.
pub(super) fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .strip_prefix(BYTE_ORDER_MARK)
        .unwrap_or(bytes)
        .split(|&byte| byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !is_comment(line))
        .map(|(index, line)| (index + 1, line))
}

fn is_comment(line: &[u8]) -> bool {
    line.starts_with(b"#") || line.starts_with(b";") || line.starts_with(b"//")
}

/// Capitals or not makes no difference.
pub(super) fn starts_with(line: &[u8], scheme: &[u8]) -> bool {
    line.get(..scheme.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
}

pub(super) fn text(line: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(line).into_owned())
}
