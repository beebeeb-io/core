//! The day in a file name.

use chrono::{NaiveDate, NaiveTime};

use super::{TakenDay, clock_time, digits, is_digit, moment};

/// The day in a file name, as phones, messengers and screenshots write it: `IMG_20250615_150640.jpg`,
/// `VID-20250615-WA0001.mp4`, `Screenshot 2025-06-15 at 15.06.40.png`. Without a time it is noon. `PXL_` names are in
/// UTC. A date with a digit directly before or after it is another number.
pub fn from_name(name: &str, now_ms: i64) -> Option<TakenDay> {
    let b = name.as_bytes();
    (0..b.len())
        .filter(|at| is_digit(b, *at) && (*at == 0 || !is_digit(b, at - 1)))
        .find_map(|at| name_day_at(b, at, now_ms))
}

fn name_day_at(b: &[u8], at: usize, now_ms: i64) -> Option<TakenDay> {
    let compact = digits(b, at, 8);
    let (year, month, day, end) = match compact {
        Some(date) => (date / 10_000, date / 100 % 100, date % 100, at + 8),
        None => {
            if b.get(at + 4)? != &b'-' || b.get(at + 7)? != &b'-' {
                return None;
            }
            (digits(b, at, 4)?, digits(b, at + 5, 2)?, digits(b, at + 8, 2)?, at + 10)
        }
    };
    if is_digit(b, end) {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(year as i32, month, day)?;
    let time = if compact.is_some() {
        compact_time(b, end)
    } else {
        spaced_time(b, end)
    };
    let taken = date.and_time(time.or_else(|| NaiveTime::from_hms_opt(12, 0, 0))?);
    if compact.is_some() && time.is_some() && b[..at].ends_with(b"PXL_") {
        return moment(taken.and_utc().timestamp_millis(), now_ms);
    }
    clock_time(taken, now_ms)
}

/// Whether a time may end at `end`: at most three digits follow, the fraction of its second.
fn time_ends(b: &[u8], end: usize) -> bool {
    !(end..end + 4).all(|at| is_digit(b, at))
}

/// `_150640` behind `20250615`.
fn compact_time(b: &[u8], at: usize) -> Option<NaiveTime> {
    if !matches!(b.get(at)?, b'_' | b'-' | b' ' | b'T') || !time_ends(b, at + 7) {
        return None;
    }
    let time = digits(b, at + 1, 6)?;
    NaiveTime::from_hms_opt(time / 10_000, time / 100 % 100, time % 100)
}

/// ` 15.06.40`, `-15-06-40` or ` at 3.06.40 PM` behind `2025-06-15`.
fn spaced_time(b: &[u8], at: usize) -> Option<NaiveTime> {
    let start = if b.get(at..)?.starts_with(b" at ") {
        at + 4
    } else if matches!(b.get(at)?, b'_' | b'-' | b' ' | b'T') {
        at + 1
    } else {
        return None;
    };
    let hour_len = if is_digit(b, start + 1) { 2 } else { 1 };
    let minute = start + hour_len + 1;
    let end = minute + 5;
    let between = b.get(minute - 1)?;
    if !matches!(between, b'.' | b'-') || b.get(minute + 2)? != between || !time_ends(b, end) {
        return None;
    }
    let hour = match (digits(b, start, hour_len)?, half_of_day(b, end)) {
        (hour @ 1..=12, Some(afternoon)) => hour % 12 + if afternoon { 12 } else { 0 },
        (_, None) if hour_len == 1 => return None,
        (hour, _) => hour,
    };
    NaiveTime::from_hms_opt(hour, digits(b, minute, 2)?, digits(b, minute + 3, 2)?)
}

/// `Some(true)` for a PM behind a time, `Some(false)` for an AM. A Mac puts a narrow space in front of it.
fn half_of_day(b: &[u8], at: usize) -> Option<bool> {
    let rest = b.get(at..)?;
    let rest = rest
        .strip_prefix(b" ")
        .or_else(|| rest.strip_prefix("\u{202f}".as_bytes()))?;
    if rest.get(2).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    match rest.get(..2)? {
        b"AM" | b"am" => Some(false),
        b"PM" | b"pm" => Some(true),
        _ => None,
    }
}
