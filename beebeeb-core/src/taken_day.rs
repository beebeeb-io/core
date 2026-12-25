//! The day a photo or a video was taken, read from its first bytes, from the `moov` box of a video or from its file
//! name. Every client asks here at the upload, so that one photo gets the same day everywhere.
//!
//! [`from_head`], [`from_moov`] and [`from_name`] work on bytes alone: no disk, no network, no clock (the caller gives
//! the time, as wasm has none). [`of_file`] is the whole question for a client with a file system. Bytes that are
//! damaged or cut off give no day, never an error and never a panic.
//!
//! The time a file was last changed is never used, nor the EXIF tag that says so (0x0132): a copy has the day of the
//! copy there.

use chrono::{NaiveDate, NaiveDateTime};

mod file_name;
#[cfg(test)]
mod tests;

pub use file_name::from_name;

/// How much of the start of a file is read for its day.
pub const HEAD_BYTES: usize = 262_144;

/// How much of the `moov` box of a video is read: its clock stands in front.
#[cfg(not(target_arch = "wasm32"))]
const MOOV_BYTES: u64 = 1024 * 1024;
/// How many boxes are passed on the way to `moov`.
#[cfg(not(target_arch = "wasm32"))]
const MAX_BOXES: usize = 64;

const DAY_MS: i64 = 86_400_000;
/// From 1904, where the clock of a video starts, to 1970.
const SECONDS_1904_TO_1970: i64 = 2_082_844_800;

const EXIF_MARK: &[u8] = b"Exif\0\0";
const EXIF_DIRECTORY: u16 = 0x8769;
const DATE_TIME_ORIGINAL: u16 = 0x9003;
const CREATE_DATE: u16 = 0x9004;
const OFFSET_TIME_ORIGINAL: u16 = 0x9011;
const OFFSET_TIME_DIGITIZED: u16 = 0x9012;

/// When something was taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakenDay {
    /// A moment: milliseconds since 1970 in UTC.
    At(i64),
    /// What the clock said, without the zone it stood in.
    Local(NaiveDateTime),
}

/// From 1970 to a day from now.
fn is_possible(ms: i64, now_ms: i64) -> bool {
    ms >= 0 && ms <= now_ms.saturating_add(DAY_MS)
}

fn moment(ms: i64, now_ms: i64) -> Option<TakenDay> {
    is_possible(ms, now_ms).then_some(TakenDay::At(ms))
}

fn clock_time(time: NaiveDateTime, now_ms: i64) -> Option<TakenDay> {
    is_possible(time.and_utc().timestamp_millis(), now_ms).then_some(TakenDay::Local(time))
}

// --- Bytes -----------------------------------------------------------------------------------------------------------

fn bytes_at(b: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    b.get(at..at.checked_add(len)?)
}

fn u16_at(b: &[u8], at: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes_at(b, at, 2)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn u32_at(b: &[u8], at: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes_at(b, at, 4)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes_at(b, at, 8)?.try_into().ok()?))
}

/// `len` digits as a number (at most 8 of them are ever asked for).
fn digits(b: &[u8], at: usize, len: usize) -> Option<u32> {
    bytes_at(b, at, len)?.iter().try_fold(0u32, |number, c| {
        c.is_ascii_digit().then(|| number * 10 + u32::from(c - b'0'))
    })
}

fn is_digit(b: &[u8], at: usize) -> bool {
    b.get(at).is_some_and(u8::is_ascii_digit)
}

// --- Photos ----------------------------------------------------------------------------------------------------------

/// The day in the first [`HEAD_BYTES`] of a photo: JPEG, TIFF and the raw types built on it, HEIC, HEIF, AVIF and CR3.
/// A video has none here: see [`is_video_head`].
pub fn from_head(head: &[u8], now_ms: i64) -> Option<TakenDay> {
    let tiff = if head.starts_with(&[0xFF, 0xD8]) {
        jpeg_exif(head)?
    } else if is_tiff(head) {
        head
    } else if bytes_at(head, 4, 4)? == b"ftyp" && !is_video_head(head) {
        boxed_exif(head)?
    } else {
        return None;
    };
    exif_day(tiff, now_ms)
}

/// Whether these are the first bytes of a video (MP4, MOV, 3GP): its day stands in the `moov` box, often at the end.
pub fn is_video_head(head: &[u8]) -> bool {
    if bytes_at(head, 4, 4) != Some(&b"ftyp"[..]) {
        return false;
    }
    let Some(brand) = bytes_at(head, 8, 4) else {
        return false;
    };
    // The brands of still pictures and their sequences; every other one is a film.
    !matches!(
        brand,
        b"heic"
            | b"heix"
            | b"heim"
            | b"heis"
            | b"hevc"
            | b"hevx"
            | b"hevm"
            | b"hevs"
            | b"mif1"
            | b"mif2"
            | b"msf1"
            | b"miaf"
            | b"avif"
            | b"avis"
            | b"crx "
    )
}

fn is_plain_tiff(b: &[u8]) -> bool {
    b.starts_with(b"II*\0") || b.starts_with(b"MM\0*")
}

/// TIFF, and the raw types of Olympus and Panasonic: the same file with a number of their own in front.
fn is_tiff(b: &[u8]) -> bool {
    is_plain_tiff(b)
        || [&b"IIRO"[..], b"IIRS", b"MMOR", b"IIU\0"]
            .iter()
            .any(|mark| b.starts_with(mark))
}

/// The TIFF block in the APP1 segment of a JPEG.
fn jpeg_exif(b: &[u8]) -> Option<&[u8]> {
    let mut at = 2;
    loop {
        let [mark, kind] = *bytes_at(b, at, 2)? else {
            return None;
        };
        if mark != 0xFF {
            return None;
        }
        if kind == 0xFF {
            // A filler byte in front of a marker.
            at += 1;
            continue;
        }
        if kind == 0xDA {
            // The picture itself starts.
            return None;
        }
        let len = usize::from(u16_at(b, at + 2, false)?);
        let end = at + 2 + len;
        if kind == 0xE1 && bytes_at(b, at + 4, EXIF_MARK.len()) == Some(EXIF_MARK) {
            return b.get(at + 4 + EXIF_MARK.len()..end.min(b.len()));
        }
        at = end;
    }
}

/// The TIFF block behind the first `Exif` mark that has one.
fn boxed_exif(b: &[u8]) -> Option<&[u8]> {
    b.windows(EXIF_MARK.len())
        .enumerate()
        .filter(|(_, window)| *window == EXIF_MARK)
        .map(|(at, _)| &b[at + EXIF_MARK.len()..])
        .find(|tiff| is_plain_tiff(tiff))
}

/// Where the entry of `tag` stands in the directory at `directory`.
fn entry_of(tiff: &[u8], directory: usize, tag: u16, little: bool) -> Option<usize> {
    let count = usize::from(u16_at(tiff, directory, little)?);
    for i in 0..count {
        let entry = directory.checked_add(2 + i * 12)?;
        if u16_at(tiff, entry, little)? == tag {
            return Some(entry);
        }
    }
    None
}

/// The text of `tag`, as its bytes.
fn text_of(tiff: &[u8], directory: usize, tag: u16, little: bool) -> Option<&[u8]> {
    let entry = entry_of(tiff, directory, tag, little)?;
    let count = u32_at(tiff, entry + 4, little)? as usize;
    let at = if count <= 4 {
        entry + 8
    } else {
        u32_at(tiff, entry + 8, little)? as usize
    };
    bytes_at(tiff, at, count)
}

/// The day in the EXIF directory. Two jumps, from the header to the first directory and from there to that of EXIF.
fn exif_day(tiff: &[u8], now_ms: i64) -> Option<TakenDay> {
    let little = match tiff.get(0..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let first = u32_at(tiff, 4, little)? as usize;
    let pointer = entry_of(tiff, first, EXIF_DIRECTORY, little)?;
    let exif = u32_at(tiff, pointer + 8, little)? as usize;
    [
        (DATE_TIME_ORIGINAL, OFFSET_TIME_ORIGINAL),
        (CREATE_DATE, OFFSET_TIME_DIGITIZED),
    ]
    .into_iter()
    .find_map(|(date, offset)| {
        let time = exif_time(text_of(tiff, exif, date, little)?)?;
        match text_of(tiff, exif, offset, little).and_then(exif_offset_ms) {
            Some(ahead) => moment(time.and_utc().timestamp_millis() - ahead, now_ms),
            None => clock_time(time, now_ms),
        }
    })
}

/// `2025:06:15 15:06:40`.
fn exif_time(b: &[u8]) -> Option<NaiveDateTime> {
    if b.get(4)? != &b':' || b.get(7)? != &b':' || b.get(10)? != &b' ' || b.get(13)? != &b':' || b.get(16)? != &b':' {
        return None;
    }
    NaiveDate::from_ymd_opt(digits(b, 0, 4)? as i32, digits(b, 5, 2)?, digits(b, 8, 2)?)?.and_hms_opt(
        digits(b, 11, 2)?,
        digits(b, 14, 2)?,
        digits(b, 17, 2)?,
    )
}

/// `+02:00` or `Z`: how far the clock was ahead of UTC.
fn exif_offset_ms(b: &[u8]) -> Option<i64> {
    let sign = match b.first()? {
        b'Z' => return Some(0),
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (hours, minutes) = (digits(b, 1, 2)?, digits(b, 4, 2)?);
    (b[3] == b':' && hours <= 14 && minutes < 60).then(|| sign * i64::from(hours * 60 + minutes) * 60_000)
}

// --- Videos ----------------------------------------------------------------------------------------------------------

/// The header of a box: its kind, how long the header is, and how long the box is with it (`None`: to the end).
fn box_header(b: &[u8]) -> Option<([u8; 4], u64, Option<u64>)> {
    let kind = bytes_at(b, 4, 4)?.try_into().ok()?;
    let (header, size) = match u32_at(b, 0, false)? {
        0 => (8, None),
        1 => (16, Some(u64_at(b, 8)?)),
        size => (8, Some(u64::from(size))),
    };
    if size.is_some_and(|size| size < header) {
        return None;
    }
    Some((kind, header, size))
}

/// What is in the box at the start of `b` (as far as it is there), its kind, and the rest behind it.
fn open_box(b: &[u8]) -> Option<([u8; 4], &[u8], &[u8])> {
    let (kind, header, size) = box_header(b)?;
    let end = size
        .and_then(|size| usize::try_from(size).ok())
        .map_or(b.len(), |size| size.min(b.len()));
    Some((kind, b.get(header as usize..end)?, &b[end..]))
}

/// The day in the `moov` box of a video, from the box's own header on; a box that is cut off is read as far as it goes.
pub fn from_moov(moov: &[u8], now_ms: i64) -> Option<TakenDay> {
    let (kind, mut inside, _) = open_box(moov)?;
    if &kind != b"moov" {
        return None;
    }
    let clock = loop {
        let (kind, content, rest) = open_box(inside)?;
        if &kind == b"mvhd" {
            break content;
        }
        inside = rest;
    };
    let seconds = match clock.first()? {
        0 => u64::from(u32_at(clock, 4, false)?),
        1 => u64_at(clock, 4)?,
        _ => return None,
    };
    // 0 is a clock that was never set: it lies before 1970, as everything that is no day.
    let ms = i64::try_from(seconds)
        .ok()?
        .checked_sub(SECONDS_1904_TO_1970)?
        .checked_mul(1000)?;
    moment(ms, now_ms)
}

// --- Files -----------------------------------------------------------------------------------------------------------

/// The day of the file at `path`, called `name`, in milliseconds since 1970: what the file says, else what its name
/// says. A clock time without a zone is read in the zone of this device. A file that cannot be read has no day.
#[cfg(not(target_arch = "wasm32"))]
pub fn of_file(path: &std::path::Path, name: &str) -> Option<i64> {
    use std::io::Read;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut file = std::fs::File::open(path).ok()?;
    let mut head = Vec::new();
    file.by_ref().take(HEAD_BYTES as u64).read_to_end(&mut head).ok()?;
    let inside = if is_video_head(&head) {
        moov_of(&mut file).and_then(|moov| from_moov(&moov, now_ms))
    } else {
        from_head(&head, now_ms)
    };
    let on_this_device = |day: TakenDay| match day {
        TakenDay::At(ms) => Some(ms),
        TakenDay::Local(time) => local_ms(time).filter(|ms| is_possible(*ms, now_ms)),
    };
    inside
        .and_then(on_this_device)
        .or_else(|| from_name(name, now_ms).and_then(on_this_device))
}

/// The start of the `moov` box, found by passing the boxes in front of it.
#[cfg(not(target_arch = "wasm32"))]
fn moov_of(file: &mut std::fs::File) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut at = 0u64;
    for _ in 0..MAX_BOXES {
        file.seek(SeekFrom::Start(at)).ok()?;
        let mut start = Vec::new();
        file.by_ref().take(16).read_to_end(&mut start).ok()?;
        let (kind, _, size) = box_header(&start)?;
        if &kind == b"moov" {
            file.seek(SeekFrom::Start(at)).ok()?;
            let mut moov = Vec::new();
            let len = size.map_or(MOOV_BYTES, |size| size.min(MOOV_BYTES));
            file.by_ref().take(len).read_to_end(&mut moov).ok()?;
            return Some(moov);
        }
        at = at.checked_add(size?)?;
    }
    None
}

/// The moment of a clock time on this device. An hour that exists twice is the first one, an hour that the clock skips
/// is an hour later.
#[cfg(not(target_arch = "wasm32"))]
fn local_ms(time: NaiveDateTime) -> Option<i64> {
    use chrono::{DateTime, Local, TimeDelta, TimeZone};

    let at = |time: NaiveDateTime| -> Option<DateTime<Local>> { Local.from_local_datetime(&time).earliest() };
    at(time)
        .or_else(|| at(time.checked_add_signed(TimeDelta::hours(1))?))
        .map(|moment| moment.timestamp_millis())
}
