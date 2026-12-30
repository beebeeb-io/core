use super::*;

/// 15 June 2025, 15:06:40 in UTC.
const TAKEN: i64 = 1_750_000_000_000;
/// 25 December 2026, 00:00 in UTC.
const NOW: i64 = 1_798_156_800_000;

fn local(hour: u32, minute: u32, second: u32) -> Option<TakenDay> {
    let day = NaiveDate::from_ymd_opt(2025, 6, 15).unwrap();
    Some(TakenDay::Local(day.and_hms_opt(hour, minute, second).unwrap()))
}

/// A TIFF block with an EXIF directory that holds these texts.
fn tiff(little: bool, texts: &[(u16, &str)]) -> Vec<u8> {
    let n16 = |v: u16| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let n32 = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
    let mut out = if little { b"II*\0".to_vec() } else { b"MM\0*".to_vec() };
    out.extend(n32(8));
    // The first directory, at 8: only the pointer to that of EXIF, at 26.
    out.extend(n16(1));
    out.extend(n16(EXIF_DIRECTORY));
    out.extend(n16(4));
    out.extend(n32(1));
    out.extend(n32(26));
    out.extend(n32(0));
    out.extend(n16(texts.len() as u16));
    let mut at = 26 + 2 + texts.len() * 12 + 4;
    for (tag, text) in texts {
        out.extend(n16(*tag));
        out.extend(n16(2));
        out.extend(n32(text.len() as u32 + 1));
        out.extend(n32(at as u32));
        at += text.len() + 1;
    }
    out.extend(n32(0));
    for (_, text) in texts {
        out.extend(text.as_bytes());
        out.push(0);
    }
    out
}

fn jpeg(tiff: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 1, 2, 0xFF, 0xE1];
    out.extend(((2 + EXIF_MARK.len() + tiff.len()) as u16).to_be_bytes());
    out.extend(EXIF_MARK);
    out.extend(tiff);
    out.extend([0xFF, 0xDA, 0, 2]);
    out
}

fn boxed(kind: &[u8; 4], content: &[u8]) -> Vec<u8> {
    let mut out = (content.len() as u32 + 8).to_be_bytes().to_vec();
    out.extend(kind);
    out.extend(content);
    out
}

fn moov(version: u8, seconds: u64) -> Vec<u8> {
    let mut clock = vec![version, 0, 0, 0];
    if version == 0 {
        clock.extend((seconds as u32).to_be_bytes());
    } else {
        clock.extend(seconds.to_be_bytes());
    }
    clock.extend([0u8; 24]);
    boxed(b"moov", &[boxed(b"free", b"x"), boxed(b"mvhd", &clock)].concat())
}

fn since_1904(ms: i64) -> u64 {
    (ms / 1000 + SECONDS_1904_TO_1970) as u64
}

#[test]
fn a_jpeg_without_an_offset_has_a_clock_time_in_both_byte_orders() {
    for little in [true, false] {
        let photo = jpeg(&tiff(little, &[(DATE_TIME_ORIGINAL, "2025:06:15 15:06:40")]));
        assert_eq!(from_head(&photo, NOW), local(15, 6, 40));
    }
}

#[test]
fn a_jpeg_with_an_offset_has_a_moment_in_both_byte_orders() {
    for little in [true, false] {
        for (date, offset) in [
            (DATE_TIME_ORIGINAL, OFFSET_TIME_ORIGINAL),
            (CREATE_DATE, OFFSET_TIME_DIGITIZED),
        ] {
            let ahead = jpeg(&tiff(little, &[(date, "2025:06:15 17:06:40"), (offset, "+02:00")]));
            assert_eq!(from_head(&ahead, NOW), Some(TakenDay::At(TAKEN)));
            let behind = jpeg(&tiff(little, &[(date, "2025:06:15 11:36:40"), (offset, "-03:30")]));
            assert_eq!(from_head(&behind, NOW), Some(TakenDay::At(TAKEN)));
        }
    }
}

#[test]
fn the_day_it_was_taken_goes_before_the_day_it_was_made_and_never_the_day_it_was_changed() {
    let both = tiff(
        true,
        &[
            (CREATE_DATE, "2025:06:16 10:00:00"),
            (DATE_TIME_ORIGINAL, "2025:06:15 15:06:40"),
        ],
    );
    assert_eq!(from_head(&both, NOW), local(15, 6, 40));
    let empty = tiff(
        true,
        &[
            (DATE_TIME_ORIGINAL, "0000:00:00 00:00:00"),
            (CREATE_DATE, "2025:06:15 15:06:40"),
        ],
    );
    assert_eq!(from_head(&empty, NOW), local(15, 6, 40));
    assert_eq!(from_head(&tiff(true, &[(0x0132, "2025:06:15 15:06:40")]), NOW), None);
}

#[test]
fn a_day_before_1970_or_after_tomorrow_is_none() {
    for date in ["1969:12:31 23:59:59", "2026:12:26 00:00:01", "2025:02:30 10:00:00"] {
        assert_eq!(
            from_head(&tiff(true, &[(DATE_TIME_ORIGINAL, date)]), NOW),
            None,
            "{date}"
        );
    }
}

#[test]
fn a_heic_has_its_day_behind_the_first_mark_with_a_tiff_block() {
    let mut photo = boxed(b"ftyp", b"heic\0\0\0\0");
    photo.extend(b"Exif\0\0no block");
    photo.extend(EXIF_MARK);
    photo.extend(tiff(false, &[(DATE_TIME_ORIGINAL, "2025:06:15 15:06:40")]));
    assert!(!is_video_head(&photo));
    assert_eq!(from_head(&photo, NOW), local(15, 6, 40));
    photo[8..12].copy_from_slice(b"isom");
    assert!(is_video_head(&photo));
    assert_eq!(from_head(&photo, NOW), None);
}

#[test]
fn bytes_that_are_cut_off_or_damaged_never_panic() {
    let photo = jpeg(&tiff(
        true,
        &[
            (DATE_TIME_ORIGINAL, "2025:06:15 17:06:40"),
            (OFFSET_TIME_ORIGINAL, "+02:00"),
        ],
    ));
    // Without its last four bytes only the picture is gone.
    assert_eq!(from_head(&photo[..photo.len() - 4], NOW), Some(TakenDay::At(TAKEN)));
    assert_eq!(from_head(&photo[..60], NOW), None);
    let film = moov(0, since_1904(TAKEN));
    for whole in [&photo, &film] {
        for at in 0..whole.len() {
            let _ = (from_head(&whole[..at], NOW), from_moov(&whole[..at], NOW));
            for value in [0, 1, 0xFF] {
                let mut damaged = whole.clone();
                damaged[at] = value;
                let _ = (from_head(&damaged, NOW), from_moov(&damaged, NOW));
            }
        }
    }
}

#[test]
fn a_video_has_the_moment_of_its_clock() {
    for version in [0, 1] {
        assert_eq!(
            from_moov(&moov(version, since_1904(TAKEN)), NOW),
            Some(TakenDay::At(TAKEN))
        );
        assert_eq!(from_moov(&moov(version, 0), NOW), None);
    }
    assert_eq!(from_moov(&moov(1, u64::MAX), NOW), None);
    // A box with its size in 64 bits.
    let small = moov(0, since_1904(TAKEN));
    let mut large = 1u32.to_be_bytes().to_vec();
    large.extend(b"moov");
    large.extend((small.len() as u64 + 8).to_be_bytes());
    large.extend(&small[8..]);
    assert_eq!(from_moov(&large, NOW), Some(TakenDay::At(TAKEN)));
}

#[test]
fn a_file_name_has_a_day() {
    for (name, day) in [
        ("IMG_20250615_150640.jpg", local(15, 6, 40)),
        ("20250615_150640.jpg", local(15, 6, 40)),
        ("VID-20250615-WA0001.mp4", local(12, 0, 0)),
        ("Screenshot_20250615-150640.png", local(15, 6, 40)),
        ("2025-06-15 15.06.40.jpg", local(15, 6, 40)),
        ("2025-06-15-15-06-40.jpg", local(15, 6, 40)),
        ("Screenshot 2025-06-15 at 15.06.40.png", local(15, 6, 40)),
        ("Screenshot 2025-06-15 at 3.06.40\u{202f}PM.png", local(15, 6, 40)),
        ("Screenshot 2025-06-15 at 12.06.40 AM.png", local(0, 6, 40)),
        ("PXL_20250615_150640.jpg", Some(TakenDay::At(TAKEN))),
        ("PXL_20250615_150640123.jpg", Some(TakenDay::At(TAKEN))),
        ("IMG_20250615_0001.jpg", local(12, 0, 0)),
        ("12345678901234.jpg", None),
        ("20251345_000000.jpg", None),
        ("20270615_150640.jpg", None),
        ("été.jpg", None),
        ("", None),
    ] {
        assert_eq!(from_name(name, NOW), day, "{name}");
    }
}

#[test]
fn a_video_on_disk_is_read_past_its_pictures() {
    let path = std::env::temp_dir().join(format!("beebeeb-taken-day-{}.mp4", std::process::id()));
    let film = [
        boxed(b"ftyp", b"isom\0\0\0\0"),
        boxed(b"mdat", &vec![0u8; HEAD_BYTES + 10]),
        moov(0, since_1904(TAKEN)),
    ]
    .concat();
    std::fs::write(&path, film).unwrap();
    let day = of_file(&path, "20240101_000000.mp4");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(day, Some(TAKEN));
    assert_eq!(of_file(&path, "20250615_150640.mp4"), None);
}
