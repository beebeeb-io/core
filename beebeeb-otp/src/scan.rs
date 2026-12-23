//! Scanning QR codes: what a text from the camera or a picture is, and collecting an export of several QR codes.

use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::import::{self, OtpImport, Parsed, Source, google};
use crate::{OtpError, OtpNewCode, uri};

/// Far more than all QR codes in one picture hold.
const MAX_TEXT_BYTES: usize = 128 * 1024;
/// Codes for two steps that only the app of their maker can make.
const OTHER_KINDS: [&str; 5] = ["steam://", "motp://", "phonefactor://", "oktaverify://", "otpauth-"];

/// What one text turned out to be.
#[derive(Debug, Clone)]
pub enum OtpScanResult {
    Code {
        code: OtpNewCode,
    },
    /// A part of a long export of Google Authenticator that was not here yet.
    Part {
        have: u32,
        total: u32,
    },
    /// This part again.
    Seen,
    Import {
        import: OtpImport,
    },
    NotACode {
        reason: OtpNotACode,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpNotACode {
    OtherQrCode,
    UnsupportedKind,
    /// Also for a part of an export that is damaged.
    BadKey,
    NewerExport,
}

/// Lives as long as the camera screen and remembers the parts of an export.
#[derive(Default)]
pub struct OtpScan {
    batch: Mutex<Option<google::Batch>>,
}

impl OtpScan {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the text of a QR code, or of all QR codes in a picture with one on each line. Lines that are nothing
    /// for us do not matter when another line is.
    pub fn feed(&self, text: &str) -> OtpScanResult {
        if text.len() > MAX_TEXT_BYTES {
            return not_a_code(OtpNotACode::OtherQrCode);
        }
        let (mut exports, mut links, mut other_kind) = (Vec::new(), Vec::new(), false);
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}').trim();
            if google::is_export_link(line) {
                exports.push(line);
            } else if uri::is_link(line) {
                if !links.contains(&line) {
                    links.push(line);
                }
            } else {
                other_kind |= OTHER_KINDS.iter().any(|scheme| {
                    line.get(..scheme.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
                });
            }
        }
        if !exports.is_empty() {
            self.feed_exports(&exports, &links)
        } else if !links.is_empty() {
            read_links(&links)
        } else if other_kind {
            not_a_code(OtpNotACode::UnsupportedKind)
        } else {
            not_a_code(OtpNotACode::OtherQrCode)
        }
    }

    fn feed_exports(&self, exports: &[&str], links: &[&str]) -> OtpScanResult {
        let mut slot = self.batch.lock().unwrap_or_else(PoisonError::into_inner);
        let mut whole: Vec<Parsed> = Vec::new();
        let (mut touched, mut fresh, mut newer) = (false, false, false);
        for link in exports {
            let part = match google::read_link(link) {
                Ok(part) => part,
                Err(error) => {
                    newer |= error == OtpError::NewerVersion;
                    continue;
                }
            };
            if let Some(batch) = slot.as_mut().filter(|batch| batch.fits(&part)) {
                fresh |= batch.add(part);
            } else {
                // Two whole exports in one picture: keep the first.
                if touched {
                    whole.extend(slot.as_ref().and_then(read_whole));
                }
                *slot = Some(google::Batch::new(part));
                fresh = true;
            }
            touched = true;
        }
        // A whole export stays, so that scanning it again after going back gives it again.
        if touched {
            whole.extend(slot.as_ref().and_then(read_whole));
        }

        if !whole.is_empty() {
            let mut parsed = Parsed::default();
            for part in whole {
                google::append(&mut parsed, part);
            }
            if let Ok(import) = read_list(links) {
                google::append(&mut parsed, import.parsed);
            }
            return match OtpImport::new(Source::GoogleAuthenticator, parsed) {
                Ok(import) => OtpScanResult::Import { import },
                Err(_) => not_a_code(OtpNotACode::OtherQrCode),
            };
        }
        if !links.is_empty() {
            return read_links(links);
        }
        // An export that is whole but was not read above holds more than an account does; there is nothing to wait for.
        match slot.as_ref().filter(|batch| touched && !batch.is_whole()) {
            Some(batch) if fresh => OtpScanResult::Part {
                have: batch.have(),
                total: batch.total(),
            },
            Some(_) => OtpScanResult::Seen,
            None if newer => not_a_code(OtpNotACode::NewerExport),
            None => not_a_code(OtpNotACode::BadKey),
        }
    }
}

fn read_whole(batch: &google::Batch) -> Option<Parsed> {
    if batch.is_whole() { batch.read().ok() } else { None }
}

/// One link is a code; several are a small import.
fn read_links(links: &[&str]) -> OtpScanResult {
    let Some(first) = links.first() else {
        return not_a_code(OtpNotACode::OtherQrCode);
    };
    if links.len() > 1
        && let Ok(import) = read_list(links)
        && !import.parsed.codes.is_empty()
    {
        return OtpScanResult::Import { import };
    }
    match OtpNewCode::from_link(first) {
        Ok(code) => OtpScanResult::Code { code },
        Err(OtpError::BadKey) => not_a_code(OtpNotACode::BadKey),
        Err(_) => not_a_code(OtpNotACode::UnsupportedKind),
    }
}

fn read_list(links: &[&str]) -> Result<OtpImport, OtpError> {
    let text = Zeroizing::new(links.join("\n"));
    import::read_file("", text.as_bytes(), None)
}

fn not_a_code(reason: OtpNotACode) -> OtpScanResult {
    OtpScanResult::NotACode { reason }
}
