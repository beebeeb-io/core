//! Making codes: HOTP (RFC 4226) and TOTP (RFC 6238) with SHA-1, SHA-256 or SHA-512.

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::OtpError;
use crate::item::{OtpAlgorithm, OtpCode, OtpKind, OtpOptions};
use crate::time::SECOND_MS;

pub const MIN_DIGITS: u8 = 6;
pub const MAX_DIGITS: u8 = 8;
/// One day.
pub const MAX_PERIOD_SECS: u32 = 86_400;

/// `UnsupportedOptions` for digits or a period we do not make codes with.
pub fn check_options(options: &OtpOptions) -> Result<(), OtpError> {
    let period_fits = match options.kind {
        OtpKind::Totp { period_secs } => (1..=MAX_PERIOD_SECS).contains(&period_secs),
        OtpKind::Hotp { .. } => true,
    };
    if period_fits && (MIN_DIGITS..=MAX_DIGITS).contains(&options.digits) {
        Ok(())
    } else {
        Err(OtpError::UnsupportedOptions)
    }
}

/// The code of one counter value.
pub fn hotp(secret: &[u8], algorithm: OtpAlgorithm, digits: u8, counter: u64) -> Result<String, OtpError> {
    if secret.is_empty() {
        return Err(OtpError::BadKey);
    }
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(OtpError::UnsupportedOptions);
    }
    let message = counter.to_be_bytes();
    let mac = match algorithm {
        OtpAlgorithm::Sha1 => mac::<Hmac<Sha1>>(secret, &message)?,
        OtpAlgorithm::Sha256 => mac::<Hmac<Sha256>>(secret, &message)?,
        OtpAlgorithm::Sha512 => mac::<Hmac<Sha512>>(secret, &message)?,
    };
    let offset = mac.last().map_or(0, |last| usize::from(last & 0x0f));
    let four: [u8; 4] = mac
        .get(offset..offset + 4)
        .and_then(|part| part.try_into().ok())
        .ok_or_else(|| OtpError::internal("mac length"))?;
    let number = (u32::from_be_bytes(four) & 0x7fff_ffff) % 10u32.pow(u32::from(digits));
    Ok(format!("{number:0width$}", width = usize::from(digits)))
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let mut mac = <M as Mac>::new_from_slice(key).map_err(|_| OtpError::internal("mac key"))?;
    mac.update(message);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

/// The time-based code at a moment, the one after it, and how long it is valid. The answer carries `id`.
/// A counter code has no time: this gives the code of the stored counter (the next one to use), without `next` and
/// with 0 for both times.
pub fn code_at(id: &str, secret: &[u8], options: &OtpOptions, now_ms: i64) -> Result<OtpCode, OtpError> {
    check_options(options)?;
    let make = |counter| hotp(secret, options.algorithm, options.digits, counter);
    match options.kind {
        OtpKind::Hotp { counter } => Ok(OtpCode {
            id: id.to_owned(),
            code: make(counter)?,
            next: None,
            valid_from_ms: 0,
            valid_until_ms: 0,
        }),
        OtpKind::Totp { period_secs } => {
            let period_ms = i64::from(period_secs) * SECOND_MS;
            let step = now_ms.max(0) / period_ms;
            let valid_from_ms = step * period_ms;
            let counter = step.unsigned_abs();
            Ok(OtpCode {
                id: id.to_owned(),
                code: make(counter)?,
                next: Some(make(counter + 1)?),
                valid_from_ms,
                valid_until_ms: valid_from_ms.saturating_add(period_ms),
            })
        }
    }
}

/// "482916" as "482 916", "48291673" as "4829 1673", seven digits as "482 9167". Anything else comes back as it is.
pub fn spaced(code: &str) -> String {
    let split = match code.len() {
        6 | 7 => 3,
        8 => 4,
        _ => return code.to_owned(),
    };
    match code.split_at_checked(split) {
        Some((first, rest)) if code.bytes().all(|b| b.is_ascii_digit()) => format!("{first} {rest}"),
        _ => code.to_owned(),
    }
}
