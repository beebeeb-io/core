//! The export of andOTP, plain or encrypted.

use super::Parsed;
use crate::OtpError;

pub(super) fn sniff(_bytes: &[u8]) -> bool {
    false
}

pub(super) fn read(_bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    Err(OtpError::NotRecognized)
}

/// Whether the file may be an export of andOTP that is locked with a password.
pub(super) fn could_be_locked(_bytes: &[u8]) -> bool {
    false
}

pub(super) fn read_locked(_bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    Err(OtpError::NotRecognized)
}
