//! The export of Bitwarden Authenticator.

use super::Parsed;
use crate::OtpError;

pub(super) fn sniff(_bytes: &[u8]) -> bool {
    false
}

pub(super) fn read(_bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    Err(OtpError::NotRecognized)
}
