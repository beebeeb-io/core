//! The export of Ente Auth, plain or encrypted.

use super::Parsed;
use crate::OtpError;

pub(crate) fn sniff(_bytes: &[u8]) -> bool {
    false
}

pub(crate) fn read(_bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    Err(OtpError::NotRecognized)
}
