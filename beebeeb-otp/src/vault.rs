//! The vault: one encrypted file that several processes use at once.

use crate::OtpError;
use crate::item::VaultData;

/// The open vault.
pub struct OtpVault {}

impl OtpVault {
    /// Looks at what this process has read last; `refresh` brings it up to date.
    pub(crate) fn look<T>(&self, _look: impl FnOnce(&VaultData) -> T) -> Result<T, OtpError> {
        Err(OtpError::internal("not written yet"))
    }

    /// Takes the lock, reads what is in the file now, changes it and saves it in one step.
    /// When `change` fails nothing is saved. Never call it inside `look` or itself.
    pub(crate) fn with_data<T>(
        &self,
        _change: impl FnOnce(&mut VaultData) -> Result<T, OtpError>,
    ) -> Result<T, OtpError> {
        Err(OtpError::internal("not written yet"))
    }
}
