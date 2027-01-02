//! The vault: the codes and groups on this phone, the Trash and the backup file. Sync is in `sync.rs`.

use std::sync::Arc;

use beebeeb_otp::{backup, vault};

use super::import::{OtpImport, OtpImportReport, OtpNewCode};
use super::types::{OtpCode, OtpDetails, OtpEarlier, OtpError, OtpSnapshot, OtpTile, list};
use crate::{SecretBytes, SecretString};

/// The open vault. Every call blocks; call from a background thread.
#[derive(uniffi::Object)]
pub struct OtpVault {
    pub(super) inner: Arc<vault::OtpVault>,
}

impl From<vault::OtpVault> for OtpVault {
    fn from(inner: vault::OtpVault) -> Self {
        Self { inner: Arc::new(inner) }
    }
}

#[uniffi::export]
impl OtpVault {
    /// Makes an empty vault when there is no file. A file that cannot be opened is never touched.
    #[uniffi::constructor]
    pub fn open(path: String, key: SecretBytes, device_id: String) -> Result<Arc<Self>, OtpError> {
        let vault = vault::OtpVault::open(&path, &key.into_zeroizing(), &device_id)?;
        Ok(Arc::new(vault.into()))
    }

    /// True when another process or a sync changed it.
    pub fn refresh(&self) -> Result<bool, OtpError> {
        Ok(self.inner.refresh()?)
    }

    pub fn snapshot(&self) -> OtpSnapshot {
        self.inner.snapshot().into()
    }

    // ── Codes to show ────────────────────────────────────────────────────────

    /// Every time-based code outside the Trash, with the next one.
    pub fn codes_at(&self, now_ms: i64) -> Vec<OtpCode> {
        list(self.inner.codes_at(now_ms))
    }

    /// Of a counter code: the one the next tap will give, with 0 for both times. Never show, copy or fill that one.
    pub fn code_at(&self, id: String, now_ms: i64) -> Result<OtpCode, OtpError> {
        Ok(self.inner.code_at(&id, now_ms)?.into())
    }

    /// Of a counter code: saves the new counter first, then answers.
    pub fn next_counter_code(&self, id: String) -> Result<OtpCode, OtpError> {
        Ok(self.inner.next_counter_code(&id)?.into())
    }

    /// To show, only after the person proved who they are.
    pub fn setup_key(&self, id: String) -> Result<OtpSetupKey, OtpError> {
        Ok(self.inner.setup_key(&id)?.into())
    }

    /// Every code outside the Trash as a list of `otpauth://` links, for another app. The list is not locked and holds
    /// the keys: call it only after the person proved who they are.
    pub fn export_links(&self) -> Result<Vec<u8>, OtpError> {
        // Moved out, not copied.
        Ok(std::mem::take(&mut *self.inner.export_links()?))
    }

    // ── Changing codes ───────────────────────────────────────────────────────

    /// The id of the new code. `AlreadyHere` when it is on the list, unless `even_if_known`.
    pub fn add(&self, code: Arc<OtpNewCode>, details: OtpDetails, even_if_known: bool) -> Result<String, OtpError> {
        Ok(self.inner.add(&code.inner, &details.into(), even_if_known)?)
    }

    pub fn edit(&self, id: String, details: OtpDetails) -> Result<(), OtpError> {
        Ok(self.inner.edit(&id, &details.into())?)
    }

    pub fn set_favorite(&self, id: String, on: bool) -> Result<(), OtpError> {
        Ok(self.inner.set_favorite(&id, on)?)
    }

    /// The letter and the colour of the tile; both nil gives those of the name back. A letter of more than 32 bytes or
    /// with a control character is refused with `Internal`, and nothing changes.
    pub fn set_tile(&self, id: String, tile: OtpTile) -> Result<(), OtpError> {
        Ok(self.inner.set_tile(&id, &tile.into())?)
    }

    /// `after` nil: to the top of its part.
    pub fn move_item(&self, id: String, after: Option<String>) -> Result<(), OtpError> {
        Ok(self.inner.move_item(&id, after.as_deref())?)
    }

    /// AutoFill used the code here. `site` is a host name.
    pub fn remember_site(&self, id: String, site: String) -> Result<(), OtpError> {
        Ok(self.inner.remember_site(&id, &site)?)
    }

    /// Puts this text back in its field and takes only this one off the list.
    pub fn use_earlier(&self, id: String, earlier: OtpEarlier) -> Result<(), OtpError> {
        Ok(self.inner.use_earlier(&id, &earlier.into())?)
    }

    pub fn clear_earlier(&self, id: String) -> Result<(), OtpError> {
        Ok(self.inner.clear_earlier(&id)?)
    }

    // ── Groups ───────────────────────────────────────────────────────────────

    /// The id of the new group.
    pub fn add_group(&self, name: String) -> Result<String, OtpError> {
        Ok(self.inner.add_group(&name)?)
    }

    pub fn rename_group(&self, id: String, name: String) -> Result<(), OtpError> {
        Ok(self.inner.rename_group(&id, &name)?)
    }

    /// `after` nil: to the front.
    pub fn move_group(&self, id: String, after: Option<String>) -> Result<(), OtpError> {
        Ok(self.inner.move_group(&id, after.as_deref())?)
    }

    /// Its codes stay, without a group.
    pub fn delete_group(&self, id: String) -> Result<(), OtpError> {
        Ok(self.inner.delete_group(&id)?)
    }

    pub fn set_group(&self, ids: Vec<String>, group_id: Option<String>) -> Result<(), OtpError> {
        Ok(self.inner.set_group(&ids, group_id.as_deref())?)
    }

    // ── The Trash ────────────────────────────────────────────────────────────

    pub fn move_to_trash(&self, ids: Vec<String>) -> Result<(), OtpError> {
        Ok(self.inner.move_to_trash(&ids)?)
    }

    pub fn restore(&self, ids: Vec<String>) -> Result<(), OtpError> {
        Ok(self.inner.restore(&ids)?)
    }

    /// Only what is in the Trash.
    pub fn delete_forever(&self, ids: Vec<String>) -> Result<(), OtpError> {
        Ok(self.inner.delete_forever(&ids)?)
    }

    pub fn empty_trash(&self) -> Result<(), OtpError> {
        Ok(self.inner.empty_trash()?)
    }

    /// Removes what is in the Trash for longer than 30 days and says how many. Call it when the app opens.
    pub fn clean_trash(&self) -> Result<u32, OtpError> {
        Ok(self.inner.clean_trash()?)
    }

    /// Everything on this phone, nothing on the account.
    pub fn erase_all(&self) -> Result<(), OtpError> {
        Ok(self.inner.erase_all()?)
    }

    // ── Import and backup ────────────────────────────────────────────────────

    /// Adds the picked rows, all in one write or not at all.
    pub fn import(
        &self,
        import: Arc<OtpImport>,
        picks: Vec<u32>,
        keep_groups: bool,
    ) -> Result<OtpImportReport, OtpError> {
        Ok(self.inner.import(&import.inner, &picks, keep_groups)?.into())
    }

    /// The bytes of a new backup file. Call `backup_saved` once the file is really written.
    pub fn make_backup(&self, password: SecretString) -> Result<Vec<u8>, OtpError> {
        Ok(self.inner.make_backup(&password.into_zeroizing())?)
    }

    pub fn backup_saved(&self) -> Result<(), OtpError> {
        Ok(self.inner.backup_saved()?)
    }

    pub fn backup_state(&self) -> OtpBackupState {
        self.inner.backup_state().into()
    }

    /// `account_email` is the account that is signed in here.
    pub fn account_risk(&self, account_email: Option<String>) -> OtpAccountRisk {
        self.inner.account_risk(account_email.as_deref()).into()
    }
}

/// Puts a file that cannot be opened out of the way and opens an empty vault. Only after `OtpVault.open` said
/// `WrongVaultKey` or `Damaged`, or when the phone lost the key. `keep_old`: the file stays as `<path>.unreadable`.
/// Refuses when the file does open with this key, and for `NewerVersion`.
#[uniffi::export]
pub fn otp_start_over(
    path: String,
    key: SecretBytes,
    device_id: String,
    keep_old: bool,
) -> Result<Arc<OtpVault>, OtpError> {
    let vault = vault::OtpVault::start_over(&path, &key.into_zeroizing(), &device_id, keep_old)?;
    Ok(Arc::new(vault.into()))
}

/// Whether a password is good enough for a backup file.
#[uniffi::export]
pub fn otp_check_backup_password(password: SecretString) -> OtpPasswordCheck {
    backup::check_backup_password(&password.into_zeroizing()).into()
}

#[derive(uniffi::Record)]
pub struct OtpSetupKey {
    /// Base32 in groups of four.
    pub key: SecretString,
    /// The `otpauth://` link, for the QR code.
    pub link: SecretString,
}

impl From<vault::OtpSetupKey> for OtpSetupKey {
    fn from(mut setup: vault::OtpSetupKey) -> Self {
        Self {
            key: std::mem::take(&mut *setup.key).into(),
            link: std::mem::take(&mut *setup.link).into(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpPasswordCheck {
    pub ok: bool,
    /// 0 to 4.
    pub strength: u8,
    pub min_length: u32,
}

impl From<backup::OtpPasswordCheck> for OtpPasswordCheck {
    fn from(check: backup::OtpPasswordCheck) -> Self {
        Self {
            ok: check.ok,
            strength: check.strength,
            min_length: check.min_length,
        }
    }
}

#[derive(uniffi::Record)]
pub struct OtpBackupState {
    pub last_saved_ms: Option<i64>,
    /// Codes that were added or changed since then; all of them when there is no backup file.
    pub changed_since: u32,
    /// Codes outside the Trash.
    pub codes: u32,
}

impl From<backup::OtpBackupState> for OtpBackupState {
    fn from(state: backup::OtpBackupState) -> Self {
        Self {
            last_saved_ms: state.last_saved_ms,
            changed_since: state.changed_since,
            codes: state.codes,
        }
    }
}

/// Whether losing this phone would lock the person out of their Beebeeb account.
#[derive(uniffi::Enum)]
pub enum OtpAccountRisk {
    None,
    /// The code of the account is in here and in no backup file.
    NoOtherCopy {
        id: String,
    },
}

impl From<vault::OtpAccountRisk> for OtpAccountRisk {
    fn from(risk: vault::OtpAccountRisk) -> Self {
        match risk {
            vault::OtpAccountRisk::None => Self::None,
            vault::OtpAccountRisk::NoOtherCopy { id } => Self::NoOtherCopy { id },
        }
    }
}
