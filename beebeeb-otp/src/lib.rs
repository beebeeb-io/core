//! Two-factor codes for the Beebeeb 2FA app: making codes, reading `otpauth://` links and the files of other apps,
//! the encrypted vault on the phone, backup files, the Trash and sync. The functions the apps see are in `README.md`.
//!
//! No network and no clock, except for the time of an edit.
#![forbid(unsafe_code)]

pub mod backup;
pub mod base32;
pub mod code;
mod edit;
pub mod error;
pub mod import;
pub mod item;
mod merge;
pub mod new_code;
pub mod pass;
mod position;
pub mod scan;
pub mod sync;
pub mod time;
mod trash;
pub mod uri;
pub mod vault;

pub use code::spaced;
pub use error::OtpError;
pub use import::{
    ImportReport as OtpImportReport, ImportRow as OtpImportRow, ImportState as OtpImportState, OtpImport,
    SkipReason as OtpSkipReason, Skipped as OtpSkipped, Source as OtpSource, read_file, sources,
};
pub use item::{
    OtpAlgorithm, OtpCode, OtpDetails, OtpEarlier, OtpGroup, OtpItem, OtpKind, OtpOptions, OtpSnapshot, OtpSyncOutcome,
    OtpSyncReport, OtpSyncState, OtpTextField, OtpTile,
};
pub use new_code::OtpNewCode;
pub use pass::{OtpPassOutcome, OtpPassRun, OtpPassStep};
pub use sync::{OtpSyncRun, OtpSyncStep};

use rand::RngCore;
use zeroize::Zeroizing;

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, OtpError>;

/// 32 random bytes for the Keychain or the Keystore.
pub fn new_vault_key() -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut key);
    key
}

/// The name of this product with `beebeeb-records`: in the addresses of the server, in the key and in every record.
pub fn records_product() -> beebeeb_records::Product {
    beebeeb_records::Product::new("twofa").expect("a fixed name that is a slug")
}

/// A random UUID. Kept where no backup and no move to another phone brings it along: see `README.md`.
pub fn new_device_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Time-based, 30 seconds, SHA-1, 6 digits.
pub fn default_options() -> OtpOptions {
    OtpOptions::default()
}
