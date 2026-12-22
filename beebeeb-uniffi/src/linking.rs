//! Device linking for Swift (`beebeeb_core::transfer`, the derivations web uses). Thin: no rule
//! lives here. `session_id` is the server's UUID text.
use beebeeb_core::transfer;
use zeroize::Zeroizing;

use crate::CryptoError;

fn inputs(shared_secret: Vec<u8>, session_id: &str) -> Result<(Zeroizing<[u8; 32]>, [u8; 16]), CryptoError> {
    let shared = Zeroizing::new(shared_secret);
    let shared = <[u8; 32]>::try_from(shared.as_slice()).map_err(|_| CryptoError::InvalidInput {
        detail: "shared_secret must be 32 bytes".into(),
    })?;
    let salt = transfer::session_salt(session_id).ok_or_else(|| CryptoError::InvalidInput {
        detail: "session_id must be a UUID".into(),
    })?;
    Ok((Zeroizing::new(shared), salt))
}

/// The four words both devices show and a person compares.
#[uniffi::export]
pub fn linking_words(shared_secret: Vec<u8>, session_id: String) -> Result<Vec<String>, CryptoError> {
    let (shared, salt) = inputs(shared_secret, &session_id)?;
    Ok(transfer::sas_to_words(&transfer::derive_sas(&shared, &salt)).to_vec())
}

/// The AES-256-GCM key of this transfer.
#[uniffi::export]
pub fn linking_key(shared_secret: Vec<u8>, session_id: String) -> Result<Vec<u8>, CryptoError> {
    let (shared, salt) = inputs(shared_secret, &session_id)?;
    Ok(transfer::derive_transfer_key(&shared, &salt).to_vec())
}

/// The text to show as the QR; `None` when `code` is not the server's six digits.
#[uniffi::export]
pub fn linking_payload(code: String) -> Option<String> {
    transfer::linking_payload(&code)
}

/// The six digits to join with, from a scanned or typed text; `None` when it holds none.
#[uniffi::export]
pub fn parse_linking_payload(scanned: String) -> Option<String> {
    transfer::parse_linking_payload(&scanned)
}
