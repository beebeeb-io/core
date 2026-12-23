//! Sending a file between two devices, for Swift (`beebeeb_core::transfer`, the derivations web uses).
//! Thin: no rule lives here. `session_id` is the server's UUID text. The private key, the shared secret and the
//! transfer key stay in Rust.
use std::sync::{Arc, Mutex};

use beebeeb_core::transfer;
use zeroize::Zeroizing;

use crate::CryptoError;

enum Stage {
    Fresh(transfer::TransferKeypair),
    Agreed(Zeroizing<[u8; 32]>),
    Spent,
}

/// One side of one transfer, with a key pair of its own. It is for sending a file from one device to
/// another, not for account keys.
#[derive(uniffi::Object)]
pub struct LinkingSession {
    public_key: [u8; 32],
    stage: Mutex<Stage>,
}

fn invalid(detail: &str) -> CryptoError {
    CryptoError::InvalidInput { detail: detail.into() }
}

#[uniffi::export]
impl LinkingSession {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        let pair = transfer::generate_keypair();
        Arc::new(Self {
            public_key: pair.public.to_bytes(),
            stage: Mutex::new(Stage::Fresh(pair)),
        })
    }

    /// What goes to the other device.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    /// Agrees with the other device's key and answers the four words both devices show and a
    /// person compares. Once per session.
    pub fn agree(&self, their_public: Vec<u8>, session_id: String) -> Result<Vec<String>, CryptoError> {
        let theirs =
            <[u8; 32]>::try_from(their_public.as_slice()).map_err(|_| invalid("their key must be 32 bytes"))?;
        let salt = transfer::session_salt(&session_id).ok_or_else(|| invalid("session_id must be a UUID"))?;
        let mut stage = self.stage.lock().map_err(|_| invalid("this session is over"))?;
        let Stage::Fresh(pair) = std::mem::replace(&mut *stage, Stage::Spent) else {
            return Err(invalid("this session has agreed already"));
        };
        let shared =
            transfer::shared_secret_with(pair.secret, theirs).map_err(|_| invalid("their key is not usable"))?;
        let words = transfer::sas_to_words(&transfer::derive_sas(&shared, &salt)).to_vec();
        *stage = Stage::Agreed(Zeroizing::new(transfer::derive_transfer_key(&shared, &salt)));
        Ok(words)
    }

    /// Opens what the other device sealed (`nonce || ciphertext`), after [`Self::agree`].
    pub fn open(&self, sealed: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
        let stage = self.stage.lock().map_err(|_| invalid("this session is over"))?;
        let Stage::Agreed(key) = &*stage else {
            return Err(invalid("nothing is agreed yet"));
        };
        Ok(transfer::decrypt_transfer(key, &sealed)?)
    }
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
