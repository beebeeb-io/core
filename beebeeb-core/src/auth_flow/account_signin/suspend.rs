//! A redirect sign-in that survives the trip to the account page (a web page is reloaded by it).
//!
//! [`SignIn::suspend`] seals what the flow needs to take the callback (the PKCE verifier, the handoff
//! key pair, the device code) under a 32-byte key the host keeps apart from the blob (AES-256-GCM, the
//! protocol label as AAD) and hands back one opaque string. [`SignIn::resume`] opens it again, once the
//! host gives the key. The password and the account key are never in it: it holds only what the new
//! device made for this one request. Nothing here logs a value.
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{AuthFlowError, SignIn, wire};
use crate::device_link::NewDeviceLink;

pub(crate) const SUSPEND_AAD: &[u8] = b"beebeeb.account-signin.suspend.v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_BLOB: usize = 4096;
/// The longest state whose blob is not over [`MAX_BLOB`].
const MAX_PLAIN: usize = MAX_BLOB / 4 * 3 - NONCE_LEN - TAG_LEN;

/// Its secrets are wiped on drop.
#[derive(Serialize, Deserialize)]
struct Saved {
    client_id: String,
    account_origin: String,
    redirect_uri: String,
    pkce_verifier: String,
    handoff_id: String,
    device_name: String,
    private: String,
    typed_code: String,
    scan_secret: String,
    device_code: String,
    interval: u64,
}

impl Drop for Saved {
    fn drop(&mut self) {
        self.pkce_verifier.zeroize();
        self.private.zeroize();
        self.typed_code.zeroize();
        self.scan_secret.zeroize();
        self.device_code.zeroize();
    }
}

fn refused() -> AuthFlowError {
    AuthFlowError::InvalidInput("suspended sign-in")
}

fn secret32(field: &str) -> Result<Zeroizing<[u8; 32]>, AuthFlowError> {
    let bytes = wire::dec(field).filter(|b| b.len() == 32).ok_or_else(refused)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

impl SignIn {
    /// Seal this sign-in for the trip. Only a redirect sign-in that was started (`on_started` done) and
    /// has not taken its callback can be suspended; the flow itself stays usable.
    pub fn suspend(&self, seal_key: &[u8; 32]) -> Result<String, AuthFlowError> {
        let (Some(uri), Some(verifier), Some(link), Some(device_code)) = (
            self.redirect_uri.as_ref(),
            self.pkce_verifier.as_ref(),
            self.link.as_ref(),
            self.device_code.as_ref(),
        ) else {
            return Err(AuthFlowError::WrongState);
        };
        if self.finished || self.redirect_code.is_some() || self.receiver.is_some() {
            return Err(AuthFlowError::WrongState);
        }
        let (private, typed_code, scan_secret) = link.secret_parts();
        let saved = Saved {
            client_id: self.client_id.clone(),
            account_origin: self.account_origin.clone(),
            redirect_uri: uri.clone(),
            pkce_verifier: verifier.as_str().to_owned(),
            handoff_id: wire::enc(&self.handoff_id),
            device_name: link.device_name().to_owned(),
            private: wire::enc(private),
            typed_code: typed_code.to_owned(),
            scan_secret: wire::enc(scan_secret),
            device_code: device_code.as_str().to_owned(),
            interval: self.interval,
        };
        // A buffer that never grows: growing would leave the old one behind.
        let mut plain = Zeroizing::new(vec![0u8; MAX_PLAIN]);
        let mut free: &mut [u8] = &mut plain;
        serde_json::to_writer(&mut free, &saved).map_err(|_| AuthFlowError::Protocol("suspend"))?;
        let len = MAX_PLAIN - free.len();
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| AuthFlowError::Protocol("os randomness unavailable"))?;
        let cipher = Aes256Gcm::new_from_slice(seal_key).map_err(|_| AuthFlowError::Protocol("suspend"))?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain[..len],
                    aad: SUSPEND_AAD,
                },
            )
            .map_err(|_| AuthFlowError::Protocol("suspend"))?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&sealed);
        Ok(wire::enc(&blob))
    }

    /// Open a blob from [`Self::suspend`]: the flow as it was, ready for [`Self::finish_redirect`]. A wrong
    /// key, a changed blob or a blob that is not one is refused alike.
    pub fn resume(blob: &str, seal_key: &[u8; 32]) -> Result<SignIn, AuthFlowError> {
        if blob.len() > MAX_BLOB {
            return Err(refused());
        }
        let raw = wire::dec(blob).ok_or_else(refused)?;
        if raw.len() <= NONCE_LEN {
            return Err(refused());
        }
        let (nonce, sealed) = raw.split_at(NONCE_LEN);
        let cipher = Aes256Gcm::new_from_slice(seal_key).map_err(|_| refused())?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: SUSPEND_AAD,
                    },
                )
                .map_err(|_| refused())?,
        );
        let saved: Saved = serde_json::from_slice(&plain).map_err(|_| refused())?;
        let handoff_id = wire::dec_array::<16>(&saved.handoff_id).ok_or_else(refused)?;
        let private = secret32(&saved.private)?;
        let scan_secret = secret32(&saved.scan_secret)?;
        if saved.redirect_uri.is_empty() || saved.pkce_verifier.is_empty() || saved.device_code.is_empty() {
            return Err(refused());
        }
        let link = NewDeviceLink::from_parts(
            handoff_id,
            saved.device_name.clone(),
            &private,
            saved.typed_code.clone(),
            &scan_secret,
        );
        Ok(SignIn {
            client_id: saved.client_id.clone(),
            account_origin: saved.account_origin.clone(),
            redirect_uri: Some(saved.redirect_uri.clone()),
            pkce_verifier: Some(Zeroizing::new(saved.pkce_verifier.clone())),
            handoff_id,
            link: Some(link),
            receiver: None,
            pake_answer: None,
            device_code: Some(Zeroizing::new(saved.device_code.clone())),
            redirect_code: None,
            interval: saved.interval,
            finished: false,
        })
    }
}
