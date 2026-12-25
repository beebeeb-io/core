//! `WasmAccountKey`: the account master key as an opaque handle, so no raw master key crosses into
//! JavaScript on the account page. It is opened from the password
//! copy, the 12 words or a passkey, or received from another device (`openScanned`); it seals a
//! password copy, answers key proofs and seals a handoff (`WasmScannedLink.seal`,
//! `WasmTypedApproval.sealWithAccountKey`). It has no byte getter.
//!
//! It lives at most ten minutes: after [`ACCOUNT_KEY_MAX_AGE_MS`] the first use
//! wipes it and throws `account_key_expired`. Free it as soon as it is done (`free()`, on approve,
//! leave, sign-out and hide); the key is wiped on drop.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use beebeeb_core::CoreError;
use beebeeb_core::device_link::AccountKeyMaterial;
use beebeeb_core::kdf::MasterKey;
use beebeeb_core::key_proof::KeyProofBinding;
use beebeeb_core::{opaque, passkey, password_wrap, recovery};
use wasm_bindgen::prelude::*;

use crate::device_security::answer;
use crate::web_keys::WasmProductKeys;

/// The longest a handle holds the key after it was opened: ten minutes.
pub const ACCOUNT_KEY_MAX_AGE_MS: f64 = 600_000.0;
/// Stable error text: the handle is older than ten minutes and its key was wiped. Open it again.
pub const ACCOUNT_KEY_EXPIRED: &str = "account_key_expired";
/// Stable error text: a wrong password, another account or an edited password copy (one error).
pub const PASSWORD_COPY_DID_NOT_OPEN: &str = "password_copy_did_not_open";
/// Stable error text: the 12 words are not a master key.
pub const INVALID_PHRASE: &str = "invalid_phrase";
/// Stable error text: the passkey's PRF output does not open the passkey copy.
pub const PASSKEY_DID_NOT_OPEN: &str = "passkey_did_not_open";

pub(crate) fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
    }
}

/// Whether a key opened at `opened_at_ms` is past its ten minutes (or the clock went backwards).
pub(crate) fn key_too_old(opened_at_ms: f64) -> bool {
    !(0.0..=ACCOUNT_KEY_MAX_AGE_MS).contains(&(now_ms() - opened_at_ms))
}

/// The account master key, opaque, for at most ten minutes.
#[wasm_bindgen]
pub struct WasmAccountKey {
    key: Option<MasterKey>,
    opened_at_ms: f64,
}

impl WasmAccountKey {
    pub(crate) fn new(key: MasterKey) -> Self {
        Self {
            key: Some(key),
            opened_at_ms: now_ms(),
        }
    }

    /// When the key was opened: a copy of it is no younger than the handle.
    pub(crate) fn opened_at_ms(&self) -> f64 {
        self.opened_at_ms
    }

    /// The key while the handle is younger than ten minutes; past that (or when the clock went
    /// backwards) the key is wiped here and never handed out again.
    pub(crate) fn held(&mut self) -> Result<&MasterKey, &'static str> {
        if key_too_old(self.opened_at_ms) {
            self.key = None;
        }
        self.key.as_ref().ok_or(ACCOUNT_KEY_EXPIRED)
    }

    /// The key for one core call (the account sign-in flows use it to approve).
    pub(crate) fn master_key(&mut self) -> Result<&MasterKey, JsError> {
        self.held().map_err(JsError::new)
    }

    /// A copy of the key for one core call that consumes it (a device-link seal). Crate-only:
    /// JavaScript never gets the bytes.
    pub(crate) fn account_material(&mut self) -> Result<AccountKeyMaterial, JsError> {
        let copy = MasterKey::from_bytes(*self.master_key()?.to_bytes());
        Ok(AccountKeyMaterial::from_master_key(copy))
    }

    fn open_password_copy(wrap: &[u8], password: &str, account_id: &str) -> Result<MasterKey, &'static str> {
        let wrap = password_wrap::PasswordWrap::from_bytes(wrap).map_err(|_| PASSWORD_COPY_DID_NOT_OPEN)?;
        password_wrap::open_master_key(&wrap, password, account_id).map_err(|error| match error {
            CoreError::Decryption => PASSWORD_COPY_DID_NOT_OPEN,
            _ => "password_copy_unavailable",
        })
    }
}

#[wasm_bindgen]
impl WasmAccountKey {
    /// Open the password copy (`GET /api/v1/auth/password-wrap`) with the password the person
    /// just signed in with and the account id (the lowercase user id). Throws
    /// `password_copy_did_not_open` for a wrong password, another account or an edited copy, and
    /// `password_copy_unavailable` when Argon2id could not run (memory).
    #[wasm_bindgen(js_name = fromPasswordCopy)]
    pub fn from_password_copy(wrap: &[u8], password: &str, account_id: &str) -> Result<WasmAccountKey, JsError> {
        Self::open_password_copy(wrap, password, account_id)
            .map(Self::new)
            .map_err(JsError::new)
    }

    /// Open the key from the 12 words. Throws `invalid_phrase`.
    #[wasm_bindgen(js_name = fromPhrase)]
    pub fn from_phrase(phrase: &str) -> Result<WasmAccountKey, JsError> {
        recovery::recover_from_phrase(phrase)
            .map(Self::new)
            .map_err(|_| JsError::new(INVALID_PHRASE))
    }

    /// Open the passkey copy (the escrow blob) with the passkey's PRF output
    /// (`passkeyPrfEvalInput` as `prf.eval.first`). Throws `passkey_did_not_open`.
    #[wasm_bindgen(js_name = fromPasskey)]
    pub fn from_passkey(prf_output: &[u8], blob: &[u8]) -> Result<WasmAccountKey, JsError> {
        let prf = passkey::PrfOutput::from_slice(prf_output).map_err(|_| JsError::new(PASSKEY_DID_NOT_OPEN))?;
        passkey::unwrap_vault_key(&prf, blob)
            .map(Self::new)
            .map_err(|_| JsError::new(PASSKEY_DID_NOT_OPEN))
    }

    /// Seal a fresh password copy (93 bytes) for `PUT /api/v1/auth/password-wrap`, so the next
    /// sign-in needs only the password.
    #[wasm_bindgen(js_name = toPasswordCopy)]
    pub fn seal_password_copy(&mut self, password: &str, account_id: &str) -> Result<Vec<u8>, JsError> {
        let key = self.master_key()?;
        password_wrap::wrap_master_key(key, password, account_id)
            .map(|wrap| wrap.to_bytes())
            .map_err(|_| JsError::new("password copy could not be sealed"))
    }

    /// Milliseconds this handle may still be used (0 once expired).
    #[wasm_bindgen(js_name = msLeft)]
    pub fn ms_left(&mut self) -> f64 {
        match self.held() {
            Ok(_) => (ACCOUNT_KEY_MAX_AGE_MS - (now_ms() - self.opened_at_ms)).max(0.0),
            Err(_) => 0.0,
        }
    }

    /// Answer `POST …/{id}/proof/start` for one sign-in request (`KeyProofBinding::Approval`).
    #[wasm_bindgen(js_name = answerApprovalKeyProof)]
    pub fn answer_approval_key_proof(
        &mut self,
        nonce: &[u8],
        server_public: &[u8],
        request_id: &[u8],
        account_id: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        answer(
            self.master_key()?,
            KeyProofBinding::Approval { request_id, account_id },
            nonce,
            server_public,
        )
    }

    /// Answer a session key proof (`KeyProofBinding::Session`).
    #[wasm_bindgen(js_name = answerSessionKeyProof)]
    pub fn answer_session_key_proof(
        &mut self,
        nonce: &[u8],
        server_public: &[u8],
        session_id: &[u8],
        account_id: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        answer(
            self.master_key()?,
            KeyProofBinding::Session { session_id, account_id },
            nonce,
            server_public,
        )
    }

    /// The keys of the app named by `slug` for `account_id`, as a `WasmProductKeys` handle. The
    /// master key is inside it only when `withDrive` is true; without it `driveKey()` throws
    /// `drive_not_asked`. Throws `bad_input` for a slug that cannot name an app or an empty or
    /// over-long account id, and `account_key_expired` when this handle is past its ten minutes.
    #[wasm_bindgen(js_name = productKeys)]
    pub fn product_keys(&mut self, slug: &str, account_id: &str, with_drive: bool) -> Result<WasmProductKeys, JsError> {
        crate::web_keys::product_keys(self, slug, account_id, with_drive)
    }

    /// The recovery check of this key, base64 (standard, with padding), as
    /// `AccountFlow.changePassword` and `AccountFlow.changeEmail` take it.
    #[wasm_bindgen(js_name = recoveryCheck)]
    pub fn recovery_check(&mut self) -> Result<String, JsError> {
        let check = opaque::compute_recovery_check(self.master_key()?);
        Ok(B64.encode(*check))
    }

    /// The X25519 public key for user-to-user sharing, base64 (standard, with padding), as
    /// `AccountFlow.changePassword` and `AccountFlow.changeEmail` take it.
    #[wasm_bindgen(js_name = sharingPublicKey)]
    pub fn sharing_public_key(&mut self) -> Result<String, JsError> {
        let private = opaque::derive_x25519_private(self.master_key()?);
        Ok(B64.encode(opaque::derive_x25519_public(&private)))
    }

    /// Seal a passkey copy of this key under a passkey's PRF output (32 bytes): the escrow blob
    /// `nonce(12) || ciphertext(32) || tag(16)`, for `POST /api/v1/auth/vault-key-escrow`. Throws
    /// `invalid_input` for a PRF output that is not 32 bytes.
    #[allow(clippy::wrong_self_convention)] // the name in JavaScript; `master_key` needs the handle mutable
    #[wasm_bindgen(js_name = toPasskeyCopy)]
    pub fn to_passkey_copy(&mut self, prf_output: &[u8]) -> Result<Vec<u8>, JsError> {
        let prf = passkey::PrfOutput::from_slice(prf_output).map_err(|_| JsError::new("invalid_input"))?;
        passkey::wrap_vault_key(&prf, self.master_key()?).map_err(|_| JsError::new("trouble"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_wiped_after_ten_minutes_and_on_a_clock_that_went_back() {
        let mut fresh = WasmAccountKey::new(MasterKey::from_bytes([7; 32]));
        assert!(fresh.held().is_ok());
        for opened_at in [now_ms() - ACCOUNT_KEY_MAX_AGE_MS - 1.0, now_ms() + 60_000.0] {
            let mut key = WasmAccountKey::new(MasterKey::from_bytes([7; 32]));
            key.opened_at_ms = opened_at;
            assert_eq!(key.held().err(), Some(ACCOUNT_KEY_EXPIRED));
            assert!(key.key.is_none(), "an expired key is wiped, not kept");
            key.opened_at_ms = now_ms();
            assert_eq!(key.held().err(), Some(ACCOUNT_KEY_EXPIRED), "and never comes back");
        }
    }

    #[test]
    fn a_wrong_password_and_a_short_copy_are_one_error() {
        assert_eq!(
            WasmAccountKey::open_password_copy(&[1; 10], "pw", "acct").err(),
            Some(PASSWORD_COPY_DID_NOT_OPEN)
        );
    }

    #[test]
    fn the_handle_has_no_byte_getter() {
        let source = include_str!("account_key.rs");
        let start = source.find("#[wasm_bindgen]\nimpl WasmAccountKey").unwrap();
        let body = &source[start..source.find("#[cfg(test)]").unwrap()];
        for forbidden in [
            "master_key()?.to_bytes()",
            "key.to_bytes()",
            "as_bytes()",
            "account_material()",
        ] {
            assert!(!body.contains(forbidden), "{forbidden}");
        }
    }
}
