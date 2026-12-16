//! The v3 QR: one scan carries everything (epic account-signin, I2).
//!
//! The new device shows `beebeeb-link:v3:` + unpadded base64url(handoff id (16) ‖
//! fingerprint (32) ‖ scan secret (32) ‖ canonical device name). The approver
//! scans it with its in-app scanner ([`ScannedLink::parse`]), checks the relayed
//! key against the scanned fingerprint and the relayed name against the scanned
//! name, and seals the master key ([`seal_scanned`]):
//!
//! ```text
//! key = HKDF-SHA256(ikm = X25519(approver, device) ‖ scan_secret, no salt,
//!                   info = "beebeeb/device-link/scan-seal/v3/key")
//! ct  = AES-256-GCM(key, nonce, master key (32),
//!                   aad = "beebeeb/device-link/scan-seal/v3" ‖ handoff id ‖ device key ‖ approver key)
//! wire: approver_key (32), nonce (12), ciphertext (48)
//! ```
//!
//! Unlike the v2 QR, the 32-byte scan secret stands in for the typed code: no
//! code is typed after a scan. It is in the QR only, never in anything the new
//! device or the approver sends to the relay, so a relay that swaps the device
//! key cannot open the seal even offline. The same text rides after `#` in a
//! same-device redirect (`via=redirect`), which browsers do not send to a
//! server. What remains is someone talking a person into scanning THEIR code;
//! the approver's review screen is for that.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{
    AccountKeyMaterial, MAX_DEVICE_NAME_BYTES, NONCE_LEN, NewDeviceLink, SealedAccountKeyMaterial,
    canonical_device_name, fingerprint, open_master_key, random_array, seal_master_key_with_nonce,
};
use crate::CoreError;

/// HKDF info of the scan-seal key.
pub(crate) const SCAN_KEY_INFO: &[u8] = b"beebeeb/device-link/scan-seal/v3/key";
/// AES-GCM associated-data domain of the scan seal.
pub(crate) const SCAN_AAD_DOMAIN: &[u8] = b"beebeeb/device-link/scan-seal/v3";

/// Text prefix of the v3 QR (I2). The v2 prefix ([`super::QR_PAYLOAD_PREFIX`])
/// is a different format; neither parser reads the other.
pub const QR_V3_PAYLOAD_PREFIX: &str = "beebeeb-link:v3:";
/// Bytes of the scan secret in a v3 QR.
pub const SCAN_SECRET_LEN: usize = 32;

/// Handoff id, fingerprint and scan secret, before the name.
const V3_FIXED_BYTES: usize = 16 + 32 + SCAN_SECRET_LEN;
const V3_MAX_PAYLOAD_BYTES: usize = V3_FIXED_BYTES + MAX_DEVICE_NAME_BYTES;
const V3_MAX_BODY_CHARS: usize = V3_MAX_PAYLOAD_BYTES.div_ceil(3) * 4;

/// What an approver read from a v3 QR. It exists only through [`Self::parse`]
/// over scanned text (or the text after `#` of a same-device redirect), never
/// from loose bytes. It holds the scan secret: not `Clone`, wiped on drop,
/// redacted in `Debug`.
pub struct ScannedLink {
    handoff_id: [u8; 16],
    fingerprint: [u8; 32],
    pub(super) scan_secret: Zeroizing<[u8; SCAN_SECRET_LEN]>,
    device_name: String,
}

impl std::fmt::Debug for ScannedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannedLink")
            .field("handoff_id", &self.handoff_id)
            .field("device_name", &self.device_name)
            .field("scan_secret", &"[REDACTED]")
            .finish()
    }
}

impl ScannedLink {
    /// Parse a v3 QR text. Leading and trailing ASCII white space is ignored.
    /// Anything else that is not exactly [`QR_V3_PAYLOAD_PREFIX`] plus the
    /// base64url of 80 bytes and a canonical device name is refused: another
    /// prefix (`v2` too), padding, a missing or empty name, a name that is not
    /// UTF-8, longer than [`MAX_DEVICE_NAME_BYTES`] or not in its
    /// [`canonical_device_name`] form, and an all-zero scan secret.
    pub fn parse(scanned: &str) -> Result<Self, CoreError> {
        let refused = || CoreError::InvalidInput("not a Beebeeb v3 device-link QR".into());
        let body = scanned
            .trim_matches(|c: char| c.is_ascii_whitespace())
            .strip_prefix(QR_V3_PAYLOAD_PREFIX)
            .ok_or_else(refused)?;
        if body.len() > V3_MAX_BODY_CHARS {
            return Err(refused());
        }
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(body).map_err(|_| refused())?);
        if bytes.len() <= V3_FIXED_BYTES || bytes.len() > V3_MAX_PAYLOAD_BYTES {
            return Err(refused());
        }
        let device_name = std::str::from_utf8(&bytes[V3_FIXED_BYTES..]).map_err(|_| refused())?;
        if canonical_device_name(device_name).map_err(|_| refused())? != device_name {
            return Err(refused());
        }
        let mut handoff_id = [0u8; 16];
        let mut fingerprint = [0u8; 32];
        let mut scan_secret = Zeroizing::new([0u8; SCAN_SECRET_LEN]);
        handoff_id.copy_from_slice(&bytes[..16]);
        fingerprint.copy_from_slice(&bytes[16..48]);
        scan_secret.copy_from_slice(&bytes[48..V3_FIXED_BYTES]);
        if bool::from(scan_secret.ct_eq(&[0u8; SCAN_SECRET_LEN])) {
            return Err(refused());
        }
        Ok(Self {
            handoff_id,
            fingerprint,
            scan_secret,
            device_name: device_name.to_owned(),
        })
    }

    /// The handoff id to look the request up with (`POST …/lookup {handoff_id}`).
    pub fn handoff_id(&self) -> &[u8; 16] {
        &self.handoff_id
    }

    /// The new device's canonical name as its own screen showed it. Show this
    /// name, never the relay's.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// Whether the relay reports exactly the scanned name.
    pub fn matches_relayed_name(&self, relayed_device_name: &str) -> bool {
        self.device_name == relayed_device_name
    }

    /// Whether the relayed key is the one the scanned fingerprint commits to.
    pub fn verify_public_key(&self, relayed_public_key: &[u8; 32]) -> bool {
        bool::from(fingerprint(relayed_public_key).ct_eq(&self.fingerprint))
    }
}

/// Approver side of the scan and redirect paths: check the relayed name and key
/// against the scanned QR, then seal the master key to the new device. A name
/// or key that differs is refused before anything is sealed (`InvalidInput`);
/// deny the request then. The result carries no scan secret: relay its
/// `approver_public`, `nonce` and `ciphertext`.
pub fn seal_scanned(
    scanned: &ScannedLink,
    relayed_public_key: &[u8; 32],
    relayed_device_name: &str,
    material: AccountKeyMaterial,
) -> Result<SealedAccountKeyMaterial, CoreError> {
    let approver_private = random_array::<32>()?;
    let nonce = random_array::<NONCE_LEN>()?;
    seal_scanned_with(
        scanned,
        relayed_public_key,
        relayed_device_name,
        material,
        approver_private,
        *nonce,
    )
}

pub(super) fn seal_scanned_with(
    scanned: &ScannedLink,
    relayed_public_key: &[u8; 32],
    relayed_device_name: &str,
    material: AccountKeyMaterial,
    approver_private: Zeroizing<[u8; 32]>,
    nonce: [u8; NONCE_LEN],
) -> Result<SealedAccountKeyMaterial, CoreError> {
    if !scanned.matches_relayed_name(relayed_device_name) {
        return Err(CoreError::InvalidInput(
            "the relayed device name is not the name in the scanned QR".into(),
        ));
    }
    if !scanned.verify_public_key(relayed_public_key) {
        return Err(CoreError::InvalidInput(
            "device-link public key does not match QR fingerprint".into(),
        ));
    }
    let approver_secret = StaticSecret::from(*approver_private);
    let approver_public = PublicKey::from(&approver_secret).to_bytes();
    let shared = approver_secret.diffie_hellman(&PublicKey::from(*relayed_public_key));
    if !shared.was_contributory() {
        return Err(CoreError::InvalidInput(
            "device-link recipient public key is non-contributory".into(),
        ));
    }
    let key = scan_seal_key(shared.as_bytes(), &scanned.scan_secret)?;
    let aad = scan_seal_aad(&scanned.handoff_id, relayed_public_key, &approver_public);
    let ciphertext = seal_master_key_with_nonce(&key, &material, &aad, &nonce)?;
    Ok(SealedAccountKeyMaterial {
        session_id: scanned.handoff_id,
        recipient_public: *relayed_public_key,
        approver_public,
        nonce,
        ciphertext,
    })
}

impl NewDeviceLink {
    /// The v3 QR text (I2): handoff id, fingerprint, this link's scan secret
    /// and canonical name. Show it as the QR, or put it after `#` in a
    /// same-device redirect. **Never send it to the server**: it holds the
    /// scan secret. The handoff id is this link's session id.
    pub fn qr_payload_v3(&self) -> String {
        let mut bytes = Zeroizing::new(Vec::with_capacity(V3_FIXED_BYTES + self.device_name.len()));
        bytes.extend_from_slice(&self.session_id);
        bytes.extend_from_slice(&fingerprint(&self.public));
        bytes.extend_from_slice(&self.secrets.scan_secret);
        bytes.extend_from_slice(self.device_name.as_bytes());
        format!("{QR_V3_PAYLOAD_PREFIX}{}", URL_SAFE_NO_PAD.encode(&*bytes))
    }

    /// Scan and redirect paths: consume the link and open what the approver
    /// sealed with [`seal_scanned`]. Success and failure both destroy the link.
    /// Another handoff id, another device key, a swapped approver key, a seal
    /// under another scan secret and an edited blob are all
    /// `CoreError::Decryption`.
    pub fn open_scanned(self, sealed: SealedAccountKeyMaterial) -> Result<AccountKeyMaterial, CoreError> {
        if sealed.session_id != self.session_id || sealed.recipient_public != self.public {
            return Err(CoreError::Decryption);
        }
        let secret = StaticSecret::from(self.secrets.private);
        let shared = secret.diffie_hellman(&PublicKey::from(sealed.approver_public));
        if !shared.was_contributory() {
            return Err(CoreError::Decryption);
        }
        let scan_secret = Zeroizing::new(self.secrets.scan_secret);
        let key = scan_seal_key(shared.as_bytes(), &scan_secret).map_err(|_| CoreError::Decryption)?;
        let aad = scan_seal_aad(&sealed.session_id, &sealed.recipient_public, &sealed.approver_public);
        open_master_key(&key, &sealed.nonce, &sealed.ciphertext, &aad)
    }
}

fn scan_seal_key(
    shared_secret: &[u8; 32],
    scan_secret: &[u8; SCAN_SECRET_LEN],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut input = Zeroizing::new([0u8; 32 + SCAN_SECRET_LEN]);
    input[..32].copy_from_slice(shared_secret);
    input[32..].copy_from_slice(scan_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &*input)
        .expand(SCAN_KEY_INFO, &mut *key)
        .map_err(|_| CoreError::Kdf("device-link scan key derivation failed".into()))?;
    Ok(key)
}

fn scan_seal_aad(handoff_id: &[u8; 16], device_public: &[u8; 32], approver_public: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SCAN_AAD_DOMAIN.len() + 80);
    aad.extend_from_slice(SCAN_AAD_DOMAIN);
    aad.extend_from_slice(handoff_id);
    aad.extend_from_slice(device_public);
    aad.extend_from_slice(approver_public);
    aad
}
