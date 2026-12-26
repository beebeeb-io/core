//! The two items an app leaves: the card, which says who is signed in, and the handover, which opens
//! the account. Their JSON is shared with the Swift apps, name for name.
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use beebeeb_core::CoreError;
use beebeeb_core::device_seal::{DEVICE_SECRET_LEN, open_master_key, seal_master_key};
use beebeeb_core::kdf::MasterKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 1 January 2001 UTC in seconds since 1970: where `at` starts to count.
const REFERENCE_DATE: f64 = 978_307_200.0;

/// Who is signed in in `app`. Unknown fields are ignored, what is missing is left out.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Card {
    /// The bundle id of the app.
    pub app: String,
    pub name: String,
    pub origin: String,
    pub user_id: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_name: Option<String>,
    /// The id of the session, not the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(serialize_with = "in_capitals")]
    pub stamp: Uuid,
    /// Seconds since 1 January 2001 UTC.
    pub at: f64,
    /// [`mark`] of the token beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
}

/// What opens the account. Never outside its own item, never in a print, wiped on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Handover {
    pub user_id: String,
    pub origin: String,
    pub token: String,
    pub key: StoredKey,
}

/// The master key, sealed for this device, beside the secret that opens the seal.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct StoredKey {
    pub secret: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<Bytes>,
    /// Only in an item of an older version, which has no `seal`. Not opened here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Bytes>,
}

/// Bytes that are base64 with padding in the JSON. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(STANDARD.encode(&self.0)))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        // The reason names no byte of what stood there.
        STANDARD
            .decode(text.as_bytes())
            .map(Self)
            .map_err(|_| serde::de::Error::custom("not base64"))
    }
}

fn in_capitals<S: Serializer>(stamp: &Uuid, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(stamp.hyphenated().encode_upper(&mut Uuid::encode_buffer()))
}

impl Handover {
    pub fn new(master: &MasterKey, user_id: &str, origin: &str, token: &str) -> Result<Self, CoreError> {
        let (secret, sealed) = seal(master, user_id)?;
        Ok(Self {
            user_id: user_id.to_owned(),
            origin: origin.to_owned(),
            token: token.to_owned(),
            key: StoredKey {
                secret: Bytes(secret.to_vec()),
                seal: Some(Bytes(sealed)),
                blob: None,
            },
        })
    }

    /// The JSON, in a buffer that is large enough from the start: one that grows leaves copies.
    pub fn encode(&self) -> Option<Zeroizing<Vec<u8>>> {
        let room = 1024 + 2 * (self.user_id.len() + self.origin.len() + self.token.len());
        let mut json: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(room));
        serde_json::to_writer(&mut *json, self).ok()?;
        Some(json)
    }

    /// The key behind the seal. `None` without a seal, or when it does not open for this account.
    pub fn master(&self) -> Option<MasterKey> {
        let sealed = self.key.seal.as_ref()?;
        open(&self.key.secret.0, &sealed.0, &self.user_id).ok()
    }
}

/// The moment of now, as `at` counts it.
pub(crate) fn now() -> f64 {
    let since_1970 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |passed| passed.as_secs_f64());
    since_1970 - REFERENCE_DATE
}

/// Tells which token lies beside a card, and says nothing about the token.
pub(crate) fn mark(token: &str) -> String {
    STANDARD.encode(&Sha256::digest(token.as_bytes())[..8])
}

/// `scheme://host:port` in lower case, always with the port: a test version never continues with an
/// account of another server. `None` for what is no address of a server.
pub fn origin(address: &str) -> Option<String> {
    let url = Url::parse(address).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().filter(|host| !host.is_empty())?.to_ascii_lowercase();
    // Swift gives an IPv6 address without its brackets.
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port().unwrap_or(if scheme == "http" { 80 } else { 443 });
    Some(format!("{scheme}://{host}:{port}"))
}

/// Seals `master` for this device and one account: a fresh random secret, and the seal it opens.
pub fn seal(master: &MasterKey, user_id: &str) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CoreError> {
    let mut secret = Zeroizing::new([0u8; DEVICE_SECRET_LEN]);
    getrandom::fill(&mut *secret).map_err(|e| CoreError::Encryption(format!("OS randomness unavailable: {e}")))?;
    let sealed = seal_master_key(master, &*secret, &user_id.to_lowercase())?;
    Ok((secret, sealed))
}

/// Opens what [`seal`] made, for the same account.
pub fn open(secret: &[u8], seal: &[u8], user_id: &str) -> Result<MasterKey, CoreError> {
    open_master_key(seal, secret, &user_id.to_lowercase())
}
