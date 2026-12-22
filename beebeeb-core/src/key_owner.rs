//! Whose key is this. A stored account key is used only for the account that owns it; these are
//! the decisions an app takes about that. The rule answers: it deletes nothing.
//!
//! The recovery check can reset the account's password, so it is sent only for a key with a
//! proven owner. Every other key is proven by comparing public keys. No answer from the server
//! is never yes and never no.

use base64::Engine;
use serde_json::json;

use crate::auth_flow::{HttpRequest, HttpResponse, RequestAuth, b64};
use crate::kdf::MasterKey;
use crate::opaque::{compute_recovery_check, derive_x25519_private, derive_x25519_public};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOwnerCheck {
    /// The stored owner is the session's account. A key derived from words typed in this attempt
    /// is checked as `Bound` too.
    Bound,
    /// No owner is recorded: the key must be proven before it is used.
    Unbound,
    /// The key belongs to another account.
    OtherAccount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOwnerProof {
    RecoveryCheck,
    PublicKeyOnly,
}

#[derive(Debug)]
pub enum KeyOwnerVerdict {
    /// The key is the account's. `backfill`, when set, is sent after it, best effort: it stores
    /// the account's recovery check if the server has none.
    Match {
        backfill: Option<HttpRequest>,
    },
    Mismatch,
    /// The server has nothing to prove the key against.
    Unverifiable,
    Unreachable,
    /// The recovery check did not settle it: check again as [`KeyOwnerCheck::Unbound`]. The first
    /// check still decides what `Unverifiable` and `Unreachable` mean: a bound key stays in use.
    AskPublicKey,
}

pub fn check(stored_owner: Option<&str>, session_user: &str) -> KeyOwnerCheck {
    match stored_owner {
        None | Some("") => KeyOwnerCheck::Unbound,
        Some(owner) if owner == session_user => KeyOwnerCheck::Bound,
        Some(_) => KeyOwnerCheck::OtherAccount,
    }
}

pub fn proof(check: KeyOwnerCheck) -> KeyOwnerProof {
    match check {
        KeyOwnerCheck::Bound => KeyOwnerProof::RecoveryCheck,
        KeyOwnerCheck::Unbound | KeyOwnerCheck::OtherAccount => KeyOwnerProof::PublicKeyOnly,
    }
}

fn recovery_check_post(path: &str, key: &MasterKey) -> HttpRequest {
    let value = b64().encode(compute_recovery_check(key).as_slice());
    HttpRequest::post(path, json!({ "recovery_check": value }), RequestAuth::Session)
}

/// The one request that answers `check`; its answer goes to [`verdict`].
pub fn request(check: KeyOwnerCheck, key: &MasterKey, session_user: &str) -> HttpRequest {
    match proof(check) {
        KeyOwnerProof::RecoveryCheck => recovery_check_post("/api/v1/auth/verify-recovery-check", key),
        KeyOwnerProof::PublicKeyOnly => {
            let user: String = session_user
                .bytes()
                .map(|byte| match byte {
                    b'-' | b'_' | b'.' | b'~' => char::from(byte).to_string(),
                    byte if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
                    byte => format!("%{byte:02X}"),
                })
                .collect();
            HttpRequest::get(format!("/api/v1/auth/public-key/{user}"), RequestAuth::Session)
        }
    }
}

pub fn verdict(check: KeyOwnerCheck, key: &MasterKey, response: &HttpResponse) -> KeyOwnerVerdict {
    if check == KeyOwnerCheck::OtherAccount {
        return KeyOwnerVerdict::Mismatch;
    }
    if proof(check) == KeyOwnerProof::RecoveryCheck {
        return match response.status {
            // The server answers a wrong key and an account without a stored check alike.
            400 => KeyOwnerVerdict::AskPublicKey,
            _ if response.ok() && response.body["valid"] == true => KeyOwnerVerdict::Match { backfill: None },
            _ => KeyOwnerVerdict::Unreachable,
        };
    }
    if response.status == 404 {
        return KeyOwnerVerdict::Unverifiable;
    }
    if !response.ok() || !response.body.is_object() {
        return KeyOwnerVerdict::Unreachable;
    }
    let server = response.body["public_key"]
        .as_str()
        .filter(|text| !text.is_empty())
        .and_then(|text| b64().decode(text).ok());
    match server {
        None => KeyOwnerVerdict::Unverifiable,
        Some(server) if server == derive_x25519_public(&derive_x25519_private(key)) => KeyOwnerVerdict::Match {
            backfill: Some(recovery_check_post("/api/v1/auth/recovery-check", key)),
        },
        Some(_) => KeyOwnerVerdict::Mismatch,
    }
}
