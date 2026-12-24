//! `beebeeb_core::key_owner` for Swift and Kotlin: whose key is this.

use std::sync::Arc;

use beebeeb_core::key_owner as core;

use crate::auth_flow::{AuthHttpRequest, AuthHttpResponse, into, out};
use crate::{CryptoError, MasterKeyHandle};

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum KeyOwnerCheck {
    Bound,
    Unbound,
    OtherAccount,
}

impl From<KeyOwnerCheck> for core::KeyOwnerCheck {
    fn from(check: KeyOwnerCheck) -> Self {
        match check {
            KeyOwnerCheck::Bound => Self::Bound,
            KeyOwnerCheck::Unbound => Self::Unbound,
            KeyOwnerCheck::OtherAccount => Self::OtherAccount,
        }
    }
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum KeyOwnerProof {
    RecoveryCheck,
    PublicKeyOnly,
}

#[derive(uniffi::Enum)]
pub enum KeyOwnerVerdict {
    Match { backfill: Option<AuthHttpRequest> },
    Mismatch,
    Unverifiable,
    Unreachable,
    AskPublicKey,
}

#[uniffi::export]
pub fn key_owner_check(stored_owner: Option<String>, session_user: String) -> KeyOwnerCheck {
    match core::check(stored_owner.as_deref(), &session_user) {
        core::KeyOwnerCheck::Bound => KeyOwnerCheck::Bound,
        core::KeyOwnerCheck::Unbound => KeyOwnerCheck::Unbound,
        core::KeyOwnerCheck::OtherAccount => KeyOwnerCheck::OtherAccount,
    }
}

#[uniffi::export]
pub fn key_owner_proof(check: KeyOwnerCheck) -> KeyOwnerProof {
    match core::proof(check.into()) {
        core::KeyOwnerProof::RecoveryCheck => KeyOwnerProof::RecoveryCheck,
        core::KeyOwnerProof::PublicKeyOnly => KeyOwnerProof::PublicKeyOnly,
    }
}

/// The request to send for `check`; the recovery check never leaves core for an unproven key.
#[uniffi::export]
pub fn key_owner_request(
    check: KeyOwnerCheck,
    key: Arc<MasterKeyHandle>,
    session_user: String,
) -> Result<AuthHttpRequest, CryptoError> {
    key.with_key(|key| out(core::request(check.into(), key, &session_user)))
}

#[uniffi::export]
pub fn key_owner_verdict(
    check: KeyOwnerCheck,
    key: Arc<MasterKeyHandle>,
    response: AuthHttpResponse,
) -> Result<KeyOwnerVerdict, CryptoError> {
    let response = into(response);
    key.with_key(|key| match core::verdict(check.into(), key, &response) {
        core::KeyOwnerVerdict::Match { backfill } => KeyOwnerVerdict::Match {
            backfill: backfill.map(out),
        },
        core::KeyOwnerVerdict::Mismatch => KeyOwnerVerdict::Mismatch,
        core::KeyOwnerVerdict::Unverifiable => KeyOwnerVerdict::Unverifiable,
        core::KeyOwnerVerdict::Unreachable => KeyOwnerVerdict::Unreachable,
        core::KeyOwnerVerdict::AskPublicKey => KeyOwnerVerdict::AskPublicKey,
    })
}
