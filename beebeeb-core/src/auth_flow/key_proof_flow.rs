//! Proving to the server that this session holds the account's master key ([`crate::key_proof`]).
//!
//! ```text
//! KeyProof::start(master) ──► POST /api/v1/auth/key-proof/start
//!   on_response ◄── {session_id, account_id, nonce, server_public_key}
//!               ──► POST /api/v1/auth/key-proof/finish {response}
//!   on_response ◄── {key_state: "proven"}  → KeyProofStep::Proven
//! ```
//!
//! The proof is bound to the 16 bytes of the session id and of the account id, not to their text.
//! A challenge is good for one answer within a minute; a new try is a new flow.
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use serde_json::{Value, json};

use super::key_copy::{session_refusal, signed_out};
use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};
use crate::kdf::MasterKey;
use crate::key_proof::{KeyProofBinding, KeyProofChallenge, answer_challenge};

pub const KEY_PROOF_START_PATH: &str = "/api/v1/auth/key-proof/start";
pub const KEY_PROOF_FINISH_PATH: &str = "/api/v1/auth/key-proof/finish";

enum Stage {
    AwaitChallenge(MasterKey),
    AwaitVerdict,
    Done,
}

/// One proof. The key is wiped once the answer is made, and on every error.
pub struct KeyProof {
    stage: Stage,
}

pub enum KeyProofStep {
    Send(HttpRequest),
    /// The session is proven.
    Proven,
}

fn uuid_field(resp: &HttpResponse, key: &str) -> Result<uuid::Uuid, AuthFlowError> {
    uuid::Uuid::parse_str(resp.str_field(key)?).map_err(|_| AuthFlowError::Protocol("invalid id"))
}

fn bytes_field(resp: &HttpResponse, key: &str) -> Result<[u8; 32], AuthFlowError> {
    STANDARD_NO_PAD
        .decode(resp.str_field(key)?)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AuthFlowError::Protocol("invalid challenge"))
}

fn refusal(resp: &HttpResponse) -> AuthFlowError {
    match resp.error_code() {
        Some("key_binding_missing") => AuthFlowError::KeyBindingMissing,
        _ => session_refusal(resp),
    }
}

impl KeyProof {
    pub fn start(master: MasterKey) -> (Self, HttpRequest) {
        (
            Self {
                stage: Stage::AwaitChallenge(master),
            },
            HttpRequest::post(KEY_PROOF_START_PATH, json!({}), RequestAuth::Session),
        )
    }

    pub fn on_response(&mut self, resp: HttpResponse) -> Result<KeyProofStep, AuthFlowError> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::AwaitChallenge(master) => {
                if !resp.ok() {
                    return Err(refusal(&resp));
                }
                let session_id = uuid_field(&resp, "session_id")?;
                let account_id = uuid_field(&resp, "account_id")?;
                let challenge = KeyProofChallenge::from_parts(
                    bytes_field(&resp, "nonce")?,
                    bytes_field(&resp, "server_public_key")?,
                );
                let proof = answer_challenge(
                    &master,
                    KeyProofBinding::Session {
                        session_id: session_id.as_bytes(),
                        account_id: account_id.as_bytes(),
                    },
                    &challenge,
                )
                .map_err(|_| AuthFlowError::Protocol("invalid challenge"))?;
                self.stage = Stage::AwaitVerdict;
                Ok(KeyProofStep::Send(HttpRequest::post(
                    KEY_PROOF_FINISH_PATH,
                    json!({ "response": STANDARD_NO_PAD.encode(proof.as_bytes()) }),
                    RequestAuth::Session,
                )))
            }
            Stage::AwaitVerdict => {
                if resp.ok() {
                    return match resp.body.get("key_state").and_then(Value::as_str) {
                        Some("proven") => Ok(KeyProofStep::Proven),
                        _ => Err(AuthFlowError::Protocol("key_state")),
                    };
                }
                // The session was good a moment ago, on the start: a plain 401 here is the server's
                // answer to a wrong proof.
                let wrong_proof = resp.status == 401 && !signed_out(&resp);
                if wrong_proof || resp.error_code() == Some("key_proof_failed") {
                    return Err(AuthFlowError::PhraseNotAccepted);
                }
                Err(refusal(&resp))
            }
            Stage::Done => Err(AuthFlowError::WrongState),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_proof::{KeyProofResponse, create_challenge};
    use crate::opaque::{derive_x25519_private, derive_x25519_public};

    const SESSION: &str = "5b1f0c3e-7a42-4d19-8c55-2f6e9a0b7d11";
    const ACCOUNT: &str = "0b3c7a52-5d0e-4f1a-9d2e-1c6f3a8b9e01";

    fn master() -> MasterKey {
        MasterKey::from_bytes([0x41; 32])
    }

    fn challenge_answer(challenge: &KeyProofChallenge) -> HttpResponse {
        HttpResponse::new(
            200,
            json!({
                "session_id": SESSION,
                "account_id": ACCOUNT,
                "nonce": STANDARD_NO_PAD.encode(challenge.nonce()),
                "server_public_key": STANDARD_NO_PAD.encode(challenge.server_public()),
                "expires_in_seconds": 60,
            }),
        )
    }

    /// A flow whose answer is sent, waiting for the verdict.
    fn answered() -> KeyProof {
        let (challenge, _) = create_challenge().unwrap();
        let (mut flow, _) = KeyProof::start(master());
        flow.on_response(challenge_answer(&challenge)).unwrap();
        flow
    }

    #[test]
    fn the_answer_proves_the_key_over_the_bytes_of_both_ids() {
        let (challenge, verifier) = create_challenge().unwrap();
        let (mut flow, start) = KeyProof::start(master());
        assert_eq!(
            (start.method.as_str(), start.path.as_str(), start.auth),
            ("POST", KEY_PROOF_START_PATH, RequestAuth::Session)
        );
        let KeyProofStep::Send(finish) = flow.on_response(challenge_answer(&challenge)).unwrap() else {
            panic!("expected the finish request")
        };
        assert_eq!(finish.path, KEY_PROOF_FINISH_PATH);
        let body = finish.body.unwrap();
        let tag: [u8; 32] = STANDARD_NO_PAD
            .decode(body["response"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        verifier
            .verify(
                &derive_x25519_public(&derive_x25519_private(&master())),
                KeyProofBinding::Session {
                    session_id: uuid::Uuid::parse_str(SESSION).unwrap().as_bytes(),
                    account_id: uuid::Uuid::parse_str(ACCOUNT).unwrap().as_bytes(),
                },
                &KeyProofResponse::from_bytes(tag),
            )
            .unwrap();
        let proven = HttpResponse::new(200, json!({ "key_state": "proven" }));
        assert!(matches!(flow.on_response(proven.clone()), Ok(KeyProofStep::Proven)));
        assert_eq!(flow.on_response(proven).err(), Some(AuthFlowError::WrongState));
    }

    #[test]
    fn a_wrong_key_a_missing_public_key_and_an_ended_session_are_told_apart() {
        let missing = || HttpResponse::new(409, json!({ "error": "key_binding_missing" }));
        let unauthorized = || HttpResponse::new(401, json!({ "error": "unauthorized" }));
        let revoked = || HttpResponse::new(401, json!({ "error": "device_revoked" }));

        let on_start = |resp| KeyProof::start(master()).0.on_response(resp).err();
        assert_eq!(on_start(missing()), Some(AuthFlowError::KeyBindingMissing));
        assert_eq!(on_start(unauthorized()), Some(AuthFlowError::Server { status: 401 }));

        let on_finish = |resp| answered().on_response(resp).err();
        assert_eq!(on_finish(unauthorized()), Some(AuthFlowError::PhraseNotAccepted));
        assert_eq!(on_finish(missing()), Some(AuthFlowError::KeyBindingMissing));
        assert_eq!(on_finish(revoked()), Some(AuthFlowError::Server { status: 401 }));
        assert_eq!(
            on_finish(HttpResponse::new(403, json!({ "error": "email_code_required" }))),
            Some(AuthFlowError::Server { status: 403 })
        );
    }
}
