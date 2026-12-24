//! The JSON of the WebAuthn standard (`PublicKeyCredentialRequestOptionsJSON`, `AuthenticationResponseJSON`), for a
//! platform whose passkey call takes and gives that text, like Android's Credential Manager.
//!
//! The response can carry the passkey's PRF output. It is read only by [`open_vault_key`], which hands back the vault
//! key and nothing else; [`read_assertion`] leaves it out, so it never reaches a request.

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::ceremony::{NativeAssertion, PasskeyError, RequestOptions, b64url, from_b64url, parse_escrow};
use super::{PrfOutput, unwrap_vault_key};
use crate::kdf::MasterKey;

/// The options for a passkey that only proves who someone is: no PRF is asked for.
pub fn proof_options(options: &RequestOptions) -> Value {
    let allowed: Vec<Value> = options
        .allow_credentials
        .iter()
        .map(|id| json!({ "type": "public-key", "id": b64url(id) }))
        .collect();
    json!({
        "challenge": b64url(&options.challenge),
        "rpId": options.rp_id,
        "allowCredentials": allowed,
        "timeout": options.timeout_ms,
        "userVerification": options.user_verification,
    })
}

/// The options for signing in: [`proof_options`], and the PRF output that opens the escrow. The platform hashes the
/// input itself, as a browser does.
pub fn sign_in_options(options: &RequestOptions) -> Value {
    let mut out = proof_options(options);
    out["extensions"] = json!({ "prf": { "eval": { "first": b64url(&options.prf.prf_eval_input) } } });
    out
}

#[derive(Deserialize)]
struct Answer {
    id: String,
    response: AnswerResponse,
}

#[derive(Deserialize)]
struct AnswerResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(rename = "userHandle")]
    user_handle: Option<String>,
}

/// Read the platform's response, without the PRF output.
pub fn read_assertion(response_json: &str) -> Result<NativeAssertion, PasskeyError> {
    let answer: Answer = serde_json::from_str(response_json).map_err(|_| PasskeyError::Malformed("assertion"))?;
    Ok(NativeAssertion {
        credential_id: from_b64url(&answer.id)?,
        authenticator_data: from_b64url(&answer.response.authenticator_data)?,
        client_data_json: from_b64url(&answer.response.client_data_json)?,
        signature: from_b64url(&answer.response.signature)?,
        user_handle: answer
            .response
            .user_handle
            .filter(|handle| !handle.is_empty())
            .map(|handle| from_b64url(&handle))
            .transpose()?,
    })
}

#[derive(Deserialize)]
struct PrfAnswer {
    #[serde(rename = "clientExtensionResults")]
    extensions: Option<PrfExtensions>,
}

#[derive(Deserialize)]
struct PrfExtensions {
    prf: Option<PrfExtension>,
}

#[derive(Deserialize)]
struct PrfExtension {
    results: Option<PrfResults>,
}

#[derive(Deserialize)]
struct PrfResults {
    #[serde(default, deserialize_with = "wiped")]
    first: Option<Zeroizing<String>>,
}

fn wiped<'de, D: Deserializer<'de>>(text: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Ok(Option::<String>::deserialize(text)?.map(Zeroizing::new))
}

fn prf_output(response_json: &str) -> Result<Option<PrfOutput>, PasskeyError> {
    let answer: PrfAnswer = serde_json::from_str(response_json).map_err(|_| PasskeyError::Malformed("assertion"))?;
    let Some(first) = answer
        .extensions
        .and_then(|e| e.prf)
        .and_then(|p| p.results)
        .and_then(|r| r.first)
    else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(from_b64url(&first)?);
    PrfOutput::from_slice(&bytes)
        .map(Some)
        .map_err(|_| PasskeyError::Malformed("prf output"))
}

/// Open the vault key with the platform's response and the answer of `GET /api/v1/auth/vault-key-escrow/{id}`. `None`
/// when the passkey gave no PRF output, or when the answer holds no escrow (a 404, an empty body). An escrow that does
/// not open is [`PasskeyError::VaultUnwrap`].
pub fn open_vault_key(response_json: &str, escrow_answer_json: &str) -> Result<Option<MasterKey>, PasskeyError> {
    let answer: Value = serde_json::from_str(escrow_answer_json).unwrap_or(Value::Null);
    if answer.get("encrypted_vault_key").is_none_or(Value::is_null) {
        return Ok(None);
    }
    let Some(prf) = prf_output(response_json)? else {
        return Ok(None);
    };
    unwrap_vault_key(&prf, &parse_escrow(&answer)?)
        .map(Some)
        .map_err(|_| PasskeyError::VaultUnwrap)
}

#[cfg(test)]
mod tests {
    use super::super::ceremony::{ExpectedRp, parse_assertion_start};
    use super::super::wrap_vault_key;
    use super::*;

    fn response(extensions: Value) -> String {
        json!({
            "id": "AQ", "rawId": "AQ", "type": "public-key",
            "response": { "clientDataJSON": "e30", "authenticatorData": "Ag", "signature": "Aw", "userHandle": null },
            "clientExtensionResults": extensions,
        })
        .to_string()
    }

    #[test]
    fn the_options_ask_for_prf_only_to_sign_in() {
        let answer = json!({
            "publicKey": { "challenge": "BQU", "rpId": "beebeeb.io", "allowCredentials": [{ "id": "AQ" }], "timeout": 5 },
            "auth_state": "s", "user_id": "u",
        });
        let start = parse_assertion_start(&answer, &ExpectedRp::new("beebeeb.io")).unwrap();
        let proof = proof_options(&start.options);
        assert_eq!(
            proof,
            json!({
                "challenge": "BQU", "rpId": "beebeeb.io", "timeout": 5, "userVerification": "required",
                "allowCredentials": [{ "type": "public-key", "id": "AQ" }],
            })
        );
        let sign_in = sign_in_options(&start.options);
        assert_eq!(
            sign_in["extensions"]["prf"]["eval"]["first"],
            b64url(&start.options.prf.prf_eval_input)
        );
    }

    #[test]
    fn a_response_is_read_without_its_prf_output() {
        let a = read_assertion(&response(json!({ "prf": { "results": { "first": "secret" } } }))).unwrap();
        assert_eq!((a.credential_id, a.signature), (vec![1], vec![3]));
        assert_eq!((a.client_data_json, a.user_handle), (b"{}".to_vec(), None));
        assert!(read_assertion("{}").is_err());
    }

    #[test]
    fn the_vault_opens_only_with_a_prf_output_and_an_escrow() {
        let prf = PrfOutput::from_slice(&[1u8; 32]).unwrap();
        let blob = wrap_vault_key(&prf, &MasterKey::from_bytes([7u8; 32])).unwrap();
        let escrow = super::super::ceremony::escrow_body(&[1], &blob).to_string();
        let with = |b: u8| response(json!({ "prf": { "results": { "first": b64url(&[b; 32]) } } }));

        let key = open_vault_key(&with(1), &escrow).unwrap().unwrap();
        assert_eq!(key.as_bytes(), &[7u8; 32]);
        for none in [json!({}), json!(null), json!({ "prf": { "enabled": true } })] {
            assert!(open_vault_key(&response(none), &escrow).unwrap().is_none());
        }
        for answer in ["", "{}", r#"{"error":"not_found"}"#] {
            assert!(open_vault_key(&with(1), answer).unwrap().is_none());
        }
        assert_eq!(open_vault_key(&with(2), &escrow).err(), Some(PasskeyError::VaultUnwrap));
    }
}
