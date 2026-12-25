//! Which steps protect an account, from the answer to `GET /api/v1/account/security-score`.
//!
//! Only what the server knows is a check: what it does not know is left out, never shown as open.
//! The score of the answer itself is not used. Its `all_devices_recognized` is a constant, and its
//! `two_factor_enabled` is also true for a set-up that was never finished and for a passkey alone.
//! `honest` holds the exact values.
use serde_json::Value;

use crate::account_flows::{AccountFlowError, ApiResponse, generic_error};
use crate::auth_flow::HttpResponse;

/// One step, and whether it is done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityCheck {
    /// `email_verified`, `two_factor`, `passkey` or `master_key_saved`.
    pub key: &'static str,
    pub satisfied: bool,
}

/// The checks the answer is certain about, in the order to show them; none when the server could
/// not read the account.
pub fn security_checks(response: &HttpResponse) -> Result<Vec<SecurityCheck>, AccountFlowError> {
    if !response.ok() {
        return Err(generic_error(&ApiResponse::new(response.status, response.body.clone())));
    }
    let factors = response
        .body
        .get("factors")
        .and_then(Value::as_array)
        .ok_or(AccountFlowError::Protocol)?;
    let factor = |key: &str| {
        factors
            .iter()
            .find(|factor| factor.get("key").and_then(Value::as_str) == Some(key))
            .and_then(|factor| factor.get("satisfied"))
            .and_then(Value::as_bool)
    };
    let (two_factor, passkey, master_key_saved) = match response.body.get("honest").and_then(Value::as_object) {
        Some(honest) => (
            honest.get("totp_enabled").and_then(Value::as_bool),
            honest
                .get("passkey_count")
                .and_then(Value::as_u64)
                .map(|count| count > 0),
            honest.get("phrase_saved").and_then(Value::as_bool),
        ),
        // False means neither an authenticator nor a passkey; true does not say which, or whether it works.
        None => {
            let neither = factor("two_factor_enabled").filter(|satisfied| !satisfied);
            (neither, neither, None)
        }
    };
    let known = [
        ("email_verified", factor("email_verified")),
        ("two_factor", two_factor),
        ("passkey", passkey),
        ("master_key_saved", master_key_saved),
    ];
    Ok(known
        .into_iter()
        .filter_map(|(key, satisfied)| satisfied.map(|satisfied| SecurityCheck { key, satisfied }))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn checks(body: Value) -> Vec<(&'static str, bool)> {
        security_checks(&HttpResponse::new(200, body))
            .unwrap()
            .into_iter()
            .map(|check| (check.key, check.satisfied))
            .collect()
    }

    fn factors(two_factor: bool) -> Value {
        json!([
            { "key": "email_verified", "satisfied": true },
            { "key": "two_factor_enabled", "satisfied": two_factor },
            { "key": "all_devices_recognized", "satisfied": true },
        ])
    }

    #[test]
    fn honest_goes_before_the_score() {
        let body = json!({ "factors": factors(true), "honest": {
            "all_devices_recognized": true, "totp_enabled": false, "passkey_count": 2, "phrase_saved": null,
        }});
        assert_eq!(
            checks(body),
            [("email_verified", true), ("two_factor", false), ("passkey", true)]
        );
        let body = json!({ "factors": factors(true), "honest": {
            "totp_enabled": true, "passkey_count": 0, "phrase_saved": true,
        }});
        assert_eq!(
            checks(body),
            [
                ("email_verified", true),
                ("two_factor", true),
                ("passkey", false),
                ("master_key_saved", true),
            ]
        );
    }

    #[test]
    fn without_honest_only_what_is_certain() {
        assert_eq!(checks(json!({ "factors": factors(true) })), [("email_verified", true)]);
        assert_eq!(
            checks(json!({ "factors": factors(false) })),
            [("email_verified", true), ("two_factor", false), ("passkey", false)]
        );
        assert!(checks(json!({ "score": 0, "label": "Unknown", "factors": [] })).is_empty());
    }

    #[test]
    fn a_refusal_or_another_body_is_an_error() {
        assert!(security_checks(&HttpResponse::new(401, json!({ "error": "unauthorized" }))).is_err());
        assert_eq!(
            security_checks(&HttpResponse::new(200, Value::Null)),
            Err(AccountFlowError::Protocol)
        );
    }
}
