//! What an answer of the server says about the session it was asked with.
//!
//! It decides whether an app keeps the session, asks for a new sign-in or clears the device, so only
//! the server's own code decides, and a doubt never clears anything. The server answers 401
//! `unauthorized` to a session that is over and to a wrong password, code or key as well. The answer
//! to a request that carried such a proof does not tell the two apart: the answer to
//! `GET /api/v1/auth/me` does.
use serde_json::Value;

use crate::auth_flow::HttpResponse;

/// What the app does with its session after an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionAnswer {
    /// Nothing about the session: it stays, whatever else the answer says.
    Fine,
    /// Somebody signed this device out: the app may clear what it keeps of the account.
    Revoked,
    /// The session is over. Keep the key and the data, and ask for a new sign-in.
    Ended,
    /// A 401 that does not say what it is about: ask who is signed in.
    AskWho,
    /// The account is frozen. The session stays.
    Frozen,
    /// The account is suspended. Nothing is cleared.
    Suspended,
    /// The account was deleted.
    Deleted,
}

/// Read an answer to a request with the session. The code is the text in `error`, compared whole.
pub fn session_answer_meaning(response: &HttpResponse) -> SessionAnswer {
    let code = response.body.get("error").and_then(Value::as_str);
    match (response.status, code) {
        (401, Some("device_revoked")) => SessionAnswer::Revoked,
        (401, Some("unauthorized")) => SessionAnswer::Ended,
        (401 | 403, Some("account_deleted")) => SessionAnswer::Deleted,
        (401 | 403, Some("account_suspended")) => SessionAnswer::Suspended,
        (401 | 403, Some("account_frozen")) => SessionAnswer::Frozen,
        (401, _) => SessionAnswer::AskWho,
        _ => SessionAnswer::Fine,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meaning(status: u16, body: &str) -> SessionAnswer {
        session_answer_meaning(&HttpResponse::from_text(status, body, None))
    }

    #[test]
    fn each_code_has_its_meaning() {
        assert_eq!(meaning(401, r#"{"error":"device_revoked"}"#), SessionAnswer::Revoked);
        assert_eq!(meaning(401, r#"{"error":"unauthorized"}"#), SessionAnswer::Ended);
        for status in [401, 403] {
            assert_eq!(
                meaning(status, r#"{"error":"account_deleted"}"#),
                SessionAnswer::Deleted
            );
            assert_eq!(
                meaning(status, r#"{"error":"account_suspended"}"#),
                SessionAnswer::Suspended
            );
            assert_eq!(meaning(status, r#"{"error":"account_frozen"}"#), SessionAnswer::Frozen);
        }
    }

    #[test]
    fn a_401_that_does_not_say_is_asked_about() {
        for body in [
            "",
            "<html>",
            "{}",
            "[]",
            r#"{"error":7}"#,
            r#"{"error":"passphrase_required"}"#,
            r#"{"error":"the device_revoked"}"#,
            r#"{"message":"device_revoked"}"#,
        ] {
            assert_eq!(meaning(401, body), SessionAnswer::AskWho, "{body}");
        }
    }

    #[test]
    fn other_answers_leave_the_session() {
        assert_eq!(meaning(403, r#"{"error":"device_revoked"}"#), SessionAnswer::Fine);
        assert_eq!(
            meaning(403, r#"{"error":"confirmation_required"}"#),
            SessionAnswer::Fine
        );
        for status in [0, 200, 404, 409, 429, 500, 503] {
            for code in ["device_revoked", "unauthorized", "account_deleted"] {
                assert_eq!(
                    meaning(status, &format!(r#"{{"error":"{code}"}}"#)),
                    SessionAnswer::Fine,
                    "{status} {code}"
                );
            }
        }
    }
}
