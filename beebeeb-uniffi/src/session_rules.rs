//! What the answers to an app's own requests mean (`beebeeb_core::session_answer` and
//! `beebeeb_core::security_checks`). Thin: no rule lives here.
use beebeeb_core::security_checks as checks;
use beebeeb_core::session_answer::{self, SessionAnswer};

use crate::account_flows::AccountFlowFfiError;
use crate::auth_flow::{AuthHttpResponse, into};

/// What the app does with its session after an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionAnswerFfi {
    /// Nothing about the session: it stays.
    Fine,
    /// Somebody signed this device out: the app may clear what it keeps of the account.
    Revoked,
    /// The session is over: keep the key and the data, and ask for a new sign-in. After a request that
    /// carried a password, a code or another proof it can also be that proof: ask who is signed in first.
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

impl From<SessionAnswer> for SessionAnswerFfi {
    fn from(answer: SessionAnswer) -> Self {
        match answer {
            SessionAnswer::Fine => Self::Fine,
            SessionAnswer::Revoked => Self::Revoked,
            SessionAnswer::Ended => Self::Ended,
            SessionAnswer::AskWho => Self::AskWho,
            SessionAnswer::Frozen => Self::Frozen,
            SessionAnswer::Suspended => Self::Suspended,
            SessionAnswer::Deleted => Self::Deleted,
        }
    }
}

/// What the answer to a request with the session says about that session. Asking who is signed in is
/// `GET /api/v1/auth/me`: there `Ended` is certain, and a 200 says that the session stands.
#[uniffi::export]
pub fn session_answer_meaning(response: AuthHttpResponse) -> SessionAnswerFfi {
    session_answer::session_answer_meaning(&into(response)).into()
}

/// One step that protects the account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityCheckFfi {
    /// `email_verified`, `two_factor`, `passkey` or `master_key_saved`.
    pub key: String,
    pub satisfied: bool,
}

/// The checks in the answer to `GET /api/v1/account/security-score`. One the server does not know is
/// not in the list, so an empty list is no score, not a score of nothing.
#[uniffi::export]
pub fn security_checks(response: AuthHttpResponse) -> Result<Vec<SecurityCheckFfi>, AccountFlowFfiError> {
    Ok(checks::security_checks(&into(response))?
        .into_iter()
        .map(|check| SecurityCheckFfi {
            key: check.key.to_owned(),
            satisfied: check.satisfied,
        })
        .collect())
}
