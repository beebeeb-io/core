//! Errors of the account flows.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AccountError {
    #[error("auth: {0}")]
    Auth(String),
    #[error("http {status}: {body}")]
    Http { status: u16, body: String },
    #[error("network: {0}")]
    Network(String),
    #[error("format: {0}")]
    Format(String),
    /// [`crate::key_entry`]: `words_do_not_match`, `pass_not_enabled`, `offline`, `busy`, `failed`.
    #[error("key entry: {0}")]
    KeyEntry(&'static str),
}

impl AccountError {
    /// Stable machine code for hosts (Swift, web).
    pub fn code(&self) -> &str {
        match self {
            AccountError::Auth(_) => "auth",
            AccountError::Http { .. } => "http",
            AccountError::Network(_) => "network",
            AccountError::Format(_) => "format",
            AccountError::KeyEntry(code) => code,
        }
    }
}
