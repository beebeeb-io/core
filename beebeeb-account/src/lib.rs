//! Beebeeb account flows over `AccountHttp`.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

pub mod delete;
pub mod error;
mod flow;
pub mod http;
pub mod key_entry;
pub mod offers;
pub mod plan_state;
pub mod recovery;
pub mod set_password;
pub mod signup;
pub mod step_up;

pub use error::AccountError;
pub use http::AccountHttp;

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, AccountError>;
