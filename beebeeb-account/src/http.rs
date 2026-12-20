//! The transport the host supplies (paths without `/api`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::AccountError;

/// One request/response channel; the host (native, wasm, FFI) implements it.
#[allow(async_fn_in_trait)]
pub trait AccountHttp {
    /// Send `method` `path` with an optional JSON body; returns `(status, body)`.
    async fn request(&self, method: &str, path: &str, body: Option<String>) -> Result<(u16, String), AccountError>;

    /// Set or clear the bearer session token used by later requests.
    fn set_session_token(&self, token: Option<&str>);
}
