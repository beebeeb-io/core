//! The transport the host supplies (paths without `/api`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use crate::AccountError;

/// One request/response channel; the host (native, wasm, FFI) implements it.
#[allow(async_fn_in_trait)]
pub trait AccountHttp {
    /// Send `method` `path` with an optional JSON body; returns `(status, body)`.
    async fn request(&self, method: &str, path: &str, body: Option<String>) -> Result<(u16, String), AccountError>;

    /// Like [`Self::request`] with extra headers (`X-Confirm-Token` on gated calls). The default sends
    /// without headers when there are none and refuses otherwise: a gated call must never go out
    /// without its header.
    async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        headers: &[(&str, &str)],
    ) -> Result<(u16, String), AccountError> {
        if headers.is_empty() {
            return self.request(method, path, body).await;
        }
        Err(AccountError::Network(
            "extra request headers are not supported by this transport".into(),
        ))
    }

    /// Whether core's capabilities may be declared (`X-Beebeeb-Capabilities`). A transport says yes when
    /// its [`Self::request_with_headers`] sends the header and its host goes on with
    /// [`crate::recovery::recover_verify`] and [`crate::set_password::set_password_verify`]. With the
    /// default no, the requests go out undeclared and the new-password step of a two-factor account
    /// ends in `sign_in_required`.
    fn declares_capabilities(&self) -> bool {
        false
    }

    /// Set or clear the bearer session token used by later requests.
    fn set_session_token(&self, token: Option<&str>);
}
