use crate::{Endpoint, Method, request::component};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Serialize)]
pub struct TotpCode {
    pub code: Zeroizing<String>,
}
#[derive(Clone, Serialize, Default)]
pub struct TotpSetupRequest {
    #[serde(default)]
    pub code: Option<Zeroizing<String>>,
    #[serde(default)]
    pub confirm_token: Option<String>,
}
#[derive(Clone, Deserialize)]
pub struct TotpSetup {
    pub secret: Zeroizing<String>,
    /// The `otpauth://` URI, which carries the secret.
    #[serde(default)]
    pub qr_uri: Option<Zeroizing<String>>,
    #[serde(default)]
    pub backup_codes: Zeroizing<Vec<String>>,
}
crate::redacted_debug!(TotpSetup; show: []; hide: [secret, qr_uri, backup_codes]);
#[derive(Debug, Clone, Deserialize)]
pub struct TotpChangeResponse {
    pub message: String,
}
#[derive(Clone, Deserialize)]
pub struct DataExport {
    pub id: String,
    pub status: String,
    #[serde(default)]
    pub download_url: Option<String>,
}
crate::redacted_debug!(DataExport; show: [id, status]; hide: [download_url]);
/// The body of the delete request. The password is proved by the step-up whose
/// token the request carries; `code` is the authenticator or backup code of an
/// account that has one.
#[derive(Clone, Serialize)]
pub struct DeletionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Zeroizing<String>>,
    /// The person knows that a plan bought in a store keeps renewing after the deletion.
    /// On the wire only when true.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub store_renewal_known: bool,
}

pub fn setup_totp() -> Endpoint<TotpSetupRequest, TotpSetup> {
    Endpoint::new(Method::Post, "/api/v1/auth/2fa/setup", true)
}
pub fn enable_totp() -> Endpoint<TotpCode, TotpChangeResponse> {
    Endpoint::new(Method::Post, "/api/v1/auth/2fa/enable", true)
}
pub fn disable_totp() -> Endpoint<TotpCode, TotpChangeResponse> {
    Endpoint::new(Method::Post, "/api/v1/auth/2fa/disable", true)
}
pub fn request_export() -> Endpoint<(), DataExport> {
    Endpoint::new(Method::Post, "/api/v1/me/data-export", false)
}
pub fn export_status(id: &str) -> Endpoint<(), DataExport> {
    Endpoint::new(Method::Get, format!("/api/v1/me/data-export/{}", component(id)), false)
}
pub fn freeze() -> Endpoint<(), serde_json::Value> {
    Endpoint::new(Method::Post, "/api/v1/me/freeze", false)
}
pub fn unfreeze() -> Endpoint<(), serde_json::Value> {
    Endpoint::new(Method::Post, "/api/v1/me/unfreeze", false)
}
pub fn request_deletion() -> Endpoint<DeletionRequest, serde_json::Value> {
    Endpoint::new(Method::Post, "/api/v1/auth/account/delete-request", true).coded_refusals()
}
