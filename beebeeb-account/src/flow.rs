//! Shared steps of the account flows: send a core request over `AccountHttp`, load the sign-up
//! policy, ask the breach range endpoint.
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use beebeeb_core::auth_flow::{HttpRequest, HttpResponse, Method};
use beebeeb_core::signup_flow::{SignupError, SignupPolicy};

use crate::{AccountError, AccountHttp, Result};

/// A core sign-up/recovery refusal as `Auth(code)`.
pub(crate) fn su_err(e: SignupError) -> AccountError {
    AccountError::Auth(e.code().to_string())
}

/// A refusal of this crate's own (`terms_not_accepted`, `wrong_key`, ...).
pub(crate) fn code_err(code: &str) -> AccountError {
    AccountError::Auth(code.to_string())
}

/// Core's request paths are `/api/v1/...`; the host's base URL already ends at the API root.
pub(crate) async fn send<H: AccountHttp>(http: &H, req: &HttpRequest) -> Result<HttpResponse> {
    let method = match req.method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Delete => "DELETE",
        Method::Put => "PUT",
        Method::Patch => "PATCH",
    };
    let path = req.path.strip_prefix("/api").unwrap_or(&req.path);
    let body = req.body.as_ref().map(|b| b.to_string());
    let (status, text) = match req.capabilities_header() {
        Some(declared) if http.declares_capabilities() => {
            http.request_with_headers(method, path, body, &[("X-Beebeeb-Capabilities", declared)])
                .await?
        }
        _ => http.request(method, path, body).await?,
    };
    Ok(HttpResponse::from_text(status, &text, None))
}

/// The server's sign-up numbers (`GET /v1/onboarding`): minimum length, breach endpoint, code length.
pub(crate) async fn load_policy<H: AccountHttp>(http: &H) -> Result<SignupPolicy> {
    let resp = send(http, &SignupPolicy::request()).await?;
    SignupPolicy::from_response(&resp).map_err(su_err)
}

/// Asks the breach range endpoint (k-anonymity, the way core's flow builds the request) and returns
/// the answer; a transport failure counts as "no answer" and core's policy decides (`fail_open`).
pub(crate) async fn check_breach<H: AccountHttp>(http: &H, req: Option<HttpRequest>) -> Option<(Option<u16>, String)> {
    let req = req?;
    // The answer is plain text (`SUFFIX:COUNT` lines), so it goes through the transport raw.
    let path = req.path.strip_prefix("/api").unwrap_or(&req.path);
    Some(match http.request("GET", path, None).await {
        Ok((status, text)) => (Some(status), text),
        Err(_) => (None, String::new()),
    })
}
