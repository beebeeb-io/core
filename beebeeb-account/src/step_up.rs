//! Step-up re-authentication (core `auth_flow::step_up` over `AccountHttp`).
//! Rule: this crate only drives core flows over `AccountHttp`; no crypto here.

use beebeeb_core::auth_flow::step_up::{StepUp, StepUpPurpose, StepUpStep};
use beebeeb_core::auth_flow::{AuthFlowError, HttpRequest, HttpResponse, Method};
use zeroize::Zeroizing;

use crate::{AccountError, AccountHttp, Result};

/// Core's request paths are `/api/v1/...`; the host's base URL already ends at the API root. A
/// confirm token on the request goes out as `X-Confirm-Token`. (Private copy until task 06's
/// `flow::send` is shared; task 12 removes it.)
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
    let (status, text) = match req.confirm_token_header() {
        Some(t) => {
            http.request_with_headers(method, path, body, &[("X-Confirm-Token", t)])
                .await?
        }
        None => http.request(method, path, body).await?,
    };
    Ok(HttpResponse::from_text(status, &text, None))
}

fn flow_err(e: AuthFlowError) -> AccountError {
    match e {
        AuthFlowError::InvalidCredentials => AccountError::Auth("invalid_credentials".into()),
        AuthFlowError::OpaqueUnavailable => AccountError::Auth("opaque_unavailable".into()),
        other => AccountError::Auth(format!("{other:?}")),
    }
}

/// Prove the password again; returns the single-use step-up token (the `X-Confirm-Token` value).
/// A wrong password is `Auth("invalid_credentials")`.
pub async fn step_up<H: AccountHttp>(http: &H, password: &str) -> Result<Zeroizing<String>> {
    let (mut flow, mut req) = StepUp::start(password.as_bytes(), StepUpPurpose::Generic).map_err(flow_err)?;
    loop {
        let resp = send(http, &req).await?;
        match flow.on_response(resp).map_err(flow_err)? {
            StepUpStep::Send(next) => req = next,
            StepUpStep::Confirmed(token) => {
                // Core hides the string on purpose: it can only go onto a request. Put it on one
                // and read it back; it leaves this crate only as the value of `X-Confirm-Token`.
                let gated = token.attach(HttpRequest::session_post(String::new(), serde_json::Value::Null));
                return Ok(Zeroizing::new(
                    gated.confirm_token_header().unwrap_or_default().to_string(),
                ));
            }
        }
    }
}
