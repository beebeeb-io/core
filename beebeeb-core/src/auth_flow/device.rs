//! Sign in with another device: the requesting side and the approving side.
//!
//! The requester opens the `/api/v1/auth/cli` socket (the transport is the caller's) and speaks
//! [`DeviceRequest`]'s frames; it never sends a secret, only its ephemeral P-256 public key and
//! what it can say about itself. The approver, already signed in, runs [`Approval`]:
//!
//! ```text
//! Approval::lookup(code)      ──► GET  /api/v1/auth/cli-pubkey?code=XXXX-XXXX     (session)
//!   on_response ◄── {ecdh_public_key_b64, request: RequesterFacts}  → PendingApproval
//! PendingApproval::approve(typed_code, password, master_key)
//!                             ──► step-up, purpose cli_device_approval bound to the code
//!                             ──► POST /api/v1/auth/cli-session {user_code} + X-Confirm-Token
//!   ◄── {session_token}         (a new session for the requester, minted by the server)
//!                             ──► POST /api/v1/auth/cli-authorize {user_code, nonce_b64,
//!                                  encrypted_payload_b64, browser_ecdh_public_b64}
//! ```
//!
//! The payload `{session_token, master_key_b64, email}` is sealed to the requester's key with
//! [`crate::cli_auth::encrypt_for_requester`]; the server relays ciphertext only. Every secret
//! in transit (password, confirm token, the new session token, the master key, the plaintext
//! payload) is `Zeroizing`. A native user-verification prompt before [`PendingApproval::approve`]
//! is the platform's job (desktop: Windows Hello); this module requires the password step-up
//! regardless, because the server's claim refuses anything but a `cli_device_approval` token.
//!
//! [`Approver`] holds one request from the look-up to its end and decides after a failed try
//! whether it can be approved again: only while the claim was not sent.
use std::net::IpAddr;

use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::account_signin::is_origin;
use super::step_up::{StepUp, StepUpPurpose, StepUpStep};
use super::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth, b64, b64_decode, normalize_device_code};
use crate::cli_auth::{CliEphemeralKey, encrypt_for_requester};
use crate::device_link::canonical_device_name;
use crate::invisible::is_invisible_filler;

pub const DEVICE_SOCKET_PATH: &str = "/api/v1/auth/cli";
pub const PUBKEY_PATH: &str = "/api/v1/auth/cli-pubkey";
pub const CLAIM_PATH: &str = "/api/v1/auth/cli-session";
pub const RELAY_PATH: &str = "/api/v1/auth/cli-authorize";
pub const DENY_PATH: &str = "/api/v1/auth/cli-deny";
/// What the requesting device sends once the keys have arrived.
pub const RECEIVED_FRAME: &str = r#"{"received":true}"#;
/// The page of the web app that the QR of a waiting device points to (`verification_uri`).
const APPROVE_PAGE_PATH: &str = "/cli-auth";

/// Whether scanned `text` is the QR of a device that asks to be signed in: exactly that page on one of
/// `app_origins` (the app's own setting: `https://<host>` or `https://<host>:<port>`, and `http` only for this
/// device itself). A yes opens the page where the code is typed and nothing more: the QR carries no code.
pub fn is_device_request_qr(text: &str, app_origins: &[String]) -> bool {
    let text = text.trim();
    app_origins
        .iter()
        .any(|origin| is_origin(origin) && text.strip_prefix(origin.as_str()) == Some(APPROVE_PAGE_PATH))
}

/// A network address in short, enough to recognise a network: `203.0.113.x`, `2001:db8:85a3:…`. An IPv6
/// address with fewer than three colons stays as it is (`::1`). Empty for a text that is no address.
pub fn masked_address(address: &str) -> String {
    let address = address.trim();
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.x")
        }
        Ok(IpAddr::V6(_)) => {
            let parts: Vec<&str> = address.split(':').collect();
            if parts.len() > 3 {
                format!("{}:…", parts[..3].join(":"))
            } else {
                address.to_owned()
            }
        }
        Err(_) => String::new(),
    }
}

/// The approval payload `{session_token, master_key_b64, email}`, borrowed fields only. `bb` refuses a payload
/// without the email; the field is left out only when the approving app did not name its account.
#[derive(serde::Serialize)]
struct ApprovalPayload<'a> {
    session_token: &'a str,
    master_key_b64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

/// Serializes the approval payload straight into one pre-sized wiped buffer: no intermediate
/// `serde_json::Value` or `String` holds the session token or the encoded master key, and the
/// buffer never reallocates (a reallocation would free an unwiped copy).
pub(crate) fn approval_plaintext(
    session_token: &str,
    master_key: &[u8; 32],
    email: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, AuthFlowError> {
    let master_b64 = Zeroizing::new(b64().encode(master_key));
    // JSON escaping can at most sextuple a byte (`\u00XX`); keys and punctuation are fixed.
    let cap = 64 + 6 * session_token.len() + master_b64.len() + 6 * email.map_or(0, str::len);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let payload = ApprovalPayload {
        session_token,
        master_key_b64: master_b64.as_str(),
        email,
    };
    serde_json::to_writer(&mut *buf, &payload).map_err(|_| AuthFlowError::Protocol("approval payload"))?;
    Ok(buf)
}

// ── The requesting side ──────────────────────────────────────────────────────

/// What the requesting device reports about itself. The approver sees these labelled
/// "reported by the device": they are hints, never proof.
#[derive(Clone, Debug, Default)]
pub struct DeviceFacts {
    pub device_name: Option<String>,
    pub client: String,
    pub client_version: String,
    pub os: String,
}

/// The keys that arrived from the approving device. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceCredentials {
    pub session_token: String,
    pub master_key: [u8; 32],
    /// The name of the device that approved, cleaned for display. It comes from the server beside the
    /// sealed payload: a hint, never proof.
    pub approved_by: Option<String>,
}

/// What a socket frame meant.
pub enum DeviceRequestEvent {
    /// The server issued a code: show it with the QR (`verification_uri`, which carries no code).
    Waiting {
        user_code: String,
        verification_uri: String,
        expires_in: u64,
    },
    /// Approved: the keys decrypted on this device.
    Approved(DeviceCredentials),
}

/// One request to be signed in by another device. Holds the ephemeral key; a new request
/// (Ask again, Get a new code) is a new `DeviceRequest`.
///
/// When its socket closes before an answer, the same request goes on over a new one: open it, send
/// [`init_frame`](Self::init_frame) again and read on. The server answers with the code that stands, or with
/// a new one when that is over. The key stays the same all the while.
pub struct DeviceRequest {
    key: CliEphemeralKey,
    user_code: Option<String>,
    /// Shows the server that a new line belongs to this request. A secret of this device.
    resume_token: Option<Zeroizing<String>>,
    finished: bool,
}

impl Default for DeviceRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceRequest {
    pub fn new() -> Self {
        Self {
            key: CliEphemeralKey::generate(),
            user_code: None,
            resume_token: None,
            finished: false,
        }
    }

    /// The first frame to send on every socket of this request. Never log it: it can carry the resume token.
    pub fn init_frame(&self, facts: &DeviceFacts) -> String {
        let mut frame = json!({
            "ecdh_public_key_b64": b64().encode(self.key.public_key_bytes()),
            "client": facts.client,
            "client_version": facts.client_version,
            "os": facts.os,
            "resumable": true,
        });
        if let Some(name) = facts.device_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            frame["device_name"] = json!(name);
        }
        if let (Some(code), Some(token)) = (&self.user_code, &self.resume_token) {
            frame["resume"] = json!({ "user_code": code, "token": token.as_str() });
        }
        let text = frame.to_string();
        if let Some(serde_json::Value::String(token)) = frame.pointer_mut("/resume/token") {
            token.zeroize();
        }
        text
    }

    /// The code the server issued last, once it has.
    pub fn user_code(&self) -> Option<&str> {
        self.user_code.as_deref()
    }

    /// Interpret one text frame from the server. A frame with a code is `Waiting`, on every socket: show the
    /// code it gives, which can be another than before. After `Approved` send [`RECEIVED_FRAME`].
    pub fn on_frame(&mut self, text: &str) -> Result<DeviceRequestEvent, AuthFlowError> {
        if self.finished {
            return Err(AuthFlowError::WrongState);
        }
        let mut v: serde_json::Value =
            serde_json::from_str(text).map_err(|_| AuthFlowError::Protocol("frame is not json"))?;
        if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
            self.finished = true;
            return Err(match err {
                "timeout" | "expired" => AuthFlowError::Expired,
                "denied" => AuthFlowError::Denied,
                _ => AuthFlowError::Protocol("server refused the request"),
            });
        }
        if v.get("user_code").is_some() {
            let resume_token = take_resume_token(&mut v);
            let code = v
                .get("user_code")
                .and_then(|c| c.as_str())
                .ok_or(AuthFlowError::Protocol("malformed user_code"))?;
            let code = normalize_device_code(code).ok_or(AuthFlowError::Protocol("malformed user_code"))?;
            let uri = v
                .get("verification_uri")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
                .to_owned();
            let expires_in = v.get("expires_in").and_then(|c| c.as_u64()).unwrap_or(300);
            self.user_code = Some(code.clone());
            self.resume_token = resume_token;
            return Ok(DeviceRequestEvent::Waiting {
                user_code: code,
                verification_uri: uri,
                expires_in,
            });
        }
        if self.user_code.is_none() {
            return Err(AuthFlowError::Protocol("missing user_code"));
        }
        if v.get("nonce_b64").is_none() {
            return Err(AuthFlowError::Protocol("unknown frame"));
        }
        self.finished = true;
        let field = |k: &'static str| v.get(k).and_then(|x| x.as_str()).ok_or(AuthFlowError::KeysDidNotArrive);
        let nonce = b64_decode(field("nonce_b64")?).map_err(|_| AuthFlowError::KeysDidNotArrive)?;
        let ct = b64_decode(field("encrypted_payload_b64")?).map_err(|_| AuthFlowError::KeysDidNotArrive)?;
        let approver = b64_decode(field("browser_ecdh_public_b64")?).map_err(|_| AuthFlowError::KeysDidNotArrive)?;
        let plain = Zeroizing::new(
            self.key
                .decrypt_browser_payload(&approver, &nonce, &ct)
                .map_err(|_| AuthFlowError::KeysDidNotArrive)?,
        );
        let approved_by = v.get("approved_by").and_then(|n| n.as_str()).and_then(shown_name);
        parse_credentials(&plain, approved_by)
    }
}

/// The resume token of a frame, taken out of it. `None` when it is not 32 bytes as base64url without padding.
fn take_resume_token(frame: &mut serde_json::Value) -> Option<Zeroizing<String>> {
    let serde_json::Value::String(token) = frame.get_mut("resume_token")?.take() else {
        return None;
    };
    let token = Zeroizing::new(token);
    let base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    (token.len() == 43 && token.bytes().all(base64url)).then_some(token)
}

/// A device name as it may be shown: no control or invisible characters, at most 64 characters. `None` when
/// nothing visible is left.
fn shown_name(raw: &str) -> Option<String> {
    let name = canonical_device_name(raw).ok()?;
    name.chars()
        .any(|c| !c.is_whitespace() && !is_invisible_filler(c))
        .then_some(name)
}

fn parse_credentials(plain: &[u8], approved_by: Option<String>) -> Result<DeviceRequestEvent, AuthFlowError> {
    #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
    struct Wire {
        session_token: String,
        master_key_b64: String,
    }
    let wire: Wire = serde_json::from_slice(plain).map_err(|_| AuthFlowError::KeysDidNotArrive)?;
    let key = Zeroizing::new(b64_decode(&wire.master_key_b64).map_err(|_| AuthFlowError::KeysDidNotArrive)?);
    if key.len() != 32 || wire.session_token.is_empty() {
        return Err(AuthFlowError::KeysDidNotArrive);
    }
    let mut creds = DeviceCredentials {
        session_token: wire.session_token.clone(),
        master_key: [0u8; 32],
        approved_by,
    };
    creds.master_key.copy_from_slice(&key);
    Ok(DeviceRequestEvent::Approved(creds))
}

// ── The approving side ───────────────────────────────────────────────────────

/// What the server knows about the request. `requested_at`, `expires_at`, `ip`, `country`,
/// `unusual_place` and `same_network` are measured by the server; the rest is reported by the
/// requesting device (unverified).
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct RequesterFacts {
    pub requested_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    /// The place is not one this account signs in from. `None`: the server does not say.
    #[serde(default)]
    pub unusual_place: Option<bool>,
    /// The request came from the network of the device that looks it up. `None`: the server does not say.
    #[serde(default)]
    pub same_network: Option<bool>,
}

impl RequesterFacts {
    /// Seconds until the request expires at `now_unix` (negative once expired), or `None`
    /// when the server's timestamp does not parse.
    pub fn seconds_left(&self, now_unix: i64) -> Option<i64> {
        chrono::DateTime::parse_from_rfc3339(&self.expires_at)
            .ok()
            .map(|t| t.timestamp() - now_unix)
    }
}

/// Starts an approval.
pub struct Approval;

impl Approval {
    /// Look up a waiting request by the code typed on this device.
    pub fn lookup(code: &str) -> Result<(ApprovalLookup, HttpRequest), AuthFlowError> {
        let code = normalize_device_code(code).ok_or(AuthFlowError::RequestNotFound)?;
        let req = HttpRequest::get(format!("{PUBKEY_PATH}?code={code}"), RequestAuth::Session);
        Ok((ApprovalLookup { code }, req))
    }
}

impl Approval {
    /// Deny a waiting request by its code (DW-A09 "Denied"). The requesting device's socket
    /// gets `{"error":"denied"}`. No step-up: denying grants nothing.
    pub fn deny(code: &str) -> Result<(Denial, HttpRequest), AuthFlowError> {
        let code = normalize_device_code(code).ok_or(AuthFlowError::RequestNotFound)?;
        let req = HttpRequest::post(DENY_PATH, json!({ "user_code": code }), RequestAuth::Session);
        Ok((Denial, req))
    }
}

/// A sent denial, waiting for the server's answer.
pub struct Denial;

impl Denial {
    /// `404` covers an unknown, expired or already-claimed code (the server counts each as a guess).
    pub fn on_response(self, resp: HttpResponse) -> Result<(), AuthFlowError> {
        if resp.status == 404 {
            return Err(AuthFlowError::RequestNotFound);
        }
        if !resp.ok() {
            return Err(AuthFlowError::from_status(&resp));
        }
        if resp.body.get("denied").and_then(|d| d.as_bool()) != Some(true) {
            return Err(AuthFlowError::Protocol("deny not confirmed"));
        }
        Ok(())
    }
}

pub struct ApprovalLookup {
    code: String,
}

impl ApprovalLookup {
    pub fn on_response(self, resp: HttpResponse) -> Result<PendingApproval, AuthFlowError> {
        if resp.status == 404 {
            return Err(AuthFlowError::RequestNotFound);
        }
        if !resp.ok() {
            return Err(AuthFlowError::from_status(&resp));
        }
        let requester_public = b64_decode(resp.str_field("ecdh_public_key_b64")?)?;
        let facts: RequesterFacts = resp
            .body
            .get("request")
            .filter(|r| !r.is_null())
            .map(|r| serde_json::from_value(r.clone()).map_err(|_| AuthFlowError::Protocol("request facts")))
            .transpose()?
            .unwrap_or_default();
        Ok(PendingApproval {
            code: self.code,
            requester_public,
            facts,
            account_email: None,
        })
    }
}

/// A request found and shown for review. Holds no secret.
#[derive(Clone)]
pub struct PendingApproval {
    code: String,
    requester_public: Vec<u8>,
    facts: RequesterFacts,
    account_email: Option<String>,
}

impl PendingApproval {
    pub fn facts(&self) -> &RequesterFacts {
        &self.facts
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    /// The email of the account that approves. It goes to the new device inside the sealed payload.
    pub fn set_account_email(&mut self, email: &str) {
        self.account_email = (!email.is_empty()).then(|| email.to_owned());
    }

    /// Approve stays disabled until the typed code matches the request (DW-A13).
    pub fn code_matches(&self, typed: &str) -> bool {
        normalize_device_code(typed).as_deref() == Some(self.code.as_str())
    }

    /// Deny the request shown for review.
    pub fn deny(&self) -> (Denial, HttpRequest) {
        let req = HttpRequest::post(DENY_PATH, json!({ "user_code": self.code }), RequestAuth::Session);
        (Denial, req)
    }

    /// Approve: step up with the password (purpose `cli_device_approval`, bound to the code),
    /// then claim and relay. The caller has already raised its native user-verification prompt.
    pub fn approve(
        &self,
        typed_code: &str,
        password: &[u8],
        master_key: &[u8; 32],
    ) -> Result<(ApproveRun, HttpRequest), AuthFlowError> {
        if !self.code_matches(typed_code) {
            return Err(AuthFlowError::InvalidInput("typed code does not match the request"));
        }
        let (step_up, req) = StepUp::start(
            password,
            StepUpPurpose::DeviceApproval {
                code: self.code.clone(),
            },
        )?;
        Ok((
            ApproveRun {
                code: self.code.clone(),
                requester_public: self.requester_public.clone(),
                account_email: self.account_email.clone(),
                master_key: Zeroizing::new(*master_key),
                stage: ApproveStage::StepUp(Box::new(step_up)),
                claim_sent: false,
            },
            req,
        ))
    }
}

enum ApproveStage {
    StepUp(Box<StepUp>),
    Claim,
    Relay,
    Done,
}

/// An approval in flight.
pub struct ApproveRun {
    code: String,
    requester_public: Vec<u8>,
    account_email: Option<String>,
    master_key: Zeroizing<[u8; 32]>,
    stage: ApproveStage,
    /// From here on the server can have given the code to this approval.
    claim_sent: bool,
}

pub enum ApproveStep {
    Send(HttpRequest),
    /// The keys were relayed to the requesting device.
    Approved,
}

impl ApproveRun {
    pub fn on_response(&mut self, resp: HttpResponse) -> Result<ApproveStep, AuthFlowError> {
        match std::mem::replace(&mut self.stage, ApproveStage::Done) {
            ApproveStage::StepUp(mut step_up) => match step_up.on_response(resp)? {
                StepUpStep::Send(req) => {
                    self.stage = ApproveStage::StepUp(step_up);
                    Ok(ApproveStep::Send(req))
                }
                StepUpStep::Confirmed(token) => {
                    self.stage = ApproveStage::Claim;
                    self.claim_sent = true;
                    let claim = HttpRequest::post(CLAIM_PATH, json!({ "user_code": self.code }), RequestAuth::Session);
                    Ok(ApproveStep::Send(token.attach(claim)))
                }
            },
            ApproveStage::Claim => {
                if resp.status == 409 {
                    return Err(AuthFlowError::AlreadyHandled);
                }
                if resp.status == 404 {
                    return Err(AuthFlowError::RequestNotFound);
                }
                if !resp.ok() {
                    return Err(AuthFlowError::from_status(&resp));
                }
                let session_token = Zeroizing::new(resp.str_field("session_token")?.to_owned());
                let plain = approval_plaintext(&session_token, &self.master_key, self.account_email.as_deref())?;
                let sealed = encrypt_for_requester(&self.requester_public, &plain)
                    .map_err(|_| AuthFlowError::Protocol("requester key"))?;
                self.master_key.zeroize();
                self.stage = ApproveStage::Relay;
                Ok(ApproveStep::Send(HttpRequest::post(
                    RELAY_PATH,
                    json!({
                        "user_code": self.code,
                        "nonce_b64": b64().encode(sealed.nonce),
                        "encrypted_payload_b64": b64().encode(&sealed.ciphertext),
                        "browser_ecdh_public_b64": b64().encode(&sealed.approver_public),
                    }),
                    RequestAuth::Session,
                )))
            }
            ApproveStage::Relay => {
                if resp.status == 404 {
                    return Err(AuthFlowError::Expired);
                }
                if !resp.ok() {
                    return Err(AuthFlowError::from_status(&resp));
                }
                Ok(ApproveStep::Approved)
            }
            ApproveStage::Done => Err(AuthFlowError::WrongState),
        }
    }
}

enum ApproverState {
    Lookup(ApprovalLookup),
    Pending(PendingApproval),
    Running { pending: PendingApproval, run: ApproveRun },
    Denying { pending: PendingApproval, denial: Denial },
    Done,
}

/// One request on the approving device, from the look-up to its end. An approval that fails before the
/// claim was sent goes back to the review: it can be approved again or denied, and nothing of the master key
/// or the password is kept meanwhile. Once the claim was sent the request is over, whatever comes back.
pub struct Approver {
    state: ApproverState,
}

impl Approver {
    /// Look up a waiting request by the code typed on this device.
    pub fn lookup(code: &str) -> Result<(Self, HttpRequest), AuthFlowError> {
        let (lookup, req) = Approval::lookup(code)?;
        let state = ApproverState::Lookup(lookup);
        Ok((Self { state }, req))
    }

    pub fn on_lookup_response(&mut self, resp: HttpResponse) -> Result<RequesterFacts, AuthFlowError> {
        match std::mem::replace(&mut self.state, ApproverState::Done) {
            ApproverState::Lookup(lookup) => {
                let pending = lookup.on_response(resp)?;
                let facts = pending.facts().clone();
                self.state = ApproverState::Pending(pending);
                Ok(facts)
            }
            other => {
                self.state = other;
                Err(AuthFlowError::WrongState)
            }
        }
    }

    /// Whether `typed` is the code of the request under review.
    pub fn code_matches(&self, typed: &str) -> bool {
        matches!(&self.state, ApproverState::Pending(p) if p.code_matches(typed))
    }

    /// Names the account of the request under review ([`PendingApproval::set_account_email`]).
    pub fn set_account_email(&mut self, email: &str) -> Result<(), AuthFlowError> {
        let ApproverState::Pending(pending) = &mut self.state else {
            return Err(AuthFlowError::WrongState);
        };
        pending.set_account_email(email);
        Ok(())
    }

    /// Approve the request under review ([`PendingApproval::approve`]). A refusal here changes nothing.
    pub fn approve(
        &mut self,
        typed_code: &str,
        password: &[u8],
        master_key: &[u8; 32],
    ) -> Result<HttpRequest, AuthFlowError> {
        let ApproverState::Pending(pending) = &self.state else {
            return Err(AuthFlowError::WrongState);
        };
        let (run, req) = pending.approve(typed_code, password, master_key)?;
        let pending = pending.clone();
        self.state = ApproverState::Running { pending, run };
        Ok(req)
    }

    pub fn on_response(&mut self, resp: HttpResponse) -> Result<ApproveStep, AuthFlowError> {
        let ApproverState::Running { pending, run } = &mut self.state else {
            return Err(AuthFlowError::WrongState);
        };
        let step = run.on_response(resp);
        match &step {
            Ok(ApproveStep::Send(_)) => {}
            Err(_) if !run.claim_sent => {
                let pending = pending.clone();
                self.state = ApproverState::Pending(pending);
            }
            _ => self.state = ApproverState::Done,
        }
        step
    }

    /// Deny the request under review.
    pub fn deny(&mut self) -> Result<HttpRequest, AuthFlowError> {
        let ApproverState::Pending(pending) = &self.state else {
            return Err(AuthFlowError::WrongState);
        };
        let (denial, req) = pending.deny();
        let pending = pending.clone();
        self.state = ApproverState::Denying { pending, denial };
        Ok(req)
    }

    /// A denial that was refused goes back to the review, unless the request is gone.
    pub fn on_deny_response(&mut self, resp: HttpResponse) -> Result<(), AuthFlowError> {
        match std::mem::replace(&mut self.state, ApproverState::Done) {
            ApproverState::Denying { pending, denial } => {
                let answer = denial.on_response(resp);
                if !matches!(answer, Ok(()) | Err(AuthFlowError::RequestNotFound)) {
                    self.state = ApproverState::Pending(pending);
                }
                answer
            }
            other => {
                self.state = other;
                Err(AuthFlowError::WrongState)
            }
        }
    }

    /// No answer came to the last request of an approval or a denial. Before the claim, and after a denial,
    /// the request is under review again. Once the claim was sent it is over ([`AuthFlowError::ResultUnknown`]):
    /// the other device can have the keys.
    pub fn on_unanswered(&mut self) -> Result<(), AuthFlowError> {
        match std::mem::replace(&mut self.state, ApproverState::Done) {
            ApproverState::Running { run, .. } if run.claim_sent => Err(AuthFlowError::ResultUnknown),
            ApproverState::Running { pending, .. } | ApproverState::Denying { pending, .. } => {
                self.state = ApproverState::Pending(pending);
                Ok(())
            }
            other => {
                self.state = other;
                Err(AuthFlowError::WrongState)
            }
        }
    }
}
