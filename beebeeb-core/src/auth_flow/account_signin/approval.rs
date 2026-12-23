//! The approver's side: a signed-in device approves (or denies) one sign-in request.
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{EndReason, SIGNIN_REQUESTS_PATH, wire};
use crate::CoreError;
use crate::auth_flow::{AuthFlowError, HttpRequest, HttpResponse, RequestAuth};
use crate::device_link::{AccountKeyMaterial, ConfirmedTypedApproval, ScannedLink, TypedCodeApprover, seal_scanned};
use crate::kdf::MasterKey;
use crate::key_proof::{KeyProofBinding, KeyProofChallenge, answer_challenge};

/// Seconds between two looks for the new device's SPAKE2 answer.
const DEVICE_POLL_SECS: u64 = 2;
/// Characters of a typed key-client code (4 for the server, 8 for SPAKE2).
const TYPED_KEY_CODE_LEN: usize = 12;
/// Characters of a Station code (no key moves).
const STATION_CODE_LEN: usize = 8;
/// What the server makes a Station code of.
const STATION_CODE_CHARS: &str = "BCDFGHJKLMNPQRSTVWXZ23456789";

/// Why the approver denies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// The person said no.
    Refused,
    /// The typed code did not match (the flow sends this by itself).
    WrongCode,
}

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::WrongCode => "wrong_code",
        }
    }

    fn end(self) -> EndReason {
        match self {
            Self::Refused => EndReason::Denied,
            Self::WrongCode => EndReason::WrongCode,
        }
    }
}

/// What the server measured about the new device's request (not what the device says).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct Measured {
    #[serde(default)]
    pub at: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    /// Masked by the server.
    #[serde(default)]
    pub address: Option<String>,
    /// `false`: show the network warning.
    #[serde(default)]
    pub same_network: Option<bool>,
}

/// The review screen's facts. `device_name` is the name from the scanned QR (scan, redirect),
/// the name the SPAKE2 exchange confirmed (typed), or the name the device reported (Station).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RequestFacts {
    pub request_id: String,
    pub client_id: String,
    pub client_label: String,
    /// `scan`, `redirect`, `typed` or `none`.
    pub via: &'static str,
    pub device_name: String,
    pub device_kind: String,
    pub version: String,
    pub check_words: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
    pub measured: Measured,
    pub expires_in: u64,
    pub redirect: bool,
}

#[derive(Debug)]
pub enum ApprovalStep {
    /// Send this request and hand its answer to [`Approval::on_response`].
    Send(HttpRequest),
    /// The new device has not answered yet: after `secs`, send [`Approval::poll`].
    WaitForDevice {
        secs: u64,
    },
    /// Show the facts; then [`Approval::approve`], [`Approval::approve_without_key`] or
    /// [`Approval::deny`].
    Review(Box<RequestFacts>),
    /// Approved. With a redirect, send the browser to `redirect_to`.
    Approved {
        redirect_to: Option<String>,
    },
    Ended(EndReason),
}

enum Kind {
    Scan(ScannedLink),
    Redirect(ScannedLink),
    Typed {
        /// The 8 characters that key SPAKE2; never sent.
        code: Zeroizing<String>,
        approver: Option<Box<TypedCodeApprover>>,
        confirmed: Option<Box<ConfirmedTypedApproval>>,
    },
    Keyless,
}

impl Kind {
    fn via(&self) -> &'static str {
        match self {
            Self::Scan(_) => "scan",
            Self::Redirect(_) => "redirect",
            Self::Typed { .. } => "typed",
            Self::Keyless => "none",
        }
    }
}

/// `PakeSent` keeps our SPAKE2 message until the server says that it has it.
enum Stage {
    Lookup,
    PakeSent { message: String },
    PakeWait,
    Review,
    Proof { master_key: MasterKey, account_id: String },
    Approving,
    Denying(EndReason),
    Over,
}

struct Found {
    request_id: String,
    handoff_key: [u8; 32],
    facts: RequestFacts,
}

/// The approver's side of one request.
pub struct Approval {
    kind: Kind,
    stage: Stage,
    found: Option<Found>,
    denied_redirect: Option<String>,
}

impl fmt::Debug for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval")
            .field("via", &self.kind.via())
            .finish_non_exhaustive()
    }
}

fn lookup(body: Value) -> HttpRequest {
    HttpRequest::post(&format!("{SIGNIN_REQUESTS_PATH}/lookup"), body, RequestAuth::Session)
}

/// A request-scoped status that ends the approval, or an error for the rest.
fn request_status(resp: &HttpResponse) -> Result<ApprovalStep, AuthFlowError> {
    match resp.status {
        404 | 410 => Ok(ApprovalStep::Ended(EndReason::Expired)),
        409 => Err(AuthFlowError::AlreadyHandled),
        _ => Err(AuthFlowError::from_status(resp)),
    }
}

fn strings(value: Option<&Value>) -> Option<Vec<String>> {
    match value? {
        Value::String(s) => Some(s.split_whitespace().map(str::to_owned).collect()),
        Value::Array(items) => Some(items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()),
        _ => None,
    }
}

impl Approval {
    /// The text the in-app scanner read (a v3 QR). Looks the request up by its handoff id.
    pub fn from_scan(scanned: &str) -> Result<(Self, HttpRequest), AuthFlowError> {
        let link = ScannedLink::parse(scanned).map_err(|_| AuthFlowError::InvalidInput("not a Beebeeb sign-in QR"))?;
        let req = lookup(json!({ "handoff_id": wire::enc(link.handoff_id()) }));
        Ok((Self::new(Kind::Scan(link)), req))
    }

    /// A typed code: 12 characters (only the first 4 are sent; the other 8 key SPAKE2) or a
    /// Station code of 8 (all sent; no key moves). White space and dashes are ignored.
    ///
    /// Eight characters that no Station code has are refused before anything is sent. So are any
    /// two groups of a code of 12, of which the server gets only the first 4: the other two groups
    /// each hold such a character. An older app shows a code of 8 of its own for linking a device,
    /// which is no Station code either: ask whether the new device is a Station before giving 8 here.
    pub fn from_typed(typed: &str) -> Result<(Self, HttpRequest), AuthFlowError> {
        let chars = wire::code_chars(typed);
        if !chars.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AuthFlowError::InvalidInput("code characters"));
        }
        match chars.len() {
            TYPED_KEY_CODE_LEN => {
                let (user_code, code) = chars.split_at(super::USER_CODE_LEN);
                let req = lookup(json!({ "user_code": user_code }));
                let kind = Kind::Typed {
                    code: Zeroizing::new(code.to_owned()),
                    approver: None,
                    confirmed: None,
                };
                Ok((Self::new(kind), req))
            }
            STATION_CODE_LEN => {
                if !chars.chars().all(|c| STATION_CODE_CHARS.contains(c)) {
                    return Err(AuthFlowError::InvalidInput("not a Station code"));
                }
                let req = lookup(json!({ "user_code": format!("{}-{}", &chars[..4], &chars[4..]) }));
                Ok((Self::new(Kind::Keyless), req))
            }
            _ => Err(AuthFlowError::InvalidInput("a code has 12 characters")),
        }
    }

    /// The account page's `/authorize?request=<handoff_id>#<QR text>` on the new device itself.
    /// The QR text after `#` never reached the server; its handoff id must be the request's.
    pub fn from_authorize_url(url: &str) -> Result<(Self, HttpRequest), AuthFlowError> {
        let parts = wire::split_url(url).ok_or(AuthFlowError::InvalidInput("authorize address"))?;
        let request: [u8; 16] = parts
            .param("request")
            .and_then(wire::dec_array)
            .ok_or(AuthFlowError::InvalidInput("authorize address has no request"))?;
        let fragment = parts
            .fragment
            .and_then(wire::percent_decode)
            .ok_or(AuthFlowError::InvalidInput("authorize address has no link"))?;
        let link = ScannedLink::parse(&fragment).map_err(|_| AuthFlowError::InvalidInput("authorize address link"))?;
        if link.handoff_id() != &request {
            return Err(AuthFlowError::InvalidInput("the link is not this request's"));
        }
        let req = lookup(json!({ "handoff_id": wire::enc(link.handoff_id()) }));
        Ok((Self::new(Kind::Redirect(link)), req))
    }

    fn new(kind: Kind) -> Self {
        Self {
            kind,
            stage: Stage::Lookup,
            found: None,
            denied_redirect: None,
        }
    }

    /// The facts of the request once it was looked up.
    pub fn facts(&self) -> Option<&RequestFacts> {
        self.found.as_ref().map(|f| &f.facts)
    }

    /// Where to send the browser after a denial, so that the app that asked hears of it at once:
    /// set together with the [`ApprovalStep::Ended`] of [`Self::deny`] or of
    /// [`EndReason::ProductOff`], and only for an approval that began at an authorize address with
    /// a return address.
    pub fn denied_redirect_to(&self) -> Option<&str> {
        self.denied_redirect.as_deref()
    }

    /// `redirect_to` of the answer to an approval or a denial. Only the browser on the new device
    /// itself goes back, so there is none for a scan or a typed code. An address that no app
    /// registers, or that is not of this request, is refused: the page would open it.
    fn redirect_to(&self, resp: &HttpResponse, denied: bool) -> Result<Option<String>, AuthFlowError> {
        let Kind::Redirect(link) = &self.kind else {
            return Ok(None);
        };
        let Some(to) = resp.body.get("redirect_to").and_then(Value::as_str) else {
            return Ok(None);
        };
        if wire::is_return_address(to, link.handoff_id(), denied) {
            Ok(Some(to.to_owned()))
        } else {
            Err(AuthFlowError::Protocol("redirect address"))
        }
    }

    fn request_path(&self, tail: &str) -> Result<String, AuthFlowError> {
        let found = self.found.as_ref().ok_or(AuthFlowError::WrongState)?;
        Ok(format!("{SIGNIN_REQUESTS_PATH}/{}/{tail}", found.request_id))
    }

    /// After [`ApprovalStep::WaitForDevice`], and again when [`Self::on_response`] gave an error or no
    /// answer came while a typed code is checked: `GET …/{id}/pake`. When the server may not have our
    /// SPAKE2 message it is that same message once more, which counts as the same guess. Typing the
    /// code again would be a second guess and ends the request. After a wrong code it is the refusal
    /// this flow sends by itself, until the server has it.
    pub fn poll(&self) -> Result<HttpRequest, AuthFlowError> {
        match &self.stage {
            Stage::PakeSent { message } => Ok(HttpRequest::post(
                &self.request_path("pake")?,
                json!({ "message": message }),
                RequestAuth::Session,
            )),
            Stage::PakeWait => Ok(HttpRequest::get(self.request_path("pake")?, RequestAuth::Session)),
            Stage::Denying(EndReason::WrongCode) => self.deny_request(DenyReason::WrongCode),
            _ => Err(AuthFlowError::WrongState),
        }
    }

    /// Approve with the account key: proves the key for this request (`KeyProofBinding::Approval`
    /// over the request id and `account_id`), seals the master key to the new device and
    /// approves. Only after [`ApprovalStep::Review`], and after the device's own user check.
    ///
    /// Until its answer is in, this holds a copy of the master key: call [`Self::cancel`] when none
    /// comes. An answer that is an error drops it too, and the person is back at the review.
    pub fn approve(&mut self, master_key: &MasterKey, account_id: &str) -> Result<HttpRequest, AuthFlowError> {
        if !matches!(self.stage, Stage::Review) || matches!(self.kind, Kind::Keyless) {
            return Err(AuthFlowError::WrongState);
        }
        if account_id.is_empty() {
            return Err(AuthFlowError::InvalidInput("account id"));
        }
        let req = HttpRequest::post(&self.request_path("proof/start")?, json!({}), RequestAuth::Session);
        self.stage = Stage::Proof {
            master_key: MasterKey::from_bytes(*master_key.as_bytes()),
            account_id: account_id.to_owned(),
        };
        Ok(req)
    }

    /// Drops the copy of the master key at once and goes back to the review, where the person can
    /// approve or refuse again. Call it when the request of [`Self::approve`] could not be sent or
    /// got no answer, and when the person leaves the screen or the app is locked or hidden.
    /// Without a key in hand it changes nothing. An answer that comes after it is refused.
    pub fn cancel(&mut self) {
        if matches!(self.stage, Stage::Proof { .. }) {
            self.stage = Stage::Review;
        }
    }

    /// Approve a Station request (no key moves) with an `X-Confirm-Token` of purpose
    /// `device_approval` bound to this request, and the name the owner gives the device.
    pub fn approve_without_key(
        &mut self,
        confirm_token: &str,
        name: Option<&str>,
    ) -> Result<HttpRequest, AuthFlowError> {
        if !matches!(self.stage, Stage::Review) || !matches!(self.kind, Kind::Keyless) {
            return Err(AuthFlowError::WrongState);
        }
        if confirm_token.is_empty() {
            return Err(AuthFlowError::InvalidInput("confirm token"));
        }
        let mut body = json!({ "via": "none" });
        if let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) {
            body["name"] = json!(name);
        }
        let mut req = HttpRequest::post(&self.request_path("approve")?, body, RequestAuth::Session);
        req.confirm_token = Some(Zeroizing::new(confirm_token.to_owned()));
        self.stage = Stage::Approving;
        Ok(req)
    }

    /// Deny the request (before approving). After its answer, [`Self::denied_redirect_to`]. When
    /// no answer came, or [`Self::on_response`] gave an error, the server may not have it: call
    /// this again. A request that ended before the refusal is `Ended(Expired)` or
    /// [`AuthFlowError::AlreadyHandled`].
    pub fn deny(&mut self, reason: DenyReason) -> Result<HttpRequest, AuthFlowError> {
        if !matches!(
            self.stage,
            Stage::Review | Stage::PakeSent { .. } | Stage::PakeWait | Stage::Denying(_)
        ) {
            return Err(AuthFlowError::WrongState);
        }
        let req = self.deny_request(reason)?;
        self.stage = Stage::Denying(reason.end());
        Ok(req)
    }

    fn deny_request(&self, reason: DenyReason) -> Result<HttpRequest, AuthFlowError> {
        Ok(HttpRequest::post(
            &self.request_path("deny")?,
            json!({ "reason": reason.as_str() }),
            RequestAuth::Session,
        ))
    }

    /// An answer that is not a success. It ends the approval only when the request itself is over;
    /// after any other the approval goes on from `back`.
    fn refused(&mut self, resp: &HttpResponse, back: Stage) -> Result<ApprovalStep, AuthFlowError> {
        if !matches!(resp.status, 404 | 409 | 410) {
            self.stage = back;
        }
        request_status(resp)
    }

    /// The answer to the last request this flow handed out. After an error while a typed code is
    /// checked, [`Self::poll`] goes on; after one to [`Self::approve`]'s request the review is back.
    /// An error on the look-up, or [`AuthFlowError::Protocol`], ends this approval: begin a new one.
    /// Until the look-up is answered nothing was guessed, so the same code can be typed again.
    pub fn on_response(&mut self, resp: HttpResponse) -> Result<ApprovalStep, AuthFlowError> {
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Lookup => self.on_lookup(&resp),
            Stage::PakeSent { message } => {
                if !resp.ok() {
                    return self.refused(&resp, Stage::PakeSent { message });
                }
                self.stage = Stage::PakeWait;
                Ok(ApprovalStep::Send(self.poll()?))
            }
            Stage::PakeWait => self.on_pake(&resp),
            Stage::Review => {
                self.stage = Stage::Review;
                Err(AuthFlowError::WrongState)
            }
            Stage::Proof { master_key, account_id } => self.on_proof(&resp, master_key, &account_id),
            Stage::Approving => {
                if resp.status == 403 && resp.error_code() == Some("product_off") {
                    self.denied_redirect = self.redirect_to(&resp, true).unwrap_or_default();
                    return Ok(ApprovalStep::Ended(EndReason::ProductOff));
                }
                if resp.status == 403 {
                    return Ok(ApprovalStep::Ended(EndReason::Failed));
                }
                if !resp.ok() {
                    return request_status(&resp);
                }
                let redirect_to = self.redirect_to(&resp, false)?;
                Ok(ApprovalStep::Approved { redirect_to })
            }
            Stage::Denying(reason) => {
                let over = matches!(resp.status, 404 | 409 | 410);
                if !resp.ok() && !over {
                    self.stage = Stage::Denying(reason);
                    return Err(AuthFlowError::from_status(&resp));
                }
                // Not this refusal ended it. A wrong code stays one, whatever ended the request.
                if over && reason == EndReason::Denied {
                    return request_status(&resp);
                }
                // The denial stands without an address to go back to.
                self.denied_redirect = self.redirect_to(&resp, true).unwrap_or_default();
                Ok(ApprovalStep::Ended(reason))
            }
            Stage::Over => Err(AuthFlowError::WrongState),
        }
    }

    fn on_lookup(&mut self, resp: &HttpResponse) -> Result<ApprovalStep, AuthFlowError> {
        if resp.status == 404 {
            return Err(AuthFlowError::RequestNotFound);
        }
        if !resp.ok() {
            return request_status(resp);
        }
        let body = &resp.body;
        let text = |key: &str| body.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
        let request_id = wire::path_id(resp.str_field("request_id")?)?.to_owned();
        let keyless = match resp.str_field("handoff")? {
            "key" => false,
            "none" => true,
            _ => return Err(AuthFlowError::Protocol("handoff")),
        };
        if keyless != matches!(self.kind, Kind::Keyless) {
            return Ok(ApprovalStep::Ended(EndReason::Failed));
        }
        let reported_name = resp.str_field("device_name")?.to_owned();
        let measured = body
            .get("measured")
            .filter(|m| !m.is_null())
            .map(|m| serde_json::from_value(m.clone()).map_err(|_| AuthFlowError::Protocol("measured")))
            .transpose()?
            .unwrap_or_default();
        let client = body.get("client");
        let mut facts = RequestFacts {
            request_id: request_id.clone(),
            client_id: client
                .and_then(|c| c.get("id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            client_label: client
                .and_then(|c| c.get("label"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            via: self.kind.via(),
            device_name: reported_name.clone(),
            device_kind: text("device_kind"),
            version: text("version"),
            check_words: strings(body.get("check_words")),
            scopes: strings(body.get("scopes")),
            measured,
            expires_in: body.get("expires_in").and_then(Value::as_u64).unwrap_or_default(),
            redirect: body
                .get("redirect")
                .is_some_and(|r| r.as_bool().unwrap_or(!r.is_null())),
        };
        let mut handoff_key = [0u8; 32];
        if !keyless {
            handoff_key =
                wire::dec_array(resp.str_field("handoff_key")?).ok_or(AuthFlowError::Protocol("handoff key"))?;
        }
        let handoff_id = body
            .get("handoff_id")
            .and_then(Value::as_str)
            .and_then(wire::dec_array::<16>);
        let mut next = None;
        match &mut self.kind {
            Kind::Scan(link) | Kind::Redirect(link) => {
                // The relay must report the scanned request, key and name; a swap is refused here,
                // before anything is sealed.
                if handoff_id.as_ref() != Some(link.handoff_id())
                    || !link.verify_public_key(&handoff_key)
                    || !link.matches_relayed_name(&reported_name)
                {
                    return Ok(ApprovalStep::Ended(EndReason::Failed));
                }
                facts.device_name = link.device_name().to_owned();
            }
            Kind::Typed { code, approver, .. } => {
                let handoff_id = handoff_id.ok_or(AuthFlowError::Protocol("handoff id"))?;
                let Ok((started, message)) = TypedCodeApprover::start(code.as_str(), &handoff_id, &reported_name)
                else {
                    return Ok(ApprovalStep::Ended(EndReason::Failed));
                };
                *approver = Some(Box::new(started));
                next = Some(wire::enc(&message));
            }
            Kind::Keyless => {}
        }
        self.found = Some(Found {
            request_id,
            handoff_key,
            facts,
        });
        if let Some(message) = next {
            self.stage = Stage::PakeSent { message };
            return Ok(ApprovalStep::Send(self.poll()?));
        }
        self.stage = Stage::Review;
        let facts = self.facts().cloned().ok_or(AuthFlowError::WrongState)?;
        Ok(ApprovalStep::Review(Box::new(facts)))
    }

    fn on_pake(&mut self, resp: &HttpResponse) -> Result<ApprovalStep, AuthFlowError> {
        if !resp.ok() {
            return self.refused(resp, Stage::PakeWait);
        }
        let Some(message) = resp.body.get("message").and_then(Value::as_str) else {
            self.stage = Stage::PakeWait;
            return Ok(ApprovalStep::WaitForDevice { secs: DEVICE_POLL_SECS });
        };
        let Kind::Typed {
            approver, confirmed, ..
        } = &mut self.kind
        else {
            return Err(AuthFlowError::WrongState);
        };
        let attempt = approver.take().ok_or(AuthFlowError::WrongState)?;
        let Some(bytes) = wire::dec(message) else {
            return Ok(ApprovalStep::Ended(EndReason::Failed));
        };
        match (*attempt).confirm(&bytes) {
            Ok(done) => {
                *confirmed = Some(Box::new(done));
                self.stage = Stage::Review;
                let facts = self.facts().cloned().ok_or(AuthFlowError::WrongState)?;
                Ok(ApprovalStep::Review(Box::new(facts)))
            }
            // The code did not match: tell the new device at once, so it starts a fresh code.
            Err(CoreError::Decryption) => {
                let req = self.deny_request(DenyReason::WrongCode)?;
                self.stage = Stage::Denying(EndReason::WrongCode);
                Ok(ApprovalStep::Send(req))
            }
            Err(_) => Ok(ApprovalStep::Ended(EndReason::Failed)),
        }
    }

    fn on_proof(
        &mut self,
        resp: &HttpResponse,
        master_key: MasterKey,
        account_id: &str,
    ) -> Result<ApprovalStep, AuthFlowError> {
        if !resp.ok() {
            // The key goes with this return.
            return self.refused(resp, Stage::Review);
        }
        let nonce = wire::dec_array(resp.str_field("nonce")?).ok_or(AuthFlowError::Protocol("proof nonce"))?;
        let server_public =
            wire::dec_array(resp.str_field("server_public_key")?).ok_or(AuthFlowError::Protocol("proof key"))?;
        let found = self.found.as_ref().ok_or(AuthFlowError::WrongState)?;
        let binding = KeyProofBinding::Approval {
            request_id: found.request_id.as_bytes(),
            account_id: account_id.as_bytes(),
        };
        let proof = answer_challenge(
            &master_key,
            binding,
            &KeyProofChallenge::from_parts(nonce, server_public),
        )
        .map_err(|_| AuthFlowError::Protocol("proof challenge"))?;
        let material = AccountKeyMaterial::from_master_key(master_key);
        let via = self.kind.via();
        let mut body = json!({ "via": via, "proof": wire::enc(proof.as_bytes()) });
        match &mut self.kind {
            Kind::Scan(link) | Kind::Redirect(link) => {
                let sealed = seal_scanned(link, &found.handoff_key, &found.facts.device_name, material)
                    .map_err(|_| AuthFlowError::Protocol("seal"))?;
                body["approver_key"] = json!(wire::enc(sealed.approver_public()));
                body["nonce"] = json!(wire::enc(sealed.nonce()));
                body["ciphertext"] = json!(wire::enc(sealed.ciphertext()));
            }
            Kind::Typed { confirmed, .. } => {
                let confirmed = confirmed.take().ok_or(AuthFlowError::WrongState)?;
                let sealed = (*confirmed)
                    .seal(material)
                    .map_err(|_| AuthFlowError::Protocol("seal"))?;
                body["nonce"] = json!(wire::enc(sealed.nonce()));
                body["ciphertext"] = json!(wire::enc(sealed.ciphertext()));
            }
            Kind::Keyless => return Err(AuthFlowError::WrongState),
        }
        let req = HttpRequest::post(&self.request_path("approve")?, body, RequestAuth::Session);
        self.stage = Stage::Approving;
        Ok(ApprovalStep::Send(req))
    }
}
