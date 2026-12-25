//! Both sides driven against each other through a fake relay that keeps the server's rules: every `via`,
//! every end reason, and the refusals (stale or foreign callback, swapped key, unproven approver).
use std::collections::HashMap;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::auth_flow::Method;
use crate::key_proof::{KeyProofBinding, KeyProofResponse, KeyProofVerifier, create_challenge};
use crate::opaque::{derive_x25519_private, derive_x25519_public};

const ACCOUNT_ID: &str = "0f3c2a9e-6b1d-4c8e-9a7f-2d5e8b1c4a60";
const EMAIL: &str = "anna@example.test";
const PAGE: &str = "http://localhost:5176";
const REDIRECT: &str = "http://127.0.0.1:53111/signin";
const USER_CODES: [&str; 4] = ["K7QM", "W4TD", "P9XZ", "H3NR"];

fn master() -> MasterKey {
    MasterKey::from_bytes([7; 32])
}

fn info(redirect_uri: Option<&str>) -> ClientInfo {
    ClientInfo {
        client_id: "pass-desktop".into(),
        device_name: "  Anna's laptop ".into(),
        device_kind: "desktop".into(),
        version: "1.2.0".into(),
        redirect_uri: redirect_uri.map(str::to_owned),
        account_origin: Some(PAGE.into()),
    }
}

#[derive(Debug)]
enum State {
    Pending,
    Approved(Value),
    Denied(String),
    Collected,
    Expired,
}

struct Req {
    id: String,
    device_code: String,
    user_code: String,
    client_id: String,
    handoff_id: String,
    handoff_key: String,
    device_name: String,
    redirect_uri: Option<String>,
    challenge: Option<String>,
    keyless: bool,
    approver_pake: Option<String>,
    device_pake: Option<String>,
    verifier: Option<KeyProofVerifier>,
    auth_code: Option<String>,
    via: Option<String>,
    state: State,
}

/// The server, in memory: it relays, mints sessions and checks proofs, and sees every request.
#[derive(Default)]
struct Relay {
    reqs: Vec<Req>,
    /// Every body the relay received (form or JSON), to look for secrets.
    seen: Vec<String>,
    /// The approver's account does not have the product of the app that asks.
    product_off: bool,
}

fn form_fields(req: &HttpRequest) -> HashMap<String, String> {
    let form = form_body(req).expect("an /oauth request is a form");
    form.split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap();
            (
                wire::percent_decode(k).unwrap().to_string(),
                wire::percent_decode(v).unwrap().to_string(),
            )
        })
        .collect()
}

fn bad(status: u16, error: &str) -> HttpResponse {
    HttpResponse::new(status, json!({ "error": error }))
}

impl Relay {
    fn req(&mut self, id: &str) -> &mut Req {
        self.reqs.iter_mut().find(|r| r.id == id).unwrap()
    }

    fn device(&mut self, req: &HttpRequest) -> HttpResponse {
        assert_eq!(req.method, Method::Post);
        assert_eq!(req.auth, RequestAuth::None);
        assert!(is_form_request(req));
        let f = form_fields(req);
        self.seen.push(form_body(req).unwrap().to_string());
        if req.path == DEVICE_AUTHORIZATION_PATH {
            assert_eq!(f["scope"], SCOPE);
            let n = self.reqs.len();
            let redirect_uri = f.get("redirect_uri").cloned();
            if redirect_uri.is_some() {
                assert_eq!(f["code_challenge_method"], "S256");
            }
            let mut answer = json!({
                "device_code": format!("dc-{n}"),
                "user_code": USER_CODES[n],
                "verification_uri": format!("{PAGE}/device"),
                "expires_in": 600,
                "interval": 2,
            });
            if redirect_uri.is_some() {
                answer["authorization_uri"] = json!(format!("{PAGE}/authorize?request={}", f["handoff_id"]));
            }
            self.reqs.push(Req {
                id: format!("req-{n}"),
                device_code: format!("dc-{n}"),
                user_code: USER_CODES[n].into(),
                client_id: f["client_id"].clone(),
                handoff_id: f["handoff_id"].clone(),
                handoff_key: f["handoff_key"].clone(),
                device_name: f["device_name"].clone(),
                redirect_uri,
                challenge: f.get("code_challenge").cloned(),
                keyless: false,
                approver_pake: None,
                device_pake: None,
                verifier: None,
                auth_code: None,
                via: None,
                state: State::Pending,
            });
            return HttpResponse::new(200, answer);
        }
        assert_eq!(req.path, TOKEN_PATH);
        let Some(r) = self.reqs.iter_mut().find(|r| r.device_code == f["device_code"]) else {
            return bad(400, "invalid_grant");
        };
        assert_eq!(f["client_id"], r.client_id);
        let redirect_grant = match f["grant_type"].as_str() {
            GRANT_DEVICE_CODE => false,
            GRANT_AUTHORIZATION_CODE => true,
            _ => return bad(400, "unsupported_grant_type"),
        };
        if let Some(message) = f.get("pake_message")
            && r.device_pake.is_none()
        {
            r.device_pake = Some(message.clone());
        }
        match &r.state {
            State::Pending => {
                let mut pending = json!({ "error": "authorization_pending" });
                if let Some(message) = &r.approver_pake {
                    pending["pake_message"] = json!(message);
                }
                HttpResponse::new(400, pending)
            }
            State::Denied(reason) => HttpResponse::new(400, json!({ "error": "access_denied", "reason": reason })),
            State::Expired => bad(400, "expired_token"),
            State::Collected => bad(400, "invalid_grant"),
            State::Approved(handoff) => {
                let is_redirect = r.via.as_deref() == Some("redirect");
                if is_redirect != redirect_grant {
                    // A redirect approval is never given to a poll.
                    return if redirect_grant {
                        bad(400, "invalid_grant")
                    } else {
                        HttpResponse::new(400, json!({ "error": "authorization_pending" }))
                    };
                }
                if redirect_grant {
                    let verifier_hash = wire::enc(&Sha256::digest(f["code_verifier"].as_bytes()));
                    if Some(&f["code"]) != r.auth_code.as_ref()
                        || Some(&verifier_hash) != r.challenge.as_ref()
                        || Some(&f["redirect_uri"]) != r.redirect_uri.as_ref()
                    {
                        return bad(400, "invalid_grant");
                    }
                }
                let handoff = handoff.clone();
                let n = &r.id[4..];
                let answer = json!({
                    "access_token": format!("sess-{n}"),
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": SCOPE,
                    "session_id": format!("sid-{n}"),
                    "account": { "sub": ACCOUNT_ID, "email": EMAIL },
                    "handoff": handoff,
                });
                r.state = State::Collected;
                HttpResponse::new(200, answer)
            }
        }
    }

    fn approver(&mut self, req: &HttpRequest) -> HttpResponse {
        assert_eq!(req.auth, RequestAuth::Session);
        assert!(!is_form_request(req));
        if let Some(body) = &req.body {
            self.seen.push(body.to_string());
        }
        let tail = req.path.strip_prefix(SIGNIN_REQUESTS_PATH).unwrap();
        if tail == "/lookup" {
            let body = req.body.as_ref().unwrap();
            let found = if let Some(code) = body.get("user_code").and_then(Value::as_str) {
                self.reqs.iter().find(|r| r.user_code == code)
            } else {
                let id = body["handoff_id"].as_str().unwrap();
                self.reqs.iter().find(|r| r.handoff_id == id)
            };
            let Some(r) = found else { return bad(404, "not_found") };
            if matches!(r.state, State::Expired) {
                return bad(410, "expired_token");
            }
            return HttpResponse::new(
                200,
                json!({
                    "request_id": r.id,
                    "client": { "id": r.client_id, "label": "Beebeeb Pass" },
                    "handoff": if r.keyless { "none" } else { "key" },
                    "handoff_id": r.handoff_id,
                    "handoff_key": r.handoff_key,
                    "device_name": r.device_name,
                    "device_kind": "desktop",
                    "version": "1.2.0",
                    "check_words": if r.keyless { json!("amber delta orbit") } else { Value::Null },
                    "measured": { "at": "2026-12-16T10:00:00Z", "country": "NL", "address": "84.2x.x.x", "same_network": true },
                    "expires_in": 540,
                    "redirect": r.redirect_uri.is_some(),
                }),
            );
        }
        let (id, action) = tail[1..].split_once('/').unwrap();
        let product_off = self.product_off;
        let r = self.req(id);
        if matches!(r.state, State::Expired) {
            return bad(410, "expired_token");
        }
        match (req.method, action) {
            (Method::Post, "pake") => {
                let message = req.body.as_ref().unwrap()["message"].as_str().unwrap().to_owned();
                // The same message again is the same guess; another one is a second guess.
                if r.approver_pake.as_ref().is_some_and(|stored| *stored != message) {
                    r.state = State::Denied("failed".into());
                    return bad(409, "signin_request_finished");
                }
                r.approver_pake = Some(message);
                HttpResponse::new(200, json!({ "ok": true }))
            }
            (Method::Get, "pake") => HttpResponse::new(200, json!({ "message": r.device_pake })),
            (Method::Post, "proof/start") => {
                let (challenge, verifier) = create_challenge().unwrap();
                r.verifier = Some(verifier);
                HttpResponse::new(
                    200,
                    json!({
                        "nonce": wire::enc(challenge.nonce()),
                        "server_public_key": wire::enc(challenge.server_public()),
                    }),
                )
            }
            (Method::Post, "approve") if product_off => {
                r.state = State::Denied("product_off".into());
                let mut answer = json!({ "error": "product_off", "message": "This isn't on for your account." });
                if let Some(uri) = &r.redirect_uri {
                    answer["redirect_to"] = json!(format!("{uri}?error=access_denied&state={}", r.handoff_id));
                }
                HttpResponse::new(403, answer)
            }
            (Method::Post, "approve") => {
                let body = req.body.as_ref().unwrap();
                let via = body["via"].as_str().unwrap().to_owned();
                if r.keyless {
                    assert_eq!(via, "none");
                    if req.confirm_token_header().is_none() {
                        return bad(403, "confirm_required");
                    }
                    r.state = State::Approved(Value::Null);
                    return HttpResponse::new(200, json!({}));
                }
                let proof: [u8; 32] = wire::dec_array(body["proof"].as_str().unwrap()).unwrap();
                let account_public = derive_x25519_public(&derive_x25519_private(&master()));
                let binding = KeyProofBinding::Approval {
                    request_id: id.as_bytes(),
                    account_id: ACCOUNT_ID.as_bytes(),
                };
                let proven = r.verifier.take().is_some_and(|v| {
                    v.verify(&account_public, binding, &KeyProofResponse::from_bytes(proof))
                        .is_ok()
                });
                if !proven {
                    return bad(403, "key_proof_failed");
                }
                let mut handoff = json!({ "mode": via, "nonce": body["nonce"], "ciphertext": body["ciphertext"] });
                if let Some(key) = body.get("approver_key") {
                    handoff["approver_key"] = key.clone();
                }
                r.state = State::Approved(handoff);
                r.via = Some(via.clone());
                if via == "redirect" {
                    let code = format!("ac-{id}");
                    r.auth_code = Some(code.clone());
                    let to = format!(
                        "{}?code={code}&state={}",
                        r.redirect_uri.as_ref().unwrap(),
                        r.handoff_id
                    );
                    return HttpResponse::new(200, json!({ "redirect_to": to }));
                }
                HttpResponse::new(200, json!({}))
            }
            (Method::Post, "deny") => {
                r.state = State::Denied(req.body.as_ref().unwrap()["reason"].as_str().unwrap().to_owned());
                let mut answer = json!({ "denied": true });
                if let Some(uri) = &r.redirect_uri {
                    answer["redirect_to"] = json!(format!("{uri}?error=access_denied&state={}", r.handoff_id));
                }
                HttpResponse::new(200, answer)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A Station request (keyless): what Station's own client registers.
    fn station_request(&mut self, user_code: &str) {
        let n = self.reqs.len();
        self.reqs.push(Req {
            id: format!("req-{n}"),
            device_code: format!("dc-{n}"),
            user_code: user_code.into(),
            client_id: "station".into(),
            handoff_id: String::new(),
            handoff_key: String::new(),
            device_name: "Station box".into(),
            redirect_uri: None,
            challenge: None,
            keyless: true,
            approver_pake: None,
            device_pake: None,
            verifier: None,
            auth_code: None,
            via: None,
            state: State::Pending,
        });
    }
}

fn start(relay: &mut Relay, redirect: Option<&str>) -> (SignIn, Shown) {
    let (mut flow, req) = SignIn::start(info(redirect)).unwrap();
    let shown = flow.on_started(relay.device(&req)).unwrap();
    (flow, shown)
}

fn poll(relay: &mut Relay, flow: &mut SignIn) -> SignInStep {
    let req = flow.poll().unwrap();
    flow.on_token(relay.device(&req))
}

/// Run the approver until it waits for the device, is approved or ends. At the review it
/// approves with `key` (or denies when `key` is `None`).
fn approve_until(
    relay: &mut Relay,
    approval: &mut Approval,
    first: HttpRequest,
    key: Option<&MasterKey>,
) -> ApprovalStep {
    let mut req = first;
    loop {
        match approval.on_response(relay.approver(&req)).unwrap() {
            ApprovalStep::Send(next) => req = next,
            ApprovalStep::Review(facts) => {
                assert_eq!(facts.device_name, "Anna's laptop");
                req = match key {
                    Some(key) => approval.approve(key, ACCOUNT_ID).unwrap(),
                    None => approval.deny(DenyReason::Refused).unwrap(),
                };
            }
            other => return other,
        }
    }
}

fn assert_signed_in(step: SignInStep) {
    let SignInStep::Done(done) = step else {
        panic!("not signed in: {step:?}")
    };
    assert_eq!(done.master_key.as_bytes(), master().as_bytes());
    assert_eq!(done.account_id, ACCOUNT_ID);
    assert_eq!(done.email, EMAIL);
    assert!(done.session_token.as_ref().is_some_and(|t| t.starts_with("sess-")));
}

fn ended(step: SignInStep) -> EndReason {
    match step {
        SignInStep::Ended(reason) => reason,
        other => panic!("not ended: {other:?}"),
    }
}

#[test]
fn scan_signs_in_and_unlocks() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    assert!(shown.qr_text.starts_with("beebeeb-link:v3:"));
    assert!(shown.authorize_url.is_none());
    assert!(matches!(poll(&mut relay, &mut flow), SignInStep::Waiting { secs: 2 }));

    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    let step = approve_until(&mut relay, &mut approval, first, Some(&master()));
    assert!(matches!(step, ApprovalStep::Approved { redirect_to: None }), "{step:?}");
    assert_eq!(approval.facts().unwrap().via, "scan");
    assert_signed_in(poll(&mut relay, &mut flow));
    assert!(flow.poll().is_err(), "a finished sign-in sends nothing more");
    // The QR's scan secret and the typed code never reached the server.
    let body = wire::enc(&wire::dec(shown.qr_text.strip_prefix("beebeeb-link:v3:").unwrap()).unwrap()[48..80]);
    for seen in &relay.seen {
        assert!(!seen.contains(body.as_str()) && !seen.contains(&shown.qr_text[16..]));
    }
}

#[test]
fn redirect_signs_in_with_the_code_and_verifier_only() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, Some(REDIRECT));
    let url = shown.authorize_url.as_ref().unwrap();
    assert!(url.starts_with(&format!("{PAGE}/authorize?request=")));
    assert!(url.ends_with(&format!("#{}", shown.qr_text.as_str())));
    let started = &relay.seen[0];
    assert!(started.contains("code_challenge=") && !started.contains("code_verifier"));

    let (mut approval, first) = Approval::from_authorize_url(url).unwrap();
    let ApprovalStep::Approved { redirect_to: Some(to) } =
        approve_until(&mut relay, &mut approval, first, Some(&master()))
    else {
        panic!("no redirect")
    };
    // A redirect approval is never collected by polling.
    assert!(matches!(poll(&mut relay, &mut flow), SignInStep::Waiting { .. }));
    let req = flow.finish_redirect(&to).unwrap();
    assert_signed_in(flow.on_token(relay.device(&req)));
    assert_eq!(
        flow.finish_redirect(&to).unwrap_err(),
        AuthFlowError::WrongState,
        "one callback"
    );
}

/// What a start gives when the server's authorize address is what `made` makes of the handoff id. The
/// page for the typed code is the right one.
fn started_at(account_origin: Option<&str>, made: impl Fn(&str) -> String) -> Result<Shown, AuthFlowError> {
    let (mut flow, req) = SignIn::start(ClientInfo {
        account_origin: account_origin.map(str::to_owned),
        ..info(Some(REDIRECT))
    })?;
    let mut answer = Relay::default().device(&req);
    answer.body["verification_uri"] = json!(format!("{}/device", account_origin.unwrap_or(ACCOUNT_PAGE_ORIGIN)));
    answer.body["authorization_uri"] = json!(made(&form_fields(&req)["handoff_id"]));
    flow.on_started(answer)
}

#[test]
fn the_qr_text_goes_to_the_account_page_only() {
    let own = |id: &str| format!("{PAGE}/authorize?request={id}&client_id=pass-desktop");
    let shown = started_at(Some(PAGE), own).unwrap();
    let tail = format!("&client_id=pass-desktop#{}", shown.qr_text.as_str());
    assert!(shown.authorize_url.unwrap().ends_with(&tail));
    for page in [
        "https://localhost:5176/authorize",
        "http://localhost/authorize",
        "http://localhost:51760/authorize",
        "http://localhost:5176@example.test/authorize",
        "http://localhost:5176.example.test/authorize",
        "http://anna@localhost:5176/authorize",
        "http://localhost:5176\\@example.test/authorize",
        "http://localhost:5176/\\example.test/authorize",
        "http://local\thost:5176/authorize",
        "http://localhost:5176/author\nize",
        " http://localhost:5176/authorize",
        "http://localhost:5176",
        "http://localhost:5176/",
        "http://localhost:5176/authorize/",
        "http://localhost:5176/authorize/../x",
        "http://localhost:5176/device",
        "//localhost:5176/authorize",
        "https://example.test/authorize",
        "javascript:alert(1)//http://localhost:5176/authorize",
    ] {
        assert!(
            matches!(
                started_at(Some(PAGE), |id| format!("{page}?request={id}")),
                Err(AuthFlowError::Protocol(_))
            ),
            "{page}"
        );
    }
}

#[test]
fn the_code_is_typed_on_the_account_page_only() {
    let started = |account_origin: Option<&str>, uri: &str| {
        let (mut flow, req) = SignIn::start(ClientInfo {
            account_origin: account_origin.map(str::to_owned),
            ..info(None)
        })
        .unwrap();
        let mut answer = Relay::default().device(&req);
        answer.body["verification_uri"] = json!(uri);
        flow.on_started(answer).map(|shown| shown.verification_uri)
    };
    let own = format!("{PAGE}/device");
    let public = format!("{ACCOUNT_PAGE_ORIGIN}/device");
    assert_eq!(started(Some(PAGE), &own), Ok(own.clone()));
    assert_eq!(started(None, &public), Ok(public.clone()));
    assert!(matches!(started(None, &own), Err(AuthFlowError::Protocol(_))));
    for bad in [
        public.as_str(),
        "",
        "http://localhost:5176",
        "http://localhost:5176/",
        "http://localhost:5176/device/",
        "http://localhost:5176/device?code=1",
        "http://localhost:5176/device#a",
        "http://localhost:5176/devices",
        "http://localhost:5176/authorize",
        "http://localhost:5176//device",
        "http://localhost:51760/device",
        "http://localhost:5176@example.test/device",
        "http://localhost:5176.example.test/device",
        "HTTP://localhost:5176/device",
        "https://localhost:5176/device",
        " http://localhost:5176/device",
        "//localhost:5176/device",
        "/device",
        "https://example.test/device",
    ] {
        assert!(
            matches!(started(Some(PAGE), bad), Err(AuthFlowError::Protocol(_))),
            "{bad}"
        );
    }
}

#[test]
fn an_app_that_names_no_account_page_opens_the_public_one() {
    let public = |id: &str| format!("{ACCOUNT_PAGE_ORIGIN}/authorize?request={id}");
    assert!(started_at(None, public).unwrap().authorize_url.is_some());
    assert!(matches!(
        started_at(None, |id| format!("{PAGE}/authorize?request={id}")),
        Err(AuthFlowError::Protocol(_))
    ));
    assert!(matches!(
        started_at(Some(PAGE), public),
        Err(AuthFlowError::Protocol(_))
    ));
}

#[test]
fn an_account_page_that_is_no_origin_is_refused_at_the_start() {
    let start = |origin: &str| {
        SignIn::start(ClientInfo {
            account_origin: Some(origin.into()),
            ..info(None)
        })
        .map(|_| ())
    };
    for origin in [
        "https://account.beebeeb.io",
        "https://account.example.test:8443",
        "http://localhost:5176",
        "http://127.0.0.1",
        "http://[::1]:5176",
    ] {
        assert_eq!(start(origin), Ok(()), "{origin}");
    }
    for bad in [
        "",
        "account.beebeeb.io",
        "https://",
        "https://account.beebeeb.io/",
        "https://account.beebeeb.io/authorize",
        "https://account.beebeeb.io?a=1",
        "https://account.beebeeb.io#a",
        "https://account.beebeeb.io:",
        "https://account.beebeeb.io:0",
        "https://account.beebeeb.io:+443",
        "https://account.beebeeb.io:65536",
        "https://anna@account.beebeeb.io",
        "https://account.beebeeb.io\\",
        "https://account.\tbeebeeb.io",
        " https://account.beebeeb.io",
        "https://Account.beebeeb.io",
        "http://account.beebeeb.io",
        "http://localhost.example.test",
        "http://10.0.0.1",
        "beebeeb-drive://signin",
    ] {
        assert!(matches!(start(bad), Err(AuthFlowError::InvalidInput(_))), "{bad}");
    }
}

#[test]
fn a_stale_or_foreign_callback_is_refused() {
    let mut relay = Relay::default();
    let (mut older, _) = start(&mut relay, Some(REDIRECT));
    let (mut flow, shown) = start(&mut relay, Some(REDIRECT));
    let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
    let ApprovalStep::Approved { redirect_to: Some(to) } =
        approve_until(&mut relay, &mut approval, first, Some(&master()))
    else {
        panic!("no redirect")
    };
    // Another (older) sign-in of the same client does not take this callback.
    assert!(matches!(
        older.finish_redirect(&to),
        Err(AuthFlowError::InvalidInput(_))
    ));
    // Not this client's address, no state, a repeated field.
    let elsewhere = to.replace("127.0.0.1:53111", "127.0.0.1:9");
    assert!(matches!(
        flow.finish_redirect(&elsewhere),
        Err(AuthFlowError::InvalidInput(_))
    ));
    let no_state = to.split("&state=").next().unwrap().to_owned();
    assert!(matches!(
        flow.finish_redirect(&no_state),
        Err(AuthFlowError::InvalidInput(_))
    ));
    assert!(matches!(
        flow.finish_redirect(&format!("{to}&code=x")),
        Err(AuthFlowError::InvalidInput(_))
    ));
    // A forged code is sent but the server refuses it; the flow ends.
    let forged = to.replace("code=ac-", "code=xx-");
    let req = flow.finish_redirect(&forged).unwrap();
    assert_eq!(ended(flow.on_token(relay.device(&req))), EndReason::Failed);
}

/// A redirect sign-in that the person refuses on the page: the flow and the address the page goes back to.
fn refused_on_the_page(relay: &mut Relay) -> (SignIn, String) {
    let (flow, shown) = start(relay, Some(REDIRECT));
    let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
    assert!(approval.denied_redirect_to().is_none());
    assert!(matches!(
        approve_until(relay, &mut approval, first, None),
        ApprovalStep::Ended(EndReason::Denied)
    ));
    let to = approval.denied_redirect_to().unwrap().to_owned();
    (flow, to)
}

#[test]
fn a_refusal_comes_back_through_the_browser_and_the_server_confirms_it() {
    let mut relay = Relay::default();
    let (mut flow, to) = refused_on_the_page(&mut relay);
    assert!(to.starts_with(&format!("{REDIRECT}?error=access_denied&state=")));
    let req = flow.finish_redirect(&to).unwrap();
    assert_eq!(form_fields(&req)["grant_type"], GRANT_DEVICE_CODE);
    // Asked too soon after the poll before it: wait, then the answer.
    assert!(matches!(
        flow.on_token(bad(400, "slow_down")),
        SignInStep::Waiting { secs: 7 }
    ));
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Denied);
    assert_eq!(flow.finish_redirect(&to).unwrap_err(), AuthFlowError::WrongState);
}

#[test]
fn a_product_that_is_off_goes_back_to_the_app_as_its_own_end() {
    let mut relay = Relay {
        product_off: true,
        ..Relay::default()
    };
    let (mut flow, shown) = start(&mut relay, Some(REDIRECT));
    let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
    let step = approve_until(&mut relay, &mut approval, first, Some(&master()));
    assert!(matches!(step, ApprovalStep::Ended(EndReason::ProductOff)), "{step:?}");
    let to = approval.denied_redirect_to().unwrap().to_owned();
    let req = flow.finish_redirect(&to).unwrap();
    assert_eq!(ended(flow.on_token(relay.device(&req))), EndReason::ProductOff);
    assert_eq!(EndReason::ProductOff.code(), "product_off");

    // From another device: the same end, and no browser to send anywhere.
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, Some(&master())),
        ApprovalStep::Ended(EndReason::ProductOff)
    ));
    assert!(approval.denied_redirect_to().is_none());
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::ProductOff);
}

/// An approval at the review.
fn reviewed(relay: &mut Relay, shown: &Shown) -> Approval {
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    let step = approval.on_response(relay.approver(&first)).unwrap();
    assert!(matches!(step, ApprovalStep::Review(_)), "{step:?}");
    approval
}

#[test]
fn a_refusal_the_server_did_not_store_can_be_sent_again() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let mut approval = reviewed(&mut relay, &shown);
    approval.deny(DenyReason::Refused).unwrap();
    assert_eq!(
        approval.on_response(bad(503, "unavailable")).unwrap_err(),
        AuthFlowError::Server { status: 503 }
    );
    let mut limited = bad(429, "rate_limited");
    limited.retry_after_secs = Some(5);
    approval.deny(DenyReason::Refused).unwrap();
    assert_eq!(
        approval.on_response(limited).unwrap_err(),
        AuthFlowError::RateLimited { retry_after_secs: 5 }
    );
    assert!(approval.approve(&master(), ACCOUNT_ID).is_err(), "no way back to yes");
    // No answer came at all.
    approval.deny(DenyReason::Refused).unwrap();
    let again = approval.deny(DenyReason::Refused).unwrap();
    assert!(matches!(
        approval.on_response(relay.approver(&again)).unwrap(),
        ApprovalStep::Ended(EndReason::Denied)
    ));
    assert!(approval.deny(DenyReason::Refused).is_err());
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Denied);
}

#[test]
fn a_refusal_of_a_request_that_ended_before_it_is_not_called_one() {
    for status in [404, 409, 410] {
        let mut relay = Relay::default();
        let (_flow, shown) = start(&mut relay, None);
        for reason in [DenyReason::Refused, DenyReason::WrongCode] {
            let mut approval = reviewed(&mut relay, &shown);
            approval.deny(reason).unwrap();
            let answer = approval.on_response(bad(status, "over"));
            match (reason, status) {
                (DenyReason::WrongCode, _) => {
                    assert!(matches!(answer, Ok(ApprovalStep::Ended(EndReason::WrongCode))));
                }
                (_, 409) => assert_eq!(answer.unwrap_err(), AuthFlowError::AlreadyHandled),
                _ => assert!(matches!(answer, Ok(ApprovalStep::Ended(EndReason::Expired)))),
            }
            assert_eq!(approval.deny(reason).unwrap_err(), AuthFlowError::WrongState);
        }
    }
}

#[test]
fn cancel_drops_the_key_and_leaves_the_review() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let mut approval = reviewed(&mut relay, &shown);
    let late = approval.approve(&master(), ACCOUNT_ID).unwrap();
    assert_eq!(
        approval.deny(DenyReason::Refused).unwrap_err(),
        AuthFlowError::WrongState,
        "the approval is under way"
    );
    approval.cancel();
    assert_eq!(
        approval.on_response(relay.approver(&late)).unwrap_err(),
        AuthFlowError::WrongState
    );
    let first = approval.approve(&master(), ACCOUNT_ID).unwrap();
    let step = approve_until(&mut relay, &mut approval, first, None);
    assert!(matches!(step, ApprovalStep::Approved { redirect_to: None }), "{step:?}");
    approval.cancel();
    assert!(approval.approve(&master(), ACCOUNT_ID).is_err(), "over stays over");
    assert_signed_in(poll(&mut relay, &mut flow));
}

#[test]
fn a_refusal_reaches_a_sign_in_that_was_suspended() {
    let mut relay = Relay::default();
    let (flow, to) = refused_on_the_page(&mut relay);
    let blob = flow.suspend(&[7u8; 32]).unwrap();
    drop(flow);
    let mut flow = SignIn::resume(&blob, &[7u8; 32]).unwrap();
    let req = flow.finish_redirect(&to).unwrap();
    assert_eq!(ended(flow.on_token(relay.device(&req))), EndReason::Denied);
}

#[test]
fn no_callback_ends_a_sign_in_that_the_server_did_not_end() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, Some(REDIRECT));
    let state = relay.reqs[0].handoff_id.clone();
    for foreign in [
        format!("{REDIRECT}?error=access_denied"),
        format!("{REDIRECT}?error=access_denied&state=AAAAAAAAAAAAAAAAAAAAAA"),
        format!("{REDIRECT}?error=access_denied&state={state}&state={state}"),
        format!("http://127.0.0.1:9/signin?error=access_denied&state={state}"),
    ] {
        assert!(
            matches!(flow.finish_redirect(&foreign), Err(AuthFlowError::InvalidInput(_))),
            "{foreign}"
        );
    }
    // Even with the right state it is only a question to the server.
    let forged = format!("{REDIRECT}?error=access_denied&state={state}");
    let req = flow.finish_redirect(&forged).unwrap();
    assert!(matches!(flow.on_token(relay.device(&req)), SignInStep::Waiting { .. }));
    let other = format!("{REDIRECT}?error=server_error&state={state}");
    assert!(matches!(flow.finish_redirect(&other), Err(AuthFlowError::Protocol(_))));

    let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
    let ApprovalStep::Approved { redirect_to: Some(to) } =
        approve_until(&mut relay, &mut approval, first, Some(&master()))
    else {
        panic!("no redirect")
    };
    let req = flow.finish_redirect(&to).unwrap();
    assert!(matches!(flow.finish_redirect(&to), Err(AuthFlowError::InvalidInput(_))));
    assert_signed_in(flow.on_token(relay.device(&req)));
}

#[test]
fn the_browser_goes_back_only_to_an_address_of_this_request() {
    let id = [5u8; 16];
    let state = wire::enc(&id);
    let ok = |to: &str, denied| wire::is_return_address(to, &id, denied);
    for base in [
        "beebeeb-drive://signin",
        "https://app.beebeeb.io/signin",
        "http://127.0.0.1:53111/signin",
        "http://localhost:5175/signin",
    ] {
        assert!(ok(&format!("{base}?code=c&state={state}"), false), "{base}");
        assert!(ok(&format!("{base}?error=access_denied&state={state}"), true), "{base}");
        assert!(!ok(&format!("{base}?code=c&state={state}"), true), "{base}");
        assert!(
            !ok(&format!("{base}?error=access_denied&state={state}"), false),
            "{base}"
        );
        assert!(!ok(&format!("{base}?code=&state={state}"), false), "{base}");
        assert!(!ok(&format!("{base}?code=c&state=AAAA"), false), "{base}");
        assert!(!ok(&format!("{base}?code=c"), false), "{base}");
    }
    assert!(ok(&format!("https://x.example/cb?a=1&code=c&state={state}#f"), false));
    for bad in [
        "javascript://signin/%0aalert(1)",
        "javascript:alert(1)",
        "data:text/html,x",
        "other-app://signin",
        "http://example.test/signin",
        "http://127.0.0.1:80@example.test/signin",
        "https://",
        "https://app.beebeeb.io\\@example.test/signin",
        " https://app.beebeeb.io/signin",
        "/signin",
    ] {
        assert!(!ok(&format!("{bad}?code=c&state={state}"), false), "{bad}");
    }
}

#[test]
fn an_approver_that_is_not_the_browser_of_the_new_device_goes_nowhere() {
    let mut relay = Relay::default();
    let (_flow, shown) = start(&mut relay, Some(REDIRECT));
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    approve_until(&mut relay, &mut approval, first, None);
    assert!(approval.denied_redirect_to().is_none());
}

#[test]
fn an_address_the_server_made_up_is_not_opened() {
    let mut relay = Relay::default();
    for denied in [true, false] {
        let (_flow, shown) = start(&mut relay, Some(REDIRECT));
        let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
        approval.on_response(relay.approver(&first)).unwrap();
        let req = if denied {
            approval.deny(DenyReason::Refused).unwrap()
        } else {
            let start = approval.approve(&master(), ACCOUNT_ID).unwrap();
            let ApprovalStep::Send(req) = approval.on_response(relay.approver(&start)).unwrap() else {
                panic!("no approve request")
            };
            req
        };
        let mut answer = relay.approver(&req);
        answer.body["redirect_to"] = json!("javascript://signin/?code=c&error=access_denied");
        if denied {
            assert!(matches!(
                approval.on_response(answer).unwrap(),
                ApprovalStep::Ended(EndReason::Denied)
            ));
            assert!(approval.denied_redirect_to().is_none());
        } else {
            assert!(matches!(approval.on_response(answer), Err(AuthFlowError::Protocol(_))));
        }
    }
}

#[test]
fn typed_code_sends_four_characters_and_signs_in() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let typed = shown.typed_code.as_str();
    assert_eq!(typed.len(), 14, "ABCD-EFGH-JKLM");
    let secret_part = typed[5..].replace('-', "");

    let (mut approval, first) = Approval::from_typed(&typed.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(first.body.as_ref().unwrap()["user_code"], json!(&typed[..4]));
    // Lookup, then the SPAKE2 message; the device has not answered yet.
    let step = approve_until(&mut relay, &mut approval, first, Some(&master()));
    assert!(matches!(step, ApprovalStep::WaitForDevice { .. }), "{step:?}");
    // The device's poll carries the approver's message back and answers it on the next poll.
    assert!(matches!(poll(&mut relay, &mut flow), SignInStep::Waiting { .. }));
    assert!(matches!(poll(&mut relay, &mut flow), SignInStep::Waiting { .. }));
    let again = approval.poll().unwrap();
    let step = approve_until(&mut relay, &mut approval, again, Some(&master()));
    assert!(matches!(step, ApprovalStep::Approved { redirect_to: None }), "{step:?}");
    assert_signed_in(poll(&mut relay, &mut flow));
    for seen in &relay.seen {
        assert!(!seen.contains(&secret_part), "the 8 characters never reach the server");
    }
}

#[test]
fn a_part_of_a_shown_code_is_refused_before_any_request() {
    for _ in 0..64 {
        let mut relay = Relay::default();
        let (_flow, shown) = start(&mut relay, None);
        let code = shown.typed_code.replace('-', "");
        assert_eq!(code.len(), 12);
        let mut parts: Vec<String> = (0..=4).map(|from| code[from..from + 8].to_owned()).collect();
        parts.push(format!("{}{}", &code[..4], &code[8..]));
        for part in parts {
            assert!(
                matches!(Approval::from_typed(&part), Err(AuthFlowError::InvalidInput(_))),
                "eight characters of a code of twelve"
            );
        }
    }
}

/// A typed code up to the approver's SPAKE2 message, not sent yet.
fn typed_message(relay: &mut Relay, shown: &Shown) -> (Approval, HttpRequest) {
    let (mut approval, first) = Approval::from_typed(&shown.typed_code).unwrap();
    let ApprovalStep::Send(message) = approval.on_response(relay.approver(&first)).unwrap() else {
        panic!("no SPAKE2 message")
    };
    (approval, message)
}

#[test]
fn a_spake2_message_without_a_good_answer_is_sent_again_and_is_no_second_guess() {
    // Not stored, and stored with only the answer lost.
    for stored in [false, true] {
        let mut relay = Relay::default();
        let (mut flow, shown) = start(&mut relay, None);
        let (mut approval, message) = typed_message(&mut relay, &shown);
        if stored {
            assert!(relay.approver(&message).ok());
        }
        assert_eq!(
            approval.on_response(bad(503, "unavailable")).unwrap_err(),
            AuthFlowError::Server { status: 503 }
        );
        let again = approval.poll().unwrap();
        assert_eq!((again.method, &again.path), (Method::Post, &message.path));
        assert_eq!(again.body, message.body);
        assert!(matches!(
            approve_until(&mut relay, &mut approval, again, Some(&master())),
            ApprovalStep::WaitForDevice { .. }
        ));
        poll(&mut relay, &mut flow);
        poll(&mut relay, &mut flow);
        let check = approval.poll().unwrap();
        assert_eq!(check.method, Method::Get);
        assert!(matches!(
            approve_until(&mut relay, &mut approval, check, Some(&master())),
            ApprovalStep::Approved { redirect_to: None }
        ));
        assert_signed_in(poll(&mut relay, &mut flow));
    }
    // The person can also refuse, and a request that is over ends the approval.
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, _) = typed_message(&mut relay, &shown);
    approval.on_response(bad(503, "unavailable")).unwrap_err();
    let refusal = approval.deny(DenyReason::Refused).unwrap();
    approval.on_response(relay.approver(&refusal)).unwrap();
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Denied);
    let (_flow, shown) = start(&mut relay, None);
    let (mut approval, _) = typed_message(&mut relay, &shown);
    assert_eq!(
        approval.on_response(bad(409, "over")).unwrap_err(),
        AuthFlowError::AlreadyHandled
    );
    assert_eq!(approval.poll().unwrap_err(), AuthFlowError::WrongState);
}

#[test]
fn an_error_on_the_look_up_ends_the_approval_and_the_same_code_works_again() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, _) = Approval::from_typed(&shown.typed_code).unwrap();
    approval.on_response(bad(503, "unavailable")).unwrap_err();
    assert_eq!(approval.poll().unwrap_err(), AuthFlowError::WrongState);
    let (mut approval, message) = typed_message(&mut relay, &shown);
    approve_until(&mut relay, &mut approval, message, Some(&master()));
    poll(&mut relay, &mut flow);
    poll(&mut relay, &mut flow);
    let check = approval.poll().unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, check, Some(&master())),
        ApprovalStep::Approved { redirect_to: None }
    ));
    assert_signed_in(poll(&mut relay, &mut flow));
}

#[test]
fn a_look_for_the_new_devices_answer_that_fails_is_done_again() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, message) = typed_message(&mut relay, &shown);
    approve_until(&mut relay, &mut approval, message, Some(&master()));
    poll(&mut relay, &mut flow);
    poll(&mut relay, &mut flow);
    for status in [503, 502, 401] {
        approval.poll().unwrap();
        approval.on_response(bad(status, "unavailable")).unwrap_err();
    }
    let mut limited = bad(429, "rate_limited");
    limited.retry_after_secs = Some(5);
    assert_eq!(
        approval.on_response(limited).unwrap_err(),
        AuthFlowError::RateLimited { retry_after_secs: 5 }
    );
    let check = approval.poll().unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, check, Some(&master())),
        ApprovalStep::Approved { redirect_to: None }
    ));
    assert_signed_in(poll(&mut relay, &mut flow));
}

#[test]
fn a_proof_request_that_fails_drops_the_key_and_leaves_the_review() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let mut approval = reviewed(&mut relay, &shown);
    for status in [503, 403, 401] {
        let request = approval.approve(&master(), ACCOUNT_ID).unwrap();
        approval.on_response(bad(status, "unavailable")).unwrap_err();
        // Nothing is left to approve with: a good answer that comes now is not taken.
        assert_eq!(
            approval.on_response(relay.approver(&request)).unwrap_err(),
            AuthFlowError::WrongState
        );
    }
    let first = approval.approve(&master(), ACCOUNT_ID).unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, None),
        ApprovalStep::Approved { redirect_to: None }
    ));
    assert_signed_in(poll(&mut relay, &mut flow));

    // A typed code stays confirmed; and the person can refuse instead.
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, message) = typed_message(&mut relay, &shown);
    approve_until(&mut relay, &mut approval, message, None);
    poll(&mut relay, &mut flow);
    poll(&mut relay, &mut flow);
    let check = approval.poll().unwrap();
    assert!(matches!(
        approval.on_response(relay.approver(&check)).unwrap(),
        ApprovalStep::Review(_)
    ));
    approval.approve(&master(), ACCOUNT_ID).unwrap();
    approval.on_response(bad(503, "unavailable")).unwrap_err();
    let first = approval.approve(&master(), ACCOUNT_ID).unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, None),
        ApprovalStep::Approved { redirect_to: None }
    ));
    assert_signed_in(poll(&mut relay, &mut flow));
    let (mut flow, shown) = start(&mut relay, None);
    let mut approval = reviewed(&mut relay, &shown);
    approval.approve(&master(), ACCOUNT_ID).unwrap();
    approval.on_response(bad(503, "unavailable")).unwrap_err();
    let refusal = approval.deny(DenyReason::Refused).unwrap();
    approval.on_response(relay.approver(&refusal)).unwrap();
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Denied);
}

#[test]
fn a_wrong_typed_code_denies_itself_and_both_sides_say_so() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let mut typed = shown.typed_code.to_string();
    let last = typed.pop().unwrap();
    typed.push(if last == '2' { '3' } else { '2' });

    let (mut approval, first) = Approval::from_typed(&typed).unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, Some(&master())),
        ApprovalStep::WaitForDevice { .. }
    ));
    poll(&mut relay, &mut flow);
    poll(&mut relay, &mut flow);
    // The answer does not confirm: the flow sends deny(wrong_code) by itself, never a seal.
    let check = approval.poll().unwrap();
    let ApprovalStep::Send(deny) = approval.on_response(relay.approver(&check)).unwrap() else {
        panic!("no deny")
    };
    assert!(deny.path.ends_with("/deny"));
    assert_eq!(deny.body.as_ref().unwrap()["reason"], "wrong_code");
    // The server did not store it, or no answer came: the same refusal goes out again.
    assert_eq!(
        approval.on_response(bad(503, "unavailable")).unwrap_err(),
        AuthFlowError::Server { status: 503 }
    );
    approval.poll().unwrap();
    let again = approval.poll().unwrap();
    assert_eq!((again.method, &again.path), (Method::Post, &deny.path));
    assert_eq!(again.body, deny.body);
    assert!(matches!(
        approval.on_response(relay.approver(&again)).unwrap(),
        ApprovalStep::Ended(EndReason::WrongCode)
    ));
    assert!(approval.approve(&master(), ACCOUNT_ID).is_err());
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::WrongCode);
}

#[test]
fn denied_ends_both_sides() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, None),
        ApprovalStep::Ended(EndReason::Denied)
    ));
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Denied);
}

#[test]
fn expired_ends_both_sides() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    relay.reqs[0].state = State::Expired;
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Expired);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    assert!(matches!(
        approval.on_response(relay.approver(&first)).unwrap(),
        ApprovalStep::Ended(EndReason::Expired)
    ));
    // Gone between review and approve.
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    assert!(matches!(
        approval.on_response(relay.approver(&first)).unwrap(),
        ApprovalStep::Review(_)
    ));
    let proof = approval.approve(&master(), ACCOUNT_ID).unwrap();
    relay.reqs[1].state = State::Expired;
    assert!(matches!(
        approval.on_response(relay.approver(&proof)).unwrap(),
        ApprovalStep::Ended(EndReason::Expired)
    ));
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Expired);
}

#[test]
fn an_unproven_approver_is_refused() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    let other = MasterKey::from_bytes([9; 32]);
    assert!(matches!(
        approve_until(&mut relay, &mut approval, first, Some(&other)),
        ApprovalStep::Ended(EndReason::Failed)
    ));
    assert!(
        matches!(poll(&mut relay, &mut flow), SignInStep::Waiting { .. }),
        "nothing approved"
    );
}

#[test]
fn a_swapped_device_key_or_name_is_refused_before_sealing() {
    for tamper in [0, 1, 2] {
        let mut relay = Relay::default();
        let (_flow, shown) = start(&mut relay, None);
        let (_other, _) = start(&mut relay, None);
        match tamper {
            0 => relay.reqs[0].handoff_key = relay.reqs[1].handoff_key.clone(),
            1 => relay.reqs[0].device_name = "Attacker phone".into(),
            _ => relay.reqs[0].handoff_id = relay.reqs[1].handoff_id.clone(),
        }
        let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
        let first = if tamper == 2 {
            // The relay answers the lookup with another request.
            let mut first = first;
            first.body = Some(json!({ "handoff_id": relay.reqs[0].handoff_id }));
            first
        } else {
            first
        };
        assert!(matches!(
            approval.on_response(relay.approver(&first)).unwrap(),
            ApprovalStep::Ended(EndReason::Failed)
        ));
        assert!(approval.approve(&master(), ACCOUNT_ID).is_err(), "nothing to seal");
    }
}

#[test]
fn a_tampered_seal_or_a_redirect_seal_by_polling_fails_on_the_device() {
    let mut relay = Relay::default();
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    approve_until(&mut relay, &mut approval, first, Some(&master()));
    if let State::Approved(handoff) = &mut relay.reqs[0].state {
        let mut ct = wire::dec(handoff["ciphertext"].as_str().unwrap()).unwrap().to_vec();
        ct[0] ^= 1;
        handoff["ciphertext"] = json!(wire::enc(&ct));
    }
    assert_eq!(ended(poll(&mut relay, &mut flow)), EndReason::Failed);

    // A server that hands a redirect seal to a poll: the device refuses it.
    let (mut flow, shown) = start(&mut relay, None);
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    approve_until(&mut relay, &mut approval, first, Some(&master()));
    let req = flow.poll().unwrap();
    let mut answer = relay.device(&req);
    answer.body["handoff"]["mode"] = json!("redirect");
    assert_eq!(ended(flow.on_token(answer)), EndReason::Failed);
}

#[test]
fn station_code_moves_no_key() {
    let mut relay = Relay::default();
    relay.station_request("BCDF-GH29");
    let (mut approval, first) = Approval::from_typed("bcdf gh29").unwrap();
    assert_eq!(first.body.as_ref().unwrap()["user_code"], "BCDF-GH29");
    let ApprovalStep::Review(facts) = approval.on_response(relay.approver(&first)).unwrap() else {
        panic!("no review")
    };
    assert_eq!(facts.via, "none");
    assert_eq!(
        facts.check_words.as_deref(),
        Some(&["amber".to_owned(), "delta".into(), "orbit".into()][..])
    );
    assert!(
        approval.approve(&master(), ACCOUNT_ID).is_err(),
        "no key moves for Station"
    );
    let req = approval.approve_without_key("confirm-1", Some(" Box ")).unwrap();
    assert_eq!(req.confirm_token_header(), Some("confirm-1"));
    assert_eq!(req.body.as_ref().unwrap(), &json!({ "via": "none", "name": "Box" }));
    assert!(matches!(
        approval.on_response(relay.approver(&req)).unwrap(),
        ApprovalStep::Approved { redirect_to: None }
    ));
}

#[test]
fn a_key_code_that_finds_a_keyless_request_is_refused() {
    let mut relay = Relay::default();
    relay.station_request("K7QM");
    let (mut approval, first) = Approval::from_typed("K7QM-2345-6789").unwrap();
    assert!(matches!(
        approval.on_response(relay.approver(&first)).unwrap(),
        ApprovalStep::Ended(EndReason::Failed)
    ));
}

#[test]
fn bad_input_is_refused_before_any_request() {
    assert!(Approval::from_typed("K7QM-2345").is_ok(), "8 is a Station code");
    // The last one: eight characters of an app's code that no Station code has.
    for bad in ["", "K7QM-234", "K7QM-2345-67890", "K7QM-2345-678!", "EFGH-JKLM"] {
        assert!(Approval::from_typed(bad).is_err(), "{bad}");
    }
    let mut relay = Relay::default();
    let (_flow, shown) = start(&mut relay, Some(REDIRECT));
    let url = shown.authorize_url.as_ref().unwrap().to_string();
    assert!(Approval::from_scan(&url).is_err());
    assert!(Approval::from_scan(&shown.qr_text.replace("v3:", "v2:")).is_err());
    let (_other, other) = start(&mut relay, Some(REDIRECT));
    // The QR of one request under another request's address.
    let mixed = format!(
        "{}#{}",
        other.authorize_url.as_ref().unwrap().split('#').next().unwrap(),
        shown.qr_text.as_str()
    );
    assert!(Approval::from_authorize_url(&mixed).is_err());
    assert!(Approval::from_authorize_url(url.split('#').next().unwrap()).is_err());
    assert!(
        SignIn::start(ClientInfo {
            redirect_uri: Some("http://x/signin?a=1".into()),
            ..info(None)
        })
        .is_err()
    );
    assert!(
        SignIn::start(ClientInfo {
            device_name: "\u{200B}".into(),
            ..info(None)
        })
        .is_err()
    );
}

#[test]
fn polling_follows_slow_down_rate_limits_and_server_errors() {
    let mut relay = Relay::default();
    let (mut flow, _) = start(&mut relay, None);
    assert!(matches!(
        flow.on_token(bad(400, "slow_down")),
        SignInStep::Waiting { secs: 7 }
    ));
    let mut limited = bad(429, "rate_limited");
    limited.retry_after_secs = Some(30);
    assert!(matches!(flow.on_token(limited), SignInStep::Waiting { secs: 30 }));
    let mut slower = bad(429, "slow_down");
    slower.retry_after_secs = Some(30);
    assert!(matches!(flow.on_token(slower), SignInStep::Waiting { secs: 30 }));
    assert!(matches!(
        flow.on_token(bad(503, "unavailable")),
        SignInStep::Waiting { secs: 12 }
    ));
    let key_in_use = HttpResponse::new(400, json!({ "error": "access_denied", "reason": "key_in_use" }));
    assert_eq!(ended(flow.on_token(key_in_use)), EndReason::Failed);
}

#[test]
fn the_approver_reports_rate_limits_and_unknown_codes() {
    let mut relay = Relay::default();
    let (mut approval, first) = Approval::from_typed("ZZZZ-2345-6789").unwrap();
    assert_eq!(
        approval.on_response(relay.approver(&first)).unwrap_err(),
        AuthFlowError::RequestNotFound
    );
    let (mut approval, _) = Approval::from_typed("ZZZZ-2345-6789").unwrap();
    let mut limited = bad(429, "rate_limited");
    limited.retry_after_secs = Some(600);
    assert_eq!(
        approval.on_response(limited).unwrap_err(),
        AuthFlowError::RateLimited { retry_after_secs: 600 }
    );
}

#[test]
fn the_account_page_signs_in_without_a_bearer_token() {
    let mut relay = Relay::default();
    let (mut flow, req) = SignIn::start(ClientInfo {
        client_id: ACCOUNT_WEB_CLIENT_ID.into(),
        ..info(None)
    })
    .unwrap();
    let shown = flow.on_started(relay.device(&req)).unwrap();
    let (mut approval, first) = Approval::from_scan(&shown.qr_text).unwrap();
    approve_until(&mut relay, &mut approval, first, Some(&master()));
    let req = flow.poll().unwrap();
    let mut answer = relay.device(&req);
    answer.body.as_object_mut().unwrap().remove("access_token");
    let SignInStep::Done(done) = flow.on_token(answer) else {
        panic!("not signed in")
    };
    assert!(done.session_token.is_none());
}

#[test]
fn debug_and_requests_hold_no_secret() {
    let mut relay = Relay::default();
    let (flow, shown) = start(&mut relay, Some(REDIRECT));
    let (approval, _) = Approval::from_typed(&shown.typed_code).unwrap();
    let printed = format!("{flow:?} {shown:?} {approval:?} {:?}", flow.poll().unwrap());
    for secret in [&shown.typed_code[5..9], &shown.qr_text[16..40], "dc-0"] {
        assert!(!printed.contains(secret), "{secret} in {printed}");
    }
}

#[test]
fn form_bodies_are_percent_encoded() {
    let req = HttpRequest::post(TOKEN_PATH, json!({ "a": "x y&z=1/+", "n": 5 }), RequestAuth::None);
    assert_eq!(form_body(&req).unwrap().as_str(), "a=x%20y%26z%3D1%2F%2B");
    let json_req = HttpRequest::post("/api/v1/auth/signin-requests/lookup", json!({}), RequestAuth::Session);
    assert!(form_body(&json_req).is_none());
    assert_eq!(FORM_CONTENT_TYPE, "application/x-www-form-urlencoded");
}

#[test]
fn a_suspended_redirect_sign_in_resumes_and_signs_in() {
    let mut relay = Relay::default();
    let (flow, shown) = start(&mut relay, Some(REDIRECT));
    let key = [7u8; 32];
    let blob = flow.suspend(&key).unwrap();
    drop(flow); // the page is gone
    for secret in [shown.qr_text.as_str(), shown.typed_code.as_str()] {
        assert!(!blob.contains(secret));
    }
    let (mut approval, first) = Approval::from_authorize_url(shown.authorize_url.as_ref().unwrap()).unwrap();
    let ApprovalStep::Approved { redirect_to: Some(to) } =
        approve_until(&mut relay, &mut approval, first, Some(&master()))
    else {
        panic!("no redirect")
    };
    let mut flow = SignIn::resume(&blob, &key).unwrap();
    let req = flow.finish_redirect(&to).unwrap();
    assert_signed_in(flow.on_token(relay.device(&req)));
}

#[test]
fn a_suspended_sign_in_is_refused_with_another_key_or_a_changed_blob_and_without_a_redirect() {
    let mut relay = Relay::default();
    let (flow, _) = start(&mut relay, Some(REDIRECT));
    let blob = flow.suspend(&[1u8; 32]).unwrap();
    assert!(SignIn::resume(&blob, &[2u8; 32]).is_err());
    let mut changed = blob.clone().into_bytes();
    let last = changed.len() - 3;
    changed[last] = if changed[last] == b'A' { b'B' } else { b'A' };
    assert!(SignIn::resume(&String::from_utf8(changed).unwrap(), &[1u8; 32]).is_err());
    assert!(SignIn::resume("not a blob", &[1u8; 32]).is_err());
    // The address was checked before the trip: a resumed sign-in takes no second one.
    let mut resumed = SignIn::resume(&blob, &[1u8; 32]).unwrap();
    let again = HttpResponse::new(200, json!({ "authorization_uri": "https://example.test/authorize" }));
    assert_eq!(resumed.on_started(again).unwrap_err(), AuthFlowError::WrongState);
    // A state too long to be opened again is not sealed either.
    let long = format!("http://127.0.0.1:53111/{}", "a".repeat(4096));
    let (too_long, _) = start(&mut relay, Some(long.as_str()));
    assert!(too_long.suspend(&[1u8; 32]).is_err());
    let (no_redirect, _) = start(&mut relay, None);
    assert_eq!(no_redirect.suspend(&[1u8; 32]).unwrap_err(), AuthFlowError::WrongState);
    let (unstarted, _) = SignIn::start(info(Some(REDIRECT))).unwrap();
    assert_eq!(unstarted.suspend(&[1u8; 32]).unwrap_err(), AuthFlowError::WrongState);
}
