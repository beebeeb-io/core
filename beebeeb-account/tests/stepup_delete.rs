use std::cell::RefCell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use beebeeb_account::delete::{delete_account, request_delete};
use beebeeb_account::plan_state::{plan_state, PlanState};
use beebeeb_account::{AccountError, AccountHttp};

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = Waker::noop().clone();
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

type Seen = (String, String, Option<String>, Vec<(String, String)>);

/// Answers every request with one canned reply and records what was sent.
struct Mock {
    reply: (u16, String),
    seen: RefCell<Vec<Seen>>,
}
impl Mock {
    fn new(status: u16, body: &str) -> Self {
        Self {
            reply: (status, body.into()),
            seen: RefCell::new(vec![]),
        }
    }
}
impl AccountHttp for Mock {
    async fn request(&self, m: &str, p: &str, b: Option<String>) -> Result<(u16, String), AccountError> {
        self.request_with_headers(m, p, b, &[]).await
    }
    async fn request_with_headers(
        &self,
        m: &str,
        p: &str,
        b: Option<String>,
        h: &[(&str, &str)],
    ) -> Result<(u16, String), AccountError> {
        let h = h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        self.seen.borrow_mut().push((m.into(), p.into(), b, h));
        Ok(self.reply.clone())
    }
    fn set_session_token(&self, _t: Option<&str>) {}
}

#[test]
fn step_up_rate_limited_reads_by_code() {
    let e = block_on(beebeeb_account::step_up::step_up(&Mock::new(429, "{}"), "pw")).unwrap_err();
    assert_eq!(e, AccountError::Auth("rate_limited".into()));
}

#[test]
fn request_delete_sends_token_header_and_code() {
    let http = Mock::new(200, r#"{"link_expires_at":"2026-12-21T00:00:00Z"}"#);
    let r = block_on(request_delete(&http, "tok", Some(" 123456 "))).unwrap();
    assert_eq!(r.link_expires_at.as_deref(), Some("2026-12-21T00:00:00Z"));
    let seen = http.seen.borrow();
    assert_eq!(seen[0].1, "/v1/auth/account/delete-request");
    assert_eq!(seen[0].2.as_deref(), Some(r#"{"code":"123456"}"#));
    assert_eq!(seen[0].3, vec![("X-Confirm-Token".to_string(), "tok".to_string())]);
}

#[test]
fn empty_token_never_goes_out() {
    let http = Mock::new(200, "{}");
    let e = block_on(delete_account(&http, "  ")).unwrap_err();
    assert_eq!(e, AccountError::Auth("confirm_token_required".into()));
    assert!(http.seen.borrow().is_empty());
}

#[test]
fn refusals_read_by_code() {
    let e = block_on(request_delete(
        &Mock::new(403, r#"{"error":"second_factor_required"}"#),
        "t",
        None,
    ))
    .unwrap_err();
    assert_eq!(e, AccountError::Auth("second_factor_required".into()));
    let e = block_on(request_delete(
        &Mock::new(
            409,
            r#"{"error":"delete_subscription_active","store_subscription_active":true}"#,
        ),
        "t",
        None,
    ))
    .unwrap_err();
    assert_eq!(e, AccountError::Auth("managed_by_apple".into()));
    let e = block_on(delete_account(&Mock::new(500, "boom"), "t")).unwrap_err();
    assert_eq!(
        e,
        AccountError::Http {
            status: 500,
            body: "boom".into()
        }
    );
}

#[test]
fn plan_state_unknown_source_reads_as_none() {
    let a = PlanState::parse(r#"{"plan":"basic","billing_source":"apple","apple":{"product_id":"io.beebeeb.pass.basic.monthly","renews":true,"status":"active","expires_at":"2026-12-31T00:00:00+00:00"}}"#).unwrap();
    assert_eq!(a.billing_source, "apple");
    assert_eq!(a.apple_product_id.as_deref(), Some("io.beebeeb.pass.basic.monthly"));
    assert!(a.renews);
    let w = PlanState::parse(r#"{"plan":"pro","billing_source":"web"}"#).unwrap();
    assert_eq!((w.billing_source.as_str(), w.renews), ("web", false));
    assert_eq!(
        PlanState::parse(r#"{"plan":"x","billing_source":"stripe"}"#)
            .unwrap()
            .billing_source,
        "none"
    );
    assert!(PlanState::parse("{}").is_none());
    let got = block_on(plan_state(&Mock::new(200, r#"{"plan":"pro","billing_source":"web"}"#))).unwrap();
    assert_eq!(got.plan, "pro");
    assert!(matches!(
        block_on(plan_state(&Mock::new(200, "{}"))),
        Err(AccountError::Format(_))
    ));
}
