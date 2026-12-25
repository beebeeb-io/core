use std::cell::RefCell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use beebeeb_account::delete::{DeleteOptions, delete_account, delete_account_with, request_delete};
use beebeeb_account::plan_state::{PlanState, plan_state};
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
    let options = DeleteOptions {
        code: Some(" 123456 "),
        ..Default::default()
    };
    let r = block_on(request_delete(&http, "tok", options)).unwrap();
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
        DeleteOptions::default(),
    ))
    .unwrap_err();
    assert_eq!(e.error, AccountError::Auth("second_factor_required".into()));
    let e = block_on(request_delete(
        &Mock::new(
            409,
            r#"{"error":"delete_subscription_active","store_subscription_active":true}"#,
        ),
        "t",
        DeleteOptions::default(),
    ))
    .unwrap_err();
    assert_eq!(e.error, AccountError::Auth("managed_by_apple".into()));
    assert!(!e.can_continue, "a server that does not say so means no");
    let e = block_on(delete_account(&Mock::new(500, "boom"), "t")).unwrap_err();
    assert_eq!(
        e,
        AccountError::Http {
            status: 500,
            body: "boom".into()
        }
    );
}

const STORE_RENEWS: &str = r#"{"error":"managed_by_apple","message":"m","code":"delete_subscription_active","store_subscription_active":true,"can_continue":true,"manage_url":"https://apps.apple.com/account/subscriptions"}"#;

#[test]
fn a_store_plan_refusal_says_when_going_on_is_possible() {
    let e = block_on(request_delete(
        &Mock::new(409, STORE_RENEWS),
        "t",
        DeleteOptions::default(),
    ))
    .unwrap_err();
    assert_eq!(e.error, AccountError::Auth("managed_by_apple".into()));
    assert!(e.can_continue);
    let google = STORE_RENEWS.replace("managed_by_apple", "managed_by_google");
    let e = block_on(request_delete(&Mock::new(409, &google), "t", DeleteOptions::default())).unwrap_err();
    assert_eq!(e.error, AccountError::Auth("managed_by_google".into()));
    assert!(e.can_continue);
    let e = block_on(delete_account(&Mock::new(409, STORE_RENEWS), "t")).unwrap_err();
    assert_eq!(e, AccountError::Auth("managed_by_apple".into()));

    for body in [
        r#"{"error":"managed_by_apple","store_subscription_active":true}"#,
        r#"{"error":"managed_by_apple","can_continue":false}"#,
        r#"{"error":"managed_by_apple","can_continue":"true"}"#,
        r#"{"error":"managed_by_apple","code":"delete_subscription_active","store_subscription_active":true}"#,
        r#"{"error":"text","code":"delete_subscription_active"}"#,
        r#"{"error":"delete_already_scheduled","can_continue":true}"#,
        r#"{"error":"something_else","can_continue":true}"#,
    ] {
        let e = block_on(request_delete(&Mock::new(409, body), "t", DeleteOptions::default())).unwrap_err();
        assert!(!e.can_continue, "{body}");
    }
}

#[test]
fn the_store_renewal_goes_out_only_when_known() {
    let body_of = |options: DeleteOptions<'_>| {
        let http = Mock::new(200, "{}");
        block_on(request_delete(&http, "tok", options)).unwrap();
        block_on(delete_account_with(&http, "tok", options)).unwrap();
        let seen = http.seen.borrow();
        assert_eq!(seen[0], seen[1], "both paths send the same request");
        seen[0].2.clone().unwrap()
    };
    assert_eq!(body_of(DeleteOptions::default()), "{}");
    let known = DeleteOptions {
        code: None,
        store_renewal_known: true,
    };
    assert_eq!(body_of(known), r#"{"store_renewal_known":true}"#);
    let with_code = DeleteOptions {
        code: Some("123456"),
        ..known
    };
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body_of(with_code)).unwrap(),
        serde_json::json!({ "code": "123456", "store_renewal_known": true })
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
