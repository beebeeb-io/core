//! Deleting, erasing and the smaller account requests, one answer at a time.

use super::*;

/// The first request of `flow`, and what it makes of the answer to it.
fn answered(mut flow: AccountFlow, status: u16, body: Value) -> (String, Result<Step, AccountFlowError>) {
    let Ok(Step::Send(request)) = flow.start() else {
        panic!("no first request")
    };
    let line = format!("{} {} {}", request.method.as_str(), request.path, request.body_json());
    (line, flow.resume(ApiResponse::new(status, body)))
}

fn outcome(flow: AccountFlow, body: Value) -> AccountOutcome {
    match answered(flow, 200, body).1 {
        Ok(Step::Done(outcome)) => outcome,
        other => panic!("{other:?}"),
    }
}

fn error(flow: AccountFlow, status: u16, body: Value) -> AccountFlowError {
    answered(flow, status, body).1.unwrap_err()
}

#[test]
fn deletion_state_is_never_none_by_mistake() {
    let (line, _) = answered(AccountFlow::deletion_state(), 200, json!({ "state": "none" }));
    assert_eq!(line, "GET /api/v1/auth/account/deletion ");
    assert!(matches!(
        outcome(AccountFlow::deletion_state(), json!({ "state": "none" })),
        AccountOutcome::DeletionNone
    ));
    assert!(matches!(
        outcome(
            AccountFlow::deletion_state(),
            json!({ "state": "requested", "link_expires_at": "l" })
        ),
        AccountOutcome::DeletionRequested { link_expires_at } if link_expires_at == "l"
    ));
    let scheduled =
        json!({ "state": "scheduled", "shred_after": "s", "cancel_until": "c", "store_subscription_active": true });
    assert!(matches!(
        outcome(AccountFlow::deletion_state(), scheduled),
        AccountOutcome::DeletionScheduled { store_subscription_active: Some(true), shred_after, .. } if shred_after == "s"
    ));
    for unknown in [json!({ "state": "paused" }), json!({}), Value::Null] {
        assert_eq!(
            error(AccountFlow::deletion_state(), 200, unknown),
            AccountFlowError::Protocol
        );
    }
    assert_eq!(
        error(AccountFlow::deletion_state(), 404, Value::Null),
        AccountFlowError::Server(404)
    );
}

#[test]
fn a_link_sent_again_and_its_refusals() {
    let (line, step) = answered(
        AccountFlow::delete_resend(),
        200,
        json!({ "email_link_sent": true, "link_expires_at": "l", "scheduled": false }),
    );
    assert_eq!(line, "POST /api/v1/auth/account/delete-resend ");
    assert!(matches!(step, Ok(Step::Done(AccountOutcome::DeletionRequested { .. }))));
    for (status, code, expected) in [
        (404, "delete_link_invalid", "link_invalid"),
        (404, "delete_not_scheduled", "delete_not_scheduled"),
        (409, "delete_already_scheduled", "delete_already_scheduled"),
        (409, "delete_subscription_active", "delete_subscription_active"),
        (429, "delete_request_rate_limited", "rate_limited"),
        (502, "delete_email_failed", "delete_email_failed"),
    ] {
        let refused = error(
            AccountFlow::delete_resend(),
            status,
            json!({ "error": code, "code": code }),
        );
        assert_eq!(refused.code(), expected);
    }
}

#[test]
fn a_link_says_what_it_is_for() {
    let link = "https://app.beebeeb.io/account/delete#t=linkTok_1";
    let today = json!({ "valid": true, "scheduled": true, "store_subscription_active": false });
    let (line, step) = answered(AccountFlow::delete_link_info(link).unwrap(), 200, today);
    assert_eq!(line, r#"POST /api/v1/auth/account/delete-check {"token":"linkTok_1"}"#);
    let Ok(Step::Done(AccountOutcome::DeleteLink(info))) = step else {
        panic!("{step:?}")
    };
    assert!(info.valid && info.scheduled);
    assert_eq!((info.state.as_str(), info.email_masked), ("scheduled", None));

    let more = json!({ "valid": true, "scheduled": false, "state": "requested", "email_masked": "a***@example.eu" });
    let out = outcome(AccountFlow::delete_link_info(link).unwrap(), more);
    assert!(!format!("{out:?}").contains("example.eu"));
    let AccountOutcome::DeleteLink(info) = out else {
        panic!()
    };
    assert_eq!(info.email_masked.as_deref(), Some("a***@example.eu"));
    assert_eq!(info.store_subscription_active, None);

    assert_eq!(
        error(
            AccountFlow::delete_link_info(link).unwrap(),
            404,
            json!({ "code": "delete_link_invalid" })
        ),
        AccountFlowError::LinkInvalid
    );
}

#[test]
fn erasing_all_files() {
    let waiting = json!({ "request": { "item_count": 12, "due_at": null, "cancellable": true, "verified": false }, "created": true });
    let AccountOutcome::EraseStatus(status) = outcome(AccountFlow::erase_status(), waiting) else {
        panic!()
    };
    assert_eq!(
        (status.live_items, status.verified, status.cancellable),
        (Some(12), false, true)
    );
    let none = outcome(AccountFlow::erase_status(), json!({ "request": null, "live_items": 7 }));
    let AccountOutcome::EraseStatus(status) = none else {
        panic!()
    };
    assert_eq!(
        (status.live_items, status.verified, status.cancellable),
        (Some(7), false, false)
    );
    assert_eq!(
        error(AccountFlow::erase_status(), 200, json!({})),
        AccountFlowError::Protocol
    );

    let (line, _) = answered(AccountFlow::erase_cancel(), 200, json!({ "cancelled": true }));
    assert_eq!(line, "POST /api/v1/account/erase-request/cancel ");
    assert_eq!(
        error(
            AccountFlow::erase_cancel(),
            409,
            json!({ "error": "erase_already_started" })
        )
        .code(),
        "erase_already_started"
    );

    // Asking for it proves the password first.
    assert_eq!(
        AccountFlow::erase_request("", 12).err(),
        Some(AccountFlowError::WrongPassword)
    );
    let (line, _) = answered(AccountFlow::erase_request("pw", 12).unwrap(), 401, Value::Null);
    assert!(line.starts_with(&format!("POST {PATH_CONFIRM_START} ")), "{line}");
}

#[test]
fn cancelling_a_plan() {
    let ends = outcome(AccountFlow::cancel_subscription(), json!({ "cancel_at": "c" }));
    assert!(matches!(ends, AccountOutcome::SubscriptionCancelled { cancel_at: Some(at) } if at == "c"));
    let trial = outcome(
        AccountFlow::cancel_subscription(),
        json!({ "message": "trial cancelled" }),
    );
    assert!(matches!(
        trial,
        AccountOutcome::SubscriptionCancelled { cancel_at: None }
    ));
    for (status, code, expected) in [
        (404, "not found", "nothing_to_cancel"),
        (409, "no_subscription_to_cancel", "nothing_to_cancel"),
        (409, "managed_by_apple", "managed_by_apple"),
        (409, "managed_by_google", "managed_by_google"),
        (409, "managed_by_store", "managed_by_google"),
        (502, "External service temporarily unavailable.", "server_error"),
    ] {
        let refused = error(AccountFlow::cancel_subscription(), status, json!({ "error": code }));
        assert_eq!(refused.code(), expected);
    }
}

#[test]
fn removing_a_device_and_sending_the_email_code_again() {
    let (line, step) = answered(
        AccountFlow::revoke_device("hw-4f2a").unwrap(),
        200,
        json!({ "revoked": 2, "signed_out_current": false }),
    );
    assert_eq!(line, "DELETE /api/v1/account/devices/hw-4f2a ");
    assert!(matches!(step, Ok(Step::Done(AccountOutcome::Revoked { count: 2 }))));
    assert_eq!(
        AccountFlow::revoke_device("a/../b").err(),
        Some(AccountFlowError::Protocol)
    );
    let refused = |status, code: &str| {
        error(
            AccountFlow::revoke_device("s-1").unwrap(),
            status,
            json!({ "error": code }),
        )
    };
    assert_eq!(refused(409, "current_device"), AccountFlowError::CurrentDevice);
    assert_eq!(refused(404, "not found"), AccountFlowError::DeviceNotFound);

    let sent = json!({ "pending_email": "new@example.eu", "code_expires_in": 900, "resends_left": 2 });
    let out = outcome(AccountFlow::resend_email_code(), sent);
    assert!(matches!(out, AccountOutcome::EmailChanged { email } if email == "new@example.eu"));
    assert_eq!(
        error(AccountFlow::resend_email_code(), 404, Value::Null),
        AccountFlowError::NoEmailChange
    );
}

#[test]
fn a_host_hears_how_long_to_wait_and_which_store() {
    let fail = |flow: AccountFlow, status, body: &str, header| {
        let mut host = HostSession::new();
        host.begin(flow).unwrap();
        host.resume_after(status, body, header).map(|_| ()).unwrap_err()
    };
    let wait = |status, body, header| {
        let failure = fail(AccountFlow::delete_resend(), status, body, header);
        (failure.error.code(), failure.retry_after_secs)
    };
    assert_eq!(wait(429, "{}", Some(60)), ("rate_limited", Some(60)));
    assert_eq!(wait(429, r#"{"retry_after":17}"#, None), ("rate_limited", Some(17)));
    assert_eq!(wait(429, "{}", None), ("rate_limited", None));
    assert_eq!(wait(502, "{}", Some(5)), ("server_error", None));
    let locked = r#"{"error":"password_locked","retry_after_secs":300}"#;
    assert_eq!(wait(401, locked, None), ("password_locked", Some(300)));
    let step_up = fail(AccountFlow::verify_password("pw").unwrap(), 401, locked, None);
    assert_eq!(
        (step_up.error.code(), step_up.retry_after_secs),
        ("password_locked", Some(300))
    );

    let google = fail(
        AccountFlow::cancel_subscription(),
        409,
        r#"{"error":"managed_by_google"}"#,
        None,
    );
    assert_eq!(
        (google.error.code(), google.store),
        ("managed_by_google", Some("google_play"))
    );
    assert_eq!(fail(AccountFlow::cancel_subscription(), 404, "{}", None).store, None);
}

#[test]
fn a_two_factor_setup_survives_every_failed_confirm() {
    let mut host = HostSession::new();
    host.begin(AccountFlow::totp_setup(None, None).unwrap()).unwrap();
    host.resume(
        200,
        r#"{"secret":"S","qr_uri":"otpauth://x","backup_codes":["11111111"]}"#,
    )
    .unwrap();
    assert_eq!(host.totp_confirm("12").err(), Some(AccountFlowError::InvalidCode));
    host.totp_confirm("000000").unwrap();
    let wrong = r#"{"error":"invalid_totp_code"}"#;
    assert_eq!(host.resume(400, wrong).err(), Some(AccountFlowError::InvalidCode));
    host.totp_confirm("111111").unwrap();
    assert_eq!(host.resume(429, "{}").err(), Some(AccountFlowError::RateLimited));
    // No answer came: the same call again.
    host.totp_confirm("222222").unwrap();
    host.totp_confirm("222222").unwrap();
    let done = host.resume(200, "{}").unwrap();
    assert_eq!(done.outcome.unwrap().backup_codes.len(), 1);
    assert!(host.totp_confirm("222222").is_err());
}
