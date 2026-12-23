# What the shared account packages get from core

For the two account packages (Android, and iPhone with Mac). Every name here is a function of `beebeeb-uniffi` in the standard build.
Rust names are `snake_case`; Kotlin and Swift get them in `camelCase`, Swift with the argument names as labels. "A n" is the number of the
wish in the Android package, "P n" in the Apple package.

Nothing here is compiled yet. The generated Swift and Kotlin files are made again in the build phase.

## Shared

- `AuthHttpRequest` has a last field `capabilities: Option<String>` (default none). When it is set, the app sends it as the header
  `X-Beebeeb-Capabilities` on that request, and on no other.
- New codes of `AuthFlowFfiError.Flow`: `password_locked` (with `retry_after_secs` when known), `partial_token_expired`,
  `phrase_not_accepted`, `key_binding_missing`, `password_wrap_stale`, `password_wrap_unreadable`, `result_unknown`.

## Keys on this device (A 1, 10, 26; P 1, 2, 6, 7, 8, 9)

`src/account_keys.rs`

- `MasterKeyHandle::seal_for_device(&self, device_secret: Vec<u8>, account_id: String) -> Result<Vec<u8>, CryptoError>`
- `MasterKeyHandle::open_device_seal(sealed: Vec<u8>, device_secret: Vec<u8>, account_id: String) -> Result<Arc<Self>, CryptoError>` (constructor)
- `MasterKeyHandle::x25519_public_key(&self) -> Result<Vec<u8>, CryptoError>`
- `MasterKeyHandle::is_same_key(&self, other: Arc<MasterKeyHandle>) -> Result<bool, CryptoError>`
- `MasterKeyHandle::from_recovery_phrase(phrase)` reads capitals and extra spaces
- `is_master_key_word(word: String) -> bool`
- `app_pin_hash(pin: String) -> Result<Vec<u8>, CryptoError>`, `app_pin_matches(pin: String, hash: Vec<u8>) -> Result<bool, CryptoError>`,
  `app_pin_wait_ms(failures: u32) -> u64`

## The password copy and the key proof (A 2, 3, 4; P 3, 4, 5)

`src/account_key_flows.rs`

- `password_wrap_request() -> AuthHttpRequest`
- `password_wrap_open(response: AuthHttpResponse, password: String, account_id: String) -> Result<Option<Arc<MasterKeyHandle>>, AuthFlowFfiError>`
- `PasswordWrapFlow::new(master_key: Arc<MasterKeyHandle>, password: String, account_id: String) -> Result<Arc<Self>, AuthFlowFfiError>`,
  `start() -> Result<AuthHttpRequest, …>`, `on_response(response) -> Result<Option<AuthHttpRequest>, …>` (none: stored)
- `KeyProofFlow::new(master_key: Arc<MasterKeyHandle>) -> Arc<Self>`, `start() -> Result<AuthHttpRequest, …>`,
  `on_response(response) -> Result<KeyProofStepFfi, …>`; `KeyProofStepFfi { Send { request }, Proven }`

## Signing in and confirming (A 5, 6, 24, 25, 30; P 13, 29, 30)

`src/auth_flow.rs`, `src/passkey.rs`

- `auth_can_submit(email: String, password_len: u32) -> bool`
- `StepUpFlow::take_confirm_token(&self) -> Result<String, AuthFlowFfiError>`,
  `StepUpFlow::attach_confirm_token_to(&self, method: String, path: String, body_json: Option<String>) -> Result<AuthHttpRequest, AuthFlowFfiError>`
- `passkey_assertion_options_json(start_json: String) -> Result<String, CryptoError>`,
  `passkey_assertion_finish_from_json(start_json: String, response_json: String) -> Result<String, CryptoError>`,
  `passkey_open_from_json(response_json: String, escrow_answer_json: String) -> Result<Option<Arc<MasterKeyHandle>>, CryptoError>`
- `PasskeyStepUpFlow::new(expected_rp_id: String, allow_localhost: bool) -> Arc<Self>`, `start() -> Result<AuthHttpRequest, …>`,
  `options_json(response) -> Result<String, …>` (the web standard's JSON) or `native_options_json(response) -> Result<String, …>` (core's
  `AssertionStart`), `finish(response_json: String) -> Result<AuthHttpRequest, …>` or `finish_native(assertion_json: String) -> Result<AuthHttpRequest, …>`,
  `on_finish_response(response) -> Result<(), …>`, then `take_confirm_token`, `attach_confirm_token(path, body_json)` and `attach_confirm_token_to`
  as on `StepUpFlow`

## Other devices (A 11, 12, 13, 14; P 16, 17, 18, 20, 21, 22, 23, 24)

`src/auth_flow.rs`

- `RequesterFactsFfi` gains `client_version: Option<String>`, `unusual_place: Option<bool>`, `same_network: Option<bool>` (default none)
- `DeviceRequestEventFfi::Approved` gains `approved_by: Option<String>`
- `ApprovalFlow::approve` can be called again after a refusal before the request was claimed; `ApprovalFlow::on_unanswered(&self) -> Result<(), AuthFlowFfiError>`
- `is_device_request_qr(text: String, app_origins: Vec<String>) -> bool`
- `device_socket_path() -> String`, `masked_address(address: String) -> String`

## Creating and recovering an account (A 7, 8, 9, 28, 29; P 10, 11, 12)

`src/signup_flow.rs`

- `signup_policy_parse(response: AuthHttpResponse) -> Result<SignupPolicyFfi, SignupFlowFfiError>`;
  `SignupPolicyFfi { min_length, code_length, code_ttl_secs, resend_after_secs: u32, terms_version, terms_url, privacy_url: Option<String> }`
- `SignupFlowHandle::check_password(password, confirmation) -> Result<PasswordEvaluationDto, …>`
- `SignupFlowHandle::on_register_unanswered(session: Option<AuthHttpResponse>) -> Result<Option<SignupCreatedFfi>, …>`
- `SignupFlowHandle::set_hardware_id(hardware_id: String) -> Result<(), …>`
- New codes: `signup_web_only`, `region_unavailable`, `disposable_email`, `account_exists`, `terms_version_stale`; `pilot_key_required` also from `on_code_sent`
- `PhraseRecoveryHandle::on_finalize_unanswered(session: Option<AuthHttpResponse>) -> Result<Option<RecoveredFfi>, …>`
- Two-factor after a new password: `RecoveredFfi::SecondFactor`, then `PhraseRecoveryHandle::verify_request(code: String) -> Result<AuthHttpRequest, …>` and
  `on_verify_response(response) -> Result<RecoveredFfi, …>`. `RecoveredFfi::SignInRequired` stays for an older server.

## Account settings and deleting (A 15 to 21, 27, 30, 31; P 25, 26, 27, 31 to 36)

`src/account_flows.rs`, all on `AccountFlowHandle` and all giving an `AccountFlowStep`

- `AccountFlowFfiError::Failed { code: String, retry_after_secs: Option<u64> }`; `resume(status, body_text, retry_after_secs = None)`
- `change_password_wrapped(current, new_password, master_key, account_id, sign_out_others, onboarding_status, onboarding_body, breach_check)`
- `resend_email_code()`, `revoke_device(device_id)`, `cancel_subscription()`
- `totp_confirm(code)` can be called again after `invalid_code`
- `delete_account_knowing_store_renewal(password, code)` after the code `store_renewal_unconfirmed`; `delete_resend()`, `deletion_state()`,
  `delete_link_info(link_token)`
- `erase_request(password, confirm_count: u64)`, `erase_status()`, `erase_cancel()`

## Answers and plans (A 22; P 14, 28, 37)

`src/session_rules.rs`, `src/offers.rs`

- `SessionAnswerFfi { Fine, Revoked, Ended, AskWho, Frozen, Suspended, Deleted }`, `session_answer_meaning(response: AuthHttpResponse) -> SessionAnswerFfi`
- `SecurityCheckFfi { key: String, satisfied: bool }`, `security_checks(response: AuthHttpResponse) -> Result<Vec<SecurityCheckFfi>, AccountFlowFfiError>`
- `offers_merge(catalog_json, source, app, provider, store_products_json) -> Result<String, OffersFfiError>`; `provider` is `apple` or `google_play`,
  anything else fails with `bad_provider`

How an app uses them. All three only read what they are given: they are quick, send nothing and keep nothing.

- `session_answer_meaning`: on the answer to every request that carried the session, never on one without it.
  - `Revoked` (only 401 `device_revoked`): the device may be cleared. `Deleted` (`account_deleted`): the account is gone.
  - `Ended` (401 `unauthorized`): keep the key and the data, and ask for a new sign-in. The server gives the same answer to a wrong password,
    code or key. So after a request that carried one (the confirmation of a password, two-factor, a key proof, a password change) do as with `AskWho`.
  - `AskWho` (any other 401): send `GET /api/v1/auth/me` with the same session and read that answer. A 200 there means that the session stands
    and the first answer was about something else; `Ended` there is certain. `AskWho` there, or no answer, changes nothing.
  - `Frozen` and `Suspended`: say so, clear nothing. `Fine`: nothing about the session, whatever the status is (also 429 and 5xx).
  - When this device got a new session while the request was on its way, send the request again before reading a 401.
- `security_checks`: on the answer to `GET /api/v1/account/security-score`, with the session. The keys are `email_verified`, `two_factor`, `passkey` and
  `master_key_saved`, in this order. A check the server does not know is not in the list, so count what is there; an empty list is "not known", not
  a score of 0. Whether all devices are recognized is never counted. App lock, backup codes and the recording of sign-ins are the app's own rows.
- `offers_merge`: after `catalog_request` and `parse_catalog` (or `default_catalog`), once with `[]` to learn the product ids to ask the store for, and
  again with what the store said. An app without products in that store gets every plan of the catalogue, with `periods` empty and `available` false.
  Every plan means also those nobody can buy: the server's catalogue has `free`, and `business` when it is published, so an app that lists plans
  leaves those out. An app that has products gets what it got before.

Not made: the product ids of other apps in the built-in catalogue (P 38). They are not known here and core does not guess them. They come with the
server's catalogue; until then such an app names the plans and sells none.

## The live connection (P 15)

`src/live_rules.rs`

- `LiveRules`: the rules for silence, close codes and coming back, for an app that has its own socket

## Fields core reads that a server may not send yet

A missing one is no error.

Answers and plans:

- `GET /api/v1/account/security-score`: `honest.totp_enabled` (true or false), `honest.passkey_count` (a number), `honest.phrase_saved` (true, or null for
  not known). Without `honest` the list has `email_verified`, from `factors[].key` and `factors[].satisfied`, and `two_factor` and `passkey` only when
  both are certainly off.
- Any answer with the session: `error` is `account_deleted`, with 401 or 403, when the session ended because the account was deleted. Without it that is `Ended`.
- `GET /api/v1/billing/plans`: `plans[].store_products.google_play.<app>.monthly` and `.yearly`, the product ids. `<app>` is the id the app gives
  `offers_merge`. The same under `store_products.apple` for other apps than `pass-ios` and `mobile-ios`.
