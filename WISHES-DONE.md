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

How the app uses them:

- `seal_for_device`: the app makes 32 random bytes once with the system's secure random source and keeps them in the Keychain or under an
  Android Keystore key; then it seals and stores the 61 bytes. Fast. The key itself never reaches the app. `account_id` is the lowercase user
  id from `GET /auth/me`. A secret of another length or of only zeros, and an empty account id, are `InvalidInput`.
- `open_device_seal`: at each start, with the same secret and the same account id. Fast. `Decryption` stands for every refusal: ask for the
  master key again, do not retry. Wipe the app's copy of the secret after the call.
- Signing out removes the secret and the sealed bytes. A new sign-in makes a new secret.
- `x25519_public_key`: 32 bytes, not secret, for `change_password` and `change_email`. Fast; ask it again instead of keeping it.
- `is_same_key`: two handles, also the same one twice. Fast.
- `from_recovery_phrase`: the text as typed, no trimming or lowercasing by the app. Slow (Argon2id, 256 MiB): off the main thread. Do not
  keep the text.
- `is_master_key_word`: per word while typing. Fast. Only a whole word is true, so ask when the word is finished.
- `app_pin_hash`: when the PIN is set, 4 to 12 digits, else `InvalidInput`. Slow (Argon2id, 64 MiB): off the main thread. Keep the 65 bytes
  in the system's own key store only, never in a plain file or a backup, and never keep the PIN. `Kdf` means no record was made.
- `app_pin_matches`: store the raised number of wrong tries before the call and put it back to 0 after `true`, so closing the app buys no
  try. Slow, as above. An error is no wrong try: `InvalidInput` is a record that cannot be read (set the PIN again after another proof),
  `Kdf` is too little free memory. In both cases put the number back to what it was.
- `app_pin_wait_ms`: the wait counted from the last wrong try: none up to 4 in a row, 30 seconds after 5, then 1, 5, 15 and 60 minutes. The
  app keeps the number and the time of the last try next to the record; a clock that was set back starts the full wait again. The PIN opens
  only the app's own lock: no key comes from it.

Not made: `from_keychain_bytes` and `export_for_keychain` (A 1, P 1) stay behind `legacy-bindings`, because the standard build hands out no
key bytes; the sealed form takes their place. So the standard build cannot read the plain key an older app kept: that person gives the 12
words, the password or another device once. A key kept with `passkey_wrap_vault_key` is opened once with `passkey_unwrap_vault_key` and then
sealed with `seal_for_device`.

## The password copy and the key proof (A 2, 3, 4; P 3, 4, 5)

`src/account_key_flows.rs`

- `password_wrap_request() -> AuthHttpRequest`
- `password_wrap_open(response: AuthHttpResponse, password: String, account_id: String) -> Result<Option<Arc<MasterKeyHandle>>, AuthFlowFfiError>`
- `PasswordWrapFlow::new(master_key: Arc<MasterKeyHandle>, password: String, account_id: String) -> Result<Arc<Self>, AuthFlowFfiError>`,
  `start() -> Result<AuthHttpRequest, …>`, `on_response(response) -> Result<Option<AuthHttpRequest>, …>` (none: stored)
- `KeyProofFlow::new(master_key: Arc<MasterKeyHandle>) -> Arc<Self>`, `start() -> Result<AuthHttpRequest, …>`,
  `on_response(response) -> Result<KeyProofStepFfi, …>`; `KeyProofStepFfi { Send { request }, Proven }`

How an app uses them. `account_id` is the user id of `GET /api/v1/auth/me`; capitals do not matter. Every request goes on the signed-in session.
The order after a password sign-in: open the copy, prove the key, then store a copy when there was none that opened.

- `password_wrap_request`: right after a password sign-in. The server releases the copy for 10 minutes after one, also to a session that is not
  proven yet; never after a passkey sign-in or to a session made in another way.
- `password_wrap_open`: with the answer and the password of that sign-in. Slow (a second or more, 256 MB) when there is a copy, quick when there
  is none: never on the main thread. None: go on to the 12 words or another device. `password_wrap_unreadable`: the same, and store a new copy
  afterwards. Do not keep the answer: whoever has it can try passwords on it.
- `PasswordWrapFlow`: after the key came from the 12 words, another device or a new account, when the app still has the password in hand. Send
  `start()`, then every request `on_response` gives, until it gives none: four requests. `on_response` is slow on the second and on the third answer.
  With the server's key proof on, the session must be proven first: a session that is not is refused (`server`). `invalid_credentials`: the
  password is wrong. `password_wrap_stale`: it changed meanwhile, nothing is stored; ask for the new one. Any error ends the flow, and a new try is
  a new object. A failed copy never undoes a sign-in. Core drops the password and its copy of the key when the last request is made; the app
  drops its own then, and never keeps the request bodies.
- `KeyProofFlow`: `start()`, then `on_response` twice. Quick. Send the second request at once: a challenge lives a minute and takes one answer.
  `phrase_not_accepted`: not the key of this account, or the challenge was too old. The server answers 401 to both and also to a session that
  ended just then, so ask `GET /api/v1/auth/me` before telling the person that the words are wrong. `key_binding_missing`: the server has no public
  key of this account, which says nothing about the key. An error ends the flow; a new try is a new object.
- A 401 on the other requests of these flows is `server`, never a wrong password: `session_answer_meaning` tells what it is.

Not made: the email code for a new device in the key proof (`email_code_ticket`, and `hardware_identity_secret` in the answer). The wishes do not
ask for it and `SignInFlow` sends no hardware id. A server that has that check on refuses the proof on a new device with 403, here `server`.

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

How the app uses them. Nothing here asks the network itself. Slow means Argon2id: off the main thread.

- `auth_can_submit`: on every key press in the two fields. It gets the length of the password, not the password. Fast.
- `SignInFlow`, `on_verify_response`: `wrong_code` keeps the flow, so ask for the next code. `partial_token_expired` ends it: go back to the
  password. `password_locked`: say to wait, and when `retry_after_secs` is there count it down.
- `StepUpFlow`: `start`, then `on_response` for each answer until `Confirmed`; the first `on_response` is slow. After any error make a new one.
- `attach_confirm_token_to`: once, after the confirmation. `method` in capitals: `GET`, `POST`, `PUT`, `PATCH` or `DELETE`; `path` begins with
  `/api/v1/`. Anything else, or a body that is not JSON, is `invalid_input` and leaves the token for another call. No body: give none.
- `take_confirm_token`: once, in place of an `attach_...`, for a request the app builds itself. A second call is `wrong_state`. Put it in the
  header `X-Confirm-Token` of one request at once; never store or log it. It works a few minutes, on the same session only.
- `passkey_parse_assertion_start` stays the first step of signing in: it checks the relying party. Its text is the `start_json` of the next two.
- `passkey_assertion_options_json`: the text for the platform's passkey sheet. It asks for the passkey's own secret too. Fast.
- `passkey_assertion_finish_from_json`: the body of `POST /api/v1/auth/passkey/login-finish`. The passkey's secret is left out. Fast.
- `passkey_open_from_json`: after `login-finish`, with the same response and the answer of
  `GET /api/v1/auth/vault-key-escrow/{id}` on the new session (`id` as it stands in the response). None: this passkey carries no key, so go on
  with the password, the 12 words or another device. Look at the status first: for a 404 give the body as it is, for a 5xx or no answer ask
  again. `InvalidInput` with `passkey_vault_unwrap_failed`: the key did not open. The response text can hold the passkey's secret: let go of it
  after this call, never store or log it. Fast.
- `PasskeyStepUpFlow`: `start`, `options_json` with the answer, the sheet, `finish` with its response, `on_finish_response`; then the token as on
  `StepUpFlow`. With bytes in place of the web standard's text: `native_options_json` and `finish_native`; the options are core's
  `AssertionStart` with an empty `user_id`. No passkey secret is asked for in `options_json`; with `native_options_json` do not ask for it either.
  `finish` with a text that can't be read is `invalid_input` and can be called again. A sheet that was dismissed: drop the flow. Another relying
  party than the expected one is `protocol`, before the sheet opens. `invalid_credentials` from `options_json` or `native_options_json` is about
  the session; from `on_finish_response` the passkey was not accepted. An account without a passkey answers 400, which is `server`: offer this
  only when the account has one.

Too many tries: `password_locked` comes from the server's codes `password_locked` and `account_locked`, on every step of `SignInFlow`, `StepUpFlow`
and `PasskeyStepUpFlow`. The server sends neither today: a locked account gets the plain 401 of a wrong password, or at the start of a sign-in an
answer that no password fits, so it stays `invalid_credentials` (or `wrong_code`). The limit on confirmations with a password (429,
`step_up_limited`) is `rate_limited` with the time to wait, as before.

Made another way: P 30 asked for a function `passkey_parse_confirm_start`; `PasskeyStepUpFlow::native_options_json` takes its place and makes the
same check. A 24 had a constructor without arguments; it takes the relying party, because the app says which one it expects.

## Other devices (A 11, 12, 13, 14; P 16, 17, 18, 20, 21, 22, 23, 24)

`src/auth_flow.rs`

- `RequesterFactsFfi` gains `client_version: Option<String>`, `unusual_place: Option<bool>`, `same_network: Option<bool>` (default none)
- `DeviceRequestEventFfi::Approved` gains `approved_by: Option<String>`
- `ApprovalFlow::approve` can be called again after a refusal before the request was claimed; `ApprovalFlow::on_unanswered(&self) -> Result<(), AuthFlowFfiError>`
- `is_device_request_qr(text: String, app_origins: Vec<String>) -> bool`
- `device_socket_path() -> String`, `masked_address(address: String) -> String`

How an app uses them. Only `ApprovalFlow::on_response` is slow, and only on the first answer after `approve`: it proves the password, so call it off
the main thread.

- `ApprovalFlow`: `new(code)`, `start`, `on_lookup_response`, then `approve` and `on_response` until `Approved`, or `deny` and `on_deny_response`. One
  object for the whole request: do not make a new one for each try.
  - An error of `approve`, or of `on_response` before the claim (`POST /api/v1/auth/cli-session`) was handed out: the request is under review again,
    so `approve` with the next password, or `deny`. The object holds no password and no master key meanwhile. `code_matches` is true again too.
  - An error after that: it is over, and every next call answers `wrong_state`. An answer of 5xx (`server`) to `POST /api/v1/auth/cli-authorize` can
    also come from something in between: say the same as for `result_unknown`.
  - `on_deny_response`: after any error but `request_not_found` the request can be denied or approved again.
- `on_unanswered`: when no answer came to the request that `approve`, `on_response` or `deny` gave; not when an answer came. It returns when the
  request is under review again, and fails with `result_unknown` when the claim was sent: the request is over and the other device can have the
  keys. Do not send the request again by hand. To the look-up it answers `wrong_state`: make a new `ApprovalFlow`.
- `RequesterFactsFfi`: `client_version` is what the device says about itself, like its name. `unusual_place` and `same_network` are measured by the
  server; none is "not known", never "no".
- `DeviceRequestEventFfi::Approved`: store the session and the key at once; the frame comes only once. `approved_by` is cleaned (one line, no invisible
  characters, at most 64 characters) and none when nothing is left. It is a hint from the server, not proof: show it, decide nothing with it.
- `is_device_request_qr`: on every scanned text. `app_origins` is the app's own setting, `https://<host>` or `https://<host>:<port>` in lower case and
  without a slash at the end; `http://localhost:<port>` only in a development build. Only the address that the asking device shows
  (`verification_uri`: `<origin>/cli-auth`, nothing after it) is a yes. A yes opens the page where the code is typed, nothing more. Do not log or keep
  the text of a QR that is a no.
- `device_socket_path`: relative to the API base, for the socket on which `DeviceRequestFlow::init_frame` is the first message.
- `masked_address`: `203.0.113.x`, `2001:db8:85a3:…`; empty for a text that is no address, so leave the row out then. A short IPv6 address such as
  `::1` stays as it is.

Not made:

- The code inside the QR (P 19): a picture can be passed on, so the code is typed by the person who sees the screen of the asking device.
- `beebeeb-link:v3:` texts are a no in `is_device_request_qr`: neither package approves those requests, and the code of such a request is not the one
  the page takes. An app that does gives the text to `AccountApprovalFlow::from_scan`, which refuses any other text.

## Creating and recovering an account (A 7, 8, 9, 28, 29; P 10, 11, 12)

`src/signup_flow.rs`. The errors are `SignupFlowFfiError.Flow { code, retry_after_secs }`.

- `signup_policy_parse(response: AuthHttpResponse) -> Result<SignupPolicyFfi, SignupFlowFfiError>`;
  `SignupPolicyFfi { min_length, code_length, code_ttl_secs, resend_after_secs: u32, terms_version, terms_url, privacy_url: Option<String> }`.
  Give it the answer to `signup_policy_request()`, and give the same answer to the constructor of the flow. A link is none when it is not ours.
- `SignupFlowHandle::check_password(password, confirmation) -> Result<PasswordEvaluationDto, …>`.
  In any step, after `breach_request` and `on_breach_response` for the same password. It keeps nothing: the app holds the password until
  `set_password` after the words, and lets go of it there. Each new `breach_request` replaces the one before it.
- `SignupFlowHandle::set_hardware_id(hardware_id: String) -> Result<(), …>`.
  A UUID, always the same on this device, once before `on_register_start`; a server can refuse to make an account without it. Anything else
  is `invalid_hardware_id`. `wipe()` forgets it.
- `SignupFlowHandle::on_register_unanswered(session: Option<AuthHttpResponse>) -> Result<Option<SignupCreatedFfi>, …>`.
  When the request of `on_register_start` got no answer: sign in with the new password (`SignInFlow`). It worked: give the last answer of that
  sign-in, unchanged, and store what comes back once `KeyProofFlow` has proven the key. `invalid_credentials`: give none, then `register_start()`
  again; the words and the password are kept. No answer to the sign-in either: call nothing yet and sign in again later. With none it also
  serves a lost answer to `register_start()`.
- Codes that trying again does not change, from `on_code_sent`, `on_code_verified`, `on_register_start` and `on_register_finish`:
  `signup_web_only`, `region_unavailable`, `disposable_email`, `account_exists` (go to signing in), `terms_version_stale`,
  `pilot_key_required`. After `terms_version_stale` a new flow is needed: read the policy again and show the new terms.
- `PhraseRecoveryHandle::on_finalize_unanswered(session: Option<AuthHttpResponse>) -> Result<Option<RecoveredFfi>, …>`.
  The same for the request of `on_register_response`. The sign-in may end in `SecondFactor`: that answer is given here as well, and
  `RecoveredFfi::SecondFactor` comes back. After none, `set_password` can be called again with the same words; `recovery_expired` then says that
  the server had finished after all, so sign in with the new password or start the recovery again. With none it also serves a lost answer to
  `set_password`.
- Two-factor after a new password: `RecoveredFfi::SecondFactor`, then `PhraseRecoveryHandle::verify_request(code: String) -> Result<AuthHttpRequest, …>` and
  `on_verify_response(response) -> Result<RecoveredFfi, …>`, which gives `SignedIn` with the session and the key.
  The app MUST send `capabilities` of the request that `on_register_response` gives; without that header the answer is `SignInRequired`. The code
  is 6 digits or a backup code of 8, else `invalid_input` and nothing is sent. The step lasts five minutes on the server. After `wrong_code`,
  `rate_limited`, `password_locked` and `server` the next code can follow; `partial_token_expired` and `account_deleted` end the flow and wipe the
  key. The password is changed by then, so signing in is always the way on; offer it next to a wrong code. Keep the handle, not the key.
- `RecoveredFfi::SignInRequired` stays for an older server and for a request without the header.
- Slow (roughly a second, not on the main thread): `phrase_words()` the first time, `adopt_phrase`, the constructor of `PhraseRecoveryHandle`, and
  `on_register_start` and `on_register_response` (the password is stretched).

For Rust (`beebeeb_account`): `recovery::recover_finish` fails with `second_factor_required` and `recovery::recover_verify(http, code)` goes on. A
transport says that it can with `AccountHttp::declares_capabilities() -> true`, once its `request_with_headers` sends the header and its app calls
`recover_verify`. The default is no: nothing is declared and it stays `sign_in_required`.
For the web: `PhraseRecovery.onFinalizeResponse` can give `{kind: "second_factor"}`, then `verifyRequest(code)` and `onVerifyResponse(…)`; only for a page
that sends `capabilities` of the request as the header.

## A new password from an emailed link

`src/signup_flow.rs` (core `beebeeb_core::set_password_flow`). The link opens a page; the page or an app sets the new password with
the link's token. No phrase and no master key take part: the vault stays locked, and the person unlocks with the phrase or signs in on a
device that holds the key.

- `SetPasswordFlowHandle(policy_response: AuthHttpResponse, email: String, token: String) -> Result<Arc<SetPasswordFlowHandle>, SignupFlowFfiError>`;
  `email` is the account's email (for the second-factor step), `token` comes from the link. Read the policy first
  (`signup_policy_request()` and the answer to it), as for signing up.
- `evaluate(password)`, `breach_request(password)`, `on_breach_response(status, body)`: the same as in `PhraseRecoveryHandle`.
- `set_password(password, confirmation) -> Result<AuthHttpRequest, …>`: the request to `/api/v1/auth/set-password-opaque-register` (no session, no
  capabilities). After a refused password or a `rate_limited` the same can be asked again: the server does not use the token up on a rate limit.
- `on_register_response(response) -> Result<AuthHttpRequest, …>`: the request to `/api/v1/auth/set-password-finish`. The app MUST send its `capabilities`;
  core declares `reset-2fa`. Without it an older server answers `password_set_sign_in_required` and a two-factor account ends in `SignInRequired`.
- `on_finalize_response(response) -> Result<SetPasswordDoneFfi, …>`:
  - `SetPasswordDoneFfi { SignedIn { session_token: String }, SecondFactor, SignInRequired }`
  - `SignedIn`: store the session token, then drop it. `SecondFactor`: the password is changed and two-factor is on; go on with `verify_request(code)`
    and `on_verify_response(response)`, the same steps and the same codes as `PhraseRecoveryHandle` (`wrong_code`, `rate_limited`,
    `password_locked`, `server` keep the step; `partial_token_expired` and `account_deleted` end it; `SignedIn` gives only the session token).
  - `SignInRequired`: an older server (409 `password_set_sign_in_required`), a request without the header, or a two-factor answer without
    `partial_token`. A normal sign-in comes next.
  - An invalid or expired link (`400`, `401`, `403`, `404`, `410`) ends the flow with the code `recovery_expired`; the same code as the recovery.
  - `wrong_state`: the wrong step. The handle is spent after `SignedIn` and `SignInRequired`.
- `on_finalize_unanswered(session: Option<AuthHttpResponse>) -> Result<Option<SetPasswordDoneFfi>, …>`: the same as for `PhraseRecoveryHandle`, with
  or without the answer of a sign-in with the new password.
- `verify_request(code) -> Result<AuthHttpRequest, …>` and `on_verify_response(response) -> Result<SetPasswordDoneFfi, …>`, as for `PhraseRecoveryHandle`
  but without the key.
- Slow (roughly a second, not on the main thread): the constructor's `policy_response` is already read; `on_register_response` stretches the password.

For Rust (`beebeeb_account`): `set_password::set_password_begin(http, email, token)`, `set_password::set_password_finish(http, new_password)` (fails with
`second_factor_required` for a two-factor account when `AccountHttp::declares_capabilities()` is true, else `sign_in_required`), then
`set_password::set_password_verify(http, code)`; `set_password::set_password_abandon()` wipes the flow. `AccountHttp::declares_capabilities()` now
covers both `recover_verify` and `set_password_verify`.

For the web: the page at `set-password` already sends the header and reads `{requires_2fa, partial_token}` and the 409. There is no wasm export
of this flow; a web page that needs one can have it made from the same core flow.

## Account settings and deleting (A 15 to 21, 27, 30, 31; P 25, 26, 27, 31 to 36)

`src/account_flows.rs`, all on `AccountFlowHandle` and all giving an `AccountFlowStep`

- `AccountFlowFfiError::Failed { code: String, retry_after_secs: Option<u64>, store: Option<String> }`; `store` is `apple` or `google_play`.
  The refusal has no `can_continue` field: `can_continue` is true exactly when `code == "store_renewal_unconfirmed"` (the same as
  `DeleteRefused::can_continue` in `beebeeb_account::delete`); `managed_by_apple`, `managed_by_google` and `delete_subscription_active` mean the
  person cannot go on without cancelling first.
- `resume(status: u16, body_text: String, retry_after_secs: Option<u64> = None)`
- `change_password_wrapped(current, new_password, master_key, account_id, sign_out_others, onboarding_status, onboarding_body, breach_check)`
- `resend_email_code()`, `revoke_device(device_id)`, `cancel_subscription()`
- `totp_confirm(code)` can be called again after a wrong code, a refusal or no answer
- `delete_account_knowing_store_renewal(password, code)` after the code `store_renewal_unconfirmed`; `delete_resend()`, `deletion_state()`,
  `delete_link_info(link_token)`
- `erase_request(password, confirm_count: u64)`, `erase_status()`, `erase_cancel()`

New fields of `AccountFlowOutcome`, all default none, by `kind`:

| `kind` | From | Fields |
|---|---|---|
| `password_changed` | both password changes | `session_token`, `others_ended: Option<bool>` |
| `email_changed` | `change_email`, `resend_email_code` | `email`, the new address |
| `revoked` | `revoke_device` | `revoked`, how many sessions ended |
| `deletion_none` | `deletion_state` | none |
| `deletion_requested` | `delete_account`, `delete_resend`, `deletion_state` | `link_expires_at` |
| `deletion_scheduled` | `delete_confirm`, `deletion_state` | `shred_after`, `cancel_until`, `store_subscription_active: Option<bool>` |
| `delete_link` | `delete_link_info` | `link_valid: Option<bool>`, `link_state: Option<String>`, `scheduled: Option<bool>`, `store_subscription_active`, `email_masked: Option<String>` |
| `erase_status` | the three erase calls | `live_items: Option<u64>`, `verified: Option<bool>`, `due_at: Option<String>`, `cancellable: Option<bool>` |
| `subscription_cancelled` | `cancel_subscription` | `cancel_at: Option<String>`, none when it ended at once |

New codes: `password_locked`, `managed_by_apple`, `managed_by_google`, `delete_subscription_active`, `delete_already_scheduled`,
`delete_email_failed`, `delete_not_scheduled`, `nothing_to_cancel`, `current_device`, `device_not_found`, `no_email_change`, and for erasing
`nothing_to_erase`, `count_mismatch`, `erase_request_in_progress`, `erase_notice_failed`, `no_pending_erase_request`, `erase_already_started`.

How an app uses them. Send each step, give the answer to `resume` with the seconds of its `Retry-After` header, until `done`. One handle runs one flow
at a time. The steps that prove the password are slow (the answer to `/api/v1/auth/confirm-opaque-start`), so call `resume` off the main thread. Never
keep a `body_json` or a `confirm_token`.

- `Failed`: `retry_after_secs` comes with `rate_limited` and `password_locked`, from the header or the body; none is "not said". `password_locked`
  only when the server says so; until then a lock is `wrong_password`. A 401 in a flow with a password can also be a session that ended.
- `change_password_wrapped`: read `GET /api/v1/onboarding` first, and answer a `BreachCheckHandle` when that asks for one. The step before the last request
  seals the copy and is slow. Store `session_token` at once: the old session is over. Without an answer to the last request, sign in with the new
  password to know. `others_ended` none: say something that holds in both cases.
- `resend_email_code`: only while an email change waits; the code before it stops working. `rate_limited` without a time: sent as often as allowed, start
  the change again. So does `no_email_change`. The password is not needed, so do not keep it.
- `revoke_device`: with an `id` of `GET /api/v1/account/devices` (`hw-…` or `s-…`). `device_not_found`: signed out already. `current_device`: this
  device, use the sign-out. An app whose session is over is in `GET /api/v1/devices` and needs the password: `StepUpFlow`, then
  `attach_confirm_token_to("DELETE", "/api/v1/devices/<device_id>", none)`.
- `totp_confirm`: after `totp_setup`, on the same handle, which keeps the setup until it succeeds or `abandon`. When an answer got lost, two-factor can
  be on already and every code is `invalid_code`: then read whether it is on, `abandon`, and take new backup codes with `regenerate_backup_codes`.
- `delete_account`, then on `store_renewal_unconfirmed` say that only the person can stop the plan in `store`, and when they go on
  `delete_account_knowing_store_renewal`, also for the tries after it (with the code after `second_factor_required`). `managed_by_apple` and
  `managed_by_google`: the server does not let them go on, the plan is cancelled in the store first. `delete_subscription_active`: a plan that is paid
  on the web, `cancel_subscription` first. Without an answer to the last request the email can be on its way: read `deletion_state`.
- `delete_resend`: at most once a minute. The old link stops working, the end stays the same. `link_invalid`: there is no open request.
- `deletion_state`: when the page opens and when the app comes back. An error, a 404 too, is "not known", never "none".
- `delete_link_info`: when the link opens, also without a session; the link still works after it. `link_invalid`: it does not work any more. Compare
  `email_masked` with nothing: show it. Do not keep the link.
- `erase_status` first: `live_items` is the number the person types. Then `erase_request`; its `live_items` is the number that was confirmed. There is a
  request when `verified` or `cancellable`. `count_mismatch`: read `erase_status` again and ask again. It can be `rate_limited` for hours. `erase_cancel`
  works until the files start to move; its outcome has no `live_items`.
- `cancel_subscription`: ask the person first, core does not. The plan works until `cancel_at`. Without an answer, a second try can say
  `nothing_to_cancel`: read the plan. `managed_by_apple` and `managed_by_google`: open the store's page.

Not made, and why:

- `delete_account(password, code, store_renewal_known)`: the two names above do the same, and other apps use them.
- A code for a wait after each 429: none is made up. Count the app's own 60 seconds when there is no time.
- `delete_not_scheduled` comes from the undo with the session, and that is not a flow: `StepUpFlow`, then
  `attach_confirm_token("/api/v1/auth/account/delete-cancel", "{}")`, and the app reads the code of that answer.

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

`src/live_rules.rs`. The rules only: the packages keep their own socket, clock and timer.

- `LiveRules::new() -> Arc<LiveRules>`
- `LiveRules::request(products: Vec<String>, device_id: Option<String>, idle: bool) -> Option<LiveRequestFfi>`;
  `LiveRequestFfi { path: String, silence_ms: u64, longest_frame_bytes: u32 }`
- `LiveRules::read_frame(text: String) -> Option<LiveFrameFfi>`; `LiveFrameFfi { kind: String, data_json: String, ack_text: Option<String> }`
- `LiveRules::closed(close_code: Option<u16>, held_ms: u64, random: u32) -> LiveNextFfi`
- `LiveRules::silent(held_ms: u64, random: u32) -> LiveNextFfi`
- `LiveRules::refused(status: u16, retry_after_secs: Option<u64>, random: u32) -> LiveNextFfi`
- `LiveRules::reset()`
- `LiveNextFfi { ComeBack { after_ms: u64 }, ReadAgain { after_ms: u64 }, Wait { after_ms: u64 }, WhenUsed,
  AskWho { after_ms: u64, install_refused: bool }, NotThere { after_ms: u64 } }`

How an app uses it. Nothing here is slow.

- `new`: one object for one connection that is kept open, for as long as it is; it counts the failures in a row.
- `request`: before each connection. Send the session in the `Authorization` header, never in the path. Nil: no product, more than six, or a
  slug or device id that is not one; do not connect.
- `read_frame`: each text that comes. Nil: pass it over. After fetching what a `wake` stands for, send `ack_text` once, over this socket or a later
  one of the same install and account. The numbers are counted per install: never send it for another install or account, and never store it.
- `closed`, `silent`, `refused`: exactly one of them, once, after each end; never for an end the app made itself (another session or network,
  nobody listens). `held_ms` counts from the opening, on a clock that goes on while the device sleeps. `random` is 0 to 999, drawn each time.
  `closed` with nil and 0 is also for a try that got no answer at all. A minute of being connected begins the waiting at one second again.
- `reset`: after another session or another network, then connect at once.
- After every new connection the app reads everything once, whatever the last end was: the server keeps only a `wake`.
- Only another session ends every wait. Another network or using the app again also ends that of `ComeBack` and `ReadAgain`, never that of `Wait`.
- `AskWho`: one `GET /api/v1/products`; `session_answer_meaning` says what its answer means. Do not sign out on the close code alone.

Not made: `product_live` with a socket in Rust. Both packages have a socket of their own that follows the network and the state of the app, and
core's other flows have no network code either.

## Fields core reads that a server may not send yet

A missing one is no error.

Keys on this device: none, nothing in it talks to the server.

Answers and plans:

- `GET /api/v1/account/security-score`: `honest.totp_enabled` (true or false), `honest.passkey_count` (a number), `honest.phrase_saved` (true, or null for
  not known). Without `honest` the list has `email_verified`, from `factors[].key` and `factors[].satisfied`, and `two_factor` and `passkey` only when
  both are certainly off.
- Any answer with the session: `error` is `account_deleted`, with 401 or 403, when the session ended because the account was deleted. Without it that is `Ended`.
- `GET /api/v1/billing/plans`: `plans[].store_products.google_play.<app>.monthly` and `.yearly`, the product ids. `<app>` is the id the app gives
  `offers_merge`. The same under `store_products.apple` for other apps than `pass-ios` and `mobile-ios`.

Other devices:

- `GET /api/v1/auth/cli-pubkey`: `request.unusual_place` and `request.same_network` (true or false), beside `request.ip` and `request.country`.
- The last frame on the socket `/api/v1/auth/cli`: `approved_by` (a text, the name of the approving device), at the top beside `nonce_b64`,
  `encrypted_payload_b64` and `browser_ecdh_public_b64`.

Account settings and deleting, all at the top of the body unless it says otherwise:

- `POST /api/v1/auth/change-password-finish`: `other_sessions_ended` (true or false); the app gets it as `others_ended`.
- `POST /api/v1/auth/account/delete-check`: `email_masked` (a text), and `state` (`requested` or `scheduled`; without it core takes it from `scheduled`).
- `POST /api/v1/auth/account/delete-request`: 409 with `managed_by_google` in `error` or `code`, and `can_continue: true` when the person may go on.
- `POST /api/v1/billing/cancel`: 409 with `managed_by_google` in `error` or `code`. The `managed_by_store` of today is read as Google Play too.
- Any answer of a flow: `password_locked` or `account_locked` in `error` or `code`, with the header `Retry-After`, or `retry_after` or
  `retry_after_secs` (whole seconds) beside it. The two fields are read on every 429 as well.

The live connection: none.

The password copy and the key proof: none. The server sends every field these read.

Signing in and confirming, all of them the code of a refusal, in `error` or `code` at the top of the body:

- `POST /api/v1/opaque/login-start` and `login-finish`, `POST /api/v1/auth/2fa/verify`, `POST /api/v1/auth/confirm-opaque-start` and
  `-finish`, `POST /api/v1/auth/confirm-passkey-start` and `-finish`: `password_locked` or `account_locked`, with the header `Retry-After` or
  `retry_after_secs` (whole seconds) beside the code.
- `POST /api/v1/auth/2fa/verify`: `second_factor_expired`; the app gets it as `partial_token_expired`.

Creating and recovering an account:

- `POST /api/v1/auth/2fa/verify` during a recovery: `second_factor_expired`; the app gets it as `partial_token_expired`, as in signing in. Until it is sent an expired step is `wrong_code`, also for a
  right code.
