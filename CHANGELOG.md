# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (native Drive for iPhone)

- Keys and session: `beebeeb_core` key owner rule (uniffi `key_owner_check`, `key_owner_proof`, `key_owner_request`, `key_owner_verdict`); `NativeClientHandle.adopt_session`, `send` and `send_with_token` (core's request door, the last with a token no session holds) and `beebeeb_client` `Client::send_flow_with_token`; `LockFlowHandle`, the first binding of the two-level lock.
- A 401 with the code `device_revoked` (the owner ended this session from another device) ends the session in the request door (`Client::send_flow`, uniffi `NativeClientHandle.send`) as `unauthorized` does, and `Client::session_revoked` (uniffi `NativeClientHandle.session_revoked`) tells the host of it at `SessionExpired`, the event or the error.
- Files and transfers: paged folder and search reads (keyset cursor, store schema 5), name checks against one folder (`check_name_in`, `keep_both_name_in`), `RangeReaderHandle` for a player, the snapshot walked in pages, delete forever and empty Trash, duplicate, versions, storage usage, conflict state, upload replacement and events, download `save_to`, `read_range` and events, and the name, preview and thumbnail rules (`keep_both_name`, `may_touch_folder`, `check_new_name`, `preview_kind`, `preview_limits`, `thumbnail_policy`). `FileServiceHandle.rename` and `move_entry` now take the file id.
- Sharing: links, invites, folder shares and activity, file requests and `ReceivedLinkHandle` on `ShareServiceHandle`, with `LinkState`.
- Plan, account step and sending a file between devices: `plan_answer`, `plan_refusal`, `account_step`, `LinkingSession`, `linking_payload`, `parse_linking_payload`.
- Local tree: pages carry creation date, system role, preview facts, share count and managing service (store schema 6; `FileServiceHandle.remember` keeps the two a server listing alone gives), a photo grid by creation date (`photos_page`, `photo_days`) and storage by kind (`storage_by_kind`), all from the local store.
- Uploads: `cancel` also removes the staged chunks and abandons the session, `retry` queues a failed upload again. The request door sends the onboarding headers itself and hands the breach range answer back as its text.
- Files from a file request and items other people added to a shared folder open, save, stream, rename and list under the key they were sealed with; one whose key cannot be read is its own error (`KeyUnavailable`, uniffi `ServiceError.KeyUnavailable`), never opened with another key. `DownloadService::prepare_row` readies one kept over a restart.
- Upload runs (`UploadService::begin_run`, `UploadRun`; uniffi `UploadServiceHandle.run_next` uses one): chunks an earlier run handed out and never reported are sent again, a lost network, a 5xx or a 429 puts the upload off without a counted try, and `run_next` answers how many chunks the server took. A replacement whose base is no longer the newest version has its own code, `stale_base_version`. An abandon answered with 404 counts as done.
- An upload whose session rested past its lease at the server starts over with a fresh session as one counted try; one the server refuses to finish starts over once, and fails at the second refusal. One whose session ended sooner, or whose file was deleted, fails as `ended_elsewhere` and starts over only on `retry`. A completion refused because the account may not upload keeps the finished upload. Every further tenth of the file gives an upload its tries back.
- An upload that gets nowhere for some twenty waits while the server can be reached starts over too, with 4 MiB chunks after chunks that were cut off slowly. An unfinished upload of the same file is waited for, and ended first only when it is this device's own; the abandon of a replacement goes out only while the server still holds that session.
- Uploads work with a server that gives out no upload tokens: the chunks then carry the session token.
- `last_error` of an upload names the reason: `quota_exceeded` (with the `QuotaFull` event, also when a chunk or the completion is refused), else what failed with the server's code or HTTP status.
- `BackgroundUploadPlanner::transfer_finished` no longer deletes the ciphertext of a committed chunk: call `delete_committed` once the state from `to_bytes` is stored.
- The key of a file added to a shared folder is published for the folder's members after the upload, kept in the store until it is sent (`publish_pending`). So are the keys of a new folder and of an item moved in, with all that is in a moved folder, for a host that asks for it (`UploadService::publish_for_client`; uniffi `NativeClientHandle.uploads` does). `waiting_keys` counts what still waits, an item whose key this account cannot read among them, on its own or in a moved folder, until the folder holds a key for it, and `publish_all` tries all of it once (uniffi `UploadServiceHandle.waiting_key_count`, `publish_all_keys`), for an app about to sign out. The caller names the shared folder the person was shown (`shared_folder_id` on `UploadRequest`, `ExtractOptions`, `create_folder` and `move_entry`; uniffi `UploadEnqueueData`, `ArchiveExtractOptions`, `create_folder`, `move_entry` and `duplicate`); without it nothing is published. With a moved folder go the items this device showed in it at the moment of the move, and the files it finished uploading into it since. Moving an item, or putting it in the Trash, ends what still waits for the shared folder it was in.
- With the key of something added to a shared folder go the keys of the folders on the way down to it that the shared folder has none for, such as one made by another app or an older version, when this device showed them there as the person added it and still does.
- What somebody else added and the owner moves into another shared folder, on its own or in a folder, gets a key there from the owner's copy. A file that came through a file request has none to send, and nothing waits for it.
- An item somebody else added to a shared folder keeps its key when the owner moves it, or a folder that holds it, out of that folder or to the Trash: the owner's copy is stored and read back first, and the item stays where it is when that fails (`KeyUnavailable`).
- Files somebody else shares with this account, on their own or in a shared folder, open with the key they were shared with when the caller asks for one (`Client::shared_file_record`, `DownloadFile::shared_with_me`; uniffi `FileServiceHandle.get_shared`, `DownloadData.shared_with_me`); they are read-only. A sender whose key is not the one this device remembers is an error of its own (`SenderKeyChanged`, uniffi `ShareRefused` `peer_key_changed`).
- `Client::shared_folder_page` (uniffi `FileServiceHandle.shared_folder_page`, `SharedFolderPageData`): the content of a folder somebody shares with this account, a page and a level at a time, with what the share allows (`permission`). Nothing of it is written to the local store. `FileServiceError::ShareEnded` and `SharedFolderGone` (uniffi `ServiceError.ShareRefused` with `share_ended` and `folder_gone`) say that the share or the folder is no longer there. Folders shared before custody records existed open too. The page says how the folder's key opened (`SharedFolderKey`: `Opened`, `DoesNotOpen`, `FormatRefused`), uses any approved share of the folder whose key opens it, and ends the list when the cursor does not move.
- `Client::shared_with_me` (uniffi `ShareServiceHandle.incoming_invites`, which takes the store) answers what others share at once; `Client::shared_item_names` (uniffi `shared_names`) names a few of them at a time. `Client::accept_sender_key` (uniffi `ContactServiceHandle.accept_sender`) takes the new key of a sender after the person saw the warning.
- An item others share carries what they shared (`FileRecord::shared_root_id`, uniffi `FileData.shared_root_id`) and is read-only: a folder of somebody else takes no new folder, upload, copy or archive (`UploadServiceError::SharedWithMe`, `FileServiceError::KeyUnavailable`, uniffi `ServiceError.KeyUnavailable`). What was opened of a share is removed from the device when the share ends.
- `answer_invite` takes the id of the item and the address the person was shown; approving a claim needs both. The uniffi `ShareServiceHandle.answer_invite` has no defaults for them.
- Sharing a folder from a host with a tree of its own shares what this device shows in it: `FolderShare::take_only(FolderRows::Shown)`, used by `invite_to_folder` and the new `create_shown_folder_link` (uniffi `create_folder_link` takes the store). A file that came through a file request is left out too, also after its owner renamed it. What is left out is counted (`FolderShare::left_out`, `InviteAnswer::Stored.left_out`, uniffi `CreatedLinkData.left_out`). Before the first sync ended, or when none of the listed items is shown, nothing is shared (`ClientError::State`, `ShareFlowError::Protocol`; uniffi `Unavailable`). `create_folder_link` and the wasm and uniffi step flows keep taking every listed row (`FolderRows::AsListed`).
- `create_share_link`, `create_invite`, `invite_by_email`, `approve_invite` and `answer_invite` refuse a file that came through a file request, renamed or not (`ShareServiceError::KeyUnavailable`); one whose row this process has not read is read first. In uniffi that refusal is `ServiceError.KeyUnavailable`; it was `InvalidInput`.
- The address of a contact is remembered with their key: an item that comes from that address with another key is refused, also when the server no longer names it as a contact.
- Inviting follows the same rule: a person this device knows by address gets a share only under the key it remembers, also when the server names another contact or none for the address. `InviteAnswer::ContactKeyChanged` carries the new key (`public_key`; `contact_id` is optional), and `accept_sender_key` (uniffi `accept_sender`) accepts it by address, also for someone who is no contact. Invites and approvals through `invite_by_email`, `invite_to_folder` and `answer_invite` are sealed one at a time, with the key remembered before the approval is sent (`MemberInvite::approving`, `FolderShare::approving`), and one whose key turns out not to be the remembered one is taken back and answers `ContactKeyChanged`.
- `DownloadService::open_sealed` (uniffi `DownloadServiceHandle.open_sealed_file`) opens or checks a sealed file the app keeps itself, an offline copy or an earlier version, with the key its row has, and refuses one that is not `expected_size` long.
- One item or folder that does not open is listed as encrypted beside the rest; it stops neither a list nor the sync. What a busy server could not give is asked for again at a later sync, after a wait that grows while it stays busy, and a name this device already has stays.
- Thumbnails: `run_next` makes those of this device's own uploads before it fetches others, `run_next_own` (uniffi `ThumbnailServiceHandle.run_next_own`) does only those, and a fetch that still waits is not queued again.
- An item restored on another device that this store has no row of appears at the same `catch_up_sync`: the snapshot is walked once after the last page, or by a later catch-up while walks have to wait.
- `SignupFlow::set_pilot_key` and `SignupPolicy::pilot_key_required` (uniffi `SignupFlowHandle.set_pilot_key`, `pilot_key_required`): `X-Beebeeb-Pilot-Key` on the sign-up requests of a server that asks for it, carried by `AuthHttpRequest.pilot_key`.
- The sealed photo preview comes with the lists and goes with the thumbnail: `TreeNode.preview_sealed` (from the snapshot, a listing or the row of a new photo; it goes when the file gets another version), uniffi `FileData.preview_sealed` and `ThumbnailEnqueueData.preview_sealed`, sent as a query field of the medium thumbnail. A `file_update` that names `has_thumbnail` sets it on the local row. `routes::thumbnails::put` and `ThumbnailJob` take the preview.
- Swift, header, modulemap and Kotlin bindings regenerated from the default surface.
- An upload that still goes on takes over the folder its file was moved to, also outside shared folders, and one in a folder that moves into a shared folder takes that shared folder over, for a host that uses `publish_for_client`: one that starts over puts the file there, and its key goes to the members of the shared folder it is in then.
- `files::empty_trash` (uniffi `FileServiceHandle.empty_trash`) names what core leaves in the Trash, a row of a service or of the Backups tree, in `refused` of the last call, the one with `more` false.
- Thumbnails: no answer, a 408, a 429 or a 5xx puts a job off for a while without a counted try (a server that keeps answering so counts again after twenty waits). `run_next_own` answers `ThumbnailServiceError::Waiting` (uniffi `ServiceError.RetryAfter`) while the thumbnails that are left were put off: keep their sources and ask again later; `None` still means that none is left.
- Thumbnails: a queued fetch of a size a person asked for makes room in a full cache, the oldest first; the first sync still stops at the limit.
- Thumbnails: the screen lock is asked again just before a readable thumbnail is stored; on a locked screen nothing is stored and the call answers `ScreenLocked`. `run_next` fetches none then and still makes and sends those of the device's own uploads.
- `Client::restore_version` leaves other versions whose metadata does not open out of the count of the highest version counter; the current version and the highest counter this device remembers always count.
- Backup: an upload whose file is published counts as completed, also when a later step failed or it was cancelled; the mark is sent again at each pass until the server took it, and does not hold up the pass. When the file was deleted for good in the meantime, the photo counts as removed elsewhere and is backed up again once it changes.
- `SignupCeremony::skip_key_entry` wipes what the ceremony keeps for `key_entry_draft`. uniffi `SignupCeremonyHandle.account_created` and `beebeeb_client` sign-up, which give no draft, call it; a web page that makes no key entry calls `abandon` after `accountCreated`.
- `files::duplicate_file` and EXPORTS.md say that the caller keeps the opened source of a copy until its upload has succeeded.

### Added (key entry)

- The key entry in the bindings: wasm `KeyEntryFlow` (`status`, `storeDraft`, `storeWords`, `reveal`, `resume`, `abandon`) with `WasmSignupCeremony.keyEntryDraft`, and uniffi `KeyEntryFlowHandle` with `SignupFlowHandle.key_entry_draft`; the host sends each request itself. Generated Swift and Kotlin bindings are not regenerated in this change.
- `beebeeb_account::key_entry` (`status`, `store_draft`, `store_words`, `reveal`) stores, finds, folds and reveals the key entry over `AccountHttp`; `SignupCeremony` and `SignupFlow` give a sealed `signup_flow::KeyEntryDraft` once, after the account exists (the confirmed words stay unreadable inside core until then). The words are stored in a vault made for them, named "Beebeeb", with a key of its own, also when the account has other vaults; an entry without the words elsewhere is folded into the new one, and words an entry already holds stay where they are.
- `beebeeb_core::key_entry`: reads, writes and seals the key entry of Beebeeb Pass (`KeyEntry`, `KeyEntryUpdate`, `seal_item` / `open_item`, vault name and vault key), byte for byte as Pass 385fabcd writes it, with unknown keys kept; `prove_words`, `pick`, `fold` (keeps both of two different values, except the creation time: the oldest wins), and `FixedIds` (three new HKDF labels `beebeeb/pass/key-entry/{vault-id,item-id,field-id}/v1`, version 8 UUIDs). Vectors written by Pass's code in `test-vectors/key_entry_v1.json`.

### Changed

- `build-ios.sh` and `build-android.sh` leave the folder names of the build computer out of the library, and `build-ios.sh` works with `CARGO_TARGET_DIR`.
- `beebeeb-otp`: `keep_after_emptied(false)` clears the outcome `EmptiedElsewhere` also when nothing is asked any more, and `last_synced_ms` goes as soon as a run finds the account emptied or under another key, and at `sync_off` when the account was asked to remove the codes.
- `beebeeb-client`: one lock per `UploadService` serializes reading, changing and writing the saved plan of an upload in `next_transfers`, `transfer_finished` and `cancel_inner`, so answers given at the same time as a cancel keep every piece. A committed piece file is deleted only after the new plan is written; at a start a missing file of a piece that was on its way begins that upload again instead of failing it as invalid state.
- `beebeeb-client`: calls that seal or open with a `&Session` (`create_folder`, `rename_entry`, `catch_up_sync`, `refresh_sync_snapshot`, `sync_settings`, `observe_and_sync_contact_key`) answer `StaleAccount` when another account or key came into the client since. In uniffi `change_password` answers `Storage`, before anything is sent, for a session that core's store does not hold.
- `beebeeb-client`: an upload that only waits for an answer, or for its next try, no longer holds up the ones queued after it. A 404 on the token or on a piece of an upload begins it again with the same `file_id` (at most five times) in place of a failed attempt, and an abandon that answers 404 counts as done. A late answer to an upload that began again or is over is `TransferFinished::Ignored`. In uniffi `UploadServiceHandle.run_next` returns the count for an upload that began again while its pieces went out, no error.
- `beebeeb-client`: `lock_vault` and `unlock_known_device` end the session they replace with `keep_installs: true` (`beebeeb_api::routes::auth::logout_keeping_installs`), so the install of the app at the server, and what hangs on it, is still there after the unlock. A sign-out ends the install as before.
- `recovery_flow::PhraseRecovery::on_finalize_response` takes `&mut self` and can answer the new `Recovered::SecondFactor`; `SignupError` has new variants (see "Added"). A recovery whose last request failed with a rate limit or a server error can set a new password again, also in the bindings.
- `beebeeb_account::delete::request_delete` takes `DeleteOptions { code, store_renewal_known }` instead of the bare code and fails with `DeleteRefused { error, can_continue }` (converts into `AccountError`; the codes are unchanged). New `delete_account_with`; `delete_account` is unchanged.
- Sign-up creates the master key first, then the password: `SignupCeremony::set_password` is refused with `StepNotDone` until the 12 words are confirmed or adopted; new `PRE_ACCOUNT_CEREMONY_ORDER` (wasm `ceremonyStepOrder`, uniffi `ceremony_step_order`); `CeremonyStep` order is now verify email, save, confirm, password, create. Texts, the master key kit (title "Your Beebeeb master key") and docs say "master key" for the 12 words; identifiers, error codes and wire strings are unchanged.

### Added

- `beebeeb-otp`: reads the codes in the CSV of Apple Passwords, 1Password, KeePassXC and LastPass, and nothing else of those files, and the export of LastPass Authenticator: `Source` and uniffi `OtpSource` have `ApplePasswords`, `OnePassword`, `KeePassXc` and `LastPass`, and `sources()` lists sixteen apps. `OtpVault::export_links` gives all codes outside the Trash as `otpauth://` links. `OtpVault::set_tile`, `OtpTile` and `OtpItem.tile` keep a letter or an emoji and a colour the person chose for a code.
- `auth_flow::step_up`: `StepUpPurpose::AccountRequest { request_id }` and uniffi `StepUpFlow::for_account_request` prove one sign-in request that gets no key. `from_parts` refuses `device_approval` by name alone.
- `beebeeb-otp`: `Source` and uniffi `OtpSource` have the five more sources `ProtonAuthenticator`, `Bitwarden`, `Stratum`, `AndOtp` and `FreeOtp` for the exports of those apps; `sources()` lists all twelve, the first seven for above the heading "More apps", and a file of any of them is recognised at every row.
- `beebeeb-otp`: reads the exports of Bitwarden with a password on them and the older locked file of Stratum (`AuthenticatorPro`), and names with a comma or a quote in the CSV of Bitwarden Authenticator. A row of that CSV that is cut off is skipped with `BadKey`.
- `beebeeb-otp`: reads the one-time codes a person keeps in Beebeeb Pass, to see and copy: `OtpVault::pass_run` with `OtpPassRun`, `OtpPassStep` and `OtpPassOutcome`, `OtpVault::forget_pass`, and `from_pass` and `pass_user_id` on `OtpSnapshot`; the same in uniffi behind `otp`.
- `beebeeb-otp`, a new crate: the two-factor codes of the Beebeeb 2FA app (making codes, `otpauth://` links, the exports of other apps, the encrypted vault on the phone, the Trash, backup files and sync on `beebeeb-records`). Bindings for Swift and Kotlin behind the new feature `otp` of `beebeeb-uniffi`, off by default: `OtpVault`, `OtpNewCode`, `OtpScan`, `OtpImport`, `OtpSyncRun` and the `otp_*` functions, listed in `EXPORTS.md`. `BEEBEEB_OTP=1` turns it on in `build-ios.sh` and `build-android.sh`. The contract with the apps is `beebeeb-otp/README.md`. The default surface and the committed bindings are unchanged.
- New crate `beebeeb-continue`, for the Mac apps in Rust: `leave`, `is_left`, `note_session` and `withdraw` keep the card and the sealed key of a signed-in app in the shared keychain group, in the form the Swift apps use; `find`, `ask` (after Touch ID or the password, with `Stop` to end the question), `remove` and `others` are for the app that continues or signs out.
- `beebeeb_continue::walk`, on every system: runs `HandOver` and `TakeOver` over the transport of the caller, ends a new session that is not used, and gives its token back (`Walked::still_open`) when that got no answer.
- The day a photo or video was taken, in the encrypted name record (`taken_at`, UTC, whole seconds; `NameMetadata::taken_ms`). A rename, a new version and a restore keep it; a record without a day is byte for byte what it was, and a value that is no day never keeps a file from opening. `encrypt::add_name_day` and `add_owner_name_day` put it into a record that has none; `beebeeb_core::taken_day` reads it from EXIF, a video's `moov` box or the file name; `beebeeb_core::photo_days` seals the list of days a browser keeps (labels `beebeeb-photo-days-v1`, `beebeeb-photo-days-aad-v1`). Uploads and backups take it along, the local store groups Photos by it, and `Client::move_photo_dates_step` puts it into the record of older photos, a page at a time. The exports are in `EXPORTS.md`. Rust callers: `NameMetadata`, `TreeNode`, `FileRecord`, `Asset`, `UploadRequest` and `ListedFacts` have a new field `taken_ms`, extras of a name may no longer carry `taken_at`, and a store does one snapshot walk after the update. Swift and Kotlin bindings regenerated.
- "Continue as" in core: `beebeeb_core::auth_flow::continue_as` (`HandOver` asks `POST /api/v1/auth/app-session` on the holder's session, proves it on `403 caller_not_proven` and tries again; `TakeOver` checks `GET /api/v1/auth/me` on the new session, proves the key and falls back to `POST /api/v1/auth/verify-recovery-check` on `409 key_binding_missing`; every failure after the new session exists gives the `POST /api/v1/auth/logout` request that ends it; `ContinueError` has the codes of `APPS-continue.md`), in uniffi `HandOverFlow`, `TakeOverFlow`, `HandOverStepFfi`, `TakeOverStepFfi`, `NewSessionFfi` and `ContinueErrorFfi`. The committed Swift and Kotlin bindings do not have them until they are regenerated.
- `beebeeb-client`: an upload whose pieces this process sends itself (`WorkFiles::put` / `replace`, `Client::send_transfer`, or the new `UploadRequest::in_process`) goes on after its sender broke off: the pieces without an answer are handed out again after a start, or when nothing was heard for ten minutes. New `UploadService::abandon(file_id)` ends an upload here and at the server. Saved uploads of earlier versions still load.
- `NativeClientHandle.adopt_session(account_id, token, master_key)` and `drop_adopted_session()` in uniffi (`Client::adopt_session` and `Client::drop_adopted_session` in `beebeeb-client`): sign the client in and out with a session that an account package keeps in a store of its own. Both give the account generation; neither touches a store. A new token for the same account and key keeps the generation and the work that runs. `NativeClientHandle.lock_screen()` and `unlock_screen_platform_verified()` lock and open the screen of that session with no store asked (`Client::unlock_screen_platform_verified_without_store`); while locked, `product_key`, `records_key`, `person_session` and the other calls of a person answer `ScreenLocked`, and `WorkFiles` goes on. A new token leaves the lock as it is. The committed Swift and Kotlin bindings do not have them until they are regenerated.
- For the web: `WasmAccountKey.productKeys(slug, accountId, withDrive)` gives a `WasmProductKeys` handle with `productKey()`, `recordsKey()` and `driveKey()` (the master key; without `withDrive` it is not inside and `driveKey()` throws `drive_not_asked`), `seal(sealKey)` and the static `WasmProductKeys.open(sealed, sealKey, slug, accountId)` (`keys_did_not_open` for every fault; the slug, account id and version are bound into the seal, and `withDrive` is read from inside it). The keys are wiped on `free()` and drop; there is no age limit. `WasmAccountKey` also gets `recoveryCheck()` and `sharingPublicKey()` (base64, as `AccountFlow.changePassword` and `changeEmail` take them) and `toPasskeyCopy(prfOutput)`.
- Account settings and deleting: `AccountFlow::{delete_resend, deletion_state, delete_link_info, erase_request, erase_status, erase_cancel, resend_email_code, revoke_device, cancel_subscription}`, also on uniffi `AccountFlowHandle`, where `change_password_wrapped` is bound too. A two-factor setup survives a failed confirm. Refusals have codes of their own (`managed_by_apple`, `managed_by_google`, `delete_subscription_active`, `password_locked` and others in `account_flows_error.rs`) where they were `server_error`, and a plan of Google Play is told like one of the App Store (`ServerError::managing_store`). uniffi `AccountFlowFfiError.Failed` gains `retry_after_secs` and `store`, and `resume` takes the seconds of the `Retry-After` header; `HostSession::resume_after` is the Rust side. For Rust: `AccountOutcome::PasswordChanged` gains `others_ended` and `DeletionScheduled` gains `store_subscription_active`.
- Creating and recovering an account: a recovery with two-factor on goes on to the code and ends signed in with the master key (the finalize request declares `reset-2fa`; `verify_request` and `on_verify_response` on `PhraseRecovery` and `PhraseRecoveryHandle`, wasm `verifyRequest` and `onVerifyResponse`, `beebeeb_account::recovery::recover_verify` on a transport with `AccountHttp::declares_capabilities`); `on_register_unanswered` and `on_finalize_unanswered` for a last request without an answer; `SignupFlow::check_password` and `set_hardware_id`; uniffi `signup_policy_parse`; and the server's reason why no account can be made as a code (`signup_web_only`, `region_unavailable`, `disposable_email`, `account_exists`, `terms_version_stale`).
- Signing in and confirming: `auth_flow::passkey_step_up` (uniffi `PasskeyStepUpFlow`) confirms with a passkey; `ConfirmToken::into_header_value` and `step_up::session_request` (uniffi `take_confirm_token` and `attach_confirm_token_to`) put the token on any request of the API; `passkey::web_json` (uniffi `passkey_assertion_options_json`, `passkey_assertion_finish_from_json`, `passkey_open_from_json`) speaks the JSON of the web standard; uniffi `auth_can_submit`. A refusal with the code `password_locked` or `account_locked` is `password_locked`, and `partial_token_expired` ends the second step of a sign-in.
- The password copy of the master key and the key proof as flows for the apps: `beebeeb_core::auth_flow::key_copy` (open the copy after a password sign-in, store a new one behind the password confirmation) and `beebeeb_core::auth_flow::key_proof_flow` (prove that a session holds the master key), in uniffi `password_wrap_request`, `password_wrap_open`, `PasswordWrapFlow` and `KeyProofFlow`.
- Sign in with another device: a request can go on over a new line. `DeviceRequest::init_frame` is sent again on the new socket, `on_frame` gives `Waiting` each time the server sends a code, and `device::RECEIVED_FRAME` (uniffi `device_received_frame`, wasm `AuthDeviceRequest.receivedFrame()`) is sent once the keys arrived.
- Sign in with another device: `beebeeb_core::auth_flow::device::Approver` holds one request on the approving device, and an approval that fails before the claim was sent can be tried again or denied (`ApprovalFlow` in uniffi, new `on_unanswered` with the code `result_unknown`); `DeviceCredentials::approved_by`, `RequesterFacts::{unusual_place, same_network}`, `is_device_request_qr` and `masked_address`, in uniffi with `device_socket_path` and `client_version` of the facts. `PendingApproval::approve` and `deny` borrow the request.
- Keys on this device: `beebeeb_core::device_seal` seals the master key under a random secret of the device, bound to the account id (61-byte version-1 blob), and `beebeeb_core::app_pin` keeps an app PIN as a salted Argon2id record (vectors for both in `test-vectors/device_keys.json`). In uniffi `MasterKeyHandle.seal_for_device`, `open_device_seal`, `x25519_public_key` and `is_same_key`, and `is_master_key_word`, `app_pin_hash`, `app_pin_matches` and `app_pin_wait_ms`; `MasterKeyHandle::from_recovery_phrase` reads capitals and extra spaces.
- `beebeeb_core::live_rules` and uniffi `LiveRules`: the rules of the products' live socket (the address, reading a frame, silence, what a close code or a refusal means, when to come back) for an app that has its own socket. `Client::product_live` uses the same ones.
- What the answers to an app's own requests mean: `beebeeb_core::session_answer` (whether a 401 or 403 ends the session, clears the device or says nothing about either) and `beebeeb_core::security_checks` (the steps the server knows of an account), in uniffi `session_answer_meaning` and `security_checks`. uniffi `offers_merge` takes the store as a new argument `provider`, `apple` or `google_play` (callers add `apple`), and an app without products in that store gets every plan, with no periods and `available` false, in place of an empty list; the same in wasm.
- `beebeeb-client`: `product_request` and `product_live` carry the products' requests and live socket on the session of the app; `device_revoked` tells a device that was signed out from a session that ended and `leave_revoked_device` then removes what core keeps of the account (in uniffi `NativeClientHandle.device_revoked` and `NativeClientHandle.leave_revoked_device`); `UploadService::upload_progress` gives the bytes of an upload the server has.
- For the Rust crate of a product that backs up into the Drive, also while the screen is locked: `Client::send_transfer` / `send_transfer_for` send the requests of `UploadService::next_transfers` with the body streamed from its file and nothing of the session, `beebeeb_client::work_files::WorkFiles` reads, lists, writes and trashes the files of one folder, and `NativeClientHandle::{person_session, work_files}` in `beebeeb-uniffi` give the way to both kinds of calls. Not exported to Swift, Kotlin or the web. New error `UploadServiceError::OutsideFolder`; the `Debug` of `TransferRequest` no longer shows its ticket.
- Keys for a product by its slug, so that a new product needs no change in core: `beebeeb_core::product_keys::derive_product_key_for` (the same bytes as `derive_product_key` for the products with a fixed label). For the Rust crate of a product: `MasterKeyHandle::product_key` and `NativeClientHandle::{client, runtime, product_key, records_key}` in `beebeeb-uniffi`, not exported to Swift or Kotlin; a client that is locked or signed out gives an error and no key. For the web: `deriveProductKey` and `deriveRecordsKey`, so that a page never gives the master key to a product's own wasm module.
- `RecordsKey::from_bytes`, and `RunConfig.key` of `beebeeb-records` is an `Arc<RecordsKey>`: a run no longer uses the key up. Code that builds a `RunConfig` adds `.into()`; the bindings are unchanged.
- `beebeeb-records`, a new crate: small encrypted records that stay the same on every device of an account (sealing, and a sync engine that decides what to ask, send, store and merge, without network, storage or clock). Bindings: uniffi `RecordsRun`, `RecordsMerger` and the `records_*` functions, wasm `RecordsRun` and the `records*` functions, listed in `EXPORTS.md`. The contract with the apps is `beebeeb-records/README.md`; `sync` of a row holds readable copies of the last agreed body and of what was sent without an answer, so an app protects it like `body`. An envelope carries a random name of its version (`v`, 8 bytes) and those of the versions it was built on (`p`, 16 at most), so that no edit is lost after a restore of the server or a lost answer; `Edit` has the fields `version` and `below` for it, and the largest body is 65,100 bytes. The committed Swift and Kotlin bindings do not have them until they are regenerated.
- `beebeeb_core::photo_preview` (`seal_photo_preview`, `open_photo_preview`, `is_preview_sealed`): a photo's BlurHash sealed under the thumbnail subkey, bound to its purpose and the file id (new associated-data label `beebeeb/preview/v1`) and padded, so the `preview_sealed` text is always 124 base64url characters. In wasm as `sealPhotoPreview` / `openPhotoPreview`, in uniffi as `FileKeyHandle.seal_photo_preview` / `open_photo_preview`. Swift and Kotlin bindings regenerated.
- Account deletion with a plan that renews through a store: when the server lets the person go on (`can_continue`), the delete request fails with `AccountFlowError::StoreRenewalUnconfirmed` (code `store_renewal_unconfirmed`) or `ServiceError::StoreRenewalUnconfirmed`, and `store_renewal_known` goes with the next request: `AccountFlow::delete_account_with`, `Client::request_account_deletion_with`, wasm `AccountFlow.deleteAccount(password, code?, storeRenewalKnown?)`, uniffi `delete_account_knowing_store_renewal` and `request_account_deletion_knowing_store_renewal`. No existing call changes. Swift and Kotlin bindings regenerated.
- `FileKeyHandle.encrypt_name_carrying_version` and `encrypt_name_for_next_version` (new core rule `encrypt::encrypt_name_for_next_version`), `ChunkEncryptorHandle.for_push_with_file_key` and `from_file_with_file_key` in uniffi `version_seal.rs`: mobile writes by file key with the version commitment kept or advanced by one. Swift and Kotlin bindings regenerated.
- Signing in on the account page or with another device (`beebeeb_core::auth_flow::account_signin`, without network code): `SignIn` for the new device (the QR, the 12-character code, the address to open, polling, the way back through the browser, `suspend` / `resume`; it opens and shows only the account page of `ClientInfo::account_origin`, `https://account.beebeeb.io` when an app names none) and `Approval` for the device that approves or refuses. A refusal goes back to the app as well (`Approval::denied_redirect_to`), and the app hears from the server that it is one. An account without the product of the app that asks ends both sides with `EndReason::ProductOff` (`product_off`), a refusal that the server did not store can be sent again, and `Approval::cancel` drops the copy of the account key of an approval without an answer. A server error while a typed code is checked or the key is proven ends nothing: a typed code goes on with `Approval::poll` (which also repeats the refusal after a wrong code), and an approval is back at the review without the key. No two groups of the 12-character code can be taken for a Station code of 8 characters; they are refused before anything is sent. In the bindings: uniffi `AccountSignInFlow`, `AccountApprovalFlow` and `account_signin_is_device_revoked`, wasm `WasmSignIn` and `WasmApproval`; in `beebeeb-client` `Client::account_signin_*` and `account_approval_*`; `beebeeb_api::FlowRequest` sends the `/oauth/...` requests as forms. Under it, device link v3: `NewDeviceLink::qr_payload_v3` / `open_scanned`, `ScannedLink::parse` and `seal_scanned` (`beebeeb-link:v3:` with a 32-byte scan secret mixed into the seal key; labels `beebeeb/device-link/scan-seal/v3/key` and `beebeeb/device-link/scan-seal/v3`), `KeyProofBinding::Approval { request_id, account_id }`, vectors `test-vectors/device_link_v3.json` from an independent Python generator; wasm `WasmNewDeviceLink.qrPayloadV3` / `openScanned`, `WasmScannedLink`, `WasmTypedApproval.sealWithAccountKey`, `WasmAccountKeyMaterial.answerApprovalKeyProof`, and the opaque `WasmAccountKey` (password copy, 12 words, passkey; at most ten minutes). The v2 QR, the typed path and every existing label are unchanged. The committed Swift and Kotlin bindings do not have it until they are regenerated.
- `beebeeb_core::password_wrap` (`wrap_master_key`, `open_master_key`, `PasswordWrap`): the master key sealed under the account password (canonical Argon2id, HKDF, AES-256-GCM, bound to the account id; 93-byte version-1 blob), vectors in `test-vectors/password_wrap.json`. `account_flows` gains the `GET`/`PUT /api/v1/auth/password-wrap` request builders and parsers and `AccountFlow::change_password_wrapped` (the change-password finish body also carries `password_wrap` and `sign_out_others`); `change_password` is unchanged.
- `beebeeb_core::restore_seal::seal_restored_name` and the WASM exports `encryptNameCarryingVersion` and `encryptNameForRestore`: a rename with the item key alone that keeps the version id and counter, and the restore-version name rule (restored id, counter one above the highest seen, none when nothing is protected, refused when it would drop a commitment). No existing export changes; `beebeeb-client` keeps its own copy of the restore rule for now.
- `acknowledge_phrase_saved` in the bindings: wasm `WasmSignupCeremony.acknowledgePhraseSaved` and `SignupFlowJs.acknowledgePhraseSaved`, uniffi `SignupCeremonyHandle.acknowledge_phrase_saved`, `SignupFlowHandle.acknowledge_phrase_saved` and `SignupServiceHandle.acknowledge_recovery_kit_saved`, and `beebeeb_client` `SignupService::acknowledge_recovery_kit_saved` (same kit rule as `acknowledge_recovery_kit`). Swift, Kotlin and header bindings regenerated.
- `SignupCeremony::adopt_phrase` / `SignupFlow::adopt_phrase` (wasm `adoptPhrase`, uniffi `adopt_phrase`): sign-up takes an existing recovery phrase instead of generating one.
- `beebeeb_core::folder_digest` and `beebeeb_types::folder_digest` (spec `docs/folder-digest.md`): folder digest v1, a BLAKE3 Merkle digest per folder over ids, sizes, versions, object version ids, name ciphertext hashes and child folder digests, its `GET /api/v1/folder-digests` wire types, and vectors in `test-vectors/folder_digest_v1.json`. `beebeeb-types` now depends on `uuid` (already in the lockfile).
- `beebeeb_core::local_seal` (design note `docs/superpowers/specs/2026-11-18-local-snapshot-and-scratch-seal.md`):
  the recovery snapshot of an unsaved document (`seal_recovery_snapshot`, `open_recovery_snapshot`,
  `peek_snapshot_meta`; AES-256-GCM under a key from the account key and the file id, bound to the file id,
  base version, time and kind) and the per-session scratch stream (`ScratchKey`, `ScratchWriter`,
  `ScratchReader`, `verify_scratch`; a random in-memory key, a per-file key, frames bound to header, position and
  the final flag). Four new labels (`beebeeb-local-snapshot-v1`, `beebeeb-local-snapshot-aad-v1`,
  `beebeeb-scratch-chunk-key-v1`, `beebeeb-scratch-chunk-aad-v1`), vectors in `test-vectors/local_seal.json`
  written by `test-vectors/tools/make_local_seal_vectors.py`. Desktop only: not in the uniffi or wasm bindings.
- `beebeeb_core::pair_kdf`: the key schedule of the Beebeeb Pass browser pairing, moved out of the Pass crate
  byte for byte (known-answer tests pin it): the account tag, the commit, the HKDF schedule for the code, the
  pair key and the MAC key, the HMAC key confirmation, and the per-direction channel keys. The labels are the
  ones Pass already used and are listed in `label_table_tests.rs`.
- `webauthn_cred::CredentialKey`: `to_pkcs8_der` / `from_pkcs8_der`, `to_pkcs8_base64` / `from_pkcs8_base64`
  (the stored form of a Pass passkey, zeroizing, read strictly) and `public_key_spki_der`. `to_secret_bytes`
  now wipes its intermediate copy of the scalar.
- `beebeeb_core::webauthn_cred`: WebAuthn credential primitives for a passkey provider: P-256 keypair (private
  scalar as zeroizing bytes), ES256 signing over `authenticatorData || clientDataHash` (DER), the COSE_Key
  encoding of the public key, and verification. Enables the `ecdsa` feature of the existing `p256` dependency
  (no new lockfile package); no stored format changes.
- The two-level lock for native apps (contract: `docs/superpowers/specs/2026-11-13-two-level-lock-design.md`):
  `beebeeb_api::flows::LockFlow`, `beebeeb_core::screen_lock` (the offline check record and the
  wrong-try rule) and the `beebeeb-client` calls `start_from_store`, `lock_state`, `lock_screen`,
  `unlock_screen_platform_verified`, `unlock_screen_with_password`, `lock_vault`,
  `set_ask_password_at_start`, `session_ended` and `refresh_lock_from_server`. The password path is
  behind `ClientConfig::lock_password_path` (default off) until the server side is live. No binding
  exports it yet.
- App lock, the per-device switch of the screen level (on by default): `StartFacts::app_lock`,
  `LockFlow::lock_after_away`, `flows::away_locks_screen`, `flows::app_lock_may_change` and
  `flows::ScreenProof` in `beebeeb-api`; `Client::lock_after_away`, `Client::app_lock`,
  `Client::set_app_lock` and `AppLockProof` in `beebeeb-client`, stored as `lock.app_lock`. With it off a
  start that would be screen-locked starts open and the automatic lock changes nothing; "Lock now" still
  locks and the vault level is unchanged. Turning it off needs a screen proof given for that change.
  Breaking for code that builds `StartFacts` by hand: it has a fourth field.

- `beebeeb_core::retry::rate_limit_wait_ms` (wasm `rateLimitWaitMs`) with `RATE_LIMIT_WAIT_FLOOR_MS` and `RATE_LIMIT_WAIT_CAP_MS`: the one client wait after a 429 (a 2 s floor doubling per 429 in a row up to 60 s, a longer `Retry-After` winning, plus 0-25 % jitter). `RetryPolicy::decide` now uses it un-jittered on a 429, so a 429 without a hint waits 2 s instead of 500 ms; vectors are the `rate_limit_wait` cases in `test-vectors/consolidation/retry.json`.
- A new password from an emailed link: `beebeeb_core::set_password_flow`, uniffi `SetPasswordFlowHandle` and `SetPasswordDoneFfi`, and `beebeeb_account::set_password`; it declares `reset-2fa` and goes on to the second factor.

### Changed

- Removed the unused `direct_transfer` upload pacer constants `UPLOAD_API_REQUESTS_PER_SECOND_MAX` and `UPLOAD_API_BURST` (no client read them), with their entries in `test-vectors/direct_upload_pipeline.json`.
- A wrong password typed as the proof for `set_app_lock` or `set_ask_password_at_start` is now
  `AuthError::PasswordWrong { wait_ms, local_check_off }` (was `PasswordNotConfirmed`), so a host can
  show the wait and that offline unlock is off after the tenth wrong try, as the screen unlock does.
  Both calls also refuse (write nothing) when the app was screen-locked while the proof was checked.
  An account's first `Session::save` clears every lock entry, and a device sign-out deletes
  `lock.app_lock` first, so an interrupted sign-out cannot leave the setting off for the next account.
- Core applies the screen lock itself. While `ScreenLocked`, every `beebeeb-client` call a person
  drives answers the new `ClientError::ScreenLocked` before anything is sent (`session_key`, the file,
  sharing, account, device and settings calls, the download, thumbnail and archive reads); unlock,
  lock vault and sign out pass, and a device sign-out there removes this device only. Sync, transfers
  and backup keep running and answer `ClientError::VaultClosed` on a closed vault. New:
  `flows::{Call, CallRefused, call_may_run}`, `Client::check_call`, and four `LockedAction` variants
  (`ViewFiles`, `ShareFiles`, `ApproveDevice`, `UseKey`). A host that never starts the lock through core
  is refused nothing. `UploadService::enqueue` is a person's call; a host's sync queues with the new
  `UploadService::enqueue_work`. `change_password` answers `ClientError::VaultClosed` on a closed vault.
  The UniFFI error map reports `VaultClosed` as `SessionExpired`.
- A closed vault refuses the calls a person drives (`ClientError::VaultClosed`, nothing sent), also
  while it holds credentials; the proofs that open it, a lock and a sign-out pass
  (`flows::closed_vault_allows`). Now also asked: the new device's device-link calls and
  `cancel_recovery` (refused on a locked screen), `UploadService::pause` / `resume` / `cancel`,
  `BackupService::configure` / `back_up_again`. A start that puts a saved backup choice back uses the
  new `BackupService::configure_saved` (also on the UniFFI `BackupServiceHandle`); the work cancels an
  upload it queued with the new `UploadService::cancel_work`. A password change sets its new credentials only while the
  session it started with is still the one in the process. The UniFFI error has two new cases,
  `ScreenLocked` and `VaultClosed` (a closed vault is no longer reported as `SessionExpired`); a host
  never removes the stored session on either. They are reported for every service call: a `ClientError`
  inside a service's own error (uploads, downloads, files, thumbnails, contacts, settings, sync,
  archives, file provider, shares, devices) is now mapped like a bare one, where it used to read as
  `Unavailable`; so an ended session raised through those calls now reads `SessionExpired` too.
- `lock_screen` asked for while an install holds the app closed (a password change or a strong unlock
  between its proof and its install) is still refused there, and is no longer lost: that install
  brings the app back `ScreenLocked`.
- A password change no longer loses to its own session revocation: a refusal of the old session that
  arrives while the change is finishing does not close the vault. When a vault lock or a sign-out wins
  against a change, the session the server made for the change is ended at the server.
- A password change and the strong installs (`unlock_known_device`, `install_new_device`,
  `install_recovered_session`) install only for the session they proved: a vault lock or a sign-out
  that lands after their credentials were set (for a recovery: after its install began) wins and the
  call answers `StaleAccount`.
- After an accepted online password check the screen lock's record is always made again; a password
  counter that changed at the server deletes the record and keeps the wrong-try count.
- `Session::load_for_user` answers the new `SecretError::VaultClosed` while a vault is closed, and
  `Client::set_session` the new `ClientError::VaultClosed`. A device that never locked a vault and has
  the start setting off is unaffected. `opaque_protocol::client_login_finish_judged` tells a wrong
  password from a finish that could not run.
- A session the server refuses (a 401 to its credentials) now also drops the account key from the
  process and stops work when that session was installed by a sign-in or by `start_from_store`; the
  `SessionExpired` event is unchanged. `unlock_known_device` ends the stored session it replaces.
- `ClientConfig` has a new public field (`lock_password_path`); `AuthError`, `ClientError`,
  `SecretError` and `flows::LockedAction` have new variants. Update exhaustive matches.

### Documentation

- Share refusals: a frozen account's 403 reaches the app as `ShareRefused { code: "account_frozen" }`
  (the share flow's `host_code()`) from a server that sends that code; an older server's sentence still
  gives `forbidden`. A share-token collision answered with `token_taken`, in `error` or `code`, gets one
  fresh token for file links and bundles, as the older sentence still does. Core already behaved this
  way; tests now pin both. See LD-0155.
- `EXPORTS.md` lists `routes::account::DeletionRequest.code` and `TotpSetup`'s `secret`, `qr_uri` and
  `backup_codes` among the values held in `Zeroizing`.

## [0.3.0] - Unreleased

This is a breaking pre-1.0 release. The changes below are grouped by the people who must act.

### Native application maintainers

- Regenerate Swift and Kotlin bindings and update exhaustive switches. The default UniFFI surface now
  starts at `NativeClientHandle` and its opaque service handles. Raw-key functions and constructors,
  raw OPAQUE/recovery helpers, `upload_encrypted_file`, and `download_and_decrypt_file` are available
  only through the default-off `legacy-bindings` feature. Existing apps may enable it temporarily;
  new apps must not. Native WebP users must select `beebeeb-uniffi/webp-encode` explicitly.
- Supply a stable app id to `ClientConfig::new`. Session tokens are stored per app as
  `session.token.{app_id}` while the owner, master key, API URL, generation, and device identity are
  shared. App sign-out removes one token; whole-device sign-out removes all app tokens and shared
  state through `ServiceCoordinator`.
- Whole-device sign-out (`ServiceCoordinator::sign_out_device`, `sign_out_whole_device`) now removes
  the device on the server before account work stops, then sends a logout. A 401 on that logout
  counts as done. `SignOutFailure::Session` now means a real server or local failure.
- Native device registration sends the hardware identity as `client_key`, so two devices on one
  platform get separate device entries. Apps on one device share one entry.
- Recovery readiness comes from the server, never the device clock. `RecoveryAttempt::waits()` is
  true only while the server reports `pending`; call `recovery_status` to see the wait end. This
  needs a server that reports `ready`: against an older server a no-wait attempt stays waiting.
- Adopt the locked sign-in order: password, then the configured authenticator, yields a locked
  session. Complete one of device approval, passkey plus email code, or recovery key plus email code,
  then finish account-key proof. Email tickets are submitted at proof finish, not during password
  login. Signup is web-only. Account replacement requires an explicit replacement method and a
  confirmed last-device warning.
- Add the configured Keychain access-group entitlement to every iOS app and extension sharing a
  session. Secrets use a non-synchronizing, this-device-only, after-first-unlock Keychain item.
- Update transfer integration: factories no longer accept caller-supplied master keys, clocks, or
  Wi-Fi/staging policy. Load the session into `NativeClientHandle`, persist the new upload-staging
  setting, and pass `NetworkSignal`. `UploadError` and download failures add a context-handoff case;
  hand work to the main app with a fresh sink.
- Update backup, contacts, sync, and File Provider wrappers. Asset snapshots are paged; Rust records
  backup completion; contact services fetch keys themselves; the coordinator takes the shared store;
  sync exposes snapshot refresh and gap recovery; File Provider records can mark undecryptable names.
- Local store schema 3 adds paused/cancelled transfers, and schema 4 keys cache entries by authenticated
  file/version identity. Do not roll a database opened by this release back to an older binary. Old
  staged-upload state restarts because planner state 3 includes a staged-prefix commitment.

- `BackupConfigurationData` no longer has `managed_by`. Pass this device's folder under the Backups
  root (a device or category folder); the backup service checks its place below the row whose
  `system_role` is `backups_root` before it queues anything and refuses any other folder
  (`invalid_input`). `ServiceError::Protected { detail }` (kind `protected`) carries core's words when
  a change under Backups is refused; show them as they are. The field is `detail`, never `message`,
  which would collide with Kotlin's `Exception.message`.

- `RecoveryStateData` adds `Expired`: the server reports an attempt whose window to complete has passed
  as `expired`, and the status call returns that state instead of failing. Offer to start a new
  recovery.

- The native backup passes core's pass gate before it queues anything (backup spec Amendments 12,
  12c and 12d). Each pass reads the `files_removed` and `backup_deleted` notices from
  `notices_since(last_pass_at)` on (the server's filtered `GET /api/v1/notifications`, LD-0141; the
  10-minute overlap is core's) and whether its device and category folders are live, and decides with
  `backup_pass_gate_v2` and the notice ids the last pass acknowledged. `BackupBatchData.stopped_reason` (a core wire string: show `backup_stop_words`, offer "Back
  up again") means the backup is off and its unfinished uploads were cancelled; `check_failed` means
  the notices could not be read and nothing was queued (show `backup_check_failed_words`). A stopped
  backup stays off until `BackupServiceHandle.back_up_again()`. `BackupManifestStoreCallback` adds
  `load_pass_state` and `save_pass_state` (`BackupPassStateData`: `last_pass_at_ms`, `stopped_reason`
  and `acknowledged`, the notice ids the last pass acted on; removed by `clear`). Store the record in
  ONE write, every field together (Amendment 12d rule 4): a store that loses `acknowledged` makes a
  backup turned back on stop again on a notice it already showed. "Back up again" keeps
  `acknowledged` and `last_pass_at_ms`; a failed check changes neither. And
  `BackupConfigurationData` adds `setup_at_ms` and `legacy_last_backup_ms` (server clock) for the first
  pass's baseline. `BackupCopyStateData::Gone` is split into `Deleted` (removed on the server, never
  uploaded again by the pass) and `UploadFailed` (retried at most three times).
- `AssetData` and `BackupManifestRecordData` add `modified_ms` and `size_bytes` (default `None`), and
  `BackupCopyStateData` adds `RemovedElsewhere`. Report when each asset last changed on the device and
  its size, and store both with each record: a backup copy that was removed (trashed or deleted here,
  on the web or on another device) is uploaded again only once its asset changes (backup spec §4.2
  rule 11); with neither known it never comes back by itself. "Back up again" forgets every record.
  After a stop because the backup's folder was deleted (`unknown`, `backup_deleted`), `configure` a
  live folder first (`find_device_folder`; a folder restored from Trash is found again), then call
  `back_up_again`: with the deleted folder still configured, the next pass stops again.
- `BackupConfigurationData` adds a required `device_id`: this device's canonical id, the one the app
  already sends as `X-Beebeeb-Device-Id` (mobile: `getDeviceId()`, only an id read from secure storage
  or durably saved). The server keys this device's photo-backup map by it; without it every device of
  the account shared one map, and one phone's photo ids hid another's. Never pass a new id: every
  backed-up photo would look new to the server. 1 to 128 visible ASCII characters, or `invalid_input`.
- Make the backup service right after the upload service and before any transfer resumes: a backup
  stopped before a crash cancels its uploads when the service starts. If that cancel fails (the store
  fails), no service is made and the error is `ServiceError::BackupStopUnfinished { reason }`: show
  `backup_stop_words` for `reason` all the same, and make the service again later. One backup service
  per upload service (a second while the first lives is `unavailable`), and one per manifest store
  across processes. The backup handle and any service coordinator made with it keep it alive: close
  both (Kotlin `close()`, Swift: drop the last reference) before making a new backup service, or keep
  the service and call `configure`. The manifest store's and the asset source's callbacks run under the service's locks: they
  must not call back into the backup service, nor wait on a thread inside `next_batch`.
- Device link (UniFFI): `approve_device_link(id, scanned_qr, typed_code)` takes the raw text the camera
  scanned; `DeviceLinkQrData` and `DeviceLinkHandle.qr()` are removed (render `qr_payload()`). The QR
  now carries the device name: show `scanned_device_link_name(scanned_qr)` while the person confirms,
  never the pending link's `device_name`. A relay name that differs from the scanned one is
  `ServiceError::Authentication`, and the link is denied (Guus's ruling of 2026-11-07).
- Content readers (UniFFI): `FileKeyHandle.decrypt_chunk_frame(file_id, metadata, index, is_last,
  frame)` and `MasterKeyHandle.decrypt_file(file_id, metadata, …)` take the `NameMetadataDto` instead of
  a format code (and a version id). A `chunk_format: 2` record without a version commitment is refused;
  one with neither field opens v1 content only (Guus's ruling of 2026-11-07, "refuse v2 without
  commitment"). The
  typed-code path now starts at the approver: `begin_typed_device_approval` → relay its message → the
  new device's `answer_typed_path(approver_message)` → relay its answer →
  `approve_typed_device_link`, which checks the new device's confirmation before it seals and returns
  `ServiceError::Authentication` (and denies the link) for a wrong code or a changed device name.
  `TypedDeviceLinkHandle`, `TypedDeviceLinkStartData` and `begin_typed_path` are removed;
  `TypedDeviceApprovalStartData` adds `device_name`. Show that name while the person types the code.
- Content decryptors (UniFFI) take the decrypted metadata: `ChunkDecryptorHandle.from_file`,
  `for_push`, `for_push_with_file_key_handle` and the legacy `for_push_with_file_key` take a
  `NameMetadataDto` in place of `expected_chunk_format`, and enforce its version commitment. Key-handle
  holders reading a historical version use the new `for_version_with_file_key_handle`.
- `RecoveryChangesData`'s codes and password and `PasskeyPromptResult.prf_output` are `SecretString` /
  `SecretBytes`: the same `String` and `Data` / `ByteArray` in Swift and Kotlin, wiped and redacted in
  Rust. New: `normalize_email`.

- Archives: `list_archive`, `decompress_gzip`, `list_tar_entries` and `ArchiveEntryDto` are removed
  (the extension-based `beebeeb_core::archive` is deleted). List, preview and extract archives through
  `NativeClientHandle.archives(...)` → `ArchiveServiceHandle`: `open`, `preview`, `extract`,
  `supply_password`, `open_entry`, `cancel`, `close`, `observe`. Show core's preview model and words as
  they are; drive uploads as for any upload (the service enqueues each verified file); keep the app open
  while it reads (`extract_keep_open`).
- Share links (UniFFI): `ShareServiceHandle.create_link(app_url, file_id, expires_in_hours, max_opens,
  passphrase)` makes the link with core's share flow and returns `CreatedLinkData { share_id, link,
  display }`: copy `link` (a `SecretString` carrying the link key after `#key=`), show `display` (a
  `SecretString` too: the part before `#` still names the link's token). It no longer takes a
  `wrapped_file_key` (Rust wraps the file key), a link without `expires_in_hours` does not expire (no
  30-day default), and its owner can copy it again (`share_rebuild_link`). `ShareData` is removed. A
  refusal is the new `ServiceError::ShareRefused { code }` (kind `share_refused`): `code` is the share
  flow's code (`plan_required`, `trial_share_limit_reached`, ...), and for a 403 the server's own
  (`sharing_paused`, `email_unverified`, `billing_read_only`, ..., or `forbidden` when it names none);
  show the app's words for it. A 403 is never `Authentication`. `expires_in_hours` above 8760 (one
  year) or `max_opens` above 2147483647 is `InvalidInput`.

- Account changes (`AuthServiceHandle`'s authenticator setup, enable and remove, `change_password`,
  `change_email` and `request_account_deletion`) no longer answer `unavailable` for everything. A
  password the step-up did not confirm is `ServiceError::Authentication`. New cases, with the same
  `ServiceErrorKind`s: `ConfirmationRequired` (ask for the password again), `SecondFactorRequired`
  (call again with the authenticator or a backup code), `SecondFactorRejected` (that code was not
  accepted), `DeletionAlreadyScheduled`, `SubscriptionActive` (cancel the subscription first) and
  `EmailNotSent` (the deletion link could not be sent; nothing changed). A request made a moment after
  the last deletion link is `RetryAfter { seconds }` (the server's `Retry-After` header), a 401 on their
  other requests is `SessionExpired`, and a refused step-up never is. Update exhaustive switches.

- `SearchIndexHandle`'s `num_shards`, `file_count`, `upsert`, `remove` and `query` now throw
  `CryptoError` (Swift `throws`, Kotlin `@Throws`): call them with `try`. After a panic poisoned the
  index's lock, every call on it, including `encrypt_shards` and `encrypt_buckets`, answers
  `CryptoError::InvalidInput` instead of panicking across FFI, and the index drops its decrypted names;
  rebuild the index from its shards.

### Callers moving from 0.2.7 or 0.2.8

- 0.3.0 contains 0.2.7 and 0.2.8: `auth_flow`, `account_flows`, `signup_flow`, `recovery_flow`,
  `passkey`, `share_flow` and the Windows short-name rules, with their UniFFI and WASM bindings, which
  the committed Swift and Kotlin files now include. What changes for their callers: `MasterKey::to_bytes`
  returns a `Zeroizing` guard, the whole-file decrypt functions take the version commitment, and
  `beebeeb-sync`'s `sync_once` stops before it plans a delete (below).
- These flows and the native services (`beebeeb-api`, `beebeeb-client`) are two separate sets of code
  for the same account jobs, except shares: the native share calls run `share_flow` (below). Where they
  speak the same server routes (password sign-in, step-up, password and email change, authenticator
  setup, signup, file-request creation) a client picks one. Where they differ, they do not
  interoperate:
  - the passkey copy of the account key: `passkey` reads and writes web's 60-byte blob, `passkey_seal`
    the 61-byte one, in the same server field, and neither opens the other's;
  - a new device: `auth_flow::device` uses the CLI handshake of `cli_auth`, which does not
    authenticate the requester's key; `device_link` does, and needs the matching server routes;
  - recovery: `recovery_flow` uses the phrase routes; the native recovery uses the attempt routes with
    their wait.
- `share_flow` reads a 403 apart from a 401: `ShareFlowError::from_status` makes a 403 the new
  `ShareFlowError::Forbidden { code }`, where `code` is the server's code (`code`, else `error`:
  `sharing_paused`, `email_unverified`, `billing_read_only`, ...) or `forbidden` when the body names
  none; in 0.2.8 a 403 was `Unauthorized` and its code was lost. `Unauthorized` is now a 401 only.
  `ShareFlowError::host_code()` is the code to show (`Forbidden`'s own, else `code()`); the UniFFI
  `ShareFlowFfiError` and the WASM share flows' errors carry it. Update exhaustive matches.
- `CreateLink` (file links and bundles) sends a link again with a fresh token only for the server's
  token collision; in 0.2.8 any 409 without a share refusal in `code` was sent twice, a refusal the
  server writes in `error` (`plan_required`, `trial_sharing_unavailable`, ...) included. It is now
  `Refused` after one request.
- `LinkOptions` and `FolderLinkInput` refuse `expires_in_hours` above
  `share_flow::link::MAX_EXPIRES_IN_HOURS` (8760, one year) and `max_opens` above `MAX_OPENS`
  (`i32::MAX`) as `InvalidInput` before any request.
- `path_safety::check_component` no longer applies the Windows rules to a `Rules::Portable` name on a
  Windows host (0.2.8); a caller that writes the name uses `check_component_to_write`, as
  `TrustedDirectory::begin_publish` now does.
- Core now links `libsqlite3-sys` 0.39 (through `rusqlite` 0.41), and one build may hold only one
  package with `links = "sqlite3"`. An app that also depends on `rusqlite`, `libsqlite3-sys` or sqlx's
  SQLite driver must move to releases that accept `libsqlite3-sys` 0.39: `rusqlite` 0.41 does, and no
  `sqlx-sqlite` release does yet (0.8 needs 0.30, 0.9 stays below 0.38). Dropping sqlx's `sqlite`
  feature is not enough on its own: Cargo still resolves `sqlx-sqlite` into the lockfile through
  sqlx's weak `uuid`, `chrono`, `json`, `migrate` and `any` features (rust-lang/cargo#10801). Turn
  sqlx's default features off and enable the type features on the driver crate (`sqlx-postgres`).

### Rust sync and conflict integrators

- Replace `SyncEngine::load_snapshot` with `apply_complete_snapshot(CompleteSnapshot)` only for an
  explicitly complete, cursor-bound answer. Use `observe_incomplete_snapshot` for partial listings;
  it never deletes.
- `apply_remote_op` now takes `RemoteOp` and returns `Result<Option<SyncEvent>, SyncEngineError>`.
  `SyncOp` adds `user_seq`; persist `SyncPosition { seq_id, user_seq }`, and fetch a complete snapshot
  after `SequenceGap`. Engine mutations return `Result` and roll back an in-memory change when saving
  fails.
- Implement `SyncStore::apply(&SyncStoreChanges)` as one atomic incremental transaction instead of
  replacing all state with `save`. `TreeNode` adds `name_undecryptable`, and stored sync metadata adds
  `change_anchor_floor`; initialize these fields in Rust literals. Old serialized state still reads.
- Conflict input now uses `VersionInfo::authenticated_version`, never a server content hash.
  Conflict deadlines return `Option<u64>`, and `keep_both_name` returns `Result` and requires a valid
  `HH.MM` time.
- `ConflictPolicy::DEFAULT` keeps both at once: a diverged file resolves to `AutoKeepBoth` when it is
  detected, whatever the clocks say, and its `deadline` is `None`. `NeedsUser` and a deadline come only
  from a policy with a non-zero `auto_resolve_after_secs`, so `conflict_state` reports `auto_keep_both`
  with no `decision_deadline`. `ConflictPolicy::DRIVE` names that policy, and `DEFAULT` is it.
- Name the drive's copy with `name_clash::drive_conflict_name`, for a name race and a sync conflict alike:
  `report (conflict, <device>).pdf`, then ` (2)`, ` (3)`. `keep_both_name` (`({device}, HH.MM)`) is
  unchanged and is no longer a drive name; the backup merge plan still uses it.
- `beebeeb-sync::SyncEngine::sync_once` now fails with `RemoteListingUnavailable`. Do not ship the
  legacy desktop prototype; build product sync on `beebeeb_core::sync`.
- `SyncEvent::FileMoved` adds `name`, the item's name after the move (a client that resolved a name
  clash in the destination may have given it a new one). `apply_restore`, like `apply_move`, applies a
  client-added `new_name`.

### Rust cryptography and authentication callers

- Normal OPAQUE login accepts only KSF version 1. Version 0 is available only through
  `client_login_finish_legacy_upgrade` after a trusted local migration decision; unknown versions
  fail. Immediately re-register migrated accounts as version 1.
- CLI-auth decryption accepts only the authenticated HKDF-derived ciphertext. Upgrade producers of the
  old raw-secret format.
- The passkey seal is a new 61-byte, versioned, account-and-credential-bound format whose version byte
  is also in the associated data. Existing 60-byte web blobs require an explicit migration and reseal;
  never reinterpret them. Recovery phrases are
  exactly 12 words.
- `MasterKey::to_bytes`, `combine_folder_link_key`, `OpaqueEnvelope::to_bytes`, OPAQUE finish secrets,
  and transfer shared secrets now use `Zeroizing` guards. The transfer helper is fallible and rejects
  low-order keys. Generic SAS derivation is fallible and rejects output above 8,160 bytes.
- Device link, QR path: `DeviceLinkQr::parse(scanned_text)` is the only constructor (`from_parts` is
  removed and `fingerprint()` is crate-private); the payload is `beebeeb-link:v2:` with the canonical
  device name after the session id and fingerprint (`DeviceLinkQr::device_name`,
  `matches_relayed_name`), and the unshipped `v1` is refused; `seal_for_new_device(qr, relayed_public,
  relayed_device_name, typed_code, material)` refuses a relayed name that differs from the scanned one
  before it seals; `beebeeb_client::devices::DeviceError::DeviceNameChanged`; the seal takes the new
  format; `NewDeviceLink::generate(session_id, device_name)` canonicalises the name
  (`canonical_device_name`), and `NewDeviceLink::open(sealed)` no longer takes the code.
- Device link, typed-code path: SPAKE2 with key confirmation in both directions over a transcript that
  binds the session, a fresh salt and the canonical device name (labels `…/v2`). The approver starts
  (`TypedCodeApprover::start(code, session_id, device_name)`), the new device answers
  (`NewDeviceLink::answer_typed_code` → `TypedCodeReceiver` and its message), the approver checks the
  answer (`confirm` → `ConfirmedTypedApproval`, `CoreError::Decryption` on a wrong code or a changed
  name) and only then seals; the new device checks the approver's tag in `TypedCodeReceiver::open`.
  `PakeSealedAccountKeyMaterial::from_parts(nonce, ciphertext)` drops the session id. Small-order
  peer elements are refused, and randomness failures are errors, not panics. `spake2` 0.4 does not
  wipe its copies of the code and scalars; the residual is documented in `device_link`. Replace the draft `beebeeb-api::proposed`
  request/answer types, rename `second_factor_required` to `authenticator_required`, and handle the
  exact locked-action allowlist.
- Key-proof servers may export/import the 64-byte verifier state between requests. Keep it only in an
  expiring secret store and never log it.
- `contact_keys` keeps only `normalize_email`, the server's stored form of an account email. Its
  email-based safety number, key fingerprint and pin check (`safety_number`, `SAFETY_NUMBER_ROUNDS`,
  `key_fingerprint`, `check_pin`, `PinCheck`, their `beebeeb_client::contacts` re-exports, WASM
  `safetyNumber` and UniFFI `safety_number`) were removed before this release: for the same two people
  they gave other digits and another fingerprint than the share's. The number two people compare and
  the fingerprint a "compared" mark keeps come from 0.2.8's `share_flow::safety` (`safety_number`,
  `key_fingerprint`; WASM `shareSafetyNumber`, UniFFI `share_safety_number`).

### File-format, transfer, and storage integrators

- New content is v2. Names, thumbnails, and notes use purpose subkeys. All uploaders must move only
  after their readers support v2 and the purpose-specific metadata APIs; v1 remains readable.
- Protected encrypted metadata adds `version_id` and `version_counter`, which must appear together.
  `NameMetadata` adds `version`. Current-version readers must match frames to the authenticated
  metadata commitment; use the historical-version path for history. Raw-key metadata claiming v2 is
  rejected.
- A v2 version opens only against its record's commitment (Guus's ruling of 2026-11-07): every reader
  (`ChunkDecryptor`, `RangeOpener`, `RequestContentReader`) refuses a v2 frame 0 without one, with
  `CoreError::InvalidInput`. No released core wrote v2, so only development and test files are
  affected. `ChunkDecryptor::for_push`, `from_reader` and `for_push_with_file_key` read legacy v1 only.
  The commitment is threaded through `download::decrypt_frames_to` / `decrypt_chunks_to`,
  `encrypt::decrypt_chunks_to_file` / `decrypt_contiguous_to_file`, `file_encrypt::decrypt_chunks_to_file`,
  `zip::ZipEntry::version` and the `beebeeb-upload` download functions (`version:
  Option<VersionCommitment>`). New: `chunk_stream::open_recorded_chunk`,
  `EncryptedFileResult::version_commitment`, `RangeSessionError::MissingVersionCommitment` (refused
  before any request); `DownloadServiceError::MissingVersionCommitment` is now returned before any fetch.
- Production v2 upload resume always restarts: abandon the old session, initialize again, and upload
  from chunk zero. The one exception is `BackgroundUploadPlanner` continuing its own persisted v2
  version (same session, version id and counter) after the source and the staged-plaintext hash
  check; `BackgroundUploadPlanner::to_bytes` now takes `&mut self` and is the persistence point:
  `next_transfers` hands the OS only frames staged before the last `to_bytes`. `BackgroundUploadPlanner` constructors and restore now require authenticated file
  geometry and source identity; version-1 planner blobs are non-resumable.
- `DownloadRequest` requires a `MemoryBudget` and optional authenticated chunk size. `DownloadOutcome`
  and `AfterWriteCause` add handoff, `ApiMethod` adds `Put`, and background transports should override
  `DirectIo::storage_put_file`.
- `TransferState` adds `Paused` and `Cancelled`. `TransferFinished` adds
  `UploadTokenExpired { index }`; mint a fresh scoped token and requeue the staged ciphertext without
  spending a retry.
- A replacement upload's version counter is one above both the served metadata's counter and the
  store's remembered high-water mark, so a server serving an older record cannot make a counter repeat.
- `Store::open` creates the database 0600 and its directories 0700 on Unix and tightens an existing
  database and its `-wal`/`-shm`; the crate docs list what the plaintext cache holds.
- `beebeeb_store::atomic_publish` is removed. Publish relative to a
  `path_safety::TrustedDirectory` handle. The `store-test-helper` binary now requires the default-off
  `test-support` feature, which product builds must not enable.
- `TrustedDirectory`, `PendingPublish` and `beebeeb_transfer::download_current_to_directory` build on
  Unix and Windows. On Windows the directory is a handle that refuses a junction or symbolic link in
  its place (a OneDrive folder, a reparse point that is not a link, is accepted), the temp file is
  created and renamed relative to it, and an uncommitted temp file is deleted through its own
  handle. A final name that is another file's 8.3 short name never replaces that file. Where Windows
  differs it does less: the temp and published file keep the directory's inherited ACL (Unix:
  0600), there is no directory flush, and a commit fails (old file kept, no temp file left) when the
  existing file is read-only or open elsewhere without `FILE_SHARE_DELETE`.
- Range reads apply the same version rule as whole-file reads. `RangeOpener::new` takes the version
  commitment from the authenticated metadata after the pin, and `RangeRequest` adds `version` and
  `authenticated_chunk_size`. With a commitment, frame 0 opens only as that v2 upload, so an older
  upload of the same file is refused; a geometry with another stride than the authenticated one
  releases nothing.
- `backup::plan_merge` returns `Result`: a clash whose keep-both time is not `HH.MM` refuses the whole
  plan, because `keep_both_name` now validates the time. UniFFI `backup_plan_merge` reports it as
  `InvalidInput`.

### API, limits, and error consumers

- `photo_backup::check`, `mark`, `ids`, `identifiers` and `clear_association` take the device id and send
  it as `X-Beebeeb-Device-Id` (`photo_backup::DEVICE_ID_HEADER`); `stats` stays account-wide.
  `BackupConfiguration::new` takes the device id too, and `BackupConfiguration::device_id` is a
  `BackupDeviceId`, made only by its checked `BackupDeviceId::new`, so no path sends an unchecked id.
  `BackupError` adds `InvalidDeviceId`, `AlreadyRunning` and `StopUnfinished { reason, cause }`.
- `Client::enable_system_service` and `proposed::ServiceEnable` no longer take a `parent_id`: a system
  service folder is always at the top level (LD-0113), and the server answers 400 to a parent.

- `ServerError::details` is removed. Use the bounded typed accessors for retry delay, trial cap, limit,
  and usage. New server fields require a typed accessor.
- Archive preview now has a 256 MiB hard ceiling and a 32 MiB convenience budget. Search shards clamp
  to 1 through 64 and typed search calls reject inputs over 4 KiB. A zero chunk count is invalid, and
  helpers that materialize one entry per chunk stop at 1,000,000; use streaming for larger valid files.
- Retry delays cap at 300 seconds. Invalid quota add-ons clamp to valid ranges with saturating
  arithmetic. `format_compact` clamps precision to 2 and `try_format_compact` rejects higher values.
- Shares (`beebeeb-api`, `beebeeb-client`): the hand-built create records and their endpoints are
  removed (`invites::Create` / `create`, `invites::Approve` / `approve` / `ActionResponse`,
  `shares::Create` / `create`, `shares::CreateLink` / `create_link`, `folder_links::Create` /
  `create`). Core's `share_flow` builds those requests and `FlowRequest` carries one to a transport as
  built, any answer back to the flow. `shares::Share` has no `token`: no listing or public answer
  carries one. The client's calls take what the flow needs and return its outcome:
  `create_share_link(app_url, file_id, &LinkOptions)` → `CreatedLink`, `create_invite(file_id, email,
  PeerKeyExpectation)` and `create_trusted_invite(store, file_id, email, contact_id, key, observed_at)`
  → `InviteOutcome`, `approve_invite(invite_id, file_id, recipient_public_key_b64, PeerKeyExpectation)`
  → the key sealed for, and `create_folder_link(FolderLinkInput, record_custody_seen)` →
  `CreatedFolderLink` (record each custody mark durably in `record_custody_seen`; it runs before the
  request that uses the folder's key). The file key is derived for an owner id; a foreign id is
  `ShareServiceError::KeyUnavailable`. `ShareServiceError` adds `Flow`, `KeyUnavailable` and
  `CustodyNotRecorded`.
- Direct `beebeeb-api` users must adopt typed onboarding/registration and recovery bodies, bearer
  recovery authorization, optional device approver keys, unknown-safe optional two-factor state, and
  the current device/login response models. `AuthError` adds fixed-label `InvalidAnswer` and
  `InvalidTransition` variants.
- Records that carry a secret redact it in `Debug`: TOTP setup, chunk manifests, file-request and
  stream tokens, signup tickets, email codes, pilot keys, push tokens, the data-export URL and key-proof
  tickets. The ones a person types or copies are also `Zeroizing`, which changes their type:
  `TotpSetup`'s `secret`, `qr_uri` and `backup_codes`, the client's `RecoveryChanges` codes and
  `AuthenticatorEnrollment`'s `qr_uri`. Wrap a `String` with `Zeroizing::new`.
- A request's `Debug` prints a header value only when the header is in `DEBUG_VISIBLE_HEADERS`;
  `Set-Cookie`, `Cookie`, `Authorization` and every other header print `[REDACTED]`.
- The native step-up (`request_account_deletion`, `change_password`, `change_email`) reports a password
  it did not confirm as `AuthError::PasswordNotConfirmed`: a wrong password was `Crypto`, and a proof the
  server refused was a 401 `ClientError` that also emitted `EngineEvent::SessionExpired`. A 401 on
  `confirm-opaque-start` or `confirm-opaque-finish` (`Endpoint::is_step_up`) emits no expiry: the server
  answers 401 there for a refused step-up as for a dead session. After a 401 at the start or the finish
  the client asks for the account (`GET /api/v1/auth/me`): a live session makes the refusal
  `PasswordNotConfirmed`, a gone one is reported expired once, as on any other request.
- `ServerError::parse_coded_body` decodes the account-delete routes' refusals, whose stable code is in
  `code` and text in `error`; `account::request_deletion` uses it, so its refusals keep their code
  (`second_factor_required`, `delete_already_scheduled`, `delete_subscription_active`,
  `delete_request_rate_limited`, `delete_email_failed`). `ServerError::with_retry_after_header`: every
  `beebeeb-api` route now fills `retry_after()` from a `Retry-After` header when the body names no
  delay (delta-seconds, capped as the body's).
- The one-time codes in `beebeeb-api` request types are `Zeroizing<String>`, which changes their type:
  `TotpCode.code`, `TotpSetupRequest.code`, `auth::CodeRequest.code`, `TwoFactorRequest.code` and its
  `partial_token`, `EmailCodeSubmit.code`, `RecoveryComplete.email_verification_code`,
  `AuthenticatorChange.code` and its `secret`, and `onboarding::EmailVerify.code`. Wrap a `String` with
  `Zeroizing::new`. A test fails when a `Serialize` type gains a `code` or `*_code` field outside
  `Zeroizing`.
- `ClientMetaField` adds `DeviceSettings = 7` and `ContactKey = 8`; codes 5 and 6 remain reserved.
  Sync `Op` literals add optional `device_id` and `created_at`.

### Web and cross-client fixture maintainers

- WASM `formatCompact` throws above precision 2; pass 0 through 2 and handle the exception. Rust's
  infallible formatter clamps instead.
- WASM device link: `sealDeviceLink(masterKey, scannedQr, relayedPublic, relayedDeviceName, typedCode)`
  takes the raw text the camera scanned, never session or fingerprint bytes, and throws
  `device_name_changed` when the relay's name differs from the scanned one (deny the link); show
  `scannedDeviceLinkName(scannedQr)`, never the relay's name; without a camera use the typed-code
  path, now exported: `WasmTypedApproval` (approver) and `WasmNewDeviceLink.answerTypedCode` →
  `WasmTypedReceiver` (new device). `new WasmNewDeviceLink(sessionId, deviceName)`; `publicFields()`
  returns `qr_payload` and `device_name` and no fingerprint; `open(approverPublic, nonce, ciphertext)`.
- WASM content decryptors take the object `decrypt_file_metadata[_with_key]` returned:
  `new WasmChunkDecryptor(masterKey, fileId, metadata)` and `fromFileKey(fileKey, fileId, metadata)`,
  and so does `decrypt_chunk_frame(fileKey, fileId, metadata, index, isLast, frame)`. A
  `chunk_format: 2` record without a version commitment throws; one with neither field opens v1 only.
- WASM `normalizeEmail`: use it; JavaScript's `trim` differs from core's. The one safety number is
  `shareSafetyNumber`; `safetyNumber` was removed before this release.
- Regenerate bindings for the protected metadata fields and update the shared vector fixture to version
  18, including the protected metadata and session key-proof vectors.
- WASM archives: `list_archive`, `decompress_gzip` and `list_tar_entries` are removed. Use
  `WasmArchiveSession` (range reads through `need_bytes`, the preview model, `openEntry`) and
  `WasmArchiveExtraction` (stage each file, upload it only on `file_end`, drop it on `file_skipped`).
  `zip`, `tar`, `tgz` and `gz` now preview on every platform (`previewableBatchFor`), so web shows the
  archive preview for all four. `checkPassword` can answer `damaged` (the entry's headers are damaged;
  the password cannot be judged). A protected file whose password passed its check byte but failed its
  CRC comes back as `file_skipped`, then `need_password` (`wrong`), then `file_begin` again for the
  same `node`: drop what was staged on `file_skipped` and stage afresh on the next `file_begin`.
  `supplyPassword` is taken only right after `need_password`; at any other time it is dropped.

### Added

- `beebeeb_core::archives`: one sans-I/O reader for zip, tar, tgz and gz (format by magic bytes, never
  the extension), WinZip AES (AE-1, AE-2) and ZipCrypto passwords (`ArchivePassword`: zeroized, not
  `Clone`, never logged), entry names through one rule set (zip-slip, device names, NFC, limits), the
  extraction planner (destination, clashes through `numbered_name`, quota, device space, Backups), the
  extraction step machine (a file is handed over only after its CRC-32 / authentication code passed),
  the preview screen model and all 63 words. Vectors: `test-vectors/archives_v1.json` and its fixtures,
  from the independent `gen_archives_v1.py`, under a drift guard. Bindings: `WasmArchiveSession`,
  `WasmArchiveExtraction`, `WasmExtractionPlan`; UniFFI records, `archive_list` and the native
  `ArchiveServiceHandle`.
- `beebeeb_client::downloads::DownloadService::read_range` / `range_reader` / `read_with`: plaintext
  ranges of v1 and v2 files through core's `RangeOpener` (frame 0 first, one recorded version), and
  `beebeeb_client::archives::ArchiveService` (one live service per temp root; it needs the application
  runtime). `UploadService::cancel_sources_matching` and `ClientRuntime::runs_tasks_alone`.
- `beebeeb_core::name_clash`: `ItemKind`, `TakenNames`, `numbered_name` ("Keep both": `report (2).pdf`,
  then `(3)`), `numbered_candidates` and `drive_conflict_name`. Names clash when their normalised forms
  are equal, and a candidate is cut so that the whole name fits in 255 bytes.
- `beebeeb_core::name_tag::normalize_for_tag`: `NFKC(simple_casefold(NFKC(name)))`, with simple case
  folding (statuses C and S) at Unicode 17.0.0; an empty name or one over 1024 bytes is refused
  (`NormalizeError`). Vectors: `test-vectors/name_clash_v1.json`, from an independent Python generator.
- `beebeeb-api`, `beebeeb-client`, and `beebeeb-store`, plus the native service-handle surface for
  authentication, devices, files, sync, transfers, thumbnails, sharing, contacts, settings, search,
  backup, File Provider, and coordinated sign-out.
- Native file services can restore a historical version while publishing fresh protected metadata
  with a rollback counter above every observed version. The API client now carries per-version
  metadata through the restore route, and Swift/Kotlin receive the resulting counter.
- Upload services support protected replacement uploads against an explicit base version. The new
  content commitment advances the previous protected counter, enabling the live replace/restore
  contract without falling back to v1 writes.

### Fixed

- The native share calls send the bodies the server reads, built by core's share flow: an invite names
  its recipient as `recipient_email` (the server refused the old `recipient`) and its file key is sealed
  for the recipient's key and approved; a link carries its token and both owner copies, so its owner can
  copy it again, and an expiry only when one is set (no 30-day default); a folder link carries the
  subtree's key wraps (`folder_keys`) and their `format`. A test pins every create body against the
  server's field names.
- Account deletion from the native services (`request_account_deletion`) proves the password with the
  step-up and asks for the confirmation link on `/api/v1/auth/account/delete-request`, the route the
  server has. Its body carries only the authenticator or backup code. The unused request descriptors
  for `/api/v1/auth/login` and `/api/v1/auth/change-password` are removed. A test fails when a request
  type of `beebeeb-api` gains a password field, or when a production source of `beebeeb-core` or
  `beebeeb-client` names one as a JSON key.
- An account deletion the server refuses reaches the iOS and Android apps as a refusal they can name
  (a second factor needed or wrong, a deletion already scheduled, an active subscription, a link sent a
  moment ago, a link email that failed) instead of `unavailable`, and Rust callers get the refusal's
  code, which the delete route keeps in `code`. A wrong password at the step-up, or one the server
  refuses, no longer reports the session expired.
- `zip` moves from 8.6 to 9 (the writer only; `aes-crypto` in tests only), so RUSTSEC-2026-0367,
  -0368, -0369 and -0429 are no longer ignored in `.cargo/audit.toml`.
- `rusqlite` moves from 0.32 to 0.41 in `beebeeb-core` (`fp_cache`) and `beebeeb-store`, and the SQLite
  it bundles from 3.46.0 to 3.54.1 (`libsqlite3-sys` 0.30.1 to 0.39.1), so RUSTSEC-2026-0459 no longer
  applies. Both crates turn rusqlite's default features off and keep `bundled` and `cache` (the
  statement cache behind `prepare_cached`): 0.41's default `ffi-sqlite-wasm-rs` would only add a
  second, never-built SQLite for wasm32 to every lockfile. No function or type of core changes
  (`beebeeb_store::StoreError::Database` now carries 0.41's `rusqlite::Error`), and neither do the
  store and File Provider schemas, pragmas or migrations, so existing databases open as they are: in a
  one-off check on 2026-11-11 (no test pins it), store and `fp_cache` databases written by SQLite
  3.46.0, with their changes still in the `-wal` or checkpointed, were read back whole by 3.54.1, and
  the other way round. `the_bundled_sqlite_is_at_least_3_54_0` fails below 3.54.0. Core's lockfile
  moves `hashlink` from 0.9 to 0.12 (adding `foldhash` 0.2) and drops `ahash` 0.8.12 and `hashbrown`
  0.14.5.
- Native requests declare `file-write-v2` and `version-metadata-v1` exactly where the server checks
  them: upload init, chunk, heartbeat and complete, and the direct upload grant and commit
  (`file-write-v2`), and file update and sync submit (`version-metadata-v1`). The request builder
  attaches the header only to routes flagged `Endpoint::capabilities`, never to every request. A v2
  file whose metadata predates version commitments remains readable until this device has observed a
  protected counter; stripping the commitment after that point is rejected as rollback.
- The file, upload and File Provider services ask core's Backups rules before every change: the row's
  own role first (`check_root_mutation`), then the app rule (`check_app_mutation`) in the app and the
  drive rule (`check_drive_mutation`) in the File Provider. A row's position is its depth below the
  row whose `system_role` is `backups_root`, read through its parents. Refusals are
  `FileServiceError::Protected` and `UploadServiceError::Protected`, with core's words. `BackupFolder`
  replaces `ManagedBackupFolder` and `BackupError::NotInBackups` replaces `UnmanagedFolder`. The
  backup pass's own uploads are not checked: it is the one writer the rules protect the tree for.
- An expired recovery attempt is `RecoveryState::Expired`, not `AuthError::MalformedAnswer`;
  completing it is refused with `RecoveryNotReady` before anything is sent.
- Backup scans page, deduplicate, export and enqueue lazily with a 64-upload cap. Failed and cancelled
  photo uploads retry at most three times, and successful completion is durable even when no backup
  completion handler is alive during a background wake.
- The native backup no longer uploads again a copy the person trashed or deleted, and no longer runs
  when the account was emptied: it stops on a `files_removed` or `backup_deleted` notice, or on a
  device or category folder that is trashed or gone, and skips the pass when the notices cannot be
  read. Before, trashing backup photos, or an emptied account, filled the account up again by itself.
- Sync: a remote rename is checked for a name clash in the item's own folder (its op carries no
  parent), and a move in its destination. Clashes compare core's normal forms (`TakenNames`) and the
  item that arrives second takes `drive_conflict_name` from its own name (`a (conflict, device).txt`:
  the writing device is not known by name on pull), never `a (2).txt`. A snapshot names clashing
  siblings the same whatever the server's order. Only core's decryption names an item from a remote
  op: a plaintext `name` / `new_name` in the server's payload is dropped, and a sealed name that does
  not open, or opens to a name the portable path rule refuses, is shown as undecryptable without
  stopping the sync. The engine's `apply_move` applies a client-added `new_name`.
- An offline delete from the Files app sends `file_trash` (the op the server accepts), so it reaches
  the server and moves the item to the Trash; it sent `file_delete`, which the server refuses.
- An upload is sized from its source as it is when the first pass starts, so a file that grew while
  queued is uploaded whole. The completion metadata is persisted before `complete` is sent, and an
  upload with it finishes by sending the same request (the server answers `already_completed`), so a
  crash after the server accepted it no longer fails the upload or uploads a backup photo twice.
- `DownloadService::video_range` reads through `RangeOpener` (frame 0 first, the geometry checked),
  the same release path as `read_range`.
- A UniFFI chunk decryptor, chunk encryptor or key handle whose lock was poisoned by a panic answers
  `CryptoError::InvalidInput` and drops its state, instead of panicking across FFI on every call.
- The native backup no longer uploads again a photo whose copy was trashed or deleted on the web or on
  another device: the server's check counts only live copies, so a copy this device had backed up that
  it asks for again becomes `RemovedElsewhere`, and only a new modification time or size uploads it
  again. A removed copy is measured against the asset as it is after the removal, so an edit made
  before it does not bring the copy back.
- A backup stop is recorded before its uploads are cancelled, and every pass while the backup is off
  cancels what is left and forgets every queued record, so a stop cut off part-way no longer leaves
  photos queued forever. One cancel that fails no longer stops the others.
- Backup passes run one at a time, and a pass writes the gate's state as it is when it writes, so a
  stop is never written over. The gate also runs while 64 backup uploads are active, so a stop cancels
  them. A configured backup folder the server no longer has (404 or 403) reaches the gate and stops the
  backup with its reason, instead of failing every pass before it.
- Sync: a remote restore is checked for a name clash in the item's folder, on the in-memory and the
  store-backed engine alike. Trashed items hold no name, so an item could take a trashed item's name,
  and restoring the trashed one left two items with that name in one folder.
- The native backup decides "removed elsewhere" from its own copy, never from the server's map alone.
  When the check asks again for a copy this device backed up, core reads that file: live, it stays
  backed up and its map row is written again (`mark`); in the Trash or gone (404), it becomes
  `RemovedElsewhere`; any other answer changes nothing and uploads nothing that pass. Before, a missing
  map row (another device's id, a changed id, `clear-association`) marked a live copy removed, and a
  colliding id from another phone could keep this phone's photo from ever being uploaded.
- Background chunk uploads carry `X-Beebeeb-Client`, `X-Beebeeb-Client-Version` and
  `X-Beebeeb-Client-OS`, as every foreground request does, so the server's minimum-version gate (task
  1944) no longer answers 426 to a replacement chunk from the background uploader.
- A name clash that arrives through sync names the device that wrote it: `report (conflict, Work
  laptop).pdf`. The device list is read at most once per pass, and only when a clash needs a name; an
  unknown device, an empty name or one the path rule refuses keeps `device`. A clash found in a
  snapshot (no writer known) keeps `device` too.
- Durable uploads remove safe orphan ciphertext, count invalid saved state as a terminal attempt, keep
  partial staging resumable, and can finish after the platform removes the plaintext export once all
  chunks and the staged hash are committed.
- First-session crash markers no longer block a different account. Account-replacing native installs
  now require a one-shot authorization issued only after the service coordinator purges the old
  account's queues, caches, manifest, store, secrets and platform-owned data.

## [0.2.8] - 2026-11-08

### Changed (review hardening before v0.2.8; desktop v2 and mobile adapt to these)

API changes, every one a compile error at the call site, none silent:

1. `passkey::ceremony::parse_registration_start` / `parse_assertion_start` take `&ExpectedRp` (the host's own RP id);
   any other server `rp.id` / `rpId` is `PasskeyError::RpMismatch` (`passkey_rp_mismatch`). `localhost` only in a
   debug build or with `ExpectedRp::development`. `origin_for_rp` is removed (`ExpectedRp::origin_for`).
2. `passkey::flow::add_passkey(http, authn, session, password, name, vault_key, rp)` and
   `remove_passkey(http, session, password, id)` take the password and run the OPAQUE step-up inside; no confirm
   token is passed in. `passkey::flow::sign_in` takes `&ExpectedRp`. New `PasskeyError::StepUp { code }`
   (`passkey_step_up_failed`).
3. `RequestOptions::local_prf_probe` asks for the creation's `user_verification` (was `discouraged`).
4. `auth_flow::HttpRequest.confirm_token` is crate-only; transports read `HttpRequest::confirm_token_header()`;
   bindings build the consuming request with `HttpRequest::session_post`.
5. `auth_flow::step_up::StepUpPurpose::from_parts(purpose, cli_code)`: a `cli_code` with another purpose, or
   `cli_device_approval` without a code, is `invalid_input` (UniFFI `StepUpFlow::new`, WASM `AuthStepUp`).
6. `account_flows::AccountFlow::change_password(current, new, binding, &SignupPolicy, Option<&BreachCheck>)` runs
   sign-up's gate (`signup_flow::password_gate`, new). `MIN_PASSWORD_CHARS` is removed. New error codes
   `password_breached`, `breach_check_missing`, `breach_check_blocked`. UniFFI `AccountFlowHandle::change_password`
   and WASM `AccountFlow.changePassword` take the onboarding answer (`status`, `body`) and an optional breach check.
7. `account_flows::HostStep` / `HostOutcome`: `body_json`, `confirm_token`, `session_token`, `totp_secret`,
   `otpauth_uri` are `Zeroizing<String>`, `backup_codes` is `Zeroizing<Vec<String>>` (JSON shape unchanged).
8. `ApiResponse` (account flows, passkey flows) no longer derives `Debug` over its body: it prints the status only.
   `AccountOutcome::EmailChanged` prints the email redacted.
9. `share_flow::link::rebuild_link` takes the stored `wrapped_file_key` as a required `&str` and returns `None`
   when it is empty or does not open under the rebuilt `K_c`. Bundles use the new `rebuild_bundle_link`. UniFFI
   `share_rebuild_link` (required `wrapped_file_key: String`) / `share_rebuild_bundle_link` and WASM
   `shareRebuildLink` (non-optional in the `.d.ts`) / `shareRebuildBundleLink` follow.
10. Folder shares refuse a folder or child id that is not already a canonical lower-case UUID (`invalid_input`).
11. UniFFI: keys cross as handles. Out: `SignupCreatedFfi.master_key`, `RecoveredFfi::SignedIn.master_key`,
    `DeviceRequestEventFfi::Approved.master_key` (`Arc<MasterKeyHandle>`), `share_open_member_file_key`,
    `share_open_link_file_key` (`Arc<FileKeyHandle>`). In: `ApprovalFlow.approve`, `MemberInviteFlow`,
    `CreateLinkFlow::new` / `bundle` (`BundleItemFfi.file_key`), the folder-share constructors,
    `share_rebuild_link`, `share_rebuild_folder_link` and the other share functions that took `master_key: Vec<u8>`.
12. UniFFI and WASM `passkey_parse_registration_start / `passkey_parse_assertion_start` take `expected_rp_id` and
    `allow_localhost`.
13. File person shares refuse an id that is not a canonical lower-case UUID (`invalid_input`) in `MemberInvite::start`,
    `approve_request`, `seal_file_key_for_member` and `open_member_file_key`; `rebuild_folder_link` returns `None` for one.
14. Passkeys always ask for `userVerification: "required"` at creation, at the PRF probe and at the assertion, whatever
    the server's options say.
15. (B05e, delta 2) Every member seal takes a REQUIRED `PeerKeyExpectation` (`Compared([u8;32])` / `NotCompared`), no
    `Option`: `approve_request`, `MemberInvite::start`, `FolderInviteInput.peer_key` (was `expected_peer_fingerprint`);
    UniFFI `PeerKeyExpectationFfi` on `MemberInviteFlow::new`, `FolderShareFlow::new`, `share_approve_file_invite_request`;
    WASM a required non-trailing `expectedPeerFingerprint` (32 bytes, or an empty array for not compared) on
    `ShareMemberInvite` and `ShareFolderInvite`. "Share anyway" seals to the bytes `peer_key_changed` carried with
    `Compared(fingerprint of those bytes)`, never to a re-fetched key.
16. The seal validates the recipient key like the safety number does: bit 255 set or a small-order key is
    `invalid_input` (was accepted or `crypto`). `seal_file_key_for_member` is now `pub(crate)`: `approve_request` is the
    only public member seal.
17. UniFFI `share_approve_file_invite_request` returns `SealedApprovalFfi { request, recipient_public_key }`; new WASM
    export `shareApproveFileInviteRequest(inviteId, fileId, recipientPublicKeyB64, masterKey, fileKey,
    expectedPeerFingerprint)` returns `{request, recipientPublicKey}`.

Also: the device-approval payload is serialized into one pre-sized wiped buffer; the sign-up terms / privacy URL host
is compared exactly and a URL containing `\` is refused; UniFFI account-flow passwords, codes and link tokens are held in `Zeroizing`.

### Added

- **Desktop v2 B05b: share flows ported** (#99). `share_flow`: person shares of a file, folder invites and folder links
  (the 2133 folder-key rules: random folder keys, custody, L7 child wraps), file links, bundles and file requests, in
  UniFFI and WASM; 13 named vectors in `test-vectors/vectors.json` (counted by name in the share-flow tests), covered by 19 tests,
  match web byte for byte.
- **Desktop v2 B10b: server #422's account routes** (#100). `account_flows`: the three-step delete (`delete_account(password,
  code?)` → `POST /auth/account/delete-request` with the second factor on a 2FA account; `delete_confirm` and
  `delete_cancel` with the mailed link's token), `regenerate_backup_codes(code)` (`POST /auth/2fa/backup-codes`; the
  authenticator stays) and a step-up inside `set_activity_logging(false, password)`. `auth_flow::device`: the deny
  route (`Approval::deny`, `PendingApproval::deny` → `POST /auth/cli-deny`). UniFFI and WASM exports for
  `signup_flow` and `recovery_flow`. **Changed signatures:** `delete_account`, `set_activity_logging` (see EXPORTS.md).
- **`auth_flow`: sign-in, step-up and sign in with another device as plain logic** (desktop v2, B10). Sans-IO state
  machines over the existing API: the OPAQUE password sign-in and second factor (6-digit or 8-digit backup code), the
  OPAQUE step-up that mints a single-use confirm token (purpose-bound for `cli_device_approval`; no plaintext-password
  path), the requesting side of the device socket and the approving side (lookup, step-up, claim, relay). Errors are
  codes; no server body is echoed. Exposed in UniFFI (`SignInFlow`, `StepUpFlow`, `DeviceRequestFlow`, `ApprovalFlow`)
  and WASM (`AuthSignIn`, `AuthStepUp`, `AuthDeviceRequest`, `AuthApproval`).
- `cli_auth::encrypt_for_requester`: the approving side of the device handshake (what web's `ecdhEncryptPayload` does),
  HKDF form only. Additive: nothing is renamed, retyped or removed.
- `account_flows`: password change, email change, TOTP set-up / confirm / disable, session revoke, display name,
  activity logging and account deletion as sans-IO flows (desktop v2, B14), in UniFFI and WASM. Every step-up inside
  them runs through `auth_flow::step_up` (generic purpose; the confirm token goes on exactly the next request).
- `passkey`: the passkey vault primitive in web's format (PRF eval input `beebeeb.io/vault-wrap-key/v1` zero-padded
  to 32, HKDF-SHA256 info `beebeeb.io/vault-wrap/v1` with an empty salt, AES-256-GCM `nonce || ct || tag`, no AAD),
  the native hmac-secret salt (the WebAuthn PRF hash applied), the ceremony wire for the server's passkey and
  escrow routes, and the flows (add, sign in + unlock, list, remove) over an injected HTTP and platform call.
  UniFFI and WASM export the primitive and the per-step wire helpers, not the async flows (UniFFI hands the vault
  key as a `MasterKeyHandle`, WASM as raw bytes, its convention); vectors generated from web's TS (`test-vectors/passkey_vault.json`) and core vectors
  web's TS opens (`test-vectors/passkey_vault_core.json`, `scripts/passkey-vectors/`). Additive.

## [0.2.7] - 2026-11-08

Windows: a create by name never touches a different file that the OS resolves the name to (8.3 alias), task 2404.
Additive: no public item is renamed, retyped or removed.

### Fixed

- **Windows: a create, truncate, replace or delete by name only ever touches the entry with that exact long name.**
  Windows also resolves a name through the 8.3 short names of a directory, so a name could reach a different existing
  file. Such a name is now a name conflict, decided from the existing entry's own long name as the file system reports
  it (case-insensitive, as NTFS compares), never from the shape of the name.
  - `path_safety::safe_child`, `safe_rel_join` (every existing segment) and `default_output_path` refuse it (their
    `String` error names the conflict).
  - `encrypt::decrypt_chunks_to_file`, `encrypt::decrypt_contiguous_to_file`, `file_encrypt::decrypt_chunks_to_file`
    and `file_encrypt::encrypt_file_to_chunks` refuse such an output before creating anything
    (`CoreError::InvalidInput` naming the conflict), and so do beebeeb-upload's downloads (`UploadError::InvalidInput`).
    Their temp file is created exclusively: `{output}.tmp`, or `{output}.{16 hex}.tmp` when that name is taken (a temp
    left by a crash, or a file of the user's own), so an existing entry is never opened, truncated or deleted. On
    Windows, an output that did not exist is published without replacing (a hard link, or on a volume without hard
    links an exclusive create and a rename over it): an entry created there meanwhile fails the write.
  - An 8.3-shaped name that the file's handle reports as its own long name is confirmed against the directory listing
    (some network redirectors and third-party drivers report the name as opened).
  - beebeeb-sync's remote delete never deletes the file such a name reaches.
  - Other hosts: no extra file-system calls, and no change but two: beebeeb-sync's remote delete drops a state row that
    is not a relative path of plain names (`..`, absolute) instead of deleting `vault/<path>`, and the item below.
- **`file_encrypt::decrypt_chunks_to_file` writes `{output_path}.tmp`, as its docs say** (it wrote
  `output_path.with_extension("tmp")`, which is the output itself for `notes.tmp`: a failed decrypt truncated and then
  deleted that file, and `a.pdf` and `a.doc` in one folder shared one temp file).

### Added

- `path_safety::short_name_alias(base, rel) -> io::Result<Option<ShortNameAlias>>` (native targets) and
  `path_safety::ShortNameAlias { requested, existing }` (`#[non_exhaustive]`): the typed answer for a caller that has a
  conflict path ("(2)", a conflict copy) and takes it instead of refusing.
- `path_safety::TempSibling` (native targets): `create(output) -> io::Result<(TempSibling, File)>`, then
  `publish(self) -> io::Result<()>`; dropped unpublished, it removes its temp. The write-then-publish step every core
  writer and beebeeb-upload use, for a client that writes a file by name itself.

### Known limits

- The case-insensitive comparison uses Rust's Unicode tables; NTFS uses the volume's `$UpCase` table, written at format
  time (it maps `ı` and `ſ` to themselves; older tables lack newer case pairs). Erring needs a long name equal to the
  requested short name but for such letters.

## [0.2.6] - 2026-11-08

Fixes to the folder-zip writer `zip::stream_folder_zip` (LD-0146, core #89, #90 and #91): an entry of 4 GiB or more is
written as ZIP64 instead of failing the archive; a cancelled or failed archive is no longer a valid-looking, shorter zip;
a duplicate path is stored as `name (2).ext` and never takes the path of a folder; and progress ends at exactly 100%.
The public API is the same: no signature or type is renamed, retyped or removed. No caller on main uses
`stream_folder_zip` yet (the cli writes its own archives), so no client has to move for this tag.

### Fixed

- **`zip::stream_folder_zip` (LD-0146); no signature or type changes.**
  - An entry of 4 GiB or more no longer fails the archive partway ("Large file option has not been set"): an entry whose
    declared `size_bytes` is 3 GiB or more is written as ZIP64. Smaller entries keep the layout they had.
  - A cancelled or failed archive is no longer a valid-looking, shorter zip. The dropped `ZipWriter` used to finish
    the current entry with a short CRC and write a central directory; the writer is now sealed on every exit but the
    finished archive (an `Err`, a cancel, a panic in a callback) and by the first failure of the sink itself (a write,
    a seek or a flush; an interrupted call is retried), so a sink that fails once in the central directory and then
    works again cannot take a second, complete central directory from the zip crate's retry in `Drop`. No central
    directory follows the failure and no reader opens the output as complete; the one exception is a sink that fails on
    the last seek after the footer is written. The caller still deletes the file on `Err`. The zip crate reports the refused footer on
    stderr (`ZipWriter::drop: failed to finalize archive: ...`, with no trailing newline); core cannot silence it.
  - Two entries with the same path no longer abort the archive: the later one is stored as `name (2).ext`,
    `name (3).ext`, ... (the cli's rule), compared case- and normalisation-insensitively and without empty components (`a//b`), as macOS and Windows
    extract.
    An entry's own name is never taken by a rename, and neither is a path that is another entry's folder (`report`,
    `report`, `report (2)/notes.txt` gives `report`, `report (3)`, `report (2)/notes.txt`); a file named like another
    entry's folder is renamed too.
  - `ZipProgress::bytes_done` counts plaintext, and each entry's declared `size_bytes` (plaintext for web uploads,
    encrypted for cli uploads) is replaced in `bytes_total` by the plaintext read once its last chunk is in, so the
    last event is exactly 100% (it counted ciphertext and ended above it for web uploads). No event reports more than
    100%, even for an understated or zero `size_bytes`, and the fraction done does not fall back when such an entry
    ends.
  - The sum of the entries' `size_bytes` (also in `estimate_zip_size`) saturates instead of overflowing.

## [0.2.5] - 2026-11-08

Additive on v0.2.4: a backup pass reads the removal notices with an overlap margin and remembers the notice ids it
acted on (LD-0121, spec `2026-11-06-backup-from-source-design.md` Amendment 12d, server #415 review finding 1; Guus
2026-11-08 03:16, "Go w recommended"). No v0.2.4 API is renamed, retyped or removed.

### Fixed

- **A backup pass could miss a removal notice because of transaction timing.** A notice's `created_at` is the start
  of the server transaction that writes it, not its commit. A pass that read the notices while that transaction was
  still open did not see it, then recorded a `last_pass_at_ms` later than the notice, and the strict
  `created_at_ms > last_pass_at_ms` of `backup_stop` / `backup_pass_gate` never counted it afterwards. In the worst
  case (row 10, the billing grace clock) the backup uploaded again the files the server had just deleted. The v0.2.3
  functions (unchanged in v0.2.4) keep that behaviour, now documented as superseded; clients move to the v2 functions below.

### Added

- **`beebeeb_core::backup`**: `NOTICE_OVERLAP_MS` (10 minutes); `notices_since(last_pass_at_ms)`, the inclusive
  `since` to send to `GET /api/v1/notifications` (`last_pass_at_ms - NOTICE_OVERLAP_MS`, never below 0);
  `ListedNotice { id, notice, created_at_ms }`; `backup_stop_v2(notices, last_pass_at_ms, acknowledged, listing)`
  returning `StopOutcome { stopped, acknowledged }`; and `backup_pass_gate_v2(notices, last_pass_at_ms, acknowledged,
  listing)` with `BackupPassGateV2::{Run { stopped, acknowledged }, CheckFailed}`. A notice counts when
  `created_at_ms > last_pass_at_ms - NOTICE_OVERLAP_MS` and its id is not acknowledged. `acknowledged` in the
  answer replaces the stored set: every id in the window, sorted, once each. It is stored in the same write as the
  stops and the new `last_pass_at_ms`, and kept when the person chooses "Back up again". A notice with no id, or an
  empty one, is never acknowledged.
- **Bindings**: uniffi `backup_notice_overlap_ms`, `backup_notices_since`, `backup_stop_v2` (`BackupNoticeRowV2`,
  `BackupStopOutcome`) and `backup_pass_gate_v2` (`BackupPassGateV2`), 4 in all; wasm `backupNoticeOverlapMs`,
  `backupNoticesSince`, `backupStopV2` and `backupPassGateV2`, 4 in all.
- **Vectors**: `backup_plan.json` goes from 128 to 154 cases (17 `stop_ack`, 4 `gate_ack`, 4 `notices_since`,
  1 `notice_overlap`).

## [0.2.4] - 2026-11-08

Same API as v0.2.3, with `zip` moved from 8.6.0 to 9.4.1 (LD-0144). Nothing else changes in core: no item is renamed, retyped or
removed, and `src/` is untouched.

### Security

- `beebeeb-core` uses `zip` 9.4.1 (was 8.6.0) for `beebeeb_core::zip`. This clears RUSTSEC-2026-0429, -0367, -0368 and
  -0369, which are about `ZipArchive::extract` and `ZipStreamReader::extract`. Core writes archives (`ZipWriter`) and its
  tests read them back with `ZipArchive::new`; `git grep` finds no `.extract(` and no `ZipStreamReader` in this workspace,
  so none of the four was reachable here. A client that calls `zip` itself is not covered by that statement.
- A five-entry archive (incompressible, compressible, several chunks, empty, nested paths) written by `zip` 8.6.0 and by
  9.4.1 was byte-identical (342,915 bytes) in a one-off comparison on 2026-11-08; no test pins the bytes, so a later
  `zip` 9.x is not covered by that statement. No API of core changes, and `mixed_payloads_roundtrip` is new: the other
  zip tests use payloads of a few bytes.
- `zip` 9 adds `nix` 0.31 to core's tree (macOS and BSD targets only) and moves `typed-path` from 0.12 to 0.13. It also
  depends on `libc`, `windows-sys` 0.61 and `getrandom` 0.4, which core's lockfile already had. Every client's lockfile
  re-resolves when it takes this core.

## [0.2.3] - 2026-11-07

Additive on v0.2.2: the first pass's baseline and the pass gate when the notices could not be read (LD-0121, spec
`2026-11-06-backup-from-source-design.md` Amendment 12c, Guus 2026-11-07 20:45). No v0.2.2 API is renamed,
retyped or removed.

### Added

- **`beebeeb_core::backup`**: `first_pass_baseline(setup_at_ms, legacy_last_backup_ms)`, the `last_pass_at_ms`
  of a device with none under the new engine: the moment backups were set up on this device, or an upgraded
  device's last successful backup under the old mirror engine; with both known the earlier (a later baseline
  hides more notices, so the earlier never lets an emptied account fill up again); with neither, 0 (any
  removal notice stops the backup). `backup_pass_gate(notices, last_pass_at_ms, listing)` with
  `BackupPassGate::{Run { stopped }, CheckFailed}`: when the notices could not be read (`None`), the pass
  uploads nothing, turns nothing off, keeps `last_pass_at_ms` and retries at the next scheduled pass, showing
  `MSG_STOP_CHECK_FAILED` ("Couldn't check — will retry.").
- **Bindings**: uniffi `backup_first_pass_baseline`, `backup_pass_gate` (`BackupPassGate` enum),
  `backup_check_failed_words` (3); wasm `backupFirstPassBaseline`, `backupPassGate`, `backupCheckFailedWords` (3).
- **Vectors**: `backup_plan.json` 117 → 128 cases (+5 baseline, 5 gate, 1 check-failed words).

## [0.2.2] - 2026-11-07

Additive on v0.2.1: the rebuild's clock rule (LD-0123), why a backup stops (LD-0121, spec
`2026-11-06-backup-from-source-design.md` Amendments 12, 12a and 12b), and the CLI-login ECDH moved off
RUSTSEC-2026-0387 (task 2378). No v0.2.1 API is renamed, retyped or removed.

### Added

- **`beebeeb_core::backup`, rebuild (LD-0123)**: `RebuildClock { offset_ms, margin_ms }` with
  `RebuildClock::UNKNOWN` and `copy_is_newer`; `records_from_remote_with_clock(remote, entries, clock)`:
  a copy counts only when `uploaded_at_ms > modified_ms + offset_ms + margin_ms`, with no offset known
  the one-sided 10-minute floor (`REBUILD_FLOOR_MS`); `rebuild_clock_from_date(date_header, sent_at_ms,
  received_at_ms)` measures the offset from a listing response's `Date` header (margin
  `REBUILD_MARGIN_BASE_MS` 2 s + the round trip; any failure gives the unknown clock).
- **`beebeeb_types::backup` (LD-0121)**: `BackupStopReason` (`backup_deleted`, `erase_request`,
  `account_lapsed`, `inactive_cleanup`, `account_reset`, `unknown_removal`, `unknown`), `NOTICE_FILES_REMOVED`,
  `NOTICE_BACKUP_DELETED`, and `BackupNotice` (the `notifications` row's `type` and `data`, ids only).
- **`beebeeb_core::backup`, stop (LD-0121)**: `backup_stop(notices, last_pass_at_ms, listing)` (Amendment
  12's steps 1-4: a newer `files_removed` notice turns every backup off, folders present or not; else per
  backup a `backup_deleted` notice naming this device's folder (and, for a category, its folder); else a
  folder gone with no notice, `unknown`; else nothing),
  `parse_backup_notice`, `ReceivedNotice`, `StopListing`, `StopFolder`, `StoppedBackup`, and the words:
  `backup_stop_words(reason, device, folder)`, `MSG_STOP_ERASE_REQUEST`, `MSG_STOP_ACCOUNT_LAPSED`,
  `MSG_STOP_INACTIVE_CLEANUP`, `MSG_STOP_ACCOUNT_RESET`, `MSG_STOP_UNKNOWN_REMOVAL`, `MSG_BACK_UP_AGAIN`
  ("Back up again"): Amendment 12's six lines as drafted are final (Guus 2026-11-07 19:04, G6).
- **The seventh line (LD-0121, spec Amendment 12b)**: a `files_removed` notice whose reason this build does
  not recognise (a future reason, or none) stops every backup as `BackupStopReason::UnknownRemoval`
  (`"unknown_removal"`) with `MSG_STOP_UNKNOWN_REMOVAL`, "Your files were removed, so backups are off.",
  never the `unknown` row's "was deleted" words; `parse_backup_notice`, `BackupNotice::reason` and the uniffi
  and wasm `backup_notice_reason` / `backupNoticeReason` give `unknown_removal` for it.
- **Bindings**: uniffi `backup_stop`, `backup_notice_reason`, `backup_stop_words`, `backup_again_action`
  (4); wasm `backupStop`, `backupNoticeReason`, `backupStopWords`, `backupAgainAction` (4).
- **Vectors**: `backup_plan.json` 71 → 117 cases (+6 rebuild clock, 22 stop, 10 notice, 7 words, 1
  action); every rebuild case now carries its clock.

### Changed

- `records_from_remote(remote, entries)` (signature unchanged) now applies `RebuildClock::UNKNOWN`: with no
  offset known a copy must be more than 10 minutes newer than the entry's mtime. Desktop main already calls
  it (its rebuild after a reinstall or the G4 adoption, pinned at v0.2.1): after a pin bump, and until desktop
  passes a measured clock to `records_from_remote_with_clock`, a rebuild uploads again every copy made within
  10 minutes of its file's last change (the safe direction, but a re-upload of most auto-backed-up files).

### Security

- **`p256` 0.13 → 0.14** (task 2378, RUSTSEC-2026-0387): the CLI-login ECDH (`cli_auth`) now runs on
  `elliptic-curve` 0.14.3 / `crypto-bigint` 0.7.10, which removes the secret-dependent branches the
  advisory lists. Wire format unchanged: the SEC1 encodings, the ECDH X-coordinate and the HKDF key are
  byte-identical (`tests/cli_auth_vectors.rs` passes with its constants untouched, and now also pins both
  public keys, checked against the independent pure-Python generator `test-vectors/tools/make_cli_auth_vectors.py`).
  `CliEphemeralKey::generate()` keeps 0.13's non-zero scalar (`NonZeroScalar::generate()`, rejection
  sampling). `crypto-bigint` 0.5.5 stays in `Cargo.lock` through `opaque-ke` 4.0.1 → `voprf` 0.5.0 →
  `elliptic-curve` 0.13.8 (no published `opaque-ke`, 4.1.0-pre.2 included, moves off it); core's OPAQUE
  suites are Ristretto255 and compile none of its arithmetic, but `cargo audit` still lists the advisory
  until `opaque-ke` moves.
- `beebeeb-wasm` adds `getrandom` 0.4 with `wasm_js`: p256 0.14 draws its randomness through it.

## [0.2.1] - 2026-11-06

Additive: backup rules (`beebeeb_core::backup`), the vocabulary (`beebeeb_types::backup`) and the
filesystem pass (`beebeeb-backup`). No v0.2.0 API changes. LD-0113, spec
`2026-11-06-backup-from-source-design.md` §4.

### Added

- **`beebeeb_types::backup`**: `SystemRole` (wire `"backups_root"`), `PROTECTED_FOLDER_ERROR`
  (`"protected_folder"`), `BACKUPS_ROOT_UNCLAIMABLE_ERROR` (`"backups_root_unclaimable"`),
  `ORIGIN_HEADER` (`"X-Beebeeb-Origin"`) and `ORIGIN_BACKUP` (`"backup"`), the header every request of
  a backup pass carries (spec Amendment 8; the server ignores it until phase 2), `Category` (keys and
  display names) and `Platform`.
- **`beebeeb_core::backup`** (pure: no I/O, no clock, no network):
  - layout: `ROOT_NAME` `"Backups"`, `MANIFEST_NAME` `".device.json"`, `backup_rel_path`;
  - protection (spec Amendments 7 and 8; a backup is written by its device's own backup and by
    nothing else): `Mutation` (`trash`, `delete`, `rename`, `move`, `create`, `write`; a move checks
    the row with `Move` and the destination folder with `Create`), `BackupPosition` (`Root`,
    `DeviceFolder`, `Manifest`, `CategoryFolder`, `Inside`, `Outside`) with
    `BackupPosition::at_depth(depth, name)` and `is_hidden_backup_item` (a device folder's manifest,
    never listed), and three rules with one set of words (`MSG_DELETE`, `MSG_MOVE`, `MSG_RENAME`,
    `MSG_MANAGED_IN_APP`, `MSG_READ_ONLY`, and `MSG_BADGE` "Read-only", the badge every client shows
    on the Backups root; Guus, "keep it Backups and just add a read-only badge"): `check_app_mutation` (web, desktop in the app,
    iOS, the CLI: the root and a device's manifest refuse everything; under the root a backup can be
    trashed or deleted and nothing else changes), `check_drive_mutation`
    (Explorer, Finder, the iOS Files app: nothing at or under the root changes; the root's words,
    then `own_backup_refusal` for the device's own active backups, then the rest) and
    `check_root_mutation` (the server's phase-1 rule: the root is never trashed, deleted, renamed or
    moved). The backup pass never goes through these rules;
  - skip rules: `skip_reason`, `SkipReason` (OS junk, library bundles, links, not-local entries
    and `.icloud` stubs, plus the client-set `Locked` and `TooLarge`, and the walk's `TooDeep`,
    `Unreadable` and `Excluded`);
  - device folders: `device_folder_name`, `device_id_from_machine_id` (label
    `beebeeb/backup-device-id/v1`), `find_device_folder` (by manifest id, legacy desktop adoption,
    create; an unreadable manifest is not mine and not adoptable). A device id is a string identity:
    a UUID or an iOS legacy id carried forward verbatim;
  - the manifest: `DeviceManifest`, `parse_manifest`, `serialize_manifest` (a real iOS manifest
    round-trips; unknown fields are kept, a folder entry's own included; only a document that is
    not a JSON object is unreadable: a bad field takes its default and a bad `folders` entry is
    dropped alone; a known field always wins over kept text of its name);
  - the root: `resolve_root` (use the flagged root, claim the oldest live `Backups`, or create) and
    `plan_merge` (legacy duplicate roots, depth unbounded, keep-both on a clash);
  - the pass planner: `plan_pass(entries, records, live_remote, live_remote_complete, unseen, held,
    budget)` (new, changed, unchanged, gone, unique moves, the budget, removed elsewhere only from a
    complete listing, a record missing from an incomplete listing is unknown and its work waits (a
    move whose signature an unknown record shares waits too), a changed file whose remote copy is
    gone uploads as new, a record whose copy is live again is held again, a record under an unseen
    key (raw, or by its folded key, NFC and case, when no entry has its exact key) is untouched,
    held keys skipped and not charged, the first upload always fits (`max_uploads` 0 counts as 1);
    each upload carries the paired `record_key` and, for a change, the `remote_id` it versions;
    each record to mark removed elsewhere is a `RecordRef` (key and remote id) for a
    compare-and-set), `folder_presence`,
    `records_from_remote` (exact key first, then the normalised key when unique), `normalize_key`,
    and the key helpers `file_name`, `parents` and `fold_name`;
  - custom folders: `custom_category_name` (safe like a device folder, never equal to a fixed
    category or another custom folder: ` (2)`, ` (3)`; at most 200 bytes with the suffix and a
    reserved stem's `_`, the base is cut, never the suffix) and `category_folder_name`.
- **`beebeeb-backup`** (new crate, for desktop and the CLI): `walk_source(root, exclude)` (never
  opens a file, never follows a link, never descends into what is not local (the backed-up folder
  itself included: a not-local root is one skip, never listed) or into an excluded
  path such as the client's own sync root; attributes from the directory listing only; a folder is
  listed whole or reported unreadable; depth cap 64; a root whose path holds `..` is
  `InvalidInput`), `fingerprint`, `attrs_of`, and
  `run_pass(host, root, exclude, category, budget)` over the `BackupHost` trait the client
  implements (it re-reads an entry whose listing differs from its record, checks what can fail
  before it changes anything, and on Windows and macOS never creates a folder that differs from
  an existing one only in case or normalisation). `BackupHost::mark_removed_elsewhere` is
  compare-and-set on the key and remote id the pass read: a record a finishing upload rewrote
  meanwhile is left alone. `BackupHost::put_record` (after a move) re-keys the record the pass read,
  keeping the fields stored now, or stores the moved record when no record names that remote file
  any more; it answers whether it stored, and a move it left alone counts as deferred. Every request a host makes for a pass carries
  `ORIGIN_HEADER: ORIGIN_BACKUP`.
- **Bindings**: uniffi `backup_*` (16 functions, among them `backup_check_root_mutation`,
  `backup_check_app_mutation`, `backup_check_drive_mutation`, `backup_position_at_depth`,
  `backup_is_hidden_item`, `backup_root_badge`, `backup_root_name` and `backup_origin_header`;
  every unknown string is `InvalidInput`) and wasm `backupCheckRootMutation`,
  `backupCheckAppMutation`, `backupCheckDriveMutation`, `backupPositionAtDepth`,
  `backupIsHiddenItem`, `backupRootBadge`, `backupProtectionMany`, `backupParseManifest` (8).
- **Vectors**: `test-vectors/consolidation/backup_{protect,device,root,plan}.json` (163, 57, 21 and
  71 cases, counted with `python3 -I -c "import json,sys; [print(p, len(json.load(open(p))['cases'])) for p in
  sys.argv[1:]]" test-vectors/consolidation/backup_*.json`; `check-backup-vectors-generated.sh` guards them in
  CI), run by `cross_client_vectors`, with independent Python generators in
  `test-vectors/tools/make_backup_*_vectors.py`.

## [0.2.0] - 2026-11-06

### Breaking and behaviour changes

- **`owned_keys::resolve_owned_key` signature changed** to six arguments: takes `name_encrypted`
  and, for a plaintext-named file, `first_chunk`. The old five-argument form and `foreign_added`
  are removed; the id class now decides. `ResolvedOwnedKey` gains `name` and `write_target`.
  Callers must add the two new arguments.
- **`kdf::wrap_owner_file_key` / `unwrap_owner_file_key` now refuse a non-foreign id.** L8 is
  adoption-only. Any call that passes an owner id must switch to a foreign id.
- **`ChunkDecryptor::{from_reader, for_push, for_push_with_file_key}` and several decrypt helpers
  now require `ExpectedChunkFormat` and/or the file id.** Affected: `encrypt::decrypt_chunks_to_file`,
  `encrypt::decrypt_contiguous_to_file`, `file_encrypt::decrypt_chunks_to_file`,
  `zip::ZipEntry` (new `chunk_format` field), `beebeeb_upload::{decrypt_downloaded_bytes,
  download_and_decrypt_file, DownloadClient::download_and_decrypt}`, and the UniFFI/WASM
  equivalents. `chunk_stream::open_chunk` now also takes the version id. Callers must read
  `ExpectedChunkFormat` from the file's authenticated metadata (`decrypt_name_metadata`) and
  pass it on every decrypt call.
- **`encrypt::decrypt_file_metadata[_with_key]`** (new, for files): a plaintext `name_encrypted`
  is now refused. Use `decrypt_name_metadata` for folders; use `decrypt_file_metadata` for files.
- **`DownloadPlanner` verdict ordering changed**: a file keeps the strongest verdict received
  (`Corrupt` > `Terminal` > `Restart` > `ApiForFile`); once set, a weaker answer can no longer
  override it. Stale, repeated, or out-of-order window answers no longer downgrade a verdict.
- **Discovery authorization answers (401/403) no longer count toward the routing-failure budget**
  and no longer disable direct discovery for ten minutes on repeated refusals. Reauthentication
  leaves cached discovery and real transport failures unchanged.

### Added

- Range reads for streaming hydration (LD-0105, core PR #71): `chunk_stream::RangeOpener`
  opens one authenticated frame at any index under the file's one geometry and version id;
  `direct_transfer::range::RangePlanner` grants windows at any start (chunk 0 first, then
  demands, then read-ahead), aging out idle grants without spending renewals; `range_session`
  in `beebeeb-transfer` hands each authenticated 4 KiB piece to the system; `RangeLessor`
  bounds the shared memory budget: at most four sessions hold a lease at once; together their
  ciphertext in flight is at most max(256 MiB, k × (chunk_size + 28)) for k active sessions,
  plus one plaintext chunk per session (256 MiB at 32 MiB chunks, up to 1 GiB at 128 MiB chunks). New test vectors:
  `test-vectors/direct_range.json`, generated and drift-guarded in CI.
- `beebeeb-transfer`, the L2 driver crate for direct S3 downloads (task 2173, plan K2):
  `download()` drives core's `DownloadPlanner` over any `DirectIo` transport (API calls,
  bounded storage GETs, the pinned per-chunk route, injected sleep and clocks), decrypts
  chunks in order through `ChunkDecryptor`, writes plaintext only after a chunk authenticates,
  and reports `Done(stats)` or `UseApi(reason)`. Body checks go through core's `StorageBody`
  (`from_head` / `push` / `finish`); a signed URL never reaches an event, error or `Debug`
  string; `DirectStore` shares discovery and breaker health per `(api_base, account_id)`.
  `test_support::ScriptedIo` and a conformance suite (`test-support` feature) check a
  transport's redirect, cookie, credential, idle/total timeout and bounded-body behaviour
  in-process. No tokio or reqwest in normal dependencies.
- Item id classes (task 2275 L12-L14): `item_id::new_foreign_item_id` / `is_foreign_item_id` /
  `item_class` and the core-minted `item_id::NewItemId` (`owner()` v4, `foreign()` v8). Foreign ids
  are RFC 9562 UUID v8 with the RFC 4122 variant in canonical lowercase hyphenated text; any other
  text form is `InvalidInput`. `kdf::wrap_owner_file_key` / `unwrap_owner_file_key` now refuse a
  non-foreign id (L8 is adoption-only), and every export inherits that. `owned_keys::resolve_owned_key`
  takes the id class from the id, authenticates the served name, ignores owner wraps for owner rows
  and returns a `KeyOrigin`, the resolved name and a `WriteTarget` (id + key + pin) for writable rows;
  `DerivedUpperRepair` rows stay read-only with no target. New sealers: `encrypt_name_for_new_item` /
  `encrypt_name_for_target`, `encrypt_note_for_new_item` / `encrypt_note_for_target`,
  `encrypt_thumbnail_for_new_item` / `encrypt_thumbnail_for_target`, and
  `ChunkEncryptor::for_push_for_new_item` / `for_push_for_target`; the old write entry points remain
  and are documented as deprecated for writes. `owned_keys::resolve_request_row` resolves a 2236
  request row (content under `C`, name under a derived key or `C`, read-only) and
  `owned_keys::child_wrap_matches` does the L14 constant-time child-wrap check. WASM exports
  `newForeignItemId`, `newOwnerItemId`, `isForeignItemId`, `resolveOwnedKey`, the six `*ForNewItem` /
  `*ForTarget` sealers, `resolveRequestRow`, `childWrapMatches`; UniFFI exports
  `MasterKeyHandle.resolve_owned_key` / `resolve_request_row`, `FileKeyHandle.child_wrap_matches`,
  `new_foreign_item_id`, `new_owner_item_id`, `is_foreign_item_id`. Vectors version 14 adds
  `item_ids` and re-publishes the L8 owner-file-key vector under a foreign id (vendored copies must
  be refreshed: web `test/core-vectors-kat.test.ts`, mobile `CoreVectorsKATTests.swift` and
  `CoreVectorsKATTest.kt`).
- `onboarding` module (task 1744): password-policy evaluator driven by the server's numbers
  (floored at the shipped 12), k-anonymity breached-password helper (hashing and matching
  only; no I/O, no third-party endpoint, fail-open or fail-closed as the server declares), and
  the signup ceremony state machine over the existing recovery-phrase and OPAQUE primitives.
  Exposed through native Rust, WASM (`WasmBreachCheck`, `WasmSignupCeremony`,
  `evaluate_password`) and UniFFI (`BreachCheckHandle`, `SignupCeremonyHandle`,
  `evaluate_password`). New dependency: `sha1` (corpus addressing only). The ceremony takes a
  `BreachCheck` bound to the password (never a bare verdict), treats an empty or oversized
  breach-endpoint body as an outage, exposes `wipe()` (`abandon()` in the bindings) and
  `email_changed()`, and floors the password minimum at the shipped 12.
- `direct_transfer` module (task 2173): the client-side rules of the direct S3 transfer contract
  v1 as pure Rust (no I/O, no clock): wire types, the storage-link authority check
  (`check_storage_url`, `redact`, `scrub`), the API-answer classifier, the download window
  planner and the discovery cache. Exposed through native Rust, WASM (`WasmDownloadPlanner`,
  `WasmDirectDiscoveryCache`, `checkStorageUrl`, `classifyDirectAnswer`, `parseDirectDiscovery`,
  `redactUrl`, `scrubText`, `directTransferConstants`) and UniFFI (`DirectDownloadPlannerHandle`,
  `DirectDiscoveryCacheHandle`, `direct_check_storage_url`, `classify_direct_answer`,
  `parse_direct_discovery`, `direct_redact_url`, `direct_scrub_text`, `direct_transfer_constants`).
  Stable `code()`/`kind()` names on `Refusal`, `Call`, `Outcome`, `Violation`, `PlanError`,
  `Verdict`, `Poll`. `test-vectors/direct_transfer.json` is run by core, the WASM seams and the
  UniFFI exports through one interpreter (`direct_transfer::vectors`, `test-support`).
  `Call::PinnedChunk` classifies the pinned per-chunk route (any 409 except a held file is a gone
  pin; `Outcome::Retry` for what may pass) and `PinnedRetry::decide` is the shared retry policy
  (WASM `pinnedRetryDecision`, UniFFI `direct_pinned_retry_decision`).
- Direct upload rules (task 2173, `direct_transfer::upload`): what a client may believe of the
  server's `object-upload-v1` answers and how hard it tries one chunk before the file goes back to
  the API. `UploadGrant::from_answer`, `UploadCommitted::from_answer`, `put_stored`,
  `UploadChunkState` (`UploadChunkPolicy`: at most 4 grants per chunk; the 8th failure ends the
  tries, 7 are ridden out; 150 s of waiting in all; the client's own backoff is 1 s doubling with
  equal jitter, `UploadChunkState::with_seed` takes one random seed per chunk), `UploadFailure`,
  `UploadNext`; `Call::UploadGrant` and `Call::UploadCommit` in `classify`, with two new outcomes:
  `Outcome::Regrant` (a commit `409 chunk_not_stored`: ask for a new link) and `Outcome::Held` (a
  commit `409 commit_in_progress`: the server's commit lock, which after a failed copy lives
  `COMMIT_LOCK_TTL` = 420 s). A hold is not a failure: it is waited out on an allowance of its own
  (`hold_budget` = TTL + 30 s, polls of 5 s doubling to 15 s with equal jitter, or the stated
  wait) that leaves the failure cap and the retry budget alone. A 1xx/3xx on an upload call is
  `ApiForThisFile` (a wrong path: the session cannot go direct); only "no answer" may pass. A hold
  never polls faster than once a second (a stated 0, or a 0/negative/NaN millisecond count from a
  binding, is raised to 1 s) and is capped at 450 polls; `UploadChunkState::new` (seed 0) exists in
  test builds only. Both new outcomes are exported through
  WASM (`DirectOutcomeJs`) and UniFFI (`DirectOutcomeDto`; `Held { millis: Option }`); the Swift,
  Kotlin and header bindings are regenerated, and the docs of `Retry` and `ApiForThisFile` now say
  what they mean for an upload (do not hand an upload outcome to `direct_pinned_retry_decision`).
  Test vectors: 58 more `classify` rows in `direct_transfer.json` (63 -> 121, run by core, the WASM
  seams and the UniFFI exports) and the new `direct_upload.json` (24 grant answers, 8 commit
  answers, 5 init `transport` rows, 27 policy scenarios, the server constants it copies with their
  source lines), which is read by `upload.rs`'s tests ONLY. Every upload row names its source (a test enforces it); the vector files are generated by
  `test-vectors/tools/` (with `jitter_port.py`, the independent port of the jitter rule); 33 of the
  90 grant/commit/classify upload rows are the server's own status and body on that call at server main 30c8ed62; the
  others say what they are: 14 what a proxy or the framework sends (a bare 404, an HTML page, a
  redirect), 11 client-side cases (a server answer that exists but not on that call, or the agreed server change after #338: 503 `storage_unavailable` + `Retry-After` for the R3.4 transients, `commit_in_progress` + `Retry-After` = the lock's remaining TTL), 32 synthetic. Core's copies of the 4-grant cap and the lock TTL are pinned to
  that file; the server does not read it, so a server change turns no test red until the server
  adds its own assert.
  Not yet exported through WASM or UniFFI as functions: the CLI uses the Rust module directly;
  desktop, iOS and web adopt it in their own tasks.
- Direct transfer, the download side for web, desktop and iOS (task 2173, clients plan A1, A2 and the
  download half of A3; no upload behaviour changes):
  - `direct_transfer::timeouts`: the time bounds every client applies (`STORAGE_CONNECT_TIMEOUT` 15 s,
    `STORAGE_GET_IDLE` 30 s, `DISCOVERY_TIMEOUT` 15 s, `API_CALL_TIMEOUT` 60 s,
    `BACKGROUND_PUT_RESOURCE_TIMEOUT` 240 s) and `storage_put_total` / `storage_get_total`
    (`60 s + ceil(len / 131072) s` over the ciphertext length). A test keeps the PUT total under the
    server's late-write fence `max(300, ceil(len * 8 / min_uplink) + 60)` for every chunk length up to
    the largest chunk; the server numbers are recorded with their source lines in
    `test-vectors/direct_upload.json` `constants`.
  - `direct_transfer::health`: `DirectHealth` and `Direction`. After a transfer gave up direct, no new
    one of that direction starts for one trust period (ten minutes); `may_start_file` also keeps a file
    that gave up off direct for the rest of its life; `last_gave_up_ms` / `restore` persist the two
    timestamps; a recorded time in the future counts as expired.
  - `direct_transfer::resume`: `resume_transport(recorded, discovery, forced_api)`. A recorded direct
    upload session is given up only on a definite no (the user forced the API, discovery lists no
    upload, a JSON 404), never because discovery could not be read this time; a 401/403 keeps the
    record and asks for a new login.
  - `DownloadPlanner`: a storage breaker (`storage_given_up()`): when a chunk uses up its renewals and
    no chunk of the transfer has come whole from storage, the rest of the file goes through the pinned
    API route (the existing `api_only` mode) and the caller records `gave_up(Download)`; the report is
    cleared if a chunk already in flight then arrives from storage. A fetch through
    the pinned route is not a storage success. And a byte ceiling on held chunks
    (`PlannerConfig::max_in_flight_bytes`, `set_max_in_flight_bytes`): the reorder window becomes
    `clamp(floor(bytes / (chunk_size + 28)), 1, 4)`; `None` keeps today's four.
  - Exports. WASM: `WasmDirectHealth`, `resumeTransport`, `storagePutTotalMs`, `storageGetTotalMs`,
    `WasmDownloadPlanner.setMaxInFlightBytes` / `storageGivenUp`, and five `*_ms` time bounds in
    `directTransferConstants()`. UniFFI: `DirectHealthHandle`, `direct_resume_transport`,
    `direct_storage_put_total_ms`, `direct_storage_get_total_ms`,
    `direct_background_put_resource_timeout_ms`, `DirectDownloadPlannerHandle.set_max_in_flight_bytes` /
    `storage_given_up`, and the same five bounds in `DirectConstantsDto` (the Swift and Kotlin bindings
    are regenerated).
  - Vectors: `direct_transfer.json` gains `health` (8 scenarios, 37 steps) and `resume_transport` (20
    rows) sections and 16 planner scenarios (the breaker, the byte cap, a client clock ten minutes off);
    `direct_upload.json` gains the time-bound constants and two policy rows showing a refused PUT (403)
    and a PUT with no answer (status 0) are decided alike. Each surface (core, WASM, UniFFI) runs them
    all through the one interpreter.
- CI `Claims guard` job: runs the shared claims-guard engine plus
  `scripts/claims-guard/canon-sweep.sh`, the canon CLAIM_SWEEP over the whole tree
  (including any `design/` folder), so a false audit or compliance claim fails the build.

### Changed

- **Breaking:** `owned_keys::resolve_owned_key(master, item_id, owner_wrap, folder_wrap, name_encrypted,
  first_chunk)` replaces the five-argument form; `foreign_added` is gone (the id class decides) and
  `ResolvedOwnedKey` gains `name` and `write_target`. Callers must pass the served `name_encrypted`
  and, for a plaintext-named file, its chunk 0.

- `kdf::owner_file_key_for_name` with `kdf::OwnerKeyConvention` (`String`, `Binary`,
  `UpperRepair`): resolves an owner's per-file key from the `(file_id, name_encrypted)`
  pair and reports which id convention it came from. The repair convention reads files the
  iOS File Provider sealed under an uppercase id (SF-0002) and is READ-ONLY — a client that
  gets `UpperRepair` must not rename or write a new version, only save edits as a new file.
  `kdf::owner_file_key_for_content` does the same per content version from that version's
  first chunk frame (v1 legacy `nonce || ciphertext || tag`, or core's v2 frame 0), because
  a Files-app edit could seal a later version under the lowercase id while the name and the
  first version stayed under the uppercase one. A file is read-only if EITHER its name or ANY
  version reports `UpperRepair`. Both resolvers accept only the canonical lowercase
  hyphenated UUID form. The shared master-key readers (`decrypt_name_metadata`,
  `decrypt_name_with_mime`, and therefore `decrypt_file_metadata` / `decrypt_name` /
  `decrypt_names`) deliberately do NOT gain the uppercase candidate: they stay
  two-convention (string, then binary), so a client that only bumps core cannot mistake an
  uppercase-sealed file for a writable one. WASM `ownerFileKeyForName` /
  `ownerFileKeyForContent`, UniFFI `MasterKeyHandle.owner_file_key_for_name` /
  `owner_file_key_for_content` returning `OwnerFileKey`. Nothing writes under the uppercase
  convention; no row is re-sealed or migrated. Vectors `upper_repair_v1` and
  `upper_repair_split_v1` (vectors version 13).
- Link labels and guest actor names (task 2275, L16): `kdf::wrap_link_label` /
  `unwrap_link_label` seal a link's display label to the master key under
  `HKDF-SHA256(master, "beebeeb-link-label-v1" || share_id)` with the same string as AAD; the label
  is NFC and 1..40 Unicode scalar values after NFC. `kdf::seal_folder_actor_name` /
  `open_folder_actor_name` seal a guest's name under
  `HKDF-SHA256(folder key, "beebeeb-folder-actor-name-v1" || root_id)` with the same string as AAD.
  Both sides of the actor name apply ONE rule, `kdf::sanitize_actor_name`, and the writer seals its
  result, so core never seals a name its own opener refuses: (1) NFC; (2) strip every `Cc`
  character and U+00AD, U+061C, U+180E, U+200B, U+200E, U+200F, U+2028-U+202E, U+2060-U+2064,
  U+2066-U+206F, U+FEFF, U+FFF9-U+FFFB, while keeping U+200C ZWNJ, U+200D ZWJ, the variation
  selectors and the tag characters U+E0020-U+E007F (Persian and Indic spelling, emoji ZWJ
  sequences and subdivision flags need them); (3) NFC again; (4) refuse a leading combining mark;
  (5) 1..64 scalars, counted after steps 1-4; (6) refuse a visibly blank name, one with no
  character that is neither whitespace nor an invisible filler (Hangul fillers, U+2800, U+034F,
  the Mongolian and other variation selectors, Khmer inherent vowels, U+1D173-U+1D17A, ZWNJ, ZWJ,
  the tags, and every other Default_Ignorable_Code_Point that is not stripped). The writer refuses
  with `InvalidInput`; the openers normalize instead of refusing non-NFC plaintext, and refuse
  anything else they cannot display with `Decryption`; a non-16-byte id is `InvalidInput`. The
  actor-name envelope is a JSON text value with exactly the keys `cipher_suite`, `nonce` and
  `ciphertext` (all required, none `null`, no other or repeated key); key order and JSON
  whitespace are free, so a hop that re-encodes the JSON keeps it openable.
  `kdf::open_legacy_child_key` is the one legacy unbound child opener (60-byte frame, no AAD)
  and refuses a 32-byte plaintext that is valid UTF-8; a genuine random legacy child key that
  happens to be UTF-8 (about 2^-30) is refused and reads as a wrong key (accepted L9 residual,
  recorded on the function). WASM `wrapLinkLabel` / `unwrapLinkLabel` / `sealFolderActorName` /
  `openFolderActorName` / `openLegacyChildKey`; UniFFI `MasterKeyHandle.wrap_link_label` /
  `unwrap_link_label` and `FileKeyHandle.seal_folder_actor_name` / `open_folder_actor_name` /
  `open_legacy_child_key`. Test vectors are version 16 (`link_label_v1`, `folder_actor_name_v1`,
  `legacy_child_refusal_v1`); version 14 is main's `item_ids` set alone, and 15 is not used (it
  named an earlier draft of these vectors on the unmerged branch). Vendored copies must be
  refreshed to 16: web `test/core-vectors-kat.test.ts`, mobile `CoreVectorsKATTests.swift` and
  `CoreVectorsKATTest.kt`.
- `direct_transfer::storage::check_storage_get`: a storage GET delivered the chunk only for a
  `200` whose `Content-Length` is exactly the grant's length; anything else is `Failed { status }`
  (status `0`: no HTTP answer). `check_storage_body` applies the same rule to the bytes actually
  counted (a truncated stream after a good head is still failed). `StorageGet::kind()` is the stable
  `"stored"`/`"failed"` name bindings and vectors print. WASM `checkStorageGet` / `checkStorageBody`,
  UniFFI `direct_check_storage_get` / `direct_check_storage_body`.
- `direct_transfer::pacing::paced_until_ms`: desktop's download-ceiling formula (`kbps` is KiB/s,
  `kbps == 0` is `i64::MIN`, saturating), so the direct path can hold requests back instead of
  sleeping after each chunk. WASM `pacedUntilMs` crosses numbers as `f64` and reports the no-ceiling
  case as `-Infinity` (test with `Number.isFinite`); UniFFI keeps `i64`/`u64`.
- `direct_transfer::context`: `MemoryClass` with `max_in_flight_bytes` (256 MiB native, 64 MiB
  browser, 64 MiB mobile app, 16 MiB mobile extension) and `pairs_allowed` (the direction must be
  offered and every discovery storage pair allowlisted; hosts ASCII case-insensitive, buckets
  exact, and a discovery that lists no pairs is refused rather than allowed vacuously). WASM
  `maxInFlightBytes` / `pairsAllowed`, UniFFI `DirectMemoryClassDto` / `direct_max_in_flight_bytes`
  / `direct_pairs_allowed`.
- `WasmDownloadPlanner.chunkLength(index)` and `DirectDownloadPlannerHandle::chunk_length(index)`:
  the ciphertext length of a chunk from the accepted window's geometry (`null`/`None` before it).
- `directTransferConstants()` / `DirectConstantsDto` gain the response caps
  `max_discovery_body_bytes` (256 KiB), `max_grant_body_bytes` (1 MiB) and `max_chunk_body_bytes`
  (256 MiB + 28), so no client re-types them.
- Contract vectors `test-vectors/direct_transfer.json`: `storage_get` (13 rows: 10 heads and 3 counted bodies), `pacing` (7),
  `pairs_allowed` (12) and `memory_class` (4), each row naming its `source`; `vectors::run_all`
  checks them on native, WASM and UniFFI.
- Pure direct-upload pipeline planner (task 2173 C1-C2): one PUT lane per file, bounded
  commit overlap and ciphertext retention, per-chunk retries, separate ack/hold waits,
  interrupt draining, and grant-version-aware replay handling. Shared PUT totals scale
  with concurrent PUTs while staying thirty seconds below the server fence. This exposes
  Rust rules only; client drivers and the combined upload bindings follow separately,
  and the server's upload flag remains off.
- Direct transfer bindings (task 2173; the surface is unreleased, so this is breaking only for a branch that
  already read it): the presigned link of a `fetch` step is an OBJECT, not a string, so that no habitual
  logging shows its signature. WASM: `WasmSignedUrl` (`raw()` is the link; `redacted()`, `toString()` and
  `toJSON()` are scheme and host); `poll()` is typed `DirectPoll` in the `.d.ts`. UniFFI: `DirectSignedUrl`
  (redacted `Display`/`Debug`, hence Swift `description` and Kotlin `toString()`; `DirectSignedUrl(url:)`
  builds one for an app's tests), and `DirectChunkGrantDto.url` is one. Read the
  link with `.raw()` and pass that to the HTTP client, nothing else. Notes for consumers:
  - A `WasmSignedUrl` holds a pointer into wasm memory and is not structured-cloneable: `structuredClone` /
    `postMessage` gives `{ __wbg_ptr: <number> }`, no methods and no link. Send a worker the string
    `step.url.raw()` at the moment it fetches.
  - Kotlin: `toString()` of a `DirectSignedUrl`, or of a record holding one, throws `IllegalStateException`
    once it has been `destroy()`ed or `close()`d (as any call on a released object does).
  - `DirectSignedUrl`, `DirectChunkGrantDto` and `DirectPollDto` export no `Eq` or `Hash`, on purpose.
    UniFFI 0.31.1's generated Kotlin `equals` and `hashCode` lower the object's handle with no check that it
    was destroyed, so comparing or hashing a released link, grant or poll would be a use-after-free in native
    code. The Swift types that hold the link are therefore not `Equatable` or `Hashable`; compare the links'
    text (`raw()`). A test pins that the generated Kotlin has no `equals`/`hashCode` that lowers a handle.
  - The constructor adds one FFI function; the four generated binding files are regenerated.
- `DownloadPlanner`: a file that comes to more than one verdict keeps the strongest: `Corrupt` > `Terminal` >
  `Restart` > `ApiForFile`, and among equals the first. Every writer (`window_answered`,
  `window_answered_bytes`, `window_malformed`, `window_failed`, `api_fetch_failed`, `chunk_unauthentic`)
  goes through one setter, so a stale or repeated window answer or a failure reported out of order can no
  longer turn a chunk that does not authenticate, a revoked grant or a changed version into "use the API".

### Fixed

- Discovery authorization answers (401/403) no longer consume or extend the routing-failure
  budget. Reauthentication leaves cached discovery and real transport failures unchanged;
  repeated authorization refusals no longer disable direct discovery for ten minutes.
- `beebeeb-wasm`: the generated `beebeeb_wasm.js` and `beebeeb_wasm.d.ts` did not parse since core #34
  (`SyntaxError: Illegal break statement`). The driver example in the `WasmDownloadPlanner` doc comment
  used inline `/* ... */` comments; wasm-bindgen copies doc comments into a JSDoc block, whose first inner
  closer ended it early. The example now uses `//` comments, and `beebeeb-wasm/js-tests/run.sh` loads the
  real module under node so `cargo test` is no longer the only judge of the JS surface; it also `node --check`s
  the glue of both wasm targets and `tsc --noEmit`s the `.d.ts` files, in the new CI job `wasm-js`. A test in
  `beebeeb-wasm` and `beebeeb-uniffi` fails on any block-comment token in a `///` doc comment.

### Removed

- `design/hifi/`: a stale snapshot of UI mockups committed with the initial import. Its mockup
  copy claimed that this code had been externally audited (naming a security firm and a date)
  and named the EU Digital Operational Resilience Act as a fit. Neither was ever true: `core`
  has **not** had an external audit (see "Audit status" in the README). The mockups live in
  the private design workspace; this repo is the crypto core.

### Security

- Chunk format v2 (task 1908): core now reads chunk format v2. File-content frames carry position
  as AES-GCM associated data — `"beebeeb/chunk/v2" || len(file_id) || file_id || version_id(12) ||
  chunk_index || is_last` (STREAM construction) — and are sealed under a dedicated chunk subkey
  `HKDF-SHA256(file_key, "beebeeb/chunk/v2/key")` that no other blob type uses. `version_id` is
  the random nonce of the upload's frame 0, so frames of two uploads (versions) of one file id
  cannot be mixed. v1 frames, which every client still writes, carry no associated data, so a
  malicious server can reorder, duplicate, drop, truncate or splice them undetected. Same frame layout and sizes;
  the server is unaffected. `chunk_stream::WRITE_FORMAT` stays `V1Legacy`: every client still
  WRITES v1 until all clients' read paths are on this core; flipping it is a separate, gated
  release (task 1908). Files written today still carry no position binding.
- Every file-content reader now REQUIRES an `ExpectedChunkFormat` taken from the file's
  encrypted metadata (`encrypt::decrypt_name_metadata[_with_key]`): `V2` accepts only v2 frames,
  so a server can no longer pass a same-key no-AAD blob (encrypted name, thumbnail) off as a
  one-frame v1 file; `Unrecorded` (metadata without a format: files from before the switch) lets
  frame 0 decide. Readers reject out-of-order frames, frames from another upload, frames after
  the last chunk, and fail at `finish()`/EOF when a v2 file ended early. A zero-frame body is now
  an error (it used to decrypt to an empty file). Uploads record the format with
  `encrypt::encrypt_name_with_chunk_format` (`"chunk_format": 2`); `encrypt_name` output is
  unchanged.
- Breaking: `ChunkDecryptor::{from_reader, for_push, for_push_with_file_key}`,
  `encrypt::decrypt_chunks_to_file`, `encrypt::decrypt_contiguous_to_file`,
  `file_encrypt::decrypt_chunks_to_file`, `zip::ZipEntry` (new `chunk_format` field),
  `beebeeb_upload::{decrypt_downloaded_bytes, download_and_decrypt_file,
  DownloadClient::download_and_decrypt}` take the file id and/or the expected format;
  `chunk_stream::open_chunk` takes the version id. UniFFI: `decrypt_chunks_to_file`,
  `decrypt_contiguous_to_file`, `download_and_decrypt_file`, `MasterKeyHandle.decrypt_file`,
  `ChunkDecryptorHandle.{from_file, for_push, for_push_with_file_key}` take
  `expected_chunk_format` (0 = unrecorded, 2 = v2); `FileKeyHandle.decrypt_chunk_frame` takes
  `version_id`. WASM: `WasmChunkDecryptor` constructors take `expectedChunkFormat`;
  `decrypt_chunk_frame` takes `version_id`. New: `ExpectedChunkFormat`,
  `ChunkDecryptor::{version_id, format, chunks_decrypted, finish}`, `encrypt::{NameMetadata,
  decrypt_name_metadata, decrypt_name_metadata_with_key, encrypt_name_with_chunk_format}`,
  UniFFI `ChunkDecryptorHandle.{for_push_with_file_key_handle, version_id, chunk_format,
  finish}`, `MasterKeyHandle.{encrypt_name_with_chunk_format, decrypt_name_metadata}`,
  `FileKeyHandle.decrypt_name_metadata`, WASM `encrypt_name_with_chunk_format`,
  `decrypt_name_metadata[_with_key]`, `WasmChunkDecryptor.versionId`. Feature `test-support`
  (dev-dependencies only) exposes `ChunkEncryptor::with_format` to tests.
- Metadata domain separation (task 1908 review round 3): name/MIME envelopes and thumbnails can
  now be sealed under their own subkeys, `HKDF-SHA256(file_key, "beebeeb/name/v1")` and
  `HKDF-SHA256(file_key, "beebeeb/thumb/v1")`, so neither can ever open as file content (v1 or
  v2) or as each other. Every name reader (`decrypt_name*`, `decrypt_names`,
  `decrypt_*_metadata*`) and the new `encrypt::decrypt_thumbnail` try the subkey first, then the
  legacy raw file key, so every stored blob keeps opening. Writing: a name that records
  `chunk_format: 2` is always subkey-sealed; everything else follows
  `encrypt::METADATA_SEAL_WRITE`, which is tied to `WRITE_FORMAT` and stays `Legacy` during the
  read-only phase (clients not yet on this core must keep reading the names this core writes).
- `encrypt::decrypt_file_metadata[_with_key]` (task 1908 review round 3): the metadata reader for
  FILES. Same as `decrypt_name_metadata`, but a plaintext (non-JSON) `name_encrypted` is refused:
  a plaintext name carries no chunk-format pin, so a server could otherwise swap a v2 file's
  metadata for a plaintext name and re-enable frame-0 detection. Folders keep using
  `decrypt_name_metadata`.
- Resumed uploads (task 1908 review round 3): `chunk_stream::{SessionResume, resume_policy}` and
  `ChunkEncryptor::resume_policy`. A v2 upload's frames all bind one version id (frame 0's
  nonce), and a resumed upload builds a new encryptor with a new one, so continuing the old
  server session would store an unreadable mix. Only a v1 session resumed by a v1 encryptor may
  continue; anything else, including a resume record that does not say which format it holds,
  must restart from chunk 0 in a fresh session. Clients persist `ChunkEncryptor::format` next to
  the session id.
- New bindings: UniFFI `MasterKeyHandle.decrypt_file_metadata`,
  `FileKeyHandle.{decrypt_file_metadata, encrypt_thumbnail, decrypt_thumbnail}`,
  `ChunkEncryptorHandle.resume_policy` + enum `SessionResumeAction`; WASM
  `decrypt_file_metadata[_with_key]`, `encrypt_thumbnail`, `decrypt_thumbnail`,
  `WasmChunkEncryptor.resumePolicy`. `kdf::derive_file_subkey` is public.
- Replace / new version honours the file's recorded pin (task 1908 review round 4, I-1):
  `ChunkEncryptor::with_recorded_pin(pin)` writes v2 frames for a file whose encrypted metadata
  records v2, even while `WRITE_FORMAT` is still v1 (the server keeps a file's metadata on
  replace, so a v1 new version of a v2-pinned file would never open); `Unrecorded` keeps
  `WRITE_FORMAT`. One rule for content, names and thumbnails: `chunk_stream::chunk_format_for_pin`
  + `encrypt::metadata_seal_for` (`METADATA_SEAL_WRITE = metadata_seal_for(WRITE_FORMAT)`).
  New `encrypt::encrypt_thumbnail_for(file_key, plaintext, pin)` (a v2 pin is always
  subkey-sealed). Bindings: UniFFI `ChunkEncryptorHandle.apply_recorded_pin`,
  `FileKeyHandle.encrypt_thumbnail_for`; WASM `WasmChunkEncryptor.withRecordedPin`,
  `encrypt_thumbnail_for`. Restart path for resumed v2 uploads documented (abandon or lease
  expiry before re-init; never the old session on a 409).
- File notes get their own subkey (task 1908 review round 5): web sealed `note_encrypted` with
  `encrypt_metadata` under the raw file key, in the same envelope shape as a legacy name, so a
  server could serve a note as a v2 file's `name_encrypted` (read as a name with no pin) and then
  as its only frame (a one-frame v1 file), undoing the v2 pin. New
  `encrypt::{NOTE_KEY_INFO, encrypt_note, encrypt_note_for, decrypt_note}`: notes are sealed under
  `HKDF-SHA256(file_key, "beebeeb/note/v1")` with the same rule as names and thumbnails (a v2 pin
  is always subkey-sealed; `Unrecorded` follows `METADATA_SEAL_WRITE`), returned as the canonical
  `EncryptedBlob` JSON; `decrypt_note` tries the note subkey, then the legacy raw key. Bindings:
  UniFFI `FileKeyHandle.{encrypt_note, encrypt_note_for, decrypt_note}`; WASM `encrypt_note`,
  `encrypt_note_for`, `decrypt_note`. Clients must write and read notes through these (web
  `file-details-panel.tsx` follow-up).
- `with_recorded_pin` / `apply_recorded_pin` / `withRecordedPin` docs: `V2` only with the pin
  read from an existing file's authenticated metadata; a new file uses `WRITE_FORMAT` (doctest).

## [0.1.0] - 2026-05-13

### Added
- AES-256-GCM file encryption and decryption
- Argon2id key derivation for password-based encryption
- X25519 Diffie-Hellman key exchange for folder sharing
- OPAQUE protocol for zero-knowledge authentication
- BIP39 mnemonic recovery phrase generation and verification
- Constellation erasure coding for distributed storage redundancy
- Desktop sync engine with filesystem watcher and conflict resolution
- WASM bindings for browser-based encryption
- UniFFI bindings for native mobile integration

### Changed
- Nothing yet.

### Fixed
- Nothing yet.

### Removed
- Nothing yet.

### Security
- Zero-knowledge architecture: server never sees plaintext data or keys
- All key material zeroized after use via the `zeroize` crate
