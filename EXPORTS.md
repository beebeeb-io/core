# Binding exports

`beebeeb-wasm` is the JavaScript/WebAssembly surface. `beebeeb-uniffi` is the Swift and Kotlin surface.
The Rust source annotations are authoritative; generated artifacts are build outputs and can vary by
toolchain.

## Compatibility policy

The workspace is pre-1.0. Version `0.3.0` contains breaking API and binding changes. Consumers must pin
one core revision, regenerate or replace generated bindings from that revision, and update call sites
before moving the pin. Export counts are not an API guarantee.

Prefer opaque handles and operation-specific readers or sealers. Request-row results use
`RequestContentReader` and `WasmRequestContentReader`; they do not return the row's content key. A
sequential decryptor is a single-consumer ordered cursor, so callers create a fresh decryptor for a new
read sequence.

## Default UniFFI surface

Native applications start with `NativeClientHandle`. It owns the typed client, selected runtime and
Rust Keychain backend; it never exposes the generic request executor or an account token. Its service
objects are:

| Area | Binding objects |
| --- | --- |
| Account | `AuthServiceHandle`, `AuthChallengeHandle`, `PasswordAcceptedHandle`, `DeviceServiceHandle`, opaque device-link/approval, recovery, signup and authenticator handles |
| Files and sync | `FileServiceHandle`, `FilePageHandle`, `SyncServiceHandle`, `EventStreamHandle`, `FileProviderServiceHandle` |
| Transfers | `UploadServiceHandle`, `DownloadServiceHandle`, `ThumbnailServiceHandle`, `BackupServiceHandle` |
| Sharing and local data | `ShareServiceHandle`, `ContactServiceHandle`, `SearchServiceHandle`, `SettingsServiceHandle` |
| Persistence | `StoreHandle` |
| Lifecycle | `ServiceCoordinatorHandle`, one-shot `AccountReplacementHandle` |
| Cryptographic operations | `MasterKeyHandle`, `FileKeyHandle`, `ChunkEncryptorHandle`, `ChunkDecryptorHandle`, `RequestContentReader`, item/write-target handles and purpose-specific sealers |

App-facing values use records such as `FileData`, `UploadData`, `DownloadData`, `SearchResultData`,
`DeviceSettingsData` and `EngineEventData`. Failures use `ServiceError` and existing purpose-specific
binding errors. `DownloadData` has no caller-supplied version counter; downloads read the counter from
authenticated encrypted metadata. Transfer runners take `NetworkSignal`, while Wi-Fi and upload staging limits
come from `DeviceSettingsData`; transfer clocks stay inside Rust. Upload, download and thumbnail factories no longer
take a `MasterKeyHandle`: all three resolve a generation-bound `SessionKey` from `NativeClientHandle` at operation
time and reject results from a replaced session. `RuntimeProfile::Lightweight` selects the current-thread runtime for
extensions.

`SyncServiceHandle.refresh_snapshot()` performs first sync and `recover_gap(catch_up_limit)` rebases
after a sequence gap. `FileProviderServiceHandle.changes_since` reports an expired anchor as the typed
`ServiceError::AnchorExpired` case. `ServiceError` also preserves managed-by-service, quota (including
limit and usage), cancellation, session-expired and retry-after cases instead of flattening them.

Platform work crosses the callback interfaces `SecretStoreCallback`, `PasskeyPrompt`,
`ImageCodecCallback`, `ChunkTransport`, `AssetSourceCallback`, `BackupManifestStoreCallback`,
`DomainNotifierCallback`, `PlatformTransferCancellerCallback` and `AccountDataPurgerCallback`. Secret
storage itself is performed by Rust; the secret-store callback authorizes access and receives no secret
bytes.

`AssetSourceCallback.snapshot(kind, cursor, limit)` is paged and returns `next_cursor`; its records do
not contain eager export paths, and `export(kind, local_identifier)` is called only for assets selected
for the bounded upload queue. Backup upload
completion is recorded by Rust, so `BackupServiceHandle.upload_completed` is no longer exported.
`ContactServiceHandle.observe` and `accept` fetch the contact public key in Rust and no longer accept
key bytes from the application. `NativeClientHandle.service_coordinator` takes the shared `StoreHandle`
so Rust wipes account rows before the platform removes directories and any still-open database file.

`NativeClientHandle.sign_out_this_app` and `DeviceServiceHandle.sign_out_whole_device` both require a
`ServiceCoordinatorHandle`. They stop account work, cancel platform transfers, clear service caches and
the backup manifest, purge account directories, then remove session state in the required order. The
whole-device form also enforces the last-device confirmation input.

`NativeClientHandle.device_revoked()` says, when the event `session_expired` comes, whether somebody signed this device
out (what belongs to the account leaves it) or the session just ended (keep everything and ask to sign in). When it is
true, the app deletes its own data and then calls `NativeClientHandle.leave_revoked_device()`, which sends nothing, needs no
`ServiceCoordinatorHandle` and removes the session of this app and, with the last app on the device, the account key and the
owner. After an error it is called again.

An account package that keeps the session in a store of its own does not use `load_session`, the sign-in calls of
`AuthServiceHandle`, `change_password`, `change_email` or `leave_revoked_device`: those read and write core's store. The two
changes are refused then, before anything is sent; the package makes them with its own `AccountFlow`. It has this set, and none of these calls touches
a store or sends anything:

| `NativeClientHandle` | Swift | Kotlin | Meaning |
|---|---|---|---|
| `adopt_session(account_id, token, master_key: MasterKeyHandle) -> u64` | `adoptSession(accountId:token:masterKey:)` | `adoptSession(accountId, token, masterKey)` | Signs the handle in and gives the account generation. At every start, after every sign-in and with every new token. The key is copied. A fresh adopt with nobody signed in opens the lock for a host that started the lock itself; for every other host `lock_screen` works from the first adopted session on. A new token leaves the lock as it is. `InvalidInput`: no account, no token, or a key handle that was cleared; `VaultClosed` on a closed vault. |
| `drop_adopted_session() -> u64` | `dropAdoptedSession()` | `dropAdoptedSession()` | The part of a sign-out in this process, and the new generation: the key is wiped, `work_stopped` goes out, every `WorkFiles`, live socket and transfer ends. The package ends the session at the server and empties its own store. Again does no harm. |
| `lock_screen() -> void` | `lockScreen()` | `lockScreen()` | "Lock now" for a session the app keeps itself, whatever app lock says. The session, the key and the work stay: `product_key`, `records_key`, `person_session` and the other calls of a person answer `ScreenLocked`; what `WorkFiles` gives goes on. No store and no `secret_access`. `Unavailable` on a closed or signed-out app. |
| `unlock_screen_platform_verified() -> void` | `unlockScreenPlatformVerified()` | `unlockScreenPlatformVerified()` | Opens the screen lock on the host's statement that the OS verified the current user. No store and no `secret_access`. Only from `ScreenLocked`; it never opens a closed vault or a signed-out app (`Unavailable`). |

- **A new token for the same account and key** ends nothing: the generation stays, and the next request goes out with it. A
  refusal of the old token that comes in later raises no `session_expired` and does not set `device_revoked()`; the call it
  belongs to does fail. A live socket stays on the session it was opened on; when the server closes it, connect again.
- **The lock** is not touched by a new token: a screen that was locked stays locked after `adopt_session`, and a fresh adopt
  with nobody signed in opens it for a host that started the lock itself; for every other host `lock_screen` works from the
  first adopted session on. While it is locked, `product_key`, `records_key`, `person_session` and the other calls of
  a person answer `ScreenLocked`; `work_files` and the work of the product go on. `lock_screen` and
  `unlock_screen_platform_verified` neither read nor write a store.
- **Another account or another key** is a new session: the generation moves and the work of the one before it ends.
- **After `session_expired`** the session stays in the handle until it is dropped or renewed. `device_revoked()` false: ask to
  sign in and adopt the new token. True: delete the data of the account, then `drop_adopted_session`.

Account replacement first calls `NativeClientHandle.prepare_account_replacement`, which requires the
last-device warning confirmation and the same cancellation and purge callbacks. It returns a one-shot
`AccountReplacementHandle` only after coordinator cleanup succeeds; every `*_replacing_account`
installer consumes that handle. A boolean alone can no longer replace an account. `FileServiceHandle`
also exposes `restore_version(store, file_id, version_id)`, returning the fresh authenticated rollback
counter when the restored file has protected version metadata.

Device approval supports QR and typed-code paths with opaque one-shot state and a separate
acknowledgement. Recovery, signup/recovery-kit output, authenticator enable/remove, password and email
change, session revoke and account deletion are also service operations; no session token, account key
or authenticator secret has a binding getter. `RuntimeProfile::Lightweight` plus the File Provider
factory opens a targeted store-backed engine and does not load the whole tree.

The account changes a signed-in session makes (`AuthServiceHandle.setup_authenticator`,
`enable_authenticator`, `remove_authenticator`, `change_password`, `change_email` and
`request_account_deletion`) keep the server's answers apart. A password the step-up did not confirm is
`ServiceError::Authentication`, and a refused step-up never reads as an expired session.
`ConfirmationRequired` (confirm the password again), `SecondFactorRequired` (call again with the
authenticator or a backup code), `SecondFactorRejected` (that code was not accepted),
`DeletionAlreadyScheduled`, `SubscriptionActive` and `EmailNotSent` (the deletion link could not be
sent; nothing changed) are their own cases, and `ServiceErrorKind` has the same six. A delay the server
sends only as a `Retry-After` header is `RetryAfter { seconds }`, as one in the body is. A 401 on these
operations' other requests is `SessionExpired`.

Signup methods exist so the web-declared client and contract tests can drive the shared ceremony;
native client declarations receive the typed web-only refusal and URL. Stored sessions share the
owner, master key, API URL, generation, and device identity, but keep one token per configured app id.
App and whole-device sign-out therefore remain distinct coordinator operations.

Password sign-in on a device returns a locked `PasswordAcceptedHandle` after any authenticator step;
it has no retained-password or login-email-code retry state. The next path is QR/typed device approval,
passkey plus an email code, or master key plus an email code. Every path finishes with account-key
proof; the passkey and recovery paths submit their email ticket only at proof finish.
`create_passkey_copy`, `open_with_passkey`, QR approval and
typed approval take the account and key from `NativeClientHandle` instead of accepting caller-supplied
values. Replacing another locally stored account uses the explicit `*_replacing_account` methods and
the coordinator-issued replacement handle; the ordinary install methods return
`AnotherAccountOnDevice` without consuming the accepted sign-in state.

### Native Drive for iPhone (0.3.0)

`NativeClientHandle.adopt_session(account_id, token, master_key)` takes over a session the host already holds,
and `send` is the request door for the step flows. Before there is a session, `send_with_token(request,
token)` reads `GET /api/v1/auth/me` (the user id) or logs that token out. When the session ended (the event
`session_expired`, `ServiceError.SessionExpired`) `session_revoked()` says whether its owner ended it from another
device: then the app signs out and removes what it keeps. `key_owner_check`,
`key_owner_proof`, `key_owner_request` and `key_owner_verdict` say whose a stored key is, and
`LockFlowHandle` is the two-level lock. Paged reads, bulk Trash, versions, sharing, file requests,
`ReceivedLinkHandle`, the name, preview and thumbnail rules, `plan_answer`, `account_step` and the
`linking_*` calls serve the app's screens. `LinkingSession` is for sending a file from one device to
another, not for account keys. `UploadServiceHandle.run_next` sends what is due,
`publish_pending` is for the app's start, a returning network and after a new folder or a move;
`waiting_key_count` and `publish_all_keys` are for a sign-out. `ThumbnailServiceHandle.run_next_own` makes the
thumbnails of the app's own uploads and leaves those to fetch to `run_next`. `RetryAfter` from
`run_next_own` means that those left were put off: keep their sources and ask again; `None` means that none is left. `DownloadServiceHandle.open_sealed_file`
opens an offline copy or an earlier version the app fetched itself (pass `expected_size` when it is known).
`FileServiceHandle.duplicate` queues an upload that reads the opened file in the preview cache: keep that file (no
`clear_cache`, not on a lock either, and no newer version opened) until the upload has succeeded, or copy it and
queue the copy with `UploadServiceHandle.enqueue`. `empty_trash` names in `refused` of its last call, the one with
`more` false, what core leaves in the Trash.
Adding, moving, copying or extracting into a shared folder takes `shared_folder_id`, the shared folder the
person was shown; without it the members get no key. `ShareServiceHandle.create_folder_link` and
`create_folder_invite` share what this device shows in the folder and count the rest in `left_out`. What others share with this account opens only through
`FileServiceHandle.get_shared`, `DownloadData.shared_with_me` and `FileData.shared_root_id`, `ShareServiceHandle.shared_names`,
`ContactServiceHandle.accept_sender`, `SharedFolderPageData.key` (`SharedFolderKey`), and `SignupFlowHandle.set_pilot_key`
is for a server whose onboarding document requires a pilot key. `ServiceError::KeyUnavailable` and
`ServiceError::StaleBaseVersion` have cases of their own. The host never states a rule of its own for any of these.

## Local seals (desktop only, no binding export)

`beebeeb_core::local_seal` (recovery snapshot and per-session scratch stream, design note
`docs/superpowers/specs/2026-11-18-local-snapshot-and-scratch-seal.md`) is for Rust callers that link core
directly (the desktop engine). Neither `beebeeb-uniffi` nor `beebeeb-wasm` exports any of it, and a test fails if
`local_seal` or `ScratchKey` appears in their sources: `ScratchKey` has no byte accessor, no `Clone` and no
serialise path, so no key can cross an FFI boundary.

## Folder digests (Rust only, no binding export yet)

`beebeeb_core::folder_digest` (spec `docs/folder-digest.md`, vectors `test-vectors/folder_digest_v1.json`):
`ALGORITHM`, `DIGEST_CONTEXT`, `NAME_HASH_CONTEXT`, `RECORD_LEN`, `Digest`, `EMPTY`, `ChildKind`, `ChildRecord`,
`name_hash`, `encode_record`, `folder_digest`, `to_hex` and `from_hex`. `beebeeb_types::folder_digest`:
`FolderDigestPage` and `FolderDigestChild`, the wire types of `GET /api/v1/folder-digests`. The server and the
desktop engine link them directly; the uniffi and wasm exports are the mobile and web follow-ups.

## Legacy UniFFI feature

`legacy-bindings` is off by default and is the only feature that links `beebeeb-upload`. It retains the
old comparison-app surface while that app migrates. The feature adds:

- Raw-key records and free functions: `MasterKeyResult`, `RecoveryPhraseResult`, `OpaqueStartResult`,
  `OpaqueLoginFinishResult`, `derive_master_key`, `derive_file_key`, `generate_recovery_phrase`,
  `recover_from_phrase`, `opaque_registration_start`, `opaque_registration_finish`,
  `opaque_login_start`, `opaque_login_finish`, `derive_x25519_private`, `derive_x25519_public`,
  `x25519_shared_secret`, `derive_share_key`, `compute_recovery_check`, `folder_key_id`,
  `derive_request_wrap_key`, `wrap_request_private`, `unwrap_request_private`, `seal_to_request` and
  `open_request_upload`.
- Generic raw-key operations: `encrypt_chunk`, `decrypt_chunk`, `decrypt_chunks_to_file`,
  `decrypt_contiguous_to_file`, `encrypt_metadata`, `decrypt_metadata`, `encrypt_name`, `decrypt_name`,
  `decrypt_name_with_mime`, `encrypt_blob`, `decrypt_blob`, `derive_sas_bytes`, `transfer_derive_key`,
  `transfer_derive_sas_bytes` and `transfer_sas_to_words`.
- Raw constructors/accessors: `MasterKeyHandle::from_keychain_bytes`,
  `MasterKeyHandle::derive_x25519_private`, `MasterKeyHandle::export_for_keychain`,
  `FileKeyHandle::from_key_bytes` and `ChunkDecryptorHandle::for_push_with_file_key`.
- Token-based transfer wrappers: `upload_encrypted_file` and `download_and_decrypt_file`, including
  their progress callbacks, result records and `UploadError`.

New native code must not enable this feature. It calls the service handles and purpose-specific key
handles instead.

## WASM surface

The web binding remains a browser-focused, I/O-free surface. Its exports cover file/name/version
formats; push chunk sealers and readers; thumbnail, note and metadata sealers; sign-in and onboarding
cryptography; device-link and key-proof state; request-row and owned-key resolution; API/retry/direct
transfer descriptors; path/media/preview decisions; share-link formats; encrypted client metadata; and
local search-index synchronization. The web host performs plain API transport.

Existing browser byte-key entry points remain compatibility surface because browser storage is not yet
handle-based. New device-security exports are `WasmNewDeviceLink`, `sealDeviceLink`,
`WasmTypedApproval`, `WasmTypedReceiver`, `answerSessionKeyProof` and the purpose-specific
`apiDescriptor`; the approved account key stays in an opaque `WasmAccountKeyMaterial`. No native service uses the browser byte-key entry points, and new WASM
exports must not return a raw key. The one exception is a key that has to reach another wasm module: see "Product keys".

Name sealers that keep what the current record holds, in `beebeeb-wasm/src/version_seal_exports.rs`:

| Export | Use |
| --- | --- |
| `encryptNameCarryingVersion(fileKey, filename, mime, currentNameEncrypted)` | rename with the item key alone (shared-folder members): opens the current name, seals the new one with its chunk format, version id and counter, and the day a photo was taken unchanged; a legacy name stays a plain seal; throws when the current name does not open under the key |
| `encryptNameForRestore(target: WasmWriteTarget, filename, mime, restoredMetadataEncrypted, listedMetadataEncrypted[])` | the name to publish when restoring a version: the restored version's id and pin, counter one above the highest in the current name and the listed versions; `undefined` when nothing is protected; throws when the restored version is unprotected but something else is. Core: `beebeeb_core::restore_seal::seal_restored_name`, no store and no network (a caller with remembered counters keeps its own floor). The day is that of the current name, else the restored version's |
| `addNameDay(fileKey, nameEncrypted, takenMs)` | the day a photo or video was taken, put into a record that has none; every other field, the key and the version stay. A record that has a day comes back unchanged; throws on a name that was never sealed, a key that does not open it and a day outside the years 1900 to 2200. UniFFI: `FileKeyHandle.add_name_day` and, for a row of the account itself, `MasterKeyHandle.add_name_day` |

The opened name gives the day back: `taken_ms` in the `decrypt_…_metadata` answers and in `NameMetadataDto`, `takenMs` in
`resolveOwnedKey` and in the `renameTarget` of `resolveRequestRow`. `sealRequestRename` and `sealRequestRenameWithVersion`
take it as their last argument, optional (UniFFI: `RequestRenameTarget.taken_ms`, and `taken_ms` of both request sealers).
A sealer that is not given the current record (`encrypt_name_for`, `encrypt_name_with_version`) writes a record without a day:
over an existing file, call `addNameDay` after it.

The day itself, in `beebeeb-wasm/src/exports/photo_days.rs`: `takenDayFromHead(head, name, nowMs)` reads the first 262,144
bytes of a file, then its name, and `takenDayFromMoov(moov, nowMs)` the `moov` box of a video (`TakenDayFound`; with
`moov: true` ask the second one first). UniFFI: `taken_day_of_file(path, name)`. `sealPhotoDays(masterKey, accountId,
plaintext)` and `openPhotoDays(masterKey, accountId, sealed)` keep the list of days of Photos in the browser.

UniFFI services: `FileData.taken_ms`, `AssetData.taken_ms` and `UploadEnqueueData.taken_ms`, and
`SyncServiceHandle.move_photo_dates(store, after)`, which puts the day of older photos into their record one page at a time.

The sealed photo preview, in `beebeeb-wasm/src/exports/photo_preview.rs` (UniFFI: `FileKeyHandle.seal_photo_preview`
and `open_photo_preview`, the same without the key argument): `sealPhotoPreview(fileKey, fileId, blurhash)` returns the
`preview_sealed` text, always 124 base64url characters; `openPhotoPreview(fileKey, fileId, previewSealed)` returns the
BlurHash. Both throw on an id that is not canonical lowercase text.

The version of a name is read with `decrypt_name_metadata_with_key`, which returns `version_id` and `version_counter`. No UniFFI export yet.

## Breaking changes from the crypto review (0.3.0)

Each change closes a review finding; the old form is removed, not deprecated.

### WASM

| Export | Before | Now |
| --- | --- | --- |
| `sealDeviceLink` | `(masterKey, sessionId, fingerprint, relayedPublic, typedCode)` | `(masterKey, scannedQr, relayedPublic, relayedDeviceName, typedCode)`: the raw text the camera scanned; core parses it. Never build that text from server data. A relayed name that differs from the scanned one throws `device_name_changed` before anything is sealed. |
| `scannedDeviceLinkName(scannedQr)` | none | the new device's name from the scanned QR: the name to show, never the relay's |
| `new WasmNewDeviceLink` | `(sessionId)` | `(sessionId, deviceName)`; the name is canonicalised (`device_name` in `publicFields()`) |
| `WasmNewDeviceLink.publicFields()` | `{session_id, public_key, fingerprint}` | `{session_id, public_key, device_name, qr_payload}`: render `qr_payload` (`beebeeb-link:v2:`, with the device name) as the QR; no fingerprint bytes leave core |
| `WasmNewDeviceLink.open` | `(typedCode, sessionId, recipientPublic, approverPublic, nonce, ciphertext)` | `(approverPublic, nonce, ciphertext)`: the link supplies its own session id and key |
| `WasmNewDeviceLink.answerTypedCode(approverMessage)` | none | the new device's typed-code answer: a `WasmTypedReceiver` (`message` to relay, then `open(nonce, ciphertext)`) |
| `new WasmTypedApproval(typedCode, sessionId, deviceName)` | none | the approver's typed-code side: relay `message`, show `deviceName`, `confirm(newDeviceMessage)` (throws `confirmation_failed` for a wrong code or a changed name, `malformed_answer` for a bad message), then `seal(masterKey)` → `{nonce, ciphertext}`; nothing is sealed before `confirm` succeeds |
| `new WasmChunkDecryptor` | `(masterKey, fileId, expectedChunkFormat)` | `(masterKey, fileId, metadata)`: the object `decrypt_file_metadata` returned; its commitment is enforced |
| `WasmChunkDecryptor.fromFileKey` | `(fileKey, fileId, expectedChunkFormat)` | `(fileKey, fileId, metadata)`, from `decrypt_file_metadata_with_key` |
| `decrypt_chunk_frame` | `(fileKey, fileId, versionId, index, isLast, format, frame)` | `(fileKey, fileId, metadata, index, isLast, frame)`: the record's commitment names the one upload whose frames open; never chunk 0's bytes |
| `normalizeEmail(raw)` | none | core's email normalisation; web never trims an email itself. The safety number a share shows is `shareSafetyNumber` |
| `apiDescriptor` | | adds `get_device_link_pake_for_approver`, `pending_device_links`, `get_device_link`, `approve_device_link`, `deny_device_link` |

### UniFFI

| Export | Before | Now |
| --- | --- | --- |
| `DeviceServiceHandle.approve_device_link` | `(id, qr: DeviceLinkQrData, typed_code)` | `(id, scanned_qr: String, typed_code)`; `DeviceLinkQrData` is removed. A relay name that differs from the scanned one is `ServiceError::Authentication` and denies the link |
| `DeviceServiceHandle.scanned_device_link_name(scanned_qr)` | none | the new device's name from the scanned QR: the name to show, never the pending link's `device_name` |
| `DeviceLinkHandle.qr()` | `DeviceLinkQrData` | removed: `qr_payload()` is the text to render, `device_name()` the canonical name |
| `DeviceLinkHandle.begin_typed_path()`, `TypedDeviceLinkHandle`, `TypedDeviceLinkStartData` | the new device spoke first | removed: the approver speaks first; the new device calls `answer_typed_path(approver_message)` → `TypedDeviceLinkAnswerData { handle, outbound_message }` |
| `TypedDeviceApprovalStartData` | `{handle, outbound_message}` | adds `device_name`, the name the new device's confirmation must match |
| `DeviceServiceHandle.approve_typed_device_link` | sealed after the exchange | checks the new device's confirmation first; a wrong code or a changed name is `ServiceError::Authentication` and denies the link |
| `ChunkDecryptorHandle.from_file` | `(master_key, file_id, expected_chunk_format, chunk_size_bytes, input_path)` | `(master_key, file_id, metadata: NameMetadataDto, chunk_size_bytes, input_path)` |
| `ChunkDecryptorHandle.for_push` | `(master_key, file_id, expected_chunk_format)` | `(master_key, file_id, metadata: NameMetadataDto)` |
| `ChunkDecryptorHandle.for_push_with_file_key_handle` | `(file_key, file_id, expected_chunk_format)` | `(file_key, file_id, metadata: NameMetadataDto)` |
| `ChunkDecryptorHandle.for_version_with_file_key_handle` | none | `(file_key, file_id, expected_chunk_format, version_id, version_counter)` for key-handle holders |
| `ChunkDecryptorHandle.for_push_with_file_key` (`legacy-bindings`) | `(file_key, file_id, expected_chunk_format)` | `(file_key, file_id, metadata: NameMetadataDto)` |
| `FileKeyHandle.decrypt_chunk_frame` | `(file_id, version_id, index, is_last, format, frame)` | `(file_id, metadata: NameMetadataDto, index, is_last, frame)` |
| `MasterKeyHandle.decrypt_file` | `(file_id, expected_chunk_format, chunk_paths, output_path, callback)` | `(file_id, metadata: NameMetadataDto, chunk_paths, output_path, callback)` |
| `decrypt_chunks_to_file`, `decrypt_contiguous_to_file`, `download_and_decrypt_file` (`legacy-bindings`) | `expected_chunk_format: u8` | `metadata: NameMetadataDto` in its place |
| `RecoveryChangesData`, `PasskeyPromptResult.prf_output` | `String` / `Vec<u8>` | `SecretString` / `SecretBytes`: still `String` and `Data` / `ByteArray` in Swift and Kotlin, wiped and redacted on the Rust side |
| `normalize_email(raw)` | none | core's email normalisation. The safety number a share shows is `share_safety_number` |
| `ServiceError` of the account changes (`AuthServiceHandle`: authenticator, password, email, deletion) | every failure, an expired session included, was `Unavailable` | a wrong step-up password is `Authentication`; new `ConfirmationRequired`, `SecondFactorRequired`, `SecondFactorRejected`, `DeletionAlreadyScheduled`, `SubscriptionActive`, `EmailNotSent` (and the same `ServiceErrorKind` cases); `RetryAfter` also takes a `Retry-After` header |

A decryptor refuses a missing record or half a commitment (`version_id` without `version_counter`, or
the reverse). A record with neither field is legacy metadata: it opens v1 content only. Since Guus's
ruling of 2026-11-07 ("refuse v2 without commitment") a `chunk_format: 2` record without a commitment is
refused when the reader is built, and an unrecorded one refuses a v2 frame 0. No released core wrote v2,
so only development and test files are affected.

### Rust (round 3)

| Item | Before | Now |
| --- | --- | --- |
| `ChunkDecryptor` (every constructor), `RangeOpener`, `RequestContentReader::open_frame` | v2 opened without a commitment | a v2 frame 0 opens only against a commitment; `RangeOpener::new` refuses a v2 pin without one; the refusal is `CoreError::InvalidInput` |
| `ChunkDecryptor::for_push`, `from_reader`, `for_push_with_file_key` | read v1 and v2 | read legacy v1 only (no commitment); read v2 with `for_current_version`, `from_reader_for_current_version` or `for_version_with_file_key` |
| `chunk_stream::open_recorded_chunk(file_key, file_id, metadata, index, is_last, frame)` | none | the record-driven random-access open the bindings use |
| `download::decrypt_frames_to`, `download::decrypt_chunks_to` | `(…, expected, chunk_count, …)` | `(…, expected, version: Option<VersionCommitment>, chunk_count, …)` |
| `encrypt::decrypt_chunks_to_file`, `encrypt::decrypt_contiguous_to_file`, `file_encrypt::decrypt_chunks_to_file` | `(…, expected, …)` | `(…, expected, version: Option<VersionCommitment>, …)` |
| `zip::ZipEntry` | no commitment | `version: Option<VersionCommitment>` |
| `file_encrypt::EncryptedFileResult::version_commitment(previous)` | none | the commitment to seal for the written version |
| `beebeeb_upload::download_and_decrypt_file`, `DownloadClient::download_and_decrypt`, `decrypt_downloaded_bytes` | `(…, expected, …)` | `(…, expected, version: Option<VersionCommitment>, …)` |
| `beebeeb_transfer::RangeSessionError::MissingVersionCommitment` | none | a v2 pin without a commitment, refused before any request |
| `beebeeb_client::downloads::DownloadServiceError::MissingVersionCommitment` | defined, unused | returned before any fetch for a `chunk_format: 2` record without a commitment |
| `DeviceLinkQr` | `parse` of `beebeeb-link:v1:` (session id, fingerprint) | `parse` of `beebeeb-link:v2:` (session id, fingerprint, canonical device name); `device_name()`, `matches_relayed_name(name)`; a `v1` payload is refused |
| `seal_for_new_device` | `(qr, relayed_public_key, typed_code, material)` | `(qr, relayed_public_key, relayed_device_name, typed_code, material)`: a relayed name that differs from the scanned one is refused before anything is sealed |
| `beebeeb_client::devices::DeviceError::DeviceNameChanged` | none | QR path: the relay's name differs from the scanned one; the link is denied |
| UniFFI `ServiceError` / `ServiceErrorKind` | a closed vault read `SessionExpired`, a locked screen `Unavailable` | new cases `ScreenLocked` (`screen_locked`) and `VaultClosed` (`vault_closed`); a host never removes the stored session on either. A `ClientError` inside a service's own error is mapped like a bare one, so these two, and an ended session, are reported for every service call |
| UniFFI `BackupServiceHandle.configure_saved` | none | puts a saved backup choice back at a start of the app (work: runs on a locked screen); `configure` is a person's choice now and is refused there |
| `beebeeb_client::backup::BackupService::configure_saved`, `beebeeb_client::uploads::UploadService::cancel_work` | none | the work's twins of `configure` and `cancel`, which now ask the lock as a person's calls |
| `beebeeb_client::Client::lock_screen` | a request made while an install held the app closed was lost | still refused there, and applied by that install: the app comes back `ScreenLocked` |

## Verifying a release

- Build native binding crates with `cargo build -p beebeeb-uniffi -p beebeeb-wasm`.
- Regenerate Swift and Kotlin with the `uniffi-bindgen` commands in `build-ios.sh` and
  `build-android.sh`; generated files are never hand-edited.
- Build the web target with `wasm-pack build beebeeb-wasm --target web` and run
  `beebeeb-wasm/js-tests/run.sh`.
- Compare generated declarations and headers with the consumer-facing change notes. Do not infer
  compatibility from an export count alone.

## Backup rule exports (0.2.1)

LD-0113 (backups from the real folder, a protected Backups root, backup rules
in core). Base: tag `v0.2.0` (`3db0cc26f286`). Additive only: nothing in v0.2.0
is renamed, retyped or removed.

### WASM

Counts are the `export function` / `export class` names in the generated
`beebeeb_wasm.d.ts` (`wasm-pack build beebeeb-wasm --target web`), which is
what a bundler sees: `grep -c "^export function\|^export class" beebeeb_wasm.d.ts`,
and `comm` over the sorted names for the added and removed lists.

- base (`v0.2.0`): 149 names
- head: 157 names
- **removed: 0**
- **added: 8** (the eight `backup*` names below)

| Name | What |
| --- | --- |
| `backupCheckAppMutation(position, mutation)` | The app rule, the web's own (spec Amendment 8): core's words when `mutation` (`trash`, `delete`, `rename`, `move`, `create`, `write`) of a row at `position` (`root`, `device_folder`, `manifest`, `category_folder`, `inside`, `outside`; for `create`, the destination folder) is refused, else `undefined`. The root and a device's manifest refuse everything; under the root only trash and delete are allowed. |
| `backupCheckDriveMutation(position, ownActiveSource, mutation)` | The drive rule (Explorer, Finder, the Files app), same words: the root's words, then the own-active-backup words, then "Backups are managed in the Beebeeb app…" or "Backups are read-only…" for anything at or under the root, else `undefined`. |
| `backupCheckRootMutation(role, mutation)` | The server's root rule: the root's words for a trash / delete / rename / move of the `backups_root` row, else `undefined`. |
| `backupPositionAtDepth(depth?, name)` | A row's position from its depth below the flagged root (`undefined`: not under it) and its name (`manifest` for a device folder's `.device.json`). |
| `backupIsHiddenItem(depth?, name)` | `true` for a row no listing shows (a device folder's `.device.json`). |
| `backupRootBadge()` | The badge shown on the Backups root, `"Read-only"`. |
| `backupProtectionMany(roles: string[])` | One byte per listing row, 1 = the protected root (one crossing per listing). A role this build does not know is protected (1), never a throw. |
| `backupParseManifest(json)` | A decrypted `.device.json` as a plain object; unknown fields kept. |

Every unknown mutation, position or role string throws, except in
`backupProtectionMany`. Dialog copy (the device-folder confirmation) stays in
the web UI. The web client keeps the row's `system_role` from the listing and
passes it here.

### UniFFI

Counts are the `uniffi_beebeeb_uniffi_fn_*` and `uniffi_beebeeb_uniffi_checksum_*`
symbols in the generated `beebeeb_uniffiFFI.h` (`uniffi-bindgen generate
--language swift` over the built library), base against head:
`grep -c -E "uniffi_beebeeb_uniffi_(fn|checksum)_" beebeeb_uniffiFFI.h`, and `comm`
over the sorted symbols.

- base (`v0.2.0`): 576 symbols
- head: 608 symbols
- **removed: 0**
- **added: 32** (16 functions, each with its checksum)

| Function | What |
| --- | --- |
| `backup_check_app_mutation(position, mutation)` | `throws -> String?`: the app rule (the iOS app), the refusal words or none; `position` from `backup_position_at_depth`, for `create` the destination folder; the root and a device's manifest refuse everything |
| `backup_check_drive_mutation(position, own_active_source, mutation)` | `throws -> String?`: the drive rule (Files app), same precedence as core |
| `backup_check_root_mutation(role, mutation)` | `throws -> String?`: the server's root rule |
| `backup_position_at_depth(depth, name)` | `"root"`, `"device_folder"`, `"manifest"` (a device folder's `.device.json`), `"category_folder"`, `"inside"` or `"outside"` (`depth` none) |
| `backup_is_hidden_item(depth, name)` | `true` for a row no listing shows (the manifest) |
| `backup_root_badge()` / `backup_root_name()` | `"Read-only"`, the badge shown on the Backups root; `"Backups"`, the name of a root made on `BackupRootPlan.Create` |
| `backup_origin_header()` | `BackupHeader { name: "X-Beebeeb-Origin", value: "backup" }`, sent on every request of a backup pass |
| `backup_skip_reason(name, is_dir, is_link, not_local)` | Why an entry is never backed up, or none |
| `backup_resolve_root(candidates)` | `BackupRootPlan`: `Use`, `Claim { id, merge_from }`, `Create` |
| `backup_plan_merge(survivor, duplicates, clash_label, hhmm)` | `[BackupMergeStep]` from flat listing rows; pass `hhmm` with a dot |
| `backup_device_folder_name(raw, my_id, taken)` | The device folder name, with the device-id suffix on a collision; ids are strings (a UUID or an iOS legacy id) |
| `backup_find_device_folder(me, candidates)` | `BackupDeviceFolderChoice`: `Existing`, `AdoptLegacy`, `Create { name }`; a manifest that does not parse is "unreadable" (not mine, not adoptable), never an error; a legacy non-UUID id matches `Existing` |
| `backup_parse_manifest(json)` / `backup_serialize_manifest(manifest)` | `.device.json`; unknown fields cross as `other_json` (the manifest's, and each `BackupFolderState`'s own); only a document that is not a JSON object fails to parse |
| `backup_plan_pass(entries, records, live_remote, live_remote_complete, unseen, held, max_uploads, max_bytes)` | `BackupPassPlan` with `held` and `deferred_unknown`; each upload carries `record_key` and, for `changed`, `remote_id`; `mark_removed_elsewhere` is `[BackupRecordRef]` (key and remote id): mark a record only while it still names that remote id; `max_uploads` 0 counts as 1 (iOS passes an empty `unseen` and asset ids with `/` replaced by `\|`) |

Every string the binding parses (mutation, position, role, platform, record
state, id) that it does not know is `CryptoError.InvalidInput`, never a pass.

The committed `beebeeb-uniffi/bindings/` copy is regenerated by `build-ios.sh`
/ `build-android.sh` on the platform rung; this branch does not commit it.
Before this branch it was already behind v0.2.0's source (43 functions of
v0.2.0 are missing from the committed header), so a regeneration also brings
those in.

### Rust (rustdoc JSON, private items included)

`beebeeb_core` +211 items, `beebeeb_types` +33, `beebeeb_uniffi` +439 (the
uniffi scaffolding behind the 16 exports), `beebeeb_wasm` +13; **0 removed and 0
changed** in all four (rustdoc JSON of `v0.2.0` and of this branch, pinned
1.96.0, item paths compared). New crate: `beebeeb-backup`.

## Backup stop and rebuild clock exports (LD-0121 and LD-0123)

LD-0123 (the rebuild's clock rule) and LD-0121 (why a backup stops, and its
words: spec `2026-11-06-backup-from-source-design.md` Amendments 12 and 12a).
Base: tag `v0.2.1` (`a5413d2049f5`). Additive only: nothing in v0.2.1 is
renamed, retyped or removed.

### WASM

Counts are the `export function` / `export class` names in the generated
`beebeeb_wasm.d.ts` (`wasm-pack build beebeeb-wasm --target web --dev
--no-opt`, base tree and head tree), which is what a bundler sees, and `comm`
over the sorted names for the added and removed lists.

- base (`v0.2.1`): 157 names
- head: 161 names
- **removed: 0**
- **added: 4**

| Name | What |
| --- | --- |
| `backupStop(notices, lastPassAtMs, listing)` | Which backups turn off on this pass, and why (Amendment 12, steps 1-4): `[{category, reason}]` in category key order, `[]` when nothing changes. `notices`: the `notifications` rows `{type, data, created_at_ms}` (a row that is not a backup notice is skipped whatever its shape; a backup notice without a whole `created_at_ms` throws); `lastPassAtMs`: on the server's clock; `listing`: `{device_folder_id, device_folder_live, folders: [{category, category_folder_id, category_folder_live}]}`. An unknown category key, an id that is not a UUID, or a `lastPassAtMs` that is not a whole number throws. |
| `backupNoticeReason(type, data)` | The reason a `notifications` row gives (`"erase_request"`, ..., `"backup_deleted"`; `"unknown_removal"` for a removal whose reason this build does not know (Amendment 12b)), or `undefined` for a row that is not a backup notice. |
| `backupStopWords(reason, device, folder)` | Core's words for a stopped backup (the six lines of Amendment 12, final, and 12b's seventh, `unknown_removal`); an unknown reason throws. |
| `backupAgainAction()` | `"Back up again"`. |

### UniFFI

Counts are the `uniffi_beebeeb_uniffi_fn_*` and `uniffi_beebeeb_uniffi_checksum_*`
symbols the built library exports (`nm -D --defined-only` over the debug
`libbeebeeb_uniffi.so` of the base tree and of the head tree; these are the
symbols `uniffi-bindgen` writes into `beebeeb_uniffiFFI.h`; the base count
equals the v0.2.1 header count, 608), and `comm` over the sorted symbols.

- base (`v0.2.1`): 608 symbols
- head: 616 symbols
- **removed: 0**
- **added: 8** (4 functions, each with its checksum)

| Function | What |
| --- | --- |
| `backup_stop(notices, last_pass_at_ms, listing)` | `throws -> [BackupStopped]` (`category` key, `reason`); `notices` are `BackupNoticeRow { kind, data_json, created_at_ms }` (another kind is skipped, data that is not JSON reads as `null`); `listing` is `BackupStopListing { device_folder_id, device_folder_live, folders: [BackupStopFolder { category, category_folder_id, category_folder_live }] }`; an unknown category key or an id that is not a UUID is `InvalidInput` |
| `backup_notice_reason(kind, data_json)` | `String?`: the reason a row gives, or none for a row that is not a backup notice |
| `backup_stop_words(reason, device, folder)` | `throws -> String`: the words; an unknown reason is `InvalidInput` |
| `backup_again_action()` | `"Back up again"` |

The rebuild's clock (LD-0123) has no binding: `records_from_remote` had none in
v0.2.1 (spec §4.4 lists none); desktop and the CLI call it from Rust.

The committed `beebeeb-uniffi/bindings/` copy is regenerated by `build-ios.sh`
/ `build-android.sh` on the platform rung; this branch does not commit it.

### Rust (rustdoc JSON, private items included)

rustdoc JSON (`RUSTC_BOOTSTRAP=1 cargo rustdoc -p <crate> --lib -- -Z
unstable-options --output-format json --document-private-items`, pinned
1.96.0) of `v0.2.1` and of this branch, each item keyed by its path, ids
replaced by the paths they point to, docs, spans and child lists left out,
blanket and auto-trait impl members skipped:

| Crate | Added | Removed | Changed |
| --- | --- | --- | --- |
| `beebeeb_core` | 186 | 0 | 1 (private) |
| `beebeeb_types` | 84 | 0 | 0 |
| `beebeeb_uniffi` | 242 | 0 | 0 |
| `beebeeb_wasm` | 85 | 0 | 0 |
| `beebeeb_backup` | 0 | 0 | 0 |

The one changed item is the private helper `backup::rebuild::newest_copy`,
which takes the clock now; no public item changed. `records_from_remote` keeps
its v0.2.1 signature (it applies `RebuildClock::UNKNOWN`, the 10-minute
floor); the clock goes through the new `records_from_remote_with_clock`. The
instrument's self-test sees one removal, one retype and one addition, and 0/0/0
on identical input.

## Backup first-pass baseline and pass gate exports (LD-0121, Amendment 12c)

LD-0121, spec `2026-11-06-backup-from-source-design.md` Amendment 12c (Guus,
2026-11-07 20:45): the first pass's baseline and the pass gate when the
notices could not be read. Base: tag `v0.2.2` (`2d89adc1e2e3`). Additive only:
nothing in v0.2.2 is renamed, retyped or removed.

### WASM

Counted from source: the `js_name = …` names in `beebeeb-wasm/src` of the
v0.2.2 tree and of this branch, with `comm` over the sorted names. The
generated `.d.ts` is type-checked by CI's WASM JS surface job.

- base (`v0.2.2`): 149 names
- head: 152 names
- **removed: 0**
- **added: 3**

| Name | What |
| --- | --- |
| `backupFirstPassBaseline(setupAtMs?, legacyLastBackupMs?)` | The `lastPassAtMs` of a device with none under the new engine: the setup time, or an upgraded device's last old-engine backup; with both, the earlier; with neither, 0. A value that is not a whole number of milliseconds throws. |
| `backupPassGate(noticesFetchOk, notices, lastPassAtMs, listing)` | `{outcome: "run", stopped: [{category, reason}]}` (as `backupStop`), or `{outcome: "check_failed"}` when the notices could not be read: upload nothing, turn nothing off, keep `lastPassAtMs`, retry next pass. `notices` is not read when the fetch failed. |
| `backupCheckFailedWords()` | "Couldn't check — will retry." |

### UniFFI

Counted from source: the `#[uniffi::export]` functions in `beebeeb-uniffi/src`
of both trees, with `comm` over the sorted names.

- base (`v0.2.2`): 108 functions
- head: 111 functions
- **removed: 0**
- **added: 3**

| Function | What |
| --- | --- |
| `backup_first_pass_baseline(setup_at_ms, legacy_last_backup_ms)` | `Int64`, as `backupFirstPassBaseline` |
| `backup_pass_gate(notices_fetch_ok, notices, last_pass_at_ms, listing)` | `throws -> BackupPassGate` (`Run { stopped }` or `CheckFailed`); the listing parses as for `backup_stop` |
| `backup_check_failed_words()` | "Couldn't check — will retry." |

### Rust (rustdoc JSON, private items included)

The same instrument as v0.2.2's PRs (each item keyed by its path, ids replaced
by the paths they point to, docs, spans, child lists and blanket/auto-trait impl
members left out), `v0.2.2` against this branch, pinned 1.96.0:

| Crate | Added | Removed | Changed |
| --- | --- | --- | --- |
| `beebeeb_core` | 37 | 0 | 0 |
| `beebeeb_types` | 0 | 0 | 0 |
| `beebeeb_uniffi` | 73 | 0 | 0 |
| `beebeeb_wasm` | 33 | 0 | 0 |
| `beebeeb_backup` | 0 | 0 | 0 |

## Backup notice overlap and acknowledged ids exports (LD-0121, Amendment 12d, v0.2.5)

LD-0121, spec `2026-11-06-backup-from-source-design.md` Amendment 12d (server
#415 review finding 1; Guus 2026-11-08 03:16, "Go w recommended"): a backup
pass reads the removal notices with a 10-minute overlap and remembers the
notice ids it acted on. Ships as core v0.2.5. Measured against tag `v0.2.3`
(`df93011`); tag `v0.2.4` (`1d1a335`, the zip 8 → 9 bump) changes no file
under `src/` (`git diff --name-only v0.2.3 v0.2.4 -- '*/src/*'` is empty), so
every count below holds against v0.2.4 too. Additive only: nothing in v0.2.4
is renamed, retyped or removed; `backup_stop` / `backup_pass_gate`
(`backupStop` / `backupPassGate`) keep their behaviour and are documented as
superseded.

### WASM

Counted from source: the `js_name = …` names in `beebeeb-wasm/src` of the
v0.2.3 tree and of this branch, with `comm` over the sorted names. The
generated `.d.ts` is type-checked by CI's WASM JS surface job.

- base (`v0.2.3`): 152 names
- head: 156 names
- **removed: 0**
- **added: 4**

| Name | What |
| --- | --- |
| `backupNoticeOverlapMs()` | 600000: how far before `lastPassAtMs` a notice still counts (a notice's `created_at` is the start of the server transaction that wrote it, not its commit). |
| `backupNoticesSince(lastPassAtMs)` | The `since` to send to `GET /api/v1/notifications` (inclusive, integer ms): `lastPassAtMs` minus the overlap, never below 0. A value that is not a whole number of milliseconds throws. |
| `backupStopV2(notices, lastPassAtMs, acknowledged, listing)` | `{stopped: [{category, reason}], acknowledged: [id]}`. A notice (`{id, type, data, created_at_ms}`) counts when it is after `lastPassAtMs` minus the overlap and its `id` is not in `acknowledged`; `acknowledged` in the answer replaces the stored set. An `id` that is not a non-empty string is no id (never acknowledged). `acknowledged` may be `undefined`/`null`; a non-string entry throws. |
| `backupPassGateV2(noticesFetchOk, notices, lastPassAtMs, acknowledged, listing)` | `{outcome: "run", stopped, acknowledged}` (as `backupStopV2`), or `{outcome: "check_failed"}` when the notices could not be read: keep both `lastPassAtMs` and the acknowledged set. |

### UniFFI

Counted from source: the free functions directly under a `#[uniffi::export]`
in `beebeeb-uniffi/src` of both trees, with `comm` over the sorted names (this
scan counts v0.2.3 as 110; v0.2.3's own file said 111 by a scanner not in the
repo; the delta is the same either way).

- base (`v0.2.3`): 110 functions
- head: 114 functions
- **removed: 0**
- **added: 4**

| Function | What |
| --- | --- |
| `backup_notice_overlap_ms()` | `Int64`, as `backupNoticeOverlapMs` |
| `backup_notices_since(last_pass_at_ms)` | `Int64`, as `backupNoticesSince` |
| `backup_stop_v2(notices, last_pass_at_ms, acknowledged, listing)` | `throws -> BackupStopOutcome` (`stopped`, `acknowledged`); rows are `BackupNoticeRowV2` (`id: String?`, `kind`, `data_json`, `created_at_ms`); the listing parses as for `backup_stop` |
| `backup_pass_gate_v2(notices_fetch_ok, notices, last_pass_at_ms, acknowledged, listing)` | `throws -> BackupPassGateV2` (`Run { stopped, acknowledged }` or `CheckFailed`) |

The committed Kotlin bindings under `bindings/` are not regenerated here (they
do not carry the v0.2.2/v0.2.3 backup functions either).

### Rust (rustdoc JSON, private items included)

Each item keyed by its path, ids replaced by the paths they point to, docs,
spans, child lists and blanket/auto-trait impl members left out; `v0.2.3`
against this branch, rustc 1.96.0 (`RUSTC_BOOTSTRAP=1`, separate target dirs
per tree). Seen red: with the inputs swapped it reports `beebeeb_core` 43
removed, and a head with `backup_stop`'s `last_pass_at_ms` retyped to `u64`
reports 1 changed.

| Crate | Added | Removed | Changed |
| --- | --- | --- | --- |
| `beebeeb_core` | 43 | 0 | 0 |
| `beebeeb_types` | 0 | 0 | 0 |
| `beebeeb_uniffi` | 124 | 0 | 0 |
| `beebeeb_wasm` | 18 | 0 | 0 |
| `beebeeb_backup` | 0 | 0 | 0 |

## Native share calls on the share flow (0.3.0)

The native share calls no longer build share bodies: core's `share_flow` builds every request, which
`beebeeb_api::FlowRequest` sends as built. 0 callers on web, mobile, desktop and cli `main` used the
changed exports.

### UniFFI

| Export | Before | Now |
| --- | --- | --- |
| `ShareServiceHandle.create_link` | `(file_id, wrapped_file_key, expires_in_hours: Option<i64>, passphrase: Option<String>) -> ShareData` | `(app_url, file_id, expires_in_hours: Option<u32>, max_opens: Option<u32>, passphrase: Option<SecretString>) -> CreatedLinkData`: Rust wraps the file key and seals the owner copies; no expiry unless one is given |
| `CreatedLinkData` | none | `{share_id, link: SecretString, display: SecretString}`: `link` carries the link key after `#key=`; `display`, the part before `#`, still names the link's token |
| `ShareData` | `{id, file_id, expires_at}` | removed |
| `ServiceError::ShareRefused { code }`, `ServiceErrorKind::ShareRefused` | none | a share the flow or the server refused; `code` is the share flow's code |

### Rust

| Item | Before | Now |
| --- | --- | --- |
| `beebeeb_api::FlowRequest` | none | `new(HttpRequest)`, `build(RequestBuilder)` (a step-up's confirm token goes in through the builder's `with_confirmation`), `max_response_bytes()`, `answer(Answer) -> HttpResponse` (any status) |
| `beebeeb_api::routes::invites` | `Create`, `create`, `Approve`, `approve`, `ActionResponse` | removed: `share_flow::member` builds the invite and the approval |
| `beebeeb_api::routes::shares` | `Create`, `create`, `CreateLink`, `create_link`; `Share.token` | removed: `share_flow::link` builds the link; no answer that `Share` reads carries a token |
| `beebeeb_api::routes::folder_links` | `Create`, `create` | removed: `share_flow::folder` builds the folder link |
| `Client::create_share_link` | `(file_id, wrapped_file_key, expires_in_hours, passphrase) -> shares::Share` | `(app_url, file_id, &LinkOptions) -> CreatedLink` |
| `Client::create_invite` | `(invites::Create) -> invites::Invite` | `(file_id, email, PeerKeyExpectation) -> InviteOutcome` |
| `Client::create_trusted_invite` | `(store, invites::Create, contact_id, presented_public_key, observed_at) -> invites::Invite` | `(store, file_id, email, contact_id, presented_public_key, observed_at) -> InviteOutcome`: sealed only for `presented_public_key` |
| `Client::approve_invite` | `(id, encrypted_file_key) -> ()` | `(invite_id, file_id, recipient_public_key_b64, PeerKeyExpectation) -> [u8; 32]`, the key sealed for |
| `Client::create_folder_link` | `(folder_links::Create) -> folder_links::Link` | `(FolderLinkInput, record_custody_seen) -> CreatedFolderLink` |
| `ShareServiceError` | `Client`, `Store`, `ContactKeyChanged` | adds `Flow(ShareFlowError)`, `KeyUnavailable` (a foreign item id) and `CustodyNotRecorded` |
| `beebeeb_client::shares::share_flow` | none | re-export of `beebeeb_core::share_flow` |

### Share refusals and link limits (0.3.0)

| Item | Before | Now |
| --- | --- | --- |
| `ShareFlowError::Forbidden { code: String }` | none | a 403 refusal: `code` is the server's code (`code`, else `error`: `sharing_paused`, `email_unverified`, `billing_read_only`, ...), or `forbidden` when the body names none (an older server's account-frozen 403 sends only a sentence; a newer one sends `account_frozen`). `code()` is `forbidden` |
| `ShareFlowError::from_status` | a 401 or 403 without a share refusal code was `Unauthorized` | a 401 is `Unauthorized`, a 403 is `Forbidden { code }` |
| `ShareFlowError::host_code` | none | the code a host shows: `Forbidden`'s `code`, else `code()` |
| `share_flow::link::CreateLink::on_response` (file links and bundles) | a 409 without a string `code` from the share refusals got a fresh token and was sent again | only the server's token collision (`error` `share token already exists — regenerate and retry`, or `token_taken`) is sent again, once; every other 409 is the flow's error, a refusal in `error` included |
| `share_flow::link::MAX_EXPIRES_IN_HOURS`, `MAX_OPENS` | none | `8760` (one year) and `i32::MAX`; `LinkOptions` (file links and bundles) and `FolderLinkInput` past them are `InvalidInput("expires in hours")` / `InvalidInput("max opens")` before any request |
| UniFFI `ServiceError` of `ShareServiceHandle.create_link` | a 403 was `Authentication` | `ShareRefused { code }` with the server's code |
| UniFFI `ShareFlowFfiError::Flow { code }`, the WASM share flows' `JsError` message | `ShareFlowError::code()` (`unauthorized` for a 403) | `ShareFlowError::host_code()` (a 403's own code) |

## Account step-up, server errors, contact keys and the store (0.3.0)

Rust only, and none of it was in a release: `beebeeb-api`, `beebeeb-client`, `beebeeb-store` and
`contact_keys` are new in 0.3.0, and `ServerError`'s two methods are additions. "Before" is this
release's earlier development state.

| Item | Before | Now |
| --- | --- | --- |
| `beebeeb_client::auth::AuthError::PasswordNotConfirmed` | none | the step-up did not confirm the password: a wrong password, or a 401 at `confirm-opaque-start` or `confirm-opaque-finish` while `GET /auth/me` still answers (a gone session is the 401 itself, reported expired once) |
| `ServerError::parse_coded_body(status, body)` | none | decodes a body whose code is in `code` and text in `error` (the account-delete routes); without a string `code` it decodes as `parse_body` |
| `ServerError::with_retry_after_header(value)` | none | takes the delay from a `Retry-After` header when the body names none |
| `beebeeb_api::Endpoint::is_step_up` | none | true for `confirm-opaque-start` and `confirm-opaque-finish`: their 401 emits no `SessionExpired` |
| `routes::account::TotpCode.code`, `routes::account::TotpSetupRequest.code` | `String`, `Option<String>` | `Zeroizing<String>`, `Option<Zeroizing<String>>` |
| `routes::auth::CodeRequest.code`, `routes::auth::TwoFactorRequest.code` and `.partial_token` | `String` | `Zeroizing<String>` |
| `proposed::EmailCodeSubmit.code` | `String` | `Zeroizing<String>` |
| `proposed::RecoveryComplete.email_verification_code` | `Option<String>` | `Option<Zeroizing<String>>` |
| `proposed::AuthenticatorChange.code` and `.secret` | `Option<String>` | `Option<Zeroizing<String>>` |
| `routes::onboarding::EmailVerify.code` | `String` | `Zeroizing<String>` |
| `routes::account::DeletionRequest.code` (`DeletionRequest` replaces `DeleteRequest`) | `DeleteRequest { password: String, totp_code: Option<String> }`, posted to `/api/v1/account/delete/request` | `Option<Zeroizing<String>>`, the second factor only: the password is proven by the step-up, and `request_deletion` posts to `/api/v1/auth/account/delete-request` |
| `routes::account::TotpSetup.secret`, `.qr_uri` and `.backup_codes` | `String`, `Option<String>`, `Vec<String>` | `Zeroizing<String>`, `Option<Zeroizing<String>>`, `Zeroizing<Vec<String>>` |
| `beebeeb_core::contact_keys::{safety_number, key_fingerprint, check_pin, PinCheck, SAFETY_NUMBER_ROUNDS}` and their `beebeeb_client::contacts` re-export (`PinCheck`, `check_pin`, `key_fingerprint`, `safety_number`) | public | removed; `contact_keys` keeps `normalize_email`. The safety number and fingerprint are `share_flow::safety`'s. The crate-private labels `KEY_FINGERPRINT_DOMAIN` and `SAFETY_NUMBER_DOMAIN` went with them |
| `beebeeb_store::StoreError::Database` | `rusqlite::Error` of `rusqlite` 0.32 | `rusqlite::Error` of `rusqlite` 0.41 (`libsqlite3-sys` 0.39) |

## Sign-in, account, passkey and share flow exports (0.2.7 and 0.2.8)

The sans-IO flows of `beebeeb_core` (`auth_flow`, `account_flows`, `signup_flow`, `recovery_flow`,
`passkey`, `share_flow`) and their bindings, as released in 0.2.8, newest first. They are separate from
the native service handles above: a flow returns an HTTP request and takes the answer, and the platform
owns the transport. The committed Swift and Kotlin bindings include them.

### Review hardening before v0.2.8: changed signatures, removed 0, added 0 exports

The full list is CHANGELOG `[0.2.8]` → "Changed". Exports whose signature changed:

- **WASM:** `passkeyParseRegistrationStart(answerJson, expectedRpId, allowLocalhost)`,
  `passkeyParseAssertionStart(answerJson, expectedRpId, allowLocalhost)`,
  `shareRebuildLink(appUrl, masterKey, ownerWrappedKey?, ownerWrappedToken?, wrappedFileKey)` (required), `shareRebuildBundleLink(appUrl, masterKey, ownerWrappedKey?, ownerWrappedToken?)`,
  `AccountFlow.changePassword(current, newPassword, recoveryCheckB64, x25519PublicB64, onboardingStatus,
  onboardingBody, breachCheck?)`; `new AuthStepUp(password, purpose?, cliCode?)` refuses a `cliCode` with another
  purpose. WASM keeps raw key bytes (its convention).
- **UniFFI:** `passkey_parse_registration_start` / `passkey_parse_assertion_start` (+ `expected_rp_id`,
  `allow_localhost`); `AccountFlowHandle::change_password` (+ `onboarding_status`, `onboarding_body`,
  `breach_check: Option<BreachCheckHandle>`); `StepUpFlow::new` refuses a `cli_code` with another purpose; keys as
  handles: `SignupCreatedFfi.master_key`, `RecoveredFfi::SignedIn.master_key`, `DeviceRequestEventFfi::Approved.master_key`,
  `ApprovalFlow::approve`, `MemberInviteFlow::new`, `share_approve_file_invite_request`, `share_open_member_file_key`,
  `CreateLinkFlow::new` / `bundle` (`BundleItemFfi.file_key`), `share_rebuild_link` (+ required `wrapped_file_key`), `share_rebuild_bundle_link`,
  `share_open_link_file_key`, `FolderShareFlow::new` / `link`, `CreateRequestFlow`, `share_rebuild_folder_link` and
  the file-request rebuild take or return `MasterKeyHandle` / `FileKeyHandle`.

### Share flows (0.2.8)

Desktop v2 B05b (Guus: every crypto and account flow lives in core). Person shares of a file and double-encrypted
file links move into core as `beebeeb_core::share_flow`, byte-identical to web (web's `share-wrap-kat` vectors and
the `x25519_share_key_exchange` vector are pinned in `share_flow::tests`). Measured against `main` at `e3eeb8b`.
Additive only, except `auth_flow::Method` gains `Delete` (a host that matches it exhaustively adds one arm).

#### WASM

Counted from source (unique `js_name = …` under `beebeeb-wasm/src`): base 187, head 193.

- **removed: 0**
- **added: 6**

| Name | What |
| --- | --- |
| `shareWrapKey(wrapKey, key)` / `shareUnwrapKey(wrapKey, wrapped)` | Web's `wrapKeyForShare` / `unwrapKeyFromShare`: `nonce(12) \|\| ct`, no AAD. |
| `ShareMemberInvite(itemId, isFolder, email, expectedPeerFingerprint, masterKey, fileKey)` (`expectedPeerFingerprint` required: 32 bytes, or empty = not compared) | `start()`, `onResponse(...)` → `{kind: "send"}` / `"shared"` / `"invited"` / `"awaiting_approval"` / `"peer_key_changed"` (B05e: the server key differs from `expectedPeerFingerprint`, nothing sealed; "share anyway" re-approves the carried key with the fingerprint of those bytes); `shared` and `peer_key_changed` carry `recipientPublicKey` (hex), the key sealed to / offered. A folder throws `invalid_input` (use `ShareFolderInvite`). |
| `shareApproveFileInviteRequest(inviteId, fileId, recipientPublicKeyB64, masterKey, fileKey, expectedPeerFingerprint)` (B05e) | `{request, recipientPublicKey}` (hex: the exact key sealed to). `expectedPeerFingerprint` required (32 bytes, or empty = not compared). Throws `peer_key_changed` on a different key. |
| `ShareFolderInvite(folderId, email, expectedPeerFingerprint, sharedFoldersWrite, custodySeen, custodyUnreadable, masterKey)` (B05c, B05e) | `start()` / `onResponse(...)` → `{kind: "send", request, markCustodySeen}` (persist the id BEFORE sending) / `"shared"` / `"invited"` / `"awaiting_approval"` / `"peer_key_changed"`. Throws `folder_key_unverified`, `folder_keys_unavailable`, `folder_needs_upgrade`, `folder_too_large`. |
| `ShareFolderInvite.link(folderId, appUrl, accessLevel, label?, expiresInHours?, capBytes?, maxOpens?, passphrase?, custodySeen, custodyUnreadable, masterKey)` (B05c) | Web's `createFolderLinkWithKeys`: same steps, ends `{kind: "link_created", shareId, link, display, accessLevel, passphraseProtected, keyVersion}`. |
| `shareSafetyNumber(masterKey, ownUserId, peerUserId, peerPublicKey)` (B05e) | `{digits, peerFingerprint}`: the 60-digit safety number (Signal numeric fingerprint v1, 5200 SHA-512 rounds per party, lower user id first) and SHA-256 of the peer key as hex. The own key is derived from the master key in core; `peerPublicKey` is the raw 32-byte key the share was sealed to (`recipientPublicKey` of the invite outcome). User ids are canonical lowercase UUIDs and must differ; keys with bit 255 set or of small order throw `invalid_input`. UniFFI: `share_safety_number(master_key, ...)` → `SafetyNumberFfi`. Vectors: `test-vectors/safety_number.json`. |
| `ShareCreateRequest(appUrl, title, description?, targetFolderId?, maxFiles?, maxTotalBytes?, expiresInSecs?, masterKey)` (B05c) | A file request (web `pages/file-request.tsx`): `start()`, `onResponse(...)` → `{id, link, display}`; `link` is `/r/{token}#{b64url(R_pub)}`. |
| `shareRebuildFolderLink(appUrl, masterKey, shareId, ownerWrappedKey?, ownerWrappedToken?, wrappedFolderKey?, passphraseProtected)` (B05c) | Web `rebuildFolderLinkUrl`: the owner's folder link, or `undefined`. UniFFI: `share_rebuild_folder_link`. |
| `fileRequestRebuildLink(appUrl, masterKey, token?, wrappedPrivateKey?, wrapNonce?)` (B05c) | Web `handleCopyExisting`: the request's link again, or `undefined`. |
| `shareCreateBundle(appUrl, fileIds, positions, fileKeys, masterKey, expiresInHours?, maxOpens?, passphrase?)` (B05c) | A `ShareCreateLink` over an ordered set of files (web's bundle branch); `fileKeys` is the 32-byte keys concatenated. |
| `ShareCreateLink(appUrl, fileId, masterKey, fileKey, expiresInHours?, maxOpens?, passphrase?)` | `start()`, `onResponse(...)` → `{kind: "send"}` (one retry on an untyped 409) / `{kind: "created", shareId, link, display}`. |
| `shareRebuildLink(appUrl, masterKey, ownerWrappedKey?, ownerWrappedToken?, wrappedFileKey)` (required), `shareRebuildBundleLink(appUrl, masterKey, ownerWrappedKey?, ownerWrappedToken?)` | Web's `buildShareLink`: the owner's link, or `undefined`. |
| `shareOpenMemberFileKey(masterKey, ownerPublicKey, fileId, sealed)` | The recipient side of a person share. |

#### UniFFI

- **removed: 0**
- **added:** objects `MemberInviteFlow`, `CreateLinkFlow`; enums `InviteStepFfi`, `LinkStepFfi`; error
  `ShareFlowFfiError::Flow { code }`; functions `share_approve_file_invite_request`, `share_open_member_file_key`,
  `share_rebuild_link`, `share_open_link_file_key`, `share_revoke_request`. Requests reuse `AuthHttpRequest`.
- **added (B05c):** object `FolderShareFlow` (constructor `new` = a folder invite, `link` = a folder link), enum
  `FolderStepFfi` (`Send` carries `mark_custody_seen`; `LinkCreated` carries `link` with `#key=` and `display`).
- **changed (B05e):** `share_safety_number(master_key, own_user_id, peer_user_id, peer_public_key)`; `MemberInviteFlow::new`, `FolderShareFlow::new` and `share_approve_file_invite_request` take a required `peer_key: PeerKeyExpectationFfi` (`Compared { fingerprint }` / `NotCompared`), and the approve function returns `SealedApprovalFfi { request, recipient_public_key }`; `InviteStepFfi` / `FolderStepFfi` gain `PeerKeyChanged { invite_id, recipient_public_key }` and `recipient_public_key` on `Shared` / `AwaitingApproval`.
- **added (B05c):** object `CreateRequestFlow`, record `CreatedRequestFfi`, functions `file_request_rebuild_link`,
  `file_request_close_request`; `CreateLinkFlow.bundle` constructor with record `BundleItemFfi`.

#### Rust

New module `beebeeb_core::share_flow` (`member`, `link`; B05c: `folder` with `folder::link`, `folder_keys`, `request`, `bundle`); `auth_flow::Method::Delete`
and (B05c) `Method::Put`, with their `account_flows` arms. `ShareFlowError::FolderInviteUnsupported` is gone (B05c):
four folder codes replace it. B05e: `share_flow::safety` (`safety_number(master, …)`, `key_fingerprint`), `share_flow::access::set_member_access_request(id, MemberPermission)`, `ShareFlowError::PeerKeyChanged` (`peer_key_changed`), `InviteOutcome::PeerKeyChanged` and the sealed `recipient_public_key` on `Shared` / `AwaitingApproval`, a required `PeerKeyExpectation` on `MemberInvite::start` / `FolderInviteInput.peer_key` / `approve_request` (the only public member seal; `seal_file_key_for_member` is `pub(crate)`) (which now returns `SealedApproval`), and `Method::Patch` with its `account_flows` arm.

### Acknowledge the phrase without confirming words

Additive. `acknowledge_phrase_saved` (core, on main) is now wrapped: WASM `WasmSignupCeremony.acknowledgePhraseSaved`,
`SignupFlowJs.acknowledgePhraseSaved`; UniFFI `SignupCeremonyHandle.acknowledge_phrase_saved`,
`SignupFlowHandle.acknowledge_phrase_saved`, `SignupServiceHandle.acknowledge_recovery_kit_saved`; Rust
`beebeeb_client::auth::SignupService::acknowledge_recovery_kit_saved`. Refused until the phrase was read; it wipes the phrase.

### Account, signup and recovery flows (0.2.8)

Desktop v2 B10b: server PR #422's routes wired into `account_flows` and `auth_flow`, and the bindings for B11's
`signup_flow` / `recovery_flow` (crypto rule 0). Measured against `main` at `e3eeb8b`.

**Not additive: 2 signatures change** (the server now asks for more). Both in Rust, UniFFI and WASM:
- `AccountFlow::delete_account(password)` → `delete_account(password, code?)`: it now calls
  `POST /auth/account/delete-request` (the server mails a link; nothing is scheduled), outcome `deletion_requested`.
- `AccountFlow::set_activity_logging(on)` → `set_activity_logging(on, password?)`: turning it off steps up inside.

#### WASM

- **removed: 0; changed: 2** (`AccountFlow.deleteAccount`, `AccountFlow.setActivityLogging`)
- **added:** classes `SignupFlow`, `PhraseRecovery`; functions `signupPolicyRequest`, `recoveryUnknownWordPositions`;
  methods `AccountFlow.regenerateBackupCodes`, `deleteConfirm`, `deleteCancel`; `AuthApproval.deny`, `onDenyResponse`.
- Outcome kinds added: `deletion_requested` (`link_expires_at`), `deletion_cancelled` (`not_restored`);
  `deletion_scheduled` gains `cancel_until`. Error codes added: `second_factor_required`, `link_invalid`,
  `confirmation_required`.

#### UniFFI

- **removed: 0; changed: 2** (`AccountFlowHandle.delete_account`, `set_activity_logging`; record
  `AccountFlowOutcome` gains `cancel_until`, `link_expires_at`, `not_restored`)
- **added:** objects `SignupFlowHandle`, `PhraseRecoveryHandle`; record `SignupCreatedFfi`; enum `RecoveredFfi`;
  error `SignupFlowFfiError::Flow { code, retry_after_secs }`; functions `signup_policy_request`,
  `recovery_unknown_word_positions`; methods `AccountFlowHandle.regenerate_backup_codes`, `delete_confirm`,
  `delete_cancel`; `ApprovalFlow.deny`, `on_deny_response`.

### Sign-in, step-up and device approval flows (0.2.8)

Desktop v2 B10 (`docs/superpowers/specs/2026-11-08-desktop-v2-design.md`, crypto review rule 0): the sign-in,
step-up and device-approval flows move into core. Additive only: nothing is renamed, retyped or removed. Measured
against `main` at `124389a` (v0.2.7).

#### WASM

- **removed: 0**
- **added: 4 classes** (`js_name` count +4)

| Name | What |
| --- | --- |
| `AuthSignIn(email, password)` | `start()`, `onResponse(status, body, retryAfter?)` → `{kind: "send", request}` / `{kind: "signed_in", sessionToken}` / `{kind: "second_factor"}`; `verifyRequest(code)`, `onVerifyResponse(...)` → session token. |
| `AuthStepUp(password, purpose?, cliCode?)` | `start()`, `onResponse(...)` → `{kind: "send"}` / `{kind: "confirmed"}`; `attachConfirmToken(path, body)` → the consuming request with `confirmToken`. |
| `AuthDeviceRequest()` | `initFrame(deviceName?, client, version, os)`, `onFrame(text)` → `{kind: "waiting", userCode, verificationUri, expiresIn}` / `{kind: "approved", sessionToken, masterKey}`. |
| `AuthApproval(code)` | `start()`, `onLookupResponse(...)` → facts, `codeMatches(typed)`, `approve(typed, password, masterKey)`, `onResponse(...)` → `{kind: "send"}` / `{kind: "approved"}`. |

Errors throw `JsError(code)`: `invalid_credentials`, `wrong_code`, `rate_limited:<secs>`, `account_deleted`,
`opaque_unavailable`, `request_not_found`, `already_handled`, `expired`, `denied`, `keys_did_not_arrive`, …

#### UniFFI

- **removed: 0**
- **added:** objects `SignInFlow`, `StepUpFlow`, `DeviceRequestFlow`, `ApprovalFlow`; records `AuthHttpRequest`,
  `AuthHttpResponse`, `RequesterFactsFfi`; enums `SignInStepFfi`, `StepUpStepFfi`, `DeviceRequestEventFfi`,
  `ApproveStepFfi`; error `AuthFlowFfiError::Flow { code, retry_after_secs }`. Same shapes as WASM.

### Passkey vault (0.2.8)

B15 (desktop v2, passkeys; Guus 2026-11-08: the logic in core, only the platform call in each client). Measured
against `124389a` (v0.2.7). Additive only: nothing is renamed, retyped or removed.

#### WASM

Counted from source: the unique `js_name = …` names under `beebeeb-wasm/src` (`grep -o | sort -u | wc -l`).

- base (`124389a`): 156 names
- head: 162 names
- **removed: 0**
- **added: 6**

| Name | What |
| --- | --- |
| `passkeyPrfEvalInput()` | The 32-byte `prf.eval.first` web passes (`beebeeb.io/vault-wrap-key/v1`, zero-padded). |
| `passkeyWrapVaultKey(prfOutput, masterKey)` | The escrow blob `nonce(12) || ct(32) || tag(16)`; web's `encryptVaultBlob` format. |
| `passkeyUnwrapVaultKey(prfOutput, blob)` | The 32-byte vault key; throws on a wrong PRF output, a changed byte or a blob that is not 60 bytes. |
| `passkeyParseRegistrationStart(answerJson)` | `register-start`'s answer as `RegistrationStart` JSON. |
| `passkeyParseAssertionStart(answerJson)` | `login-start`'s answer as `AssertionStart` JSON. |
| `passkeyEscrowBody(credentialId, blob)` | The `vault-key-escrow` POST body. |

Web keeps its TS (`src/lib/passkey-vault.ts`) until a later web task switches; the vectors prove parity.

#### UniFFI

- **removed: 0**
- **added: 10** free functions (`passkey_prf_eval_input`, `passkey_hmac_secret_salt`, `passkey_wrap_vault_key`,
  `passkey_unwrap_vault_key` → `MasterKeyHandle` (no raw key crosses), `passkey_parse_registration_start`,
  `passkey_registration_finish_body`, `passkey_escrow_body`, `passkey_parse_assertion_start`,
  `passkey_assertion_finish_body`, `passkey_parse_escrow`).

#### Rust

New module `beebeeb_core::passkey` (`ceremony`, `flow`); no existing item changed.

## Archive exports (0.3.0)

List, preview and extract zip, tar, tgz and gz (spec `2026-11-07-core-archives-design.md` §5, §8, §9).
Every rule is core's (`beebeeb_core::archives`); the bindings convert. The old reader
(`beebeeb_core::archive`) and its three exports per binding are removed (a break; 0 callers in the
web, desktop, CLI and mobile app sources): see "Removed" below.

### WASM

Counts are the `export function` / `export class` names in the generated `beebeeb_wasm.d.ts`
(`wasm-pack build beebeeb-wasm --dev --no-opt`); this branch changes no other WASM source, so the base is
the head minus the names below.

- base: 177 names
- head: 183 names
- **removed: 0**
- **added: 6**

| Name | What |
| --- | --- |
| `new WasmArchiveSession(len, platform)` | A push session for an archive of `len` (bigint) bytes on `"native"`, `"browser"` or `"mobile_app"`. `step()` → `{kind: "need_bytes", start, end}` (answer with `supply(offset, bytes)`, then step again), `{kind: "listed"}`, `{kind: "refused", refusal, format, text}` or `{kind: "io", message}`. `releaseBefore(offset)`; `listing()` → `{format, entries, totals, protection, uses_zipcrypto, complete}`; `checkPassword(index, password)` → `need_bytes` / `accepted` / `wrong` / `damaged` (the entry's headers are damaged; reading it reports `corrupt`) / `not_needed` / `io`; `preview(input)` and `previewWithPlan(input, plan)` → the screen model; `plan(request)` → a `WasmExtractionPlan` or `{kind: "refused", refusal, text}`; `startExtraction(identity, plan, password?)` → a `WasmArchiveExtraction` (the session moves into it; later calls throw); `openEntry(index, password?)` → `need_bytes` / `{kind: "bytes", bytes}` (after its check passed) / `corrupt` / `wrong` / `skipped` / `too_large` / `io`. |
| `WasmExtractionPlan` | Core's plan, opaque, so the run uses it unedited: `kind` (`"planned"`), `view()` → `{target, nodes, skipped, renamed, totals, notices}`. |
| `WasmArchiveExtraction` | `step()` → `need_bytes`, `need_password`, `create_folder`, `file_begin`, `file_data` (`bytes`: a `Uint8Array`, not yet verified), `file_end` (verified: upload it), `file_skipped` (drop what was staged; a protected file whose password passed its check byte but failed its CRC is skipped once, asked for again with `need_password` and begun again under the same `node`), `progress` (with its `text`), `waiting` or `finished` (outcome, reason, counts, skipped, renamed, `text`). Reports: `supply`, `releaseBefore`, `folderCreated(node, id)`, `folderNameTaken(node)`, `uploadFinished(node, ok)`, `identitySeen({file_id, object_version_id})`, `runFailed(reason)`, `supplyPassword(password)` (taken only right after `need_password`; any other time it is dropped), `cancel()`; `preview(input)` while it runs and after. |
| `archiveText(key, args)` | Core's words: `{key, text, args}`; an unknown key throws. |
| `archiveCountLabel(n)` | `1,234`. |
| `archiveSizeLabel(bytes)` | `3.4 MB` (core's compact formatter, one decimal). |

Every 64-bit number crosses as a `bigint` and an absent field is `null`. A password becomes core's
zeroizing `ArchivePassword` as it enters. An unknown platform, word, destination, backup position,
selection or fail reason throws. `beebeeb-wasm/js-tests/archives.test.cjs` runs every fixture, word,
count and size of `test-vectors/archives_v1.json` through the module.

### UniFFI

Counts are the `uniffi_beebeeb_uniffi_fn_*` and `uniffi_beebeeb_uniffi_checksum_*` symbols in the
regenerated `beebeeb_uniffiFFI.h`, base (this branch's merge base header) against head, `comm` over
the sorted symbols.

- base: 974 symbols
- head: 982 symbols
- **removed: 0**
- **added: 8** (4 functions, each with its checksum)

| Function | What |
| --- | --- |
| `archive_text(key, args: [ArchiveTextArg])` | `throws -> ArchiveText` (`key`, `text`, `args`); an unknown key is `InvalidInput` |
| `archive_count_label(n)` / `archive_size_label(bytes)` | the count and size as the words show them |
| `archive_list(bytes, platform)` | `throws -> ArchiveListResult` (`listed { listing }` or `refused { refusal, text }`) for an archive already in memory (the vectors, a small attachment); a large archive is listed by range reads in the archive service |

Records and enums mirror core field for field: `ArchivePreviewModel` (`ArchivePreviewState`,
`ArchivePreviewRow`, `ArchivePreviewAction`, `ArchiveActionKind`), `ArchiveListing` (`ArchiveEntry`,
`ArchiveEntryKind`, `ArchiveCipher`, `ArchiveTime`, `ArchiveSkipReason`, `ArchiveTotals`,
`ArchiveProtection`, `ArchiveFormat`), `ArchiveRefusal`, `ExtractProgress`, `ExtractSummary`
(`ExtractOutcome`, `ExtractFailReason`, `ArchiveSkippedEntry`, `ArchiveRenamedEntry`) and `ArchiveText`.
#### The archive service (`ArchiveServiceHandle`)

`NativeClientHandle.archives(downloads, uploads, temp_root, platform)` → `ArchiveServiceHandle` over
`beebeeb_client::archives::ArchiveService` (`platform`: `"mobile_app"` on the phone). It needs the
application runtime (`unavailable` on the lightweight one) and one live service per `temp_root` (a second
is refused until the first is dropped). The service owns `temp_root`: at start it cancels the queued
uploads an earlier process left there and deletes their staged files; other files stay. The archive is
read by range (`DownloadService::read_range`, v1 and v2 through core's `RangeOpener`); each file is staged
0600 as `archive-<instance>-<run>-<node>.bbtmp`, enqueued on the upload queue only after its own check
passed, and deleted when its upload ends, the entry is skipped, or the run stops, fails or its service is
dropped (a dropped service stops its runs).

| Method | What |
| --- | --- |
| `open(file: DownloadData, name, parent_id)` | `throws ArchiveError -> u64`: starts listing; the listing arrives as a `model` event |
| `preview(archive_id, folder, selection)` | `throws -> ArchivePreviewModel` for one folder of the archive |
| `extract(archive_id, ArchiveExtractOptions, password?)` | `throws -> u64` (the extraction); `ArchiveError.Refused { reason, text }` when the planner refuses (nothing written); uploads follow the device's upload settings |
| `supply_password(extraction_id, password)` | answers a `model` event in `needs_password` (dropped if the run is not asking) |
| `open_entry(archive_id, index, password?)` | `throws -> bytes` after the entry's own check passed, up to the platform's in-memory budget |
| `cancel(extraction_id)` / `close(archive_id)` | stop a run (finished uploads stay) / close the archive and wipe its passwords |
| `observe()` | `ArchiveEventStreamHandle.next(timeout_ms) -> ArchiveEventData?` (`model`, `read_failed`, `finished`) |

New records and enums: `ArchiveExtractOptions` (`selection: [String]?`, `destination`,
`device_free_bytes`), `ArchiveDestination` (`next_to_archive`, `folder { parent_id }`),
`ArchiveEventData`, `ArchiveError`. A password crosses as a `SecretString` and becomes an
`ArchivePassword` at once.

### Removed: the old archive reader

The extension-based `beebeeb_core::archive` (`list_tar_entries`, `decompress_gzip`, `list_archive`) is
deleted with its exports. `git grep -c -E 'list_archive|decompress_gzip|listArchive|decompressGzip|list_tar_entries|listTarEntries|ArchiveEntryDto'`
on each client's `origin/main` (2026-11-08): web `src` 0, desktop 0, cli 0, mobile `src` 0 and its
hand-written native modules 0 (its 71 hits are the vendored generated binding copies, replaced when it
pins this release).

- WASM (`export function` / `export class` names in `beebeeb_wasm.d.ts`, base `52804a2` against
  head): 182 → 179, **removed: 3** (`list_tar_entries`, `decompress_gzip`, `list_archive`), added: 0.
- UniFFI (`fn` / `checksum` symbols in `beebeeb_uniffiFFI.h`, same base): 982 → 1000, **removed: 6**
  (`list_tar_entries`, `decompress_gzip`, `list_archive`, each with its checksum; the
  `ArchiveEntryDto` record goes with them), **added: 24** (the archive service: `nativeclienthandle_archives`,
  eight `archiveservicehandle_*` methods and `archiveeventstreamhandle_next`, each with its checksum,
  plus the two objects' `clone` / `free`).

## Rate-limit wait export (rate-limit-backoff)

Additive: removed 0, changed 0 signatures. `retryDecide` keeps its signature; its 429 delay now comes from this rule.

| WASM | Rust | Meaning |
|---|---|---|
| `rateLimitWaitMs(streak, retryAfterSeconds \| null, jitterPermille)` | `beebeeb_core::retry::rate_limit_wait_ms` | The client pause after a 429 in ms: a 2 s floor doubling per 429 in a row (cap 60 s), a longer `Retry-After` winning (cap 300 s), plus 0-25 % jitter from the permille sample. |

## Records exports

Additive: removed 0, changed 0 signatures. Small encrypted records that stay the same on every device of an account. What each
call promises and the loop an app writes are in `beebeeb-records/README.md`; Rust calls the crate itself. An id is a lower-case
hyphenated UUID and any other spelling is `bad_input`: an app looks its row up by that text. Errors are codes only.

| UniFFI | WASM | Meaning |
|---|---|---|
| `RecordsRun::new(account_id, product, device_id, master_key: MasterKeyHandle, merger: RecordsMerger, state)` | `new RecordsRun(accountId, product, deviceId, masterKey, merge, state?)` | One run. |
| `RecordsRun::next`, `answer(AuthHttpResponse)`, `failed`, `commit(state, rows)`, `stored` | `next()`, `answer(status, body, retryAfterSecs?)`, `failed()`, `commit(state, rows)`, `stored()`, `free()` | The steps `send`, `store`, `wait`, `done` and what the app says about them. |
| `records_new_id`, `records_max_body_bytes`, `records_row_waiting`, `records_behind` | `recordsNewId`, `recordsMaxBodyBytes`, `recordsRowWaiting`, `recordsBehind` | A new id, the longest body, "the account does not have this row yet", "this revision is new here". |
| `records_answer_emptied`, `records_start_over` | `recordsAnswerEmptied`, `recordsStartOver` | The answer after another device emptied the account; forget the account and keep the bodies. |
| `records_wipe_request`, `records_after_wipe` | `recordsWipeRequest`, `recordsAfterWipe` | Remove a product from the account (needs a step-up token) and what follows. The request comes with a state to store first (`RecordsWipe`). |

- **The merge function** runs inside `commit`. In Swift and Kotlin `RecordsMerger.merge` may throw, and in Kotlin also an exception
  that is not declared; an implementation that does not throw needs no `throws`. A throw, `nil` / `null` and (web) anything that is no
  `Uint8Array` all mean "cannot": the row waits. What was thrown is dropped unread, since it may hold a record.
- **Calling the run from the merge function** never blocks: UniFFI answers `wrong_order` (`next` says to wait a second), WASM throws.
- **Web rows** need all three fields: `body: null` is a delete, a missing `body` is refused.
- **Types that were there already:** `AuthHttpRequest` and `AuthHttpResponse` carry the confirm token and `Retry-After`; in WASM the
  request `body` is JSON text, unlike the `Auth*` classes, whose `body` is an object.
- **Rust:** `RunConfig.key` is an `Arc<RecordsKey>`, and `RecordsKey::from_bytes` takes the bytes of `deriveRecordsKey`. The two
  bindings keep their signatures.

## Product keys

Additive: removed 0, changed 0 signatures. The code of a product lives in its own crate and never gets the account master key: it
gets a key of its own, by its slug (`example` in the examples; `beebeeb_core::product_keys::is_product_slug`). There are two, and
neither opens anything of the other: the product key (HKDF `info` `beebeeb/product/<slug>/v1`), from which the product derives its
own keys, and the records key (`beebeeb/records/v1/<slug>`), which seals its records.

| Rust only (`beebeeb-uniffi/src/products.rs`, no symbol in Swift or Kotlin) | Meaning |
|---|---|
| `MasterKeyHandle::product_key(&self, slug: &str) -> Result<ProductKey, CryptoError>` | From a handle. `InvalidInput` for what is no slug and for a handle that was cleared. |
| `MasterKeyHandle::records_key(&self, product: &beebeeb_records::Product) -> Result<RecordsKey, CryptoError>` | The key that seals its records, for `RunConfig.key`. `InvalidInput` for a handle that was cleared. |
| `NativeClientHandle::client(&self) -> Arc<Client>`, `runtime(&self) -> ClientRuntime` | The client with its session and lock, and the runtime its calls run on. |
| `NativeClientHandle::product_key(&self, slug: &str) -> Result<ProductKey, ServiceError>` | For the account that is signed in. `SessionRequired`, `ScreenLocked` or `VaultClosed` and no key when nobody is or the app is locked. |
| `NativeClientHandle::records_key(&self, product: &beebeeb_records::Product) -> Result<RecordsKey, ServiceError>` | The same, for `RunConfig.key`. |
| `NativeClientHandle::person_session(&self) -> Result<Arc<Session>, ServiceError>` | For the calls a person drives. It holds the account key, so it is refused as `Client::session_key` is: `ScreenLocked`, `VaultClosed`, `SessionRequired`; `Unavailable` during a change of account. Asked for at every call, never kept. |
| `NativeClientHandle::work_files(&self, folder_id: &str) -> Result<WorkFiles, ServiceError>` | The files of one folder for the work of a product, on a locked screen too. `VaultClosed`, `SessionRequired`, `InvalidInput`. |

| WASM | Rust | Meaning |
|---|---|---|
| `deriveProductKey(masterKey, slug): Uint8Array` | `derive_product_key_for` | The 32-byte product key. Throws `bad_input`. |
| `deriveRecordsKey(masterKey, slug): Uint8Array` | `derive_records_key` | The 32-byte records key, for `RecordsKey::from_bytes` in the product's own module. Throws `bad_input`. |

- **Raw bytes on the web.** Two wasm modules share no memory, so these two exports return key bytes. A product's module gets no
  more than its own key. This module wipes its copies when the call returns; the page wipes the array (`fill(0)`) once it was
  handed over, and the product's module wipes what it was given.
- **The files of a product's work** (`beebeeb_client::work_files`, Rust only and never to be exported): see the next section.
- **While the screen is locked** `NativeClientHandle` gives no key. A product that works behind the lock keeps the key it got before. For a session the app keeps itself, `lock_screen` locks the screen and `unlock_screen_platform_verified` opens it again, without a store.
- **Another account.** Read `generation()` before the key and compare it again before something made with the key is sent or
  stored. When it changed, drop the key and ask again.

## Two-factor codes (UniFFI feature `otp`)

Additive, and off by default: without the feature no symbol of it is in the library and `beebeeb-otp` is not linked. Build with
`BEEBEEB_OTP=1`. What each function promises, with every type, is in `beebeeb-otp/README.md`; Rust calls that crate itself. No
WASM export.

| UniFFI | Meaning |
|---|---|
| `otp_new_vault_key`, `otp_new_device_id`, `otp_default_options`, `otp_spaced`, `otp_check_backup_password` | What needs no vault. |
| `OtpNewCode::from_key`, `from_link`, `details`, `options`, `preview` | A code before it is saved. |
| `OtpScan::new`, `feed` | The camera: one code, or a long export in parts. |
| `otp_import_sources`, `otp_read_file`, `OtpImport::source`, `rows`, `skipped` | The files of other apps and our own backup file. |
| `OtpVault::open`, `otp_start_over`, `refresh`, `snapshot` | The encrypted file on the phone. |
| `OtpVault::codes_at`, `code_at`, `next_counter_code`, `setup_key`, `export_links` | Codes, the setup key to show, and all codes as links for another app. |
| `OtpVault::add`, `edit`, `set_favorite`, `set_tile`, `move_item`, `remember_site`, `use_earlier`, `clear_earlier`, `import` | Changing codes. |
| `OtpVault::add_group`, `rename_group`, `move_group`, `delete_group`, `set_group` | Groups. |
| `OtpVault::move_to_trash`, `restore`, `delete_forever`, `empty_trash`, `clean_trash`, `erase_all` | The Trash, and everything on this phone. |
| `OtpVault::make_backup`, `backup_saved`, `backup_state`, `account_risk` | The backup file. |
| `OtpVault::sync_state`, `sync_on`, `sync_off`, `sync_run`, `keep_after_emptied`, `remove_from_account_request`, `removed_from_account`, `OtpSyncRun::next` | Sync, with `AuthHttpRequest` and `AuthHttpResponse`. |
| `OtpVault::pass_run`, `forget_pass`, `OtpPassRun::next`, `OtpSnapshot.from_pass`, `pass_user_id` | The one-time codes the person keeps in Beebeeb Pass, to see and copy. |

- **Raw secrets on this surface.** The vault key crosses as bytes, because the app keeps it in the Keychain or the Keystore; setup
  keys, links, codes and passwords cross as text, because a person types or reads them. They are `SecretBytes` and `SecretString`,
  wiped in Rust and never in `Debug` or an error. The account master key does not cross: `sync_run`, `removed_from_account` and
  `pass_run` take a `MasterKeyHandle`.

## The files of a product's work, and sending an upload

Rust only: no symbol in Swift, Kotlin or WASM, and it stays that way, because `WorkFiles` works while the screen is locked.
Additive, but for one new error (`UploadServiceError::OutsideFolder`) and a new public field (`UploadRequest::in_process`).

| `beebeeb-client` | Meaning |
|---|---|
| `Client::send_transfer(&self, &TransferRequest) -> Result<ProductAnswer, ClientError>` | Sends one request of `UploadService::next_transfers` with its own headers and nothing of the session. Every status is an answer, a redirect too; an error means that none came (status 0 for `transfer_finished`). |
| `Client::send_transfer_for(&self, account_id: &str, &TransferRequest) -> Result<ProductAnswer, ClientError>` | The same for work of one account: `StaleAccount` when another is signed in. |
| `Transport::send_transfer(&self, TransferCall, max_response_bytes: usize) -> TransportFuture` | For a transport of one's own. Unless it is written, `TransportError::Configuration`. |
| `work_files::WorkFiles::new(client: Arc<Client>, folder_id: impl Into<String>) -> Result<WorkFiles, ClientError>` | One folder of the account that is signed in now; also `account_id()` and `folder_id()`. |
| `WorkFiles::record(&self, file_id: &str) -> Result<FileRecord, WorkFilesError>` | The record of a file in the folder. |
| `WorkFiles::list_page(&self, cursor: Option<&str>, limit: u16) -> Result<FileRecordPage, WorkFilesError>` | The folder, a page at a time. |
| `WorkFiles::open(&self, &DownloadService, file_id: &str) -> Result<WorkReader, WorkFilesError>` | The current version, for `read`; `WorkReader::file()` has its size and that of its pieces. |
| `WorkFiles::read(&self, &DownloadService, &mut WorkReader, Range<u64>) -> Result<Vec<u8>, WorkFilesError>` | Bytes of it. |
| `WorkFiles::put(&self, &UploadService, name: &str, mime_type: Option<String>, WorkSource, now_ms: i64) -> Result<WorkUpload, WorkFilesError>` | Queues a new file. `WorkUpload` has the `upload_id` and the `file_id`. |
| `WorkFiles::replace(&self, &UploadService, file_id: &str, WorkSource, now_ms: i64) -> Result<WorkUpload, WorkFilesError>` | Queues a new version; the file keeps its name and type. |
| `UploadRequest::in_process: bool` | This process sends the pieces itself. `WorkFiles::put` and `replace` set it, and `send_transfer` marks the upload of every piece it sends. A crate that queues with `enqueue_work` and sends itself sets it too: then it holds from the first piece that is handed out. |
| `UploadService::abandon(&self, file_id: &str) -> Result<(), UploadServiceError>` (async) | Ends the unfinished upload of a file here and at the server, also one that no queue on this device knows any more. A complete file stays as it is, a replaced one keeps its version. After an error: call it again. |
| `Store::claim_transfer_kind_after(&mut self, kind: &str, after_id: i64, now: i64, lease_until: i64) -> Result<Option<Transfer>>` (`beebeeb-store`) | The oldest one that was queued after `after_id`. |
| `BackgroundUploadPlanner::{has_ready_transfers, awaits, sender_gone}` (`beebeeb-transfer`) | What the queue asks of its planner for the rules below. |
| `WorkFiles::trash(&self, file_id: &str) -> Result<(), WorkFilesError>` | To the Trash. |

- **Outside the folder** is `WorkFilesError::OutsideFolder`, before a name or a byte is opened. A file that was moved away while
  its new version waited or went up ends that upload with `UploadServiceError::OutsideFolder` (from `next_transfers` or
  `transfer_finished`) and keeps the version it had.
- **A sender that breaks off.** Pieces that this process sends are handed out again when nobody can answer for them any more:
  at the first `next_transfers` of a new `UploadService`, or ten minutes after the last sign of life of that upload, but never
  one that `send_transfer` is still busy with. It is no failed attempt. Pieces that the queue of a phone's system sends keep
  their ticket over a restart. An answer to an old ticket is `TransferFinished::Ignored`, also when the upload began again or
  is over. One `UploadService` at a time for one store.
- **A session the server no longer has** (404 on the token or on a piece) is no failure: the upload begins again with the same
  `file_id`, and `next_transfers` or `transfer_finished` answers `UploadServiceError::SourceChangedRestarted`: drop what is left
  of that batch and call `next_transfers` again. After five times the next 404 fails the upload.
- **An upload that waits** for an answer or for its next try no longer holds up those behind it. `next_transfers` gives an
  empty list only when every upload waits.
- **Answers at the same time.** `next_transfers`, `transfer_finished` and every cancel of one `UploadService` take its plan
  lock: answers may be given side by side, each is taken in whole. A piece file is deleted only after the plan without it is
  saved. At a start, a missing file of a piece that was on its way begins that piece's upload again.
- **The saved state** of an upload is core's own. Nobody else reads or writes it.
- **One run.** After a sign-out or another sign-in every call answers `StaleAccount`: make a new `WorkFiles`.
- **The files on the disk.** The pieces and the file that goes up are read while the device is locked too, so an iOS app keeps
  them under a protection class that allows it.

## Account sign-in exports

Additive: removed 0, changed 0 signatures. Signing in on the account page in the browser, or with a device that is signed in.
The flow and its rules are `beebeeb_core::auth_flow::account_signin`; the app sends each request and hands the answer back. The
`/oauth/...` requests are forms without a session (`form_body` / `form`, with `content_type` / `contentType`), the approver's
are JSON with it. Never log a code, a QR text, a token, a key or a callback address.

| UniFFI | WASM | Meaning |
|---|---|---|
| `AccountSignInFlow::new(client_id, device_name, device_kind, version, redirect_uri, account_origin = None)`, `start`, `on_started(AuthHttpResponse)` | `new WasmSignIn(clientId, deviceName, deviceKind, version, redirectUri?, accountOrigin?)`, `start()`, `onStarted(status, body, retryAfterSecs?)` | The request, and what to show: the QR text, the 12-character code and, with a return address, the address to open. |
| `poll`, `on_token(AuthHttpResponse)` | `poll()`, `onToken(status, body, retryAfterSecs?)`, `takeAccountKey()` | Ask how it stands: `waiting`, `done` or `ended` (`denied`, `wrong_code`, `product_off`, `expired`, `failed`). |
| `finish_redirect(callback_url)` | `finishRedirect(callbackUrl)` | The browser came back: the request to send, then `on_token`. |
| `suspend(seal_key)`, `AccountSignInFlow::resume(blob, seal_key)` | `suspend(sealKey)`, `WasmSignIn.resume(blob, sealKey)` | Keep a sign-in while the browser is open, sealed under a 32-byte key of the app. |
| `AccountApprovalFlow::from_scan`, `from_typed`, `from_authorize_url`, `start`, `on_response`, `poll` | `WasmApproval.fromScan`, `fromTyped`, `fromAuthorizeUrl`, `start()`, `onResponse(status, body, retryAfterSecs?)`, `poll()`, `facts()` | Look a request up on a signed-in device: `send`, `wait_for_device`, `review`, `approved`, `ended`. |
| `approve(master_key: MasterKeyHandle, account_id)`, `approve_without_key(confirm_token, name)`, `deny(reason)`, `denied_redirect_to` | `approve(key: WasmAccountKey, accountId)`, `approveWithoutKey(confirmToken, name?)`, `deny(reason)`; `redirectTo` on `ended` | The answer of the person. After a refusal on the device that asks, or `product_off`, the address that takes the browser back to the app. An error after `approve` brings the review back; an error after `deny`: call it again. |
| `cancel` | `cancel()` | Wipe the copy of the account key that `approve` keeps until its answer is in, and go back to the review. For a request without an answer, and on leave, hide or lock. |
| `account_signin_is_device_revoked(status, body_json)` | | Whether the answer to a signed-in request says that this device was signed out. |

- **The account page.** `account_origin` / `accountOrigin` is a setting of the app: `https://host` or `https://host:port`, and `http`
  only for `localhost`, `127.0.0.1` and `[::1]`; without it `https://account.beebeeb.io`. Anything else is `invalid_input` at the
  start. An address to open on another page than `/authorize` there, or a `verification_uri` (where the code is typed) that is
  not exactly `/device` there, is `protocol` from `on_started`, and nothing is shown. This holds without a return address too:
  an app on a test server has to name its page.
- **Typed codes.** Any two groups of a code of 12 are `invalid_input`: they never pass for a Station code of 8. After an error or
  no answer while a typed code is checked, call `poll` again; the same code typed again is a second guess and ends the request.
  An error on the look-up ends the object: begin again with the same QR or code, nothing was guessed yet. `protocol` ends it too;
  once the look-up was answered, a typed code is used up then and the new device has to show another.
- **`device_kind` / `deviceKind`** is one of `web`, `extension`, `desktop` (a Mac or Windows app too), `ios`, `android`, `cli`, `app`;
  the server refuses the start with any other.
- **Coming back from the browser.** Another app can open the same return address. `invalid_input` means that the callback is
  not this sign-in's, or came twice: nothing changed, keep the sign-in. A refusal is not an error of `finish_redirect`: it gives
  the ordinary poll and the server's answer ends the sign-in with `denied`. `wrong_state` means that the sign-in is over.
- **`device_revoked`** is an error of the approver's calls only (`AccountSigninFfiError.DeviceRevoked`), whose requests carry the
  session of this device.
- **WASM, device link v3:** `WasmNewDeviceLink.qrPayloadV3()` and `openScanned(approverKey, nonce, ciphertext)`,
  `new WasmScannedLink(scanned)` with `handoffId`, `deviceName` and `seal(key, relayedPublic, relayedDeviceName)`,
  `WasmTypedApproval.sealWithAccountKey(key)`, `WasmAccountKeyMaterial.answerApprovalKeyProof(...)`.
- **WASM, `WasmAccountKey`:** the master key as an object without a way to read its bytes: `fromPasswordCopy`, `fromPhrase`,
  `fromPasskey`, `toPasswordCopy`, `answerApprovalKeyProof`, `answerSessionKeyProof`, `msLeft`, `free`. It works for ten minutes.

## Deleting an account whose plan renews through a store

Additive in the bindings: removed 0, changed 0 calls. One new error case and code, sent only when the server answers
`can_continue: true` with `managed_by_apple`, `managed_by_google` or `managed_by_store` in `error` or `code`: UniFFI `ServiceError.StoreRenewalUnconfirmed`, and the flow code
`store_renewal_unconfirmed` (UniFFI `AccountFlowFfiError.Failed`, WASM thrown string). It means: tell the person, and
when they go on send the request again with the store renewal known. That gets past this refusal; others can follow
(a missing second factor, a deletion already scheduled), so keep the store renewal known on the tries after it.

| Surface | Call |
|---|---|
| WASM | `AccountFlow.deleteAccount(password, code?, storeRenewalKnown?)` |
| UniFFI | `AccountFlowHandle.delete_account_knowing_store_renewal(password, code)`, `AuthServiceHandle.request_account_deletion_knowing_store_renewal(password, authenticator_code)` |
| Rust | `AccountFlow::delete_account_with`, `Client::request_account_deletion_with`, `beebeeb_account::delete::{request_delete, delete_account_with}` with `DeleteOptions` |

Changed in Rust: `beebeeb_account::delete::request_delete` takes `DeleteOptions` and fails with `DeleteRefused`;
`beebeeb_api::routes::account::DeletionRequest` has a new field `store_renewal_known`.

## The live socket's rules

Additive: removed 0, changed 0 signatures. For an app that has its own socket for `GET /api/v1/live`; no network, clock or timer inside. An app
on `beebeeb-client` has `Client::product_live`. How to drive it is in the comments of `beebeeb-uniffi/src/live_rules.rs`.

| UniFFI | Meaning |
|---|---|
| `LiveRules::new`, `reset` | One connection that is kept open; what failed before says nothing any more. |
| `LiveRules::request(products, device_id, idle)` | The address to open, how long silence may last and the longest frame. |
| `LiveRules::read_frame(text)` | The kind and data of a signal, and the text that acknowledges a `wake`. |
| `LiveRules::closed`, `silent`, `refused` | What follows from the end of a socket: `LiveNextFfi`. |

## The account wishes: keys, sign-in, recovery and account settings

Changed:
- `offers_merge` (new argument `provider`, also in wasm)
- `AccountFlowFfiError.Failed { code, retry_after_secs, store }`
- `AccountFlowHandle.resume(status, body_text, retry_after_secs = none)`
- `AuthHttpRequest.capabilities`
- `RecoveredFfi.SecondFactor`
- `DeviceRequestEventFfi.Approved.approved_by` (a Swift pattern on this case needs a third value)
- `RequesterFactsFfi.{client_version, unusual_place, same_network}`
- the new fields of `AccountFlowOutcome`: others_ended, link_valid, link_state, scheduled, email_masked, store_subscription_active, live_items, verified, due_at, cancellable, cancel_at

New, keys:
- `MasterKeyHandle.{seal_for_device, open_device_seal, x25519_public_key, is_same_key}`
- `is_master_key_word`, `app_pin_hash`, `app_pin_matches`, `app_pin_wait_ms`
- `password_wrap_request`, `password_wrap_open`, `PasswordWrapFlow`, `KeyProofFlow`

New, signing in and approving:
- `PasskeyStepUpFlow`, `take_confirm_token`, `attach_confirm_token_to`, `auth_can_submit`
- `device_socket_path`, `is_device_request_qr`, `masked_address`, `ApprovalFlow.on_unanswered`
- `device_received_frame` (wasm `AuthDeviceRequest.receivedFrame()`): send it once `DeviceRequestFlow.on_frame` gave `Approved`.
  A `DeviceRequestFlow` goes on over a new socket: send `init_frame` again from the same object; `Waiting` can come more than once
- `passkey_assertion_options_json`, `passkey_assertion_finish_from_json`, `passkey_open_from_json`, `session_answer_meaning`

New, sign-up and recovery:
- `signup_policy_parse`, `SignupFlowHandle.{check_password, set_hardware_id, on_register_unanswered}`
- `PhraseRecoveryHandle.{on_finalize_unanswered, verify_request, on_verify_response}`
- `SetPasswordFlowHandle`, `SetPasswordDoneFfi`

New, account:
- `AccountFlowHandle.{change_password_wrapped, resend_email_code, revoke_device, delete_resend, deletion_state, delete_link_info, erase_request, erase_status, erase_cancel, cancel_subscription}`, `security_checks`
