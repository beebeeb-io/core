# Core: agent notes (moved detail)

The detail that used to sit in `CLAUDE.md`, moved verbatim by the instruction diet (token plan task 12).
`CLAUDE.md` keeps the commands, the truth lines, the module map and the traps; each section below is
named there by a pointer line. This is the crypto and wire-format reference: read the section you need, not the whole file.

## Key types

- `MasterKey` — 32 bytes, NOT Clone, zeroized on drop. Created from password (Argon2id) or master key.
- `FileKey` — 32 bytes, per-file via HKDF. `derive_file_key(master_key, file_id)`. `EncryptedBlob` — cipher_suite + nonce (Vec<u8>) + ciphertext (Vec<u8>).
- Owner per-file key conventions (SF-0002): `kdf::owner_file_key_for_name` tries the **string** id, then the legacy **binary** 16-byte UUID, then the read-only **upper_repair** (`UPPERCASE(id)`) convention, and reports which one won; `kdf::owner_file_key_for_content` does the same per content version from that version's first chunk frame. The shared readers (`decrypt_name_metadata`, `decrypt_file_metadata`, `decrypt_name_with_mime`) stay two-convention (string, then binary) — only the resolvers know `upper_repair`. A file is READ-ONLY if EITHER its name or ANY version reports `UpperRepair` — no rename, no new version, edits become a new file. Core never writes under it and never migrates a row.
- Item id classes (task 2275, L12): `item_id::new_foreign_item_id()` mints a foreign (**F**) id — RFC 9562 UUID **v8**, RFC 4122 variant, 122 CSPRNG bits, canonical lowercase hyphenated text; `item_id::is_foreign_item_id` / `item_id::item_class` classify, and every other canonical UUID is an owner (**O**) id. Any other text form (uppercase, braced, unhyphenated) is `InvalidInput` — never treated as an owner id. F ids are never derived: their key comes from an L8 owner envelope or an L7 child wrap that also authenticates the name; O ids never use those envelopes/wraps. `owned_keys::resolve_owned_key` returns the key, its `KeyOrigin`, the resolved name and — only for a writable row — a `WriteTarget` (id + key + chunk-format pin). `DerivedUpperRepair` rows and 2236 request rows have **no** `WriteTarget` (read-only). `item_id::NewItemId` is minted by core only; new-row sealers are `*_for_new_item`, replacements `*_for_target`. L14: `owned_keys::child_wrap_matches` compares the opened wrap key in constant time.
- `encrypt_chunk(key, plaintext)` / `decrypt_chunk(key, blob)` — generic AES-256-GCM, NO associated data (key wrap, search shards). **Not for file content** (goes through `chunk_stream`) — **and not for names, thumbnails or file notes** (purpose subkeys: `encrypt_name*`/`decrypt_file_metadata`, `encrypt_thumbnail[_for]`/`decrypt_thumbnail`, `encrypt_note[_for]`/`decrypt_note`).

## Shared folder key id (`folder_key.rs`)

`folder_key::folder_key_id(folder_key) -> [u8; 32]` = HKDF-SHA256(ikm = folder key, salt = none, info = `b"beebeeb/folder-key-id/v1"`). One-way id so a server can compare folder keys without learning them. Not secret, must NEVER be used as a key; a new derivation gets a new info string (`v2`), never a change to this one. Exports: WASM `folder_key_id(Uint8Array)`, UniFFI `folder_key_id(Vec<u8>)` — both refuse non-32-byte keys. Vector: `folder_key_id` in `test-vectors/vectors.json` under the `test_vectors_v2` drift guard.

## Streaming chunk primitive (`chunk_stream.rs`)

`ChunkEncryptor` / `ChunkDecryptor` are the ONE shared chunk encrypt/decrypt loop for every client (cli, desktop, mobile/UniFFI, web/WASM) — no client re-implements it. Generic-free; `Send`; core stays synchronous (no tokio).

- Pull (native): `ChunkEncryptor::from_reader(...)` — peak memory ≈ one chunk. Push (WASM): `for_push[_with_chunk_size]` + `push_chunk`; `ChunkDecryptor::for_push` + `push_frame` mirrors it. `file_key` derived ONCE in the constructor, `ZeroizeOnDrop`.
- **Chunk-size cap:** `MAX_CHUNK_SIZE = 256 MiB`; the `*_with_chunk_size` constructors reject anything above (hostile server-dictated size → client OOM guard).
- **`finish()` integrity guard:** requires `emitted == chunk_count` AND `running_ciphertext == file_size + 28*chunk_count`. Detects a SHRUNK source; a GROWN source is caught one level up in `file_encrypt::encrypt_file_to_chunks`, which re-stats the input after `finish()`. Silent truncation is a return-typed error on every client.
- **Wire format:** `nonce(12) || ciphertext || tag(16)`, fresh random nonce per chunk. New versions are written as **v2** (`WRITE_FORMAT`); every reader still reads v1 and v2.
- `file_encrypt::encrypt_file_to_chunks` DELEGATES to `ChunkEncryptor`; `tests/chunk_stream_parity.rs` enforces identical chunk plan + WRITE_FORMAT stream.
- The three legacy decrypt functions (`encrypt::decrypt_chunks_to_file`, `encrypt::decrypt_contiguous_to_file`, `file_encrypt::decrypt_chunks_to_file`) are disk/legacy paths, NOT superseded; ALL write to a sibling `.tmp` and `rename` onto the final path only on full success — no partial plaintext survives a failed decrypt.
- **WASM binding:** `WasmChunkEncryptor` wraps the push form (JS slices the `File`); `pushChunk` returns the full frame; `finish()` runs the integrity guard. `WasmChunkDecryptor` (or `decrypt_chunk_frame` for random access) is required for web file content, not the generic `decrypt_chunk`.

**Resumed uploads:** `resume_policy(stored, writing)` → `SessionResume::ContinueSession` ONLY for `(Some(V1Legacy), V1Legacy)`; everything else (including a record that doesn't name its format) is `RestartWithFreshSession` — never PUT into the old session again; upload from chunk 0 into a new session. A client told to restart MUST first `POST /api/v1/files/{id}/upload/abandon` (or wait out the lease, default 3600 s) and only then init again; a 409 from that init means retry abandon/wait — never fall back to the old session. Clients persist `ChunkEncryptor::format()` next to the session id.

**The one v2 continuation:** `beebeeb_transfer::background` (OS background uploads) continues its OWN v2 session: the same upload session, `version_id` and counter, from the next unstaged chunk, through `BackgroundUploadPlanner::resume_encryptor[_with_file_key]` → `ChunkEncryptor::resume_v2_from_reader_with_file_key`. It is not a writer adopting an unrelated old session, so `resume_policy` is not asked. The planner continues only when the restored state carries the whole commitment (`format` 2, `version_id`, counter), the source identity matches the file on disk and `staged_plaintext_matches` (the chained plaintext hash of every staged chunk) holds; otherwise `restore` returns `AbandonAndRestart` and the client abandons and starts again from chunk 0. A staged frame is handed to the OS (`next_transfers`) only after `to_bytes` persisted the state naming it; `restore` deletes unrecorded frame files and re-stages those indices, which therefore never reached the server, so no index ever has two valid frames there. Pieces that the process sends itself (`UploadRecord::in_process`) go back to ready when their sender is gone (`BackgroundUploadPlanner::sender_gone`): the same staged frame under a new ticket, never a new seal. Never do that for pieces in the queue of an operating system, and never give a ticket out twice: tickets carry the attempt, how often the piece was sent again, and how often the upload began again. A committed chunk's file is deleted (`delete_committed`) only after the state without it was persisted.

**A session the server lost or refuses to finish** (`UploadService`, `restart_later`): a 404 on a chunk or `complete` more than an hour after the last sign of life records a restart and one counted try; a 404 within that hour, or a 409 "abandoned", fails as `ended_elsewhere` (a file deleted meanwhile never comes back by itself; a person's retry starts over). A 400, a `file_changed_during_upload` or a non-quota 413 on `complete`, or a 409 on a chunk of a run, records an uncounted restart, and the second such refusal fails. Any other 409 on `complete` keeps the finished upload. After a recorded restart the next run ends the old session, drops the saved completion and uploads from chunk 0 in a fresh session. A new file that `abandon` answers `not_uploading` after a completion was sent is already published: it is done, never sent again. `abandon` names the file, not the session: for a replacement ask the session's heartbeat first, or it can end another device's upload.

## Chunk format v2 — position binding (task 1908)

v1 frames had no AAD: within one file a malicious server could reorder/duplicate/drop/truncate/splice frames undetected. v2 = same frame layout, own subkey, AAD = position (STREAM; as in age/Tink):

```text
key = HKDF-SHA256(ikm = file_key, salt = none, info = "beebeeb/chunk/v2/key")
AAD = "beebeeb/chunk/v2"         16 bytes: domain tag + version
   || u32_be(len(file_id))       length prefix (injective encoding)
   || file_id                    exact bytes fed to derive_file_key (string UUID)
   || version_id                 12 bytes: the nonce of THIS upload's frame 0
   || u32_be(chunk_index)        0-based
   || u8(is_last)                1 on the final chunk only
```

- v2 frames never use the raw file key (key separation — no blob of another type opens as a v2 frame). `version_id` = frame 0's random 96-bit nonce (Guus's 1778 ruling: file VERSION id in the AAD). It is stored together with a positive monotonic counter in that version's encrypted metadata. Current reads require frame 0 to match; historical reads use the selected version's own metadata.
- No total count in the AAD — the last flag gives the same truncation guarantee. `file_id` is in the AAD although the key already binds it — defence in depth.
- **Mandatory pin:** every content reader REQUIRES `ExpectedChunkFormat` from the file's encrypted metadata via `decrypt_file_metadata[_with_key]` (refuses plaintext names; folders keep `decrypt_name_metadata`): `V2` = only v2 frames open; `Unrecorded` = frame 0 decides then LOCKS (residual: a server can still pass a no-AAD blob off as the whole file at position 0 — documented).
- **No v2 without a commitment** (Guus's ruling of 2026-11-07, "refuse v2 without commitment"): a v2 frame 0 opens only against the version commitment of the same record (`StreamOpener` rule 6, `RangeOpener`). Without one, a `V2` pin opens nothing and an `Unrecorded` pin opens v1 only; the refusal is `CoreError::InvalidInput`. No released core ever wrote v2, so only development and test files lack one. The commitment-less constructors (`for_push`, `from_reader`, `for_push_with_file_key`) therefore read legacy v1 only. `kdf::owner_file_key_for_content` probes keys with `frame0_authenticates`, which releases no plaintext.
- **Writers record the format** with `encrypt_name_with_chunk_format` (`recorded_for(enc.format())`); rename/replace carry forward the decrypted value — never record `chunk_format: 2` on a file id with v1 history (its new versions are v2 under the kept unrecorded pin and MUST carry the version commitment), never drop a recorded 2; unknown recorded values are errors, never fallback to detection.
- **Metadata sealing (names, thumbnails, notes):** name/thumb/note subkeys (`beebeeb/name/v1`, `beebeeb/thumb/v1`, `beebeeb/note/v1`) replace raw-key sealing; readers try the subkey then the legacy raw key; clients must NOT open names/thumbnails via `decrypt_metadata`/`decrypt_chunk`. ONE rule for content, names, thumbnails: `chunk_stream::chunk_format_for_pin(pin)` then `encrypt::metadata_seal_for(format)`. Deviation from the round-3 ruling is recorded in task 1908; both switches flip in ONE gated release. Thumbnails only via `encrypt_thumbnail[_for]`; notes only via `encrypt_note[_for]`/`decrypt_note`.
- **Photo preview (`photo_preview.rs`):** the BlurHash sealed under the thumbnail subkey with AAD `"beebeeb/preview/v1" || file id (16 bytes)`, padded to 65 bytes: `preview_sealed` is always 124 base64url characters. No legacy form, no raw-key fallback, and it is not sealed again on a rename, move or new version. `is_preview_sealed` is the shape check a server can do without a key.
- **Decrypt rules (`StreamOpener`):** frame i opens only at index i and (v2) under frame 0's version id; nothing may follow the last frame; `finish()`/EOF fails unless a v2 stream saw its last frame; zero frames is an error. Trial opens are safe (tag checked before keystream).
- **Random access:** `open_recorded_chunk(file_key, file_id, metadata, index, is_last, frame)` (and `open_version_chunk`) apply the record's commitment; the bindings' `decrypt_chunk_frame` takes the record. `open_chunk(file_key, file_id, version_id, index, is_last, format, frame)` is the primitive under them: the `version_id` must be the commitment's, never chunk 0's first 12 bytes (they could name an older complete upload).
- Generic no-AAD (`encrypt_chunk`/`decrypt_chunk`/`*_raw`, WASM `decrypt_chunks`) stays for key wrap, search shards, v1 content — never to SEAL a name/thumbnail/note under a per-file key.
- **Residual (decision 1912):** pre-switch legacy names/thumbnails under the same raw key as v1 content remain servable as content; old blobs cannot be retired by rewriting.

### Client adoption checklist (every client, before it ships on this core)

1. Read the content pin with `decrypt_file_metadata[_with_key]` (never `decrypt_name_metadata`, never a server field) and pass `chunk_format` to every content reader. The binding decryptors take that whole record: WASM `new WasmChunkDecryptor(masterKey, fileId, metadata)` / `fromFileKey(fileKey, fileId, metadata)`, UniFFI `ChunkDecryptorHandle::from_file` / `for_push` / `for_push_with_file_key_handle(…, metadata)`; `forVersion` / `for_version` / `for_version_with_file_key_handle` take its fields. A missing record or half a commitment is refused; a record with neither commitment field is legacy metadata and opens v1 content only (a `chunk_format: 2` record without one is refused, the ruling of 2026-11-07). The disk helpers (`MasterKeyHandle.decrypt_file`, legacy `decrypt_chunks_to_file` / `decrypt_contiguous_to_file` / `download_and_decrypt_file`) and the random-access `decrypt_chunk_frame` take the record too.
2. Take the chunk format from the pin (or a decryptor that opened chunk 0), never from a server value; a seeking reader passes the record, never chunk 0's first 12 bytes.
3. Call `finish()` after the last frame and DISCARD all plaintext on any `Err`. The one exception is a range session ("Range reads" below): it releases `RangeOpener`-authenticated frames of one recorded version, and only its own finish verdict makes anything whole.
4. Every new version uses v2. For a file with legacy unrecorded history, `with_recorded_pin` keeps the history's compatibility pin while the new version still writes v2. If authenticated metadata cannot be read, do not upload.
5. After frame 0, record its `version_id` and the next monotonic counter together with `chunk_format: 2`; on rename carry all three fields forward. A replace writes the new commitment atomically with the new version metadata.
6. Thumbnails/notes only through `encrypt_thumbnail[_for]` / `encrypt_note[_for]` / `decrypt_note`; names only through the `decrypt_name*` / `decrypt_*_metadata` readers. Notes: write with `encrypt_note_for(file_key, text, pin)`, read with `decrypt_note` — never `encrypt_metadata`/`encryptFilename`/`encrypt_chunk` for a note.
7. Resuming: ask `resume_policy(stored_format)` and obey it; persist the encryptor's format with the session id.

**Write policy:** `WRITE_FORMAT = ChunkFormat::V2`. The server refuses v1 writes only when its
default-off refusal flag is enabled. Until then, matching readers and uploaders still have to be
deployed together; v1 remains readable for legacy versions.

## Request-row content reader (`request_content.rs`) — task 2275 §15, 2326

`RequestContentReader` owns the request row's content key `C` (a `FileKey`, zeroized on drop), bound to the row's file id and to the chunk-format pin its name authenticated. `owned_keys::resolve_request_row[_detailed]` builds it; the bindings expose it as `WasmRequestContentReader` / `RequestContentReader` and hand out no key. `C` is decrypt-only — the anonymous uploader holds it, so nothing is ever sealed under it. The owner's rename goes through `seal_request_rename` / `sealRequestRename` (the §15 string key derived from the item id), and a request row has NO note sealer because notes are not writable on it.

- `decryptor()` returns a FRESH sequential `ChunkDecryptor` at chunk 0 on every call. Retry contract: discard EVERYTHING the failed attempt produced; never splice attempt 1's prefix with attempt 2's suffix (after a replace that splices two uploads of one id). The failed cursor is not poisoned (`open_next` does not advance `next_index` on an error), but the output must still be rebuilt from frame 0.
- `openFrame` / `open_frame` is the random-access path: one frame by index, no earlier frames (reorder within a file is caught by the AAD). Its `format` and `version_id`/`versionId` must come from the resolved row and the frame, never from a server field. A V2-pinned reader refuses a v1 `format` as an invalid input (`CoreError::InvalidInput` / `CryptoError::InvalidInput` / a JS exception) before touching the frame; an Unrecorded reader opens the same frame, so the pin is what refuses it, not the key.
- Pin risk is two-sided (see `rename.rs`): pin 2 on a v1 row makes it unreadable until it is renamed again with the correct pin; pin 0 on a v2 row drops the recorded 2 and turns frame-0 detection back on, so a server can serve the uploader's old no-AAD name blob under `C` as a one-frame v1 file. Callers always pass the pin from the resolver's `RenameTarget`.
- The reader's `Debug` prints the file id and pin only; the key has no accessor, and a `compile_fail` doctest pins that.

## WASM target gating

`beebeeb-core` builds for `wasm32-unknown-unknown`; `rusqlite` (fp_cache only) is gated to non-wasm (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` + `#[cfg(not(target_arch = "wasm32"))]` on `pub mod fp_cache;`). WASM JsValue returns serialize via typed `#[derive(Serialize)]` structs, not `Map`s.

## SQLite (`fp_cache`, `beebeeb-store`)

Both crates use `rusqlite` 0.41 with `default-features = false, features = ["bundled", "cache"]`: the bundled SQLite (3.54.1 through `libsqlite3-sys` 0.39.1) and the statement cache. Keep the defaults off: `ffi-sqlite-wasm-rs` only adds a second SQLite for wasm32, which the target gate never builds. One build holds one `links = "sqlite3"` package, so a `rusqlite` or `libsqlite3-sys` move here is a move for every consumer that links SQLite itself (its own `rusqlite`, or sqlx's SQLite driver; CHANGELOG 0.3.0, "Callers moving from 0.2.7 or 0.2.8"). `the_bundled_sqlite_is_at_least_3_54_0` (`beebeeb-store/tests/store_contract.rs`) fails below SQLite 3.54.0 (RUSTSEC-2026-0459).

## UniFFI handles (`beebeeb-uniffi`) — mobile/desktop

`ChunkEncryptorHandle` / `ChunkDecryptorHandle` wrap the primitive for Swift/Kotlin. Key derived IN CORE from a borrowed `&MasterKeyHandle` — raw key bytes never cross FFI. **Single-consumer contract:** a handle is an ordered cursor driven from ONE sequence; the `Mutex` is only UniFFI's Send+Sync backstop. `finish()` consumes the handle. Regenerating bindings: `build-ios.sh` / `build-android.sh`; grep the regenerated header for every new symbol before shipping (the 0426 12-symbol drift lesson).

### Folder-link handles (task 2237c)

Folder keys are random (`FileKeyHandle.generate`, OS CSPRNG), never derived from
the master key. Clients fetch permanent owner custody before minting a key.
`wrap_key` / `unwrap_key` keep keys in native handles: AES-256-GCM, no AAD,
`nonce(12) || ciphertext(48)`; unwrap rejects every plaintext length except 32.
`key_id` is core's one-way folder-key id, never the key itself.

`from_folder_link` combines the 32-byte URL fragment `K_c` and an optional
32-byte stretch with `combine_folder_link_key`. `from_folder_link_passphrase`
stretches with Argon2id v19 (256 MiB, 4 iterations, 2 lanes, 32 bytes), salt =
`SHA-256(UTF-8 token || "beebeeb-folder-link-passphrase-v1")[0..16]`, then combines.
Passphrases are NFC-normalized in core and empty strings are rejected. KDF
errors propagate; clients must never downgrade to an unprotected link. Argon2
uses a try-reserved explicit block buffer, zeroized on drop with argon2's
`zeroize` feature. Allocation failure returns a KDF error (OS process termination
cannot be caught).

L6 supersedes the original custody/owner-wrap rule. `wrap_folder_custody` /
`unwrap_folder_custody` derive a purpose key using HKDF-SHA256 (no salt, master
IKM), info = `beebeeb-folder-custody-v1` || folder-id bytes, and bind the same
bytes as AES-GCM AAD. Link owner recovery uses `beebeeb-link-owner-key-v1` ||
share-id bytes for K_c and `beebeeb-link-owner-token-v1` || share-id bytes for
token UTF-8. UniFFI takes canonical id strings as UTF-8. Never fall back to the
legacy file-key custody opener after authentication fails; an existing invite
may be opened separately for seeding only. MasterKeyHandle exposes these wraps
plus legacy `wrap_key` / `wrap_bytes` without exporting the master key.
WASM (2237b) exports the same wraps in the L7 byte style, wire = nonce(12) ||
ciphertext+tag, record id = the canonical id string as UTF-8:
`wrapFolderCustody` / `unwrapFolderCustody` (60-byte wire),
`wrapLinkOwnerKey` / `unwrapLinkOwnerKey`, `wrapLinkOwnerToken` /
`unwrapLinkOwnerToken`, and `deriveFolderLinkPassphraseStretch` (NFC + empty
refusal in core). They take the master key as 32 bytes like the other byte-key
exports; task 2254 moves them to handles. Pinned by
`beebeeb-wasm/js-tests/folder_owner_wraps.test.cjs` against vectors v10.

Unreleased vectors v10 include the original two families, an NFD-equality row,
and three purpose-wrap families. Python argon2-cffi/cryptography independently
produces all six; WebCrypto verifies the new purpose keys, AAD and ciphertext.
The core drift guard regenerates them. Owned secrets and scratch memory are
zeroized on success and error paths.

## Owner file-key adoption (L8)

`owned_keys::wrap_owner_file_key` / `unwrap_owner_file_key` use the KDF purpose helpers:
HKDF-SHA256(master, no salt, info = `beebeeb-owner-file-key-v1` || item ID UTF-8 bytes), with that exact context as AES-GCM AAD.
IDs use the same textual encoding as L6 custody, never the binary UUID encoding of L7.
Wire: nonce(12) || ciphertext+tag(48); the opener requires exactly 32 authenticated bytes.
The old owner-adoption entry points and generic opener are removed; `resolve_owned_key` reads only L8 owner wraps.
There is no legacy owner-wrap fallback (plan C L8: this flag-on format was never enabled in production).
UniFFI `MasterKeyHandle::wrap_owner_file_key` takes a `FileKeyHandle`; its opener returns a handle.
WASM `wrapOwnerFileKey` / `unwrapOwnerFileKey` follow the L6 byte-array API; client binding regeneration and core pin bumps follow in client PRs.
The independent Python generator is `test-vectors/tools/make_owner_file_key_vector.py`.

## Encrypted client metadata (`client_meta.rs`) — task 1922

Client-supplied free text (device hostname, session name/local path/remote path) is sealed under the
user's key; the server stores and returns only `bbcm1.` envelopes plus client-generated record keys.
- **Key:** one per user, `HKDF-SHA256(ikm = master, salt = none, info = "beebeeb/client-meta/v1/key")`, held as a `FileKey` and private to the module. `ClientMetaKey` is the opaque handle the bindings use; the derived key is never exported (a `FileKey` would also fit `encrypt_chunk`).
- **AAD:** `"beebeeb/client-meta/v1"` (22 bytes) `|| u32_be(36) || record_key` (lowercase hyphenated UUID) `|| u32_be(len(device_key)) || device_key` (36 bytes, or empty) `|| u8(field)`. `device_key` is empty for field 1 and required for fields 2-4; any other combination is `InvalidInput`.
- **Payload:** `u16_be(len) || UTF-8 || zeros` to `max(32, roundup(2 + len, 32))`; `len > 1024` is `InvalidInput` and `open` requires the exact padded length. Paths longer than 1024 bytes are shortened by `fit_for_seal` (last 1021 bytes on a char boundary behind `…`), never per client.
- **Envelope:** `"bbcm1." + base64url-no-pad(nonce(12) || ciphertext || tag(16))`, AES-256-GCM with a fresh `OsRng.try_fill_bytes` nonce (an RNG failure is an error, never a panic). Open matches the prefix case-sensitively, accepts at most 1452 chars, and requires 60..=1084 decoded bytes with `(len - 28) % 32 == 0`.
- **Field codes:** 1 device hostname, 2 session name, 3 session local path, 4 session remote path. Codes 5/6 stay reserved and are refused (`current_file`/`detail` are discarded from S1, never sealed).
- **Bindings:** WASM `ClientMetaKey` handle (`seal` / `open` / `openMany`; `field` is a checked `u32`, and UUID strings are parsed and re-rendered lowercase hyphenated) and UniFFI `MasterKeyHandle::seal_client_meta` / `open_client_meta` / `open_client_meta_many`. `fitForSeal` (WASM) / `fit_for_seal` (UniFFI) shorten a string before sealing. No free function takes the master key for this feature; the batch derives once and a bad row (null envelope, bad field/UUID/shape, failed open) is `ok: false` for that row only — a cleared key handle is an error for the whole call.
- **Residuals (accepted):** the server can replay an older envelope for the same record and field, or delete a field; both are display-only and a stateless viewer cannot detect them. The hostname is encrypted too, so admin/push see platform and client kind only.
- Vectors: `test-vectors/vectors.json` **version 13** carries `client_meta_device_hostname`, `client_meta_session_paths` and `client_meta_padding_buckets`, generated by the real seal path through the `cfg(test)` / `test-support` fixed-nonce seam and pinned by the `published_v2_vectors_match_core` drift guard plus the `cross_platform_vectors` consumer tests.

## Encrypted search index (`search_index.rs`)

Client-built, E2E-encrypted file-name search; the server is zero-knowledge, everything runs on-device, identically for every client. `tokenize(name)`: NFKD + accent-fold + separators + camelCase, dedup preserving order; keeps the full normalized name for substring fallback.
- `SearchIndex`: `build`, incremental `upsert`/`remove` (return the dirty bucket set), `query` (exact + prefix + substring).
- Sharding: `bucket = blake3(key)[..8] % num_shards` (`DEFAULT_NUM_SHARDS = 64`), pages ≤ 128 KB after encryption; `num_shards` fixed per index.
- Encryption: per-shard key `kdf::derive_search_index_key` (HKDF label `beebeeb-search-index-shard-v1`, distinct from the file-key label); `blob = nonce||ciphertext||tag` via `encrypt_chunk_raw`.
- Bindings: UniFFI `SearchIndexHandle` + WASM `WasmSearchIndex` (same surface, but every UniFFI method returns `Result`: a poisoned lock is `CryptoError::InvalidInput`, never a panic across FFI); sync helper `search_sync::diff_manifest` (`searchIndexSyncPlan`). Dependency: `unicode-normalization` (NFKD). WASM constructors accept at most 64 shards (zero still normalizes to one), matching `deriveSharedFolderIndexKey` buckets 0–63.
- Wiring: WEB is wired (task 0871). Follow-ups: mobile wiring; retiring `/api/v1/index` (Guus-gated, after web + mobile both cut over); Part A recursive in-app search.

## Device link (`device_link.rs`, `beebeeb-client::devices`)

A signed-in device (the approver) gives a new device the account key. Two paths, both one-shot, both over the server's opaque relay (one message per role, a second post denies the link):

- **QR path** (core `DeviceLinkQr::parse` + `seal_for_new_device`; WASM `scannedDeviceLinkName(scannedQr)` + `sealDeviceLink(masterKey, scannedQr, relayedPublic, relayedDeviceName, typedCode)`; UniFFI `DeviceServiceHandle::scanned_device_link_name(scanned_qr)` + `approve_device_link(id, scanned_qr, typed_code)`): the new device shows `QR_PAYLOAD_PREFIX` (`beebeeb-link:v2:`) + unpadded base64url(session id (16) ‖ fingerprint (32) ‖ canonical device name (UTF-8, 1 to 160 bytes)), the fingerprint being SHA-256 over a domain label and its one-time X25519 key. The approver passes the SCANNED TEXT; `parse` ignores surrounding ASCII white space and refuses anything else: another prefix (the unshipped `v1` too), a missing name, a name that is not UTF-8, too long or not in its `canonical_device_name` form. **The approver shows the scanned name (`DeviceLinkQr::device_name`), never the relay's**, and `seal_for_new_device` refuses a relayed name that differs from it before it seals (Guus's ruling of 2026-11-07, "bind the name into the QR now"); the client then denies the link (`DeviceError::DeviceNameChanged`, UniFFI `ServiceError::Authentication`, WASM `device_name_changed`). The seal also refuses a relayed key whose fingerprint differs. No host passes session, fingerprint or name bytes, and `from_parts` is gone. The QR seal's key and AAD are unchanged: the name is checked, not sealed. **The typed code gives no protection against key substitution here**: a server that swaps the key and also fills the "QR" from its own data holds the DH secret and can try all 2^40 codes offline against the sealed blob. A camera-less approver uses the typed path.
- **Typed-code path** (SPAKE2 over Ed25519, asymmetric: new device = A, approver = B): the approver starts (`TypedCodeApprover::start(code, sid, device_name)` sends `0x02 ‖ B`); the new device answers (`NewDeviceLink::answer_typed_code` sends `0x02 ‖ A ‖ r(16) ‖ Td(32)`); the approver confirms (`confirm` checks Td, then `ConfirmedTypedApproval::seal`) and seals `Tb(32) ‖ GCM(48)`; the new device checks Tb before it opens (`TypedCodeReceiver::open`). Key schedule, lv = u32_be length prefix:

  ```text
  ADa = SHA-256("beebeeb/device-link/pake-ada/v2" || lv(sid) || lv(r) || lv(canonical device name))
  TH  = SHA-256("beebeeb/device-link/pake-transcript/v2" || lv(sid) || lv(ADa) || lv(A) || lv(B))
  k_td, k_tb, k_payload = HKDF-SHA256(salt = TH, ikm = SPAKE2 key, info = …/pake-confirm/v2/new-device | …/pake-confirm/v2/approver | …/pake-seal/v2/key)
  Td = HMAC-SHA256(k_td, TH)    Tb = HMAC-SHA256(k_tb, TH)
  payload AAD = "beebeeb/device-link/pake-seal/v2" || sid || 0x01
  ```

  ADa is in the transcript, not the SPAKE2 identities, because the approver must start before it knows `r`. A wrong code, a relay that rewrote the device name, another session or a replayed message all fail at the approver's `confirm` (`CoreError::Decryption`, client `DeviceError::ConfirmationFailed`, WASM `confirmation_failed`, UniFFI `Authentication`); the client then denies the link (best effort), so the new device sees it end, and nothing is sealed. Malformed or small-order peer elements are refused before the exchange (`InvalidInput` / `malformed_answer`).
- **Device name:** `canonical_device_name` strips control characters, the actor-name strip table, ZWNJ and ZWJ, trims, and keeps at most 64 scalars and 160 bytes; an empty result is refused; it is idempotent. The new device sends its canonical name and the approver refuses a relayed name that is not canonical, so both sides hash the same bytes.
- **Residuals:** spake2 0.4 copies the code into its own `Password` and keeps its scalars without zeroizing them; sha2, hmac and dalek temporaries are not wiped either. Core's own copies (the code, `r`, the HKDF output, the seeds) are `Zeroizing`. The window is one single-use link of five minutes, and both ends hold the account key anyway. The randomness is drawn with `try_fill_bytes` (`PreDrawnSeed` feeds spake2's `Scalar::random` 64 pre-drawn bytes), so an RNG failure is an error, not a panic.
- **Scan path, v3** (`device_link/scan.rs`; WASM `WasmNewDeviceLink.qrPayloadV3` / `openScanned`, `WasmScannedLink`): the QR is `beebeeb-link:v3:` + base64url(handoff id (16) ‖ fingerprint (32) ‖ scan secret (32) ‖ canonical name). `ScannedLink::parse` takes only scanned text (or the text after `#` of a same-device redirect); `seal_scanned` refuses a relayed name or key that differs from the scan; key = HKDF-SHA256(X25519 ‖ scan secret, info `beebeeb/device-link/scan-seal/v3/key`), AES-256-GCM over the master key, AAD `beebeeb/device-link/scan-seal/v3` ‖ handoff id ‖ device key ‖ approver key; wire `approver_key` 32, `nonce` 12, `ciphertext` 48. No code is typed after a scan: the 32-byte secret replaces it, so a key swap is useless even offline. **The scan secret is never in anything sent to the relay** (`publicFields`, the lookup, the approval); never log the v3 text. The name is checked against the scan before anything is sealed. Vectors: `test-vectors/device_link_v3.json` from `make_device_link_v3_vectors.py` (independent Python), with seals the device must refuse. The typed path and the v2 QR are unchanged.
- **Changing it:** every label above is in `label_table_tests.rs`; a change is a new `v3` label set and a coordinated release with the server relay, never an edit in place.
- **`WasmAccountKey`** (`beebeeb-wasm/src/account_key.rs`): the master key as an opaque handle for the account page (`fromPasswordCopy`, `fromPhrase`, `fromPasskey`, `toPasswordCopy`, `answerApprovalKeyProof`, `answerSessionKeyProof`, `free`); it seals through `WasmScannedLink.seal` and `WasmTypedApproval.sealWithAccountKey`. No byte getter. Ten minutes after it was opened its first use wipes it and throws `account_key_expired`.

## Key proof (`key_proof.rs`)

`answer_challenge` is a hashed-DH oracle on the account X25519 key, by design: the server picks `server_public` and learns `HMAC(HKDF(X25519(account_private, server_public), KEY_INFO), transcript)` for a point of its choice. That is safe only while the shared secret never leaves through any other derivation: never use the account X25519 key with `KEY_INFO` elsewhere, and never return a raw DH output from it. Non-contributory (small-order) points are refused. Bindings: `Session`, `Recovery`, and `Approval { request_id, account_id }` (the approver of one sign-in request holds the key; purpose bytes `approval`, length-prefixed fields; vectors in `device_link_v3.json`). The challenge side's private key is `Zeroizing` from the RNG to `challenge_from_parts` and in `import_state`.

## Secrets in `Debug`, headers, the local store

- Wire and binding records that carry a secret (TOTP setup, share passphrases and tokens, signup tickets, email codes, push tokens, recovery codes, passkey PRF output, …) print it redacted, and the ones a person types or copies (TOTP setup, share passphrases, recovery codes, PRF output) also keep it in `Zeroizing`: `beebeeb-api`'s `redacted_debug!(Type; show: [...]; hide: [...])`, UniFFI's `SecretString` / `SecretBytes` custom types (plain `String` / bytes in Swift and Kotlin). A new secret-bearing field joins `hide`; `tests/redaction.rs` asserts the redaction.
- The one-time codes in `beebeeb-api` request types (authenticator, backup and email codes: every `code` / `*_code` field of a `Serialize` type) are `Zeroizing<String>`, and callers move the value in, never `to_string()` a copy. `tests/request_bodies_carry_no_password.rs` fails on a plain one.
- `beebeeb-api` request `Debug` prints a header's value only when its name is in `DEBUG_VISIBLE_HEADERS`; everything else, `Authorization`, `Cookie` and `Set-Cookie` included, is `[REDACTED]`.
- `beebeeb-store` is a plaintext cache: decrypted names, MIME types, sizes, the tree, unauthenticated contact-key pins and the rollback high-water marks of `file_versions`; no key and no token. On Unix `Store::open` creates the database 0600 and its directories 0700, and tightens an existing database and its `-wal`/`-shm`. Core does not set the Apple data-protection class (`F_SETPROTECTIONCLASS`): the iOS app's default class applies, and the app sets a stricter one if it wants it.
- `product_keys` derivations have known-answer vectors computed outside Rust (Python `hmac`), so a change to the derivation fails a test.

## Account flows (`auth_flow/`)

Sans-IO: each flow returns an `HttpRequest` and takes the `HttpResponse`; the platform owns the transport. `sign_in` (OPAQUE login + `2fa/verify`), `step_up` (`confirm-opaque-*`, purpose + `cli_code` binding; 409 `opaque_unavailable` is an error, no plaintext fallback), `passkey_step_up` (`confirm-passkey-*`, the same token; the answer has no `user_id`, the relying party check is the sign-in's), `device` (requester socket frames; approver `cli-pubkey` → step-up → `cli-session` with `X-Confirm-Token` → `cli-authorize`). Payload `{session_token, master_key_b64}`, the same JSON web and `bb login` use. Tests: `auth_flow::tests` drives core's OPAQUE server half (one Argon2id registration per suite run). The approver can deny (`PendingApproval::deny` → `POST /auth/cli-deny`); `Approver` holds one request: a failed try before the claim goes back to the review without a copy of the master key, and once the claim was sent it never does (`result_unknown` without an answer); the requester maps the `{"error":"denied"}` frame to `Denied`. The approval payload is serialized from a borrowed struct into one pre-sized `Zeroizing` buffer (no `serde_json::Value` copy of the token or key). `StepUpPurpose::from_parts` refuses a `cli_code` with any purpose but `cli_device_approval`.

**JSON-body limit (account and auth flows).** Bodies are built and parsed as `serde_json::Value`; its strings (OPAQUE messages, TOTP codes, mailed tokens, a session token in a reply) are not wiped. What core hands a host is wiped (`HostStep`, `HostOutcome`, `Zeroizing` fields), the intermediate `Value` is not; the device-approval payload avoids `Value` entirely. `account_flows::change_password` takes the server's `SignupPolicy` and a `BreachCheck` and runs `signup_flow::password_gate`, the same gate as sign-up and phrase recovery.

**The native step-up (`beebeeb-client`, `confirm_action`).** Account deletion, password change and email change prove the password on `confirm-opaque-start` / `-finish`, routes marked `Endpoint::step_up`: the server answers 401 there for a refused step-up (a failed proof; at the start, password checks locked after failed guesses) as it does for a dead session, so the client emits no `EngineEvent::SessionExpired` for their 401. A local OPAQUE finish failure (a wrong password) and a 401 at the finish are `AuthError::PasswordNotConfirmed`; a 401 at the start is followed by `GET /api/v1/auth/me`, whose answer decides: a live session makes it `PasswordNotConfirmed`, a dead one fails that request as any other does (expiry event included). UniFFI maps these three and the authenticator setup, enable and remove with `map_account_change_error`, never `map_client_error` alone: `AuthError::Client` is `#[error(transparent)]`, so its source chain skips the `ClientError` and every `AuthError` would read as `Unavailable`. Sign-in keeps its own mapping, as a 401 there refuses a credential. The account-delete routes put a refusal's code in `code` and its text in `error` (`Endpoint::coded_refusals`, `ServerError::parse_coded_body`).

**Open (not in v0.2.8):** binding the device-approval requester key to the shown code (task 2432, a protocol change across server, web and cli) and a server step-up before TOTP disable and passkey removal (task 2433); core's passkey removal already sends a fresh step-up token.

**Passkeys.** The parse functions take the host's `ExpectedRp`; a server RP id other than the expected one is `passkey_rp_mismatch`, and `localhost` is accepted only in a debug build or with `ExpectedRp::development`. The local PRF probe asks for the creation's `user_verification` (hmac-secret differs with and without UV). `add_passkey` / `remove_passkey` take the password and run the step-up inside. The confirm token of a step-up a host runs itself (`StepUp`, `PasskeyStepUp`) goes onto one request or out once as the header value (`ConfirmToken::into_header_value`), and is used up by either. `passkey::web_json` reads and writes the JSON of the web standard; the PRF output in a response is read only to open the escrow and never put in a request body. `password_locked` comes only from the server's codes `password_locked` and `account_locked`; a locked account without a code stays `invalid_credentials`.

## Share flows (`share_flow/`) — desktop v2 B05b

Sans-IO like `auth_flow`, byte-identical to web. `member`: a person share of ONE FILE (`POST /shares/invites`, then on `claimed` + `recipient_public_key` the file key sealed with X25519 → HKDF(`beebeeb-share`, info = file id) → AES-GCM, `nonce||ct`, to `/approve`; a failed approval is `AwaitingApproval`, as web). `is_folder` is a required input and a folder goes through `folder::FolderShare` (the 2133 folder-key rules), so a folder never becomes a file share. `link`: K_c random, `wrapped_file_key = wrap(K_c, fileKey)`, `owner_wrapped_key = wrap(master, K_c)`, `owner_wrapped_token = wrap(master, token)` (raw master as the AES key: the 0709 format web uses for file links, NOT the L6 `wrap_link_owner_*` purpose keys folder links use); only the server's token collision (409 `share token already exists — regenerate and retry`, or `token_taken`) retries once with a fresh token, any other 409 is the flow's error; `LinkOptions` caps `expires_in_hours` at `MAX_EXPIRES_IN_HOURS` (one year) and `max_opens` at `i32::MAX`; a 403 is `ShareFlowError::Forbidden { code }` with the server's code (`code`, else `error`; `forbidden` when it names none), a 401 `Unauthorized`; `rebuild_link` checks the stored `wrapped_file_key` opens under the rebuilt `K_c` (web's format, no AAD). Ported too: folder invites and folder links (`folder`, `folder/link`), file requests (`request`) and bundles (`bundle`). A folder or child id that is HKDF info, AAD or an invite match key must already be a canonical lower-case UUID (`InvalidInput`, never normalized). UniFFI: keys cross as `MasterKeyHandle` / `FileKeyHandle` both ways; WASM keeps raw bytes (its convention).

**Native share calls (`beebeeb-client` `shares`).** `create_share_link`, `create_invite` / `create_trusted_invite`, `approve_invite` and `create_folder_link` run these flows over the client's transport: `Client::execute_share_flow` sends each `HttpRequest` through `beebeeb_api::FlowRequest` exactly as built and hands every answer back, whatever its status, except an `account_mismatch` or a 401 to the session's credentials, which stay the client's (its events and typed `ClientError`). The master key is the session key of one account generation; the file key is derived for an owner id, and a foreign id is `KeyUnavailable`, never derived. A trusted invite seals only for the presented key (`PeerKeyExpectation::Compared` of its `share_flow::safety::key_fingerprint`), after the contact store's first-use check. `create_folder_link` calls the host's `record_custody_seen` before sending the request that carries `mark_custody_seen` (L7d). `FlowRequest` wipes the strings of the body `Value` it owns (the link token, the passphrase) when it is dropped; the bytes it sent are wiped by `Request`. A confirm token a step-up put on a flow's request (`ConfirmToken::attach`) is held in `Zeroizing` and goes in through `RequestBuilder::with_confirmation`, the path of every confirmed request. `beebeeb-api/tests/recorded_shapes.rs` pins each create and approval body against the server's field names.

## CLI login handshake (`cli_auth.rs`)

Device-authorization crypto for `bb login` — separate from OPAQUE. P-256 ECDH → HKDF-SHA256 (info `beebeeb-cli-auth-v1`) → AES-256-GCM; byte-identical to web's WebCrypto. `decrypt_cli_payload()` falls back to the raw shared secret (legacy v0.4 web). **Wire format is pinned, no protocol change** (`tests/cli_auth_vectors.rs` + `cli/tests/ecdh_compat.rs`) — changing the info string / point encoding is a coordinated cross-client migration, never a refactor.

## Onboarding module (`onboarding/`) — task 1744

Signup ceremony state machine driven by the server's onboarding document; no new cryptographic primitive; no I/O; core stays synchronous and WASM-clean. Rules that bind every client. `PasswordPolicy::from_server(min_length)` — `MIN_LENGTH_FLOOR = 12` is a floor applied inside `from_server` (the server may raise, never lower); no hard-coded fallback policy. Unicode-scalar length; evaluator is advisory UX + client-side gate, breach check is the backstop.
- `onboarding::breach` — k-anonymity (SHA-1 prefix only; suffix never leaves the device). **The HTTP call stays in each client and goes to Beebeeb's own endpoint** (`GET /api/v1/auth/pwned-range/{prefix}`) — the public HaveIBeenPwned API violates the no-US-systems rule (task 0995). Empty/whitespace body, body > 256 KiB, non-2xx, or a malformed line is an OUTAGE (a captive portal must not read as clean); `fail_open` from the document picks Allowed vs Blocked. `BreachCheck::record` refuses a prefix that isn't this password's (`breach_prefix_mismatch`).
- `SignupCeremony` steps: VerifyEmail (if required) → SetPassword → SavePhrase → ConfirmPhrase → CreateAccount → Done; ONLY `create_account` is gated. The breach gate is enforced here, once: a stale (`breach_check_stale`) or answer-less (`breach_check_missing`) check is refused and the verdict is computed from the stored password — a client cannot pick `fail_open`. No notion of email address in the ceremony.
- Memory: password/phrase are `Zeroizing`; **clients must call `wipe()` (`abandon()` in the bindings) on back, cancel and error exits** (binding handles are freed on the host's schedule). `phrase()` copies are render-only. Bindings: WASM (`WasmSignupCeremony`, `WasmBreachCheck`, `evaluate_password`; owned strings in `Zeroizing`) and UniFFI (`SignupCeremonyHandle`, `BreachCheckHandle`, separate `OnboardingError`). Tests are trusted only after mutation.

## Direct S3 transfer rules (`direct_transfer/`) — task 2173

The client-side rules of the direct S3 transfer contract v1 (workspace spec `docs/specs/2026-10-23-direct-download-hosts.md`, amendments R1.1–R1.18) as **pure Rust**: no I/O, no HTTP client, no clock, no async runtime. Each client keeps its own HTTP stack (CLI reqwest, desktop `beebeeb-sync`, iOS `URLSession`, web `fetch`) and calls these, so five clients do not re-implement them. Plain owned data only, so WASM and UniFFI export it unchanged (below).

- `wire`: tokens `object-download-v1` / `object-upload-v1`; `X-Beebeeb-Capabilities` goes only on the requests whose server behaviour it gates, never globally: the direct tokens on grant/init requests; `file-write-v2` on upload init, chunk, heartbeat and complete and the direct upload grant and commit; `version-metadata-v1` on file update and sync submit (the server checks each of those, so a narrower header refuses the write once the server fences v1 writes). `beebeeb-api` attaches the header only to routes flagged `Endpoint::capabilities`; serde types. The upload grant and commit types are checked against the merged server routes (server #331 at `3e7ca039`; the vector bodies are the server's real ones, each row names its source line). Grant types `Debug`-print their URL without its query.
- `authority::check_storage_url`: a strict printable-ASCII grammar, so what was checked is what any URL parser connects to (https; a listed `{host, bucket}` in path style; no userinfo, IP-looking host, unlisted port or dot segment; http only to loopback when the API base is loopback http). `redact` / `scrub` are the only ways a URL, or text that may contain one, reaches a log, error or progress line.
- `classify`: R1.6. Only a JSON-bodied 404 (JSON content type AND an `error` string) is terminal; a bare/HTML 404, 405, 5xx or no answer means "no direct transport on this node". 409 `direct_unavailable` / `replace_in_progress` / unknown → API for this file; `version_unavailable` → restart; 429 → back off (Retry-After clamped 1–120 s); 401/403 → terminal. `Call::PinnedChunk` (`GET /files/{id}/chunks/{i}?object_version_id=`) is classified here too and differently: ANY 409 except `replace_in_progress`/`commit_in_progress` (a wait) is `Restart` — the server's body for a gone pin is a sentence, not a code, so the status is the contract; 429 → back off; 5xx / bare 404 / 405 / no answer → `Outcome::Retry` (a 5xx that sends `Retry-After`, as the server's 503 does, is a stated `Backoff` instead); 401/403/JSON 404 → terminal; other 4xx → the API stream. `PinnedRetry::decide` is the one retry policy (4 attempts, 150 s of waiting in all so the server's real `Retry-After: 60` 429 fits more than once, a stated wait kept, otherwise 1 s doubling) so no client hand-rolls it.
- `upload` (`object-upload-v1`): the client's side of one chunk of a direct upload (grant -> PUT -> commit). `UploadGrant::from_answer` / `UploadCommitted::from_answer` decode and validate the server's `200` bodies (same index, same size, a `Link` passes `check_storage_url`; `skipped` is write-once: nothing to send), `put_stored` says any 2xx from storage is stored, and `UploadChunkState` is the retry policy of ONE chunk, answering every failure with `UploadNext::{Retry, UseApi, Terminal}`: at most `MAX_GRANTS_PER_CHUNK` = 4 grants; the 8th failure of any kind ends the tries (7 are ridden out); 150 s of waiting in all; the client's own backoff is 1 s doubling with equal jitter (`UploadChunkState::with_seed`, one random seed per chunk; the seed-0 `new` exists in test builds only, because it would give every chunk of every installation the same stream), a server-stated `Retry-After` is kept exactly. A session's transport never changes after init, so there is no "this chunk goes through the API" inside a direct session: `UseApi` means abandon the session and init again WITHOUT the `object-upload-v1` token. `Call::UploadGrant` / `Call::UploadCommit` classify as `classify` does for the download calls, except: a commit `409 chunk_not_stored` is `Outcome::Regrant` (the PUT did not land: ask for a link again, within the cap); a commit `409 commit_in_progress` is `Outcome::Held(stated wait)`; a 1xx/3xx is `ApiForThisFile` (a wrong path: this session cannot go direct) and only status 0 (no answer) may pass. **A hold is not a failure.** After a copy that failed the server keeps the chunk's commit lock for its whole TTL (`COMMIT_LOCK_TTL` = 420 s = 4 x 90 + 60, server `direct_transfer.rs:410-412`, R3.1), so `commit_in_progress` can last minutes: `UploadChunkState` waits it out on an allowance of its own (`hold_budget` = TTL + 30 s = 450 s, polling 5 s doubling to 15 s with equal jitter, or the stated wait; the last poll is cut to what is left, then `UseApi`) that does not touch the 7-failure cap or the 150 s budget. A poll never waits less than a second (`MIN_HOLD_POLL`: a stated or configured 0, or a 0/negative/NaN number from a binding, would otherwise loop for ever) and there are at most `hold_max_polls` (450). The server also answers `commit_in_progress` when its lock is already released if the record's HEAD could not tell (R3.4, `routes/direct_transfer.rs:1123`): there every poll re-copies the chunk, so the allowance is also the bound on that case; the agreed server change (s3-server, after #338) answers every R3.4 transient as `503 {"error":"storage_unavailable"}` with `Retry-After: 5` (a stated, counted wait: `Backoff`, never `Held`) and keeps `commit_in_progress` for the lock alone, with `Retry-After` = the lock's remaining TTL in [1, 420] (`Held(Some(that))`, clamped to 120 s per poll); the vectors have rows for both, labelled as that PR. The two server constants the client copies (the 4-grant cap and the lock TTL) sit in `test-vectors/direct_upload.json` under `constants` with their server source lines, and core tests fail if core's copies differ from that file. **Only core's side is pinned**: that file is read by `upload.rs`'s own tests (exact row counts) and by nothing else (not the server, not the WASM or UniFFI exports), so a change on the server turns no test red; the server-side assert is a proposal for the server repository. `Outcome` and `Call` are `#[non_exhaustive]`: a binding's catch-all arm would map `Regrant` or `Held` to `UseApiNow` without a compile error, which the vector runners (the `direct_transfer.json` classify rows) and the round-trip tests are there to catch. The native upload types are not exported through WASM or UniFFI yet (only `classify`'s new call codes and the two new outcomes are), so a host must not pass an upload outcome to `direct_pinned_retry_decision`.
- `window::DownloadPlanner`: windows of grants (refill at ≤ 2 unused), ≤ 4 chunk requests in flight and no chunk further ahead than that (the decryptor is in-order), grants unused inside a 30 s margin, ≤ 3 renewals per chunk then the pinned API route, one API re-fetch of a chunk that fails authentication before `Verdict::Corrupt`. Every grant is checked against the response geometry and `check_storage_url` before the caller sees it. Time and jitter are injected. A file that comes to more than one verdict keeps the strongest (`Corrupt` > `Terminal` > `Restart` > `ApiForFile`, the first among equals): every writer goes through `set_verdict`, so a stale window answer or a failure reported out of order cannot turn a corrupt chunk, a revoked grant or a changed version into `ApiForFile`. `DiscoveryCache` forgets everything after `DISCOVERY_TTL_MS` (a good answer, a JSON 404 `NotSupported`, and two failed attempts), so a long-lived client probes again after ten minutes instead of staying off the direct transport until it restarts.
- `window::DownloadPlanner`, the storage breaker and the byte cap (clients plan A1, decisions D19 and D23): when a chunk uses up its renewals and **no chunk of the transfer has come whole from storage** (a fetch through the pinned API route does not count), `storage_given_up()` turns true and the planner goes `api_only`: every chunk still waiting for a link, or holding one it has not used, becomes a `FetchViaApi` poll, and a window answered after the trip is not used. After one storage success the per-chunk rules apply alone. The caller records the trip with `DirectHealth::gave_up(Download, ..)` when the file ends; `storage_given_up()` reads false again if a chunk that was already in flight then arrives from storage (storage delivered bytes in this transfer, so no hold). `PlannerConfig::max_in_flight_bytes` / `set_max_in_flight_bytes` bound the chunks HELD (fetching plus fetched and not yet consumed, i.e. the reorder window `limit()`, not just the outstanding requests) to `clamp(floor(bytes / (chunk_size + 28)), 1, 4)`: 64 MiB holds four 4 MiB chunks, three 16 MiB chunks (the 28 bytes count) and one chunk of 64 MiB or 256 MiB; `None` keeps four.
- `timeouts` (clients plan A2): `STORAGE_CONNECT_TIMEOUT` 15 s, `STORAGE_GET_IDLE` 30 s (a PUT has no idle timer), `DISCOVERY_TIMEOUT` 15 s, `API_CALL_TIMEOUT` 60 s, `BACKGROUND_PUT_RESOURCE_TIMEOUT` 240 s, and `storage_put_total(len)` = `storage_get_total(len)` = `60 s + ceil(len / 131072) s` over the **ciphertext** length. A test holds the PUT total under the server's late-write fence `max(300, ceil(len * 8 / min_uplink) + 60)` for every chunk length up to the largest chunk (256 MiB + 28), using the server numbers recorded with their source lines in `test-vectors/direct_upload.json` `constants` (`url_ttl_seconds`, `put_allowance_floor_seconds`, `upload_lease_seconds`, `max_ciphertext_chunk_bytes`); another test holds the 240 s background timeout under the allowance floor minus 60 s, which has to hold from a start as late as the link's expiry.
- `health` and `resume` (clients plan A1, decisions D19 and D25): `DirectHealth` remembers, per `Direction`, when a transfer last gave up direct; `may_start` is false for one discovery trust period (ten minutes) after it, `may_start_file(.., file_gave_up)` is also false for a file that gave up itself, `last_gave_up_ms` / `restore` persist the two timestamps, and a recorded time in the future counts as expired. `resume_transport(recorded, discovery, forced_api)` is the rule for an unfinished upload found on disk: an API session continues on the API; a direct session continues direct only when discovery offers upload, is given up (`AbandonToApi`) only on a definite no (forced API, `Offers { upload: false }`, a JSON 404), is kept and fails the file for this run on `Unknown` (a 5xx, a timeout, a bare 404 says nothing about the session), and is kept and sent to sign in again on `Unauthorized` (401/403).
- `storage`, `pacing` and `context` (plan K1): `check_storage_get` stores a chunk only for a `200` whose `Content-Length` is exactly the grant's length and `check_storage_body` only when the counted bytes are equal too (anything else `Failed { status }`, `0` = no HTTP answer; `kind()` is `"stored"`/`"failed"`); `StorageBody` counts a stream as it arrives and a refused `push` latches (the body is overflowed, so every later push is refused and `finish` fails, even if the counted bytes happen to equal the grant); a binding's storage-body failure carries the `status` from the body itself, never from the caller's input; `paced_until_ms` is desktop's ceiling formula (`kbps` is KiB/s, `0` = `i64::MIN`, saturating; WASM crosses it as `f64` with `-Infinity` for no ceiling); `max_in_flight_bytes` is 256/64/64/16 MiB for `Native`/`Browser`/`MobileApp`/`MobileExtension`; `pairs_allowed` requires the direction offered, at least one discovery storage pair, and every pair allowlisted (host ASCII case-insensitive, bucket exact; an empty list is not allowed vacuously). Bindings: WASM `checkStorageGet` / `checkStorageBody`, `pacedUntilMs`, `maxInFlightBytes`, `pairsAllowed`, `WasmDownloadPlanner.chunkLength`; UniFFI `direct_check_storage_get` / `direct_check_storage_body`, `direct_paced_until_ms`, `DirectMemoryClassDto` / `direct_max_in_flight_bytes`, `direct_pairs_allowed`, `DirectDownloadPlannerHandle::chunk_length`; `directTransferConstants()` / `DirectConstantsDto` gain `max_discovery_body_bytes`, `max_grant_body_bytes` and `max_chunk_body_bytes` (256 MiB + 28). The vector sections `storage_get`, `storage_body`, `pacing`, `pairs_allowed` and `memory_class` run on native, WASM and UniFFI.
- Bindings: `beebeeb-wasm` (`WasmDownloadPlanner`, `WasmDirectDiscoveryCache`, `WasmDirectHealth`, `WasmStorageBody`, `checkStorageUrl`, `classifyDirectAnswer`, `parseDirectDiscovery`, `redactUrl`, `scrubText`, `directTransferConstants`, `directDownloadGrantsPath`, `resumeTransport`, `storagePutTotalMs`, `storageGetTotalMs`) and `beebeeb-uniffi` (`DirectDownloadPlannerHandle`, `DirectDiscoveryCacheHandle`, `DirectHealthHandle`, `DirectStorageBodyHandle`, `direct_*` functions) are thin type converters over this module; no rule lives in them. Enum-like values cross as the stable `code()` / `kind()` strings of the core types; failures carry a code and never a URL; the planner is a handle (one sequence's cursor, fed `now_ms` on every call). The presigned link is never a string past the binding: WASM `WasmSignedUrl` and UniFFI `DirectSignedUrl` print scheme and host only and give the link through `raw()`; a `WasmSignedUrl` is not structured-cloneable (send a worker `url.raw()`), a Kotlin `toString()` after `destroy()` throws, and `DirectSignedUrl`, `DirectChunkGrantDto` and `DirectPollDto` deliberately export NO `Eq`/`Hash`: UniFFI 0.31.1's Kotlin `equals`/`hashCode` lower the handle with no destroyed check (a use-after-free on a released link), so compare `raw()` (the test `the_committed_bindings_carry_the_signed_url_surface` pins the generated text, including the absence). The `.d.ts` types `poll()` as `DirectPoll` (a `typescript_custom_section`; `js-tests/types.check.ts` pins what a TypeScript consumer sees). A wrapper that cannot run without a JS engine calls a plain-Rust seam the tests run; the JS-facing paths themselves (the module loads, `poll()` hands out a `WasmSignedUrl` whose `String()`/`JSON.stringify`/`util.inspect` never show the link, the seed through `Math.random()`) are run under node by `beebeeb-wasm/js-tests/run.sh` (builds BOTH `--target nodejs` and `--target web` into a temp dir, `node --check`s the glue, `tsc --noEmit`s the `.d.ts` files and runs `node --test`; needs wasm-pack, node >= 20 and tsc; CI job `wasm-js`). Never put a block-comment token (`/*` or `*/`) in a `///` doc comment of `beebeeb-wasm` or `beebeeb-uniffi`: it is copied into a JSDoc block in the generated glue and `.d.ts` (a closer ends the block early) and into Kotlin/Swift doc comments (an opener starts a nested one); the test `no_doc_comment_contains_a_block_comment_token` in each crate fails on it.
- Vectors: `test-vectors/direct_transfer.json` (authority, classify (the upload-call rows among them), redact, scrub, chunk-length, pinned-retry, discovery-cache, planner-scenario, `health` and `resume_transport` rows) is run by ONE interpreter, `direct_transfer::vectors` (`test-support`), through core, the WASM seams and the UniFFI exports. Each run asserts the per-section row COUNT equals the file's, so a skipped section is a failure, and `the_runner_goes_red_when_a_surface_drifts` proves the runner can fail. A rule change adds its row in the generator and regenerates the file; a client that disagrees fails its own binding test. `test-vectors/direct_upload.json` (grant answers, commit answers, init `transport`, policy scenarios, constants: the server numbers with their source lines and the client time bounds) is read by `direct_transfer::upload`'s and `direct_transfer::timeouts`' tests alone. Every upload row of either file has a `source` (a test enforces it): "server 30c8ed62 ..." is the server's own status and body ON THAT CALL with file and line (and the server test that asserts it); anything else says it is `synthetic` (a proxy, a framework fallback, a broken server), a `client-side case` (a server answer that exists, but not on this call or not with this header), a spec rule, or `client policy`. Both files are generated by `test-vectors/tools/make_direct_transfer_vectors.py` and `make_direct_upload_vectors.py` (`python3 test-vectors/tools/make_direct_upload_vectors.py test-vectors/direct_upload.json`): rows are added in the generator, never in the JSON. `test-vectors/tools/check-direct-vectors-generated.sh [PATH]` fails when `PATH` (default `direct_transfer.json`) is not byte-for-byte what its generator writes; its `--self-test` runs that same gate on the committed file, which must accept it, then on a temporary copy with the first `"expected"` digit changed, which must exit 1 (any other outcome exits non-zero), so the JSON is never edited by hand. The policy waits that carry jitter are computed by `test-vectors/tools/jitter_port.py`, an independent Python port of the jitter rule, not by running the Rust.
- Tests: the `direct_transfer::` unit tests and `tests/direct_transfer_authority.rs` (hostile-URL table; a differential fuzz against the `url` crate). Every rule has a recorded mutation that fails a named test (task 2173 notes); a new rule needs one.

### Upload pipeline planner (task 2173 C1-C2)

`direct_transfer::upload_pipeline::PipelinePlan` is the pure per-file scheduler. The driver
starts with `Tick`, reads once for each `Accept`, and retains each chunk's exact ciphertext
until `CommitDone` or `GrantSkipped`. `GrantVersion` is fixed at init. Production drivers
use `with_seed` with fresh caller entropy; `new` is the deterministic seed-0 parity surface.
One grant/PUT lane overlaps two commit slots below 16 MiB, one from 16 MiB. Retries use the
unchanged `UploadChunkState`; holds keep their slot and their separate allowance. The first
grant 429 can await a process `Ack`, bounded by a separate 150 s accumulator. `Tick` advances
time and does not impersonate an ack. Grant/commit failure events carry the HTTP status
alongside the classified outcome, because only that preserves the specified 429/503 rules.

A `Wait(Gate)` is shared by the driver's grants/inits only. A commit 503 is a chunk wait,
a hold is a hold wait, and neither gates other work. On `GiveUp`, cancel PUTs and let commit
requests settle before the caller's recovery; `Producer` preserves the session and does not
arm a direct hold. Interrupt sends each already-staged commit once and does not poll holds.
`ReleaseLane` starts a tail of at most S chunks; if the last PUT stages behind S occupied
slots, the release waits for one ack to admit that commit (§3.4's tail memory bound).

The 66 scenarios / 423 event steps in `test-vectors/direct_upload_pipeline.json` run through
one `vectors::PipelineSurface` interpreter; each row names its contract source and asserts
actions, completion and (where relevant) retained counts. Generate with
`python3 test-vectors/tools/make_direct_upload_pipeline_vectors.py`. C3 adds binding surfaces
to the same interpreter with BV3, in one upload-exports PR. No bindings are regenerated by
C1-C2. `storage_put_total_shared` and `put_allowance` live in `timeouts`; clients copy neither
formula. This adds scheduling rules only: direct upload remains disabled by the server flag.

## L2 driver (`beebeeb-transfer`) — task 2173, plan K1/K2

`beebeeb-transfer` is the transport-independent driver above core's pure rules, shared by the CLI and desktop (and later bindings): one `download()` call takes any `DirectIo` implementation and performs the plan. It owns no rule — the planner, classifier, retry policy, timeouts and body counter all come from `beebeeb-core::direct_transfer`.

- `DirectIo` is the whole transport seam: `api` (adds the caller's `Authorization` and client headers), `storage_get`, `storage_put`, `sleep`, `wall_ms`, `mono_ms`. `StorageGet` takes a `SignedUrl` whose `Debug`/`Display` print only scheme and host, so a URL cannot reach a log or error through the driver.
- Storage GETs are bounded by `storage_get_total(ciphertext_len)`, idle for `STORAGE_GET_IDLE`, read at most `expected_len + 1` body bytes, and report `status: 0` for any transport error. API calls read at most `max_body` bytes and are bounded by their own `timeout`. The conformance suite checks that contract: no redirect is followed, no cookie is sent, no `Authorization`/`X-Beebeeb-*` header reaches storage, an idle body and an exceeded total both end as status 0, an overlong body is visible as one byte too many, the API body stops at `max_body`, and the API timeout bounds the call. The suite does NOT cover `check_storage_url`: a plain-http non-loopback link (for example `192.0.2.1`) is still refused by that core helper, which every transport calls before fetching a link.
- Every storage body is judged by `StorageBody::from_head` / `push` / `finish`; only `Stored` is `fetch_ok`, anything else is `fetch_failed`. The driver does no length comparison of its own.
- The pinned per-chunk route is `Call::PinnedChunk` with core `PinnedRetry::default()` (4 attempts, 150 s of waiting); its body read is bounded by `storage_get_total(len)`, not `API_CALL_TIMEOUT`.
- `DirectStore::global()` is a `OnceLock` keyed by `(api_base, account_id)`; entries share discovery cache and breaker health, and `forget_account` drops every entry of one account. `HealthSnapshot` stores wall-clock timestamps; the driver records breaker trips on `mono_ms` and converts at the boundary. One discovery call runs per entry: the leader holds a drop guard, so a cancelled or panicked discovery ends the flight as `Unavailable` without a cache write and wakes every follower instead of leaving them waiting for ever; a follower keeps one waker across repeated polls.
- Plaintext reaches the sink only after the chunk authenticates, in order; nothing is published on `FileChanged`, `Unauthorized`, `Forbidden` or `Unauthentic`, and a fallback returns `UseApi` with the reason. Pacing uses `paced_until_ms` over monotonic time. No event, error or `Debug` string carries a URL.
- The sink contract (plan amendment 2026-10-30): `PlaintextSink` has `write`, `discardable()` and `discard()`. "Written" is a dirty flag set BEFORE each write, so a write that fails partway counts. Every exit goes through `finish_attempt`, which applies one table: not dirty → the result as is; dirty and discardable → `discard()`, then the original `UseApi`/`Err` (a discard error never hides a 401 or 403); dirty and not discardable → `DownloadError::DirectFailedAfterWrite { written_plaintext_bytes, chunks_written, cause }`. `written_plaintext_bytes` counts the bytes handed to the sink, including a partial write, and its `Display` says "at least". A drop guard applies the discard row on cancel and records the storage breaker when the planner had given up storage. `TransferEvent::Discarded` means the bytes are gone; `TransferEvent::DiscardFailed` means they may remain and the outcome is unchanged. `UseApi` always means the sink holds nothing.
- Caller rules: (1) after `UseApi` or any `Err`, the API path or a retry always uses a FRESH sink; (2) never retry into a sink that returned `DirectFailedAfterWrite` — report an honest failure with a non-zero exit; (3) clients write to `<path>.bbtmp` and rename, never stdout straight to the driver; (4) each attempt's `.part` is unique (O_EXCL plus a random suffix) and `discard` works on the open handle only, never by path; (5) clients delete stale `.part`/`.bbtmp` files at startup (`panic = "abort"` and a kill skip every guard).

## Backups (`backup/`, `beebeeb-backup`) — LD-0113

The backup rules every client shares (spec `2026-11-06-backup-from-source-design.md` §4; plan Amendment 1, lead 2026-11-06). L1 is `beebeeb_core::backup` (pure) and `beebeeb_types::backup` (wire strings); L2 is `beebeeb-backup`, the filesystem pass for desktop and the CLI over a `BackupHost` the client implements. iOS reads PhotoKit, not files, and uses L1 through uniffi.

- **The root is the row with `system_role = "backups_root"`, never a path or a name.** It is named `Backups` (`ROOT_NAME`), and every client shows the badge `MSG_BADGE` ("Read-only") on it; the read-only state is never put in the name (Guus, 2026-11-06 20:04: "keep it Backups and just add a read-only badge"). The root's words (`MSG_DELETE` and `MSG_MOVE` are iOS's strings byte-for-byte) are the server's too: it answers `409 protected_folder` with them. `resolve_root` claims the oldest live `Backups` for an account from before the flag (ties by id; a pending name never counts), so clients migrating at once converge; `plan_merge` folds the duplicates in (keep-both on a clash; pass `hhmm` with a dot, never a colon).
- **A backup is written by its device's own backup and by nothing else** (spec Amendments 7 and 8, Guus 19:30, 19:33 "Both, staged"; the manifest position, lead 20:01). `BackupPosition` is a row's place (`at_depth(depth, name)`: none outside, 0 the root, 1 a device folder, 2 the device's `Manifest` when the name is exactly `.device.json` and else a category folder, 3 or more inside; lead 20:01); `is_hidden_backup_item` is `true` for the manifest only, and clients never list it; `Mutation` adds `Create` (checked on the destination folder: an upload, a new folder, a move's destination; a move checks its row with `Move`) and `Write` (a content change or a new version). Three rules, one set of words: `check_app_mutation` (web, desktop in the app, iOS, the CLI): the root refuses everything, and so does a device's manifest (`MSG_READ_ONLY`; trashing it alone would make the device create a second folder); under the root only trash and delete are allowed (the device-folder dialog, one file deleted from a backup), everything else is `MSG_READ_ONLY`. `check_drive_mutation` (Explorer, Finder, the Files app): nothing at or under the root changes; the root's own words first, then `own_backup_refusal(path)` for this device's own backup of a folder still being backed up, then `MSG_MANAGED_IN_APP` (structural) or `MSG_READ_ONLY` (create, write, and anything on the manifest). `check_root_mutation` is the server's phase-1 rule: the root's trash, delete, rename and move only (`409 protected_folder`, same words). The backup pass never goes through any of them; every request a host makes for a pass carries `X-Beebeeb-Origin: backup` (`ORIGIN_HEADER`, `ORIGIN_BACKUP`), which the server will use in phase 2 to refuse an untagged write in the tree. The root shows the badge `MSG_BADGE` ("Read-only"). `Protected.message` is a `Cow<'static, str>` so the own-backup words fit.
- **Device ids are string identities** (a UUID, or an iOS legacy `beebeeb_device_id` value carried forward verbatim); `same_device_id` compares UUIDs as UUIDs, anything else exactly. A legacy id's collision suffix is the hex of its bytes. A candidate whose manifest does not parse is `FolderManifest::Unreadable`: not mine, never adopted, its name taken, and it never fails the choice.
- **Custom folders** are named once, when added, by `custom_category_name` (the device-folder safe-name rule, then ` (2)`, ` (3)` against the fixed categories and the device's other custom folders, folded; at most 200 UTF-8 bytes with the suffix and a reserved stem's `_`: the base is cut, never the suffix, so two long names never share a folder; `clean_name` is idempotent, review 4 #4); the server folder is `category_folder_name`, never the raw `display_name`.
- **Keys** are NFC on macOS (APFS and HFS+ cannot hold names that differ only in normalisation) and the raw name on Linux and Windows (spec Amendment 5, lead 17:34): a key never moves from one file to another. Pairing is exact first, then `normalize_key` among what is still unpaired, so a lone NFD record never pairs with a newly appeared NFC twin.
- **Device folders:** `find_device_folder` picks the manifest with my id, else (desktop only) a manifest-less folder with my exact name (the old mirror's `Backups/GLegion`), else a new folder named by `device_folder_name` with a ` (xxxx)` id suffix on a collision with another device. The desktop id is `device_id_from_machine_id` (SHA-256 domain label `beebeeb/backup-device-id/v1`, in `label_table_tests.rs`); the raw machine id never leaves the device and the derived id lives only in the encrypted manifest.
- **The manifest** parses tolerantly: unknown fields are kept and written back, a `folders` entry's own included (`FolderState::other`); a `device_id` that is not a string or an unknown `platform` parses as `None` with its text kept verbatim. Only a document that is not a JSON object is unreadable (delta 3 #7): a null or wrong-typed `version` / `device_name` takes its default, `folders` that is not a list is empty, and each `folders` entry is read alone (a missing or null field takes its default; an entry that still does not fit is dropped alone), so one bad entry never hides the device id and never makes the device create a suffixed folder. On write a known field always wins over kept text of the same name (a renamed device keeps its new name). Parse errors never quote the document (it holds a device name).
- **Never backed up:** OS junk, macOS library bundles (folders only), links (std's `is_symlink()`: symlinks and junctions, by the reparse tag's name-surrogate bit), and entries whose bytes are not on this device (Windows recall/offline bits, macOS `SF_DATALESS`, `.icloud` stubs by name in `skip_reason`). The raw `FILE_ATTRIBUTE_REPARSE_POINT` bit is never a link: OneDrive sets it on every file, local ones included, and a local OneDrive file is backed up (plan Amendment 1, item 7). A not-local folder is never descended into: listing it would fetch it. Name rules come first, then not-local before link, so a OneDrive cloud placeholder counts as online-only.
- **The walk** reads attributes from the directory listing only (`DirEntry::metadata`; on Windows the `FindNextFileW` data, no handle), never `fs::metadata` on an entry's path before its not-local check (item 9). The backed-up folder itself is read the same way, from its entry in its parent's listing (each hop of a linked root likewise; a traverse-only parent gives the hop's own metadata, not followed): a root that says not local is one `NotLocal` skip at key `""`, never listed (delta 3 #4); a root whose path holds `..` is `InvalidInput` before anything is read (`absolute` keeps `..` on Unix, and such a root has no entry of its own; review 4 #5). It never enters an `exclude` path, reported as `Excluded` (item 8): desktop passes its sync root, the CLI its sync folders, or the drive would be backed up into its own Backups. An empty, relative or `..` exclude path is an `InvalidInput` error (empty would cover everything); the paths are folded once before the walk, with core's `fold_name` on Windows and macOS, and compared as given and as resolved (links followed) against the root as given and as resolved, so a linked root still meets a sync root spelled through its target (delta 3 #5). A source root inside the sync root is refused by desktop (D4), not core. A folder is listed whole or reported `Unreadable`; a failure partway through the backed-up folder itself stops the pass.
- **The planner** pairs records with entries on the exact key, then on `normalize_key` (NFC, `\` → `/`). A move needs a gone, live, backed-up record and a new entry with the same size, mtime and case-folded name, unique both ways (a case-only rename is a move). A record whose server copy is missing from a COMPLETE listing (`live_remote_complete`, `DeviceTree::complete`) becomes `RemovedElsewhere`; from an INCOMPLETE listing it is unknown (lead 17:28): no upload for its file, no move from it, no mark, counted in `deferred_unknown`; a new entry whose signature an unknown record shares waits too, even when a live record has it (review 4 #6). The first upload always fits: `max_uploads` 0 counts as 1 (review 4 #7). Each record to mark removed elsewhere is a `RecordRef` (key and remote id): the host marks it only while the record at that key still names that remote id and is `BackedUp` (compare-and-set, review 4 #3). After a move, `put_record` re-keys the record the pass read and keeps its stored fields (an upload of a new version may have finished meanwhile); when an upload replaced the old key's record with another remote file, it stores the moved record, so the moved file keeps one; when another key's record names the file by now, it does nothing and the move counts as deferred (delta-4 self-review). Held keys (`BackupHost::held_keys`: a lasting failure, or in flight) are skipped and charged nothing, so one stuck file never starves the rest. Every upload carries the paired `record_key`, and a `Changed` one the `remote_id` it versions; the host re-keys the record, never looks it up by the entry key. It uploads again only when the file changes, and then as `New`, never as a version of the deleted copy (ruling A); the client writes a fresh record when that upload completes. A record whose copy is live again (restored from Trash) is held again: unchanged, and a move source. Records at or under a key the walk did not look into (`WalkResult::unseen`; `""` = the whole folder) are left untouched: never gone, never a move source. A record matches raw, or, when no entry has its exact key, by its folded key (`fold_name` of the normalised key: NFC and case; exact-then-normalised, Amendment 5; delta 3 #3, review 4 #2), so a legacy NFD record under an unseen NFC folder, or a record under an unseen folder renamed only in case, is covered too; the fold applies on every platform (on Linux a case twin's record waits, the safe side). A file entry under an unseen raw key is not planned; entries match raw only, so an unreadable NFD folder never hides its NFC twin. The budget keeps a prefix and the first upload always fits. `records_from_remote` matches the exact key first, then the normalised key only when one entry has it. A key's every `/` is a folder boundary: iOS passes asset ids with `/` replaced by `|`.
- **Rebuilding records** (LD-0123): `records_from_remote_with_clock(remote, entries, clock)` marks an entry backed up only when a copy with its key and size was uploaded after `modified_ms + offset + margin` (`RebuildClock::copy_is_newer`, exact in i128). `uploaded_at_ms` is the server's clock and `modified_ms` the device's: a clock that runs behind would otherwise make a same-size edit look older than the copy and it would never be uploaded. `rebuild_clock_from_date(date_header, sent_at_ms, received_at_ms)` measures the offset (`server_now - device_now`) from a listing response's `Date` against the request's midpoint, margin `REBUILD_MARGIN_BASE_MS` (2 s: the header's whole seconds) plus the round trip; no header, one that does not parse, or a negative round trip gives `RebuildClock::UNKNOWN`. With no offset known the offset is 0 and the margin is at least `REBUILD_FLOOR_MS` (10 minutes, one-sided: a clock further behind is covered only by a measured offset). The floor costs every device, a correct clock included: a copy made within 10 minutes of its file's last change (an auto-backup usually is) is uploaded again, so clients measure an offset whenever they list. `records_from_remote(remote, entries)` keeps the v0.2.1 signature and applies `UNKNOWN`; desktop's rebuild calls it today and must move to the clocked call. The offset is measured now, not when each mtime was stamped: a clock that was behind then and has been corrected since is not covered (decision LD-0122, a sealed mtime, would be). The margin assumes the server nodes agree within the slack second. Every error leans toward uploading again.
- **Why a backup stops** (spec Amendments 12, 12a and 12b, LD-0121; Guus: "Stop, say why, offer Back up again"): `backup_stop(notices, last_pass_at_ms, listing)`. Notices are the server's `notifications` rows (`BackupNotice` in `beebeeb-types`: `files_removed {reason}`, `backup_deleted {device_folder_id, category_folder_id?}`, ids only), read leniently with `parse_backup_notice` (another type is skipped; a removal whose reason this build does not recognise, or none, still stops every backup, as `UnknownRemoval` with its own line "Your files were removed, so backups are off." (Amendment 12b), never the `Unknown` row's "deleted" words; a malformed id names no folder, never the device). The wasm `backupStop` skips any row that is not a backup notice whatever its shape, and throws on a backup notice without a whole `created_at_ms`. Only notices with `created_at_ms > last_pass_at_ms` count, and `last_pass_at_ms` is on the SERVER's clock (the previous pass's start, or the moment the person turned the backup on or chose "Back up again" since): a device clock that runs ahead would hide a notice and the pass would fill the account up again. 1. the newest `files_removed` notice turns every listed backup off with its reason, folders present or not; 2. per backup, a `backup_deleted` notice naming this device's folder, with no category id or with its category folder: `BackupDeleted` (a notice with another device's folder id counts for nothing; a gone folder still stops at step 3); 3. a device or category folder trashed or gone with no notice: `Unknown`; 4. nothing. Steps 2 and 3 are per backup. A notice wins over a restore from Trash (the accepted edge); with no notice a restore changes nothing. The words: `backup_stop_words(reason, device, folder)` and `MSG_BACK_UP_AGAIN`; Amendment 12's six lines are final as drafted, plus 12b's seventh (Guus 2026-11-07 19:04, G6). Bindings: uniffi `backup_stop`, `backup_notice_reason`, `backup_stop_words`, `backup_again_action`; wasm `backupStop`, `backupNoticeReason`, `backupStopWords`, `backupAgainAction`.
- **The first pass and a failed notice check** (spec Amendment 12c, Guus 2026-11-07 20:45): a device with no `last_pass_at` under the new engine uses `first_pass_baseline(setup_at_ms, legacy_last_backup_ms)`: the setup time (a fresh setup: turning backups on is the person's choice, older notices do not apply), or an upgraded device's last successful old-engine backup (the old engine never read notices); with both, the EARLIER (a later baseline hides more notices; on an upgraded device the old engine's last backup precedes the new engine's first start); with neither, 0, so any removal notice stops the backup. Both on the server's clock. Each pass asks `backup_pass_gate(notices, last_pass_at_ms, listing)`: `None` (the notices could not be read completely) is `CheckFailed`: upload nothing, turn nothing off, show `MSG_STOP_CHECK_FAILED` ("Couldn't check — will retry."), keep `last_pass_at_ms` (a skipped pass is not a pass), retry next pass; otherwise `Run { stopped }` = `backup_stop`. Bindings: uniffi `backup_first_pass_baseline`, `backup_pass_gate`, `backup_check_failed_words`; wasm `backupFirstPassBaseline`, `backupPassGate`, `backupCheckFailedWords`.
- **The overlap margin and acknowledged notice ids** (spec Amendment 12d, server #415 review finding 1; Guus 2026-11-08 03:16, "Go w recommended"): a notice's `created_at` is the START of the server transaction that writes it (Amendment 12a), not its commit, so a pass that read the notices while that transaction was open never saw it and the strict `created_at_ms > last_pass_at_ms` of `backup_stop` / `backup_pass_gate` never counts it afterwards (worst case row 10, the grace clock: the backup uploads again what the server just deleted). Use the v2 pair instead: fetch from `notices_since(last_pass_at_ms)` (= `last_pass_at_ms - NOTICE_OVERLAP_MS`, never below 0; the server's LD-0141 `since` is inclusive), pass the rows with their ids as `ListedNotice { id, notice, created_at_ms }`, and call `backup_pass_gate_v2(notices, last_pass_at_ms, acknowledged, listing)`. A notice is in the window when `created_at_ms > last_pass_at_ms - NOTICE_OVERLAP_MS` (10 minutes); one whose id is in `acknowledged` counts for nothing, every other one counts and steps 1-4 decide (the newest `files_removed` that COUNTS wins). `Run { stopped, acknowledged }`: `acknowledged` replaces the stored set (every id in the window, sorted, once each; ids that left the window are dropped); store it in the SAME write as the stops and the new `last_pass_at_ms`, never before them, and keep it when the person chooses "Back up again". `CheckFailed` keeps both `last_pass_at_ms` and the set. A notice without an id (`None` or empty) is never acknowledged, and an empty id never matches. Accepted edge: a backup turned on (or back on) within 10 minutes after a removal notice the device never acted on stops once, with that notice's words. The v0.2.3 functions are unchanged and documented as superseded. Bindings: uniffi `backup_notice_overlap_ms`, `backup_notices_since`, `backup_stop_v2` (`BackupNoticeRowV2` with `id`, `BackupStopOutcome`), `backup_pass_gate_v2` (`BackupPassGateV2`); wasm `backupNoticeOverlapMs`, `backupNoticesSince`, `backupStopV2`, `backupPassGateV2` (rows `{id, type, data, created_at_ms}`; an id that is not a non-empty string is no id).
- **The native photo backup, round 6.** Every keyed photo-backup call (`check`, `mark`, `ids`, `identifiers`, `clear-association`) sends `X-Beebeeb-Device-Id` from `BackupConfiguration::device_id` (the app's canonical id; 1..=128 visible ASCII, or `InvalidDeviceId`, because the server reads anything else as `''`, the shared map). `mark` refuses an answer whose `device_id` echo differs. Rule 11 is decided from the record's own `file_id` (decision 2394): `Active` + `needs_backup` → `GET /files/{id}`: live → stay `Active` and re-`mark`; trashed or 404 → `RemovedElsewhere`; anything else → nothing this pass; at most 64 lookups per pass (the page bound). One `BackupService` per `UploadService` (a `Weak` lease; `AlreadyRunning`), and one per manifest store across processes (documented, not enforceable). A saved stop is finished (`finish_stop`) when the service starts. Store and asset-source callbacks run under the service's locks and must not re-enter it.
- **The native photo backup decides with core's v2 gate (#74 r9, Amendment 12d; lead ruling 2026-11-08 "spec wins").** `BackupService` reads the notices from `notices_since(last_pass_at)` and asks `backup_pass_gate_v2` with `BackupPassState::acknowledged`; it has no overlap rule of its own (the client's `NOTICE_OVERLAP_MS` and `BackupStop::through_ms` are gone). Core's answer is ONE `update_pass_state` write: the stop (first reason kept), this pass's start on the server's clock as `last_pass_at` (never moved back; without a `Date` it stays) and the returned `acknowledged` in place of the old set. A refused write changes none of them, in memory or in the store. "Back up again" clears only the stop and keeps `last_pass_at` and `acknowledged`; a failed check stores nothing. The platform stores `BackupPassStateData { last_pass_at_ms, stopped_reason, acknowledged }` whole, in one write. The 12d vectors (17 `stop_ack`, 4 `gate_ack`, 4 `notices_since`, 1 `notice_overlap`) are replayed through the service's `gate::decide`.
- **The native photo backup (`beebeeb-client::backup`, #74 r4 and r5).** Each pass, one at a time (an async pass lock), runs the gate even with 64 uploads active. Every write of the pass state goes through `BackupManifest::update_pass_state` (re-read under the lock), so a stop sticks and `last_pass_at` never moves back. A stop is persisted FIRST, then `finish_stop` cancels every backup upload and forgets every `Queued` record; every pass while stopped runs `finish_stop` again, so a stop cut off part-way finishes itself. A configured folder the server no longer has (403/404) reaches the gate as a gone device folder (`CheckedFolder::gone`, never live, never Run); its device folder is unknown after a restart, so a `backup_deleted` notice for a gone category folder's device is not matched and the stop says `Unknown`'s words. Rule 11: the server's check counts only live copies, so `Active` + `needs_backup` = `RemovedElsewhere`, not an upload. A removed copy (`Trashed`, `Deleted`, `RemovedElsewhere`) is not even asked about until its asset's `modified_ms` or `size_bytes` differs from the record's (a side the record lacks is taken from the asset, never counted as a change); the record takes the asset as it is at the removal (a platform-reported removal clears it, so the next pass measures), the safer reading: an edit before the removal never brings the copy back. "Back up again" forgets every record and the checked folder; after a deleted-folder stop the platform `configure`s a live folder first (`find_device_folder`).
- **`run_pass`** reads records BEFORE the device tree (a finishing upload's record is then always in the listing), turns the backup off when the device or category folder was deleted elsewhere, and never writes an upload's record: the client does when the upload completes. Before planning it reads again from the file each entry whose listing differs from its record (Windows directory entries can be stale; the record holds the handle's values), so a stale entry never takes the budget (delta 3 #6). It checks what can fail (the category folder's id, every move's record, every upload's path) before its first change to the host's store or the server (delta 3 #8). On Windows and macOS a planned folder whose key folds equal (`fold_name`) to an existing server folder is that folder, so a case-only or NFC/NFD-only rename creates no sibling, and a file already where its move puts it is only re-keyed (delta 3 #2). After a move it calls `put_record`, which keeps one key per remote file. It reads the records again just before it enqueues and drops an upload whose key a finished upload has recorded meanwhile; `enqueue_upload` drops one that slips past (host obligation). Right before the handoff it re-reads each file's metadata: a file gone online-only is held back as `NotLocal`, one it cannot read as `Unreadable` (both in `PassReport::held_back`, by key), one that vanished is counted in `vanished`; the uploader (desktop D3) still never reads a placeholder whose recall bit is set. A `Changed` upload is a new version of the record's remote file, never a second file. The source is the person's file: it is read in place, never staged, moved, deleted or given new attributes; the uploader compares `Fingerprint` before the first chunk and after the last and abandons the session on any change.
- **Logs and errors carry counts and kinds, never a name, a path or a device name.**

## Range reads (`RangeOpener`, `RangePlanner`, `RangeSession` = `range_session`) — LD-0105

A range session serves reads at any offset while the download runs (desktop Windows hydration first; later the iOS loopback server and Linux FUSE), releasing each chunk as soon as it authenticates instead of after the whole file. It is the one exception to the whole-file `finish()` rule. Names in code: `chunk_stream::RangeOpener` (opens frames), `direct_transfer::range::RangePlanner` (what to grant and fetch), `beebeeb_transfer::range_session` (the session; the contract's `RangeSession`), whose only "whole" result is `range_session` → `RangeOutcome::Whole` (the contract's `RangeSession::finish()`): it is returned only when `RangeOpener::finish()` passed for this attempt (every index opened), every byte of the file reached the sink and the piece cutter holds nothing. With ONDISK = 0 an old recorded identity is ignored (spec S3: nothing to trust).

**Invariants I1–I9** (binding on every range reader and on each client's glue):
- **I1.** The release unit is one whole AEAD frame, opened by core at the requested index. No byte is released before its tag.
- **I2.** Position comes from the request: `is_last = (index == n−1)` from the session's one geometry; offset = `index × chunk_size`; decrypted length = `chunk_length(index) − 28`; `original_size` = the size the OS holds for the file (the placeholder's `FileSize`); on any mismatch, nothing is transferred.
- **I3.** Identity is fixed once per session. The format comes from the pin (`decrypt_file_metadata[_with_key]`). Frame 0 opens first: it decides an unrecorded file's format and carries a v2 file's version id. When the same metadata carries a version commitment (`RangeRequest::version`), frame 0 opens only as that v2 upload, as in the whole-file read, and a stride from authenticated metadata (`RangeRequest::authenticated_chunk_size`) must match the session's geometry.
- **I4.** One sink (placeholder) holds one attempt of one version. The identity `(object_version_id, format, v2 version_id)` is recorded before the first transfer; no record while the sink holds bytes is a mismatch. A mismatching session fails, and the sink is poisoned and emptied; it never writes into a foreign sink. Any failure after a transfer is `DirectFailedAfterWrite`.
- **I5.** A failed sink is poisoned until it is verifiably empty: no fetch for it (0 GETs), the poison survives a restart, and the client's empty step runs outside any callback. (Windows: one exclusive `CfOpenFileWithOplock` handle; unpin → IN_SYNC → dehydrate → ONDISK = 0; on any failure NOT_IN_SYNC and the pin are restored before the handle is released.)
- **I6.** "Whole" is the session's finish verdict: every index `0..n−1` opened and transferred in this attempt, and v2's last frame opened as last. It is the only path to in-sync, agreed content or "complete". A file completed across two sessions is never whole.
- **I7.** A failed demand gets a non-success status on its remaining range, never zeros or a short transfer.
- **I8.** Plaintext is `Zeroizing`: at most one chunk per transfer (plus the piece cutter's partial 4 KiB blocks), wiped after the hand-over. No temp file, no name or URL in logs.
- **I9.** The record is honest: **v1 frames carry no position, version or truncation binding.** New files are written as v2 (`WRITE_FORMAT = V2`), but legacy files stay v1, so a server or storage attacker can reorder or duplicate equal-length frames, truncate at a chunk boundary, or splice another version of the same file id, and `finish()` for v1 checks only that every index opened (the geometry is the server's statement). Also, under an `Unrecorded` pin a no-AAD blob sealed under the raw file key (an old name or thumbnail envelope) can be served as frame 0 and opens as v1, the same detection `ChunkDecryptor` does. This is the same gap the whole-file read has: streaming changes when bytes arrive, not what can arrive. The v2 guarantees (index, `is_last`, version, file bound in the AAD; truncation caught at the last chunk) apply only to v2-pinned files. Test T5 pins the v1 gap.

**Tests that hold them** (each seen red on its named mutant, task LD-0105): `chunk_stream::range::tests` T1 (index/duplicate/version/file binding; mutant: the index from the server), T2 (geometry one short / one long; mutant: `is_last` not bound from the geometry), T3 (an unrecorded v2 file with a raw-key frame; mutant: per-chunk detection), T4 (a length the geometry does not allow, v1 and v2; mutant: no length check), T5 (v1 swap, characterisation); `beebeeb-transfer` `range_tests` T6 (a tag flip at chunk k leaves exactly 0..k−1; mutant: release before open), T7 (no restart into a written sink; mutant: a failure after a write reported as nothing written), T8 (identity mismatch transfers nothing, a match resumes; mutant: the identity check skipped). T9–T11 are the desktop's.

**`RangePlanner`** (`direct_transfer/range.rs`): a new type, not built on `DownloadPlanner` (whose "Client wrapper rules" stay binding for it, `window.rs`). It holds a set of released chunks, asks for windows at any start, with grants only for the next window-size of wanted chunks, and every window carries the pin. Order: chunk 0 first (I3), the demanded chunks (oldest demand first), then read-ahead: the last chunk, forward from the furthest demand, then the gaps from the start, until whole. No later chunk starts before chunk 0 has, and chunk 0 keeps its slot and its booking until it is released, so its refetch never waits for room held by the frames that wait for it, even after the share shrank (`poll_with(.., may_fetch = false)` still starts it; the caller keeps chunk 0's booking, or calls `bookings_returned` when it gives its lease back with nothing held). Read-ahead stops on a cancel with no demand left and when the requester is gone. An idle grant ages out without spending the renewal budget and is granted again only for a demanded chunk, at most once per demand; a re-grant that ages out again spends renewals (so it ends on the pinned API route, never in a loop), and a paused session with only read-ahead asks for nothing. It composes `DownloadPlanner`'s checks through `direct_transfer/grant_check.rs` (one `check_window`: transport, file, pin, geometry, grants, method, length, `check_storage_url`, expiry inside the skew margin; one renewal rule, one 429 rule, one backoff), and a parity suite replays `direct_transfer.json`'s 21 refusal rows and 59 authority rows against it (red on a mutant that skips `check_storage_url`). Its unauthentic handler: a range session has released only frames `RangeOpener` authenticated; on that verdict it poisons the sink (I5) and releases nothing more.

**Range-read amendment to the direct-transfer client rules** (honesty trigger 2, recorded): for a range session, chunks are released in any order, each only once `RangeOpener` authenticated it at the requested index; the reorder bound is the byte share below, not a consumed prefix; "Publish plaintext only after every chunk has authenticated" reads "release a chunk only after it authenticated, and call nothing whole before the session's finish verdict".

**The in-flight split (C3) and the budget (S8):** `storage_in_flight = clamp(floor(share / (chunk + 28)), 1, 16)` (16 / 16 / 15 / 7 / 3 / 1 slots for 4–128 MiB chunks on the native 256 MiB); pinned API fetches inside a session ≤ `API_IN_FLIGHT` = 4 (the plain per-chunk API route outside a session stays at 1, desktop); window = `min(server max_window, max(8, N + 2))`. `DownloadPlanner` keeps its numbers (4 in flight, window 8) for every existing caller. `RangeBudget` is the process book: at most `MAX_SESSION_LEASES` = 4 sessions hold a lease (a fifth waits; an idle session gives its lease back, one short of room keeps it and waits for the lessor's wake); a fetch is booked before it starts when `held + len <= max(share, len)` and `total + len <= max(budget, leased × len)`, so the ciphertext held never exceeds `max(256 MiB, leased × (chunk + 28))`. `beebeeb_transfer::RangeLessor` wraps it (one per process, `RangeLessor::global()`).

**Pieces:** `PieceCutter` cuts released plaintext so every piece starts on a 4 KiB boundary and is a multiple of 4 KiB unless it ends on EoF (Cloud Files TRANSFER_DATA), for any chunk size (1 MiB, 1,000,000 bytes) and any release order, carrying unaligned heads and tails in `Zeroizing` 4 KiB blocks. `demand_chunks` widens a demand to whole pieces, so a demand never waits on a piece the next chunk completes unless that chunk is demanded too.

**Vectors:** `test-vectors/direct_range.json` (slots, window, demand → chunks, pieces, budget incl. 10 sessions × 32 MiB → at most 4 leased and ≤ 256 MiB held, planner scenarios: a seek with chunk 0 first, a cancel, the idle re-grant rule), generated by `test-vectors/tools/make_direct_range_vectors.py` (an independent implementation of the spec text; scenario rows hand-written from it) and guarded by `check-direct-range-vectors-generated.sh` (`--self-test` proves it goes red; both run in CI). The interpreter `direct_transfer::range::vectors` asserts the per-section row counts.

**What a client's glue must still do** (desktop W2): pass the minted version and the recorded identity and ONDISK into `RangeRequest`; persist the identity `record_identity` hands over before acknowledging it; on `DirectFailedAfterWrite` or `IdentityMismatch`, poison the placeholder and run the empty step (I5) before any session may write; answer `demand_failed` with a `STATUS_CLOUD_FILE_*` status (I7); mark in-sync / agreed content only on `RangeOutcome::Whole` (I6); never log a name or URL.

**Decision (core lane, 2026-11-05): ranges live in `beebeeb-transfer`, the whole-file download stays where it is.** The modular split (§16.2 row 10) names `beebeeb-upload::download` as the owner of the download move, but the L2 driver that exists for direct transfers is `beebeeb-transfer`, and the range session needs its `DirectIo` seam, discovery cache and pinned-route policy. So `range_session` and `RangeLessor` go in `beebeeb-transfer`, and the whole-file `beebeeb-upload::download` keeps row 10.

## Archives (`archives/`)

List, preview and extract zip, tar, tgz and gz (`2026-11-07-core-archives-design.md`). `ArchiveSession` is
sans-I/O over a `ByteSource`: native sources block (`ReadSeekSource`); push drivers (web) answer
`NeedBytes` through `SuppliedBytes`, at most `MAX_SUPPLIED_BYTES`, and every step is atomic, so a miss is
retried, never half-applied. Detection is by magic bytes, never the extension. Zip entries are decoded by
core's own push pipeline (raw inflate, CRC-32, WinZip AES on `aes` 0.8 and `hmac` 0.13 / `sha1` 0.11 with
`zeroize`, ZipCrypto) because zip 9's readers borrow the archive and collapse duplicate names; zip 9 is
the writer and the tests' reference reader. Passwords: `ArchivePassword` tries UTF-8, then CP437, and
once an entry proved one encoding it tries that one first. An entry proves the password only when its
own check covers data (AES; ZipCrypto with 4 or more bytes under its CRC). A protected entry that passed
its check byte and failed its CRC, before any entry proved the password, is skipped once
(`FileSkipped`), the person is asked again, and the entry is read again; `check_password` answers
`Damaged` for headers it cannot judge. Names go through `archives::names` (design §6.1); the planner numbers clashes with
`name_clash::numbered_name`; `Extraction` hands a file over (`FileEnd`) only after it verified, and binds
the run to one archive version. The preview model and every word (`ArchiveText`, 63 keys) are core's.
Vectors: `test-vectors/archives_v1.json` and the fixtures in `test-vectors/archives/`, written by
`gen_archives_v1.py` (no zlib: deflate is one fixed-Huffman block) and guarded byte for byte by
`check-archives-vectors-generated.sh`; the password fixtures come from 7-Zip and Info-ZIP. Bindings:
`WasmArchiveSession` / `WasmArchiveExtraction` (`archives.test.cjs` runs every vector row) and the UniFFI
records in `beebeeb-uniffi/src/archives.rs`.

**The native service** (`beebeeb_client::archives::ArchiveService`, `ArchiveServiceHandle` for Swift) is
the iOS driver. It reads through `DownloadService::read_with`: a `RangeReader` holds one `RangeOpener`
for one recorded version (pin and commitment from `decrypt_file_metadata`), opens frame 0 first, and
starts a new opener (frame 0 again) whenever a chunk would open twice. v1 files are read the same way,
with v1's I9 gap (no position or version binding), the gap the whole-file read has. Demands are widened
to whole chunks and supplied to a `SuppliedBytes` that holds the central directory and two chunks. Each
read first asks the server for the archive's `download_version`: another version fails the run as
`Changed`. Folders go through the Backups-checked create (a `409 name_conflict` takes the next number);
each file is staged 0600 as `archive-<instance>-<run>-<node>.bbtmp` (128 random bits per service, so a
name never repeats across processes) in the service's temp root and enqueued on the upload queue only on
`FileEnd`; it is deleted when its upload ends, when the entry is skipped, and when the run stops or fails
(the run then cancels its queued uploads and counts any that finished meanwhile). A stop is never held by
the staging backpressure. Dropping the service stops its runs; a `Staged` record deletes its file on
drop. One live service per temp root in a process; a new one cancels the uploads of the staged files an
earlier process left (`UploadService::cancel_sources_matching`) and deletes those files: only
`archive-<32 hex>-<run>-<node>.bbtmp` directly in the root, never another upload from it. The Swift
handle refuses the lightweight runtime (its tasks would stall between calls). Listing and runs
are tasks on the caller's runtime (the app's multi-thread runtime; never the File Provider extension).
Tests: `beebeeb-client/src/tests_svc_archives.rs`, against an in-process file server.

## Security invariants

- MasterKey and FileKey are NOT Clone — prevents accidental key copies in memory
- All intermediate key buffers use `Zeroizing<[u8; 32]>` — zeroed on drop
- Each file gets its own key via HKDF(master_key, file_id) — limits blast radius
- Master key IS the master secret — password wraps it, doesn't replace it
- No panics in crypto paths — everything returns Result

## Path safety on Windows: short-name aliases (task 2404)

Windows resolves a name against both the long names and the 8.3 short names of a directory, so a server name can reach
an existing entry with a different long name. `path_safety::short_name_alias(base, rel)` walks `rel` below `base` and
returns a typed `ShortNameAlias` for the first existing component whose entry's own long name differs (NTFS
comparison: Unicode simple uppercase per UTF-16 unit; `char` has only the full mapping, so the 27 Greek letters with
ypogegrammeni are mapped by hand; the volume's own `$UpCase` table can differ for `ı`, `ſ` and newer pairs). The long
name comes from the file system: `canonicalize` on the opened handle, whose answer is final, except that an 8.3-shaped
name it reports as its own is confirmed against the directory listing (some redirectors report the name as opened); a
link (opened through) or an entry that cannot be opened goes to the listing. The decision is the pure `judge` (unit
tested with stubbed answers). Never from the shape of the name alone. `base` is trusted: a user-chosen root may be
written in short form. On every other host it is `Ok(None)` without disk access.

- `safe_child`, `safe_rel_join` (every segment) and `default_output_path` refuse such a name (their `String` error).
- Core's own writes, and beebeeb-upload's downloads off Unix, go through `path_safety::TempSibling` (on Unix those
  downloads publish through `TrustedDirectory`, as the native services do on every host; its Windows form never
  replaces through a short name either): `create` refuses an output
  alias, then creates the temp exclusively (`{output}.tmp`, else `{output}.{16 hex}.tmp`: a taken name, such as a
  crash's leftover, is never opened); `publish` checks the output again, renames over the output's own name, and on
  Windows publishes a missing output without replacing (`hard_link` + remove the temp; without hard links an exclusive
  create of the output and a rename over it). `encrypt_file_to_chunks` also checks every `{N}.enc` before the first
  write. In `CoreError` a conflict is `InvalidInput` naming it (no new variant in a patch release). beebeeb-sync's
  remote delete never deletes the entry an alias reaches.
- A caller with a conflict path ("(2)", a conflict copy) calls `short_name_alias` first and takes that path on
  `Some`. Output paths built from remote names must come from `safe_rel_join` (per segment), since a write path only
  checks its last component.
- Windows tests: `tests/windows/short_names.rs` (a module of `integration`), `path_safety/short_name_windows_tests.rs`,
  `path_safety/temp_sibling_windows_tests.rs`, beebeeb-upload `windows_short_name_tests.rs`, beebeeb-sync
  `engine_windows_tests.rs`. Each proves its fixture
  aliases first; no 8.3 names on the volume skips, or fails with `CI` set.

## Design references

Design files live in the workspace root `../../design/hifi/` — never copy them into this public repo (a snapshot once published a false external-audit claim; the Claims guard CI job now fails on those strings).


L7 (2237c): folder child key wraps authenticate `beebeeb-folder-child-v1 || shared root UUID bytes (16) || item UUID bytes (16) || kind (1=file, 2=folder)` under the random folder key, without HKDF or an unbound fallback. UniFFI accepts UUID strings and handles; WASM follows its existing byte-key API. Passphrase NFC uses fallibly preallocated zeroizing scalar scratch and UTF-8 output; normalization never grows an unwiped secret buffer.

## Link labels, guest actor names, the legacy child opener (L16, task 2275)

- **Link labels:** `kdf::wrap_link_label` / `unwrap_link_label` bind a UTF-8 label to the owner's master key with HKDF-SHA256(ikm = master, no salt, info = `beebeeb-link-label-v1` || the 16-byte share id) and that same context as AES-GCM AAD, exactly like the L6 owner wraps. Writer and opener normalize to NFC (the opener never refuses non-NFC plaintext) and enforce 1..40 Unicode scalar values after NFC.
- **Guest actor names:** `kdf::seal_folder_actor_name` / `open_folder_actor_name` derive HKDF-SHA256(ikm = folder key, info = `beebeeb-folder-actor-name-v1` || the 16-byte shared root id) with the same AAD. Both sides apply ONE rule, `kdf::sanitize_actor_name`, and the writer seals its result, so core never seals a name its own opener refuses: NFC; strip every `Cc` character and the explicit table (U+00AD, U+061C, U+180E, U+200B, U+200E, U+200F, U+2028-U+202E, U+2060-U+2064, U+2066-U+206F, U+FEFF, U+FFF9-U+FFFB); NFC again; refuse a leading combining mark; 1..64 scalars after that; refuse a visibly blank name (only whitespace and the invisible-filler table, which covers every Default_Ignorable_Code_Point that is not stripped). ZWNJ, ZWJ, variation selectors and tag characters are KEPT (Persian/Indic spelling, emoji ZWJ sequences, subdivision flags). Writer refusals are `InvalidInput`; opener refusals are `Decryption`.
- **Envelope:** a JSON object with exactly the keys `cipher_suite` (the string `V1Aes256Gcm`), `nonce` (12 bytes) and `ciphertext`: all required, none `null`, no other or repeated key, no JSON array form. Key order and whitespace are free, so a hop that re-encodes the JSON (JSONB, `JSONEncoder`, pretty-printing) stays openable.
- **Strictness:** an id that is not exactly 16 bytes is `InvalidInput`; a swapped share/root id, another purpose string in the info or the AAD, another container, invalid UTF-8 or a plaintext the rules refuse is unopenable. There is no second key and no second shape.
- **The legacy child opener:** `kdf::open_legacy_child_key` opens only a 60-byte unbound frame (nonce || ciphertext || tag, empty AAD) under the folder key, and refuses a 32-byte plaintext that is valid UTF-8 (L9 rule 1), so a name or label sealed under the same folder key can never be served as a child key. There is no legacy reader for the pre-L16 label or actor-name formats.
- **Bindings:** WASM `wrapLinkLabel`, `unwrapLinkLabel`, `sealFolderActorName`, `openFolderActorName` and `openLegacyChildKey` (ids are UUID strings, keys are bytes as in L7); UniFFI `MasterKeyHandle::wrap_link_label` / `unwrap_link_label` and `FileKeyHandle::seal_folder_actor_name` / `open_folder_actor_name` / `open_legacy_child_key`. No raw key bytes cross the UniFFI boundary.
- **Label table:** `src/label_table_tests.rs` lists every HKDF info / AAD / salt label in the crate with its slot, requires them distinct, refuses an id-carrying HKDF info that prefixes another HKDF info, documents the three cross-slot prefix pairs (`beebeeb/chunk/v2` / `.../key`, `beebeeb/client-meta/v1` / `.../key`, the `beebeeb-share` salt / `beebeeb-shared-folder-index-v1`), and scans `src/` so a new `b"beebeeb…"` label cannot be added without joining the table.
- **Vectors:** version 16 carries `link_label_v1`, `folder_actor_name_v1` and `legacy_child_refusal_v1` (15 is unused: an earlier draft on the unmerged branch); the core drift guard regenerates them, and `beebeeb-wasm/js-tests/l16_labels.test.cjs` opens them through the WASM exports.

## Passkey vault and flows (B15, desktop v2)

`beebeeb_core::passkey`: ONE implementation for desktop (Rust), mobile (UniFFI) and web (WASM); a client performs only
its platform's WebAuthn call.

- **Format (web's, `repos/web/src/lib/passkey-vault.ts`):** PRF eval input = `beebeeb.io/vault-wrap-key/v1` zero-padded
  to 32; wrap key = HKDF-SHA256(PRF output, salt empty, info `beebeeb.io/vault-wrap/v1`); blob = AES-256-GCM
  `nonce(12) || ct(32) || tag(16)`, no AAD; escrowed with `POST /api/v1/auth/vault-key-escrow`
  `{credential_id: base64url(raw id), encrypted_vault_key: base64(blob)}`.
- **The PRF salt hash:** a browser turns the eval input into the CTAP2 hmac-secret salt
  `SHA-256("WebAuthn PRF" || 0x00 || input)` itself. A native hmac-secret caller (webauthn.dll with
  `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`) passes `hmac_secret_salt()` (hash applied); a PRF-input API passes
  `prf_eval_input()`. Same salt at the authenticator, same 32-byte output.
- **Wire:** `ceremony` decodes webauthn-rs options into platform-neutral `CreationOptions` / `RequestOptions` and builds
  the finish bodies web sends; for a native caller it also builds `clientDataJSON` (origin `https://<rp id>`, or the
  server's dev default `http://localhost:5173` for `localhost`).
- **Flows (`flow`):** `add_passkey` (needs a fresh `X-Confirm-Token`; a platform without PRF at create gets one LOCAL
  assertion for it, whose random challenge never reaches the server; escrow failure keeps the passkey, `escrowed:
  false`), `sign_in` (the vault outcome is `Unlocked(MasterKey)`, `NoPrf`, `NoEscrow` or `UnwrapFailed`; the escrow is
  read with the NEW session), `list_passkeys`, `remove_passkey` (UUID ids only). Errors are codes (`PasskeyError::code`),
  never a server body.
- **Vectors:** `bun scripts/passkey-vectors/from-web.ts <repos/web> > test-vectors/passkey_vault.json` (web's TS makes
  them; core must open and re-wrap byte for byte); `BB_WRITE_PASSKEY_VECTORS=1 cargo test -p beebeeb-core
  passkey_core_vectors` writes `test-vectors/passkey_vault_core.json`, which `bun scripts/passkey-vectors/web-opens-core.ts
  <repos/web>` must open (and refuse its two bad rows).
- **Server gaps (not core's):** `GET /api/v1/auth/passkeys` sends neither `last_used_at` nor whether a passkey has an
  escrow; `PasskeyInfo` reads both as `Option` so the server can add them without a core change.
- **`allow_localhost` (UniFFI / WASM passkey parse):** a host takes the value from its build configuration, never from the server or a user setting.

## The two-level lock (`flows::lock`, `screen_lock`, `beebeeb-client` `auth/lock.rs` + `auth/lock_password.rs`)

Contract: `docs/superpowers/specs/2026-11-13-two-level-lock-design.md`. Three pieces: the I/O-free state
machine `beebeeb_api::flows::LockFlow` (`SignedOut`, `Open`, `ScreenLocked`, `VaultClosed`), the pure
check record and wrong-try rule `beebeeb_core::screen_lock`, and the service on `Client`
(`start_from_store`, `lock_state`, `lock_screen`, `unlock_screen_platform_verified`,
`unlock_screen_with_password`, `lock_vault`, `set_ask_password_at_start`, `session_ended`,
`refresh_lock_from_server`, and for app lock `lock_after_away`, `app_lock`, `set_app_lock`).

- **Store entries** (through `SecretStore`, removed at both purge places in `session.rs`, kept by an
  app-only sign-out): `lock.screen_check` (the 102-byte record), `lock.attempts` (13 bytes: version,
  failures u32 BE, last failure ms u64 BE), `lock.ask_password_at_start` and `lock.vault_closed`
  (`1` / `0`; absent is off; anything else, or a failed read, starts the vault closed), and
  `lock.app_lock` (`1` / `0`; **absent is the device's default**, `flows::app_lock_default`: ON,
  and OFF only on a Mac without Touch ID; read with `read_lock_setting`, never `read_lock_flag`;
  anything else, or a failed read, counts as on on every device).
- **App lock** (owner ruling 2026-11-14) is the screen level's per-device switch. Off: a start that
  would be `ScreenLocked` is `Open` (the key loaded, nothing asked), and the automatic lock
  (`lock_after_away`: the host's away delay and the OS session lock) changes nothing; "Lock now"
  (`lock_screen`) still locks. It never touches the vault level: the start setting or a closed mark
  still starts `VaultClosed`. Turning it off needs a proof the screen unlock accepts, given for that
  change (`flows::app_lock_may_change`; `AppLockProof::PlatformVerified` or `Password`, the password
  checked and counted as the screen unlock does, offline local check included); on needs nothing.
- **The app lock default follows the device** (owner ruling 2026-12-15: "On a Mac without Touch ID
  the app lock defaults to OFF; Settings still offers it; with Touch ID unchanged").
  `flows::app_lock_default(AppLockDevice)` says what an absent entry reads as; the host states the
  device (`Client::set_app_lock_device`, `Other` when it says nothing) before the start and whenever
  it changes. Only the absent entry follows it: a stored choice stands, an unreadable entry is on,
  a closed vault stays closed, "Lock now" locks, and turning it off by hand still needs its proof.
  A Mac's host states the device with `flows::mac_app_lock_device(touch now, touch before)`: a Mac
  that has had Touch ID never becomes one without it (a closed lid or a keyboard switched off must
  not turn off, with no proof, a lock that was on); the host keeps "it could" beside the lock
  entries and counts a record it cannot read as "it could".
- **The record cannot say why it failed.** It holds no owner, so a record moved to another account
  or with an edited header fails its tag exactly as a wrong password does: `CheckOutcome::NoMatch`.
  `Unusable` is only a wrong length, version or pepper kind, or no owner. None of them ever matches.
- **Enrolment is stretch, then seal.** `screen_lock::stretch` runs while the password is in hand (at
  the accepted OPAQUE finish of `sign_in_on_device`); the `PendingScreenCheck` travels in
  `TwoFactorChallenge` / `PasswordAccepted` and is sealed (`seal`) in the step that saves the installed
  session, with the owner and the password counter `/auth/me` reports for the new session. A sign-in
  whose stretch or counter read fails installs with no record. A password change on the device
  deletes the old record and, with the password path on, enrols the new password.
- **One typed password, one count.** `counted_password_check` runs one at a time (a second try while
  one is on its way is refused and sends nothing), stores the count before any check, keeps it for a
  judged wrong password (the OPAQUE finish opened the server's answer and it did not fit,
  `LoginFinishError::WrongPassword`; the server refused a proof it judged; or the local record did not
  match), deletes it on success, and restores it for everything that judged nothing: the server's
  limit, a 401 on a live session, no record offline, an account on the legacy stretch, a finish that
  could not run, any other error. An ended session deletes it with the record. A stored count that
  does not parse becomes the longest wait, written once. After an accepted online proof the record is
  always made again from the accepted password: a stored record's counter is not authenticated and is
  never a reason to keep it. A password counter that changed at the server (`refresh_lock_from_server`)
  deletes the record and keeps the count. Only a transport failure is "the server
  cannot be reached"; an answer without a judgement (a missing route, an outage page) never falls back
  to the record.
- **An ended session.** A 401 to the session's credentials drops the key in the same call when the app
  held it (`Open`, `ScreenLocked` become `VaultClosed`; generation advances; `WorkStopped`, then
  `SessionExpired`). `Client::session_ended(store)` records it: the record and the count are deleted
  and the closed mark is written. `Client::session_revoked` is true when the server's code was
  `device_revoked`, until the next session is installed. A host that installs sessions itself with `set_session` and never
  runs a sign-in or the lock start through core stays `SignedOut` and keeps the old behaviour.
- **`Session::load_for_user` is a restore path** and answers `SecretError::VaultClosed` while the mark
  is set or cannot be read; `Client::set_session` is refused while the vault is closed. Core's own
  post-proof paths use `load_for_user_proven`. The start setting is `start_from_store`'s rule: a start
  that is closed for any reason writes the mark, so the restore path is closed with it until the
  strong install clears it; after that install every process that shares the store can restore again.
  The setting alone does not refuse this path (it could not tell a started-and-unlocked app from a
  fresh boot): a host that turns the setting on starts with `start_from_store` and nothing else.
- **Strong installs.** `unlock_known_device`, `install_new_device` and `install_recovered_session`
  all clear the mark, drop or replace the check record, reset the count and open the flow, in the
  step that saves the session (`strong_install`).
- **An install is for the session it proved, to the last step.** A password change and every strong
  install remember the account generation their credentials were set at (a recovery: the one it
  starts at) and install with `Client::install_session_at`: under the session mutex, only while the
  generation is still that one, and the lock moves in the same step. Whatever landed since (a vault
  lock, a sign-out, an ended session, another sign-in) wins: no key is installed, the lock is not
  opened, the answer is `StaleAccount`, and the credentials in the process are left alone (they are
  not this call's). A password change puts back the lock state it started in only when its install
  happened. Every step that drops, replaces or installs the session advances the generation and moves
  the lock inside one hold of the session mutex (`Client::with_session`; the lock's mutex is taken
  after the session's, never before), so the three never disagree for another thread.
- **The store follows the later call.** The install's store writes are not under that mutex, so each
  side repairs what the other may have overwritten: a refused strong install writes the closed mark
  again (it cleared it a step earlier); `lock_vault` reads its mark back after the key drop and writes
  it again when a strong install that finished just before cleared it; a refused install reads the
  process's sign-out counts (`Client::sign_outs`, taken before its first store write) and, when a
  sign-out is what overtook it, removes what it wrote (the app's token after an app sign-out, the whole
  stored session with the key and lock entries after a sign-out of the whole device), and every
  sign-out leaves the process first and the store second. A password change deletes the old check record before its install,
  whatever becomes of the install: the server has already changed the password.
- **Credentials without a key** (`set_authentication`: a password accepted for a sign-in, a passkey or
  device-link step) replace the session of an app that held the key, so they close it (`VaultClosed`);
  the strong install that follows opens it again.
- **Sign-out from a closed vault** ends the stored session with its own token
  (`Session::stored_token_for_app`, the key entry is not read) and needs no proof.
- **The replaced session.** `lock_vault` ends its session at the server, best effort, with that
  session's own token; `unlock_known_device` ends the stored session it replaced after the new one is
  installed. Both say `keep_installs` (`end_replaced_session`): the install of the app at the server
  stays, without a session, and the app registers it again after the unlock with the same `install_id`.
  A sign-out never says it (`end_retired_session`, `execute_retired_logout`): it ends the install.
- **The password path is one switch,** `ClientConfig::lock_password_path`, default off. Off: no stretch
  at sign-in, no record, no proof request, and `unlock_screen_with_password` and
  `set_ask_password_at_start` answer `PasswordCheckUnavailable` (a setting that could be turned on but
  never off would trap a person). The proof's wire shape is in `beebeeb_api::proposed`
  (`password_proof_start`, `password_proof_finish`, `password_proof_codes`) and has one caller.
- **Core applies the screen lock** (`flows::call_may_run`, `Client::check_call`; the list is the next
  section). A call asks once, where it enters core: one that was let in finishes when the screen
  locks under it (a password change does). Core's own callers use the ungated twins (`*_inner`,
  `held_key`), and three source walks in `tests_svc_auth/lock_gate.rs` fail when a public function of a
  gated file neither asks nor is listed, when any public entry point reaches an ungated twin without
  asking, or when core's own code calls a gated call it has a twin for.
- **A password change is for the session it starts with.** It reads the account generation where it
  enters and sets its new credentials only while that generation still holds, in the same hold of the
  session mutex that reads the lock state (`set_authentication_reading_lock` with `only_at`): a vault
  lock or a sign-out that landed at any point since, also between the last answer and that step, wins
  (`StaleAccount`, no key is proven or loaded again, the old check record is deleted because the server
  has changed the password). The condition is the generation, never the state name: a host that never
  starts the lock stays `SignedOut` throughout.
- **A screen lock asked for while an install holds the app closed is not lost.** Between the step that
  sets an install's credentials and the install itself (a password change, a strong unlock, a new-device
  install) the app reads `VaultClosed`, and a closed vault is never screen-locked, so `lock_screen` is
  refused there. The request is kept: `Client::ask_screen_lock` moves the lock and, when it is refused on
  a closed app that holds credentials, records the request for the account generation it was asked at.
  The record lives in the same mutex cell as the lock (`LockCell`), so it cannot be written or read
  outside a step over the lock; `install_session_at` applies it in its own hold when it installs that
  generation, and the app comes back `ScreenLocked`. Never count or record a lock request outside that
  cell (a request that raced an install was lost that way). A closed app without credentials has no
  install on its way, so nothing is recorded there, and a request recorded for older credentials is
  dropped by the install of newer ones: that proof is the newer and stronger word.
- **A password change does not close the vault under itself.** The server ends every session of the
  account, the old token included, while it answers the change. From sending that last request to its
  return the change holds `Client::password_change_finishing`, and `session_expired` ignores a refusal
  that arrives meanwhile (the work, still on the old token): the change installs the new session or
  fails, and a session that really is gone is refused again by the next request. When a vault lock or
  a sign-out wins against the change, the session the server just made for it is ended there
  (`end_retired_session`), so the winner leaves no live session behind.
- **A session the host keeps itself** (`client/adopted.rs`): `adopt_session` installs as `set_session` does, but with the account
  and key that are there already it only swaps the token, in the same generation. So a request is remembered by generation and
  renewal (`SentOn`), and a 401 to a token that was renewed since is not reported and closes nothing (`session_expired`,
  `session_refused`). Send a new kind of request with `session_headers`, or take `Authentication::sent_on` where the token is read.
- **`Client::set_session`** reads the lock and installs in one hold too, and a lock that cannot be read
  refuses it (`ClientError::State`).
- **A recovery install** is for the account generation it starts at, not the one its recovery was
  completed at: a host may sign the old account out in between (`prepare_account_replacement`).
- **Residuals.** The store can lag the process after a refused strong install: the closed mark is
  cleared before the conditional install and written again, best effort, after a refusal, and
  `lock_vault` may already have answered `survives_restart: true`. A process that stops between the two
  leaves a closed vault without its mark: the next start is `ScreenLocked` with the key loaded (when the
  start setting is off) instead of closed. Clearing the mark after the install would open the reverse
  race with a later vault lock. On a device that has been offline since a password change elsewhere, the old password
  still opens the screen lock (and only the screen). The counter is read just after the password was
  accepted, not in the same answer: a change that lands in between leaves a record that looks current
  until the server next refuses the old password online. Every Argon2id run blocks its caller for
  about a second. Tests in `beebeeb-client` run the real cost; there is no cheaper test profile.
- **Vectors.** `test-vectors/screen_lock.json` is written by `test-vectors/tools/make_screen_lock_vectors.py`
  (argon2-cffi and `cryptography`, not a port of the Rust); `scripts/check-test-vectors.sh` fails on a
  hand edit and proves its own check can go red.

### What the screen lock refuses (`beebeeb-client`)

While `ScreenLocked`, a call a person drives answers `ClientError::ScreenLocked` (inside the service's
own error where it has one) before anything is sent. A closed vault answers `ClientError::VaultClosed`
to the work and to what a person drives, whether or not it still holds credentials (a sign-in or a
password change on its way sets them, and they are for that proof alone); only the proofs that lead
out of it, a lock and a sign-out pass (`flows::closed_vault_allows`). A lock that cannot be read reads
as closed and refuses. `SignedOut` is also the state of a host that installs its sessions itself and
never starts the lock through core: nothing is refused there.

| Class | Calls | `ScreenLocked` | `VaultClosed` |
|---|---|---|---|
| The lock's own | `lock_screen`, `lock_after_away`, `app_lock`, `unlock_screen_platform_verified`, `unlock_screen_with_password`, `lock_vault`, `session_ended`, `refresh_lock_from_server`, `lock_state`, `check_call` | run | run (each by its own rule) |
| Sign-out | `sign_out_this_app`, `sign_out_whole_device`, `ServiceCoordinator::sign_out_app` / `sign_out_device` / `prepare_account_replacement`, `UploadService::sign_out` | run; a device sign-out removes **this device only** (the listed entry that carries this device's stored hardware id), any other id is refused, and so is every id when this device has no stored id (an empty one is none) or its entry carries none: such a device leaves with `sign_out_this_app` | run, with the same this-device rule |
| Sign-in and strong proofs, not gated | `sign_in*`, `submit_two_factor`, the email-code steps, `unlock_known_device`, `install_new_device*`, the recovery steps made with the recovery's own secret, signup, `open_with_passkey`, `start_device_link_for_sign_in`, `prove_session_key`, `account_signin_start` / `_poll` / `_finish_redirect` / `_install` | run: a proof stronger than the screen lock; setting its credentials closes the vault | run |
| A device link as the new device, and a recovery cancelled by id | `start_device_link`, `poll_device_link`, `poll_typed_device_link`, `acknowledge_device_link`, `send_device_link_pake`, `get_device_link_pake`, `cancel_recovery` | refused: on a locked screen a key is held, and the poll would hand opened account key material to its caller | run |
| A person, files | `session_key`; `list_files`, `list_file_records_page`, `get_file`, `get_file_record`, `shared_file_record`, `shared_folder_page`, `file_versions`, `storage_usage`, `create_folder`, `rename_entry`, `move_entry`, `trash_*`, `restore_*`, `delete_*_forever`, `restore_version`, `files::duplicate_file`; `DownloadService::open` / `save_to` / `video_range` / `read_range` / `range_reader` / `read_with` / `prepare_row`; `ThumbnailService::get`; `ArchiveService::open` / `preview` / `extract` / `open_entry`; `UploadService::list` / `upload_progress` (no answer instead of an error) / `enqueue` / `pause` / `resume` / `cancel` | refused | refused |
| A person, sharing | every call of `shares.rs`, the client calls of `contacts.rs`, `shared_with_me`, `shared_item_names` | refused | refused |
| A person, account | `setup_authenticator`, `enable_authenticator`, `remove_authenticator`, `request_account_deletion`, `change_password`, `change_email`, `create_passkey_copy`, the settings calls of `settings.rs`, `pending_device_links`, `approve_device_link`, `begin_typed_device_approval`, `approve_typed_device_link`, `deny_device_link`, every `account_approval_*` call, `list_devices`, `remove_device`, `list_account_sessions`, `revoke_account_session`, `BackupService::configure` / `back_up_again`; `set_ask_password_at_start` and `set_app_lock` need `Open` | refused | refused |
| Work | the five sync calls of `sync.rs`; `UploadService::enqueue_work` (a host's sync of a local change) / `cancel_work` (the work's cancel of an upload it queued) / `abandon` (ends the unfinished upload of a file here and at the server) / `next_transfers` / `begin_run` / `publish_pending`; `ThumbnailService::run_next`; `BackupService::next_batch` / `configure_saved` (a start putting the saved choice back); `FileProviderService::fetch_contents` / `create_folder` / `create_file` / `modify` / `delete` / `delete_local`; the products: `product_request` / `product_request_for` / `product_live` / `product_live_for` (work that belongs to one account, as everything in the background does, takes the `_for` call and names it); `send_transfer` / `send_transfer_for` (one request of `next_transfers`, on the token of that upload); every call of `WorkFiles` (`new`, `record`, `list_page`, `open`, `read`, `put`, `replace`, `trash`: one folder, one session) | run | refused |
| Not gated | constructors, event subscriptions, cache clears, a download's cancel, the queue's and the backup's bookkeeping of what the work finished, `UploadService::cancel_sources_matching` (the archive service's clean-up of its own staged files), `DownloadService::share_view_download` (account-free), `device_revoked`, `leave_revoked_device` (clears this device and sends nothing), `adopt_session` (refused on a closed vault, as `set_session` is) and `drop_adopted_session` | run | run |

Who drives a work call is the host's word. Core cannot tell a synced change from a person's: a host
that sends a person's upload through `enqueue_work` or a person's cancel through `cancel_work` (the first takes any source path and parent, and a
`UploadRequest::replacement` writes a new version of any file id), a person's download, rename or trash
through the file provider's `fetch_contents` / `create_file` / `modify` / `delete`, or reads the
thumbnail path `ThumbnailService::run_next` returns for a job it queued, is not stopped by core. Those
calls are for sync, backup and the operating system's file provider, never for the window.
While the screen is locked `ThumbnailService` stores no readable thumbnail: `run_next` still makes and
sends those of the device's own uploads and fetches none.
`enqueue_work` is not bound to a sync root: core holds no list of roots, and one supplied by the host
would be the same word.

`WorkFiles` (`work_files.rs`) is, next to the file provider's calls, the only way of the work to read a
record, a listing or a range, and to trash a file. It is for the Rust crate of a product and is **never exported** over UniFFI or WASM: a
window could then read on a locked screen. It is bound to the client, the account generation and one
folder, asks the server for a file's parent before it opens anything of it, looks again every minute of
a read, right before a trash, and when a queued replacement begins and before its first `complete`
(`UploadRecord::only_in_folder`; never after it, the server may have published it), and gives out no key and
no `Session`. A `Session` holds the account key: outside this workspace it comes only from
`NativeClientHandle::person_session`, gated as `session_key` is (`LockedAction::UseKey`).

Core cannot see either, and the host still refuses while the screen is locked (it may ask
`Client::check_call`): anything it reads from the local store or renders from memory
(`SearchService::query`, the file provider's `item` / `children` / `changes_since`,
`load_local_settings`, a `Session` or records it already holds). The operating system's file manager
reaches the sync folder on a locked screen by design (contract section 3).

## The password copy (`password_wrap`, `account_flows_wrap.rs`)
- `password_wrap::wrap_master_key` / `open_master_key` seal the master key under the account password: Argon2id at core's canonical cost with its own associated data, HKDF to the key, AES-256-GCM with the version byte and salt in the AAD, bound to the account id. Version 1 is 93 bytes and the cost is not a field: another version or length is refused. A wrong password, another account and an edited blob are all `CoreError::Decryption`. Same pattern as `screen_lock`; vectors from `test-vectors/tools/make_password_wrap_vectors.py`.
- `AccountFlow::change_password_wrapped` seals under the NEW password only when the finish leg is built, after the current password passed its step-up: a wrong current password runs no Argon2id and sends no copy. The wire builders and parsers (`password_wrap_get_request`, `parse_password_wrap_response`, `password_wrap_put_request`, `parse_password_wrap_put`) live in the same child file.

## Keys on one device (`device_seal`, `app_pin`)
- `device_seal::seal_master_key` / `open_master_key` seal the master key under 32 random bytes the app keeps in the system's own key store: HKDF to the key, AES-256-GCM with the version byte and the account id in the AAD, 61 bytes. A secret of another length or of only zeros is refused; every refusal to open is `CoreError::Decryption`. New apps store this blob, never `export_for_keychain`.
- `app_pin::hash` / `matches` keep the PIN of an app's own lock (4 to 12 ASCII digits) as a 65-byte Argon2id record; version 1 fixes the cost (64 MiB, 3 passes, 1 lane). No key comes from a PIN. The waits are `screen_lock::wait_after_ms`. Vectors of both: `test-vectors/tools/make_device_keys_vectors.py`.

## Account sign-in flow (`auth_flow/account_signin`)

The one sign-in and approval flow every client calls, without network code. New device: `SignIn::start(ClientInfo)` →
`on_started` (`Shown`: v3 QR text, 12-character code, authorize address) → `poll`/`on_token` or `finish_redirect(callback)`.
Approver: `Approval::from_scan` / `from_typed` / `from_authorize_url` → `on_response` → `Review` → `approve(&MasterKey, account_id)`
(key proof, then seal) or `approve_without_key(confirm_token, name)` (Station) or `deny`. WASM: `WasmSignIn`, `WasmApproval`
(`beebeeb-wasm/src/account_signin.rs`); the master key crosses only as a `WasmAccountKey`.

Wire conventions the server must match:
- Binary fields (`handoff_id`, `handoff_key`, `pake_message`, `message`, `approver_key`, `nonce`, `ciphertext`, `proof`,
  `server_public_key`) are sent as unpadded base64url; any base64 alphabet, padded or not, is read back.
- `/oauth/device_authorization` and `/oauth/token` bodies are forms (`is_form_request`, `form_body`); the approver routes are JSON.
- Typed code shown = `user_code` (4, from the server) + `-` + the device link's 8-character code. Only the 4 reach a request.
  A Station code is 8 characters of `BCDFGHJKLMNPQRSTVWXZ23456789`, all sent as `XXXX-XXXX`; 8 with any other character are
  refused before a request. Both groups of the 8-character code hold at least one of `A`, `E`, `U`, `Y` (`generate_signin_code`),
  so any two groups of the 12 are refused too. The code of the plain device link (v2) is unchanged.
- SPAKE2 relay: approver `POST …/{id}/pake {message}`; the device gets it as `pake_message` on a pending token answer and sends its
  answer as `pake_message` on EVERY later poll (keep the first, accept repeats); approver `GET …/{id}/pake` → `{message}` (the
  device's answer, or null). A failed confirmation sends `POST …/{id}/deny {reason: "wrong_code"}` at once. The server takes the
  same approver message again and ends the request on another one, so `Approval::poll` repeats it until it is stored.
- Key proof: `KeyProofBinding::Approval { request_id, account_id }` over the UTF-8 bytes of the request id string the lookup returned
  and of the account id string.
- `POST …/{id}/approve` body: `{via, proof, approver_key?, nonce, ciphertext}` (key) or `{via: "none", name?}` + `X-Confirm-Token`.
- Redirect: the approve answer's `redirect_to` is `<redirect_uri>?code=<code>&state=<handoff_id>`, the deny answer's
  `<redirect_uri>?error=access_denied&state=<handoff_id>`, as does the 403 `product_off` to an approve.
  The approver passes one on (`ApprovalStep::Approved`, `Approval::denied_redirect_to`, WASM `redirectTo`) only when it runs
  on the new device itself (`from_authorize_url`) and the address is one an app registers, with this request's `state`; the page opens nothing else.
- The page: `SignIn::on_started` puts the QR text after `#` of the answer's `authorization_uri` only when that is `/authorize` on
  `ClientInfo::account_origin` (none: `ACCOUNT_PAGE_ORIGIN`), an app setting that never comes from the server. The answer's
  `verification_uri`, where the person types the code, has to be exactly `/device` there, with or without a redirect. The addresses are
  compared as text (`account_signin/page.rs`), so the server sends the origin exactly as the app has it: lower case, no default
  port. A development server on another page needs its origin in the app.
- The callback: any app can open a return address. A callback whose address or `state` is not this sign-in's, a repeated
  field, or a second one during the exchange is `InvalidInput` and changes nothing. `error=access_denied` gives the ordinary
  poll: only the server's `access_denied` ends the sign-in.
- Token answer `handoff.mode` is `scan`, `redirect` or `typed`; a `redirect` seal handed to a poll is refused by the client too.
- Ends on the device: `access_denied` + `reason` `refused` (or none) → Denied, `wrong_code` → WrongCode,
  `product_off` (the account does not have the app's product) → ProductOff, other reasons → Failed;
  `expired_token` → Expired; `slow_down` adds 5 s (a longer `Retry-After` wins); 429 and 5xx keep waiting; any other error → Failed.
- Approver statuses: lookup 404 → `RequestNotFound`; 404/410 later → Ended(Expired); 409 → `AlreadyHandled`; approve 403
  `product_off` → Ended(ProductOff), any other 403 → Ended(Failed). A deny ends on 2xx, 404, 409 and 410; any other answer is
  an error and `deny` can be called again. Any answer but 2xx, 404, 409 and 410 to the approver's `pake` requests is an error after
  which `poll` goes on, and to `proof/start` one that drops the key and brings the review back.
- `Approval` holds a copy of the master key between `approve` and the answer to `proof/start`. `cancel` drops it and goes back to
  the review; the host calls it when no answer came, and on leave, hide or lock. `WasmApproval` also drops it once the
  `WasmAccountKey` it came from is past its ten minutes (`account_key_expired`).
- `beebeeb-client` (`auth/account_signin.rs`): a refused session is `Client::device_revoked` as on every other call, and
  `AccountSigninError::DeviceRevoked` says the same thing. The app then calls `leave_revoked_device`. The new device's
  requests carry no session, so no answer to them says that a device was signed out.
