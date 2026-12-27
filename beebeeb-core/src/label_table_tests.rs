//! Every domain label in `beebeeb-core`, with the slot it is used in (task 2275
//! L16, round 3, T4).
//!
//! **The collision rule.** HKDF-Expand(PRK, info) for `info = A || id` and
//! `info = B` (or `B || id'`) under the same PRK give the same key when `A` is a
//! prefix of `B` and the caller picks `id = B[len(A)..]`. So a label whose `info`
//! carries concatenated caller bytes must not be a prefix of another HKDF `info`
//! label, and no two labels may be equal. A label in another slot (AES-GCM
//! associated data, an HKDF or Argon2id salt, a SHA-256 domain prefix) never
//! meets an HKDF `info` in the same input of the same primitive, so a prefix
//! relation across slots is not a confusion; each such pair is listed in
//! [`CROSS_SLOT_PREFIX_PAIRS`] with its reason, and the list must match the
//! table exactly.
//!
//! **Completeness.** `the_table_lists_every_label_literal_in_the_crate` reads
//! every `.rs` file under `src/` and requires each `b"beebeeb` byte-string
//! literal followed by `-`, `/` or `.` to be in [`LABELS`] (or in
//! [`NOT_LABELS`]), and each table label to appear as such a literal. A new
//! label cannot be added without joining this table.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::{
    app_pin, backup, chunk_stream, cli_auth, client_meta, device_link, device_seal, encrypt, file_request,
    folder_digest, folder_key, item_id, kdf, key_entry, key_links, key_proof, local_seal, pair_kdf, passkey,
    passkey_seal, password_wrap, photo_days, photo_preview, piece_seal, product_keys, recovery, screen_lock, transfer,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// HKDF-SHA256 `info` = label || caller-supplied bytes (an id, a bucket, a
    /// flag). The L6/L8/L16 purpose labels also use the same bytes as AAD.
    InfoWithId,
    /// HKDF-SHA256 `info` = exactly the label.
    Info,
    /// HKDF-SHA256 `info` = label || product slug || `/v1`. Only a label that is this pattern written out for one slug
    /// may begin with it (`a_slug_makes_no_label_but_its_own_products`).
    InfoOfSlug,
    /// AES-256-GCM associated data = label || fields, under a key derived
    /// elsewhere (never an HKDF `info`).
    Aad,
    /// An HKDF or Argon2id salt, Argon2id associated data, or a SHA-256 domain prefix (never an
    /// HKDF `info`).
    Salt,
    /// A protocol identity/context string outside HKDF, AEAD and hashing.
    ProtocolContext,
}

struct Label {
    name: &'static str,
    bytes: &'static [u8],
    slot: Slot,
    /// The key material the label is used with (documentation only: the rule
    /// above holds for every pair, whatever its key).
    with: &'static str,
}

const fn label(name: &'static str, bytes: &'static [u8], slot: Slot, with: &'static str) -> Label {
    Label {
        name,
        bytes,
        slot,
        with,
    }
}

/// Every label in the crate. The three `opaque` labels and the constellation
/// domain are inline literals at their one use; the completeness scan pins them.
const LABELS: &[Label] = &[
    // kdf
    label(
        "kdf::FILE_KEY_INFO",
        kdf::FILE_KEY_INFO,
        Slot::InfoWithId,
        "master key; || file id",
    ),
    label(
        "kdf::SEARCH_INDEX_SHARD_INFO",
        kdf::SEARCH_INDEX_SHARD_INFO,
        Slot::InfoWithId,
        "master key; || bucket u32 LE",
    ),
    label(
        "kdf::SHARED_FOLDER_INDEX_KEY_INFO",
        kdf::SHARED_FOLDER_INDEX_KEY_INFO,
        Slot::InfoWithId,
        "folder key; || bucket u32 LE",
    ),
    label(
        "kdf::FOLDER_LINK_KEY_INFO",
        kdf::FOLDER_LINK_KEY_INFO,
        Slot::InfoWithId,
        "link combiner IKM; || presence byte",
    ),
    label(
        "kdf::FOLDER_LINK_PASSPHRASE_SALT_LABEL",
        kdf::FOLDER_LINK_PASSPHRASE_SALT_LABEL,
        Slot::Salt,
        "SHA-256(token || label) -> Argon2id salt",
    ),
    label(
        "kdf::FOLDER_CHILD_LABEL",
        kdf::FOLDER_CHILD_LABEL,
        Slot::Aad,
        "AAD under the raw folder key (no HKDF)",
    ),
    label(
        "kdf::OWNER_FILE_KEY_LABEL",
        kdf::OWNER_FILE_KEY_LABEL,
        Slot::InfoWithId,
        "master key; || F item id; also the AAD",
    ),
    label(
        "kdf::FOLDER_CUSTODY_LABEL",
        kdf::FOLDER_CUSTODY_LABEL,
        Slot::InfoWithId,
        "master key; || folder id; also the AAD",
    ),
    label(
        "kdf::LINK_OWNER_KEY_LABEL",
        kdf::LINK_OWNER_KEY_LABEL,
        Slot::InfoWithId,
        "master key; || share id; also the AAD",
    ),
    label(
        "kdf::LINK_OWNER_TOKEN_LABEL",
        kdf::LINK_OWNER_TOKEN_LABEL,
        Slot::InfoWithId,
        "master key; || share id; also the AAD",
    ),
    label(
        "kdf::INVITE_OWNER_COPY_LABEL",
        kdf::INVITE_OWNER_COPY_LABEL,
        Slot::InfoWithId,
        "master key; || folder id; also the AAD",
    ),
    label(
        "kdf::LINK_LABEL_LABEL",
        kdf::LINK_LABEL_LABEL,
        Slot::InfoWithId,
        "master key; || 16-byte share id; also the AAD",
    ),
    label(
        "kdf::FOLDER_ACTOR_NAME_INFO",
        kdf::FOLDER_ACTOR_NAME_INFO,
        Slot::InfoWithId,
        "folder key; || 16-byte root id; also the AAD",
    ),
    // folder_key, item_id
    label(
        "folder_key::FOLDER_KEY_ID_INFO",
        folder_key::FOLDER_KEY_ID_INFO,
        Slot::Info,
        "folder key",
    ),
    label(
        "item_id::NEW_ITEM_TAG_INFO",
        item_id::NEW_ITEM_TAG_INFO,
        Slot::Info,
        "master key",
    ),
    // product keys
    label(
        "product_keys::PASS_KEY_INFO",
        product_keys::PASS_KEY_INFO,
        Slot::Info,
        "master key",
    ),
    label(
        "product_keys::CHAT_KEY_INFO",
        product_keys::CHAT_KEY_INFO,
        Slot::Info,
        "master key",
    ),
    label(
        "product_keys::PRODUCT_KEY_INFO",
        product_keys::PRODUCT_KEY_INFO,
        Slot::InfoOfSlug,
        "master key; || product slug || /v1",
    ),
    label(
        "product_keys::RECORDS_KEY_INFO",
        product_keys::RECORDS_KEY_INFO,
        Slot::InfoWithId,
        "master key; || product slug",
    ),
    label(
        "product_keys::RECORDS_AAD_DOMAIN",
        product_keys::RECORDS_AAD_DOMAIN,
        Slot::Aad,
        "XChaCha20-Poly1305 AAD under the records key; || 0x00 || slug || 0x00 || record id || version",
    ),
    // encrypt
    label(
        "encrypt::NAME_KEY_INFO",
        encrypt::NAME_KEY_INFO,
        Slot::Info,
        "per-file key",
    ),
    label(
        "encrypt::THUMBNAIL_KEY_INFO",
        encrypt::THUMBNAIL_KEY_INFO,
        Slot::Info,
        "per-file key",
    ),
    label(
        "encrypt::NOTE_KEY_INFO",
        encrypt::NOTE_KEY_INFO,
        Slot::Info,
        "per-file key",
    ),
    // piece_seal, key_links
    label(
        "piece_seal::DERIVED_FOLDER_ID_INFO",
        piece_seal::DERIVED_FOLDER_ID_INFO,
        Slot::InfoWithId,
        "master key; || what the folder is for; the output is a folder id, never a key",
    ),
    label(
        "key_links::LABEL_INFO",
        key_links::LABEL_INFO,
        Slot::Info,
        "master key; || 0x00 || link id is also the AAD under the key it gives",
    ),
    label(
        "key_links::RECEIVED_INFO",
        key_links::RECEIVED_INFO,
        Slot::Info,
        "master key; || 0x00 || row id is also the AAD under the seal key of the list",
    ),
    label(
        "key_links::RECEIVED_SEAL_INFO",
        key_links::RECEIVED_SEAL_INFO,
        Slot::Info,
        "list key",
    ),
    label(
        "key_links::RECEIVED_ID_INFO",
        key_links::RECEIVED_ID_INFO,
        Slot::Info,
        "list key; the output is an HMAC key",
    ),
    // photo_preview
    label(
        "photo_preview::PREVIEW_AAD_DOMAIN",
        photo_preview::PREVIEW_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the thumbnail subkey; || 16-byte file id",
    ),
    // chunk_stream
    label(
        "chunk_stream::CHUNK_KEY_INFO_V2",
        chunk_stream::CHUNK_KEY_INFO_V2,
        Slot::Info,
        "per-file key",
    ),
    label(
        "chunk_stream::CHUNK_AAD_DOMAIN_V2",
        chunk_stream::CHUNK_AAD_DOMAIN_V2,
        Slot::Aad,
        "AAD under the v2 chunk subkey",
    ),
    // client_meta
    label(
        "client_meta::CLIENT_META_KEY_INFO",
        client_meta::CLIENT_META_KEY_INFO,
        Slot::Info,
        "master key",
    ),
    label(
        "client_meta::AAD_DOMAIN",
        client_meta::AAD_DOMAIN,
        Slot::Aad,
        "AAD under the client-meta key",
    ),
    label(
        "client_meta::SETTINGS_AAD_DOMAIN",
        client_meta::SETTINGS_AAD_DOMAIN,
        Slot::Aad,
        "per-device, per-product settings AAD under the client-meta key",
    ),
    // file_request
    label(
        "file_request::PRIV_WRAP_INFO",
        file_request::PRIV_WRAP_INFO,
        Slot::InfoWithId,
        "master key; || request id",
    ),
    label(
        "file_request::SEAL_INFO",
        file_request::SEAL_INFO,
        Slot::InfoWithId,
        "X25519 shared secret; || file id",
    ),
    // cli_auth
    label(
        "cli_auth::CLI_AUTH_INFO",
        cli_auth::CLI_AUTH_INFO,
        Slot::Info,
        "P-256 ECDH shared secret",
    ),
    // passkey seal
    label(
        "passkey_seal::PASSKEY_SEAL_KEY_INFO",
        passkey_seal::PASSKEY_SEAL_KEY_INFO,
        Slot::Info,
        "passkey PRF output",
    ),
    label(
        "passkey_seal::PASSKEY_SEAL_AAD_DOMAIN",
        passkey_seal::PASSKEY_SEAL_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the passkey-derived wrapping key",
    ),
    // master key sealed for one device
    label(
        "device_seal::DEVICE_SEAL_KEY_INFO",
        device_seal::DEVICE_SEAL_KEY_INFO,
        Slot::Info,
        "the random device secret",
    ),
    label(
        "device_seal::DEVICE_SEAL_AAD_DOMAIN",
        device_seal::DEVICE_SEAL_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the device-seal key; || version || account id",
    ),
    // app PIN record
    label(
        "app_pin::APP_PIN_LABEL",
        app_pin::APP_PIN_LABEL,
        Slot::Salt,
        "Argon2id associated data over the digits of an app PIN",
    ),
    // password copy of the master key
    label(
        "password_wrap::PASSWORD_WRAP_STRETCH_LABEL",
        password_wrap::PASSWORD_WRAP_STRETCH_LABEL,
        Slot::Salt,
        "Argon2id associated data over the account password (the stretch's own domain)",
    ),
    label(
        "password_wrap::PASSWORD_WRAP_KEY_INFO",
        password_wrap::PASSWORD_WRAP_KEY_INFO,
        Slot::Info,
        "the password-wrap Argon2id stretch",
    ),
    label(
        "password_wrap::PASSWORD_WRAP_AAD_DOMAIN",
        password_wrap::PASSWORD_WRAP_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the password-wrap key; || account id || blob header",
    ),
    // screen-lock check record
    label(
        "screen_lock::SCREEN_LOCK_STRETCH_LABEL",
        screen_lock::SCREEN_LOCK_STRETCH_LABEL,
        Slot::Salt,
        "Argon2id associated data over the account password (the stretch's own domain)",
    ),
    label(
        "screen_lock::SCREEN_LOCK_KEY_INFO",
        screen_lock::SCREEN_LOCK_KEY_INFO,
        Slot::Info,
        "the screen-lock Argon2id stretch",
    ),
    label(
        "screen_lock::SCREEN_LOCK_AAD_DOMAIN",
        screen_lock::SCREEN_LOCK_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the screen-lock check key; || owner id || record header",
    ),
    // device link
    label(
        "device_link::FINGERPRINT_DOMAIN",
        device_link::FINGERPRINT_DOMAIN,
        Slot::Salt,
        "SHA-256 domain prefix over the new-device public key",
    ),
    label(
        "device_link::QR_KEY_INFO",
        device_link::QR_KEY_INFO,
        Slot::Info,
        "ephemeral X25519 shared secret",
    ),
    label(
        "device_link::QR_AAD_DOMAIN",
        device_link::QR_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the device-link sealing key",
    ),
    label(
        "device_link::PAKE_IDENTITY_DOMAIN",
        device_link::PAKE_IDENTITY_DOMAIN,
        Slot::ProtocolContext,
        "SPAKE2 A/B identities; || link session id || role byte",
    ),
    label(
        "device_link::PAKE_ADA_DOMAIN",
        device_link::PAKE_ADA_DOMAIN,
        Slot::Salt,
        "SHA-256 domain prefix of the salted device-facts hash (ADa)",
    ),
    label(
        "device_link::PAKE_TRANSCRIPT_DOMAIN",
        device_link::PAKE_TRANSCRIPT_DOMAIN,
        Slot::Salt,
        "SHA-256 domain prefix of the typed-code transcript hash (the HKDF salt)",
    ),
    label(
        "device_link::PAKE_CONFIRM_NEW_DEVICE_INFO",
        device_link::PAKE_CONFIRM_NEW_DEVICE_INFO,
        Slot::Info,
        "SPAKE2 output, salt = transcript hash; the new device's confirmation key",
    ),
    label(
        "device_link::PAKE_CONFIRM_APPROVER_INFO",
        device_link::PAKE_CONFIRM_APPROVER_INFO,
        Slot::Info,
        "SPAKE2 output, salt = transcript hash; the approver's confirmation key",
    ),
    label(
        "device_link::PAKE_KEY_INFO",
        device_link::PAKE_KEY_INFO,
        Slot::Info,
        "SPAKE2 output, salt = transcript hash; the payload key",
    ),
    label(
        "device_link::PAKE_SHORT_CODE_INFO",
        device_link::PAKE_SHORT_CODE_INFO,
        Slot::Info,
        "SPAKE2 output, salt = transcript hash; the six-digit comparison code",
    ),
    label(
        "device_link::PAKE_AAD_DOMAIN",
        device_link::PAKE_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the typed-code payload key; || session id || direction byte",
    ),
    label(
        "device_link::SCAN_KEY_INFO",
        device_link::scan::SCAN_KEY_INFO,
        Slot::Info,
        "X25519 shared secret || the v3 QR's scan secret",
    ),
    label(
        "device_link::SCAN_AAD_DOMAIN",
        device_link::scan::SCAN_AAD_DOMAIN,
        Slot::Aad,
        "AAD under the v3 scan-seal key; || handoff id || device key || approver key",
    ),
    // account sign-in
    label(
        "account_signin::suspend::SUSPEND_AAD",
        crate::auth_flow::account_signin::suspend::SUSPEND_AAD,
        Slot::Aad,
        "AAD under the host-kept 32-byte key that seals a suspended redirect sign-in (random nonce)",
    ),
    // key proof
    label(
        "key_proof::KEY_INFO",
        key_proof::KEY_INFO,
        Slot::Info,
        "one-time X25519 shared secret",
    ),
    label(
        "key_proof::TRANSCRIPT_DOMAIN",
        key_proof::TRANSCRIPT_DOMAIN,
        Slot::ProtocolContext,
        "HMAC transcript prefix",
    ),
    // opaque (inline literals)
    label(
        "opaque x25519 identity info",
        b"beebeeb-x25519-identity",
        Slot::Info,
        "master key",
    ),
    label(
        "opaque recovery check info",
        b"beebeeb-recovery-check",
        Slot::Info,
        "master key",
    ),
    label(
        "opaque share-key salt",
        b"beebeeb-share",
        Slot::Salt,
        "HKDF salt over an X25519 secret; info = file id",
    ),
    // recovery
    label(
        "recovery::RECOVERY_SALT",
        recovery::RECOVERY_SALT,
        Slot::Salt,
        "Argon2id salt over the phrase entropy",
    ),
    // transfer
    label(
        "transfer::crypto::TRANSFER_KEY_INFO",
        transfer::crypto::TRANSFER_KEY_INFO,
        Slot::Info,
        "X25519 secret, salt = session id",
    ),
    label(
        "transfer::crypto::SAS_INFO",
        transfer::crypto::SAS_INFO,
        Slot::Info,
        "X25519 secret, salt = session id",
    ),
    // constellation (inline literal)
    label(
        "constellation confirm-code domain",
        b"beebeeb.constellation.confirm.v1\0",
        Slot::Salt,
        "SHA-256 domain prefix",
    ),
    // backup (LD-0113)
    label(
        "backup::DEVICE_ID_LABEL",
        backup::DEVICE_ID_LABEL,
        Slot::Salt,
        "SHA-256 domain prefix over the OS machine id; the output is a device id, never a key",
    ),
    // local seals (recovery snapshot and scratch stream; design note 2026-11-18)
    label(
        "local_seal::SNAPSHOT_KEY_LABEL",
        local_seal::SNAPSHOT_KEY_LABEL,
        Slot::InfoWithId,
        "account key; || file id (a local key, never a file key)",
    ),
    label(
        "local_seal::SNAPSHOT_AAD_LABEL",
        local_seal::SNAPSHOT_AAD_LABEL,
        Slot::Aad,
        "the snapshot key",
    ),
    label(
        "local_seal::SCRATCH_KEY_LABEL",
        local_seal::SCRATCH_KEY_LABEL,
        Slot::InfoWithId,
        "the session scratch key; || scratch id",
    ),
    label(
        "local_seal::SCRATCH_AAD_LABEL",
        local_seal::SCRATCH_AAD_LABEL,
        Slot::Aad,
        "the per-file scratch key",
    ),
    // the list of days a browser keeps for Photos
    label(
        "photo_days::PHOTO_DAYS_KEY_LABEL",
        photo_days::PHOTO_DAYS_KEY_LABEL,
        Slot::InfoWithId,
        "account key; || account id (a local key, never a file key)",
    ),
    label(
        "photo_days::PHOTO_DAYS_AAD_LABEL",
        photo_days::PHOTO_DAYS_AAD_LABEL,
        Slot::Aad,
        "the key of the list of days",
    ),
    // passkey vault (B15; web's format, repos/web/src/lib/passkey-vault.ts)
    label(
        "passkey::VAULT_WRAP_INFO",
        passkey::VAULT_WRAP_INFO,
        Slot::Info,
        "passkey PRF output, empty salt -> vault wrap key",
    ),
    label(
        "passkey::PRF_INPUT_LABEL",
        passkey::PRF_INPUT_LABEL,
        Slot::Salt,
        "WebAuthn PRF eval input (zero-padded to 32, then SHA-256 with the PRF context): an authenticator salt, never an HKDF info",
    ),
    // Pass browser pairing (moved from the Pass crate with the labels unchanged)
    label(
        "pair_kdf::ACCOUNT_DOMAIN",
        pair_kdf::ACCOUNT_DOMAIN,
        Slot::Salt,
        "SHA-256 domain prefix over the normalised email; the output is an account tag, never a key",
    ),
    label(
        "pair_kdf::CODE_INFO",
        pair_kdf::CODE_INFO,
        Slot::Info,
        "X25519 shared secret, transcript salt -> 6-digit comparison code",
    ),
    label(
        "pair_kdf::PAIR_KEY_INFO",
        pair_kdf::PAIR_KEY_INFO,
        Slot::Info,
        "X25519 shared secret, transcript salt -> pair key",
    ),
    label(
        "pair_kdf::MAC_KEY_INFO",
        pair_kdf::MAC_KEY_INFO,
        Slot::Info,
        "X25519 shared secret, transcript salt -> key-confirmation MAC key",
    ),
    label(
        "pair_kdf::EXT_TO_APP_INFO",
        pair_kdf::EXT_TO_APP_INFO,
        Slot::Info,
        "pair key, connection-nonce salt -> extension-to-app channel key",
    ),
    label(
        "pair_kdf::APP_TO_EXT_INFO",
        pair_kdf::APP_TO_EXT_INFO,
        Slot::Info,
        "pair key, connection-nonce salt -> app-to-extension channel key",
    ),
    // Pass key entry: the ids of new things, and Pass's own envelope labels
    label(
        "key_entry::VAULT_ID_LABEL",
        key_entry::VAULT_ID_LABEL,
        Slot::Info,
        "Pass product key (no salt) -> first vault id",
    ),
    label(
        "key_entry::ITEM_ID_LABEL",
        key_entry::ITEM_ID_LABEL,
        Slot::Info,
        "Pass product key -> key entry item id",
    ),
    label(
        "key_entry::FIELD_ID_LABEL",
        key_entry::FIELD_ID_LABEL,
        Slot::InfoWithId,
        "Pass product key; || field name",
    ),
    label(
        "key_entry::AAD_ITEM_V1",
        key_entry::AAD_ITEM_V1,
        Slot::Aad,
        "Pass envelope v1 AAD; || vault id || item id",
    ),
    label(
        "key_entry::AAD_ITEM_V2",
        key_entry::AAD_ITEM_V2,
        Slot::Aad,
        "Pass envelope v2 AAD under the item key; || vault id || item id",
    ),
    label(
        "key_entry::AAD_ITEM_KEY_V1",
        key_entry::AAD_ITEM_KEY_V1,
        Slot::Aad,
        "Pass item-key wrap AAD under the vault key; || vault id || item id",
    ),
    label(
        "key_entry::AAD_VAULT_META_V1",
        key_entry::AAD_VAULT_META_V1,
        Slot::Aad,
        "Pass vault name AAD under the vault key; || vault id",
    ),
    label(
        "key_entry::AAD_VAULT_KEY_V1",
        key_entry::AAD_VAULT_KEY_V1,
        Slot::Aad,
        "Pass vault-key wrap AAD under the Pass product key; || vault id",
    ),
    // folder digest: BLAKE3 `derive_key` contexts (str consts, not `b"..."` literals)
    label(
        "folder_digest::DIGEST_CONTEXT",
        folder_digest::DIGEST_CONTEXT.as_bytes(),
        Slot::Salt,
        "BLAKE3 derive_key context: count || child records",
    ),
    label(
        "folder_digest::NAME_HASH_CONTEXT",
        folder_digest::NAME_HASH_CONTEXT.as_bytes(),
        Slot::Salt,
        "BLAKE3 derive_key context: name ciphertext string",
    ),
];

/// Table labels that are `&str` consts (BLAKE3 `derive_key` contexts), so the
/// completeness scan for `b"beebeeb` literals cannot see them.
const STR_CONTEXT_LABELS: &[&str] = &["folder_digest::DIGEST_CONTEXT", "folder_digest::NAME_HASH_CONTEXT"];

/// Every pair where one label is a prefix of another, with why it is not a
/// confusion. `every_prefix_pair_is_documented` requires this list to be exact.
const CROSS_SLOT_PREFIX_PAIRS: &[(&str, &str, &str)] = &[
    (
        "product_keys::PRODUCT_KEY_INFO",
        "product_keys::PASS_KEY_INFO",
        "the longer label is the pattern written out for one slug: the same key of the same product, on purpose",
    ),
    (
        "product_keys::PRODUCT_KEY_INFO",
        "product_keys::CHAT_KEY_INFO",
        "the longer label is the pattern written out for one slug: the same key of the same product, on purpose",
    ),
    (
        "product_keys::RECORDS_AAD_DOMAIN",
        "product_keys::RECORDS_KEY_INFO",
        "the domain is XChaCha20-Poly1305 associated data under the records key; the longer label is only the HKDF \
         info that derives that key from the master key",
    ),
    (
        "folder_digest::DIGEST_CONTEXT",
        "folder_digest::NAME_HASH_CONTEXT",
        "both are BLAKE3 derive_key contexts, never an HKDF info; derive_key hashes the context to a key, so the \
         shorter context being a prefix of the longer gives unrelated keys",
    ),
    (
        "chunk_stream::CHUNK_AAD_DOMAIN_V2",
        "chunk_stream::CHUNK_KEY_INFO_V2",
        "the domain is only AES-GCM associated data under the v2 chunk subkey; the key info is only the HKDF info \
         that derives that subkey from the per-file key (see the_chunk_v2_domain_and_key_info_are_different_key_types)",
    ),
    (
        "key_links::RECEIVED_INFO",
        "key_links::RECEIVED_SEAL_INFO",
        "both are whole HKDF infos without caller bytes, under different keys: the shorter gives the list key from the \
         master key, the longer the seal key from the list key; as associated data the shorter goes on with 0x00",
    ),
    (
        "key_links::RECEIVED_INFO",
        "key_links::RECEIVED_ID_INFO",
        "both are whole HKDF infos without caller bytes, under different keys: the shorter gives the list key from the \
         master key, the longer the HMAC key of the row ids from the list key",
    ),
    (
        "client_meta::AAD_DOMAIN",
        "client_meta::CLIENT_META_KEY_INFO",
        "the domain is only AES-GCM associated data under the client-meta key; the key info is only the HKDF info \
         that derives that key from the master key (same split as the chunk pair)",
    ),
    (
        "opaque share-key salt",
        "kdf::SHARED_FOLDER_INDEX_KEY_INFO",
        "`beebeeb-share` is an HKDF salt over an X25519 shared secret (its info is the file id); the index label is an \
         HKDF info over a folder key: different input slots and different IKMs",
    ),
    (
        "device_link::QR_AAD_DOMAIN",
        "device_link::QR_KEY_INFO",
        "the domain is AES-GCM associated data under the device-link subkey; the longer label is only the HKDF info \
         that derives that subkey from an ephemeral X25519 secret",
    ),
    (
        "device_link::SCAN_AAD_DOMAIN",
        "device_link::SCAN_KEY_INFO",
        "the domain is AES-GCM associated data under the v3 scan-seal key; the longer label is only the HKDF info \
         that derives that key from the X25519 secret and the scan secret",
    ),
    (
        "passkey_seal::PASSKEY_SEAL_AAD_DOMAIN",
        "passkey_seal::PASSKEY_SEAL_KEY_INFO",
        "the domain is AES-GCM associated data under the passkey wrapping key; the longer label is only the HKDF \
         info that derives that key from passkey PRF output",
    ),
    (
        "device_seal::DEVICE_SEAL_AAD_DOMAIN",
        "device_seal::DEVICE_SEAL_KEY_INFO",
        "the domain is AES-GCM associated data under the device-seal key; the longer label is only the HKDF info \
         that derives that key from the device secret",
    ),
    (
        "password_wrap::PASSWORD_WRAP_AAD_DOMAIN",
        "password_wrap::PASSWORD_WRAP_KEY_INFO",
        "the domain is AES-GCM associated data under the password-wrap key; the longer label is only the HKDF info \
         that derives that key from the Argon2id stretch",
    ),
    (
        "password_wrap::PASSWORD_WRAP_AAD_DOMAIN",
        "password_wrap::PASSWORD_WRAP_STRETCH_LABEL",
        "the domain is AES-GCM associated data under the password-wrap key; the longer label is only the Argon2id \
         associated data of the stretch that key comes from",
    ),
    (
        "screen_lock::SCREEN_LOCK_AAD_DOMAIN",
        "screen_lock::SCREEN_LOCK_KEY_INFO",
        "the domain is AES-GCM associated data under the screen-lock check key; the longer label is only the HKDF \
         info that derives that key from the Argon2id stretch",
    ),
    (
        "screen_lock::SCREEN_LOCK_AAD_DOMAIN",
        "screen_lock::SCREEN_LOCK_STRETCH_LABEL",
        "the domain is AES-GCM associated data under the screen-lock check key; the longer label is only the \
         Argon2id associated data of the stretch that key comes from",
    ),
    (
        "device_link::PAKE_AAD_DOMAIN",
        "device_link::PAKE_KEY_INFO",
        "the domain is AES-GCM associated data under the typed-code payload key; the longer label is only the HKDF \
         info that derives that key from the SPAKE2 output",
    ),
    (
        "device_link::PAKE_AAD_DOMAIN",
        "device_link::PAKE_SHORT_CODE_INFO",
        "the domain is AES-GCM associated data under the typed-code payload key; the longer label is only the HKDF \
         info that derives the comparison code from the SPAKE2 output",
    ),
];

/// `b"beebeeb…"` literals under `src/` that are not product labels.
const NOT_LABELS: &[(&[u8], &str)] = &[(
    b"beebeeb-test-salt-16b",
    "src/bin/generate_test_vectors.rs: the fixed Argon2id salt of the test-vector generator",
)];

fn is_hkdf_info(slot: Slot) -> bool {
    matches!(slot, Slot::InfoWithId | Slot::Info | Slot::InfoOfSlug)
}

fn find(name: &str) -> &'static Label {
    LABELS
        .iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("no label named {name}"))
}

#[test]
fn every_label_is_distinct_and_no_id_carrying_info_is_a_prefix_of_another_info() {
    assert_eq!(LABELS.len(), 96, "a label was added or removed: review the slot rules");
    for (i, a) in LABELS.iter().enumerate() {
        assert!(!a.with.is_empty());
        for b in &LABELS[i + 1..] {
            assert_ne!(a.bytes, b.bytes, "{} and {} are the same label", a.name, b.name);
            for (short, long) in [(a, b), (b, a)] {
                assert!(
                    !(short.slot == Slot::InfoWithId && is_hkdf_info(long.slot) && long.bytes.starts_with(short.bytes)),
                    "{} is a prefix of {}: `{} || id` can equal an HKDF info of {}",
                    short.name,
                    long.name,
                    short.name,
                    long.name
                );
            }
        }
    }
}

/// `beebeeb/product/<slug>/v1` is the label of that product and of nothing else, whatever the slug: no other label begins
/// with the pattern. That no label with an id can grow into it is the rule of the first test.
#[test]
fn a_slug_makes_no_label_but_its_own_products() {
    let pattern = product_keys::PRODUCT_KEY_INFO;
    let mut fixed = Vec::new();
    for l in LABELS.iter().filter(|l| l.slot != Slot::InfoOfSlug) {
        let Some(rest) = l.bytes.strip_prefix(pattern) else {
            continue;
        };
        let slug = rest
            .strip_suffix(product_keys::PRODUCT_KEY_INFO_END)
            .and_then(|slug| std::str::from_utf8(slug).ok())
            .filter(|slug| product_keys::is_product_slug(slug))
            .unwrap_or_else(|| panic!("{} begins like the label of a product and is none", l.name));
        assert_eq!(l.slot, Slot::Info, "{}", l.name);
        fixed.push(slug);
    }
    assert_eq!(
        fixed,
        ["pass", "chat"],
        "a product with a fixed label: compare its key in product_keys.rs"
    );
}

#[test]
fn every_prefix_pair_is_documented() {
    let mut found = Vec::new();
    for a in LABELS {
        for b in LABELS {
            if a.name != b.name && b.bytes.starts_with(a.bytes) {
                found.push((a.name, b.name));
            }
        }
    }
    found.sort();
    let mut documented: Vec<(&str, &str)> = CROSS_SLOT_PREFIX_PAIRS.iter().map(|(a, b, _)| (*a, *b)).collect();
    documented.sort();
    assert_eq!(
        found, documented,
        "a prefix pair is new or gone: document it with its reason"
    );
    for (short, long, why) in CROSS_SLOT_PREFIX_PAIRS {
        assert!(!why.is_empty());
        let (short, long) = (find(short), find(long));
        assert!(
            !(short.slot == Slot::InfoWithId && is_hkdf_info(long.slot)),
            "{} -> {} is a real HKDF confusion, not a documented cross-slot pair",
            short.name,
            long.name
        );
    }
}

/// The documented `beebeeb/chunk/v2` / `beebeeb/chunk/v2/key` pair is not a
/// confusion: the shorter string is only ever AES-GCM associated data and the
/// longer only ever the HKDF info of the v2 chunk subkey. They are inputs of
/// different primitives, and the AAD can never be read as the key info.
#[test]
fn the_chunk_v2_domain_and_key_info_are_different_key_types() {
    use chunk_stream::{
        CHUNK_AAD_DOMAIN_V2, CHUNK_KEY_INFO_V2, ChunkFormat, chunk_aad_v2, derive_chunk_key_v2, open_chunk,
    };

    assert!(CHUNK_KEY_INFO_V2.starts_with(CHUNK_AAD_DOMAIN_V2));
    let file_key = kdf::FileKey::from_bytes([0x5a; 32]);
    let file_id = "22750000-0000-4000-8000-000000000001";

    // 1. The subkey is HKDF(file key, the key info). The domain in the info
    //    slot would be a different key, and so is the raw file key.
    let subkey = derive_chunk_key_v2(&file_key);
    assert_eq!(
        subkey.as_bytes(),
        kdf::derive_file_subkey(&file_key, CHUNK_KEY_INFO_V2).as_bytes()
    );
    let domain_as_info = kdf::derive_file_subkey(&file_key, CHUNK_AAD_DOMAIN_V2);
    assert_ne!(subkey.as_bytes(), domain_as_info.as_bytes());
    assert_ne!(subkey.as_bytes(), file_key.as_bytes());

    // 2. Every v2 AAD is the domain then u32_be(len(file id)): byte 16 is the
    //    high byte of a length, never the '/' of "/key".
    let nonce = [0x09; 12];
    let aad = chunk_aad_v2(file_id.as_bytes(), &nonce, 0, true);
    assert!(aad.starts_with(CHUNK_AAD_DOMAIN_V2));
    assert_eq!(aad[16..20], 36u32.to_be_bytes());
    assert!(!aad.starts_with(CHUNK_KEY_INFO_V2));

    // 3. A frame sealed under the subkey with that AAD opens through the real
    //    reader, and under no key or AAD built from the other label's slot.
    let frame = encrypt::seal_raw_with_nonce(&subkey, &nonce, b"chunk", &aad).unwrap();
    assert_eq!(
        open_chunk(&file_key, file_id, &nonce, 0, true, ChunkFormat::V2, &frame).unwrap(),
        b"chunk"
    );
    assert!(encrypt::open_raw_with_aad(&domain_as_info, &frame, &aad).is_err());
    assert!(encrypt::open_raw_with_aad(&file_key, &frame, &aad).is_err());
    assert!(encrypt::open_raw_with_aad(&subkey, &frame, CHUNK_KEY_INFO_V2).is_err());
    assert!(encrypt::open_raw_with_aad(&subkey, &frame, CHUNK_AAD_DOMAIN_V2).is_err());
}

/// The bytes of every `b"beebeeb…"` literal (followed by `-`, `/` or `.`) in `src`.
fn label_literals_in(src: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(at) = rest.find("b\"beebeeb") {
        let body = &rest[at + 2..];
        let mut bytes = Vec::new();
        let mut chars = body.char_indices();
        let mut end = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    end = Some(i);
                    break;
                }
                '\\' => match chars.next().map(|(_, e)| e) {
                    Some('0') => bytes.push(0),
                    Some('\\') => bytes.push(b'\\'),
                    Some('"') => bytes.push(b'"'),
                    Some('n') => bytes.push(b'\n'),
                    other => panic!("unhandled escape {other:?} in a beebeeb byte-string literal"),
                },
                c if c.is_ascii() => bytes.push(c as u8),
                c => panic!("non-ASCII {c:?} in a byte-string literal"),
            }
        }
        let end = end.expect("unterminated byte-string literal");
        if matches!(bytes.get(7), Some(b'-' | b'/' | b'.')) {
            out.push(bytes);
        }
        rest = &body[end + 1..];
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_table_lists_every_label_literal_in_the_crate() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let this_file = src.join("label_table_tests.rs");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.retain(|f| *f != this_file);
    assert!(files.len() > 40, "the scan must read the crate (read {})", files.len());

    let mut seen = BTreeSet::new();
    for file in &files {
        for literal in label_literals_in(&std::fs::read_to_string(file).unwrap()) {
            let listed = LABELS.iter().any(|l| l.bytes == literal.as_slice())
                || NOT_LABELS.iter().any(|(b, _)| *b == literal.as_slice());
            assert!(
                listed,
                "{}: {:?} is not in LABELS or NOT_LABELS",
                file.display(),
                String::from_utf8_lossy(&literal)
            );
            seen.insert(literal);
        }
    }
    for l in LABELS.iter().filter(|l| !STR_CONTEXT_LABELS.contains(&l.name)) {
        assert!(
            seen.contains(l.bytes),
            "{} is listed but is not a literal in src/",
            l.name
        );
    }
    for (bytes, why) in NOT_LABELS {
        assert!(seen.contains(*bytes), "stale NOT_LABELS entry: {why}");
    }
}

#[test]
fn the_literal_scanner_reads_escapes_and_skips_non_labels() {
    let found = label_literals_in(r#"x(b"beebeeb-a-v1"); y(b"beebeeb"); z(b"beebeeb!"); w(b"beebeeb.c.v1\0");"#);
    assert_eq!(found, vec![b"beebeeb-a-v1".to_vec(), b"beebeeb.c.v1\0".to_vec()]);
}
