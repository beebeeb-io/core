//! The key of a file this account added to a folder it shares, published for the folder's members.
//!
//! The file is uploaded under the account's own key, so members cannot open it until its key is
//! sealed under the folder's (L7) and sent. What is still to be sent is kept in the store before
//! any request, survives a restart, and is tried again for a week. It never fails the upload.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use beebeeb_api::{
    ApiError,
    routes::{ExtraFields, folder_links, invites, shared_folders},
};
use beebeeb_core::{
    kdf::derive_file_key,
    owned_keys::unwrap_folder_custody,
    share_flow::folder_keys::{FolderWrapFormat, seal_folder_child},
};
use serde_json::Value;

use super::run::{RUN_LEASE_MS, later, passing, wait_ms};
use super::*;

const PUBLISH_KIND: &str = "folder-key-publish-v1";
const PUBLISH_FOR_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const PUBLISH_PER_CALL: usize = 20;
const FIRST_WAIT_MS: u64 = 5_000;
const LONGEST_WAIT_MS: u64 = 60 * 60 * 1000;
const MAX_ANCESTORS: usize = 32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingKey {
    file_id: String,
    parent_id: String,
    /// The shared folder, once found: a later try need not look again.
    #[serde(default)]
    root_id: Option<String>,
    #[serde(default)]
    waits: u32,
}

/// A sealed value or an answer that does not read: tried again, as a refusal is.
fn unread() -> ClientError {
    ClientError::State
}

impl UploadService {
    /// Remembers that the key of a new file may have to go to the members of a shared folder.
    pub(super) fn queue_key_publication(&self, record: &UploadRecord, now_ms: i64) -> Result<(), UploadServiceError> {
        let Some(parent_id) = record.parent_id.clone().filter(|_| record.replacement.is_none()) else {
            return Ok(());
        };
        if !self.in_run() {
            return Ok(());
        }
        let payload = serde_json::to_vec(&PendingKey {
            file_id: record.file_id.clone(),
            parent_id,
            root_id: None,
            waits: 0,
        })
        .map_err(|_| UploadServiceError::State)?;
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .enqueue_transfer(PUBLISH_KIND, &payload, 1, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        Ok(())
    }

    /// Sends the keys that wait to be published and whose turn it is. A host calls it when it
    /// starts and when the network returns; every run ends with it.
    pub async fn publish_pending(&self, now_ms: i64) -> Result<(), UploadServiceError> {
        self.client.work_call()?;
        let lease_until = now_ms.checked_add(RUN_LEASE_MS).ok_or(UploadServiceError::State)?;
        for _ in 0..PUBLISH_PER_CALL {
            let claimed = self
                .store
                .lock()
                .map_err(|_| UploadServiceError::State)?
                .claim_transfer_kind(PUBLISH_KIND, now_ms, lease_until)
                .map_err(|_| UploadServiceError::State)?;
            let Some(transfer) = claimed else {
                break;
            };
            let expired = now_ms.saturating_sub(transfer.created_at) >= PUBLISH_FOR_MS;
            let pending = serde_json::from_slice::<PendingKey>(&transfer.payload).ok();
            let Some(mut pending) = pending.filter(|_| !expired) else {
                self.store
                    .lock()
                    .map_err(|_| UploadServiceError::State)?
                    .mark_transfer_failed(transfer.id, "the key was not published", now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                continue;
            };
            let outcome = self.publish_key(&mut pending, now_ms).await;
            let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
            let Err(error) = outcome else {
                store
                    .mark_transfer_succeeded(transfer.id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                continue;
            };
            let passes = passing(&error);
            let after_ms = wait_ms(pending.waits, passes.flatten(), FIRST_WAIT_MS, LONGEST_WAIT_MS);
            pending.waits = pending.waits.saturating_add(1);
            let payload = serde_json::to_vec(&pending).map_err(|_| UploadServiceError::State)?;
            store
                .update_transfer_payload(transfer.id, &payload, now_ms)
                .map_err(|_| UploadServiceError::State)?;
            store
                .postpone_transfer(transfer.id, later(now_ms, after_ms), now_ms)
                .map_err(|_| UploadServiceError::State)?;
            // Without a network, or with an account that changed, the next one fares no better.
            if passes.is_some() || matches!(error, ClientError::StaleAccount) {
                break;
            }
        }
        Ok(())
    }

    /// Publishes one key. Done as well when the file is in no folder that is shared now, and
    /// when its folder has to be converted by the owner first: that conversion sends every key.
    async fn publish_key(&self, pending: &mut PendingKey, now_ms: i64) -> Result<(), ClientError> {
        let session_key = self.client.held_key()?;
        let generation = session_key.generation();
        if pending.root_id.is_none() {
            pending.root_id = self.shared_root(generation, &pending.parent_id, now_ms).await?;
        }
        let Some(root_id) = pending.root_id.as_deref() else {
            return Ok(());
        };
        let custody = self
            .client
            .folder_custody(generation, root_id)
            .await
            .map_err(client_error)?
            .ok_or_else(unread)?;
        let master = session_key.master_key();
        let custody = STANDARD.decode(custody).map_err(|_| unread())?;
        let folder_key = unwrap_folder_custody(master, root_id, &custody).map_err(|_| unread())?;
        let file_key = derive_file_key(master, pending.file_id.as_bytes());
        let encrypted_file_key = seal_folder_child(
            FolderWrapFormat::L7,
            &folder_key,
            root_id,
            &pending.file_id,
            false,
            &file_key,
        )
        .map_err(|_| unread())?;
        let request = shared_folders::Publish {
            format: "l7",
            keys: vec![shared_folders::ItemKey {
                file_id: pending.file_id.clone(),
                encrypted_file_key,
            }],
        };
        match self
            .client
            .execute_for_generation(&shared_folders::publish(root_id), &request, generation)
            .await
        {
            Err(ClientError::Api(ApiError::Server(error)))
                if error.status == 409 && error.is_code("upgrade_required") =>
            {
                Ok(())
            }
            answer => answer.map(|_| ()),
        }
    }

    /// The nearest folder from `parent_id` up that has a key of its own and is shared now.
    async fn shared_root(&self, generation: u64, parent_id: &str, now_ms: i64) -> Result<Option<String>, ClientError> {
        let mut above = Some(parent_id.to_owned());
        for _ in 0..MAX_ANCESTORS {
            let Some(folder_id) = above else {
                break;
            };
            let custody = self.client.folder_custody(generation, &folder_id).await;
            if custody.map_err(client_error)?.is_some() && self.is_shared_now(generation, &folder_id, now_ms).await? {
                return Ok(Some(folder_id));
            }
            above = self
                .client
                .folder_parent(generation, &folder_id)
                .await
                .map_err(client_error)?;
        }
        Ok(None)
    }

    /// Whether a link or an invite of the folder is live: what ended gets no new keys.
    async fn is_shared_now(&self, generation: u64, folder_id: &str, now_ms: i64) -> Result<bool, ClientError> {
        let links = self
            .client
            .execute_for_generation(&folder_links::list(Some(folder_id)), &(), generation)
            .await?;
        let linked = links.links.iter().any(|link| {
            link.folder_id == folder_id
                && link.extra.get("revoked_at").is_none_or(Value::is_null)
                && lasts(link.expires_at.as_deref(), now_ms)
        });
        if linked {
            return Ok(true);
        }
        let sent = self
            .client
            .execute_for_generation(&invites::sent(), &(), generation)
            .await?;
        let text = |fields: &ExtraFields, name: &str| fields.get(name).and_then(Value::as_str).map(str::to_owned);
        Ok(sent.invites.iter().any(|invite| {
            invite.file_id.as_deref() == Some(folder_id)
                && invite.extra.get("is_folder_share").and_then(Value::as_bool) == Some(true)
                && matches!(invite.status.as_str(), "invited" | "claimed" | "approved")
                && lasts(text(&invite.extra, "expires_at").as_deref(), now_ms)
        }))
    }
}

fn client_error(error: crate::row_keys::RowKeyError) -> ClientError {
    match error {
        crate::row_keys::RowKeyError::Client(error) => error,
        crate::row_keys::RowKeyError::Unavailable => unread(),
    }
}

/// Whether something that ends at `expires_at` (never, without one) has not ended.
fn lasts(expires_at: Option<&str>, now_ms: i64) -> bool {
    expires_at.is_none_or(|at| chrono::DateTime::parse_from_rfc3339(at).is_ok_and(|at| at.timestamp_millis() > now_ms))
}
