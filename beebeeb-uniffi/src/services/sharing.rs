// The errors carry their whole cause; they are rare, so their size on the stack does not matter.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;

use base64::Engine;
use beebeeb_client::shares::{InviteAnswer, LinkState, ShareServiceError, share_request, unix_time};
use beebeeb_core::auth_flow::{HttpRequest, Method};
use beebeeb_core::encrypt::decrypt_name_metadata;
use beebeeb_core::share_flow::{
    ShareFlowError,
    access::{MemberPermission, set_member_access_request},
    cancel_invite_request, display_form,
    folder::{FolderLinkInput, rebuild_folder_link},
    folder_keys::CustodyMemory,
    link::{LinkOptions, rebuild_bundle_link, rebuild_link},
    request::{RequestOptions, rebuild_request_link},
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::*;
use crate::SecretString;

/// The state of a link, a person share or a file request (a closed request is `Revoked`).
#[uniffi::remote(Enum)]
pub enum LinkState {
    Active,
    Expired,
    Revoked,
    Pending,
    Claimed,
    Approved,
    Denied,
}

/// `ContactKeyChanged`: nothing is shared. Show the warning; after the person accepts `public_key`
/// (`ContactServiceHandle.accept_sender`, with the address), call again. `contact_id` is `None` for
/// someone who is no contact now, such as a person with a new account.
#[uniffi::remote(Enum)]
pub enum InviteAnswer {
    /// `left_out` as `CreatedLinkData.left_out`.
    Stored {
        invite_id: String,
        state: LinkState,
        left_out: u32,
    },
    ContactKeyChanged {
        contact_id: Option<String>,
        public_key: Vec<u8>,
    },
}

/// A link the server stored. `link` carries the link key after `#key=`: copy it, show `display`.
/// `display` still names the link's token, so it is a secret too: wiped, and never printed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CreatedLinkData {
    pub share_id: String,
    pub link: SecretString,
    pub display: SecretString,
    /// A folder link: how many items in the folder are not shared, because this device does not show
    /// them there yet or because they came through a file request.
    pub left_out: u32,
}

/// One link of the account: to a file, to a bundle of files, or to a folder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ShareLinkData {
    pub id: String,
    /// The file or folder; for a bundle its first file.
    pub item_id: String,
    pub is_folder: bool,
    pub is_bundle: bool,
    /// A file link's decrypted file name; `None` when it does not open, and for a folder link.
    pub name: Option<String>,
    /// A folder link's label.
    pub label: Option<String>,
    /// The full link with its key; `None`: not on this device (revoke and make a new one).
    pub url: Option<SecretString>,
    pub state: LinkState,
    /// A folder link's `view`, `add` or `edit`.
    pub access_level: Option<String>,
    pub paused: bool,
    pub has_passphrase: bool,
    pub max_opens: Option<u64>,
    pub open_count: u64,
    pub download_count: u64,
    pub size_bytes: Option<u64>,
    /// Times are Unix seconds.
    pub created_at: Option<i64>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ShareInviteData {
    pub id: String,
    pub item_id: String,
    /// The other person: the sender of an incoming invite, the recipient of a sent one.
    pub email: String,
    /// `None` when the name does not open with this account's keys.
    pub name: Option<String>,
    pub is_folder: bool,
    pub size_bytes: Option<u64>,
    /// `read`, `add`, `write` or `admin`.
    pub permission: String,
    pub state: LinkState,
    pub created_at: Option<i64>,
    pub expires_at: Option<i64>,
    /// The key an incoming share was sealed with, for `ContactServiceHandle.accept_sender`.
    pub sender_public_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileRequestData {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    /// The upload link; `None` when it cannot be rebuilt.
    pub url: Option<SecretString>,
    pub state: LinkState,
    pub target_folder_id: Option<String>,
    pub max_files: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub files_received: u64,
    pub total_bytes_received: u64,
    pub created_at: Option<i64>,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FolderActivityData {
    pub id: String,
    /// `files_added`, `items_renamed`, `items_moved` or `items_deleted`.
    pub kind: String,
    pub item_count: u64,
    /// The guest's name, when they gave one and it opens.
    pub actor: Option<String>,
    /// The label of the link it came through.
    pub label: Option<String>,
    pub first_at: Option<i64>,
    pub last_at: Option<i64>,
}

/// Persist `folder_id` durably in the device's custody memory, then answer true. False stops the
/// flow before it uses the folder's key.
#[uniffi::export(callback_interface)]
pub trait FolderCustodyCallback: Send + Sync {
    fn record_custody_seen(&self, folder_id: String) -> bool;
}

#[derive(uniffi::Object)]
pub struct ShareServiceHandle {
    pub(super) root: Arc<NativeClientHandle>,
}

#[uniffi::export]
impl ShareServiceHandle {
    /// A public link to one of the account's files, made by core's share flow: the owner can copy
    /// it again later, and it does not expire without `expires_in_hours`. `app_url` is the web
    /// origin the link opens. A foreign item id is `invalid_input`: its key comes from an owner
    /// envelope, which this service does not hold.
    pub fn create_link(
        &self,
        app_url: String,
        file_id: String,
        expires_in_hours: Option<u32>,
        max_opens: Option<u32>,
        passphrase: Option<SecretString>,
    ) -> Result<CreatedLinkData, ServiceError> {
        let options = LinkOptions {
            expires_in_hours,
            max_opens,
            passphrase: passphrase.map(SecretString::into_zeroizing),
        };
        let mut created = self
            .root
            .runtime
            .block_on(self.root.client.create_share_link(&app_url, &file_id, &options))
            .map_err(map_share_error)?;
        Ok(CreatedLinkData {
            display: SecretString::from(display_form(&created.link)),
            link: SecretString::from(std::mem::take(&mut *created.link)),
            share_id: created.share_id,
            left_out: 0,
        })
    }

    pub fn revoke_folder_link(&self, id: String) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.revoke_folder_link(&id))
            .map_err(map_client_error)
    }

    pub fn revoke_link(&self, id: String) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.revoke_share_link(&id))
            .map_err(map_client_error)
    }

    /// The account's file and bundle links; `app_url` is the web origin they open.
    pub fn my_links(&self, app_url: String) -> Result<Vec<ShareLinkData>, ServiceError> {
        let list = self
            .root
            .runtime
            .block_on(self.root.client.my_share_links())
            .map_err(map_client_error)?;
        self.root
            .client
            .with_share_key(|master| {
                list.shares
                    .iter()
                    // A folder link is in `folder_links`; here it would be a second, nameless row.
                    .filter(|share| text(&share.extra, "share_type") != Some("folder"))
                    .map(|share| {
                        let row = &share.extra;
                        let item_id = share.file_id.clone().unwrap_or_default();
                        let is_bundle = text(row, "share_type") == Some("bundle");
                        let revoked = flag(row, "revoked");
                        let (key, token) = (text(row, "owner_wrapped_key"), text(row, "owner_wrapped_token"));
                        let url = if is_bundle {
                            rebuild_bundle_link(&app_url, master, key, token)
                        } else {
                            text(row, "wrapped_file_key")
                                .and_then(|wrapped| rebuild_link(&app_url, master, key, token, wrapped))
                        };
                        let file = row.get("file");
                        let name = file
                            .and_then(|f| f["name_encrypted"].as_str())
                            .and_then(|name| decrypt_name_metadata(master, &item_id, name).ok())
                            .map(|metadata| metadata.name);
                        let max_opens = number(row, "max_opens");
                        let open_count = number(row, "open_count").unwrap_or(0);
                        ShareLinkData {
                            id: share.id.clone(),
                            is_folder: false,
                            is_bundle,
                            name,
                            label: None,
                            url: url.filter(|_| !revoked).map(secret),
                            state: LinkState::of_link(
                                revoked,
                                share.expires_at.as_deref(),
                                max_opens.is_some_and(|max| open_count >= max),
                            ),
                            access_level: None,
                            paused: false,
                            has_passphrase: flag(row, "has_passphrase"),
                            max_opens,
                            open_count,
                            download_count: number(row, "download_count").unwrap_or(0),
                            size_bytes: file.and_then(|f| f["size_bytes"].as_u64()),
                            created_at: time(row, "created_at"),
                            expires_at: share.expires_at.as_deref().and_then(unix_time),
                            item_id,
                        }
                    })
                    .collect()
            })
            .map_err(map_client_error)
    }

    /// The account's folder links, of one folder or of all.
    pub fn folder_links(&self, app_url: String, folder_id: Option<String>) -> Result<Vec<ShareLinkData>, ServiceError> {
        let client = &self.root.client;
        let list = self
            .root
            .runtime
            .block_on(client.folder_links(folder_id.as_deref()))
            .map_err(map_client_error)?;
        client
            .with_share_key(|master| {
                list.links
                    .iter()
                    .map(|link| {
                        let row = &link.extra;
                        let revoked = text(row, "revoked_at").is_some();
                        let has_passphrase = flag(row, "passphrase_protected");
                        let url = rebuild_folder_link(
                            &app_url,
                            master,
                            &link.id,
                            text(row, "owner_wrapped_key"),
                            text(row, "owner_wrapped_token"),
                            text(row, "wrapped_folder_key"),
                            has_passphrase,
                        );
                        let label = text(row, "label_encrypted").and_then(|label| link_label(master, &link.id, label));
                        let max_opens = number(row, "max_opens");
                        let open_count = number(row, "open_count").unwrap_or(0);
                        ShareLinkData {
                            id: link.id.clone(),
                            item_id: link.folder_id.clone(),
                            is_folder: true,
                            is_bundle: false,
                            name: None,
                            label,
                            url: url.filter(|_| !revoked).map(secret),
                            state: LinkState::of_link(
                                revoked,
                                link.expires_at.as_deref(),
                                max_opens.is_some_and(|max| open_count >= max),
                            ),
                            access_level: Some(text(row, "access_level").unwrap_or("view").to_owned()),
                            paused: flag(row, "paused"),
                            has_passphrase,
                            max_opens,
                            open_count,
                            download_count: number(row, "download_count").unwrap_or(0),
                            size_bytes: None,
                            created_at: time(row, "created_at"),
                            expires_at: link.expires_at.as_deref().and_then(unix_time),
                        }
                    })
                    .collect()
            })
            .map_err(map_client_error)
    }

    /// A live link to a folder; `access_level` is `view`, `add` or `edit`. `custody_seen` and
    /// `custody_unreadable` are the device's custody memory. `too_many_links` is the server's limit.
    /// Only what this device shows in the folder is shared, `store` being its own; before its first
    /// sync ended, or when it shows nothing of what is there, the answer is `Unavailable`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_folder_link(
        &self,
        store: Arc<StoreHandle>,
        app_url: String,
        folder_id: String,
        access_level: String,
        label: Option<String>,
        expires_in_hours: Option<u32>,
        cap_bytes: Option<u64>,
        max_opens: Option<u32>,
        passphrase: Option<SecretString>,
        custody_seen: Vec<String>,
        custody_unreadable: bool,
        custody: Box<dyn FolderCustodyCallback>,
    ) -> Result<CreatedLinkData, ServiceError> {
        let input = FolderLinkInput {
            folder_id: &folder_id,
            app_url: &app_url,
            access_level: &access_level,
            label: label.as_deref(),
            expires_in_hours,
            cap_bytes,
            max_opens,
            passphrase: passphrase.map(SecretString::into_zeroizing),
            custody: CustodyMemory::new(custody_seen, custody_unreadable),
        };
        let (created, left_out) = self
            .root
            .runtime
            .block_on(
                self.root
                    .client
                    .create_shown_folder_link(&store.store, input, |id| record_custody(&*custody, id)),
            )
            .map_err(map_share_error)?;
        Ok(CreatedLinkData {
            display: SecretString::from(display_form(&created.link)),
            link: secret(created.link),
            share_id: created.share_id,
            left_out,
        })
    }

    /// A person share of a file by email.
    pub fn create_invite(
        &self,
        store: Arc<StoreHandle>,
        file_id: String,
        email: String,
    ) -> Result<InviteAnswer, ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.invite_by_email(&store.store, &file_id, &email))
            .map_err(map_share_error)
    }

    /// A person share of a folder by email; set its level with `set_invite_permission`.
    /// `shared_folders_write` is the server's `shared_folders_v1` flag, read now. What is shared as for
    /// `create_folder_link`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_folder_invite(
        &self,
        store: Arc<StoreHandle>,
        folder_id: String,
        email: String,
        shared_folders_write: bool,
        custody_seen: Vec<String>,
        custody_unreadable: bool,
        custody: Box<dyn FolderCustodyCallback>,
    ) -> Result<InviteAnswer, ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.invite_to_folder(
                &store.store,
                &folder_id,
                &email,
                shared_folders_write,
                CustodyMemory::new(custody_seen, custody_unreadable),
                |id| record_custody(&*custody, id),
            ))
            .map_err(map_share_error)
    }

    /// Converts a folder this account shared before shared folders were kept with the account. Shares
    /// nothing that was not shared. Call it when a sent folder invite has no record, at most once per
    /// start.
    pub fn convert_shared_folder(
        &self,
        folder_id: String,
        custody_seen: Vec<String>,
        custody_unreadable: bool,
        custody: Box<dyn FolderCustodyCallback>,
    ) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.convert_shared_folder(
                &folder_id,
                CustodyMemory::new(custody_seen, custody_unreadable),
                |id| record_custody(&*custody, id),
            ))
            .map_err(map_share_error)
    }

    /// Yes or no to an incoming invite (claim, decline) or to a claim of one of yours (approve,
    /// deny). `item_id` and `email` are those of the invite the person was shown (`ShareInviteData`):
    /// only that item's key is ever shared, only with that address, and a claim cannot be approved
    /// without them (`InvalidInput`).
    pub fn answer_invite(
        &self,
        store: Arc<StoreHandle>,
        invite_id: String,
        accept: bool,
        item_id: Option<String>,
        email: Option<String>,
    ) -> Result<InviteAnswer, ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.answer_invite(
                &store.store,
                &invite_id,
                item_id.as_deref(),
                email.as_deref(),
                accept,
            ))
            .map_err(map_share_error)
    }

    /// `permission` is `read`, `add`, `write` or `admin`.
    pub fn set_invite_permission(&self, invite_id: String, permission: String) -> Result<(), ServiceError> {
        let request = MemberPermission::parse(&permission)
            .and_then(|permission| set_member_access_request(&invite_id, permission))
            .map_err(|error| map_share_error(error.into()))?;
        self.send(request).map(drop)
    }

    /// Takes a person's share away, or withdraws an invite.
    pub fn remove_invite(&self, invite_id: String) -> Result<(), ServiceError> {
        let request = cancel_invite_request(&invite_id).map_err(|error| map_share_error(error.into()))?;
        self.send(request).map(drop)
    }

    /// What others share with this account, or offer to. A name is `None` until `shared_names`
    /// gives it. `store` is the device's own: what it kept of a share that ended is removed.
    pub fn incoming_invites(&self, store: Arc<StoreHandle>) -> Result<Vec<ShareInviteData>, ServiceError> {
        let list = self
            .root
            .runtime
            .block_on(self.root.client.shared_with_me(&store.store))
            .map_err(map_client_error)?;
        Ok(list
            .invites
            .iter()
            .map(|invite| {
                let row = &invite.extra;
                ShareInviteData {
                    email: text(row, "sender_email").unwrap_or_default().to_owned(),
                    // Only a name from before names were encrypted.
                    name: text(row, "file_name_encrypted")
                        .filter(|name| !name.starts_with('{'))
                        .map(str::to_owned),
                    sender_public_key: bytes(row, "sender_public_key"),
                    ..invite_data(invite, invite.file_id.clone().unwrap_or_default())
                }
            })
            .collect())
    }

    /// The names of approved incoming invites, by invite id; one that does not open is left out.
    /// Every folder takes requests of its own: ask for a few invites at a time. The custody
    /// arguments as for `FileServiceHandle.shared_folder_page`.
    pub fn shared_names(
        &self,
        store: Arc<StoreHandle>,
        invite_ids: Vec<String>,
        custody_seen: Vec<String>,
        custody_unreadable: bool,
        custody: Box<dyn FolderCustodyCallback>,
    ) -> Result<HashMap<String, String>, ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.shared_item_names(
                &store.store,
                &invite_ids,
                CustodyMemory::new(custody_seen, custody_unreadable),
                |id| custody.record_custody_seen(id.to_owned()),
            ))
            .map_err(map_client_error)
    }

    pub fn sent_invites(&self) -> Result<Vec<ShareInviteData>, ServiceError> {
        let list = self
            .root
            .runtime
            .block_on(self.root.client.sent_invites())
            .map_err(map_client_error)?;
        self.root
            .client
            .with_share_key(|master| {
                list.invites
                    .iter()
                    .map(|invite| {
                        let row = &invite.extra;
                        let item_id = invite.file_id.clone().unwrap_or_default();
                        ShareInviteData {
                            email: text(row, "recipient_email").unwrap_or_default().to_owned(),
                            name: text(row, "file_name_encrypted")
                                .and_then(|name| decrypt_name_metadata(master, &item_id, name).ok())
                                .map(|metadata| metadata.name),
                            ..invite_data(invite, item_id)
                        }
                    })
                    .collect()
            })
            .map_err(map_client_error)
    }

    /// What guests did in one of the account's shared folders, newest first.
    pub fn folder_activity(&self, folder_id: String, limit: u32) -> Result<Vec<FolderActivityData>, ServiceError> {
        // First: it refuses a folder id that is none, before the id is put in a path.
        let key = self
            .root
            .runtime
            .block_on(self.root.client.shared_folder_key(&folder_id))
            .map_err(map_share_error)?;
        let root = uuid::Uuid::parse_str(&folder_id).map_err(|_| ServiceError::InvalidInput)?;
        let path = format!("/api/v1/shared-folders/{root}/activity?limit={limit}");
        let body = self.send(share_request(Method::Get, path))?;
        let rows = body["activity"].as_array().map(Vec::as_slice).unwrap_or_default();
        self.root
            .client
            .with_share_key(|master| {
                rows.iter()
                    .map(|row| FolderActivityData {
                        id: row["id"].as_str().unwrap_or_default().to_owned(),
                        kind: row["kind"].as_str().unwrap_or_default().to_owned(),
                        item_count: row["item_count"].as_u64().unwrap_or(0),
                        actor: key
                            .as_ref()
                            .zip(row["actor_name_encrypted"].as_str())
                            .and_then(|(key, name)| {
                                beebeeb_core::kdf::open_folder_actor_name(key, root.as_bytes(), name).ok()
                            }),
                        label: row["share_id"]
                            .as_str()
                            .zip(row["share_label_encrypted"].as_str())
                            .and_then(|(share, label)| link_label(master, share, label)),
                        first_at: row["first_at"].as_str().and_then(unix_time),
                        last_at: row["last_at"].as_str().and_then(unix_time),
                    })
                    .collect()
            })
            .map_err(map_client_error)
    }

    /// A link others upload into. It does not expire without `expires_in_secs`; `share_id` of the
    /// answer is the request's id.
    #[allow(clippy::too_many_arguments)]
    pub fn create_file_request(
        &self,
        app_url: String,
        title: String,
        description: Option<String>,
        target_folder_id: Option<String>,
        max_files: Option<u32>,
        max_total_bytes: Option<u64>,
        expires_in_secs: Option<u64>,
    ) -> Result<CreatedLinkData, ServiceError> {
        let options = RequestOptions {
            title,
            description,
            target_folder_id,
            max_files,
            max_total_bytes,
            expires_in_secs,
        };
        let created = self
            .root
            .runtime
            .block_on(self.root.client.create_file_request_link(&app_url, &options))
            .map_err(map_share_error)?;
        Ok(CreatedLinkData {
            share_id: created.id,
            link: secret(created.link),
            display: SecretString::from(created.display),
            left_out: 0,
        })
    }

    pub fn file_requests(&self, app_url: String) -> Result<Vec<FileRequestData>, ServiceError> {
        let list = self
            .root
            .runtime
            .block_on(self.root.client.file_requests())
            .map_err(map_client_error)?;
        self.root
            .client
            .with_share_key(|master| {
                list.file_requests
                    .iter()
                    .filter(|request| !flag(&request.extra, "hidden"))
                    .map(|request| {
                        let row = &request.extra;
                        let url = rebuild_request_link(
                            &app_url,
                            master,
                            request.token.as_deref(),
                            text(row, "wrapped_private_key"),
                            text(row, "wrap_nonce"),
                        );
                        FileRequestData {
                            id: request.id.clone(),
                            title: request.title.clone().unwrap_or_default(),
                            description: text(row, "description").map(str::to_owned),
                            url: url.map(secret),
                            state: LinkState::of_link(request.closed, text(row, "expires_at"), false),
                            target_folder_id: text(row, "target_folder_id").map(str::to_owned),
                            max_files: number(row, "max_files"),
                            max_total_bytes: number(row, "max_total_bytes"),
                            files_received: number(row, "files_received").unwrap_or(0),
                            total_bytes_received: number(row, "total_bytes_received").unwrap_or(0),
                            created_at: time(row, "created_at"),
                            expires_at: time(row, "expires_at"),
                        }
                    })
                    .collect()
            })
            .map_err(map_client_error)
    }

    pub fn close_file_request(&self, id: String) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.close_file_request(&id))
            .map(drop)
            .map_err(map_client_error)
    }
}

impl ShareServiceHandle {
    fn send(&self, request: HttpRequest) -> Result<Value, ServiceError> {
        self.root
            .runtime
            .block_on(self.root.client.share_ok(request))
            .map_err(map_share_error)
    }
}

type Row = std::collections::BTreeMap<String, Value>;

fn text<'a>(row: &'a Row, name: &str) -> Option<&'a str> {
    row.get(name).and_then(Value::as_str)
}

fn number(row: &Row, name: &str) -> Option<u64> {
    row.get(name).and_then(Value::as_u64)
}

fn flag(row: &Row, name: &str) -> bool {
    row.get(name) == Some(&Value::Bool(true))
}

/// A folder link's label: `base64(nonce || ciphertext)` under the account's own label key, bound to
/// the link's id (L16a).
fn link_label(master: &beebeeb_core::kdf::MasterKey, share_id: &str, sealed: &str) -> Option<String> {
    let share = uuid::Uuid::parse_str(share_id).ok()?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(sealed).ok()?;
    let (nonce, ciphertext) = bytes.split_at_checked(12)?;
    let blob = beebeeb_types::EncryptedBlob {
        cipher_suite: beebeeb_types::CipherSuite::V1Aes256Gcm,
        nonce: nonce.to_vec(),
        ciphertext: ciphertext.to_vec(),
    };
    beebeeb_core::kdf::unwrap_link_label(master, share.as_bytes(), &blob).ok()
}

fn time(row: &Row, name: &str) -> Option<i64> {
    text(row, name).and_then(unix_time)
}

fn bytes(row: &Row, name: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text(row, name)?).ok()
}

fn secret(mut value: Zeroizing<String>) -> SecretString {
    SecretString::from(std::mem::take(&mut *value))
}

/// What an incoming and a sent invite share; the caller adds the other person and the name.
fn invite_data(invite: &beebeeb_api::routes::invites::Invite, item_id: String) -> ShareInviteData {
    let row = &invite.extra;
    ShareInviteData {
        id: invite.id.clone(),
        item_id,
        email: String::new(),
        name: None,
        is_folder: flag(row, "is_folder") || flag(row, "is_folder_share"),
        size_bytes: number(row, "size_bytes"),
        permission: text(row, "permission").unwrap_or("read").to_owned(),
        state: LinkState::of_invite(&invite.status, text(row, "expires_at")),
        created_at: time(row, "created_at"),
        expires_at: time(row, "expires_at"),
        sender_public_key: None,
    }
}

fn record_custody(custody: &dyn FolderCustodyCallback, folder_id: &str) -> Result<(), ShareServiceError> {
    if custody.record_custody_seen(folder_id.to_owned()) {
        Ok(())
    } else {
        Err(ShareServiceError::CustodyNotRecorded)
    }
}

/// A share failure as the service error an app shows: a refusal keeps core's code.
pub fn map_share_error(error: ShareServiceError) -> ServiceError {
    match error {
        ShareServiceError::Client(error) => map_client_error(error),
        ShareServiceError::Flow(error) => match error {
            ShareFlowError::InvalidInput(_) | ShareFlowError::NotFound => ServiceError::InvalidInput,
            ShareFlowError::Unauthorized => ServiceError::Authentication,
            ShareFlowError::RateLimited { retry_after_secs } => ServiceError::RetryAfter {
                seconds: retry_after_secs,
            },
            ShareFlowError::Crypto => ServiceError::Crypto,
            ShareFlowError::Forbidden { code } => ServiceError::ShareRefused { code },
            ShareFlowError::Refused(_)
            | ShareFlowError::PeerKeyChanged
            | ShareFlowError::FolderKeysUnavailable
            | ShareFlowError::FolderKeyUnverified
            | ShareFlowError::FolderNeedsUpgrade
            | ShareFlowError::FolderTooLarge => ServiceError::ShareRefused {
                code: error.code().to_owned(),
            },
            ShareFlowError::Server { .. } | ShareFlowError::Protocol(_) | ShareFlowError::WrongState => {
                ServiceError::Unavailable
            }
        },
        ShareServiceError::KeyUnavailable => ServiceError::KeyUnavailable,
        ShareServiceError::ContactKeyChanged => ServiceError::ShareRefused {
            code: "peer_key_changed".to_owned(),
        },
        ShareServiceError::Contact(error) => map_client_error(error),
        ShareServiceError::TooManyLinks => ServiceError::ShareRefused {
            code: "too_many_links".to_owned(),
        },
        ShareServiceError::FolderApproval => ServiceError::ShareRefused {
            code: "folder_approval".to_owned(),
        },
        ShareServiceError::Store(_) | ShareServiceError::CustodyNotRecorded | ShareServiceError::Output => {
            ServiceError::Storage
        }
    }
}

#[derive(uniffi::Object)]
pub struct ContactServiceHandle {
    pub(super) root: Arc<NativeClientHandle>,
    pub(super) store: Arc<StoreHandle>,
}

#[uniffi::export]
impl ContactServiceHandle {
    pub fn observe(&self, contact_id: String, observed_at: i64) -> Result<String, ServiceError> {
        let public_key = self
            .root
            .runtime
            .block_on(self.root.client.fetch_contact_public_key(&contact_id))
            .map_err(map_client_error)?;
        let mut store = self.store.store.lock().map_err(|_| ServiceError::unavailable())?;
        let trust = beebeeb_client::contacts::observe_contact_key(&mut store, &contact_id, &public_key, observed_at)
            .map_err(map_client_error)?;
        Ok(match trust {
            ContactTrust::FirstUse => "first_use",
            ContactTrust::Trusted => "trusted",
            ContactTrust::KeyChanged => "key_changed",
        }
        .into())
    }

    /// For one contact by id, as `observe` has it; an invite compares the address too, so its warning
    /// is answered with `accept_sender`. `public_key` is the key the warning showed: what the server
    /// answers later is not accepted unseen.
    pub fn accept(&self, contact_id: String, public_key: Vec<u8>, observed_at: i64) -> Result<(), ServiceError> {
        let mut store = self.store.store.lock().map_err(|_| ServiceError::unavailable())?;
        self.root
            .client
            .accept_shown_contact_key(&mut store, &contact_id, &public_key, observed_at)
            .map_err(map_client_error)
    }

    /// The person accepts the new key of an address: of who shares something with them, after
    /// `ShareRefused` with `peer_key_changed` (`ShareInviteData.email` and `sender_public_key`), or of
    /// who they invite, after `InviteAnswer.ContactKeyChanged` (its `public_key`). A key that is not
    /// the contact's by now is refused.
    pub fn accept_sender(&self, email: String, public_key: Vec<u8>, observed_at: i64) -> Result<(), ServiceError> {
        self.root
            .runtime
            .block_on(
                self.root
                    .client
                    .accept_sender_key(&self.store.store, &email, &public_key, observed_at),
            )
            .map_err(map_client_error)
    }
}

#[cfg(test)]
mod share_error_tests {
    use super::*;
    use beebeeb_api::ApiError;
    use beebeeb_client::ClientError;
    use beebeeb_core::api_error::ServerError;
    use beebeeb_core::share_flow::folder_upgrade::FOLDER_ROWS_UNOPENED;

    #[test]
    fn share_failures_keep_their_codes_and_typed_cases() {
        assert!(matches!(
            map_share_error(ShareFlowError::Refused("plan_required").into()),
            ServiceError::ShareRefused { code } if code == "plan_required"
        ));
        assert!(matches!(
            map_share_error(ShareFlowError::FolderNeedsUpgrade.into()),
            ServiceError::ShareRefused { code } if code == "folder_needs_upgrade"
        ));
        for (error, expected) in [
            (ShareFlowError::FolderKeyUnverified, "folder_key_unverified"),
            (ShareFlowError::Refused(FOLDER_ROWS_UNOPENED), "folder_rows_unopened"),
            (ShareFlowError::FolderTooLarge, "folder_too_large"),
        ] {
            assert!(matches!(
                map_share_error(error.into()),
                ServiceError::ShareRefused { code } if code == expected
            ));
        }
        assert!(matches!(
            map_share_error(ShareFlowError::RateLimited { retry_after_secs: 17 }.into()),
            ServiceError::RetryAfter { seconds: 17 }
        ));
        assert!(matches!(
            map_share_error(ShareServiceError::KeyUnavailable),
            ServiceError::KeyUnavailable
        ));
        let expired = ClientError::Api(ApiError::Server(ServerError::parse_body(
            401,
            r#"{"error":"session_expired"}"#,
        )));
        assert!(matches!(map_share_error(expired.into()), ServiceError::SessionExpired));
    }

    /// The share-create gates' 403s (`sharing_paused`, `email_unverified`, the account-frozen one
    /// with and without its code), in the server's bodies: a refusal with the server's code, never the
    /// wrong-password `Authentication`.
    #[test]
    fn a_403_is_a_refusal_with_the_servers_code() {
        use beebeeb_core::auth_flow::HttpResponse;
        let refused = |body: serde_json::Value| {
            map_share_error(ShareFlowError::from_status(&HttpResponse::new(403, body)).into())
        };
        assert!(matches!(
            refused(serde_json::json!({
                "error": "sharing_paused",
                "message": "Sharing is paused on this account while we review it. Your files are unaffected.",
            })),
            ServiceError::ShareRefused { code } if code == "sharing_paused"
        ));
        assert!(matches!(
            refused(serde_json::json!({
                "error": "email_unverified",
                "message": "Verify your email address to upload, share, or receive files. Check your inbox or request a new link.",
            })),
            ServiceError::ShareRefused { code } if code == "email_unverified"
        ));
        assert!(matches!(
            refused(serde_json::json!({
                "error": "Your account is frozen. Unfreeze it in Settings → Privacy to resume.",
            })),
            ServiceError::ShareRefused { code } if code == "forbidden"
        ));
        assert!(matches!(
            refused(serde_json::json!({
                "error": "account_frozen",
                "message": "Your account is frozen. Unfreeze it in Settings → Privacy to resume.",
            })),
            ServiceError::ShareRefused { code } if code == "account_frozen"
        ));
    }

    #[test]
    fn a_created_link_never_prints_its_key_or_token() {
        let link = "https://app.beebeeb.test/s/link-token-secret#key=link-key-secret".to_owned();
        let created = CreatedLinkData {
            share_id: "8d2f0000-0000-4000-8000-000000000001".into(),
            display: SecretString::from(display_form(&link)),
            link: SecretString::from(link),
            left_out: 0,
        };
        let printed = format!("{created:?}");
        assert!(printed.contains("8d2f0000-0000-4000-8000-000000000001"), "{printed}");
        assert!(!printed.contains("link-key-secret"), "{printed}");
        assert!(!printed.contains("link-token-secret"), "{printed}");
    }
}
