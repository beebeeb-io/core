//! The key of a row this account did not seal itself: a file received through a file request,
//! and an item somebody else added to a shared folder.
//!
//! Which key a row has follows from its id class and its request fields, never from trying keys:
//! an own id without request fields is the account's, a request row's content is under the key
//! its sender sealed to the request, a foreign id has the owner envelope or the folder's child
//! wrap. A key that cannot be read is [`RowKeyError::Unavailable`]; no other key is tried.
//!
//! A row of somebody else's drive has the key its owner sealed for this account ([`member`]). Only
//! a caller that opens an item from what others share asks for it ([`Client::shared_material`]): a
//! row of this account's own drive is never opened that way.
//!
//! What is remembered here is what the server sent (sealed keys, never an opened one), for one
//! account generation: a sign-out or a vault lock drops it.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use beebeeb_api::{
    ApiError,
    routes::{ExtraFields, file_requests, files as files_api, files::FileEntry, shared_folders},
};
use beebeeb_core::{
    CoreError,
    encrypt::{NameMetadata, encrypt_name_for_target},
    item_id::{ItemClass, item_class},
    kdf::{FileKey, MasterKey},
    owned_keys::{
        FolderWrap, ItemKind, RenameTarget, WriteTarget, child_wrap_matches, resolve_owned_key, resolve_request_row,
        unwrap_child_key, unwrap_folder_custody,
    },
    rename::encrypt_name_for_rename_target,
    share_flow::folder_keys::CustodyMemory,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(any(feature = "files", feature = "shares"))]
use crate::client::SessionKey;
use crate::{Client, ClientError, Session, TransportError};

#[cfg_attr(
    not(all(feature = "store", feature = "shares", feature = "contacts")),
    allow(dead_code)
)]
mod member;
#[cfg(all(feature = "files", feature = "store", feature = "shares", feature = "contacts"))]
pub use member::SharedFolderKey;
#[cfg(all(feature = "downloads", feature = "store"))]
pub(crate) use member::{row_key_scope, shared_local_id};

/// The most parents a search for a shared folder reads.
const MAX_ANCESTORS: usize = 64;
/// The most pages of item keys read for one folder.
const MAX_KEY_PAGES: usize = 64;
/// Rows remembered at most; past it the memory starts again.
const MAX_ROWS: usize = 50_000;
/// How long a folder's place, its key and "not shared" are believed.
const FOLDERS_AGE: Duration = Duration::from_secs(60);
/// How soon a list that lacked a key is read again.
const LIST_AGE: Duration = Duration::from_secs(2);
/// The wait before the snapshot is walked again for keys the last walk did not get. It doubles.
#[cfg(feature = "sync")]
const FIRST_WALK_WAIT: Duration = Duration::from_secs(30);
#[cfg(feature = "sync")]
const LONGEST_WALK_WAIT: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, thiserror::Error)]
pub(crate) enum RowKeyError {
    #[error("the key of this item is not available")]
    Unavailable,
    /// The person who shares the item has another key than the one this device remembers.
    #[error("the key of the person who shares this item changed")]
    SenderKeyChanged,
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// A refusal of the server means the key is not to be had; anything that can pass is an error of
/// the call, so nothing is taken for unreadable because the network was away.
pub(crate) fn refused(error: ClientError) -> RowKeyError {
    match &error {
        ClientError::Api(ApiError::Server(server))
            if matches!(server.status, 400..=499 | 501)
                && !matches!(server.status, 401 | 408 | 429)
                && !server.is_code("account_mismatch") =>
        {
            RowKeyError::Unavailable
        }
        _ => RowKeyError::Client(error),
    }
}

/// The answer for a folder that has no key of its own, and for a server without shared folders.
pub(crate) fn not_shared(error: &ClientError) -> bool {
    matches!(error, ClientError::Api(ApiError::Server(server)) if matches!(server.status, 404 | 405))
}

/// The answer for a folder this account has no access to, or that is not there: above somebody
/// else's shared folder there is nothing to read.
#[cfg(feature = "files")]
pub(crate) fn out_of_reach(error: &ClientError) -> bool {
    matches!(error, ClientError::Api(ApiError::Server(server)) if matches!(server.status, 403 | 404))
}

/// Trouble of the server that passes on its own.
#[cfg(feature = "sync")]
fn is_busy(error: &ClientError) -> bool {
    matches!(error, ClientError::Api(ApiError::Server(server)) if matches!(server.status, 408 | 429 | 500..=599))
}

/// Whether an error met for one row ends the read of all of them: the network or the session is
/// gone. Any other one is about that row alone.
pub(crate) fn ends_every_read(error: &ClientError) -> bool {
    match error {
        ClientError::Transport(error) => matches!(error, TransportError::Network | TransportError::Configuration),
        ClientError::Api(ApiError::Server(server)) => server.status == 401 || server.is_code("account_mismatch"),
        ClientError::Api(_) => false,
        _ => true,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RequestFields {
    /// `None` once the request is gone: the key it held cannot be read any more.
    request_id: Option<String>,
    sender_ephemeral_pubkey: String,
    wrapped_content_key: String,
}

/// What a row says about its own key.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RowFacts {
    id: String,
    parent_id: Option<String>,
    is_folder: bool,
    request: Option<RequestFields>,
    owner_wrap: Option<String>,
}

impl RowFacts {
    /// Whether the key depends on the folder the row is in, and that is not known.
    fn lacks_place(&self) -> bool {
        self.request.is_none() && self.parent_id.is_none()
    }

    /// Whether the content is under the key a file request's sender made.
    #[cfg(all(feature = "uploads", feature = "store"))]
    pub(crate) fn is_request(&self) -> bool {
        self.request.is_some()
    }

    /// `None` for a row under the account's own key.
    pub(crate) fn read(id: &str, parent_id: Option<&str>, is_folder: bool, fields: &ExtraFields) -> Option<Self> {
        let text = |name: &str| {
            fields
                .get(name)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let foreign = is_foreign(id);
        let request = if foreign {
            None
        } else {
            text("sender_ephemeral_pubkey").zip(text("wrapped_content_key")).map(
                |(sender_ephemeral_pubkey, wrapped_content_key)| RequestFields {
                    request_id: text("file_request_id"),
                    sender_ephemeral_pubkey,
                    wrapped_content_key,
                },
            )
        };
        (foreign || request.is_some()).then(|| Self {
            id: id.to_owned(),
            parent_id: parent_id.map(str::to_owned),
            is_folder,
            request,
            owner_wrap: text("owner_wrapped_file_key"),
        })
    }
}

/// An id whose key is never derived from the account key.
pub(crate) fn is_foreign(id: &str) -> bool {
    matches!(item_class(id), Ok(ItemClass::Foreign))
}

/// Everything sealed that opens one row, as the server sent it (base64).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RowKeyMaterial {
    Request {
        wrapped_private_key: String,
        wrap_nonce: String,
        sender_ephemeral_pubkey: String,
        wrapped_content_key: String,
    },
    Foreign {
        is_folder: bool,
        owner_wrap: Option<String>,
        folder: Option<FolderMaterial>,
    },
    Member(member::MemberMaterial),
}

impl RowKeyMaterial {
    /// For an item somebody else shares with this account: what they shared, that item itself or
    /// the folder it is in.
    #[cfg(any(feature = "downloads", feature = "files"))]
    pub(crate) fn shared_id(&self) -> Option<&str> {
        match self {
            Self::Member(member) => Some(member.shared_id()),
            _ => None,
        }
    }

    /// Whether it opens an item somebody else shares with this account.
    #[cfg(feature = "downloads")]
    pub(crate) fn is_shared(&self) -> bool {
        self.shared_id().is_some()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FolderMaterial {
    root_id: String,
    custody: String,
    child_wrap: String,
}

enum RowRename {
    Request(RenameTarget),
    Shared(WriteTarget),
    ReadOnly,
}

/// One row, opened.
pub(crate) struct RowKeys {
    pub(crate) metadata: NameMetadata,
    pub(crate) content_key: FileKey,
    rename: RowRename,
}

impl RowKeys {
    /// The new name of the row, sealed under the key its name must have (never under the key a
    /// request's sender holds), with the content's pin and version kept.
    pub(crate) fn seal_rename(&self, new_name: &str) -> Result<String, RowKeyError> {
        let mime_type = self.metadata.mime_type.as_deref();
        match &self.rename {
            RowRename::Request(target) => encrypt_name_for_rename_target(target, new_name, mime_type),
            RowRename::Shared(target) => encrypt_name_for_target(target, new_name, mime_type),
            RowRename::ReadOnly => return Err(RowKeyError::Unavailable),
        }
        .map_err(|_| RowKeyError::Unavailable)
    }
}

/// Opens one row with the material read for it.
pub(crate) fn open(
    master: &MasterKey,
    id: &str,
    name_encrypted: &str,
    material: &RowKeyMaterial,
) -> Result<RowKeys, RowKeyError> {
    let opened = match material {
        RowKeyMaterial::Request { .. } => open_request(master, id, name_encrypted, material),
        RowKeyMaterial::Foreign { .. } => open_foreign(master, id, name_encrypted, material),
        RowKeyMaterial::Member(material) => material.open_row(master, id, name_encrypted),
    };
    opened.map_err(|_| RowKeyError::Unavailable)
}

fn decode(value: &str) -> Result<Vec<u8>, CoreError> {
    STANDARD.decode(value).map_err(|_| CoreError::Decryption)
}

fn open_request(
    master: &MasterKey,
    id: &str,
    name_encrypted: &str,
    material: &RowKeyMaterial,
) -> Result<RowKeys, CoreError> {
    let RowKeyMaterial::Request {
        wrapped_private_key,
        wrap_nonce,
        sender_ephemeral_pubkey,
        wrapped_content_key,
    } = material
    else {
        return Err(CoreError::Decryption);
    };
    let sender: [u8; 32] = decode(sender_ephemeral_pubkey)?
        .try_into()
        .map_err(|_| CoreError::Decryption)?;
    // Every request wraps its private key under the empty context.
    let row = resolve_request_row(
        master,
        id,
        b"",
        &decode(wrapped_private_key)?,
        &decode(wrap_nonce)?,
        &sender,
        &decode(wrapped_content_key)?,
        name_encrypted,
    )?;
    Ok(RowKeys {
        metadata: row.name,
        content_key: row.content_key,
        rename: row.rename_target.map_or(RowRename::ReadOnly, RowRename::Request),
    })
}

fn open_foreign(
    master: &MasterKey,
    id: &str,
    name_encrypted: &str,
    material: &RowKeyMaterial,
) -> Result<RowKeys, CoreError> {
    let RowKeyMaterial::Foreign {
        is_folder,
        owner_wrap,
        folder,
    } = material
    else {
        return Err(CoreError::Decryption);
    };
    // An own id never opens with what a shared folder says about it.
    if !is_foreign(id) {
        return Err(CoreError::Decryption);
    }
    let kind = if *is_folder { ItemKind::Folder } else { ItemKind::File };
    let owner_wrap = owner_wrap.as_deref().map(decode).transpose()?;
    let folder = folder
        .as_ref()
        .map(|folder| -> Result<_, CoreError> {
            let folder_key = unwrap_folder_custody(master, &folder.root_id, &decode(&folder.custody)?)?;
            Ok((folder.root_id.as_str(), folder_key, decode(&folder.child_wrap)?))
        })
        .transpose()?;
    let wrap = folder.as_ref().map(|(root_id, folder_key, wrapped_key)| FolderWrap {
        shared_folder_id: root_id,
        kind: kind.as_u8(),
        folder_key,
        wrapped_key,
    });
    let row = resolve_owned_key(master, id, kind, owner_wrap.as_deref(), wrap, name_encrypted, None)?;
    let metadata = row.name.metadata().cloned().ok_or(CoreError::Decryption)?;
    Ok(RowKeys {
        metadata,
        content_key: row.content_key.unwrap_or(row.key),
        rename: row.write_target.map_or(RowRename::ReadOnly, RowRename::Shared),
    })
}

/// The key a shared folder's wrap holds for the row `id`.
pub(crate) fn folder_item_key(master: &MasterKey, id: &str, material: &RowKeyMaterial) -> Option<FileKey> {
    let (folder_key, folder, kind, wrap) = folder_item(master, material)?;
    unwrap_child_key(&folder_key, &folder.root_id, id, kind.as_u8(), &wrap).ok()
}

/// Whether `key` is the one a shared folder's wrap holds for the row `id`.
pub(crate) fn is_folder_item_key(master: &MasterKey, id: &str, material: &RowKeyMaterial, key: &FileKey) -> bool {
    folder_item(master, material).is_some_and(|(folder_key, folder, kind, wrap)| {
        child_wrap_matches(&folder_key, &folder.root_id, id, kind.as_u8(), &wrap, key)
    })
}

fn folder_item<'a>(
    master: &MasterKey,
    material: &'a RowKeyMaterial,
) -> Option<(FileKey, &'a FolderMaterial, ItemKind, Vec<u8>)> {
    let RowKeyMaterial::Foreign {
        is_folder,
        folder: Some(folder),
        ..
    } = material
    else {
        return None;
    };
    let folder_key = unwrap_folder_custody(master, &folder.root_id, &decode(&folder.custody).ok()?).ok()?;
    let kind = if *is_folder { ItemKind::Folder } else { ItemKind::File };
    Some((folder_key, folder, kind, decode(&folder.child_wrap).ok()?))
}

#[derive(Clone)]
struct RequestPrivate {
    wrapped_private_key: String,
    wrap_nonce: String,
}

/// What the client remembers for [`RowKeyMaterial`], for one account generation.
#[derive(Default)]
pub(crate) struct RowKeyMemory {
    generation: u64,
    /// The rows an authoritative answer named; `None` for one under the account key.
    rows: HashMap<String, Option<RowFacts>>,
    material: HashMap<String, RowKeyMaterial>,
    /// The rows opened from what others share, apart from the account's own.
    shared: HashMap<String, RowKeyMaterial>,
    requests: HashMap<String, RequestPrivate>,
    requests_read: Option<Instant>,
    folders: FolderMemory,
    /// The device's custody memory for what others share, once the host gave its own.
    custody: Option<CustodyMemory>,
    /// When the snapshot may be walked again, and how many walks in a row missed a key.
    #[cfg(feature = "sync")]
    next_walk: Option<(Instant, u32)>,
}

#[derive(Default)]
struct FolderMemory {
    since: Option<Instant>,
    parents: HashMap<String, Option<String>>,
    /// `None` for a folder without a key of its own: it is not shared.
    custody: HashMap<String, Option<String>>,
    /// Whether a folder shared with this account has a custody record.
    recorded: HashMap<String, bool>,
    children: HashMap<String, (Instant, HashMap<String, String>)>,
    /// What others share with this account.
    incoming: Option<Vec<member::IncomingShare>>,
    /// The items of shared folders whose key was asked for again, and was not there.
    missing: HashSet<String>,
    /// The senders (email and key) whose key was the one this device remembers.
    senders: HashSet<(String, String)>,
}

/// A row to open.
#[cfg(feature = "sync")]
pub(crate) struct SealedRow<'a> {
    pub(crate) id: &'a str,
    pub(crate) name_encrypted: &'a str,
    /// The folder it is in, where the answer says so.
    pub(crate) folder: Option<&'a str>,
}

/// The folders a busy server gave no key for: they are not asked for again in the same pass. `None`
/// stands for the rows whose folder is not known.
#[cfg(feature = "sync")]
pub(crate) type BusyFolders = HashSet<Option<String>>;

/// The material of the rows of one answer that are not under the account key.
#[derive(Default)]
pub(crate) struct RowMaterials {
    /// `None` for a row whose key is not available.
    found: HashMap<String, Option<RowKeyMaterial>>,
    /// The rows of `found` whose key a busy server did not give: it may be there later.
    later: HashSet<String>,
}

impl RowMaterials {
    #[cfg(feature = "sync")]
    pub(crate) fn is_later(&self, id: &str) -> bool {
        self.later.contains(id)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn any_later(&self) -> bool {
        !self.later.is_empty()
    }
}

/// The name of a row of one answer, by the key the row has.
pub(crate) fn open_name_with(
    session: &Session,
    id: &str,
    name_encrypted: &str,
    rows: &RowMaterials,
) -> Option<NameMetadata> {
    match rows.found.get(id) {
        Some(material) => open(session.master_key(), id, name_encrypted, material.as_ref()?)
            .ok()
            .map(|row| row.metadata),
        None if is_foreign(id) => None,
        None => session.open_name(id, name_encrypted).ok(),
    }
}

/// A request row the owner renamed has its name under the account key; only its content still
/// needs the request's.
fn named_by_owner(session: &Session, id: &str, name_encrypted: &str) -> bool {
    !is_foreign(id) && name_encrypted.starts_with('{') && session.open_name(id, name_encrypted).is_ok()
}

impl Client {
    fn row_memory<R>(&self, generation: u64, work: impl FnOnce(&mut RowKeyMemory) -> R) -> Result<R, ClientError> {
        let mut memory = self.row_keys.lock().map_err(|_| ClientError::State)?;
        if generation != self.generation() {
            return Err(ClientError::StaleAccount);
        }
        if memory.generation != generation {
            *memory = RowKeyMemory {
                generation,
                ..RowKeyMemory::default()
            };
        }
        Ok(work(&mut memory))
    }

    /// Remembers what a row the server just answered with says about its key.
    pub(crate) fn remember_row(&self, generation: u64, row: &FileEntry) {
        let facts = RowFacts::read(&row.id, row.parent_id.as_deref(), row.is_folder, &row.extra);
        self.remember_facts(generation, &row.id, row.parent_id.as_deref(), row.is_folder, facts);
    }

    /// [`Self::remember_row`] for the answer about one row, which says as well when nothing is
    /// above it.
    pub(crate) fn remember_read_row(&self, generation: u64, row: &FileEntry) {
        self.remember_row(generation, row);
        if row.parent_id.is_none() {
            let _ = self.folder_memory(generation, |folders| folders.parents.insert(row.id.clone(), None));
        }
    }

    /// A list does not say in which folder its rows are, so a row without a parent here is not
    /// taken for one at the top of the drive.
    pub(crate) fn remember_facts(
        &self,
        generation: u64,
        id: &str,
        parent_id: Option<&str>,
        is_folder: bool,
        mut facts: Option<RowFacts>,
    ) {
        let _ = self.row_memory(generation, |memory| {
            if memory.rows.len() >= MAX_ROWS {
                memory.rows.clear();
                memory.material.clear();
                memory.shared.clear();
            }
            if memory.folders.parents.len() >= MAX_ROWS {
                memory.folders = FolderMemory::default();
            }
            if let Some(parent_id) = parent_id.filter(|_| is_folder) {
                memory.folders.since.get_or_insert_with(Instant::now);
                memory.folders.parents.insert(id.to_owned(), Some(parent_id.to_owned()));
            }
            if let Some(facts) = facts.as_mut().filter(|facts| facts.parent_id.is_none()) {
                let known = memory.rows.get(id).and_then(Option::as_ref);
                facts.parent_id = known.and_then(|known| known.parent_id.clone());
            }
            memory.rows.insert(id.to_owned(), facts);
        });
    }

    /// Whether this process has read the row from the server.
    pub(crate) fn row_is_known(&self, id: &str) -> bool {
        self.row_memory(self.generation(), |memory| memory.rows.contains_key(id))
            .unwrap_or(false)
    }

    /// Whether the row is known not to be under the account key.
    pub(crate) fn row_is_special(&self, id: &str) -> bool {
        is_foreign(id)
            || self
                .row_memory(self.generation(), |memory| {
                    memory.rows.get(id).is_some_and(Option::is_some) || memory.material.contains_key(id)
                })
                .unwrap_or(false)
    }

    pub(crate) fn held_row_material(&self, id: &str) -> Option<RowKeyMaterial> {
        self.row_memory(self.generation(), |memory| memory.material.get(id).cloned())
            .ok()
            .flatten()
    }

    /// The material that opens the row `id`, read from the server where it is not remembered.
    pub(crate) async fn row_material(
        &self,
        master: &MasterKey,
        id: &str,
        name_encrypted: &str,
    ) -> Result<RowKeyMaterial, RowKeyError> {
        let generation = self.generation();
        if let Some(held) = self.row_memory(generation, |memory| memory.material.get(id).cloned())?
            && open(master, id, name_encrypted, &held).is_ok()
        {
            return Ok(held);
        }
        let mut facts = self.row_memory(generation, |memory| memory.rows.get(id).cloned().flatten())?;
        // What a list left out (the folder the row is in) its own answer has.
        let mut read = facts.is_none();
        if read {
            facts = self.read_facts(generation, id).await?;
        }
        let material = loop {
            let found = match facts.as_ref() {
                Some(facts) => match &facts.request {
                    Some(request) => self.request_material(generation, request).await,
                    None => self.foreign_material(master, generation, facts, name_encrypted).await,
                },
                None => Err(RowKeyError::Unavailable),
            };
            match found {
                Err(RowKeyError::Unavailable) if !read && facts.as_ref().is_some_and(RowFacts::lacks_place) => {
                    read = true;
                    facts = self.read_facts(generation, id).await?;
                }
                found => break found?,
            }
        };
        open(master, id, name_encrypted, &material)?;
        self.row_memory(generation, |memory| {
            memory.material.insert(id.to_owned(), material.clone());
        })?;
        Ok(material)
    }

    async fn read_facts(&self, generation: u64, id: &str) -> Result<Option<RowFacts>, RowKeyError> {
        let row = self.read_file_row(generation, id).await.map_err(refused)?;
        Ok(RowFacts::read(id, row.parent_id.as_deref(), row.is_folder, &row.extra))
    }

    /// The row `id` as the server has it now. Every read of one row goes through here: an answer
    /// about another item is refused, so it never decides whose key is used or sealed.
    pub(crate) async fn read_file_row(&self, generation: u64, id: &str) -> Result<FileEntry, ClientError> {
        let row: FileEntry = self
            .execute_for_generation(&files_api::get(id), &(), generation)
            .await?;
        if !row.id.eq_ignore_ascii_case(id) {
            return Err(ClientError::State);
        }
        self.remember_read_row(generation, &row);
        Ok(row)
    }

    async fn request_material(&self, generation: u64, request: &RequestFields) -> Result<RowKeyMaterial, RowKeyError> {
        let request_id = request.request_id.as_ref().ok_or(RowKeyError::Unavailable)?;
        let (mut held, listed) = self.row_memory(generation, |memory| {
            (
                memory.requests.get(request_id).cloned(),
                memory.requests_read.is_some_and(|read| read.elapsed() < LIST_AGE),
            )
        })?;
        if held.is_none() && !listed {
            let answer = self
                .execute_for_generation(&file_requests::list(), &(), generation)
                .await
                .map_err(refused)?;
            held = self.row_memory(generation, |memory| {
                memory.requests_read = Some(Instant::now());
                for request in &answer.file_requests {
                    let text = |name: &str| request.extra.get(name).and_then(Value::as_str).map(str::to_owned);
                    if let (Some(wrapped_private_key), Some(wrap_nonce)) =
                        (text("wrapped_private_key"), text("wrap_nonce"))
                    {
                        memory.requests.insert(
                            request.id.clone(),
                            RequestPrivate {
                                wrapped_private_key,
                                wrap_nonce,
                            },
                        );
                    }
                }
                memory.requests.get(request_id).cloned()
            })?;
        }
        let held = held.ok_or(RowKeyError::Unavailable)?;
        Ok(RowKeyMaterial::Request {
            wrapped_private_key: held.wrapped_private_key,
            wrap_nonce: held.wrap_nonce,
            sender_ephemeral_pubkey: request.sender_ephemeral_pubkey.clone(),
            wrapped_content_key: request.wrapped_content_key.clone(),
        })
    }

    /// The owner envelope when the row has one that opens it, else the child wrap in the nearest
    /// shared folder above it.
    async fn foreign_material(
        &self,
        master: &MasterKey,
        generation: u64,
        facts: &RowFacts,
        name_encrypted: &str,
    ) -> Result<RowKeyMaterial, RowKeyError> {
        let opens = |material: &RowKeyMaterial| open(master, &facts.id, name_encrypted, material).is_ok();
        if facts.owner_wrap.is_some() {
            let material = RowKeyMaterial::Foreign {
                is_folder: facts.is_folder,
                owner_wrap: facts.owner_wrap.clone(),
                folder: None,
            };
            if opens(&material) {
                return Ok(material);
            }
        }
        let mut above = facts.parent_id.clone();
        for _ in 0..MAX_ANCESTORS {
            let Some(root_id) = above else {
                break;
            };
            if let Some(custody) = self.folder_custody(generation, &root_id).await?
                && let Some(child_wrap) = self.child_wrap(generation, &root_id, &facts.id).await?
            {
                let material = RowKeyMaterial::Foreign {
                    is_folder: facts.is_folder,
                    owner_wrap: None,
                    folder: Some(FolderMaterial {
                        root_id: root_id.clone(),
                        custody,
                        child_wrap,
                    }),
                };
                if opens(&material) {
                    return Ok(material);
                }
            }
            above = self.folder_parent(generation, &root_id).await?;
        }
        Err(RowKeyError::Unavailable)
    }

    fn folder_memory<R>(&self, generation: u64, work: impl FnOnce(&mut FolderMemory) -> R) -> Result<R, ClientError> {
        self.row_memory(generation, |memory| {
            if memory.folders.since.is_none_or(|since| since.elapsed() > FOLDERS_AGE) {
                memory.folders = FolderMemory {
                    since: Some(Instant::now()),
                    ..FolderMemory::default()
                };
            }
            work(&mut memory.folders)
        })
    }

    /// Drops what is remembered of folders, after this client changed a share and where only
    /// what the server says now counts.
    #[cfg(any(feature = "shares", feature = "uploads"))]
    pub(crate) fn forget_folders(&self, generation: u64) {
        let _ = self.row_memory(generation, |memory| memory.folders = FolderMemory::default());
    }

    /// Whether the next walk of the snapshot has to wait: the last one missed a key as well.
    #[cfg(feature = "sync")]
    pub(crate) fn walk_waits(&self) -> bool {
        self.row_memory(self.generation(), |memory| {
            memory.next_walk.is_some_and(|(at, _)| Instant::now() < at)
        })
        .unwrap_or(false)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn walk_ended(&self, generation: u64, missed_keys: bool) {
        let _ = self.row_memory(generation, |memory| {
            memory.next_walk = missed_keys.then(|| {
                let missed = memory.next_walk.map_or(0, |(_, missed)| missed + 1);
                let wait = FIRST_WALK_WAIT * (1 << missed.min(7));
                (Instant::now() + wait.min(LONGEST_WALK_WAIT), missed)
            });
        });
    }

    /// The folder's own key as sealed for its owner, or `None` when it has none to read.
    async fn folder_custody(&self, generation: u64, folder_id: &str) -> Result<Option<String>, RowKeyError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.custody.get(folder_id).cloned())? {
            return Ok(held);
        }
        match self.custody_now(generation, folder_id).await.map_err(refused) {
            Err(RowKeyError::Unavailable) => Ok(None),
            read => read,
        }
    }

    /// The folder's own key as the server has it now: `None` only for a folder that is not shared.
    pub(crate) async fn custody_now(&self, generation: u64, folder_id: &str) -> Result<Option<String>, ClientError> {
        let read = self
            .execute_for_generation(&shared_folders::custody(folder_id), &(), generation)
            .await;
        let custody = match read {
            Ok(answer) => answer.owner_wrapped_folder_key,
            Err(error) if not_shared(&error) => None,
            Err(error) => return Err(error),
        };
        self.folder_memory(generation, |folders| {
            folders.custody.insert(folder_id.to_owned(), custody.clone());
        })?;
        Ok(custody)
    }

    /// The key of `item_id` in the shared folder `root_id`, sealed under the folder's.
    pub(crate) async fn child_wrap(
        &self,
        generation: u64,
        root_id: &str,
        item_id: &str,
    ) -> Result<Option<String>, RowKeyError> {
        if let Some(known) = self.held_wrap(generation, root_id, item_id)? {
            return Ok(known);
        }
        let mut wraps = HashMap::new();
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        for _ in 0..MAX_KEY_PAGES {
            let read = self
                .execute_for_generation(&shared_folders::keys(root_id, cursor.as_deref()), &(), generation)
                .await
                .map_err(refused);
            let page = match read {
                Ok(page) => page,
                Err(RowKeyError::Unavailable) => break,
                Err(error) => return Err(error),
            };
            wraps.extend(page.keys.into_iter().map(|key| (key.file_id, key.encrypted_file_key)));
            match page.next_cursor {
                Some(next) if seen.insert(next.clone()) => cursor = Some(next),
                _ => break,
            }
        }
        let found = wraps.get(item_id).cloned();
        self.keep_wraps(generation, root_id, wraps)?;
        Ok(found)
    }

    /// What is remembered of the key of `item_id` in `root_id`; `None` when the folder's keys have
    /// to be read (again) to say.
    fn held_wrap(&self, generation: u64, root_id: &str, item_id: &str) -> Result<Option<Option<String>>, ClientError> {
        self.folder_memory(generation, |folders| {
            let (read, wraps) = folders.children.get(root_id)?;
            let held = wraps.get(item_id).cloned();
            (held.is_some() || read.elapsed() < LIST_AGE).then_some(held)
        })
    }

    fn keep_wraps(&self, generation: u64, root_id: &str, wraps: HashMap<String, String>) -> Result<(), ClientError> {
        self.folder_memory(generation, |folders| {
            folders.children.insert(root_id.to_owned(), (Instant::now(), wraps));
        })
    }

    async fn folder_parent(&self, generation: u64, folder_id: &str) -> Result<Option<String>, RowKeyError> {
        match self.parent_of(generation, folder_id).await.map_err(refused) {
            Err(RowKeyError::Unavailable) => Ok(None),
            read => read,
        }
    }

    /// The folder `id` is in, or `None` for one at the top of the drive.
    pub(crate) async fn parent_of(&self, generation: u64, folder_id: &str) -> Result<Option<String>, ClientError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.parents.get(folder_id).cloned())? {
            return Ok(held);
        }
        Ok(self.read_file_row(generation, folder_id).await?.parent_id)
    }

    /// A row that is not under the account key, opened, or `None` for one that is.
    pub(crate) async fn special_row(
        &self,
        master: &MasterKey,
        id: &str,
        name_encrypted: &str,
    ) -> Result<Option<RowKeys>, RowKeyError> {
        if !self.row_is_special(id) {
            return Ok(None);
        }
        let material = self.row_material(master, id, name_encrypted).await?;
        open(master, id, name_encrypted, &material).map(Some)
    }

    /// The name of a row that is not under the account key, or `None` for one that is.
    pub(crate) async fn open_special_name(
        &self,
        session: &Session,
        id: &str,
        name_encrypted: &str,
    ) -> Result<Option<NameMetadata>, RowKeyError> {
        if !self.row_is_special(id) || named_by_owner(session, id, name_encrypted) {
            return Ok(None);
        }
        let material = self.row_material(session.master_key(), id, name_encrypted).await?;
        open(session.master_key(), id, name_encrypted, &material).map(|row| Some(row.metadata))
    }

    pub(crate) fn held_shared_material(&self, id: &str) -> Option<RowKeyMaterial> {
        self.row_memory(self.generation(), |memory| memory.shared.get(id).cloned())
            .ok()
            .flatten()
    }

    /// The material of a row the person opens from what others share with this account. The key of
    /// who shares it must be the one this device remembers for that contact (`contacts`).
    #[cfg(all(feature = "store", feature = "shares", feature = "contacts"))]
    pub(crate) async fn shared_material(
        &self,
        master: &MasterKey,
        contacts: &std::sync::Mutex<beebeeb_store::Store>,
        id: &str,
        name_encrypted: &str,
    ) -> Result<RowKeyMaterial, RowKeyError> {
        if let Some(held) = self.held_shared_material(id)
            && open(master, id, name_encrypted, &held).is_ok()
        {
            return Ok(held);
        }
        let generation = self.generation();
        let material = self
            .member_material(master, generation, contacts, id, name_encrypted)
            .await?
            .ok_or(RowKeyError::Unavailable)?;
        self.row_memory(generation, |memory| {
            memory.shared.insert(id.to_owned(), material.clone());
        })?;
        Ok(material)
    }

    /// A new name for a row that is not under the account key, or `None` for one that is.
    pub(crate) async fn seal_special_rename(
        &self,
        session: &Session,
        id: &str,
        name_encrypted: &str,
        new_name: &str,
    ) -> Result<Option<String>, RowKeyError> {
        if !self.row_is_special(id) || named_by_owner(session, id, name_encrypted) {
            return Ok(None);
        }
        let material = self.row_material(session.master_key(), id, name_encrypted).await?;
        open(session.master_key(), id, name_encrypted, &material)?
            .seal_rename(new_name)
            .map(Some)
    }

    /// The material of those rows of one answer that are not under the account key. Rows whose
    /// key is not available are in it as such; only a lost network or session ends the read. A
    /// folder a busy server gave no key for goes to `busy` and is not asked for again.
    #[cfg(feature = "sync")]
    pub(crate) async fn row_materials(
        &self,
        session: &Session,
        rows: &[SealedRow<'_>],
        busy: &mut BusyFolders,
    ) -> Result<RowMaterials, ClientError> {
        let master = session.master_key();
        let mut materials = RowMaterials::default();
        for row in rows {
            let (id, name_encrypted) = (row.id, row.name_encrypted);
            let read = matches!(materials.found.get(id), Some(Some(_)));
            if read || !self.row_is_special(id) || named_by_owner(session, id, name_encrypted) {
                continue;
            }
            let folder = row.folder.map(str::to_owned);
            let held = self
                .held_row_material(id)
                .filter(|held| open(master, id, name_encrypted, held).is_ok());
            let mut later = held.is_none() && busy.contains(&folder);
            let material = if held.is_some() || later {
                held
            } else {
                match self.row_material(master, id, name_encrypted).await {
                    Ok(material) => Some(material),
                    Err(RowKeyError::Client(error)) if ends_every_read(&error) => return Err(error),
                    Err(RowKeyError::Client(error)) if is_busy(&error) => {
                        busy.insert(folder);
                        later = true;
                        None
                    }
                    Err(_) => None,
                }
            };
            if later {
                materials.later.insert(id.to_owned());
            } else {
                materials.later.remove(id);
            }
            materials.found.insert(id.to_owned(), material);
        }
        Ok(materials)
    }

    /// The name of a row with what is remembered, without a request.
    #[cfg(feature = "sync")]
    pub(crate) fn open_held_name(&self, session: &Session, id: &str, name_encrypted: &str) -> Option<NameMetadata> {
        let mut rows = RowMaterials::default();
        if let Some(material) = self.held_row_material(id)
            && !named_by_owner(session, id, name_encrypted)
        {
            rows.found.insert(id.to_owned(), Some(material));
        }
        open_name_with(session, id, name_encrypted, &rows)
    }
}
