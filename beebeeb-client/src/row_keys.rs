//! The key of a row this account did not seal itself: a file received through a file request,
//! and an item somebody else added to a shared folder.
//!
//! Which key a row has follows from its id class and its request fields, never from trying keys:
//! an own id without request fields is the account's, a request row's content is under the key
//! its sender sealed to the request, a foreign id has the owner envelope or the folder's child
//! wrap. A key that cannot be read is [`RowKeyError::Unavailable`]; no other key is tried.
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
        FolderWrap, ItemKind, RenameTarget, WriteTarget, resolve_owned_key, resolve_request_row, unwrap_folder_custody,
    },
    rename::encrypt_name_for_rename_target,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Client, ClientError, Session};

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

#[derive(Debug, thiserror::Error)]
pub(crate) enum RowKeyError {
    #[error("the key of this item is not available")]
    Unavailable,
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// A refusal of the server means the key is not to be had; anything that can pass is an error of
/// the call, so nothing is taken for unreadable because the network was away.
fn refused(error: ClientError) -> RowKeyError {
    match &error {
        ClientError::Api(ApiError::Server(server))
            if matches!(server.status, 400..=499)
                && !matches!(server.status, 401 | 408 | 429)
                && !server.is_code("account_mismatch") =>
        {
            RowKeyError::Unavailable
        }
        _ => RowKeyError::Client(error),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RequestFields {
    request_id: String,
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
            text("file_request_id")
                .zip(text("sender_ephemeral_pubkey"))
                .zip(text("wrapped_content_key"))
                .map(
                    |((request_id, sender_ephemeral_pubkey), wrapped_content_key)| RequestFields {
                        request_id,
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
    requests: HashMap<String, RequestPrivate>,
    requests_read: Option<Instant>,
    folders: FolderMemory,
}

#[derive(Default)]
struct FolderMemory {
    since: Option<Instant>,
    parents: HashMap<String, Option<String>>,
    /// `None` for a folder without a key of its own: it is not shared.
    custody: HashMap<String, Option<String>>,
    children: HashMap<String, (Instant, HashMap<String, String>)>,
}

/// A row to open: its id and its sealed name.
pub(crate) type SealedName<'a> = (&'a str, &'a str);
/// The material of the rows of one answer that are not under the account key; `None` for one
/// whose key is not available.
pub(crate) type RowMaterials = HashMap<String, Option<RowKeyMaterial>>;

/// The name of a row of one answer, by the key the row has.
pub(crate) fn open_name_with(
    session: &Session,
    id: &str,
    name_encrypted: &str,
    rows: &RowMaterials,
) -> Option<NameMetadata> {
    match rows.get(id) {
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

    pub(crate) fn remember_facts(
        &self,
        generation: u64,
        id: &str,
        parent_id: Option<&str>,
        is_folder: bool,
        facts: Option<RowFacts>,
    ) {
        let _ = self.row_memory(generation, |memory| {
            if memory.rows.len() >= MAX_ROWS {
                memory.rows.clear();
                memory.material.clear();
            }
            if memory.folders.parents.len() >= MAX_ROWS {
                memory.folders = FolderMemory::default();
            }
            if is_folder {
                memory.folders.since.get_or_insert_with(Instant::now);
                memory
                    .folders
                    .parents
                    .insert(id.to_owned(), parent_id.map(str::to_owned));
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
                    memory.rows.get(id).is_some_and(Option::is_some)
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
        let known = self.row_memory(generation, |memory| memory.rows.get(id).cloned().flatten())?;
        let facts = match known {
            Some(facts) => facts,
            None => {
                let row = self
                    .execute_for_generation(&files_api::get(id), &(), generation)
                    .await
                    .map_err(refused)?;
                self.remember_row(generation, &row);
                RowFacts::read(id, row.parent_id.as_deref(), row.is_folder, &row.extra)
                    .ok_or(RowKeyError::Unavailable)?
            }
        };
        let material = match &facts.request {
            Some(request) => self.request_material(generation, request).await?,
            None => {
                self.foreign_material(master, generation, &facts, name_encrypted)
                    .await?
            }
        };
        open(master, id, name_encrypted, &material)?;
        self.row_memory(generation, |memory| {
            memory.material.insert(id.to_owned(), material.clone());
        })?;
        Ok(material)
    }

    async fn request_material(&self, generation: u64, request: &RequestFields) -> Result<RowKeyMaterial, RowKeyError> {
        let (mut held, listed) = self.row_memory(generation, |memory| {
            (
                memory.requests.get(&request.request_id).cloned(),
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
                memory.requests.get(&request.request_id).cloned()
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

    /// Drops what is remembered of folders, after this client changed a share.
    #[cfg(feature = "shares")]
    pub(crate) fn forget_folders(&self, generation: u64) {
        let _ = self.row_memory(generation, |memory| memory.folders = FolderMemory::default());
    }

    /// The folder's own key as sealed for its owner, or `None` when it is not shared.
    pub(crate) async fn folder_custody(&self, generation: u64, folder_id: &str) -> Result<Option<String>, RowKeyError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.custody.get(folder_id).cloned())? {
            return Ok(held);
        }
        let read = self
            .execute_for_generation(&shared_folders::custody(folder_id), &(), generation)
            .await
            .map_err(refused);
        let custody = match read {
            Ok(answer) => answer.owner_wrapped_folder_key,
            Err(RowKeyError::Unavailable) => None,
            Err(error) => return Err(error),
        };
        self.folder_memory(generation, |folders| {
            folders.custody.insert(folder_id.to_owned(), custody.clone());
        })?;
        Ok(custody)
    }

    async fn child_wrap(&self, generation: u64, root_id: &str, item_id: &str) -> Result<Option<String>, RowKeyError> {
        let (held, fresh) = self.folder_memory(generation, |folders| {
            folders.children.get(root_id).map_or((None, false), |(read, wraps)| {
                (wraps.get(item_id).cloned(), read.elapsed() < LIST_AGE)
            })
        })?;
        if held.is_some() || fresh {
            return Ok(held);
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
        self.folder_memory(generation, |folders| {
            folders.children.insert(root_id.to_owned(), (Instant::now(), wraps));
        })?;
        Ok(found)
    }

    pub(crate) async fn folder_parent(&self, generation: u64, folder_id: &str) -> Result<Option<String>, RowKeyError> {
        if let Some(held) = self.folder_memory(generation, |folders| folders.parents.get(folder_id).cloned())? {
            return Ok(held);
        }
        let read = self
            .execute_for_generation(&files_api::get(folder_id), &(), generation)
            .await
            .map_err(refused);
        match read {
            Ok(row) => {
                self.remember_row(generation, &row);
                Ok(row.parent_id)
            }
            Err(RowKeyError::Unavailable) => Ok(None),
            Err(error) => Err(error),
        }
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
    /// key is not available are in it as such; an error that can pass ends the read.
    #[cfg(feature = "sync")]
    pub(crate) async fn row_materials(
        &self,
        session: &Session,
        rows: &[SealedName<'_>],
    ) -> Result<RowMaterials, ClientError> {
        let mut found = RowMaterials::new();
        for (id, name_encrypted) in rows {
            let read = matches!(found.get(*id), Some(Some(_)));
            if read || !self.row_is_special(id) || named_by_owner(session, id, name_encrypted) {
                continue;
            }
            let material = match self.row_material(session.master_key(), id, name_encrypted).await {
                Ok(material) => Some(material),
                Err(RowKeyError::Unavailable) => None,
                Err(RowKeyError::Client(error)) => return Err(error),
            };
            found.insert((*id).to_owned(), material);
        }
        Ok(found)
    }

    /// The name of a row with what is remembered, without a request.
    #[cfg(feature = "sync")]
    pub(crate) fn open_held_name(&self, session: &Session, id: &str, name_encrypted: &str) -> Option<NameMetadata> {
        let mut rows = RowMaterials::new();
        if let Some(material) = self.held_row_material(id)
            && !named_by_owner(session, id, name_encrypted)
        {
            rows.insert(id.to_owned(), Some(material));
        }
        open_name_with(session, id, name_encrypted, &rows)
    }
}
