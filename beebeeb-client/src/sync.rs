use std::{
    collections::{BTreeMap, HashSet},
    time::Duration,
};

use beebeeb_api::routes::sync::{self as api, Snapshot};
use beebeeb_core::{
    media::{StorageKind, storage_kind},
    name_clash::{ItemKind, TakenNames, drive_conflict_name},
    path_safety::{Rules, check_component},
    sync::{CompleteSnapshot, SyncEngineError, SyncOp, SyncPosition, TreeNode},
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    Client, ClientError, EngineEvent, Session, StreamLimits,
    row_keys::{BusyFolders, RowFacts, RowMaterials, SealedRow, is_foreign, open_name_with},
};

pub use beebeeb_core::sync::{IncompleteSnapshot, RemoteOp, SyncEngine};

const MAX_CATCH_UP_PAGES: usize = 1024;
const DEFAULT_EVENT_BYTES: usize = 1024 * 1024;
const SNAPSHOT_PAGE: u16 = 1000;
/// New photos and videos one catch-up reads one by one for their own date (the old app's limit).
const MEDIA_DATE_LOOKUPS: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncWake {
    ForegroundStream,
    ReturnedToForegroundCatchUp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictState {
    pub file_id: String,
    pub status: &'static str,
    pub decision_deadline: Option<u64>,
}

pub fn conflict_state(
    file_id: impl Into<String>,
    local: &beebeeb_core::sync::conflict::VersionInfo,
    remote: &beebeeb_core::sync::conflict::VersionInfo,
    base: Option<&beebeeb_core::sync::conflict::VersionInfo>,
    detected_at: u64,
    now: u64,
) -> ConflictState {
    let policy = beebeeb_core::sync::conflict::ConflictPolicy::default();
    let outcome = policy.resolve(local, remote, base, detected_at, now);
    ConflictState {
        file_id: file_id.into(),
        status: outcome.as_str(),
        decision_deadline: (outcome == beebeeb_core::sync::conflict::ConflictOutcome::NeedsUser)
            .then(|| policy.deadline(detected_at))
            .flatten(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("the server answer was not explicitly complete")]
    Incomplete,
    #[error(transparent)]
    Invalid(#[from] SyncEngineError),
}

#[derive(Debug, thiserror::Error)]
pub enum SyncLoopError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Engine(#[from] SyncEngineError),
    #[error(transparent)]
    Crypto(#[from] beebeeb_core::CoreError),
    #[error("the sync answer contained invalid data")]
    InvalidAnswer,
    #[error("sync catch-up exceeded its page limit")]
    TooManyPages,
    #[error("the sync stream did not yield within its deadline")]
    StreamTimeout,
}

/// The transport answer alone cannot create an authoritative snapshot. The
/// caller must also supply nodes whose names and metadata were opened by core.
pub fn complete_snapshot_from_answer(
    answer: &Snapshot,
    authenticated_nodes: Vec<TreeNode>,
) -> Result<CompleteSnapshot, SnapshotError> {
    if answer.complete != Some(true) {
        return Err(SnapshotError::Incomplete);
    }
    CompleteSnapshot::new(authenticated_nodes, SyncPosition::new(answer.seq_id, answer.user_seq)).map_err(Into::into)
}

impl Client {
    /// Pull every currently available operation after the durable cursor.
    /// Reordered answers are sorted by the account sequence; repeats are
    /// harmless because the engine rejects already-applied positions.
    pub async fn catch_up_sync(
        &self,
        session: &Session,
        engine: &mut SyncEngine,
        limit: u16,
    ) -> Result<(), SyncLoopError> {
        self.work_call()?;
        if limit == 0 {
            return Err(SyncLoopError::InvalidAnswer);
        }
        let generation = self.generation_of(session)?;
        // A store from before it kept every fact is filled by one walk.
        if engine.snapshot_due()? && !self.walk_waits() {
            self.refresh_sync_snapshot(session, engine).await?;
        }
        let mut since = engine.position().seq_id;
        let mut writers = WriterNames::default();
        let mut lookups = MEDIA_DATE_LOOKUPS;
        let mut busy = BusyFolders::new();
        let mut restored_unknown = false;
        for _ in 0..MAX_CATCH_UP_PAGES {
            let answer: api::Ops = self
                .execute_for_generation(&api::ops(since, limit), &(), generation)
                .await?;
            let next_since = answer.next_since;
            let rows = self.operation_rows(session, &answer.ops, &mut busy).await?;
            if rows.any_later() {
                engine.mark_snapshot_due()?;
            }
            let mut operations = answer
                .ops
                .into_iter()
                .map(|operation| open_operation(session, operation, &rows))
                .collect::<Result<Vec<_>, _>>()?;
            operations.sort_by_key(|operation| (operation.user_seq.unwrap_or(i64::MAX), operation.seq_id));
            for mut operation in operations {
                if lookups > 0 && is_new_media(&operation) && operation.seq_id > engine.position().seq_id {
                    lookups -= 1;
                    self.read_media_date(&mut operation).await;
                }
                keep_known_names(engine, &mut operation, &rows)?;
                restored_unknown |= note_unknown_restore(engine, &operation)?;
                self.resolve_operation_collision(session, engine, &mut operation, &mut writers)
                    .await?;
                engine.apply_remote_op(RemoteOp::from_authenticated_session(operation))?;
            }
            match next_since {
                None => {
                    // Once per catch-up; a walk that has to wait is done by a later one.
                    if restored_unknown && !self.walk_waits() {
                        self.refresh_sync_snapshot(session, engine).await?;
                    }
                    let after = engine.position();
                    self.events().emit(EngineEvent::SyncCaughtUp {
                        seq_id: after.seq_id,
                        user_seq: after.user_seq,
                    });
                    return Ok(());
                }
                Some(next) => {
                    let advanced = next.max(engine.position().seq_id);
                    if advanced <= since {
                        return Err(SyncLoopError::InvalidAnswer);
                    }
                    since = advanced;
                }
            }
        }
        Err(SyncLoopError::TooManyPages)
    }

    /// Walk the paged snapshot, writing each page as it arrives so an account of any size fits.
    /// Stored rows are removed only after the walk reached its last page; a walk that stops short
    /// only adds and updates.
    pub async fn refresh_sync_snapshot(&self, session: &Session, engine: &mut SyncEngine) -> Result<(), SyncLoopError> {
        self.work_call()?;
        let generation = self.generation_of(session)?;
        let mut listed = HashSet::new();
        let mut names = BTreeMap::new();
        let mut position = None;
        let mut cursor: Option<String> = None;
        let mut busy = BusyFolders::new();
        let mut incomplete = false;
        loop {
            let answer = self
                .execute_for_generation(&api::snapshot_page(SNAPSHOT_PAGE, cursor.as_deref()), &(), generation)
                .await?;
            // Another account's page is never written into this account's store.
            if generation != self.generation() {
                return Err(ClientError::StaleAccount.into());
            }
            let rows = self.snapshot_rows(session, &answer, generation, &mut busy).await?;
            if rows.any_later() {
                incomplete = true;
                engine.mark_snapshot_due()?;
            }
            let nodes = open_snapshot_nodes(session, engine, &answer, &rows, &mut names)?;
            listed.extend(nodes.iter().map(|node| node.id));
            let heads = *position.get_or_insert(SyncPosition::new(answer.seq_id, answer.user_seq));
            engine.observe_incomplete_snapshot(IncompleteSnapshot::new(nodes))?;
            match answer.next_cursor {
                None => {
                    engine.finish_paged_snapshot(&listed, heads)?;
                    self.walk_ended(generation, incomplete);
                    // The end of a walk clears the mark; this one still misses names.
                    if incomplete {
                        engine.mark_snapshot_due()?;
                    }
                    return Ok(());
                }
                Some(next) if cursor.as_ref() != Some(&next) => cursor = Some(next),
                Some(_) => return Err(SyncLoopError::InvalidAnswer),
            }
        }
    }

    /// Rebase from one authoritative snapshot after a per-account sequence
    /// gap, then consume every operation that followed that snapshot.
    pub async fn recover_sync_gap(
        &self,
        session: &Session,
        engine: &mut SyncEngine,
        catch_up_limit: u16,
    ) -> Result<(), SyncLoopError> {
        self.work_call()?;
        self.refresh_sync_snapshot(session, engine).await?;
        self.catch_up_sync(session, engine, catch_up_limit).await
    }

    /// Consume one bounded foreground SSE batch. A clean end triggers cursor
    /// catch-up so dropped events cannot leave a permanent gap.
    pub async fn foreground_sync_once(
        &self,
        session: &Session,
        engine: &mut SyncEngine,
        catch_up_limit: u16,
    ) -> Result<bool, SyncLoopError> {
        self.work_call()?;
        self.foreground_sync_with_timeout(session, engine, catch_up_limit, Duration::from_secs(35))
            .await
    }

    pub async fn foreground_sync_with_timeout(
        &self,
        session: &Session,
        engine: &mut SyncEngine,
        catch_up_limit: u16,
        timeout: Duration,
    ) -> Result<bool, SyncLoopError> {
        self.work_call()?;
        let token: api::StreamToken = self.execute(&api::stream_token(), &()).await?;
        let batch = tokio::time::timeout(
            timeout,
            self.execute_stream(
                &api::stream(&token.token),
                StreamLimits {
                    max_event_bytes: DEFAULT_EVENT_BYTES,
                    max_events: 1,
                    max_stream_bytes: DEFAULT_EVENT_BYTES + 4096,
                },
            ),
        )
        .await
        .map_err(|_| SyncLoopError::StreamTimeout)??;
        let mut writers = WriterNames::default();
        let mut busy = BusyFolders::new();
        for event in batch.events {
            let value: Value = serde_json::from_slice(&event).map_err(|_| SyncLoopError::InvalidAnswer)?;
            if value.get("op_type").is_none() || value.get("payload").is_none() {
                continue;
            }
            let wire: api::Op = serde_json::from_value(value).map_err(|_| SyncLoopError::InvalidAnswer)?;
            let rows = self
                .operation_rows(session, std::slice::from_ref(&wire), &mut busy)
                .await?;
            if rows.any_later() {
                engine.mark_snapshot_due()?;
            }
            let mut operation = open_operation(session, wire, &rows)?;
            keep_known_names(engine, &mut operation, &rows)?;
            note_unknown_restore(engine, &operation)?;
            self.resolve_operation_collision(session, engine, &mut operation, &mut writers)
                .await?;
            engine.apply_remote_op(RemoteOp::from_authenticated_session(operation))?;
        }
        if batch.ended {
            self.catch_up_sync(session, engine, catch_up_limit).await?;
        }
        Ok(batch.ended)
    }

    /// The keys of the items in `operations` that somebody else added to a shared folder. An op
    /// says nothing about the key of its item: its row does. (A file received through a file
    /// request makes no op.)
    async fn operation_rows(
        &self,
        session: &Session,
        operations: &[api::Op],
        busy: &mut BusyFolders,
    ) -> Result<RowMaterials, ClientError> {
        let mut rows = Vec::new();
        for operation in operations {
            let text = |field: &str| operation.payload.get(field).and_then(Value::as_str);
            if let Some(id) = text("id").filter(|id| is_foreign(id))
                && let Some(name) = text("new_name_encrypted").or_else(|| text("name_encrypted"))
            {
                rows.push(SealedRow {
                    id,
                    name_encrypted: name,
                    folder: text("parent_id"),
                });
            }
        }
        self.row_materials(session, &rows, busy).await
    }

    /// The keys of the rows of one snapshot page that are not under the account key.
    async fn snapshot_rows(
        &self,
        session: &Session,
        answer: &Snapshot,
        generation: u64,
        busy: &mut BusyFolders,
    ) -> Result<RowMaterials, ClientError> {
        let mut rows = Vec::new();
        for node in &answer.nodes {
            let parent_id = node.parent_id.as_deref();
            let is_folder = node.fields.get("is_folder").and_then(Value::as_bool).unwrap_or(false);
            let facts = RowFacts::read(&node.id, parent_id, is_folder, &node.fields);
            if facts.is_none() && !is_folder {
                continue;
            }
            let special = facts.is_some();
            self.remember_facts(generation, &node.id, parent_id, is_folder, facts);
            if special && let Some(name) = node.fields.get("name_encrypted").and_then(Value::as_str) {
                rows.push(SealedRow {
                    id: &node.id,
                    name_encrypted: name,
                    folder: parent_id,
                });
            }
        }
        self.row_materials(session, &rows, busy).await
    }
}

fn open_operation(session: &Session, operation: api::Op, rows: &RowMaterials) -> Result<SyncOp, SyncLoopError> {
    let seq_id = operation.seq_id.ok_or(SyncLoopError::InvalidAnswer)?;
    let client_op_id = operation
        .client_op_id
        .map(|value| Uuid::parse_str(&value).map_err(|_| SyncLoopError::InvalidAnswer))
        .transpose()?;
    let created_at = operation
        .created_at
        .as_deref()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let mut payload = operation.payload;
    open_payload_name(session, &operation.op_type, &mut payload, rows);
    // A create carries no date of its own: the op's is when the server made the row.
    if matches!(operation.op_type.as_str(), "file_create" | "folder_create")
        && let Some(object) = payload.as_object_mut()
    {
        object
            .entry("created_at")
            .or_insert_with(|| Value::String(created_at.to_rfc3339()));
    }
    Ok(SyncOp {
        seq_id,
        user_seq: operation.user_seq,
        op_type: operation.op_type,
        client_op_id,
        payload,
        device_id: operation.device_id,
        created_at,
    })
}

/// The sealed name fields of an op, each with its plaintext field and the marker for one that does
/// not open.
const NAME_FIELDS: [(&str, &str, &str); 2] = [
    ("name_encrypted", "name", "name_undecryptable"),
    ("new_name_encrypted", "new_name", "new_name_undecryptable"),
];

/// Whether the op restores an item this device has no row of: only the snapshot has it, so a walk is
/// asked for, in the store, before the op counts as applied.
fn note_unknown_restore(engine: &mut SyncEngine, operation: &SyncOp) -> Result<bool, SyncLoopError> {
    if operation.op_type != "file_restore" || operation.seq_id <= engine.position().seq_id {
        return Ok(false);
    }
    let id = operation.payload.get("id").and_then(Value::as_str);
    let Some(id) = id.and_then(|id| Uuid::parse_str(id).ok()) else {
        return Ok(false);
    };
    if engine.lookup_node(id)?.is_some() {
        return Ok(false);
    }
    engine.mark_snapshot_due()?;
    Ok(true)
}

/// Where a busy server did not give the key of the op's item, the name this device has stays when
/// it is the one of the same sealed name.
fn keep_known_names(engine: &SyncEngine, operation: &mut SyncOp, rows: &RowMaterials) -> Result<(), SyncLoopError> {
    let id = operation.payload.get("id").and_then(Value::as_str);
    let Some(id) = id
        .filter(|id| rows.is_later(id))
        .and_then(|id| Uuid::parse_str(id).ok())
    else {
        return Ok(());
    };
    let known = engine.lookup_node(id)?.filter(|node| !node.name_undecryptable);
    let (Some(known), Some(object)) = (known, operation.payload.as_object_mut()) else {
        return Ok(());
    };
    for (encrypted, plain, marker) in NAME_FIELDS {
        if object.get(encrypted).and_then(Value::as_str) == Some(known.name_encrypted.as_str()) {
            object.remove(marker);
            object.insert(plain.into(), Value::String(known.name.clone()));
        }
    }
    Ok(())
}

/// The plaintext name fields of a remote op come from core's decryption and
/// nothing else (zero-knowledge: the server never chooses a name the person
/// sees). Whatever `name` / `new_name` or undecryptable marker the server put
/// in the payload is dropped first; then each sealed name that opens to a
/// name the portable path rule accepts fills its plaintext field, and every
/// other one is marked undecryptable, shown as such, without stopping the
/// sync. A create whose name is not sealed at all is marked too. Local ops
/// never come through here and keep their own plaintext.
fn open_payload_name(session: &Session, op_type: &str, payload: &mut Value, rows: &RowMaterials) {
    let Some(object) = payload.as_object_mut() else {
        return;
    };
    for field in ["name", "new_name", "name_undecryptable", "new_name_undecryptable"] {
        object.remove(field);
    }
    let id = object.get("id").and_then(Value::as_str).map(str::to_owned);
    for (encrypted_field, plain_field, marker) in NAME_FIELDS {
        let Some(encrypted) = object.get(encrypted_field).and_then(Value::as_str).map(str::to_owned) else {
            if plain_field == "name" && matches!(op_type, "file_create" | "folder_create") {
                object.insert(marker.into(), Value::Bool(true));
            }
            continue;
        };
        match id
            .as_deref()
            .and_then(|id| open_name_with(session, id, &encrypted, rows))
        {
            Some(metadata) if check_component(&metadata.name, Rules::Portable).is_ok() => {
                object.insert(plain_field.into(), Value::String(metadata.name));
            }
            _ => {
                object.insert(marker.into(), Value::Bool(true));
            }
        }
    }
}

/// The device in a pull-side conflict name when the writer is not known by
/// name: the op carries no device id (one written through the REST routes),
/// the account's device list has no such device or could not be read, or its
/// name is empty. Core's `drive_conflict_name` then uses its generic word:
/// `report (conflict, device).pdf`. A name the portable path rule refuses
/// takes the same word there.
const UNKNOWN_WRITER: &str = "";

/// The names of the account's devices by id, for the device in a pull-side
/// conflict name (task 2388, Guus 2026-11-08 07:05: `report (conflict, Work
/// laptop).pdf`). Read at most once per pass, and only once a clash needs a
/// name: never a request per op. A list that cannot be read names nobody for
/// the rest of the pass (the clash still keeps both, as `device`).
#[derive(Default)]
struct WriterNames {
    names: Option<BTreeMap<String, String>>,
}

impl WriterNames {
    async fn name(&mut self, client: &Client, session: &Session, device_id: Option<&str>) -> String {
        let Some(device_id) = device_id.filter(|id| !id.is_empty()) else {
            return UNKNOWN_WRITER.to_owned();
        };
        if self.names.is_none() {
            let names = match client.execute(&beebeeb_api::routes::devices::list(), &()).await {
                Ok(list) => device_names(session, &list.devices),
                Err(_) => BTreeMap::new(),
            };
            self.names = Some(names);
        }
        self.names
            .as_ref()
            .and_then(|names| names.get(&device_id.to_ascii_lowercase()))
            .cloned()
            .unwrap_or_else(|| UNKNOWN_WRITER.to_owned())
    }
}

/// Each device's name by its id (lowercase): the first that is not empty of
/// the hostname it sealed under this account's key (when that opens), the
/// name it reported for itself, and its legacy hostname.
fn device_names(session: &Session, devices: &[beebeeb_api::routes::devices::Device]) -> BTreeMap<String, String> {
    devices
        .iter()
        .filter_map(|device| {
            let sealed = device.hostname_encrypted.as_deref().and_then(|envelope| {
                let id = Uuid::parse_str(&device.id).ok()?;
                session.open_device_hostname(&id, envelope).ok()
            });
            let name = [sealed, device.reported_name.clone(), Some(device.hostname.clone())]
                .into_iter()
                .flatten()
                .map(|name| name.trim().to_owned())
                .find(|name| !name.is_empty())?;
            Some((device.id.to_ascii_lowercase(), name))
        })
        .collect()
}

fn item_kind(is_folder: bool) -> ItemKind {
    if is_folder { ItemKind::Folder } else { ItemKind::File }
}

fn is_new_media(operation: &SyncOp) -> bool {
    operation.op_type == "file_create"
        && operation
            .payload
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| matches!(storage_kind(name, None), StorageKind::Photo | StorageKind::Video))
}

/// An optional id field: absent or `null` is the drive root.
fn parent_field(payload: &Value, key: &str) -> Result<Option<Uuid>, SyncLoopError> {
    match payload.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .map(Some)
            .ok_or(SyncLoopError::InvalidAnswer),
    }
}

impl Client {
    /// The date a new photo was taken, when the upload sent one, and its preview: a camera roll
    /// upload's row is older than its op. A row that cannot be read keeps the op's date.
    async fn read_media_date(&self, operation: &mut SyncOp) {
        let Some(id) = operation.payload.get("id").and_then(Value::as_str).map(str::to_owned) else {
            return;
        };
        let Ok(row) = self.get_file_inner(&id).await else {
            return;
        };
        if let Some(object) = operation.payload.as_object_mut() {
            for key in [
                "created_at",
                "has_preview",
                "preview_format",
                "preview_px",
                "preview_sealed",
            ] {
                if let Some(value) = row.extra.get(key) {
                    object.insert(key.into(), value.clone());
                }
            }
        }
    }

    /// A remote create, rename, move or restore can give an item a name its
    /// folder already holds: names are sealed, so the server keeps both. The drive
    /// keeps both too and asks nothing (1022 G5): the item that arrives second,
    /// this op's, takes core's `drive_conflict_name` from its own incoming name,
    /// never from the existing item's, with the name of the device that wrote the
    /// op ([`WriterNames`]); two names clash when core's normal forms are equal
    /// (`TakenNames`). The folder is the one the item lands in: a
    /// create's `parent_id`, a move's `new_parent_id`, and for a rename or a
    /// restore (whose ops carry no parent) the item's current folder in the
    /// engine. Only live siblings hold a name, so a restore is checked too: an
    /// item may have taken the name while this one was in the Trash. A move or a
    /// restore carries no name, so its opened name is added as `new_name` (the
    /// engine applies it): moving out of a clash gives the item its own name back.
    async fn resolve_operation_collision(
        &self,
        session: &Session,
        engine: &mut SyncEngine,
        operation: &mut SyncOp,
        writers: &mut WriterNames,
    ) -> Result<(), SyncLoopError> {
        // The engine is read only here, never across the device list's read:
        // a `&SyncEngine` held over an await would make the pass `!Send`.
        let Some(clash) = name_clash(self, session, engine, operation)? else {
            return Ok(());
        };
        let writer = writers.name(self, session, operation.device_id.as_deref()).await;
        let name = drive_conflict_name(&clash.name, clash.kind, &writer, &clash.taken);
        set_payload_name(operation, clash.field, name)
    }
}

/// A name the op's item would take that its folder already holds.
struct NameClash {
    field: &'static str,
    name: String,
    kind: ItemKind,
    taken: TakenNames,
}

fn set_payload_name(operation: &mut SyncOp, field: &str, name: String) -> Result<(), SyncLoopError> {
    operation
        .payload
        .as_object_mut()
        .ok_or(SyncLoopError::InvalidAnswer)?
        .insert(field.into(), Value::String(name));
    Ok(())
}

/// The clash `operation` would make, if any. Without one, a move or a restore
/// gets its own opened name as `new_name` here.
fn name_clash(
    client: &Client,
    session: &Session,
    engine: &SyncEngine,
    operation: &mut SyncOp,
) -> Result<Option<NameClash>, SyncLoopError> {
    let id = operation
        .payload
        .get("id")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    let (field, name, parent, kind) = match operation.op_type.as_str() {
        "file_create" | "folder_create" => {
            let Some(name) = operation.payload.get("name").and_then(Value::as_str) else {
                return Ok(None);
            };
            (
                "name",
                name.to_owned(),
                parent_field(&operation.payload, "parent_id")?,
                item_kind(operation.op_type == "folder_create"),
            )
        }
        "file_rename" | "folder_rename" => {
            let Some(name) = operation.payload.get("new_name").and_then(Value::as_str) else {
                return Ok(None);
            };
            // An item the engine does not have is not renamed by the op either.
            let Some(node) = id.map(|id| engine.lookup_node(id)).transpose()?.flatten() else {
                return Ok(None);
            };
            ("new_name", name.to_owned(), node.parent_id, item_kind(node.is_folder))
        }
        "file_move" | "folder_move" | "file_restore" => {
            // The server's move and restore carry no name: any name in the
            // payload is not this item's to take.
            if let Some(object) = operation.payload.as_object_mut() {
                object.remove("new_name");
                object.remove("new_name_undecryptable");
            }
            let Some(node) = id.map(|id| engine.lookup_node(id)).transpose()?.flatten() else {
                return Ok(None);
            };
            // A name this device cannot open, or one the portable path rule
            // refuses, takes no name: it clashes with nothing.
            let Some(metadata) = client.open_held_name(session, &node.id.to_string(), &node.name_encrypted) else {
                return Ok(None);
            };
            if check_component(&metadata.name, Rules::Portable).is_err() {
                return Ok(None);
            }
            let parent = if operation.op_type == "file_restore" {
                node.parent_id
            } else {
                parent_field(&operation.payload, "new_parent_id")?
            };
            ("new_name", metadata.name, parent, item_kind(node.is_folder))
        }
        "file_update" => {
            let text = |key: &str| operation.payload.get(key).and_then(Value::as_str).map(str::to_owned);
            let (Some(name), Some(sealed)) = (text("name"), text("name_encrypted")) else {
                return Ok(None);
            };
            let Some(node) = id.map(|id| engine.lookup_node(id)).transpose()?.flatten() else {
                return Ok(None);
            };
            let item = node.id.to_string();
            let known = client.open_held_name(session, &item, &node.name_encrypted);
            // The server writes this op after the version is stored: a rename right after the version can
            // stand before it. The name held here is then of this same version and the newer one: it stays.
            let version = client
                .open_held_name(session, &item, &sealed)
                .and_then(|metadata| metadata.version);
            if sealed != node.name_encrypted
                && version.is_some()
                && known.as_ref().is_some_and(|known| known.version == version)
            {
                if let Some(object) = operation.payload.as_object_mut() {
                    object.remove("name");
                }
                return Ok(None);
            }
            // The sealed name says what it said before: the name in the list stays, also one made for a clash.
            if !node.name_undecryptable && known.is_some_and(|known| known.name == name) {
                return Ok(None);
            }
            ("new_name", name, node.parent_id, item_kind(node.is_folder))
        }
        _ => return Ok(None),
    };
    let mut taken = TakenNames::new();
    for child in engine.lookup_children(parent)? {
        if Some(child.id) != id && !child.name_undecryptable {
            taken.insert(&child.name);
        }
    }
    if taken.contains(&name) {
        return Ok(Some(NameClash {
            field,
            name,
            kind,
            taken,
        }));
    }
    set_payload_name(operation, field, name)?;
    Ok(None)
}

fn open_snapshot_nodes(
    session: &Session,
    engine: &SyncEngine,
    answer: &Snapshot,
    rows: &RowMaterials,
    names: &mut BTreeMap<Option<Uuid>, TakenNames>,
) -> Result<Vec<TreeNode>, SyncLoopError> {
    let mut nodes = answer
        .nodes
        .iter()
        .map(|wire| open_snapshot_node(session, wire, rows))
        .collect::<Result<Vec<_>, _>>()?;
    // As [`keep_known_names`].
    for node in &mut nodes {
        if node.name_undecryptable
            && rows.is_later(&node.id.to_string())
            && let Some(known) = engine.lookup_node(node.id)?
            && !known.name_undecryptable
            && known.name_encrypted == node.name_encrypted
        {
            node.name = known.name;
            node.mime_type = known.mime_type;
            node.name_undecryptable = false;
        }
    }
    name_snapshot_clashes(engine, &mut nodes, names)?;
    Ok(nodes)
}

/// Siblings whose names clash keep both (1022 G5), named the same whatever
/// order the server lists them in: the sibling that already holds the name
/// in the engine keeps it, otherwise the smallest id; every other one takes
/// core's `drive_conflict_name` of its own name, in id order, clear of every
/// sibling's real name. Undecryptable names take no name and clash with
/// nothing. `names` holds what earlier pages of the walk took in each folder
/// (pages come in id order, so an earlier page's sibling keeps its name).
fn name_snapshot_clashes(
    engine: &SyncEngine,
    nodes: &mut [TreeNode],
    names: &mut BTreeMap<Option<Uuid>, TakenNames>,
) -> Result<(), SyncLoopError> {
    let mut folders: BTreeMap<Option<Uuid>, Vec<usize>> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        if !node.name_undecryptable {
            folders.entry(node.parent_id).or_default().push(index);
        }
    }
    for (parent, siblings) in &folders {
        let kept = names.entry(*parent).or_default();
        let mut here = TakenNames::new();
        let mut clash = false;
        for &index in siblings {
            clash |= kept.contains(&nodes[index].name) || here.contains(&nodes[index].name);
            here.insert(&nodes[index].name);
        }
        if !clash {
            for &index in siblings {
                kept.insert(&nodes[index].name);
            }
            continue;
        }
        let mut taken = kept.clone();
        let mut order = Vec::with_capacity(siblings.len());
        for &index in siblings {
            let node = &nodes[index];
            taken.insert(&node.name);
            let holds = engine.lookup_node(node.id)?.is_some_and(|known| {
                known.parent_id == node.parent_id && !known.name_undecryptable && known.name == node.name
            });
            order.push((!holds, node.id, index));
        }
        order.sort_unstable();
        for (_, _, index) in order {
            if kept.contains(&nodes[index].name) {
                let renamed = drive_conflict_name(
                    &nodes[index].name,
                    item_kind(nodes[index].is_folder),
                    UNKNOWN_WRITER,
                    &taken,
                );
                taken.insert(&renamed);
                kept.insert(&renamed);
                nodes[index].name = renamed;
            } else {
                kept.insert(&nodes[index].name);
            }
        }
    }
    Ok(())
}

fn open_snapshot_node(session: &Session, wire: &api::Node, rows: &RowMaterials) -> Result<TreeNode, SyncLoopError> {
    let id = Uuid::parse_str(&wire.id).map_err(|_| SyncLoopError::InvalidAnswer)?;
    let parent_id = wire
        .parent_id
        .as_deref()
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| SyncLoopError::InvalidAnswer)?;
    let encrypted = field_string(&wire.fields, "name_encrypted").unwrap_or_default();
    // A name that is missing, does not open, or that the portable path rule
    // refuses, is shown as undecryptable; it never stops the snapshot.
    let (name, mime_type, name_undecryptable) = match open_name_with(session, &wire.id, &encrypted, rows) {
        Some(metadata) if check_component(&metadata.name, Rules::Portable).is_ok() => {
            (metadata.name, metadata.mime_type, false)
        }
        _ => (String::new(), None, true),
    };
    let size_bytes = wire.fields.get("size_bytes").and_then(Value::as_i64).unwrap_or(0);
    let version_number = wire
        .fields
        .get("version_number")
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or(1);
    Ok(TreeNode {
        id,
        name,
        name_undecryptable,
        name_encrypted: encrypted,
        parent_id,
        is_folder: wire.fields.get("is_folder").and_then(Value::as_bool).unwrap_or(false),
        size_bytes,
        mime_type,
        content_hash: field_string(&wire.fields, "content_hash"),
        version_number,
        has_thumbnail: wire
            .fields
            .get("has_thumbnail")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        storage_pool_id: field_string(&wire.fields, "storage_pool_id")
            .map(|value| Uuid::parse_str(&value).map_err(|_| SyncLoopError::InvalidAnswer))
            .transpose()?,
        is_trashed: wire.fields.get("is_trashed").and_then(Value::as_bool).unwrap_or(false),
        is_starred: wire.fields.get("is_starred").and_then(Value::as_bool).unwrap_or(false),
        updated_at: field_date(&wire.fields, "updated_at").unwrap_or_else(Utc::now),
        created_at: field_date(&wire.fields, "created_at"),
        system_role: field_string(&wire.fields, "system_role"),
        has_preview: wire.fields.get("has_preview").and_then(Value::as_bool).unwrap_or(false),
        preview_format: field_string(&wire.fields, "preview_format"),
        preview_px: wire
            .fields
            .get("preview_px")
            .and_then(Value::as_i64)
            .and_then(|px| i32::try_from(px).ok()),
        preview_sealed: field_string(&wire.fields, "preview_sealed"),
    })
}

fn field_string(fields: &beebeeb_api::routes::ExtraFields, key: &str) -> Option<String> {
    fields.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn field_date(fields: &beebeeb_api::routes::ExtraFields, key: &str) -> Option<DateTime<Utc>> {
    field_string(fields, key)
        .and_then(|value| DateTime::parse_from_rfc3339(&value).ok())
        .map(|value| value.with_timezone(&Utc))
}
