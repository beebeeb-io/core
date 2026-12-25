use super::*;

/// The smallest chunk of any plan: what a line that cannot carry a larger one in time gets.
pub(super) const SMALL_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
const SESSION_GONE: &str = "upload session is gone";

/// Whether the server refuses to start because the file is in the trash, or a file that gets a new
/// version is no longer there.
pub(super) fn file_is_gone(error: &ClientError, record: &UploadRecord) -> bool {
    matches!(
        error,
        ClientError::Api(beebeeb_api::ApiError::Server(server))
            if (server.status == 409 && server.message.contains("file is in trash"))
                || (server.status == 404 && record.replacement.is_some())
    )
}

/// Whether the server's answer to `complete` means that this session can never be finished: it
/// lacks a chunk, or the file changed under it. Not when it was finished a moment ago, and not for
/// another conflict: an account that may not upload now can finish it once it may again.
fn refuses_to_finish(error: &beebeeb_api::ApiError) -> bool {
    matches!(
        error,
        beebeeb_api::ApiError::Server(server)
            if server.status == 413
                || server.is_code("file_changed_during_upload")
                || (server.status == 400 && !server.message.contains("from status: completed"))
    )
}

/// The date a new file gets on the server, as RFC 3339 in UTC. `None` for a new version, without a
/// date, and for a date the server does not take: before 1970 or in the future.
fn created_at_text(record: &UploadRecord, now_ms: i64) -> Option<String> {
    if record.replacement.is_some() {
        return None;
    }
    let created_ms = record.created_ms.filter(|ms| (0..=now_ms).contains(ms))?;
    chrono::DateTime::from_timestamp_millis(created_ms)
        .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

impl UploadService {
    pub(super) async fn initialize(
        &self,
        id: i64,
        record: &mut UploadRecord,
        session_key: &crate::SessionKey,
        now_ms: i64,
    ) -> Result<BackgroundUploadPlanner, UploadServiceError> {
        // The session is sized from the source as it is now, never as it was
        // when it was queued: a file that grew while it waited is uploaded
        // whole (nothing is staged yet, so nothing restarts).
        let current_source = source_identity(&record.source_path)?;
        if current_source != record.source_identity {
            record.source_identity = current_source;
            self.emit(UploadEvent::SourceChanged { id });
        }
        // Every upload but the backup pass's own asks core's Backups rule
        // first: a new file is a create in its folder, a new version is a
        // write to the file.
        if record.backup_local_identifier.is_none() {
            if let Some(file_id) = record
                .replacement
                .as_ref()
                .map(|replacement| replacement.file_id.clone())
            {
                let row = self.client.get_file_inner(&file_id).await?;
                // The file may have been moved since the work queued this.
                if left_its_folder(record, &row) {
                    return Err(UploadServiceError::OutsideFolder);
                }
                // The content of a file from a file request stays under its sender's key: a
                // new version under the account key would not open. An edit is a new file.
                if self.client.row_is_special(&file_id) {
                    return Err(UploadServiceError::Encryption);
                }
                if !record.own_backup {
                    self.client
                        .check_backup_row(
                            crate::backup_guard::Rule::App,
                            &row,
                            beebeeb_core::backup::Mutation::Write,
                        )
                        .await?;
                }
                // The file may have been renamed while the upload waited: the new version
                // carries the name it has now, not the one it was queued with.
                if let Some(sealed) = row.name_encrypted
                    && let Ok(current) = decrypt_file_metadata(session_key.master_key(), &file_id, &sealed)
                {
                    let served = current.version.map(|version| version.counter);
                    if let Some(replacement) = record.replacement.as_mut() {
                        replacement.previous_version_counter = replacement.previous_version_counter.max(served);
                        replacement.current_version_metadata_encrypted = sealed;
                    }
                    record.name = current.name;
                    record.mime_type = current.mime_type;
                }
            } else {
                if !record.own_backup {
                    self.client.check_backup_create_in(record.parent_id.as_deref()).await?;
                }
            }
        }
        let preliminary_name = if let Some(replacement) = &record.replacement {
            replacement.current_version_metadata_encrypted.clone()
        } else {
            let item = NewItemId::resume(session_key.master_key(), &record.file_id, &record.item_tag)
                .map_err(|_| UploadServiceError::Encryption)?;
            encrypt_name_for_new_item(
                session_key.master_key(),
                &item,
                &record.name,
                record.mime_type.as_deref(),
                ExpectedChunkFormat::V2,
            )
            .map_err(|_| UploadServiceError::Encryption)?
        };
        // Any plan allows the smallest chunk.
        let small_chunk = record.small_chunks.then_some(SMALL_CHUNK_BYTES);
        let mut request = InitRequest {
            file_id: Some(record.file_id.clone()),
            file_name: preliminary_name,
            file_size_bytes: record.source_identity.size_bytes,
            parent_id: record.parent_id.clone(),
            profile: beebeeb_types::ChunkProfile::Mobile,
            preferred_region: None,
            chunk_size_bytes: small_chunk,
            chunk_count: small_chunk.map(|size| record.source_identity.size_bytes.div_ceil(size).max(1)),
            is_media: record
                .mime_type
                .as_deref()
                .is_some_and(|value| value.starts_with("image/") || value.starts_with("video/")),
            base_version_number: record
                .replacement
                .as_ref()
                .map(|replacement| replacement.base_version_number),
            created_at: created_at_text(record, now_ms),
            conflict_created: false,
            version_metadata_encrypted: record
                .replacement
                .as_ref()
                .map(|replacement| replacement.current_version_metadata_encrypted.clone()),
        };
        let mut answer = self
            .client
            .execute_for_generation(
                &beebeeb_api::routes::uploads::init(),
                &request,
                session_key.generation(),
            )
            .await;
        // The clock of the device can run ahead of the server's, which then refuses the date: the
        // upload goes on without it.
        if request.created_at.is_some()
            && matches!(
                &answer,
                Err(ClientError::Api(beebeeb_api::ApiError::Server(error))) if error.status == 400
            )
        {
            record.created_ms = None;
            request.created_at = None;
            answer = self
                .client
                .execute_for_generation(
                    &beebeeb_api::routes::uploads::init(),
                    &request,
                    session_key.generation(),
                )
                .await;
        }
        let response = match answer {
            Ok(response) => response,
            Err(ClientError::Api(error)) if out_of_space(&error) => {
                self.emit(UploadEvent::QuotaFull { id });
                return Err(UploadServiceError::QuotaFull);
            }
            // The refusal has no code of its own; the words are the server's, for this only.
            Err(ClientError::Api(beebeeb_api::ApiError::Server(error)))
                if record.replacement.is_some()
                    && error.status == 409
                    && error.message.contains("stale base version") =>
            {
                return Err(UploadServiceError::StaleBaseVersion);
            }
            Err(error) => {
                if run::already_in_progress(&error) {
                    self.end_own_upload(id, record).await?;
                }
                return Err(error.into());
            }
        };
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        let chunk_count = validate_geometry(
            record.source_identity.size_bytes,
            response.chunk_size_bytes,
            response.chunk_count,
        )?;
        if response.file_id != record.file_id || response.upload_session_id.is_empty() {
            return Err(UploadServiceError::HostileChunkPlan);
        }
        let directory = self.upload_directory(id);
        std::fs::create_dir_all(&directory).map_err(|_| UploadServiceError::State)?;
        let planner = BackgroundUploadPlanner::new(
            match record.restarts {
                0 => id.to_string(),
                again => format!("{id}.{again}"),
            },
            response.upload_session_id.clone(),
            record.file_id.clone(),
            directory,
            record.disk_limit,
            response.chunk_size_bytes,
            chunk_count,
            record.source_identity.clone(),
        )
        .map_err(map_background)?;
        record.session_id = Some(response.upload_session_id);
        record.chunk_size = Some(response.chunk_size_bytes);
        record.chunk_count = Some(chunk_count);
        record.alive_ms = Some(now_ms);
        self.persist(id, record, now_ms)?;
        Ok(planner)
    }

    pub(super) fn stage_more(
        &self,
        record: &UploadRecord,
        planner: &mut BackgroundUploadPlanner,
        session_key: &crate::SessionKey,
    ) -> Result<u64, UploadServiceError> {
        if planner.all_chunks_staged() {
            return Ok(session_key.generation());
        }
        let file = File::open(&record.source_path).map_err(|_| UploadServiceError::Source)?;
        let chunk_size = record.chunk_size.ok_or(UploadServiceError::State)?;
        let chunk_count = record.chunk_count.ok_or(UploadServiceError::State)?;
        let mut encryptor = if planner.version_commitment().is_some() {
            planner
                .resume_encryptor(session_key.master_key(), file)
                .map_err(map_background)?
        } else {
            ChunkEncryptor::from_reader_with_chunk_size(
                session_key.master_key(),
                &record.file_id,
                record.source_identity.size_bytes,
                chunk_size,
                file,
            )
            .map_err(|_| UploadServiceError::Encryption)?
        };
        let start = encryptor.chunks_emitted();
        let session = record.session_id.as_deref().ok_or(UploadServiceError::State)?;
        let grants: Vec<_> = (start..chunk_count)
            .map(|index| BackgroundGrant {
                index,
                url: format!("/api/v1/uploads/{session}/chunks/{index}"),
                headers: vec![("Content-Type".into(), "application/octet-stream".into())],
                commit_path: None,
                requires_upload_token: true,
            })
            .collect();
        let progress = planner
            .stage_available(
                &mut encryptor,
                &grants,
                record
                    .replacement
                    .as_ref()
                    .and_then(|replacement| replacement.previous_version_counter),
            )
            .map_err(map_background)?;
        if progress.staged == 0 && !progress.all_chunks_staged && planner.remaining_chunks() == 0 {
            return Err(UploadServiceError::State);
        }
        if progress.all_chunks_staged {
            planner.finish_encryption(encryptor).map_err(map_background)?;
        }
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        Ok(session_key.generation())
    }

    /// The sealed name and version metadata `complete` publishes, under the
    /// planner's version commitment.
    fn completion_metadata(
        &self,
        record: &UploadRecord,
        planner: &BackgroundUploadPlanner,
    ) -> Result<String, UploadServiceError> {
        let session_key = self.client.held_key()?;
        let version = planner.version_commitment().ok_or(UploadServiceError::Encryption)?;
        if let Some(replacement) = &record.replacement {
            // The file keeps the chunk pin it records: an unrecorded one never becomes 2.
            let current = decrypt_file_metadata(
                session_key.master_key(),
                &record.file_id,
                &replacement.current_version_metadata_encrypted,
            )
            .map_err(|_| UploadServiceError::Encryption)?;
            #[allow(deprecated)]
            beebeeb_core::encrypt::encrypt_name_with_version(
                session_key.master_key(),
                &record.file_id,
                &record.name,
                record.mime_type.as_deref(),
                current.chunk_format,
                version,
            )
            .map_err(|_| UploadServiceError::Encryption)
        } else {
            let item = NewItemId::resume(session_key.master_key(), &record.file_id, &record.item_tag)
                .map_err(|_| UploadServiceError::Encryption)?;
            encrypt_name_for_new_item_version(
                session_key.master_key(),
                &item,
                &record.name,
                record.mime_type.as_deref(),
                ExpectedChunkFormat::V2,
                version,
            )
            .map_err(|_| UploadServiceError::Encryption)
        }
    }

    /// Send `complete` with the persisted metadata. The server answers a
    /// session it already completed with that file's id
    /// (`already_completed`), so the request sent again after a crash is
    /// idempotent. An answer naming another file is never taken as done; one
    /// that names none is taken as before.
    async fn complete(&self, record: &UploadRecord, name_encrypted: &str) -> Result<(), UploadServiceError> {
        let session_key = self.client.held_key()?;
        let request = CompleteRequest {
            name_encrypted: Some(name_encrypted.to_owned()),
            version_metadata_encrypted: Some(name_encrypted.to_owned()),
        };
        let answer = self
            .client
            .execute_for_generation(
                &beebeeb_api::routes::uploads::complete(record.session_id.as_deref().ok_or(UploadServiceError::State)?),
                &request,
                session_key.generation(),
            )
            .await?;
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        if answer
            .get("id")
            .is_some_and(|id| id.as_str() != Some(record.file_id.as_str()))
        {
            return Err(UploadServiceError::HostileChunkPlan);
        }
        Ok(())
    }

    /// The upload of a large file takes hours, and the file may have been moved out of the folder of this work
    /// meanwhile: then the session is given up at the server, which keeps the version that is current, and the staged
    /// pieces go. Only before the first `complete` is sent: after it the server may have published the new version.
    async fn refuse_outside_folder(
        &self,
        id: i64,
        record: &UploadRecord,
        generation: u64,
    ) -> Result<(), UploadServiceError> {
        if record.only_in_folder.is_none() {
            return Ok(());
        }
        let row = self
            .client
            .execute_for_generation(&beebeeb_api::routes::files::get(&record.file_id), &(), generation)
            .await?;
        if !left_its_folder(record, &row) {
            return Ok(());
        }
        // One that fails is an attempt like any other: the next one looks again where the file is.
        self.client
            .execute_for_generation(&beebeeb_api::routes::uploads::abandon(&record.file_id), &(), generation)
            .await?;
        self.remove_staging(id);
        Err(UploadServiceError::OutsideFolder)
    }

    /// Publish a fully committed upload and hand a backup's completion over.
    /// `planner` is `None` when the completion was already sent: the same
    /// request goes again. Before the first request the source, if it is
    /// still there, must be the one staged; a source that changed restarts
    /// the upload, so a mismatch is never published (a source the platform
    /// removed may still finish: its staged plaintext hash is committed).
    pub(super) async fn finish_completed_upload(
        &self,
        id: i64,
        record: &mut UploadRecord,
        planner: Option<&BackgroundUploadPlanner>,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        let generation = self.client.generation();
        if !record.remote_completed {
            let name_encrypted = match record.complete_name_encrypted.clone() {
                Some(sealed) => sealed,
                None => {
                    let planner = planner.ok_or(UploadServiceError::State)?;
                    if let Ok(current) = source_identity(&record.source_path)
                        && current != record.source_identity
                    {
                        let plan = planner.restart_plan();
                        self.begin_restart(id, record, &plan, current, now_ms).await?;
                        self.release(id, now_ms)?;
                        self.emit(UploadEvent::SourceChanged { id });
                        return Err(UploadServiceError::SourceChangedRestarted);
                    }
                    let sealed = self.completion_metadata(record, planner)?;
                    self.refuse_outside_folder(id, record, generation).await?;
                    // The intent is durable before the request: a crash after
                    // the server accepted it sends the same request again.
                    record.complete_name_encrypted = Some(sealed.clone());
                    self.persist(id, record, now_ms)?;
                    sealed
                }
            };
            self.complete(record, &name_encrypted).await?;
            record.remote_completed = true;
            self.persist(id, record, now_ms)?;
            // The staging goes only once the completion is recorded.
            let _ = std::fs::remove_dir_all(self.upload_directory(id));
        }
        if generation != self.client.generation() {
            return Err(ClientError::StaleAccount.into());
        }
        if let Some(local_identifier) = record.backup_local_identifier.as_deref() {
            let handler = self
                .completion_handler
                .lock()
                .map_err(|_| UploadServiceError::State)?
                .clone();
            if let Some(handler) = handler {
                handler
                    .completed(local_identifier, &record.file_id)
                    .await
                    .map_err(|_| UploadServiceError::State)?;
                if generation != self.client.generation() {
                    return Err(ClientError::StaleAccount.into());
                }
                record.backup_outcome_applied = true;
                self.persist(id, record, now_ms)?;
            }
        }
        self.queue_key_publication(id, record, now_ms)?;
        self.mark_succeeded(id, now_ms)
    }

    /// Record a failed completion: an upgrade, or a file that left the folder
    /// of its work, stops the upload for good, a restart for a changed source
    /// is no failure, a session the server lost or refuses to finish starts
    /// over, anything else is one attempt that keeps the finished upload.
    pub(super) async fn completion_failed(
        &self,
        id: i64,
        record: &mut UploadRecord,
        error: &UploadServiceError,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        const WHAT: &str = "upload completion failed";
        // A restart that could not end the old session has recorded its own failure.
        if record.restart_intent.is_some() {
            return Ok(());
        }
        match error {
            UploadServiceError::SourceChangedRestarted => Ok(()),
            UploadServiceError::OutsideFolder => self.fail(id, "the file left its folder", now_ms),
            UploadServiceError::Client(error) => {
                if let ClientError::Api(refusal) = error {
                    if out_of_space(refusal) {
                        self.emit(UploadEvent::QuotaFull { id });
                        return self.fail(id, &format!("{WHAT}: {QUOTA_EXCEEDED}"), now_ms);
                    }
                    if let beebeeb_api::ApiError::Server(server) = refusal {
                        if server.status == 404 {
                            return self.session_gone(id, record, now_ms).map(|_| ());
                        }
                        // It was there a moment ago: the file was deleted.
                        if server.status == 409 && server.message.contains("abandoned") {
                            return self.session_ended_elsewhere(id, record, now_ms);
                        }
                    }
                    if refuses_to_finish(refusal) {
                        if matches!(refusal, beebeeb_api::ApiError::Server(server) if server.is_code("file_changed_during_upload"))
                        {
                            self.take_current_name(record).await;
                        }
                        return self.session_refused(id, record, &run::refusal_reason(WHAT, error), now_ms);
                    }
                }
                self.attempt_failed(id, WHAT, error, now_ms)
            }
            _ => self.record_attempt_failure(id, WHAT, now_ms),
        }
    }

    /// A new file renamed elsewhere while it was uploading keeps that name when it starts over. (A
    /// new version reads the file's name each time it starts.)
    async fn take_current_name(&self, record: &mut UploadRecord) {
        if record.replacement.is_some() || record.backup_local_identifier.is_some() {
            return;
        }
        if let Ok(session_key) = self.client.held_key()
            && let Ok(row) = self.client.get_file_inner(&record.file_id).await
            && let Some(sealed) = row.name_encrypted
            && let Ok(current) = decrypt_file_metadata(session_key.master_key(), &record.file_id, &sealed)
        {
            record.name = current.name;
            record.mime_type = current.mime_type;
        }
    }

    /// The server no longer holds the upload's session. One that rested past its lease starts over;
    /// one that cannot have run out was ended somewhere else. Whether it starts over.
    pub(super) fn session_gone(
        &self,
        id: i64,
        record: &mut UploadRecord,
        now_ms: i64,
    ) -> Result<bool, UploadServiceError> {
        if record.within_lease(now_ms) {
            self.session_ended_elsewhere(id, record, now_ms)?;
            return Ok(false);
        }
        if record.lost_sessions >= MAX_LOST_SESSIONS {
            self.fail(id, SESSION_GONE, now_ms)?;
            return Ok(false);
        }
        record.lost_sessions += 1;
        self.restart_later(id, record, SESSION_GONE, now_ms)?;
        Ok(true)
    }

    /// Fails the upload, so a file deleted meanwhile does not come back by itself; a person's
    /// retry starts it over.
    fn session_ended_elsewhere(
        &self,
        id: i64,
        record: &mut UploadRecord,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        self.plan_restart(id, record, now_ms)?;
        self.fail(id, ENDED_ELSEWHERE, now_ms)
    }

    /// The server holds the session and refuses it: the next run starts a fresh one, without a
    /// counted try, and a later refusal fails the upload.
    pub(super) fn session_refused(
        &self,
        id: i64,
        record: &mut UploadRecord,
        reason: &str,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        record.refusals = record.refusals.saturating_add(1);
        self.plan_restart(id, record, now_ms)?;
        if record.refusals >= run::MOST_REFUSALS {
            return self.fail(id, reason, now_ms);
        }
        self.wait_to_retry(id, reason, None, 0, now_ms).map(|_| ())
    }

    /// The server lost the upload's session, or takes no chunk of it: the next run ends that
    /// session and starts a fresh one from chunk 0. One try, counted here.
    pub(super) fn restart_later(
        &self,
        id: i64,
        record: &mut UploadRecord,
        reason: &str,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        self.plan_restart(id, record, now_ms)?;
        if self.transfer(id)?.state == TransferState::Running {
            self.record_attempt_failure(id, reason, now_ms)?;
        }
        Ok(())
    }

    /// Stores that the next run ends the old session and starts a fresh one.
    fn plan_restart(&self, id: i64, record: &mut UploadRecord, now_ms: i64) -> Result<(), UploadServiceError> {
        record.restart_intent = Some(RestartIntent {
            source_identity: source_identity(&record.source_path).unwrap_or_else(|_| record.source_identity.clone()),
            file_id: record.file_id.clone(),
            upload_session_id: record.session_id.clone().ok_or(UploadServiceError::State)?,
            delete_files: staged_files(&self.upload_directory(id)),
            counted: true,
        });
        record.waits = 0;
        record.stuck = 0;
        self.persist(id, record, now_ms)
    }

    /// Whether the server still holds the upload session (and keeps it a while longer).
    pub(super) async fn session_lives(&self, session_id: &str) -> Result<bool, ClientError> {
        match self
            .client
            .execute(&beebeeb_api::routes::uploads::heartbeat(session_id), &())
            .await
        {
            Ok(_) => Ok(true),
            Err(ClientError::Api(beebeeb_api::ApiError::Server(error))) if matches!(error.status, 404 | 409) => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Ends an upload session at the server; `None` when it has nothing left to end. The request
    /// names the file, not the session, and another device may be sending a new version of that
    /// file: for a `replacement` it goes out only while the server still holds this session.
    pub(super) async fn abandon_session(
        &self,
        file_id: &str,
        session_id: &str,
        replacement: bool,
    ) -> Result<Option<beebeeb_api::routes::uploads::AbandonResponse>, ClientError> {
        if replacement && !self.session_lives(session_id).await? {
            return Ok(None);
        }
        self.end_session_at_server(file_id).await
    }

    async fn end_session_at_server(
        &self,
        file_id: &str,
    ) -> Result<Option<beebeeb_api::routes::uploads::AbandonResponse>, ClientError> {
        match self
            .client
            .execute(&beebeeb_api::routes::uploads::abandon(file_id), &())
            .await
        {
            Ok(answer) => Ok(Some(answer)),
            Err(ClientError::Api(beebeeb_api::ApiError::Server(error))) if error.status == 404 => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The server holds an unfinished upload of this file. Ends it when it is this device's own:
    /// only this device knows the id of a new file, and of a new version it may be one that was
    /// given up here while the server could not be told. Another device's is left alone.
    async fn end_own_upload(&self, id: i64, record: &UploadRecord) -> Result<(), UploadServiceError> {
        if record.replacement.is_none() {
            let _ = self.end_session_at_server(&record.file_id).await;
            return Ok(());
        }
        let given_up: Vec<String> = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .rev()
            .filter(|transfer| {
                transfer.id != id && matches!(transfer.state, TransferState::Cancelled | TransferState::Failed)
            })
            .filter_map(|transfer| decode_record(&transfer.payload).ok())
            .filter(|other| other.file_id == record.file_id && !other.remote_completed)
            .filter_map(|other| other.session_id)
            .take(3)
            .collect();
        for session_id in given_up {
            if !matches!(self.abandon_session(&record.file_id, &session_id, true).await, Ok(None)) {
                break;
            }
        }
        Ok(())
    }

    pub(super) async fn begin_restart(
        &self,
        id: i64,
        record: &mut UploadRecord,
        plan: &BackgroundRestartPlan,
        source_identity: UploadSourceIdentity,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        record.restart_intent = Some(RestartIntent {
            source_identity,
            file_id: plan.file_id.clone(),
            upload_session_id: plan.upload_session_id.clone(),
            delete_files: plan.cleanup.delete_files.clone(),
            counted: false,
        });
        self.persist(id, record, now_ms)?;
        self.finish_restart_intent(id, record, now_ms).await
    }

    pub(super) async fn finish_restart_intent(
        &self,
        id: i64,
        record: &mut UploadRecord,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        let intent = record.restart_intent.clone().ok_or(UploadServiceError::State)?;
        let abandoned = match self
            .abandon_session(&intent.file_id, &intent.upload_session_id, record.replacement.is_some())
            .await
        {
            Ok(abandoned) => abandoned,
            Err(error) => {
                if client_upgrade_required(&error) {
                    self.mark_upgrade_required(id, now_ms)?;
                } else {
                    self.attempt_failed(id, "upload restart abandon failed", &error, now_ms)?;
                }
                return Err(error.into());
            }
        };
        let abandoned_nothing = abandoned.is_none();
        for path in intent
            .delete_files
            .iter()
            .chain(&staged_files(&self.upload_directory(id)))
        {
            let _ = std::fs::remove_file(path);
        }
        // A new file that is whole at the server was published by the completion whose answer was
        // lost: it is done, and never sent again.
        if record.replacement.is_none()
            && record.complete_name_encrypted.is_some()
            && abandoned.is_some_and(|answer| answer.status == "not_uploading")
        {
            record.remote_completed = true;
            record.restart_intent = None;
            return self.persist(id, record, now_ms);
        }
        // Only the owner of a folder may end an upload in it: while the old session of a file
        // added to someone else's folder lasts, the file goes under a new id.
        if abandoned_nothing
            && record.replacement.is_none()
            && record.backup_local_identifier.is_none()
            && record.parent_id.is_some()
            && matches!(self.session_lives(&intent.upload_session_id).await, Ok(true))
        {
            let session_key = self.client.held_key()?;
            let item = NewItemId::owner(session_key.master_key()).map_err(|_| UploadServiceError::Encryption)?;
            record.file_id = item.as_str().to_owned();
            record.item_tag = item.tag().to_vec();
        }
        record.complete_name_encrypted = None;
        record.session_token = false;
        record.source_identity = intent.source_identity;
        record.session_id = None;
        record.chunk_size = None;
        record.chunk_count = None;
        record.planner = None;
        record.restart_intent = None;
        record.handed_out = None;
        record.restarts = record.restarts.saturating_add(1);
        self.persist(id, record, now_ms)
    }

    pub(super) fn upload_directory(&self, id: i64) -> PathBuf {
        self.staging_root.join(format!("upload-{id}"))
    }

    pub(super) fn transfer(&self, id: i64) -> Result<beebeeb_store::Transfer, UploadServiceError> {
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfer(id)
            .map_err(|_| UploadServiceError::State)?
            .ok_or(UploadServiceError::NotActive)
    }

    /// Writes the record, with the folder and the shared folder the stored one has: a move changes
    /// them while the upload goes on.
    pub(super) fn persist(&self, id: i64, record: &mut UploadRecord, now_ms: i64) -> Result<(), UploadServiceError> {
        let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
        record.set_place(stored_place(&store, id)?);
        let payload = encode_record(record)?;
        if !store
            .update_transfer_payload(id, &payload, now_ms)
            .map_err(|_| UploadServiceError::State)?
        {
            return Err(UploadServiceError::NotActive);
        }
        Ok(())
    }

    pub(super) fn release(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .release_transfer(id, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        Ok(())
    }

    pub(super) fn record_attempt_failure(&self, id: i64, message: &str, now_ms: i64) -> Result<(), UploadServiceError> {
        let transfer = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .record_transfer_failure(id, message, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        self.emit(UploadEvent::Changed {
            id,
            state: transfer.state,
        });
        Ok(())
    }

    pub(super) fn mark_upgrade_required(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        self.fail(id, "client upgrade required (HTTP 426)", now_ms)
    }

    /// Fails the upload for good, whatever tries it had left.
    pub(super) fn fail(&self, id: i64, reason: &str, now_ms: i64) -> Result<(), UploadServiceError> {
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .mark_transfer_failed(id, reason, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Failed,
        });
        Ok(())
    }

    fn mark_succeeded(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .mark_transfer_succeeded(id, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Succeeded,
        });
        Ok(())
    }

    pub(super) fn emit(&self, event: UploadEvent) {
        let _ = self.events.send(event);
    }
}

/// Whether the file to replace is no longer in the one folder its work may write in, by the row the server just gave.
fn left_its_folder(record: &UploadRecord, row: &beebeeb_api::routes::files::FileEntry) -> bool {
    record.only_in_folder.as_deref().is_some_and(|folder| {
        !row.parent_id
            .as_deref()
            .is_some_and(|parent| parent.eq_ignore_ascii_case(folder))
    })
}
