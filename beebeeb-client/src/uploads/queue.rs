use super::*;

const SOURCE_UNAVAILABLE: &str = "upload source is unavailable";

impl UploadService {
    pub fn new(
        client: Arc<Client>,
        store: Arc<Mutex<Store>>,
        staging_root: impl Into<PathBuf>,
    ) -> Result<Self, UploadServiceError> {
        let staging_root = staging_root.into();
        std::fs::create_dir_all(&staging_root).map_err(|_| UploadServiceError::State)?;
        let (events, _) = broadcast::channel(64);
        let marks = Arc::new(in_process::Marks::new(store.clone(), staging_root.clone()));
        let told: Arc<dyn crate::transfers::SentHere> = marks.clone();
        client.sending.tell(Arc::downgrade(&told));
        Ok(Self {
            client,
            store,
            staging_root,
            events,
            completion_handler: Mutex::new(None),
            backup_lease: Mutex::new(std::sync::Weak::new()),
            run: uuid::Uuid::new_v4().to_string(),
            taken_over: Mutex::new(false),
            plan_lock: PlanLock::new(),
            _marks: marks,
            running: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Background chunk PUTs carry the client labels every foreground request
    /// carries (`X-Beebeeb-Client`, `-Version`, `-OS`): the server's
    /// minimum-version gate answers 426 to a replacement chunk without them.
    /// Set when a request is handed out, so a chunk an older build staged
    /// carries this build's labels. API routes only: a presigned storage URL
    /// gets nothing extra.
    fn label_transfers(&self, requests: &mut [TransferRequest]) {
        let identity = self.client.identity();
        let labels = [
            ("X-Beebeeb-Client", Some(identity.name())),
            ("X-Beebeeb-Client-Version", Some(identity.version())),
            ("X-Beebeeb-Client-OS", identity.os()),
        ];
        for request in requests.iter_mut().filter(|request| request.url.starts_with("/api/")) {
            request
                .headers
                .retain(|(name, _)| !labels.iter().any(|(label, _)| name.eq_ignore_ascii_case(label)));
            for (label, value) in labels {
                if let Some(value) = value {
                    request.headers.push((label.to_owned(), value.to_owned()));
                }
            }
        }
    }

    /// One backup service per upload service: the lease, or `None` while
    /// another backup service holds it. The lease ends when its holder is
    /// dropped. Two would steal each other's completion handler and write over
    /// each other's manifest.
    pub(crate) fn lease_backup(&self) -> Result<Option<Arc<()>>, UploadServiceError> {
        let mut lease = self.backup_lease.lock().map_err(|_| UploadServiceError::State)?;
        if lease.upgrade().is_some() {
            return Ok(None);
        }
        let held = Arc::new(());
        *lease = Arc::downgrade(&held);
        Ok(Some(held))
    }

    pub fn set_completion_handler(&self, handler: Arc<dyn UploadCompletionHandler>) -> Result<(), UploadServiceError> {
        *self.completion_handler.lock().map_err(|_| UploadServiceError::State)? = Some(handler);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        client: Arc<Client>,
        store: Arc<Mutex<Store>>,
        master_key: Arc<beebeeb_core::kdf::MasterKey>,
        staging_root: impl Into<PathBuf>,
    ) -> Result<Self, UploadServiceError> {
        client.set_session_key_for_test(master_key)?;
        Self::new(client, store, staging_root)
    }

    pub fn observe(&self) -> broadcast::Receiver<UploadEvent> {
        self.events.subscribe()
    }

    /// Queues an upload a person asked for. Refused while the screen is locked.
    pub fn enqueue(&self, request: UploadRequest, now_ms: i64) -> Result<i64, UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        self.enqueue_inner(request, now_ms)
    }

    /// Queues an upload of the work a locked screen keeps running: a host's sync of a local
    /// change. Never for an upload a person starts from the window ([`Self::enqueue`]).
    pub fn enqueue_work(&self, request: UploadRequest, now_ms: i64) -> Result<i64, UploadServiceError> {
        self.client.work_call()?;
        self.enqueue_inner(request, now_ms)
    }

    pub(crate) fn work_call(&self) -> Result<(), ClientError> {
        self.client.work_call()
    }

    pub(crate) fn enqueue_inner(&self, request: UploadRequest, now_ms: i64) -> Result<i64, UploadServiceError> {
        self.enqueue_item(request, now_ms).map(|(id, _)| id)
    }

    /// Queues an upload: its id, and that of the file it writes.
    pub(crate) fn enqueue_item(
        &self,
        mut request: UploadRequest,
        now_ms: i64,
    ) -> Result<(i64, String), UploadServiceError> {
        if request.name.is_empty() || request.disk_limit == 0 {
            return Err(UploadServiceError::Source);
        }
        let session_key = self.client.held_key()?;
        let shared_way = request
            .shared_way
            .take()
            .unwrap_or_else(|| self.shown_way(request.parent_id.as_deref(), request.shared_folder_id.as_deref()));
        if let Some(replacement) = request.replacement.as_mut() {
            let metadata = beebeeb_core::encrypt::decrypt_file_metadata(
                session_key.master_key(),
                &replacement.file_id,
                &replacement.current_version_metadata_encrypted,
            )
            .map_err(|_| UploadServiceError::Encryption)?;
            // Either pin may be replaced: the new content is v2 under the recorded pin, with a
            // version commitment (`completion_metadata`). The new version is
            // max(remembered, served) + 1: the metadata comes from the server,
            // which could serve an older record and make this version reuse a
            // counter already seen (crypto review, P3).
            let served = metadata.version.map(|version| version.counter);
            let remembered = self
                .store
                .lock()
                .map_err(|_| UploadServiceError::State)?
                .highest_file_version(&replacement.file_id)
                .map_err(|_| UploadServiceError::State)?;
            replacement.previous_version_counter = remembered.max(served);
        }
        let source_identity = source_identity(&request.source_path)?;
        let item_id = request
            .replacement
            .is_none()
            .then(|| NewItemId::owner(session_key.master_key()).map_err(|_| UploadServiceError::Encryption))
            .transpose()?;
        if request.replacement.as_ref().is_some_and(|replacement| {
            !matches!(
                beebeeb_core::item_id::item_class(&replacement.file_id),
                Ok(beebeeb_core::item_id::ItemClass::Owner)
            ) || self.client.row_is_special(&replacement.file_id)
        }) {
            return Err(UploadServiceError::Encryption);
        }
        let file_id = match (&request.replacement, &item_id) {
            (Some(replacement), _) => replacement.file_id.clone(),
            (None, Some(item)) => item.as_str().to_owned(),
            (None, None) => return Err(UploadServiceError::Encryption),
        };
        let item_tag = item_id.as_ref().map_or_else(Vec::new, |item| item.tag().to_vec());
        let record = UploadRecord {
            source_path: request.source_path,
            source_identity,
            name: request.name,
            mime_type: request.mime_type,
            parent_id: request.parent_id,
            shared_folder_id: request.shared_folder_id,
            own_backup: request.own_backup,
            created_ms: request.created_ms,
            shared_way,
            wifi_only: request.wifi_only,
            disk_limit: request.disk_limit,
            file_id: file_id.clone(),
            item_tag,
            session_id: None,
            chunk_size: None,
            chunk_count: None,
            planner: None,
            backup_local_identifier: request.backup_local_identifier,
            replacement: request.replacement,
            only_in_folder: request.only_in_folder,
            restart_intent: None,
            remote_completed: false,
            complete_name_encrypted: None,
            backup_outcome_applied: false,
            in_process: request.in_process,
            handed_out: None,
            restarts: 0,
            lost_sessions: 0,
            waits: 0,
            stuck: 0,
            session_token: false,
            small_chunks: false,
            furthest: 0,
            refusals: 0,
            alive_ms: None,
        };
        let payload = encode_record(&record)?;
        let id = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .enqueue_transfer(UPLOAD_KIND, &payload, DEFAULT_MAX_ATTEMPTS, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Queued,
        });
        Ok((id, file_id))
    }

    /// Claim and prepare the oldest upload that may go over `network` and has something to send.
    /// Initialization, scoped-token
    /// minting, v2 encryption and staging all happen here, not in the platform.
    ///
    /// An upload that only waits, for an answer or for the time of its next try, lets those behind it go first. When
    /// every one of them waits, the answer is the first of them without requests; `None` when nothing is queued.
    pub async fn next_transfers(
        &self,
        limit: usize,
        network: NetworkKind,
        now_ms: i64,
    ) -> Result<Option<(i64, Vec<TransferRequest>)>, UploadServiceError> {
        self.client.work_call()?;
        if limit == 0 {
            return Ok(None);
        }
        let _plan = self.plan_lock.lock_async().await;
        let lease = if self.in_run() { run::RUN_LEASE_MS } else { LEASE_MS };
        let lease_until = now_ms.checked_add(lease).ok_or(UploadServiceError::State)?;
        self.take_over(now_ms)?;
        let mut first_waiting = None;
        let mut after = 0;
        loop {
            let transfer = {
                let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
                claim_on_after(&mut store, UPLOAD_KIND, network, after, now_ms, lease_until)
                    .map_err(|_| UploadServiceError::State)?
            };
            let Some(transfer) = transfer else {
                return Ok(first_waiting.map(|id| (id, Vec::new())));
            };
            let id = transfer.id;
            let prepared = self.prepare(transfer, limit, network, now_ms).await;
            if prepared.is_err() {
                // Whatever stopped it, nothing is under way: the lease would only hold it up.
                self.release(id, now_ms)?;
            }
            if let Some(requests) = prepared? {
                return Ok(Some((id, requests)));
            }
            first_waiting.get_or_insert(id);
            after = id;
        }
    }

    /// The next requests of an upload that was just claimed. `None` when it only waits.
    async fn prepare(
        &self,
        transfer: beebeeb_store::Transfer,
        limit: usize,
        network: NetworkKind,
        now_ms: i64,
    ) -> Result<Option<Vec<TransferRequest>>, UploadServiceError> {
        let mut record = match decode_record(&transfer.payload) {
            Ok(record) => record,
            Err(error) => {
                self.record_attempt_failure(transfer.id, "upload state is invalid", now_ms)?;
                return Err(error);
            }
        };
        if !(TransferRule {
            wifi_only: record.wifi_only,
        })
        .allows(network)
        {
            self.release(transfer.id, now_ms)?;
            return Ok(None);
        }

        if let Some(counted) = record.restart_intent.as_ref().map(|intent| intent.counted) {
            if !counted && let Err(error) = source_identity(&record.source_path) {
                self.record_attempt_failure(transfer.id, SOURCE_UNAVAILABLE, now_ms)?;
                return Err(error);
            }
            self.finish_restart_intent(transfer.id, &mut record, now_ms).await?;
            if !counted {
                self.release(transfer.id, now_ms)?;
                self.emit(UploadEvent::SourceChanged { id: transfer.id });
                return Err(UploadServiceError::SourceChangedRestarted);
            }
        }
        // An upload whose completion was sent (or done) finishes from its
        // record alone: its staging may already be gone, and its source may
        // have changed since, but the server may have published it.
        if record.remote_completed || record.complete_name_encrypted.is_some() {
            if let Err(error) = self
                .finish_completed_upload(transfer.id, &mut record, None, now_ms)
                .await
            {
                self.completion_failed(transfer.id, &mut record, &error, now_ms).await?;
                return Err(error);
            }
            return Ok(Some(Vec::new()));
        }
        if record.planner.is_none() && record.session_id.is_some() {
            let current_source = match source_identity(&record.source_path) {
                Ok(source) => source,
                Err(error) => {
                    self.record_attempt_failure(transfer.id, SOURCE_UNAVAILABLE, now_ms)?;
                    return Err(error);
                }
            };
            let plan = BackgroundRestartPlan {
                file_id: record.file_id.clone(),
                upload_session_id: record.session_id.clone().ok_or(UploadServiceError::State)?,
                cleanup: SignOutPlan {
                    cancel_tickets: Vec::new(),
                    delete_files: staged_files(&self.upload_directory(transfer.id)),
                },
            };
            self.begin_restart(transfer.id, &mut record, &plan, current_source, now_ms)
                .await?;
            self.release(transfer.id, now_ms)?;
            return Err(UploadServiceError::SourceChangedRestarted);
        }
        // Nothing gets through: no chunk goes out before the server says it still holds the
        // session, and one it holds but takes nothing for starts over.
        if self.in_run()
            && record.waits >= run::WAITS_BEFORE_ASKING
            && let Some(session_id) = record.session_id.clone()
        {
            let lives = match self.session_lives(&session_id).await {
                Ok(lives) => lives,
                Err(error) => {
                    self.attempt_failed(transfer.id, "upload failed", &error, now_ms)?;
                    return Err(error.into());
                }
            };
            if !lives {
                self.session_gone(transfer.id, &mut record, now_ms)?;
                return Ok(None);
            }
            record.alive_ms = Some(now_ms);
            if record.stuck >= run::MOST_STUCK {
                let reason = transfer.last_error.as_deref().unwrap_or("upload failed");
                self.restart_later(transfer.id, &mut record, reason, now_ms)?;
                return Ok(None);
            }
        }
        let session_key = self.client.held_key()?;
        let mut planner = match record.planner.as_deref() {
            Some(bytes) => {
                let restored = match source_identity(&record.source_path) {
                    Ok(current_source) => {
                        BackgroundUploadPlanner::from_bytes(bytes, &self.upload_directory(transfer.id), &current_source)
                    }
                    Err(_) => {
                        BackgroundUploadPlanner::from_bytes_after_staging(bytes, &self.upload_directory(transfer.id))
                    }
                };
                let restored = match restored {
                    Ok(restored) => restored,
                    Err(error) => {
                        self.restart_later(transfer.id, &mut record, "upload state is invalid", now_ms)?;
                        return Err(map_background(error));
                    }
                };
                match restored {
                    BackgroundRestore::Resumed(planner) => {
                        let unchanged = if planner.all_chunks_staged() {
                            Ok(true)
                        } else {
                            File::open(&record.source_path)
                                .map_err(|_| UploadServiceError::Source)
                                .and_then(|source| planner.staged_plaintext_matches(source).map_err(map_background))
                        };
                        let unchanged = match unchanged {
                            Ok(unchanged) => unchanged,
                            Err(error) => {
                                // It may be readable again soon: put off, so that the uploads behind it go first.
                                self.wait_to_retry(transfer.id, SOURCE_UNAVAILABLE, None, 1, now_ms)?;
                                return Err(error);
                            }
                        };
                        if !unchanged {
                            let plan = planner.restart_plan();
                            let current_source =
                                source_identity(&record.source_path).unwrap_or_else(|_| record.source_identity.clone());
                            self.begin_restart(transfer.id, &mut record, &plan, current_source, now_ms)
                                .await?;
                            self.release(transfer.id, now_ms)?;
                            self.emit(UploadEvent::SourceChanged { id: transfer.id });
                            return Err(UploadServiceError::SourceChangedRestarted);
                        }
                        planner
                    }
                    BackgroundRestore::AbandonAndRestart(plan) => {
                        let current_source =
                            source_identity(&record.source_path).unwrap_or_else(|_| record.source_identity.clone());
                        self.begin_restart(transfer.id, &mut record, &plan, current_source, now_ms)
                            .await?;
                        self.release(transfer.id, now_ms)?;
                        self.emit(UploadEvent::SourceChanged { id: transfer.id });
                        return Err(UploadServiceError::SourceChangedRestarted);
                    }
                }
            }
            None => match self.initialize(transfer.id, &mut record, &session_key, now_ms).await {
                Ok(planner) => planner,
                Err(error) => {
                    match &error {
                        UploadServiceError::StaleBaseVersion => self.fail(transfer.id, STALE_BASE_VERSION, now_ms)?,
                        UploadServiceError::QuotaFull => self.fail(transfer.id, QUOTA_EXCEEDED, now_ms)?,
                        UploadServiceError::HostileChunkPlan
                        | UploadServiceError::Protected(_)
                        | UploadServiceError::SharedWithMe
                        | UploadServiceError::OutsideFolder => {
                            self.fail(transfer.id, "upload cannot be started", now_ms)?;
                        }
                        UploadServiceError::Client(error) if steps::file_is_gone(error, &record) => {
                            self.fail(transfer.id, ENDED_ELSEWHERE, now_ms)?;
                        }
                        UploadServiceError::Client(error) => {
                            self.attempt_failed(transfer.id, "upload initialization failed", error, now_ms)?;
                        }
                        UploadServiceError::Source => {
                            self.record_attempt_failure(transfer.id, SOURCE_UNAVAILABLE, now_ms)?;
                        }
                        _ => self.record_attempt_failure(transfer.id, "upload initialization failed", now_ms)?,
                    }
                    return Err(error);
                }
            },
        };

        if self.in_run() {
            planner.take_back_unreported();
        } else {
            self.take_back(&record, &mut planner, now_ms);
        }
        let stage_result = self.stage_more(&record, &mut planner, &session_key);
        if stage_result.is_ok() && !planner.staged_plaintext_hash_complete() {
            let source = File::open(&record.source_path).map_err(|_| UploadServiceError::Source)?;
            if let Err(error) = planner.record_staged_plaintext_hash(source).map_err(map_background) {
                record.planner = Some(planner.to_bytes().map_err(map_background)?);
                self.persist(transfer.id, &mut record, now_ms)?;
                self.delete_deferred(&mut planner);
                self.record_attempt_failure(transfer.id, "upload source hashing failed", now_ms)?;
                return Err(error);
            }
        }
        record.planner = Some(planner.to_bytes().map_err(map_background)?);
        self.persist(transfer.id, &mut record, now_ms)?;
        self.delete_deferred(&mut planner);
        let stage_generation = match stage_result {
            Ok(generation) => generation,
            Err(error) => {
                self.record_attempt_failure(transfer.id, "upload staging failed", now_ms)?;
                return Err(error);
            }
        };
        if planner.all_chunks_staged() && planner.remaining_chunks() == 0 {
            if let Err(error) = self
                .finish_completed_upload(transfer.id, &mut record, Some(&planner), now_ms)
                .await
            {
                self.completion_failed(transfer.id, &mut record, &error, now_ms).await?;
                return Err(error);
            }
            return Ok(Some(Vec::new()));
        }
        let planner_now_ms = u64::try_from(now_ms).unwrap_or(0);
        if !planner.has_ready_transfers(planner_now_ms) {
            self.release(transfer.id, now_ms)?;
            self.emit(UploadEvent::Changed {
                id: transfer.id,
                state: TransferState::Queued,
            });
            return Ok(None);
        }
        let mut token = None;
        if !record.session_token {
            let session_id = record.session_id.as_deref().ok_or(UploadServiceError::State)?;
            match self
                .client
                .execute_for_generation(
                    &beebeeb_api::proposed::mint_upload_token(session_id),
                    &(),
                    stage_generation,
                )
                .await
            {
                Ok(minted) if minted.upload_session_id == session_id => {
                    token = Some(zeroize::Zeroizing::new(minted.token));
                }
                Ok(_) => {
                    self.record_attempt_failure(transfer.id, "upload token did not match its session", now_ms)?;
                    return Err(UploadServiceError::HostileChunkPlan);
                }
                // A server that gives out no upload tokens: the chunks go with the session
                // token, and the answer to the first one tells whether that was it. Where the
                // queue itself sends (not a run) and the upload is one of this process, the
                // heartbeat tells whether the session is gone: then it begins again, a counted
                // few times.
                Err(error)
                    if matches!(
                        &error,
                        ClientError::Api(beebeeb_api::ApiError::Server(server)) if server.status == 404
                    ) =>
                {
                    let lost = if self.in_run() || !record.in_process {
                        false
                    } else {
                        // The server also answers 404 when it gives out no upload tokens: the heartbeat tells which it is.
                        match self.session_lives(session_id).await {
                            Ok(lives) => !lives,
                            Err(error) => {
                                self.attempt_failed(transfer.id, "upload token mint failed", &error, now_ms)?;
                                return Err(error.into());
                            }
                        }
                    };
                    if !lost {
                        record.session_token = true;
                    } else {
                        if self
                            .session_lost(transfer.id, &mut record, &planner.restart_plan(), now_ms)
                            .await?
                        {
                            return Err(UploadServiceError::SourceChangedRestarted);
                        }
                        self.fail(transfer.id, "the server lost the upload too often", now_ms)?;
                        return Err(error.into());
                    }
                }
                Err(error) => {
                    self.attempt_failed(transfer.id, "upload token mint failed", &error, now_ms)?;
                    return Err(error.into());
                }
            }
        }
        let token = match token {
            Some(token) => token,
            None => self.client.chunk_token(stage_generation)?,
        };
        let mut requests = planner.next_transfers(limit, &token, planner_now_ms);
        self.label_transfers(&mut requests);
        if !requests.is_empty() {
            self.note_handed_out(&mut record, now_ms);
        }
        record.planner = Some(planner.to_bytes().map_err(map_background)?);
        self.persist(transfer.id, &mut record, now_ms)?;
        self.delete_deferred(&mut planner);
        if requests.is_empty() {
            self.release(transfer.id, now_ms)?;
            self.emit(UploadEvent::Changed {
                id: transfer.id,
                state: TransferState::Queued,
            });
        } else {
            self.emit(UploadEvent::Changed {
                id: transfer.id,
                state: TransferState::Running,
            });
        }
        Ok(Some(requests))
    }

    /// Delete the piece files of commits that are in the saved plan now.
    fn delete_deferred(&self, planner: &mut BackgroundUploadPlanner) {
        for path in planner.take_deferred_deletes() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Takes in what was answered to a piece, or status 0 when nothing was. An answer nobody waits for is `Ignored`: to a
    /// piece that was handed out again since, or of an upload that began again or is over.
    #[allow(clippy::too_many_arguments)]
    pub async fn transfer_finished(
        &self,
        id: i64,
        ticket: &str,
        status: u16,
        content_type: Option<&str>,
        retry_after: Option<&str>,
        body: &[u8],
        now_ms: i64,
    ) -> Result<TransferFinished, UploadServiceError> {
        let _plan = self.plan_lock.lock_async().await;
        let transfer = self.transfer(id)?;
        if !matches!(
            transfer.state,
            TransferState::Queued | TransferState::Running | TransferState::Paused
        ) {
            return Ok(TransferFinished::Ignored);
        }
        let mut record = decode_record(&transfer.payload)?;
        if record.restart_intent.is_some() {
            return Ok(TransferFinished::Ignored);
        }
        let Some(bytes) = record.planner.as_deref() else {
            return Ok(TransferFinished::Ignored);
        };
        let restored = match source_identity(&record.source_path) {
            Ok(current) => BackgroundUploadPlanner::from_bytes(bytes, &self.upload_directory(id), &current),
            Err(_) => BackgroundUploadPlanner::from_bytes_after_staging(bytes, &self.upload_directory(id)),
        }
        .map_err(map_background)?;
        let mut planner = match restored {
            BackgroundRestore::Resumed(planner) => planner,
            BackgroundRestore::AbandonAndRestart(plan) => {
                let current = source_identity(&record.source_path).unwrap_or_else(|_| record.source_identity.clone());
                self.begin_restart(id, &mut record, &plan, current, now_ms).await?;
                self.release(id, now_ms)?;
                return Err(UploadServiceError::SourceChangedRestarted);
            }
        };
        // The server no longer knows the session.
        if status == 404
            && self.in_run()
            && let Some(index) = planner.take_back(ticket)
        {
            return Ok(if self.session_gone(id, &mut record, now_ms)? {
                TransferFinished::RetryScheduled { index, after_ms: 0 }
            } else {
                TransferFinished::Failed {
                    index,
                    reason: BackgroundFailure::SessionExpired,
                }
            });
        }
        // Outside a run, before the planner hears it: for the planner this is the end, and it
        // would delete the pieces. The upload begins again, a counted few times.
        if status == 404
            && !self.in_run()
            && planner.awaits(ticket)
            && self
                .session_lost(id, &mut record, &planner.restart_plan(), now_ms)
                .await?
        {
            return Err(UploadServiceError::SourceChangedRestarted);
        }
        // A run knows no more of a refusal than its status. When the account may no longer upload,
        // the server says why at the next start.
        if self.in_run()
            && status == 409
            && let Some(index) = planner.take_back(ticket)
        {
            self.session_refused(
                id,
                &mut record,
                &run::status_reason("chunk upload failed", status),
                now_ms,
            )?;
            return Ok(TransferFinished::RetryScheduled { index, after_ms: 0 });
        }
        // In a run, a chunk that met no network, a busy server or a spent token is sent again
        // later.
        if self.in_run()
            && (run::status_passes(status) || status == 401)
            && let Some(index) = planner.take_back(ticket)
        {
            // The entry was last written when this chunk's turn came.
            let slow = status == 0 && now_ms.saturating_sub(transfer.updated_at) >= run::SLOW_CHUNK_MS;
            record.small_chunks |= slow;
            if status == 401 {
                // Asking for a token again also finds out whether the session token was refused.
                record.session_token = false;
            }
            record.planner = Some(planner.to_bytes().map_err(map_background)?);
            self.persist(id, &mut record, now_ms)?;
            if status == 401 {
                self.emit(UploadEvent::TokenExpired { id });
            }
            let seconds = retry_after.and_then(beebeeb_core::retry::parse_retry_after);
            let reason = run::status_reason("chunk upload failed", status);
            // The smallest chunks get no smaller by starting over.
            let shrinks = record.chunk_size.is_some_and(|size| size > steps::SMALL_CHUNK_BYTES);
            let stuck = if slow && shrinks { run::SLOW_CHUNK_WAITS } else { 1 };
            let after_ms = self.wait_to_retry(id, &reason, seconds, stuck, now_ms)?;
            return Ok(TransferFinished::RetryScheduled { index, after_ms });
        }
        let result = planner.transfer_finished(
            ticket,
            status,
            content_type,
            retry_after,
            body,
            u64::try_from(now_ms).unwrap_or(0),
        );
        if result == TransferFinished::Ignored {
            // Whoever holds the upload now keeps it.
            return Ok(result);
        }
        if let Some(handed) = record.handed_out.as_mut() {
            handed.until_ms = now_ms.saturating_add(LEASE_MS);
        }
        if matches!(result, TransferFinished::UploadTokenExpired { .. }) {
            // Asking for a token again also finds out whether the session token was refused.
            record.session_token = false;
            self.emit(UploadEvent::TokenExpired { id });
        }
        if matches!(result, TransferFinished::Committed { .. }) {
            record.waits = 0;
            record.stuck = 0;
            // The entry was last written before this chunk went out; its answer may have waited
            // for the app to wake up.
            record.alive_ms = Some(transfer.updated_at);
            // New ground gives the tries back, at most once per tenth of the file: an upload that
            // comes no further than before runs out of them.
            let size = record.source_identity.size_bytes;
            let sent = u64::from(planner.committed_chunks())
                .saturating_mul(record.chunk_size.unwrap_or(0))
                .min(size);
            if sent >= record.furthest.saturating_add((size / 10).max(1)) {
                record.furthest = sent;
                record.lost_sessions = 0;
                self.store
                    .lock()
                    .map_err(|_| UploadServiceError::State)?
                    .reset_transfer_attempts(id)
                    .map_err(|_| UploadServiceError::State)?;
            }
        }
        if matches!(result, TransferFinished::Failed { .. }) {
            if status == 413 {
                self.emit(UploadEvent::QuotaFull { id });
                self.fail(id, QUOTA_EXCEEDED, now_ms)?;
            } else {
                self.fail(id, &run::status_reason("upload failed", status), now_ms)?;
            }
        } else if matches!(result, TransferFinished::Committed { .. })
            && planner.all_chunks_staged()
            && planner.remaining_chunks() == 0
        {
            record.planner = Some(planner.to_bytes().map_err(map_background)?);
            self.persist(id, &mut record, now_ms)?;
            self.delete_deferred(&mut planner);
            if let Err(error) = self
                .finish_completed_upload(id, &mut record, Some(&planner), now_ms)
                .await
            {
                self.completion_failed(id, &mut record, &error, now_ms).await?;
                return Err(error);
            }
        } else {
            record.planner = Some(planner.to_bytes().map_err(map_background)?);
            self.persist(id, &mut record, now_ms)?;
            self.delete_deferred(&mut planner);
            if self.in_run() {
                self.renew_lease(id, now_ms)?;
            } else {
                self.release(id, now_ms)?;
            }
        }
        Ok(result)
    }

    pub fn pause(&self, id: i64, now_ms: i64) -> Result<bool, UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        let changed = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .pause_transfer(id, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        if changed {
            self.emit(UploadEvent::Changed {
                id,
                state: TransferState::Paused,
            });
        }
        Ok(changed)
    }

    pub fn resume(&self, id: i64, now_ms: i64) -> Result<bool, UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        let changed = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .resume_transfer(id, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        if changed {
            self.emit(UploadEvent::Changed {
                id,
                state: TransferState::Queued,
            });
        }
        Ok(changed)
    }

    /// Cancels an upload because a person chose to: refused on a locked screen. The work
    /// cancels its own with [`Self::cancel_work`].
    pub fn cancel(&self, id: i64, now_ms: i64) -> Result<SignOutPlan, UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        self.cancel_inner(id, now_ms)
    }

    /// Cancels an upload the work queued itself ([`Self::enqueue_work`]) and no longer wants,
    /// such as a synced file that was removed or replaced before it was sent. Work: it runs
    /// on a locked screen and not on a closed vault. Never for a person's cancel in the
    /// window ([`Self::cancel`]); which of the two a host calls is the host's word.
    pub fn cancel_work(&self, id: i64, now_ms: i64) -> Result<SignOutPlan, UploadServiceError> {
        self.client.work_call()?;
        self.cancel_inner(id, now_ms)
    }

    /// A person's cancel, with what it leaves behind: the staged chunks here and the unfinished
    /// upload at the server. The server is told on a best effort, after the entry is cancelled
    /// here (it sweeps what it was not told about).
    pub async fn cancel_and_abandon(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        let record = {
            let _plan = self.plan_lock.lock_async().await;
            let record = decode_record(&self.transfer(id)?.payload)?;
            // A failed upload's staged chunks are gone, so its planner no longer reads.
            if self.cancel_planned_inner(id, now_ms).is_err() {
                self.store
                    .lock()
                    .map_err(|_| UploadServiceError::State)?
                    .cancel_transfer(id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                self.emit(UploadEvent::Changed {
                    id,
                    state: TransferState::Cancelled,
                });
            }
            record
        };
        let _ = std::fs::remove_dir_all(self.upload_directory(id));
        if let Some(session_id) = record.session_id.as_deref().filter(|_| !record.remote_completed) {
            let _ = self
                .abandon_session(&record.file_id, session_id, record.replacement.is_some())
                .await;
        }
        Ok(())
    }

    /// Queues a failed upload again, as the same entry; `false` when it has not failed. One
    /// whose completion was already sent finishes from its record. Any other drops its staged
    /// chunks, and the next run abandons the old session and starts a fresh one.
    pub fn retry(&self, id: i64, now_ms: i64) -> Result<bool, UploadServiceError> {
        self.client.person_call(crate::LockedAction::MutateFiles)?;
        let transfer = self.transfer(id)?;
        if transfer.state != TransferState::Failed {
            return Ok(false);
        }
        let mut record = decode_record(&transfer.payload)?;
        record.backup_outcome_applied = false;
        record.waits = 0;
        record.stuck = 0;
        record.furthest = 0;
        record.refusals = 0;
        record.lost_sessions = 0;
        if !record.remote_completed && record.complete_name_encrypted.is_none() && record.restart_intent.is_none() {
            record.planner = None;
            for path in staged_files(&self.upload_directory(id)) {
                let _ = std::fs::remove_file(path);
            }
        }
        {
            // One hold, so no run claims the entry with its old record, and a move is not undone.
            let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
            record.set_place(stored_place(&store, id)?);
            let payload = encode_record(&record)?;
            if !store
                .retry_transfer(id, now_ms)
                .map_err(|_| UploadServiceError::State)?
            {
                return Ok(false);
            }
            store
                .update_transfer_payload(id, &payload, now_ms)
                .map_err(|_| UploadServiceError::State)?;
        }
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Queued,
        });
        Ok(true)
    }

    pub(crate) fn cancel_inner(&self, id: i64, now_ms: i64) -> Result<SignOutPlan, UploadServiceError> {
        let _plan = self.plan_lock.lock();
        self.cancel_planned_inner(id, now_ms)
    }

    fn cancel_planned_inner(&self, id: i64, now_ms: i64) -> Result<SignOutPlan, UploadServiceError> {
        let transfer = self.transfer(id)?;
        let record = decode_record(&transfer.payload)?;
        let mut plan = SignOutPlan {
            cancel_tickets: Vec::new(),
            delete_files: Vec::new(),
        };
        if let Some(bytes) = record.planner.as_deref() {
            let current = source_identity(&record.source_path).unwrap_or(record.source_identity.clone());
            plan = match BackgroundUploadPlanner::from_bytes(bytes, &self.upload_directory(id), &current)
                .map_err(map_background)?
            {
                BackgroundRestore::Resumed(mut planner) => planner.sign_out(),
                BackgroundRestore::AbandonAndRestart(restart) => restart.cleanup,
            };
        }
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .cancel_transfer(id, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Cancelled,
        });
        Ok(plan)
    }

    /// Cancel every upload not yet done whose source file `owned` claims
    /// (an archive service's own staged files, left by an earlier process),
    /// and delete their staged chunks. How many were cancelled. Uploads of
    /// any other file, wherever it is, are left alone.
    pub fn cancel_sources_matching(
        &self,
        owned: &dyn Fn(&std::path::Path) -> bool,
        now_ms: i64,
    ) -> Result<usize, UploadServiceError> {
        let ids: Vec<i64> = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .filter(|transfer| !matches!(transfer.state, TransferState::Succeeded | TransferState::Cancelled))
            .filter(|transfer| decode_record(&transfer.payload).is_ok_and(|record| owned(&record.source_path)))
            .map(|transfer| transfer.id)
            .collect();
        let mut cancelled = 0;
        for id in ids {
            // One that cannot be cancelled now fails on its own: its source
            // is deleted next.
            if let Ok(plan) = self.cancel_inner(id, now_ms) {
                cancelled += 1;
                for path in plan.delete_files {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        Ok(cancelled)
    }

    pub fn list(&self) -> Result<Vec<UploadSummary>, UploadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        self.list_inner()
    }

    pub(crate) fn list_inner(&self) -> Result<Vec<UploadSummary>, UploadServiceError> {
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .map(|transfer| {
                let record = decode_record(&transfer.payload)?;
                Ok(UploadSummary {
                    id: transfer.id,
                    file_id: record.file_id,
                    name: record.name,
                    state: transfer.state,
                    attempts: transfer.attempts,
                    last_error: transfer.last_error,
                })
            })
            .collect()
    }

    pub fn pending_backup_outcomes(&self) -> Result<Vec<BackupUploadOutcome>, UploadServiceError> {
        let outcomes = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .filter_map(|transfer| {
                let record = decode_record(&transfer.payload).ok()?;
                let local_identifier = record.backup_local_identifier?;
                if record.backup_outcome_applied {
                    return None;
                }
                let kind = match transfer.state {
                    // The file is there, also when a step after the upload failed.
                    TransferState::Succeeded | TransferState::Failed | TransferState::Cancelled
                        if record.remote_completed =>
                    {
                        BackupUploadOutcomeKind::Completed
                    }
                    TransferState::Failed => BackupUploadOutcomeKind::Failed,
                    TransferState::Cancelled => BackupUploadOutcomeKind::Cancelled,
                    _ => return None,
                };
                Some(BackupUploadOutcome {
                    upload_id: transfer.id,
                    local_identifier,
                    file_id: record.file_id,
                    kind,
                })
            })
            .collect();
        Ok(outcomes)
    }

    /// Cancel every backup upload that is not done, delete its staged
    /// chunks, and mark its outcome applied, so a stop is never counted as a
    /// failed upload (a stopped backup never fills the account up again, core
    /// Never break). The cancelled uploads' local identifiers. Every upload
    /// is tried; one that fails does not stop the others, and the first error
    /// is returned once all were tried.
    pub fn cancel_backup_uploads(&self, now_ms: i64) -> Result<Vec<String>, UploadServiceError> {
        let active: Vec<(i64, String)> = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .filter(|transfer| {
                matches!(
                    transfer.state,
                    TransferState::Queued | TransferState::Running | TransferState::Paused
                )
            })
            .filter_map(|transfer| {
                let record = decode_record(&transfer.payload).ok()?;
                Some((transfer.id, record.backup_local_identifier?))
            })
            .collect();
        let mut cancelled = Vec::with_capacity(active.len());
        let mut first_error = None;
        for (id, local_identifier) in active {
            match self.cancel_backup_upload(id, now_ms) {
                Ok(()) => cancelled.push(local_identifier),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(cancelled), Err)
    }

    fn cancel_backup_upload(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        match self.cancel_inner(id, now_ms) {
            Ok(plan) => remove_planned_files(&plan),
            // Its planner could not be read: it is cancelled all the same,
            // so it never completes; its staged chunks stay until sign-out.
            Err(_) => {
                self.store
                    .lock()
                    .map_err(|_| UploadServiceError::State)?
                    .cancel_transfer(id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
                self.emit(UploadEvent::Changed {
                    id,
                    state: TransferState::Cancelled,
                });
            }
        }
        self.mark_backup_outcome_applied(id, now_ms)
    }

    pub fn active_backup_count(&self) -> Result<usize, UploadServiceError> {
        let count = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .filter(|transfer| {
                matches!(
                    transfer.state,
                    TransferState::Queued | TransferState::Running | TransferState::Paused
                ) && decode_record(&transfer.payload)
                    .ok()
                    .is_some_and(|record| record.backup_local_identifier.is_some())
            })
            .count();
        Ok(count)
    }

    pub fn mark_backup_outcome_applied(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        let transfer = self.transfer(id)?;
        let mut record = decode_record(&transfer.payload)?;
        if record.backup_local_identifier.is_none() {
            return Err(UploadServiceError::State);
        }
        record.backup_outcome_applied = true;
        let payload = encode_record(&record)?;
        if !self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .update_final_transfer_payload(id, &payload, now_ms)
            .map_err(|_| UploadServiceError::State)?
        {
            return Err(UploadServiceError::NotActive);
        }
        Ok(())
    }

    /// Stop and discard every account-bound upload before store deletion.
    pub fn sign_out(&self, now_ms: i64) -> Result<SignOutPlan, UploadServiceError> {
        self.client.person_call(crate::LockedAction::SignOut)?;
        let ids: Vec<i64> = self.list_inner()?.into_iter().map(|item| item.id).collect();
        let mut combined = SignOutPlan {
            cancel_tickets: Vec::new(),
            delete_files: Vec::new(),
        };
        for id in ids {
            if let Ok(plan) = self.cancel_inner(id, now_ms) {
                combined.cancel_tickets.extend(plan.cancel_tickets);
                combined.delete_files.extend(plan.delete_files);
            }
        }
        Ok(combined)
    }

    /// Delete staged ciphertext after the platform has consumed the returned
    /// cancellation tickets. Repeating this is harmless.
    pub fn finalize_sign_out(&self, plan: &SignOutPlan) {
        remove_planned_files(plan);
    }
}
