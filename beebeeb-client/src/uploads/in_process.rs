//! Uploads whose pieces this process sends itself, and not the queue of the operating system.
//!
//! That queue answers for a piece after a restart too. A sender in the process does not: when the process ends or the call
//! is dropped, nobody ever answers. So an upload is marked before its first piece goes out, and what waits for an answer is
//! handed out again after a start, or when nothing was heard for as long as a lease lasts.

use super::*;
use crate::transfers::SentHere;

/// Marks the uploads of one queue. A part of its own, so that the client can hold it without holding the queue.
pub(super) struct Marks {
    store: Arc<Mutex<Store>>,
    staging_root: PathBuf,
}

impl Marks {
    pub(super) fn new(store: Arc<Mutex<Store>>, staging_root: PathBuf) -> Self {
        Self { store, staging_root }
    }

    /// `None` when the piece is of another queue, or when it could not be marked: it goes out all the same.
    fn mark(&self, request: &TransferRequest) -> Option<()> {
        // By its place on the disk: the numbers of uploads are the same in every store.
        let directory = request.body_path.parent()?;
        if directory.parent()? != self.staging_root.as_path() {
            return None;
        }
        let id: i64 = directory.file_name()?.to_str()?.strip_prefix("upload-")?.parse().ok()?;
        // Read and written under one lock. No answer is being taken in yet, so nothing writes over it.
        let mut store = self.store.lock().ok()?;
        let transfer = store.transfer(id).ok()??;
        if transfer.kind != UPLOAD_KIND {
            return None;
        }
        let mut record = decode_record(&transfer.payload).ok()?;
        if !record.in_process {
            record.in_process = true;
            let payload = encode_record(&record).ok()?;
            store.update_transfer_payload(id, &payload, transfer.updated_at).ok()?;
        }
        Some(())
    }
}

impl SentHere for Marks {
    fn sent_here(&self, request: &TransferRequest) {
        let _ = self.mark(request);
    }
}

impl UploadService {
    /// Once after a start: an upload that this process sent was still `running` when the earlier run ended. It does not
    /// wait for the end of that lease.
    pub(super) fn take_over(&self, now_ms: i64) -> Result<(), UploadServiceError> {
        // Held to the end: a second call at the same time must not release what the first one has claimed since.
        let mut taken_over = self.taken_over.lock().map_err(|_| UploadServiceError::State)?;
        if *taken_over {
            return Ok(());
        }
        let mut store = self.store.lock().map_err(|_| UploadServiceError::State)?;
        let transfers = store
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?;
        for transfer in transfers {
            if transfer.state != TransferState::Running {
                continue;
            }
            // One that cannot be read says so when it is claimed.
            let Ok(record) = decode_record(&transfer.payload) else {
                continue;
            };
            if record.in_process && !self.handed_out_here(&record) {
                store
                    .release_transfer(transfer.id, now_ms)
                    .map_err(|_| UploadServiceError::State)?;
            }
        }
        *taken_over = true;
        Ok(())
    }

    fn handed_out_here(&self, record: &UploadRecord) -> bool {
        record.handed_out.as_ref().is_some_and(|handed| handed.run == self.run)
    }

    /// Puts the pieces back that nobody will answer for.
    pub(super) fn take_back(&self, record: &UploadRecord, planner: &mut BackgroundUploadPlanner, now_ms: i64) {
        if !record.in_process {
            return;
        }
        // A clock that was set back makes the time that is left longer than a lease can be.
        let lease_runs = record
            .handed_out
            .as_ref()
            .is_some_and(|handed| now_ms < handed.until_ms && handed.until_ms.saturating_sub(now_ms) <= LEASE_MS);
        if self.handed_out_here(record) && lease_runs {
            return;
        }
        // On a slow line one piece may take longer than a lease.
        planner.sender_gone(|path, ticket| self.client.sending.is_going_out(path, ticket));
    }

    pub(super) fn note_handed_out(&self, record: &mut UploadRecord, now_ms: i64) {
        record.handed_out = Some(HandedOut {
            run: self.run.clone(),
            until_ms: now_ms.saturating_add(LEASE_MS),
        });
    }

    /// Ends the unfinished upload of a file, here and at the server: the queue drops it with its sealed pieces, and the
    /// server frees what it has. A new file is gone then, a file that was being replaced keeps the version it had, and one
    /// that was complete already stays as it is. For the work, on a locked screen too.
    ///
    /// Only the id of the file is needed: it also ends an upload that no queue on this device knows any more. An error means
    /// that the server may still have it; here it is over, and the call can be made again. Late answers to its pieces are
    /// ignored.
    pub async fn abandon(&self, file_id: &str) -> Result<(), UploadServiceError> {
        self.client.work_call()?;
        if file_id.is_empty() {
            return Err(UploadServiceError::State);
        }
        let generation = self.client.generation();
        let now_ms = transfer_now_ms()?;
        // Here first: a queue that still had it would begin it again once the server has let go.
        for transfer in self.unfinished_uploads_of(file_id)? {
            let cancelled = self
                .store
                .lock()
                .map_err(|_| UploadServiceError::State)?
                .cancel_transfer(transfer, now_ms)
                .map_err(|_| UploadServiceError::State)?;
            self.remove_staging(transfer);
            if cancelled {
                self.emit(UploadEvent::Changed {
                    id: transfer,
                    state: TransferState::Cancelled,
                });
            }
        }
        self.abandon_at_server(file_id, generation).await?;
        Ok(())
    }

    /// Failed ones too: their pieces may still lie on the disk.
    fn unfinished_uploads_of(&self, file_id: &str) -> Result<Vec<i64>, UploadServiceError> {
        Ok(self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .transfers(Some(UPLOAD_KIND))
            .map_err(|_| UploadServiceError::State)?
            .into_iter()
            .filter(|transfer| !matches!(transfer.state, TransferState::Succeeded | TransferState::Cancelled))
            .filter(|transfer| {
                decode_record(&transfer.payload).is_ok_and(|record| record.file_id.eq_ignore_ascii_case(file_id))
            })
            .map(|transfer| transfer.id)
            .collect())
    }

    /// Frees what the server has of an unfinished upload. "Not found" is fine: then it has nothing.
    pub(super) async fn abandon_at_server(&self, file_id: &str, generation: u64) -> Result<(), ClientError> {
        match self
            .client
            .execute_for_generation(&beebeeb_api::routes::uploads::abandon(file_id), &(), generation)
            .await
        {
            Err(error) if !client_not_found(&error) => Err(error),
            _ => Ok(()),
        }
    }

    pub(super) fn remove_staging(&self, id: i64) {
        let directory = self.upload_directory(id);
        for path in staged_files(&directory) {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(directory);
    }

    /// The server no longer has the session: it ran out, or was too old. The upload begins again under the same file id.
    /// `false` when that happened too often; then nothing changed.
    pub(super) async fn session_lost(
        &self,
        id: i64,
        record: &mut UploadRecord,
        plan: &BackgroundRestartPlan,
        now_ms: i64,
    ) -> Result<bool, UploadServiceError> {
        if record.lost_sessions >= MAX_LOST_SESSIONS {
            return Ok(false);
        }
        record.lost_sessions += 1;
        // A source that is away now is looked for again when the new session begins.
        let source = source_identity(&record.source_path).unwrap_or_else(|_| record.source_identity.clone());
        self.begin_restart(id, record, plan, source, now_ms).await?;
        self.release(id, now_ms)?;
        self.emit(UploadEvent::Changed {
            id,
            state: TransferState::Queued,
        });
        Ok(true)
    }
}
