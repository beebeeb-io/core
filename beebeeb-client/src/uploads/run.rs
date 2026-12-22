//! One run at a time over the oldest upload, for a host that sends the chunks itself and reports
//! each before it ends the run.
//!
//! The upload stays leased for the whole run, so nothing else hands out its chunks; what an
//! earlier run handed out and never reported is therefore free to be sent again. Trouble that
//! passes (no network, a busy server) puts the upload off for a while and never counts as a try.

use std::sync::atomic::Ordering;

use beebeeb_api::ApiError;

use super::*;
use crate::TransportError;

/// Renewed after every chunk; what a run that died with its process leaves behind waits this long.
pub(super) const RUN_LEASE_MS: i64 = 2 * 60 * 1000;
const FIRST_WAIT_MS: u64 = 2_000;
const LONGEST_WAIT_MS: u64 = 60_000;

/// The one run of an upload service. Ends when dropped.
pub struct UploadRun<'a> {
    service: &'a UploadService,
}

impl Drop for UploadRun<'_> {
    fn drop(&mut self) {
        self.service.running.store(false, Ordering::Release);
    }
}

impl UploadService {
    /// Starts a run, or `None` while another one goes on.
    pub fn begin_run(&self) -> Result<Option<UploadRun<'_>>, UploadServiceError> {
        self.client.work_call()?;
        Ok((!self.running.swap(true, Ordering::AcqRel)).then_some(UploadRun { service: self }))
    }

    pub(super) fn in_run(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub(super) fn renew_lease(&self, id: i64, now_ms: i64) -> Result<(), UploadServiceError> {
        let lease_until = now_ms.checked_add(RUN_LEASE_MS).ok_or(UploadServiceError::State)?;
        self.store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .renew_transfer_lease(id, lease_until, now_ms)
            .map_err(|_| UploadServiceError::State)?;
        Ok(())
    }

    /// Puts the upload off without counting a try: for as long as the server asked, else for a
    /// time that grows while no chunk gets through. How long, in milliseconds.
    pub(super) fn wait_to_retry(&self, id: i64, seconds: Option<u64>, now_ms: i64) -> Result<u64, UploadServiceError> {
        let mut record = decode_record(&self.transfer(id)?.payload)?;
        let after_ms = wait_ms(record.waits, seconds, FIRST_WAIT_MS, LONGEST_WAIT_MS);
        record.waits = record.waits.saturating_add(1);
        self.persist(id, &mut record, now_ms)?;
        let postponed = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .postpone_transfer(id, later(now_ms, after_ms), now_ms)
            .map_err(|_| UploadServiceError::State)?;
        if postponed {
            self.emit(UploadEvent::Changed {
                id,
                state: TransferState::Queued,
            });
        }
        Ok(after_ms)
    }

    /// A try that ended in `error`: in a run, one that says nothing about the upload is put off
    /// instead of counted.
    pub(super) fn attempt_failed(
        &self,
        id: i64,
        message: &str,
        error: &ClientError,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        match passing(error) {
            Some(seconds) if self.in_run() => self.wait_to_retry(id, seconds, now_ms).map(|_| ()),
            _ => self.record_attempt_failure(id, message, now_ms),
        }
    }
}

impl UploadRun<'_> {
    /// The oldest upload whose turn it is, with the chunks to send now, those an earlier run
    /// never reported among them.
    pub async fn next(
        &self,
        limit: usize,
        network: NetworkKind,
        now_ms: i64,
    ) -> Result<Option<(i64, Vec<TransferRequest>)>, UploadServiceError> {
        self.service.next_transfers(limit, network, now_ms).await
    }

    /// Reports one sent chunk by its HTTP status (0: no answer). Whether the server has it.
    pub async fn finished(&self, id: i64, ticket: &str, status: u16, now_ms: i64) -> Result<bool, UploadServiceError> {
        let result = self
            .service
            .transfer_finished(id, ticket, status, None, None, &[], now_ms)
            .await;
        match result {
            Ok(result) => Ok(matches!(result, TransferFinished::Committed { .. })),
            Err(_) if self.state(id) == Some(TransferState::Cancelled) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Whether the run may send the upload's next chunk: not once it was paused, cancelled, put
    /// off or done. A chunk left unsent is handed out again by a later run.
    pub fn goes_on(&self, id: i64) -> bool {
        self.state(id) == Some(TransferState::Running)
    }

    fn state(&self, id: i64) -> Option<TransferState> {
        self.service.transfer(id).ok().map(|transfer| transfer.state)
    }

    /// Ends the run: the upload `id` goes back in the queue when it is not done, and the keys of
    /// what was added to a shared folder go out.
    pub async fn end(self, id: Option<i64>, now_ms: i64) -> Result<(), UploadServiceError> {
        if let Some(id) = id {
            self.service.release(id, now_ms)?;
        }
        self.service.publish_pending(now_ms).await
    }
}

/// Trouble that passes on its own and says nothing about the request, with the seconds the
/// server asked to wait. A full account (507) is no such trouble.
pub(super) fn passing(error: &ClientError) -> Option<Option<u64>> {
    match error {
        ClientError::Transport(TransportError::Network) => Some(None),
        ClientError::Api(ApiError::Server(server)) if status_passes(server.status) => Some(server.retry_after()),
        _ => None,
    }
}

pub(super) fn status_passes(status: u16) -> bool {
    matches!(status, 0 | 408 | 429 | 500..=506 | 508..=599)
}

/// The time to wait after `waits` earlier ones without success.
pub(super) fn wait_ms(waits: u32, seconds: Option<u64>, first: u64, longest: u64) -> u64 {
    match seconds {
        Some(seconds) => seconds.saturating_mul(1000).max(first),
        None => first.saturating_mul(1 << waits.min(20)).min(longest),
    }
}

pub(super) fn later(now_ms: i64, after_ms: u64) -> i64 {
    now_ms.saturating_add(i64::try_from(after_ms).unwrap_or(i64::MAX))
}
