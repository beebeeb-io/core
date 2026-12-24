//! One run at a time over the oldest upload, for a host that sends the chunks itself and reports
//! each before it ends the run.
//!
//! The upload stays leased for the whole run, so nothing else hands out its chunks; what an
//! earlier run handed out and never reported is therefore free to be sent again. Trouble that
//! passes (no network, a busy server) puts the upload off for a while and does not count as a try;
//! an upload that gets nowhere while the server can be reached starts over once, as one try.

use std::sync::atomic::Ordering;

use beebeeb_api::ApiError;

use super::*;
use crate::TransportError;

/// Renewed after every chunk, and longer than one may take (a host stops it after 10 minutes);
/// what a run that died with its process leaves behind waits this long.
pub(super) const RUN_LEASE_MS: i64 = 11 * 60 * 1000;
pub(crate) const FIRST_WAIT_MS: u64 = 2_000;
pub(crate) const LONGEST_WAIT_MS: u64 = 60_000;
/// From this many waits in a row the server is asked for the session before a chunk goes out.
pub(super) const WAITS_BEFORE_ASKING: u32 = 3;
/// So many waits that say something about the upload, and it starts over.
pub(crate) const MOST_STUCK: u32 = 20;
/// A chunk cut off after this long may have sent all of its bytes for nothing, and weighs as
/// many waits when a fresh session can make it smaller.
pub(super) const SLOW_CHUNK_MS: i64 = 60_000;
pub(super) const SLOW_CHUNK_WAITS: u32 = 5;
/// So many sessions the server refused, and the upload fails.
pub(super) const MOST_REFUSALS: u32 = 2;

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
        Ok((!self.running.swap(true, Ordering::AcqRel)).then(|| UploadRun { service: self }))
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
    /// time that grows while no chunk gets through. `stuck` is what this wait says about the
    /// upload itself. How long, in milliseconds.
    pub(super) fn wait_to_retry(
        &self,
        id: i64,
        reason: &str,
        seconds: Option<u64>,
        stuck: u32,
        now_ms: i64,
    ) -> Result<u64, UploadServiceError> {
        let mut record = decode_record(&self.transfer(id)?.payload)?;
        let after_ms = wait_ms(record.waits, seconds, FIRST_WAIT_MS, LONGEST_WAIT_MS);
        record.waits = record.waits.saturating_add(1);
        record.stuck = record.stuck.saturating_add(stuck);
        self.persist(id, &mut record, now_ms)?;
        let postponed = self
            .store
            .lock()
            .map_err(|_| UploadServiceError::State)?
            .postpone_transfer_because(id, later(now_ms, after_ms), reason, now_ms)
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
    /// instead of counted. The server's own trouble counts once it lasts; no answer never does.
    pub(super) fn attempt_failed(
        &self,
        id: i64,
        what: &str,
        error: &ClientError,
        now_ms: i64,
    ) -> Result<(), UploadServiceError> {
        if client_upgrade_required(error) {
            return self.mark_upgrade_required(id, now_ms);
        }
        let taken = already_in_progress(error);
        let reason = if taken {
            format!("{what}: upload_in_progress")
        } else {
            refusal_reason(what, error)
        };
        if self.in_run()
            && let Some(seconds) = passing(error).or(taken.then_some(None))
        {
            let answered = !matches!(error, ClientError::Transport(_));
            let mut record = decode_record(&self.transfer(id)?.payload)?;
            if !answered || record.stuck < MOST_STUCK {
                return self
                    .wait_to_retry(id, &reason, seconds, u32::from(answered), now_ms)
                    .map(|_| ());
            }
            record.waits = 0;
            record.stuck = 0;
            self.persist(id, &mut record, now_ms)?;
        }
        self.record_attempt_failure(id, &reason, now_ms)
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

/// What failed and why, for `last_error`: the server's code, or the HTTP status of an answer without
/// one. Never the server's words, which may hold anything.
pub(super) fn refusal_reason(what: &str, error: &ClientError) -> String {
    match error {
        ClientError::Transport(TransportError::Network) => status_reason(what, 0),
        ClientError::Api(ApiError::Server(server)) => match server.code.as_deref() {
            Some(code)
                if (1..=64).contains(&code.len())
                    && code
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._".contains(&byte)) =>
            {
                format!("{what}: {code}")
            }
            _ => status_reason(what, server.status),
        },
        _ => what.to_owned(),
    }
}

/// [`refusal_reason`] of a bare HTTP status (0: no answer).
pub(super) fn status_reason(what: &str, status: u16) -> String {
    match status {
        0 => format!("{what}: no_answer"),
        status => format!("{what}: http_{status}"),
    }
}

/// Whether the server refused to start because it holds an unfinished upload of the same file. The
/// refusal has no code of its own; the words are the server's, for this only.
pub(super) fn already_in_progress(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Api(ApiError::Server(server))
            if server.status == 409 && server.message.contains("already in progress")
    )
}

/// Trouble that passes on its own and says nothing about the request, with the seconds the
/// server asked to wait. A full account (507) is no such trouble.
pub(crate) fn passing(error: &ClientError) -> Option<Option<u64>> {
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
pub(crate) fn wait_ms(waits: u32, seconds: Option<u64>, first: u64, longest: u64) -> u64 {
    match seconds {
        Some(seconds) => seconds.saturating_mul(1000).max(first),
        None => first.saturating_mul(1 << waits.min(20)).min(longest),
    }
}

pub(crate) fn later(now_ms: i64, after_ms: u64) -> i64 {
    now_ms.saturating_add(i64::try_from(after_ms).unwrap_or(i64::MAX))
}
