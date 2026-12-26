//! The name a restored version is sealed with: the rule, over sealed strings only.
//!
//! Restoring an old version makes its content current again. Its chunks keep the
//! frame-0 version id they were written with, but the counter must go up, or the
//! restore would look like a rollback. This module holds that rule for the
//! clients that have no store: it takes the resolved [`WriteTarget`] and the sealed
//! names (the restored version's and every listed version's), and does no I/O.
//! A caller with a store of remembered counters keeps its own floor on top.

use crate::chunk_stream::VersionCommitment;
use crate::encrypt::{decrypt_name_metadata_with_key, seal_name_with_day};
use crate::error::CoreError;
use crate::owned_keys::WriteTarget;

/// Seal `filename` / `mime_type` as the current name after restoring the version
/// whose sealed name is `restored_encrypted`.
///
/// - the restored version's protected id and chunk-format pin are kept;
/// - the counter is one above the highest in the target's current commitment and
///   in `listed_encrypted` (every version the server lists, sealed under the same
///   key); a listed name that does not open is an error, never skipped;
/// - the day the photo was taken is the current name's; when that has none, the
///   restored version's;
/// - `Ok(None)` when nothing is protected: the restored version, the current name
///   and every listed version predate version commitments, so the restore stays
///   a plain one;
/// - an error when the restored version is unprotected but the current name or
///   any listed version is protected: that restore would drop a commitment.
pub fn seal_restored_name(
    target: &WriteTarget,
    filename: &str,
    mime_type: Option<&str>,
    restored_encrypted: &str,
    listed_encrypted: &[String],
) -> Result<Option<String>, CoreError> {
    let restored = decrypt_name_metadata_with_key(target.key(), restored_encrypted)?;
    let mut highest = target.version().map(|v| v.counter);
    for encrypted in listed_encrypted {
        if let Some(v) = decrypt_name_metadata_with_key(target.key(), encrypted)?.version {
            highest = Some(highest.map_or(v.counter, |h| h.max(v.counter)));
        }
    }
    match restored.version {
        Some(version) => {
            let counter = highest
                .unwrap_or(version.counter)
                .checked_add(1)
                .ok_or_else(|| CoreError::InvalidInput("version counter overflow".into()))?;
            let commitment = VersionCommitment::new(version.version_id, counter)?;
            seal_name_with_day(
                target.key(),
                filename,
                mime_type,
                restored.chunk_format,
                Some(commitment),
                target.taken_ms().or(restored.taken_ms),
            )
            .map(Some)
        }
        None if highest.is_none() => Ok(None),
        None => Err(CoreError::InvalidInput(
            "the restored version carries no version commitment but the file has one".into(),
        )),
    }
}

#[cfg(test)]
#[path = "restore_seal_tests.rs"]
mod tests;
