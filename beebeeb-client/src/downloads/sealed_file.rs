//! A sealed file the host keeps on this device: a copy for when there is no network, or an earlier
//! version it fetched. It opens with the key its row has, never with another one.

use std::{io::Read, path::Path};

use super::*;

/// The bytes sealing adds to one chunk.
const FRAME_OVERHEAD: u64 = 28;

/// A sealed file the host keeps, as [`DownloadService::open_sealed`] opens it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SealedFile<'a> {
    pub file_id: &'a str,
    /// The sealed name of the version that was kept (for an earlier version its own, not the file's
    /// now): it says which version the content must be. Without one only a file of the first format
    /// under the account's own key opens.
    pub name_encrypted: Option<&'a str>,
    /// The chunk size the file was sealed with; for a file of one chunk any size of at least the
    /// file's will do.
    pub chunk_size_bytes: u64,
    /// The size of the opened file, where the host knows it: a copy that was cut off is refused. A
    /// file of the first format does not say itself where it ends.
    pub expected_size: Option<u64>,
    /// [`DownloadFile::shared_with_me`].
    pub shared_with_me: bool,
}

impl SealedFile<'_> {
    fn is_whole(&self, sealed: &Path) -> Result<bool, DownloadServiceError> {
        let Some(size) = self.expected_size else {
            return Ok(true);
        };
        if self.chunk_size_bytes == 0 {
            return Err(DownloadServiceError::InvalidDescription);
        }
        let chunks = size.div_ceil(self.chunk_size_bytes).max(1);
        let expected = chunks
            .checked_mul(FRAME_OVERHEAD)
            .and_then(|overhead| overhead.checked_add(size))
            .ok_or(DownloadServiceError::InvalidDescription)?;
        let found = std::fs::metadata(sealed)
            .map_err(|_| DownloadServiceError::State)?
            .len();
        Ok(found == expected)
    }
}

impl DownloadService {
    /// Opens the sealed file `file` at `sealed` and publishes it as `output`, or only checks that all of
    /// it opens when there is no `output`. Nothing is published before the last chunk
    /// authenticated.
    ///
    /// The server is asked only when what this device has does not open the file, so a kept copy
    /// opens without a network. An earlier version is no rollback here: the host asked for it.
    pub async fn open_sealed(
        &self,
        file: &SealedFile<'_>,
        sealed: &Path,
        output: Option<(&TrustedDirectory, &str)>,
    ) -> Result<(), DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        let session_key = self.client.held_key()?;
        if !file.is_whole(sealed)? {
            return Err(DownloadServiceError::Truncated);
        }
        let SealedFile {
            file_id,
            name_encrypted,
            chunk_size_bytes,
            shared_with_me,
            ..
        } = *file;
        let file = DownloadFile {
            file_id: file_id.to_owned(),
            name_encrypted: name_encrypted.unwrap_or_default().to_owned(),
            size_bytes: 0,
            chunk_size_bytes,
            chunk_count: 0,
            object_version_id: String::new(),
            shared_with_me,
        };
        let held = self.row_material(&file)?.is_some();
        if name_encrypted.is_none() {
            if shared_with_me || held || self.client.row_is_special(file_id) {
                return Err(DownloadServiceError::KeyUnavailable);
            }
            let keys = FileKeys {
                metadata: NameMetadata {
                    name: String::new(),
                    mime_type: None,
                    chunk_format: ExpectedChunkFormat::Unrecorded,
                    version: None,
                    taken_ms: None,
                },
                content_key: derive_file_key(session_key.master_key(), file_id.as_bytes()),
            };
            return self.open_frames(file_id, keys, chunk_size_bytes, sealed, output, &session_key);
        }
        if !shared_with_me && !held && !self.client.row_is_known(file_id) {
            // Most files are under the account key, and one that is not does not open with it.
            if let Ok(keys) = self.file_keys(&file, &session_key) {
                match self.open_frames(file_id, keys, chunk_size_bytes, sealed, output, &session_key) {
                    Err(DownloadServiceError::Truncated) => {}
                    outcome => return outcome,
                }
            }
            self.client.get_file_inner(file_id).await?;
        }
        self.make_row_ready(&file, &session_key).await?;
        let keys = self.file_keys(&file, &session_key)?;
        self.open_frames(file_id, keys, chunk_size_bytes, sealed, output, &session_key)
    }

    fn open_frames(
        &self,
        file_id: &str,
        keys: FileKeys,
        chunk_size_bytes: u64,
        sealed: &Path,
        output: Option<(&TrustedDirectory, &str)>,
        session_key: &SessionKey,
    ) -> Result<(), DownloadServiceError> {
        let FileKeys { metadata, content_key } = keys;
        if metadata.chunk_format == ExpectedChunkFormat::V2 && metadata.version.is_none() {
            return Err(DownloadServiceError::MissingVersionCommitment);
        }
        let mut input = std::fs::File::open(sealed).map_err(|_| DownloadServiceError::State)?;
        let mut left = input.metadata().map_err(|_| DownloadServiceError::State)?.len();
        let frame_size = chunk_size_bytes
            .checked_add(FRAME_OVERHEAD)
            .filter(|_| chunk_size_bytes > 0)
            .ok_or(DownloadServiceError::InvalidDescription)?
            .min(left);
        if frame_size > self.budget.download_frame_bytes {
            return Err(DownloadServiceError::HandOff {
                frame_size,
                context_limit: self.budget.download_frame_bytes,
            });
        }
        let mut pending = output
            .map(|(directory, name)| directory.begin_publish(name, Rules::Host))
            .transpose()
            .map_err(|_| DownloadServiceError::Publish)?;
        let mut decryptor =
            ChunkDecryptor::for_version_with_file_key(content_key, file_id, metadata.chunk_format, metadata.version);
        let mut frame = Vec::new();
        while left > 0 {
            let size = frame_size.min(left);
            frame.resize(
                usize::try_from(size).map_err(|_| DownloadServiceError::InvalidDescription)?,
                0,
            );
            input
                .read_exact(&mut frame)
                .map_err(|_| DownloadServiceError::Truncated)?;
            let plain = decryptor
                .push_frame(&frame)
                .map_err(|_| DownloadServiceError::Truncated)?;
            if let Some((_, output)) = &mut pending {
                output
                    .write_all(&plain.data)
                    .map_err(|_| DownloadServiceError::Publish)?;
            }
            left -= size;
        }
        if decryptor.chunks_decrypted() == 0 {
            return Err(DownloadServiceError::Truncated);
        }
        decryptor.finish().map_err(|_| DownloadServiceError::Truncated)?;
        if !session_key.is_current(&self.client) {
            return Err(ClientError::StaleAccount.into());
        }
        if let Some((pending, output)) = pending {
            output.sync_all().map_err(|_| DownloadServiceError::Publish)?;
            drop(output);
            pending.commit().map_err(|_| DownloadServiceError::Publish)?;
        }
        Ok(())
    }
}
