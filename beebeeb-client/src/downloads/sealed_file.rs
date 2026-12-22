//! A sealed file the host keeps on this device: a copy for when there is no network, or an earlier
//! version it fetched. It opens with the key its row has, never with another one.

use std::{io::Read, path::Path};

use super::*;

/// The bytes sealing adds to one chunk.
const FRAME_OVERHEAD: u64 = 28;

impl DownloadService {
    /// Opens the sealed file at `sealed` and publishes it as `output`, or only checks that all of
    /// it opens when there is no `output`. Nothing is published before the last chunk
    /// authenticated.
    ///
    /// `name_encrypted` is the sealed name of the version that was kept (for an earlier version
    /// its own, not the file's now): it says which version the content must be. Without one only a
    /// file of the first format under the account's own key opens. `chunk_size_bytes` is the size
    /// the file was sealed with; for a file of one chunk any size of at least the file's will do.
    ///
    /// The server is asked only when what this device has does not open the file, so a kept copy
    /// opens without a network. An earlier version is no rollback here: the host asked for it.
    pub async fn open_sealed(
        &self,
        file_id: &str,
        name_encrypted: Option<&str>,
        chunk_size_bytes: u64,
        sealed: &Path,
        output: Option<(&TrustedDirectory, &str)>,
    ) -> Result<(), DownloadServiceError> {
        self.client.person_call(crate::LockedAction::ViewFiles)?;
        let session_key = self.client.held_key()?;
        let Some(name_encrypted) = name_encrypted else {
            if self.client.row_is_special(file_id) || self.row_material(file_id)?.is_some() {
                return Err(DownloadServiceError::KeyUnavailable);
            }
            let keys = FileKeys {
                metadata: NameMetadata {
                    name: String::new(),
                    mime_type: None,
                    chunk_format: ExpectedChunkFormat::Unrecorded,
                    version: None,
                },
                content_key: derive_file_key(session_key.master_key(), file_id.as_bytes()),
            };
            return self.open_frames(file_id, keys, chunk_size_bytes, sealed, output, &session_key);
        };
        let file = DownloadFile {
            file_id: file_id.to_owned(),
            name_encrypted: name_encrypted.to_owned(),
            size_bytes: 0,
            chunk_size_bytes,
            chunk_count: 0,
            object_version_id: String::new(),
        };
        let known = self.client.row_is_known(file_id) || self.row_material(file_id)?.is_some();
        if !known {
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
