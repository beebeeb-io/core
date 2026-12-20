//! Request-row content reader (task 2275 §15; 2326 delta2 P2-2).
//!
//! A request row's content key `C` is decrypt-only: the anonymous uploader
//! holds it, so the owner must never seal anything under it. This reader owns a
//! copy of `C` bound to the row's file id and recorded chunk-format pin. It has
//! no key getter, and the key is `ZeroizeOnDrop` with the reader (via
//! [`FileKey`]).
//!
//! - [`RequestContentReader::decryptor`] hands out a FRESH sequential
//!   [`ChunkDecryptor`] per call, so retrying after a mid-stream error does not
//!   resume a poisoned cursor.
//! - [`RequestContentReader::open_frame`] is the random-access (seek / range)
//!   path: one frame by index, without the frames before it.

use crate::CoreError;
use crate::chunk_stream::{ChunkDecryptor, ChunkFormat, ExpectedChunkFormat, open_chunk};
use crate::kdf::FileKey;

/// A request row's decrypt-only content reader. One key, one row.
///
/// The key is a private field with no accessor: reading it from outside this
/// module does not compile.
///
/// ```compile_fail
/// # use beebeeb_core::chunk_stream::ExpectedChunkFormat;
/// # use beebeeb_core::kdf::FileKey;
/// # use beebeeb_core::request_content::RequestContentReader;
/// let reader = RequestContentReader::new(FileKey::from_bytes([7; 32]), "id", ExpectedChunkFormat::V2);
/// let _key_bytes = reader.file_key; // private: the reader has no key getter
/// ```
pub struct RequestContentReader {
    file_key: FileKey,
    file_id: String,
    pin: ExpectedChunkFormat,
    version: Option<crate::chunk_stream::VersionCommitment>,
}

impl RequestContentReader {
    /// Bind the row's content key `C` to the row's `file_id` (the id every v2
    /// frame is bound to) and the `chunk_format` pin its name authenticated.
    pub fn new(file_key: FileKey, file_id: impl Into<String>, pin: ExpectedChunkFormat) -> Self {
        Self {
            file_key,
            file_id: file_id.into(),
            pin,
            version: None,
        }
    }

    /// Bind the reader to the authenticated metadata record for a current or
    /// historical request-row version.
    pub fn for_metadata(
        file_key: FileKey,
        file_id: impl Into<String>,
        metadata: &crate::encrypt::NameMetadata,
    ) -> Self {
        Self {
            file_key,
            file_id: file_id.into(),
            pin: metadata.chunk_format,
            version: metadata.version,
        }
    }

    /// The id every frame must be bound to; never a server-supplied value.
    pub fn file_id(&self) -> &str {
        &self.file_id
    }

    /// The recorded chunk-format pin the row's name authenticated
    /// (`0` = unrecorded, `2` = v2).
    pub fn pin(&self) -> ExpectedChunkFormat {
        self.pin
    }

    /// A FRESH sequential decryptor over this row's content, at chunk 0. Every
    /// call returns a new cursor, so a caller may retry after a mid-stream
    /// error without rebuilding the reader.
    ///
    /// Retry contract: discard EVERYTHING the failed attempt produced; never
    /// splice attempt 1's prefix with attempt 2's suffix (after a replace that
    /// splices two uploads of one id). The failed cursor is not poisoned
    /// (`open_next` does not advance `next_index` on an error), but the output
    /// must still be rebuilt from frame 0.
    pub fn decryptor(&self) -> ChunkDecryptor {
        ChunkDecryptor::for_version_with_file_key(self.copy_key(), &self.file_id, self.pin, self.version)
    }

    /// Random-access open of ONE content frame at `index` — no earlier frames
    /// are needed (seek / range read). `is_last = index == chunk_count - 1`.
    ///
    /// `format` and `version_id` must come from authenticated data, exactly as
    /// [`open_chunk`] documents. When the row's pin is
    /// [`ExpectedChunkFormat::V2`], a v1 `format` is refused: the name already
    /// authenticated v2 for this row. A reader built without a version
    /// commitment ([`Self::new`], or a record with none) refuses every v2 frame.
    pub fn open_frame(
        &self,
        version_id: &[u8],
        index: u32,
        is_last: bool,
        format: ChunkFormat,
        frame: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if self.pin == ExpectedChunkFormat::V2 && format != ChunkFormat::V2 {
            return Err(CoreError::InvalidInput(
                "request content reader: the row records chunk format 2; a v1 frame cannot be its content".into(),
            ));
        }
        match self.version {
            Some(committed) if format != ChunkFormat::V2 || version_id != committed.version_id => {
                return Err(CoreError::Decryption);
            }
            // The ruling of 2026-11-07: v2 content opens only against a commitment.
            None if format == ChunkFormat::V2 => return Err(crate::chunk_stream::uncommitted_v2()),
            _ => {}
        }
        open_chunk(&self.file_key, &self.file_id, version_id, index, is_last, format, frame)
    }

    /// A fresh key for a decryptor. `FileKey` is deliberately not `Clone`.
    fn copy_key(&self) -> FileKey {
        // The staging copy is wiped on drop; `from_bytes` wipes its by-value argument.
        FileKey::from_bytes(*staged_key_bytes(&self.file_key))
    }
}

/// The 32-byte staging copy of a key, wiped on drop.
fn staged_key_bytes(key: &FileKey) -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new(*key.as_bytes())
}

impl std::fmt::Debug for RequestContentReader {
    /// Deliberately omits the key — never log key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestContentReader")
            .field("file_id", &self.file_id)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod copy_key_wipe_tests {
    use super::*;

    /// Fails to compile while the staging copy is a plain array.
    #[test]
    fn staging_copy_is_zeroizing_and_matches() {
        fn assert_zeroizing(_: &zeroize::Zeroizing<[u8; 32]>) {}
        let fk = FileKey::from_bytes([7u8; 32]);
        let staged = staged_key_bytes(&fk);
        assert_zeroizing(&staged);
        assert_eq!(&*staged, fk.as_bytes());
        let copy = FileKey::from_bytes(*staged);
        assert_eq!(copy.as_bytes(), fk.as_bytes());
    }
}
