//! Key-based version-seal writes for mobile (client-version-commitment 26).
//!
//! Mobile resolves item keys itself (`SharedKeyOps.fileKey`) and mints its own
//! file ids, so it writes by `FileKeyHandle`. Wrappers only: the rules are
//! `beebeeb_core::encrypt::encrypt_name_carrying_version`,
//! `encrypt_name_for_next_version`, `add_name_day` and the key-based
//! `ChunkEncryptor` writers.
//! Handles only; no raw key bytes cross the boundary.

use super::*;

impl FileKeyHandle {
    /// Open the current name under this key. An unreadable name is an error:
    /// the caller must never fall back to a plain seal.
    fn open_current(&self, current_name_encrypted: &str) -> Result<encrypt::NameMetadata, CryptoError> {
        self.with_key(|fk| encrypt::decrypt_name_metadata_with_key(fk, current_name_encrypted))?
            .map_err(CryptoError::from)
    }

    fn key_copy(&self) -> Result<kdf::FileKey, CryptoError> {
        self.with_key(|fk| {
            // The staging copy is wiped on drop; `from_bytes` wipes its by-value argument.
            kdf::FileKey::from_bytes(*staged_key_bytes(fk))
        })
    }
}

/// The 32-byte staging copy of a key, wiped on drop.
fn staged_key_bytes(fk: &kdf::FileKey) -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new(*fk.as_bytes())
}

#[cfg(test)]
mod key_copy_wipe_tests {
    use super::*;

    /// Compile-level: the staging buffer type is `Zeroizing`, and the copy equals the key.
    #[test]
    fn staging_buffer_is_zeroizing_and_copy_matches() {
        fn assert_zeroizing<T: zeroize::Zeroize>(_: &zeroize::Zeroizing<T>) {}
        let fk = kdf::FileKey::from_bytes([7u8; 32]);
        let staged = staged_key_bytes(&fk);
        assert_zeroizing(&staged);
        let copy = kdf::FileKey::from_bytes(*staged);
        assert_eq!(copy.as_bytes(), fk.as_bytes());
    }
}

/// Parse `extras_json`: absent or empty is no extras; otherwise a JSON object.
fn parse_extras(extras_json: Option<&str>) -> Result<Option<serde_json::Map<String, serde_json::Value>>, CryptoError> {
    let Some(text) = extras_json.filter(|t| !t.trim().is_empty()) else {
        return Ok(None);
    };
    if text.len() > encrypt::MAX_NAME_EXTRAS_BYTES {
        return Err(CryptoError::InvalidInput {
            detail: "name extras are too large".into(),
        });
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(map)) => Ok(Some(map)),
        _ => Err(CryptoError::InvalidInput {
            detail: "name extras must be a JSON object".into(),
        }),
    }
}

#[uniffi::export]
impl FileKeyHandle {
    /// Rename: open `current_name_encrypted` with this key, then seal the new
    /// name carrying its chunk format, version id, counter and day unchanged. A
    /// legacy name (no commitment) stays a plain seal. Errors when the current
    /// name cannot be read.
    pub fn encrypt_name_carrying_version(
        &self,
        filename: String,
        mime_type: Option<String>,
        current_name_encrypted: String,
    ) -> Result<String, CryptoError> {
        let current = self.open_current(&current_name_encrypted)?;
        self.with_key(|fk| encrypt::encrypt_name_carrying_version(fk, &filename, mime_type.as_deref(), &current))?
            .map_err(Into::into)
    }

    /// Replace: seal the name for the next version. `current_name_encrypted` is
    /// the item's present name (`None` for a new item). The counter must be the
    /// current one + 1, or 1 when there is no current name or no commitment in
    /// it; a skipped, repeated or lower counter is refused, and so is an
    /// unreadable current name. The current pin is kept; a new item records v2.
    ///
    /// `extras_json` is an optional JSON object (a scan's OCR note, summary)
    /// sealed inside the name envelope. `None` or `{}` seals the name alone.
    /// Anything that is not an object, a key core owns (`name`, `mime_type`,
    /// `chunk_format`, `version_id`, `version_counter`, `taken_at`) and an
    /// oversize object are refused. The day of the current name is kept.
    pub fn encrypt_name_for_next_version(
        &self,
        filename: String,
        mime_type: Option<String>,
        current_name_encrypted: Option<String>,
        version_id: Vec<u8>,
        version_counter: u64,
        extras_json: Option<String>,
    ) -> Result<String, CryptoError> {
        let extras = parse_extras(extras_json.as_deref())?;
        let version = version_commitment_from_parts(version_id, version_counter)?;
        let current = current_name_encrypted
            .as_deref()
            .map(|name| self.open_current(name))
            .transpose()?;
        self.with_key(|fk| {
            encrypt::encrypt_name_for_next_version_with_extras(
                fk,
                &filename,
                mime_type.as_deref(),
                current.as_ref(),
                version,
                extras.as_ref(),
            )
        })?
        .map_err(Into::into)
    }

    /// Put the day a photo was taken (milliseconds since 1970, UTC) into a
    /// sealed name that has none; every other field stays. A name that has a day
    /// comes back unchanged. Errors on a name that was never sealed, one this key
    /// does not open and a day outside the years 1900 to 2200.
    pub fn add_name_day(&self, name_encrypted: String, taken_ms: i64) -> Result<String, CryptoError> {
        self.with_key(|fk| encrypt::add_name_day(fk, &name_encrypted, taken_ms))?
            .map_err(Into::into)
    }
}

#[uniffi::export]
impl MasterKeyHandle {
    /// [`FileKeyHandle::add_name_day`] for a row of the account itself; the name
    /// stays under the key it was sealed with.
    pub fn add_name_day(&self, file_id: String, name_encrypted: String, taken_ms: i64) -> Result<String, CryptoError> {
        self.with_key(|mk| encrypt::add_owner_name_day(mk, &file_id, &name_encrypted, taken_ms))?
            .map_err(Into::into)
    }
}

#[uniffi::export]
impl ChunkEncryptorHandle {
    /// PUSH constructor under an existing file key (member and request rows,
    /// or an id the app minted). `chunk_size_bytes` is the size the upload
    /// session dictates. A replacement must set the recorded pin afterwards.
    #[uniffi::constructor]
    pub fn for_push_with_file_key(
        file_key: &FileKeyHandle,
        file_id: String,
        file_size: u64,
        chunk_size_bytes: u64,
    ) -> Result<Arc<Self>, CryptoError> {
        let enc = ChunkEncryptor::for_push_with_file_key(file_key.key_copy()?, &file_id, file_size, chunk_size_bytes)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(enc)),
        }))
    }

    /// PULL constructor under an existing file key: reads `input_path` with a
    /// read-ahead bounded to one chunk (at most 8 MiB), like `from_file`.
    #[uniffi::constructor]
    pub fn from_file_with_file_key(
        file_key: &FileKeyHandle,
        file_id: String,
        input_path: String,
        chunk_size_bytes: u64,
    ) -> Result<Arc<Self>, CryptoError> {
        let path = std::path::Path::new(&input_path);
        let file_size = std::fs::metadata(path)
            .map_err(|e| CryptoError::Io {
                detail: format!("stat input: {e}"),
            })?
            .len();
        let file = std::fs::File::open(path).map_err(|e| CryptoError::Io {
            detail: format!("open input: {e}"),
        })?;
        let buf_cap = (chunk_size_bytes as usize).clamp(8 * 1024, 8 * 1024 * 1024);
        let reader = std::io::BufReader::with_capacity(buf_cap, file);
        let enc = ChunkEncryptor::from_reader_with_file_key(
            file_key.key_copy()?,
            &file_id,
            file_size,
            chunk_size_bytes,
            reader,
        )?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(enc)),
        }))
    }
}
