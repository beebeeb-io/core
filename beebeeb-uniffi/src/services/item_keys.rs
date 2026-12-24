use beebeeb_client::downloads::SealedFile;
use beebeeb_core::path_safety::TrustedDirectory;

use super::*;

#[uniffi::export]
impl DownloadServiceHandle {
    /// Opens a sealed file the app keeps itself, an offline copy or an earlier version it fetched,
    /// with the key its row has: the account's, or that of a file request or a shared folder.
    /// `output_path` is written only once the whole file checked out; without one it is only
    /// checked. `name_encrypted` is the sealed name of that version; without one only a file of
    /// the first format under the account's key opens. A file of one chunk takes any
    /// `chunk_size_bytes` of at least its size. No request is sent for a file that opens with what
    /// this device has.
    ///
    /// `expected_size` is the size of the opened file where the app knows it: a copy that was cut
    /// off is refused. `shared_with_me` as in `DownloadData`.
    #[allow(clippy::too_many_arguments)]
    #[uniffi::method(default(expected_size = None, shared_with_me = false))]
    pub fn open_sealed_file(
        &self,
        file_id: String,
        name_encrypted: Option<String>,
        chunk_size_bytes: u64,
        sealed_path: String,
        output_path: Option<String>,
        expected_size: Option<u64>,
        shared_with_me: bool,
    ) -> Result<(), ServiceError> {
        let output = output_path
            .as_deref()
            .map(|path| {
                let path = std::path::Path::new(path);
                let name = path.file_name().and_then(|name| name.to_str());
                let (Some(directory), Some(name)) = (path.parent(), name) else {
                    return Err(ServiceError::new(ServiceErrorKind::InvalidInput));
                };
                let directory =
                    TrustedDirectory::open(directory).map_err(|_| ServiceError::new(ServiceErrorKind::Storage))?;
                Ok((directory, name))
            })
            .transpose()?;
        let file = SealedFile {
            file_id: &file_id,
            name_encrypted: name_encrypted.as_deref(),
            chunk_size_bytes,
            expected_size,
            shared_with_me,
        };
        self.root
            .runtime
            .block_on(self.service.open_sealed(
                &file,
                std::path::Path::new(&sealed_path),
                output.as_ref().map(|(directory, name)| (directory, *name)),
            ))
            .map_err(map_client_error)
    }
}

#[uniffi::export]
impl UploadServiceHandle {
    /// How many items have a key that members of a shared folder still wait for.
    pub fn waiting_key_count(&self) -> Result<u32, ServiceError> {
        self.service.waiting_keys().map_err(map_client_error)
    }

    /// Before a sign-out: tries every waiting key once, also one that was put off for a while, and
    /// answers how many still wait. Those are lost when the account's data leaves this device.
    pub fn publish_all_keys(&self) -> Result<u32, ServiceError> {
        self.root
            .runtime
            .block_on(self.service.publish_all(transfer_now_ms().map_err(map_client_error)?))
            .map_err(map_client_error)
    }
}
