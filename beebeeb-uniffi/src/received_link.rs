//! A received link (`/s/<token>#key=…`): read without a session, saved into a directory of the
//! app's. A bundle opens in the browser, as do folder links.
use std::path::Path;
use std::sync::{Arc, Mutex};

use beebeeb_client::Client;
use beebeeb_client::shares::{LinkState, share_request, unix_time};
use beebeeb_core::auth_flow::{Method, RequestAuth};
use beebeeb_core::encrypt::{NameMetadata, decrypt_name_metadata_with_key};
use beebeeb_core::kdf::FileKey;
use beebeeb_core::path_safety::{Rules, TrustedDirectory, sanitize_component};
use beebeeb_core::share_flow::link::open_link_file_key;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::SecretString;
use crate::services::{NativeClientHandle, ServiceError, map_client_error, map_share_error};

/// What a link shows. `name` is `None` on an active file link when its key is missing or wrong.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReceivedLinkData {
    /// `Active`, `Expired` or `Revoked` (also: no such link).
    pub state: LinkState,
    pub needs_passphrase: bool,
    /// A bundle of files: open it in the browser.
    pub is_bundle: bool,
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub size_bytes: Option<u64>,
    pub expires_at: Option<i64>,
}

struct Opened {
    file_id: String,
    key: FileKey,
    metadata: NameMetadata,
    size_bytes: u64,
    passphrase: Option<Zeroizing<String>>,
}

#[derive(uniffi::Object)]
pub struct ReceivedLinkHandle {
    root: Arc<NativeClientHandle>,
    client: Client,
    token: String,
    secret: Option<Zeroizing<String>>,
    opened: Mutex<Option<Opened>>,
}

#[uniffi::export]
impl NativeClientHandle {
    /// `secret` is the link's `#key=` value.
    pub fn received_link(
        self: &Arc<Self>,
        token: String,
        secret: Option<SecretString>,
    ) -> Result<Arc<ReceivedLinkHandle>, ServiceError> {
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ServiceError::InvalidInput);
        }
        Ok(Arc::new(ReceivedLinkHandle {
            client: self.client.anonymous(&self.api_base).map_err(map_client_error)?,
            root: self.clone(),
            token,
            secret: secret.map(SecretString::into_zeroizing),
            opened: Mutex::new(None),
        }))
    }
}

#[uniffi::export]
impl ReceivedLinkHandle {
    /// A wrong passphrase is `Authentication`.
    pub fn open(&self, passphrase: Option<SecretString>) -> Result<ReceivedLinkData, ServiceError> {
        let passphrase = passphrase.map(SecretString::into_zeroizing);
        let mut opened = self.opened.lock().map_err(|_| ServiceError::unavailable())?;
        *opened = None;
        let mut request = share_request(Method::Get, format!("/api/v1/shares/{}", self.token));
        request.auth = RequestAuth::None;
        if let Some(passphrase) = &passphrase {
            request.method = Method::Post;
            request.path.push_str("/verify");
            request.body = Some(json!({ "passphrase": passphrase.as_str() }));
        }
        let response = self
            .root
            .runtime
            .block_on(self.client.share_call(request))
            .map_err(map_share_error)?;
        let mut link = ReceivedLinkData {
            state: LinkState::Active,
            needs_passphrase: false,
            is_bundle: false,
            name: None,
            mime_type: None,
            size_bytes: None,
            expires_at: None,
        };
        match response.status {
            200..=299 => {}
            401 => return Err(ServiceError::Authentication),
            429 => {
                return Err(ServiceError::RetryAfter {
                    seconds: response.retry_after_secs.unwrap_or(30),
                });
            }
            403 | 404 => link.state = LinkState::Revoked,
            410 => link.state = LinkState::Expired,
            _ => return Err(ServiceError::unavailable()),
        }
        let body = &response.body;
        if body["error"] == "max_opens_reached" {
            link.state = LinkState::Expired;
        }
        if link.state != LinkState::Active {
            return Ok(link);
        }
        link.expires_at = body["expires_at"].as_str().and_then(unix_time);
        link.is_bundle = body["share_type"] == "bundle";
        // A bundle opens in the browser, with or without a passphrase.
        link.needs_passphrase = !link.is_bundle && body["requires_passphrase"] == true;
        if link.needs_passphrase || link.is_bundle {
            return Ok(link);
        }
        link.size_bytes = body["size_bytes"].as_u64();
        let name = body["name_encrypted"].as_str().unwrap_or_default();
        // A name from before names were encrypted is shown, but its file is not saved: without a
        // sealed name there is nothing that says how to read the content.
        if !name.starts_with('{') {
            link.name = Some(name.to_owned()).filter(|n| !n.is_empty());
            return Ok(link);
        }
        let Some(key) = self.secret.as_deref().and_then(|secret| file_key(secret, body)) else {
            return Ok(link);
        };
        let Ok(metadata) = decrypt_name_metadata_with_key(&key, name) else {
            return Ok(link);
        };
        link.name = Some(metadata.name.clone());
        link.mime_type = metadata.mime_type.clone();
        *opened = body["file_id"]
            .as_str()
            .zip(link.size_bytes)
            .map(|(file_id, size_bytes)| Opened {
                file_id: file_id.to_owned(),
                key,
                metadata,
                size_bytes,
                passphrase,
            });
        Ok(link)
    }

    /// Saves the file `open` named into `directory` and returns its path. Counts an open of the
    /// link.
    pub fn download(&self, directory: String) -> Result<String, ServiceError> {
        let opened = self.opened.lock().map_err(|_| ServiceError::unavailable())?;
        let file = opened.as_ref().ok_or(ServiceError::InvalidInput)?;
        let name = sanitize_component(&file.metadata.name, Rules::Host).map_err(|_| ServiceError::InvalidInput)?;
        let folder = TrustedDirectory::open(Path::new(&directory)).map_err(|_| ServiceError::Storage)?;
        let (pending, mut output) = folder
            .begin_publish(&name, Rules::Host)
            .map_err(|_| ServiceError::Storage)?;
        self.root
            .runtime
            .block_on(self.client.download_received_file(
                &self.root.api_base,
                &self.token,
                file.passphrase.as_ref().map(|p| p.as_str()),
                &file.file_id,
                &file.key,
                &file.metadata,
                file.size_bytes,
                &mut output,
            ))
            .map_err(map_share_error)?;
        output.sync_all().map_err(|_| ServiceError::Storage)?;
        drop(output);
        pending.commit().map_err(|_| ServiceError::Storage)?;
        Ok(Path::new(&directory).join(name).to_string_lossy().into_owned())
    }
}

/// The key of a link's file: the fragment opens the stored wrap, or (older links) is the key.
fn file_key(secret: &str, body: &Value) -> Option<FileKey> {
    if body["double_encrypted"] == true {
        return open_link_file_key(secret, body["wrapped_file_key"].as_str()?).ok();
    }
    let bytes = Zeroizing::new(beebeeb_core::share_link::key_bytes(secret)?);
    <[u8; 32]>::try_from(bytes.as_slice()).ok().map(FileKey::from_bytes)
}
