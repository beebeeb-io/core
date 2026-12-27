//! Key links for the apps that show them: what this account sent ("Shared by me"), stopping one, what it was sent
//! ("Shared with me"), and reading a file behind a link. Links and rows are made by the engine of the product that
//! sends them; the seals are core's (`beebeeb_core::key_links`).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use beebeeb_api::{ApiError, routes::key_links as api};
use beebeeb_core::{
    CoreError,
    encrypt::decrypt_name_metadata,
    kdf::MasterKey,
    key_links::{DriveRef, Label, LinkKeys, Received, open_label, open_received},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::row_keys::RowKeyError;
use crate::{Client, ClientError, LockedAction, TransportError};

/// The most rows of a page.
pub const KEY_LINK_PAGE_CAP: u32 = 200;
/// Sealed bytes in one request. A piece can be 256 MiB; it comes in parts of this size.
const PART: u64 = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum KeyLinkError {
    #[error(transparent)]
    Client(#[from] ClientError),
    /// The link was stopped, the file is in the Trash or gone, or the owner cannot share now; the server never says
    /// which. A later try can work again.
    #[error("this file is no longer available")]
    Gone,
    /// The bytes are not those the sender meant, or the row has sizes that no file has. Nothing of them came out.
    #[error(transparent)]
    Unreadable(#[from] CoreError),
}

/// A file this account sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLinkRow {
    pub link_id: Uuid,
    pub file_id: String,
    /// The slug of the product that made the link.
    pub product: String,
    /// RFC 3339.
    pub created_at: String,
    /// False: the file is in the Trash or being deleted, so nobody can fetch it now.
    pub available: bool,
    /// The name of the file now; `None` when it cannot be opened here.
    pub name: Option<String>,
    pub size: u64,
    /// Where it was sent; `None` when there is no label or it cannot be opened. Show the row by its name then.
    pub label: Option<Label>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLinkPage {
    pub rows: Vec<KeyLinkRow>,
    pub next: Option<String>,
}

/// A file this account was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedLink {
    /// The day the row was written, `2026-12-27`.
    pub day: String,
    pub file: Received,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedLinkPage {
    pub rows: Vec<ReceivedLink>,
    pub next: Option<String>,
}

impl Client {
    /// The links of this account, the newest first; with `file_id` only those on that file. `cursor` is the `next` of
    /// the page before. A page can have fewer rows than `limit` and still a `next`.
    pub async fn key_links_mine(
        &self,
        file_id: Option<&str>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<KeyLinkPage, KeyLinkError> {
        self.person_call(LockedAction::ShareFiles)?;
        let key = self.held_key()?;
        let endpoint = api::mine(file_id, cursor, limit.clamp(1, KEY_LINK_PAGE_CAP));
        let list = self.execute_for_generation(&endpoint, &(), key.generation()).await?;
        let keys = LinkKeys::derive(key.master_key());
        let mut rows = Vec::with_capacity(list.rows.len());
        for row in list.rows {
            let link_id = Uuid::parse_str(&row.link_id).map_err(|_| ClientError::Api(ApiError::InvalidJson))?;
            let label = row
                .label_sealed
                .as_deref()
                .and_then(|sealed| STANDARD.decode(sealed).ok())
                .and_then(|sealed| open_label(&keys, &link_id, &sealed).ok());
            rows.push(KeyLinkRow {
                name: self
                    .linked_name(key.master_key(), &row.file_id, &row.file.name_encrypted)
                    .await?,
                link_id,
                file_id: row.file_id,
                product: row.product,
                created_at: row.created_at,
                available: row.available,
                size: row.file.size_bytes,
                label,
            });
        }
        Ok(KeyLinkPage { rows, next: list.next })
    }

    /// The name of an own file. `None` when no key of this account opens it; an error when that could not be found out.
    async fn linked_name(
        &self,
        master: &MasterKey,
        file_id: &str,
        name_encrypted: &str,
    ) -> Result<Option<String>, ClientError> {
        match self.special_row(master, file_id, name_encrypted).await {
            Ok(Some(row)) => Ok(Some(row.metadata.name)),
            Ok(None) => Ok(decrypt_name_metadata(master, file_id, name_encrypted)
                .ok()
                .map(|metadata| metadata.name)),
            Err(RowKeyError::Client(error)) => Err(error),
            Err(RowKeyError::Unavailable | RowKeyError::SenderKeyChanged) => Ok(None),
        }
    }

    /// Stops a link: nobody can fetch the file with it any more. The file stays. Fine for a link that is gone already.
    /// After an error the link may still be open: call it again until it works.
    pub async fn key_link_stop(&self, link_id: &Uuid) -> Result<(), KeyLinkError> {
        self.person_call(LockedAction::ShareFiles)?;
        self.execute(&api::stop(&link_id.to_string()), &()).await?;
        Ok(())
    }

    /// The files this account was sent, the latest day first. A row that cannot be opened here is passed over, so a page
    /// can have fewer rows than `limit` and still a `next`.
    pub async fn key_links_received(&self, cursor: Option<&str>, limit: u32) -> Result<ReceivedLinkPage, KeyLinkError> {
        self.person_call(LockedAction::ShareFiles)?;
        let key = self.held_key()?;
        let endpoint = api::received(cursor, limit.clamp(1, KEY_LINK_PAGE_CAP));
        let list = self.execute_for_generation(&endpoint, &(), key.generation()).await?;
        let keys = LinkKeys::derive(key.master_key());
        let rows = list
            .rows
            .into_iter()
            .filter_map(|row| {
                let id: [u8; 16] = STANDARD.decode(&row.id).ok()?.try_into().ok()?;
                let sealed = STANDARD.decode(&row.sealed).ok()?;
                let file = open_received(&keys, &id, &sealed).ok()?;
                Some(ReceivedLink { day: row.day, file })
            })
            .collect();
        Ok(ReceivedLinkPage { rows, next: list.next })
    }

    /// Reads the file behind a link: whole, piece by piece, or from any place in it. Nothing is fetched yet.
    pub fn key_link_reader(&self, drive: &DriveRef) -> Result<KeyLinkReader<'_>, KeyLinkError> {
        self.person_call(LockedAction::ViewFiles)?;
        drive.check()?;
        Ok(KeyLinkReader {
            client: self,
            generation: self.generation(),
            drive: drive.clone(),
            held: None,
        })
    }
}

/// One file behind a link. Every byte it gives was checked against what the sender meant. For a download: every piece
/// from 0 to [`Self::pieces`], each written before the next is asked.
pub struct KeyLinkReader<'a> {
    client: &'a Client,
    generation: u64,
    drive: DriveRef,
    /// The piece opened last: a player asks for many small parts of one.
    held: Option<(u32, Zeroizing<Vec<u8>>)>,
}

impl KeyLinkReader<'_> {
    /// Opened bytes of the file.
    pub fn size(&self) -> u64 {
        self.drive.size
    }

    pub fn pieces(&self) -> Result<u32, KeyLinkError> {
        Ok(self.drive.pieces()?)
    }

    /// Piece `index`, opened.
    pub async fn read_piece(&mut self, index: u32) -> Result<&[u8], KeyLinkError> {
        self.client.person_call(LockedAction::ViewFiles)?;
        if self.held.as_ref().is_none_or(|(held, _)| *held != index) {
            // Two pieces are never in memory at once.
            self.held = None;
            let sealed = self.fetch(index).await?;
            self.held = Some((index, self.drive.open_piece(index, &sealed)?));
        }
        Ok(self.held.as_ref().map_or(&[][..], |(_, plain)| plain.as_slice()))
    }

    /// Up to `length` opened bytes from `offset` on; fewer only at the end of the file, none behind it.
    pub async fn read_at(&mut self, offset: u64, length: u32) -> Result<Vec<u8>, KeyLinkError> {
        self.client.person_call(LockedAction::ViewFiles)?;
        let chunk = u64::from(self.drive.chunk);
        let end = offset.saturating_add(u64::from(length)).min(self.drive.size);
        let mut out = Vec::new();
        let mut at = offset;
        while at < end {
            let index = u32::try_from(at / chunk).map_err(|_| CoreError::Decryption)?;
            let start = u64::from(index) * chunk;
            let until = end.min(start + chunk);
            let piece = self.read_piece(index).await?;
            // Both are within a piece, which is at most 256 MiB.
            out.extend_from_slice(
                piece
                    .get((at - start) as usize..(until - start) as usize)
                    .ok_or(CoreError::Decryption)?,
            );
            at = until;
        }
        Ok(out)
    }

    /// The sealed bytes of a piece.
    async fn fetch(&self, index: u32) -> Result<Vec<u8>, KeyLinkError> {
        let range = self.drive.piece_range(index)?;
        let link_id = self.drive.link.to_string();
        let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.drive.secret));
        let mut sealed = Vec::new();
        let mut at = range.start;
        while at < range.end {
            let length = PART.min(range.end - at) as u32;
            let endpoint = api::content(&link_id, &secret, at, length);
            let part = self
                .client
                .execute_raw_bounded_for_generation(&endpoint, &(), endpoint.max_response_bytes(), self.generation)
                .await
                .map_err(gone)?;
            if part.len() != length as usize {
                return Err(ClientError::Transport(TransportError::Network).into());
            }
            sealed.extend_from_slice(&part);
            at += u64::from(length);
        }
        Ok(sealed)
    }
}

fn gone(error: ClientError) -> KeyLinkError {
    match &error {
        ClientError::Api(ApiError::Server(server)) if server.status == 404 => KeyLinkError::Gone,
        _ => error.into(),
    }
}
