//! Key links: a link that opens one version of one file for whoever has its secret, and the two sealed lists around it.
//!
//! The server knows the SHA-256 of the secret, never the secret or the key of the file; those travel in a message that
//! is sealed for its reader ([`DriveRef`]). It keeps two things it cannot read: the **label** of a link, which tells the
//! owner where it was sent ([`seal_label`]), and the **received rows** of a reader ([`seal_received`]).
//!
//! Both are sealed under keys made from the account key ([`LinkKeys`]), so an engine that writes them never holds the
//! account key itself: `nonce (12, random) || AES-256-GCM`, with the id of the row as associated data. Inside is CBOR,
//! then one byte 0x80 and zeros up to a fixed size, so the length tells nothing. Keys are written in one order and read
//! in any; one that is not known is passed over.

use std::ops::Range;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CoreError;
use crate::chunk_stream::{CHUNK_OVERHEAD, ChunkFormat, VERSION_ID_LEN, open_chunk};
use crate::encrypt::{NONCE_LEN, TAG_LEN, open_raw_with_aad, random_nonce, seal_raw_with_nonce};
use crate::kdf::{FileKey, MasterKey};

mod cbor;
use cbor::{Fields, Writer};

/// HKDF `info` of the label key (from the account key), and the start of the associated data of a label.
pub const LABEL_INFO: &[u8] = b"beebeeb/key-link/label/v1";
/// HKDF `info` of the list key (from the account key), and the start of the associated data of a received row.
pub const RECEIVED_INFO: &[u8] = b"beebeeb/key-link/received/v1";
/// HKDF `info` of the key that seals the received rows (from the list key).
pub const RECEIVED_SEAL_INFO: &[u8] = b"beebeeb/key-link/received/v1/seal";
/// HKDF `info` of the HMAC key of the ids of the received rows (from the list key).
pub const RECEIVED_ID_INFO: &[u8] = b"beebeeb/key-link/received/v1/id";

/// The sealed size of every label.
pub const LABEL_SIZE: usize = 512;
/// The sealed sizes a received row can have.
pub const RECEIVED_SIZES: [usize; 3] = [512, 1024, 2048];
/// Opened bytes in a piece of a file behind a key link.
pub const PIECE_SIZES: std::ops::RangeInclusive<u32> = 4 * 1024 * 1024..=256 * 1024 * 1024;
/// The largest file behind a key link, opened.
pub const MAX_LINKED_SIZE: u64 = 1 << 32;

const FILE_NAME_LETTERS: usize = 120;
const PERSON_LETTERS: usize = 40;
const CHAT_LETTERS: usize = 60;
const FORM: u64 = 1;

/// A new secret of a link. It goes to the server only to fetch, and in a sealed message to the reader.
pub fn new_secret() -> Result<Zeroizing<[u8; 32]>, CoreError> {
    FileKey::generate().map(|key| Zeroizing::new(*key.as_bytes()))
}

/// What the server keeps of a secret.
pub fn hash(secret: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

/// The label key and the list key of an account.
pub struct LinkKeys {
    label: FileKey,
    list: FileKey,
}

impl LinkKeys {
    pub fn derive(master: &MasterKey) -> Self {
        Self {
            label: subkey(master.as_bytes(), LABEL_INFO),
            list: subkey(master.as_bytes(), RECEIVED_INFO),
        }
    }

    /// The keys as [`Self::label_key`] and [`Self::list_key`] gave them.
    pub fn from_bytes(label: [u8; 32], list: [u8; 32]) -> Self {
        Self {
            label: FileKey::from_bytes(label),
            list: FileKey::from_bytes(list),
        }
    }

    pub fn label_key(&self) -> &[u8; 32] {
        self.label.as_bytes()
    }

    pub fn list_key(&self) -> &[u8; 32] {
        self.list.as_bytes()
    }
}

impl std::fmt::Debug for LinkKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkKeys([REDACTED])")
    }
}

/// All that opens the file behind a link, as the message carries it.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DriveRef {
    #[zeroize(skip)]
    pub link: Uuid,
    /// Opens the link at the server.
    pub secret: [u8; 32],
    /// The id of the file, bound into every piece.
    #[zeroize(skip)]
    pub file: Uuid,
    /// The key of this one file.
    pub key: [u8; 32],
    /// The nonce of piece 0.
    pub version: [u8; VERSION_ID_LEN],
    /// Opened bytes in a piece; the last one is shorter.
    pub chunk: u32,
    /// Opened bytes of the file.
    pub size: u64,
    /// It stood in the drive before it was sent.
    pub kept: bool,
}

impl std::fmt::Debug for DriveRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriveRef")
            .field("chunk", &self.chunk)
            .field("size", &self.size)
            .field("kept", &self.kept)
            .finish_non_exhaustive()
    }
}

impl DriveRef {
    /// Refuses sizes that no link has.
    pub fn check(&self) -> Result<(), CoreError> {
        if !PIECE_SIZES.contains(&self.chunk) || self.size > MAX_LINKED_SIZE {
            return Err(CoreError::InvalidInput("no file behind a link has these sizes".into()));
        }
        Ok(())
    }

    /// The number of pieces; an empty file has one.
    pub fn pieces(&self) -> Result<u32, CoreError> {
        self.check()?;
        u32::try_from(self.size.div_ceil(u64::from(self.chunk)).max(1))
            .map_err(|_| CoreError::InvalidInput("too many pieces".into()))
    }

    /// Where piece `index` lies in the sealed bytes that the link gives.
    pub fn piece_range(&self, index: u32) -> Result<Range<u64>, CoreError> {
        if index >= self.pieces()? {
            return Err(CoreError::InvalidInput("no such piece in this file".into()));
        }
        let (chunk, index) = (u64::from(self.chunk), u64::from(index));
        let start = index * (chunk + CHUNK_OVERHEAD);
        Ok(start..start + chunk.min(self.size - index * chunk) + CHUNK_OVERHEAD)
    }

    /// Opens piece `index`, whole. Other bytes than the sender meant are [`CoreError::Decryption`], and nothing of them
    /// comes out.
    pub fn open_piece(&self, index: u32, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let range = self.piece_range(index)?;
        if sealed.len() as u64 != range.end - range.start || (index == 0 && !sealed.starts_with(&self.version)) {
            return Err(CoreError::Decryption);
        }
        open_chunk(
            &FileKey::from_bytes(self.key),
            &self.file.to_string(),
            &self.version,
            index,
            index + 1 == self.pieces()?,
            ChunkFormat::V2,
            sealed,
        )
        .map(Zeroizing::new)
    }
}

/// Where a link was sent, for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// The name of the chat when it was sent. Sealed with at most 60 letters.
    pub name: String,
    pub group: bool,
    pub thread: [u8; 16],
    pub message: [u8; 16],
}

/// A file somebody sent this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The name of the file. Sealed with at most 120 letters, as is `mime`.
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// Who sent it. Sealed with at most 40 letters.
    pub from: String,
    /// The name of the chat. Sealed with at most 60 letters.
    pub chat: String,
    pub thread: [u8; 16],
    pub message: [u8; 16],
    /// When it was sent, in milliseconds since 1970.
    pub at_ms: u64,
    pub drive: DriveRef,
}

/// Seals the label of the link `link_id`, always [`LABEL_SIZE`] bytes.
pub fn seal_label(keys: &LinkKeys, link_id: &Uuid, label: &Label) -> Result<Vec<u8>, CoreError> {
    let aad = aad(LABEL_INFO, link_id.as_bytes());
    seal(&keys.label, &aad, write_label(label), &[LABEL_SIZE], &random_nonce())
}

/// An error, also for a label of a later form: the row is then shown by the name of the file.
pub fn open_label(keys: &LinkKeys, link_id: &Uuid, sealed: &[u8]) -> Result<Label, CoreError> {
    let plain = open(&keys.label, &aad(LABEL_INFO, link_id.as_bytes()), sealed, &[LABEL_SIZE])?;
    read(&plain, read_label)
}

/// The id of the received row of a link: the same on every device of the reader, and to the server nothing that belongs
/// to a link.
pub fn received_id(keys: &LinkKeys, link_id: &Uuid) -> [u8; 16] {
    let key = subkey(keys.list.as_bytes(), RECEIVED_ID_INFO);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).expect("HMAC takes a key of any length");
    mac.update(link_id.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&mac.finalize().into_bytes()[..16]);
    id
}

/// Seals a received row for the id that [`received_id`] gives for its link; one of [`RECEIVED_SIZES`].
pub fn seal_received(keys: &LinkKeys, row: &Received) -> Result<Vec<u8>, CoreError> {
    row.drive.check()?;
    let aad = aad(RECEIVED_INFO, &received_id(keys, &row.drive.link));
    let key = subkey(keys.list.as_bytes(), RECEIVED_SEAL_INFO);
    seal(&key, &aad, write_received(row), &RECEIVED_SIZES, &random_nonce())
}

/// An error, also for a row of a later form: it is then passed over.
pub fn open_received(keys: &LinkKeys, id: &[u8; 16], sealed: &[u8]) -> Result<Received, CoreError> {
    let key = subkey(keys.list.as_bytes(), RECEIVED_SEAL_INFO);
    let plain = open(&key, &aad(RECEIVED_INFO, id), sealed, &RECEIVED_SIZES)?;
    let row = read(&plain, read_received)?;
    row.drive.check()?;
    if received_id(keys, &row.drive.link) != *id {
        return Err(CoreError::InvalidInput("the row has the id of another link".into()));
    }
    Ok(row)
}

fn subkey(ikm: &[u8; 32], info: &[u8]) -> FileKey {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut *key)
        .expect("HKDF-SHA256 expand for 32 bytes cannot fail");
    FileKey::from_bytes(*key)
}

fn aad(domain: &[u8], id: &[u8; 16]) -> Vec<u8> {
    [domain, &[0], id].concat()
}

/// Fills `plain` up to the first of `sizes` it fits in, and seals it.
fn seal(
    key: &FileKey,
    aad: &[u8],
    mut plain: Zeroizing<Vec<u8>>,
    sizes: &[usize],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, CoreError> {
    let size = sizes
        .iter()
        .map(|size| size - NONCE_LEN - TAG_LEN)
        .find(|size| plain.len() < *size)
        .ok_or_else(|| CoreError::InvalidInput("too much for a sealed row".into()))?;
    plain.push(0x80);
    plain.resize(size, 0);
    seal_raw_with_nonce(key, nonce, &plain, aad)
}

fn open(key: &FileKey, aad: &[u8], sealed: &[u8], sizes: &[usize]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !sizes.contains(&sealed.len()) {
        return Err(CoreError::Decryption);
    }
    open_raw_with_aad(key, sealed, aad).map(Zeroizing::new)
}

/// Takes the filling off and reads the map inside, when it is of the form that is known here.
fn read<T>(plain: &[u8], content: impl FnOnce(&Fields<'_>) -> Option<T>) -> Result<T, CoreError> {
    plain
        .iter()
        .rposition(|byte| *byte != 0)
        .filter(|end| plain[*end] == 0x80)
        .and_then(|end| Fields::read(&plain[..end]))
        .filter(|fields| fields.uint("v") == Some(FORM))
        .and_then(|fields| content(&fields))
        .ok_or_else(|| CoreError::InvalidInput("a sealed row of another form".into()))
}

fn cut(text: &str, letters: usize) -> &str {
    text.char_indices().nth(letters).map_or(text, |(at, _)| &text[..at])
}

fn write_label(label: &Label) -> Zeroizing<Vec<u8>> {
    let mut out = Writer::new(LABEL_SIZE);
    out.map(5);
    out.uint("v", FORM);
    out.text("name", cut(&label.name, CHAT_LETTERS));
    out.bool("group", label.group);
    out.bytes("thread", &label.thread);
    out.bytes("message", &label.message);
    out.done()
}

fn read_label(fields: &Fields<'_>) -> Option<Label> {
    Some(Label {
        name: fields.text("name")?,
        group: fields.bool("group")?,
        thread: fields.bytes("thread")?,
        message: fields.bytes("message")?,
    })
}

fn write_received(row: &Received) -> Zeroizing<Vec<u8>> {
    let mut out = Writer::new(RECEIVED_SIZES[2]);
    out.map(10);
    out.uint("v", FORM);
    out.text("name", cut(&row.name, FILE_NAME_LETTERS));
    out.text("mime", cut(&row.mime, FILE_NAME_LETTERS));
    out.uint("size", row.size);
    out.text("from", cut(&row.from, PERSON_LETTERS));
    out.text("chat", cut(&row.chat, CHAT_LETTERS));
    out.bytes("thread", &row.thread);
    out.bytes("message", &row.message);
    out.uint("at", row.at_ms);
    out.key("drive");
    out.map(8);
    out.bytes("link", row.drive.link.as_bytes());
    out.bytes("secret", &row.drive.secret);
    out.bytes("file", row.drive.file.as_bytes());
    out.bytes("key", &row.drive.key);
    out.bytes("version", &row.drive.version);
    out.uint("chunk", u64::from(row.drive.chunk));
    out.uint("size", row.drive.size);
    out.bool("kept", row.drive.kept);
    out.done()
}

fn read_received(fields: &Fields<'_>) -> Option<Received> {
    let drive = fields.map("drive")?;
    Some(Received {
        name: fields.text("name")?,
        mime: fields.text("mime")?,
        size: fields.uint("size")?,
        from: fields.text("from")?,
        chat: fields.text("chat")?,
        thread: fields.bytes("thread")?,
        message: fields.bytes("message")?,
        at_ms: fields.uint("at")?,
        drive: DriveRef {
            link: Uuid::from_bytes(drive.bytes("link")?),
            secret: drive.bytes("secret")?,
            file: Uuid::from_bytes(drive.bytes("file")?),
            key: drive.bytes("key")?,
            version: drive.bytes("version")?,
            chunk: u32::try_from(drive.uint("chunk")?).ok()?,
            size: drive.uint("size")?,
            kept: drive.bool("kept")?,
        },
    })
}

#[cfg(test)]
mod tests;
