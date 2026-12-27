//! What a writer needs that puts files in the account's drive piece by piece, in any order and over restarts: one piece
//! sealed by its number, and a folder id that every device of the account works out for itself.
//!
//! The bytes are those of [`crate::chunk_stream`] (chunk format v2) and nothing else, so a file sealed here opens in
//! every reader as any other file. The caller seals the name of the file with a
//! [`VersionCommitment`](crate::chunk_stream::VersionCommitment) on the same version.
//!
//! ## One nonce, one content
//!
//! The version id of an upload is the nonce of its piece 0. Sealing other bytes under the same key and version would
//! break AES-GCM for the whole file, so a writer that can start again:
//!
//! 1. draws the version at random, once per upload, and never uses it for another one;
//! 2. has the version, the size of the file and the SHA-256 of the opened piece 0 on the disk before piece 0 goes out;
//! 3. gives that hash as `before` whenever it seals piece 0 again.
//!
//! Other bytes are then refused here. **The size is for the caller to compare:** a file that grew past its first piece
//! has the same piece 0, which is no longer the last one, and the hash cannot show that. When the hash or the size is
//! another one, the upload starts again with a new file id, a new key and a new version.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::CoreError;
use crate::chunk_stream::{MAX_CHUNK_SIZE, VERSION_ID_LEN, chunk_aad_v2, derive_chunk_key_v2};
use crate::encrypt::{random_nonce, seal_raw_with_nonce};
use crate::item_id::item_class;
use crate::kdf::{FileKey, MasterKey};

/// HKDF `info` prefix of a folder id that follows from the account key (`|| what`).
pub const DERIVED_FOLDER_ID_INFO: &[u8] = b"beebeeb/derived-folder-id/v1/";

/// Seals piece `index` of one version of a file: `nonce (12) || ciphertext || tag (16)`, bound to the file, the version,
/// the number and whether it is the last. [`crate::chunk_stream::open_version_chunk`] opens it.
///
/// Piece 0 has `version` as its nonce. `before` is the SHA-256 of the opened bytes of the piece 0 that was sealed before
/// with this version, `None` only when there was none; other bytes are [`CoreError::InvalidInput`]. See the module for
/// what the caller keeps. Every other piece gets a random nonce, and `before` says nothing about it.
///
/// Only an empty file has an empty piece: piece 0, which is also the last.
pub fn seal_version_chunk(
    key: &FileKey,
    file_id: &str,
    version: &[u8; VERSION_ID_LEN],
    index: u32,
    last: bool,
    plain: &[u8],
    before: Option<&[u8; 32]>,
) -> Result<Vec<u8>, CoreError> {
    // The id is bound in as text: under another spelling no reader would open the piece.
    item_class(file_id)?;
    if plain.len() as u64 > MAX_CHUNK_SIZE {
        return Err(CoreError::InvalidInput(format!(
            "a piece of {} bytes exceeds the {MAX_CHUNK_SIZE}-byte limit",
            plain.len()
        )));
    }
    if plain.is_empty() && !(index == 0 && last) {
        return Err(CoreError::InvalidInput("only an empty file has an empty piece".into()));
    }
    let nonce = if index == 0 {
        if let Some(before) = before
            && *before != <[u8; 32]>::from(Sha256::digest(plain))
        {
            return Err(CoreError::InvalidInput(
                "piece 0 was sealed before with other bytes: start again with a new file id, key and version".into(),
            ));
        }
        *version
    } else {
        random_nonce()
    };
    seal_raw_with_nonce(
        &derive_chunk_key_v2(key),
        &nonce,
        plain,
        &chunk_aad_v2(file_id.as_bytes(), version, index, last),
    )
}

/// The id of the folder `what`, the same on every device of the account: the first 16 bytes of
/// `HKDF-SHA256(ikm = account key, no salt, info = DERIVED_FOLDER_ID_INFO || what)` in the form of a random (v4) id.
///
/// Two devices that make the folder at one moment make the same one: the second hears that the id is taken, and finds
/// its own folder there. `what` names one folder in the whole account. The id tells nobody without the key what it is
/// for.
pub fn derived_folder_id(master: &MasterKey, what: &str) -> String {
    let mut id = [0u8; 16];
    Hkdf::<Sha256>::new(None, master.as_bytes())
        .expand_multi_info(&[DERIVED_FOLDER_ID_INFO, what.as_bytes()], &mut id)
        .expect("HKDF-SHA256 expand for 16 bytes cannot fail");
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(id).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk_stream::{ChunkDecryptor, ChunkFormat, ExpectedChunkFormat, VersionCommitment, open_chunk};
    use crate::item_id::ItemClass;

    const FILE: &str = "0b7c0f0e-51b7-4f5e-9d0a-3f4c0e7d2a11";
    const VERSION: [u8; 12] = [9; 12];

    fn key() -> FileKey {
        FileKey::from_bytes([7; 32])
    }

    fn seal(index: u32, last: bool, plain: &[u8], before: Option<&[u8; 32]>) -> Result<Vec<u8>, CoreError> {
        seal_version_chunk(&key(), FILE, &VERSION, index, last, plain, before)
    }

    /// Made outside this crate from the description in `chunk_stream`.
    #[test]
    fn piece_0_has_its_fixed_bytes() {
        assert_eq!(
            hex::encode(seal(0, true, b"piece", None).unwrap()),
            "090909090909090909090909b07c427097857694acd5a390b83b387e2af930d337"
        );
    }

    #[test]
    fn pieces_sealed_in_any_order_are_an_ordinary_file() {
        let last = seal(2, true, b"cc", None).unwrap();
        let first = seal(0, false, b"aaaa", None).unwrap();
        let middle = seal(1, false, b"bbbb", None).unwrap();
        let commitment = VersionCommitment::new(VERSION, 1).unwrap();
        let mut reader =
            ChunkDecryptor::for_version_with_file_key(key(), FILE, ExpectedChunkFormat::V2, Some(commitment));
        let mut whole = Vec::new();
        for frame in [&first, &middle, &last] {
            whole.extend_from_slice(&reader.push_frame(frame).unwrap().data);
        }
        reader.finish().unwrap();
        assert_eq!(whole, b"aaaabbbbcc");
        // The place is bound in.
        assert!(open_chunk(&key(), FILE, &VERSION, 2, false, ChunkFormat::V2, &middle).is_err());
        assert!(open_chunk(&key(), FILE, &VERSION, 1, true, ChunkFormat::V2, &middle).is_err());
    }

    #[test]
    fn piece_0_is_sealed_again_only_with_the_same_bytes() {
        let first = seal(0, false, b"aaaa", None).unwrap();
        let hash: [u8; 32] = Sha256::digest(b"aaaa").into();
        assert_eq!(seal(0, false, b"aaaa", Some(&hash)).unwrap(), first);
        assert!(matches!(
            seal(0, false, b"aaab", Some(&hash)),
            Err(CoreError::InvalidInput(_))
        ));
        // Any other piece draws its nonce.
        let (one, other) = (
            seal(1, true, b"b", Some(&hash)).unwrap(),
            seal(1, true, b"b", None).unwrap(),
        );
        assert_ne!(one[..12], other[..12]);
        assert_ne!(one[..12], VERSION);
    }

    #[test]
    fn what_no_file_has_is_refused() {
        assert!(seal(0, true, b"", None).is_ok());
        assert!(seal(0, false, b"", None).is_err());
        assert!(seal(1, true, b"", None).is_err());
        let upper = FILE.to_uppercase();
        assert!(seal_version_chunk(&key(), &upper, &VERSION, 0, true, b"a", None).is_err());
    }

    #[test]
    fn a_folder_has_one_id_on_every_device() {
        let master = MasterKey::from_bytes([1; 32]);
        let id = derived_folder_id(&master, "2026-12");
        assert_eq!(id, "3f7ce60e-03f0-46a8-adc4-7d70490b7a3e");
        assert_eq!(item_class(&id).unwrap(), ItemClass::Owner);
        assert_ne!(id, derived_folder_id(&master, "2026-12/1"));
        assert_ne!(id, derived_folder_id(&MasterKey::from_bytes([2; 32]), "2026-12"));
    }
}
