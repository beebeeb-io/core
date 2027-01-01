//! AES-256-CBC with PKCS#7, for the exports of other apps that are locked with it.

use aes::Aes256;
use cbc::Decryptor;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::OtpError;

const BLOCK_BYTES: usize = 16;
const MAC_BYTES: usize = 32;

/// Opens text that has no check of its own: `WrongPassword` when the padding is wrong, which is all there is to see
/// here. A wrong key gives good padding once in some 250 times, so the caller has to look at the text as well.
/// `Damaged` when a part has the wrong length.
pub(super) fn open_cbc(key: &[u8; 32], iv: &[u8], sealed: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    let mut text = Zeroizing::new(sealed);
    if !whole_blocks(&text) {
        return Err(OtpError::Damaged);
    }
    let cipher = Decryptor::<Aes256>::new_from_slices(key, iv).map_err(|_| OtpError::Damaged)?;
    let length = cipher
        .decrypt_padded_mut::<Pkcs7>(text.as_mut_slice())
        .map_err(|_| OtpError::WrongPassword)?
        .len();
    text.truncate(length);
    Ok(text)
}

/// Checks HMAC-SHA256 over the IV and the sealed bytes in constant time, and opens them only when it is right.
/// `WrongPassword` when it is not, `Damaged` when a part has the wrong length or the padding is wrong after all.
pub(super) fn open_cbc_checked(
    key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8],
    sealed: Vec<u8>,
    mac: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    if iv.len() != BLOCK_BYTES || mac.len() != MAC_BYTES || !whole_blocks(&sealed) {
        return Err(OtpError::Damaged);
    }
    let mut check = Hmac::<Sha256>::new_from_slice(mac_key).map_err(|_| OtpError::Damaged)?;
    check.update(iv);
    check.update(&sealed);
    check.verify_slice(mac).map_err(|_| OtpError::WrongPassword)?;
    open_cbc(key, iv, sealed).map_err(|_| OtpError::Damaged)
}

/// PKCS#7 always adds something, so there is at least one block.
fn whole_blocks(sealed: &[u8]) -> bool {
    !sealed.is_empty() && sealed.len().is_multiple_of(BLOCK_BYTES)
}
