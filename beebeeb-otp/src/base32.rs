//! Base32 (RFC 4648) for setup keys.

use zeroize::Zeroizing;

use crate::OtpError;

/// The longest setup key in bytes.
pub const MAX_SECRET_BYTES: usize = 1024;
/// The longest text that is looked at: spaces and dashes included.
const MAX_TEXT_BYTES: usize = 8 * 1024;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Reads a setup key. Lower case, white space, dashes and `=` at the end are fine; anything else is `BadKey`.
/// Bits left over at the end are dropped, as services do hand out keys of an odd length.
pub fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, OtpError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(OtpError::BadKey);
    }
    // The full size up front: a vector that grows leaves copies of the key behind.
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8 + 1));
    let (mut buffer, mut bits, mut padded) = (0u32, 0u32, false);
    for c in text.chars() {
        if c.is_whitespace() || matches!(c, '-' | '\u{2010}'..='\u{2014}') {
            continue;
        }
        if c == '=' {
            padded = true;
            continue;
        }
        let value = match c.to_ascii_uppercase() {
            _ if padded => return Err(OtpError::BadKey),
            c @ 'A'..='Z' => u32::from(c) - u32::from('A'),
            c @ '2'..='7' => u32::from(c) - u32::from('2') + 26,
            _ => return Err(OtpError::BadKey),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if out.is_empty() || out.len() > MAX_SECRET_BYTES {
        return Err(OtpError::BadKey);
    }
    Ok(out)
}

/// Capitals, without padding.
pub fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The key as a person reads it: groups of four with a space between them.
pub fn encode_in_groups(bytes: &[u8]) -> Zeroizing<String> {
    let plain = encode(bytes);
    let mut out = Zeroizing::new(String::with_capacity(plain.len() + plain.len() / 4 + 1));
    for (index, c) in plain.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}
