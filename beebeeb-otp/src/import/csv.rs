//! CSV, for the exports of other apps.

use zeroize::Zeroizing;

use crate::OtpError;

/// A field of a CSV record: a part of the file when it had no quotes, or the unquoted text; `Dropped` for a
/// column that is not read, so that its text never becomes a value in our memory.
pub(super) enum Field<'a> {
    Borrowed(&'a str),
    Owned(Zeroizing<String>),
    Dropped,
}

impl Field<'_> {
    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text.as_str(),
            Self::Dropped => "",
        }
    }
}

/// A small CSV reader: commas, quotes, doubled quotes and line breaks inside quotes. `Damaged` when a quote is
/// not closed, a quote stands in a plain field, or a character follows a closing quote.
pub(super) struct Csv<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) at: usize,
}

impl<'a> Csv<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        Self { bytes, at: 0 }
    }

    /// The bytes up to the end of the line, or `None` after the last. Between `\r` and `\n` there is an empty line.
    pub(super) fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.bytes.get(self.at..).filter(|rest| !rest.is_empty())?;
        let end = rest
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(rest.len());
        self.at += end + 1;
        rest.get(..end)
    }

    /// One record, or `None` after the last. Fields for which `keep` is false are checked and left out. A record
    /// with more than `max` fields is `Damaged` before another one is made.
    pub(super) fn record(
        &mut self,
        keep: &impl Fn(usize) -> bool,
        max: usize,
    ) -> Result<Option<Vec<Field<'a>>>, OtpError> {
        if self.at >= self.bytes.len() {
            return Ok(None);
        }
        let mut fields = Vec::new();
        loop {
            if fields.len() >= max {
                return Err(OtpError::Damaged);
            }
            let field = self.field(keep(fields.len()))?;
            fields.push(field);
            match self.bytes.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b'\r') => {
                    self.at += 1;
                    if self.bytes.get(self.at) == Some(&b'\n') {
                        self.at += 1;
                    }
                    break;
                }
                Some(b'\n') => {
                    self.at += 1;
                    break;
                }
                None => break,
                Some(_) => return Err(OtpError::Damaged),
            }
        }
        Ok(Some(fields))
    }

    fn field(&mut self, keep: bool) -> Result<Field<'a>, OtpError> {
        let bytes: &'a [u8] = self.bytes;
        if bytes.get(self.at) == Some(&b'"') {
            self.at += 1;
            // The full size up front: a vector that grows leaves copies of a key behind.
            let size = if keep { quoted_len(bytes, self.at) } else { 0 };
            let mut text = Zeroizing::new(Vec::with_capacity(size));
            loop {
                let Some(&byte) = bytes.get(self.at) else {
                    return Err(OtpError::Damaged);
                };
                self.at += 1;
                if byte == b'"' {
                    if bytes.get(self.at) == Some(&b'"') {
                        self.at += 1;
                        if keep {
                            text.push(b'"');
                        }
                    } else {
                        match bytes.get(self.at) {
                            None | Some(b',' | b'\r' | b'\n') => break,
                            _ => return Err(OtpError::Damaged),
                        }
                    }
                } else if keep {
                    text.push(byte);
                }
            }
            if !keep {
                return Ok(Field::Dropped);
            }
            return match String::from_utf8(std::mem::take(&mut *text)) {
                Ok(value) => Ok(Field::Owned(Zeroizing::new(value))),
                Err(error) => {
                    drop(Zeroizing::new(error.into_bytes()));
                    Err(OtpError::Damaged)
                }
            };
        }
        let start = self.at;
        while let Some(&byte) = bytes.get(self.at) {
            match byte {
                b',' | b'\r' | b'\n' => break,
                b'"' => return Err(OtpError::Damaged),
                _ => self.at += 1,
            }
        }
        if !keep {
            return Ok(Field::Dropped);
        }
        let slice = bytes.get(start..self.at).ok_or(OtpError::Damaged)?;
        let text = std::str::from_utf8(slice).map_err(|_| OtpError::Damaged)?;
        Ok(Field::Borrowed(text))
    }
}

/// The bytes from `start` to the quote that closes the field, doubled quotes counted as two.
fn quoted_len(bytes: &[u8], start: usize) -> usize {
    let mut at = start;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'"' {
            if bytes.get(at + 1) != Some(&b'"') {
                break;
            }
            at += 1;
        }
        at += 1;
    }
    at - start
}
