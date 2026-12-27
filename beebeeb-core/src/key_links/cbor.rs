//! The little CBOR the sealed rows need: maps with text keys, in definite lengths and with the shortest numbers.

use zeroize::Zeroizing;

const UINT: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const MAP: u8 = 5;
/// Maps and lists in each other; more is no row of ours.
const DEPTH: u8 = 4;

/// Writes a map: [`Self::map`] with the number of keys, then each key with its value.
pub(super) struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// With room for `size` bytes, so that a buffer with keys in it does not move.
    pub(super) fn new(size: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(size)))
    }

    pub(super) fn map(&mut self, keys: u64) {
        self.head(MAP, keys);
    }

    pub(super) fn key(&mut self, key: &str) {
        self.head(TEXT, key.len() as u64);
        self.0.extend_from_slice(key.as_bytes());
    }

    pub(super) fn uint(&mut self, key: &str, value: u64) {
        self.key(key);
        self.head(UINT, value);
    }

    pub(super) fn text(&mut self, key: &str, value: &str) {
        self.key(key);
        self.key(value);
    }

    pub(super) fn bytes(&mut self, key: &str, value: &[u8]) {
        self.key(key);
        self.head(BYTES, value.len() as u64);
        self.0.extend_from_slice(value);
    }

    pub(super) fn bool(&mut self, key: &str, value: bool) {
        self.key(key);
        self.0.push(if value { 0xf5 } else { 0xf4 });
    }

    pub(super) fn done(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        let bytes = value.to_be_bytes();
        let (info, from) = match value {
            0..=23 => (value as u8, 8),
            24..=0xff => (24, 7),
            0x100..=0xffff => (25, 6),
            0x1_0000..=0xffff_ffff => (26, 4),
            _ => (27, 0),
        };
        self.0.push(major | info);
        self.0.extend_from_slice(&bytes[from..]);
    }
}

enum Value<'a> {
    Uint(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Bool(bool),
    Map(Fields<'a>),
    /// Well formed, and nothing that a row of ours has.
    Other,
}

/// A map that was read.
pub(super) struct Fields<'a>(Vec<(&'a str, Value<'a>)>);

impl<'a> Fields<'a> {
    /// `None` when this is anything else than one map and nothing behind it.
    pub(super) fn read(mut bytes: &'a [u8]) -> Option<Self> {
        match value(&mut bytes, DEPTH)? {
            Value::Map(fields) if bytes.is_empty() => Some(fields),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Value<'a>> {
        self.0.iter().find(|(known, _)| *known == key).map(|(_, value)| value)
    }

    pub(super) fn uint(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            Value::Uint(value) => Some(*value),
            _ => None,
        }
    }

    pub(super) fn text(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::Text(value) => Some((*value).to_owned()),
            _ => None,
        }
    }

    pub(super) fn bytes<const N: usize>(&self, key: &str) -> Option<[u8; N]> {
        match self.get(key)? {
            Value::Bytes(value) => (*value).try_into().ok(),
            _ => None,
        }
    }

    pub(super) fn bool(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(super) fn map(&self, key: &str) -> Option<&Fields<'a>> {
        match self.get(key)? {
            Value::Map(fields) => Some(fields),
            _ => None,
        }
    }
}

fn take<'a>(rest: &mut &'a [u8], count: u64) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(usize::try_from(count).ok()?)?;
    *rest = tail;
    Some(head)
}

fn value<'a>(rest: &mut &'a [u8], depth: u8) -> Option<Value<'a>> {
    let first = take(rest, 1)?[0];
    let (major, info) = (first >> 5, first & 0x1f);
    if major == 7 {
        return match info {
            20 | 21 => Some(Value::Bool(info == 21)),
            22 => Some(Value::Other),
            // A number with a point in 2, 4 or 8 bytes.
            25..=27 => take(rest, 1 << (info - 24)).map(|_| Value::Other),
            _ => None,
        };
    }
    let count = match info {
        0..=23 => u64::from(info),
        24..=27 => {
            let least = [24, 0x100, 0x1_0000, 0x1_0000_0000][usize::from(info - 24)];
            let count = take(rest, 1 << (info - 24))?
                .iter()
                .fold(0u64, |count, byte| (count << 8) | u64::from(*byte));
            // Only the shortest form.
            (count >= least).then_some(count)?
        }
        _ => return None,
    };
    match major {
        UINT => Some(Value::Uint(count)),
        1 => Some(Value::Other),
        BYTES => take(rest, count).map(Value::Bytes),
        TEXT => std::str::from_utf8(take(rest, count)?).ok().map(Value::Text),
        4 | MAP if depth == 0 => None,
        4 => {
            for _ in 0..count {
                value(rest, depth - 1)?;
            }
            Some(Value::Other)
        }
        MAP => {
            let mut fields = Fields(Vec::new());
            for _ in 0..count {
                let Value::Text(key) = value(rest, depth - 1)? else {
                    return None;
                };
                if fields.get(key).is_some() {
                    return None;
                }
                fields.0.push((key, value(rest, depth - 1)?));
            }
            Some(Value::Map(fields))
        }
        _ => None,
    }
}
