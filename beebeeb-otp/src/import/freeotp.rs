//! The export of FreeOTP+.
//!
//! One JSON object: `tokenOrder` lists the tokens as `issuer:label` in the order the person put them; `tokens` holds
//! each one. The key is a list of signed bytes: `[-128, 127]`.

use std::collections::HashMap;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::aegis::{FoundCode, Text, from_json, json_start, mentions};
use super::Parsed;
use crate::OtpError;
use crate::base32;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Export {
    token_order: Option<Vec<Text>>,
    tokens: Option<Vec<Token>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Token {
    #[serde(rename = "type")]
    kind: Text,
    algo: Text,
    digits: Text,
    period: Text,
    counter: Text,
    secret: Option<Vec<Text>>,
    issuer_ext: Text,
    issuer_int: Text,
    label: Text,
}

/// One token with its texts of our own, so that the code can borrow them while it is added.
struct Owned {
    place: usize,
    service: Zeroizing<String>,
    issuer: Zeroizing<String>,
    account: Zeroizing<String>,
    kind: Zeroizing<String>,
    secret: Zeroizing<String>,
    algorithm: Zeroizing<String>,
    digits: Zeroizing<String>,
    period: Zeroizing<String>,
    counter: Zeroizing<String>,
}

pub(crate) fn sniff(bytes: &[u8]) -> bool {
    json_start(bytes).starts_with(b"{") && mentions(bytes, "tokenOrder") && mentions(bytes, "tokens")
}

pub(crate) fn read(bytes: &[u8], _password: Option<&str>) -> Result<Parsed, OtpError> {
    let export: Export = from_json(bytes)?;
    let tokens = export.tokens.ok_or(OtpError::Damaged)?;
    let mut places: HashMap<String, usize> = HashMap::new();
    if let Some(order) = &export.token_order {
        for (index, name) in order.iter().enumerate() {
            places.entry(name.as_str().to_owned()).or_insert(index);
        }
    }
    let mut owned: Vec<Owned> = tokens.iter().map(|token| own(token, &places)).collect();
    owned.sort_by_key(|token| token.place);
    let mut parsed = Parsed::default();
    for token in &owned {
        FoundCode {
            service: &token.service,
            issuer: &token.issuer,
            account: &token.account,
            kind: &token.kind,
            secret: &token.secret,
            algorithm: &token.algorithm,
            digits: &token.digits,
            period: &token.period,
            counter: &token.counter,
            ..FoundCode::default()
        }
        .add_to(&mut parsed);
    }
    Ok(parsed)
}

fn own(token: &Token, places: &HashMap<String, usize>) -> Owned {
    // The service is the issuer the person sees; the inner one is used when that is empty.
    let ext = token.issuer_ext.as_str();
    let service = if ext.is_empty() {
        token.issuer_int.as_str()
    } else {
        ext
    };
    let label = token.label.as_str();
    let place = places
        .get(&format!("{service}:{label}"))
        .copied()
        .unwrap_or(usize::MAX);
    Owned {
        place,
        service: Zeroizing::new(service.to_owned()),
        issuer: Zeroizing::new(String::new()),
        account: Zeroizing::new(label.to_owned()),
        // Steam's own tokens are the only ones FreeOTP+ marks as Steam.
        kind: Zeroizing::new(if ext.eq_ignore_ascii_case("steam") {
            "steam".to_owned()
        } else if token.kind.as_str().is_empty() {
            "totp".to_owned()
        } else {
            token.kind.as_str().to_owned()
        }),
        secret: key_text(token.secret.as_deref()),
        algorithm: Zeroizing::new(token.algo.as_str().to_owned()),
        digits: Zeroizing::new(token.digits.as_str().to_owned()),
        period: Zeroizing::new(token.period.as_str().to_owned()),
        counter: Zeroizing::new(token.counter.as_str().to_owned()),
    }
}

/// The key as base32. A part that is no byte is no key of this token: a text that is no base32 makes it skipped as a
/// bad key, while the rest of the file is read.
fn key_text(secret: Option<&[Text]>) -> Zeroizing<String> {
    let Some(list) = secret else {
        return Zeroizing::new(String::new());
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(list.len()));
    for part in list {
        match part.number::<i64>() {
            Some(number) if (-128..=127).contains(&number) => bytes.push(number as i8 as u8),
            _ => return Zeroizing::new("!".to_owned()),
        }
    }
    if bytes.is_empty() {
        return Zeroizing::new(String::new());
    }
    base32::encode(&bytes)
}
