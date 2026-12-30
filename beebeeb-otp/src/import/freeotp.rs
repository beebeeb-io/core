//! The export of FreeOTP+.
//!
//! One JSON object: `tokenOrder` lists the tokens as `issuer:label` in the order the person put them, and one
//! without an issuer as `:label` or as the label alone; `tokens` holds each one. The key is a list of signed bytes: `[-128, 127]`.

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
    issuer_alt: Text,
    label: Text,
    label_alt: Text,
    category: Text,
    categories: Option<Vec<Text>>,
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
    group: Option<String>,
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
        parsed.group_order.extend(token.group.clone());
        FoundCode {
            service: &token.service,
            issuer: &token.issuer,
            account: &token.account,
            group: token.group.clone(),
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
    let (ext, int) = (token.issuer_ext.as_str(), token.issuer_int.as_str());
    let raw_label = token.label.as_str();
    // What the person sees: a name of their own (in files of older versions), else the outer issuer, else the inner one.
    let service = [token.issuer_alt.as_str(), ext, int]
        .into_iter()
        .find(|name| !name.is_empty())
        .unwrap_or("");
    let renamed = token.label_alt.as_str();
    let label = if renamed.is_empty() { raw_label } else { renamed };
    // `tokenOrder` names a token by its inner issuer, else the outer one. Without an issuer it is ":label" or the label
    // alone, by the version of the app.
    let issuer = if int.is_empty() { ext } else { int };
    let place = places
        .get(&format!("{issuer}:{raw_label}"))
        .or_else(|| places.get(raw_label).filter(|_| issuer.is_empty()))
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
        // A code has one group here, so of several categories the first counts.
        group: token
            .categories
            .iter()
            .flatten()
            .map(Text::as_str)
            .chain([token.category.as_str()])
            .find(|name| !name.is_empty())
            .map(str::to_owned),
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
