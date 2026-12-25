//! What a transfer's QR holds and what a person types: the six digits of the server's
//! `fallback_code`. The QR is the bare digits, which every client that scans one reads.

/// The text to show as the QR; `None` when `code` is not six digits.
pub fn linking_payload(code: &str) -> Option<String> {
    six_digits(code)
}

/// The six digits in a scanned or typed text: bare (spaces and dashes allowed), a JSON object
/// with `code`, `fallback_code` or `fallbackCode`, or a link with `?code=` or `?fallback_code=`.
/// Nothing else: digits picked out of any other text (a device-link QR) are not a code.
pub fn parse_linking_payload(scanned: &str) -> Option<String> {
    let text = scanned.trim();
    if let Ok(serde_json::Value::Object(o)) = serde_json::from_str(text) {
        return ["fallback_code", "fallbackCode", "code"]
            .iter()
            .find_map(|k| o.get(*k))
            .and_then(|v| v.as_str())
            .and_then(six_digits);
    }
    if let Some((_, query)) = text.split_once('?') {
        return query
            .split('#')
            .next()?
            .split('&')
            .find_map(|p| p.strip_prefix("code=").or_else(|| p.strip_prefix("fallback_code=")))
            .and_then(six_digits);
    }
    six_digits(text)
}

fn six_digits(text: &str) -> Option<String> {
    let digits: String = text.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}
