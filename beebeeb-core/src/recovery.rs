use beebeeb_types::RECOVERY_WORD_COUNT;
use bip39::Mnemonic;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::kdf::MasterKey;

/// Fixed salt used when deriving a master key from recovery-phrase entropy.
// NB: trailing "x" is a historical artifact — do not change without migration,
// existing master keys depend on this exact salt.
pub(crate) const RECOVERY_SALT: &[u8] = b"beebeeb-recovery-v1x";

/// Generate a new master key: 12 BIP39 words, and the 256-bit key derived from them.
///
/// The 12 words ARE the master secret. The 128 bits of entropy backing
/// the mnemonic are fed through Argon2id to produce a 32-byte master key.
/// Clients keep that key in their platform key store; the server has no copy
/// encrypted with the password. The password authenticates account access but
/// does not derive or wrap this recovery-phrase-derived key.
pub fn generate_recovery_phrase() -> Result<(String, MasterKey), CoreError> {
    let mnemonic = Mnemonic::generate_in_with(&mut OsRng, bip39::Language::English, RECOVERY_WORD_COUNT)
        .map_err(|e| CoreError::Kdf(format!("mnemonic generation failed: {e}")))?;

    // The 128 bits of entropy backing the mnemonic are key-adjacent material:
    // they derive the master key. Wrap in `Zeroizing` so the buffer is wiped on
    // Drop along EVERY path (success, the `?` early-return below) — no leftover
    // key-adjacent bytes linger in memory.
    let entropy = Zeroizing::new(mnemonic.to_entropy());
    let mk = derive_key_from_entropy(&entropy)?;

    Ok((mnemonic.to_string(), mk))
}

/// Recover the derived key from the 12 words of a master key.
///
/// Returns [`CoreError::InvalidRecoveryPhrase`] if the phrase is malformed or
/// has an invalid checksum.
pub fn recover_from_phrase(phrase: &str) -> Result<MasterKey, CoreError> {
    if count_words(phrase) != RECOVERY_WORD_COUNT {
        return Err(CoreError::InvalidRecoveryPhrase);
    }
    let mnemonic: Mnemonic = phrase.parse().map_err(|_| CoreError::InvalidRecoveryPhrase)?;

    // Same rationale as `generate_recovery_phrase`: this entropy is the master
    // secret. `Zeroizing` wipes it on Drop on both the Ok and Err paths of
    // `derive_key_from_entropy` so no key-adjacent bytes survive.
    let entropy = Zeroizing::new(mnemonic.to_entropy());
    derive_key_from_entropy(&entropy)
}

/// Normalize the 12 words of a master key the way the clients do: trim, lowercase, and
/// collapse every run of Unicode whitespace — spaces, tabs, newlines, and the
/// non-breaking (U+00A0) / ideographic (U+3000) spaces an iPad IME can insert
/// — to a single ASCII space.
///
/// This is the one split rule behind the paste and counter UIs. It validates
/// neither the words nor the checksum, and it does not change
/// [`recover_from_phrase`].
///
/// The result is a recovery-phrase candidate, so it is wiped on drop like the
/// entropy it will be parsed into.
pub fn normalize_phrase(input: &str) -> Zeroizing<String> {
    // Lowercasing can grow a char (U+0130 İ: 2 bytes -> 3 bytes), and a
    // reallocation would free the old, unwiped copy of a secret phrase. Three
    // bytes per input byte is the worst case for Unicode lowercase (1→1,
    // 2→3, 3→3, 4→4), so this capacity can never be exceeded.
    let mut normalized = String::with_capacity(input.len().saturating_mul(3));
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !normalized.is_empty() && !normalized.ends_with(' ') {
                normalized.push(' ');
            }
        } else {
            normalized.extend(ch.to_lowercase());
        }
    }
    if normalized.ends_with(' ') {
        normalized.pop();
    }
    Zeroizing::new(normalized)
}

/// The individual words of a (possibly messy) phrase, after
/// [`normalize_phrase`]. Empty input yields an empty list, never `[""]`.
///
/// Each word is wiped on drop: partial phrases are just as sensitive as the
/// complete one.
pub fn split_phrase(input: &str) -> Vec<Zeroizing<String>> {
    let normalized = normalize_phrase(input);
    if normalized.is_empty() {
        return Vec::new();
    }
    normalized
        .split(' ')
        .map(|word| Zeroizing::new(word.to_string()))
        .collect()
}

/// Whether the text is one whole word of the list the 12 words come from, read as
/// [`normalize_phrase`] reads it.
pub fn is_phrase_word(input: &str) -> bool {
    bip39::Language::English.find_word(&normalize_phrase(input)).is_some()
}

/// Count the whitespace-separated runs directly, without materialising the
/// normalised phrase (lowercasing and collapsing never changes word counts).
fn count_words(input: &str) -> usize {
    let mut words = 0;
    let mut in_word = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            in_word = false;
        } else if !in_word {
            words += 1;
            in_word = true;
        }
    }
    words
}

/// How many words the phrase has after normalisation (0 for empty input).
pub fn phrase_word_count(input: &str) -> usize {
    count_words(input)
}

/// Whether the phrase has exactly [`RECOVERY_WORD_COUNT`] words.
pub fn phrase_is_complete(input: &str) -> bool {
    phrase_word_count(input) == RECOVERY_WORD_COUNT
}

/// Progress for the UI: `(words entered, words required)`.
pub fn phrase_progress(input: &str) -> (usize, usize) {
    (phrase_word_count(input), RECOVERY_WORD_COUNT)
}

fn derive_key_from_entropy(entropy: &[u8]) -> Result<MasterKey, CoreError> {
    use argon2::{Algorithm, Argon2, Params, Version};

    let params =
        Params::new(256 * 1024, 4, 2, Some(32)).map_err(|e| CoreError::Kdf(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(entropy, RECOVERY_SALT, &mut *output)
        .map_err(|e| CoreError::Kdf(format!("argon2 hashing failed: {e}")))?;

    Ok(MasterKey::from_zeroizing(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_phrase_roundtrip() {
        let (phrase, original_key) = generate_recovery_phrase().unwrap();

        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(
            words.len(),
            RECOVERY_WORD_COUNT,
            "phrase must be {RECOVERY_WORD_COUNT} words"
        );

        let recovered_key = recover_from_phrase(&phrase).unwrap();
        assert_eq!(original_key.as_bytes(), recovered_key.as_bytes());
    }

    #[test]
    fn invalid_phrase_returns_error() {
        let result = recover_from_phrase("not a valid master key at all");
        assert!(result.is_err());
    }

    #[test]
    fn wrong_word_count_returns_error() {
        let result = recover_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        );
        assert!(result.is_err());
    }

    #[test]
    fn valid_twenty_four_word_phrase_is_rejected() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        assert!(phrase.parse::<Mnemonic>().is_ok(), "fixture must be valid BIP39");
        assert!(recover_from_phrase(phrase).is_err());
    }

    #[test]
    fn each_generation_produces_unique_phrase() {
        let (phrase1, _) = generate_recovery_phrase().unwrap();
        let (phrase2, _) = generate_recovery_phrase().unwrap();
        assert_ne!(phrase1, phrase2, "two generated phrases should differ");
    }

    #[test]
    fn known_phrase_deterministic() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mk1 = recover_from_phrase(phrase).unwrap();
        let mk2 = recover_from_phrase(phrase).unwrap();
        assert_eq!(mk1.as_bytes(), mk2.as_bytes());
    }

    #[test]
    fn a_phrase_word_is_one_whole_word_of_the_list() {
        for word in ["abandon", " Abandon\n", "ZOO", "\u{a0}about\u{3000}"] {
            assert!(is_phrase_word(word), "{word:?}");
        }
        for word in ["", " ", "aband", "abandonn", "abandon about", "beebeeb"] {
            assert!(!is_phrase_word(word), "{word:?}");
        }
    }

    #[test]
    fn empty_phrase_returns_error() {
        let result = recover_from_phrase("");
        assert!(result.is_err());
    }

    /// Entropy hygiene: wrapping the BIP39 entropy in `Zeroizing` must not change
    /// behaviour — generate and recover must still produce the identical master
    /// key. (The zeroize-on-Drop property itself is a memory invariant that
    /// cannot be observed from safe Rust without reading freed memory; this test
    /// pins the round-trip so a future refactor of the wrapper can't silently
    /// break key derivation.)
    #[test]
    fn normalize_phrase_capacity_never_reallocates() {
        // U+0130 (İ) is 2 UTF-8 bytes and lowercases to 3 bytes (`i` + U+0307).
        // The buffer must reserve that growth up front: a reallocation would
        // free the old, unwiped copy of a secret phrase.
        let input = "İİİİİİİİİİİİ";
        let normalized = normalize_phrase(input);
        assert_eq!(normalized.len(), input.len() * 3 / 2, "each 2-byte İ becomes 3 bytes");
        assert_eq!(
            normalized.capacity(),
            input.len() * 3,
            "capacity reserved for the largest possible lowercase growth; no reallocation"
        );
    }

    #[test]
    fn entropy_zeroizing_preserves_roundtrip() {
        // Argon2id at 256 MiB is expensive in debug; a few iterations suffice to
        // pin the invariant without making the suite crawl.
        for _ in 0..3 {
            let (phrase, original_key) = generate_recovery_phrase().unwrap();
            let recovered_key = recover_from_phrase(&phrase).unwrap();
            assert_eq!(
                original_key.as_bytes(),
                recovered_key.as_bytes(),
                "zeroizing the entropy buffer must not affect derived key"
            );
        }
    }
}
