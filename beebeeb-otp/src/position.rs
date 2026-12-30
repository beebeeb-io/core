//! Positions in a list as text: between two positions there is always room for another one, so moving one code
//! changes one record. A position is a whole part of a length its first letter tells ("a0", "b00", "Zz"), and a
//! fraction in base 62. Plain text order is the order of the list.

const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const FIRST: &str = "a0";
/// Longer positions come from someone who plays tricks, or from very many moves to the same place.
const MAX_LEN: usize = 200;

/// A position between two others; `None` as a side is the start or the end of the list.
/// Gives `None` when that cannot be: the two are equal or the wrong way round, one of them is not a position of ours,
/// or it would become too long. Give the whole list new positions with `keys` then.
pub fn key_between(after: Option<&str>, before: Option<&str>) -> Option<String> {
    if [after, before].into_iter().flatten().any(|key| !is_valid(key)) {
        return None;
    }
    let key = match (after, before) {
        (None, None) => FIRST.to_owned(),
        (None, Some(before)) => {
            let (whole, fraction) = split(before)?;
            if !fraction.is_empty() && !is_smallest(whole) {
                whole.to_owned()
            } else if fraction.is_empty() {
                let lower = step_down(whole)?;
                // The smallest whole part is no position by itself.
                if is_smallest(&lower) {
                    lower + &middle("", None)
                } else {
                    lower
                }
            } else {
                whole.to_owned() + &middle("", Some(fraction))
            }
        }
        (Some(after), None) => {
            let (whole, fraction) = split(after)?;
            step_up(whole).unwrap_or_else(|| whole.to_owned() + &middle(fraction, None))
        }
        (Some(after), Some(before)) => {
            if after >= before {
                return None;
            }
            let (whole, fraction) = split(after)?;
            let (whole_before, fraction_before) = split(before)?;
            if whole == whole_before {
                whole.to_owned() + &middle(fraction, Some(fraction_before))
            } else {
                match step_up(whole) {
                    Some(next) if next.as_str() < before => next,
                    _ => whole.to_owned() + &middle(fraction, None),
                }
            }
        }
    };
    (key.len() <= MAX_LEN).then_some(key)
}

/// New positions for a whole list, in order.
pub fn keys(count: usize) -> Vec<String> {
    std::iter::successors(Some(FIRST.to_owned()), |last| step_up(last))
        .take(count)
        .collect()
}

fn is_valid(key: &str) -> bool {
    key.len() <= MAX_LEN
        && key.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && !is_smallest(key)
        && split(key).is_some_and(|(_, fraction)| !fraction.ends_with('0'))
}

fn is_smallest(key: &str) -> bool {
    key.len() == 27 && key.starts_with('A') && key.bytes().skip(1).all(|byte| byte == b'0')
}

/// The whole part and the fraction.
fn split(key: &str) -> Option<(&str, &str)> {
    let length = match *key.as_bytes().first()? {
        head @ b'a'..=b'z' => usize::from(head - b'a') + 2,
        head @ b'A'..=b'Z' => usize::from(b'Z' - head) + 2,
        _ => return None,
    };
    key.split_at_checked(length)
}

fn value(digit: u8) -> usize {
    DIGITS.iter().position(|known| *known == digit).unwrap_or(0)
}

fn digit(value: usize) -> char {
    char::from(DIGITS[value.min(DIGITS.len() - 1)])
}

/// The next whole part; `None` at the very end.
fn step_up(whole: &str) -> Option<String> {
    let (&head, digits) = whole.as_bytes().split_first()?;
    let mut digits = digits.to_vec();
    for place in digits.iter_mut().rev() {
        if *place != b'z' {
            *place = DIGITS[value(*place) + 1];
            return Some(join(head, &digits));
        }
        *place = b'0';
    }
    match head {
        b'Z' => Some(FIRST.to_owned()),
        b'z' => None,
        // Whole parts from "a" up get longer, those before it shorter.
        _ => {
            if head >= b'a' {
                digits.push(b'0');
            } else {
                digits.pop();
            }
            Some(join(head + 1, &digits))
        }
    }
}

/// The whole part before; `None` at the very start.
fn step_down(whole: &str) -> Option<String> {
    let (&head, digits) = whole.as_bytes().split_first()?;
    let mut digits = digits.to_vec();
    for place in digits.iter_mut().rev() {
        if *place != b'0' {
            *place = DIGITS[value(*place).saturating_sub(1)];
            return Some(join(head, &digits));
        }
        *place = b'z';
    }
    match head {
        b'a' => Some("Zz".to_owned()),
        b'A' => None,
        _ => {
            if head <= b'Z' {
                digits.push(b'z');
            } else {
                digits.pop();
            }
            Some(join(head - 1, &digits))
        }
    }
}

fn join(head: u8, digits: &[u8]) -> String {
    std::iter::once(head)
        .chain(digits.iter().copied())
        .map(char::from)
        .collect()
}

/// A fraction between two others, without a zero at the end. `low` is below `high`; no `high` means 1.
fn middle(low: &str, high: Option<&str>) -> String {
    let (mut low, mut high) = (low.as_bytes(), high.map(str::as_bytes));
    let mut out = String::new();
    loop {
        let from = low.first().map_or(0, |digit| value(*digit));
        let to = high.map_or(DIGITS.len(), |high| high.first().map_or(0, |digit| value(*digit)));
        if to > from + 1 {
            out.push(digit((from + to).div_ceil(2)));
            return out;
        }
        out.push(digit(from));
        low = low.get(1..).unwrap_or_default();
        high = match high {
            // The same digit: the room is further on, still under `high`.
            Some(high) if to == from && high.len() > 1 => Some(&high[1..]),
            // One apart: anything after `low` is below `high`.
            _ => None,
        };
    }
}
