//! The rules of the live socket of the products (`GET /api/v1/live`): what to ask for, how to read a frame, how long
//! silence may last, and what the end of a socket means. No network, clock, timer or random number: the caller brings those.

use serde_json::Value;

use crate::product_keys::is_product_slug;
use crate::retry::rate_limit_wait_ms;

/// The server pings every 30 seconds. A socket on which nothing at all came for this long is dead, pings included.
pub const LIVE_SILENCE_MS: u64 = 75_000;
/// With `idle` the server pings every 4 minutes.
pub const LIVE_SILENCE_IDLE_MS: u64 = 9 * 60_000;
/// A frame has numbers and ids only.
pub const LIVE_MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_PRODUCTS: usize = 6;

/// A connection that stood this long was good: the waiting begins at one second again.
const GOOD_AFTER_MS: u64 = 60_000;
const LONGEST_PAUSE_MS: u64 = 60_000;
/// A 429 that says no time.
const BUSY_SECS: u64 = 60;
const NOT_THERE_MS: u64 = 60 * 60_000;

pub fn live_silence_ms(idle: bool) -> u64 {
    if idle { LIVE_SILENCE_IDLE_MS } else { LIVE_SILENCE_MS }
}

/// The address of the socket: one to six products by their slug, and with `device_id` also the `wake` of that install.
/// None when one of them is not that. The session goes in the `Authorization` header and never in here.
pub fn live_path(products: &[String], device_id: Option<&str>, idle: bool) -> Option<String> {
    if products.is_empty() || products.len() > MAX_PRODUCTS || !products.iter().all(|slug| is_product_slug(slug)) {
        return None;
    }
    let mut path = format!("/api/v1/live?products={}", products.join(","));
    if let Some(device_id) = device_id {
        let device_id = uuid::Uuid::parse_str(device_id).ok()?;
        path.push_str(&format!("&device={}", device_id.hyphenated()));
    }
    if idle {
        path.push_str("&idle=1");
    }
    Some(path)
}

/// What says that `wake` number `seq` was fetched. The one text a client may send.
pub fn live_ack(seq: i64) -> String {
    format!(r#"{{"type":"ack","seq":{seq}}}"#)
}

/// One signal. `Debug` shows its kind alone.
#[derive(Clone, PartialEq)]
pub struct LiveFrame {
    /// `<product or area>.<name>`, or `wake`. One you do not know is nothing to act on.
    pub kind: String,
    /// The numbers and ids that belong to it; `Null` when there are none.
    pub data: Value,
}

impl LiveFrame {
    /// None for a text that is too long, is not JSON or has no type: pass it over.
    pub fn read(text: &str) -> Option<Self> {
        if text.len() > LIVE_MAX_FRAME_BYTES {
            return None;
        }
        let mut frame: Value = serde_json::from_str(text).ok()?;
        let kind = frame.get("type")?.as_str()?.to_owned();
        let data = frame.get_mut("data").map(Value::take).unwrap_or_default();
        Some(Self { kind, data })
    }

    /// What to send once the thing a `wake` stands for was fetched; none for every other signal.
    pub fn ack(&self) -> Option<String> {
        if self.kind != "wake" {
            return None;
        }
        self.data.get("seq")?.as_i64().map(live_ack)
    }
}

impl std::fmt::Debug for LiveFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveFrame")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// What the close code of the server says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveClose {
    /// 4001: the session ended or the account is suspended.
    SessionEnded,
    /// 4002: signals were missed.
    SignalsMissed,
    /// 4003: a newer socket of this install took over.
    Replaced,
    /// 1008: the server did not take what this client sent.
    Refused,
    /// Any other code, or none.
    Broken,
}

impl LiveClose {
    pub fn of(code: Option<u16>) -> Self {
        match code {
            Some(4001) => Self::SessionEnded,
            Some(4002) => Self::SignalsMissed,
            Some(4003) => Self::Replaced,
            Some(1008) => Self::Refused,
            _ => Self::Broken,
        }
    }
}

/// What to do after the end of a socket. Another session always ends the waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveNext {
    /// Connect again after this wait, or sooner when the network changed or the app is used again.
    ComeBack { after_ms: u64 },
    /// Signals were missed: the same, and read everything again.
    ReadAgain { after_ms: u64 },
    /// The server asked for this wait: nothing but another session makes it shorter.
    Wait { after_ms: u64 },
    /// Connect only when the app is used again.
    WhenUsed,
    /// One request (`GET /api/v1/products`) says whether the session still stands, and nothing connects before its answer.
    /// When it stands, connect after this wait. `install_refused`: then it may be the device id that is not of this session
    /// any more, so connect without it until the install is registered again.
    AskWho { after_ms: u64, install_refused: bool },
    /// There is no live socket here for this account. Stop; look again after this wait at the soonest.
    NotThere { after_ms: u64 },
}

/// One connection that is kept open: how often it failed in a row, and what follows from its end.
///
/// `random` is a number from 0 to 999 the caller draws anew each time, so that not every device comes back at once.
#[derive(Debug, Default)]
pub struct LiveRules {
    tries: u32,
}

impl LiveRules {
    /// The socket ended, with the close code of the server when it sent one, after it had been open for `held_ms`; 0 when it
    /// did not open and no answer came either.
    pub fn closed(&mut self, code: Option<u16>, held_ms: u64, random: u32) -> LiveNext {
        self.held(held_ms);
        match LiveClose::of(code) {
            LiveClose::SessionEnded => LiveNext::AskWho {
                after_ms: self.pause(random),
                install_refused: false,
            },
            LiveClose::SignalsMissed => self.read_again(random),
            LiveClose::Replaced => {
                self.tries = 0;
                LiveNext::WhenUsed
            }
            LiveClose::Refused | LiveClose::Broken => LiveNext::ComeBack {
                after_ms: self.pause(random),
            },
        }
    }

    /// Nothing came for longer than the silence that is allowed, and the caller closed the socket itself.
    pub fn silent(&mut self, held_ms: u64, random: u32) -> LiveNext {
        self.held(held_ms);
        self.read_again(random)
    }

    /// The server answered with this HTTP status instead of opening the socket.
    pub fn refused(&mut self, status: u16, retry_after_secs: Option<u64>, random: u32) -> LiveNext {
        match status {
            401 | 403 => LiveNext::AskWho {
                after_ms: self.pause(random),
                install_refused: status == 403,
            },
            404 => LiveNext::NotThere { after_ms: NOT_THERE_MS },
            429 => {
                let after_ms = rate_limit_wait_ms(self.tries, retry_after_secs.or(Some(BUSY_SECS)), random.min(999));
                self.failed();
                LiveNext::Wait { after_ms }
            }
            _ => LiveNext::ComeBack {
                after_ms: self.pause(random),
            },
        }
    }

    /// Another session or another network: what failed before says nothing any more.
    pub fn reset(&mut self) {
        self.tries = 0;
    }

    fn held(&mut self, held_ms: u64) {
        if held_ms >= GOOD_AFTER_MS {
            self.tries = 0;
        }
    }

    /// At once, but not over and over when it keeps happening.
    fn read_again(&mut self, random: u32) -> LiveNext {
        let after_ms = if self.tries == 0 {
            self.tries = 1;
            0
        } else {
            self.pause(random)
        };
        LiveNext::ReadAgain { after_ms }
    }

    /// 1, 2, 4 … 60 seconds, and up to half of that on top.
    fn pause(&mut self, random: u32) -> u64 {
        let wait = (1000_u64 << self.tries).min(LONGEST_PAUSE_MS);
        self.failed();
        wait + wait / 2 * u64::from(random.min(999)) / 999
    }

    /// Six in a row is where the wait stops growing.
    fn failed(&mut self) {
        self.tries = (self.tries + 1).min(6);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_holds_slugs_an_id_and_a_digit() {
        let products = ["example".to_owned(), "chat".to_owned()];
        assert_eq!(
            live_path(&products, None, false).as_deref(),
            Some("/api/v1/live?products=example,chat")
        );
        assert_eq!(
            live_path(&products[..1], Some("0B5C1A52-8F2E-4B55-9A3C-2D7E6F8A9B01"), true).as_deref(),
            Some("/api/v1/live?products=example&device=0b5c1a52-8f2e-4b55-9a3c-2d7e6f8a9b01&idle=1")
        );
        assert_eq!(live_path(&[], None, false), None);
        assert_eq!(live_path(&vec!["chat".to_owned(); 7], None, false), None);
        assert_eq!(live_path(&["chat&x=1".to_owned()], None, false), None);
        assert_eq!(live_path(&products, Some("mine"), false), None);
    }

    #[test]
    fn a_frame_is_read_and_only_a_wake_is_acknowledged() {
        let wake = LiveFrame::read(r#"{"type":"wake","data":{"product":"chat","seq":42},"timestamp":"t"}"#).unwrap();
        assert_eq!(wake.kind, "wake");
        assert_eq!(wake.data["product"], "chat");
        assert_eq!(wake.ack().as_deref(), Some(r#"{"type":"ack","seq":42}"#));
        assert!(!format!("{wake:?}").contains("42"));

        let changed = LiveFrame::read(r#"{"type":"products.changed"}"#).unwrap();
        assert_eq!(changed.data, Value::Null);
        assert_eq!(changed.ack(), None);
        assert_eq!(LiveFrame::read(r#"{"type":"wake","data":{}}"#).unwrap().ack(), None);

        assert_eq!(LiveFrame::read(r#"{"data":{}}"#), None);
        assert_eq!(LiveFrame::read("hello"), None);
        let long = format!(r#"{{"type":"{}"}}"#, "a".repeat(LIVE_MAX_FRAME_BYTES));
        assert_eq!(LiveFrame::read(&long), None);
    }

    #[test]
    fn the_wait_doubles_to_a_minute_and_begins_again_after_a_good_connection() {
        let mut rules = LiveRules::default();
        for wait in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(rules.closed(None, 0, 0), LiveNext::ComeBack { after_ms: wait * 1000 });
        }
        assert_eq!(
            rules.closed(Some(1008), 0, 999),
            LiveNext::ComeBack { after_ms: 90_000 }
        );
        assert_eq!(
            rules.closed(Some(1001), 60_000, 999),
            LiveNext::ComeBack { after_ms: 1500 }
        );
        assert_eq!(rules.refused(503, None, 0), LiveNext::ComeBack { after_ms: 2000 });
        rules.reset();
        assert_eq!(rules.closed(None, 0, 5000), LiveNext::ComeBack { after_ms: 1500 });
    }

    #[test]
    fn each_close_code_has_its_own_answer() {
        let mut rules = LiveRules::default();
        assert_eq!(rules.closed(Some(4002), 10, 0), LiveNext::ReadAgain { after_ms: 0 });
        assert_eq!(rules.closed(Some(4002), 10, 0), LiveNext::ReadAgain { after_ms: 2000 });
        assert_eq!(rules.silent(80_000, 0), LiveNext::ReadAgain { after_ms: 0 });
        assert_eq!(rules.closed(Some(4003), 10, 0), LiveNext::WhenUsed);
        assert_eq!(
            rules.closed(Some(4001), 10, 0),
            LiveNext::AskWho {
                after_ms: 1000,
                install_refused: false
            }
        );
    }

    #[test]
    fn a_refusal_at_opening_has_its_own_answer() {
        let mut rules = LiveRules::default();
        let ask = |after_ms, install_refused| LiveNext::AskWho {
            after_ms,
            install_refused,
        };
        assert_eq!(rules.refused(401, None, 0), ask(1000, false));
        assert_eq!(rules.refused(403, None, 0), ask(2000, true));
        assert_eq!(rules.refused(404, None, 0), LiveNext::NotThere { after_ms: 3_600_000 });
        assert_eq!(rules.refused(429, None, 0), LiveNext::Wait { after_ms: 60_000 });
        assert_eq!(
            rules.refused(429, Some(u64::MAX), 999),
            LiveNext::Wait { after_ms: 374_925 }
        );
        assert_eq!(rules.refused(429, Some(0), 0), LiveNext::Wait { after_ms: 32_000 });
    }
}
