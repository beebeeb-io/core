//! The rules of the live socket (`beebeeb_core::live_rules`) for an app that has its own socket. Thin: it only converts, and
//! it knows no network, clock or timer.
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use beebeeb_core::live_rules::{self as live, LIVE_MAX_FRAME_BYTES, LiveFrame, LiveNext};

/// The socket to open. The session goes in the `Authorization` header and never in the address.
#[derive(Debug, uniffi::Record)]
pub struct LiveRequestFfi {
    pub path: String,
    /// When nothing at all came for this long, pings included, the socket is dead: close it and tell
    /// [`LiveRules::silent`]. The time the device slept counts.
    pub silence_ms: u64,
    pub longest_frame_bytes: u32,
}

/// One signal.
#[derive(uniffi::Record)]
pub struct LiveFrameFfi {
    /// `<product or area>.<name>`, or `wake`. One you do not know: do nothing.
    pub kind: String,
    /// A JSON object with the numbers and ids that belong to it; `{}` when there are none.
    pub data_json: String,
    /// On a `wake`: the text to send after fetching what it stands for, over a socket of the same install and account.
    pub ack_text: Option<String>,
}

/// What to do after the end of a socket. Another session always ends the waiting.
#[derive(Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LiveNextFfi {
    /// Connect again after this wait, or sooner when the network changed or the app is used again.
    ComeBack { after_ms: u64 },
    /// Signals were missed: the same, and read everything again.
    ReadAgain { after_ms: u64 },
    /// The server asked for this wait: nothing but another session makes it shorter.
    Wait { after_ms: u64 },
    /// Connect only when the app is used again.
    WhenUsed,
    /// Ask `GET /api/v1/products` whether the session still stands; nothing connects before its answer. When it stands,
    /// connect after this wait. `install_refused`: then without the device id, until the install is registered again.
    AskWho { after_ms: u64, install_refused: bool },
    /// There is no live socket here for this account. Stop; look again after this wait at the soonest.
    NotThere { after_ms: u64 },
}

impl From<LiveNext> for LiveNextFfi {
    fn from(next: LiveNext) -> Self {
        match next {
            LiveNext::ComeBack { after_ms } => Self::ComeBack { after_ms },
            LiveNext::ReadAgain { after_ms } => Self::ReadAgain { after_ms },
            LiveNext::Wait { after_ms } => Self::Wait { after_ms },
            LiveNext::WhenUsed => Self::WhenUsed,
            LiveNext::AskWho {
                after_ms,
                install_refused,
            } => Self::AskWho {
                after_ms,
                install_refused,
            },
            LiveNext::NotThere { after_ms } => Self::NotThere { after_ms },
        }
    }
}

/// The rules for one connection that is kept open. Keep it for as long as that lasts: it counts the failures in a row.
///
/// `random` is a number from 0 to 999, drawn anew for each call. `held_ms` is how long the socket had been open, 0 when it
/// never opened.
#[derive(uniffi::Object)]
pub struct LiveRules {
    inner: Mutex<live::LiveRules>,
}

impl LiveRules {
    fn rules(&self) -> MutexGuard<'_, live::LiveRules> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[uniffi::export]
impl LiveRules {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::default(),
        })
    }

    /// The socket for one to six products by their slug. `device_id`: the server's id of this install, which turns on its
    /// `wake`. `idle`: for a phone in the background, the server pings seldom. Nil when a slug or the id is not one.
    pub fn request(&self, products: Vec<String>, device_id: Option<String>, idle: bool) -> Option<LiveRequestFfi> {
        Some(LiveRequestFfi {
            path: live::live_path(&products, device_id.as_deref(), idle)?,
            silence_ms: live::live_silence_ms(idle),
            longest_frame_bytes: LIVE_MAX_FRAME_BYTES as u32,
        })
    }

    /// Nil for a text that is no signal: pass it over.
    pub fn read_frame(&self, text: String) -> Option<LiveFrameFfi> {
        let frame = LiveFrame::read(&text)?;
        let ack_text = frame.ack();
        let data_json = if frame.data.is_object() {
            frame.data.to_string()
        } else {
            "{}".to_owned()
        };
        Some(LiveFrameFfi {
            kind: frame.kind,
            data_json,
            ack_text,
        })
    }

    /// The socket ended, or could not be opened and no answer came either. `close_code`: the one of the server, nil without one.
    pub fn closed(&self, close_code: Option<u16>, held_ms: u64, random: u32) -> LiveNextFfi {
        self.rules().closed(close_code, held_ms, random).into()
    }

    /// Nothing came for `silence_ms`, and the app closed the socket itself.
    pub fn silent(&self, held_ms: u64, random: u32) -> LiveNextFfi {
        self.rules().silent(held_ms, random).into()
    }

    /// The server answered with this HTTP status instead of opening the socket. `retry_after_secs`: its `Retry-After`.
    pub fn refused(&self, status: u16, retry_after_secs: Option<u64>, random: u32) -> LiveNextFfi {
        self.rules().refused(status, retry_after_secs, random).into()
    }

    /// Another session or another network: the next failure waits one second again.
    pub fn reset(&self) {
        self.rules().reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_goes_through_the_binding() {
        let rules = LiveRules::new();
        let request = rules.request(vec!["chat".into()], None, true).unwrap();
        assert_eq!(request.path, "/api/v1/live?products=chat&idle=1");
        assert_eq!(request.silence_ms, 540_000);
        assert!(rules.request(vec![], None, false).is_none());

        let wake = rules
            .read_frame(r#"{"type":"wake","data":{"seq":7}}"#.into())
            .unwrap();
        assert_eq!(wake.data_json, r#"{"seq":7}"#);
        assert_eq!(wake.ack_text.as_deref(), Some(r#"{"type":"ack","seq":7}"#));
        let changed = rules.read_frame(r#"{"type":"devices.changed"}"#.into()).unwrap();
        assert_eq!((changed.data_json.as_str(), changed.ack_text), ("{}", None));

        assert_eq!(rules.closed(None, 0, 0), LiveNextFfi::ComeBack { after_ms: 1000 });
        assert_eq!(rules.closed(None, 0, 0), LiveNextFfi::ComeBack { after_ms: 2000 });
        rules.reset();
        assert_eq!(rules.silent(0, 0), LiveNextFfi::ReadAgain { after_ms: 0 });
    }
}
