//! Both flows of a "continue as", one after the other: a session for this app, asked on the session
//! of the holder, and then the proof of the key on the new one.
use std::fmt;

use beebeeb_core::auth_flow::continue_as::{ContinueError, HandOver, HandOverStep, NewSession, TakeOver, TakeOverStep};
use beebeeb_core::auth_flow::{HttpRequest, HttpResponse};
use beebeeb_core::kdf::MasterKey;
use zeroize::Zeroizing;

/// Sends a request on the session of a token. `None`: no answer came.
type Ask<'a> = &'a mut dyn FnMut(&HttpRequest, &str) -> Option<HttpResponse>;

/// Why there is no new session.
pub struct Walked {
    /// `None`: a request got no answer.
    pub error: Option<ContinueError>,
    /// The token of a session that was made and could not be ended. The app ends it as soon as there
    /// is a connection.
    pub still_open: Option<Zeroizing<String>>,
}

impl fmt::Debug for Walked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Walked")
            .field("error", &self.error)
            .field("still_open", &self.still_open.as_ref().map(|_| "<hidden>"))
            .finish()
    }
}

impl Walked {
    /// Nothing was left behind at the server.
    fn closed(error: Option<ContinueError>) -> Self {
        Self {
            error,
            still_open: None,
        }
    }
}

/// Signs `app` in to the account of `user_id`. `holder_token` and `master` are those of the app that
/// is signed in already. Every request waits for `send`, so the caller uses a thread of its own.
pub fn walk(
    app: &str,
    device_name: &str,
    user_id: &str,
    holder_token: &str,
    master: &MasterKey,
    send: Ask<'_>,
) -> Result<NewSession, Walked> {
    let session = hand_over(app, device_name, user_id, holder_token, master, send)?;
    take_over(session, user_id, master, send)
}

fn hand_over(
    app: &str,
    device_name: &str,
    user_id: &str,
    holder_token: &str,
    master: &MasterKey,
    send: Ask<'_>,
) -> Result<NewSession, Walked> {
    let (mut flow, mut request) = HandOver::start(app, device_name, user_id, again(master))
        .map_err(|_| Walked::closed(Some(ContinueError::Unexpected)))?;
    loop {
        let Some(answer) = send(&request, holder_token) else {
            return Err(Walked::closed(None));
        };
        match flow.on_response(answer) {
            Ok(HandOverStep::Send(next)) => request = next,
            Ok(HandOverStep::Handed(session)) => return Ok(session),
            Ok(HandOverStep::Discard { token, end, error }) => return Err(ended(&end, token, Some(error), send)),
            Err(error) => return Err(Walked::closed(Some(error))),
        }
    }
}

fn take_over(session: NewSession, user_id: &str, master: &MasterKey, send: Ask<'_>) -> Result<NewSession, Walked> {
    let (mut flow, mut request) = TakeOver::start(user_id, again(master));
    loop {
        let Some(answer) = send(&request, &session.token) else {
            return Err(match flow.give_up() {
                Some(end) => ended(&end, session.token, None, send),
                None => Walked::closed(None),
            });
        };
        match flow.on_response(answer) {
            TakeOverStep::Send(next) => request = next,
            TakeOverStep::SignedIn => return Ok(session),
            TakeOverStep::Failed { end, error } => return Err(ended(&end, session.token, Some(error), send)),
        }
    }
}

/// Ends the new session on its own token, once. Any answer is good; without one the token goes back.
fn ended(end: &HttpRequest, token: Zeroizing<String>, error: Option<ContinueError>, send: Ask<'_>) -> Walked {
    let still_open = send(end, &token).is_none().then_some(token);
    Walked { error, still_open }
}

/// The same key once more, because a flow keeps and wipes its own.
fn again(master: &MasterKey) -> MasterKey {
    MasterKey::from_bytes(*master.to_bytes())
}
