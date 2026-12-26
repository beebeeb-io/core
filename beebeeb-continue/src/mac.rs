//! What an app does with the card and the handover: leave them, take them away, find those of our
//! other apps, and ask the person for what is in one. The items themselves are in `keychain`.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use beebeeb_core::kdf::MasterKey;
use core_foundation::base::OSStatus;
use core_foundation::data::CFData;
use objc2::rc::Retained;
use objc2_foundation::NSString;
use objc2_local_authentication::LAContext;
use security_framework::access_control::ProtectionMode;
use security_framework::passwords::AccessControlOptions;
use security_framework_sys::base::{errSecAuthFailed, errSecItemNotFound};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::card::{Card, Handover, mark, now, origin};
use crate::keychain::{
    CARD, ERR_SEC_USER_CANCELED, HANDOVER, add, cards, clear, has_handover, read_card, read_handover, rewrite_card,
};

/// Two threads never write at once: what was withdrawn stays withdrawn.
static ORDER: Mutex<()> = Mutex::new(());

/// An account another app of ours on this Mac is signed in to.
#[derive(Clone)]
pub struct Found {
    /// The bundle id of that app.
    pub holder: String,
    pub holder_name: String,
    pub user_id: String,
    pub email: String,
    pub person_name: Option<String>,
    pub stamp: Uuid,
}

/// What came out after the person confirmed. Wiped on drop; no `Debug`.
pub struct Opened {
    pub user_id: String,
    /// The token of the holder.
    pub token: Zeroizing<String>,
    pub master: MasterKey,
}

/// Why nothing came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// The person closed the question, or [`Stop::stop`] was called.
    Cancelled,
    NotConfirmed,
    /// The other app is signed out, or signed in to another account by now.
    Gone,
    Failed,
}

/// Takes the question of [`ask`] off the screen from another thread, and remembers it.
#[derive(Default)]
pub struct Stop {
    stopped: AtomicBool,
    question: Mutex<Option<Question>>,
}

struct Question(Retained<LAContext>);

// SAFETY: the pointer is only reached through the `Mutex` in `Stop`, and all that is done with it
// there is `invalidate`, which LocalAuthentication has for ending a question that another thread
// waits for. Retaining and releasing an Objective-C object is atomic.
unsafe impl Send for Question {}

impl Stop {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(question) = locked(&self.question).take() {
            // SAFETY: a live context; see `Question`.
            unsafe { question.0.invalidate() };
        }
    }

    /// Whether [`Stop::stop`] was called, for what the caller does after [`ask`].
    pub fn flag(&self) -> &AtomicBool {
        &self.stopped
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// False when it was stopped already: then nothing is asked. The flag is read under the lock, so
    /// a `stop` at the same moment either is seen here or finds the question.
    fn hold(&self, context: &Retained<LAContext>) -> bool {
        let mut question = locked(&self.question);
        if self.is_stopped() {
            return false;
        }
        *question = Some(Question(context.clone()));
        true
    }

    fn release(&self) {
        *locked(&self.question) = None;
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ── This app is signed in ───────────────────────────────────────────────────

/// Leaves the session and the key of `app` for our other apps, in the place of what stood there. For
/// every new session, and for a new token, name or email. Asks nobody anything. False: nothing
/// stands there now, for instance because the Mac is locked or has no password.
#[allow(clippy::too_many_arguments)]
pub fn leave(
    app: &str,
    name: &str,
    api: &str,
    user_id: &str,
    email: &str,
    person_name: Option<&str>,
    token: &str,
    master: &MasterKey,
) -> bool {
    if app.is_empty() {
        return false;
    }
    let _order = locked(&ORDER);
    // Changing an item behind Touch ID would ask for it; a new one in its place does not.
    clear(app);
    let Some(origin) = origin(api) else { return false };
    // The other apps compare it letter for letter.
    let user_id = user_id.to_lowercase();
    let Ok(handover) = Handover::new(master, &user_id, &origin, token) else {
        return false;
    };
    let card = Card {
        app: app.to_owned(),
        name: name.to_owned(),
        origin,
        user_id,
        email: email.to_owned(),
        person_name: person_name.map(str::to_owned),
        session: None,
        stamp: Uuid::new_v4(),
        at: now(),
        mark: Some(mark(token)),
    };
    let (Some(secret), Ok(shown)) = (handover.encode(), serde_json::to_vec(&card)) else {
        return false;
    };
    // The keychain reads the handover from this buffer, which is wiped after it.
    let is_left = add(
        HANDOVER,
        app,
        &CFData::from_arc(Arc::new(secret)),
        ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly,
        AccessControlOptions::USER_PRESENCE,
    ) && add(
        CARD,
        app,
        &CFData::from_buffer(&shown),
        ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly,
        AccessControlOptions::empty(),
    );
    if !is_left {
        clear(app);
    }
    is_left
}

/// Whether what `app` left is still there and still of this session, so that it can stay.
pub fn is_left(
    app: &str,
    name: &str,
    api: &str,
    user_id: &str,
    email: &str,
    person_name: Option<&str>,
    token: &str,
) -> bool {
    let (Some(origin), Ok(card)) = (origin(api), read_card(app)) else {
        return false;
    };
    card.name == name
        && card.origin == origin
        && card.user_id == user_id.to_lowercase()
        && card.email == email
        && card.person_name.as_deref() == person_name
        && card.mark.as_deref() == Some(mark(token).as_str())
        && has_handover(app)
}

/// Adds the id of the session of `token` to the card, so that another app can end that session when
/// the person signs out of all of them. It opens nothing. A card of another token stays as it is.
/// Without the id the other app says that this one can still be signed in.
pub fn note_session(app: &str, token: &str, id: &str) {
    let _order = locked(&ORDER);
    let Ok(mut card) = read_card(app) else { return };
    if card.mark.as_deref() != Some(mark(token).as_str()) {
        return;
    }
    card.session = Some(id.to_owned());
    rewrite_card(&card);
}

/// Takes it away again: at signing out, when the session ended and when the account is gone.
pub fn withdraw(app: &str) {
    if !app.is_empty() {
        let _order = locked(&ORDER);
        clear(app);
    }
}

// ── This app wants to sign in ───────────────────────────────────────────────

/// The account another app was signed in to last, on the server of `api`. Shows no question.
pub fn find(own_app: &str, api: &str) -> Option<Found> {
    cards(own_app, api)
        .into_iter()
        .find(|card| has_handover(&card.app))
        .map(found)
}

/// Asks the person for Touch ID or the password, once, and gives what opens the account they were
/// shown. `reason` stands behind "… is trying to". Blocks until there is an answer or `stop` is
/// called: use a thread of its own.
pub fn ask(found: &Found, api: &str, reason: &str, stop: &Stop) -> Result<Opened, Asked> {
    let origin = origin(api).ok_or(Asked::Failed)?;
    // The person says yes to the account they see; another one may be signed in there by now.
    let card = read_card(&found.holder).map_err(refused)?;
    if card.user_id != found.user_id || card.origin != origin {
        return Err(Asked::Gone);
    }

    // SAFETY: a new context, with a text it copies.
    let context = unsafe {
        let context = LAContext::new();
        context.setLocalizedReason(&NSString::from_str(reason));
        context
    };
    if !stop.hold(&context) {
        return Err(Asked::Cancelled);
    }
    let answer = read_handover(&found.holder, &context);
    stop.release();
    // SAFETY: a live context. The yes of the person is good for this one read.
    unsafe { context.invalidate() };
    if stop.is_stopped() {
        return Err(Asked::Cancelled);
    }

    let data = answer.map_err(refused)?;
    let mut handover: Handover = serde_json::from_slice(data.bytes()).map_err(|_| Asked::Failed)?;
    if handover.user_id != found.user_id || handover.origin != origin {
        return Err(Asked::Gone);
    }
    let master = handover.master().ok_or(Asked::Failed)?;
    if stop.is_stopped() {
        return Err(Asked::Cancelled);
    }
    Ok(Opened {
        user_id: found.user_id.clone(),
        token: Zeroizing::new(std::mem::take(&mut handover.token)),
        master,
    })
}

/// Removes what another app left, for instance because its session is over. Not when that app has
/// left something newer.
pub fn remove(found: &Found) {
    let _order = locked(&ORDER);
    if read_card(&found.holder).is_ok_and(|card| card.stamp == found.stamp) {
        clear(&found.holder);
    }
}

/// The other apps that are signed in to this account, each with the id of its session when that is
/// known: for signing out of all of them.
pub fn others(own_app: &str, api: &str, user_id: &str) -> Vec<(Found, Option<String>)> {
    cards(own_app, api)
        .into_iter()
        .filter(|card| card.user_id.eq_ignore_ascii_case(user_id))
        .map(|mut card| {
            let session = card.session.take();
            (found(card), session)
        })
        .collect()
}

fn found(card: Card) -> Found {
    Found {
        holder: card.app,
        holder_name: card.name,
        user_id: card.user_id,
        email: card.email,
        person_name: card.person_name,
        stamp: card.stamp,
    }
}

fn refused(status: OSStatus) -> Asked {
    if status == ERR_SEC_USER_CANCELED {
        Asked::Cancelled
    } else if status == errSecAuthFailed {
        Asked::NotConfirmed
    } else if status == errSecItemNotFound {
        Asked::Gone
    } else {
        Asked::Failed
    }
}
