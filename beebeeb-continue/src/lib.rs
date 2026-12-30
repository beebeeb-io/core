//! "Continue as" for the Mac apps written in Rust: an app that is signed in leaves a card for our
//! other apps on the same Mac, and one that is not signed in continues with it.
//!
//! ```text
//! signed in:      leave ──► note_session          signing out: withdraw
//! not signed in:  find ──► the person says yes ──► ask ──► walk ──► a session of its own
//! ```
//!
//! `card` is the form both items have. The Swift apps read and write the same one, so a field is
//! only ever added, and only an optional one. `mac` is what an app does with them in
//! the keychain. [`walk()`] goes through the two
//! flows of `beebeeb_core::auth_flow::continue_as` over the transport of the caller.

// Only the Mac has the shared keychain; the form is compiled and tested everywhere.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod card;
#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "macos")]
mod mac;
mod walk;

#[cfg(test)]
mod tests;

pub use beebeeb_core::auth_flow::continue_as::NewSession;
pub use card::{open, origin, seal};
#[cfg(target_os = "macos")]
pub use mac::{Asked, Found, Opened, Stop, ask, find, is_left, leave, note_session, others, remove, withdraw};
pub use walk::{Walked, walk};
