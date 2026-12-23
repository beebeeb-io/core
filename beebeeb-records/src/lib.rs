//! Small encrypted records that stay the same on every device of an account.
//!
//! Owns: the key, the envelope and its padding (`seal`), what a device remembers per record and per account (`local`),
//! the one rule that decides what a record becomes when both sides have something to say (`reconcile`), and the order
//! of asking, storing and sending (`run`, with `table` for one local transaction and `wire` for the JSON), and what
//! happens outside a run (`after`).
//!
//! Must not: use the network, a file, a database or a clock, know what a product puts in a record, name a product, or
//! put a record id, a body, a key or a ciphertext in an error or in `Debug` output. The functions and the promises to
//! the apps are in this crate's `README.md`; change both together.

mod after;
mod local;
mod reconcile;
mod run;
mod seal;
mod table;
mod wire;

#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod vector_tests;

pub use after::{Wipe, after_wipe, answer_emptied, behind, start_over, wipe_request};
pub use local::{Row, row_waiting};
pub use reconcile::Merge;
pub use run::{Outcome, Report, Run, RunConfig, Step};
pub use seal::{Edit, MAX_BODY_BYTES, OpenError, Product, RecordsKey, VersionId, open, seal};
pub use table::Commit;
pub use wire::{Answer, Request};

/// A random id for a new record.
pub fn new_id() -> uuid::Uuid {
    uuid::Uuid::new_v4()
}

/// What can go wrong for the caller. The text is a fixed code and never holds anything of a record or an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordsError {
    /// A slug, an id or a body that cannot be one.
    #[error("bad_input")]
    BadInput,
    /// The stored state or the `sync` bytes of a row are not what this crate wrote.
    #[error("bad_state")]
    BadState,
    /// The stored state belongs to another account or product.
    #[error("other_account")]
    OtherAccount,
    /// The stored state is no longer the one this run goes on from: roll back and drop the run.
    #[error("superseded")]
    Superseded,
    /// A call that does not fit the step the run is at.
    #[error("wrong_order")]
    WrongOrder,
    /// The account changed since it was last read and nothing was removed: start a run, then decide again.
    #[error("resync_required")]
    ResyncRequired,
    /// The session is over.
    #[error("unauthorized")]
    Unauthorized,
    /// The server refused: a missing step-up, or a product that is not open.
    #[error("refused")]
    Refused,
    #[error("rate_limited")]
    RateLimited,
    /// Anything else: an answer that makes no sense, a failing server, no randomness.
    #[error("trouble")]
    Trouble,
}

impl RecordsError {
    pub fn code(self) -> &'static str {
        match self {
            Self::BadInput => "bad_input",
            Self::BadState => "bad_state",
            Self::OtherAccount => "other_account",
            Self::Superseded => "superseded",
            Self::WrongOrder => "wrong_order",
            Self::ResyncRequired => "resync_required",
            Self::Unauthorized => "unauthorized",
            Self::Refused => "refused",
            Self::RateLimited => "rate_limited",
            Self::Trouble => "trouble",
        }
    }
}
