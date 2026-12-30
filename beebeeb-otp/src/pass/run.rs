//! One reading of the codes in Pass: which request comes next, and what an answer changes in the vault file.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use beebeeb_core::kdf::FileKey;
use beebeeb_core::product_keys::ProductKey;
use beebeeb_records::{Answer, Request};
use uuid::Uuid;

use super::read::{ItemPage, VaultList, find, read, read_id};
use super::{PassData, sealed};
use crate::OtpError;
use crate::vault::OtpVault;

/// What the app does next.
#[derive(Debug, Clone)]
pub enum OtpPassStep {
    /// Send it with the session of the account, then call `next` with the answer. When there is none, drop the run.
    Send {
        request: Request,
    },
    Done {
        outcome: OtpPassOutcome,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpPassOutcome {
    UpToDate,
    SignedOut,
    /// Nothing is lost; run again later.
    Trouble {
        code: String,
    },
}

pub(super) fn trouble(code: &str) -> OtpPassOutcome {
    OtpPassOutcome::Trouble { code: code.to_owned() }
}

/// Reads the codes in Pass once. Call `next` without an answer first, then with the answer to every request.
pub struct OtpPassRun {
    at: Mutex<At>,
}

enum At {
    Busy(Box<Busy>),
    Done(OtpPassOutcome),
}

impl fmt::Debug for OtpPassRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpPassRun(..)")
    }
}

impl OtpPassRun {
    /// `key` is that of the product Pass. `is_known`: the vault file holds something of this account already.
    pub(super) fn new(vault: Arc<OtpVault>, turn: u64, user_id: &str, is_known: bool, key: ProductKey) -> Self {
        Self {
            at: Mutex::new(At::Busy(Box::new(Busy {
                vault,
                turn,
                user_id: user_id.to_owned(),
                is_known,
                asked: Asked::Vaults(key),
                left: VecDeque::new(),
                has_closed: false,
            }))),
        }
    }

    /// The next step. Without an answer the last request comes again. After `Done` it stays `Done`.
    pub fn next(&self, answer: Option<Answer>) -> OtpPassStep {
        let mut at = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        // What stands here while the run works is what stays after a panic: the run is over and its keys are gone.
        match std::mem::replace(&mut *at, At::Done(trouble("internal"))) {
            At::Busy(mut busy) => {
                if let Some(outcome) = answer.and_then(|answer| busy.answered(&answer).err()) {
                    *at = At::Done(outcome.clone());
                    return OtpPassStep::Done { outcome };
                }
                let request = busy.request();
                *at = At::Busy(busy);
                OtpPassStep::Send { request }
            }
            At::Done(outcome) => {
                *at = At::Done(outcome.clone());
                OtpPassStep::Done { outcome }
            }
        }
    }
}

/// A run that is not done.
struct Busy {
    vault: Arc<OtpVault>,
    /// What `OtpVault::pass_turn` was when this run began. Another number now: this run may not store any more.
    turn: u64,
    user_id: String,
    /// The vault file held something of this account when this run looked last. Gone since: it was forgotten.
    is_known: bool,
    asked: Asked,
    left: VecDeque<OpenVault>,
    /// The key of a vault could not be opened.
    has_closed: bool,
}

/// What the open request is about.
enum Asked {
    /// With the key of Pass, which is of no use any more once the keys of the vaults are open.
    Vaults(ProductKey),
    Items {
        vault: OpenVault,
        since: i64,
    },
}

struct OpenVault {
    id: Uuid,
    key: FileKey,
}

impl Busy {
    fn request(&self) -> Request {
        let path = match &self.asked {
            Asked::Vaults(_) => "/api/v1/pass/vaults".to_owned(),
            Asked::Items { vault, since } => format!("/api/v1/pass/vaults/{}/items?since={since}", vault.id),
        };
        Request {
            method: "GET",
            path,
            body_json: None,
            confirm_token: None,
        }
    }

    /// Stores what an answer says and picks the next request. `Err` is how the run ended.
    fn answered(&mut self, answer: &Answer) -> Result<(), OtpPassOutcome> {
        match &mut self.asked {
            Asked::Vaults(root) => {
                let list: VaultList = read(answer)?;
                let mut ids = BTreeSet::new();
                for row in &list.vaults {
                    let id = read_id(&row.id)?;
                    if !ids.insert(id.to_string()) {
                        continue;
                    }
                    let sealed = BASE64.decode(&row.wrapped_key).ok();
                    match sealed.and_then(|sealed| sealed::open_vault_key(root, id, &sealed)) {
                        Some(key) => self.left.push_back(OpenVault { id, key }),
                        None => self.has_closed = true,
                    }
                }
                self.store(|pass, _| {
                    if let Some(pass) = pass {
                        pass.keep_vaults(|id| ids.contains(id));
                    }
                })?;
            }
            Asked::Items { vault, .. } if answer.status == 404 => {
                let gone = vault.id.to_string();
                self.store(|pass, _| {
                    if let Some(pass) = pass {
                        pass.keep_vaults(|id| id != gone);
                    }
                })?;
            }
            Asked::Items { vault, since } => {
                let page: ItemPage = read(answer)?;
                if page.revision < 0 {
                    return Err(trouble("answer"));
                }
                if page.revision < *since {
                    // The server went back to an earlier state, so the changes since ours say nothing. Read all of it.
                    *since = 0;
                    return Ok(());
                }
                let is_whole = *since == 0;
                let id = vault.id;
                let found = page
                    .items
                    .iter()
                    .map(|row| find(&vault.key, id, row))
                    .collect::<Result<Vec<_>, _>>()?;
                self.store(|pass, user_id| {
                    pass.get_or_insert_with(|| PassData::new(user_id)).take(
                        &id.to_string(),
                        page.revision,
                        found,
                        is_whole,
                    );
                })?;
            }
        }
        self.go_on()
    }

    fn go_on(&mut self) -> Result<(), OtpPassOutcome> {
        if let Some(vault) = self.left.pop_front() {
            let id = vault.id.to_string();
            let since = self
                .vault
                .look(|data| data.pass.as_ref().map_or(0, |pass| pass.revision(&id)))
                .map_err(|error| not_stored(&error))?;
            self.asked = Asked::Items { vault, since };
            return Ok(());
        }
        if self.has_closed {
            return Err(trouble("key"));
        }
        // Also with no vault at all it is known now that there are no codes.
        self.store(|pass, user_id| {
            pass.get_or_insert_with(|| PassData::new(user_id));
        })?;
        Err(OtpPassOutcome::UpToDate)
    }

    /// One write of the vault file, or none when `change` changes nothing. `replaced` when what stands there is not of
    /// this run any more.
    fn store(&mut self, change: impl FnOnce(&mut Option<PassData>, &str)) -> Result<(), OtpPassOutcome> {
        let stored = self.vault.with_data(|data| {
            let is_ours = match &data.pass {
                Some(pass) => pass.user_id == self.user_id,
                None => !self.is_known,
            };
            // Looked at in here: `forget_pass` takes the turn first and the lock of the vault after it.
            if !is_ours || self.vault.pass_turn.load(Ordering::SeqCst) != self.turn {
                return Ok(None);
            }
            change(&mut data.pass, &self.user_id);
            Ok(Some(data.pass.is_some()))
        });
        self.is_known = stored
            .map_err(|error| not_stored(&error))?
            .ok_or_else(|| trouble("replaced"))?;
        Ok(())
    }
}

fn not_stored(error: &OtpError) -> OtpPassOutcome {
    trouble(match error {
        OtpError::Storage { .. } => "storage",
        _ => "vault",
    })
}
