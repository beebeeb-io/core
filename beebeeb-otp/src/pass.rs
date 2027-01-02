//! The one-time codes a person keeps in Beebeeb Pass, to see and copy here. Pass alone changes them.
//!
//! A run reads the vaults and items of the account and keeps only the items with a time-based code, and of those only
//! the name, the user name and the setup key. They stand in the vault file beside the person's own codes and never among
//! them: not in sync, not in a backup file, not in a count and not in the Trash.

mod read;
mod run;
mod sealed;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use beebeeb_core::product_keys::ProductKey;
use serde::{Deserialize, Serialize};

use self::read::Found;
use crate::OtpError;
use crate::item::{OtpItem, OtpOptions, OtpTile, Secret, letter, tone};
use crate::vault::OtpVault;

pub use self::run::{OtpPassOutcome, OtpPassRun, OtpPassStep};

/// What the id of a code from Pass starts with. The id of a code of 2FA is a UUID, so the two are never the same.
pub(crate) const ID_START: &str = "pass:";

// ---- What is stored ----

/// What this phone knows of Pass, all of one account.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassData {
    pub user_id: String,
    /// In the order of their ids.
    #[serde(default)]
    pub vaults: Vec<PassVault>,
    /// In the order of their ids too, so that reading the same again changes nothing.
    #[serde(default)]
    pub codes: Vec<PassCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassVault {
    pub id: String,
    /// Of the items that were read last.
    pub revision: i64,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PassCode {
    pub vault_id: String,
    pub item_id: String,
    pub service: String,
    pub account: String,
    pub secret: Secret,
    pub options: OtpOptions,
}

impl fmt::Debug for PassCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PassCode(..)")
    }
}

impl PassCode {
    /// The id the apps see.
    pub fn id(&self) -> String {
        format!("{ID_START}{}:{}", self.vault_id, self.item_id)
    }

    pub fn view(&self) -> OtpItem {
        OtpItem {
            id: self.id(),
            service: self.service.clone(),
            account: self.account.clone(),
            note: String::new(),
            letter: letter(&self.service, &self.account),
            tone: tone(&self.service, &self.account),
            tile: OtpTile::default(),
            favorite: false,
            group_id: None,
            options: self.options,
            sites: Vec::new(),
            created_at_ms: 0,
            trashed_at_ms: None,
            trash_days_left: None,
            earlier: Vec::new(),
            is_beebeeb_account: false,
        }
    }
}

impl PassData {
    fn new(user_id: &str) -> Self {
        Self {
            user_id: user_id.to_owned(),
            vaults: Vec::new(),
            codes: Vec::new(),
        }
    }

    /// By service, then account, without looking at capitals.
    pub fn listed(&self) -> Vec<&PassCode> {
        let mut codes: Vec<_> = self.codes.iter().collect();
        codes.sort_by_cached_key(|code| (code.service.to_lowercase(), code.account.to_lowercase(), code.id()));
        codes
    }

    /// 0 for a vault that was not read yet.
    fn revision(&self, vault: &str) -> i64 {
        self.vaults
            .iter()
            .find(|known| known.id == vault)
            .map_or(0, |known| known.revision)
    }

    fn keep_vaults(&mut self, stays: impl Fn(&str) -> bool) {
        self.vaults.retain(|vault| stays(&vault.id));
        self.codes.retain(|code| stays(&code.vault_id));
    }

    /// Takes over one answer about the items of a vault. `is_whole`: the answer holds every item there is, so a code it
    /// does not name is gone.
    fn take(&mut self, vault: &str, revision: i64, found: Vec<(String, Found)>, is_whole: bool) {
        let (of_vault, mut all): (Vec<_>, Vec<_>) = std::mem::take(&mut self.codes)
            .into_iter()
            .partition(|code| code.vault_id == vault);
        let mut before: BTreeMap<_, _> = of_vault.into_iter().map(|code| (code.item_id.clone(), code)).collect();
        let mut codes = if is_whole {
            BTreeMap::new()
        } else {
            std::mem::take(&mut before)
        };
        for (id, found) in found {
            match found {
                Found::NoCode => {
                    codes.remove(&id);
                }
                Found::Code(code) => {
                    codes.insert(id, *code);
                }
                Found::Closed => {
                    if let Some(code) = before.remove(&id) {
                        codes.insert(id, code);
                    }
                }
            }
        }
        all.extend(codes.into_values());
        all.sort_by(|a, b| (&a.vault_id, &a.item_id).cmp(&(&b.vault_id, &b.item_id)));
        self.codes = all;
        self.vaults.retain(|known| known.id != vault);
        self.vaults.push(PassVault {
            id: vault.to_owned(),
            revision,
        });
        self.vaults.sort_by(|a, b| a.id.cmp(&b.id));
    }
}

// ---- What the vault offers ----

impl OtpVault {
    /// Starts reading the codes in Pass. What is here of another account goes first. A run that was busy stores nothing
    /// any more. `key` is that of the product Pass of this account.
    pub fn pass_run(self: &Arc<Self>, user_id: &str, key: ProductKey) -> Result<OtpPassRun, OtpError> {
        if user_id.is_empty() {
            return Err(OtpError::internal("no user id"));
        }
        let turn = self.take_pass_turn();
        let is_known = self.with_data(|data| {
            // A later run or `forget_pass` was faster: then nothing here is ours to touch, and the first step says so.
            if self.pass_turn.load(Ordering::SeqCst) == turn
                && data.pass.as_ref().is_some_and(|pass| pass.user_id != user_id)
            {
                data.pass = None;
            }
            Ok(data.pass.is_some())
        })?;
        Ok(OtpPassRun::new(Arc::clone(self), turn, user_id, is_known, key))
    }

    /// Takes everything of Pass off this phone; it is still in Pass. A run that is busy stores nothing any more.
    pub fn forget_pass(&self) -> Result<(), OtpError> {
        self.take_pass_turn();
        self.with_data(|data| {
            data.pass = None;
            Ok(())
        })
    }

    /// From here on no run that began earlier stores anything.
    pub(crate) fn take_pass_turn(&self) -> u64 {
        self.pass_turn.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }
}
