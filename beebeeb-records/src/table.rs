//! The rows of one local transaction while they are worked on, and what the app has to write afterwards.
//!
//! Must not: decide anything about a record (that is `reconcile` and `run`).

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::RecordsError;
use crate::local::{Local, Mark, Row};
use crate::reconcile::Effect;

/// What the app writes in one local transaction.
pub struct Commit {
    /// `None`: remove the state.
    pub state: Option<Vec<u8>>,
    pub put: Vec<Row>,
    /// Deleted by the person: here, or as the answer to a question.
    pub remove: Vec<Uuid>,
    /// Deleted on the account and not here, with the last body and an empty `sync`. No longer rows; the product keeps
    /// them for a while.
    pub gone: Vec<Row>,
}

impl std::fmt::Debug for Commit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Commit([REDACTED])")
    }
}

#[derive(Default)]
pub(crate) struct Table {
    rows: BTreeMap<Uuid, Local>,
    changed: BTreeSet<Uuid>,
    removed: BTreeSet<Uuid>,
    gone: Vec<Row>,
}

impl Table {
    pub(crate) fn new(rows: &[Row]) -> Result<Self, RecordsError> {
        let mut table = Self::default();
        for row in rows {
            table.rows.insert(row.id, Local::from_row(row)?);
        }
        Ok(table)
    }

    /// The rows as an account sees them that never heard of them: every body stays, every mark goes, also one that
    /// cannot be read. A row without a body has nothing left to say.
    pub(crate) fn forgotten(rows: &[Row]) -> Self {
        let mut table = Self::default();
        for row in rows {
            let Some(body) = &row.body else {
                table.removed.insert(row.id);
                continue;
            };
            if !row.sync.is_empty() {
                table.changed.insert(row.id);
            }
            let local = Local {
                body: Some(body.clone().into()),
                mark: Mark::default(),
            };
            table.rows.insert(row.id, local);
        }
        table
    }

    pub(crate) fn get(&self, id: Uuid) -> Option<&Local> {
        self.rows.get(&id)
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = (Uuid, &Local)> {
        self.rows.iter().map(|(id, local)| (*id, local))
    }

    pub(crate) fn ids(&self) -> Vec<Uuid> {
        self.rows.keys().copied().collect()
    }

    pub(crate) fn put(&mut self, id: Uuid, local: Local) {
        if self.rows.get(&id) != Some(&local) {
            self.changed.insert(id);
            self.rows.insert(id, local);
        }
    }

    pub(crate) fn remove(&mut self, id: Uuid) {
        if self.rows.remove(&id).is_some() {
            self.changed.remove(&id);
            self.removed.insert(id);
        }
    }

    pub(crate) fn gone(&mut self, id: Uuid) {
        if let Some(local) = self.rows.remove(&id) {
            self.changed.remove(&id);
            self.gone.push(Row {
                id,
                body: local.body.as_ref().map(|body| body.to_vec()),
                sync: Vec::new(),
            });
        }
    }

    /// What `reconcile` made of a row.
    pub(crate) fn apply(&mut self, id: Uuid, row: Option<Local>, effect: Effect) {
        match row {
            _ if effect == Effect::Gone => self.gone(id),
            Some(row) => self.put(id, row),
            None => self.remove(id),
        }
    }

    pub(crate) fn has_changed(&self) -> bool {
        !(self.changed.is_empty() && self.removed.is_empty() && self.gone.is_empty())
    }

    /// Ids that are no longer rows.
    pub(crate) fn left(&self) -> impl Iterator<Item = Uuid> {
        self.removed.iter().copied().chain(self.gone.iter().map(|row| row.id))
    }

    pub(crate) fn into_commit(self, state: Option<Vec<u8>>) -> Commit {
        let put = self
            .changed
            .iter()
            .filter_map(|id| self.rows.get(id).map(|local| local.to_row(*id)))
            .collect();
        Commit {
            state,
            put,
            remove: self.removed.into_iter().collect(),
            gone: self.gone,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u8, body: Option<&[u8]>, sync: &[u8]) -> Row {
        Row {
            id: Uuid::from_bytes([id; 16]),
            body: body.map(<[u8]>::to_vec),
            sync: sync.to_vec(),
        }
    }

    #[test]
    fn only_what_changed_is_written() {
        let rows = [
            row(1, Some(b"a"), &[]),
            row(2, Some(b"b"), &[]),
            row(3, Some(b"c"), &[]),
        ];
        let mut table = Table::new(&rows).unwrap();
        let same = table.get(rows[0].id).unwrap().clone();
        table.put(rows[0].id, same.clone());
        assert!(!table.has_changed());
        table.remove(rows[1].id);
        table.gone(rows[2].id);
        table.put(Uuid::from_bytes([4; 16]), same);
        let commit = table.into_commit(None);
        assert_eq!(commit.put.len(), 1);
        assert_eq!(commit.remove, [rows[1].id]);
        assert_eq!(commit.gone[0].body.as_deref(), Some(&b"c"[..]));
        assert_eq!(format!("{commit:?}"), "Commit([REDACTED])");
    }

    #[test]
    fn forgetting_the_account_keeps_every_body_and_no_mark() {
        let rows = [
            row(1, Some(b"a"), b"damaged"),
            row(2, None, &[]),
            row(3, Some(b"c"), &[]),
        ];
        let commit = Table::forgotten(&rows).into_commit(None);
        assert_eq!(commit.put.len(), 1);
        assert_eq!(commit.put[0].body.as_deref(), Some(&b"a"[..]));
        assert!(commit.put[0].sync.is_empty());
        assert_eq!(commit.remove, [rows[1].id]);
        assert!(commit.gone.is_empty());
    }
}
