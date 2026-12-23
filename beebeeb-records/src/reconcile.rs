//! What a record becomes when the account shows its version of it.
//!
//! Owns: the one rule that no change of either side may be lost, as a pure function. Every branch says why it is safe.
//! Must not: know where the version came from, apart from `authoritative`.

use uuid::Uuid;

use crate::local::{Body, Local, Mark};
use crate::seal::Edit;

/// The product's own rule for a record that both sides changed.
pub trait Merge {
    /// Bytes in which nothing of either side is lost. `base` is what both started from, when known. `None`: cannot.
    fn merge(&self, id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>>;
}

impl<F> Merge for F
where
    F: Fn(Uuid, Option<&[u8]>, &[u8], &[u8]) -> Option<Vec<u8>>,
{
    fn merge(&self, id: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
        self(id, base, mine, theirs)
    }
}

/// The account's version of a record.
pub(crate) struct Theirs {
    pub revision: i64,
    /// `None`: deleted.
    pub edit: Option<Edit>,
}

/// What happened to the row here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    /// The person sees no difference.
    Nothing,
    Added,
    Changed,
    /// Deleted there and not changed here: out of the rows, and its last body goes to the product.
    Gone,
    Merged,
    /// The product could not merge: both sides stay as they are and the row waits. It keeps its old revision, so that
    /// nothing can be stored over theirs.
    CannotMerge,
}

/// Gives the row as it becomes; with `Effect::Gone` it is the row that goes. `authoritative`: this is what the account
/// holds now, whatever revision the row remembers (a conflict, or reading everything again). Otherwise a revision this
/// device already knows says nothing new.
pub(crate) fn reconcile(
    id: Uuid,
    row: Option<Local>,
    theirs: Theirs,
    authoritative: bool,
    me: Uuid,
    merge: &dyn Merge,
) -> (Option<Local>, Effect) {
    let revision = theirs.revision;
    if !authoritative && row.as_ref().is_some_and(|row| row.mark.revision >= revision) {
        return (row, Effect::Nothing);
    }
    match (row, theirs.edit) {
        (None, None) => (None, Effect::Nothing),
        (None, Some(edit)) => (Some(adopt(edit, revision, 0)), Effect::Added),
        (Some(row), None) => deleted_there(row, revision),
        (Some(row), Some(edit)) => both_have_it(id, row, edit, revision, me, merge),
    }
}

fn adopt(edit: Edit, revision: i64, used: u64) -> Local {
    Local {
        mark: Mark {
            revision,
            seen: edit.counter,
            used,
            agreed: Some(edit.body.clone()),
            resend: false,
        },
        body: Some(edit.body),
    }
}

fn deleted_there(mut row: Local, revision: i64) -> (Option<Local>, Effect) {
    if row.body.is_none() {
        return (None, Effect::Nothing);
    }
    if !row.edited() {
        return (Some(row), Effect::Gone);
    }
    // Changed here, deleted there: the change wins. The delete's revision is the base that brings it back.
    row.mark.revision = revision;
    row.mark.agreed = None;
    row.mark.resend = false;
    (Some(row), Effect::Nothing)
}

fn both_have_it(
    id: Uuid,
    mut row: Local,
    edit: Edit,
    revision: i64,
    me: Uuid,
    merge: &dyn Merge,
) -> (Option<Local>, Effect) {
    let same = |body: &Option<Body>| body.as_ref() == Some(&edit.body);

    // The same bytes: nothing to choose.
    if same(&row.body) {
        row.mark.revision = revision;
        row.mark.seen = edit.counter;
        row.mark.agreed = Some(edit.body);
        row.mark.resend = false;
        return (Some(row), Effect::Nothing);
    }

    // An older edit than the one both agreed on: a server that went back or lies, or a device that was behind. Merging
    // would bring old text back into the record, so what is here stands, also when it is a delete, and is sent again on
    // this revision.
    if edit.counter < row.mark.seen {
        row.mark.revision = revision;
        row.mark.resend = true;
        return (Some(row), Effect::Nothing);
    }

    // This device wrote it, and the answer got lost. What is here now came after it, so there is nothing to merge.
    if edit.device == me && edit.counter <= row.mark.used {
        row.mark.revision = revision;
        row.mark.seen = edit.counter;
        row.mark.agreed = Some(edit.body);
        row.mark.resend = false;
        return (Some(row), Effect::Nothing);
    }

    // Nothing new was written here since both agreed.
    if !row.edited() {
        return (Some(adopt(edit, revision, row.mark.used)), Effect::Changed);
    }

    // Only the revision moved; the change of this device still stands on the same text.
    if same(&row.mark.agreed) {
        row.mark.revision = revision;
        row.mark.seen = edit.counter;
        row.mark.resend = false;
        return (Some(row), Effect::Nothing);
    }

    // Deleted here, changed there: the change wins.
    let Some(mine) = &row.body else {
        return (Some(adopt(edit, revision, row.mark.used)), Effect::Added);
    };

    let base = row.mark.agreed.as_ref().map(|body| body.as_slice());
    match merge.merge(id, base, mine, &edit.body) {
        Some(merged) => {
            let mut row = adopt(edit, revision, row.mark.used);
            row.body = Some(Body::new(merged));
            (Some(row), Effect::Merged)
        }
        None => {
            // Taking the change back here must not look like "equal" while the account has something else.
            row.mark.resend = true;
            (Some(row), Effect::CannotMerge)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Uuid = Uuid::from_bytes([1; 16]);
    const OTHER: Uuid = Uuid::from_bytes([2; 16]);

    fn body(text: &str) -> Body {
        Body::new(text.as_bytes().to_vec())
    }

    fn row(mine: Option<&str>, agreed: Option<&str>) -> Local {
        Local {
            body: mine.map(body),
            mark: Mark {
                revision: 10,
                seen: 5,
                used: 7,
                agreed: agreed.map(body),
                resend: false,
            },
        }
    }

    fn theirs(revision: i64, counter: u64, device: Uuid, text: &str) -> Theirs {
        Theirs {
            revision,
            edit: Some(Edit {
                counter,
                device,
                body: body(text),
            }),
        }
    }

    fn join(_: Uuid, base: Option<&[u8]>, mine: &[u8], theirs: &[u8]) -> Option<Vec<u8>> {
        Some([base.unwrap_or(b"-"), mine, theirs].join(&b'|'))
    }

    fn never(_: Uuid, _: Option<&[u8]>, _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
        panic!("nothing to merge")
    }

    fn cannot(_: Uuid, _: Option<&[u8]>, _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn run(row: Option<Local>, theirs: Theirs, merge: &dyn Merge) -> (Option<Local>, Effect) {
        reconcile(Uuid::nil(), row, theirs, false, ME, merge)
    }

    fn text(row: &Option<Local>) -> Option<String> {
        let body = row.as_ref()?.body.as_ref()?;
        Some(String::from_utf8(body.to_vec()).unwrap())
    }

    #[test]
    fn new_there_comes_here() {
        let (row, effect) = run(None, theirs(3, 1, OTHER, "a"), &never);
        assert_eq!(effect, Effect::Added);
        assert_eq!(text(&row).as_deref(), Some("a"));
        assert!(!row.unwrap().waiting());
    }

    #[test]
    fn gone_there_goes_here_unless_it_was_changed_here() {
        let gone = || Theirs {
            revision: 12,
            edit: None,
        };
        assert!(run(None, gone(), &never) == (None, Effect::Nothing));
        let (last, effect) = run(Some(row(Some("a"), Some("a"))), gone(), &never);
        assert_eq!(effect, Effect::Gone);
        assert_eq!(text(&last).as_deref(), Some("a"));
        // Only waiting to be sent again is no change of a person.
        let mut again = row(Some("a"), Some("a"));
        again.mark.resend = true;
        assert_eq!(run(Some(again), gone(), &never).1, Effect::Gone);
        assert!(run(Some(row(None, Some("a"))), gone(), &never) == (None, Effect::Nothing));
        let (kept, _) = run(Some(row(Some("b"), Some("a"))), gone(), &never);
        let kept = kept.unwrap();
        assert!(kept.waiting());
        assert_eq!(kept.mark.revision, 12);
    }

    #[test]
    fn an_old_revision_says_nothing_unless_it_is_what_the_account_holds() {
        let start = row(Some("a"), Some("a"));
        let (same, effect) = run(Some(start.clone()), theirs(10, 9, OTHER, "b"), &never);
        assert!(same.unwrap() == start);
        assert_eq!(effect, Effect::Nothing);
        let (now, effect) = reconcile(Uuid::nil(), Some(start), theirs(4, 9, OTHER, "b"), true, ME, &never);
        assert_eq!(effect, Effect::Changed);
        assert_eq!(now.unwrap().mark.revision, 4);
    }

    #[test]
    fn only_there_changed() {
        let (row, effect) = run(Some(row(Some("a"), Some("a"))), theirs(11, 6, OTHER, "b"), &never);
        assert_eq!(effect, Effect::Changed);
        assert_eq!(text(&row).as_deref(), Some("b"));
        let row = row.unwrap();
        assert!(!row.waiting());
        assert_eq!((row.mark.seen, row.mark.used), (6, 7));
    }

    #[test]
    fn both_changed_goes_through_the_product_with_the_base() {
        let (merged, effect) = run(Some(row(Some("b"), Some("a"))), theirs(11, 6, OTHER, "c"), &join);
        assert_eq!(effect, Effect::Merged);
        assert_eq!(text(&merged).as_deref(), Some("a|b|c"));
        assert!(merged.as_ref().unwrap().waiting());
        // The merge itself gives exactly theirs: nothing is left to send.
        let take_theirs = |_: Uuid, _: Option<&[u8]>, _: &[u8], theirs: &[u8]| Some(theirs.to_vec());
        let (merged, _) = run(Some(row(Some("b"), None)), theirs(11, 6, OTHER, "c"), &take_theirs);
        assert!(!merged.unwrap().waiting());
    }

    #[test]
    fn a_merge_that_cannot_leaves_everything() {
        let start = row(Some("b"), Some("a"));
        let (kept, effect) = run(Some(start.clone()), theirs(11, 6, OTHER, "c"), &cannot);
        assert_eq!(effect, Effect::CannotMerge);
        let mut waits = start;
        waits.mark.resend = true;
        assert!(kept.unwrap() == waits);
    }

    #[test]
    fn a_change_there_wins_from_a_delete_here_but_a_new_revision_alone_does_not() {
        let (back, effect) = run(Some(row(None, Some("a"))), theirs(11, 6, OTHER, "b"), &never);
        assert_eq!(effect, Effect::Added);
        assert_eq!(text(&back).as_deref(), Some("b"));
        let (gone, _) = run(Some(row(None, Some("a"))), theirs(11, 6, OTHER, "a"), &never);
        let gone = gone.unwrap();
        assert!(gone.body.is_none());
        assert_eq!(gone.mark.revision, 11);
    }

    #[test]
    fn an_older_edit_than_seen_is_overruled() {
        for mine in [Some("a"), Some("b"), None] {
            let (kept, _) = run(Some(row(mine, Some("a"))), theirs(11, 4, OTHER, "old"), &never);
            let kept = kept.unwrap();
            assert_eq!(kept.body, mine.map(body));
            assert!(kept.waiting());
            assert_eq!((kept.mark.revision, kept.mark.seen), (11, 5));
            assert_eq!(kept.mark.agreed, Some(body("a")));
        }
    }

    #[test]
    fn the_own_edit_whose_answer_got_lost_is_not_merged() {
        let (kept, _) = run(Some(row(Some("c"), Some("a"))), theirs(11, 6, ME, "b"), &never);
        let kept = kept.unwrap();
        assert_eq!(kept.body, Some(body("c")));
        assert_eq!(kept.mark.agreed, Some(body("b")));
        assert_eq!((kept.mark.revision, kept.mark.seen), (11, 6));
        // The same without a next edit: done.
        let (done, _) = run(Some(row(Some("b"), Some("a"))), theirs(11, 6, ME, "b"), &never);
        assert!(!done.unwrap().waiting());
        // Deleted after it: still deleted.
        let (gone, _) = run(Some(row(None, Some("a"))), theirs(11, 6, ME, "b"), &never);
        assert!(gone.unwrap().body.is_none());
        // Changed back after it: the account has "b", so "a" has to be sent.
        let (again, _) = run(Some(row(Some("a"), Some("a"))), theirs(11, 6, ME, "b"), &never);
        assert!(again.unwrap().waiting());
    }

    #[test]
    fn unsent_edits_do_not_make_the_version_of_the_account_old() {
        // Edit 7 went out and never arrived; meanwhile another device made edit 6 on top of 5.
        let (merged, effect) = run(Some(row(Some("b"), Some("a"))), theirs(11, 6, OTHER, "c"), &join);
        assert_eq!(effect, Effect::Merged);
        assert_eq!(text(&merged).as_deref(), Some("a|b|c"));
    }

    #[test]
    fn a_row_that_only_waits_to_be_sent_again_takes_what_is_newer_and_beats_what_is_older() {
        let mut again = row(Some("a"), Some("a"));
        again.as_new();
        let (newer, effect) = run(Some(again.clone()), theirs(11, 6, OTHER, "b"), &never);
        assert_eq!(effect, Effect::Changed);
        assert!(!newer.unwrap().waiting());
        let (older, _) = run(Some(again), theirs(11, 4, OTHER, "old"), &never);
        assert_eq!(text(&older).as_deref(), Some("a"));
        assert!(older.unwrap().waiting());
    }

    #[test]
    fn an_own_edit_this_device_does_not_remember_is_merged() {
        // The phone was put back from an older copy: counter 8 is of itself, but it never used more than 7.
        let (_, effect) = run(Some(row(Some("c"), Some("a"))), theirs(11, 8, ME, "b"), &join);
        assert_eq!(effect, Effect::Merged);
    }
}
