//! What a record becomes when the account shows its version of it.
//!
//! Owns: the one rule that no change of either side may be lost, as a pure function. Every branch says why it is safe.
//! Must not: know where the version came from, apart from `authoritative`.

use uuid::Uuid;

use crate::local::{Body, Local, Mark};
use crate::seal::{Edit, MAX_BELOW};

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
    /// The product could not merge: both sides stay as they are and the row waits. It does not get their revision, so
    /// that nothing can be stored over theirs.
    CannotMerge,
}

/// Gives the row as it becomes; with `Effect::Gone` it is the row that goes. `authoritative`: this is what the account
/// holds now, whatever revision the row remembers (a conflict, or reading everything again). Otherwise a revision this
/// device already knows says nothing new. `other_past`: this is another store than the one the row agreed with, or the same
/// one put back to an earlier moment, so whoever wrote this may never have seen what the row agreed on.
pub(crate) fn reconcile(
    id: Uuid,
    row: Option<Local>,
    theirs: Theirs,
    authoritative: bool,
    other_past: bool,
    me: Uuid,
    merge: &dyn Merge,
) -> (Option<Local>, Effect) {
    let revision = theirs.revision;
    if !authoritative && row.as_ref().is_some_and(|row| row.mark.revision >= revision) {
        return (row, Effect::Nothing);
    }
    match (row, theirs.edit) {
        (None, None) => (None, Effect::Nothing),
        (None, Some(edit)) => (Some(adopt(Mark::default(), edit, revision)), Effect::Added),
        (Some(row), None) => deleted_there(row, revision),
        (Some(row), Some(edit)) => both_have_it(id, row, &edit, revision, other_past, me, merge),
    }
}

/// Theirs as it is. `mark`: what came before it, when that is in theirs or was put aside for it by the person.
fn adopt(mut mark: Mark, edit: Edit, revision: i64) -> Local {
    mark.agree(&edit, revision);
    Local {
        mark,
        body: Some(edit.body),
    }
}

fn deleted_there(mut row: Local, revision: i64) -> (Option<Local>, Effect) {
    if row.body.is_none() {
        return (None, Effect::Nothing);
    }
    // Also when the delete can be the own one that the person took back: that is in `changed`. And when what is here waits to
    // be sent again it is not what was deleted there: a server that was put back can still hold a delete from before it.
    if !row.waiting() {
        return (Some(row), Effect::Gone);
    }
    // Changed here, deleted there: the change wins. The delete's revision is the base that brings it back. What is here still
    // came after every version in `known`.
    row.mark.revision = revision;
    row.mark.agreed = None;
    row.mark.resend = false;
    row.mark.forked = false;
    row.mark.delete_tried = false;
    (Some(row), Effect::Nothing)
}

fn both_have_it(
    id: Uuid,
    mut row: Local,
    edit: &Edit,
    revision: i64,
    other_past: bool,
    me: Uuid,
    merge: &dyn Merge,
) -> (Option<Local>, Effect) {
    let same = |body: &Option<Body>| body.as_ref() == Some(&edit.body);
    let version = edit.version;

    // The very version both agreed on: only the revision can have moved, and then a delete that is still on its way comes too
    // late. A change or a delete of this device still stands on it.
    if row.mark.agreed_version() == Some(version) {
        row.mark.delete_tried &= row.mark.revision == revision;
        row.mark.revision = revision;
        row.mark.resend = false;
        row.mark.forked = false;
        return (Some(row), Effect::Nothing);
    }

    let built_on_agreed = row
        .mark
        .agreed_version()
        .is_some_and(|agreed| edit.below.contains(&agreed));

    // An old copy: what is here came after it. A server that went back or lies, or a device that was behind. Merging would
    // bring old text back into the record, so what is here stands, also when it is a delete, and is sent again on this
    // revision. Before the rule for the same bytes: an old copy that looks like the record of today is still an old copy, and
    // whatever is built on it is not built on what is here. Only the list says it: a lower counter can be an edit nobody here
    // ever saw. A past longer than the list costs a merge without a base, and that loses nothing.
    if row.mark.known.contains(&version) {
        row.mark.revision = revision;
        row.mark.resend = true;
        row.mark.forked = !same(&row.mark.agreed);
        return (Some(row), Effect::Nothing);
    }

    // The same bytes: nothing to choose. Or this device wrote it and the answer got lost: what is here now came after it, so
    // there is nothing to merge.
    let own = edit.device == me && edit.counter <= row.mark.used;
    if same(&row.body) || own || row.mark.tried.iter().any(|tried| tried.version == version) {
        row.mark.agree(edit, revision);
        return (Some(row), Effect::Nothing);
    }

    // Built on something this device sent without hearing of it: that is what both sides started from, not `agreed`.
    let built_on_tried = row
        .mark
        .tried
        .iter()
        .rev()
        .find(|tried| edit.below.contains(&tried.version));
    // The list in theirs is full, so what is not in it can still be below it. Inside one store it is, because a write is only
    // taken on top of the version before it; unless there is a reason to doubt that.
    let must_be = edit.below.len() == MAX_BELOW
        && !other_past
        && !row.mark.forked
        && edit.counter > row.mark.seen
        && row.mark.tried.is_empty();
    let base: Option<Body> = match built_on_tried {
        Some(tried) => Some(tried.body.clone()),
        None => row.mark.agreed.clone().filter(|_| built_on_agreed || must_be),
    };

    // Nothing was written here since what theirs is built on.
    if base.is_some() && row.body == base {
        return (Some(adopt(row.mark, edit.clone(), revision)), Effect::Changed);
    }

    // The same text as this device started from; the change of this device still stands on it.
    if same(base.as_ref().map_or(&row.mark.agreed, |_| &base)) {
        row.mark.agree(edit, revision);
        return (Some(row), Effect::Nothing);
    }

    // Deleted here, changed there: the change wins. What was deleted here need not be in it, so nothing of that is known.
    let Some(mine) = &row.body else {
        let mark = Mark {
            seen: row.mark.seen,
            used: row.mark.used,
            ..Mark::default()
        };
        return (Some(adopt(mark, edit.clone(), revision)), Effect::Added);
    };

    // Changed on both sides, or not built on what is here. A base that theirs did not start from would show everything they
    // never had as taken out by them.
    match merge.merge(id, base.as_ref().map(|body| body.as_slice()), mine, &edit.body) {
        Some(merged) => {
            row.mark.agree(edit, revision);
            row.body = Some(Body::new(merged));
            (Some(row), Effect::Merged)
        }
        None => {
            if base.is_none() || other_past {
                // A revision of another past can be the one of theirs by chance, and then this would be stored over it. 0 never is.
                row.as_new();
            }
            // Taking the change back here must not look like "equal" while the account has something else.
            row.mark.resend = true;
            (Some(row), Effect::CannotMerge)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal::VersionId;

    const ME: Uuid = Uuid::from_bytes([1; 16]);
    const OTHER: Uuid = Uuid::from_bytes([2; 16]);

    fn body(text: &str) -> Body {
        Body::new(text.as_bytes().to_vec())
    }

    /// A name for a version that a test can say again: in here a counter and a text are one version.
    fn version(counter: u64, text: &str) -> VersionId {
        let mut id = [0u8; 8];
        id[0] = counter as u8;
        for (at, byte) in text.bytes().enumerate() {
            id[1 + at % 7] = id[1 + at % 7].wrapping_mul(31).wrapping_add(byte);
        }
        id
    }

    /// Agreed at counter 5, on top of "old" at counter 4.
    fn row(mine: Option<&str>, agreed: Option<&str>) -> Local {
        let past = agreed.map(|text| version(5, text)).into_iter();
        Local {
            body: mine.map(body),
            mark: Mark {
                revision: 10,
                seen: 5,
                used: 7,
                agreed: agreed.map(body),
                known: past.chain([version(4, "old")]).collect(),
                ..Mark::default()
            },
        }
    }

    /// The same, with an edit that went out and got no answer.
    fn tried(mine: Option<&str>, agreed: &str, sent: &str) -> (Local, VersionId) {
        let mut row = row(mine, Some(agreed));
        let edit = row.mark.send(&body(sent), false, 0, ME).unwrap();
        (row, edit.version)
    }

    /// `below`: the versions it was built on, the nearest first.
    fn built(revision: i64, counter: u64, device: Uuid, text: &str, below: &[VersionId]) -> Theirs {
        Theirs {
            revision,
            edit: Some(Edit {
                counter,
                device,
                version: version(counter, text),
                below: below.to_vec(),
                body: body(text),
            }),
        }
    }

    /// Built on "a" at counter 5, what a row in these tests agreed on.
    fn theirs(revision: i64, counter: u64, device: Uuid, text: &str) -> Theirs {
        built(revision, counter, device, text, &[version(5, "a"), version(4, "old")])
    }

    /// Made by somebody who never saw "a".
    fn apart(revision: i64, counter: u64, text: &str) -> Theirs {
        built(revision, counter, OTHER, text, &[version(4, "old")])
    }

    /// Theirs with a list that is full and says nothing about this device.
    fn full(revision: i64, counter: u64, text: &str) -> Theirs {
        let below: Vec<VersionId> = (0..MAX_BELOW).map(|n| [200 + n as u8; 8]).collect();
        built(revision, counter, OTHER, text, &below)
    }

    fn gone(revision: i64) -> Theirs {
        Theirs { revision, edit: None }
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
        reconcile(Uuid::nil(), row, theirs, false, false, ME, merge)
    }

    /// In a read from 0 of a store that is not the one the row agreed with.
    fn elsewhere(row: Option<Local>, theirs: Theirs, merge: &dyn Merge) -> (Option<Local>, Effect) {
        reconcile(Uuid::nil(), row, theirs, true, true, ME, merge)
    }

    fn text(row: &Option<Local>) -> Option<String> {
        let body = row.as_ref()?.body.as_ref()?;
        Some(String::from_utf8(body.to_vec()).unwrap())
    }

    #[test]
    fn new_there_comes_here_with_its_past() {
        let (row, effect) = run(None, theirs(3, 6, OTHER, "b"), &never);
        assert_eq!(effect, Effect::Added);
        assert_eq!(text(&row).as_deref(), Some("b"));
        let row = row.unwrap();
        assert!(!row.waiting());
        assert_eq!(row.mark.known, [version(6, "b"), version(5, "a"), version(4, "old")]);
    }

    #[test]
    fn gone_there_goes_here_unless_it_was_changed_here() {
        assert!(run(None, gone(12), &never) == (None, Effect::Nothing));
        let (last, effect) = run(Some(row(Some("a"), Some("a"))), gone(12), &never);
        assert_eq!(effect, Effect::Gone);
        assert_eq!(text(&last).as_deref(), Some("a"));
        // Waiting to be sent again: the delete is older than what is here, or not of it.
        let mut again = row(Some("a"), Some("a"));
        again.as_new();
        let (kept, effect) = run(Some(again), gone(12), &never);
        assert_eq!(effect, Effect::Nothing);
        let kept = kept.unwrap();
        assert!(kept.waiting());
        assert_eq!(kept.mark.revision, 12);
        assert!(run(Some(row(None, Some("a"))), gone(12), &never) == (None, Effect::Nothing));
        let (kept, _) = run(Some(row(Some("b"), Some("a"))), gone(12), &never);
        let kept = kept.unwrap();
        assert!(kept.waiting());
        assert_eq!(kept.mark.revision, 12);
        assert_eq!(kept.mark.known[0], version(5, "a"));
    }

    #[test]
    fn a_delete_that_was_taken_back_before_its_answer_does_not_take_the_record_away() {
        let mut undone = row(Some("a"), Some("a"));
        undone.mark.delete_tried = true;
        assert!(undone.waiting());
        let (kept, effect) = run(Some(undone.clone()), gone(12), &never);
        assert_eq!(effect, Effect::Nothing);
        let kept = kept.unwrap();
        assert!(kept.waiting() && !kept.mark.delete_tried);
        assert_eq!(kept.mark.revision, 12);
        // The same version at the same revision: the delete can still come. At another one it cannot.
        let same = |revision: i64| theirs_of("a", revision);
        let (still, _) = reconcile(Uuid::nil(), Some(undone.clone()), same(10), true, false, ME, &never);
        assert!(still.unwrap().mark.delete_tried);
        let (done, _) = run(Some(undone), same(11), &never);
        assert!(!done.unwrap().waiting());
    }

    /// The version a row agreed on.
    fn theirs_of(text: &str, revision: i64) -> Theirs {
        built(revision, 5, OTHER, text, &[version(4, "old")])
    }

    #[test]
    fn an_old_revision_says_nothing_unless_it_is_what_the_account_holds() {
        let start = row(Some("a"), Some("a"));
        let (same, effect) = run(Some(start.clone()), theirs(10, 9, OTHER, "b"), &never);
        assert!(same.unwrap() == start);
        assert_eq!(effect, Effect::Nothing);
        let theirs = theirs(4, 9, OTHER, "b");
        let (now, effect) = reconcile(Uuid::nil(), Some(start), theirs, true, false, ME, &never);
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
        for theirs in [theirs_of("a", 11), theirs(11, 7, OTHER, "a")] {
            let (gone, _) = run(Some(row(None, Some("a"))), theirs, &never);
            let gone = gone.unwrap();
            assert!(gone.body.is_none());
            assert_eq!(gone.mark.revision, 11);
        }
        // What was deleted here is not in what comes back.
        let (back, _) = run(Some(row(None, Some("a"))), apart(11, 6, "b"), &never);
        assert!(!back.unwrap().mark.known.contains(&version(5, "a")));
    }

    #[test]
    fn an_old_copy_is_overruled_in_every_store() {
        for other_past in [false, true] {
            for mine in [Some("a"), Some("b"), Some("old"), None] {
                let old = built(11, 4, OTHER, "old", &[]);
                let start = Some(row(mine, Some("a")));
                let (kept, effect) = reconcile(Uuid::nil(), start, old, true, other_past, ME, &never);
                assert_eq!(effect, Effect::Nothing);
                let kept = kept.unwrap();
                assert_eq!(kept.body, mine.map(body));
                assert!(kept.waiting());
                assert_eq!((kept.mark.revision, kept.mark.seen), (11, 5));
                assert_eq!(kept.mark.agreed, Some(body("a")));
            }
        }
    }

    #[test]
    fn a_lower_counter_that_nobody_here_ever_saw_is_no_old_copy() {
        for mine in ["a", "b"] {
            for merged in [
                run(Some(row(Some(mine), Some("a"))), apart(11, 4, "c"), &join),
                elsewhere(Some(row(Some(mine), Some("a"))), apart(3, 4, "c"), &join),
                elsewhere(Some(row(Some(mine), Some("a"))), full(3, 4, "c"), &join),
            ] {
                let (merged, effect) = merged;
                assert_eq!(effect, Effect::Merged);
                assert_eq!(text(&merged), Some(format!("-|{mine}|c")));
                let mark = merged.unwrap().mark;
                assert_eq!(mark.seen, 4);
                // Both are below what is sent next, so nobody who has one of the two joins them again.
                assert_eq!(mark.known[0], version(4, "c"));
                assert!(mark.known.contains(&version(5, "a")));
            }
        }
    }

    #[test]
    fn a_past_that_is_longer_than_the_list_never_costs_an_edit() {
        let mut long = row(Some("a"), Some("a"));
        long.mark.known.extend((0..MAX_BELOW as u8).map(|n| [n; 8]));
        long.mark.known.truncate(MAX_BELOW);
        // A lower counter that the list does not know: old, or never seen here. Both are kept.
        for merged in [
            run(Some(long.clone()), apart(11, 3, "c"), &join),
            elsewhere(Some(long.clone()), apart(11, 3, "c"), &join),
        ] {
            assert_eq!(merged.1, Effect::Merged);
            assert_eq!(text(&merged.0).as_deref(), Some("-|a|c"));
        }
        // Theirs has a long past too: it is newer, so it is built on what both agreed on.
        assert_eq!(run(Some(long.clone()), full(11, 40, "c"), &never).1, Effect::Changed);
        // Not with a lower counter, not in another store, and not when a request of this device got no answer.
        assert_eq!(run(Some(long.clone()), full(11, 3, "c"), &join).1, Effect::Merged);
        assert_eq!(
            elsewhere(Some(long.clone()), full(11, 40, "c"), &join).1,
            Effect::Merged
        );
        long.mark.send(&body("b"), false, 0, ME).unwrap();
        assert_eq!(
            text(&run(Some(long), full(11, 40, "c"), &join).0).as_deref(),
            Some("-|a|c")
        );
    }

    #[test]
    fn an_old_copy_with_the_same_bytes_does_not_open_the_door_for_other_old_copies() {
        let mut start = row(Some("a"), Some("a"));
        start.mark.known.push(version(3, "a"));
        let (kept, effect) = run(Some(start), built(11, 3, OTHER, "a", &[]), &never);
        assert_eq!(effect, Effect::Nothing);
        let kept = kept.unwrap();
        assert!(kept.waiting() && !kept.mark.forked);
        assert_eq!((kept.mark.revision, kept.mark.seen), (11, 5));
        let (kept, effect) = run(Some(kept), built(12, 4, OTHER, "old", &[]), &never);
        assert_eq!(effect, Effect::Nothing);
        assert_eq!(text(&kept).as_deref(), Some("a"));
        assert_eq!(kept.unwrap().mark.seen, 5);
    }

    #[test]
    fn another_edit_with_the_counter_that_was_seen_does_not_replace_what_is_here() {
        for mine in ["a", "c"] {
            let (merged, effect) = run(Some(row(Some(mine), Some("a"))), apart(11, 5, "b"), &join);
            assert_eq!(effect, Effect::Merged);
            assert_eq!(text(&merged), Some(format!("-|{mine}|b")));
            let merged = merged.unwrap();
            assert!(merged.waiting() && !merged.mark.forked);
            assert_eq!((merged.mark.revision, merged.mark.seen), (11, 5));
        }
    }

    #[test]
    fn what_is_built_on_what_is_here_is_newer_also_in_another_store() {
        let (newer, effect) = elsewhere(Some(row(Some("a"), Some("a"))), theirs(4, 6, OTHER, "c"), &never);
        assert_eq!(effect, Effect::Changed);
        assert_eq!(text(&newer).as_deref(), Some("c"));
        let (merged, _) = elsewhere(Some(row(Some("b"), Some("a"))), theirs(4, 6, OTHER, "c"), &join);
        assert_eq!(text(&merged).as_deref(), Some("a|b|c"));
    }

    #[test]
    fn what_comes_from_another_past_is_merged_without_a_base() {
        for mine in ["a", "b"] {
            let (merged, effect) = elsewhere(Some(row(Some(mine), Some("a"))), apart(4, 6, "c"), &join);
            assert_eq!(effect, Effect::Merged);
            assert_eq!(text(&merged), Some(format!("-|{mine}|c")));
            let merged = merged.unwrap();
            assert!(merged.waiting() && !merged.mark.forked);
            assert_eq!((merged.mark.revision, merged.mark.seen), (4, 6));
        }
        // What is known about it still counts: the same text, a delete here.
        let (_, effect) = elsewhere(Some(row(Some("a"), Some("a"))), apart(4, 6, "a"), &never);
        assert_eq!(effect, Effect::Nothing);
        let (back, _) = elsewhere(Some(row(None, Some("a"))), apart(4, 6, "c"), &never);
        assert_eq!(text(&back).as_deref(), Some("c"));
    }

    #[test]
    fn a_merge_that_cannot_with_another_past_stays_one() {
        let (kept, effect) = elsewhere(Some(row(Some("a"), Some("a"))), apart(4, 6, "c"), &cannot);
        assert_eq!(effect, Effect::CannotMerge);
        let kept = kept.unwrap();
        assert!(kept.waiting());
        assert_eq!(kept.mark.revision, 0);
        // The next run sends it, gets a conflict, and theirs is still no newer version of what is here.
        let theirs = apart(4, 6, "c");
        let (merged, _) = reconcile(Uuid::nil(), Some(kept.clone()), theirs, true, false, ME, &join);
        assert_eq!(text(&merged).as_deref(), Some("-|a|c"));
        // Deleted here meanwhile: the account has it, so the delete has to go out.
        let gone = Local { body: None, ..kept };
        assert!(!gone.never_left());
        // Also with a base: the revision of the other past can be the one of theirs, and then the next run would write over it.
        let start = Some(row(Some("b"), Some("a")));
        let (kept, effect) = elsewhere(start, theirs_on_agreed(), &cannot);
        assert_eq!(effect, Effect::CannotMerge);
        assert_eq!(kept.unwrap().mark.revision, 0);
        // Also for a row that never had a mark.
        let new = Local {
            body: Some(body("a")),
            mark: Mark::default(),
        };
        let (kept, _) = elsewhere(Some(new), apart(4, 6, "c"), &cannot);
        let gone = Local {
            body: None,
            ..kept.unwrap()
        };
        assert!(!gone.never_left());
    }

    /// At the revision the row remembers, of another store.
    fn theirs_on_agreed() -> Theirs {
        theirs(10, 6, OTHER, "c")
    }

    #[test]
    fn what_was_written_on_an_old_copy_does_not_replace_what_overruled_it() {
        let (kept, _) = run(Some(row(Some("a"), Some("a"))), built(11, 4, OTHER, "old", &[]), &never);
        let kept = kept.unwrap();
        for theirs in [apart(12, 12, "old b"), full(12, 12, "old b")] {
            let (merged, effect) = run(Some(kept.clone()), theirs, &join);
            assert_eq!(effect, Effect::Merged);
            assert_eq!(text(&merged).as_deref(), Some("-|a|old b"));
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
    fn what_another_device_built_on_an_unanswered_edit_starts_from_that_edit() {
        // The other device edited once, or more often: the one that is on the account names both.
        let on = |sent: VersionId, text: &str| {
            built(
                12,
                9,
                OTHER,
                text,
                &[version(8, "between"), sent, version(5, "a"), version(4, "old")],
            )
        };
        let (reverted, sent) = tried(Some("a"), "a", "a pin");
        let (merged, effect) = run(Some(reverted), on(sent, "b pin"), &join);
        assert_eq!(effect, Effect::Merged);
        assert_eq!(text(&merged).as_deref(), Some("a pin|a|b pin"));
        // Nothing written here after it: theirs stands. Theirs only put it back: what is here stands.
        let (same, sent) = tried(Some("a pin"), "a", "a pin");
        assert_eq!(run(Some(same), on(sent, "b pin"), &never).1, Effect::Changed);
        let (next, sent) = tried(Some("c"), "a", "a pin");
        let (kept, effect) = run(Some(next), on(sent, "a pin"), &never);
        assert_eq!((effect, text(&kept).as_deref()), (Effect::Nothing, Some("c")));
        // Theirs took the own edit away, and something else was changed here: that is a change of both.
        let (next, sent) = tried(Some("c"), "a", "a pin");
        let (merged, _) = run(Some(next), on(sent, "a"), &join);
        assert_eq!(text(&merged).as_deref(), Some("a pin|c|a"));
        // It never arrived: both started from what they agreed on.
        let (next, _) = tried(Some("c"), "a", "a pin");
        let (merged, _) = run(Some(next), theirs(12, 6, OTHER, "b"), &join);
        assert_eq!(text(&merged).as_deref(), Some("a|c|b"));
    }

    #[test]
    fn a_merge_that_cannot_keeps_what_was_sent_for_the_next_try() {
        let (row, sent) = tried(Some("c"), "a", "a pin");
        let theirs = || built(12, 9, OTHER, "b pin", &[sent, version(5, "a")]);
        let (kept, effect) = run(Some(row), theirs(), &cannot);
        assert_eq!(effect, Effect::CannotMerge);
        let (merged, _) = reconcile(Uuid::nil(), kept, theirs(), true, false, ME, &join);
        assert_eq!(text(&merged).as_deref(), Some("a pin|c|b pin"));
    }

    #[test]
    fn an_edit_that_was_taken_back_before_its_answer_wins_from_a_delete() {
        let (reverted, _) = tried(Some("a"), "a", "b");
        assert!(reverted.waiting());
        let (kept, effect) = run(Some(reverted), gone(12), &never);
        assert_eq!(effect, Effect::Nothing);
        assert_eq!(text(&kept).as_deref(), Some("a"));
    }

    #[test]
    fn unsent_edits_do_not_make_the_version_of_the_account_old() {
        // Edit 7 went out and never arrived; meanwhile another device made edit 6 on top of 5.
        let (merged, effect) = run(Some(row(Some("b"), Some("a"))), theirs(11, 6, OTHER, "c"), &join);
        assert_eq!(effect, Effect::Merged);
        assert_eq!(text(&merged).as_deref(), Some("a|b|c"));
    }

    #[test]
    fn a_row_that_only_waits_to_be_sent_again_takes_what_is_built_on_it_and_joins_the_rest() {
        let mut again = row(Some("a"), Some("a"));
        again.as_new();
        assert_eq!(
            run(Some(again.clone()), theirs(11, 6, OTHER, "b"), &never).1,
            Effect::Changed
        );
        for theirs in [apart(11, 6, "b"), full(11, 6, "b")] {
            let (joined, effect) = run(Some(again.clone()), theirs, &join);
            assert_eq!(effect, Effect::Merged);
            assert_eq!(text(&joined).as_deref(), Some("-|a|b"));
        }
        let (older, _) = run(Some(again), built(11, 4, OTHER, "old", &[]), &never);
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
