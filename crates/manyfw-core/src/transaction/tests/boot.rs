//! #68: records interrupted before anything could change, and the order of
//! confirmations.

use super::*;

/// A record as saved by an Apply that stopped in `state`.
fn saved(id: &str, state: TransactionState) -> TransactionRecord {
    TransactionRecord {
        plan: plan(id),
        state,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: Vec::new(),
        diagnostics: Vec::new(),
    }
}

#[test]
fn a_record_interrupted_before_arming_fails_only_once_its_lock_is_free() {
    // A child forked by another test would briefly hold the lock too.
    let _serial = fork_and_flock_guard();
    for state in [TransactionState::Preflight, TransactionState::Checkpoint] {
        let directory = fresh_test_directory("unstarted");
        let store = FileStore::new(&directory);
        store.save(&saved("cut", state)).unwrap();
        // A running Apply holds the lock on its own descriptor.
        let apply = FileStore::new(&directory);
        apply.acquire_domain("host:manyfw", "cut").unwrap();

        assert!(fail_unstarted(&store).unwrap().is_empty());
        assert_eq!(store.load("cut").unwrap().unwrap().state, state);

        apply.release_domain("host:manyfw", "cut");
        assert_eq!(fail_unstarted(&store).unwrap(), ["cut"]);
        let record = store.load("cut").unwrap().unwrap();
        assert_eq!(record.state, TransactionState::Failure);
        assert_eq!(record.diagnostics, ["recovered before mutation"]);
        // The lock is free again, and nothing is left to do.
        apply
            .acquire_domain_exclusive("host:manyfw", "next")
            .unwrap();
        apply.release_domain("host:manyfw", "next");
        assert!(fail_unstarted(&store).unwrap().is_empty());
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn a_record_that_may_have_mutated_is_left_to_recovery() {
    let store = MemoryStore::default();
    for state in [
        TransactionState::Applying,
        TransactionState::Verifying,
        TransactionState::Confirmation,
        TransactionState::Rollback,
        TransactionState::RollbackFailure,
        TransactionState::Confirmed,
    ] {
        store.save(&saved("changed", state)).unwrap();
        assert!(fail_unstarted(&store).unwrap().is_empty(), "{state:?}");
        assert!(!fail_if_unstarted(&store, "changed").unwrap(), "{state:?}");
        assert_eq!(store.load("changed").unwrap().unwrap().state, state);
    }
}

#[test]
fn a_new_apply_starts_once_the_interrupted_one_is_failed() {
    let store = Arc::new(MemoryStore::default());
    store
        .save(&saved("cut", TransactionState::Checkpoint))
        .unwrap();
    let runner = TransactionRunner::new(
        Backend::new(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    assert_eq!(
        runner.start(plan("next")).unwrap_err(),
        TransactionError::Busy
    );
    assert_eq!(fail_unstarted(&store).unwrap(), ["cut"]);
    runner.start(plan("next")).unwrap();
}

/// Applies and confirms `id` with the wall clock at `seconds`.
fn confirm_at(store: &Arc<MemoryStore>, id: &str, seconds: u64) {
    let runner = TransactionRunner::new(
        Backend::new(),
        store.clone(),
        TestClock::at(seconds),
        TestTokens,
    );
    let token = runner.start(plan(id)).unwrap();
    runner.confirm(id, &token).unwrap();
}

fn latest(store: &MemoryStore) -> std::result::Result<Option<String>, String> {
    let records = store.list().unwrap();
    latest_confirmed(&records).map(|record| record.map(|record| record.plan.transaction_id.clone()))
}

fn sequence(store: &MemoryStore, id: &str) -> Option<u64> {
    confirmation_sequence(&store.load(id).unwrap().unwrap()).unwrap()
}

#[test]
fn confirmations_are_ordered_by_sequence_whatever_the_clock_says() {
    let store = Arc::new(MemoryStore::default());
    assert_eq!(latest(&store), Ok(None));
    confirm_at(&store, "z-first", 5_000);
    // The clock was stepped back between the two, and the IDs sort the
    // other way round.
    confirm_at(&store, "a-second", 100);

    assert_eq!(sequence(&store, "z-first"), Some(1));
    assert_eq!(sequence(&store, "a-second"), Some(2));
    assert_eq!(latest(&store), Ok(Some("a-second".into())));
    assert_eq!(newest_confirmation_sequence(&store.list().unwrap()), 2);
}

#[test]
fn records_without_a_sequence_are_used_only_when_unambiguous() {
    let store = MemoryStore::default();
    store
        .save(&saved("old-1", TransactionState::Confirmed))
        .unwrap();
    assert_eq!(latest(&store), Ok(Some("old-1".into())));
    store
        .save(&saved("old-2", TransactionState::Confirmed))
        .unwrap();
    let error = latest(&store).unwrap_err();
    assert!(error.contains("apply and confirm"), "{error}");
}

#[test]
fn a_sequenced_confirmation_supersedes_only_the_older_records_it_saw() {
    let store = Arc::new(MemoryStore::default());
    for id in ["old-1", "old-2"] {
        store.save(&saved(id, TransactionState::Confirmed)).unwrap();
    }
    confirm_at(&store, "new", 100);
    assert_eq!(latest(&store), Ok(Some("new".into())));

    // An older build confirms another one afterwards, without a sequence.
    store
        .save(&saved("downgraded", TransactionState::Confirmed))
        .unwrap();
    let error = latest(&store).unwrap_err();
    assert!(error.contains("downgraded"), "{error}");

    // A new confirmation settles it.
    confirm_at(&store, "newer", 100);
    assert_eq!(latest(&store), Ok(Some("newer".into())));
}

#[test]
fn a_tampered_or_repeated_sequence_is_refused() {
    let store = Arc::new(MemoryStore::default());
    confirm_at(&store, "one", 100);
    confirm_at(&store, "two", 100);
    let original = store.load("one").unwrap().unwrap();

    // The number changed by hand.
    let mut edited = original.clone();
    let entry = edited.progress.last_mut().unwrap();
    *entry = entry.replace("\"sequence\":1", "\"sequence\":9");
    store.save(&edited).unwrap();
    assert!(latest(&store).is_err());
    assert!(confirmation_sequence(&edited).is_err());

    // A second entry.
    let mut doubled = original.clone();
    doubled
        .progress
        .push(doubled.progress.last().unwrap().clone());
    store.save(&doubled).unwrap();
    assert!(latest(&store).is_err());

    // Another record's whole entry, copied: it is bound to its own ID.
    let mut copied = original.clone();
    *copied.progress.last_mut().unwrap() = store
        .load("two")
        .unwrap()
        .unwrap()
        .progress
        .last()
        .unwrap()
        .clone();
    store.save(&copied).unwrap();
    assert!(latest(&store).is_err());

    store.save(&original).unwrap();
    assert_eq!(latest(&store), Ok(Some("two".into())));
}

/// Edits the confirmation entry of a stored record.
fn rewrite_stamp(store: &MemoryStore, id: &str, rewrite: impl FnOnce(&str) -> String) {
    let mut record = store.load(id).unwrap().unwrap();
    let entry = record.progress.last_mut().unwrap();
    *entry = rewrite(entry);
    store.save(&record).unwrap();
}

/// The entry is no longer readable at all.
fn garble(store: &MemoryStore, id: &str) {
    rewrite_stamp(store, id, |_| "confirmation-v1:{".into());
}

#[test]
fn a_damaged_confirmation_that_a_later_one_saw_no_longer_blocks() {
    type Damage = fn(&MemoryStore, &str);
    let altered: Damage = |store, id| {
        rewrite_stamp(store, id, |entry| {
            entry.replace("\"digest\":\"", "\"digest\":\"0")
        });
    };
    let doubled: Damage = |store, id| {
        let mut record = store.load(id).unwrap().unwrap();
        let entry = record.progress.last().unwrap().clone();
        record.progress.push(entry);
        store.save(&record).unwrap();
    };
    for damage in [altered, garble as Damage, doubled] {
        // The oldest record damaged, then the one that was the newest.
        for damaged in ["one", "two"] {
            let store = Arc::new(MemoryStore::default());
            confirm_at(&store, "one", 100);
            confirm_at(&store, "two", 100);
            damage(&store, damaged);
            // Nothing valid was written after the damage was seen: the
            // damaged record could be the newest.
            let error = latest(&store).unwrap_err();
            assert!(error.contains(damaged), "{error}");
            assert!(error.contains("apply and confirm"), "{error}");
            assert!(superseded_damaged_confirmations(&store.list().unwrap()).is_empty());

            confirm_at(&store, "three", 100);

            assert_eq!(latest(&store), Ok(Some("three".into())), "{damaged}");
            assert_eq!(
                superseded_damaged_confirmations(&store.list().unwrap()),
                [damaged]
            );
        }
    }
}

#[test]
fn a_damaged_confirmation_alone_is_never_selected() {
    let store = Arc::new(MemoryStore::default());
    confirm_at(&store, "one", 100);
    garble(&store, "one");
    let error = latest(&store).unwrap_err();
    assert!(error.contains("one"), "{error}");
    // Nor beside a record confirmed without an order.
    store
        .save(&saved("unstamped", TransactionState::Confirmed))
        .unwrap();
    assert!(latest(&store).is_err());
}

/// A damaged record restored to its valid form may carry a number above a
/// later confirmation that saw it: the later one stays the newer.
#[test]
fn a_repaired_record_never_outranks_a_confirmation_that_saw_it_damaged() {
    let store = Arc::new(MemoryStore::default());
    for id in ["a", "b", "c"] {
        confirm_at(&store, id, 100);
    }
    let original = store.load("c").unwrap().unwrap();
    garble(&store, "b");
    garble(&store, "c");
    confirm_at(&store, "d", 100);
    assert_eq!(latest(&store), Ok(Some("d".into())));

    store.save(&original).unwrap();

    let error = latest(&store).unwrap_err();
    assert!(error.contains('c') && error.contains('d'), "{error}");
    confirm_at(&store, "e", 100);
    assert_eq!(latest(&store), Ok(Some("e".into())));
}

#[test]
fn two_valid_records_with_the_same_sequence_are_refused() {
    let store = Arc::new(MemoryStore::default());
    let other = Arc::new(MemoryStore::default());
    confirm_at(&store, "here", 100);
    confirm_at(&other, "there", 100);
    store.save(&other.load("there").unwrap().unwrap()).unwrap();
    assert_eq!(sequence(&store, "here"), Some(1));
    assert_eq!(sequence(&store, "there"), Some(1));

    let error = latest(&store).unwrap_err();
    assert!(error.contains("confirmation sequence 1"), "{error}");
    confirm_at(&store, "next", 100);
    assert_eq!(latest(&store), Ok(Some("next".into())));
}

#[test]
fn an_exhausted_sequence_fails_the_confirmation_instead_of_repeating() {
    let store = Arc::new(MemoryStore::default());
    let mut full = saved("full", TransactionState::Confirmed);
    full.progress.push(format!(
        "confirmation-v1:{{\"sequence\":{},\"supersedes\":[],\"digest\":\"x\"}}",
        u64::MAX
    ));
    store.save(&full).unwrap();
    let runner = TransactionRunner::new(
        Backend::new(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    let token = runner.start(plan("next")).unwrap();

    let error = runner.confirm("next", &token).unwrap_err().to_string();

    assert!(error.contains("full"), "{error}");
    assert_eq!(
        store.load("next").unwrap().unwrap().state,
        TransactionState::Confirmation
    );
}

/// A store whose confirmed record is in place but whose write then fails, as
/// when the directory cannot be synced after the rename.
struct SyncFails {
    inner: Arc<MemoryStore>,
    renamed: bool,
    /// The directory still cannot be synced after that write.
    still_failing: Arc<std::sync::atomic::AtomicBool>,
}

impl TransactionStore for SyncFails {
    fn sync(&self) -> Result<()> {
        if self
            .still_failing
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TransactionError::Store("directory sync failed".into()));
        }
        Ok(())
    }
    fn save(&self, record: &TransactionRecord) -> Result<()> {
        if record.state != TransactionState::Confirmed {
            return self.inner.save(record);
        }
        if self.renamed {
            self.inner.save(record)?;
        }
        Err(TransactionError::Store("directory sync failed".into()))
    }
    fn load(&self, id: &str) -> Result<Option<TransactionRecord>> {
        self.inner.load(id)
    }
    fn list(&self) -> Result<Vec<TransactionRecord>> {
        self.inner.list()
    }
    fn save_change_artifact(&self, id: &str, artifact: &ChangeArtifact) -> Result<()> {
        self.inner.save_change_artifact(id, artifact)
    }
    fn load_change_artifact(&self, id: &str) -> Result<Option<ChangeArtifact>> {
        self.inner.load_change_artifact(id)
    }
    fn save_connection_snapshot(&self, id: &str, snapshot: &str) -> Result<()> {
        self.inner.save_connection_snapshot(id, snapshot)
    }
    fn load_connection_snapshot(&self, id: &str) -> Result<Option<String>> {
        self.inner.load_connection_snapshot(id)
    }
    fn acquire_domain(&self, domain: &str, owner: &str) -> Result<()> {
        self.inner.acquire_domain(domain, owner)
    }
    fn acquire_domain_exclusive(&self, domain: &str, owner: &str) -> Result<()> {
        self.inner.acquire_domain_exclusive(domain, owner)
    }
    fn release_domain(&self, domain: &str, owner: &str) {
        self.inner.release_domain(domain, owner)
    }
}

#[test]
fn a_confirmation_that_is_in_place_but_not_synced_says_so() {
    for renamed in [true, false] {
        let inner = Arc::new(MemoryStore::default());
        let still_failing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let runner = TransactionRunner::new(
            Backend::new(),
            SyncFails {
                inner: inner.clone(),
                renamed,
                still_failing: still_failing.clone(),
            },
            TestClock::at(100),
            TestTokens,
        );
        let token = runner.start(plan("one")).unwrap();

        let error = runner.confirm("one", &token).unwrap_err();

        let state = inner.load("one").unwrap().unwrap().state;
        if renamed {
            assert_eq!(state, TransactionState::Confirmed);
            assert!(
                matches!(error, TransactionError::ConfirmationNotDurable(_)),
                "{error}"
            );
            assert!(error.to_string().contains("is confirmed"), "{error}");
            assert!(!error.to_string().contains("roll"), "{error}");
            // Confirming again must not report plain success over it.
            let again = runner.confirm("one", &token).unwrap_err();
            assert!(
                matches!(again, TransactionError::ConfirmationNotDurable(_)),
                "{again}"
            );
            still_failing.store(false, std::sync::atomic::Ordering::Relaxed);
            runner.confirm("one", &token).unwrap();
            // The locks were released.
            inner
                .acquire_domain_exclusive("host:manyfw", "next")
                .unwrap();
        } else {
            assert_eq!(state, TransactionState::Confirmation);
            assert_eq!(
                error,
                TransactionError::Store("directory sync failed".into())
            );
        }
    }
}

/// The digest does not cover the state: a stamped record that no longer says
/// `Confirmed` must not silently leave the previous policy as the latest.
#[test]
fn a_stamped_record_that_is_not_confirmed_refuses_until_a_later_confirmation() {
    for state in [
        TransactionState::Failure,
        TransactionState::RolledBack,
        TransactionState::Confirmation,
    ] {
        let store = Arc::new(MemoryStore::default());
        confirm_at(&store, "older", 100);
        confirm_at(&store, "newest", 200);
        let mut altered = store.load("newest").unwrap().unwrap();
        altered.state = state;
        store.save(&altered).unwrap();

        let reason = latest(&store).unwrap_err();
        assert!(reason.contains("newest"), "{reason}");
        assert!(reason.contains("apply and confirm"), "{reason}");

        // The remedy works, and the record is reported as superseded.
        if state.is_terminal() {
            confirm_at(&store, "next", 300);
            assert_eq!(latest(&store), Ok(Some("next".into())), "{state:?}");
            assert_eq!(
                superseded_damaged_confirmations(&store.list().unwrap()),
                ["newest"]
            );
        }
    }

    // With no other confirmed record it is not "nothing confirmed".
    let store = Arc::new(MemoryStore::default());
    confirm_at(&store, "only", 100);
    let mut altered = store.load("only").unwrap().unwrap();
    altered.state = TransactionState::Failure;
    store.save(&altered).unwrap();
    assert!(latest(&store).is_err());
}
