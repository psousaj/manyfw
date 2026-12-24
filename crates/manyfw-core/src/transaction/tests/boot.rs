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
