use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

mod boot;

fn fresh_test_directory(label: &str) -> PathBuf {
    for attempt in 0..100 {
        let candidate = std::env::temp_dir().join(format!(
            "manyfw-{label}-{}-{}-{attempt}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => return candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("failed to create test directory: {error}"),
        }
    }
    panic!("could not allocate unique test directory")
}

#[test]
fn confirmation_token_debug_output_is_redacted() {
    let token = ConfirmationToken::from_secret("sensitive-test-token".into());
    let debug = format!("{token:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.contains("sensitive-test-token"));
}

#[test]
fn authorized_reboot_restoration_does_not_require_old_foreign_ruleset() {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    runner.start(plan("reboot-scoped")).unwrap();
    assert_eq!(
        store
            .load_change_artifact("reboot-scoped")
            .unwrap()
            .unwrap()
            .document,
        "{\"operation\":\"reviewed\"}"
    );
    *backend.current.lock().unwrap() = "new-boot-foreign-state".into();
    backend.reboot_recovery.store(true, Ordering::Relaxed);
    runner.rollback("reboot-scoped").unwrap();
    assert_eq!(
        store.load("reboot-scoped").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(
        *backend.current.lock().unwrap(),
        "restored-owned-with-new-foreign-state"
    );
}

#[test]
fn default_reboot_refusal_retains_whole_ruleset_divergence_guard() {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    runner.start(plan("divergent")).unwrap();
    *backend.current.lock().unwrap() = "missing-owned-or-divergent-foreign".into();
    assert!(matches!(
        runner.rollback("divergent"),
        Err(TransactionError::OwnershipChanged)
    ));
    assert_eq!(
        store.load("divergent").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );
    assert_eq!(
        *backend.current.lock().unwrap(),
        "missing-owned-or-divergent-foreign"
    );
}

type TestRunner = TransactionRunner<Backend, Arc<MemoryStore>, TestClock, TestTokens>;

fn started_with_foreign_drift(
    id: &str,
    owned: OwnedRollbackState,
) -> (Backend, Arc<MemoryStore>, TestRunner) {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    runner.start(plan(id)).unwrap();
    // Another manager changed its own state during the window.
    *backend.current.lock().unwrap() = "after-with-foreign-change".into();
    *backend.owned_state.lock().unwrap() = Some(owned);
    (backend, store, runner)
}

#[test]
fn owned_scope_rollback_proceeds_despite_foreign_change() {
    let (backend, store, runner) =
        started_with_foreign_drift("foreign-churn", OwnedRollbackState::AsApplied);
    runner.rollback("foreign-churn").unwrap();
    assert_eq!(
        store.load("foreign-churn").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
    // Foreign state is left exactly as the other manager made it.
    assert_eq!(
        *backend.current.lock().unwrap(),
        "after-with-foreign-change"
    );
}

#[test]
fn owned_scope_rollback_refuses_only_when_the_owned_state_changed() {
    let (backend, store, runner) =
        started_with_foreign_drift("owned-tampered", OwnedRollbackState::Changed);
    assert_eq!(
        runner.rollback("owned-tampered"),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(
        store.load("owned-tampered").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn owned_scope_rollback_needs_no_write_at_the_checkpoint_and_verifies_after_one() {
    let (backend, store, runner) =
        started_with_foreign_drift("already-restored", OwnedRollbackState::AtCheckpoint);
    runner.rollback("already-restored").unwrap();
    assert_eq!(
        store.load("already-restored").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);

    let (backend, store, runner) =
        started_with_foreign_drift("not-restored", OwnedRollbackState::AsApplied);
    backend
        .rollback_leaves_owned_changed
        .store(true, Ordering::Relaxed);
    assert_eq!(
        runner.rollback("not-restored"),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(
        store.load("not-restored").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );
}

#[test]
fn as_applied_rollback_goes_through_the_backends_owned_restore() {
    let (backend, store, runner) =
        started_with_foreign_drift("owned-restore", OwnedRollbackState::AsApplied);
    runner.rollback("owned-restore").unwrap();
    assert_eq!(backend.rollback_owned_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        store.load("owned-restore").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
}

/// A started transaction whose backend cannot prove its owned state
/// (`owned_rollback_state` is `None`), with the whole state as given.
fn started_unproven(id: &str, whole_state: &str) -> (Backend, Arc<MemoryStore>, TestRunner) {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    runner.start(plan(id)).unwrap();
    *backend.current.lock().unwrap() = whole_state.into();
    (backend, store, runner)
}

#[test]
fn unproven_owned_state_keeps_the_whole_state_guards() {
    // (i) e.g. a record from an older rule shape, nothing else changed
    // since Apply: the whole-state path rolls it back.
    let (backend, store, runner) = started_unproven("old-shape", "after");
    runner.rollback("old-shape").unwrap();
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
    assert_eq!(backend.rollback_owned_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.load("old-shape").unwrap().unwrap().state,
        TransactionState::RolledBack
    );

    // (ii) the owned state was tampered with: the whole state no longer
    // equals the post-Apply fingerprint, so nothing is written.
    let (backend, store, runner) = started_unproven("owned-tamper", "after-owned-tampered");
    assert_eq!(
        runner.rollback("owned-tamper"),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.load("owned-tamper").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );

    // (iii) the state cannot be read: the read error itself is reported
    // and retained, not a generic ownership change.
    let (backend, store, runner) = started_unproven("unreadable", "after");
    *backend.read_error.lock().unwrap() = Some("cannot inspect ManyFW table: EPERM".into());
    let error = runner.rollback("unreadable").unwrap_err();
    assert_eq!(
        error,
        TransactionError::Backend("cannot inspect ManyFW table: EPERM".into())
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    let record = store.load("unreadable").unwrap().unwrap();
    assert_eq!(record.state, TransactionState::RollbackFailure);
    assert!(
        record
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("cannot inspect ManyFW table: EPERM"))
    );
}

/// Serializes the tests that fork a child against those asserting exact
/// `flock` outcomes. Between fork and exec a child briefly holds every lock
/// descriptor of the process (close-on-exec only acts at exec), so another
/// test's non-blocking acquire could see `Busy`. In production that is a
/// transient `Busy` that recovery retries.
static FORK_AND_FLOCK_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fork_and_flock_guard() -> std::sync::MutexGuard<'static, ()> {
    FORK_AND_FLOCK_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn fence_refers_to(fence: &SubmissionFence, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let lock = fs::metadata(path).unwrap();
    fence.files.iter().any(|file| {
        let held = file.metadata().unwrap();
        held.dev() == lock.dev() && held.ino() == lock.ino()
    })
}

#[test]
fn a_submitting_child_keeps_the_domain_lock_and_recovery_waits_for_it() {
    let _serial = fork_and_flock_guard();
    // A domain no other test uses, so the fence holds exactly this lock.
    let domain = "submission-fence-test";
    let directory = fresh_test_directory("submission-fence");
    let lock = directory.join(format!("{}.lock", safe_file_component(domain)));
    let backend = Backend::new();
    let cli = TransactionRunner::new(
        backend.clone(),
        FileStore::new(&directory),
        TestClock::at(100),
        TestTokens,
    );
    let mut fenced = plan("fenced");
    fenced.ownership_domain = domain.into();
    cli.start(fenced).unwrap();

    // The fence duplicates the lock this transaction holds, and only it,
    // close-on-exec in this process.
    let fence = SubmissionFence::for_domain(domain).unwrap();
    assert!(fence_refers_to(&fence, &lock));
    assert_eq!(fence.raw_fds().len(), 1);
    for descriptor in fence.raw_fds() {
        // SAFETY: fcntl only reads the flags of a descriptor `fence` owns.
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
    // A domain this process holds no lock for has no fence.
    assert!(SubmissionFence::for_domain("submission-fence-test-unheld").is_err());

    // A submitting child inherits it, then the CLI's own descriptors close
    // with the child still running (a batch handed to nft that has not
    // committed yet).
    let mut command = std::process::Command::new("sleep");
    command.arg("30");
    fence.configure_submitter(&mut command);
    let mut child = command.spawn().unwrap();
    drop(fence);
    drop(cli);

    // Recovery must not judge the state while the child can still commit.
    let recovery = TransactionRunner::new(
        backend.clone(),
        FileStore::new(&directory),
        TestClock::at(1000),
        TestTokens,
    );
    assert_eq!(recovery.rollback("fenced"), Err(TransactionError::Busy));
    let pending = FileStore::new(&directory).load("fenced").unwrap().unwrap();
    assert_eq!(pending.state, TransactionState::Confirmation);
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);

    // Once the child is gone the retry proceeds.
    child.kill().unwrap();
    child.wait().unwrap();
    recovery.rollback("fenced").unwrap();
    assert_eq!(
        FileStore::new(&directory)
            .load("fenced")
            .unwrap()
            .unwrap()
            .state,
        TransactionState::RolledBack
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
    // Released locks leave the fence.
    drop(recovery);
    assert!(SubmissionFence::for_domain(domain).is_err());
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_submitter_dies_with_the_thread_that_spawned_it() {
    let _serial = fork_and_flock_guard();
    let domain = "submission-pdeathsig-test";
    let directory = fresh_test_directory("submission-pdeathsig");
    let store = FileStore::new(&directory);
    store.acquire_domain(domain, "tx").unwrap();
    // Spawned from a short-lived thread: when that thread exits, the kernel
    // kills the submitter (PR_SET_PDEATHSIG), as it would when the CLI dies.
    let mut child = std::thread::spawn(move || {
        let fence = SubmissionFence::for_domain(domain).unwrap();
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        fence.configure_submitter(&mut command);
        command.spawn().unwrap()
    })
    .join()
    .unwrap();
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > std::time::Duration::from_secs(10) {
            let _ = child.kill();
            panic!("the submitter outlived the thread that spawned it");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    store.release_domain(domain, "tx");
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn corrupt_checkpoint_cannot_reach_authorized_reboot_hook() {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    runner.start(plan("corrupt-reboot")).unwrap();
    let mut record = store.load("corrupt-reboot").unwrap().unwrap();
    record.checkpoint.as_mut().unwrap().integrity = "corrupt".into();
    store.save(&record).unwrap();
    backend.reboot_recovery.store(true, Ordering::Relaxed);
    *backend.current.lock().unwrap() = "new-boot".into();
    assert!(matches!(
        runner.rollback("corrupt-reboot"),
        Err(TransactionError::CorruptCheckpoint)
    ));
    assert_eq!(*backend.current.lock().unwrap(), "new-boot");
}

#[derive(Clone)]
struct TestClock(ClockReading);
impl TestClock {
    fn at(seconds: u64) -> Self {
        Self::with_boot(seconds, seconds, "test-boot")
    }

    fn with_boot(wall_clock_seconds: u64, monotonic_seconds: u64, boot_id: &str) -> Self {
        Self(ClockReading {
            wall_clock_seconds,
            monotonic_seconds,
            boot_id: boot_id.into(),
        })
    }
}
impl Clock for TestClock {
    fn now(&self) -> Result<ClockReading> {
        Ok(self.0.clone())
    }
}

/// A clock a test backend can move forward while "working".
#[derive(Clone)]
struct SharedClock(Arc<std::sync::atomic::AtomicU64>);
impl SharedClock {
    fn at(seconds: u64) -> Self {
        Self(Arc::new(std::sync::atomic::AtomicU64::new(seconds)))
    }
    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}
impl Clock for SharedClock {
    fn now(&self) -> Result<ClockReading> {
        let seconds = self.0.load(Ordering::Relaxed);
        Ok(ClockReading {
            wall_clock_seconds: seconds,
            monotonic_seconds: seconds,
            boot_id: "test-boot".into(),
        })
    }
}

struct AdvancingClock(Mutex<std::collections::VecDeque<Result<ClockReading>>>);
impl Clock for AdvancingClock {
    fn now(&self) -> Result<ClockReading> {
        let mut readings = self.0.lock().unwrap();
        if readings.len() > 1 {
            readings.pop_front().unwrap()
        } else {
            readings.front().unwrap().clone()
        }
    }
}

#[test]
fn deadline_expiring_after_arm_or_applying_persistence_never_mutates() {
    for readings in [vec![100, 101], vec![100, 100, 101]] {
        let backend = Backend::new();
        let store = Arc::new(MemoryStore::default());
        let clock = AdvancingClock(Mutex::new(
            readings
                .into_iter()
                .map(|seconds| Ok(TestClock::at(seconds).0))
                .collect(),
        ));
        let runner = TransactionRunner::new(backend.clone(), store.clone(), clock, TestTokens);
        let mut short = plan("expired-before-mutation");
        short.deadline_seconds = 1;
        assert!(matches!(
            runner.start(short),
            Err(TransactionError::Expired)
        ));
        assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
        assert_eq!(*backend.current.lock().unwrap(), "before");
        let failed = store.load("expired-before-mutation").unwrap().unwrap();
        assert_eq!(failed.state, TransactionState::Failure);
        assert!(failed.confirmation_token_hash.is_none());
        assert!(failed.post_apply_fingerprint.is_none());
        assert_eq!(
            failed
                .confirmed_deadline
                .unwrap()
                .wall_clock_deadline_seconds,
            101
        );
        // Failure is terminal: the worker can discard its arm without
        // rollback, and another transaction can acquire the same domain.
        runner.start(plan("next-after-expired-arm")).unwrap();
        assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn uncertain_clock_after_arming_never_mutates() {
    for final_reading in [
        Err(TransactionError::Backend("clock unavailable".into())),
        Ok(TestClock::with_boot(100, 100, "new-boot").0),
    ] {
        for after_persistence in [false, true] {
            let backend = Backend::new();
            let store = Arc::new(MemoryStore::default());
            let mut readings = std::collections::VecDeque::from([Ok(TestClock::at(100).0)]);
            if after_persistence {
                readings.push_back(Ok(TestClock::at(100).0));
            }
            readings.push_back(final_reading.clone());
            let runner = TransactionRunner::new(
                backend.clone(),
                store.clone(),
                AdvancingClock(Mutex::new(readings)),
                TestTokens,
            );
            assert!(
                runner
                    .start(plan("clock-uncertain-before-mutation"))
                    .is_err()
            );
            assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
            assert_eq!(*backend.current.lock().unwrap(), "before");
            assert_eq!(
                store
                    .load("clock-uncertain-before-mutation")
                    .unwrap()
                    .unwrap()
                    .state,
                TransactionState::Failure
            );
        }
    }
}

#[test]
fn zero_duration_deadline_refuses_before_mutation() {
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    let mut immediate = plan("zero-duration");
    immediate.deadline_seconds = 0;
    assert_eq!(runner.start(immediate), Err(TransactionError::Expired));
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.load("zero-duration").unwrap().unwrap().state,
        TransactionState::Failure
    );
    runner.start(plan("after-zero-duration")).unwrap();
}
#[test]
fn backend_refusal_before_mutation_fails_without_rollback_or_a_stuck_domain() {
    let backend = Backend::new();
    backend
        .refuse_before_mutation
        .store(true, Ordering::Relaxed);
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    // The inner error is what the caller sees.
    assert_eq!(
        runner.start(plan("refused")),
        Err(TransactionError::Backend("live target changed".into()))
    );
    let record = store.load("refused").unwrap().unwrap();
    assert_eq!(record.state, TransactionState::Failure);
    // Nothing was applied, so nothing may be recorded as applied or rolled
    // back, even though the foreign fingerprint moved meanwhile.
    assert_eq!(record.post_apply_fingerprint, None);
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    // The domain is free for the next transaction.
    backend
        .refuse_before_mutation
        .store(false, Ordering::Relaxed);
    *backend.current.lock().unwrap() = "before".into();
    runner.start(plan("after-refusal")).unwrap();
}

#[test]
fn deadline_passing_during_backend_revalidation_refuses_before_mutation() {
    let clock = SharedClock::at(100);
    let mut backend = Backend::new();
    backend.revalidation_advances = Some(clock.clone());
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(backend.clone(), store.clone(), clock.clone(), TestTokens);
    let mut short = plan("slow-revalidation");
    short.deadline_seconds = 10;
    // The runner's own checks pass at t=100; the backend then spends 11 s on
    // read-only revalidation, past the 10 s deadline.
    backend.revalidation_seconds.store(11, Ordering::Relaxed);
    assert_eq!(runner.start(short), Err(TransactionError::Expired));
    let record = store.load("slow-revalidation").unwrap().unwrap();
    assert_eq!(record.state, TransactionState::Failure);
    assert_eq!(record.post_apply_fingerprint, None);
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    // Revalidation that finishes inside the deadline still applies.
    backend.revalidation_seconds.store(3, Ordering::Relaxed);
    let mut in_time = plan("fast-revalidation");
    in_time.deadline_seconds = 10;
    runner.start(in_time).unwrap();
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 1);
}

/// A notice that blocks (a paused terminal, a stalled SSH channel) must not
/// hand the batch over after the deadline: the deadline is checked after it.
#[test]
fn deadline_passing_during_the_before_submit_notice_refuses_before_mutation() {
    let clock = SharedClock::at(100);
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let stall = Arc::new(std::sync::atomic::AtomicU64::new(11));
    let notice_clock = clock.clone();
    let notice_stall = stall.clone();
    let runner = TransactionRunner::new(backend.clone(), store.clone(), clock, TestTokens)
        .with_before_submit(Box::new(move || {
            // Blocked writing the review, modelled as time passing.
            notice_clock.advance(notice_stall.load(Ordering::Relaxed));
            Ok(())
        }));
    let mut short = plan("stalled-notice");
    short.deadline_seconds = 10;
    assert_eq!(runner.start(short), Err(TransactionError::Expired));
    let record = store.load("stalled-notice").unwrap().unwrap();
    assert_eq!(record.state, TransactionState::Failure);
    assert_eq!(record.post_apply_fingerprint, None);
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    // A notice that returns inside the deadline still applies.
    stall.store(3, Ordering::Relaxed);
    let mut in_time = plan("prompt-notice");
    in_time.deadline_seconds = 10;
    runner.start(in_time).unwrap();
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn backend_apply_error_of_unknown_extent_is_still_recovered() {
    // Contrast: an ordinary apply error may have changed something, so it
    // keeps going through recovery and is never downgraded to a refusal.
    let backend = Backend::new();
    backend.fail_apply.store(true, Ordering::Relaxed);
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    assert!(runner.start(plan("unknown-extent")).is_err());
    let record = store.load("unknown-extent").unwrap().unwrap();
    assert_ne!(record.state, TransactionState::Failure);
    // What was live after the failure is kept for the operator, but it is
    // never promoted to post-Apply proof.
    assert_eq!(record.post_apply_fingerprint, None);
    assert!(
        record
            .diagnostics
            .contains(&format!("{FAILED_APPLY_OBSERVATION}foreign-state-moved"))
    );
}

#[test]
fn a_failed_submission_never_authorizes_deleting_what_is_live() {
    // The submission failed while someone else's state (for the nftables
    // backend: another marked table) was live. With no owned-scope view the
    // runner has no post-Apply proof and refuses; with one, a state in the
    // backend's own format that is not what was applied refuses too.
    for owned in [None, Some(OwnedRollbackState::Changed)] {
        let backend = Backend::new();
        backend.fail_apply.store(true, Ordering::Relaxed);
        *backend.owned_state.lock().unwrap() = owned;
        let store = Arc::new(MemoryStore::default());
        let runner = TransactionRunner::new(
            backend.clone(),
            store.clone(),
            TestClock::at(100),
            TestTokens,
        );
        assert!(runner.start(plan("failed-submission")).is_err());
        let record = store.load("failed-submission").unwrap().unwrap();
        assert_eq!(record.state, TransactionState::RollbackFailure, "{owned:?}");
        assert_eq!(
            backend.rollback_calls.load(Ordering::Relaxed),
            0,
            "{owned:?}"
        );
        assert_eq!(*backend.current.lock().unwrap(), "foreign-state-moved");
        // A later automatic retry refuses the same way.
        assert!(runner.rollback("failed-submission").is_err());
        assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn unsupported_owned_state_needs_the_operator_and_a_success_path_fingerprint() {
    // Automatic recovery never writes through an unverifiable owned state.
    let (backend, store, runner) =
        started_with_foreign_drift("historical", OwnedRollbackState::Unsupported);
    *backend.current.lock().unwrap() = "after".into();
    assert!(matches!(
        runner.rollback("historical"),
        Err(TransactionError::RecoveryBlocked(_))
    ));
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.load("historical").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );
    // The operator path goes through the whole-state guards with the
    // post-Apply fingerprint recorded on the success path.
    *backend.owned_state.lock().unwrap() = Some(OwnedRollbackState::Unsupported);
    runner.rollback_by_operator("historical").unwrap();
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        backend.fingerprint_rollback_calls.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        store.load("historical").unwrap().unwrap().state,
        TransactionState::RolledBack
    );

    // ...and still refuses when the whole state moved on since Apply.
    let (backend, _, runner) =
        started_with_foreign_drift("historical-moved", OwnedRollbackState::Unsupported);
    assert_eq!(
        runner.rollback_by_operator("historical-moved"),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);

    // Without a success-path post-Apply fingerprint there is nothing to
    // authorize the write, even for the operator.
    let (backend, store, runner) =
        started_with_foreign_drift("historical-no-proof", OwnedRollbackState::Unsupported);
    let mut record = store.load("historical-no-proof").unwrap().unwrap();
    record.post_apply_fingerprint = None;
    store.save(&record).unwrap();
    assert_eq!(
        runner.rollback_by_operator("historical-no-proof"),
        Err(TransactionError::PostApplyFingerprintUnavailable)
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
}

#[test]
fn records_from_other_recovery_semantics_need_the_operator() {
    let (backend, store, runner) =
        started_with_foreign_drift("pre-fence", OwnedRollbackState::AsApplied);
    *backend.automatic_block.lock().unwrap() =
        Some("created without the submission fence; check for an outstanding nft".into());
    let error = runner.rollback("pre-fence").unwrap_err();
    assert!(
        matches!(&error, TransactionError::RecoveryBlocked(reason) if reason.contains("outstanding nft")),
        "{error:?}"
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    let blocked = store.load("pre-fence").unwrap().unwrap();
    assert_eq!(blocked.state, TransactionState::RollbackFailure);
    assert!(
        blocked
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("operator action required"))
    );
    // The supervisor's sweep is automatic too.
    assert!(runner.recover().is_err());
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 0);
    // After checking, the operator's rollback runs the ordinary guards.
    runner.rollback_by_operator("pre-fence").unwrap();
    assert_eq!(backend.rollback_owned_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        store.load("pre-fence").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
}

struct TestTokens;
impl TokenSource for TestTokens {
    fn token(&self) -> Result<String> {
        Ok("test-token-never-persisted".into())
    }
}

#[derive(Clone)]
struct Backend {
    apply_calls: Arc<std::sync::atomic::AtomicUsize>,
    current: Arc<Mutex<String>>,
    partial: Arc<AtomicBool>,
    fail_rollback: Arc<AtomicBool>,
    reboot_recovery: Arc<AtomicBool>,
    /// The boot changed and the recovery arm cannot be read.
    reboot_arm_missing: Arc<AtomicBool>,
    /// `apply_record` refuses before changing anything, while foreign state
    /// has moved since the checkpoint.
    refuse_before_mutation: Arc<AtomicBool>,
    /// `apply_record` fails without saying whether anything changed.
    fail_apply: Arc<AtomicBool>,
    rollback_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Clock moved forward by `revalidation_seconds` inside `apply_record`,
    /// before the backend's last guard.
    revalidation_advances: Option<SharedClock>,
    revalidation_seconds: Arc<std::sync::atomic::AtomicU64>,
    /// Owned-scope rollback state reported by the backend; `None` keeps the
    /// runner's whole-state guards. A rollback moves it to `AtCheckpoint`
    /// unless `rollback_leaves_owned_changed` is set.
    owned_state: Arc<Mutex<Option<OwnedRollbackState>>>,
    rollback_leaves_owned_changed: Arc<AtomicBool>,
    rollback_owned_calls: Arc<std::sync::atomic::AtomicUsize>,
    fingerprint_rollback_calls: Arc<std::sync::atomic::AtomicUsize>,
    /// Every read of the whole state fails with this backend error.
    read_error: Arc<Mutex<Option<String>>>,
    /// Reason the backend blocks automatic recovery of every record.
    automatic_block: Arc<Mutex<Option<String>>>,
    /// What `apply` reports other managers' state did.
    foreign: Arc<Mutex<Option<ForeignMove>>>,
    /// What `readmits` answers, and what it was asked about.
    readmitted: Arc<Mutex<Option<bool>>>,
    checkpoint_error: Arc<Mutex<Option<String>>>,
    readmissions: Arc<Mutex<Vec<String>>>,
    /// Seconds the clock moves inside `readmits`.
    readmission_seconds: Arc<std::sync::atomic::AtomicU64>,
    /// The state moves again between the batch and the comparison after it.
    moves_after_apply: Arc<AtomicBool>,
    /// The state `verify` leaves behind, having only read it.
    moves_in_verify: Arc<Mutex<Option<String>>>,
    /// The whole-state restore leaves the state other than the plan's, with
    /// the owned state as given.
    restored_beside_a_move: Arc<Mutex<Option<OwnedRollbackState>>>,
}
impl Backend {
    fn new() -> Self {
        Self {
            apply_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            current: Arc::new(Mutex::new("before".into())),
            partial: Arc::new(AtomicBool::new(false)),
            fail_rollback: Arc::new(AtomicBool::new(false)),
            reboot_arm_missing: Arc::default(),
            reboot_recovery: Arc::new(AtomicBool::new(false)),
            refuse_before_mutation: Arc::new(AtomicBool::new(false)),
            fail_apply: Arc::new(AtomicBool::new(false)),
            rollback_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            revalidation_advances: None,
            revalidation_seconds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            owned_state: Arc::new(Mutex::new(None)),
            rollback_leaves_owned_changed: Arc::new(AtomicBool::new(false)),
            rollback_owned_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            fingerprint_rollback_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            read_error: Arc::new(Mutex::new(None)),
            automatic_block: Arc::new(Mutex::new(None)),
            checkpoint_error: Arc::default(),
            foreign: Arc::new(Mutex::new(None)),
            readmitted: Arc::new(Mutex::new(Some(false))),
            readmissions: Arc::default(),
            readmission_seconds: Arc::default(),
            moves_after_apply: Arc::default(),
            moves_in_verify: Arc::default(),
            restored_beside_a_move: Arc::default(),
        }
    }
}
impl TransactionBackend for Backend {
    fn change_artifact(&self, _: &TransactionPlan) -> Result<Option<ChangeArtifact>> {
        Ok(Some(ChangeArtifact {
            format: "test-document".into(),
            version: 1,
            document: "{\"operation\":\"reviewed\"}".into(),
        }))
    }
    fn apply_record(
        &self,
        record: &TransactionRecord,
        artifact: Option<&ChangeArtifact>,
        before_mutation: &dyn Fn() -> Result<()>,
    ) -> Result<ApplyReport> {
        assert_eq!(
            artifact.as_ref().map(|artifact| artifact.document.as_str()),
            Some("{\"operation\":\"reviewed\"}")
        );
        if self.refuse_before_mutation.load(Ordering::Relaxed) {
            *self.current.lock().unwrap() = "foreign-state-moved".into();
            return Err(TransactionError::RefusedBeforeMutation(Box::new(
                TransactionError::Backend("live target changed".into()),
            )));
        }
        if self.fail_apply.load(Ordering::Relaxed) {
            *self.current.lock().unwrap() = "foreign-state-moved".into();
            return Err(TransactionError::Backend("batch outcome unknown".into()));
        }
        // Slow read-only revalidation, modelled as time passing.
        if let Some(clock) = &self.revalidation_advances {
            clock.advance(self.revalidation_seconds.load(Ordering::Relaxed));
        }
        before_mutation()
            .map_err(|error| TransactionError::RefusedBeforeMutation(Box::new(error)))?;
        self.apply(&record.plan)
    }
    fn readmits(&self, _: &TransactionPlan, expected: &str) -> Result<bool> {
        self.readmissions.lock().unwrap().push(expected.into());
        if let Some(clock) = &self.revalidation_advances {
            clock.advance(self.readmission_seconds.load(Ordering::Relaxed));
        }
        self.readmitted
            .lock()
            .unwrap()
            .ok_or_else(|| TransactionError::Backend("not admitted".into()))
    }
    fn owned_rollback_state(&self, _: &TransactionRecord) -> Result<Option<OwnedRollbackState>> {
        Ok(*self.owned_state.lock().unwrap())
    }
    fn rollback_owned(&self, _: &TransactionRecord, checkpoint: &Checkpoint) -> Result<()> {
        self.rollback_owned_calls.fetch_add(1, Ordering::Relaxed);
        self.rollback(checkpoint)
    }
    fn rollback_if_fingerprint(
        &self,
        expected: &str,
        record: &TransactionRecord,
        checkpoint: &Checkpoint,
    ) -> Result<()> {
        self.fingerprint_rollback_calls
            .fetch_add(1, Ordering::Relaxed);
        if self.current_fingerprint(&record.plan.ownership_domain)? != expected {
            return Err(TransactionError::OwnershipChanged);
        }
        if self.owned_state.lock().unwrap().is_none() {
            return self.rollback(checkpoint);
        }
        // Operator path through an unverifiable owned state: the whole state
        // returns to `before`, whatever the owned-scope view says.
        self.rollback_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(owned) = *self.restored_beside_a_move.lock().unwrap() {
            *self.current.lock().unwrap() = "before and more".into();
            *self.owned_state.lock().unwrap() = Some(owned);
            return Ok(());
        }
        *self.current.lock().unwrap() = "before".into();
        Ok(())
    }
    fn automatic_recovery_blocked(&self, _: &TransactionRecord) -> Option<String> {
        self.automatic_block.lock().unwrap().clone()
    }
    fn restore_checkpoint_after_reboot(&self, record: &TransactionRecord) -> Result<bool> {
        if self.reboot_arm_missing.load(Ordering::Relaxed) {
            return Err(TransactionError::Store("No such file or directory".into()));
        }
        if !self.reboot_recovery.load(Ordering::Relaxed) {
            return Ok(false);
        }
        assert!(record.checkpoint.as_ref().unwrap().is_intact());
        assert!(record.confirmed_deadline.is_some());
        *self.current.lock().unwrap() = "restored-owned-with-new-foreign-state".into();
        Ok(true)
    }
    fn preflight(&self, _: &TransactionPlan) -> Result<()> {
        Ok(())
    }
    fn checkpoint(&self, _: &TransactionPlan) -> Result<Checkpoint> {
        if let Some(error) = self.checkpoint_error.lock().unwrap().clone() {
            return Err(TransactionError::Backend(error));
        }
        Ok(Checkpoint::new(
            BTreeMap::from([("owned".into(), "old".into())]),
            BTreeSet::from(["foreign".into()]),
            "before".into(),
        ))
    }
    fn current_fingerprint(&self, _: &str) -> Result<String> {
        if let Some(error) = self.read_error.lock().unwrap().clone() {
            return Err(TransactionError::Backend(error));
        }
        Ok(self.current.lock().unwrap().clone())
    }
    fn apply(&self, _: &TransactionPlan) -> Result<ApplyReport> {
        self.apply_calls.fetch_add(1, Ordering::Relaxed);
        *self.current.lock().unwrap() = if self.moves_after_apply.load(Ordering::Relaxed) {
            "after and more".into()
        } else {
            "after".into()
        };
        Ok(ApplyReport {
            complete: !self.partial.load(Ordering::Relaxed),
            ownership_fingerprint: "after".into(),
            foreign: self
                .foreign
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(ForeignMove::Unchanged),
        })
    }
    fn verify(&self, _: &TransactionPlan) -> Result<()> {
        if let Some(moved) = self.moves_in_verify.lock().unwrap().clone() {
            *self.current.lock().unwrap() = moved;
        }
        Ok(())
    }
    fn rollback(&self, _: &Checkpoint) -> Result<()> {
        self.rollback_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_rollback.load(Ordering::Relaxed) {
            return Err(TransactionError::Backend(
                "rollback backend unavailable\nsecret".into(),
            ));
        }
        let mut owned = self.owned_state.lock().unwrap();
        if owned.is_some() {
            // Owned-scope rollback restores only the owned state; the
            // foreign part of `current` is left as it is.
            *owned = Some(
                if self.rollback_leaves_owned_changed.load(Ordering::Relaxed) {
                    OwnedRollbackState::Changed
                } else {
                    OwnedRollbackState::AtCheckpoint
                },
            );
            return Ok(());
        }
        *self.current.lock().unwrap() = "before".into();
        Ok(())
    }
}

fn plan(id: &str) -> TransactionPlan {
    TransactionPlan {
        transaction_id: id.into(),
        ownership_domain: "host:manyfw".into(),
        operations: vec![Operation {
            resource: "owned".into(),
            description: "change".into(),
            planned_operation: Some(PlanOperation::SetManagedDefault {
                action: crate::Action::Deny,
                path: crate::backend::PacketPath::Input,
                family: crate::backend::AddressFamily::Ipv4,
                managed_resource: Some("owned".into()),
            }),
        }],
        preconditions: vec!["capability".into()],
        ownership_fingerprint: "before".into(),
        deadline_seconds: 100,
    }
}

/// A state that moved only in what the backend tolerates, and that admits the
/// plan again, does not stop Apply or `confirm`; anything else does what it
/// did before (audit M2).
#[test]
fn a_moved_state_proceeds_only_when_the_backend_readmits_it() {
    for (answer, proceeds) in [(Some(true), true), (Some(false), false), (None, false)] {
        // Between the plan's fingerprint and the commit, after the batch, and
        // before `confirm`.
        for moment in ["before", "after", "confirm"] {
            let store = Arc::new(MemoryStore::default());
            let backend = Backend::new();
            *backend.readmitted.lock().unwrap() = answer;
            if moment == "before" {
                *backend.current.lock().unwrap() = "before and more".into();
            }
            backend
                .moves_after_apply
                .store(moment == "after", Ordering::Relaxed);
            let runner = TransactionRunner::new(
                backend.clone(),
                store.clone(),
                TestClock::at(1),
                TestTokens,
            );
            let outcome = runner.start(plan("tx")).and_then(|token| {
                if moment == "confirm" {
                    *backend.current.lock().unwrap() = "after and more".into();
                }
                runner.confirm("tx", &token)
            });
            let state = store.load("tx").unwrap().unwrap().state;
            assert_eq!(
                outcome.is_ok(),
                proceeds,
                "{moment} {answer:?}: {outcome:?}"
            );
            assert_eq!(
                state == TransactionState::Confirmed,
                proceeds,
                "{moment} {answer:?}: {state:?}"
            );
            // What moved while the change was pending and was admitted
            // again is noted; a move before it was applied is not.
            let progress = store.load("tx").unwrap().unwrap().progress;
            assert_eq!(
                progress
                    .iter()
                    .filter(|step| *step == FOREIGN_READMITTED)
                    .count(),
                usize::from(proceeds && moment != "before"),
                "{moment} {answer:?}: {progress:?}"
            );
            // An admission that could not be made says why, beside the
            // error that keeps its meaning.
            let diagnostics = store.load("tx").unwrap().unwrap().diagnostics;
            let reason = format!("{NOT_READMITTED}backend: not admitted");
            assert_eq!(
                diagnostics.contains(&reason),
                answer.is_none(),
                "{moment} {answer:?}: {diagnostics:?}"
            );
            if !proceeds {
                assert_eq!(outcome, Err(TransactionError::OwnershipChanged), "{moment}");
            }
            let asked = backend.readmissions.lock().unwrap().clone();
            let expected = if moment == "before" {
                "before"
            } else {
                "after"
            };
            assert_eq!(
                asked.first().map(String::as_str),
                Some(expected),
                "{moment}"
            );
        }
    }
}

/// A checkpoint that could not admit the changed state again ends as the
/// same change does at the other gates, with why; any other failure of it
/// stays itself.
#[test]
fn a_checkpoint_that_is_not_readmitted_says_why() {
    let readmission = format!("{NOT_READMITTED}backend: not admitted");
    for (failure, ends) in [
        (readmission.as_str(), TransactionError::OwnershipChanged),
        ("nft failed", TransactionError::Backend("nft failed".into())),
    ] {
        let store = Arc::new(MemoryStore::default());
        let backend = Backend::new();
        *backend.checkpoint_error.lock().unwrap() = Some(failure.into());
        let runner =
            TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);
        assert_eq!(runner.start(plan("tx")).map(|_| ()), Err(ends.clone()));
        assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
        let record = store.load("tx").unwrap().unwrap();
        assert_eq!(record.state, TransactionState::Failure);
        assert_eq!(
            record.diagnostics.contains(&readmission),
            ends == TransactionError::OwnershipChanged,
            "{:?}",
            record.diagnostics
        );
        assert_eq!(record.diagnostics.last(), Some(&ends.to_string()));
    }
}

/// What moved while the applied rules were being verified was compared with
/// nothing yet: it is admitted like any later move, and never becomes the
/// state `confirm` expects.
#[test]
fn a_state_that_moved_during_verify_is_judged_not_recorded() {
    for answer in [Some(true), Some(false), None] {
        let store = Arc::new(MemoryStore::default());
        let backend = Backend::new();
        *backend.readmitted.lock().unwrap() = answer;
        *backend.moves_in_verify.lock().unwrap() = Some("after and more".into());
        *backend.owned_state.lock().unwrap() = Some(OwnedRollbackState::AsApplied);
        let runner =
            TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);
        let started = runner.start(plan("tx"));
        let record = store.load("tx").unwrap().unwrap();
        assert_eq!(
            record.post_apply_fingerprint.as_deref(),
            Some("after"),
            "{answer:?}"
        );
        assert_eq!(
            *backend.readmissions.lock().unwrap(),
            ["after"],
            "{answer:?}"
        );
        if answer == Some(true) {
            // `confirm` judges the same move again, against the same state.
            runner.confirm("tx", &started.unwrap()).unwrap();
            assert_eq!(*backend.readmissions.lock().unwrap(), ["after", "after"]);
        } else {
            assert!(started.is_err(), "{answer:?}");
            assert_eq!(record.state, TransactionState::RolledBack, "{answer:?}");
        }
    }
}

/// What the backend says moved across the change itself never becomes what
/// `confirm` expects unless it was admitted (audit 2, M1).
#[test]
fn a_foreign_move_across_the_change_rolls_back_unless_admitted() {
    let why = || "allow rule ssh conflicts".to_owned();
    for (moved, proceeds) in [
        (ForeignMove::Unchanged, true),
        (ForeignMove::Readmitted, true),
        (ForeignMove::Changed(None), false),
        (ForeignMove::Changed(Some(why())), false),
    ] {
        let store = Arc::new(MemoryStore::default());
        let backend = Backend::new();
        *backend.foreign.lock().unwrap() = Some(moved.clone());
        *backend.owned_state.lock().unwrap() = Some(OwnedRollbackState::AsApplied);
        let runner =
            TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);
        let started = runner.start(plan("tx"));
        let record = store.load("tx").unwrap().unwrap();
        assert_eq!(started.is_ok(), proceeds, "{moved:?}");
        assert_eq!(
            record.state == TransactionState::RolledBack,
            !proceeds,
            "{moved:?}: {:?}",
            record.state
        );
        assert_eq!(
            record.progress.contains(&FOREIGN_READMITTED.to_owned()),
            moved == ForeignMove::Readmitted,
            "{moved:?}"
        );
        assert_eq!(
            record
                .diagnostics
                .contains(&format!("{NOT_READMITTED}{}", why())),
            moved == ForeignMove::Changed(Some(why())),
            "{moved:?}: {:?}",
            record.diagnostics
        );
    }
}

/// The admission at `confirm` runs inside the deadline.
#[test]
fn a_readmission_that_outlasts_the_deadline_rolls_back() {
    let store = Arc::new(MemoryStore::default());
    let clock = SharedClock::at(1);
    let mut backend = Backend::new();
    backend.revalidation_advances = Some(clock.clone());
    *backend.readmitted.lock().unwrap() = Some(true);
    let runner = TransactionRunner::new(backend.clone(), store.clone(), clock, TestTokens);
    let token = runner.start(plan("tx")).unwrap();
    // Recovery goes by the owned state, which the moved elements leave alone.
    *backend.owned_state.lock().unwrap() = Some(OwnedRollbackState::AsApplied);
    backend.readmission_seconds.store(200, Ordering::Relaxed);
    *backend.current.lock().unwrap() = "after and more".into();
    assert_eq!(runner.confirm("tx", &token), Err(TransactionError::Expired));
    assert_ne!(
        store.load("tx").unwrap().unwrap().state,
        TransactionState::Confirmed
    );
}

/// An operator's rollback of an unverifiable owned state goes by the whole
/// state. Set elements admitted since the plan leave it other than the plan's
/// after a restore that worked: the owned state says that it did.
#[test]
fn a_restore_that_left_the_owned_state_at_the_checkpoint_is_a_rollback() {
    for (after, restored) in [
        (OwnedRollbackState::AtCheckpoint, true),
        (OwnedRollbackState::AsApplied, false),
        (OwnedRollbackState::Changed, false),
        (OwnedRollbackState::Unsupported, false),
    ] {
        let store = Arc::new(MemoryStore::default());
        let backend = Backend::new();
        let runner =
            TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);
        runner.start(plan("tx")).unwrap();
        *backend.owned_state.lock().unwrap() = Some(OwnedRollbackState::Unsupported);
        *backend.restored_beside_a_move.lock().unwrap() = Some(after);
        let outcome = runner.rollback_by_operator("tx");
        let state = store.load("tx").unwrap().unwrap().state;
        assert_eq!(outcome.is_ok(), restored, "{after:?}: {outcome:?}");
        assert_eq!(
            state == TransactionState::RolledBack,
            restored,
            "{after:?}: {state:?}"
        );
    }
}

#[test]
fn repeated_rollback_diagnostics_are_deduplicated_and_bounded() {
    let mut record = TransactionRecord {
        plan: plan("bounded-diagnostics"),
        state: TransactionState::RollbackFailure,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: Vec::new(),
        diagnostics: Vec::new(),
    };
    let repeated = TransactionError::Backend("backend unavailable".into());
    for _ in 0..100 {
        push_rollback_diagnostic(&mut record, &repeated);
    }
    assert_eq!(record.diagnostics.len(), 1);
    for index in 0..(MAX_ROLLBACK_DIAGNOSTICS + 4) {
        push_rollback_diagnostic(
            &mut record,
            &TransactionError::Backend(format!("failure {index}")),
        );
    }
    assert_eq!(record.diagnostics.len(), MAX_ROLLBACK_DIAGNOSTICS);
    assert_eq!(record.diagnostics.first().unwrap(), "backend: failure 4");
    assert_eq!(record.diagnostics.last().unwrap(), "backend: failure 19");
    record.diagnostics = (0..(MAX_ROLLBACK_DIAGNOSTICS + 5))
        .map(|index| format!("legacy diagnostic {index}"))
        .collect();
    push_rollback_diagnostic(&mut record, &repeated);
    assert_eq!(record.diagnostics.len(), MAX_ROLLBACK_DIAGNOSTICS);
    assert_eq!(record.diagnostics.first().unwrap(), "legacy diagnostic 6");
    assert_eq!(
        record.diagnostics.last().unwrap(),
        "backend: backend unavailable"
    );
}

#[test]
fn planner_conversion_refuses_blocked_or_foreign_plans() {
    let preconditions = crate::backend::Preconditions {
        input_fingerprint: "fnv1a64:test".into(),
        observation_generation: 1,
        backend_identity: "test".into(),
        backend_version: None,
        required_hooks: Vec::new(),
        required_priorities: Vec::new(),
        hooks_without_foreign_chains: Vec::new(),
        policy_priorities: Vec::new(),
        backend: crate::backend::BackendKind::Nftables,
        mode: crate::backend::BackendMode::NativeNftables,
    };
    let blocked = DiagnosticPlan {
        local_source_advisories: Vec::new(),
        forward_default_closures: Vec::new(),
        output_warnings: Vec::new(),
        nat_warnings: Vec::new(),
        input_warnings: Vec::new(),
        version: 1,
        applicability: PlanApplicability::Blocked {
            reasons: Vec::new(),
        },
        operations: Vec::new(),
        preconditions: preconditions.clone(),
        ownership: Vec::new(),
        unknowns: Vec::new(),
        explanations: Vec::new(),
    };
    assert!(matches!(
        TransactionPlan::from_diagnostic_plan(
            &blocked,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        ),
        Err(TransactionError::InvalidState)
    ));
    let operation = PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "allow-web".into(),
        source: crate::Selector::Cidr("192.0.2.0/24".parse().unwrap()),
        source_interfaces: Vec::new(),
        source_subnets: Box::new(vec!["192.0.2.0/24".parse().unwrap()]),
        destination: crate::Selector::Host("web".into()),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: crate::backend::PacketPath::Input,
        family: crate::backend::AddressFamily::Ipv4,
        action: crate::Action::Allow,
        protocol: crate::Protocol::Tcp,
        ports: crate::PortScope::Specific(vec![crate::PortRange {
            start: 443,
            end: 443,
        }]),
        host_port: None,
        container_port: None,
        host_address: Box::new(None),
        publication: None,
        container_targets: Box::default(),
        managed_resource: Some("manyfw-input-v4".into()),
        destination_subnets: Box::default(),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    };
    let applicable = DiagnosticPlan {
        applicability: PlanApplicability::Applicable,
        ownership: vec![crate::backend::OwnershipBoundary {
            resource: "manyfw-input-v4".into(),
            owner: Ownership::Manyfw,
            reason: "observed managed resource".into(),
        }],
        operations: vec![operation.clone()],
        ..blocked.clone()
    };
    let converted = TransactionPlan::from_diagnostic_plan(
        &applicable,
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
    assert_eq!(converted.operations[0].resource, "manyfw-input-v4");
    assert!(converted.operations[0].description.contains("allow-web"));
    assert_eq!(
        converted.operations[0].planned_operation.as_ref(),
        Some(&operation)
    );
    let persisted = serde_json::to_vec(&converted).unwrap();
    let restored: TransactionPlan = serde_json::from_slice(&persisted).unwrap();
    assert_eq!(
        restored.operations[0].planned_operation.as_ref(),
        Some(&operation)
    );
    let legacy_operation: Operation =
        serde_json::from_str(r#"{"resource":"owned","description":"legacy"}"#).unwrap();
    assert!(legacy_operation.planned_operation.is_none());

    // Issue #63: the raw converter takes a plan as given, so every unknown
    // blocks it, a local-source advisory and its rendering included: a
    // caller could construct or deserialize them (the review's fixture is
    // an advisory claiming "backend observation is incomplete"). Only
    // `from_planner_input`, which computes the plan itself, sets aside the
    // planner's own advisories (tested in backend::tests).
    use crate::backend::LocalSourceAdvisory;
    let advisory = |family, reason: &str| LocalSourceAdvisory {
        family,
        reason: reason.into(),
    };
    let ipv4 = advisory(
        crate::backend::AddressFamily::Ipv4,
        "/proc/sys/net/ipv4/ip_nonlocal_bind is 1",
    );
    let forged = advisory(
        crate::backend::AddressFamily::Ipv4,
        "backend observation is incomplete",
    );
    let with = |advisories: &[&LocalSourceAdvisory], unknowns: &[String]| DiagnosticPlan {
        unknowns: unknowns.to_vec(),
        forward_default_closures: Vec::new(),
        output_warnings: Vec::new(),
        nat_warnings: Vec::new(),
        input_warnings: Vec::new(),
        local_source_advisories: advisories
            .iter()
            .map(|advisory| (*advisory).clone())
            .collect(),
        ..applicable.clone()
    };
    let convert = |plan: &DiagnosticPlan| {
        TransactionPlan::from_diagnostic_plan(
            plan,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        )
    };
    for (label, plan) in [
        ("the planner's shape", with(&[&ipv4], &[ipv4.rendered()])),
        ("a forged advisory", with(&[&forged], &[forged.rendered()])),
        (
            "an exact-prefix look-alike",
            with(
                &[],
                &[
                    "plan-time IPv4 local sources are unknown: backend observation is incomplete"
                        .to_owned(),
                ],
            ),
        ),
        (
            "the bare prefix",
            with(
                &[],
                &["plan-time IPv4 local sources are unknown: ".to_owned()],
            ),
        ),
        (
            "composite text",
            with(
                &[&ipv4],
                &[format!(
                    "{}; host routes coverage is incomplete",
                    ipv4.rendered()
                )],
            ),
        ),
    ] {
        assert!(
            matches!(convert(&plan), Err(TransactionError::InvalidState)),
            "{label}"
        );
        assert!(
            TransactionPlan::refusal_reasons(&plan)
                .iter()
                .any(|reason| reason.starts_with("the plan has an unresolved unknown: ")),
            "{label}"
        );
    }

    // Apply's refusal says why (issue #63 packet-verdicts run 47352271698
    // only showed "transaction is not in an applicable state").
    let refused = DiagnosticPlan {
        applicability: PlanApplicability::Blocked {
            reasons: vec![crate::backend::BlockReason::Unknown {
                detail: "allow rule r1 conflicts with foreign rule".into(),
            }],
        },
        ownership: Vec::new(),
        ..applicable.clone()
    };
    assert_eq!(
        TransactionPlan::refusal_reasons(&refused),
        vec![
            "the plan is blocked: allow rule r1 conflicts with foreign rule".to_owned(),
            "the plan has no ownership boundary".to_owned(),
        ]
    );

    let foreign = DiagnosticPlan {
        ownership: vec![crate::backend::OwnershipBoundary {
            resource: "manyfw-input-v4".into(),
            owner: Ownership::Docker,
            reason: "foreign owner".into(),
        }],
        ..applicable
    };
    assert!(matches!(
        TransactionPlan::from_diagnostic_plan(
            &foreign,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        ),
        Err(TransactionError::OwnershipChanged)
    ));
}

fn forward_drop_plan(action: crate::Action) -> DiagnosticPlan {
    DiagnosticPlan {
        local_source_advisories: Vec::new(),
        forward_default_closures: Vec::new(),
        output_warnings: Vec::new(),
        nat_warnings: Vec::new(),
        input_warnings: Vec::new(),
        version: 1,
        applicability: PlanApplicability::Applicable,
        operations: vec![
            PlanOperation::EnsureRule {
                excluded_destination_interfaces: Box::new(Vec::new()),
                source_set: None,
                rule_id: "deny-published-web".into(),
                source: crate::Selector::Cidr("198.18.51.2/32".parse().unwrap()),
                source_interfaces: Vec::new(),
                source_subnets: Box::new(vec!["198.18.51.2/32".parse().unwrap()]),
                destination: crate::Selector::Docker("web".into()),
                priority: 10,
                requires_dnat_original_destination: false,
                requires_conntrack: true,
                path: crate::backend::PacketPath::Forward,
                family: crate::backend::AddressFamily::Ipv4,
                action,
                protocol: crate::Protocol::Tcp,
                ports: crate::PortScope::Specific(vec![crate::PortRange {
                    start: 8080,
                    end: 8080,
                }]),
                host_port: Some(18080),
                container_port: Some(8080),
                publication: Some(crate::docker::PublicationMechanism::Nat),
                container_targets: Box::new(vec![crate::docker::ContainerAddress {
                    network: "bridge".into(),
                    address: "172.18.0.20".parse().unwrap(),
                    provenance: crate::docker::FieldProvenance::DockerInspection,
                }]),
                host_address: Box::new(Some("198.18.51.1".parse().unwrap())),
                managed_resource: Some("manyfw-forward-v4".into()),
                destination_subnets: Box::default(),
                destination_interfaces: Box::default(),
                excluded_source_interfaces: Box::default(),
            },
            PlanOperation::SetManagedDefault {
                action: crate::Action::Allow,
                path: crate::backend::PacketPath::Input,
                family: crate::backend::AddressFamily::Ipv4,
                managed_resource: Some("manyfw/input".into()),
            },
            PlanOperation::SetManagedDefault {
                action: crate::Action::Allow,
                path: crate::backend::PacketPath::Input,
                family: crate::backend::AddressFamily::Ipv6,
                managed_resource: Some("manyfw/input".into()),
            },
        ],
        preconditions: crate::backend::Preconditions {
            input_fingerprint: "fnv1a64:forward-drop".into(),
            observation_generation: 1,
            backend_identity: "nftables".into(),
            backend_version: Some("1.0.9".into()),
            required_hooks: vec![
                crate::backend::Hook::Forward,
                crate::backend::Hook::Prerouting,
            ],
            required_priorities: vec![crate::backend::MANAGED_FORWARD_CHAIN_PRIORITY],
            policy_priorities: vec![10],
            backend: crate::backend::BackendKind::Nftables,
            mode: crate::backend::BackendMode::NativeNftables,
            hooks_without_foreign_chains: Vec::new(),
        },
        ownership: vec![
            crate::backend::OwnershipBoundary {
                resource: "manyfw-forward-v4".into(),
                owner: Ownership::Manyfw,
                reason: "ManyFW-owned forward chain".into(),
            },
            crate::backend::OwnershipBoundary {
                resource: "manyfw/input".into(),
                owner: Ownership::Manyfw,
                reason: "ManyFW-owned input scope".into(),
            },
        ],
        unknowns: vec![
            crate::backend::IPTABLES_OBSERVATION_METADATA_LIMITATION.into(),
            crate::backend::NFTABLES_OWNERSHIP_LIMITATION.into(),
            crate::backend::FORWARD_DROP_HOST_ROUTES_LIMITATION.into(),
        ],
        explanations: Vec::new(),
    }
}

fn convert_forward_plan(
    plan: &DiagnosticPlan,
    id: &str,
) -> std::result::Result<TransactionPlan, TransactionError> {
    TransactionPlan::from_diagnostic_plan(
        plan,
        id.into(),
        "nft:inet:manyfw".into(),
        "fingerprint".into(),
        60,
    )
}

#[test]
fn planner_conversion_accepts_verified_docker_nat_forward_drop_with_known_limitations() {
    let plan = forward_drop_plan(crate::Action::Deny);
    assert!(
        convert_forward_plan(&plan, "forward-deny").is_ok(),
        "verified Docker NAT FORWARD drops tolerate only the known scoped limitations"
    );
}

#[test]
fn planner_conversion_rejects_forward_drop_missing_input_allow_defaults() {
    let mut missing_input_defaults = forward_drop_plan(crate::Action::Deny);
    missing_input_defaults.operations.retain(|operation| {
        !matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: crate::backend::PacketPath::Input,
                ..
            }
        )
    });
    assert!(
        convert_forward_plan(&missing_input_defaults, "forward-deny").is_err(),
        "exceptional unknowns require the planner's IPv4 and IPv6 INPUT Allow companions"
    );
}

#[test]
fn planner_conversion_rejects_forward_drop_missing_ipv6_input_default() {
    let mut missing_ipv6_input_default = forward_drop_plan(crate::Action::Deny);
    missing_ipv6_input_default.operations.retain(|operation| {
        !matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: crate::backend::PacketPath::Input,
                family: crate::backend::AddressFamily::Ipv6,
                ..
            }
        )
    });
    assert!(
        convert_forward_plan(&missing_ipv6_input_default, "forward-deny").is_err(),
        "exceptional unknowns require both expected INPUT families"
    );
}

#[test]
fn planner_conversion_rejects_unclassified_unknowns_on_forward_drop() {
    let mut unclassified = forward_drop_plan(crate::Action::Deny);
    unclassified
        .unknowns
        .push("unclassified observation limitation".into());
    assert!(matches!(
        convert_forward_plan(&unclassified, "forward-deny"),
        Err(TransactionError::InvalidState)
    ));
}

#[test]
fn planner_conversion_rejects_metadata_exceptions_for_forward_allows() {
    let allow = forward_drop_plan(crate::Action::Allow);
    assert!(
        convert_forward_plan(&allow, "forward-allow").is_err(),
        "metadata exceptions must not enable FORWARD allows"
    );
}

#[test]
fn planner_conversion_rejects_metadata_exceptions_with_forward_default_policy() {
    let mut wrong_scope_default = forward_drop_plan(crate::Action::Deny);
    wrong_scope_default
        .operations
        .push(PlanOperation::SetManagedDefault {
            action: crate::Action::Deny,
            path: crate::backend::PacketPath::Forward,
            family: crate::backend::AddressFamily::Ipv4,
            managed_resource: Some("manyfw-forward-v4".into()),
        });
    assert!(
        convert_forward_plan(&wrong_scope_default, "forward-deny").is_err(),
        "metadata exceptions must not admit a FORWARD default policy"
    );
}

#[test]
fn planner_conversion_rejects_metadata_exceptions_with_input_default_deny() {
    let mut input_deny_default = forward_drop_plan(crate::Action::Deny);
    input_deny_default
        .operations
        .push(PlanOperation::SetManagedDefault {
            action: crate::Action::Deny,
            path: crate::backend::PacketPath::Input,
            family: crate::backend::AddressFamily::Ipv4,
            managed_resource: Some("manyfw/input".into()),
        });
    input_deny_default
        .ownership
        .push(crate::backend::OwnershipBoundary {
            resource: "manyfw/input".into(),
            owner: Ownership::Manyfw,
            reason: "ManyFW-owned input scope".into(),
        });
    assert!(
        convert_forward_plan(&input_deny_default, "forward-deny").is_err(),
        "metadata exceptions must not admit unrelated INPUT default-deny operations"
    );
}

#[test]
fn runner_rejects_legacy_or_mismatched_typed_operations_before_side_effects() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    let runner =
        TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);

    let mut legacy = plan("legacy-operation");
    legacy.operations[0].planned_operation = None;
    assert_eq!(
        runner.start(legacy),
        Err(TransactionError::OwnershipChanged)
    );
    assert!(store.load("legacy-operation").unwrap().is_none());

    let mut mismatched = plan("mismatched-operation");
    mismatched.operations[0].resource = "foreign-resource".into();
    assert_eq!(
        runner.start(mismatched),
        Err(TransactionError::OwnershipChanged)
    );
    assert!(store.load("mismatched-operation").unwrap().is_none());
    assert_eq!(*backend.current.lock().unwrap(), "before");
}

#[test]
fn successful_transaction_requires_bound_confirmation_and_is_idempotent() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    let runner = TransactionRunner::new(backend, store.clone(), TestClock::at(1), TestTokens);
    let token = runner.start(plan("one")).unwrap();
    assert_eq!(
        store.load("one").unwrap().unwrap().state,
        TransactionState::Confirmation
    );
    assert!(matches!(
        runner.confirm("one", &ConfirmationToken("wrong".into())),
        Err(TransactionError::InvalidToken)
    ));
    runner.confirm("one", &token).unwrap();
    runner.confirm("one", &token).unwrap();
    assert_eq!(
        store.load("one").unwrap().unwrap().state,
        TransactionState::Confirmed
    );
    assert!(
        store
            .load("one")
            .unwrap()
            .unwrap()
            .confirmation_token_hash
            .is_none()
    );
}

#[test]
fn checkpoint_tampering_is_rejected_before_rollback() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    let runner =
        TransactionRunner::new(backend.clone(), store.clone(), TestClock::at(1), TestTokens);
    let _ = runner.start(plan("two")).unwrap();
    let mut record = store.load("two").unwrap().unwrap();
    record
        .checkpoint
        .as_mut()
        .unwrap()
        .owned_resources
        .insert("owned".into(), "tampered".into());
    store.save(&record).unwrap();
    let supervisor = TransactionRunner::new(backend, store.clone(), TestClock::at(200), TestTokens);
    assert!(matches!(
        supervisor.recover(),
        Err(TransactionError::CorruptCheckpoint)
    ));
    assert_eq!(
        store.load("two").unwrap().unwrap().state,
        TransactionState::RollbackFailure
    );
}

#[test]
fn partial_apply_rolls_back_and_is_not_success() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    backend.partial.store(true, Ordering::Relaxed);
    let runner = TransactionRunner::new(backend, store.clone(), TestClock::at(1), TestTokens);
    assert!(matches!(
        runner.start(plan("three")),
        Err(TransactionError::Backend(_))
    ));
    assert_eq!(
        store.load("three").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    runner.rollback("three").unwrap();
}

#[test]
fn rollback_failure_is_critical_and_sanitizes_diagnostics() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    backend.fail_rollback.store(true, Ordering::Relaxed);
    backend.partial.store(true, Ordering::Relaxed);
    let runner = TransactionRunner::new(backend, store.clone(), TestClock::at(1), TestTokens);
    assert!(matches!(
        runner.start(plan("four")),
        Err(TransactionError::Backend(_))
    ));
    let record = store.load("four").unwrap().unwrap();
    assert_eq!(record.state, TransactionState::RollbackFailure);
    assert!(record.diagnostics.iter().all(|d| !d.contains('\n')));
}

#[test]
fn expired_confirmation_is_recovered_after_restart() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    );
    let _ = runner.start(plan("five")).unwrap();
    let restarted = TransactionRunner::new(backend, store.clone(), TestClock::at(201), TestTokens);
    restarted.recover().unwrap();
    assert_eq!(
        store.load("five").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
}

#[test]
fn concurrent_domains_are_serialized_without_blocking_unrelated_domain() {
    let store = Arc::new(MemoryStore::default());
    let runner =
        TransactionRunner::new(Backend::new(), store.clone(), TestClock::at(1), TestTokens);
    let _token = runner.start(plan("six")).unwrap();
    assert!(matches!(
        runner.start(plan("seven")),
        Err(TransactionError::Busy)
    ));
    *runner.backend.current.lock().unwrap() = "before".into();
    let mut other = plan("eight");
    other.ownership_domain = "other".into();
    assert!(runner.start(other).is_ok());
}

#[test]
fn file_store_round_trips_durable_record() {
    use std::os::unix::fs::PermissionsExt;
    let directory = fresh_test_directory("transaction");
    let store = FileStore::new(&directory);
    let record = TransactionRecord {
        plan: plan("nine"),
        state: TransactionState::Preflight,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: Vec::new(),
        diagnostics: Vec::new(),
    };
    store.save(&record).unwrap();
    let loaded = store.load("nine").unwrap().unwrap();
    assert_eq!(loaded, record);
    let artifact = ChangeArtifact {
        format: "nftables-json".into(),
        version: 1,
        document: "{\"nftables\":[]}".into(),
    };
    store.save_change_artifact("nine", &artifact).unwrap();
    assert_eq!(
        store
            .load_change_artifact("nine")
            .unwrap()
            .as_ref()
            .map(|artifact| artifact.document.as_str()),
        Some("{\"nftables\":[]}")
    );
    assert_eq!(store.list().unwrap().len(), 1);
    let artifact_path = store.change_artifact_path("nine");
    fs::set_permissions(&artifact_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.load_change_artifact("nine").unwrap().is_some());
    assert_eq!(
        fs::metadata(&artifact_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(store.path("nine"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.load("nine").unwrap().is_some());
    assert_eq!(
        fs::metadata(store.path("nine"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let _ = fs::remove_dir_all(directory);
}

#[cfg(unix)]
#[test]
fn file_store_rejects_symlinked_records_and_lock_files() {
    let _serial = fork_and_flock_guard();
    use std::os::unix::fs::symlink;

    let directory = fresh_test_directory("symlink-store");
    let outside = directory.with_extension("outside");
    fs::write(&outside, b"must not be read or modified").unwrap();
    symlink(&outside, directory.join("7265636f7264.json")).unwrap();
    symlink(&outside, directory.join("646f6d61696e.lock")).unwrap();
    fs::hard_link(&outside, directory.join("6c696e6b6564.json")).unwrap();
    let store = FileStore::new(&directory);

    assert!(matches!(
        store.load("record"),
        Err(TransactionError::Store(_))
    ));
    assert!(matches!(
        store.load("linked"),
        Err(TransactionError::Store(_))
    ));
    assert!(matches!(store.list(), Err(TransactionError::Store(_))));
    assert!(matches!(
        store.acquire_domain_exclusive("domain", "owner"),
        Err(TransactionError::Store(_))
    ));
    assert_eq!(fs::read(&outside).unwrap(), b"must not be read or modified");

    let _ = fs::remove_dir_all(&directory);
    let _ = fs::remove_file(outside);
}

#[cfg(unix)]
#[test]
fn file_store_creates_private_locks_and_tightens_existing_lock_modes() {
    let _serial = fork_and_flock_guard();
    use std::os::unix::fs::PermissionsExt;

    let directory = fresh_test_directory("lock-mode");
    let store = FileStore::new(&directory);
    let lock_path = directory.join("646f6d61696e.lock");
    fs::write(&lock_path, b"").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();

    store.acquire_domain_exclusive("domain", "owner").unwrap();
    assert_eq!(
        fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    store.release_domain("domain", "owner");

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn file_store_domain_locks_are_kernel_exclusive_across_store_instances() {
    let _serial = fork_and_flock_guard();
    let directory = fresh_test_directory("domain-lock");
    let first = FileStore::new(&directory);
    let second = FileStore::new(&directory);

    first
        .acquire_domain_exclusive("shared-domain", "first")
        .unwrap();
    assert_eq!(
        second.acquire_domain_exclusive("shared-domain", "second"),
        Err(TransactionError::Busy)
    );
    first.release_domain("shared-domain", "first");
    second
        .acquire_domain_exclusive("shared-domain", "second")
        .unwrap();
    second.release_domain("shared-domain", "second");

    first
        .acquire_domain("reentrant-domain", "same-owner")
        .unwrap();
    first
        .acquire_domain("reentrant-domain", "same-owner")
        .unwrap();
    first.release_domain("reentrant-domain", "same-owner");
    assert_eq!(
        second.acquire_domain_exclusive("reentrant-domain", "other-owner"),
        Err(TransactionError::Busy)
    );
    first.release_domain("reentrant-domain", "same-owner");
    second
        .acquire_domain_exclusive("reentrant-domain", "other-owner")
        .unwrap();
    second.release_domain("reentrant-domain", "other-owner");
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn legacy_wall_only_deadline_deserializes_as_expired() {
    let mut record = TransactionRecord {
        plan: plan("legacy-deadline"),
        state: TransactionState::Confirmation,
        checkpoint: None,
        confirmation_token_hash: Some("hashed-token".into()),
        confirmed_deadline: None,
        post_apply_fingerprint: Some("after".into()),
        progress: Vec::new(),
        diagnostics: Vec::new(),
    };
    let mut value = serde_json::to_value(&record).unwrap();
    value["confirmed_deadline"] = serde_json::json!(1234);
    record = serde_json::from_value(value).unwrap();
    let deadline = record.confirmed_deadline.unwrap();
    assert_eq!(deadline.wall_clock_deadline_seconds, 1234);
    assert!(deadline.is_expired_at(&ClockReading {
        wall_clock_seconds: 100,
        monotonic_seconds: 1,
        boot_id: "new-boot".into(),
    }));
}

#[test]
fn linux_clock_reads_boot_scoped_monotonic_time() {
    let reading = LinuxClock.now().unwrap();
    assert!(!reading.boot_id.is_empty());
    assert!(reading.wall_clock_seconds > 0);
    assert!(reading.monotonic_seconds > 0);
}

/// The notice of `with_before_submit` runs at the backend's last guard: once,
/// after every pre-mutation check, immediately before the change is
/// submitted; never for a transaction refused before that, and its own
/// failure refuses the transaction before any mutation.
#[test]
fn the_before_submit_notice_runs_once_at_the_last_guard_and_never_for_a_refusal() {
    use std::sync::atomic::AtomicUsize;
    let notices = Arc::new(AtomicUsize::new(0));
    let notice = |count: &Arc<AtomicUsize>| -> BeforeSubmit {
        let count = count.clone();
        Box::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    };
    // An Apply that goes through: the notice ran once, before the change.
    let backend = Backend::new();
    let runner = TransactionRunner::new(
        backend.clone(),
        Arc::new(MemoryStore::default()),
        TestClock::at(100),
        TestTokens,
    )
    .with_before_submit(notice(&notices));
    runner.start(plan("notified")).unwrap();
    assert_eq!(notices.load(Ordering::Relaxed), 1);
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 1);

    // A backend refusal before the guard: no notice, no change.
    notices.store(0, Ordering::Relaxed);
    let backend = Backend::new();
    backend
        .refuse_before_mutation
        .store(true, Ordering::Relaxed);
    let runner = TransactionRunner::new(
        backend.clone(),
        Arc::new(MemoryStore::default()),
        TestClock::at(100),
        TestTokens,
    )
    .with_before_submit(notice(&notices));
    assert!(runner.start(plan("refused")).is_err());
    assert_eq!(notices.load(Ordering::Relaxed), 0);

    // An invalid plan, refused before the backend is asked anything.
    let runner = TransactionRunner::new(
        Backend::new(),
        Arc::new(MemoryStore::default()),
        TestClock::at(100),
        TestTokens,
    )
    .with_before_submit(notice(&notices));
    let mut invalid = plan("invalid");
    invalid.ownership_fingerprint.clear();
    assert!(runner.start(invalid).is_err());
    assert_eq!(notices.load(Ordering::Relaxed), 0);

    // A deadline already gone when the backend reaches its last guard: a
    // refusal like the others, so no notice.
    let clock = SharedClock::at(100);
    let mut backend = Backend::new();
    backend.revalidation_advances = Some(clock.clone());
    backend.revalidation_seconds.store(11, Ordering::Relaxed);
    let runner =
        TransactionRunner::new(backend, Arc::new(MemoryStore::default()), clock, TestTokens)
            .with_before_submit(notice(&notices));
    let mut short = plan("expired-before-notice");
    short.deadline_seconds = 10;
    assert_eq!(runner.start(short), Err(TransactionError::Expired));
    assert_eq!(notices.load(Ordering::Relaxed), 0);

    // The notice failing (a review that cannot be written) refuses before any
    // mutation: nothing applied, the transaction failed.
    let backend = Backend::new();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(
        backend.clone(),
        store.clone(),
        TestClock::at(100),
        TestTokens,
    )
    .with_before_submit(Box::new(|| {
        Err(TransactionError::Backend("cannot write the review".into()))
    }));
    assert!(runner.start(plan("unwritable")).is_err());
    assert_eq!(backend.apply_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.load("unwritable").unwrap().unwrap().state,
        TransactionState::Failure
    );
}

/// A runner that snapshots `taken` after the commit, and whose guard records
/// what it was given and refuses when `refuse` is set (ADR-0007 2.2).
fn guarded_runner<S: TransactionStore>(
    backend: Backend,
    store: S,
    taken: Result<&'static str>,
    refuse: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<String>>>,
) -> TransactionRunner<Backend, S, TestClock, TestTokens> {
    let taken = taken.map_err(|error| error.to_string());
    TransactionRunner::new(backend, store, TestClock::at(1), TestTokens)
        .with_committed_snapshot(Box::new(move || {
            taken
                .clone()
                .map(str::to_owned)
                .map_err(TransactionError::Backend)
        }))
        .with_confirmation_guard(Box::new(move |snapshot| {
            seen.lock().unwrap().push(snapshot.to_owned());
            if refuse.load(Ordering::Relaxed) {
                return Err(TransactionError::ConfirmationRefused("old session".into()));
            }
            Ok(())
        }))
}

#[test]
fn a_refused_confirmation_leaves_the_transaction_pending_for_another() {
    let store = Arc::new(MemoryStore::default());
    let refuse = Arc::new(AtomicBool::new(true));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runner = guarded_runner(
        Backend::new(),
        store.clone(),
        Ok("open connections"),
        refuse.clone(),
        seen.clone(),
    );
    let token = runner.start(plan("guarded")).unwrap();
    assert!(matches!(
        runner.confirm("guarded", &token),
        Err(TransactionError::ConfirmationRefused(_))
    ));
    assert_eq!(
        store.load("guarded").unwrap().unwrap().state,
        TransactionState::Confirmation
    );
    // A wrong token never reaches the guard.
    assert!(matches!(
        runner.confirm("guarded", &ConfirmationToken("wrong".into())),
        Err(TransactionError::InvalidToken)
    ));
    assert_eq!(seen.lock().unwrap().len(), 1);
    refuse.store(false, Ordering::Relaxed);
    runner.confirm("guarded", &token).unwrap();
    assert_eq!(*seen.lock().unwrap(), ["open connections"; 2]);
    assert_eq!(
        store.load("guarded").unwrap().unwrap().state,
        TransactionState::Confirmed
    );
}

#[test]
fn a_missing_altered_or_unreadable_snapshot_refuses_before_the_guard() {
    let _serial = fork_and_flock_guard();
    use std::os::unix::fs::symlink;
    let directory = fresh_test_directory("snapshot");
    let store = FileStore::new(&directory);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runner = guarded_runner(
        Backend::new(),
        store.clone(),
        Ok("open connections"),
        Arc::new(AtomicBool::new(false)),
        seen.clone(),
    );
    let token = runner.start(plan("sidecar")).unwrap();
    let path = store.connection_snapshot_path("sidecar");
    let outside = directory.with_extension("outside");
    fs::write(&outside, "open connections").unwrap();
    let refused = |expected: &str| {
        let error = runner.confirm("sidecar", &token).unwrap_err().to_string();
        assert!(
            error.starts_with("confirmation refused") && error.contains(expected),
            "{error}"
        );
    };
    fs::write(&path, "no connections").unwrap();
    refused("does not match");
    fs::remove_file(&path).unwrap();
    refused("is missing");
    symlink(&outside, &path).unwrap();
    refused("cannot be read");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    refused("cannot be read");
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(
        store.load("sidecar").unwrap().unwrap().state,
        TransactionState::Confirmation
    );
    // The restored snapshot, private, confirms.
    fs::remove_dir(&path).unwrap();
    store
        .save_connection_snapshot("sidecar", "open connections")
        .unwrap();
    runner.confirm("sidecar", &token).unwrap();
    assert_eq!(store.list().unwrap().len(), 1, "the sidecar is no record");
    let _ = fs::remove_dir_all(directory);
    let _ = fs::remove_file(outside);
}

#[test]
fn a_record_without_a_snapshot_cannot_pass_a_guarded_confirmation() {
    // A transaction an earlier build started.
    let store = Arc::new(MemoryStore::default());
    let token = TransactionRunner::new(Backend::new(), store.clone(), TestClock::at(1), TestTokens)
        .start(plan("earlier"))
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runner = guarded_runner(
        Backend::new(),
        store,
        Ok("open connections"),
        Arc::new(AtomicBool::new(false)),
        seen.clone(),
    );
    assert!(runner.confirm("earlier", &token).is_err());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_failed_snapshot_rolls_the_change_back() {
    let store = Arc::new(MemoryStore::default());
    let backend = Backend::new();
    let runner = guarded_runner(
        backend.clone(),
        store.clone(),
        Err(TransactionError::Backend("sock_diag denied".into())),
        Arc::new(AtomicBool::new(false)),
        Arc::default(),
    );
    let error = runner.start(plan("unrecorded")).unwrap_err().to_string();
    assert!(error.contains("sock_diag denied"), "{error}");
    assert_eq!(
        store.load("unrecorded").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
}

/// The guard reads `/proc` and dumps sockets: a deadline that passes while it
/// runs expires the confirmation, whatever it answered.
#[test]
fn a_deadline_passing_during_the_confirmation_guard_rolls_back() {
    for refuses in [false, true] {
        let clock = SharedClock::at(100);
        let backend = Backend::new();
        let store = Arc::new(MemoryStore::default());
        let slow = clock.clone();
        let runner = TransactionRunner::new(backend.clone(), store.clone(), clock, TestTokens)
            .with_committed_snapshot(Box::new(|| Ok("open connections".into())))
            .with_confirmation_guard(Box::new(move |_| {
                slow.advance(10_000);
                if refuses {
                    return Err(TransactionError::ConfirmationRefused("old session".into()));
                }
                Ok(())
            }));
        let token = runner.start(plan("slow-guard")).unwrap();
        assert_eq!(
            runner.confirm("slow-guard", &token),
            Err(TransactionError::Expired)
        );
        assert_eq!(
            store.load("slow-guard").unwrap().unwrap().state,
            TransactionState::RolledBack
        );
        assert_eq!(backend.rollback_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn a_terminal_state_removes_the_connection_snapshot() {
    let _serial = fork_and_flock_guard();
    let directory = fresh_test_directory("snapshot-cleanup");
    let store = FileStore::new(&directory);
    let refuse = Arc::new(AtomicBool::new(true));
    let runner = guarded_runner(
        Backend::new(),
        store.clone(),
        Ok("open connections"),
        refuse.clone(),
        Arc::default(),
    );
    let token = runner.start(plan("confirmed")).unwrap();
    let path = store.connection_snapshot_path("confirmed");
    assert!(runner.confirm("confirmed", &token).is_err());
    assert!(path.exists(), "a pending transaction keeps it");
    refuse.store(false, Ordering::Relaxed);
    runner.confirm("confirmed", &token).unwrap();
    assert!(!path.exists());

    let runner = guarded_runner(
        Backend::new(),
        store.clone(),
        Ok("open connections"),
        Arc::new(AtomicBool::new(false)),
        Arc::default(),
    );
    runner.start(plan("rolled-back")).unwrap();
    let path = store.connection_snapshot_path("rolled-back");
    assert!(path.exists());
    runner.rollback("rolled-back").unwrap();
    assert!(!path.exists());
    // A sidecar that cannot be removed does not fail the save.
    let runner = guarded_runner(
        Backend::new(),
        store.clone(),
        Ok("open connections"),
        Arc::new(AtomicBool::new(false)),
        Arc::default(),
    );
    runner.start(plan("stuck")).unwrap();
    let path = store.connection_snapshot_path("stuck");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    runner.rollback("stuck").unwrap();
    assert_eq!(
        store.load("stuck").unwrap().unwrap().state,
        TransactionState::RolledBack
    );
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_connection_snapshot_must_be_a_private_file_of_this_user() {
    let _serial = fork_and_flock_guard();
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let directory = fresh_test_directory("snapshot-owner");
    let store = FileStore::new(&directory);
    store
        .save_connection_snapshot("private", "open connections")
        .unwrap();
    let path = store.connection_snapshot_path("private");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    // As for records: a loose mode is tightened before the content is used.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    store.load_connection_snapshot("private").unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    // Another owner (modelled by reading as another user).
    let other = fs::metadata(&path).unwrap().uid().wrapping_add(1);
    assert!(matches!(
        read_secure_record_owned_by(&path, other, true),
        Err(TransactionError::Store(_))
    ));
    // A second name for the file.
    fs::hard_link(&path, directory.join("second-name")).unwrap();
    assert!(store.load_connection_snapshot("private").is_err());
    let _ = fs::remove_dir_all(directory);
}

/// `enable` and `status` judge an artifact without writing: a loose mode is
/// left as it is, and the other file checks still refuse.
#[test]
fn an_artifact_is_read_without_repair_by_the_read_only_load() {
    let _serial = fork_and_flock_guard();
    use std::os::unix::fs::PermissionsExt;
    let directory = fresh_test_directory("artifact-unrepaired");
    let store = FileStore::new(&directory);
    assert!(
        store
            .load_change_artifact_unrepaired("read")
            .unwrap()
            .is_none()
    );
    let artifact = ChangeArtifact {
        format: "nftables-json".into(),
        version: 1,
        document: "{}".into(),
    };
    store.save_change_artifact("read", &artifact).unwrap();
    let path = store.change_artifact_path("read");
    let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        store.load_change_artifact_unrepaired("read").unwrap(),
        Some(artifact)
    );
    assert_eq!(mode(), 0o644);
    fs::hard_link(&path, directory.join("second-name")).unwrap();
    assert!(store.load_change_artifact_unrepaired("read").is_err());
    let _ = fs::remove_dir_all(directory);
}

/// Why an arm outlives a record that may not be durable: a pending record
/// that returns after a boot without its arm cannot be rolled back by anyone.
#[test]
fn a_pending_record_without_its_arm_after_a_boot_stays_in_rollback_failure() {
    let backend = Backend::new();
    let arm_missing = backend.reboot_arm_missing.clone();
    let store = Arc::new(MemoryStore::default());
    let runner = TransactionRunner::new(backend, store.clone(), TestClock::at(100), TestTokens);
    runner.start(plan("one")).unwrap();
    arm_missing.store(true, Ordering::Relaxed);
    let state = || store.load("one").unwrap().unwrap().state;

    assert!(runner.rollback("one").is_err());
    assert_eq!(state(), TransactionState::RollbackFailure);
    assert!(runner.rollback_by_operator("one").is_err());
    assert_eq!(state(), TransactionState::RollbackFailure);
    assert_eq!(
        runner.start(plan("two")).unwrap_err(),
        TransactionError::Busy
    );
}
