//! Boot restore (#68) against a real transaction store in a temporary
//! directory and a fake host: nothing here reads or changes a firewall.

use super::super::tests_v2::listed;
use super::super::{RECOVERY_SEMANTICS_PRECONDITION_PREFIX, fingerprint};
use super::*;
use crate::service::{Ran, ServiceManager};
use manyfw_core::backend::DiagnosticPlan;
use manyfw_core::transaction::{ChangeArtifact, Checkpoint, ConfirmationDeadline};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

const CIDR_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-forward-cidr-deny-default.json");

fn plan(id: &str) -> TransactionPlan {
    let mut plan: DiagnosticPlan = serde_json::from_str(CIDR_GOLDEN).unwrap();
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    let mut plan = TransactionPlan::from_diagnostic_plan(
        &plan,
        id.into(),
        OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    plan.preconditions.push(format!(
        "{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}{RECOVERY_SEMANTICS}"
    ));
    plan
}

/// A temporary recovery storage, removed on drop.
struct Storage(PathBuf);

impl Storage {
    fn absent() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        Self(std::env::temp_dir().join(format!(
            "manyfw-boot-restore-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )))
    }

    fn new() -> Self {
        let storage = Self::absent();
        for directory in [
            storage.0.clone(),
            storage.0.join("arm"),
            storage.0.join("transactions"),
        ] {
            std::fs::create_dir_all(&directory).unwrap();
            chmod(&directory, 0o700);
        }
        storage
    }

    fn store(&self) -> FileStore {
        FileStore::new(self.0.join("transactions"))
    }

    /// Saves `record` with the artifact Apply stored for it: the batch that
    /// replaced a table by handle, bound by the checkpoint.
    fn save(&self, record: &TransactionRecord) -> String {
        let document = build_apply_document(&record.plan, Some(12)).unwrap();
        self.save_artifact(record, &document);
        document
    }

    fn save_artifact(&self, record: &TransactionRecord, document: &str) {
        let store = self.store();
        store.save(record).unwrap();
        store
            .save_change_artifact(
                &record.plan.transaction_id,
                &ChangeArtifact {
                    format: "nftables-json".into(),
                    version: 1,
                    document: document.into(),
                },
            )
            .unwrap();
    }

    fn result(&self) -> Option<BootResult> {
        std::fs::read(self.0.join(RESULT_FILE))
            .ok()
            .map(|bytes| serde_json::from_slice(&bytes).unwrap())
    }

    fn file_of(&self, id: &str, suffix: &str) -> PathBuf {
        let mut hex = String::new();
        for byte in id.bytes() {
            let _ = write!(hex, "{byte:02x}");
        }
        self.0.join("transactions").join(format!("{hex}{suffix}"))
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn chmod(path: &std::path::Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn uid() -> u32 {
    // SAFETY: geteuid reads the calling process' effective UID.
    unsafe { libc::geteuid() }
}

fn checkpoint(plan: &TransactionPlan, document: &str) -> Checkpoint {
    Checkpoint::new(
        Default::default(),
        [format!("change-artifact-v1:{}", fingerprint(document))].into(),
        plan.ownership_fingerprint.clone(),
    )
}

/// The record Apply and `confirm` leave behind.
fn record(id: &str, state: TransactionState) -> TransactionRecord {
    let plan = plan(id);
    let document = build_apply_document(&plan, Some(12)).unwrap();
    let checkpoint = checkpoint(&plan, &document);
    TransactionRecord {
        plan,
        state,
        checkpoint: Some(checkpoint),
        confirmation_token_hash: None,
        confirmed_deadline: None::<ConfirmationDeadline>,
        post_apply_fingerprint: Some("after".into()),
        progress: vec!["apply_started".into()],
        diagnostics: vec![],
    }
}

fn confirmed(id: &str) -> TransactionRecord {
    record(id, TransactionState::Confirmed)
}

struct Host {
    privileged: bool,
    nft: bool,
    admission: Option<&'static str>,
    /// The allows the admission finds shadowed by foreign drops.
    shadowed: RefCell<Vec<ShadowedAllow>>,
    /// What the live `inet manyfw` is: `None` absent, `Err` not ManyFW's.
    table: RefCell<Result<Option<Value>, ()>>,
    /// The listing the next accepted batch produces.
    produces: RefCell<Option<Value>>,
    submit_fails: bool,
    submitted: RefCell<Vec<Value>>,
    listings: Cell<usize>,
    pauses: Cell<usize>,
    /// Another lock holder, which lets go at the first pause.
    holder: RefCell<Option<FileStore>>,
    service_manager: Option<ServiceManager>,
    /// `systemctl`'s answers about firewalld.service; `inactive` once empty.
    unit: RefCell<VecDeque<Result<Ran, String>>>,
    /// `busctl`'s answers and how long each took; the last one repeats.
    bus: RefCell<VecDeque<(Duration, Result<Ran, String>)>>,
    clock: Cell<Duration>,
    /// Every query, with the timeout it was given.
    queries: RefCell<Vec<(Vec<String>, Duration)>>,
    /// The order of the queries, the admission and the submission.
    order: RefCell<Vec<&'static str>>,
}

impl Host {
    /// A host without `inet manyfw`, on which the restore of `id` works.
    fn booted(id: &str) -> Self {
        Self {
            privileged: true,
            nft: true,
            admission: None,
            shadowed: RefCell::default(),
            table: RefCell::new(Ok(None)),
            produces: RefCell::new(Some(listed(&plan(id)))),
            submit_fails: false,
            submitted: RefCell::default(),
            listings: Cell::new(0),
            pauses: Cell::new(0),
            holder: RefCell::default(),
            service_manager: Some(ServiceManager::Systemd),
            unit: RefCell::default(),
            bus: RefCell::default(),
            clock: Cell::default(),
            queries: RefCell::default(),
            order: RefCell::default(),
        }
    }

    fn submissions(&self) -> usize {
        self.submitted.borrow().len()
    }
}

impl BootHost for Host {
    fn require_privileged(&self) -> TxResult<()> {
        if self.privileged {
            Ok(())
        } else {
            Err(backend_error("requires root"))
        }
    }

    fn require_nft(&self) -> TxResult<()> {
        if self.nft {
            Ok(())
        } else {
            Err(backend_error("nft is too old"))
        }
    }

    fn owned_listing(&self) -> TxResult<Option<Value>> {
        self.listings.set(self.listings.get() + 1);
        self.table
            .borrow()
            .clone()
            .map_err(|()| TransactionError::OwnershipChanged)
    }

    fn admit(&self, _plan: &TransactionPlan) -> TxResult<Vec<ShadowedAllow>> {
        self.order.borrow_mut().push("admit");
        self.admission.map_or_else(
            || Ok(self.shadowed.borrow().clone()),
            |reason| Err(backend_error(reason)),
        )
    }

    fn submit(&self, document: &str) -> TxResult<()> {
        self.order.borrow_mut().push("submit");
        self.submitted
            .borrow_mut()
            .push(serde_json::from_str(document).unwrap());
        if self.submit_fails {
            return Err(backend_error("nft JSON batch failed"));
        }
        *self.table.borrow_mut() = Ok(self.produces.borrow().clone());
        Ok(())
    }

    fn boot_id(&self) -> String {
        "boot-2".into()
    }

    fn service_manager(&self) -> Option<ServiceManager> {
        self.service_manager
    }

    fn run_bounded(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<Ran, String> {
        assert!(!timeout.is_zero(), "no query gets an empty budget");
        let command = std::iter::once(program)
            .chain(arguments.iter().copied())
            .map(str::to_owned)
            .collect();
        self.queries.borrow_mut().push((command, timeout));
        match program {
            "systemctl" => {
                self.order.borrow_mut().push("systemctl");
                self.unit
                    .borrow_mut()
                    .pop_front()
                    .unwrap_or_else(|| unit_is("inactive"))
            }
            "busctl" => {
                self.order.borrow_mut().push("busctl");
                let mut bus = self.bus.borrow_mut();
                let (took, answer) = if bus.len() > 1 {
                    bus.pop_front().unwrap()
                } else {
                    bus.front().cloned().expect("a scripted busctl answer")
                };
                if took >= timeout {
                    self.clock.set(self.clock.get() + timeout);
                    return Ok(Ran::TimedOut);
                }
                self.clock.set(self.clock.get() + took);
                answer
            }
            other => panic!("unexpected program {other}"),
        }
    }

    fn monotonic(&self) -> Duration {
        self.clock.get()
    }

    fn pause(&self) {
        self.clock
            .set(self.clock.get() + Duration::from_millis(100));
        self.pauses.set(self.pauses.get() + 1);
        if let Some(held) = self.holder.borrow_mut().take() {
            held.release_domain(OWNERSHIP_DOMAIN, "other");
        }
    }
}

fn says(stdout: &str) -> Result<Ran, String> {
    Ok(Ran::Exited {
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

fn fails(stderr: &str) -> Result<Ran, String> {
    Ok(Ran::Exited {
        success: false,
        stdout: String::new(),
        stderr: stderr.into(),
    })
}

/// firewalld answering with `state`, at once.
fn reports(state: &str) -> (Duration, Result<Ran, String>) {
    (Duration::ZERO, says(&format!("v s \"{state}\"\n")))
}

/// `systemctl show` of firewalld.service: `state`, or `state job` for a unit
/// with that job pending.
fn unit_is(state: &str) -> Result<Ran, String> {
    let (state, job) = state.split_once(' ').unwrap_or((state, ""));
    says(&format!("ActiveState={state}\nJob={job}\n"))
}

/// A booted host whose firewalld.service is `states` (as `unit_is` takes
/// them), one per look (the last repeats), and whose bus answers `answers`.
fn beside_firewalld(states: &[&str], answers: &[(Duration, Result<Ran, String>)]) -> Host {
    let host = Host::booted("mfw-1");
    let looks = (0..1000).map(|look| unit_is(states.get(look).or(states.last()).unwrap()));
    *host.unit.borrow_mut() = looks.collect();
    *host.bus.borrow_mut() = answers.iter().cloned().collect();
    host
}

fn confirmed_storage() -> Storage {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    storage
}

fn busctl_calls(host: &Host) -> usize {
    host.order
        .borrow()
        .iter()
        .filter(|step| **step == "busctl")
        .count()
}

fn run(host: &Host, storage: &Storage) -> TxResult<BootResult> {
    boot_restore(host, &storage.0, uid())
}

/// The refusal's reason, proven to have submitted nothing and to be what the
/// result file records.
fn refused(host: &Host, storage: &Storage) -> String {
    let error = run(host, storage).expect_err("must refuse").to_string();
    assert_eq!(host.submissions(), 0, "a refusal must not mutate: {error}");
    let recorded = storage.result().expect("the refusal is recorded");
    assert_eq!(recorded.status, BootOutcome::Refused);
    assert_eq!(recorded.detail, error);
    error
}

#[test]
fn restores_the_confirmed_plan_with_an_exclusive_create_and_deletes_nothing() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let host = Host::booted("mfw-1");

    let result = run(&host, &storage).unwrap();

    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(result.transaction_id.as_deref(), Some("mfw-1"));
    assert_eq!(result.boot_id, "boot-2");
    let submitted = host.submitted.borrow();
    let expected: Value =
        serde_json::from_str(&build_apply_document(&plan("mfw-1"), None).unwrap()).unwrap();
    assert_eq!(*submitted, vec![expected]);
    let commands = submitted[0]["nftables"].as_array().unwrap();
    assert!(
        commands
            .iter()
            .all(|command| command.get("delete").is_none() && command.get("flush").is_none())
    );
    assert_eq!(commands[0]["create"]["table"]["name"], "manyfw");
    assert_eq!(storage.result(), Some(result));
    let mode = std::fs::metadata(storage.0.join(RESULT_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_second_run_finds_the_policy_present_and_changes_nothing() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let host = Host::booted("mfw-1");
    run(&host, &storage).unwrap();

    let again = run(&host, &storage).unwrap();

    assert_eq!(again.status, BootOutcome::AlreadyPresent);
    assert_eq!(host.submissions(), 1);
    assert_eq!(storage.result(), Some(again));
}

#[test]
fn without_a_confirmed_transaction_it_succeeds_and_creates_nothing() {
    let storage = Storage::absent();
    let host = Host::booted("mfw-1");
    let result = run(&host, &storage).unwrap();
    assert_eq!(result.status, BootOutcome::NoConfirmedPlan);
    assert!(!storage.0.exists(), "no storage is created");
    assert_eq!(host.submissions(), 0);
    assert_eq!(host.listings.get(), 0);

    let storage = Storage::new();
    storage.save(&record("mfw-2", TransactionState::RolledBack));
    let result = run(&host, &storage).unwrap();
    assert_eq!(result.status, BootOutcome::NoConfirmedPlan);
    assert_eq!(host.submissions(), 0);
}

#[test]
fn a_pending_transaction_is_left_to_the_recovery_supervisor() {
    // Every state that may have mutated; the two earlier ones are failed (#68).
    for state in [
        TransactionState::Applying,
        TransactionState::Verifying,
        TransactionState::Confirmation,
        TransactionState::Rollback,
        TransactionState::RollbackFailure,
    ] {
        let storage = Storage::new();
        storage.save(&confirmed("mfw-1"));
        storage.save(&record("mfw-2", state));
        let host = Host::booted("mfw-1");

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::DeferredToRecovery, "{state:?}");
        assert_eq!(result.transaction_id.as_deref(), Some("mfw-2"));
        assert_eq!(host.submissions(), 0);
        assert_eq!(host.listings.get(), 0);
        // The pending record is untouched.
        assert_eq!(
            storage.store().load("mfw-2").unwrap().unwrap(),
            record("mfw-2", state)
        );
    }
}

#[test]
fn a_missing_or_unreadable_artifact_refuses() {
    let storage = Storage::new();
    storage.store().save(&confirmed("mfw-1")).unwrap();
    let host = Host::booted("mfw-1");
    assert!(refused(&host, &storage).contains("artifact is missing"));

    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    std::fs::write(storage.file_of("mfw-1", ".artifact.json"), b"{not json").unwrap();
    assert!(refused(&host, &storage).contains("artifact is unreadable"));
}

#[test]
fn a_corrupt_record_refuses() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    std::fs::write(storage.file_of("mfw-1", ".json"), b"{not json").unwrap();
    let host = Host::booted("mfw-1");
    refused(&host, &storage);
}

#[test]
fn an_integrity_mismatch_refuses() {
    let host = Host::booted("mfw-1");

    // The stored batch was altered after the checkpoint bound it.
    let storage = Storage::new();
    let document = storage.save(&confirmed("mfw-1"));
    storage.save_artifact(&confirmed("mfw-1"), &document.replace("accept", "drop"));
    assert!(refused(&host, &storage).contains("integrity binding"));

    // The checkpoint itself was altered.
    let storage = Storage::new();
    let mut altered = confirmed("mfw-1");
    altered.checkpoint.as_mut().unwrap().owner_fingerprint = "other".into();
    storage.save(&altered);
    assert!(refused(&host, &storage).contains("integrity binding"));

    // A batch rebound consistently, but not this plan's: it also deletes
    // another table.
    let storage = Storage::new();
    let mut rebound = confirmed("mfw-1");
    let mut other: Value =
        serde_json::from_str(&build_apply_document(&rebound.plan, None).unwrap()).unwrap();
    other["nftables"].as_array_mut().unwrap().insert(
        0,
        json!({"delete":{"table":{"family":"ip","name":"filter"}}}),
    );
    let other = other.to_string();
    rebound.checkpoint = Some(checkpoint(&rebound.plan, &other));
    storage.save_artifact(&rebound, &other);
    assert!(refused(&host, &storage).contains("not what this build generates"));
}

#[test]
fn other_recovery_semantics_refuse() {
    let storage = Storage::new();
    let mut old = confirmed("mfw-1");
    old.plan.preconditions.pop();
    old.plan.preconditions.push(format!(
        "{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}publication-v1+fence-v1+chains-v11"
    ));
    storage.save(&old);
    let host = Host::booted("mfw-1");
    assert!(refused(&host, &storage).contains("recovery semantics"));
}

#[test]
fn a_table_that_is_not_the_confirmed_one_refuses_without_mutation() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));

    // Not ManyFW's at all.
    let host = Host::booted("mfw-1");
    *host.table.borrow_mut() = Err(());
    assert!(refused(&host, &storage).contains("does not own"));

    // ManyFW's marker, but another policy.
    let host = Host::booted("mfw-1");
    let mut other = listed(&plan("mfw-1"));
    other["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|object| object.get("rule").is_none());
    *host.table.borrow_mut() = Ok(Some(other));
    assert!(refused(&host, &storage).contains("already exists"));
}

#[test]
fn a_host_that_no_longer_admits_the_plan_refuses() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let mut host = Host::booted("mfw-1");
    host.admission = Some("a foreign rule drops the allowed traffic");
    assert!(refused(&host, &storage).contains("a foreign rule drops"));
    assert_eq!(
        storage.result().unwrap().transaction_id.as_deref(),
        Some("mfw-1")
    );
}

#[test]
fn a_failing_nft_gate_refuses_before_reading_the_table() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let mut host = Host::booted("mfw-1");
    host.nft = false;
    assert!(refused(&host, &storage).contains("nft is too old"));
    assert_eq!(host.listings.get(), 0);
}

#[test]
fn an_unprivileged_caller_is_refused_before_storage_is_touched() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let mut host = Host::booted("mfw-1");
    host.privileged = false;
    let error = run(&host, &storage).unwrap_err().to_string();
    assert!(error.contains("requires root"), "{error}");
    assert_eq!(host.submissions(), 0);
    assert_eq!(storage.result(), None);
    let lock_created = std::fs::read_dir(storage.0.join("transactions"))
        .unwrap()
        .any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|e| e == "lock")
        });
    assert!(!lock_created, "no lock is taken");
}

#[test]
fn untrusted_recovery_storage_refuses_and_is_not_written() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    chmod(&storage.0, 0o755);
    let host = Host::booted("mfw-1");
    let error = run(&host, &storage).unwrap_err().to_string();
    assert!(error.contains("0700"), "{error}");
    assert_eq!(host.submissions(), 0);
    assert_eq!(storage.result(), None);

    let owned_by_another = boot_restore(&host, &storage.0, uid() + 1);
    assert!(owned_by_another.is_err());
}

#[test]
fn an_orphaned_recovery_arm_refuses() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    std::fs::write(storage.0.join("arm/mfw-gone.json"), b"{}").unwrap();
    let host = Host::booted("mfw-1");
    assert!(refused(&host, &storage).contains("orphaned recovery arm"));
}

#[test]
fn a_held_transaction_lock_refuses() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let other = storage.store();
    other
        .acquire_domain_exclusive(OWNERSHIP_DOMAIN, "mfw-2")
        .unwrap();
    let host = Host::booted("mfw-1");
    assert!(refused(&host, &storage).contains("another operation"));
}

#[test]
fn a_rejected_batch_is_a_refusal_and_an_unverified_table_a_failure() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let mut host = Host::booted("mfw-1");
    host.submit_fails = true;
    assert!(run(&host, &storage).is_err());
    assert_eq!(storage.result().unwrap().status, BootOutcome::Refused);

    let host = Host::booted("mfw-1");
    *host.produces.borrow_mut() = None;
    let error = run(&host, &storage).unwrap_err().to_string();
    assert!(error.contains("does not verify"), "{error}");
    assert_eq!(storage.result().unwrap().status, BootOutcome::Failed);
    // The lock is released after every outcome.
    storage
        .store()
        .acquire_domain_exclusive(OWNERSHIP_DOMAIN, "mfw-3")
        .unwrap();
}

fn admit(plan: &TransactionPlan, ruleset: &Value) -> TxResult<Vec<ShadowedAllow>> {
    let sources = manyfw_core::backend::LocalSources::from(vec![
        "127.0.0.0/8".parse().unwrap(),
        "::1/128".parse().unwrap(),
    ]);
    admit_ruleset(
        plan,
        ruleset,
        &manyfw_linux::LegacyFirewallObservation::default(),
        &manyfw_linux::IptablesNftDumps::default(),
        sources.clone(),
        sources,
        &[],
    )
}

/// Boot admission runs Apply's foreign-state checks on the listing.
#[test]
fn boot_admission_refuses_a_host_whose_foreign_state_invalidates_the_plan() {
    let plan = plan("mfw-1");
    admit(&plan, &json!({"nftables":[]})).expect("an empty ruleset admits the plan");

    // A foreign table loaded before the restore drops what the plan allows.
    let foreign = json!({"nftables":[
        {"table":{"family":"inet","name":"other"}},
        {"chain":{"family":"inet","table":"other","name":"forward","type":"filter",
            "hook":"forward","prio":0,"policy":"drop"}},
    ]});
    // Only a drop of what the plan allows: restored beside, and named.
    let shadowed = admit(&plan, &foreign).unwrap();
    assert_eq!(shadowed[0].rule, "r2", "{shadowed:?}");

    // Own base chains without the owned table: something else uses the name.
    let own_hook = json!({"nftables":[
        {"chain":{"family":"inet","table":"manyfw","name":"input","type":"filter",
            "hook":"input","prio":-300,"policy":"accept"}},
    ]});
    admit(&plan, &own_hook).expect_err("ownership is refused");
}

/// Beside another manager's INPUT chain the boot restore admits what Apply
/// admitted, and refuses once that manager's rules shadow an allow (ADR-0007,
/// owner decision 2026-12-24).
#[test]
fn boot_admission_beside_a_foreign_input_chain_follows_the_live_ruleset() {
    use super::super::coexistence_tests::shape;
    use crate::observe::tests::Fake;
    let host = || shape("ufw-with-docker-iptables");
    let policy = |port: u16| {
        manyfw_core::parse_and_normalize(&format!(
            "version = 2\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"ssh\"\nsource = \"cidr:0.0.0.0/0\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [{port}]\naction = \"allow\"\npriority = 10\n"
        ))
        .unwrap()
        .policy
    };
    let mut fake = Fake::new(host());
    fake.docker.networks = Some(manyfw_core::docker::NetworkDiscovery {
        outcome: manyfw_core::docker::CollectionOutcome::Complete,
        networks: Vec::new(),
    });
    let bytes = crate::policy_bundle_bytes(&fake, policy(22)).unwrap();
    let (bundle, binding) = crate::parse_apply_bundle(&bytes).unwrap();
    let plan =
        crate::bound_transaction_plan(&bundle, &binding, "mfw-co".into(), "fp".into(), 60).unwrap();
    let admit = |plan: &TransactionPlan, captured: &manyfw_linux::CapturedFirewall| {
        let sources = manyfw_core::backend::LocalSources::from(vec![
            "127.0.0.0/8".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]);
        admit_ruleset(
            plan,
            &captured.listing().unwrap(),
            &captured.legacy(),
            &captured.dumps(),
            sources.clone(),
            sources,
            &[],
        )
    };
    admit(&plan, &host()).expect("the unchanged host is restored");
    // UFW no longer accepts port 22.
    let mut changed = host();
    for key in ["iptables-save", "nft"] {
        let text = String::from_utf8(changed.outputs[key].clone()).unwrap();
        let replaced = if key == "nft" {
            let mut listing: Value = serde_json::from_str(&text).unwrap();
            let rules = listing["nftables"].as_array_mut().unwrap();
            let before = rules.len();
            rules.retain(|entry| entry["rule"]["chain"] != json!("ufw-user-input"));
            assert!(rules.len() < before);
            serde_json::to_string(&listing).unwrap()
        } else {
            text.lines()
                .filter(|line| !line.contains("-A ufw-user-input "))
                .flat_map(|line| [line, "\n"])
                .collect::<String>()
        };
        changed.outputs.insert(key.into(), replaced.into_bytes());
    }
    // Apply refuses it; the boot restore restores beside it and names the
    // allow (ADR-0007, owner decision 2026-12-25).
    let shadowed = admit(&plan, &changed).unwrap();
    assert_eq!(shadowed.len(), 1, "{shadowed:?}");
    assert_eq!(shadowed[0].rule, "ssh");
    assert!(
        shadowed[0]
            .finding
            .contains("allow rule ssh conflicts with"),
        "{}",
        shadowed[0].finding
    );
    let apply = super::super::coexistence_tests::live(&plan, &changed)
        .unwrap_err()
        .to_string();
    assert!(apply.contains("allow rule ssh conflicts with"), "{apply}");
}

fn shadow(rule: &str) -> ShadowedAllow {
    ShadowedAllow {
        rule: rule.into(),
        finding: format!("allow rule {rule} conflicts with foreign rule table t"),
    }
}

/// A restore whose only obstacle is a shadowed allow restores, warns, and
/// records which; a later run in the same boot keeps the record of it.
#[test]
fn restores_beside_shadowed_allows_and_records_them() {
    let storage = confirmed_storage();
    let host = Host::booted("mfw-1");
    *host.shadowed.borrow_mut() = vec![shadow("ssh"), shadow("web")];
    let result = run(&host, &storage).expect("the unit does not fail");
    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(host.submissions(), 1);
    assert_eq!(result.shadowed_allows, [shadow("ssh"), shadow("web")]);
    for words in ["WARNING: ", "these allow rules accept: ssh, web"] {
        assert!(result.detail.contains(words), "{words}: {}", result.detail);
    }
    assert_eq!(storage.result(), Some(result));

    let again = run(&host, &storage).unwrap();
    assert_eq!(again.status, BootOutcome::AlreadyPresent);
    assert_eq!(again.shadowed_allows, [shadow("ssh"), shadow("web")]);
    assert_eq!(host.submissions(), 1);
}

/// A later run in the same boot that refuses or defers judges nothing: the
/// record keeps what the boot restore found shadowed (audit L3).
#[test]
fn a_later_run_that_judges_nothing_keeps_the_shadowed_allows() {
    let now = std::time::SystemTime::now();
    let storage = Storage::new();
    confirm_in_order(&storage, "mfw-1", now);
    let host = Host::booted("mfw-1");
    *host.shadowed.borrow_mut() = vec![shadow("ssh")];
    run(&host, &storage).unwrap();
    let kept = || storage.result().unwrap().shadowed_allows;

    // A held lock, which names no transaction.
    let other = storage.store();
    other
        .acquire_domain_exclusive(OWNERSHIP_DOMAIN, "mfw-2")
        .unwrap();
    run(&host, &storage).unwrap_err();
    assert_eq!(storage.result().unwrap().status, BootOutcome::Refused);
    assert_eq!(kept(), [shadow("ssh")]);
    other.release_domain(OWNERSHIP_DOMAIN, "mfw-2");

    // A pending transaction.
    storage.save(&record("mfw-2", TransactionState::Confirmation));
    let deferred = run(&host, &storage).unwrap();
    assert_eq!(deferred.status, BootOutcome::DeferredToRecovery);
    assert_eq!(deferred.shadowed_allows, [shadow("ssh")]);
    assert_eq!(kept(), [shadow("ssh")]);
    std::fs::remove_file(storage.file_of("mfw-2", ".json")).unwrap();

    // A table that is no longer the confirmed one.
    *host.table.borrow_mut() = Err(());
    run(&host, &storage).unwrap_err();
    assert_eq!(kept(), [shadow("ssh")]);
    *host.table.borrow_mut() = Ok(Some(listed(&plan("mfw-1"))));
    assert_eq!(
        run(&host, &storage).unwrap().shadowed_allows,
        [shadow("ssh")]
    );

    // Another confirmed policy is not the one that was judged.
    confirm_in_order(&storage, "mfw-3", now);
    *host.table.borrow_mut() = Ok(Some(listed(&plan("mfw-3"))));
    assert_eq!(run(&host, &storage).unwrap().shadowed_allows, []);
}

/// Additive: a clear restore records no key, and a record without it reads.
#[test]
fn the_shadowed_allows_of_a_record_are_additive() {
    let storage = confirmed_storage();
    run(&Host::booted("mfw-1"), &storage).unwrap();
    let text = std::fs::read_to_string(storage.0.join(RESULT_FILE)).unwrap();
    assert!(!text.contains("shadowed_allows"), "{text}");
    let old: BootResult =
        serde_json::from_str(r#"{"status":"restored","detail":"d","boot_id":"b","unix_time":1}"#)
            .unwrap();
    assert!(old.shadowed_allows.is_empty());
}

/// Every obstacle but a drop or reject of allowed traffic still refuses the
/// whole policy at boot, one of them beside a shadowed allow included.
#[test]
fn boot_admission_refuses_everything_but_a_shadowed_allow() {
    use super::super::coexistence_tests::{accepted, ssh};
    let host = |priority: i32, rules: Value| {
        let mut entries = vec![
            json!({"metainfo": {"version": "1.1.3"}}),
            json!({"table": {"family": "inet", "name": "site"}}),
            json!({"chain": {"family": "inet", "table": "site", "name": "input",
                "type": "filter", "hook": "input", "prio": priority, "policy": "accept"}}),
        ];
        for (index, expr) in rules.as_array().unwrap().iter().enumerate() {
            entries.push(
                json!({"rule": {"family": "inet", "table": "site", "chain": "input",
                "handle": index + 2, "expr": expr}}),
            );
        }
        crate::observe::tests::captured_listing(&json!({ "nftables": entries }))
    };
    let dport = |protocol: &str, port: u16| {
        json!({"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "dport"}},
            "right": port}})
    };
    let drop = json!([dport("tcp", 22), {"drop": null}]);
    let queue = json!([dport("udp", 9), {"queue": {"num": 1}}]);
    let unread = json!([dport("udp", 9), {"dup": {"addr": "192.0.2.9"}}]);
    let admit = |plan: &TransactionPlan, captured: manyfw_linux::CapturedFirewall| {
        let sources = manyfw_core::backend::LocalSources::from(vec![
            "127.0.0.0/8".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]);
        admit_ruleset(
            plan,
            &captured.listing().unwrap(),
            &captured.legacy(),
            &captured.dumps(),
            sources.clone(),
            sources,
            &[],
        )
    };
    let (_, plan) = accepted(host(0, json!([])), &ssh(22));
    assert_eq!(admit(&plan, host(0, json!([]))).unwrap(), []);
    let shadowed = admit(&plan, host(0, json!([drop]))).unwrap();
    assert_eq!(shadowed[0].rule, "ssh");
    // A statement this analysis cannot read, on a port no allow reaches and
    // with no INPUT chain to stand beside: a shadow is not proof then
    // (audit L1).
    let prerouting = |rules: Value| {
        let mut entries = vec![
            json!({"metainfo": {"version": "1.1.3"}}),
            json!({"table": {"family": "inet", "name": "site"}}),
            json!({"chain": {"family": "inet", "table": "site", "name": "pre",
                "type": "filter", "hook": "prerouting", "prio": 0, "policy": "accept"}}),
        ];
        for (index, expr) in rules.as_array().unwrap().iter().enumerate() {
            entries.push(
                json!({"rule": {"family": "inet", "table": "site", "chain": "pre",
                "handle": index + 2, "expr": expr}}),
            );
        }
        crate::observe::tests::captured_listing(&json!({ "nftables": entries }))
    };
    assert_eq!(
        admit(&plan, prerouting(json!([drop]))).unwrap()[0].rule,
        "ssh"
    );
    let refused = admit(&plan, prerouting(json!([drop, unread])))
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("allow rule ssh") && refused.contains("cannot read"),
        "{refused}"
    );
    for (captured, reason) in [
        (host(0, json!([drop, unread])), "cannot read"),
        (host(0, json!([drop, queue])), "may divert traffic"),
        (host(-300, json!([drop])), "cannot stand beside"),
        (
            host(0, json!([[dport("tcp", 22), {"jump": {"target": "gone"}}]])),
            "allow rule ssh may conflict",
        ),
    ] {
        let refused = admit(&plan, captured).unwrap_err().to_string();
        assert!(refused.contains(reason), "{reason}: {refused}");
    }

    // A policy that translates addresses: restoring is not only tighter.
    let nat = format!(
        "{}\n[[nat]]\nid = \"egress\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n",
        ssh(22)
    );
    let (_, plan) = accepted(host(0, json!([])), &nat);
    assert_eq!(admit(&plan, host(0, json!([]))).unwrap(), []);
    let refused = admit(&plan, host(0, json!([drop])))
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains("allow rule ssh conflicts with")
            && refused.contains("translates addresses"),
        "{refused}"
    );
}

/// Audit M3: one narrow foreign deny inside an allow's source range, ahead of
/// UFW's accept (`ufw insert 1 deny from 203.0.113.9`, or `ufw prepend`),
/// shadows the allow: Apply refuses, and the boot restore restores beside it
/// (ADR-0007, owner decision 2026-12-25). The same deny appended behind the
/// accept (`ufw deny from`) never sees the allowed port and changes nothing.
/// A fail2ban ban of one of them shadows it too.
#[test]
fn a_narrow_foreign_deny_ahead_of_the_accept_shadows_the_allow() {
    use super::super::coexistence_tests::{accepted, live, shape, ssh, with_fail2ban};
    let host = || shape("ufw-with-docker-iptables");
    let (_, plan) = accepted(host(), &ssh(22));
    let banned = |first: bool| {
        let mut captured = host();
        let mut listing: Value = serde_json::from_slice(&captured.outputs["nft"]).unwrap();
        let entries = listing["nftables"].as_array_mut().unwrap();
        let chain = entries
            .iter()
            .position(|entry| {
                entry["rule"]["family"] == json!("ip")
                    && entry["rule"]["chain"] == json!("ufw-user-input")
            })
            .unwrap();
        entries.insert(
            if first { chain } else { chain + 1 },
            json!({"rule": {"family": "ip", "table": "filter", "chain": "ufw-user-input",
            "handle": 901, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                           "right": "203.0.113.9"}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}}),
        );
        captured
            .outputs
            .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
        let save = String::from_utf8(captured.outputs["iptables-save"].clone()).unwrap();
        let accept = "[4:176] -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n";
        let deny = "[0:0] -A ufw-user-input -s 203.0.113.9/32 -j DROP\n";
        assert!(save.contains(accept));
        let ordered = if first {
            format!("{deny}{accept}")
        } else {
            format!("{accept}{deny}")
        };
        captured.outputs.insert(
            "iptables-save".into(),
            save.replace(accept, &ordered).into_bytes(),
        );
        captured
    };
    let admit = |captured: &manyfw_linux::CapturedFirewall| {
        let sources = manyfw_core::backend::LocalSources::from(vec![
            "127.0.0.0/8".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]);
        admit_ruleset(
            &plan,
            &captured.listing().unwrap(),
            &captured.legacy(),
            &captured.dumps(),
            sources.clone(),
            sources,
            &[],
        )
    };
    // A ban of a source the allow names shadows it; an empty set does not.
    for captured in [banned(true), with_fail2ban(host(), &["203.0.113.9"])] {
        let shadowed = admit(&captured).unwrap();
        assert_eq!(shadowed.len(), 1, "{shadowed:?}");
        assert_eq!(shadowed[0].rule, "ssh");
        assert!(
            shadowed[0].finding.contains("conflicts with"),
            "{}",
            shadowed[0].finding
        );
        live(&plan, &captured).unwrap_err();
    }
    assert_eq!(admit(&with_fail2ban(host(), &[])).unwrap(), []);
    live(&plan, &with_fail2ban(host(), &[])).unwrap();
    assert_eq!(
        admit(&banned(false)).unwrap(),
        [],
        "a deny behind the accept leaves port 22 open"
    );
}

/// A default-deny host with both families: the `ip` and `ip6` chains read the
/// same in a finding, and a dual-family allow gets one finding from each. The
/// boot restore still restores beside them.
#[test]
fn the_default_drop_of_both_families_shadows_a_dual_family_allow() {
    use super::super::coexistence_tests::{accepted, shape};
    let policy = "version = 2\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"web\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 10\n";
    let admit = |plan: &TransactionPlan, captured: &manyfw_linux::CapturedFirewall| {
        let sources = manyfw_core::backend::LocalSources::from(vec![
            "127.0.0.0/8".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ]);
        admit_ruleset(
            plan,
            &captured.listing().unwrap(),
            &captured.legacy(),
            &captured.dumps(),
            sources.clone(),
            sources,
            &[],
        )
    };
    let iptables = |v6: &str| {
        let mut entries = vec![json!({"metainfo": {"version": "1.1.3"}})];
        for (family, verdict) in [("ip", "drop"), ("ip6", v6)] {
            entries.push(json!({"table": {"family": family, "name": "filter"}}));
            entries.push(
                json!({"chain": {"family": family, "table": "filter", "name": "INPUT",
                "type": "filter", "hook": "input", "prio": 0, "policy": verdict}}),
            );
        }
        let mut captured = crate::observe::tests::captured_listing(&json!({ "nftables": entries }));
        for (program, verdict) in [("iptables-save", "DROP"), ("ip6tables-save", v6)] {
            captured.outputs.insert(
                program.into(),
                format!(
                    "# Generated by iptables-save v1.8.10 (nf_tables)\n*filter\n:INPUT {} [0:0]\nCOMMIT\n# Completed\n",
                    verdict.to_ascii_uppercase()
                )
                .into_bytes(),
            );
        }
        captured
    };
    let empty = || {
        crate::observe::tests::captured_listing(
            &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
        )
    };
    let (_, plan) = accepted(empty(), policy);
    for (name, captured) in [
        ("iptables", iptables("drop")),
        ("ufw", shape("ufw-with-docker-iptables")),
    ] {
        let shadowed = admit(&plan, &captured).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(shadowed.len(), 1, "{name}: {shadowed:?}");
        assert_eq!(shadowed[0].rule, "web");
    }
}

/// No link is read: these plans verify no published port.
fn no_links() -> super::super::LiveLinks {
    Ok((Vec::new(), Vec::new()))
}

/// Loopback and two addresses of the KVM guests, as local sources and local
/// delivery of a running host.
fn configured() -> manyfw_core::backend::LocalSources {
    manyfw_core::backend::LocalSources::from(
        [
            "127.0.0.0/8",
            "::1/128",
            "10.0.2.15/32",
            "2001:db8:77::1/128",
        ]
        .map(|network| network.parse().unwrap())
        .to_vec(),
    )
}

/// `status` forecasts the boot restore on a running host, where ManyFW's table
/// is loaded; the restore runs without it. Both judge the same rules the same
/// way, with the host's addresses and before the network is up.
#[test]
fn the_forecast_judges_the_rules_as_the_boot_restore_finds_them() {
    use super::super::coexistence_tests::{accepted, shape, ssh, with_fail2ban};
    use crate::observe::tests::as_live;
    const UFW: &str = "ufw-with-docker-iptables";
    let denied = |mut captured: manyfw_linux::CapturedFirewall| {
        let mut listing: Value = serde_json::from_slice(&captured.outputs["nft"]).unwrap();
        let entries = listing["nftables"].as_array_mut().unwrap();
        let first = entries
            .iter()
            .position(|entry| {
                entry["rule"]["family"] == json!("ip")
                    && entry["rule"]["chain"] == json!("ufw-user-input")
            })
            .unwrap();
        entries.insert(
            first,
            json!({"rule": {"family": "ip", "table": "filter", "chain": "ufw-user-input",
            "handle": 901, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                           "right": "203.0.113.9"}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}}),
        );
        captured
            .outputs
            .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
        let save = String::from_utf8(captured.outputs["iptables-save"].clone()).unwrap();
        let accept = "[4:176] -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n";
        let deny = "[0:0] -A ufw-user-input -s 203.0.113.9/32 -j DROP\n";
        assert!(save.contains(accept));
        captured.outputs.insert(
            "iptables-save".into(),
            save.replace(accept, &format!("{deny}{accept}"))
                .into_bytes(),
        );
        captured
    };
    let (_, plan) = accepted(shape(UFW), &ssh(22));
    let web = "version = 2\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"web\"\nsource = \"any\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 10\n";
    let empty = crate::observe::tests::captured_listing(
        &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
    );
    let (_, dual) = accepted(empty, web);
    let live = |plan| with_table(shape(UFW), listed(plan));
    for (name, plan, captured, rule) in [
        ("ufw deny, table live", &plan, denied(live(&plan)), "ssh"),
        ("ufw deny, no table", &plan, denied(shape(UFW)), "ssh"),
        (
            "f2b set, table live",
            &plan,
            with_fail2ban(live(&plan), &["203.0.113.9"]),
            "ssh",
        ),
        (
            "f2b set, no table",
            &plan,
            with_fail2ban(shape(UFW), &["203.0.113.9"]),
            "ssh",
        ),
        ("both default drops, table live", &dual, live(&dual), "web"),
        ("both default drops, no table", &dual, shape(UFW), "web"),
    ] {
        let forecast = boot_forecast(
            plan,
            &as_live(captured),
            &configured(),
            &configured(),
            &no_links,
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        for (when, judged) in [
            ("configured", forecast.configured),
            ("before the network", forecast.before_network),
        ] {
            let shadowed = judged.unwrap_or_else(|error| panic!("{name}, {when}: {error}"));
            assert_eq!(shadowed.len(), 1, "{name}, {when}: {shadowed:?}");
            assert_eq!(shadowed[0].rule, rule, "{name}, {when}");
        }
    }
    // The restore itself stays strict: it never runs beside a table.
    let listing = denied(live(&plan)).listing().unwrap();
    let captured = denied(live(&plan));
    let refused = admit_ruleset(
        &plan,
        &listing,
        &captured.legacy(),
        &captured.dumps(),
        configured(),
        configured(),
        &[],
    )
    .unwrap_err();
    assert_eq!(refused, TransactionError::OwnershipChanged);
}

/// A drop of one of the host's own addresses reaches the allow only where the
/// host has that address: the forecast says so, not one of the two outcomes.
#[test]
fn a_forecast_that_depends_on_the_addresses_has_both_outcomes() {
    use super::super::coexistence_tests::{accepted, shape, ssh};
    const UFW: &str = "ufw-with-docker-iptables";
    let mut captured = shape(UFW);
    let mut listing: Value = serde_json::from_slice(&captured.outputs["nft"]).unwrap();
    listing["nftables"].as_array_mut().unwrap().extend([
        json!({"table": {"family": "inet", "name": "site"}}),
        json!({"chain": {"family": "inet", "table": "site", "name": "input",
            "type": "filter", "hook": "input", "prio": 10, "policy": "accept"}}),
        json!({"rule": {"family": "inet", "table": "site", "chain": "input", "handle": 3,
        "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                       "right": "10.0.2.15"}},
            {"drop": null}
        ]}}),
    ]);
    captured
        .outputs
        .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
    let (_, plan) = accepted(shape(UFW), &ssh(22));
    let captured = crate::observe::tests::as_live(captured);
    let forecast =
        boot_forecast(&plan, &captured, &configured(), &configured(), &no_links).unwrap();
    assert_eq!(forecast.configured.unwrap()[0].rule, "ssh");
    assert_eq!(forecast.before_network.unwrap(), []);
}

/// The restore leaves a table that is not the confirmed plan's as it finds it
/// and refuses. Whether one loaded now is loaded again at boot cannot be told,
/// so the forecast never judges the rules as if it were not there.
#[test]
fn a_forecast_takes_away_only_the_confirmed_plans_table() {
    use super::super::coexistence_tests::{accepted, shape, ssh};
    use crate::observe::tests::as_live;
    const UFW: &str = "ufw-with-docker-iptables";
    let (_, plan) = accepted(shape(UFW), &ssh(22));
    let empty = crate::observe::tests::captured_listing(
        &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
    );
    let (_, other) = accepted(empty, &ssh(2222));
    let forecast = |captured| {
        boot_forecast(
            &plan,
            &as_live(captured),
            &configured(),
            &configured(),
            &no_links,
        )
        .map_err(|error| error.to_string())
    };
    let judged = forecast(with_table(shape(UFW), listed(&plan))).unwrap();
    assert_eq!(judged.configured, Ok(Vec::new()));

    let mut unmarked = listed(&plan);
    for entry in unmarked["nftables"].as_array_mut().unwrap() {
        if let Some(table) = entry.get_mut("table") {
            table.as_object_mut().unwrap().remove("comment");
        }
    }
    let foreign = json!({"nftables": [
        {"table": {"family": "inet", "name": "manyfw"}},
        {"chain": {"family": "inet", "table": "manyfw", "name": "vps_foreign"}},
    ]});
    for (name, table) in [
        ("another plan's", listed(&other)),
        ("unmarked", unmarked),
        ("foreign", foreign),
    ] {
        let error = forecast(with_table(shape(UFW), table)).expect_err(name);
        assert!(
            error.contains("not the confirmed plan's"),
            "{name}: {error}"
        );
    }
    // The other family's table of that name is not ManyFW's to take away.
    let beside = json!({"nftables": [{"table": {"family": "ip", "name": "manyfw"}}]});
    assert!(forecast(with_table(shape(UFW), beside)).is_ok());
}

/// The live table of a `docker:` source plan holds its sets' elements, which
/// `docker-sync` keeps: it is still the confirmed plan's table.
#[test]
fn a_forecast_takes_away_a_docker_source_table_with_its_elements() {
    use super::super::coexistence_tests::shape;
    use super::super::tests_v2::golden_plan;
    use crate::observe::tests::as_live;
    let plan = golden_plan(include_str!(
        "../../../../manyfw-core/tests/golden/planner/v2-docker-source-input-allow-default.json"
    ));
    let mut table = listed(&plan);
    let mut sets = 0;
    for object in table["nftables"].as_array_mut().unwrap() {
        if let Some(set) = object.get_mut("set") {
            set["handle"] = json!(3);
            set["elem"] = json!([{"elem": {"val": "172.18.0.2", "expires": 21}}]);
            sets += 1;
        }
    }
    assert_eq!(sets, 2);
    let forecast = |table| {
        boot_forecast(
            &plan,
            &as_live(with_table(shape("ufw-with-docker-iptables"), table)),
            &configured(),
            &configured(),
            &no_links,
        )
        .map_err(|error| error.to_string())
    };
    forecast(table.clone()).expect("the confirmed plan's table");
    for object in table["nftables"].as_array_mut().unwrap() {
        if let Some(set) = object.get_mut("set") {
            set["type"] = json!("ipv6_addr");
        }
    }
    let error = forecast(table).expect_err("another set declaration");
    assert!(error.contains("not the confirmed plan's"), "{error}");
}

/// `captured` with the objects of an owned-table listing loaded.
fn with_table(
    mut captured: manyfw_linux::CapturedFirewall,
    table: Value,
) -> manyfw_linux::CapturedFirewall {
    let mut listing: Value = serde_json::from_slice(&captured.outputs["nft"]).unwrap();
    let objects = table["nftables"].as_array().unwrap();
    listing["nftables"].as_array_mut().unwrap().extend(
        objects
            .iter()
            .filter(|object| object.get("metainfo").is_none())
            .cloned(),
    );
    captured
        .outputs
        .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
    captured
}

/// What `enable` records when it newly enables the restore without running
/// it, so that `status` does not call that boot unrestored.
#[test]
fn a_newly_enabled_restore_is_recorded_as_pending_without_hiding_a_result() {
    let storage = Storage::new();
    record_pending_next_boot_at(&storage.0, uid(), "boot-1").unwrap();
    let pending = storage.result().unwrap();
    assert_eq!(pending.status, BootOutcome::PendingNextBoot);
    assert_eq!(pending.boot_id, "boot-1");

    // The next boot's restore replaces it.
    storage.save(&confirmed("mfw-1"));
    run(&Host::booted("mfw-1"), &storage).unwrap();
    let restored = storage.result().unwrap();
    assert_eq!(restored.status, BootOutcome::Restored);

    // A result of the current boot (here "boot-2") is kept.
    record_pending_next_boot_at(&storage.0, uid(), "boot-2").unwrap();
    assert_eq!(storage.result(), Some(restored));
}

/// Confirms `id` as `confirm` does, then gives its record file `mtime`.
fn confirm_in_order(storage: &Storage, id: &str, mtime: std::time::SystemTime) {
    let mut record = record(id, TransactionState::Confirmation);
    storage.save(&record);
    record.state = TransactionState::Confirmed;
    manyfw_core::transaction::save_confirmed(&storage.store(), &mut record).unwrap();
    std::fs::File::open(storage.file_of(id, ".json"))
        .unwrap()
        .set_modified(mtime)
        .unwrap();
}

#[test]
fn the_last_confirmation_is_restored_whatever_the_file_times_say() {
    let now = std::time::SystemTime::now();
    let hour = std::time::Duration::from_secs(3600);
    // A clock stepped back, a backup restore that reset the times, and equal
    // times.
    for (first, second) in [(now, now - hour), (now + hour, now), (now, now)] {
        let storage = Storage::new();
        confirm_in_order(&storage, "mfw-9", first);
        confirm_in_order(&storage, "mfw-1", second);
        let result = run(&Host::booted("mfw-1"), &storage).unwrap();
        assert_eq!(result.status, BootOutcome::Restored);
        assert_eq!(result.transaction_id.as_deref(), Some("mfw-1"));
        assert_eq!(result.confirmation_head, Some(2));
    }
}

#[test]
fn several_records_without_an_order_refuse_the_restore() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    storage.save(&confirmed("mfw-2"));
    let host = Host::booted("mfw-2");
    let error = refused(&host, &storage);
    assert!(error.contains("apply and confirm"), "{error}");
    assert_eq!(storage.result().unwrap().confirmation_head, Some(0));
}

/// An Apply killed before it armed anything: nothing was mutated, so the
/// record is failed and the confirmed policy restored.
#[test]
fn a_transaction_interrupted_before_arming_is_failed_and_the_policy_restored() {
    for state in [TransactionState::Preflight, TransactionState::Checkpoint] {
        for armed in [false, true] {
            let storage = Storage::new();
            storage.save(&confirmed("mfw-1"));
            let mut cut = record("mfw-2", state);
            cut.post_apply_fingerprint = None;
            cut.progress.clear();
            if state == TransactionState::Preflight {
                cut.checkpoint = None;
            } else {
                cut.confirmed_deadline = Some(ConfirmationDeadline {
                    wall_clock_deadline_seconds: 160,
                    monotonic_deadline_seconds: 160,
                    boot_id: "boot-1".into(),
                });
            }
            storage.store().save(&cut).unwrap();
            let arm = storage.0.join("arm/mfw-2.json");
            if armed {
                let request = match (&cut.checkpoint, &cut.confirmed_deadline) {
                    (Some(checkpoint), Some(deadline)) => json!({
                        "transaction_id":"mfw-2",
                        "ownership_domain":OWNERSHIP_DOMAIN,
                        "deadline_seconds":cut.plan.deadline_seconds,
                        "deadline_wall":deadline.wall_clock_deadline_seconds,
                        "checkpoint_digest":checkpoint.integrity,
                        "boot_id":"boot-1",
                    }),
                    _ => json!({}),
                };
                std::fs::write(&arm, request.to_string()).unwrap();
            }

            let result = run(&Host::booted("mfw-1"), &storage).unwrap();

            assert_eq!(result.status, BootOutcome::Restored, "{state:?} {armed}");
            assert_eq!(result.transaction_id.as_deref(), Some("mfw-1"));
            let cut = storage.store().load("mfw-2").unwrap().unwrap();
            assert_eq!(cut.state, TransactionState::Failure);
            assert!(!arm.exists(), "its arm has nothing left to do");
        }
    }
}

#[test]
fn an_unstarted_record_is_not_touched_while_its_apply_holds_the_lock() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    storage
        .store()
        .save(&record("mfw-2", TransactionState::Preflight))
        .unwrap();
    let apply = storage.store();
    apply.acquire_domain(OWNERSHIP_DOMAIN, "mfw-2").unwrap();
    let host = Host::booted("mfw-1");

    let error = run(&host, &storage).unwrap_err();

    assert_eq!(error, TransactionError::Busy);
    assert_eq!(host.submissions(), 0);
    assert!(host.pauses.get() > 1 && host.pauses.get() < 1000);
    assert_eq!(
        storage.store().load("mfw-2").unwrap().unwrap().state,
        TransactionState::Preflight
    );
}

#[test]
fn a_briefly_held_lock_is_waited_for() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let other = storage.store();
    other.acquire_domain(OWNERSHIP_DOMAIN, "other").unwrap();
    let host = Host::booted("mfw-1");
    *host.holder.borrow_mut() = Some(other);

    let result = run(&host, &storage).unwrap();

    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(host.pauses.get(), 1);
}

#[test]
fn a_policy_with_docker_sources_does_not_promise_their_elements() {
    let detail = restored_detail(false);
    assert!(!detail.contains("docker"), "{detail}");
    let detail = restored_detail(true);
    assert!(detail.contains("plan and apply again"), "{detail}");
    assert!(detail.contains("docker_source_replan_required"), "{detail}");
    assert!(!detail.contains("docker-sync fills them"), "{detail}");
}

/// A leftover arm of a finished transaction, matching or not, means nothing to
/// the restore; Apply's admission keeps refusing it.
#[test]
fn a_bad_leftover_arm_of_a_finished_transaction_does_not_block_the_restore() {
    for state in [
        TransactionState::Confirmed,
        TransactionState::RolledBack,
        TransactionState::Failure,
    ] {
        for leftover in ["{}", "{not json"] {
            let storage = Storage::new();
            storage.save(&confirmed("mfw-1"));
            if state != TransactionState::Confirmed {
                storage.save(&record("mfw-0", state));
            }
            let id = if state == TransactionState::Confirmed {
                "mfw-1"
            } else {
                "mfw-0"
            };
            std::fs::write(storage.0.join(format!("arm/{id}.json")), leftover).unwrap();
            let host = Host::booted("mfw-1");

            let result = run(&host, &storage).unwrap();

            assert_eq!(result.status, BootOutcome::Restored, "{state:?} {leftover}");
            let records = storage.store().list().unwrap();
            assert!(
                crate::nft_apply::verify_recovery_arms(&storage.0.join("arm"), &records).is_err()
            );
        }
    }
}

#[test]
fn a_bad_arm_of_an_unfinished_transaction_still_refuses() {
    for state in [
        TransactionState::Confirmation,
        TransactionState::RollbackFailure,
    ] {
        let storage = Storage::new();
        storage.save(&confirmed("mfw-1"));
        storage.save(&record("mfw-2", state));
        std::fs::write(storage.0.join("arm/mfw-2.json"), b"{}").unwrap();
        let host = Host::booted("mfw-1");
        assert!(refused(&host, &storage).contains("mismatched recovery arm"));
    }
}

/// Only an arm that was read can be judged harmless.
#[test]
fn an_unreadable_arm_of_a_finished_transaction_refuses() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    // Reading a directory fails for every user.
    std::fs::create_dir(storage.0.join("arm/mfw-1.json")).unwrap();
    let host = Host::booted("mfw-1");

    let reason = refused(&host, &storage);
    assert!(reason.contains("cannot read recovery arm"), "{reason}");
    assert!(reason.contains("mfw-1.json"), "{reason}");
    blocked(&storage, "recovery_arm_invalid");
}

/// A leftover temporary file under a recurring process ID never blocks a later
/// write, and a failed write leaves none behind.
#[test]
fn the_atomic_writer_survives_leftovers_and_leaves_none() {
    let storage = Storage::new();
    let path = storage.0.join(RESULT_FILE);
    let stale = storage
        .0
        .join(format!("{RESULT_FILE}.tmp.{}", std::process::id()));
    std::fs::write(&stale, "from an earlier boot").unwrap();
    crate::nft_apply::write_atomic(path.to_str().unwrap(), b"new".to_vec()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new");

    let entries = || std::fs::read_dir(&storage.0).unwrap().count();
    let occupied = storage.0.join("occupied");
    std::fs::create_dir_all(occupied.join("child")).unwrap();
    let before = entries();
    assert!(crate::nft_apply::write_atomic(occupied.to_str().unwrap(), b"x".to_vec()).is_err());
    assert_eq!(entries(), before);
}

/// The storage-only verdict of `enable` and `status`, which changes nothing:
/// no lock, no result, no repaired mode.
fn verdict(storage: &Storage) -> Option<RestoreRefusal> {
    let snapshot = || {
        let mut entries = Vec::new();
        let mut directories = vec![storage.0.clone()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).into_iter().flatten() {
                let path = entry.unwrap().path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    directories.push(path.clone());
                }
                entries.push((path, metadata.permissions().mode()));
            }
        }
        entries.sort();
        entries
    };
    let before = snapshot();
    let refusal = restore_refusal_at(&storage.0, uid()).unwrap();
    assert_eq!(snapshot(), before, "the verdict is read-only");
    refusal
}

/// The verdict names what the boot restore then refuses with, word for word.
fn blocked(storage: &Storage, state: &str) {
    let refusal = verdict(storage).unwrap_or_else(|| panic!("{state} must block"));
    assert_eq!(refusal.kind.state(), state);
    assert_eq!(refusal.reason, refused(&Host::booted("mfw-1"), storage));
}

#[test]
fn the_storage_verdict_is_the_boot_restores_refusal() {
    let older = |record: &mut TransactionRecord| {
        record
            .plan
            .preconditions
            .retain(|entry| !entry.starts_with(RECOVERY_SEMANTICS_PRECONDITION_PREFIX));
        record.plan.preconditions.push(format!(
            "{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}publication-v1+fence-v1+chains-v11"
        ));
    };
    let storage = Storage::new();
    let mut other = confirmed("mfw-1");
    older(&mut other);
    storage.save(&other);
    blocked(&storage, "recovery_semantics_mismatch");

    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    storage.save(&confirmed("mfw-2"));
    blocked(&storage, "latest_confirmation_unknown");

    for edit in [
        |record: &mut TransactionRecord| record.post_apply_fingerprint = None,
        |record: &mut TransactionRecord| record.checkpoint = None,
        |record: &mut TransactionRecord| record.plan.ownership_domain = "other".into(),
    ] {
        let storage = Storage::new();
        let mut broken = confirmed("mfw-1");
        storage.save(&broken);
        edit(&mut broken);
        storage.store().save(&broken).unwrap();
        blocked(&storage, "confirmed_record_unusable");
    }

    let storage = Storage::new();
    storage.store().save(&confirmed("mfw-1")).unwrap();
    blocked(&storage, "confirmed_artifact_unusable");

    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    std::fs::write(storage.file_of("mfw-1", ".artifact.json"), b"{not json").unwrap();
    blocked(&storage, "confirmed_artifact_unusable");

    let storage = Storage::new();
    let document = storage.save(&confirmed("mfw-1"));
    storage.save_artifact(&confirmed("mfw-1"), &document.replace("accept", "drop"));
    blocked(&storage, "confirmed_artifact_unusable");

    // A truncated artifact file.
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let artifact = storage.file_of("mfw-1", ".artifact.json");
    let bytes = std::fs::read(&artifact).unwrap();
    std::fs::write(&artifact, &bytes[..bytes.len() / 2]).unwrap();
    blocked(&storage, "confirmed_artifact_unusable");

    let storage = Storage::new();
    let mut unbound = confirmed("mfw-1");
    unbound.post_apply_fingerprint = Some(String::new());
    storage.save(&unbound);
    blocked(&storage, "confirmed_record_unusable");

    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    std::fs::write(storage.0.join("arm/mfw-gone.json"), b"{}").unwrap();
    blocked(&storage, "recovery_arm_invalid");
    assert!(verdict(&storage).unwrap().reason.contains("mfw-gone.json"));
}

#[test]
fn the_storage_verdict_passes_what_the_boot_restore_accepts() {
    assert!(verdict(&Storage::absent()).is_none());
    // A fresh install: storage, and nothing confirmed.
    assert!(verdict(&Storage::new()).is_none());
    let storage = Storage::new();
    storage.save(&record("mfw-2", TransactionState::RolledBack));
    assert!(verdict(&storage).is_none());

    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    assert!(verdict(&storage).is_none());
    // The boot restore repairs a loose artifact mode; the verdict leaves it.
    chmod(&storage.file_of("mfw-1", ".artifact.json"), 0o644);
    assert!(verdict(&storage).is_none());

    // A bad leftover arm of a finished transaction, and one of an Apply that
    // never started (the boot restore fails it and removes its arm).
    for state in [TransactionState::Failure, TransactionState::Checkpoint] {
        let storage = Storage::new();
        storage.save(&confirmed("mfw-1"));
        storage.save(&record("mfw-2", state));
        std::fs::write(storage.0.join("arm/mfw-2.json"), b"{}").unwrap();
        assert!(verdict(&storage).is_none(), "{state:?}");
        assert!(run(&Host::booted("mfw-1"), &storage).is_ok(), "{state:?}");
    }
}

/// A pending transaction only postpones the question: the confirmed policy
/// that will be restored afterwards is still judged.
#[test]
fn the_storage_verdict_looks_past_a_pending_transaction() {
    let storage = Storage::new();
    storage.store().save(&confirmed("mfw-1")).unwrap();
    storage.save(&record("mfw-2", TransactionState::Confirmation));
    assert_eq!(
        verdict(&storage).unwrap().kind.state(),
        "confirmed_artifact_unusable"
    );
}

#[test]
fn every_blocker_has_a_distinct_name_and_a_remedy() {
    let kinds = [
        RestoreBlock::LatestConfirmationUnknown,
        RestoreBlock::RecoverySemanticsMismatch,
        RestoreBlock::ConfirmedRecordUnusable,
        RestoreBlock::ConfirmedArtifactUnusable,
        RestoreBlock::RecoveryArmInvalid,
    ];
    let states = kinds
        .iter()
        .map(|kind| kind.state())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(states.len(), kinds.len());
    for kind in kinds {
        assert!(kind.remedy().contains("manyfw status"), "{kind:?}");
        assert_eq!(
            kind.remedy().contains("/var/lib/manyfw/arm/"),
            kind == RestoreBlock::RecoveryArmInvalid
        );
    }
}

/// A damaged record that the latest confirmation names does not block, even
/// without its artifact: the verdict passes and the restore runs.
#[test]
fn a_damaged_superseded_record_does_not_block_the_restore() {
    let storage = Storage::new();
    let now = std::time::SystemTime::now();
    confirm_in_order(&storage, "mfw-9", now);
    let mut damaged = storage.store().load("mfw-9").unwrap().unwrap();
    damaged.post_apply_fingerprint = Some("altered".into());
    storage.store().save(&damaged).unwrap();
    std::fs::remove_file(storage.file_of("mfw-9", ".artifact.json")).unwrap();
    // Before a later confirmation names it, it blocks.
    blocked(&storage, "latest_confirmation_unknown");

    confirm_in_order(&storage, "mfw-1", now);

    assert!(verdict(&storage).is_none());
    let result = run(&Host::booted("mfw-1"), &storage).unwrap();
    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(result.transaction_id.as_deref(), Some("mfw-1"));
}

/// An arm kept because its record could not be synced: it matches the finished
/// transaction, and nothing refuses over it.
#[test]
fn a_kept_arm_of_a_finished_transaction_blocks_nothing() {
    let storage = Storage::new();
    let mut kept = confirmed("mfw-1");
    kept.confirmed_deadline = Some(ConfirmationDeadline {
        wall_clock_deadline_seconds: 160,
        monotonic_deadline_seconds: 160,
        boot_id: "boot-1".into(),
    });
    storage.save(&kept);
    let request = json!({
        "transaction_id":"mfw-1",
        "ownership_domain":OWNERSHIP_DOMAIN,
        "deadline_seconds":kept.plan.deadline_seconds,
        "deadline_wall":160,
        "checkpoint_digest":kept.checkpoint.as_ref().unwrap().integrity,
        "boot_id":"boot-1",
    });
    std::fs::write(storage.0.join("arm/mfw-1.json"), request.to_string()).unwrap();

    // Apply's strict check, the verdict and the restore.
    crate::nft_apply::verify_recovery_arms(&storage.0.join("arm"), &[kept]).unwrap();
    assert!(verdict(&storage).is_none());
    let result = run(&Host::booted("mfw-1"), &storage).unwrap();
    assert_eq!(result.status, BootOutcome::Restored);
}

/// `status`, `enable` and the boot restore judge a record's mode the same way:
/// readable by others is usable (and tightened by the restore, never by the
/// read-only verdict).
#[test]
fn a_record_readable_by_others_is_restored_and_blocks_nothing() {
    let storage = Storage::new();
    storage.save(&confirmed("mfw-1"));
    let record = storage.file_of("mfw-1", ".json");
    chmod(&record, 0o644);
    assert!(verdict(&storage).is_none());
    let result = run(&Host::booted("mfw-1"), &storage).unwrap();
    assert_eq!(result.status, BootOutcome::Restored);
    let mode = std::fs::metadata(&record).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// A record others can write is refused by both, and the refusing boot leaves
/// its mode for the operator to see.
#[test]
fn a_record_writable_by_others_is_refused_by_the_verdict_and_the_restore() {
    for (state, mode) in [
        (TransactionState::Confirmed, 0o620),
        (TransactionState::RolledBack, 0o602),
        (TransactionState::Checkpoint, 0o666),
    ] {
        let storage = Storage::new();
        storage.save(&confirmed("mfw-1"));
        if state != TransactionState::Confirmed {
            storage.save(&record("mfw-2", state));
        }
        let id = if state == TransactionState::Confirmed {
            "mfw-1"
        } else {
            "mfw-2"
        };
        let path = storage.file_of(id, ".json");
        chmod(&path, mode);
        let verdict = restore_refusal_at(&storage.0, uid())
            .unwrap_err()
            .to_string();
        assert!(verdict.contains("writable by group or others"), "{verdict}");
        assert_eq!(refused(&Host::booted("mfw-1"), &storage), verdict);
        let kept = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(kept & 0o777, mode, "{state:?}");
    }
}

fn waited(result: &BootResult) -> (&str, u64) {
    let [wait] = result.waited_for.as_slice() else {
        panic!("one wait: {:?}", result.waited_for);
    };
    assert_eq!(wait.manager, "firewalld");
    (&wait.state, wait.waited_ms)
}

#[test]
fn firewalld_that_is_not_running_is_not_waited_for() {
    for state in ["inactive", "failed"] {
        let storage = confirmed_storage();
        let host = beside_firewalld(&[state], &[]);

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::Restored, "{state}");
        assert!(result.waited_for.is_empty());
        assert_eq!(*host.order.borrow(), ["systemctl", "admit", "submit"]);
        assert_eq!(
            host.queries.borrow()[0].0,
            [
                "systemctl",
                "show",
                "--property=ActiveState",
                "--property=Job",
                "firewalld.service"
            ]
        );
        let json = std::fs::read_to_string(storage.0.join(RESULT_FILE)).unwrap();
        assert!(!json.contains("waited_for"), "{json}");
    }
}

#[test]
fn without_systemd_nothing_is_asked() {
    for manager in [Some(ServiceManager::OpenRc), None] {
        let storage = confirmed_storage();
        let mut host = Host::booted("mfw-1");
        host.service_manager = manager;

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::Restored);
        assert!(result.waited_for.is_empty());
        assert!(host.queries.borrow().is_empty());
    }
}

#[test]
fn a_running_firewalld_is_asked_before_the_admission_and_recorded() {
    for state in ["active", "reloading", "refreshing", "activating"] {
        let storage = confirmed_storage();
        let answer = (Duration::from_millis(2000), reports("RUNNING").1);
        let host = beside_firewalld(&[state], &[answer]);

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::Restored, "{state}");
        assert_eq!(
            *host.order.borrow(),
            ["systemctl", "busctl", "admit", "submit"]
        );
        assert_eq!(waited(&result), ("RUNNING", 2000));
        assert!(!result.detail.contains("firewalld"), "{}", result.detail);
        let (command, timeout) = host.queries.borrow()[1].clone();
        assert_eq!(timeout, Duration::from_secs(30));
        assert_eq!(
            command,
            [
                "busctl",
                "--system",
                "--auto-start=no",
                "--timeout=31",
                "call",
                "org.fedoraproject.FirewallD1",
                "/org/fedoraproject/FirewallD1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                "org.fedoraproject.FirewallD1",
                "state"
            ]
        );
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["waited_for"],
            json!([{"manager":"firewalld","state":"RUNNING","waited_ms":2000}])
        );
        assert_eq!(storage.result(), Some(result));
    }
}

#[test]
fn a_firewalld_still_initialising_is_asked_again() {
    let storage = confirmed_storage();
    let host = beside_firewalld(
        &["active"],
        &[reports("INIT"), reports("INIT"), reports("RUNNING")],
    );

    let result = run(&host, &storage).unwrap();

    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(busctl_calls(&host), 3);
    assert_eq!(waited(&result), ("RUNNING", 200));
}

#[test]
fn while_the_unit_is_activating_a_bus_error_is_retried() {
    let storage = confirmed_storage();
    let no_name = (Duration::ZERO, fails("Call failed: Unit not found.\n"));
    let host = beside_firewalld(
        &["activating", "activating", "active"],
        &[no_name.clone(), no_name, reports("RUNNING")],
    );

    let result = run(&host, &storage).unwrap();

    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(busctl_calls(&host), 3);
    assert_eq!(waited(&result).0, "RUNNING");
}

const FAILED_NOTE: &str = "firewalld reports that it failed to load its rules (state FAILED): the boot restore validated beside the rules that are loaded";

#[test]
fn a_failed_firewalld_is_validated_beside_and_named() {
    let storage = confirmed_storage();
    let host = beside_firewalld(&["active"], &[reports("FAILED")]);

    let result = run(&host, &storage).unwrap();

    assert_eq!(result.status, BootOutcome::Restored);
    assert_eq!(
        *host.order.borrow(),
        ["systemctl", "busctl", "admit", "submit"]
    );
    assert_eq!(waited(&result).0, "FAILED");
    assert!(result.detail.ends_with(FAILED_NOTE), "{}", result.detail);

    // Admission still refuses what it refuses, and the record names both.
    let storage = confirmed_storage();
    let mut host = beside_firewalld(&["active"], &[reports("FAILED")]);
    host.admission = Some("a foreign rule drops the allowed traffic");
    let error = run(&host, &storage).unwrap_err().to_string();
    assert_eq!(host.submissions(), 0);
    let recorded = storage.result().unwrap();
    assert_eq!(recorded.status, BootOutcome::Refused);
    assert_eq!(recorded.detail, format!("{error}; {FAILED_NOTE}"));
}

/// The refusal of a firewalld that could not be shown to be loaded: nothing
/// read for admission, nothing submitted, the lock released.
fn unreported(host: &Host, storage: &Storage, what: &str) {
    let error = refused(host, storage);
    assert_eq!(
        error,
        format!(
            "backend: firewalld has not reported that its rules are loaded ({what}); the boot restore validates beside its rules and will not guess"
        )
    );
    assert!(!host.order.borrow().contains(&"admit"));
    let recorded = storage.result().unwrap();
    assert_eq!(recorded.transaction_id.as_deref(), Some("mfw-1"));
    assert_eq!(waited(&recorded).0, "unreported");
    storage
        .store()
        .acquire_domain_exclusive(OWNERSHIP_DOMAIN, "mfw-3")
        .unwrap();
}

#[test]
fn a_firewalld_that_never_answers_refuses_at_the_deadline() {
    let storage = confirmed_storage();
    let never = (Duration::MAX, reports("RUNNING").1);
    let host = beside_firewalld(&["active"], &[never]);

    unreported(&host, &storage, "it did not answer within 30 s");

    assert_eq!(host.clock.get(), Duration::from_secs(30));
    assert_eq!(waited(&storage.result().unwrap()).1, 30_000);
}

#[test]
fn one_deadline_covers_every_query() {
    let storage = confirmed_storage();
    let slow = (Duration::from_secs(7), reports("INIT").1);
    let host = beside_firewalld(&["active"], &[slow]);

    unreported(&host, &storage, "it still reported INIT after 30 s");

    assert_eq!(host.clock.get(), Duration::from_secs(30));
    let timeouts = host
        .queries
        .borrow()
        .iter()
        .map(|(_, timeout)| *timeout)
        .collect::<Vec<_>>();
    assert!(
        timeouts.windows(2).all(|pair| pair[1] <= pair[0]),
        "{timeouts:?}"
    );
    assert_eq!(timeouts.last(), Some(&Duration::from_millis(1600)));

    // The deadline passes during the pause: no query gets an empty budget.
    let storage = confirmed_storage();
    let late = (Duration::from_millis(29_950), reports("INIT").1);
    let host = beside_firewalld(&["active"], &[late]);
    unreported(&host, &storage, "it still reported INIT after 30 s");
    assert_eq!(host.queries.borrow().len(), 2);
}

#[test]
fn a_bus_error_from_an_active_firewalld_refuses_at_once() {
    let storage = confirmed_storage();
    let error = fails("x\nCall failed: Access denied\n");
    let host = beside_firewalld(&["active"], &[(Duration::ZERO, error)]);

    unreported(&host, &storage, "busctl failed: Call failed: Access denied");

    assert_eq!(busctl_calls(&host), 1);
}

#[test]
fn a_bus_error_while_activating_refuses_only_at_the_deadline() {
    let storage = confirmed_storage();
    let error = fails("Call failed: no such name\n");
    let host = beside_firewalld(&["activating"], &[(Duration::ZERO, error)]);

    unreported(
        &host,
        &storage,
        "busctl failed: Call failed: no such name after 30 s",
    );

    assert!(busctl_calls(&host) > 100);
    assert_eq!(host.clock.get(), Duration::from_secs(30));
}

#[test]
fn a_busctl_that_cannot_run_refuses() {
    let storage = confirmed_storage();
    let missing = Err("cannot run busctl: not found".into());
    let host = beside_firewalld(&["active"], &[(Duration::ZERO, missing)]);
    unreported(&host, &storage, "cannot run busctl: not found");
}

#[test]
fn only_busctls_exact_answer_is_believed() {
    for output in [
        "",
        "v s RUNNING\n",
        "s \"RUNNING\"\n",
        "v s \"running\"\n",
        "v s \"RUNNING\" \"x\"\n",
        "v s \"RUNNING\"\nv s \"RUNNING\"\n",
    ] {
        let storage = confirmed_storage();
        let host = beside_firewalld(&["active"], &[(Duration::ZERO, says(output))]);
        unreported(
            &host,
            &storage,
            &format!("unexpected busctl output {:?}", output.trim_end()),
        );
    }
}

#[test]
fn a_firewalld_that_stops_while_waited_for_refuses() {
    for start in [
        "activating",
        "activating 7",
        "active",
        "active 7",
        "reloading 7",
        "refreshing 7",
    ] {
        for state in ["failed", "inactive"] {
            let storage = confirmed_storage();
            let host = beside_firewalld(&[start, state], &[reports("INIT")]);
            unreported(
                &host,
                &storage,
                "firewalld.service stopped running while it was waited for",
            );
        }
    }
}

/// A unit that is stopping, or has a job pending, is about to change its
/// rules: it is looked at again until it has settled, and only then asked.
#[test]
fn a_firewalld_that_is_stopping_or_restarting_is_waited_for() {
    for first in [
        "deactivating 5",
        "deactivating",
        "activating 5",
        "active 5",
        "reloading 5",
        "inactive 5",
        "failed 5",
    ] {
        let storage = confirmed_storage();
        let host = beside_firewalld(&[first, first, "active"], &[reports("RUNNING")]);

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::Restored, "{first}");
        assert_eq!(
            *host.order.borrow(),
            [
                "systemctl",
                "systemctl",
                "systemctl",
                "busctl",
                "admit",
                "submit"
            ],
            "{first}"
        );
        assert_eq!(waited(&result), ("RUNNING", 200), "{first}");
    }
}

/// Once stopped, with no job left, it is not part of this boot.
#[test]
fn a_firewalld_that_finishes_stopping_is_no_longer_waited_for() {
    for (first, last) in [
        ("deactivating 5", "inactive"),
        ("deactivating", "failed"),
        ("inactive 5", "inactive"),
    ] {
        let storage = confirmed_storage();
        let host = beside_firewalld(&[first, last], &[]);

        let result = run(&host, &storage).unwrap();

        assert_eq!(result.status, BootOutcome::Restored, "{first}");
        assert!(result.waited_for.is_empty());
        assert_eq!(
            *host.order.borrow(),
            ["systemctl", "systemctl", "admit", "submit"]
        );
    }
}

#[test]
fn a_firewalld_that_never_settles_refuses_at_the_deadline() {
    for (state, seen) in [
        ("deactivating", "deactivating"),
        ("deactivating 5", "deactivating with a job pending"),
        ("active 5", "active with a job pending"),
        ("reloading 5", "reloading with a job pending"),
        ("refreshing 5", "refreshing with a job pending"),
        ("inactive 5", "inactive with a job pending"),
        ("failed 5", "failed with a job pending"),
        ("activating 5", "activating with a job pending"),
    ] {
        let storage = confirmed_storage();
        let host = beside_firewalld(&[state], &[]);
        unreported(
            &host,
            &storage,
            &format!("firewalld.service was still {seen} after 30 s"),
        );
        assert_eq!(busctl_calls(&host), 0, "{state}");
        assert_eq!(waited(&storage.result().unwrap()).1, 30_000, "{state}");
    }
}

#[test]
fn an_unreadable_unit_state_refuses_without_asking_firewalld() {
    let cases = [
        (
            Err("cannot run systemctl: not found".to_owned()),
            "cannot run systemctl: not found",
        ),
        (Ok(Ran::TimedOut), "systemctl did not answer within 30 s"),
        (
            fails("Failed to connect to bus\n"),
            "systemctl failed: Failed to connect to bus",
        ),
        (says(""), "unexpected systemctl output \"\""),
        (says("odd\n"), "unexpected systemctl output \"odd\""),
        (says("Job=\n"), "unexpected systemctl output \"Job=\""),
        // Without the Job line, a pending job cannot be ruled out.
        (
            says("ActiveState=active\n"),
            "unexpected systemctl output \"ActiveState=active\"",
        ),
        (
            says("ActiveState=inactive\n"),
            "unexpected systemctl output \"ActiveState=inactive\"",
        ),
        (
            unit_is("odd"),
            "unexpected systemctl output \"ActiveState=odd\\nJob=\"",
        ),
    ];
    for (answer, what) in cases {
        let storage = confirmed_storage();
        let host = Host::booted("mfw-1");
        host.unit.borrow_mut().push_back(answer);

        let error = refused(&host, &storage);

        assert_eq!(
            error,
            format!(
                "backend: cannot tell whether firewalld.service is part of this boot ({what}); the boot restore validates beside a running manager's rules and will not guess"
            )
        );
        assert_eq!(*host.order.borrow(), ["systemctl"]);
        assert!(storage.result().unwrap().waited_for.is_empty());
    }
}

/// Recovery comes first: nothing that does not validate the confirmed policy
/// beside foreign rules asks about firewalld, however hung it is.
#[test]
fn recovery_and_the_paths_that_validate_nothing_never_wait() {
    let hung = || beside_firewalld(&["activating"], &[(Duration::MAX, says(""))]);

    for state in [
        TransactionState::Applying,
        TransactionState::Confirmation,
        TransactionState::Rollback,
        TransactionState::RollbackFailure,
    ] {
        let storage = confirmed_storage();
        storage.save(&record("mfw-2", state));
        let host = hung();
        let result = run(&host, &storage).unwrap();
        assert_eq!(result.status, BootOutcome::DeferredToRecovery, "{state:?}");
        assert!(host.queries.borrow().is_empty());
        assert!(result.waited_for.is_empty());
    }

    let host = hung();
    let result = run(&host, &Storage::new()).unwrap();
    assert_eq!(result.status, BootOutcome::NoConfirmedPlan);
    assert!(host.queries.borrow().is_empty());

    let storage = confirmed_storage();
    let host = hung();
    *host.table.borrow_mut() = Ok(Some(listed(&plan("mfw-1"))));
    let result = run(&host, &storage).unwrap();
    assert_eq!(result.status, BootOutcome::AlreadyPresent);
    assert!(host.queries.borrow().is_empty());

    // An Apply that never mutated is failed before the wait, so a refusal for
    // firewalld leaves nothing of it pending.
    let storage = confirmed_storage();
    storage
        .store()
        .save(&record("mfw-2", TransactionState::Preflight))
        .unwrap();
    run(&hung(), &storage).unwrap_err();
    assert_eq!(
        storage.store().load("mfw-2").unwrap().unwrap().state,
        TransactionState::Failure
    );
}

/// A result recorded before `waited_for` existed stays readable.
#[test]
fn a_result_without_waited_for_is_still_read() {
    let old = r#"{"status":"restored","transaction_id":"mfw-1","detail":"d","boot_id":"b","unix_time":1,"confirmation_head":1}"#;
    let result: BootResult = serde_json::from_str(old).unwrap();
    assert!(result.waited_for.is_empty());
    assert_eq!(serde_json::to_string(&result).unwrap(), old);
}
