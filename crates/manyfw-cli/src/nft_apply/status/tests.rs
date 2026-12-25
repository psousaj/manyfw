//! `status` against a fake probe: nothing here observes this host.

use super::super::coexistence_tests::accepted;
use super::super::{OWNERSHIP_DOMAIN, forward_check::forward_report_for_tests};
use super::ssh::{SshEvidence, socket_listens};
use super::*;
use crate::observe::tests::captured_listing;
use manyfw_core::backend::{DiagnosticPlan, PacketPath};
use manyfw_core::lockout::{HeldAddress, ListeningSocket};
use manyfw_linux::management::ServedListener;

const DOCKER_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-docker-allow-deny-default.json");
const CIDR_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-forward-cidr-deny-default.json");

fn plan(golden: &str) -> TransactionPlan {
    let mut plan: DiagnosticPlan = serde_json::from_str(golden).unwrap();
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    TransactionPlan::from_diagnostic_plan(
        &plan,
        "mfw-1".into(),
        OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    )
    .unwrap()
}

fn forecast(
    configured: Result<Vec<manyfw_core::backend::ShadowedAllow>, String>,
    before_network: Result<Vec<manyfw_core::backend::ShadowedAllow>, String>,
) -> BootForecast {
    BootForecast {
        configured,
        before_network,
    }
}

/// The plan with one operation replaced by a `docker:` source rule, or by a
/// NAT accept, as far as `status` reads them.
fn plan_with(operation: serde_json::Value) -> TransactionPlan {
    let mut plan = plan(CIDR_GOLDEN);
    let operation: PlanOperation = serde_json::from_value(operation).unwrap();
    plan.operations[0].planned_operation = Some(operation);
    plan
}

fn docker_source_plan() -> TransactionPlan {
    let plan = plan(CIDR_GOLDEN);
    let mut rule = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    let PlanOperation::EnsureRule { source_set, .. } = &mut rule else {
        unreachable!()
    };
    *source_set = Some(Box::new(
        serde_json::from_value(serde_json::json!({
            "name":"docker_src_0123456789abcdef_v4",
            "identity":"docker:web",
            "family":"ipv4",
            "networks":[]
        }))
        .unwrap(),
    ));
    plan_with(serde_json::to_value(rule).unwrap())
}

fn record(plan: TransactionPlan) -> TransactionRecord {
    TransactionRecord {
        plan,
        state: TransactionState::Confirmed,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: Some("after".into()),
        progress: vec![],
        diagnostics: vec![],
    }
}

fn boot_result(status: BootOutcome, boot: &str) -> BootResult {
    BootResult {
        status,
        transaction_id: Some("mfw-1".into()),
        detail: "because".into(),
        boot_id: boot.into(),
        unix_time: 1,
        confirmation_head: None,
        waited_for: Vec::new(),
        shadowed_allows: Vec::new(),
    }
}

struct Probe {
    confirmed: Result<Option<(TransactionRecord, Option<u64>)>, String>,
    pending: Result<Vec<(String, TransactionState)>, String>,
    table: Result<TableState, String>,
    boot_result: Result<Option<BootResult>, String>,
    enabled: Result<bool, String>,
    sync_running: Result<bool, String>,
    sets: Result<SetHealth, String>,
    addresses: Result<Vec<ipnet::IpNet>, String>,
    admission: Result<(), AdmissionFailure>,
    boot_forecast: Result<BootForecast, String>,
    networks: Result<Option<String>, String>,
    recorrelated: Vec<String>,
    supervisor: Result<bool, String>,
    supervisor_enabled: Result<bool, String>,
    order: Result<RestoreCheck, String>,
    publications: &'static str,
    ssh: Result<SshEvidence, String>,
    executable: Option<String>,
}

impl Probe {
    fn healthy(plan: TransactionPlan) -> Self {
        Self {
            confirmed: Ok(Some((record(plan), Some(1_700_000_000)))),
            pending: Ok(Vec::new()),
            table: Ok(TableState::InSync),
            boot_result: Ok(Some(boot_result(BootOutcome::Restored, "boot-1"))),
            enabled: Ok(true),
            sync_running: Ok(true),
            sets: Ok(SetHealth::Synced),
            addresses: Ok(vec!["192.0.2.1/32".parse().unwrap()]),
            admission: Ok(()),
            boot_forecast: Ok(forecast(Ok(Vec::new()), Ok(Vec::new()))),
            networks: Ok(None),
            recorrelated: Vec::new(),
            supervisor: Ok(true),
            supervisor_enabled: Ok(true),
            order: Ok(RestoreCheck::default()),
            publications: "in_sync",
            ssh: Ok(SshEvidence {
                listeners: Vec::new(),
                addresses: Vec::new(),
                sockets: Ok(Vec::new()),
            }),
            executable: None,
        }
    }
}

impl StatusProbe for Probe {
    fn confirmed(&self) -> Result<Option<(TransactionRecord, Option<u64>)>, String> {
        self.confirmed.clone()
    }
    fn pending(&self) -> Result<Vec<(String, TransactionState)>, String> {
        self.pending.clone()
    }
    fn owned_table(&self, _plan: Option<&TransactionPlan>) -> Result<TableState, String> {
        self.table.clone()
    }
    fn boot_result(&self) -> Result<Option<BootResult>, String> {
        self.boot_result.clone()
    }
    fn boot_id(&self) -> Result<String, String> {
        Ok("boot-1".into())
    }
    fn restore_enabled(&self) -> Result<bool, String> {
        self.enabled.clone()
    }
    fn docker_sync_running(&self) -> Result<bool, String> {
        self.sync_running.clone()
    }
    fn source_sets(&self, _plan: &TransactionPlan) -> Result<SetHealth, String> {
        self.sets.clone()
    }
    fn host_addresses(&self) -> Result<Vec<ipnet::IpNet>, String> {
        self.addresses.clone()
    }
    fn admission(&self, _plan: &TransactionPlan) -> Result<(), AdmissionFailure> {
        self.admission.clone()
    }
    fn boot_forecast(&self, _plan: &TransactionPlan) -> Result<BootForecast, String> {
        self.boot_forecast.clone()
    }
    fn source_networks(&self, _plan: &TransactionPlan) -> Result<Option<String>, String> {
        self.networks.clone()
    }
    fn recorrelated_networks(&self, _plan: &TransactionPlan) -> Vec<String> {
        self.recorrelated.clone()
    }
    fn recovery_running(&self) -> Result<bool, String> {
        self.supervisor.clone()
    }
    fn recovery_enabled(&self) -> Result<bool, String> {
        self.supervisor_enabled.clone()
    }
    fn restore_check(&self) -> Result<RestoreCheck, String> {
        self.order.clone()
    }
    fn publications(&self) -> ForwardReport {
        forward_report_for_tests(self.publications)
    }
    fn ssh_evidence(&self) -> Result<SshEvidence, String> {
        self.ssh.clone()
    }
    fn restore_executable(&self) -> Option<String> {
        self.executable.clone()
    }
}

#[test]
fn a_matching_host_is_healthy_and_every_item_is_reported() {
    let report = status(&Probe::healthy(plan(DOCKER_GOLDEN)));

    assert_eq!(report.overall, Overall::Healthy);
    assert!(report.is_healthy());
    let confirmed = &report.confirmed_plan;
    assert_eq!(confirmed.state, "confirmed");
    assert_eq!(confirmed.transaction_id.as_deref(), Some("mfw-1"));
    assert_eq!(confirmed.confirmed_at_unix, Some(1_700_000_000));
    let summary = confirmed.summary.as_ref().unwrap();
    assert!(
        summary.input_rules + summary.forward_rules > 0,
        "{summary:?}"
    );
    assert!(
        summary.defaults.iter().any(|d| d == "input ipv4: deny"),
        "{summary:?}"
    );
    assert_eq!(report.pending_transaction.state, "none");
    assert_eq!(report.owned_table.state, "in_sync");
    assert_eq!(report.boot_restore.state, "restored");
    assert_eq!(report.docker_sync.state, "not_needed");
    assert_eq!(report.nat_host_addresses.state, "none");
    assert_eq!(report.conflicts.state, "clear");
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["overall"], "healthy");
    assert_eq!(json["docker_publications"]["status"], "in_sync");
    let human = report.human();
    for line in [
        "ManyFW status: healthy",
        "confirmed plan: confirmed mfw-1",
        "boot restore: restored",
        "conflicts: clear",
        "docker publications: in_sync",
    ] {
        assert!(human.contains(line), "{line}: {human}");
    }
}

#[test]
fn drift_is_degraded_and_says_what_drifted() {
    let base = || Probe::healthy(plan(DOCKER_GOLDEN));

    let mut probe = base();
    probe.publications = "drifted";
    let report = status(&probe);
    assert_eq!(report.overall, Overall::Degraded);
    assert!(report.human().contains("docker publications: drifted"));

    let mut probe = base();
    probe.table = Ok(TableState::Missing);
    let report = status(&probe);
    assert_eq!(report.owned_table.state, "missing");
    assert_eq!(report.overall, Overall::Degraded);

    let mut probe = base();
    probe.table = Ok(TableState::Differs);
    assert_eq!(status(&probe).overall, Overall::Degraded);

    let mut probe = base();
    probe.admission = Err(AdmissionFailure::Refused(
        "a foreign rule drops tcp 22".into(),
    ));
    let report = status(&probe);
    assert_eq!(report.conflicts.state, "refused");
    assert!(report.conflicts.details[0].contains("drops tcp 22"));
    assert_eq!(report.overall, Overall::Degraded);

    let mut probe = base();
    probe.pending = Ok(vec![("mfw-2".into(), TransactionState::Confirmation)]);
    let report = status(&probe);
    assert_eq!(report.pending_transaction.state, "pending");
    assert_eq!(report.pending_transaction.details, ["mfw-2: Confirmation"]);
    assert_eq!(report.overall, Overall::Degraded);
}

#[test]
fn the_boot_restore_is_only_good_when_enabled_and_run_this_boot() {
    let cases = [
        (
            Ok(true),
            Ok(Some(BootOutcome::PendingNextBoot)),
            "boot-1",
            "pending_next_boot",
            Overall::Healthy,
        ),
        // Enabled in an earlier boot, and this boot never ran it.
        (
            Ok(true),
            Ok(Some(BootOutcome::PendingNextBoot)),
            "boot-0",
            "not_run_this_boot",
            Overall::Degraded,
        ),
        (
            Ok(true),
            Ok(Some(BootOutcome::AlreadyPresent)),
            "boot-1",
            "already_present",
            Overall::Healthy,
        ),
        (
            Ok(true),
            Ok(Some(BootOutcome::Refused)),
            "boot-1",
            "refused",
            Overall::Degraded,
        ),
        (
            Ok(true),
            Ok(Some(BootOutcome::Failed)),
            "boot-1",
            "failed",
            Overall::Degraded,
        ),
        (
            Ok(true),
            Ok(Some(BootOutcome::Restored)),
            "boot-0",
            "not_run_this_boot",
            Overall::Degraded,
        ),
        (Ok(true), Ok(None), "boot-1", "never_run", Overall::Degraded),
        (
            Ok(false),
            Ok(Some(BootOutcome::Restored)),
            "boot-1",
            "not_enabled",
            Overall::Degraded,
        ),
        (
            Err("no systemctl".to_owned()),
            Ok(None),
            "boot-1",
            "unknown",
            Overall::Unknown,
        ),
        (
            Ok(true),
            Err("unreadable".to_owned()),
            "boot-1",
            "unknown",
            Overall::Unknown,
        ),
        (
            Ok(true),
            Ok(Some(BootOutcome::Restored)),
            "",
            "unknown",
            Overall::Unknown,
        ),
    ];
    for (enabled, result, boot, state, overall) in cases {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.enabled = enabled;
        probe.boot_result = result.map(|outcome| outcome.map(|o| boot_result(o, boot)));
        let report = status(&probe);
        assert_eq!(report.boot_restore.state, state);
        assert_eq!(report.overall, overall, "{state}");
    }
}

#[test]
fn what_cannot_be_observed_is_unknown_and_never_healthy() {
    let unknowns: [fn(&mut Probe); 5] = [
        |probe| probe.confirmed = Err("store: unreadable".into()),
        |probe| probe.pending = Err("store: unreadable".into()),
        |probe| probe.table = Err("nft is unavailable".into()),
        |probe| probe.publications = "unknown",
        |probe| probe.boot_result = Err("unreadable".into()),
    ];
    for (index, unknown) in unknowns.into_iter().enumerate() {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        unknown(&mut probe);
        let report = status(&probe);
        assert_eq!(report.overall, Overall::Unknown, "case {index}");
        assert!(!report.is_healthy());
    }
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.confirmed = Err("store: unreadable".into());
    let report = status(&probe);
    assert_eq!(report.confirmed_plan.state, "unknown");
    assert_eq!(report.docker_sync.state, "unknown");
    assert_eq!(report.conflicts.state, "not_checked");
}

#[test]
fn docker_sync_health_follows_the_service_and_the_sets() {
    let item = |running: Result<bool, String>, sets: Result<SetHealth, String>| {
        let mut probe = Probe::healthy(docker_source_plan());
        probe.sync_running = running;
        probe.sets = sets;
        let report = status(&probe);
        (report.docker_sync.state, report.overall)
    };
    assert_eq!(
        item(Ok(true), Ok(SetHealth::Synced)),
        ("healthy", Overall::Healthy)
    );
    assert_eq!(
        item(Ok(false), Ok(SetHealth::Synced)),
        ("not_running", Overall::Degraded)
    );
    assert_eq!(
        item(Ok(true), Ok(SetHealth::Unsynced("flushed".into()))),
        ("unsynced", Overall::Degraded)
    );
    assert_eq!(
        item(Ok(true), Ok(SetHealth::Drift("stale".into()))),
        ("drifted", Overall::Degraded)
    );
    assert_eq!(
        item(Ok(true), Err("no Docker".into())),
        ("unknown", Overall::Unknown)
    );
    assert_eq!(
        item(Err("no systemctl".into()), Ok(SetHealth::Synced)),
        ("unknown", Overall::Unknown)
    );
}

#[test]
fn frozen_nat_host_addresses_are_compared_with_the_live_ones() {
    let plan = plan_with(serde_json::json!({"EnsureTranslationAccept":{
        "nat_id":"web","path":"forward","family":"ipv4","original_local":true,
        "original_destinations":["192.0.2.1/32"],"protocol":"Tcp",
        "original_ports":[],"to_address":null,"translated_ports":[],
        "priority":100,"managed_resource":"inet manyfw"
    }}));
    let item = |addresses: Result<Vec<ipnet::IpNet>, String>| {
        let mut probe = Probe::healthy(plan.clone());
        probe.addresses = addresses;
        status(&probe).nat_host_addresses
    };
    assert_eq!(
        item(Ok(vec!["192.0.2.1/32".parse().unwrap()])).state,
        "current"
    );
    let changed = item(Ok(vec!["192.0.2.9/32".parse().unwrap()]));
    assert_eq!(changed.state, "changed");
    assert!(changed.details[0].contains("froze 192.0.2.1/32"));
    assert!(changed.details[0].contains("192.0.2.9/32"));
    assert_eq!(item(Err("dump failed".into())).state, "unknown");
}

#[test]
fn without_a_confirmed_plan_nothing_is_called_healthy() {
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.confirmed = Ok(None);
    probe.table = Ok(TableState::Missing);
    let report = status(&probe);
    assert_eq!(report.overall, Overall::NoConfirmedPlan);
    assert!(!report.is_healthy());
    assert_eq!(report.confirmed_plan.state, "none");
    assert_eq!(report.owned_table.state, "none");
    assert!(report.docker_publications.is_none());

    // A table nobody confirmed is not "no confirmed plan".
    probe.table = Ok(TableState::Unconfirmed);
    assert_eq!(status(&probe).overall, Overall::Degraded);
}

#[test]
fn a_dead_recovery_supervisor_is_never_healthy() {
    for (supervisor, state, overall) in [
        (Ok(true), "running", Overall::Healthy),
        (Ok(false), "not_running", Overall::Degraded),
        (
            Err("no service manager".to_owned()),
            "unknown",
            Overall::Unknown,
        ),
    ] {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.supervisor = supervisor;
        let report = status(&probe);
        assert_eq!(report.recovery_supervisor.state, state);
        assert_eq!(report.overall, overall, "{state}");
        assert!(report.human().contains("recovery supervisor: "));
    }
}

#[test]
fn a_changed_docker_source_network_asks_for_a_new_plan() {
    for running in [Ok(true), Ok(false)] {
        let mut probe = Probe::healthy(docker_source_plan());
        probe.sync_running = running;
        probe.networks = Ok(Some("docker: source docker:web: ifindex 9, not 5".into()));
        let report = status(&probe);
        assert_eq!(report.docker_sync.state, "docker_source_replan_required");
        assert!(report.docker_sync.details[0].contains("ifindex 9"));
        assert!(report.docker_sync.details[0].contains("plan and apply again"));
        // The rules match interface names: that is not a conflict.
        assert_eq!(report.conflicts.state, "clear");
        assert_eq!(report.overall, Overall::Degraded);
    }
}

#[test]
fn a_re_correlated_network_is_healthy_and_says_so() {
    let mut probe = Probe::healthy(docker_source_plan());
    probe.recorrelated = vec!["web_net: ifindex 101 -> 7".into()];
    let report = status(&probe);
    assert_eq!(report.docker_sync.state, "healthy");
    assert_eq!(report.overall, Overall::Healthy);
    assert_eq!(report.docker_sync.details, ["web_net: ifindex 101 -> 7"]);
    assert!(report.human().contains("ifindex 101 -> 7"));
    // Not running or out of sync keeps its grade, with the same detail.
    probe.sync_running = Ok(false);
    let report = status(&probe);
    assert_eq!(report.docker_sync.state, "not_running");
    assert_eq!(report.overall, Overall::Degraded);
    assert_eq!(report.docker_sync.details.len(), 2);
}

#[test]
fn a_source_network_that_cannot_be_judged_is_unknown_not_replan() {
    let mut probe = Probe::healthy(docker_source_plan());
    probe.networks = Err("the kernel's boot ID cannot be read".into());
    probe.sets = Ok(SetHealth::Unsynced("not renewing".into()));
    let report = status(&probe);
    assert_eq!(report.docker_sync.state, "unknown");
    assert!(report.docker_sync.details[0].contains("boot ID"));
    assert_eq!(report.overall, Overall::Unknown);
    // A stopped worker is known whatever the networks are.
    probe.sync_running = Ok(false);
    assert_eq!(status(&probe).docker_sync.state, "not_running");
}

#[test]
fn an_admission_that_cannot_be_judged_is_unknown_not_refused() {
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.admission = Err(AdmissionFailure::Unknown(
        "Docker cannot be observed".into(),
    ));
    let report = status(&probe);
    assert_eq!(report.conflicts.state, "unknown");
    assert_eq!(report.overall, Overall::Unknown);
}

#[test]
fn evidence_gaps_turn_a_refusal_into_unknown() {
    use manyfw_core::backend::{AddressFamily, LocalSources};
    let known = LocalSources::default();
    let mut unknown = LocalSources::default();
    unknown
        .unknown
        .push((AddressFamily::Ipv4, "the address dump failed".into()));
    let encapsulated = LocalSources {
        unresolved: vec!["198.51.100.0/24".parse().unwrap()],
        ..Default::default()
    };
    let docker = |outcome| {
        let mut docker = crate::nft_apply::docker_sync::tests::docker(Vec::new());
        docker.outcome = outcome;
        docker
    };
    use manyfw_core::docker::CollectionOutcome::{Complete, Unavailable};
    assert!(admission_evidence_gaps(&[], &known, None, None).is_empty());
    let named = admission_evidence_gaps(&[], &encapsulated, None, None);
    assert!(named[0].contains("nexthop_compat_mode=0"), "{named:?}");
    assert!(admission_evidence_gaps(&[], &known, Some(&docker(Complete)), None).is_empty());
    for gaps in [
        admission_evidence_gaps(&["unreadable".into()], &known, None, None),
        admission_evidence_gaps(&[], &unknown, None, None),
        admission_evidence_gaps(&[], &encapsulated, None, None),
        admission_evidence_gaps(&[], &known, Some(&docker(Unavailable)), None),
        admission_evidence_gaps(&[], &known, None, Some(&Err("link dump failed".into()))),
    ] {
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        let refusal = || Err(TransactionError::Backend("refused".into()));
        assert!(matches!(
            classify_admission(refusal(), gaps.clone()),
            Err(AdmissionFailure::Unknown(_))
        ));
        assert_eq!(classify_admission(Ok(()), gaps), Ok(()));
    }
    assert!(matches!(
        classify_admission(Err(TransactionError::Backend("a drop".into())), Vec::new()),
        Err(AdmissionFailure::Refused(_))
    ));
    assert!(matches!(
        classify_admission(Err(TransactionError::Store("io".into())), Vec::new()),
        Err(AdmissionFailure::Unknown(_))
    ));
}

/// A refused boot stops weighing once a later confirmation is in place.
#[test]
fn a_later_confirmation_in_sync_makes_a_refused_boot_historical() {
    let probe = |head: Option<u64>, outcome: BootOutcome| {
        let store = manyfw_core::transaction::MemoryStore::default();
        let mut record = record(plan(DOCKER_GOLDEN));
        record.state = TransactionState::Confirmation;
        manyfw_core::transaction::TransactionStore::save(&store, &record).unwrap();
        record.state = TransactionState::Confirmed;
        // Sequence 1.
        manyfw_core::transaction::save_confirmed(&store, &mut record).unwrap();
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.confirmed = Ok(Some((record, None)));
        let mut result = boot_result(outcome, "boot-1");
        result.confirmation_head = head;
        probe.boot_result = Ok(Some(result));
        probe
    };
    for outcome in [BootOutcome::Refused, BootOutcome::Failed] {
        let report = status(&probe(Some(0), outcome));
        assert_eq!(
            report.boot_restore.state,
            "superseded_by_later_confirmation"
        );
        assert!(
            report
                .boot_restore
                .details
                .iter()
                .any(|d| d.contains("last recorded"))
        );
        assert_eq!(report.overall, Overall::Healthy);
        // The same confirmation, an unknown order, or a table that differs.
        assert_eq!(status(&probe(Some(1), outcome)).overall, Overall::Degraded);
        assert_eq!(status(&probe(None, outcome)).overall, Overall::Degraded);
        let mut differs = probe(Some(0), outcome);
        differs.table = Ok(TableState::Differs);
        let report = status(&differs);
        assert_ne!(
            report.boot_restore.state,
            "superseded_by_later_confirmation"
        );
    }
}

/// Apply refuses a supervisor that is active and not enabled, so `status`
/// does not call it healthy.
#[test]
fn an_active_but_disabled_recovery_supervisor_is_degraded() {
    for (running, enabled, state, overall) in [
        (true, Ok(false), "not_enabled", Overall::Degraded),
        (false, Ok(false), "not_running", Overall::Degraded),
        (
            true,
            Err("no systemctl".to_owned()),
            "unknown",
            Overall::Unknown,
        ),
    ] {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.supervisor = Ok(running);
        probe.supervisor_enabled = enabled;
        let report = status(&probe);
        assert_eq!(report.recovery_supervisor.state, state);
        assert_eq!(report.overall, overall, "{state}");
    }
}

#[test]
fn an_unprovable_latest_confirmation_is_named_and_degraded() {
    let healthy = status(&Probe::healthy(plan(DOCKER_GOLDEN)));
    assert_eq!(healthy.restore_blocker.state, "none");

    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.confirmed = Err("cannot determine the latest confirmed transaction".into());
    probe.order = Ok(RestoreCheck {
        blocker: Some(RestoreRefusal {
            kind: RestoreBlock::LatestConfirmationUnknown,
            reason: "cannot determine the latest confirmed transaction".into(),
        }),
        damaged: Vec::new(),
        loose_modes: Vec::new(),
    });
    let report = status(&probe);
    assert_eq!(report.restore_blocker.state, "latest_confirmation_unknown");
    assert!(report.restore_blocker.details[0].contains("cannot determine"));
    assert!(report.restore_blocker.details[1].contains("manyfw confirm"));
    assert_eq!(report.overall, Overall::Degraded);
    assert!(
        report
            .human()
            .contains("restore blocker: latest_confirmation_unknown")
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["restore_blocker"]["state"],
        "latest_confirmation_unknown"
    );

    // Damaged stamps a later confirmation superseded are reported, and do not
    // count against the host.
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.order = Ok(RestoreCheck {
        blocker: None,
        damaged: vec!["mfw-0".into()],
        loose_modes: vec!["records/loose.json".into()],
    });
    let report = status(&probe);
    assert_eq!(report.restore_blocker.state, "none");
    assert!(report.restore_blocker.details[0].contains("mfw-0"));
    assert!(report.restore_blocker.details[1].contains("records/loose.json is readable"));
    assert_eq!(report.overall, Overall::Healthy);

    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.order = Err("unreadable".into());
    assert_eq!(status(&probe).overall, Overall::Unknown);
}

#[test]
fn every_known_boot_restore_refusal_is_named_and_degrades_the_host() {
    for kind in [
        RestoreBlock::RecoverySemanticsMismatch,
        RestoreBlock::ConfirmedRecordUnusable,
        RestoreBlock::ConfirmedArtifactUnusable,
        RestoreBlock::RecoveryArmInvalid,
    ] {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.order = Ok(RestoreCheck {
            blocker: Some(RestoreRefusal {
                kind,
                reason: "why".into(),
            }),
            damaged: Vec::new(),
            loose_modes: Vec::new(),
        });
        let report = status(&probe);
        assert_eq!(report.restore_blocker.state, kind.state());
        assert_eq!(report.restore_blocker.details, ["why", kind.remedy()]);
        assert_eq!(report.overall, Overall::Degraded, "{kind:?}");
    }
}

/// What the read-only commands prove after a reboot but docker-sync has not
/// recorded (it cannot, or has not run yet) admits nothing: `unknown`, never
/// healthy. Once recorded, healthy.
#[test]
fn a_re_correlation_docker_sync_has_not_recorded_is_unknown_never_healthy() {
    use crate::nft_apply::docker_sync::tests::{
        confirmed_record, container, docker, links, listing, plan,
    };
    use crate::nft_apply::forward_check::{check_source_sets_in, stale_source_networks_in};
    use crate::nft_apply::source_links::{BootEvidence, read_only_links, resolve};
    use manyfw_core::transaction::LinkCorrelation;
    let record = confirmed_record(plan());
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let evidence = |stored| BootEvidence {
        boot: Ok("boot-2".into()),
        stored: Ok(stored),
        held: Vec::new(),
    };
    let observation = (running.clone(), links(7));
    let recorded = LinkCorrelation::seal(
        &record,
        "boot-2",
        "w",
        resolve(&record, &evidence(None), &observation, 5).correlated,
    )
    .unwrap();
    let judged = |stored| {
        let source = read_only_links(&record, &evidence(stored), &observation, 5);
        let mut probe = Probe::healthy(record.plan.clone());
        probe.networks = stale_source_networks_in(&record.plan, &source, &running, &links(7))
            .map_err(|error| error.to_string());
        let sets = check_source_sets_in(
            &record.plan,
            &source,
            &running,
            &links(7),
            Ok(Some(listing(&record.plan))),
        )
        .unwrap();
        (status(&probe), sets)
    };
    let (report, sets) = judged(None);
    assert_eq!(report.docker_sync.state, "unknown");
    assert!(
        report.docker_sync.details[0].contains("not recorded by docker-sync yet"),
        "{:?}",
        report.docker_sync.details
    );
    assert_eq!(report.overall, Overall::Unknown);
    assert!(
        matches!(&sets, SetHealth::Unsynced(detail) if detail.contains("not recorded")),
        "{sets:?}"
    );
    let (report, _) = judged(Some(recorded));
    assert_eq!(report.docker_sync.state, "healthy");
}

/// A restore refused because firewalld never reported its rules loaded grades
/// like every other refusal.
#[test]
fn a_restore_refused_for_an_unreported_firewalld_degrades_the_host() {
    let reason = "backend: firewalld has not reported that its rules are loaded (it did not answer within 30 s); the boot restore validates beside its rules and will not guess";
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    let mut result = boot_result(BootOutcome::Refused, "boot-1");
    result.detail = reason.into();
    result.waited_for = vec![crate::nft_apply::boot_restore::ManagerWait {
        manager: "firewalld".into(),
        state: "unreported".into(),
        waited_ms: 30_000,
    }];
    probe.boot_result = Ok(Some(result));

    let report = status(&probe);

    assert_eq!(report.boot_restore.state, "refused");
    assert!(report.boot_restore.details[0].ends_with(reason));
    assert_eq!(report.overall, Overall::Degraded);
}

/// A restore beside shadowed allows is what happened at boot: it stays shown,
/// and weighs only while the conflicts check of now is not clear.
#[test]
fn a_restore_beside_shadowed_allows_weighs_only_while_conflicts_is_not_clear() {
    let shadowed = manyfw_core::backend::ShadowedAllow {
        rule: "ssh".into(),
        finding: "allow rule ssh conflicts with foreign rule table t".into(),
    };
    let restored = |outcome| {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        let mut result = boot_result(outcome, "boot-1");
        result.shadowed_allows = vec![shadowed.clone()];
        probe.boot_result = Ok(Some(result));
        probe
    };
    let history = format!("at boot: {}", shadowed.finding);
    for outcome in [BootOutcome::Restored, BootOutcome::AlreadyPresent] {
        for (admission, conflicts, overall) in [
            (
                Err(AdmissionFailure::Refused("a foreign rule".into())),
                "refused",
                Overall::Degraded,
            ),
            (Ok(()), "clear", Overall::Healthy),
            (
                Err(AdmissionFailure::Unknown("Docker is unreachable".into())),
                "unknown",
                Overall::Degraded,
            ),
        ] {
            let mut probe = restored(outcome);
            probe.admission = admission;
            let report = status(&probe);
            assert_eq!(report.conflicts.state, conflicts);
            assert_eq!(report.overall, overall, "{conflicts}");
            assert_eq!(report.boot_restore.state, "restored_with_shadowed_allows");
            assert!(
                report.boot_restore.details.contains(&history),
                "{:?}",
                report.boot_restore.details
            );
            assert!(report.human().contains(&history));
        }
    }
    // The check does not run without a readable plan.
    let mut probe = restored(BootOutcome::Restored);
    probe.confirmed = Err("unreadable".into());
    let report = status(&probe);
    assert_eq!(report.conflicts.state, "not_checked");
    assert_eq!(report.overall, Overall::Degraded);
    // Anything else wrong still counts.
    let mut probe = restored(BootOutcome::Restored);
    probe.table = Ok(TableState::Differs);
    assert_eq!(status(&probe).overall, Overall::Degraded);
}

/// A rerun that refused stays a refusal, with what the boot restore found
/// kept beside it.
#[test]
fn a_refused_rerun_shows_as_refused_with_the_boot_history() {
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    let mut result = boot_result(BootOutcome::Refused, "boot-1");
    result.shadowed_allows = vec![manyfw_core::backend::ShadowedAllow {
        rule: "ssh".into(),
        finding: "shadowed".into(),
    }];
    probe.boot_result = Ok(Some(result));
    let report = status(&probe);
    assert_eq!(report.boot_restore.state, "refused");
    assert_eq!(report.overall, Overall::Degraded);
    assert!(
        report
            .boot_restore
            .details
            .contains(&"at boot: shadowed".to_owned()),
        "{:?}",
        report.boot_restore.details
    );
}

/// A refused `conflicts` also says what the next boot restore would make of
/// the same rules, in one more line, with why it would refuse.
#[test]
fn a_refused_conflict_says_what_the_next_boot_restore_would_do() {
    let shadowed = || {
        Ok(vec![manyfw_core::backend::ShadowedAllow {
            rule: "ssh".into(),
            finding: "shadowed".into(),
        }])
    };
    let refused = || Err("refused at boot".to_owned());
    let line = |boot: Result<BootForecast, String>| {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.admission = Err(AdmissionFailure::Refused("a foreign rule".into()));
        probe.boot_forecast = boot;
        let report = status(&probe);
        assert_eq!(report.conflicts.state, "refused");
        assert_eq!(report.conflicts.details.len(), 2);
        report.conflicts.details[1].clone()
    };
    const AT_NEXT: &str = "on the rules loaded now, the next boot's restore ";
    const WARNS: &str = "would restore the policy with a warning, since only drops or rejects of allowed traffic stand in the way";
    const CLEAN: &str = "would restore it: it does not make that check";
    assert_eq!(
        line(Ok(forecast(shadowed(), shadowed()))),
        format!("{AT_NEXT}{WARNS}")
    );
    assert_eq!(
        line(Ok(forecast(Ok(Vec::new()), Ok(Vec::new())))),
        format!("{AT_NEXT}{CLEAN}")
    );
    assert_eq!(
        line(Ok(forecast(refused(), refused()))),
        format!("{AT_NEXT}would refuse to restore it: refused at boot")
    );
    // Before the network the restore judges fewer addresses.
    assert_eq!(
        line(Ok(forecast(shadowed(), Ok(Vec::new())))),
        format!(
            "on the rules loaded now, what the next boot's restore does depends on whether the host's addresses are configured when it runs: if they are, it {WARNS}; before the network is up, it {CLEAN}"
        )
    );
    assert_eq!(
        line(Err("cannot capture".into())),
        "on the rules loaded now, what the next boot's restore would do cannot be told: cannot capture"
    );
    let long = line(Ok(forecast(Err("é".repeat(5000)), Err("é".repeat(5000)))));
    assert!(
        long.ends_with("é...") && long.chars().count() < 750,
        "{long}"
    );
    for admission in [
        Ok(()),
        Err(AdmissionFailure::Unknown("Docker is unreachable".into())),
    ] {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.admission = admission;
        assert!(
            !status(&probe)
                .conflicts
                .details
                .iter()
                .any(|line| line.contains("next boot"))
        );
    }
}

/// What keeps the restore from restoring whatever rules it finds is said
/// instead of what it would make of them.
#[test]
fn a_refused_conflict_promises_no_restore_that_will_not_happen() {
    let shadowed = || {
        Ok(vec![manyfw_core::backend::ShadowedAllow {
            rule: "ssh".into(),
            finding: "shadowed".into(),
        }])
    };
    let line = |change: &dyn Fn(&mut Probe)| {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.admission = Err(AdmissionFailure::Refused("a foreign rule".into()));
        probe.boot_forecast = Ok(forecast(shadowed(), shadowed()));
        change(&mut probe);
        let report = status(&probe);
        assert_eq!(report.conflicts.details.len(), 2);
        report.conflicts.details[1].clone()
    };
    let blocked = |probe: &mut Probe| {
        probe.order = Ok(RestoreCheck {
            blocker: Some(RestoreRefusal {
                kind: RestoreBlock::RecoverySemanticsMismatch,
                reason: "another build's record".into(),
            }),
            ..RestoreCheck::default()
        });
    };
    let pending =
        |state| move |probe: &mut Probe| probe.pending = Ok(vec![("mfw-9".into(), state)]);
    const NOT: &str =
        "whatever the rules loaded, the next boot's restore will not restore the policy: ";
    const UNTOLD: &str = "whether the next boot's restore restores the policy cannot be told: see ";
    assert_eq!(
        line(&|probe| probe.enabled = Ok(false)),
        format!("{NOT}manyfw-restore is not enabled (see `boot restore`)")
    );
    assert_eq!(
        line(&blocked),
        format!("{NOT}see `restore blocker: recovery_semantics_mismatch`")
    );
    // A transaction that may still end before the reboot.
    assert_eq!(
        line(&pending(TransactionState::Confirmation)),
        "if the host reboots while transaction mfw-9 is still pending, the next boot's restore will not restore the policy: it defers to the recovery supervisor (see `pending transaction`)"
    );
    // One that stays until someone recovers it.
    assert_eq!(
        line(&pending(TransactionState::RollbackFailure)),
        format!(
            "{NOT}it defers to the recovery supervisor while transaction mfw-9 is pending (see `pending transaction`)"
        )
    );
    assert_eq!(
        line(&|probe| probe.executable = Some("/usr/bin is writable".into())),
        format!("{NOT}see `restore blocker: untrusted_executable`")
    );
    assert_eq!(
        line(&|probe| probe.enabled = Err("no systemd".into())),
        format!("{UNTOLD}`boot restore`")
    );
    assert_eq!(
        line(&|probe| probe.order = Err("unreadable".into())),
        format!("{UNTOLD}`restore blocker`")
    );
    assert_eq!(
        line(&|probe| probe.pending = Err("unreadable".into())),
        format!("{UNTOLD}`pending transaction`")
    );
    // What is known to stop it outweighs what cannot be told.
    assert!(
        line(&|probe| {
            probe.enabled = Err("no systemd".into());
            blocked(probe);
        })
        .starts_with(NOT)
    );
    // The restore fails an Apply that never started and restores.
    for state in [TransactionState::Preflight, TransactionState::Checkpoint] {
        assert!(
            line(&pending(state)).starts_with("on the rules loaded now, "),
            "{state:?}"
        );
    }
}

#[test]
fn a_later_confirmation_in_sync_makes_a_shadowed_restore_historical() {
    let store = manyfw_core::transaction::MemoryStore::default();
    let mut confirmed = record(plan(DOCKER_GOLDEN));
    confirmed.state = TransactionState::Confirmation;
    manyfw_core::transaction::TransactionStore::save(&store, &confirmed).unwrap();
    confirmed.state = TransactionState::Confirmed;
    manyfw_core::transaction::save_confirmed(&store, &mut confirmed).unwrap();
    let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
    probe.confirmed = Ok(Some((confirmed, None)));
    let mut result = boot_result(BootOutcome::Restored, "boot-1");
    result.confirmation_head = Some(0);
    result.shadowed_allows = vec![manyfw_core::backend::ShadowedAllow {
        rule: "ssh".into(),
        finding: "shadowed".into(),
    }];
    probe.boot_result = Ok(Some(result));
    assert_eq!(
        status(&probe).boot_restore.state,
        "superseded_by_later_confirmation"
    );
}

/// A version 2 plan that allows `rules` and denies everything else.
fn denying(default: &str, extra: &str) -> TransactionPlan {
    let policy = format!("version = 2\ndefault_action = \"{default}\"\n\n{extra}");
    let empty = serde_json::json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]});
    accepted(captured_listing(&empty), &policy).1
}

fn allow(port: u16, source: &str) -> String {
    format!(
        "[[rules]]\nid = \"allow-{port}\"\nsource = \"{source}\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [{port}]\naction = \"allow\"\npriority = 10\n"
    )
}

fn served(address: &str, ssh_server: bool, init: bool) -> ServedListener {
    let address: std::net::SocketAddr = address.parse().unwrap();
    ServedListener {
        socket: ListeningSocket {
            address: address.ip(),
            port: address.port(),
            v6_only: address.is_ipv6().then_some(true),
            device_bound: false,
        },
        ssh_server,
        init,
    }
}

/// `plan` with ManyFW's own redirect of port `from` to port `to`.
fn redirecting(mut plan: TransactionPlan, from: u16, to: u16) -> TransactionPlan {
    let port = |port| manyfw_core::PortRange {
        start: port,
        end: port,
    };
    let mut operation = plan.operations[0].clone();
    operation.planned_operation = Some(PlanOperation::EnsureTranslation {
        nat_id: "ssh".into(),
        chain: manyfw_core::NatChain::Dstnat,
        action: manyfw_core::NatAction::Redirect,
        family: manyfw_core::backend::AddressFamily::Ipv4,
        source: manyfw_core::Selector::Any,
        source_interfaces: Vec::new(),
        source_subnets: Vec::new(),
        destination: manyfw_core::Selector::Host("self".into()),
        destination_local: true,
        destination_subnets: Vec::new(),
        destination_interfaces: Vec::new(),
        protocol: Some(manyfw_core::Protocol::Tcp),
        ports: manyfw_core::PortScope::Specific(vec![port(from)]),
        to_address: None,
        to_port: Some(port(to)),
        priority: 10,
        managed_resource: None,
    });
    plan.operations.push(operation);
    plan
}

fn evidence(listeners: Vec<ServedListener>) -> SshEvidence {
    let held = |interface: &str, address: &str| HeldAddress {
        interface: interface.into(),
        address: address.parse().unwrap(),
    };
    SshEvidence {
        listeners,
        addresses: vec![
            held("lo", "127.0.0.1"),
            held("lo", "::1"),
            held("eth0", "192.0.2.1"),
            held("eth0", "2001:db8::1"),
        ],
        sockets: Ok(Vec::new()),
    }
}

fn ssh_status(plan: TransactionPlan, evidence: SshEvidence) -> StatusReport {
    let mut probe = Probe::healthy(plan);
    probe.ssh = Ok(evidence);
    status(&probe)
}

fn closed_line(listener: &str, family: &str, port: u16) -> String {
    format!(
        "SSH listens on {listener}, and the confirmed policy blocks new {family} connections from every source to it while it is loaded, now and after a reboot: to reach SSH there, apply a policy that allows TCP port {port}"
    )
}

#[test]
fn an_ssh_port_the_confirmed_policy_closes_is_noted_and_does_not_degrade() {
    let listeners = vec![
        served("0.0.0.0:22", true, false),
        served("0.0.0.0:2222", true, false),
        served("[::]:2222", true, false),
        served("127.0.0.1:2223", true, false),
        // Not SSH.
        served("0.0.0.0:443", false, false),
    ];
    let report = ssh_status(
        denying("deny", &allow(22, "cidr:198.51.100.0/24")),
        evidence(listeners),
    );
    assert_eq!(report.ssh_access.state, "closed_by_policy");
    assert_eq!(
        report.ssh_access.details,
        [
            closed_line("0.0.0.0:2222", "IPv4", 2222),
            closed_line("[::]:2222", "IPv6", 2222),
            // 22 is allowed for an IPv4 source only.
        ]
    );
    assert_eq!(report.overall, Overall::Healthy);
    assert!(report.is_healthy());
    let human = report.human();
    assert!(human.contains("SSH access: closed_by_policy"), "{human}");
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["ssh_access"]["state"], "closed_by_policy");
}

#[test]
fn an_allowed_or_open_ssh_port_has_no_note() {
    let listeners = || vec![served("192.0.2.1:2222", true, false)];
    for plan in [
        // Allowed, for some source.
        denying("deny", &allow(2222, "cidr:198.51.100.0/24")),
        // No deny default.
        denying("allow", ""),
        // Another port is redirected to it, so it is reached that way.
        redirecting(denying("deny", ""), 22, 2222),
    ] {
        let report = ssh_status(plan, evidence(listeners()));
        assert_eq!(report.ssh_access.state, "none", "{:?}", report.ssh_access);
        assert!(report.ssh_access.details.is_empty());
    }
}

/// A `[::]` listener that also serves IPv4.
fn dual_stack(address: &str) -> ServedListener {
    let mut one = served(address, true, false);
    one.socket.v6_only = Some(false);
    one
}

/// A port SSH is reached on in one family is not a closed SSH port: Apply and
/// `plan --observe` already warn about the other family's missing allow.
#[test]
fn a_port_open_in_one_family_has_no_note() {
    let pair = || {
        vec![
            served("0.0.0.0:22", true, false),
            served("[::]:22", true, false),
        ]
    };
    let v4_only = || denying("deny", &allow(22, "cidr:198.51.100.0/24"));
    let mut undenied_v6 = denying("deny", "");
    undenied_v6.operations.retain(|operation| {
        !matches!(
            operation.planned_operation,
            Some(PlanOperation::SetManagedDefault {
                path: PacketPath::Input,
                family: manyfw_core::backend::AddressFamily::Ipv6,
                ..
            })
        )
    });
    for (name, plan, listeners) in [
        ("two sockets", v4_only(), pair()),
        (
            "one dual-stack socket",
            v4_only(),
            vec![dual_stack("[::]:22")],
        ),
        ("no IPv6 deny default", undenied_v6, pair()),
    ] {
        let report = ssh_status(plan, evidence(listeners));
        assert_eq!(report.ssh_access.state, "none", "{name}");
        assert!(report.ssh_access.details.is_empty(), "{name}");
    }
    // Nor is what cannot be told said of such a port.
    let mut unread = evidence(vec![
        served("0.0.0.0:22", false, true),
        served("[::]:22", false, true),
    ]);
    unread.sockets = Err("systemctl failed".into());
    assert_eq!(ssh_status(v4_only(), unread).ssh_access.state, "none");
}

#[test]
fn a_port_closed_in_every_family_it_is_served_in_is_noted() {
    let other_port = || denying("deny", &allow(443, "any"));
    let both = [
        closed_line("0.0.0.0:22", "IPv4", 22),
        closed_line("[::]:22", "IPv6", 22),
    ];
    let report = ssh_status(
        other_port(),
        evidence(vec![
            served("0.0.0.0:22", true, false),
            served("[::]:22", true, false),
        ]),
    );
    assert_eq!(report.ssh_access.state, "closed_by_policy");
    assert_eq!(report.ssh_access.details, both);

    let report = ssh_status(other_port(), evidence(vec![dual_stack("[::]:22")]));
    assert_eq!(
        report.ssh_access.details,
        [
            closed_line("[::]:22", "IPv4", 22),
            closed_line("[::]:22", "IPv6", 22),
        ]
    );

    // 22 open and 2222 closed at once.
    let report = ssh_status(
        denying("deny", &allow(22, "cidr:198.51.100.0/24")),
        evidence(vec![
            served("0.0.0.0:22", true, false),
            served("[::]:22", true, false),
            served("0.0.0.0:2222", true, false),
            served("[::]:2222", true, false),
        ]),
    );
    assert_eq!(
        report.ssh_access.details,
        [
            closed_line("0.0.0.0:2222", "IPv4", 2222),
            closed_line("[::]:2222", "IPv6", 2222),
        ]
    );
}

/// A socket-activated server's socket is init's: it is SSH's only where an
/// active `ssh.socket` or `sshd.socket` listens on it.
#[test]
fn a_socket_activated_ssh_port_is_told_by_its_socket_unit() {
    let plan = || denying("deny", &allow(443, "any"));
    let mut activated = evidence(vec![
        served("0.0.0.0:22", false, true),
        served("0.0.0.0:111", false, true),
    ]);
    activated.sockets = Ok(socket_listens(
        "ActiveState=active\nListen=0.0.0.0:22 (Stream)\nListen=[::]:22 (Stream)\n\nListen=0.0.0.0:111 (Stream)\nActiveState=inactive\n",
    ));
    let report = ssh_status(plan(), activated.clone());
    assert_eq!(report.ssh_access.state, "closed_by_policy");
    assert_eq!(
        report.ssh_access.details,
        [closed_line("0.0.0.0:22", "IPv4", 22)]
    );

    // Unread socket units matter only for a closed port that init holds.
    activated.sockets = Err("systemctl failed".into());
    let report = ssh_status(plan(), activated);
    assert_eq!(report.ssh_access.state, "unknown");
    assert!(report.ssh_access.details[0].contains("systemctl failed"));
    assert_eq!(report.overall, Overall::Healthy);

    let mut own = evidence(vec![served("0.0.0.0:2222", true, false)]);
    own.sockets = Err("systemctl failed".into());
    assert_eq!(ssh_status(plan(), own).ssh_access.state, "closed_by_policy");
}

#[test]
fn ssh_access_that_cannot_be_read_is_unknown_and_not_checked_without_a_plan() {
    let mut probe = Probe::healthy(denying("deny", ""));
    probe.ssh = Err("the socket diagnostic dump failed".into());
    let report = status(&probe);
    assert_eq!(report.ssh_access.state, "unknown");
    assert_eq!(report.overall, Overall::Healthy);

    probe.confirmed = Ok(None);
    assert_eq!(status(&probe).ssh_access.state, "not_checked");
}

/// The next boot's restore refuses to run from an untrusted executable,
/// whether or not anything else is refused now (audit 2, L9).
#[test]
fn an_untrusted_restore_executable_is_a_blocker_of_its_own() {
    let report = |change: &dyn Fn(&mut Probe)| {
        let mut probe = Probe::healthy(plan(DOCKER_GOLDEN));
        probe.executable = Some("/usr/bin is writable".into());
        change(&mut probe);
        status(&probe)
    };
    let found = report(&|_| {});
    assert_eq!(found.restore_blocker.state, "untrusted_executable");
    assert!(
        found.restore_blocker.details[0]
            .contains("it refuses to run from /usr/bin/manyfw: /usr/bin is writable"),
        "{:?}",
        found.restore_blocker.details
    );
    assert_eq!(found.overall, Overall::Degraded);
    // It does not hide, and is not hidden by, what the storage says.
    let unreadable = report(&|probe| probe.order = Err("unreadable".into()));
    assert_eq!(unreadable.restore_blocker.state, "untrusted_executable");
    let blocked = report(&|probe| {
        probe.order = Ok(RestoreCheck {
            blocker: Some(RestoreRefusal {
                kind: RestoreBlock::RecoverySemanticsMismatch,
                reason: "another build's record".into(),
            }),
            ..RestoreCheck::default()
        });
    });
    assert_eq!(blocked.restore_blocker.state, "recovery_semantics_mismatch");
    assert!(
        blocked
            .restore_blocker
            .details
            .iter()
            .any(|line| line.contains("/usr/bin is writable"))
    );
    // Without an enabled restore nothing would run it.
    for enabled in [Ok(false), Err("no systemd".into())] {
        let found = report(&|probe| probe.enabled = enabled.clone());
        assert_eq!(found.restore_blocker.state, "none", "{enabled:?}");
    }
}

/// Only a translation that brings another TCP port to SSH's reaches it
/// without an allow of its own.
#[test]
fn only_a_tcp_translation_from_another_port_hides_the_note() {
    let listeners = || vec![served("192.0.2.1:2222", true, false)];
    let udp = {
        let mut plan = redirecting(denying("deny", ""), 22, 2222);
        if let Some(PlanOperation::EnsureTranslation { protocol, .. }) = plan
            .operations
            .last_mut()
            .and_then(|operation| operation.planned_operation.as_mut())
        {
            *protocol = Some(manyfw_core::Protocol::Udp);
        }
        plan
    };
    for (name, plan) in [
        ("udp", udp),
        ("same port", redirecting(denying("deny", ""), 2222, 2222)),
    ] {
        let report = ssh_status(plan, evidence(listeners()));
        assert_eq!(report.ssh_access.state, "closed_by_policy", "{name}");
    }
}

/// [`evidence`] of a host that holds `addresses` beside loopback.
fn holding(listeners: Vec<ServedListener>, addresses: &[&str]) -> SshEvidence {
    let mut evidence = evidence(listeners);
    evidence.addresses.retain(|held| held.interface == "lo");
    evidence
        .addresses
        .extend(addresses.iter().map(|address| HeldAddress {
            interface: "eth0".into(),
            address: address.parse().unwrap(),
        }));
    evidence
}

/// A family the host has only a link-local address in does not open a port
/// that is closed where the host is reached; a host with nothing else is
/// judged by what it has.
#[test]
fn a_link_local_address_alone_does_not_open_a_port() {
    let pair = || {
        vec![
            served("0.0.0.0:22", true, false),
            served("[::]:22", true, false),
        ]
    };
    let v4_allow = || denying("deny", &allow(22, "cidr:198.51.100.0/24"));
    // IPv4 is only the autoconfigured address: SSH is closed where it is
    // reached, over IPv6.
    for listeners in [pair(), vec![dual_stack("[::]:22")]] {
        let report = ssh_status(
            v4_allow(),
            holding(listeners, &["169.254.7.7", "2001:db8::1", "fe80::1"]),
        );
        assert_eq!(report.ssh_access.state, "closed_by_policy");
        assert_eq!(
            report.ssh_access.details,
            [closed_line("[::]:22", "IPv6", 22)]
        );
    }
    // The common host: IPv4 allowed, IPv6 link-local only.
    let report = ssh_status(v4_allow(), holding(pair(), &["192.0.2.1", "fe80::1"]));
    assert_eq!(report.ssh_access.state, "none", "{:?}", report.ssh_access);
    // Nothing but link-local addresses: open through one is open.
    let report = ssh_status(v4_allow(), holding(pair(), &["169.254.7.7", "fe80::1"]));
    assert_eq!(report.ssh_access.state, "none", "{:?}", report.ssh_access);
}
