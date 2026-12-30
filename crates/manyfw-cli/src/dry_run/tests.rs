use super::{AdmissionProbe, DryRunRefusal, dry_run_apply};
use crate::lockout::tests::{FakeSurroundings, connection};
use manyfw_core::backend::{
    AddressFamily, CapabilityState, Hook, HookObservation, ObservedFirewallRule, Ownership,
    PacketPath, PlanApplicability, Planner, PlannerInput, ResourceObservation,
};
use manyfw_core::docker::{self, DockerDiscoveryResult};
use manyfw_core::transaction::{
    ChangeArtifact, Result as TxResult, TransactionError, TransactionPlan,
};
use std::cell::RefCell;

const BOUND_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Records every probe call; `fail` makes that probe refuse.
pub(super) struct RecordingProbe {
    calls: RefCell<Vec<&'static str>>,
    fail: Option<&'static str>,
    docker: DockerDiscoveryResult,
    /// Live `inet manyfw` listing the restorable-table check reads.
    owned_table: Option<String>,
    /// The bound bundle an observed policy becomes.
    observed: Vec<u8>,
    /// The connection the dry run sees itself running over.
    surroundings: FakeSurroundings,
}

impl RecordingProbe {
    pub(super) fn new(docker: DockerDiscoveryResult) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail: None,
            docker,
            owned_table: None,
            observed: Vec::new(),
            surroundings: FakeSurroundings::default(),
        }
    }

    fn failing(mut self, probe: &'static str) -> Self {
        self.fail = Some(probe);
        self
    }

    fn step(&self, name: &'static str) -> TxResult<()> {
        self.calls.borrow_mut().push(name);
        if self.fail == Some(name) {
            return Err(TransactionError::Backend(format!(
                "injected {name} refusal"
            )));
        }
        Ok(())
    }

    pub(super) fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }
}

impl AdmissionProbe for RecordingProbe {
    fn surroundings(&self) -> &dyn crate::lockout::Surroundings {
        &self.surroundings
    }
    fn require_apply_ready(&self) -> TxResult<()> {
        self.step("require_apply_ready")
    }
    fn live_docker(&self) -> Result<DockerDiscoveryResult, String> {
        self.step("live_docker")
            .map_err(|error| error.to_string())?;
        Ok(self.docker.clone())
    }
    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>> {
        self.step("live_foreign_rules").map(|()| Vec::new())
    }
    fn transaction_fingerprint(&self) -> TxResult<String> {
        self.step("transaction_fingerprint")
            .map(|()| "fingerprint".into())
    }
    fn check_recovery_state(&self, ownership_domain: &str) -> TxResult<Vec<String>> {
        assert_eq!(ownership_domain, "nft:inet:input");
        self.step("check_recovery_state")
            .map(|()| vec!["recovery note".into()])
    }
    fn validate_plan(&self, _plan: &TransactionPlan) -> TxResult<()> {
        self.step("validate_plan")
    }
    fn check_owned_state_binding(&self, plan: &TransactionPlan) -> TxResult<()> {
        assert!(
            plan.preconditions
                .contains(&format!("manyfw-owned-state-v1:{BOUND_DIGEST}")),
            "the dry-run plan must carry the bundle's binding"
        );
        assert!(
            plan.preconditions.contains(&format!(
                "{}{}",
                crate::nft_apply::RECOVERY_SEMANTICS_PRECONDITION_PREFIX,
                crate::nft_apply::RECOVERY_SEMANTICS
            )),
            "Apply's plan must record the recovery semantics it is created under"
        );
        self.step("check_owned_state_binding")
    }
    fn check_restorable_owned_table(&self) -> TxResult<()> {
        self.step("check_restorable_owned_table")?;
        // The production probe runs the same shared check on the live table.
        crate::nft_apply::ensure_restorable_owned_table(self.owned_table.as_deref())
    }
    fn validate_live_forward_targets(&self, _plan: &TransactionPlan) -> TxResult<()> {
        self.step("validate_live_forward_targets")
    }
    fn change_artifact(&self, _plan: &TransactionPlan) -> TxResult<ChangeArtifact> {
        self.step("change_artifact").map(|()| ChangeArtifact {
            format: "nftables-json".into(),
            version: 1,
            document: "{\"nftables\":[]}".into(),
        })
    }
    fn check_change_artifact(&self, artifact: &ChangeArtifact) -> TxResult<()> {
        assert_eq!(artifact.format, "nftables-json");
        self.step("check_change_artifact")
    }
    fn observed_bundle(&self, _: &manyfw_core::NormalizedPolicy) -> Result<Vec<u8>, String> {
        self.step("observed_bundle")
            .map_err(|error| error.to_string())?;
        Ok(self.observed.clone())
    }
    fn live_resolvers(&self) -> manyfw_core::host::ResolverObservation {
        self.calls.borrow_mut().push("live_resolvers");
        // A local stub resolver, as on Ubuntu (systemd-resolved).
        manyfw_core::host::ResolverObservation::Nameservers(vec!["127.0.0.53".parse().unwrap()])
    }
}

pub(super) fn bind(input: &PlannerInput) -> Vec<u8> {
    let plan = Planner::plan(input);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "fixture plan must be applicable: {:?}",
        plan.unknowns
    );
    let bundle = serde_json::json!({"input": input, "plan": plan});
    let bound = crate::bind_bundle(
        &serde_json::to_vec(&bundle).unwrap(),
        BOUND_DIGEST.to_owned(),
    )
    .unwrap();
    serde_json::to_vec(&bound).unwrap()
}

/// INPUT-only planner input with an explicit Allow default and one LAN drop.
fn input_only() -> PlannerInput {
    let policy = manyfw_core::parse_and_normalize(
        r#"
version = 1
default_action = "allow"

[zones.lan]
interfaces = ["wan0"]
subnets = ["198.18.1.0/24"]

[[rules]]
id = "deny-lan-ssh"
source = "zone:lan"
destination = "host:self"
ports = [22]
protocol = "tcp"
action = "deny"
priority = 100
"#,
    )
    .unwrap()
    .policy;
    let mut input = PlannerInput {
        policy,
        observation: manyfw_core::fixtures::empty_snapshot(),
        backend: manyfw_core::backend::BackendCapabilityObservation {
            observation: manyfw_core::backend::BackendObservation {
                backend: manyfw_core::backend::BackendKind::Nftables,
                mode: manyfw_core::backend::BackendMode::NativeNftables,
                identity: "nft".into(),
                version: Some("1.1.3".into()),
                generation: 1,
                hooks: vec![HookObservation {
                    hook: Hook::Input,
                    priority: Some(0),
                    present: CapabilityState::Supported,
                }],
                resources: Vec::new(),
                rules: Vec::new(),
                ruleset: None,
                limitations: Vec::new(),
                owned_table: None,
                hooks_without_foreign_chains: Vec::new(),
            },
            capabilities: manyfw_core::fixtures::capabilities(CapabilityState::Supported),
            family_limitations: Default::default(),
            nft_runtime: Some(manyfw_core::fixtures::healthy_nft_runtime()),
        },
    };
    input.backend.observation.resources = [
        ("manyfw-input-v4", AddressFamily::Ipv4),
        ("manyfw-input-v6", AddressFamily::Ipv6),
    ]
    .into_iter()
    .map(|(name, family)| ResourceObservation {
        name: name.into(),
        ownership: Ownership::Manyfw,
        path: PacketPath::Input,
        family,
        hook: Some(Hook::Input),
    })
    .collect();
    input
}

/// Adds a published Docker destination so the plan has a FORWARD drop.
fn with_forward_drop(mut input: PlannerInput) -> PlannerInput {
    input.policy.rules[0].destination = manyfw_core::Selector::Docker("web".into());
    input.policy.rules[0].ports = manyfw_core::PortScope::Any;
    let mut observed = input.observation.docker();
    observed.firewall_mode = docker::DockerFirewallMode::NativeNftables;
    observed.containers.push(docker::ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(docker::LogicalIdentity {
            value: "docker:web".into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: docker::ContainerInstance {
            id: "web-container".into(),
            replica_key: "web".into(),
        },
        lifecycle: docker::LifecycleState::Running,
        operational_status: docker::OperationalStatus::Running,
        network_mode: docker::NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: vec![docker::ObservedPublishedEndpoint {
            instance_id: "web-container".into(),
            host: docker::HostBinding {
                address: Some("192.0.2.20".parse().unwrap()),
                port: 18080,
            },
            container_port: 8080,
            container_addresses: vec![docker::ContainerAddress {
                network: "bridge".into(),
                address: "172.18.0.20".parse().unwrap(),
                provenance: docker::FieldProvenance::DockerInspection,
            }],
            protocol: docker::TransportProtocol::Tcp,
            family: docker::IpFamily::Ipv4,
            network_mode: docker::NetworkMode::Bridge,
            mechanism: docker::PublicationMechanism::Nat,
            provenance: docker::FieldProvenance::PortBinding,
        }],
    });
    input.observation =
        manyfw_core::snapshot::ObservationSnapshot::compose(observed, input.observation.host());
    input.backend.observation.hooks.extend([
        HookObservation {
            hook: Hook::Forward,
            priority: Some(0),
            present: CapabilityState::Supported,
        },
        HookObservation {
            hook: Hook::Prerouting,
            priority: Some(-100),
            present: CapabilityState::Supported,
        },
    ]);
    input
        .backend
        .observation
        .resources
        .push(ResourceObservation {
            name: "manyfw-forward-v4".into(),
            ownership: Ownership::Manyfw,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        });
    input
}

const INPUT_ONLY_CALLS: [&str; 9] = [
    "require_apply_ready",
    "live_foreign_rules",
    "transaction_fingerprint",
    "check_recovery_state",
    "validate_plan",
    "check_owned_state_binding",
    "check_restorable_owned_table",
    "change_artifact",
    "check_change_artifact",
];

pub(super) const FORWARD_CALLS: [&str; 11] = [
    "require_apply_ready",
    "live_docker",
    "live_foreign_rules",
    "transaction_fingerprint",
    "check_recovery_state",
    "validate_plan",
    "check_owned_state_binding",
    "check_restorable_owned_table",
    "validate_live_forward_targets",
    "change_artifact",
    "check_change_artifact",
];

pub(super) fn refusal(result: Result<super::DryRunReport, DryRunRefusal>) -> DryRunRefusal {
    result.expect_err("dry run must refuse")
}

#[test]
fn successful_dry_run_reports_would_apply_after_every_read_only_check() {
    let bundle = bind(&input_only());
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    assert_eq!(probe.calls(), INPUT_ONLY_CALLS);
    assert_eq!(report.warnings, ["recovery note"]);
    let checks = report
        .checks
        .iter()
        .map(|check| (check.name, check.status))
        .collect::<Vec<_>>();
    assert_eq!(
        checks,
        [
            ("experimental_opt_in", "passed"),
            ("apply_environment", "passed"),
            ("bundle_readable", "passed"),
            ("bundle_current", "passed"),
            ("forward_docker_revalidation", "not_applicable"),
            ("ruleset_fingerprint", "passed"),
            ("transaction_plan", "passed"),
            ("management_path", "passed"),
            ("recovery_state", "passed"),
            ("plan_admission", "passed"),
            ("owned_state_binding", "passed"),
            ("restorable_owned_table", "passed"),
            ("forward_targets", "not_applicable"),
            ("change_artifact", "passed"),
            ("nft_check", "passed"),
        ]
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "would_apply");
    assert!(json["checks"].is_array() && json["warnings"].is_array());
}

#[test]
fn forward_dry_run_revalidates_docker_and_targets() {
    let input = with_forward_drop(input_only());
    let bundle = bind(&input);
    let probe = RecordingProbe::new(input.observation.docker());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(probe.calls(), FORWARD_CALLS);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("manyfw forward-check"))
    );

    let mut changed = input.observation.docker();
    changed.containers[0].observed_endpoints[0].container_addresses[0].address =
        "172.18.0.21".parse().unwrap();
    let probe = RecordingProbe::new(changed);
    let error = refusal(dry_run_apply(&probe, true, 60, || Ok(bundle.clone())));
    assert_eq!(error.check, "forward_docker_revalidation");
    assert!(error.reason.contains("changed since planning"), "{error}");
    assert_eq!(probe.calls(), ["require_apply_ready", "live_docker"]);
}

#[test]
fn each_probe_refusal_propagates_and_stops_later_checks() {
    let cases = [
        (input_only(), INPUT_ONLY_CALLS.as_slice()),
        (with_forward_drop(input_only()), FORWARD_CALLS.as_slice()),
    ];
    for (mut input, calls) in cases {
        // A plan that observed the host's foreign rules (an empty, fully
        // observed ruleset), so Apply compares them with the live ones.
        input.backend.observation.ruleset = Some(manyfw_core::backend::ForeignRuleset {
            statements_observed: true,
            ..Default::default()
        });
        let bundle = bind(&input);
        for (index, failing) in calls.iter().enumerate() {
            let probe = RecordingProbe::new(input.observation.docker()).failing(failing);
            let result = dry_run_apply(&probe, true, 60, || Ok(bundle.clone()));
            if *failing == "live_foreign_rules" {
                // Foreign drift is advisory, exactly as in Apply.
                let report = result.unwrap();
                assert!(
                    report
                        .warnings
                        .iter()
                        .any(|warning| warning.contains("could not compare foreign"))
                );
                continue;
            }
            let error = refusal(result);
            assert!(error.reason.contains(failing), "{failing}: {error}");
            assert_eq!(probe.calls(), calls[..=index], "{failing}");
        }
    }
}

#[test]
fn opt_in_and_bundle_refusals_happen_before_live_reads() {
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let error = refusal(dry_run_apply(&probe, false, 60, || {
        panic!("bundle must not be read before opt-in")
    }));
    assert_eq!(error.check, "experimental_opt_in");
    assert!(error.reason.contains("--experimental"));
    for timeout in [0, 301] {
        let error = refusal(dry_run_apply(&probe, true, timeout, || {
            panic!("bundle must not be read with an invalid timeout")
        }));
        assert!(error.reason.contains("--timeout"));
    }
    assert!(probe.calls().is_empty());

    let missing = refusal(dry_run_apply(&probe, true, 60, || {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }));
    assert_eq!(missing.check, "bundle_readable");

    let input = input_only();
    let unbound =
        serde_json::to_vec(&serde_json::json!({"input": input, "plan": Planner::plan(&input)}))
            .unwrap();
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let error = refusal(dry_run_apply(&probe, true, 60, || Ok(unbound.clone())));
    assert_eq!(error.check, "bundle_current");
    assert!(error.reason.contains("lacks an owned-state binding"));

    let mut stale: serde_json::Value = serde_json::from_slice(&bind(&input)).unwrap();
    stale["plan"]["preconditions"]["input_fingerprint"] = serde_json::json!("stale");
    let error = refusal(dry_run_apply(&probe, true, 60, || {
        Ok(serde_json::to_vec(&stale).unwrap())
    }));
    assert_eq!(error.check, "bundle_current");
    assert!(error.reason.contains("stale"));
    assert_eq!(
        probe.calls(),
        ["require_apply_ready", "require_apply_ready"]
    );
}

#[test]
fn dry_run_refuses_an_owned_table_apply_could_not_checkpoint() {
    // A marked table that passes the live ownership check but not the
    // restore grammar (here, a rule digest that is not one): Apply refuses
    // to replace it at checkpoint, so the dry run must not say would_apply.
    let bundle = bind(&input_only());
    let mut probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    probe.owned_table =
        Some(include_str!("../nft_apply/fixtures/unrestorable-owned-table.json").to_owned());
    let error = refusal(dry_run_apply(&probe, true, 60, || Ok(bundle.clone())));
    assert_eq!(error.check, "restorable_owned_table");
    assert!(error.reason.contains("rollback could restore"), "{error}");
    assert_eq!(probe.calls(), INPUT_ONLY_CALLS[..7]);
}

#[test]
fn forward_bundles_must_record_the_reviewed_forward_semantics() {
    let input = with_forward_drop(input_only());
    let mut bound: serde_json::Value = serde_json::from_slice(&bind(&input)).unwrap();
    assert_eq!(
        bound["owned_state_binding"]["forward_match"],
        serde_json::json!("publication-v1")
    );
    let probe = RecordingProbe::new(input.observation.docker());
    dry_run_apply(&probe, true, 60, || Ok(serde_json::to_vec(&bound).unwrap())).unwrap();

    // A FORWARD bundle bound by an older build, when drops matched container
    // addresses, or under semantics this build does not know: re-plan.
    for forward_match in [None, Some("container-targets-v0")] {
        let binding = bound["owned_state_binding"].as_object_mut().unwrap();
        match forward_match {
            None => binding.remove("forward_match"),
            Some(value) => binding.insert("forward_match".into(), serde_json::json!(value)),
        };
        let probe = RecordingProbe::new(input.observation.docker());
        let error = refusal(dry_run_apply(&probe, true, 60, || {
            Ok(serde_json::to_vec(&bound).unwrap())
        }));
        assert_eq!(error.check, "bundle_current");
        assert!(error.reason.contains("re-plan, bind"), "{error}");
        assert_eq!(probe.calls(), ["require_apply_ready"]);
    }

    // INPUT-only bundles carry no FORWARD semantics and stay valid.
    let input_bound: serde_json::Value = serde_json::from_slice(&bind(&input_only())).unwrap();
    assert!(
        input_bound["owned_state_binding"]
            .get("forward_match")
            .is_none()
    );
}

/// Source guard: the dry-run path and its production probe must not reach
/// any mutation entry point. The shared validators they call are the
/// pre-mutation checks Apply already runs.
#[test]
fn dry_run_sources_reference_no_mutation_entry_points() {
    let sources = [
        ("dry_run.rs", include_str!("../dry_run.rs")),
        (
            "nft_apply/admission.rs",
            include_str!("../nft_apply/admission.rs"),
        ),
    ];
    let forbidden = [
        "run_nft_json",
        "prepare_recovery_storage",
        "TransactionRunner",
        "FileStore",
        "arm_recovery",
        "write_atomic",
        "write_worker_file",
        "create_dir",
        "set_permissions",
        "fs::write",
        "remove_file",
        "rename(",
        ".save(",
        ".apply(",
        ".apply_record(",
        ".rollback(",
        ".checkpoint(",
        ".start(",
        "write(true)",
        "OsTokenSource",
    ];
    for (name, source) in sources {
        for token in forbidden {
            assert!(!source.contains(token), "{name} references {token}");
        }
    }
}

/// A schema v2 planner input: a deny default (FORWARD default with the
/// container-bridge exemption), an INPUT allow, and a routed FORWARD allow,
/// with Docker's networks observed.
pub(crate) fn schema_v2_input() -> PlannerInput {
    let mut input = input_only();
    input.policy = manyfw_core::parse_and_normalize(
        r#"
version = 2
default_action = "deny"

[zones.lan]
interfaces = ["wan0"]
subnets = ["198.18.1.0/24"]

[zones.dmz]
subnets = ["203.0.113.0/24"]

[[rules]]
id = "lan-ssh"
source = "zone:lan"
destination = "host:self"
ports = [22]
protocol = "tcp"
action = "allow"
priority = 100

[[rules]]
id = "lan-to-dmz-web"
source = "zone:lan"
destination = "zone:dmz"
ports = [443]
protocol = "tcp"
action = "allow"
priority = 200
"#,
    )
    .unwrap()
    .policy;
    let mut observed = input.observation.docker();
    observed.networks = Some(docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![docker::NetworkObservation {
            id: None,
            name: "bridge".into(),
            driver: "bridge".into(),
            bridge: docker::NetworkBridge::Interface("docker0".into()),
            subnets: vec!["172.17.0.0/16".parse().unwrap()],
            gateways: vec!["172.17.0.1".parse().unwrap()],
        }],
    });
    // docker0 is a bridge link holding its network's gateway.
    let mut host = input.observation.host();
    host.interfaces
        .records
        .push(manyfw_core::host::NetworkInterface {
            master: None,
            index: 3,
            name: "docker0".into(),
            administrative_state: manyfw_core::host::InterfaceState::Up,
            operational_state: manyfw_core::host::InterfaceState::Up,
            kind: Some("bridge".into()),
        });
    host.addresses
        .records
        .push(manyfw_core::host::InterfaceAddress {
            interface_index: Some(3),
            interface_name: Some("docker0".into()),
            address: "172.17.0.1".parse().unwrap(),
            prefix_length: Some(16),
            scope: manyfw_core::host::AddressScope::Global,
        });
    input.observation = manyfw_core::snapshot::ObservationSnapshot::compose(observed, host);
    input.backend.observation.hooks.push(HookObservation {
        hook: Hook::Forward,
        priority: Some(0),
        present: CapabilityState::Supported,
    });
    input
}

#[test]
fn schema_v2_dry_run_runs_the_forward_checks_and_names_the_forward_default() {
    let input = schema_v2_input();
    let bundle = bind(&input);
    let probe = RecordingProbe::new(input.observation.docker());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    // The forward chain is written: Docker and the exemption are revalidated.
    assert_eq!(probe.calls(), FORWARD_CALLS);
    let status = |name: &str| {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .map(|check| check.status)
    };
    assert_eq!(status("forward_docker_revalidation"), Some("passed"));
    assert_eq!(status("forward_targets"), Some("passed"));
    assert!(
        report.warnings.iter().any(|warning| warning
            .contains("schema v2 deny default also drops inbound forwarded traffic")),
        "{:?}",
        report.warnings
    );
    // No FORWARD drop: the drop-matching warning is not printed.
    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.contains("FORWARD drops match"))
    );
}

/// Docker's DNAT excludes the target network's own bridge as ingress unless
/// `userland-proxy` is off, so a hairpin connection to a published port
/// reaches this host's INPUT chain, not FORWARD: the FORWARD default's
/// warning must not promise that it stays reachable.
#[test]
fn the_forward_default_warning_does_not_promise_untranslated_hairpin() {
    let input = schema_v2_input();
    let bundle = crate::ApplyBundle {
        plan: Planner::plan(&input),
        input,
        owned_state_binding: None,
    };
    let warning = crate::apply_warnings(&bundle, Ok(Vec::new()), true)
        .into_iter()
        .find(|warning| warning.contains("schema v2 deny default also drops"))
        .unwrap();
    assert!(
        warning.contains(
            "hairpin connections from a target's own network only when Docker translates them"
        ) && warning.contains("otherwise they arrive at INPUT"),
        "{warning}"
    );
}

/// #65 stage-2 re-audit: a default-only plan (a v2 deny default with no
/// Docker FORWARD rule) revalidates the publications its default closes. A
/// publication added after planning on an unchanged bridge is refused as a
/// stale plan, by Apply and `apply --dry-run` alike.
#[test]
fn a_publication_added_after_planning_refuses_a_default_only_plan() {
    let input = schema_v2_input();
    let plan = Planner::plan(&input);
    assert_eq!(plan.applicability, PlanApplicability::Applicable);
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    assert!(!crate::bundle_has_docker_forward_rules(&bundle, None));
    let planned = input.observation.docker();
    crate::revalidate_forward_docker(&bundle, &planned).unwrap();
    // The same bridge, a new publication.
    let mut live = planned.clone();
    add_late_publication(&mut live);
    let error = crate::revalidate_forward_docker(&bundle, &live).unwrap_err();
    assert!(
        error.contains("publications the FORWARD default closes changed")
            && error.contains("docker:late"),
        "{error}"
    );
    // Live Docker not completely observed: cannot revalidate.
    let mut partial = planned.clone();
    partial.outcome = docker::CollectionOutcome::Partial;
    assert!(crate::revalidate_forward_docker(&bundle, &partial).is_err());
}

/// KVM run 47407740598: Apply warned "foreign firewall rules changed since
/// planning" on an unchanged guest. The plan (a synthetic bundle) had never
/// observed the guest's foreign rules; only a plan that did compares them.
#[test]
fn foreign_drift_is_reported_only_for_plans_that_observed_foreign_rules() {
    let live = vec![ObservedFirewallRule {
        family: AddressFamily::Ipv4,
        table: "filter".into(),
        chain: "FORWARD".into(),
        hook: Hook::Forward,
        priority: Some(0),
        handle: Some(4),
        owner: Ownership::Unknown,
        verdict: manyfw_core::backend::ObservedRuleVerdict::PolicyDrop,
        source_subnets: Vec::new(),
        destination_subnets: Vec::new(),
        protocol: None,
        destination_ports: Vec::new(),
        input_interfaces: Vec::new(),
        address_family: None,
        analyzable: true,
    }];
    let drift = |input: &PlannerInput| {
        let bundle = crate::ApplyBundle {
            input: input.clone(),
            plan: Planner::plan(input),
            owned_state_binding: None,
        };
        crate::apply_warnings(&bundle, Ok(live.clone()), false)
            .iter()
            .any(|warning| warning.contains("changed since planning"))
    };
    let mut unobserved = input_only();
    unobserved.backend.observation.ruleset = None;
    unobserved.backend.observation.rules.clear();
    assert!(
        !drift(&unobserved),
        "a synthetic bundle never saw these rules"
    );
    let mut observed = unobserved.clone();
    observed.backend.observation.ruleset = Some(manyfw_core::backend::ForeignRuleset {
        statements_observed: true,
        ..Default::default()
    });
    assert!(drift(&observed), "an observed plan that saw none of them");
    let mut same = observed.clone();
    same.backend.observation.rules = live.clone();
    assert!(!drift(&same), "the same rules as planned");
}

/// A publication added after planning: `docker:late`, host port 9090, on
/// the planned `bridge` network.
pub(super) fn add_late_publication(docker: &mut manyfw_core::docker::DockerDiscoveryResult) {
    use manyfw_core::docker::{
        ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
        IpFamily, LifecycleState, LogicalIdentity, NetworkMode, ObservedPublishedEndpoint,
        OperationalStatus, PublicationMechanism, TransportProtocol,
    };
    docker.containers.push(ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: "docker:late".into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: ContainerInstance {
            id: "late-1".into(),
            replica_key: "late".into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: vec![ObservedPublishedEndpoint {
            instance_id: "late-1".into(),
            host: HostBinding {
                address: None,
                port: 9090,
            },
            container_port: 80,
            container_addresses: vec![ContainerAddress {
                network: "bridge".into(),
                address: "172.17.0.9".parse().unwrap(),
                provenance: FieldProvenance::DockerInspection,
            }],
            protocol: TransportProtocol::Tcp,
            family: IpFamily::Ipv4,
            network_mode: NetworkMode::Bridge,
            mechanism: PublicationMechanism::Nat,
            provenance: FieldProvenance::PortBinding,
        }],
    });
}

/// #65 stage-2 third audit: the reviewed closure list is bound into the
/// transaction and compared with the backend's own final Docker
/// observation. A publication added between Apply's outer check and the
/// backend's admission passes the first and is refused by the second.
#[test]
fn the_closure_inventory_is_revalidated_inside_backend_admission() {
    let input = schema_v2_input();
    let plan = Planner::plan(&input);
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    let transaction = crate::bound_transaction_plan(
        &bundle,
        "owned-state",
        "mfw-closures".into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    let bindings = transaction
        .preconditions
        .iter()
        .filter(|entry| entry.starts_with(crate::nft_apply::FORWARD_CLOSURES_PRECONDITION_PREFIX))
        .count();
    assert_eq!(bindings, 1);
    // The outer observation (Apply, before the transaction) is unchanged.
    let planned = input.observation.docker();
    crate::revalidate_forward_docker(&bundle, &planned).unwrap();
    crate::nft_apply::validate_closure_inventory(&transaction, &planned).unwrap();
    // The inner observation (backend admission) sees a new publication.
    let mut inner = planned.clone();
    add_late_publication(&mut inner);
    let error = crate::nft_apply::validate_closure_inventory(&transaction, &inner).unwrap_err();
    assert!(
        format!("{error:?}").contains("changed since review")
            && format!("{error:?}").contains("docker:late"),
        "{error:?}"
    );
    // Without its binding, or with a binding and no FORWARD default, the
    // transaction is refused.
    let mut unbound = transaction.clone();
    unbound
        .preconditions
        .retain(|entry| !entry.starts_with(crate::nft_apply::FORWARD_CLOSURES_PRECONDITION_PREFIX));
    assert!(crate::nft_apply::validate_closure_inventory(&unbound, &planned).is_err());
    let mut doubled = transaction.clone();
    doubled.preconditions.push(format!(
        "{}[]",
        crate::nft_apply::FORWARD_CLOSURES_PRECONDITION_PREFIX
    ));
    assert!(crate::nft_apply::validate_closure_inventory(&doubled, &planned).is_err());
    let v1 = input_only();
    let v1_bundle = crate::ApplyBundle {
        plan: Planner::plan(&v1),
        input: v1,
        owned_state_binding: None,
    };
    let v1_transaction = crate::bound_transaction_plan(
        &v1_bundle,
        "owned-state",
        "mfw-v1".into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    crate::nft_apply::validate_closure_inventory(&v1_transaction, &planned).unwrap();
    let mut stray = v1_transaction;
    stray.preconditions.push(format!(
        "{}[]",
        crate::nft_apply::FORWARD_CLOSURES_PRECONDITION_PREFIX
    ));
    assert!(crate::nft_apply::validate_closure_inventory(&stray, &planned).is_err());
}

/// #65 stage 3: a schema v2 plan with an OUTPUT deny of DNS; the host's
/// own SSH stays denied on INPUT as in `input_only`.
fn output_deny_input() -> PlannerInput {
    let mut input = input_only();
    input.policy = manyfw_core::parse_and_normalize(
        r#"
version = 2
default_action = "allow"

[zones.lan]
interfaces = ["wan0"]
subnets = ["198.18.1.0/24"]

[[rules]]
id = "deny-lan-ssh"
source = "zone:lan"
destination = "host:self"
ports = [22]
protocol = "tcp"
action = "deny"
priority = 100

[[rules]]
id = "no-outbound-dns"
source = "host:self"
destination = "cidr:198.51.100.0/24"
ports = [53]
protocol = "udp"
action = "deny"
priority = 110
"#,
    )
    .unwrap()
    .policy;
    input.backend.observation.hooks.push(HookObservation {
        hook: Hook::Output,
        priority: Some(-100),
        present: CapabilityState::Supported,
    });
    // The foreign rules with their statements observed (none rewrites): an
    // OUTPUT deny needs that evidence (#65 stage-3 re-audit, item 5).
    input.backend.observation.ruleset = Some(manyfw_core::backend::ForeignRuleset {
        statements_observed: true,
        ..manyfw_core::backend::ForeignRuleset::from_flat(&input.backend.observation.rules)
    });
    input
}

#[test]
fn output_dry_run_reports_the_cuts_judged_against_the_live_resolv_conf() {
    let bundle = bind(&output_deny_input());
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    // The live resolv.conf is read once, after the foreign-rule warnings;
    // nothing else changes, and no Docker or link state is consulted.
    let mut expected = INPUT_ONLY_CALLS.to_vec();
    expected.insert(2, "live_resolvers");
    assert_eq!(probe.calls(), expected);
    // The probe's local stub (127.0.0.53): its upstream servers may be any
    // address, so the deny of 198.51.100.0/24 udp/53 may cut DNS.
    assert_eq!(
        report.output_warnings.len(),
        1,
        "{:?}",
        report.output_warnings
    );
    let warning = &report.output_warnings[0];
    assert_eq!(warning.rule_id, "no-outbound-dns");
    assert_eq!(warning.service, manyfw_core::backend::OutputService::Dns);
    assert!(warning.detail.contains("127.0.0.53"), "{}", warning.detail);
    assert!(report.warnings.contains(&warning.rendered()));
    assert!(
        report
            .warnings
            .iter()
            .any(|line| line.contains("The recovery path needs no network")),
        "{:?}",
        report.warnings
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["output_warnings"][0]["service"], "dns");
    // A plan without OUTPUT rules neither reads resolv.conf nor reports the
    // field.
    let bundle = bind(&input_only());
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert!(!probe.calls().contains(&"live_resolvers"));
    assert!(
        serde_json::to_value(&report)
            .unwrap()
            .get("output_warnings")
            .is_none()
    );
}

/// #65 stage-3 audit, item 5 (owner decision): an OUTPUT rule to a
/// `docker:` destination is refused in stage 3, even with its container's
/// address and bridge observed and correlated: the plan is blocked (so
/// there is nothing to bind, dry-run, or Apply) and the refusal suggests a
/// `cidr:` destination naming the network's subnet.
#[test]
fn an_output_rule_to_docker_is_refused_with_its_container_observed() {
    let mut input = with_forward_drop(input_only());
    input.policy = manyfw_core::parse_and_normalize(
        r#"
version = 2
default_action = "allow"

[[rules]]
id = "to-web"
source = "host:self"
destination = "docker:web"
ports = [8080]
protocol = "tcp"
action = "allow"
priority = 10
"#,
    )
    .unwrap()
    .policy;
    input.backend.observation.hooks.push(HookObservation {
        hook: Hook::Output,
        priority: Some(-100),
        present: CapabilityState::Supported,
    });
    // Docker's `bridge` network on docker0, correlated with its link.
    let mut observed = input.observation.docker();
    observed.networks = Some(docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![docker::NetworkObservation {
            id: None,
            name: "bridge".into(),
            driver: "bridge".into(),
            bridge: docker::NetworkBridge::Interface("docker0".into()),
            subnets: vec!["172.18.0.0/16".parse().unwrap()],
            gateways: vec!["172.18.0.1".parse().unwrap()],
        }],
    });
    let mut host = input.observation.host();
    host.interfaces
        .records
        .push(manyfw_core::host::NetworkInterface {
            master: None,
            index: 100,
            name: "docker0".into(),
            administrative_state: manyfw_core::host::InterfaceState::Up,
            operational_state: manyfw_core::host::InterfaceState::Up,
            kind: Some("bridge".into()),
        });
    host.addresses
        .records
        .push(manyfw_core::host::InterfaceAddress {
            interface_index: Some(100),
            interface_name: Some("docker0".into()),
            address: "172.18.0.1".parse().unwrap(),
            prefix_length: Some(16),
            scope: manyfw_core::host::AddressScope::Global,
        });
    input.observation = manyfw_core::snapshot::ObservationSnapshot::compose(observed, host);
    for action in ["allow", "deny"] {
        let mut refused = input.clone();
        refused.policy.rules[0].action = if action == "allow" {
            manyfw_core::Action::Allow
        } else {
            manyfw_core::Action::Deny
        };
        let plan = Planner::plan(&refused);
        assert!(
            !plan.operations.iter().any(|operation| matches!(
                operation,
                manyfw_core::backend::PlanOperation::EnsureRule {
                    path: PacketPath::Output,
                    ..
                }
            )),
            "{action}: {:?}",
            plan.operations
        );
        let manyfw_core::backend::PlanApplicability::Blocked { reasons } = &plan.applicability
        else {
            panic!("{action}: {:?}", plan.applicability);
        };
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                manyfw_core::backend::BlockReason::Unknown { detail }
                    if detail.contains("to docker:web is refused")
                        && detail.contains("cidr: destination naming the Docker network's subnet")
            )),
            "{action}: {reasons:?}"
        );
    }
}

/// #65 stage 4 (ADR-0007 4.7): Apply and `apply --dry-run` list a plan's
/// translations and the accepts they derive, in plan order; a plan without
/// a `[[nat]]` entry lists none, so its output is unchanged.
#[test]
fn apply_output_lists_translations_and_their_derived_accepts() {
    let plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(include_str!(
        "../../../manyfw-core/tests/golden/planner/v2-nat-dnat-deny-default.json"
    ))
    .unwrap();
    let bundle = crate::ApplyBundle {
        input: schema_v2_input(),
        plan,
        owned_state_binding: None,
    };
    assert_eq!(
        crate::bundle_translations(&bundle),
        vec![
            "NAT entry game derives a Forward accept: connections it translated (ct status dnat, original udp port 27015) from any source to 10.8.0.2 port 27015, after the Forward rules and before the default".to_owned(),
            "NAT entry game (priority 10) in ManyFW's dstnat (prerouting, priority -110): udp port 27015 from any to host:local-address:203.0.113.10: dnat to 10.8.0.2".to_owned(),
        ]
    );
    let input = schema_v2_input();
    let without = crate::ApplyBundle {
        plan: Planner::plan(&input),
        input,
        owned_state_binding: None,
    };
    assert!(crate::bundle_translations(&without).is_empty());
    let report = crate::dry_run::DryRunReport {
        docker_source_sets: Vec::new(),
        status: "would_apply",
        warnings: Vec::new(),
        checks: Vec::new(),
        plan_source: "bundle",
        operations_by_chain: Default::default(),
        output_warnings: Vec::new(),
        translations: Vec::new(),
        management: crate::lockout::ManagementReport {
            connections: Vec::new(),
            check: "not_detected",
        },
    };
    assert!(
        serde_json::to_value(&report)
            .unwrap()
            .get("translations")
            .is_none()
    );
}

/// #65 stage-4 audit, L4: Apply's and the dry run's warnings repeat the
/// plan's srcnat warnings and say what a rollback leaves of NAT (existing
/// translated connections keep their conntrack mapping); a plan without NAT
/// gets neither.
#[test]
fn apply_warns_about_srcnat_of_host_traffic_and_live_nat_mappings() {
    let mut plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(include_str!(
        "../../../manyfw-core/tests/golden/planner/v2-nat-srcnat.json"
    ))
    .unwrap();
    plan.nat_warnings = vec![
        "NAT entry vpn-egress (masquerade) also matches connections this host originates".into(),
    ];
    let bundle = crate::ApplyBundle {
        input: schema_v2_input(),
        plan,
        owned_state_binding: None,
    };
    let warnings = crate::apply_warnings(&bundle, Ok(Vec::new()), false);
    assert!(
        warnings
            .iter()
            .any(|line| line.starts_with("NAT entry vpn-egress (masquerade)"))
    );
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("keep their conntrack mapping until they end"))
    );
    let input = schema_v2_input();
    let without = crate::ApplyBundle {
        plan: Planner::plan(&input),
        input,
        owned_state_binding: None,
    };
    assert!(
        !crate::apply_warnings(&without, Ok(Vec::new()), false)
            .iter()
            .any(|line| line.contains("conntrack mapping"))
    );
}

/// Owner decision, 2026-12-09: Apply's and the dry run's warnings repeat the
/// plan's warning that a deny default closes IPv6 INPUT, verbatim.
#[test]
fn apply_repeats_the_plans_ipv6_input_closed_warning() {
    let input = schema_v2_input();
    let mut plan = Planner::plan(&input);
    plan.input_warnings = vec![manyfw_core::backend::INPUT_IPV6_CLOSED_WARNING.to_owned()];
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    let warning = "IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH if you reach this host over IPv6";
    assert!(
        crate::apply_warnings(&bundle, Ok(Vec::new()), false)
            .iter()
            .any(|line| line == warning)
    );
    let without = crate::ApplyBundle {
        plan: Planner::plan(&input),
        input,
        owned_state_binding: None,
    };
    assert!(
        !crate::apply_warnings(&without, Ok(Vec::new()), false)
            .iter()
            .any(|line| line.contains("IPv6 INPUT is closed"))
    );
}

const POLICY_FILE: &str = "# an INPUT-only policy\nversion = 1\ndefault_action = \"allow\"\n";

/// A policy file is observed and planned first (read-only), then every
/// check runs on the bound bundle it becomes, exactly as for a bundle file;
/// the report says where the plan came from.
#[test]
fn a_dry_run_of_a_policy_observes_it_first_and_then_runs_every_check() {
    let probe = {
        let mut probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
        probe.observed = bind(&input_only());
        probe
    };
    let report = dry_run_apply(&probe, true, 60, || Ok(POLICY_FILE.as_bytes().to_vec())).unwrap();
    assert_eq!(report.status, "would_apply");
    assert_eq!(report.plan_source, "policy");
    let calls = probe.calls();
    assert_eq!(&calls[..2], ["require_apply_ready", "observed_bundle"]);
    assert!(calls.contains(&"check_change_artifact"));
    let names = report
        .checks
        .iter()
        .map(|check| check.name)
        .collect::<Vec<_>>();
    assert_eq!(
        &names[..4],
        [
            "experimental_opt_in",
            "apply_environment",
            "bundle_readable",
            "policy_observation"
        ]
    );
    assert!(names.contains(&"bundle_current") && names.contains(&"nft_check"));
    // Every operation, by owned chain.
    assert!(
        report.operations_by_chain["input"]
            .iter()
            .any(|line| line.starts_with("rule deny-lan-ssh"))
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["plan_source"], "policy");
    assert!(json["operations_by_chain"]["input"].is_array());
    // A bundle file is never observed.
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let report = dry_run_apply(&probe, true, 60, || Ok(bind(&input_only()))).unwrap();
    assert_eq!(report.plan_source, "bundle");
    assert!(!probe.calls().contains(&"observed_bundle"));
    assert!(
        !report
            .checks
            .iter()
            .any(|check| check.name == "policy_observation")
    );
}

#[test]
fn a_policy_dry_run_stops_where_the_observation_or_the_file_fails() {
    // The observation refuses: the policy check names it, and nothing after
    // it runs.
    let mut probe =
        RecordingProbe::new(manyfw_core::fixtures::docker_result()).failing("observed_bundle");
    probe.observed = bind(&input_only());
    let error = refusal(dry_run_apply(&probe, true, 60, || {
        Ok(POLICY_FILE.as_bytes().to_vec())
    }));
    assert_eq!(error.check, "policy_observation");
    assert!(error.reason.contains("injected observed_bundle refusal"));
    assert_eq!(probe.calls(), ["require_apply_ready", "observed_bundle"]);
    // The opt-in and the guest are still checked before anything is observed.
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let error = refusal(dry_run_apply(&probe, false, 60, || {
        Ok(POLICY_FILE.as_bytes().to_vec())
    }));
    assert_eq!(error.check, "experimental_opt_in");
    assert!(probe.calls().is_empty());
    // A bundle that is no bundle (and no policy) is refused as before, with both errors.
    let probe = RecordingProbe::new(manyfw_core::fixtures::docker_result());
    let error = refusal(dry_run_apply(&probe, true, 60, || Ok(b"[]".to_vec())));
    assert_eq!(error.check, "bundle_current");
    assert!(error.reason.contains("as a bundle: ") && error.reason.contains("as a policy: "));
    assert_eq!(probe.calls(), ["require_apply_ready"]);
}

/// ADR-0007 2.3, against a planned schema v2 policy that allows SSH from
/// `zone:lan` only.
#[test]
fn a_plan_that_would_cut_the_management_connection_is_refused_before_the_change_artifact() {
    let input = schema_v2_input();
    let bundle = bind(&input);
    let from = |client: &str| {
        let mut probe = RecordingProbe::new(input.observation.docker());
        probe.surroundings.management = Ok(vec![connection(client, "192.0.2.10:22")]);
        probe
    };
    let outside = from("203.0.113.5:50000");
    let refused = refusal(dry_run_apply(&outside, true, 60, || Ok(bundle.clone())));
    assert_eq!(refused.check, "management_path");
    assert!(refused.reason.contains("203.0.113.5"), "{}", refused.reason);
    assert!(!outside.calls().contains(&"change_artifact"));

    let overridden = super::dry_run(&from("203.0.113.5:50000"), true, 60, true, || {
        Ok(bundle.clone())
    })
    .unwrap();
    assert_eq!(overridden.status, "would_apply");
    assert_eq!(overridden.management.check, "overridden");
    assert!(
        overridden
            .warnings
            .iter()
            .any(|warning| warning.contains("would cut a new connection from 203.0.113.5"))
    );

    let inside = from("198.18.1.5:50000");
    let report = dry_run_apply(&inside, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.management.check, "new_connection_accepted");
}

#[test]
fn without_a_management_connection_closed_ssh_listeners_are_a_dry_run_warning() {
    let mut input = schema_v2_input();
    input.policy.rules.retain(|rule| rule.id != "lan-ssh");
    let bundle = bind(&input);
    let mut probe = RecordingProbe::new(input.observation.docker());
    probe.surroundings.listeners = Ok(vec!["0.0.0.0:22".parse().unwrap()]);
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("SSH listener on 0.0.0.0:22")),
        "{:?}",
        report.warnings
    );
}
