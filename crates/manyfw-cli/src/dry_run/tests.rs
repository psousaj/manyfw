use super::{AdmissionProbe, DryRunRefusal, dry_run_apply};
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
struct RecordingProbe {
    calls: RefCell<Vec<&'static str>>,
    fail: Option<&'static str>,
    docker: DockerDiscoveryResult,
}

impl RecordingProbe {
    fn new(docker: DockerDiscoveryResult) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail: None,
            docker,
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

    fn calls(&self) -> Vec<&'static str> {
        self.calls.borrow().clone()
    }
}

impl AdmissionProbe for RecordingProbe {
    fn require_isolated_guest(&self) -> TxResult<()> {
        self.step("require_isolated_guest")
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
        self.step("check_owned_state_binding")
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
}

fn bind(input: &PlannerInput) -> Vec<u8> {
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
                limitations: Vec::new(),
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

const INPUT_ONLY_CALLS: [&str; 8] = [
    "require_isolated_guest",
    "live_foreign_rules",
    "transaction_fingerprint",
    "check_recovery_state",
    "validate_plan",
    "check_owned_state_binding",
    "change_artifact",
    "check_change_artifact",
];

const FORWARD_CALLS: [&str; 10] = [
    "require_isolated_guest",
    "live_docker",
    "live_foreign_rules",
    "transaction_fingerprint",
    "check_recovery_state",
    "validate_plan",
    "check_owned_state_binding",
    "validate_live_forward_targets",
    "change_artifact",
    "check_change_artifact",
];

fn refusal(result: Result<super::DryRunReport, DryRunRefusal>) -> DryRunRefusal {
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
            ("isolated_guest", "passed"),
            ("bundle_readable", "passed"),
            ("bundle_current", "passed"),
            ("forward_docker_revalidation", "not_applicable"),
            ("ruleset_fingerprint", "passed"),
            ("transaction_plan", "passed"),
            ("recovery_state", "passed"),
            ("plan_admission", "passed"),
            ("owned_state_binding", "passed"),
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
    assert_eq!(probe.calls(), ["require_isolated_guest", "live_docker"]);
}

#[test]
fn each_probe_refusal_propagates_and_stops_later_checks() {
    let cases = [
        (input_only(), INPUT_ONLY_CALLS.as_slice()),
        (with_forward_drop(input_only()), FORWARD_CALLS.as_slice()),
    ];
    for (input, calls) in cases {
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
        ["require_isolated_guest", "require_isolated_guest"]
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
