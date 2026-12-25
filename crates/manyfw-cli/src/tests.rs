use super::{
    OutputFormat, bind_bundle, docker_observations_match_for_forward, escape_terminal_text,
    parse_apply_bundle, render_discovery_human, resolve_output_format,
};
use crate::nft_apply::recovery_arm_matches_record;
use manyfw_core::snapshot::ObservationSnapshot;
use manyfw_core::transaction::{
    Checkpoint, ConfirmationDeadline, TransactionPlan, TransactionRecord, TransactionState,
};

#[test]
fn forward_revalidation_ignores_unknown_reason_text_but_not_target_changes() {
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/empty-snapshot.json")).unwrap();
    snapshot["docker"]["outcome"] = serde_json::json!("Complete");
    snapshot["docker"]["completeness"] = serde_json::json!("Complete");
    snapshot["docker"]["firewall_mode"] = serde_json::json!("iptables");
    snapshot["docker"]["containers"] = serde_json::json!([{
        "logical_identity": {"value": "docker:web", "source": "ManyfwLabel"},
        "instance": {"id": "container-id", "replica_key": "container-id"},
        "lifecycle": "Running",
        "operational_status": "Running",
        "network_mode": {"Custom": "issue51-test"},
        "configured_publications": [],
        "observed_endpoints": [{
            "instance_id": "container-id",
            "host": {"address": "198.18.51.1", "port": 18080},
            "container_port": 8080,
            "container_addresses": [{
                "network": "issue51-test", "address": "172.18.0.2",
                "provenance": "DockerInspection"
            }],
            "protocol": "Tcp", "family": "Ipv4",
            "network_mode": {"Custom": "issue51-test"},
            "mechanism": {"Unknown": "different reason"},
            "provenance": "PortBinding"
        }]
    }]);
    let observed: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    snapshot["docker"]["containers"][0]["observed_endpoints"][0]["mechanism"] =
        serde_json::json!({"Unknown": "another transient reason"});
    let current: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    let mut current = current;
    current.collected_at.finished_at += 100;
    assert!(docker_observations_match_for_forward(
        &observed, &current, false, false
    ));

    snapshot["docker"]["containers"][0]["observed_endpoints"][0]["mechanism"] =
        serde_json::json!("Nat");
    let planned: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    assert!(docker_observations_match_for_forward(
        &planned, &current, false, false
    ));

    snapshot["docker"]["containers"][0]["observed_endpoints"][0]["container_addresses"][0]["address"] =
        serde_json::json!("172.18.0.3");
    let changed: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    assert!(!docker_observations_match_for_forward(
        &planned, &changed, false, false
    ));
}

/// Network revalidation follows the plan's operations, not whether the
/// snapshot recorded networks (#65 stage-2 audit): an unrelated, empty
/// network created between planning and Apply never refuses a v1
/// publication drop, and does refuse a plan whose exemption or allow
/// depends on Docker's networks.
#[test]
fn network_only_drift_refuses_only_plans_that_consume_networks() {
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation,
    };
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/empty-snapshot.json")).unwrap();
    snapshot["docker"]["outcome"] = serde_json::json!("Complete");
    snapshot["docker"]["completeness"] = serde_json::json!("Complete");
    let mut planned: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    let network = |name: &str, bridge: &str| NetworkObservation {
        id: None,
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec!["172.17.0.0/16".parse().unwrap()],
        gateways: vec!["172.17.0.1".parse().unwrap()],
    };
    planned.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![network("bridge", "docker0")],
    });
    let mut current = planned.clone();
    current
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(network("unrelated", "br-0123456789ab"));
    // A v1 publication drop does not consume networks.
    assert!(docker_observations_match_for_forward(
        &planned, &current, false, false
    ));
    // A v2 exemption or allow does.
    assert!(!docker_observations_match_for_forward(
        &planned, &current, true, false
    ));
    assert!(docker_observations_match_for_forward(
        &planned,
        &planned.clone(),
        true,
        false
    ));
    // A plan that consumes networks needs them observed on both sides.
    let mut unobserved = planned.clone();
    unobserved.networks = None;
    assert!(!docker_observations_match_for_forward(
        &planned,
        &unobserved,
        true,
        false
    ));
    assert!(docker_observations_match_for_forward(
        &planned,
        &unobserved,
        false,
        false
    ));
}

#[test]
fn recovery_arm_is_bound_to_persisted_deadline_not_current_wall_clock() {
    let deadline = ConfirmationDeadline {
        wall_clock_deadline_seconds: 1_060,
        monotonic_deadline_seconds: 460,
        boot_id: "boot".into(),
    };
    let checkpoint = Checkpoint::new(
        std::collections::BTreeMap::new(),
        std::collections::BTreeSet::new(),
        "owner-fingerprint".into(),
    );
    let record = TransactionRecord {
        plan: TransactionPlan {
            transaction_id: "transaction-1".into(),
            ownership_domain: "nft:inet:input".into(),
            operations: Vec::new(),
            preconditions: Vec::new(),
            ownership_fingerprint: "owner-fingerprint".into(),
            deadline_seconds: 60,
        },
        state: TransactionState::Confirmation,
        checkpoint: Some(checkpoint.clone()),
        confirmation_token_hash: None,
        confirmed_deadline: Some(deadline),
        post_apply_fingerprint: None,
        progress: Vec::new(),
        diagnostics: Vec::new(),
    };
    let request = serde_json::json!({
        "transaction_id": "transaction-1",
        "ownership_domain": "nft:inet:input",
        "deadline_seconds": 60,
        "deadline_wall": 1_060,
        "checkpoint_digest": checkpoint.integrity,
        "boot_id": "boot",
    });
    assert!(recovery_arm_matches_record(&request, &record));

    for (field, bad_value) in [
        ("transaction_id", serde_json::json!("other")),
        ("ownership_domain", serde_json::json!("nft:other:input")),
        ("deadline_seconds", serde_json::json!(61)),
        ("deadline_wall", serde_json::json!(1_061)),
        ("checkpoint_digest", serde_json::json!("tampered")),
        ("boot_id", serde_json::json!("different-boot")),
    ] {
        let mut tampered = request.clone();
        tampered[field] = bad_value;
        assert!(!recovery_arm_matches_record(&tampered, &record), "{field}");
    }

    let mut missing_deadline = request;
    missing_deadline
        .as_object_mut()
        .unwrap()
        .remove("deadline_wall");
    assert!(!recovery_arm_matches_record(&missing_deadline, &record));
}

#[test]
fn automatic_discovery_format_follows_stdout_destination() {
    assert!(matches!(
        resolve_output_format(OutputFormat::Auto, true),
        OutputFormat::Human
    ));
    assert!(matches!(
        resolve_output_format(OutputFormat::Auto, false),
        OutputFormat::Json
    ));
    assert!(matches!(
        resolve_output_format(OutputFormat::Json, true),
        OutputFormat::Json
    ));
}

#[test]
fn discovery_report_hides_records_until_verbose_mode() {
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/empty-snapshot.json"))
            .expect("valid snapshot fixture");
    snapshot["docker"]["containers"] = serde_json::json!([
        {
            "logical_identity": {"value": "docker:fixture/web", "source": "ComposeLabels"},
            "instance": {"id": "fixture-id", "replica_key": "web"},
            "lifecycle": "Running",
            "operational_status": "Running",
            "network_mode": "Bridge",
            "configured_publications": [],
            "observed_endpoints": [{
                "instance_id": "fixture-id",
                "host": {"address": "192.0.2.10", "port": 8080},
                "container_port": 80,
                "container_addresses": [],
                "protocol": "Tcp",
                "family": "Ipv4",
                "network_mode": "Bridge",
                "mechanism": "Nat",
                "provenance": "DockerInspection"
            }]
        }
    ]);
    snapshot["host"]["interfaces"]["records"] = serde_json::json!([
        {"index": 7, "name": "fixture0", "administrative_state": "Up", "operational_state": "Up"}
    ]);
    snapshot["host"]["routes"]["records"] = serde_json::json!([
        {
            "family": "Ipv4",
            "destination": "192.0.2.0",
            "prefix_length": 24,
            "gateway": null,
            "interface_index": 7,
            "interface_name": "fixture0",
            "table": 254,
            "metric": 10,
            "route_type": "Unicast"
        }
    ]);
    let snapshot: ObservationSnapshot =
        serde_json::from_value(snapshot).expect("valid typed snapshot fixture");

    let summary = render_discovery_human(&snapshot, false, false);
    assert!(summary.contains("1 container(s), 1 observed endpoint(s)"));
    assert!(summary.contains("firewall mode: unknown"));
    assert!(!summary.contains("docker:fixture/web"));
    assert!(!summary.contains("fixture0"));
    assert!(!summary.contains("192.0.2.0/24"));

    let details = render_discovery_human(&snapshot, false, true);
    assert!(details.contains("docker:fixture/web"));
    assert!(details.contains("192.0.2.10:8080 -> container:80"));
    assert!(details.contains("interface fixture0"));
    assert!(details.contains("route 192.0.2.0/24"));
    assert!(details.contains("admin up, link up"));
    assert!(details.contains("IPv4"));
    assert!(!details.contains("Ipv4"));
    assert!(!details.contains("Running"));
    assert!(!details.contains("Unicast"));
    assert_eq!(
        escape_terminal_text("safe\n\u{1b}[31m"),
        "safe\\u{000a}\\u{001b}[31m"
    );
}

fn planner_bundle() -> serde_json::Value {
    use manyfw_core::backend::{
        BackendCapabilityObservation, BackendKind, BackendMode, BackendObservation,
        CapabilityState, Planner, PlannerInput,
    };
    let policy = manyfw_core::parse_and_normalize(include_str!("../../../examples/manyfw.toml"))
        .unwrap()
        .policy;
    let input = PlannerInput {
        policy,
        observation: manyfw_core::fixtures::empty_snapshot(),
        backend: BackendCapabilityObservation {
            observation: BackendObservation {
                backend: BackendKind::Nftables,
                mode: BackendMode::NativeNftables,
                identity: "nft".into(),
                version: None,
                generation: 1,
                hooks: Vec::new(),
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
    let plan = Planner::plan(&input);
    serde_json::json!({"input": input, "plan": plan})
}

const BOUND_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn apply_refuses_bundles_without_an_owned_state_binding() {
    let unbound = serde_json::to_vec(&planner_bundle()).unwrap();
    let Err(error) = parse_apply_bundle(&unbound) else {
        panic!("unbound bundle must be refused");
    };
    assert!(error.contains("lacks an owned-state binding"), "{error}");
    assert!(error.contains("manyfw bind"), "{error}");
}

#[test]
fn bind_adds_a_versioned_binding_that_apply_accepts() {
    let unbound = serde_json::to_vec(&planner_bundle()).unwrap();
    for state in [crate::nft_apply::OWNED_STATE_ABSENT, BOUND_DIGEST] {
        let bound = bind_bundle(&unbound, state.to_owned()).unwrap();
        assert_eq!(
            bound["owned_state_binding"],
            serde_json::json!({"version": 1, "table": "inet manyfw", "state": state})
        );
        let (_, accepted) = parse_apply_bundle(&serde_json::to_vec(&bound).unwrap()).unwrap();
        assert_eq!(accepted, state);
    }
}

/// Owner decision, 2026-12-09: a deny default closes INPUT for both families.
/// A bundle an earlier build planned for an IPv4-only deny policy holds no
/// IPv6 INPUT default, so it is no longer the plan of its input: it is
/// refused as stale (re-plan it), never applied with IPv6 INPUT left open;
/// an allow-default bundle is unchanged.
#[test]
fn a_bundle_planned_before_the_ipv6_input_default_is_refused_as_stale() {
    let deny: serde_json::Value = serde_json::from_str(include_str!(
        "../../manyfw-test-harness/tests/fixtures/base-v1-subnet-only-zone-deny.json"
    ))
    .unwrap();
    let error = super::parse_bundle(&serde_json::to_vec(&deny).unwrap())
        .err()
        .expect("the earlier build's deny bundle is stale");
    assert!(error.contains("stale"), "{error}");
    let allow: serde_json::Value = serde_json::from_str(include_str!(
        "../../manyfw-test-harness/tests/fixtures/base-v1-subnet-only-zone-allow.json"
    ))
    .unwrap();
    super::parse_bundle(&serde_json::to_vec(&allow).unwrap()).expect("an allow bundle is current");
}

/// H1 of the stage-6 final audit (owner decision, 2026-12-09): the operator
/// is told to confirm from a NEW connection, in `confirm --help`, in Apply's
/// stderr review (policy and bundle) and in the report; and L1: a bundle
/// Apply shows the plan's IPv6 INPUT warning before the batch commits.
#[test]
fn the_operator_is_told_where_to_confirm_from_and_a_bundle_shows_the_ipv6_warning() {
    use clap::CommandFactory;
    let mut command = super::Cli::command();
    let help = command
        .find_subcommand_mut("confirm")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(help.contains("NEW connection"), "{help}");
    assert!(
        help.contains("ControlPath=none -o ControlMaster=no"),
        "{help}"
    );
    assert!(help.contains("tmux or"), "{help}");
    // ADR-0007 2.2: the refusal is enforced, with a console path.
    assert!(help.contains("refuses a confirmation over"), "{help}");
    assert!(help.contains("--console"), "{help}");
    let input = crate::dry_run::tests::schema_v2_input();
    let mut plan = manyfw_core::backend::Planner::plan(&input);
    plan.input_warnings = vec![manyfw_core::backend::INPUT_IPV6_CLOSED_WARNING.to_owned()];
    let bundle = super::ApplyBundle {
        input,
        plan,
        owned_state_binding: None,
    };
    let bundle_lines = super::bundle_review_lines(&bundle, &[]);
    assert!(bundle_lines.contains(&format!(
        "warning: {}",
        manyfw_core::backend::INPUT_IPV6_CLOSED_WARNING
    )));
    let policy_lines = super::policy_review_lines(&bundle, &[]);
    for lines in [&bundle_lines, &policy_lines] {
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("review: confirm: confirm only from a NEW connection")),
            "{lines:?}"
        );
    }
    // Printed (and flushed) before the batch is submitted.
    let mut stderr = Vec::new();
    let result = super::start_after_review(&mut stderr, &bundle_lines, None, || {
        Err::<(), _>("start failed".into())
    });
    assert!(result.is_err());
    assert!(
        String::from_utf8(stderr)
            .unwrap()
            .contains("IPv6 INPUT is closed")
    );
}

/// KVM run 48438977300: a bundle Apply's review is written only at the
/// runner's last guard (after every pre-mutation check, immediately before the
/// batch is submitted), never ahead of a refusal; a policy Apply's review
/// precedes the start (M3 of the cross-family audit). A write failure refuses
/// before any change.
#[test]
fn a_bundle_review_is_written_only_at_the_last_guard_and_a_policy_review_before_the_start() {
    let source = include_str!("main.rs");
    assert!(
        source.contains("runner.with_before_submit(Box::new(move ||"),
        "the bundle review is not the runner's before-submit notice"
    );
    assert!(source.contains("(runner, policy_review_lines(&bundle, &warnings))"));
    assert!(source.contains("let lines = bundle_review_lines(&bundle, &output_lines);"));
    // The notice writes the lines, one structured line, and flushes; for no
    // lines it writes nothing.
    let mut out = Vec::new();
    super::write_review(
        &mut out,
        &["warning: a".to_owned(), "review: confirm: b".to_owned()],
        Some(serde_json::json!({"output_warnings": []})),
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "warning: a\nreview: confirm: b\n{\"output_warnings\":[]}\n"
    );
    let mut out = Vec::new();
    super::write_review(&mut out, &[], Some(serde_json::json!({}))).unwrap();
    assert!(out.is_empty());
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(super::write_review(&mut Broken, &["x".to_owned()], None).is_err());
}

#[test]
fn bind_refuses_rebinding_and_stale_bundles() {
    let unbound = serde_json::to_vec(&planner_bundle()).unwrap();
    let bound =
        serde_json::to_vec(&bind_bundle(&unbound, BOUND_DIGEST.to_owned()).unwrap()).unwrap();
    let Err(error) = bind_bundle(&bound, crate::nft_apply::OWNED_STATE_ABSENT.to_owned()) else {
        panic!("an existing binding must not be replaced");
    };
    assert!(error.contains("already bound"), "{error}");

    let mut stale = planner_bundle();
    stale["plan"]["preconditions"]["input_fingerprint"] = serde_json::json!("stale-fingerprint");
    let Err(error) = bind_bundle(
        &serde_json::to_vec(&stale).unwrap(),
        crate::nft_apply::OWNED_STATE_ABSENT.to_owned(),
    ) else {
        panic!("stale bundles must not be bound");
    };
    assert!(error.contains("stale"), "{error}");
}

fn planner_input_bytes() -> Vec<u8> {
    serde_json::to_vec(&planner_bundle()["input"]).unwrap()
}

#[test]
fn plan_bind_output_is_plan_output_plus_binding() {
    let input = planner_input_bytes();
    let plain = super::planner_bundle_output(&input, false, || {
        panic!("plain plan must not read live state")
    })
    .unwrap();
    assert_eq!(plain, super::planner_bundle(&input).unwrap());
    assert!(plain.get("owned_state_binding").is_none());

    let bound = super::planner_bundle_output(&input, true, || Ok(BOUND_DIGEST.to_owned())).unwrap();
    let mut without_binding = bound.clone();
    let binding = without_binding
        .as_object_mut()
        .unwrap()
        .remove("owned_state_binding")
        .expect("plan --bind adds the binding");
    assert_eq!(without_binding, plain);
    assert_eq!(
        binding,
        serde_json::json!({"version": 1, "table": "inet manyfw", "state": BOUND_DIGEST})
    );
    // Identical to `manyfw bind` applied to the plain plan output.
    let via_bind = super::bind_bundle_live(&serde_json::to_vec(&plain).unwrap(), || {
        Ok(BOUND_DIGEST.to_owned())
    })
    .unwrap();
    assert_eq!(bound, via_bind);
    parse_apply_bundle(&serde_json::to_vec(&bound).unwrap()).unwrap();
}

#[test]
fn plan_bind_validates_input_before_reading_live_state_and_propagates_failures() {
    let error = super::planner_bundle_output(b"{}", true, || {
        panic!("invalid input must be refused before the live read")
    })
    .unwrap_err();
    assert!(!error.to_string().is_empty());

    let error = super::planner_bundle_output(&planner_input_bytes(), true, || {
        Err(manyfw_core::transaction::TransactionError::Backend(
            "cannot inspect ManyFW table".into(),
        ))
    })
    .unwrap_err();
    assert!(error.to_string().contains("cannot inspect ManyFW table"));
}

#[test]
fn cli_argument_contracts() {
    use clap::{CommandFactory, Parser};
    crate::Cli::command().debug_assert();
    let parse = |args: &[&str]| crate::Cli::try_parse_from(args);
    let kind = |args: &[&str]| parse(args).err().map(|error| error.kind());

    // -f no longer defaults to a repository-relative policy.
    for command in ["check", "plan", "audit", "explain"] {
        assert!(parse(&["manyfw", command]).is_err(), "{command}");
    }
    assert!(parse(&["manyfw", "check", "-f", "policy.toml"]).is_ok());
    // plan: --file and --input are exclusive; --bind needs --input.
    assert_eq!(
        kind(&["manyfw", "plan", "-f", "p.toml", "--input", "i.json"]),
        Some(clap::error::ErrorKind::ArgumentConflict)
    );
    assert!(parse(&["manyfw", "plan", "-f", "p.toml", "--bind"]).is_err());
    assert!(parse(&["manyfw", "plan", "--input", "i.json", "--format", "json"]).is_err());
    for flag in ["--input", "--diagnostic-input"] {
        let Ok(crate::Cli {
            command: crate::Command::Plan { input, bind, .. },
            ..
        }) = parse(&["manyfw", "plan", flag, "i.json", "--bind"])
        else {
            panic!("{flag} must parse");
        };
        assert_eq!(input.as_deref(), Some(std::path::Path::new("i.json")));
        assert!(bind);
    }
    // recover: exactly one mode.
    assert_eq!(
        kind(&["manyfw", "recover"]),
        Some(clap::error::ErrorKind::MissingRequiredArgument)
    );
    assert_eq!(
        kind(&["manyfw", "recover", "--watch", "--rollback", "mfw-1"]),
        Some(clap::error::ErrorKind::ArgumentConflict)
    );
    assert!(parse(&["manyfw", "recover", "--watch"]).is_ok());
    assert!(parse(&["manyfw", "recover", "--rollback", "mfw-1"]).is_ok());
    // Short flags.
    assert!(parse(&["manyfw", "discover", "-v", "-F", "json", "-o", "-"]).is_ok());
    assert!(parse(&["manyfw", "audit", "-f", "p", "-s", "s", "-F", "auto"]).is_ok());
    assert!(
        parse(&[
            "manyfw", "explain", "svc", "-f", "p", "-s", "s", "-F", "human"
        ])
        .is_ok()
    );
    let Ok(crate::Cli {
        command: crate::Command::Apply {
            timeout, dry_run, ..
        },
        ..
    }) = parse(&[
        "manyfw",
        "apply",
        "-f",
        "b.json",
        "--experimental",
        "-t",
        "30",
        "--dry-run",
    ])
    else {
        panic!("apply short flags must parse");
    };
    assert_eq!(timeout, 30);
    assert!(dry_run);
    assert!(parse(&["manyfw", "apply", "-f", "b.json", "-e"]).is_err());
}

#[test]
fn help_text_states_the_experimental_scope() {
    use clap::CommandFactory;
    let mut command = crate::Cli::command();
    let help = command.render_help().to_string();
    assert!(!help.contains("preview: read-only"));
    assert!(help.contains("experimental Apply"));
    assert!(help.contains("--experimental"));
    // Owner decision of 2026-12-09: nothing requires a disposable KVM guest.
    assert!(!help.contains("KVM"));
    assert!(!help.contains("disposable"));
    assert!(!help.contains("production use is unauthorized"));
    for (name, needle) in [
        ("confirm", "stdin"),
        ("recover", "systemd or OpenRC"),
        ("plan", "--input"),
        ("bind", "review"),
        ("apply", "--dry-run"),
    ] {
        let help = command
            .find_subcommand_mut(name)
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(help.contains(needle), "{name} help lacks {needle}: {help}");
        assert!(!help.contains("immediately before"), "{name}");
    }
}

#[test]
fn plan_summary_json_is_versioned_and_not_executable() {
    let report =
        manyfw_core::parse_and_normalize(include_str!("../../../examples/manyfw.toml")).unwrap();
    let summary = super::plan_summary_json(&report.policy, &report.diagnostics);
    assert_eq!(summary["version"], 1);
    assert_eq!(summary["kind"], "policy_summary");
    assert_eq!(summary["executable"], false);
    assert_eq!(summary["policy"]["rules"].as_array().unwrap().len(), 3);
    assert!(
        summary["explanations"][0]
            .as_str()
            .unwrap()
            .contains("default-deny")
    );
}

#[test]
fn apply_refuses_malformed_owned_state_bindings() {
    for binding in [
        serde_json::json!({"version": 2, "table": "inet manyfw", "state": "absent"}),
        serde_json::json!({"version": 1, "table": "inet other", "state": "absent"}),
        serde_json::json!({"version": 1, "table": "inet manyfw", "state": "present"}),
        serde_json::json!({"version": 1, "table": "inet manyfw", "state": "sha256:ABC"}),
        serde_json::json!({"version": 1, "table": "inet manyfw", "state": "absent", "extra": 1}),
        serde_json::json!({"version": 1, "table": "inet manyfw", "state": "absent", "forward_match": "bogus"}),
    ] {
        let mut bundle = planner_bundle();
        bundle["owned_state_binding"] = binding.clone();
        assert!(
            parse_apply_bundle(&serde_json::to_vec(&bundle).unwrap()).is_err(),
            "{binding}"
        );
    }
}

#[test]
fn watcher_expires_a_dead_waiters_request_even_when_nft_is_not_ready() {
    use manyfw_core::transaction::{
        LinuxClock, MemoryStore, Operation, OsTokenSource, TransactionPlan, TransactionRecord,
        TransactionRunner, TransactionState, TransactionStore,
    };
    use std::sync::Arc;
    let record = TransactionRecord {
        plan: TransactionPlan {
            transaction_id: "mfw-dead-waiter".into(),
            ownership_domain: "nft:inet:input".into(),
            operations: vec![Operation {
                resource: "owned".into(),
                description: "default".into(),
                planned_operation: None,
            }],
            preconditions: vec![],
            ownership_fingerprint: "before".into(),
            deadline_seconds: 1,
        },
        // The Apply that wrote the request died before any acknowledgement.
        state: TransactionState::Checkpoint,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: vec![],
        diagnostics: vec![],
    };
    let store = Arc::new(MemoryStore::default());
    store.save(&record).unwrap();
    let runner = TransactionRunner::new(
        crate::nft_apply::NftBackend,
        store.clone(),
        LinuxClock,
        OsTokenSource,
    );
    let not_ready = || Err::<(), _>("nft executable is unavailable".to_owned());

    // Not yet expired: no acknowledgement while nft cannot run.
    let outcome = super::service_recovery_arm(
        &runner,
        "mfw-dead-waiter",
        &record,
        || false,
        false,
        not_ready,
        || panic!("a worker that cannot run nft must not acknowledge"),
    )
    .unwrap();
    assert_eq!(outcome, super::ArmOutcome::Pending);
    let mut acknowledged = false;
    super::service_recovery_arm(
        &runner,
        "mfw-dead-waiter",
        &record,
        || false,
        false,
        || Ok(()),
        || {
            acknowledged = true;
            Ok(())
        },
    )
    .unwrap();
    assert!(acknowledged);

    // Expired while the readiness check ran: the deadline is sampled again
    // right before writing, and an expired request is never acknowledged.
    let samples = std::cell::Cell::new(0);
    let outcome = super::service_recovery_arm(
        &runner,
        "mfw-dead-waiter",
        &record,
        || {
            samples.set(samples.get() + 1);
            samples.get() > 1
        },
        false,
        || Ok(()),
        || panic!("a request that expired during the readiness check must not be acknowledged"),
    )
    .unwrap();
    assert_eq!(outcome, super::ArmOutcome::Pending);
    assert_eq!(samples.get(), 2);

    // Expired while another holder keeps the transaction lock: `Busy`, so
    // the watcher can say so instead of waiting silently.
    store
        .acquire_domain("nft:inet:input", "someone-else")
        .unwrap();
    let outcome = super::service_recovery_arm(
        &runner,
        "mfw-dead-waiter",
        &record,
        || true,
        false,
        not_ready,
        || panic!("an expired request is never acknowledged"),
    )
    .unwrap();
    assert_eq!(outcome, super::ArmOutcome::Busy);
    store.release_domain("nft:inet:input", "someone-else");

    // Expired: aborted through the locked path despite failed readiness.
    let outcome = super::service_recovery_arm(
        &runner,
        "mfw-dead-waiter",
        &record,
        || true,
        false,
        not_ready,
        || panic!("an expired request is never acknowledged"),
    )
    .unwrap();
    assert_eq!(outcome, super::ArmOutcome::Resolved);
    assert_eq!(
        store.load("mfw-dead-waiter").unwrap().unwrap().state,
        TransactionState::Abort
    );
}

#[test]
fn a_lock_held_past_the_bound_raises_one_critical_diagnostic() {
    use super::{ArmOutcome, BUSY_ALARM_AFTER, BusyAlarms};
    let start = std::time::Instant::now();
    let mut alarms = BusyAlarms::default();
    assert_eq!(alarms.observe("tx", ArmOutcome::Busy, start), None);
    assert_eq!(
        alarms.observe("tx", ArmOutcome::Busy, start + BUSY_ALARM_AFTER / 2),
        None
    );
    let alarm = alarms
        .observe("tx", ArmOutcome::Busy, start + BUSY_ALARM_AFTER)
        .unwrap();
    assert!(alarm.starts_with("CRITICAL: transaction tx"));
    assert!(alarm.contains("nft process submitting its batch is still running"));
    // Once per episode; a resolved pass resets it.
    assert_eq!(
        alarms.observe("tx", ArmOutcome::Busy, start + BUSY_ALARM_AFTER * 2),
        None
    );
    assert_eq!(
        alarms.observe("tx", ArmOutcome::Pending, start + BUSY_ALARM_AFTER * 2),
        None
    );
    assert_eq!(
        alarms.observe("tx", ArmOutcome::Busy, start + BUSY_ALARM_AFTER * 3),
        None
    );
}

#[test]
fn bundles_carry_and_verify_the_typed_local_source_advisories() {
    // Issue #63 review: the advisories that let a plan with unknown local
    // sources reach a transaction are part of the plan, so bind and Apply,
    // which recompute the plan from the bundle's input, refuse a bundle
    // whose advisories are missing (written before the field existed) or
    // forged.
    let bundle = host_allow_bundle();
    assert_eq!(
        bundle["plan"]["applicability"], "Applicable",
        "{}",
        bundle["plan"]
    );
    let advisories = bundle["plan"]["local_source_advisories"].clone();
    assert!(
        advisories.as_array().is_some_and(|items| !items.is_empty()),
        "an allow planned on an empty snapshot carries advisories: {}",
        bundle["plan"]
    );
    let mut missing = bundle.clone();
    missing["plan"]
        .as_object_mut()
        .unwrap()
        .remove("local_source_advisories");
    let mut forged = bundle.clone();
    forged["plan"]["local_source_advisories"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"family": "ipv4", "reason": "forged"}));
    for tampered in [missing, forged] {
        let bytes = serde_json::to_vec(&tampered).unwrap();
        let error =
            bind_bundle(&bytes, crate::nft_apply::OWNED_STATE_ABSENT.to_owned()).unwrap_err();
        assert!(error.contains("stale"), "{error}");
        let mut bound = tampered.clone();
        bound["owned_state_binding"] = serde_json::json!(
            {"version": 1, "table": "inet manyfw", "state": crate::nft_apply::OWNED_STATE_ABSENT}
        );
        let Err(error) = parse_apply_bundle(&serde_json::to_vec(&bound).unwrap()) else {
            panic!("a bundle with tampered advisories must be refused");
        };
        assert!(error.contains("stale"), "{error}");
    }
    // The intact bundle binds and is accepted.
    let bound = bind_bundle(
        &serde_json::to_vec(&bundle).unwrap(),
        crate::nft_apply::OWNED_STATE_ABSENT.to_owned(),
    )
    .unwrap();
    parse_apply_bundle(&serde_json::to_vec(&bound).unwrap()).unwrap();
}

/// A bundle planning one INPUT allow on a ManyFW-owned resource against an
/// empty snapshot, whose local sources are therefore unknown.
fn host_allow_bundle() -> serde_json::Value {
    use manyfw_core::backend::{
        AddressFamily, BackendCapabilityObservation, BackendKind, BackendMode, BackendObservation,
        CapabilityState, Hook, HookObservation, Ownership, PacketPath, Planner, PlannerInput,
        ResourceObservation,
    };
    let input = PlannerInput {
        policy: manyfw_core::NormalizedPolicy {
            version: 1,
            default_action: manyfw_core::Action::Allow,
            zones: std::collections::BTreeMap::from([(
                "peers".to_owned(),
                manyfw_core::Zone {
                    interfaces: Vec::new(),
                    subnets: vec!["192.0.2.0/24".parse().unwrap()],
                },
            )]),
            rules: vec![manyfw_core::Rule {
                id: "ssh".into(),
                source: manyfw_core::Selector::Zone("peers".into()),
                destination: manyfw_core::Selector::Host("local-host".into()),
                protocol: manyfw_core::Protocol::Tcp,
                ports: manyfw_core::PortScope::Specific(vec![manyfw_core::PortRange {
                    start: 22,
                    end: 22,
                }]),
                action: manyfw_core::Action::Allow,
                priority: 10,
            }],
            nat: Vec::new(),
        },
        observation: manyfw_core::fixtures::empty_snapshot(),
        backend: BackendCapabilityObservation {
            observation: BackendObservation {
                backend: BackendKind::Nftables,
                mode: BackendMode::NativeNftables,
                identity: "nft".into(),
                version: Some("1.0.9".into()),
                generation: 1,
                hooks: vec![HookObservation {
                    hook: Hook::Input,
                    priority: Some(-300),
                    present: CapabilityState::Supported,
                }],
                resources: [AddressFamily::Ipv4, AddressFamily::Ipv6]
                    .into_iter()
                    .map(|family| ResourceObservation {
                        name: match family {
                            AddressFamily::Ipv4 => "manyfw-input-v4".into(),
                            AddressFamily::Ipv6 => "manyfw-input-v6".into(),
                        },
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Input,
                        family,
                        hook: Some(Hook::Input),
                    })
                    .collect(),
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
    let plan = Planner::plan(&input);
    serde_json::json!({"input": input, "plan": plan})
}

/// A writer that records what was written and how much of it was flushed.
struct RecordingStderr {
    written: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    flushed: std::rc::Rc<std::cell::Cell<usize>>,
    fail: bool,
}

impl std::io::Write for RecordingStderr {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if self.fail {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        self.written.borrow_mut().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flushed.set(self.written.borrow().len());
        Ok(())
    }
}

fn dns_warning() -> manyfw_core::backend::OutputCutWarning {
    manyfw_core::backend::OutputCutWarning {
        rule_id: "no-dns".into(),
        service: manyfw_core::backend::OutputService::Dns,
        families: vec![manyfw_core::backend::AddressFamily::Ipv4],
        detail: "it matches UDP port 53 to any address; the stub resolver in /etc/resolv.conf (127.0.0.53) is local, so its upstream servers may be any address".into(),
    }
}

/// #65 stage-3 audit, item 7: Apply writes the OUTPUT warnings (text and
/// the structured form) to stderr and flushes them before the transaction
/// starts, so the operator has them even when submission then fails.
#[test]
fn output_warnings_are_flushed_before_apply_starts_even_when_it_fails() {
    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let flushed = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut stderr = RecordingStderr {
        written: written.clone(),
        flushed: flushed.clone(),
        fail: false,
    };
    let warning = dns_warning();
    let lines = vec![
        warning.rendered(),
        "OUTPUT denies apply to new connections from this host".to_owned(),
    ];
    let started = std::cell::Cell::new(false);
    let result: Result<(), Box<dyn std::error::Error>> = super::start_after_output_warnings(
        &mut stderr,
        &lines,
        std::slice::from_ref(&warning),
        || {
            started.set(true);
            // By submission, every warning is written and flushed.
            let text = String::from_utf8(written.borrow().clone()).unwrap();
            assert_eq!(flushed.get(), written.borrow().len());
            assert!(
                text.contains("warning: output deny rule no-dns may cut DNS"),
                "{text}"
            );
            assert!(text.contains("warning: OUTPUT denies apply"), "{text}");
            Err("nft submission failed after the batch was handed over".into())
        },
    );
    assert!(started.get());
    assert_eq!(
        result.unwrap_err().to_string(),
        "nft submission failed after the batch was handed over"
    );
    // The structured line is the typed warning list.
    let text = String::from_utf8(written.borrow().clone()).unwrap();
    let structured = text
        .lines()
        .find(|line| line.starts_with('{'))
        .expect("a structured line");
    let value: serde_json::Value = serde_json::from_str(structured).unwrap();
    assert_eq!(
        value["output_warnings"],
        serde_json::to_value(vec![warning]).unwrap()
    );
}

#[test]
fn apply_without_output_warnings_writes_nothing_and_a_write_failure_refuses_it() {
    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut quiet = RecordingStderr {
        written: written.clone(),
        flushed: std::rc::Rc::new(std::cell::Cell::new(0)),
        fail: false,
    };
    let started: Result<u8, Box<dyn std::error::Error>> =
        super::start_after_output_warnings(&mut quiet, &[], &[], || Ok(7));
    assert_eq!(started.unwrap(), 7);
    assert!(written.borrow().is_empty());
    // A warning the operator cannot be shown is a refusal before mutation:
    // the transaction never starts.
    let mut broken = RecordingStderr {
        written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
        flushed: std::rc::Rc::new(std::cell::Cell::new(0)),
        fail: true,
    };
    let started = std::cell::Cell::new(false);
    let result: Result<(), Box<dyn std::error::Error>> = super::start_after_output_warnings(
        &mut broken,
        &[dns_warning().rendered()],
        &[dns_warning()],
        || {
            started.set(true);
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(!started.get());
}

/// `manyfw confirm` waits for a transaction lock another process holds
/// (docker-sync's step), but at most five seconds, never past the
/// confirmation deadline, and every other outcome is returned at once.
#[test]
fn confirm_retries_a_busy_lock_for_a_bounded_time_and_never_past_the_deadline() {
    use super::{CONFIRM_BUSY_INTERVAL, CONFIRM_BUSY_LIMIT, retry_while_busy};
    use manyfw_core::transaction::TransactionError;
    use std::cell::{Cell, RefCell};
    use std::time::Duration;
    assert!(CONFIRM_BUSY_LIMIT <= Duration::from_secs(5));
    let sleeps = RefCell::new(Vec::new());
    let run = |outcomes: Vec<Result<(), TransactionError>>, deadline_after: Option<usize>| {
        let attempts = Cell::new(0usize);
        let mut outcomes = outcomes.into_iter();
        sleeps.borrow_mut().clear();
        let result = retry_while_busy(
            || {
                attempts.set(attempts.get() + 1);
                outcomes.next().unwrap_or(Err(TransactionError::Busy))
            },
            || deadline_after.is_some_and(|after| attempts.get() >= after),
            |duration| sleeps.borrow_mut().push(duration),
            CONFIRM_BUSY_LIMIT,
            CONFIRM_BUSY_INTERVAL,
        );
        (result, attempts.get())
    };
    // Busy twice, then confirmed.
    let (result, attempts) = run(
        vec![
            Err(TransactionError::Busy),
            Err(TransactionError::Busy),
            Ok(()),
        ],
        None,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(attempts, 3);
    assert_eq!(sleeps.borrow().as_slice(), [CONFIRM_BUSY_INTERVAL; 2]);
    // Busy forever: bounded by the limit (every attempt, then the last
    // Busy is returned), the sleeps summing to the limit and no more.
    let (result, attempts) = run(Vec::new(), None);
    assert_eq!(result, Err(TransactionError::Busy));
    let slept: Duration = sleeps.borrow().iter().sum();
    assert_eq!(slept, CONFIRM_BUSY_LIMIT);
    assert_eq!(attempts, sleeps.borrow().len() + 1);
    // The deadline passes while waiting: no further wait or attempt.
    let (result, attempts) = run(Vec::new(), Some(2));
    assert_eq!(result, Err(TransactionError::Busy));
    assert_eq!(attempts, 2);
    assert_eq!(sleeps.borrow().len(), 1);
    // A deadline already over (or unreadable): the first Busy is final.
    let (result, attempts) = run(Vec::new(), Some(0));
    assert_eq!(result, Err(TransactionError::Busy));
    assert_eq!(attempts, 1);
    assert!(sleeps.borrow().is_empty());
    // Anything but Busy is returned at once, not retried.
    for outcome in [
        Err(TransactionError::InvalidToken),
        Err(TransactionError::Expired),
        Err(TransactionError::OwnershipChanged),
    ] {
        let (result, attempts) = run(vec![outcome.clone()], None);
        assert_eq!(result, outcome);
        assert_eq!(attempts, 1);
        assert!(sleeps.borrow().is_empty());
    }
}

/// A snapshot recorded before stage 5 (no container `addresses`, no network
/// IDs) must not be stale against live discovery that populates them when
/// the plan's operations consume neither (a v1 drop, a v2 exemption or
/// allow): only a `docker:` source compares them. What the operation does
/// consume (a published endpoint's target address, the networks) still does.
#[test]
fn a_pre_stage_5_snapshot_is_not_stale_against_the_new_fields_unless_a_docker_source_uses_them() {
    use manyfw_core::docker::{
        CollectionOutcome, ContainerAddress, FieldProvenance, NetworkBridge, NetworkDiscovery,
        NetworkObservation,
    };
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/empty-snapshot.json")).unwrap();
    snapshot["docker"]["outcome"] = serde_json::json!("Complete");
    snapshot["docker"]["completeness"] = serde_json::json!("Complete");
    snapshot["docker"]["containers"] = serde_json::json!([{
        "logical_identity": {"value": "docker:web", "source": "ManyfwLabel"},
        "instance": {"id": "container-id", "replica_key": "container-id"},
        "lifecycle": "Running",
        "operational_status": "Running",
        "network_mode": {"Custom": "net"},
        "configured_publications": [],
        "observed_endpoints": []
    }]);
    // As recorded before stage 5.
    let mut recorded: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    let network = |id: Option<&str>| NetworkObservation {
        id: id.map(str::to_owned),
        name: "net".into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface("br-0123456789ab".into()),
        subnets: vec!["172.21.0.0/16".parse().unwrap()],
        gateways: vec!["172.21.0.1".parse().unwrap()],
    };
    recorded.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![network(None)],
    });
    // Live discovery today populates both.
    let mut live = recorded.clone();
    live.containers[0].addresses = vec![ContainerAddress {
        network: "net".into(),
        address: "172.21.0.5".parse().unwrap(),
        provenance: FieldProvenance::DockerInspection,
    }];
    live.networks.as_mut().unwrap().networks[0] = network(Some("0123456789abcdef"));
    // A plan that does not use them (a v1 publication drop, or a v2
    // exemption or allow that consumes the networks): not stale.
    assert!(docker_observations_match_for_forward(
        &recorded, &live, false, false
    ));
    assert!(docker_observations_match_for_forward(
        &recorded, &live, true, false
    ));
    // A `docker:` source consumes both: the recorded snapshot lacks them, so
    // it is stale (re-plan against stage-5 discovery).
    assert!(!docker_observations_match_for_forward(
        &recorded, &live, true, true
    ));
    // Not comparing them does not hide what the operation does consume.
    let mut moved = live.clone();
    moved.networks.as_mut().unwrap().networks[0].subnets = vec!["172.22.0.0/16".parse().unwrap()];
    assert!(!docker_observations_match_for_forward(
        &recorded, &moved, true, false
    ));
    let mut renamed = live.clone();
    renamed.containers[0].instance.id = "other".into();
    assert!(!docker_observations_match_for_forward(
        &recorded, &renamed, true, false
    ));
    // A snapshot that recorded them compares them when a docker: source uses them.
    recorded = live.clone();
    assert!(docker_observations_match_for_forward(
        &recorded, &live, true, true
    ));
    let mut readdressed = live.clone();
    readdressed.containers[0].addresses[0].address = "172.21.0.9".parse().unwrap();
    assert!(!docker_observations_match_for_forward(
        &recorded,
        &readdressed,
        true,
        true
    ));
    let mut recreated = live.clone();
    recreated.networks.as_mut().unwrap().networks[0].id = Some("fedcba9876543210".into());
    assert!(!docker_observations_match_for_forward(
        &recorded, &recreated, true, true
    ));
    // ...and a v1 plan ignores both even then.
    assert!(docker_observations_match_for_forward(
        &recorded,
        &readdressed,
        true,
        false
    ));
}

/// `plan --observe` and `--bind` (#65 stage 6): --observe needs --file and
/// excludes --input and --format; --bind binds an --input or an --observe
/// plan and nothing else.
#[test]
fn plan_observe_argument_matrix() {
    use clap::Parser;
    let parse = |args: &[&str]| crate::Cli::try_parse_from(args);
    let kind = |args: &[&str]| parse(args).err().map(|error| error.kind());
    let observe = |args: &[&str]| {
        let Ok(crate::Cli {
            command:
                crate::Command::Plan {
                    file,
                    input,
                    observe,
                    bind,
                    ..
                },
            ..
        }) = parse(args)
        else {
            panic!("{args:?} must parse");
        };
        (file.is_some(), input.is_some(), observe, bind)
    };
    assert_eq!(
        observe(&["manyfw", "plan", "-f", "p.toml", "--observe"]),
        (true, false, true, false)
    );
    assert_eq!(
        observe(&["manyfw", "plan", "--file", "p.toml", "--observe", "--bind"]),
        (true, false, true, true)
    );
    assert_eq!(
        observe(&["manyfw", "plan", "--input", "i.json", "--bind"]),
        (false, true, false, true)
    );
    assert_eq!(
        observe(&["manyfw", "plan", "-f", "p.toml"]),
        (true, false, false, false)
    );
    // --experimental belongs to --observe (a read-only observation that runs
    // `nft --check`): it is accepted with it, refused without it.
    let experimental = |args: &[&str]| {
        let Ok(crate::Cli {
            command: crate::Command::Plan { experimental, .. },
            ..
        }) = parse(args)
        else {
            panic!("{args:?} must parse");
        };
        experimental
    };
    assert!(experimental(&[
        "manyfw",
        "plan",
        "-f",
        "p.toml",
        "--observe",
        "--experimental"
    ]));
    assert!(!experimental(&[
        "manyfw",
        "plan",
        "-f",
        "p.toml",
        "--observe"
    ]));
    assert_eq!(
        kind(&["manyfw", "plan", "-f", "p.toml", "--experimental"]),
        Some(clap::error::ErrorKind::MissingRequiredArgument)
    );
    assert!(parse(&["manyfw", "plan", "--input", "i.json", "--experimental"]).is_err());
    // --observe needs the policy, and excludes --input.
    assert_eq!(
        kind(&["manyfw", "plan", "--observe"]),
        Some(clap::error::ErrorKind::MissingRequiredArgument)
    );
    assert_eq!(
        kind(&["manyfw", "plan", "--input", "i.json", "--observe"]),
        Some(clap::error::ErrorKind::ArgumentConflict)
    );
    assert!(
        parse(&[
            "manyfw",
            "plan",
            "-f",
            "p.toml",
            "--input",
            "i.json",
            "--observe"
        ])
        .is_err()
    );
    // --format conflicts with --observe (and still with --input).
    for format in ["-F", "--format"] {
        assert_eq!(
            kind(&[
                "manyfw",
                "plan",
                "-f",
                "p.toml",
                "--observe",
                format,
                "json"
            ]),
            Some(clap::error::ErrorKind::ArgumentConflict),
            "{format}"
        );
    }
    assert!(parse(&["manyfw", "plan", "--input", "i.json", "-F", "json"]).is_err());
    // --bind binds a planner bundle only: a policy summary has none.
    assert!(parse(&["manyfw", "plan", "-f", "p.toml", "--bind"]).is_err());
    assert!(parse(&["manyfw", "plan", "--bind"]).is_err());
    // Apply takes one file, bundle or policy, with its flags unchanged.
    assert!(
        parse(&[
            "manyfw",
            "apply",
            "-f",
            "policy.toml",
            "--experimental",
            "--dry-run",
            "-t",
            "5"
        ])
        .is_ok()
    );
    assert!(parse(&["manyfw", "apply", "--experimental"]).is_err());
}

/// M3 (cross-family audit): for a plan the product made from a policy, the
/// review (operations by chain, the publications the forward default closes,
/// the warnings) is written and flushed BEFORE the batch is started, so an
/// Apply that fails after the hand-over has already shown it; the
/// confirmation token never appears in it (it exists only after the start).
#[test]
fn a_policy_review_is_flushed_before_apply_starts_and_never_holds_the_token() {
    let input = crate::dry_run::tests::schema_v2_input();
    let mut plan = manyfw_core::backend::Planner::plan(&input);
    plan.forward_default_closures
        .push(manyfw_core::backend::PublicationClosure {
            identity: "container:0123456789ab".into(),
            family: manyfw_core::backend::AddressFamily::Ipv4,
            protocol: manyfw_core::docker::TransportProtocol::Tcp,
            host_address: None,
            host_port: 18083,
            container_port: 8080,
            allowed_by: Vec::new(),
            coverage: manyfw_core::backend::ClosureCoverage::Closed,
        });
    let bundle = super::ApplyBundle {
        input,
        plan,
        owned_state_binding: None,
    };
    let warnings = vec!["a warning of the plan".to_owned()];
    let lines = super::policy_review_lines(&bundle, &warnings);
    // Every operation by chain, every closure, and the warning.
    for (chain, operations) in super::operations_by_chain(&bundle.plan) {
        for operation in operations {
            assert!(
                lines.contains(&format!("review: {chain}: {operation}")),
                "{chain}"
            );
        }
    }
    for closure in &bundle.plan.forward_default_closures {
        assert!(lines.contains(&format!("review: closure: {}", closure.rendered())));
    }
    assert!(lines.contains(&"warning: a warning of the plan".to_owned()));
    assert!(lines.iter().all(|line| !line.contains("token")));

    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let flushed = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut stderr = RecordingStderr {
        written: written.clone(),
        flushed: flushed.clone(),
        fail: false,
    };
    let started = std::cell::Cell::new(false);
    let result: Result<(), Box<dyn std::error::Error>> =
        super::start_after_review(&mut stderr, &lines, None, || {
            started.set(true);
            // The whole review is already written and flushed.
            let text = String::from_utf8(written.borrow().clone()).unwrap();
            assert_eq!(flushed.get(), written.borrow().len());
            for line in &lines {
                assert!(text.contains(line.as_str()), "{line}");
            }
            Err("the transaction could not be started".into())
        });
    assert!(started.get());
    assert_eq!(
        result.unwrap_err().to_string(),
        "the transaction could not be started"
    );
    // A review the operator cannot be shown refuses before the start.
    let mut broken = RecordingStderr {
        written: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
        flushed: std::rc::Rc::new(std::cell::Cell::new(0)),
        fail: true,
    };
    let started = std::cell::Cell::new(false);
    let result: Result<(), Box<dyn std::error::Error>> =
        super::start_after_review(&mut broken, &lines, None, || {
            started.set(true);
            Ok(())
        });
    assert!(result.is_err() && !started.get());
}

/// Non-blocking audit item (a): byte-identity covers planner artifacts and
/// emitted rules; the CLI's JSON reports gained exactly two additive fields
/// in #65 stage 6. The golden is Apply's report for an old bundle (a planner
/// bundle file, as before this stage), with a fixed token.
#[test]
fn apply_s_report_for_an_old_bundle_differs_from_before_by_two_additive_fields() {
    const GOLDEN: &str = include_str!("../tests/golden/apply-report-bundle.json");
    let input = crate::dry_run::tests::schema_v2_input();
    let plan = manyfw_core::backend::Planner::plan(&input);
    let bundle = super::ApplyBundle {
        input,
        plan,
        owned_state_binding: None,
    };
    let report = super::awaiting_confirmation_report(
        &bundle,
        "mfw-golden",
        "TOKEN-FOR-THE-GOLDEN",
        60,
        &["a warning".to_owned()],
        &[],
        "bundle",
    )
    .unwrap();
    let rendered = serde_json::to_string_pretty(&report).unwrap() + "\n";
    if std::env::var_os("MANYFW_UPDATE_GOLDEN").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/apply-report-bundle.json"
            ),
            &rendered,
        )
        .unwrap();
        return;
    }
    assert_eq!(
        rendered, GOLDEN,
        "the report changed: review it, then regenerate the golden"
    );
    // What the report looked like before: every field but the additions
    // (`confirm_instructions` joined them in the stage-6 final audit, H1).
    let mut before = report.as_object().unwrap().clone();
    assert!(before.remove("confirm_instructions").is_some());
    assert!(before.remove("plan_source").is_some());
    assert!(before.remove("operations_by_chain").is_some());
    let fields = before
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        fields,
        [
            "composition",
            "confirmation_token",
            "deadline_seconds",
            "environment",
            "experimental",
            "forward_default_closures",
            "status",
            "transaction_id",
            "warnings",
        ]
        .into_iter()
        .collect()
    );
    // The two additions are what documents say they are.
    assert_eq!(report["plan_source"], "bundle");
    assert!(report["operations_by_chain"].is_object());
}

/// Decision of 2026-12-09: `plan --observe` runs `nft --check` (which can
/// load kernel modules), so until stage 8 authorizes hosts it has Apply's
/// gate. Without `--experimental` it refuses before anything is observed;
/// `plan --input` (offline) stays ungated.
#[test]
fn plan_observe_needs_the_experimental_opt_in_before_it_observes_anything() {
    let refusal = super::check_observe_opt_in(false).unwrap_err();
    assert!(refusal.contains("--experimental"), "{refusal}");
    assert!(refusal.contains("plan --observe"), "{refusal}");
    assert!(super::check_observe_opt_in(true).is_ok());
    // The offline plan has no such gate: the opt-in flag does not even parse.
    use clap::Parser;
    assert!(crate::Cli::try_parse_from(["manyfw", "plan", "--input", "i.json", "--bind"]).is_ok());
}

/// A confirmation that is in place but not synced is reported as one, and
/// never as a failure.
#[test]
fn an_unsynced_confirmation_is_reported_as_confirmed_with_uncertain_durability() {
    use manyfw_core::transaction::TransactionError;
    let warning = crate::confirmation_outcome(Err(TransactionError::ConfirmationNotDurable(
        "store: directory sync failed".into(),
    )))
    .unwrap()
    .unwrap();
    assert!(warning.contains("is confirmed"), "{warning}");
    assert!(!warning.contains("roll"), "{warning}");
    let report = crate::confirmation_report("mfw-1", Some(&warning), false);
    assert_eq!(report["status"], "confirmed_durability_uncertain");
    assert_eq!(report["detail"], warning.as_str());

    assert_eq!(crate::confirmation_outcome(Ok(())), Ok(None));
    let report = crate::confirmation_report("mfw-1", None, false);
    assert_eq!(report["status"], "confirmed");
    assert_eq!(report.get("foreign_rules"), None);
    // A readmission is one more key beside the same status.
    let report = crate::confirmation_report("mfw-1", None, true);
    assert_eq!(report["status"], "confirmed");
    assert_eq!(report["foreign_rules"], "changed_and_readmitted");
    assert_eq!(
        crate::confirmation_outcome(Err(TransactionError::Busy)),
        Err(TransactionError::Busy)
    );
}

/// The recovery worker itself ends an Apply that stopped before mutating, and
/// leaves one whose lock is held.
#[test]
fn the_recovery_worker_pass_fails_only_unstarted_records_with_a_free_lock() {
    use manyfw_core::transaction::{FileStore, TransactionStore};
    let directory =
        std::env::temp_dir().join(format!("manyfw-worker-unstarted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let store = FileStore::new(&directory);
    let record = TransactionRecord {
        plan: TransactionPlan {
            transaction_id: "mfw-unstarted".into(),
            ownership_domain: "nft:inet:input".into(),
            operations: vec![],
            preconditions: vec![],
            ownership_fingerprint: "before".into(),
            deadline_seconds: 1,
        },
        state: TransactionState::Checkpoint,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: vec![],
        diagnostics: vec![],
    };
    store.save(&record).unwrap();
    let apply = FileStore::new(&directory);
    let domain = record.plan.ownership_domain.clone();
    apply.acquire_domain(&domain, "running").unwrap();

    let records = crate::end_unstarted_then_list(&store).unwrap();
    assert_eq!(records[0].state, TransactionState::Checkpoint);

    apply.release_domain(&domain, "running");
    let records = crate::end_unstarted_then_list(&store).unwrap();
    assert_eq!(records[0].state, TransactionState::Failure);
    std::fs::remove_dir_all(directory).unwrap();
}

/// A backend that only records which checkpoints it was asked to restore.
#[derive(Clone, Default)]
struct Restores(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl manyfw_core::transaction::TransactionBackend for Restores {
    fn preflight(&self, _: &TransactionPlan) -> manyfw_core::transaction::Result<()> {
        unreachable!()
    }
    fn checkpoint(&self, _: &TransactionPlan) -> manyfw_core::transaction::Result<Checkpoint> {
        unreachable!()
    }
    fn current_fingerprint(&self, _: &str) -> manyfw_core::transaction::Result<String> {
        Ok("before".into())
    }
    // As applied until its own restore ran, then at the checkpoint.
    fn owned_rollback_state(
        &self,
        record: &TransactionRecord,
    ) -> manyfw_core::transaction::Result<Option<manyfw_core::transaction::OwnedRollbackState>>
    {
        use manyfw_core::transaction::OwnedRollbackState;
        let restored = self.0.lock().unwrap().contains(&record.plan.transaction_id);
        Ok(Some(if restored {
            OwnedRollbackState::AtCheckpoint
        } else {
            OwnedRollbackState::AsApplied
        }))
    }
    fn apply(
        &self,
        _: &TransactionPlan,
    ) -> manyfw_core::transaction::Result<manyfw_core::transaction::ApplyReport> {
        unreachable!()
    }
    fn verify(&self, _: &TransactionPlan) -> manyfw_core::transaction::Result<()> {
        unreachable!()
    }
    fn rollback(&self, checkpoint: &Checkpoint) -> manyfw_core::transaction::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(checkpoint.owned_resources["transaction"].clone());
        Ok(())
    }
}

/// One arm the worker cannot read (a directory, so even root gets an error) or
/// parse ends neither the worker nor another transaction's rollback; an arm
/// removed since it was listed does nothing at all.
#[test]
fn an_unreadable_recovery_arm_does_not_stop_the_rollback_of_another_transaction() {
    use manyfw_core::transaction::{
        LinuxClock, MemoryStore, OsTokenSource, TransactionRunner, TransactionStore,
    };
    let directory = std::env::temp_dir().join(format!("manyfw-arm-read-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(directory.join("unreadable.json")).unwrap();
    std::fs::write(directory.join("malformed.json"), b"{not json").unwrap();
    std::fs::write(directory.join("good.json"), b"{}").unwrap();
    let store = std::sync::Arc::new(MemoryStore::default());
    let pending = |id: &str| {
        let record = TransactionRecord {
            plan: TransactionPlan {
                transaction_id: id.into(),
                ownership_domain: "nft:inet:input".into(),
                operations: vec![],
                preconditions: vec![],
                ownership_fingerprint: "before".into(),
                deadline_seconds: 1,
            },
            state: TransactionState::Confirmation,
            checkpoint: Some(Checkpoint::new(
                [("transaction".to_owned(), id.to_owned())].into(),
                Default::default(),
                "before".into(),
            )),
            confirmation_token_hash: None,
            confirmed_deadline: None,
            post_apply_fingerprint: Some("after".into()),
            progress: vec![],
            diagnostics: vec![],
        };
        store.save(&record).unwrap();
        record
    };
    let backend = Restores::default();
    let runner = TransactionRunner::new(backend.clone(), store.clone(), LinuxClock, OsTokenSource);
    let mut retired = Vec::new();
    let mut bad_arms = super::BadArms::default();
    let mut read = |id: &str, record: &TransactionRecord| {
        super::read_recovery_arm(
            &runner,
            &LinuxClock,
            &directory.join(format!("{id}.json")),
            id,
            record,
            &mut bad_arms,
            &mut |path: &std::path::Path| retired.push(path.to_path_buf()),
        )
    };

    let gone = pending("gone");
    assert_eq!(read("gone", &gone), None);
    assert!(backend.0.lock().unwrap().is_empty());

    let unreadable = pending("unreadable");
    let malformed = pending("malformed");
    let good = pending("good");
    assert_eq!(read("unreadable", &unreadable), None);
    assert_eq!(read("malformed", &malformed), None);
    assert_eq!(read("good", &good), Some(serde_json::json!({})));
    let outcome = super::service_recovery_arm(
        &runner,
        "good",
        &good,
        || true,
        true,
        || Ok(()),
        || panic!("an expired request is never acknowledged"),
    )
    .unwrap();
    assert_eq!(outcome, super::ArmOutcome::Resolved);

    assert_eq!(
        *backend.0.lock().unwrap(),
        ["unreadable", "malformed", "good"]
    );
    for id in ["unreadable", "malformed", "good"] {
        assert_eq!(
            store.load(id).unwrap().unwrap().state,
            TransactionState::RolledBack,
            "{id}"
        );
    }
    assert_eq!(
        store.load("gone").unwrap().unwrap().state,
        TransactionState::Confirmation
    );
    assert_eq!(
        retired,
        [
            directory.join("unreadable.json"),
            directory.join("malformed.json")
        ]
    );
    std::fs::remove_dir_all(directory).unwrap();
}

/// A clock that reads `monotonic` in boot "boot-1", or cannot be read.
struct FixedClock(Option<u64>);

impl manyfw_core::transaction::Clock for FixedClock {
    fn now(&self) -> manyfw_core::transaction::Result<manyfw_core::transaction::ClockReading> {
        self.0
            .map(|monotonic| manyfw_core::transaction::ClockReading {
                wall_clock_seconds: monotonic,
                monotonic_seconds: monotonic,
                boot_id: "boot-1".into(),
            })
            .ok_or_else(|| manyfw_core::transaction::TransactionError::Clock("EMFILE".into()))
    }
}

/// A scratch arm directory and a transaction in `state` whose confirmation
/// deadline is monotonic second 100 of "boot-1".
struct ArmFixture {
    directory: std::path::PathBuf,
    store: std::sync::Arc<manyfw_core::transaction::MemoryStore>,
    backend: Restores,
    record: TransactionRecord,
    bad_arms: super::BadArms,
    retired: usize,
}

impl ArmFixture {
    fn new(label: &str, state: TransactionState, wall_deadline: u64) -> Self {
        use manyfw_core::transaction::{ConfirmationDeadline, MemoryStore, TransactionStore};
        let directory =
            std::env::temp_dir().join(format!("manyfw-arm-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let record = TransactionRecord {
            plan: TransactionPlan {
                transaction_id: label.into(),
                ownership_domain: "nft:inet:input".into(),
                operations: vec![],
                preconditions: vec![],
                ownership_fingerprint: "before".into(),
                deadline_seconds: 120,
            },
            state,
            checkpoint: Some(Checkpoint::new(
                [("transaction".to_owned(), label.to_owned())].into(),
                Default::default(),
                "before".into(),
            )),
            confirmation_token_hash: None,
            confirmed_deadline: Some(ConfirmationDeadline {
                wall_clock_deadline_seconds: wall_deadline,
                monotonic_deadline_seconds: 100,
                boot_id: "boot-1".into(),
            }),
            post_apply_fingerprint: Some("after".into()),
            progress: vec![],
            diagnostics: vec![],
        };
        let store = std::sync::Arc::new(MemoryStore::default());
        store.save(&record).unwrap();
        Self {
            directory,
            store,
            backend: Restores::default(),
            record,
            bad_arms: Default::default(),
            retired: 0,
        }
    }

    fn arm(&self) -> std::path::PathBuf {
        self.directory.join("arm.json")
    }

    /// An arm that cannot be read: a directory, so even root gets an error.
    fn unreadable(&self) {
        std::fs::create_dir(self.arm()).unwrap();
    }

    fn read(&mut self, clock: Option<u64>) -> Option<serde_json::Value> {
        use manyfw_core::transaction::{OsTokenSource, TransactionRunner};
        let runner = TransactionRunner::new(
            self.backend.clone(),
            self.store.clone(),
            FixedClock(clock),
            OsTokenSource,
        );
        let retired = &mut self.retired;
        super::read_recovery_arm(
            &runner,
            &FixedClock(clock),
            &self.directory.join("arm.json"),
            &self.record.plan.transaction_id,
            &self.record,
            &mut self.bad_arms,
            &mut |_: &std::path::Path| *retired += 1,
        )
    }

    fn state(&self) -> TransactionState {
        use manyfw_core::transaction::TransactionStore;
        self.store
            .load(&self.record.plan.transaction_id)
            .unwrap()
            .unwrap()
            .state
    }

    fn lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.bad_arms.lines)
    }
}

impl Drop for ArmFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// An I/O error reading the arm of a transaction awaiting confirmation is not
/// a reason to roll it back before its deadline, and never delays the rollback
/// past it.
#[test]
fn an_arm_read_error_rolls_back_at_the_deadline_and_not_before() {
    let mut fixture = ArmFixture::new("transient", TransactionState::Confirmation, u64::MAX);
    fixture.unreadable();
    for monotonic in [1, 50, 99] {
        assert_eq!(fixture.read(Some(monotonic)), None);
    }
    assert_eq!(fixture.state(), TransactionState::Confirmation);
    assert_eq!(fixture.retired, 0);
    let lines = fixture.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("unreadable"), "{lines:?}");

    // The error passes: the arm is read as ever.
    std::fs::remove_dir(fixture.arm()).unwrap();
    std::fs::write(fixture.arm(), b"{}").unwrap();
    assert_eq!(fixture.read(Some(99)), Some(serde_json::json!({})));

    std::fs::remove_file(fixture.arm()).unwrap();
    fixture.unreadable();
    assert_eq!(fixture.read(Some(100)), None);
    assert_eq!(fixture.state(), TransactionState::RolledBack);
    assert_eq!(fixture.retired, 1);
}

/// Without a clock (the same exhaustion that fails the read), the wall clock
/// deadline and how long the error has lasted still bound it.
#[test]
fn an_arm_read_error_without_a_clock_is_bounded_by_the_wall_deadline() {
    let mut fixture = ArmFixture::new("noclock", TransactionState::Confirmation, u64::MAX);
    fixture.unreadable();
    assert_eq!(fixture.read(None), None);
    assert_eq!(fixture.state(), TransactionState::Confirmation);

    let mut late = ArmFixture::new("noclock-late", TransactionState::Confirmation, 1);
    late.unreadable();
    assert_eq!(late.read(None), None);
    assert_eq!(late.state(), TransactionState::RolledBack);

    let deadline = fixture.record.confirmed_deadline.clone().unwrap();
    let reading = || {
        Err(manyfw_core::transaction::TransactionError::Clock(
            "EMFILE".into(),
        ))
    };
    let lasted = |seconds| {
        super::unreadable_arm_expired(
            Some(&deadline),
            reading(),
            1,
            std::time::Duration::from_secs(seconds),
            120,
        )
    };
    assert!(!lasted(119));
    assert!(lasted(120));
    // No deadline to wait for.
    assert!(super::unreadable_arm_expired(
        None,
        reading(),
        1,
        std::time::Duration::ZERO,
        120
    ));
}

/// Content that is wrong does not get better: handled at once.
#[test]
fn a_malformed_arm_rolls_back_at_once() {
    let mut fixture = ArmFixture::new("malformed", TransactionState::Confirmation, u64::MAX);
    std::fs::write(fixture.arm(), b"{not json").unwrap();
    assert_eq!(fixture.read(Some(1)), None);
    assert_eq!(fixture.state(), TransactionState::RolledBack);
    assert_eq!(fixture.retired, 1);
}

/// A rollback failure whose arm cannot be used is not retried automatically:
/// said once, with the operator's command, and the arm is kept.
#[test]
fn a_rollback_failure_with_a_bad_arm_is_reported_once_with_the_retry_command() {
    for malformed in [false, true] {
        let label = if malformed { "rf-bad" } else { "rf-unreadable" };
        let mut fixture = ArmFixture::new(label, TransactionState::RollbackFailure, 1);
        if malformed {
            std::fs::write(fixture.arm(), b"{not json").unwrap();
        } else {
            fixture.unreadable();
        }
        for _ in 0..3 {
            assert_eq!(fixture.read(Some(500)), None);
        }
        let lines = fixture.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!("manyfw recover --rollback {label}")),
            "{lines:?}"
        );
        assert_eq!(fixture.state(), TransactionState::RollbackFailure);
        assert!(fixture.backend.0.lock().unwrap().is_empty());
        assert_eq!(fixture.retired, 0);
    }
}

/// A stat that fails does not make an arm missing before the deadline.
#[test]
fn an_arm_that_cannot_be_looked_up_is_not_missing_before_the_deadline() {
    let fixture = ArmFixture::new("stat", TransactionState::Confirmation, u64::MAX);
    std::fs::write(fixture.arm(), b"{}").unwrap();
    // ENOTDIR: an error that is not "not found".
    let unknown = fixture.arm().join("arm.json");
    assert!(!super::arm_is_missing(Some(&unknown), || false));
    assert!(super::arm_is_missing(Some(&unknown), || true));
    assert!(!super::arm_is_missing(Some(&fixture.arm()), || true));
    assert!(super::arm_is_missing(
        Some(&fixture.directory.join("absent.json")),
        || false
    ));
    assert!(super::arm_is_missing(None, || false));
}

/// An acknowledgement that cannot be written fails its own transaction's step
/// only: the pass goes on, it is said once, and no temporary file is left to
/// block the next try.
#[test]
fn a_failed_acknowledgement_does_not_end_the_pass_and_can_be_retried() {
    let mut said = std::collections::BTreeSet::new();
    let failed = || Err(std::io::Error::other("disk full"));
    let (outcome, line) = super::contain_arm_failure(failed(), "tx", &mut said);
    assert_eq!(outcome, super::ArmOutcome::Pending);
    assert!(line.unwrap().contains("disk full"));
    assert_eq!(
        super::contain_arm_failure(failed(), "tx", &mut said).1,
        None
    );
    assert_eq!(
        super::contain_arm_failure(Ok(super::ArmOutcome::Resolved), "tx", &mut said),
        (super::ArmOutcome::Resolved, None)
    );
    assert!(
        super::contain_arm_failure(failed(), "tx", &mut said)
            .1
            .is_some()
    );

    let fixture = ArmFixture::new("ack", TransactionState::Applying, u64::MAX);
    let ack = fixture.directory.join("tx.armed");
    // The rename onto a directory fails after the temporary file was written.
    std::fs::create_dir_all(ack.join("occupied")).unwrap();
    assert!(super::write_worker_file(&ack, b"{}".to_vec()).is_err());
    std::fs::remove_dir_all(&ack).unwrap();
    super::write_worker_file(&ack, b"{}".to_vec()).unwrap();
    assert_eq!(std::fs::read(&ack).unwrap(), b"{}");
}

/// The record's reason why the changed ruleset was not admitted again follows
/// the error that ends `apply` or `confirm`; other errors stay as they are.
#[test]
fn an_ownership_change_says_why_moved_elements_were_not_admitted() {
    use manyfw_core::transaction::{FileStore, NOT_READMITTED, TransactionError, TransactionStore};
    let directory = std::env::temp_dir().join(format!("manyfw-readmission-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let store = FileStore::new(&directory);
    let mut record = TransactionRecord {
        plan: TransactionPlan {
            transaction_id: "mfw-moved".into(),
            ownership_domain: "nft:inet:input".into(),
            operations: vec![],
            preconditions: vec![],
            ownership_fingerprint: "before".into(),
            deadline_seconds: 1,
        },
        state: TransactionState::RolledBack,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: None,
        progress: vec![],
        diagnostics: vec![],
    };
    store.save(&record).unwrap();
    let said = |error: TransactionError| {
        crate::with_readmission_reason(error, &store, "mfw-moved").to_string()
    };
    let changed = TransactionError::OwnershipChanged.to_string();
    assert_eq!(said(TransactionError::OwnershipChanged), changed);

    let reason = format!("{NOT_READMITTED}backend: allow rule ssh conflicts with a ban");
    record.diagnostics = vec![reason.clone(), changed.clone()];
    store.save(&record).unwrap();
    assert_eq!(
        said(TransactionError::OwnershipChanged),
        format!("{changed}; {reason}")
    );
    assert_eq!(
        said(TransactionError::Expired),
        TransactionError::Expired.to_string()
    );
    std::fs::remove_dir_all(directory).unwrap();
}
