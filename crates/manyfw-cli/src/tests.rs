
use super::{
    DiscoveryFormat, docker_observations_match_for_forward, escape_terminal_text,
    render_discovery_human, resolve_discovery_format,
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
    assert!(docker_observations_match_for_forward(&observed, &current));

    snapshot["docker"]["containers"][0]["observed_endpoints"][0]["mechanism"] =
        serde_json::json!("Nat");
    let planned: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    assert!(docker_observations_match_for_forward(&planned, &current));

    snapshot["docker"]["containers"][0]["observed_endpoints"][0]["container_addresses"][0]["address"] =
        serde_json::json!("172.18.0.3");
    let changed: manyfw_core::docker::DockerDiscoveryResult =
        serde_json::from_value(snapshot["docker"].clone()).unwrap();
    assert!(!docker_observations_match_for_forward(&planned, &changed));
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
        resolve_discovery_format(DiscoveryFormat::Auto, true),
        DiscoveryFormat::Human
    ));
    assert!(matches!(
        resolve_discovery_format(DiscoveryFormat::Auto, false),
        DiscoveryFormat::Json
    ));
    assert!(matches!(
        resolve_discovery_format(DiscoveryFormat::Json, true),
        DiscoveryFormat::Json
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
