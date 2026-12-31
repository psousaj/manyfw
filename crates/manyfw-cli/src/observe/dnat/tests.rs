//! DNAT enrichment on the real captures of a Docker host in each firewall
//! mode (KVM run 47245246082): host 18081 -> 172.17.0.2:8080 on the default
//! bridge network (docker0, gateway 172.17.0.1/16).

use super::super::tests::{Fake, SHAPES, Shape, captured_shape};
use super::*;
use manyfw_core::backend::{BackendKind, BlockReason, PlanApplicability, Planner, PlannerInput};
use manyfw_core::docker::{
    self, ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
    LifecycleState, LogicalIdentity, NetworkBridge, NetworkDiscovery, NetworkObservation,
    OperationalStatus,
};
use manyfw_core::host::{
    AddressScope, InterfaceAddress, InterfaceState, IpFamily as HostFamily, NetworkInterface,
    NetworkRoute, RouteType,
};
use manyfw_linux::nft_probe::ProbeScope;
use manyfw_test_harness::docker_forward::{self, V2Allow};
use serde_json::Value;

const HOST_PORT: u16 = 18081;
const CONTAINER_PORT: u16 = 8080;
const TARGET: &str = "172.17.0.2";
const SOURCE: &str = "198.18.51.2/32";

fn shape(name: &str) -> &'static Shape {
    SHAPES.iter().find(|shape| shape.name == name).unwrap()
}

const MODES: [&str; 2] = ["docker-iptables-published", "docker-nftables-published"];

fn addresses(name: &str) -> &'static str {
    match name {
        "docker-iptables-published" => include_str!(
            "../../nft_apply/fixtures/conflicts/captured/docker-iptables-published-addresses.json"
        ),
        _ => include_str!(
            "../../nft_apply/fixtures/conflicts/captured/docker-nftables-published-addresses.json"
        ),
    }
}

/// The captured host's discovery snapshot: the published container with its
/// mechanism `mechanism` (discovery's own is `Unknown`), Docker's network,
/// and the host's links, addresses, and local routes.
fn snapshot(name: &str, mechanism: PublicationMechanism) -> ObservationSnapshot {
    let mut docker = manyfw_core::fixtures::docker_result();
    docker.firewall_mode = if name == "docker-iptables-published" {
        docker::DockerFirewallMode::Iptables
    } else {
        docker::DockerFirewallMode::NativeNftables
    };
    docker.containers = vec![ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: "docker:issue51-web".into(),
            source: docker::IdentitySource::ManyfwLabel,
        }),
        instance: ContainerInstance {
            id: "web-1".into(),
            replica_key: "web".into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: vec![ObservedPublishedEndpoint {
            instance_id: "web-1".into(),
            host: HostBinding {
                address: None,
                port: HOST_PORT,
            },
            container_port: CONTAINER_PORT,
            container_addresses: vec![ContainerAddress {
                network: "bridge".into(),
                address: TARGET.parse().unwrap(),
                provenance: FieldProvenance::DockerInspection,
            }],
            protocol: TransportProtocol::Tcp,
            family: IpFamily::Ipv4,
            network_mode: NetworkMode::Bridge,
            mechanism,
            provenance: FieldProvenance::PortBinding,
        }],
    }];
    docker.networks = Some(NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![NetworkObservation {
            id: None,
            name: "bridge".into(),
            driver: "bridge".into(),
            bridge: NetworkBridge::Interface("docker0".into()),
            subnets: vec!["172.17.0.0/16".parse().unwrap()],
            gateways: vec!["172.17.0.1".parse().unwrap()],
        }],
    });
    let mut host = manyfw_core::fixtures::host_observation();
    let links: Value = serde_json::from_str(addresses(name)).unwrap();
    for link in links.as_array().unwrap() {
        let index = link["ifindex"].as_u64().unwrap() as u32;
        let link_name = link["ifname"].as_str().unwrap().to_owned();
        host.interfaces.records.push(NetworkInterface {
            master: None,
            index,
            name: link_name.clone(),
            administrative_state: InterfaceState::Up,
            operational_state: InterfaceState::Up,
            kind: (link_name == "docker0").then(|| "bridge".to_owned()),
        });
        for address in link["addr_info"].as_array().unwrap() {
            let local: std::net::IpAddr = address["local"].as_str().unwrap().parse().unwrap();
            host.addresses.records.push(InterfaceAddress {
                interface_index: Some(index),
                interface_name: Some(link_name.clone()),
                address: local,
                prefix_length: Some(address["prefixlen"].as_u64().unwrap() as u8),
                scope: AddressScope::Global,
            });
            host.routes.records.push(NetworkRoute {
                family: if local.is_ipv4() {
                    HostFamily::Ipv4
                } else {
                    HostFamily::Ipv6
                },
                destination: local,
                prefix_length: if local.is_ipv4() { 32 } else { 128 },
                gateway: None,
                interface_index: Some(index),
                interface_name: Some(link_name.clone()),
                table: Some(255),
                metric: None,
                route_type: RouteType::Local,
            });
        }
    }
    host.nonlocal_bind = manyfw_core::host::NonlocalBindObservation {
        ipv4: manyfw_core::host::NonlocalBind::Value("0".into()),
        ipv6: manyfw_core::host::NonlocalBind::Value("0".into()),
    };
    ObservationSnapshot::compose(docker, host)
}

fn management_address(snapshot: &ObservationSnapshot) -> std::net::IpAddr {
    snapshot
        .host()
        .addresses
        .records
        .iter()
        .find(|address| {
            address.address.is_ipv4()
                && !address.address.is_loopback()
                && address.interface_name.as_deref() != Some("docker0")
        })
        .unwrap()
        .address
}

fn v1_policy() -> NormalizedPolicy {
    docker_forward::policy("issue51-web", SOURCE.parse().unwrap(), CONTAINER_PORT, None)
}

fn v2_policy(snapshot: &ObservationSnapshot) -> NormalizedPolicy {
    docker_forward::policy(
        "issue51-web",
        SOURCE.parse().unwrap(),
        CONTAINER_PORT,
        Some(V2Allow {
            management_source: "10.0.2.2/32".parse().unwrap(),
            management_address: management_address(snapshot),
        }),
    )
}

/// The v2 allow plus a drop of the same publication from another source.
fn mixed_policy(snapshot: &ObservationSnapshot) -> NormalizedPolicy {
    let mut policy = v2_policy(snapshot);
    let mut drop = policy.rules[1].clone();
    drop.id = "issue65-published-docker-drop".into();
    drop.source = manyfw_core::Selector::Cidr("198.18.51.3/32".parse().unwrap());
    drop.action = manyfw_core::Action::Deny;
    drop.priority = 20;
    policy.rules.push(drop);
    policy
}

struct Host {
    backend: BackendCapabilityObservation,
    captured: CapturedFirewall,
}

/// The product's observation of the capture (no Docker or host reads of
/// its own matter here: the snapshot under test is passed in).
fn host(captured: CapturedFirewall) -> Host {
    let observed = super::super::observe(
        &Fake::new(captured),
        ProbeScope {
            v2: true,
            ..Default::default()
        },
    )
    .unwrap();
    Host {
        backend: observed.backend,
        captured: observed.captured,
    }
}

/// The capture of a host, with the `ip` read the verifier makes of this
/// host's addresses (the capture of a real host passes it through live). The
/// native nftables host's `raw-PREROUTING` direct-routing drops are removed:
/// a wildcard publication cannot be proven disjoint from them, so they would
/// refuse every case before the proof under test is reached (the conflict
/// fixtures do the same).
fn capture(name: &str) -> CapturedFirewall {
    let mut captured = captured_shape(shape(name));
    captured.outputs.insert(
        "ip -j address show".into(),
        addresses(name).as_bytes().to_vec(),
    );
    if name == MODES[1] {
        let mut listing = captured.listing().unwrap();
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["rule"]["chain"] != "raw-PREROUTING");
        // The iptables-nft tables an earlier iptables-mode run left behind
        // keep a drop policy on `filter FORWARD`; the KVM suite's native-mode
        // baseline sets them to accept (as the harness producers' tests do).
        for chain in listing["nftables"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter_map(|entry| entry.get_mut("chain"))
            .filter(|chain| chain["table"] == "filter" && chain["name"] == "FORWARD")
        {
            chain["policy"] = serde_json::json!("accept");
        }
        for save in ["iptables-save", "ip6tables-save"] {
            let text = String::from_utf8(captured.outputs[save].clone())
                .unwrap()
                .replace(":FORWARD DROP", ":FORWARD ACCEPT");
            captured.outputs.insert(save.into(), text.into_bytes());
        }
        captured
            .outputs
            .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
    }
    captured
}

fn captured_host(name: &str) -> Host {
    host(capture(name))
}

/// A capture whose nft listing was edited.
fn edited(name: &str, edit: impl Fn(&mut Value)) -> Host {
    let mut captured = capture(name);
    let mut listing = captured.listing().unwrap();
    edit(&mut listing);
    captured
        .outputs
        .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
    host(captured)
}

fn endpoint(snapshot: &ObservationSnapshot) -> ObservedPublishedEndpoint {
    snapshot.docker().containers[0].observed_endpoints[0].clone()
}

fn enrich(
    policy: &NormalizedPolicy,
    snapshot: &ObservationSnapshot,
    host: &mut Host,
    v2: bool,
) -> ObservationSnapshot {
    enrich_docker_nat(policy, snapshot, &mut host.backend, &host.captured, v2)
        .unwrap()
        .0
}

fn plan_of(
    policy: NormalizedPolicy,
    snapshot: ObservationSnapshot,
    host: &Host,
) -> manyfw_core::backend::DiagnosticPlan {
    Planner::plan(&PlannerInput {
        policy,
        observation: snapshot,
        backend: host.backend.clone(),
    })
}

fn unverified_reason(snapshot: &ObservationSnapshot) -> String {
    match endpoint(snapshot).mechanism {
        PublicationMechanism::Unknown(reason) => {
            assert!(reason.starts_with(UNVERIFIED_PREFIX), "{reason}");
            reason
        }
        other => panic!("the endpoint is {other:?}, not unverified"),
    }
}

fn block_details(plan: &manyfw_core::backend::DiagnosticPlan) -> Vec<String> {
    match &plan.applicability {
        PlanApplicability::Applicable => Vec::new(),
        PlanApplicability::Blocked { reasons } => reasons
            .iter()
            .map(|reason| match reason {
                BlockReason::Unknown { detail } => detail.clone(),
                other => format!("{other:?}"),
            })
            .collect(),
    }
}

#[test]
fn a_verified_v2_allow_makes_its_endpoint_a_nat_and_locates_the_dnat() {
    for name in MODES {
        let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
        let policy = v2_policy(&unknown);
        let mut observed = captured_host(name);
        assert!(
            observed
                .backend
                .observation
                .ruleset
                .as_ref()
                .unwrap()
                .verified_dnat
                .is_empty()
        );
        let enriched = enrich(&policy, &unknown, &mut observed, true);
        assert_eq!(
            endpoint(&enriched).mechanism,
            PublicationMechanism::Nat,
            "{name}"
        );
        // The located DNAT rules of the allow: what the harness projects.
        let located = observed
            .backend
            .observation
            .ruleset
            .as_ref()
            .unwrap()
            .verified_dnat
            .clone();
        assert!(!located.is_empty(), "{name}");
        // The harness's own result for the same publication on the same
        // capture (`docker-forward-bundle`: the allow's mapping, with its
        // network's bridge).
        let mapping = manyfw_linux::DockerNatMapping {
            link_local_to_input: false,
            host_address: None,
            host_port: HOST_PORT,
            protocol: TransportProtocol::Tcp,
            container_port: CONTAINER_PORT,
            source_subnets: vec![SOURCE.parse().unwrap()],
            targets: vec![TARGET.parse().unwrap()],
            own_bridge: Some("docker0".into()),
        };
        assert_eq!(
            located,
            verify_docker_nat_captured(&mapping, &observed.captured)
                .unwrap()
                .unwrap(),
            "{name}"
        );
        // Planned for real, the input is applicable, and the plan is the
        // harness's: the endpoint a NAT with the same located rules.
        let plan = plan_of(policy, enriched, &observed);
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{name}: {:?}",
            block_details(&plan)
        );
    }
}

/// The native nftables capture whose publication is bound to one host address
/// (`-p 10.0.2.15:18081:8080`): Docker's DNAT also matches that destination.
fn concrete_host() -> (Host, ObservationSnapshot) {
    let name = MODES[1];
    let mut captured = capture(name);
    let mut listing = captured.listing().unwrap();
    for entry in listing["nftables"].as_array_mut().unwrap() {
        let Some(rule) = entry.get_mut("rule") else {
            continue;
        };
        if rule["comment"] == "DNAT" {
            rule["expr"].as_array_mut().unwrap().insert(
                0,
                serde_json::json!({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "10.0.2.15"}}),
            );
        }
    }
    captured
        .outputs
        .insert("nft".into(), serde_json::to_vec(&listing).unwrap());
    let mut docker = snapshot(name, PublicationMechanism::Unknown("unknown".into())).docker();
    docker.containers[0].observed_endpoints[0].host.address = Some("10.0.2.15".parse().unwrap());
    let unknown =
        ObservationSnapshot::compose(docker, snapshot(name, PublicationMechanism::Nat).host());
    (host(captured), unknown)
}

#[test]
fn a_verified_v1_drop_makes_its_endpoint_a_nat_without_located_rules() {
    let (mut observed, unknown) = concrete_host();
    // Without the v2 constructs the drop still verifies; nothing is located
    // (v1 drops never need it), as for the harness.
    let enriched = enrich(&v1_policy(), &unknown, &mut observed, false);
    assert_eq!(endpoint(&enriched).mechanism, PublicationMechanism::Nat);
    assert!(
        observed
            .backend
            .observation
            .ruleset
            .as_ref()
            .unwrap()
            .verified_dnat
            .is_empty()
    );
    // The drop verifies with the evidence the producers use.
    let mapping = manyfw_linux::DockerNatMapping {
        link_local_to_input: false,
        host_address: Some("10.0.2.15".parse().unwrap()),
        host_port: HOST_PORT,
        protocol: TransportProtocol::Tcp,
        container_port: CONTAINER_PORT,
        source_subnets: vec![SOURCE.parse().unwrap()],
        targets: vec![TARGET.parse().unwrap()],
        own_bridge: None,
    };
    assert!(
        manyfw_linux::verify_docker_nat_evidence_captured(&mapping, &observed.captured)
            .unwrap()
            .is_some()
    );
    let plan = plan_of(v1_policy(), enriched, &observed);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        block_details(&plan)
    );
}

/// A drop of a wildcard publication cannot name the target network's bridge,
/// which Docker's DNAT excludes as ingress while the publication is reachable
/// on its address: no verifier of Apply's accepts it, so it stays unknown.
#[test]
fn a_wildcard_drop_stays_unknown_as_apply_would_refuse_it() {
    for name in MODES {
        let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
        let mut observed = captured_host(name);
        let enriched = enrich(&v1_policy(), &unknown, &mut observed, true);
        let reason = unverified_reason(&enriched);
        assert!(reason.contains("on every address"), "{name}: {reason}");
    }
}

#[test]
fn located_rules_are_filled_only_when_the_v2_constructs_were_probed() {
    let name = MODES[1];
    let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
    let policy = v2_policy(&unknown);
    let mut observed = captured_host(name);
    let enriched = enrich(&policy, &unknown, &mut observed, false);
    // The endpoint is a NAT, but the facts the producers project only with
    // the v2 probe are not.
    assert_eq!(endpoint(&enriched).mechanism, PublicationMechanism::Nat);
    assert!(
        observed
            .backend
            .observation
            .ruleset
            .as_ref()
            .unwrap()
            .verified_dnat
            .is_empty()
    );
}

#[test]
fn a_wrong_target_leaves_the_endpoint_unknown_with_its_reason() {
    for name in MODES {
        let mut unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
        let mut docker = unknown.docker();
        docker.containers[0].observed_endpoints[0].container_addresses[0].address =
            "172.17.0.9".parse().unwrap();
        unknown = ObservationSnapshot::compose(docker, unknown.host());
        for policy in [v1_policy(), v2_policy(&unknown)] {
            let mut observed = captured_host(name);
            let enriched = enrich(&policy, &unknown, &mut observed, true);
            let reason = unverified_reason(&enriched);
            assert!(
                reason.contains("172.17.0.9") && reason.contains("is not verified"),
                "{reason}"
            );
            assert!(
                observed
                    .backend
                    .observation
                    .ruleset
                    .as_ref()
                    .unwrap()
                    .verified_dnat
                    .is_empty()
            );
            // The reason reaches the plan's block reasons.
            let plan = plan_of(policy, enriched, &observed);
            let details = block_details(&plan);
            assert!(
                details
                    .iter()
                    .any(|detail| detail.contains("dnat unverified: ")),
                "{name}: {details:?}"
            );
        }
    }
}

#[test]
fn a_userland_proxy_has_no_dnat_and_stays_unknown() {
    // The capture without Docker's DNAT rule (a publication through the
    // userland proxy leaves none).
    let mut observed = edited(MODES[1], |listing| {
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["rule"]["comment"] != "DNAT");
    });
    let unknown = snapshot(MODES[1], PublicationMechanism::Unknown("unknown".into()));
    for policy in [v1_policy(), v2_policy(&unknown)] {
        let enriched = enrich(&policy, &unknown, &mut observed, true);
        assert!(unverified_reason(&enriched).contains("is not verified"));
    }
}

#[test]
fn a_wildcard_publication_needs_the_local_destination_proof() {
    // Docker's prerouting jump no longer requires a local destination: the
    // DNAT it reaches may translate traffic to any address.
    let mut observed = edited(MODES[1], |listing| {
        for entry in listing["nftables"].as_array_mut().unwrap() {
            let Some(rule) = entry.get_mut("rule") else {
                continue;
            };
            if rule["chain"] == "nat-PREROUTING" && rule["family"] == "ip" {
                rule["expr"].as_array_mut().unwrap().remove(0);
            }
        }
    });
    let unknown = snapshot(MODES[1], PublicationMechanism::Unknown("unknown".into()));
    for policy in [v1_policy(), v2_policy(&unknown)] {
        let enriched = enrich(&policy, &unknown, &mut observed, true);
        let reason = unverified_reason(&enriched);
        assert!(reason.contains("local destinations only"), "{reason}");
    }
    // The same host with the proof intact verifies the allow.
    let mut intact = captured_host(MODES[1]);
    let enriched = enrich(&v2_policy(&unknown), &unknown, &mut intact, true);
    assert_eq!(endpoint(&enriched).mechanism, PublicationMechanism::Nat);
}

#[test]
fn one_failing_mapping_keeps_its_endpoint_unknown() {
    for name in MODES {
        let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
        let policy = mixed_policy(&unknown);
        let mut observed = captured_host(name);
        // The allow alone verifies (it names its bridge, which Docker's DNAT
        // excludes as ingress)...
        let alone = enrich(&v2_policy(&unknown), &unknown, &mut observed, true);
        assert_eq!(
            endpoint(&alone).mechanism,
            PublicationMechanism::Nat,
            "{name}"
        );
        // ...but the drop of the same publication cannot name it: the
        // endpoint, with both mappings, stays unknown, and nothing is located
        // for the plan.
        let mut observed = captured_host(name);
        let enriched = enrich(&policy, &unknown, &mut observed, true);
        let reason = unverified_reason(&enriched);
        assert!(reason.contains("is not verified"), "{reason}");
        assert!(
            observed
                .backend
                .observation
                .ruleset
                .as_ref()
                .unwrap()
                .verified_dnat
                .is_empty()
        );
        assert!(
            block_details(&plan_of(policy, enriched, &observed))
                .iter()
                .any(|detail| detail.contains("dnat unverified: ")),
            "{name}"
        );
    }
}

#[test]
fn an_endpoint_with_a_target_nothing_translates_stays_unknown() {
    let name = MODES[1];
    let mut unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
    let mut docker = unknown.docker();
    docker.containers[0].observed_endpoints[0]
        .container_addresses
        .push(ContainerAddress {
            network: "bridge".into(),
            address: "172.17.0.7".parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        });
    unknown = ObservationSnapshot::compose(docker, unknown.host());
    let mut observed = captured_host(name);
    let enriched = enrich(&v1_policy(), &unknown, &mut observed, true);
    assert!(unverified_reason(&enriched).contains("172.17.0.7"));
}

#[test]
fn nothing_is_enriched_that_no_rule_or_no_verifier_concerns() {
    let name = MODES[1];
    // An endpoint already a NAT: no pass at all, snapshot and backend equal.
    let known = snapshot(name, PublicationMechanism::Nat);
    let mut observed = captured_host(name);
    let before = observed.backend.clone();
    assert_eq!(
        enrich(&v2_policy(&known), &known, &mut observed, true),
        known
    );
    assert_eq!(observed.backend, before);
    // A policy naming another identity concerns no endpoint of this one.
    let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
    let mut other = v1_policy();
    other.rules[0].destination = manyfw_core::Selector::Docker("another".into());
    let enriched = enrich(&other, &unknown, &mut observed, true);
    assert_eq!(enriched, unknown);
    // Endpoints off the bridged and custom networks are not tentative.
    let mut docker = unknown.docker();
    docker.containers[0].observed_endpoints[0].network_mode = NetworkMode::Host;
    let host_mode = ObservationSnapshot::compose(docker, unknown.host());
    assert_eq!(
        enrich(&v1_policy(), &host_mode, &mut observed, true),
        host_mode
    );
    // A wildcard drop or any other rule shape that no operation derives a
    // mapping from leaves the policy's input alone: an INPUT-only policy.
    let mut input_only = v1_policy();
    input_only.rules.clear();
    assert_eq!(enrich(&input_only, &unknown, &mut observed, true), unknown);
}

#[test]
fn the_scratch_plan_never_reaches_the_backend_or_the_input() {
    let name = MODES[1];
    let unknown = snapshot(name, PublicationMechanism::Unknown("unknown".into()));
    let policy = v2_policy(&unknown);
    let mut observed = captured_host(name);
    let before_backend = observed.backend.clone();
    let _ = enrich(&policy, &unknown, &mut observed, false);
    // Only `verified_dnat` is ever written to the backend, and not without
    // the v2 probe; the input snapshot is untouched.
    assert_eq!(observed.backend, before_backend);
    assert_eq!(
        endpoint(&unknown).mechanism,
        PublicationMechanism::Unknown("unknown".into())
    );
    assert_eq!(observed.backend.observation.backend, BackendKind::Nftables);
}

/// A translation read that fails is the planner's failure, as it is Apply's:
/// never an empty list of published ports.
#[test]
fn an_unreadable_nat_dump_fails_planning_a_published_policy() {
    for name in MODES {
        let mut host = captured_host(name);
        let snapshot = snapshot(name, PublicationMechanism::Nat);
        let mut policy = v2_policy(&snapshot);
        policy.rules[1].destination = manyfw_core::Selector::Host("published".into());
        host.captured.outputs.remove("iptables-save");
        host.captured.outputs.remove("iptables-save -c");
        for key in ["iptables-save", "iptables-save -c"] {
            host.captured.failures.insert(
                key.into(),
                manyfw_linux::FirewallObservationError::PermissionDenied,
            );
        }
        let error = enrich_docker_nat(&policy, &snapshot, &mut host.backend, &host.captured, true)
            .unwrap_err();
        assert!(error.0.contains("cannot be read"), "{name}: {}", error.0);
    }
}
