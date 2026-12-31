//! `docker-forward-bundle`'s projection, from producer to planner, per Docker
//! firewall mode (#65 stage-2 audit): from the captured observations of a
//! Docker host in each mode, the v2-allow producer's planner input must be
//! applicable, and only because of the facts its probes prove.

use manyfw_core::backend::{
    BackendCapabilityObservation, BackendKind, CapabilityState, NFTABLES_OWNERSHIP_LIMITATION,
    PlanApplicability, Planner, PlannerInput,
};
use manyfw_core::docker::{
    self, ContainerAddress, ContainerInstance, ContainerObservation, DockerFirewallMode,
    FieldProvenance, HostBinding, IpFamily, LifecycleState, LogicalIdentity, NetworkBridge,
    NetworkDiscovery, NetworkMode, NetworkObservation, ObservedPublishedEndpoint,
    OperationalStatus, PublicationMechanism, TransportProtocol,
};
use manyfw_core::host::{
    AddressScope, InterfaceAddress, InterfaceState, IpFamily as HostFamily, NetworkInterface,
    NetworkRoute, RouteType,
};
use manyfw_test_harness::docker_forward::{self, ProvedFacts, V2Allow};
use std::net::IpAddr;

const CAPTURED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../manyfw-cli/src/nft_apply/fixtures/conflicts/captured"
);

struct Mode {
    name: &'static str,
    firewall_mode: DockerFirewallMode,
}

const MODES: [Mode; 2] = [
    Mode {
        name: "docker-iptables-published",
        firewall_mode: DockerFirewallMode::Iptables,
    },
    Mode {
        name: "docker-nftables-published",
        firewall_mode: DockerFirewallMode::NativeNftables,
    },
];

fn read(mode: &Mode, suffix: &str) -> Vec<u8> {
    std::fs::read(format!("{CAPTURED}/{}-{suffix}", mode.name)).unwrap()
}

/// The capture's published service: host 18081 -> 172.17.0.2:8080 on the
/// default bridge network (docker0, gateway 172.17.0.1/16).
const HOST_PORT: u16 = 18081;
const CONTAINER_PORT: u16 = 8080;
const TARGET: &str = "172.17.0.2";

/// The native-mode capture holds the iptables-nft tables an earlier
/// iptables-mode run left behind, whose `filter FORWARD` has a drop policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leftovers {
    Keep,
    /// The KVM suite's native-mode test baseline (`lib/docker-forward.sh`
    /// sets the leftover FORWARD policies to ACCEPT for those scenarios).
    AcceptPolicy,
}

fn captured_backend(
    mode: &Mode,
    leftovers: Leftovers,
) -> (BackendCapabilityObservation, serde_json::Value) {
    let versions = String::from_utf8(read(mode, "save-versions.txt")).unwrap();
    let version = |program: &str| {
        versions
            .lines()
            .find(|line| line.starts_with(&format!("{program}-save ")))
            .map(|line| line.replacen("-save", "", 1).into_bytes())
            .unwrap()
    };
    let legacy = |family: &str| {
        let names = String::from_utf8(read(mode, &format!("legacy-tables-{family}.txt"))).unwrap();
        Some(names.lines().map(str::to_owned).collect::<Vec<_>>())
    };
    let mut listing = read(mode, "ruleset.json");
    let mut saves = [
        read(mode, "iptables-save-v4.txt"),
        read(mode, "ip6tables-save-v6.txt"),
    ];
    if leftovers == Leftovers::AcceptPolicy {
        let mut document: serde_json::Value = serde_json::from_slice(&listing).unwrap();
        for entry in document["nftables"].as_array_mut().unwrap() {
            if let Some(chain) = entry
                .get_mut("chain")
                .filter(|chain| chain["table"] == "filter" && chain["name"] == "FORWARD")
            {
                chain["policy"] = serde_json::json!("accept");
            }
        }
        listing = serde_json::to_vec(&document).unwrap();
        for save in &mut saves {
            *save = String::from_utf8(save.clone())
                .unwrap()
                .replace(":FORWARD DROP", ":FORWARD ACCEPT")
                .into_bytes();
        }
    }
    let [save_v4, save_v6] = saves;
    let captured = manyfw_linux::CapturedFirewall {
        outputs: [
            ("nft", listing.clone()),
            (
                "nft --version",
                b"nftables v1.1.3 (Commodore Bullmoose #4)".to_vec(),
            ),
            ("iptables-save", save_v4),
            ("ip6tables-save", save_v6),
            ("iptables", version("iptables")),
            ("ip6tables", version("ip6tables")),
            ("kernel", b"6.8.0".to_vec()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
        legacy_tables: [legacy("v4"), legacy("v6")],
        ..Default::default()
    };
    let backend = manyfw_linux::observe_captured_firewall(&captured)
        .capability_observations()
        .into_iter()
        .find(|candidate| candidate.observation.backend == BackendKind::Nftables)
        .unwrap();
    (backend, serde_json::from_slice(&listing).unwrap())
}

/// The ManyFW chains of the capture's `inet manyfw` table.
fn owned_chains(listing: &serde_json::Value) -> std::collections::BTreeSet<String> {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .filter(|chain| chain["family"] == "inet" && chain["table"] == "manyfw")
        .map(|chain| chain["name"].as_str().unwrap().to_owned())
        .collect()
}

/// Docker's DNAT of the publication, located as the producer locates it.
fn verified_dnat(
    mode: &Mode,
    listing: &serde_json::Value,
) -> Vec<manyfw_core::backend::VerifiedDnat> {
    let mapping = manyfw_linux::DockerNatMapping {
        link_local_to_input: false,
        host_address: None,
        host_port: HOST_PORT,
        protocol: TransportProtocol::Tcp,
        container_port: CONTAINER_PORT,
        source_subnets: vec!["198.18.51.2/32".parse().unwrap()],
        targets: vec![TARGET.parse().unwrap()],
        own_bridge: None,
    };
    let native = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .find(|rule| {
            rule["table"] == "docker-bridges"
                && rule["expr"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|expression| expression["dnat"]["addr"] == TARGET)
        });
    let saved = String::from_utf8(read(mode, "iptables-save-v4.txt")).unwrap();
    let evidence = match native {
        Some(rule) => manyfw_linux::DockerNatEvidence::NftRules(vec![rule.clone()]),
        None => manyfw_linux::DockerNatEvidence::IptablesSaveRules {
            program: "iptables-save".into(),
            rules: vec![
                saved
                    .lines()
                    .find(|line| line.contains("-A DOCKER ") && line.contains("-j DNAT"))
                    .unwrap()
                    .to_owned(),
            ],
        },
    };
    manyfw_linux::docker_dnat_identity(listing, &saved, &mapping, &evidence).unwrap()
}

/// The `manyfw discover` snapshot of the capture's host: the published
/// container, Docker's networks, and the host's links, addresses, and local
/// routes.
fn snapshot(mode: &Mode) -> manyfw_core::snapshot::ObservationSnapshot {
    let mut docker = manyfw_core::fixtures::docker_result();
    docker.firewall_mode = mode.firewall_mode;
    let target = ContainerAddress {
        network: "bridge".into(),
        address: TARGET.parse().unwrap(),
        provenance: FieldProvenance::DockerInspection,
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
            container_addresses: vec![target],
            protocol: TransportProtocol::Tcp,
            family: IpFamily::Ipv4,
            network_mode: NetworkMode::Bridge,
            mechanism: PublicationMechanism::Nat,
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
    let links: serde_json::Value = serde_json::from_slice(&read(mode, "addresses.json")).unwrap();
    for link in links.as_array().unwrap() {
        let index = link["ifindex"].as_u64().unwrap() as u32;
        let name = link["ifname"].as_str().unwrap().to_owned();
        host.interfaces.records.push(NetworkInterface {
            master: None,
            index,
            name: name.clone(),
            administrative_state: InterfaceState::Up,
            operational_state: InterfaceState::Up,
            kind: (name == "docker0").then(|| "bridge".to_owned()),
        });
        for address in link["addr_info"].as_array().unwrap() {
            let local: IpAddr = address["local"].as_str().unwrap().parse().unwrap();
            let prefix = address["prefixlen"].as_u64().unwrap() as u8;
            host.addresses.records.push(InterfaceAddress {
                interface_index: Some(index),
                interface_name: Some(name.clone()),
                address: local,
                prefix_length: Some(prefix),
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
                interface_name: Some(name.clone()),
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
    manyfw_core::snapshot::ObservationSnapshot::compose(docker, host)
}

fn management_address(snapshot: &manyfw_core::snapshot::ObservationSnapshot) -> IpAddr {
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

fn producer_input(mode: &Mode, facts: impl Fn(&mut ProvedFacts)) -> PlannerInput {
    producer_input_with(mode, Leftovers::AcceptPolicy, facts)
}

fn producer_input_with(
    mode: &Mode,
    leftovers: Leftovers,
    facts: impl Fn(&mut ProvedFacts),
) -> PlannerInput {
    // Iptables mode's xtables tables are Docker's own, never leftovers.
    let leftovers = if mode.firewall_mode == DockerFirewallMode::Iptables {
        Leftovers::Keep
    } else {
        leftovers
    };
    let (mut backend, listing) = captured_backend(mode, leftovers);
    let mut proved = ProvedFacts {
        owned_chains: owned_chains(&listing),
        forward_probe: true,
        v2_probe: true,
        verified_dnat: verified_dnat(mode, &listing),
    };
    facts(&mut proved);
    docker_forward::project_proved_facts(&mut backend, &proved);
    let snapshot = snapshot(mode);
    let policy = docker_forward::policy(
        "issue51-web",
        "198.18.51.2/32".parse().unwrap(),
        CONTAINER_PORT,
        Some(V2Allow {
            management_source: "10.0.2.2/32".parse().unwrap(),
            management_address: management_address(&snapshot),
        }),
    );
    PlannerInput {
        policy,
        observation: snapshot,
        backend,
    }
}

#[test]
fn v2_allow_producer_inputs_are_applicable_in_both_docker_modes() {
    for mode in &MODES {
        let input = producer_input(mode, |_| {});
        let plan = Planner::plan(&input);
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{}: {:#?}",
            mode.name,
            plan.unknowns
        );
        // Unrelated limitations stay; only the ownership one is lifted.
        assert!(
            !input
                .backend
                .observation
                .limitations
                .iter()
                .any(|limitation| limitation == NFTABLES_OWNERSHIP_LIMITATION),
            "{}",
            mode.name
        );
        manyfw_core::transaction::TransactionPlan::from_planner_input(
            &input,
            "mfw-test".into(),
            "manyfw-test".into(),
            "fingerprint".into(),
            60,
        )
        .unwrap_or_else(|error| panic!("{}: {error}", mode.name));
    }
}

#[test]
fn v2_allow_producer_inputs_need_every_proved_fact() {
    for mode in &MODES {
        // Without the v2 probe: interface matching unknown, the ownership
        // limitation kept, no verified DNAT.
        let unproved = producer_input(mode, |facts| facts.v2_probe = false);
        assert_eq!(
            unproved.backend.capabilities.interface_matching,
            CapabilityState::Unknown,
            "{}",
            mode.name
        );
        assert!(matches!(
            Planner::plan(&unproved).applicability,
            PlanApplicability::Blocked { .. }
        ));
        // Without a verified owned table the ownership limitation stays.
        let unowned = producer_input(mode, |facts| facts.owned_chains.clear());
        assert!(
            unowned
                .backend
                .observation
                .limitations
                .iter()
                .any(|limitation| limitation == NFTABLES_OWNERSHIP_LIMITATION)
        );
        assert!(matches!(
            Planner::plan(&unowned).applicability,
            PlanApplicability::Blocked { .. }
        ));
        // Without the located DNAT, Docker's translation is not the expected
        // rewrite: the allow is refused.
        let unlocated = producer_input(mode, |facts| facts.verified_dnat.clear());
        assert!(matches!(
            Planner::plan(&unlocated).applicability,
            PlanApplicability::Blocked { .. }
        ));
    }
}

#[test]
fn a_leftover_iptables_forward_drop_policy_still_refuses_the_native_allow() {
    // The native capture's host ran Docker's iptables mode before: its
    // iptables-nft `filter FORWARD` chain keeps a drop policy, which drops
    // the allowed traffic after ManyFW's accept. That is a real conflict.
    let input = producer_input_with(&MODES[1], Leftovers::Keep, |_| {});
    let PlanApplicability::Blocked { reasons } = Planner::plan(&input).applicability else {
        panic!("a leftover FORWARD drop policy must refuse the allow");
    };
    assert_eq!(reasons.len(), 1, "{reasons:#?}");
    assert!(
        format!("{reasons:?}").contains("foreign drop policy table filter chain FORWARD"),
        "{reasons:#?}"
    );
}

#[test]
fn v1_plans_keep_the_hook_priority_gates() {
    // The relaxation is for fully observed schema v2 plans only.
    let mut input = producer_input(&MODES[0], |_| {});
    input.policy = docker_forward::policy(
        "issue51-web",
        "198.18.51.2/32".parse().unwrap(),
        CONTAINER_PORT,
        None,
    );
    input.policy.default_action = manyfw_core::Action::Deny;
    let plan = Planner::plan(&input);
    assert!(
        format!("{:?}", plan.applicability).contains("conflicting priorities observed"),
        "{:?}",
        plan.applicability
    );
    // A v2 plan whose ruleset is only a flat projection keeps them too.
    let mut flat = producer_input(&MODES[0], |_| {});
    flat.backend
        .observation
        .ruleset
        .as_mut()
        .unwrap()
        .statements_observed = false;
    let plan = Planner::plan(&flat);
    assert!(
        format!("{:?}", plan.applicability).contains("conflicting priorities observed"),
        "{:?}",
        plan.applicability
    );
}

/// #65 stage-2 re-audit: an unreadable statement keeps both gates, also for
/// a deny-only plan (v2 deny default, no allow), which has no allow for the
/// conflict analysis to analyse at all.
#[test]
fn an_unreadable_rule_keeps_the_gates_for_a_deny_only_v2_plan() {
    for mode in &MODES {
        let mut input = producer_input(mode, |_| {});
        input
            .policy
            .rules
            .retain(|rule| rule.action != manyfw_core::Action::Allow);
        input.policy.rules.push(manyfw_core::Rule {
            id: "issue65-deny-telnet".into(),
            source: manyfw_core::Selector::Cidr("198.18.51.0/24".parse().unwrap()),
            destination: manyfw_core::Selector::Host("self".into()),
            protocol: manyfw_core::Protocol::Tcp,
            ports: manyfw_core::PortScope::Specific(vec![manyfw_core::PortRange {
                start: 23,
                end: 23,
            }]),
            action: manyfw_core::Action::Deny,
            priority: 20,
        });
        assert_eq!(input.policy.default_action, manyfw_core::Action::Deny);
        assert!(
            input
                .policy
                .rules
                .iter()
                .all(|rule| rule.action != manyfw_core::Action::Allow)
        );
        let plan = Planner::plan(&input);
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{}: {:#?}",
            mode.name,
            plan.unknowns
        );
        // The same capture plus one rule whose expression list is
        // unreadable, parsed as the live listing would be: the ruleset is no
        // longer fully read, and the gates apply.
        let mut ruleset = input.backend.observation.ruleset.clone().unwrap();
        assert!(ruleset.fully_read(), "{}", mode.name);
        let chain = ruleset
            .chains
            .iter()
            .position(|chain| {
                chain
                    .base
                    .as_ref()
                    .is_some_and(|base| base.hook == manyfw_core::backend::Hook::Prerouting)
            })
            .unwrap();
        let (family, table, name) = (
            ruleset.chains[chain].family.clone(),
            ruleset.chains[chain].table.clone(),
            ruleset.chains[chain].name.clone(),
        );
        let unreadable = manyfw_linux::nft_foreign_ruleset(
            &serde_json::json!({"nftables":[
                {"chain":{"family":family,"table":table,"name":name}},
                {"rule":{"family":family,"table":table,"chain":name,"handle":9999,"expr":{"not":"a list"}}}
            ]}),
            &manyfw_linux::IptablesNftDumps::default(),
        );
        ruleset.chains[chain]
            .rules
            .extend(unreadable.chains[0].rules.iter().cloned());
        assert!(!ruleset.fully_read());
        assert_eq!(ruleset.unreadable_statements().len(), 1, "{}", mode.name);
        input.backend.observation.ruleset = Some(ruleset);
        let plan = Planner::plan(&input);
        assert!(
            format!("{:?}", plan.applicability).contains("conflicting priorities observed"),
            "{}: {:?}",
            mode.name,
            plan.applicability
        );
    }
}

/// #65 stage-2 third audit: the drop-only carve-out from the chain-ordering
/// gates is schema v1's. A schema v2 plan with an allow default and explicit
/// Docker drops (the shape the carve-out matches) keeps the gates once its
/// ruleset holds an unreadable statement; the same v1 plan keeps its
/// historical carve-out.
#[test]
fn an_unreadable_rule_keeps_the_gates_for_a_v2_allow_default_drop_plan() {
    for mode in &MODES {
        let mut input = producer_input(mode, |_| {});
        input.policy = manyfw_test_harness::docker_forward::policy(
            "issue51-web",
            "198.18.51.2/32".parse().unwrap(),
            CONTAINER_PORT,
            None,
        );
        assert_eq!(input.policy.default_action, manyfw_core::Action::Allow);
        // Published on the scenario's host address, as the verified drop
        // plan requires.
        let mut docker = input.observation.docker();
        docker.containers[0].observed_endpoints[0].host.address =
            Some("198.18.51.1".parse().unwrap());
        input.observation =
            manyfw_core::snapshot::ObservationSnapshot::compose(docker, input.observation.host());
        // The same unreadable rule as the deny-only case, in a prerouting
        // base chain of the capture.
        let mut ruleset = input.backend.observation.ruleset.clone().unwrap();
        assert!(ruleset.fully_read(), "{}", mode.name);
        let chain = ruleset
            .chains
            .iter()
            .position(|chain| {
                chain
                    .base
                    .as_ref()
                    .is_some_and(|base| base.hook == manyfw_core::backend::Hook::Prerouting)
            })
            .unwrap();
        let (family, table, name) = (
            ruleset.chains[chain].family.clone(),
            ruleset.chains[chain].table.clone(),
            ruleset.chains[chain].name.clone(),
        );
        let unreadable = manyfw_linux::nft_foreign_ruleset(
            &serde_json::json!({"nftables":[
                {"chain":{"family":family,"table":table,"name":name}},
                {"rule":{"family":family,"table":table,"chain":name,"handle":9999,"expr":{"not":"a list"}}}
            ]}),
            &manyfw_linux::IptablesNftDumps::default(),
        );
        ruleset.chains[chain]
            .rules
            .extend(unreadable.chains[0].rules.iter().cloned());
        assert!(!ruleset.fully_read());
        input.backend.observation.ruleset = Some(ruleset);
        // Schema v1: the historical carve-out still skips the ordering gates.
        let v1 = Planner::plan(&input);
        assert!(
            !format!("{:?}", v1.applicability).contains("conflicting priorities observed"),
            "{}: {:?}",
            mode.name,
            v1.applicability
        );
        // Schema v2, the same policy: the gates apply.
        input.policy.version = 2;
        let v2 = Planner::plan(&input);
        assert!(
            format!("{:?}", v2.applicability).contains("conflicting priorities observed"),
            "{}: {:?}",
            mode.name,
            v2.applicability
        );
    }
}

/// #65 stage-2 Opus audit, wildcard allows: the captured hosts publish on
/// every address (`-p 18081:8080`), and Docker's DNAT excludes the target
/// network's bridge (`! -i docker0`, `iifname != "docker0"`). The v2 allow
/// excludes the same ingress, so its domain is the DNAT's.
#[test]
fn the_v2_allow_excludes_the_ingress_its_dnat_excludes_in_both_modes() {
    for mode in &MODES {
        let input = producer_input(mode, |_| {});
        let plan = Planner::plan(&input);
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{}: {:#?}",
            mode.name,
            plan.unknowns
        );
        let excluded = plan
            .operations
            .iter()
            .filter_map(|operation| match operation {
                manyfw_core::backend::PlanOperation::EnsureRule {
                    path: manyfw_core::backend::PacketPath::Forward,
                    action: manyfw_core::Action::Allow,
                    excluded_source_interfaces,
                    ..
                } => Some(excluded_source_interfaces.as_slice().to_vec()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(excluded, [vec!["docker0".to_owned()]], "{}", mode.name);
    }
}

/// An allow whose source interfaces are all excluded by the publication's
/// DNAT admits nothing: the planner refuses it.
#[test]
fn an_allow_from_only_the_excluded_bridge_is_refused() {
    for mode in &MODES {
        let mut input = producer_input(mode, |_| {});
        input.policy.zones.insert(
            "containers".into(),
            manyfw_core::Zone {
                interfaces: vec![manyfw_core::InterfaceSelector::Exact("docker0".into())],
                subnets: Vec::new(),
            },
        );
        for rule in &mut input.policy.rules {
            if rule.id == "issue65-published-docker-allow" {
                rule.source = manyfw_core::Selector::Zone("containers".into());
            }
        }
        let plan = Planner::plan(&input);
        assert!(
            format!("{:?}", plan.applicability)
                .contains("every source interface it names is excluded by the publication's DNAT"),
            "{}: {:?}",
            mode.name,
            plan.applicability
        );
    }
}

/// #65 stage-2 re-audit, relaxed by the owner decision of 2026-12-09 (stage
/// 6, tier 2): an unidentified container (no ManyFW label, no Compose
/// service), which makes Docker's discovery Partial for that reason alone,
/// no longer blocks a v2 plan that reads publications, addresses and
/// networks (it counts as an anonymous identity of its own); every other gap
/// of the discovery still does. The KVM harness still labels its peer so its
/// guest is fully identified. The outcome comes from Docker discovery itself.
#[test]
fn an_unidentified_container_alone_no_longer_blocks_a_v2_plan() {
    use manyfw_core::docker::{
        ContainerList, ContainerRecord, DockerDiscovery, DockerTransport, IdentityLabels,
        Limitation, TransportError,
    };
    struct Stray;
    impl DockerTransport for Stray {
        fn list_containers(&self) -> Result<ContainerList, TransportError> {
            Ok(ContainerList {
                collected_at: 10,
                containers: vec![ContainerRecord {
                    netns: None,
                    netns_gap: None,
                    names: Vec::new(),
                    network_addresses: Vec::new(),
                    id: "stray-1".into(),
                    labels: IdentityLabels::default(),
                    state: "running".into(),
                    network_mode: "bridge".into(),
                    configured_ports: Vec::new(),
                    bindings: Vec::new(),
                    observed_at: 10,
                }],
                inspection_failures: Vec::new(),
                inspected_at: Some(10),
            })
        }
        fn list_networks(
            &self,
        ) -> Option<Result<Vec<manyfw_core::docker::NetworkRecord>, TransportError>> {
            Some(Ok(Vec::new()))
        }
    }
    struct Fixed;
    impl manyfw_core::docker::Clock for Fixed {
        fn now(&self) -> u64 {
            10
        }
    }
    let discovered = DockerDiscovery::new(Stray, Fixed).collect();
    assert_ne!(
        discovered.outcome,
        manyfw_core::docker::CollectionOutcome::Complete
    );
    assert!(
        discovered
            .limitations
            .contains(&Limitation::IdentityUnresolved)
    );
    for mode in &MODES {
        let mut input = producer_input(mode, |_| {});
        assert_eq!(
            Planner::plan(&input).applicability,
            PlanApplicability::Applicable,
            "{}",
            mode.name
        );
        let mut docker = input.observation.docker();
        docker
            .containers
            .extend(discovered.containers.iter().cloned());
        docker.outcome = discovered.outcome;
        docker.completeness = discovered.completeness;
        docker
            .limitations
            .extend(discovered.limitations.iter().cloned());
        docker
            .diagnostics
            .extend(discovered.diagnostics.iter().cloned());
        let compose = |docker: &manyfw_core::docker::DockerDiscoveryResult,
                       input: &PlannerInput| {
            manyfw_core::snapshot::ObservationSnapshot::compose(
                docker.clone(),
                input.observation.host(),
            )
        };
        // The identity gap alone: the plan is as applicable as without it.
        let mut identity_gap = input.clone();
        identity_gap.observation = compose(&docker, &input);
        assert_eq!(
            Planner::plan(&identity_gap).applicability,
            PlanApplicability::Applicable,
            "{}",
            mode.name
        );
        // Any other gap still blocks.
        docker.limitations.push(Limitation::InspectionFailed);
        docker
            .diagnostics
            .push(manyfw_core::docker::DiscoveryDiagnostic {
                code: manyfw_core::docker::DiagnosticCode::InspectionFailed,
                message: "gap".into(),
                instance_id: None,
            });
        input.observation = compose(&docker, &input);
        let plan = Planner::plan(&input);
        assert!(
            format!("{:?}", plan.applicability)
                .contains("Docker observation is incomplete or unavailable"),
            "{}: {:?}",
            mode.name,
            plan.applicability
        );
    }
}

/// #65 stage 3: `output-deny-bundle`'s projection over the same captured
/// Docker hosts (each with Docker's nat OUTPUT chain, so the OUTPUT hook is
/// observed): its input is applicable, plans the deny on OUTPUT only, and
/// carries the DNS warning a local stub resolver calls for.
#[test]
fn output_deny_producer_inputs_are_applicable_in_both_docker_modes() {
    use manyfw_core::backend::{OutputService, PacketPath, PlanOperation};
    use manyfw_test_harness::output_deny;
    for mode in &MODES {
        let (mut backend, listing) = captured_backend(mode, Leftovers::Keep);
        docker_forward::project_proved_facts(
            &mut backend,
            &ProvedFacts {
                owned_chains: owned_chains(&listing),
                forward_probe: true,
                v2_probe: true,
                verified_dnat: Vec::new(),
            },
        );
        let mut observation = snapshot(mode);
        let mut host = observation.host();
        host.resolvers = manyfw_core::host::ResolverObservation::Nameservers(vec![
            "127.0.0.53".parse().unwrap(),
        ]);
        observation =
            manyfw_core::snapshot::ObservationSnapshot::compose(observation.docker(), host);
        let input = PlannerInput {
            policy: output_deny::policy("198.18.51.2/32".parse().unwrap(), &[53, 18090]),
            observation,
            backend,
        };
        let plan = Planner::plan(&input);
        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "{}: {:#?}",
            mode.name,
            plan.unknowns
        );
        let rules = plan
            .operations
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::EnsureRule { path, family, .. } => Some((*path, *family)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rules,
            vec![(
                PacketPath::Output,
                manyfw_core::backend::AddressFamily::Ipv4
            )],
            "{}",
            mode.name
        );
        assert_eq!(plan.output_warnings.len(), 1, "{}", mode.name);
        assert_eq!(plan.output_warnings[0].rule_id, output_deny::RULE_ID);
        assert_eq!(plan.output_warnings[0].service, OutputService::Dns);
        manyfw_core::transaction::TransactionPlan::from_planner_input(
            &input,
            "mfw-test".into(),
            "manyfw-test".into(),
            "fingerprint".into(),
            60,
        )
        .unwrap_or_else(|error| panic!("{}: {error}", mode.name));
    }
}
