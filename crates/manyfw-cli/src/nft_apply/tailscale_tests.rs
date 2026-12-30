//! A Tailscale (iptables mode) and Docker (iptables backend) host, reduced
//! from a real capture (`fixtures/conflicts/`, see the README there): what
//! plans on it, and what still refuses. No test reads or writes a firewall.

use super::*;
use crate::observe::tests::Fake;
use manyfw_core::docker::{
    BindingRecord, Clock, ContainerAddressRecord, ContainerList, ContainerRecord, DockerDiscovery,
    DockerDiscoveryResult, DockerFirewallMode, DockerTransport, IdentityLabels, NetworkRecord,
    TransportError,
};
use manyfw_core::host::{
    AddressScope, HostNetworkObservation, InterfaceAddress, InterfaceState, IpFamily,
    NetworkInterface, NetworkRoute, NonlocalBind, NonlocalBindObservation, RouteType,
};
use manyfw_linux::CapturedFirewall;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

const RULESET: &str = include_str!("fixtures/conflicts/tailscale-docker-ruleset.json");
const SAVE_V4: &str = include_str!("fixtures/conflicts/tailscale-docker-iptables-save-v4.txt");
const SAVE_V6: &str = include_str!("fixtures/conflicts/tailscale-docker-ip6tables-save-v6.txt");
const ADDRESSES: &str = include_str!("fixtures/conflicts/tailscale-docker-addresses.json");

/// The host's policy: everything from the tailnet, Tailscale's port from the
/// Internet. The TCP ports leave the published ones (8201 to 8203) out.
const POLICY: &str = r#"version = 2
default_action = "deny"

[zones.tailnet]
interfaces = ["tailscale0"]

[zones.wan]
interfaces = ["ens3"]

[[rules]]
id = "tailnet-host-tcp"
source = "zone:tailnet"
destination = "host:self"
protocol = "tcp"
ports = ["1-8200", "8204-65535"]
action = "allow"
priority = 10

[[rules]]
id = "tailnet-host-udp"
source = "zone:tailnet"
destination = "host:self"
protocol = "udp"
ports = ["1-65535"]
action = "allow"
priority = 20

[[rules]]
id = "tailscale-direct"
source = "zone:wan"
destination = "host:self"
protocol = "udp"
ports = [41641]
action = "allow"
priority = 30
"#;

/// Further rules such a host wants.
const MORE_RULES: &str = r#"
[zones.tailnet4]
interfaces = ["tailscale0"]
subnets = ["100.64.0.0/10"]

[[rules]]
id = "container-ssh"
source = "docker:agent"
destination = "host:self"
protocol = "tcp"
ports = [22]
action = "allow"
priority = 40

[[rules]]
id = "tailnet-published"
source = "zone:tailnet4"
destination = "docker:api"
protocol = "tcp"
ports = [8203]
action = "allow"
priority = 50

[[rules]]
id = "tailnet-web"
source = "zone:tailnet4"
destination = "docker:web"
protocol = "tcp"
ports = [8201]
action = "allow"
priority = 55

[[rules]]
id = "tailnet-exit6"
source = "zone:tailnet"
destination = "cidr:::/0"
protocol = "tcp"
ports = ["1-65535"]
action = "allow"
priority = 60
"#;

const APP_BRIDGE: &str = "br-0a1b2c3d4e5f";
const DATA_BRIDGE: &str = "br-1a2b3c4d5e6f";

/// The containers of the `app` bridge reach this host's SSH and, through
/// Docker's userland proxy, a port published by a container on their bridge.
const APP_ZONE: &str = r#"
[zones.app]
interfaces = ["br-0a1b2c3d4e5f"]
subnets = ["172.18.0.0/16"]

[[rules]]
id = "app-host"
source = "zone:app"
destination = "host:self"
protocol = "tcp"
ports = [22, 8201]
action = "allow"
priority = 70
"#;

/// The fixture's interfaces: index, name, and `(address, prefix length)`.
type Link = (u32, String, Vec<(IpAddr, u8)>);

fn links() -> Vec<Link> {
    let links: Vec<Value> = serde_json::from_str(ADDRESSES).unwrap();
    links
        .iter()
        .map(|link| {
            let addresses = link["addr_info"].as_array().unwrap().iter().map(|info| {
                (
                    info["local"].as_str().unwrap().parse().unwrap(),
                    info["prefixlen"].as_u64().unwrap() as u8,
                )
            });
            (
                link["ifindex"].as_u64().unwrap() as u32,
                link["ifname"].as_str().unwrap().to_owned(),
                addresses.collect(),
            )
        })
        .collect()
}

fn local_routes(ipv4: bool) -> Vec<u8> {
    let routes: Vec<Value> = links()
        .into_iter()
        .flat_map(|(_, _, addresses)| addresses)
        .filter(|(address, _)| address.is_ipv4() == ipv4)
        .map(|(address, _)| serde_json::json!({"type": "local", "dst": address.to_string()}))
        .collect();
    serde_json::to_vec(&routes).unwrap()
}

/// The IPv6 gateways of the dual-stack bridges.
const BRIDGES_V6: [(&str, &str, &str); 2] = [
    (APP_BRIDGE, "fd00:18::1", "fd00:18::/64"),
    (DATA_BRIDGE, "fd00:19::1", "fd00:19::/64"),
];

/// Another manager's uplink guard: traffic arriving on `uplinks` is dropped
/// before routing, but for replies and Tailscale's port.
fn add_uplink_guard(listing: &mut Value, uplinks: &[&str]) {
    let matching = |left: Value, right: Value| serde_json::json!({"match": {"op": "==", "left": left, "right": right}});
    let rule = |handle: u64, chain: &str, expr: Vec<Value>| {
        serde_json::json!({"rule": {"family": "inet", "table": "uplink_guard",
            "chain": chain, "handle": handle, "expr": expr}})
    };
    let accept = serde_json::json!({"accept": null});
    let entries = listing["nftables"].as_array_mut().unwrap();
    entries.extend([
        serde_json::json!({"table": {"family": "inet", "name": "uplink_guard", "handle": 30}}),
        serde_json::json!({"chain": {"family": "inet", "table": "uplink_guard",
            "name": "prerouting", "handle": 1, "type": "filter", "hook": "prerouting",
            "prio": -150, "policy": "accept"}}),
        serde_json::json!({"chain": {"family": "inet", "table": "uplink_guard",
            "name": "wan", "handle": 2}}),
        rule(
            3,
            "prerouting",
            vec![
                matching(
                    serde_json::json!({"meta": {"key": "iifname"}}),
                    serde_json::json!({"set": uplinks}),
                ),
                serde_json::json!({"jump": {"target": "wan"}}),
            ],
        ),
        rule(
            4,
            "wan",
            vec![
                serde_json::json!({"match": {"op": "in", "left": {"ct": {"key": "state"}},
                    "right": ["established", "related"]}}),
                accept.clone(),
            ],
        ),
        rule(
            5,
            "wan",
            vec![
                matching(
                    serde_json::json!({"payload": {"protocol": "udp", "field": "dport"}}),
                    serde_json::json!(41641),
                ),
                accept,
            ],
        ),
        rule(6, "wan", vec![serde_json::json!({"drop": null})]),
    ]);
}

/// A host to plan on: what its frontend dumps say, the uplink guard's
/// interface names if it has one, and the link kind of `tailscale0`.
struct Host {
    v4: String,
    v6: String,
    guard: Option<&'static [&'static str]>,
    tunnel_kind: Option<&'static str>,
    /// The listing, when it differs from the captured one.
    listing: Option<Value>,
    /// The link kind and master of the `app` bridge.
    app_link: (Option<&'static str>, Option<u32>),
    /// Whether `app` and `data` are dual-stack, `web`'s addresses on both
    /// included ([`dual_stack`]).
    ipv6: bool,
}

/// The host as captured.
fn as_captured() -> Host {
    Host {
        v4: SAVE_V4.into(),
        v6: SAVE_V6.into(),
        guard: None,
        tunnel_kind: Some("tun"),
        listing: None,
        app_link: (Some("bridge"), None),
        ipv6: false,
    }
}

fn guarded(uplinks: &'static [&'static str]) -> Host {
    Host {
        guard: Some(uplinks),
        ..as_captured()
    }
}

impl Host {
    fn captured(&self) -> CapturedFirewall {
        let mut listing: Value = self
            .listing
            .clone()
            .unwrap_or_else(|| serde_json::from_str(RULESET).unwrap());
        if let Some(uplinks) = self.guard {
            add_uplink_guard(&mut listing, uplinks);
        }
        let version = |program: &str| format!("{program} v1.8.11 (nf_tables)").into_bytes();
        CapturedFirewall {
            outputs: [
                ("nft", serde_json::to_vec(&listing).unwrap()),
                (
                    "nft --version",
                    b"nftables v1.1.6 (Commodore Bullmoose #7)".to_vec(),
                ),
                ("iptables-save", self.v4.clone().into_bytes()),
                ("ip6tables-save", self.v6.clone().into_bytes()),
                ("iptables", version("iptables")),
                ("ip6tables", version("ip6tables")),
                ("kernel", b"7.0.0".to_vec()),
                ("ip -j address show", self.addresses()),
                ("ip -j route show table local", local_routes(true)),
                ("ip -j -6 route show table local", self.local_routes_v6()),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
            legacy_tables: [Some(Vec::new()), Some(Vec::new())],
            ..Default::default()
        }
    }

    fn addresses(&self) -> Vec<u8> {
        let mut links: Value = serde_json::from_str(ADDRESSES).unwrap();
        for link in links.as_array_mut().unwrap() {
            for (bridge, gateway, _) in BRIDGES_V6 {
                if self.ipv6 && link["ifname"] == bridge {
                    link["addr_info"]
                        .as_array_mut()
                        .unwrap()
                        .push(serde_json::json!(
                            {"family": "inet6", "local": gateway, "prefixlen": 64}
                        ));
                }
            }
        }
        serde_json::to_vec(&links).unwrap()
    }

    fn local_routes_v6(&self) -> Vec<u8> {
        let mut routes: Value = serde_json::from_slice(&local_routes(false)).unwrap();
        for (_, gateway, _) in BRIDGES_V6 {
            if self.ipv6 {
                routes
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"type": "local", "dst": gateway}));
            }
        }
        serde_json::to_vec(&routes).unwrap()
    }

    fn observation(&self) -> HostNetworkObservation {
        let mut observation = host();
        for link in &mut observation.interfaces.records {
            if link.name == "tailscale0" {
                link.kind = self.tunnel_kind.map(str::to_owned);
            }
            if link.name == APP_BRIDGE {
                link.kind = self.app_link.0.map(str::to_owned);
                link.master = self.app_link.1;
            }
        }
        for (bridge, gateway, _) in BRIDGES_V6 {
            if self.ipv6 {
                let link = observation
                    .interfaces
                    .records
                    .iter()
                    .find(|link| link.name == bridge)
                    .unwrap();
                observation.addresses.records.push(InterfaceAddress {
                    interface_index: Some(link.index),
                    interface_name: Some(bridge.to_owned()),
                    address: gateway.parse().unwrap(),
                    prefix_length: Some(64),
                    scope: AddressScope::Global,
                });
            }
        }
        observation
    }

    fn docker(&self) -> DockerDiscoveryResult {
        if self.ipv6 {
            docker_of(&[("app", "fd00:18::2"), ("data", "fd00:19::2")])
        } else {
            docker()
        }
    }

    fn fake(&self) -> Fake {
        let mut fake = Fake::new(self.captured());
        fake.docker = self.docker();
        fake.host = self.observation();
        fake
    }

    fn refusals(&self, text: &str) -> Vec<String> {
        let policy = manyfw_core::parse_and_normalize(text).unwrap().policy;
        crate::observe::plan_policy(&self.fake(), policy)
            .unwrap()
            .refusal_reasons()
    }

    /// Plans `text`, binds its transaction, and admits it on the live state
    /// as Apply and as the boot restore do.
    fn admit(&self, text: &str) {
        let policy = manyfw_core::parse_and_normalize(text).unwrap().policy;
        assert_eq!(self.refusals(text), Vec::<String>::new());
        let bytes = crate::policy_bundle_bytes(&self.fake(), policy).unwrap();
        let (bundle, binding) = crate::parse_apply_bundle(&bytes).unwrap();
        let plan =
            crate::bound_transaction_plan(&bundle, &binding, "mfw-co".into(), "fp".into(), 60)
                .unwrap();
        plan.validate_for_execution().unwrap();

        self.admit_live(&plan).unwrap();
        self.admit_restore(&plan, &self.captured()).unwrap();
        self.revalidate(&bundle, &plan).unwrap();
    }

    /// What the conflict analysis knows of this host: its local sources and
    /// local delivery, with the links that keep their ingress.
    fn delivery(
        &self,
    ) -> (
        manyfw_core::backend::LocalSources,
        manyfw_core::backend::LocalSources,
    ) {
        let mut local: Vec<ipnet::IpNet> = links()
            .into_iter()
            .flat_map(|(_, _, addresses)| addresses)
            .map(|(address, _)| ipnet::IpNet::from(address))
            .collect();
        let sources = manyfw_core::backend::LocalSources::from(local.clone());
        for family in [
            manyfw_core::backend::AddressFamily::Ipv4,
            manyfw_core::backend::AddressFamily::Ipv6,
        ] {
            local.extend(manyfw_core::backend::always_local_delivery(family));
        }
        let delivery = manyfw_core::backend::LocalSources {
            fixed_ingress: manyfw_core::backend::fixed_ingress_interfaces(
                &self.observation().interfaces.records,
            ),
            ..local.into()
        };
        (sources, delivery)
    }

    /// Apply's admission of `plan` on this host's live rules.
    fn admit_live(&self, plan: &TransactionPlan) -> Result<(), String> {
        let captured = self.captured();
        let operations = operations_of(plan);
        let (sources, delivery) = self.delivery();
        validate_foreign_rules_with_delivery(
            &captured.listing().unwrap(),
            &operations,
            &captured.legacy(),
            &captured.dumps(),
            Some(sources),
            Some(delivery),
            &verified_on(&operations, &captured),
        )
        .map_err(|error| error.to_string())
    }

    /// The boot restore's judgement of `plan` on `captured`: admitted, with
    /// no allow shadowed.
    fn admit_restore(
        &self,
        plan: &TransactionPlan,
        captured: &CapturedFirewall,
    ) -> Result<(), String> {
        let operations = operations_of(plan);
        let (sources, delivery) = self.delivery();
        let shadowed = judge_foreign_rules_for_restore(
            &captured.listing().unwrap(),
            &operations,
            &captured.legacy(),
            &captured.dumps(),
            Some(sources),
            Some(delivery),
            &verified_on(&operations, captured),
        )
        .map_err(|error| error.to_string())?;
        assert!(shadowed.is_empty(), "{shadowed:?}");
        Ok(())
    }

    /// Live Docker as every revalidation reads it on this host.
    fn live_docker(&self) -> DockerDiscoveryResult {
        crate::observe::locate_publication_targets(self.docker(), &self.captured())
    }

    /// Apply's and the dry run's Docker checks of a reviewed plan, and the
    /// backend's repeat of them on live state.
    fn revalidate(
        &self,
        bundle: &crate::ApplyBundle,
        plan: &TransactionPlan,
    ) -> Result<(), String> {
        let live = self.live_docker();
        crate::revalidate_forward_docker(bundle, &live)?;
        validate_closure_inventory(plan, &live).map_err(|error| error.to_string())?;
        let captured = self.captured();
        validate_forward_docker_targets_with(plan, &live, |mapping| {
            verify_forward_nat(mapping, &captured)
        })
        .map_err(|error| error.to_string())
    }

    /// The reviewed bundle of `text` on this host and its transaction.
    fn reviewed(&self, text: &str) -> (crate::ApplyBundle, TransactionPlan) {
        let policy = manyfw_core::parse_and_normalize(text).unwrap().policy;
        let bytes = crate::policy_bundle_bytes(&self.fake(), policy).unwrap();
        let (bundle, binding) = crate::parse_apply_bundle(&bytes).unwrap();
        let plan =
            crate::bound_transaction_plan(&bundle, &binding, "mfw-co".into(), "fp".into(), 60)
                .unwrap();
        (bundle, plan)
    }
}

fn operations_of(plan: &TransactionPlan) -> Vec<PlanOperation> {
    plan.operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect()
}

/// The verified DNAT identities of the published-service allows.
fn verified_on(
    operations: &[PlanOperation],
    captured: &CapturedFirewall,
) -> Vec<manyfw_core::backend::VerifiedDnat> {
    let mappings: Vec<manyfw_linux::DockerNatMapping> =
        operations.iter().filter_map(allow_nat_mapping).collect();
    let (verified, unverified) = verified_allow_dnat(&mappings, |mapping| {
        manyfw_linux::verify_docker_nat_captured(mapping, captured)
    })
    .unwrap();
    // Rules that hold no Docker NAT, as at boot, verify nothing.
    let loaded = captured.listing().unwrap()["nftables"]
        .as_array()
        .is_some_and(|entries| !entries.is_empty());
    assert!(!loaded || unverified.is_empty(), "{unverified:?}");
    verified
}

/// The host with Docker's translation of port 8201 changed: `to` replaces its
/// target, `after` adds a second rule behind the DNAT rules.
fn translated(to: &str, after: Option<&str>) -> Host {
    let rule = "-j DNAT --to-destination 172.18.0.2:8201";
    let mut v4 = SAVE_V4.replace(rule, &format!("-j DNAT --to-destination {to}"));
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    if let Some(second) = after {
        let last = "-j DNAT --to-destination 172.17.0.2:8203\n";
        v4 = v4.replace(
            last,
            &format!("{last}[0:0] -A DOCKER -p tcp -m tcp --dport 8201 -j DNAT --to-destination {second}\n"),
        );
        let entries = listing["nftables"].as_array_mut().unwrap();
        let position = entries
            .iter()
            .rposition(|entry| {
                entry["rule"]["family"] == "ip"
                    && entry["rule"]["table"] == "nat"
                    && entry["rule"]["chain"] == "DOCKER"
            })
            .unwrap();
        let mut copy = entries[position].clone();
        copy["rule"]["handle"] = 900.into();
        copy["rule"]["expr"] = serde_json::json!([
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 8201}},
            {"xt": {"type": "target", "name": "DNAT"}}
        ]);
        entries.insert(position + 1, copy);
    }
    assert_ne!((v4.as_str(), after), (SAVE_V4, None));
    Host {
        v4,
        listing: Some(listing),
        ..as_captured()
    }
}

#[derive(Clone)]
struct Engine(Vec<ContainerRecord>, Vec<NetworkRecord>);

impl DockerTransport for Engine {
    fn list_containers(&self) -> Result<ContainerList, TransportError> {
        Ok(ContainerList {
            collected_at: 1,
            containers: self.0.clone(),
            inspection_failures: Vec::new(),
            inspected_at: Some(1),
        })
    }

    fn firewall_mode(&self) -> DockerFirewallMode {
        DockerFirewallMode::Iptables
    }

    fn list_networks(&self) -> Option<Result<Vec<NetworkRecord>, TransportError>> {
        Some(Ok(self.1.clone()))
    }
}

struct Now;

impl Clock for Now {
    fn now(&self) -> u64 {
        1
    }
}

/// `(name, (network, address) attachments, published (host address, host
/// port, port))`. The first network is its network mode.
type Container = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static [(&'static str, u16, u16)],
);

/// Docker publishes on `[::]` too, over IPv4-only networks (its userland
/// proxy).
const CONTAINERS: [Container; 4] = [
    (
        "web",
        &[("app", "172.18.0.2"), ("data", "172.19.0.2")],
        &[("0.0.0.0", 8201, 8201), ("::", 8201, 8201)],
    ),
    ("db", &[("app", "172.18.0.3")], &[("127.0.0.1", 8202, 80)]),
    (
        "api",
        &[("bridge", "172.17.0.2")],
        &[("0.0.0.0", 8203, 8203), ("::", 8203, 8203)],
    ),
    ("agent", &[("app", "172.18.0.4")], &[]),
];

fn docker() -> DockerDiscoveryResult {
    docker_of(&[])
}

/// [`CONTAINERS`], `web` also holding `web_v6` `(network, address)`, on
/// networks then dual-stack.
fn docker_of(web_v6: &[(&str, &str)]) -> DockerDiscoveryResult {
    let containers = CONTAINERS
        .iter()
        .enumerate()
        .map(|(index, (name, attachments, published))| {
            let addresses: Vec<ContainerAddressRecord> = attachments
                .iter()
                .copied()
                .chain(web_v6.iter().copied().filter(|_| *name == "web"))
                .map(|(network, address)| ContainerAddressRecord {
                    network: network.into(),
                    address: address.into(),
                })
                .collect();
            ContainerRecord {
                id: format!("{:064x}", index + 1),
                labels: IdentityLabels {
                    manyfw_service_id: Some((*name).into()),
                    ..Default::default()
                },
                state: "running".into(),
                network_mode: attachments[0].0.into(),
                configured_ports: Vec::new(),
                bindings: published
                    .iter()
                    .map(|(host, host_port, container_port)| BindingRecord {
                        host_address: Some((*host).into()),
                        host_port: *host_port,
                        container_port: *container_port,
                        container_addresses: addresses.clone(),
                        protocol: "tcp".into(),
                        mechanism: "unknown".into(),
                    })
                    .collect(),
                observed_at: 1,
                network_addresses: addresses,
                names: vec![(*name).into()],
                netns: None,
                netns_gap: None,
            }
        })
        .collect();
    let network = |name: &str, id: &str, subnet: &str, gateway: &str| NetworkRecord {
        name: name.into(),
        id: format!("{id}{}", "0".repeat(64 - id.len())),
        driver: "bridge".into(),
        bridge_name_option: None,
        ipam: [(subnet, gateway)]
            .into_iter()
            .chain(BRIDGES_V6.iter().filter(|_| !web_v6.is_empty()).filter_map(
                |(bridge, gateway, subnet)| bridge.ends_with(id).then_some((*subnet, *gateway)),
            ))
            .map(|(subnet, gateway)| (Some(subnet.into()), Some(gateway.into())))
            .collect(),
    };
    let networks = vec![
        network("bridge", "f0f0f0f0f0f0", "172.17.0.0/16", "172.17.0.1"),
        network("app", "0a1b2c3d4e5f", "172.18.0.0/16", "172.18.0.1"),
        network("data", "1a2b3c4d5e6f", "172.19.0.0/16", "172.19.0.1"),
    ];
    DockerDiscovery::new(Engine(containers, networks), Now).collect()
}

fn host() -> HostNetworkObservation {
    let mut host = manyfw_core::fixtures::host_observation();
    let family = |address: IpAddr| match address {
        IpAddr::V4(_) => IpFamily::Ipv4,
        IpAddr::V6(_) => IpFamily::Ipv6,
    };
    let route =
        |destination: IpAddr, prefix_length, table, route_type, link: (u32, &str)| NetworkRoute {
            family: family(destination),
            destination,
            prefix_length,
            gateway: None,
            interface_index: Some(link.0),
            interface_name: Some(link.1.to_owned()),
            table: Some(table),
            metric: None,
            route_type,
        };
    for (index, name, addresses) in links() {
        host.interfaces.records.push(NetworkInterface {
            master: None,
            index,
            name: name.clone(),
            administrative_state: InterfaceState::Up,
            operational_state: InterfaceState::Up,
            kind: (name.starts_with("br-") || name == "docker0").then(|| "bridge".to_owned()),
        });
        for (address, length) in addresses {
            host.addresses.records.push(InterfaceAddress {
                interface_index: Some(index),
                interface_name: Some(name.clone()),
                address,
                prefix_length: Some(length),
                scope: AddressScope::Global,
            });
            let full = if address.is_ipv4() { 32 } else { 128 };
            let link = (index, name.as_str());
            host.routes
                .records
                .push(route(address, full, 255, RouteType::Local, link));
            if length < full {
                let network = ipnet::IpNet::new(address, length).unwrap().network();
                host.routes
                    .records
                    .push(route(network, length, 254, RouteType::Unicast, link));
            }
        }
        if name == "ens3" {
            for (destination, gateway) in [("0.0.0.0", "203.0.113.1"), ("::", "fe80::1")] {
                let mut default = route(
                    destination.parse().unwrap(),
                    0,
                    254,
                    RouteType::Unicast,
                    (index, &name),
                );
                default.gateway = Some(gateway.parse().unwrap());
                host.routes.records.push(default);
            }
        }
    }
    host.nonlocal_bind = NonlocalBindObservation {
        ipv4: NonlocalBind::Value("0".into()),
        ipv6: NonlocalBind::Value("0".into()),
    };
    host.forwarding = manyfw_core::host::ForwardingObservation {
        ipv4: NonlocalBind::Value("1".into()),
        ipv6: NonlocalBind::Value("1".into()),
    };
    host
}

/// The nat frontend dumps describe the listing (the packet-mark masquerade
/// included), and Tailscale's two `CONNMARK` rules are proven from theirs.
#[test]
fn the_policy_and_the_further_rules_plan_and_are_admitted_as_captured() {
    as_captured().admit(POLICY);
    as_captured().admit(&format!("{POLICY}{MORE_RULES}"));
}

#[test]
fn any_other_connmark_form_still_refuses_in_either_family() {
    let change = |dump: &str| dump.replace("--nfmask 0xff0000", "--nfmask 0xffff0000");
    for host in [
        Host {
            v4: change(SAVE_V4),
            ..as_captured()
        },
        Host {
            v6: change(SAVE_V6),
            ..as_captured()
        },
    ] {
        let reasons = host.refusals(POLICY);
        assert!(!reasons.is_empty());
        for reason in reasons {
            assert!(
                reason.contains("table mangle") && reason.contains("xt target CONNMARK"),
                "{reason}"
            );
        }
    }
}

/// The guard cannot match what arrives on the tunnel or a Docker bridge, and
/// accepts what the policy takes from the uplink.
#[test]
fn an_uplink_guard_on_wildcard_names_stands_beside_the_policy() {
    let host = guarded(&["en*", "eth*"]);
    host.admit(POLICY);
    host.admit(&format!("{POLICY}{MORE_RULES}"));
}

#[test]
fn a_guard_that_may_drop_an_allow_still_refuses() {
    let refused = |host: Host, text: &str| {
        let reasons = host.refusals(text).join("; ");
        assert!(reasons.contains("chain wan"), "{reasons}");
    };
    // The uplink's SSH is dropped.
    let ssh = format!(
        "{POLICY}\n[[rules]]\nid = \"wan-ssh\"\nsource = \"zone:wan\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 90\n"
    );
    refused(guarded(&["en*", "eth*"]), &ssh);
    // The wildcard takes the tunnel in.
    refused(guarded(&["en*", "tail*"]), POLICY);
    // Before routing, a link that is not seen to be a tunnel may be one a
    // VRF moves traffic onto.
    for tunnel_kind in [None, Some("vrf")] {
        refused(
            Host {
                tunnel_kind,
                ..guarded(&["en*", "eth*"])
            },
            POLICY,
        );
    }
}

/// Every TCP port includes the published ones, which Docker translates away
/// from the host.
#[test]
fn an_allow_over_the_published_ports_is_refused() {
    let all = POLICY.replace(r#"["1-8200", "8204-65535"]"#, r#"["1-65535"]"#);
    let reasons = as_captured().refusals(&all).join("; ");
    for target in ["172.18.0.2 port 8201", "172.17.0.2 port 8203"] {
        let words = format!("it translates the allowed traffic to {target}");
        assert!(reasons.contains(&words), "{words}: {reasons}");
    }
}

/// The host after Docker published port 8201 on the container's other network:
/// every rule of the publication names that address and excludes its bridge.
fn moved() -> Host {
    let rewrite = |rule: &str| {
        if rule.contains("8201") || rule.contains("172.18.0.2") {
            rule.replace("172.18.0.2", "172.19.0.2")
                .replace("br-0a1b2c3d4e5f", "br-1a2b3c4d5e6f")
        } else {
            rule.to_owned()
        }
    };
    let v4 = SAVE_V4
        .split_inclusive('\n')
        .map(rewrite)
        .collect::<String>();
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    for entry in listing["nftables"].as_array_mut().unwrap() {
        *entry = serde_json::from_str(&rewrite(&entry.to_string())).unwrap();
    }
    assert_ne!(v4, SAVE_V4);
    Host {
        v4,
        listing: Some(listing),
        ..as_captured()
    }
}

/// The host with port 8201 translated for every ingress, the container's own
/// bridge included (Docker without its userland proxy).
fn without_ingress_exclusion() -> Host {
    let rule = "-A DOCKER ! -i br-0a1b2c3d4e5f -p tcp -m tcp --dport 8201 -j DNAT";
    let v4 = SAVE_V4.replace(rule, &rule.replace("! -i br-0a1b2c3d4e5f ", ""));
    assert_ne!(v4, SAVE_V4);
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    let translation = listing["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| {
            entry["rule"]["family"] == "ip"
                && entry["rule"]["table"] == "nat"
                && entry["rule"]["chain"] == "DOCKER"
                && entry.to_string().contains("8201")
        })
        .unwrap();
    let exclusion = translation["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    assert_eq!(exclusion["match"]["left"]["meta"]["key"], "iifname");
    Host {
        v4,
        listing: Some(listing),
        ..as_captured()
    }
}

/// [`as_captured`] with `app` and `data` dual-stack and Docker's IPv6
/// translation of port 8201 to `web`'s address on `app`.
fn dual_stack() -> Host {
    let after = "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n";
    let rule = format!(
        "[0:0] -A DOCKER ! -i {APP_BRIDGE} -p tcp -m tcp --dport 8201 -j DNAT --to-destination [fd00:18::2]:8201\n"
    );
    let v6 = SAVE_V6.replace(
        "[0:0] -A POSTROUTING -j ts-postrouting\n",
        &format!("{rule}[0:0] -A POSTROUTING -j ts-postrouting\n"),
    );
    assert!(v6 != SAVE_V6 && v6.contains(after));
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    listing["nftables"].as_array_mut().unwrap().push(serde_json::json!(
        {"rule": {"family": "ip6", "table": "nat", "chain": "DOCKER", "handle": 90, "expr": [
            {"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": APP_BRIDGE}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8201}},
            {"xt": {"type": "target", "name": "DNAT"}}
        ]}}
    ));
    Host {
        v6,
        listing: Some(listing),
        ipv6: true,
        ..as_captured()
    }
}

/// The IPv6 publication of a container on two networks is narrowed to the
/// address its `ip6` DNAT names, from planning to Apply's revalidations.
#[test]
fn an_ipv6_publication_on_several_networks_is_the_address_its_dnat_names() {
    let addresses = |docker: &DockerDiscoveryResult| {
        docker
            .containers
            .iter()
            .filter(|container| container.names == ["web"])
            .flat_map(|container| &container.observed_endpoints)
            .filter(|endpoint| endpoint.family == manyfw_core::docker::IpFamily::Ipv6)
            .flat_map(|endpoint| endpoint.container_addresses.iter())
            .map(|candidate| candidate.address.to_string())
            .filter(|address| address.contains(':'))
            .collect::<Vec<_>>()
    };
    let host = dual_stack();
    assert_eq!(addresses(&host.docker()), ["fd00:18::2", "fd00:19::2"]);
    assert_eq!(addresses(&host.live_docker()), ["fd00:18::2"]);
    // From the interface zone, so both families. Without the IPv6 exit-node
    // rule: the translation takes its port away from it.
    let (rules, _) = MORE_RULES
        .split_once("\n[[rules]]\nid = \"tailnet-exit6\"")
        .unwrap();
    let text = format!("{POLICY}{rules}").replace(
        "source = \"zone:tailnet4\"\ndestination = \"docker:web\"",
        "source = \"zone:tailnet\"\ndestination = \"docker:web\"",
    );
    assert_eq!(host.refusals(&text), Vec::<String>::new());
    let (bundle, _) = host.reviewed(&text);
    let targets = bundle
        .plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                rule_id,
                family: AddressFamily::Ipv6,
                container_targets,
                ..
            } if rule_id == "tailnet-web" => Some(container_targets.iter()),
            _ => None,
        })
        .flatten()
        .map(|target| target.address.to_string())
        .collect::<Vec<_>>();
    assert_eq!(targets, ["fd00:18::2"]);
    host.admit(&text);
}

/// Docker reports every network's address for a publication and translates it
/// to one of them.
#[test]
fn a_publication_on_several_networks_is_the_address_its_dnat_names() {
    let web = |docker: &DockerDiscoveryResult| {
        docker
            .containers
            .iter()
            .find(|container| container.names == ["web"])
            .unwrap()
            .clone()
    };
    let addresses = |docker: &DockerDiscoveryResult| {
        web(docker)
            .observed_endpoints
            .iter()
            .filter(|endpoint| endpoint.family == manyfw_core::docker::IpFamily::Ipv4)
            .flat_map(|endpoint| endpoint.container_addresses.iter())
            .map(|candidate| candidate.address.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(addresses(&docker()), ["172.18.0.2", "172.19.0.2"]);
    assert_eq!(addresses(&as_captured().live_docker()), ["172.18.0.2"]);
    // The container's attachments are not publications: they stay.
    assert_eq!(web(&as_captured().live_docker()).addresses.len(), 2);
    let text = format!("{POLICY}{MORE_RULES}");
    let (bundle, plan) = as_captured().reviewed(&text);
    let targets = bundle
        .plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                rule_id,
                container_targets,
                ..
            } if rule_id == "tailnet-web" => Some(container_targets.iter()),
            _ => None,
        })
        .flatten()
        .map(|target| target.address.to_string())
        .collect::<Vec<_>>();
    assert_eq!(targets, ["172.18.0.2"]);
    let closure = bundle
        .plan
        .forward_default_closures
        .iter()
        .find(|closure| closure.host_port == 8201 && !closure.allowed_by.is_empty())
        .unwrap();
    assert_eq!(closure.allowed_by, ["tailnet-web"]);
    assert_eq!(
        closure.coverage,
        manyfw_core::backend::ClosureCoverage::Reopened
    );

    // A deny covers the same published target. (With Docker's exclusion of
    // the target's bridge a deny is refused, one network or several.)
    let denied_text = text.replace(
        "ports = [8201]\naction = \"allow\"",
        "ports = [8201]\naction = \"deny\"",
    );
    assert_ne!(denied_text, text);
    let host = without_ingress_exclusion();
    assert_eq!(host.refusals(&denied_text), Vec::<String>::new());
    let (denied, denied_plan) = host.reviewed(&denied_text);
    let dropped = denied
        .plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                rule_id,
                container_targets,
                ..
            } if rule_id == "tailnet-web" => Some(container_targets.iter()),
            _ => None,
        })
        .flatten()
        .map(|target| target.address.to_string())
        .collect::<BTreeSet<_>>();
    assert_eq!(dropped, BTreeSet::from(["172.18.0.2".to_owned()]));
    host.revalidate(&denied, &denied_plan).unwrap();

    // Docker now translates to the other network: drift for the reviewed plan,
    // while a new plan follows it.
    let moved = moved();
    assert_eq!(addresses(&moved.live_docker()), ["172.19.0.2"]);
    let error = moved.revalidate(&bundle, &plan).unwrap_err();
    assert!(error.contains("changed since planning"), "{error}");
    moved.admit(&text);
}

#[test]
fn an_unproven_publication_target_refuses_with_its_cause() {
    let allow = format!("{POLICY}{MORE_RULES}");
    let deny = allow.replace(
        "ports = [8201]\naction = \"allow\"",
        "ports = [8201]\naction = \"deny\"",
    );
    assert_ne!(allow, deny);
    let (bundle, plan) = as_captured().reviewed(&allow);
    for (host, cause) in [
        // Not an address of this container.
        (
            translated("172.18.0.9:8201", None),
            "0 of those addresses have a verified DNAT",
        ),
        // The port also leads somewhere else.
        (
            translated("172.18.0.2:8201", Some("172.18.0.9:8201")),
            "another translation of the port may apply",
        ),
        // Two of the container's own addresses.
        (
            translated("172.18.0.2:8201", Some("172.19.0.2:8201")),
            "another translation of the port may apply",
        ),
        // The rules cannot be verified at all.
        (
            Host {
                v4: SAVE_V4.replace("*nat", "*other"),
                ..as_captured()
            },
            "0 of those addresses have a verified DNAT",
        ),
    ] {
        for text in [&allow, &deny] {
            let reasons = host.refusals(text).join("; ");
            let words = "dnat unverified: the publication of port 8201";
            assert!(reasons.contains(words), "{cause}: {reasons}");
            assert!(reasons.contains(cause), "{cause}: {reasons}");
            assert!(!reasons.contains("Docker publication mode"), "{reasons}");
        }
        let error = host.revalidate(&bundle, &plan).unwrap_err();
        assert!(error.contains(cause), "{cause}: {error}");
    }
}

/// Owner decision, 2026-12-30: Docker's OUTPUT translation and the
/// masquerades act on locally generated traffic only, which arrives on `lo`,
/// so they do not stand against a TCP allow from a bridge zone with subnets.
#[test]
fn a_bridge_zone_reaches_this_host_without_docker_sources() {
    let text = format!("{POLICY}{APP_ZONE}");
    as_captured().admit(&text);
    guarded(&["en*", "eth*"]).admit(&text);
}

#[test]
fn a_bridge_zone_allow_refuses_without_every_condition() {
    let text = format!("{POLICY}{APP_ZONE}");
    let change = |from: &str, to: &str| {
        let changed = text.replace(from, to);
        assert_ne!(changed, text);
        changed
    };
    let refused = |host: &Host, text: &str, words: &str| {
        let reasons = host
            .refusals(text)
            .into_iter()
            .filter(|reason| reason.contains("app-host"))
            .collect::<Vec<_>>()
            .join("; ");
        assert!(reasons.contains(words), "{words}: {reasons}");
    };
    let local_origin = "a source address translation may change or divert";
    let udp = change(
        "protocol = \"tcp\"\nports = [22, 8201]",
        "protocol = \"udp\"\nports = [22, 8201]",
    );
    refused(&as_captured(), &udp, local_origin);
    let cidr = change("source = \"zone:app\"", "source = \"cidr:172.18.0.0/16\"");
    refused(&as_captured(), &cidr, local_origin);
    let interfaces_only = change("subnets = [\"172.18.0.0/16\"]\n", "");
    // Any source: the OUTPUT translation is what stands.
    refused(
        &as_captured(),
        &interfaces_only,
        "hook Output priority -100",
    );

    // Not proven to keep its ingress: the planner refuses, and so does the
    // admission of a plan reviewed while the link was proven.
    let (_, plan) = as_captured().reviewed(&text);
    for app_link in [
        (None, None),
        (Some("ipvlan"), None),
        (Some("bridge"), Some(7)),
    ] {
        let host = Host {
            app_link,
            ..as_captured()
        };
        refused(&host, &text, local_origin);
        let error = host.admit_live(&plan).unwrap_err();
        assert!(
            error.contains("hook Output priority -100"),
            "{app_link:?}: {error}"
        );
    }

    // What does act on the bridge's own traffic before and on INPUT stays.
    refused(&guarded(&["br-*"]), &text, "chain wan");
    refused(
        &without_ingress_exclusion(),
        &text,
        "it translates the allowed traffic to 172.18.0.2 port 8201",
    );
}

/// The boot restore judges the plan as live admission does. Before the
/// bridge exists nothing proves it: the restore then accepts only rules that
/// leave the locally generated path alone, as at boot before Docker starts.
#[test]
fn the_boot_restore_judges_a_bridge_zone_by_what_it_observes() {
    let (_, plan) = as_captured().reviewed(&format!("{POLICY}{APP_ZONE}"));
    let host = as_captured();
    host.admit_live(&plan).unwrap();
    host.admit_restore(&plan, &host.captured()).unwrap();

    let no_links = Host {
        app_link: (None, None),
        tunnel_kind: None,
        ..as_captured()
    };
    let error = no_links
        .admit_restore(&plan, &no_links.captured())
        .unwrap_err();
    assert!(error.contains("app-host"), "{error}");
    let empty = Host {
        v4: String::new(),
        v6: String::new(),
        listing: Some(serde_json::json!({"nftables": []})),
        ..no_links
    };
    empty.admit_restore(&plan, &empty.captured()).unwrap();
}
