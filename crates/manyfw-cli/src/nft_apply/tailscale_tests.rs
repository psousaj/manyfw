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

mod docker_ipv6;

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
    /// Whether a network and a service publishing a new port have been
    /// added since (see [`with_new_service`]).
    shop: bool,
    /// A further bridge link Docker does not list.
    foreign_bridge: Option<&'static str>,
    /// A web proxy publishing 80 and 443 (see [`public_proxy`]).
    proxy: Option<&'static Container>,
    /// Whether every container is paused (`docker pause`).
    paused: bool,
    /// Whether a service publishes a UDP port ([`docker_ipv6::RESOLVER`]).
    resolver: bool,
    /// Whether Docker runs its native nftables backend.
    native: bool,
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
        shop: false,
        foreign_bridge: None,
        proxy: None,
        paused: false,
        resolver: false,
        native: false,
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
                (
                    "ip -j route get 127.0.0.1",
                    br#"[{"type": "local", "dst": "127.0.0.1", "dev": "lo"}]"#.to_vec(),
                ),
                ("ip -j route show table local", self.local_routes_v4()),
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
        for (index, name, addresses) in self.added_links() {
            links.as_array_mut().unwrap().push(serde_json::json!({
                "ifindex": index, "ifname": name,
                "addr_info": addresses.iter().map(|(address, length)| serde_json::json!(
                    {"family": "inet", "local": address.to_string(), "prefixlen": length}
                )).collect::<Vec<_>>(),
            }));
        }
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

    /// The links that appeared since the capture.
    fn added_links(&self) -> Vec<Link> {
        let mut added = Vec::new();
        if self.shop {
            added.push((
                7,
                SHOP_BRIDGE.to_owned(),
                vec![("172.20.0.1".parse().unwrap(), 16)],
            ));
        }
        if let Some(name) = self.foreign_bridge {
            added.push((8, name.to_owned(), vec![("10.99.0.1".parse().unwrap(), 24)]));
        }
        added
    }

    fn local_routes_v4(&self) -> Vec<u8> {
        let mut routes: Value = serde_json::from_slice(&local_routes(true)).unwrap();
        for (_, _, addresses) in self.added_links() {
            for (address, _) in addresses {
                routes
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"type": "local", "dst": address.to_string()}));
            }
        }
        serde_json::to_vec(&routes).unwrap()
    }

    fn live_links(&self) -> LiveLinks {
        let observation = self.observation();
        Ok((
            observation.interfaces.records,
            observation.addresses.records,
        ))
    }

    fn observation(&self) -> HostNetworkObservation {
        let mut observation = host();
        for (index, name, addresses) in self.added_links() {
            observation.interfaces.records.push(NetworkInterface {
                master: None,
                index,
                name: name.clone(),
                administrative_state: InterfaceState::Up,
                operational_state: InterfaceState::Up,
                kind: Some("bridge".to_owned()),
            });
            for (address, length) in addresses {
                observation.addresses.records.push(InterfaceAddress {
                    interface_index: Some(index),
                    interface_name: Some(name.clone()),
                    address,
                    prefix_length: Some(length),
                    scope: AddressScope::Global,
                });
                observation.routes.records.push(NetworkRoute {
                    family: IpFamily::Ipv4,
                    destination: address,
                    prefix_length: 32,
                    gateway: None,
                    interface_index: Some(index),
                    interface_name: Some(name.clone()),
                    table: Some(255),
                    metric: None,
                    route_type: RouteType::Local,
                });
            }
        }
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
        let mut docker = self.running_docker();
        if self.paused {
            for container in &mut docker.containers {
                container.lifecycle = manyfw_core::docker::LifecycleState::Paused;
                container.operational_status = manyfw_core::docker::OperationalStatus::Paused;
            }
        }
        docker
    }

    fn running_docker(&self) -> DockerDiscoveryResult {
        let resolver = self.resolver.then_some(&docker_ipv6::RESOLVER);
        let added = self.proxy.into_iter().chain(resolver).collect::<Vec<_>>();
        let mut docker = if self.ipv6 {
            docker_with(
                &[("app", "fd00:18::2"), ("data", "fd00:19::2")],
                self.shop,
                &added,
            )
        } else {
            docker_with(&[], self.shop, &added)
        };
        if self.native {
            docker.firewall_mode = DockerFirewallMode::NativeNftables;
        }
        docker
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
        // What Apply loads is read back and restorable.
        let listing = super::tests_v2::listed(&plan);
        NftBackend::verify_interrupted_plan(&plan, &listing).unwrap();
        validate_reboot_checkpoint_json(&listing.to_string()).unwrap();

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
            .chain(self.added_links())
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
            &verified_on(&operations, &captured, self.live_links()),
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
            &verified_on(&operations, captured, self.live_links()),
        )
        .map_err(|error| error.to_string())?;
        if !shadowed.is_empty() {
            return Err(format!("{shadowed:?}"));
        }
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
    links: LiveLinks,
) -> Vec<manyfw_core::backend::VerifiedDnat> {
    let mappings: Vec<manyfw_linux::DockerNatMapping> =
        operations.iter().filter_map(allow_nat_mapping).collect();
    let (mut verified, unverified) = verified_allow_dnat(&mappings, |mapping| {
        manyfw_linux::verify_docker_nat_captured(mapping, captured)
    })
    .unwrap();
    // Rules that hold no Docker NAT, as at boot, verify nothing.
    let loaded = captured.listing().unwrap()["nftables"]
        .as_array()
        .is_some_and(|entries| !entries.is_empty());
    assert!(!loaded || unverified.is_empty(), "{unverified:?}");
    // What of a published port cannot be verified is left to the analysis.
    if loaded {
        verified.extend(
            verified_published_dnats(operations, captured, || links)
                .unwrap()
                .0,
        );
    }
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

/// The service of [`with_new_service`], on a network of its own.
const SHOP: Container = ("shop", &[("shop", "172.20.0.2")], &[("0.0.0.0", 8301, 80)]);
const SHOP_BRIDGE: &str = "br-2a3b4c5d6e7f";

/// [`CONTAINERS`] (with [`SHOP`] when `shop`), `web` also holding `web_v6`
/// `(network, address)`, on networks then dual-stack.
fn docker_with(web_v6: &[(&str, &str)], shop: bool, added: &[&Container]) -> DockerDiscoveryResult {
    let containers = CONTAINERS
        .iter()
        .chain(shop.then_some(&SHOP))
        .chain(added.iter().copied())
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
                        protocol: if *name == docker_ipv6::RESOLVER.0 {
                            "udp".into()
                        } else {
                            "tcp".into()
                        },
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
    let mut networks = vec![
        network("bridge", "f0f0f0f0f0f0", "172.17.0.0/16", "172.17.0.1"),
        network("app", "0a1b2c3d4e5f", "172.18.0.0/16", "172.18.0.1"),
        network("data", "1a2b3c4d5e6f", "172.19.0.0/16", "172.19.0.1"),
    ];
    if shop {
        networks.push(network(
            "shop",
            "2a3b4c5d6e7f",
            "172.20.0.0/16",
            "172.20.0.1",
        ));
    }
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

/// Docker writes this on every IPv6 translation, in both backends (moby
/// `iptabler/port.go` `setPerPortNAT`, `nftabler/port.go` `setPerPortDNAT`):
/// a link-local source cannot be translated to a routable address.
fn not_link_local() -> Value {
    serde_json::json!({"match": {"op": "!=",
        "left": {"payload": {"protocol": "ip6", "field": "saddr"}},
        "right": {"prefix": {"addr": "fe80::", "len": 10}}}})
}

/// [`as_captured`] with `app` and `data` dual-stack and Docker's IPv6
/// translation of port 8201 to `web`'s address on `app`.
fn dual_stack() -> Host {
    let after = "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n";
    let rule = format!(
        "[0:0] -A DOCKER ! -s fe80::/10 ! -i {APP_BRIDGE} -p tcp -m tcp --dport 8201 -j DNAT --to-destination [fd00:18::2]:8201\n"
    );
    let v6 = SAVE_V6.replace(
        "[0:0] -A POSTROUTING -j ts-postrouting\n",
        &format!("{rule}[0:0] -A POSTROUTING -j ts-postrouting\n"),
    );
    assert!(v6 != SAVE_V6 && v6.contains(after));
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    listing["nftables"].as_array_mut().unwrap().push(serde_json::json!(
        {"rule": {"family": "ip6", "table": "nat", "chain": "DOCKER", "handle": 90, "expr": [
            not_link_local(),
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

/// A web proxy on `app`, and the same one recreated on `data`, dual-stack.
const PROXY: Container = (
    "proxy",
    &[("app", "172.18.0.5"), ("app", "fd00:18::5")],
    &PROXY_PORTS,
);
const PROXY_RECREATED: Container = (
    "proxy",
    &[("data", "172.19.0.5"), ("data", "fd00:19::5")],
    &PROXY_PORTS,
);
const PROXY_PORTS: [(&str, u16, u16); 4] = [
    ("0.0.0.0", 80, 80),
    ("::", 80, 80),
    ("0.0.0.0", 443, 443),
    ("::", 443, 443),
];

/// [`dual_stack`] with a proxy publishing 80 and 443 in both families, as
/// Docker writes `web`'s rules: the accept and the translation.
fn public_proxy(recreated: bool) -> Host {
    let base = dual_stack();
    let (proxy, bridge, v4_address, v6_address) = if recreated {
        (&PROXY_RECREATED, DATA_BRIDGE, "172.19.0.5", "fd00:19::5")
    } else {
        (&PROXY, APP_BRIDGE, "172.18.0.5", "fd00:18::5")
    };
    let after = |save: &str, mark: &str, rules: String| {
        let at = save.find(mark).unwrap() + mark.len();
        format!("{}{rules}{}", &save[..at], &save[at..])
    };
    let translations = |skip: &str, target: &str| {
        [80, 443]
            .map(|port| {
                format!("[0:0] -A DOCKER {skip}! -i {bridge} -p tcp -m tcp --dport {port} -j DNAT --to-destination {target}:{port}\n")
            })
            .concat()
    };
    let accepts = [80, 443]
        .map(|port| {
            format!("[0:0] -A DOCKER -d {v4_address}/32 ! -i {bridge} -o {bridge} -p tcp -m tcp --dport {port} -j ACCEPT\n")
        })
        .concat();
    let v4 = after(
        &base.v4,
        "--to-destination 172.17.0.2:8203\n",
        translations("", v4_address),
    );
    let v4 = after(&v4, "--dport 8203 -j ACCEPT\n", accepts);
    let v6 = after(
        &base.v6,
        "--to-destination [fd00:18::2]:8201\n",
        translations("! -s fe80::/10 ", &format!("[{v6_address}]")),
    );
    let mut listing = base.listing.clone().unwrap();
    let entries = listing["nftables"].as_array_mut().unwrap();
    let mut handle = 2000;
    for (family, table, port_of_model) in [
        ("ip", "filter", 8203),
        ("ip", "nat", 8203),
        ("ip6", "nat", 8201),
    ] {
        let at = entries
            .iter()
            .position(|entry| {
                entry["rule"]["family"] == family
                    && entry["rule"]["table"] == table
                    && entry["rule"]["chain"] == "DOCKER"
                    && entry.to_string().contains(&port_of_model.to_string())
            })
            .unwrap();
        let model = entries[at].to_string();
        for (offset, port) in [80, 443].into_iter().enumerate() {
            let text = model
                .replace(&port_of_model.to_string(), &port.to_string())
                .replace("172.17.0.2", v4_address)
                .replace("docker0", bridge)
                .replace(APP_BRIDGE, bridge);
            let mut rule: Value = serde_json::from_str(&text).unwrap();
            rule["rule"]["handle"] = handle.into();
            handle += 1;
            entries.insert(at + 1 + offset, rule);
        }
    }
    Host {
        v4,
        v6,
        listing: Some(listing),
        proxy: Some(proxy),
        ..base
    }
}

/// 80 and 443 open to everyone, beside the intent policy.
const PUBLIC_WEB: &str = r#"
[[rules]]
id = "public-web"
source = "any"
destination = "host:published"
protocol = "tcp"
ports = [80, 443]
action = "allow"
priority = 25
"#;

/// A public proxy is admitted in both families, the plan names the ports the
/// internet reaches, and the container recreated on another network with
/// other addresses is not drift.
#[test]
fn a_public_proxy_survives_a_container_change_in_both_families() {
    let text = format!("{INTENT}{PUBLIC_WEB}");
    let host = public_proxy(false);
    host.admit(&text);
    let (bundle, plan) = host.reviewed(&text);
    let warning = "rule public-web: tcp port(s) 80, 443 (source any) are reachable from the internet, whoever serves them now or later";
    assert!(
        bundle
            .plan
            .input_warnings
            .iter()
            .any(|w| w.starts_with(warning)),
        "{:?}",
        bundle.plan.input_warnings
    );
    assert!(
        crate::bundle_review_lines(&bundle, &[])
            .iter()
            .any(|w| w.contains(warning))
    );
    for port in [80, 443] {
        let families = bundle
            .plan
            .forward_default_closures
            .iter()
            .filter(|closure| closure.host_port == port)
            .map(|closure| {
                assert!(
                    closure.allowed_by.contains(&"public-web".to_owned()),
                    "{closure:?}"
                );
                closure.family
            })
            .collect::<Vec<_>>();
        assert_eq!(families.len(), 2, "{port}: {families:?}");
    }
    assert_eq!(host.later_checks(&plan), Vec::<String>::new());
    let recreated = public_proxy(true);
    assert_eq!(recreated.later_checks(&plan), Vec::<String>::new());
    recreated.admit(&text);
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
    // From a zone with subnets in both families: a `docker:<id>` allow proves
    // its IPv6 sources are never link-local, which Docker's translation skips.
    // Without the IPv6 exit-node rule: the translation takes its port away
    // from it.
    let (rules, _) = MORE_RULES
        .split_once("\n[[rules]]\nid = \"tailnet-exit6\"")
        .unwrap();
    let dual = "[zones.tailnet46]\ninterfaces = [\"tailscale0\"]\nsubnets = [\"100.64.0.0/10\", \"fd7a:115c:a1e0::/48\"]\n";
    let text = format!("{POLICY}{rules}\n{dual}").replace(
        "source = \"zone:tailnet4\"\ndestination = \"docker:web\"",
        "source = \"zone:tailnet46\"\ndestination = \"docker:web\"",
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
    assert_eq!(
        addresses(&docker_with(&[], false, &[])),
        ["172.18.0.2", "172.19.0.2"]
    );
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

/// A policy of intent: the tailnet reaches this host and whatever is
/// published on it, and containers reach this host's SSH and database port.
/// It names no container, network, bridge, subnet, or published port.
const INTENT: &str = r#"version = 2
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
port_scope = "any"
action = "allow"
priority = 10

[[rules]]
id = "tailnet-host-udp"
source = "zone:tailnet"
destination = "host:self"
protocol = "udp"
port_scope = "any"
action = "allow"
priority = 11

[[rules]]
id = "tailnet-published-tcp"
source = "zone:tailnet"
destination = "host:published"
protocol = "tcp"
port_scope = "any"
action = "allow"
priority = 20

[[rules]]
id = "tailnet-published-udp"
source = "zone:tailnet"
destination = "host:published"
protocol = "udp"
port_scope = "any"
action = "allow"
priority = 21

[[rules]]
id = "tailscale-direct"
source = "zone:wan"
destination = "host:self"
protocol = "udp"
ports = [41641]
action = "allow"
priority = 30

[[rules]]
id = "containers-host"
source = "docker:*"
destination = "host:self"
protocol = "tcp"
ports = [22, 5432]
action = "allow"
priority = 40
"#;

/// The host after Docker created a network and started a service on it that
/// publishes a port no other had: the rules Docker adds for both.
fn with_new_service() -> Host {
    let renamed = |line: &str| {
        line.replace("br-1a2b3c4d5e6f", SHOP_BRIDGE)
            .replace("172.19.0.0", "172.20.0.0")
    };
    let published = |line: &str| {
        line.replace("br-0a1b2c3d4e5f", SHOP_BRIDGE)
            .replace("172.18.0.2:8201", "172.20.0.2:80")
            .replace("172.18.0.2", "172.20.0.2")
    };
    let mut v4 = String::new();
    for line in SAVE_V4.split_inclusive('\n') {
        v4.push_str(line);
        if line.contains("br-1a2b3c4d5e6f") {
            v4.push_str(&renamed(line));
        } else if line.contains("-d 172.18.0.2/32") && line.contains("-j DROP") {
            v4.push_str(&published(line));
        } else if line.contains("--dport 8201 -j ACCEPT") {
            v4.push_str(&published(line).replace("--dport 8201", "--dport 80"));
        } else if line.contains("--to-destination 172.18.0.2:8201") {
            v4.push_str(&published(line).replace("--dport 8201", "--dport 8301"));
        }
    }
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    let entries = listing["nftables"].as_array_mut().unwrap();
    let mut grown = Vec::new();
    for entry in entries.drain(..) {
        let text = entry.to_string();
        let rule = &entry["rule"];
        let at = |table: &str, chain: &str| {
            rule["family"] == "ip" && rule["table"] == table && rule["chain"] == chain
        };
        let added = if rule.is_object() && text.contains("br-1a2b3c4d5e6f") {
            Some(renamed(&text))
        } else if at("raw", "PREROUTING") && text.contains("172.18.0.2") {
            Some(published(&text))
        } else if at("filter", "DOCKER") && text.contains("8201") {
            Some(published(&text).replace("8201", "80"))
        } else if at("nat", "DOCKER") && text.contains("8201") {
            Some(published(&text).replace("8201", "8301"))
        } else {
            None
        };
        grown.push(entry);
        if let Some(added) = added {
            let mut added: Value = serde_json::from_str(&added).unwrap();
            let handle = added["rule"]["handle"].as_u64().unwrap();
            added["rule"]["handle"] = (handle + 1000).into();
            grown.push(added);
        }
    }
    *entries = grown;
    Host {
        v4,
        listing: Some(listing),
        shop: true,
        ..as_captured()
    }
}

impl Host {
    /// Everything that checks a confirmed plan later, on this host: its
    /// publications, the container ingress, `status`'s admission, and the
    /// boot restore.
    fn later_checks(&self, plan: &TransactionPlan) -> Vec<String> {
        let live = self.live_docker();
        let mut findings = Vec::new();
        findings.extend(published_check(self, plan, &live).0);
        findings.extend(
            super::forward_check::check_forward_bindings_for_tests(
                plan,
                &live,
                &self.live_links(),
                &self.delivery().1,
                &|| Ok(self.observation().routes.records),
            )
            .unwrap(),
        );
        findings.extend(self.admit_live(plan).err());
        findings.extend(self.admit_restore(plan, &self.captured()).err());
        findings
    }

    fn confirmed(&self, text: &str) -> TransactionPlan {
        self.admit(text);
        self.reviewed(text).1
    }
}

#[test]
fn a_policy_of_intent_plans_and_is_admitted_as_captured() {
    as_captured().admit(INTENT);
    dual_stack().admit(INTENT);
    without_ingress_exclusion().admit(INTENT);
    moved().admit(INTENT);
    guarded(&["en*", "eth*"]).admit(INTENT);
}

/// No Docker lifecycle event is drift, a conflict, or a refusal: a network
/// and a service on a new port, a container that moved, and Docker's rules
/// gone as early at boot.
#[test]
fn docker_lifecycle_events_need_no_apply() {
    let plan = as_captured().confirmed(INTENT);
    for (label, host) in [
        ("as planned", as_captured()),
        ("a new network and service", with_new_service()),
        ("a moved container", moved()),
    ] {
        assert_eq!(host.later_checks(&plan), Vec::<String>::new(), "{label}");
    }
    // Planned with the service, checked once it and its network are gone.
    let plan = with_new_service().confirmed(INTENT);
    assert_eq!(as_captured().later_checks(&plan), Vec::<String>::new());
    // Docker's rules are not loaded when the boot restore runs.
    as_captured()
        .admit_restore(
            &plan,
            &CapturedFirewall {
                outputs: [("nft", br#"{"nftables": []}"#.to_vec())]
                    .into_iter()
                    .chain(
                        as_captured()
                            .captured()
                            .outputs
                            .iter()
                            .filter(|(key, _)| key.as_str() != "nft")
                            .map(|(key, value)| (key.as_str(), value.clone())),
                    )
                    .map(|(key, value)| (key.to_owned(), value))
                    .collect(),
                legacy_tables: [Some(Vec::new()), Some(Vec::new())],
                ..Default::default()
            },
        )
        .unwrap();
}

#[test]
fn a_published_port_nobody_publishes_is_prepared_not_refused() {
    let text = format!(
        "{POLICY}\n[[rules]]\nid = \"unpublished\"\nsource = \"zone:tailnet\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [9999]\naction = \"allow\"\npriority = 90\n"
    );
    let policy = manyfw_core::parse_and_normalize(&text).unwrap().policy;
    let planned = crate::observe::plan_policy(&as_captured().fake(), policy).unwrap();
    assert_eq!(planned.refusal_reasons(), Vec::<String>::new());
    let explanations = planned.plan.explanations.join("; ");
    assert!(
        explanations.contains("prepared, not proved"),
        "{explanations}"
    );
}

/// A translation of a published port that is not a container's is refused,
/// planned or added later.
#[test]
fn a_translation_to_something_that_is_not_a_container_is_refused() {
    let foreign = translated("10.0.0.5:8201", None);
    let reasons = foreign.refusals(INTENT).join("; ");
    assert!(reasons.contains("10.0.0.5"), "{reasons}");
    let plan = as_captured().confirmed(INTENT);
    let findings = foreign.later_checks(&plan).join("; ");
    assert!(findings.contains("10.0.0.5"), "{findings}");
}

/// The wide host rule needs the published one to leave Docker's
/// translations to it.
#[test]
fn a_wide_host_allow_without_the_published_rule_is_refused() {
    let without = INTENT.replace(
        "destination = \"host:published\"\nprotocol = \"tcp\"",
        "destination = \"host:published\"\nprotocol = \"udp\"",
    );
    let reasons = as_captured().refusals(&without).join("; ");
    assert!(reasons.contains("172.18.0.2"), "{reasons}");
    assert!(reasons.contains("host:published"), "{reasons}");
}

#[test]
fn a_guard_that_drops_a_published_source_refuses() {
    // A source open to the internet, so with listed ports.
    let uplink = INTENT.replace(
        "id = \"tailnet-published-tcp\"\nsource = \"zone:tailnet\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nport_scope = \"any\"",
        "id = \"tailnet-published-tcp\"\nsource = \"cidr:198.51.100.0/24\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [8201]",
    );
    let reasons = guarded(&["en*", "eth*"]).refusals(&uplink).join("; ");
    assert!(reasons.contains("chain wan"), "{reasons}");
}

/// A bridge that is not Docker's but has a name of the admitted form is
/// refused at planning and is drift later; one outside the form is neither.
#[test]
fn a_foreign_bridge_of_the_docker_name_form_refuses() {
    let with = |name| Host {
        foreign_bridge: Some(name),
        ..as_captured()
    };
    let plan = as_captured().confirmed(INTENT);
    for name in ["br-cafe", "br-ex"] {
        let reasons = with(name).refusals(INTENT).join("; ");
        assert!(reasons.contains(name), "{reasons}");
        let findings = check_forward_exemptions(
            &plan,
            &with(name).live_docker(),
            &with(name).live_links(),
            &|| Ok(with(name).observation().routes.records),
        )
        .unwrap()
        .unwrap();
        assert!(findings.contains(name), "{findings}");
    }
    for name in ["br-lan", "br-wan0"] {
        with(name).admit(INTENT);
    }
}

/// The host with another manager's drop of what arrives on the tunnel, in
/// `DOCKER-USER`.
fn with_docker_user_drop() -> Host {
    let v4 = SAVE_V4.replace(
        "[0:0] -A FORWARD -j DOCKER-USER\n",
        "[0:0] -A FORWARD -j DOCKER-USER\n[0:0] -A DOCKER-USER -i tailscale0 -j DROP\n",
    );
    assert_ne!(v4, SAVE_V4);
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    listing["nftables"].as_array_mut().unwrap().push(
        serde_json::json!({"rule": {"family": "ip", "table": "filter",
        "chain": "DOCKER-USER", "handle": 950, "expr": [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}},
                "right": "tailscale0"}},
            {"drop": null}
        ]}}),
    );
    Host {
        v4,
        listing: Some(listing),
        ..as_captured()
    }
}

/// The host with another manager's native DNAT of a port nothing publishes.
fn with_foreign_native_dnat() -> Host {
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    listing["nftables"].as_array_mut().unwrap().extend([
        serde_json::json!({"table": {"family": "ip", "name": "other", "handle": 40}}),
        serde_json::json!({"chain": {"family": "ip", "table": "other", "name": "prerouting",
            "handle": 1, "type": "nat", "hook": "prerouting", "prio": -90, "policy": "accept"}}),
        serde_json::json!({"rule": {"family": "ip", "table": "other", "chain": "prerouting",
        "handle": 2, "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp",
                "field": "dport"}}, "right": 9000}},
            {"dnat": {"addr": "10.0.0.5", "port": 9000}}
        ]}}),
    ]);
    Host {
        listing: Some(listing),
        ..as_captured()
    }
}

/// Real breaks and widenings are still refused, planned or added later.
#[test]
fn a_foreign_drop_or_translation_still_refuses_and_is_flagged_later() {
    let plan = as_captured().confirmed(INTENT);
    for (label, host, words) in [
        ("DOCKER-USER drop", with_docker_user_drop(), "DOCKER-USER"),
        ("native DNAT", with_foreign_native_dnat(), "table other"),
    ] {
        let reasons = host.refusals(INTENT).join("; ");
        assert!(reasons.contains(words), "{label}: {reasons}");
        let findings = host.later_checks(&plan).join("; ");
        assert!(findings.contains(words), "{label}: {findings}");
    }
}

/// The policy's own translation of a port `host:published` covers is
/// refused: of one a container publishes as a collision with it, of one
/// nothing publishes because the published allow would admit the forwarded
/// connection to the translation's target.
#[test]
fn an_own_translation_of_a_published_port_refuses() {
    let refused = |port: u16| {
        as_captured()
            .refusals(&format!(
                "{INTENT}\n[[nat]]\nid = \"own\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"zone:tailnet\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [{port}]\nto_address = \"10.0.0.5\"\nto_port = {port}\npriority = 5\n"
            ))
            .join("; ")
    };
    let published = refused(8201);
    assert!(
        published.contains("NAT entry own: Docker publishes tcp port 8201 (docker:web)"),
        "{published}"
    );
    let unpublished = refused(9100);
    assert!(
        !unpublished.contains("Docker publishes tcp port 9100")
            && unpublished.contains(
                "allow rule tailnet-published-tcp may conflict with ManyFW NAT entry own"
            )
            && unpublished.contains(
                "it translates a connection to a published port to 10.0.0.5, which is not a verified DNAT of Docker"
            ),
        "{unpublished}"
    );
}

/// A restored table's `host:published` and `docker:*` accepts keep their
/// narrowing matches, in their own chain.
#[test]
fn the_checkpoint_grammar_refuses_a_widened_published_or_container_accept() {
    let plan = as_captured().confirmed(INTENT);
    let listing = super::tests_v2::listed(&plan);
    super::validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    let text = |value: &Value| value.to_string();
    let rules = listing["nftables"].as_array().unwrap();
    let find = |chain: &str, wanted: &str| {
        rules
            .iter()
            .position(|object| {
                object["rule"]["chain"] == chain && text(&object["rule"]["expr"]).contains(wanted)
            })
            .unwrap_or_else(|| panic!("no {chain} rule with {wanted}"))
    };
    let without = |at: usize, wanted: &[&str]| {
        let mut widened = listing.clone();
        let expressions = widened["nftables"][at]["rule"]["expr"]
            .as_array_mut()
            .unwrap();
        let before = expressions.len();
        expressions.retain(|expression| !wanted.iter().any(|w| text(expression).contains(w)));
        assert!(expressions.len() < before, "{wanted:?}");
        widened
    };
    let published_input = find("input", "\"fib\"");
    let published_forward = find("forward", "original");
    let container = find("input", "br-0*");
    let named = find("input", "\"docker0\"");
    let mut moved = listing.clone();
    moved["nftables"][published_input]["rule"]["chain"] = "forward".into();
    for (label, widened) in [
        (
            "published INPUT, any interface",
            without(published_input, &["iifname"]),
        ),
        (
            "published FORWARD, any interface",
            without(published_forward, &["iifname"]),
        ),
        (
            "a pattern without its link kind",
            without(container, &["iifkind"]),
        ),
        (
            "a named bridge without its link kind",
            without(named, &["iifkind"]),
        ),
        ("a published INPUT accept in FORWARD", moved),
    ] {
        assert!(
            super::validate_reboot_checkpoint_json(&widened.to_string()).is_err(),
            "{label}"
        );
    }
}

/// The exact matches, per family.
#[test]
fn published_and_container_accepts_are_exactly_these_expressions() {
    let text = format!(
        "{POLICY}\n[[rules]]\nid = \"published\"\nsource = \"zone:tailnet\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [8201, \"9000-9010\"]\naction = \"allow\"\npriority = 90\n[[rules]]\nid = \"containers\"\nsource = \"docker:*\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 91\n"
    );
    let plan = as_captured().reviewed(&text).1;
    let listing = super::tests_v2::listed(&plan);
    let emitted = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|object| object["rule"]["expr"].is_array())
        .map(|object| {
            (
                object["rule"]["chain"].as_str().unwrap().to_owned(),
                object["rule"]["expr"].clone(),
            )
        })
        .collect::<Vec<_>>();
    let matches = |left: Value, op: &str, right: Value| serde_json::json!({"match": {"left": left, "op": op, "right": right}});
    let meta = |key: &str| serde_json::json!({"meta": {"key": key}});
    let original = |key: &str| serde_json::json!({"ct": {"dir": "original", "key": key}});
    let header = |protocol: &str, field: &str| serde_json::json!({"payload": {"protocol": protocol, "field": field}});
    let accept = serde_json::json!({"accept": null});
    let tunnel = matches(meta("iifname"), "==", "tailscale0".into());
    let local = matches(
        serde_json::json!({"fib": {"flags": ["daddr"], "result": "type"}}),
        "==",
        "local".into(),
    );
    let ports = serde_json::json!({"set": [8201, {"range": [9000, 9010]}]});
    let loopback4 = serde_json::json!({"prefix": {"addr": "127.0.0.0", "len": 8}});
    let shared = serde_json::json!({"prefix": {"addr": "100.64.0.0", "len": 10}});
    for (family, protocol, loopback) in [
        ("ipv4", "ip", loopback4),
        ("ipv6", "ip6", Value::from("::1")),
    ] {
        let input = vec![
            tunnel.clone(),
            local.clone(),
            matches(header(protocol, "daddr"), "!=", loopback.clone()),
            matches(header("tcp", "dport"), "==", ports.clone()),
            accept.clone(),
        ];
        let forward = vec![
            matches(meta("nfproto"), "==", family.into()),
            tunnel.clone(),
            matches(original(&format!("{protocol} daddr")), "!=", loopback),
            matches(
                serde_json::json!({"ct": {"key": "status"}}),
                "in",
                "dnat".into(),
            ),
            matches(original("proto-dst"), "==", ports.clone()),
            matches(meta("l4proto"), "==", "tcp".into()),
            accept.clone(),
        ];
        // A `docker:*` accept of `names`: links of kind bridge, never a
        // loopback destination.
        let container = |names: Value, loopback: Value| {
            // IPv6 lists no `nfproto`: its header match implies it.
            let shared =
                (family == "ipv4").then(|| matches(header("ip", "saddr"), "!=", shared.clone()));
            let rest = vec![
                matches(meta("iifname"), "==", names),
                matches(meta("iifkind"), "==", "bridge".into()),
                matches(header(protocol, "daddr"), "!=", loopback),
                matches(header("tcp", "dport"), "==", 22.into()),
                accept.clone(),
            ];
            shared.into_iter().chain(rest).collect::<Vec<_>>()
        };
        let excluded = input[2]["match"]["right"].clone();
        let pattern = container("br-0*".into(), excluded.clone());
        let named = container("docker0".into(), excluded);
        for (chain, wanted) in [
            ("input", input),
            ("forward", forward),
            ("input", pattern),
            ("input", named),
        ] {
            let wanted = (chain.to_owned(), Value::Array(wanted));
            assert!(emitted.contains(&wanted), "{family}: {wanted:?}");
        }
    }
}

/// The closed-publication list says which publications a `host:published`
/// rule reopens, by host port; a publication on loopback stays closed.
#[test]
fn a_published_allow_reopens_publications_by_host_port() {
    let planned = |host: Host| {
        let policy = manyfw_core::parse_and_normalize(INTENT).unwrap().policy;
        crate::observe::plan_policy(&host.fake(), policy)
            .unwrap()
            .plan
            .forward_default_closures
    };
    let closures = planned(as_captured());
    assert!(!closures.is_empty());
    for closure in closures {
        let loopback = closure
            .host_address
            .is_some_and(|address| address.is_loopback());
        let by = closure.allowed_by.join(",");
        if loopback {
            assert_eq!(by, "", "{closure:?}");
        } else {
            assert_eq!(by, "tailnet-published-tcp", "{closure:?}");
        }
    }
}

/// The public proxy policy with `source` for its 80 and 443.
fn public_web_from(source: &str, ports: &str) -> String {
    format!("{INTENT}{PUBLIC_WEB}")
        .replace("source = \"any\"", &format!("source = \"{source}\""))
        .replace("ports = [80, 443]", ports)
}

/// An uplink zone and a `/0` open the ports as `any` does, with the warning;
/// anything wider than listed ports on the uplink is refused.
#[test]
fn an_uplink_zone_opens_listed_ports_only() {
    for source in ["zone:wan", "cidr:0.0.0.0/0"] {
        let text = public_web_from(source, "ports = [80, 443]");
        let host = public_proxy(false);
        host.admit(&text);
        let (bundle, plan) = host.reviewed(&text);
        assert!(
            bundle
                .plan
                .input_warnings
                .iter()
                .any(|warning| warning.contains(&format!(
                    "tcp port(s) 80, 443 (source {source}) are reachable"
                ))),
            "{source}: {:?}",
            bundle.plan.input_warnings
        );
        assert_eq!(public_proxy(true).later_checks(&plan), Vec::<String>::new());
    }
    for ports in ["port_scope = \"any\"", "ports = [\"80-443\"]"] {
        let reasons = public_proxy(false)
            .refusals(&public_web_from("zone:wan", ports))
            .join("; ");
        assert!(
            reasons.contains("individually listed"),
            "{ports}: {reasons}"
        );
    }
}

/// `any` names no interface and no address: both halves are limited to the
/// listed ports, adjacent ones included, and never a loopback destination.
/// Neither half loaded without its ports is restored.
#[test]
fn a_sourceless_published_accept_is_limited_to_its_listed_ports() {
    let text = public_web_from("any", "ports = [81, 80]");
    let plan = as_captured().reviewed(&text).1;
    let listing = super::tests_v2::listed(&plan);
    super::validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    let entries = listing["nftables"].as_array().unwrap();
    let ports = serde_json::json!({"set": [80, 81]}).to_string();
    let public = entries
        .iter()
        .enumerate()
        .filter(|(_, object)| object["rule"]["expr"].to_string().contains(&ports))
        .collect::<Vec<_>>();
    // INPUT and FORWARD, in each family.
    assert_eq!(public.len(), 4, "{public:?}");
    for (at, object) in public {
        let text = object["rule"]["expr"].to_string();
        let chain = object["rule"]["chain"].as_str().unwrap();
        assert!(
            !text.contains("iifname") && text.contains("daddr"),
            "{text}"
        );
        assert_eq!(text.contains("\"fib\""), chain == "input", "{text}");
        assert_eq!(text.contains("original"), chain == "forward", "{text}");
        for widened in [
            None,
            Some(serde_json::json!({"set": [{"range": [80, 443]}]})),
        ] {
            let mut listing = listing.clone();
            let expressions = listing["nftables"][at]["rule"]["expr"]
                .as_array_mut()
                .unwrap();
            let port = expressions
                .iter()
                .position(|expression| expression.to_string().contains(&ports))
                .unwrap();
            match widened {
                Some(range) => expressions[port]["match"]["right"] = range,
                None => {
                    expressions.remove(port);
                }
            }
            super::validate_reboot_checkpoint_json(&listing.to_string()).unwrap_err();
        }
    }
}

/// An interface that gains a default route after the Apply is drift only for
/// a rule that names more than listed ports on it.
#[test]
fn a_private_interface_that_becomes_an_uplink_is_drift() {
    let routes = |link: &'static str| {
        move || {
            let mut records = as_captured().observation().routes.records;
            for record in &mut records {
                if record.prefix_length == 0 {
                    record.interface_name = Some(link.to_owned());
                }
            }
            Ok(records)
        }
    };
    let drift = |text: &str, link| {
        let plan = as_captured().reviewed(text).1;
        super::check_published_uplinks(&operations_of(&plan), &routes(link)).unwrap()
    };
    assert_eq!(drift(INTENT, "ens3"), None);
    let found = drift(INTENT, "tailscale0").unwrap();
    assert!(
        found.contains("tailscale0 carries a default route now"),
        "{found}"
    );
    // Listed ports are what an uplink may have.
    let listed = INTENT.replace(
        "destination = \"host:published\"\nprotocol = \"tcp\"\nport_scope = \"any\"",
        "destination = \"host:published\"\nprotocol = \"tcp\"\nports = [8201, 8203]",
    );
    let listed = listed.replace(
        "destination = \"host:published\"\nprotocol = \"udp\"\nport_scope = \"any\"",
        "destination = \"host:published\"\nprotocol = \"udp\"\nports = [8201, 8203]",
    );
    assert_eq!(drift(&listed, "tailscale0"), None);
}

/// Every port, or a range, for every container is an explicit choice: it
/// plans with its warning when it is every port, loads, and survives Docker
/// changes.
#[test]
fn every_port_for_every_container_plans_with_a_warning() {
    let exact = "destination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]";
    for (ports, warned) in [
        ("port_scope = \"any\"", true),
        ("ports = [\"8000-8010\"]", false),
    ] {
        let text = format!(
            "{INTENT}\n[[rules]]\nid = \"every-container\"\nsource = \"docker:*\"\n{}\naction = \"allow\"\npriority = 91\n",
            exact.replace("ports = [22]", ports)
        );
        as_captured().admit(&text);
        let (bundle, plan) = as_captured().reviewed(&text);
        assert_eq!(
            bundle
                .plan
                .input_warnings
                .iter()
                .any(|warning| warning.contains("every container reaches every tcp program")),
            warned,
            "{ports}: {:?}",
            bundle.plan.input_warnings
        );
        assert_eq!(with_new_service().later_checks(&plan), Vec::<String>::new());
    }
}

/// What the emitted `chain` does with a new connection carrying `packet`: its
/// header fields and conntrack original, by the listing's own names. An
/// expression the model does not know fails the test.
fn verdict(listing: &Value, chain: &str, packet: &[(&str, Value)]) -> &'static str {
    let field = |name: &str| {
        packet
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.clone())
    };
    let inside = |value: &Value, wanted: &Value| match wanted.get("prefix") {
        Some(prefix) => {
            let network: ipnet::IpNet =
                format!("{}/{}", prefix["addr"].as_str().unwrap(), prefix["len"])
                    .parse()
                    .unwrap();
            network.contains(&value.as_str().unwrap().parse::<std::net::IpAddr>().unwrap())
        }
        None => value == wanted,
    };
    let rules = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|object| &object["rule"])
        .filter(|rule| rule["chain"] == chain);
    'rules: for rule in rules {
        for expression in rule["expr"].as_array().unwrap() {
            if expression.get("accept").is_some() {
                return "accept";
            }
            if expression.get("drop").is_some() {
                return "drop";
            }
            let test = &expression["match"];
            let left = &test["left"];
            let name = if let Some(key) = left["meta"]["key"].as_str() {
                key.to_owned()
            } else if let Some(payload) = left.get("payload") {
                format!(
                    "{} {}",
                    payload["protocol"].as_str().unwrap(),
                    payload["field"].as_str().unwrap()
                )
            } else {
                let key = left["ct"]["key"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{left}"));
                match left["ct"]["dir"].as_str() {
                    Some(direction) => format!("{direction} {key}"),
                    None => format!("ct {key}"),
                }
            };
            // A header of the other family matches nothing.
            let Some(value) = field(&name) else {
                assert!(
                    name.starts_with("ip6 ") || name.starts_with("original ip6 "),
                    "{name}"
                );
                continue 'rules;
            };
            let right = &test["right"];
            let found = match right.get("set") {
                Some(set) => set
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|wanted| inside(&value, wanted)),
                None => inside(&value, right),
            };
            let matched = match test["op"].as_str().unwrap() {
                "==" | "in" => found,
                "!=" => !found,
                op => panic!("{op}"),
            };
            if !matched {
                continue 'rules;
            }
        }
        panic!("a rule without a verdict: {rule}");
    }
    "policy"
}

/// With `route_localnet` a tailnet packet addressed to 127.0.0.1 could be
/// translated by a loopback-only publication: ManyFW's FORWARD chain drops it,
/// whatever else it admits.
#[test]
fn a_loopback_destination_translated_from_outside_is_dropped() {
    let text = public_web_from("any", "ports = [80, 8202]");
    let plan = as_captured().reviewed(&text).1;
    let listing = super::tests_v2::listed(&plan);
    let packet = |input: &str, source: &str, original: &str| {
        vec![
            ("nfproto", Value::from("ipv4")),
            ("l4proto", "tcp".into()),
            ("iifname", input.into()),
            ("iifkind", "tun".into()),
            ("ip saddr", source.into()),
            ("ct state", "new".into()),
            ("ct status", "dnat".into()),
            ("original ip daddr", original.into()),
            ("original proto-dst", 8202.into()),
        ]
    };
    for (input, source) in [("tailscale0", "100.100.1.2"), ("ens3", "198.51.100.9")] {
        let loopback = packet(input, source, "127.0.0.1");
        assert_eq!(verdict(&listing, "forward", &loopback), "drop", "{input}");
        // The same connection to an address of this host is admitted.
        let public = packet(input, source, "203.0.113.10");
        assert_eq!(verdict(&listing, "forward", &public), "accept", "{input}");
    }
}

/// Opening a port to the internet excuses nothing: a guard that drops the
/// uplink, and a translation of the port that is not a container's, refuse
/// as they do for a private source, and the latter is drift later.
#[test]
fn a_public_source_still_refuses_a_guard_drop_and_a_foreign_translation() {
    let text = public_web_from("any", "ports = [8201]");
    let reasons = guarded(&["en*", "eth*"]).refusals(&text).join("; ");
    assert!(reasons.contains("chain wan"), "{reasons}");
    let foreign = translated("10.0.0.5:8201", None);
    let reasons = foreign.refusals(&text).join("; ");
    assert!(reasons.contains("10.0.0.5"), "{reasons}");
    let plan = as_captured().confirmed(&text);
    let findings = foreign.later_checks(&plan).join("; ");
    assert!(findings.contains("10.0.0.5"), "{findings}");
}

/// `host` with a Docker network created `internal`: its bridge, and the drops
/// Docker writes for what leaves or enters it.
fn with_internal_network(host: Host) -> Host {
    const BRIDGE: &str = "br-3c4d5e6f7a8b";
    let drops = [
        ("-s", "-o", "saddr", "oifname"),
        ("-d", "-i", "daddr", "iifname"),
    ];
    let v4 = drops
        .iter()
        .fold(host.v4, |save, (address, interface, _, _)| {
            let mark = ":DOCKER-USER - [0:0]\n";
            let at = save.find(mark).unwrap() + mark.len();
            let rule = format!(
                "[0:0] -A DOCKER-INTERNAL ! {address} 10.99.0.0/24 {interface} {BRIDGE} -j DROP\n"
            );
            let end = at + save[at..].find("COMMIT").unwrap();
            format!("{}{rule}{}", &save[..end], &save[end..])
        });
    let mut listing = host
        .listing
        .unwrap_or_else(|| serde_json::from_str(RULESET).unwrap());
    for (handle, (_, _, field, key)) in (3000..).zip(drops) {
        listing["nftables"].as_array_mut().unwrap().push(
            serde_json::json!({"rule": {"family": "ip", "table": "filter",
            "chain": "DOCKER-INTERNAL", "handle": handle, "expr": [
                {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": field}},
                    "right": {"prefix": {"addr": "10.99.0.0", "len": 24}}}},
                {"match": {"op": "==", "left": {"meta": {"key": key}}, "right": BRIDGE}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}}),
        );
    }
    Host {
        v4,
        listing: Some(listing),
        foreign_bridge: Some(BRIDGE),
        ..host
    }
}

/// What Docker drops coming from an internal network is between containers,
/// which the exemption decides: a source that names no interface is not
/// refused for it, planned before or after the network exists, nor is one
/// whose private range holds the container networks.
#[test]
fn an_internal_network_does_not_refuse_a_published_source() {
    for source in ["any", "cidr:172.16.0.0/12", "cidr:203.0.113.0/24"] {
        let text = public_web_from(source, "ports = [8201, 8203]");
        let plan = as_captured().confirmed(&text);
        let internal = with_internal_network(as_captured());
        assert_eq!(
            internal.later_checks(&plan),
            Vec::<String>::new(),
            "{source}"
        );
        internal.admit(&text);
    }
}

/// A deny to this host's address does not reach a connection Docker forwards:
/// planning refuses it before a `host:published` allow, whatever form names
/// the address, unless it provably cannot overlap.
#[test]
fn a_deny_to_this_hosts_address_is_not_outranked_by_a_published_allow() {
    let deny = |source: &str, destination: &str, ports: &str, priority: u32| {
        format!(
            "{INTENT}\n[zones.office]\nsubnets = [\"198.51.100.0/24\"]\n\n[[rules]]\nid = \"office-block\"\nsource = \"{source}\"\ndestination = \"{destination}\"\nprotocol = \"tcp\"\nports = [{ports}]\naction = \"deny\"\npriority = {priority}\n"
        )
    };
    let host = as_captured();
    for destination in [
        "cidr:203.0.113.10/32",
        "cidr:203.0.113.0/24",
        "cidr:0.0.0.0/0",
        "cidr:2001:db8::10/128",
        "cidr:172.18.0.1/32",
    ] {
        let reasons = host
            .refusals(&deny("zone:office", destination, "8201", 1))
            .join("; ");
        assert!(
            reasons.contains("deny rule office-block cannot stop")
                && reasons.contains("docker:<id>"),
            "{destination}: {reasons}"
        );
    }
    for (label, text) in [
        (
            "another host's address",
            deny("zone:office", "cidr:198.51.100.7/32", "8201", 1),
        ),
        (
            "loopback",
            deny("zone:office", "cidr:127.0.0.0/8", "8201", 1),
        ),
        (
            "a later deny",
            deny("zone:office", "cidr:203.0.113.10/32", "8201", 99),
        ),
        (
            "disjoint sources",
            deny("zone:wan", "cidr:203.0.113.10/32", "41000", 1),
        ),
    ] {
        assert_eq!(host.refusals(&text), Vec::<String>::new(), "{label}");
    }
}

/// An address this host gains after the Apply, inside a deny's destination,
/// is drift and refuses Apply.
#[test]
fn an_address_that_enters_a_denied_destination_later_is_drift() {
    let text = format!(
        "{INTENT}\n[[rules]]\nid = \"tailnet-block\"\nsource = \"zone:tailnet\"\ndestination = \"cidr:172.20.0.1/32\"\nprotocol = \"tcp\"\nports = [8301]\naction = \"deny\"\npriority = 1\n"
    );
    let plan = as_captured().confirmed(&text);
    let findings = with_new_service().later_checks(&plan).join("; ");
    assert!(findings.contains("tailnet-block"), "findings: {findings}");
}

/// `host` as if Tailscale were not installed: none of its chains or rules.
fn without_tailscale(host: Host) -> Host {
    let strip = |save: &str| {
        save.split_inclusive('\n')
            .filter(|line| !line.contains("ts-") && !line.contains("CONNMARK"))
            .collect::<String>()
    };
    let mut listing = host
        .listing
        .unwrap_or_else(|| serde_json::from_str(RULESET).unwrap());
    listing["nftables"].as_array_mut().unwrap().retain(|entry| {
        let text = entry.to_string();
        !text.contains("\"ts-") && !text.contains("CONNMARK")
    });
    Host {
        v4: strip(&host.v4),
        v6: strip(&host.v6),
        listing: Some(listing),
        ..host
    }
}

/// SSH and a web port on this host, and the web port's containers, from one
/// source.
fn web_and_host(source: &str, host_source: &str) -> String {
    format!(
        "version = 2\ndefault_action = \"deny\"\n\n[zones.wan]\ninterfaces = [\"ens3\"]\n\n[zones.tailnet4]\nsubnets = [\"100.64.0.0/10\"]\n\n[[rules]]\nid = \"host-web\"\nsource = \"{host_source}\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22, 80]\naction = \"allow\"\npriority = 10\n\n[[rules]]\nid = \"published-web\"\nsource = \"{source}\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [80]\naction = \"allow\"\npriority = 20\n"
    )
}

/// A public published allow beside a `host:self` allow of the same source
/// covers Docker's translation of the port, planned before any container
/// publishes it. What it leaves out, IPv4 sources in 100.64.0.0/10, is a
/// named warning, never a refusal or drift.
#[test]
fn a_public_published_allow_covers_the_host_allow_of_its_source() {
    for source in ["any", "cidr:0.0.0.0/0", "zone:wan"] {
        let text = web_and_host(source, source);
        let before = without_tailscale(as_captured());
        before.admit(&text);
        let (bundle, plan) = before.reviewed(&text);
        assert!(
            bundle.plan.input_warnings.iter().any(|warning| warning
                .contains("rule host-web: IPv4 sources in 100.64.0.0/10")
                && warning.contains("80")
                && warning.contains("published-web")),
            "{source}: {:?}",
            bundle.plan.input_warnings
        );
        let after = without_tailscale(public_proxy(false));
        assert_eq!(after.later_checks(&plan), Vec::<String>::new(), "{source}");
        after.admit(&text);
    }
    // Sources wholly in that range are not served at all: still refused, and
    // the hint names the rule that leaves them out.
    let reasons = without_tailscale(public_proxy(false))
        .refusals(&web_and_host("any", "zone:tailnet4"))
        .join("; ");
    assert!(
        reasons.contains("published-web does not admit all of this rule's sources"),
        "{reasons}"
    );
}

/// `docker pause` freezes a container's processes and keeps its network and
/// its published ports: no drift, no refusal.
#[test]
fn a_paused_container_still_serves_its_published_ports() {
    let plan = as_captured().confirmed(INTENT);
    let paused = Host {
        paused: true,
        ..as_captured()
    };
    assert_eq!(paused.later_checks(&plan), Vec::<String>::new());
    paused.admit(INTENT);
}

/// An uplink's routes need not be one `/0`: a VPN's two halves and a
/// provider's `2000::/3` reach the Internet as well. A private range, an
/// on-link network, or a route of another table does not count.
#[test]
fn a_short_prefix_route_of_the_main_table_makes_an_uplink() {
    let route = |destination: &str, table: u32| {
        let network: ipnet::IpNet = destination.parse().unwrap();
        NetworkRoute {
            family: if network.addr().is_ipv4() {
                IpFamily::Ipv4
            } else {
                IpFamily::Ipv6
            },
            destination: network.addr(),
            prefix_length: network.prefix_len(),
            gateway: None,
            interface_index: Some(7),
            interface_name: Some("vpn0".to_owned()),
            table: Some(table),
            metric: None,
            route_type: RouteType::Unicast,
        }
    };
    let uplinks =
        |routes: &[NetworkRoute]| manyfw_core::backend::default_route_interfaces(routes).unwrap();
    for destination in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0/1",
        "128.0.0.0/1",
        "64.0.0.0/2",
        "8.0.0.0/7",
        "2000::/3",
        "2000::/15",
    ] {
        assert_eq!(
            uplinks(&[route(destination, 254)]).len(),
            1,
            "{destination}"
        );
        assert!(
            uplinks(&[route(destination, 52)]).is_empty(),
            "{destination}"
        );
    }
    for destination in [
        "10.0.0.0/8",
        "203.0.0.0/16",
        "192.168.1.0/24",
        "fc00::/7",
        "fe80::/10",
        "2001::/16",
        "2001:db8::/64",
    ] {
        assert!(
            uplinks(&[route(destination, 254)]).is_empty(),
            "{destination}"
        );
    }
}

/// Each loopback exclusion and each CGNAT exclusion the grammar can tell is
/// required of a saved accept at boot, and a source open to the internet is
/// restored with listed ports only.
#[test]
fn a_saved_accept_without_an_exclusion_or_widened_is_not_restored() {
    let star = format!(
        "{INTENT}\n[[rules]]\nid = \"every-container\"\nsource = \"docker:*\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [\"8000-8010\"]\naction = \"allow\"\npriority = 91\n"
    );
    let range = serde_json::json!({"set": [{"range": [80, 443]}]});
    let is_ports = |expression: &Value| {
        expression["match"]["left"]["payload"]["field"] == "dport"
            || expression["match"]["left"]["ct"]["key"] == "proto-dst"
    };
    let is_exclusion = |expression: &Value| {
        let right = expression["match"]["right"].to_string();
        expression["match"]["op"] == "!="
            && (right.contains("127.0.0.0")
                || right.contains("::1")
                || right.contains("100.64.0.0"))
    };
    let mut removed = 0;
    let mut widened = 0;
    for (text, public_address) in [
        (star, None),
        (public_web_from("any", "ports = [80, 443]"), None),
        (
            public_web_from("cidr:198.51.100.0/24", "ports = [80, 443]"),
            None,
        ),
        (
            public_web_from("cidr:10.0.0.0/8", "ports = [\"80-443\"]"),
            Some("198.51.100.0"),
        ),
    ] {
        let plan = as_captured().reviewed(&text).1;
        let listing = super::tests_v2::listed(&plan);
        super::validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
        let rules = listing["nftables"].as_array().unwrap();
        for (at, object) in rules.iter().enumerate() {
            let Some(expressions) = object["rule"]["expr"].as_array() else {
                continue;
            };
            if !object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
            {
                continue;
            }
            let has = |needle: &str| expressions.iter().any(|e| e.to_string().contains(needle));
            let published = has("\"fib\"") || has("\"status\"");
            let container = has("iifkind");
            if !published && !container {
                continue;
            }
            let changed = |index: usize, replacement: Option<Value>| {
                let mut listing = listing.clone();
                let expressions = listing["nftables"][at]["rule"]["expr"]
                    .as_array_mut()
                    .unwrap();
                match replacement {
                    Some(value) => expressions[index]["match"]["right"] = value,
                    None => {
                        expressions.remove(index);
                    }
                }
                listing
            };
            for (index, expression) in expressions.iter().enumerate() {
                if is_exclusion(expression) {
                    removed += 1;
                    let listing = changed(index, None);
                    assert!(
                        super::validate_reboot_checkpoint_json(&listing.to_string()).is_err(),
                        "without {expression}: {object}"
                    );
                }
            }
            let public = text.contains("source = \"any\"\ndestination = \"host:published\"\nprotocol = \"tcp\"\nports = [80")
                || text.contains("cidr:198.51.100.0/24");
            if public && has("[80,443]") {
                widened += 1;
                let index = expressions.iter().position(is_ports).unwrap();
                let listing = changed(index, Some(range.clone()));
                assert!(
                    super::validate_reboot_checkpoint_json(&listing.to_string()).is_err(),
                    "a public range: {object}"
                );
            }
            // A private source with a range, made public.
            if let Some(address) = public_address.filter(|_| has("10.0.0.0")) {
                widened += 1;
                let index = expressions
                    .iter()
                    .position(|e| e.to_string().contains("10.0.0.0"))
                    .unwrap();
                for length in [24, 0] {
                    let prefix = serde_json::json!({"prefix": {"addr": if length == 0 { "0.0.0.0" } else { address }, "len": length}});
                    let listing = changed(index, Some(prefix));
                    assert!(
                        super::validate_reboot_checkpoint_json(&listing.to_string()).is_err(),
                        "a public source /{length} with a range: {object}"
                    );
                }
            }
        }
    }
    assert!(removed >= 8 && widened >= 4, "{removed} {widened}");
}

/// The host with a fail2ban-style ban of one tailnet address in DOCKER-USER.
fn with_docker_user_ban() -> Host {
    let v4 = SAVE_V4.replace(
        "[0:0] -A FORWARD -j DOCKER-USER\n",
        "[0:0] -A FORWARD -j DOCKER-USER\n[0:0] -A DOCKER-USER -s 100.100.1.2/32 -j DROP\n",
    );
    assert_ne!(v4, SAVE_V4);
    let mut listing: Value = serde_json::from_str(RULESET).unwrap();
    listing["nftables"].as_array_mut().unwrap().push(
        serde_json::json!({"rule": {"family": "ip", "table": "filter",
        "chain": "DOCKER-USER", "handle": 950, "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                "right": "100.100.1.2"}},
            {"drop": null}
        ]}}),
    );
    Host {
        v4,
        listing: Some(listing),
        ..as_captured()
    }
}

/// `forward-check`'s published-port check of `plan` on `host`, with the
/// Docker observation `docker`: its drift, and its notes.
fn published_check(
    host: &Host,
    plan: &TransactionPlan,
    docker: &DockerDiscoveryResult,
) -> (Option<String>, Vec<String>) {
    let mut notes = Vec::new();
    let drift = super::forward_check::check_published_ports(
        plan,
        docker,
        &host.captured(),
        || host.live_links(),
        host.delivery(),
        &|| Ok(host.observation().routes.records),
        &mut notes,
    )
    .unwrap();
    (drift, notes)
}

/// A drop or reject that another manager adds to what the policy allows only
/// restricts: as the boot restore, `forward-check` names it and reports no
/// drift. A translation is no such thing.
#[test]
fn a_foreign_ban_is_named_and_is_not_drift() {
    let plan = as_captured().confirmed(INTENT);
    let banned = with_docker_user_ban();
    let (drift, notes) = published_check(&banned, &plan, &banned.live_docker());
    assert_eq!(drift, None);
    assert!(
        notes.iter().any(|note| note.contains("DOCKER-USER")),
        "{notes:?}"
    );
    // Apply and `status`'s `conflicts` still say it.
    assert!(
        banned
            .admit_live(&plan)
            .unwrap_err()
            .contains("DOCKER-USER")
    );
    let translated = with_foreign_native_dnat();
    let (drift, _) = published_check(&translated, &plan, &translated.live_docker());
    assert!(drift.unwrap().contains("foreign rule"));
}

/// The boot restore makes no shadow-only exception for a policy that
/// translates addresses, and neither does `forward-check`.
#[test]
fn a_foreign_ban_beside_a_translating_policy_is_drift() {
    // Without the UDP allows, a UDP translation overlaps none of the rules.
    let tcp = INTENT
        .split("[[rules]]")
        .filter(|rule| !rule.contains("-udp\""))
        .collect::<Vec<_>>()
        .join("[[rules]]");
    let plan = as_captured().confirmed(&format!(
        "{tcp}\n[[nat]]\nid = \"own\"\nchain = \"dstnat\"\naction = \"redirect\"\nsource = \"zone:tailnet\"\ndestination = \"host:self\"\nprotocol = \"udp\"\nports = [9100]\nto_port = 9101\npriority = 5\n"
    ));
    assert_eq!(
        published_check(&as_captured(), &plan, &as_captured().live_docker()).0,
        None
    );
    let banned = with_docker_user_ban();
    let (drift, notes) = published_check(&banned, &plan, &banned.live_docker());
    let drift = drift.expect("a translating policy has no shadow-only exception");
    assert!(
        drift.contains("DOCKER-USER") && drift.contains("NAT"),
        "{drift}"
    );
    assert!(notes.is_empty(), "{notes:?}");
}

/// A container recreated between `forward-check`'s Docker read and its
/// firewall capture looks moved once: the second read is what is reported.
#[test]
fn a_redeploy_between_the_reads_is_not_drift() {
    let plan = as_captured().confirmed(INTENT);
    let stale = public_proxy(false).live_docker();
    let after = public_proxy(true);
    assert!(published_check(&after, &plan, &stale).0.is_some());
    let mut reads = [stale.clone(), after.live_docker()].into_iter();
    let found = super::forward_check::reread_once(
        || published_check(&after, &plan, &reads.next().unwrap()).0,
        Option::is_none,
    );
    assert_eq!(found, None);
    // What stays wrong is reported, and nothing is read a third time.
    let mut reads = 0;
    let found = super::forward_check::reread_once(
        || {
            reads += 1;
            published_check(&after, &plan, &stale).0
        },
        Option::is_none,
    );
    assert!(found.is_some() && reads == 2, "{found:?} {reads}");
}

/// The rules of one operation share one comment digest (`lo`, the named
/// bridges and each name pattern of the exemption): an interrupted Apply is
/// verified by each rule's own expression at its own place, never by digest.
#[test]
fn rules_sharing_one_comment_digest_are_verified_one_by_one() {
    let plan = as_captured().confirmed(INTENT);
    let listing = super::tests_v2::listed(&plan);
    let verified = |listing: &Value| NftBackend::verify_interrupted_plan(&plan, listing).is_ok();
    assert!(verified(&listing));
    let mut shared = std::collections::BTreeMap::<String, Vec<usize>>::new();
    for (index, object) in listing["nftables"].as_array().unwrap().iter().enumerate() {
        if let Some(comment) = object["rule"]["comment"].as_str() {
            shared.entry(comment.to_owned()).or_default().push(index);
        }
    }
    shared.retain(|_, indexes| indexes.len() > 1);
    // IPv4 and IPv6: `lo`, the named bridges and sixteen patterns each.
    assert!(
        shared
            .values()
            .filter(|indexes| indexes.len() == 18)
            .count()
            >= 2,
        "{shared:?}"
    );
    for indexes in shared.values() {
        for pair in indexes.windows(2) {
            // One rule twice and its neighbour missing, the same digests.
            let mut duplicated = listing.clone();
            duplicated["nftables"][pair[1]] = listing["nftables"][pair[0]].clone();
            assert!(!verified(&duplicated), "duplicated {pair:?}");
            let mut swapped = duplicated;
            swapped["nftables"][pair[0]] = listing["nftables"][pair[1]].clone();
            swapped["nftables"][pair[1]] = listing["nftables"][pair[0]].clone();
            assert!(!verified(&swapped), "swapped {pair:?}");
        }
    }
}
