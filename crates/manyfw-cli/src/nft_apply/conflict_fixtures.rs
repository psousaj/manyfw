//! Planner and Apply-validation coverage of the issue #55 fixtures in
//! `fixtures/conflicts/` (synthesized, and real captures in `captured/`; see
//! the README there and the `captured` module). Each fixture
//! has allows that must pass and allows a real foreign drop, reject, or
//! translation defeats, which must be refused.

use super::*;
use manyfw_core::backend::{
    AddressFamily, BackendCapabilityObservation, BackendKind, BackendMode, BackendObservation,
    CapabilityState, Hook, HookObservation, Ownership, PacketPath, PlanApplicability, Planner,
    PlannerInput, ResourceObservation,
};
use manyfw_core::{PortRange, PortScope, Protocol, Rule, Selector, Zone};
use std::collections::BTreeMap;

fn backend_message(error: &TransactionError) -> &str {
    match error {
        TransactionError::Backend(message) => message,
        other => panic!("expected a backend refusal, got {other:?}"),
    }
}

struct Fixture {
    /// The addresses the modelled host holds (loopback is implied).
    local: &'static [&'static str],
    /// A captured `ip -j address show`, whose addresses replace `local`.
    addresses_json: Option<&'static str>,
    /// A captured `/proc/net/ip_tables_names` (`filter` otherwise).
    legacy_tables_v4: Option<&'static str>,
    ruleset: &'static str,
    v4: Option<&'static str>,
    v6: Option<&'static str>,
    legacy_v4: Option<&'static str>,
}

/// Docker in iptables mode publishing 18081 to container 172.17.0.2:8080:
/// the real capture (KVM run 47245246082), which replaced the synthesized
/// fixture of the same shape.
const DOCKER_IPTABLES: Fixture = Fixture {
    local: &[],
    ruleset: include_str!("fixtures/conflicts/captured/docker-iptables-published-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/captured/docker-iptables-published-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/captured/docker-iptables-published-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
    addresses_json: Some(include_str!(
        "fixtures/conflicts/captured/docker-iptables-published-addresses.json"
    )),
    legacy_tables_v4: Some(include_str!(
        "fixtures/conflicts/captured/docker-iptables-published-legacy-tables-v4.txt"
    )),
};
const DOCKER_NFTABLES: Fixture = Fixture {
    local: &["192.0.2.10", "172.17.0.1", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/docker-nftables-published-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: None,
    addresses_json: None,
    legacy_tables_v4: None,
};
const UFW: Fixture = Fixture {
    local: &["192.0.2.10", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/ufw-ruleset.json"),
    v4: Some(include_str!("fixtures/conflicts/ufw-iptables-save-v4.txt")),
    v6: Some(include_str!("fixtures/conflicts/ufw-ip6tables-save-v6.txt")),
    legacy_v4: None,
    addresses_json: None,
    legacy_tables_v4: None,
};
const UFW_DOCKER: Fixture = Fixture {
    local: &["192.0.2.10", "172.17.0.1", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/ufw-docker-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/ufw-docker-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/ufw-docker-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
    addresses_json: None,
    legacy_tables_v4: None,
};
const FIREWALLD: Fixture = Fixture {
    local: &["192.0.2.10", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/firewalld-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: None,
    addresses_json: None,
    legacy_tables_v4: None,
};
const FIREWALLD_DOCKER: Fixture = Fixture {
    local: &["192.0.2.10", "172.17.0.1", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/firewalld-docker-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/firewalld-docker-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/firewalld-docker-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
    addresses_json: None,
    legacy_tables_v4: None,
};
const LEGACY: Fixture = Fixture {
    local: &["192.0.2.10", "2001:db8::10"],
    ruleset: include_str!("fixtures/conflicts/legacy-active-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: Some(include_str!(
        "fixtures/conflicts/legacy-active-iptables-legacy-save-v4.txt"
    )),
    addresses_json: None,
    legacy_tables_v4: None,
};

impl Fixture {
    fn addresses(&self) -> Vec<std::net::IpAddr> {
        if let Some(json) = self.addresses_json {
            let interfaces: Vec<serde_json::Value> = serde_json::from_str(json).unwrap();
            return interfaces
                .iter()
                .flat_map(|interface| interface["addr_info"].as_array().unwrap().iter())
                .map(|info| info["local"].as_str().unwrap().parse().unwrap())
                .collect();
        }
        self.local
            .iter()
            .map(|address| address.parse().unwrap())
            .collect()
    }

    fn document(&self) -> serde_json::Value {
        serde_json::from_str(self.ruleset).unwrap()
    }

    fn dumps(&self) -> manyfw_linux::IptablesNftDumps {
        manyfw_linux::IptablesNftDumps {
            ipv4: self.v4.map(str::to_owned),
            ipv6: self.v6.map(str::to_owned),
        }
    }

    fn legacy(&self) -> manyfw_linux::LegacyFirewallObservation {
        match self.legacy_v4 {
            Some(dump) => manyfw_linux::legacy_observation_from_dump(
                dump.as_bytes(),
                AddressFamily::Ipv4,
                &self.legacy_tables_v4.map_or_else(
                    || vec!["filter".to_owned()],
                    |tables| tables.lines().map(str::to_owned).collect(),
                ),
            )
            .expect("legacy fixture parses"),
            None => manyfw_linux::LegacyFirewallObservation::default(),
        }
    }

    /// Apply's pre-mutation foreign-rule validation.
    fn apply(&self, allow: &Allow) -> TxResult<()> {
        self.apply_with(allow, &self.dumps())
    }

    fn apply_with(&self, allow: &Allow, dumps: &manyfw_linux::IptablesNftDumps) -> TxResult<()> {
        // The host holds the address an allow is bound to.
        let mut addresses = self.addresses();
        addresses.extend(
            allow
                .host
                .map(|address| address.parse::<std::net::IpAddr>().unwrap()),
        );
        let sources: manyfw_core::backend::LocalSources =
            addresses.into_iter().map(ipnet::IpNet::from).collect();
        // What it delivers locally, as the live read derives it.
        let mut delivery = sources.networks.clone();
        delivery.push("127.0.0.0/8".parse().unwrap());
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            delivery.extend(manyfw_core::backend::always_local_delivery(family));
        }
        validate_foreign_rules_with_delivery(
            &self.document(),
            &allow.operations(),
            &self.legacy(),
            dumps,
            Some(sources),
            Some(delivery.into()),
            &[],
        )
    }

    /// The planner, given the observation `observe_firewall` builds from
    /// the same state.
    fn plan(&self, allow: &Allow) -> manyfw_core::backend::DiagnosticPlan {
        let document = self.document();
        let mut ruleset = manyfw_linux::nft_foreign_ruleset(&document, &self.dumps());
        let legacy = self.legacy();
        ruleset.chains.extend(legacy.chains.clone());
        let mut rules = manyfw_linux::parse_nft_rule_observations(self.ruleset.as_bytes()).unwrap();
        rules.extend(legacy.rules);
        Planner::plan(&allow.planner_input(rules, ruleset, &self.addresses()))
    }
}

struct Allow {
    family: AddressFamily,
    port: u16,
    source: &'static str,
    host: Option<&'static str>,
}

fn allow(port: u16, source: &'static str, host: Option<&'static str>) -> Allow {
    Allow {
        family: if source.contains(':') {
            AddressFamily::Ipv6
        } else {
            AddressFamily::Ipv4
        },
        port,
        source,
        host,
    }
}

impl Allow {
    fn operations(&self) -> Vec<PlanOperation> {
        let source: ipnet::IpNet = self.source.parse().unwrap();
        vec![PlanOperation::EnsureRule {
            excluded_destination_interfaces: Box::new(Vec::new()),
            source_set: None,
            rule_id: "issue55-allow".into(),
            source: Selector::Cidr(source),
            source_interfaces: Vec::new(),
            source_subnets: Box::new(vec![source]),
            destination: Selector::Host(match self.host {
                Some(address) => format!("local-address:{address}"),
                None => "local-host".into(),
            }),
            priority: 10,
            requires_dnat_original_destination: false,
            requires_conntrack: false,
            path: PacketPath::Input,
            family: self.family,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            ports: PortScope::Specific(vec![PortRange {
                start: self.port,
                end: self.port,
            }]),
            host_port: None,
            container_port: None,
            publication: None,
            container_targets: Box::default(),
            host_address: Box::new(self.host.map(|address| address.parse().unwrap())),
            managed_resource: Some(match self.family {
                AddressFamily::Ipv4 => "manyfw-input-v4".into(),
                AddressFamily::Ipv6 => "manyfw-input-v6".into(),
            }),
            destination_subnets: Box::default(),
            destination_interfaces: Box::default(),
            excluded_source_interfaces: Box::default(),
        }]
    }

    fn planner_input(
        &self,
        rules: Vec<manyfw_core::backend::ObservedFirewallRule>,
        ruleset: manyfw_core::backend::ForeignRuleset,
        local: &[std::net::IpAddr],
    ) -> PlannerInput {
        let mut host = manyfw_core::fixtures::host_observation();
        // Apply is given known local sources here; the planner sees the
        // same host, with non-local bind off for both families.
        host.nonlocal_bind = manyfw_core::host::NonlocalBindObservation {
            ipv4: manyfw_core::host::NonlocalBind::Value("0".into()),
            ipv6: manyfw_core::host::NonlocalBind::Value("0".into()),
        };
        let mut addresses = local.to_vec();
        addresses.push("127.0.0.1".parse().unwrap());
        addresses.push("::1".parse().unwrap());
        if let Some(address) = self.host {
            addresses.push(address.parse().unwrap());
        }
        addresses.sort();
        addresses.dedup();
        for address in addresses {
            host.addresses
                .records
                .push(manyfw_core::host::InterfaceAddress {
                    interface_index: None,
                    interface_name: None,
                    address,
                    prefix_length: None,
                    scope: manyfw_core::host::AddressScope::Global,
                });
            // The kernel's local-table route for each address.
            host.routes.records.push(manyfw_core::host::NetworkRoute {
                family: if address.is_ipv4() {
                    manyfw_core::host::IpFamily::Ipv4
                } else {
                    manyfw_core::host::IpFamily::Ipv6
                },
                destination: address,
                prefix_length: if address.is_ipv4() { 32 } else { 128 },
                gateway: None,
                interface_index: None,
                interface_name: None,
                table: Some(255),
                metric: None,
                route_type: manyfw_core::host::RouteType::Local,
            });
        }
        PlannerInput {
            policy: manyfw_core::NormalizedPolicy {
                version: 1,
                default_action: Action::Allow,
                zones: BTreeMap::from([(
                    "peers".into(),
                    Zone {
                        interfaces: Vec::new(),
                        subnets: vec![self.source.parse().unwrap()],
                    },
                )]),
                rules: vec![Rule {
                    id: "issue55-allow".into(),
                    source: Selector::Zone("peers".into()),
                    destination: Selector::Host(match self.host {
                        Some(address) => format!("local-address:{address}"),
                        None => "local-host".into(),
                    }),
                    protocol: Protocol::Tcp,
                    ports: PortScope::Specific(vec![PortRange {
                        start: self.port,
                        end: self.port,
                    }]),
                    action: Action::Allow,
                    priority: 10,
                }],
                nat: Vec::new(),
            },
            observation: manyfw_core::snapshot::ObservationSnapshot::compose(
                manyfw_core::fixtures::docker_result(),
                host,
            ),
            backend: BackendCapabilityObservation {
                observation: BackendObservation {
                    backend: BackendKind::Nftables,
                    mode: BackendMode::NativeNftables,
                    identity: "issue55-fixture".into(),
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
                    rules,
                    ruleset: Some(ruleset),
                    limitations: Vec::new(),
                    owned_table: None,
                    hooks_without_foreign_chains: Vec::new(),
                },
                capabilities: manyfw_core::fixtures::capabilities(CapabilityState::Supported),
                family_limitations: BTreeMap::new(),
                nft_runtime: Some(manyfw_core::fixtures::healthy_nft_runtime()),
            },
        }
    }
}

#[track_caller]
fn passes(fixture: &Fixture, allow: &Allow) {
    if let Err(error) = fixture.apply(allow) {
        panic!("Apply refused: {error:?}");
    }
    let plan = fixture.plan(allow);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:#?}",
        plan.operations
    );
}

/// Refused by both Apply and the planner; returns Apply's reason.
#[track_caller]
fn refused(fixture: &Fixture, allow: &Allow, code: &str, needles: &[&str]) -> String {
    let message = match fixture.apply(allow) {
        Ok(()) => panic!("Apply accepted an allow that must be refused"),
        Err(error) => backend_message(&error).to_owned(),
    };
    let plan = fixture.plan(allow);
    assert!(
        matches!(plan.applicability, PlanApplicability::Blocked { .. }),
        "{:#?}",
        plan.operations
    );
    let diagnostics = plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::Diagnostic { code, detail } => Some((code.clone(), detail.clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        diagnostics
            .iter()
            .any(|(found, detail)| found == code
                && needles.iter().all(|needle| detail.contains(needle))),
        "expected {code} with {needles:?}, got {diagnostics:#?}"
    );
    message
}

#[test]
fn docker_iptables_published_port_admits_unrelated_host_allows() {
    // A host-address allow on another port: Docker's raw drop concerns the
    // container address, its DNAT another port, its masquerade another
    // source, and its filter drops only the forward path.
    passes(
        &DOCKER_IPTABLES,
        &allow(5432, "198.51.100.0/24", Some("192.0.2.10")),
    );
    // The loopback shape the KVM scenario uses (locally generated traffic
    // crosses Docker's nat OUTPUT jump and POSTROUTING masquerade).
    passes(
        &DOCKER_IPTABLES,
        &allow(65434, "127.0.0.1/32", Some("127.0.0.1")),
    );
    // Without the iptables-nft dumps Docker's DNAT target is opaque: it
    // could turn other traffic into this allow's, so it fails closed.
    let error = DOCKER_IPTABLES
        .apply_with(
            &allow(5432, "198.51.100.0/24", Some("192.0.2.10")),
            &manyfw_linux::IptablesNftDumps::default(),
        )
        .unwrap_err();
    assert!(
        backend_message(&error).contains("rewrites into the allowed traffic"),
        "{error:?}"
    );
}

#[test]
fn docker_iptables_published_port_refuses_the_published_port() {
    // The published port is translated to the container: it never reaches
    // INPUT, so an allow for it on this host is a conflict.
    refused(
        &DOCKER_IPTABLES,
        &allow(18081, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["table nat chain DOCKER", "172.17.0.2 port 8080"],
    );
    // Without the dump the DNAT target is opaque: still refused.
    let error = DOCKER_IPTABLES
        .apply_with(
            &allow(18081, "198.51.100.0/24", Some("192.0.2.10")),
            &manyfw_linux::IptablesNftDumps::default(),
        )
        .unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("table nat chain DOCKER"),
        "{error:?}"
    );
    // An allow on the container port that names no host address is
    // delivered to this host, never to the container address Docker's raw
    // drop discards (KVM run 48409859852): disjoint from it now that the
    // host's deliverable destinations are known.
    passes(&DOCKER_IPTABLES, &allow(8080, "198.51.100.0/24", None));
}

#[test]
fn docker_iptables_host_refuses_an_allow_a_foreign_rule_really_drops() {
    let mut document = DOCKER_IPTABLES.document();
    let entries = document["nftables"].as_array_mut().unwrap();
    entries.push(serde_json::json!({"table":{"family":"inet","name":"site","handle":900}}));
    entries.push(serde_json::json!({"chain":{"family":"inet","table":"site","name":"input","handle":901,"type":"filter","hook":"input","prio":0,"policy":"accept"}}));
    entries.push(serde_json::json!({"rule":{"family":"inet","table":"site","chain":"input","handle":902,"expr":[
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":5432}},
        {"drop":null}]}}));
    let allow = allow(5432, "198.51.100.0/24", Some("192.0.2.10"));
    let error = validate_foreign_rules_with(
        &document,
        &allow.operations(),
        &manyfw_linux::LegacyFirewallObservation::default(),
        &DOCKER_IPTABLES.dumps(),
        Some(
            DOCKER_IPTABLES
                .addresses()
                .into_iter()
                .map(ipnet::IpNet::from)
                .collect(),
        ),
        &[],
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains(
            "conflicts with foreign rule table site chain input hook Input priority 0 handle 902"
        ),
        "{error:?}"
    );
}

#[test]
fn docker_nftables_published_port_admits_unrelated_host_allows() {
    passes(
        &DOCKER_NFTABLES,
        &allow(5432, "198.51.100.0/24", Some("192.0.2.10")),
    );
    passes(
        &DOCKER_NFTABLES,
        &allow(65434, "127.0.0.1/32", Some("127.0.0.1")),
    );
    passes(
        &DOCKER_NFTABLES,
        &allow(5432, "2001:db8:1::/64", Some("2001:db8::10")),
    );
}

#[test]
fn docker_nftables_published_port_refuses_translated_and_rewritten_traffic() {
    refused(
        &DOCKER_NFTABLES,
        &allow(8080, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["chain nat-prerouting-and-output", "172.17.0.2 port 80"],
    );
    // Locally generated traffic from the bridge subnet is masqueraded before
    // it is looped back to INPUT: the source this allow names may change.
    refused(
        &DOCKER_NFTABLES,
        &allow(5432, "172.17.0.0/16", Some("192.0.2.10")),
        "foreign_drop_possible_conflict",
        &[
            "chain nat-postrouting-out__docker0",
            "source address translation",
        ],
    );
}

#[test]
fn ufw_admits_an_allow_ufw_permits() {
    passes(&UFW, &allow(22, "198.51.100.0/24", None));
    passes(&UFW, &allow(22, "198.51.100.0/24", Some("192.0.2.10")));
    passes(
        &UFW_DOCKER,
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
    );
}

#[test]
fn ufw_refuses_an_allow_ufw_drops() {
    // Not permitted by UFW: its INPUT policy drops it. With the destination
    // named, the path is fully modelled and the conflict is proven.
    refused(
        &UFW,
        &allow(8443, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["foreign drop policy table filter chain INPUT hook Input priority 0"],
    );
    // Without one, UFW's multicast accepts make the destination split
    // uncertain: still refused, as a possible conflict.
    refused(
        &UFW,
        &allow(8443, "198.51.100.0/24", None),
        "foreign_drop_possible_conflict",
        &["foreign drop policy table filter chain INPUT hook Input priority 0"],
    );
    // Explicitly denied by UFW.
    refused(
        &UFW,
        &allow(3306, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &[
            "chain ufw-user-input",
            "reached from base chain filter INPUT",
        ],
    );
    refused(
        &UFW_DOCKER,
        &allow(8080, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["table nat chain DOCKER", "172.17.0.2 port 80"],
    );
}

#[test]
fn ufw_remaining_limits_still_refuse() {
    // ip6tables' `rt` extension (routing-header type 0) is read as undecided:
    // the drop behind it stays a possible conflict for every IPv6 allow.
    refused(
        &UFW,
        &allow(22, "2001:db8:1::/64", None),
        "foreign_drop_possible_conflict",
        &["chain ufw6-before-input", "cannot be fully analyzed"],
    );
    // Without the iptables-nft dump UFW's address-type and conntrack
    // matches are opaque, so its drops stay possible conflicts.
    let error = UFW
        .apply_with(
            &allow(22, "198.51.100.0/24", None),
            &manyfw_linux::IptablesNftDumps::default(),
        )
        .unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    // A dump that does not correlate (a rule missing) is not used.
    let mut dumps = UFW.dumps();
    dumps.ipv4 = dumps.ipv4.map(|dump| {
        dump.replace(
            "[0:0] -A ufw-user-input -p tcp -m tcp --dport 3306 -j DROP\n",
            "",
        )
    });
    let error = UFW
        .apply_with(&allow(22, "198.51.100.0/24", None), &dumps)
        .unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
}

#[test]
fn firewalld_admits_an_allow_its_zone_permits() {
    passes(&FIREWALLD, &allow(22, "198.51.100.0/24", None));
    passes(
        &FIREWALLD,
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
    );
    passes(
        &FIREWALLD_DOCKER,
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
    );
}

#[test]
fn firewalld_refuses_an_allow_its_zone_rejects() {
    refused(
        &FIREWALLD,
        &allow(8443, "198.51.100.0/24", None),
        "foreign_drop_possible_conflict",
        &["table firewalld chain filter_IN_public_to_HOST"],
    );
    // IPv6 reverse-path filtering (`fib ... oif missing drop`) is not
    // modelled: every IPv6 allow stays a possible conflict.
    refused(
        &FIREWALLD,
        &allow(22, "2001:db8:1::/64", None),
        "foreign_drop_possible_conflict",
        &["chain filter_PREROUTING"],
    );
    refused(
        &FIREWALLD_DOCKER,
        &allow(8080, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["table nat chain DOCKER", "172.17.0.2 port 80"],
    );
}

#[test]
fn legacy_user_chains_are_followed() {
    // The fail2ban-style chain only rejects one other source, then returns.
    passes(&LEGACY, &allow(22, "198.51.100.0/24", None));
    refused(
        &LEGACY,
        &allow(22, "203.0.113.0/24", None),
        "foreign_drop_conflict",
        &[
            "table iptables-legacy/filter chain f2b-sshd",
            "reached from base chain iptables-legacy/filter INPUT",
        ],
    );
    refused(
        &LEGACY,
        &allow(65499, "198.51.100.0/24", None),
        "foreign_drop_conflict",
        &["table iptables-legacy/filter chain INPUT"],
    );
}

/// The issue #55 refusal measurement: realistic allows against every
/// fixture, each refusal classified by its cause. Run with
/// `cargo test -p manyfw measure_realistic_allows -- --ignored --nocapture`.
#[test]
#[ignore = "measurement report, not a check"]
fn measure_realistic_allows() {
    let fixtures = [
        ("docker-nftables", &DOCKER_NFTABLES),
        ("ufw", &UFW),
        ("ufw-docker", &UFW_DOCKER),
        ("firewalld", &FIREWALLD),
        ("firewalld-docker", &FIREWALLD_DOCKER),
        ("legacy", &LEGACY),
    ]
    .into_iter()
    .chain(captured::CAPTURED);
    let allows = [
        ("ssh from LAN", allow(22, "192.168.1.0/24", None)),
        (
            "ssh from LAN to host",
            allow(22, "192.168.1.0/24", Some("192.168.1.10")),
        ),
        ("https from anywhere", allow(443, "0.0.0.0/0", None)),
        (
            "https from anywhere to host",
            allow(443, "0.0.0.0/0", Some("192.168.1.10")),
        ),
        (
            "postgres from bridge to host",
            allow(5432, "172.17.0.0/16", Some("172.17.0.1")),
        ),
        (
            "published port to host",
            allow(8080, "0.0.0.0/0", Some("192.168.1.10")),
        ),
        (
            "captured published port",
            allow(18081, "0.0.0.0/0", Some("192.168.1.10")),
        ),
        ("container port, any address", allow(80, "0.0.0.0/0", None)),
        ("loopback", allow(65434, "127.0.0.1/32", Some("127.0.0.1"))),
        ("ssh v6 from LAN", allow(22, "2001:db8:1::/64", None)),
        ("https v6 to host", allow(443, "::/0", Some("2001:db8::10"))),
    ];
    let cause = |detail: &str| {
        if detail.contains("rewrites into the allowed traffic") {
            "L1 pre-image"
        } else if detail.contains("may change or divert") {
            "L1/L3 rewrite"
        } else if detail.contains("translates the allowed traffic") {
            "L3/L5 translation"
        } else if detail.contains("hook Output") || detail.contains("hook Postrouting") {
            "L2 local-origin"
        } else if detail.contains("cannot be analyzed") {
            "unmodelled statement"
        } else if detail.contains("may conflict") {
            "possible drop"
        } else {
            "proven drop"
        }
    };
    let mut refused = 0;
    let mut total = 0;
    for (name, fixture) in fixtures {
        for (label, allow) in &allows {
            total += 1;
            let outcome = match fixture.apply(allow) {
                Ok(()) => "applies".to_owned(),
                Err(error) => {
                    refused += 1;
                    let detail = backend_message(&error).to_owned();
                    format!("refused [{}] {detail}", cause(&detail))
                }
            };
            println!("{name:17} | {label:30} | {outcome}");
        }
    }
    println!("refused {refused} of {total}");
}

/// What the host of `fixture` delivers locally, as `plan_local_delivery`
/// derives it from complete address and route observations: its addresses,
/// the local table's loopback, multicast, and the limited broadcast.
fn fixture_delivery(fixture: &Fixture) -> manyfw_core::backend::LocalSources {
    use manyfw_core::backend::{AddressFamily, always_local_delivery};
    let mut networks = fixture
        .addresses()
        .into_iter()
        .map(ipnet::IpNet::from)
        .collect::<Vec<_>>();
    networks.push("127.0.0.0/8".parse().unwrap());
    networks.extend(always_local_delivery(AddressFamily::Ipv4));
    networks.extend(always_local_delivery(AddressFamily::Ipv6));
    networks.sort();
    networks.dedup();
    networks.into()
}

fn validate(
    document: serde_json::Value,
    allow: &Allow,
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local: &[&str],
) -> TxResult<()> {
    validate_foreign_rules_with(
        &document,
        &allow.operations(),
        legacy,
        dumps,
        Some(
            local
                .iter()
                .map(|address| ipnet::IpNet::from(address.parse::<std::net::IpAddr>().unwrap()))
                .collect(),
        ),
        &[],
    )
}

/// The packet-verdicts suite's target namespace (run 47208229015): its own
/// addresses and its routed-NAT masquerade.
const M24_TARGET_ADDRESSES: &[&str] = &[
    "192.0.2.1",
    "192.0.2.9",
    "192.0.3.1",
    "198.51.100.1",
    "fd24::1",
    "fd24::9",
    "fd24:1::1",
];

fn m24nat() -> serde_json::Value {
    serde_json::json!({"nftables":[
        {"table":{"family":"ip","name":"m24nat","handle":1}},
        {"chain":{"family":"ip","table":"m24nat","name":"post","handle":1,"type":"nat",
            "hook":"postrouting","prio":100,"policy":"accept"}},
        {"rule":{"family":"ip","table":"m24nat","chain":"post","handle":2,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},
                "right":{"prefix":{"addr":"192.0.2.0","len":24}}}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                "right":{"prefix":{"addr":"198.51.100.0","len":24}}}},
            {"counter":{"packets":0,"bytes":0}},
            {"masquerade":null}]}}
    ]})
}

#[test]
fn packet_suite_routed_masquerade_does_not_refuse_an_allow_from_another_host() {
    // The suite's allow: tcp/65434 from the peer 192.0.2.2/32 to any local
    // address. 192.0.2.2 is not an address of the target namespace, so no
    // allowed traffic is generated locally; traffic from the peer never
    // crosses POSTROUTING on its way to INPUT.
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let dumps = manyfw_linux::IptablesNftDumps::default();
    validate(
        m24nat(),
        &allow(65434, "192.0.2.2/32", None),
        &legacy,
        &dumps,
        M24_TARGET_ADDRESSES,
    )
    .expect("the masquerade cannot touch traffic from another host");
    // Negative: an allowed source this host holds (192.0.2.1) sending to its
    // own 198.51.100.1 is locally generated and masqueraded, so the allow is
    // refused.
    let error = validate(
        m24nat(),
        &allow(65434, "192.0.2.0/24", Some("198.51.100.1")),
        &legacy,
        &dumps,
        M24_TARGET_ADDRESSES,
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("table m24nat chain post")
            && backend_message(&error).contains("source address translation"),
        "{error:?}"
    );
    // Same source, but a destination outside the masquerade's range: the
    // masquerade's own daddr match excludes it.
    validate(
        m24nat(),
        &allow(65434, "192.0.2.0/24", Some("192.0.2.1")),
        &legacy,
        &dumps,
        M24_TARGET_ADDRESSES,
    )
    .expect("the masquerade's destination match excludes this allow");
    // Unknown host addresses: every allowed source may be local (fail closed).
    let error = validate_foreign_rules_with(
        &m24nat(),
        &allow(65434, "192.0.2.2/32", None).operations(),
        &legacy,
        &dumps,
        None,
        &[],
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    // KVM run 47238659502: the live observation was attempted, but this
    // host's IPv4 local sources are unknown. The refusal stays (fail
    // closed) and says why, for the next run's evidence.
    let observed = |unknown: Vec<(manyfw_core::backend::AddressFamily, String)>| {
        let mut sources: manyfw_core::backend::LocalSources = M24_TARGET_ADDRESSES
            .iter()
            .map(|address| ipnet::IpNet::from(address.parse::<std::net::IpAddr>().unwrap()))
            .collect();
        sources.unknown = unknown;
        validate_foreign_rules_with(
            &m24nat(),
            &allow(65434, "192.0.2.2/32", None).operations(),
            &legacy,
            &dumps,
            Some(sources),
            &[],
        )
    };
    let error = observed(vec![(
        manyfw_core::backend::AddressFamily::Ipv4,
        "the route dump failed: EPERM".into(),
    )])
    .unwrap_err();
    assert!(
        backend_message(&error).contains("table m24nat chain post")
            && backend_message(&error).ends_with(
                " [locally generated traffic was analysed for every allowed source: this host's IPv4 local sources are unknown: the route dump failed: EPERM]"
            ),
        "{error:?}"
    );
    // Only the allow's own family matters: an unknown IPv6 leaves it.
    observed(vec![(
        manyfw_core::backend::AddressFamily::Ipv6,
        "/proc/sys/net/ipv6/ip_nonlocal_bind cannot be read".into(),
    )])
    .expect("the IPv6 local sources do not bound an IPv4 allow");
}

#[test]
fn named_set_values_are_never_read_as_literals() {
    // H1: `meta l4proto`, `ip protocol` and `fib daddr type` against a named
    // set stay opaque, so a drop behind them is a possible conflict.
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let dumps = manyfw_linux::IptablesNftDumps::default();
    for (left, right) in [
        (
            serde_json::json!({"meta":{"key":"l4proto"}}),
            serde_json::json!("@protocols"),
        ),
        (
            serde_json::json!({"payload":{"protocol":"ip","field":"protocol"}}),
            serde_json::json!("@protocols"),
        ),
        (
            serde_json::json!({"fib":{"result":"type","flags":["daddr"]}}),
            serde_json::json!("@types"),
        ),
        (
            serde_json::json!({"fib":{"result":"type","flags":["daddr"]}}),
            serde_json::json!("not-a-type"),
        ),
    ] {
        let document = serde_json::json!({"nftables":[
            {"chain":{"family":"inet","table":"t","name":"in","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"inet","table":"t","chain":"in","handle":1,"expr":[
                {"match":{"op":"!=","left":left,"right":right}},{"drop":null}]}}
        ]});
        let error = validate(
            document,
            &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
            &legacy,
            &dumps,
            &["192.0.2.10"],
        )
        .unwrap_err();
        assert!(
            backend_message(&error).contains("may conflict"),
            "{right}: {error:?}"
        );
    }
    // `ip protocol` carries its IPv4 dependency in inet: an IPv6 allow is
    // not dropped by `ip protocol tcp drop`.
    let document = serde_json::json!({"nftables":[
        {"chain":{"family":"inet","table":"t","name":"in","hook":"input","prio":0,"policy":"accept"}},
        {"rule":{"family":"inet","table":"t","chain":"in","handle":1,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"protocol"}},"right":"tcp"}},
            {"drop":null}]}}
    ]});
    validate(
        document.clone(),
        &allow(22, "2001:db8:1::/64", Some("2001:db8::10")),
        &legacy,
        &dumps,
        &["2001:db8::10"],
    )
    .expect("ip protocol never matches IPv6");
    validate(
        document,
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
        &legacy,
        &dumps,
        &["192.0.2.10"],
    )
    .unwrap_err();
}

#[test]
fn conntrack_state_before_conntrack_in_an_iptables_raw_table() {
    // H3: `iptables -t raw -A PREROUTING -m conntrack --ctstate INVALID -j
    // DROP` runs at -300, before conntrack: the state is not known there.
    let dump = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n\
        [0:0] -A PREROUTING -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n";
    let legacy = manyfw_linux::legacy_observation_from_dump(
        dump.as_bytes(),
        AddressFamily::Ipv4,
        &["raw".to_owned()],
    )
    .unwrap();
    let error = validate(
        serde_json::json!({"nftables":[]}),
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
        &legacy,
        &manyfw_linux::IptablesNftDumps::default(),
        &["192.0.2.10"],
    )
    .unwrap_err();
    assert!(
        backend_message(&error)
            .contains("may conflict with foreign rule table iptables-legacy/raw chain PREROUTING"),
        "{error:?}"
    );
    // The same rule in the filter table runs after conntrack: no conflict.
    let dump = "*filter\n:INPUT ACCEPT [0:0]\n\
        [0:0] -A INPUT -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n";
    let legacy = manyfw_linux::legacy_observation_from_dump(
        dump.as_bytes(),
        AddressFamily::Ipv4,
        &["filter".to_owned()],
    )
    .unwrap();
    validate(
        serde_json::json!({"nftables":[]}),
        &allow(22, "198.51.100.0/24", Some("192.0.2.10")),
        &legacy,
        &manyfw_linux::IptablesNftDumps::default(),
        &["192.0.2.10"],
    )
    .expect("invalid packets are outside the analysed TCP traffic");
}

#[test]
fn correlated_dump_keeps_native_matches_the_dump_omits() {
    // H7: nft shows `ct status dnat` (native) on the xtables accept; the dump
    // line omits it. Replacing the rule by the dump line would make the
    // accept unconditional and hide the drop after it.
    let document = |native: bool| {
        let mut accept = vec![serde_json::json!({"xt":{"type":"match","name":"addrtype"}})];
        if native {
            accept.insert(0, serde_json::json!({"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}}));
        }
        accept.push(serde_json::json!({"counter":{"packets":0,"bytes":0}}));
        accept.push(serde_json::json!({"accept":null}));
        serde_json::json!({"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"INPUT","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":accept}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":3,"expr":[
                {"counter":{"packets":0,"bytes":0}},{"drop":null}]}}
        ]})
    };
    let dumps = manyfw_linux::IptablesNftDumps {
        ipv4: Some(
            "*filter\n:INPUT ACCEPT [0:0]\n[0:0] -A INPUT -m addrtype --dst-type LOCAL -j ACCEPT\n\
             [0:0] -A INPUT -j DROP\nCOMMIT\n"
                .into(),
        ),
        ipv6: None,
    };
    let allow = allow(22, "198.51.100.0/24", Some("192.0.2.10"));
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let error = validate(document(true), &allow, &legacy, &dumps, &["192.0.2.10"]).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict")
            && backend_message(&error).contains("handle 3"),
        "{error:?}"
    );
    // Without the native match the dump's address type decides exactly.
    validate(document(false), &allow, &legacy, &dumps, &["192.0.2.10"])
        .expect("every packet to this host's address is LOCAL and accepted");
}

#[test]
fn verdict_map_flags_and_standalone_elements() {
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let dumps = manyfw_linux::IptablesNftDumps::default();
    let document = |flags: serde_json::Value, extra: Option<serde_json::Value>| {
        let mut entries = vec![
            serde_json::json!({"map":{"family":"ip","table":"t","name":"m","type":"inet_service","map":"verdict",
                "flags":flags,"elem":[[22,{"accept":null}]]}}),
            serde_json::json!({"chain":{"family":"ip","table":"t","name":"in","hook":"input","prio":0,"policy":"accept"}}),
            serde_json::json!({"rule":{"family":"ip","table":"t","chain":"in","handle":1,"expr":[
                {"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@m"}}]}}),
            serde_json::json!({"rule":{"family":"ip","table":"t","chain":"in","handle":2,"expr":[{"drop":null}]}}),
        ];
        entries.extend(extra);
        serde_json::json!({ "nftables": entries })
    };
    let allow = allow(22, "198.51.100.0/24", Some("192.0.2.10"));
    // `constant` and `interval` (string or list) keep the map static.
    for flags in [
        serde_json::json!("constant"),
        serde_json::json!(["interval"]),
    ] {
        validate(
            document(flags, None),
            &allow,
            &legacy,
            &dumps,
            &["192.0.2.10"],
        )
        .expect("a static map's accept shadows the drop");
    }
    // A dynamic map's elements can change: the lookup is unknown.
    let error = validate(
        document(serde_json::json!("dynamic"), None),
        &allow,
        &legacy,
        &dumps,
        &["192.0.2.10"],
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("verdict map"), "{error:?}");
    // Elements listed outside their map are not read: the listing is
    // unanalysable.
    let error = validate(
        document(
            serde_json::json!([]),
            Some(serde_json::json!({"element":{"family":"ip","table":"t","name":"m","elem":[[80,{"drop":null}]]}})),
        ),
        &allow,
        &legacy,
        &dumps,
        &["192.0.2.10"],
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("standalone set or map elements"),
        "{error:?}"
    );
}

fn chain_json(table: &str, name: &str, hook: &str, prio: i32) -> serde_json::Value {
    serde_json::json!({"chain":{"family":"ip","table":table,"name":name,"hook":hook,"prio":prio,
        "type":"filter","policy":"accept"}})
}

fn rule_json(table: &str, chain: &str, handle: u64, expr: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"rule":{"family":"ip","table":table,"chain":chain,"handle":handle,"expr":expr}})
}

fn ip_match(field: &str, value: &str) -> serde_json::Value {
    serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":field}},"right":value}})
}

fn port_match(port: u16) -> serde_json::Value {
    serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}})
}

#[test]
fn local_path_pre_image_runs_even_when_no_allowed_source_is_local() {
    // R1 (a): this host holds only 10.0.0.5. Its own traffic to 10.0.0.5:443
    // is dropped in OUTPUT, though a POSTROUTING SNAT would have turned it
    // into the allowed source 192.0.2.7.
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let dumps = manyfw_linux::IptablesNftDumps::default();
    let snat = |prio: i32| {
        vec![
            chain_json("t", "post", "postrouting", prio),
            rule_json(
                "t",
                "post",
                2,
                serde_json::json!([ip_match("daddr", "10.0.0.5"),
                    {"snat":{"family":"ip","addr":"192.0.2.7"}}]),
            ),
        ]
    };
    let mut entries = vec![
        chain_json("t", "out", "output", 0),
        rule_json(
            "t",
            "out",
            1,
            serde_json::json!([ip_match("daddr", "10.0.0.5"), port_match(443), {"drop":null}]),
        ),
    ];
    entries.extend(snat(100));
    let allow = allow(443, "192.0.2.0/24", Some("10.0.0.5"));
    let error = validate(
        serde_json::json!({ "nftables": entries }),
        &allow,
        &legacy,
        &dumps,
        &["10.0.0.5"],
    )
    .unwrap_err();
    // Refused: the SNAT can produce an allowed source, so the main pass also
    // runs with every allowed source and meets the OUTPUT drop itself.
    assert!(backend_message(&error).contains("chain out"), "{error:?}");
    // R1 (b): this host also holds the allowed 192.0.2.1. The main pass then
    // runs with every allowed source, because the SNAT can produce one: a
    // POSTROUTING drop after the SNAT on the translated source refuses.
    let mut entries = snat(100);
    entries.push(chain_json("t", "late", "postrouting", 200));
    entries.push(rule_json(
        "t",
        "late",
        3,
        serde_json::json!([ip_match("saddr", "192.0.2.7"), {"drop":null}]),
    ));
    let error = validate(
        serde_json::json!({ "nftables": entries }),
        &allow,
        &legacy,
        &dumps,
        &["10.0.0.5", "192.0.2.1"],
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("chain late"), "{error:?}");
    // Control: without the SNAT nothing local can carry 192.0.2.7.
    let entries = vec![
        chain_json("t", "late", "postrouting", 200),
        rule_json(
            "t",
            "late",
            3,
            serde_json::json!([ip_match("saddr", "192.0.2.7"), {"drop":null}]),
        ),
    ];
    validate(
        serde_json::json!({ "nftables": entries }),
        &allow,
        &legacy,
        &dumps,
        &["10.0.0.5", "192.0.2.1"],
    )
    .expect("no local traffic carries 192.0.2.7 without the SNAT");
}

#[test]
fn several_rewrites_in_one_rule_keep_their_order() {
    // R2: one rule rewrites both the destination and the port into the
    // allowed traffic; a raw drop on the original fields precedes it.
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let dumps = manyfw_linux::IptablesNftDumps::default();
    let raw = vec![
        chain_json("t", "raw", "prerouting", -300),
        rule_json(
            "t",
            "raw",
            1,
            serde_json::json!([ip_match("daddr", "203.0.113.9"), port_match(8443), {"drop":null}]),
        ),
    ];
    let set_daddr = serde_json::json!({"mangle":{"key":{"payload":{"protocol":"ip","field":"daddr"}},"value":"192.0.2.10"}});
    let set_port = serde_json::json!({"mangle":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"value":443}});
    let allow = allow(443, "198.51.100.0/24", Some("192.0.2.10"));
    for rewrite in [
        serde_json::json!([
            ip_match("daddr", "203.0.113.9"),
            port_match(8443),
            set_daddr,
            set_port
        ]),
        // A field set followed by a translation in the same rule.
        serde_json::json!([ip_match("daddr", "203.0.113.9"), port_match(8443), set_daddr,
            {"redirect":{"port":443}}]),
        serde_json::json!([ip_match("daddr", "203.0.113.9"), port_match(8443), set_port,
            {"dnat":{"family":"ip","addr":"192.0.2.10"}}]),
    ] {
        let mut entries = raw.clone();
        entries.push(chain_json("t", "mangle", "prerouting", -150));
        entries.push(rule_json("t", "mangle", 2, rewrite.clone()));
        let error = validate(
            serde_json::json!({ "nftables": entries }),
            &allow,
            &legacy,
            &dumps,
            &["192.0.2.10"],
        )
        .unwrap_err();
        assert!(
            backend_message(&error).contains("chain raw")
                && backend_message(&error).contains("rewrites into the allowed traffic"),
            "{rewrite}: {error:?}"
        );
    }
}

#[test]
fn events_with_the_same_location_text_are_still_paired() {
    // R3: legacy rules have no handle, so a hashlimit RETURN and a DNAT in
    // the same chain print the same location. The hashlimit (an unverified
    // extension: a possible drop) precedes the DNAT of 8443 into the allow.
    let dump = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n\
        :POSTROUTING ACCEPT [0:0]\n\
        [0:0] -A PREROUTING -p tcp -m tcp --dport 8443 -m hashlimit --hashlimit-above 10/sec --hashlimit-name x -j RETURN\n\
        [0:0] -A PREROUTING -p tcp -m tcp --dport 8443 -j DNAT --to-destination 192.0.2.10:443\nCOMMIT\n";
    let legacy = manyfw_linux::legacy_observation_from_dump(
        dump.as_bytes(),
        AddressFamily::Ipv4,
        &["nat".to_owned()],
    )
    .unwrap();
    let error = validate(
        serde_json::json!({"nftables":[]}),
        &allow(443, "198.51.100.0/24", Some("192.0.2.10")),
        &legacy,
        &manyfw_linux::IptablesNftDumps::default(),
        &["192.0.2.10"],
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("rewrites into the allowed traffic"),
        "{error:?}"
    );
}

#[test]
fn anyip_local_routes_are_local_sources() {
    // R4: an AnyIP local route makes 203.0.113.0/24 sources of this host, so
    // the local path carries an allow from that range through OUTPUT.
    let entries = vec![
        chain_json("t", "out", "output", 0),
        rule_json(
            "t",
            "out",
            1,
            serde_json::json!([port_match(443), {"drop":null}]),
        ),
    ];
    let allow = allow(443, "203.0.113.0/24", Some("192.0.2.10"));
    let run = |local: Vec<ipnet::IpNet>| {
        validate_foreign_rules_with(
            &serde_json::json!({ "nftables": entries.clone() }),
            &allow.operations(),
            &manyfw_linux::LegacyFirewallObservation::default(),
            &manyfw_linux::IptablesNftDumps::default(),
            Some(local.into()),
            &[],
        )
    };
    run(vec!["192.0.2.10/32".parse().unwrap()])
        .expect("no allowed source is local without the AnyIP route");
    let error = run(vec![
        "192.0.2.10/32".parse().unwrap(),
        "203.0.113.0/24".parse().unwrap(),
    ])
    .unwrap_err();
    assert!(backend_message(&error).contains("chain out"), "{error:?}");
}

mod captured;

#[test]
fn refusal_carries_the_local_sources_reason() {
    // Issue #63: the INPUT drop is found on the remote path (no note) and on
    // the local path (with the unknown-local-sources note). The reason was
    // appended to the detail, so the plain remote copy sorted first and was
    // the refusal. The copies are now one finding, and the refusal names why
    // the local sources are unknown.
    let entries = serde_json::json!({"nftables":[
        chain_json("t", "in", "input", 0),
        rule_json("t", "in", 1, serde_json::json!([port_match(443), {"drop":null}])),
    ]});
    let allow = allow(443, "192.0.2.0/24", Some("192.0.2.10"));
    let mut sources: manyfw_core::backend::LocalSources =
        vec!["192.0.2.10/32".parse().unwrap()].into();
    sources.unknown = vec![(
        AddressFamily::Ipv4,
        "/proc/sys/net/ipv4/ip_nonlocal_bind is 1".into(),
    )];
    let error = validate_foreign_rules_with(
        &entries,
        &allow.operations(),
        &manyfw_linux::LegacyFirewallObservation::default(),
        &manyfw_linux::IptablesNftDumps::default(),
        Some(sources),
        &[],
    )
    .unwrap_err();
    let message = backend_message(&error);
    assert_eq!(
        message,
        "allow rule issue55-allow conflicts with foreign rule table t chain in hook Input priority 0 handle 1 owner unknown; resolve the foreign rule in its owning tool before applying [locally generated traffic was analysed for every allowed source: this host's IPv4 local sources are unknown: /proc/sys/net/ipv4/ip_nonlocal_bind is 1]"
    );
}

#[test]
fn equal_findings_deduplicate_whatever_their_notes() {
    // Issue #63: the same drop found on both paths is one finding; the copy
    // from the local path contributes its note instead of a second finding.
    let entries = serde_json::json!({"nftables":[
        chain_json("t", "in", "input", 0),
        rule_json("t", "in", 1, serde_json::json!([port_match(443), {"drop":null}])),
    ]});
    let allow = allow(443, "192.0.2.0/24", Some("192.0.2.10"));
    let mut structured =
        manyfw_linux::nft_foreign_ruleset(&entries, &manyfw_linux::IptablesNftDumps::default());
    structured.local_sources = Some(manyfw_core::backend::LocalSources {
        unknown: vec![(AddressFamily::Ipv4, "the route dump failed".into())],
        ..Default::default()
    });
    let analysis =
        manyfw_core::backend::analyze_foreign_state(&allow.operations(), &[], Some(&structured));
    assert_eq!(analysis.blocking.len(), 1, "{:?}", analysis.blocking);
    assert_eq!(
        analysis.blocking[0].notes,
        vec![
            "locally generated traffic was analysed for every allowed source: this host's IPv4 local sources are unknown: the route dump failed"
                .to_owned()
        ]
    );
}

#[test]
fn packet_suite_legacy_active_refusal_names_the_legacy_rule() {
    // KVM packet-verdicts `legacy_active_refusal` (run 47352271698 failed
    // before Apply's analysis, at the transaction gate): with the m24
    // masquerade live and a legacy INPUT drop on tcp/65434, Apply's live
    // analysis, with the target namespace's own addresses, refuses the
    // suite's allow from the peer and names the legacy rule. Without the
    // legacy rule the same allow applies.
    let allow = allow(65434, "192.0.2.2/32", None);
    let dumps = manyfw_linux::IptablesNftDumps::default();
    validate(
        m24nat(),
        &allow,
        &manyfw_linux::LegacyFirewallObservation::default(),
        &dumps,
        M24_TARGET_ADDRESSES,
    )
    .expect("the masquerade alone does not refuse the peer's allow");
    let legacy = manyfw_linux::legacy_observation_from_dump(
        b"*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n[0:0] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n",
        AddressFamily::Ipv4,
        &["filter".to_owned()],
    )
    .unwrap();
    let error = validate(m24nat(), &allow, &legacy, &dumps, M24_TARGET_ADDRESSES).unwrap_err();
    let message = backend_message(&error);
    assert!(
        message.contains("allow rule issue55-allow conflicts")
            && message.contains("iptables-legacy/filter"),
        "{message}"
    );
}

#[test]
fn supplied_local_sources_cannot_remove_a_conflict() {
    // Third #63 review: this host holds A (198.51.100.5, not allowed); an
    // OUTPUT rule rewrites A's source to B (192.0.2.7, allowed), so locally
    // generated traffic may carry an allowed source the host does not hold
    // and every allowed source is analysed: the separate OUTPUT drop for C
    // (192.0.2.9) is a conflict. A planner input that supplies B as a local
    // source must not remove it (supplied networks are ignored).
    let document = serde_json::json!({"nftables":[
        chain_json("t", "out", "output", 0),
        rule_json("t", "out", 1, serde_json::json!([
            ip_match("saddr", "198.51.100.5"),
            {"mangle":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"value":"192.0.2.7"}}
        ])),
        chain_json("t", "out2", "output", 10),
        rule_json("t", "out2", 2, serde_json::json!([
            ip_match("saddr", "192.0.2.9"), port_match(443), {"drop":null}
        ])),
    ]});
    let allow = allow(443, "192.0.2.0/24", Some("10.0.0.5"));
    let rules = manyfw_linux::parse_nft_rule_observations(document.to_string().as_bytes()).unwrap();
    let plan = |supplied: Option<manyfw_core::backend::LocalSources>| {
        let mut ruleset = manyfw_linux::nft_foreign_ruleset(
            &document,
            &manyfw_linux::IptablesNftDumps::default(),
        );
        ruleset.local_sources = supplied;
        Planner::plan(&allow.planner_input(
            rules.clone(),
            ruleset,
            &["198.51.100.5".parse().unwrap()],
        ))
    };
    let names_c = |plan: &manyfw_core::backend::DiagnosticPlan| {
        plan.operations.iter().any(|operation| {
            matches!(operation, PlanOperation::Diagnostic { detail, .. }
                if detail.contains("table t chain out2 hook Output"))
        })
    };
    let without = plan(None);
    assert!(
        matches!(without.applicability, PlanApplicability::Blocked { .. }) && names_c(&without),
        "{:#?}",
        without.operations
    );
    let with_b = plan(Some(
        vec!["192.0.2.7/32".parse::<ipnet::IpNet>().unwrap()].into(),
    ));
    assert!(
        matches!(with_b.applicability, PlanApplicability::Blocked { .. }) && names_c(&with_b),
        "{:#?}",
        with_b.operations
    );
}

// Schema v2 FORWARD allows (#65 stage 2): the forward path, Docker's
// verified DNAT as the one expected rewrite, and the output interface.

/// A v2 FORWARD allow from `source` to a published Docker service: host
/// port, container address and port, the container's bridge.
fn publication_allow(
    source: &str,
    host_port: u16,
    target: &str,
    container_port: u16,
    bridge: Option<&str>,
) -> PlanOperation {
    use manyfw_core::docker::{ContainerAddress, FieldProvenance, PublicationMechanism};
    let source: ipnet::IpNet = source.parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "v2-publication".into(),
        source: Selector::Cidr(source),
        source_interfaces: Vec::new(),
        source_subnets: Box::new(vec![source]),
        destination: Selector::Docker("web".into()),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: true,
        path: PacketPath::Forward,
        family: AddressFamily::Ipv4,
        action: Action::Allow,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![PortRange {
            start: container_port,
            end: container_port,
        }]),
        host_port: Some(host_port),
        container_port: Some(container_port),
        publication: Some(PublicationMechanism::Nat),
        container_targets: Box::new(vec![ContainerAddress {
            network: "bridge".into(),
            address: target.parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        }]),
        host_address: Box::new(None),
        managed_resource: Some("manyfw-forward-v4".into()),
        destination_subnets: Box::default(),
        destination_interfaces: Box::new(
            bridge
                .map(|bridge| vec![manyfw_core::InterfaceSelector::Exact(bridge.into())])
                .unwrap_or_default(),
        ),
        excluded_source_interfaces: Box::default(),
    }
}

/// A v2 FORWARD allow from `source` to the routed network `destination`.
fn routed_allow(source: &str, destination: &str, port: u16) -> PlanOperation {
    let source: ipnet::IpNet = source.parse().unwrap();
    let destination: ipnet::IpNet = destination.parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "v2-routed".into(),
        source: Selector::Cidr(source),
        source_interfaces: Vec::new(),
        source_subnets: Box::new(vec![source]),
        destination: Selector::Cidr(destination),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: PacketPath::Forward,
        family: AddressFamily::Ipv4,
        action: Action::Allow,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![PortRange {
            start: port,
            end: port,
        }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(None),
        managed_resource: Some("manyfw-forward-v4".into()),
        destination_subnets: Box::new(vec![destination]),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    }
}

/// Where Docker's own DNAT for `host_port` -> `target`:`container_port` is
/// in `document`, as Apply locates it (`docker_dnat_identity`): the native
/// rule, or the iptables-nft `DOCKER` rule matching the fixture's dump.
fn docker_dnat(
    fixture: &Fixture,
    document: &serde_json::Value,
    host_port: u16,
    target: &str,
    container_port: u16,
) -> Vec<manyfw_core::backend::VerifiedDnat> {
    let mapping = manyfw_linux::DockerNatMapping {
        link_local_to_input: false,
        host_address: None,
        host_port,
        protocol: manyfw_core::docker::TransportProtocol::Tcp,
        container_port,
        source_subnets: Vec::new(),
        targets: vec![target.parse().unwrap()],
        own_bridge: None,
    };
    let native = document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .find(|rule| {
            rule["table"] == "docker-bridges"
                && rule["family"] == "ip"
                && rule["expr"].as_array().is_some_and(|expressions| {
                    expressions.iter().any(|expression| {
                        expression["dnat"]["addr"] == target
                            && expression["dnat"]["port"] == container_port
                    }) && expressions.iter().any(|expression| {
                        expression["match"]["left"]["payload"]["field"] == "dport"
                            && expression["match"]["right"] == host_port
                    })
                })
        });
    let (evidence, saved) = match native {
        Some(rule) => (
            manyfw_linux::DockerNatEvidence::NftRules(vec![rule.clone()]),
            String::new(),
        ),
        None => {
            let saved = fixture.v4.unwrap();
            let line = saved
                .lines()
                .find(|line| {
                    line.contains("-A DOCKER ")
                        && line.contains(&format!("--dport {host_port} "))
                        && line.ends_with(&format!("--to-destination {target}:{container_port}"))
                })
                .unwrap();
            (
                manyfw_linux::DockerNatEvidence::IptablesSaveRules {
                    program: "iptables-save".into(),
                    rules: vec![line.into()],
                },
                saved.to_owned(),
            )
        }
    };
    manyfw_linux::docker_dnat_identity(document, &saved, &mapping, &evidence)
        .expect("Docker's DNAT is located in the listing")
}

fn validate_forward(
    fixture: &Fixture,
    document: &serde_json::Value,
    operation: PlanOperation,
    dumps: &manyfw_linux::IptablesNftDumps,
) -> TxResult<()> {
    // Docker's own mapping of the publication, as the verifier proves it:
    // the captured fixtures publish 18081 (iptables) and 8080 (nftables) to
    // 172.17.0.2 ports 8080 and 80. A plan naming another target keeps that
    // identity, which never exempts a translation to the plan's target.
    let verified = match &operation {
        PlanOperation::EnsureRule {
            host_port: Some(host_port),
            ..
        } => {
            let container_port = if *host_port == 18081 { 8080 } else { 80 };
            docker_dnat(fixture, document, *host_port, "172.17.0.2", container_port)
        }
        _ => Vec::new(),
    };
    validate_forward_verified(fixture, document, operation, dumps, &verified)
}

fn validate_forward_verified(
    fixture: &Fixture,
    document: &serde_json::Value,
    operation: PlanOperation,
    dumps: &manyfw_linux::IptablesNftDumps,
    verified: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<()> {
    validate_foreign_rules_with(
        document,
        &[operation],
        &fixture.legacy(),
        dumps,
        Some(
            fixture
                .addresses()
                .into_iter()
                .map(ipnet::IpNet::from)
                .collect(),
        ),
        verified,
    )
}

#[test]
fn v2_publication_allow_passes_dockers_own_iptables_rules() {
    // Captured Docker in iptables mode: 18081 -> 172.17.0.2:8080 on
    // docker0, a FORWARD chain with policy drop, DOCKER-CT/DOCKER-BRIDGE/
    // DOCKER (accept the publication, drop the rest to docker0), and a raw
    // drop of traffic to the container address from outside docker0. The
    // allow's traffic is translated by the publication's own DNAT and then
    // accepted by Docker's chains: no conflict.
    let fixture = &DOCKER_IPTABLES;
    validate_forward(
        fixture,
        &fixture.document(),
        publication_allow(
            "198.51.100.0/24",
            18081,
            "172.17.0.2",
            8080,
            Some("docker0"),
        ),
        &fixture.dumps(),
    )
    .unwrap();
    // Without the container's bridge the allow names no output interface:
    // traffic it admits out of another interface meets Docker's FORWARD
    // policy drop, so it is refused (fail closed).
    let error = validate_forward(
        fixture,
        &fixture.document(),
        publication_allow("198.51.100.0/24", 18081, "172.17.0.2", 8080, None),
        &fixture.dumps(),
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("table filter chain FORWARD"),
        "{error:?}"
    );
    // Without the iptables-nft dumps Docker's DNAT target is opaque: it is
    // not the verified publication DNAT, so it fails closed.
    assert!(
        validate_forward(
            fixture,
            &fixture.document(),
            publication_allow(
                "198.51.100.0/24",
                18081,
                "172.17.0.2",
                8080,
                Some("docker0")
            ),
            &manyfw_linux::IptablesNftDumps::default(),
        )
        .is_err()
    );
}

#[test]
fn v2_publication_allow_passes_dockers_own_nftables_rules() {
    validate_forward(
        &DOCKER_NFTABLES,
        &DOCKER_NFTABLES.document(),
        publication_allow("198.51.100.0/24", 8080, "172.17.0.2", 80, Some("docker0")),
        &DOCKER_NFTABLES.dumps(),
    )
    .unwrap();
}

#[test]
fn v2_publication_allow_refuses_other_translations_and_real_drops() {
    let fixture = &DOCKER_IPTABLES;
    // The DNAT goes to another container than the planned one: it takes
    // the allowed traffic away from the allow's path.
    let error = validate_forward(
        fixture,
        &fixture.document(),
        publication_allow(
            "198.51.100.0/24",
            18081,
            "172.17.0.9",
            8080,
            Some("docker0"),
        ),
        &fixture.dumps(),
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("conflicts with"),
        "{error:?}"
    );
    // A foreign FORWARD drop of the translated traffic is a conflict.
    let mut document = fixture.document();
    let entries = document["nftables"].as_array_mut().unwrap();
    entries.push(serde_json::json!({"table":{"family":"inet","name":"site","handle":900}}));
    entries.push(chain_json("site", "forward", "forward", 0));
    entries.push(rule_json(
        "site",
        "forward",
        902,
        serde_json::json!([ip_match("daddr", "172.17.0.2"), port_match(8080), {"drop":null}]),
    ));
    let error = validate_forward(
        fixture,
        &document,
        publication_allow(
            "198.51.100.0/24",
            18081,
            "172.17.0.2",
            8080,
            Some("docker0"),
        ),
        &fixture.dumps(),
    )
    .unwrap_err();
    assert!(
        backend_message(&error)
            .contains("table site chain forward hook Forward priority 0 handle 902"),
        "{error:?}"
    );
    // A drop of the publication before the DNAT is one too.
    let mut document = fixture.document();
    let entries = document["nftables"].as_array_mut().unwrap();
    entries.push(serde_json::json!({"table":{"family":"inet","name":"site","handle":900}}));
    entries.push(chain_json("site", "raw", "prerouting", -300));
    entries.push(rule_json(
        "site",
        "raw",
        903,
        serde_json::json!([port_match(18081), {"drop":null}]),
    ));
    let error = validate_forward(
        fixture,
        &document,
        publication_allow(
            "198.51.100.0/24",
            18081,
            "172.17.0.2",
            8080,
            Some("docker0"),
        ),
        &fixture.dumps(),
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("handle 903"), "{error:?}");
}

#[test]
fn v2_routed_allow_is_analysed_on_the_forward_path() {
    // UFW's default routed policy drops forwarded traffic after ManyFW's
    // accept: the allow would not take effect.
    let error = validate_forward(
        &UFW,
        &UFW.document(),
        routed_allow("198.51.100.0/24", "203.0.113.0/24", 443),
        &UFW.dumps(),
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("FORWARD"), "{error:?}");
    // Docker in iptables mode: its FORWARD policy drop refuses a routed
    // allow it does not accept itself.
    assert!(
        validate_forward(
            &DOCKER_IPTABLES,
            &DOCKER_IPTABLES.document(),
            routed_allow("198.51.100.0/24", "203.0.113.0/24", 443),
            &DOCKER_IPTABLES.dumps(),
        )
        .is_err()
    );
    // A host whose forward hook only has ManyFW: admitted.
    let empty = serde_json::json!({"nftables":[{"metainfo":{"version":"1.1.3"}}]});
    validate_forward(
        &FIREWALLD,
        &empty,
        routed_allow("198.51.100.0/24", "203.0.113.0/24", 443),
        &manyfw_linux::IptablesNftDumps::default(),
    )
    .unwrap();
}

// #65 stage-2 audit: only the verified occurrence of Docker's DNAT, at its
// base chain's actual priority, is the expected rewrite of a v2 allow.

/// DOCKER_NFTABLES with a foreign `site` table holding `chain`/`rules`.
fn docker_nftables_with(
    chain: serde_json::Value,
    rules: Vec<serde_json::Value>,
) -> serde_json::Value {
    let mut document = DOCKER_NFTABLES.document();
    let entries = document["nftables"].as_array_mut().unwrap();
    entries.push(serde_json::json!({"table":{"family":"ip","name":"site","handle":900}}));
    entries.push(chain);
    entries.extend(rules);
    document
}

fn docker_nftables_allow() -> PlanOperation {
    publication_allow("198.51.100.0/24", 8080, "172.17.0.2", 80, Some("docker0"))
}

#[test]
fn v2_another_dnat_to_the_same_target_is_not_the_expected_rewrite() {
    // Another chain translates the same publication port to the same
    // container target: by target tuple it would pass as Docker's own DNAT;
    // by identity it is a translation away from the allow's path.
    let document = docker_nftables_with(
        chain_json("site", "pre", "prerouting", -150),
        vec![rule_json(
            "site",
            "pre",
            910,
            serde_json::json!([port_match(8080), {"dnat":{"addr":"172.17.0.2","port":80}}]),
        )],
    );
    let error = validate_forward(
        &DOCKER_NFTABLES,
        &document,
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
    )
    .unwrap_err();
    let message = backend_message(&error);
    assert!(
        message.contains("translates the allowed traffic to 172.17.0.2 port 80")
            && message.contains("chain pre"),
        "{message}"
    );
    // Without the verifier's identity even Docker's own DNAT is a refusing
    // rewrite: nothing is exempt by its target alone.
    let error = validate_forward_verified(
        &DOCKER_NFTABLES,
        &DOCKER_NFTABLES.document(),
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
        &[],
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("translates the allowed traffic"),
        "{error:?}"
    );
}

#[test]
fn v2_same_target_dnat_from_a_nonlocal_original_destination_is_refused() {
    // The same target, from an original destination that is not this
    // host's (203.0.113.9): when this host's addresses are not known the
    // allowed traffic may carry that destination, and the translation is
    // not Docker's verified one.
    let document = docker_nftables_with(
        chain_json("site", "pre", "prerouting", -150),
        vec![rule_json(
            "site",
            "pre",
            911,
            serde_json::json!([
                ip_match("daddr", "203.0.113.9"),
                port_match(8080),
                {"dnat":{"addr":"172.17.0.2","port":80}}
            ]),
        )],
    );
    let verified = docker_dnat(&DOCKER_NFTABLES, &document, 8080, "172.17.0.2", 80);
    let blocking = |verified: &[manyfw_core::backend::VerifiedDnat]| {
        let flat =
            manyfw_linux::parse_nft_rule_observations(document.to_string().as_bytes()).unwrap();
        let mut structured = manyfw_linux::nft_foreign_ruleset(&document, &DOCKER_NFTABLES.dumps());
        structured.verified_dnat = verified.to_vec();
        manyfw_core::backend::analyze_foreign_state(
            &[docker_nftables_allow()],
            &flat,
            Some(&structured),
        )
        .blocking
        .into_iter()
        .map(|finding| finding.detail)
        .collect::<Vec<_>>()
    };
    let findings = blocking(&verified);
    assert!(
        findings.iter().any(|detail| detail.contains("handle 911")
            && detail.contains("translates the allowed traffic to 172.17.0.2 port 80")),
        "{findings:#?}"
    );
    // Docker's own verified DNAT is not among them.
    assert!(
        !findings
            .iter()
            .any(|detail| detail.contains("translates") && detail.contains("docker-bridges")),
        "{findings:#?}"
    );
    // At Apply, the same rule is also another translation of the published
    // port (see `conflicting_port_translations`), whatever the analysis
    // reaches.
}

#[test]
fn v2_dnat_priority_is_the_verified_base_chain_priority() {
    // Docker's nat chain at a nonstandard priority (-50), and a foreign
    // filter between it and the assumed dstnat priority (-100): at -75 the
    // packet is still the publication tuple, which the filter drops. An
    // assumed -100 would have shown it only the translated traffic.
    let mut document = docker_nftables_with(
        chain_json("site", "pre", "prerouting", -75),
        vec![rule_json(
            "site",
            "pre",
            912,
            serde_json::json!([port_match(8080), {"drop":null}]),
        )],
    );
    for entry in document["nftables"].as_array_mut().unwrap() {
        if entry["chain"]["table"] == "docker-bridges" && entry["chain"]["name"] == "nat-PREROUTING"
        {
            entry["chain"]["prio"] = serde_json::json!(-50);
        }
    }
    let verified = docker_dnat(&DOCKER_NFTABLES, &document, 8080, "172.17.0.2", 80);
    assert!(
        verified
            .iter()
            .filter(|identity| identity.family == AddressFamily::Ipv4)
            .all(|identity| identity.priority == -50 && identity.base_chain == "nat-PREROUTING"),
        "{verified:?}"
    );
    let error = validate_forward(
        &DOCKER_NFTABLES,
        &document,
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("handle 912"), "{error:?}");
    // The same filter dropping only the translated traffic (container port
    // 80) is reached by the publication tuple at -75, which it does not
    // match: no conflict there; and without any filter the allow passes.
    let mut translated_only = document.clone();
    for entry in translated_only["nftables"].as_array_mut().unwrap() {
        if entry["rule"]["handle"] == 912 {
            entry["rule"]["expr"] =
                serde_json::json!([ip_match("daddr", "172.17.0.2"), port_match(80), {"drop":null}]);
        }
    }
    validate_forward(
        &DOCKER_NFTABLES,
        &translated_only,
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
    )
    .unwrap();
}

#[test]
fn v2_a_wildcard_dnat_without_its_local_destination_proof_is_not_expected() {
    // Docker's located DNAT, as for the captured native host, but without
    // the proof that it translates local destinations only: for a
    // publication that names no host address it is not the expected
    // rewrite, and the allow is refused.
    let document = DOCKER_NFTABLES.document();
    let mut verified = docker_dnat(&DOCKER_NFTABLES, &document, 8080, "172.17.0.2", 80);
    assert!(verified.iter().all(|identity| identity.local_only));
    validate_forward_verified(
        &DOCKER_NFTABLES,
        &document,
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
        &verified,
    )
    .unwrap();
    for identity in &mut verified {
        identity.local_only = false;
    }
    let error = validate_forward_verified(
        &DOCKER_NFTABLES,
        &document,
        docker_nftables_allow(),
        &DOCKER_NFTABLES.dumps(),
        &verified,
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("translates the allowed traffic"),
        "{error:?}"
    );
}

/// #65 stage-2 third audit: the final allow check (and forward-check, which
/// shares `verify_forward_nat`) verifies a wildcard publication only when
/// every transfer to its DNAT's chain is accounted for. Each case adds one
/// indirect edge to the native Docker host's ruleset, which keeps its own
/// guarded jumps.
#[test]
fn v2_an_unaccounted_transfer_to_the_wildcard_dnat_chain_is_not_verified() {
    let mapping = manyfw_linux::DockerNatMapping {
        link_local_to_input: false,
        host_address: None,
        host_port: 8080,
        protocol: manyfw_core::docker::TransportProtocol::Tcp,
        container_port: 80,
        source_subnets: vec!["198.51.100.7/32".parse().unwrap()],
        targets: vec!["172.17.0.2".parse().unwrap()],
        own_bridge: None,
    };
    let verified = |document: &serde_json::Value| {
        let captured = manyfw_linux::CapturedFirewall {
            outputs: BTreeMap::from([
                (
                    "nft -j list ruleset".to_owned(),
                    serde_json::to_vec(document).unwrap(),
                ),
                ("iptables-save -c".to_owned(), Vec::new()),
                ("ip6tables-save -c".to_owned(), Vec::new()),
                (
                    "ip -j address show".to_owned(),
                    serde_json::to_vec(&serde_json::json!([
                        {"ifname":"eth0","addr_info":[{"local":"192.0.2.10"}]}
                    ]))
                    .unwrap(),
                ),
            ]),
            ..Default::default()
        };
        verify_forward_nat(&mapping, &captured).unwrap().verified
    };
    let child = "nat-prerouting-and-output";
    // Without Docker's direct-routing drops (`raw-PREROUTING`), which a
    // wildcard mapping cannot prove disjoint and which would refuse every
    // case before the proof is reached.
    let base = || {
        let mut document = DOCKER_NFTABLES.document();
        document["nftables"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["rule"]["chain"] != "raw-PREROUTING");
        document
    };
    let with = |extra: Vec<serde_json::Value>| {
        let mut document = base();
        document["nftables"].as_array_mut().unwrap().extend(extra);
        document
    };
    let rule = |chain: &str, handle: u64, expr: serde_json::Value| serde_json::json!({"rule":{"family":"ip","table":"docker-bridges","chain":chain,"handle":handle,"expr":expr}});
    let fib = serde_json::json!({"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}});
    let mid =
        serde_json::json!({"chain":{"family":"ip","table":"docker-bridges","name":"issue65-mid"}});
    assert!(verified(&base()), "Docker's own shape");
    // A guarded path through an intermediate chain stays accounted for.
    assert!(verified(&with(vec![
        mid.clone(),
        rule(
            "nat-PREROUTING",
            900,
            serde_json::json!([fib, {"jump":{"target":"issue65-mid"}}])
        ),
        rule(
            "issue65-mid",
            901,
            serde_json::json!([{"jump":{"target":child}}])
        ),
    ])));
    let cases = [
        // Unguarded, directly.
        vec![rule(
            "nat-PREROUTING",
            900,
            serde_json::json!([{"jump":{"target":child}}]),
        )],
        // Through an unguarded intermediate chain.
        vec![
            mid.clone(),
            rule(
                "nat-PREROUTING",
                900,
                serde_json::json!([{"jump":{"target":"issue65-mid"}}]),
            ),
            rule(
                "issue65-mid",
                901,
                serde_json::json!([{"jump":{"target":child}}]),
            ),
        ],
        // A guarded goto.
        vec![rule(
            "nat-PREROUTING",
            900,
            serde_json::json!([fib, {"goto":{"target":child}}]),
        )],
        // A guarded anonymous verdict map.
        vec![rule(
            "nat-PREROUTING",
            900,
            serde_json::json!([fib, {"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},
                "data":{"set":[[8080,{"jump":{"target":child}}]]}}}]),
        )],
    ];
    for extra in cases {
        let document = with(extra.clone());
        assert!(!verified(&document), "{extra:?}");
    }
}

/// #65 stage-2 Opus audit, H1, at Apply: the transparent proxy written by
/// iptables-nft (`iptables -t nat -A PREROUTING -i lan0 -p tcp --dport 80 -j
/// REDIRECT --to-ports 3128`, an xtables target in the listing correlated
/// with the dump) refuses a schema v2 FORWARD deny to a `cidr:` destination;
/// the same redirect on another port does not.
#[test]
fn v2_a_transparent_proxy_before_forward_refuses_a_cidr_deny() {
    let destination: ipnet::IpNet = "203.0.113.0/24".parse().unwrap();
    let deny = PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "lan-web-deny".into(),
        source: Selector::Zone("lan".into()),
        source_interfaces: vec![manyfw_core::InterfaceSelector::Exact("lan0".into())],
        source_subnets: Box::default(),
        destination: Selector::Cidr(destination),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: true,
        path: PacketPath::Forward,
        family: AddressFamily::Ipv4,
        action: Action::Deny,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![PortRange { start: 80, end: 80 }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(None),
        managed_resource: Some("manyfw-forward-ipv4".into()),
        destination_subnets: Box::new(vec![destination]),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    };
    let proxy = |port: u16| {
        let listing = serde_json::json!({"nftables":[
            {"table":{"family":"ip","name":"nat","handle":1}},
            {"chain":{"family":"ip","table":"nat","name":"PREROUTING","handle":1,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
            {"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":2,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}},
                {"counter":{"packets":0,"bytes":0}},
                {"xt":{"type":"target","name":"REDIRECT"}}]}}
        ]});
        let dumps = manyfw_linux::IptablesNftDumps {
            ipv4: Some(format!(
                "*nat\n:PREROUTING ACCEPT [0:0]\n[0:0] -A PREROUTING -i lan0 -p tcp -m tcp --dport {port} -j REDIRECT --to-ports 3128\nCOMMIT\n"
            )),
            ipv6: None,
        };
        validate_foreign_rules_with(
            &listing,
            std::slice::from_ref(&deny),
            &manyfw_linux::LegacyFirewallObservation::default(),
            &dumps,
            Some(
                ["192.0.2.10/32".parse::<ipnet::IpNet>().unwrap()]
                    .into_iter()
                    .collect(),
            ),
            &[],
        )
    };
    let error = proxy(80).unwrap_err();
    assert!(
        backend_message(&error).contains("deny rule lan-web-deny may be bypassed")
            && backend_message(&error).contains("redirect"),
        "{error:?}"
    );
    proxy(8080).unwrap();
}

/// #65 stage-2 Opus audit, wildcard allows: the v2 allow excluding its
/// DNAT's ingress bridge (`iifname != docker0`) passes the analysis over the
/// real Docker iptables host, whose located DNAT carries that exclusion.
#[test]
fn v2_wildcard_allow_excluding_its_bridge_passes_the_real_iptables_host() {
    let fixture = &DOCKER_IPTABLES;
    let document = fixture.document();
    let verified = docker_dnat(fixture, &document, 18081, "172.17.0.2", 8080);
    assert!(
        verified
            .iter()
            .all(|identity| identity.excluded_ingress == ["docker0"])
    );
    let mut allow = publication_allow(
        "198.51.100.0/24",
        18081,
        "172.17.0.2",
        8080,
        Some("docker0"),
    );
    if let PlanOperation::EnsureRule {
        excluded_source_interfaces,
        ..
    } = &mut allow
    {
        **excluded_source_interfaces = vec!["docker0".into()];
    }
    validate_forward_verified(fixture, &document, allow, &fixture.dumps(), &verified).unwrap();
}

/// #65 stage 3: OUTPUT rules are analysed on the output path (OUTPUT, then
/// POSTROUTING). On the synthesized Docker native-nftables, UFW, and
/// firewalld fixtures (the real captures are in
/// `v2_output_https_on_the_real_captures`), a `host:self` OUTPUT allow and
/// deny of outbound HTTPS to a remote `cidr:` (IPv4) both pass; a foreign
/// OUTPUT drop refuses the allow (not the deny, which it only duplicates),
/// and a destination change before ManyFW's chain at -180 refuses the deny.
#[test]
fn v2_output_rules_are_analysed_on_the_output_path_of_the_synthesized_hosts() {
    for (name, fixture) in [
        ("synthesized docker-nftables", &DOCKER_NFTABLES),
        ("synthesized ufw", &UFW),
        ("synthesized firewalld", &FIREWALLD),
    ] {
        for action in [Action::Allow, Action::Deny] {
            validate_forward_verified(
                fixture,
                &fixture.document(),
                output_rule(action, "203.0.113.0/24", 443),
                &fixture.dumps(),
                &[],
            )
            .unwrap_or_else(|error| panic!("{name} {action:?}: {error:?}"));
        }
    }
    let with_site = |chain: serde_json::Value, rules: Vec<serde_json::Value>| {
        let mut document = DOCKER_NFTABLES.document();
        let entries = document["nftables"].as_array_mut().unwrap();
        entries.push(serde_json::json!({"table":{"family":"ip","name":"site","handle":900}}));
        entries.push(chain);
        entries.extend(rules);
        document
    };
    let validate = |document: &serde_json::Value, action: Action| {
        validate_forward_verified(
            &DOCKER_NFTABLES,
            document,
            output_rule(action, "203.0.113.0/24", 443),
            &DOCKER_NFTABLES.dumps(),
            &[],
        )
    };
    // A foreign OUTPUT drop after ManyFW's accept still drops the traffic.
    let dropping = with_site(
        chain_json("site", "out", "output", 0),
        vec![rule_json(
            "site",
            "out",
            901,
            serde_json::json!([ip_match("daddr", "203.0.113.7"), port_match(443), {"drop":null}]),
        )],
    );
    let error = validate(&dropping, Action::Allow).unwrap_err();
    assert!(
        backend_message(&error)
            .contains("allow rule v2-output conflicts with foreign rule table site chain out hook Output priority 0 handle 901"),
        "{error:?}"
    );
    validate(&dropping, Action::Deny).unwrap();
    // ...and so does one on POSTROUTING.
    let late = with_site(
        chain_json("site", "post", "postrouting", 300),
        vec![rule_json(
            "site",
            "post",
            902,
            serde_json::json!([port_match(443), {"drop":null}]),
        )],
    );
    assert!(validate(&late, Action::Allow).is_err());
    // A destination translation before -180 changes the destination the
    // process addressed: the deny may be bypassed.
    let rewriting = with_site(
        serde_json::json!({"chain":{"family":"ip","table":"site","name":"early","handle":903,
            "type":"nat","hook":"output","prio":-300,"policy":"accept"}}),
        vec![rule_json(
            "site",
            "early",
            904,
            serde_json::json!([
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                    "right":{"prefix":{"addr":"203.0.113.0","len":24}}}},
                port_match(443),
                {"dnat":{"addr":"198.51.100.9","port":443}}
            ]),
        )],
    );
    let error = validate(&rewriting, Action::Deny).unwrap_err();
    assert!(
        backend_message(&error).contains("deny rule v2-output may be bypassed")
            && backend_message(&error).contains("before ManyFW's OUTPUT chain decides it"),
        "{error:?}"
    );
    // The same translation after ManyFW's chain (dstnat, -100) does not
    // change what the deny matched.
    let after = with_site(
        serde_json::json!({"chain":{"family":"ip","table":"site","name":"late","handle":903,
            "type":"nat","hook":"output","prio":-100,"policy":"accept"}}),
        vec![rule_json(
            "site",
            "late",
            904,
            serde_json::json!([port_match(443), {"dnat":{"addr":"203.0.113.9","port":443}}]),
        )],
    );
    validate(&after, Action::Deny).unwrap();
}

/// The real captures of KVM run 47245246082 (Ubuntu 24.04, nft 1.0.9):
/// Docker in iptables mode, Docker in native nftables mode, UFW with Docker,
/// and firewalld with Docker. Exactly what each admits for a `host:self`
/// OUTPUT rule of TCP 443:
///
/// - IPv4 to the remote `cidr:203.0.113.0/24`: the allow and the deny on
///   every capture (Docker's nat OUTPUT jump translates local destinations
///   only; no manager drops that traffic).
/// - IPv6 deny, to `cidr:2001:db8:5::/48`, `any`, `::ffff:0:0/96`, or
///   `2002::/16`: admitted on every capture (a foreign drop only duplicates
///   it).
/// - IPv6 allow on the Docker captures: admitted to all four destinations.
/// - IPv6 allow on firewalld: admitted to `2001:db8:5::/48`; refused to
///   `any`, `::ffff:0:0/96`, and `2002::/16`, which `filter_OUTPUT` (priority
///   10, after its established/related and `lo` accepts) rejects
///   (`::/96`, `::ffff:0:0/96`, 6to4 ranges of `2002::/16`).
/// - IPv6 allow on UFW: refused to every destination: `ufw6-before-output`
///   drops packets with a type 0 routing header (`-m rt --rt-type 0 -j
///   DROP`), a match this analysis cannot read, so the drop is a possible
///   conflict for all IPv6 traffic.
#[test]
fn v2_output_https_on_the_real_captures() {
    let shapes = [
        "captured docker-ipt",
        "captured docker-nft",
        "captured ufw+fwd+dkr",
        "captured firewalld+dkr",
    ];
    let captures = captured::CAPTURED
        .iter()
        .filter(|(name, _)| shapes.contains(name))
        .collect::<Vec<_>>();
    assert_eq!(captures.len(), shapes.len());
    let validate = |fixture: &Fixture, operation: PlanOperation| {
        validate_forward_verified(
            fixture,
            &fixture.document(),
            operation,
            &fixture.dumps(),
            &[],
        )
    };
    for &&(name, fixture) in &captures {
        for action in [Action::Allow, Action::Deny] {
            validate(
                fixture,
                output_rule_to(action, AddressFamily::Ipv4, Some("203.0.113.0/24"), 443),
            )
            .unwrap_or_else(|error| panic!("{name} {action:?} IPv4: {error:?}"));
            for destination in [
                Some("2001:db8:5::/48"),
                None,
                Some("::ffff:0:0/96"),
                Some("2002::/16"),
            ] {
                let result = validate(
                    fixture,
                    output_rule_to(action, AddressFamily::Ipv6, destination, 443),
                );
                let refused_by = match (name, action, destination) {
                    (_, Action::Deny, _) => None,
                    ("captured ufw+fwd+dkr", _, _) => Some(
                        "table filter chain ufw6-before-output hook Output priority 0 handle 83",
                    ),
                    ("captured firewalld+dkr", _, Some("2001:db8:5::/48")) => None,
                    ("captured firewalld+dkr", _, _) => Some(
                        "table firewalld chain filter_OUTPUT hook Output priority 10 handle 42",
                    ),
                    _ => None,
                };
                match refused_by {
                    None => result.unwrap_or_else(|error| {
                        panic!("{name} {action:?} {destination:?}: {error:?}")
                    }),
                    Some(location) => {
                        let error =
                            result.expect_err(&format!("{name} {action:?} {destination:?}"));
                        assert!(
                            backend_message(&error).contains("allow rule v2-output")
                                && backend_message(&error).contains(location),
                            "{name} {destination:?}: {error:?}"
                        );
                    }
                }
            }
        }
    }
}

/// A schema v2 OUTPUT rule (#65 stage 3) from `host:self` to
/// `destination` (tcp `port`).
fn output_rule(action: Action, destination: &str, port: u16) -> PlanOperation {
    output_rule_to(action, AddressFamily::Ipv4, Some(destination), port)
}

/// [`output_rule`] of `family`, to a `cidr:` destination or (`None`) `any`.
fn output_rule_to(
    action: Action,
    family: AddressFamily,
    destination: Option<&str>,
    port: u16,
) -> PlanOperation {
    let network = destination.map(|text| text.parse::<ipnet::IpNet>().unwrap());
    let mut operation = output_rule_v4(action, "203.0.113.0/24", port);
    if let PlanOperation::EnsureRule {
        destination,
        destination_subnets,
        family: planned,
        managed_resource,
        ..
    } = &mut operation
    {
        *planned = family;
        *managed_resource = Some(
            match family {
                AddressFamily::Ipv4 => "manyfw-output-v4",
                AddressFamily::Ipv6 => "manyfw-output-v6",
            }
            .into(),
        );
        *destination = network.map_or(Selector::Any, Selector::Cidr);
        **destination_subnets = network.into_iter().collect();
    }
    operation
}

fn output_rule_v4(action: Action, destination: &str, port: u16) -> PlanOperation {
    let destination: ipnet::IpNet = destination.parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "v2-output".into(),
        source: Selector::Host("self".into()),
        source_interfaces: Vec::new(),
        source_subnets: Box::default(),
        destination: Selector::Cidr(destination),
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: PacketPath::Output,
        family: AddressFamily::Ipv4,
        action,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![PortRange {
            start: port,
            end: port,
        }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(None),
        managed_resource: Some("manyfw-output-v4".into()),
        destination_subnets: Box::new(vec![destination]),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    }
}

/// #65 stage-3 re-audit, items 2 and 7, through the nft JSON parser and the
/// deny analysis together: a `mangle` of a field the parser does not
/// identify (a raw payload offset, the IP DSCP) is an unknown statement
/// and refuses an OUTPUT deny whose traffic reaches it before ManyFW's
/// chain; a positively identified `meta mark` or `ct mark` write changes no
/// addressed destination, so it refuses only a deny that names output
/// interfaces (it may reroute the traffic, and that the -180 chain then
/// matches the rerouted interface is not established).
#[test]
fn output_mangle_statements_are_parsed_then_judged_for_output_denies() {
    let with_mangle = |key: serde_json::Value| {
        let mut document = DOCKER_NFTABLES.document();
        let entries = document["nftables"].as_array_mut().unwrap();
        entries.push(serde_json::json!({"table":{"family":"ip","name":"site","handle":900}}));
        entries.push(chain_json("site", "early", "output", -300));
        entries.push(rule_json(
            "site",
            "early",
            901,
            serde_json::json!([port_match(443), {"mangle":{"key":key,"value":1}}]),
        ));
        document
    };
    let interface_deny = || {
        let mut operation = output_rule(Action::Deny, "203.0.113.0/24", 443);
        if let PlanOperation::EnsureRule {
            destination_interfaces,
            ..
        } = &mut operation
        {
            **destination_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth1".into())];
        }
        operation
    };
    let validate = |document: &serde_json::Value, operation: PlanOperation| {
        validate_forward_verified(
            &DOCKER_NFTABLES,
            document,
            operation,
            &DOCKER_NFTABLES.dumps(),
            &[],
        )
    };
    for unidentified in [
        serde_json::json!({"payload":{"base":"nh","offset":128,"len":32}}),
        serde_json::json!({"payload":{"protocol":"ip","field":"dscp"}}),
        serde_json::json!({"exthdr":{"name":"hbh","field":"nxthdr"}}),
    ] {
        let document = with_mangle(unidentified.clone());
        let error =
            validate(&document, output_rule(Action::Deny, "203.0.113.0/24", 443)).unwrap_err();
        assert!(
            backend_message(&error).contains("deny rule v2-output may be bypassed")
                && backend_message(&error)
                    .contains("a write to a field this analysis does not identify"),
            "{unidentified}: {error:?}"
        );
    }
    for mark in [
        serde_json::json!({"meta":{"key":"mark"}}),
        serde_json::json!({"ct":{"key":"mark"}}),
    ] {
        let document = with_mangle(mark.clone());
        validate(&document, output_rule(Action::Deny, "203.0.113.0/24", 443))
            .unwrap_or_else(|error| panic!("{mark}: {error:?}"));
        let error = validate(&document, interface_deny()).unwrap_err();
        assert!(
            backend_message(&error)
                .contains("may reroute the traffic before ManyFW's OUTPUT chain"),
            "{mark}: {error:?}"
        );
        // Without the write the interface deny is admitted on this host.
    }
    validate(&DOCKER_NFTABLES.document(), interface_deny()).unwrap();
}

/// A ManyFW NAT entry (#65 stage 4) and the accept it derives: a dstnat of
/// `protocol`/`port` to this host's address `original` translated to
/// `target` (`None`: a redirect to port 3128), or a srcnat masquerade of
/// `source` (`None`: every source).
fn nat_operations(nat: NatShape<'_>) -> Vec<PlanOperation> {
    let range = |port: u16| PortRange {
        start: port,
        end: port,
    };
    match nat {
        NatShape::Dstnat {
            protocol,
            port,
            original,
            target,
        } => {
            let original: ipnet::IpNet = original.parse().unwrap();
            let target = target.map(|text| text.parse::<std::net::Ipv4Addr>().unwrap());
            let redirect = target.is_none();
            let translated = if redirect { 3128 } else { port };
            vec![
                PlanOperation::EnsureTranslationAccept {
                    nat_id: "nat-entry".into(),
                    path: if redirect {
                        PacketPath::Input
                    } else {
                        PacketPath::Forward
                    },
                    family: AddressFamily::Ipv4,
                    source_interfaces: Vec::new(),
                    source_subnets: Vec::new(),
                    original_destinations: vec![original],
                    original_local: false,
                    protocol,
                    original_ports: vec![range(port)],
                    to_address: target,
                    redirect_targets: if redirect { vec![original] } else { Vec::new() },
                    translated_ports: vec![range(translated)],
                    priority: 10,
                    managed_resource: Some(
                        if redirect {
                            "manyfw/input"
                        } else {
                            "manyfw-forward-v4"
                        }
                        .into(),
                    ),
                },
                PlanOperation::EnsureTranslation {
                    nat_id: "nat-entry".into(),
                    chain: manyfw_core::NatChain::Dstnat,
                    action: if redirect {
                        manyfw_core::NatAction::Redirect
                    } else {
                        manyfw_core::NatAction::Dnat
                    },
                    family: AddressFamily::Ipv4,
                    source: Selector::Any,
                    source_interfaces: Vec::new(),
                    source_subnets: Vec::new(),
                    destination: Selector::Host(format!("local-address:{}", original.addr())),
                    destination_local: false,
                    destination_subnets: vec![original],
                    destination_interfaces: Vec::new(),
                    protocol: Some(protocol),
                    ports: PortScope::Specific(vec![range(port)]),
                    to_address: target,
                    to_port: redirect.then_some(range(3128)),
                    priority: 10,
                    managed_resource: Some("manyfw-dstnat-v4".into()),
                },
            ]
        }
        NatShape::Masquerade { source } => vec![PlanOperation::EnsureTranslation {
            nat_id: "nat-entry".into(),
            chain: manyfw_core::NatChain::Srcnat,
            action: manyfw_core::NatAction::Masquerade,
            family: AddressFamily::Ipv4,
            source: source.map_or(Selector::Any, |text| Selector::Cidr(text.parse().unwrap())),
            source_interfaces: Vec::new(),
            source_subnets: source
                .map(|text| text.parse::<ipnet::IpNet>().unwrap())
                .into_iter()
                .collect(),
            destination: Selector::Any,
            destination_local: false,
            destination_subnets: Vec::new(),
            destination_interfaces: Vec::new(),
            protocol: None,
            ports: PortScope::NotApplicable,
            to_address: None,
            to_port: None,
            priority: 10,
            managed_resource: Some("manyfw-srcnat-v4".into()),
        }],
    }
}

#[derive(Clone, Copy)]
enum NatShape<'a> {
    Dstnat {
        protocol: Protocol,
        port: u16,
        original: &'a str,
        target: Option<&'a str>,
    },
    Masquerade {
        source: Option<&'a str>,
    },
}

fn validate_nat(
    fixture: &Fixture,
    document: &serde_json::Value,
    nat: NatShape<'_>,
) -> TxResult<()> {
    validate_foreign_rules_with(
        document,
        &nat_operations(nat),
        &fixture.legacy(),
        &fixture.dumps(),
        Some(
            fixture
                .addresses()
                .into_iter()
                .map(ipnet::IpNet::from)
                .collect(),
        ),
        &[],
    )
}

/// Every blocking finding of the analysis Apply runs for `nat` on
/// `document` (the refusal reports one of them).
fn nat_findings(
    fixture: &Fixture,
    document: &serde_json::Value,
    nat: NatShape<'_>,
) -> Vec<(String, String)> {
    let mut structured = manyfw_linux::nft_foreign_ruleset(document, &fixture.dumps());
    structured.local_sources = Some(
        fixture
            .addresses()
            .into_iter()
            .map(ipnet::IpNet::from)
            .collect(),
    );
    structured.chains.extend(fixture.legacy().chains);
    manyfw_core::backend::analyze_foreign_state(&nat_operations(nat), &[], Some(&structured))
        .blocking
        .into_iter()
        .map(|finding| (finding.code, finding.detail))
        .collect()
}

/// #65 stage 4 on the four real Docker captures (KVM run 47245246082) and
/// the foreign-drop and legacy ones (ADR-0007 4.7):
///
/// - a dstnat of Docker's published tcp 18081 collides with Docker's own
///   DNAT of it (iptables-nft and native nftables alike); another port
///   collides with nothing;
/// - a masquerade of a VPN subnet is disjoint from Docker's masquerade of
///   172.17.0.0/16; one of every source collides with it;
/// - the accept a forwarding dnat derives meets Docker's FORWARD policy
///   drop (iptables mode, and the iptables-nft filter table of the native
///   capture), so Apply refuses it until the operator admits that traffic
///   in Docker's DOCKER-USER; on firewalld the DOCKER chain's drop of
///   traffic to docker0;
/// - a redirect's INPUT accept passes Docker's hosts and meets UFW's INPUT
///   policy drop and firewalld's undecided input policies.
#[test]
fn v2_nat_on_the_real_captures() {
    let guest = "10.0.2.15/32";
    let collisions = |findings: &[(String, String)]| {
        findings
            .iter()
            .filter(|(code, _)| code == "own_translation_collision")
            .map(|(_, detail)| detail.clone())
            .collect::<Vec<_>>()
    };
    let docker_dnat = |name: &str| match name {
        "captured docker-nft" => {
            Some("nftables rule table docker-bridges chain nat-prerouting-and-output handle 72")
        }
        // Docker's iptables-nft DNAT, read through the correlated dump.
        "captured docker-ipt" | "captured foreign-drop" => {
            Some("nftables rule table nat chain DOCKER handle")
        }
        _ => None,
    };
    for &(name, fixture) in captured::CAPTURED.iter() {
        let document = fixture.document();
        let published = NatShape::Dstnat {
            protocol: Protocol::Tcp,
            port: 18081,
            original: guest,
            target: Some("10.8.0.2"),
        };
        let found = collisions(&nat_findings(fixture, &document, published));
        match docker_dnat(name) {
            Some(location) => assert!(
                found.iter().any(|detail| detail
                    .starts_with(&format!("NAT entry nat-entry collides with {location}"))
                    && detail.contains(
                        "a destination translation that may match the same protocol and port"
                    )),
                "{name}: {found:?}"
            ),
            None => assert!(found.is_empty(), "{name}: {found:?}"),
        }
        let other_port = NatShape::Dstnat {
            protocol: Protocol::Udp,
            port: 27015,
            original: guest,
            target: Some("10.8.0.2"),
        };
        let findings = nat_findings(fixture, &document, other_port);
        assert!(collisions(&findings).is_empty(), "{name}: {findings:?}");
        // The derived FORWARD accept meets a foreign drop on every capture.
        let refusal =
            backend_message(&validate_nat(fixture, &document, other_port).unwrap_err()).to_owned();
        let expected = if name == "captured firewalld+dkr" {
            "the accept derived from NAT entry nat-entry conflicts with foreign rule table filter chain DOCKER hook Forward priority 0 handle 18"
        } else {
            "the accept derived from NAT entry nat-entry conflicts with foreign drop policy table filter chain FORWARD hook Forward priority 0"
        };
        assert!(refusal.starts_with(expected), "{name}: {refusal}");

        validate_nat(
            fixture,
            &document,
            NatShape::Masquerade {
                source: Some("10.8.0.0/24"),
            },
        )
        .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let every_source = collisions(&nat_findings(
            fixture,
            &document,
            NatShape::Masquerade { source: None },
        ));
        assert!(
            every_source.iter().any(|detail| detail
                .contains("a source translation whose match may overlap this entry's")),
            "{name}: {every_source:?}"
        );

        let redirect = validate_nat(
            fixture,
            &document,
            NatShape::Dstnat {
                protocol: Protocol::Tcp,
                port: 8000,
                original: guest,
                target: None,
            },
        );
        match name {
            "captured ufw+fwd+dkr" => assert!(backend_message(&redirect.unwrap_err()).starts_with(
                "the accept derived from NAT entry nat-entry conflicts with foreign drop policy table filter chain INPUT hook Input priority 0"
            )),
            "captured firewalld+dkr" => assert!(backend_message(&redirect.unwrap_err()).starts_with(
                "the accept derived from NAT entry nat-entry may conflict with foreign rule table firewalld chain filter_INPUT_POLICIES"
            )),
            _ => redirect.unwrap_or_else(|error| panic!("{name}: {error:?}")),
        }
    }
}

/// A foreign nftables dnat of the entry's protocol and port, injected into
/// the real native-nftables Docker capture, collides; Apply's refusal
/// names it (ADR-0007 4.7: refusal on collision with a foreign nft dnat).
#[test]
fn v2_nat_collides_with_a_foreign_nft_dnat_on_a_real_capture() {
    let (_, fixture) = captured::CAPTURED
        .iter()
        .find(|(name, _)| *name == "captured docker-nft")
        .unwrap();
    let mut document = fixture.document();
    let entries = document["nftables"].as_array_mut().unwrap();
    entries.push(serde_json::json!({"table":{"family":"ip","name":"site","handle":90}}));
    entries.push(
        serde_json::json!({"chain":{"family":"ip","table":"site","name":"pre","handle":1,
        "type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}}),
    );
    entries.push(rule_json(
        "site",
        "pre",
        2,
        serde_json::json!([
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":27015}},
            {"dnat":{"addr":"10.9.9.9","port":27015}}
        ]),
    ));
    let nat = NatShape::Dstnat {
        protocol: Protocol::Udp,
        port: 27015,
        original: "10.0.2.15/32",
        target: Some("10.0.2.15"),
    };
    let found = nat_findings(fixture, &document, nat);
    assert!(
        found.iter().any(|(code, detail)| code == "own_translation_collision"
            && detail.starts_with("NAT entry nat-entry collides with nftables rule table site chain pre handle 2: a destination translation")),
        "{found:?}"
    );
    // Without it, a dnat to this host's own address (an INPUT accept) of
    // that port is admitted on the same capture.
    let mut operations = nat_operations(nat);
    if let PlanOperation::EnsureTranslationAccept {
        path,
        managed_resource,
        ..
    } = &mut operations[0]
    {
        *path = PacketPath::Input;
        *managed_resource = Some("manyfw/input".into());
    }
    validate_foreign_rules_with(
        &fixture.document(),
        &operations,
        &fixture.legacy(),
        &fixture.dumps(),
        Some(
            fixture
                .addresses()
                .into_iter()
                .map(ipnet::IpNet::from)
                .collect(),
        ),
        &[],
    )
    .unwrap();
    // With it, Apply refuses (the refusal reports the first finding: the
    // foreign dnat also translates the accept's translated tuple).
    let refusal = validate_foreign_rules_with(
        &document,
        &operations,
        &fixture.legacy(),
        &fixture.dumps(),
        Some(
            fixture
                .addresses()
                .into_iter()
                .map(ipnet::IpNet::from)
                .collect(),
        ),
        &[],
    )
    .unwrap_err();
    assert!(
        backend_message(&refusal).contains("table site chain pre"),
        "{refusal:?}"
    );
}

/// A `docker:` source allow (#65 stage 5) from Docker's default network
/// (172.17.0.0/16 on docker0) on `path`, to this host (INPUT) or to
/// `destination` (FORWARD), tcp `port`.
fn docker_source_operations(
    path: PacketPath,
    destination: Option<&str>,
    port: u16,
) -> Vec<PlanOperation> {
    docker_source_operations_to(path, destination, None, port)
}

/// [`docker_source_operations`] to `host:local-address:<local>` on INPUT.
fn docker_source_operations_to(
    path: PacketPath,
    destination: Option<&str>,
    local: Option<&str>,
    port: u16,
) -> Vec<PlanOperation> {
    // On FORWARD, every Docker bridge of the capture as the planner emits it
    // (docker0 is the only one there).
    let excluded: &[&str] = if path == PacketPath::Forward {
        &["docker0"]
    } else {
        &[]
    };
    docker_source_operations_on(
        ("docker0", "172.17.0.0/16"),
        excluded,
        path,
        destination,
        local,
        port,
    )
}

/// A `docker:` source allow from the network `(bridge, subnet)`, excluding
/// `excluded` as output interfaces (FORWARD only: what the planner emits).
fn docker_source_operations_on(
    (bridge, subnet): (&str, &str),
    excluded: &[&str],
    path: PacketPath,
    destination: Option<&str>,
    local: Option<&str>,
    port: u16,
) -> Vec<PlanOperation> {
    use manyfw_core::backend::{BridgeLink, DockerSourceNetwork, DockerSourceSet};
    let networks = vec![DockerSourceNetwork {
        id: "net-id".into(),
        name: "bridge".into(),
        bridge: BridgeLink {
            name: bridge.into(),
            ifindex: 3,
        },
        subnets: vec![subnet.parse().unwrap()],
    }];
    let set = DockerSourceSet {
        name: manyfw_core::backend::docker_source_set_name(
            "docker:web",
            AddressFamily::Ipv4,
            &networks,
        ),
        identity: "docker:web".into(),
        family: AddressFamily::Ipv4,
        networks,
    };
    let destination_subnets = destination
        .map(|network| vec![network.parse::<ipnet::IpNet>().unwrap()])
        .unwrap_or_default();
    vec![PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(
            excluded.iter().map(|name| (*name).to_owned()).collect(),
        ),
        rule_id: "web-out".into(),
        source: Selector::Docker("web".into()),
        source_interfaces: vec![manyfw_core::InterfaceSelector::Exact(bridge.into())],
        source_subnets: Box::new(set.subnets()),
        destination: match (destination, local) {
            (Some(network), _) => Selector::Cidr(network.parse().unwrap()),
            (None, Some(address)) => Selector::Host(format!("local-address:{address}")),
            (None, None) => Selector::Host("self".into()),
        },
        priority: 10,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path,
        family: AddressFamily::Ipv4,
        action: Action::Allow,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![manyfw_core::PortRange {
            start: port,
            end: port,
        }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::new(Vec::new()),
        host_address: Box::new(local.map(|address| address.parse().unwrap())),
        managed_resource: Some(
            match path {
                PacketPath::Forward => "manyfw-forward-v4",
                _ => "manyfw-input-v4",
            }
            .into(),
        ),
        destination_subnets: Box::new(destination_subnets),
        destination_interfaces: Box::new(Vec::new()),
        excluded_source_interfaces: Box::new(Vec::new()),
        source_set: Some(Box::new(set)),
    }]
}

/// #65 stage 5 on the real captures (KVM run 47245246082): the analysis
/// reads a `docker:` source as its planned subnet and bridge (ADR-0007 4.6,
/// docker0's 172.17.0.0/16 here):
///
/// - Docker's masquerade of 172.17.0.0/16 on POSTROUTING never refuses an
///   INPUT allow from it: the allow matches only docker0, and locally
///   generated traffic arrives on `lo` (decision 23);
/// - an INPUT allow to `host:self` still meets Docker's per-container raw
///   PREROUTING drop (the pre-existing named limit of allows that name no
///   destination), and UFW's INPUT drop policy; one to
///   `host:local-address:` the guest's address passes every Docker capture;
/// - container egress to a remote network (FORWARD) passes the iptables
///   captures (Docker accepts `-i docker0 ! -o docker0`) and meets the
///   native capture's iptables-nft FORWARD drop policy.
#[test]
fn v2_docker_sources_on_the_real_captures() {
    let docker_raw = |name: &str| match name {
        "captured docker-nft" => Some(
            "table docker-bridges chain raw-PREROUTING hook Prerouting priority -300 handle 57",
        ),
        "captured docker-ipt" | "captured foreign-drop" => {
            Some("table raw chain PREROUTING hook Prerouting priority -300 handle 8")
        }
        _ => None,
    };
    for &(name, fixture) in captured::CAPTURED.iter() {
        let document = fixture.document();
        let validate_with = |operations: Vec<PlanOperation>, delivery| {
            validate_foreign_rules_with_delivery(
                &document,
                &operations,
                &fixture.legacy(),
                &fixture.dumps(),
                Some(
                    fixture
                        .addresses()
                        .into_iter()
                        .map(ipnet::IpNet::from)
                        .collect(),
                ),
                delivery,
                &[],
            )
            .map_err(|error| backend_message(&error).to_owned())
        };
        let validate = |operations: Vec<PlanOperation>| {
            validate_with(operations, Some(fixture_delivery(fixture)))
        };
        let ufw_input = "allow rule web-out may conflict with foreign drop policy table filter chain INPUT hook Input priority 0";
        let to_self = validate(docker_source_operations(PacketPath::Input, None, 5432));
        // Without the host's local delivery, a destination that names no
        // address still meets Docker's per-container raw PREROUTING drop (the
        // former named limit): its addresses are "not modelled".
        if let Some(location) = docker_raw(name) {
            let unmodelled = validate_with(
                docker_source_operations(PacketPath::Input, None, 5432),
                None,
            );
            assert!(
                unmodelled.as_ref().unwrap_err().starts_with(&format!(
                    "allow rule web-out may conflict with foreign rule {location}"
                )),
                "{name}: {unmodelled:?}"
            );
        }
        match (docker_raw(name), name) {
            // With it, the per-container drop of an address the host does
            // not deliver to is disjoint from the allow (KVM run 48409859852).
            (Some(_), _) => assert_eq!(to_self, Ok(()), "{name}"),
            (None, "captured ufw+fwd+dkr") => assert!(
                to_self.as_ref().unwrap_err().starts_with(ufw_input),
                "{name}: {to_self:?}"
            ),
            (None, _) => assert_eq!(to_self, Ok(()), "{name}"),
        }
        let to_address = validate(docker_source_operations_to(
            PacketPath::Input,
            None,
            Some("10.0.2.15"),
            5432,
        ));
        if name == "captured ufw+fwd+dkr" {
            assert!(
                to_address
                    .as_ref()
                    .unwrap_err()
                    .starts_with("allow rule web-out conflicts with foreign drop policy table filter chain INPUT hook Input priority 0"),
                "{name}: {to_address:?}"
            );
        } else {
            assert_eq!(to_address, Ok(()), "{name}");
        }
        let egress = validate(docker_source_operations(
            PacketPath::Forward,
            Some("198.51.100.0/24"),
            443,
        ));
        if name == "captured docker-nft" {
            assert!(
                egress
                    .as_ref()
                    .unwrap_err()
                    .starts_with("allow rule web-out conflicts with foreign drop policy table filter chain FORWARD hook Forward priority 0"),
                "{name}: {egress:?}"
            );
        } else {
            assert_eq!(egress, Ok(()), "{name}");
        }
    }
}

/// The capture `fixture` with the rules Docker's iptables mode adds for a
/// second bridge `bridge` (the KVM ruleset of run 47891106193): its accept
/// in DOCKER-FORWARD, its isolation drop in DOCKER, and the jump to it in
/// DOCKER-BRIDGE, in the nft listing and in the iptables-save dump the
/// listing is correlated with. A capture with no iptables-nft DOCKER chains
/// is returned as it is.
fn with_second_docker_bridge(
    fixture: &Fixture,
    bridge: &str,
) -> (serde_json::Value, manyfw_linux::IptablesNftDumps) {
    with_docker_bridges(fixture, &[bridge])
}

/// [`with_second_docker_bridge`] for several bridges, one after another.
fn with_docker_bridges(
    fixture: &Fixture,
    bridges: &[&str],
) -> (serde_json::Value, manyfw_linux::IptablesNftDumps) {
    let mut document = fixture.document();
    let mut dumps = fixture.dumps();
    let has_docker_chains = document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["chain"]["table"] == "filter" && entry["chain"]["name"] == "DOCKER-FORWARD"
        });
    if !has_docker_chains || dumps.ipv4.is_none() {
        return (document, dumps);
    }
    for (index, bridge) in bridges.iter().enumerate() {
        let interface = |op: &str, key: &str| serde_json::json!({"match":{"op":op,"left":{"meta":{"key":key}},"right":bridge}});
        let additions = [
            (
                "DOCKER-FORWARD",
                serde_json::json!([interface("==", "iifname"), {"accept":null}]),
                format!("-A DOCKER-FORWARD -i {bridge} -j ACCEPT"),
            ),
            (
                "DOCKER",
                serde_json::json!([interface("!=", "iifname"), interface("==", "oifname"), {"drop":null}]),
                format!("-A DOCKER ! -i {bridge} -o {bridge} -j DROP"),
            ),
            (
                "DOCKER-BRIDGE",
                serde_json::json!([interface("==", "oifname"), {"jump":{"target":"DOCKER"}}]),
                format!("-A DOCKER-BRIDGE -o {bridge} -j DOCKER"),
            ),
        ];
        for (handle, (chain, expr, line)) in ((901 + 10 * index as u64)..).zip(additions) {
            add_filter_rule(&mut document, &mut dumps, chain, handle, expr, &line);
        }
    }
    (document, dumps)
}

/// A rule appended to `chain` of Docker's `ip filter` table, in the nft
/// listing and (after the chain's last rule, or at the end of the section for
/// a chain with none yet) in the iptables-save dump it is correlated with.
fn add_filter_rule(
    document: &mut serde_json::Value,
    dumps: &mut manyfw_linux::IptablesNftDumps,
    chain: &str,
    handle: u64,
    expr: serde_json::Value,
    line: &str,
) {
    document["nftables"]
        .as_array_mut()
        .unwrap()
        .push(rule_json("filter", chain, handle, expr));
    let dump = dumps.ipv4.as_mut().unwrap();
    let mut lines = dump.lines().map(str::to_owned).collect::<Vec<_>>();
    let start = lines.iter().position(|line| line == "*filter").unwrap();
    let end = start
        + lines[start..]
            .iter()
            .position(|line| line == "COMMIT")
            .unwrap();
    let last = (start..end)
        .rev()
        .find(|&index| {
            lines[index]
                .split_once("] ")
                .is_some_and(|(_, rule)| rule.starts_with(&format!("-A {chain} ")))
        })
        .unwrap_or(end - 1);
    lines.insert(last + 1, format!("[0:0] {line}"));
    *dump = lines.join("\n") + "\n";
}

/// KVM run 47891106193 (`v2-docker-source`, Docker iptables mode): the
/// container's network was `mfw-src0` next to `docker0`. Docker's isolation
/// drop `-A DOCKER ! -i docker0 -o docker0 -j DROP` (a rule of the FORWARD
/// path) matches a packet in from `mfw-src0` out through `docker0`, which an
/// allow that leaves the output interface open could match too: Apply
/// refused it. The planner now emits `oifname != { every Docker bridge }`:
/// container egress is never routed onto a Docker bridge, so that drop (and
/// every other drop of traffic to a bridge) is disjoint from the allow.
#[test]
fn v2_docker_source_egress_from_a_second_bridge_on_the_real_captures() {
    let network = ("mfw-src0", "172.30.65.0/24");
    let egress = |excluded: &[&str]| {
        docker_source_operations_on(
            network,
            excluded,
            PacketPath::Forward,
            Some("198.51.100.0/24"),
            None,
            443,
        )
    };
    let mut isolation_refusals = 0;
    for &(name, fixture) in captured::CAPTURED.iter() {
        let (document, dumps) = with_second_docker_bridge(fixture, "mfw-src0");
        let validate = |operations: Vec<PlanOperation>, document: &serde_json::Value| {
            validate_foreign_rules_with(
                document,
                &operations,
                &fixture.legacy(),
                &dumps,
                Some(
                    fixture
                        .addresses()
                        .into_iter()
                        .map(ipnet::IpNet::from)
                        .collect(),
                ),
                &[],
            )
            .map_err(|error| backend_message(&error).to_owned())
        };
        // Docker's iptables captures are the KVM host's shape. UFW's and
        // firewalld's own zone rules know nothing of a bridge they were
        // not captured with (firewalld's policies for an unknown input
        // interface are undecided, as they are for any such source), and
        // the legacy capture has no Docker: they are not this test's.
        if !matches!(
            name,
            "captured docker-ipt" | "captured foreign-drop" | "captured docker-nft"
        ) {
            continue;
        }
        // As emitted: the same verdict as the docker0 source gets.
        let emitted = validate(egress(&["docker0", "mfw-src0"]), &document);
        if name == "captured docker-nft" {
            assert!(
                emitted
                    .as_ref()
                    .unwrap_err()
                    .starts_with("allow rule web-out conflicts with foreign drop policy table filter chain FORWARD hook Forward priority 0"),
                "{name}: {emitted:?}"
            );
        } else {
            assert_eq!(emitted, Ok(()), "{name}");
        }
        // The shape that failed on KVM: the output interface left open
        // meets Docker's isolation drop of traffic to docker0.
        let open = validate(egress(&[]), &document);
        if matches!(name, "captured docker-ipt" | "captured foreign-drop") {
            assert!(
                open.as_ref().unwrap_err().contains(
                    "conflicts with foreign rule table filter chain DOCKER hook Forward priority 0 handle 18"
                ),
                "{name}: {open:?}"
            );
            isolation_refusals += 1;
        }
    }
    assert!(isolation_refusals > 0);
}

/// The exclusion removes only traffic routed onto a Docker bridge: a foreign
/// drop a container's egress really meets still refuses, whatever the
/// excluded interfaces (injected into the real iptables Docker capture).
#[test]
fn v2_docker_source_egress_still_meets_genuinely_matching_foreign_drops() {
    let (_, fixture) = captured::CAPTURED
        .iter()
        .find(|(name, _)| *name == "captured docker-ipt")
        .unwrap();
    let network = ("mfw-src0", "172.30.65.0/24");
    let judge = |extra: serde_json::Value, excluded: &[&str]| {
        let (mut document, dumps) = with_second_docker_bridge(fixture, "mfw-src0");
        let entries = document["nftables"].as_array_mut().unwrap();
        entries.push(serde_json::json!({"table":{"family":"ip","name":"site","handle":90}}));
        entries.push(
            serde_json::json!({"chain":{"family":"ip","table":"site","name":"fwd","handle":1,
            "type":"filter","hook":"forward","prio":-10,"policy":"accept"}}),
        );
        entries.push(rule_json("site", "fwd", 2, extra));
        validate_foreign_rules_with(
            &document,
            &docker_source_operations_on(
                network,
                excluded,
                PacketPath::Forward,
                Some("198.51.100.0/24"),
                None,
                443,
            ),
            &fixture.legacy(),
            &dumps,
            Some(
                fixture
                    .addresses()
                    .into_iter()
                    .map(ipnet::IpNet::from)
                    .collect(),
            ),
            &[],
        )
        .map_err(|error| backend_message(&error).to_owned())
    };
    let interface = |key: &str, name: &str| serde_json::json!({"match":{"op":"==","left":{"meta":{"key":key}},"right":name}});
    let excluded = ["docker0", "mfw-src0"];
    // The uplink the traffic leaves through, and the bridge it comes in on.
    for drop in [
        serde_json::json!([interface("oifname", "enp0s2"), port_match(443), {"drop":null}]),
        serde_json::json!([interface("iifname", "mfw-src0"), port_match(443), {"drop":null}]),
        serde_json::json!([ip_match("daddr", "198.51.100.7"), port_match(443), {"drop":null}]),
    ] {
        let refusal = judge(drop.clone(), &excluded).unwrap_err();
        assert!(
            refusal.contains("table site chain fwd"),
            "{drop}: {refusal}"
        );
    }
    // A drop of traffic to a Docker bridge is the exclusion's whole point.
    let to_bridge =
        serde_json::json!([interface("oifname", "docker0"), port_match(443), {"drop":null}]);
    assert_eq!(judge(to_bridge.clone(), &excluded), Ok(()));
    // A bridge the exclusion does not list is not excluded: a drop of
    // traffic to it still refuses.
    let to_unlisted =
        serde_json::json!([interface("oifname", "br-unlisted"), port_match(443), {"drop":null}]);
    assert!(
        judge(to_unlisted, &excluded)
            .unwrap_err()
            .contains("table site chain fwd")
    );
    // And without the exclusion that drop (and Docker's own isolation drop
    // of traffic to docker0) refuses.
    assert!(judge(to_bridge, &[]).is_err());
}

/// A bridge created after planning, with an earlier foreign accept (a
/// DOCKER-USER accept ahead of Docker's isolation drop): the conflict analysis
/// of the stale plan passes, because the accept takes the traffic before any
/// drop, though the allow's frozen exclusion does not list the bridge. The
/// analysis alone is no protection, so Apply, docker-sync, and forward-check
/// compare the full bridge inventory with the exclusion; without the earlier
/// accept the analysis does refuse (Docker's drop is then reached). Real
/// iptables Docker capture plus the rules Docker adds per bridge.
#[test]
fn v2_a_new_bridge_with_an_earlier_foreign_accept_passes_the_analysis_but_not_the_inventory() {
    let (_, fixture) = captured::CAPTURED
        .iter()
        .find(|(name, _)| *name == "captured docker-ipt")
        .unwrap();
    let stale_exclusion = ["docker0", "mfw-src0"];
    let egress = || {
        docker_source_operations_on(
            ("mfw-src0", "172.30.65.0/24"),
            &stale_exclusion,
            PacketPath::Forward,
            Some("198.51.100.0/24"),
            None,
            443,
        )
    };
    let judge = |document: &serde_json::Value, dumps: &manyfw_linux::IptablesNftDumps| {
        validate_foreign_rules_with(
            document,
            &egress(),
            &fixture.legacy(),
            dumps,
            Some(
                fixture
                    .addresses()
                    .into_iter()
                    .map(ipnet::IpNet::from)
                    .collect(),
            ),
            &[],
        )
        .map_err(|error| backend_message(&error).to_owned())
    };
    // The plan's world: docker0 and mfw-src0.
    let (document, dumps) = with_docker_bridges(fixture, &["mfw-src0"]);
    assert_eq!(judge(&document, &dumps), Ok(()));
    // br-late appears. Docker adds its isolation drop: the allow, which does
    // not exclude it, would meet it, and the analysis refuses...
    let (mut document, mut dumps) = with_docker_bridges(fixture, &["mfw-src0", "br-late"]);
    assert!(
        judge(&document, &dumps).is_err(),
        "Docker's isolation drop of the new bridge refuses the stale allow"
    );
    // ...unless a foreign accept is evaluated first (DOCKER-USER precedes
    // Docker's own chains): then nothing refuses, though the allow would
    // match traffic routed onto the new bridge.
    let interface = |op: &str, key: &str, name: &str| serde_json::json!({"match":{"op":op,"left":{"meta":{"key":key}},"right":name}});
    add_filter_rule(
        &mut document,
        &mut dumps,
        "DOCKER-USER",
        950,
        serde_json::json!([
            interface("==", "iifname", "mfw-src0"),
            interface("==", "oifname", "br-late"),
            {"accept":null}
        ]),
        "-A DOCKER-USER -i mfw-src0 -o br-late -j ACCEPT",
    );
    assert_eq!(
        judge(&document, &dumps),
        Ok(()),
        "the earlier accept hides the new bridge from the analysis"
    );
    // The inventory comparison is what catches it.
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation,
    };
    let network = |name: &str, bridge: &str, subnet: &str| NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![],
    };
    let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
    docker.outcome = CollectionOutcome::Complete;
    docker.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![
            network("bridge", "docker0", "172.17.0.0/16"),
            network("issue65-src", "mfw-src0", "172.30.65.0/24"),
            network("late", "br-late", "172.31.0.0/24"),
        ],
    });
    let planned = stale_exclusion
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        manyfw_core::backend::unlisted_docker_bridges(&planned, &docker).unwrap(),
        vec!["br-late".to_owned()]
    );
}

/// The per-container direct-access drop of a Docker capture's raw table.
fn docker_raw_drop(document: &mut serde_json::Value) -> &mut serde_json::Value {
    document["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter_map(|entry| entry.get_mut("rule"))
        .find(|rule| {
            rule["comment"] == "DROP DIRECT ACCESS"
                || (rule["table"] == "raw" && rule["chain"] == "PREROUTING")
        })
        .expect("the capture holds Docker's raw drop")
}

/// KVM run 48409859852 on the real Docker captures (native nftables'
/// `docker-bridges raw-PREROUTING` and iptables mode's `raw PREROUTING`):
/// Docker drops direct access to each container address
/// (`ip daddr 172.17.0.2 iifname != docker0 drop`). A `host:self` INPUT
/// allow (SSH!) is delivered to this host, so with the host's deliverable
/// destinations observed completely that drop is disjoint from it; the
/// negatives keep the refusal.
#[test]
fn a_host_self_allow_passes_dockers_per_container_raw_drops_on_the_real_captures() {
    let mut checked = 0;
    for name in ["captured docker-nft", "captured docker-ipt"] {
        let (_, fixture) = captured::CAPTURED
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .unwrap();
        let ssh = allow(22, "10.0.2.2/32", None);
        let run = |document: &serde_json::Value, delivery| {
            validate_foreign_rules_with_delivery(
                document,
                &ssh.operations(),
                &fixture.legacy(),
                &fixture.dumps(),
                Some(
                    fixture
                        .addresses()
                        .into_iter()
                        .map(ipnet::IpNet::from)
                        .collect(),
                ),
                delivery,
                &[],
            )
            .map_err(|error| backend_message(&error).to_owned())
        };
        let may_conflict = |result: &Result<(), String>| {
            result
                .as_ref()
                .unwrap_err()
                .starts_with("allow rule issue55-allow may conflict with foreign rule table")
        };
        let pristine = fixture.document();
        // Without the delivery the drop of a container address is "not
        // modelled": the former refusal.
        assert!(may_conflict(&run(&pristine, None)), "{name}");
        // With it (the container's 172.17.0.2 is not this host's): passes.
        assert_eq!(
            run(&pristine, Some(fixture_delivery(fixture))),
            Ok(()),
            "{name}"
        );
        // The host's deliverable destinations incompletely observed.
        let unknown = manyfw_core::backend::LocalSources {
            networks: Vec::new(),
            unknown: vec![(
                manyfw_core::backend::AddressFamily::Ipv4,
                "the host route observation is incomplete".into(),
            )],
            ..Default::default()
        };
        assert!(may_conflict(&run(&pristine, Some(unknown))), "{name}");
        // The container address equals a host address, or a local route
        // (AnyIP) covers it: still refused.
        for (label, address, extra) in [
            ("a host address", "10.0.2.15", None),
            ("an AnyIP route", "172.17.0.2", Some("172.17.0.0/16")),
        ] {
            let mut document = fixture.document();
            let rule = docker_raw_drop(&mut document);
            rule["expr"][0]["match"]["right"] = serde_json::json!(address);
            let mut delivery = fixture_delivery(fixture);
            delivery
                .networks
                .extend(extra.map(|network| network.parse::<ipnet::IpNet>().unwrap()));
            let result = run(&document, Some(delivery));
            assert!(may_conflict(&result), "{name} {label}: {result:?}");
        }
        // A foreign drop without a destination restriction conflicts.
        let mut document = fixture.document();
        let rule = docker_raw_drop(&mut document);
        rule["expr"].as_array_mut().unwrap().remove(0);
        let result = run(&document, Some(fixture_delivery(fixture)));
        assert!(result.is_err(), "{name}: {result:?}");
        checked += 1;
    }
    assert_eq!(checked, 2);
}
