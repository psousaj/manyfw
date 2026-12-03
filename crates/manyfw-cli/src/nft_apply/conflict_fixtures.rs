//! Planner and Apply-validation coverage of the issue #55 fixtures in
//! `fixtures/conflicts/` (synthesized; see the README there). Each fixture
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
    ruleset: &'static str,
    v4: Option<&'static str>,
    v6: Option<&'static str>,
    legacy_v4: Option<&'static str>,
}

const DOCKER_IPTABLES: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/docker-iptables-published-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/docker-iptables-published-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/docker-iptables-published-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
};
const DOCKER_NFTABLES: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/docker-nftables-published-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: None,
};
const UFW: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/ufw-ruleset.json"),
    v4: Some(include_str!("fixtures/conflicts/ufw-iptables-save-v4.txt")),
    v6: Some(include_str!("fixtures/conflicts/ufw-ip6tables-save-v6.txt")),
    legacy_v4: None,
};
const UFW_DOCKER: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/ufw-docker-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/ufw-docker-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/ufw-docker-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
};
const FIREWALLD: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/firewalld-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: None,
};
const FIREWALLD_DOCKER: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/firewalld-docker-ruleset.json"),
    v4: Some(include_str!(
        "fixtures/conflicts/firewalld-docker-iptables-save-v4.txt"
    )),
    v6: Some(include_str!(
        "fixtures/conflicts/firewalld-docker-ip6tables-save-v6.txt"
    )),
    legacy_v4: None,
};
const LEGACY: Fixture = Fixture {
    ruleset: include_str!("fixtures/conflicts/legacy-active-ruleset.json"),
    v4: None,
    v6: None,
    legacy_v4: Some(include_str!(
        "fixtures/conflicts/legacy-active-iptables-legacy-save-v4.txt"
    )),
};

impl Fixture {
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
                &["filter".to_owned()],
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
        validate_foreign_rules_with(&self.document(), &allow.operations(), &self.legacy(), dumps)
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
        Planner::plan(&allow.planner_input(rules, ruleset))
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
            rule_id: "issue55-allow".into(),
            source: Selector::Cidr(source),
            source_interfaces: Vec::new(),
            source_subnets: vec![source],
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
        }]
    }

    fn planner_input(
        &self,
        rules: Vec<manyfw_core::backend::ObservedFirewallRule>,
        ruleset: manyfw_core::backend::ForeignRuleset,
    ) -> PlannerInput {
        let mut host = manyfw_core::fixtures::host_observation();
        if let Some(address) = self.host {
            host.addresses
                .records
                .push(manyfw_core::host::InterfaceAddress {
                    interface_index: None,
                    interface_name: None,
                    address: address.parse().unwrap(),
                    prefix_length: Some(24),
                    scope: manyfw_core::host::AddressScope::Global,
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
        &allow(8080, "198.51.100.0/24", Some("192.0.2.10")),
        "foreign_drop_conflict",
        &["table nat chain DOCKER", "172.17.0.2 port 80"],
    );
    // Without the dump the DNAT target is opaque: still refused.
    let error = DOCKER_IPTABLES
        .apply_with(
            &allow(8080, "198.51.100.0/24", Some("192.0.2.10")),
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
    // An allow on the container port that names no host address may be
    // traffic to the container address, which Docker's raw drop discards.
    refused(
        &DOCKER_IPTABLES,
        &allow(80, "198.51.100.0/24", None),
        "foreign_drop_possible_conflict",
        &["table raw chain PREROUTING"],
    );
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
    // ip6tables' `rt` extension (routing-header type 0) is not modelled.
    refused(
        &UFW,
        &allow(22, "2001:db8:1::/64", None),
        "foreign_drop_possible_conflict",
        &["xt match rt"],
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
        ("docker-iptables", &DOCKER_IPTABLES),
        ("docker-nftables", &DOCKER_NFTABLES),
        ("ufw", &UFW),
        ("ufw-docker", &UFW_DOCKER),
        ("firewalld", &FIREWALLD),
        ("firewalld-docker", &FIREWALLD_DOCKER),
        ("legacy", &LEGACY),
    ];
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
