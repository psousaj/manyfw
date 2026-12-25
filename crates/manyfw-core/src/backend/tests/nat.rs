//! Schema v2 NAT (#65 stage 4, ADR-0007 4.7): `[[nat]]` entries become
//! translations in ManyFW's own dstnat/srcnat chains, each dnat or redirect
//! derives the filter accept of its translated tuple, and the conflict
//! analysis treats ManyFW's translations as exact rewrite events, refuses
//! collisions with foreign translations, and refuses a plan whose own NAT
//! bypasses its own deny.

use super::*;
use crate::host::{ForwardingObservation, NonlocalBind};

const GAME: &str = "[[nat]]\nid = \"game\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:local-address:203.0.113.10\"\nprotocol = \"udp\"\nports = [27015]\nto_address = \"10.8.0.2\"\npriority = 10\n";
const PROXY: &str = "[[nat]]\nid = \"proxy\"\nchain = \"dstnat\"\naction = \"redirect\"\nsource = \"zone:lan\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [80]\nto_port = 3128\npriority = 20\n";
const EGRESS: &str = "[[nat]]\nid = \"vpn-egress\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n";
const SNAT: &str = "[[nat]]\nid = \"office-snat\"\nchain = \"srcnat\"\naction = \"snat\"\nsource = \"cidr:10.9.0.0/24\"\ndestination = \"cidr:198.51.100.0/24\"\nprotocol = \"tcp\"\nports = [443]\nto_address = \"203.0.113.10\"\npriority = 20\n";

fn forwarding(ipv4: &str) -> ForwardingObservation {
    ForwardingObservation {
        ipv4: NonlocalBind::Value(ipv4.into()),
        ipv6: NonlocalBind::Value("0".into()),
    }
}

/// A v2 fixture for NAT: a host holding 203.0.113.10 with its local table,
/// IPv4 forwarding `ipv4_forward` (`None`: not observed), Docker's default
/// bridge network (172.20.0.0/16 on docker0), the prerouting and
/// postrouting hooks observed (Docker's nat chains), and the foreign rules
/// read with their statements.
fn nat_fixture(default: &str, zones: &str, body: &str, ipv4_forward: Option<&str>) -> PlannerInput {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy_with(default, zones, body);
    for (hook, priority) in [(Hook::Prerouting, -100), (Hook::Postrouting, 100)] {
        fixture.backend.observation.hooks.push(HookObservation {
            hook,
            priority: Some(priority),
            present: CapabilityState::Supported,
        });
    }
    let fixture = with_known_local_sources(
        with_docker_networks(fixture, &[("bridge", "docker0")]),
        &["203.0.113.10"],
    );
    let mut host = fixture.observation.host();
    if let Some(value) = ipv4_forward {
        host.forwarding = forwarding(value);
    }
    output::with_statements_observed(PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host),
        ..fixture
    })
}

fn translations(plan: &DiagnosticPlan) -> Vec<&PlanOperation> {
    plan.operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureTranslation { .. }
                    | PlanOperation::EnsureTranslationAccept { .. }
            )
        })
        .collect()
}

fn blocked_details(plan: &DiagnosticPlan) -> Vec<String> {
    blocked_reasons(plan)
        .into_iter()
        .filter_map(|reason| match reason {
            BlockReason::Unknown { detail } => Some(detail),
            _ => None,
        })
        .collect()
}

fn assert_applicable(plan: &DiagnosticPlan) {
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
}

/// The fixture with `chains` added to its observed foreign ruleset.
fn with_foreign_chains(mut input: PlannerInput, chains: Vec<ForeignChain>) -> PlannerInput {
    input
        .backend
        .observation
        .ruleset
        .as_mut()
        .expect("statements observed")
        .chains
        .extend(chains);
    input
}

fn nat_chain(name: &str, hook: Hook, priority: i32, rules: Vec<Vec<RuleItem>>) -> ForeignChain {
    ForeignChain {
        source: "nftables".into(),
        family: "ip".into(),
        table: "site".into(),
        name: name.into(),
        base: Some(BaseChainHook {
            hook,
            priority: Some(priority),
            policy_drop: false,
            // The collision fixtures' chains are nat chains; the drops'
            // filter chains.
            kind: Some(
                if matches!(name, "pre" | "post") {
                    "nat"
                } else {
                    "filter"
                }
                .into(),
            ),
        }),
        rules: rules
            .into_iter()
            .enumerate()
            .map(|(index, items)| ForeignRule {
                handle: Some(index as u64 + 1),
                items,
            })
            .collect(),
    }
}

fn port_match(protocol: &str, port: u16) -> Vec<RuleItem> {
    vec![
        RuleItem::Match(Condition::Protocol {
            negated: false,
            protocols: vec![protocol.into()],
        }),
        RuleItem::Match(Condition::DestinationPort {
            negated: false,
            ranges: vec![crate::PortRange {
                start: port,
                end: port,
            }],
        }),
    ]
}

fn dnat_to(address: &str, port: u16) -> RuleItem {
    RuleItem::Statement(Statement::Translate {
        kind: TranslationKind::Dnat,
        family: None,
        address: Some(address.parse().unwrap()),
        port: Some(port),
        literal: true,
    })
}

#[test]
fn a_dnat_to_another_host_is_a_translation_and_a_forward_accept_of_its_connections() {
    let plan = Planner::plan(&nat_fixture("deny", "", GAME, Some("1")));
    assert_applicable(&plan);
    let operations = translations(&plan);
    assert!(matches!(
        operations.as_slice(),
        [
            PlanOperation::EnsureTranslationAccept {
                nat_id,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                original_destinations,
                original_local: false,
                protocol: Protocol::Udp,
                to_address: Some(target),
                managed_resource: Some(accept_resource),
                ..
            },
            PlanOperation::EnsureTranslation {
                chain: crate::NatChain::Dstnat,
                action: crate::NatAction::Dnat,
                destination_subnets,
                destination_local: false,
                managed_resource: Some(resource),
                ..
            },
        ] if nat_id == "game"
            && *original_destinations == vec!["203.0.113.10/32".parse::<ipnet::IpNet>().unwrap()]
            && *destination_subnets == *original_destinations
            && target.to_string() == "10.8.0.2"
            && accept_resource == "manyfw-forward-v4"
            && resource == "manyfw-dstnat-v4"
    ));
    // The derived accept's FORWARD scope gets its connection state; the
    // deny default keeps both families' FORWARD tail.
    assert!(connection_states(&plan).contains(&(PacketPath::Forward, AddressFamily::Ipv4)));
    // The plan lists the translation and the accept it derives.
    assert!(plan.explanations.iter().any(|line| line
        == "NAT entry game (priority 10) in ManyFW's dstnat (prerouting, priority -110): udp port 27015 from any to host:local-address:203.0.113.10: dnat to 10.8.0.2"));
    assert!(plan.explanations.iter().any(|line| line
        == "NAT entry game derives a Forward accept: connections it translated (ct status dnat, original udp port 27015) from any source to 10.8.0.2 port 27015, after the Forward rules and before the default"));
    assert!(
        plan.explanations
            .iter()
            .any(|line| line == MANAGED_NAT_EXPLANATION)
    );
}

#[test]
fn a_redirect_derives_an_input_accept_and_a_local_dnat_target_too() {
    let plan = Planner::plan(&nat_fixture("deny", "", PROXY, None));
    assert_applicable(&plan);
    // `host:self` and the redirect's delivery are this host's planned IPv4
    // addresses (#65 stage-4 audit, H2): the fixture's and docker0's.
    let local = vec![
        "172.20.0.1/32".parse::<ipnet::IpNet>().unwrap(),
        "203.0.113.10/32".parse().unwrap(),
    ];
    assert!(matches!(
        translations(&plan).as_slice(),
        [
            PlanOperation::EnsureTranslationAccept {
                path: PacketPath::Input,
                original_local: true,
                original_destinations,
                source_interfaces,
                to_address: None,
                redirect_targets,
                translated_ports,
                ..
            },
            PlanOperation::EnsureTranslation {
                action: crate::NatAction::Redirect,
                destination_local: true,
                ..
            },
        ] if *original_destinations == local
            && *redirect_targets == local
            && *source_interfaces == vec![InterfaceSelector::Exact("eth0".into())]
            && *translated_ports == vec![crate::PortRange { start: 3128, end: 3128 }]
    ));
    // A dnat to one of this host's own addresses is delivered locally: an
    // INPUT accept, and no forwarding needed.
    let local = GAME.replace("10.8.0.2", "203.0.113.10");
    let plan = Planner::plan(&nat_fixture("deny", "", &local, Some("0")));
    assert_applicable(&plan);
    assert!(translations(&plan).iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureTranslationAccept {
            path: PacketPath::Input,
            to_address: Some(_),
            ..
        }
    )));
}

#[test]
fn source_translations_derive_no_accept() {
    let plan = Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{EGRESS}\n{SNAT}"),
        None,
    ));
    assert_applicable(&plan);
    let operations = translations(&plan);
    assert_eq!(operations.len(), 2);
    assert!(operations.iter().all(|operation| matches!(
        operation,
        PlanOperation::EnsureTranslation {
            chain: crate::NatChain::Srcnat,
            managed_resource: Some(resource),
            ..
        } if resource == "manyfw-srcnat-v4"
    )));
    // NAT priority order: the masquerade (10) before the snat (20).
    assert!(matches!(
        operations.as_slice(),
        [
            PlanOperation::EnsureTranslation { nat_id: first, .. },
            PlanOperation::EnsureTranslation { nat_id: second, .. },
        ] if first == "vpn-egress" && second == "office-snat"
    ));
}

#[test]
fn a_forwarding_dnat_is_blocked_while_ipv4_forwarding_is_not_established_on() {
    for (value, reason) in [
        (Some("0"), "/proc/sys/net/ipv4/ip_forward is 0"),
        (None, "/proc/sys/net/ipv4/ip_forward was not observed"),
    ] {
        let plan = Planner::plan(&nat_fixture("deny", "", GAME, value));
        let details = blocked_details(&plan);
        assert!(
            details.iter().any(|detail| detail.starts_with(
                "NAT entry game: its dnat target 10.8.0.2 is not delivered by this host, so the translated connections are forwarded, but IPv4 forwarding is not on"
            ) && detail.contains(reason)
                && detail.contains("ManyFW never changes sysctls")),
            "{details:?}"
        );
        assert!(translations(&plan).is_empty());
    }
}

#[test]
fn a_dstnat_to_a_docker_container_address_is_refused() {
    // In the default bridge network's subnet.
    let plan = Planner::plan(&nat_fixture(
        "allow",
        "",
        &GAME.replace("10.8.0.2", "172.20.0.5"),
        Some("1"),
    ));
    assert!(blocked_details(&plan).contains(&"NAT entry game: its dnat target 172.20.0.5 is in Docker network bridge's subnet; a dstnat to a Docker container address is refused: publish the container with Docker instead".to_owned()));
    // An observed container address.
    let mut fixture = nat_fixture(
        "allow",
        "",
        &GAME.replace("10.8.0.2", "10.77.0.2"),
        Some("1"),
    );
    attach_docker_endpoint(&mut fixture, docker::PublicationMechanism::Nat);
    let mut docker_snapshot = fixture.observation.docker();
    for endpoint in &mut docker_snapshot.containers[0].observed_endpoints {
        for target in &mut endpoint.container_addresses {
            if target.address.is_ipv4() {
                target.address = "10.77.0.2".parse().unwrap();
            }
        }
    }
    fixture.observation =
        snapshot::ObservationSnapshot::compose(docker_snapshot, fixture.observation.host());
    let details = blocked_details(&Planner::plan(&fixture));
    assert!(
        details.iter().any(|detail| detail.starts_with(
            "NAT entry game: its dnat target 10.77.0.2 is an observed container address"
        )),
        "{details:?}"
    );
}

#[test]
fn a_dstnat_of_a_docker_published_port_is_refused() {
    let mut fixture = nat_fixture("allow", "", GAME, Some("1"));
    attach_docker_endpoint(&mut fixture, docker::PublicationMechanism::Nat);
    let docker_snapshot = fixture.observation.docker();
    let endpoint = &docker_snapshot.containers[0].observed_endpoints[0];
    let (port, protocol) = (
        endpoint.host.port,
        match endpoint.protocol {
            docker::TransportProtocol::Tcp => "tcp",
            docker::TransportProtocol::Udp => "udp",
        },
    );
    fixture.policy = v2_policy_with(
        "allow",
        "",
        &GAME
            .replace("27015", &port.to_string())
            .replace("\"udp\"", &format!("\"{protocol}\"")),
    );
    let details = blocked_details(&Planner::plan(&fixture));
    assert!(
        details.iter().any(|detail| detail.starts_with(&format!(
            "NAT entry game: Docker publishes {protocol} port {port}"
        )) && detail.contains("collides with it")),
        "{details:?}"
    );
}

#[test]
fn nat_needs_its_hook_observed_and_schema_version_two() {
    let mut fixture = nat_fixture("allow", "", GAME, Some("1"));
    fixture
        .backend
        .observation
        .hooks
        .retain(|hook| hook.hook != Hook::Prerouting);
    assert!(
        blocked_reasons(&Planner::plan(&fixture)).contains(&BlockReason::MissingHook {
            hook: Hook::Prerouting
        })
    );
    let mut fixture = nat_fixture("allow", "", EGRESS, None);
    fixture
        .backend
        .observation
        .hooks
        .retain(|hook| hook.hook != Hook::Postrouting);
    assert!(
        blocked_reasons(&Planner::plan(&fixture)).contains(&BlockReason::MissingHook {
            hook: Hook::Postrouting
        })
    );
    // A hand-built v1 input carrying an entry.
    let mut v1 = nat_fixture("allow", "", GAME, Some("1"));
    v1.policy.version = 1;
    assert!(
        blocked_details(&Planner::plan(&v1))
            .contains(&"NAT entry game requires policy schema version 2".to_owned())
    );
}

#[test]
fn a_foreign_destination_translation_of_the_same_protocol_and_port_collides() {
    let fixture = nat_fixture("allow", "", GAME, Some("1"));
    // Another manager's dnat of udp 27015, in any chain, to any target.
    let colliding = with_foreign_chains(
        fixture.clone(),
        vec![nat_chain(
            "pre",
            Hook::Prerouting,
            -100,
            vec![[port_match("udp", 27015), vec![dnat_to("10.9.9.9", 9)]].concat()],
        )],
    );
    let details = blocked_details(&Planner::plan(&colliding));
    assert!(
        details.contains(&"NAT entry game collides with nftables rule table site chain pre handle 1: a destination translation that may match the same protocol and port; ManyFW's translation runs first and would shadow it, so resolve it in its owning tool, or remove the entry, before applying".to_owned()),
        "{details:?}"
    );
    // Another port, another protocol, the other family: disjoint.
    for items in [
        [port_match("udp", 27016), vec![dnat_to("10.9.9.9", 9)]].concat(),
        [port_match("tcp", 27015), vec![dnat_to("10.9.9.9", 9)]].concat(),
        vec![
            RuleItem::Match(Condition::Family(AddressFamily::Ipv6)),
            dnat_to("10.9.9.9", 9),
        ],
    ] {
        let disjoint = with_foreign_chains(
            fixture.clone(),
            vec![nat_chain("pre", Hook::Prerouting, -100, vec![items])],
        );
        assert_applicable(&Planner::plan(&disjoint));
    }
    // A redirect with no port match, an opaque port match, or an unknown
    // statement: undecidable, so a collision.
    for items in [
        vec![RuleItem::Statement(Statement::Translate {
            kind: TranslationKind::Redirect,
            family: None,
            address: None,
            port: Some(3128),
            literal: true,
        })],
        vec![
            RuleItem::Match(Condition::Opaque {
                detail: "a named set".into(),
            }),
            dnat_to("10.9.9.9", 9),
        ],
        vec![RuleItem::Statement(Statement::Unknown {
            detail: "an xtables NETMAP target".into(),
        })],
    ] {
        let undecidable = with_foreign_chains(
            fixture.clone(),
            vec![nat_chain("pre", Hook::Output, -100, vec![items])],
        );
        assert!(
            blocked_details(&Planner::plan(&undecidable))
                .iter()
                .any(|detail| detail.starts_with(
                    "NAT entry game collides with nftables rule table site chain pre handle 1"
                )),
        );
    }
}

#[test]
fn a_foreign_source_translation_whose_match_may_overlap_a_srcnat_entry_collides() {
    let fixture = nat_fixture("allow", "", EGRESS, None);
    let masquerade = RuleItem::Statement(Statement::Translate {
        kind: TranslationKind::Masquerade,
        family: None,
        address: None,
        port: None,
        literal: true,
    });
    let source = |network: &str, negated: bool| {
        RuleItem::Match(Condition::SourceAddress {
            negated,
            networks: vec![network.parse().unwrap()],
        })
    };
    // Docker's masquerade of its own bridge subnet is disjoint.
    let docker = with_foreign_chains(
        fixture.clone(),
        vec![nat_chain(
            "post",
            Hook::Postrouting,
            100,
            vec![vec![
                source("172.20.0.0/16", false),
                RuleItem::Match(Condition::OutputInterface {
                    negated: true,
                    names: vec!["docker0".into()],
                }),
                masquerade.clone(),
            ]],
        )],
    );
    assert_applicable(&Planner::plan(&docker));
    // Overlapping sources, a negated match that leaves some, and an
    // undecidable match collide.
    for items in [
        vec![source("10.0.0.0/8", false), masquerade.clone()],
        vec![source("10.8.0.128/25", true), masquerade.clone()],
        vec![
            RuleItem::Match(Condition::Opaque {
                detail: "meta mark".into(),
            }),
            source("172.20.0.0/16", true),
            masquerade.clone(),
        ],
        vec![masquerade.clone()],
    ] {
        let overlapping = with_foreign_chains(
            fixture.clone(),
            vec![nat_chain("post", Hook::Postrouting, 100, vec![items])],
        );
        assert!(
            blocked_details(&Planner::plan(&overlapping)).iter().any(|detail| detail
                == "NAT entry vpn-egress collides with nftables rule table site chain post handle 1: a source translation whose match may overlap this entry's; ManyFW's translation runs first and would shadow it, so resolve it in its owning tool, or remove the entry, before applying"),
        );
    }
    // A destination translation is not a source collision.
    let other_kind = with_foreign_chains(
        fixture,
        vec![nat_chain(
            "pre",
            Hook::Prerouting,
            -100,
            vec![[port_match("udp", 53), vec![dnat_to("10.9.9.9", 53)]].concat()],
        )],
    );
    assert_applicable(&Planner::plan(&other_kind));
}

#[test]
fn a_flat_projection_or_an_unanalysable_listing_cannot_rule_a_collision_out() {
    let mut flat = nat_fixture("allow", "", EGRESS, None);
    flat.backend.observation.ruleset = None;
    assert!(blocked_details(&Planner::plan(&flat)).iter().any(|detail| detail.contains(
        "NAT entry vpn-egress collides with foreign firewall state: the foreign rules were observed without their statements"
    )));
    let mut unreadable = nat_fixture("allow", "", EGRESS, None);
    unreadable
        .backend
        .observation
        .ruleset
        .as_mut()
        .unwrap()
        .unanalysable
        .push("a bridge table".into());
    assert!(blocked_details(&Planner::plan(&unreadable)).iter().any(|detail| detail
        .contains("NAT entry vpn-egress collides with foreign firewall state: it cannot be analysed (a bridge table)")));
}

#[test]
fn a_plan_whose_own_redirect_bypasses_its_own_forward_deny_is_refused() {
    // A FORWARD deny of HTTP to 198.51.100.0/24 and a redirect of all HTTP
    // to a local proxy, which would relay it there.
    let redirect = PROXY
        .replace("source = \"zone:lan\"", "source = \"any\"")
        .replace("destination = \"host:self\"", "destination = \"any\"");
    let deny =
        v2_rule("any", "cidr:198.51.100.0/24", "deny").replace("ports = [22]", "ports = [80]");
    let plan = Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{deny}\n{redirect}"),
        None,
    ));
    let details = blocked_details(&plan);
    assert!(
        details.contains(&"deny rule r1 may be bypassed by ManyFW NAT entry proxy (inet manyfw chain dstnat hook Prerouting priority -110): a redirect may deliver the denied traffic to a local socket before FORWARD; change the policy so that NAT entry is provably disjoint from the denied traffic".to_owned()),
        "{details:?}"
    );
    // The same deny of another port is disjoint.
    let other = deny.replace("ports = [80]", "ports = [8080]");
    assert_applicable(&Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{other}\n{redirect}"),
        None,
    )));
}

#[test]
fn an_own_translation_of_an_own_allow_is_an_exact_rewrite_event() {
    // An INPUT allow of the port a ManyFW dnat translates away.
    let allow = v2_rule("any", "host:self", "allow")
        .replace("protocol = \"tcp\"", "protocol = \"udp\"")
        .replace("ports = [22]", "ports = [27015]");
    let details = blocked_details(&Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{allow}\n{GAME}"),
        Some("1"),
    )));
    assert!(
        details.iter().any(|detail| detail.starts_with(
            "allow rule r1 may conflict with ManyFW NAT entry game (inet manyfw chain dstnat hook Prerouting priority -110): it translates the allowed traffic to 10.8.0.2, away from this allow's path"
        ) && detail.ends_with("change the policy: its own NAT entry and this rule overlap")),
        "{details:?}"
    );
}

#[test]
fn the_derived_accept_is_analysed_on_its_original_and_translated_tuples() {
    let fixture = nat_fixture("allow", "", GAME, Some("1"));
    let drop = |chain: &str, hook: Hook, priority: i32, address: &str, port: u16| {
        nat_chain(
            chain,
            hook,
            priority,
            vec![vec![
                RuleItem::Match(Condition::DestinationAddress {
                    negated: false,
                    networks: vec![address.parse().unwrap()],
                }),
                port_match("udp", port)[0].clone(),
                port_match("udp", port)[1].clone(),
                RuleItem::Statement(Statement::Drop),
            ]],
        )
    };
    // A FORWARD drop of the translated tuple, and a raw drop of the
    // original tuple before -110, refuse the derived accept.
    for chain in [
        drop("fwd", Hook::Forward, 0, "10.8.0.2/32", 27015),
        drop("raw", Hook::Prerouting, -300, "203.0.113.10/32", 27015),
    ] {
        let details = blocked_details(&Planner::plan(&with_foreign_chains(
            fixture.clone(),
            vec![chain],
        )));
        assert!(
            details.iter().any(|detail| detail.starts_with(
                "the accept derived from NAT entry game conflicts with foreign rule table site chain"
            )),
            "{details:?}"
        );
    }
    // After ManyFW's translation (-100) the original tuple no longer
    // exists, and a drop of another target or port is disjoint.
    for chain in [
        drop("late", Hook::Prerouting, -100, "203.0.113.10/32", 27015),
        drop("fwd", Hook::Forward, 0, "10.8.0.3/32", 27015),
        drop("fwd", Hook::Forward, 0, "10.8.0.2/32", 27016),
    ] {
        assert_applicable(&Planner::plan(&with_foreign_chains(
            fixture.clone(),
            vec![chain],
        )));
    }
    // A foreign FORWARD drop policy (Docker's, in iptables mode) refuses it.
    let mut policy = nat_chain("forward-policy", Hook::Forward, 0, Vec::new());
    policy.base.as_mut().unwrap().policy_drop = true;
    let details = blocked_details(&Planner::plan(&with_foreign_chains(fixture, vec![policy])));
    assert!(details.iter().any(|detail| detail.starts_with(
        "the accept derived from NAT entry game conflicts with foreign drop policy table site chain forward-policy"
    )));
}

#[test]
fn nat_operations_pass_the_transaction_shape_guard_and_v1_layouts_refuse_them() {
    let plan = Planner::plan(&nat_fixture(
        "deny",
        "",
        &format!("{GAME}\n{EGRESS}"),
        Some("1"),
    ));
    assert_applicable(&plan);
    let transaction = crate::transaction::TransactionPlan::from_diagnostic_plan(
        &plan,
        "nat".into(),
        "nft:inet:input".into(),
        "fingerprint".into(),
        30,
    )
    .unwrap();
    transaction.validate_for_execution().unwrap();
    assert!(transaction.operations.iter().any(|operation| {
        operation.resource == "manyfw-dstnat-v4"
            && operation
                .description
                .starts_with("NAT entry game (priority 10)")
    }));
    // Without the v2 layout (no connection state) the plan never converts.
    let mut v1_layout = plan.clone();
    v1_layout
        .operations
        .retain(|operation| !matches!(operation, PlanOperation::ConnectionState { .. }));
    assert!(crate::transaction::TransactionPlan::refusal_reasons(&v1_layout).iter().any(|reason| reason
        == "the plan is blocked: NAT entry game: a translation requires the schema v2 chain layout, which this plan does not have"));
    // A hand-edited translation (IPv6, a dnat without a target) is refused.
    let mut edited = plan;
    for operation in &mut edited.operations {
        if let PlanOperation::EnsureTranslation {
            nat_id, to_address, ..
        } = operation
        {
            if nat_id == "game" {
                *to_address = None;
            }
        }
    }
    assert!(
        crate::transaction::TransactionPlan::refusal_reasons(&edited)
            .iter()
            .any(|reason| reason.starts_with(
                "the plan is blocked: NAT entry game: not a translation this build plans"
            ))
    );
}

#[test]
fn shifted_port_ranges_are_emitted_one_rule_per_port_within_a_bound() {
    use crate::PortRange;
    let range = |start, end| PortRange { start, end };
    let ports = PortScope::Specific(vec![range(8000, 8002)]);
    let rules = translation_rules(&ports, Some(range(9000, 9002))).unwrap();
    assert_eq!(
        rules,
        (0..3)
            .map(|offset| TranslationRule {
                ports: PortScope::Specific(vec![range(8000 + offset, 8000 + offset)]),
                to_port: Some(9000 + offset),
            })
            .collect::<Vec<_>>()
    );
    // The identity mapping and a single target port are one rule.
    assert_eq!(
        translation_rules(&ports, Some(range(8000, 8002))).unwrap(),
        vec![TranslationRule {
            ports: ports.clone(),
            to_port: None
        }]
    );
    assert_eq!(
        translation_rules(&ports, Some(range(9000, 9000)))
            .unwrap()
            .len(),
        1
    );
    // More than the bound is not emitted.
    let wide = PortScope::Specific(vec![range(1000, 3000)]);
    assert!(translation_rules(&wide, Some(range(11000, 13000))).is_none());
    let body = GAME
        .replace("ports = [27015]", "ports = [\"1000-3000\"]")
        .replace("priority = 10", "to_port = \"11000-13000\"\npriority = 10");
    let details = blocked_details(&Planner::plan(&nat_fixture("allow", "", &body, Some("1"))));
    assert!(
        details
            .iter()
            .any(|detail| detail.contains("one rule per port, at most 1024")),
        "{details:?}"
    );
}

fn nat_golden_input(name: &str) -> PlannerInput {
    match name {
        // A dnat of a game port to a VPN peer under a deny default.
        "v2-nat-dnat-deny-default" => nat_fixture(
            "deny",
            "",
            &format!("{}\n{GAME}", v2_rule("zone:lan", "host:self", "allow")),
            Some("1"),
        ),
        // A transparent proxy redirect from the LAN under an allow default.
        "v2-nat-redirect-allow-default" => nat_fixture("allow", "", PROXY, None),
        // A masquerade of a VPN subnet and an snat of an office subnet.
        "v2-nat-srcnat" => nat_fixture("allow", "", &format!("{EGRESS}\n{SNAT}"), None),
        _ => panic!("unknown NAT golden scenario {name}"),
    }
}

#[test]
fn v2_nat_planner_scenarios_match_versioned_golden_artifacts() {
    for name in [
        "v2-nat-dnat-deny-default",
        "v2-nat-redirect-allow-default",
        "v2-nat-srcnat",
    ] {
        let plan = Planner::plan(&nat_golden_input(name));
        assert_applicable(&plan);
        let actual = serde_json::to_string_pretty(&plan).unwrap() + "\n";
        crate::test_support::assert_golden("planner", name, &actual);
    }
}

/// Two own dstnat entries whose matches overlap: the earlier one (lower
/// priority) translates part of the later one's traffic, so the later
/// entry's derived accept is refused (a stage-4 limit, documented).
#[test]
fn overlapping_own_dstnat_entries_are_refused() {
    let narrow = GAME
        .replace("id = \"game\"", "id = \"game-office\"")
        .replace("source = \"any\"", "source = \"cidr:198.51.100.0/24\"")
        .replace("10.8.0.2", "10.8.0.3");
    let broad = GAME.replace("priority = 10", "priority = 20");
    let details = blocked_details(&Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{narrow}\n{broad}"),
        Some("1"),
    )));
    assert!(
        details.iter().any(|detail| detail.starts_with(
            "the accept derived from NAT entry game conflicts with ManyFW NAT entry game-office (inet manyfw chain dstnat hook Prerouting priority -110): it translates the allowed traffic to 10.8.0.3"
        )),
        "{details:?}"
    );
    // Disjoint entries (another port) are admitted.
    let other = broad.replace("ports = [27015]", "ports = [27016]");
    assert_applicable(&Planner::plan(&nat_fixture(
        "allow",
        "",
        &format!("{narrow}\n{other}"),
        Some("1"),
    )));
}

/// #65 stage-4 audit, H1 (decision: refuse): an own dstnat translates its
/// traffic before ManyFW's INPUT and FORWARD chains, so an own deny of the
/// original destination or port would no longer apply. The three audit
/// scenarios are refused; a deny of the translated traffic, another
/// protocol, port, or network is admitted (that deny still wins).
#[test]
fn an_own_dstnat_that_overlaps_an_own_deny_of_its_original_traffic_is_refused() {
    let refused = |body: &str, deny_path: &str, entry: &str, ipv4_forward: Option<&str>| {
        let details = blocked_details(&Planner::plan(&nat_fixture(
            "allow",
            "",
            body,
            ipv4_forward,
        )));
        assert!(
            details.iter().any(|detail| detail
                == &format!("deny rule r1 ({deny_path}) may be bypassed by ManyFW NAT entry {entry}: the entry translates traffic the deny names on PREROUTING, before ManyFW's {deny_path} chain decides it, so the deny would see the translated destination instead; change the policy so that NAT entry is provably disjoint from the denied traffic")),
            "{details:?}"
        );
    };
    // (a) An INPUT deny of 8080 from 203.0.113.0/24, and a redirect of
    // every source's 8080 to 9090: the derived accept would admit them.
    let input_deny = v2_rule("cidr:203.0.113.0/24", "host:self", "deny")
        .replace("ports = [22]", "ports = [8080]");
    let redirect = PROXY
        .replace("source = \"zone:lan\"", "source = \"any\"")
        .replace("ports = [80]", "ports = [8080]")
        .replace("to_port = 3128", "to_port = 9090");
    refused(&format!("{input_deny}\n{redirect}"), "Input", "proxy", None);
    // (b) A FORWARD deny of HTTP to 198.51.100.0/24, and a dnat of that
    // network's HTTP to another host: the deny sees the target instead.
    let forward_deny =
        v2_rule("any", "cidr:198.51.100.0/24", "deny").replace("ports = [22]", "ports = [80]");
    let divert = GAME
        .replace(
            "destination = \"host:local-address:203.0.113.10\"",
            "destination = \"cidr:198.51.100.0/24\"",
        )
        .replace("protocol = \"udp\"", "protocol = \"tcp\"")
        .replace("ports = [27015]", "ports = [80]");
    refused(
        &format!("{forward_deny}\n{divert}"),
        "Forward",
        "game",
        Some("1"),
    );
    // (c) An INPUT deny of the game port from 198.51.100.0/24, and the
    // game dnat of every source to a VPN peer.
    let game_deny = v2_rule(
        "cidr:198.51.100.0/24",
        "host:local-address:203.0.113.10",
        "deny",
    )
    .replace("protocol = \"tcp\"", "protocol = \"udp\"")
    .replace("ports = [22]", "ports = [27015]");
    refused(&format!("{game_deny}\n{GAME}"), "Input", "game", Some("1"));
    // Disjoint: a deny of the translated port (it still wins), of another
    // protocol, of another destination network.
    for body in [
        format!(
            "{}\n{redirect}",
            input_deny.replace("ports = [8080]", "ports = [9090]")
        ),
        format!(
            "{}\n{GAME}",
            game_deny.replace("protocol = \"udp\"", "protocol = \"tcp\"")
        ),
        format!(
            "{}\n{divert}",
            forward_deny.replace("198.51.100.0/24", "198.51.101.0/24")
        ),
    ] {
        let plan = Planner::plan(&nat_fixture("allow", "", &body, Some("1")));
        assert!(
            !blocked_details(&plan)
                .iter()
                .any(|detail| detail.contains("may be bypassed by ManyFW NAT entry")),
            "{:?}",
            plan.applicability
        );
    }
}

/// #65 stage-4 audit, M1 (decision: refuse): a foreign nat base chain at
/// or before ManyFW's own (prerouting -110, postrouting 90) refuses the
/// plan even without a colliding rule; one after it, or a filter chain
/// there, does not; one of unknown type there counts as nat.
#[test]
fn a_foreign_nat_chain_at_or_before_manyfws_own_is_refused() {
    let chain = |name: &str, hook: Hook, priority: i32, kind: Option<&str>| {
        let mut chain = nat_chain(name, hook, priority, Vec::new());
        chain.base.as_mut().unwrap().kind = kind.map(str::to_owned);
        chain
    };
    let plan_with = |body: &str, chain: ForeignChain| {
        Planner::plan(&with_foreign_chains(
            nat_fixture("allow", "", body, Some("1")),
            vec![chain],
        ))
    };
    for (body, hook, priority, kind, refused) in [
        (GAME, Hook::Prerouting, -150, Some("nat"), true),
        (GAME, Hook::Prerouting, -110, Some("nat"), true),
        (GAME, Hook::Prerouting, -300, None, true),
        (GAME, Hook::Prerouting, -100, Some("nat"), false),
        (GAME, Hook::Prerouting, -300, Some("filter"), false),
        (EGRESS, Hook::Postrouting, 50, Some("nat"), true),
        (EGRESS, Hook::Postrouting, 90, Some("nat"), true),
        (EGRESS, Hook::Postrouting, 100, Some("nat"), false),
        // The other hook concerns the other chain only.
        (EGRESS, Hook::Prerouting, -150, Some("nat"), false),
    ] {
        let plan = plan_with(body, chain("early", hook, priority, kind));
        let found = blocked_details(&plan).iter().any(|detail| {
            detail.contains("collides with nftables base chain table site chain early")
                && detail.contains("at or before ManyFW's")
        });
        assert_eq!(
            found, refused,
            "{hook:?} {priority} {kind:?}: {:?}",
            plan.applicability
        );
    }
}

/// #65 stage-4 audit, H2: a `host:self` entry's and a redirect's accept
/// name this host's addresses, so a plan without them observed completely
/// is refused; the analysis takes exactly those addresses as the original
/// destination (a drop of another address is disjoint).
#[test]
fn a_local_entrys_accept_needs_this_hosts_addresses_observed() {
    let mut fixture = nat_fixture("allow", "", PROXY, None);
    let mut host = fixture.observation.host();
    host.addresses.completeness = crate::host::Completeness::Partial;
    fixture.observation =
        snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
    assert!(blocked_details(&Planner::plan(&fixture)).contains(&"NAT entry proxy: its derived accept names this host's IPv4 addresses (the original destination of host:self, a redirect's delivery), which are not observed completely".to_owned()));
    // A raw drop of HTTP to an address this host does not hold is disjoint
    // from the redirect's original destination; one to its own refuses.
    for (address, refused) in [("192.0.2.99/32", false), ("203.0.113.10/32", true)] {
        let drop = nat_chain(
            "raw",
            Hook::Prerouting,
            -300,
            vec![vec![
                RuleItem::Match(Condition::DestinationAddress {
                    negated: false,
                    networks: vec![address.parse().unwrap()],
                }),
                port_match("tcp", 80)[0].clone(),
                port_match("tcp", 80)[1].clone(),
                RuleItem::Statement(Statement::Drop),
            ]],
        );
        let plan = Planner::plan(&with_foreign_chains(
            nat_fixture("allow", "", PROXY, None),
            vec![drop],
        ));
        assert_eq!(
            matches!(plan.applicability, PlanApplicability::Blocked { .. }),
            refused,
            "{address}: {:?}",
            plan.applicability
        );
    }
}

/// The kernel sets `ct status dnat` only when a translation changes the
/// tuple, so a kept-port redirect or dnat opens nothing for a connection
/// already addressed to its target: a deny default then closes it.
#[test]
fn a_kept_port_translation_under_a_closing_input_default_warns() {
    let warned = |default: &str, body: &str| {
        let plan = Planner::plan(&nat_fixture(default, "", body, None));
        assert_applicable(&plan);
        plan.nat_warnings
    };
    let kept = PROXY.replace("to_port = 3128\n", "");
    let warning = |id: &str, action: &str, ports: &str, target: &str| {
        format!(
            "NAT entry {id} ({action}) keeps port {ports}: a connection already addressed to {target} is not changed by it, so ct status dnat stays unset, its derived accept does not match, and the IPv4 INPUT default closes it unless an explicit allow covers it; a connection addressed elsewhere is delivered to the target, where the lockout check does not know what listens"
        )
    };
    let redirect_target = "the redirect's target, the primary address of its input interface";
    assert_eq!(
        warned("deny", &kept),
        [warning("proxy", "redirect", "80", redirect_target)]
    );
    assert!(warned("allow", &kept).is_empty());
    // A moved port changes the tuple of every connection.
    assert!(warned("deny", PROXY).is_empty());
    // The identity mapping keeps it, and so does a target among the ports.
    assert_eq!(
        warned("deny", &PROXY.replace("to_port = 3128", "to_port = 80")),
        [warning("proxy", "redirect", "80", redirect_target)]
    );
    assert_eq!(
        warned("deny", &PROXY.replace("ports = [80]", "ports = [80, 3128]")),
        [warning("proxy", "redirect", "3128", redirect_target)]
    );
    // A dnat to the address the client dialled.
    let local = GAME.replace("10.8.0.2", "203.0.113.10");
    assert_eq!(
        warned("deny", &local),
        [warning("game", "dnat", "27015", "203.0.113.10")]
    );
    // A destination that cannot be the target is always changed.
    let elsewhere = local.replace("host:local-address:203.0.113.10", "cidr:198.51.100.0/24");
    assert!(warned("deny", &elsewhere).is_empty());
    let forwarded = Planner::plan(&nat_fixture("deny", "", GAME, Some("1")));
    assert!(forwarded.nat_warnings.is_empty());
}

/// #65 stage-4 audit, L4: a srcnat entry whose match covers connections
/// this host originates is warned about (typed, never a refusal).
#[test]
fn a_srcnat_covering_this_hosts_own_connections_warns() {
    let warned = |body: &str| Planner::plan(&nat_fixture("allow", "", body, None)).nat_warnings;
    assert!(warned(EGRESS).is_empty());
    let any = EGRESS.replace("source = \"cidr:10.8.0.0/24\"", "source = \"any\"");
    let plan = Planner::plan(&nat_fixture("allow", "", &any, None));
    assert_applicable(&plan);
    assert_eq!(
        plan.nat_warnings,
        vec!["NAT entry vpn-egress (masquerade) also matches connections this host originates (its source is any): it rewrites the source of this host's own outbound and management connections it covers, which cross postrouting too; narrow its source or name an input interface if that is not intended".to_owned()]
    );
    let own = EGRESS.replace("10.8.0.0/24", "203.0.113.0/24");
    assert!(warned(&own)[0].contains("its source holds an address of this host"));
    // A zone with interfaces matches no locally generated packet.
    let zoned = any.replace("source = \"any\"", "source = \"zone:lan\"");
    assert!(warned(&zoned).is_empty());
}

/// The fixture's Docker observation with one container without a ManyFW or
/// Compose identity, as discovery reports it (Partial, an
/// `IdentityUnresolved` diagnostic and limitation): published on udp
/// `host_port` (`None`: unpublished), attached to `bridge` at 10.77.0.2.
fn with_unidentified_container(mut fixture: PlannerInput, host_port: Option<u16>) -> PlannerInput {
    let mut container = crate::fixtures::container_with_endpoint(
        "anonymous",
        host_port.unwrap_or(1),
        docker::PublicationMechanism::Nat,
    );
    container.logical_identity = None;
    container.observed_endpoints[0].protocol = docker::TransportProtocol::Udp;
    if host_port.is_none() {
        container.observed_endpoints.clear();
    }
    container.addresses = vec![docker::ContainerAddress {
        network: "bridge".into(),
        address: "10.77.0.2".parse().unwrap(),
        provenance: docker::FieldProvenance::DockerInspection,
    }];
    let mut docker_snapshot = fixture.observation.docker();
    docker_snapshot.outcome = docker::CollectionOutcome::Partial;
    docker_snapshot.completeness = docker::Completeness::Partial;
    docker_snapshot.diagnostics = vec![docker::DiscoveryDiagnostic {
        code: docker::DiagnosticCode::IdentityUnresolved,
        message: "container has no valid ManyFW or Compose service identity".into(),
        instance_id: Some(container.instance.id.clone()),
    }];
    docker_snapshot.limitations = vec![docker::Limitation::IdentityUnresolved];
    docker_snapshot.containers = vec![container];
    fixture.observation =
        snapshot::ObservationSnapshot::compose(docker_snapshot, fixture.observation.host());
    fixture
}

/// Decided 2026-12-07 by the coordinator under the owner's delegation: the
/// NAT Docker rule reads publications, container addresses, and networks,
/// never identities, so a Docker observation whose only gap is an
/// unidentified container is complete enough for it, and that container's
/// publications and addresses are still checked. Every other gap refuses.
/// (The planner's plan-wide gate on a published endpoint without identity,
/// "an observed Docker endpoint has no resolved logical identity", now
/// applies only to a policy with a `docker:` source: the owner decision of
/// 2026-12-09, tiers 1 and 2, below.)
#[test]
fn an_unidentified_container_alone_does_not_hide_docker_from_the_nat_rule() {
    let docker_gap = "NAT entry game: Docker is not observed completely";
    // Admitted: the container owns another address and publishes nothing
    // (planner); publishing another port, the rule admits it too.
    let fixture = with_unidentified_container(nat_fixture("allow", "", GAME, Some("1")), None);
    assert!(docker_complete_except_identities(
        &fixture.observation.docker()
    ));
    assert_applicable(&Planner::plan(&fixture));
    let published =
        with_unidentified_container(nat_fixture("allow", "", GAME, Some("1")), Some(18098));
    let docker_snapshot = published.observation.docker();
    assert!(docker_complete_except_identities(&docker_snapshot));
    for operation in Planner::plan(&fixture).operations {
        assert_eq!(
            translation_docker_refusal(&operation, &docker_snapshot, None),
            None
        );
    }
    // Its publication of the entry's port is refused.
    let details = blocked_details(&Planner::plan(&with_unidentified_container(
        nat_fixture("allow", "", GAME, Some("1")),
        Some(27015),
    )));
    assert!(
        details.iter().any(|detail| detail
            .starts_with("NAT entry game: Docker publishes udp port 27015 (anonymous-1)")),
        "{details:?}"
    );
    // A dnat to one of its addresses (a network attachment) is refused.
    let details = blocked_details(&Planner::plan(&with_unidentified_container(
        nat_fixture(
            "allow",
            "",
            &GAME.replace("10.8.0.2", "10.77.0.2"),
            Some("1"),
        ),
        None,
    )));
    assert!(
        details.iter().any(|detail| detail.starts_with(
            "NAT entry game: its dnat target 10.77.0.2 is an observed container address (anonymous-1)"
        )),
        "{details:?}"
    );
    // Any other gap still refuses: an inspection failure, a malformed
    // container, another limitation, networks partly or not observed.
    let refused = |change: &dyn Fn(&mut docker::DockerDiscoveryResult)| {
        let mut fixture =
            with_unidentified_container(nat_fixture("allow", "", GAME, Some("1")), None);
        let mut docker_snapshot = fixture.observation.docker();
        change(&mut docker_snapshot);
        assert!(!docker_complete_except_identities(&docker_snapshot));
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker_snapshot, fixture.observation.host());
        let details = blocked_details(&Planner::plan(&fixture));
        assert!(
            details.iter().any(|detail| detail.starts_with(docker_gap)),
            "{details:?}"
        );
    };
    let diagnostic = |code| docker::DiscoveryDiagnostic {
        code,
        message: "gap".into(),
        instance_id: Some("other-1".into()),
    };
    refused(&|docker| {
        docker
            .diagnostics
            .push(diagnostic(docker::DiagnosticCode::InspectionFailed));
        docker
            .limitations
            .push(docker::Limitation::InspectionFailed);
    });
    refused(&|docker| {
        docker
            .diagnostics
            .push(diagnostic(docker::DiagnosticCode::InspectionFailed));
    });
    refused(&|docker| {
        docker.outcome = docker::CollectionOutcome::Malformed;
        docker
            .diagnostics
            .push(diagnostic(docker::DiagnosticCode::MalformedContainer));
        docker
            .limitations
            .push(docker::Limitation::MalformedContainer);
    });
    refused(&|docker| {
        docker
            .diagnostics
            .push(diagnostic(docker::DiagnosticCode::IdentityConflict));
    });
    refused(&|docker| {
        docker
            .limitations
            .push(docker::Limitation::HostNetworkRequiresHostDiscovery);
    });
    refused(&|docker| {
        docker.outcome = docker::CollectionOutcome::TemporalInconsistency;
        docker
            .diagnostics
            .push(diagnostic(docker::DiagnosticCode::TemporalInconsistency));
    });
    refused(&|docker| {
        docker.networks.as_mut().unwrap().outcome = docker::CollectionOutcome::Partial;
    });
    refused(&|docker| docker.networks = None);
    // A Partial observation without the diagnostic that explains it.
    refused(&|docker| {
        docker.diagnostics.clear();
        docker.limitations.clear();
    });
}

/// `fixture` with one more container without an identity (tier 2 of the
/// owner decision of 2026-12-09): Docker's discovery is then Partial for
/// that reason alone. It publishes tcp `host_port` on every address when
/// given.
fn plus_unidentified(fixture: PlannerInput, host_port: Option<u16>) -> PlannerInput {
    let added = with_unidentified_container(fixture.clone(), host_port);
    let mut anonymous = added.observation.docker().containers.remove(0);
    for endpoint in &mut anonymous.observed_endpoints {
        endpoint.protocol = docker::TransportProtocol::Tcp;
        endpoint.host.address = None;
        endpoint.family = docker::IpFamily::Ipv4;
    }
    let mut docker_snapshot = fixture.observation.docker();
    docker_snapshot.outcome = docker::CollectionOutcome::Partial;
    docker_snapshot.completeness = docker::Completeness::Partial;
    docker_snapshot.diagnostics = vec![docker::DiscoveryDiagnostic {
        code: docker::DiagnosticCode::IdentityUnresolved,
        message: "container has no valid ManyFW or Compose service identity".into(),
        instance_id: Some(anonymous.instance.id.clone()),
    }];
    docker_snapshot.limitations = vec![docker::Limitation::IdentityUnresolved];
    docker_snapshot.containers.push(anonymous);
    docker_snapshot.networks = Some(docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: Vec::new(),
    });
    PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(
            docker_snapshot,
            fixture.observation.host(),
        ),
        ..fixture
    }
}

/// Owner decision 2026-12-09, tier 1: a policy that consumes no Docker
/// evidence (no `docker:` selector, no v2 deny default, no NAT) is not held
/// back by a container with no identity, published or not.
#[test]
fn a_policy_that_consumes_no_docker_evidence_ignores_an_unidentified_container() {
    for published in [None, Some(18098)] {
        let fixture = plus_unidentified(input(CapabilityState::Supported), published);
        assert_applicable(&Planner::plan(&fixture));
    }
    // What consumes Docker evidence, and what does not.
    let consumes = |text: &str| {
        policy_consumes_docker_evidence(&crate::parse_and_normalize(text).unwrap().policy)
    };
    assert!(!consumes("version = 1\ndefault_action = \"deny\"\n"));
    assert!(!consumes("version = 2\ndefault_action = \"allow\"\n"));
    assert!(consumes("version = 2\ndefault_action = \"deny\"\n"));
    assert!(consumes(
        GAME.replace(
            "[[nat]]",
            "version = 2\ndefault_action = \"allow\"\n[[nat]]"
        )
        .as_str()
    ));
    assert!(consumes(
        "version = 2\ndefault_action = \"allow\"\n\n[[rules]]\nid = \"d\"\nsource = \"cidr:198.51.100.0/24\"\ndestination = \"docker:web\"\nprotocol = \"tcp\"\nports = [80]\naction = \"deny\"\npriority = 1\n"
    ));
}

/// Tier 2: a consumer that reads publications, addresses and networks (a
/// FORWARD drop of a published service) is not held back by a container
/// with no identity either, published or not; any other gap still is.
#[test]
fn a_docker_destination_rule_reads_an_unidentified_container_as_an_anonymous_identity() {
    let mut base = planner_golden_input("docker-native-nftables");
    base.policy.default_action = Action::Allow;
    assert_applicable(&Planner::plan(&base));
    let plain = Planner::plan(&base);
    for published in [None, Some(18098)] {
        let fixture = plus_unidentified(base.clone(), published);
        let plan = Planner::plan(&fixture);
        assert_applicable(&plan);
        // The emitted operations are the ones of the same host without it.
        assert_eq!(plan.operations, plain.operations, "{published:?}");
    }
    // Every other gap of Docker's observation still refuses.
    type Gap<'a> = (&'a str, &'a dyn Fn(&mut docker::DockerDiscoveryResult));
    let gaps: [Gap; 6] = [
        ("inspection failed", &|docker| {
            docker.diagnostics.push(docker::DiscoveryDiagnostic {
                code: docker::DiagnosticCode::InspectionFailed,
                message: "gap".into(),
                instance_id: None,
            });
            docker
                .limitations
                .push(docker::Limitation::InspectionFailed);
        }),
        ("malformed", &|docker| {
            docker.diagnostics.push(docker::DiscoveryDiagnostic {
                code: docker::DiagnosticCode::MalformedContainer,
                message: "gap".into(),
                instance_id: None,
            });
            docker
                .limitations
                .push(docker::Limitation::MalformedContainer);
        }),
        ("temporal", &|docker| {
            docker.diagnostics.push(docker::DiscoveryDiagnostic {
                code: docker::DiagnosticCode::TemporalInconsistency,
                message: "gap".into(),
                instance_id: None,
            });
            docker
                .limitations
                .push(docker::Limitation::TemporalInconsistency);
        }),
        ("networks not observed", &|docker| {
            docker
                .limitations
                .push(docker::Limitation::NetworksNotObserved);
            docker.networks = None;
        }),
        ("host network discovery", &|docker| {
            docker
                .limitations
                .push(docker::Limitation::HostNetworkRequiresHostDiscovery);
        }),
        ("collection interrupted", &|docker| {
            docker.outcome = docker::CollectionOutcome::Partial;
            docker
                .limitations
                .push(docker::Limitation::CollectionInterrupted);
        }),
    ];
    for (label, gap) in gaps {
        let mut fixture = plus_unidentified(base.clone(), None);
        let mut docker_snapshot = fixture.observation.docker();
        gap(&mut docker_snapshot);
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker_snapshot, fixture.observation.host());
        let plan = Planner::plan(&fixture);
        assert!(
            blocked_reasons(&plan).contains(&BlockReason::ObservationIncomplete {
                detail: "Docker observation is incomplete or unavailable".into()
            }),
            "{label}: {:?}",
            plan.applicability
        );
    }
}

/// An unidentified container is an anonymous identity of its own in overlap
/// checks: one that publishes the rule's host port would be matched by the
/// rule's FORWARD match too, so the plan refuses it.
#[test]
fn an_unidentified_container_overlapping_a_rule_s_publication_refuses_the_plan() {
    let mut base = planner_golden_input("docker-native-nftables");
    base.policy.default_action = Action::Allow;
    // The golden's web publishes tcp 192.0.2.20:18080 and [2001:db8::20]:18443.
    let overlapping = plus_unidentified(base.clone(), Some(18080));
    let details = blocked_details(&Planner::plan(&overlapping));
    assert!(
        details.iter().any(|detail| detail.contains(
            "host port 18080 is also published by an unidentified container (container:anonymous-1)"
        )),
        "{details:?}"
    );
    // Another port, protocol, or family does not overlap.
    for (port, protocol) in [
        (18081, docker::TransportProtocol::Tcp),
        (18080, docker::TransportProtocol::Udp),
    ] {
        let mut fixture = plus_unidentified(base.clone(), Some(port));
        let mut docker_snapshot = fixture.observation.docker();
        docker_snapshot
            .containers
            .last_mut()
            .unwrap()
            .observed_endpoints[0]
            .protocol = protocol;
        fixture.observation =
            snapshot::ObservationSnapshot::compose(docker_snapshot, fixture.observation.host());
        assert_applicable(&Planner::plan(&fixture));
    }
    // A wildcard overlaps every address of its family only.
    let mut v6 = plus_unidentified(base.clone(), Some(18080));
    let mut docker_snapshot = v6.observation.docker();
    docker_snapshot
        .containers
        .last_mut()
        .unwrap()
        .observed_endpoints[0]
        .family = docker::IpFamily::Ipv6;
    v6.observation = snapshot::ObservationSnapshot::compose(docker_snapshot, v6.observation.host());
    assert_applicable(&Planner::plan(&v6));
    // An identified container of another identity is not this check's: it
    // is the identity rules' (they match by identity).
}
