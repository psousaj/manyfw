use super::*;

fn allow(protocol: Protocol, port: u16, source: &str, host: Option<&str>) -> PlanOperation {
    let source: ipnet::IpNet = source.parse().unwrap();
    PlanOperation::EnsureRule {
        rule_id: "a1".into(),
        source: crate::Selector::Cidr(source),
        source_interfaces: Vec::new(),
        source_subnets: vec![source],
        destination: crate::Selector::Host("local-host".into()),
        priority: 1,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: PacketPath::Input,
        family: if source.addr().is_ipv4() {
            AddressFamily::Ipv4
        } else {
            AddressFamily::Ipv6
        },
        action: Action::Allow,
        protocol,
        ports: PortScope::Specific(vec![PortRange {
            start: port,
            end: port,
        }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(host.map(|value| value.parse().unwrap())),
        managed_resource: Some("manyfw-input-v4".into()),
    }
}

fn tcp(port: u16) -> PlanOperation {
    allow(Protocol::Tcp, port, "198.51.100.0/24", Some("192.0.2.10"))
}

fn base(name: &str, hook: Hook, priority: i32, rules: Vec<ForeignRule>) -> ForeignChain {
    ForeignChain {
        source: "nftables".into(),
        family: "ip".into(),
        table: "t".into(),
        name: name.into(),
        base: Some(BaseChainHook {
            hook,
            priority: Some(priority),
            policy_drop: false,
        }),
        rules,
    }
}

fn regular(name: &str, rules: Vec<ForeignRule>) -> ForeignChain {
    ForeignChain {
        base: None,
        ..base(name, Hook::Input, 0, rules)
    }
}

fn rule(handle: u64, items: Vec<RuleItem>) -> ForeignRule {
    ForeignRule {
        handle: Some(handle),
        items,
    }
}

fn m(condition: Condition) -> RuleItem {
    RuleItem::Match(condition)
}

fn s(statement: Statement) -> RuleItem {
    RuleItem::Statement(statement)
}

fn dport(port: u16) -> Vec<RuleItem> {
    vec![
        m(Condition::Protocol {
            negated: false,
            protocols: vec!["tcp".into()],
        }),
        m(Condition::DestinationPort {
            negated: false,
            ranges: vec![PortRange {
                start: port,
                end: port,
            }],
        }),
    ]
}

fn with(mut items: Vec<RuleItem>, tail: Vec<RuleItem>) -> Vec<RuleItem> {
    items.extend(tail);
    items
}

fn jump(target: &str) -> RuleItem {
    s(Statement::Jump {
        target: target.into(),
    })
}

fn opaque() -> RuleItem {
    m(Condition::Opaque {
        detail: "test".into(),
    })
}

fn ruleset(chains: Vec<ForeignChain>) -> ForeignRuleset {
    ForeignRuleset {
        statements_observed: true,
        chains,
        unanalysable: Vec::new(),
    }
}

fn findings(operation: PlanOperation, chains: Vec<ForeignChain>) -> Vec<ConflictDiagnostic> {
    analyze_allows(&[operation], &ruleset(chains))
}

fn codes(findings: &[ConflictDiagnostic]) -> BTreeSet<&str> {
    findings
        .iter()
        .map(|finding| finding.code.as_str())
        .collect()
}

#[test]
fn return_before_a_drop_shadows_it_only_for_the_traffic_it_matches() {
    let chains = || {
        vec![
            base("in", Hook::Input, 0, vec![rule(1, vec![jump("user")])]),
            regular(
                "user",
                vec![
                    rule(2, with(dport(22), vec![s(Statement::Return)])),
                    rule(3, vec![s(Statement::Drop)]),
                ],
            ),
        ]
    };
    assert!(findings(tcp(22), chains()).is_empty());
    let other = findings(tcp(23), chains());
    assert_eq!(codes(&other), BTreeSet::from(["foreign_drop_conflict"]));
    assert!(other[0].detail.contains("chain user"), "{other:?}");
    // A return behind a predicate the model cannot evaluate may not match.
    let mut uncertain = chains();
    uncertain[1].rules[0].items.insert(0, opaque());
    assert_eq!(
        codes(&findings(tcp(22), uncertain)),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
}

#[test]
fn accept_ends_only_its_own_base_chain() {
    let chains = vec![
        base(
            "first",
            Hook::Input,
            0,
            vec![rule(1, with(dport(22), vec![s(Statement::Accept)]))],
        ),
        base(
            "second",
            Hook::Input,
            10,
            vec![rule(2, vec![s(Statement::Drop)])],
        ),
    ];
    assert_eq!(
        codes(&findings(tcp(22), chains)),
        BTreeSet::from(["foreign_drop_conflict"])
    );
}

#[test]
fn issue_example_rewrite_into_the_allowed_port_refuses_an_earlier_drop() {
    // Limit 1: a drop on 8443, then a rewrite of 8443 to the allowed 443.
    let chains = |rewrite_to: u16| {
        vec![
            base(
                "raw",
                Hook::Prerouting,
                -300,
                vec![rule(1, with(dport(8443), vec![s(Statement::Drop)]))],
            ),
            base(
                "mangle",
                Hook::Prerouting,
                -150,
                vec![rule(
                    2,
                    with(
                        dport(8443),
                        vec![s(Statement::Rewrite {
                            field: RewriteField::DestinationPort,
                            address: None,
                            port: Some(rewrite_to),
                            detail: "tcp dport set".into(),
                        })],
                    ),
                )],
            ),
        ]
    };
    let found = findings(tcp(443), chains(443));
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
    assert!(found[0].detail.contains("chain raw"), "{found:?}");
    assert!(
        found[0]
            .detail
            .contains("rewrites into the allowed traffic")
    );
    // Rewritten to another port, nothing the drop discards becomes the
    // allowed traffic.
    assert!(findings(tcp(443), chains(9443)).is_empty());
}

#[test]
fn rewrite_reaching_the_allowed_traffic_is_never_ruled_out_by_later_rules() {
    // Limit 1: the rewrite itself refuses; later rules are not compared.
    let chains = vec![
        base(
            "mangle",
            Hook::Prerouting,
            -150,
            vec![rule(
                1,
                with(
                    dport(443),
                    vec![s(Statement::Rewrite {
                        field: RewriteField::DestinationPort,
                        address: None,
                        port: Some(8443),
                        detail: "tcp dport set".into(),
                    })],
                ),
            )],
        ),
        base(
            "filter",
            Hook::Input,
            0,
            vec![rule(2, with(dport(8443), vec![s(Statement::Drop)]))],
        ),
    ];
    let found = findings(tcp(443), chains);
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("chain mangle")
                && finding.detail.contains("may change or divert")),
        "{found:?}"
    );
    // A mark set before routing may change routing: refused too.
    let mark = vec![base(
        "mangle",
        Hook::Prerouting,
        -150,
        vec![rule(
            1,
            vec![s(Statement::Rewrite {
                field: RewriteField::Other,
                address: None,
                port: None,
                detail: "meta mark set".into(),
            })],
        )],
    )];
    assert_eq!(
        codes(&findings(tcp(443), mark)),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
}

#[test]
fn rewrite_after_the_managed_chain_widens_later_comparisons() {
    // After ManyFW's chain the allow already admitted the packet; a later
    // rewrite makes later rules compare against an unknown port.
    let chains = vec![base(
        "late",
        Hook::Input,
        0,
        vec![
            rule(
                1,
                vec![s(Statement::Rewrite {
                    field: RewriteField::DestinationPort,
                    address: None,
                    port: None,
                    detail: "tcp dport set".into(),
                })],
            ),
            rule(2, with(dport(9999), vec![s(Statement::Drop)])),
        ],
    )];
    assert_eq!(
        codes(&findings(tcp(443), chains)),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
}

#[test]
fn destination_translation_of_the_allowed_port_is_a_conflict() {
    // Limits 3 and 5: DNAT of the allowed port diverts it; another port is
    // disjoint.
    let chains = |literal: bool| {
        vec![base(
            "nat",
            Hook::Prerouting,
            -100,
            vec![rule(
                1,
                with(
                    dport(8080),
                    vec![s(Statement::Translate {
                        kind: TranslationKind::Dnat,
                        address: Some("172.17.0.2".parse().unwrap()),
                        port: Some(80),
                        literal,
                    })],
                ),
            )],
        )]
    };
    let found = findings(tcp(8080), chains(true));
    assert_eq!(codes(&found), BTreeSet::from(["foreign_drop_conflict"]));
    assert!(found[0].detail.contains("172.17.0.2 port 80"), "{found:?}");
    assert_eq!(
        codes(&findings(tcp(8080), chains(false))),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
    assert!(findings(tcp(5432), chains(true)).is_empty());
}

#[test]
fn locally_generated_traffic_crosses_output_and_postrouting() {
    // Limit 2.
    let output = vec![base(
        "out",
        Hook::Output,
        0,
        vec![rule(1, with(dport(443), vec![s(Statement::Drop)]))],
    )];
    assert_eq!(
        codes(&findings(tcp(443), output.clone())),
        BTreeSet::from(["foreign_drop_conflict"])
    );
    assert!(findings(tcp(444), output).is_empty());
    // Source translation there changes a restricted source before INPUT.
    let snat = |source: &str| {
        vec![base(
            "post",
            Hook::Postrouting,
            100,
            vec![rule(
                1,
                vec![
                    m(Condition::SourceAddress {
                        negated: false,
                        networks: vec![source.parse().unwrap()],
                    }),
                    s(Statement::Translate {
                        kind: TranslationKind::Masquerade,
                        address: None,
                        port: None,
                        literal: true,
                    }),
                ],
            )],
        )]
    };
    assert_eq!(
        codes(&findings(
            allow(Protocol::Tcp, 443, "172.17.0.0/16", Some("192.0.2.10")),
            snat("172.17.0.0/16")
        )),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
    assert!(findings(tcp(443), snat("172.17.0.0/16")).is_empty());
    // An allow that does not restrict the source stays inside the allow.
    assert!(
        findings(
            allow(Protocol::Tcp, 443, "0.0.0.0/0", Some("192.0.2.10")),
            snat("172.17.0.0/16")
        )
        .is_empty()
    );
}

#[test]
fn invalid_conntrack_state_is_outside_the_allowed_traffic() {
    let chains = |state: ConntrackState| {
        vec![base(
            "in",
            Hook::Input,
            0,
            vec![rule(
                1,
                vec![
                    m(Condition::ConntrackState {
                        negated: false,
                        states: vec![state],
                    }),
                    s(Statement::Drop),
                ],
            )],
        )]
    };
    assert!(findings(tcp(22), chains(ConntrackState::Invalid)).is_empty());
    assert!(findings(tcp(22), chains(ConntrackState::Untracked)).is_empty());
    assert_eq!(
        codes(&findings(tcp(22), chains(ConntrackState::New))),
        BTreeSet::from(["foreign_drop_conflict"])
    );
}

#[test]
fn destination_type_returns_cover_local_delivery() {
    // UFW's ufw-not-local shape.
    let chains = |types: &[AddressType]| {
        let mut rules = types
            .iter()
            .enumerate()
            .map(|(index, value)| {
                rule(
                    index as u64 + 1,
                    vec![
                        m(Condition::DestinationType {
                            negated: false,
                            types: vec![*value],
                        }),
                        s(Statement::Return),
                    ],
                )
            })
            .collect::<Vec<_>>();
        rules.push(rule(9, vec![s(Statement::Drop)]));
        vec![
            base(
                "in",
                Hook::Input,
                0,
                vec![rule(10, vec![jump("not-local")])],
            ),
            regular("not-local", rules),
        ]
    };
    let all = [
        AddressType::Local,
        AddressType::Multicast,
        AddressType::Broadcast,
    ];
    let udp = allow(Protocol::Udp, 53, "198.51.100.0/24", None);
    assert!(findings(tcp(22), chains(&all)).is_empty());
    assert!(findings(udp.clone(), chains(&all)).is_empty());
    // Without the multicast return, UDP to a multicast group is dropped;
    // TCP is accepted only for this host's own addresses.
    let partial = [AddressType::Local, AddressType::Broadcast];
    assert!(findings(tcp(22), chains(&partial)).is_empty());
    assert_eq!(
        codes(&findings(udp, chains(&partial))),
        BTreeSet::from(["foreign_drop_conflict"])
    );
}

#[test]
fn verdict_map_entries_are_split_by_their_keys() {
    let chains = vec![base(
        "in",
        Hook::Input,
        0,
        vec![
            rule(
                1,
                vec![s(Statement::VerdictMap {
                    entries: [
                        (ConntrackState::Established, Statement::Accept),
                        (ConntrackState::Related, Statement::Accept),
                        (ConntrackState::Invalid, Statement::Drop),
                    ]
                    .into_iter()
                    .map(|(state, verdict)| VerdictMapEntry {
                        key: Condition::ConntrackState {
                            negated: false,
                            states: vec![state],
                        },
                        verdict,
                    })
                    .collect(),
                })],
            ),
            rule(2, with(dport(22), vec![s(Statement::Accept)])),
            rule(3, vec![s(Statement::Reject)]),
        ],
    )];
    assert!(findings(tcp(22), chains.clone()).is_empty());
    assert_eq!(
        codes(&findings(tcp(23), chains)),
        BTreeSet::from(["foreign_drop_conflict"])
    );
}

#[test]
fn cycles_unobserved_targets_and_unknown_statements_fail_closed() {
    let cycle = vec![
        base("in", Hook::Input, 0, vec![rule(1, vec![jump("loop")])]),
        regular("loop", vec![rule(2, vec![jump("loop")])]),
    ];
    assert!(
        findings(tcp(22), cycle)
            .iter()
            .any(|finding| finding.detail.contains("deeper than the analysis bound"))
    );
    let missing = vec![base(
        "in",
        Hook::Input,
        0,
        vec![rule(1, vec![jump("gone")])],
    )];
    assert!(
        findings(tcp(22), missing)
            .iter()
            .any(|finding| finding.detail.contains("unobserved chain"))
    );
    let unknown = |port: u16| {
        vec![base(
            "in",
            Hook::Input,
            0,
            vec![rule(
                1,
                with(
                    dport(port),
                    vec![s(Statement::Unknown {
                        detail: "a queue statement".into(),
                    })],
                ),
            )],
        )]
    };
    assert_eq!(
        codes(&findings(tcp(22), unknown(22))),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
    assert!(findings(tcp(22), unknown(23)).is_empty());
    let mut unreadable = ruleset(Vec::new());
    unreadable.unanalysable.push("a malformed listing".into());
    let found = analyze_allows(&[tcp(22)], &unreadable);
    assert!(found[0].detail.contains("a malformed listing"), "{found:?}");
}

#[test]
fn interface_matches_are_compared_generically() {
    let chains = |hook: Hook| {
        vec![base(
            "chain",
            hook,
            0,
            vec![rule(
                1,
                vec![
                    m(Condition::InputInterface {
                        negated: false,
                        names: vec!["eth1".into()],
                    }),
                    s(Statement::Drop),
                ],
            )],
        )]
    };
    let mut scoped = tcp(22);
    if let PlanOperation::EnsureRule {
        source_interfaces, ..
    } = &mut scoped
    {
        *source_interfaces = vec![InterfaceSelector::Exact("eth0".into())];
    }
    // Same hook as ManyFW's chain: another name is disjoint.
    assert!(findings(scoped.clone(), chains(Hook::Input)).is_empty());
    // Before routing the ingress interface may still change.
    assert_eq!(
        codes(&findings(scoped, chains(Hook::Prerouting))),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
}
