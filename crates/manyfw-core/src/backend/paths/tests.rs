use super::*;

fn allow(protocol: Protocol, port: u16, source: &str, host: Option<&str>) -> PlanOperation {
    let source: ipnet::IpNet = source.parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "a1".into(),
        source: crate::Selector::Cidr(source),
        source_interfaces: Vec::new(),
        source_subnets: Box::new(vec![source]),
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
        destination_subnets: Box::default(),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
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
            kind: None,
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
        local_sources: None,
        local_delivery: None,
        verified_dnat: Vec::new(),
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
                        family: None,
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
                        family: None,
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
                    editable: false,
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

fn ct_drop(hook: Hook, priority: i32, state: ConntrackState) -> ForeignChain {
    base(
        "ct",
        hook,
        priority,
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
    )
}

#[test]
fn non_literal_protocol_values_are_never_compared() {
    // H1: `meta l4proto @set` names a set, not a protocol called "@set".
    let chains = vec![base(
        "in",
        Hook::Input,
        0,
        vec![rule(
            1,
            vec![
                m(Condition::Protocol {
                    negated: true,
                    protocols: vec!["@protocols".into()],
                }),
                s(Statement::Drop),
            ],
        )],
    )];
    assert_eq!(
        codes(&findings(tcp(22), chains)),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
}

#[test]
fn transport_conntrack_scope_is_pinned_and_icmp_covers_every_state() {
    // H2: the pending scope decision, in one place.
    assert_eq!(
        TRANSPORT_CONNTRACK_SCOPE,
        CT_NEW | CT_ESTABLISHED | CT_RELATED
    );
    assert!(
        findings(
            tcp(22),
            vec![ct_drop(Hook::Input, 0, ConntrackState::Invalid)]
        )
        .is_empty()
    );
    // An ICMP or ICMPv6 allow admits every message type; conntrack leaves
    // neighbour discovery untracked and unmatched errors invalid.
    for (operation, state) in [
        (
            allow(Protocol::Icmp, 0, "198.51.100.0/24", Some("192.0.2.10")),
            ConntrackState::Invalid,
        ),
        (
            allow(Protocol::Icmpv6, 0, "2001:db8:1::/64", Some("2001:db8::10")),
            ConntrackState::Untracked,
        ),
    ] {
        let mut chain = ct_drop(Hook::Input, 0, state);
        chain.family = "inet".into();
        assert_eq!(
            codes(&findings(operation, vec![chain])),
            BTreeSet::from(["foreign_drop_conflict"])
        );
    }
}

#[test]
fn conntrack_state_is_unknown_before_conntrack_runs() {
    // H3: at raw priority (and anything up to -200, an unknown priority, or
    // an unplaced hook) conntrack has not classified the packet yet.
    for (hook, priority) in [
        (Hook::Prerouting, -300),
        (Hook::Prerouting, -200),
        (Hook::Output, -300),
        (Hook::Unknown, 0),
    ] {
        assert_eq!(
            codes(&findings(
                tcp(22),
                vec![ct_drop(hook, priority, ConntrackState::Invalid)]
            )),
            BTreeSet::from(["foreign_drop_possible_conflict"]),
            "{hook:?} {priority}"
        );
    }
    let mut unknown_priority = ct_drop(Hook::Prerouting, 0, ConntrackState::Invalid);
    unknown_priority.base.as_mut().unwrap().priority = None;
    assert!(!findings(tcp(22), vec![unknown_priority]).is_empty());
    // After conntrack the state is known.
    assert!(
        findings(
            tcp(22),
            vec![ct_drop(Hook::Prerouting, -150, ConntrackState::Invalid)]
        )
        .is_empty()
    );
}

fn set_port(to: u16) -> RuleItem {
    s(Statement::Rewrite {
        field: RewriteField::DestinationPort,
        address: None,
        port: Some(to),
        detail: "tcp dport set".into(),
    })
}

#[test]
fn traffic_a_rewrite_converts_is_followed_within_its_chain() {
    // H4: accept 443, then rewrite 8443 to 443, then drop 443, all before
    // ManyFW's chain. The allowed traffic is accepted first, but traffic
    // rewritten from 8443 reaches the drop.
    let chain = vec![base(
        "mangle",
        Hook::Prerouting,
        -150,
        vec![
            rule(1, with(dport(443), vec![s(Statement::Accept)])),
            rule(2, with(dport(8443), vec![set_port(443)])),
            rule(3, with(dport(443), vec![s(Statement::Drop)])),
        ],
    )];
    let found = findings(tcp(443), chain);
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("handle 3")
                && finding.detail.contains("earlier rewrite turned")),
        "{found:?}"
    );
}

#[test]
fn a_chain_of_rewrites_into_the_allowed_traffic_is_relevant() {
    // H4: 8443 -> 9000, then DNAT 9000 -> this host's 443; a drop on 8443
    // before both defeats traffic that becomes the allowed traffic.
    let chains = |with_drop: bool| {
        let mut chains = vec![
            base(
                "mangle",
                Hook::Prerouting,
                -150,
                vec![rule(2, with(dport(8443), vec![set_port(9000)]))],
            ),
            base(
                "nat",
                Hook::Prerouting,
                -100,
                vec![rule(
                    3,
                    with(
                        dport(9000),
                        vec![s(Statement::Translate {
                            kind: TranslationKind::Dnat,
                            family: None,
                            address: Some("192.0.2.10".parse().unwrap()),
                            port: Some(443),
                            literal: true,
                        })],
                    ),
                )],
            ),
        ];
        if with_drop {
            chains.push(base(
                "raw",
                Hook::Prerouting,
                -300,
                vec![rule(1, with(dport(8443), vec![s(Statement::Drop)]))],
            ));
        }
        chains
    };
    let found = findings(tcp(443), chains(true));
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("chain raw")
                && finding.detail.contains("chain mangle")),
        "{found:?}"
    );
    assert!(findings(tcp(443), chains(false)).is_empty());
}

#[test]
fn destination_then_source_translation_on_the_local_path() {
    // H4: locally generated traffic from 192.0.2.99 to 203.0.113.5:9000 is
    // DNATed (OUTPUT) to this host's 10.0.0.5:443, dropped by an OUTPUT
    // filter on its original source, then SNATed (POSTROUTING) into the
    // allow's 10.0.0.0/24.
    let chains = |with_snat: bool| {
        let mut chains = vec![
            base(
                "nat-out",
                Hook::Output,
                -100,
                vec![rule(
                    1,
                    vec![
                        m(Condition::DestinationAddress {
                            negated: false,
                            networks: vec!["203.0.113.5/32".parse().unwrap()],
                        }),
                        s(Statement::Translate {
                            kind: TranslationKind::Dnat,
                            family: None,
                            address: Some("10.0.0.5".parse().unwrap()),
                            port: Some(443),
                            literal: true,
                        }),
                    ],
                )],
            ),
            base(
                "filter-out",
                Hook::Output,
                0,
                vec![rule(
                    2,
                    with(
                        vec![m(Condition::SourceAddress {
                            negated: false,
                            networks: vec!["192.0.2.99/32".parse().unwrap()],
                        })],
                        vec![s(Statement::Drop)],
                    ),
                )],
            ),
        ];
        if with_snat {
            chains.push(base(
                "nat-post",
                Hook::Postrouting,
                100,
                vec![rule(
                    3,
                    vec![
                        m(Condition::SourceAddress {
                            negated: false,
                            networks: vec!["192.0.2.99/32".parse().unwrap()],
                        }),
                        s(Statement::Translate {
                            kind: TranslationKind::Snat,
                            family: None,
                            address: Some("10.0.0.5".parse().unwrap()),
                            port: None,
                            literal: true,
                        }),
                    ],
                )],
            ));
        }
        let mut ruleset = ruleset(chains);
        ruleset.local_sources = Some(
            vec![
                "10.0.0.5/32".parse().unwrap(),
                "192.0.2.99/32".parse().unwrap(),
            ]
            .into(),
        );
        ruleset
    };
    let operation = allow(Protocol::Tcp, 443, "10.0.0.0/24", Some("10.0.0.5"));
    let found = analyze_allows(std::slice::from_ref(&operation), &chains(true));
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("chain filter-out")
                && finding.detail.contains("chain nat-post")),
        "{found:?}"
    );
    // Without the SNAT the dropped traffic never carries an allowed source.
    assert!(analyze_allows(&[operation], &chains(false)).is_empty());
}

#[test]
fn a_rewrite_after_the_managed_chain_widens_every_chain_that_may_follow() {
    // H5: two tables at input priority 0 run in an unspecified order, so
    // the rewrite in either one reaches the drop in the other.
    for (rewriting, dropping) in [("a", "b"), ("b", "a")] {
        let mut rewrite = base(
            "input",
            Hook::Input,
            0,
            vec![rule(1, with(dport(443), vec![set_port(9999)]))],
        );
        rewrite.family = "inet".into();
        rewrite.table = rewriting.into();
        let mut drop = base(
            "input",
            Hook::Input,
            0,
            vec![rule(2, with(dport(9999), vec![s(Statement::Drop)]))],
        );
        drop.family = "inet".into();
        drop.table = dropping.into();
        let found = findings(tcp(443), vec![rewrite, drop]);
        assert!(
            found.iter().any(|finding| finding
                .detail
                .contains(&format!("table {dropping} chain input"))),
            "{rewriting} -> {dropping}: {found:?}"
        );
    }
}

#[test]
fn family_specific_translation_in_inet_applies_to_its_family_only() {
    // H6: `snat ip6 to ...` in an inet chain leaves IPv4 packets untouched,
    // so they reach the drop after it (previously missed), while IPv6
    // packets are translated and end the chain there.
    let chain = || {
        let mut chain = base(
            "post",
            Hook::Postrouting,
            100,
            vec![
                rule(
                    1,
                    vec![s(Statement::Translate {
                        kind: TranslationKind::Snat,
                        family: Some(AddressFamily::Ipv6),
                        address: Some("2001:db8::1".parse().unwrap()),
                        port: None,
                        literal: true,
                    })],
                ),
                rule(2, with(dport(443), vec![s(Statement::Drop)])),
            ],
        );
        chain.family = "inet".into();
        vec![chain]
    };
    let v4 = allow(Protocol::Tcp, 443, "0.0.0.0/0", Some("192.0.2.10"));
    assert!(
        findings(v4, chain())
            .iter()
            .any(|finding| finding.detail.contains("handle 2")),
    );
    let v6 = allow(Protocol::Tcp, 443, "::/0", Some("2001:db8::10"));
    assert!(
        !findings(v6, chain())
            .iter()
            .any(|finding| finding.detail.contains("handle 2"))
    );
    // `dnat ip to` never diverts IPv6 traffic.
    let mut dnat = base(
        "nat",
        Hook::Prerouting,
        -100,
        vec![rule(
            3,
            with(
                dport(8443),
                vec![s(Statement::Translate {
                    kind: TranslationKind::Dnat,
                    family: Some(AddressFamily::Ipv4),
                    address: Some("192.0.2.20".parse().unwrap()),
                    port: Some(80),
                    literal: true,
                })],
            ),
        )],
    );
    dnat.family = "inet".into();
    assert!(
        findings(
            allow(Protocol::Tcp, 8443, "2001:db8:1::/64", Some("2001:db8::10")),
            vec![dnat.clone()]
        )
        .is_empty()
    );
    assert_eq!(
        codes(&findings(tcp(8443), vec![dnat])),
        BTreeSet::from(["foreign_drop_conflict"])
    );
}

#[test]
fn goto_from_a_base_chain_falls_through_to_its_policy() {
    let chains = |target_rules: Vec<ForeignRule>| {
        let mut entry = base(
            "in",
            Hook::Input,
            0,
            vec![rule(
                1,
                vec![s(Statement::Goto {
                    target: "dispatch".into(),
                })],
            )],
        );
        entry.base.as_mut().unwrap().policy_drop = true;
        vec![entry, regular("dispatch", target_rules)]
    };
    let found = findings(tcp(22), chains(Vec::new()));
    assert!(
        found
            .iter()
            .any(|finding| finding.code == "foreign_drop_conflict"
                && finding
                    .detail
                    .contains("foreign drop policy table t chain in")),
        "{found:?}"
    );
    assert!(findings(tcp(22), chains(vec![rule(2, vec![s(Statement::Accept)])])).is_empty());
}

#[test]
fn analysis_bounds_fail_closed() {
    // Nesting deeper than the bound, without a cycle.
    let mut chains = vec![base("in", Hook::Input, 0, vec![rule(1, vec![jump("c0")])])];
    for depth in 0..40 {
        chains.push(regular(
            &format!("c{depth}"),
            vec![rule(depth + 2, vec![jump(&format!("c{}", depth + 1))])],
        ));
    }
    chains.push(regular("c40", vec![rule(99, vec![s(Statement::Accept)])]));
    assert!(
        findings(tcp(22), chains)
            .iter()
            .any(|finding| finding.detail.contains("deeper than the analysis bound"))
    );
    // More evaluations than the step bound.
    let noop = (0..600)
        .map(|index| rule(index, vec![s(Statement::Continue)]))
        .collect::<Vec<_>>();
    let jumps = (0..400)
        .map(|index| rule(1000 + index, vec![jump("noop")]))
        .collect::<Vec<_>>();
    let found = findings(
        tcp(22),
        vec![base("in", Hook::Input, 0, jumps), regular("noop", noop)],
    );
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("exceeded its bound")),
        "{found:?}"
    );
}

#[test]
fn rewrite_relevance_search_fails_closed_when_its_budget_runs_out() {
    // Non-blocking 1: the relevance search is bounded; running out counts
    // every remaining rewrite as relevant, never as irrelevant.
    let operation = tcp(443);
    let allow = Allow::from_operation(&operation).unwrap();
    let with_port = |port: u16| {
        let mut class = allow.initial.clone();
        class.ports = vec![(port, port)];
        class
    };
    let event = |step: usize, from: u16, to: u16| RewriteEvent {
        id: step,
        position: Position {
            rank: 0,
            priority: Some(-150),
            base: ("nftables".into(), "ip".into(), "t".into(), "mangle".into()),
            step,
        },
        input: with_port(from),
        output: with_port(to),
        fields: (false, false, true),
        location: format!("event {step}"),
    };
    // 8000 -> 9000 never becomes the allowed 443 (the next rewrite reads
    // 7000); 7000 -> 443 does.
    let events = vec![event(1, 8000, 9000), event(2, 7000, 443)];
    assert_eq!(relevant_rewrites(&allow, &events), vec![false, true]);
    assert_eq!(
        relevant_rewrites_within(&allow, &events, 0),
        vec![true, true]
    );
    // A chain of rewrites through the next one is followed within budget.
    let events = vec![event(1, 8000, 9000), event(2, 9000, 443)];
    assert_eq!(relevant_rewrites(&allow, &events), vec![true, true]);
}

/// #65 stage-2 re-audit: unreadable statements are told apart from read
/// predicates the analysis takes both ways.
#[test]
fn unreadable_statements_are_not_opaque_predicates() {
    let chain = |items: Vec<RuleItem>| ForeignChain {
        source: "nftables".into(),
        family: "inet".into(),
        table: "site".into(),
        name: "in".into(),
        base: None,
        rules: vec![ForeignRule {
            handle: Some(7),
            items,
        }],
    };
    let modelled = ruleset(vec![chain(vec![
        RuleItem::Match(Condition::Opaque {
            detail: "a named set".into(),
        }),
        RuleItem::Statement(Statement::Accept),
    ])]);
    assert!(modelled.fully_read());
    for items in [
        vec![RuleItem::Statement(Statement::Unknown {
            detail: "an unreadable rule expression list".into(),
        })],
        vec![RuleItem::Statement(Statement::Unknown {
            detail: "xt target MARK".into(),
        })],
        vec![
            RuleItem::Match(Condition::Opaque {
                detail: "an unreadable match".into(),
            }),
            RuleItem::Statement(Statement::Accept),
        ],
    ] {
        let unreadable = ruleset(vec![chain(items)]);
        assert!(!unreadable.fully_read());
        assert_eq!(
            unreadable.unreadable_statements(),
            vec!["nftables inet site in rule 7".to_owned()]
        );
    }
}

/// A schema v2 FORWARD deny of tcp/80 to 203.0.113.0/24, from `lan0`.
fn forward_deny() -> PlanOperation {
    let destination: ipnet::IpNet = "203.0.113.0/24".parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "d1".into(),
        source: crate::Selector::Zone("lan".into()),
        source_interfaces: vec![crate::InterfaceSelector::Exact("lan0".into())],
        source_subnets: Box::default(),
        destination: crate::Selector::Cidr(destination),
        priority: 1,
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
    }
}

fn iif(name: &str) -> RuleItem {
    m(Condition::InputInterface {
        negated: false,
        names: vec![name.into()],
    })
}

fn iif_except(name: &str) -> RuleItem {
    m(Condition::InputInterface {
        negated: true,
        names: vec![name.into()],
    })
}

fn redirect(port: u16) -> RuleItem {
    s(Statement::Translate {
        kind: TranslationKind::Redirect,
        family: None,
        address: None,
        port: Some(port),
        literal: true,
    })
}

fn dnat_to(address: &str) -> RuleItem {
    s(Statement::Translate {
        kind: TranslationKind::Dnat,
        family: None,
        address: Some(address.parse().unwrap()),
        port: Some(3128),
        literal: true,
    })
}

/// This host: 192.0.2.10, and an AnyIP local route for 198.18.0.0/24.
fn host_local() -> Option<LocalSources> {
    Some(
        ["192.0.2.10/32", "198.18.0.0/24"]
            .into_iter()
            .map(|network| network.parse().unwrap())
            .collect(),
    )
}

fn bypasses(items: Vec<RuleItem>, local_sources: Option<LocalSources>) -> Vec<ConflictDiagnostic> {
    let mut ruleset = ruleset(vec![base(
        "PREROUTING",
        Hook::Prerouting,
        -100,
        vec![rule(7, items)],
    )]);
    ruleset.local_sources = local_sources;
    analyze_deny_bypasses(&[forward_deny()], &ruleset)
}

/// #65 stage-2 Opus audit, H1: a transparent proxy
/// (`iptables -t nat -A PREROUTING -i lan0 -p tcp --dport 80 -j REDIRECT
/// --to-ports 3128`) delivers the denied traffic to a local socket before
/// FORWARD, past a v2 FORWARD deny to `cidr:`/`zone:` destinations.
#[test]
fn a_local_destination_translation_before_forward_bypasses_a_cidr_deny() {
    let proxy = bypasses(
        with(with(vec![iif("lan0")], dport(80)), vec![redirect(3128)]),
        host_local(),
    );
    assert_eq!(
        codes(&proxy),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{proxy:?}"
    );
    assert!(proxy[0].detail.contains("deny rule d1") && proxy[0].detail.contains("a redirect"));
    // Provably disjoint: another port, another destination network.
    assert!(
        bypasses(
            with(with(vec![iif("lan0")], dport(8080)), vec![redirect(3128)]),
            host_local()
        )
        .is_empty()
    );
    let elsewhere = m(Condition::DestinationAddress {
        negated: false,
        networks: vec!["198.51.100.0/24".parse().unwrap()],
    });
    assert!(
        bypasses(
            with(with(vec![elsewhere], dport(80)), vec![redirect(3128)]),
            host_local()
        )
        .is_empty()
    );
    // Another input interface is not disjoint before routing: a VRF or
    // similar device can still change the ingress interface the deny names
    // (the model's rule for allows too), so it is refused.
    assert!(
        !bypasses(
            with(with(vec![iif("lan1")], dport(80)), vec![redirect(3128)]),
            host_local()
        )
        .is_empty()
    );
    // A redirect only for locally destined traffic (Docker's guard) never
    // sees forwarded traffic.
    let local_only = m(Condition::DestinationType {
        negated: false,
        types: vec![AddressType::Local],
    });
    assert!(bypasses(with(vec![local_only], vec![redirect(3128)]), host_local()).is_empty());
    // A DNAT to one of this host's addresses, or into a local (AnyIP) route.
    for local in ["192.0.2.10", "198.18.0.5", "127.0.0.1"] {
        let found = bypasses(with(dport(80), vec![dnat_to(local)]), host_local());
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{local}"
        );
    }
    // A DNAT to another host forwards the traffic: not this finding.
    assert!(bypasses(with(dport(80), vec![dnat_to("10.0.0.9")]), host_local()).is_empty());
    // Unknown local addresses: any DNAT target may be local.
    assert!(!bypasses(with(dport(80), vec![dnat_to("10.0.0.9")]), None).is_empty());
    // An unknown target (NETMAP, an uncorrelated xtables target) counts as
    // local.
    let netmap = s(Statement::Unknown {
        detail: "xt target NETMAP".into(),
    });
    assert!(!bypasses(with(dport(80), vec![netmap]), host_local()).is_empty());
    // The same redirect in an iptables-legacy chain.
    let mut legacy = base(
        "PREROUTING",
        Hook::Prerouting,
        -100,
        vec![rule(9, with(dport(80), vec![redirect(3128)]))],
    );
    legacy.source = "iptables-legacy".into();
    legacy.table = "iptables-legacy/nat".into();
    let mut rules = ruleset(vec![legacy]);
    rules.local_sources = host_local();
    assert!(!analyze_deny_bypasses(&[forward_deny()], &rules).is_empty());
    // Through a jump into a regular chain.
    let mut jumped = ruleset(vec![
        base(
            "PREROUTING",
            Hook::Prerouting,
            -100,
            vec![rule(1, vec![iif("lan0"), jump("proxy")])],
        ),
        regular(
            "proxy",
            vec![rule(2, with(dport(80), vec![redirect(3128)]))],
        ),
    ]);
    jumped.local_sources = host_local();
    assert!(!analyze_deny_bypasses(&[forward_deny()], &jumped).is_empty());
    // An allow is never analysed for this, and the allow analysis itself is
    // unchanged.
    assert!(analyze_deny_bypasses(&[tcp(80)], &jumped).is_empty());
}

/// #65 stage-2 re-audit, H-a: a rewrite before FORWARD widens the deny's
/// traffic for every later chain of the bypass analysis, so a later local
/// translation of the rewritten traffic is still found.
#[test]
fn a_rewrite_then_a_local_translation_bypasses_a_cidr_deny() {
    let chains = |filter: Vec<RuleItem>, nat: Option<Vec<RuleItem>>| {
        let mut chains = vec![base(
            "filter-pre",
            Hook::Prerouting,
            -300,
            vec![rule(1, filter)],
        )];
        if let Some(nat) = nat {
            chains.push(base("nat-pre", Hook::Prerouting, -100, vec![rule(2, nat)]));
        }
        let mut rules = ruleset(chains);
        rules.local_sources = host_local();
        analyze_deny_bypasses(&[forward_deny()], &rules)
    };
    let to = |network: &str| {
        m(Condition::DestinationAddress {
            negated: false,
            networks: vec![network.parse().unwrap()],
        })
    };
    let set_daddr = s(Statement::Rewrite {
        field: RewriteField::DestinationAddress,
        address: Some("198.51.100.5".parse().unwrap()),
        port: None,
        detail: "ip daddr set 198.51.100.5".into(),
    });
    let set_dport = s(Statement::Rewrite {
        field: RewriteField::DestinationPort,
        address: None,
        port: Some(3128),
        detail: "tcp dport set 3128".into(),
    });
    // (a) `ip daddr 203.0.113.0/24 ip daddr set 198.51.100.5` at -300, then
    // `ip daddr 198.51.100.5 tcp dport 80 redirect to :3128` at -100.
    let found = chains(
        vec![to("203.0.113.0/24"), set_daddr.clone()],
        Some(with(
            with(vec![to("198.51.100.5/32")], dport(80)),
            vec![redirect(3128)],
        )),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    // (b) `tcp dport set 3128`, then a redirect of port 3128.
    let found = chains(
        with(dport(80), vec![set_dport.clone()]),
        Some(with(dport(3128), vec![redirect(3128)])),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    // (c) The same rewrites with no later redirect: admitted (198.51.100.5 is
    // not this host's).
    assert!(chains(vec![to("203.0.113.0/24"), set_daddr], None).is_empty());
    assert!(chains(with(dport(80), vec![set_dport]), None).is_empty());
    // A non-local DNAT, then a redirect of its result.
    let dnat = s(Statement::Translate {
        kind: TranslationKind::Dnat,
        family: None,
        address: Some("198.51.100.5".parse().unwrap()),
        port: Some(3128),
        literal: true,
    });
    let found = chains(
        with(dport(80), vec![dnat.clone()]),
        Some(with(
            with(vec![to("198.51.100.5/32")], dport(3128)),
            vec![redirect(3128)],
        )),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    assert!(chains(with(dport(80), vec![dnat]), None).is_empty());
}

mod output;

/// Whether a boot restore may proceed beside what `chains` do to `operation`.
fn exempt(
    operation: PlanOperation,
    chains: Vec<ForeignChain>,
    local_sources: Option<LocalSources>,
    local_delivery: Option<LocalSources>,
) -> bool {
    let mut ruleset = ruleset(chains);
    ruleset.local_sources = local_sources;
    ruleset.local_delivery = local_delivery;
    let analysis = crate::backend::analyze_foreign_state(&[operation], &[], Some(&ruleset));
    assert!(analysis.refusal().is_some(), "{:?}", ruleset.chains);
    analysis.only_shadowed_allows().is_some()
}

fn unknown_sources() -> LocalSources {
    LocalSources {
        unknown: vec![(AddressFamily::Ipv4, "ip_nonlocal_bind is 1".into())],
        ..LocalSources::default()
    }
}

fn changes(field: RewriteField) -> RuleItem {
    s(Statement::Rewrite {
        field,
        address: None,
        port: None,
        detail: "a change".into(),
    })
}

/// A drop that is in doubt because of a rewrite, an unplaced hook or an
/// unknown host observation is not a shadowed allow that a boot restore may
/// wave through (audit L2).
#[test]
fn a_shadow_in_doubt_for_another_cause_is_not_exempt() {
    let marked = |drop: Vec<RuleItem>| {
        vec![
            base(
                "mark",
                Hook::Input,
                10,
                vec![rule(1, vec![changes(RewriteField::Other)])],
            ),
            base("drop", Hook::Input, 20, vec![rule(1, drop)]),
        ]
    };
    let undecided = vec![
        m(Condition::Opaque {
            detail: "meta mark".into(),
        }),
        s(Statement::Drop),
    ];
    // Without the mark change the same unmodelled match is only undecided.
    let alone = vec![base(
        "drop",
        Hook::Input,
        20,
        vec![rule(1, undecided.clone())],
    )];
    assert!(exempt(tcp(22), alone, None, None));
    assert!(!exempt(tcp(22), marked(undecided.clone()), None, None));
    // The same within one chain.
    let within = vec![base(
        "in",
        Hook::Input,
        10,
        vec![
            rule(1, vec![changes(RewriteField::Other)]),
            rule(2, undecided),
        ],
    )];
    assert!(!exempt(tcp(22), within, None, None));
    // A drop that reads nothing the change could decide stands without it.
    let plain = with(dport(22), vec![s(Statement::Drop)]);
    assert!(exempt(tcp(22), marked(plain.clone()), None, None));

    // A rewritten address: only the widening reaches this drop.
    let widened = vec![
        base(
            "nat",
            Hook::Input,
            10,
            vec![rule(1, vec![changes(RewriteField::SourceAddress)])],
        ),
        base(
            "drop",
            Hook::Input,
            20,
            vec![rule(
                1,
                vec![
                    m(Condition::SourceAddress {
                        negated: false,
                        networks: vec!["203.0.113.0/24".parse().unwrap()],
                    }),
                    s(Statement::Drop),
                ],
            )],
        ),
    ];
    assert!(!exempt(tcp(22), widened, None, None));

    let mut unplaced = base("drop", Hook::Input, 20, vec![rule(1, plain.clone())]);
    unplaced.base.as_mut().unwrap().hook = Hook::Unknown;
    assert!(!exempt(tcp(22), vec![unplaced], None, None));
}

#[test]
fn a_shadow_that_depends_on_an_unknown_host_observation_is_not_exempt() {
    // An allow that names no destination, past a drop of one address.
    let allow_self = || allow(Protocol::Tcp, 22, "198.51.100.0/24", None);
    let one_address = || {
        vec![base(
            "drop",
            Hook::Input,
            0,
            vec![rule(
                1,
                vec![
                    m(Condition::DestinationAddress {
                        negated: false,
                        networks: vec!["192.0.2.99/32".parse().unwrap()],
                    }),
                    s(Statement::Drop),
                ],
            )],
        )]
    };
    let delivered = LocalSources::from(vec!["192.0.2.99/32".parse().unwrap()]);
    assert!(exempt(allow_self(), one_address(), None, Some(delivered)));
    assert!(!exempt(
        allow_self(),
        one_address(),
        None,
        Some(unknown_sources())
    ));
    // A drop that names no destination stands whatever is delivered here.
    let plain = || {
        vec![base(
            "drop",
            Hook::Input,
            0,
            vec![rule(1, with(dport(22), vec![s(Statement::Drop)]))],
        )]
    };
    assert!(exempt(allow_self(), plain(), None, Some(unknown_sources())));

    // Locally generated traffic of another host's sources is analysed only
    // because this host's own are unknown.
    let output = vec![base(
        "out",
        Hook::Output,
        0,
        vec![rule(1, with(dport(22), vec![s(Statement::Drop)]))],
    )];
    assert!(!exempt(tcp(22), output, Some(unknown_sources()), None));
    // An INPUT drop reached from outside stands without them.
    assert!(exempt(tcp(22), plain(), Some(unknown_sources()), None));
}

/// `10.0.0.0 + 2 * index`, for `index` in `range`.
fn every_other(range: std::ops::Range<u32>) -> Vec<ipnet::IpNet> {
    range
        .map(|index| {
            let address = std::net::Ipv4Addr::from(0x0a00_0000 + index * 2);
            ipnet::IpNet::new(address.into(), 32).unwrap()
        })
        .collect()
}

fn source_set(negated: bool, networks: Vec<ipnet::IpNet>) -> RuleItem {
    m(Condition::NamedSet {
        name: "s".into(),
        constant: false,
        expires: false,
        condition: Box::new(Condition::SourceAddress { negated, networks }),
    })
}

/// The analysis of an allow from anywhere past one INPUT chain, and how many
/// prefixes its set arithmetic read.
fn measured(rules: Vec<Vec<RuleItem>>) -> (Vec<ConflictDiagnostic>, u64) {
    let rules = rules
        .into_iter()
        .enumerate()
        .map(|(index, items)| rule(index as u64 + 1, items))
        .collect();
    SET_WORK.with(|work| work.set(0));
    let found = findings(
        allow(Protocol::Tcp, 22, "0.0.0.0/0", None),
        vec![base("in", Hook::Input, 0, rules)],
    );
    (found, SET_WORK.with(std::cell::Cell::get))
}

/// Boot admission runs before the network and Apply's inside its deadline:
/// the worst sets cost a bounded number of operations, whatever the order of
/// their elements.
#[test]
fn large_sets_cost_a_bounded_number_of_operations() {
    let drop = || s(Statement::Drop);
    // Negated: nothing outside the set is in it, so no element is looked for.
    let (found, work) = measured(vec![vec![source_set(true, every_other(0..4096)), drop()]]);
    assert!(found[0].detail.contains("(source address outside set s)"));
    assert!(work < 1_000_000, "{work}");
    // The class that reaches the drop overlaps only the second half.
    let (found, work) = measured(vec![
        vec![
            source_set(false, every_other(0..2048)),
            s(Statement::Accept),
        ],
        vec![source_set(false, every_other(0..4096)), drop()],
    ]);
    assert!(
        found[0].detail.contains("for example 10.0.16.0)"),
        "{found:?}"
    );
    assert!(work < 1_000_000, "{work}");
}

/// A set scattered over the address space leaves a complement too long to
/// carry: the side outside it keeps the whole class, so a finding past it is
/// possible rather than proven, and nothing is proven by it.
#[test]
fn a_fragmented_complement_keeps_the_whole_class() {
    let scattered: Vec<ipnet::IpNet> = (0..4096_u32)
        .map(|index| {
            let address = std::net::Ipv4Addr::from(index.wrapping_mul(2_654_435_761));
            ipnet::IpNet::new(address.into(), 32).unwrap()
        })
        .collect();
    let (found, work) = measured(vec![
        vec![source_set(false, scattered.clone()), s(Statement::Accept)],
        vec![s(Statement::Drop)],
    ]);
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_possible_conflict"]),
        "{found:?}"
    );
    assert!(work < 2_000_000, "{work}");
    // An allow disjoint from every element stays exactly proven.
    let chains = vec![base(
        "in",
        Hook::Input,
        0,
        vec![rule(
            1,
            vec![source_set(false, scattered), s(Statement::Drop)],
        )],
    )];
    assert!(findings(tcp(22), chains).is_empty());
}

/// The FORWARD deny walked past a PREROUTING chain whose first rule is
/// `shield` for one source and whose second redirects port 80, for a deny of
/// that source alone.
fn behind_a_shield(shield: Vec<RuleItem>) -> Vec<ConflictDiagnostic> {
    let mut deny = forward_deny();
    if let PlanOperation::EnsureRule { source_subnets, .. } = &mut deny {
        **source_subnets = vec!["10.0.0.5/32".parse().unwrap()];
    }
    let mut ruleset = ruleset(vec![base(
        "PREROUTING",
        Hook::Prerouting,
        -100,
        vec![
            rule(1, shield),
            rule(2, with(dport(80), vec![redirect(3128)])),
        ],
    )]);
    ruleset.local_sources = host_local();
    analyze_deny_bypasses(&[deny], &ruleset)
}

/// A set or map userspace can still edit never shields what could carry
/// denied traffic past a deny: removing the element would open it. Only a
/// `constant` one does.
#[test]
fn an_editable_set_or_map_never_proves_a_deny_is_not_bypassed() {
    let listed: ipnet::IpNet = "10.0.0.5/32".parse().unwrap();
    let source =
        |negated: bool, networks: Vec<ipnet::IpNet>| Condition::SourceAddress { negated, networks };
    let set = |constant: bool, expires: bool, condition: Condition| {
        m(Condition::NamedSet {
            name: "noproxy".into(),
            constant,
            expires,
            condition: Box::new(condition),
        })
    };
    for verdict in [Statement::Return, Statement::Accept, Statement::Drop] {
        for (constant, expires, condition) in [
            (false, false, source(false, vec![listed])),
            (false, false, source(true, Vec::new())),
            (false, true, source(false, vec![listed])),
        ] {
            let findings =
                behind_a_shield(vec![set(constant, expires, condition), s(verdict.clone())]);
            assert_eq!(
                codes(&findings),
                BTreeSet::from(["foreign_translation_bypass"]),
                "{verdict:?} {findings:?}"
            );
        }
        let constant = behind_a_shield(vec![
            set(true, false, source(false, vec![listed])),
            s(verdict.clone()),
        ]);
        assert!(constant.is_empty(), "{verdict:?} {constant:?}");
    }
    for verdict in [Statement::Return, Statement::Accept, Statement::Drop] {
        let map = |editable| {
            behind_a_shield(vec![s(Statement::VerdictMap {
                editable,
                entries: vec![VerdictMapEntry {
                    key: source(false, vec![listed]),
                    verdict: verdict.clone(),
                }],
            })])
        };
        assert!(!map(true).is_empty(), "{verdict:?}");
        assert!(map(false).is_empty(), "{verdict:?}");
    }
}

/// KVM run 48409859852: Docker's native nftables backend drops direct access
/// to each container address in a raw PREROUTING chain
/// (`ip daddr <container> iifname != <bridge> drop`). An INPUT allow that
/// names no destination (`host:self`) is delivered to this host, so a rule
/// that requires a destination outside the host's observed deliverable set
/// cannot concern it. Before, "this host's destination addresses are not
/// modelled" made every such rule a possible conflict.
fn host_self_tcp(port: u16) -> PlanOperation {
    allow(Protocol::Tcp, port, "10.0.2.2/32", None)
}

fn container_drop(address: &str, negated_destination: bool) -> ForeignChain {
    base(
        "raw-PREROUTING",
        Hook::Prerouting,
        -300,
        vec![rule(
            102,
            vec![
                m(Condition::DestinationAddress {
                    negated: negated_destination,
                    networks: vec![address.parse().unwrap()],
                }),
                m(Condition::InputInterface {
                    negated: true,
                    names: vec!["br-bd29ea4244de".into()],
                }),
                s(Statement::Drop),
            ],
        )],
    )
}

fn delivery(networks: &[&str]) -> LocalSources {
    networks
        .iter()
        .map(|network| network.parse::<ipnet::IpNet>().unwrap())
        .collect()
}

fn with_delivery(chains: Vec<ForeignChain>, delivery: Option<LocalSources>) -> ForeignRuleset {
    ForeignRuleset {
        local_delivery: delivery,
        ..ruleset(chains)
    }
}

/// The host's deliverable IPv4 destinations as the planner derives them: its
/// addresses, the local table's loopback, multicast, and the limited
/// broadcast.
const HOST_DELIVERY: [&str; 5] = [
    "10.0.2.15/32",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "172.17.0.1/32",
];

#[test]
fn a_host_self_allow_is_disjoint_from_a_drop_of_addresses_this_host_does_not_deliver() {
    let chains = || vec![container_drop("172.31.70.10/32", false)];
    // Known delivery that excludes the container address: no finding.
    let known = with_delivery(chains(), Some(delivery(&HOST_DELIVERY)));
    assert!(analyze_allows(&[host_self_tcp(22)], &known).is_empty());
    // Several container addresses, as Docker lists one per container.
    let two = with_delivery(
        vec![ForeignChain {
            rules: vec![
                container_drop("172.31.70.10/32", false).rules.remove(0),
                ForeignRule {
                    handle: Some(103),
                    ..container_drop("172.31.70.11/32", false).rules.remove(0)
                },
            ],
            ..container_drop("172.31.70.10/32", false)
        }],
        Some(delivery(&HOST_DELIVERY)),
    );
    assert!(analyze_allows(&[host_self_tcp(22)], &two).is_empty());
    // Without the delivery (or with a family unknown) it stays "not modelled".
    for unknown in [
        None,
        Some(LocalSources {
            networks: Vec::new(),
            unknown: vec![(
                AddressFamily::Ipv4,
                "the host address observation is incomplete".into(),
            )],
            ..Default::default()
        }),
    ] {
        let refused = analyze_allows(
            &[host_self_tcp(22)],
            &with_delivery(chains(), unknown.clone()),
        );
        assert_eq!(
            codes(&refused),
            BTreeSet::from(["foreign_drop_possible_conflict"]),
            "{unknown:?}"
        );
    }
    // Another family's unknown reason does not concern an IPv4 allow.
    let v6_unknown = with_delivery(
        chains(),
        Some(LocalSources {
            networks: delivery(&HOST_DELIVERY).networks,
            unknown: vec![(AddressFamily::Ipv6, "unknown".into())],
            ..Default::default()
        }),
    );
    assert!(analyze_allows(&[host_self_tcp(22)], &v6_unknown).is_empty());
}

#[test]
fn a_host_self_allow_still_meets_a_drop_that_can_reach_this_host() {
    let known = |address: &str, extra: &[&str]| {
        let mut networks = HOST_DELIVERY.to_vec();
        networks.extend_from_slice(extra);
        with_delivery(
            vec![container_drop(address, false)],
            Some(delivery(&networks)),
        )
    };
    let possible = BTreeSet::from(["foreign_drop_possible_conflict"]);
    // A container address that equals a host address.
    assert_eq!(
        codes(&analyze_allows(
            &[host_self_tcp(22)],
            &known("10.0.2.15/32", &[])
        )),
        possible
    );
    // An AnyIP / local route covering the container address.
    assert_eq!(
        codes(&analyze_allows(
            &[host_self_tcp(22)],
            &known("172.31.70.10/32", &["172.31.0.0/16"])
        )),
        possible
    );
    // A destination that is loopback, multicast or the limited broadcast.
    for address in ["127.0.0.1/32", "224.0.0.1/32", "255.255.255.255/32"] {
        assert_eq!(
            codes(&analyze_allows(&[host_self_tcp(22)], &known(address, &[]))),
            possible,
            "{address}"
        );
    }
    // A negated destination match (`ip daddr != X`) covers every host address.
    let negated = with_delivery(
        vec![container_drop("172.31.70.10/32", true)],
        Some(delivery(&HOST_DELIVERY)),
    );
    assert!(!analyze_allows(&[host_self_tcp(22)], &negated).is_empty());
    // A foreign drop with no destination restriction is a real conflict.
    let unrestricted = with_delivery(
        vec![base(
            "raw-PREROUTING",
            Hook::Prerouting,
            -300,
            vec![rule(
                1,
                vec![
                    m(Condition::InputInterface {
                        negated: true,
                        names: vec!["br-bd29ea4244de".into()],
                    }),
                    s(Statement::Drop),
                ],
            )],
        )],
        Some(delivery(&HOST_DELIVERY)),
    );
    assert_eq!(
        codes(&analyze_allows(&[host_self_tcp(22)], &unrestricted)),
        BTreeSet::from(["foreign_drop_conflict"])
    );
    // An allow that names a destination is analysed as before: a drop of
    // that address is a conflict, one of another address is disjoint.
    let named = allow(Protocol::Tcp, 22, "10.0.2.2/32", Some("10.0.2.15"));
    let by_address = |address: &str| {
        with_delivery(
            vec![container_drop(address, false)],
            Some(delivery(&HOST_DELIVERY)),
        )
    };
    assert!(!analyze_allows(std::slice::from_ref(&named), &by_address("10.0.2.15/32")).is_empty());
    assert!(analyze_allows(&[named], &by_address("172.31.70.10/32")).is_empty());
}

/// The narrowing applies to an INPUT allow only: a FORWARD allow that names
/// no destination is not delivered to this host, so its set is not the
/// host's.
#[test]
fn the_host_delivery_set_never_narrows_a_forward_allow() {
    let mut forward = host_self_tcp(22);
    if let PlanOperation::EnsureRule { path, .. } = &mut forward {
        *path = PacketPath::Forward;
    }
    let chains = vec![base(
        "fwd",
        Hook::Forward,
        0,
        vec![rule(
            1,
            vec![
                m(Condition::DestinationAddress {
                    negated: false,
                    networks: vec!["172.31.70.10/32".parse().unwrap()],
                }),
                s(Statement::Drop),
            ],
        )],
    )];
    let with = analyze_allows(
        &[forward.clone()],
        &with_delivery(chains.clone(), Some(delivery(&HOST_DELIVERY))),
    );
    let without = analyze_allows(&[forward], &with_delivery(chains, None));
    assert_eq!(codes(&with), codes(&without));
}

/// Audit of 32ccb4d: the host's local delivery narrows an INPUT allow that
/// has no destination match of its own (`host:self`), never a NAT derived
/// accept. Its `initial` tuple is the PRE-translation destination, which
/// foreign prerouting rules before ManyFW's dstnat see whatever the host
/// delivers locally, so a raw drop, a notrack or an unknown statement on a
/// non-local address must still be reported for a redirect or a dnat to a
/// local address, whose destination is `any`.
fn derived_accept(redirect: bool) -> PlanOperation {
    PlanOperation::EnsureTranslationAccept {
        nat_id: "n1".into(),
        path: PacketPath::Input,
        family: AddressFamily::Ipv4,
        source_interfaces: Vec::new(),
        source_subnets: vec!["198.51.100.0/24".parse().unwrap()],
        // `destination = "any"`: no original destination.
        original_destinations: Vec::new(),
        original_local: false,
        protocol: Protocol::Tcp,
        original_ports: vec![PortRange {
            start: 8080,
            end: 8080,
        }],
        to_address: (!redirect).then(|| "10.0.2.15".parse().unwrap()),
        redirect_targets: if redirect {
            vec!["10.0.2.15/32".parse().unwrap()]
        } else {
            Vec::new()
        },
        translated_ports: vec![PortRange { start: 80, end: 80 }],
        priority: 10,
        managed_resource: Some("manyfw-dstnat-v4".into()),
    }
}

/// A prerouting chain at -300 (before ManyFW's dstnat at -110) whose one rule
/// requires `ip daddr 172.31.70.10` and then `statement`.
fn prerouting_rule(statement: Statement) -> ForeignChain {
    base(
        "raw-PREROUTING",
        Hook::Prerouting,
        -300,
        vec![rule(
            102,
            vec![
                m(Condition::DestinationAddress {
                    negated: false,
                    networks: vec!["172.31.70.10/32".parse().unwrap()],
                }),
                s(statement),
            ],
        )],
    )
}

#[test]
fn a_nat_derived_accept_is_never_narrowed_by_the_hosts_local_delivery() {
    let notrack = Statement::Rewrite {
        field: RewriteField::Other,
        address: None,
        port: None,
        detail: "notrack".into(),
    };
    let unknown = Statement::Unknown {
        detail: "a statement the model cannot read".into(),
    };
    for (shape, redirect) in [("redirect", true), ("dnat to a local address", false)] {
        for (label, statement) in [
            ("a raw drop", Statement::Drop),
            ("a notrack", notrack.clone()),
            ("an unknown statement", unknown.clone()),
        ] {
            let chains = || vec![prerouting_rule(statement.clone())];
            let with = analyze_allows(
                &[derived_accept(redirect)],
                &with_delivery(chains(), Some(delivery(&HOST_DELIVERY))),
            );
            let without =
                analyze_allows(&[derived_accept(redirect)], &with_delivery(chains(), None));
            // The host's delivery changes nothing about a derived accept.
            assert_eq!(with, without, "{shape} beside {label}");
            if label != "a notrack" {
                assert!(!with.is_empty(), "{shape} beside {label} is still reported");
            }
        }
    }
    // The control: the same drop is disjoint from a `host:self` allow once
    // the delivery is known, and the delivery is what makes it so.
    let chains = vec![prerouting_rule(Statement::Drop)];
    assert!(
        analyze_allows(
            &[host_self_tcp(22)],
            &with_delivery(chains.clone(), Some(delivery(&HOST_DELIVERY)))
        )
        .is_empty()
    );
    assert!(!analyze_allows(&[host_self_tcp(22)], &with_delivery(chains, None)).is_empty());
}

#[test]
fn the_unspecified_ipv4_address_is_always_delivered_locally() {
    use super::always_local_delivery;
    assert!(
        always_local_delivery(AddressFamily::Ipv4)
            .contains(&"0.0.0.0/32".parse::<ipnet::IpNet>().unwrap())
    );
    assert!(
        !always_local_delivery(AddressFamily::Ipv6)
            .iter()
            .any(|network| network.addr().is_unspecified())
    );
    // A drop of 0.0.0.0 can reach a `host:self` allow whatever else is known.
    let mut networks = HOST_DELIVERY.to_vec();
    networks.retain(|network| *network != "0.0.0.0/32");
    networks.extend(
        always_local_delivery(AddressFamily::Ipv4)
            .iter()
            .map(|network| Box::leak(network.to_string().into_boxed_str()) as &str),
    );
    let drop_unspecified = with_delivery(
        vec![container_drop("0.0.0.0/32", false)],
        Some(delivery(&networks)),
    );
    assert!(!analyze_allows(&[host_self_tcp(22)], &drop_unspecified).is_empty());
}

/// An address under an encapsulated route may be delivered here (seg6local,
/// ILA): a drop that requires it stays a possible conflict, and a destination
/// overlapping it needs INPUT. Addresses outside are judged as before.
#[test]
fn an_unresolved_prefix_may_be_delivered_here() {
    let mut unresolved = delivery(&HOST_DELIVERY);
    unresolved.unresolved = vec!["172.31.70.0/24".parse().unwrap()];
    let judged = |address: &str| {
        analyze_allows(
            &[host_self_tcp(22)],
            &with_delivery(
                vec![container_drop(address, false)],
                Some(unresolved.clone()),
            ),
        )
    };
    assert_eq!(
        codes(&judged("172.31.70.10/32")),
        BTreeSet::from(["foreign_drop_possible_conflict"])
    );
    assert!(judged("172.31.71.10/32").is_empty());

    let needs_input = |subnet: &str| {
        super::destination_needs_input(&[subnet.parse().unwrap()], AddressFamily::Ipv4, &unresolved)
    };
    assert!(needs_input("172.31.70.128/25"));
    assert!(needs_input("172.31.0.0/16"));
    assert!(!needs_input("172.31.71.0/24"));
    assert!(!super::destination_needs_input(
        &["2001:db8::/64".parse().unwrap()],
        AddressFamily::Ipv6,
        &unresolved,
    ));
}

/// `ip` and `ip6` chains of one table and name read the same in a finding, and
/// the planner gives both families' operations one rule id: two shadows that
/// read the same are still two shadows.
#[test]
fn equal_shadows_of_both_families_stay_shadows() {
    let operations = [
        allow(Protocol::Tcp, 22, "198.51.100.0/24", Some("192.0.2.10")),
        allow(Protocol::Tcp, 22, "2001:db8::/32", None),
    ];
    let both = |name: &str, rules: fn() -> Vec<ForeignRule>, drop_v6: fn() -> Vec<ForeignRule>| {
        let v4 = base(name, Hook::Input, 0, rules());
        let v6 = ForeignChain {
            family: "ip6".into(),
            ..base(name, Hook::Input, 0, drop_v6())
        };
        vec![v4, v6]
    };
    let judge = |chains: Vec<ForeignChain>| {
        let mut ruleset = ruleset(chains);
        ruleset.local_sources = Some(LocalSources::default());
        ruleset.local_delivery = Some(LocalSources::default());
        crate::backend::analyze_foreign_state(&operations, &[], Some(&ruleset))
    };
    let policy = |mut chains: Vec<ForeignChain>| {
        for chain in &mut chains {
            chain.base.as_mut().unwrap().policy_drop = true;
        }
        chains
    };
    let none: fn() -> Vec<ForeignRule> = Vec::new;
    let plain: fn() -> Vec<ForeignRule> = || vec![rule(1, vec![s(Statement::Drop)])];
    for (name, chains) in [
        ("policy drops", policy(both("INPUT", none, none))),
        ("rule drops", both("INPUT", plain, plain)),
    ] {
        let analysis = judge(chains);
        assert_eq!(
            analysis.blocking.len(),
            1,
            "{name}: {:?}",
            analysis.blocking
        );
        let shadowed = analysis.only_shadowed_allows().expect(name);
        assert_eq!(shadowed.len(), 1, "{name}: {shadowed:?}");
        assert_eq!(shadowed[0].rule, "a1");
    }

    // One of the two is in doubt because of a mark change: the other's
    // standing drop does not cover it, though both read the same.
    let undecided: fn() -> Vec<ForeignRule> = || vec![rule(2, vec![opaque(), s(Statement::Drop)])];
    let marked: fn() -> Vec<ForeignRule> = || {
        vec![
            rule(1, vec![changes(RewriteField::Other)]),
            rule(2, vec![opaque(), s(Statement::Drop)]),
        ]
    };
    let analysis = judge(both("INPUT", undecided, marked));
    assert_eq!(analysis.blocking.len(), 1, "{:?}", analysis.blocking);
    assert_eq!(analysis.only_shadowed_allows(), None);
    let analysis = judge(both("INPUT", marked, undecided));
    assert_eq!(analysis.only_shadowed_allows(), None);
    assert!(
        judge(both("INPUT", undecided, undecided))
            .only_shadowed_allows()
            .is_some()
    );

    // One `inet` drop reached by both families, in doubt for one of them only:
    // the other family's standing reach of the same statement does not cover
    // it.
    let inet = |marked_source: Option<&str>| {
        let drop = ForeignChain {
            family: "inet".into(),
            ..base("INPUT", Hook::Input, 20, undecided())
        };
        let Some(network) = marked_source else {
            return vec![drop];
        };
        let mark = vec![rule(
            1,
            vec![
                m(Condition::SourceAddress {
                    negated: false,
                    networks: vec![network.parse().unwrap()],
                }),
                changes(RewriteField::Other),
            ],
        )];
        let mark = ForeignChain {
            family: "inet".into(),
            ..base("mark", Hook::Input, 10, mark)
        };
        vec![mark, drop]
    };
    assert!(judge(inet(None)).only_shadowed_allows().is_some());
    for network in ["2001:db8::/32", "198.51.100.0/24"] {
        let analysis = judge(inet(Some(network)));
        assert_eq!(
            analysis.only_shadowed_allows(),
            None,
            "{network}: {:?}",
            analysis.blocking
        );
    }

    // The same where what drops is the chain's policy, no statement of it:
    // an unread accept after a mark change leaves it in doubt for the marked
    // family.
    let by_policy = |marked_source: Option<&str>| {
        let mut chains = inet(marked_source);
        let drop = chains.last_mut().unwrap();
        drop.rules = vec![rule(2, vec![opaque(), s(Statement::Accept)])];
        drop.base.as_mut().unwrap().policy_drop = true;
        chains
    };
    let analysis = judge(by_policy(None));
    assert_eq!(analysis.only_shadowed_allows().expect("policy").len(), 1);
    for network in ["2001:db8::/32", "198.51.100.0/24"] {
        let analysis = judge(by_policy(Some(network)));
        assert_eq!(
            analysis.only_shadowed_allows(),
            None,
            "{network}: {:?}",
            analysis.blocking
        );
    }
}

/// An allow from an interface zone past one Docker-shaped DNAT per published
/// port (`! -i <bridge> --dport <port>`). At PREROUTING the interface match
/// proves nothing about a difference, so the whole class stays on the other
/// side and only the matching side is split by port. Those classes differ in
/// their ports alone and are joined, or they would double at every port.
#[test]
fn published_ports_do_not_double_the_classes_of_an_interface_zone_allow() {
    let mut operation = tcp(22);
    if let PlanOperation::EnsureRule {
        source_interfaces, ..
    } = &mut operation
    {
        *source_interfaces = vec![crate::InterfaceSelector::Exact("tailscale0".into())];
    }
    let publications = (0..10_u16)
        .map(|index| {
            let mut items = vec![iif_except(&format!("br-{index}"))];
            items.extend(dport(8100 + index));
            items.push(dnat_to("172.18.0.2"));
            rule(u64::from(index) + 1, items)
        })
        .collect();
    SET_WORK.with(|work| work.set(0));
    let found = findings(
        operation,
        vec![
            base(
                "pre",
                Hook::Prerouting,
                -100,
                vec![rule(100, vec![jump("docker")])],
            ),
            regular("docker", publications),
        ],
    );
    let work = SET_WORK.with(std::cell::Cell::get);
    assert!(found.is_empty(), "{found:?}");
    assert!(work < 20_000, "{work}");
}

/// An allow of TCP 22 to this host arriving on `interfaces`.
fn arriving_on(interfaces: &[&str]) -> PlanOperation {
    let mut operation = tcp(22);
    if let PlanOperation::EnsureRule {
        source_interfaces, ..
    } = &mut operation
    {
        *source_interfaces = interfaces
            .iter()
            .map(|name| crate::InterfaceSelector::Exact((*name).into()))
            .collect();
    }
    operation
}

fn pattern(negated: bool, names: &[&str], prefixes: &[&str]) -> RuleItem {
    m(Condition::InterfacePattern {
        output: false,
        negated,
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
        literal_possible: false,
    })
}

/// `chains` on a host where `fixed` are the links nothing moves traffic onto.
fn findings_with_fixed(
    operation: PlanOperation,
    chains: Vec<ForeignChain>,
    fixed: &[&str],
) -> Vec<ConflictDiagnostic> {
    let mut ruleset = ruleset(chains);
    ruleset.local_delivery = Some(LocalSources {
        fixed_ingress: fixed.iter().map(|name| (*name).to_owned()).collect(),
        ..LocalSources::from(vec!["192.0.2.10/32".parse().unwrap()])
    });
    analyze_allows(&[operation], &ruleset)
}

/// Nothing proves nft escapes a literal trailing asterisk inside a set, so
/// its `en*` is the prefix or the name: a name the prefix does not cover is
/// still certain, one it covers is undecided.
#[test]
fn a_set_element_that_may_be_literal_is_undecided_inside_its_prefix() {
    let element = |negated: bool| {
        m(Condition::InterfacePattern {
            output: false,
            negated,
            names: Vec::new(),
            prefixes: vec!["en".into()],
            literal_possible: true,
        })
    };
    // A drop on the match, and a drop of everything an accept on it leaves.
    let dropped = |item: RuleItem| vec![rule(1, vec![item, s(Statement::Drop)])];
    let accepted = |item: RuleItem| {
        vec![
            rule(1, vec![item, s(Statement::Accept)]),
            rule(2, vec![s(Statement::Drop)]),
        ]
    };
    for (interface, negated, drops, conflicts) in [
        // Certain: the name is outside the prefix.
        ("tailscale0", false, true, false),
        ("tailscale0", false, false, true),
        ("tailscale0", true, true, true),
        ("tailscale0", true, false, false),
        // Undecided: whichever way the rule reads it, a drop may apply.
        ("ens3", false, true, true),
        ("ens3", false, false, true),
        ("ens3", true, true, true),
        ("ens3", true, false, true),
    ] {
        let rules = if drops {
            dropped(element(negated))
        } else {
            accepted(element(negated))
        };
        let findings = findings_with_fixed(
            arriving_on(&[interface]),
            vec![base("INPUT", Hook::Input, 0, rules)],
            &[interface],
        );
        assert_eq!(
            !findings.is_empty(),
            conflicts,
            "{interface} negated={negated} drops={drops}: {findings:?}"
        );
    }
}

#[test]
fn an_interface_prefix_is_disjoint_only_from_names_it_cannot_match() {
    let drop_on = |item: RuleItem| {
        vec![base(
            "INPUT",
            Hook::Input,
            0,
            vec![rule(1, vec![item, s(Statement::Drop)])],
        )]
    };
    let uplinks = || pattern(false, &[], &["en", "eth"]);
    for (interfaces, item, expected) in [
        (&["tailscale0"][..], uplinks(), None),
        (&["ens3"], uplinks(), Some("foreign_drop_conflict")),
        (&["eth0"], uplinks(), Some("foreign_drop_conflict")),
        // One of the allow's interfaces matches.
        (
            &["tailscale0", "ens3"],
            uplinks(),
            Some("foreign_drop_conflict"),
        ),
        // Negated: everything but the uplinks.
        (
            &["tailscale0"],
            pattern(true, &[], &["en"]),
            Some("foreign_drop_conflict"),
        ),
        (&["ens3"], pattern(true, &[], &["en"]), None),
        // An exact name beside the prefix.
        (
            &["tailscale0"],
            pattern(false, &["tailscale0"], &["en"]),
            Some("foreign_drop_conflict"),
        ),
        // An allow from any interface is never disjoint.
        (&[], uplinks(), Some("foreign_drop_possible_conflict")),
    ] {
        let found = findings(arriving_on(interfaces), drop_on(item.clone()));
        assert_eq!(
            codes(&found),
            expected.into_iter().collect::<BTreeSet<_>>(),
            "{interfaces:?} {item:?}"
        );
    }
}

/// Before routing the ingress interface is compared only for links nothing
/// can move traffic onto; a VRF master or an unobserved link stays possible.
#[test]
fn an_ingress_interface_before_routing_is_disjoint_only_for_fixed_links() {
    for item in [pattern(false, &[], &["en", "eth"]), iif("ens3")] {
        let chains = || {
            vec![
                base(
                    "pre",
                    Hook::Prerouting,
                    -150,
                    vec![rule(1, vec![item.clone(), jump("wan")])],
                ),
                regular("wan", vec![rule(2, vec![s(Statement::Drop)])]),
            ]
        };
        let found = |interfaces: &[&str], fixed: &[&str]| {
            findings_with_fixed(arriving_on(interfaces), chains(), fixed)
        };
        assert!(found(&["tailscale0"], &["tailscale0"]).is_empty());
        for (interfaces, fixed) in [
            (&["tailscale0"][..], &[][..]),
            (&["blue"], &["tailscale0"]),
            (&["tailscale0", "blue"], &["tailscale0"]),
            // It matches: fixed or not, the drop is reached.
            (&["ens3"], &["ens3"]),
        ] {
            assert!(
                !found(interfaces, fixed).is_empty(),
                "{interfaces:?} {item:?}"
            );
        }
        // Without any delivery observation nothing is proven.
        assert!(!findings(arriving_on(&["tailscale0"]), chains()).is_empty());
    }
}

#[test]
fn only_tun_wireguard_and_bridge_links_keep_their_ingress() {
    let link = |index, name: &str, kind: Option<&str>| crate::host::NetworkInterface {
        master: None,
        index,
        name: name.into(),
        administrative_state: crate::host::InterfaceState::Up,
        operational_state: crate::host::InterfaceState::Up,
        kind: kind.map(str::to_owned),
    };
    let fixed = fixed_ingress_interfaces(&[
        link(1, "tailscale0", Some("tun")),
        link(2, "wg0", Some("wireguard")),
        link(3, "docker0", Some("bridge")),
        link(4, "blue", Some("vrf")),
        link(5, "ipv0", Some("ipvlan")),
        link(6, "ens3", None),
    ]);
    assert_eq!(
        fixed,
        BTreeSet::from(["docker0", "tailscale0", "wg0"].map(str::to_owned))
    );
    // Enslaved to another link (a VRF, a bridge, a bond), it is not proven.
    let mastered = [
        (1, "tailscale0", "tun"),
        (2, "wg0", "wireguard"),
        (3, "br0", "bridge"),
    ]
    .map(|(index, name, kind)| crate::host::NetworkInterface {
        master: Some(4),
        ..link(index, name, Some(kind))
    });
    assert_eq!(fixed_ingress_interfaces(&mastered), BTreeSet::new());
}

/// Owner decision, 2026-12-30: OUTPUT translation and POSTROUTING masquerade
/// act on locally generated traffic only, which arrives on `lo`, so a TCP
/// allow from a zone with subnets and proven links is not on that path. What
/// prerouting and INPUT do to the link's own traffic is judged as before.
#[test]
fn a_tcp_zone_allow_on_fixed_links_is_not_on_the_locally_generated_path() {
    let translation = || {
        with(
            dport(22),
            vec![s(Statement::Translate {
                family: None,
                kind: TranslationKind::Dnat,
                address: Some("172.18.0.9".parse().unwrap()),
                port: Some(5432),
                literal: true,
            })],
        )
    };
    let local_origin = || {
        let masquerade = vec![s(Statement::Translate {
            family: None,
            kind: TranslationKind::Masquerade,
            address: None,
            port: None,
            literal: false,
        })];
        vec![
            base("output", Hook::Output, -100, vec![rule(1, translation())]),
            base(
                "postrouting",
                Hook::Postrouting,
                100,
                vec![rule(2, masquerade)],
            ),
        ]
    };
    let from = |source: crate::Selector, protocol, subnet: bool, interfaces: &[&str]| {
        let mut operation = allow(protocol, 22, "172.18.0.0/16", None);
        if let PlanOperation::EnsureRule {
            source: selector,
            source_interfaces,
            source_subnets,
            ..
        } = &mut operation
        {
            *selector = source;
            if !subnet {
                source_subnets.clear();
            }
            *source_interfaces = interfaces
                .iter()
                .map(|name| crate::InterfaceSelector::Exact((*name).into()))
                .collect();
        }
        operation
    };
    let zone = || crate::Selector::Zone("app".into());
    let bridge = "br-app";
    let ok = || from(zone(), Protocol::Tcp, true, &[bridge]);
    assert!(findings_with_fixed(ok(), local_origin(), &[bridge]).is_empty());
    let cidr = || crate::Selector::Cidr("172.18.0.0/16".parse().unwrap());
    for (operation, fixed) in [
        (from(zone(), Protocol::Udp, true, &[bridge]), &[bridge][..]),
        // A link not proven: unobserved, of another kind, or enslaved.
        (ok(), &[]),
        (
            from(zone(), Protocol::Tcp, true, &[bridge, "blue"]),
            &[bridge],
        ),
        // Any interface, `lo` among them, or no subnet.
        (from(zone(), Protocol::Tcp, true, &[]), &[bridge]),
        (
            from(zone(), Protocol::Tcp, true, &[bridge, "lo"]),
            &[bridge, "lo"],
        ),
        (from(zone(), Protocol::Tcp, false, &[bridge]), &[bridge]),
        // Not a zone.
        (from(cidr(), Protocol::Tcp, true, &[]), &[bridge]),
        (from(cidr(), Protocol::Tcp, true, &[bridge]), &[bridge]),
    ] {
        assert!(
            !findings_with_fixed(operation.clone(), local_origin(), fixed).is_empty(),
            "{operation:?} {fixed:?}"
        );
    }
    // The link's own traffic is translated or dropped: still a conflict.
    for chain in [
        base(
            "prerouting",
            Hook::Prerouting,
            -100,
            vec![rule(1, with(vec![iif(bridge)], translation()))],
        ),
        base(
            "input",
            Hook::Input,
            0,
            vec![rule(1, vec![iif(bridge), s(Statement::Drop)])],
        ),
    ] {
        let found = findings_with_fixed(ok(), vec![chain.clone()], &[bridge]);
        assert!(!found.is_empty(), "{}", chain.name);
    }
}

/// A mark write whose text is proven is not a rewrite to report; any other
/// still is.
#[test]
fn a_proven_mark_write_is_not_reported() {
    let before = |statement: Statement| {
        findings(
            tcp(22),
            vec![base(
                "pre",
                Hook::Prerouting,
                -150,
                vec![rule(1, vec![s(statement)])],
            )],
        )
    };
    assert!(before(Statement::Mark).is_empty());
    let rewrite = before(Statement::Rewrite {
        field: RewriteField::Other,
        address: None,
        port: None,
        detail: "xt target CONNMARK".into(),
    });
    assert!(!rewrite.is_empty());
}

fn class_of(ports: &[(u16, u16)]) -> Class {
    Class {
        saddr: vec!["198.51.100.0/24".parse().unwrap()],
        daddr: vec!["192.0.2.10/32".parse().unwrap()],
        ports: ports.to_vec(),
        iif: NameSet::AllExcept(BTreeSet::new()),
        oif: NameSet::AllExcept(BTreeSet::new()),
        ct: CT_NEW,
        dtype: TYPE_ALL,
        uncertain: false,
        unproved: false,
        marked: false,
        converted: false,
    }
}

#[test]
fn dedup_joins_the_exact_union_of_ports() {
    for (left, right, union) in [
        // Overlapping, adjacent, disjoint, contained, and equal.
        (vec![(1, 10)], vec![(5, 20)], vec![(1, 20)]),
        (vec![(1, 10)], vec![(11, 20)], vec![(1, 20)]),
        (vec![(1, 10)], vec![(12, 20)], vec![(1, 10), (12, 20)]),
        (vec![(1, 100)], vec![(5, 6)], vec![(1, 100)]),
        (vec![(22, 22)], vec![(22, 22)], vec![(22, 22)]),
        (
            vec![(0, 0), (65535, 65535)],
            vec![(1, 65534)],
            vec![(0, 65535)],
        ),
    ] {
        let joined = dedup(vec![class_of(&left), class_of(&right)]);
        assert_eq!(joined, vec![class_of(&union)], "{left:?} {right:?}");
    }
}

#[test]
fn dedup_keeps_classes_that_differ_in_anything_but_ports() {
    let changes: [fn(&mut Class); 10] = [
        |class| class.saddr = vec!["203.0.113.0/24".parse().unwrap()],
        |class| class.daddr = vec!["192.0.2.11/32".parse().unwrap()],
        |class| class.iif = NameSet::Only(BTreeSet::from(["eth0".to_owned()])),
        |class| class.oif = NameSet::Only(BTreeSet::from(["eth0".to_owned()])),
        |class| class.ct = CT_ESTABLISHED,
        |class| class.dtype = TYPE_ALL & !TYPE_LOCAL,
        |class| class.uncertain = true,
        |class| class.unproved = true,
        |class| class.marked = true,
        |class| class.converted = true,
    ];
    for (index, change) in changes.iter().enumerate() {
        let mut other = class_of(&[(23, 23)]);
        change(&mut other);
        let kept = dedup(vec![class_of(&[(22, 22)]), other.clone()]);
        assert_eq!(kept.len(), 2, "field {index}");
        assert!(kept.contains(&other), "field {index}");
        assert!(kept.contains(&class_of(&[(22, 22)])), "field {index}");
    }
}

/// Two branches of a chain that differ only in their ports are joined before
/// the next rule: the drop behind them sees both.
#[test]
fn a_later_drop_sees_the_joined_ports() {
    let mut operation = tcp(22);
    if let PlanOperation::EnsureRule { ports, .. } = &mut operation {
        *ports = PortScope::Specific(vec![PortRange { start: 22, end: 23 }]);
    }
    for port in [22, 23] {
        let mut split = vec![opaque()];
        split.extend(dport(22));
        split.push(s(Statement::Continue));
        let mut drop = dport(port);
        drop.push(s(Statement::Drop));
        let found = findings(
            operation.clone(),
            vec![base(
                "INPUT",
                Hook::Input,
                0,
                vec![rule(1, split), rule(2, drop)],
            )],
        );
        assert!(!found.is_empty(), "{port}");
        assert!(
            found.iter().all(|found| found.detail.contains("handle 2")),
            "{port}: {found:?}"
        );
    }
}
