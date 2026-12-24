//! #65 stage 3: the OUTPUT path (OUTPUT then POSTROUTING) of a schema v2
//! `host:` source, decided by ManyFW's output chain at -180.

use super::*;

/// A schema v2 OUTPUT rule from `host:self` to `destination` (tcp `port`),
/// leaving through `interfaces` when given.
fn output_rule(action: Action, destination: &str, port: u16, interfaces: &[&str]) -> PlanOperation {
    let destination: ipnet::IpNet = destination.parse().unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "o1".into(),
        source: crate::Selector::Host("self".into()),
        source_interfaces: Vec::new(),
        source_subnets: Box::default(),
        destination: crate::Selector::Cidr(destination),
        priority: 1,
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
        destination_interfaces: Box::new(
            interfaces
                .iter()
                .map(|name| crate::InterfaceSelector::Exact((*name).into()))
                .collect(),
        ),
        excluded_source_interfaces: Box::default(),
    }
}

/// [`output_rule`] from `host:local-address:<source>` (tcp 80 to
/// 203.0.113.0/24).
fn local_address_rule(action: Action, source: &str) -> PlanOperation {
    let mut operation = output_rule(action, "203.0.113.0/24", 80, &[]);
    if let PlanOperation::EnsureRule {
        source: selector,
        source_subnets,
        ports,
        ..
    } = &mut operation
    {
        *selector = crate::Selector::Host(format!("local-address:{source}"));
        **source_subnets = vec![ipnet::IpNet::from(source.parse::<IpAddr>().unwrap())];
        if action == Action::Allow {
            *ports = PortScope::Specific(vec![PortRange {
                start: 443,
                end: 443,
            }]);
        }
    }
    operation
}

fn output_allow() -> PlanOperation {
    output_rule(Action::Allow, "203.0.113.0/24", 443, &[])
}

fn drop_items(port: u16) -> Vec<RuleItem> {
    with(dport(port), vec![s(Statement::Drop)])
}

fn analysed(operation: PlanOperation, chains: Vec<ForeignChain>) -> Vec<ConflictDiagnostic> {
    let mut rules = ruleset(chains);
    rules.local_sources = Some(
        ["192.0.2.10/32"]
            .into_iter()
            .map(|network| network.parse().unwrap())
            .collect(),
    );
    analyze_allows(&[operation], &rules)
}

#[test]
fn an_output_allow_meets_drops_on_output_and_postrouting_only() {
    // A drop on OUTPUT, before or after ManyFW's chain, or on POSTROUTING:
    // the allowed traffic reaches it (an accept ends only its own chain).
    for (hook, priority) in [
        (Hook::Output, -300),
        (Hook::Output, 0),
        (Hook::Postrouting, 100),
    ] {
        let found = analysed(
            output_allow(),
            vec![base("c", hook, priority, vec![rule(1, drop_items(443))])],
        );
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_drop_conflict"]),
            "{hook:?} {priority}: {found:?}"
        );
        assert!(found[0].detail.contains("allow rule o1 conflicts with"));
    }
    // Hooks locally generated traffic does not cross, or another port.
    for (hook, port) in [
        (Hook::Prerouting, 443),
        (Hook::Input, 443),
        (Hook::Forward, 443),
        (Hook::Output, 80),
    ] {
        assert!(
            analysed(
                output_allow(),
                vec![base("c", hook, 0, vec![rule(1, drop_items(port))])]
            )
            .is_empty(),
            "{hook:?} {port}"
        );
    }
    // Another destination network, or a local destination type (the chain
    // accepts traffic to local destinations, through lo, before its rules).
    let elsewhere = m(Condition::DestinationAddress {
        negated: false,
        networks: vec!["198.51.100.0/24".parse().unwrap()],
    });
    let local = m(Condition::DestinationType {
        negated: false,
        types: vec![AddressType::Local],
    });
    for guard in [elsewhere, local] {
        assert!(
            analysed(
                output_allow(),
                vec![base(
                    "c",
                    Hook::Output,
                    0,
                    vec![rule(1, with(vec![guard.clone()], drop_items(443)))]
                )]
            )
            .is_empty(),
            "{guard:?}"
        );
    }
    // A source this host does not hold: a `host:self` allow is emitted
    // without a source predicate, so it is analysed for every source (#65
    // stage-3 audit, item 9); a `host:local-address:` allow only for its own.
    let foreign_source = m(Condition::SourceAddress {
        negated: false,
        networks: vec!["10.9.9.9/32".parse().unwrap()],
    });
    let chains = vec![base(
        "c",
        Hook::Output,
        0,
        vec![rule(1, with(vec![foreign_source], drop_items(443)))],
    )];
    assert_eq!(
        codes(&analysed(output_allow(), chains.clone())),
        BTreeSet::from(["foreign_drop_conflict"])
    );
    assert!(
        analysed(
            local_address_rule(Action::Allow, "192.0.2.10"),
            chains.clone()
        )
        .is_empty()
    );
    // Unknown local sources keep every source, and say so.
    let mut unknown = ruleset(chains);
    unknown.local_sources = Some(LocalSources {
        networks: Vec::new(),
        unknown: vec![(AddressFamily::Ipv4, "test reason".into())],
        ..Default::default()
    });
    let found = analyze_allows(&[output_allow()], &unknown);
    assert_eq!(codes(&found), BTreeSet::from(["foreign_drop_conflict"]));
    assert!(
        found[0]
            .notes
            .iter()
            .any(|note| note.contains("test reason"))
    );
}

#[test]
fn output_interfaces_are_decided_on_output_and_postrouting() {
    let oif = |name: &str| {
        m(Condition::OutputInterface {
            negated: false,
            names: vec![name.into()],
        })
    };
    let zone = output_rule(Action::Allow, "203.0.113.0/24", 443, &["eth1"]);
    for hook in [Hook::Output, Hook::Postrouting] {
        let other = vec![base(
            "c",
            hook,
            0,
            vec![rule(1, with(vec![oif("eth9")], drop_items(443)))],
        )];
        assert!(analysed(zone.clone(), other.clone()).is_empty(), "{hook:?}");
        // An allow that names no interface may leave through eth9.
        assert!(!analysed(output_allow(), other).is_empty(), "{hook:?}");
    }
    // A mark set after ManyFW's chain may reroute the packet: a later drop
    // on another output interface is a possible conflict.
    let mark = s(Statement::Rewrite {
        field: RewriteField::Other,
        address: None,
        port: None,
        detail: "meta mark set 0x1".into(),
    });
    let found = analysed(
        zone,
        vec![
            base("mangle", Hook::Output, -150, vec![rule(1, vec![mark])]),
            base(
                "filter",
                Hook::Output,
                0,
                vec![rule(2, with(vec![oif("eth9")], drop_items(443)))],
            ),
        ],
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_possible_conflict"]),
        "{found:?}"
    );
}

#[test]
fn output_translations_and_rewrites_follow_decisions_one_and_three() {
    // A destination rewrite before ManyFW's chain (raw OUTPUT at -300):
    // the allow may never see its traffic (decision 1a).
    let set_daddr = s(Statement::Rewrite {
        field: RewriteField::DestinationAddress,
        address: Some("198.51.100.5".parse().unwrap()),
        port: None,
        detail: "ip daddr set 198.51.100.5".into(),
    });
    let found = analysed(
        output_allow(),
        vec![base(
            "raw",
            Hook::Output,
            -300,
            vec![rule(1, with(dport(443), vec![set_daddr]))],
        )],
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_possible_conflict"]),
        "{found:?}"
    );
    // A DNAT of the allowed traffic on OUTPUT translates it away (decision 3).
    let found = analysed(
        output_allow(),
        vec![base(
            "nat",
            Hook::Output,
            -100,
            vec![rule(1, with(dport(443), vec![dnat_to("198.51.100.9")]))],
        )],
    );
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("translates the allowed traffic")),
        "{found:?}"
    );
    // Docker's nat OUTPUT jump only translates local destinations.
    let docker = vec![
        base(
            "OUTPUT",
            Hook::Output,
            -100,
            vec![rule(
                1,
                vec![
                    m(Condition::DestinationType {
                        negated: false,
                        types: vec![AddressType::Local],
                    }),
                    jump("DOCKER"),
                ],
            )],
        ),
        regular(
            "DOCKER",
            vec![rule(2, with(dport(443), vec![dnat_to("172.17.0.2")]))],
        ),
    ];
    assert!(analysed(output_allow(), docker).is_empty());
    // A masquerade on POSTROUTING keeps an allow that names no source.
    let masquerade = s(Statement::Translate {
        kind: TranslationKind::Masquerade,
        family: None,
        address: None,
        port: None,
        literal: true,
    });
    assert!(
        analysed(
            output_allow(),
            vec![base(
                "nat",
                Hook::Postrouting,
                100,
                vec![rule(1, vec![masquerade])]
            )]
        )
        .is_empty()
    );
}

fn output_bypasses(chains: Vec<ForeignChain>) -> Vec<ConflictDiagnostic> {
    analyze_deny_bypasses(
        &[output_rule(Action::Deny, "203.0.113.0/24", 80, &[])],
        &ruleset(chains),
    )
}

/// An OUTPUT deny matches the destination the process addressed (ADR-0007
/// 4.4): what may change it before ManyFW's chain at -180 bypasses the deny.
#[test]
fn a_destination_change_before_the_output_chain_bypasses_an_output_deny() {
    let to_denied = m(Condition::DestinationAddress {
        negated: false,
        networks: vec!["203.0.113.0/24".parse().unwrap()],
    });
    let set_daddr = s(Statement::Rewrite {
        field: RewriteField::DestinationAddress,
        address: Some("198.51.100.5".parse().unwrap()),
        port: None,
        detail: "ip daddr set 198.51.100.5".into(),
    });
    let set_dport = s(Statement::Rewrite {
        field: RewriteField::DestinationPort,
        address: None,
        port: Some(8080),
        detail: "tcp dport set 8080".into(),
    });
    let queue = s(Statement::Unknown {
        detail: "queue".into(),
    });
    for (priority, items) in [
        (-300, vec![to_denied.clone(), set_daddr.clone()]),
        (-300, with(dport(80), vec![set_dport])),
        (-300, with(dport(80), vec![dnat_to("198.51.100.9")])),
        // The same priority as ManyFW's: an unspecified order.
        (-180, with(dport(80), vec![redirect(3128)])),
        (-250, with(dport(80), vec![queue])),
    ] {
        let found = output_bypasses(vec![base(
            "early",
            Hook::Output,
            priority,
            vec![rule(7, items.clone())],
        )]);
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{priority} {items:?}: {found:?}"
        );
        assert!(found[0].detail.contains("deny rule o1 may be bypassed"));
        assert!(
            found[0]
                .detail
                .contains("before ManyFW's OUTPUT chain decides it")
        );
    }
    // After ManyFW's chain (dstnat at -100), a translation does not change
    // what the deny matched, nor does one on another hook, nor one of
    // traffic the deny does not match.
    for (hook, priority, items) in [
        (
            Hook::Output,
            -100,
            with(dport(80), vec![dnat_to("198.51.100.9")]),
        ),
        (
            Hook::Prerouting,
            -100,
            with(dport(80), vec![redirect(3128)]),
        ),
        (Hook::Output, -300, with(dport(8080), vec![redirect(3128)])),
        (
            Hook::Output,
            -300,
            with(dport(80), vec![s(Statement::Drop)]),
        ),
    ] {
        assert!(
            output_bypasses(vec![base(
                "c",
                hook,
                priority,
                vec![rule(7, items.clone())]
            )])
            .is_empty(),
            "{hook:?} {priority} {items:?}"
        );
    }
    // An unanalysable listing gives no path to follow.
    let mut rules = ruleset(Vec::new());
    rules.unanalysable = vec!["a netdev table".into()];
    let found = analyze_deny_bypasses(
        &[output_rule(Action::Deny, "203.0.113.0/24", 80, &[])],
        &rules,
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"])
    );
    assert!(
        found[0]
            .detail
            .contains("change of the addressed destination")
    );
    // The deny's ordinary drop findings stay informational: a foreign drop
    // of the same traffic is no finding for it.
    assert!(
        output_bypasses(vec![base(
            "c",
            Hook::Output,
            0,
            vec![rule(1, drop_items(80))]
        )])
        .is_empty()
    );
}

/// A deny that names output interfaces (a `zone:` destination) matches the
/// route chosen when ManyFW's chain runs: a mark set or a destination
/// translation after it may reroute other traffic onto the denied
/// interface, so it is refused; a deny naming no interface is not.
#[test]
fn a_reroute_after_the_output_chain_bypasses_a_deny_that_names_interfaces() {
    let mark = s(Statement::Rewrite {
        field: RewriteField::Other,
        address: None,
        port: None,
        detail: "meta mark set 0x1".into(),
    });
    let analyse = |interfaces: &[&str], chain: ForeignChain| {
        analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 80, interfaces)],
            &ruleset(vec![chain]),
        )
    };
    for chain in [
        base(
            "mangle",
            Hook::Output,
            -150,
            vec![rule(1, with(dport(80), vec![mark.clone()]))],
        ),
        base(
            "nat",
            Hook::Output,
            -100,
            vec![rule(2, with(dport(80), vec![dnat_port("203.0.113.9", 80)]))],
        ),
        base(
            "late",
            Hook::Output,
            0,
            vec![rule(
                3,
                with(
                    dport(80),
                    vec![s(Statement::Unknown {
                        detail: "queue".into(),
                    })],
                ),
            )],
        ),
    ] {
        let found = analyse(&["eth1"], chain.clone());
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{}: {found:?}",
            chain.name
        );
        assert!(
            found[0].detail.contains("may reroute the traffic"),
            "{found:?}"
        );
        // Without interfaces the deny matches the addressed destination
        // only, which a later change does not touch.
        assert!(analyse(&[], chain.clone()).is_empty(), "{}", chain.name);
    }
    // A DNAT whose result is not the denied traffic (another port) is not.
    assert!(
        analyse(
            &["eth1"],
            base(
                "nat",
                Hook::Output,
                -100,
                vec![rule(2, with(dport(80), vec![dnat_to("203.0.113.9")]))]
            )
        )
        .is_empty()
    );
    // A change of another port's traffic, or a source translation, is not.
    assert!(
        analyse(
            &["eth1"],
            base(
                "mangle",
                Hook::Output,
                -150,
                vec![rule(1, with(dport(8080), vec![mark]))]
            )
        )
        .is_empty()
    );
    assert!(
        analyse(
            &["eth1"],
            base(
                "post",
                Hook::Postrouting,
                100,
                vec![rule(
                    1,
                    vec![s(Statement::Translate {
                        kind: TranslationKind::Masquerade,
                        family: None,
                        address: None,
                        port: None,
                        literal: true,
                    })]
                )]
            )
        )
        .is_empty()
    );
}

fn set_saddr(address: &str) -> RuleItem {
    s(Statement::Rewrite {
        field: RewriteField::SourceAddress,
        address: Some(address.parse().unwrap()),
        port: None,
        detail: format!("ip saddr set {address}"),
    })
}

fn set_mark() -> RuleItem {
    s(Statement::Rewrite {
        field: RewriteField::Other,
        address: None,
        port: None,
        detail: "meta mark set 0x1".into(),
    })
}

fn oifname(name: &str) -> RuleItem {
    m(Condition::OutputInterface {
        negated: false,
        names: vec![name.into()],
    })
}

/// A chain on OUTPUT of unknown priority.
fn unplaced(name: &str, rules: Vec<ForeignRule>) -> ForeignChain {
    let mut chain = base(name, Hook::Output, 0, rules);
    chain.base.as_mut().unwrap().priority = None;
    chain
}

/// #65 stage-3 audit, item 1: a `host:local-address:` deny matches the
/// source the process chose; a source change of its traffic before ManyFW's
/// chain bypasses it. A deny naming no source (`host:self`) is not
/// concerned, nor is a change of other traffic.
#[test]
fn an_early_source_rewrite_bypasses_a_source_restricted_output_deny() {
    let deny = |source: Option<&str>, chain: ForeignChain| {
        let operation = match source {
            Some(address) => local_address_rule(Action::Deny, address),
            None => output_rule(Action::Deny, "203.0.113.0/24", 80, &[]),
        };
        analyze_deny_bypasses(&[operation], &ruleset(vec![chain]))
    };
    for chain in [
        base(
            "raw",
            Hook::Output,
            -300,
            vec![rule(1, with(dport(80), vec![set_saddr("192.0.2.99")]))],
        ),
        // The same priority as ManyFW's: it may run first.
        base(
            "tie",
            Hook::Output,
            -180,
            vec![rule(1, with(dport(80), vec![set_saddr("192.0.2.99")]))],
        ),
        unplaced(
            "unplaced",
            vec![rule(1, with(dport(80), vec![set_saddr("192.0.2.99")]))],
        ),
    ] {
        let found = deny(Some("192.0.2.10"), chain.clone());
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{}: {found:?}",
            chain.name
        );
        assert!(
            found[0]
                .detail
                .contains("may change the source the process chose"),
            "{found:?}"
        );
        assert!(deny(None, chain.clone()).is_empty(), "{}", chain.name);
    }
    // Traffic the deny does not match, or a change after ManyFW's chain
    // (for a deny naming no output interface).
    for chain in [
        base(
            "raw",
            Hook::Output,
            -300,
            vec![rule(1, with(dport(8080), vec![set_saddr("192.0.2.99")]))],
        ),
        base(
            "mangle",
            Hook::Output,
            -150,
            vec![rule(1, with(dport(80), vec![set_saddr("192.0.2.99")]))],
        ),
    ] {
        assert!(
            deny(Some("192.0.2.10"), chain.clone()).is_empty(),
            "{}",
            chain.name
        );
    }
}

/// #65 stage-3 audit, item 1: a source change after ManyFW's chain may
/// reroute the packet (source-based policy routing), like a destination or
/// mark change: it bypasses a deny that names output interfaces.
#[test]
fn a_late_source_rewrite_reroutes_past_a_deny_that_names_interfaces() {
    let chain = base(
        "mangle",
        Hook::Output,
        -150,
        vec![rule(1, with(dport(80), vec![set_saddr("192.0.2.99")]))],
    );
    let found = analyze_deny_bypasses(
        &[output_rule(Action::Deny, "203.0.113.0/24", 80, &["eth1"])],
        &ruleset(vec![chain.clone()]),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    assert!(
        found[0].detail.contains("may reroute the traffic"),
        "{found:?}"
    );
    assert!(
        analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 80, &[])],
            &ruleset(vec![chain]),
        )
        .is_empty()
    );
}

/// #65 stage-3 audit, item 1: for an allow, a source change on OUTPUT after
/// ManyFW's chain may reroute the packet, so a later drop on another output
/// interface is no longer ruled out by the interface the allow names.
#[test]
fn a_late_source_rewrite_widens_an_output_allows_interface() {
    let zone = output_rule(Action::Allow, "203.0.113.0/24", 443, &["eth1"]);
    let drop_on_eth9 = base(
        "filter",
        Hook::Output,
        0,
        vec![rule(2, with(vec![oifname("eth9")], drop_items(443)))],
    );
    assert!(analysed(zone.clone(), vec![drop_on_eth9.clone()]).is_empty());
    let found = analysed(
        zone,
        vec![
            base(
                "mangle",
                Hook::Output,
                -150,
                vec![rule(1, vec![set_saddr("192.0.2.10")])],
            ),
            drop_on_eth9,
        ],
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_possible_conflict"]),
        "{found:?}"
    );
}

/// #65 stage-3 audit, item 2: a route chain at ManyFW's priority (-180) or
/// of unknown priority may run after it: its mark may reroute traffic onto
/// an interface the deny names. The same chain is no bypass for a deny that
/// names none (a mark changes no addressed destination), and a mark that
/// provably runs first (-200) only changes the route the deny then sees.
#[test]
fn a_mark_at_an_unordered_priority_is_evaluated_after_the_output_chain_too() {
    let analyse = |interfaces: &[&str], chain: ForeignChain| {
        analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 80, interfaces)],
            &ruleset(vec![chain]),
        )
    };
    for chain in [
        base(
            "route",
            Hook::Output,
            -180,
            vec![rule(1, with(dport(80), vec![set_mark()]))],
        ),
        unplaced("route", vec![rule(1, with(dport(80), vec![set_mark()]))]),
    ] {
        let found = analyse(&["eth1"], chain.clone());
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{found:?}"
        );
        assert!(
            found[0].detail.contains("may reroute the traffic"),
            "{found:?}"
        );
        assert!(analyse(&[], chain).is_empty());
    }
    // The later evaluation starts from every output interface: a chain at
    // -180 that marks only traffic leaving through eth9 may still reroute it
    // onto eth1 after ManyFW's chain decided it on eth9.
    let found = analyse(
        &["eth1"],
        base(
            "route",
            Hook::Output,
            -180,
            vec![rule(
                1,
                with(with(vec![oifname("eth9")], dport(80)), vec![set_mark()]),
            )],
        ),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    // A mark that provably runs first (-200) is refused too: that the
    // chain at -180 then matches the rerouted interface is not established
    // (#65 stage-3 re-audit, item 7).
    let found = analyse(
        &["eth1"],
        base(
            "early",
            Hook::Output,
            -200,
            vec![rule(1, with(dport(80), vec![set_mark()]))],
        ),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    assert!(
        found[0]
            .detail
            .contains("before ManyFW's OUTPUT chain decides it"),
        "{found:?}"
    );
}

/// #65 stage-3 audits, item 3: a destination rewrite after ManyFW's chain
/// makes the kernel look the route up again, and a local route may then be
/// selected (lo, then PREROUTING and INPUT), where a local-type drop may
/// meet it. Refused, a rewrite to a known non-local address too: no policy
/// routing evidence rules out a local route for it.
#[test]
fn a_late_rewrite_to_a_local_destination_refuses_an_output_allow() {
    let set_daddr = |address: Option<&str>| {
        s(Statement::Rewrite {
            field: RewriteField::DestinationAddress,
            address: address.map(|value| value.parse().unwrap()),
            port: None,
            detail: format!("ip daddr set {}", address.unwrap_or("@map")),
        })
    };
    let local_drop = base(
        "filter",
        Hook::Postrouting,
        0,
        vec![rule(
            2,
            with(
                vec![m(Condition::DestinationType {
                    negated: false,
                    types: vec![AddressType::Local],
                })],
                drop_items(443),
            ),
        )],
    );
    for target in [Some("192.0.2.10"), Some("127.0.0.1"), None] {
        let found = analysed(
            output_allow(),
            vec![
                base(
                    "mangle",
                    Hook::Output,
                    -150,
                    vec![rule(1, with(dport(443), vec![set_daddr(target)]))],
                ),
                local_drop.clone(),
            ],
        );
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_drop_possible_conflict"]),
            "{target:?}: {found:?}"
        );
        assert!(
            found
                .iter()
                .any(|finding| finding.detail.contains("possibly onto a local route")),
            "{target:?}: {found:?}"
        );
    }
    let found = analysed(
        output_allow(),
        vec![
            base(
                "mangle",
                Hook::Output,
                -150,
                vec![rule(
                    1,
                    with(dport(443), vec![set_daddr(Some("198.51.100.5"))]),
                )],
            ),
            local_drop,
        ],
    );
    assert!(
        found
            .iter()
            .any(|finding| finding.detail.contains("possibly onto a local route")),
        "{found:?}"
    );
}

/// #65 stage-3 re-audit, item 3: a mark (or source) set on OUTPUT after
/// ManyFW's chain leaves the non-local destination unchanged, but a
/// mark-selected policy route may be `local` (TPROXY's setup): the packet
/// would be delivered through lo, PREROUTING and INPUT, where an INPUT drop
/// may meet it. No route evidence rules that out: the allow is refused. The
/// INPUT drop alone, or a mark on POSTROUTING (no reroute), is no finding.
#[test]
fn a_late_route_changing_write_refuses_an_output_allow() {
    let input_drop = base("in", Hook::Input, 0, vec![rule(9, drop_items(443))]);
    assert!(analysed(output_allow(), vec![input_drop.clone()]).is_empty());
    for write in [set_mark(), set_saddr("192.0.2.10")] {
        let found = analysed(
            output_allow(),
            vec![
                base(
                    "mangle",
                    Hook::Output,
                    -150,
                    vec![rule(1, vec![write.clone()])],
                ),
                input_drop.clone(),
            ],
        );
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_drop_possible_conflict"]),
            "{write:?}: {found:?}"
        );
        assert!(
            found[0].detail.contains("possibly onto a local route"),
            "{found:?}"
        );
        // Of another port's traffic only: disjoint.
        assert!(
            analysed(
                output_allow(),
                vec![base(
                    "mangle",
                    Hook::Output,
                    -150,
                    vec![rule(1, with(dport(8080), vec![write.clone()]))]
                )],
            )
            .is_empty()
        );
    }
    assert!(
        analysed(
            output_allow(),
            vec![base(
                "post",
                Hook::Postrouting,
                0,
                vec![rule(1, vec![set_mark()])]
            )],
        )
        .is_empty()
    );
}

/// #65 stage-3 re-audit, item 4: a host connection to one of this host's
/// addresses leaves through lo, which ManyFW's chain accepts before its
/// rules; a local-type-guarded DNAT after it (Docker's nat OUTPUT) then
/// reroutes it onto the bridge. A deny naming that interface (an
/// interface-only zone) is bypassed: the late pass includes local
/// destinations, every address and port, so it is refused. A deny naming no
/// interface matches the addressed destination and is not concerned.
#[test]
fn a_local_type_guarded_dnat_after_the_chain_bypasses_an_interface_deny() {
    let docker_like = vec![
        base(
            "nat",
            Hook::Output,
            -100,
            vec![rule(
                1,
                vec![
                    m(Condition::DestinationType {
                        negated: false,
                        types: vec![AddressType::Local],
                    }),
                    jump("DOCKER"),
                ],
            )],
        ),
        regular(
            "DOCKER",
            vec![rule(2, with(dport(18080), vec![dnat_to("172.17.0.2")]))],
        ),
    ];
    let interface_only = |interfaces: &[&str]| {
        let mut operation = output_rule(Action::Deny, "203.0.113.0/24", 3128, interfaces);
        if let PlanOperation::EnsureRule {
            destination,
            destination_subnets,
            ..
        } = &mut operation
        {
            *destination = crate::Selector::Zone("bridges".into());
            destination_subnets.clear();
        }
        operation
    };
    let found = analyze_deny_bypasses(
        &[interface_only(&["docker0"])],
        &ruleset(docker_like.clone()),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    assert!(
        found[0].detail.contains("may reroute the traffic after"),
        "{found:?}"
    );
    assert!(
        analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 3128, &[])],
            &ruleset(docker_like),
        )
        .is_empty()
    );
}

/// #65 stage-3 re-audit, item 7: a source or destination change before
/// ManyFW's chain (raw OUTPUT at -300) refuses a deny that names output
/// interfaces, walked from every interface: a rewrite of traffic first
/// routed out of another interface (`oifname "eth9"`) is reached too.
#[test]
fn an_early_route_changing_write_refuses_an_interface_deny() {
    for write in [set_saddr("192.0.2.99"), set_mark()] {
        let found = analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 80, &["eth1"])],
            &ruleset(vec![base(
                "raw",
                Hook::Output,
                -300,
                vec![rule(
                    1,
                    with(with(vec![oifname("eth9")], dport(80)), vec![write.clone()]),
                )],
            )]),
        );
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{write:?}: {found:?}"
        );
        assert!(
            found.iter().any(|finding| finding
                .detail
                .contains("before ManyFW's OUTPUT chain decides it")),
            "{found:?}"
        );
    }
}

/// #65 stage-3 audit, item 4: the owner's conntrack scope restricts what an
/// allow is analysed for, not a deny: an untracked packet reaches a deny's
/// rules (only established and related ones are accepted first), so a port
/// rewrite guarded by `ct state untracked` before the deny bypasses it.
#[test]
fn deny_walks_start_from_every_conntrack_state() {
    let untracked = m(Condition::ConntrackState {
        negated: false,
        states: vec![ConntrackState::Untracked],
    });
    let mut udp = output_rule(Action::Deny, "203.0.113.0/24", 53, &[]);
    if let PlanOperation::EnsureRule { protocol, .. } = &mut udp {
        *protocol = Protocol::Udp;
    }
    let rewrite = vec![rule(
        1,
        with(
            with(vec![untracked.clone()], udp_dport(53)),
            vec![s(Statement::Rewrite {
                field: RewriteField::DestinationPort,
                address: None,
                port: Some(5353),
                detail: "udp dport set 5353".into(),
            })],
        ),
    )];
    let found = analyze_deny_bypasses(
        &[udp.clone()],
        &ruleset(vec![base("ct", Hook::Output, -190, rewrite.clone())]),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
    // An allow keeps the owner's scope: the same rewrite meets none of the
    // connections it admits.
    let mut allow = udp;
    if let PlanOperation::EnsureRule { action, .. } = &mut allow {
        *action = Action::Allow;
    }
    assert!(analysed(allow, vec![base("ct", Hook::Output, -190, rewrite)]).is_empty());
    // The FORWARD deny's walk too: an untracked-only redirect on PREROUTING
    // after conntrack.
    let found = analyze_deny_bypasses(
        &[super::forward_deny()],
        &ruleset(vec![base(
            "ct",
            Hook::Prerouting,
            -190,
            vec![rule(
                1,
                with(
                    with(vec![untracked], dport(80)),
                    vec![super::redirect(3128)],
                ),
            )],
        )]),
    );
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_translation_bypass"]),
        "{found:?}"
    );
}

/// #65 stage-3 audit, item 9: an IPv6 `host:self` allow is emitted without a
/// source predicate, so it also admits packets sent from `::` (duplicate
/// address detection), which this host does not hold as an address: a drop
/// of them is a conflict.
#[test]
fn an_ipv6_host_self_allow_is_analysed_for_the_unspecified_source() {
    let mut allow = output_rule(Action::Allow, "203.0.113.0/24", 443, &[]);
    if let PlanOperation::EnsureRule {
        family,
        destination,
        destination_subnets,
        managed_resource,
        ..
    } = &mut allow
    {
        let network: ipnet::IpNet = "2001:db8:1::/64".parse().unwrap();
        *family = AddressFamily::Ipv6;
        *destination = crate::Selector::Cidr(network);
        **destination_subnets = vec![network];
        *managed_resource = Some("manyfw-output-v6".into());
    }
    let unspecified = m(Condition::SourceAddress {
        negated: false,
        networks: vec!["::/128".parse().unwrap()],
    });
    let mut chain = base(
        "c",
        Hook::Output,
        0,
        vec![rule(1, with(vec![unspecified], drop_items(443)))],
    );
    chain.family = "ip6".into();
    let mut rules = ruleset(vec![chain]);
    rules.local_sources = Some(
        ["2001:db8::10/128"]
            .into_iter()
            .map(|network| network.parse().unwrap())
            .collect(),
    );
    let found = analyze_allows(&[allow], &rules);
    assert_eq!(
        codes(&found),
        BTreeSet::from(["foreign_drop_conflict"]),
        "{found:?}"
    );
}

fn udp_dport(port: u16) -> Vec<RuleItem> {
    let mut items = dport(port);
    items[0] = m(Condition::Protocol {
        negated: false,
        protocols: vec!["udp".into()],
    });
    items
}

fn dnat_port(address: &str, port: u16) -> RuleItem {
    s(Statement::Translate {
        kind: TranslationKind::Dnat,
        family: None,
        address: Some(address.parse().unwrap()),
        port: Some(port),
        literal: true,
    })
}

/// #65 stage-3 re-audit, item 5: without observed statements no deny's
/// bypass can be ruled out, OUTPUT or FORWARD.
#[test]
fn a_deny_is_refused_without_observed_statements() {
    let mut flat = ruleset(Vec::new());
    flat.statements_observed = false;
    for deny in [
        output_rule(Action::Deny, "203.0.113.0/24", 80, &[]),
        super::forward_deny(),
    ] {
        let found = analyze_deny_bypasses(&[deny], &flat);
        assert_eq!(
            codes(&found),
            BTreeSet::from(["foreign_translation_bypass"]),
            "{found:?}"
        );
        assert!(found[0].detail.contains("a flat projection"), "{found:?}");
    }
    assert!(
        analyze_deny_bypasses(
            &[output_rule(Action::Deny, "203.0.113.0/24", 80, &[])],
            &ruleset(Vec::new())
        )
        .is_empty()
    );
}
