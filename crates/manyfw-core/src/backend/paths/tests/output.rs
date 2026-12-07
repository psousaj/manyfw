//! #65 stage 3: the OUTPUT path (OUTPUT then POSTROUTING) of a schema v2
//! `host:` source, decided by ManyFW's output chain at -180.

use super::*;

/// A schema v2 OUTPUT rule from `host:self` to `destination` (tcp `port`),
/// leaving through `interfaces` when given.
fn output_rule(action: Action, destination: &str, port: u16, interfaces: &[&str]) -> PlanOperation {
    let destination: ipnet::IpNet = destination.parse().unwrap();
    PlanOperation::EnsureRule {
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
    // A source this host does not hold, when its local sources are known.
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
    assert!(analysed(output_allow(), chains.clone()).is_empty());
    // Unknown local sources keep every source, and say so.
    let mut unknown = ruleset(chains);
    unknown.local_sources = Some(LocalSources {
        networks: Vec::new(),
        unknown: vec![(AddressFamily::Ipv4, "test reason".into())],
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
            vec![rule(2, with(dport(80), vec![dnat_to("203.0.113.9")]))],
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
