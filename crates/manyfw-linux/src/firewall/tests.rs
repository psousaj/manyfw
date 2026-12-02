use super::*;
use std::collections::BTreeMap;

fn native_nft_dnat_fixture() -> (
    DockerNatMapping,
    serde_json::Value,
    std::collections::BTreeSet<String>,
) {
    let mapping = DockerNatMapping {
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
    };
    let document = serde_json::json!({
        "nftables": [{
            "chain": {
                "family": "ip",
                "table": "docker-bridges",
                "name": "nat-prerouting-and-output",
                "type": "nat",
                "hook": "prerouting",
                "prio": -100
            }
        }, {
            "rule": {
                "family": "ip",
                "table": "docker-bridges",
                "chain": "nat-prerouting-and-output",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                        "right": "198.18.51.1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": 18080
                    }},
                    {"dnat": {"addr": "172.18.0.2", "port": 8080}}
                ]
            }
        }]
    });
    let no_interfaces = std::collections::BTreeSet::new();
    (mapping, document, no_interfaces)
}

#[test]
fn native_nft_dnat_matches_the_complete_publication_tuple() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    assert!(nft_json_docker_dnat(&document, &mapping, &no_interfaces).is_some());
}

#[test]
fn native_nft_dnat_rejects_inactive_nat_hook() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut inactive = document.clone();
    inactive["nftables"][0]["chain"]["hook"] = serde_json::json!("output");
    assert!(nft_json_docker_dnat(&inactive, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_wrong_dnat_target() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut wrong_target = document.clone();
    wrong_target["nftables"][1]["rule"]["expr"][2]["dnat"]["addr"] =
        serde_json::json!("172.18.0.3");
    assert!(nft_json_docker_dnat(&wrong_target, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_wrong_protocol() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut wrong_protocol = document.clone();
    wrong_protocol["nftables"][1]["rule"]["expr"][1]["match"]["left"]["payload"]["protocol"] =
        serde_json::json!("udp");
    assert!(nft_json_docker_dnat(&wrong_protocol, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_earlier_shadowing_rule() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut shadowed_nft_rule = document.clone();
    shadowed_nft_rule["nftables"]
        .as_array_mut()
        .unwrap()
        .insert(
            1,
            serde_json::json!({"rule": {
                "family": "ip", "table": "docker-bridges",
                "chain": "nat-prerouting-and-output",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": 18080
                    }},
                    {"counter": {"packets": 0, "bytes": 0}},
                    {"drop": null}
                ]
            }}),
        );
    assert!(nft_json_docker_dnat(&shadowed_nft_rule, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_allows_provably_disjoint_earlier_publications() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    // A second publication on another port earlier in the chain is
    // provably disjoint and must not block this one.
    let second_publication = |port: u64, protocol: &str| {
        let mut document = document.clone();
        document["nftables"].as_array_mut().unwrap().insert(
            1,
            serde_json::json!({"rule": {
                "family": "ip", "table": "docker-bridges",
                "chain": "nat-prerouting-and-output",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                        "right": "198.18.51.1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": protocol, "field": "dport"}},
                        "right": port
                    }},
                    {"counter": {"packets": 0, "bytes": 0}},
                    {"dnat": {"addr": "172.18.0.9", "port": 8080}}
                ]
            }}),
        );
        document
    };
    assert!(
        nft_json_docker_dnat(&second_publication(18081, "tcp"), &mapping, &no_interfaces).is_some()
    );
    assert!(
        nft_json_docker_dnat(&second_publication(18080, "udp"), &mapping, &no_interfaces).is_some()
    );
    assert!(
        nft_json_docker_dnat(&second_publication(18080, "tcp"), &mapping, &no_interfaces).is_none()
    );
    let mut statement_first = second_publication(18081, "tcp");
    statement_first["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(0, serde_json::json!({"accept": null}));
    assert!(nft_json_docker_dnat(&statement_first, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_unsupported_predecessor_predicates() {
    let (mapping, mut document, interfaces) = native_nft_dnat_fixture();
    let mut predecessor = document["nftables"][1].clone();
    predecessor["rule"]["expr"][1]["match"]["right"] = serde_json::json!(18081);
    predecessor["rule"]["expr"][2]["dnat"]["addr"] = serde_json::json!("172.18.0.9");
    predecessor["rule"]["expr"].as_array_mut().unwrap().insert(
        0,
        serde_json::json!({"match":{"op":"!=","left":{"meta":{"key":"mark"}},"right":1}}),
    );
    document["nftables"]
        .as_array_mut()
        .unwrap()
        .insert(1, predecessor);
    assert!(nft_json_docker_dnat(&document, &mapping, &interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_contradictory_destination() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut contradictory_destination = document.clone();
    contradictory_destination["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            serde_json::json!({"match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                "right": "198.18.51.2"
            }}),
        );
    assert!(nft_json_docker_dnat(&contradictory_destination, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_contradictory_target() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut contradictory_target = document.clone();
    contradictory_target["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(
            2,
            serde_json::json!({"dnat": {"addr": "172.18.0.3", "port": 8080}}),
        );
    assert!(nft_json_docker_dnat(&contradictory_target, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_unsupported_predicate() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut unsupported_predicate = document.clone();
    unsupported_predicate["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            serde_json::json!({"match": {
                "op": "==",
                "left": {"meta": {"key": "iifname"}},
                "right": "eth0"
            }}),
        );
    assert!(nft_json_docker_dnat(&unsupported_predicate, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_interface_exclusion_requires_known_ingress() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut interface_exclusion = document.clone();
    interface_exclusion["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            serde_json::json!({"match": {
                "op": "!=",
                "left": {"meta": {"key": "iifname"}},
                "right": "br-docker"
            }}),
        );
    assert!(nft_json_docker_dnat(&interface_exclusion, &mapping, &no_interfaces).is_none());
    assert!(
        nft_json_docker_dnat(
            &interface_exclusion,
            &mapping,
            &std::collections::BTreeSet::from(["eth0".to_owned()])
        )
        .is_some()
    );
    assert!(
        nft_json_docker_dnat(
            &interface_exclusion,
            &mapping,
            &std::collections::BTreeSet::from(["br-docker".to_owned()])
        )
        .is_none()
    );
    assert!(
        nft_json_docker_dnat(
            &interface_exclusion,
            &mapping,
            &std::collections::BTreeSet::from(["eth0".to_owned(), "br-docker".to_owned()])
        )
        .is_none()
    );
}

#[test]
fn native_nft_dnat_follows_jump_from_hooked_prerouting_chain() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut reachable = document.clone();
    reachable["nftables"][0]["chain"]["hook"] = serde_json::json!("forward");
    reachable["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"chain": {
            "family": "ip", "table": "docker-bridges", "name": "nat-PREROUTING",
            "type": "nat", "hook": "prerouting", "prio": -100
        }}));
    reachable["nftables"].as_array_mut().unwrap().push(serde_json::json!({"rule": {
            "family": "ip", "table": "docker-bridges", "chain": "nat-PREROUTING",
            "expr": [
                {"match": {"op": "==", "left": {"fib": {"result": "type", "flags": ["daddr"]}}, "right": "local"}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"jump": {"target": "nat-prerouting-and-output"}}
            ]
        }}));
    assert!(nft_json_docker_dnat(&reachable, &mapping, &no_interfaces).is_some());
    reachable["nftables"][3]["rule"]["expr"][0]["match"]["right"] = serde_json::json!("unicast");
    assert!(nft_json_docker_dnat(&reachable, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_earlier_prerouting_base_chain_must_not_drop() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut earlier_base_chain = document.clone();
    earlier_base_chain["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"chain": {
            "family": "inet", "table": "raw", "name": "PREROUTING",
            "type": "filter", "hook": "prerouting", "prio": -300, "policy": "accept"
        }}));
    earlier_base_chain["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"rule": {
            "family": "inet", "table": "raw", "chain": "PREROUTING",
            "expr": [
                {"match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                    "right": "172.18.0.2"
                }},
                {"drop": null}
            ]
        }}));
    assert!(nft_json_docker_dnat(&earlier_base_chain, &mapping, &no_interfaces).is_some());
    earlier_base_chain["nftables"][3]["rule"]["expr"][0]["match"]["right"] =
        serde_json::json!("198.18.51.1");
    assert!(nft_json_docker_dnat(&earlier_base_chain, &mapping, &no_interfaces).is_none());
}

#[test]
fn native_nft_dnat_rejects_same_named_cross_family_chain() {
    let (mapping, document, no_interfaces) = native_nft_dnat_fixture();
    let mut same_named_cross_family_chain = document.clone();
    same_named_cross_family_chain["nftables"]
        .as_array_mut()
        .unwrap()
        .insert(
            1,
            serde_json::json!({"chain":{
                "family":"inet","table":"docker-bridges",
                "name":"nat-prerouting-and-output","type":"filter",
                "hook":"prerouting","prio":-200,"policy":"accept"
            }}),
        );
    same_named_cross_family_chain["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"rule":{
            "family":"inet","table":"docker-bridges",
            "chain":"nat-prerouting-and-output",
            "expr":[{"drop":null}]
        }}));
    assert!(
        nft_json_docker_dnat(&same_named_cross_family_chain, &mapping, &no_interfaces).is_none(),
        "an inet chain with the Docker chain's name can still drop IPv4 before DNAT"
    );
}

#[test]
fn native_ipv6_dnat_source_exclusion_must_not_overlap_planned_sources() {
    let mut mapping = DockerNatMapping {
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec!["2001:db8:51::2/128".parse().unwrap()],
        targets: vec!["fd00:51:1::2".parse().unwrap()],
    };
    let document = serde_json::json!({"nftables":[
        {"chain":{
            "family":"ip6","table":"docker-bridges",
            "name":"nat-prerouting-and-output","type":"nat",
            "hook":"prerouting","prio":-100
        }},
        {"rule":{
            "family":"ip6","table":"docker-bridges",
            "chain":"nat-prerouting-and-output",
            "expr":[
                {"match":{
                    "op":"!=",
                    "left":{"payload":{"protocol":"ip6","field":"saddr"}},
                    "right":{"prefix":{"addr":"fe80::","len":10}}
                }},
                {"match":{
                    "op":"==",
                    "left":{"payload":{"protocol":"ip6","field":"daddr"}},
                    "right":"2001:db8:51::1"
                }},
                {"match":{
                    "op":"==",
                    "left":{"payload":{"protocol":"tcp","field":"dport"}},
                    "right":18080
                }},
                {"dnat":{"addr":"fd00:51:1::2","port":8080}}
            ]
        }}
    ]});
    let interfaces = std::collections::BTreeSet::new();
    assert!(nft_json_docker_dnat(&document, &mapping, &interfaces).is_some());

    mapping.source_subnets = vec!["fe80::/64".parse().unwrap()];
    assert!(
        nft_json_docker_dnat(&document, &mapping, &interfaces).is_none(),
        "the excluded IPv6 link-local sources are not part of this verified mapping"
    );

    mapping.source_subnets.clear();
    assert!(
        nft_json_docker_dnat(&document, &mapping, &interfaces).is_none(),
        "source exclusion cannot be proven without planned-source evidence"
    );
}

const IPTABLES_EXACT_DNAT: &str = ":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080";

fn iptables_dnat_fixture() -> (
    DockerNatMapping,
    &'static str,
    std::collections::BTreeSet<String>,
) {
    let mapping = DockerNatMapping {
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
    };
    let interfaces = std::collections::BTreeSet::from(["eth0".to_owned()]);
    (mapping, IPTABLES_EXACT_DNAT, interfaces)
}

fn iptables_dnat_with_earlier_rule(exact: &str, rule: &str) -> String {
    exact.replace(
        "\n-A DOCKER -d 198.18.51.1/32",
        &format!("\n{rule}\n-A DOCKER -d 198.18.51.1/32"),
    )
}

#[test]
fn iptables_nft_dnat_verification_accepts_the_exact_host_target_and_port() {
    let (mapping, exact, interfaces) = iptables_dnat_fixture();
    assert!(iptables_save_docker_dnat(exact, &mapping, true, &interfaces).is_some());
}

#[test]
fn iptables_nft_dnat_verification_ignores_earlier_publications_that_are_provably_disjoint() {
    let (mapping, exact, interfaces) = iptables_dnat_fixture();
    // Earlier publications on another port, protocol, or host address are
    // provably disjoint; anything not fully understood still shadows.
    for disjoint in [
        "-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18081 -j DNAT --to-destination 172.18.0.9:8080",
        "-A DOCKER -d 198.18.51.1/32 ! -i br-test -p udp -m udp --dport 18080 -j DNAT --to-destination 172.18.0.9:8080",
        "-A DOCKER -d 198.18.51.7/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.9:8080",
    ] {
        assert!(
            iptables_save_docker_dnat(
                &iptables_dnat_with_earlier_rule(exact, disjoint),
                &mapping,
                true,
                &interfaces
            )
            .is_some(),
            "{disjoint}"
        );
    }
}

#[test]
fn iptables_nft_dnat_verification_rejects_earlier_rules_that_may_shadow_the_publication() {
    let (mapping, exact, interfaces) = iptables_dnat_fixture();
    for shadowing in [
        "-A DOCKER ! -d 198.18.51.7/32 -j RETURN",
        "-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.9:8080",
        "-A DOCKER -i br-test -j RETURN",
        "-A DOCKER -p tcp -m comment --comment x --dport 18081 -j DROP",
    ] {
        assert!(
            iptables_save_docker_dnat(
                &iptables_dnat_with_earlier_rule(exact, shadowing),
                &mapping,
                true,
                &interfaces
            )
            .is_none(),
            "{shadowing}"
        );
    }
}

#[test]
fn iptables_nft_dnat_verification_rejects_unknown_or_bridge_only_interface_sets() {
    let (mapping, exact, _) = iptables_dnat_fixture();
    assert!(
        iptables_save_docker_dnat(exact, &mapping, true, &std::collections::BTreeSet::new())
            .is_none(),
        "empty interface set"
    );
    assert!(
        iptables_save_docker_dnat(
            exact,
            &mapping,
            true,
            &std::collections::BTreeSet::from(["br-test".to_owned()])
        )
        .is_none(),
        "only the excluded bridge interface"
    );
}

#[test]
fn iptables_nft_dnat_verification_rejects_mismatched_rule_predicates() {
    let (mapping, exact, interfaces) = iptables_dnat_fixture();
    let cases = [
        (
            "source predicate instead of interface exclusion",
            exact.replace("! -i br-test", "-s 192.0.2.1"),
        ),
        (
            "second destination predicate",
            exact.replace("198.18.51.1/32 !", "198.18.51.1/32 -d 198.18.51.2/32 !"),
        ),
        (
            "duplicate dport",
            exact.replace("--dport 18080", "--dport 18081 --dport 18080"),
        ),
        (
            "duplicate to-destination",
            exact.replace(
                "--to-destination 172.18.0.2:8080",
                "--to-destination 172.18.0.3:8080 --to-destination 172.18.0.2:8080",
            ),
        ),
        (
            "wider host address range",
            exact.replace("198.18.51.1/32", "198.18.51.0/24"),
        ),
        (
            "wrong target address",
            exact.replace("172.18.0.2:8080", "172.18.0.3:8080"),
        ),
        (
            "wrong host port",
            exact.replace("--dport 18080", "--dport 18081"),
        ),
        (
            "other chain than DOCKER",
            exact.replace("-A DOCKER", "-A OTHER"),
        ),
    ];
    for (label, rules) in cases {
        assert!(
            iptables_save_docker_dnat(&rules, &mapping, true, &interfaces).is_none(),
            "{label}"
        );
    }
}

#[test]
fn iptables_nft_dnat_verification_rejects_inactive_or_shadowed_docker_jump() {
    let (mapping, exact, interfaces) = iptables_dnat_fixture();
    let inactive = exact.replace(
        "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
        "-A PREROUTING -j RETURN",
    );
    assert!(iptables_save_docker_dnat(&inactive, &mapping, true, &interfaces).is_none());
    let shadowed = exact.replace(
        "-A PREROUTING -m addrtype",
        "-A PREROUTING -j RETURN\n-A PREROUTING -m addrtype",
    );
    assert!(iptables_save_docker_dnat(&shadowed, &mapping, true, &interfaces).is_none());
    let shadowed_docker_rule = exact.replace("-A DOCKER -d", "-A DOCKER -j RETURN\n-A DOCKER -d");
    assert!(
        iptables_save_docker_dnat(&shadowed_docker_rule, &mapping, true, &interfaces).is_none()
    );
    let wrong_path_predicate = exact.replace("-m addrtype --dst-type LOCAL", "-d 192.0.2.10/32");
    assert!(
        iptables_save_docker_dnat(&wrong_path_predicate, &mapping, true, &interfaces).is_none()
    );
}

#[test]
fn iptables_nft_ipv6_dnat_target_is_parsed_without_address_ambiguity() {
    let mapping = DockerNatMapping {
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec!["2001:db8:51::2/128".parse().unwrap()],
        targets: vec!["fd00:51:1::2".parse().unwrap()],
    };
    let exact = ":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -j DOCKER\n-A DOCKER ! -s fe80::/10 -d 2001:db8:51::1/128 -p tcp -m tcp --dport 18080 -j DNAT --to-destination [fd00:51:1::2]:8080";
    assert!(
        iptables_save_docker_dnat(exact, &mapping, true, &std::collections::BTreeSet::new())
            .is_some()
    );
    let mut overlapping_source = mapping.clone();
    overlapping_source.source_subnets = vec!["fe80::/64".parse().unwrap()];
    assert!(
        iptables_save_docker_dnat(
            exact,
            &overlapping_source,
            true,
            &std::collections::BTreeSet::new(),
        )
        .is_none(),
        "a source range excluded by Docker's rule is not verified as published"
    );
}

#[test]
fn live_dnat_verifier_uses_read_only_adapter_and_falls_back_to_iptables_save() {
    let mapping = DockerNatMapping {
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
    };
    let runner = FixtureRunner(BTreeMap::from([
            ("nft", Ok(br#"{"nftables":[]}"#.to_vec())),
            (
                "iptables-save",
                Ok(b":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -j DOCKER\n-A DOCKER -d 198.18.51.1/32 -p tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080\n".to_vec()),
            ),
            ("ip", Ok(br#"[{"type":"local","dst":"198.18.51.1"}]"#.to_vec())),
        ]));
    assert!(matches!(
        verify_docker_nat_mapping_with(&mapping, &runner).unwrap(),
        Some(DockerNatEvidence::IptablesSaveRules { .. })
    ));

    let unavailable = FixtureRunner(BTreeMap::from([(
        "nft",
        Err(FirewallObservationError::PermissionDenied),
    )]));
    assert_eq!(
        verify_docker_nat_mapping_with(&mapping, &unavailable).unwrap_err(),
        FirewallObservationError::PermissionDenied
    );
}

#[test]
fn live_dnat_verifier_rejects_a_partial_multi_target_mapping() {
    let mapping = DockerNatMapping {
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap(), "172.18.0.3".parse().unwrap()],
    };
    let nft_document = br#"{"nftables":[{"chain":{"family":"ip","table":"docker-bridges","name":"nat-prerouting-and-output","type":"nat","hook":"prerouting","prio":-100}},{"rule":{"family":"ip","table":"docker-bridges","chain":"nat-prerouting-and-output","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"198.18.51.1"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},{"dnat":{"addr":"172.18.0.2","port":8080}}]}}]}"#;
    let runner = FixtureRunner(BTreeMap::from([
        ("nft", Ok(nft_document.to_vec())),
        (
            "iptables-save",
            Ok(b":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\nCOMMIT\n".to_vec()),
        ),
        ("ip", Ok(b"[]".to_vec())),
    ]));
    let nft_document: serde_json::Value = serde_json::from_slice(nft_document).unwrap();
    assert!(
        nft_json_docker_dnat(&nft_document, &mapping, &std::collections::BTreeSet::new(),)
            .is_some(),
        "the fixture must contain one matching target"
    );
    assert_eq!(
        verify_docker_nat_mapping_with(&mapping, &runner).unwrap(),
        None
    );
}

#[test]
fn live_dnat_verifier_refuses_mixed_nat_even_if_either_backend_matches() {
    let (mapping, native, _) = native_nft_dnat_fixture();
    let iptables = b"*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -j DOCKER\n-A DOCKER -d 198.18.51.1/32 -p tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080\nCOMMIT\n";
    let mut wrong_native = native.clone();
    wrong_native["nftables"][1]["rule"]["expr"][2]["dnat"]["addr"] =
        serde_json::json!("172.18.0.9");
    let mut earlier_native = wrong_native.clone();
    earlier_native["nftables"][0]["chain"]["table"] = serde_json::json!("foreign-nat");
    earlier_native["nftables"][0]["chain"]["prio"] = serde_json::json!(-110);
    earlier_native["nftables"][1]["rule"]["table"] = serde_json::json!("foreign-nat");
    let runner_for = |document: &serde_json::Value, xtables: &[u8]| {
        FixtureRunner(BTreeMap::from([
            ("nft", Ok(serde_json::to_vec(document).unwrap())),
            ("iptables-save", Ok(xtables.to_vec())),
            (
                "ip",
                Ok(br#"[{"type":"local","dst":"198.18.51.1"}]"#.to_vec()),
            ),
        ]))
    };
    for document in [&wrong_native, &native, &earlier_native] {
        assert_eq!(
            verify_docker_nat_mapping_with(&mapping, &runner_for(document, iptables)).unwrap(),
            None
        );
    }
    assert!(matches!(
        verify_docker_nat_mapping_with(
            &mapping,
            &runner_for(&native, b"*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"),
        )
        .unwrap(),
        Some(DockerNatEvidence::NftRules(_))
    ));
    // xtables filter leftovers (e.g. after switching Docker to native
    // nftables) cannot reorder DNAT and must not block native certification.
    assert!(matches!(
        verify_docker_nat_mapping_with(
            &mapping,
            &runner_for(
                &native,
                b"*filter\n:FORWARD DROP [0:0]\n:DOCKER-USER - [0:0]\n-A FORWARD -j DOCKER-USER\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
            ),
        )
        .unwrap(),
        Some(DockerNatEvidence::NftRules(_))
    ));
}

#[test]
fn native_dnat_ingress_predicate_requires_a_matching_non_loopback_host_interface() {
    let mapping = DockerNatMapping {
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
    };
    let runner = FixtureRunner(BTreeMap::from([(
            "ip",
            Ok(br#"[{"ifname":"lo","addr_info":[{"local":"198.18.51.1"}]},{"ifname":"br-docker","addr_info":[{"local":"198.18.51.2"}]},{"ifname":"eth0","addr_info":[{"local":"198.18.51.1"}]}]"#.to_vec()),
        )]));
    assert_eq!(
        docker_ingress_interfaces(&mapping, &runner).unwrap(),
        std::collections::BTreeSet::from(["eth0".to_owned()])
    );
}

struct FixtureRunner(BTreeMap<&'static str, Result<Vec<u8>, FirewallObservationError>>);
impl ReadOnlyRunner for FixtureRunner {
    fn run(&self, program: &'static str, _: &[&str]) -> Result<Vec<u8>, FirewallObservationError> {
        self.0
            .get(program)
            .cloned()
            .unwrap_or(Err(FirewallObservationError::Unavailable { program }))
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        self.0
            .get("/proc/sys/kernel/osrelease")
            .cloned()
            .unwrap_or({
                Err(FirewallObservationError::Unavailable {
                    program: "/proc/sys/kernel/osrelease",
                })
            })
            .map(|release| String::from_utf8_lossy(&release).trim().to_string())
    }
}

struct VersionRunner {
    hook: &'static str,
    fail_ipv6: bool,
}
impl ReadOnlyRunner for VersionRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        let output = match (program, args.first().copied()) {
                ("nft", Some("-j")) => format!(r#"{{"nftables":[{{"chain":{{"family":"ip","table":"filter","name":"input","hook":"{}","prio":0}}}}]}}"#, self.hook).into_bytes(),
                ("nft", Some("--version")) => b"nftables v1.1.3".to_vec(),
                ("iptables-save", _) => b"# generated\n:INPUT ACCEPT [0:0]\nCOMMIT\n".to_vec(),
                ("ip6tables-save", _) if self.fail_ipv6 => return Err(FirewallObservationError::PermissionDenied),
                ("ip6tables-save", _) => b"# generated\n:INPUT ACCEPT [0:0]\nCOMMIT\n".to_vec(),
                ("iptables", _) => b"iptables v1.8.11".to_vec(),
                ("ip6tables", _) => b"ip6tables v1.8.11".to_vec(),
                _ => return Err(FirewallObservationError::Unavailable { program }),
            };
        Ok(output)
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        Ok("6.8.0-test".into())
    }
}

struct LegacyRunner {
    legacy_tables: Vec<String>,
    legacy_ipv6_tables: Vec<String>,
    legacy_read_fails: bool,
    legacy_malformed: bool,
}

impl ReadOnlyRunner for LegacyRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        match program {
                "nft" if args == ["-j", "list", "ruleset"] => {
                    Ok(br#"{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0}}]}"#.to_vec())
                }
                "nft" if args == ["--version"] => Ok(b"nftables v1.1.3".to_vec()),
                "iptables" | "ip6tables" if args == ["--version"] => {
                    Ok(b"iptables v1.8.11".to_vec())
                }
                "iptables-save" | "ip6tables-save" if args == ["-c"] => {
                    Ok(b"# generated\n:INPUT ACCEPT [0:0]\nCOMMIT\n".to_vec())
                }
                "iptables-legacy-save" | "ip6tables-legacy-save"
                    if args == ["-c"] && self.legacy_read_fails =>
                {
                    Err(FirewallObservationError::PermissionDenied)
                }
                "iptables-legacy-save" | "ip6tables-legacy-save"
                    if args == ["-c"] && self.legacy_malformed =>
                {
                    Ok(b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\n".to_vec())
                }
                "iptables-legacy-save" if args == ["-c"] => Ok(
                    b"# generated\n*filter\n:INPUT ACCEPT [0:0]\n[1:60] -A INPUT -p tcp --dport 443 -j DROP\nCOMMIT\n"
                        .to_vec(),
                ),
                "ip6tables-legacy-save" if args == ["-c"] => Ok(
                    b"# generated\n*filter\n:INPUT ACCEPT [0:0]\n[1:60] -A INPUT -p tcp -m tcp --dport 443 -j DROP\nCOMMIT\n"
                        .to_vec(),
                ),
                _ => Err(FirewallObservationError::Unavailable { program }),
            }
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        Ok("6.8.0-test".into())
    }

    fn legacy_table_names(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        Ok(Some(match family {
            AddressFamily::Ipv4 => self.legacy_tables.clone(),
            AddressFamily::Ipv6 => self.legacy_ipv6_tables.clone(),
        }))
    }
}

#[test]
fn nftables_observation_keeps_unlabelled_ownership_unknown_and_reads_hook_priority() {
    let data = br#"{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}},{"chain":{"family":"inet","table":"filter","name":"forward","type":"filter","hook":"forward","prio":10,"policy":"accept"}}]}"#;
    let value = parse_nftables(data).unwrap();
    assert_eq!(value.hooks.len(), 2);
    assert_eq!(value.hooks[0].priority, Some(0));
    assert_eq!(value.mode, BackendMode::Unknown);
    assert_eq!(value.resources[0].ownership, Ownership::Unknown);
    assert_eq!(value.resources.len(), 4);
}

#[test]
fn nftables_postrouting_hook_is_recognized() {
    let data = br#"{"nftables":[{"chain":{"family":"inet","table":"filter","name":"postrouting","type":"filter","hook":"postrouting","prio":100,"policy":"accept"}}]}"#;

    let value = parse_nftables(data).unwrap();

    assert_eq!(value.hooks.len(), 1);
    assert_eq!(value.hooks[0].hook, Hook::Postrouting);
    assert_eq!(value.hooks[0].priority, Some(100));
    assert!(
        !value
            .limitations
            .iter()
            .any(|limitation| limitation.contains("unrecognized nftables hook"))
    );
}

#[test]
fn nft_rule_observation_parses_supported_drop_predicates_and_preserves_unknowns() {
    let data = br#"{"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":9,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"192.0.2.0","len":24}}}},
                {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
                {"counter":{}},{"drop":null}
            ]}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":10,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":7}},{"drop":null}
            ]}},
            {"rule":{"family":"inet","table":"manyfw","chain":"input","handle":11,"expr":[{"drop":null}]}}
        ]}"#;
    assert!(
        serde_json::from_slice::<serde_json::Value>(data).is_ok(),
        "{:?}",
        serde_json::from_slice::<serde_json::Value>(data)
    );
    let rules = parse_nft_rule_observations(data).unwrap();
    assert_eq!(rules.len(), 2);
    let exact = &rules[0];
    assert_eq!(exact.family, AddressFamily::Ipv4);
    assert_eq!(exact.table, "filter");
    assert_eq!(exact.chain, "INPUT");
    assert_eq!(exact.hook, Hook::Input);
    assert_eq!(exact.priority, Some(0));
    assert_eq!(exact.handle, Some(9));
    assert_eq!(exact.owner, Ownership::Unknown);
    assert_eq!(exact.verdict, ObservedRuleVerdict::Drop);
    assert_eq!(exact.source_subnets, vec!["192.0.2.0/24".parse().unwrap()]);
    assert_eq!(exact.protocol, Some(Protocol::Tcp));
    assert_eq!(
        exact.destination_ports,
        vec![PortRange {
            start: 443,
            end: 443
        }]
    );
    assert_eq!(exact.input_interfaces, vec!["eth0"]);
    assert!(exact.analyzable);
    assert!(!rules[1].analyzable);
}

#[test]
fn nft_rule_uses_the_first_terminal_verdict() {
    let rules = parse_nft_rule_observations(
            br#"{"nftables":[
                {"chain":{"family":"ip","table":"filter","name":"input","hook":"input","prio":0}},
                {"rule":{"family":"ip","table":"filter","chain":"input","handle":1,"expr":[{"drop":null},{"accept":null}]}},
                {"rule":{"family":"ip","table":"filter","chain":"input","handle":2,"expr":[{"accept":null},{"drop":null}]}}
            ]}"#,
        )
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].handle, Some(1));
    assert_eq!(rules[0].verdict, ObservedRuleVerdict::Drop);
}

#[test]
fn nft_rules_with_missing_identity_are_kept_as_unknown_candidates() {
    let rules = parse_nft_rule_observations(
        br#"{"nftables":[
                {"rule":{"family":"ip","table":"filter","handle":1,"expr":[{"drop":null}]}},
                {"rule":{"handle":2,"expr":[{"drop":null}]}}
            ]}"#,
    )
    .unwrap();
    assert_eq!(rules.len(), 3);
    assert!(rules.iter().all(|rule| {
        rule.hook == Hook::Unknown
            && rule.verdict == ObservedRuleVerdict::Unknown
            && rule.owner == Ownership::Unknown
            && !rule.analyzable
    }));
    assert!(rules.iter().any(|rule| rule.family == AddressFamily::Ipv4));
    assert!(rules.iter().any(|rule| rule.family == AddressFamily::Ipv6));
}

#[test]
fn unsupported_nft_family_rules_are_kept_as_unknown_candidates() {
    let rules = parse_nft_rule_observations(
            br#"{"nftables":[
                {"chain":{"family":"netdev","table":"ingress","name":"input","hook":"ingress","prio":-500}},
                {"rule":{"family":"netdev","table":"ingress","chain":"input","handle":3,"expr":[{"drop":null}]}}
            ]}"#,
        )
        .unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| {
        rule.hook == Hook::Unknown
            && rule.verdict == ObservedRuleVerdict::Unknown
            && rule.owner == Ownership::Unknown
            && !rule.analyzable
            && rule.table == "ingress"
            && rule.chain == "input"
    }));
    assert!(rules.iter().any(|rule| rule.family == AddressFamily::Ipv4));
    assert!(rules.iter().any(|rule| rule.family == AddressFamily::Ipv6));
}

#[test]
fn nft_drop_base_chain_policy_is_observed_as_a_policy_drop() {
    let data = br#"{"nftables":[{"chain":{"family":"inet","table":"security","name":"input","type":"filter","hook":"input","prio":5,"policy":"drop"}}]}"#;
    let rules = parse_nft_rule_observations(data).unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| {
        rule.verdict == ObservedRuleVerdict::PolicyDrop
            && rule.hook == Hook::Input
            && rule.priority == Some(5)
            && rule.analyzable
    }));
}

#[test]
fn interface_prefixes_are_not_normalized_as_exact_interface_names() {
    let nft_rules = parse_nft_rule_observations(
        br#"{"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"input","hook":"input","prio":0}},
        {"rule":{"family":"ip","table":"filter","chain":"input","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth*"}},
            {"drop":null}
        ]}}
    ]}"#,
    )
    .unwrap();
    let legacy_rules = parse_iptables_legacy(
        b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -i eth+ -j DROP\nCOMMIT\n",
        AddressFamily::Ipv4,
        &["filter".into()],
    )
    .unwrap();
    for rules in [nft_rules, legacy_rules] {
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].verdict, ObservedRuleVerdict::Drop);
        assert!(!rules[0].analyzable);
        assert!(rules[0].input_interfaces.is_empty());
    }
}

#[test]
fn postrouting_masquerade_is_not_misclassified_as_a_possible_drop() {
    let data = br#"{"nftables":[
            {"chain":{"family":"ip","table":"nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},
            {"rule":{"family":"ip","table":"nat","chain":"post","handle":2,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"192.0.2.0","len":24}}}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"198.51.100.0","len":24}}}},
                {"counter":{}},{"masquerade":null}
            ]}}
        ]}"#;
    let rules = parse_nft_rule_observations(data).unwrap();
    assert!(rules.is_empty());
}

#[test]
fn drop_policy_without_a_recognized_hook_is_preserved_as_unknown() {
    let rules = parse_nft_rule_observations(
            br#"{"nftables":[
                {"chain":{"family":"ip","table":"filter","name":"no-hook","policy":"drop"}},
                {"chain":{"family":"ip","table":"filter","name":"bad-hook","hook":"mystery","prio":3,"policy":"drop"}}
            ]}"#,
        )
        .unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| {
        rule.hook == Hook::Unknown
            && rule.verdict == ObservedRuleVerdict::PolicyDrop
            && !rule.analyzable
    }));
}

#[test]
fn unknown_terminal_expression_and_missing_expression_remain_possible_drops() {
    let rules = parse_nft_rule_observations(
            br#"{"nftables":[
                {"chain":{"family":"ip","table":"filter","name":"input","hook":"input","prio":0}},
                {"rule":{"family":"ip","table":"filter","chain":"input","handle":1,"expr":[{"vmap":{"key":{"meta":{"key":"l4proto"}},"data":{"set":[{"elem":{"val":"tcp","stmt":{"drop":null}}}]}}}]}},
                {"rule":{"family":"ip","table":"filter","chain":"input","handle":2}}
            ]}"#,
        )
        .unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|rule| {
        rule.verdict == ObservedRuleVerdict::Unknown && !rule.analyzable && rule.hook == Hook::Input
    }));
}

#[test]
fn docker_user_presence_does_not_prove_mode_or_ownership() {
    let value = parse_iptables(
        b"# generated\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:DOCKER-USER - [0:0]\nCOMMIT\n",
        AddressFamily::Ipv4,
    )
    .unwrap();
    assert_eq!(value.mode, BackendMode::Unknown);
    assert!(
        value
            .resources
            .iter()
            .all(|r| r.ownership == Ownership::Unknown)
    );
    assert!(
        value
            .resources
            .iter()
            .any(|r| r.name == "INPUT" && r.ownership == Ownership::Unknown)
    );
}

#[test]
fn unavailable_managers_produce_incomplete_observation_not_empty_success() {
    let runner = FixtureRunner(BTreeMap::new());
    let observed = observe_with(&runner);
    assert_eq!(observed.complete, CapabilityState::Unknown);
    assert!(observed.observations.is_empty());
    let runtime = observed.nft_runtime.as_ref().unwrap();
    assert_eq!(runtime.nft_binary, CapabilityState::Unsupported);
    assert_eq!(runtime.nf_tables, CapabilityState::Unknown);
    assert_eq!(observed.limitations.len(), 2);
    assert!(
        observed.family_limitations[&(BackendKind::Iptables, AddressFamily::Ipv4)]
            .iter()
            .any(|value| value.contains("unavailable"))
    );
    assert!(
        observed.family_limitations[&(BackendKind::Iptables, AddressFamily::Ipv6)]
            .iter()
            .any(|value| value.contains("unavailable"))
    );
}

#[test]
fn permission_failures_are_reported_as_unknown_not_empty_rulesets() {
    let runner = FixtureRunner(BTreeMap::from([
        ("nft", Err(FirewallObservationError::PermissionDenied)),
        (
            "iptables-save",
            Err(FirewallObservationError::PermissionDenied),
        ),
        (
            "ip6tables-save",
            Err(FirewallObservationError::PermissionDenied),
        ),
    ]));
    let observed = observe_with(&runner);
    assert_eq!(observed.complete, CapabilityState::Unknown);
    assert!(observed.observations.is_empty());
    assert!(
        observed
            .limitations
            .iter()
            .any(|value| value.contains("permission denied"))
    );
}

#[test]
fn simultaneous_nftables_and_iptables_are_preserved_in_stable_order() {
    let observed = observe_with(&VersionRunner {
        hook: "input",
        fail_ipv6: false,
    });
    assert_eq!(observed.observations.len(), 2);
    assert_eq!(observed.observations[0].backend, BackendKind::Nftables);
    assert_eq!(observed.observations[1].backend, BackendKind::Iptables);
    assert_eq!(observed.complete, CapabilityState::Supported);
    let runtime = observed.nft_runtime.unwrap();
    assert_eq!(runtime.nf_tables, CapabilityState::Supported);
    assert_eq!(runtime.nft_binary, CapabilityState::Supported);
    assert_eq!(runtime.nft_version.as_deref(), Some("v1.1.3"));
    assert!(runtime.kernel_version.is_some());
}

#[test]
fn one_failed_ip_family_preserves_other_family_coverage() {
    let observed = observe_with(&VersionRunner {
        hook: "input",
        fail_ipv6: true,
    });
    assert_eq!(observed.complete, CapabilityState::Supported);
    let iptables = observed
        .observations
        .iter()
        .find(|value| value.backend == BackendKind::Iptables)
        .unwrap();
    assert!(
        iptables
            .resources
            .iter()
            .any(|value| value.family == AddressFamily::Ipv4)
    );
    assert_eq!(
        observed.family_completeness[&(BackendKind::Iptables, AddressFamily::Ipv4)],
        CapabilityState::Supported
    );
    assert_eq!(
        observed.family_completeness[&(BackendKind::Iptables, AddressFamily::Ipv6)],
        CapabilityState::Unknown
    );
    assert!(
        !observed
            .limitations
            .iter()
            .any(|value| value.contains("permission denied"))
    );
    assert!(
        observed.family_limitations[&(BackendKind::Iptables, AddressFamily::Ipv6)]
            .iter()
            .any(|value| value.contains("permission denied"))
    );
    assert!(
        !iptables
            .resources
            .iter()
            .any(|value| value.family == AddressFamily::Ipv6)
    );
}

#[test]
fn unrecognized_nft_hook_marks_the_observation_incomplete() {
    let observed = observe_with(&VersionRunner {
        hook: "ingress",
        fail_ipv6: false,
    });
    assert_eq!(observed.complete, CapabilityState::Supported);
    assert!(
        observed
            .observations
            .iter()
            .find(|value| value.backend == BackendKind::Nftables)
            .unwrap()
            .hooks
            .iter()
            .any(|hook| hook.hook == Hook::Unknown)
    );
    assert!(
        observed
            .limitations
            .iter()
            .any(|value| value.contains("unrecognized nftables hook"))
    );
}

#[test]
fn comment_only_iptables_dump_is_not_mistaken_for_empty_complete_state() {
    assert!(parse_iptables(b"# generated\n", AddressFamily::Ipv4).is_none());
    assert!(parse_iptables(b"# generated\n:INPUT ACCEPT [0:0]\n", AddressFamily::Ipv4).is_none());
}

#[test]
fn legacy_rules_are_normalized_and_unknown_extensions_remain_possible_conflicts() {
    let rules = parse_iptables_legacy(
            b"# generated by iptables-save v1.8.11\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:USER - [0:0]\n[4:240] -A INPUT -s 192.0.2.0/24 -d 198.51.100.9 -p tcp -m tcp --dport 443 -i eth0 -j DROP\n[0:0] -A INPUT -p tcp -m conntrack --ctstate NEW -j REJECT\n[0:0] -A FORWARD -p udp --dport 5353 -j ACCEPT\n[0:0] -A USER -j DROP\nCOMMIT\n",
            AddressFamily::Ipv4,
            &["filter".into()],
        )
        .unwrap();
    assert_eq!(rules.len(), 4);
    let drop = &rules[0];
    assert_eq!(drop.family, AddressFamily::Ipv4);
    assert_eq!(drop.table, "iptables-legacy/filter");
    assert_eq!(drop.chain, "INPUT");
    assert_eq!(drop.hook, Hook::Input);
    assert_eq!(drop.owner, Ownership::Unknown);
    assert_eq!(drop.verdict, ObservedRuleVerdict::Drop);
    assert_eq!(drop.source_subnets, vec!["192.0.2.0/24".parse().unwrap()]);
    assert_eq!(
        drop.destination_subnets,
        vec!["198.51.100.9/32".parse().unwrap()]
    );
    assert_eq!(drop.protocol, Some(Protocol::Tcp));
    assert_eq!(
        drop.destination_ports,
        vec![PortRange {
            start: 443,
            end: 443
        }]
    );
    assert_eq!(drop.input_interfaces, vec!["eth0"]);
    assert!(drop.analyzable);

    assert_eq!(rules[1].verdict, ObservedRuleVerdict::Reject);
    assert!(!rules[1].analyzable);
    assert_eq!(rules[2].verdict, ObservedRuleVerdict::Accept);
    assert_eq!(rules[3].hook, Hook::Unknown);
    assert_eq!(rules[3].verdict, ObservedRuleVerdict::Drop);
    assert!(!rules[3].analyzable);
}

#[test]
fn quoted_legacy_comment_cannot_invent_predicates() {
    let rules = parse_iptables_legacy(
            b"*filter\n:INPUT ACCEPT [0:0]\n[0:0] -A INPUT -m comment --comment \"label -s 198.51.100.0/24 \\\"q\\\" suffix\" -j DROP\nCOMMIT\n",
            AddressFamily::Ipv4,
            &["filter".into()],
        )
        .unwrap();
    assert_eq!(rules.len(), 1);
    let drop = &rules[0];
    assert_eq!(drop.verdict, ObservedRuleVerdict::Drop);
    assert!(drop.source_subnets.is_empty());
    assert!(drop.destination_subnets.is_empty());
    assert_eq!(drop.protocol, None);
}

#[test]
fn unterminated_legacy_quote_fails_closed() {
    assert!(
            parse_iptables_legacy(
                b"*filter\n:INPUT ACCEPT [0:0]\n[0:0] -A INPUT -m comment --comment \"open -j DROP\nCOMMIT\n",
                AddressFamily::Ipv4,
                &["filter".into()],
            )
            .is_none()
        );
}

#[test]
fn active_legacy_dump_missing_or_corrupt_state_fails_closed() {
    assert!(
        parse_iptables_legacy(
            b"*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
            AddressFamily::Ipv4,
            &["filter".into(), "nat".into()],
        )
        .is_none()
    );
    assert!(
        parse_iptables_legacy(
            b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\n",
            AddressFamily::Ipv4,
            &["filter".into()],
        )
        .is_none()
    );
    assert!(
        parse_iptables_legacy(
            b"*filter\n:INPUT ACCEPT [0:0]\n[0:0] -A INPUT -j DROP\nCOMMIT\n",
            AddressFamily::Ipv6,
            &["filter".into()],
        )
        .unwrap()[0]
            .family
            == AddressFamily::Ipv6
    );
}

#[test]
fn repeated_legacy_predicates_are_preserved_as_unanalyzable_conflicts() {
    let rules = parse_iptables_legacy(
            b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 192.0.2.1 -s 192.0.2.2 -j DROP\n-A INPUT -d 198.51.100.1 -d 198.51.100.2 -j DROP\n-A INPUT -p tcp -p udp -j DROP\n-A INPUT -p tcp --dport 443 --dport 8443 -j DROP\n-A INPUT -i eth0 -i eth1 -j DROP\nCOMMIT\n",
            AddressFamily::Ipv4,
            &["filter".into()],
        )
        .unwrap();
    assert_eq!(rules.len(), 5);
    assert!(
        rules
            .iter()
            .all(|rule| { rule.verdict == ObservedRuleVerdict::Drop && !rule.analyzable })
    );
}

#[test]
fn legacy_input_and_forward_drop_policies_are_observed_as_policy_drops() {
    let rules = parse_iptables_legacy(
        b"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n",
        AddressFamily::Ipv4,
        &["filter".into()],
    )
    .unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].hook, Hook::Input);
    assert_eq!(rules[1].hook, Hook::Forward);
    assert!(
        rules
            .iter()
            .all(|rule| { rule.verdict == ObservedRuleVerdict::PolicyDrop && rule.analyzable })
    );
}

#[test]
fn active_legacy_drop_is_added_to_nft_conflict_observation() {
    let observed = observe_with(&LegacyRunner {
        legacy_tables: vec!["filter".into()],
        legacy_ipv6_tables: vec!["filter".into()],
        legacy_read_fails: false,
        legacy_malformed: false,
    });
    let nft = observed
        .observations
        .iter()
        .find(|value| value.backend == BackendKind::Nftables)
        .unwrap();
    assert_eq!(nft.rules.len(), 2);
    assert!(nft.rules.iter().all(|rule| {
        rule.table == "iptables-legacy/filter"
            && rule.chain == "INPUT"
            && rule.hook == Hook::Input
            && rule.verdict == ObservedRuleVerdict::Drop
            && rule.analyzable
    }));
    assert!(
        nft.rules
            .iter()
            .any(|rule| rule.family == AddressFamily::Ipv4)
    );
    assert!(
        nft.rules
            .iter()
            .any(|rule| rule.family == AddressFamily::Ipv6)
    );
    assert_eq!(observed.complete, CapabilityState::Supported);
    assert!(
        !observed
            .limitations
            .iter()
            .any(|value| value.contains("legacy"))
    );
}

#[test]
fn unreadable_active_legacy_state_marks_observation_unknown() {
    let observed = observe_with(&LegacyRunner {
        legacy_tables: vec!["filter".into()],
        legacy_ipv6_tables: Vec::new(),
        legacy_read_fails: true,
        legacy_malformed: false,
    });
    assert_eq!(observed.complete, CapabilityState::Unknown);
    assert!(
        observed
            .limitations
            .iter()
            .any(|value| value.contains("active legacy IPv4 rules could not be read"))
    );
    let nft = observed
        .capability_observations()
        .into_iter()
        .find(|value| value.observation.backend == BackendKind::Nftables)
        .unwrap();
    assert!(
        nft.observation
            .limitations
            .iter()
            .any(|value| value.contains("active legacy IPv4 rules could not be read"))
    );
}

#[test]
fn absent_legacy_tables_produce_no_legacy_rules_or_diagnostics() {
    let observed = observe_with(&LegacyRunner {
        legacy_tables: Vec::new(),
        legacy_ipv6_tables: Vec::new(),
        legacy_read_fails: false,
        legacy_malformed: false,
    });
    assert!(
        !observed
            .limitations
            .iter()
            .any(|value| value.contains("legacy"))
    );
    let nft = observed
        .observations
        .iter()
        .find(|value| value.backend == BackendKind::Nftables)
        .unwrap();
    assert!(nft.rules.is_empty());
}

#[test]
fn malformed_active_legacy_dump_marks_observation_unknown() {
    let observed = observe_with(&LegacyRunner {
        legacy_tables: vec!["filter".into()],
        legacy_ipv6_tables: Vec::new(),
        legacy_read_fails: false,
        legacy_malformed: true,
    });
    assert_eq!(observed.complete, CapabilityState::Unknown);
    assert!(
        observed
            .limitations
            .iter()
            .any(|value| value.contains("active but unreadable or unparseable"))
    );
}

#[test]
fn backend_version_output_is_parsed_without_conflating_manager_modes() {
    assert_eq!(
        parse_version(b"nftables v1.1.3 (Lester)").as_deref(),
        Some("v1.1.3")
    );
    assert_eq!(
        parse_version(b"iptables v1.8.11 (nf_tables)").as_deref(),
        Some("v1.8.11")
    );
    assert_eq!(parse_version(b"version unknown"), None);
}
