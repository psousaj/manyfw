use super::*;
use std::collections::BTreeMap;

fn native_nft_dnat_fixture() -> (
    DockerNatMapping,
    serde_json::Value,
    std::collections::BTreeSet<String>,
) {
    let mapping = DockerNatMapping {
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
        own_bridge: None,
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
        link_local_to_input: false,
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec!["2001:db8:51::2/128".parse().unwrap()],
        targets: vec!["fd00:51:1::2".parse().unwrap()],
        own_bridge: None,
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
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
        own_bridge: None,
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

/// Docker lists one DNAT per publication, each excluding its own network's
/// bridge, so a host with two networks has another bridge's exclusion before
/// this publication's rule. The exclusion only narrows that rule: it shadows
/// unless its protocol, port, or address is disjoint.
#[test]
fn iptables_nft_dnat_verification_reads_past_another_networks_bridge_exclusion() {
    let (mapping, exact, mut interfaces) = iptables_dnat_fixture();
    interfaces.insert("br-other".to_owned());
    let verify = |rules: &str| iptables_save_docker_dnat(rules, &mapping, true, &interfaces);
    for disjoint in [
        "-A DOCKER ! -i br-other -p tcp -m tcp --dport 18081 -j DNAT --to-destination 172.19.0.2:8080",
        "-A DOCKER ! -i br-other -p udp -m udp --dport 18080 -j DNAT --to-destination 172.19.0.2:8080",
    ] {
        assert!(
            verify(&iptables_dnat_with_earlier_rule(exact, disjoint)).is_some(),
            "{disjoint}"
        );
    }
    for shadowing in [
        "-A DOCKER ! -i br-other -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.19.0.2:8080",
        "-A DOCKER ! -i br-other -j RETURN",
        "-A DOCKER ! -i br-other -p tcp -m comment --comment x --dport 18081 -j DROP",
    ] {
        assert!(
            verify(&iptables_dnat_with_earlier_rule(exact, shadowing)).is_none(),
            "{shadowing}"
        );
    }
    // The publication's own rule never verifies behind that exclusion.
    assert!(verify(&exact.replace("! -i br-test", "! -i br-other")).is_none());
}

/// Behind another network's exclusion, a wildcard publication's rule is
/// reached only when nothing earlier may take its packets: what does not
/// prove the earlier rule disjoint shadows it, in both families.
#[test]
fn a_wildcard_publication_behind_a_foreign_exclusion_stays_shadowed() {
    for (targets, address, to, other) in [
        (
            "172.18.0.2",
            "198.18.51.1/32",
            "172.18.0.2:8080",
            "198.18.51.7/32",
        ),
        (
            "fd00:18::2",
            "2001:db8::1/128",
            "[fd00:18::2]:8080",
            "2001:db8::7/128",
        ),
    ] {
        let (mut mapping, _, mut interfaces) = iptables_dnat_fixture();
        interfaces.insert("br-other".to_owned());
        mapping.targets = vec![targets.parse().unwrap()];
        let verify = |mapping: &DockerNatMapping, address: &str, earlier: &str| {
            let dump = format!(
                ":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n:elsewhere - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A DOCKER ! -i br-other {earlier}\n-A DOCKER {address}! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination {to}"
            );
            iptables_save_docker_dnat(&dump, mapping, true, &interfaces).is_some()
        };

        mapping.host_address = None;
        assert!(verify(
            &mapping,
            "",
            &format!("-p tcp -m tcp --dport 18081 -j DNAT --to-destination {to}")
        ));
        for shadowing in [
            "-p tcp -m tcp --sport 18081 -j DROP",
            "-p tcp -m tcp ! --dport 18081 -j DROP",
            "-p tcp -m multiport --dports 18000,18080 -j DROP",
            "-p tcp -m multiport --dports 18000:19000 -j DROP",
            "-p tcp -m tcp --dport 18000:19000 -j DROP",
            "-g elsewhere",
            "-p tcp -m tcp --dport 18080 -g elsewhere",
        ] {
            assert!(!verify(&mapping, "", shadowing), "{targets}: {shadowing}");
        }
        // Another destination address proves nothing for a wildcard
        // publication, which answers on every local address.
        let elsewhere = format!("-d {other} -p tcp -m tcp --dport 18080 -j DROP");
        assert!(!verify(&mapping, "", &elsewhere), "{targets}");

        // It does for a publication bound to one address.
        let bound = address.split('/').next().unwrap();
        mapping.host_address = Some(bound.parse().unwrap());
        let address = format!("-d {address} ");
        assert!(verify(&mapping, &address, &elsewhere), "{targets}");
        assert!(
            !verify(
                &mapping,
                &address,
                &format!("{address}-p tcp -m tcp --dport 18080 -j DROP")
            ),
            "{targets}"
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
        link_local_to_input: false,
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec!["2001:db8:51::2/128".parse().unwrap()],
        targets: vec!["fd00:51:1::2".parse().unwrap()],
        own_bridge: None,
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
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
        own_bridge: None,
    };
    let runner = FixtureRunner(BTreeMap::from([
            ("nft", Ok(br#"{"nftables":[]}"#.to_vec())),
            (
                "iptables-save",
                Ok(b"*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -j DOCKER\n-A DOCKER -d 198.18.51.1/32 -p tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080\nCOMMIT\n".to_vec()),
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
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap(), "172.18.0.3".parse().unwrap()],
        own_bridge: None,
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
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
        own_bridge: None,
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

/// `(chain, handle, hook, priority, analyzable)` of one observed rule.
type ObservedHook = (String, Option<u64>, Hook, Option<i32>, bool);

/// Parses `entries` (a JSON array body) and returns every observed rule, in
/// output order.
fn observed_hooks(entries: &str) -> Vec<ObservedHook> {
    parse_nft_rule_observations(format!(r#"{{"nftables":[{entries}]}}"#).as_bytes())
        .unwrap()
        .into_iter()
        .map(|rule| {
            (
                rule.chain,
                rule.handle,
                rule.hook,
                rule.priority,
                rule.analyzable,
            )
        })
        .collect()
}

const DOCKER_LIKE_FORWARD_CHAINS: &str = r#"
    {"chain":{"family":"ip","table":"filter","name":"FORWARD","hook":"forward","prio":0,"policy":"accept"}},
    {"chain":{"family":"ip","table":"filter","name":"DOCKER-FORWARD"}},
    {"chain":{"family":"ip","table":"filter","name":"DOCKER-BRIDGE"}},
    {"chain":{"family":"ip","table":"filter","name":"DOCKER"}},
    {"rule":{"family":"ip","table":"filter","chain":"FORWARD","handle":1,"expr":[{"counter":{}},{"jump":{"target":"DOCKER-FORWARD"}}]}},
    {"rule":{"family":"ip","table":"filter","chain":"DOCKER-FORWARD","handle":2,"expr":[{"jump":{"target":"DOCKER-BRIDGE"}}]}},
    {"rule":{"family":"ip","table":"filter","chain":"DOCKER-BRIDGE","handle":3,"expr":[
        {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},{"goto":{"target":"DOCKER"}}]}},
    {"rule":{"family":"ip","table":"filter","chain":"DOCKER","handle":4,"expr":[{"drop":null}]}}"#;

#[test]
fn regular_chain_rules_take_the_hook_of_the_base_chain_that_reaches_them() {
    let rules = observed_hooks(DOCKER_LIKE_FORWARD_CHAINS);
    // Every rule here runs only on the forward hook, through jump and goto.
    assert!(
        rules.iter().all(|rule| rule.2 == Hook::Forward),
        "{rules:?}"
    );
    let drop = rules.iter().find(|rule| rule.1 == Some(4)).unwrap();
    assert_eq!(drop.0, "DOCKER");
    assert_eq!(drop.3, Some(0));
    // The conditions on the way in are not modelled.
    assert!(!drop.4, "a rule behind jumps is never fully analyzable");
}

#[test]
fn regular_chain_reached_from_several_hooks_is_observed_on_each() {
    let rules = observed_hooks(
        r#"
        {"chain":{"family":"inet","table":"fw","name":"in","hook":"input","prio":0}},
        {"chain":{"family":"inet","table":"fw","name":"in-late","hook":"input","prio":10}},
        {"chain":{"family":"inet","table":"fw","name":"fwd","hook":"forward","prio":-5}},
        {"chain":{"family":"inet","table":"fw","name":"shared"}},
        {"chain":{"family":"ip","table":"fw","name":"shared"}},
        {"rule":{"family":"inet","table":"fw","chain":"in","handle":1,"expr":[{"jump":{"target":"shared"}}]}},
        {"rule":{"family":"inet","table":"fw","chain":"in-late","handle":2,"expr":[{"jump":{"target":"shared"}}]}},
        {"rule":{"family":"inet","table":"fw","chain":"fwd","handle":3,"expr":[{"jump":{"target":"shared"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"shared","handle":9,"expr":[{"drop":null}]}},
        {"rule":{"family":"inet","table":"fw","chain":"shared","handle":4,"expr":[{"drop":null}]}}"#,
    );
    let shared: Vec<_> = rules.iter().filter(|rule| rule.1 == Some(4)).collect();
    // inet covers both address families; each is observed on both hooks.
    assert_eq!(shared.len(), 4, "{shared:?}");
    assert!(shared.iter().all(|rule| !rule.4));
    // Two input base chains with different priorities: priority is unknown.
    assert_eq!(
        shared
            .iter()
            .filter(|rule| rule.2 == Hook::Input && rule.3.is_none())
            .count(),
        2
    );
    assert_eq!(
        shared
            .iter()
            .filter(|rule| rule.2 == Hook::Forward && rule.3 == Some(-5))
            .count(),
        2
    );
    // Jumps never cross tables or families: `ip fw shared` is a different,
    // unreferenced chain.
    let other = rules.iter().find(|rule| rule.1 == Some(9)).unwrap();
    assert_eq!(other.2, Hook::Unknown);
    assert!(
        !other.4,
        "an unreached regular chain is not analyzable either"
    );
}

#[test]
fn regular_chain_with_any_unprovable_entry_keeps_an_unknown_hook() {
    let chain_hook = |entries: &str| {
        observed_hooks(entries)
            .into_iter()
            .find(|rule| rule.1 == Some(7))
            .map(|rule| (rule.2, rule.3))
            .unwrap()
    };
    let unknown = (Hook::Unknown, None);
    let target = r#"{"chain":{"family":"inet","table":"fw","name":"target"}},
        {"rule":{"family":"inet","table":"fw","chain":"target","handle":7,"expr":[{"drop":null}]}}"#;
    let forward = r#"{"chain":{"family":"inet","table":"fw","name":"fwd","hook":"forward","prio":0}},
        {"rule":{"family":"inet","table":"fw","chain":"fwd","handle":1,"expr":[{"jump":{"target":"target"}}]}}"#;

    // Baseline: reached only from forward.
    assert_eq!(
        chain_hook(&format!("{forward},{target}")),
        (Hook::Forward, Some(0))
    );
    // Never referenced.
    assert_eq!(chain_hook(target), unknown);
    // Also reachable from a base chain on a hook this parser does not know.
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},
            {{"chain":{{"family":"inet","table":"fw","name":"early","hook":"ingress","prio":0}}}},
            {{"rule":{{"family":"inet","table":"fw","chain":"early","handle":2,"expr":[{{"jump":{{"target":"target"}}}}]}}}}"#
        )),
        unknown
    );
    // Targeted by a verdict stored in a named map: the lookup site is not resolved.
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},
            {{"map":{{"family":"inet","table":"fw","name":"dispatch","type":"inet_service","map":"verdict",
                "elem":[[22,{{"jump":{{"target":"target"}}}}]]}}}}"#
        )),
        unknown
    );
    // Unknown entry propagates through further jumps.
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},
            {{"chain":{{"family":"inet","table":"fw","name":"middle"}}}},
            {{"rule":{{"family":"inet","table":"fw","chain":"middle","handle":3,"expr":[{{"jump":{{"target":"target"}}}}]}}}},
            {{"set":{{"family":"inet","table":"fw","name":"verdicts","elem":[{{"goto":{{"target":"middle"}}}}]}}}}"#
        )),
        unknown
    );
    // A transfer without a readable target makes every regular chain unknown.
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},
            {{"rule":{{"family":"ip","table":"other","chain":"x","handle":4,"expr":[{{"jump":{{}}}}]}}}}"#
        )),
        unknown
    );
    // So does a rule or chain that cannot be placed in a table.
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},{{"rule":{{"handle":5,"expr":[{{"accept":null}}]}}}}"#
        )),
        unknown
    );
    assert_eq!(
        chain_hook(&format!(
            r#"{forward},{target},{{"chain":{{"family":"inet","table":"fw","name":"odd","hook":7}}}}"#
        )),
        unknown
    );
}

#[test]
fn inline_verdict_map_targets_are_followed_from_their_chain() {
    let rules = observed_hooks(
        r#"
        {"chain":{"family":"ip","table":"fw","name":"in","hook":"input","prio":-10}},
        {"chain":{"family":"ip","table":"fw","name":"ssh"}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[
            {"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},
                     "data":{"set":[[22,{"jump":{"target":"ssh"}}]]}}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"ssh","handle":2,"expr":[{"drop":null}]}}"#,
    );
    let drop = rules.iter().find(|rule| rule.1 == Some(2)).unwrap();
    assert_eq!((drop.2, drop.3, drop.4), (Hook::Input, Some(-10), false));
}

fn observed_verdicts(entries: &str) -> Vec<(u64, Hook, ObservedRuleVerdict, bool)> {
    let mut verdicts: Vec<_> =
        parse_nft_rule_observations(format!(r#"{{"nftables":[{entries}]}}"#).as_bytes())
            .unwrap()
            .into_iter()
            .map(|rule| {
                (
                    rule.handle.unwrap(),
                    rule.hook,
                    rule.verdict,
                    rule.analyzable,
                )
            })
            .collect();
    verdicts.sort();
    verdicts.dedup();
    verdicts
}

const TRANSFER_BASE: &str = r#"{"chain":{"family":"ip","table":"fw","name":"in","hook":"input","prio":0}},
    {"chain":{"family":"ip","table":"fw","name":"out","hook":"output","prio":0}},
    {"chain":{"family":"ip","table":"fw","name":"known"}}"#;

fn transfer_rule(handle: u64, chain: &str, port: u16, target: &str) -> String {
    format!(
        r#"{{"rule":{{"family":"ip","table":"fw","chain":"{chain}","handle":{handle},"expr":[
            {{"match":{{"op":"==","left":{{"payload":{{"protocol":"tcp","field":"dport"}}}},"right":{port}}}}},
            {{"jump":{{"target":"{target}"}}}}]}}}}"#
    )
}

#[test]
fn transfer_is_a_possible_drop_unless_it_is_a_jump_to_an_empty_chain() {
    let more_chains = r#"{"chain":{"family":"ip","table":"fw","name":"deeper"}}"#;
    let rule = |handle: u64, chain: &str, expressions: &str| {
        format!(
            r#"{{"rule":{{"family":"ip","table":"fw","chain":"{chain}","handle":{handle},"expr":[{expressions}]}}}}"#
        )
    };
    let observe = |rules: &[String]| {
        observed_verdicts(&format!(
            "{TRANSFER_BASE},{more_chains},{}",
            rules.join(",")
        ))
    };
    let jump = |handle: u64, chain: &str, target: &str| {
        rule(
            handle,
            chain,
            &format!(r#"{{"jump":{{"target":"{target}"}}}}"#),
        )
    };
    let suspect = vec![(1, Hook::Input, ObservedRuleVerdict::Unknown, false)];
    // Jumping into an empty chain returns to the next rule at once.
    assert_eq!(observe(&[jump(1, "in", "known")]), vec![]);
    // A goto into one does not: it returns to the caller's caller and skips
    // the rest of this chain, which can change what gets dropped.
    assert_eq!(
        observe(&[rule(1, "in", r#"{"goto":{"target":"known"}}"#)]),
        suspect
    );
    // Any rule in the target keeps the jump suspect, even one this parser
    // does not report by itself: an accept, a NAT statement (the rewrite can
    // make routing discard the packet), or a further jump.
    for target_rule in [
        rule(2, "known", r#"{"accept":null}"#),
        rule(
            2,
            "known",
            r#"{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
               {"dnat":{"addr":"127.0.0.1"}}"#,
        ),
        rule(2, "known", r#"{"masquerade":null}"#),
        jump(2, "known", "deeper"),
    ] {
        assert_eq!(
            observe(&[jump(1, "in", "known"), target_rule.clone()]),
            suspect,
            "{target_rule}"
        );
    }
    assert_eq!(
        observe(&[jump(1, "in", "known"), rule(2, "known", r#"{"drop":null}"#)]),
        vec![
            (1, Hook::Input, ObservedRuleVerdict::Unknown, false),
            (2, Hook::Input, ObservedRuleVerdict::Drop, false),
        ]
    );
    // A suspect transfer keeps its own match, so changing it is observable.
    let parse = |port: u16| {
        parse_nft_rule_observations(
            format!(
                r#"{{"nftables":[{TRANSFER_BASE},{},{}]}}"#,
                transfer_rule(1, "in", port, "known"),
                rule(2, "known", r#"{"drop":null}"#)
            )
            .as_bytes(),
        )
        .unwrap()
    };
    assert_ne!(parse(22), parse(443));
}

#[test]
fn only_counters_and_the_verified_xtables_match_may_precede_a_jump_to_an_empty_chain() {
    let rule = |handle: u64, expressions: &str| {
        format!(
            r#"{{"rule":{{"family":"ip","table":"fw","chain":"in","handle":{handle},"expr":[{expressions}]}}}}"#
        )
    };
    let jump = r#"{"jump":{"target":"known"}}"#;
    let observed = |expressions: &str| {
        !observed_verdicts(&format!("{TRANSFER_BASE},{}", rule(1, expressions))).is_empty()
    };
    for prefix in [
        "",
        r#"{"counter":{"packets":1,"bytes":2}},"#,
        r#"{"counter":{}},"#,
        r#"{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":1,"bytes":2}},"#,
    ] {
        assert!(!observed(&format!("{prefix}{jump}")), "{prefix}");
    }
    // Anything else in front, or an odd transfer, leaves the rule suspect:
    // a native match (it may consult a set whose elements carry state), a
    // match extension that can hot-drop, an xtables target, an unreadable
    // extension, a named or odd counter, a quota, a packet rewrite, a NAT
    // statement, an extra key, and a base chain as target.
    for expressions in [
        format!(
            r#"{{"match":{{"op":"==","left":{{"payload":{{"protocol":"ip","field":"saddr"}}}},"right":"@clients"}}}},{jump}"#
        ),
        format!(
            r#"{{"match":{{"op":"==","left":{{"payload":{{"protocol":"tcp","field":"dport"}}}},"right":22}}}},{jump}"#
        ),
        format!(r#"{{"match":{{}}}},{jump}"#),
        format!(r#"{{"xt":{{"type":"match","name":"hashlimit"}}}},{jump}"#),
        format!(r#"{{"xt":{{"type":"target","name":"addrtype"}}}},{jump}"#),
        format!(r#"{{"xt":{{"type":"match"}}}},{jump}"#),
        format!(r#"{{"xt":null}},{jump}"#),
        format!(r#"{{"counter":"named"}},{jump}"#),
        format!(r#"{{"counter":{{"packets":1,"bytes":2,"extra":3}}}},{jump}"#),
        format!(r#"{{"quota":{{"val":1,"val_unit":"bytes"}}}},{jump}"#),
        format!(
            r#"{{"mangle":{{"key":{{"payload":{{"protocol":"tcp","field":"dport"}}}},"value":443}}}},{jump}"#
        ),
        format!(r#"{{"dnat":{{"addr":"127.0.0.1"}}}},{jump}"#),
        r#"{"jump":{"target":"known","extra":1}}"#.to_owned(),
        r#"{"jump":{"target":"out"}}"#.to_owned(),
    ] {
        assert!(observed(&expressions), "{expressions}");
    }
}

#[test]
fn regular_chain_reached_from_output_or_postrouting_keeps_an_unknown_hook() {
    // Locally generated traffic crosses output and postrouting before it is
    // delivered to INPUT, so such a chain must stay relevant to every path.
    for hook in ["output", "postrouting"] {
        let verdicts = observed_verdicts(&format!(
            r#"{{"chain":{{"family":"ip","table":"fw","name":"base","hook":"{hook}","prio":0}}}},
            {{"chain":{{"family":"ip","table":"fw","name":"fwd","hook":"forward","prio":0}}}},
            {{"chain":{{"family":"ip","table":"fw","name":"guard"}}}},
            {{"rule":{{"family":"ip","table":"fw","chain":"base","handle":1,"expr":[{{"jump":{{"target":"guard"}}}}]}}}},
            {{"rule":{{"family":"ip","table":"fw","chain":"fwd","handle":2,"expr":[{{"jump":{{"target":"guard"}}}}]}}}},
            {{"rule":{{"family":"ip","table":"fw","chain":"guard","handle":3,"expr":[{{"drop":null}}]}}}}"#
        ));
        assert!(
            verdicts.contains(&(3, Hook::Unknown, ObservedRuleVerdict::Drop, false)),
            "{hook}: {verdicts:?}"
        );
    }
}

#[test]
fn rule_without_an_expression_list_disables_all_narrowing() {
    let verdicts = observed_verdicts(
        r#"{"chain":{"family":"ip","table":"fw","name":"fwd","hook":"forward","prio":0}},
        {"chain":{"family":"ip","table":"fw","name":"guard"}},
        {"rule":{"family":"ip","table":"fw","chain":"fwd","handle":1,"expr":[{"jump":{"target":"guard"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"guard","handle":2,"expr":null}}"#,
    );
    assert_eq!(
        verdicts,
        vec![
            (1, Hook::Forward, ObservedRuleVerdict::Unknown, false),
            (2, Hook::Unknown, ObservedRuleVerdict::Unknown, false),
        ]
    );
}

#[test]
fn transfer_stays_a_possible_drop_when_the_listing_cannot_vouch_for_its_target() {
    // Undeclared target, a base chain as target, or no target at all.
    for transfer in [
        r#"{"jump":{"target":"missing"}}"#,
        r#"{"goto":{"target":"out"}}"#,
        r#"{"jump":{}}"#,
    ] {
        assert_eq!(
            observed_verdicts(&format!(
                r#"{TRANSFER_BASE},{{"rule":{{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[{transfer}]}}}}"#
            )),
            vec![(1, Hook::Input, ObservedRuleVerdict::Unknown, false)],
            "{transfer}"
        );
    }
    let jump_to_known = r#"{"rule":{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[{"jump":{"target":"known"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"known","handle":2,"expr":[{"drop":null}]}}"#;
    let suspect = vec![
        (1, Hook::Input, ObservedRuleVerdict::Unknown, false),
        (2, Hook::Unknown, ObservedRuleVerdict::Drop, false),
    ];
    // A chain that cannot be placed, a chain declared twice, a rule in an
    // undeclared chain, and an unreadable hook each disable all narrowing.
    for inconsistency in [
        r#"{"chain":{"family":"ip","table":"fw","hook":"input"}}"#,
        r#"{"chain":{"family":"ip","table":"fw","name":"known"}}"#,
        r#"{"chain":{"family":"ip","table":"fw","name":"odd","hook":7}}"#,
    ] {
        assert_eq!(
            observed_verdicts(&format!("{TRANSFER_BASE},{inconsistency},{jump_to_known}")),
            suspect,
            "{inconsistency}"
        );
    }
    assert_eq!(
        observed_verdicts(&format!(
            r#"{TRANSFER_BASE},{jump_to_known},
            {{"rule":{{"family":"ip","table":"fw","chain":"ghost","handle":3,"expr":[{{"accept":null}}]}}}}"#
        )),
        suspect
    );
}

#[test]
fn base_chain_declared_twice_does_not_narrow_what_it_reaches() {
    // Which declaration holds is unknown, so the drop behind the jump must
    // stay relevant to every hook.
    let verdicts = observed_verdicts(
        r#"
        {"chain":{"family":"ip","table":"filter","name":"entry","hook":"input","prio":0}},
        {"chain":{"family":"ip","table":"filter","name":"entry","hook":"forward","prio":0}},
        {"chain":{"family":"ip","table":"filter","name":"guard"}},
        {"rule":{"family":"ip","table":"filter","chain":"entry","handle":1,"expr":[{"jump":{"target":"guard"}}]}},
        {"rule":{"family":"ip","table":"filter","chain":"guard","handle":2,"expr":[{"drop":null}]}}"#,
    );
    assert!(verdicts.contains(&(2, Hook::Unknown, ObservedRuleVerdict::Drop, false)));
    assert!(
        verdicts
            .iter()
            .any(|verdict| verdict.0 == 1 && verdict.2 == ObservedRuleVerdict::Unknown)
    );
}

#[test]
fn chain_no_base_chain_reaches_poisons_the_chains_it_transfers_to() {
    let rules = observed_hooks(&format!(
        r#"{DOCKER_LIKE_FORWARD_CHAINS},
        {{"chain":{{"family":"ip","table":"filter","name":"orphan"}}}},
        {{"rule":{{"family":"ip","table":"filter","chain":"orphan","handle":9,"expr":[{{"jump":{{"target":"DOCKER"}}}}]}}}}"#
    ));
    // DOCKER is reached from FORWARD and from a chain of unknown provenance.
    let drop = rules.iter().find(|rule| rule.1 == Some(4)).unwrap();
    assert_eq!((drop.2, drop.3), (Hook::Unknown, None));
}

#[test]
fn xtables_extension_is_an_unknown_verdict_wherever_a_rule_can_do_something() {
    // Outside the do-nothing transfer shape an xtables extension stops the
    // analysis at its position, verified or not: later matches are not
    // recorded, so they can never be used to rule the rule out.
    let rules = parse_nft_rule_observations(
        br#"{"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
                {"xt":{"type":"match","name":"addrtype"}},{"accept":null}]}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[
                {"xt":{"type":"match","name":"addrtype"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},
                {"drop":null}]}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":3,"expr":[
                {"xt":{"type":"match","name":"hashlimit"}},{"accept":null}]}}
        ]}"#,
    )
    .unwrap();
    assert_eq!(rules.len(), 3);
    for rule in &rules {
        assert_eq!(rule.verdict, ObservedRuleVerdict::Unknown);
        assert!(!rule.analyzable);
        assert!(rule.destination_ports.is_empty(), "{rule:?}");
    }
}

#[test]
fn set_reference_is_observed_but_never_an_analyzable_interface_name() {
    let observe = |interface: &str| {
        parse_nft_rule_observations(
            format!(
                r#"{{"nftables":[
                    {{"chain":{{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0}}}},
                    {{"rule":{{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
                        {{"match":{{"op":"==","left":{{"meta":{{"key":"iifname"}}}},"right":"{interface}"}}}},
                        {{"drop":null}}]}}}}
                ]}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let by_set = observe("@lan");
    assert_eq!(by_set[0].input_interfaces, vec!["@lan"]);
    assert!(!by_set[0].analyzable);
    // The reference is kept so that pointing the rule at another set is
    // still an observable change.
    assert_ne!(by_set, observe("@wan"));
    let literal = observe("eth0");
    assert_eq!(literal[0].input_interfaces, vec!["eth0"]);
    assert!(literal[0].analyzable);
}

#[test]
fn statement_object_with_several_keys_disables_all_narrowing() {
    // `{"counter":{},"drop":null}` is not a statement nft emits; reading it
    // as a counter would make `guard` look like it cannot drop.
    let verdicts = observed_verdicts(
        r#"{"chain":{"family":"ip","table":"fw","name":"in","hook":"input","prio":0}},
        {"chain":{"family":"ip","table":"fw","name":"guard"}},
        {"chain":{"family":"ip","table":"fw","name":"spare"}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[{"jump":{"target":"guard"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":2,"expr":[{"jump":{"target":"spare"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"guard","handle":3,"expr":[{"counter":{},"drop":null}]}}"#,
    );
    // Both transfers stay suspect, including the one to the empty chain.
    assert_eq!(
        verdicts,
        vec![
            (1, Hook::Input, ObservedRuleVerdict::Unknown, false),
            (2, Hook::Input, ObservedRuleVerdict::Unknown, false),
        ]
    );
}

#[test]
fn listing_entry_holding_several_objects_disables_all_narrowing() {
    // The chain declaration must not hide the rule sharing its entry and
    // make `guard` look empty.
    let verdicts = observed_verdicts(
        r#"{"chain":{"family":"ip","table":"fw","name":"in","hook":"input","prio":0}},
        {"chain":{"family":"ip","table":"fw","name":"spare"}},
        {"chain":{"family":"ip","table":"fw","name":"guard"},
         "rule":{"family":"ip","table":"fw","chain":"guard","handle":3,"expr":[{"drop":null}]}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[{"jump":{"target":"guard"}}]}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":2,"expr":[{"jump":{"target":"spare"}}]}}"#,
    );
    assert_eq!(
        verdicts,
        vec![
            (1, Hook::Input, ObservedRuleVerdict::Unknown, false),
            (2, Hook::Input, ObservedRuleVerdict::Unknown, false),
        ]
    );
}

#[test]
fn listing_entry_that_is_not_a_listing_object_disables_all_narrowing() {
    // A command envelope or an unknown object kind may carry a rule this
    // parser does not see, so no chain may be taken as empty.
    for foreign_entry in [
        r#"{"add":{"rule":{"family":"ip","table":"fw","chain":"guard","handle":3,"expr":[{"drop":null}]}}}"#,
        r#"{"insert":{"rule":{"family":"ip","table":"fw","chain":"guard","handle":3,"expr":[{"drop":null}]}}}"#,
        r#"{"future-object":{"family":"ip","table":"fw","name":"x"}}"#,
        r#"[]"#,
    ] {
        let verdicts = observed_verdicts(&format!(
            r#"{{"chain":{{"family":"ip","table":"fw","name":"in","hook":"input","prio":0}}}},
            {{"chain":{{"family":"ip","table":"fw","name":"spare"}}}},
            {{"chain":{{"family":"ip","table":"fw","name":"guard"}}}},
            {foreign_entry},
            {{"rule":{{"family":"ip","table":"fw","chain":"in","handle":1,"expr":[{{"jump":{{"target":"guard"}}}}]}}}},
            {{"rule":{{"family":"ip","table":"fw","chain":"in","handle":2,"expr":[{{"jump":{{"target":"spare"}}}}]}}}}"#
        ));
        assert_eq!(
            verdicts,
            vec![
                (1, Hook::Input, ObservedRuleVerdict::Unknown, false),
                (2, Hook::Input, ObservedRuleVerdict::Unknown, false),
            ],
            "{foreign_entry}"
        );
    }
    // The ordinary non-rule listing objects do not.
    let verdicts = observed_verdicts(
        r#"{"metainfo":{"version":"1.0.9","json_schema_version":1}},
        {"table":{"family":"ip","name":"fw","handle":1}},
        {"chain":{"family":"ip","table":"fw","name":"in","hook":"input","prio":0}},
        {"chain":{"family":"ip","table":"fw","name":"spare"}},
        {"set":{"family":"ip","table":"fw","name":"clients","type":"ipv4_addr"}},
        {"counter":{"family":"ip","table":"fw","name":"seen","packets":0,"bytes":0}},
        {"rule":{"family":"ip","table":"fw","chain":"in","handle":2,"expr":[{"jump":{"target":"spare"}}]}}"#,
    );
    assert_eq!(verdicts, vec![]);
}

#[test]
fn legacy_diverting_targets_are_listed_with_table_and_chain() {
    let dump = b"*mangle\n:PREROUTING ACCEPT [0:0]\n\
[1:60] -A PREROUTING -p tcp -m tcp --dport 18080 -j TPROXY --on-port 8080 --tproxy-mark 0x1/0x1\n\
-A PREROUTING -m comment --comment \"-j NFQUEUE in a comment\" -j ACCEPT\n\
COMMIT\n*filter\n:FORWARD ACCEPT [0:0]\n-A FORWARD -j nfqueue --queue-num 1\n-A FORWARD -j QUEUE\n-A FORWARD -j DROP\nCOMMIT\n";
    assert_eq!(
        legacy_diverting_targets(dump),
        vec![
            "iptables-legacy/mangle PREROUTING TPROXY",
            "iptables-legacy/filter FORWARD NFQUEUE",
            "iptables-legacy/filter FORWARD QUEUE",
        ]
    );
    assert!(legacy_diverting_targets(b"*filter\n-A INPUT -j DROP\nCOMMIT\n").is_empty());
}

fn translation_mapping() -> DockerNatMapping {
    DockerNatMapping {
        link_local_to_input: false,
        host_address: Some("198.18.51.1".parse().unwrap()),
        host_port: 18080,
        protocol: TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: vec![],
        targets: vec!["172.18.0.2".parse().unwrap()],
        own_bridge: None,
    }
}

/// One foreign nat rule in `table` translating `protocol` port `port`.
fn nft_translation(
    family: &str,
    protocol: &str,
    port: u16,
    statement: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({"nftables":[
        {"chain":{"family":family,"table":"other-nat","name":"pre","type":"nat","hook":"prerouting","prio":-150,"policy":"accept"}},
        {"rule":{"family":family,"table":"other-nat","chain":"pre","expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"dport"}},"right":port}},
            statement
        ]}}
    ]})
}

#[test]
fn an_unrelated_same_port_translation_conflicts_with_a_publication_drop() {
    let mapping = translation_mapping();
    for statement in [
        serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}}),
        serde_json::json!({"redirect":{"port":2222}}),
        // Same address, other container port: not this publication.
        serde_json::json!({"dnat":{"addr":"172.18.0.2","port":9090}}),
    ] {
        let conflicts = nft_conflicts_without_dump(
            &nft_translation("ip", "tcp", 18080, statement.clone()),
            AddressFamily::Ipv4,
            &mapping,
        );
        assert_eq!(conflicts.len(), 1, "{statement}");
        assert!(conflicts[0].contains("other-nat"), "{conflicts:?}");
    }
    // inet tables see both families.
    assert_eq!(
        nft_conflicts_without_dump(
            &nft_translation(
                "inet",
                "tcp",
                18080,
                serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}})
            ),
            AddressFamily::Ipv4,
            &mapping,
        )
        .len(),
        1
    );
}

#[test]
fn translations_for_another_protocol_port_or_family_do_not_conflict() {
    let mapping = translation_mapping();
    let foreign = serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}});
    for document in [
        nft_translation("ip", "udp", 18080, foreign.clone()),
        nft_translation("ip", "tcp", 18081, foreign.clone()),
        nft_translation(
            "ip6",
            "tcp",
            18080,
            serde_json::json!({"dnat":{"addr":"fd00::9","port":8080}}),
        ),
    ] {
        assert!(
            nft_conflicts_without_dump(&document, AddressFamily::Ipv4, &mapping).is_empty(),
            "{document}"
        );
    }
    // Port sets and ranges are read exactly.
    let mut ranged = nft_translation("ip", "tcp", 1, foreign.clone());
    ranged["nftables"][1]["rule"]["expr"][0]["match"]["right"] =
        serde_json::json!({"set":[22,{"range":[1000,2000]}]});
    assert!(nft_conflicts_without_dump(&ranged, AddressFamily::Ipv4, &mapping).is_empty());
    ranged["nftables"][1]["rule"]["expr"][0]["match"]["right"] =
        serde_json::json!({"set":[22,{"range":[18000,19000]}]});
    assert_eq!(
        nft_conflicts_without_dump(&ranged, AddressFamily::Ipv4, &mapping).len(),
        1
    );
}

#[test]
fn dockers_own_mapping_for_the_publication_does_not_conflict() {
    let mapping = translation_mapping();
    // Native mode: the verified rule, by its handle.
    let (_, mut native, _) = native_nft_dnat_fixture();
    native["nftables"][1]["rule"]["handle"] = serde_json::json!(7);
    let evidence = DockerNatEvidence::NftRules(vec![native["nftables"][1]["rule"].clone()]);
    let identities = docker_dnat_identity(&native, "", &mapping, &evidence).unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(
        (
            identities[0].table.as_str(),
            identities[0].chain.as_str(),
            identities[0].handle,
            identities[0].base_chain.as_str(),
            identities[0].priority
        ),
        (
            "docker-bridges",
            "nat-prerouting-and-output",
            7,
            "nat-prerouting-and-output",
            -100
        )
    );
    let native_conflicts =
        |document: &serde_json::Value, identities: &[manyfw_core::backend::VerifiedDnat]| {
            nft_translation_conflicts(
                document,
                AddressFamily::Ipv4,
                &mapping,
                "",
                "iptables-save",
                &VerifiedOccurrences::locate(document, identities),
            )
        };
    assert!(native_conflicts(&native, &identities).is_empty());
    // Without the verifier's identity the same rule is a conflict: the
    // exemption is never granted by its target tuple alone.
    assert_eq!(native_conflicts(&native, &[]).len(), 1);
    // Another rule translating to the same target from another original
    // destination is not the verified occurrence.
    let mut twin = native.clone();
    let mut other = native["nftables"][1].clone();
    other["rule"]["handle"] = serde_json::json!(8);
    other["rule"]["expr"][0]["match"]["right"] = serde_json::json!("203.0.113.9");
    twin["nftables"].as_array_mut().unwrap().push(other);
    assert_eq!(native_conflicts(&twin, &identities).len(), 1);

    // iptables-nft mode: the DOCKER rule by its position, which the listing
    // and the frontend dump share.
    let line = "-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080";
    let xt = |handle: u64| {
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":handle,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"198.18.51.1"}},
            {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-test"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
            {"xt":{"type":"target","name":"DNAT"}}
        ]}})
    };
    let listing = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
        {"chain":{"family":"ip","table":"nat","name":"DOCKER"}},
        {"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":3,"expr":[
            {"xt":{"type":"match","name":"addrtype"}},{"jump":{"target":"DOCKER"}}]}},
        xt(9)
    ]});
    let evidence = DockerNatEvidence::IptablesSaveRules {
        program: "iptables-save".into(),
        rules: vec![line.into()],
    };
    let identities =
        docker_dnat_identity(&listing, IPTABLES_EXACT_DNAT, &mapping, &evidence).unwrap();
    assert_eq!(
        (
            identities[0].table.as_str(),
            identities[0].chain.as_str(),
            identities[0].handle,
            identities[0].base_chain.as_str(),
            identities[0].priority
        ),
        ("nat", "DOCKER", 9, "PREROUTING", -100)
    );
    let occurrences = VerifiedOccurrences::locate(&listing, &identities);
    assert!(
        iptables_translation_conflicts(
            IPTABLES_EXACT_DNAT,
            "iptables-save",
            &mapping,
            &occurrences.saved
        )
        .is_empty()
    );
    assert!(
        nft_translation_conflicts(
            &listing,
            AddressFamily::Ipv4,
            &mapping,
            IPTABLES_EXACT_DNAT,
            "iptables-save",
            &occurrences,
        )
        .is_empty()
    );
    // Not identified: a conflict. A second DOCKER rule to the same target
    // from another original destination: a conflict.
    assert_eq!(
        iptables_translation_conflicts(
            IPTABLES_EXACT_DNAT,
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new()
        )
        .len(),
        1
    );
    let twin_dump = format!(
        "{IPTABLES_EXACT_DNAT}\n-A DOCKER -d 203.0.113.9/32 -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080"
    );
    assert_eq!(
        iptables_translation_conflicts(&twin_dump, "iptables-save", &mapping, &occurrences.saved)
            .len(),
        1
    );
    // A dump whose DOCKER chain does not line up with the listing cannot be
    // located: no identity.
    assert!(docker_dnat_identity(&listing, &twin_dump, &mapping, &evidence).is_none());
}

#[test]
fn xt_translations_are_counted_unless_the_frontend_dump_shows_them() {
    let mapping = translation_mapping();
    let xt = serde_json::json!({"nftables":[
        {"rule":{"family":"ip","table":"nat","chain":"DOCKER","expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
            {"xt":{"type":"target","name":"DNAT"}}
        ]}}
    ]});
    let conflicts = |document: &serde_json::Value, saved: &str| {
        nft_translation_conflicts(
            document,
            AddressFamily::Ipv4,
            &mapping,
            saved,
            "iptables-save",
            &VerifiedOccurrences::default(),
        )
    };
    // Not in the dump (empty, another chain, another target, or another
    // port): the opaque target is not assumed to be covered.
    for saved in [
        "",
        ":PREROUTING ACCEPT [0:0]\n-A OTHER -d 198.18.51.1/32 -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080",
        ":DOCKER - [0:0]\n-A DOCKER -p tcp -m tcp --dport 18080 -j REDIRECT --to-ports 8080",
        ":DOCKER - [0:0]\n-A DOCKER -p tcp -m tcp --dport 18081 -j DNAT --to-destination 172.18.0.2:8080",
    ] {
        let found = conflicts(&xt, saved);
        assert_eq!(found.len(), 1, "{saved}");
        assert!(
            found[0].contains("no corresponding rule in iptables-save"),
            "{found:?}"
        );
    }
    // Two xt targets, one dump rule: the second is not covered.
    let mut two = xt.clone();
    let second = two["nftables"][0].clone();
    two["nftables"].as_array_mut().unwrap().push(second);
    assert_eq!(conflicts(&two, IPTABLES_EXACT_DNAT).len(), 1);
    // The same target outside the frontend's nat table is never covered.
    let mut elsewhere = xt.clone();
    elsewhere["nftables"][0]["rule"]["table"] = serde_json::json!("custom");
    assert_eq!(conflicts(&elsewhere, IPTABLES_EXACT_DNAT).len(), 1);
    // A correlated foreign rule is judged from the dump, which reports it.
    let foreign = ":DOCKER - [0:0]\n-A DOCKER -p tcp -m tcp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080";
    assert!(conflicts(&xt, foreign).is_empty());
    assert_eq!(
        iptables_translation_conflicts(
            foreign,
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new()
        )
        .len(),
        1
    );
}

#[test]
fn ipv6_extension_headers_never_prove_another_transport() {
    // `ip6 nexthdr` names the first header after IPv6: a hop-by-hop or
    // fragment header can sit in front of TCP, so it never excludes.
    let ipv6 = DockerNatMapping {
        link_local_to_input: false,
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        targets: vec!["fd00:51:1::2".parse().unwrap()],
        ..translation_mapping()
    };
    for nexthdr in [
        serde_json::json!("hopopts"),
        serde_json::json!(0),
        serde_json::json!("udp"),
    ] {
        let document = serde_json::json!({"nftables":[
            {"rule":{"family":"ip6","table":"other-nat","chain":"pre","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"nexthdr"}},"right":nexthdr}},
                {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":18080}},
                {"dnat":{"addr":"fd00::9","port":8080}}
            ]}}
        ]});
        assert_eq!(
            nft_conflicts_without_dump(&document, AddressFamily::Ipv6, &ipv6).len(),
            1,
            "{nexthdr}"
        );
    }
    // `meta l4proto` names the transport after extension headers.
    let l4proto = serde_json::json!({"nftables":[
        {"rule":{"family":"ip6","table":"other-nat","chain":"pre","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"udp"}},
            {"dnat":{"addr":"fd00::9","port":8080}}
        ]}}
    ]});
    assert!(nft_conflicts_without_dump(&l4proto, AddressFamily::Ipv6, &ipv6).is_empty());
    // An ip6tables protocol that is an extension header does not exclude.
    for protocol in ["ipv6-frag", "44", "hopopts", "esp", "all"] {
        let saved = format!("-A PREROUTING -p {protocol} -j DNAT --to-destination [fd00::9]:8080");
        assert_eq!(
            iptables_translation_conflicts(
                &saved,
                "ip6tables-save",
                &ipv6,
                &std::collections::BTreeSet::new()
            )
            .len(),
            1,
            "{protocol}"
        );
    }
}

#[test]
fn xtables_options_consume_their_arguments_and_quotes_are_data() {
    let mapping = translation_mapping();
    let conflicts = |rule: &str| {
        iptables_translation_conflicts(
            rule,
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new(),
        )
    };
    // A quoted comment that reads like a protocol or a target is data.
    for rule in [
        r#"-A PREROUTING -p tcp -m tcp --dport 18080 -m comment --comment "-p udp" -j DNAT --to-destination 10.9.9.9:8080"#,
        r#"-A PREROUTING -m comment --comment "--dport 22" -p tcp -m tcp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080"#,
    ] {
        assert_eq!(conflicts(rule).len(), 1, "{rule}");
    }
    // ...including one that reads like a translation, on a rule that is not one.
    assert!(conflicts(r#"-A PREROUTING -m comment --comment "-j DNAT" -j ACCEPT"#).is_empty());
    // Overlapping pairs are not options: `--set-mark -p` style values never
    // become `-p`.
    assert_eq!(
        parse_xt_options("-A X -m comment --comment \"a b\" -p tcp -j DNAT").unwrap()[2],
        XtOption {
            name: "--comment".into(),
            negated: false,
            args: vec!["a b".into()],
        }
    );
    // A negation binds to the option after it, even after a flag without
    // arguments.
    let negated_port =
        "-A PREROUTING -p tcp -m tcp --syn ! --dport 22 -j DNAT --to-destination 10.9.9.9:8080";
    assert_eq!(conflicts(negated_port).len(), 1);
    // A `!` that negates nothing does not parse, so the rule conflicts.
    assert_eq!(
        conflicts("-A PREROUTING -p tcp --dport 22 ! -j DNAT --to-destination 10.9.9.9:8080 !")
            .len(),
        1
    );
}

#[test]
fn nat_targets_need_brackets_for_an_ipv6_port() {
    assert_eq!(
        parse_nat_target("[fd00::1]:8080"),
        Some(("fd00::1".parse().unwrap(), 8080))
    );
    assert_eq!(
        parse_nat_target("172.18.0.2:8080"),
        Some(("172.18.0.2".parse().unwrap(), 8080))
    );
    // Unbracketed IPv6 is an address only, never address `fd00::1` and
    // port 8080.
    for address_only in [
        "fd00::1:8080",
        "fd00::1",
        "172.18.0.2",
        "[fd00::1]",
        "1.2.3.4-1.2.3.9:80",
    ] {
        assert_eq!(parse_nat_target(address_only), None, "{address_only}");
    }
    // So an unbracketed IPv6 target is never the mapping's own target.
    let ipv6 = DockerNatMapping {
        link_local_to_input: false,
        host_address: Some("2001:db8:51::1".parse().unwrap()),
        targets: vec!["fd00:51:1::2".parse().unwrap()],
        container_port: 1,
        ..translation_mapping()
    };
    assert_eq!(
        iptables_translation_conflicts(
            "-A DOCKER -p tcp --dport 18080 -j DNAT --to-destination fd00:51:1::2:1",
            "ip6tables-save",
            &ipv6,
            &std::collections::BTreeSet::new(),
        )
        .len(),
        1
    );
    assert!(
        iptables_translation_conflicts(
            "-A DOCKER -p tcp --dport 18080 -j DNAT --to-destination [fd00:51:1::2]:1",
            "ip6tables-save",
            &ipv6,
            &std::collections::BTreeSet::from([("DOCKER".to_owned(), 0)]),
        )
        .is_empty()
    );
}

#[test]
fn own_target_exemption_accepts_the_fields_the_verifier_accepts() {
    // The verifier reads `addr` and `port`; extra fields a Docker build may
    // emit (family, flags) do not make Docker's own mapping a conflict.
    let mapping = translation_mapping();
    let document = nft_translation(
        "ip",
        "tcp",
        18080,
        serde_json::json!({"dnat":{"addr":"172.18.0.2","port":8080,"family":"ip","flags":["persistent"]}}),
    );
    let mut document = document;
    document["nftables"][1]["rule"]["handle"] = serde_json::json!(5);
    let identity = manyfw_core::backend::VerifiedDnat {
        table_family: "ip".into(),
        table: "other-nat".into(),
        chain: "pre".into(),
        handle: 5,
        base_chain: "pre".into(),
        priority: -150,
        family: AddressFamily::Ipv4,
        protocol: manyfw_core::Protocol::Tcp,
        host_address: mapping.host_address,
        host_port: 18080,
        targets: mapping.targets.clone(),
        container_port: 8080,
        local_only: false,
        excluded_ingress: Vec::new(),
        bridge: None,
    };
    assert!(
        nft_translation_conflicts(
            &document,
            AddressFamily::Ipv4,
            &mapping,
            "",
            "iptables-save",
            &VerifiedOccurrences::locate(&document, &[identity]),
        )
        .is_empty()
    );
}

fn nft_conflicts_without_dump(
    document: &serde_json::Value,
    family: AddressFamily,
    mapping: &DockerNatMapping,
) -> Vec<String> {
    nft_translation_conflicts(
        document,
        family,
        mapping,
        "",
        "iptables-save",
        &VerifiedOccurrences::default(),
    )
}

#[test]
fn unreadable_translations_conflict() {
    let mapping = translation_mapping();
    let foreign = serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}});
    // No port predicate, a named set, or a map: the port cannot be ruled out.
    let mut any_port = nft_translation("ip", "tcp", 1, foreign.clone());
    any_port["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    let mut named_set = nft_translation("ip", "tcp", 1, foreign.clone());
    named_set["nftables"][1]["rule"]["expr"][0]["match"]["right"] = serde_json::json!("@ports");
    let mut malformed = nft_translation("ip", "tcp", 18081, foreign.clone());
    malformed["nftables"][1]["rule"]["expr"][0] = serde_json::json!({"match":{}, "counter":{}});
    let mut not_a_list = nft_translation("ip", "tcp", 18081, foreign);
    not_a_list["nftables"][1]["rule"]["expr"] = serde_json::json!({"dnat":{"addr":"10.9.9.9"}});
    for document in [any_port, named_set, malformed, not_a_list] {
        assert_eq!(
            nft_conflicts_without_dump(&document, AddressFamily::Ipv4, &mapping).len(),
            1,
            "{document}"
        );
    }
    // A predicate after the translation does not narrow it.
    let mut late = nft_translation(
        "ip",
        "tcp",
        1,
        serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}}),
    );
    late["nftables"][1]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(
        nft_conflicts_without_dump(&late, AddressFamily::Ipv4, &mapping).len(),
        1
    );
    assert_eq!(
        nft_conflicts_without_dump(&serde_json::json!({}), AddressFamily::Ipv4, &mapping).len(),
        1
    );
    assert_eq!(
        iptables_translation_conflicts(
            "*nat\n-A PREROUTING -p tcp --dport 18080 -j DNAT --to-destination \"10.9.9.9:8080\n",
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new(),
        )
        .len(),
        1
    );
    assert_eq!(
        iptables_translation_conflicts(
            "# Table `nat' is incompatible, use 'nft' tool.\n",
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new(),
        )
        .len(),
        1
    );
}

#[test]
fn iptables_translations_are_matched_by_protocol_and_port() {
    let mapping = translation_mapping();
    let conflicts = |rule: &str| {
        iptables_translation_conflicts(
            &format!("*nat\n:PREROUTING ACCEPT [0:0]\n{rule}\nCOMMIT\n"),
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::new(),
        )
    };
    for conflicting in [
        "-A PREROUTING -p tcp -m tcp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080",
        "-A PREROUTING -p tcp -m multiport --dports 80,18000:18100 -j REDIRECT --to-ports 22",
        "-A PREROUTING -p tcp ! --dport 22 -j DNAT --to-destination 10.9.9.9:8080",
        "-A PREROUTING -j NETMAP --to 10.0.0.0/8",
        "-A PREROUTING ! -p udp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080",
        "-A PREROUTING -p tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:9090",
        "[3:180] -A PREROUTING -p 6 --dport 18080 -j DNAT --to-destination 10.9.9.9:1",
    ] {
        assert_eq!(conflicts(conflicting).len(), 1, "{conflicting}");
    }
    for disjoint in [
        "-A PREROUTING -p udp -m udp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080",
        "-A PREROUTING -p tcp -m tcp --dport 18081 -j DNAT --to-destination 10.9.9.9:8080",
        "-A PREROUTING -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 22",
        "-A PREROUTING -p tcp --dport 18080 -j MASQUERADE",
    ] {
        assert!(conflicts(disjoint).is_empty(), "{disjoint}");
    }
    // Docker's own mapping is exempt only as the verified occurrence.
    let docker = "-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080";
    assert_eq!(conflicts(docker).len(), 1);
    assert!(
        iptables_translation_conflicts(
            &format!("*nat\n:DOCKER - [0:0]\n{docker}\nCOMMIT\n"),
            "iptables-save",
            &mapping,
            &std::collections::BTreeSet::from([("DOCKER".to_owned(), 0)]),
        )
        .is_empty()
    );
    // Only the nat table of a full dump is read.
    assert!(
        iptables_translation_conflicts(
            "*filter\n-A FORWARD -p tcp --dport 18080 -j DNAT\nCOMMIT\n",
            "iptables-legacy-save",
            &mapping,
            &std::collections::BTreeSet::new()
        )
        .is_empty()
    );
}

#[test]
fn live_translation_check_reads_nft_iptables_and_active_legacy_nat() {
    let mapping = translation_mapping();
    // The frontend dump cannot be read: an unreadable source is an error,
    // never "no conflict".
    let runner = FixtureRunner(BTreeMap::from([(
        "nft",
        Ok(br#"{"nftables":[]}"#.to_vec()),
    )]));
    assert!(
        conflicting_port_translations_with(
            AddressFamily::Ipv4,
            &mapping,
            OwnTranslation::Identity(&[]),
            &runner
        )
        .is_err()
    );

    let runner = FixtureRunner(BTreeMap::from([
        ("nft", Ok(br#"{"nftables":[]}"#.to_vec())),
        (
            "iptables-save",
            Ok(b"*nat\n-A PREROUTING -p tcp --dport 18080 -j DNAT --to-destination 10.9.9.9:8080\nCOMMIT\n".to_vec()),
        ),
    ]));
    let conflicts = conflicting_port_translations_with(
        AddressFamily::Ipv4,
        &mapping,
        OwnTranslation::Identity(&[]),
        &runner,
    )
    .unwrap();
    assert_eq!(conflicts, ["iptables-save nat PREROUTING: DNAT target"]);
}

mod issue55_structured {
    use super::super::structured::{IptablesNftDumps, legacy_chains, nft_foreign_ruleset};
    use manyfw_core::backend::{AddressFamily, Condition, RuleItem, Statement};

    fn items(document: serde_json::Value, chain: &str) -> Vec<Vec<RuleItem>> {
        nft_foreign_ruleset(&document, &IptablesNftDumps::default())
            .chains
            .into_iter()
            .find(|candidate| candidate.name == chain)
            .unwrap()
            .rules
            .into_iter()
            .map(|rule| rule.items)
            .collect()
    }

    #[test]
    fn named_verdict_map_is_resolved_only_when_its_elements_are_static() {
        let document = |flags: serde_json::Value| {
            serde_json::json!({"nftables":[
                {"map":{"family":"ip","table":"t","name":"jumps","type":"ifname","map":"verdict",
                    "flags":flags,"elem":[["eth0",{"jump":{"target":"x"}}]]}},
                {"chain":{"family":"ip","table":"t","name":"in","hook":"input","prio":0,"policy":"accept"}},
                {"chain":{"family":"ip","table":"t","name":"x"}},
                {"rule":{"family":"ip","table":"t","chain":"in","handle":1,"expr":[
                    {"vmap":{"key":{"meta":{"key":"iifname"}},"data":"@jumps"}}]}}
            ]})
        };
        let resolved = items(document(serde_json::json!([])), "in");
        assert!(matches!(
            resolved[0].last(),
            Some(RuleItem::Statement(Statement::VerdictMap { entries, .. }))
                if matches!(&entries[0].key, Condition::InputInterface { names, .. } if names == &["eth0"])
        ));
        let dynamic = items(document(serde_json::json!(["dynamic"])), "in");
        assert!(matches!(
            dynamic[0].last(),
            Some(RuleItem::Statement(Statement::Unknown { .. }))
        ));
    }

    #[test]
    fn unverified_xtables_extensions_stay_unknown_and_verified_ones_opaque() {
        let document = serde_json::json!({"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
                {"xt":{"type":"match","name":"recent"}},{"drop":null}]}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[
                {"xt":{"type":"match","name":"addrtype"}},{"accept":null}]}}
        ]});
        let rules = items(document, "INPUT");
        assert!(matches!(
            rules[0][0],
            RuleItem::Statement(Statement::Unknown { .. })
        ));
        assert!(matches!(
            rules[1][0],
            RuleItem::Match(Condition::Opaque { .. })
        ));
    }

    #[test]
    fn legacy_user_chains_and_interface_limited_address_types() {
        let dump = "*filter\n:INPUT ACCEPT [0:0]\n:guard - [0:0]\n\
            [0:0] -A INPUT -m addrtype --dst-type LOCAL --limit-iface-in -j guard\n\
            [0:0] -A INPUT -m addrtype --dst-type LOCAL -j guard\n\
            [0:0] -A guard -m recent --name x --set -j DROP\nCOMMIT\n";
        let chains = legacy_chains(dump, AddressFamily::Ipv4).unwrap();
        let input = chains.iter().find(|chain| chain.name == "INPUT").unwrap();
        assert!(input.base.is_some());
        assert_eq!(input.table, "iptables-legacy/filter");
        assert!(matches!(
            input.rules[0].items[0],
            RuleItem::Match(Condition::Opaque { .. })
        ));
        assert!(matches!(
            input.rules[1].items[0],
            RuleItem::Match(Condition::DestinationType { .. })
        ));
        assert!(matches!(
            input.rules[1].items.last(),
            Some(RuleItem::Statement(Statement::Jump { target })) if target == "guard"
        ));
        let guard = chains.iter().find(|chain| chain.name == "guard").unwrap();
        assert!(guard.base.is_none());
        assert!(matches!(
            guard.rules[0].items[0],
            RuleItem::Statement(Statement::Unknown { .. })
        ));
        // A rule in an undeclared chain does not parse.
        assert!(
            legacy_chains(
                "*filter\n:INPUT ACCEPT [0:0]\n-A ghost -j DROP\nCOMMIT\n",
                AddressFamily::Ipv4
            )
            .is_none()
        );
    }
}

mod issue55_dump_variant {
    use super::super::{FirewallObservationError, ReadOnlyRunner, iptables_nft_dumps};

    /// `iptables` and `iptables-save` may be separate alternatives: only the
    /// save command's own variant decides.
    struct Alternatives {
        iptables: &'static str,
        iptables_save: &'static str,
    }

    impl ReadOnlyRunner for Alternatives {
        fn run(
            &self,
            program: &'static str,
            args: &[&str],
        ) -> Result<Vec<u8>, FirewallObservationError> {
            match (program, args) {
                ("iptables", ["--version"]) => Ok(self.iptables.as_bytes().to_vec()),
                ("iptables-save" | "ip6tables-save", ["--version"]) => {
                    Ok(self.iptables_save.as_bytes().to_vec())
                }
                ("iptables-save" | "ip6tables-save", ["-c"]) => {
                    Ok(b"*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n".to_vec())
                }
                _ => Err(FirewallObservationError::Unavailable { program }),
            }
        }

        fn kernel_release(&self) -> Result<String, FirewallObservationError> {
            Ok("6.8.0".into())
        }
    }

    #[test]
    fn the_save_command_variant_decides_whether_dumps_correlate() {
        let nft_save = iptables_nft_dumps(&Alternatives {
            iptables: "iptables v1.8.10 (legacy)",
            iptables_save: "iptables-save v1.8.10 (nf_tables)",
        });
        assert!(nft_save.ipv4.is_some() && nft_save.ipv6.is_some());
        let legacy_save = iptables_nft_dumps(&Alternatives {
            iptables: "iptables v1.8.10 (nf_tables)",
            iptables_save: "iptables-save v1.8.10 (legacy)",
        });
        assert!(legacy_save.ipv4.is_none() && legacy_save.ipv6.is_none());
    }
}

#[test]
fn output_interfaces_are_conditions_not_opaque_matches() {
    use manyfw_core::backend::{Condition, RuleItem};
    let has_output_interface = |chains: &[manyfw_core::backend::ForeignChain], name: &str| {
        chains.iter().flat_map(|chain| &chain.rules).any(|rule| {
            rule.items.iter().any(|item| {
                matches!(item, RuleItem::Match(Condition::OutputInterface { names, .. }) if names == &[name.to_owned()])
            })
        })
    };
    // iptables `-o docker0` (a `+` pattern stays opaque).
    let dump = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -o docker0 -j ACCEPT\n-A FORWARD -o veth+ -j ACCEPT\nCOMMIT\n";
    let legacy = super::legacy_observation_from_dump(
        dump.as_bytes(),
        manyfw_core::backend::AddressFamily::Ipv4,
        &["filter".to_owned()],
    )
    .unwrap();
    assert!(has_output_interface(&legacy.chains, "docker0"));
    assert!(
        legacy
            .chains
            .iter()
            .flat_map(|chain| &chain.rules)
            .any(|rule| {
                rule.items
                    .iter()
                    .any(|item| matches!(item, RuleItem::Match(Condition::Opaque { .. })))
            })
    );
    // nft `oifname "docker0"`.
    let ruleset = serde_json::json!({"nftables":[
        {"table":{"family":"inet","name":"site","handle":1}},
        {"chain":{"family":"inet","table":"site","name":"forward","handle":2,"type":"filter","hook":"forward","prio":0,"policy":"accept"}},
        {"rule":{"family":"inet","table":"site","chain":"forward","handle":3,"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},
            {"accept":null}]}}
    ]});
    let structured =
        super::structured::nft_foreign_ruleset(&ruleset, &super::IptablesNftDumps::default());
    assert!(has_output_interface(&structured.chains, "docker0"));
}

/// #65 stage-2 re-audit: a wildcard publication (no host address) is
/// verified only through a path that translates local destinations only.
mod local_destination_proof {
    use super::*;

    fn wildcard() -> DockerNatMapping {
        DockerNatMapping {
            link_local_to_input: false,
            host_address: None,
            host_port: 18080,
            protocol: TransportProtocol::Tcp,
            container_port: 8080,
            source_subnets: vec!["198.18.51.2/32".parse().unwrap()],
            targets: vec!["172.18.0.2".parse().unwrap()],
            own_bridge: None,
        }
    }

    fn fib_local() -> serde_json::Value {
        serde_json::json!({"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}})
    }

    fn dnat_rule(chain: &str, handle: u64) -> serde_json::Value {
        serde_json::json!({"rule":{"family":"ip","table":"docker-bridges","chain":chain,"handle":handle,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
            {"dnat":{"addr":"172.18.0.2","port":8080}}
        ]}})
    }

    fn base(name: &str) -> serde_json::Value {
        serde_json::json!({"chain":{"family":"ip","table":"docker-bridges","name":name,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}})
    }

    fn jump(from: &str, to: &str, handle: u64, guarded: bool) -> serde_json::Value {
        let mut expr = Vec::new();
        if guarded {
            expr.push(fib_local());
        }
        expr.push(serde_json::json!({"jump":{"target":to}}));
        serde_json::json!({"rule":{"family":"ip","table":"docker-bridges","chain":from,"handle":handle,"expr":expr}})
    }

    /// Docker's shape: the base chain jumps, guarded, to the child chain
    /// holding the DNAT.
    fn guarded_child() -> serde_json::Value {
        serde_json::json!({"nftables":[
            base("nat-PREROUTING"),
            {"chain":{"family":"ip","table":"docker-bridges","name":"nat-prerouting-and-output"}},
            jump("nat-PREROUTING", "nat-prerouting-and-output", 1, true),
            dnat_rule("nat-prerouting-and-output", 2)
        ]})
    }

    #[test]
    fn a_guarded_child_chain_verifies_a_wildcard_publication() {
        let interfaces = std::collections::BTreeSet::new();
        let document = guarded_child();
        let rule = nft_json_docker_dnat(&document, &wildcard(), &interfaces).unwrap();
        let identities = docker_dnat_identity(
            &document,
            "",
            &wildcard(),
            &DockerNatEvidence::NftRules(vec![rule]),
        )
        .unwrap();
        assert!(identities.iter().all(|identity| identity.local_only));
        // The guard on the DNAT rule itself is a proof too.
        let mut own_guard = serde_json::json!({"nftables":[base("nat-PREROUTING"), dnat_rule("nat-PREROUTING", 3)]});
        own_guard["nftables"][1]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .insert(0, fib_local());
        assert!(nft_json_docker_dnat(&own_guard, &wildcard(), &interfaces).is_some());
    }

    #[test]
    fn an_unguarded_direct_base_chain_rule_does_not_verify_a_wildcard_publication() {
        let interfaces = std::collections::BTreeSet::new();
        // The DNAT directly in the prerouting base chain, without the guard:
        // it would translate forwarded traffic to any destination.
        let direct = serde_json::json!({"nftables":[base("nat-PREROUTING"), dnat_rule("nat-PREROUTING", 3)]});
        assert!(nft_json_docker_dnat(&direct, &wildcard(), &interfaces).is_none());
        let identities = docker_dnat_identity(
            &direct,
            "",
            &wildcard(),
            &DockerNatEvidence::NftRules(vec![direct["nftables"][1]["rule"].clone()]),
        )
        .unwrap();
        assert!(identities.iter().all(|identity| !identity.local_only));
        // A child chain also reached by an unguarded jump.
        let mut twice = guarded_child();
        twice["nftables"].as_array_mut().unwrap().push(jump(
            "nat-PREROUTING",
            "nat-prerouting-and-output",
            4,
            false,
        ));
        assert!(nft_json_docker_dnat(&twice, &wildcard(), &interfaces).is_none());
        // A publication that names its host address matches it exactly: the
        // direct rule with that address still verifies.
        let mut addressed = direct.clone();
        addressed["nftables"][1]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .insert(0, serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"198.18.51.1"}}));
        let mapping = DockerNatMapping {
            link_local_to_input: false,
            host_address: Some("198.18.51.1".parse().unwrap()),
            ..wildcard()
        };
        assert!(nft_json_docker_dnat(&addressed, &mapping, &interfaces).is_some());
    }

    #[test]
    fn iptables_wildcard_publications_need_the_local_address_type_guard() {
        let interfaces = std::collections::BTreeSet::from(["eth0".to_owned()]);
        let dump = |prerouting: &str| {
            format!(
                ":PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n{prerouting}\n-A DOCKER ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080"
            )
        };
        let guarded = dump("-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER");
        assert!(iptables_save_docker_dnat(&guarded, &wildcard(), true, &interfaces).is_some());
        let unguarded = dump("-A PREROUTING -j DOCKER");
        assert!(iptables_save_docker_dnat(&unguarded, &wildcard(), true, &interfaces).is_none());
        // The identity carries the proof only for the guarded dump, and only
        // when the listing shows the same guard on the same jump: the proof
        // never comes from the save text alone.
        let listing = |guarded: bool| {
            let mut jump = Vec::new();
            if guarded {
                jump.push(serde_json::json!({"xt":{"type":"match","name":"addrtype"}}));
            }
            jump.push(serde_json::json!({"jump":{"target":"DOCKER"}}));
            serde_json::json!({"nftables":[
                {"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
                {"chain":{"family":"ip","table":"nat","name":"DOCKER"}},
                {"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":1,"expr":jump}},
                {"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":2,"expr":[
                    {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-test"}},
                    {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
                    {"xt":{"type":"target","name":"DNAT"}}]}}
            ]})
        };
        let line = "-A DOCKER ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080";
        let evidence = DockerNatEvidence::IptablesSaveRules {
            program: "iptables-save".into(),
            rules: vec![line.into()],
        };
        let proved = |listing: &serde_json::Value, saved: &str| {
            docker_dnat_identity(listing, saved, &wildcard(), &evidence)
                .is_some_and(|identities| identities.iter().all(|identity| identity.local_only))
        };
        assert!(proved(&listing(true), &guarded));
        assert!(!proved(&listing(false), &unguarded));
        // The save text claims the guard the listed jump does not carry (or
        // the other way round): contradictory evidence locates nothing.
        assert!(docker_dnat_identity(&listing(false), &guarded, &wildcard(), &evidence).is_none());
        assert!(docker_dnat_identity(&listing(true), &unguarded, &wildcard(), &evidence).is_none());
    }

    /// #65 stage-2 third audit: the proof covers every control-flow
    /// transfer to the DNAT's chain, recursively. Each case keeps Docker's
    /// guarded jump and adds one indirect edge; any edge the proof cannot
    /// account for leaves the wildcard mapping unverified.
    #[test]
    fn every_indirect_transfer_to_the_dnat_chain_must_be_accounted_for() {
        let interfaces = std::collections::BTreeSet::new();
        let verifies = |document: &serde_json::Value| {
            let Some(rule) = nft_json_docker_dnat(document, &wildcard(), &interfaces) else {
                return false;
            };
            docker_dnat_identity(
                document,
                "",
                &wildcard(),
                &DockerNatEvidence::NftRules(vec![rule]),
            )
            .is_some_and(|identities| identities.iter().all(|identity| identity.local_only))
        };
        let with = |extra: Vec<serde_json::Value>| {
            let mut document = guarded_child();
            document["nftables"].as_array_mut().unwrap().extend(extra);
            document
        };
        let child = "nat-prerouting-and-output";
        let regular = |name: &str| serde_json::json!({"chain":{"family":"ip","table":"docker-bridges","name":name}});
        assert!(verifies(&guarded_child()), "Docker's shape");
        // An intermediate chain reached only through the guard: accounted.
        assert!(verifies(&with(vec![
            regular("mid"),
            jump("nat-PREROUTING", "mid", 10, true),
            jump("mid", child, 11, false),
        ])));
        // An unguarded intermediate chain.
        assert!(!verifies(&with(vec![
            regular("mid"),
            jump("nat-PREROUTING", "mid", 10, false),
            jump("mid", child, 11, false),
        ])));
        // Two levels deep, the outer one unguarded.
        assert!(!verifies(&with(vec![
            regular("outer"),
            regular("mid"),
            jump("nat-PREROUTING", "outer", 10, false),
            jump("outer", "mid", 11, false),
            jump("mid", child, 12, false),
        ])));
        // A guarded goto.
        assert!(!verifies(&with(vec![serde_json::json!({"rule":{
            "family":"ip","table":"docker-bridges","chain":"nat-PREROUTING","handle":10,
            "expr":[fib_local(), {"goto":{"target":child}}]}})])));
        // An anonymous verdict map, guarded or not.
        for guard in [true, false] {
            let mut expr = Vec::new();
            if guard {
                expr.push(fib_local());
            }
            expr.push(serde_json::json!({"vmap":{
                "key":{"payload":{"protocol":"tcp","field":"dport"}},
                "data":{"set":[[18080,{"jump":{"target":child}}]]}}}));
            assert!(!verifies(&with(vec![serde_json::json!({"rule":{
                "family":"ip","table":"docker-bridges","chain":"nat-PREROUTING","handle":10,
                "expr":expr}})])));
        }
        // A named verdict map: its map object names the chain.
        assert!(!verifies(&with(vec![
            serde_json::json!({"map":{"family":"ip","table":"docker-bridges","name":"ports",
                "type":"inet_service","map":"verdict",
                "elem":[[18080,{"jump":{"target":child}}]]}}),
            serde_json::json!({"rule":{"family":"ip","table":"docker-bridges",
                "chain":"nat-PREROUTING","handle":10,"expr":[fib_local(),
                {"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":"@ports"}}]}}),
        ])));
        // A guard after a statement that is not a match.
        assert!(!verifies(&with(vec![serde_json::json!({"rule":{
            "family":"ip","table":"docker-bridges","chain":"nat-PREROUTING","handle":10,
            "expr":[{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}, fib_local(),
                {"jump":{"target":child}}]}})])));
        // The same chain name in another table is not a transfer.
        assert!(verifies(&with(vec![serde_json::json!({"rule":{
            "family":"ip","table":"other","chain":"PREROUTING","handle":10,
            "expr":[{"jump":{"target":child}}]}})])));
    }

    /// The iptables counterpart: only guarded `-j DOCKER` from PREROUTING
    /// or OUTPUT accounts for a transfer to DOCKER.
    #[test]
    fn every_iptables_transfer_to_docker_must_be_a_guarded_hook_jump() {
        let interfaces = std::collections::BTreeSet::from(["eth0".to_owned()]);
        let dump = |extra: &str| {
            format!(
                ":PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:DOCKER - [0:0]\n:MID - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n{extra}\n-A DOCKER ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080"
            )
        };
        let verifies = |extra: &str| {
            let dump = dump(extra);
            iptables_docker_local_only(&dump)
                && iptables_save_docker_dnat(&dump, &wildcard(), true, &interfaces).is_some()
        };
        // Docker's shape, OUTPUT jump included.
        assert!(verifies(
            "-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER"
        ));
        // An intermediate user chain, even when guarded on the way in.
        assert!(!verifies(
            "-A PREROUTING -m addrtype --dst-type LOCAL -j MID\n-A MID -j DOCKER"
        ));
        assert!(!verifies("-A MID -m addrtype --dst-type LOCAL -j DOCKER"));
        // A guarded goto.
        assert!(!verifies(
            "-A PREROUTING -m addrtype --dst-type LOCAL -g DOCKER"
        ));
        // An unguarded or negated OUTPUT jump.
        assert!(!verifies("-A OUTPUT -j DOCKER"));
        assert!(!verifies(
            "-A OUTPUT -m addrtype ! --dst-type LOCAL -j DOCKER"
        ));
    }
}

/// #65 stage-2 re-audit: the NAT verifier and the translation search read
/// one consistent capture.
mod single_capture {
    use super::*;
    use std::cell::RefCell;

    /// Outputs per exact invocation, each a sequence (the last repeats).
    struct SequenceRunner {
        outputs: BTreeMap<String, Vec<Vec<u8>>>,
        reads: RefCell<BTreeMap<String, usize>>,
        legacy: Result<Option<Vec<String>>, FirewallObservationError>,
    }

    impl SequenceRunner {
        fn new(outputs: &[(&str, Vec<Vec<u8>>)]) -> Self {
            Self {
                outputs: outputs
                    .iter()
                    .map(|(key, values)| ((*key).to_owned(), values.clone()))
                    .collect(),
                reads: RefCell::new(BTreeMap::new()),
                legacy: Ok(None),
            }
        }
    }

    impl ReadOnlyRunner for SequenceRunner {
        fn run(
            &self,
            program: &'static str,
            args: &[&str],
        ) -> Result<Vec<u8>, FirewallObservationError> {
            let key = invocation(program, args);
            let values = self
                .outputs
                .get(&key)
                .ok_or(FirewallObservationError::Unavailable { program })?;
            let mut reads = self.reads.borrow_mut();
            let read = reads.entry(key).or_default();
            let value = values[(*read).min(values.len() - 1)].clone();
            *read += 1;
            Ok(value)
        }

        fn kernel_release(&self) -> Result<String, FirewallObservationError> {
            Ok("6.8.0".into())
        }

        fn legacy_table_names(
            &self,
            _: AddressFamily,
        ) -> Result<Option<Vec<String>>, FirewallObservationError> {
            self.legacy.clone()
        }
    }

    /// #65 stage-2 third audit: a legacy table-name read that failed is
    /// replayed as that failure, never as "no legacy tables".
    #[test]
    fn a_failed_legacy_table_read_is_replayed_as_a_failure() {
        let mapping = DockerNatMapping {
            link_local_to_input: false,
            host_address: Some("198.18.51.1".parse().unwrap()),
            host_port: 18080,
            protocol: TransportProtocol::Tcp,
            container_port: 8080,
            source_subnets: vec!["198.18.51.2/32".parse().unwrap()],
            targets: vec!["172.18.0.2".parse().unwrap()],
            own_bridge: None,
        };
        let mut denied = runner(vec![listing(1)], DUMP);
        denied.legacy = Err(FirewallObservationError::PermissionDenied);
        let captured = capture_firewall_with(&denied, scope()).unwrap();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert_eq!(
                captured.legacy_table_names(family),
                Err(FirewallObservationError::PermissionDenied)
            );
        }
        // The legacy state is unknown, and the verifier cannot run.
        assert!(!captured.legacy().limitations.is_empty());
        assert!(verify_docker_nat_captured(&mapping, &captured).is_err());
        // Positive control: an absent table-names file is "no legacy
        // tables".
        let absent = runner(vec![listing(1)], DUMP);
        let captured = capture_firewall_with(&absent, scope()).unwrap();
        assert_eq!(captured.legacy_table_names(AddressFamily::Ipv4), Ok(None));
        assert!(captured.legacy().limitations.is_empty());
    }

    const DUMP: &str = "*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A DOCKER -d 198.18.51.1/32 ! -i br-test -p tcp -m tcp --dport 18080 -j DNAT --to-destination 172.18.0.2:8080\nCOMMIT\n";

    fn listing(docker_rules: usize) -> Vec<u8> {
        let mut entries = vec![
            serde_json::json!({"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}}),
            serde_json::json!({"chain":{"family":"ip","table":"nat","name":"DOCKER"}}),
            serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":1,"expr":[
                {"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}},
                {"counter":{"packets":0,"bytes":0}},
                {"jump":{"target":"DOCKER"}}
            ]}}),
        ];
        for handle in 0..docker_rules {
            entries.push(serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":10 + handle,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"198.18.51.1"}},
                {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"br-test"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
                {"counter":{"packets":0,"bytes":0}},
                {"xt":{"type":"target","name":"DNAT"}}
            ]}}));
        }
        serde_json::to_vec(&serde_json::json!({"nftables": entries})).unwrap()
    }

    fn runner(listings: Vec<Vec<u8>>, nat_dump: &str) -> SequenceRunner {
        SequenceRunner::new(&[
            ("nft -j list ruleset", listings),
            (
                "iptables-save --version",
                vec![b"iptables-save v1.8.10 (nf_tables)".to_vec()],
            ),
            ("iptables-save -c", vec![nat_dump.as_bytes().to_vec()]),
        ])
    }

    fn scope() -> CaptureScope {
        CaptureScope {
            nat: true,
            observation: false,
        }
    }

    /// Cross-family audit (b): the normalized iptables-legacy evidence is
    /// sampled again in the consistency pass, so a legacy chain that
    /// appears (or an unreadable legacy read that appears) while the
    /// capture runs is an inconsistent capture, never a bare-hook claim;
    /// counters alone are no churn.
    #[test]
    fn iptables_legacy_state_that_changes_during_a_capture_is_inconsistent() {
        let legacy_runner = |dumps: Vec<&str>| {
            let sequence = |dumps: &[&str]| dumps.iter().map(|d| d.as_bytes().to_vec()).collect();
            let mut runner = SequenceRunner::new(&[
                ("nft -j list ruleset", vec![listing(1)]),
                (
                    "iptables-save --version",
                    vec![b"iptables-save v1.8.10 (nf_tables)".to_vec()],
                ),
                ("iptables-save -c", vec![DUMP.as_bytes().to_vec()]),
                ("iptables-legacy-save -c", sequence(&dumps)),
                ("ip6tables-legacy-save -c", sequence(&dumps)),
            ]);
            runner.legacy = Ok(Some(vec!["filter".to_owned()]));
            runner
        };
        let before = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n";
        let with_output = "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
        let with_rule =
            "*filter\n:INPUT ACCEPT [0:0]\n[1:60] -A INPUT -p tcp --dport 443 -j DROP\nCOMMIT\n";
        let with_rule_counted =
            "*filter\n:INPUT ACCEPT [0:0]\n[9:540] -A INPUT -p tcp --dport 443 -j DROP\nCOMMIT\n";
        // A base chain appears between the reads: inconsistent.
        for (label, second) in [("a new chain", with_output), ("a new rule", with_rule)] {
            let churn = legacy_runner(vec![before, second]);
            assert!(
                matches!(
                    capture_firewall_with(&churn, scope()),
                    Err(FirewallObservationError::Inconsistent { .. })
                ),
                "{label}"
            );
        }
        // A read that becomes unreadable between the reads: inconsistent.
        let unreadable = legacy_runner(vec![
            before,
            "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\n",
        ]);
        assert!(matches!(
            capture_firewall_with(&unreadable, scope()),
            Err(FirewallObservationError::Inconsistent { .. })
        ));
        // Controls: a steady legacy state, and counters alone, are consistent.
        assert!(capture_firewall_with(&legacy_runner(vec![before, before]), scope()).is_ok());
        assert!(
            capture_firewall_with(&legacy_runner(vec![with_rule, with_rule_counted]), scope())
                .is_ok()
        );
        // No legacy tables at all: nothing to sample, as before.
        assert!(capture_firewall_with(&runner(vec![listing(1)], DUMP), scope()).is_ok());
    }

    #[test]
    fn a_listing_that_changes_between_reads_is_an_inconsistent_capture() {
        // The DNAT rule removed while the dumps were read.
        let removed = runner(vec![listing(1), listing(0)], DUMP);
        assert!(matches!(
            capture_firewall_with(&removed, scope()),
            Err(FirewallObservationError::Inconsistent { detail })
                if detail.contains("changed while it was captured")
        ));
        // Only counters moved: the same capture.
        let mut busier: serde_json::Value = serde_json::from_slice(&listing(1)).unwrap();
        busier["nftables"][2]["rule"]["expr"][1]["counter"]["packets"] = serde_json::json!(9);
        let counters = runner(vec![listing(1), serde_json::to_vec(&busier).unwrap()], DUMP);
        assert!(capture_firewall_with(&counters, scope()).is_ok());
    }

    /// The elements of ManyFW's owned `docker_src_*` sets are volatile (timed,
    /// counting down, rewritten by docker-sync): they never make a capture
    /// inconsistent. Everything else of the same listing still does, and so
    /// do a foreign table's elements, their countdowns apart.
    #[test]
    fn owned_source_set_elements_are_volatile_and_nothing_else_is() {
        let with_set = |table: &str, name: &str, elements: serde_json::Value| {
            let mut value: serde_json::Value = serde_json::from_slice(&listing(1)).unwrap();
            value["nftables"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"set":{
                    "family":"inet","table":table,"name":name,"type":"ipv4_addr",
                    "flags":["timeout"],"timeout":30,"elem":elements
                }}));
            serde_json::to_vec(&value).unwrap()
        };
        let elem = |expires: u32| serde_json::json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":expires}}]);
        let owned = "docker_src_0123456789abcdef_v4_a";
        // The countdown ticking, an element added, and one expired: the same capture.
        for (first, last) in [
            (elem(25), elem(24)),
            (serde_json::json!([]), elem(30)),
            (elem(1), serde_json::json!([])),
        ] {
            let steady = runner(
                vec![
                    with_set("manyfw", owned, first.clone()),
                    with_set("manyfw", owned, last.clone()),
                ],
                DUMP,
            );
            assert!(
                capture_firewall_with(&steady, scope()).is_ok(),
                "{first} -> {last}"
            );
        }
        // A foreign table's identically named set, and a differently named set
        // of ManyFW's table, keep their elements: only a countdown is no
        // change.
        for (table, name) in [("foreign", owned), ("manyfw", "not_ours")] {
            let ticking = runner(
                vec![
                    with_set(table, name, elem(25)),
                    with_set(table, name, elem(24)),
                ],
                DUMP,
            );
            assert!(capture_firewall_with(&ticking, scope()).is_ok());
            let changed = runner(
                vec![
                    with_set(table, name, elem(25)),
                    with_set(table, name, serde_json::json!([])),
                ],
                DUMP,
            );
            assert!(
                matches!(
                    capture_firewall_with(&changed, scope()),
                    Err(FirewallObservationError::Inconsistent { .. })
                ),
                "{table} {name}"
            );
        }
        // The owned set's declaration and the rules are still compared: a
        // changed timeout, and a removed rule, are inconsistent.
        let mut retimed: serde_json::Value =
            serde_json::from_slice(&with_set("manyfw", owned, elem(25))).unwrap();
        retimed["nftables"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["set"]["timeout"] = serde_json::json!(60);
        let declaration = runner(
            vec![
                with_set("manyfw", owned, elem(25)),
                serde_json::to_vec(&retimed).unwrap(),
            ],
            DUMP,
        );
        assert!(capture_firewall_with(&declaration, scope()).is_err());
    }

    #[test]
    fn a_dump_that_does_not_line_up_with_the_listing_is_an_inconsistent_capture() {
        // The listing has no DOCKER rule (removed), or two (replaced by a
        // different rule set), while the dump shows one.
        for docker_rules in [0, 2] {
            let mismatched = runner(vec![listing(docker_rules)], DUMP);
            assert!(
                matches!(
                    capture_firewall_with(&mismatched, scope()),
                    Err(FirewallObservationError::Inconsistent { detail })
                        if detail.contains("does not describe the nftables listing")
                ),
                "{docker_rules}"
            );
        }
        // #65 stage-2 third audit: equal counts are not enough. The same
        // number of rules with another DOCKER rule (equal-count
        // replacement), or a PREROUTING jump without the dump's guard.
        let mut replaced: serde_json::Value = serde_json::from_slice(&listing(1)).unwrap();
        replaced["nftables"][3]["rule"]["expr"][2]["match"]["right"] = serde_json::json!(18081);
        let mut unguarded: serde_json::Value = serde_json::from_slice(&listing(1)).unwrap();
        unguarded["nftables"][2]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        for (case, changed) in [("replaced", replaced), ("unguarded", unguarded)] {
            let mismatched = runner(vec![serde_json::to_vec(&changed).unwrap()], DUMP);
            assert!(
                matches!(
                    capture_firewall_with(&mismatched, scope()),
                    Err(FirewallObservationError::Inconsistent { detail })
                        if detail.contains("does not describe the nftables listing")
                ),
                "{case}"
            );
        }
    }

    /// KVM run 47414055784: the producer refused a genuine Docker host in
    /// iptables mode (Ubuntu 24.04, iptables 1.8.10 nf_tables, nft 1.0.9)
    /// as an inconsistent capture. The committed real capture of such a host
    /// is captured consistently; its nat dump locates Docker's wildcard
    /// publication (18081 to 172.17.0.2:8080) in the listing with the
    /// local-destination proof, and the translation search reads it.
    #[test]
    fn a_real_docker_iptables_host_is_captured_consistently() {
        macro_rules! captured {
            ($name:literal) => {
                include_bytes!(concat!(
                    "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/captured/",
                    $name
                ))
                .to_vec()
            };
        }
        let live = SequenceRunner::new(&[
            (
                "nft -j list ruleset",
                vec![captured!("docker-iptables-published-ruleset.json")],
            ),
            (
                "iptables-save -c",
                vec![captured!("docker-iptables-published-iptables-save-v4.txt")],
            ),
            (
                "ip6tables-save -c",
                vec![captured!("docker-iptables-published-ip6tables-save-v6.txt")],
            ),
            (
                "iptables-save --version",
                vec![b"iptables-save v1.8.10 (nf_tables)".to_vec()],
            ),
            (
                "ip6tables-save --version",
                vec![b"ip6tables-save v1.8.10 (nf_tables)".to_vec()],
            ),
        ]);
        let mut captured = capture_firewall_with(&live, scope()).unwrap();
        captured.live_ip = false;
        captured.outputs.insert(
            "ip -j address show".into(),
            captured!("docker-iptables-published-addresses.json"),
        );
        let mapping = DockerNatMapping {
            link_local_to_input: false,
            host_address: None,
            host_port: 18081,
            protocol: TransportProtocol::Tcp,
            container_port: 8080,
            source_subnets: vec!["198.51.100.7/32".parse().unwrap()],
            targets: vec!["172.17.0.2".parse().unwrap()],
            own_bridge: None,
        };
        // The verifier runs on the capture without a capture error. (It does
        // not verify this wildcard mapping: docker0 holds an IPv4 address,
        // so Docker's `! -i docker0` cannot be proven to admit every
        // ingress interface; that limit predates the correlation.)
        assert_eq!(verify_docker_nat_captured(&mapping, &captured), Ok(None));
        // Docker's rule, read from the one nat dump, is located in the
        // listing with the local-destination proof.
        let listing = captured.listing().unwrap();
        let nat = nat_dump(&captured, "iptables-save").unwrap();
        let line = "-A DOCKER ! -i docker0 -p tcp -m tcp --dport 18081 -j DNAT --to-destination 172.17.0.2:8080";
        assert!(nat.lines().any(|saved| saved == line), "{nat}");
        let identities = docker_dnat_identity(
            &listing,
            &nat,
            &mapping,
            &DockerNatEvidence::IptablesSaveRules {
                program: "iptables-save".into(),
                rules: vec![line.into()],
            },
        )
        .expect("Docker's rule is located in the real listing");
        assert_eq!(identities.len(), 1);
        assert!(identities[0].local_only);
        assert_eq!(
            conflicting_port_translations_captured(
                AddressFamily::Ipv4,
                &mapping,
                OwnTranslation::Identity(&identities),
                &captured,
            )
            .unwrap(),
            Vec::<String>::new()
        );
    }

    /// #65 stage-2 Opus audit, N1: an in-place `iptables -R` between the
    /// dump's reads keeps the nft rule (and its handle; the xtables options
    /// are opaque to nft), so only the dump read again shows it.
    #[test]
    fn a_dump_that_changes_between_reads_is_an_inconsistent_capture() {
        let replaced = DUMP.replace("172.18.0.2:8080", "172.18.0.9:8080");
        let sequence = |dumps: Vec<&str>| {
            let mut live = runner(vec![listing(1)], DUMP);
            live.outputs.insert(
                "iptables-save -c".into(),
                dumps.iter().map(|dump| dump.as_bytes().to_vec()).collect(),
            );
            live
        };
        assert!(matches!(
            capture_firewall_with(&sequence(vec![DUMP, &replaced]), scope()),
            Err(FirewallObservationError::Inconsistent { detail })
                if detail.contains("iptables-save nat table changed")
        ));
        // Only counters moved (a rule's, a chain policy's): the same capture.
        let busier = DUMP
            .replace(":PREROUTING ACCEPT [0:0]", ":PREROUTING ACCEPT [12:720]")
            .replace("-A DOCKER", "[3:180] -A DOCKER");
        capture_firewall_with(&sequence(vec![DUMP, &busier]), scope()).unwrap();
    }

    #[test]
    fn verification_and_the_translation_search_replay_one_capture() {
        let live = runner(vec![listing(1)], DUMP);
        let mut captured = capture_firewall_with(&live, scope()).unwrap();
        // Hermetic: the host network reads the verifier makes are part of
        // the fixture, never the test host's.
        captured.live_ip = false;
        captured.outputs.insert(
            "ip -j address show".into(),
            br#"[{"ifname":"eth0","addr_info":[{"family":"inet","local":"198.18.51.1"}]}]"#
                .to_vec(),
        );
        captured.outputs.insert(
            "ip -j route get 198.18.51.1".into(),
            br#"[{"type":"local","dst":"198.18.51.1"}]"#.to_vec(),
        );
        let mapping = DockerNatMapping {
            link_local_to_input: false,
            host_address: Some("198.18.51.1".parse().unwrap()),
            host_port: 18080,
            protocol: TransportProtocol::Tcp,
            container_port: 8080,
            source_subnets: vec!["198.18.51.2/32".parse().unwrap()],
            targets: vec!["172.18.0.2".parse().unwrap()],
            own_bridge: None,
        };
        let reads_before = live.reads.borrow().clone();
        let identities = verify_docker_nat_captured(&mapping, &captured)
            .unwrap()
            .unwrap();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].handle, 10);
        assert!(identities[0].local_only);
        let conflicts = conflicting_port_translations_captured(
            AddressFamily::Ipv4,
            &mapping,
            OwnTranslation::Identity(&identities),
            &captured,
        )
        .unwrap();
        assert!(conflicts.is_empty(), "{conflicts:?}");
        // Neither read the live firewall again.
        assert_eq!(*live.reads.borrow(), reads_before);
    }
}

/// #65 stage-2 re-audit: the by-target reading (publication drops) exempts a
/// same-target translation of another rule; the identity reading (v2
/// allows) does not.
#[test]
fn by_target_and_identity_readings_differ_only_for_same_target_rules() {
    let mapping = translation_mapping();
    let (_, mut native, _) = native_nft_dnat_fixture();
    native["nftables"][1]["rule"]["handle"] = serde_json::json!(7);
    let evidence = DockerNatEvidence::NftRules(vec![native["nftables"][1]["rule"].clone()]);
    let identities = docker_dnat_identity(&native, "", &mapping, &evidence).unwrap();
    let mut other = native["nftables"][1].clone();
    other["rule"]["handle"] = serde_json::json!(8);
    other["rule"]["expr"][0]["match"]["right"] = serde_json::json!("203.0.113.9");
    native["nftables"].as_array_mut().unwrap().push(other);
    let captured = CapturedFirewall {
        outputs: BTreeMap::from([
            (
                "nft -j list ruleset".to_owned(),
                serde_json::to_vec(&native).unwrap(),
            ),
            ("iptables-save -c".to_owned(), Vec::new()),
        ]),
        ..CapturedFirewall::default()
    };
    let read = |own| {
        conflicting_port_translations_captured(AddressFamily::Ipv4, &mapping, own, &captured)
            .unwrap()
    };
    assert_eq!(read(OwnTranslation::Identity(&identities)).len(), 1);
    assert!(read(OwnTranslation::Target).is_empty());
    // A translation to another target is a conflict in both readings.
    let mut foreign = native.clone();
    foreign["nftables"][2]["rule"]["expr"][2] =
        serde_json::json!({"dnat":{"addr":"10.9.9.9","port":8080}});
    let captured = CapturedFirewall {
        outputs: BTreeMap::from([
            (
                "nft -j list ruleset".to_owned(),
                serde_json::to_vec(&foreign).unwrap(),
            ),
            ("iptables-save -c".to_owned(), Vec::new()),
        ]),
        ..CapturedFirewall::default()
    };
    for own in [
        OwnTranslation::Identity(&identities),
        OwnTranslation::Target,
    ] {
        assert_eq!(
            conflicting_port_translations_captured(AddressFamily::Ipv4, &mapping, own, &captured)
                .unwrap()
                .len(),
            1
        );
    }
}

/// #65 stage-2 Opus audit, wildcard allows (`docker run -p 8080:80`): Docker
/// excludes the target network's own bridge as ingress (`! -i docker0`,
/// `iifname != "docker0"`), which holds an address of the family. The real
/// KVM captures are exactly this case.
mod wildcard_allow {
    use super::*;

    macro_rules! captured {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../manyfw-cli/src/nft_apply/fixtures/conflicts/captured/",
                $name
            ))
            .to_vec()
        };
    }

    /// The local table of a host holding `addresses` (one local route each),
    /// of one family, as `ip -j [-6] route show table local` lists it.
    fn local_routes(addresses: &serde_json::Value, ipv6: bool) -> Vec<u8> {
        let routes = addresses
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|link| link["addr_info"].as_array().cloned().unwrap_or_default())
            .filter(|address| {
                address["local"]
                    .as_str()
                    .is_some_and(|local| local.contains(':') == ipv6)
            })
            .map(|address| serde_json::json!({"type":"local","dst":address["local"]}))
            .collect::<Vec<_>>();
        serde_json::to_vec(&routes).unwrap()
    }

    /// One capture of a real host: its listing, its dumps, and its `ip`
    /// reads, with the edits `edit` makes (a changed exclusion).
    fn capture(
        ruleset: Vec<u8>,
        v4: Vec<u8>,
        v6: Vec<u8>,
        addresses: Vec<u8>,
        edit: &dyn Fn(String) -> String,
    ) -> CapturedFirewall {
        let text = |bytes: Vec<u8>| edit(String::from_utf8(bytes).unwrap()).into_bytes();
        let addresses_json: serde_json::Value = serde_json::from_slice(&addresses).unwrap();
        CapturedFirewall {
            outputs: BTreeMap::from([
                ("nft -j list ruleset".to_owned(), text(ruleset)),
                ("iptables-save -c".to_owned(), text(v4)),
                ("ip6tables-save -c".to_owned(), text(v6)),
                (
                    "iptables-save --version".to_owned(),
                    b"iptables-save v1.8.10 (nf_tables)".to_vec(),
                ),
                (
                    "ip6tables-save --version".to_owned(),
                    b"ip6tables-save v1.8.10 (nf_tables)".to_vec(),
                ),
                ("ip -j address show".to_owned(), text(addresses.clone())),
                (
                    "ip -j route show table local".to_owned(),
                    local_routes(&addresses_json, false),
                ),
                (
                    "ip -j -6 route show table local".to_owned(),
                    local_routes(&addresses_json, true),
                ),
            ]),
            ..CapturedFirewall::default()
        }
    }

    fn iptables_host(edit: &dyn Fn(String) -> String) -> CapturedFirewall {
        capture(
            captured!("docker-iptables-published-ruleset.json"),
            captured!("docker-iptables-published-iptables-save-v4.txt"),
            captured!("docker-iptables-published-ip6tables-save-v6.txt"),
            captured!("docker-iptables-published-addresses.json"),
            edit,
        )
    }

    fn native_host(edit: &dyn Fn(String) -> String) -> CapturedFirewall {
        capture(
            captured!("docker-nftables-published-ruleset.json"),
            captured!("docker-nftables-published-iptables-save-v4.txt"),
            captured!("docker-nftables-published-ip6tables-save-v6.txt"),
            captured!("docker-nftables-published-addresses.json"),
            edit,
        )
    }

    /// `-p 18081:8080` to 172.17.0.2, on every address; an allow passes
    /// its bridge, a drop none.
    fn wildcard(own_bridge: Option<&str>) -> DockerNatMapping {
        DockerNatMapping {
            link_local_to_input: false,
            host_address: None,
            host_port: 18081,
            protocol: TransportProtocol::Tcp,
            container_port: 8080,
            source_subnets: vec!["198.51.100.7/32".parse().unwrap()],
            targets: vec!["172.17.0.2".parse().unwrap()],
            own_bridge: own_bridge.map(str::to_owned),
        }
    }

    fn unchanged(text: String) -> String {
        text
    }

    #[test]
    fn the_real_wildcard_publications_verify_for_an_allow_in_both_modes() {
        for (mode, host) in [
            ("iptables", iptables_host(&unchanged)),
            ("nftables", native_host(&unchanged)),
        ] {
            let identities = verify_docker_nat_captured(&wildcard(Some("docker0")), &host)
                .unwrap()
                .unwrap_or_else(|| panic!("{mode}: the wildcard allow's DNAT is not verified"));
            assert_eq!(identities.len(), 1, "{mode}");
            assert!(identities[0].local_only, "{mode}");
            assert_eq!(identities[0].excluded_ingress, ["docker0"], "{mode}");
            // A drop passes no bridge: unchanged, not verified.
            assert_eq!(
                verify_docker_nat_captured(&wildcard(None), &host),
                Ok(None),
                "{mode}"
            );
            // Another bridge passed as the target's own: docker0 stays an
            // ingress interface the rule excludes, so not verified.
            assert_eq!(
                verify_docker_nat_captured(&wildcard(Some("br-other")), &host),
                Ok(None),
                "{mode}"
            );
        }
    }

    /// The rule excludes an interface the publication is reachable on that
    /// is not the target's own bridge: `enp0s2` (the uplink), or another
    /// network's bridge `br-x` holding its gateway address.
    #[test]
    fn excluding_another_ingress_interface_is_refused_in_both_modes() {
        let br_x = |text: String| {
            text.trim_start().replacen(
                '[',
                r#"[{"ifname":"br-x","addr_info":[{"family":"inet","local":"172.30.0.1"}]},"#,
                1,
            )
        };
        for excluded in ["enp0s2", "br-x"] {
            let edit = |text: String| {
                let text = if text.trim_start().starts_with('[') {
                    br_x(text)
                } else {
                    text
                };
                text.replace("! -i docker0 -p tcp -m tcp --dport 18081", &format!("! -i {excluded} -p tcp -m tcp --dport 18081"))
                    .replace(
                        r#""right": "docker0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18081}"#,
                        &format!(r#""right": "{excluded}"}}}}, {{"match": {{"op": "==", "left": {{"payload": {{"protocol": "tcp", "field": "dport"}}}}, "right": 18081}}"#),
                    )
            };
            for (mode, host) in [
                ("iptables", iptables_host(&edit)),
                ("nftables", native_host(&edit)),
            ] {
                // The edit reached the listing (and the dump).
                assert!(
                    String::from_utf8_lossy(&host.outputs["nft -j list ruleset"])
                        .contains(&format!(r#""right": "{excluded}""#)),
                    "{mode} {excluded}: fixture edit"
                );
                if excluded == "br-x" {
                    assert!(
                        String::from_utf8_lossy(&host.outputs["ip -j address show"])
                            .contains("br-x")
                    );
                }
                assert_eq!(
                    verify_docker_nat_captured(&wildcard(Some("docker0")), &host),
                    Ok(None),
                    "{mode}: ! -i {excluded}"
                );
            }
        }
    }

    /// Unreadable local routes: nothing is proven disjoint from a wildcard
    /// publication's local destination, so Docker's direct-routing drop in
    /// native mode keeps it unverified.
    #[test]
    fn unknown_local_destinations_keep_the_native_wildcard_unverified() {
        for unread in [
            "ip -j route show table local",
            "ip -j -6 route show table local",
        ] {
            let mut host = native_host(&unchanged);
            host.outputs.remove(unread);
            assert_eq!(
                verify_docker_nat_captured(&wildcard(Some("docker0")), &host),
                Ok(None),
                "{unread}"
            );
        }
    }

    /// #65 stage-2 re-audit, N-b: only a v2 allow (a mapping naming its own
    /// bridge) proves Docker's direct-routing drop disjoint from a wildcard
    /// publication through this host's local destinations. A drop (v1) does
    /// not, so it stays unverified as before, even where the docker0
    /// exclusion is not in the way.
    #[test]
    fn only_an_allow_proves_the_raw_drop_disjoint_for_a_wildcard() {
        // The native host's DNAT without its `iifname != "docker0"`.
        let without_exclusion = |text: String| {
            text.replace(
                r#"{"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "docker0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18081}}"#,
                r#"{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18081}}"#,
            )
        };
        let host = native_host(&without_exclusion);
        assert!(
            !String::from_utf8_lossy(&host.outputs["nft -j list ruleset"])
                .contains(r#""right": "docker0"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18081"#),
            "fixture edit"
        );
        let allow = verify_docker_nat_captured(&wildcard(Some("docker0")), &host).unwrap();
        assert!(allow.is_some_and(|identities| identities[0].excluded_ingress.is_empty()));
        assert_eq!(verify_docker_nat_captured(&wildcard(None), &host), Ok(None));
    }
}

/// #65 stage-3 audit, N1: a `bridge` (or `arp`, `netdev`) chain on the
/// output hook is no evidence of the IP output hook the planner requires
/// for OUTPUT rules (Apply counts only `ip`, `ip6`, and `inet` chains); an
/// IP-family one is, and other hooks keep their observations.
#[test]
fn only_ip_family_chains_observe_the_output_hook() {
    let output_hooks = |data: &[u8]| {
        parse_nftables(data)
            .unwrap()
            .hooks
            .into_iter()
            .filter(|hook| hook.hook == Hook::Output)
            .collect::<Vec<_>>()
    };
    for family in ["bridge", "arp", "netdev"] {
        let data = format!(
            r#"{{"nftables":[{{"chain":{{"family":"{family}","table":"t","name":"out","type":"filter","hook":"output","prio":0,"policy":"accept"}}}}]}}"#
        );
        assert!(output_hooks(data.as_bytes()).is_empty(), "{family}");
    }
    for family in ["ip", "ip6", "inet"] {
        let data = format!(
            r#"{{"nftables":[{{"chain":{{"family":"{family}","table":"t","name":"out","type":"filter","hook":"output","prio":-150,"policy":"accept"}}}}]}}"#
        );
        let hooks = output_hooks(data.as_bytes());
        assert_eq!(hooks.len(), 1, "{family}");
        assert_eq!(hooks[0].priority, Some(-150));
    }
    // A bridge chain on another hook is observed as before.
    let data = br#"{"nftables":[{"chain":{"family":"bridge","table":"t","name":"in","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}"#;
    assert_eq!(parse_nftables(data).unwrap().hooks.len(), 1);
}

/// A host whose nft listing is `{"nftables":[]}` and whose iptables
/// frontends answer `v4` and `v6` for `-save -c`.
struct EmptyDumpRunner {
    v4: Result<Vec<u8>, FirewallObservationError>,
    v6: Result<Vec<u8>, FirewallObservationError>,
    versions: bool,
}

impl ReadOnlyRunner for EmptyDumpRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        match (program, args) {
            ("nft", ["-j", "list", "ruleset"]) => Ok(br#"{"nftables":[]}"#.to_vec()),
            ("nft", ["--version"]) => Ok(b"nftables v1.1.3".to_vec()),
            ("iptables", ["--version"]) if self.versions => {
                Ok(b"iptables v1.8.10 (nf_tables)".to_vec())
            }
            ("ip6tables", ["--version"]) if self.versions => {
                Ok(b"ip6tables v1.8.10 (nf_tables)".to_vec())
            }
            ("iptables-save", ["-c"]) => self.v4.clone(),
            ("ip6tables-save", ["-c"]) => self.v6.clone(),
            _ => Err(FirewallObservationError::Unavailable { program }),
        }
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        Ok("6.8.0-test".into())
    }
}

const HEADER_ONLY: &[u8] = b"# Generated by iptables-save v1.8.10 (nf_tables) on Wed Dec  9 10:00:00 2026\n# Completed on Wed Dec  9 10:00:00 2026\n";

fn observe_empty(
    v4: Result<Vec<u8>, FirewallObservationError>,
    v6: Result<Vec<u8>, FirewallObservationError>,
    versions: bool,
) -> BackendObservationSet {
    observe_with(&EmptyDumpRunner { v4, v6, versions })
}

/// A SUCCESSFUL dump with no table (the frontend's header and trailer only,
/// or nothing) is an observed, empty family when the frontend's version is
/// known: a bare host is not an incomplete observation.
#[test]
fn a_successful_iptables_dump_with_no_table_is_an_observed_empty_family() {
    for dump in [
        HEADER_ONLY,
        b"",
        b"\n",
        b"# only a comment\n\n# and another\n",
    ] {
        let set = observe_empty(Ok(dump.to_vec()), Ok(dump.to_vec()), true);
        assert_eq!(
            set.complete,
            CapabilityState::Supported,
            "{dump:?}: {:?}",
            set.limitations
        );
        // Only the listing's own ownership limitation remains.
        assert_eq!(
            set.limitations,
            vec![NFTABLES_OWNERSHIP_LIMITATION.to_owned()]
        );
        assert!(
            set.family_limitations.is_empty(),
            "{:?}",
            set.family_limitations
        );
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert_eq!(
                set.family_completeness[&(BackendKind::Iptables, family)],
                CapabilityState::Supported
            );
        }
        // No iptables observation is invented: the nftables one is alone.
        assert_eq!(set.observations.len(), 1);
        assert_eq!(set.observations[0].backend, BackendKind::Nftables);
    }
    // One empty family and one with a table.
    let table = b"# g\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n".to_vec();
    let set = observe_empty(Ok(HEADER_ONLY.to_vec()), Ok(table), true);
    assert_eq!(set.complete, CapabilityState::Supported);
    assert!(
        set.observations
            .iter()
            .any(|value| value.backend == BackendKind::Iptables)
    );
}

/// Nothing else is read as empty: a failed or unavailable dump, a dump with
/// content that does not parse, an unfinished table, and an empty dump of a
/// frontend whose version is unknown all still limit the observation.
#[test]
fn only_a_successful_dump_with_no_table_and_a_known_frontend_is_empty() {
    let incomplete = |v4, v6, versions| {
        let set = observe_empty(v4, v6, versions);
        assert_eq!(
            set.complete,
            CapabilityState::Unknown,
            "{:?}",
            set.family_completeness
        );
        set
    };
    // A failed read.
    let set = incomplete(
        Err(FirewallObservationError::PermissionDenied),
        Err(FirewallObservationError::PermissionDenied),
        true,
    );
    assert!(
        set.limitations
            .iter()
            .any(|text| text.contains("neither iptables"))
    );
    let set = incomplete(
        Err(FirewallObservationError::Failed {
            program: "iptables-save",
            code: Some(1),
        }),
        Err(FirewallObservationError::Unavailable {
            program: "ip6tables-save",
        }),
        true,
    );
    assert!(
        set.family_limitations
            .values()
            .flatten()
            .any(|text| text.contains("observation failed"))
    );
    // Content that does not parse, and an unfinished table.
    for garbage in [
        &b"garbage\n"[..],
        b"# g\n*filter\n:INPUT ACCEPT [0:0]\n",
        b"-A INPUT -j DROP\n",
        &[0xff, 0xfe][..],
    ] {
        let set = incomplete(Ok(garbage.to_vec()), Ok(garbage.to_vec()), true);
        assert!(
            set.family_limitations
                .values()
                .flatten()
                .any(|text| text.contains("response was malformed")),
            "{garbage:?}"
        );
    }
    // An empty dump from a frontend whose version cannot be read.
    let set = incomplete(Ok(HEADER_ONLY.to_vec()), Ok(HEADER_ONLY.to_vec()), false);
    assert!(
        set.family_limitations
            .values()
            .flatten()
            .any(|text| text == "backend version is unknown")
    );
    // One family empty, the other failed: the failed one still limits.
    let set = observe_empty(
        Ok(HEADER_ONLY.to_vec()),
        Err(FirewallObservationError::PermissionDenied),
        true,
    );
    assert!(
        set.family_limitations
            .get(&(BackendKind::Iptables, AddressFamily::Ipv6))
            .is_some_and(|limitations| !limitations.is_empty())
    );
    assert_eq!(
        set.family_completeness[&(BackendKind::Iptables, AddressFamily::Ipv4)],
        CapabilityState::Supported
    );
}

/// Only a program that is not there is `Unavailable`; any other failure to
/// start it is a command failure, which limits the family it reads (for the
/// nftables candidate too).
#[test]
fn only_a_missing_program_is_unavailable_and_other_spawn_errors_limit_the_family() {
    use std::io::{Error, ErrorKind};
    let classify = |kind| spawn_failure(&Error::from(kind), "iptables-save");
    assert_eq!(
        classify(ErrorKind::NotFound),
        FirewallObservationError::Unavailable {
            program: "iptables-save"
        }
    );
    assert_eq!(
        classify(ErrorKind::PermissionDenied),
        FirewallObservationError::PermissionDenied
    );
    for kind in [
        ErrorKind::OutOfMemory,
        ErrorKind::ExecutableFileBusy,
        ErrorKind::ArgumentListTooLong,
        ErrorKind::WouldBlock,
        ErrorKind::Interrupted,
        ErrorKind::Other,
        ErrorKind::InvalidInput,
    ] {
        assert_eq!(
            classify(kind),
            FirewallObservationError::Failed {
                program: "iptables-save",
                code: None
            },
            "{kind:?}"
        );
    }
    // Through a real spawn: a missing program is unavailable, a directory is
    // not an executable (a failure to start that is not "not found").
    let missing = Command::new("manyfw-definitely-not-a-program").output();
    assert_eq!(
        spawn_failure(&missing.unwrap_err(), "x"),
        FirewallObservationError::Unavailable { program: "x" }
    );
    let directory = Command::new("/").output().unwrap_err();
    assert_ne!(directory.kind(), ErrorKind::NotFound);
    assert!(!matches!(
        spawn_failure(&directory, "x"),
        FirewallObservationError::Unavailable { .. }
    ));
    // And through the observation: the family whose dump could not even be
    // started limits the nftables candidate too; a missing program does not.
    let dump = b"# Generated by iptables-save v1.8.10 (nf_tables)\n# Completed\n".to_vec();
    let observed = |error: FirewallObservationError| {
        observe_with(&EmptyDumpRunner {
            v4: Ok(dump.clone()),
            v6: Err(error),
            versions: true,
        })
        .family_limitations
    };
    let started_failing = observed(spawn_failure(
        &Error::from(ErrorKind::OutOfMemory),
        "ip6tables-save",
    ));
    assert!(
        started_failing.contains_key(&(BackendKind::Nftables, AddressFamily::Ipv6)),
        "{started_failing:?}"
    );
    assert!(!started_failing.contains_key(&(BackendKind::Nftables, AddressFamily::Ipv4)));
    let missing = observed(spawn_failure(
        &Error::from(ErrorKind::NotFound),
        "ip6tables-save",
    ));
    assert!(!missing.contains_key(&(BackendKind::Nftables, AddressFamily::Ipv6)));
}

/// A host without iptables: both `-save` reads answer `v4` and `v6`
/// (usually "unavailable"), nft answers `listing`, and the legacy table
/// names and the fixed-location probe answer as given.
struct NoIptablesRunner {
    listing: &'static str,
    v4: FirewallObservationError,
    v6: FirewallObservationError,
    legacy: Result<Option<Vec<String>>, FirewallObservationError>,
    tools_absent: bool,
}

impl NoIptablesRunner {
    fn alpine() -> Self {
        Self {
            listing: r#"{"nftables":[]}"#,
            v4: FirewallObservationError::Unavailable {
                program: "iptables-save",
            },
            v6: FirewallObservationError::Unavailable {
                program: "ip6tables-save",
            },
            legacy: Ok(None),
            tools_absent: true,
        }
    }
}

impl ReadOnlyRunner for NoIptablesRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        match (program, args) {
            ("nft", ["-j", "list", "ruleset"]) => Ok(self.listing.as_bytes().to_vec()),
            ("nft", ["--version"]) => Ok(b"nftables v1.1.3".to_vec()),
            ("iptables-save", ["-c"]) => Err(self.v4.clone()),
            ("ip6tables-save", ["-c"]) => Err(self.v6.clone()),
            _ => Err(FirewallObservationError::Unavailable { program }),
        }
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        Ok("6.12.0-test".into())
    }

    fn legacy_table_names(
        &self,
        _family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        self.legacy.clone()
    }

    fn xtables_tools_absent(&self) -> bool {
        self.tools_absent
    }
}

const NEITHER_IPTABLES: &str = "neither iptables address family was completely observed";

/// ADR-0007 D9: a frontend that is not installed has no rules to show and
/// limits nothing, both families included, when nothing else says xtables is
/// in use.
#[test]
fn a_host_without_iptables_is_a_complete_observation() {
    for legacy in [Ok(None), Ok(Some(Vec::new()))] {
        let set = observe_with(&NoIptablesRunner {
            legacy,
            ..NoIptablesRunner::alpine()
        });
        assert_eq!(set.complete, CapabilityState::Supported);
        assert_eq!(
            set.limitations,
            vec![NFTABLES_OWNERSHIP_LIMITATION.to_owned()]
        );
        assert_eq!(set.observations.len(), 1);
        assert_eq!(set.observations[0].backend, BackendKind::Nftables);
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert!(
                !set.family_limitations
                    .contains_key(&(BackendKind::Nftables, family))
            );
            // Nothing claims an iptables family was observed.
            assert_eq!(
                set.family_completeness[&(BackendKind::Iptables, family)],
                CapabilityState::Unknown
            );
        }
    }
}

/// Anything short of proven absence keeps the observation blocked.
#[test]
fn a_host_that_may_have_xtables_stays_blocked() {
    let blocked = |runner: NoIptablesRunner, label: &str| {
        let set = observe_with(&runner);
        assert_eq!(set.complete, CapabilityState::Unknown, "{label}");
        assert!(
            set.limitations.iter().any(|text| text == NEITHER_IPTABLES),
            "{label}: {:?}",
            set.limitations
        );
        set
    };
    // One family absent, the other one failed or denied.
    for failed in [
        FirewallObservationError::PermissionDenied,
        FirewallObservationError::Failed {
            program: "ip6tables-save",
            code: Some(1),
        },
    ] {
        blocked(
            NoIptablesRunner {
                v6: failed.clone(),
                ..NoIptablesRunner::alpine()
            },
            "one failed (IPv6)",
        );
        blocked(
            NoIptablesRunner {
                v4: failed,
                ..NoIptablesRunner::alpine()
            },
            "one failed (IPv4)",
        );
    }
    // The tools are not on PATH but not proven absent.
    blocked(
        NoIptablesRunner {
            tools_absent: false,
            ..NoIptablesRunner::alpine()
        },
        "installed outside PATH",
    );
    // Active legacy tables, and an unreadable table-names file.
    for legacy in [
        Ok(Some(vec!["filter".to_owned()])),
        Err(FirewallObservationError::PermissionDenied),
        Err(FirewallObservationError::Unavailable {
            program: "/proc/net/ip_tables_names",
        }),
    ] {
        blocked(
            NoIptablesRunner {
                legacy,
                ..NoIptablesRunner::alpine()
            },
            "legacy",
        );
    }
    // iptables-nft rules left in the kernel, whose xtables parameters no
    // dump can give: in a rule of any table and depth.
    for listing in [
        r#"{"nftables":[
            {"table":{"family":"ip","name":"filter"}},
            {"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[{"xt":{"type":"match","name":"conntrack"}},{"drop":null}]}}
        ]}"#,
        r#"{"nftables":[
            {"rule":{"family":"ip6","table":"mangle","chain":"c","handle":2,"expr":[{"xt":null}]}}
        ]}"#,
    ] {
        let set = blocked(
            NoIptablesRunner {
                listing,
                ..NoIptablesRunner::alpine()
            },
            "xt rules",
        );
        // They are unknown rules to the conflict analysis too.
        assert!(
            set.observations[0]
                .rules
                .iter()
                .all(|rule| !rule.analyzable)
        );
    }
}

/// A restricted PATH cannot make installed tools look absent: the fixed
/// distribution directories are checked by name.
#[test]
fn a_tool_at_a_fixed_location_is_not_absent() {
    let root = std::env::temp_dir().join(format!("manyfw-xtables-{}", std::process::id()));
    let sbin = root.join("sbin");
    std::fs::create_dir_all(&sbin).unwrap();
    let missing = root.join("missing");
    let directories = [sbin.as_path(), missing.as_path()];
    assert!(xtables_tools_absent_in(&directories));
    std::fs::write(sbin.join("nft"), b"").unwrap();
    assert!(xtables_tools_absent_in(&directories));
    for tool in [
        "iptables",
        "ip6tables",
        "iptables-save",
        "ip6tables-save",
        "iptables-nft-save",
        "iptables-legacy-save",
        "xtables-nft-multi",
        "xtables-legacy-multi",
        "iptables-nft",
        "iptables-legacy",
        "ip6tables-nft",
        "ip6tables-legacy",
        "iptables-restore",
        "ip6tables-restore",
        "iptables-nft-restore",
        "iptables-legacy-restore",
        "ip6tables-nft-restore",
        "ip6tables-legacy-restore",
    ] {
        std::fs::write(sbin.join(tool), b"").unwrap();
        assert!(!xtables_tools_absent_in(&directories), "{tool}");
        std::fs::remove_file(sbin.join(tool)).unwrap();
    }
    // A dangling link is an installation, and a directory that cannot be
    // searched proves nothing.
    std::os::unix::fs::symlink(root.join("nowhere"), sbin.join("iptables")).unwrap();
    assert!(!xtables_tools_absent_in(&directories));
    std::fs::remove_file(sbin.join("iptables")).unwrap();
    let file = root.join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(!xtables_tools_absent_in(&[file.as_path()]));
    std::fs::remove_dir_all(&root).unwrap();
}

/// Apply plans from a capture: it records the probe and replays it, and a
/// capture that does not record it proves no absence.
#[test]
fn a_capture_records_that_the_xtables_tools_are_absent() {
    for tools_absent in [true, false] {
        let captured = capture_firewall_with(
            &NoIptablesRunner {
                tools_absent,
                ..NoIptablesRunner::alpine()
            },
            CaptureScope {
                nat: false,
                observation: true,
            },
        )
        .unwrap();
        let set = observe_captured_firewall(&captured);
        assert_eq!(
            set.complete == CapabilityState::Supported,
            tools_absent,
            "{:?}",
            set.limitations
        );
    }
    assert_eq!(
        observe_captured_firewall(&CapturedFirewall {
            outputs: BTreeMap::from([(
                "nft -j list ruleset".to_owned(),
                br#"{"nftables":[]}"#.to_vec()
            )]),
            ..CapturedFirewall::default()
        })
        .complete,
        CapabilityState::Unknown
    );
}

/// UFW's `rt` drop and `hl` accepts are read (ADR-0007, owner decision
/// 2026-12-24) as undecided matches: the ruleset is fully read, and no rule of
/// theirs counts as unconditional or as not matching, options or not.
/// `recent` keeps being unread.
#[test]
fn rt_and_hl_are_undecided_matches_and_recent_stays_unread() {
    use manyfw_core::backend::{Condition, ForeignRuleset, RuleItem, Statement};
    let ruleset = |rules: &str| ForeignRuleset {
        statements_observed: true,
        chains: structured::legacy_chains(
            &format!("*filter\n:INPUT ACCEPT [0:0]\n{rules}COMMIT\n"),
            manyfw_core::backend::AddressFamily::Ipv6,
        )
        .expect("the dump parses"),
        ..ForeignRuleset::default()
    };
    let read = ruleset(
        "-A INPUT -m rt --rt-type 0 -j DROP\n-A INPUT -p ipv6-icmp -m hl --hl-eq 255 -j ACCEPT\n-A INPUT -m rt -j ACCEPT\n-A INPUT -m hl ! --hl-eq 1 -j DROP\n",
    );
    assert!(read.fully_read(), "{:?}", read.unreadable_statements());
    let rules = &read.chains[0].rules;
    assert_eq!(rules.len(), 4);
    for (rule, verdict) in rules.iter().zip([
        Statement::Drop,
        Statement::Accept,
        Statement::Accept,
        Statement::Drop,
    ]) {
        assert!(
            rule.items.iter().any(|item| matches!(
                item,
                RuleItem::Match(Condition::Opaque { detail })
                    if detail.starts_with("xt match rt") || detail.starts_with("xt match hl")
            )),
            "{rule:?}"
        );
        assert_eq!(rule.items.last(), Some(&RuleItem::Statement(verdict)));
    }
    assert!(!ruleset("-A INPUT -m recent --set --name DEFAULT --rsource\n").fully_read());
}

/// A TCP 22 allow to this host, from any source of `family`.
fn ssh_allow(family: manyfw_core::backend::AddressFamily) -> manyfw_core::backend::PlanOperation {
    use manyfw_core::PortScope;
    use manyfw_core::backend::{AddressFamily, PacketPath, PlanOperation};
    let any: ipnet::IpNet = match family {
        AddressFamily::Ipv4 => "0.0.0.0/0",
        AddressFamily::Ipv6 => "::/0",
    }
    .parse()
    .unwrap();
    PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::default(),
        source_set: None,
        rule_id: "ssh".into(),
        source: manyfw_core::Selector::Cidr(any),
        source_interfaces: Vec::new(),
        source_subnets: Box::new(vec![any]),
        destination: manyfw_core::Selector::Host("local-host".into()),
        priority: 1,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: PacketPath::Input,
        family,
        action: manyfw_core::Action::Allow,
        protocol: manyfw_core::Protocol::Tcp,
        ports: PortScope::Specific(vec![manyfw_core::PortRange { start: 22, end: 22 }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::new(None),
        managed_resource: Some("manyfw-input-v4".into()),
        destination_subnets: Box::default(),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    }
}

/// `connmark` is read as undecided, like `mark`: it never proves that a rule
/// does or does not match.
#[test]
fn a_connmark_match_never_clears_an_allow() {
    use manyfw_core::backend::{AddressFamily, ForeignRuleset, analyze_foreign_state};
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let analyse = |rules: &str| {
            let ruleset = ForeignRuleset {
                statements_observed: true,
                chains: structured::legacy_chains(
                    &format!("*filter\n:INPUT ACCEPT [0:0]\n{rules}COMMIT\n"),
                    family,
                )
                .expect("the dump parses"),
                ..ForeignRuleset::default()
            };
            assert!(ruleset.fully_read(), "{rules}");
            analyze_foreign_state(&[ssh_allow(family)], &[], Some(&ruleset)).refusal()
        };
        for rules in [
            "-A INPUT -m connmark --mark 0x1 -j DROP\n",
            "-A INPUT -m connmark ! --mark 0x1 -j ACCEPT\n-A INPUT -j DROP\n",
        ] {
            let refusal = analyse(rules).unwrap_or_else(|| panic!("{family:?}: {rules}"));
            assert!(refusal.contains("may conflict"), "{refusal}");
        }
        assert_eq!(analyse("-A INPUT -m connmark --mark 0x1 -j ACCEPT\n"), None);
    }
}

/// A `set` or `map` statement may end rule evaluation (its embedded limit is
/// exceeded, or the element cannot be added), so what follows it in the rule
/// is conditional: read as an undecided match, never as a no-op (audit M1).
#[test]
fn set_and_map_statements_are_undecided_matches() {
    use manyfw_core::backend::{Condition, RuleItem, Statement};
    use serde_json::json;
    let limit = json!([{"limit": {"rate": 3, "burst": 5, "per": "minute"}}]);
    for statement in [
        json!({"set": {"op": "add", "elem": {"payload": {"protocol": "ip", "field": "saddr"}}, "set": "@ssh", "stmt": limit}}),
        json!({"set": {"op": "update", "elem": {"payload": {"protocol": "ip", "field": "saddr"}}, "set": "@ssh"}}),
        json!({"set": {"op": "delete", "elem": {"payload": {"protocol": "ip", "field": "saddr"}}, "set": "@ssh"}}),
        json!({"map": {"op": "add", "elem": {"payload": {"protocol": "ip", "field": "saddr"}}, "data": 1, "map": "@seen"}}),
    ] {
        let listing = json!({"nftables": [
            {"table": {"family": "inet", "name": "site"}},
            {"chain": {"family": "inet", "table": "site", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
            {"rule": {"family": "inet", "table": "site", "chain": "input", "handle": 2, "expr": [statement, {"accept": null}]}}
        ]});
        let ruleset = nft_foreign_ruleset(&listing, &IptablesNftDumps::default());
        assert!(
            ruleset.fully_read(),
            "{:?}",
            ruleset.unreadable_statements()
        );
        let items = &ruleset.chains[0].rules[0].items;
        assert!(
            matches!(&items[0], RuleItem::Match(Condition::Opaque { detail }) if detail.starts_with("nft ")),
            "{statement}: {items:?}"
        );
        assert_eq!(
            items[1],
            RuleItem::Statement(Statement::Accept),
            "{statement}"
        );
    }
}

/// One table holding the set `s` and, per element of `rules`, an INPUT rule.
fn set_listing(mut set: serde_json::Value, rules: &[serde_json::Value]) -> serde_json::Value {
    use serde_json::json;
    for (key, value) in [("family", "inet"), ("table", "t"), ("name", "s")] {
        set[key] = json!(value);
    }
    let mut entries = vec![
        json!({"table": {"family": "inet", "name": "t"}}),
        json!({ "set": set }),
        json!({"chain": {"family": "inet", "table": "t", "name": "input", "type": "filter",
            "hook": "input", "prio": 0, "policy": "accept"}}),
    ];
    for (index, expr) in rules.iter().enumerate() {
        entries.push(
            json!({"rule": {"family": "inet", "table": "t", "chain": "input",
            "handle": index + 2, "expr": expr}}),
        );
    }
    json!({ "nftables": entries })
}

fn lookup(protocol: &str, field: &str, operator: &str) -> serde_json::Value {
    serde_json::json!({"match": {"op": operator,
        "left": {"payload": {"protocol": protocol, "field": field}}, "right": "@s"}})
}

/// The items of the first rule of `set_listing`.
fn set_items(listing: &serde_json::Value) -> Vec<manyfw_core::backend::RuleItem> {
    let ruleset = super::structured::nft_foreign_ruleset(listing, &Default::default());
    assert!(
        ruleset.unanalysable.is_empty(),
        "{:?}",
        ruleset.unanalysable
    );
    ruleset.chains[0].rules[0].items.clone()
}

/// The condition a set lookup was read as, `None` when it stayed undecided.
fn read_set(listing: &serde_json::Value) -> Option<manyfw_core::backend::Condition> {
    use manyfw_core::backend::{Condition, RuleItem};
    set_items(listing).into_iter().find_map(|item| match item {
        RuleItem::Match(Condition::NamedSet { condition, .. }) => Some(*condition),
        _ => None,
    })
}

#[test]
fn named_sets_of_the_read_types_become_their_elements() {
    use manyfw_core::PortRange;
    use manyfw_core::backend::{AddressFamily, Condition, RuleItem};
    use serde_json::json;
    let drop = |lookup: serde_json::Value| vec![json!([lookup, {"drop": null}])];
    let sources = |networks: &[&str]| Condition::SourceAddress {
        negated: false,
        networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
    };
    // fail2ban's set has no flags; an empty one holds no `elem` key.
    let fail2ban = json!({"type": "ipv4_addr", "handle": 1, "elem": ["203.0.113.9"]});
    assert_eq!(
        read_set(&set_listing(
            fail2ban.clone(),
            &drop(lookup("ip", "saddr", "=="))
        )),
        Some(sources(&["203.0.113.9/32"]))
    );
    assert_eq!(
        read_set(&set_listing(
            json!({"type": "ipv4_addr"}),
            &drop(lookup("ip", "saddr", "=="))
        )),
        Some(sources(&[]))
    );
    assert_eq!(
        set_items(&set_listing(fail2ban, &drop(lookup("ip", "saddr", "=="))))[0],
        RuleItem::Match(Condition::Family(AddressFamily::Ipv4))
    );
    // Ranges and prefixes, adjacent ones included.
    let interval = json!({"type": "ipv4_addr", "flags": ["interval"], "auto-merge": true,
        "elem": [{"range": ["10.0.0.1", "10.0.0.4"]}, "10.0.0.5",
            {"prefix": {"addr": "10.0.1.0", "len": 24}},
            {"range": ["255.255.255.254", "255.255.255.255"]}]});
    assert_eq!(
        read_set(&set_listing(interval, &drop(lookup("ip", "saddr", "==")))),
        Some(sources(&[
            "10.0.0.1/32",
            "10.0.0.2/31",
            "10.0.0.4/32",
            "10.0.0.5/32",
            "10.0.1.0/24",
            "255.255.255.254/31",
        ]))
    );
    let ipv6 = json!({"type": "ipv6_addr", "stmt": [{"counter": null}],
        "elem": [{"elem": {"val": "2001:db8::1", "comment": "c",
            "counter": {"packets": 1, "bytes": 2}}}]});
    assert_eq!(
        read_set(&set_listing(ipv6, &drop(lookup("ip6", "daddr", "!=")))),
        Some(Condition::DestinationAddress {
            negated: true,
            networks: vec!["2001:db8::1/128".parse().unwrap()],
        })
    );
    let ports = json!({"type": "inet_service", "flags": ["constant", "interval"],
        "elem": [22, {"range": [8000, 8001]}]});
    let listing = set_listing(ports, &drop(lookup("tcp", "dport", "==")));
    assert_eq!(
        read_set(&listing),
        Some(Condition::DestinationPort {
            negated: false,
            ranges: vec![
                PortRange { start: 22, end: 22 },
                PortRange {
                    start: 8000,
                    end: 8001
                },
            ],
        })
    );
    assert_eq!(
        set_items(&listing)[0],
        RuleItem::Match(Condition::Protocol {
            negated: false,
            protocols: vec!["tcp".into()],
        })
    );
    let protocols = json!({"type": "inet_proto", "elem": ["tcp", 17]});
    let by_protocol = json!({"match": {"op": "==", "left": {"meta": {"key": "l4proto"}},
        "right": "@s"}});
    assert_eq!(
        read_set(&set_listing(protocols, &drop(by_protocol))),
        Some(Condition::Protocol {
            negated: false,
            protocols: vec!["tcp".into(), "17".into()],
        })
    );
}

/// Elements that can expire are judged only where that narrows a drop, and a
/// set the packet path can fill, or anything not read exactly, never.
#[test]
fn unstable_or_unreadable_named_sets_stay_undecided() {
    use serde_json::{Value, json};
    let set = |extra: Value| {
        let mut set = json!({"type": "ipv4_addr", "elem": ["203.0.113.9"]});
        for (key, value) in extra.as_object().unwrap() {
            set[key] = value.clone();
        }
        set
    };
    let rule = |operator: &str, verdict: Value| json!([lookup("ip", "saddr", operator), verdict]);
    let drop = || rule("==", json!({"drop": null}));
    let read = |set: Value, rules: &[Value]| read_set(&set_listing(set, rules)).is_some();
    let expires = |set: Value, rules: &[Value]| {
        set_items(&set_listing(set, rules)).iter().any(|item| {
            matches!(
                item,
                manyfw_core::backend::RuleItem::Match(manyfw_core::backend::Condition::NamedSet {
                    expires: true,
                    ..
                })
            )
        })
    };
    let stable = set(json!({}));
    assert!(!expires(stable.clone(), &[drop()]));
    for verdict in ["drop", "accept", "return"] {
        for operator in ["==", "!="] {
            let mut verdict_object = json!({});
            verdict_object[verdict] = Value::Null;
            assert!(
                read(stable.clone(), &[rule(operator, verdict_object.clone())]),
                "{operator} {verdict}"
            );
        }
    }
    for timed in [
        set(json!({"flags": ["timeout"]})),
        set(json!({"timeout": 600})),
        set(json!({"elem": [{"elem": {"val": "203.0.113.9", "timeout": 60, "expires": 3}}]})),
    ] {
        assert!(expires(timed.clone(), &[drop()]), "{timed}");
        assert!(
            read(timed.clone(), &[rule("==", json!({"reject": null}))]),
            "{timed}"
        );
        for shielding in [
            rule("!=", json!({"drop": null})),
            rule("==", json!({"accept": null})),
            rule("==", json!({"return": null})),
        ] {
            assert!(
                !read(timed.clone(), std::slice::from_ref(&shielding)),
                "{timed} {shielding}"
            );
        }
    }

    // A rule anywhere in the table that changes the set.
    let update = |op: &str| {
        json!([{"set": {"op": op, "elem": {"payload": {"protocol": "ip", "field": "saddr"}},
            "set": "@s"}}])
    };
    for changing in [
        update("add"),
        update("update"),
        update("delete"),
        json!([{"meter": {"name": "s", "key": {"payload": {"protocol": "ip", "field": "saddr"}},
            "stmt": {"limit": {"rate": 1, "per": "second"}}}}]),
        json!([{"set": null, "drop": null}]),
        // Which set it changes cannot be told, so any may be.
        json!([{"set": {"op": "add", "set": 7,
            "elem": {"payload": {"protocol": "ip", "field": "saddr"}}}}]),
        json!([{"set": {"op": "add",
            "elem": {"payload": {"protocol": "ip", "field": "saddr"}}}}]),
    ] {
        assert!(
            !read(stable.clone(), &[drop(), changing.clone()]),
            "{changing}"
        );
    }

    let too_large: Vec<String> = (0..4097_u32)
        .map(|index| std::net::Ipv4Addr::from(0x0a00_0000 + index * 2).to_string())
        .collect();
    assert!(read(set(json!({"elem": &too_large[..4096]})), &[drop()]));
    assert!(read(json!({"type": "ipv4_addr", "count": 0}), &[drop()]));
    for unreadable in [
        set(json!({"elem": too_large})),
        set(json!({"flags": ["dynamic"]})),
        set(json!({"flags": ["something-new"]})),
        set(json!({"type": "ether_addr"})),
        set(json!({"type": ["ipv4_addr", "inet_service"]})),
        set(json!({"type": {"typeof": {"payload": {"protocol": "ip", "field": "saddr"}}}})),
        set(json!({"type": "ipv6_addr"})),
        set(json!({"unexpected": 1})),
        // Elements the listing counts and does not show.
        json!({"type": "ipv4_addr", "count": 2}),
        set(json!({"stmt": [{"limit": {"rate": 1, "per": "second"}}]})),
        set(json!({"elem": {"range": ["10.0.0.1", "10.0.0.2"]}})),
        set(json!({"elem": [{"concat": ["203.0.113.9", 22]}]})),
        set(json!({"elem": [["203.0.113.9", "accept"]]})),
        set(json!({"elem": ["example.org"]})),
        set(json!({"elem": [{"range": ["10.0.0.2", "10.0.0.1"]}]})),
        set(json!({"elem": [{"elem": {"val": "203.0.113.9", "other": 1}}]})),
    ] {
        assert!(!read(unreadable.clone(), &[drop()]), "{unreadable}");
    }
    // Not declared, and a rule that does more than decide.
    assert!(
        read_set(&set_listing(
            stable.clone(),
            &[json!([{"match": {"op": "==",
        "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@missing"}},
        {"drop": null}])]
        ))
        .is_none()
    );
    for statement in [
        json!({"jump": {"target": "c"}}),
        json!({"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}}),
        json!({"queue": {"num": 1}}),
    ] {
        assert!(
            !read(stable.clone(), &[rule("==", statement.clone())]),
            "{statement}"
        );
    }
}

/// Whether userspace can still edit what a lookup reads: a set or named map
/// without the `constant` flag.
#[test]
fn only_a_constant_set_or_map_is_not_editable() {
    use manyfw_core::backend::{Condition, RuleItem, Statement};
    use serde_json::json;
    for (flags, constant) in [
        (json!([]), false),
        (json!(["interval"]), false),
        (json!(["constant"]), true),
        (json!(["constant", "interval"]), true),
    ] {
        let set = json!({"type": "ipv4_addr", "flags": flags, "elem": ["203.0.113.9"]});
        let listing = set_listing(
            set,
            &[json!([lookup("ip", "saddr", "=="), {"return": null}])],
        );
        assert!(
            set_items(&listing).iter().any(|item| matches!(
                item,
                RuleItem::Match(Condition::NamedSet { constant: read, .. }) if *read == constant
            )),
            "{flags}"
        );
        let map = json!({"nftables": [
            {"table": {"family": "ip", "name": "t"}},
            {"map": {"family": "ip", "table": "t", "name": "m", "type": "ipv4_addr",
                "map": "verdict", "flags": flags, "elem": [["203.0.113.9", {"return": null}]]}},
            {"chain": {"family": "ip", "table": "t", "name": "c", "type": "nat",
                "hook": "prerouting", "prio": -100, "policy": "accept"}},
            {"rule": {"family": "ip", "table": "t", "chain": "c", "handle": 2, "expr": [
                {"vmap": {"key": {"payload": {"protocol": "ip", "field": "saddr"}}, "data": "@m"}}
            ]}},
        ]});
        let items = set_items(&map);
        assert!(
            matches!(
                items.last(),
                Some(RuleItem::Statement(Statement::VerdictMap { editable, .. }))
                    if *editable != constant
            ),
            "{flags}: {items:?}"
        );
    }
    // An inline map is part of the rule: nothing edits it but a new rule.
    let inline = json!({"nftables": [
        {"table": {"family": "ip", "name": "t"}},
        {"chain": {"family": "ip", "table": "t", "name": "c", "type": "nat",
            "hook": "prerouting", "prio": -100, "policy": "accept"}},
        {"rule": {"family": "ip", "table": "t", "chain": "c", "handle": 2, "expr": [
            {"vmap": {"key": {"payload": {"protocol": "ip", "field": "saddr"}},
                "data": {"set": [["203.0.113.9", {"return": null}]]}}}
        ]}},
    ]});
    assert!(matches!(
        set_items(&inline).last(),
        Some(RuleItem::Statement(Statement::VerdictMap {
            editable: false,
            ..
        }))
    ));
}

/// Two reads of a ruleset whose timed elements counted down are one capture.
#[test]
fn a_countdown_is_not_a_change_between_two_reads() {
    let listing = |expires: u32, value: &str| {
        serde_json::to_vec(&serde_json::json!({"nftables": [
            {"set": {"family": "inet", "table": "other", "name": "bans", "type": "ipv4_addr",
                "elem": [{"elem": {"val": value, "timeout": 600, "expires": expires}}]}},
        ]}))
        .unwrap()
    };
    assert_eq!(
        super::canonical_listing(&listing(599, "203.0.113.9")),
        super::canonical_listing(&listing(598, "203.0.113.9"))
    );
    assert_ne!(
        super::canonical_listing(&listing(599, "203.0.113.9")),
        super::canonical_listing(&listing(599, "203.0.113.10"))
    );
}

/// An active quota counts up between the two listings of a capture; its limit
/// is compared.
#[test]
fn what_a_quota_has_used_does_not_break_a_capture() {
    let listing = |bytes: u64, used: u64| {
        serde_json::to_vec(&serde_json::json!({"nftables": [
            {"quota": {"family": "inet", "table": "other", "name": "cap",
                "bytes": bytes, "used": used, "inv": false}},
            {"rule": {"family": "inet", "table": "other", "chain": "out", "expr": [
                {"quota": {"val": 1, "val_unit": "mbytes", "used": used, "used_unit": "bytes"}},
                {"accept": null}
            ]}}
        ]}))
        .unwrap()
    };
    assert_eq!(
        super::canonical_listing(&listing(100, 5)),
        super::canonical_listing(&listing(100, 90))
    );
    assert_ne!(
        super::canonical_listing(&listing(100, 5)),
        super::canonical_listing(&listing(200, 5))
    );
}

/// Tailscale's two `CONNMARK` rules and the wildcard interface names nft
/// lists.
mod tailscale_marks_and_interface_patterns {
    use super::super::structured::{IptablesNftDumps, nft_foreign_ruleset};
    use manyfw_core::backend::{Condition, RuleItem, Statement};
    use serde_json::{Value, json};

    const RESTORE: &str = "-A PREROUTING -m conntrack --ctstate RELATED,ESTABLISHED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000";
    const SAVE: &str = "-A OUTPUT -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000";

    fn xt(kind: &str, name: &str) -> Value {
        json!({"xt": {"type": kind, "name": name}})
    }

    fn restore_listed() -> Vec<Value> {
        vec![
            xt("match", "conntrack"),
            xt("match", "connmark"),
            json!({"counter": {"packets": 3, "bytes": 180}}),
            xt("target", "CONNMARK"),
        ]
    }

    fn save_listed() -> Vec<Value> {
        vec![
            xt("match", "conntrack"),
            json!({"match": {"op": "!=", "left": {"&": [{"meta": {"key": "mark"}}, 16_711_680]}, "right": 0}}),
            json!({"counter": {"packets": 0, "bytes": 0}}),
            xt("target", "CONNMARK"),
        ]
    }

    /// One rule of the `table`'s chain `chain`: its listed expressions and
    /// its dump line.
    struct Rule {
        chain: &'static str,
        listed: Vec<Value>,
        line: String,
    }

    fn rules() -> Vec<Rule> {
        vec![
            Rule {
                chain: "PREROUTING",
                listed: restore_listed(),
                line: RESTORE.into(),
            },
            Rule {
                chain: "OUTPUT",
                listed: save_listed(),
                line: SAVE.into(),
            },
        ]
    }

    /// Which of the rules are read as mark writes only. `dumped` are the
    /// dump's lines; `None` is no dump at all.
    fn proven(
        family: &str,
        table: &str,
        priority: i32,
        rules: &[Rule],
        dumped: Option<Vec<String>>,
    ) -> Vec<bool> {
        let mut entries = vec![json!({"table": {"family": family, "name": table}})];
        for (chain, hook) in [("PREROUTING", "prerouting"), ("OUTPUT", "output")] {
            entries.push(
                json!({"chain": {"family": family, "table": table, "name": chain,
                "type": "filter", "hook": hook, "prio": priority, "policy": "accept"}}),
            );
        }
        for (handle, rule) in rules.iter().enumerate() {
            entries.push(
                json!({"rule": {"family": family, "table": table, "chain": rule.chain,
                "handle": handle, "expr": rule.listed}}),
            );
        }
        let dump = dumped.map(|lines| {
            let lines: String = lines
                .iter()
                .flat_map(|line| ["[0:0] ", line.as_str(), "\n"])
                .collect();
            format!("*{table}\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n{lines}COMMIT\n")
        });
        let dumps = IptablesNftDumps {
            ipv4: dump.clone().filter(|_| family == "ip"),
            ipv6: dump.filter(|_| family == "ip6"),
        };
        let ruleset = nft_foreign_ruleset(&json!({"nftables": entries}), &dumps);
        let mark = [RuleItem::Statement(Statement::Mark)];
        rules
            .iter()
            .map(|rule| {
                let chain = ruleset
                    .chains
                    .iter()
                    .find(|chain| chain.name == rule.chain)
                    .unwrap();
                let position = rules
                    .iter()
                    .enumerate()
                    .filter(|(_, other)| other.chain == rule.chain)
                    .position(|(_, other)| std::ptr::eq(other, rule))
                    .unwrap();
                chain.rules[position].items == mark
            })
            .collect()
    }

    fn lines(rules: &[Rule]) -> Vec<String> {
        rules.iter().map(|rule| rule.line.clone()).collect()
    }

    #[test]
    fn the_exact_tailscale_rules_are_mark_writes_in_both_families() {
        for family in ["ip", "ip6"] {
            let rules = rules();
            assert_eq!(
                proven(family, "mangle", -150, &rules, Some(lines(&rules))),
                [true, true],
                "{family}"
            );
            assert_eq!(proven(family, "mangle", -150, &rules, None), [false, false]);
            // Another table or priority.
            assert_eq!(
                proven(family, "raw", -150, &rules, Some(lines(&rules))),
                [false, false]
            );
            assert_eq!(
                proven(family, "mangle", -149, &rules, Some(lines(&rules))),
                [false, false]
            );
            // The frontend lists another number of rules.
            let mut extra = lines(&rules);
            extra.push(RESTORE.into());
            assert_eq!(
                proven(family, "mangle", -150, &rules, Some(extra)),
                [false, false]
            );
        }
    }

    #[test]
    fn any_other_dump_line_keeps_the_connmark_rule_a_rewrite() {
        for family in ["ip", "ip6"] {
            for (index, from, to) in [
                (0, "--nfmask 0xff0000", "--nfmask 0xffff0000"),
                (0, "--ctmask 0xff0000", "--ctmask 0xffffffff"),
                (0, "--mark 0x0/0xff0000", "--mark 0x0/0xffff00"),
                (0, "! --mark", "--mark"),
                (0, "RELATED,ESTABLISHED", "NEW,RELATED,ESTABLISHED"),
                (0, "--restore-mark", "--save-mark"),
                (0, "--restore-mark", "--set-xmark 0x80000/0xff0000"),
                (0, " --ctmask 0xff0000", ""),
                (0, "-m conntrack", "-i tailscale0 -m conntrack"),
                (
                    0,
                    "--nfmask 0xff0000 --ctmask 0xff0000",
                    "--ctmask 0xff0000 --nfmask 0xff0000",
                ),
                (1, "--ctstate NEW", "--ctstate NEW,ESTABLISHED"),
                (1, "-m mark !", "-m mark"),
                (1, "--save-mark", "--restore-mark"),
                (1, "--nfmask 0xff0000", "--nfmask 0xffffffff"),
                (1, "--ctmask 0xff0000", "--ctmask 0xffff0000"),
            ] {
                let rules = rules();
                let mut dumped = lines(&rules);
                assert!(dumped[index].contains(from), "{from}");
                dumped[index] = dumped[index].replacen(from, to, 1);
                assert!(
                    !proven(family, "mangle", -150, &rules, Some(dumped))[index],
                    "{family}: {from} -> {to}"
                );
            }
        }
    }

    #[test]
    fn a_listing_that_differs_from_the_exact_shape_is_not_proven() {
        for family in ["ip", "ip6"] {
            let extra = json!({"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}});
            let narrower = json!({"match": {"op": "!=", "left": {"&": [{"meta": {"key": "mark"}}, 65_280]}, "right": 0}});
            type Change = fn(&mut Vec<Value>, &Value);
            let changes: [(usize, Change, &Value); 3] = [
                (0, |listed, extra| listed.insert(0, extra.clone()), &extra),
                (1, |listed, extra| listed.insert(0, extra.clone()), &extra),
                (
                    1,
                    |listed, narrower| listed[1] = narrower.clone(),
                    &narrower,
                ),
            ];
            for (index, change, value) in changes {
                let mut rules = rules();
                change(&mut rules[index].listed, value);
                let dumped = lines(&rules);
                assert!(!proven(family, "mangle", -150, &rules, Some(dumped))[index]);
            }
            // Each form on the other's chain.
            let mut swapped = rules();
            swapped[0].chain = "OUTPUT";
            swapped[0].line = RESTORE.replace("-A PREROUTING", "-A OUTPUT");
            swapped[1].chain = "PREROUTING";
            swapped[1].line = SAVE.replace("-A OUTPUT", "-A PREROUTING");
            let dumped = lines(&swapped);
            assert_eq!(
                proven(family, "mangle", -150, &swapped, Some(dumped)),
                [false, false]
            );
            // The line proves only the rule at its own position.
            let mut two = vec![Rule {
                chain: "PREROUTING",
                listed: restore_listed(),
                line: RESTORE.replace("--restore-mark", "--save-mark"),
            }];
            two.extend(rules().into_iter().take(1));
            let dumped = lines(&two);
            assert_eq!(
                proven(family, "mangle", -150, &two, Some(dumped)),
                [false, true]
            );
        }
    }

    fn interface_items(key: &str, op: &str, right: Value) -> Vec<RuleItem> {
        let listing = json!({"nftables": [
            {"chain": {"family": "inet", "table": "t", "name": "c", "type": "filter",
                "hook": "prerouting", "prio": -150, "policy": "accept"}},
            {"rule": {"family": "inet", "table": "t", "chain": "c", "handle": 1, "expr": [
                {"match": {"op": op, "left": {"meta": {"key": key}}, "right": right}}]}},
        ]});
        nft_foreign_ruleset(&listing, &IptablesNftDumps::default()).chains[0].rules[0]
            .items
            .clone()
    }

    fn pattern(output: bool, negated: bool, names: &[&str], prefixes: &[&str]) -> Vec<RuleItem> {
        vec![RuleItem::Match(Condition::InterfacePattern {
            output,
            negated,
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
            literal_possible: false,
        })]
    }

    /// A pattern read from a set, whose elements nft may print unescaped.
    fn set_pattern(
        output: bool,
        negated: bool,
        names: &[&str],
        prefixes: &[&str],
    ) -> Vec<RuleItem> {
        let mut items = pattern(output, negated, names, prefixes);
        let [
            RuleItem::Match(Condition::InterfacePattern {
                literal_possible, ..
            }),
        ] = items.as_mut_slice()
        else {
            unreachable!("pattern builds one interface pattern");
        };
        *literal_possible = true;
        items
    }

    #[test]
    fn a_trailing_asterisk_is_a_prefix_and_an_escaped_one_is_literal() {
        // Inside a set nothing proves the escape, so `en*` may be literal.
        assert_eq!(
            interface_items("iifname", "==", json!({"set": ["en*", "eth*"]})),
            set_pattern(false, false, &[], &["en", "eth"])
        );
        assert_eq!(
            interface_items("iifname", "!=", json!({"set": ["en*"]})),
            set_pattern(false, true, &[], &["en"])
        );
        assert_eq!(
            interface_items("iifname", "!=", json!("en*")),
            pattern(false, true, &[], &["en"])
        );
        assert_eq!(
            interface_items("oifname", "==", json!({"set": ["lo", "wg*", "a\\*"]})),
            set_pattern(true, false, &["lo", "a*"], &["wg"])
        );
        assert_eq!(
            interface_items("iifname", "==", json!("en\\*")),
            vec![RuleItem::Match(Condition::InputInterface {
                negated: false,
                names: vec!["en*".into()],
            })]
        );
        for unread in [
            json!("*"),
            json!("e*n"),
            json!("en**"),
            json!("*en"),
            json!("e*n*"),
            json!("en\\**"),
            json!("@uplinks"),
            json!({"set": ["en*", "*"]}),
        ] {
            let items = interface_items("iifname", "==", unread.clone());
            assert!(
                matches!(
                    items.as_slice(),
                    [RuleItem::Match(Condition::Opaque { .. })]
                ),
                "{unread}: {items:?}"
            );
        }
    }
}

/// A host without iptables, for Docker's native nftables backend: proven
/// absence is an empty nat dump, so its translations are still read, in a
/// capture too.
#[test]
fn a_host_without_iptables_reads_dockers_native_translations() {
    let (mapping, listing, _) = native_nft_dnat_fixture();
    let runner = NoIptablesRunner {
        listing: Box::leak(listing.to_string().into_boxed_str()),
        ..NoIptablesRunner::alpine()
    };
    for scope in [
        CaptureScope {
            nat: true,
            observation: false,
        },
        CaptureScope {
            nat: true,
            observation: true,
        },
    ] {
        let captured = capture_firewall_with(&runner, scope).unwrap();
        let candidates = docker_dnat_candidates(&captured).unwrap();
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.host_port == mapping.host_port),
            "{candidates:?}"
        );
        assert_eq!(nat_dump(&captured, "iptables-save").unwrap(), "");
    }
}

/// Any other failure to read a nat dump stays a failure: absence is proven or
/// it is not.
#[test]
fn an_unproven_absence_of_iptables_is_no_empty_nat_dump() {
    let failures = [
        NoIptablesRunner {
            tools_absent: false,
            ..NoIptablesRunner::alpine()
        },
        NoIptablesRunner {
            legacy: Ok(Some(vec!["nat".into()])),
            ..NoIptablesRunner::alpine()
        },
        NoIptablesRunner {
            legacy: Err(FirewallObservationError::PermissionDenied),
            ..NoIptablesRunner::alpine()
        },
        NoIptablesRunner {
            v4: FirewallObservationError::PermissionDenied,
            ..NoIptablesRunner::alpine()
        },
        NoIptablesRunner {
            v6: FirewallObservationError::Failed {
                program: "ip6tables-save",
                code: Some(1),
            },
            ..NoIptablesRunner::alpine()
        },
        NoIptablesRunner {
            listing: r#"{"nftables":[{"rule":{"expr":[{"xt":{"type":"match"}}]}}]}"#,
            ..NoIptablesRunner::alpine()
        },
    ];
    for runner in failures {
        let captured = capture_firewall_with(
            &runner,
            CaptureScope {
                nat: true,
                observation: false,
            },
        )
        .unwrap();
        assert!(nat_dump(&runner, "iptables-save").is_err());
        assert!(nat_dump(&captured, "iptables-save").is_err());
        assert!(docker_dnat_candidates(&captured).is_err());
    }
}
