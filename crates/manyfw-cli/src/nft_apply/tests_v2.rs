//! The schema v2 owned-table layout (#65 stage 2): apply document, live and
//! interrupted verification, checkpoint grammar, and structural admission.

use super::layout_v2::{
    EXEMPTION_PREFIX, FORWARD_ESTABLISHED, FORWARD_INVALID, INPUT_ESTABLISHED, INPUT_ICMPV6,
    INPUT_INVALID, INPUT_LOOPBACK,
};
use super::*;
use manyfw_core::backend::{DiagnosticPlan, PacketPath};
use serde_json::{Value, json};

const CIDR_GOLDEN: &str =
    include_str!("../../../manyfw-core/tests/golden/planner/v2-forward-cidr-deny-default.json");
const DOCKER_GOLDEN: &str =
    include_str!("../../../manyfw-core/tests/golden/planner/v2-docker-allow-deny-default.json");

/// The transaction of a v2 planner golden. The planner's own local-source
/// advisories are cleared: the raw converter takes a plan as given.
pub(super) fn golden_plan(golden: &str) -> TransactionPlan {
    let mut plan: DiagnosticPlan = serde_json::from_str(golden).unwrap();
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    TransactionPlan::from_diagnostic_plan(
        &plan,
        "mfw-v2".into(),
        OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    )
    .unwrap()
}

/// The transaction whose planner preconditions record `hooks` as resting on
/// the adapter's evidence of no foreign base chain (#65 stage 6), the way
/// the planner records them.
fn with_bare_hooks(
    mut plan: TransactionPlan,
    hooks: &[manyfw_core::backend::Hook],
) -> TransactionPlan {
    let mut preconditions: manyfw_core::backend::Preconditions =
        serde_json::from_str(&plan.preconditions[0]).unwrap();
    preconditions.hooks_without_foreign_chains = hooks.to_vec();
    plan.preconditions[0] = serde_json::to_string(&preconditions).unwrap();
    plan
}

/// The planner's bare-hook predicate on a capture whose nft listing is
/// `listing` and whose iptables-legacy dump is `legacy_dump` (none: legacy is
/// inactive), as the new-Apply admission builds it from the live capture;
/// `legacy_readable` is false for a legacy read that reported a limitation.
fn live_bare(
    listing: &Value,
    legacy_dump: Option<&str>,
    legacy_readable: bool,
) -> impl Fn(manyfw_core::backend::Hook) -> bool {
    let mut structured =
        manyfw_linux::nft_foreign_ruleset(listing, &manyfw_linux::IptablesNftDumps::default());
    if let Some(dump) = legacy_dump {
        let active = dump
            .lines()
            .filter_map(|line| line.strip_prefix('*'))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let legacy = manyfw_linux::legacy_observation_from_dump(
            dump.as_bytes(),
            AddressFamily::Ipv4,
            &active,
        )
        .expect("the legacy dump parses");
        structured.chains.extend(legacy.chains);
    }
    let listing = listing.clone();
    move |hook| {
        manyfw_linux::live_hook_without_foreign_chains(&listing, &structured, legacy_readable, hook)
    }
}

/// An iptables-legacy `filter` table: base chains on input, forward, output.
const LEGACY_FILTER: &str =
    "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
/// An iptables-legacy `nat` table: base chains on prerouting and postrouting
/// (and output, input).
const LEGACY_NAT: &str = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n";

fn document(plan: &TransactionPlan) -> Value {
    serde_json::from_str(&build_apply_document(plan, None).unwrap()).unwrap()
}

fn rules_of<'a>(document: &'a Value, chain: &str) -> Vec<&'a Value> {
    document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["add"].get("rule"))
        .filter(|rule| rule["chain"] == chain)
        .collect()
}

fn comments(rules: &[&Value]) -> Vec<String> {
    rules
        .iter()
        .map(|rule| rule["comment"].as_str().unwrap().to_owned())
        .collect()
}

/// The table `nft --json list table inet manyfw` would show for the batch,
/// in the forms nft canonicalizes: `==` for the state matches, the ICMPv6
/// types and exemption interfaces reordered, and a `meta nfproto` match
/// omitted before an `ip`/`ip6` header match of its family.
pub(super) fn listed(plan: &TransactionPlan) -> Value {
    without_family_dependency(&listed_as_emitted(plan))
}

/// `listing` as nft 1.0.9 lists it: a `meta nfproto` match is a dependency
/// of a later `ip`/`ip6` header match of its family in an inet table, so
/// `nft --json list` omits it (the rule's bytecode is the same).
fn without_family_dependency(listing: &Value) -> Value {
    let mut listing = listing.clone();
    for object in listing["nftables"].as_array_mut().unwrap() {
        let Some(expr) = object
            .get_mut("rule")
            .and_then(|rule| rule.get_mut("expr"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        let Some(index) = expr
            .iter()
            .position(|item| item["match"]["left"]["meta"]["key"] == "nfproto")
        else {
            continue;
        };
        let header = match expr[index]["match"]["right"].as_str() {
            Some("ipv4") => "ip",
            Some("ipv6") => "ip6",
            _ => continue,
        };
        if expr[index + 1..]
            .iter()
            .any(|item| item["match"]["left"]["payload"]["protocol"] == header)
        {
            expr.remove(index);
        }
    }
    listing
}

/// [`listed`] with every `meta nfproto` match kept as emitted (an nft that
/// does not omit the redundant dependency).
fn listed_as_emitted(plan: &TransactionPlan) -> Value {
    let document = document(plan);
    let mut objects = vec![json!({"metainfo":{"version":"1.1.3"}})];
    for command in document["nftables"].as_array().unwrap() {
        if let Some(table) = command["create"].get("table") {
            let mut table = table.clone();
            table["handle"] = json!(7);
            objects.push(json!({ "table": table }));
        }
        for kind in ["chain", "set", "rule"] {
            if let Some(object) = command["add"].get(kind) {
                objects.push(json!({ kind: object }));
            }
        }
    }
    for object in &mut objects {
        let Some(rule) = object.get_mut("rule") else {
            continue;
        };
        let comment = rule["comment"].as_str().unwrap().to_owned();
        if [
            INPUT_ESTABLISHED,
            FORWARD_ESTABLISHED,
            INPUT_INVALID,
            FORWARD_INVALID,
        ]
        .contains(&comment.as_str())
        {
            rule["expr"][0]["match"]["op"] = json!("==");
        }
        if comment == INPUT_ICMPV6 {
            rule["expr"] = json!([
                {"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},
                    "right":{"set":["nd-router-solicit","nd-router-advert","nd-neighbor-solicit","nd-neighbor-advert"]}}},
                {"accept":null}
            ]);
        }
        // One name alone is listed as it is, not as a set.
        if comment.starts_with(EXEMPTION_PREFIX) {
            let names = rule["expr"][1]["match"]["right"].get_mut("set");
            if let Some(names) = names.and_then(Value::as_array_mut) {
                names.reverse();
            }
        }
    }
    json!({ "nftables": objects })
}

fn position(listing: &Value, comment: &str) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object["rule"]["comment"] == comment)
        .unwrap()
}

#[test]
fn v2_document_writes_routeros_order_in_both_chains() {
    let plan = golden_plan(CIDR_GOLDEN);
    assert!(layout_v2::is_v2_plan(&plan));
    let value = document(&plan);
    let chains = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["add"].get("chain"))
        .map(|chain| {
            (
                chain["name"].as_str().unwrap().to_owned(),
                chain["prio"].clone(),
                chain["policy"].clone(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        chains,
        vec![
            ("input".to_owned(), json!(CHAIN_PRIORITY), json!("accept")),
            (
                "forward".to_owned(),
                json!(FORWARD_CHAIN_PRIORITY),
                json!("accept")
            ),
        ]
    );
    let input = rules_of(&value, "input");
    let input_comments = comments(&input);
    assert_eq!(
        input_comments[..5],
        [
            INPUT_ESTABLISHED,
            INPUT_INVALID,
            INPUT_LOOPBACK,
            INPUT_ICMPV6,
            layout_v2::INPUT_DHCPV6
        ]
    );
    // Then the rules, then the family-scoped defaults.
    assert!(
        input_comments[5..7]
            .iter()
            .all(|comment| comment.starts_with("manyfw-rule-v1-"))
    );
    assert!(
        input_comments[7..]
            .iter()
            .all(|comment| comment.starts_with("manyfw-default-v1-"))
    );
    assert_eq!(input[1]["expr"], layout_v2::invalid_drop_expression());

    let forward = rules_of(&value, "forward");
    let forward_comments = comments(&forward);
    assert_eq!(
        forward_comments[..2],
        [FORWARD_ESTABLISHED, FORWARD_INVALID]
    );
    assert!(forward_comments[2].starts_with("manyfw-rule-v1-"));
    // Each family's exemption: `lo`, the named bridges, then one rule per
    // Docker bridge pattern.
    let exemptions = 2 * (2 + manyfw_core::backend::DOCKER_BRIDGE_PATTERNS.len());
    assert!(
        forward_comments[3..3 + exemptions]
            .iter()
            .all(|comment| comment.starts_with(EXEMPTION_PREFIX))
    );
    assert!(
        forward_comments[3 + exemptions..]
            .iter()
            .all(|comment| comment.starts_with("manyfw-default-v1-"))
    );
    // The routed destination of an `any` source: family, destination
    // network, output interface, port, accept.
    assert_eq!(
        forward[2]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                "right":{"prefix":{"addr":"203.0.113.0","len":24}}}},
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},
            {"accept":null}
        ])
    );
    assert_eq!(
        forward[3]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},
            {"accept":null}
        ])
    );
    assert_eq!(
        forward[4]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"docker0"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifkind"}},"right":"bridge"}},
            {"accept":null}
        ])
    );
    assert_eq!(
        forward[5]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-0*"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifkind"}},"right":"bridge"}},
            {"accept":null}
        ])
    );
    assert_eq!(
        forward[3 + exemptions]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"drop":null}
        ])
    );
}

#[test]
fn v2_docker_allow_matches_the_translated_publication_and_its_bridge() {
    let plan = golden_plan(DOCKER_GOLDEN);
    let value = document(&plan);
    let forward = rules_of(&value, "forward");
    let allow = forward
        .iter()
        .find(|rule| {
            rule["comment"]
                .as_str()
                .unwrap()
                .starts_with("manyfw-rule-v1-")
                && rule["expr"].as_array().unwrap().last() == Some(&json!({"accept":null}))
        })
        .unwrap();
    let expressions = allow["expr"].as_array().unwrap();
    let position_of =
        |predicate: &dyn Fn(&Value) -> bool| expressions.iter().position(predicate).unwrap();
    let bridge = position_of(&|expression| {
        expression["match"]["left"] == json!({"meta":{"key":"oifname"}})
            && expression["match"]["right"] == "docker0"
    });
    let translated = position_of(&|expression| {
        expression["match"]["left"] == json!({"ct":{"key":"status"}})
            && expression["match"]["right"] == "dnat"
    });
    let original_port =
        position_of(&|expression| expression["match"]["left"]["ct"]["key"] == "proto-dst");
    // The checkpoint grammar's rank order.
    assert!(bridge < translated && translated < original_port);
}

#[test]
fn v2_listing_verifies_restores_and_binds() {
    for golden in [CIDR_GOLDEN, DOCKER_GOLDEN] {
        let plan = golden_plan(golden);
        validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
        let listing = listed(&plan);
        verify_owned_table_json(&listing).unwrap();
        NftBackend::verify_interrupted_plan(&plan, &listing).unwrap();
        validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
        let restore = restore_document(&listing.to_string()).unwrap();
        assert!(
            restore["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .any(|command| command["add"]["chain"]["name"] == "forward")
        );
        ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
        owned_state_binding(Some(&listing.to_string())).unwrap();
        let listed_comments = listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|object| object["rule"]["comment"].as_str())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(expected_owned_comments(&plan), listed_comments);
    }
}

fn move_rule(listing: &Value, from: usize, to: usize) -> Value {
    let mut listing = listing.clone();
    let objects = listing["nftables"].as_array_mut().unwrap();
    let rule = objects.remove(from);
    objects.insert(to, rule);
    listing
}

#[test]
fn v2_listing_refuses_reordered_widened_or_missing_state() {
    let plan = golden_plan(CIDR_GOLDEN);
    let listing = listed(&plan);
    let input_rule = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "input"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .unwrap();
    let forward_default = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .rposition(|object| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-default-v1-"))
        })
        .unwrap();
    let exemption = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with(EXEMPTION_PREFIX))
        })
        .unwrap();

    // The invalid drop after a rule: neither verification nor restore.
    let reordered = move_rule(&listing, position(&listing, INPUT_INVALID), input_rule);
    assert!(NftBackend::verify_interrupted_plan(&plan, &reordered).is_err());
    assert_eq!(
        validate_reboot_checkpoint_json(&reordered.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    // An exemption after a default.
    let late_exemption = move_rule(&listing, exemption, forward_default);
    assert!(NftBackend::verify_interrupted_plan(&plan, &late_exemption).is_err());
    assert_eq!(
        validate_reboot_checkpoint_json(&late_exemption.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    // A missing forward default.
    let mut missing = listing.clone();
    missing["nftables"]
        .as_array_mut()
        .unwrap()
        .remove(forward_default);
    assert!(NftBackend::verify_interrupted_plan(&plan, &missing).is_err());
    // A widened exemption.
    let mut widened = listing.clone();
    widened["nftables"][exemption]["rule"]["expr"][1]["match"]["right"] =
        json!({"set":["docker0","eth0","lo"]});
    assert!(NftBackend::verify_interrupted_plan(&plan, &widened).is_err());
    // A forward reject never restores.
    let mut reject = listing.clone();
    *reject["nftables"][forward_default]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap() = json!({"reject":{"type":"icmp","expr":"port-unreachable"}});
    assert_eq!(
        validate_reboot_checkpoint_json(&reject.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    // Without its forward invalid drop the table is not the v2 layout:
    // forward accepts, exemptions, and defaults are then foreign to it.
    let mut no_state = listing.clone();
    no_state["nftables"]
        .as_array_mut()
        .unwrap()
        .remove(position(&listing, FORWARD_INVALID));
    assert_eq!(
        verify_owned_table_json(&no_state),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(
        validate_reboot_checkpoint_json(&no_state.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
}

fn without_operation(
    plan: &TransactionPlan,
    matches: impl Fn(&PlanOperation) -> bool,
) -> TransactionPlan {
    let mut plan = plan.clone();
    let index = plan
        .operations
        .iter()
        .position(|operation| operation.planned_operation.as_ref().is_some_and(&matches))
        .unwrap();
    plan.operations.remove(index);
    plan
}

fn edit_operation(
    plan: &TransactionPlan,
    matches: impl Fn(&PlanOperation) -> bool,
    edit: impl FnOnce(&mut PlanOperation),
) -> TransactionPlan {
    let mut plan = plan.clone();
    let operation = plan
        .operations
        .iter_mut()
        .find_map(|operation| {
            operation
                .planned_operation
                .as_mut()
                .filter(|operation| matches(operation))
        })
        .unwrap();
    edit(operation);
    plan
}

#[test]
fn v2_structure_admits_only_a_coherent_layout() {
    let ruleset = json!({"nftables":[]});
    let refused = |plan: &TransactionPlan, label: &str| {
        assert!(
            validate_plan_structure_against(plan, &ruleset, false).is_err(),
            "{label}"
        );
    };
    let plan = golden_plan(CIDR_GOLDEN);
    refused(
        &without_operation(&plan, |operation| {
            matches!(
                operation,
                PlanOperation::ConnectionState {
                    path: PacketPath::Forward,
                    family: AddressFamily::Ipv6,
                    ..
                }
            )
        }),
        "a forward scope without its connection state",
    );
    refused(
        &without_operation(&plan, |operation| {
            matches!(operation, PlanOperation::ForwardIngressExemption { .. })
        }),
        "a forward default without its exemption",
    );
    refused(
        &edit_operation(
            &plan,
            |operation| matches!(operation, PlanOperation::ForwardIngressExemption { .. }),
            |operation| {
                if let PlanOperation::ForwardIngressExemption { interfaces, .. } = operation {
                    interfaces.retain(|name| name != "lo");
                }
            },
        ),
        "an exemption without lo",
    );
    refused(
        &edit_operation(
            &plan,
            |operation| {
                matches!(
                    operation,
                    PlanOperation::SetManagedDefault {
                        path: PacketPath::Forward,
                        ..
                    }
                )
            },
            |operation| {
                if let PlanOperation::SetManagedDefault { action, .. } = operation {
                    *action = Action::Allow;
                }
            },
        ),
        "a forward allow default",
    );
    refused(
        &edit_operation(
            &plan,
            |operation| {
                matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        ..
                    }
                )
            },
            |operation| {
                if let PlanOperation::EnsureRule {
                    destination_subnets,
                    ..
                } = operation
                {
                    destination_subnets.clear();
                }
            },
        ),
        "a forward network rule without its networks",
    );
    // A drop never names the container's bridge.
    let docker = golden_plan(DOCKER_GOLDEN);
    refused(
        &edit_operation(
            &docker,
            |operation| {
                matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        ..
                    }
                )
            },
            |operation| {
                if let PlanOperation::EnsureRule { action, .. } = operation {
                    *action = Action::Deny;
                }
            },
        ),
        "a docker drop naming an output interface",
    );
    // Without connection state the plan is v1, and v1 keeps refusing every
    // FORWARD allow and default.
    let mut v1 = plan.clone();
    v1.operations.retain(|operation| {
        !matches!(
            operation.planned_operation,
            Some(PlanOperation::ConnectionState { .. })
        )
    });
    assert!(!layout_v2::is_v2_plan(&v1));
    refused(&v1, "v2 operations in a v1 layout");
}

/// Docker with bridge networks named `net-<bridge>`, each with gateway
/// 172.(20+i).0.1/16.
fn docker_with_networks(
    bridges: &[&str],
    outcome: manyfw_core::docker::CollectionOutcome,
) -> manyfw_core::docker::DockerDiscoveryResult {
    use manyfw_core::docker::{NetworkBridge, NetworkDiscovery, NetworkObservation};
    manyfw_core::docker::DockerDiscoveryResult {
        networks: Some(NetworkDiscovery {
            outcome,
            networks: bridges
                .iter()
                .enumerate()
                .map(|(position, bridge)| NetworkObservation {
                    id: None,
                    name: format!("net-{bridge}"),
                    driver: "bridge".into(),
                    bridge: NetworkBridge::Interface((*bridge).into()),
                    subnets: vec![format!("172.{}.0.0/16", 20 + position).parse().unwrap()],
                    gateways: vec![format!("172.{}.0.1", 20 + position).parse().unwrap()],
                })
                .collect(),
        }),
        ..manyfw_core::fixtures::docker_result()
    }
}

/// Live links: each bridge (ifindex from `indexes`) holding gateway
/// 172.(20+i).0.1/16, plus `lo` and `eth0`.
fn links(bridges: &[&str], indexes: &[u32]) -> LiveLinks {
    use manyfw_core::host::{AddressScope, InterfaceAddress, InterfaceState, NetworkInterface};
    let link = |index: u32, name: &str, kind: Option<&str>| NetworkInterface {
        master: None,
        index,
        name: name.into(),
        administrative_state: InterfaceState::Up,
        operational_state: InterfaceState::Up,
        kind: kind.map(str::to_owned),
    };
    let mut interfaces = vec![link(1, "lo", None), link(2, "eth0", None)];
    let mut addresses = Vec::new();
    for (position, (bridge, index)) in bridges.iter().zip(indexes).enumerate() {
        interfaces.push(link(*index, bridge, Some("bridge")));
        addresses.push(InterfaceAddress {
            interface_index: Some(*index),
            interface_name: Some((*bridge).into()),
            address: format!("172.{}.0.1", 20 + position).parse().unwrap(),
            prefix_length: Some(16),
            scope: AddressScope::Global,
        });
    }
    Ok((interfaces, addresses))
}

/// The plan as v0.6.1 recorded it: each exempted bridge bound to its link.
/// Records of that form keep being checked this way.
pub(super) fn with_bound_bridges(
    plan: &TransactionPlan,
    bridges: &[(&str, u32)],
) -> TransactionPlan {
    let mut plan = plan.clone();
    for operation in &mut plan.operations {
        if let Some(PlanOperation::ForwardIngressExemption {
            interfaces,
            bridge_links,
            docker_bridges,
            ..
        }) = operation.planned_operation.as_mut()
        {
            *docker_bridges = false;
            *bridge_links = bridges
                .iter()
                .map(|(name, ifindex)| manyfw_core::backend::BridgeLink {
                    name: (*name).into(),
                    ifindex: *ifindex,
                })
                .collect();
            *interfaces = bridges
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .chain(["lo".to_owned()])
                .collect();
            interfaces.sort();
        }
    }
    plan
}

/// Routes of a host whose only default route leaves by `eth0`.
pub(super) fn default_route() -> Result<Vec<manyfw_core::host::NetworkRoute>, String> {
    Ok(vec![manyfw_core::host::NetworkRoute {
        destination: "0.0.0.0".parse().unwrap(),
        prefix_length: 0,
        gateway: Some("192.0.2.1".parse().unwrap()),
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        table: Some(254),
        metric: None,
        route_type: manyfw_core::host::RouteType::Unicast,
        family: manyfw_core::host::IpFamily::Ipv4,
    }])
}

#[test]
fn apply_revalidates_the_planned_container_bridges_and_their_links() {
    use manyfw_core::docker::CollectionOutcome;
    // docker0, correlated with ifindex 100.
    let plan = with_bound_bridges(&golden_plan(CIDR_GOLDEN), &[("docker0", 100)]);
    let complete = docker_with_networks(&["docker0"], CollectionOutcome::Complete);
    validate_forward_exemptions(
        &plan,
        &complete,
        &links(&["docker0"], &[100]),
        &default_route,
    )
    .unwrap();
    for (label, docker, live) in [
        (
            "a new bridge",
            docker_with_networks(&["docker0", "br-0123456789ab"], CollectionOutcome::Complete),
            links(&["docker0", "br-0123456789ab"], &[100, 101]),
        ),
        (
            "a removed bridge",
            docker_with_networks(&[], CollectionOutcome::Complete),
            links(&[], &[]),
        ),
        (
            "unobserved networks",
            docker_with_networks(&["docker0"], CollectionOutcome::Partial),
            links(&["docker0"], &[100]),
        ),
        // The same name, recreated as another link after planning.
        (
            "a replaced link",
            complete.clone(),
            links(&["docker0"], &[205]),
        ),
        // The name is no longer a bridge link, or no longer holds the
        // network's gateway.
        ("a missing link", complete.clone(), links(&[], &[])),
        (
            "unreadable links",
            complete.clone(),
            Err("the link dump failed".into()),
        ),
    ] {
        assert!(
            validate_forward_exemptions(&plan, &docker, &live, &default_route).is_err(),
            "{label}"
        );
    }
    let mut not_a_bridge = links(&["docker0"], &[100]).unwrap();
    not_a_bridge.0[2].kind = Some("dummy".into());
    assert!(
        validate_forward_exemptions(&plan, &complete, &Ok(not_a_bridge), &default_route).is_err()
    );
    let mut moved_gateway = links(&["docker0"], &[100]).unwrap();
    moved_gateway.1[0].interface_index = Some(2);
    assert!(
        validate_forward_exemptions(&plan, &complete, &Ok(moved_gateway), &default_route).is_err()
    );
    // forward-check tells drift from what it cannot verify.
    assert!(matches!(
        check_forward_exemptions(&plan, &complete, &links(&["docker0"], &[205]), &default_route),
        Ok(Some(detail)) if detail.contains("ifindex 205")
    ));
    assert!(
        check_forward_exemptions(&plan, &complete, &Err("unreadable".into()), &default_route)
            .is_err()
    );

    // A plan that exempted only `lo` (no Docker) still needs Docker absent,
    // and no live link that looks like a Docker bridge.
    let only_lo = |operation: &mut PlanOperation| {
        if let PlanOperation::ForwardIngressExemption {
            interfaces,
            bridge_links,
            ..
        } = operation
        {
            *interfaces = vec!["lo".into()];
            bridge_links.clear();
        }
    };
    let is_exemption = |family: AddressFamily| move |operation: &PlanOperation| matches!(operation, PlanOperation::ForwardIngressExemption { family: planned, .. } if *planned == family);
    let lo_only = edit_operation(&plan, is_exemption(AddressFamily::Ipv4), only_lo);
    let lo_only = edit_operation(&lo_only, is_exemption(AddressFamily::Ipv6), only_lo);
    let absent = manyfw_core::docker::DockerDiscoveryResult {
        outcome: CollectionOutcome::Unavailable,
        completeness: manyfw_core::docker::Completeness::Unavailable,
        networks: Some(manyfw_core::docker::NetworkDiscovery {
            outcome: CollectionOutcome::Unavailable,
            networks: Vec::new(),
        }),
        ..manyfw_core::fixtures::docker_result()
    };
    validate_forward_exemptions(&lo_only, &absent, &links(&[], &[]), &default_route).unwrap();
    // The planner's live-interface check, repeated at Apply.
    for docker_like in ["docker0", "br-0123456789ab"] {
        assert!(
            validate_forward_exemptions(
                &lo_only,
                &absent,
                &links(&[docker_like], &[50]),
                &default_route
            )
            .is_err(),
            "{docker_like}"
        );
    }
    assert!(
        validate_forward_exemptions(&lo_only, &absent, &Err("unreadable".into()), &default_route)
            .is_err()
    );
    assert!(
        validate_forward_exemptions(
            &lo_only,
            &docker_with_networks(&["docker0"], CollectionOutcome::Complete),
            &links(&["docker0"], &[100]),
            &default_route,
        )
        .is_err()
    );
    // FORWARD rules to a routed destination name no Docker publication.
    assert_eq!(
        check_forward_docker_targets_with(
            &plan,
            &manyfw_core::fixtures::docker_result(),
            |_| panic!("no Docker mapping to verify"),
            ForwardDrift::Targets,
        )
        .unwrap(),
        None
    );
}

/// The docker allow of the golden plan (one per family) and its targets.
fn golden_allow(plan: &TransactionPlan, family: AddressFamily) -> PlanOperation {
    plan.operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .find(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    action: Action::Allow,
                    family: planned,
                    ..
                } if *planned == family
            )
        })
        .unwrap()
}

/// #65 stage-2 audit: a v2 published allow matches the verified translated
/// destination (the container address and port) besides the original
/// publication, so of two services on the same bridge it admits only its
/// own, and it never omits the bridge.
#[test]
fn v2_docker_allow_matches_its_translated_target_not_the_bridge_alone() {
    let plan = golden_plan(DOCKER_GOLDEN);
    let allow = golden_allow(&plan, AddressFamily::Ipv4);
    let expressions = expected_rule_expression(&allow).unwrap();
    let expressions = expressions.as_array().unwrap();
    let daddr = expressions
        .iter()
        .position(|expression| {
            expression["match"]["left"] == json!({"payload":{"protocol":"ip","field":"daddr"}})
        })
        .unwrap();
    assert_eq!(expressions[daddr]["match"]["right"], "172.18.0.20");
    let bridge = expressions
        .iter()
        .position(|expression| expression["match"]["left"] == json!({"meta":{"key":"oifname"}}))
        .unwrap();
    assert!(daddr < bridge, "the grammar's rank order");
    assert_eq!(
        expressions[expressions.len() - 2],
        json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}})
    );
    // Two services on the same bridge: the allow of one names only its own
    // container, so the other's translated traffic is not admitted.
    let PlanOperation::EnsureRule {
        container_targets, ..
    } = &allow
    else {
        unreachable!()
    };
    let mut other = allow.clone();
    if let PlanOperation::EnsureRule {
        rule_id,
        host_port,
        container_targets: targets,
        ..
    } = &mut other
    {
        *rule_id = "other".into();
        *host_port = Some(18090);
        targets[0].address = "172.18.0.21".parse().unwrap();
    }
    let other_expressions = expected_rule_expression(&other).unwrap();
    assert_ne!(container_targets[0].address.to_string(), "172.18.0.21");
    assert!(!other_expressions.to_string().contains("172.18.0.20"));
    assert!(
        !expected_rule_expression(&allow)
            .unwrap()
            .to_string()
            .contains("172.18.0.21")
    );
    // Without its bridge an allow has no expression and no admission.
    let mut bare = allow.clone();
    if let PlanOperation::EnsureRule {
        destination_interfaces,
        ..
    } = &mut bare
    {
        destination_interfaces.clear();
    }
    assert!(expected_rule_expression(&bare).is_err());
    let unbridged = edit_operation(
        &plan,
        |operation| *operation == allow,
        |operation| *operation = bare.clone(),
    );
    assert!(validate_plan_structure_against(&unbridged, &json!({"nftables":[]}), false).is_err());
}

/// Identity drift between plan and Apply refuses a v2 allow: another
/// container address behind the publication, or another bridge.
#[test]
fn v2_docker_allow_drift_refuses_apply_and_is_forward_check_drift() {
    use manyfw_core::docker::CollectionOutcome;
    let plan = golden_plan(DOCKER_GOLDEN);
    // Docker with the golden's publications live, each target attached to
    // `network_of(address)`, and networks `bridge` (docker0) and `other`
    // (br-0123456789ab).
    let docker = |network_of: &dyn Fn(std::net::IpAddr) -> String| {
        let mut docker =
            docker_with_networks(&["docker0", "br-0123456789ab"], CollectionOutcome::Complete);
        let networks = &mut docker.networks.as_mut().unwrap().networks;
        networks[0].name = "bridge".into();
        networks[1].name = "other".into();
        docker.containers = vec![published_containers(&plan, network_of)];
        docker
    };
    let links = || links(&["docker0", "br-0123456789ab"], &[100, 101]);
    let on_bridge = |_: std::net::IpAddr| "bridge".to_owned();
    assert_eq!(
        check_allow_bridges(&plan, &docker(&on_bridge), &links()).unwrap(),
        None
    );
    // The same addresses, now attached to `other`, both networks present:
    // the planned network's bridge would still resolve, the live one is
    // another.
    let on_other = |_: std::net::IpAddr| "other".to_owned();
    let moved = check_allow_bridges(&plan, &docker(&on_other), &links()).unwrap();
    assert!(
        moved.as_deref().is_some_and(
            |detail| detail.contains("network attachment") && detail.contains("on other")
        ),
        "{moved:?}"
    );
    // The publication check (Apply and forward-check) sees it too.
    for drift in [ForwardDrift::Targets, ForwardDrift::Publication] {
        let detail = check_forward_docker_targets_with(
            &plan,
            &docker(&on_other),
            |_| Ok(NatCheck::verified(true)),
            drift,
        )
        .unwrap();
        assert!(detail.is_some(), "{drift:?}");
        assert_eq!(
            check_forward_docker_targets_with(
                &plan,
                &docker(&on_bridge),
                |_| Ok(NatCheck::verified(true)),
                drift,
            )
            .unwrap(),
            None,
            "{drift:?}"
        );
    }
    assert!(check_allow_bridges(&plan, &docker(&on_bridge), &Err("unreadable".into())).is_err());
    let mut unobserved = docker(&on_bridge);
    unobserved.networks = None;
    assert!(check_allow_bridges(&plan, &unobserved, &links()).is_err());
}

/// A running container publishing every Docker FORWARD rule of `plan`, each
/// target attached to `network_of(address)`.
fn published_containers(
    plan: &TransactionPlan,
    network_of: &dyn Fn(std::net::IpAddr) -> String,
) -> manyfw_core::docker::ContainerObservation {
    use manyfw_core::docker::{
        ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
        IpFamily, LifecycleState, LogicalIdentity, NetworkMode, ObservedPublishedEndpoint,
        OperationalStatus, PublicationMechanism, TransportProtocol,
    };
    let endpoints = plan
        .operations
        .iter()
        .filter_map(|operation| match operation.planned_operation.as_ref() {
            Some(PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                destination: Selector::Docker(_),
                family,
                host_port: Some(host_port),
                container_port: Some(container_port),
                host_address,
                container_targets,
                ..
            }) => Some(ObservedPublishedEndpoint {
                instance_id: "web-1".into(),
                host: HostBinding {
                    address: **host_address,
                    port: *host_port,
                },
                container_port: *container_port,
                container_addresses: container_targets
                    .iter()
                    .map(|target| ContainerAddress {
                        network: network_of(target.address),
                        address: target.address,
                        provenance: FieldProvenance::DockerInspection,
                    })
                    .collect(),
                protocol: TransportProtocol::Tcp,
                family: if *family == AddressFamily::Ipv4 {
                    IpFamily::Ipv4
                } else {
                    IpFamily::Ipv6
                },
                network_mode: NetworkMode::Bridge,
                mechanism: PublicationMechanism::Nat,
                provenance: FieldProvenance::PortBinding,
            }),
            _ => None,
        })
        .collect();
    ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        addresses: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: "docker:web".into(),
            source: manyfw_core::docker::IdentitySource::ManyfwLabel,
        }),
        instance: ContainerInstance {
            id: "web-1".into(),
            replica_key: "web".into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Bridge,
        configured_publications: Vec::new(),
        observed_endpoints: endpoints,
    }
}

/// #65 stage-2 audit: a v2 `docker:` destination is on INPUT only for a
/// host-network container's drop; an INPUT allow there would be host-wide.
#[test]
fn v2_structure_refuses_an_input_allow_to_a_docker_destination() {
    let plan = golden_plan(CIDR_GOLDEN);
    let host_wide = edit_operation(
        &plan,
        |operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Input,
                    action: Action::Allow,
                    family: AddressFamily::Ipv4,
                    destination: Selector::Host(_),
                    ..
                }
            )
        },
        |operation| {
            if let PlanOperation::EnsureRule { destination, .. } = operation {
                *destination = Selector::Docker("hostnet".into());
            }
        },
    );
    assert!(validate_plan_structure_against(&host_wide, &json!({"nftables":[]}), false).is_err());
    let host_wide_drop = edit_operation(
        &host_wide,
        |operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    destination: Selector::Docker(_),
                    ..
                }
            )
        },
        |operation| {
            if let PlanOperation::EnsureRule { action, .. } = operation {
                *action = Action::Deny;
            }
        },
    );
    validate_plan_structure_against(&host_wide_drop, &json!({"nftables":[]}), false).unwrap();
}

/// #65 stage-2 audit: Apply rechecks the INPUT derivation on live routes.
#[test]
fn apply_refuses_a_plan_whose_input_derivation_is_stale() {
    // The golden was planned with known local delivery: its `zone:wan`
    // destination (203.0.113.0/24) is FORWARD only.
    let plan = golden_plan(CIDR_GOLDEN);
    let forward_only = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    assert!(!forward_only.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule { path: PacketPath::Input, destination_subnets, .. }
            if !destination_subnets.is_empty()
    )));
    let remote: manyfw_core::backend::LocalSources =
        vec!["192.0.2.1/32".parse::<ipnet::IpNet>().unwrap()].into();
    refuse_stale_input_derivation(&forward_only, &remote).unwrap();
    // Live routes that may deliver it here (a broadcast address inside it),
    // or unknown live delivery: the plan lacks INPUT, so it is stale.
    let delivered: manyfw_core::backend::LocalSources =
        vec!["203.0.113.255/32".parse::<ipnet::IpNet>().unwrap()].into();
    let error = refuse_stale_input_derivation(&forward_only, &delivered).unwrap_err();
    assert!(error.to_string().contains("stale"), "{error}");
    let unknown = manyfw_core::backend::LocalSources {
        unknown: vec![
            (AddressFamily::Ipv4, "no local table".into()),
            (AddressFamily::Ipv6, "no local table".into()),
        ],
        ..Default::default()
    };
    assert!(refuse_stale_input_derivation(&forward_only, &unknown).is_err());
    let mut encapsulated = remote.clone();
    encapsulated.unresolved = vec!["203.0.113.0/25".parse().unwrap()];
    assert!(refuse_stale_input_derivation(&forward_only, &encapsulated).is_err());
    // With the INPUT operation for the same rule, family, and destination
    // the plan is current whatever the live routes say.
    let mut with_input = forward_only.clone();
    let forward = forward_only
        .iter()
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { path: PacketPath::Forward, destination_subnets, .. } if !destination_subnets.is_empty()))
        .unwrap()
        .clone();
    let mut input = forward;
    if let PlanOperation::EnsureRule {
        path,
        destination_interfaces,
        managed_resource,
        ..
    } = &mut input
    {
        *path = PacketPath::Input;
        destination_interfaces.clear();
        *managed_resource = Some("manyfw-input-v4".into());
    }
    with_input.push(input);
    refuse_stale_input_derivation(&with_input, &unknown).unwrap();
    refuse_stale_input_derivation(&with_input, &delivered).unwrap();
}

/// #65 stage-2 audit: the v2 checkpoint grammar enforces the emitted order
/// and one exemption/default pair per family with a FORWARD default.
#[test]
fn v2_checkpoint_grammar_enforces_the_emitted_order_and_default_pairs() {
    let plan = golden_plan(CIDR_GOLDEN);
    let listing = listed(&plan);
    ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
    let refused = |listing: &Value, label: &str| {
        assert!(
            ensure_restorable_owned_table(Some(&listing.to_string())).is_err(),
            "{label}"
        );
        assert_eq!(
            validate_reboot_checkpoint_json(&listing.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{label}"
        );
    };
    let forward_defaults = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, object)| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-default-v1-"))
        })
        .map(|(position, _)| position)
        .collect::<Vec<_>>();
    assert_eq!(forward_defaults.len(), 2);
    // A family's FORWARD default removed: its exemption has no pair.
    let mut missing = listing.clone();
    missing["nftables"]
        .as_array_mut()
        .unwrap()
        .remove(forward_defaults[1]);
    refused(&missing, "a removed family default");
    // Loopback ahead of the invalid drop.
    let loopback_first = move_rule(
        &listing,
        position(&listing, INPUT_LOOPBACK),
        position(&listing, INPUT_INVALID),
    );
    refused(&loopback_first, "loopback ahead of invalid");
    // The established/related accept after the invalid drop.
    let late_established = move_rule(
        &listing,
        position(&listing, INPUT_ESTABLISHED),
        position(&listing, INPUT_INVALID),
    );
    refused(&late_established, "established after invalid");
    // A forward default between the rules and the exemptions.
    let exemption = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with(EXEMPTION_PREFIX))
        })
        .unwrap();
    let early_default = move_rule(&listing, forward_defaults[0], exemption);
    refused(&early_default, "a default ahead of an exemption");
    // An input default ahead of an input rule.
    let input_default = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "input"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-default-v1-"))
        })
        .unwrap();
    let early_input_default = move_rule(
        &listing,
        input_default,
        position(&listing, INPUT_LOOPBACK) + 1,
    );
    refused(&early_input_default, "an input default ahead of the rules");
}

/// #65 stage-2 audit: forward-check never reports `in_sync` for a v2 binding
/// it did not verify: a replaced bridge link, or a stale INPUT derivation, is
/// drift; unreadable links are unknown.
#[test]
fn forward_check_verifies_the_v2_bindings() {
    use manyfw_core::docker::CollectionOutcome;
    let plan = with_bound_bridges(&golden_plan(CIDR_GOLDEN), &[("docker0", 100)]);
    let docker = docker_with_networks(&["docker0"], CollectionOutcome::Complete);
    let remote: manyfw_core::backend::LocalSources =
        vec!["192.0.2.1/32".parse::<ipnet::IpNet>().unwrap()].into();
    let delivered: manyfw_core::backend::LocalSources =
        vec!["203.0.113.255/32".parse::<ipnet::IpNet>().unwrap()].into();
    let check = |links: &LiveLinks, delivery: &manyfw_core::backend::LocalSources| {
        super::forward_check::check_forward_bindings_for_tests(
            &plan,
            &docker,
            links,
            delivery,
            &default_route,
        )
    };
    assert_eq!(check(&links(&["docker0"], &[100]), &remote).unwrap(), None);
    assert!(
        check(&links(&["docker0"], &[205]), &remote)
            .unwrap()
            .is_some_and(|detail| detail.contains("ifindex 205"))
    );
    assert!(check(&Err("unreadable".into()), &remote).is_err());
    // Live routes now deliver the routed destination here: drift.
    assert!(
        check(&links(&["docker0"], &[100]), &delivered)
            .unwrap()
            .is_some_and(|detail| detail.contains("stale"))
    );
}

/// #65 stage-2 re-audit: Apply repeats the planner's completeness test on
/// the live listing; with an unreadable statement, a hook with more than one
/// base chain is refused for a v2 plan.
#[test]
fn apply_refuses_unordered_foreign_chains_on_an_unreadable_live_ruleset() {
    let plan = golden_plan(CIDR_GOLDEN);
    let dumps = manyfw_linux::IptablesNftDumps::default();
    let legacy = manyfw_linux::LegacyFirewallObservation::default();
    let listing = |expr: Value| {
        json!({"nftables":[
            {"table":{"family":"inet","name":"site","handle":3}},
            {"chain":{"family":"inet","table":"site","name":"in","hook":"input","prio":0,"type":"filter","policy":"accept"}},
            {"rule":{"family":"inet","table":"site","chain":"in","handle":4,"expr":expr}}
        ]})
    };
    // Read, and a match taken both ways (a named set): fully read.
    let read = listing(json!([
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@ports"}},
        {"accept":null}
    ]));
    refuse_unordered_foreign_chains(&plan, &read, &dumps, &legacy).unwrap();
    // An unreadable expression list: the foreign input chain and ManyFW's
    // own share the hook, refused.
    let unreadable = listing(json!({"not":"a list"}));
    let error = refuse_unordered_foreign_chains(&plan, &unreadable, &dumps, &legacy).unwrap_err();
    // The unread statement is the reason; the hooks it leaves unordered are
    // named after it, so that it does not read as a fault of one of them.
    let error = error.to_string();
    let reason = error
        .find("statements this analysis cannot read (nftables inet site in rule 4")
        .unwrap_or_else(|| panic!("{error}"));
    for words in [
        "that is why this plan is refused",
        "whichever chain it is in",
        "2 base chains on the Input hook",
        "cannot be ordered",
    ] {
        assert!(
            error.find(words).is_some_and(|at| at > reason),
            "{words}: {error}"
        );
    }
    // A v1 plan keeps its own gates; this check is for v2 plans only.
    let mut v1 = plan.clone();
    v1.operations.retain(|operation| {
        !matches!(
            operation.planned_operation,
            Some(PlanOperation::ConnectionState { .. })
        )
    });
    refuse_unordered_foreign_chains(&v1, &unreadable, &dumps, &legacy).unwrap();
}

/// Owner decision, 2026-12-09 (`chains-v12`): the DHCPv6 client accept of
/// the IPv6 INPUT baseline. A checkpoint of an earlier build's table lacks it
/// and is restored as it was (a rollback must never be refused for that);
/// the accept itself is exactly a link-local server's reply, in its place.
#[test]
fn v2_checkpoint_grammar_admits_the_dhcpv6_accept_only_as_emitted() {
    let plan = golden_plan(CIDR_GOLDEN);
    let listing = listed(&plan);
    ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
    validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    // An earlier build's table: no DHCPv6 accept.
    let mut earlier = listing.clone();
    earlier["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|object| object["rule"]["comment"] != layout_v2::INPUT_DHCPV6);
    ensure_restorable_owned_table(Some(&earlier.to_string())).unwrap();
    validate_reboot_checkpoint_json(&earlier.to_string()).unwrap();
    let refused = |listing: &Value, label: &str| {
        assert_eq!(
            validate_reboot_checkpoint_json(&listing.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{label}"
        );
        assert!(
            ensure_restorable_owned_table(Some(&listing.to_string())).is_err(),
            "{label}"
        );
    };
    let at = position(&listing, layout_v2::INPUT_DHCPV6);
    for (label, edit) in [
        (
            "a wider source prefix",
            json!({"prefix":{"addr":"fe00::","len":7}}),
        ),
        ("another source", json!("2001:db8::1")),
    ] {
        let mut widened = listing.clone();
        widened["nftables"][at]["rule"]["expr"][0]["match"]["right"] = edit;
        refused(&widened, label);
    }
    let mut port = listing.clone();
    port["nftables"][at]["rule"]["expr"][2]["match"]["right"] = json!(22);
    refused(&port, "another destination port");
    let mut dropped = listing.clone();
    dropped["nftables"][at]["rule"]["expr"][3] = json!({"drop":null});
    refused(&dropped, "another verdict");
    // Applying THIS build's plan verifies the whole layout: an earlier build's
    // table (no DHCPv6 accept) is not the applied state, and a widened accept
    // is not either.
    assert!(layout_v2::verify_listing(&plan, &listing).is_ok());
    assert!(layout_v2::verify_listing(&plan, &earlier).is_err());
    let mut widened = listing.clone();
    widened["nftables"][at]["rule"]["expr"][0]["match"]["right"] =
        json!({"prefix":{"addr":"fe00::","len":7}});
    assert!(layout_v2::verify_listing(&plan, &widened).is_err());
    // Out of place: after the rules, or without the ICMPv6 control it follows.
    let first_default = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "input"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-default-v1-"))
        })
        .unwrap();
    refused(
        &move_rule(&listing, at, first_default),
        "after the rules, in the defaults",
    );
    let mut without_control = listing.clone();
    without_control["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|object| object["rule"]["comment"] != INPUT_ICMPV6);
    refused(&without_control, "an accept without the ICMPv6 control");
}

/// #65 stage-2 re-audit: a deny layout's checkpoint holds every family's
/// FORWARD exemption/default pair and its input defaults; an allow-default
/// layout (no defaults) stays admissible.
#[test]
fn v2_checkpoint_grammar_requires_the_whole_deny_layout() {
    let plan = golden_plan(CIDR_GOLDEN);
    let listing = listed(&plan);
    ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
    let without = |listing: &Value, drop: &dyn Fn(&Value) -> bool| {
        let mut listing = listing.clone();
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .retain(|object| !drop(&object["rule"]));
        listing
    };
    let comment = |rule: &Value| rule["comment"].as_str().unwrap_or_default().to_owned();
    let family6 = |rule: &Value| rule["expr"][0]["match"]["right"] == "ipv6";
    let refused = |listing: &Value, label: &str| {
        assert_eq!(
            validate_reboot_checkpoint_json(&listing.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{label}"
        );
        assert!(
            ensure_restorable_owned_table(Some(&listing.to_string())).is_err(),
            "{label}"
        );
    };
    // The whole IPv6 pair removed: exemptions and defaults still agree, but
    // the emitted layout has both families.
    let no_ipv6_pair = without(&listing, &|rule| {
        rule["chain"] == "forward"
            && (comment(rule).starts_with(EXEMPTION_PREFIX)
                || comment(rule).starts_with("manyfw-default-v1-"))
            && family6(rule)
    });
    refused(&no_ipv6_pair, "a whole IPv6 exemption/default pair removed");
    // An input default removed from the deny layout (each family alone).
    for ipv6 in [false, true] {
        let no_input_default = without(&listing, &|rule| {
            rule["chain"] == "input"
                && comment(rule).starts_with("manyfw-default-v1-")
                && family6(rule) == ipv6
        });
        refused(
            &no_input_default,
            &format!("input default removed (ipv6: {ipv6})"),
        );
    }
    // #65 stage-2 third audit: the whole FORWARD tail removed while the
    // input deny defaults survive (the forward chain's every rule, or only
    // its exemption/default pairs).
    let no_forward = without(&listing, &|rule| rule["chain"] == "forward");
    refused(&no_forward, "the whole FORWARD chain's rules removed");
    let no_forward_pairs = without(&listing, &|rule| {
        rule["chain"] == "forward"
            && (comment(rule).starts_with(EXEMPTION_PREFIX)
                || comment(rule).starts_with("manyfw-default-v1-"))
    });
    refused(
        &no_forward_pairs,
        "both FORWARD exemption/default pairs removed",
    );
    // Every default and exemption removed: an allow-default v2 layout,
    // still admissible.
    let allow_default = without(&listing, &|rule| {
        comment(rule).starts_with(EXEMPTION_PREFIX)
            || comment(rule).starts_with("manyfw-default-v1-")
    });
    validate_reboot_checkpoint_json(&allow_default.to_string()).unwrap();
    ensure_restorable_owned_table(Some(&allow_default.to_string())).unwrap();
}

/// #65 stage-2 third audit: typed admission of a v2 plan needs the FORWARD
/// exemption and default of both families with an input deny default, and
/// neither with an allow default.
#[test]
fn v2_typed_admission_requires_the_forward_tail_of_a_deny_default() {
    use manyfw_core::backend::{AddressFamily, PacketPath};
    let plan = golden_plan(CIDR_GOLDEN);
    let empty = json!({"nftables":[]});
    validate_plan_structure_against(&plan, &empty, false).unwrap();
    let typed = |operation: &manyfw_core::transaction::Operation| {
        operation.planned_operation.clone().unwrap()
    };
    let forward_pair = |operation: &PlanOperation| {
        matches!(
            operation,
            PlanOperation::ForwardIngressExemption { .. }
                | PlanOperation::SetManagedDefault {
                    path: PacketPath::Forward,
                    ..
                }
        )
    };
    let forward_any = |operation: &PlanOperation| {
        forward_pair(operation)
            || matches!(
                operation,
                PlanOperation::ConnectionState {
                    path: PacketPath::Forward,
                    ..
                }
            )
            || operation_path(operation) == Some(PacketPath::Forward)
    };
    let without = |drop: &dyn Fn(&PlanOperation) -> bool| {
        let mut changed = plan.clone();
        changed
            .operations
            .retain(|operation| !drop(&typed(operation)));
        changed
    };
    // The exemption/default pairs removed (forward state and allows kept),
    // the whole forward tail removed, or one family's pair removed.
    for (label, changed) in [
        ("both pairs", without(&forward_pair)),
        ("the whole forward tail", without(&forward_any)),
        (
            "the IPv6 pair",
            without(&|operation| {
                forward_pair(operation)
                    && matches!(
                        operation,
                        PlanOperation::ForwardIngressExemption {
                            family: AddressFamily::Ipv6,
                            ..
                        } | PlanOperation::SetManagedDefault {
                            family: AddressFamily::Ipv6,
                            ..
                        }
                    )
            }),
        ),
    ] {
        assert!(
            validate_plan_structure_against(&changed, &empty, false).is_err(),
            "{label}"
        );
    }
    // An allow default with no FORWARD pair is the legitimate no-defaults
    // layout; an allow default with one is not.
    let mut allow = without(&forward_any);
    for operation in &mut allow.operations {
        if let Some(PlanOperation::SetManagedDefault {
            path: PacketPath::Input,
            action,
            ..
        }) = operation.planned_operation.as_mut()
        {
            *action = manyfw_core::Action::Allow;
        }
    }
    validate_plan_structure_against(&allow, &empty, false).unwrap();
    let mut allow_with_pair = plan.clone();
    for operation in &mut allow_with_pair.operations {
        if let Some(PlanOperation::SetManagedDefault {
            path: PacketPath::Input,
            action,
            ..
        }) = operation.planned_operation.as_mut()
        {
            *action = manyfw_core::Action::Allow;
        }
    }
    assert!(validate_plan_structure_against(&allow_with_pair, &empty, false).is_err());
}

/// The packet path of a v2 rule operation, if it has one.
fn operation_path(operation: &PlanOperation) -> Option<manyfw_core::backend::PacketPath> {
    match operation {
        PlanOperation::EnsureRule { path, .. } => Some(*path),
        _ => None,
    }
}

/// #65 stage-2 Opus audit, N2: a v2 plan whose rule operations are not in
/// the planner's order (priority, then rule id, then the rest of the key) is
/// refused, so the emitted first-match order is the one the closure list was
/// computed for.
#[test]
fn v2_rule_operations_out_of_planner_order_are_refused() {
    let plan = golden_plan(CIDR_GOLDEN);
    let empty = json!({"nftables":[]});
    validate_plan_structure_against(&plan, &empty, false).unwrap();
    let rules = plan
        .operations
        .iter()
        .enumerate()
        .filter(|(_, operation)| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::EnsureRule { .. })
            )
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    assert!(rules.len() >= 2);
    // The forward r2 (priority 20) before the input r1 (priority 10).
    let mut swapped = plan.clone();
    swapped.operations.swap(rules[0], rules[rules.len() - 1]);
    let error = validate_plan_structure_against(&swapped, &empty, false).unwrap_err();
    assert!(
        format!("{error:?}").contains("not in the planner's order"),
        "{error:?}"
    );
    // Equal priority: the rule id decides. r1's IPv6 operation renamed to
    // sort after r2 but kept before it is out of order too.
    let mut renamed = plan.clone();
    if let Some(PlanOperation::EnsureRule { rule_id, .. }) =
        renamed.operations[rules[0]].planned_operation.as_mut()
    {
        *rule_id = "z9".into();
    }
    let error = validate_plan_structure_against(&renamed, &empty, false).unwrap_err();
    assert!(
        format!("{error:?}").contains("not in the planner's order"),
        "{error:?}"
    );
}

/// The Docker golden with its allows excluding their own bridge, as a plan
/// over a verified `! -i <bridge>` DNAT carries it.
fn excluding_plan() -> TransactionPlan {
    let mut plan = golden_plan(DOCKER_GOLDEN);
    for operation in &mut plan.operations {
        if let Some(PlanOperation::EnsureRule {
            action: Action::Allow,
            destination_interfaces,
            excluded_source_interfaces,
            ..
        }) = operation.planned_operation.as_mut()
        {
            let [manyfw_core::InterfaceSelector::Exact(bridge)] = destination_interfaces.as_slice()
            else {
                panic!("the golden allow names one bridge");
            };
            **excluded_source_interfaces = vec![bridge.clone()];
        }
    }
    plan
}

/// #65 stage-2 Opus audit, wildcard allows: the emitted v2 allow excludes
/// its DNAT's ingress bridge (`meta iifname != B`), the listing and
/// checkpoint grammar accept exactly that, and only on a FORWARD accept.
#[test]
fn v2_allow_excluding_its_bridge_is_emitted_and_restorable() {
    let plan = excluding_plan();
    let empty = json!({"nftables":[]});
    validate_plan_structure_against(&plan, &empty, false).unwrap();
    let document = document(&plan);
    let emitted = serde_json::to_string(&document).unwrap();
    assert!(
        emitted.contains(
            r#"{"match":{"left":{"meta":{"key":"iifname"}},"op":"!=","right":"docker0"}}"#
        ) || emitted.contains(
            r#"{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"docker0"}}"#
        ),
        "{emitted}"
    );
    let listing = listed(&plan);
    validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
    // The negated input interface on an INPUT rule is not a layout any
    // plan emits (the `cidr:` golden's input rule here).
    let negated = json!({"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"docker0"}});
    let mut changed = listed(&golden_plan(CIDR_GOLDEN));
    validate_reboot_checkpoint_json(&changed.to_string()).unwrap();
    let rule = changed["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|object| {
            object["rule"]["chain"] == "input"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .unwrap();
    rule["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(1, negated);
    assert_eq!(
        validate_reboot_checkpoint_json(&changed.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    // An exclusion other than the allow's own bridge, or two of them, is
    // not emitted.
    for excluded in [
        vec!["br-other".to_owned()],
        vec!["docker0".into(), "br-other".into()],
    ] {
        let mut other = plan.clone();
        for operation in &mut other.operations {
            if let Some(PlanOperation::EnsureRule {
                action: Action::Allow,
                excluded_source_interfaces,
                ..
            }) = operation.planned_operation.as_mut()
            {
                **excluded_source_interfaces = excluded.clone();
            }
        }
        assert!(build_apply_document(&other, None).is_err(), "{excluded:?}");
    }
}

/// Apply and forward-check: the live DNAT must exclude exactly the ingress
/// the reviewed allow excludes.
#[test]
fn a_live_dnat_excluding_other_ingress_than_the_allow_is_drift() {
    use manyfw_core::docker::CollectionOutcome;
    let docker = |plan: &TransactionPlan| {
        let mut docker = docker_with_networks(&["docker0"], CollectionOutcome::Complete);
        docker.networks.as_mut().unwrap().networks[0].name = "bridge".into();
        docker.containers = vec![published_containers(plan, &|_| "bridge".to_owned())];
        docker
    };
    let identity = |excluded: &[&str]| manyfw_core::backend::VerifiedDnat {
        table_family: "ip".into(),
        table: "nat".into(),
        chain: "DOCKER".into(),
        handle: 9,
        base_chain: "PREROUTING".into(),
        priority: -100,
        family: AddressFamily::Ipv4,
        protocol: Protocol::Tcp,
        host_address: None,
        host_port: 8080,
        targets: Vec::new(),
        container_port: 80,
        local_only: true,
        excluded_ingress: excluded.iter().map(|name| (*name).to_owned()).collect(),
        bridge: None,
    };
    let check = |plan: &TransactionPlan, excluded: &[&str]| {
        check_forward_docker_targets_with(
            plan,
            &docker(plan),
            |_| {
                let mut nat = NatCheck::verified(true);
                nat.identities = vec![identity(excluded)];
                Ok(nat)
            },
            ForwardDrift::Targets,
        )
        .unwrap()
    };
    let plan = excluding_plan();
    assert_eq!(check(&plan, &["docker0"]), None);
    for live in [&[][..], &["eth0"][..], &["docker0", "eth0"][..]] {
        let detail = check(&plan, live);
        assert!(
            detail
                .as_deref()
                .is_some_and(|detail| detail.contains("excludes the input interfaces")),
            "{live:?}: {detail:?}"
        );
    }
    // A plan from before the exclusion over a DNAT that has one.
    let detail = check(&golden_plan(DOCKER_GOLDEN), &["docker0"]);
    assert!(detail.is_some(), "{detail:?}");
}

mod docker_source;
mod nat;
mod output;
