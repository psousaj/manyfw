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
fn golden_plan(golden: &str) -> TransactionPlan {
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
/// types and exemption interfaces reordered.
fn listed(plan: &TransactionPlan) -> Value {
    let document = document(plan);
    let mut objects = vec![json!({"metainfo":{"version":"1.1.3"}})];
    for command in document["nftables"].as_array().unwrap() {
        if let Some(table) = command["create"].get("table") {
            let mut table = table.clone();
            table["handle"] = json!(7);
            objects.push(json!({ "table": table }));
        }
        for kind in ["chain", "rule"] {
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
        if comment.starts_with(EXEMPTION_PREFIX) {
            if let Some(names) = rule["expr"][1]["match"]["right"]["set"].as_array_mut() {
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
        input_comments[..4],
        [
            INPUT_ESTABLISHED,
            INPUT_INVALID,
            INPUT_LOOPBACK,
            INPUT_ICMPV6
        ]
    );
    // Then the rules, then the family-scoped defaults.
    assert!(
        input_comments[4..6]
            .iter()
            .all(|comment| comment.starts_with("manyfw-rule-v1-"))
    );
    assert!(
        input_comments[6..]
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
    assert!(
        forward_comments[3..5]
            .iter()
            .all(|comment| comment.starts_with(EXEMPTION_PREFIX))
    );
    assert!(
        forward_comments[5..]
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
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["docker0","lo"]}}},
            {"accept":null}
        ])
    );
    assert_eq!(
        forward[5]["expr"],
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
                .map(|bridge| NetworkObservation {
                    name: format!("net-{bridge}"),
                    driver: "bridge".into(),
                    bridge: NetworkBridge::Interface((*bridge).into()),
                })
                .collect(),
        }),
        ..manyfw_core::fixtures::docker_result()
    }
}

#[test]
fn apply_revalidates_the_planned_container_bridges() {
    use manyfw_core::docker::CollectionOutcome;
    let plan = golden_plan(CIDR_GOLDEN);
    validate_forward_exemptions(
        &plan,
        &docker_with_networks(&["docker0"], CollectionOutcome::Complete),
    )
    .unwrap();
    for (label, docker) in [
        (
            "a new bridge",
            docker_with_networks(&["docker0", "br-0123456789ab"], CollectionOutcome::Complete),
        ),
        (
            "a removed bridge",
            docker_with_networks(&[], CollectionOutcome::Complete),
        ),
        (
            "unobserved networks",
            docker_with_networks(&["docker0"], CollectionOutcome::Partial),
        ),
    ] {
        assert!(
            validate_forward_exemptions(&plan, &docker).is_err(),
            "{label}"
        );
    }
    // A plan that exempted only `lo` (no Docker) still needs Docker absent.
    let lo_only = edit_operation(
        &plan,
        |operation| {
            matches!(
                operation,
                PlanOperation::ForwardIngressExemption {
                    family: AddressFamily::Ipv4,
                    ..
                }
            )
        },
        |operation| {
            if let PlanOperation::ForwardIngressExemption { interfaces, .. } = operation {
                *interfaces = vec!["lo".into()];
            }
        },
    );
    let lo_only = edit_operation(
        &lo_only,
        |operation| {
            matches!(
                operation,
                PlanOperation::ForwardIngressExemption {
                    family: AddressFamily::Ipv6,
                    ..
                }
            )
        },
        |operation| {
            if let PlanOperation::ForwardIngressExemption { interfaces, .. } = operation {
                *interfaces = vec!["lo".into()];
            }
        },
    );
    let absent = manyfw_core::docker::DockerDiscoveryResult {
        outcome: CollectionOutcome::Unavailable,
        completeness: manyfw_core::docker::Completeness::Unavailable,
        networks: Some(manyfw_core::docker::NetworkDiscovery {
            outcome: CollectionOutcome::Unavailable,
            networks: Vec::new(),
        }),
        ..manyfw_core::fixtures::docker_result()
    };
    validate_forward_exemptions(&lo_only, &absent).unwrap();
    assert!(
        validate_forward_exemptions(
            &lo_only,
            &docker_with_networks(&["docker0"], CollectionOutcome::Complete)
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
