//! `docker:` sources (#65 stage 5, ADR-0007 4.6): the owned sets in the
//! apply document, the rules that match them, and the canonical form that
//! excludes their elements from the binding, the checkpoint, rollback, and
//! verification.

use super::*;

const INPUT_GOLDEN: &str = include_str!(
    "../../../../manyfw-core/tests/golden/planner/v2-docker-source-input-allow-default.json"
);
const FORWARD_GOLDEN: &str = include_str!(
    "../../../../manyfw-core/tests/golden/planner/v2-docker-source-forward-deny-default.json"
);

fn the_set(plan: &TransactionPlan) -> manyfw_core::backend::DockerSourceSet {
    let sets = super::super::layout_v2::source_sets(plan).unwrap();
    let [set] = sets.as_slice() else {
        panic!("{sets:?}");
    };
    set.clone()
}

/// `listing` with `elements` in every owned set, as nft lists a filled set.
fn with_elements(listing: &Value, elements: &[&str]) -> Value {
    let mut listing = listing.clone();
    for object in listing["nftables"].as_array_mut().unwrap() {
        if let Some(set) = object.get_mut("set") {
            set["handle"] = json!(3);
            if elements.is_empty() {
                set.as_object_mut().unwrap().remove("elem");
            } else {
                set["elem"] = json!(elements);
            }
        }
    }
    listing
}

fn set_position(listing: &Value) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object.get("set").is_some())
        .unwrap()
}

fn rule_with_set(listing: &Value) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["expr"].as_array().is_some_and(|expr| {
                expr.iter().any(|item| {
                    item["match"]["right"]
                        .as_str()
                        .is_some_and(|right| right.starts_with('@'))
                })
            })
        })
        .unwrap()
}

#[test]
fn the_apply_document_declares_each_set_empty_before_the_rules_that_match_it() {
    for (golden, chain) in [(INPUT_GOLDEN, "input"), (FORWARD_GOLDEN, "forward")] {
        let plan = golden_plan(golden);
        let set = the_set(&plan);
        let document = document(&plan);
        let commands = document["nftables"].as_array().unwrap();
        let declaration = commands
            .iter()
            .position(|command| command["add"].get("set").is_some())
            .unwrap();
        // A PAIR (chains-v11): `_a`, then `_b`, adjacent, each exactly as
        // the one set was declared.
        for (offset, suffix) in ["_a", "_b"].into_iter().enumerate() {
            assert_eq!(
                commands[declaration + offset],
                json!({"add":{"set":{"family":"inet","table":"manyfw","name":format!("{}{suffix}", set.name),"type":"ipv4_addr",
                    "flags":["timeout"],"timeout":30}}})
            );
        }
        assert_eq!(
            commands
                .iter()
                .filter(|command| command["add"].get("set").is_some())
                .count(),
            2
        );
        // After every chain, before every rule; never an element.
        assert!(
            commands[..declaration]
                .iter()
                .all(|command| command["add"].get("rule").is_none())
        );
        assert!(
            commands[declaration + 2..]
                .iter()
                .all(|command| command["add"].get("chain").is_none())
        );
        assert!(!document.to_string().contains("\"element\""));
        // The rule: the planned subnet, the set (it can only narrow it),
        // the bridge, the service, accept.
        // Emitted twice, identical but for the set of the pair, under one
        // comment.
        let rules = rules_of(&document, chain)
            .into_iter()
            .filter(|rule| {
                rule["comment"]
                    .as_str()
                    .unwrap()
                    .starts_with("manyfw-rule-v1-")
            })
            .collect::<Vec<_>>();
        assert_eq!(rules.len(), 2, "{chain}");
        assert_eq!(rules[0]["comment"], rules[1]["comment"], "{chain}");
        let port = if chain == "input" { 5432 } else { 443 };
        for (rule, suffix) in rules.iter().zip(["_a", "_b"]) {
            let mut expected = vec![
                json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"172.21.0.0","len":16}}}}),
                json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":format!("@{}{suffix}", set.name)}}),
                json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-0123456789ab"}}),
            ];
            if chain == "forward" {
                expected.push(json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"198.51.100.0","len":24}}}}));
                // Container egress only: never out of a Docker bridge (KVM
                // run 47891106193).
                expected.push(json!({"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":{"set":["br-0123456789ab","docker0"]}}}));
            }
            expected.push(json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}}));
            expected.push(json!({"accept":null}));
            assert_eq!(rule["expr"], json!(expected), "{chain} {suffix}");
        }
    }
    // A plan without a docker: source declares no set (every earlier
    // layout is unchanged).
    for golden in [CIDR_GOLDEN, DOCKER_GOLDEN] {
        assert!(
            !document(&golden_plan(golden))
                .to_string()
                .contains("\"set\":{\"family\"")
        );
    }
}

/// The elements are volatile (ADR-0007 4.6): a listing verifies, binds,
/// checkpoints, restores, and rolls back the same with any elements, and
/// the canonical form never holds them.
#[test]
fn elements_are_excluded_from_binding_checkpoint_rollback_and_verification() {
    for golden in [INPUT_GOLDEN, FORWARD_GOLDEN] {
        let plan = golden_plan(golden);
        validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
        let empty = with_elements(&listed(&plan), &[]);
        let filled = with_elements(&listed(&plan), &["172.21.0.5"]);
        let other = with_elements(&listed(&plan), &["172.21.0.9", "172.21.0.7"]);
        // As nft lists a set with `flags timeout`: each element an object
        // with its timeout and the time left.
        let timed = {
            let mut timed = listed(&plan);
            for object in timed["nftables"].as_array_mut().unwrap() {
                if let Some(set) = object.get_mut("set") {
                    set["handle"] = json!(3);
                    set["elem"] = json!([
                        {"elem":{"val":"172.21.0.5","timeout":30,"expires":12}},
                        {"elem":{"val":"172.21.0.8","timeout":30,"expires":29}}
                    ]);
                }
            }
            timed
        };
        let binding = owned_state_binding(Some(&empty.to_string())).unwrap();
        for listing in [&empty, &filled, &other, &timed] {
            verify_owned_table_json(listing).unwrap();
            NftBackend::verify_interrupted_plan(&plan, listing).unwrap();
            validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
            ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
            assert_eq!(
                owned_state_binding(Some(&listing.to_string())).unwrap(),
                binding
            );
            assert!(owned_table_json_equal(&listing.to_string(), &empty.to_string()).unwrap());
            // The checkpoint Apply records is the canonical listing: no
            // element survives into it.
            let table = inspect_owned_table_json(listing.clone()).unwrap();
            assert!(!table.canonical.contains("\"elem\""), "{}", table.canonical);
            // Restoring it declares the set empty, before the rules.
            let restore = restore_document(&listing.to_string()).unwrap();
            let commands = restore["nftables"].as_array().unwrap();
            let declaration = commands
                .iter()
                .position(|command| command["add"].get("set").is_some())
                .unwrap();
            assert!(commands[declaration]["add"]["set"].get("elem").is_none());
            assert!(commands[declaration]["add"]["set"].get("handle").is_none());
            // Restored declared as Apply declares it: with the element
            // timeout, so a restored set also expires what nobody refreshes.
            assert_eq!(
                commands[declaration]["add"]["set"]["flags"],
                json!(["timeout"])
            );
            assert_eq!(commands[declaration]["add"]["set"]["timeout"], json!(30));
            let first_rule = commands
                .iter()
                .position(|command| command["add"].get("rule").is_some())
                .unwrap();
            assert!(declaration < first_rule);
            // Recovery proves the table as applied whatever its elements.
            let record = TransactionRecord {
                plan: plan.clone(),
                state: manyfw_core::transaction::TransactionState::Confirmation,
                checkpoint: Some(Checkpoint::new(
                    BTreeMap::from([("inet manyfw".to_owned(), filled.to_string())]),
                    BTreeSet::new(),
                    "before".into(),
                )),
                confirmation_token_hash: None,
                confirmed_deadline: None,
                post_apply_fingerprint: None,
                progress: Vec::new(),
                diagnostics: Vec::new(),
            };
            // The checkpoint (with elements) and the live table (other
            // elements) are the same owned state: at checkpoint.
            assert_eq!(
                classify_owned_table(&record, Some(&table)).unwrap(),
                manyfw_core::transaction::OwnedRollbackState::AtCheckpoint
            );
            let applied_from_nothing = TransactionRecord {
                checkpoint: Some(Checkpoint::new(
                    BTreeMap::new(),
                    BTreeSet::new(),
                    "before".into(),
                )),
                ..record
            };
            assert_eq!(
                classify_owned_table(&applied_from_nothing, Some(&table)).unwrap(),
                manyfw_core::transaction::OwnedRollbackState::AsApplied
            );
            let current = owned_table_in_ruleset(listing).unwrap();
            let rollback: Value = serde_json::from_str(
                &rollback_document(
                    current.as_ref(),
                    applied_from_nothing.checkpoint.as_ref().unwrap(),
                )
                .unwrap()
                .unwrap(),
            )
            .unwrap();
            assert!(rollback["nftables"][0]["delete"]["table"]["handle"].is_u64());
        }
        // The whole-ruleset fingerprint excludes them too, and only them:
        // a foreign set's elements still count.
        let foreign = |elements: &[&str]| {
            let mut ruleset = filled.clone();
            ruleset["nftables"]
                .as_array_mut()
                .unwrap()
                .push(json!({"set":{
                    "family":"ip","table":"site","name":"docker_src_0123456789abcdef_v4",
                    "type":"ipv4_addr","elem":elements
                }}));
            ruleset
        };
        assert_eq!(
            ruleset_fingerprint(&filled).unwrap(),
            ruleset_fingerprint(&other).unwrap()
        );
        assert_ne!(
            ruleset_fingerprint(&foreign(&["192.0.2.1"])).unwrap(),
            ruleset_fingerprint(&foreign(&["192.0.2.2"])).unwrap()
        );
    }
}

#[test]
fn listings_whose_sets_differ_from_the_plan_are_ownership_changes() {
    let plan = golden_plan(INPUT_GOLDEN);
    let listing = with_elements(&listed(&plan), &["172.21.0.5"]);
    let set = set_position(&listing);
    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut edited = listing.clone();
        change(edited["nftables"].as_array_mut().unwrap());
        edited
    };
    for (label, edited) in [
        (
            "missing set",
            edit(&|objects| {
                objects.remove(set);
            }),
        ),
        (
            "extra set",
            edit(&|objects| {
                objects.push(json!({"set":{"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4","type":"ipv4_addr"}}));
            }),
        ),
        (
            "wrong type",
            edit(&|objects| {
                objects[set]["set"]["type"] = json!("ipv6_addr");
            }),
        ),
        (
            "flags",
            edit(&|objects| {
                objects[set]["set"]["flags"] = json!(["interval"]);
            }),
        ),
        (
            "another name",
            edit(&|objects| {
                objects[set]["set"]["name"] = json!("allowed");
            }),
        ),
        // The kernel-enforced element lifetime is part of the owned
        // declaration (chains-v10): exactly `flags timeout` and the fixed
        // timeout.
        (
            "no timeout flag",
            edit(&|objects| {
                objects[set]["set"].as_object_mut().unwrap().remove("flags");
            }),
        ),
        (
            "no timeout value",
            edit(&|objects| {
                objects[set]["set"]
                    .as_object_mut()
                    .unwrap()
                    .remove("timeout");
            }),
        ),
        (
            "another timeout",
            edit(&|objects| {
                objects[set]["set"]["timeout"] = json!(86400);
            }),
        ),
        (
            "an extra flag",
            edit(&|objects| {
                objects[set]["set"]["flags"] = json!(["timeout", "interval"]);
            }),
        ),
        (
            "another field",
            edit(&|objects| {
                objects[set]["set"]["size"] = json!(65535);
            }),
        ),
    ] {
        assert!(
            NftBackend::verify_interrupted_plan(&plan, &edited).is_err(),
            "{label}"
        );
        // The declaration's own shape is owned state: the plan-free
        // ownership check (and so the checkpoint grammar and restore) refuses
        // a set not declared exactly so.
        if matches!(
            label,
            "wrong type"
                | "flags"
                | "no timeout flag"
                | "no timeout value"
                | "another timeout"
                | "an extra flag"
                | "another field"
        ) {
            assert_eq!(
                verify_owned_table_json(&edited),
                Err(TransactionError::OwnershipChanged),
                "{label}"
            );
            assert!(validate_reboot_checkpoint_json(&edited.to_string()).is_err());
            assert!(restore_document(&edited.to_string()).is_err());
        }
    }
    // A rule matching another set than the planned one.
    let rule = rule_with_set(&listing);
    let mut retargeted = listing.clone();
    for item in retargeted["nftables"][rule]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
    {
        if item["match"]["right"]
            .as_str()
            .is_some_and(|right| right.starts_with('@'))
        {
            item["match"]["right"] = json!("@docker_src_0123456789abcdef_v4");
        }
    }
    assert!(NftBackend::verify_interrupted_plan(&plan, &retargeted).is_err());
}

#[test]
fn the_checkpoint_grammar_admits_only_declared_referenced_sets_on_narrowed_accepts() {
    let plan = golden_plan(FORWARD_GOLDEN);
    let listing = with_elements(&listed(&plan), &["172.21.0.5"]);
    validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    let set = set_position(&listing);
    let rule = rule_with_set(&listing);
    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut edited = listing.clone();
        change(edited["nftables"].as_array_mut().unwrap());
        edited
    };
    let set_match = |objects: &Vec<Value>| {
        objects[rule]["rule"]["expr"]
            .as_array()
            .unwrap()
            .iter()
            .position(|item| {
                item["match"]["right"]
                    .as_str()
                    .is_some_and(|right| right.starts_with('@'))
            })
            .unwrap()
    };
    for (label, edited) in [
        // A rule naming a set the checkpoint does not declare.
        (
            "undeclared",
            edit(&|objects| {
                objects.remove(set);
            }),
        ),
        // A declared set no rule references.
        (
            "unreferenced",
            edit(&|objects| {
                objects.push(json!({"set":{"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4","type":"ipv4_addr"}}));
            }),
        ),
        // The set matched without the planned subnet it narrows.
        (
            "without subnets",
            edit(&|objects| {
                objects[rule]["rule"]["expr"]
                    .as_array_mut()
                    .unwrap()
                    .remove(0);
            }),
        ),
        // ...or without the bridge.
        (
            "without bridge",
            edit(&|objects| {
                let position = set_match(objects) + 1;
                objects[rule]["rule"]["expr"]
                    .as_array_mut()
                    .unwrap()
                    .remove(position);
            }),
        ),
        // The set in a drop.
        (
            "drop",
            edit(&|objects| {
                let last = objects[rule]["rule"]["expr"].as_array().unwrap().len() - 1;
                objects[rule]["rule"]["expr"][last] = json!({"drop":null});
            }),
        ),
        // An IPv6 header against an IPv4 set.
        (
            "family",
            edit(&|objects| {
                let position = set_match(objects);
                objects[rule]["rule"]["expr"][position]["match"]["left"]["payload"]["protocol"] =
                    json!("ip6");
            }),
        ),
        // A set of another name shape.
        (
            "name",
            edit(&|objects| {
                objects[set]["set"]["name"] = json!("allowed");
            }),
        ),
    ] {
        assert!(
            validate_reboot_checkpoint_json(&edited.to_string()).is_err(),
            "{label}"
        );
        assert!(
            ensure_restorable_owned_table(Some(&edited.to_string())).is_err(),
            "{label}"
        );
    }
    // A set in a v1 layout (no v2 invalid drop) is not owned state.
    let v1 = edit(&|objects| {
        objects
            .retain(|object| object["rule"]["comment"] != super::super::layout_v2::INPUT_INVALID);
    });
    assert_eq!(
        verify_owned_table_json(&v1),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn typed_admission_refuses_a_docker_source_without_its_planned_set() {
    let plan = golden_plan(INPUT_GOLDEN);
    validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
    let forge = |edit: &dyn Fn(&mut PlanOperation)| {
        let mut forged = plan.clone();
        for operation in &mut forged.operations {
            if let Some(
                typed @ PlanOperation::EnsureRule {
                    source_set: Some(_),
                    ..
                },
            ) = operation.planned_operation.as_mut()
            {
                edit(typed);
            }
        }
        forged
    };
    for (label, forged) in [
        (
            "no set",
            forge(&|operation| {
                if let PlanOperation::EnsureRule { source_set, .. } = operation {
                    *source_set = None;
                }
            }),
        ),
        (
            "wider subnets",
            forge(&|operation| {
                if let PlanOperation::EnsureRule { source_subnets, .. } = operation {
                    **source_subnets = vec!["172.16.0.0/12".parse().unwrap()];
                }
            }),
        ),
        (
            "another bridge",
            forge(&|operation| {
                if let PlanOperation::EnsureRule {
                    source_interfaces, ..
                } = operation
                {
                    *source_interfaces =
                        vec![manyfw_core::InterfaceSelector::Exact("docker0".into())];
                }
            }),
        ),
        (
            "a deny",
            forge(&|operation| {
                if let PlanOperation::EnsureRule { action, .. } = operation {
                    *action = Action::Deny;
                }
            }),
        ),
    ] {
        assert!(
            validate_plan_structure_against(&forged, &json!({"nftables":[]}), false).is_err(),
            "{label}"
        );
        assert!(forged.validate_for_execution().is_err(), "{label}");
        assert!(build_apply_document(&forged, None).is_err(), "{label}");
    }
}

#[test]
fn a_new_apply_refuses_a_stale_docker_source_network() {
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation,
    };
    let plan = golden_plan(INPUT_GOLDEN);
    let set = the_set(&plan);
    let docker = |networks: Option<NetworkDiscovery>| {
        let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
        docker.outcome = CollectionOutcome::Complete;
        docker.networks = networks;
        docker
    };
    let networks = |subnet: &str| NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![NetworkObservation {
            id: Some("web_net-id".into()),
            name: "web_net".into(),
            driver: "bridge".into(),
            bridge: NetworkBridge::Interface("br-0123456789ab".into()),
            subnets: vec![subnet.parse().unwrap()],
            gateways: vec!["172.21.0.1".parse().unwrap()],
        }],
    };
    let links = |index: u32| -> LiveLinks {
        Ok((
            vec![manyfw_core::host::NetworkInterface {
                master: None,
                index,
                name: "br-0123456789ab".into(),
                administrative_state: manyfw_core::host::InterfaceState::Up,
                operational_state: manyfw_core::host::InterfaceState::Up,
                kind: Some("bridge".into()),
            }],
            vec![manyfw_core::host::InterfaceAddress {
                interface_index: Some(index),
                interface_name: Some("br-0123456789ab".into()),
                address: "172.21.0.1".parse().unwrap(),
                prefix_length: Some(16),
                scope: manyfw_core::host::AddressScope::Global,
            }],
        ))
    };
    assert_eq!(
        check_source_set_networks(&plan, &docker(Some(networks("172.21.0.0/16"))), &links(101))
            .unwrap()
            .refusal(),
        None
    );
    let recreated =
        check_source_set_networks(&plan, &docker(Some(networks("172.21.0.0/16"))), &links(102))
            .unwrap()
            .refusal()
            .unwrap();
    assert!(recreated.contains(&set.name), "{recreated}");
    assert!(recreated.contains("was recreated"), "{recreated}");
    assert!(
        check_source_set_networks(&plan, &docker(Some(networks("172.22.0.0/16"))), &links(101))
            .unwrap()
            .refusal()
            .is_some()
    );
    assert!(check_source_set_networks(&plan, &docker(None), &links(101)).is_err());
    assert!(
        check_source_set_networks(
            &plan,
            &docker(Some(networks("172.21.0.0/16"))),
            &Err("x".into())
        )
        .is_err()
    );
    // The revalidation runs for a docker: source plan without FORWARD rules.
    assert!(!plan_has_forward_rules(&plan));
    assert!(plan_has_docker_sources(&plan));
    let mut ran = false;
    let _ = run_after_forward_revalidation(
        &plan,
        || {
            ran = true;
            Ok(())
        },
        || Ok(()),
    );
    assert!(ran);
}

/// The index of the FORWARD accept that matches the owned set.
fn forward_set_rule(listing: &Value) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["expr"].as_array().is_some_and(|expr| {
                    expr.iter().any(|item| {
                        item["match"]["right"]
                            .as_str()
                            .is_some_and(|right| right.starts_with('@'))
                    })
                })
        })
        .unwrap()
}

fn oifname_exclusion(rule: &Value) -> usize {
    rule["rule"]["expr"]
        .as_array()
        .unwrap()
        .iter()
        .position(|item| {
            item["match"]["op"] == "!=" && item["match"]["left"]["meta"]["key"] == "oifname"
        })
        .unwrap()
}

/// KVM run 47891106193: the FORWARD allow of a `docker:` source excludes
/// every Docker bridge as output interface. The emitted rule, the typed
/// admission, the verification of the live listing, and the checkpoint
/// grammar all read the same shape, and refuse every other.
#[test]
fn a_docker_source_forward_allow_excludes_the_docker_bridges_everywhere_it_is_read() {
    let plan = golden_plan(FORWARD_GOLDEN);
    let listing = listed(&plan);
    let rule = forward_set_rule(&listing);
    let position = oifname_exclusion(&listing["nftables"][rule]);
    assert_eq!(
        listing["nftables"][rule]["rule"]["expr"][position]["match"]["right"],
        json!({"set":["br-0123456789ab","docker0"]})
    );
    // The set's members are listed in nft's order, not necessarily ours.
    let reordered = {
        let mut edited = listing.clone();
        edited["nftables"][rule]["rule"]["expr"][position]["match"]["right"] =
            json!({"set":["docker0","br-0123456789ab"]});
        edited
    };
    NftBackend::verify_interrupted_plan(&plan, &reordered).unwrap();
    validate_reboot_checkpoint_json(&reordered.to_string()).unwrap();
    // The order carries no meaning, so it is no state: the binding, the
    // canonical form, the checkpoint a listing yields, the restore of it, and
    // the whole-ruleset fingerprint are the same for either order.
    assert_eq!(
        owned_state_binding(Some(&listing.to_string())).unwrap(),
        owned_state_binding(Some(&reordered.to_string())).unwrap()
    );
    let canonical = |value: &Value| inspect_owned_table_json(value.clone()).unwrap().canonical;
    assert_eq!(canonical(&listing), canonical(&reordered));
    assert!(owned_table_json_equal(&listing.to_string(), &reordered.to_string()).unwrap());
    assert_eq!(
        restore_document(&canonical(&listing)).unwrap(),
        restore_document(&canonical(&reordered)).unwrap()
    );
    assert_eq!(
        ruleset_fingerprint(&listing).unwrap(),
        ruleset_fingerprint(&reordered).unwrap()
    );
    // Only the order is normalized: other members are other state.
    let mut other_members = reordered.clone();
    other_members["nftables"][rule]["rule"]["expr"][position]["match"]["right"] =
        json!({"set":["docker0","br-fedcba987654"]});
    assert_ne!(canonical(&listing), canonical(&other_members));
    assert_ne!(
        owned_state_binding(Some(&listing.to_string())).unwrap(),
        owned_state_binding(Some(&other_members.to_string())).unwrap()
    );
    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut edited = listing.clone();
        let expr = edited["nftables"][rule]["rule"]["expr"]
            .as_array_mut()
            .unwrap();
        change(expr);
        edited
    };
    // Verification: the planned names exactly, `!=`, and the planned place.
    for (label, edited) in [
        (
            "a bridge missing",
            edit(&|expr| expr[position]["match"]["right"] = json!("docker0")),
        ),
        (
            "another bridge",
            edit(&|expr| {
                expr[position]["match"]["right"] = json!({"set":["br-0123456789ab","docker1"]});
            }),
        ),
        (
            "an extra bridge",
            edit(&|expr| {
                expr[position]["match"]["right"] =
                    json!({"set":["br-0123456789ab","docker0","br-extra"]});
            }),
        ),
        (
            "== instead of !=",
            edit(&|expr| expr[position]["match"]["op"] = json!("==")),
        ),
        (
            "removed",
            edit(&|expr| {
                expr.remove(position);
            }),
        ),
    ] {
        assert!(
            NftBackend::verify_interrupted_plan(&plan, &edited).is_err(),
            "{label}"
        );
    }
    // Checkpoint grammar: only a FORWARD accept narrowed by an owned set,
    // in rank order, naming valid interfaces.
    for (label, edited) in [
        (
            "in a drop",
            edit(&|expr| {
                let last = expr.len() - 1;
                expr[last] = json!({"drop":null});
            }),
        ),
        (
            "before the destination",
            edit(&|expr| {
                let moved = expr.remove(position);
                let daddr = expr
                    .iter()
                    .position(|item| item["match"]["left"]["payload"]["field"] == "daddr")
                    .unwrap();
                expr.insert(daddr, moved);
            }),
        ),
        (
            "without the set",
            edit(&|expr| {
                expr.retain(|item| {
                    !item["match"]["right"]
                        .as_str()
                        .is_some_and(|right| right.starts_with('@'))
                });
            }),
        ),
        (
            "an invalid name",
            edit(&|expr| {
                expr[position]["match"]["right"] = json!({"set":["docker0","not a name!"]});
            }),
        ),
        (
            "twice",
            edit(&|expr| {
                let copy = expr[position].clone();
                expr.insert(position + 1, copy);
            }),
        ),
        // The set-narrowed FORWARD accept must carry its destination and
        // either the exclusion or an exact destination-zone output match
        // (#65 stage-5 audit): the removal fixtures.
        (
            "without the output exclusion",
            edit(&|expr| {
                expr.remove(position);
            }),
        ),
        (
            "without the destination",
            edit(&|expr| {
                expr.retain(|item| item["match"]["left"]["payload"]["field"] != "daddr");
            }),
        ),
        (
            "without the destination or the exclusion",
            edit(&|expr| {
                expr.remove(position);
                expr.retain(|item| item["match"]["left"]["payload"]["field"] != "daddr");
            }),
        ),
    ] {
        assert!(
            validate_reboot_checkpoint_json(&edited.to_string()).is_err(),
            "{label}"
        );
        // What the grammar refuses is neither restorable nor restored.
        assert!(
            ensure_restorable_owned_table(Some(&edited.to_string())).is_err(),
            "{label}"
        );
        assert!(restore_document(&edited.to_string()).is_err(), "{label}");
        assert!(
            reboot_restore_script(&edited.to_string()).is_err(),
            "{label}"
        );
    }
    // A destination zone's own output interfaces are the other valid shape:
    // exactly `oifname == { ... }` after the destination.
    // Both twins of the pair carry it (the pair is symmetric).
    let zone = {
        let mut zone = listing.clone();
        for twin in [rule, rule + 1] {
            zone["nftables"][twin]["rule"]["expr"][position] =
                json!({"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}});
        }
        zone
    };
    validate_reboot_checkpoint_json(&zone.to_string()).unwrap();
    restore_document(&zone.to_string()).unwrap();
    // One twin only is an asymmetric pair: refused by the grammar.
    assert!(
        validate_reboot_checkpoint_json(
            &edit(&|expr| {
                expr[position] =
                    json!({"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}});
            })
            .to_string()
        )
        .is_err()
    );
    // The exclusion on an INPUT rule (no output interface there) is not
    // checkpoint grammar either.
    let input_plan = golden_plan(INPUT_GOLDEN);
    let mut input = listed(&input_plan);
    let input_rule = rule_with_set(&input);
    let input_expr = input["nftables"][input_rule]["rule"]["expr"]
        .as_array_mut()
        .unwrap();
    input_expr.insert(
        3,
        json!({"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"docker0"}}),
    );
    assert!(validate_reboot_checkpoint_json(&input.to_string()).is_err());
    assert!(NftBackend::verify_interrupted_plan(&input_plan, &input).is_err());
    // A plain FORWARD accept (a published service's, no set) never carries
    // it.
    let published_plan = golden_plan(DOCKER_GOLDEN);
    let mut published = listed(&published_plan);
    validate_reboot_checkpoint_json(&published.to_string()).unwrap();
    let accept = published["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["expr"]
                    .as_array()
                    .is_some_and(|expr| expr.last() == Some(&json!({"accept":null})))
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .expect("the published service's FORWARD accept");
    let expr = published["nftables"][accept]["rule"]["expr"]
        .as_array_mut()
        .unwrap();
    let at = expr.len() - 2;
    expr.insert(
        at,
        json!({"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"docker0"}}),
    );
    assert!(validate_reboot_checkpoint_json(&published.to_string()).is_err());
}

/// Typed admission: an exclusion that is not exactly every observed bridge
/// (the planned one included) of a FORWARD allow, or that rides on another
/// rule, refuses before any document is built.
#[test]
fn typed_admission_refuses_a_forged_output_interface_exclusion() {
    let plan = golden_plan(FORWARD_GOLDEN);
    validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
    let forge = |edit: &dyn Fn(&mut PlanOperation)| {
        let mut forged = plan.clone();
        for operation in &mut forged.operations {
            if let Some(
                typed @ PlanOperation::EnsureRule {
                    source_set: Some(_),
                    ..
                },
            ) = operation.planned_operation.as_mut()
            {
                edit(typed);
            }
        }
        forged
    };
    for (label, forged) in [
        (
            "no exclusion",
            forge(&|operation| {
                if let PlanOperation::EnsureRule {
                    excluded_destination_interfaces,
                    ..
                } = operation
                {
                    excluded_destination_interfaces.clear();
                }
            }),
        ),
        (
            "the planned bridge missing",
            forge(&|operation| {
                if let PlanOperation::EnsureRule {
                    excluded_destination_interfaces,
                    ..
                } = operation
                {
                    excluded_destination_interfaces.retain(|name| name == "docker0");
                }
            }),
        ),
        (
            "an invalid name",
            forge(&|operation| {
                if let PlanOperation::EnsureRule {
                    excluded_destination_interfaces,
                    ..
                } = operation
                {
                    excluded_destination_interfaces.push("not a name!".into());
                }
            }),
        ),
        (
            "another source carrying it",
            forge(&|operation| {
                if let PlanOperation::EnsureRule {
                    source, source_set, ..
                } = operation
                {
                    *source = manyfw_core::Selector::Any;
                    *source_set = None;
                }
            }),
        ),
    ] {
        assert!(
            validate_plan_structure_against(&forged, &json!({"nftables":[]}), false).is_err(),
            "{label}"
        );
        assert!(forged.validate_for_execution().is_err(), "{label}");
        assert!(build_apply_document(&forged, None).is_err(), "{label}");
    }
    // The expression builder itself never emits an exclusion for a rule that
    // is not a docker: source's FORWARD allow.
    let typed = plan
        .operations
        .iter()
        .find_map(|operation| match operation.planned_operation.as_ref() {
            Some(
                typed @ PlanOperation::EnsureRule {
                    source_set: Some(_),
                    ..
                },
            ) => Some(typed.clone()),
            _ => None,
        })
        .unwrap();
    // The accept is emitted once per set of the pair: asking for "the" one
    // is refused, and the plural gives the twins.
    assert!(expected_rule_expression(&typed).is_err());
    let twins = expected_rule_expressions(&typed).unwrap();
    assert_eq!(twins.len(), 2);
    assert_ne!(twins[0], twins[1]);
    let mut without_set = typed.clone();
    if let PlanOperation::EnsureRule { source_set, .. } = &mut without_set {
        *source_set = None;
    }
    assert!(expected_rule_expressions(&without_set).is_err());
}

/// Apply's final admission compares the full observed Docker bridge inventory
/// with the plan's frozen output interface exclusion, the networks' IDs, and
/// the namespaces the containers share (#65 stage-5 audit): a new bridge, a
/// recreated network with an unchanged link, and a sharer of another identity
/// are each a stale plan, with the full inventory unobservable an error.
#[test]
fn a_new_apply_refuses_a_new_bridge_a_changed_network_id_and_a_shared_namespace() {
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkMode, NetworkObservation,
    };
    let plan = golden_plan(FORWARD_GOLDEN);
    let network = |name: &str, bridge: &str, subnet: &str, id: &str| NetworkObservation {
        id: Some(id.into()),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    };
    let docker = |networks: Vec<NetworkObservation>,
                  containers: Vec<manyfw_core::docker::ContainerObservation>| {
        let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
        docker.outcome = CollectionOutcome::Complete;
        docker.containers = containers;
        docker.networks = Some(NetworkDiscovery {
            outcome: CollectionOutcome::Complete,
            networks,
        });
        docker
    };
    let links = |index: u32| -> LiveLinks {
        Ok((
            vec![manyfw_core::host::NetworkInterface {
                master: None,
                index,
                name: "br-0123456789ab".into(),
                administrative_state: manyfw_core::host::InterfaceState::Up,
                operational_state: manyfw_core::host::InterfaceState::Up,
                kind: Some("bridge".into()),
            }],
            vec![manyfw_core::host::InterfaceAddress {
                interface_index: Some(index),
                interface_name: Some("br-0123456789ab".into()),
                address: "172.21.0.1".parse().unwrap(),
                prefix_length: Some(16),
                scope: manyfw_core::host::AddressScope::Global,
            }],
        ))
    };
    let planned = |id: &str| {
        vec![
            network("bridge", "docker0", "172.20.0.0/16", "bridge-id"),
            network("web_net", "br-0123456789ab", "172.21.0.0/16", id),
        ]
    };
    let web =
        || crate::nft_apply::docker_sync::tests::container("docker:web", "c-web", "172.21.0.5");
    // As planned (docker0 and the planned bridge: exactly the plan's list).
    assert_eq!(
        check_source_set_networks(
            &plan,
            &docker(planned("web_net-id"), vec![web()]),
            &links(101)
        )
        .unwrap()
        .refusal(),
        None
    );
    // A Docker bridge created after planning: not in the frozen exclusion.
    let mut grown = planned("web_net-id");
    grown.push(network(
        "late",
        "br-fedcba987654",
        "172.30.0.0/16",
        "late-id",
    ));
    let stale = check_source_set_networks(&plan, &docker(grown, vec![web()]), &links(101))
        .unwrap()
        .refusal()
        .unwrap();
    assert!(
        stale.contains("br-fedcba987654 appeared after planning") && stale.contains("re-plan"),
        "{stale}"
    );
    // The same name, subnets, bridge name, and link: only the ID changed.
    let recreated = check_source_set_networks(
        &plan,
        &docker(planned("another-id"), vec![web()]),
        &links(101),
    )
    .unwrap()
    .refusal()
    .unwrap();
    assert!(
        recreated.contains("has ID another-id now, not the planned web_net-id"),
        "{recreated}"
    );
    // A sharer of another identity in the namespace of the admitted container.
    let mut sidecar =
        crate::nft_apply::docker_sync::tests::container("docker:proxy", "c-proxy", "172.21.0.5");
    sidecar.addresses.clear();
    sidecar.network_mode = NetworkMode::Container("c-web".into());
    let shared = check_source_set_networks(
        &plan,
        &docker(planned("web_net-id"), vec![web(), sidecar]),
        &links(101),
    )
    .unwrap()
    .refusal()
    .unwrap();
    assert!(
        shared.contains("shares its network namespace with container c-proxy (docker:proxy)"),
        "{shared}"
    );
    // Exact grouping (round 6): the same namespace inode with no network mode
    // hint at all is a sharer; an unreadable namespace and a sharer whose
    // `container:` target is not a container that holds a namespace (the
    // stopped, renamed, or removed middle of a chain) are evidence gaps, which
    // Apply refuses too (and forward-check reports `unknown`).
    let in_ns = |mut container: manyfw_core::docker::ContainerObservation, ino: u64| {
        container.netns = Some(manyfw_core::docker::NetnsIdentity { dev: 4, ino });
        container
    };
    let mut hintless =
        crate::nft_apply::docker_sync::tests::container("docker:proxy", "c-proxy", "172.21.0.5");
    hintless.addresses.clear();
    let sharing = check_source_set_networks(
        &plan,
        &docker(
            planned("web_net-id"),
            vec![in_ns(web(), 77), in_ns(hintless.clone(), 77)],
        ),
        &links(101),
    )
    .unwrap();
    assert!(
        matches!(&sharing, SourceSetCheck::Drift(reason)
            if reason.contains("shares its network namespace with container c-proxy")),
        "{sharing:?}"
    );
    let apart = check_source_set_networks(
        &plan,
        &docker(
            planned("web_net-id"),
            vec![in_ns(web(), 77), in_ns(hintless.clone(), 78)],
        ),
        &links(101),
    )
    .unwrap();
    assert_eq!(apart, SourceSetCheck::Holds);
    let mut unreadable = hintless.clone();
    unreadable.netns_gap = Some("/proc/9/ns/net is unreadable (Permission denied)".into());
    let gap = check_source_set_networks(
        &plan,
        &docker(planned("web_net-id"), vec![web(), unreadable]),
        &links(101),
    )
    .unwrap();
    assert!(
        matches!(&gap, SourceSetCheck::EvidenceGap(reason)
            if reason.contains("could not be identified") && reason.contains("Permission denied")),
        "{gap:?}"
    );
    let mut orphan = hintless;
    orphan.network_mode = NetworkMode::Container("tools".into());
    let orphaned = check_source_set_networks(
        &plan,
        &docker(planned("web_net-id"), vec![web(), orphan]),
        &links(101),
    )
    .unwrap();
    assert!(
        matches!(&orphaned, SourceSetCheck::EvidenceGap(reason)
            if reason.contains("currently holds a network namespace")),
        "{orphaned:?}"
    );
    // A bridge whose name Docker cannot resolve: the inventory cannot be
    // compared with the plan's, so it is an error, never "unchanged".
    let mut unresolved = planned("web_net-id");
    unresolved.push(NetworkObservation {
        bridge: NetworkBridge::Unresolved("odd".into()),
        ..network("odd", "x", "172.31.0.0/16", "odd-id")
    });
    assert!(
        check_source_set_networks(&plan, &docker(unresolved, vec![web()]), &links(101)).is_err()
    );
}

/// Apply's final admission reads each FORWARD allow's output bound in its
/// own form (a zone-only allow, and a zone sharing a set with a CIDR allow),
/// and refuses while any container is unobserved.
#[test]
fn a_new_apply_reads_a_zone_bound_and_refuses_an_unobserved_container() {
    use crate::nft_apply::docker_sync::tests::{container, zone_forward_plan};
    use manyfw_core::docker::{
        CollectionOutcome, DiagnosticCode, DiscoveryDiagnostic, NetworkBridge, NetworkDiscovery,
        NetworkObservation,
    };
    let network = |name: &str, bridge: &str, subnet: &str| NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    };
    let observed = |extra: Option<NetworkObservation>| {
        let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
        docker.outcome = CollectionOutcome::Complete;
        docker.containers = vec![container("docker:web", "c-web", "172.21.0.5")];
        let mut networks = vec![
            network("bridge", "docker0", "172.20.0.0/16"),
            network("web_net", "br-0123456789ab", "172.21.0.0/16"),
        ];
        networks.extend(extra);
        docker.networks = Some(NetworkDiscovery {
            outcome: CollectionOutcome::Complete,
            networks,
        });
        docker
    };
    let links = || -> LiveLinks {
        Ok((
            vec![manyfw_core::host::NetworkInterface {
                master: None,
                index: 101,
                name: "br-0123456789ab".into(),
                administrative_state: manyfw_core::host::InterfaceState::Up,
                operational_state: manyfw_core::host::InterfaceState::Up,
                kind: Some("bridge".into()),
            }],
            vec![manyfw_core::host::InterfaceAddress {
                interface_index: Some(101),
                interface_name: Some("br-0123456789ab".into()),
                address: "172.21.0.1".parse().unwrap(),
                prefix_length: Some(16),
                scope: manyfw_core::host::AddressScope::Global,
            }],
        ))
    };
    for with_cidr in [false, true] {
        let plan = zone_forward_plan(with_cidr);
        validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
        assert_eq!(
            check_source_set_networks(&plan, &observed(None), &links())
                .unwrap()
                .refusal(),
            None,
            "with_cidr {with_cidr}: the zone allow is not an empty exclusion"
        );
        // A network takes the zone's output interface name.
        let stale = check_source_set_networks(
            &plan,
            &observed(Some(network("eth", "eth1", "172.40.0.0/16"))),
            &links(),
        )
        .unwrap()
        .refusal()
        .unwrap();
        assert!(
            stale.contains("destination zone's output interfaces"),
            "{stale}"
        );
        // A new bridge matters only to the CIDR allow's frozen list.
        let grown = check_source_set_networks(
            &plan,
            &observed(Some(network("late", "br-fedcba987654", "172.30.0.0/16"))),
            &links(),
        )
        .unwrap()
        .refusal();
        assert_eq!(grown.is_some(), with_cidr, "{grown:?}");
        // A container Docker could not inspect: refused.
        let mut gap = observed(None);
        gap.outcome = CollectionOutcome::Partial;
        gap.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::InspectionFailed,
            message: "Docker inspection failed for an allowlisted instance".into(),
            instance_id: Some("c-sidecar".into()),
        });
        let refused = check_source_set_networks(&plan, &gap, &links())
            .unwrap()
            .refusal()
            .unwrap();
        assert!(refused.contains("cannot be excluded"), "{refused}");
    }
}

/// chains-v11: every reader of the owned table requires the pair complete and
/// symmetric, and a chains-v10 shape (one set per source, one rule) is no
/// longer any of them: the layout verification, the checkpoint grammar, the
/// restore, and the ownership check.
#[test]
fn every_reader_requires_the_pair_to_be_complete_and_symmetric() {
    let plan = golden_plan(FORWARD_GOLDEN);
    let listing = listed(&plan);
    NftBackend::verify_interrupted_plan(&plan, &listing).unwrap();
    validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    let positions = |listing: &Value, what: &str| -> Vec<usize> {
        listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, object)| match what {
                "set" => object.get("set").is_some(),
                _ => object["rule"]["expr"].as_array().is_some_and(|expr| {
                    expr.iter().any(|item| {
                        item["match"]["right"]
                            .as_str()
                            .is_some_and(|right| right.starts_with("@docker_src_"))
                    })
                }),
            })
            .map(|(position, _)| position)
            .collect()
    };
    assert_eq!(positions(&listing, "set").len(), 2);
    assert_eq!(positions(&listing, "rule").len(), 2);
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "a missing _b declaration",
            Box::new(|listing| {
                let at = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rposition(|object| object.get("set").is_some())
                    .unwrap();
                listing["nftables"].as_array_mut().unwrap().remove(at);
            }),
        ),
        (
            "a missing _a declaration",
            Box::new(|listing| {
                let at = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|object| object.get("set").is_some())
                    .unwrap();
                listing["nftables"].as_array_mut().unwrap().remove(at);
            }),
        ),
        (
            "a missing _b rule",
            Box::new(|listing| {
                let at = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rposition(|object| {
                        object["rule"]["expr"].as_array().is_some_and(|expr| {
                            expr.iter().any(|item| {
                                item["match"]["right"] == "@docker_src_490fed18b6259256_v4_b"
                            })
                        })
                    })
                    .unwrap();
                listing["nftables"].as_array_mut().unwrap().remove(at);
            }),
        ),
        (
            "a v10 single set (no slot)",
            Box::new(|listing| {
                for object in listing["nftables"].as_array_mut().unwrap() {
                    if let Some(name) = object["set"]["name"].as_str().map(str::to_owned) {
                        object["set"]["name"] =
                            json!(name.trim_end_matches("_a").trim_end_matches("_b"));
                    }
                }
            }),
        ),
        (
            "a third slot",
            Box::new(|listing| {
                let at = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|object| object.get("set").is_some())
                    .unwrap();
                let mut third = listing["nftables"][at].clone();
                let name = third["set"]["name"].as_str().unwrap().replace("_a", "_c");
                third["set"]["name"] = json!(name);
                listing["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .insert(at, third);
            }),
        ),
        (
            "a set that is not timed",
            Box::new(|listing| {
                let at = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rposition(|object| object.get("set").is_some())
                    .unwrap();
                listing["nftables"][at]["set"]
                    .as_object_mut()
                    .unwrap()
                    .remove("flags");
            }),
        ),
    ];
    for (label, edit) in cases {
        let mut edited = listing.clone();
        edit(&mut edited);
        assert!(
            NftBackend::verify_interrupted_plan(&plan, &edited).is_err(),
            "{label}: plan verification"
        );
        assert!(
            validate_reboot_checkpoint_json(&edited.to_string()).is_err(),
            "{label}: checkpoint grammar"
        );
        assert!(
            restore_document(&edited.to_string()).is_err()
                || ensure_restorable_owned_table(Some(&edited.to_string())).is_err(),
            "{label}: restore"
        );
    }
    // The restore declares both sets, before every rule, and nothing else of
    // them (no element).
    let document = restore_document(&listing.to_string()).unwrap();
    let commands = document["nftables"].as_array().unwrap();
    let declared = commands
        .iter()
        .filter_map(|command| command["add"]["set"]["name"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(declared.len(), 2);
    assert!(declared[0].ends_with("_a") && declared[1].ends_with("_b"));
    let first_rule = commands
        .iter()
        .position(|command| command["add"].get("rule").is_some())
        .unwrap();
    assert!(
        commands
            .iter()
            .position(|command| command["add"].get("set").is_some())
            .unwrap()
            < first_rule
    );
    assert!(!document.to_string().contains("\"element\""));
}

/// The twins of a pair are adjacent, `_a` first, in every reader: the live
/// listing verification compares each chain in order, the checkpoint grammar
/// and docker-sync's validator hold the same (a swapped or separated pair is
/// refused), and the restore emits them in that order.
#[test]
fn the_twins_of_a_pair_are_adjacent_a_first_in_every_reader() {
    let plan = golden_plan(FORWARD_GOLDEN);
    let listing = listed(&plan);
    let rules = |listing: &Value| -> Vec<usize> {
        listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, object)| {
                object["rule"]["expr"].as_array().is_some_and(|expr| {
                    expr.iter().any(|item| {
                        item["match"]["right"]
                            .as_str()
                            .is_some_and(|right| right.starts_with("@docker_src_"))
                    })
                })
            })
            .map(|(position, _)| position)
            .collect()
    };
    let twins = rules(&listing);
    assert_eq!(twins.len(), 2);
    assert_eq!(twins[1], twins[0] + 1, "as emitted: adjacent");
    type Edit<'a> = Box<dyn Fn(&mut Value) + 'a>;
    let cases: Vec<(&str, Edit<'_>)> = vec![
        (
            "swapped (_b first)",
            Box::new(|listing| {
                let at = rules(listing)[0];
                listing["nftables"].as_array_mut().unwrap().swap(at, at + 1);
            }),
        ),
        (
            "separated by another rule of the chain",
            Box::new(|listing| {
                let other = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|object| {
                        object["rule"]["chain"] == "forward"
                            && !object["rule"]["expr"].as_array().is_some_and(|expr| {
                                expr.iter().any(|item| {
                                    item["match"]["right"]
                                        .as_str()
                                        .is_some_and(|right| right.starts_with("@docker_src_"))
                                })
                            })
                    })
                    .unwrap();
                let moved = listing["nftables"].as_array_mut().unwrap().remove(other);
                let at = rules(listing)[0];
                listing["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .insert(at + 1, moved);
            }),
        ),
        (
            "moved to the end of the chain",
            Box::new(|listing| {
                let at = rules(listing)[0];
                let b = listing["nftables"].as_array_mut().unwrap().remove(at + 1);
                let last = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .rposition(|object| object["rule"]["chain"] == "forward")
                    .unwrap();
                listing["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .insert(last + 1, b);
            }),
        ),
    ];
    for (label, edit) in cases {
        let mut edited = listing.clone();
        edit(&mut edited);
        assert!(
            NftBackend::verify_interrupted_plan(&plan, &edited).is_err(),
            "{label}: live listing verification"
        );
        assert!(
            validate_reboot_checkpoint_json(&edited.to_string()).is_err(),
            "{label}: checkpoint grammar"
        );
        assert!(
            docker_sync::owned_pair_check(&edited).is_err(),
            "{label}: docker-sync's validator"
        );
        assert!(
            restore_document(&edited.to_string()).is_err()
                || ensure_restorable_owned_table(Some(&edited.to_string())).is_err(),
            "{label}: restore"
        );
    }
    // The restore keeps them adjacent, `_a` first.
    let document = restore_document(&listing.to_string()).unwrap();
    let positions = document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, command)| {
            command["add"]["rule"]["expr"]
                .as_array()
                .is_some_and(|expr| {
                    expr.iter().any(|item| {
                        item["match"]["right"]
                            .as_str()
                            .is_some_and(|right| right.starts_with("@docker_src_"))
                    })
                })
        })
        .map(|(position, _)| position)
        .collect::<Vec<_>>();
    assert_eq!(positions.len(), 2);
    assert_eq!(positions[1], positions[0] + 1);
}

/// After a reboot (#68) the FORWARD default's exemption accepts a new ifindex
/// only for a bridge whose network the `docker:` source re-correlation proved;
/// every other exempted bridge keeps its planned one.
#[test]
fn after_a_reboot_the_forward_exemption_follows_only_the_proven_source_bridges() {
    use manyfw_core::backend::{SourceLinks, Unproven};
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation,
    };
    // The bound bridges of a record of v0.6.1's form.
    let plan = super::with_bound_bridges(
        &golden_plan(FORWARD_GOLDEN),
        &[("br-0123456789ab", 101), ("docker0", 100)],
    );
    let network = |name: &str, bridge: &str, subnet: &str| NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    };
    let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
    docker.outcome = CollectionOutcome::Complete;
    docker.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![
            network("bridge", "docker0", "172.20.0.0/16"),
            network("web_net", "br-0123456789ab", "172.21.0.0/16"),
        ],
    });
    let links = |docker0: u32, web: u32| -> LiveLinks {
        let bridges = [
            (docker0, "docker0", "172.20.0.1"),
            (web, "br-0123456789ab", "172.21.0.1"),
        ];
        Ok((
            bridges
                .iter()
                .map(|(index, name, _)| manyfw_core::host::NetworkInterface {
                    master: None,
                    index: *index,
                    name: (*name).into(),
                    administrative_state: manyfw_core::host::InterfaceState::Up,
                    operational_state: manyfw_core::host::InterfaceState::Up,
                    kind: Some("bridge".into()),
                })
                .collect(),
            bridges
                .iter()
                .map(
                    |(index, name, address)| manyfw_core::host::InterfaceAddress {
                        interface_index: Some(*index),
                        interface_name: Some((*name).into()),
                        address: address.parse().unwrap(),
                        prefix_length: Some(16),
                        scope: manyfw_core::host::AddressScope::Global,
                    },
                )
                .collect(),
        ))
    };
    let refused =
        |unproven: Unproven| SourceLinks::Rebooted([("web_net".to_owned(), Err(unproven))].into());
    let proven = SourceLinks::Rebooted([("web_net".to_owned(), Ok(7))].into());
    let unproven = refused(Unproven::Mismatch("recreated".to_owned()));
    let gap = refused(Unproven::EvidenceGap("no boot ID".to_owned()));
    let judge = |source: &SourceLinks, live: LiveLinks| {
        crate::nft_apply::check_forward_exemptions_in(
            &plan,
            source,
            &docker,
            &live,
            &super::default_route,
        )
    };
    let check = |source: &SourceLinks, live: LiveLinks| judge(source, live).unwrap();
    assert_eq!(check(&proven, links(100, 7)), None);
    // Unproven, or another index than the proven one: the planned one stands.
    assert!(
        check(&unproven, links(100, 7))
            .unwrap()
            .contains("recreated")
    );
    // A refusal is never dropped, even where the planned index still matches.
    assert!(
        check(&unproven, links(100, 101))
            .unwrap()
            .contains("recreated")
    );
    // Missing evidence is not drift, and not in sync either.
    let error = judge(&gap, links(100, 7)).unwrap_err().to_string();
    assert!(error.contains("no boot ID"), "{error}");
    // ... unless something else is proven different.
    assert!(check(&gap, links(3, 7)).unwrap().contains("docker0"));
    assert!(check(&proven, links(100, 8)).is_some());
    assert!(check(&SourceLinks::AsPlanned, links(100, 7)).is_some());
    // docker0 is no source network: nothing proves a new ifindex for it.
    assert!(check(&proven, links(3, 7)).unwrap().contains("docker0"));
}
