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
        assert_eq!(
            commands[declaration],
            json!({"add":{"set":{"family":"inet","table":"manyfw","name":set.name,"type":"ipv4_addr"}}})
        );
        assert_eq!(
            commands
                .iter()
                .filter(|command| command["add"].get("set").is_some())
                .count(),
            1
        );
        // After every chain, before every rule; never an element.
        assert!(
            commands[..declaration]
                .iter()
                .all(|command| command["add"].get("rule").is_none())
        );
        assert!(
            commands[declaration + 1..]
                .iter()
                .all(|command| command["add"].get("chain").is_none())
        );
        assert!(!document.to_string().contains("\"element\""));
        // The rule: the planned subnet, the set (it can only narrow it),
        // the bridge, the service, accept.
        let rule = rules_of(&document, chain)
            .into_iter()
            .find(|rule| {
                rule["comment"]
                    .as_str()
                    .unwrap()
                    .starts_with("manyfw-rule-v1-")
            })
            .unwrap();
        let port = if chain == "input" { 5432 } else { 443 };
        let mut expected = vec![
            json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"172.21.0.0","len":16}}}}),
            json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":format!("@{}", set.name)}}),
            json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"br-0123456789ab"}}),
        ];
        if chain == "forward" {
            expected.push(json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"198.51.100.0","len":24}}}}));
        }
        expected.push(json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}}));
        expected.push(json!({"accept":null}));
        assert_eq!(rule["expr"], json!(expected), "{chain}");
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
        let binding = owned_state_binding(Some(&empty.to_string())).unwrap();
        for listing in [&empty, &filled, &other] {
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
    ] {
        assert!(
            NftBackend::verify_interrupted_plan(&plan, &edited).is_err(),
            "{label}"
        );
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
            .unwrap(),
        None
    );
    let recreated =
        check_source_set_networks(&plan, &docker(Some(networks("172.21.0.0/16"))), &links(102))
            .unwrap()
            .unwrap();
    assert!(recreated.contains(&set.name), "{recreated}");
    assert!(recreated.contains("was recreated"), "{recreated}");
    assert!(
        check_source_set_networks(&plan, &docker(Some(networks("172.22.0.0/16"))), &links(101))
            .unwrap()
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
