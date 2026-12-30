//! ManyFW's own NAT (#65 stage 4, ADR-0007 4.7): the nat chains and the
//! accepts their entries derive in the apply document, live and interrupted
//! verification, the checkpoint grammar and its order, typed admission, and
//! the live checks of a dnat's target.

use super::super::layout_v2::{DSTNAT_CHAIN, NAT_ACCEPT_PREFIX, NAT_RULE_PREFIX, SRCNAT_CHAIN};
use super::*;

const DNAT_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-nat-dnat-deny-default.json");
const REDIRECT_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-nat-redirect-allow-default.json");
const SRCNAT_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-nat-srcnat.json");

fn chains(document: &Value) -> Vec<Value> {
    document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["add"].get("chain").cloned())
        .collect()
}

fn prefixed(rules: &[&Value], prefix: &str) -> Vec<Value> {
    rules
        .iter()
        .filter(|rule| {
            rule["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with(prefix))
        })
        .map(|rule| rule["expr"].clone())
        .collect()
}

fn refused(listing: &Value, label: &str) {
    assert!(
        ensure_restorable_owned_table(Some(&listing.to_string())).is_err(),
        "{label}"
    );
    assert_eq!(
        validate_reboot_checkpoint_json(&listing.to_string()),
        Err(TransactionError::CorruptCheckpoint),
        "{label}"
    );
}

fn rule_position(listing: &Value, predicate: impl Fn(&Value) -> bool) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object.get("rule").is_some_and(&predicate))
        .unwrap()
}

fn starts(rule: &Value, prefix: &str) -> bool {
    rule["comment"]
        .as_str()
        .is_some_and(|comment| comment.starts_with(prefix))
}

#[test]
fn the_nat_chains_run_before_dockers_and_hold_the_translations() {
    let dnat = document(&golden_plan(DNAT_GOLDEN));
    let nat_chains = chains(&dnat)
        .into_iter()
        .filter(|chain| chain["type"] == "nat")
        .collect::<Vec<_>>();
    assert_eq!(
        nat_chains,
        vec![
            json!({"family":"inet","table":"manyfw","name":"dstnat","type":"nat",
            "hook":"prerouting","prio":-110,"policy":"accept"})
        ]
    );
    // `dnat ip to 10.8.0.2` of udp 27015 to 203.0.113.10, keeping the port.
    assert_eq!(
        prefixed(&rules_of(&dnat, DSTNAT_CHAIN), NAT_RULE_PREFIX),
        vec![json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"203.0.113.10"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":27015}},
            {"dnat":{"family":"ip","addr":"10.8.0.2"}}
        ])]
    );
    // Its derived accept on FORWARD: exactly the connections it translated.
    let forward = rules_of(&dnat, "forward");
    assert_eq!(
        prefixed(&forward, NAT_ACCEPT_PREFIX),
        vec![json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"ct":{"dir":"original","key":"ip daddr"}},"right":"203.0.113.10"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"10.8.0.2"}},
            {"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},
            {"match":{"op":"==","left":{"ct":{"dir":"original","key":"proto-dst"}},"right":27015}},
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":27015}},
            {"accept":null}
        ])]
    );
    // It follows the rules and precedes the exemptions and the defaults.
    let names = comments(&forward);
    let accept = names
        .iter()
        .position(|name| name.starts_with(NAT_ACCEPT_PREFIX))
        .unwrap();
    assert!(names[..accept].iter().all(|name| {
        !name.starts_with(super::super::layout_v2::EXEMPTION_PREFIX)
            && !name.starts_with("manyfw-default-v1-")
    }));
    assert!(names[accept + 1..].iter().all(|name| {
        name.starts_with(super::super::layout_v2::EXEMPTION_PREFIX)
            || name.starts_with("manyfw-default-v1-")
    }));

    // A redirect from the LAN to this host's port 3128, and its INPUT accept.
    let redirect = document(&golden_plan(REDIRECT_GOLDEN));
    assert_eq!(
        prefixed(&rules_of(&redirect, DSTNAT_CHAIN), NAT_RULE_PREFIX),
        vec![json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
            {"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},
            {"redirect":{"port":3128}}
        ])]
    );
    // Bound to this host's planned addresses: the original destination
    // (`host:self`) and the redirect's delivery (#65 stage-4 audit, H2).
    let input = rules_of(&redirect, "input");
    assert_eq!(
        prefixed(&input, NAT_ACCEPT_PREFIX),
        vec![json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
            {"match":{"op":"==","left":{"ct":{"dir":"original","key":"ip daddr"}},
                "right":{"set":["172.20.0.1","203.0.113.10"]}}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                "right":{"set":["172.20.0.1","203.0.113.10"]}}},
            {"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}},
            {"match":{"op":"==","left":{"ct":{"dir":"original","key":"proto-dst"}},"right":80}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":3128}},
            {"accept":null}
        ])]
    );
    assert!(
        chains(&redirect)
            .iter()
            .all(|chain| chain["name"] != "forward")
    );

    // A masquerade then an snat, in NAT priority order, at postrouting 90.
    let srcnat = document(&golden_plan(SRCNAT_GOLDEN));
    assert!(
        chains(&srcnat).contains(&json!({"family":"inet","table":"manyfw","name":"srcnat",
        "type":"nat","hook":"postrouting","prio":90,"policy":"accept"}))
    );
    assert_eq!(
        prefixed(&rules_of(&srcnat, SRCNAT_CHAIN), NAT_RULE_PREFIX),
        vec![
            json!([
                {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},
                    "right":{"prefix":{"addr":"10.8.0.0","len":24}}}},
                {"masquerade":null}
            ]),
            json!([
                {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},
                    "right":{"prefix":{"addr":"10.9.0.0","len":24}}}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                    "right":{"prefix":{"addr":"198.51.100.0","len":24}}}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
                {"snat":{"family":"ip","addr":"203.0.113.10"}}
            ]),
        ]
    );
    assert!(
        chains(&srcnat)
            .iter()
            .all(|chain| chain["name"] != DSTNAT_CHAIN)
    );
}

/// A listing as nft may print a NAT plan: the family match omitted before a
/// family-specific NAT statement too (`dnat ip to` implies it).
fn listed_nat(plan: &TransactionPlan) -> Value {
    let mut listing = listed(plan);
    for object in listing["nftables"].as_array_mut().unwrap() {
        let Some(expr) = object
            .get_mut("rule")
            .and_then(|rule| rule.get_mut("expr"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        if expr
            .first()
            .is_some_and(|item| item["match"]["left"]["meta"]["key"] == "nfproto")
            && expr
                .iter()
                .any(|item| item["dnat"]["family"] == "ip" || item["snat"]["family"] == "ip")
        {
            expr.remove(0);
        }
    }
    listing
}

#[test]
fn nat_listings_verify_restore_and_bind_in_both_listed_forms() {
    for golden in [DNAT_GOLDEN, REDIRECT_GOLDEN, SRCNAT_GOLDEN] {
        let plan = golden_plan(golden);
        validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
        for listing in [listed_as_emitted(&plan), listed(&plan), listed_nat(&plan)] {
            verify_owned_table_json(&listing).unwrap();
            NftBackend::verify_interrupted_plan(&plan, &listing).unwrap();
            validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
            ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
            owned_state_binding(Some(&listing.to_string())).unwrap();
            // Rolling back to this checkpoint recreates the nat chains.
            let restore = restore_document(&listing.to_string()).unwrap();
            let restored_nat = restore["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|command| command["add"]["chain"]["type"] == "nat")
                .count();
            assert_eq!(
                restored_nat,
                [DSTNAT_CHAIN, SRCNAT_CHAIN]
                    .iter()
                    .filter(|name| listing["nftables"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|object| object["chain"]["name"] == **name))
                    .count()
            );
            let listed_comments = listing["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|object| object["rule"]["comment"].as_str())
                .map(str::to_owned)
                .collect::<BTreeSet<_>>();
            assert_eq!(expected_owned_comments(&plan), listed_comments);
            let current = owned_table_in_ruleset(&listing).unwrap();
            let checkpoint = Checkpoint::new(
                BTreeMap::from([("inet manyfw".to_owned(), listing.to_string())]),
                BTreeSet::new(),
                "before".into(),
            );
            let rollback: Value = serde_json::from_str(
                &rollback_document(current.as_ref(), &checkpoint)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert!(rollback["nftables"][0]["delete"]["table"]["handle"].is_u64());
        }
    }
}

#[test]
fn nat_listings_that_differ_from_the_plan_are_ownership_changes() {
    let plan = golden_plan(DNAT_GOLDEN);
    let listing = listed(&plan);
    // A widened translation (another target).
    let mut retargeted = listing.clone();
    for object in retargeted["nftables"].as_array_mut().unwrap() {
        if object["rule"]["chain"] == DSTNAT_CHAIN {
            let last = object["rule"]["expr"].as_array().unwrap().len() - 1;
            object["rule"]["expr"][last]["dnat"]["addr"] = json!("10.8.0.3");
        }
    }
    assert_eq!(
        NftBackend::verify_interrupted_plan(&plan, &retargeted),
        Err(TransactionError::OwnershipChanged)
    );
    // The derived accept without its `ct status dnat`.
    let mut widened = listing.clone();
    for object in widened["nftables"].as_array_mut().unwrap() {
        if starts(&object["rule"], NAT_ACCEPT_PREFIX) {
            object["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .retain(|item| item["match"]["left"] != json!({"ct":{"key":"status"}}));
        }
    }
    assert!(NftBackend::verify_interrupted_plan(&plan, &widened).is_err());
    // The dstnat chain missing while the plan has one.
    let mut missing = listing.clone();
    missing["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|object| {
            object["chain"]["name"] != DSTNAT_CHAIN && object["rule"]["chain"] != DSTNAT_CHAIN
        });
    assert_eq!(
        NftBackend::verify_interrupted_plan(&plan, &missing),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn the_checkpoint_grammar_admits_only_the_emitted_nat_layout() {
    let plan = golden_plan(DNAT_GOLDEN);
    let listing = listed(&plan);
    ensure_restorable_owned_table(Some(&listing.to_string())).unwrap();
    let edit = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut edited = listing.clone();
        change(edited["nftables"].as_array_mut().unwrap());
        edited
    };
    let nat_rule = rule_position(&listing, |rule| starts(rule, NAT_RULE_PREFIX));
    let accept = rule_position(&listing, |rule| starts(rule, NAT_ACCEPT_PREFIX));
    // The dstnat chain at Docker's priority, or of filter type.
    for (field, value) in [("prio", json!(-100)), ("type", json!("filter"))] {
        refused(
            &edit(&|objects| {
                for object in objects.iter_mut() {
                    if object["chain"]["name"] == DSTNAT_CHAIN {
                        object["chain"][field] = value.clone();
                    }
                }
            }),
            field,
        );
    }
    // A source translation in the dstnat chain; a dnat to loopback or IPv6;
    // a dnat without a destination port match; an unmodelled match.
    for (label, statement) in [
        (
            "snat in dstnat",
            json!({"snat":{"family":"ip","addr":"203.0.113.10"}}),
        ),
        (
            "loopback target",
            json!({"dnat":{"family":"ip","addr":"127.0.0.1"}}),
        ),
        (
            "IPv6 target",
            json!({"dnat":{"family":"ip6","addr":"2001:db8::1"}}),
        ),
        (
            "extra field",
            json!({"dnat":{"family":"ip","addr":"10.8.0.2","flags":["persistent"]}}),
        ),
    ] {
        refused(
            &edit(&|objects| {
                let expr = objects[nat_rule]["rule"]["expr"].as_array_mut().unwrap();
                let last = expr.len() - 1;
                expr[last] = statement.clone();
            }),
            label,
        );
    }
    refused(
        &edit(&|objects| {
            objects[nat_rule]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .retain(|item| item["match"]["left"]["payload"]["field"] != "dport");
        }),
        "a dnat of every port",
    );
    refused(
        &edit(&|objects| {
            objects[nat_rule]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .insert(
                    1,
                    json!({"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}}),
                );
        }),
        "a mark match",
    );
    // A NAT rule in the input chain, and a derived accept in the dstnat
    // chain.
    refused(
        &edit(&|objects| objects[nat_rule]["rule"]["chain"] = json!("input")),
        "a translation in input",
    );
    refused(
        &edit(&|objects| objects[accept]["rule"]["chain"] = json!(DSTNAT_CHAIN)),
        "an accept in dstnat",
    );
    // The derived accept without `ct status dnat`, with a route-type match,
    // or ending in drop.
    refused(
        &edit(&|objects| {
            objects[accept]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .retain(|item| item["match"]["left"] != json!({"ct":{"key":"status"}}));
        }),
        "an accept of untranslated traffic",
    );
    refused(
        &edit(&|objects| {
            objects[accept]["rule"]["expr"].as_array_mut().unwrap().insert(
                1,
                json!({"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}}),
            );
        }),
        "a route-type match in an accept",
    );
    refused(
        &edit(&|objects| {
            let expr = objects[accept]["rule"]["expr"].as_array_mut().unwrap();
            let last = expr.len() - 1;
            expr[last] = json!({"drop":null});
        }),
        "an accept that drops",
    );
    // The derived accept moved behind the exemptions and defaults, or ahead
    // of the forward invalid drop.
    let last_forward = rule_position(&listing, |rule| {
        rule["chain"] == "forward" && starts(rule, "manyfw-default-v1-")
    });
    refused(
        &move_rule(&listing, accept, last_forward),
        "an accept after the defaults",
    );
    refused(
        &move_rule(&listing, accept, position(&listing, FORWARD_INVALID)),
        "an accept ahead of the invalid drop",
    );
    // A nat chain without rules.
    refused(
        &edit(&|objects| objects.retain(|object| object["rule"]["chain"] != DSTNAT_CHAIN)),
        "an empty dstnat chain",
    );
    // Without the input invalid drop (a v1 layout) a nat chain is foreign.
    let v1 = edit(&|objects| objects.retain(|object| object["rule"]["comment"] != INPUT_INVALID));
    assert_eq!(
        verify_owned_table_json(&v1),
        Err(TransactionError::OwnershipChanged)
    );

    // The INPUT accept of a redirect: after the input rules, before the
    // defaults.
    let plan = golden_plan(REDIRECT_GOLDEN);
    let listing = listed(&plan);
    validate_reboot_checkpoint_json(&listing.to_string()).unwrap();
    let accept = rule_position(&listing, |rule| starts(rule, NAT_ACCEPT_PREFIX));
    refused(
        &move_rule(&listing, accept, position(&listing, INPUT_LOOPBACK)),
        "an input accept ahead of the loopback exception",
    );
}

#[test]
fn typed_admission_binds_nat_operations_to_their_chains_and_order() {
    let plan = golden_plan(SRCNAT_GOLDEN);
    validate_plan_structure_against(&plan, &json!({"nftables":[]}), false).unwrap();
    // The two srcnat entries swapped: not the planner's order.
    let mut swapped = plan.clone();
    let indexes = swapped
        .operations
        .iter()
        .enumerate()
        .filter(|(_, operation)| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::EnsureTranslation { .. })
            )
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    swapped.operations.swap(indexes[0], indexes[1]);
    assert!(validate_plan_structure_against(&swapped, &json!({"nftables":[]}), false).is_err());
    // A translation bound to another chain's resource.
    let mut rebound = plan.clone();
    for operation in &mut rebound.operations {
        if let Some(PlanOperation::EnsureTranslation {
            managed_resource, ..
        }) = &mut operation.planned_operation
        {
            *managed_resource = Some("manyfw-dstnat-v4".into());
            operation.resource = "manyfw-dstnat-v4".into();
        }
    }
    assert_eq!(
        validate_plan_structure_against(&rebound, &json!({"nftables":[]}), false),
        Err(TransactionError::OwnershipChanged)
    );
    // The derived accept of a dnat without its forward connection state.
    let plan = golden_plan(DNAT_GOLDEN);
    let mut stateless = plan.clone();
    stateless.operations.retain(|operation| {
        !matches!(
            operation.planned_operation,
            Some(PlanOperation::ConnectionState {
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                ..
            })
        )
    });
    assert!(validate_plan_structure_against(&stateless, &json!({"nftables":[]}), false).is_err());
}

#[test]
fn a_new_apply_rechecks_the_nat_hooks_on_the_live_listing() {
    let plan = golden_plan(DNAT_GOLDEN);
    let without = json!({"nftables":[
        {"table":{"family":"ip","name":"nat","handle":1}},
        {"chain":{"family":"ip","table":"nat","name":"POSTROUTING","handle":2,"type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}
    ]});
    assert!(
        layout_v2::require_live_nat_hooks(&plan, &without, &|_| true)
            .unwrap_err()
            .to_string()
            .contains("no base chain on the prerouting hook")
    );
    let with = json!({"nftables":[
        {"table":{"family":"ip","name":"nat","handle":1}},
        {"chain":{"family":"ip","table":"nat","name":"PREROUTING","handle":2,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}}
    ]});
    layout_v2::require_live_nat_hooks(&plan, &with, &|_| true).unwrap();
    // A srcnat plan needs postrouting.
    layout_v2::require_live_nat_hooks(&golden_plan(SRCNAT_GOLDEN), &without, &|_| true).unwrap();
    assert!(
        layout_v2::require_live_nat_hooks(&golden_plan(SRCNAT_GOLDEN), &with, &|_| true).is_err()
    );
}

/// #65 stage 6: a NAT plan whose hook evidence is "no foreign base chain on
/// it" meets the live recheck with no base chain, for that hook only; an
/// unreadable base chain on it is still refused.
#[test]
fn a_bare_nat_hook_meets_the_live_recheck_without_a_base_chain() {
    use manyfw_core::backend::Hook;
    let empty = json!({"nftables":[]});
    let unplaced = |hook: &str| {
        json!({"nftables":[
            {"table":{"family":"ip","name":"nat","handle":1}},
            {"chain":{"family":"ip","table":"nat","name":"CHAIN","handle":2,"type":"nat","hook":hook,"prio":"srcnat","policy":"accept"}}
        ]})
    };
    for (golden, hook, wrong) in [
        (DNAT_GOLDEN, Hook::Prerouting, Hook::Postrouting),
        (SRCNAT_GOLDEN, Hook::Postrouting, Hook::Prerouting),
    ] {
        let plan = golden_plan(golden);
        let bare = with_bare_hooks(plan.clone(), &[hook]);
        layout_v2::require_live_nat_hooks(&bare, &empty, &|_| true).unwrap();
        // The old refusal without the evidence, or with another hook's.
        assert!(layout_v2::require_live_nat_hooks(&plan, &empty, &|_| true).is_err());
        assert!(
            layout_v2::require_live_nat_hooks(
                &with_bare_hooks(plan.clone(), &[wrong]),
                &empty,
                &|_| true
            )
            .is_err()
        );
        let name = if hook == Hook::Prerouting {
            "prerouting"
        } else {
            "postrouting"
        };
        let refusal = layout_v2::require_live_nat_hooks(&bare, &unplaced(name), &|_| true);
        assert!(
            refusal
                .as_ref()
                .is_err_and(|error| error.to_string().contains("no readable priority")),
            "{refusal:?}"
        );
    }
}

#[test]
fn a_new_apply_refuses_a_stale_or_unforwardable_dnat_target() {
    use manyfw_core::host::{ForwardingObservation, NonlocalBind};
    let operations = golden_plan(DNAT_GOLDEN)
        .operations
        .into_iter()
        .filter_map(|operation| operation.planned_operation)
        .collect::<Vec<_>>();
    let on = ForwardingObservation {
        ipv4: NonlocalBind::Value("1".into()),
        ipv6: NonlocalBind::Value("0".into()),
    };
    let remote: manyfw_core::backend::LocalSources =
        vec!["203.0.113.10/32".parse::<ipnet::IpNet>().unwrap()].into();
    refuse_stale_translations(&operations, &remote, &on).unwrap();
    // IPv4 forwarding turned off since planning.
    let off = ForwardingObservation {
        ipv4: NonlocalBind::Value("0".into()),
        ..on.clone()
    };
    let error = refuse_stale_translations(&operations, &remote, &off)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("IPv4 forwarding is not on (/proc/sys/net/ipv4/ip_forward is 0)"),
        "{error}"
    );
    // The target is now delivered locally: the plan's FORWARD accept is
    // stale.
    let local: manyfw_core::backend::LocalSources =
        vec!["10.8.0.0/24".parse::<ipnet::IpNet>().unwrap()].into();
    assert!(
        refuse_stale_translations(&operations, &local, &on)
            .unwrap_err()
            .to_string()
            .contains("the plan is stale")
    );
    // Unknown live delivery refuses.
    let unknown = manyfw_core::backend::LocalSources {
        unknown: vec![(AddressFamily::Ipv4, "the route dump failed".into())],
        ..Default::default()
    };
    assert!(refuse_stale_translations(&operations, &unknown, &on).is_err());
    // So does a target an encapsulated route covers, whichever accept the
    // plan holds.
    let mut unresolved = remote.clone();
    unresolved.unresolved = vec!["10.8.0.0/24".parse().unwrap()];
    let error = refuse_stale_translations(&operations, &unresolved, &on)
        .unwrap_err()
        .to_string();
    assert!(error.contains("is encapsulated"), "{error}");
    assert!(error.contains("nexthop_compat_mode=0"), "{error}");
    unresolved.unresolved = vec!["10.9.0.0/24".parse().unwrap()];
    refuse_stale_translations(&operations, &unresolved, &on).unwrap();
    // A target this host is known to hold is judged as local, whatever
    // else covers it.
    let mut held = local.clone();
    held.unresolved = vec!["10.8.0.0/24".parse().unwrap()];
    let error = refuse_stale_translations(&operations, &held, &on)
        .unwrap_err()
        .to_string();
    assert!(error.contains("the plan is stale"), "{error}");
}

/// The planner's Docker rule, on live Docker and links (#65 stage-4 audit,
/// M2 and L1): a dnat target in a live Docker network, a live publication
/// of a dstnat entry's port (a redirect-only plan and a userland-proxy
/// publication included), Docker partly observed, and Docker unavailable
/// while a link looks like a Docker bridge each refuse.
#[test]
fn a_new_apply_repeats_the_docker_rule_for_every_dstnat() {
    use manyfw_core::docker::{
        CollectionOutcome, NetworkBridge, NetworkDiscovery, NetworkObservation,
    };
    let operations = |golden: &str| {
        golden_plan(golden)
            .operations
            .into_iter()
            .filter_map(|operation| operation.planned_operation)
            .collect::<Vec<_>>()
    };
    let dnat = operations(DNAT_GOLDEN);
    let redirect = operations(REDIRECT_GOLDEN);
    let link = |name: &str| manyfw_core::host::NetworkInterface {
        master: None,
        index: 2,
        name: name.into(),
        administrative_state: manyfw_core::host::InterfaceState::Up,
        operational_state: manyfw_core::host::InterfaceState::Up,
        kind: None,
    };
    let plain = [link("eth0")];
    let bridged = [link("eth0"), link("docker0")];
    let network = |subnet: &str| manyfw_core::docker::DockerDiscoveryResult {
        networks: Some(NetworkDiscovery {
            outcome: CollectionOutcome::Complete,
            networks: vec![NetworkObservation {
                id: None,
                name: "vpn".into(),
                driver: "bridge".into(),
                bridge: NetworkBridge::Interface("br-0123456789ab".into()),
                subnets: vec![subnet.parse().unwrap()],
                gateways: Vec::new(),
            }],
        }),
        ..manyfw_core::fixtures::docker_result()
    };
    fn refusal(
        operations: &[PlanOperation],
        docker: &manyfw_core::docker::DockerDiscoveryResult,
        interfaces: Option<&[manyfw_core::host::NetworkInterface]>,
    ) -> Option<String> {
        refuse_docker_translations(operations, docker, interfaces)
            .err()
            .map(|error| error.to_string())
    }
    assert_eq!(
        refusal(&dnat, &network("172.30.0.0/16"), Some(&plain)),
        None
    );
    assert!(
        refusal(&dnat, &network("10.8.0.0/16"), Some(&plain))
            .unwrap()
            .contains("is in Docker network vpn's subnet")
    );
    // A userland-proxy publication of the redirect's port (no DNAT rule).
    let mut published = network("172.30.0.0/16");
    published.containers = vec![manyfw_core::fixtures::container_with_endpoint(
        "web",
        80,
        manyfw_core::docker::PublicationMechanism::UserlandProxy,
    )];
    assert_eq!(
        refusal(&redirect, &network("172.30.0.0/16"), Some(&plain)),
        None
    );
    assert!(
        refusal(&redirect, &published, Some(&plain))
            .unwrap()
            .contains("Docker publishes tcp port 80 (web)")
    );
    // Docker reachable but not observed completely: refused.
    let partial = manyfw_core::docker::DockerDiscoveryResult {
        outcome: CollectionOutcome::Partial,
        ..network("172.30.0.0/16")
    };
    assert!(refusal(&redirect, &partial, Some(&plain)).is_some());
    let unread = manyfw_core::docker::DockerDiscoveryResult {
        networks: None,
        ..manyfw_core::fixtures::docker_result()
    };
    assert!(refusal(&dnat, &unread, Some(&plain)).is_some());
    // Docker unavailable: free only without a Docker-looking link (and with
    // the links read).
    let unavailable = manyfw_core::docker::DockerDiscoveryResult {
        outcome: CollectionOutcome::Unavailable,
        networks: None,
        ..manyfw_core::fixtures::docker_result()
    };
    assert_eq!(refusal(&redirect, &unavailable, Some(&plain)), None);
    assert!(refusal(&redirect, &unavailable, Some(&bridged)).is_some());
    assert!(refusal(&redirect, &unavailable, None).is_some());

    // Live Docker whose only gap is a container without identity (KVM run
    // 47880361782; decided 2026-12-07 by the coordinator under the owner's
    // delegation): the rule still reads its publications and addresses,
    // and every other gap refuses.
    let unidentified = |host_port: u16| {
        let mut container = manyfw_core::fixtures::container_with_endpoint(
            "anonymous",
            host_port,
            manyfw_core::docker::PublicationMechanism::Nat,
        );
        container.logical_identity = None;
        container.addresses = vec![manyfw_core::docker::ContainerAddress {
            network: "vpn".into(),
            address: "10.8.0.2".parse().unwrap(),
            provenance: manyfw_core::docker::FieldProvenance::DockerInspection,
        }];
        manyfw_core::docker::DockerDiscoveryResult {
            outcome: CollectionOutcome::Partial,
            completeness: manyfw_core::docker::Completeness::Partial,
            diagnostics: vec![manyfw_core::docker::DiscoveryDiagnostic {
                code: manyfw_core::docker::DiagnosticCode::IdentityUnresolved,
                message: "container has no valid ManyFW or Compose service identity".into(),
                instance_id: Some(container.instance.id.clone()),
            }],
            limitations: vec![manyfw_core::docker::Limitation::IdentityUnresolved],
            containers: vec![container],
            ..network("172.30.0.0/16")
        }
    };
    assert_eq!(refusal(&redirect, &unidentified(18098), Some(&plain)), None);
    assert!(
        refusal(&redirect, &unidentified(80), Some(&plain))
            .unwrap()
            .contains("Docker publishes tcp port 80 (anonymous-1)")
    );
    // The dnat golden's target, 10.8.0.2, is the container's attachment.
    assert!(
        refusal(&dnat, &unidentified(18098), Some(&plain))
            .unwrap()
            .contains("its dnat target 10.8.0.2 is an observed container address (anonymous-1)")
    );
    let mut inspection_failed = unidentified(18098);
    inspection_failed
        .diagnostics
        .push(manyfw_core::docker::DiscoveryDiagnostic {
            code: manyfw_core::docker::DiagnosticCode::InspectionFailed,
            message: "Docker container inspection timed out".into(),
            instance_id: Some("other-1".into()),
        });
    inspection_failed
        .limitations
        .push(manyfw_core::docker::Limitation::InspectionFailed);
    let mut malformed = unidentified(18098);
    malformed.outcome = CollectionOutcome::Malformed;
    malformed
        .diagnostics
        .push(manyfw_core::docker::DiscoveryDiagnostic {
            code: manyfw_core::docker::DiagnosticCode::MalformedContainer,
            message: "container contains an invalid port or address record".into(),
            instance_id: Some("other-1".into()),
        });
    let mut networks_partial = unidentified(18098);
    networks_partial.networks.as_mut().unwrap().outcome = CollectionOutcome::Partial;
    for gap in [inspection_failed, malformed, networks_partial] {
        assert!(
            refusal(&redirect, &gap, Some(&plain))
                .unwrap()
                .contains("Docker is not observed completely")
        );
    }
}

/// The planned addresses a derived accept names must be the live ones
/// (#65 stage-4 audit, H2): an added or removed address, or an unreadable
/// dump, refuses a plan with a `host:self` or redirect entry.
#[test]
fn a_new_apply_refuses_stale_local_addresses_of_a_derived_accept() {
    let redirect = golden_plan(REDIRECT_GOLDEN)
        .operations
        .into_iter()
        .filter_map(|operation| operation.planned_operation)
        .collect::<Vec<_>>();
    let address = |text: &str| manyfw_core::host::InterfaceAddress {
        interface_index: Some(2),
        interface_name: Some("eth0".into()),
        address: text.parse().unwrap(),
        prefix_length: Some(24),
        scope: manyfw_core::host::AddressScope::Global,
    };
    let planned = [
        address("203.0.113.10"),
        address("172.20.0.1"),
        address("127.0.0.1"),
        address("2001:db8::1"),
    ];
    refuse_stale_nat_addresses(&redirect, Ok(&planned)).unwrap();
    let added = [
        address("203.0.113.10"),
        address("172.20.0.1"),
        address("198.51.100.7"),
    ];
    assert!(
        refuse_stale_nat_addresses(&redirect, Ok(&added))
            .unwrap_err()
            .to_string()
            .contains("changed since planning")
    );
    let removed = [address("203.0.113.10")];
    assert!(refuse_stale_nat_addresses(&redirect, Ok(&removed)).is_err());
    assert!(refuse_stale_nat_addresses(&redirect, Ok(&[])).is_err());
    let failed = "the address dump failed".to_owned();
    assert!(refuse_stale_nat_addresses(&redirect, Err(&failed)).is_err());
    // A plan whose accepts name no local address reads nothing.
    let dnat = golden_plan(DNAT_GOLDEN)
        .operations
        .into_iter()
        .filter_map(|operation| operation.planned_operation)
        .collect::<Vec<_>>();
    refuse_stale_nat_addresses(&dnat, Err(&failed)).unwrap();
}

/// nft may omit an explicit `meta nfproto ipv4` before a match or statement
/// that implies it: an `ip` header match, `ct original ip daddr`, or `dnat
/// ip to`/`snat ip to`. Exactly that form is accepted besides the emitted
/// one; dropping anything else is a difference.
#[test]
fn a_listing_may_omit_only_an_implied_family_match() {
    let family = json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}});
    let original = json!({"match":{"op":"==","left":{"ct":{"dir":"original","key":"ip daddr"}},"right":"203.0.113.10"}});
    let status = json!({"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}});
    let redirect = json!({"redirect":{"port":3128}});
    let dnat = json!({"dnat":{"family":"ip","addr":"10.8.0.2"}});
    let port = json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}});
    for (expected, implied) in [
        (json!([family, original, status, {"accept":null}]), true),
        (json!([family, port, dnat]), true),
        (json!([family, port, redirect]), false),
    ] {
        let listed = json!(expected.as_array().unwrap()[1..].to_vec());
        assert_eq!(
            listed_expression_matches(&listed, &expected),
            implied,
            "{expected}"
        );
        assert!(listed_expression_matches(&expected, &expected));
    }
}

/// #65 stage-4 audit, L3: a derived accept binds original and translated
/// ports pair by pair: a shifted range port by port, a kept port with
/// itself, every original port to a single target; never the cross
/// product. Each emitted rule passes the checkpoint grammar.
#[test]
fn a_derived_accept_binds_port_pairs_not_their_cross_product() {
    use manyfw_core::PortRange;
    let range = |start, end| PortRange { start, end };
    let accept = |original: Vec<PortRange>, translated: Vec<PortRange>| {
        PlanOperation::EnsureTranslationAccept {
            nat_id: "pairs".into(),
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            source_interfaces: Vec::new(),
            source_subnets: Vec::new(),
            original_destinations: Vec::new(),
            original_local: false,
            protocol: manyfw_core::Protocol::Tcp,
            original_ports: original,
            to_address: Some("10.8.0.2".parse().unwrap()),
            redirect_targets: Vec::new(),
            translated_ports: translated,
            priority: 10,
            managed_resource: Some("manyfw-forward-v4".into()),
        }
    };
    let ports = |rule: &Value| {
        let items = rule.as_array().unwrap();
        (
            items[items.len() - 3]["match"]["right"].clone(),
            items[items.len() - 2]["match"]["right"].clone(),
        )
    };
    let shifted = layout_v2::translation_accept_expressions(&accept(
        vec![range(8000, 8002)],
        vec![range(9000, 9002)],
    ))
    .unwrap();
    assert_eq!(
        shifted.iter().map(ports).collect::<Vec<_>>(),
        vec![
            (json!(8000), json!(9000)),
            (json!(8001), json!(9001)),
            (json!(8002), json!(9002)),
        ]
    );
    let kept = layout_v2::translation_accept_expressions(&accept(
        vec![range(80, 80), range(443, 443)],
        vec![range(80, 80), range(443, 443)],
    ))
    .unwrap();
    assert_eq!(
        kept.iter().map(ports).collect::<Vec<_>>(),
        vec![(json!(80), json!(80)), (json!(443), json!(443))]
    );
    let single = layout_v2::translation_accept_expressions(&accept(
        vec![range(80, 80), range(8080, 8080)],
        vec![range(3128, 3128)],
    ))
    .unwrap();
    assert_eq!(
        single.iter().map(ports).collect::<Vec<_>>(),
        vec![(json!({"set":[80, 8080]}), json!(3128))]
    );
    for rule in shifted.iter().chain(&kept).chain(&single) {
        validate_checkpoint_translation_accept(rule.as_array().unwrap()).unwrap();
    }
    // Any other mapping is not emitted.
    assert!(
        layout_v2::translation_accept_expressions(&accept(
            vec![range(80, 80), range(443, 443)],
            vec![range(9000, 9001)],
        ))
        .is_err()
    );
}

/// #65 stage-4 audit, L2: the ownership check reads a NAT rule's and a
/// derived accept's shape (as the checkpoint grammar does), not only its
/// comment and verdict; a derived accept must name its translated
/// destination.
#[test]
fn the_ownership_check_reads_nat_rule_shapes() {
    let listing = listed(&golden_plan(DNAT_GOLDEN));
    verify_owned_table_json(&listing).unwrap();
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut edited = listing.clone();
        for object in edited["nftables"].as_array_mut().unwrap() {
            change(object);
        }
        edited
    };
    let marked = edit(&|object| {
        if object["rule"]["chain"] == DSTNAT_CHAIN {
            object["rule"]["expr"].as_array_mut().unwrap().insert(
                0,
                json!({"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}}),
            );
        }
    });
    let untargeted = edit(&|object| {
        if starts(&object["rule"], NAT_ACCEPT_PREFIX) {
            object["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .retain(|item| item["match"]["left"]["payload"]["field"] != "daddr");
        }
    });
    let short_digest = edit(&|object| {
        if starts(&object["rule"], NAT_RULE_PREFIX) {
            object["rule"]["comment"] = json!("manyfw-nat-v1-abc");
        }
    });
    for (label, edited) in [
        ("a mark match in dstnat", marked),
        ("an accept without its translated destination", untargeted),
        ("a malformed digest", short_digest),
    ] {
        assert_eq!(
            verify_owned_table_json(&edited),
            Err(TransactionError::OwnershipChanged),
            "{label}"
        );
        refused(&edited, label);
    }
}

/// H3: the same predicate for the NAT hooks: a legacy-only chain on
/// prerouting or postrouting refuses a new Apply of a plan that relied on
/// that hook being bare; the other hook's evidence, the legacy read's
/// completeness and recovery are as for OUTPUT.
#[test]
fn a_bare_nat_hook_is_refused_live_for_a_legacy_only_chain_on_it() {
    use manyfw_core::backend::Hook;
    let empty = json!({"nftables":[]});
    for (golden, hook, name) in [
        (DNAT_GOLDEN, Hook::Prerouting, "prerouting"),
        (SRCNAT_GOLDEN, Hook::Postrouting, "postrouting"),
    ] {
        let plan = golden_plan(golden);
        let bare = with_bare_hooks(plan.clone(), &[hook]);
        layout_v2::require_live_nat_hooks(&bare, &empty, &live_bare(&empty, None, true)).unwrap();
        let refusal = layout_v2::require_live_nat_hooks(
            &bare,
            &empty,
            &live_bare(&empty, Some(LEGACY_NAT), true),
        );
        assert!(
            refusal.as_ref().is_err_and(|error| error
                .to_string()
                .contains(&format!("no base chain on the {name} hook"))),
            "{name}: {refusal:?}"
        );
        assert!(
            layout_v2::require_live_nat_hooks(&bare, &empty, &live_bare(&empty, None, false))
                .is_err(),
            "{name}"
        );
        // Legacy's filter table has no NAT hook: the evidence still holds.
        layout_v2::require_live_nat_hooks(
            &bare,
            &empty,
            &live_bare(&empty, Some(LEGACY_FILTER), true),
        )
        .unwrap();
        assert!(validate_plan_structure_against(&bare, &empty, false).is_ok());
    }
}
