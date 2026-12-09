//! The schema v2 output chain (#65 stage 3): apply document, live and
//! interrupted verification, checkpoint grammar, typed admission (the live
//! output hook included), and the refusal of OUTPUT rules to `docker:`
//! destinations.

use super::super::layout_v2::{OUTPUT_ESTABLISHED, OUTPUT_LOOPBACK};
use super::*;

const DENY_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-output-deny-allow-default.json");
const ZONE_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-output-zone-deny-default.json");

/// A live listing whose only base chain is a foreign one on the output hook
/// (Docker's nat OUTPUT): the OUTPUT hook prerequisite is met.
fn output_hook_listing() -> Value {
    json!({"nftables":[
        {"table":{"family":"ip","name":"nat","handle":1}},
        {"chain":{"family":"ip","table":"nat","name":"OUTPUT","handle":2,"type":"nat","hook":"output","prio":-100,"policy":"accept"}}
    ]})
}

fn chains(document: &Value) -> Vec<(String, Value)> {
    document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["add"].get("chain"))
        .map(|chain| {
            (
                chain["name"].as_str().unwrap().to_owned(),
                chain["prio"].clone(),
            )
        })
        .collect()
}

fn index_of(listing: &Value, predicate: impl Fn(&Value) -> bool) -> usize {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object.get("rule").is_some_and(&predicate))
        .unwrap()
}

fn output_rule_index(listing: &Value) -> usize {
    index_of(listing, |rule| {
        rule["chain"] == "output"
            && rule["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
    })
}

#[test]
fn the_output_chain_runs_at_minus_180_with_state_and_loopback_first_and_no_default() {
    let plan = golden_plan(DENY_GOLDEN);
    assert!(layout_v2::has_output_chain(&plan));
    assert!(!layout_v2::has_forward_chain(&plan));
    let value = document(&plan);
    assert_eq!(
        chains(&value),
        vec![
            ("input".to_owned(), json!(CHAIN_PRIORITY)),
            ("output".to_owned(), json!(-180)),
        ]
    );
    let output_chain = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|command| {
            command["add"]
                .get("chain")
                .filter(|chain| chain["name"] == "output")
        })
        .unwrap();
    assert_eq!(output_chain["hook"], "output");
    assert_eq!(output_chain["type"], "filter");
    assert_eq!(output_chain["policy"], "accept");
    let output = rules_of(&value, "output");
    let names = comments(&output);
    assert_eq!(names[..2], [OUTPUT_ESTABLISHED, OUTPUT_LOOPBACK]);
    assert!(
        names[2..]
            .iter()
            .all(|name| name.starts_with("manyfw-rule-v1-"))
    );
    assert_eq!(names.len(), 5, "{names:?}");
    assert_eq!(
        output[0]["expr"],
        json!([
            {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},
            {"accept":null}
        ])
    );
    assert_eq!(output[1]["expr"], layout_v2::output_loopback_expression());
    // `host:self` to `any` tcp/25: the family, the port, drop.
    assert_eq!(
        output[2]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},
            {"drop":null}
        ])
    );
    // `host:self` to a `cidr:` udp/53: the destination the process addressed.
    assert_eq!(
        output[4]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                "right":{"prefix":{"addr":"198.51.100.0","len":24}}}},
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},
            {"drop":null}
        ])
    );
    // The INPUT default is an allow default: no input drop; nothing
    // defaults OUTPUT.
    assert!(
        !comments(&rules_of(&value, "input"))
            .iter()
            .chain(names.iter())
            .any(|name| name.starts_with("manyfw-default-v1-"))
    );
}

#[test]
fn a_zone_destination_matches_its_networks_then_its_output_interfaces() {
    let plan = golden_plan(ZONE_GOLDEN);
    let value = document(&plan);
    assert_eq!(
        chains(&value),
        vec![
            ("input".to_owned(), json!(CHAIN_PRIORITY)),
            ("forward".to_owned(), json!(FORWARD_CHAIN_PRIORITY)),
            ("output".to_owned(), json!(-180)),
        ]
    );
    let output = rules_of(&value, "output");
    // The first-match allow precedes the broader deny.
    assert_eq!(
        output[2]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},
                "right":{"prefix":{"addr":"203.0.113.0","len":24}}}},
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
            {"accept":null}
        ])
    );
    assert_eq!(
        output[3]["expr"].as_array().unwrap().last(),
        Some(&json!({"drop":null}))
    );
}

#[test]
fn output_listings_verify_restore_and_bind() {
    for golden in [DENY_GOLDEN, ZONE_GOLDEN] {
        let plan = golden_plan(golden);
        validate_plan_structure_against(&plan, &output_hook_listing(), false).unwrap();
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
                .any(|command| {
                    command["add"]["chain"]["name"] == "output"
                        && command["add"]["chain"]["prio"] == -180
                })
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

#[test]
fn the_output_checkpoint_grammar_enforces_the_emitted_layout() {
    let plan = golden_plan(DENY_GOLDEN);
    let listing = listed(&plan);
    let corrupt = |listing: &Value, label: &str| {
        assert_eq!(
            validate_reboot_checkpoint_json(&listing.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{label}"
        );
        assert!(
            NftBackend::verify_interrupted_plan(&plan, listing).is_err(),
            "{label}"
        );
    };
    let rule = output_rule_index(&listing);
    // The loopback accept after a rule.
    corrupt(
        &move_rule(&listing, position(&listing, OUTPUT_LOOPBACK), rule),
        "loopback after a rule",
    );
    // A missing established/related accept.
    let mut missing = listing.clone();
    missing["nftables"]
        .as_array_mut()
        .unwrap()
        .remove(position(&listing, OUTPUT_ESTABLISHED));
    corrupt(&missing, "no established/related accept");
    // A widened loopback accept.
    let mut widened = listing.clone();
    widened["nftables"][position(&listing, OUTPUT_LOOPBACK)]["rule"]["expr"][0]["match"]["right"] =
        json!({"set":["eth0","lo"]});
    corrupt(&widened, "a widened loopback accept");
    // A default in the output chain: `default_action` never governs output.
    let mut defaulted = listing.clone();
    defaulted["nftables"].as_array_mut().unwrap().push(json!({"rule":{
        "family":"inet","table":"manyfw","chain":"output","handle":99,
        "comment":format!("manyfw-default-v1-{}", "a".repeat(64)),
        "expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},{"drop":null}]
    }}));
    corrupt(&defaulted, "an output default");
    // An OUTPUT rule matching an ingress interface or a publication.
    for extra in [
        json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}}),
        json!({"match":{"op":"in","left":{"ct":{"key":"status"}},"right":"dnat"}}),
    ] {
        let mut ingress = listing.clone();
        let expr = ingress["nftables"][rule]["rule"]["expr"]
            .as_array_mut()
            .unwrap();
        expr.insert(1, extra.clone());
        assert_eq!(
            validate_reboot_checkpoint_json(&ingress.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{extra}"
        );
    }
    // The output chain at another priority.
    let mut moved = listing.clone();
    let chain = moved["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object["chain"]["name"] == "output")
        .unwrap();
    moved["nftables"][chain]["chain"]["prio"] = json!(-300);
    assert_eq!(
        verify_owned_table_json(&moved),
        Err(TransactionError::OwnershipChanged)
    );
    assert_eq!(
        validate_reboot_checkpoint_json(&moved.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    // Without the v2 input invalid drop the table is not the v2 layout, and
    // an output chain is foreign to it.
    let mut v1 = listing.clone();
    v1["nftables"]
        .as_array_mut()
        .unwrap()
        .remove(position(&listing, INPUT_INVALID));
    assert_eq!(
        verify_owned_table_json(&v1),
        Err(TransactionError::OwnershipChanged)
    );
    // An output chain holding only its two accepts is not an emitted layout
    // (the planner writes it only for OUTPUT rules).
    let mut empty = listing.clone();
    empty["nftables"].as_array_mut().unwrap().retain(|object| {
        !(object["rule"]["chain"] == "output"
            && object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-")))
    });
    assert_eq!(
        validate_reboot_checkpoint_json(&empty.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
}

fn is_output_rule(operation: &PlanOperation) -> bool {
    matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Output,
            ..
        }
    )
}

#[test]
fn typed_admission_refuses_incoherent_output_operations() {
    let ruleset = output_hook_listing();
    let plan = golden_plan(DENY_GOLDEN);
    validate_plan_structure_against(&plan, &ruleset, false).unwrap();
    let refused = |plan: &TransactionPlan, label: &str| {
        assert!(
            validate_plan_structure_against(plan, &ruleset, false).is_err(),
            "{label}"
        );
    };
    refused(
        &without_operation(&plan, |operation| {
            matches!(
                operation,
                PlanOperation::ConnectionState {
                    path: PacketPath::Output,
                    family: AddressFamily::Ipv4,
                    ..
                }
            )
        }),
        "an output scope without its connection state",
    );
    // OUTPUT connection state without an OUTPUT rule.
    let mut stateless = plan.clone();
    stateless.operations.retain(|operation| {
        !operation
            .planned_operation
            .as_ref()
            .is_some_and(is_output_rule)
    });
    refused(&stateless, "output connection state without rules");
    let edited = |edit: &dyn Fn(&mut PlanOperation)| edit_operation(&plan, is_output_rule, edit);
    for (label, edit) in [
        (
            "an output rule in the input resource",
            &(|operation: &mut PlanOperation| {
                if let PlanOperation::EnsureRule {
                    managed_resource, ..
                } = operation
                {
                    *managed_resource = Some("manyfw-input-v4".into());
                }
            }) as &dyn Fn(&mut PlanOperation),
        ),
        ("a zone source on OUTPUT", &|operation| {
            if let PlanOperation::EnsureRule { source, .. } = operation {
                *source = Selector::Zone("lan".into());
            }
        }),
        ("an ingress interface on OUTPUT", &|operation| {
            if let PlanOperation::EnsureRule {
                source_interfaces, ..
            } = operation
            {
                *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth0".into())];
            }
        }),
        ("a deny to a docker destination", &|operation| {
            if let PlanOperation::EnsureRule { destination, .. } = operation {
                *destination = Selector::Docker("web".into());
            }
        }),
        (
            "an allow to a docker destination with its container and bridge",
            &|operation| {
                docker_output_allow(operation);
            },
        ),
        ("a source subnet for host:self", &|operation| {
            if let PlanOperation::EnsureRule { source_subnets, .. } = operation {
                **source_subnets = vec!["192.0.2.1/32".parse().unwrap()];
            }
        }),
    ] {
        refused(&edited(edit), label);
    }
    // An OUTPUT default.
    let mut defaulted = plan.clone();
    let mut default = plan
        .operations
        .iter()
        .find(|operation| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::SetManagedDefault { .. })
            )
        })
        .unwrap()
        .clone();
    if let Some(PlanOperation::SetManagedDefault {
        path,
        managed_resource,
        ..
    }) = default.planned_operation.as_mut()
    {
        *path = PacketPath::Output;
        *managed_resource = Some("manyfw-output-v4".into());
    }
    default.resource = "manyfw-output-v4".into();
    defaulted.operations.push(default);
    refused(&defaulted, "an output default");
    // A host: source on INPUT.
    let input_host = edit_operation(
        &plan,
        |operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Input,
                    ..
                }
            )
        },
        |operation| {
            if let PlanOperation::EnsureRule {
                source,
                source_subnets,
                source_interfaces,
                ..
            } = operation
            {
                *source = Selector::Host("self".into());
                source_subnets.clear();
                source_interfaces.clear();
            }
        },
    );
    refused(&input_host, "a host: source on INPUT");
    // The live hook count includes ManyFW's own output chain.
    let mut foreign_output = ruleset.clone();
    foreign_output["nftables"] = json!([
        {"table":{"family":"ip","name":"t","handle":1}},
        {"chain":{"family":"ip","table":"t","name":"out","handle":2,"type":"filter","hook":"output","prio":0,"policy":"accept"}},
        {"rule":{"family":"ip","table":"t","chain":"out","handle":1,"expr":[{"queue":{"num":1}}]}}
    ]);
    let refusal = refuse_unordered_foreign_chains(
        &plan,
        &foreign_output,
        &manyfw_linux::IptablesNftDumps::default(),
        &manyfw_linux::LegacyFirewallObservation::default(),
    );
    assert!(
        refusal
            .as_ref()
            .is_err_and(|error| error.to_string().contains("on the Output hook")),
        "{refusal:?}"
    );
}

/// Turns an OUTPUT rule into the shape stage 3 planned before the audit
/// for an allow to `docker:web` (its container's address on its bridge).
fn docker_output_allow(operation: &mut PlanOperation) {
    if let PlanOperation::EnsureRule {
        action,
        destination,
        destination_subnets,
        destination_interfaces,
        container_targets,
        family,
        ..
    } = operation
    {
        *action = Action::Allow;
        *destination = Selector::Docker("web".into());
        destination_subnets.clear();
        **destination_interfaces = vec![manyfw_core::InterfaceSelector::Exact("docker0".into())];
        **container_targets = vec![manyfw_core::docker::ContainerAddress {
            network: "bridge".into(),
            address: match family {
                AddressFamily::Ipv4 => "172.18.0.20".parse().unwrap(),
                AddressFamily::Ipv6 => "2001:db8:1::20".parse().unwrap(),
            },
            provenance: manyfw_core::docker::FieldProvenance::DockerInspection,
        }];
    }
}

/// #65 stage-3 audit, item 5 (owner decision): an OUTPUT rule to a
/// `docker:` destination is refused in stage 3 by every path to the
/// kernel, even when a plan carries the allow shape the planner no longer
/// produces: typed admission, the transaction shape guard (conversion and
/// execution validation), and the rule emitter. Without a FORWARD chain the
/// plan has no live Docker binding to revalidate.
#[test]
fn an_output_rule_to_a_docker_destination_is_refused_everywhere() {
    let plan = golden_plan(DENY_GOLDEN);
    let forged = edit_operation(&plan, is_output_rule, docker_output_allow);
    let refusal = validate_plan_structure_against(&forged, &output_hook_listing(), false);
    assert!(refusal.is_err(), "{refusal:?}");
    let operation = forged
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .find(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    destination: Selector::Docker(_),
                    ..
                }
            )
        })
        .unwrap();
    assert!(expected_rule_expression(&operation).is_err());
    let mut deny = operation.clone();
    if let PlanOperation::EnsureRule { action, .. } = &mut deny {
        *action = Action::Deny;
    }
    assert!(expected_rule_expression(&deny).is_err());
    assert!(build_apply_document(&forged, None).is_err());
    let execution = forged.validate_for_execution();
    assert!(
        execution
            .as_ref()
            .is_err_and(|error| error.to_string().contains("docker: destination is refused")),
        "{execution:?}"
    );
    let mut diagnostic: DiagnosticPlan = serde_json::from_str(DENY_GOLDEN).unwrap();
    diagnostic.unknowns.clear();
    diagnostic.local_source_advisories.clear();
    for operation in &mut diagnostic.operations {
        if is_output_rule(operation) {
            docker_output_allow(operation);
        }
    }
    let converted = TransactionPlan::from_diagnostic_plan(
        &diagnostic,
        "mfw-v2".into(),
        OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    );
    assert!(converted.is_err(), "{converted:?}");
    assert!(!plan_has_forward_rules(&forged));
}

/// #65 stage-3 audit, item 10, and re-audit, item 6: the admission of a
/// new Apply rechecks the planner's OUTPUT hook prerequisite on the live
/// listing it binds. No base chain on the output hook (empty, only INPUT, or
/// another family's) refuses a plan with OUTPUT rules, and so does one whose
/// priority cannot be read (a distinct refusal); a placed foreign output
/// chain, or ManyFW's own, meets it; a plan without OUTPUT rules needs none.
#[test]
fn new_apply_admission_rechecks_the_output_hook_live() {
    let plan = golden_plan(DENY_GOLDEN);
    for listing in [
        json!({"nftables":[]}),
        json!({"nftables":[
            {"table":{"family":"ip","name":"filter","handle":1}},
            {"chain":{"family":"ip","table":"filter","name":"INPUT","handle":2,"type":"filter","hook":"input","prio":0,"policy":"accept"}}
        ]}),
        json!({"nftables":[
            {"table":{"family":"arp","name":"filter","handle":1}},
            {"chain":{"family":"arp","table":"filter","name":"output","handle":2,"type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}),
    ] {
        let refusal = layout_v2::require_live_output_hook(&plan, &listing, &|_| true);
        assert!(
            refusal.as_ref().is_err_and(|error| error
                .to_string()
                .contains("no base chain on the output hook")),
            "{listing}: {refusal:?}"
        );
    }
    for prio in [json!(null), json!("mangle"), json!(-150.5)] {
        let mut unplaced = output_hook_listing();
        unplaced["nftables"][1]["chain"]["prio"] = prio.clone();
        let refusal = layout_v2::require_live_output_hook(&plan, &unplaced, &|_| true);
        assert!(
            refusal
                .as_ref()
                .is_err_and(|error| error.to_string().contains("no readable priority")),
            "{prio}: {refusal:?}"
        );
    }
    layout_v2::require_live_output_hook(&plan, &output_hook_listing(), &|_| true).unwrap();
    layout_v2::require_live_output_hook(&plan, &listed(&plan), &|_| true).unwrap();
    // ManyFW's own output chain needs the owned table present.
    assert_eq!(
        validate_plan_structure_against(&plan, &listed(&plan), false),
        Err(TransactionError::OwnershipChanged)
    );
    // A plan without OUTPUT rules is unaffected by the output hook.
    let input_only = golden_plan(include_str!(
        "../../../../manyfw-core/tests/golden/planner/v2-forward-cidr-deny-default.json"
    ));
    assert!(!layout_v2::has_output_chain(&input_only));
    layout_v2::require_live_output_hook(&input_only, &json!({"nftables":[]}), &|_| true).unwrap();
}

/// #65 stage 6: a plan whose OUTPUT hook evidence is the adapter's "no
/// foreign base chain on it" meets the live recheck with no base chain; a
/// base chain whose priority cannot be read, still, is refused (it could run
/// before or after ManyFW's), and a plan without that evidence keeps the old
/// refusal whatever the listing.
#[test]
fn a_bare_output_hook_meets_the_live_recheck_without_a_base_chain() {
    use manyfw_core::backend::Hook;
    let plan = golden_plan(DENY_GOLDEN);
    let bare = with_bare_hooks(plan.clone(), &[Hook::Output]);
    let empty = json!({"nftables":[]});
    let other_hooks = json!({"nftables":[
        {"table":{"family":"ip","name":"filter","handle":1}},
        {"chain":{"family":"ip","table":"filter","name":"INPUT","handle":2,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
        {"table":{"family":"arp","name":"filter","handle":3}},
        {"chain":{"family":"arp","table":"filter","name":"output","handle":4,"type":"filter","hook":"output","prio":0,"policy":"accept"}}
    ]});
    for listing in [&empty, &other_hooks] {
        layout_v2::require_live_output_hook(&bare, listing, &|_| true).unwrap();
        // Without the evidence the plan keeps its refusal.
        assert!(layout_v2::require_live_output_hook(&plan, listing, &|_| true).is_err());
        // Evidence for another hook is no evidence for this one.
        for hook in [
            Hook::Input,
            Hook::Forward,
            Hook::Prerouting,
            Hook::Postrouting,
        ] {
            assert!(
                layout_v2::require_live_output_hook(
                    &with_bare_hooks(plan.clone(), &[hook]),
                    listing,
                    &|_| true,
                )
                .is_err(),
                "{hook:?}"
            );
        }
    }
    // A foreign chain that appeared with an unreadable priority refuses.
    for prio in [json!(null), json!("mangle"), json!(-150.5)] {
        let mut unplaced = output_hook_listing();
        unplaced["nftables"][1]["chain"]["prio"] = prio.clone();
        let refusal = layout_v2::require_live_output_hook(&bare, &unplaced, &|_| true);
        assert!(
            refusal
                .as_ref()
                .is_err_and(|error| error.to_string().contains("no readable priority")),
            "{prio}: {refusal:?}"
        );
    }
    // A placed foreign chain, ManyFW's own, or a plan with no OUTPUT rules
    // is unaffected.
    layout_v2::require_live_output_hook(&bare, &output_hook_listing(), &|_| true).unwrap();
    layout_v2::require_live_output_hook(&bare, &listed(&bare), &|_| true).unwrap();
}

/// A confirmed v1 baseline table (the INPUT chain only), as listed.
fn v1_baseline_table() -> Value {
    json!({"nftables":[
        {"metainfo":{"version":"1.0.9"}},
        {"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}},
        {"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","handle":2,
            "comment":format!("manyfw-rule-v1-{}", "a".repeat(64)),
            "expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.1"}},
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},
                {"accept":null}]}}
    ]})
}

/// #65 stage-3 re-audit, item 1: the changed-boot restore of a pending
/// OUTPUT plan's checkpoint (a confirmed v1 baseline) checks the pending
/// plan's structure and ownership only, never the new-Apply admission: after
/// the reboot no foreign chain recreated the output hook, and the restore
/// still proceeds when the owned table is absent, and recognises a
/// checkpoint already restored; a present table that differs refuses.
/// Structural validation for recovery (interrupted rollback) admits the
/// same listings.
#[test]
fn changed_boot_restore_does_not_need_a_live_output_hook() {
    let pending = golden_plan(DENY_GOLDEN);
    assert!(layout_v2::has_output_chain(&pending));
    let baseline = v1_baseline_table();
    let saved = owned_table_in_ruleset(&baseline)
        .unwrap()
        .expect("the baseline is an owned table")
        .canonical;
    // Absent: nothing on the output hook, no owned table.
    let absent = json!({"nftables":[{"metainfo":{"version":"1.0.9"}}]});
    assert!(layout_v2::require_live_output_hook(&pending, &absent, &|_| true).is_err());
    assert_eq!(
        reboot_checkpoint_already_restored(&pending, &absent, None, &saved),
        Ok(false)
    );
    validate_plan_structure_against(&pending, &absent, false).unwrap();
    // Already restored: the baseline table, still nothing on the output hook.
    assert!(layout_v2::require_live_output_hook(&pending, &baseline, &|_| true).is_err());
    assert_eq!(
        reboot_checkpoint_already_restored(&pending, &baseline, Some(&saved), &saved),
        Ok(true)
    );
    validate_plan_structure_against(&pending, &baseline, true).unwrap();
    // A present table that is not the checkpoint is never rewritten.
    let other = listed(&pending).to_string();
    assert_eq!(
        reboot_checkpoint_already_restored(&pending, &baseline, Some(&other), &saved),
        Err(TransactionError::OwnershipChanged)
    );
}

/// KVM run 47845070654 (7399e14): the first OUTPUT Apply, `host:self` ->
/// `cidr:` TCP deny, failed with "ownership changed outside the
/// transaction". The emitted rule is `meta nfproto ipv4 ip daddr ... drop`;
/// nft lists it without the redundant `meta nfproto`, and post-apply
/// verification compared the expressions exactly, so it refused its own
/// table and rolled back. Every owned rule with a destination match and no
/// source match has that form (OUTPUT rules, v2 FORWARD and INPUT
/// `cidr:`/`zone:` destinations from `any`). Each verification and
/// checkpoint path accepts either listing; any other difference refuses.
#[test]
fn owned_rules_listed_without_their_family_dependency_verify_and_restore() {
    for golden in [
        DENY_GOLDEN,
        ZONE_GOLDEN,
        include_str!(
            "../../../../manyfw-core/tests/golden/planner/v2-forward-cidr-deny-default.json"
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let plan = golden_plan(golden.1);
        let emitted = listed_as_emitted(&plan);
        let canonical = listed(&plan);
        assert_eq!(canonical, without_family_dependency(&emitted));
        assert_ne!(emitted, canonical, "the golden has no such rule");
        for (form, listing) in [("emitted", &emitted), ("listed", &canonical)] {
            let label = format!("golden {} {form}", golden.0);
            verify_owned_table_json(listing)
                .unwrap_or_else(|error| panic!("{label}: owned {error:?}"));
            NftBackend::verify_interrupted_plan(&plan, listing)
                .unwrap_or_else(|error| panic!("{label}: interrupted {error:?}"));
            validate_reboot_checkpoint_json(&listing.to_string())
                .unwrap_or_else(|error| panic!("{label}: checkpoint {error:?}"));
            restore_document(&listing.to_string())
                .unwrap_or_else(|error| panic!("{label}: restore {error:?}"));
            ensure_restorable_owned_table(Some(&listing.to_string()))
                .unwrap_or_else(|error| panic!("{label}: restorable {error:?}"));
            owned_state_binding(Some(&listing.to_string()))
                .unwrap_or_else(|error| panic!("{label}: binding {error:?}"));
            // Recovery proves the table is its own as applied before it
            // deletes it (the deadline rollback and a failed Apply's).
            let record = TransactionRecord {
                plan: plan.clone(),
                state: manyfw_core::transaction::TransactionState::Confirmation,
                checkpoint: Some(Checkpoint::new(
                    BTreeMap::new(),
                    BTreeSet::new(),
                    "before".into(),
                )),
                confirmation_token_hash: None,
                confirmed_deadline: None,
                post_apply_fingerprint: None,
                progress: Vec::new(),
                diagnostics: Vec::new(),
            };
            let table = inspect_owned_table_json(listing.clone())
                .unwrap_or_else(|error| panic!("{label}: inspect {error:?}"));
            assert_eq!(
                classify_owned_table(&record, Some(&table)).unwrap(),
                manyfw_core::transaction::OwnedRollbackState::AsApplied,
                "{label}"
            );
        }
        // The dependency of the other family, or a changed rule, still
        // refuses.
        let rule = canonical["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .position(|object| {
                object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
                    && object["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] == "ip"
            })
            .unwrap();
        let mut other_family = canonical.clone();
        other_family["nftables"][rule]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .insert(
                0,
                json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}}),
            );
        assert!(NftBackend::verify_interrupted_plan(&plan, &other_family).is_err());
        let mut widened = canonical.clone();
        widened["nftables"][rule]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        assert!(NftBackend::verify_interrupted_plan(&plan, &widened).is_err());
    }
}

/// H3 (cross-family audit of #65 stage 6): the live fallback for a bare hook
/// is the planner's own predicate, over the nft listing AND iptables-legacy.
/// A legacy-only base chain on the output hook, which the nft listing does
/// not show, refuses a new Apply of a plan that relied on a bare output
/// hook; the same plan meets the recheck when legacy is inactive; an
/// unreadable legacy read refuses too. Recovery never takes the capture.
#[test]
fn a_bare_output_hook_is_refused_live_for_a_legacy_only_chain_on_it() {
    use manyfw_core::backend::Hook;
    let plan = golden_plan(DENY_GOLDEN);
    let bare = with_bare_hooks(plan.clone(), &[Hook::Output]);
    let empty = json!({"nftables":[]});
    // Legacy inactive and fully read: the old fallback applies.
    layout_v2::require_live_output_hook(&bare, &empty, &live_bare(&empty, None, true)).unwrap();
    // A legacy base chain on the output hook, absent from the nft listing.
    let refusal = layout_v2::require_live_output_hook(
        &bare,
        &empty,
        &live_bare(&empty, Some(LEGACY_FILTER), true),
    );
    assert!(
        refusal.as_ref().is_err_and(|error| error
            .to_string()
            .contains("no base chain on the output hook")),
        "{refusal:?}"
    );
    // A legacy read with a limitation proves nothing, so the fallback is
    // refused (as the planner would not have claimed the hook).
    assert!(
        layout_v2::require_live_output_hook(&bare, &empty, &live_bare(&empty, None, false))
            .is_err()
    );
    // Another family's nat table in legacy holds an OUTPUT chain too.
    assert!(
        layout_v2::require_live_output_hook(
            &bare,
            &empty,
            &live_bare(&empty, Some(LEGACY_NAT), true)
        )
        .is_err()
    );
    // A plan without the bare-hook evidence keeps its refusal either way,
    // and a placed foreign nft output chain still meets the recheck.
    assert!(
        layout_v2::require_live_output_hook(&plan, &empty, &live_bare(&empty, None, true)).is_err()
    );
    let placed = output_hook_listing();
    layout_v2::require_live_output_hook(&bare, &placed, &live_bare(&placed, None, true)).unwrap();
    // Recovery validates the plan's structure alone: it never reads the
    // legacy capture, so a legacy chain that appeared later (after a
    // reboot, say) cannot keep ManyFW from restoring its checkpoint.
    assert!(validate_plan_structure_against(&bare, &empty, false).is_ok());
}
