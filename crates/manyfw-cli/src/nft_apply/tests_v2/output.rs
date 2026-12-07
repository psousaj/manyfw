//! The schema v2 output chain (#65 stage 3): apply document, live and
//! interrupted verification, checkpoint grammar, typed admission, and the
//! live revalidation of an OUTPUT allow to a `docker:` destination.

use super::super::layout_v2::{OUTPUT_ESTABLISHED, OUTPUT_LOOPBACK};
use super::*;

const DENY_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-output-deny-allow-default.json");
const ZONE_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-output-zone-deny-default.json");
const DOCKER_OUTPUT_GOLDEN: &str =
    include_str!("../../../../manyfw-core/tests/golden/planner/v2-output-docker-allow.json");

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
    for golden in [DENY_GOLDEN, ZONE_GOLDEN, DOCKER_OUTPUT_GOLDEN] {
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
    let ruleset = json!({"nftables":[]});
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

/// The `v2-output-docker-allow` golden's container: `docker:web` at
/// 172.18.0.20 and 2001:db8:1::20 on `network`.
fn web_container(network: &str) -> manyfw_core::docker::ContainerObservation {
    use manyfw_core::docker::{
        ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance, HostBinding,
        IpFamily, LifecycleState, LogicalIdentity, NetworkMode, ObservedPublishedEndpoint,
        OperationalStatus, PublicationMechanism, TransportProtocol,
    };
    let endpoint = |family, host: &str, address: &str| ObservedPublishedEndpoint {
        instance_id: "web-1".into(),
        host: HostBinding {
            address: Some(host.parse().unwrap()),
            port: 18080,
        },
        container_port: 8080,
        container_addresses: vec![ContainerAddress {
            network: network.into(),
            address: address.parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        }],
        protocol: TransportProtocol::Tcp,
        family,
        network_mode: NetworkMode::Bridge,
        mechanism: PublicationMechanism::Nat,
        provenance: FieldProvenance::PortBinding,
    };
    ContainerObservation {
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
        observed_endpoints: vec![
            endpoint(IpFamily::Ipv4, "192.0.2.20", "172.18.0.20"),
            endpoint(IpFamily::Ipv6, "2001:db8::20", "2001:db8:1::20"),
        ],
    }
}

#[test]
fn an_output_allow_to_docker_names_its_container_and_bridge_and_is_revalidated_live() {
    use manyfw_core::docker::CollectionOutcome;
    let plan = golden_plan(DOCKER_OUTPUT_GOLDEN);
    assert!(plan_has_output_docker_allows(&plan));
    assert!(plan_has_live_bindings(&plan));
    assert!(!plan_has_forward_rules(&plan));
    let value = document(&plan);
    let output = rules_of(&value, "output");
    // Direct addressing: the container's own address and port, routed out
    // of its bridge; no DNAT or publication match.
    assert_eq!(
        output[2]["expr"],
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"172.18.0.20"}},
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"docker0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},
            {"accept":null}
        ])
    );
    let docker = |network: &str| {
        let mut docker =
            docker_with_networks(&["docker0", "br-0123456789ab"], CollectionOutcome::Complete);
        let networks = &mut docker.networks.as_mut().unwrap().networks;
        networks[0].name = "bridge".into();
        networks[1].name = "other".into();
        docker.containers = vec![web_container(network)];
        docker
    };
    let links = || links(&["docker0", "br-0123456789ab"], &[100, 101]);
    assert_eq!(
        check_allow_bridges(&plan, &docker("bridge"), &links()).unwrap(),
        None
    );
    // The container moved to another network: drift for Apply and
    // forward-check alike.
    let moved = check_allow_bridges(&plan, &docker("other"), &links()).unwrap();
    assert!(
        moved
            .as_deref()
            .is_some_and(|detail| detail.contains("allow rule to-web")),
        "{moved:?}"
    );
    assert!(
        super::super::forward_check::check_forward_bindings_for_tests(
            &plan,
            &docker("other"),
            &links(),
            &manyfw_core::backend::LocalSources::default(),
        )
        .unwrap()
        .is_some()
    );
    // Gone, or unobservable: drift or unknown, never in sync.
    let mut gone = docker("bridge");
    gone.containers.clear();
    assert!(
        check_allow_bridges(&plan, &gone, &links())
            .unwrap()
            .is_some()
    );
    let mut unobserved = docker("bridge");
    unobserved.networks = None;
    assert!(check_allow_bridges(&plan, &unobserved, &links()).is_err());
    assert!(check_allow_bridges(&plan, &docker("bridge"), &Err("unreadable".into())).is_err());
    // A deny to a docker destination has no expression.
    let allow = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .find(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Output,
                    destination: Selector::Docker(_),
                    ..
                }
            )
        })
        .unwrap();
    let mut deny = allow.clone();
    if let PlanOperation::EnsureRule { action, .. } = &mut deny {
        *action = Action::Deny;
    }
    assert!(expected_rule_expression(&deny).is_err());
}
