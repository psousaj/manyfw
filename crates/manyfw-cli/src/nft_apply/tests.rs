use super::*;

/// Asserts the error is a backend refusal and returns its message, so tests
/// check both the error kind and the operator-facing explanation.
fn backend_message(error: &TransactionError) -> &str {
    match error {
        TransactionError::Backend(message) => message,
        other => panic!("expected a backend refusal, got {other:?}"),
    }
}

fn saved_table(expr: Vec<serde_json::Value>) -> String {
    serde_json::json!({"nftables":[
            {"metainfo":{"version":"1.0.9"}},
            {"table":{"family":"inet","name":TABLE,"comment":TABLE_MARKER}},
            {"chain":{"family":"inet","table":TABLE,"name":"input","type":"filter","hook":"input","prio":CHAIN_PRIORITY,"policy":"accept"}},
            {"rule":{"family":"inet","table":TABLE,"chain":"input","comment":format!("manyfw-rule-v1-{}", "a".repeat(64)),"expr":expr}}
        ]})
        .to_string()
}

#[test]
fn crafted_forward_allow_is_rejected_by_apply_preflight_guard() {
    let (plan, _, _) = interrupted_fixture();
    let mut operation = plan
        .operations
        .iter()
        .find_map(|entry| {
            entry
                .planned_operation
                .clone()
                .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        })
        .unwrap();
    let PlanOperation::EnsureRule { path, action, .. } = &mut operation else {
        panic!("fixture contains an explicit rule operation");
    };
    *path = manyfw_core::backend::PacketPath::Forward;
    *action = Action::Allow;

    let error = reject_forward_allow(&operation).unwrap_err();
    assert!(backend_message(&error).contains("FORWARD allows are unsupported"));
}

#[test]
fn crafted_forward_default_drop_is_rejected_by_apply_preflight_guard() {
    let operation = PlanOperation::SetManagedDefault {
        action: Action::Deny,
        path: manyfw_core::backend::PacketPath::Forward,
        family: AddressFamily::Ipv4,
        managed_resource: Some("forward".into()),
    };
    let error = reject_forward_allow(&operation).unwrap_err();
    assert!(backend_message(&error).contains("FORWARD base-chain policies are unsupported"));
}

#[test]
fn forward_json_is_drop_only_post_dnat_and_preserves_established_flows() {
    use manyfw_core::docker::{ContainerAddress, FieldProvenance, PublicationMechanism};
    let (mut plan, _, _) = interrupted_fixture();
    let rule = plan
        .operations
        .iter_mut()
        .find_map(|operation| {
            operation
                .planned_operation
                .as_mut()
                .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        })
        .unwrap();
    let PlanOperation::EnsureRule {
        destination,
        path,
        action,
        requires_dnat_original_destination,
        requires_conntrack,
        publication,
        host_address,
        host_port,
        container_port,
        container_targets,
        ..
    } = rule
    else {
        unreachable!()
    };
    *destination = Selector::Docker("web".into());
    *path = manyfw_core::backend::PacketPath::Forward;
    *action = Action::Deny;
    *requires_dnat_original_destination = false;
    *requires_conntrack = true;
    *publication = Some(PublicationMechanism::Nat);
    **host_address = Some("192.0.2.10".parse().unwrap());
    *host_port = Some(18080);
    *container_port = Some(8080);
    **container_targets = vec![ContainerAddress {
        network: "bridge".into(),
        address: "172.18.0.20".parse().unwrap(),
        provenance: FieldProvenance::DockerInspection,
    }];

    let document = build_apply_document(&plan, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&document).unwrap();
    let objects = value["nftables"].as_array().unwrap();
    let forward_chain = objects
        .iter()
        .filter_map(|object| object.get("add").and_then(|add| add.get("chain")))
        .find(|chain| chain["hook"] == "forward")
        .unwrap();
    assert_eq!(forward_chain["name"], "forward");
    assert_eq!(forward_chain["prio"], FORWARD_CHAIN_PRIORITY);
    assert_eq!(forward_chain["policy"], "accept");

    let forward_rules = objects
        .iter()
        .filter_map(|object| object.get("add").and_then(|add| add.get("rule")))
        .filter(|rule| rule["chain"] == "forward")
        .collect::<Vec<_>>();
    assert_eq!(forward_rules.len(), 2);
    assert_eq!(
        forward_rules[0]["comment"],
        "manyfw-forward-exception-v1-established-related"
    );
    assert_eq!(
        forward_rules[0]["expr"][1],
        serde_json::json!({"accept":null})
    );
    let drop = forward_rules[1];
    assert_eq!(
        drop["expr"].as_array().unwrap().last().unwrap(),
        &serde_json::json!({"drop":null})
    );
    // The drop matches the publication of a translated connection, never
    // the container behind it, so it survives container recreation.
    let rendered = serde_json::to_string(&drop["expr"]).unwrap();
    assert!(!rendered.contains("172.18.0.20"), "{rendered}");
    // No post-DNAT destination address or port is matched.
    for field in ["\"daddr\",\"protocol\"", "\"dport\""] {
        assert!(
            !rendered.contains(&format!("\"field\":{field}")),
            "{rendered}"
        );
    }
    assert!(drop["expr"].as_array().unwrap().iter().any(|expression| {
        expression["match"]["left"]["ct"] == serde_json::json!({"dir":"original","key":"proto-dst"})
            && expression["match"]["right"] == 18080
    }));
    assert!(drop["expr"].as_array().unwrap().iter().any(|expression| {
        expression["match"]["left"]["meta"]["key"] == "l4proto"
            && expression["match"]["right"] == "tcp"
    }));
    assert!(drop["expr"].as_array().unwrap().iter().any(|expression| {
        expression["match"]["left"]["ct"]["dir"] == "original"
            && expression["match"]["left"]["ct"]["key"] == "ip daddr"
            && expression["match"]["right"] == "192.0.2.10"
    }));
    assert!(drop["expr"].as_array().unwrap().iter().any(|expression| {
        expression["match"]["left"]["ct"]["dir"] == "original"
            && expression["match"]["left"]["ct"]["key"] == "proto-dst"
            && expression["match"]["right"] == 18080
    }));
    assert!(drop["expr"].as_array().unwrap().iter().any(|expression| {
        expression["match"]["left"]["ct"]["key"] == "status"
            && expression["match"]["op"] == "in"
            && expression["match"]["right"] == "dnat"
    }));
    assert_eq!(
        expected_owned_comments(&plan).len(),
        2,
        "forward rule and established exception are verified"
    );
    let mut listed_objects = vec![serde_json::json!({"table":{
        "family":"inet",
        "name":TABLE,
        "comment":TABLE_MARKER
    }})];
    for command in objects {
        if let Some(add) = command.get("add") {
            for kind in ["chain", "rule"] {
                if let Some(object) = add.get(kind) {
                    listed_objects.push(serde_json::json!({kind:object}));
                }
            }
        }
    }
    listed_objects
        .iter_mut()
        .find(|object| {
            object["rule"]["comment"] == "manyfw-forward-exception-v1-established-related"
        })
        .unwrap()["rule"]["expr"][0]["match"]["op"] = serde_json::json!("==");
    let listed = serde_json::json!({"nftables":listed_objects});
    verify_owned_table_json(&listed).unwrap();
    NftBackend::verify_interrupted_plan(&plan, &listed).unwrap();
    validate_reboot_checkpoint_json(&listed.to_string()).unwrap();

    // A checkpoint never restores anything but drops in the forward chain.
    let forward_drop = listed["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .unwrap();
    for verdict in [
        serde_json::json!({"accept":null}),
        serde_json::json!({"reject":{"type":"icmp","expr":"port-unreachable"}}),
    ] {
        let mut tampered = listed.clone();
        let expressions = tampered["nftables"][forward_drop]["rule"]["expr"]
            .as_array_mut()
            .unwrap();
        *expressions.last_mut().unwrap() = verdict.clone();
        assert_eq!(
            validate_reboot_checkpoint_json(&tampered.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{verdict}"
        );
        // The live owned table is held to the same rule.
        assert_eq!(
            verify_owned_table_json(&tampered),
            Err(TransactionError::OwnershipChanged),
            "{verdict}"
        );
    }
    // A forward exception whose expression is not established/related is
    // refused by the live ownership check, not only at restore.
    let exception = listed["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["comment"] == "manyfw-forward-exception-v1-established-related"
        })
        .unwrap();
    let mut widened = listed.clone();
    widened["nftables"][exception]["rule"]["expr"] = serde_json::json!([{"accept":null}]);
    assert_eq!(
        verify_owned_table_json(&widened),
        Err(TransactionError::OwnershipChanged)
    );
    assert!(restore_document(&widened.to_string()).is_err());
    // Nor an INPUT default-deny exception or a managed default placed there.
    for comment in [
        "manyfw-exception-v1-loopback",
        "manyfw-default-v1-0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let mut tampered = listed.clone();
        tampered["nftables"][forward_drop]["rule"]["comment"] = serde_json::json!(comment);
        assert_eq!(
            validate_reboot_checkpoint_json(&tampered.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{comment}"
        );
    }
}

#[test]
fn forward_ipv6_udp_rule_renders_original_destination_and_transport_port() {
    use manyfw_core::docker::{ContainerAddress, FieldProvenance, PublicationMechanism};
    let (mut plan, _, _) = interrupted_fixture();
    let operation = plan
        .operations
        .iter_mut()
        .find_map(|operation| {
            operation
                .planned_operation
                .as_mut()
                .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        })
        .unwrap();
    let PlanOperation::EnsureRule {
        destination,
        source_subnets,
        path,
        family,
        action,
        protocol,
        requires_conntrack,
        publication,
        host_address,
        host_port,
        container_port,
        container_targets,
        ..
    } = operation
    else {
        unreachable!()
    };
    *destination = Selector::Docker("web".into());
    **source_subnets = vec!["2001:db8:51::1/128".parse().unwrap()];
    *path = manyfw_core::backend::PacketPath::Forward;
    *family = manyfw_core::backend::AddressFamily::Ipv6;
    *action = Action::Deny;
    *protocol = manyfw_core::Protocol::Udp;
    *requires_conntrack = true;
    *publication = Some(PublicationMechanism::Nat);
    **host_address = Some("2001:db8::80".parse().unwrap());
    *host_port = Some(18080);
    *container_port = Some(8080);
    **container_targets = vec![ContainerAddress {
        network: "bridge".into(),
        address: "2001:db8:1::20".parse().unwrap(),
        provenance: FieldProvenance::DockerInspection,
    }];

    let document = build_apply_document(&plan, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&document).unwrap();
    let forward_rule = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| object.get("add").and_then(|add| add.get("rule")))
        .find(|rule| {
            rule["chain"] == "forward"
                && rule["comment"] != "manyfw-forward-exception-v1-established-related"
        })
        .unwrap();
    let expressions = forward_rule["expr"].as_array().unwrap();
    assert!(expressions.iter().any(|expression| {
        expression["match"]["left"]["ct"]["dir"] == "original"
            && expression["match"]["left"]["ct"]["key"] == "ip6 daddr"
            && expression["match"]["right"] == "2001:db8::80"
    }));
    assert!(expressions.iter().any(|expression| {
        expression["match"]["left"]["meta"]["key"] == "l4proto"
            && expression["match"]["right"] == "udp"
    }));
    let rendered = serde_json::to_string(&expressions).unwrap();
    for field in ["\"daddr\",\"protocol\"", "\"dport\""] {
        assert!(
            !rendered.contains(&format!("\"field\":{field}")),
            "{rendered}"
        );
    }
}

#[test]
fn forward_wildcard_host_binding_omits_original_destination_match() {
    let (mut plan, _, _) = interrupted_fixture();
    let operation = plan
        .operations
        .iter_mut()
        .find_map(|operation| {
            operation
                .planned_operation
                .as_mut()
                .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        })
        .unwrap();
    let PlanOperation::EnsureRule {
        destination,
        path,
        action,
        requires_conntrack,
        publication,
        host_address,
        host_port,
        container_port,
        container_targets,
        ..
    } = operation
    else {
        unreachable!()
    };
    *destination = Selector::Docker("web".into());
    *path = manyfw_core::backend::PacketPath::Forward;
    *action = Action::Deny;
    *requires_conntrack = true;
    *publication = Some(manyfw_core::docker::PublicationMechanism::Nat);
    **host_address = None;
    *host_port = Some(18080);
    *container_port = Some(8080);
    **container_targets = vec![manyfw_core::docker::ContainerAddress {
        network: "bridge".into(),
        address: "172.18.0.20".parse().unwrap(),
        provenance: manyfw_core::docker::FieldProvenance::DockerInspection,
    }];

    let document = build_apply_document(&plan, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&document).unwrap();
    let forward_rule = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| object.get("add").and_then(|add| add.get("rule")))
        .find(|rule| {
            rule["chain"] == "forward"
                && rule["comment"] != "manyfw-forward-exception-v1-established-related"
        })
        .unwrap();
    let expressions = forward_rule["expr"].as_array().unwrap();
    assert!(!expressions.iter().any(|expression| {
        expression["match"]["left"]["ct"]["dir"] == "original"
            && (expression["match"]["left"]["ct"]["key"] == "ip daddr"
                || expression["match"]["left"]["ct"]["key"] == "ip6 daddr")
    }));
    assert!(expressions.iter().any(|expression| {
        expression["match"]["left"]["ct"]["key"] == "proto-dst"
            && expression["match"]["right"] == 18080
    }));
}

pub(super) fn forward_target_observation(
    address: &str,
    host_address: Option<std::net::IpAddr>,
) -> manyfw_core::docker::DockerDiscoveryResult {
    use manyfw_core::docker::{
        CollectionInterval, ContainerAddress, ContainerInstance, ContainerObservation,
        DockerDiscoveryResult, DockerFirewallMode, FieldProvenance, HostBinding, IpFamily,
        LifecycleState, LogicalIdentity, NetworkMode, ObservedPublishedEndpoint, OperationalStatus,
        Provenance, PublicationMechanism, TransportProtocol,
    };
    let instance_id = "container-instance-1";
    DockerDiscoveryResult {
        collected_at: CollectionInterval {
            started_at: 1,
            finished_at: 2,
        },
        firewall_mode: DockerFirewallMode::Iptables,
        containers: vec![ContainerObservation {
            netns: None,
            netns_gap: None,
            names: Vec::new(),
            addresses: Vec::new(),
            logical_identity: Some(LogicalIdentity {
                value: "docker:web".into(),
                source: manyfw_core::docker::IdentitySource::ManyfwLabel,
            }),
            instance: ContainerInstance {
                id: instance_id.into(),
                replica_key: instance_id.into(),
            },
            lifecycle: LifecycleState::Running,
            operational_status: OperationalStatus::Running,
            network_mode: NetworkMode::Bridge,
            configured_publications: vec![],
            observed_endpoints: vec![ObservedPublishedEndpoint {
                instance_id: instance_id.into(),
                host: HostBinding {
                    address: host_address,
                    port: 18080,
                },
                container_port: 8080,
                container_addresses: vec![ContainerAddress {
                    network: "bridge".into(),
                    address: address.parse().unwrap(),
                    provenance: FieldProvenance::DockerInspection,
                }],
                protocol: TransportProtocol::Tcp,
                family: IpFamily::Ipv4,
                network_mode: NetworkMode::Custom("issue51-test-bridge".into()),
                mechanism: PublicationMechanism::Unknown(
                    "Engine binding does not identify the packet path".into(),
                ),
                provenance: FieldProvenance::DockerInspection,
            }],
        }],
        diagnostics: vec![],
        provenance: Provenance {
            source: "test".into(),
            operation: "inspect".into(),
        },
        limitations: vec![],
        ..manyfw_core::fixtures::docker_result()
    }
}

pub(super) fn forward_target_plan() -> TransactionPlan {
    use manyfw_core::docker::{ContainerAddress, FieldProvenance, PublicationMechanism};
    let (mut plan, _, _) = interrupted_fixture();
    let operation = plan
        .operations
        .iter_mut()
        .filter_map(|operation| operation.planned_operation.as_mut())
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    let PlanOperation::EnsureRule {
        destination,
        path,
        action,
        publication,
        host_address,
        host_port,
        container_port,
        container_targets,
        ..
    } = operation
    else {
        panic!("fixture contains an explicit rule operation");
    };
    *destination = Selector::Docker("web".into());
    *path = manyfw_core::backend::PacketPath::Forward;
    *action = Action::Deny;
    *publication = Some(PublicationMechanism::Nat);
    **host_address = Some("192.0.2.10".parse().unwrap());
    *host_port = Some(18080);
    *container_port = Some(8080);
    **container_targets = vec![ContainerAddress {
        network: "bridge".into(),
        address: "172.18.0.20".parse().unwrap(),
        provenance: FieldProvenance::DockerInspection,
    }];
    plan
}

pub(super) fn explicit_forward_host() -> Option<std::net::IpAddr> {
    Some("192.0.2.10".parse().unwrap())
}

#[test]
fn forward_preflight_accepts_unchanged_container_target_address() {
    let plan = forward_target_plan();
    validate_forward_docker_targets_with(
        &plan,
        &forward_target_observation("172.18.0.20", explicit_forward_host()),
        |_| Ok(NatCheck::verified(true)),
    )
    .unwrap();
}

#[test]
fn forward_preflight_refuses_container_address_change_after_planning() {
    let plan = forward_target_plan();
    let error = validate_forward_docker_targets_with(
        &plan,
        &forward_target_observation("172.18.0.21", explicit_forward_host()),
        |_| Ok(NatCheck::verified(true)),
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("target addresses changed"));
}

#[test]
fn docker_drift_at_apply_is_a_refusal_before_mutation_not_a_failed_apply() {
    // The shape `apply_record` uses: a live-target refusal never reaches the
    // nft batch and is marked so the runner does not start a rollback.
    let plan = forward_target_plan();
    let mut mutation_started = false;
    let error = run_after_forward_revalidation(
        &plan,
        || {
            validate_forward_docker_targets_with(
                &plan,
                &forward_target_observation("172.18.0.21", explicit_forward_host()),
                |_| Ok(NatCheck::verified(true)),
            )
            .map_err(refused_before_mutation)
        },
        || {
            mutation_started = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(!mutation_started);
    let TransactionError::RefusedBeforeMutation(reason) = &error else {
        panic!("a pre-mutation refusal must be marked: {error:?}");
    };
    assert!(backend_message(reason).contains("target addresses changed"));
    // The message the operator sees is unchanged by the marker.
    assert_eq!(error.to_string(), reason.to_string());
    // Marking is idempotent, and a failure of the batch itself is not marked.
    assert_eq!(refused_before_mutation(error.clone()), error);
    let failed_batch: TxResult<()> =
        run_after_forward_revalidation(&plan, || Ok(()), || Err(backend_error("nft batch failed")));
    assert_eq!(failed_batch, Err(backend_error("nft batch failed")));
}

#[test]
fn expired_deadline_is_checked_last_and_abandons_the_prepared_batch() {
    use std::cell::RefCell;
    let events = RefCell::new(Vec::new());
    let run = |prepare_fails: bool, expired: bool, submit_fails: bool| {
        events.borrow_mut().clear();
        let guard = || {
            events.borrow_mut().push("guard");
            if expired {
                Err(TransactionError::Expired)
            } else {
                Ok(())
            }
        };
        submit_after_guard(
            || {
                events.borrow_mut().push("prepare");
                if prepare_fails {
                    Err(backend_error("cannot start nft"))
                } else {
                    Ok(())
                }
            },
            &guard,
            |()| events.borrow_mut().push("abandon"),
            |()| {
                events.borrow_mut().push("submit");
                if submit_fails {
                    Err(backend_error("nft JSON batch failed"))
                } else {
                    Ok(())
                }
            },
        )
    };
    // The guard runs after preparation, immediately before submission.
    assert_eq!(run(false, false, false), Ok(()));
    assert_eq!(*events.borrow(), ["prepare", "guard", "submit"]);
    // Expired: the batch is abandoned unsubmitted and nothing is recovered.
    assert_eq!(
        run(false, true, false),
        Err(TransactionError::RefusedBeforeMutation(Box::new(
            TransactionError::Expired
        )))
    );
    assert_eq!(*events.borrow(), ["prepare", "guard", "abandon"]);
    // Failing to prepare (for example nft cannot be started) changed nothing.
    assert_eq!(
        run(true, false, false),
        Err(TransactionError::RefusedBeforeMutation(Box::new(
            backend_error("cannot start nft")
        )))
    );
    assert_eq!(*events.borrow(), ["prepare"]);
    // A failed submission is of unknown extent: not marked, so it is recovered.
    assert_eq!(
        run(false, false, true),
        Err(backend_error("nft JSON batch failed"))
    );
}

#[test]
fn prepared_nft_batch_rejects_a_malformed_document_before_starting_nft() {
    for document in ["not json", r#"{"nftables":7}"#] {
        assert!(
            PreparedNftBatch::prepare(document, OWNERSHIP_DOMAIN).is_err(),
            "{document}"
        );
    }
}

#[test]
fn forward_revalidation_blocks_nft_mutation_when_container_address_changed() {
    let plan = forward_target_plan();
    let mut mutation_started = false;
    let error = run_after_forward_revalidation(
        &plan,
        || {
            validate_forward_docker_targets_with(
                &plan,
                &forward_target_observation("172.18.0.21", explicit_forward_host()),
                |_| Ok(NatCheck::verified(true)),
            )
        },
        || {
            mutation_started = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("target addresses changed"));
    assert!(
        !mutation_started,
        "stale target must not reach nft mutation"
    );
}

#[test]
fn forward_preflight_refuses_explicit_host_binding_when_plan_has_no_host_address() {
    let mut plan = forward_target_plan();
    let PlanOperation::EnsureRule { host_address, .. } = plan
        .operations
        .iter_mut()
        .filter_map(|operation| operation.planned_operation.as_mut())
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap()
    else {
        unreachable!()
    };
    **host_address = None;
    validate_forward_docker_targets_with(
        &plan,
        &forward_target_observation("172.18.0.20", None),
        |_| Ok(NatCheck::verified(true)),
    )
    .unwrap();
    let error = validate_forward_docker_targets_with(
        &plan,
        &forward_target_observation("172.18.0.20", explicit_forward_host()),
        |_| Ok(NatCheck::verified(true)),
    )
    .unwrap_err();
    assert!(backend_message(&error).contains("target addresses changed"));
}

#[test]
fn live_preflight_conflicts_with_normalized_legacy_rules() {
    let (plan, _, _) = interrupted_fixture();
    let mut operations = plan
        .operations
        .iter()
        .filter_map(|entry| entry.planned_operation.clone())
        .collect::<Vec<_>>();
    let operation = operations
        .iter_mut()
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    let PlanOperation::EnsureRule { action, .. } = operation else {
        unreachable!()
    };
    *action = Action::Allow;

    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: vec![manyfw_core::backend::ObservedFirewallRule {
            family: AddressFamily::Ipv4,
            table: "iptables-legacy/filter".into(),
            chain: "INPUT".into(),
            hook: manyfw_core::backend::Hook::Input,
            priority: None,
            handle: None,
            owner: manyfw_core::backend::Ownership::Unknown,
            verdict: manyfw_core::backend::ObservedRuleVerdict::Drop,
            source_subnets: vec!["127.0.0.1/32".parse().unwrap()],
            destination_subnets: Vec::new(),
            protocol: Some(Protocol::Tcp),
            destination_ports: vec![manyfw_core::PortRange {
                start: 12345,
                end: 12345,
            }],
            input_interfaces: Vec::new(),
            address_family: Some(AddressFamily::Ipv4),
            analyzable: true,
        }],
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    };
    let error = validate_foreign_rules(&serde_json::json!({"nftables":[]}), &operations, &legacy)
        .unwrap_err();
    assert!(backend_message(&error).contains("allow rule deny-loopback conflicts"));
    assert!(backend_message(&error).contains("iptables-legacy/filter"));
    assert!(backend_message(&error).contains("resolve the foreign rule"));
}

#[test]
fn foreign_rule_drift_ignores_handles_and_order_but_not_new_rules() {
    let rule = |handle, port| manyfw_core::backend::ObservedFirewallRule {
        family: AddressFamily::Ipv4,
        table: "filter".into(),
        chain: "INPUT".into(),
        hook: manyfw_core::backend::Hook::Input,
        priority: Some(0),
        handle: Some(handle),
        owner: manyfw_core::backend::Ownership::Unknown,
        verdict: manyfw_core::backend::ObservedRuleVerdict::Drop,
        source_subnets: vec!["198.51.100.0/24".parse().unwrap()],
        destination_subnets: Vec::new(),
        protocol: Some(Protocol::Tcp),
        destination_ports: vec![manyfw_core::PortRange {
            start: port,
            end: port,
        }],
        input_interfaces: Vec::new(),
        address_family: Some(AddressFamily::Ipv4),
        analyzable: true,
    };
    let planned = vec![rule(1, 22), rule(2, 80)];
    assert!(!foreign_rules_drift(&planned, &[rule(9, 80), rule(8, 22)]));
    assert!(foreign_rules_drift(&planned, &[rule(1, 22)]));
    assert!(foreign_rules_drift(
        &planned,
        &[rule(1, 22), rule(2, 80), rule(3, 443)]
    ));
}

#[test]
fn recovery_structure_check_ignores_foreign_conflicts_that_block_apply() {
    // After a reboot a foreign manager may reload a conflicting drop or
    // legacy state may be unreadable. That must refuse new Apply, but not
    // the structural check recovery uses to restore the checkpoint.
    let (plan, _, state) = interrupted_fixture();
    let operations = validate_plan_structure_against(&plan, &state, true)
        .expect("recovery structure check must not depend on foreign conflicts");
    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: vec!["active legacy IPv4 rules could not be read".into()],
        diverting_targets: Vec::new(),
    };
    assert!(matches!(
        validate_foreign_rules(&state, &operations, &legacy),
        Err(TransactionError::Backend(_))
    ));
}

#[test]
fn recovery_structure_check_still_rejects_unowned_input_hook() {
    let (plan, _, state) = interrupted_fixture();
    assert!(matches!(
        validate_plan_structure_against(&plan, &state, false),
        Err(TransactionError::OwnershipChanged)
    ));
}

#[test]
fn unknown_legacy_state_blocks_live_preflight() {
    let (plan, _, _) = interrupted_fixture();
    let operations = plan
        .operations
        .iter()
        .filter_map(|entry| entry.planned_operation.clone())
        .collect::<Vec<_>>();
    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: vec!["active legacy IPv4 rules could not be read".into()],
        diverting_targets: Vec::new(),
    };
    let error = validate_foreign_rules(&serde_json::json!({"nftables":[]}), &operations, &legacy)
        .unwrap_err();
    assert!(backend_message(&error).contains("legacy firewall state is unknown"));
    assert!(backend_message(&error).contains("active legacy IPv4 rules could not be read"));
}

#[test]
fn change_document_is_versioned_json_with_exclusive_table_creation() {
    let (plan, _, _) = interrupted_fixture();
    let document = build_apply_document(&plan, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&document).unwrap();
    assert_eq!(value["nftables"][0]["create"]["table"]["family"], "inet");
    assert_eq!(value["nftables"][0]["create"]["table"]["name"], TABLE);
    assert_eq!(
        value["nftables"][0]["create"]["table"]["comment"],
        TABLE_MARKER
    );
    assert_eq!(value["nftables"][1]["add"]["chain"]["name"], "input");
    let rule = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|command| command["add"].get("rule"))
        .unwrap();
    assert_eq!(
        rule["comment"]
            .as_str()
            .unwrap()
            .split('-')
            .take(3)
            .collect::<Vec<_>>(),
        ["manyfw", "rule", "v1"]
    );
    assert_eq!(rule["expr"][0]["match"]["right"], "127.0.0.1");
    assert_eq!(rule["expr"][1]["match"]["right"], 12345);
    assert_eq!(rule["expr"][2]["drop"], serde_json::Value::Null);
    assert!(!document.contains("add table inet"));
}

#[test]
fn change_document_replaces_only_a_verified_owned_table() {
    let (plan, _, _) = interrupted_fixture();
    let document = build_apply_document(&plan, Some(42)).unwrap();
    let value: serde_json::Value = serde_json::from_str(&document).unwrap();
    // The verified table is deleted by kernel handle only: nft resolves a
    // table delete by name whenever a name is present, which would delete a
    // table another manager recreated after inspection.
    assert_eq!(
        value["nftables"][0],
        serde_json::json!({"delete":{"table":{"family":"inet","handle":42}}})
    );
    assert_eq!(value["nftables"][1]["create"]["table"]["name"], TABLE);
    let deletes = value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|command| command.get("delete").is_some())
        .count();
    assert_eq!(deletes, 1);
    assert!(build_apply_document(&plan, Some(0)).is_err());
}

const OWNED_HANDLE: u64 = 7;

fn listed_owned_table(handle: Option<u64>, rule_port: u16) -> serde_json::Value {
    let mut table = serde_json::json!({"family":"inet","name":TABLE,"comment":TABLE_MARKER});
    if let Some(handle) = handle {
        table["handle"] = serde_json::json!(handle);
    }
    serde_json::json!({"nftables":[
        {"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},
        {"table":table},
        {"chain":{"family":"inet","table":TABLE,"name":"input","handle":1,"type":"filter","hook":"input","prio":CHAIN_PRIORITY,"policy":"accept"}},
        {"rule":{"family":"inet","table":TABLE,"chain":"input","handle":3,"comment":format!("manyfw-rule-v1-{}", "a".repeat(64)),"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":rule_port}},
            {"counter":{"packets":5,"bytes":300}},
            {"drop":null}
        ]}}
    ]})
}

#[test]
fn owned_table_inspection_keeps_the_verified_marked_table_handle() {
    let inspected = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE), 22)).unwrap();
    assert_eq!(inspected.handle, Some(OWNED_HANDLE));
    assert!(!inspected.canonical.contains("\"handle\""));
    assert!(!inspected.canonical.contains("\"packets\""));
    let without_handle = inspect_owned_table_json(listed_owned_table(None, 22)).unwrap();
    assert_eq!(without_handle.handle, None);
    let mut unmarked = listed_owned_table(Some(OWNED_HANDLE), 22);
    unmarked["nftables"][1]["table"]["comment"] = serde_json::json!("other-manager");
    assert!(matches!(
        inspect_owned_table_json(unmarked),
        Err(TransactionError::OwnershipChanged)
    ));
}

#[test]
fn rollback_deletes_the_verified_table_by_handle_and_restores_checkpoint() {
    let saved = saved_table(vec![
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}}),
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}}),
        serde_json::json!({"drop":null}),
    ]);
    let checkpoint = Checkpoint::new(
        BTreeMap::from([(format!("inet {TABLE}"), saved)]),
        BTreeSet::new(),
        "before".into(),
    );
    let current = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE), 80)).unwrap();
    let document: serde_json::Value = serde_json::from_str(
        &rollback_document(Some(&current), &checkpoint)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let commands = document["nftables"].as_array().unwrap();
    assert_eq!(
        commands[0],
        serde_json::json!({"delete":{"table":{"family":"inet","handle":OWNED_HANDLE}}})
    );
    assert_eq!(commands[1]["create"]["table"]["name"], TABLE);
    assert_eq!(commands[1]["create"]["table"]["comment"], TABLE_MARKER);
    assert!(
        commands[1..]
            .iter()
            .all(|command| command.get("delete").is_none()),
        "only the handle-addressed delete may appear"
    );

    // An empty checkpoint still deletes the verified owned table by handle.
    let empty = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let document: serde_json::Value =
        serde_json::from_str(&rollback_document(Some(&current), &empty).unwrap().unwrap()).unwrap();
    assert_eq!(
        document,
        serde_json::json!({"nftables":[{"delete":{"table":{"family":"inet","handle":OWNED_HANDLE}}}]})
    );
    // Absent table plus empty checkpoint needs no write; absent table with a
    // populated checkpoint is divergence and is refused.
    assert!(rollback_document(None, &empty).unwrap().is_none());
    assert!(matches!(
        rollback_document(None, &checkpoint),
        Err(TransactionError::OwnershipChanged)
    ));
}

#[test]
fn rollback_and_replacement_refuse_without_a_verified_handle() {
    let current = inspect_owned_table_json(listed_owned_table(None, 80)).unwrap();
    let empty = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let error = rollback_document(Some(&current), &empty).unwrap_err();
    assert!(backend_message(&error).contains("no kernel handle"));
    let error = delete_owned_table_command(None).unwrap_err();
    assert!(backend_message(&error).contains("refusing to delete inet manyfw by name"));
    assert!(delete_owned_table_command(Some(0)).is_err());
}

#[test]
fn interrupted_rollback_reaches_the_handle_addressed_rollback_batch() {
    let (plan, checkpoint, state) = interrupted_fixture();
    let mut listed = state.clone();
    listed["nftables"][0]["table"]["handle"] = serde_json::json!(OWNED_HANDLE);
    let current = inspect_owned_table_json(listed).unwrap();
    let mut submitted = None;
    guarded_interrupted_rollback(&plan, &checkpoint, &state, || {
        submitted = rollback_document(Some(&current), &checkpoint)?;
        Ok(())
    })
    .unwrap();
    let submitted: serde_json::Value = serde_json::from_str(&submitted.unwrap()).unwrap();
    assert_eq!(
        submitted["nftables"],
        serde_json::json!([{"delete":{"table":{"family":"inet","handle":OWNED_HANDLE}}}])
    );
}

/// The owned table as `nft --json list table inet manyfw` reports it after
/// `plan` was applied, with `handle` on the table.
fn applied_listing(plan: &TransactionPlan, handle: u64) -> serde_json::Value {
    let document: serde_json::Value =
        serde_json::from_str(&build_apply_document(plan, None).unwrap()).unwrap();
    let mut objects = vec![serde_json::json!({"metainfo":{"version":"1.0.9"}})];
    objects.extend(
        document["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry.get("add").or_else(|| entry.get("create")))
            .cloned(),
    );
    objects[1]["table"]["handle"] = serde_json::json!(handle);
    serde_json::json!({ "nftables": objects })
}

/// A pending record created by an older build: no recovery-semantics
/// marker in its plan.
fn historical_record(plan: TransactionPlan, checkpoint: Checkpoint) -> TransactionRecord {
    TransactionRecord {
        plan,
        state: manyfw_core::transaction::TransactionState::Rollback,
        checkpoint: Some(checkpoint),
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: Some("after".into()),
        progress: vec!["apply_started".into()],
        diagnostics: vec![],
    }
}

/// A pending record created by this build.
fn pending_record(plan: TransactionPlan, checkpoint: Checkpoint) -> TransactionRecord {
    let mut record = historical_record(plan, checkpoint);
    record.plan.preconditions.push(format!(
        "{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}{RECOVERY_SEMANTICS}"
    ));
    record
}

/// The #65 stage-2 audits changed the schema v2 owned-table layout, stage 3
/// added its output chain, stage 4 its nat chains, and stage 5 its
/// `docker:` source sets: records of the earlier builds (cd30296
/// `chains-v2`, 53200fe `chains-v3`, 869b873 `chains-v4`, eeacc74
/// `chains-v5`, fc21b42 `chains-v6`, 1664ae5 `chains-v7`) and of v0.4.0 are
/// not this build's recovery semantics.
#[test]
fn recovery_semantics_mark_the_stage_two_audit_boundary() {
    assert_eq!(RECOVERY_SEMANTICS, "publication-v1+fence-v1+chains-v13");
    let checkpoint = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let plan = forward_target_plan();
    assert!(record_has_current_recovery_semantics(&pending_record(
        plan.clone(),
        checkpoint.clone()
    )));
    for older in [
        "publication-v1+fence-v1+chains-v12",
        "publication-v1+fence-v1+chains-v11",
        "publication-v1+fence-v1+chains-v7",
        "publication-v1+fence-v1+chains-v6",
        "publication-v1+fence-v1+chains-v5",
        "publication-v1+fence-v1+chains-v4",
        "publication-v1+fence-v1+chains-v3",
        "publication-v1+fence-v1+chains-v2",
        "publication-v1+fence-v1",
    ] {
        let mut record = historical_record(plan.clone(), checkpoint.clone());
        record
            .plan
            .preconditions
            .push(format!("{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}{older}"));
        assert!(!record_has_current_recovery_semantics(&record), "{older}");
    }
}

#[test]
fn owned_rollback_deletes_only_the_table_that_proved_as_applied() {
    use manyfw_core::transaction::OwnedRollbackState;
    let plan = forward_target_plan();
    let checkpoint = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let record = pending_record(plan.clone(), checkpoint.clone());
    let applied = inspect_owned_table_json(applied_listing(&plan, OWNED_HANDLE)).unwrap();
    assert_eq!(
        classify_owned_table(&record, Some(&applied)).unwrap(),
        OwnedRollbackState::AsApplied
    );
    let document: serde_json::Value = serde_json::from_str(
        &as_applied_rollback_document(&record, Some(&applied), &checkpoint).unwrap(),
    )
    .unwrap();
    assert_eq!(
        document["nftables"],
        serde_json::json!([{"delete":{"table":{"family":"inet","handle":OWNED_HANDLE}}}])
    );

    // Another marked table replaced it between the runner's classification
    // and the rollback listing: refuse instead of deleting the replacement.
    let (other_plan, _, _) = interrupted_fixture();
    let replacement =
        inspect_owned_table_json(applied_listing(&other_plan, OWNED_HANDLE + 2)).unwrap();
    assert_eq!(
        classify_owned_table(&record, Some(&replacement)).unwrap(),
        OwnedRollbackState::Changed
    );
    assert_eq!(
        as_applied_rollback_document(&record, Some(&replacement), &checkpoint),
        Err(TransactionError::OwnershipChanged)
    );
    // Gone, or already at the checkpoint: nothing as-applied to delete.
    assert_eq!(
        as_applied_rollback_document(&record, None, &checkpoint),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn a_failed_submission_with_another_marked_table_present_refuses() {
    use manyfw_core::transaction::OwnedRollbackState;
    // The batch failed because another marked inet manyfw table was already
    // live. A failed apply records no post-Apply fingerprint, and the table
    // is in this build's format but is not what was applied: `Changed`,
    // which the runner refuses outright, never the whole-ruleset fallback.
    let plan = forward_target_plan();
    let checkpoint = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let mut record = pending_record(plan, checkpoint);
    record.post_apply_fingerprint = None;
    let (other_plan, _, _) = interrupted_fixture();
    let foreign_marked =
        inspect_owned_table_json(applied_listing(&other_plan, OWNED_HANDLE + 5)).unwrap();
    assert_eq!(
        classify_owned_table(&record, Some(&foreign_marked)).unwrap(),
        OwnedRollbackState::Changed
    );
    assert_eq!(NftBackend.automatic_recovery_blocked(&record), None);
}

#[test]
fn records_without_this_builds_recovery_semantics_are_unsupported_and_blocked() {
    use manyfw_core::transaction::OwnedRollbackState;
    let plan = forward_target_plan();
    let checkpoint = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let record = historical_record(plan.clone(), checkpoint);

    // Automatic recovery never acts on it, and says what the operator does.
    let reason = NftBackend.automatic_recovery_blocked(&record).unwrap();
    assert!(reason.contains("quiescent"), "{reason}");
    assert!(
        reason.contains("manyfw recover --rollback interrupted"),
        "{reason}"
    );

    // Its forward drop also matched the container address, a shape this
    // build no longer reconstructs.
    let mut old_shape = applied_listing(&plan, OWNED_HANDLE);
    let drop_rule = old_shape["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|object| {
            object["rule"]["chain"] == "forward"
                && object["rule"]["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .unwrap();
    drop_rule["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(0, serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"172.18.0.20"}}));
    let old_shape = inspect_owned_table_json(old_shape).unwrap();
    assert_eq!(
        classify_owned_table(&record, Some(&old_shape)).unwrap(),
        OwnedRollbackState::Unsupported
    );
    // The same shape under a record of this build is a changed table.
    assert_eq!(
        classify_owned_table(
            &pending_record(plan.clone(), record.checkpoint.clone().unwrap()),
            Some(&old_shape)
        )
        .unwrap(),
        OwnedRollbackState::Changed
    );

    // A record without typed operations cannot prove anything either, even
    // with the marker.
    let mut untyped = pending_record(plan.clone(), record.checkpoint.clone().unwrap());
    for operation in &mut untyped.plan.operations {
        operation.planned_operation = None;
    }
    let applied = inspect_owned_table_json(applied_listing(&plan, OWNED_HANDLE)).unwrap();
    assert_eq!(
        classify_owned_table(&untyped, Some(&applied)).unwrap(),
        OwnedRollbackState::Unsupported
    );
    assert!(NftBackend.automatic_recovery_blocked(&untyped).is_some());

    // A table missing while the checkpoint had one: changed for this
    // build's records, unsupported for older ones.
    let populated = Checkpoint::new(
        BTreeMap::from([(format!("inet {TABLE}"), applied.canonical.clone())]),
        BTreeSet::new(),
        "before".into(),
    );
    assert_eq!(
        classify_owned_table(&pending_record(plan.clone(), populated.clone()), None).unwrap(),
        OwnedRollbackState::Changed
    );
    assert_eq!(
        classify_owned_table(&historical_record(plan, populated), None).unwrap(),
        OwnedRollbackState::Unsupported
    );
}

#[test]
fn apply_accepts_only_an_acknowledgement_from_the_same_recovery_build() {
    let (plan, checkpoint, _) = interrupted_fixture();
    let request = serde_json::json!({"boot_id":"boot-1","deadline_wall":160});
    let this = RecoveryIdentity {
        semantics: RECOVERY_SEMANTICS.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        build: "sha256:cli".into(),
    };
    let acknowledgement = |identity: &RecoveryIdentity| {
        let mut ack = serde_json::json!({
            "transaction_id": plan.transaction_id,
            "ownership_domain": plan.ownership_domain,
            "checkpoint_digest": checkpoint.integrity,
            "boot_id": "boot-1",
            "deadline_wall": 160,
            "armed": true,
            "worker_pid": 1
        });
        ack.as_object_mut().unwrap().extend(
            identity
                .acknowledgement_fields()
                .as_object()
                .unwrap()
                .clone(),
        );
        ack
    };
    check_recovery_acknowledgement(&acknowledgement(&this), &plan, &checkpoint, &request, &this)
        .unwrap();
    // A worker of another build, version, or recovery semantics (an
    // upgrade that was not quiescent), or one that does not say: refused
    // before anything is changed.
    let mut older_worker = acknowledgement(&this);
    older_worker
        .as_object_mut()
        .unwrap()
        .remove("recovery_semantics");
    for worker in [
        acknowledgement(&RecoveryIdentity {
            build: "sha256:old-worker".into(),
            ..this.clone()
        }),
        acknowledgement(&RecoveryIdentity {
            version: "0.3.0".into(),
            ..this.clone()
        }),
        acknowledgement(&RecoveryIdentity {
            semantics: "containers-v0".into(),
            ..this.clone()
        }),
        older_worker,
    ] {
        let error = check_recovery_acknowledgement(&worker, &plan, &checkpoint, &request, &this)
            .unwrap_err();
        assert!(backend_message(&error).contains("quiescent"), "{worker}");
    }
    // The comparison is equality, not "at least": a CLI of other semantics
    // refuses this worker too. (An older CLI does not run this check; the
    // records it creates lack the semantics marker, so this worker blocks
    // their automatic recovery instead.)
    let older_cli = RecoveryIdentity {
        semantics: "containers-v0".into(),
        ..this.clone()
    };
    assert!(
        check_recovery_acknowledgement(
            &acknowledgement(&this),
            &plan,
            &checkpoint,
            &request,
            &older_cli
        )
        .is_err()
    );
    let identity = RecoveryIdentity::this_build().unwrap();
    assert_eq!(identity.semantics, RECOVERY_SEMANTICS);
    assert!(identity.build.starts_with("sha256:"));
}

#[test]
fn the_whole_ruleset_fallback_compares_and_deletes_from_one_listing() {
    let plan = forward_target_plan();
    let checkpoint = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let with_foreign = |mut listing: serde_json::Value| {
        let objects = listing["nftables"].as_array_mut().unwrap();
        objects.push(serde_json::json!({"table":{"family":"ip","name":"foreign","handle":3}}));
        listing
    };
    let applied = with_foreign(applied_listing(&plan, OWNED_HANDLE));
    let expected = ruleset_fingerprint(&applied).unwrap();

    // The listing that matched the post-Apply fingerprint is the one whose
    // handle the batch deletes; nothing else is listed.
    let mut submitted = None;
    fingerprint_guarded_rollback(
        &expected,
        &checkpoint,
        || Ok(applied.clone()),
        |document| {
            submitted = Some(document.to_owned());
            Ok(())
        },
    )
    .unwrap();
    let submitted: serde_json::Value = serde_json::from_str(&submitted.unwrap()).unwrap();
    assert_eq!(
        submitted["nftables"],
        serde_json::json!([{"delete":{"table":{"family":"inet","handle":OWNED_HANDLE}}}])
    );

    // Replaced after the post-Apply fingerprint was recorded: the single
    // listing no longer matches it, so nothing is submitted.
    let (other_plan, _, _) = interrupted_fixture();
    let replaced = with_foreign(applied_listing(&other_plan, OWNED_HANDLE + 9));
    assert_eq!(
        fingerprint_guarded_rollback(
            &expected,
            &checkpoint,
            || Ok(replaced),
            |_| panic!("a replaced table must not be deleted"),
        ),
        Err(TransactionError::OwnershipChanged)
    );
    // Recreated identically under a new handle: the fingerprint ignores
    // handles, and the batch addresses the handle of this same listing.
    let recreated = with_foreign(applied_listing(&plan, OWNED_HANDLE + 1));
    let mut submitted = None;
    fingerprint_guarded_rollback(
        &expected,
        &checkpoint,
        || Ok(recreated),
        |document| {
            submitted = Some(document.to_owned());
            Ok(())
        },
    )
    .unwrap();
    assert!(
        submitted
            .unwrap()
            .contains(&format!("\"handle\":{}", OWNED_HANDLE + 1))
    );
}

#[test]
fn owned_table_comparison_uses_the_binding_canonical_form() {
    let first = listed_owned_table(Some(OWNED_HANDLE), 22);
    let mut relisted = listed_owned_table(Some(OWNED_HANDLE + 1), 22);
    relisted["nftables"][0]["metainfo"]["version"] = serde_json::json!("1.1.1");
    relisted["nftables"][3]["rule"]["expr"][2]["counter"]["packets"] = serde_json::json!(42);
    assert!(owned_table_json_equal(&first.to_string(), &relisted.to_string()).unwrap());
    let changed = listed_owned_table(Some(OWNED_HANDLE), 80);
    assert!(!owned_table_json_equal(&first.to_string(), &changed.to_string()).unwrap());
}

#[test]
fn checkpoint_and_dry_run_share_the_restorable_table_check() {
    // Passes the live ownership check, but the restore grammar refuses the
    // rule digest; `checkpoint` and the dry-run probe both call this check.
    let listing: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/unrestorable-owned-table.json")).unwrap();
    let inspected = inspect_owned_table_json(listing).unwrap();
    let error = ensure_restorable_owned_table(Some(&inspected.canonical)).unwrap_err();
    assert!(backend_message(&error).contains("rollback could restore"));
    ensure_restorable_owned_table(None).unwrap();
    ensure_restorable_owned_table(Some(&saved_table(vec![
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}}),
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}}),
        serde_json::json!({"drop":null}),
    ])))
    .unwrap();
}

#[test]
fn nft_batches_are_submitted_only_under_the_transaction_lock() {
    // This test binary never takes a FileStore domain lock, so no fence
    // exists: submission refuses before starting nft.
    let error = nft_submission_fence(OWNERSHIP_DOMAIN).unwrap_err();
    assert!(backend_message(&error).contains("transaction lock"));
    let Err(error) = PreparedNftBatch::prepare(r#"{"nftables":[]}"#, OWNERSHIP_DOMAIN) else {
        panic!("a batch must not start without the transaction lock");
    };
    assert!(backend_message(&error).contains("transaction lock"));
}

#[test]
fn reboot_restore_never_deletes_and_only_creates_exclusively() {
    let saved = saved_table(vec![
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}}),
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}}),
        serde_json::json!({"drop":null}),
    ]);
    let restore: serde_json::Value =
        serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
    let commands = restore["nftables"].as_array().unwrap();
    // A table recreated by another manager after reboot makes the exclusive
    // create fail; reboot restore never deletes any table.
    assert!(
        commands
            .iter()
            .all(|command| command.get("delete").is_none())
    );
    assert_eq!(commands[0]["create"]["table"]["name"], TABLE);
    assert!(
        commands[1..]
            .iter()
            .all(|command| command.get("create").is_none())
    );
}

fn bound_plan(binding: &str) -> TransactionPlan {
    let (mut plan, _, _) = interrupted_fixture();
    plan.preconditions = vec![
        "{}".into(),
        format!("{OWNED_STATE_PRECONDITION_PREFIX}{binding}"),
    ];
    plan
}

#[test]
fn owned_state_binding_ignores_counters_handles_and_metadata_only() {
    let first = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE), 22)).unwrap();
    let mut relisted = listed_owned_table(Some(OWNED_HANDLE + 10), 22);
    relisted["nftables"][0]["metainfo"]["version"] = serde_json::json!("1.0.9-other");
    relisted["nftables"][3]["rule"]["expr"][2]["counter"]["packets"] = serde_json::json!(99);
    let relisted = inspect_owned_table_json(relisted).unwrap();
    let digest = owned_state_binding(Some(&first.canonical)).unwrap();
    assert!(digest.starts_with("sha256:") && digest.len() == "sha256:".len() + 64);
    assert_eq!(
        digest,
        owned_state_binding(Some(&relisted.canonical)).unwrap()
    );
    let changed = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE), 80)).unwrap();
    assert_ne!(
        digest,
        owned_state_binding(Some(&changed.canonical)).unwrap()
    );
    assert_eq!(owned_state_binding(None).unwrap(), OWNED_STATE_ABSENT);
}

#[test]
fn two_bundles_bound_to_the_same_state_refuse_the_second_after_the_first_is_confirmed() {
    // Both bundles were planned and bound while ManyFW owned nothing.
    let first = bound_plan(OWNED_STATE_ABSENT);
    let second = bound_plan(OWNED_STATE_ABSENT);
    check_owned_state_binding(&first, None).expect("first bundle matches the bound state");

    // The first transaction is applied and confirmed: inet manyfw now holds
    // its rules, exactly as `nft --json list table inet manyfw` reports them.
    let applied = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE), 22)).unwrap();
    let error = check_owned_state_binding(&second, Some(&applied.canonical)).unwrap_err();
    assert!(backend_message(&error).contains("changed since this bundle was bound"));

    // A bundle bound after the first confirmation is admitted.
    let rebound = bound_plan(&owned_state_binding(Some(&applied.canonical)).unwrap());
    check_owned_state_binding(&rebound, Some(&applied.canonical)).unwrap();
    // ...and a later change to the owned table invalidates it again.
    let newer = inspect_owned_table_json(listed_owned_table(Some(OWNED_HANDLE + 1), 80)).unwrap();
    assert!(check_owned_state_binding(&rebound, Some(&newer.canonical)).is_err());
    // A binding to present state refuses when the table has disappeared.
    assert!(check_owned_state_binding(&rebound, None).is_err());
}

#[test]
fn transaction_plans_without_exactly_one_owned_state_binding_are_refused() {
    let (unbound, _, _) = interrupted_fixture();
    let error = check_owned_state_binding(&unbound, None).unwrap_err();
    assert!(backend_message(&error).contains("lacks exactly one ManyFW-owned state binding"));
    let mut duplicated = bound_plan(OWNED_STATE_ABSENT);
    duplicated.preconditions.push(format!(
        "{OWNED_STATE_PRECONDITION_PREFIX}{OWNED_STATE_ABSENT}"
    ));
    assert!(check_owned_state_binding(&duplicated, None).is_err());
}

fn forward_bypass_ruleset(chain: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"nftables":[
        {"metainfo":{"version":"1.0.9"}},
        {"table":{"family":chain["family"].clone(),"name":"foreign","handle":9}},
        {"chain":chain}
    ]})
}

#[test]
fn forward_apply_refuses_live_netdev_and_unknown_hook_base_chains() {
    let plan = forward_target_plan();
    let input_only = interrupted_fixture().0;
    for chain in [
        serde_json::json!({"family":"netdev","table":"foreign","name":"ingress","handle":1,"type":"filter","hook":"ingress","dev":"eth0","prio":-500,"policy":"accept"}),
        serde_json::json!({"family":"netdev","table":"foreign","name":"egress","handle":1,"type":"filter","hook":"egress","dev":"eth0","prio":0,"policy":"accept"}),
        serde_json::json!({"family":"inet","table":"foreign","name":"ingress","handle":1,"type":"filter","hook":"ingress","dev":"eth0","prio":0,"policy":"accept"}),
        serde_json::json!({"family":"ip","table":"foreign","name":"odd","handle":1,"type":"filter","hook":"future-hook","prio":0,"policy":"accept"}),
        serde_json::json!({"family":"ip","table":"foreign","name":"odd","handle":1,"type":"filter","hook":7,"prio":0,"policy":"accept"}),
    ] {
        let ruleset = forward_bypass_ruleset(chain.clone());
        let error = refuse_forward_bypass_chains(&plan, &ruleset).unwrap_err();
        assert!(
            backend_message(&error).contains("may bypass the FORWARD hook"),
            "{chain}"
        );
        // INPUT-only plans keep their existing admission behavior.
        refuse_forward_bypass_chains(&input_only, &ruleset).unwrap();
    }
    // Regular chains and supported base-chain hooks remain admissible.
    let compatible = serde_json::json!({"nftables":[
        {"table":{"family":"ip","name":"nat","handle":2}},
        {"chain":{"family":"ip","table":"nat","name":"PREROUTING","handle":1,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
        {"chain":{"family":"ip","table":"nat","name":"POSTROUTING","handle":2,"type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"DOCKER","handle":3}},
        {"chain":{"family":"inet","table":"filter","name":"forward","handle":4,"type":"filter","hook":"forward","prio":0,"policy":"accept"}},
        {"chain":{"family":"inet","table":"filter","name":"output","handle":5,"type":"filter","hook":"output","prio":0,"policy":"accept"}}
    ]});
    refuse_forward_bypass_chains(&plan, &compatible).unwrap();
}

#[test]
fn forward_apply_refuses_foreign_rules_that_divert_traffic_past_the_drop() {
    let plan = forward_target_plan();
    let input_only = interrupted_fixture().0;
    let ruleset = |table: &str, family: &str, expressions: serde_json::Value| {
        serde_json::json!({"nftables":[
            {"chain":{"family":family,"table":table,"name":"pre","handle":1,"type":"filter","hook":"prerouting","prio":-150,"policy":"accept"}},
            {"rule":{"family":family,"table":table,"chain":"pre","handle":2,"expr":expressions}}
        ]})
    };
    for (expressions, named) in [
        (serde_json::json!([{"tproxy":{"port":8080}}]), "tproxy"),
        (
            serde_json::json!([
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":18080}},
                {"queue":{"num":1,"flags":"bypass"}}
            ]),
            "queue",
        ),
        (
            serde_json::json!([{"xt":{"type":"target","name":"TPROXY"}}]),
            "TPROXY",
        ),
        (
            serde_json::json!([{"xt":{"type":"target","name":"NFQUEUE"}}]),
            "NFQUEUE",
        ),
        // Nested in a verdict map entry.
        (
            serde_json::json!([{"vmap":{"key":{"meta":{"key":"mark"}},"data":{"set":[[1,{"queue":{"num":2}}]]}}}]),
            "queue",
        ),
    ] {
        let foreign = ruleset("mangle", "ip", expressions.clone());
        let error = refuse_forward_bypass_chains(&plan, &foreign).unwrap_err();
        let message = backend_message(&error);
        assert!(message.contains(named), "{message}");
        assert!(message.contains("table mangle chain pre"), "{message}");
        assert!(message.contains("FORWARD Apply refused"), "{message}");
        // INPUT-only plans are not affected.
        refuse_forward_bypass_chains(&input_only, &foreign).unwrap();
    }
    // Ordinary foreign rules, and ManyFW's own table, do not refuse.
    refuse_forward_bypass_chains(
        &plan,
        &ruleset(
            "mangle",
            "ip",
            serde_json::json!([{"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]),
        ),
    )
    .unwrap();
    refuse_forward_bypass_chains(
        &plan,
        &ruleset(TABLE, "inet", serde_json::json!([{"queue":{"num":1}}])),
    )
    .unwrap();
}

#[test]
fn forward_apply_refuses_legacy_rules_that_divert_traffic() {
    let plan = forward_target_plan();
    let input_only = interrupted_fixture().0;
    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: vec!["iptables-legacy/mangle PREROUTING TPROXY".into()],
    };
    let error = refuse_legacy_forward_diversion(&plan, &legacy).unwrap_err();
    let message = backend_message(&error);
    assert!(
        message.contains("iptables-legacy/mangle PREROUTING TPROXY"),
        "{message}"
    );
    assert!(message.contains("FORWARD Apply refused"), "{message}");
    refuse_legacy_forward_diversion(&input_only, &legacy).unwrap();
    refuse_legacy_forward_diversion(&plan, &no_legacy()).unwrap();
}

fn managed_default_deny_plan() -> TransactionPlan {
    let (mut plan, _, _) = interrupted_fixture();
    let default = plan
        .operations
        .iter_mut()
        .find_map(|operation| operation.planned_operation.as_mut())
        .unwrap();
    let PlanOperation::SetManagedDefault { action, .. } = default else {
        panic!("fixture starts with managed default");
    };
    *action = Action::Deny;
    plan.operations.push(manyfw_core::transaction::Operation {
        resource: "owned".into(),
        description: "IPv6 default".into(),
        planned_operation: Some(PlanOperation::SetManagedDefault {
            action: Action::Deny,
            path: manyfw_core::backend::PacketPath::Input,
            family: AddressFamily::Ipv6,
            managed_resource: Some("owned".into()),
        }),
    });
    plan
}

fn managed_default_deny_document(plan: &TransactionPlan) -> serde_json::Value {
    serde_json::from_str(&build_apply_document(plan, None).unwrap()).unwrap()
}

fn managed_default_deny_rules(value: &serde_json::Value) -> Vec<&serde_json::Value> {
    value["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|command| command["add"].get("rule"))
        .collect::<Vec<_>>()
}

fn observed_established_expression() -> serde_json::Value {
    serde_json::json!([
        {"match":{
            "op":"==",
            "left":{"ct":{"key":"state"}},
            "right":{"set":["established","related"]}
        }},
        {"accept":null}
    ])
}

fn observed_icmpv6_expression() -> serde_json::Value {
    serde_json::json!([
        {"match":{
            "op":"==",
            "left":{"payload":{"protocol":"icmpv6","field":"type"}},
            "right":{"set":[
                "nd-router-solicit",
                "nd-router-advert",
                "nd-neighbor-solicit",
                "nd-neighbor-advert"
            ]}
        }},
        {"accept":null}
    ])
}

#[test]
fn managed_default_deny_exceptions_precede_family_drops() {
    let plan = managed_default_deny_plan();
    let value = managed_default_deny_document(&plan);
    let rules = managed_default_deny_rules(&value);
    assert_eq!(rules.len(), 7);
    assert!(
        rules[0]["comment"]
            .as_str()
            .unwrap()
            .starts_with("manyfw-rule-v1-")
    );
    assert_eq!(
        rules[1]["comment"],
        "manyfw-exception-v1-established-related"
    );
    assert_eq!(rules[1]["expr"][0]["match"]["left"]["ct"]["key"], "state");
    assert_eq!(
        rules[1]["expr"][0]["match"]["right"]["set"][0],
        "established"
    );
    assert_eq!(rules[1]["expr"][0]["match"]["right"]["set"][1], "related");
    assert_eq!(rules[1]["expr"][1]["accept"], serde_json::Value::Null);
    assert_eq!(rules[2]["comment"], "manyfw-exception-v1-loopback");
    assert_eq!(rules[2]["expr"][0]["match"]["right"], "lo");
    assert_eq!(rules[2]["expr"][1]["accept"], serde_json::Value::Null);
    assert_eq!(rules[3]["comment"], "manyfw-exception-v1-icmpv6-control");
    assert_eq!(
        rules[3]["expr"][1]["match"]["right"]["set"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(rules[3]["expr"][2]["accept"].is_null());
    // The DHCPv6 client accept follows the ICMPv6 control: a server's reply
    // from a link-local address, nothing else.
    assert_eq!(rules[4]["comment"], "manyfw-exception-v1-dhcpv6-client");
    assert_eq!(
        rules[4]["expr"],
        serde_json::json!([
            {"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},
                "right":{"prefix":{"addr":"fe80::","len":10}}}},
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"sport"}},"right":547}},
            {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":546}},
            {"accept":null}
        ])
    );
    assert!(
        rules[5]["comment"]
            .as_str()
            .unwrap()
            .starts_with("manyfw-default-v1-")
    );
    assert!(
        rules[6]["comment"]
            .as_str()
            .unwrap()
            .starts_with("manyfw-default-v1-")
    );
}

#[test]
fn managed_default_deny_exception_comments_are_expected_owned_comments() {
    let plan = managed_default_deny_plan();
    let expected = expected_owned_comments(&plan);
    assert!(expected.contains("manyfw-exception-v1-established-related"));
    assert!(expected.contains("manyfw-exception-v1-loopback"));
    assert!(expected.contains("manyfw-exception-v1-icmpv6-control"));
    assert!(expected.contains("manyfw-exception-v1-dhcpv6-client"));
    assert_eq!(expected.len(), 7);
}

#[test]
fn established_related_expression_verification_rejects_weakened_set() {
    let observed_established = observed_established_expression();
    assert!(verified_established_related_expression(
        &observed_established
    ));
    let mut weakened_established = observed_established.clone();
    weakened_established[0]["match"]["right"]["set"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(!verified_established_related_expression(
        &weakened_established
    ));
}

#[test]
fn icmpv6_control_expression_verification_rejects_weakened_set() {
    let observed_icmpv6 = observed_icmpv6_expression();
    assert!(verified_icmpv6_control_expression(&observed_icmpv6));
    let mut weakened = observed_icmpv6;
    weakened[0]["match"]["right"]["set"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(!verified_icmpv6_control_expression(&weakened));
}

/// The DHCPv6 client accept is exactly a link-local server's reply: another
/// source prefix, another port, another verdict or an extra match is not it.
#[test]
fn dhcpv6_client_expression_verification_rejects_every_widening() {
    let emitted = super::default_deny_exception_rules(true)
        .into_iter()
        .find(|(comment, _)| *comment == "manyfw-exception-v1-dhcpv6-client")
        .unwrap()
        .1;
    assert!(super::verified_dhcpv6_client_expression(&emitted));
    let mut cases = Vec::new();
    for (label, edit) in [
        ("any source", (0, serde_json::json!(null))),
        (
            "a wider prefix",
            (0, serde_json::json!({"prefix":{"addr":"fe00::","len":7}})),
        ),
        (
            "the global prefix",
            (0, serde_json::json!({"prefix":{"addr":"2000::","len":3}})),
        ),
        ("another source port", (1, serde_json::json!(53))),
        ("another destination port", (2, serde_json::json!(22))),
    ] {
        let mut changed = emitted.clone();
        if label == "any source" {
            changed.as_array_mut().unwrap().remove(0);
        } else {
            changed[edit.0]["match"]["right"] = edit.1;
        }
        cases.push((label, changed));
    }
    let mut dropped = emitted.clone();
    dropped[3] = serde_json::json!({"drop":null});
    cases.push(("a drop", dropped));
    let mut extra = emitted.clone();
    extra.as_array_mut().unwrap().insert(
        3,
        serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}}),
    );
    cases.push(("an extra match", extra));
    let mut tcp = emitted.clone();
    tcp[1]["match"]["left"]["payload"]["protocol"] = serde_json::json!("tcp");
    cases.push(("tcp", tcp));
    for (label, case) in cases {
        assert!(!super::verified_dhcpv6_client_expression(&case), "{label}");
    }
}

#[test]
fn interrupted_plan_verification_accepts_verified_exceptions_and_rejects_altered_default() {
    let plan = managed_default_deny_plan();
    let value = managed_default_deny_document(&plan);
    let rules = managed_default_deny_rules(&value);
    let mut listed_state = serde_json::json!({"nftables":[
        {"table":{"family":"inet","name":TABLE,"comment":TABLE_MARKER}},
        {"chain":{"family":"inet","table":TABLE,"name":"input","type":"filter","hook":"input","prio":CHAIN_PRIORITY,"policy":"accept"}}
    ]});
    listed_state["nftables"].as_array_mut().unwrap().extend(
        rules
            .iter()
            .map(|rule| serde_json::json!({"rule":(*rule).clone()})),
    );
    let observed_established = observed_established_expression();
    listed_state["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["rule"]["comment"] == "manyfw-exception-v1-established-related")
        .unwrap()["rule"]["expr"] = observed_established;
    let observed_icmpv6 = observed_icmpv6_expression();
    listed_state["nftables"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["rule"]["comment"] == "manyfw-exception-v1-icmpv6-control")
        .unwrap()["rule"]["expr"] = observed_icmpv6.clone();
    NftBackend::verify_interrupted_plan(&plan, &listed_state).unwrap();
    let mut altered = listed_state;
    altered["nftables"][4]["rule"]["expr"][1] = serde_json::json!({"drop":null});
    assert_eq!(
        NftBackend::verify_interrupted_plan(&plan, &altered),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn checkpoint_integrity_binds_the_exact_change_artifact() {
    let (plan, _, _) = interrupted_fixture();
    let artifact = ChangeArtifact {
        format: "nftables-json".into(),
        version: 1,
        document: build_apply_document(&plan, None).unwrap(),
    };
    let binding = format!("change-artifact-v1:{}", fingerprint(&artifact.document));
    let checkpoint = Checkpoint::new(
        BTreeMap::new(),
        BTreeSet::from([binding]),
        plan.ownership_fingerprint.clone(),
    );
    verify_change_artifact_binding(&checkpoint, &plan, &artifact).unwrap();

    let mut substituted = artifact.clone();
    substituted.document.push(' ');
    assert_eq!(
        verify_change_artifact_binding(&checkpoint, &plan, &substituted),
        Err(TransactionError::CorruptCheckpoint)
    );
    let mut tampered = checkpoint;
    tampered
        .foreign_resources
        .insert("change-artifact-v1:substituted".into());
    assert_eq!(
        verify_change_artifact_binding(&tampered, &plan, &artifact),
        Err(TransactionError::CorruptCheckpoint)
    );
}

#[test]
fn recovery_storage_directory_rejects_symlinks_and_enforces_root_private_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("manyfw-storage-dir-{}-{nonce}", std::process::id()));
    let expected_uid = unsafe { libc::geteuid() };
    NftBackend::prepare_recovery_storage_at(&root, expected_uid).unwrap();
    for path in [&root, &root.join("arm"), &root.join("transactions")] {
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(std::fs::metadata(path).unwrap().uid(), expected_uid);
    }

    std::fs::remove_dir_all(root.join("arm")).unwrap();
    let outside = root.join("outside");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, root.join("arm")).unwrap();
    assert!(matches!(
        NftBackend::prepare_recovery_storage_at(&root, expected_uid),
        Err(TransactionError::Store(_))
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_supervisor_selection_accepts_systemd_or_openrc_and_fails_closed() {
    assert_eq!(
        select_recovery_supervisor(true, false),
        Some(RecoverySupervisor::Systemd)
    );
    assert_eq!(
        select_recovery_supervisor(false, true),
        Some(RecoverySupervisor::OpenRc)
    );
    assert_eq!(select_recovery_supervisor(false, false), None);
    // On hybrid or containerized systems, prefer the actively mounted
    // systemd runtime; readiness still independently checks enabled+active.
    assert_eq!(
        select_recovery_supervisor(true, true),
        Some(RecoverySupervisor::Systemd)
    );
}

#[test]
fn reboot_restore_creates_checkpoint_marker_in_the_exclusive_declaration() {
    let saved = saved_table(vec![
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}}),
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":65434}}),
        serde_json::json!({"drop":null}),
    ]);
    let restore: serde_json::Value =
        serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
    assert_eq!(
        restore["nftables"][0]["create"]["table"]["comment"],
        TABLE_MARKER
    );
    assert_eq!(restore["nftables"][1]["add"]["chain"]["name"], "input");
    assert_eq!(
        restore["nftables"][2]["add"]["rule"]["expr"][2]["drop"],
        serde_json::Value::Null
    );
    let mut invalid: serde_json::Value = serde_json::from_str(&saved).unwrap();
    invalid["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"flush":{"ruleset":null}}));
    assert!(matches!(
        reboot_restore_script(&invalid.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    ));
}

#[test]
fn reboot_restore_explicitly_creates_chain_even_for_ruleless_checkpoint() {
    let saved = serde_json::json!({"nftables":[
            {"table":{"family":"inet","name":TABLE,"comment":TABLE_MARKER}},
            {"chain":{"family":"inet","table":TABLE,"name":"input","type":"filter","hook":"input","prio":CHAIN_PRIORITY,"policy":"accept"}}
        ]}).to_string();
    let restore: serde_json::Value =
        serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
    assert_eq!(restore["nftables"].as_array().unwrap().len(), 2);
    assert!(restore["nftables"][0].get("create").is_some());
    assert!(restore["nftables"][1].get("add").is_some());
}

#[test]
fn reboot_checkpoint_accepts_only_exact_default_deny_exception_rules() {
    let mut saved: serde_json::Value = serde_json::from_str(&saved_table(
        default_deny_exception_rules(true)[0]
            .1
            .as_array()
            .unwrap()
            .clone(),
    ))
    .unwrap();
    saved["nftables"][3]["rule"]["comment"] = "manyfw-exception-v1-established-related".into();
    assert!(validate_reboot_checkpoint_json(&saved.to_string()).is_ok());

    saved["nftables"][3]["rule"]["expr"] = serde_json::json!([
        {"match":{
            "op":"==",
            "left":{"ct":{"key":"state"}},
            "right":{"set":["established","related"]}
        }},
        {"accept":null}
    ]);
    assert!(validate_reboot_checkpoint_json(&saved.to_string()).is_ok());
    saved["nftables"][3]["rule"]["expr"][0]["match"]["right"]["set"][0] = "invalid".into();
    assert_eq!(
        validate_reboot_checkpoint_json(&saved.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
    saved["nftables"][3]["rule"]["comment"] = "manyfw-exception-v1-unknown".into();
    assert_eq!(
        validate_reboot_checkpoint_json(&saved.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
}

#[test]
fn reboot_checkpoint_accepts_nft_normalized_icmpv6_exception_and_rejects_broadening() {
    let expression = vec![
        serde_json::json!({"match":{
            "op":"==",
            "left":{"payload":{"protocol":"icmpv6","field":"type"}},
            "right":{"set":[
                "nd-router-solicit",
                "nd-router-advert",
                "nd-neighbor-solicit",
                "nd-neighbor-advert"
            ]}
        }}),
        serde_json::json!({"accept":null}),
    ];
    let mut saved: serde_json::Value = serde_json::from_str(&saved_table(expression)).unwrap();
    saved["nftables"][3]["rule"]["comment"] = "manyfw-exception-v1-icmpv6-control".into();
    assert!(validate_reboot_checkpoint_json(&saved.to_string()).is_ok());
    saved["nftables"][3]["rule"]["expr"][0]["match"]["right"]["set"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(
        validate_reboot_checkpoint_json(&saved.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
}

#[test]
fn reboot_checkpoint_accepts_the_dhcpv6_exception_only_as_emitted() {
    let emitted = super::default_deny_exception_rules(true)
        .into_iter()
        .find(|(comment, _)| *comment == "manyfw-exception-v1-dhcpv6-client")
        .unwrap()
        .1;
    let mut saved: serde_json::Value =
        serde_json::from_str(&saved_table(emitted.as_array().unwrap().clone())).unwrap();
    saved["nftables"][3]["rule"]["comment"] = "manyfw-exception-v1-dhcpv6-client".into();
    assert!(validate_reboot_checkpoint_json(&saved.to_string()).is_ok());
    // Any source, a wider prefix, or another port is not the exception.
    for (label, edit) in [
        ("another source port", (1, serde_json::json!(53))),
        ("another destination port", (2, serde_json::json!(22))),
        (
            "a wider prefix",
            (0, serde_json::json!({"prefix":{"addr":"fe00::","len":7}})),
        ),
    ] {
        let mut widened = saved.clone();
        widened["nftables"][3]["rule"]["expr"][edit.0]["match"]["right"] = edit.1;
        assert_eq!(
            validate_reboot_checkpoint_json(&widened.to_string()),
            Err(TransactionError::CorruptCheckpoint),
            "{label}"
        );
    }
}

#[test]
fn reboot_checkpoint_rejects_default_drop_before_exceptions() {
    let expression = vec![
        serde_json::json!({"match":{
            "op":"==",
            "left":{"meta":{"key":"iifname"}},
            "right":"lo"
        }}),
        serde_json::json!({"accept":null}),
    ];
    let mut saved: serde_json::Value = serde_json::from_str(&saved_table(expression)).unwrap();
    saved["nftables"][3]["rule"]["comment"] = "manyfw-exception-v1-loopback".into();
    let default = serde_json::json!({"rule":{
        "family":"inet",
        "table":TABLE,
        "chain":"input",
        "comment":format!("manyfw-default-v1-{}", "a".repeat(64)),
        "expr":[
            {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}},
            {"drop":null}
        ]
    }});
    saved["nftables"].as_array_mut().unwrap().insert(3, default);
    assert_eq!(
        validate_reboot_checkpoint_json(&saved.to_string()),
        Err(TransactionError::CorruptCheckpoint)
    );
}

#[test]
fn reboot_checkpoint_json_is_strictly_scoped() {
    let valid_expr = vec![
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}}),
        serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":12345}}),
        serde_json::json!({"drop":null}),
    ];
    let saved = saved_table(valid_expr);
    assert!(validate_reboot_checkpoint_json(&saved).is_ok());
    let mut subnet_set: serde_json::Value = serde_json::from_str(&saved).unwrap();
    subnet_set["nftables"][3]["rule"]["expr"][0]["match"]["right"] =
        serde_json::json!({"set":["127.0.0.1",{"prefix":{"addr":"192.0.2.0","len":24}}]});
    assert!(validate_reboot_checkpoint_json(&subnet_set.to_string()).is_ok());
    let mutations: [fn(&mut serde_json::Value); 6] = [
        |value: &mut serde_json::Value| value["nftables"][1]["table"]["name"] = "foreign".into(),
        |value: &mut serde_json::Value| value["nftables"][2]["chain"]["policy"] = "drop".into(),
        |value: &mut serde_json::Value| {
            value["nftables"][3]["rule"]["expr"][0] =
                serde_json::json!({"jump":{"target":"foreign"}})
        },
        |value: &mut serde_json::Value| {
            value["nftables"][3]["rule"]["expr"][2] = serde_json::json!({"flush":{"ruleset":null}})
        },
        |value: &mut serde_json::Value| {
            value["nftables"][3]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] =
                "ip6".into()
        },
        |value: &mut serde_json::Value| {
            value["nftables"][3]["rule"]["expr"][0]["match"]["left"]["payload"]["field"] =
                "dport".into()
        },
    ];
    for mutate in mutations {
        let mut bad: serde_json::Value = serde_json::from_str(&saved).unwrap();
        mutate(&mut bad);
        assert!(matches!(
            validate_reboot_checkpoint_json(&bad.to_string()),
            Err(TransactionError::CorruptCheckpoint)
        ));
    }
}

#[test]
fn reboot_authorization_requires_intact_bound_record_and_changed_boot() {
    use manyfw_core::transaction::{ConfirmationDeadline, TransactionState};
    let saved = serde_json::json!({"nftables":[
            {"table":{"family":"inet","name":TABLE,"comment":TABLE_MARKER}},
            {"chain":{"family":"inet","table":TABLE,"name":"input","type":"filter","hook":"input","prio":CHAIN_PRIORITY,"policy":"accept"}}
        ]}).to_string();
    let checkpoint = Checkpoint::new(
        BTreeMap::from([("inet manyfw".into(), saved.clone())]),
        BTreeSet::new(),
        "before".into(),
    );
    let record = TransactionRecord {
        plan: TransactionPlan {
            transaction_id: "mfw-test".into(),
            ownership_domain: "domain".into(),
            operations: vec![],
            preconditions: vec![],
            ownership_fingerprint: "before".into(),
            deadline_seconds: 60,
        },
        checkpoint: Some(checkpoint.clone()),
        state: TransactionState::Rollback,
        confirmed_deadline: Some(ConfirmationDeadline {
            boot_id: "old".into(),
            wall_clock_deadline_seconds: 100,
            monotonic_deadline_seconds: 60,
        }),
        confirmation_token_hash: None,
        post_apply_fingerprint: Some("after".into()),
        progress: vec![],
        diagnostics: vec![],
    };
    let arm = serde_json::json!({"transaction_id":"mfw-test", "ownership_domain":"domain", "checkpoint_digest":checkpoint.integrity, "deadline_seconds":60, "deadline_wall":100, "boot_id":"old"});
    assert_eq!(
        authorized_reboot_script(&record, &arm, "new").unwrap(),
        Some(saved.as_str())
    );
    assert!(
        authorized_reboot_script(&record, &arm, "old")
            .unwrap()
            .is_none()
    );
    assert!(
        authorized_reboot_script(&record, &arm, "")
            .unwrap()
            .is_none()
    );
    for field in [
        "transaction_id",
        "ownership_domain",
        "checkpoint_digest",
        "deadline_seconds",
        "deadline_wall",
        "boot_id",
    ] {
        let mut bad = arm.clone();
        bad[field] = serde_json::Value::Null;
        assert!(
            authorized_reboot_script(&record, &bad, "new").is_err(),
            "{field}"
        );
    }
    let mut corrupt = record.clone();
    corrupt
        .checkpoint
        .as_mut()
        .unwrap()
        .owned_resources
        .insert("inet foreign".into(), saved.clone());
    assert!(matches!(
        authorized_reboot_script(&corrupt, &arm, "new"),
        Err(TransactionError::OwnershipChanged)
    ));
    let mut unbound = record.clone();
    unbound.plan.ownership_fingerprint = "other".into();
    assert!(matches!(
        authorized_reboot_script(&unbound, &arm, "new"),
        Err(TransactionError::OwnershipChanged)
    ));
    let mut missing = record.clone();
    missing.confirmed_deadline = None;
    assert!(
        authorized_reboot_script(&missing, &arm, "new")
            .unwrap()
            .is_none()
    );
}

#[test]
fn reboot_restore_requires_compatible_current_foreign_input_hook() {
    assert!(!compatible_input_hook(&serde_json::json!({"nftables":[]})).unwrap());
    assert!(matches!(
        compatible_input_hook(&serde_json::json!({})),
        Err(TransactionError::Backend(_))
    ));
    let flowtable = compatible_input_hook(&serde_json::json!({"nftables":[{"flowtable":{
        "family":"inet", "table":"foreign", "name":"ft", "hook":"ingress"
    }}]}))
    .unwrap_err();
    assert!(backend_message(&flowtable).contains("flowtable/offload"));
    for family in ["ip", "ip6", "inet"] {
        for policy in ["accept", "drop"] {
            assert!(
                !compatible_input_hook(&serde_json::json!({"nftables":[{"chain":{
                    "family":family,"table":"foreign","name":"input","hook":"input",
                    "type":"filter","prio":0,"policy":policy
                }}]}))
                .unwrap()
            );
        }
    }
    for family in ["ip", "ip6", "inet", "unknown"] {
        assert!(matches!(
            compatible_input_hook(&serde_json::json!({"nftables":[{"chain":{
                "family":family, "table":"foreign", "name":"input", "hook":"input"
            }}]})),
            Err(TransactionError::Backend(_))
        ));
    }
    // Independently reconstructed foreign forwarding/NAT state is not
    // restored or required to equal the pre-reboot whole-ruleset snapshot.
    assert!(
        !compatible_input_hook(&serde_json::json!({"nftables":[{"chain":{
            "family":"ip", "table":"docker", "name":"forward", "hook":"forward"
        }}]}))
        .unwrap()
    );
}

#[test]
fn exact_interfaces_are_safe_checkpoint_tokens() {
    for name in ["lo", "eth0", "tailscale0", "enp0s1.42", "veth-test"] {
        assert!(valid_interface_name(name));
        let saved = saved_table(vec![
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}}),
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":name}}),
            serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":12345}}),
            serde_json::json!({"drop":null}),
        ]);
        assert!(validate_reboot_checkpoint_json(&saved).is_ok());
        let restored: serde_json::Value =
            serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
        assert_eq!(
            restored["nftables"][2]["add"]["rule"]["expr"][1]["match"]["right"],
            name
        );
    }
    for name in [
        "",
        "*",
        "eth+",
        "a b",
        "a\";drop",
        "abcdefghijklmnop",
        "a\\b",
        "a\nb",
    ] {
        assert!(!valid_interface_name(name));
    }
}

#[test]
fn reboot_batch_guard_refuses_present_tables_and_foreign_input_changes() {
    let empty = serde_json::json!({"nftables":[]});
    assert!(absent_reboot_fingerprint(empty.clone()).is_ok());
    let present = serde_json::json!({"nftables":[{"table":{
        "family":"inet", "name":"manyfw", "comment":"divergent"
    }}]});
    assert!(matches!(
        absent_reboot_fingerprint(present),
        Err(TransactionError::OwnershipChanged)
    ));
    let foreign = serde_json::json!({"nftables":[{"chain":{
        "family":"inet", "table":"foreign", "hook":"input"
    }}]});
    assert!(matches!(
        absent_reboot_fingerprint(foreign),
        Err(TransactionError::Backend(_))
    ));
    let rebuilt = serde_json::json!({"nftables":[{"table":{
        "family":"ip", "name":"foreign"
    }}]});
    assert_ne!(
        absent_reboot_fingerprint(empty).unwrap(),
        absent_reboot_fingerprint(rebuilt).unwrap()
    );
}

#[test]
fn recovery_arm_paths_reject_non_component_transaction_ids() {
    let directory = std::path::Path::new("/tmp/manyfw-arm-test");
    assert_eq!(
        recovery_arm_path(directory, "mfw-0123"),
        Some(directory.join("mfw-0123.json"))
    );
    assert!(recovery_arm_path(directory, "../outside").is_none());
    assert!(recovery_arm_path(directory, "").is_none());
}

#[test]
fn missing_owned_table_is_restored_when_checkpoint_was_empty() {
    let empty = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "baseline".into());
    assert!(checkpoint_is_restored(&empty, false));
    assert!(!checkpoint_is_restored(&empty, true));

    let populated = Checkpoint::new(
        BTreeMap::from([("inet manyfw".into(), "saved table".into())]),
        BTreeSet::new(),
        "baseline".into(),
    );
    assert!(!checkpoint_is_restored(&populated, false));
}

#[test]
fn owned_table_json_rejects_unowned_objects_and_wrong_priority() {
    let valid = serde_json::json!({
        "nftables": [
            {"metainfo":{"version":"1"}},
            {"table":{"family":"inet","name":"manyfw","comment":"manyfw-owner-v1"}},
            {"chain":{"family":"inet","table":"manyfw","name":"input","type":"filter","hook":"input","prio":-300,"policy":"accept"}},
            {"rule":{"family":"inet","table":"manyfw","chain":"input","comment":"manyfw-rule-v1-a"}}
        ]
    });
    assert!(verify_owned_table_json(&valid).is_ok());
    for (field, value) in [("policy", "drop"), ("type", "route"), ("dev", "eth0")] {
        let mut changed = valid.clone();
        changed["nftables"][2]["chain"][field] = serde_json::json!(value);
        assert_eq!(
            verify_owned_table_json(&changed),
            Err(TransactionError::OwnershipChanged)
        );
    }
    let mut wrong_priority = valid.clone();
    wrong_priority["nftables"][2]["chain"]["prio"] = serde_json::json!(0);
    assert_eq!(
        verify_owned_table_json(&wrong_priority),
        Err(TransactionError::OwnershipChanged)
    );
    let mut foreign_object = valid;
    foreign_object["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"set":{"family":"inet","table":"manyfw","name":"foreign"}}));
    assert_eq!(
        verify_owned_table_json(&foreign_object),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn interrupted_rollback_refuses_chain_policy_change_without_mutation() {
    let (plan, checkpoint, mut state) = interrupted_fixture();
    state["nftables"][1]["chain"]["policy"] = serde_json::json!("drop");
    let mutations = std::cell::Cell::new(0);
    let result = guarded_interrupted_rollback(&plan, &checkpoint, &state, || {
        mutations.set(mutations.get() + 1);
        Ok(())
    });
    assert_eq!(result, Err(TransactionError::OwnershipChanged));
    assert_eq!(mutations.get(), 0);
}

#[test]
fn exact_interface_verification_refuses_changed_expression() {
    for protocol in [
        Protocol::Tcp,
        Protocol::Udp,
        Protocol::Icmp,
        Protocol::Icmpv6,
    ] {
        for action in [Action::Allow, Action::Deny, Action::Reject] {
            let (mut plan, _, mut state) = interrupted_fixture();
            let typed = plan
                .operations
                .iter_mut()
                .find_map(|operation| match operation.planned_operation.as_mut() {
                    Some(typed @ PlanOperation::EnsureRule { .. }) => Some(typed),
                    _ => None,
                })
                .unwrap();
            if let PlanOperation::EnsureRule {
                source_interfaces,
                protocol: proto,
                action: verdict,
                ports,
                family,
                source_subnets,
                ..
            } = typed
            {
                *source_interfaces =
                    vec![manyfw_core::InterfaceSelector::Exact("tailscale0".into())];
                *proto = protocol;
                *verdict = action;
                if matches!(protocol, Protocol::Icmp | Protocol::Icmpv6) {
                    *ports = PortScope::NotApplicable;
                }
                if protocol == Protocol::Icmpv6 {
                    *family = AddressFamily::Ipv6;
                    **source_subnets = vec!["::1/128".parse().unwrap()];
                }
            }
            state["nftables"][2]["rule"]["expr"] = expected_rule_expression(typed).unwrap();
            state["nftables"][2]["rule"]["comment"] = serde_json::json!(format!(
                "manyfw-rule-v1-{}",
                fingerprint(&serde_json::to_string(typed).unwrap())
            ));
            NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
            state["nftables"][2]["rule"]["expr"][1]["match"]["right"] = serde_json::json!("eth0");
            assert_eq!(
                NftBackend::verify_interrupted_plan(&plan, &state),
                Err(TransactionError::OwnershipChanged)
            );
        }
    }
}

#[test]
fn exact_verification_refuses_reordered_rules() {
    let (mut plan, _, mut state) = interrupted_fixture();
    let mut second = plan
        .operations
        .iter()
        .find(|operation| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::EnsureRule { .. })
            )
        })
        .unwrap()
        .clone();
    if let Some(PlanOperation::EnsureRule { action, .. }) = second.planned_operation.as_mut() {
        *action = Action::Allow;
    }
    let typed = second.planned_operation.as_ref().unwrap();
    let mut rule = state["nftables"][2].clone();
    rule["rule"]["comment"] = serde_json::json!(format!(
        "manyfw-rule-v1-{}",
        fingerprint(&serde_json::to_string(typed).unwrap())
    ));
    rule["rule"]["expr"] = expected_rule_expression(typed).unwrap();
    state["nftables"].as_array_mut().unwrap().push(rule);
    plan.operations.push(second);
    NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
    state["nftables"].as_array_mut().unwrap().swap(2, 3);
    assert_eq!(
        NftBackend::verify_interrupted_plan(&plan, &state),
        Err(TransactionError::OwnershipChanged)
    );
}

#[test]
fn any_transport_ports_keep_protocol_and_refuse_broadening() {
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert!(valid_protocol_ports(protocol, &PortScope::Any, family));
            assert!(!valid_protocol_ports(
                protocol,
                &PortScope::NotApplicable,
                family
            ));
            let proto = if protocol == Protocol::Tcp {
                "tcp"
            } else {
                "udp"
            };
            assert_eq!(
                nft_transport(protocol, &PortScope::Any).unwrap(),
                format!("meta l4proto {proto}")
            );
            let (mut plan, _, mut state) = interrupted_fixture();
            let typed = plan
                .operations
                .iter_mut()
                .find_map(|operation| match operation.planned_operation.as_mut() {
                    Some(typed @ PlanOperation::EnsureRule { .. }) => Some(typed),
                    _ => None,
                })
                .unwrap();
            if let PlanOperation::EnsureRule {
                protocol: actual_protocol,
                ports,
                family: actual_family,
                source_subnets,
                ..
            } = typed
            {
                *actual_protocol = protocol;
                *ports = PortScope::Any;
                *actual_family = family;
                if family == AddressFamily::Ipv6 {
                    **source_subnets = vec!["::1/128".parse().unwrap()];
                }
            }
            state["nftables"][2]["rule"]["expr"] = expected_rule_expression(typed).unwrap();
            state["nftables"][2]["rule"]["comment"] = serde_json::json!(format!(
                "manyfw-rule-v1-{}",
                fingerprint(&serde_json::to_string(typed).unwrap())
            ));
            NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
            let exact = state.clone();
            state["nftables"][2]["rule"]["expr"][1] = serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":proto,"field":"dport"}},"right":65434}});
            assert_eq!(
                NftBackend::verify_interrupted_plan(&plan, &state),
                Err(TransactionError::OwnershipChanged)
            );
            state = exact;
            state["nftables"][2]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .remove(1);
            assert_eq!(
                NftBackend::verify_interrupted_plan(&plan, &state),
                Err(TransactionError::OwnershipChanged)
            );
        }
    }
}

#[test]
fn checkpoint_restores_any_ports_without_losing_protocol() {
    for (family, protocol) in [("ipv4", "tcp"), ("ipv6", "udp")] {
        let saved = saved_table(vec![
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":family}}),
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}}),
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":protocol}}),
            serde_json::json!({"drop":null}),
        ]);
        let restore: serde_json::Value =
            serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
        let serialized = restore.to_string();
        assert!(serialized.contains("\"key\":\"l4proto\""));
        assert!(serialized.contains(protocol));
        assert!(!serialized.contains("dport"));
    }
}

#[test]
fn reject_json_matches_actual_nft_1_0_9_kvm_listings() {
    // Captured in the verified disposable KVM mfw-reject diagnostic run,
    // Linux 6.8.0-147, nftables 1.0.9; expressions are not helper-generated.
    let cases = [
        (
            Protocol::Tcp,
            AddressFamily::Ipv4,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.2"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":65434}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]"#,
        ),
        (
            Protocol::Udp,
            AddressFamily::Ipv4,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.2"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":65434}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]"#,
        ),
        (
            Protocol::Icmp,
            AddressFamily::Ipv4,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.2"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"protocol"}},"right":"icmp"}},{"reject":{"type":"icmp","expr":"port-unreachable"}}]"#,
        ),
        (
            Protocol::Tcp,
            AddressFamily::Ipv6,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"fd24::2"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":65434}},{"reject":{"type":"icmpv6","expr":"port-unreachable"}}]"#,
        ),
        (
            Protocol::Udp,
            AddressFamily::Ipv6,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"fd24::2"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":65434}},{"reject":{"type":"icmpv6","expr":"port-unreachable"}}]"#,
        ),
        (
            Protocol::Icmpv6,
            AddressFamily::Ipv6,
            r#"[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"fd24::2"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}},{"reject":{"type":"icmpv6","expr":"port-unreachable"}}]"#,
        ),
    ];
    for (protocol, family, observed) in cases {
        let (mut plan, _, mut state) = interrupted_fixture();
        let typed = plan
            .operations
            .iter_mut()
            .find_map(|operation| match operation.planned_operation.as_mut() {
                Some(typed @ PlanOperation::EnsureRule { .. }) => Some(typed),
                _ => None,
            })
            .unwrap();
        if let PlanOperation::EnsureRule {
            protocol: p,
            family: f,
            action,
            source_subnets,
            ports,
            ..
        } = typed
        {
            *p = protocol;
            *f = family;
            *action = Action::Reject;
            **source_subnets = vec![
                if family == AddressFamily::Ipv4 {
                    "192.0.2.2/32"
                } else {
                    "fd24::2/128"
                }
                .parse()
                .unwrap(),
            ];
            *ports = if matches!(protocol, Protocol::Tcp | Protocol::Udp) {
                PortScope::Specific(vec![manyfw_core::PortRange {
                    start: 65434,
                    end: 65434,
                }])
            } else {
                PortScope::NotApplicable
            };
        }
        state["nftables"][2]["rule"]["comment"] = serde_json::json!(format!(
            "manyfw-rule-v1-{}",
            fingerprint(&serde_json::to_string(typed).unwrap())
        ));
        state["nftables"][2]["rule"]["expr"] = serde_json::from_str(observed).unwrap();
        NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
        state["nftables"][2]["rule"]["expr"][2]["reject"]["expr"] =
            serde_json::json!("admin-prohibited");
        assert_eq!(
            NftBackend::verify_interrupted_plan(&plan, &state),
            Err(TransactionError::OwnershipChanged)
        );
    }
}

#[test]
fn checkpoint_accepts_only_captured_reject_code_forms() {
    for (addr, source, reject_type) in [("ip", "192.0.2.2", "icmp"), ("ip6", "fd24::2", "icmpv6")] {
        let saved = saved_table(vec![
            serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":addr,"field":"saddr"}},"right":source}}),
            serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":65434}}),
            serde_json::json!({"reject":{"type":reject_type,"expr":"port-unreachable"}}),
        ]);
        let restore: serde_json::Value =
            serde_json::from_str(&reboot_restore_script(&saved).unwrap()).unwrap();
        assert_eq!(
            restore["nftables"][2]["add"]["rule"]["expr"][2]["reject"]["type"],
            reject_type
        );
        for invalid in ["admin-prohibited", "port-unreachable; flush ruleset"] {
            let mut bad: serde_json::Value = serde_json::from_str(&saved).unwrap();
            bad["nftables"][3]["rule"]["expr"][2]["reject"]["expr"] = invalid.into();
            assert!(matches!(
                validate_reboot_checkpoint_json(&bad.to_string()),
                Err(TransactionError::CorruptCheckpoint)
            ));
        }
    }
}

#[test]
fn interface_only_reject_matches_captured_family_elision() {
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let (mut plan, _, mut state) = interrupted_fixture();
        let typed = plan
            .operations
            .iter_mut()
            .find_map(|operation| match operation.planned_operation.as_mut() {
                Some(typed @ PlanOperation::EnsureRule { .. }) => Some(typed),
                _ => None,
            })
            .unwrap();
        if let PlanOperation::EnsureRule {
            family: f,
            action,
            source_subnets,
            source_interfaces,
            ports,
            ..
        } = typed
        {
            *f = family;
            *action = Action::Reject;
            source_subnets.clear();
            *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth0".into())];
            *ports = PortScope::Specific(vec![manyfw_core::PortRange {
                start: 65434,
                end: 65434,
            }]);
        }
        // Exact observed nft 1.0.9 expression: reject type constrains the
        // family and nft elides the redundant explicit meta nfproto match.
        state["nftables"][2]["rule"]["expr"] = serde_json::json!([
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":65434}},
            {"reject":{"type":if family==AddressFamily::Ipv4 {"icmp"} else {"icmpv6"},"expr":"port-unreachable"}}
        ]);
        state["nftables"][2]["rule"]["comment"] = serde_json::json!(format!(
            "manyfw-rule-v1-{}",
            fingerprint(&serde_json::to_string(typed).unwrap())
        ));
        NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
        state["nftables"][2]["rule"]["expr"][2]["reject"]["type"] = serde_json::json!("icmpx");
        assert_eq!(
            NftBackend::verify_interrupted_plan(&plan, &state),
            Err(TransactionError::OwnershipChanged)
        );
    }
}

#[test]
fn interface_only_icmp_matches_captured_family_elision() {
    for (family, protocol, transport) in [
        (
            AddressFamily::Ipv4,
            Protocol::Icmp,
            serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"protocol"}},"right":"icmp"}}),
        ),
        (
            AddressFamily::Ipv6,
            Protocol::Icmpv6,
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}}),
        ),
    ] {
        for action in [Action::Allow, Action::Deny] {
            let (mut plan, _, mut state) = interrupted_fixture();
            let typed = plan
                .operations
                .iter_mut()
                .find_map(|operation| match operation.planned_operation.as_mut() {
                    Some(typed @ PlanOperation::EnsureRule { .. }) => Some(typed),
                    _ => None,
                })
                .unwrap();
            if let PlanOperation::EnsureRule {
                family: f,
                protocol: p,
                action: a,
                source_subnets,
                source_interfaces,
                ports,
                ..
            } = typed
            {
                *f = family;
                *p = protocol;
                *a = action;
                source_subnets.clear();
                *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth0".into())];
                *ports = PortScope::NotApplicable;
            }
            state["nftables"][2]["rule"]["expr"] = serde_json::json!([
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
                transport.clone(), if action == Action::Allow { serde_json::json!({"accept":null}) } else { serde_json::json!({"drop":null}) }
            ]);
            state["nftables"][2]["rule"]["comment"] = serde_json::json!(format!(
                "manyfw-rule-v1-{}",
                fingerprint(&serde_json::to_string(typed).unwrap())
            ));
            NftBackend::verify_interrupted_plan(&plan, &state).unwrap();
            state["nftables"][2]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .remove(1);
            assert_eq!(
                NftBackend::verify_interrupted_plan(&plan, &state),
                Err(TransactionError::OwnershipChanged)
            );
        }
    }
}

#[test]
fn interrupted_rollback_requires_integrity_bound_foreign_metadata() {
    let (plan, checkpoint, state) = interrupted_fixture();
    let legacy = Checkpoint::new(BTreeMap::new(), BTreeSet::new(), "before".into());
    let mut corrupt = checkpoint.clone();
    corrupt.foreign_resources.clear();
    for invalid in [legacy, corrupt] {
        let mutations = std::cell::Cell::new(0);
        assert!(
            guarded_interrupted_rollback(&plan, &invalid, &state, || {
                mutations.set(mutations.get() + 1);
                Ok(())
            })
            .is_err()
        );
        assert_eq!(mutations.get(), 0);
    }
}

#[test]
fn foreign_fingerprint_excludes_only_owned_state_and_volatile_counters() {
    let (_, _, state) = interrupted_fixture();
    let before = foreign_ruleset_fingerprint(&state).unwrap();
    let mut owned_changed = state.clone();
    owned_changed["nftables"][2]["rule"]["expr"] = serde_json::json!([{"accept":null}]);
    assert_eq!(before, foreign_ruleset_fingerprint(&owned_changed).unwrap());
    let mut foreign_added = state;
    foreign_added["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"rule":{
            "family":"ip", "table":"manyfw", "chain":"forward",
            "expr":[{"counter":{"packets":2,"bytes":80}},{"drop":null}], "handle":9
        }}));
    assert_ne!(before, foreign_ruleset_fingerprint(&foreign_added).unwrap());
    let foreign_before = foreign_ruleset_fingerprint(&foreign_added).unwrap();
    let added = foreign_added["nftables"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    added["rule"]["expr"][0]["counter"]["packets"] = serde_json::json!(999);
    assert_eq!(
        foreign_before,
        foreign_ruleset_fingerprint(&foreign_added).unwrap()
    );
}

#[test]
fn interrupted_rollback_refuses_foreign_forwarding_and_nat_divergence_before_mutation() {
    let (plan, checkpoint, state) = interrupted_fixture();
    for hook in ["input", "forward", "prerouting", "postrouting"] {
        let mut divergent = state.clone();
        divergent["nftables"].as_array_mut().unwrap().push(serde_json::json!({"chain":{
                "family":"ip", "table":"foreign", "name":"manager", "hook":hook,
                "type":if matches!(hook, "input" | "forward") { "filter" } else { "nat" }, "prio":0, "policy":"accept"
            }}));
        let mutations = std::cell::Cell::new(0);
        let result = guarded_interrupted_rollback(&plan, &checkpoint, &divergent, || {
            mutations.set(mutations.get() + 1);
            Ok(())
        });
        assert_eq!(result, Err(TransactionError::OwnershipChanged));
        assert_eq!(mutations.get(), 0);
    }
    let mutations = std::cell::Cell::new(0);
    guarded_interrupted_rollback(&plan, &checkpoint, &state, || {
        mutations.set(mutations.get() + 1);
        Ok(())
    })
    .unwrap();
    assert_eq!(mutations.get(), 1);
}

pub(super) fn interrupted_fixture() -> (TransactionPlan, Checkpoint, serde_json::Value) {
    use manyfw_core::transaction::Operation;
    let mut plan = TransactionPlan {
        transaction_id: "interrupted".into(),
        ownership_domain: "owned".into(),
        ownership_fingerprint: "before".into(),
        deadline_seconds: 60,
        preconditions: vec![],
        operations: vec![Operation {
            resource: "owned".into(),
            description: "default".into(),
            planned_operation: Some(PlanOperation::SetManagedDefault {
                action: Action::Allow,
                path: manyfw_core::backend::PacketPath::Input,
                family: AddressFamily::Ipv4,
                managed_resource: Some("owned".into()),
            }),
        }],
    };
    let deny = PlanOperation::EnsureRule {
        excluded_destination_interfaces: Box::new(Vec::new()),
        source_set: None,
        rule_id: "deny-loopback".into(),
        source: Selector::Cidr("127.0.0.1/32".parse().unwrap()),
        source_interfaces: vec![],
        source_subnets: Box::new(vec!["127.0.0.1/32".parse().unwrap()]),
        destination: Selector::Host("host".into()),
        priority: 1,
        requires_dnat_original_destination: false,
        requires_conntrack: false,
        path: manyfw_core::backend::PacketPath::Input,
        family: AddressFamily::Ipv4,
        action: Action::Deny,
        protocol: Protocol::Tcp,
        ports: PortScope::Specific(vec![manyfw_core::PortRange {
            start: 12345,
            end: 12345,
        }]),
        host_port: None,
        container_port: None,
        publication: None,
        container_targets: Box::default(),
        host_address: Box::default(),
        managed_resource: Some("owned".into()),
        destination_subnets: Box::default(),
        destination_interfaces: Box::default(),
        excluded_source_interfaces: Box::default(),
    };
    let marker = format!(
        "manyfw-rule-v1-{}",
        fingerprint(&serde_json::to_string(&deny).unwrap())
    );
    plan.operations.push(Operation {
        resource: "owned".into(),
        description: "deny".into(),
        planned_operation: Some(deny),
    });
    let state = serde_json::json!({"nftables":[
        {"table":{"family":"inet","name":"manyfw","comment":TABLE_MARKER}},
        {"chain":{"family":"inet","table":"manyfw","name":"input","type":"filter","hook":"input","prio":-300,"policy":"accept"}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","comment":marker,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"127.0.0.1"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":12345}},
            {"drop":null}
        ]}}
    ]});
    let checkpoint = Checkpoint::new(
        BTreeMap::new(),
        BTreeSet::from([format!(
            "foreign-ruleset-v1:{}",
            foreign_ruleset_fingerprint(&state).unwrap()
        )]),
        "before".into(),
    );
    (plan, checkpoint, state)
}

#[test]
fn strips_only_volatile_counter_values_from_fingerprints() {
    let mut state = serde_json::json!([
        {"rule":{"handle":4,"comment":"owned","expr":[
            {"counter":{"packets":9,"bytes":300}},
            {"quota":{"val":1,"val_unit":"mbytes","used":7,"used_unit":"bytes"}}
        ]}},
        {"quota":{"name":"cap","bytes":100,"used":7,"inv":false}}
    ]);
    strip_volatile_counters(&mut state);
    assert_eq!(
        state,
        serde_json::json!([
            {"rule":{"comment":"owned","expr":[
                {"counter":{}},
                {"quota":{"val":1,"val_unit":"mbytes"}}
            ]}},
            {"quota":{"name":"cap","bytes":100,"inv":false}}
        ])
    );
}

#[test]
fn ruleset_fingerprints_ignore_object_listing_order_but_preserve_rule_order() {
    let mut original = serde_json::json!({"nftables":[
        {"metainfo":{"version":"1.0.9"}},
        {"table":{"family":"inet","name":"manyfw"}},
        {"chain":{"family":"inet","table":"manyfw","name":"input"}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"drop":null}]}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"accept":null}]}},
        {"table":{"family":"ip","name":"raw"}},
        {"chain":{"family":"ip","table":"raw","name":"PREROUTING"}}
    ]});
    let mut reordered = serde_json::json!({"nftables":[
        {"metainfo":{"version":"1.0.9"}},
        {"table":{"family":"ip","name":"raw"}},
        {"chain":{"family":"ip","table":"raw","name":"PREROUTING"}},
        {"table":{"family":"inet","name":"manyfw"}},
        {"chain":{"family":"inet","table":"manyfw","name":"input"}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"drop":null}]}},
        {"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"accept":null}]}}
    ]});
    normalize_ruleset_object_order(&mut original);
    normalize_ruleset_object_order(&mut reordered);
    assert_eq!(original, reordered);

    reordered["nftables"].as_array_mut().unwrap().swap(3, 4);
    normalize_ruleset_object_order(&mut reordered);
    assert_ne!(
        original, reordered,
        "reordering rules within one chain changes packet semantics"
    );
}

#[test]
fn ruleset_fingerprints_preserve_base_chain_registration_order() {
    let make_state = |reverse: bool| {
        let first = serde_json::json!({"chain":{
            "family":"ip","table":"first","name":"hook","type":"nat",
            "hook":"prerouting","prio":-100
        }});
        let second = serde_json::json!({"chain":{
            "family":"inet","table":"second","name":"hook","type":"nat",
            "hook":"prerouting","prio":-100
        }});
        serde_json::json!({"nftables": if reverse {
            vec![second, first]
        } else {
            vec![first, second]
        }})
    };
    let mut first = make_state(false);
    let mut reordered = make_state(true);
    normalize_ruleset_object_order(&mut first);
    normalize_ruleset_object_order(&mut reordered);
    assert_ne!(
        first, reordered,
        "same-hook, same-priority base chains across ip/inet may see the same packets"
    );
}

#[test]
fn port_rendering_rejects_wildcards_and_formats_ranges_deterministically() {
    assert_eq!(
        nft_ports(&PortScope::Specific(vec![manyfw_core::PortRange {
            start: 80,
            end: 82
        }]))
        .unwrap(),
        "{ 80-82 }"
    );
    assert!(matches!(
        nft_ports(&PortScope::Any),
        Err(TransactionError::Backend(_))
    ));
    assert!(matches!(
        nft_ports(&PortScope::NotApplicable),
        Err(TransactionError::Backend(_))
    ));
}

#[test]
fn inet_defaults_are_scoped_to_the_explicit_address_family() {
    assert_eq!(
        default_rule(AddressFamily::Ipv4, Action::Allow).unwrap(),
        None
    );
    assert_eq!(
        default_rule(AddressFamily::Ipv4, Action::Deny).unwrap(),
        Some("meta nfproto ipv4 drop")
    );
    assert_eq!(
        default_rule(AddressFamily::Ipv6, Action::Deny).unwrap(),
        Some("meta nfproto ipv6 drop")
    );
    assert!(matches!(
        default_rule(AddressFamily::Ipv6, Action::Reject),
        Err(TransactionError::Backend(_))
    ));
}

fn trust_fixture(name: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "manyfw-exe-trust-{name}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("prefix/bin")).unwrap();
    std::fs::write(root.join("prefix/bin/manyfw"), b"#!/bin/sh\n").unwrap();
    for (path, mode) in [
        ("", 0o755),
        ("prefix", 0o755),
        ("prefix/bin", 0o755),
        ("prefix/bin/manyfw", 0o755),
    ] {
        std::fs::set_permissions(root.join(path), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    root
}

fn trust_violation_after(name: &str, path: &str, mode: u32) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let root = trust_fixture(name);
    std::fs::set_permissions(root.join(path), std::fs::Permissions::from_mode(mode)).unwrap();
    // SAFETY: geteuid reads the test process's effective UID.
    let uid = unsafe { libc::geteuid() };
    let violation = executable_trust_violation(&root.join("prefix/bin/manyfw"), &root, uid);
    // Restore a removable mode before cleaning up.
    std::fs::set_permissions(root.join(path), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    violation
}

#[test]
fn executable_owned_by_the_trusted_user_in_private_directories_is_trusted() {
    assert_eq!(
        trust_violation_after("ok", "prefix/bin/manyfw", 0o755),
        None
    );
    // Read-only system directories (mode 0555) are trusted too.
    assert_eq!(trust_violation_after("ro", "prefix/bin", 0o555), None);
}

#[test]
fn executable_writable_by_group_or_others_is_refused() {
    for mode in [0o775, 0o757] {
        let violation = trust_violation_after("file", "prefix/bin/manyfw", mode)
            .expect("replaceable executable must be refused");
        assert!(violation.contains("prefix/bin/manyfw"), "{violation}");
        assert!(violation.contains("writable by its group"), "{violation}");
    }
}

#[test]
fn executable_in_a_replaceable_directory_chain_is_refused() {
    // The parent, any ancestor, and the boundary itself are all checked: a
    // writable ancestor lets a user swap the whole directory below it.
    for (name, path) in [
        ("parent", "prefix/bin"),
        ("ancestor", "prefix"),
        ("boundary", ""),
    ] {
        for mode in [0o775, 0o757, 0o1777] {
            let violation = trust_violation_after(name, path, mode)
                .expect("replaceable directory must be refused");
            assert!(violation.contains("writable by its group"), "{violation}");
            assert!(!violation.contains("bin/manyfw is"), "{violation}");
        }
    }
}

#[test]
fn executable_or_directory_owned_by_another_user_is_refused() {
    let root = trust_fixture("owner");
    // SAFETY: geteuid reads the test process's effective UID.
    let other_uid = unsafe { libc::geteuid() }.wrapping_add(1);
    let violation = executable_trust_violation(&root.join("prefix/bin/manyfw"), &root, other_uid)
        .expect("executable owned by another user must be refused");
    assert!(violation.contains("is owned by uid"), "{violation}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unverifiable_executable_is_refused() {
    let root = trust_fixture("shape");
    // SAFETY: geteuid reads the test process's effective UID.
    let uid = unsafe { libc::geteuid() };
    for (path, expected) in [
        ("prefix/bin/missing", "cannot inspect"),
        ("prefix/bin", "unexpected file type"),
    ] {
        let violation = executable_trust_violation(&root.join(path), &root, uid)
            .expect("unverifiable executable must be refused");
        assert!(violation.contains(expected), "{violation}");
    }
    // A boundary that is not an ancestor can never vouch for the path.
    let violation = executable_trust_violation(
        &root.join("prefix/bin/manyfw"),
        &root.join("elsewhere"),
        uid,
    );
    assert!(violation.is_some());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_root_is_reported_first_with_how_to_obtain_it() {
    // SAFETY: geteuid reads the test process's effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // The root refusal precedes every other refusal (nft, executable,
    // supervisor), so forgetting sudo yields actionable guidance.
    for result in [
        NftBackend::require_privileged(),
        NftBackend::require_ready(),
        NftBackend::require_apply_ready(),
    ] {
        let Err(TransactionError::Backend(message)) = result else {
            panic!("unprivileged invocation must be refused");
        };
        assert!(message.contains("requires root"), "{message}");
        assert!(message.contains("sudo manyfw"), "{message}");
        assert!(message.contains("install.sh --system"), "{message}");
        assert!(message.contains("never elevates itself"), "{message}");
    }
}

/// `nft --json list ruleset` captured in a disposable KVM guest running
/// Docker 29.10.1 in iptables mode with no containers (run 46974958800).
const DOCKER_IPTABLES_MODE_RULESET: &str =
    include_str!("fixtures/docker-iptables-mode-ruleset.json");

fn fixture_operations(
    action: Action,
    path: manyfw_core::backend::PacketPath,
) -> Vec<PlanOperation> {
    let (plan, _, _) = interrupted_fixture();
    let mut operations = plan
        .operations
        .iter()
        .filter_map(|entry| entry.planned_operation.clone())
        .collect::<Vec<_>>();
    for operation in &mut operations {
        if let PlanOperation::EnsureRule {
            action: planned_action,
            path: planned_path,
            ..
        } = operation
        {
            *planned_action = action;
            *planned_path = path;
        }
    }
    operations
}

#[test]
fn input_allow_is_not_blocked_by_docker_drops_reachable_only_from_forward() {
    let ruleset: serde_json::Value = serde_json::from_str(DOCKER_IPTABLES_MODE_RULESET).unwrap();
    // Guard the fixture: Docker's drop lives in a regular chain entered only
    // through FORWARD -> DOCKER-FORWARD -> DOCKER-BRIDGE -> DOCKER.
    let observed =
        manyfw_linux::parse_nft_rule_observations(DOCKER_IPTABLES_MODE_RULESET.as_bytes()).unwrap();
    let docker_drop = observed
        .iter()
        .find(|rule| {
            rule.chain == "DOCKER"
                && rule.verdict == manyfw_core::backend::ObservedRuleVerdict::Drop
        })
        .expect("fixture must contain Docker's DOCKER-chain drop");
    assert_eq!(docker_drop.hook, manyfw_core::backend::Hook::Forward);
    assert!(!docker_drop.analyzable);
    assert!(
        observed
            .iter()
            .all(|rule| rule.hook != manyfw_core::backend::Hook::Unknown),
        "every chain in this ruleset has a provable hook"
    );

    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    };
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    validate_foreign_rules(&ruleset, &input_allow, &legacy)
        .expect("a forward-only Docker drop must not refuse a host INPUT allow");

    // The KVM scenario this reproduces: a readable iptables-legacy INPUT drop
    // on another port does not conflict; the same drop on the allowed port does.
    let legacy_drop = |port| manyfw_linux::LegacyFirewallObservation {
        rules: vec![manyfw_core::backend::ObservedFirewallRule {
            family: AddressFamily::Ipv4,
            table: "iptables-legacy/filter".into(),
            chain: "INPUT".into(),
            hook: manyfw_core::backend::Hook::Input,
            priority: None,
            handle: None,
            owner: manyfw_core::backend::Ownership::Unknown,
            verdict: manyfw_core::backend::ObservedRuleVerdict::Drop,
            source_subnets: Vec::new(),
            destination_subnets: Vec::new(),
            protocol: Some(Protocol::Tcp),
            destination_ports: vec![manyfw_core::PortRange {
                start: port,
                end: port,
            }],
            input_interfaces: Vec::new(),
            address_family: Some(AddressFamily::Ipv4),
            analyzable: true,
        }],
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    };
    validate_foreign_rules(&ruleset, &input_allow, &legacy_drop(65499))
        .expect("a legacy drop on another port must not refuse the allow");
    let error = validate_foreign_rules(&ruleset, &input_allow, &legacy_drop(12345)).unwrap_err();
    assert!(
        backend_message(&error).contains("conflicts with"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("iptables-legacy/filter"),
        "{error:?}"
    );
}

#[test]
fn jump_refuses_an_allow_unless_its_target_chain_is_empty() {
    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    };
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    let ruleset = |target_rules: Vec<serde_json::Value>| {
        let mut entries = vec![
            serde_json::json!({"chain":{"family":"ip","table":"nat","name":"PREROUTING","hook":"prerouting","prio":-100,"policy":"accept"}}),
            serde_json::json!({"chain":{"family":"ip","table":"nat","name":"DOCKER"}}),
            serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":3,"expr":[
                {"xt":{"type":"match","name":"addrtype"}},{"counter":{"packets":1,"bytes":1}},
                {"jump":{"target":"DOCKER"}}]}}),
        ];
        entries.extend(target_rules);
        serde_json::json!({ "nftables": entries })
    };
    // Docker with no published port: the jump enters an empty chain.
    validate_foreign_rules(&ruleset(vec![]), &input_allow, &legacy)
        .expect("a jump into an empty chain must not refuse the allow");
    // Any rule in the target keeps the jump itself a possible conflict, even
    // when that rule holds no drop: a DNAT can make routing discard the
    // packet, and an accept or an opaque statement is not analysed further.
    for target_rule in [
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":4,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
            {"dnat":{"addr":"127.0.0.1"}}]}}),
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":4,"expr":[{"accept":null}]}}),
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":4,"expr":[{"drop":null}]}}),
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"DOCKER","handle":4,"expr":[
            {"xt":{"type":"target","name":"REJECT"}}]}}),
    ] {
        let observed = manyfw_linux::parse_nft_rule_observations(
            &serde_json::to_vec(&ruleset(vec![target_rule.clone()])).unwrap(),
        )
        .unwrap();
        let analysis = manyfw_core::backend::analyze_foreign_rules(&input_allow, &observed);
        assert!(
            analysis.blocking.iter().any(|conflict| {
                conflict.code == "foreign_drop_possible_conflict"
                    && conflict
                        .detail
                        .contains("chain PREROUTING hook Prerouting priority -100 handle 3")
            }),
            "{target_rule}: {:?}",
            analysis.blocking
        );
    }
}

#[test]
fn drop_behind_a_verified_xtables_match_is_not_ruled_out_by_its_later_matches() {
    // INPUT -320: addrtype; tcp dport 8443; drop. A later foreign rewrite of
    // 8443 to the allowed port would make this drop hit the allowed service,
    // so the port after the extension must not prove disjointness.
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    let ruleset = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"early","hook":"input","prio":-320,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"rewrite","hook":"input","prio":-310,"policy":"accept"}},
        {"rule":{"family":"ip","table":"filter","chain":"early","handle":1,"expr":[
            {"xt":{"type":"match","name":"addrtype"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},
            {"drop":null}]}},
        {"rule":{"family":"ip","table":"filter","chain":"rewrite","handle":2,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},
            {"mangle":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"value":12345}}]}}
    ]});
    let error = validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("chain early hook Input priority -320 handle 1"),
        "{error:?}"
    );
}

#[test]
fn allow_is_still_refused_when_a_drop_behind_jumps_is_on_its_own_hook() {
    // Same shape as Docker's chains, but entered from the input hook.
    let ruleset = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"ufw-user-input"}},
        {"rule":{"family":"ip","table":"filter","chain":"ufw-user-input","handle":8,"expr":[{"drop":null}]}}
    ]});
    let legacy = manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    };
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    // Issue #55: a regular chain runs only through a jump or goto, and every
    // transfer in the table (rules, inline and named verdict maps) is in the
    // listing; an unreferenced chain is on no packet path.
    validate_foreign_rules(&ruleset, &input_allow, &legacy)
        .expect("a chain no rule or map transfers to never runs");

    // Reached through a jump whose condition the allowed loopback traffic
    // meets: the drop is proven to hit it.
    let mut reached = ruleset.clone();
    reached["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":3,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},
                {"jump":{"target":"ufw-user-input"}}]}}
        ));
    let error = validate_foreign_rules(&reached, &input_allow, &legacy).unwrap_err();
    assert!(
        backend_message(&error).contains("conflicts with foreign rule table filter chain ufw-user-input hook Input priority 0 handle 8"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("reached from base chain filter INPUT"),
        "{error:?}"
    );
    // A jump into the chain behind a condition the planner cannot evaluate
    // still refuses, as a possible conflict.
    let mut opaque = ruleset.clone();
    opaque["nftables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":3,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":7}},
                {"jump":{"target":"ufw-user-input"}}]}}
        ));
    let error = validate_foreign_rules(&opaque, &input_allow, &legacy).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    assert!(backend_message(&error).contains("handle 8"), "{error:?}");
}

#[test]
fn docker_iptables_mode_drops_remain_visible_to_the_forward_path() {
    // The attribution must not hide Docker's drop from the path it is on: a
    // FORWARD allow (never applicable, but analysed) is refused because of
    // that exact rule, not only because of the FORWARD base-chain policy.
    let observed =
        manyfw_linux::parse_nft_rule_observations(DOCKER_IPTABLES_MODE_RULESET.as_bytes()).unwrap();
    let forward_allow =
        fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Forward);
    let analysis = manyfw_core::backend::analyze_foreign_rules(&forward_allow, &observed);
    assert!(
        analysis.blocking.iter().any(|conflict| {
            conflict.code == "foreign_drop_possible_conflict"
                && conflict
                    .detail
                    .contains("table filter chain DOCKER hook Forward priority 0 handle 18")
        }),
        "{:?}",
        analysis.blocking
    );
    // The planner and Apply analyse the structured listing, where Docker's
    // empty nat chain, its masquerade on another source, and its forward-only
    // drops cannot reach the INPUT allow.
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    let ruleset: serde_json::Value = serde_json::from_str(DOCKER_IPTABLES_MODE_RULESET).unwrap();
    let structured =
        manyfw_linux::nft_foreign_ruleset(&ruleset, &manyfw_linux::IptablesNftDumps::default());
    let analysis =
        manyfw_core::backend::analyze_foreign_state(&input_allow, &observed, Some(&structured));
    assert_eq!(analysis.blocking, Vec::new());
    // The flat projection omits statements (the nat OUTPUT jump, the xt
    // masquerade), so it fails closed for locally generated traffic.
    let analysis = manyfw_core::backend::analyze_foreign_rules(&input_allow, &observed);
    assert!(
        analysis
            .blocking
            .iter()
            .any(|conflict| conflict.detail.contains("chain OUTPUT hook Output")),
        "{:?}",
        analysis.blocking
    );
}

fn no_legacy() -> manyfw_linux::LegacyFirewallObservation {
    manyfw_linux::LegacyFirewallObservation {
        rules: Vec::new(),
        chains: Vec::new(),
        limitations: Vec::new(),
        diverting_targets: Vec::new(),
    }
}

fn input_ruleset(rules: serde_json::Value) -> serde_json::Value {
    let mut entries = vec![
        serde_json::json!({"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"policy":"accept"}}),
        serde_json::json!({"chain":{"family":"ip","table":"filter","name":"guard"}}),
    ];
    entries.extend(rules.as_array().unwrap().iter().cloned());
    serde_json::json!({ "nftables": entries })
}

#[test]
fn xtables_match_that_can_hot_drop_still_refuses_an_allow() {
    // hashlimit can drop the packet itself before the accept or the jump.
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    for terminal in [
        serde_json::json!({"accept":null}),
        serde_json::json!({"jump":{"target":"guard"}}),
    ] {
        let ruleset = input_ruleset(serde_json::json!([
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
                {"xt":{"type":"match","name":"hashlimit"}}, terminal]}}
        ]));
        let error = validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap_err();
        assert!(
            backend_message(&error).contains("may conflict"),
            "{error:?}"
        );
        assert!(backend_message(&error).contains("handle 1"), "{error:?}");
    }
    // The same rules behind a verified non-dropping match do not refuse.
    let ruleset = input_ruleset(serde_json::json!([
        {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
            {"xt":{"type":"match","name":"addrtype"}}, {"jump":{"target":"guard"}}]}}
    ]));
    validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap();
}

#[test]
fn drop_scoped_by_a_named_interface_set_refuses_an_interface_scoped_allow() {
    let mut input_allow =
        fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    for operation in &mut input_allow {
        if let PlanOperation::EnsureRule {
            source_interfaces, ..
        } = operation
        {
            *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth0".into())];
        }
    }
    let ruleset = |interface: &str| {
        input_ruleset(serde_json::json!([
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":interface}},{"drop":null}]}}
        ]))
    };
    // The set may contain eth0: membership is not resolved, so it blocks.
    let error = validate_foreign_rules(&ruleset("@lan"), &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("chain INPUT hook Input"),
        "{error:?}"
    );
    // A literal other interface on the same hook is provably disjoint.
    validate_foreign_rules(&ruleset("eth1"), &input_allow, &no_legacy()).unwrap();
}

#[test]
fn ingress_interface_seen_in_prerouting_does_not_rule_out_an_input_allow() {
    // On a VRF host a packet arrives on eth0 in prerouting and is delivered
    // to INPUT on the VRF device, so the two names are not comparable.
    let mut input_allow =
        fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    for operation in &mut input_allow {
        if let PlanOperation::EnsureRule {
            source_interfaces, ..
        } = operation
        {
            *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("blue".into())];
        }
    }
    let ruleset = |hook: &str| {
        serde_json::json!({"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"base","hook":hook,"prio":-150,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"base","handle":2,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"drop":null}]}}
        ]})
    };
    let error =
        validate_foreign_rules(&ruleset("prerouting"), &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    validate_foreign_rules(&ruleset("input"), &input_allow, &no_legacy()).unwrap();
}

#[test]
fn planned_interface_glob_never_proves_disjointness() {
    let mut input_allow =
        fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    for operation in &mut input_allow {
        if let PlanOperation::EnsureRule {
            source_interfaces, ..
        } = operation
        {
            *source_interfaces = vec![manyfw_core::InterfaceSelector::Glob("eth*".into())];
        }
    }
    let observed = manyfw_linux::parse_nft_rule_observations(
        br#"{"nftables":[
            {"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"policy":"accept"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"drop":null}]}}
        ]}"#,
    )
    .unwrap();
    let analysis = manyfw_core::backend::analyze_foreign_rules(&input_allow, &observed);
    assert_eq!(analysis.blocking.len(), 1, "{:?}", analysis.blocking);
    assert_eq!(analysis.blocking[0].code, "foreign_drop_possible_conflict");
}

#[test]
fn drop_before_destination_nat_is_not_ruled_out_by_its_destination() {
    // Fixture allow: tcp/12345. A prerouting drop on tcp/8443 can still hit
    // that service when a later DNAT rewrites 8443 to 12345.
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    let dport_drop = |chain: &str, handle: u64| {
        serde_json::json!({"rule":{"family":"ip","table":"filter","chain":chain,"handle":handle,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}},
            {"drop":null}]}})
    };
    let daddr_drop = serde_json::json!({"rule":{"family":"ip","table":"filter","chain":"PREROUTING","handle":7,"expr":[
        {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"203.0.113.9"}},
        {"drop":null}]}});
    let ruleset = |rules: Vec<serde_json::Value>| {
        let mut entries = vec![
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"PREROUTING","hook":"prerouting","prio":-110,"policy":"accept"}}),
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"policy":"accept"}}),
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"guard"}}),
        ];
        entries.extend(rules);
        serde_json::json!({ "nftables": entries })
    };
    // Directly in a prerouting base chain, and behind a jump from one.
    for rules in [
        vec![dport_drop("PREROUTING", 5)],
        vec![
            serde_json::json!({"rule":{"family":"ip","table":"filter","chain":"PREROUTING","handle":4,"expr":[{"jump":{"target":"guard"}}]}}),
            dport_drop("guard", 5),
        ],
    ] {
        let observed = manyfw_linux::parse_nft_rule_observations(
            &serde_json::to_vec(&ruleset(rules)).unwrap(),
        )
        .unwrap();
        let analysis = manyfw_core::backend::analyze_foreign_rules(&input_allow, &observed);
        assert!(
            analysis.blocking.iter().any(|conflict| {
                conflict.code == "foreign_drop_possible_conflict"
                    && conflict.detail.contains("handle 5")
            }),
            "{:?}",
            analysis.blocking
        );
    }
    // A destination-address drop before a DNAT that rewrites its
    // destination into the allow's bound address refuses the allow.
    let mut bound_allow = input_allow.clone();
    for operation in &mut bound_allow {
        if let PlanOperation::EnsureRule { host_address, .. } = operation {
            **host_address = Some("192.0.2.10".parse().unwrap());
        }
    }
    let nat_chain = serde_json::json!({"chain":{"family":"ip","table":"nat","name":"PREROUTING","hook":"prerouting","prio":-100,"policy":"accept"}});
    let dnat = |address: &str| {
        serde_json::json!({"rule":{"family":"ip","table":"nat","chain":"PREROUTING","handle":9,"expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"203.0.113.9"}},
            {"dnat":{"addr":address}}]}})
    };
    let error = validate_foreign_rules(
        &ruleset(vec![
            nat_chain.clone(),
            daddr_drop.clone(),
            dnat("192.0.2.10"),
        ]),
        &bound_allow,
        &no_legacy(),
    )
    .unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict with foreign rule table filter chain PREROUTING hook Prerouting priority -110 handle 7"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("rewrites into the allowed traffic"),
        "{error:?}"
    );
    // Issue #55: with every statement observed and no translation on the
    // path, the destination is the same before and after routing.
    validate_foreign_rules(
        &ruleset(vec![daddr_drop.clone()]),
        &bound_allow,
        &no_legacy(),
    )
    .expect("no rewrite reaches the allowed traffic");
    // A translation to another address does not produce the allowed traffic.
    validate_foreign_rules(
        &ruleset(vec![nat_chain, daddr_drop, dnat("198.51.100.20")]),
        &bound_allow,
        &no_legacy(),
    )
    .expect("the translation cannot produce the allowed traffic");
    // After translation (input hook) the port comparison is exact.
    validate_foreign_rules(
        &ruleset(vec![dport_drop("INPUT", 5)]),
        &input_allow,
        &no_legacy(),
    )
    .unwrap();
    // The protocol is not rewritten by NAT: a udp prerouting drop is disjoint.
    let udp_drop = serde_json::json!({"rule":{"family":"ip","table":"filter","chain":"PREROUTING","handle":6,"expr":[
        {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":8443}},
        {"drop":null}]}});
    validate_foreign_rules(&ruleset(vec![udp_drop]), &input_allow, &no_legacy()).unwrap();
}

#[test]
fn inconsistent_chain_listing_keeps_a_drop_behind_a_jump_blocking() {
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    // `entry` is declared on two hooks; the last one (forward) must not make
    // the drop behind its jump irrelevant to INPUT.
    let ruleset = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"entry","hook":"input","prio":0,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"entry","hook":"forward","prio":0,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"guard"}},
        {"rule":{"family":"ip","table":"filter","chain":"entry","handle":1,"expr":[{"jump":{"target":"guard"}}]}},
        {"rule":{"family":"ip","table":"filter","chain":"guard","handle":2,"expr":[{"drop":null}]}}
    ]});
    let error = validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("chain ip filter entry is declared twice"),
        "{error:?}"
    );
    // A forward base chain jumping to a chain that has rules but no
    // declaration must not give those rules the forward hook.
    let ruleset = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"FORWARD","hook":"forward","prio":0,"policy":"accept"}},
        {"rule":{"family":"ip","table":"filter","chain":"FORWARD","handle":1,"expr":[{"jump":{"target":"ghost"}}]}},
        {"rule":{"family":"ip","table":"filter","chain":"ghost","handle":2,"expr":[{"drop":null}]}}
    ]});
    let error = validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("undeclared chain ip filter ghost"),
        "{error:?}"
    );
}

#[test]
fn changed_transfer_scope_is_reported_as_foreign_rule_drift() {
    // Same target drop, same reaching hook; only the jump's port changed, so
    // what the foreign ruleset drops changed.
    let observe = |port: u16| {
        let ruleset = input_ruleset(serde_json::json!([
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":1,"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}},
                {"jump":{"target":"guard"}}]}},
            {"rule":{"family":"ip","table":"filter","chain":"guard","handle":2,"expr":[{"drop":null}]}}
        ]));
        manyfw_linux::parse_nft_rule_observations(&serde_json::to_vec(&ruleset).unwrap()).unwrap()
    };
    assert!(foreign_rules_drift(&observe(22), &observe(443)));
    assert!(!foreign_rules_drift(&observe(22), &observe(22)));
}

#[test]
fn goto_to_an_empty_chain_still_refuses_an_allow() {
    // INPUT -320: `tcp dport 8443 jump dispatch; tcp dport 8443 drop`;
    // dispatch: `goto empty; accept`. The goto skips the accept, so the
    // packet returns to INPUT and is dropped. A later chain would have
    // rewritten 8443 to the allowed port.
    let input_allow = fixture_operations(Action::Allow, manyfw_core::backend::PacketPath::Input);
    let dport = serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8443}});
    let ruleset = serde_json::json!({"nftables":[
        {"chain":{"family":"ip","table":"filter","name":"early","hook":"input","prio":-320,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"rewrite","hook":"input","prio":-310,"policy":"accept"}},
        {"chain":{"family":"ip","table":"filter","name":"dispatch"}},
        {"chain":{"family":"ip","table":"filter","name":"empty"}},
        {"rule":{"family":"ip","table":"filter","chain":"early","handle":1,"expr":[dport, {"jump":{"target":"dispatch"}}]}},
        {"rule":{"family":"ip","table":"filter","chain":"early","handle":2,"expr":[dport, {"drop":null}]}},
        {"rule":{"family":"ip","table":"filter","chain":"dispatch","handle":3,"expr":[{"goto":{"target":"empty"}}]}},
        {"rule":{"family":"ip","table":"filter","chain":"dispatch","handle":4,"expr":[{"accept":null}]}},
        {"rule":{"family":"ip","table":"filter","chain":"rewrite","handle":5,"expr":[
            dport, {"mangle":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"value":12345}}]}}
    ]});
    let error = validate_foreign_rules(&ruleset, &input_allow, &no_legacy()).unwrap_err();
    assert!(
        backend_message(&error).contains("may conflict"),
        "{error:?}"
    );
    // Issue #55: the goto is followed, so the refusal names the drop it leads
    // to and the rewrite that turns 8443 into the allowed port.
    assert!(
        backend_message(&error).contains("chain early hook Input priority -320 handle 2"),
        "{error:?}"
    );
    assert!(
        backend_message(&error).contains("chain rewrite hook Input priority -310 handle 5"),
        "{error:?}"
    );
    // With a jump instead, the accept after it ends the base chain for that
    // traffic before the drop: nothing the rewrite produces is dropped.
    let mut jumped = ruleset.clone();
    for entry in jumped["nftables"].as_array_mut().unwrap() {
        if entry["rule"]["handle"] == 3 {
            entry["rule"]["expr"] = serde_json::json!([{"jump":{"target":"empty"}}]);
        }
    }
    validate_foreign_rules(&jumped, &input_allow, &no_legacy())
        .expect("the accept after the jump shadows the drop");
}

/// #65 stage-2 re-audit, owner decision: a translation to the publication's
/// own target by another manager is the same service. A drop (v1 and v2
/// alike) is not refused for it, as before stage 2; a v2 allow is, since it
/// admits only Docker's verified translation. The same observations go
/// through both admission paths.
#[test]
fn same_target_translations_refuse_allows_but_not_drops() {
    let observation = forward_target_observation("172.18.0.20", explicit_forward_host());
    let same_target = "nft ip other-nat pre: dnat".to_owned();
    let check = |same: bool| {
        let translation = same_target.clone();
        move |_: &manyfw_linux::DockerNatMapping| {
            Ok(NatCheck {
                verified: true,
                conflicting: vec![translation.clone()],
                identities: Vec::new(),
                same_target: if same {
                    vec![translation.clone()]
                } else {
                    Vec::new()
                },
            })
        }
    };
    let drop = forward_target_plan();
    let mut allow = drop.clone();
    for operation in &mut allow.operations {
        if let Some(PlanOperation::EnsureRule { action, .. }) = operation.planned_operation.as_mut()
        {
            *action = Action::Allow;
        }
    }
    // The same-target translation: the drop passes, the allow is refused.
    validate_forward_docker_targets_with(&drop, &observation, check(true)).unwrap();
    let error =
        validate_forward_docker_targets_with(&allow, &observation, check(true)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("another destination translation"),
        "{error}"
    );
    // A translation to another target refuses both.
    for plan in [&drop, &allow] {
        assert!(validate_forward_docker_targets_with(plan, &observation, check(false)).is_err());
    }
}

/// #65 stage-2 Opus audit, N3: why an allow's DNAT is unverified is carried
/// into the refusal; a verifier that cannot read its evidence refuses with
/// its own error.
#[test]
fn the_verifier_reason_is_carried_into_the_refusal() {
    let mapping = manyfw_linux::DockerNatMapping {
        link_local_to_input: false,
        host_address: None,
        host_port: 18082,
        protocol: manyfw_core::docker::TransportProtocol::Tcp,
        container_port: 8080,
        source_subnets: Vec::new(),
        targets: vec!["172.17.0.2".parse().unwrap()],
        own_bridge: None,
    };
    let mappings = [mapping];
    let error = super::verified_allow_dnat(&mappings, |_| {
        Err(manyfw_linux::FirewallObservationError::PermissionDenied)
    })
    .unwrap_err();
    assert!(
        format!("{error:?}")
            .contains("tcp port 18082 to 172.17.0.2 port 8080 failed: PermissionDenied"),
        "{error:?}"
    );
    let (verified, unverified) = super::verified_allow_dnat(&mappings, |_| Ok(None)).unwrap();
    assert!(verified.is_empty());
    let refusal = super::with_unverified_reasons(
        backend_error("allow rule r1 conflicts with a translation"),
        &unverified,
    );
    let TransactionError::Backend(message) = refusal else {
        panic!("{refusal:?}");
    };
    assert!(
        message
            .starts_with("allow rule r1 conflicts with a translation (the DNAT of tcp port 18082")
            && message.contains("is not verified in the live listing"),
        "{message}"
    );
    // Nothing unverified, or another kind of error: unchanged.
    assert_eq!(
        super::with_unverified_reasons(backend_error("x"), &[]),
        backend_error("x")
    );
    assert_eq!(
        super::with_unverified_reasons(TransactionError::OwnershipChanged, &unverified),
        TransactionError::OwnershipChanged
    );
}

/// #65 stage-3 re-audit, item 8: the v1 verification path accepts a rule
/// nft lists without its redundant family dependency. A v1 INPUT rule from
/// a zone of interfaces only to a host address is emitted as `meta nfproto
/// ipv4 iifname "eth0" ip daddr 192.0.2.10 ...`: both listings verify, and
/// a dependency of the other family, or a removed address match, refuses.
#[test]
fn v1_rules_listed_without_their_family_dependency_verify() {
    let (mut plan, _, _) = interrupted_fixture();
    let operation = plan
        .operations
        .iter_mut()
        .filter_map(|operation| operation.planned_operation.as_mut())
        .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .unwrap();
    if let PlanOperation::EnsureRule {
        source_subnets,
        source_interfaces,
        host_address,
        family,
        ..
    } = operation
    {
        assert_eq!(*family, AddressFamily::Ipv4);
        source_subnets.clear();
        *source_interfaces = vec![manyfw_core::InterfaceSelector::Exact("eth0".into())];
        **host_address = Some("192.0.2.10".parse().unwrap());
    }
    assert!(!layout_v2::is_v2_plan(&plan));
    let emitted = applied_listing(&plan, 7);
    let index = emitted["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| {
            object["rule"]["comment"]
                .as_str()
                .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
        })
        .unwrap();
    let expr = emitted["nftables"][index]["rule"]["expr"].clone();
    assert_eq!(
        expr[0],
        serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}}),
        "{expr}"
    );
    assert!(
        expr.as_array()
            .unwrap()
            .iter()
            .any(|item| item["match"]["left"]["payload"]["field"] == "daddr"),
        "{expr}"
    );
    NftBackend::verify_interrupted_plan(&plan, &emitted).unwrap();
    let mut listed = emitted.clone();
    listed["nftables"][index]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    NftBackend::verify_interrupted_plan(&plan, &listed).unwrap();
    let mut other_family = listed.clone();
    other_family["nftables"][index]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}}),
        );
    assert!(NftBackend::verify_interrupted_plan(&plan, &other_family).is_err());
    let mut widened = listed.clone();
    widened["nftables"][index]["rule"]["expr"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item["match"]["left"]["payload"]["field"] != "daddr");
    assert!(NftBackend::verify_interrupted_plan(&plan, &widened).is_err());
}

/// #65 stage-3 re-audit, item 8: the omitted dependency must be implied by
/// a header of its own family. An `ip6` header never implies `meta nfproto
/// ipv4` (nor `ip` ipv6), and nothing else differs.
#[test]
fn the_family_dependency_is_omitted_only_before_its_own_header() {
    let nfproto = |family: &str| serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":family}});
    let daddr = |protocol: &str, address: &str| serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"daddr"}},"right":address}});
    let drop = serde_json::json!({"drop":null});
    let v6 = daddr("ip6", "2001:db8::1");
    let v4 = daddr("ip", "192.0.2.1");
    // Its own family: the listed form is accepted.
    assert!(listed_expression_matches(
        &serde_json::json!([v6.clone(), drop.clone()]),
        &serde_json::json!([nfproto("ipv6"), v6.clone(), drop.clone()]),
    ));
    assert!(listed_expression_matches(
        &serde_json::json!([v4.clone(), drop.clone()]),
        &serde_json::json!([nfproto("ipv4"), v4.clone(), drop.clone()]),
    ));
    // Another family's header: refused.
    assert!(!listed_expression_matches(
        &serde_json::json!([v6.clone(), drop.clone()]),
        &serde_json::json!([nfproto("ipv4"), v6.clone(), drop.clone()]),
    ));
    assert!(!listed_expression_matches(
        &serde_json::json!([v4.clone(), drop.clone()]),
        &serde_json::json!([nfproto("ipv6"), v4.clone(), drop.clone()]),
    ));
    // No header to imply it, or another difference: refused.
    let port = serde_json::json!({"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}});
    assert!(!listed_expression_matches(
        &serde_json::json!([port.clone(), drop.clone()]),
        &serde_json::json!([nfproto("ipv4"), port.clone(), drop.clone()]),
    ));
    assert!(!listed_expression_matches(
        &serde_json::json!([v4.clone(), {"accept":null}]),
        &serde_json::json!([nfproto("ipv4"), v4.clone(), drop.clone()]),
    ));
    // A dependency not first is not the omitted one.
    assert!(!listed_expression_matches(
        &serde_json::json!([v4.clone(), drop.clone()]),
        &serde_json::json!([v4.clone(), nfproto("ipv4"), drop.clone()]),
    ));
}

/// A capture the ruleset changed under is read again, a bounded number of
/// times, and an inconsistent attempt is never used; one that keeps changing
/// is refused (#65 stage-5 KVM run 48328154151).
#[test]
fn a_capture_is_retried_a_bounded_number_of_times_and_never_used_inconsistent() {
    use manyfw_linux::{CaptureScope, FirewallObservationError};
    let scope = CaptureScope::default();
    let inconsistent = || FirewallObservationError::Inconsistent {
        detail: "the nftables ruleset changed while it was captured".into(),
    };
    // Changes once, then holds: the second attempt is the capture.
    let mut calls = 0;
    let result = capture_with(scope, |_| {
        calls += 1;
        if calls == 1 {
            Err(inconsistent())
        } else {
            Ok(calls)
        }
    });
    assert_eq!(result.unwrap(), 2);
    // Keeps changing: refused after exactly CAPTURE_ATTEMPTS, with the reason.
    let mut calls = 0;
    let result = capture_with::<()>(scope, |_| {
        calls += 1;
        Err(inconsistent())
    });
    assert_eq!(calls, CAPTURE_ATTEMPTS);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("cannot be captured consistently")
    );
    // Any other failure is not retried.
    let mut calls = 0;
    let result = capture_with::<()>(scope, |_| {
        calls += 1;
        Err(FirewallObservationError::Unavailable { program: "nft" })
    });
    assert_eq!(calls, 1);
    assert!(result.is_err());
}

/// nft's error text for the log: the first non-blank line, at most 300
/// characters, control characters replaced by spaces; nothing for an empty
/// stderr.
#[test]
fn nft_s_error_detail_is_one_bounded_clean_line() {
    assert_eq!(nft_error_detail(b""), "");
    assert_eq!(nft_error_detail(b"\n  \n"), "");
    assert_eq!(
        nft_error_detail(
            b"\n/dev/stdin:1:12-14: Error: Could not process rule: File exists\n{\"create\":{}}\n"
        ),
        "/dev/stdin:1:12-14: Error: Could not process rule: File exists"
    );
    assert_eq!(nft_error_detail(b"a\x1b[31mb\tc"), "a [31mb c");
    assert_eq!(nft_error_detail("x".repeat(1000).as_bytes()).len(), 300);
    assert_eq!(nft_error_detail(&[0xff, b'o', b'k']), "\u{fffd}ok");
}

/// The supervisor probe drops the child's stdout only: its stderr stays this
/// process' own, with no pipe whose end has to be waited for.
#[test]
fn the_supervisor_probe_drops_stdout_and_keeps_stderr() {
    let stderr = std::fs::read_link("/proc/self/fd/2").unwrap();
    assert!(super::command_succeeds(
        "sh",
        &[
            "-c",
            r#"[ "$(readlink /proc/$$/fd/1)" = /dev/null ] && [ "$(readlink /proc/$$/fd/2)" = "$0" ]"#,
            stderr.to_str().unwrap(),
        ],
    ));
    assert!(!super::command_succeeds("false", &[]));
}
