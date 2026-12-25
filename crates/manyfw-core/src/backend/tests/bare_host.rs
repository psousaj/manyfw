//! The adapter's typed evidence for a host with no foreign firewall state
//! (#65 stage 6, ADR-0007 3.2): `BackendObservation::owned_table` and
//! `hooks_without_foreign_chains`. A bare host plans INPUT, OUTPUT, NAT and
//! the FORWARD default; the evidence is inert unless set, and every way it
//! can be wrong or contradicted keeps the old refusals.

use super::*;
use crate::host::{ForwardingObservation, NonlocalBind};

const GAME: &str = "[[nat]]\nid = \"game\"\nchain = \"dstnat\"\naction = \"dnat\"\nsource = \"any\"\ndestination = \"host:local-address:203.0.113.10\"\nprotocol = \"udp\"\nports = [27015]\nto_address = \"10.8.0.2\"\npriority = 10\n";
const EGRESS: &str = "[[nat]]\nid = \"vpn-egress\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n";

const ALL_HOOKS: [Hook; 5] = [
    Hook::Input,
    Hook::Forward,
    Hook::Output,
    Hook::Prerouting,
    Hook::Postrouting,
];

/// A host with nothing foreign on it: no hook observed, no resource, an
/// empty and fully read ruleset, ManyFW's table absent, and the adapter's
/// evidence that every hook is bare. ManyFW's capabilities are the ones the
/// product's capability probe establishes.
fn bare_host(default: &str, zones: &str, body: &str) -> PlannerInput {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy = v2_policy_with(default, zones, body);
    let fixture = with_known_local_sources(
        with_docker_networks(fixture, &[]),
        &["203.0.113.10", "192.0.2.1"],
    );
    let mut host = fixture.observation.host();
    host.forwarding = ForwardingObservation {
        ipv4: NonlocalBind::Value("1".into()),
        ipv6: NonlocalBind::Value("0".into()),
    };
    let mut fixture = output::with_statements_observed(PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host),
        ..fixture
    });
    let observation = &mut fixture.backend.observation;
    observation.hooks.clear();
    observation.resources.clear();
    observation.owned_table = Some(OwnedTableState::Absent);
    observation.hooks_without_foreign_chains = ALL_HOOKS.to_vec();
    fixture
}

/// Every hook a plan of this body needs: an INPUT allow, an OUTPUT deny, a
/// dstnat, a srcnat, and (the deny default) the FORWARD default.
fn full_body() -> String {
    format!(
        "{}\n{}\n{GAME}\n{EGRESS}",
        v2_rule("zone:lan", "host:self", "allow"),
        v2_rule("host:self", "cidr:198.51.100.0/24", "deny")
            .replace("id = \"r1\"", "id = \"no-egress\"")
            .replace("priority = 10", "priority = 20"),
    )
}

fn emitted(plan: &DiagnosticPlan) -> serde_json::Value {
    let mut value = serde_json::to_value(plan).unwrap();
    value["preconditions"]
        .as_object_mut()
        .unwrap()
        .remove("input_fingerprint");
    value
}

#[track_caller]
fn assert_applicable(plan: &DiagnosticPlan) {
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?} / {:?}",
        plan.unknowns,
        plan.operations
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::Diagnostic { detail, .. } => Some(detail.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    );
}

fn missing_hooks(plan: &DiagnosticPlan) -> BTreeSet<Hook> {
    blocked_reasons(plan)
        .into_iter()
        .filter_map(|reason| match reason {
            BlockReason::MissingHook { hook } => Some(hook),
            _ => None,
        })
        .collect()
}

#[test]
fn a_bare_host_plans_input_output_nat_and_the_forward_default() {
    let fixture = bare_host("deny", "", &full_body());
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    // Every hook is ManyFW's own: its priority is the required one.
    assert_eq!(
        plan.preconditions.required_hooks,
        ALL_HOOKS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        plan.preconditions.required_priorities,
        [-300, -180, -110, 90]
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    // The plan records which hooks rest on the adapter's evidence.
    assert_eq!(
        plan.preconditions.hooks_without_foreign_chains,
        ALL_HOOKS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    // INPUT is named by the planner, as forward and output are.
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let expected = Some(format!(
            "manyfw-input-{}",
            if family == AddressFamily::Ipv4 {
                "v4"
            } else {
                "v6"
            }
        ));
        assert!(
            plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::SetManagedDefault {
                    path: PacketPath::Input,
                    family: operation_family,
                    managed_resource,
                    ..
                } if *operation_family == family && *managed_resource == expected
            )),
            "{family:?}"
        );
    }
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Input,
            family: AddressFamily::Ipv4,
            managed_resource,
            ..
        } if managed_resource.as_deref() == Some("manyfw-input-v4")
    )));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::SetManagedDefault {
            path: PacketPath::Forward,
            action: Action::Deny,
            ..
        }
    )));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Output,
            ..
        }
    )));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureTranslation {
            chain: crate::NatChain::Dstnat,
            ..
        }
    )));
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::EnsureTranslation {
            chain: crate::NatChain::Srcnat,
            ..
        }
    )));
    // The ownership of ManyFW's table is no unresolved limitation, and the
    // resources the plan names are ManyFW's.
    assert!(
        !plan
            .unknowns
            .iter()
            .any(|unknown| unknown == NFTABLES_OWNERSHIP_LIMITATION)
    );
    assert!(
        plan.ownership
            .iter()
            .any(|boundary| boundary.resource == "manyfw-input-v4"
                && boundary.owner == Ownership::Manyfw)
    );
    // It reaches a transaction.
    crate::transaction::TransactionPlan::from_planner_input(
        &fixture,
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
}

/// Without the evidence the old refusals hold: no hook is observed, so each
/// one a plan needs is missing.
#[test]
fn without_the_evidence_every_hook_is_missing_as_before() {
    let mut fixture = bare_host("deny", "", &full_body());
    fixture
        .backend
        .observation
        .hooks_without_foreign_chains
        .clear();
    let plan = Planner::plan(&fixture);
    assert_eq!(missing_hooks(&plan), ALL_HOOKS.iter().copied().collect());
    assert!(plan.preconditions.hooks_without_foreign_chains.is_empty());
}

/// The evidence is per hook: a hook not named stays missing.
#[test]
fn the_evidence_covers_only_the_hooks_it_names() {
    for named in ALL_HOOKS {
        let mut fixture = bare_host("deny", "", &full_body());
        fixture.backend.observation.hooks_without_foreign_chains = vec![named];
        let plan = Planner::plan(&fixture);
        let expected = ALL_HOOKS
            .iter()
            .copied()
            .filter(|hook| *hook != named)
            .collect::<BTreeSet<_>>();
        assert_eq!(missing_hooks(&plan), expected, "{named:?}");
    }
    // A hook the model does not know is never evidence.
    let mut fixture = bare_host("deny", "", &full_body());
    fixture.backend.observation.hooks_without_foreign_chains = vec![Hook::Unknown];
    assert_eq!(
        missing_hooks(&Planner::plan(&fixture)),
        ALL_HOOKS.iter().copied().collect()
    );
}

/// The planner repeats what it can see of the evidence: a ruleset that is not
/// fully read (nothing, a flat projection, an unanalysable table, an
/// unreadable statement) cannot show a hook is bare.
#[test]
fn evidence_without_a_fully_read_ruleset_is_refused() {
    let refused = |label: &str, change: &dyn Fn(&mut BackendObservation)| {
        let mut fixture = bare_host("deny", "", &full_body());
        change(&mut fixture.backend.observation);
        let plan = Planner::plan(&fixture);
        assert_eq!(
            missing_hooks(&plan),
            ALL_HOOKS.iter().copied().collect(),
            "{label}"
        );
        assert!(
            plan.preconditions.hooks_without_foreign_chains.is_empty(),
            "{label}"
        );
    };
    refused("no structured ruleset", &|observation| {
        observation.ruleset = None;
    });
    refused("statements not observed", &|observation| {
        observation.ruleset.as_mut().unwrap().statements_observed = false;
    });
    refused("an unanalysable table", &|observation| {
        observation.ruleset.as_mut().unwrap().unanalysable =
            vec!["table arp filter is in a family this analysis does not read".into()];
    });
    refused("an unreadable statement", &|observation| {
        observation
            .ruleset
            .as_mut()
            .unwrap()
            .chains
            .push(ForeignChain {
                source: "nftables".into(),
                family: "ip".into(),
                table: "site".into(),
                name: "regular".into(),
                base: None,
                rules: vec![ForeignRule {
                    handle: Some(1),
                    items: vec![RuleItem::Statement(Statement::Unknown {
                        detail: "an opaque expression".into(),
                    })],
                }],
            });
    });
}

fn foreign_base_chain(family: &str, hook: Hook, priority: Option<i32>) -> ForeignChain {
    ForeignChain {
        source: "nftables".into(),
        family: family.into(),
        table: "site".into(),
        name: "base".into(),
        base: Some(BaseChainHook {
            hook,
            priority,
            policy_drop: false,
            kind: Some("filter".into()),
        }),
        rules: Vec::new(),
    }
}

/// A foreign `ip`/`ip6`/`inet` base chain on a hook contradicts the claim
/// that it is bare, even one with no readable priority; a chain of another
/// family does not make an IP hook busy.
#[test]
fn a_foreign_base_chain_contradicts_the_evidence_of_its_hook() {
    for family in ["ip", "ip6", "inet"] {
        for priority in [Some(0), None] {
            let mut fixture = bare_host("deny", "", &full_body());
            fixture
                .backend
                .observation
                .ruleset
                .as_mut()
                .unwrap()
                .chains
                .push(foreign_base_chain(family, Hook::Output, priority));
            let plan = Planner::plan(&fixture);
            assert_eq!(
                missing_hooks(&plan),
                BTreeSet::from([Hook::Output]),
                "{family} {priority:?}"
            );
            assert!(
                !plan
                    .preconditions
                    .hooks_without_foreign_chains
                    .contains(&Hook::Output),
                "{family} {priority:?}"
            );
        }
    }
    // A bridge chain is not an IP base chain (the output hook's evidence
    // ignores it as well).
    let mut fixture = bare_host("deny", "", &full_body());
    fixture
        .backend
        .observation
        .ruleset
        .as_mut()
        .unwrap()
        .chains
        .push(foreign_base_chain("bridge", Hook::Output, Some(0)));
    assert_applicable(&Planner::plan(&fixture));
}

/// An observed hook is the evidence; a claim that the same hook is bare is
/// ignored, and the plan does not rest on it.
#[test]
fn an_observed_hook_overrides_the_claim_that_it_is_bare() {
    let mut fixture = bare_host("deny", "", &full_body());
    fixture.backend.observation.hooks.push(HookObservation {
        hook: Hook::Output,
        priority: Some(-100),
        present: CapabilityState::Supported,
    });
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    assert!(plan.preconditions.required_priorities.contains(&-100));
    assert!(!plan.preconditions.required_priorities.contains(&-180));
    assert!(
        !plan
            .preconditions
            .hooks_without_foreign_chains
            .contains(&Hook::Output)
    );
    // An observed hook with no readable priority is still refused.
    let mut unreadable = bare_host("deny", "", &full_body());
    unreadable.backend.observation.hooks.push(HookObservation {
        hook: Hook::Output,
        priority: None,
        present: CapabilityState::Supported,
    });
    assert!(
        blocked_reasons(&Planner::plan(&unreadable))
            .contains(&BlockReason::MissingPriority { hook: Hook::Output })
    );
}

/// An unreadable legacy table or a failed listing keep the plan blocked
/// whatever the evidence says: the limitations are the observation's.
#[test]
fn unreadable_legacy_tables_and_incomplete_collection_keep_the_plan_blocked() {
    let mut fixture = bare_host("deny", "", &full_body());
    fixture.backend.observation.limitations =
        vec!["legacy IPv4 table activity is unknown: permission denied".into()];
    let plan = Planner::plan(&fixture);
    assert!(
        blocked_reasons(&plan).contains(&BlockReason::ObservationIncomplete {
            detail: "backend observation has unresolved limitations".into()
        })
    );
    // The capability a failed or partial collection leaves is unknown.
    let observation = |complete| {
        let mut observation = bare_host("deny", "", &full_body()).backend.observation;
        observation.limitations.clear();
        BackendObservationSet {
            observations: vec![observation],
            complete,
            nft_runtime: Some(crate::fixtures::healthy_nft_runtime()),
            family_completeness: BTreeMap::new(),
            family_limitations: BTreeMap::new(),
            limitations: Vec::new(),
        }
        .capability_observations()
        .remove(0)
    };
    let complete = observation(CapabilityState::Supported);
    assert_eq!(complete.capabilities.input_hook, CapabilityState::Supported);
    assert_eq!(
        complete.capabilities.forward_hook,
        CapabilityState::Supported
    );
    assert_eq!(
        complete.capabilities.hook_priorities,
        CapabilityState::Supported
    );
    let partial = observation(CapabilityState::Unknown);
    assert_eq!(partial.capabilities.input_hook, CapabilityState::Unknown);
    assert_eq!(partial.capabilities.forward_hook, CapabilityState::Unknown);
    // Without the evidence a bare host has no hook capability at all.
    let mut set = BackendObservationSet {
        observations: vec![bare_host("deny", "", &full_body()).backend.observation],
        complete: CapabilityState::Supported,
        nft_runtime: None,
        family_completeness: BTreeMap::new(),
        family_limitations: BTreeMap::new(),
        limitations: Vec::new(),
    };
    set.observations[0].hooks_without_foreign_chains.clear();
    let bare = set.capability_observations().remove(0);
    assert_eq!(bare.capabilities.input_hook, CapabilityState::Unknown);
    assert_eq!(bare.capabilities.hook_priorities, CapabilityState::Unknown);
}

/// The ownership limitation of an nft listing is lifted only with the typed
/// state and the ownership boundary established; nothing else changes.
#[test]
fn the_ownership_limitation_is_lifted_only_for_the_typed_owned_table() {
    let body = v2_rule("zone:lan", "host:self", "allow");
    let with_limitation = |change: &dyn Fn(&mut PlannerInput)| {
        let mut fixture = bare_host("allow", "", &body);
        fixture
            .backend
            .observation
            .limitations
            .push(NFTABLES_OWNERSHIP_LIMITATION.into());
        change(&mut fixture);
        Planner::plan(&fixture)
    };
    assert_applicable(&with_limitation(&|_| {}));
    // Verified, not only absent.
    assert_applicable(&with_limitation(&|fixture| {
        fixture.backend.observation.owned_table = Some(OwnedTableState::Verified {
            chains: BTreeSet::from(["input".to_owned()]),
        });
    }));
    // No typed state: the limitation blocks, as it always did.
    for plan in [
        with_limitation(&|fixture| fixture.backend.observation.owned_table = None),
        // The boundary not established: the limitation stays, and so does
        // the capability refusal.
        with_limitation(&|fixture| {
            fixture.backend.capabilities.ownership_boundary = CapabilityState::Unknown;
        }),
    ] {
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .contains(&NFTABLES_OWNERSHIP_LIMITATION.to_owned())
        );
        assert!(
            blocked_reasons(&plan).contains(&BlockReason::ObservationIncomplete {
                detail: "backend observation has unresolved limitations".into()
            })
        );
    }
    // Only that limitation is lifted.
    let mut other = bare_host("allow", "", &body);
    other
        .backend
        .observation
        .limitations
        .push("nftables response was malformed".into());
    assert!(matches!(
        Planner::plan(&other).applicability,
        PlanApplicability::Blocked { .. }
    ));
}

/// A verified table's own chains are ManyFW's whatever the listing parser
/// could say of their ownership; a resource that is not one of them is still
/// foreign.
#[test]
fn a_verified_tables_chains_are_owned_and_other_resources_are_not() {
    let resources = |name: &str| {
        [AddressFamily::Ipv4, AddressFamily::Ipv6].map(|family| ResourceObservation {
            name: name.into(),
            ownership: Ownership::Unknown,
            path: PacketPath::Input,
            family,
            hook: Some(Hook::Input),
        })
    };
    let fixture = |chains: &[&str], resource: &str| {
        let mut fixture = bare_host("allow", "", &v2_rule("zone:lan", "host:self", "allow"));
        let observation = &mut fixture.backend.observation;
        observation.owned_table = Some(OwnedTableState::Verified {
            chains: chains.iter().map(|chain| (*chain).to_owned()).collect(),
        });
        // ManyFW's own chain, as an nft listing shows it, besides the
        // evidence of the other hooks.
        observation.hooks.push(HookObservation {
            hook: Hook::Input,
            priority: Some(-300),
            present: CapabilityState::Supported,
        });
        observation.resources.extend(resources(resource));
        fixture
    };
    let plan = Planner::plan(&fixture(&["input"], "manyfw/input"));
    assert_applicable(&plan);
    assert!(plan.ownership.iter().any(|boundary| {
        boundary.resource == "manyfw/input"
            && boundary.owner == Ownership::Manyfw
            && boundary.reason == "a chain of the verified ManyFW-owned table"
    }));
    // The verified chains do not include this resource.
    for (chains, resource) in [
        (&["forward"][..], "manyfw/input"),
        (&["input"][..], "site/input"),
    ] {
        let plan = Planner::plan(&fixture(chains, resource));
        assert!(
            blocked_reasons(&plan).iter().any(|reason| matches!(
                reason,
                BlockReason::Ownership {
                    owner: Ownership::Unknown,
                    ..
                }
            )),
            "{chains:?} {resource}: {:?}",
            plan.applicability
        );
    }
}

/// A deny default with no rule has no INPUT operation to name its chain: the
/// default's scope is ManyFW's own INPUT chain under the typed state, and is
/// still unknown without it.
#[test]
fn the_default_alone_is_planned_on_a_bare_host_only_with_the_typed_state() {
    let fixture = bare_host("deny", "", "");
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    assert_eq!(
        plan.operations
            .iter()
            .filter(|operation| matches!(
                operation,
                PlanOperation::SetManagedDefault {
                    path: PacketPath::Input,
                    action: Action::Deny,
                    managed_resource: Some(_),
                    ..
                }
            ))
            .count(),
        2
    );
    let mut untyped = fixture;
    untyped.backend.observation.owned_table = None;
    let plan = Planner::plan(&untyped);
    assert!(blocked_reasons(&plan).contains(&BlockReason::Unknown {
        detail: "default action has no observed ManyFW-owned managed scope".into()
    }));
}

/// The v1 forward drop's owner-bound INPUT scope may rest on the typed
/// state; without it (and without an observed resource) it does not.
#[test]
fn a_v1_forward_drop_needs_its_input_scope_owner_bound_or_typed() {
    // The verified forward-drop plan: an allow default, one Docker drop.
    let mut fixture = planner_golden_input("docker-native-nftables");
    fixture.policy.default_action = Action::Allow;
    assert_applicable(&Planner::plan(&fixture));
    fixture.backend.observation.resources.clear();
    let plan = Planner::plan(&fixture);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    assert!(blocked_reasons(&plan).iter().any(|reason| matches!(
        reason,
        BlockReason::Unknown { detail } if detail.contains("owner-bound INPUT Allow scope")
    )));
    // The typed state without the ownership boundary is no owner binding.
    let mut unproven = fixture.clone();
    unproven.backend.observation.owned_table = Some(OwnedTableState::Absent);
    unproven.backend.capabilities.ownership_boundary = CapabilityState::Unknown;
    assert!(matches!(
        Planner::plan(&unproven).applicability,
        PlanApplicability::Blocked { .. }
    ));
    fixture.backend.observation.owned_table = Some(OwnedTableState::Absent);
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    assert!(plan.operations.iter().any(|operation| matches!(
        operation,
        PlanOperation::SetManagedDefault {
            action: Action::Allow,
            path: PacketPath::Input,
            managed_resource: Some(resource),
            ..
        } if resource == "manyfw-input-v4"
    )));
    // It converts: a transaction names the owned input scope.
    crate::transaction::TransactionPlan::from_planner_input(
        &fixture,
        "tx".into(),
        "domain".into(),
        "fingerprint".into(),
        10,
    )
    .unwrap();
}

/// Inert unless set: every existing scenario serializes without either
/// field, plans without the hook list, and an evidence claim for hooks that
/// are already observed changes nothing a plan emits.
#[test]
fn the_evidence_is_inert_unless_set() {
    let mut scenarios = Vec::new();
    for name in [
        "v2-forward-cidr-deny-default",
        "v2-docker-allow-deny-default",
        "v2-output-deny-allow-default",
        "v2-output-zone-deny-default",
        "v2-output-docker-refused",
    ] {
        scenarios.push((name.to_owned(), v2_golden_input(name)));
    }
    for name in [
        "host-only",
        "docker-iptables",
        "docker-native-nftables",
        "docker-userland-proxy",
        "mixed-managers",
        "conflicting-hook-priorities",
        "foreign-drop-v4-before",
        "foreign-drop-redundant",
    ] {
        scenarios.push((format!("v1 {name}"), planner_golden_input(name)));
    }
    for (name, scenario) in scenarios {
        let serialized = serde_json::to_string(&scenario).unwrap();
        assert!(
            !serialized.contains("owned_table")
                && !serialized.contains("hooks_without_foreign_chains"),
            "{name}"
        );
        let plain = Planner::plan(&scenario);
        assert!(
            !serde_json::to_string(&plain)
                .unwrap()
                .contains("hooks_without_foreign_chains"),
            "{name}"
        );
        let mut claimed = scenario.clone();
        claimed.backend.observation.hooks_without_foreign_chains = claimed
            .backend
            .observation
            .hooks
            .iter()
            .map(|hook| hook.hook)
            .collect();
        let with_claim = Planner::plan(&claimed);
        assert_eq!(emitted(&plain), emitted(&with_claim), "{name}");
        // Only the fingerprint, which binds the whole input, differs.
        if !claimed
            .backend
            .observation
            .hooks_without_foreign_chains
            .is_empty()
        {
            assert_ne!(
                plain.preconditions.input_fingerprint, with_claim.preconditions.input_fingerprint,
                "{name}"
            );
        }
    }
}

/// Docker's NAT publication needs a foreign prerouting base chain observed:
/// "no foreign base chain on the hook" contradicts it, so the evidence of a
/// bare prerouting hook is never accepted for it, even with every other
/// condition of the evidence met.
#[test]
fn a_docker_nat_publication_never_rests_on_a_bare_prerouting_hook() {
    let mut fixture =
        output::with_statements_observed(planner_golden_input("docker-native-nftables"));
    fixture
        .backend
        .observation
        .hooks
        .retain(|hook| hook.hook != Hook::Prerouting);
    fixture.backend.observation.hooks_without_foreign_chains = vec![Hook::Prerouting];
    let plan = Planner::plan(&fixture);
    assert!(
        blocked_reasons(&plan).contains(&BlockReason::MissingHook {
            hook: Hook::Prerouting
        }),
        "{:?}",
        plan.applicability
    );
}

/// The details of every `Unknown` or `ObservationIncomplete` reason.
fn blocked_details(plan: &DiagnosticPlan) -> Vec<String> {
    blocked_reasons(plan)
        .into_iter()
        .filter_map(|reason| match reason {
            BlockReason::Unknown { detail } | BlockReason::ObservationIncomplete { detail } => {
                Some(detail)
            }
            _ => None,
        })
        .collect()
}

/// M1 (cross-family audit): a schema v2 deny default closes every observed
/// Docker publication and lists the closures, so it needs the publications
/// observed completely even with no `docker:` selector: a failed inspection
/// beside healthy networks would hide a container's publication. The
/// documented exception (Docker unavailable, no Docker bridge) and a gap of
/// unidentified containers alone are unaffected.
#[test]
fn a_deny_default_needs_publication_completeness_without_any_docker_selector() {
    let body = v2_rule("zone:lan", "host:self", "allow");
    let fixture = bare_host("deny", "", &body);
    assert_applicable(&Planner::plan(&fixture));
    let with_docker = |change: &dyn Fn(&mut docker::DockerDiscoveryResult)| {
        let mut docker = fixture.observation.docker();
        change(&mut docker);
        PlannerInput {
            observation: snapshot::ObservationSnapshot::compose(docker, fixture.observation.host()),
            ..fixture.clone()
        }
    };
    let gap = |code: docker::DiagnosticCode, limitation: docker::Limitation| {
        move |docker: &mut docker::DockerDiscoveryResult| {
            docker.outcome = docker::CollectionOutcome::Partial;
            docker.completeness = docker::Completeness::Partial;
            docker.diagnostics.push(docker::DiscoveryDiagnostic {
                code,
                message: "gap".into(),
                instance_id: None,
            });
            docker.limitations.push(limitation.clone());
        }
    };
    // A failed inspection, networks healthy, no docker: selector: blocked.
    let failed = with_docker(&gap(
        docker::DiagnosticCode::InspectionFailed,
        docker::Limitation::InspectionFailed,
    ));
    assert!(
        blocked_details(&Planner::plan(&failed))
            .iter()
            .any(|detail| detail.contains("publications are not observed completely")),
        "{:?}",
        Planner::plan(&failed).applicability
    );
    // A Complete result whose network listing failed, or that carries a
    // host-network limitation, is no better.
    let network_failed = with_docker(&|docker| {
        docker.networks = Some(docker::NetworkDiscovery {
            outcome: docker::CollectionOutcome::Partial,
            networks: Vec::new(),
        });
    });
    assert!(!blocked_details(&Planner::plan(&network_failed)).is_empty());
    let host_network = with_docker(&|docker| {
        docker
            .limitations
            .push(docker::Limitation::HostNetworkRequiresHostDiscovery);
    });
    assert!(
        blocked_details(&Planner::plan(&host_network))
            .iter()
            .any(|detail| detail.contains("publications are not observed completely")),
    );
    // Unidentified containers alone are not a publication gap.
    let identities = with_docker(&gap(
        docker::DiagnosticCode::IdentityUnresolved,
        docker::Limitation::IdentityUnresolved,
    ));
    assert_applicable(&Planner::plan(&identities));
    // The exception: Docker unavailable and no interface looks like a Docker
    // bridge has no publications to hide.
    let unavailable = with_docker(&|docker| {
        docker.outcome = docker::CollectionOutcome::Unavailable;
        docker.completeness = docker::Completeness::Partial;
        docker.networks = None;
        docker.containers.clear();
    });
    assert_applicable(&Planner::plan(&unavailable));
    // A policy with no deny default (nothing closed) needs none of it.
    let allow = bare_host("allow", "", &body);
    let mut docker = allow.observation.docker();
    gap(
        docker::DiagnosticCode::InspectionFailed,
        docker::Limitation::InspectionFailed,
    )(&mut docker);
    let allow = PlannerInput {
        observation: snapshot::ObservationSnapshot::compose(docker, allow.observation.host()),
        ..allow
    };
    assert!(
        !blocked_details(&Planner::plan(&allow))
            .iter()
            .any(|detail| detail.contains("publications are not observed completely"))
    );
}

/// M2: `docker_complete_except_identities` checks the required dimensions
/// and limitations on its Complete fast path too, on a labelled, otherwise
/// complete collection.
#[test]
fn a_complete_collection_with_a_gap_is_not_complete_except_identities() {
    let labelled = planner_golden_input("docker-native-nftables")
        .observation
        .docker();
    assert!(
        labelled
            .containers
            .iter()
            .any(|container| container.logical_identity.is_some())
    );
    assert!(docker_complete_except_identities(&labelled));
    let mutate = |change: &dyn Fn(&mut docker::DockerDiscoveryResult)| {
        let mut docker = labelled.clone();
        change(&mut docker);
        docker_complete_except_identities(&docker)
    };
    // Still Complete in outcome and completeness, but:
    assert!(!mutate(&|docker| {
        docker.networks = Some(docker::NetworkDiscovery {
            outcome: docker::CollectionOutcome::Partial,
            networks: Vec::new(),
        });
    }));
    for outcome in [
        docker::CollectionOutcome::Unavailable,
        docker::CollectionOutcome::Malformed,
        docker::CollectionOutcome::TemporalInconsistency,
    ] {
        assert!(
            !mutate(&|docker| {
                docker.networks = Some(docker::NetworkDiscovery {
                    outcome,
                    networks: Vec::new(),
                });
            }),
            "{outcome:?}"
        );
    }
    for limitation in [
        docker::Limitation::HostNetworkRequiresHostDiscovery,
        docker::Limitation::NetworksNotObserved,
        docker::Limitation::InspectionFailed,
        docker::Limitation::MalformedContainer,
        docker::Limitation::TemporalInconsistency,
        docker::Limitation::CollectionInterrupted,
    ] {
        assert!(
            !mutate(&|docker| docker.limitations.push(limitation.clone())),
            "{limitation:?}"
        );
    }
    assert!(!mutate(&|docker| docker.diagnostics.push(
        docker::DiscoveryDiagnostic {
            code: docker::DiagnosticCode::InspectionFailed,
            message: "gap".into(),
            instance_id: None,
        }
    )));
    // An identity gap alone is the one the function excuses.
    assert!(mutate(&|docker| docker
        .limitations
        .push(docker::Limitation::IdentityUnresolved)));
}

/// KVM run 48409859852, at the planner: Docker's native nftables backend
/// lists one `ip daddr <container> iifname != <bridge> drop` per container
/// in `raw-PREROUTING` (priority -300). A `host:self` INPUT allow is
/// delivered to this host, so with the host's deliverable destinations
/// observed completely the drops of other addresses cannot concern it;
/// before, they made the plan blocked ("the foreign rule cannot be fully
/// analyzed"), on every Docker nftables host, SSH allow included.
#[test]
fn a_host_self_allow_is_planned_beside_dockers_per_container_raw_drops() {
    use crate::backend::paths::Condition;
    let raw_drop = |address: &str, with_destination: bool| {
        let mut items = Vec::new();
        if with_destination {
            items.push(RuleItem::Match(Condition::DestinationAddress {
                negated: false,
                networks: vec![address.parse().unwrap()],
            }));
        }
        items.push(RuleItem::Match(Condition::InputInterface {
            negated: true,
            names: vec!["br-bd29ea4244de".into()],
        }));
        items.push(RuleItem::Statement(Statement::Drop));
        ForeignChain {
            source: "nftables".into(),
            family: "ip".into(),
            table: "docker-bridges".into(),
            name: "raw-PREROUTING".into(),
            base: Some(BaseChainHook {
                hook: Hook::Prerouting,
                priority: Some(-300),
                policy_drop: false,
                kind: Some("filter".into()),
            }),
            rules: vec![ForeignRule {
                handle: Some(102),
                items,
            }],
        }
    };
    let body = v2_rule("zone:lan", "host:self", "allow");
    let with_raw = |chain: ForeignChain, forget_local_table: bool| {
        let mut fixture = bare_host("allow", "", &body);
        fixture
            .backend
            .observation
            .ruleset
            .as_mut()
            .expect("a structured ruleset")
            .chains
            .push(chain);
        if forget_local_table {
            // A route dump without the local table: the host's deliverable
            // destinations are unknown.
            let mut host = fixture.observation.host();
            host.routes.records.clear();
            fixture.observation =
                snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
        }
        fixture
    };
    let conflicts = |plan: &DiagnosticPlan| {
        plan.operations
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::Diagnostic { detail, .. } => Some(detail.clone()),
                _ => None,
            })
            .any(|detail| detail.contains("raw-PREROUTING"))
    };
    // The container's address is not one of this host's: applicable.
    let plan = Planner::plan(&with_raw(raw_drop("172.31.70.10/32", true), false));
    assert_applicable(&plan);
    assert!(!conflicts(&plan));
    // It equals a host address (the fixture's 192.0.2.1): still refused.
    let plan = Planner::plan(&with_raw(raw_drop("192.0.2.1/32", true), false));
    assert!(conflicts(&plan), "{:?}", plan.applicability);
    assert!(matches!(
        plan.applicability,
        PlanApplicability::Blocked { .. }
    ));
    // The host's deliverable destinations are not observed: refused.
    let plan = Planner::plan(&with_raw(raw_drop("172.31.70.10/32", true), true));
    assert!(conflicts(&plan), "{:?}", plan.applicability);
    // A drop with no destination restriction: refused.
    let plan = Planner::plan(&with_raw(raw_drop("172.31.70.10/32", false), false));
    assert!(conflicts(&plan), "{:?}", plan.applicability);
}

// --- Owner decision, 2026-12-09: a deny default closes INPUT for both
// families, whatever the families of the policy's INPUT rules. ---

const V4_ONLY_ALLOW: &str = "[[rules]]\nid = \"ssh-v4\"\nsource = \"cidr:192.0.2.0/24\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n";
const V6_ALLOW: &str = "[[rules]]\nid = \"ssh-v6\"\nsource = \"cidr:2001:db8:1::/64\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 11\n";

fn input_operations(plan: &DiagnosticPlan, family: AddressFamily) -> (usize, usize, usize) {
    let defaults = plan
        .operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::SetManagedDefault {
                    path: PacketPath::Input,
                    action: Action::Deny,
                    family: f,
                    managed_resource: Some(_),
                } if *f == family
            )
        })
        .count();
    let states = plan
        .operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::ConnectionState {
                    path: PacketPath::Input,
                    family: f,
                    ..
                } if *f == family
            )
        })
        .count();
    let rules = plan
        .operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Input,
                    family: f,
                    ..
                } if *f == family
            )
        })
        .count();
    (defaults, states, rules)
}

/// The host's observed addresses are exactly `addresses`.
fn with_addresses(
    mut fixture: PlannerInput,
    addresses: &[(&str, crate::host::AddressScope)],
) -> PlannerInput {
    let mut host = fixture.observation.host();
    host.addresses.records = addresses
        .iter()
        .map(|(address, scope)| {
            let address: IpAddr = address.parse().unwrap();
            crate::host::InterfaceAddress {
                interface_index: Some(2),
                interface_name: Some("eth0".into()),
                address,
                prefix_length: Some(if address.is_ipv4() { 24 } else { 64 }),
                scope: *scope,
            }
        })
        .collect();
    fixture.observation =
        snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
    fixture
}

#[test]
fn an_ipv4_only_deny_policy_closes_ipv6_input_with_the_whole_baseline() {
    let plan = Planner::plan(&bare_host("deny", "", V4_ONLY_ALLOW));
    assert_applicable(&plan);
    // The IPv4 INPUT default, with its established/related, invalid and
    // loopback baseline (the connection state operation), and the same for
    // IPv6; the only rule is the IPv4 one.
    assert_eq!(input_operations(&plan, AddressFamily::Ipv4), (1, 1, 1));
    assert_eq!(input_operations(&plan, AddressFamily::Ipv6), (1, 1, 0));
    // Both defaults are ManyFW's own INPUT chains, named by the plan.
    let resources = plan
        .operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::SetManagedDefault {
                path: PacketPath::Input,
                managed_resource,
                ..
            } => managed_resource.clone(),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        resources,
        ["manyfw-input-v4".to_owned(), "manyfw-input-v6".to_owned()].into()
    );
}

#[test]
fn an_ipv6_rule_does_not_change_the_both_families_default() {
    let body = format!("{V4_ONLY_ALLOW}\n{V6_ALLOW}");
    let plan = Planner::plan(&bare_host("deny", "", &body));
    assert_applicable(&plan);
    assert_eq!(input_operations(&plan, AddressFamily::Ipv4), (1, 1, 1));
    assert_eq!(input_operations(&plan, AddressFamily::Ipv6), (1, 1, 1));
}

#[test]
fn an_allow_default_plans_no_input_default_for_either_family() {
    let plan = Planner::plan(&bare_host("allow", "", V4_ONLY_ALLOW));
    assert_applicable(&plan);
    assert_eq!(input_operations(&plan, AddressFamily::Ipv6), (0, 0, 0));
    assert_eq!(input_operations(&plan, AddressFamily::Ipv4).0, 0);
    assert!(plan.input_warnings.is_empty());
}

#[test]
fn a_family_the_host_cannot_enforce_is_refused_not_skipped() {
    for state in [CapabilityState::Unsupported, CapabilityState::Unknown] {
        let mut fixture = bare_host("deny", "", V4_ONLY_ALLOW);
        fixture.backend.capabilities.ipv6 = state;
        let plan = Planner::plan(&fixture);
        assert!(
            blocked_reasons(&plan).contains(&BlockReason::Capability {
                name: "ipv6".into(),
                state
            }),
            "{state:?}: {:?}",
            plan.applicability
        );
        // The IPv4 policy itself is still planned.
        assert_eq!(input_operations(&plan, AddressFamily::Ipv4).2, 1);
    }
    // An IPv4 limitation does not touch an allow-default policy of IPv4 rules.
    let mut fixture = bare_host("allow", "", V4_ONLY_ALLOW);
    fixture.backend.capabilities.ipv6 = CapabilityState::Unsupported;
    assert_applicable(&Planner::plan(&fixture));
}

#[test]
fn the_ipv6_closed_warning_is_given_only_when_it_can_matter() {
    use crate::host::AddressScope::{Global, Host, Link};
    let warning = vec![crate::backend::INPUT_IPV6_CLOSED_WARNING.to_owned()];
    assert_eq!(
        warning[0],
        "IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH if you reach this host over IPv6"
    );
    let v4 = ("192.0.2.1", Global);
    let global_v6 = ("2001:db8:1::5", Global);
    let link_v6 = ("fe80::1", Link);
    let loopback_v6 = ("::1", Host);
    let plan = |default: &str, body: &str, addresses: &[(&str, crate::host::AddressScope)]| {
        Planner::plan(&with_addresses(bare_host(default, "", body), addresses))
    };
    // Deny, no IPv6 INPUT allow, a global IPv6 address: warned.
    assert_eq!(
        plan("deny", V4_ONLY_ALLOW, &[v4, global_v6]).input_warnings,
        warning
    );
    // The warning is the plan's, so a deny default without rules gets it too.
    assert_eq!(plan("deny", "", &[v4, global_v6]).input_warnings, warning);
    // An IPv6 INPUT allow, only link-local and loopback IPv6, an allow default:
    // nothing to warn about.
    let both = format!("{V4_ONLY_ALLOW}\n{V6_ALLOW}");
    assert!(
        plan("deny", &both, &[v4, global_v6])
            .input_warnings
            .is_empty()
    );
    assert!(
        plan("deny", V4_ONLY_ALLOW, &[v4, link_v6, loopback_v6])
            .input_warnings
            .is_empty()
    );
    assert!(
        plan("allow", V4_ONLY_ALLOW, &[v4, global_v6])
            .input_warnings
            .is_empty()
    );
    // Addresses that were not observed completely cannot rule IPv6 out.
    let mut partial = with_addresses(bare_host("deny", "", V4_ONLY_ALLOW), &[v4, link_v6]);
    let mut host = partial.observation.host();
    host.addresses.completeness = crate::host::Completeness::Partial;
    partial.observation =
        snapshot::ObservationSnapshot::compose(partial.observation.docker(), host);
    assert_eq!(Planner::plan(&partial).input_warnings, warning);
}

/// Schema v1 had the same hole (its INPUT default followed the families of
/// the rules' sources): a v1 policy whose rules name IPv4 subnets only now
/// also gets the IPv6 INPUT default (owner decision, 2026-12-09).
#[test]
fn a_schema_v1_ipv4_only_deny_policy_closes_ipv6_input_too() {
    let mut fixture = input(CapabilityState::Supported);
    fixture.policy.zones.get_mut("lan").unwrap().subnets = vec!["192.0.2.0/24".parse().unwrap()];
    assert_eq!(fixture.policy.default_action, Action::Deny);
    let plan = Planner::plan(&fixture);
    assert_applicable(&plan);
    assert_eq!(input_operations(&plan, AddressFamily::Ipv4).0, 1);
    assert_eq!(input_operations(&plan, AddressFamily::Ipv6).0, 1);
    assert_eq!(input_operations(&plan, AddressFamily::Ipv6).2, 0);
}

/// Where another manager's INPUT chain cannot be stood beside, the refusal
/// says so in plain words, naming the manager when it can and why, next to
/// the unchanged ownership reason. Here the analysis reads no such chain.
#[test]
fn a_foreign_input_chain_refusal_names_the_manager_and_what_to_do() {
    let plan_beside = |resource: &str, chain: &str| {
        let mut fixture = bare_host("allow", "", &v2_rule("zone:lan", "host:self", "allow"));
        let observation = &mut fixture.backend.observation;
        observation.owned_table = Some(OwnedTableState::Verified {
            chains: ["input".to_owned()].into(),
        });
        observation.hooks.push(HookObservation {
            hook: Hook::Input,
            priority: Some(-300),
            present: CapabilityState::Supported,
        });
        observation
            .resources
            .extend(
                [AddressFamily::Ipv4, AddressFamily::Ipv6].map(|family| ResourceObservation {
                    name: resource.into(),
                    ownership: Ownership::Unknown,
                    path: PacketPath::Input,
                    family,
                    hook: Some(Hook::Input),
                }),
            );
        observation.ruleset = Some(ForeignRuleset {
            statements_observed: true,
            chains: vec![ForeignChain {
                source: "nftables".into(),
                family: "ip".into(),
                table: "filter".into(),
                name: chain.into(),
                base: None,
                rules: Vec::new(),
            }],
            ..Default::default()
        });
        Planner::plan(&fixture)
    };
    for (resource, chain, manager) in [
        ("filter/INPUT", "ufw-before-input", "ufw"),
        ("firewalld/filter_INPUT", "filter_INPUT", "firewalld"),
        ("filter/INPUT", "DOCKER-USER", "iptables"),
        ("site/input", "input", "unrecognized manager"),
    ] {
        let plan = plan_beside(resource, chain);
        let reasons = blocked_reasons(&plan);
        assert!(
            reasons.contains(&BlockReason::Ownership {
                resource: resource.into(),
                owner: Ownership::Unknown,
            }),
            "{reasons:?}"
        );
        let expected = format!(
            "one-step Apply is not supported beside another manager's INPUT chain ({manager}: {resource}). Nothing was changed. Manage this host's INPUT rules with the tool that owns that chain; ManyFW's discover, audit and plan stay read-only here (docs/SPECIFICATION.md, one-step Apply preconditions)"
        )
        .replace(
            "). Nothing",
            &format!("): the conflict analysis does not read {resource}. Nothing"),
        );
        assert!(
            reasons.contains(&BlockReason::Unknown { detail: expected }),
            "{resource}: {reasons:?}"
        );
    }
}

/// A host with another manager's INPUT base chain `site/input` (ADR-0007,
/// owner decision 2026-12-24), ManyFW's own table established.
fn beside_a_foreign_input_chain() -> PlannerInput {
    let mut fixture = bare_host("allow", "", &v2_rule("zone:lan", "host:self", "allow"));
    let observation = &mut fixture.backend.observation;
    observation.owned_table = Some(OwnedTableState::Verified {
        chains: ["input".to_owned()].into(),
    });
    observation.hooks.push(HookObservation {
        hook: Hook::Input,
        priority: Some(-300),
        present: CapabilityState::Supported,
    });
    observation
        .resources
        .extend(
            [AddressFamily::Ipv4, AddressFamily::Ipv6].map(|family| ResourceObservation {
                name: "site/input".into(),
                ownership: Ownership::Unknown,
                path: PacketPath::Input,
                family,
                hook: Some(Hook::Input),
            }),
        );
    observation.ruleset = Some(ForeignRuleset {
        statements_observed: true,
        chains: vec![ForeignChain {
            source: "nftables".into(),
            family: "inet".into(),
            table: "site".into(),
            name: "input".into(),
            base: Some(BaseChainHook {
                hook: Hook::Input,
                priority: Some(0),
                policy_drop: false,
                kind: Some("filter".into()),
            }),
            rules: Vec::new(),
        }],
        ..Default::default()
    });
    fixture
}

/// The planner's part of the exemption: every condition it rests on, and the
/// reason each one gives when it fails.
#[test]
fn a_foreign_input_chain_is_stood_beside_only_under_every_condition() {
    let plan = Planner::plan(&beside_a_foreign_input_chain());
    assert_applicable(&plan);
    assert!(
        plan.input_warnings.iter().any(
            |warning| warning.contains("(unrecognized manager: site/input)")
                && warning.contains("ManyFW does not manage")
                // An allow default closes nothing of the manager's.
                && !warning.contains("deny default")
        ),
        "{:?}",
        plan.input_warnings
    );

    let refused = |change: &dyn Fn(&mut PlannerInput), why: &str| {
        let mut fixture = beside_a_foreign_input_chain();
        change(&mut fixture);
        let plan = Planner::plan(&fixture);
        let reasons = blocked_reasons(&plan);
        assert!(
            reasons.iter().any(|reason| matches!(
                reason,
                BlockReason::Unknown { detail } if detail.contains(why)
            )),
            "{why}: {reasons:?}"
        );
        assert!(plan.input_warnings.is_empty(), "{why}");
    };
    fn ruleset(fixture: &mut PlannerInput) -> &mut ForeignRuleset {
        fixture.backend.observation.ruleset.as_mut().unwrap()
    }
    // No owned-table scope.
    refused(
        &|fixture| fixture.backend.observation.owned_table = None,
        "ManyFW's own INPUT chain is not established",
    );
    // A ruleset not fully read.
    refused(
        &|fixture| ruleset(fixture).statements_observed = false,
        "statements were not observed",
    );
    refused(
        &|fixture| ruleset(fixture).unanalysable.push("flowtable fast".into()),
        "cannot read (flowtable fast)",
    );
    // Hook order: at, before, or not known to be after ManyFW's chain.
    for (priority, why) in [
        (Some(-300), "at priority -300"),
        (Some(-450), "at priority -450"),
        (None, "at an unknown priority"),
    ] {
        refused(
            &move |fixture| {
                ruleset(fixture).chains[0].base.as_mut().unwrap().priority = priority;
            },
            why,
        );
    }
}
