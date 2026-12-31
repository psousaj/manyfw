//! Drops of `docker:` services against the containers live at Apply and at
//! `forward-check`: a deny keeps covering a service that moved into, or out
//! of, the host's network namespace.

use super::*;
use crate::dry_run::tests::schema_v2_input;
use manyfw_core::backend::{PlanApplicability, Planner, PlannerInput};
use manyfw_core::docker::{
    CollectionOutcome, Completeness, ContainerObservation, DockerDiscoveryResult, Limitation,
    NetworkMode, PublicationMechanism,
};

fn published_web() -> ContainerObservation {
    let mut web =
        manyfw_core::fixtures::container_with_endpoint("web", 8201, PublicationMechanism::Nat);
    web.logical_identity.as_mut().unwrap().value = "docker:web".into();
    web.observed_endpoints[0].container_addresses[0].address = "172.17.0.2".parse().unwrap();
    web
}

fn host_web(id: &str) -> ContainerObservation {
    let mut web = published_web();
    web.instance.id = id.into();
    web.observed_endpoints.clear();
    web.network_mode = NetworkMode::Host;
    web
}

fn docker_of(containers: Vec<ContainerObservation>) -> DockerDiscoveryResult {
    let mut docker = schema_v2_input().observation.docker();
    let host_network = containers
        .iter()
        .any(|container| container.network_mode == NetworkMode::Host);
    docker.containers = containers;
    docker.outcome = CollectionOutcome::Complete;
    docker.completeness = Completeness::Complete;
    docker.diagnostics.clear();
    docker.limitations = host_network
        .then_some(Limitation::HostNetworkRequiresHostDiscovery)
        .into_iter()
        .collect();
    docker
}

/// A deny of `docker:web` port 8080, planned on `containers`.
pub(crate) fn web_deny(containers: Vec<ContainerObservation>) -> PlannerInput {
    let mut input = schema_v2_input();
    input.policy.default_action = manyfw_core::Action::Allow;
    let mut rule = input.policy.rules[0].clone();
    rule.id = "no-web".into();
    rule.destination = Selector::Docker("web".into());
    rule.ports = manyfw_core::PortScope::Specific(vec![manyfw_core::PortRange {
        start: 8080,
        end: 8080,
    }]);
    rule.action = Action::Deny;
    rule.priority = 10;
    input.policy.rules = vec![rule];
    input.observation = manyfw_core::snapshot::ObservationSnapshot::compose(
        docker_of(containers),
        input.observation.host(),
    );
    input
        .backend
        .observation
        .hooks
        .push(manyfw_core::backend::HookObservation {
            hook: manyfw_core::backend::Hook::Prerouting,
            priority: Some(-100),
            present: manyfw_core::backend::CapabilityState::Supported,
        });
    input
}

fn transaction(containers: Vec<ContainerObservation>) -> TransactionPlan {
    let input = web_deny(containers);
    let plan = Planner::plan(&input);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{:?}",
        plan.unknowns
    );
    let bundle = crate::ApplyBundle {
        input,
        plan,
        owned_state_binding: None,
    };
    crate::bound_transaction_plan(&bundle, "owned-state", "mfw-drop".into(), "fp".into(), 60)
        .unwrap()
}

fn final_check(plan: &TransactionPlan, live: DockerDiscoveryResult) -> TxResult<()> {
    validate_forward_targets_from(plan, || live, || Ok((Vec::new(), Vec::new())), &|| {
        Ok(Vec::new())
    })
}

fn forward_check(plan: &TransactionPlan, live: &DockerDiscoveryResult) -> TxResult<Option<String>> {
    super::forward_check::check_forward_bindings_for_tests(
        plan,
        live,
        &Ok((Vec::new(), Vec::new())),
        &Default::default(),
        &|| Ok(Vec::new()),
    )
}

#[test]
fn a_drop_planned_on_input_is_revalidated_against_live_containers() {
    let plan = transaction(vec![host_web("web-1")]);
    let mut revalidated = false;
    run_after_forward_revalidation(
        &plan,
        || {
            revalidated = true;
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    assert!(revalidated);
    let planned = docker_of(vec![host_web("web-1")]);
    final_check(&plan, planned.clone()).unwrap();
    assert_eq!(forward_check(&plan, &planned).unwrap(), None);
    // Redeployed bridged, with a published port the plan has no drop for.
    let redeployed = docker_of(vec![published_web()]);
    let refused = final_check(&plan, redeployed.clone())
        .unwrap_err()
        .to_string();
    assert!(refused.contains("publishes host port 8201"), "{refused}");
    let drift = forward_check(&plan, &redeployed).unwrap().unwrap();
    assert!(drift.contains("publishes host port 8201"), "{drift}");
    // Live Docker not completely observed: neither can tell.
    let mut partial = planned;
    partial.outcome = CollectionOutcome::Partial;
    partial.completeness = Completeness::Partial;
    partial.limitations = vec![Limitation::InspectionFailed];
    assert!(final_check(&plan, partial.clone()).is_err());
    assert!(forward_check(&plan, &partial).is_err());
}

#[test]
fn a_host_replica_started_after_a_forward_drop_is_drift() {
    let plan = transaction(vec![published_web()]);
    let with = |replica: ContainerObservation| docker_of(vec![published_web(), replica]);
    let mut sharer = host_web("web-2");
    let mut agent = host_web("agent-1");
    agent.logical_identity.as_mut().unwrap().value = "docker:agent".into();
    sharer.network_mode = NetworkMode::Container("agent-1".into());
    for live in [
        with(host_web("web-2")),
        docker_of(vec![published_web(), agent, sharer.clone()]),
    ] {
        let drift = forward_check(&plan, &live).unwrap().unwrap_or_default();
        assert!(drift.contains("host network namespace"), "{drift}");
        let refused = final_check(&plan, live).unwrap_err().to_string();
        assert!(refused.contains("host network namespace"), "{refused}");
    }
    // A target that is gone: it cannot be told.
    let unresolved = with(sharer);
    assert!(forward_check(&plan, &unresolved).is_err());
    assert!(final_check(&plan, unresolved).is_err());
}

#[test]
fn forward_check_reads_docker_for_a_drop_on_input() {
    let plan = transaction(vec![host_web("web-1")]);
    let record = TransactionRecord {
        plan,
        state: manyfw_core::transaction::TransactionState::Confirmed,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: Some("after".into()),
        progress: vec![],
        diagnostics: vec![],
    };
    for (found, status) in [(None, "in_sync"), (Some("moved".to_owned()), "drifted")] {
        let report = super::forward_check::check_confirmed_plan(
            Ok(Some(record.clone())),
            |_| Ok(()),
            |_| Ok(found),
        );
        assert_eq!(
            serde_json::to_value(&report).unwrap()["status"],
            status,
            "{report:?}"
        );
    }
}
