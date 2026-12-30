//! Apply's Docker revalidations with a container that has no identity (#65
//! stage 6; owner decision of 2026-12-09, tier 2): Docker's discovery is
//! then Partial for that reason alone, which every consumer that reads
//! publications, addresses and networks (never identities) accepts, reading
//! the container as an anonymous identity of its own (`container:<id>`).
//! Every other gap still refuses, and a plan with a `docker:` source, which
//! is matched by identity, keeps the strict rule.

use super::tests::{
    FORWARD_CALLS, RecordingProbe, add_late_publication, bind, refusal, schema_v2_input,
};
use super::*;
use crate::nft_apply::{docker_observed_completely, validate_closure_inventory};
use manyfw_core::backend::Planner;
use manyfw_core::docker::{
    CollectionOutcome, Completeness, ContainerObservation, DiagnosticCode, DiscoveryDiagnostic,
    DockerDiscoveryResult, Limitation, NetworkDiscovery,
};

/// `docker` with one more container that has no identity, and so Partial
/// for that reason alone (networks observed completely).
pub(crate) fn with_unidentified(
    mut docker: DockerDiscoveryResult,
    publishes: Option<u16>,
) -> DockerDiscoveryResult {
    let mut anonymous: ContainerObservation = manyfw_core::fixtures::container_with_endpoint(
        "anon",
        publishes.unwrap_or(1),
        manyfw_core::docker::PublicationMechanism::Nat,
    );
    anonymous.logical_identity = None;
    if publishes.is_none() {
        anonymous.observed_endpoints.clear();
    }
    docker.containers.push(anonymous);
    docker.outcome = CollectionOutcome::Partial;
    docker.completeness = Completeness::Partial;
    docker.diagnostics.push(DiscoveryDiagnostic {
        code: DiagnosticCode::IdentityUnresolved,
        message: "container has no valid ManyFW or Compose service identity".into(),
        instance_id: Some("anon-1".into()),
    });
    docker.limitations.push(Limitation::IdentityUnresolved);
    if docker.networks.is_none() {
        docker.networks = Some(NetworkDiscovery {
            outcome: CollectionOutcome::Complete,
            networks: Vec::new(),
        });
    }
    docker
}

pub(crate) type Gap = (&'static str, fn(&mut DockerDiscoveryResult));

/// Every other way Docker's observation is incomplete.
pub(crate) const GAPS: [Gap; 6] = [
    ("inspection failed", |docker| {
        docker.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::InspectionFailed,
            message: "gap".into(),
            instance_id: None,
        });
        docker.limitations.push(Limitation::InspectionFailed);
    }),
    ("malformed container", |docker| {
        docker.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::MalformedContainer,
            message: "gap".into(),
            instance_id: None,
        });
        docker.limitations.push(Limitation::MalformedContainer);
    }),
    ("temporal inconsistency", |docker| {
        docker.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::TemporalInconsistency,
            message: "gap".into(),
            instance_id: None,
        });
        docker.limitations.push(Limitation::TemporalInconsistency);
    }),
    ("networks not observed", |docker| {
        docker.limitations.push(Limitation::NetworksNotObserved);
        docker.networks = None;
    }),
    ("host network needs host discovery", |docker| {
        docker
            .limitations
            .push(Limitation::HostNetworkRequiresHostDiscovery);
    }),
    ("collection interrupted", |docker| {
        docker.limitations.push(Limitation::CollectionInterrupted);
        docker.outcome = CollectionOutcome::Malformed;
    }),
];

pub(crate) fn with_gap(docker: &DockerDiscoveryResult, gap: &Gap) -> DockerDiscoveryResult {
    let mut docker = docker.clone();
    (gap.1)(&mut docker);
    docker
}

/// The one predicate every revalidation shares.
#[test]
fn the_shared_predicate_accepts_only_an_identity_gap_and_only_for_non_source_plans() {
    let complete = schema_v2_input().observation.docker();
    let partial = with_unidentified(complete.clone(), None);
    assert!(
        docker_observed_completely(&complete, false) && docker_observed_completely(&complete, true)
    );
    // The identity gap alone: accepted, unless the plan has a `docker:` source.
    assert!(docker_observed_completely(&partial, false));
    assert!(!docker_observed_completely(&partial, true));
    for gap in &GAPS {
        let gapped = with_gap(&partial, gap);
        assert!(!docker_observed_completely(&gapped, false), "{}", gap.0);
        assert!(!docker_observed_completely(&gapped, true), "{}", gap.0);
    }
    // Unavailable Docker is not complete either (callers that allow it say so).
    let mut unavailable = complete;
    unavailable.outcome = CollectionOutcome::Unavailable;
    assert!(!docker_observed_completely(&unavailable, false));
}

/// Apply's and the dry run's revalidation of the publications a deny default
/// closes (`revalidate_forward_docker`) and the backend's repeat of it
/// (`validate_closure_inventory`).
#[test]
fn the_deny_default_closures_are_revalidated_with_an_unidentified_container() {
    let input = schema_v2_input();
    let plan = Planner::plan(&input);
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    let transaction = crate::bound_transaction_plan(
        &bundle,
        "owned-state",
        "mfw-unidentified".into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    let planned = input.observation.docker();
    let live = with_unidentified(planned.clone(), None);
    // Accepted: nothing it publishes is closed that was not reviewed.
    crate::revalidate_forward_docker(&bundle, &live).unwrap();
    validate_closure_inventory(&transaction, &live).unwrap();
    // Every other gap refuses, in both.
    for gap in &GAPS {
        let gapped = with_gap(&live, gap);
        let error = crate::revalidate_forward_docker(&bundle, &gapped).unwrap_err();
        assert!(
            error.contains("cannot be observed completely"),
            "{}: {error}",
            gap.0
        );
        assert!(
            validate_closure_inventory(&transaction, &gapped).is_err(),
            "{}",
            gap.0
        );
    }
    // A publication of the unidentified container is a closure that was not
    // reviewed: a stale plan, named as `container:<id>`.
    let published = with_unidentified(planned.clone(), Some(9091));
    let error = crate::revalidate_forward_docker(&bundle, &published).unwrap_err();
    assert!(
        error.contains("publications the FORWARD default closes changed"),
        "{error}"
    );
    assert!(error.contains("container:anon-1"), "{error}");
    assert!(validate_closure_inventory(&transaction, &published).is_err());
    // The same publication of an identified container is refused as before.
    let mut late = planned;
    add_late_publication(&mut late);
    assert!(crate::revalidate_forward_docker(&bundle, &late).is_err());
}

/// The dry run runs the same revalidations on live Docker.
#[test]
fn the_dry_run_revalidates_docker_with_an_unidentified_container() {
    let input = schema_v2_input();
    let bundle = bind(&input);
    let live = with_unidentified(input.observation.docker(), None);
    let probe = RecordingProbe::new(live.clone());
    let report = dry_run_apply(&probe, true, 60, || Ok(bundle.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    assert_eq!(probe.calls(), FORWARD_CALLS);
    for gap in &GAPS {
        let probe = RecordingProbe::new(with_gap(&live, gap));
        let error = refusal(dry_run_apply(&probe, true, 60, || Ok(bundle.clone())));
        assert_eq!(error.check, "forward_docker_revalidation", "{}", gap.0);
    }
}

/// A plan with a `docker:` source keeps the strict rule: its set is matched
/// by identity, so an unidentified container is an evidence gap there.
#[test]
fn a_docker_source_plan_keeps_the_strict_revalidation() {
    const FORWARD_GOLDEN: &str = include_str!(
        "../../../manyfw-core/tests/golden/planner/v2-docker-source-forward-deny-default.json"
    );
    let input = schema_v2_input();
    let plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(FORWARD_GOLDEN).unwrap();
    assert!(crate::plan_consumes_docker_sources(&plan));
    assert!(crate::bundle_has_forward_default(&crate::ApplyBundle {
        input: input.clone(),
        plan: plan.clone(),
        owned_state_binding: None,
    }));
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    let partial = with_unidentified(input.observation.docker(), None);
    let error = crate::revalidate_forward_docker(&bundle, &partial).unwrap_err();
    assert!(error.contains("cannot be observed completely"), "{error}");
}

/// A host-network container publishes nothing through Docker (owner decision
/// 2026-12-30): Apply's revalidations accept its limitation as the planner
/// does, and still refuse it beside any other gap.
#[test]
fn the_deny_default_closures_are_revalidated_with_a_host_network_container() {
    let input = schema_v2_input();
    let plan = Planner::plan(&input);
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan,
        owned_state_binding: None,
    };
    let transaction = crate::bound_transaction_plan(
        &bundle,
        "owned-state",
        "mfw-hostnet".into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    let mut live = input.observation.docker();
    let mut hosted: ContainerObservation = manyfw_core::fixtures::container_with_endpoint(
        "hosted",
        1,
        manyfw_core::docker::PublicationMechanism::Nat,
    );
    hosted.observed_endpoints.clear();
    hosted.network_mode = manyfw_core::docker::NetworkMode::Host;
    live.containers.push(hosted);
    live.limitations
        .push(Limitation::HostNetworkRequiresHostDiscovery);
    assert!(docker_observed_completely(&live, false));
    crate::revalidate_forward_docker(&bundle, &live).unwrap();
    validate_closure_inventory(&transaction, &live).unwrap();
    for gap in GAPS
        .iter()
        .filter(|gap| gap.0 != "host network needs host discovery")
    {
        let gapped = with_gap(&live, gap);
        assert!(!docker_observed_completely(&gapped, false), "{}", gap.0);
        assert!(
            crate::revalidate_forward_docker(&bundle, &gapped).is_err(),
            "{}",
            gap.0
        );
        assert!(
            validate_closure_inventory(&transaction, &gapped).is_err(),
            "{}",
            gap.0
        );
    }
}

/// A drop planned on INPUT for a host-network `docker:web` is compared with
/// the live containers like a FORWARD one: redeployed bridged with a
/// published port, the plan is stale.
#[test]
fn a_drop_planned_on_input_revalidates_docker_before_apply() {
    use crate::nft_apply::tests_docker_drops::web_deny;
    let mut published = manyfw_core::fixtures::container_with_endpoint(
        "web",
        8201,
        manyfw_core::docker::PublicationMechanism::Nat,
    );
    published.logical_identity.as_mut().unwrap().value = "docker:web".into();
    let mut hosted = published.clone();
    hosted.observed_endpoints.clear();
    hosted.network_mode = manyfw_core::docker::NetworkMode::Host;
    let input = web_deny(vec![hosted]);
    let bytes = bind(&input);
    let planned = input.observation.docker();
    let mut redeployed = planned.clone();
    redeployed.containers = vec![published];
    redeployed.limitations.clear();
    let bundle = crate::ApplyBundle {
        input: input.clone(),
        plan: Planner::plan(&input),
        owned_state_binding: None,
    };
    crate::revalidate_forward_docker(&bundle, &planned).unwrap();
    assert!(crate::revalidate_forward_docker(&bundle, &redeployed).is_err());
    let probe = RecordingProbe::new(planned);
    let report = dry_run_apply(&probe, true, 60, || Ok(bytes.clone())).unwrap();
    assert_eq!(report.status, "would_apply");
    assert_eq!(probe.calls(), FORWARD_CALLS);
    let probe = RecordingProbe::new(redeployed);
    let error = refusal(dry_run_apply(&probe, true, 60, || Ok(bytes.clone())));
    assert_eq!(error.check, "forward_docker_revalidation");
}
