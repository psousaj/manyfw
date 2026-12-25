use super::*;
use crate::dry_run::unidentified_tests::{GAPS, with_gap, with_unidentified};
use crate::nft_apply::check_source_set_networks;
use crate::nft_apply::tests::{
    explicit_forward_host, forward_target_observation, forward_target_plan, interrupted_fixture,
};
use crate::nft_apply::{
    NatCheck, build_apply_document, publication_addresses_overlap,
    validate_forward_docker_targets_with,
};
use manyfw_core::backend::{AddressFamily, PlanOperation};
use manyfw_core::docker::{Completeness, DockerDiscoveryResult};
use manyfw_core::transaction::TransactionState;
use manyfw_core::transaction::{FileStore, TransactionStore};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};

fn confirmed(plan: TransactionPlan) -> TransactionRecord {
    TransactionRecord {
        plan,
        state: TransactionState::Confirmed,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: Some("post-apply".into()),
        progress: vec![],
        diagnostics: vec![],
    }
}

fn forward_listing(plan: &TransactionPlan) -> Value {
    let document: Value = serde_json::from_str(&build_apply_document(plan, None).unwrap()).unwrap();
    let objects: Vec<_> = document["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("add").or_else(|| entry.get("create")))
        .cloned()
        .collect();
    json!({"nftables": objects})
}

fn check_mapping(observed: &DockerDiscoveryResult, verify_nat: bool) -> Report {
    let plan = forward_target_plan();
    let listed = forward_listing(&plan);
    check_confirmed_plan(
        Ok(Some(confirmed(plan))),
        |plan| NftBackend::verify_interrupted_plan(plan, &listed),
        |plan| {
            check_forward_docker_targets_with(
                plan,
                observed,
                |_| Ok(NatCheck::verified(verify_nat)),
                ForwardDrift::Publication,
            )
        },
    )
}

#[test]
fn forward_check_is_in_sync_with_verified_live_targets() {
    let report = check_mapping(
        &forward_target_observation("172.18.0.20", explicit_forward_host()),
        true,
    );
    assert!(report.is_success());
    assert_eq!(json!(report), json!({"status": "in_sync", "details": []}));
}

#[test]
fn forward_check_follows_a_readdressed_container_and_reports_publication_drift() {
    // Drops match the publication, so a container recreated or readdressed
    // behind the same host port is still covered.
    let readdressed = check_mapping(
        &forward_target_observation("172.18.0.21", explicit_forward_host()),
        true,
    );
    assert_eq!(
        readdressed.status,
        Status::InSync,
        "{:?}",
        readdressed.details
    );

    // The publication is gone: the drop matches nothing of the service.
    let mut no_publication = forward_target_observation("172.18.0.20", explicit_forward_host());
    no_publication.containers[0].observed_endpoints.clear();
    // The host port now serves another identity: the drop blocks it.
    let mut other_identity = forward_target_observation("172.18.0.20", explicit_forward_host());
    let mut intruder = other_identity.containers[0].clone();
    other_identity.containers[0].observed_endpoints.clear();
    intruder.logical_identity.as_mut().unwrap().value = "docker:other".into();
    other_identity.containers.push(intruder);
    for (observation, expected) in [
        (no_publication, "no longer publishes host port 18080"),
        (other_identity, "published by a different identity"),
    ] {
        let report = check_mapping(&observation, true);
        assert_eq!(report.status, Status::Drifted);
        assert!(!report.is_success());
        assert!(report.details[0].contains(expected), "{:?}", report.details);
        assert!(report.details[0].contains("re-plan, bind, and Apply"));
    }
}

#[test]
fn apply_still_requires_the_planned_container_targets() {
    // At Apply the reviewed plan must still describe the live containers.
    let plan = forward_target_plan();
    let drift = check_forward_docker_targets_with(
        &plan,
        &forward_target_observation("172.18.0.21", explicit_forward_host()),
        |_| Ok(NatCheck::verified(true)),
        ForwardDrift::Targets,
    )
    .unwrap();
    assert!(drift.is_some_and(|detail| detail.contains("since planning")));
}

fn with_planned_host_address(address: Option<std::net::IpAddr>) -> TransactionPlan {
    let mut plan = forward_target_plan();
    for operation in &mut plan.operations {
        if let Some(PlanOperation::EnsureRule { host_address, .. }) =
            operation.planned_operation.as_mut()
        {
            **host_address = address;
        }
    }
    plan
}

fn publication_drift(
    plan: &TransactionPlan,
    observed: &DockerDiscoveryResult,
) -> (
    TxResult<Option<String>>,
    Vec<manyfw_linux::DockerNatMapping>,
) {
    let checked = std::cell::RefCell::new(Vec::new());
    let result = check_forward_docker_targets_with(
        plan,
        observed,
        |mapping| {
            checked.borrow_mut().push(mapping.clone());
            Ok(NatCheck::verified(true))
        },
        ForwardDrift::Publication,
    );
    (result, checked.into_inner())
}

/// Another running identity publishing tcp 18080 with `family`/`address`.
fn add_other_identity(
    observation: &mut DockerDiscoveryResult,
    family: manyfw_core::docker::IpFamily,
    address: Option<std::net::IpAddr>,
    container_address: &str,
) {
    let mut other = observation.containers[0].clone();
    other.logical_identity.as_mut().unwrap().value = "docker:other".into();
    other.instance.id = "other-instance".into();
    let endpoint = &mut other.observed_endpoints[0];
    endpoint.instance_id = "other-instance".into();
    endpoint.family = family;
    endpoint.host.address = address;
    endpoint.container_addresses[0].address = container_address.parse().unwrap();
    observation.containers.push(other);
}

#[test]
fn forward_check_verifies_the_live_publication_not_the_planned_container() {
    // Same host tuple, recreated with a new container port and address: the
    // drop still covers it, and the live DNAT is verified as it is now.
    let mut recreated = forward_target_observation("172.18.0.33", explicit_forward_host());
    recreated.containers[0].observed_endpoints[0].container_port = 9090;
    let (drift, checked) = publication_drift(&forward_target_plan(), &recreated);
    assert_eq!(drift.unwrap(), None);
    assert_eq!(checked.len(), 1);
    assert_eq!(checked[0].container_port, 9090);
    assert_eq!(
        checked[0].targets,
        ["172.18.0.33".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(checked[0].host_address, explicit_forward_host());
    // Apply stays strict: a new container port is not the reviewed plan.
    let strict = check_forward_docker_targets_with(
        &forward_target_plan(),
        &recreated,
        |_| Ok(NatCheck::verified(true)),
        ForwardDrift::Targets,
    )
    .unwrap();
    assert!(strict.is_some_and(|detail| detail.contains("since planning")));

    // A wildcard drop covers a publication on one address of its family,
    // verified at that observed address.
    let narrowed = forward_target_observation("172.18.0.20", explicit_forward_host());
    let (drift, checked) = publication_drift(&with_planned_host_address(None), &narrowed);
    assert_eq!(drift.unwrap(), None);
    assert_eq!(checked[0].host_address, explicit_forward_host());

    // A drop on one address does not cover the publication once it moved to
    // another address, or widened to all of them.
    for moved in [Some("192.0.2.99".parse().unwrap()), None] {
        let (drift, _) = publication_drift(
            &forward_target_plan(),
            &forward_target_observation("172.18.0.20", moved),
        );
        assert!(
            drift
                .unwrap()
                .is_some_and(|detail| detail.contains("address no planned drop matches")),
            "{moved:?}"
        );
    }
}

/// The forward target plan with a second drop for the same identity,
/// protocol, and port on another host address.
fn two_address_plan() -> TransactionPlan {
    let mut plan = forward_target_plan();
    let index = plan
        .operations
        .iter()
        .position(|operation| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::EnsureRule { .. })
            )
        })
        .unwrap();
    let mut sibling = plan.operations[index].clone();
    if let Some(PlanOperation::EnsureRule {
        rule_id,
        host_address,
        ..
    }) = sibling.planned_operation.as_mut()
    {
        *rule_id = format!("{rule_id}-second-address");
        **host_address = Some(second_address());
    }
    plan.operations.push(sibling);
    plan
}

fn second_address() -> std::net::IpAddr {
    "192.0.2.11".parse().unwrap()
}

/// The identity publishing container port 8080 on both planned addresses.
fn two_address_observation() -> DockerDiscoveryResult {
    let mut observation = forward_target_observation("172.18.0.20", explicit_forward_host());
    let mut second = observation.containers[0].observed_endpoints[0].clone();
    second.host.address = Some(second_address());
    observation.containers[0].observed_endpoints.push(second);
    observation
}

#[test]
fn forward_check_matches_the_planned_publication_set() {
    // Unchanged: both drops intact, each verified on its own address.
    let (drift, checked) = publication_drift(&two_address_plan(), &two_address_observation());
    assert_eq!(drift.unwrap(), None);
    let mut verified = checked
        .iter()
        .map(|mapping| mapping.host_address)
        .collect::<Vec<_>>();
    verified.sort();
    assert_eq!(verified, [explicit_forward_host(), Some(second_address())]);

    // Loss: the publication on one planned address is gone.
    let mut lost = two_address_observation();
    lost.containers[0].observed_endpoints.pop();
    let detail = publication_drift(&two_address_plan(), &lost)
        .0
        .unwrap()
        .unwrap();
    assert!(
        detail.contains("no longer publishes host port 18080 on 192.0.2.11"),
        "{detail}"
    );

    // Widening: a third address no planned drop matches.
    let mut widened = two_address_observation();
    let mut third = widened.containers[0].observed_endpoints[0].clone();
    third.host.address = Some("192.0.2.12".parse().unwrap());
    widened.containers[0].observed_endpoints.push(third);
    let detail = publication_drift(&two_address_plan(), &widened)
        .0
        .unwrap()
        .unwrap();
    assert!(detail.contains("no planned drop matches"), "{detail}");
}

#[test]
fn forward_check_other_identity_overlap_is_family_aware() {
    use manyfw_core::docker::IpFamily;
    let wildcard = with_planned_host_address(None);
    // Another identity's IPv6 wildcard on the same port is not the IPv4
    // publication the drop matches.
    let mut ipv6_wildcard = forward_target_observation("172.18.0.20", None);
    add_other_identity(&mut ipv6_wildcard, IpFamily::Ipv6, None, "fd00::2");
    assert_eq!(
        publication_drift(&wildcard, &ipv6_wildcard).0.unwrap(),
        None
    );

    // A same-family specific address overlaps a wildcard drop.
    let mut specific = forward_target_observation("172.18.0.20", None);
    add_other_identity(
        &mut specific,
        IpFamily::Ipv4,
        Some("192.0.2.77".parse().unwrap()),
        "172.18.0.40",
    );
    assert!(
        publication_drift(&wildcard, &specific)
            .0
            .unwrap()
            .is_some_and(|detail| detail.contains("different identity"))
    );
    // ...and a same-family wildcard overlaps a drop on one address, while
    // another specific address does not.
    let mut other_wildcard = forward_target_observation("172.18.0.20", explicit_forward_host());
    add_other_identity(&mut other_wildcard, IpFamily::Ipv4, None, "172.18.0.40");
    assert!(
        publication_drift(&forward_target_plan(), &other_wildcard)
            .0
            .unwrap()
            .is_some()
    );
    let mut elsewhere = forward_target_observation("172.18.0.20", explicit_forward_host());
    add_other_identity(
        &mut elsewhere,
        IpFamily::Ipv4,
        Some("192.0.2.77".parse().unwrap()),
        "172.18.0.40",
    );
    assert_eq!(
        publication_drift(&forward_target_plan(), &elsewhere)
            .0
            .unwrap(),
        None
    );
}

#[test]
fn another_translation_to_the_published_port_refuses_apply_and_is_drift() {
    let observation = forward_target_observation("172.18.0.20", explicit_forward_host());
    let conflicting = |_: &manyfw_linux::DockerNatMapping| {
        Ok(NatCheck {
            verified: true,
            conflicting: vec!["nft ip other-nat pre: dnat".into()],
            identities: Vec::new(),
            same_target: Vec::new(),
        })
    };
    let error =
        validate_forward_docker_targets_with(&forward_target_plan(), &observation, conflicting)
            .unwrap_err();
    let TransactionError::Backend(reason) = &error else {
        panic!("{error:?}");
    };
    assert!(
        reason.contains("another destination translation"),
        "{reason}"
    );
    assert!(reason.contains("nft ip other-nat pre: dnat"));

    // One that appears after Apply is reported by forward-check as drift,
    // even where it also stops Docker's own mapping from verifying.
    for verified in [true, false] {
        let plan = forward_target_plan();
        let listed = forward_listing(&plan);
        let report = check_confirmed_plan(
            Ok(Some(confirmed(plan))),
            |plan| NftBackend::verify_interrupted_plan(plan, &listed),
            |plan| {
                check_forward_docker_targets_with(
                    plan,
                    &observation,
                    |_| {
                        Ok(NatCheck {
                            verified,
                            conflicting: vec!["iptables-save nat PREROUTING: DNAT target".into()],
                            identities: Vec::new(),
                            same_target: Vec::new(),
                        })
                    },
                    ForwardDrift::Publication,
                )
            },
        );
        assert_eq!(report.status, Status::Drifted);
        assert!(report.details[0].contains("another destination translation"));
        assert!(report.details[0].contains("re-plan, bind, and Apply"));
    }
}

#[test]
fn publication_address_overlap_never_crosses_families() {
    let v4 = AddressFamily::Ipv4;
    let v6 = AddressFamily::Ipv6;
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let b: std::net::IpAddr = "192.0.2.2".parse().unwrap();
    assert!(publication_addresses_overlap(None, v4, None, v4));
    assert!(!publication_addresses_overlap(None, v4, None, v6));
    assert!(publication_addresses_overlap(None, v4, Some(a), v4));
    assert!(publication_addresses_overlap(Some(a), v4, Some(a), v4));
    assert!(!publication_addresses_overlap(Some(a), v4, Some(b), v4));
    assert!(!publication_addresses_overlap(Some(a), v6, None, v6));
}

#[test]
fn forward_check_does_not_query_docker_without_forward_rules() {
    let (plan, _, listing) = interrupted_fixture();
    let report = check_confirmed_plan(
        Ok(Some(confirmed(plan))),
        |plan| NftBackend::verify_interrupted_plan(plan, &listing),
        |_| panic!("Docker must not be queried"),
    );
    assert!(report.is_success());
    assert_eq!(
        json!(report),
        json!({"status": "no_forward_rules", "details": []})
    );
}

#[test]
fn forward_check_is_unknown_with_incomplete_docker_or_unverified_dnat() {
    let mut observation = forward_target_observation("172.18.0.20", explicit_forward_host());
    let unverified_dnat = check_mapping(&observation, false);
    observation.completeness = Completeness::Partial;
    let incomplete = check_mapping(&observation, true);
    for report in [unverified_dnat, incomplete] {
        assert_eq!(report.status, Status::Unknown);
        assert!(!report.is_success());
        assert!(!report.details.is_empty());
    }
}

#[test]
fn forward_check_requires_a_confirmed_record_and_matching_owned_chain() {
    let missing = check_confirmed_plan(
        Ok(None),
        |_| panic!("owned table must not be queried without a record"),
        |_| panic!("Docker must not be queried without a record"),
    );
    assert_eq!(
        json!(missing),
        json!({"status":"unknown", "details":["no confirmed ManyFW transaction"]})
    );

    let plan = forward_target_plan();
    let mut listing = forward_listing(&plan);
    let rule = listing["nftables"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    assert_eq!(rule["rule"]["chain"], "forward");
    rule["rule"]["chain"] = json!("input"); // Keep the exact expression and ownership comment.
    let mismatched = check_confirmed_plan(
        Ok(Some(confirmed(plan))),
        |plan| NftBackend::verify_interrupted_plan(plan, &listing),
        |_| panic!("Docker must not be queried if ownership verification fails"),
    );
    assert_eq!(mismatched.status, Status::Unknown);
    assert!(!mismatched.is_success());
}

#[test]
fn forward_check_reads_latest_filestore_confirmation_without_repairing_permissions() {
    let now = SystemTime::now();
    let nonce = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "manyfw-forward-check-{}-{nonce}",
        std::process::id()
    ));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    // SAFETY: geteuid just reads the test process's effective UID.
    let uid = unsafe { libc::geteuid() };
    NftBackend::prepare_recovery_storage_at(&root, uid).unwrap();
    let directory = root.join("transactions");
    let store = FileStore::new(&directory);
    assert!(latest_confirmed_record(&root, uid).unwrap().is_none());

    // Confirmed in the order z, a; their file times say the opposite.
    for (id, state, seconds_ago) in [
        ("z", TransactionState::Confirmed, 1),
        ("a", TransactionState::Confirmed, 2),
        ("p", TransactionState::Confirmation, 0),
    ] {
        let mut record = confirmed(forward_target_plan());
        record.plan.transaction_id = id.into();
        record.state = TransactionState::Confirmation;
        store.save(&record).unwrap();
        record.state = state;
        if state == TransactionState::Confirmed {
            manyfw_core::transaction::save_confirmed(&store, &mut record).unwrap();
        }
        let path = directory.join(format!("{:02x}.json", id.as_bytes()[0]));
        fs::File::open(path)
            .unwrap()
            .set_modified(now - Duration::from_secs(seconds_ago))
            .unwrap();
    }
    assert_eq!(
        latest_confirmed_record(&root, uid)
            .unwrap()
            .unwrap()
            .plan
            .transaction_id,
        "a"
    );

    let path = directory.join("61.json");
    // Readable by others: usable, and this read-only path leaves the mode.
    for mode in [0o644, 0o640, 0o604, 0o611] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert!(latest_confirmed_record(&root, uid).is_ok(), "{mode:o}");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, mode);
    }
    // Writable by others: refused.
    for mode in [0o620, 0o602, 0o666] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let error = latest_confirmed_record(&root, uid).unwrap_err().to_string();
        assert!(error.contains("writable by group or others"), "{error}");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, mode);
    }
}

#[test]
fn forward_check_help_documents_read_only_and_exit_status() {
    use clap::Parser;
    let error = match crate::Cli::try_parse_from(["manyfw", "forward-check", "--help"]) {
        Ok(_) => panic!("Clap returns help without running the command"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
    let help = error.to_string();
    assert!(help.contains("read-only"));
    assert!(help.contains("Exits non-zero for drift or unknown"));
    assert!(!help.contains("experimental-forward"));
}

/// #65 stage-2 third audit: a capture whose legacy table-name read was
/// denied replays that failure: Apply refuses (the legacy state is unknown)
/// and forward-check reports `unknown`; an absent table-names file is the
/// positive control.
#[test]
fn a_denied_legacy_table_read_refuses_apply_and_is_unknown_to_forward_check() {
    let plan = forward_target_plan();
    let listed = forward_listing(&plan);
    let observation = forward_target_observation("172.18.0.20", explicit_forward_host());
    let capture = |read: Result<Option<Vec<String>>, manyfw_linux::FirewallObservationError>| {
        let mut captured = manyfw_linux::CapturedFirewall {
            outputs: std::collections::BTreeMap::from([(
                "nft -j list ruleset".to_owned(),
                serde_json::to_vec(&json!({"nftables":[]})).unwrap(),
            )]),
            ..Default::default()
        };
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            captured.set_legacy_table_names(family, read.clone());
        }
        captured
    };
    let denied = capture(Err(
        manyfw_linux::FirewallObservationError::PermissionDenied,
    ));
    // Apply's conflict analysis refuses on the unknown legacy state.
    let error = super::super::validate_foreign_rules_with(
        &json!({"nftables":[]}),
        &[],
        &denied.legacy(),
        &denied.dumps(),
        None,
        &[],
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("legacy firewall state is unknown"),
        "{error}"
    );
    // forward-check: the publication cannot be verified, so `unknown`.
    let report = check_confirmed_plan(
        Ok(Some(confirmed(plan.clone()))),
        |plan| NftBackend::verify_interrupted_plan(plan, &listed),
        |plan| {
            check_forward_docker_targets_with(
                plan,
                &observation,
                |mapping| super::super::verify_forward_nat(mapping, &denied),
                ForwardDrift::Publication,
            )
        },
    );
    assert_eq!(report.status, Status::Unknown, "{:?}", report.details);
    // Positive control: no table-names file is no legacy state.
    let absent = capture(Ok(None));
    assert!(absent.legacy().limitations.is_empty());
    super::super::validate_foreign_rules_with(
        &json!({"nftables":[]}),
        &[],
        &absent.legacy(),
        &absent.dumps(),
        None,
        &[],
    )
    .unwrap();
}

/// The owned `docker:` source sets of a confirmed plan (#65 stage 5):
/// `in_sync` only when every set holds what docker-sync would write now;
/// flushed or unsynced sets are `unknown` (docker-sync health is `manyfw
/// status`'s, #65 stage 8), a recreated network is drift.
#[test]
fn forward_check_never_reports_in_sync_while_a_docker_source_set_is_unrenewed_or_unsynced() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan};
    let plan = plan();
    let empty = listing(&plan);
    let filled = {
        let mut filled = empty.clone();
        for object in filled["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!(["172.21.0.5"]);
            }
        }
        filled
    };
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let report = |listing: &Value, observed: &DockerDiscoveryResult, index: u32| {
        check_confirmed_plan_and_sets(
            Ok(Some(confirmed(plan.clone()))),
            |plan| NftBackend::verify_interrupted_plan(plan, listing),
            |plan| check_source_sets(plan, observed, &links(index), Ok(Some(listing.clone()))),
            |_| panic!("an INPUT-only plan has no FORWARD rule to check"),
        )
    };
    // Synced: the plan has no FORWARD rule, and that is reported.
    let synced = report(&filled, &running, 101);
    assert_eq!(
        synced.status,
        Status::NoForwardRules,
        "{:?}",
        synced.details
    );
    // Not filled yet (docker-sync not running): unknown.
    let unsynced = report(&empty, &running, 101);
    assert_eq!(unsynced.status, Status::Unknown);
    assert!(
        unsynced.details[0].contains("has not synced it"),
        "{:?}",
        unsynced.details
    );
    assert!(!unsynced.is_success());
    // Not renewed because Docker is unreachable: unknown, never in sync.
    let mut unreachable = running.clone();
    unreachable.outcome = manyfw_core::docker::CollectionOutcome::Unavailable;
    let flushed = report(&empty, &unreachable, 101);
    assert_eq!(flushed.status, Status::Unknown);
    assert!(
        flushed.details[0].contains("not being renewed"),
        "{:?}",
        flushed.details
    );
    // The planned network's bridge recreated: drift.
    let drift = report(&empty, &running, 102);
    assert_eq!(drift.status, Status::Drifted);
    assert!(
        drift.details[0].contains("was recreated"),
        "{:?}",
        drift.details
    );
    // A set that holds an address Docker does not justify (the container
    // died or was readdressed and docker-sync has not removed it, or Docker
    // is unreachable while the set is still filled): drift, not unknown.
    let died = docker(Vec::new());
    let stale = report(&filled, &died, 101);
    assert_eq!(stale.status, Status::Drifted, "{:?}", stale.details);
    assert!(
        stale.details[0].contains("172.21.0.5 that Docker does not justify"),
        "{:?}",
        stale.details
    );
    let readdressed = docker(vec![container("docker:web", "c-web-2", "172.21.0.9")]);
    assert_eq!(report(&filled, &readdressed, 101).status, Status::Drifted);
    // An observation that cannot tell a container that is gone from one it
    // failed to inspect (the daemon unavailable, an inspection that failed)
    // is `unknown`, never `drifted`.
    let stale_unreachable = report(&filled, &unreachable, 101);
    assert_eq!(stale_unreachable.status, Status::Unknown);
    assert!(!stale_unreachable.is_success());
    let mut partial = running.clone();
    partial.outcome = manyfw_core::docker::CollectionOutcome::Partial;
    partial.containers.clear();
    let unsure = report(&filled, &partial, 101);
    assert_eq!(unsure.status, Status::Unknown, "{:?}", unsure.details);
    assert!(
        unsure.details[0]
            .contains("cannot tell a container that is gone from one it failed to inspect"),
        "{:?}",
        unsure.details
    );
    // The same address with a complete observation: drift.
    assert_eq!(report(&filled, &died, 101).status, Status::Drifted);
    // One justified and one stale address: still drift; a set that merely
    // lacks an address stays unknown (the earlier case above).
    let mut partly = filled.clone();
    for object in partly["nftables"].as_array_mut().unwrap() {
        if let Some(set) = object.get_mut("set") {
            set["elem"] = json!(["172.21.0.5", "172.21.0.77"]);
        }
    }
    let partly = report(&partly, &running, 101);
    assert_eq!(partly.status, Status::Drifted);
    assert!(
        partly.details[0].contains("172.21.0.77 that Docker does not justify")
            && !partly.details[0].contains("172.21.0.5 that"),
        "{:?}",
        partly.details
    );
    // An unreadable live table: unknown.
    let unreadable = check_confirmed_plan_and_sets(
        Ok(Some(confirmed(plan.clone()))),
        |plan| NftBackend::verify_interrupted_plan(plan, &filled),
        |plan| {
            check_source_sets(
                plan,
                &running,
                &links(101),
                Err(crate::nft_apply::backend_error("nft failed")),
            )
        },
        |_| panic!("not reached"),
    );
    assert_eq!(unreadable.status, Status::Unknown);
}

/// The listing the elements are compared from is verified against the
/// confirmed plan itself (declarations included), not trusted because some
/// other listing verified: a table whose set declaration differs, or whose set
/// is missing, is `unknown`, whatever it holds.
#[test]
fn forward_check_verifies_the_exact_listing_it_reads_the_elements_from() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan};
    let plan = plan();
    let good = listing(&plan);
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let filled = |listing: &Value| {
        let mut filled = listing.clone();
        for object in filled["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":9}}]);
            }
        }
        filled
    };
    let check = |listing: Value| {
        // The generic ownership check of some other read passes: only the
        // listing the elements come from is in question.
        check_confirmed_plan_and_sets(
            Ok(Some(confirmed(plan.clone()))),
            |_| Ok(()),
            |plan| check_source_sets(plan, &running, &links(101), Ok(Some(listing.clone()))),
            |_| panic!("an INPUT-only plan has no FORWARD rule to check"),
        )
    };
    // The plan's own table: in sync (as timed elements nft lists).
    let report = check(filled(&good));
    assert_eq!(
        report.status,
        Status::NoForwardRules,
        "{:?}",
        report.details
    );
    let tamper = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut edited = filled(&good);
        change(edited["nftables"].as_array_mut().unwrap());
        edited
    };
    for (label, edited) in [
        (
            "the set declared without its timeout",
            tamper(&|objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set.as_object_mut().unwrap().remove("flags");
                        set.as_object_mut().unwrap().remove("timeout");
                    }
                }
            }),
        ),
        (
            "another timeout",
            tamper(&|objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["timeout"] = json!(86400);
                    }
                }
            }),
        ),
        (
            "the planned set missing",
            tamper(&|objects| objects.retain(|object| object.get("set").is_none())),
        ),
        (
            "another set than the planned",
            tamper(&|objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["name"] = json!("docker_src_0123456789abcdef_v4");
                    }
                }
            }),
        ),
        (
            "a rule removed",
            tamper(&|objects| {
                let last = objects
                    .iter()
                    .rposition(|object| object.get("rule").is_some())
                    .unwrap();
                objects.remove(last);
            }),
        ),
    ] {
        let report = check(edited);
        assert_eq!(
            report.status,
            Status::Unknown,
            "{label}: {:?}",
            report.details
        );
        assert!(!report.is_success(), "{label}");
        assert!(
            report.details[0].contains("is not the confirmed plan's"),
            "{label}: {:?}",
            report.details
        );
    }
}

/// A new Docker bridge the confirmed FORWARD allow's frozen exclusion does not
/// list, a sharer of another identity in the namespace of an admitted
/// container, and a network recreated under the same name and link (only its
/// ID changed) are drift, not in sync and not unknown.
#[test]
fn forward_check_reports_drift_for_a_new_bridge_a_sharer_and_a_recreated_network() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan_of};
    const FORWARD: &str = include_str!(
        "../../../../manyfw-core/tests/golden/planner/v2-docker-source-forward-deny-default.json"
    );
    let plan = plan_of(FORWARD);
    let good = listing(&plan);
    let filled = |good: &Value| {
        let mut filled = good.clone();
        for object in filled["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":9}}]);
            }
        }
        filled
    };
    let listing = filled(&good);
    use manyfw_core::docker::{NetworkBridge, NetworkMode, NetworkObservation};
    let network = |name: &str, bridge: &str, subnet: &str| NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    };
    let running = || {
        let mut running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
        running.networks.as_mut().unwrap().networks.push(network(
            "bridge",
            "docker0",
            "172.20.0.0/16",
        ));
        running
    };
    let check = |observed: &DockerDiscoveryResult| {
        check_confirmed_plan_and_sets(
            Ok(Some(confirmed(plan.clone()))),
            |_| Ok(()),
            |plan| check_source_sets(plan, observed, &links(101), Ok(Some(listing.clone()))),
            |_| Ok(None),
        )
    };
    // As planned: the FORWARD rules are then checked (none here fail).
    assert_eq!(
        check(&running()).status,
        Status::InSync,
        "{:?}",
        check(&running()).details
    );
    let mut grown = running();
    grown.networks.as_mut().unwrap().networks.push(network(
        "late",
        "br-fedcba987654",
        "172.30.0.0/16",
    ));
    let report = check(&grown);
    assert_eq!(report.status, Status::Drifted, "{:?}", report.details);
    assert!(report.details[0].contains("br-fedcba987654 appeared after planning"));
    let mut shared = running();
    let mut sidecar = container("docker:proxy", "c-proxy", "172.21.0.5");
    sidecar.addresses.clear();
    sidecar.network_mode = NetworkMode::Container("c-web".into());
    shared.containers.push(sidecar);
    let report = check(&shared);
    assert_eq!(report.status, Status::Drifted, "{:?}", report.details);
    assert!(report.details[0].contains("shares its network namespace with container c-proxy"));
    let mut recreated = running();
    recreated.networks.as_mut().unwrap().networks[0].id = Some("recreated-id".into());
    let report = check(&recreated);
    assert_eq!(report.status, Status::Drifted, "{:?}", report.details);
    assert!(report.details[0].contains("has ID recreated-id now, not the planned web_net-id"));
}

/// `Synced` needs complete evidence (#65 stage-5 re-audit): a partial or
/// unavailable Docker observation with equal or empty sets is `unknown`, not
/// in sync, while drift that is proven stays drift.
#[test]
fn forward_check_needs_complete_docker_evidence_before_it_reports_synced() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan};
    use manyfw_core::docker::CollectionOutcome;
    let plan = plan();
    let empty = listing(&plan);
    let filled = {
        let mut filled = empty.clone();
        for object in filled["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":9}}]);
            }
        }
        filled
    };
    let check = |listing: &Value, observed: &DockerDiscoveryResult| {
        check_confirmed_plan_and_sets(
            Ok(Some(confirmed(plan.clone()))),
            |_| Ok(()),
            |plan| check_source_sets(plan, observed, &links(101), Ok(Some(listing.clone()))),
            |_| panic!("an INPUT-only plan has no FORWARD rule to check"),
        )
    };
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    // Complete and equal: the plan has no FORWARD rule, and that is reported.
    assert_eq!(check(&filled, &running).status, Status::NoForwardRules);
    for outcome in [CollectionOutcome::Partial, CollectionOutcome::Unavailable] {
        // Partial and equal, non-empty.
        let mut partial = running.clone();
        partial.outcome = outcome;
        let report = check(&filled, &partial);
        assert_eq!(
            report.status,
            Status::Unknown,
            "{outcome:?} equal: {:?}",
            report.details
        );
        assert!(!report.is_success());
        assert!(
            report.details[0].contains("is not complete")
                || report.details[0].contains("cannot tell a container that is gone"),
            "{:?}",
            report.details
        );
        // Partial, no container shown, and an empty set: nothing is proved.
        let mut nobody = docker(Vec::new());
        nobody.outcome = outcome;
        let report = check(&empty, &nobody);
        assert_eq!(
            report.status,
            Status::Unknown,
            "{outcome:?} empty: {:?}",
            report.details
        );
        assert!(!report.is_success());
    }
    // Proven drift is still drift under the same partial evidence: the
    // planned bridge was recreated (a different ifindex), which Docker's
    // networks (observed completely) prove.
    let mut partial = running.clone();
    partial.outcome = CollectionOutcome::Partial;
    let report = check_confirmed_plan_and_sets(
        Ok(Some(confirmed(plan.clone()))),
        |_| Ok(()),
        |plan| check_source_sets(plan, &partial, &links(102), Ok(Some(empty.clone()))),
        |_| panic!("not reached"),
    );
    assert_eq!(report.status, Status::Drifted, "{:?}", report.details);
}

/// A zone-only FORWARD allow and a zone sharing its set with a CIDR allow:
/// forward-check keeps them in sync while the bounds hold, reports `drifted`
/// for a bridge the CIDR allow's exclusion lacks or a zone naming one.
#[test]
fn forward_check_reads_both_output_bounds_in_their_own_form() {
    use crate::nft_apply::docker_sync::tests::{
        container, docker, links, listing, zone_forward_plan,
    };
    use manyfw_core::docker::{NetworkBridge, NetworkObservation};
    let network = |name: &str, bridge: &str, subnet: &str| NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    };
    for with_cidr in [false, true] {
        let plan = zone_forward_plan(with_cidr);
        let mut listing = listing(&plan);
        for object in listing["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":9}}]);
            }
        }
        let running = || {
            let mut running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
            running.networks.as_mut().unwrap().networks.push(network(
                "bridge",
                "docker0",
                "172.20.0.0/16",
            ));
            running
        };
        let check = |observed: &DockerDiscoveryResult| {
            check_confirmed_plan_and_sets(
                Ok(Some(confirmed(plan.clone()))),
                |_| Ok(()),
                |plan| check_source_sets(plan, observed, &links(101), Ok(Some(listing.clone()))),
                |_| Ok(None),
            )
        };
        let report = check(&running());
        assert_eq!(
            report.status,
            Status::InSync,
            "with_cidr {with_cidr}: {:?}",
            report.details
        );
        let mut named = running();
        named
            .networks
            .as_mut()
            .unwrap()
            .networks
            .push(network("eth", "eth1", "172.40.0.0/16"));
        let report = check(&named);
        assert_eq!(report.status, Status::Drifted, "with_cidr {with_cidr}");
        assert!(
            report.details[0].contains("destination zone's output interfaces"),
            "{:?}",
            report.details
        );
        let mut grown = running();
        grown.networks.as_mut().unwrap().networks.push(network(
            "late",
            "br-fedcba987654",
            "172.30.0.0/16",
        ));
        let report = check(&grown);
        if with_cidr {
            assert_eq!(report.status, Status::Drifted);
            assert!(report.details[0].contains("br-fedcba987654 appeared after planning"));
        } else {
            // The positive zone form is not widened by a new bridge.
            assert_eq!(report.status, Status::InSync, "{:?}", report.details);
        }
    }
}

/// A container Docker failed to inspect is an evidence gap, not drift: the
/// shared check says so (an enum, not an `Option`), Apply refuses both, and
/// forward-check maps a gap to `unknown` for empty and for filled sets, while
/// proven drift beside the same gap stays drift.
#[test]
fn an_inspection_failure_is_unknown_to_forward_check_and_a_refusal_to_apply() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan};
    use manyfw_core::docker::{
        CollectionOutcome, DiagnosticCode, DiscoveryDiagnostic, NetworkMode,
    };
    let plan = plan();
    let empty = listing(&plan);
    let filled = {
        let mut filled = empty.clone();
        for object in filled["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":9}}]);
            }
        }
        filled
    };
    let failed = |observed: &mut DockerDiscoveryResult| {
        observed.outcome = CollectionOutcome::Partial;
        observed.diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::InspectionFailed,
            message: "Docker inspection failed for an allowlisted instance".into(),
            instance_id: Some("c-sidecar".into()),
        });
    };
    let mut gap = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    failed(&mut gap);
    // The shared check: a gap, with the reason.
    let check = check_source_set_networks(&plan, &gap, &links(101)).unwrap();
    assert!(
        matches!(&check, SourceSetCheck::EvidenceGap(reason) if reason.contains("cannot be excluded")),
        "{check:?}"
    );
    assert!(check.clone().refusal().is_some(), "Apply refuses a gap");
    // forward-check: unknown with a filled set and with an empty one.
    for (label, set) in [("filled", &filled), ("empty", &empty)] {
        let report = check_confirmed_plan_and_sets(
            Ok(Some(confirmed(plan.clone()))),
            |_| Ok(()),
            |plan| check_source_sets(plan, &gap, &links(101), Ok(Some(set.clone()))),
            |_| panic!("not reached"),
        );
        assert_eq!(
            report.status,
            Status::Unknown,
            "{label}: {:?}",
            report.details
        );
        assert!(!report.is_success(), "{label}");
        assert!(
            report.details[0].contains("cannot be excluded"),
            "{label}: {:?}",
            report.details
        );
    }
    // Proven drift beside the gap stays drift: the bridge was recreated.
    let report = check_confirmed_plan_and_sets(
        Ok(Some(confirmed(plan.clone()))),
        |_| Ok(()),
        |plan| check_source_sets(plan, &gap, &links(102), Ok(Some(filled.clone()))),
        |_| panic!("not reached"),
    );
    assert_eq!(report.status, Status::Drifted, "{:?}", report.details);
    assert!(matches!(
        check_source_set_networks(&plan, &gap, &links(102)).unwrap(),
        SourceSetCheck::Drift(_)
    ));
    // A running sharer whose target is not a container that currently holds a
    // namespace (unlisted, stopped, renamed, removed) is a gap as well: it may
    // still sit in that target's namespace.
    let mut unplaced = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let mut sidecar = container("docker:proxy", "c-side", "172.21.0.77");
    sidecar.addresses.clear();
    sidecar.network_mode = NetworkMode::Container("web-main".into());
    unplaced.containers.push(sidecar);
    let check = check_source_set_networks(&plan, &unplaced, &links(101)).unwrap();
    assert!(
        matches!(&check, SourceSetCheck::EvidenceGap(reason) if reason.contains("currently holds a network namespace")),
        "{check:?}"
    );
    let report = check_confirmed_plan_and_sets(
        Ok(Some(confirmed(plan.clone()))),
        |_| Ok(()),
        |plan| check_source_sets(plan, &unplaced, &links(101), Ok(Some(filled.clone()))),
        |_| panic!("not reached"),
    );
    assert_eq!(report.status, Status::Unknown, "{:?}", report.details);
}

/// An element of an owned set with more time left than the element timeout
/// can only have been written by someone else: `drifted`, whatever Docker
/// shows (docker-sync refuses its step for the same element). 30 s itself and
/// an element with no expiry listed are fine.
#[test]
fn an_element_that_outlives_the_timeout_is_drift_in_forward_check() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, listing, plan};
    let plan = plan();
    let with_element = |expires: serde_json::Value| {
        let mut listed = listing(&plan);
        for object in listed["nftables"].as_array_mut().unwrap() {
            if let Some(set) = object.get_mut("set") {
                if set["name"]
                    .as_str()
                    .is_some_and(|name| name.ends_with("_b"))
                {
                    set["elem"] =
                        json!([{"elem":{"val":"172.21.0.5","timeout":30,"expires":expires}}]);
                }
            }
        }
        listed
    };
    let observed = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    for (expires, drifted) in [(3600, true), (31, true), (30, false), (5, false)] {
        let health = check_source_sets(
            &plan,
            &observed,
            &links(101),
            Ok(Some(with_element(json!(expires)))),
        )
        .unwrap();
        if drifted {
            assert!(
                matches!(&health, SetHealth::Drift(detail)
                    if detail.contains("more than the 30 s element timeout")),
                "{expires}: {health:?}"
            );
        } else {
            assert!(
                !matches!(health, SetHealth::Drift(_)),
                "{expires}: {health:?}"
            );
        }
    }
    // No expiry listed: not judged.
    let mut listed = with_element(json!(5));
    for object in listed["nftables"].as_array_mut().unwrap() {
        if let Some(set) = object.get_mut("set") {
            if set.get("elem").is_some() {
                set["elem"] = json!([{"elem":{"val":"172.21.0.5","timeout":30}}]);
            }
        }
    }
    let health = check_source_sets(&plan, &observed, &links(101), Ok(Some(listed))).unwrap();
    assert!(!matches!(health, SetHealth::Drift(_)), "{health:?}");
}

/// Apply's check that a FORWARD drop's planned targets still hold.
#[test]
fn the_forward_targets_check_reads_an_unidentified_container_as_another_identity() {
    let plan = forward_target_plan();
    let observed = || forward_target_observation("172.18.0.20", explicit_forward_host());
    let verified = |_: &manyfw_linux::DockerNatMapping| Ok(NatCheck::verified(true));
    validate_forward_docker_targets_with(&plan, &with_unidentified(observed(), None), verified)
        .unwrap();
    for gap in &GAPS {
        let error = validate_forward_docker_targets_with(
            &plan,
            &with_gap(&with_unidentified(observed(), None), gap),
            verified,
        )
        .unwrap_err();
        assert!(
            format!("{error:?}").contains("live Docker observation is incomplete"),
            "{}",
            gap.0
        );
    }
    // Complete Docker still passes, and incomplete-without-identity refuses.
    validate_forward_docker_targets_with(&plan, &observed(), verified).unwrap();
}

/// `forward-check` shares the check: an unidentified container passes
/// unless it publishes an overlapping tuple, which the drop would block: it
/// counts as a different identity, and is drift.
#[test]
fn forward_check_counts_an_unidentified_container_as_a_different_identity() {
    let plan = forward_target_plan();
    let observed = forward_target_observation("172.18.0.20", explicit_forward_host());
    let publication = |docker: &DockerDiscoveryResult| {
        check_forward_docker_targets_with(
            &plan,
            docker,
            |_| Ok(NatCheck::verified(true)),
            crate::nft_apply::ForwardDrift::Publication,
        )
    };
    assert_eq!(
        publication(&with_unidentified(observed.clone(), None)).unwrap(),
        None
    );
    // Publishing a different port: nobody else's.
    assert_eq!(
        publication(&with_unidentified(observed.clone(), Some(18081))).unwrap(),
        None
    );
    // Publishing the drop's tuple (tcp 18080, on every address): drift.
    let drift = publication(&with_unidentified(observed.clone(), Some(18080)))
        .unwrap()
        .expect("an overlapping unidentified publication is drift");
    assert!(
        drift.contains("published by a different identity"),
        "{drift}"
    );
    // Every other gap is not drift but a refusal to say.
    for gap in &GAPS {
        assert!(
            publication(&with_gap(&with_unidentified(observed.clone(), None), gap)).is_err(),
            "{}",
            gap.0
        );
    }
}

/// H1 (cross-family audit): the final Apply's Targets mode, and a FORWARD
/// allow in `forward-check`, must also see an anonymous publication that
/// overlaps the rule's tuple and appeared after the early Docker comparison:
/// the overlap is judged before the drift mode is chosen.
#[test]
fn an_anonymous_overlapping_publication_is_drift_in_every_mode_and_for_allows() {
    let drop_plan = forward_target_plan();
    let mut allow_plan = forward_target_plan();
    for operation in allow_plan
        .operations
        .iter_mut()
        .filter_map(|operation| operation.planned_operation.as_mut())
    {
        if let PlanOperation::EnsureRule { action, .. } = operation {
            *action = manyfw_core::Action::Allow;
        }
    }
    let observed = forward_target_observation("172.18.0.20", explicit_forward_host());
    let verified = |_: &manyfw_linux::DockerNatMapping| Ok(NatCheck::verified(true));
    for (label, plan) in [("a drop", &drop_plan), ("an allow", &allow_plan)] {
        // Final Apply (Targets mode, through the validator Apply calls).
        let refusal = validate_forward_docker_targets_with(
            plan,
            &with_unidentified(observed.clone(), Some(18080)),
            verified,
        );
        assert!(
            refusal
                .as_ref()
                .is_err_and(|error| format!("{error:?}").contains("different identity")),
            "{label}: {refusal:?}"
        );
        // forward-check (Publication mode), a drop or an allow.
        let drift = check_forward_docker_targets_with(
            plan,
            &with_unidentified(observed.clone(), Some(18080)),
            verified,
            crate::nft_apply::ForwardDrift::Publication,
        )
        .unwrap();
        assert!(
            drift.is_some_and(|detail| detail.contains("different identity")),
            "{label}"
        );
        // An anonymous container publishing another port overlaps nothing.
        let other_port = with_unidentified(observed.clone(), Some(18081));
        let targets = check_forward_docker_targets_with(
            plan,
            &other_port,
            verified,
            crate::nft_apply::ForwardDrift::Targets,
        );
        assert!(
            targets.as_ref().map_or(true, |detail| detail
                .as_ref()
                .is_none_or(|detail| !detail.contains("different identity"))),
            "{label}: {targets:?}"
        );
    }
    // The control: with no anonymous container the drop still verifies.
    validate_forward_docker_targets_with(&drop_plan, &observed, verified).unwrap();
}

/// A `docker:` source's planned bridge no longer standing as planned is a
/// named condition of its own: its rules match names, but nothing is
/// admitted until a new plan.
#[test]
fn a_changed_source_network_is_told_apart_from_other_drift() {
    use crate::nft_apply::docker_sync::tests::{container, docker, links, plan};
    let plan = plan();
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let stale = |docker: &DockerDiscoveryResult, index: u32| {
        stale_source_networks(&plan, docker, &links(index))
    };
    assert_eq!(stale(&running, 101), Ok(None));
    let reason = stale(&running, 102).unwrap().unwrap();
    assert!(reason.contains("ifindex 102"), "{reason}");
    let mut recreated = running.clone();
    recreated.networks.as_mut().unwrap().networks[0].id = Some("recreated-id".into());
    assert!(
        stale(&recreated, 101)
            .unwrap()
            .unwrap()
            .contains("recreated-id")
    );
    let mut unobserved = running.clone();
    unobserved.networks = None;
    assert!(stale(&unobserved, 101).is_err(), "unobserved is not stale");
}

/// After a reboot (#68) `forward-check` and `status` judge a `docker:` source
/// network, and the FORWARD default's exemption of its bridge, by the one
/// re-correlation docker-sync uses.
#[test]
fn a_rebooted_host_is_judged_by_the_same_re_correlation() {
    use crate::nft_apply::docker_sync::tests::{confirmed_record, container, docker, links, plan};
    use crate::nft_apply::source_links::{BootEvidence, resolve};
    let record = confirmed_record(plan());
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let judged = |docker: &DockerDiscoveryResult, boot: &str| {
        let evidence = BootEvidence {
            boot: Ok(boot.into()),
            stored: Ok(None),
            held: Vec::new(),
        };
        let resolution = resolve(&record, &evidence, &(docker.clone(), links(7)), 5);
        stale_source_networks_in(&record.plan, &resolution.links, docker, &links(7)).unwrap()
    };
    assert_eq!(judged(&running, "boot-2"), None);
    // The same boot: the planned ifindex stands.
    assert!(judged(&running, "boot-1").unwrap().contains("ifindex 7"));
    let mut recreated = running.clone();
    recreated.networks.as_mut().unwrap().networks[0].id = Some("recreated-id".into());
    let reason = judged(&recreated, "boot-2").unwrap();
    assert!(reason.contains("recreated-id"), "{reason}");
}

/// Evidence that could not be read is `unknown` to `forward-check` and
/// `status`, never proven drift and never in sync; a mismatch stays drift.
#[test]
fn unreadable_boot_evidence_is_unknown_not_drift() {
    use crate::nft_apply::docker_sync::tests::{
        confirmed_record, container, docker, links, listing, plan,
    };
    use crate::nft_apply::source_links::{BootEvidence, resolve};
    let record = confirmed_record(plan());
    let running = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    let judged = |boot: Result<&str, &str>, stored: Result<(), &str>| {
        let evidence = BootEvidence {
            boot: boot.map(str::to_owned).map_err(str::to_owned),
            stored: stored.map(|()| None).map_err(str::to_owned),
            held: Vec::new(),
        };
        let source = resolve(&record, &evidence, &(running.clone(), links(7)), 5).links;
        (
            check_source_sets_in(
                &record.plan,
                &source,
                &running,
                &links(7),
                Ok(Some(listing(&record.plan))),
            )
            .unwrap(),
            stale_source_networks_in(&record.plan, &source, &running, &links(7)),
        )
    };
    for (boot, stored, reason) in [
        (Err("no /proc"), Ok(()), "no /proc"),
        (Ok(""), Ok(()), "boot ID is empty"),
        (Ok("boot-2"), Err("permission denied"), "permission denied"),
    ] {
        let (health, stale) = judged(boot, stored);
        assert!(
            matches!(&health, SetHealth::Unsynced(detail) if detail.contains(reason)),
            "{reason}: {health:?}"
        );
        let error = stale.expect_err(reason).to_string();
        assert!(error.contains(reason), "{error}");
    }
    // The control: proven, so only the empty set is behind.
    let (health, stale) = judged(Ok("boot-2"), Ok(()));
    assert!(matches!(health, SetHealth::Unsynced(_)), "{health:?}");
    assert_eq!(stale, Ok(None));
    let (health, stale) = judged(Ok("boot-1"), Ok(()));
    assert!(matches!(health, SetHealth::Drift(_)), "{health:?}");
    assert!(stale.unwrap().is_some());
}
