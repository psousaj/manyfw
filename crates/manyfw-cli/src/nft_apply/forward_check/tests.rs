use super::*;
use crate::nft_apply::build_apply_document;
use crate::nft_apply::tests::{
    explicit_forward_host, forward_target_observation, forward_target_plan, interrupted_fixture,
};
use manyfw_core::docker::{Completeness, DockerDiscoveryResult};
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
                |_| Ok(verify_nat),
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
        |_| Ok(true),
        ForwardDrift::Targets,
    )
    .unwrap();
    assert!(drift.is_some_and(|detail| detail.contains("since planning")));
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

    for (id, state, seconds_ago) in [
        ("z", TransactionState::Confirmed, 2),
        ("a", TransactionState::Confirmed, 1),
        ("p", TransactionState::Confirmation, 0),
    ] {
        let mut record = confirmed(forward_target_plan());
        record.plan.transaction_id = id.into();
        record.state = state;
        store.save(&record).unwrap();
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
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(latest_confirmed_record(&root, uid).is_err());
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o644);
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
