use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const INPUT: &str =
    include_str!("../../../tests/golden/planner/v2-docker-source-input-allow-default.json");

fn record(boot: Option<&str>) -> TransactionRecord {
    let mut plan: crate::backend::DiagnosticPlan = serde_json::from_str(INPUT).unwrap();
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    TransactionRecord {
        plan: TransactionPlan::from_diagnostic_plan(
            &plan,
            "mfw-1".into(),
            "domain".into(),
            "fingerprint".into(),
            60,
        )
        .unwrap(),
        state: TransactionState::Confirmation,
        checkpoint: Some(Checkpoint::new(
            BTreeMap::new(),
            BTreeSet::from(["a".to_owned()]),
            "fingerprint".into(),
        )),
        confirmation_token_hash: None,
        confirmed_deadline: boot.map(|boot| ConfirmationDeadline {
            wall_clock_deadline_seconds: 1,
            monotonic_deadline_seconds: 1,
            boot_id: boot.into(),
        }),
        post_apply_fingerprint: Some("after".into()),
        progress: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// A record confirmed as `confirm` does it.
fn confirmed(boot: Option<&str>) -> TransactionRecord {
    let store = MemoryStore::default();
    let mut record = record(boot);
    store.save(&record).unwrap();
    record.state = TransactionState::Confirmed;
    crate::transaction::save_confirmed(&store, &mut record).unwrap();
    record
}

fn network(ifindex: u32) -> CorrelatedNetwork {
    CorrelatedNetwork {
        name: "web_net".into(),
        id: "web_net-id".into(),
        bridge: "br-0123456789ab".into(),
        planned_ifindex: 101,
        ifindex,
        unix_time: 5,
    }
}

#[test]
fn confirmation_binds_the_boot_the_apply_was_made_in() {
    let record = confirmed(Some("boot-1"));
    assert_eq!(apply_boot(&record), Ok(Some("boot-1".to_owned())));
    // The confirmation order is unchanged.
    assert_eq!(
        crate::transaction::confirmation_sequence(&record),
        Ok(Some(1))
    );
    // Records without a boot identity (an earlier build, or no deadline).
    assert_eq!(apply_boot(&confirmed(None)), Ok(None));
    assert_eq!(apply_boot(&confirmed(Some(""))), Ok(None));
}

#[test]
fn a_boot_identity_that_does_not_match_its_record_is_refused() {
    let record = confirmed(Some("boot-1"));
    let entry = |record: &TransactionRecord| {
        record
            .progress
            .iter()
            .position(|entry| entry.starts_with("apply-boot-v1:"))
            .unwrap()
    };
    let mut edited = record.clone();
    let at = entry(&edited);
    edited.progress[at] = edited.progress[at].replace("boot-1", "boot-2");
    assert!(apply_boot(&edited).is_err());
    let mut moved = record.clone();
    moved.plan.transaction_id = "mfw-2".into();
    assert!(apply_boot(&moved).is_err());
    let mut other_checkpoint = record.clone();
    other_checkpoint.checkpoint = Some(Checkpoint::new(
        BTreeMap::new(),
        BTreeSet::new(),
        "fingerprint".into(),
    ));
    assert!(apply_boot(&other_checkpoint).is_err());
    let mut twice = record.clone();
    let copy = twice.progress[entry(&twice)].clone();
    twice.progress.push(copy);
    assert!(apply_boot(&twice).is_err());
    let mut garbled = record.clone();
    let at = entry(&garbled);
    garbled.progress[at] = "apply-boot-v1:{".into();
    assert!(apply_boot(&garbled).is_err());
}

#[test]
fn a_correlation_record_is_bound_to_its_transaction_and_boot() {
    let record = confirmed(Some("boot-1"));
    let sealed =
        LinkCorrelation::seal(&record, "boot-2", "manyfw-docker-sync 1", vec![network(7)]).unwrap();
    assert_eq!(sealed.verify(&record), Ok(()));
    assert_eq!(sealed.boot_id, "boot-2");
    assert_eq!(sealed.writer, "manyfw-docker-sync 1");
    assert_eq!(sealed.ifindex_of("web_net"), Some(&sealed.networks[0]));
    let edits: [fn(&mut LinkCorrelation); 8] = [
        |record| record.networks[0].ifindex = 8,
        |record| record.networks[0].id = "other".into(),
        |record| record.boot_id = "boot-3".into(),
        |record| record.writer = "someone".into(),
        |record| record.transaction_id = "mfw-2".into(),
        |record| record.checkpoint_integrity = "0".into(),
        |record| record.version = 2,
        |record| record.digest = "0".into(),
    ];
    for edit in edits {
        let mut tampered = sealed.clone();
        edit(&mut tampered);
        assert!(tampered.verify(&record).is_err(), "{tampered:?}");
    }
    // Another transaction's record is not this one's.
    let mut other = record.clone();
    other.plan.transaction_id = "mfw-2".into();
    assert!(sealed.verify(&other).is_err());
    // Nothing that could not be proven is sealed.
    for networks in [vec![network(0)], vec![network(7), network(8)]] {
        assert!(LinkCorrelation::seal(&record, "boot-2", "w", networks).is_err());
    }
    assert!(LinkCorrelation::seal(&record, "", "w", vec![network(7)]).is_err());
}

#[test]
fn a_stored_correlation_is_read_only_from_a_private_regular_file() {
    let directory = std::env::temp_dir().join(format!("mfw-correlation-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let store = FileStore::new(&directory);
    let record = confirmed(Some("boot-1"));
    let uid = fs::metadata(&directory).unwrap().uid();
    let read = || read_link_correlation(&directory, "mfw-1", uid);
    assert_eq!(read(), Ok(None));
    let sealed = LinkCorrelation::seal(&record, "boot-2", "w", vec![network(7)]).unwrap();
    store.save_link_correlation(&sealed).unwrap();
    assert_eq!(read(), Ok(Some(sealed.clone())));
    let path = store.link_correlation_path("mfw-1");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    // It is never read as a transaction record.
    assert_eq!(store.list().unwrap(), Vec::new());

    assert!(read_link_correlation(&directory, "mfw-1", uid + 1).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(read().is_err());
    // Nothing was tightened behind the reader's back.
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o660);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = directory.join("hard");
    fs::hard_link(&path, &link).unwrap();
    assert!(read().is_err());
    fs::remove_file(&link).unwrap();
    let real = directory.join("real");
    fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(read().is_err());
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"{").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read().is_err());
    let mut extra = serde_json::to_value(&sealed).unwrap();
    extra["extra"] = serde_json::json!(1);
    fs::write(&path, serde_json::to_vec(&extra).unwrap()).unwrap();
    assert!(read().is_err());
    fs::remove_dir_all(&directory).unwrap();
}
