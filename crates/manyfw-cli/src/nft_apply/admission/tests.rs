use super::check_recovery_state_at;
use manyfw_core::transaction::{
    Checkpoint, ConfirmationDeadline, TransactionPlan, TransactionRecord, TransactionState,
};
use std::os::unix::fs::PermissionsExt;

fn current_uid() -> u32 {
    // SAFETY: geteuid reads the calling process' effective UID.
    unsafe { libc::geteuid() }
}

struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "manyfw-admission-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Self(path)
    }

    fn create_store(&self) {
        for directory in [
            self.0.clone(),
            self.0.join("arm"),
            self.0.join("transactions"),
        ] {
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// Every path below the root with its mode, to prove a check changed nothing.
    fn snapshot(&self) -> Vec<(std::path::PathBuf, u32, u64)> {
        fn walk(path: &std::path::Path, out: &mut Vec<(std::path::PathBuf, u32, u64)>) {
            let Ok(metadata) = std::fs::symlink_metadata(path) else {
                return;
            };
            out.push((
                path.to_owned(),
                metadata.permissions().mode(),
                metadata.len(),
            ));
            if metadata.is_dir() {
                let mut entries = std::fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect::<Vec<_>>();
                entries.sort();
                for entry in entries {
                    walk(&entry, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0, &mut out);
        out
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record(id: &str, state: TransactionState) -> TransactionRecord {
    TransactionRecord {
        plan: TransactionPlan {
            transaction_id: id.into(),
            ownership_domain: "nft:inet:input".into(),
            operations: Vec::new(),
            preconditions: Vec::new(),
            ownership_fingerprint: "fingerprint".into(),
            deadline_seconds: 60,
        },
        state,
        checkpoint: Some(Checkpoint::new(
            Default::default(),
            Default::default(),
            "fingerprint".into(),
        )),
        confirmation_token_hash: None,
        confirmed_deadline: Some(ConfirmationDeadline {
            wall_clock_deadline_seconds: 100,
            monotonic_deadline_seconds: 50,
            boot_id: "boot".into(),
        }),
        post_apply_fingerprint: None,
        progress: Vec::new(),
        diagnostics: Vec::new(),
    }
}

fn write_record(root: &TempRoot, record: &TransactionRecord, mode: u32) {
    let path = root
        .0
        .join("transactions")
        .join(format!("{}.json", record.plan.transaction_id));
    std::fs::write(&path, serde_json::to_vec(record).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn missing_recovery_storage_is_reported_and_not_created() {
    let root = TempRoot::new("missing");
    let warnings = check_recovery_state_at(&root.0, "nft:inet:input", current_uid()).unwrap();
    assert!(!root.0.exists(), "dry-run must not create recovery storage");
    assert!(
        warnings[0].contains("Apply would create it"),
        "{warnings:?}"
    );

    std::fs::create_dir(&root.0).unwrap();
    std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let warnings = check_recovery_state_at(&root.0, "nft:inet:input", current_uid()).unwrap();
    assert!(!root.0.join("arm").exists());
    assert!(!root.0.join("transactions").exists());
    assert_eq!(warnings.len(), 2, "{warnings:?}");
}

#[test]
fn recovery_state_check_changes_no_files_or_permissions() {
    let root = TempRoot::new("unchanged");
    root.create_store();
    std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    write_record(
        &root,
        &record("mfw-done", TransactionState::Confirmed),
        0o644,
    );
    let before = root.snapshot();
    let warnings = check_recovery_state_at(&root.0, "nft:inet:input", current_uid()).unwrap();
    assert_eq!(root.snapshot(), before, "dry-run changed recovery storage");
    assert!(
        warnings.iter().any(|warning| warning.contains("mode 0700")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|warning| warning.contains("mode 0600")),
        "{warnings:?}"
    );
}

#[test]
fn pending_or_rollback_failure_transactions_refuse_as_busy() {
    for state in [
        TransactionState::Preflight,
        TransactionState::Confirmation,
        TransactionState::RollbackFailure,
    ] {
        let root = TempRoot::new("busy");
        root.create_store();
        write_record(&root, &record("mfw-pending", state), 0o600);
        let error = check_recovery_state_at(&root.0, "nft:inet:input", current_uid())
            .expect_err("pending transaction must refuse");
        assert!(error.to_string().contains("busy"), "{state:?}: {error}");
        assert!(check_recovery_state_at(&root.0, "nft:other", current_uid()).is_ok());
    }
}

#[test]
fn orphaned_arms_unsafe_directories_and_foreign_owners_refuse() {
    let root = TempRoot::new("orphan");
    root.create_store();
    std::fs::write(root.0.join("arm").join("mfw-orphan.json"), b"{}").unwrap();
    let error = check_recovery_state_at(&root.0, "nft:inet:input", current_uid()).unwrap_err();
    assert!(
        error.to_string().contains("orphaned recovery arm"),
        "{error}"
    );

    let root = TempRoot::new("symlink");
    std::fs::create_dir_all(&root.0).unwrap();
    let target = TempRoot::new("symlink-target");
    std::fs::create_dir_all(&target.0).unwrap();
    std::os::unix::fs::symlink(&target.0, root.0.join("arm")).unwrap();
    let error = check_recovery_state_at(&root.0, "nft:inet:input", current_uid()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsafe recovery-state directory")
    );

    let root = TempRoot::new("owner");
    root.create_store();
    let error = check_recovery_state_at(&root.0, "nft:inet:input", current_uid().wrapping_add(1))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsafe recovery-state directory")
    );
}

#[test]
fn nft_validation_uses_check_mode_only() {
    assert_eq!(super::super::NFT_CHECK_ARGS[0], "--check");
    assert!(
        super::super::check_nft_json("{\"not-nftables\":[]}").is_err(),
        "a malformed artifact is refused before nft runs"
    );
}
