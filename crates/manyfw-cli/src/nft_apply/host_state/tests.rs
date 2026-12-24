//! ManyFW's own state, in a temporary directory: no host firewall is read.

use super::super::{NftBackend, backend_error, inspect_owned_table_json};
use super::*;
use manyfw_core::transaction::TransactionPlan;
use std::cell::{Cell, RefCell};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

struct Root(PathBuf);

impl Root {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("manyfw-host-state-{label}-{}", std::process::id()));
        NftBackend::prepare_recovery_storage_at(&root, uid()).unwrap();
        Self(root)
    }

    fn store(&self) -> FileStore {
        FileStore::new(self.0.join("transactions"))
    }

    fn save(&self, id: &str, state: TransactionState, plan: TransactionPlan) {
        let mut plan = plan;
        plan.transaction_id = id.into();
        self.store()
            .save(&TransactionRecord {
                plan,
                state,
                checkpoint: None,
                confirmation_token_hash: None,
                confirmed_deadline: None,
                post_apply_fingerprint: Some("after".into()),
                progress: vec![],
                diagnostics: vec![],
            })
            .unwrap();
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn uid() -> u32 {
    // SAFETY: geteuid reads the calling process' effective UID.
    unsafe { libc::geteuid() }
}

fn plan() -> TransactionPlan {
    super::super::docker_sync::tests::plan()
}

fn plain_plan() -> TransactionPlan {
    let mut plan = plan();
    plan.operations.clear();
    plan
}

#[test]
fn an_interrupted_apply_stops_being_pending_once_failed() {
    let root = Root::new("unstarted");
    root.save("cut", TransactionState::Checkpoint, plan());
    assert_eq!(pending_at(&root.0, uid()).unwrap(), ["cut"]);

    assert_eq!(fail_unstarted_at(&root.0, uid()).unwrap(), ["cut"]);

    assert!(pending_at(&root.0, uid()).unwrap().is_empty());
    let missing = root.0.join("never-created");
    assert!(fail_unstarted_at(&missing, uid()).unwrap().is_empty());
    assert!(!missing.exists());
}

#[test]
fn the_restore_order_names_its_blocker() {
    let root = Root::new("restore-order");
    root.save("old-1", TransactionState::Confirmed, plain_plan());
    assert_eq!(
        restore_order_at(&root.0, uid()).unwrap(),
        RestoreOrder::default()
    );
    root.save("old-2", TransactionState::Confirmed, plain_plan());
    let order = restore_order_at(&root.0, uid()).unwrap();
    assert!(order.blocker.unwrap().contains("apply and confirm"));
    assert!(order.damaged.is_empty());
}

#[test]
fn an_unknown_order_blocks_the_restore_but_not_enabling_docker_sync() {
    let root = Root::new("order");
    root.save("one", TransactionState::Confirmed, plain_plan());
    assert_eq!(confirmed_needs_at(&root.0, uid()).unwrap(), (false, None));
    root.save("two", TransactionState::Confirmed, plan());

    let (docker_sync, blocker) = confirmed_needs_at(&root.0, uid()).unwrap();

    assert!(docker_sync, "any candidate with docker: sources needs it");
    assert!(blocker.unwrap().contains("apply and confirm"));
    // Unreadable storage is an error, not an unknown order.
    std::fs::set_permissions(&root.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(confirmed_needs_at(&root.0, uid()).is_err());
}

#[test]
fn the_disable_lock_waits_briefly_and_then_gives_up() {
    let root = Root::new("lock");
    let other = root.store();
    other.acquire_domain(OWNERSHIP_DOMAIN, "apply").unwrap();
    let pauses = Cell::new(0);
    assert!(matches!(
        lock_at(&root.0, || pauses.set(pauses.get() + 1)),
        Err(TransactionError::Busy)
    ));
    assert!(pauses.get() > 1 && pauses.get() < 1000);

    let lock = lock_at(&root.0, || other.release_domain(OWNERSHIP_DOMAIN, "apply")).unwrap();
    assert!(
        root.store()
            .acquire_domain_exclusive(OWNERSHIP_DOMAIN, "apply")
            .is_err(),
        "the lock is held"
    );
    drop(lock);
}

/// `disable` deletes only a table that passed the ownership check, and only
/// by its handle.
#[test]
fn only_a_verified_table_is_deleted_and_by_handle() {
    let submitted = RefCell::new(Vec::new());
    let submit = |document: &str| {
        submitted.borrow_mut().push(document.to_owned());
        Ok(())
    };
    // The listing of an applied plan, with its table's handle and marker.
    let listing = |handle: Option<u64>, comment: &str| {
        let mut value = super::super::docker_sync::tests::listing(&plan());
        for object in value["nftables"].as_array_mut().unwrap() {
            let Some(table) = object.get_mut("table").and_then(|t| t.as_object_mut()) else {
                continue;
            };
            table.insert("comment".into(), comment.into());
            table.remove("handle");
            if let Some(handle) = handle {
                table.insert("handle".into(), handle.into());
            }
        }
        inspect_owned_table_json(value)
    };

    let error =
        remove_owned_table_with(|| listing(Some(3), "someone-else").map(Some), submit).unwrap_err();
    assert!(error.to_string().contains("does not own"), "{error}");
    let error =
        remove_owned_table_with(|| listing(None, "manyfw-owner-v1").map(Some), submit).unwrap_err();
    assert!(error.to_string().contains("handle"), "{error}");
    assert!(remove_owned_table_with(|| Err(backend_error("nft failed")), submit).is_err());
    assert_eq!(remove_owned_table_with(|| Ok(None), submit), Ok(false));
    assert!(submitted.borrow().is_empty(), "{:?}", submitted.borrow());

    assert_eq!(
        remove_owned_table_with(|| listing(Some(7), "manyfw-owner-v1").map(Some), submit),
        Ok(true)
    );
    assert_eq!(
        *submitted.borrow(),
        [r#"{"nftables":[{"delete":{"table":{"family":"inet","handle":7}}}]}"#]
    );
}
