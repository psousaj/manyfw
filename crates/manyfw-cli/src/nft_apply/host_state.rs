//! What `enable`, `disable`, and `status` (#68) read of ManyFW's own state,
//! and the one change `disable` makes to the firewall: deleting ManyFW's
//! verified table by its kernel handle.

use super::boot_restore::{RestoreRefusal, is_pending, restore_refusal_at, trusted_storage};
use super::{
    NftBackend, OWNERSHIP_DOMAIN, OwnedTable, STORE, TransactionError, TxResult, admission,
    delete_owned_table_command,
    forward_check::{latest_confirmed_record, read_records_noting, read_records_unrepaired},
    recovery_arm_path, require_trusted_executable, run_nft_json,
};
use manyfw_core::transaction::{
    FileStore, TransactionRecord, TransactionState, TransactionStore, fail_unstarted,
    latest_confirmed, superseded_damaged_confirmations,
};
use std::path::Path;

/// Root, and an executable other users cannot replace.
pub(crate) fn require_trusted_root() -> TxResult<()> {
    NftBackend::require_privileged()?;
    require_trusted_executable()
}

/// The latest confirmed transaction under `root`, `None` when there is none;
/// an error when the recovery storage cannot be trusted or read.
pub(super) fn confirmed_record_at(root: &Path, uid: u32) -> TxResult<Option<TransactionRecord>> {
    if !trusted_storage(root, uid)? {
        return Ok(None);
    }
    latest_confirmed_record(root, uid)
}

/// Whether there is a confirmed policy the boot restore would restore.
pub(crate) fn has_confirmed_policy() -> TxResult<bool> {
    Ok(confirmed_record_at(Path::new(STORE), 0)?.is_some())
}

/// The IDs of the transactions the recovery supervisor still has work on.
pub(super) fn pending_at(root: &Path, uid: u32) -> TxResult<Vec<String>> {
    if !trusted_storage(root, uid)? {
        return Ok(Vec::new());
    }
    Ok(
        admission::read_transaction_records(&root.join("transactions"), uid, &mut Vec::new())?
            .into_iter()
            .filter(is_pending)
            .map(|record| record.plan.transaction_id)
            .collect(),
    )
}

pub(crate) fn pending_transactions() -> TxResult<Vec<String>> {
    pending_at(Path::new(STORE), 0)
}

/// Removes the recovery arm `request`, and its acknowledgement, of a
/// transaction in a final state, only once the records in `store` are synced:
/// after a crash an unsynced record can return pending, and its rollback in a
/// later boot needs the arm. Kept, with the error, otherwise. A kept arm that
/// matches its record blocks nothing; a malformed or mismatched one still
/// makes Apply refuse until the supervisor retires it.
pub(crate) fn remove_recovery_arm<S: TransactionStore>(store: &S, request: &Path) -> TxResult<()> {
    store.sync()?;
    let _ = std::fs::remove_file(request.with_extension("armed"));
    let _ = std::fs::remove_file(request);
    Ok(())
}

/// Removes the recovery arms of transactions just failed as unstarted: there
/// is nothing left to recover.
pub(super) fn remove_arms(root: &Path, ids: &[String]) {
    let store = FileStore::new(root.join("transactions"));
    for id in ids {
        if let Some(path) = recovery_arm_path(&root.join("arm"), id) {
            if let Err(error) = remove_recovery_arm(&store, &path) {
                eprintln!("WARNING: the recovery arm of transaction {id} is kept: {error}");
            }
        }
    }
}

/// Fails the transactions under `root` that stopped before they could have
/// changed anything and whose lock is free.
pub(super) fn fail_unstarted_at(root: &Path, uid: u32) -> TxResult<Vec<String>> {
    if !trusted_storage(root, uid)? {
        return Ok(Vec::new());
    }
    let failed = fail_unstarted(&FileStore::new(root.join("transactions")))?;
    remove_arms(root, &failed);
    Ok(failed)
}

pub(crate) fn fail_unstarted_transactions() -> TxResult<Vec<String>> {
    fail_unstarted_at(Path::new(STORE), 0)
}

/// Whether the confirmed policy has `docker:` sources, which only docker-sync
/// fills. With an unknown order, any confirmed policy that has them counts.
pub(super) fn confirmed_needs_at(root: &Path, uid: u32) -> TxResult<bool> {
    if !trusted_storage(root, uid)? {
        return Ok(false);
    }
    let records = read_records_unrepaired(root, uid)?;
    let has_sources = |record: &TransactionRecord| super::plan_has_docker_sources(&record.plan);
    Ok(match latest_confirmed(&records) {
        Ok(record) => record.is_some_and(has_sources),
        Err(_) => records
            .iter()
            .filter(|record| record.state == TransactionState::Confirmed)
            .any(has_sources),
    })
}

pub(crate) fn confirmed_needs() -> TxResult<bool> {
    confirmed_needs_at(Path::new(STORE), 0)
}

/// What `status` reports of the next boot's restore: why the recovery storage
/// makes it refuse, and the damaged records a later confirmation superseded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RestoreCheck {
    pub(super) blocker: Option<RestoreRefusal>,
    pub(super) damaged: Vec<String>,
    /// Record files others can read, whose mode the next command tightens.
    pub(super) loose_modes: Vec<String>,
}

pub(super) fn restore_check_at(root: &Path, uid: u32) -> TxResult<RestoreCheck> {
    if !trusted_storage(root, uid)? {
        return Ok(RestoreCheck::default());
    }
    let mut loose_modes = Vec::new();
    let records = read_records_noting(root, uid, &mut loose_modes)?;
    Ok(RestoreCheck {
        blocker: restore_refusal_at(root, uid)?,
        damaged: superseded_damaged_confirmations(&records),
        loose_modes,
    })
}

pub(super) const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(100);
/// About ten seconds of a held lock.
const LOCK_ATTEMPTS: u32 = 100;

/// Takes the exclusive transaction lock for `owner`, waiting briefly while
/// another holder (the recovery supervisor's pass, an Apply ending) has it.
pub(super) fn acquire_retrying(
    store: &FileStore,
    owner: &str,
    mut pause: impl FnMut(),
) -> TxResult<()> {
    for _ in 1..LOCK_ATTEMPTS {
        match store.acquire_domain_exclusive(OWNERSHIP_DOMAIN, owner) {
            Err(TransactionError::Busy) => pause(),
            other => return other,
        }
    }
    store.acquire_domain_exclusive(OWNERSHIP_DOMAIN, owner)
}

const LOCK_OWNER: &str = "enable-disable";

/// The transaction lock, held so that no transaction can start meanwhile.
pub(crate) struct TransactionLock(FileStore);

impl Drop for TransactionLock {
    fn drop(&mut self) {
        self.0.release_domain(OWNERSHIP_DOMAIN, LOCK_OWNER);
    }
}

pub(super) fn lock_at(root: &Path, pause: impl FnMut()) -> TxResult<TransactionLock> {
    let store = FileStore::new(root.join("transactions"));
    acquire_retrying(&store, LOCK_OWNER, pause)?;
    Ok(TransactionLock(store))
}

pub(crate) fn lock_transactions() -> TxResult<TransactionLock> {
    NftBackend::prepare_recovery_storage()?;
    lock_at(Path::new(STORE), || std::thread::sleep(LOCK_RETRY))
}

pub(super) fn remove_owned_table_with(
    inspect: impl FnOnce() -> TxResult<Option<OwnedTable>>,
    submit: impl FnOnce(&str) -> TxResult<()>,
) -> TxResult<bool> {
    let table = inspect().map_err(|error| match error {
        TransactionError::OwnershipChanged => super::backend_error(
            "an inet manyfw table exists that ManyFW does not own or cannot verify; it was left in place",
        ),
        other => other,
    })?;
    let Some(table) = table else {
        return Ok(false);
    };
    let command = delete_owned_table_command(table.handle)?;
    submit(&serde_json::json!({"nftables":[command]}).to_string())?;
    Ok(true)
}

/// Deletes ManyFW's verified `inet manyfw` table by kernel handle, under the
/// transaction lock the caller holds (without it nft is never started).
/// `false` when there is no such table; an error, deleting nothing, when a
/// table of that name is not verifiably ManyFW's.
pub(crate) fn remove_owned_table() -> TxResult<bool> {
    NftBackend::require_ready()?;
    remove_owned_table_with(
        || NftBackend.inspect_owned_table(),
        |document| run_nft_json(document, OWNERSHIP_DOMAIN),
    )
}

#[cfg(test)]
mod tests;
