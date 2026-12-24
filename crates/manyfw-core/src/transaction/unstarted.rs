//! Transactions interrupted before they could have changed anything (#68).
//!
//! `Preflight` and `Checkpoint` are saved before the recovery request is
//! armed, and `Applying` is saved before the backend submits its change, so a
//! record still in one of the first two never mutated. Its Apply holds the
//! transaction lock while it runs: the lock being free proves it is dead.

use super::*;

fn unstarted(state: TransactionState) -> bool {
    matches!(
        state,
        TransactionState::Preflight | TransactionState::Checkpoint
    )
}

/// Marks `id` as `Failure` if it never got past `Preflight`/`Checkpoint`,
/// and says whether it did. The caller holds the exclusive transaction lock.
pub fn fail_if_unstarted<S: TransactionStore + ?Sized>(store: &S, id: &str) -> Result<bool> {
    let Some(mut record) = store.load(id)? else {
        return Ok(false);
    };
    let previous = record.state;
    if record.plan.transaction_id != id || !unstarted(previous) {
        return Ok(false);
    }
    record.state = TransactionState::Failure;
    record.diagnostics.push("recovered before mutation".into());
    store.save_if_state(&record, previous)?;
    Ok(true)
}

/// Fails every unstarted transaction whose lock is free; one whose lock is
/// held (a running Apply) is left alone. Returns the failed IDs.
pub fn fail_unstarted<S: TransactionStore + ?Sized>(store: &S) -> Result<Vec<String>> {
    let mut failed = Vec::new();
    for record in store.list()? {
        if !unstarted(record.state) {
            continue;
        }
        let domain = &record.plan.ownership_domain;
        let id = &record.plan.transaction_id;
        match store.acquire_domain_exclusive(domain, id) {
            Ok(()) => {}
            Err(TransactionError::Busy) => continue,
            Err(error) => return Err(error),
        }
        // Read again under the lock: it may have moved on since the listing.
        let outcome = fail_if_unstarted(store, id);
        store.release_domain(domain, id);
        if outcome? {
            failed.push(id.clone());
        }
    }
    Ok(failed)
}
