//! Production [`AdmissionProbe`] for `apply --dry-run`.
//!
//! Every method only lists or inspects state: nft `list`/`--check`, Docker
//! Engine reads, legacy iptables saves, and file metadata/content reads. The
//! shared Apply validators called here (`validate_plan`, `change_artifact_for`,
//! `check_owned_state_binding`, `ensure_restorable_owned_table`,
//! `validate_live_forward_targets`) are the same
//! read-only checks Apply runs before mutation. Recovery storage is inspected
//! without the transaction store type, which can tighten record permissions,
//! and missing directories are reported rather than created.

use super::{
    NftBackend, STORE, TransactionError, TransactionRecord, TxResult, backend_error,
    check_nft_json, check_owned_state_binding, discover_live_docker, ensure_restorable_owned_table,
    recovery_directory_metadata, validate_live_forward_targets, verify_recovery_arms,
};
use crate::dry_run::AdmissionProbe;
use manyfw_core::transaction::{ChangeArtifact, TransactionPlan, TransactionState};

impl AdmissionProbe for NftBackend {
    fn require_apply_ready(&self) -> TxResult<()> {
        NftBackend::require_apply_ready()
    }

    fn live_docker(&self) -> Result<manyfw_core::docker::DockerDiscoveryResult, String> {
        Ok(discover_live_docker())
    }

    fn live_foreign_rules(&self) -> TxResult<Vec<manyfw_core::backend::ObservedFirewallRule>> {
        NftBackend::live_foreign_rules(self)
    }

    fn transaction_fingerprint(&self) -> TxResult<String> {
        NftBackend::transaction_fingerprint(self)
    }

    fn check_recovery_state(&self, ownership_domain: &str) -> TxResult<Vec<String>> {
        check_recovery_state_at(std::path::Path::new(STORE), ownership_domain, 0)
    }

    fn validate_plan(&self, plan: &TransactionPlan) -> TxResult<()> {
        NftBackend::validate_plan(self, plan)
    }

    fn check_owned_state_binding(&self, plan: &TransactionPlan) -> TxResult<()> {
        check_owned_state_binding(plan, self.owned_table()?.as_deref())
    }

    fn check_restorable_owned_table(&self) -> TxResult<()> {
        ensure_restorable_owned_table(self.owned_table()?.as_deref())
    }

    fn validate_live_forward_targets(&self, plan: &TransactionPlan) -> TxResult<()> {
        validate_live_forward_targets(plan)
    }

    fn change_artifact(&self, plan: &TransactionPlan) -> TxResult<ChangeArtifact> {
        self.change_artifact_for(plan)
    }

    fn check_change_artifact(&self, artifact: &ChangeArtifact) -> TxResult<()> {
        if artifact.format != "nftables-json" || artifact.version != 1 {
            return Err(backend_error("unsupported nftables change artifact"));
        }
        check_nft_json(&artifact.document)
    }

    fn live_resolvers(&self) -> manyfw_core::host::ResolverObservation {
        manyfw_linux::resolvers()
    }

    fn observed_bundle(&self, policy: &manyfw_core::NormalizedPolicy) -> Result<Vec<u8>, String> {
        crate::policy_bundle_bytes(&crate::observe::LiveSources::new(), policy.clone())
    }

    fn surroundings(&self) -> &dyn crate::lockout::Surroundings {
        &crate::lockout::Host
    }
}

/// Read-only counterpart of Apply's recovery-storage preparation, arm
/// verification, and busy-domain check. Returns warnings for state Apply
/// would create or tighten.
pub(super) fn check_recovery_state_at(
    root: &std::path::Path,
    ownership_domain: &str,
    expected_uid: u32,
) -> TxResult<Vec<String>> {
    let mut warnings = Vec::new();
    if !inspect_recovery_directory(root, expected_uid, &mut warnings)? {
        warnings.push(format!(
            "recovery storage {} does not exist yet; Apply would create it",
            root.display()
        ));
        return Ok(warnings);
    }
    let arm_dir = root.join("arm");
    let transaction_dir = root.join("transactions");
    for directory in [&arm_dir, &transaction_dir] {
        if !inspect_recovery_directory(directory, expected_uid, &mut warnings)? {
            warnings.push(format!(
                "recovery directory {} does not exist yet; Apply would create it",
                directory.display()
            ));
        }
    }
    let records = if transaction_dir.is_dir() {
        read_transaction_records(&transaction_dir, expected_uid, &mut warnings)?
    } else {
        Vec::new()
    };
    if arm_dir.is_dir() {
        verify_recovery_arms(&arm_dir, &records)?;
    }
    if records.iter().any(|record| {
        record.plan.ownership_domain == ownership_domain
            && (!record.state.is_terminal() || record.state == TransactionState::RollbackFailure)
    }) {
        return Err(backend_error(
            "a ManyFW transaction in this ownership domain is pending or awaiting rollback remediation; Apply would refuse it as busy",
        ));
    }
    Ok(warnings)
}

/// `Ok(false)` when absent; refuses symlinks, non-directories, or foreign owners.
fn inspect_recovery_directory(
    path: &std::path::Path,
    expected_uid: u32,
    warnings: &mut Vec<String>,
) -> TxResult<bool> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(TransactionError::Store(error.to_string())),
        Ok(_) => {}
    }
    let metadata = recovery_directory_metadata(path, expected_uid)?;
    if metadata.permissions().mode() & 0o777 != 0o700 {
        warnings.push(format!(
            "Apply would restrict recovery directory {} to mode 0700",
            path.display()
        ));
    }
    Ok(true)
}

/// Lists durable transaction records with the same filters and safety checks
/// as the transaction store, but reports permissions Apply would tighten
/// instead of changing them.
pub(super) fn read_transaction_records(
    directory: &std::path::Path,
    expected_uid: u32,
    warnings: &mut Vec<String>,
) -> TxResult<Vec<TransactionRecord>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut records = Vec::new();
    for entry in
        std::fs::read_dir(directory).map_err(|error| TransactionError::Store(error.to_string()))?
    {
        let path = entry
            .map_err(|error| TransactionError::Store(error.to_string()))?
            .path();
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.ends_with(".artifact.json")
            || path.extension().is_none_or(|extension| extension != "json")
        {
            continue;
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        if !metadata.is_file() || metadata.uid() != expected_uid || metadata.nlink() != 1 {
            return Err(TransactionError::Store(
                "unsafe transaction record file".into(),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            warnings.push(format!(
                "Apply would restrict transaction record {name} to mode 0600"
            ));
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        records.push(
            serde_json::from_slice(&bytes)
                .map_err(|error| TransactionError::Store(error.to_string()))?,
        );
    }
    Ok(records)
}

#[cfg(test)]
mod tests;
