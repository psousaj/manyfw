use super::{
    ForwardDrift, LiveLinks, NftBackend, STORE, TxResult, backend_error, check_allow_bridges,
    check_forward_docker_targets_with, check_forward_exemptions, discover_live_docker,
    plan_has_live_bindings, recovery_directory_metadata, verify_forward_nat,
};
use manyfw_core::transaction::{
    TransactionError, TransactionPlan, TransactionRecord, TransactionState,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    InSync,
    Drifted,
    NoForwardRules,
    Unknown,
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    status: Status,
    details: Vec<String>,
}

impl Report {
    pub(crate) fn is_success(&self) -> bool {
        matches!(self.status, Status::InSync | Status::NoForwardRules)
    }

    fn unknown(error: impl std::fmt::Display) -> Self {
        Self {
            status: Status::Unknown,
            details: vec![error.to_string()],
        }
    }
}

pub(crate) fn forward_check() -> Report {
    check_confirmed_plan(
        NftBackend::require_guest().and_then(|()| latest_confirmed_record(Path::new(STORE), 0)),
        |plan| NftBackend.verify_owned_rules(plan),
        |plan| {
            check_forward_bindings(
                plan,
                &discover_live_docker(),
                &manyfw_linux::link_dumps(),
                &manyfw_linux::local_delivery(),
                |docker| {
                    // One capture for every publication's verification and
                    // translation search; an inconsistent one is unknown.
                    let captured = manyfw_linux::capture_firewall(manyfw_linux::CaptureScope {
                        nat: true,
                        observation: false,
                    })
                    .map_err(super::capture_error)?;
                    check_forward_docker_targets_with(
                        plan,
                        docker,
                        |mapping| verify_forward_nat(mapping, &captured),
                        ForwardDrift::Publication,
                    )
                },
            )
        },
    )
}

/// Every binding the confirmed plan's FORWARD state depends on (#65
/// stage-2 audit), so `in_sync` is never reported for one it did not check:
/// the schema v2 exemption's container bridges and their links (ifindex
/// included), the bridges and container addresses the v2 allows name
/// (FORWARD allows to published services, and OUTPUT allows to `docker:`
/// destinations, #65 stage 3), the schema v2 INPUT
/// derivation of `cidr:`/`zone:` destinations on live routes, then the
/// Docker publications (and, for allows, their translated targets).
fn check_forward_bindings(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    delivery: &manyfw_core::backend::LocalSources,
    publications: impl FnOnce(&manyfw_core::docker::DockerDiscoveryResult) -> TxResult<Option<String>>,
) -> TxResult<Option<String>> {
    if let Some(detail) = check_forward_exemptions(plan, docker, links)? {
        return Ok(Some(detail));
    }
    if let Some(detail) = check_allow_bridges(plan, docker, links)? {
        return Ok(Some(detail));
    }
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    if let Err(error) = super::refuse_stale_input_derivation(&operations, delivery) {
        return Ok(Some(error.to_string()));
    }
    publications(docker)
}

#[cfg(test)]
pub(super) fn check_forward_bindings_for_tests(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    delivery: &manyfw_core::backend::LocalSources,
) -> TxResult<Option<String>> {
    check_forward_bindings(plan, docker, links, delivery, |_| Ok(None))
}

fn check_confirmed_plan(
    record: TxResult<Option<TransactionRecord>>,
    verify_owned: impl FnOnce(&TransactionPlan) -> TxResult<()>,
    check_targets: impl FnOnce(&TransactionPlan) -> TxResult<Option<String>>,
) -> Report {
    let record = match record {
        Ok(Some(record)) => record,
        Ok(None) => return Report::unknown("no confirmed ManyFW transaction"),
        Err(error) => return Report::unknown(error),
    };
    if let Err(error) = verify_owned(&record.plan) {
        return Report::unknown(format!(
            "cannot verify the confirmed ManyFW-owned table: {error}"
        ));
    }
    // A plan with neither a FORWARD chain nor an OUTPUT allow to a
    // `docker:` destination (#65 stage 3) has no Docker or bridge binding.
    if !plan_has_live_bindings(&record.plan) {
        return Report {
            status: Status::NoForwardRules,
            details: vec![],
        };
    }
    match check_targets(&record.plan) {
        Ok(None) => Report {
            status: Status::InSync,
            details: vec![],
        },
        Ok(Some(detail)) => Report {
            status: Status::Drifted,
            details: vec![detail],
        },
        Err(error) => Report::unknown(error),
    }
}

fn store_error(error: impl std::fmt::Display) -> TransactionError {
    TransactionError::Store(error.to_string())
}

fn latest_confirmed_record(root: &Path, expected_uid: u32) -> TxResult<Option<TransactionRecord>> {
    let directory = root.join("transactions");
    for path in [root, directory.as_path()] {
        if recovery_directory_metadata(path, expected_uid)?.mode() & 0o7777 != 0o700 {
            return Err(store_error("recovery-state directory must have mode 0700"));
        }
    }

    let mut confirmed = Vec::new();
    for entry in fs::read_dir(directory).map_err(store_error)? {
        let path = entry.map_err(store_error)?.path();
        if path.extension().is_none_or(|ext| ext != "json")
            || path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(".artifact.json"))
        {
            continue;
        }
        // FileStore's read path can chmod records. Use the same record format
        // and file checks, but refuse unsafe permissions instead of changing them.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(store_error)?;
        let metadata = file.metadata().map_err(store_error)?;
        if !metadata.is_file()
            || metadata.uid() != expected_uid
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err(store_error("unsafe transaction record file"));
        }
        let record: TransactionRecord =
            serde_json::from_reader(std::io::BufReader::new(file)).map_err(store_error)?;
        // FileStore hex-encodes transaction IDs in record filenames.
        let mut encoded_id = String::with_capacity(record.plan.transaction_id.len() * 2);
        for byte in record.plan.transaction_id.bytes() {
            let _ = write!(encoded_id, "{byte:02x}");
        }
        if path.file_stem().and_then(|stem| stem.to_str()) != Some(encoded_id.as_str()) {
            return Err(store_error(
                "transaction record identity does not match its filename",
            ));
        }
        if record.state == TransactionState::Confirmed {
            // Confirmation atomically replaces the record. IDs are random and
            // the stored deadline is not a confirmation timestamp.
            confirmed.push((metadata.modified().map_err(store_error)?, record));
        }
    }
    confirmed.sort_unstable_by_key(|(modified, _)| *modified);
    let Some((latest, record)) = confirmed.pop() else {
        return Ok(None);
    };
    if confirmed
        .last()
        .is_some_and(|(modified, _)| *modified == latest)
    {
        return Err(store_error(
            "cannot determine the latest confirmed transaction",
        ));
    }
    if record
        .post_apply_fingerprint
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(backend_error(
            "confirmed transaction lacks a post-Apply fingerprint",
        ));
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests;
