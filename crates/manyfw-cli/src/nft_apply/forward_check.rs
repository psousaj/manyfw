use super::{
    ForwardDrift, NftBackend, STORE, TxResult, backend_error, check_forward_docker_targets_with,
    discover_live_docker, plan_has_forward_rules, recovery_directory_metadata, verify_forward_nat,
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
            check_forward_docker_targets_with(
                plan,
                &discover_live_docker(),
                verify_forward_nat,
                ForwardDrift::Publication,
            )
        },
    )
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
    if !plan_has_forward_rules(&record.plan) {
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
