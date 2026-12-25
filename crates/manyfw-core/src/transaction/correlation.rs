//! The boot a confirmed plan was applied in, and the re-correlation of its
//! `docker:` source bridges in a later boot (#68).
//!
//! A plan binds each source network's bridge by name and ifindex. The kernel
//! assigns ifindexes anew at every boot, so what the plan bound holds for the
//! boot of its Apply only. `confirm` records that boot in the transaction;
//! docker-sync, once it has proven in a later boot that a network is the
//! planned one, records the new ifindex in a file beside the record, which is
//! then authoritative for that boot.
//!
//! Both are bound by an unkeyed digest to the transaction's identity and
//! checkpoint: that detects corruption and editing mistakes, not a writer
//! with root, which is in the trusted base.

use super::*;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const APPLY_BOOT_PREFIX: &str = "apply-boot-v1:";
/// Appended wherever the file is refused: removing it is not the repair.
pub const CORRELATION_REPAIR: &str = "do not delete the re-correlation record (without it this boot accepts whatever link is there now); plan and apply again";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyBoot {
    boot_id: String,
    digest: String,
}

fn checkpoint_integrity(record: &TransactionRecord) -> &str {
    record
        .checkpoint
        .as_ref()
        .map_or("", |checkpoint| checkpoint.integrity.as_str())
}

fn bind(record: &TransactionRecord, content: &impl Serialize) -> Result<String> {
    let bound = serde_json::to_string(&(checkpoint_integrity(record), content))
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    Ok(token_hash(&record.plan.transaction_id, &bound))
}

/// Appends the boot of `record`'s Apply, taken from its confirmation
/// deadline; nothing when it has none.
pub(super) fn bind_apply_boot(record: &mut TransactionRecord) -> Result<()> {
    let Some(boot_id) = record
        .confirmed_deadline
        .as_ref()
        .map(|deadline| deadline.boot_id.clone())
        .filter(|boot_id| !boot_id.is_empty())
    else {
        return Ok(());
    };
    let digest = bind(record, &("apply-boot", &boot_id))?;
    let entry = serde_json::to_string(&ApplyBoot { boot_id, digest })
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    record.progress.push(format!("{APPLY_BOOT_PREFIX}{entry}"));
    Ok(())
}

/// The boot `record`'s change was applied in, as `confirm` recorded it;
/// `None` when it recorded none (a record of an earlier build, or one not
/// confirmed), an error when the entry does not match its record.
pub fn apply_boot(record: &TransactionRecord) -> std::result::Result<Option<String>, String> {
    let invalid = || {
        format!(
            "the recorded boot of transaction {} does not match its record",
            record.plan.transaction_id
        )
    };
    let mut entries = record
        .progress
        .iter()
        .filter_map(|entry| entry.strip_prefix(APPLY_BOOT_PREFIX));
    let Some(entry) = entries.next() else {
        return Ok(None);
    };
    if entries.next().is_some() {
        return Err(invalid());
    }
    let entry: ApplyBoot = serde_json::from_str(entry).map_err(|_| invalid())?;
    match bind(record, &("apply-boot", &entry.boot_id)) {
        Ok(digest) if digest == entry.digest && !entry.boot_id.is_empty() => {
            Ok(Some(entry.boot_id))
        }
        _ => Err(invalid()),
    }
}

/// One planned network proven, in a later boot, to be the planned one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrelatedNetwork {
    pub name: String,
    /// Docker's network ID, the planned one.
    pub id: String,
    pub bridge: String,
    pub planned_ifindex: u32,
    /// The bridge's ifindex in the record's boot.
    pub ifindex: u32,
    /// When it was proven (Unix seconds).
    pub unix_time: u64,
}

/// The re-correlation of one transaction's networks in one boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkCorrelation {
    pub version: u32,
    pub transaction_id: String,
    pub checkpoint_integrity: String,
    pub boot_id: String,
    /// The program that proved and wrote it.
    pub writer: String,
    pub networks: Vec<CorrelatedNetwork>,
    pub digest: String,
}

impl LinkCorrelation {
    fn expected_digest(&self, record: &TransactionRecord) -> Result<String> {
        bind(
            record,
            &(
                "link-correlation",
                self.version,
                &self.boot_id,
                &self.writer,
                &self.networks,
            ),
        )
    }

    fn well_formed(&self) -> bool {
        let names = self
            .networks
            .iter()
            .map(|network| network.name.as_str())
            .collect::<BTreeSet<_>>();
        self.version == VERSION
            && !self.boot_id.is_empty()
            && names.len() == self.networks.len()
            && self.networks.iter().all(|network| network.ifindex > 0)
    }

    /// The record of `networks`, proven in `boot_id`, for `record`.
    pub fn seal(
        record: &TransactionRecord,
        boot_id: &str,
        writer: &str,
        networks: Vec<CorrelatedNetwork>,
    ) -> Result<Self> {
        let mut correlation = Self {
            version: VERSION,
            transaction_id: record.plan.transaction_id.clone(),
            checkpoint_integrity: checkpoint_integrity(record).to_owned(),
            boot_id: boot_id.to_owned(),
            writer: writer.to_owned(),
            networks,
            digest: String::new(),
        };
        if !correlation.well_formed() {
            return Err(TransactionError::Store(
                "refusing to record an incomplete re-correlation".into(),
            ));
        }
        correlation.digest = correlation.expected_digest(record)?;
        Ok(correlation)
    }

    /// Whether this is an unaltered correlation of `record`.
    pub fn verify(&self, record: &TransactionRecord) -> std::result::Result<(), String> {
        let intact = self.well_formed()
            && self.transaction_id == record.plan.transaction_id
            && self.checkpoint_integrity == checkpoint_integrity(record)
            && self
                .expected_digest(record)
                .is_ok_and(|digest| digest == self.digest);
        if intact {
            Ok(())
        } else {
            Err(format!(
                "the re-correlation record of transaction {} does not match its transaction: {CORRELATION_REPAIR}",
                record.plan.transaction_id
            ))
        }
    }

    pub fn ifindex_of(&self, network: &str) -> Option<&CorrelatedNetwork> {
        self.networks.iter().find(|entry| entry.name == network)
    }
}

/// The file beside a transaction record; `list` reads `.json` files only.
fn correlation_path(directory: &Path, id: &str) -> PathBuf {
    FileStore::new(directory)
        .path(id)
        .with_extension("correlation")
}

impl FileStore {
    pub fn link_correlation_path(&self, id: &str) -> PathBuf {
        correlation_path(&self.directory, id)
    }

    /// Replaces the transaction's correlation record (mode 0600, atomically).
    pub fn save_link_correlation(&self, correlation: &LinkCorrelation) -> Result<()> {
        let id = &correlation.transaction_id;
        let bytes = serde_json::to_vec_pretty(correlation)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        write_secure_file(&self.directory, &self.link_correlation_path(id), id, &bytes)
    }
}

/// The correlation record of transaction `id` under `directory`, `None` when
/// there is none. Read only from a regular file of `owner` that nobody else
/// can access, never through a symlink, and never repaired; the caller still
/// has to [`LinkCorrelation::verify`] it.
pub fn read_link_correlation(
    directory: &Path,
    id: &str,
    owner: u32,
) -> std::result::Result<Option<LinkCorrelation>, String> {
    let unsafe_file =
        |reason: &str| format!("unsafe re-correlation record file: {reason}: {CORRELATION_REPAIR}");
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(correlation_path(directory, id))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unsafe_file(&error.to_string())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| unsafe_file(&error.to_string()))?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err(unsafe_file("its type, owner, links, or mode are wrong"));
    }
    serde_json::from_reader(std::io::BufReader::new(file))
        .map(Some)
        .map_err(|error| {
            format!("the re-correlation record is unreadable: {error}: {CORRELATION_REPAIR}")
        })
}

#[cfg(test)]
mod tests;
