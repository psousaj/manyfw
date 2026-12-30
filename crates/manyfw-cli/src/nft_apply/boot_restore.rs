//! `manyfw recover --boot-restore` (#68, ADR-0007 5.3): at boot, recreate
//! `inet manyfw` from the latest CONFIRMED transaction.
//!
//! The only change this ever submits is one exclusive `create table` batch of
//! ManyFW's own table, built from the confirmed plan and proven equal to the
//! artifact that transaction stored. It deletes and flushes nothing, and it
//! refuses, leaving the host as found, whenever something cannot be proven.
//! A pending transaction is left to the recovery supervisor.

mod firewalld;

pub(crate) use firewalld::ManagerWait;

use super::{
    LiveLinks, NftBackend, OWNERSHIP_DOMAIN, RECOVERY_SEMANTICS, STORE, TransactionError, TxResult,
    allow_nat_mappings, backend_error, build_apply_document, capture, capture_error,
    delete_owned_table_command,
    forward_check::{latest_confirmed_record, read_records_unrepaired},
    host_state::{acquire_retrying, remove_arms},
    is_owned_object, judge_foreign_rules_for_restore, nft_runtime_ready, reads_published_dnats,
    record_has_current_recovery_semantics, recovery_directory_metadata,
    refuse_forward_bypass_chains, refuse_legacy_forward_diversion, refuse_unordered_foreign_chains,
    require_trusted_executable, run_nft_json, validate_plan_structure_against, verified_allow_dnat,
    verified_published_dnats, verify_change_artifact_binding, verify_recovery_arms_except_finished,
    with_unverified_reasons, write_atomic,
};
use crate::service::{self, Ran, ServiceManager, System as _};
use manyfw_core::backend::{AddressFamily, PlanOperation, ShadowedAllow};
use manyfw_core::transaction::{
    ChangeArtifact, Clock, FileStore, LinuxClock, TransactionPlan, TransactionRecord,
    TransactionState, TransactionStore, fail_if_unstarted, latest_confirmed,
    newest_confirmation_sequence, superseded_damaged_confirmations,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

/// Where the last boot restore is recorded, for `manyfw status`.
pub(super) const RESULT_FILE: &str = "boot-restore.json";
const LOCK_OWNER: &str = "boot-restore";

/// The host side of a boot restore. Everything read from recovery storage is
/// verified by [`boot_restore`] itself; tests replace only this.
pub(super) trait BootHost {
    /// Root, and an executable other users cannot replace.
    fn require_privileged(&self) -> TxResult<()>;
    /// The nft runtime gate Apply has.
    fn require_nft(&self) -> TxResult<()>;
    /// The live `inet manyfw` listing, `None` when there is no such table, an
    /// error when one exists that is not verifiably ManyFW's.
    fn owned_listing(&self) -> TxResult<Option<Value>>;
    /// The live admission checks of `plan` that hold before the network and
    /// Docker are up. Returns the allow rules that foreign drops shadow when
    /// that is the only obstacle.
    fn admit(&self, plan: &TransactionPlan) -> TxResult<Vec<ShadowedAllow>>;
    /// Submits one atomic nft batch, under the transaction lock.
    fn submit(&self, document: &str) -> TxResult<()>;
    fn boot_id(&self) -> String;
    /// Waits briefly before trying a held lock, or firewalld, again.
    fn pause(&self);
    /// The running service manager, `None` when it is neither supported one.
    fn service_manager(&self) -> Option<ServiceManager>;
    /// Runs a read-only query command, killing it after `timeout`; an error
    /// when it cannot run.
    fn run_bounded(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<Ran, String>;
    /// A monotonic reading, from an arbitrary start.
    fn monotonic(&self) -> Duration;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootOutcome {
    Restored,
    AlreadyPresent,
    NoConfirmedPlan,
    DeferredToRecovery,
    /// Not a restore: `enable` enabled the service, which runs at the next
    /// boot.
    PendingNextBoot,
    /// Nothing was changed.
    Refused,
    /// The batch was accepted by nft, but the table then did not verify.
    Failed,
}

/// What one boot restore did, printed and recorded in [`RESULT_FILE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BootResult {
    pub(crate) status: BootOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) transaction_id: Option<String>,
    pub(crate) detail: String,
    pub(crate) boot_id: String,
    pub(crate) unix_time: u64,
    /// The newest confirmation that existed then; a higher one is later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) confirmation_head: Option<u64>,
    /// The managers asked whether their rules were loaded, before the
    /// confirmed policy was validated beside them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) waited_for: Vec<ManagerWait>,
    /// The allow rules that foreign drops or rejects shadowed when the policy
    /// was restored all the same: it is not fully effective.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) shadowed_allows: Vec<ShadowedAllow>,
}

struct Attempt {
    status: BootOutcome,
    transaction_id: Option<String>,
    detail: String,
    shadowed_allows: Vec<ShadowedAllow>,
}

impl Attempt {
    fn new(status: BootOutcome, transaction_id: Option<&str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            transaction_id: transaction_id.map(str::to_owned),
            detail: detail.into(),
            shadowed_allows: Vec::new(),
        }
    }
}

/// `recover --boot-restore` on this host.
pub(crate) fn run_boot_restore() -> TxResult<BootResult> {
    boot_restore(&NftBackend, Path::new(STORE), 0)
}

/// Records on this host that the restore was enabled without running it.
pub(crate) fn record_restore_pending() -> TxResult<()> {
    record_pending_next_boot_at(Path::new(STORE), 0, &NftBackend.boot_id())
}

/// The same against the recovery storage under `root`, owned by `uid`. A
/// result already recorded in this boot is kept.
pub(super) fn record_pending_next_boot_at(root: &Path, uid: u32, boot_id: &str) -> TxResult<()> {
    if !trusted_storage(root, uid)? {
        return Err(TransactionError::Store("no recovery storage".into()));
    }
    let recorded = std::fs::read(root.join(RESULT_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BootResult>(&bytes).ok());
    if recorded.is_some_and(|result| result.boot_id == boot_id) {
        return Ok(());
    }
    write_result(
        root,
        &BootResult {
            status: BootOutcome::PendingNextBoot,
            transaction_id: None,
            detail: "manyfw-restore was enabled by `manyfw enable` and runs at the next boot"
                .into(),
            boot_id: boot_id.into(),
            unix_time: unix_time(),
            confirmation_head: None,
            waited_for: Vec::new(),
            shadowed_allows: Vec::new(),
        },
    )
}

/// Runs one boot restore against the recovery storage under `root`, owned by
/// `uid`. `Ok` covers every outcome that needs no operator; a refusal or a
/// failure is an error. Both are recorded in [`RESULT_FILE`] when the storage
/// exists and is trusted.
pub(super) fn boot_restore<H: BootHost>(host: &H, root: &Path, uid: u32) -> TxResult<BootResult> {
    host.require_privileged()?;
    let finish =
        |attempt: Attempt, confirmation_head: Option<u64>, waited_for: Vec<ManagerWait>| {
            let detail = match firewalld::failed_note(&waited_for) {
                Some(note) => format!("{}; {note}", attempt.detail),
                None => attempt.detail,
            };
            BootResult {
                status: attempt.status,
                transaction_id: attempt.transaction_id,
                detail,
                boot_id: host.boot_id(),
                unix_time: unix_time(),
                confirmation_head,
                waited_for,
                shadowed_allows: attempt.shadowed_allows,
            }
        };
    if !trusted_storage(root, uid)? {
        return Ok(finish(
            Attempt::new(
                BootOutcome::NoConfirmedPlan,
                None,
                "no ManyFW transaction has been recorded; nothing to restore",
            ),
            None,
            Vec::new(),
        ));
    }
    let mut transaction_id = None;
    let mut waited = Vec::new();
    // Best-effort before the lock, so that a refusal for a held lock records
    // it too; read again under the lock.
    let mut head = confirmation_head(root, uid);
    let attempted = attempt(host, root, uid, &mut transaction_id, &mut head, &mut waited);
    match attempted {
        Ok(done) => {
            let failed = done.status == BootOutcome::Failed;
            let mut result = finish(done, head, waited);
            carry_shadows(root, &mut result);
            record(root, &result);
            if failed {
                return Err(backend_error(&result.detail));
            }
            Ok(result)
        }
        Err(error) => {
            let mut result = finish(
                Attempt::new(
                    BootOutcome::Refused,
                    transaction_id.as_deref(),
                    error.to_string(),
                ),
                head,
                waited,
            );
            carry_shadows(root, &mut result);
            record(root, &result);
            Err(error)
        }
    }
}

/// `false` when no transaction was ever recorded; an error when the storage
/// is not the private, `uid`-owned directories ManyFW creates.
pub(super) fn trusted_storage(root: &Path, uid: u32) -> TxResult<bool> {
    let transactions = root.join("transactions");
    for directory in [root, transactions.as_path()] {
        match std::fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(TransactionError::Store(error.to_string())),
            Ok(_) => {}
        }
        if recovery_directory_metadata(directory, uid)?.mode() & 0o7777 != 0o700 {
            return Err(TransactionError::Store(
                "recovery-state directory must have mode 0700".into(),
            ));
        }
    }
    Ok(true)
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A later run in the same boot that judged nothing (the table is in place,
/// or it refused or deferred) keeps the shadowed allows the restore recorded,
/// while the newest confirmation is the one it judged. A confirmation that
/// cannot be read keeps them too.
fn carry_shadows(root: &Path, result: &mut BootResult) {
    if !matches!(
        result.status,
        BootOutcome::AlreadyPresent | BootOutcome::DeferredToRecovery | BootOutcome::Refused
    ) {
        return;
    }
    let earlier = std::fs::read(root.join(RESULT_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BootResult>(&bytes).ok());
    let Some(earlier) = earlier.filter(|earlier| {
        earlier.boot_id == result.boot_id
            && (result.confirmation_head.is_none()
                || result.confirmation_head == earlier.confirmation_head)
    }) else {
        return;
    };
    if !earlier.shadowed_allows.is_empty() {
        result.confirmation_head = earlier.confirmation_head;
        result.shadowed_allows = earlier.shadowed_allows;
    }
}

fn record(root: &Path, result: &BootResult) {
    if let Err(error) = write_result(root, result) {
        eprintln!("WARNING: cannot record the boot-restore result: {error}");
    }
}

fn write_result(root: &Path, result: &BootResult) -> TxResult<()> {
    let bytes = serde_json::to_vec_pretty(result)
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    let path = root.join(RESULT_FILE);
    let path = path
        .to_str()
        .ok_or_else(|| TransactionError::Store("unusable result path".into()))?;
    write_atomic(path, bytes)
}

fn confirmation_head(root: &Path, uid: u32) -> Option<u64> {
    read_records_unrepaired(root, uid)
        .ok()
        .map(|records| newest_confirmation_sequence(&records))
}

/// Releases the transaction lock when the attempt ends, however it ends.
struct Locked<'a>(&'a FileStore);

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.0.release_domain(OWNERSHIP_DOMAIN, LOCK_OWNER);
    }
}

fn attempt<H: BootHost>(
    host: &H,
    root: &Path,
    uid: u32,
    transaction_id: &mut Option<String>,
    head: &mut Option<u64>,
    waited: &mut Vec<ManagerWait>,
) -> TxResult<Attempt> {
    let transactions = root.join("transactions");
    let store = FileStore::new(&transactions);
    acquire_retrying(&store, LOCK_OWNER, || host.pause())?;
    let _locked = Locked(&store);
    *head = confirmation_head(root, uid);
    // The reader `status` and `enable` judge by, before anything here tightens
    // a record's mode.
    let read = || read_records_unrepaired(root, uid);
    let mut records = read()?;
    // An Apply that stopped before it could change anything would otherwise
    // defer every boot: under the lock no Apply is alive.
    let mut failed = Vec::new();
    for record in &records {
        let id = &record.plan.transaction_id;
        if record.plan.ownership_domain == OWNERSHIP_DOMAIN && fail_if_unstarted(&store, id)? {
            failed.push(id.clone());
        }
    }
    if !failed.is_empty() {
        remove_arms(root, &failed);
        records = read()?;
    }
    let load = |id: &str| store.load_change_artifact(id);
    let mut warnings = Vec::new();
    let judged = judge_storage(root, uid, &records, Pending::Defers, load, &mut warnings);
    for warning in warnings {
        eprintln!("WARNING: {warning}");
    }
    let (record, document) = match judged {
        Ok(Judged::Restore(record, document)) => (record, document),
        Ok(Judged::Deferred(pending)) => {
            return Ok(Attempt::new(
                BootOutcome::DeferredToRecovery,
                pending.first().map(String::as_str),
                format!(
                    "transaction {} is pending: the recovery supervisor handles it, and nothing was changed",
                    pending.join(", ")
                ),
            ));
        }
        Ok(Judged::NoConfirmedPlan) => {
            return Ok(Attempt::new(
                BootOutcome::NoConfirmedPlan,
                None,
                "no confirmed ManyFW transaction; nothing to restore",
            ));
        }
        Err(refused) => {
            *transaction_id = refused.transaction_id;
            return Err(refused.error);
        }
    };
    let id = record.plan.transaction_id.clone();
    *transaction_id = Some(id.clone());
    host.require_nft()?;
    let listing = host.owned_listing().map_err(|error| {
        backend_error(&format!(
            "an inet manyfw table exists that ManyFW does not own or cannot verify ({error}); leaving it as found"
        ))
    })?;
    if let Some(listing) = listing {
        NftBackend::verify_interrupted_plan(&record.plan, &listing).map_err(|error| {
            backend_error(&format!(
                "inet manyfw already exists and is not the table of confirmed transaction {id} ({error}); leaving it as found"
            ))
        })?;
        return Ok(Attempt::new(
            BootOutcome::AlreadyPresent,
            Some(&id),
            "inet manyfw already is the confirmed policy; nothing was changed",
        ));
    }
    // Only here: recovery of an interrupted transaction was decided above and
    // never waits for another manager.
    firewalld::wait(host, waited)?;
    let shadowed = host.admit(&record.plan)?;
    host.submit(&document)?;
    let verified = host.owned_listing().and_then(|listing| {
        let listing = listing.ok_or_else(|| backend_error("the table is missing"))?;
        NftBackend::verify_interrupted_plan(&record.plan, &listing)
    });
    Ok(match verified {
        Ok(()) => {
            let mut detail = restored_detail(super::plan_has_docker_sources(&record.plan));
            if !shadowed.is_empty() {
                let warning = shadow_warning(&shadowed);
                eprintln!("WARNING: {}", crate::escape_terminal_text(&warning));
                detail = format!("{detail}; WARNING: {warning}");
            }
            Attempt {
                shadowed_allows: shadowed,
                ..Attempt::new(BootOutcome::Restored, Some(&id), detail)
            }
        }
        Err(error) => Attempt::new(
            BootOutcome::Failed,
            Some(&id),
            format!(
                "nft accepted the restore batch of transaction {id} but inet manyfw does not verify ({error}); inspect the table"
            ),
        ),
    })
}

/// What a successful restore says. It promises nothing about `docker:` source
/// elements: a network or bridge that changed across the reboot needs a new
/// plan.
fn restored_detail(docker_sources: bool) -> String {
    let mut detail = "recreated inet manyfw from the confirmed policy".to_owned();
    if docker_sources {
        detail.push_str(
            "; its docker: source sets start empty, and docker-sync admits containers only once each planned Docker network is proven unchanged (ID, driver, bridge, subnets, gateways): if one is not (`manyfw status` reports docker_source_replan_required), plan and apply again, and until then traffic allowed only from those containers is denied",
        );
    }
    detail
}

/// What a restore beside shadowed allows says; at most ten rules are named,
/// and the record holds them all.
fn shadow_warning(shadowed: &[ShadowedAllow]) -> String {
    let mut rules = shadowed
        .iter()
        .take(10)
        .map(|allow| allow.rule.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if shadowed.len() > 10 {
        rules = format!("{rules} and {} more", shadowed.len() - 10);
    }
    format!(
        "foreign rules drop or reject traffic that these allow rules accept: {rules}. The policy was restored, so those allows are not fully effective while the foreign rules stand; `manyfw status` names each"
    )
}

/// A record the recovery supervisor still has work on.
pub(super) fn is_pending(record: &TransactionRecord) -> bool {
    !record.state.is_terminal() || record.state == TransactionState::RollbackFailure
}

/// What the recovery storage alone can make the boot restore refuse with,
/// each named for `enable` and `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestoreBlock {
    /// Which confirmation is the latest cannot be told.
    LatestConfirmationUnknown,
    /// It was recorded by a build with other recovery semantics.
    RecoverySemanticsMismatch,
    /// Its record cannot be restored from (fingerprint, checkpoint, plan).
    ConfirmedRecordUnusable,
    /// Its stored artifact is missing, damaged, or not this build's.
    ConfirmedArtifactUnusable,
    /// A recovery arm is orphaned, unreadable, or does not match its
    /// unfinished transaction.
    RecoveryArmInvalid,
}

impl RestoreBlock {
    pub(crate) fn state(self) -> &'static str {
        match self {
            Self::LatestConfirmationUnknown => "latest_confirmation_unknown",
            Self::RecoverySemanticsMismatch => "recovery_semantics_mismatch",
            Self::ConfirmedRecordUnusable => "confirmed_record_unusable",
            Self::ConfirmedArtifactUnusable => "confirmed_artifact_unusable",
            Self::RecoveryArmInvalid => "recovery_arm_invalid",
        }
    }

    pub(crate) fn remedy(self) -> &'static str {
        match self {
            Self::RecoveryArmInvalid => {
                "move the file named above out of /var/lib/manyfw/arm/ (keep it for inspection), run `sudo manyfw enable` again, and check `sudo manyfw status` before rebooting"
            }
            _ => {
                "apply the policy again (`sudo manyfw apply -f <policy> --experimental`), confirm it from a new connection (`sudo manyfw confirm <transaction-id>`), and check `sudo manyfw status` before rebooting"
            }
        }
    }
}

/// A boot restore known to refuse, with the words it will refuse with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreRefusal {
    pub(crate) kind: RestoreBlock,
    pub(crate) reason: String,
}

/// A refusal decided from recovery storage alone.
struct Refused {
    kind: RestoreBlock,
    transaction_id: Option<String>,
    error: TransactionError,
}

/// What the recovery storage alone decides about a restore.
enum Judged {
    Deferred(Vec<String>),
    NoConfirmedPlan,
    /// The confirmed record and its exclusive-create batch.
    Restore(Box<TransactionRecord>, String),
}

/// Whether an unfinished transaction ends the judgement, as at boot, or is
/// looked past: it only postpones the restore of the confirmed policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Defers,
    LookPast,
}

/// Every check the boot restore makes of the recovery storage alone, in its
/// order: recovery arms, pending transactions, the confirmation order, the
/// confirmed record and its stored artifact. It writes nothing itself, so the
/// boot restore, `enable` and `status` share it.
fn judge_storage(
    root: &Path,
    uid: u32,
    records: &[TransactionRecord],
    pending: Pending,
    load_artifact: impl FnOnce(&str) -> TxResult<Option<ChangeArtifact>>,
    warnings: &mut Vec<String>,
) -> Result<Judged, Refused> {
    let refused = |kind, error| Refused {
        kind,
        transaction_id: None,
        error,
    };
    let arm_dir = root.join("arm");
    if arm_dir.is_dir() {
        warnings.extend(
            verify_recovery_arms_except_finished(&arm_dir, records)
                .map_err(|error| refused(RestoreBlock::RecoveryArmInvalid, error))?,
        );
    }
    if pending == Pending::Defers {
        let unfinished = records
            .iter()
            .filter(|record| is_pending(record))
            .map(|record| record.plan.transaction_id.clone())
            .collect::<Vec<_>>();
        if !unfinished.is_empty() {
            return Ok(Judged::Deferred(unfinished));
        }
    }
    let record = latest_confirmed_record(root, uid).map_err(|error| {
        let kind = if latest_confirmed(records).is_err() {
            RestoreBlock::LatestConfirmationUnknown
        } else {
            RestoreBlock::ConfirmedRecordUnusable
        };
        refused(kind, error)
    })?;
    let Some(record) = record else {
        return Ok(Judged::NoConfirmedPlan);
    };
    for id in superseded_damaged_confirmations(records) {
        warnings.push(format!(
            "the confirmation order of transaction {id} is damaged; a later confirmation supersedes it"
        ));
    }
    let id = &record.plan.transaction_id;
    let document = confirmed_restore_document(&record, || load_artifact(id))?;
    Ok(Judged::Restore(Box::new(record), document))
}

/// What [`boot_restore`] would refuse of the recovery storage under `root` at
/// the next boot, by its own checks, writing and locking nothing. The host
/// gates (nft, the live table, admission) are not judged. An error is storage
/// or a record file that cannot be trusted or read: the boot restore reads the
/// records through the same function and refuses too. Neither refuses a record
/// that others can only read.
pub(super) fn restore_refusal_at(root: &Path, uid: u32) -> TxResult<Option<RestoreRefusal>> {
    if !trusted_storage(root, uid)? {
        return Ok(None);
    }
    let mut records = read_records_unrepaired(root, uid)?;
    // The boot restore first fails the Applys that never started.
    for record in &mut records {
        if record.plan.ownership_domain == OWNERSHIP_DOMAIN
            && matches!(
                record.state,
                TransactionState::Preflight | TransactionState::Checkpoint
            )
        {
            record.state = TransactionState::Failure;
        }
    }
    let store = FileStore::new(root.join("transactions"));
    let load = |id: &str| store.load_change_artifact_unrepaired(id);
    let judged = judge_storage(
        root,
        uid,
        &records,
        Pending::LookPast,
        load,
        &mut Vec::new(),
    );
    Ok(judged.err().map(|refused| RestoreRefusal {
        kind: refused.kind,
        reason: refused.error.to_string(),
    }))
}

/// [`restore_refusal_at`] on this host.
pub(crate) fn restore_refusal() -> TxResult<Option<RestoreRefusal>> {
    restore_refusal_at(Path::new(STORE), 0)
}

/// The exclusive-create batch of a confirmed transaction, after its
/// integrity checks: this build's recovery semantics, an intact checkpoint
/// bound to the stored artifact, and an artifact that is exactly what this
/// build generates for the recorded plan (apart from the delete-by-handle of
/// the table it replaced, whose handle means nothing after a reboot).
fn confirmed_restore_document(
    record: &TransactionRecord,
    load_artifact: impl FnOnce() -> TxResult<Option<ChangeArtifact>>,
) -> Result<String, Refused> {
    use RestoreBlock::{
        ConfirmedArtifactUnusable as Artifact, ConfirmedRecordUnusable as Record,
        RecoverySemanticsMismatch as Semantics,
    };
    let id = &record.plan.transaction_id;
    let refuse = |kind, reason: &str| Refused {
        kind,
        transaction_id: Some(id.clone()),
        error: backend_error(&format!(
            "cannot restore confirmed transaction {id}: {reason}"
        )),
    };
    if !record_has_current_recovery_semantics(record) {
        return Err(refuse(
            Semantics,
            &format!(
                "it was recorded under other recovery semantics than this build's ({RECOVERY_SEMANTICS}); apply and confirm the policy again with this build"
            ),
        ));
    }
    if record.plan.ownership_domain != OWNERSHIP_DOMAIN {
        return Err(refuse(Record, "it names another ownership domain"));
    }
    record
        .plan
        .validate_for_execution()
        .map_err(|error| Refused {
            kind: Record,
            transaction_id: Some(id.clone()),
            error,
        })?;
    let checkpoint = record
        .checkpoint
        .as_ref()
        .ok_or_else(|| refuse(Record, "it has no checkpoint"))?;
    let artifact = load_artifact()
        .map_err(|error| {
            refuse(
                Artifact,
                &format!("its stored artifact is unreadable ({error})"),
            )
        })?
        .ok_or_else(|| refuse(Artifact, "its stored nftables artifact is missing"))?;
    if artifact.format != "nftables-json" || artifact.version != 1 {
        return Err(refuse(Artifact, "unsupported nftables artifact format"));
    }
    verify_change_artifact_binding(checkpoint, &record.plan, &artifact).map_err(|_| {
        refuse(
            Artifact,
            "its stored artifact or checkpoint does not match the integrity binding",
        )
    })?;
    let mut stored: Value = serde_json::from_str(&artifact.document)
        .map_err(|_| refuse(Artifact, "its stored artifact is not JSON"))?;
    if let Some(commands) = stored["nftables"].as_array_mut() {
        let replaced = commands
            .first()
            .and_then(|command| command["delete"]["table"]["handle"].as_u64());
        if replaced.is_some_and(|handle| {
            delete_owned_table_command(Some(handle))
                .is_ok_and(|delete| commands.first() == Some(&delete))
        }) {
            commands.remove(0);
        }
    }
    let document = build_apply_document(&record.plan, None).map_err(|error| Refused {
        kind: Record,
        transaction_id: Some(id.clone()),
        error,
    })?;
    let expected: Value = serde_json::from_str(&document)
        .map_err(|_| refuse(Record, "this build's batch is not JSON"))?;
    if stored != expected {
        return Err(refuse(
            Artifact,
            "its stored artifact is not what this build generates for its plan",
        ));
    }
    Ok(document)
}

/// Apply's admission of the foreign state, without the checks that need the
/// network or Docker, which are not up this early: live addresses, routes,
/// forwarding, Docker identities and bridges, and the base-chain
/// prerequisites of a NEW Apply (which the changed-boot restore never runs
/// either). `manyfw status` re-checks those once the host is up.
fn admit_ruleset(
    plan: &TransactionPlan,
    ruleset: &Value,
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local_sources: manyfw_core::backend::LocalSources,
    local_delivery: manyfw_core::backend::LocalSources,
    verified_dnat: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<Vec<ShadowedAllow>> {
    let operations = validate_plan_structure_against(plan, ruleset, false)?;
    refuse_forward_bypass_chains(plan, ruleset)?;
    refuse_legacy_forward_diversion(plan, legacy)?;
    refuse_unordered_foreign_chains(plan, ruleset, dumps, legacy)?;
    judge_foreign_rules_for_restore(
        ruleset,
        &operations,
        legacy,
        dumps,
        Some(local_sources),
        Some(local_delivery),
        verified_dnat,
    )
}

fn planned_operations(plan: &TransactionPlan) -> Vec<PlanOperation> {
    plan.operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect()
}

/// The capture the boot admission of `plan` reads.
fn capture_for_admission(plan: &TransactionPlan) -> TxResult<manyfw_linux::CapturedFirewall> {
    capture(manyfw_linux::CaptureScope {
        nat: !allow_nat_mappings(&planned_operations(plan)).is_empty()
            || reads_published_dnats(&planned_operations(plan)),
        observation: false,
    })
}

/// [`admit_ruleset`] of one capture.
fn admit_captured(
    plan: &TransactionPlan,
    captured: &manyfw_linux::CapturedFirewall,
    local_sources: manyfw_core::backend::LocalSources,
    local_delivery: manyfw_core::backend::LocalSources,
    links: impl FnOnce() -> LiveLinks,
) -> TxResult<Vec<ShadowedAllow>> {
    let operations = planned_operations(plan);
    let mappings = allow_nat_mappings(&operations);
    let ruleset = captured.listing().map_err(capture_error)?;
    // Docker's DNAT is normally absent at boot; when it is present (a later
    // manual run) only a verified one is excused, as in Apply.
    let (mut verified, mut unverified) = verified_allow_dnat(&mappings, |mapping| {
        manyfw_linux::verify_docker_nat_captured(mapping, captured)
    })?;
    let (published, missed) = verified_published_dnats(&operations, captured, links)?;
    verified.extend(published);
    unverified.extend(missed);
    admit_ruleset(
        plan,
        &ruleset,
        &captured.legacy(),
        &captured.dumps(),
        local_sources,
        local_delivery,
        &verified,
    )
    .map_err(|error| with_unverified_reasons(error, &unverified))
}

/// What the next boot's restore would make of the rules loaded now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BootForecast {
    /// With the addresses and routes this host has now.
    pub(super) configured: Result<Vec<ShadowedAllow>, String>,
    /// With loopback alone, as before the network is up.
    pub(super) before_network: Result<Vec<ShadowedAllow>, String>,
}

/// [`BootHost::admit`] of the running host's rules as the restore will find
/// them: without ManyFW's own table, which is not loaded when it runs. Only
/// the confirmed plan's own table is taken away: any other `inet manyfw` the
/// restore refuses, and whether one is loaded again at boot cannot be told.
pub(super) fn forecast_boot_restore(plan: &TransactionPlan) -> TxResult<BootForecast> {
    boot_forecast(
        plan,
        &capture_for_admission(plan)?,
        &manyfw_linux::local_addresses(),
        &manyfw_linux::local_delivery(),
        &manyfw_linux::link_dumps,
    )
}

/// [`forecast_boot_restore`] of already-read inputs.
fn boot_forecast(
    plan: &TransactionPlan,
    captured: &manyfw_linux::CapturedFirewall,
    local_sources: &manyfw_core::backend::LocalSources,
    local_delivery: &manyfw_core::backend::LocalSources,
    links: &dyn Fn() -> LiveLinks,
) -> TxResult<BootForecast> {
    let mut listing = captured.listing().map_err(capture_error)?;
    if let Some(entries) = listing.get_mut("nftables").and_then(Value::as_array_mut) {
        let (owned, others): (Vec<_>, Vec<_>) = std::mem::take(entries)
            .into_iter()
            .partition(is_owned_object);
        *entries = others;
        if !owned.is_empty() {
            NftBackend::verify_interrupted_plan(plan, &serde_json::json!({ "nftables": owned }))
                .map_err(|_| {
                    backend_error(
                        "the inet manyfw table loaded now is not the confirmed plan's: the boot restore leaves such a table as it finds it and refuses, and whether one is loaded at boot is not known",
                    )
                })?;
        }
    }
    let mut captured = captured.clone();
    captured.set_listing(serde_json::to_vec(&listing).map_err(|error| {
        backend_error(&format!("cannot encode observed nftables state: {error}"))
    })?);
    let judge = |sources, delivery| {
        admit_captured(plan, &captured, sources, delivery, links).map_err(|error| error.to_string())
    };
    let loopback = vec![
        ipnet::IpNet::from(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8)),
        ipnet::IpNet::from(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ];
    Ok(BootForecast {
        configured: judge(local_sources.clone(), local_delivery.clone()),
        before_network: judge(
            before_network(local_sources, loopback),
            before_network(
                local_delivery,
                [AddressFamily::Ipv4, AddressFamily::Ipv6]
                    .into_iter()
                    .flat_map(manyfw_core::backend::always_local_delivery)
                    .collect(),
            ),
        ),
    })
}

/// `known` for the families `now` could observe; the others stay unknown.
fn before_network(
    now: &manyfw_core::backend::LocalSources,
    mut known: Vec<ipnet::IpNet>,
) -> manyfw_core::backend::LocalSources {
    known.retain(|network| {
        !now.unknown
            .iter()
            .any(|(family, _)| (*family == AddressFamily::Ipv4) == network.addr().is_ipv4())
    });
    manyfw_core::backend::LocalSources {
        networks: known,
        unknown: now.unknown.clone(),
        unresolved: Vec::new(),
        // A tunnel device need not exist yet.
        fixed_ingress: Default::default(),
    }
}

impl BootHost for NftBackend {
    fn require_privileged(&self) -> TxResult<()> {
        NftBackend::require_privileged()?;
        require_trusted_executable()
    }

    fn require_nft(&self) -> TxResult<()> {
        nft_runtime_ready().map_err(|reason| backend_error(&reason))
    }

    fn owned_listing(&self) -> TxResult<Option<Value>> {
        NftBackend::owned_listing(self)
    }

    fn admit(&self, plan: &TransactionPlan) -> TxResult<Vec<ShadowedAllow>> {
        admit_captured(
            plan,
            &capture_for_admission(plan)?,
            manyfw_linux::local_addresses(),
            manyfw_linux::local_delivery(),
            manyfw_linux::link_dumps,
        )
    }

    fn submit(&self, document: &str) -> TxResult<()> {
        run_nft_json(document, OWNERSHIP_DOMAIN)
    }

    fn pause(&self) {
        std::thread::sleep(super::host_state::LOCK_RETRY);
    }

    fn service_manager(&self) -> Option<ServiceManager> {
        service::LiveSystem.manager()
    }

    fn run_bounded(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<Ran, String> {
        service::run_bounded(program, arguments, timeout)
    }

    fn monotonic(&self) -> Duration {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed()
    }

    fn boot_id(&self) -> String {
        LinuxClock
            .now()
            .map(|reading| reading.boot_id)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
