//! Fail-closed nftables transaction backend for the isolated experimental Apply path.

use manyfw_core::backend::{AddressFamily, PlanOperation};
use manyfw_core::backend::{SourceLinks, Unproven};
use manyfw_core::transaction::{
    ApplyReport, ChangeArtifact, Checkpoint, FileStore, ForeignMove, NOT_READMITTED,
    Result as TxResult, TransactionBackend, TransactionError, TransactionPlan, TransactionRecord,
    TransactionStore,
};
use manyfw_core::{Action, PortScope, Protocol, Selector};
use manyfw_linux::executable_trust_violation;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod admission;
mod boot_restore;
mod docker_sync;
mod forward_check;
mod host_state;
mod layout_v2;
mod restrict_only;
mod source_links;
mod status;
#[cfg(test)]
pub(crate) use boot_restore::RestoreBlock;
pub(crate) use boot_restore::{
    RestoreRefusal, record_restore_pending, restore_refusal, run_boot_restore,
};
pub(crate) use docker_sync::run_watch as run_docker_sync_watch;
pub(crate) use forward_check::forward_check;
pub(crate) use host_state::{
    confirmed_needs, fail_unstarted_transactions, has_confirmed_policy, lock_transactions,
    pending_transactions, remove_owned_table, remove_recovery_arm, require_trusted_root,
};
pub(crate) use status::run_status;

const TABLE: &str = "manyfw";
const TABLE_MARKER: &str = "manyfw-owner-v1";
const CHAIN_PRIORITY: i32 = -300;
const FORWARD_CHAIN_PRIORITY: i32 = manyfw_core::backend::MANAGED_FORWARD_CHAIN_PRIORITY;
const OUTPUT_CHAIN_PRIORITY: i32 = manyfw_core::backend::MANAGED_OUTPUT_CHAIN_PRIORITY;
const STORE: &str = "/var/lib/manyfw";
/// Transaction-plan precondition carrying the bundle's owned-state binding.
pub(crate) const OWNED_STATE_PRECONDITION_PREFIX: &str = "manyfw-owned-state-v1:";
/// Binding value for a host where `inet manyfw` does not exist.
pub(crate) const OWNED_STATE_ABSENT: &str = "absent";

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NftBackend;

/// A verified ManyFW-owned table listing: the canonical (counter- and
/// handle-free) JSON and the kernel handle of the verified marked table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnedTable {
    pub(crate) canonical: String,
    handle: Option<u64>,
}

/// Verifies a `nft --json list table inet manyfw` document and extracts the
/// kernel handle from the same marked table object that passed verification.
pub(crate) fn inspect_owned_table_json(mut value: serde_json::Value) -> TxResult<OwnedTable> {
    verify_owned_table_json(&value)?;
    let handle = value["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|object| object.get("table"))
        .and_then(|table| table.get("handle"))
        .and_then(serde_json::Value::as_u64)
        .filter(|handle| *handle > 0);
    strip_volatile_counters(&mut value);
    let canonical = serde_json::to_string(&value)
        .map_err(|_| backend_error("cannot canonicalize ManyFW table JSON"))?;
    Ok(OwnedTable { canonical, handle })
}

/// Canonical binding of the ManyFW-owned state: `absent`, or the SHA-256 of
/// the verified owned table with counters, handles, and listing metadata
/// removed. Rule order within each owned chain is preserved.
pub(crate) fn owned_state_binding(owned_canonical: Option<&str>) -> TxResult<String> {
    let Some(owned) = owned_canonical else {
        return Ok(OWNED_STATE_ABSENT.to_owned());
    };
    let value: serde_json::Value = serde_json::from_str(owned)
        .map_err(|_| backend_error("cannot canonicalize ManyFW-owned state"))?;
    verify_owned_table_json(&value)?;
    Ok(format!(
        "sha256:{}",
        fingerprint(&canonical_owned_state(value)?)
    ))
}

/// The one canonical form of an owned-table listing, shared by the binding
/// and by every owned-table comparison: counters, handles, and listing
/// `metainfo` removed, independent objects in a stable order, rule order
/// within each chain kept.
fn canonical_owned_state(mut value: serde_json::Value) -> TxResult<String> {
    strip_volatile_counters(&mut value);
    value["nftables"]
        .as_array_mut()
        .ok_or_else(|| backend_error("ManyFW JSON lacks nftables objects"))?
        .retain(|object| object.get("metainfo").is_none());
    normalize_ruleset_object_order(&mut value);
    serde_json::to_string(&value)
        .map_err(|_| backend_error("cannot canonicalize ManyFW-owned state"))
}

/// Refuses a transaction whose bundle was bound to a different ManyFW-owned
/// state than the one present now. This runs under the transaction lock, so a
/// stale bundle cannot replace a newer confirmed ManyFW transaction.
fn check_owned_state_binding(
    plan: &TransactionPlan,
    owned_canonical: Option<&str>,
) -> TxResult<()> {
    let bindings = plan
        .preconditions
        .iter()
        .filter_map(|entry| entry.strip_prefix(OWNED_STATE_PRECONDITION_PREFIX))
        .collect::<Vec<_>>();
    let [expected] = bindings.as_slice() else {
        return Err(backend_error(
            "transaction plan lacks exactly one ManyFW-owned state binding; bind the bundle when the plan is produced and reviewed (`manyfw plan --input <planner-input> --bind`, or `manyfw bind` right after planning)",
        ));
    };
    if *expected != owned_state_binding(owned_canonical)? {
        return Err(backend_error(
            "ManyFW-owned state (inet manyfw) changed since this bundle was bound at review, for example by a later ManyFW transaction; refusing to overwrite it: re-plan with `manyfw plan --input <planner-input> --bind` and review it again",
        ));
    }
    Ok(())
}

/// A checkpoint must be restorable before anything replaces it: the live
/// ownership check is looser than the restore grammar, and a marked table
/// that passes one but not the other would make every later rollback of
/// this transaction fail. Read-only; Apply runs it under the transaction
/// lock at checkpoint, and `apply --dry-run` runs the same check.
pub(crate) fn ensure_restorable_owned_table(owned_canonical: Option<&str>) -> TxResult<()> {
    if let Some(table) = owned_canonical {
        restore_document(table).map_err(|_| {
            backend_error(
                "the current ManyFW table is not one rollback could restore; refusing to replace it",
            )
        })?;
    }
    Ok(())
}

/// Delete command addressing the verified owned table by kernel handle only.
/// nft resolves a table delete by name when a name is present, so the name is
/// deliberately omitted: if the table was replaced after inspection, the
/// handle no longer exists and the whole atomic batch fails.
fn delete_owned_table_command(handle: Option<u64>) -> TxResult<serde_json::Value> {
    let handle = handle.filter(|handle| *handle > 0).ok_or_else(|| {
        backend_error(
            "verified ManyFW table has no kernel handle; refusing to delete inet manyfw by name",
        )
    })?;
    Ok(serde_json::json!({"delete":{"table":{"family":"inet","handle":handle}}}))
}

/// Rollback batch for the current owned table. `Ok(None)` means the scoped
/// state is already the empty checkpoint and no write is needed.
fn rollback_document(
    current: Option<&OwnedTable>,
    checkpoint: &Checkpoint,
) -> TxResult<Option<String>> {
    let Some(current) = current else {
        if checkpoint.owned_resources.is_empty() {
            return Ok(None);
        }
        return Err(TransactionError::OwnershipChanged);
    };
    let mut commands = vec![delete_owned_table_command(current.handle)?];
    if let Some(saved) = checkpoint.owned_resources.get(&format!("inet {TABLE}")) {
        let restore = restore_document(saved)?;
        commands.extend(
            restore["nftables"]
                .as_array()
                .ok_or(TransactionError::CorruptCheckpoint)?
                .iter()
                .cloned(),
        );
    }
    serde_json::to_string(&serde_json::json!({"nftables":commands}))
        .map(Some)
        .map_err(|_| TransactionError::CorruptCheckpoint)
}

/// Recovery semantics of this build: FORWARD drops match the translated
/// publication, and every nft batch runs in a child that holds the
/// transaction lock. Recorded in each transaction plan and in the worker's
/// acknowledgement; Apply and recovery require them to match.
///
/// `chains-v2` (#65 stage 2): an owned table may carry the schema v2 layout
/// (connection state in both chains, FORWARD allows, the FORWARD default and
/// its container-bridge exemption), which earlier builds cannot verify or
/// restore. Upgrades stay quiescent.
///
/// `chains-v3` (#65 stage-2 audit): a schema v2 allow to a published service
/// also matches its translated container address and port, the forward
/// exemption binds its bridge links (ifindex), and the v2 checkpoint grammar
/// enforces the emitted order whole. A `chains-v2` record (build cd30296)
/// describes a table this build would verify and restore differently, so it
/// is not this build's to recover automatically.
///
/// `chains-v4` (#65 stage-2 Opus audit): a schema v2 allow to a published
/// service may also exclude the input interface its verified DNAT excludes
/// (`meta iifname != B`, B the target network's bridge), a match `chains-v3`
/// builds neither emit nor accept in a checkpoint. A `chains-v3` record
/// (build 53200fe) is not this build's to recover automatically.
///
/// `chains-v5` (#65 stage 3): an owned table may carry a third chain,
/// `output` (filter hook output, priority -180: established/related accept,
/// `oifname "lo"` accept, then the OUTPUT rules), which `chains-v4` builds
/// neither verify nor restore (their checkpoint grammar refuses any chain
/// priority but -300). A `chains-v4` record (build 869b873) is not this
/// build's to recover automatically.
///
/// `chains-v6` (#65 stage 4): an owned table may carry ManyFW's nat chains,
/// `dstnat` (nat hook prerouting, priority -110) and `srcnat` (nat hook
/// postrouting, priority 90), holding the `[[nat]]` translations, and the
/// input and forward chains the accepts they derive (`manyfw-nat-accept-v1-`
/// rules after the explicit rules). `chains-v5` builds neither verify nor
/// restore them (their grammar refuses any nat chain). A `chains-v5` record
/// (build eeacc74) is not this build's to recover automatically.
///
/// `chains-v7` (#65 stage-4 audit): a derived accept always names its
/// translated destination (a redirect's the planned local addresses), a
/// `host:self` entry's its original destination, and binds ports pair by
/// pair; the ownership check reads NAT rule shapes. A `chains-v6` record
/// (build fc21b42) may hold accepts this build neither verifies nor
/// restores, so it is not this build's to recover automatically.
///
/// `chains-v8` (#65 stage 5): an owned table may declare `docker:` source
/// sets (`docker_src_<digest>_v4`/`_v6`), whose elements docker-sync
/// maintains and which every canonical form (the binding, the checkpoint,
/// rollback's comparisons, the fingerprints) excludes, and its input and
/// forward rules may match `saddr @docker_src_…`. `chains-v7` builds refuse
/// any set in an owned table, so a `chains-v7` record (build 1664ae5) is
/// not this build's to recover automatically.
///
/// `chains-v13` (owner decision 2026-12-30): `host:published` and `docker:*`
/// accepts (the local-destination match, the loopback exclusions, the CGNAT
/// exclusion), and a FORWARD ingress exemption that admits Docker bridges by
/// name pattern (`iifname "br-X*" iifkind bridge`) instead of binding the
/// ones observed. A `chains-v12` record's applied state is not this build's
/// to verify or restore, so it is not this build's to recover
/// automatically: plan, Apply and confirm again after an upgrade.
///
/// `chains-v12` (owner decision 2026-12-09, M1 of the stage-6 final audit):
/// the IPv6 INPUT baseline of a deny default (v1 and v2 layouts) also holds a
/// DHCPv6 client accept, `manyfw-exception-v1-dhcpv6-client` (`ip6 saddr
/// fe80::/10 udp sport 547 udp dport 546 accept`), right after the ICMPv6
/// control: the layout, the plan verification, the checkpoint grammar and the
/// restore require its exact expression. A checkpoint of a table that lacks
/// it (an earlier build's) is still restored as it was, but a `chains-v11`
/// record's applied state is not this build's to verify, so it is not this
/// build's to recover automatically.
///
/// `chains-v11` (#65 stage 5, owner decision 2026-12-09): an owned `docker:`
/// source is a PAIR of sets (`docker_src_<digest>_v4_a`/`_b`, `_v6_a`/`_b`),
/// each declared as `chains-v10` declares its one, and each of its accepts is
/// emitted twice, identical but for the set (`saddr @…_a`, `saddr @…_b`);
/// the layout, the ownership check, the plan verification, the checkpoint
/// grammar (a complete, symmetric pair), and the restore require it, and
/// docker-sync only ever creates elements (alternating between the two). A
/// `chains-v10` record declares one set per source, which this build neither
/// verifies nor restores, so it is not this build's to recover
/// automatically.
///
/// `chains-v10` (#65 stage-5 audit, 109868d): an owned `docker:` source set
/// is declared with `flags timeout` and the fixed element timeout
/// (`DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS`), which the layout, the ownership
/// check, the plan verification, the checkpoint grammar, and the restore
/// require; its elements carry the timeout and docker-sync renews them.
/// A `chains-v9` record declares the set without them, which this build
/// neither verifies nor restores, so it is not this build's to recover
/// automatically.
///
/// `chains-v9` (#65 stage 5, KVM run 47891106193): a `docker:` source's
/// FORWARD accept excludes every Docker bridge as output interface
/// (`oifname != { ... }`, after the destination), which the layout, the
/// verification, and the checkpoint grammar now require and admit. A
/// `chains-v8` record (builds 1573ec9 and 09db78d) holds that accept without
/// the exclusion, which this build neither verifies nor restores, so it is
/// not this build's to recover automatically.
pub(crate) const RECOVERY_SEMANTICS: &str = "publication-v1+fence-v1+chains-v13";
/// Transaction-plan precondition binding the reviewed list of publications
/// a schema v2 FORWARD deny default closes (canonical JSON of
/// `forward_default_closures`), which the backend compares with its own
/// final Docker observation.
pub(crate) const FORWARD_CLOSURES_PRECONDITION_PREFIX: &str = "manyfw-forward-default-closures:";

/// Transaction-plan precondition recording [`RECOVERY_SEMANTICS`].
pub(crate) const RECOVERY_SEMANTICS_PRECONDITION_PREFIX: &str = "manyfw-recovery-semantics:";
/// The one ownership domain this backend manages (`inet manyfw`). Keep the
/// established key: older records protect the same table.
pub(crate) const OWNERSHIP_DOMAIN: &str = "nft:inet:input";

/// True when `record` was created under this build's recovery semantics,
/// with typed operations throughout.
fn record_has_current_recovery_semantics(record: &TransactionRecord) -> bool {
    let marker = format!("{RECOVERY_SEMANTICS_PRECONDITION_PREFIX}{RECOVERY_SEMANTICS}");
    record.plan.preconditions.contains(&marker)
        && record
            .plan
            .operations
            .iter()
            .all(|operation| operation.planned_operation.is_some())
}

/// Where the owned table stands for `record`, judged from one listing.
///
/// `AtCheckpoint` and `AsApplied` are proven by exact comparison. Anything
/// else is `Changed` for a record of this build's format, and `Unsupported`
/// for one this build cannot reconstruct (created under other recovery
/// semantics, for example when FORWARD drops matched container addresses,
/// or without typed operations); the runner then needs an operator.
fn classify_owned_table(
    record: &TransactionRecord,
    current: Option<&OwnedTable>,
) -> TxResult<manyfw_core::transaction::OwnedRollbackState> {
    use manyfw_core::transaction::OwnedRollbackState;
    let checkpoint = record
        .checkpoint
        .as_ref()
        .ok_or(TransactionError::CorruptCheckpoint)?;
    let saved = checkpoint.owned_resources.get(&format!("inet {TABLE}"));
    let unproven = if record_has_current_recovery_semantics(record) {
        OwnedRollbackState::Changed
    } else {
        OwnedRollbackState::Unsupported
    };
    let current = match (current, saved) {
        (None, None) => return Ok(OwnedRollbackState::AtCheckpoint),
        (None, Some(_)) => return Ok(unproven),
        (Some(current), Some(saved)) if owned_table_json_equal(&current.canonical, saved)? => {
            return Ok(OwnedRollbackState::AtCheckpoint);
        }
        (Some(current), _) => current,
    };
    let Ok(listed) = serde_json::from_str::<serde_json::Value>(&current.canonical) else {
        return Ok(unproven);
    };
    Ok(
        if NftBackend::verify_interrupted_plan(&record.plan, &listed).is_ok() {
            OwnedRollbackState::AsApplied
        } else {
            unproven
        },
    )
}

/// The verified owned table inside a whole-ruleset listing, with the handle
/// that listing reports for it; `None` when the listing has no ManyFW table.
pub(crate) fn owned_table_in_ruleset(ruleset: &serde_json::Value) -> TxResult<Option<OwnedTable>> {
    let owned = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?
        .iter()
        .filter(|entry| is_owned_object(entry))
        .cloned()
        .collect::<Vec<_>>();
    if owned.is_empty() {
        return Ok(None);
    }
    inspect_owned_table_json(serde_json::json!({ "nftables": owned })).map(Some)
}

/// Starts a fingerprint: it is followed by the ruleset's fingerprint without
/// foreign set elements and the foreign objects that can only drop or reject
/// ([`restrict_only`]), `:`, and the one of the whole ruleset. A fingerprint
/// without it, which main and v0.5.0 wrote, is the whole ruleset's alone, in
/// their canonical form: it matches only where this one's is the same (no
/// quota), and is otherwise a change.
const RESTRICT_FINGERPRINT: &str = "restrict-v1:";

/// The checkpoint entry of the foreign objects alone, without what another
/// manager may move while a change is applied.
const FOREIGN_RESIDUAL: &str = "foreign-residual-v1:";

/// The checkpoint entry of the foreign objects alone, all of them.
const FOREIGN_WHOLE: &str = "foreign-ruleset-v1:";

fn canonical_digest(value: &serde_json::Value) -> TxResult<String> {
    serde_json::to_string(value)
        .map(|serialized| fingerprint(&serialized))
        .map_err(|error| backend_error(&format!("cannot canonicalize nftables state: {error}")))
}

/// The ruleset with counters, handles, and the countdowns of timed elements
/// removed and independent objects in a stable order.
fn canonical_ruleset(ruleset: &serde_json::Value) -> serde_json::Value {
    let mut normalized = ruleset.clone();
    strip_volatile_counters(&mut normalized);
    normalize_ruleset_object_order(&mut normalized);
    normalized
}

/// The digest of a canonical ruleset without what another manager changes
/// while it runs to block more: the elements of its sets and the objects that
/// can only drop or reject (a fail2ban ban).
fn residual_digest(mut canonical: serde_json::Value) -> TxResult<String> {
    strip_foreign_set_elements(&mut canonical);
    restrict_only::strip_restrict_only(&mut canonical);
    normalize_ruleset_object_order(&mut canonical);
    canonical_digest(&canonical)
}

/// The fingerprint Apply binds a transaction to: [`residual_digest`] beside
/// the whole canonical ruleset's.
fn ruleset_fingerprint(ruleset: &serde_json::Value) -> TxResult<String> {
    let normalized = canonical_ruleset(ruleset);
    let whole = canonical_digest(&normalized)?;
    Ok(format!(
        "{RESTRICT_FINGERPRINT}{}:{whole}",
        residual_digest(normalized)?
    ))
}

/// Removes the elements of every foreign set, never of a map, and never a
/// set's declaration.
fn strip_foreign_set_elements(ruleset: &mut serde_json::Value) {
    let Some(entries) = ruleset
        .get_mut("nftables")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for entry in entries {
        if is_owned_object(entry) {
            continue;
        }
        if let Some(set) = entry
            .get_mut("set")
            .and_then(serde_json::Value::as_object_mut)
        {
            set.remove("elem");
            set.remove("count");
        }
    }
}

/// The residual, `None` for a fingerprint of the whole ruleset only (nothing
/// may move), and the fingerprint of the whole ruleset.
fn fingerprint_parts(fingerprint: &str) -> (Option<&str>, &str) {
    match fingerprint
        .strip_prefix(RESTRICT_FINGERPRINT)
        .and_then(|rest| rest.split_once(':'))
    {
        Some((residual, whole)) => (Some(residual), whole),
        None => (None, fingerprint),
    }
}

/// Whether `current` is the ruleset `expected` names. An `expected` of the
/// earlier format names the whole ruleset.
fn state_is(current: &str, expected: &str) -> bool {
    if current == expected {
        return true;
    }
    let (now, whole) = fingerprint_parts(current);
    let (then, expected_whole) = fingerprint_parts(expected);
    now.is_some() && then.is_none() && whole == expected_whole
}

/// Refuses unless the ruleset fingerprinted `current` is the `expected` one,
/// or differs from it only in what may move and `readmits` admits it again.
fn still_bound(
    current: &str,
    expected: &str,
    readmits: impl FnOnce() -> TxResult<bool>,
) -> TxResult<()> {
    if state_is(current, expected) {
        return Ok(());
    }
    // `current` itself must be that state but for what may move: `readmits`
    // judges a later listing.
    if fingerprint_parts(current).0 != fingerprint_parts(expected).0 {
        return Err(TransactionError::OwnershipChanged);
    }
    match readmits() {
        Ok(true) => Ok(()),
        Ok(false) => Err(TransactionError::OwnershipChanged),
        Err(error) => Err(backend_error(&format!("{NOT_READMITTED}{error}"))),
    }
}

/// Whether `captured` differs from the `expected` ruleset only in what its
/// residual leaves out and `admit` accepts that same capture.
fn readmitted(
    expected: &str,
    captured: &manyfw_linux::CapturedFirewall,
    admit: impl FnOnce(&manyfw_linux::CapturedFirewall) -> TxResult<()>,
) -> TxResult<bool> {
    let Some(residual) = fingerprint_parts(expected).0 else {
        return Ok(false);
    };
    let current = ruleset_fingerprint(&captured.listing().map_err(capture_error)?)?;
    if fingerprint_parts(&current).0 != Some(residual) {
        return Ok(false);
    }
    admit(captured)?;
    Ok(true)
}

/// The checkpoint entries of the foreign part of `ruleset`: ManyFW's table is
/// left out before anything is compared, so that its own batch moves neither.
fn foreign_entries(ruleset: &serde_json::Value) -> TxResult<[String; 2]> {
    let mut foreign = ruleset.clone();
    foreign["nftables"]
        .as_array_mut()
        .ok_or(TransactionError::OwnershipChanged)?
        .retain(|entry| !is_owned_object(entry));
    Ok([
        format!("{FOREIGN_WHOLE}{}", foreign_ruleset_fingerprint(ruleset)?),
        format!(
            "{FOREIGN_RESIDUAL}{}",
            residual_digest(canonical_ruleset(&foreign))?
        ),
    ])
}

/// What other managers' rules did between the checkpoint's listing, which was
/// compared with the plan's state, and `after`, the listing the post-Apply
/// fingerprint is taken of. Without this, what moved in between would become
/// what `confirm` expects with nothing having judged it.
fn foreign_since_checkpoint(
    recorded: &BTreeSet<String>,
    after: &serde_json::Value,
    admit: impl FnOnce() -> TxResult<bool>,
) -> TxResult<ForeignMove> {
    let [whole, residual] = foreign_entries(after)?;
    if recorded.contains(&whole) {
        return Ok(ForeignMove::Unchanged);
    }
    if !recorded.contains(&residual) {
        return Ok(ForeignMove::Changed(None));
    }
    Ok(match admit() {
        Ok(true) => ForeignMove::Readmitted,
        Ok(false) => ForeignMove::Changed(None),
        Err(error) => ForeignMove::Changed(Some(error.to_string())),
    })
}

/// The checkpoint of `plan` over the listing `ruleset`, refused unless that
/// listing is the plan's state but for what may move ([`still_bound`]).
fn bound_checkpoint(
    plan: &TransactionPlan,
    owned_resources: BTreeMap<String, String>,
    ruleset: &serde_json::Value,
    document: impl FnOnce() -> TxResult<String>,
    readmits: impl FnOnce() -> TxResult<bool>,
) -> TxResult<Checkpoint> {
    still_bound(
        &ruleset_fingerprint(ruleset)?,
        &plan.ownership_fingerprint,
        readmits,
    )?;
    // The checkpoint is bound to the state the plan was: what may move did,
    // and was admitted again.
    let owner_fingerprint = plan.ownership_fingerprint.clone();
    let mut foreign_resources = BTreeSet::from(foreign_entries(ruleset)?);
    foreign_resources.insert(format!("ruleset-fingerprint:{owner_fingerprint}"));
    foreign_resources.insert(format!("change-artifact-v1:{}", fingerprint(&document()?)));
    Ok(Checkpoint::new(
        owned_resources,
        foreign_resources,
        owner_fingerprint,
    ))
}

/// The whole-ruleset fallback: from one listing, refuse unless its
/// fingerprint is the `expected` post-Apply one, then restore the checkpoint
/// by deleting the owned table's handle in that same listing.
fn fingerprint_guarded_rollback(
    expected: &str,
    checkpoint: &Checkpoint,
    list_ruleset: impl FnOnce() -> TxResult<serde_json::Value>,
    submit: impl FnOnce(&str) -> TxResult<()>,
) -> TxResult<()> {
    let ruleset = list_ruleset()?;
    if !state_is(&ruleset_fingerprint(&ruleset)?, expected) {
        return Err(TransactionError::OwnershipChanged);
    }
    match rollback_document(owned_table_in_ruleset(&ruleset)?.as_ref(), checkpoint)? {
        Some(document) => submit(&document),
        None => Ok(()),
    }
}

/// The owned-scope rollback batch, built only from a listing that itself
/// proves the table is exactly what `record` applied; it deletes that
/// listing's verified handle.
fn as_applied_rollback_document(
    record: &TransactionRecord,
    current: Option<&OwnedTable>,
    checkpoint: &Checkpoint,
) -> TxResult<String> {
    if classify_owned_table(record, current)?
        != manyfw_core::transaction::OwnedRollbackState::AsApplied
    {
        return Err(TransactionError::OwnershipChanged);
    }
    rollback_document(current, checkpoint)?.ok_or(TransactionError::OwnershipChanged)
}

/// FORWARD drops do not protect packets that leave the stack before the
/// forward hook. Refuse live netdev-family base chains (ingress/egress can
/// redirect or forward packets around FORWARD) and base chains on hooks this
/// adapter has no reviewed semantics for. Not used by recovery paths.
fn refuse_forward_bypass_chains(
    plan: &TransactionPlan,
    ruleset: &serde_json::Value,
) -> TxResult<()> {
    if !plan_has_forward_rules(plan) {
        return Ok(());
    }
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?;
    for chain in entries.iter().filter_map(|entry| entry.get("chain")) {
        let Some(hook) = chain.get("hook") else {
            continue;
        };
        if chain["family"] == "netdev" {
            return Err(backend_error(
                "unsupported netdev base chain may bypass the FORWARD hook; FORWARD Apply refused",
            ));
        }
        if !matches!(
            hook.as_str(),
            Some("prerouting" | "input" | "forward" | "output" | "postrouting")
        ) {
            return Err(backend_error(
                "unsupported base chain on an unknown hook may bypass the FORWARD hook; FORWARD Apply refused",
            ));
        }
    }
    // A foreign rule can also carry published traffic past ManyFW's forward
    // chain: `tproxy` delivers it to a local socket (the proxy's own
    // connection then leaves through OUTPUT), and `queue` hands the verdict
    // to a user-space program. Where such a rule sits is not analysed; any
    // one of them refuses a FORWARD plan.
    for rule in entries.iter().filter_map(|entry| entry.get("rule")) {
        if rule["family"] == "inet" && rule["table"] == TABLE {
            continue;
        }
        if let Some(statement) = forward_diverting_statement(rule) {
            return Err(backend_error(&format!(
                "foreign rule in table {} chain {} uses {statement}, which may divert traffic past the FORWARD drop; FORWARD Apply refused",
                rule["table"].as_str().unwrap_or("unknown"),
                rule["chain"].as_str().unwrap_or("unknown"),
            )));
        }
    }
    Ok(())
}

/// The iptables-legacy counterpart of the diversion refusal above: a
/// readable legacy rule with a `TPROXY`, `NFQUEUE`, or `QUEUE` target refuses
/// a plan with FORWARD drops. Unreadable legacy state already refuses Apply.
fn refuse_legacy_forward_diversion(
    plan: &TransactionPlan,
    legacy: &manyfw_linux::LegacyFirewallObservation,
) -> TxResult<()> {
    if !plan_has_forward_rules(plan) {
        return Ok(());
    }
    match legacy.diverting_targets.first() {
        Some(rule) => Err(backend_error(&format!(
            "foreign rule {rule} may divert traffic past the FORWARD drop; FORWARD Apply refused"
        ))),
        None => Ok(()),
    }
}

/// The statement in `value`, searched at any depth, that can take a packet
/// away from the forward hook: native `tproxy`/`queue`, or their xtables
/// targets as listed for iptables-nft rules.
fn forward_diverting_statement(value: &serde_json::Value) -> Option<&'static str> {
    match value {
        serde_json::Value::Object(map) => map.iter().find_map(|(key, nested)| match key.as_str() {
            "tproxy" => Some("tproxy"),
            "queue" => Some("queue"),
            "xt" => match nested.get("name").and_then(serde_json::Value::as_str) {
                Some("TPROXY") => Some("the TPROXY target"),
                Some("NFQUEUE") => Some("the NFQUEUE target"),
                _ => None,
            },
            _ => forward_diverting_statement(nested),
        }),
        serde_json::Value::Array(items) => items.iter().find_map(forward_diverting_statement),
        _ => None,
    }
}

impl NftBackend {
    pub(crate) fn prepare_recovery_storage() -> TxResult<()> {
        Self::prepare_recovery_storage_at(std::path::Path::new(STORE), 0)
    }

    fn prepare_recovery_storage_at(root: &std::path::Path, expected_uid: u32) -> TxResult<()> {
        std::fs::create_dir_all(root)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        secure_directory_owned_by(root, expected_uid)?;
        let arm_dir = root.join("arm");
        std::fs::create_dir_all(&arm_dir)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        secure_directory_owned_by(&arm_dir, expected_uid)?;
        let transaction_dir = root.join("transactions");
        std::fs::create_dir_all(&transaction_dir)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        secure_directory_owned_by(&transaction_dir, expected_uid)
    }

    fn verify_recovery_arm_directory() -> TxResult<()> {
        let arm_dir = std::path::Path::new(STORE).join("arm");
        let store = FileStore::new(std::path::Path::new(STORE).join("transactions"));
        let records = store.list()?;
        verify_recovery_arms(&arm_dir, &records)
    }
}

/// Refuses orphaned, malformed, unsafe, or mismatched recovery arms. Reads only.
fn verify_recovery_arms(arm_dir: &std::path::Path, records: &[TransactionRecord]) -> TxResult<()> {
    check_recovery_arms(arm_dir, records, None)
}

/// The boot restore's check: the same, except that a malformed or mismatched
/// leftover of a finished transaction, which nothing will act on, is returned
/// as a warning. Orphaned arms and unfinished records still refuse.
fn verify_recovery_arms_except_finished(
    arm_dir: &std::path::Path,
    records: &[TransactionRecord],
) -> TxResult<Vec<String>> {
    let mut warnings = Vec::new();
    check_recovery_arms(arm_dir, records, Some(&mut warnings))?;
    Ok(warnings)
}

fn check_recovery_arms(
    arm_dir: &std::path::Path,
    records: &[TransactionRecord],
    mut finished: Option<&mut Vec<String>>,
) -> TxResult<()> {
    for entry in
        std::fs::read_dir(arm_dir).map_err(|error| TransactionError::Store(error.to_string()))?
    {
        let path = entry
            .map_err(|error| TransactionError::Store(error.to_string()))?
            .path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
            return Err(TransactionError::Store(
                "critical recovery arm has an invalid filename".into(),
            ));
        };
        if recovery_arm_path(arm_dir, id).as_deref() != Some(path.as_path()) {
            return Err(TransactionError::Store(
                "critical recovery arm has an unsafe transaction identity".into(),
            ));
        }
        let refuse = |problem: &str| {
            TransactionError::Store(format!(
                "critical {problem} recovery arm blocks new firewall transactions ({})",
                path.display()
            ))
        };
        let record = records
            .iter()
            .find(|record| record.plan.transaction_id == id)
            .ok_or_else(|| refuse("orphaned"))?;
        // A file that cannot be read cannot be judged, whatever its transaction.
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            // Removed since it was listed.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(TransactionError::Store(format!(
                    "cannot read recovery arm ({}): {error}",
                    path.display()
                )));
            }
        };
        let checked = serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|_| refuse("malformed"))
            .and_then(|request| {
                if recovery_arm_matches_record(&request, record) {
                    Ok(())
                } else {
                    Err(refuse("mismatched"))
                }
            });
        if let Err(error) = checked {
            match finished.as_deref_mut() {
                Some(warnings) if !boot_restore::is_pending(record) => warnings.push(format!(
                    "ignored the leftover recovery arm of finished transaction {id}: {error}"
                )),
                _ => return Err(error),
            }
        }
    }
    Ok(())
}

impl NftBackend {
    /// Read-only admission of the persisted artifact for `apply_record`:
    /// full plan admission against live state, checkpoint binding, and an
    /// exact match with the artifact recomputed now.
    fn admit_persisted_artifact<'a>(
        &self,
        record: &TransactionRecord,
        artifact: Option<&'a ChangeArtifact>,
    ) -> TxResult<&'a ChangeArtifact> {
        // One full admission inside the deadline window (it stays before the
        // first change); the artifact is then rebuilt for comparison without
        // admitting the plan a second time.
        self.validate_plan(&record.plan)?;
        let artifact = artifact
            .ok_or_else(|| backend_error("transaction has no persisted nftables artifact"))?;
        let checkpoint = record
            .checkpoint
            .as_ref()
            .ok_or(TransactionError::CorruptCheckpoint)?;
        verify_change_artifact_binding(checkpoint, &record.plan, artifact)?;
        if artifact.format != "nftables-json" || artifact.version != 1 {
            return Err(backend_error("unsupported nftables change artifact"));
        }
        if self.change_artifact_after_admission(&record.plan)? != *artifact {
            return Err(TransactionError::OwnershipChanged);
        }
        Ok(artifact)
    }

    /// Gate for commands that can change the firewall on request (Apply and
    /// confirm, plus the read-only `apply --dry-run` that mirrors them): root,
    /// a root-owned executable others cannot replace, a working nft, and an
    /// enabled and active recovery supervisor. There is no environment
    /// restriction: the opt-in is `--experimental` where a command has it.
    pub(crate) fn require_apply_ready() -> TxResult<()> {
        Self::require_root()?;
        require_trusted_executable()?;
        Self::require_ready()?;
        if !recovery_supervisor_ready() {
            return Err(backend_error(RECOVERY_SUPERVISOR_REQUIRED));
        }
        Ok(())
    }

    /// ManyFW never elevates itself. A missing privilege is reported first,
    /// with the way to obtain it, before any other refusal.
    fn require_root() -> TxResult<()> {
        // SAFETY: geteuid reads the calling process' effective UID.
        if unsafe { libc::geteuid() } != 0 {
            return Err(backend_error(ROOT_REQUIRED));
        }
        Ok(())
    }

    /// Root, without the nft readiness check. The recovery worker starts with
    /// this alone, so it can still expire waiters that never mutated while its
    /// nft does not run; every path that reads or writes nftables state checks
    /// nft on its own.
    pub(crate) fn require_privileged() -> TxResult<()> {
        Self::require_root()
    }

    /// Gate shared with recovery and read-only inspection: root and a working
    /// nft. It deliberately does not check the executable's ownership:
    /// recovery must stay available, so those commands only warn
    /// (`warn_if_untrusted_executable`).
    pub(crate) fn require_ready() -> TxResult<()> {
        Self::require_privileged()?;
        if let Err(reason) = nft_runtime_ready() {
            return Err(backend_error(&reason));
        }
        Ok(())
    }

    fn ruleset(&self) -> TxResult<serde_json::Value> {
        let output = Command::new("nft")
            .args(["--json", "list", "ruleset"])
            .output()
            .map_err(|error| backend_error(&format!("cannot inspect nftables: {error}")))?;
        if !output.status.success() {
            return Err(backend_error("nftables ruleset inspection failed"));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|_| backend_error("nftables returned invalid JSON state"))
    }

    fn owned_table(&self) -> TxResult<Option<String>> {
        Ok(self.inspect_owned_table()?.map(|table| table.canonical))
    }

    /// Lists and verifies the marked ManyFW table, retaining the kernel handle
    /// of that exact verified table so destructive commands address it by
    /// identity rather than by a name another manager could reuse.
    fn inspect_owned_table(&self) -> TxResult<Option<OwnedTable>> {
        let output = Command::new("nft")
            .args(["--json", "list", "table", "inet", TABLE])
            .output()
            .map_err(|error| backend_error(&format!("cannot inspect ManyFW table: {error}")))?;
        if !output.status.success() {
            let ruleset = self.ruleset()?;
            let table_exists = ruleset["nftables"].as_array().is_some_and(|objects| {
                objects.iter().any(|entry| {
                    entry
                        .get("table")
                        .is_some_and(|table| table["family"] == "inet" && table["name"] == TABLE)
                })
            });
            if !table_exists {
                return Ok(None);
            }
            return Err(backend_error("ManyFW table inspection failed"));
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| backend_error("invalid ManyFW table JSON"))?;
        inspect_owned_table_json(value).map(Some)
    }

    /// The live ManyFW table listing as nft prints it, elements of the owned
    /// `docker:` source sets included, after the ownership check; `None`
    /// when the table does not exist (#65 stage 5: docker-sync and
    /// forward-check read the elements).
    pub(crate) fn owned_listing(&self) -> TxResult<Option<serde_json::Value>> {
        if self.inspect_owned_table()?.is_none() {
            return Ok(None);
        }
        let output = Command::new("nft")
            .args(["--json", "list", "table", "inet", TABLE])
            .output()
            .map_err(|error| backend_error(&format!("cannot inspect ManyFW table: {error}")))?;
        if !output.status.success() {
            return Err(backend_error("ManyFW table inspection failed"));
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| backend_error("invalid ManyFW table JSON"))?;
        verify_owned_table_json(&value)?;
        Ok(Some(value))
    }

    /// Read-only digest of the live ManyFW-owned table used to bind a bundle
    /// to the owned state it was reviewed against.
    pub(crate) fn live_owned_state_binding(&self) -> TxResult<String> {
        let table = self.owned_table().map_err(|error| {
            // Listing `inet manyfw` normally needs root; say how to get it.
            // SAFETY: geteuid reads the calling process' effective UID.
            match error {
                TransactionError::Backend(reason) if unsafe { libc::geteuid() } != 0 => {
                    backend_error(&format!("{reason}; {ROOT_REQUIRED}"))
                }
                error => error,
            }
        })?;
        owned_state_binding(table.as_deref())
    }

    /// Confirms the live ManyFW table holds exactly the plan's owned rules.
    fn verify_owned_rules(&self, plan: &TransactionPlan) -> TxResult<()> {
        self.owned_table()?
            .ok_or_else(|| backend_error("ManyFW table missing after apply"))?;
        let output = Command::new("nft")
            .args(["--json", "list", "table", "inet", TABLE])
            .output()
            .map_err(|error| backend_error(&format!("cannot verify applied table: {error}")))?;
        if !output.status.success() {
            return Err(backend_error("cannot verify applied ManyFW table"));
        }
        let state: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| backend_error("invalid ManyFW table JSON after apply"))?;
        let actual = state["nftables"]
            .as_array()
            .ok_or_else(|| backend_error("ManyFW JSON lacks nftables objects"))?
            .iter()
            .filter_map(|object| object.get("rule"))
            .map(|rule| rule["comment"].as_str().unwrap_or_default().to_owned())
            .collect::<BTreeSet<_>>();
        let expected = expected_owned_comments(plan);
        if actual != expected {
            return Err(backend_error(
                "applied ManyFW rules differ from the reviewed plan",
            ));
        }
        Self::verify_interrupted_plan(plan, &state)?;
        Ok(())
    }

    /// Current foreign nftables and readable iptables-legacy rules, in the
    /// same normalized form the planner observes (ManyFW's table excluded).
    pub(crate) fn live_foreign_rules(
        &self,
    ) -> TxResult<Vec<manyfw_core::backend::ObservedFirewallRule>> {
        let ruleset = self.ruleset()?;
        let serialized = serde_json::to_vec(&ruleset)
            .map_err(|_| backend_error("cannot encode observed nftables state"))?;
        let mut rules = manyfw_linux::parse_nft_rule_observations(&serialized)
            .ok_or_else(|| backend_error("cannot analyze current nftables rule state"))?;
        let legacy = manyfw_linux::observe_legacy_firewall();
        if !legacy.limitations.is_empty() {
            return Err(backend_error("legacy firewall state is unknown"));
        }
        rules.extend(legacy.rules);
        Ok(rules)
    }

    /// Full admission check for new mutations: structure, ownership, and
    /// foreign-conflict analysis (including iptables-legacy state).
    fn validate_plan(&self, plan: &TransactionPlan) -> TxResult<()> {
        self.validate_captured(plan, &Self::capture_admission(plan)?)
    }

    /// One consistent capture (#65 stage-2 re-audit): the structure, the
    /// conflict analysis, and the DNAT identities read the same listing and
    /// the dumps that correlate with it. The NAT dumps are read only for
    /// plans with a v2 allow to a published service.
    fn capture_admission(plan: &TransactionPlan) -> TxResult<manyfw_linux::CapturedFirewall> {
        let typed = plan
            .operations
            .iter()
            .filter_map(|operation| operation.planned_operation.clone())
            .collect::<Vec<_>>();
        capture(manyfw_linux::CaptureScope {
            nat: !allow_nat_mappings(&typed).is_empty() || reads_published_dnats(&typed),
            observation: false,
        })
    }

    /// The admission [`Self::validate_plan`] makes of one capture.
    fn validate_captured(
        &self,
        plan: &TransactionPlan,
        captured: &manyfw_linux::CapturedFirewall,
    ) -> TxResult<()> {
        let typed = plan
            .operations
            .iter()
            .filter_map(|operation| operation.planned_operation.clone())
            .collect::<Vec<_>>();
        let allow_mappings = allow_nat_mappings(&typed);
        let ruleset = captured.listing().map_err(capture_error)?;
        let planned_operations = validate_plan_structure_against(
            plan,
            &ruleset,
            owned_table_in_ruleset(&ruleset)?.is_some(),
        )?;
        // New Apply admission only, never recovery (see the function). A hook
        // the plan relies on as bare must still be bare by the planner's own
        // predicate on this capture: the nft listing AND iptables-legacy.
        let legacy = captured.legacy();
        let dumps = captured.dumps();
        let mut structured = manyfw_linux::nft_foreign_ruleset(&ruleset, &dumps);
        structured.chains.extend(legacy.chains.iter().cloned());
        let legacy_readable = legacy.limitations.is_empty();
        let live_bare = |hook| {
            manyfw_linux::live_hook_without_foreign_chains(
                &ruleset,
                &structured,
                legacy_readable,
                hook,
            )
        };
        layout_v2::require_live_output_hook(plan, &ruleset, &live_bare)?;
        layout_v2::require_live_nat_hooks(plan, &ruleset, &live_bare)?;
        // The translations' targets on live state (#65 stage 4): where each
        // dnat target is delivered, forwarding for forwarded ones, and no
        // Docker container address. Read only for plans with a dnat.
        if planned_operations.iter().any(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureTranslation {
                    action: manyfw_core::NatAction::Dnat,
                    ..
                }
            )
        }) {
            refuse_stale_translations(
                &planned_operations,
                &manyfw_linux::local_delivery(),
                &manyfw_linux::forwarding(),
            )?;
        }
        // Every dstnat, a redirect-only plan included (#65 stage-4 audit,
        // M2 and L1): the planner's Docker rule on live Docker and links,
        // and the planned local addresses the derived accepts name (H2).
        if planned_operations.iter().any(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureTranslation {
                    chain: manyfw_core::NatChain::Dstnat,
                    ..
                }
            )
        }) {
            let links = manyfw_linux::link_dumps();
            refuse_docker_translations(
                &planned_operations,
                &discover_live_docker(),
                links
                    .as_ref()
                    .ok()
                    .map(|(interfaces, _)| interfaces.as_slice()),
            )?;
            refuse_stale_nat_addresses(
                &planned_operations,
                links.as_ref().map(|(_, addresses)| addresses.as_slice()),
            )?;
        }
        refuse_forward_bypass_chains(plan, &ruleset)?;
        refuse_legacy_forward_diversion(plan, &legacy)?;
        refuse_unordered_foreign_chains(plan, &ruleset, &dumps, &legacy)?;
        if layout_v2::is_v2_plan(plan) {
            refuse_stale_input_derivation(&planned_operations, &manyfw_linux::local_delivery())?;
        }
        // The DNAT rules the verifier proves in this same listing are the
        // only expected rewrites of the v2 allows to published services.
        let (mut verified_dnat, mut unverified) =
            verified_allow_dnat(&allow_mappings, |mapping| {
                manyfw_linux::verify_docker_nat_captured(mapping, captured)
            })?;
        let (published, missed) =
            verified_published_dnats(&planned_operations, captured, manyfw_linux::link_dumps)?;
        verified_dnat.extend(published);
        unverified.extend(missed);
        validate_foreign_rules_with_delivery(
            &ruleset,
            &planned_operations,
            &legacy,
            &dumps,
            Some(manyfw_linux::local_addresses()),
            Some(manyfw_linux::local_delivery()),
            &verified_dnat,
        )
        .map_err(|error| with_unverified_reasons(error, &unverified))
    }

    /// Structural and ownership checks only. Recovery paths use this: a
    /// checkpoint restore removes the plan's changes, so a foreign drop that
    /// appeared later (for example after reboot) or unreadable legacy state
    /// must not prevent returning ManyFW's table to its checkpoint.
    fn validate_plan_structure(
        &self,
        plan: &TransactionPlan,
    ) -> TxResult<(serde_json::Value, Vec<PlanOperation>)> {
        let ruleset = self.ruleset()?;
        let owned_present = self.owned_table()?.is_some();
        let planned_operations = validate_plan_structure_against(plan, &ruleset, owned_present)?;
        Ok((ruleset, planned_operations))
    }
}

/// The planner orders several foreign base chains on one hook by its
/// conflict analysis only when the ruleset is fully read (schema v2 plans;
/// see `ForeignRuleset::fully_read`). Apply repeats that completeness test
/// on the live listing: when it holds an unreadable statement, a hook with
/// more than one base chain (ManyFW's own included) is refused, as the
/// planner's priority gates refuse it.
fn refuse_unordered_foreign_chains(
    plan: &TransactionPlan,
    ruleset: &serde_json::Value,
    dumps: &manyfw_linux::IptablesNftDumps,
    legacy: &manyfw_linux::LegacyFirewallObservation,
) -> TxResult<()> {
    if !layout_v2::is_v2_plan(plan) {
        return Ok(());
    }
    let mut structured = manyfw_linux::nft_foreign_ruleset(ruleset, dumps);
    structured.chains.extend(legacy.chains.iter().cloned());
    if structured.fully_read() {
        return Ok(());
    }
    let mut chains_per_hook = BTreeMap::<String, usize>::new();
    for base in structured
        .chains
        .iter()
        .filter_map(|chain| chain.base.as_ref())
    {
        *chains_per_hook
            .entry(format!("{:?}", base.hook))
            .or_default() += 1;
    }
    *chains_per_hook.entry("Input".into()).or_default() += 1;
    if layout_v2::has_forward_chain(plan) {
        *chains_per_hook.entry("Forward".into()).or_default() += 1;
    }
    if layout_v2::has_output_chain(plan) {
        *chains_per_hook.entry("Output".into()).or_default() += 1;
    }
    if layout_v2::has_nat_chain(plan, manyfw_core::NatChain::Dstnat) {
        *chains_per_hook.entry("Prerouting".into()).or_default() += 1;
    }
    if layout_v2::has_nat_chain(plan, manyfw_core::NatChain::Srcnat) {
        *chains_per_hook.entry("Postrouting".into()).or_default() += 1;
    }
    let shared: Vec<String> = chains_per_hook
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(hook, count)| format!("{count} base chains on the {hook} hook"))
        .collect();
    if !shared.is_empty() {
        let mut unreadable = structured.unreadable_statements();
        unreadable.extend(structured.unanalysable.iter().cloned());
        return Err(backend_error(&format!(
            "the live ruleset holds statements this analysis cannot read ({}): that is why this plan is refused. Resolve them in their owning tool, then rediscover, re-plan, bind, and Apply. While any statement is unread, base chains that share a hook cannot be ordered, whichever chain it is in (here {})",
            unreadable.join("; "),
            shared.join(", ")
        )));
    }
    Ok(())
}

/// How many times a capture that found the ruleset changing under it is read
/// again before it is refused.
const CAPTURE_ATTEMPTS: usize = 3;

/// One consistent firewall capture, or a refusal saying why there is none.
/// A capture the ruleset changed under (another manager's write between the
/// two listings) is read again, [`CAPTURE_ATTEMPTS`] times in all; each
/// attempt is checked whole, so an inconsistent one is never used, and a
/// ruleset that keeps changing is refused with the last attempt's reason.
pub(crate) fn capture(
    scope: manyfw_linux::CaptureScope,
) -> TxResult<manyfw_linux::CapturedFirewall> {
    capture_with(scope, manyfw_linux::capture_firewall)
}

fn capture_with<T>(
    scope: manyfw_linux::CaptureScope,
    mut read: impl FnMut(
        manyfw_linux::CaptureScope,
    ) -> Result<T, manyfw_linux::FirewallObservationError>,
) -> TxResult<T> {
    let mut attempt = 1;
    loop {
        match read(scope) {
            Err(manyfw_linux::FirewallObservationError::Inconsistent { .. })
                if attempt < CAPTURE_ATTEMPTS =>
            {
                attempt += 1;
            }
            other => return other.map_err(capture_error),
        }
    }
}

fn capture_error(error: manyfw_linux::FirewallObservationError) -> TransactionError {
    backend_error(&format!(
        "the firewall state cannot be captured consistently: {error:?}"
    ))
}

/// Pure structural/ownership validation of a plan against an observed ruleset.
/// Deliberately excludes foreign-conflict analysis; see `validate_plan`.
fn validate_plan_structure_against(
    plan: &TransactionPlan,
    ruleset: &serde_json::Value,
    owned_present: bool,
) -> TxResult<Vec<PlanOperation>> {
    // A schema v2 plan (#65 stage 2) has its own layout and checks; every
    // other plan keeps the v1 checks below, every v1 refusal included.
    if layout_v2::is_v2_plan(plan) {
        return layout_v2::validate_structure(plan, ruleset, owned_present);
    }
    if plan.operations.is_empty() {
        return Err(backend_error("empty operation list"));
    }
    let has_own_input = compatible_input_hook(ruleset)?;
    let has_own_forward = compatible_forward_hook(ruleset)?;
    if (has_own_input || has_own_forward) && !owned_present {
        return Err(TransactionError::OwnershipChanged);
    }
    let mut defaults = BTreeMap::new();
    for operation in &plan.operations {
        let typed = operation
            .planned_operation
            .as_ref()
            .ok_or(TransactionError::OwnershipChanged)?;
        if operation.resource.is_empty() {
            return Err(TransactionError::OwnershipChanged);
        }
        reject_forward_allow(typed)?;
        match typed {
                PlanOperation::SetManagedDefault {
                    action,
                    path: manyfw_core::backend::PacketPath::Input,
                    family,
                    managed_resource: Some(resource),
                } if resource == &operation.resource
                    && matches!(action, Action::Allow | Action::Deny) =>
                {
                    if defaults.insert(*family, *action).is_some() {
                        return Err(backend_error("duplicate input default operation"));
                    }
                }
                PlanOperation::SetManagedDefault {
                    path: manyfw_core::backend::PacketPath::Forward,
                    ..
                } => {
                    return Err(backend_error(
                        "FORWARD default-drop policies are unsupported; use an explicit published-Docker drop rule",
                    ));
                }
                PlanOperation::EnsureRule {
                    source,
                    source_subnets,
                    destination,
                    path: manyfw_core::backend::PacketPath::Input,
                    family,
                    action,
                    protocol,
                    ports,
                    source_interfaces,
                    host_port,
                    container_port,
                    host_address,
                    requires_dnat_original_destination: false,
                    requires_conntrack: false,
                    publication: None,
                    container_targets,
                    managed_resource: Some(resource),
                    ..
                } if resource == &operation.resource
                    && matches!(source, Selector::Cidr(_) | Selector::Zone(_))
                    && (!source_subnets.is_empty() || !source_interfaces.is_empty())
                    && matches!(destination, Selector::Host(_))
                    && source_interfaces.iter().all(|interface| matches!(interface, manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name)))
                    && host_port.is_none()
                    && container_port.is_none()
                    && source_subnets.iter().all(|network| match family {
                        AddressFamily::Ipv4 => network.addr().is_ipv4(),
                        AddressFamily::Ipv6 => network.addr().is_ipv6(),
                    })
                    && host_address.as_ref().is_none_or(|address| match family {
                        AddressFamily::Ipv4 => address.is_ipv4(),
                        AddressFamily::Ipv6 => address.is_ipv6(),
                    })
                    && container_targets.is_empty()
                    && valid_protocol_ports(*protocol, ports, *family) =>
                {
                    let _ = action;
                }
                PlanOperation::EnsureRule {
                    source,
                    source_subnets,
                    destination,
                    path: manyfw_core::backend::PacketPath::Forward,
                    family,
                    action: Action::Deny,
                    protocol,
                    ports,
                    source_interfaces,
                    host_port: Some(host_port),
                    container_port: Some(container_port),
                    host_address,
                    requires_dnat_original_destination: false,
                    requires_conntrack: true,
                    publication: Some(manyfw_core::docker::PublicationMechanism::Nat),
                    container_targets,
                    managed_resource: Some(resource),
                    ..
                } if resource == &operation.resource
                    && matches!(source, Selector::Cidr(_) | Selector::Zone(_))
                    && (!source_subnets.is_empty() || !source_interfaces.is_empty())
                    && matches!(destination, Selector::Docker(_))
                    && matches!(protocol, Protocol::Tcp | Protocol::Udp)
                    && *host_port > 0
                    && *container_port > 0
                    && !container_targets.is_empty()
                    && container_targets.iter().all(|target| match family {
                        AddressFamily::Ipv4 => target.address.is_ipv4(),
                        AddressFamily::Ipv6 => target.address.is_ipv6(),
                    })
                    && source_interfaces.iter().all(|interface| matches!(interface, manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name)))
                    && source_subnets.iter().all(|network| match family {
                        AddressFamily::Ipv4 => network.addr().is_ipv4(),
                        AddressFamily::Ipv6 => network.addr().is_ipv6(),
                    })
                    && host_address.as_ref().is_none_or(|address| match family {
                        AddressFamily::Ipv4 => address.is_ipv4(),
                        AddressFamily::Ipv6 => address.is_ipv6(),
                    })
                    && valid_protocol_ports(*protocol, ports, *family) =>
                {}
                _ => return Err(backend_error("unsupported typed operation")),
            }
    }
    if defaults.is_empty() {
        return Err(backend_error("plan must define an explicit input default"));
    }
    let planned_operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    Ok(planned_operations)
}

impl NftBackend {
    pub(crate) fn transaction_fingerprint(&self) -> TxResult<String> {
        ruleset_fingerprint(&self.ruleset()?)
    }

    fn arm_recovery(
        &self,
        plan: &TransactionPlan,
        checkpoint: &Checkpoint,
        deadline: &manyfw_core::transaction::ConfirmationDeadline,
    ) -> TxResult<()> {
        Self::require_apply_ready()?;
        Self::prepare_recovery_storage()?;
        if !checkpoint.is_intact() {
            return Err(TransactionError::CorruptCheckpoint);
        }
        // Hash the running executable before writing the request, so the
        // acknowledgement wait below is not spent reading it.
        let identity = RecoveryIdentity::this_build()?;
        let request_dir = format!("{STORE}/arm");
        let request = serde_json::json!({
            "transaction_id": plan.transaction_id,
            "ownership_domain": plan.ownership_domain,
            "deadline_seconds": plan.deadline_seconds.clamp(1, 300),
            "deadline_wall": deadline.wall_clock_deadline_seconds,
            "checkpoint_digest": checkpoint.integrity,
            "boot_id": deadline.boot_id,
        });
        let path = format!("{request_dir}/{}.json", plan.transaction_id);
        write_atomic(
            &path,
            serde_json::to_vec(&request).map_err(|e| backend_error(&e.to_string()))?,
        )?;
        let ack = format!("{request_dir}/{}.armed", plan.transaction_id);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(5) {
            if std::path::Path::new(&ack).is_file() {
                let data = std::fs::read(&ack)
                    .map_err(|error| TransactionError::Store(error.to_string()))?;
                let value: serde_json::Value = serde_json::from_slice(&data)
                    .map_err(|_| backend_error("invalid recovery arm acknowledgement"))?;
                return check_recovery_acknowledgement(
                    &value, plan, checkpoint, &request, &identity,
                );
            }
            // The deadline already runs: poll finely, so the wait for the
            // acknowledgement adds little to the mutation window.
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(backend_error("recovery supervisor did not arm transaction"))
    }

    fn change_artifact_for(&self, plan: &TransactionPlan) -> TxResult<ChangeArtifact> {
        self.validate_plan(plan)?;
        self.change_artifact_after_admission(plan)
    }

    /// The artifact of a plan the caller has just admitted.
    fn change_artifact_after_admission(&self, plan: &TransactionPlan) -> TxResult<ChangeArtifact> {
        let replaced_owned_table = match self.inspect_owned_table()? {
            Some(table) => Some(table.handle.ok_or_else(|| {
                backend_error(
                    "verified ManyFW table has no kernel handle; refusing to replace inet manyfw by name",
                )
            })?),
            None => None,
        };
        Ok(ChangeArtifact {
            format: "nftables-json".into(),
            version: 1,
            document: build_apply_document(plan, replaced_owned_table)?,
        })
    }
}

/// [`validate_foreign_rules_with_delivery`] without the host's local
/// delivery (every destination possible), as the fixtures that predate it.
#[cfg(test)]
fn validate_foreign_rules_with(
    ruleset: &serde_json::Value,
    planned_operations: &[PlanOperation],
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local_sources: Option<manyfw_core::backend::LocalSources>,
    verified_dnat: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<()> {
    validate_foreign_rules_with_delivery(
        ruleset,
        planned_operations,
        legacy,
        dumps,
        local_sources,
        None,
        verified_dnat,
    )
}

#[cfg(test)]
fn validate_foreign_rules(
    ruleset: &serde_json::Value,
    planned_operations: &[PlanOperation],
    legacy: &manyfw_linux::LegacyFirewallObservation,
) -> TxResult<()> {
    validate_foreign_rules_with(
        ruleset,
        planned_operations,
        legacy,
        &manyfw_linux::IptablesNftDumps::default(),
        None,
        &[],
    )
}

/// The Docker DNAT mapping each schema v2 allow to a published service
/// matches, to verify and locate in the listing the analysis reads.
fn allow_nat_mappings(operations: &[PlanOperation]) -> Vec<manyfw_linux::DockerNatMapping> {
    operations.iter().filter_map(allow_nat_mapping).collect()
}

/// Whether `operations` admit connections Docker translates without naming
/// its containers: `host:published` or `docker:*`. Only then are Docker's
/// translations of published ports read for admission.
pub(crate) fn reads_published_dnats(operations: &[PlanOperation]) -> bool {
    operations.iter().any(|operation| {
        matches!(operation, PlanOperation::EnsureRule { source, destination, .. }
            if manyfw_core::is_host_published(destination)
                || manyfw_core::is_any_container(source))
    })
}

/// The Docker translations of published ports `captured` holds that an INPUT
/// allow of `operations` concerns, each verified as an allow's DNAT is, with
/// the bridge link that holds its target; and why any was not verified.
/// Docker is not asked: whoever reads Docker checks that the targets are
/// containers' (`published_target_refusal`). `links` is read only when there
/// is a translation to verify.
pub(crate) fn verified_published_dnats(
    operations: &[PlanOperation],
    captured: &manyfw_linux::CapturedFirewall,
    links: impl FnOnce() -> LiveLinks,
) -> TxResult<(Vec<manyfw_core::backend::VerifiedDnat>, Vec<String>)> {
    if !reads_published_dnats(operations) {
        return Ok((Vec::new(), Vec::new()));
    }
    verify_docker_dnat_candidates(
        captured,
        |mapping| {
            let Some(target) = mapping.targets.first() else {
                return false;
            };
            let family = if target.is_ipv4() {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            };
            let protocol = match mapping.protocol {
                manyfw_core::docker::TransportProtocol::Tcp => Protocol::Tcp,
                manyfw_core::docker::TransportProtocol::Udp => Protocol::Udp,
            };
            operations.iter().any(|operation| {
                matches!(operation, PlanOperation::EnsureRule {
                    action: Action::Allow,
                    path: manyfw_core::backend::PacketPath::Input,
                    destination: Selector::Host(_),
                    family: rule_family,
                    protocol: rule_protocol,
                    ports,
                    ..
                } if *rule_family == family
                    && *rule_protocol == protocol
                    && manyfw_core::backend::port_in(ports, mapping.host_port))
            })
        },
        links,
    )
}

/// Every destination NAT of Docker's shape in `captured` that `concerned`
/// selects, verified (see [`verified_published_dnats`]).
pub(crate) fn verify_docker_dnat_candidates(
    captured: &manyfw_linux::CapturedFirewall,
    concerned: impl Fn(&manyfw_linux::DockerNatMapping) -> bool,
    links: impl FnOnce() -> LiveLinks,
) -> TxResult<(Vec<manyfw_core::backend::VerifiedDnat>, Vec<String>)> {
    let failed = |error| {
        backend_error(&format!(
            "Docker's translations of published ports cannot be read: {error:?}"
        ))
    };
    let concerned = manyfw_linux::docker_dnat_candidates(captured)
        .map_err(failed)?
        .into_iter()
        // A publication on loopback only is excused nowhere and needs no
        // excuse: no `host:published` or `docker:*` rule matches a loopback
        // destination.
        .filter(|mapping| {
            !mapping
                .host_address
                .is_some_and(|address| address.is_loopback())
        })
        .filter(concerned)
        .collect::<Vec<_>>();
    if concerned.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let links = links();
    let bridge_of = |target: std::net::IpAddr| {
        let (interfaces, addresses) = links.as_ref().ok()?;
        interfaces
            .iter()
            .filter(|link| link.kind.as_deref() == Some("bridge"))
            .find(|link| {
                addresses.iter().any(|address| {
                    address.interface_index == Some(link.index)
                        && address.prefix_length.is_some_and(|length| {
                            ipnet::IpNet::new(address.address, length)
                                .is_ok_and(|network| network.contains(&target))
                        })
                })
            })
            .map(|link| link.name.clone())
    };
    let mut verified: Vec<manyfw_core::backend::VerifiedDnat> = Vec::new();
    let mut unverified = Vec::new();
    for mut mapping in concerned {
        // The one ingress Docker's rule may exclude though it could reach
        // the publication: the bridge that holds the target.
        let bridge = mapping.targets.first().copied().and_then(bridge_of);
        mapping.own_bridge.clone_from(&bridge);
        // One that cannot be verified, for whatever reason, is excused
        // nowhere: the analysis refuses what it may affect.
        match manyfw_linux::verify_docker_nat_captured(&mapping, captured) {
            Ok(Some(identities)) => {
                for mut identity in identities {
                    identity.bridge.clone_from(&bridge);
                    if !verified.contains(&identity) {
                        verified.push(identity);
                    }
                }
            }
            Ok(None) => unverified.push(format!(
                "{} {UNVERIFIED_NAT_SHAPE}",
                describe_nat_mapping(&mapping)
            )),
            Err(error) => unverified.push(format!(
                "{} could not be verified: {error:?}",
                describe_nat_mapping(&mapping)
            )),
        }
    }
    Ok((verified, unverified))
}

/// [`manyfw_core::backend::published_uplink_drift`] on the live routes; an
/// error when they cannot be read.
pub(crate) fn check_published_uplinks(
    operations: &[PlanOperation],
    routes: LiveRoutes<'_>,
) -> TxResult<Option<String>> {
    let default_routes = routes()
        .and_then(|routes| manyfw_core::backend::default_route_interfaces(&routes))
        .map_err(|reason| {
            backend_error(&format!(
                "whether a host:published source's interface is now an uplink cannot be told: {reason}"
            ))
        })?;
    Ok(manyfw_core::backend::published_uplink_drift(
        operations,
        &default_routes,
    ))
}

/// Why who serves a `host:published` port is not a container now: `Some` is
/// drift (Apply refuses it), an error that it cannot be told. A port nothing
/// publishes, and a container that is new, moved, or gone, are not.
pub(crate) fn published_target_drift(
    operations: &[PlanOperation],
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    captured: &manyfw_linux::CapturedFirewall,
    links: impl FnOnce() -> LiveLinks,
) -> TxResult<Option<String>> {
    if !manyfw_core::backend::has_published_operations(operations) {
        return Ok(None);
    }
    let (verified, _) = verified_published_dnats(operations, captured, links)?;
    if !verified.is_empty()
        && docker.completeness != manyfw_core::docker::Completeness::Complete
        && !docker_observed_completely(docker, false)
    {
        return Err(backend_error(
            "live Docker observation is incomplete, so it cannot be shown that the published ports are served by containers",
        ));
    }
    Ok(manyfw_core::backend::published_target_refusal(
        operations, &verified, docker,
    ))
}

/// The DNAT mapping of one FORWARD operation to a published Docker service
/// whose action is `action` (Apply's own derivation, shared with the product
/// observation, which verifies the same mapping before it plans).
fn docker_nat_mapping(
    operation: &PlanOperation,
    action: Action,
) -> Option<manyfw_linux::DockerNatMapping> {
    match operation {
        PlanOperation::EnsureRule {
            path: manyfw_core::backend::PacketPath::Forward,
            destination: Selector::Docker(_),
            action: operation_action,
            publication: Some(manyfw_core::docker::PublicationMechanism::Nat),
            protocol,
            host_port: Some(host_port),
            container_port: Some(container_port),
            host_address,
            source_subnets,
            container_targets,
            destination_interfaces,
            ..
        } if *operation_action == action => Some(manyfw_linux::DockerNatMapping {
            host_address: (**host_address).filter(|address| !address.is_unspecified()),
            host_port: *host_port,
            protocol: match protocol {
                Protocol::Udp => manyfw_core::docker::TransportProtocol::Udp,
                _ => manyfw_core::docker::TransportProtocol::Tcp,
            },
            container_port: *container_port,
            source_subnets: (**source_subnets).clone(),
            targets: container_targets
                .iter()
                .map(|target| target.address)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            // An allow's bridge, which Docker's DNAT may exclude; a drop
            // names none.
            own_bridge: match (action, destination_interfaces.as_slice()) {
                (Action::Allow, [manyfw_core::InterfaceSelector::Exact(bridge)]) => {
                    Some(bridge.clone())
                }
                _ => None,
            },
            link_local_to_input: false,
        }),
        _ => None,
    }
}

/// The mapping of a schema v2 allow to a published service.
pub(crate) fn allow_nat_mapping(
    operation: &PlanOperation,
) -> Option<manyfw_linux::DockerNatMapping> {
    docker_nat_mapping(operation, Action::Allow)
}

/// The mapping of a (v1 or v2) FORWARD drop of a published service.
pub(crate) fn drop_nat_mapping(
    operation: &PlanOperation,
) -> Option<manyfw_linux::DockerNatMapping> {
    docker_nat_mapping(operation, Action::Deny)
}

/// The publication a mapping names, for a refusal or a reason.
pub(crate) fn describe_nat_mapping(mapping: &manyfw_linux::DockerNatMapping) -> String {
    format!(
        "the DNAT of {} port {}{} to {} port {}",
        match mapping.protocol {
            manyfw_core::docker::TransportProtocol::Tcp => "tcp",
            manyfw_core::docker::TransportProtocol::Udp => "udp",
        },
        mapping.host_port,
        mapping
            .host_address
            .map_or_else(String::new, |address| format!(" on {address}")),
        mapping
            .targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        mapping.container_port
    )
}

/// What an unverified mapping lacks, for a refusal or a reason.
pub(crate) const UNVERIFIED_NAT_SHAPE: &str = "is not verified in the live listing (no rule of Docker's shape, with its ingress and local-destination proofs, was found for it)";

/// Schema v2 `cidr:`/`zone:` destinations are planned on INPUT too unless
/// they provably cannot be delivered locally (#65 stage-2 audit). Apply
/// repeats that derivation on live routes: a FORWARD operation whose
/// destination the live routes may deliver here, without the INPUT
/// operation for the same rule, family, and destination, is a stale plan.
fn refuse_stale_input_derivation(
    operations: &[PlanOperation],
    live_delivery: &manyfw_core::backend::LocalSources,
) -> TxResult<()> {
    use manyfw_core::backend::PacketPath;
    for operation in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            path: PacketPath::Forward,
            family,
            destination_subnets,
            ..
        } = operation
        else {
            continue;
        };
        if destination_subnets.is_empty()
            || !manyfw_core::backend::destination_needs_input(
                destination_subnets,
                *family,
                live_delivery,
            )
        {
            continue;
        }
        let planned_on_input = operations.iter().any(|other| {
            matches!(
                other,
                PlanOperation::EnsureRule {
                    rule_id: other_id,
                    path: PacketPath::Input,
                    family: other_family,
                    destination_subnets: other_subnets,
                    ..
                } if other_id == rule_id && other_family == family && other_subnets == destination_subnets
            )
        });
        if !planned_on_input {
            return Err(backend_error(&format!(
                "rule {rule_id}: the live routes may deliver its {family:?} destination to this host, but the plan has no INPUT operation for it (the plan is stale); rediscover, re-plan, bind, and Apply"
            )));
        }
    }
    Ok(())
}

/// A plan's dnat targets on live state (#65 stage 4, ADR-0007 4.7): the
/// derived accept of each is where the live routes deliver its target
/// (INPUT for a local target, FORWARD otherwise), a forwarded one needs
/// IPv4 forwarding on (ManyFW never changes sysctls), and an unknown
/// delivery refuses. A plan that no longer matches is stale.
fn refuse_stale_translations(
    operations: &[PlanOperation],
    live_delivery: &manyfw_core::backend::LocalSources,
    forwarding: &manyfw_core::host::ForwardingObservation,
) -> TxResult<()> {
    use manyfw_core::backend::PacketPath;
    for operation in operations {
        let PlanOperation::EnsureTranslation {
            nat_id,
            action: manyfw_core::NatAction::Dnat,
            to_address: Some(address),
            ..
        } = operation
        else {
            continue;
        };
        let target = std::net::IpAddr::V4(*address);
        let local = match live_delivery.of(AddressFamily::Ipv4) {
            Ok(networks) => networks.iter().any(|network| network.contains(&target)),
            Err(reason) => {
                return Err(backend_error(&format!(
                    "NAT entry {nat_id}: whether this host delivers its dnat target {address} locally cannot be read live ({reason}); refusing before any change"
                )));
            }
        };
        // As for a local hop: what is known to be held needs no route.
        if let Some(network) = live_delivery
            .unresolved(AddressFamily::Ipv4)
            .find(|network| !local && network.contains(&target))
        {
            return Err(backend_error(&format!(
                "NAT entry {nat_id}: whether this host delivers its dnat target {address} locally cannot be told: a route to {network} that is encapsulated, or goes through a nexthop object the kernel does not expand (`net.ipv4.nexthop_compat_mode=0`), covers it; refusing before any change"
            )));
        }
        let expected = if local {
            PacketPath::Input
        } else {
            PacketPath::Forward
        };
        let planned = operations.iter().find_map(|other| match other {
            PlanOperation::EnsureTranslationAccept {
                nat_id: other_id,
                path,
                ..
            } if other_id == nat_id => Some(*path),
            _ => None,
        });
        if planned != Some(expected) {
            return Err(backend_error(&format!(
                "NAT entry {nat_id}: the live routes {} its dnat target {address}, but the plan's derived accept is {} (the plan is stale); rediscover, re-plan, bind, and Apply",
                if local {
                    "deliver to this host"
                } else {
                    "do not deliver to this host"
                },
                planned.map_or_else(|| "missing".to_owned(), |path| format!("on {path:?}"))
            )));
        }
        if !local {
            if let Some(reason) = forwarding.off_reason(manyfw_core::host::IpFamily::Ipv4) {
                return Err(backend_error(&format!(
                    "NAT entry {nat_id}: its dnat target {address} is forwarded, but IPv4 forwarding is not on ({reason}); ManyFW never changes sysctls: enable net.ipv4.ip_forward persistently, then Apply"
                )));
            }
        }
    }
    Ok(())
}

/// The planner's Docker rule for every dstnat entry, on live Docker and
/// live links (ADR-0007 4.7; #65 stage-4 audit, M2 and L1): no live
/// publication of an entry's protocol and port (a userland-proxy one, with
/// no DNAT rule, included), no dnat target that is a container address or
/// in a Docker network's subnets, and Docker observed completely unless it
/// is unavailable and no live interface looks like a Docker bridge.
fn refuse_docker_translations(
    operations: &[PlanOperation],
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    interfaces: Option<&[manyfw_core::host::NetworkInterface]>,
) -> TxResult<()> {
    for operation in operations {
        if let Some(detail) =
            manyfw_core::backend::translation_docker_refusal(operation, docker, interfaces)
        {
            return Err(backend_error(&format!(
                "{detail} (live Docker at Apply); refusing before any change"
            )));
        }
    }
    Ok(())
}

/// The planned IPv4 addresses a derived accept names (a `host:self`
/// entry's original destination, a redirect's translated destination) must
/// be this host's live ones, by the planner's rule (`nat_local_ipv4`); an
/// address added or removed since planning makes the plan stale (#65
/// stage-4 audit, H2). An unreadable address dump refuses.
fn refuse_stale_nat_addresses(
    operations: &[PlanOperation],
    live: Result<&[manyfw_core::host::InterfaceAddress], &String>,
) -> TxResult<()> {
    for operation in operations {
        let PlanOperation::EnsureTranslationAccept {
            nat_id,
            original_local,
            original_destinations,
            redirect_targets,
            ..
        } = operation
        else {
            continue;
        };
        let planned = [
            original_local.then_some(original_destinations),
            (!redirect_targets.is_empty()).then_some(redirect_targets),
        ];
        if planned.iter().all(Option::is_none) {
            continue;
        }
        let live = match live {
            Ok(addresses) => manyfw_core::backend::nat_local_ipv4(addresses),
            Err(reason) => {
                return Err(backend_error(&format!(
                    "NAT entry {nat_id}: this host's addresses cannot be read live ({reason}); refusing before any change"
                )));
            }
        };
        if planned
            .into_iter()
            .flatten()
            .any(|planned| *planned != live)
        {
            return Err(backend_error(&format!(
                "NAT entry {nat_id}: this host's IPv4 addresses changed since planning (planned {}, live {}), and its derived accept names them (the plan is stale); rediscover, re-plan, bind, and Apply",
                planned
                    .into_iter()
                    .flatten()
                    .next()
                    .map(|networks| networks
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "))
                    .unwrap_or_default(),
                live.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    Ok(())
}

/// Path analysis of every planned allow against the live foreign state: the
/// nft listing (xtables parameters from the iptables-nft dumps when they
/// correlate) and the readable iptables-legacy chains.
///
/// `local_delivery` is what this host delivers to its own sockets (see
/// `manyfw_linux::local_delivery`): with it, a foreign rule that requires a
/// destination outside it is disjoint from an INPUT allow that names no
/// destination. `None` keeps every destination possible.
fn validate_foreign_rules_with_delivery(
    ruleset: &serde_json::Value,
    planned_operations: &[PlanOperation],
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local_sources: Option<manyfw_core::backend::LocalSources>,
    local_delivery: Option<manyfw_core::backend::LocalSources>,
    verified_dnat: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<()> {
    let (conflicts, structured) = analyse_foreign_state(
        ruleset,
        planned_operations,
        legacy,
        dumps,
        local_sources,
        local_delivery,
        verified_dnat,
    )?;
    if let Some(refusal) = conflicts.refusal() {
        return Err(backend_error(&refusal));
    }
    refuse_foreign_chain_obstacles(planned_operations, &structured)
}

/// The boot restore's form of [`validate_foreign_rules_with_delivery`]
/// (ADR-0007, owner decision 2026-12-25): every refusal of it holds, except
/// that foreign drops and rejects of what allow rules accept are returned,
/// when nothing else blocks. A plan that translates addresses has no such
/// exception: its NAT can reach past a foreign drop of the original tuple.
fn judge_foreign_rules_for_restore(
    ruleset: &serde_json::Value,
    planned_operations: &[PlanOperation],
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local_sources: Option<manyfw_core::backend::LocalSources>,
    local_delivery: Option<manyfw_core::backend::LocalSources>,
    verified_dnat: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<Vec<manyfw_core::backend::ShadowedAllow>> {
    let (conflicts, structured) = analyse_foreign_state(
        ruleset,
        planned_operations,
        legacy,
        dumps,
        local_sources,
        local_delivery,
        verified_dnat,
    )?;
    let refusal = conflicts.refusal().unwrap_or_default();
    let Some(shadowed) = conflicts.only_shadowed_allows() else {
        return Err(backend_error(&refusal));
    };
    let translates = planned_operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::EnsureTranslation { .. }));
    if translates && !shadowed.is_empty() {
        return Err(backend_error(&format!(
            "{refusal}; the confirmed policy translates addresses (NAT), so restoring it beside a shadowed allow is not provably tighter than not restoring it"
        )));
    }
    // A shadow is the only obstacle only if nothing is left unread, wherever
    // it is and whether or not a chain stands on INPUT or FORWARD.
    if !shadowed.is_empty() && !structured.fully_read() {
        let mut unread = structured.unreadable_statements();
        unread.extend(structured.unanalysable.iter().cloned());
        unread.truncate(3);
        return Err(backend_error(&format!(
            "{refusal}; the foreign ruleset holds statements this analysis cannot read ({}), so the shadow cannot be told to be the only obstacle",
            unread.join("; ")
        )));
    }
    refuse_foreign_chain_obstacles(planned_operations, &structured)?;
    Ok(shadowed)
}

/// The analysis of the planned operations against the live foreign state, and
/// that state. It refuses only when the state itself cannot be read.
fn analyse_foreign_state(
    ruleset: &serde_json::Value,
    planned_operations: &[PlanOperation],
    legacy: &manyfw_linux::LegacyFirewallObservation,
    dumps: &manyfw_linux::IptablesNftDumps,
    local_sources: Option<manyfw_core::backend::LocalSources>,
    local_delivery: Option<manyfw_core::backend::LocalSources>,
    verified_dnat: &[manyfw_core::backend::VerifiedDnat],
) -> TxResult<(
    manyfw_core::backend::ConflictAnalysis,
    manyfw_core::backend::ForeignRuleset,
)> {
    if !legacy.limitations.is_empty() {
        return Err(backend_error(&format!(
            "legacy firewall state is unknown: {}",
            legacy.limitations.join("; ")
        )));
    }
    let serialized = serde_json::to_vec(ruleset).map_err(|error| {
        backend_error(&format!("cannot encode observed nftables state: {error}"))
    })?;
    let mut flat_rules = manyfw_linux::parse_nft_rule_observations(&serialized)
        .ok_or_else(|| backend_error("cannot analyze current nftables rule state"))?;
    flat_rules.extend(legacy.rules.iter().cloned());
    let mut structured = manyfw_linux::nft_foreign_ruleset(ruleset, dumps);
    structured.local_sources = local_sources;
    structured.local_delivery = local_delivery;
    structured.verified_dnat = verified_dnat.to_vec();
    if legacy.chains.is_empty() {
        // An observation that carries legacy rules only in flat form.
        structured
            .chains
            .extend(manyfw_core::backend::ForeignRuleset::from_flat(&legacy.rules).chains);
    } else {
        structured.chains.extend(legacy.chains.iter().cloned());
    }
    let conflicts = manyfw_core::backend::analyze_foreign_state(
        planned_operations,
        &flat_rules,
        Some(&structured),
    );
    Ok((conflicts, structured))
}

/// The foreign chains that may not stand beside the plan's, whatever the
/// analysis of its rules found.
fn refuse_foreign_chain_obstacles(
    planned_operations: &[PlanOperation],
    structured: &manyfw_core::backend::ForeignRuleset,
) -> TxResult<()> {
    // The planner's decision on foreign FORWARD chains before ManyFW's.
    if let Some(obstacle) =
        manyfw_core::backend::foreign_forward_obstacle(planned_operations, structured)
    {
        return Err(backend_error(&format!(
            "{obstacle}; resolve it in its owning tool, then rediscover, re-plan, bind, and Apply"
        )));
    }
    // The planner's decision on this host's foreign INPUT chains, repeated on
    // the live listing (ADR-0007, owner decision 2026-12-24). Schema v2 plans
    // only (they carry INPUT connection state): schema v1 is planned beside
    // none, and its live admission is unchanged.
    let v2_input = planned_operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::ConnectionState {
                path: manyfw_core::backend::PacketPath::Input,
                ..
            }
        )
    });
    if let Some(obstacle) = v2_input
        .then(|| manyfw_core::backend::foreign_input_obstacle(structured))
        .flatten()
    {
        return Err(backend_error(&format!(
            "another manager's INPUT chain cannot stand beside ManyFW's: {obstacle}; resolve it in its owning tool, then rediscover, re-plan, bind, and Apply"
        )));
    }
    Ok(())
}

/// Builds the atomic apply batch. `replaced_owned_table` is the kernel handle
/// of the verified owned table to replace, or `None` for exclusive creation.
fn build_apply_document(
    plan: &TransactionPlan,
    replaced_owned_table: Option<u64>,
) -> TxResult<String> {
    use serde_json::json;

    let mut commands = Vec::new();
    if let Some(handle) = replaced_owned_table {
        commands.push(delete_owned_table_command(Some(handle))?);
    }
    commands.push(json!({"create":{"table":{
        "family":"inet", "name":TABLE, "comment":TABLE_MARKER
    }}}));
    if layout_v2::is_v2_plan(plan) {
        return build_v2_apply_document(plan, commands);
    }
    commands.push(json!({"add":{"chain":{
        "family":"inet",
        "table":TABLE,
        "name":"input",
        "type":"filter",
        "hook":"input",
        "prio":CHAIN_PRIORITY,
        "policy":"accept"
    }}}));
    let has_forward_rules = plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation.as_ref(),
            Some(PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Forward,
                ..
            })
        )
    });
    if has_forward_rules {
        commands.push(json!({"add":{"chain":{
            "family":"inet",
            "table":TABLE,
            "name":"forward",
            "type":"filter",
            "hook":"forward",
            "prio":FORWARD_CHAIN_PRIORITY,
            "policy":"accept"
        }}}));
    }

    let default_denied_families = managed_input_default_denied_families(plan);
    let mut defaults = Vec::new();
    let mut forward_rules = Vec::new();
    for operation in &plan.operations {
        let Some(typed) = operation.planned_operation.as_ref() else {
            return Err(backend_error("missing typed planner operation"));
        };
        match typed {
            PlanOperation::EnsureRule { .. } => {
                let comment = format!(
                    "manyfw-rule-v1-{}",
                    fingerprint(&serde_json::to_string(typed).unwrap_or_default())
                );
                let expressions = expected_rule_expression(typed)?;
                let chain = match typed {
                    PlanOperation::EnsureRule {
                        path: manyfw_core::backend::PacketPath::Input,
                        ..
                    } => "input",
                    PlanOperation::EnsureRule {
                        path: manyfw_core::backend::PacketPath::Forward,
                        action: Action::Deny,
                        ..
                    } => "forward",
                    _ => return Err(backend_error("unsupported typed rule path or action")),
                };
                let rule = json!({"add":{"rule":{
                    "family":"inet",
                    "table":TABLE,
                    "chain":chain,
                    "expr":expressions,
                    "comment":comment
                }}});
                if chain == "forward" {
                    forward_rules.push(rule);
                } else {
                    commands.push(rule);
                }
            }
            PlanOperation::SetManagedDefault { action, family, .. } => {
                if default_rule(*family, *action)?.is_some() {
                    let nfproto = if *family == AddressFamily::Ipv4 {
                        "ipv4"
                    } else {
                        "ipv6"
                    };
                    let expressions = json!([
                        {"match":{
                            "op":"==",
                            "left":{"meta":{"key":"nfproto"}},
                            "right":nfproto
                        }},
                        {"drop":null}
                    ]);
                    let comment = format!(
                        "manyfw-default-v1-{}",
                        fingerprint(&serde_json::to_string(typed).unwrap_or_default())
                    );
                    defaults.push(json!({"add":{"rule":{
                        "family":"inet",
                        "table":TABLE,
                        "chain":"input",
                        "expr":expressions,
                        "comment":comment
                    }}}));
                }
            }
            PlanOperation::Diagnostic { .. } => {
                return Err(backend_error("diagnostic operation cannot be applied"));
            }
            PlanOperation::ConnectionState { .. }
            | PlanOperation::ForwardIngressExemption { .. }
            | PlanOperation::EnsureTranslation { .. }
            | PlanOperation::EnsureTranslationAccept { .. } => {
                return Err(backend_error(
                    "schema v2 operation outside the schema v2 layout",
                ));
            }
        }
    }
    if !default_denied_families.is_empty() {
        for (comment, expression) in
            default_deny_exception_rules(default_denied_families.contains(&AddressFamily::Ipv6))
        {
            commands.push(json!({"add":{"rule":{
                "family":"inet",
                "table":TABLE,
                "chain":"input",
                "expr":expression,
                "comment":comment
            }}}));
        }
    }
    commands.extend(defaults);
    if has_forward_rules {
        commands.push(serde_json::json!({"add":{"rule":{
            "family":"inet",
            "table":TABLE,
            "chain":"forward",
            "expr":forward_established_related_expression(),
            "comment":"manyfw-forward-exception-v1-established-related"
        }}}));
        commands.extend(forward_rules);
    }

    serde_json::to_string(&json!({"nftables":commands}))
        .map_err(|error| backend_error(&format!("cannot serialize nftables JSON: {error}")))
}

/// The v2 apply batch: the table, its two `policy accept` chains (forward
/// only when the layout has one), then every rule in layout order.
fn build_v2_apply_document(
    plan: &TransactionPlan,
    mut commands: Vec<serde_json::Value>,
) -> TxResult<String> {
    use serde_json::json;
    commands.push(json!({"add":{"chain":{
        "family":"inet",
        "table":TABLE,
        "name":"input",
        "type":"filter",
        "hook":"input",
        "prio":CHAIN_PRIORITY,
        "policy":"accept"
    }}}));
    if layout_v2::has_forward_chain(plan) {
        commands.push(json!({"add":{"chain":{
            "family":"inet",
            "table":TABLE,
            "name":"forward",
            "type":"filter",
            "hook":"forward",
            "prio":FORWARD_CHAIN_PRIORITY,
            "policy":"accept"
        }}}));
    }
    if layout_v2::has_output_chain(plan) {
        commands.push(json!({"add":{"chain":{
            "family":"inet",
            "table":TABLE,
            "name":"output",
            "type":"filter",
            "hook":"output",
            "prio":OUTPUT_CHAIN_PRIORITY,
            "policy":"accept"
        }}}));
    }
    // ManyFW's own nat chains (#65 stage 4, ADR-0007 4.7).
    for (chain, name, hook, priority) in [
        (
            manyfw_core::NatChain::Dstnat,
            layout_v2::DSTNAT_CHAIN,
            "prerouting",
            layout_v2::DSTNAT_PRIORITY,
        ),
        (
            manyfw_core::NatChain::Srcnat,
            layout_v2::SRCNAT_CHAIN,
            "postrouting",
            layout_v2::SRCNAT_PRIORITY,
        ),
    ] {
        if layout_v2::has_nat_chain(plan, chain) {
            commands.push(json!({"add":{"chain":{
                "family":"inet",
                "table":TABLE,
                "name":name,
                "type":"nat",
                "hook":hook,
                "prio":priority,
                "policy":"accept"
            }}}));
        }
    }
    // The owned `docker:` source sets (#65 stage 5), declared empty before
    // the rules that reference them; docker-sync maintains their elements.
    for set in layout_v2::source_sets(plan)? {
        for declaration in layout_v2::source_set_declarations(&set) {
            commands.push(json!({"add":{"set":declaration}}));
        }
    }
    for rule in layout_v2::owned_rules(plan)? {
        commands.push(json!({"add":{"rule":{
            "family":"inet",
            "table":TABLE,
            "chain":rule.chain,
            "expr":rule.expr,
            "comment":rule.comment
        }}}));
    }
    serde_json::to_string(&json!({"nftables":commands}))
        .map_err(|error| backend_error(&format!("cannot serialize nftables JSON: {error}")))
}

fn forward_established_related_expression() -> serde_json::Value {
    serde_json::json!([
        {"match":{
            "op":"in",
            "left":{"ct":{"key":"state"}},
            "right":{"set":["established","related"]}
        }},
        {"accept":null}
    ])
}

fn default_rule(family: AddressFamily, action: Action) -> TxResult<Option<&'static str>> {
    match (family, action) {
        (_, Action::Allow) => Ok(None),
        (AddressFamily::Ipv4, Action::Deny) => Ok(Some("meta nfproto ipv4 drop")),
        (AddressFamily::Ipv6, Action::Deny) => Ok(Some("meta nfproto ipv6 drop")),
        (_, Action::Reject) => Err(backend_error("reject is not a valid input default")),
    }
}

fn default_deny_exception_rules(
    include_ipv6_control: bool,
) -> Vec<(&'static str, serde_json::Value)> {
    use serde_json::json;

    let mut rules = vec![
        (
            "manyfw-exception-v1-established-related",
            json!([
                {"match":{
                    "op":"in",
                    "left":{"ct":{"key":"state"}},
                    "right":{"set":["established","related"]}
                }},
                {"accept":null}
            ]),
        ),
        (
            "manyfw-exception-v1-loopback",
            json!([
                {"match":{
                    "op":"==",
                    "left":{"meta":{"key":"iifname"}},
                    "right":"lo"
                }},
                {"accept":null}
            ]),
        ),
    ];
    if include_ipv6_control {
        rules.push((
            "manyfw-exception-v1-icmpv6-control",
            json!([
                {"match":{
                    "op":"==",
                    "left":{"meta":{"key":"l4proto"}},
                    "right":"ipv6-icmp"
                }},
                {"match":{
                    "op":"in",
                    "left":{"payload":{"protocol":"icmpv6","field":"type"}},
                    "right":{"set":[
                        "nd-neighbor-solicit",
                        "nd-neighbor-advert",
                        "nd-router-solicit",
                        "nd-router-advert"
                    ]}
                }},
                {"accept":null}
            ]),
        ));
        // The DHCPv6 client accept (owner decision, 2026-12-09; chains-v12):
        // a server's reply (`udp sport 547 dport 546`) from a link-local
        // address only, so a host that takes its IPv6 address by DHCPv6 keeps
        // it under the deny default.
        rules.push((layout_v2::INPUT_DHCPV6, dhcpv6_client_expression()));
    }
    rules
}

/// The expressions of the DHCPv6 client accept (the listed form, which is
/// the emitted one: nft hides the family and transport dependencies).
fn dhcpv6_client_expression() -> serde_json::Value {
    serde_json::json!([
        {"match":{
            "op":"==",
            "left":{"payload":{"protocol":"ip6","field":"saddr"}},
            "right":{"prefix":{"addr":"fe80::","len":10}}
        }},
        {"match":{
            "op":"==",
            "left":{"payload":{"protocol":"udp","field":"sport"}},
            "right":547
        }},
        {"match":{
            "op":"==",
            "left":{"payload":{"protocol":"udp","field":"dport"}},
            "right":546
        }},
        {"accept":null}
    ])
}

/// Whether a listed rule is exactly the DHCPv6 client accept: link-local
/// sources only, UDP source port 547 to destination port 546. Any other
/// source prefix, port or verdict is not the rule.
pub(super) fn verified_dhcpv6_client_expression(expression: &serde_json::Value) -> bool {
    *expression == dhcpv6_client_expression()
}

/// Whether the plan writes ManyFW's forward chain: a FORWARD rule (v1 or
/// v2), or a schema v2 FORWARD default, exemption, or connection state.
fn plan_has_forward_rules(plan: &TransactionPlan) -> bool {
    plan.operations
        .iter()
        .filter_map(|operation| operation.planned_operation.as_ref())
        .any(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: manyfw_core::backend::PacketPath::Forward,
                    ..
                } | PlanOperation::SetManagedDefault {
                    path: manyfw_core::backend::PacketPath::Forward,
                    ..
                } | PlanOperation::ConnectionState {
                    path: manyfw_core::backend::PacketPath::Forward,
                    ..
                } | PlanOperation::ForwardIngressExemption { .. }
            )
        })
}

/// Whether an operation, on any path, is bound to a `docker:` destination. A
/// host-network container's drop is on INPUT only, and depends on live Docker
/// as much as a FORWARD one.
fn plan_has_docker_destinations(plan: &TransactionPlan) -> bool {
    plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation,
            Some(PlanOperation::EnsureRule {
                destination: Selector::Docker(_),
                ..
            })
        )
    })
}

/// Whether the plan has a binding to Docker or a bridge that Apply
/// revalidates.
fn plan_needs_live_docker(plan: &TransactionPlan) -> bool {
    plan_has_forward_rules(plan)
        || plan_has_any_container_source(plan)
        || plan_has_docker_sources(plan)
        || plan_has_docker_destinations(plan)
}

/// Whether the plan has a `docker:*` allow.
fn plan_has_any_container_source(plan: &TransactionPlan) -> bool {
    plan.operations.iter().any(|operation| {
        matches!(&operation.planned_operation, Some(PlanOperation::EnsureRule { source, .. })
            if manyfw_core::is_any_container(source))
    })
}

/// What the plan's drops of `docker:` services no longer cover
/// ([`manyfw_core::backend::docker_drop_drift`]): `Some` is drift, an error
/// that it cannot be told.
pub(crate) fn check_docker_drops(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
) -> TxResult<Option<String>> {
    if !plan_has_docker_destinations(plan) {
        return Ok(None);
    }
    if !docker_observed_completely(docker, plan_has_docker_sources(plan)) {
        return Err(backend_error("live Docker observation is incomplete"));
    }
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    manyfw_core::backend::docker_drop_drift(&operations, docker)
        .map_err(|reason| backend_error(&reason))
}

/// Live Docker for every revalidation: publications of containers on several
/// networks are narrowed against the live rules as the planner narrowed them
/// ([`super::observe::locate_publication_targets`]). Rules that cannot be
/// read leave them as reported, which matches no reviewed target.
pub(crate) fn discover_live_docker() -> manyfw_core::docker::DockerDiscoveryResult {
    let docker = manyfw_core::docker::DockerDiscovery::new(
        super::docker_engine::local_docker_transport(),
        super::DiscoveryClock,
    )
    .collect();
    if !super::observe::needs_publication_targets(&docker) {
        return docker;
    }
    match capture(manyfw_linux::CaptureScope {
        nat: true,
        observation: false,
    }) {
        Ok(captured) => super::observe::locate_publication_targets(docker, &captured),
        Err(_) => docker,
    }
}

/// docker-sync's own Docker collection (#65 stage 5): the narrower, bounded
/// one of [`super::docker_engine::local_sync_docker_transport`], not the
/// planner's and Apply's full discovery (which is untouched).
pub(crate) fn discover_live_docker_for_sync() -> manyfw_core::docker::DockerDiscoveryResult {
    manyfw_core::docker::DockerDiscovery::new(
        super::docker_engine::local_sync_docker_transport(),
        super::DiscoveryClock,
    )
    .collect()
}

/// This namespace's links and addresses, as `manyfw_linux::link_dumps`
/// reads them (an error when they cannot be read completely).
pub(crate) type LiveLinks = Result<
    (
        Vec<manyfw_core::host::NetworkInterface>,
        Vec<manyfw_core::host::InterfaceAddress>,
    ),
    String,
>;

/// Reads this namespace's routes, as `manyfw_linux::route_dump` does. Read
/// only for a plan that admits container bridges by name form.
pub(crate) type LiveRoutes<'a> =
    &'a dyn Fn() -> Result<Vec<manyfw_core::host::NetworkRoute>, String>;

fn validate_live_forward_targets(plan: &TransactionPlan) -> TxResult<()> {
    // Admission changes nothing: a refusal that a redeploy between its reads
    // caused is gone when they are all made again.
    forward_check::reread_once(
        || {
            validate_forward_targets_from(
                plan,
                discover_live_docker,
                manyfw_linux::link_dumps,
                &manyfw_linux::route_dump,
            )
        },
        Result::is_ok,
    )
}

/// [`validate_live_forward_targets`] on the Docker and links `discover` and
/// `link_dumps` read.
fn validate_forward_targets_from(
    plan: &TransactionPlan,
    discover: impl FnOnce() -> manyfw_core::docker::DockerDiscoveryResult,
    link_dumps: impl FnOnce() -> LiveLinks,
    routes: LiveRoutes<'_>,
) -> TxResult<()> {
    // A plan without a FORWARD chain or a `docker:` selector (every OUTPUT
    // plan: an OUTPUT rule to a `docker:` destination is refused) has no
    // Docker or bridge binding to revalidate: no Docker discovery, no link
    // dump.
    if !plan_needs_live_docker(plan) {
        return Ok(());
    }
    let docker = discover();
    let links = link_dumps();
    // The networks a `docker:` source's set is bound to (#65 stage 5).
    if let Some(detail) = check_source_set_networks(plan, &docker, &links)?.refusal() {
        return Err(backend_error(&detail));
    }
    if plan_has_any_container_source(plan) && !plan_has_forward_rules(plan) {
        validate_forward_exemptions(plan, &docker, &links, routes)?;
    }
    if plan_has_forward_rules(plan) {
        validate_closure_inventory(plan, &docker)?;
        validate_forward_exemptions(plan, &docker, &links, routes)?;
        if let Some(detail) = check_allow_bridges(plan, &docker, &links)? {
            return Err(backend_error(&detail));
        }
    }
    if let Some(detail) = check_docker_drops(plan, &docker)? {
        return Err(backend_error(&detail));
    }
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    if manyfw_core::backend::has_published_operations(&operations) {
        let captured = capture(manyfw_linux::CaptureScope {
            nat: true,
            observation: false,
        })?;
        if let Some(detail) =
            published_target_drift(&operations, &docker, &captured, || links.clone())?
        {
            return Err(backend_error(&detail));
        }
        if let Some(detail) = check_published_uplinks(&operations, routes)? {
            return Err(backend_error(&detail));
        }
    }
    // Every publication is verified, and searched for other translations,
    // in one capture (#65 stage-2 re-audit).
    if !plan_has_docker_forward_rules(plan) {
        return Ok(());
    }
    let captured = capture(manyfw_linux::CaptureScope {
        nat: true,
        observation: false,
    })?;
    validate_forward_docker_targets_with(plan, &docker, |mapping| {
        verify_forward_nat(mapping, &captured)
    })
}

/// The reviewed publications a v2 FORWARD deny default closes, bound into
/// the transaction (#65 stage-2 third audit), against the backend's own
/// final Docker observation: Apply's earlier check reads Docker before the
/// transaction starts, and a publication added after it would otherwise be
/// closed unreviewed. A plan with a FORWARD default needs exactly one
/// binding; a plan without one needs none.
pub(crate) fn validate_closure_inventory(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
) -> TxResult<()> {
    let operations = plan
        .operations
        .iter()
        .map(|operation| {
            operation
                .planned_operation
                .clone()
                .ok_or(TransactionError::OwnershipChanged)
        })
        .collect::<TxResult<Vec<_>>>()?;
    let has_default = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: manyfw_core::backend::PacketPath::Forward,
                ..
            }
        )
    });
    let bindings = plan
        .preconditions
        .iter()
        .filter_map(|entry| entry.strip_prefix(FORWARD_CLOSURES_PRECONDITION_PREFIX))
        .collect::<Vec<_>>();
    if !has_default {
        return if bindings.is_empty() {
            Ok(())
        } else {
            Err(backend_error(
                "the transaction binds FORWARD default closures but plans no FORWARD default",
            ))
        };
    }
    let [binding] = bindings.as_slice() else {
        return Err(backend_error(
            "the transaction lacks exactly one binding of the publications its FORWARD default closes; bind and Apply the reviewed bundle again",
        ));
    };
    let reviewed: Vec<manyfw_core::backend::PublicationClosure> = serde_json::from_str(binding)
        .map_err(|_| backend_error("the bound FORWARD default closures are unreadable"))?;
    if docker.outcome != manyfw_core::docker::CollectionOutcome::Unavailable
        && !docker_observed_completely(docker, plan_has_docker_sources(plan))
    {
        return Err(backend_error(
            "live Docker cannot be observed completely, so the publications the FORWARD default closes cannot be revalidated; rediscover and re-plan",
        ));
    }
    let live = manyfw_core::backend::publication_closures(&operations, docker);
    if live != reviewed {
        let render = |closures: &[manyfw_core::backend::PublicationClosure]| {
            if closures.is_empty() {
                "none".to_owned()
            } else {
                closures
                    .iter()
                    .map(manyfw_core::backend::PublicationClosure::rendered)
                    .collect::<Vec<_>>()
                    .join("; ")
            }
        };
        return Err(backend_error(&format!(
            "the Docker publications the FORWARD default closes changed since review (reviewed: {}; live: {}); rediscover and re-plan",
            render(&reviewed),
            render(&live)
        )));
    }
    Ok(())
}

/// Whether the plan matches a `docker:` source through an owned set (#65
/// stage 5).
pub(crate) fn plan_has_docker_sources(plan: &TransactionPlan) -> bool {
    plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation,
            Some(PlanOperation::EnsureRule {
                source_set: Some(_),
                ..
            })
        )
    })
}

/// The planned networks of every owned `docker:` source set against live
/// Docker and live links (#65 stage 5, ADR-0007 4.6): `Some` when a planned
/// network was removed or recreated, its bridge replaced or gone, or its
/// subnets changed (the plan is stale: Apply refuses, `forward-check`
/// reports drift); an error when they cannot be observed.
/// What the shared revalidation of a plan's `docker:` source sets found
/// (#65 stage-5 re-audit): the two outcomes that are not "holds" are not the
/// same thing. Apply refuses both; `forward-check` reports drift for the
/// first and `unknown` for the second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceSetCheck {
    /// Every planned network, bound, and namespace holds as planned.
    Holds,
    /// Something is proven different from the plan (a recreated network, a
    /// bridge outside an exclusion, a zone naming a bridge, a sharer).
    Drift(String),
    /// The observation cannot show that it holds (a container Docker could
    /// not inspect, a sharer whose target cannot be placed): not drift, and
    /// not in sync either.
    EvidenceGap(String),
}

impl SourceSetCheck {
    /// Apply's reading: anything but `Holds` refuses, with the reason.
    pub(crate) fn refusal(self) -> Option<String> {
        match self {
            Self::Holds => None,
            Self::Drift(detail) | Self::EvidenceGap(detail) => Some(detail),
        }
    }
}

pub(crate) fn check_source_set_networks(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
) -> TxResult<SourceSetCheck> {
    check_source_set_networks_in(plan, &SourceLinks::AsPlanned, docker, links)
}

/// [`check_source_set_networks`] with the source bridge ifindexes that are
/// authoritative in this boot.
pub(crate) fn check_source_set_networks_in(
    plan: &TransactionPlan,
    source: &SourceLinks,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
) -> TxResult<SourceSetCheck> {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    let sets = manyfw_core::backend::docker_source_sets(&operations);
    if sets.is_empty() {
        return Ok(SourceSetCheck::Holds);
    }
    let (interfaces, addresses) = links.as_ref().map_err(|reason| {
        backend_error(&format!(
            "this namespace's links cannot be read, so the networks of the docker: sources cannot be revalidated: {reason}"
        ))
    })?;
    if docker
        .networks
        .as_ref()
        .is_none_or(|networks| networks.outcome != manyfw_core::docker::CollectionOutcome::Complete)
    {
        return Err(backend_error(
            "live Docker networks cannot be observed, so the networks of the docker: sources cannot be revalidated",
        ));
    }
    let bounds = manyfw_core::backend::docker_source_forward_bounds(&operations);
    // Evidence that could not be read: reported only if nothing is proven wrong.
    let mut unreadable = None;
    for set in &sets {
        let refused = |reason: String| {
            format!(
                "docker: source {} (set {}): {reason}; rediscover, re-plan, bind, and Apply",
                set.identity, set.name
            )
        };
        match manyfw_core::backend::check_docker_source_networks_in(
            set, source, docker, interfaces, addresses,
        ) {
            Ok(()) => {}
            Err(Unproven::Mismatch(reason)) => {
                return Ok(SourceSetCheck::Drift(refused(reason)));
            }
            Err(Unproven::EvidenceGap(reason)) => {
                unreadable.get_or_insert_with(|| refused(reason));
            }
        }
        // Each FORWARD allow's output bound must still hold: a negative
        // allow's frozen `oifname != { ... }` must list every Docker bridge
        // (one created since planning is not excluded, and Docker's own
        // isolation drop of traffic to it is not unconditional: published-
        // port accepts and DOCKER-USER precede it), a destination zone's
        // exact outputs must still be disjoint from them.
        for bound in bounds.get(&set.name).into_iter().flatten() {
            match manyfw_core::backend::forward_bound_violations(bound, docker) {
                Ok(violations) if violations.is_empty() => {}
                Ok(violations) => {
                    return Ok(SourceSetCheck::Drift(format!(
                        "docker: source {} (set {}): {}; rediscover, re-plan, bind, and Apply",
                        set.identity,
                        set.name,
                        bound.violation(&violations)
                    )));
                }
                Err(reason) => {
                    return Err(backend_error(&format!(
                        "the Docker bridge inventory cannot be compared with the plan's output bound: {reason}"
                    )));
                }
            }
        }
        // Proven: a container of another (or unresolved) identity shares a
        // namespace with the identity's containers (or an identity is
        // ambiguous), and would be admitted with them.
        if let Some(reason) =
            manyfw_core::backend::proven_shared_namespace_conflicts(&set.identity, docker)
                .into_values()
                .next()
        {
            return Ok(SourceSetCheck::Drift(format!(
                "docker: source {} (set {}): {reason}; a network namespace shared with another identity is refused",
                set.identity, set.name
            )));
        }
    }
    // Only now, with nothing proven wrong: what rests on evidence that could
    // not be read, or that Docker could not give. A container Docker could not observe may share
    // the namespace of an admitted one, and a running sharer whose target
    // names no observed container may be sharing one of ours.
    if let Some(detail) = unreadable {
        return Ok(SourceSetCheck::EvidenceGap(detail));
    }
    for set in &sets {
        if let Some(reason) = manyfw_core::backend::namespace_evidence_gap(docker)
            .or_else(|| manyfw_core::backend::shared_namespace_gap(&set.identity, docker))
        {
            return Ok(SourceSetCheck::EvidenceGap(format!(
                "docker: source {} (set {}): {reason}; rediscover, re-plan, bind, and Apply",
                set.identity, set.name
            )));
        }
    }
    Ok(SourceSetCheck::Holds)
}

/// Whether the plan has a FORWARD rule bound to a Docker publication.
fn plan_has_docker_forward_rules(plan: &TransactionPlan) -> bool {
    plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation,
            Some(PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Forward,
                destination: Selector::Docker(_),
                ..
            })
        )
    })
}

/// A schema v2 forward default exempts the container bridges planned from
/// Docker's networks, each correlated with its link (see
/// `correlate_container_bridges`). Apply refuses when the live bridges or
/// their links differ: a new network's containers would lose their egress,
/// and a removed bridge's name could be reused by another interface. A plan
/// that exempted only `lo` (no Docker) still requires Docker to be absent
/// and no live link to look like a Docker bridge.
fn validate_forward_exemptions(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    routes: LiveRoutes<'_>,
) -> TxResult<()> {
    match check_forward_exemptions(plan, docker, links, routes)? {
        Some(detail) => Err(backend_error(&detail)),
        None => Ok(()),
    }
}

/// `Some` is definite drift of the exempted bridges; an error means they
/// cannot be revalidated. Apply refuses both; forward-check tells them apart.
pub(crate) fn check_forward_exemptions(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    routes: LiveRoutes<'_>,
) -> TxResult<Option<String>> {
    check_forward_exemptions_in(plan, &SourceLinks::AsPlanned, docker, links, routes)
}

/// [`check_forward_exemptions`] in a later boot: the exempted bridge of a
/// `docker:` source network has the ifindex `source` proved for it; every
/// other exempted bridge keeps its planned one (nothing identifies it).
///
/// An exemption that admits Docker's bridges by name form binds no link:
/// a network created, removed, or recreated since is not drift (see
/// `container_ingress_drift`).
pub(crate) fn check_forward_exemptions_in(
    plan: &TransactionPlan,
    source: &SourceLinks,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    routes: LiveRoutes<'_>,
) -> TxResult<Option<String>> {
    use manyfw_core::backend::BridgeLink;
    let planned = plan
        .operations
        .iter()
        .filter_map(|operation| match operation.planned_operation.as_ref() {
            Some(PlanOperation::ForwardIngressExemption {
                interfaces,
                bridge_links,
                docker_bridges,
                ..
            }) => Some((
                interfaces
                    .iter()
                    .filter(|name| name.as_str() != "lo")
                    .cloned()
                    .collect::<BTreeSet<_>>(),
                bridge_links.iter().cloned().collect::<BTreeSet<_>>(),
                *docker_bridges,
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    // A `docker:*` allow without an exemption (a default of allow) names
    // the same bridge form.
    let any_container =
        plan.operations
            .iter()
            .find_map(|operation| match operation.planned_operation.as_ref() {
                Some(PlanOperation::EnsureRule {
                    source,
                    source_interfaces,
                    ..
                }) if manyfw_core::is_any_container(source) => Some((
                    source_interfaces
                        .iter()
                        .filter_map(|interface| match interface {
                            manyfw_core::InterfaceSelector::Exact(name) => Some(name.clone()),
                            manyfw_core::InterfaceSelector::Glob(_) => None,
                        })
                        .collect::<BTreeSet<_>>(),
                    BTreeSet::new(),
                    true,
                )),
                _ => None,
            });
    let Some(first @ (first_names, first_links, docker_bridges)) =
        planned.first().or(any_container.as_ref())
    else {
        return Ok(None);
    };
    if planned.iter().any(|exemption| exemption != first) {
        return Err(backend_error(
            "the planned FORWARD exemptions differ between families",
        ));
    }
    if *docker_bridges {
        let (interfaces, _) = links.as_ref().map_err(|reason| {
            backend_error(&format!(
                "this namespace's links cannot be read, so the FORWARD default's container-bridge exemption cannot be revalidated: {reason}"
            ))
        })?;
        let revalidate = |reason: String| {
            backend_error(&format!(
                "the FORWARD default's container-bridge exemption cannot be revalidated: {reason}"
            ))
        };
        let default_routes =
            manyfw_core::backend::default_route_interfaces(&routes().map_err(revalidate)?)
                .map_err(revalidate)?;
        let planned = first_names.iter().cloned().collect::<Vec<_>>();
        return manyfw_core::backend::container_ingress_drift(
            &planned,
            docker,
            interfaces,
            &default_routes,
        )
        .map_err(revalidate);
    }
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    let sources = manyfw_core::backend::docker_source_sets(&operations)
        .into_iter()
        .flat_map(|set| set.networks)
        .collect::<Vec<_>>();
    // Exempted bridges whose ifindex cannot be told in this boot.
    let mut unreadable = BTreeMap::new();
    let mut expected_links = BTreeSet::new();
    for link in first_links {
        let mut ifindex = link.ifindex;
        if let Some(network) = sources.iter().find(|network| network.bridge == *link) {
            match source.ifindex(network) {
                Ok(proven) => ifindex = proven,
                Err(Unproven::Mismatch(reason)) => {
                    return Ok(Some(format!(
                        "{reason}; the FORWARD default's exemption cannot be shown to name its bridge. Rediscover, re-plan, bind, and Apply"
                    )));
                }
                Err(Unproven::EvidenceGap(reason)) => {
                    unreadable.insert(link.name.clone(), reason);
                }
            }
        }
        expected_links.insert(BridgeLink {
            name: link.name.clone(),
            ifindex,
        });
    }
    let render = |links: &BTreeSet<BridgeLink>| {
        if links.is_empty() {
            "none".to_owned()
        } else {
            links
                .iter()
                .map(|link| format!("{} (ifindex {})", link.name, link.ifindex))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let (interfaces, addresses) = links.as_ref().map_err(|reason| {
        backend_error(&format!(
            "this namespace's links cannot be read, so the FORWARD default's container-bridge exemption cannot be revalidated: {reason}"
        ))
    })?;
    match docker.networks.as_ref() {
        Some(networks) if networks.outcome == manyfw_core::docker::CollectionOutcome::Complete => {
            let live = match manyfw_core::backend::correlate_container_bridges(
                networks, interfaces, addresses,
            ) {
                Ok(live) => live.into_iter().collect::<BTreeSet<_>>(),
                Err(reason) => {
                    return Ok(Some(format!(
                        "Docker's container bridges no longer correlate with their links ({reason}); the FORWARD default's exemption would name the wrong interface. Rediscover, re-plan, bind, and Apply"
                    )));
                }
            };
            // A bridge with no index to compare is compared by name only:
            // drift elsewhere is still drift.
            let comparable = |links: &BTreeSet<BridgeLink>| {
                links
                    .iter()
                    .map(|link| {
                        let ifindex =
                            (!unreadable.contains_key(&link.name)).then_some(link.ifindex);
                        (link.name.clone(), ifindex)
                    })
                    .collect::<BTreeSet<_>>()
            };
            if comparable(&live) != comparable(&expected_links) {
                return Ok(Some(format!(
                    "Docker's container bridges or their links changed since planning (planned {}, live {}); a FORWARD default would cut the containers of a bridge it does not exempt, or exempt a replaced link. Rediscover, re-plan, bind, and Apply",
                    render(&expected_links),
                    render(&live)
                )));
            }
            if let Some(reason) = unreadable.into_values().next() {
                return Err(backend_error(&format!(
                    "the FORWARD default's container-bridge exemption cannot be revalidated: {reason}"
                )));
            }
            Ok(None)
        }
        _ if first_links.is_empty()
            && docker.outcome == manyfw_core::docker::CollectionOutcome::Unavailable =>
        {
            // The planner's check for a host without Docker, on live links.
            match interfaces
                .iter()
                .find(|interface| manyfw_core::backend::looks_like_docker_bridge(&interface.name))
            {
                Some(interface) => Ok(Some(format!(
                    "the FORWARD default exempts only lo (Docker was unavailable at planning), but link {} looks like a Docker bridge; its containers would lose their egress. Rediscover, re-plan, bind, and Apply",
                    interface.name
                ))),
                None => Ok(None),
            }
        }
        _ => Err(backend_error(
            "live Docker networks cannot be observed, so the FORWARD default's container-bridge exemption cannot be revalidated",
        )),
    }
}

/// The live attachments `(network, address)` of the publication a schema v2
/// allow is planned for: the running containers of its identity publishing
/// its protocol, host address and port, and container port, the addresses
/// of its family.
fn live_allow_attachments(
    operation: &PlanOperation,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
) -> BTreeSet<(String, std::net::IpAddr)> {
    use manyfw_core::docker::{IpFamily, LifecycleState, OperationalStatus, TransportProtocol};
    let PlanOperation::EnsureRule {
        destination: Selector::Docker(selector),
        family,
        protocol,
        host_port: Some(host_port),
        container_port: Some(container_port),
        host_address,
        ..
    } = operation
    else {
        return BTreeSet::new();
    };
    let expected_protocol = match protocol {
        Protocol::Udp => TransportProtocol::Udp,
        _ => TransportProtocol::Tcp,
    };
    let expected_family = match family {
        AddressFamily::Ipv4 => IpFamily::Ipv4,
        AddressFamily::Ipv6 => IpFamily::Ipv6,
    };
    docker
        .containers
        .iter()
        .filter(|container| {
            container.operational_status == OperationalStatus::Running
                && container.lifecycle == LifecycleState::Running
                && container.logical_identity.as_ref().is_some_and(|identity| {
                    identity.value == *selector || identity.value == format!("docker:{selector}")
                })
        })
        .flat_map(|container| {
            container.observed_endpoints.iter().filter(move |endpoint| {
                endpoint.instance_id == container.instance.id
                    && endpoint.protocol == expected_protocol
                    && endpoint.host.port == *host_port
                    && endpoint.container_port == *container_port
                    && endpoint.host.address == **host_address
                    && endpoint.family == expected_family
            })
        })
        .flat_map(|endpoint| endpoint.container_addresses.iter())
        .filter(|target| target.address.is_ipv4() == (*family == AddressFamily::Ipv4))
        .map(|target| (target.network.clone(), target.address))
        .collect()
}

/// Every schema v2 allow to a published service names its container's
/// bridge: `Some` when the bridge of the network the live container is
/// attached to (its link correlated with that network), or the live
/// attachment itself, is not the planned one. The live attachment decides:
/// a container that kept its address on another network has moved.
pub(crate) fn check_allow_bridges(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
) -> TxResult<Option<String>> {
    let allows = plan
        .operations
        .iter()
        .filter_map(|operation| match operation.planned_operation.as_ref() {
            Some(
                operation @ PlanOperation::EnsureRule {
                    rule_id,
                    path: manyfw_core::backend::PacketPath::Forward,
                    destination: Selector::Docker(_),
                    action: Action::Allow,
                    container_targets,
                    destination_interfaces,
                    ..
                },
            ) => Some((
                operation,
                rule_id,
                container_targets,
                destination_interfaces,
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    if allows.is_empty() {
        return Ok(None);
    }
    let networks = docker
        .networks
        .as_ref()
        .filter(|networks| networks.outcome == manyfw_core::docker::CollectionOutcome::Complete)
        .ok_or_else(|| {
            backend_error(
                "live Docker networks cannot be observed, so the bridges the FORWARD allows name cannot be revalidated",
            )
        })?;
    let (interfaces, addresses) = links.as_ref().map_err(|reason| {
        backend_error(&format!(
            "this namespace's links cannot be read, so the bridges the FORWARD allows name cannot be revalidated: {reason}"
        ))
    })?;
    let correlated = match manyfw_core::backend::correlate_container_bridges(
        networks, interfaces, addresses,
    ) {
        Ok(links) => links,
        Err(reason) => {
            return Ok(Some(format!(
                "Docker's container bridges no longer correlate with their links ({reason}); Rediscover, re-plan, bind, and Apply"
            )));
        }
    };
    for (operation, rule_id, targets, planned) in allows {
        let attachments = live_allow_attachments(operation, docker);
        let planned_attachments = targets
            .iter()
            .map(|target| (target.network.clone(), target.address))
            .collect::<BTreeSet<_>>();
        if attachments != planned_attachments {
            let render = |attachments: &BTreeSet<(String, std::net::IpAddr)>| {
                if attachments.is_empty() {
                    "none".to_owned()
                } else {
                    attachments
                        .iter()
                        .map(|(network, address)| format!("{address} on {network}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            };
            return Ok(Some(format!(
                "the containers allow rule {rule_id} admits changed their network attachment since planning (planned {}, live {}); Rediscover, re-plan, bind, and Apply",
                render(&planned_attachments),
                render(&attachments)
            )));
        }
        let live = attachments
            .iter()
            .map(|(network, _)| {
                networks
                    .bridge_of(network)
                    .filter(|bridge| correlated.iter().any(|link| link.name == *bridge))
            })
            .collect::<Option<BTreeSet<_>>>();
        let planned = planned
            .iter()
            .map(|interface| match interface {
                manyfw_core::InterfaceSelector::Exact(name) => name.clone(),
                manyfw_core::InterfaceSelector::Glob(name) => name.clone(),
            })
            .collect::<BTreeSet<_>>();
        if live.as_ref() != Some(&planned) {
            return Ok(Some(format!(
                "the bridge of the containers allow rule {rule_id} admits changed since planning (planned {}, live {}); Rediscover, re-plan, bind, and Apply",
                planned.iter().cloned().collect::<Vec<_>>().join(", "),
                live.map_or_else(
                    || "unresolved".to_owned(),
                    |live| live.into_iter().collect::<Vec<_>>().join(", ")
                )
            )));
        }
    }
    Ok(None)
}

fn run_after_forward_revalidation<T>(
    plan: &TransactionPlan,
    revalidate: impl FnOnce() -> TxResult<()>,
    mutate: impl FnOnce() -> TxResult<T>,
) -> TxResult<T> {
    if plan_needs_live_docker(plan) {
        revalidate()?;
    }
    mutate()
}

/// Prepares the batch, runs the runner's last guard, then submits.
///
/// Preparation (parsing, starting `nft`) and the read-only revalidation
/// before it can take seconds, so the confirmation deadline is checked last,
/// right before the batch is released to `nft`. A failure of preparation or
/// of the guard changed nothing and is a refusal before mutation; a failure
/// of submission is of unknown extent and is recovered. This bounds when
/// user space hands the batch over, not when the kernel commits it.
fn submit_after_guard<P>(
    prepare: impl FnOnce() -> TxResult<P>,
    before_mutation: &dyn Fn() -> TxResult<()>,
    abandon: impl FnOnce(P),
    submit: impl FnOnce(P) -> TxResult<()>,
) -> TxResult<()> {
    let prepared = prepare().map_err(refused_before_mutation)?;
    if let Err(error) = before_mutation() {
        abandon(prepared);
        return Err(refused_before_mutation(error));
    }
    submit(prepared)
}

/// Marks an error raised before the nft batch was submitted.
fn refused_before_mutation(error: TransactionError) -> TransactionError {
    match error {
        refused @ TransactionError::RefusedBeforeMutation(_) => refused,
        error => TransactionError::RefusedBeforeMutation(Box::new(error)),
    }
}

/// Live NAT evidence for one publication a FORWARD drop matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NatCheck {
    /// Docker's own DNAT for the publication is active and verified.
    pub(crate) verified: bool,
    /// Other destination translations that may apply to the same protocol
    /// and host port; the drop would block their connections too.
    pub(crate) conflicting: Vec<String>,
    /// Where the verified DNAT rules are in the listing the verifier read:
    /// the only occurrences exempt from `conflicting` (a translation to the
    /// same target elsewhere is listed there).
    pub(crate) identities: Vec<manyfw_core::backend::VerifiedDnat>,
    /// The entries of `conflicting` that translate to the publication's own
    /// container target and port: the same service, whichever manager
    /// translated it. A drop matches them too and is not refused for them
    /// (the historical reading); an allow is (#65 stage-2 re-audit).
    pub(crate) same_target: Vec<String>,
}

impl NatCheck {
    #[cfg(test)]
    pub(crate) fn verified(verified: bool) -> Self {
        Self {
            verified,
            conflicting: Vec::new(),
            identities: Vec::new(),
            same_target: Vec::new(),
        }
    }
}

/// The DNAT occurrences the verifier proves for the v2 allows' publications,
/// and why each mapping it does not verify is unverified (#65 stage-2 Opus
/// audit, N3: the reason is carried into the refusal, never dropped). A
/// verifier that cannot read its evidence refuses with its error.
fn verified_allow_dnat(
    mappings: &[manyfw_linux::DockerNatMapping],
    verify: impl Fn(
        &manyfw_linux::DockerNatMapping,
    ) -> Result<
        Option<Vec<manyfw_core::backend::VerifiedDnat>>,
        manyfw_linux::FirewallObservationError,
    >,
) -> TxResult<(Vec<manyfw_core::backend::VerifiedDnat>, Vec<String>)> {
    let mut verified = Vec::new();
    let mut unverified = Vec::new();
    for mapping in mappings {
        let publication = describe_nat_mapping(mapping);
        match verify(mapping) {
            Ok(Some(identities)) => verified.extend(identities),
            Ok(None) => unverified.push(format!("{publication} {UNVERIFIED_NAT_SHAPE}")),
            Err(error) => {
                return Err(backend_error(&format!(
                    "live Docker DNAT verification of {publication} failed: {error:?}"
                )));
            }
        }
    }
    Ok((verified, unverified))
}

/// A refusal extended with why the allows' DNAT mappings are unverified.
fn with_unverified_reasons(error: TransactionError, unverified: &[String]) -> TransactionError {
    match error {
        TransactionError::Backend(message) if !unverified.is_empty() => {
            backend_error(&format!("{message} ({})", unverified.join("; ")))
        }
        other => other,
    }
}

/// The publication's DNAT verified, and the other translations of its port
/// searched, in the one capture `captured`: its nftables listing and the
/// frontend dump that correlates with it, never two separate reads.
fn verify_forward_nat(
    mapping: &manyfw_linux::DockerNatMapping,
    captured: &manyfw_linux::CapturedFirewall,
) -> TxResult<NatCheck> {
    let identities =
        manyfw_linux::verify_docker_nat_captured(mapping, captured).map_err(|error| {
            backend_error(&format!("live Docker DNAT verification failed: {error:?}"))
        })?;
    // A wildcard publication (no host address) is verified only by DNATs
    // proven to translate local destinations only, in the final allow check
    // and in forward-check alike.
    let verified = identities.as_ref().is_some_and(|identities| {
        !identities.is_empty()
            && (mapping.host_address.is_some()
                || identities.iter().all(|identity| identity.local_only))
    });
    let identities = identities.unwrap_or_default();
    let family = if mapping
        .targets
        .first()
        .is_some_and(std::net::IpAddr::is_ipv4)
    {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    let translations = |own| {
        manyfw_linux::conflicting_port_translations_captured(family, mapping, own, captured)
            .map_err(|error| {
                backend_error(&format!(
                    "cannot read the destination translations for the published port: {error:?}"
                ))
            })
    };
    // Both readings over the same capture: by identity (strict), and by
    // target (the publication's own target, whichever rule).
    let conflicting = translations(manyfw_linux::OwnTranslation::Identity(&identities))?;
    let other_targets = translations(manyfw_linux::OwnTranslation::Target)?;
    let same_target = conflicting
        .iter()
        .filter(|translation| !other_targets.contains(translation))
        .cloned()
        .collect();
    Ok(NatCheck {
        verified,
        conflicting,
        identities,
        same_target,
    })
}

/// The reasons live publications could not be verified, to append to a
/// refusal they cause; empty when there are none.
pub(crate) fn unverified_publications(
    docker: &manyfw_core::docker::DockerDiscoveryResult,
) -> String {
    let reasons = docker
        .containers
        .iter()
        .flat_map(|container| &container.observed_endpoints)
        .filter_map(|endpoint| match &endpoint.mechanism {
            manyfw_core::docker::PublicationMechanism::Unknown(reason)
                if reason.starts_with(manyfw_core::docker::UNVERIFIED_DNAT_PREFIX) =>
            {
                Some(reason.as_str())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    reasons.into_iter().fold(String::new(), |mut text, reason| {
        text.push_str(&format!(" ({reason})"));
        text
    })
}

/// Whether `docker` was observed completely enough for a plan's Docker
/// revalidations (#65 stage 6, owner decision 2026-12-09, tier 2): complete,
/// or complete but for containers with no identity
/// ([`manyfw_core::backend::docker_complete_except_identities`]; such a
/// container is an anonymous identity of its own, `container:<id>`). A plan
/// with a `docker:` source (`strict`) is matched by identity and keeps the
/// strict rule; every other gap (an inspection failure, a malformed
/// container, a temporal inconsistency, networks not observed, ...) refuses
/// either way.
pub(crate) fn docker_observed_completely(
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    strict: bool,
) -> bool {
    if strict {
        docker.completeness == manyfw_core::docker::Completeness::Complete
            && docker.outcome == manyfw_core::docker::CollectionOutcome::Complete
    } else {
        manyfw_core::backend::docker_complete_except_identities(docker)
    }
}

/// Same-family overlap of two publication host addresses: a wildcard
/// (`None`) covers every address of its family; IPv4 and IPv6 never overlap.
fn publication_addresses_overlap(
    left: Option<std::net::IpAddr>,
    left_family: AddressFamily,
    right: Option<std::net::IpAddr>,
    right_family: AddressFamily,
) -> bool {
    let in_family = |address: Option<std::net::IpAddr>, family| {
        address.is_none_or(|address| address.is_ipv4() == (family == AddressFamily::Ipv4))
    };
    left_family == right_family
        && in_family(left, left_family)
        && in_family(right, right_family)
        && match (left, right) {
            (Some(left), Some(right)) => left == right,
            _ => true,
        }
}

/// Address family of an observed endpoint; `None` when Docker did not say.
fn endpoint_family(
    endpoint: &manyfw_core::docker::ObservedPublishedEndpoint,
) -> Option<AddressFamily> {
    match endpoint.family {
        manyfw_core::docker::IpFamily::Ipv4 => Some(AddressFamily::Ipv4),
        manyfw_core::docker::IpFamily::Ipv6 => Some(AddressFamily::Ipv6),
        manyfw_core::docker::IpFamily::Unspecified => endpoint.host.address.map(|address| {
            if address.is_ipv4() {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            }
        }),
    }
}

fn validate_forward_docker_targets_with(
    plan: &TransactionPlan,
    observed: &manyfw_core::docker::DockerDiscoveryResult,
    verify_nat: impl Fn(&manyfw_linux::DockerNatMapping) -> TxResult<NatCheck>,
) -> TxResult<()> {
    match check_forward_docker_targets_with(plan, observed, verify_nat, ForwardDrift::Targets)? {
        Some(detail) => Err(backend_error(&detail)),
        None => Ok(()),
    }
}

/// What counts as drift between a plan's FORWARD drops and live Docker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardDrift {
    /// Apply: the reviewed plan must still describe the live containers
    /// exactly, addresses included.
    Targets,
    /// `forward-check` on applied drops: they match the publication, so only
    /// a lost or moved publication, the host port now serving another
    /// identity, or another translation to that port is drift. A recreated
    /// or readdressed container, or one with a new container port behind
    /// the same host tuple, is not.
    Publication,
}

/// `Some` means definite drift. An error means the mapping could not be
/// verified; Apply refuses both, but forward-check distinguishes them.
fn check_forward_docker_targets_with(
    plan: &TransactionPlan,
    observed: &manyfw_core::docker::DockerDiscoveryResult,
    verify_nat: impl Fn(&manyfw_linux::DockerNatMapping) -> TxResult<NatCheck>,
    drift: ForwardDrift,
) -> TxResult<Option<String>> {
    use manyfw_core::docker::{
        IpFamily, LifecycleState, NetworkMode, ObservedPublishedEndpoint, OperationalStatus,
        PublicationMechanism, TransportProtocol,
    };
    let forward_rules = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.as_ref())
        // FORWARD rules bound to a Docker publication (v1 drops, schema v2
        // drops and allows); a v2 `cidr:`/`zone:` destination names none,
        // and a `host:published` allow no publication (its targets are
        // checked by `published_target_drift`).
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: manyfw_core::backend::PacketPath::Forward,
                    destination,
                    destination_subnets,
                    ..
                } if destination_subnets.is_empty()
                    && !manyfw_core::is_host_published(destination)
            )
        })
        .collect::<Vec<_>>();
    if forward_rules.is_empty() {
        return Ok(None);
    }

    if !docker_observed_completely(observed, plan_has_docker_sources(plan)) {
        return Err(backend_error("live Docker observation is incomplete"));
    }

    for operation in forward_rules.iter().copied() {
        let PlanOperation::EnsureRule {
            destination: Selector::Docker(selector),
            action: action @ (Action::Deny | Action::Allow),
            family,
            path: manyfw_core::backend::PacketPath::Forward,
            host_port: Some(host_port),
            container_port: Some(container_port),
            publication: Some(PublicationMechanism::Nat),
            protocol,
            container_targets,
            host_address,
            source_subnets,
            destination_interfaces,
            excluded_source_interfaces,
            ..
        } = operation
        else {
            return Err(backend_error(
                "FORWARD operation is not bound to a supported published Docker mapping",
            ));
        };
        // An allow's bridge (verified by name and ifindex before this
        // check): Docker's DNAT may exclude it as ingress. A drop names none.
        let own_bridge = match (action, destination_interfaces.as_slice()) {
            (Action::Allow, [manyfw_core::InterfaceSelector::Exact(bridge)]) => {
                Some(bridge.clone())
            }
            _ => None,
        };
        let expected_protocol = match protocol {
            Protocol::Tcp => TransportProtocol::Tcp,
            Protocol::Udp => TransportProtocol::Udp,
            _ => {
                return Err(backend_error(
                    "FORWARD operation has an unsupported Docker transport protocol",
                ));
            }
        };
        let planned_address: Option<std::net::IpAddr> =
            (**host_address).filter(|address| !address.is_unspecified());
        let expected_family = match family {
            AddressFamily::Ipv4 => IpFamily::Ipv4,
            AddressFamily::Ipv6 => IpFamily::Ipv6,
        };
        let is_selector = |container: &manyfw_core::docker::ContainerObservation| {
            container.logical_identity.as_ref().is_some_and(|identity| {
                identity.value == *selector || identity.value == format!("docker:{selector}")
            })
        };
        let family_addresses = |endpoint: &ObservedPublishedEndpoint| {
            endpoint
                .container_addresses
                .iter()
                .map(|target| target.address)
                .filter(|address| address.is_ipv4() == (*family == AddressFamily::Ipv4))
                .collect::<BTreeSet<_>>()
        };
        // The selector's published endpoints for this protocol, host port,
        // and family.
        let selector_endpoints = observed
            .containers
            .iter()
            .filter(|container| {
                container.operational_status == OperationalStatus::Running
                    && container.lifecycle == LifecycleState::Running
                    && is_selector(container)
            })
            .flat_map(|container| {
                container.observed_endpoints.iter().filter(move |endpoint| {
                    endpoint.instance_id == container.instance.id
                        && matches!(
                            endpoint.mechanism,
                            PublicationMechanism::Nat | PublicationMechanism::Unknown(_)
                        )
                        && matches!(
                            endpoint.network_mode,
                            NetworkMode::Bridge | NetworkMode::Custom(_)
                        )
                        && endpoint.protocol == expected_protocol
                        && endpoint.host.port == *host_port
                        && endpoint.family == expected_family
                })
            })
            .collect::<Vec<_>>();
        let planned_targets = container_targets
            .iter()
            .map(|target| target.address)
            .collect::<BTreeSet<_>>();
        if planned_targets.is_empty() {
            return Err(backend_error(
                "FORWARD operation has no planned Docker target addresses",
            ));
        }
        let mapping = |address: Option<std::net::IpAddr>,
                       container_port: u16,
                       targets: BTreeSet<std::net::IpAddr>| {
            manyfw_linux::DockerNatMapping {
                link_local_to_input: false,
                host_address: address,
                host_port: *host_port,
                protocol: expected_protocol,
                container_port,
                source_subnets: (**source_subnets).clone(),
                targets: targets.into_iter().collect(),
                own_bridge: own_bridge.clone(),
            }
        };
        // Any other identity, an unidentified container (`container:<id>`)
        // included, publishing an overlapping tuple (same family; a
        // wildcard overlaps every address of it) is served through the
        // rule too. It is checked before the drift mode is chosen, in every
        // mode and for allows and drops alike: a final Apply must catch an
        // anonymous publication that appeared after the early Docker
        // comparison. An endpoint whose family Docker did not report is not
        // ruled out.
        let other_identity = observed.containers.iter().any(|container| {
            container.operational_status == OperationalStatus::Running
                && !is_selector(container)
                && container.observed_endpoints.iter().any(|endpoint| {
                    endpoint.protocol == expected_protocol
                        && endpoint.host.port == *host_port
                        && endpoint_family(endpoint).is_none_or(|endpoint_family| {
                            publication_addresses_overlap(
                                endpoint.host.address,
                                endpoint_family,
                                planned_address,
                                *family,
                            )
                        })
                })
        });
        if other_identity {
            return Ok(Some(format!(
                "host port {host_port} is now published by a different identity than {selector}; the rule would match that service too. Rediscover, re-plan, bind, and Apply"
            )));
        }
        // An allow matches the translated container address and port:
        // a recreated or readdressed container is drift for it, whatever
        // the caller checks for drops.
        let drift = if *action == Action::Allow {
            ForwardDrift::Targets
        } else {
            drift
        };
        let mappings = match drift {
            ForwardDrift::Targets => {
                let observed_targets = selector_endpoints
                    .iter()
                    .filter(|endpoint| {
                        endpoint.container_port == *container_port
                            && endpoint.host.address == **host_address
                    })
                    .flat_map(|endpoint| family_addresses(endpoint))
                    .collect::<BTreeSet<_>>();
                // An allow names its container's bridge: its targets'
                // network attachments must hold too, not only their
                // addresses.
                let attachments_moved = *action == Action::Allow
                    && live_allow_attachments(operation, observed)
                        != container_targets
                            .iter()
                            .map(|target| (target.network.clone(), target.address))
                            .collect::<BTreeSet<_>>();
                if observed_targets != planned_targets || attachments_moved {
                    return Ok(Some(format!(
                        "Docker identity, publication, or target addresses changed for {selector} on host port {host_port} since planning; rediscover, re-plan, bind, and Apply{}",
                        unverified_publications(observed)
                    )));
                }
                vec![mapping(**host_address, *container_port, planned_targets)]
            }
            ForwardDrift::Publication => {
                if selector_endpoints.is_empty() {
                    return Ok(Some(format!(
                        "{selector} no longer publishes host port {host_port}; the drop now matches nothing of it. Rediscover, re-plan, bind, and Apply"
                    )));
                }
                // Each drop matches its planned host address (every address
                // of the family when it named none). The plan may drop the
                // same identity, protocol, and port on several addresses:
                // a publication covered by a sibling drop is not drift, but
                // one no planned drop covers has moved or widened.
                let covers = |planned: Option<std::net::IpAddr>,
                              observed: Option<std::net::IpAddr>| {
                    planned.is_none() || observed == planned
                };
                let planned_publications = forward_rules
                    .iter()
                    .filter_map(|other| match other {
                        PlanOperation::EnsureRule {
                            destination: Selector::Docker(other_selector),
                            family: other_family,
                            protocol: other_protocol,
                            host_port: Some(other_port),
                            host_address: other_address,
                            ..
                        } if other_selector == selector
                            && other_family == family
                            && other_protocol == protocol
                            && other_port == host_port =>
                        {
                            Some((**other_address).filter(|address| !address.is_unspecified()))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if selector_endpoints.iter().any(|endpoint| {
                    !planned_publications
                        .iter()
                        .any(|planned| covers(*planned, endpoint.host.address))
                }) {
                    return Ok(Some(format!(
                        "{selector} now publishes host port {host_port} on an address no planned drop matches; the drops no longer cover that publication. Rediscover, re-plan, bind, and Apply"
                    )));
                }
                let own_endpoints = selector_endpoints
                    .iter()
                    .filter(|endpoint| covers(planned_address, endpoint.host.address))
                    .collect::<Vec<_>>();
                if own_endpoints.is_empty() {
                    return Ok(Some(format!(
                        "{selector} no longer publishes host port {host_port} on {}; that drop now matches nothing of it. Rediscover, re-plan, bind, and Apply",
                        planned_address.map_or_else(
                            || "any address".to_owned(),
                            |address| address.to_string()
                        )
                    )));
                }
                // Verify each live publication this drop covers as it is
                // now: its observed address, container port, and container
                // addresses (siblings are verified by their own drops).
                let mut mappings = Vec::new();
                for endpoint in own_endpoints {
                    let targets = family_addresses(endpoint);
                    if targets.is_empty() {
                        return Err(backend_error(&format!(
                            "the live publication of {selector} on host port {host_port} has no container address to verify"
                        )));
                    }
                    mappings.push(mapping(
                        endpoint.host.address,
                        endpoint.container_port,
                        targets,
                    ));
                }
                mappings
            }
        };
        for mapping in mappings {
            let nat = verify_nat(&mapping)?;
            // A drop covers the same service whichever manager translated to
            // its own target (v1's historical reading, kept for every drop);
            // an allow admits only Docker's verified translation.
            let conflicting = nat
                .conflicting
                .iter()
                .filter(|translation| {
                    *action == Action::Allow || !nat.same_target.contains(translation)
                })
                .collect::<Vec<_>>();
            if let Some(translation) = conflicting.first() {
                return Ok(Some(format!(
                    "another destination translation may apply to {} port {host_port} published by {selector} ({translation}); a FORWARD drop matches every connection translated to that port, whichever manager translated it, so it would block that one too. Remove the translation, then re-plan, bind, and Apply",
                    match expected_protocol {
                        TransportProtocol::Tcp => "tcp",
                        TransportProtocol::Udp => "udp",
                    }
                )));
            }
            if !nat.verified {
                return Err(backend_error(
                    "live firewall state does not verify the planned Docker DNAT mapping",
                ));
            }
            // An allow excludes exactly the ingress its DNAT excludes: a
            // live DNAT excluding other interfaces translates other traffic
            // than the reviewed allow admits.
            if *action == Action::Allow {
                let planned = excluded_source_interfaces
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>();
                if let Some(identity) = nat.identities.iter().find(|identity| {
                    identity
                        .excluded_ingress
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        != planned
                }) {
                    return Ok(Some(format!(
                        "the live DNAT of {selector} on host port {host_port} excludes the input interfaces {:?}, where the reviewed allow excludes {planned:?}; rediscover, re-plan, bind, and Apply",
                        identity.excluded_ingress
                    )));
                }
            }
        }
    }
    Ok(None)
}

impl TransactionBackend for NftBackend {
    fn change_artifact(&self, plan: &TransactionPlan) -> TxResult<Option<ChangeArtifact>> {
        self.change_artifact_for(plan).map(Some)
    }

    fn restore_checkpoint_after_reboot(&self, record: &TransactionRecord) -> TxResult<bool> {
        use manyfw_core::transaction::{Clock, LinuxClock};
        let Some(deadline) = record.confirmed_deadline.as_ref() else {
            return Ok(false);
        };
        let now = LinuxClock.now()?;
        if deadline.boot_id.is_empty() || now.boot_id.is_empty() || deadline.boot_id == now.boot_id
        {
            return Ok(false);
        }
        let checkpoint = record
            .checkpoint
            .as_ref()
            .ok_or(TransactionError::CorruptCheckpoint)?;
        if checkpoint.owned_resources.is_empty() {
            return Ok(false);
        }
        Self::require_ready()?;
        let arm_path = recovery_arm_path(
            &std::path::Path::new(STORE).join("arm"),
            &record.plan.transaction_id,
        )
        .ok_or(TransactionError::OwnershipChanged)?;
        let request: serde_json::Value = serde_json::from_slice(
            &std::fs::read(arm_path).map_err(|error| TransactionError::Store(error.to_string()))?,
        )
        .map_err(|_| TransactionError::CorruptCheckpoint)?;
        let Some(saved) = authorized_reboot_script(record, &request, &now.boot_id)? else {
            return Ok(false);
        };
        if reboot_checkpoint_already_restored(
            &record.plan,
            &self.ruleset()?,
            self.owned_table()?.as_deref(),
            saved,
        )? {
            return Ok(true);
        }
        let before = absent_reboot_fingerprint(self.ruleset()?)?;
        // Recheck absence and full current state immediately before the atomic,
        // create-only scoped batch. nft's create refuses a racing table creator.
        if absent_reboot_fingerprint(self.ruleset()?)? != before {
            return Err(TransactionError::OwnershipChanged);
        }
        run_nft_json(
            &reboot_restore_script(saved)?,
            &record.plan.ownership_domain,
        )?;
        let restored = self
            .owned_table()?
            .ok_or(TransactionError::OwnershipChanged)?;
        if !owned_table_json_equal(&restored, saved)? {
            return Err(TransactionError::OwnershipChanged);
        }
        Ok(true)
    }

    fn preflight(&self, plan: &TransactionPlan) -> TxResult<()> {
        Self::require_apply_ready()?;
        Self::verify_recovery_arm_directory()?;
        self.validate_plan(plan)?;
        check_owned_state_binding(plan, self.owned_table()?.as_deref())?;
        validate_live_forward_targets(plan)?;
        Ok(())
    }

    fn arm_recovery(
        &self,
        plan: &TransactionPlan,
        checkpoint: &Checkpoint,
        deadline: &manyfw_core::transaction::ConfirmationDeadline,
    ) -> TxResult<()> {
        NftBackend::arm_recovery(self, plan, checkpoint, deadline)
    }

    fn checkpoint(&self, plan: &TransactionPlan) -> TxResult<Checkpoint> {
        self.validate_plan(plan)?;
        let table = self.owned_table()?;
        // Last pre-mutation read of the owned table under the transaction
        // lock; the whole-ruleset fingerprint check before apply covers any
        // later change.
        check_owned_state_binding(plan, table.as_deref())?;
        ensure_restorable_owned_table(table.as_deref())?;
        let mut owned_resources = BTreeMap::new();
        if let Some(table) = table {
            owned_resources.insert(format!("inet {TABLE}"), table);
        }
        bound_checkpoint(
            plan,
            owned_resources,
            &self.ruleset()?,
            || Ok(self.change_artifact_for(plan)?.document),
            || self.readmits(plan, &plan.ownership_fingerprint),
        )
    }

    fn current_fingerprint(&self, _domain: &str) -> TxResult<String> {
        self.transaction_fingerprint()
    }

    fn state_is(&self, current: &str, expected: &str) -> bool {
        state_is(current, expected)
    }

    fn readmits(&self, plan: &TransactionPlan, expected: &str) -> TxResult<bool> {
        if fingerprint_parts(expected).0.is_none() {
            return Ok(false);
        }
        readmitted(expected, &Self::capture_admission(plan)?, |captured| {
            self.validate_captured(plan, captured)
        })
    }

    fn owned_rollback_state(
        &self,
        record: &TransactionRecord,
    ) -> TxResult<Option<manyfw_core::transaction::OwnedRollbackState>> {
        // A read failure is reported as itself and refuses; a marked table
        // that fails verification is a changed owned state.
        let current = match self.inspect_owned_table() {
            Err(TransactionError::OwnershipChanged) => {
                return Ok(Some(if record_has_current_recovery_semantics(record) {
                    manyfw_core::transaction::OwnedRollbackState::Changed
                } else {
                    manyfw_core::transaction::OwnedRollbackState::Unsupported
                }));
            }
            other => other?,
        };
        classify_owned_table(record, current.as_ref()).map(Some)
    }

    fn automatic_recovery_blocked(&self, record: &TransactionRecord) -> Option<String> {
        (!record_has_current_recovery_semantics(record)).then(|| {
            let id = &record.plan.transaction_id;
            format!(
                "transaction {id} was created by a ManyFW without the current recovery semantics ({RECOVERY_SEMANTICS}); an nft batch it submitted may still be running without holding the transaction lock, and its owned state may be in a format this build cannot verify. Upgrades must be quiescent. Make sure no nft process of that transaction is still running (wait for it or kill it), check the inet manyfw table, then run `manyfw recover --rollback {id}`"
            )
        })
    }

    fn rollback_if_fingerprint(
        &self,
        expected: &str,
        record: &TransactionRecord,
        checkpoint: &Checkpoint,
    ) -> TxResult<()> {
        // One listing decides both: the whole-ruleset comparison, and the
        // handle the restore deletes. A table replaced after this listing no
        // longer has that handle, so the atomic batch fails.
        fingerprint_guarded_rollback(
            expected,
            checkpoint,
            || self.ruleset(),
            |document| run_nft_json(document, &record.plan.ownership_domain),
        )
    }

    fn rollback_owned(&self, record: &TransactionRecord, checkpoint: &Checkpoint) -> TxResult<()> {
        // List once, prove `AsApplied` on that listing, and delete by the
        // handle of that same verified table. A table replaced after the
        // runner's classification refuses here; one replaced after this
        // listing no longer has the handle, so the atomic batch fails.
        let current = self.inspect_owned_table()?;
        run_nft_json(
            &as_applied_rollback_document(record, current.as_ref(), checkpoint)?,
            &record.plan.ownership_domain,
        )
    }

    fn is_checkpoint_restored(
        &self,
        _plan: &TransactionPlan,
        checkpoint: &Checkpoint,
    ) -> TxResult<bool> {
        // A kernel reboot can erase the ManyFW table while other managers
        // independently rebuild foreign tables. If the checkpoint contained
        // no ManyFW table, absence is already the requested scoped state and
        // requires no potentially destructive restoration.
        if checkpoint_is_restored(checkpoint, self.owned_table()?.is_some()) {
            return Ok(true);
        }
        Ok(state_is(
            &self.transaction_fingerprint()?,
            &checkpoint.owner_fingerprint,
        ))
    }

    fn apply(&self, plan: &TransactionPlan) -> TxResult<ApplyReport> {
        self.validate_plan(plan)?;
        let artifact = self.change_artifact_for(plan)?;
        run_after_forward_revalidation(
            plan,
            || validate_live_forward_targets(plan),
            || run_nft_json(&artifact.document, &plan.ownership_domain),
        )?;
        // No record holds what the foreign state was: Apply runs
        // `apply_record`, which judges it.
        Ok(ApplyReport {
            complete: true,
            ownership_fingerprint: self.transaction_fingerprint()?,
            foreign: ForeignMove::Unchanged,
        })
    }

    fn apply_record(
        &self,
        record: &TransactionRecord,
        artifact: Option<&ChangeArtifact>,
        before_mutation: &dyn Fn() -> TxResult<()>,
    ) -> TxResult<ApplyReport> {
        // Everything before the nft batch only reads state. A refusal here
        // changed nothing and must not be recovered as a possible mutation.
        let artifact = self
            .admit_persisted_artifact(record, artifact)
            .map_err(refused_before_mutation)?;
        run_after_forward_revalidation(
            &record.plan,
            || validate_live_forward_targets(&record.plan).map_err(refused_before_mutation),
            || {
                submit_after_guard(
                    || PreparedNftBatch::prepare(&artifact.document, &record.plan.ownership_domain),
                    before_mutation,
                    PreparedNftBatch::abandon,
                    PreparedNftBatch::submit,
                )
            },
        )?;
        let after = self.ruleset()?;
        let ownership_fingerprint = ruleset_fingerprint(&after)?;
        let foreign = foreign_since_checkpoint(
            &record
                .checkpoint
                .as_ref()
                .ok_or(TransactionError::CorruptCheckpoint)?
                .foreign_resources,
            &after,
            || self.readmits(&record.plan, &ownership_fingerprint),
        )?;
        Ok(ApplyReport {
            complete: true,
            ownership_fingerprint,
            foreign,
        })
    }

    fn verify(&self, plan: &TransactionPlan) -> TxResult<()> {
        self.validate_plan(plan)?;
        self.verify_owned_rules(plan)
    }

    fn rollback(&self, checkpoint: &Checkpoint) -> TxResult<()> {
        let current = self.inspect_owned_table()?;
        match rollback_document(current.as_ref(), checkpoint)? {
            Some(document) => run_nft_json(&document, OWNERSHIP_DOMAIN),
            None => Ok(()),
        }
    }

    fn rollback_interrupted(
        &self,
        plan: &TransactionPlan,
        checkpoint: &Checkpoint,
    ) -> TxResult<()> {
        // The apply batch is atomic, but a crash can occur after kernel commit
        // and before the post-apply fingerprint is durable. In that narrow gap,
        // recover only for the simple operation subset whose full nft JSON
        // expressions can be independently reconstructed and compared below.
        // Recovery must not depend on the plan still being admissible: a
        // foreign drop added after commit cannot block restoring the checkpoint.
        self.validate_plan_structure(plan)?;
        self.verify_owned_rules(plan)?;
        // The guard and the delete handle come from the same listing.
        let state = self.ruleset()?;
        guarded_interrupted_rollback(plan, checkpoint, &state, || {
            match rollback_document(owned_table_in_ruleset(&state)?.as_ref(), checkpoint)? {
                Some(document) => run_nft_json(&document, &plan.ownership_domain),
                None => Ok(()),
            }
        })
    }
}

/// What a recovery worker runs: the recovery semantics, the package
/// version, and the SHA-256 of its executable image. Apply refuses, before
/// any change, to proceed on an acknowledgement from a worker whose identity
/// differs from its own: upgrades must be quiescent (no pending transaction,
/// worker restarted on the new binary), and no cross-version recovery is
/// attempted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryIdentity {
    pub(crate) semantics: String,
    pub(crate) version: String,
    pub(crate) build: String,
}

impl RecoveryIdentity {
    /// The identity of the running executable (`/proc/self/exe`, which is
    /// the image this process runs even if the file was replaced since).
    pub(crate) fn this_build() -> TxResult<Self> {
        static BUILD: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
        let build = BUILD
            .get_or_init(|| {
                std::fs::read("/proc/self/exe")
                    .map(|image| format!("sha256:{:x}", Sha256::digest(&image)))
                    .map_err(|error| format!("cannot read the running executable: {error}"))
            })
            .clone()
            .map_err(|error| backend_error(&error))?;
        Ok(Self {
            semantics: RECOVERY_SEMANTICS.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            build,
        })
    }

    /// Fields the worker adds to its acknowledgement.
    pub(crate) fn acknowledgement_fields(&self) -> serde_json::Value {
        serde_json::json!({
            "recovery_semantics": self.semantics,
            "manyfw_version": self.version,
            "manyfw_build": self.build,
        })
    }
}

/// Accepts a worker acknowledgement only for this exact arm request, from a
/// worker with the same recovery identity as this CLI.
fn check_recovery_acknowledgement(
    value: &serde_json::Value,
    plan: &TransactionPlan,
    checkpoint: &Checkpoint,
    request: &serde_json::Value,
    identity: &RecoveryIdentity,
) -> TxResult<()> {
    if value["transaction_id"] != plan.transaction_id
        || value["ownership_domain"] != plan.ownership_domain
        || value["armed"] != true
        || value["checkpoint_digest"] != checkpoint.integrity
        || value["boot_id"] != request["boot_id"]
        || value["deadline_wall"] != request["deadline_wall"]
    {
        return Err(backend_error("recovery arm acknowledgement mismatch"));
    }
    if value["recovery_semantics"] != identity.semantics.as_str()
        || value["manyfw_version"] != identity.version.as_str()
        || value["manyfw_build"] != identity.build.as_str()
    {
        return Err(backend_error(&format!(
            "the recovery supervisor runs a different ManyFW build (semantics {}, version {}, build {}) than this CLI (semantics {}, version {}, build {}); upgrades must be quiescent: with no pending transaction, restart the recovery supervisor on the installed binary, then Apply again",
            value["recovery_semantics"].as_str().unwrap_or("unknown"),
            value["manyfw_version"].as_str().unwrap_or("unknown"),
            value["manyfw_build"].as_str().unwrap_or("unknown"),
            identity.semantics,
            identity.version,
            identity.build,
        )));
    }
    Ok(())
}

pub(crate) fn recovery_arm_path(
    arm_dir: &std::path::Path,
    transaction_id: &str,
) -> Option<std::path::PathBuf> {
    if transaction_id.is_empty()
        || !transaction_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return None;
    }
    Some(arm_dir.join(format!("{transaction_id}.json")))
}

pub(crate) fn recovery_arm_matches_record(
    request: &serde_json::Value,
    record: &TransactionRecord,
) -> bool {
    let Some(checkpoint) = record.checkpoint.as_ref() else {
        return false;
    };
    let Some(request_boot) = request["boot_id"].as_str().filter(|boot| !boot.is_empty()) else {
        return false;
    };
    let Some(persisted_deadline) = record.confirmed_deadline.as_ref() else {
        return false;
    };
    request["transaction_id"].as_str() == Some(record.plan.transaction_id.as_str())
        && request["checkpoint_digest"].as_str() == Some(checkpoint.integrity.as_str())
        && request["deadline_seconds"].as_u64() == Some(record.plan.deadline_seconds.clamp(1, 300))
        && request["ownership_domain"].as_str() == Some(record.plan.ownership_domain.as_str())
        && request_boot == persisted_deadline.boot_id
        && request["deadline_wall"].as_u64() == Some(persisted_deadline.wall_clock_deadline_seconds)
}

impl NftBackend {
    fn verify_interrupted_plan(plan: &TransactionPlan, state: &serde_json::Value) -> TxResult<()> {
        verify_owned_table_json(state)?;
        if layout_v2::is_v2_plan(plan) {
            return layout_v2::verify_listing(plan, state);
        }
        let mut expected = Vec::new();
        let mut forward_expected = Vec::new();
        let mut defaults = Vec::new();
        let default_denied_families = managed_input_default_denied_families(plan);
        for operation in &plan.operations {
            match operation.planned_operation.as_ref() {
                Some(PlanOperation::SetManagedDefault {
                    action: Action::Allow,
                    path: manyfw_core::backend::PacketPath::Input,
                    ..
                }) => {}
                Some(PlanOperation::EnsureRule {
                    source_subnets,
                    path: manyfw_core::backend::PacketPath::Input,
                    family,
                    action: Action::Deny,
                    protocol: Protocol::Tcp,
                    ports: PortScope::Specific(ranges),
                    host_address,
                    source_interfaces,
                    ..
                }) if source_subnets.len() == 1
                    && source_interfaces.len() <= 1
                    && source_interfaces.iter().all(|interface| matches!(interface, manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name)))
                    && ranges.len() == 1
                    && host_address.as_ref().is_none()
                    && ranges[0].start == ranges[0].end
                    && source_subnets[0].prefix_len()
                        == if *family == AddressFamily::Ipv4 {
                            32
                        } else {
                            128
                        }
                    && source_subnets[0].addr().is_ipv4() == (*family == AddressFamily::Ipv4) =>
                {
                    let address_protocol = if *family == AddressFamily::Ipv4 {
                        "ip"
                    } else {
                        "ip6"
                    };
                    let (comment_prefix, mut expression) = (
                        "manyfw-rule-v1-",
                        serde_json::json!([
                            {"match": {
                                "op": "==",
                                "left": {"payload": {"protocol": address_protocol, "field": "saddr"}},
                                "right": source_subnets[0].addr().to_string()
                            }},
                            {"match": {
                                "op": "==",
                                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                                "right": ranges[0].start
                            }},
                            {"drop": null}
                        ]),
                    );
                    if let Some(manyfw_core::InterfaceSelector::Exact(name)) = source_interfaces.first() {
                        expression.as_array_mut().unwrap().insert(1, serde_json::json!({"match": {
                            "op": "==", "left": {"meta": {"key": "iifname"}}, "right": name
                        }}));
                    }
                    let marker = fingerprint(
                        &serde_json::to_string(operation.planned_operation.as_ref().unwrap())
                            .unwrap_or_default(),
                    );
                    expected.push((format!("{comment_prefix}{marker}"), expression));
                }
                Some(
                    typed @ PlanOperation::EnsureRule {
                        path: manyfw_core::backend::PacketPath::Input,
                        ..
                    },
                ) => {
                    let marker = fingerprint(&serde_json::to_string(typed).unwrap_or_default());
                    expected.push((format!("manyfw-rule-v1-{marker}"), expected_rule_expression(typed)?));
                }
                Some(
                    typed @ PlanOperation::EnsureRule {
                        path: manyfw_core::backend::PacketPath::Forward,
                        action: Action::Deny,
                        ..
                    },
                ) => {
                    let marker = fingerprint(&serde_json::to_string(typed).unwrap_or_default());
                    forward_expected
                        .push((format!("manyfw-rule-v1-{marker}"), expected_rule_expression(typed)?));
                }
                Some(typed @ PlanOperation::SetManagedDefault {
                    action: Action::Deny,
                    path: manyfw_core::backend::PacketPath::Input,
                    family,
                    ..
                }) => {
                    let marker = fingerprint(&serde_json::to_string(typed).unwrap_or_default());
                    defaults.push((format!("manyfw-default-v1-{marker}"), serde_json::json!([
                        {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":if *family == AddressFamily::Ipv4 {"ipv4"} else {"ipv6"}}},
                        {"drop":null}
                    ])));
                }
                _ => return Err(TransactionError::PostApplyFingerprintUnavailable),
            }
        }
        if !default_denied_families.is_empty() {
            expected.extend(
                default_deny_exception_rules(
                    default_denied_families.contains(&AddressFamily::Ipv6),
                )
                .into_iter()
                .map(|(comment, expression)| (comment.to_owned(), expression)),
            );
        }
        expected.extend(defaults);
        let input_rule_count = expected.len();
        let expects_forward_chain = !forward_expected.is_empty();
        if expects_forward_chain {
            expected.push((
                "manyfw-forward-exception-v1-established-related".into(),
                forward_established_related_expression(),
            ));
            expected.extend(forward_expected);
        }
        let has_forward_chain = state["nftables"].as_array().is_some_and(|objects| {
            objects
                .iter()
                .any(|object| object["chain"]["name"] == "forward")
        });
        if has_forward_chain != expects_forward_chain {
            return Err(TransactionError::OwnershipChanged);
        }
        let mut actual = Vec::new();
        let mut comments = BTreeSet::new();
        for rule in state["nftables"].as_array().into_iter().flatten() {
            let Some(rule) = rule.get("rule") else {
                continue;
            };
            let comment = rule["comment"]
                .as_str()
                .ok_or(TransactionError::OwnershipChanged)?;
            let expected_chain = if actual.len() < input_rule_count {
                "input"
            } else {
                "forward"
            };
            if rule["chain"] != expected_chain || !comments.insert(comment.to_owned()) {
                return Err(TransactionError::OwnershipChanged);
            }
            actual.push((comment.to_owned(), rule["expr"].clone()));
        }
        if actual.len() != expected.len()
            || actual.iter().zip(&expected).any(
                |((actual_comment, actual_expr), (expected_comment, expected_expr))| {
                    actual_comment != expected_comment
                        || if actual_comment == "manyfw-exception-v1-icmpv6-control" {
                            !verified_icmpv6_control_expression(actual_expr)
                        } else if actual_comment == layout_v2::INPUT_DHCPV6 {
                            !verified_dhcpv6_client_expression(actual_expr)
                        } else if matches!(
                            actual_comment.as_str(),
                            "manyfw-exception-v1-established-related"
                                | "manyfw-forward-exception-v1-established-related"
                        ) {
                            !verified_established_related_expression(actual_expr)
                        } else {
                            !listed_expression_matches(actual_expr, expected_expr)
                        }
                },
            )
        {
            return Err(TransactionError::OwnershipChanged);
        }
        Ok(())
    }
}

/// Whether a listed owned rule's expressions are the emitted `expected`
/// ones. In an inet table an `ip`/`ip6` header match depends on the packet
/// family, so a `meta nfproto` match of that family before it is redundant:
/// nft keeps it in the bytecode but `nft --json list` omits it (KVM run
/// 47845070654: the first OUTPUT Apply, `meta nfproto ipv4 ip daddr ...
/// drop`, failed its own post-apply verification as "ownership changed" and
/// rolled back). Exactly that form is accepted besides the emitted one: the
/// expected expressions without their leading `meta nfproto` match, when a
/// later match reads the header of that family. Any other difference
/// refuses.
pub(super) fn listed_expression_matches(
    actual: &serde_json::Value,
    expected: &serde_json::Value,
) -> bool {
    if actual == expected {
        return true;
    }
    // nft may list an anonymous set of interface names in another order
    // (the `oifname != { ... }` of a `docker:` source, #65 stage 5): such
    // sets compare as sorted lists, nothing else changes.
    let (actual, expected) = (
        &sorted_interface_sets(actual),
        &sorted_interface_sets(expected),
    );
    if actual == expected {
        return true;
    }
    let (Some(actual), Some(expected)) = (actual.as_array(), expected.as_array()) else {
        return false;
    };
    let Some((first, rest)) = expected.split_first() else {
        return false;
    };
    let header = if *first
        == serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv4"}})
    {
        "ip"
    } else if *first
        == serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"ipv6"}})
    {
        "ip6"
    } else {
        return false;
    };
    // A family-specific NAT statement (`dnat ip to`, `snat ip to`) and a
    // `ct original ip daddr` match (#65 stage 4) imply the family as a
    // header match does.
    let original = format!("{header} daddr");
    rest.iter().any(|item| {
        item["match"]["left"]["payload"]["protocol"] == header
            || item["match"]["left"]["ct"]["key"] == original.as_str()
            || item["dnat"]["family"] == header
            || item["snat"]["family"] == header
    }) && actual.as_slice() == rest
}

/// `expressions` with every `meta iifname`/`oifname` match against a set of
/// names holding that set sorted.
fn sorted_interface_sets(expressions: &serde_json::Value) -> serde_json::Value {
    let mut expressions = expressions.clone();
    for item in expressions.as_array_mut().into_iter().flatten() {
        let Some(matcher) = item.get_mut("match") else {
            continue;
        };
        if !matches!(
            matcher["left"]["meta"]["key"].as_str(),
            Some("iifname" | "oifname")
        ) {
            continue;
        }
        if let Some(names) = matcher
            .get_mut("right")
            .and_then(|right| right.get_mut("set"))
            .and_then(serde_json::Value::as_array_mut)
        {
            if names.iter().all(serde_json::Value::is_string) {
                names.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
            }
        }
    }
    expressions
}

fn verified_icmpv6_control_expression(expression: &serde_json::Value) -> bool {
    let Some(expressions) = expression.as_array() else {
        return false;
    };
    if expressions.len() != 2 || expressions[1] != serde_json::json!({"accept":null}) {
        return false;
    }
    let predicate = &expressions[0]["match"];
    predicate["op"] == "=="
        && predicate["left"] == serde_json::json!({"payload":{"protocol":"icmpv6","field":"type"}})
        && predicate["right"]["set"].as_array().is_some_and(|types| {
            let actual = types
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<BTreeSet<_>>();
            let expected = [
                "nd-neighbor-solicit",
                "nd-neighbor-advert",
                "nd-router-solicit",
                "nd-router-advert",
            ]
            .into_iter()
            .collect::<BTreeSet<_>>();
            actual.len() == types.len() && actual == expected
        })
}

fn verified_established_related_expression(expression: &serde_json::Value) -> bool {
    // `nft --json list` canonicalizes the emitted `in`-set match to `==` with
    // the same set. Accept that listed representation only with the exact
    // established/related set and terminal accept; live packet evidence covers
    // the kernel semantics of this canonical form.
    let Some(expressions) = expression.as_array() else {
        return false;
    };
    if expressions.len() != 2 || expressions[1] != serde_json::json!({"accept":null}) {
        return false;
    }
    let predicate = &expressions[0]["match"];
    if predicate["left"] != serde_json::json!({"ct":{"key":"state"}})
        || !matches!(predicate["op"].as_str(), Some("in" | "=="))
    {
        return false;
    }
    let Some(states) = predicate["right"]["set"].as_array() else {
        return false;
    };
    let actual = states
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<BTreeSet<_>>();
    let expected = ["established", "related"]
        .into_iter()
        .collect::<BTreeSet<_>>();
    actual.len() == states.len() && actual == expected
}

/// The one rule expression of an operation that references no source-set
/// pair. A `docker:` source's accept is emitted twice, once per set of its
/// pair ([`expected_rule_expressions`]): asking for the one is refused.
fn expected_rule_expression(operation: &PlanOperation) -> TxResult<serde_json::Value> {
    expected_rule_expression_in(operation, RuleVariant::Only)
}

/// Which of an operation's rules an expression is.
#[derive(Debug, Clone, Copy)]
enum RuleVariant {
    /// The operation's one rule.
    Only,
    /// The accept of one set of a `docker:` source's pair.
    Slot(manyfw_core::backend::SetSlot),
    /// A `docker:*` accept of the exact bridge names.
    ExactBridges,
    /// A `docker:*` accept of one bridge name pattern, a `bridge` link.
    BridgePattern(&'static str),
}

/// Every rule expression an operation is emitted as: one, or for a `docker:`
/// source's accept two, identical but for the set of the pair they reference
/// (`saddr @…_a`, then `saddr @…_b`), under one comment.
fn expected_rule_expressions(operation: &PlanOperation) -> TxResult<Vec<serde_json::Value>> {
    match operation {
        PlanOperation::EnsureRule {
            source_set: Some(_),
            ..
        } => manyfw_core::backend::SetSlot::BOTH
            .into_iter()
            .map(|slot| expected_rule_expression_in(operation, RuleVariant::Slot(slot)))
            .collect(),
        PlanOperation::EnsureRule { source, .. } if manyfw_core::is_any_container(source) => {
            std::iter::once(RuleVariant::ExactBridges)
                .chain(
                    manyfw_core::backend::DOCKER_BRIDGE_PATTERNS
                        .into_iter()
                        .map(RuleVariant::BridgePattern),
                )
                .map(|variant| expected_rule_expression_in(operation, variant))
                .collect()
        }
        _ => Ok(vec![expected_rule_expression(operation)?]),
    }
}

fn expected_rule_expression_in(
    operation: &PlanOperation,
    variant: RuleVariant,
) -> TxResult<serde_json::Value> {
    let slot = match variant {
        RuleVariant::Slot(slot) => Some(slot),
        _ => None,
    };
    use serde_json::{Value, json};
    let PlanOperation::EnsureRule {
        source,
        destination,
        source_subnets,
        source_interfaces,
        excluded_source_interfaces,
        family,
        path,
        host_address,
        host_port,
        container_targets,
        container_port,
        protocol,
        ports,
        action,
        publication,
        destination_subnets,
        destination_interfaces,
        source_set,
        excluded_destination_interfaces,
        ..
    } = operation
    else {
        return Err(TransactionError::PostApplyFingerprintUnavailable);
    };
    fn collection(mut values: Vec<Value>) -> Value {
        if values.len() == 1 {
            values.remove(0)
        } else {
            json!({"set":values})
        }
    }
    fn condition(left: Value, right: Value) -> Value {
        json!({"match":{"op":"==","left":left,"right":right}})
    }
    let address_protocol = if *family == AddressFamily::Ipv4 {
        "ip"
    } else {
        "ip6"
    };
    let networks = |networks: &[ipnet::IpNet]| -> Value {
        collection(
            networks
                .iter()
                .map(|network| {
                    if network.prefix_len() == if network.addr().is_ipv4() { 32 } else { 128 } {
                        json!(network.addr().to_string())
                    } else {
                        json!({"prefix":{"addr":network.network().to_string(),"len":network.prefix_len()}})
                    }
                })
                .collect(),
        )
    };
    let interface_names = |interfaces: &[manyfw_core::InterfaceSelector]| -> TxResult<Value> {
        Ok(collection(
            interfaces
                .iter()
                .map(|interface| match interface {
                    manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name) => {
                        Ok(json!(name))
                    }
                    _ => Err(TransactionError::PostApplyFingerprintUnavailable),
                })
                .collect::<TxResult<Vec<_>>>()?,
        ))
    };
    // Schema v2: a destination network match (rank Destination) and, on
    // FORWARD, an output interface match (rank OutputInterface).
    if destination_subnets
        .iter()
        .any(|network| network.addr().is_ipv4() != (*family == AddressFamily::Ipv4))
        || (*path == manyfw_core::backend::PacketPath::Input && !destination_interfaces.is_empty())
    {
        return Err(TransactionError::PostApplyFingerprintUnavailable);
    }
    let output = *path == manyfw_core::backend::PacketPath::Output;
    // An OUTPUT rule (#65 stage 3) matches no ingress interface and no
    // publication.
    if output
        && (!source_interfaces.is_empty()
            || !excluded_source_interfaces.is_empty()
            || host_address.is_some()
            || host_port.is_some()
            || container_port.is_some()
            || publication.is_some())
    {
        return Err(TransactionError::PostApplyFingerprintUnavailable);
    }
    // `docker:*` is one of its bridge variants; `host:published` is a
    // tcp/udp allow of host ports with no publication of its own.
    let any_container = manyfw_core::is_any_container(source);
    let published = manyfw_core::is_host_published(destination);
    if any_container
        != matches!(
            variant,
            RuleVariant::ExactBridges | RuleVariant::BridgePattern(_)
        )
        || (any_container
            && (*action != Action::Allow
                || *path != manyfw_core::backend::PacketPath::Input
                || !source_subnets.is_empty()
                || source_set.is_some()))
        || (published
            && (*action != Action::Allow
                || output
                || !matches!(protocol, Protocol::Tcp | Protocol::Udp)
                || publication.is_some()
                || !container_targets.is_empty()
                || host_address.is_some()
                || host_port.is_some()
                || container_port.is_some()
                || !destination_subnets.is_empty()
                || !destination_interfaces.is_empty()
                || !excluded_source_interfaces.is_empty()
                || !excluded_destination_interfaces.is_empty()
                // Open to every source: individually listed ports only.
                || (manyfw_core::backend::published_every_address(operation)
                    && !manyfw_core::listed_ports_only(ports))))
    {
        return Err(TransactionError::PostApplyFingerprintUnavailable);
    }
    let mut expressions = Vec::new();
    let every_address = manyfw_core::backend::published_every_address(operation);
    if (any_container || every_address) && *family == AddressFamily::Ipv4 {
        let excluded = manyfw_core::backend::docker_star_excluded_sources();
        expressions.push(json!({"match":{
            "op":"!=",
            "left":{"payload":{"protocol":"ip","field":"saddr"}},
            "right":{"prefix":{"addr":excluded.network().to_string(),"len":excluded.prefix_len()}}
        }}));
    } else if source_subnets.is_empty() || every_address {
        // nft 1.0.9 removes this redundant family dependency when an
        // ICMP protocol or family-specific reject already establishes it.
        if !matches!(protocol, Protocol::Icmp | Protocol::Icmpv6) && *action != Action::Reject {
            expressions.push(condition(
                json!({"meta":{"key":"nfproto"}}),
                json!(if *family == AddressFamily::Ipv4 {
                    "ipv4"
                } else {
                    "ipv6"
                }),
            ));
        }
    } else {
        let values = source_subnets.iter().map(|network| {
            if network.prefix_len() == if network.addr().is_ipv4() {32} else {128} {
                json!(network.addr().to_string())
            } else {
                json!({"prefix":{"addr":network.network().to_string(),"len":network.prefix_len()}})
            }
        }).collect();
        expressions.push(condition(
            json!({"payload":{"protocol":address_protocol,"field":"saddr"}}),
            collection(values),
        ));
    }
    // A `docker:` source (#65 stage 5, ADR-0007 4.6): its owned set, after
    // the planned subnets it can only narrow, before its bridges.
    match (source, source_set.as_deref()) {
        (Selector::Docker(_), Some(set))
            if manyfw_core::backend::docker_source_shape_violation(operation).is_none()
                && set.family == *family
                && !source_subnets.is_empty()
                && slot.is_some() =>
        {
            let slot = slot.expect("checked above");
            expressions.push(condition(
                json!({"payload":{"protocol":address_protocol,"field":"saddr"}}),
                json!(format!(
                    "@{}",
                    manyfw_core::backend::docker_source_slot_name(&set.name, slot)
                )),
            ));
        }
        (Selector::Docker(_), _) | (_, Some(_)) if !any_container => {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        _ => {}
    }
    if any_container {
        let (exact, patterns) = docker_ingress_names(source_interfaces)?;
        match variant {
            RuleVariant::ExactBridges => {
                expressions.push(condition(
                    json!({"meta":{"key":"iifname"}}),
                    collection(exact.into_iter().map(Value::from).collect()),
                ));
                // Docker's networks are bridges: nothing else of that name.
                expressions.push(bridge_kind_match());
            }
            RuleVariant::BridgePattern(pattern) if patterns.contains(&pattern) => {
                expressions.extend(bridge_pattern_matches(pattern));
            }
            _ => return Err(TransactionError::PostApplyFingerprintUnavailable),
        }
        // Never a loopback destination, whatever `route_localnet` a bridge
        // has (a `host:published` accept excludes it below).
        if !published {
            let (loopback_family, loopback) = loopback_value(*family);
            expressions.push(json!({"match":{
                "op":"!=",
                "left":{"payload":{"protocol":loopback_family,"field":"daddr"}},
                "right":loopback
            }}));
        }
    } else if !source_interfaces.is_empty() {
        let names = source_interfaces
            .iter()
            .map(|interface| match interface {
                manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name) => {
                    Ok(json!(name))
                }
                _ => Err(TransactionError::PostApplyFingerprintUnavailable),
            })
            .collect::<TxResult<Vec<_>>>()?;
        expressions.push(condition(
            json!({"meta":{"key":"iifname"}}),
            collection(names),
        ));
    }
    // A v2 allow to a published service excludes the one input interface
    // its verified DNAT excludes (the target network's bridge, which is the
    // allow's own output bridge), so it matches exactly the traffic the DNAT
    // translates (#65 stage-2 Opus audit).
    match excluded_source_interfaces.as_slice() {
        [] => {}
        [bridge]
            if *path == manyfw_core::backend::PacketPath::Forward
                && *action == Action::Allow
                && publication.is_some()
                && valid_interface_name(bridge)
                && destination_interfaces.as_slice()
                    == [manyfw_core::InterfaceSelector::Exact(bridge.clone())] =>
        {
            expressions.push(json!({"match":{
                "op":"!=",
                "left":{"meta":{"key":"iifname"}},
                "right":bridge
            }}));
        }
        _ => return Err(TransactionError::PostApplyFingerprintUnavailable),
    }
    if published {
        let every = match ports {
            PortScope::Any => true,
            PortScope::Specific(ranges) => ranges
                .iter()
                .any(|range| range.start <= 1 && range.end == u16::MAX),
            PortScope::NotApplicable => {
                return Err(TransactionError::PostApplyFingerprintUnavailable);
            }
        };
        let port_values = || -> TxResult<Value> {
            let PortScope::Specific(ranges) = ports else {
                return Err(TransactionError::PostApplyFingerprintUnavailable);
            };
            Ok(collection(
                ranges
                    .iter()
                    .map(|range| {
                        if range.start == range.end {
                            json!(range.start)
                        } else {
                            json!({"range":[range.start,range.end]})
                        }
                    })
                    .collect(),
            ))
        };
        let transport = if *protocol == Protocol::Tcp {
            "tcp"
        } else {
            "udp"
        };
        let l4proto = condition(json!({"meta":{"key":"l4proto"}}), json!(transport));
        // Never a loopback destination: a publication on loopback only
        // stays closed, whatever reaches this host addressed to it.
        let (loopback_family, loopback) = loopback_value(*family);
        if *path == manyfw_core::backend::PacketPath::Forward {
            expressions.push(json!({"match":{
                "op":"!=",
                "left":{"ct":{"dir":"original","key":format!("{loopback_family} daddr")}},
                "right":loopback
            }}));
            // Only connections Docker (or another translation the analysis
            // refused unless it is Docker's) translated from those ports.
            expressions.push(json!({"match":{
                "op":"in",
                "left":{"ct":{"key":"status"}},
                "right":"dnat"
            }}));
            if !every {
                expressions.push(condition(
                    json!({"ct":{"dir":"original","key":"proto-dst"}}),
                    port_values()?,
                ));
            }
            expressions.push(l4proto);
        } else {
            expressions.push(condition(
                json!({"fib":{"result":"type","flags":["daddr"]}}),
                json!("local"),
            ));
            expressions.push(json!({"match":{
                "op":"!=",
                "left":{"payload":{"protocol":loopback_family,"field":"daddr"}},
                "right":loopback
            }}));
            expressions.push(if every {
                l4proto
            } else {
                condition(
                    json!({"payload":{"protocol":transport,"field":"dport"}}),
                    port_values()?,
                )
            });
        }
        expressions.push(json!({"accept":null}));
        return Ok(json!(expressions));
    }
    let network_destination = !destination_subnets.is_empty();
    // Only a FORWARD rule to a `cidr:`/`zone:` destination excludes output
    // interfaces (a `docker:` source's, #65 stage 5).
    let forward_to_network =
        *path == manyfw_core::backend::PacketPath::Forward && network_destination;
    if !excluded_destination_interfaces.is_empty() && !forward_to_network {
        return Err(TransactionError::PostApplyFingerprintUnavailable);
    }
    if output {
        // The destination the process addressed (the rule's networks), then
        // the output interfaces it names (a zone's). An OUTPUT rule to a
        // `docker:` destination is refused in stage 3 (#65 stage-3 audit,
        // item 5; owner decision): it never becomes an expression.
        if !container_targets.is_empty() || matches!(destination, Selector::Docker(_)) {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        if network_destination {
            expressions.push(condition(
                json!({"payload":{"protocol":address_protocol,"field":"daddr"}}),
                networks(destination_subnets),
            ));
        }
        if !destination_interfaces.is_empty() {
            expressions.push(condition(
                json!({"meta":{"key":"oifname"}}),
                interface_names(destination_interfaces)?,
            ));
        }
    } else if *path == manyfw_core::backend::PacketPath::Forward && network_destination {
        // A v2 `cidr:`/`zone:` destination: the forwarded packet's own
        // destination address and output interface.
        if !matches!(action, Action::Allow | Action::Deny) || publication.is_some() {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        expressions.push(condition(
            json!({"payload":{"protocol":address_protocol,"field":"daddr"}}),
            networks(destination_subnets),
        ));
        if !destination_interfaces.is_empty() {
            expressions.push(condition(
                json!({"meta":{"key":"oifname"}}),
                interface_names(destination_interfaces)?,
            ));
        }
        // A `docker:` source's FORWARD allow: never out of a Docker bridge
        // (#65 stage 5, KVM run 47891106193).
        if !excluded_destination_interfaces.is_empty() {
            if !destination_interfaces.is_empty()
                || source_set.is_none()
                || !excluded_destination_interfaces
                    .iter()
                    .all(|name| valid_interface_name(name))
            {
                return Err(TransactionError::PostApplyFingerprintUnavailable);
            }
            expressions.push(json!({"match":{
                "op":"!=",
                "left":{"meta":{"key":"oifname"}},
                "right":collection(
                    excluded_destination_interfaces
                        .iter()
                        .map(|name| json!(name))
                        .collect()
                )
            }}));
        }
    } else if *path == manyfw_core::backend::PacketPath::Forward {
        // A v2 allow is planned only from a v2 policy; the v1 layout keeps
        // refusing it before this point.
        if !matches!(action, Action::Allow | Action::Deny)
            || container_targets.is_empty()
            || host_port.is_none()
            || (*action == Action::Deny && !destination_interfaces.is_empty())
        {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        let host_port = host_port.ok_or(TransactionError::PostApplyFingerprintUnavailable)?;
        if let Some(host_address) = (**host_address).filter(|address| !address.is_unspecified()) {
            expressions.push(condition(
                json!({"ct":{"dir":"original","key":format!("{address_protocol} daddr")}}),
                json!(host_address.to_string()),
            ));
        }
        // The drop matches the publication (the original destination of a
        // connection Docker translated), not the container behind it, so it
        // keeps matching when the container is recreated or readdressed.
        // The planned targets are still required and checked at Apply.
        if container_targets
            .iter()
            .any(|target| target.address.is_ipv4() != (*family == AddressFamily::Ipv4))
        {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        // A v2 allow admits only the connections translated to its own
        // container: the translated destination (rank Destination), and the
        // container's bridge as output interface, which it must name.
        if *action == Action::Allow {
            if destination_interfaces.is_empty() {
                return Err(TransactionError::PostApplyFingerprintUnavailable);
            }
            let mut targets = container_targets
                .iter()
                .map(|target| target.address)
                .collect::<Vec<_>>();
            targets.sort();
            targets.dedup();
            expressions.push(condition(
                json!({"payload":{"protocol":address_protocol,"field":"daddr"}}),
                collection(
                    targets
                        .iter()
                        .map(|address| json!(address.to_string()))
                        .collect(),
                ),
            ));
            expressions.push(condition(
                json!({"meta":{"key":"oifname"}}),
                interface_names(destination_interfaces)?,
            ));
        }
        expressions.push(json!({"match":{
            "op":"in",
            "left":{"ct":{"key":"status"}},
            "right":"dnat"
        }}));
        expressions.push(condition(
            json!({"ct":{"dir":"original","key":"proto-dst"}}),
            json!(host_port),
        ));
    } else if network_destination {
        // A v2 `cidr:`/`zone:` destination planned on INPUT.
        expressions.push(condition(
            json!({"payload":{"protocol":address_protocol,"field":"daddr"}}),
            networks(destination_subnets),
        ));
    } else if let Some(address) = host_address.as_ref() {
        expressions.push(condition(
            json!({"payload":{"protocol":address_protocol,"field":"daddr"}}),
            json!(address.to_string()),
        ));
    }
    match protocol {
        // A v2 allow: the translated destination port (the container's).
        Protocol::Tcp | Protocol::Udp
            if *path == manyfw_core::backend::PacketPath::Forward
                && !network_destination
                && *action == Action::Allow =>
        {
            let port = container_port.ok_or(TransactionError::PostApplyFingerprintUnavailable)?;
            expressions.push(condition(
                json!({"payload":{"protocol":if *protocol == Protocol::Tcp {"tcp"} else {"udp"},"field":"dport"}}),
                json!(port),
            ));
        }
        Protocol::Tcp | Protocol::Udp
            if *path == manyfw_core::backend::PacketPath::Forward && !network_destination =>
        {
            container_port.ok_or(TransactionError::PostApplyFingerprintUnavailable)?;
            expressions.push(condition(
                json!({"meta":{"key":"l4proto"}}),
                json!(if *protocol == Protocol::Tcp {
                    "tcp"
                } else {
                    "udp"
                }),
            ));
        }
        Protocol::Tcp | Protocol::Udp if matches!(ports, PortScope::Any) => {
            expressions.push(condition(
                json!({"meta":{"key":"l4proto"}}),
                json!(if *protocol == Protocol::Tcp {
                    "tcp"
                } else {
                    "udp"
                }),
            ));
        }
        Protocol::Tcp | Protocol::Udp => {
            let PortScope::Specific(ranges) = ports else {
                return Err(TransactionError::PostApplyFingerprintUnavailable);
            };
            let values = ranges
                .iter()
                .map(|range| {
                    if range.start == range.end {
                        json!(range.start)
                    } else {
                        json!({"range":[range.start,range.end]})
                    }
                })
                .collect();
            expressions.push(condition(json!({"payload":{"protocol":if *protocol == Protocol::Tcp {"tcp"} else {"udp"},"field":"dport"}}), collection(values)));
        }
        Protocol::Icmp => expressions.push(condition(
            json!({"payload":{"protocol":"ip","field":"protocol"}}),
            json!("icmp"),
        )),
        Protocol::Icmpv6 => expressions.push(condition(
            json!({"meta":{"key":"l4proto"}}),
            json!("ipv6-icmp"),
        )),
    }
    expressions.push(match action {
        Action::Allow => json!({"accept":null}),
        Action::Deny => json!({"drop":null}),
        Action::Reject => json!({"reject":{"type":if *family == AddressFamily::Ipv4 {"icmp"} else {"icmpv6"},"expr":"port-unreachable"}}),
    });
    Ok(json!(expressions))
}

/// The header family and the loopback destinations of `family`, as a
/// `host:published` rule excludes them.
fn loopback_value(family: AddressFamily) -> (&'static str, serde_json::Value) {
    match family {
        AddressFamily::Ipv4 => (
            "ip",
            serde_json::json!({"prefix":{"addr":"127.0.0.0","len":8}}),
        ),
        AddressFamily::Ipv6 => ("ip6", serde_json::json!("::1")),
    }
}

/// The match of a link of kind `bridge`, as every Docker bridge is.
pub(crate) fn bridge_kind_match() -> serde_json::Value {
    serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"iifkind"}},"right":"bridge"}})
}

/// The matches of a rule admitting the bridge links `pattern` names.
pub(crate) fn bridge_pattern_matches(pattern: &str) -> [serde_json::Value; 2] {
    [
        serde_json::json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":pattern}}),
        bridge_kind_match(),
    ]
}

/// The exact names and the patterns of a `docker:*` rule's source
/// interfaces: the valid exact names planned, then exactly the Docker
/// bridge patterns.
pub(crate) fn docker_ingress_names(
    interfaces: &[manyfw_core::InterfaceSelector],
) -> TxResult<(Vec<String>, Vec<&'static str>)> {
    let refused = TransactionError::PostApplyFingerprintUnavailable;
    let mut exact = Vec::new();
    let mut patterns = Vec::new();
    for interface in interfaces {
        match interface {
            manyfw_core::InterfaceSelector::Exact(name) if valid_interface_name(name) => {
                exact.push(name.clone());
            }
            manyfw_core::InterfaceSelector::Glob(name) => {
                let Some(pattern) = manyfw_core::backend::DOCKER_BRIDGE_PATTERNS
                    .into_iter()
                    .find(|pattern| pattern == name)
                else {
                    return Err(refused);
                };
                patterns.push(pattern);
            }
            _ => return Err(refused),
        }
    }
    if exact.is_empty() || patterns != manyfw_core::backend::DOCKER_BRIDGE_PATTERNS {
        return Err(refused);
    }
    Ok((exact, patterns))
}

pub(crate) fn is_owned_object(entry: &serde_json::Value) -> bool {
    entry.as_object().is_some_and(|objects| {
        objects.iter().any(|(kind, object)| {
            object["family"] == "inet"
                && (object["table"] == TABLE || (kind == "table" && object["name"] == TABLE))
        })
    })
}

fn foreign_ruleset_fingerprint(state: &serde_json::Value) -> TxResult<String> {
    let mut foreign = state.clone();
    foreign["nftables"]
        .as_array_mut()
        .ok_or(TransactionError::OwnershipChanged)?
        .retain(|entry| !is_owned_object(entry));
    strip_volatile_counters(&mut foreign);
    normalize_ruleset_object_order(&mut foreign);
    let serialized = serde_json::to_string(&foreign)
        .map_err(|_| backend_error("cannot canonicalize foreign ruleset"))?;
    Ok(fingerprint(&serialized))
}

/// The changed-boot restore's checks before it writes, on the live
/// `ruleset` and owned table `current`: the pending plan's structure and
/// ownership (never the new-Apply admission, the live OUTPUT hook included:
/// no foreign chain may have recreated it after the reboot, #65 stage-3
/// re-audit, item 1), then whether `saved` is already restored (`true`: an
/// exact checkpoint after a crash between kernel commit and durable
/// success; a present table that differs is never rewritten).
fn reboot_checkpoint_already_restored(
    plan: &TransactionPlan,
    ruleset: &serde_json::Value,
    current: Option<&str>,
    saved: &str,
) -> TxResult<bool> {
    validate_plan_structure_against(plan, ruleset, current.is_some())?;
    match current {
        Some(current) if owned_table_json_equal(current, saved)? => Ok(true),
        Some(_) => Err(TransactionError::OwnershipChanged),
        None => Ok(false),
    }
}

fn guarded_interrupted_rollback(
    plan: &TransactionPlan,
    checkpoint: &Checkpoint,
    state: &serde_json::Value,
    rollback: impl FnOnce() -> TxResult<()>,
) -> TxResult<()> {
    if !checkpoint.is_intact() {
        return Err(TransactionError::CorruptCheckpoint);
    }
    if checkpoint.owner_fingerprint != plan.ownership_fingerprint {
        return Err(TransactionError::OwnershipChanged);
    }
    let expected = format!("{FOREIGN_WHOLE}{}", foreign_ruleset_fingerprint(state)?);
    let recorded = checkpoint
        .foreign_resources
        .iter()
        .filter(|entry| entry.starts_with(FOREIGN_WHOLE))
        .collect::<Vec<_>>();
    if recorded != vec![&expected] {
        // Old checkpoints without a separately bound foreign snapshot cannot
        // authorize interrupted rollback. Never discover divergence after write.
        return Err(TransactionError::OwnershipChanged);
    }
    let entries = state["nftables"]
        .as_array()
        .ok_or(TransactionError::OwnershipChanged)?;
    let owned = serde_json::json!({"nftables": entries.iter()
        .filter(|entry| is_owned_object(entry)).collect::<Vec<_>>()});
    NftBackend::verify_interrupted_plan(plan, &owned)?;
    rollback()
}

fn valid_protocol_ports(protocol: Protocol, ports: &PortScope, family: AddressFamily) -> bool {
    match protocol {
        Protocol::Tcp | Protocol::Udp => {
            matches!(ports, PortScope::Any)
                || matches!(ports, PortScope::Specific(ranges) if !ranges.is_empty() && ranges.iter().all(|r| r.start > 0 && r.start <= r.end))
        }
        Protocol::Icmp => {
            family == AddressFamily::Ipv4 && matches!(ports, PortScope::NotApplicable)
        }
        Protocol::Icmpv6 => {
            family == AddressFamily::Ipv6 && matches!(ports, PortScope::NotApplicable)
        }
    }
}

#[cfg(test)]
fn nft_transport(protocol: Protocol, ports: &PortScope) -> TxResult<String> {
    let proto = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        _ => return Err(backend_error("port expression requires TCP or UDP")),
    };
    match ports {
        PortScope::Any => Ok(format!("meta l4proto {proto}")),
        PortScope::Specific(_) => Ok(format!("{proto} dport {}", nft_ports(ports)?)),
        PortScope::NotApplicable => Err(backend_error("TCP/UDP require an explicit port scope")),
    }
}

fn compatible_input_hook(ruleset: &serde_json::Value) -> TxResult<bool> {
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?;
    let mut has_own_input = false;
    for entry in entries {
        if entry.get("flowtable").is_some() {
            return Err(backend_error(
                "unsupported nftables flowtable/offload composition",
            ));
        }
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        if chain["hook"] != "input" {
            continue;
        }
        if chain["family"] == "inet" && chain["table"] == TABLE {
            has_own_input = true;
        } else if !matches!(chain["family"].as_str(), Some("ip" | "ip6" | "inet"))
            || chain["type"] != "filter"
            || chain["prio"].as_i64().is_none()
            || !matches!(chain["policy"].as_str(), Some("accept" | "drop"))
        {
            return Err(backend_error("unsupported foreign input chain structure"));
        }
    }
    Ok(has_own_input)
}

fn compatible_forward_hook(ruleset: &serde_json::Value) -> TxResult<bool> {
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?;
    let mut has_own_forward = false;
    for entry in entries {
        if entry.get("flowtable").is_some() {
            return Err(backend_error(
                "unsupported nftables flowtable/offload composition",
            ));
        }
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        if chain["hook"] != "forward" {
            continue;
        }
        if chain["family"] == "inet" && chain["table"] == TABLE {
            has_own_forward = true;
        } else if !matches!(chain["family"].as_str(), Some("ip" | "ip6" | "inet"))
            || chain["type"] != "filter"
            || chain["prio"].as_i64().is_none()
            || !matches!(chain["policy"].as_str(), Some("accept" | "drop"))
        {
            return Err(backend_error("unsupported foreign forward chain structure"));
        }
    }
    Ok(has_own_forward)
}

fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
}

fn absent_reboot_fingerprint(mut ruleset: serde_json::Value) -> TxResult<String> {
    compatible_input_hook(&ruleset)?;
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or(TransactionError::OwnershipChanged)?;
    if entries.iter().any(|entry| {
        entry.as_object().is_some_and(|objects| {
            objects.values().any(|object| {
                object["family"] == "inet" && (object["table"] == TABLE || object["name"] == TABLE)
            })
        })
    }) {
        return Err(TransactionError::OwnershipChanged);
    }
    strip_volatile_counters(&mut ruleset);
    normalize_ruleset_object_order(&mut ruleset);
    let serialized = serde_json::to_string(&ruleset)
        .map_err(|_| backend_error("cannot canonicalize reboot state"))?;
    Ok(fingerprint(&serialized))
}

pub(crate) fn verify_owned_table_json(value: &serde_json::Value) -> TxResult<()> {
    let objects = value["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("ManyFW JSON lacks nftables objects"))?;
    let mut table_count = 0;
    let mut input_chain_count = 0;
    let mut forward_chain_count = 0;
    let mut forward_rule_count = 0;
    let mut output_chain_count = 0;
    let mut output_rule_count = 0;
    // ManyFW's nat chains (#65 stage 4), by name: chain count, rule count.
    let mut nat_counts = BTreeMap::<&str, (usize, usize)>::new();
    // Forward accepts, exemptions, and defaults exist only in the schema v2
    // layout, recognized by its forward invalid drop; a v1 forward chain
    // stays drop-only.
    let v2_forward = objects.iter().any(|object| {
        object["rule"]["chain"] == "forward"
            && object["rule"]["comment"] == layout_v2::FORWARD_INVALID
            && layout_v2::verified_invalid_expression(&object["rule"]["expr"])
    });
    // The output chain (#65 stage 3) exists only in the schema v2 layout,
    // recognized by its input invalid drop.
    let v2_layout = objects.iter().any(|object| {
        object["rule"]["chain"] == "input"
            && object["rule"]["comment"] == layout_v2::INPUT_INVALID
            && layout_v2::verified_invalid_expression(&object["rule"]["expr"])
    });
    for object in objects {
        if object.as_object().is_none_or(|fields| fields.len() != 1) {
            return Err(TransactionError::OwnershipChanged);
        }
        if let Some(table) = object.get("table") {
            table_count += 1;
            if table["family"] != "inet"
                || table["name"] != TABLE
                || table["comment"] != TABLE_MARKER
                || !only_object_fields(table, &["family", "name", "comment", "handle"])
            {
                return Err(TransactionError::OwnershipChanged);
            }
        } else if let Some(chain) = object.get("chain") {
            let (name, hook, priority, kind) = if chain["name"] == "input" {
                input_chain_count += 1;
                ("input", "input", CHAIN_PRIORITY, "filter")
            } else if chain["name"] == "forward" {
                forward_chain_count += 1;
                ("forward", "forward", FORWARD_CHAIN_PRIORITY, "filter")
            } else if chain["name"] == "output" && v2_layout {
                output_chain_count += 1;
                ("output", "output", OUTPUT_CHAIN_PRIORITY, "filter")
            } else if chain["name"] == layout_v2::DSTNAT_CHAIN && v2_layout {
                nat_counts.entry(layout_v2::DSTNAT_CHAIN).or_default().0 += 1;
                (
                    layout_v2::DSTNAT_CHAIN,
                    "prerouting",
                    layout_v2::DSTNAT_PRIORITY,
                    "nat",
                )
            } else if chain["name"] == layout_v2::SRCNAT_CHAIN && v2_layout {
                nat_counts.entry(layout_v2::SRCNAT_CHAIN).or_default().0 += 1;
                (
                    layout_v2::SRCNAT_CHAIN,
                    "postrouting",
                    layout_v2::SRCNAT_PRIORITY,
                    "nat",
                )
            } else {
                return Err(TransactionError::OwnershipChanged);
            };
            if chain["family"] != "inet"
                || chain["table"] != TABLE
                || chain["name"] != name
                || chain["hook"] != hook
                || chain["type"] != kind
                || chain["prio"].as_i64() != Some(i64::from(priority))
                || chain["policy"] != "accept"
                || !only_object_fields(
                    chain,
                    &[
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ],
                )
            {
                return Err(TransactionError::OwnershipChanged);
            }
        } else if let Some(rule) = object.get("rule") {
            let comment = rule["comment"].as_str().unwrap_or_default();
            let verdict = rule["expr"]
                .as_array()
                .and_then(|expressions| expressions.last())
                .cloned()
                .unwrap_or_default();
            let ends_with = |expected: serde_json::Value| verdict == expected;
            let valid_input_comment = rule["chain"] == "input"
                && (comment.starts_with("manyfw-rule-v1-")
                    || comment.starts_with("manyfw-default-v1-")
                    || comment.starts_with("manyfw-exception-v1-")
                    || (comment == layout_v2::INPUT_INVALID
                        && layout_v2::verified_invalid_expression(&rule["expr"]))
                    // A NAT entry's derived accept (#65 stage 4).
                    || (v2_layout
                        && comment.starts_with(layout_v2::NAT_ACCEPT_PREFIX)
                        && ends_with(serde_json::json!({"accept": null}))));
            // ManyFW's nat chains: translations only, of the chain's own
            // direction (#65 stage 4).
            let nat_verdict = verdict
                .as_object()
                .filter(|fields| fields.len() == 1)
                .and_then(|fields| fields.keys().next().cloned());
            // Their shape, as the checkpoint grammar reads it (#65 stage-4
            // audit, L2): a NAT rule's matches and translation, an accept's
            // matches, and a well-formed digest.
            let nat_digest = comment
                .strip_prefix(layout_v2::NAT_RULE_PREFIX)
                .or_else(|| comment.strip_prefix(layout_v2::NAT_ACCEPT_PREFIX))
                .is_none_or(|digest| {
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
            let expressions = rule["expr"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let nat_shape = if comment.starts_with(layout_v2::NAT_RULE_PREFIX) {
                validate_checkpoint_translation(
                    rule["chain"].as_str().unwrap_or_default(),
                    expressions,
                )
                .is_ok()
            } else if comment.starts_with(layout_v2::NAT_ACCEPT_PREFIX) {
                validate_checkpoint_translation_accept(expressions).is_ok()
            } else {
                true
            };
            if !nat_digest || !nat_shape {
                return Err(TransactionError::OwnershipChanged);
            }
            let valid_nat_comment = v2_layout
                && comment.starts_with(layout_v2::NAT_RULE_PREFIX)
                && match rule["chain"].as_str() {
                    Some(layout_v2::DSTNAT_CHAIN) => {
                        matches!(nat_verdict.as_deref(), Some("dnat" | "redirect"))
                    }
                    Some(layout_v2::SRCNAT_CHAIN) => {
                        matches!(nat_verdict.as_deref(), Some("snat" | "masquerade"))
                    }
                    _ => false,
                };
            match rule["chain"].as_str() {
                Some(layout_v2::DSTNAT_CHAIN) => {
                    nat_counts.entry(layout_v2::DSTNAT_CHAIN).or_default().1 += 1;
                }
                Some(layout_v2::SRCNAT_CHAIN) => {
                    nat_counts.entry(layout_v2::SRCNAT_CHAIN).or_default().1 += 1;
                }
                _ => {}
            }
            // The forward chain: v1 drops and their established/related
            // exception; schema v2 also accepts, the invalid drop, the
            // ingress exemptions (accept), and the defaults (drop).
            let valid_forward_comment = rule["chain"] == "forward"
                && ((comment.starts_with("manyfw-rule-v1-")
                    && (ends_with(serde_json::json!({"drop": null}))
                        || (v2_forward && ends_with(serde_json::json!({"accept": null})))))
                    || (comment == "manyfw-forward-exception-v1-established-related"
                        && verified_established_related_expression(&rule["expr"]))
                    || (comment == layout_v2::FORWARD_INVALID
                        && layout_v2::verified_invalid_expression(&rule["expr"]))
                    || (v2_forward
                        && comment.starts_with(layout_v2::EXEMPTION_PREFIX)
                        && ends_with(serde_json::json!({"accept": null})))
                    || (v2_forward
                        && comment.starts_with("manyfw-default-v1-")
                        && ends_with(serde_json::json!({"drop": null})))
                    || (v2_forward
                        && comment.starts_with(layout_v2::NAT_ACCEPT_PREFIX)
                        && ends_with(serde_json::json!({"accept": null}))));
            // The output chain: its established/related and loopback
            // accepts, and rules ending in accept, drop, or reject.
            let valid_output_comment = v2_layout
                && rule["chain"] == "output"
                && ((comment.starts_with("manyfw-rule-v1-")
                    && (ends_with(serde_json::json!({"accept": null}))
                        || ends_with(serde_json::json!({"drop": null}))
                        || validate_checkpoint_verdict(&verdict)
                            .is_ok_and(|action| action == CheckpointAction::Reject)))
                    || (comment == layout_v2::OUTPUT_ESTABLISHED
                        && verified_established_related_expression(&rule["expr"]))
                    || (comment == layout_v2::OUTPUT_LOOPBACK
                        && rule["expr"] == layout_v2::output_loopback_expression()));
            if rule["chain"] == "forward" {
                forward_rule_count += 1;
            }
            if rule["chain"] == "output" {
                output_rule_count += 1;
            }
            if rule["family"] != "inet"
                || rule["table"] != TABLE
                || !(valid_input_comment
                    || valid_forward_comment
                    || valid_output_comment
                    || valid_nat_comment)
                || !only_object_fields(
                    rule,
                    &["family", "table", "chain", "comment", "expr", "handle"],
                )
            {
                return Err(TransactionError::OwnershipChanged);
            }
        } else if let Some(set) = object.get("set") {
            // An owned `docker:` source set (#65 stage 5, ADR-0007 4.6),
            // only in the v2 layout: its declaration exactly as Apply adds
            // it. Its elements are volatile (docker-sync's) and excluded
            // from ownership, as from every comparison: the canonical form
            // strips them, and the rule's own subnet and bridge matches
            // bound whatever they hold.
            let declared = set["name"]
                .as_str()
                .and_then(manyfw_core::backend::docker_source_set_family)
                .is_some_and(|family| docker_sync::owned_set_shape(set, family));
            if !v2_layout || !declared {
                return Err(TransactionError::OwnershipChanged);
            }
        } else if object.get("metainfo").is_none() {
            // Maps, counters, flowtables, other sets, and unknown object
            // types have no reviewed ownership semantics in this scope.
            return Err(TransactionError::OwnershipChanged);
        }
    }
    if table_count != 1
        || input_chain_count != 1
        || forward_chain_count > 1
        || (forward_rule_count > 0 && forward_chain_count != 1)
        || output_chain_count > 1
        || (output_rule_count > 0 && output_chain_count != 1)
        || nat_counts
            .values()
            .any(|(chains, rules)| *chains > 1 || (*rules > 0 && *chains != 1))
    {
        return Err(TransactionError::OwnershipChanged);
    }
    Ok(())
}

fn only_object_fields(value: &serde_json::Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|fields| fields.keys().all(|key| allowed.contains(&key.as_str())))
}

fn verify_change_artifact_binding(
    checkpoint: &Checkpoint,
    plan: &TransactionPlan,
    artifact: &ChangeArtifact,
) -> TxResult<()> {
    let binding = format!("change-artifact-v1:{}", fingerprint(&artifact.document));
    if !checkpoint.is_intact()
        || checkpoint.owner_fingerprint != plan.ownership_fingerprint
        || checkpoint
            .foreign_resources
            .iter()
            .filter(|entry| entry.starts_with("change-artifact-v1:"))
            .count()
            != 1
        || !checkpoint.foreign_resources.contains(&binding)
    {
        return Err(TransactionError::CorruptCheckpoint);
    }
    Ok(())
}

fn expected_owned_comments(plan: &TransactionPlan) -> BTreeSet<String> {
    if layout_v2::is_v2_plan(plan) {
        // A plan whose layout cannot be built has no expected rules, so a
        // listed table never matches it.
        return layout_v2::owned_rules(plan)
            .map(|rules| rules.into_iter().map(|rule| rule.comment).collect())
            .unwrap_or_default();
    }
    let mut comments = plan
        .operations
        .iter()
        .filter_map(|operation| {
            let typed = operation.planned_operation.as_ref()?;
            let prefix = match typed {
                PlanOperation::EnsureRule { .. } => "manyfw-rule-v1-",
                PlanOperation::SetManagedDefault { action, family, .. }
                    if default_rule(*family, *action).ok().flatten().is_some() =>
                {
                    "manyfw-default-v1-"
                }
                _ => return None,
            };
            let encoded = serde_json::to_string(typed).unwrap_or_default();
            Some(format!("{prefix}{}", fingerprint(&encoded)))
        })
        .collect::<BTreeSet<_>>();
    let default_denied_families = managed_input_default_denied_families(plan);
    if !default_denied_families.is_empty() {
        comments.extend(
            default_deny_exception_rules(default_denied_families.contains(&AddressFamily::Ipv6))
                .into_iter()
                .map(|(comment, _)| comment.to_owned()),
        );
    }
    if plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation.as_ref(),
            Some(PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Forward,
                action: Action::Deny,
                ..
            })
        )
    }) {
        comments.insert("manyfw-forward-exception-v1-established-related".into());
    }
    comments
}

fn managed_input_default_denied_families(plan: &TransactionPlan) -> BTreeSet<AddressFamily> {
    plan.operations
        .iter()
        .filter_map(|operation| match operation.planned_operation.as_ref() {
            Some(PlanOperation::SetManagedDefault {
                action: Action::Deny,
                path: manyfw_core::backend::PacketPath::Input,
                family,
                ..
            }) => Some(*family),
            _ => None,
        })
        .collect()
}

/// Sorts the members of an anonymous `meta iifname`/`meta oifname` name set
/// in a `match` expression (nothing else changes).
fn sort_interface_set_members(matcher: &mut serde_json::Value) {
    if !matches!(
        matcher["left"]["meta"]["key"].as_str(),
        Some("iifname" | "oifname")
    ) {
        return;
    }
    if let Some(names) = matcher
        .get_mut("right")
        .and_then(|right| right.get_mut("set"))
        .and_then(serde_json::Value::as_array_mut)
    {
        if names.iter().all(serde_json::Value::is_string) {
            names.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
        }
    }
}

/// Removes what changes without a ManyFW transaction: what counters and
/// quotas have counted, handles, and the elements of ManyFW's owned `docker:` source sets (#65 stage 5,
/// ADR-0007 4.6), which docker-sync maintains. Every canonical form (the
/// owned-state binding, the checkpoint, rollback's comparisons, the
/// ruleset fingerprints) goes through it, so they all exclude exactly
/// those elements.
fn strip_volatile_counters(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(object) => {
            object.remove("handle");
            // A counter's values, wherever it is: a rule's, a named object's,
            // an element's. A quota's `bytes` or `val` is its limit; only
            // what it has used counts up by itself.
            if let Some(counter) = object
                .get_mut("counter")
                .and_then(serde_json::Value::as_object_mut)
            {
                counter.remove("packets");
                counter.remove("bytes");
            }
            if let Some(quota) = object
                .get_mut("quota")
                .and_then(serde_json::Value::as_object_mut)
            {
                quota.remove("used");
                quota.remove("used_unit");
            }
            // A timed element's countdown; its value and timeout stay.
            if object.contains_key("val") {
                object.remove("expires");
            }
            // nft may list the members of an anonymous interface-name set
            // (`oifname != { "docker0", "br-x" }`) in another order than they
            // were written; the order carries no meaning, so every canonical
            // form (the binding, the checkpoint and its restore, the
            // fingerprints) holds them sorted.
            if let Some(matcher) = object.get_mut("match") {
                sort_interface_set_members(matcher);
            }
            if let Some(set) = object
                .get_mut("set")
                .and_then(serde_json::Value::as_object_mut)
            {
                let owned_source_set = set.get("family").and_then(serde_json::Value::as_str)
                    == Some("inet")
                    && set.get("table").and_then(serde_json::Value::as_str) == Some(TABLE)
                    && set
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|name| {
                            name.starts_with(manyfw_core::backend::DOCKER_SOURCE_SET_PREFIX)
                        });
                if owned_source_set {
                    set.remove("elem");
                }
            }
            for child in object.values_mut() {
                strip_volatile_counters(child);
            }
        }
        serde_json::Value::Array(array) => {
            for child in array {
                strip_volatile_counters(child);
            }
        }
        _ => {}
    }
}

/// nft list ruleset may move an otherwise unchanged table when an owned table
/// is deleted and recreated. Canonicalize independent objects while preserving
/// the order of rules within each chain, where order changes packet semantics.
fn normalize_ruleset_object_order(value: &mut serde_json::Value) {
    let Some(entries) = value
        .get_mut("nftables")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    let mut base_chain_order = BTreeMap::new();
    let mut next_base_chain_order = BTreeMap::<(String, i64), usize>::new();
    for entry in entries.iter() {
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        let (Some(family), Some(hook), Some(priority)) = (
            chain.get("family").and_then(serde_json::Value::as_str),
            chain.get("hook").and_then(serde_json::Value::as_str),
            chain.get("prio").and_then(serde_json::Value::as_i64),
        ) else {
            continue;
        };
        // Preserve ordering across families too: an inet chain and an ip/ip6
        // chain at the same hook and priority can both see the same packets.
        let group = (hook.to_owned(), priority);
        let order = next_base_chain_order.entry(group.clone()).or_default();
        let key = (
            family.to_owned(),
            chain
                .get("table")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            chain
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        );
        base_chain_order.insert(key, (group, *order));
        *order += 1;
    }

    entries.sort_by_key(|entry| {
        let Some(objects) = entry.as_object() else {
            return (u8::MAX, String::new(), String::new(), String::new());
        };
        if objects.len() != 1 {
            return (u8::MAX, String::new(), String::new(), entry.to_string());
        }
        let (kind, object) = objects.iter().next().expect("one nft object");
        if kind == "metainfo" {
            return (0, String::new(), String::new(), object.to_string());
        }
        let family = object
            .get("family")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let table = object
            .get("table")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                (kind == "table")
                    .then(|| object.get("name").and_then(serde_json::Value::as_str))
                    .flatten()
            })
            .unwrap_or_default()
            .to_owned();
        let name = object
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let chain = object
            .get("chain")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if kind == "chain" {
            if let Some((group, order)) =
                base_chain_order.get(&(family.clone(), table.clone(), name.clone()))
            {
                return (
                    1,
                    format!("base:{}:{}", group.0, group.1),
                    format!("{order:020}"),
                    format!("{family}\0{table}\0{name}"),
                );
            }
        }
        let category = match kind.as_str() {
            "table" => 0,
            "chain" => 1,
            "set" | "map" | "flowtable" | "counter" | "quota" | "ct helper" => 2,
            "element" => 3,
            "rule" => 4,
            _ => 5,
        };
        let stable_group = format!("{family}\0{table}\0{category}\0{name}\0{chain}");
        let tie_breaker = if kind == "rule" && !chain.is_empty() {
            String::new()
        } else {
            object.to_string()
        };
        (2, stable_group, String::new(), tie_breaker)
    });
}

fn checkpoint_is_restored(checkpoint: &Checkpoint, owned_table_present: bool) -> bool {
    checkpoint.owned_resources.is_empty() && !owned_table_present
}

fn authorized_reboot_script<'a>(
    record: &'a TransactionRecord,
    request: &serde_json::Value,
    current_boot: &str,
) -> TxResult<Option<&'a str>> {
    let Some(deadline) = record.confirmed_deadline.as_ref() else {
        return Ok(None);
    };
    if deadline.boot_id.is_empty() || current_boot.is_empty() || deadline.boot_id == current_boot {
        return Ok(None);
    }
    let checkpoint = record
        .checkpoint
        .as_ref()
        .ok_or(TransactionError::CorruptCheckpoint)?;
    if !checkpoint.is_intact()
        || checkpoint.owner_fingerprint != record.plan.ownership_fingerprint
        || !recovery_arm_matches_record(request, record)
        || !record.state.may_have_mutated()
        || checkpoint.owned_resources.len() != 1
    {
        return Err(TransactionError::OwnershipChanged);
    }
    let saved = checkpoint
        .owned_resources
        .get("inet manyfw")
        .ok_or(TransactionError::OwnershipChanged)?;
    validate_reboot_checkpoint_json(saved)?;
    Ok(Some(saved))
}

fn validate_reboot_checkpoint_json(saved: &str) -> TxResult<serde_json::Value> {
    use serde_json::Value;
    let invalid = || TransactionError::CorruptCheckpoint;
    let value: Value = serde_json::from_str(saved).map_err(|_| invalid())?;
    verify_owned_table_json(&value).map_err(|_| invalid())?;
    let objects = value["nftables"].as_array().ok_or_else(invalid)?;
    let mut exception_positions = Vec::new();
    let mut forward_exception_positions = Vec::new();
    let mut default_positions = Vec::new();
    let mut forward_rule_positions = Vec::new();
    // Schema v2 (#65 stage 2): the invalid drops, the forward ingress
    // exemptions and defaults, and forward accepts.
    let mut input_invalid_positions = Vec::new();
    let mut forward_invalid_positions = Vec::new();
    let mut input_rule_positions = Vec::new();
    let mut forward_tail_positions = Vec::new();
    let mut exemption_positions = Vec::new();
    let mut forward_default_positions = Vec::new();
    let mut forward_accepts = false;
    // The owned `docker:` source sets (#65 stage 5): each declared set is
    // referenced by a rule, and each referenced one is declared.
    let declared_sets = objects
        .iter()
        .filter_map(|object| object.get("set"))
        .map(|set| set["name"].as_str().map(str::to_owned).ok_or_else(invalid))
        .collect::<TxResult<BTreeSet<_>>>()?;
    let mut referenced_sets = BTreeSet::new();
    for (position, object) in objects.iter().enumerate() {
        if let Some(chain) = object.get("chain") {
            let expected = match chain["name"].as_str() {
                Some("input") => CHAIN_PRIORITY,
                Some("forward") => FORWARD_CHAIN_PRIORITY,
                Some("output") => OUTPUT_CHAIN_PRIORITY,
                Some(layout_v2::DSTNAT_CHAIN) => layout_v2::DSTNAT_PRIORITY,
                Some(layout_v2::SRCNAT_CHAIN) => layout_v2::SRCNAT_PRIORITY,
                _ => return Err(invalid()),
            };
            if chain["prio"].as_i64() != Some(i64::from(expected)) {
                return Err(invalid());
            }
        }
        let Some(rule) = object.get("rule") else {
            continue;
        };
        let comment = rule["comment"].as_str().ok_or_else(invalid)?;
        // ManyFW's nat chains and the accepts they derive (#65 stage 4),
        // each by its own grammar; their order is checked with the rest of
        // the v2 layout.
        for (prefix, chains) in [
            (
                layout_v2::NAT_RULE_PREFIX,
                &[layout_v2::DSTNAT_CHAIN, layout_v2::SRCNAT_CHAIN][..],
            ),
            (layout_v2::NAT_ACCEPT_PREFIX, &["input", "forward"][..]),
        ] {
            let Some(digest) = comment.strip_prefix(prefix) else {
                continue;
            };
            let chain = rule["chain"].as_str().unwrap_or_default();
            let expressions = rule["expr"].as_array().ok_or_else(invalid)?;
            if digest.len() != 64
                || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                || !chains.contains(&chain)
            {
                return Err(invalid());
            }
            if prefix == layout_v2::NAT_RULE_PREFIX {
                validate_checkpoint_translation(chain, expressions)?;
            } else {
                validate_checkpoint_translation_accept(expressions)?;
            }
        }
        if comment.starts_with(layout_v2::NAT_RULE_PREFIX)
            || comment.starts_with(layout_v2::NAT_ACCEPT_PREFIX)
        {
            continue;
        }
        // The output chain's own accepts (#65 stage 3), exactly as emitted
        // (their order is checked with the rest of the v2 layout).
        if comment == layout_v2::OUTPUT_ESTABLISHED || comment == layout_v2::OUTPUT_LOOPBACK {
            let valid = if comment == layout_v2::OUTPUT_ESTABLISHED {
                verified_established_related_expression(&rule["expr"])
            } else {
                rule["expr"] == layout_v2::output_loopback_expression()
            };
            if rule["chain"] != "output" || !valid {
                return Err(invalid());
            }
            continue;
        }
        let in_output_chain = rule["chain"] == "output";
        if comment == "manyfw-forward-exception-v1-established-related" {
            forward_exception_positions.push(position);
            if rule["chain"] != "forward" || !verified_established_related_expression(&rule["expr"])
            {
                return Err(invalid());
            }
            continue;
        }
        if comment == layout_v2::INPUT_INVALID || comment == layout_v2::FORWARD_INVALID {
            let chain = if comment == layout_v2::INPUT_INVALID {
                input_invalid_positions.push(position);
                "input"
            } else {
                forward_invalid_positions.push(position);
                "forward"
            };
            if rule["chain"] != chain || !layout_v2::verified_invalid_expression(&rule["expr"]) {
                return Err(invalid());
            }
            continue;
        }
        if let Some(digest) = comment.strip_prefix(layout_v2::EXEMPTION_PREFIX) {
            // Exactly: the family, then either the exempted ingress
            // interfaces or one Docker bridge pattern of a bridge link, then
            // accept.
            let expressions = rule["expr"].as_array().ok_or_else(invalid)?;
            let Some((verdict, matches)) = expressions.split_last() else {
                return Err(invalid());
            };
            let matches = matches
                .iter()
                .map(validate_checkpoint_match)
                .collect::<TxResult<Vec<_>>>()?;
            if rule["chain"] != "forward"
                || digest.len() != 64
                || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                || !matches!(
                    matches.as_slice(),
                    [
                        CheckpointMatch::Family4 | CheckpointMatch::Family6,
                        CheckpointMatch::Interface
                    ] | [
                        CheckpointMatch::Family4 | CheckpointMatch::Family6,
                        CheckpointMatch::Interface | CheckpointMatch::InterfacePattern,
                        CheckpointMatch::BridgeKind
                    ]
                )
                || validate_checkpoint_verdict(verdict)? != CheckpointAction::Accept
            {
                return Err(invalid());
            }
            exemption_positions.push(position);
            forward_tail_positions.push(position);
            continue;
        }
        // The forward chain carries only its established/related exception
        // and drops: a checkpoint must not restore anything else there.
        let in_forward_chain = rule["chain"] == "forward";
        if comment.starts_with("manyfw-exception-v1-") {
            if in_forward_chain || in_output_chain {
                return Err(invalid());
            }
            exception_positions.push(position);
            let expected = default_deny_exception_rules(true)
                .into_iter()
                .find_map(|(expected_comment, expression)| {
                    (expected_comment == comment).then_some(expression)
                })
                .ok_or_else(invalid)?;
            let valid = match comment {
                "manyfw-exception-v1-icmpv6-control" => {
                    verified_icmpv6_control_expression(&rule["expr"])
                }
                layout_v2::INPUT_DHCPV6 => verified_dhcpv6_client_expression(&rule["expr"]),
                "manyfw-exception-v1-established-related" => {
                    verified_established_related_expression(&rule["expr"])
                }
                _ => rule["expr"] == expected,
            };
            if !valid {
                return Err(invalid());
            }
            continue;
        }
        let digest = comment
            .strip_prefix("manyfw-rule-v1-")
            .or_else(|| comment.strip_prefix("manyfw-default-v1-"))
            .ok_or_else(invalid)?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let expressions = rule["expr"].as_array().ok_or_else(invalid)?;
        if expressions.is_empty() {
            return Err(invalid());
        }
        let verdict = expressions.last().ok_or_else(invalid)?;
        let action = validate_checkpoint_verdict(verdict)?;
        // FORWARD: drops (v1 and v2), accepts and defaults (v2); never a
        // reject.
        if in_forward_chain && action == CheckpointAction::Reject {
            return Err(invalid());
        }
        // OUTPUT has no default: `default_action` never governs it.
        if in_output_chain && comment.starts_with("manyfw-default-v1-") {
            return Err(invalid());
        }
        if in_forward_chain && comment.starts_with("manyfw-default-v1-") {
            forward_default_positions.push(position);
            forward_tail_positions.push(position);
        } else if in_forward_chain && action == CheckpointAction::Accept {
            forward_accepts = true;
        } else if !in_forward_chain && !in_output_chain && comment.starts_with("manyfw-rule-v1-") {
            input_rule_positions.push(position);
        }
        if comment.starts_with("manyfw-default-v1-") {
            if !in_forward_chain {
                default_positions.push(position);
            }
            if expressions.len() != 2
                || validate_checkpoint_match(&expressions[0])? != CheckpointMatch::Family4
                    && validate_checkpoint_match(&expressions[0])? != CheckpointMatch::Family6
                || action != CheckpointAction::Drop
            {
                return Err(invalid());
            }
        } else {
            if rule["chain"] == "forward" {
                forward_rule_positions.push(position);
            }
            let mut ranks = Vec::new();
            let mut family = None;
            let mut has_transport = false;
            for expression in &expressions[..expressions.len() - 1] {
                let matched = validate_checkpoint_match(expression)?;
                // An original-destination network is NAT grammar only (#65
                // stage 4).
                if matched == CheckpointMatch::OriginalNetworks4 {
                    return Err(invalid());
                }
                // A route-type match (`host:published`) and a Docker bridge
                // pattern: INPUT accepts only.
                if matches!(
                    matched,
                    CheckpointMatch::FibLocal
                        | CheckpointMatch::InterfacePattern
                        | CheckpointMatch::BridgeKind
                        | CheckpointMatch::NotLoopback4
                        | CheckpointMatch::NotLoopback6
                ) && !(rule["chain"] == "input" && action == CheckpointAction::Accept)
                {
                    return Err(invalid());
                }
                // The CGNAT exclusion: `docker:*` on INPUT, a
                // `host:published` accept of every address on either.
                if matched == CheckpointMatch::ExcludedSource4
                    && !((rule["chain"] == "input" || in_forward_chain)
                        && action == CheckpointAction::Accept)
                {
                    return Err(invalid());
                }
                if matches!(
                    matched,
                    CheckpointMatch::OriginalNotLoopback4 | CheckpointMatch::OriginalNotLoopback6
                ) && !(in_forward_chain && action == CheckpointAction::Accept)
                {
                    return Err(invalid());
                }
                // Only a `docker:` source's FORWARD accept excludes output
                // interfaces (#65 stage 5).
                if matched == CheckpointMatch::ExcludedOutputInterface {
                    let narrowed_by_set = expressions.iter().any(|expression| {
                        matches!(
                            validate_checkpoint_match(expression),
                            Ok(CheckpointMatch::SourceSet4 | CheckpointMatch::SourceSet6)
                        )
                    });
                    if !(in_forward_chain && action == CheckpointAction::Accept && narrowed_by_set)
                    {
                        return Err(invalid());
                    }
                }
                // Only a v2 FORWARD accept (an allow to a published service)
                // excludes an input interface.
                if matched == CheckpointMatch::ExcludedInterface
                    && !(in_forward_chain && action == CheckpointAction::Accept)
                {
                    return Err(invalid());
                }
                // An OUTPUT rule matches no ingress interface and no
                // publication (`ct status`/`ct original`).
                if in_output_chain
                    && matches!(
                        matched,
                        CheckpointMatch::Interface
                            | CheckpointMatch::ExcludedInterface
                            | CheckpointMatch::DnatStatus
                            | CheckpointMatch::OriginalPort
                            | CheckpointMatch::OriginalDestination4
                            | CheckpointMatch::OriginalDestination6
                    )
                {
                    return Err(invalid());
                }
                // A `docker:` source's set: an INPUT or FORWARD accept only,
                // naming a set this checkpoint declares.
                if matches!(
                    matched,
                    CheckpointMatch::SourceSet4 | CheckpointMatch::SourceSet6
                ) {
                    let name = expression["match"]["right"]
                        .as_str()
                        .and_then(|value| value.strip_prefix('@'))
                        .ok_or_else(invalid)?;
                    if in_output_chain
                        || action != CheckpointAction::Accept
                        || !declared_sets.contains(name)
                    {
                        return Err(invalid());
                    }
                    referenced_sets.insert(name.to_owned());
                }
                let (rank, observed_family, transport) = matched.details();
                if ranks.last().is_some_and(|last| *last >= rank)
                    || observed_family.is_some_and(|value| family.is_some_and(|old| old != value))
                {
                    return Err(invalid());
                }
                ranks.push(rank);
                family = family.or(observed_family);
                has_transport |= transport;
            }
            // A bridge pattern admits links of kind `bridge` only, and the
            // kind narrows an interface match. The CGNAT exclusion narrows
            // an interface match, or a `host:published` accept of listed
            // ports.
            let has = |wanted: CheckpointMatch| {
                expressions
                    .iter()
                    .any(|expression| validate_checkpoint_match(expression).ok() == Some(wanted))
            };
            let published = has(CheckpointMatch::FibLocal)
                || has(CheckpointMatch::OriginalNotLoopback4)
                || has(CheckpointMatch::OriginalNotLoopback6);
            let listed = expressions.iter().any(checkpoint_lists_ports);
            if (has(CheckpointMatch::InterfacePattern) && !has(CheckpointMatch::BridgeKind))
                || (has(CheckpointMatch::BridgeKind)
                    && !ranks.contains(&CheckpointMatch::Interface.details().0))
                || (has(CheckpointMatch::ExcludedSource4)
                    && !ranks.contains(&CheckpointMatch::Interface.details().0)
                    && !(published && listed))
                // A loopback exclusion without the local-destination match is
                // a `docker:*` accept, which admits bridge links only.
                || ((has(CheckpointMatch::NotLoopback4) || has(CheckpointMatch::NotLoopback6))
                    && !has(CheckpointMatch::FibLocal)
                    && !has(CheckpointMatch::BridgeKind))
            {
                return Err(invalid());
            }
            if action == CheckpointAction::Accept {
                validate_checkpoint_published(expressions, in_forward_chain, family)?;
            }
            // A set narrows the planned subnets and bridges it is emitted
            // with: never without them.
            let set_rank = CheckpointMatch::SourceSet4.details().0;
            if ranks.contains(&set_rank)
                && !(ranks.contains(&CheckpointMatch::Source4.details().0)
                    && ranks.contains(&CheckpointMatch::Interface.details().0))
            {
                return Err(invalid());
            }
            // A set-narrowed FORWARD accept is container egress to a
            // destination network and never onto a Docker bridge: it must
            // match the destination, and either exclude every Docker bridge
            // as output interface (`oifname != { ... }`) or match its
            // destination zone's exact output interfaces (`oifname == ...`).
            // Without them the accept would admit traffic routed onto a
            // bridge (#65 stage-5 audit).
            if ranks.contains(&set_rank) && in_forward_chain {
                let destination = CheckpointMatch::Destination4.details().0;
                let output = CheckpointMatch::OutputInterface.details().0;
                if !ranks.contains(&destination) || !ranks.contains(&output) {
                    return Err(invalid());
                }
            }
            if !has_transport
                || (action != CheckpointAction::Reject && family.is_none())
                || (action == CheckpointAction::Reject && !reject_family_matches(verdict, family))
            {
                return Err(invalid());
            }
        }
    }
    if !exception_positions.is_empty()
        && !default_positions.is_empty()
        && exception_positions.iter().max() >= default_positions.iter().min()
    {
        return Err(invalid());
    }
    if !forward_rule_positions.is_empty()
        && (forward_exception_positions.len() != 1
            || forward_exception_positions[0] >= *forward_rule_positions.iter().min().unwrap())
    {
        return Err(invalid());
    }
    // A schema v2 forward chain: its established/related accept, then its
    // invalid drop, then the rules, then the exemptions, then the defaults.
    let v2_forward = !forward_invalid_positions.is_empty()
        || !forward_tail_positions.is_empty()
        || forward_accepts;
    if v2_forward {
        let first_after_state = forward_rule_positions
            .iter()
            .chain(&forward_tail_positions)
            .min()
            .copied()
            .unwrap_or(usize::MAX);
        if forward_exception_positions.len() != 1
            || forward_invalid_positions.len() != 1
            || forward_exception_positions[0] >= forward_invalid_positions[0]
            || forward_invalid_positions[0] >= first_after_state
            || forward_rule_positions
                .iter()
                .any(|rule| forward_tail_positions.iter().any(|tail| tail < rule))
            || exemption_positions.iter().any(|exemption| {
                forward_default_positions
                    .iter()
                    .any(|default| default < exemption)
            })
        {
            return Err(invalid());
        }
    }
    // A schema v2 input chain: its invalid drop follows the established/
    // related accept and precedes every rule and default.
    if !input_invalid_positions.is_empty() {
        let established = objects.iter().position(|object| {
            object["rule"]["comment"] == "manyfw-exception-v1-established-related"
        });
        if input_invalid_positions.len() != 1
            || established.is_none_or(|established| established >= input_invalid_positions[0])
            || input_rule_positions
                .iter()
                .chain(&default_positions)
                .any(|position| *position < input_invalid_positions[0])
        {
            return Err(invalid());
        }
    }
    if referenced_sets != declared_sets {
        return Err(invalid());
    }
    // Every owned source is a complete, symmetric PAIR (chains-v11): both
    // sets declared, and each accept that references one has exactly one
    // twin identical but for the other set.
    docker_sync::pair_symmetry(objects, &declared_sets).map_err(|_| invalid())?;
    validate_v2_checkpoint_order(objects)?;
    Ok(value)
}

/// What a saved `host:published` or `docker:*` accept must still carry, as
/// emitted: its loopback exclusion (by the header on INPUT, the original
/// destination on FORWARD); the CGNAT exclusion of a `docker:*` accept and of
/// an IPv4 `host:published` accept that names no source; and, when its
/// source is open to the internet, individually listed ports. An uplink zone
/// is told from another interface zone only by that exclusion, so its ports
/// and the exclusion rest on the checkpoint's digest.
fn validate_checkpoint_published(
    expressions: &[serde_json::Value],
    forward: bool,
    family: Option<u8>,
) -> TxResult<()> {
    use CheckpointMatch as Match;
    let matches = expressions[..expressions.len() - 1]
        .iter()
        .map(|expression| validate_checkpoint_match(expression).map(|found| (found, expression)))
        .collect::<TxResult<Vec<_>>>()?;
    let has = |wanted: Match| matches.iter().any(|(found, _)| *found == wanted);
    let not_loopback = has(Match::NotLoopback4) || has(Match::NotLoopback6);
    let original_not_loopback =
        has(Match::OriginalNotLoopback4) || has(Match::OriginalNotLoopback6);
    // Only a `docker:*` accept of these rules names a link kind.
    let container = has(Match::BridgeKind);
    // A FORWARD accept of translated connections that names no translated
    // destination is a `host:published` one.
    let published = has(Match::FibLocal)
        || original_not_loopback
        || (forward
            && has(Match::DnatStatus)
            && !has(Match::Destination4)
            && !has(Match::Destination6));
    if !published && !container {
        return Ok(());
    }
    let invalid = || Err(TransactionError::CorruptCheckpoint);
    if (forward && !original_not_loopback) || (!forward && !not_loopback) {
        return invalid();
    }
    let excluded = has(Match::ExcludedSource4);
    if container {
        return if family == Some(4) && !excluded {
            invalid()
        } else {
            Ok(())
        };
    }
    let sources = matches
        .iter()
        .filter(|(found, _)| matches!(found, Match::Source4 | Match::Source6))
        .flat_map(|(_, expression)| checkpoint_networks(&expression["match"]["right"]))
        .collect::<Vec<_>>();
    let interfaces = has(Match::Interface);
    // Every IPv4 address is admitted only beside the CGNAT exclusion, and no
    // source is written as a `/0`.
    if (family == Some(4) && !interfaces && !excluded && sources.is_empty())
        || sources.iter().any(|network| network.prefix_len() == 0)
    {
        return invalid();
    }
    let private = !sources.is_empty() && sources.iter().all(manyfw_core::is_private_network);
    let public = excluded || (!interfaces && !private);
    if public && !expressions.iter().any(checkpoint_lists_ports) {
        return invalid();
    }
    Ok(())
}

/// The networks of a source match the checkpoint grammar accepted.
fn checkpoint_networks(value: &serde_json::Value) -> Vec<ipnet::IpNet> {
    if let Some(set) = value["set"].as_array() {
        return set.iter().flat_map(checkpoint_networks).collect();
    }
    let network = match value.as_str() {
        Some(address) => address
            .parse::<std::net::IpAddr>()
            .ok()
            .map(ipnet::IpNet::from),
        None => value["prefix"]["addr"]
            .as_str()
            .and_then(|address| address.parse().ok())
            .zip(value["prefix"]["len"].as_u64())
            .and_then(|(address, length)| {
                ipnet::IpNet::new(address, u8::try_from(length).ok()?).ok()
            }),
    };
    network.into_iter().collect()
}

/// The schema v2 layout as emitted (#65 stage-2 audit), checked whole on a
/// checkpoint that carries any v2 rule (an invalid drop or an exemption);
/// the v1 grammar above stays as it was for every other checkpoint. Each
/// chain is read in listing order:
///
/// - input: established/related, invalid, loopback, at most one ICMPv6
///   neighbour-discovery accept (then, with it, at most one DHCPv6 client
///   accept), the rules, then at most one default per family;
/// - forward (when present): established/related, invalid, the rules, the
///   exemptions, then the defaults, with exactly one exemption and one
///   default for each family with a FORWARD default, and nothing else.
fn validate_v2_checkpoint_order(objects: &[serde_json::Value]) -> TxResult<()> {
    let invalid = || TransactionError::CorruptCheckpoint;
    let rules = objects
        .iter()
        .filter_map(|object| object.get("rule"))
        .collect::<Vec<_>>();
    let comment =
        |rule: &serde_json::Value| rule["comment"].as_str().unwrap_or_default().to_owned();
    let v2 = rules.iter().any(|rule| {
        let comment = comment(rule);
        comment == layout_v2::INPUT_INVALID
            || comment == layout_v2::FORWARD_INVALID
            || comment.starts_with(layout_v2::EXEMPTION_PREFIX)
            || comment == layout_v2::OUTPUT_ESTABLISHED
            || comment == layout_v2::OUTPUT_LOOPBACK
            || comment.starts_with(layout_v2::NAT_RULE_PREFIX)
            || comment.starts_with(layout_v2::NAT_ACCEPT_PREFIX)
    }) || objects.iter().any(|object| {
        matches!(
            object["chain"]["name"].as_str(),
            Some("output" | layout_v2::DSTNAT_CHAIN | layout_v2::SRCNAT_CHAIN)
        )
    });
    if !v2 {
        return Ok(());
    }
    // output (#65 stage 3): established/related, loopback, then only rules;
    // a chain without its two accepts, or with anything else, is not the
    // emitted layout.
    let output = rules
        .iter()
        .filter(|rule| rule["chain"] == "output")
        .copied()
        .collect::<Vec<_>>();
    let output_chain = objects
        .iter()
        .any(|object| object["chain"]["name"] == "output");
    if (output_chain || !output.is_empty())
        && (output.len() < 3
            || comment(output[0]) != layout_v2::OUTPUT_ESTABLISHED
            || comment(output[1]) != layout_v2::OUTPUT_LOOPBACK
            || !output[2..]
                .iter()
                .all(|rule| comment(rule).starts_with("manyfw-rule-v1-")))
    {
        return Err(invalid());
    }
    // dstnat and srcnat (#65 stage 4): present with at least one rule, and
    // only their translations.
    for name in [layout_v2::DSTNAT_CHAIN, layout_v2::SRCNAT_CHAIN] {
        let listed = rules
            .iter()
            .filter(|rule| rule["chain"] == name)
            .collect::<Vec<_>>();
        let present = objects.iter().any(|object| object["chain"]["name"] == name);
        if present == listed.is_empty()
            || !listed
                .iter()
                .all(|rule| comment(rule).starts_with(layout_v2::NAT_RULE_PREFIX))
        {
            return Err(invalid());
        }
    }
    let family = |rule: &serde_json::Value| -> TxResult<CheckpointMatch> {
        let first = rule["expr"].get(0).ok_or_else(invalid)?;
        match validate_checkpoint_match(first)? {
            family @ (CheckpointMatch::Family4 | CheckpointMatch::Family6) => Ok(family),
            _ => Err(invalid()),
        }
    };
    let chain = |name: &str| {
        rules
            .iter()
            .filter(|rule| rule["chain"] == name)
            .copied()
            .collect::<Vec<_>>()
    };
    // input
    let input = chain("input");
    let mut position = 0;
    for expected in [
        layout_v2::INPUT_ESTABLISHED,
        layout_v2::INPUT_INVALID,
        layout_v2::INPUT_LOOPBACK,
    ] {
        if input.get(position).map(|rule| comment(rule)).as_deref() != Some(expected) {
            return Err(invalid());
        }
        position += 1;
    }
    let ipv6_control =
        input.get(position).map(|rule| comment(rule)).as_deref() == Some(layout_v2::INPUT_ICMPV6);
    if ipv6_control {
        position += 1;
        // The DHCPv6 client accept follows it (chains-v12). A table of an
        // earlier build has none, and its checkpoint is restored as it was.
        if input.get(position).map(|rule| comment(rule)).as_deref() == Some(layout_v2::INPUT_DHCPV6)
        {
            position += 1;
        }
    }
    // The families the input rules match (a rule names its family through
    // its family, address, or transport matches).
    let mut input_rule_families = BTreeSet::new();
    while let Some(rule) = input
        .get(position)
        .filter(|rule| comment(rule).starts_with("manyfw-rule-v1-"))
    {
        for expression in rule["expr"].as_array().into_iter().flatten() {
            if expression.get("match").is_some() {
                if let Some(family) = validate_checkpoint_match(expression)?.details().1 {
                    input_rule_families.insert(family);
                }
            }
        }
        position += 1;
    }
    // The accepts NAT entries derive (#65 stage 4), all IPv4.
    while input
        .get(position)
        .is_some_and(|rule| comment(rule).starts_with(layout_v2::NAT_ACCEPT_PREFIX))
    {
        input_rule_families.insert(4);
        position += 1;
    }
    let mut input_defaults = BTreeSet::new();
    for rule in &input[position..] {
        if !comment(rule).starts_with("manyfw-default-v1-")
            || !input_defaults.insert(format!("{:?}", family(rule)?))
        {
            return Err(invalid());
        }
    }
    // A deny layout (any default): ManyFW emits the default of every input
    // family it has a scope for, and its ICMPv6 neighbour-discovery accept
    // exactly when it has an IPv6 input scope. A checkpoint missing one of
    // them is not the emitted layout.
    let family_name = |family: u8| {
        format!(
            "{:?}",
            if family == 4 {
                CheckpointMatch::Family4
            } else {
                CheckpointMatch::Family6
            }
        )
    };
    let deny_input = |input_defaults: &BTreeSet<String>| {
        input_defaults.contains(&family_name(6)) == ipv6_control
            && input_rule_families
                .iter()
                .all(|family| input_defaults.contains(&family_name(*family)))
    };
    // forward
    let forward = chain("forward");
    if forward.is_empty() {
        // A v2 input default is a deny default, and a v2 deny default always
        // closes FORWARD too: the forward tail cannot be missing while an
        // input default survives.
        if !input_defaults.is_empty() {
            return Err(invalid());
        }
        return Ok(());
    }
    let mut position = 0;
    for expected in [layout_v2::FORWARD_ESTABLISHED, layout_v2::FORWARD_INVALID] {
        if forward.get(position).map(|rule| comment(rule)).as_deref() != Some(expected) {
            return Err(invalid());
        }
        position += 1;
    }
    while forward
        .get(position)
        .is_some_and(|rule| comment(rule).starts_with("manyfw-rule-v1-"))
    {
        position += 1;
    }
    while forward
        .get(position)
        .is_some_and(|rule| comment(rule).starts_with(layout_v2::NAT_ACCEPT_PREFIX))
    {
        position += 1;
    }
    // One exemption of exact names per family, followed either by none, or
    // by the named Docker bridges and then every Docker bridge pattern once.
    let mut exemptions = BTreeSet::new();
    let mut named = BTreeSet::new();
    let mut patterns: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    while let Some(rule) = forward
        .get(position)
        .filter(|rule| comment(rule).starts_with(layout_v2::EXEMPTION_PREFIX))
    {
        let family = format!("{:?}", family(rule)?);
        let right = &rule["expr"][1]["match"]["right"];
        let pattern = right.as_str().filter(|name| {
            manyfw_core::backend::DOCKER_BRIDGE_PATTERNS
                .into_iter()
                .any(|pattern| pattern == *name)
        });
        let kind = rule["expr"]
            .as_array()
            .is_some_and(|fields| fields.len() == 4);
        let in_order = match (kind, pattern) {
            (false, _) => exemptions.insert(family),
            (true, None) => exemptions.contains(&family) && named.insert(family),
            (true, Some(pattern)) => {
                named.contains(&family)
                    && patterns
                        .entry(family)
                        .or_default()
                        .insert(pattern.to_owned())
            }
        };
        if !in_order {
            return Err(invalid());
        }
        position += 1;
    }
    if named.len() != patterns.len()
        || patterns
            .values()
            .any(|listed| listed.len() != manyfw_core::backend::DOCKER_BRIDGE_PATTERNS.len())
    {
        return Err(invalid());
    }
    let mut defaults = BTreeSet::new();
    for rule in &forward[position..] {
        if !comment(rule).starts_with("manyfw-default-v1-")
            || !defaults.insert(format!("{:?}", family(rule)?))
        {
            return Err(invalid());
        }
    }
    if exemptions != defaults {
        return Err(invalid());
    }
    // A deny default is emitted as one layout: the input defaults with
    // their ICMPv6 control, and the FORWARD exemption/default pair of both
    // families. Removing a whole family's pair, the whole FORWARD tail, or
    // an input default does not restore the emitted table.
    let both = BTreeSet::from([family_name(4), family_name(6)]);
    if (!defaults.is_empty() || !input_defaults.is_empty())
        && (defaults != both || input_defaults.is_empty() || !deny_input(&input_defaults))
    {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckpointMatch {
    Family4,
    Family6,
    Source4,
    Source6,
    /// `ip`/`ip6 saddr @docker_src_…`: a `docker:` source's owned set (#65
    /// stage 5), after its planned subnets and before its bridges.
    SourceSet4,
    SourceSet6,
    Interface,
    /// `meta iifname br-X*`: one Docker bridge name pattern.
    InterfacePattern,
    /// `meta iifkind bridge`, beside a pattern.
    BridgeKind,
    /// `ip saddr != 100.64.0.0/10`: a `docker:*` accept's sources.
    ExcludedSource4,
    /// `meta iifname != B`: a schema v2 allow's exclusion of the input
    /// interface its publication's DNAT excludes (one exact name).
    ExcludedInterface,
    OriginalDestination4,
    OriginalDestination6,
    /// `ct original ip daddr` of a prefix or a set (a NAT entry's derived
    /// accept only, #65 stage 4).
    OriginalNetworks4,
    /// `fib daddr type local` (a dstnat entry to `host:self` only).
    FibLocal,
    Destination4,
    Destination6,
    /// `ip`/`ip6 daddr != loopback` and its `ct original` form (a
    /// `host:published` accept only).
    NotLoopback4,
    NotLoopback6,
    OriginalNotLoopback4,
    OriginalNotLoopback6,
    OutputInterface,
    /// `meta oifname != { ... }`: a `docker:` source's FORWARD allow
    /// excluding every Docker bridge (#65 stage 5).
    ExcludedOutputInterface,
    DnatStatus,
    OriginalPort,
    Transport4,
    Transport6,
    TransportEither,
}

impl CheckpointMatch {
    fn details(self) -> (u8, Option<u8>, bool) {
        match self {
            Self::Family4 => (0, Some(4), false),
            Self::Family6 => (0, Some(6), false),
            Self::Source4 | Self::ExcludedSource4 => (1, Some(4), false),
            Self::Source6 => (1, Some(6), false),
            Self::SourceSet4 => (2, Some(4), false),
            Self::SourceSet6 => (2, Some(6), false),
            Self::Interface | Self::InterfacePattern => (3, None, false),
            Self::BridgeKind => (4, None, false),
            Self::ExcludedInterface => (5, None, false),
            Self::OriginalDestination4 | Self::OriginalNetworks4 | Self::OriginalNotLoopback4 => {
                (6, Some(4), false)
            }
            Self::OriginalDestination6 | Self::OriginalNotLoopback6 => (6, Some(6), false),
            Self::FibLocal => (6, None, false),
            Self::Destination4 | Self::NotLoopback4 => (7, Some(4), false),
            Self::Destination6 | Self::NotLoopback6 => (7, Some(6), false),
            Self::OutputInterface | Self::ExcludedOutputInterface => (8, None, false),
            Self::DnatStatus => (9, None, false),
            Self::OriginalPort => (10, None, true),
            Self::Transport4 => (11, Some(4), true),
            Self::Transport6 => (11, Some(6), true),
            Self::TransportEither => (11, None, true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckpointAction {
    Accept,
    Drop,
    Reject,
}

fn validate_checkpoint_verdict(expression: &serde_json::Value) -> TxResult<CheckpointAction> {
    let verdict = expression
        .as_object()
        .ok_or(TransactionError::CorruptCheckpoint)?;
    if verdict.len() != 1 {
        return Err(TransactionError::CorruptCheckpoint);
    }
    match verdict
        .iter()
        .next()
        .map(|(key, value)| (key.as_str(), value))
    {
        Some(("accept", value)) if value.is_null() => Ok(CheckpointAction::Accept),
        Some(("drop", value)) if value.is_null() => Ok(CheckpointAction::Drop),
        Some(("reject", value))
            if value["expr"] == "port-unreachable"
                && matches!(value["type"].as_str(), Some("icmp" | "icmpv6"))
                && value.as_object().is_some_and(|fields| {
                    fields
                        .keys()
                        .all(|key| ["type", "expr"].contains(&key.as_str()))
                        && fields.len() == 2
                }) =>
        {
            Ok(CheckpointAction::Reject)
        }
        _ => Err(TransactionError::CorruptCheckpoint),
    }
}

fn reject_family_matches(expression: &serde_json::Value, family: Option<u8>) -> bool {
    let reject_type = expression["reject"]["type"].as_str();
    matches!(
        (family, reject_type),
        (Some(4), Some("icmp")) | (Some(6), Some("icmpv6"))
    ) || matches!((family, reject_type), (None, Some("icmp" | "icmpv6")))
}

fn validate_checkpoint_match(expression: &serde_json::Value) -> TxResult<CheckpointMatch> {
    let invalid = || TransactionError::CorruptCheckpoint;
    let matcher = expression
        .get("match")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(invalid)?;
    if matcher.len() != 3 {
        return Err(invalid());
    }
    let left = matcher
        .get("left")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(invalid)?;
    if left.len() != 1 {
        return Err(invalid());
    }
    let right = matcher.get("right").ok_or_else(invalid)?;
    if matcher.get("op").and_then(serde_json::Value::as_str) == Some("in")
        && left.get("ct") == Some(&serde_json::json!({"key":"status"}))
        && right == "dnat"
    {
        return Ok(CheckpointMatch::DnatStatus);
    }
    // A `host:published` accept's loopback exclusion, by the header or the
    // original destination.
    if matcher.get("op").and_then(serde_json::Value::as_str) == Some("!=") {
        for (family, header, original) in [
            (
                AddressFamily::Ipv4,
                CheckpointMatch::NotLoopback4,
                CheckpointMatch::OriginalNotLoopback4,
            ),
            (
                AddressFamily::Ipv6,
                CheckpointMatch::NotLoopback6,
                CheckpointMatch::OriginalNotLoopback6,
            ),
        ] {
            let (name, loopback) = loopback_value(family);
            if *right != loopback {
                continue;
            }
            if left.get("payload") == Some(&serde_json::json!({"protocol":name,"field":"daddr"})) {
                return Ok(header);
            }
            if left.get("ct")
                == Some(&serde_json::json!({"dir":"original","key":format!("{name} daddr")}))
            {
                return Ok(original);
            }
        }
    }
    if matcher.get("op").and_then(serde_json::Value::as_str) == Some("!=")
        && left.get("payload") == Some(&serde_json::json!({"protocol":"ip","field":"saddr"}))
    {
        let excluded = manyfw_core::backend::docker_star_excluded_sources();
        return (*right
            == serde_json::json!({"prefix":{
                "addr": excluded.network().to_string(),
                "len": excluded.prefix_len()
            }}))
        .then_some(CheckpointMatch::ExcludedSource4)
        .ok_or_else(invalid);
    }
    if matcher.get("op").and_then(serde_json::Value::as_str) == Some("!=")
        && left.get("meta") == Some(&serde_json::json!({"key":"iifname"}))
        && right.as_str().is_some_and(valid_interface_name)
    {
        return Ok(CheckpointMatch::ExcludedInterface);
    }
    if matcher.get("op").and_then(serde_json::Value::as_str) == Some("!=")
        && left.get("meta") == Some(&serde_json::json!({"key":"oifname"}))
    {
        validate_checkpoint_interfaces(right)?;
        return Ok(CheckpointMatch::ExcludedOutputInterface);
    }
    if matcher.get("op").and_then(serde_json::Value::as_str) != Some("==") {
        return Err(invalid());
    }
    if left.get("fib") == Some(&serde_json::json!({"result":"type","flags":["daddr"]}))
        && right == "local"
    {
        return Ok(CheckpointMatch::FibLocal);
    }
    if let Some(ct) = left.get("ct").and_then(serde_json::Value::as_object) {
        if left.len() != 1 || ct.len() != 2 {
            return Err(invalid());
        }
        if ct.get("dir").and_then(serde_json::Value::as_str) != Some("original") {
            return Err(invalid());
        }
        return match ct.get("key").and_then(serde_json::Value::as_str) {
            Some("ip daddr") => {
                let Some(address) = right.as_str() else {
                    validate_checkpoint_address(right, 4)?;
                    return Ok(CheckpointMatch::OriginalNetworks4);
                };
                let parsed = address.parse::<std::net::IpAddr>().map_err(|_| invalid())?;
                match parsed {
                    std::net::IpAddr::V4(_) => Ok(CheckpointMatch::OriginalDestination4),
                    std::net::IpAddr::V6(_) => Ok(CheckpointMatch::OriginalDestination6),
                }
            }
            Some("ip6 daddr") => {
                validate_checkpoint_address(right, 6)?;
                Ok(CheckpointMatch::OriginalDestination6)
            }
            Some("proto-dst") => {
                validate_checkpoint_ports(right)?;
                Ok(CheckpointMatch::OriginalPort)
            }
            _ => Err(invalid()),
        };
    }
    let Some(meta) = left.get("meta").and_then(serde_json::Value::as_object) else {
        let payload = left
            .get("payload")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(invalid)?;
        if payload.len() != 2 {
            return Err(invalid());
        }
        let protocol = payload.get("protocol").and_then(serde_json::Value::as_str);
        let field = payload.get("field").and_then(serde_json::Value::as_str);
        // A `docker:` source's owned set (#65 stage 5): a set reference of
        // the header's family, never a literal.
        if let Some(name) = right.as_str().and_then(|value| value.strip_prefix('@')) {
            return match (
                protocol,
                field,
                manyfw_core::backend::docker_source_set_family(name),
            ) {
                (Some("ip"), Some("saddr"), Some(AddressFamily::Ipv4)) => {
                    Ok(CheckpointMatch::SourceSet4)
                }
                (Some("ip6"), Some("saddr"), Some(AddressFamily::Ipv6)) => {
                    Ok(CheckpointMatch::SourceSet6)
                }
                _ => Err(invalid()),
            };
        }
        return match (protocol, field) {
            (Some("ip"), Some("saddr")) => {
                validate_checkpoint_address(right, 4)?;
                Ok(CheckpointMatch::Source4)
            }
            (Some("ip6"), Some("saddr")) => {
                validate_checkpoint_address(right, 6)?;
                Ok(CheckpointMatch::Source6)
            }
            (Some("ip"), Some("daddr")) => {
                validate_checkpoint_address(right, 4)?;
                Ok(CheckpointMatch::Destination4)
            }
            (Some("ip6"), Some("daddr")) => {
                validate_checkpoint_address(right, 6)?;
                Ok(CheckpointMatch::Destination6)
            }
            (Some("ip"), Some("protocol")) if right == "icmp" => Ok(CheckpointMatch::Transport4),
            (Some("tcp" | "udp"), Some("dport")) => {
                validate_checkpoint_ports(right)?;
                Ok(CheckpointMatch::TransportEither)
            }
            _ => Err(invalid()),
        };
    };
    if meta.len() != 1 {
        return Err(invalid());
    }
    match meta.get("key").and_then(serde_json::Value::as_str) {
        Some("nfproto") if right == "ipv4" => Ok(CheckpointMatch::Family4),
        Some("nfproto") if right == "ipv6" => Ok(CheckpointMatch::Family6),
        Some("iifname")
            if manyfw_core::backend::DOCKER_BRIDGE_PATTERNS
                .into_iter()
                .any(|pattern| right == pattern) =>
        {
            Ok(CheckpointMatch::InterfacePattern)
        }
        Some("iifkind") if right == "bridge" => Ok(CheckpointMatch::BridgeKind),
        Some("iifname") => {
            validate_checkpoint_interfaces(right)?;
            Ok(CheckpointMatch::Interface)
        }
        Some("oifname") => {
            validate_checkpoint_interfaces(right)?;
            Ok(CheckpointMatch::OutputInterface)
        }
        Some("l4proto") if right == "ipv6-icmp" => Ok(CheckpointMatch::Transport6),
        Some("l4proto") if matches!(right.as_str(), Some("tcp" | "udp")) => {
            Ok(CheckpointMatch::TransportEither)
        }
        _ => Err(invalid()),
    }
}

/// One rule of ManyFW's nat chains in a checkpoint (#65 stage 4), as
/// emitted: IPv4 matches in rank order (family, sources, input interfaces,
/// `fib daddr type local` in dstnat only, destinations, output interfaces
/// in srcnat only, the transport), then the chain's own translation: `dnat
/// ip to <IPv4>[:port]` or `redirect [to :port]` in dstnat (with a
/// destination port), `snat ip to <IPv4>` or `masquerade` in srcnat.
fn validate_checkpoint_translation(chain: &str, expressions: &[serde_json::Value]) -> TxResult<()> {
    use serde_json::Value;
    let invalid = || TransactionError::CorruptCheckpoint;
    let (statement, matches) = expressions.split_last().ok_or_else(invalid)?;
    let dstnat = chain == layout_v2::DSTNAT_CHAIN;
    let mut ranks = Vec::new();
    let mut has_port = false;
    for expression in matches {
        let matched = validate_checkpoint_match(expression)?;
        let allowed = match matched {
            CheckpointMatch::Family4
            | CheckpointMatch::Source4
            | CheckpointMatch::Interface
            | CheckpointMatch::Destination4
            | CheckpointMatch::TransportEither => true,
            CheckpointMatch::FibLocal => dstnat,
            CheckpointMatch::OutputInterface | CheckpointMatch::Transport4 => !dstnat,
            _ => false,
        };
        let (rank, family, _) = matched.details();
        if !allowed
            || family.is_some_and(|family| family != 4)
            || ranks.last().is_some_and(|last| *last >= rank)
        {
            return Err(invalid());
        }
        ranks.push(rank);
        has_port |= expression["match"]["left"]["payload"]["field"] == "dport";
    }
    let object = statement
        .as_object()
        .filter(|fields| fields.len() == 1)
        .ok_or_else(invalid)?;
    let (kind, value) = object.iter().next().ok_or_else(invalid)?;
    let ipv4 = |value: &Value| {
        value
            .as_str()
            .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok())
            .is_some_and(|address| {
                !address.is_unspecified()
                    && !address.is_loopback()
                    && !address.is_multicast()
                    && !address.is_broadcast()
            })
    };
    let port = |value: &Value| {
        value
            .as_u64()
            .is_some_and(|port| (1..=u64::from(u16::MAX)).contains(&port))
    };
    let only = |value: &Value, fields: &[&str]| {
        value
            .as_object()
            .is_some_and(|object| object.keys().all(|key| fields.contains(&key.as_str())))
    };
    let valid = match (dstnat, kind.as_str()) {
        (true, "dnat") => {
            has_port
                && only(value, &["family", "addr", "port"])
                && value["family"] == "ip"
                && ipv4(&value["addr"])
                && (value.get("port").is_none() || port(&value["port"]))
        }
        (true, "redirect") => {
            has_port && (value.is_null() || (only(value, &["port"]) && port(&value["port"])))
        }
        (false, "snat") => {
            only(value, &["family", "addr"]) && value["family"] == "ip" && ipv4(&value["addr"])
        }
        (false, "masquerade") => value.is_null(),
        _ => false,
    };
    if valid { Ok(()) } else { Err(invalid()) }
}

/// A NAT entry's derived accept in a checkpoint (#65 stage 4), as emitted:
/// IPv4 matches in rank order (the family or the sources, input
/// interfaces, the original destination, the translated destination),
/// then `ct status dnat`, the original ports, the translated ports, and
/// accept.
fn validate_checkpoint_translation_accept(expressions: &[serde_json::Value]) -> TxResult<()> {
    let invalid = || TransactionError::CorruptCheckpoint;
    let (verdict, matches) = expressions.split_last().ok_or_else(invalid)?;
    if validate_checkpoint_verdict(verdict)? != CheckpointAction::Accept {
        return Err(invalid());
    }
    let mut ranks = Vec::new();
    let mut seen = BTreeSet::new();
    for expression in matches {
        let matched = validate_checkpoint_match(expression)?;
        let allowed = matches!(
            matched,
            CheckpointMatch::Family4
                | CheckpointMatch::Source4
                | CheckpointMatch::Interface
                | CheckpointMatch::OriginalDestination4
                | CheckpointMatch::OriginalNetworks4
                | CheckpointMatch::Destination4
                | CheckpointMatch::DnatStatus
                | CheckpointMatch::OriginalPort
                | CheckpointMatch::TransportEither
        );
        let (rank, family, _) = matched.details();
        if !allowed
            || family.is_some_and(|family| family != 4)
            || ranks.last().is_some_and(|last| *last >= rank)
        {
            return Err(invalid());
        }
        ranks.push(rank);
        seen.insert(format!("{matched:?}"));
    }
    // The translated destination is always named (#65 stage-4 audit, L2).
    if !seen.contains("DnatStatus")
        || !seen.contains("OriginalPort")
        || !seen.contains("TransportEither")
        || !seen.contains("Destination4")
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_checkpoint_address(value: &serde_json::Value, family: u8) -> TxResult<()> {
    use serde_json::Value;
    let invalid = || TransactionError::CorruptCheckpoint;
    let valid_address = |address: &str| {
        address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| (family == 4 && ip.is_ipv4()) || (family == 6 && ip.is_ipv6()))
    };
    match value {
        Value::String(address) if valid_address(address) => Ok(()),
        Value::Object(object) if object.len() == 1 => {
            if let Some(set) = object.get("set").and_then(Value::as_array) {
                if set.is_empty()
                    || set.iter().any(|member| {
                        if let Some(address) = member.as_str() {
                            return !valid_address(address);
                        }
                        let Some(prefix) = member.get("prefix").and_then(Value::as_object) else {
                            return true;
                        };
                        let Some(address) = prefix.get("addr").and_then(Value::as_str) else {
                            return true;
                        };
                        let maximum = if family == 4 { 32 } else { 128 };
                        prefix.len() != 2
                            || !valid_address(address)
                            || prefix
                                .get("len")
                                .and_then(Value::as_u64)
                                .is_none_or(|length| length > maximum)
                    })
                {
                    return Err(invalid());
                }
                return Ok(());
            }
            let prefix = object
                .get("prefix")
                .and_then(Value::as_object)
                .ok_or_else(invalid)?;
            let address = prefix
                .get("addr")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            let maximum = if family == 4 { 32 } else { 128 };
            if prefix.len() == 2
                && valid_address(address)
                && prefix
                    .get("len")
                    .and_then(Value::as_u64)
                    .is_some_and(|length| length <= maximum)
            {
                Ok(())
            } else {
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

fn validate_checkpoint_interfaces(value: &serde_json::Value) -> TxResult<()> {
    let invalid = || TransactionError::CorruptCheckpoint;
    let names = if let Some(name) = value.as_str() {
        vec![name]
    } else {
        value["set"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|item| item.as_str().ok_or_else(invalid))
            .collect::<TxResult<Vec<_>>>()?
    };
    if names.is_empty() || !names.iter().all(|name| valid_interface_name(name)) {
        return Err(invalid());
    }
    Ok(())
}

/// Whether `expression` matches individually listed destination ports: the
/// header's or the original ones, no range.
fn checkpoint_lists_ports(expression: &serde_json::Value) -> bool {
    let matcher = &expression["match"];
    let destination_port = matcher["left"]["payload"]["field"] == "dport"
        || matcher["left"]["ct"]["key"] == "proto-dst";
    let right = &matcher["right"];
    let listed = match right["set"].as_array() {
        Some(set) => !set.is_empty() && set.iter().all(serde_json::Value::is_u64),
        None => right.is_u64(),
    };
    matcher["op"] == "==" && destination_port && listed
}

fn validate_checkpoint_ports(value: &serde_json::Value) -> TxResult<()> {
    use serde_json::Value;
    let invalid = || TransactionError::CorruptCheckpoint;
    let valid_port = |value: &Value| {
        value
            .as_u64()
            .is_some_and(|port| (1..=u16::MAX as u64).contains(&port))
    };
    let valid = match value {
        Value::Number(_) => valid_port(value),
        Value::Object(object) if object.len() == 1 => {
            if let Some(set) = object.get("set").and_then(Value::as_array) {
                !set.is_empty()
                    && set.iter().all(|item| {
                        if let Some(range) = item.get("range").and_then(Value::as_array) {
                            range.len() == 2
                                && valid_port(&range[0])
                                && valid_port(&range[1])
                                && range[0].as_u64() <= range[1].as_u64()
                        } else {
                            valid_port(item)
                        }
                    })
            } else if let Some(range) = object.get("range").and_then(Value::as_array) {
                range.len() == 2
                    && valid_port(&range[0])
                    && valid_port(&range[1])
                    && range[0].as_u64() <= range[1].as_u64()
            } else {
                false
            }
        }
        _ => false,
    };
    if valid { Ok(()) } else { Err(invalid()) }
}

fn restore_document(saved: &str) -> TxResult<serde_json::Value> {
    use serde_json::json;
    let value = validate_reboot_checkpoint_json(saved)?;
    let mut commands = Vec::new();
    let entries = value["nftables"]
        .as_array()
        .ok_or(TransactionError::CorruptCheckpoint)?;
    // The owned `docker:` source sets (#65 stage 5) are restored declared
    // and empty (the checkpoint never holds their elements), after the
    // chains and before every rule, which may reference them.
    let sets = entries
        .iter()
        .filter_map(|entry| entry.get("set"))
        .map(|set| {
            // The checkpoint was validated (`verify_owned_table_json`), so
            // the name is an owned set's: declared as Apply declares it.
            let family = set["name"]
                .as_str()
                .and_then(manyfw_core::backend::docker_source_set_family)
                .ok_or(TransactionError::CorruptCheckpoint)?;
            Ok(json!({"add":{"set":layout_v2::source_set_object(
                set["name"].as_str().unwrap_or_default(),
                family
            )}}))
        })
        .collect::<TxResult<Vec<_>>>()?;
    let mut sets_added = sets.is_empty();
    for entry in entries {
        if !sets_added && entry.get("rule").is_some() {
            commands.extend(sets.iter().cloned());
            sets_added = true;
        }
        if let Some(table) = entry.get("table") {
            commands.push(json!({"create":{"table":{
                "family":table["family"],
                "name":table["name"],
                "comment":table["comment"]
            }}}));
        } else if let Some(chain) = entry.get("chain") {
            let mut chain = chain.clone();
            if let Some(fields) = chain.as_object_mut() {
                fields.remove("handle");
            }
            commands.push(json!({"add":{"chain":chain}}));
        } else if let Some(rule) = entry.get("rule") {
            let mut rule = rule.clone();
            if let Some(fields) = rule.as_object_mut() {
                fields.remove("handle");
            }
            commands.push(json!({"add":{"rule":rule}}));
        }
    }
    Ok(json!({"nftables":commands}))
}

fn reboot_restore_script(saved: &str) -> TxResult<String> {
    serde_json::to_string(&restore_document(saved)?)
        .map_err(|_| TransactionError::CorruptCheckpoint)
}

/// Owned-table equality in the binding's canonical form, so a listing that
/// differs only in `metainfo` (for example after an nft upgrade), counters,
/// handles, or object order is the same owned state.
fn owned_table_json_equal(left: &str, right: &str) -> TxResult<bool> {
    let canonical = |listing: &str| {
        serde_json::from_str::<serde_json::Value>(listing)
            .map_err(|_| TransactionError::CorruptCheckpoint)
            .and_then(|value| {
                canonical_owned_state(value).map_err(|_| TransactionError::CorruptCheckpoint)
            })
    };
    Ok(canonical(left)? == canonical(right)?)
}

#[cfg(test)]
fn nft_ports(ports: &PortScope) -> TxResult<String> {
    match ports {
        PortScope::Specific(ranges) if ranges.len() == 1 && ranges[0].start == ranges[0].end => {
            Ok(ranges[0].start.to_string())
        }
        PortScope::Specific(ranges) if !ranges.is_empty() => {
            let values = ranges
                .iter()
                .map(|range| {
                    if range.start == range.end {
                        range.start.to_string()
                    } else {
                        format!("{}-{}", range.start, range.end)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            Ok(format!("{{ {values} }}"))
        }
        _ => Err(backend_error("unsupported port scope")),
    }
}

/// What a submitted nft JSON batch that nft refused reports (nft's own error
/// goes to stderr); docker-sync recognises it to try a refused batch once more.
pub(crate) const NFT_BATCH_FAILED: &str = "nft JSON batch failed";

fn run_nft_json(document: &str, domain: &str) -> TxResult<()> {
    PreparedNftBatch::prepare(document, domain)?.submit()
}

/// [`run_nft_json`] whose refusal carries nft's own first line of error
/// (bounded, control characters removed), for docker-sync's log: an `EEXIST`
/// (a `create` of an element that exists) reads "File exists" there.
pub(crate) fn run_nft_json_with_detail(document: &str, domain: &str) -> TxResult<()> {
    PreparedNftBatch::prepare(document, domain)?.submit_with_detail(true)
}

/// The first line of nft's stderr, at most 300 characters, with every control
/// character replaced by a space.
fn nft_error_detail(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .chars()
        .take(300)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

/// The lock this process holds for the transaction's `domain`, for the
/// `nft` child to inherit. A batch is only ever submitted under that lock;
/// without it there is nothing to keep recovery from judging the state
/// while the batch can still commit, so submission refuses.
fn nft_submission_fence(domain: &str) -> TxResult<manyfw_core::transaction::SubmissionFence> {
    manyfw_core::transaction::SubmissionFence::for_domain(domain).map_err(|_| {
        backend_error(&format!(
            "an nft batch is submitted only under the ManyFW transaction lock, and this process holds none for {domain}"
        ))
    })
}

/// A validated batch with its `nft --json --file -` process started and
/// nothing written to it yet. Preparing changes no firewall state, so a
/// failure up to this point is a refusal before mutation; `submit` is the
/// first step whose outcome may be a change.
///
/// The `nft` child inherits the transaction lock (the submission fence) and
/// holds it until it exits. If this process dies after handing over the
/// batch, recovery cannot take the lock, and so cannot record a rollback,
/// until the batch has committed or failed. The child is also killed when
/// the thread that spawned it exits (`PR_SET_PDEATHSIG`); ManyFW runs every
/// transaction, and so every submission, on the process' main thread, which
/// lives for the whole transaction.
struct PreparedNftBatch {
    child: std::process::Child,
    document: String,
}

impl PreparedNftBatch {
    fn prepare(document: &str, domain: &str) -> TxResult<Self> {
        let value: serde_json::Value = serde_json::from_str(document)
            .map_err(|_| backend_error("invalid nftables JSON change artifact"))?;
        if value["nftables"].as_array().is_none() {
            return Err(backend_error("nftables JSON artifact lacks commands"));
        }
        let fence = nft_submission_fence(domain)?;
        let mut command = Command::new("nft");
        command
            .args(["--json", "--file", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        fence.configure_submitter(&mut command);
        let child = command
            .spawn()
            .map_err(|error| backend_error(&format!("cannot start nft: {error}")))?;
        // The child has its own copies; this process keeps its lock as before.
        drop(fence);
        Ok(Self {
            child,
            document: document.to_owned(),
        })
    }

    /// Ends the waiting process without giving it a batch.
    fn abandon(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn submit(self) -> TxResult<()> {
        self.submit_with_detail(false)
    }

    fn submit_with_detail(mut self, detail: bool) -> TxResult<()> {
        // Dropping the handle after the write closes nft's stdin.
        let written = match self.child.stdin.take() {
            Some(mut stdin) => stdin
                .write_all(self.document.as_bytes())
                .map_err(|error| backend_error(&format!("cannot submit nft JSON batch: {error}"))),
            None => Err(backend_error("nft stdin unavailable")),
        };
        if let Err(error) = written {
            // The outcome is unknown (nft may have read part or all of the
            // batch), so the error is returned as is; the process is still
            // reaped so a long-lived recovery worker does not collect zombies.
            let _ = self.child.wait();
            return Err(error);
        }
        let output = self
            .child
            .wait_with_output()
            .map_err(|error| backend_error(&format!("cannot wait for nft: {error}")))?;
        if !output.status.success() {
            let reason = nft_error_detail(&output.stderr);
            return Err(backend_error(&if detail && !reason.is_empty() {
                format!("{NFT_BATCH_FAILED}: {reason}")
            } else {
                NFT_BATCH_FAILED.to_owned()
            }));
        }
        Ok(())
    }
}

/// `nft` arguments for validating a JSON batch. `--check` makes nft validate
/// the batch without committing it, so the ruleset is never changed.
const NFT_CHECK_ARGS: [&str; 4] = ["--check", "--json", "--file", "-"];

/// Validates an nftables JSON change artifact with `nft --check`; never commits.
fn check_nft_json(document: &str) -> TxResult<()> {
    let value: serde_json::Value = serde_json::from_str(document)
        .map_err(|_| backend_error("invalid nftables JSON change artifact"))?;
    if value["nftables"].as_array().is_none() {
        return Err(backend_error("nftables JSON artifact lacks commands"));
    }
    let mut child = Command::new("nft")
        .args(NFT_CHECK_ARGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| backend_error(&format!("cannot start nft --check: {error}")))?;
    child
        .stdin
        .take()
        .ok_or_else(|| backend_error("nft stdin unavailable"))?
        .write_all(document.as_bytes())
        .map_err(|error| backend_error(&format!("cannot submit nft JSON batch: {error}")))?;
    let output = child
        .wait_with_output()
        .map_err(|error| backend_error(&format!("cannot wait for nft --check: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.lines().next().unwrap_or_default();
        return Err(backend_error(&format!(
            "nft --check rejected the change artifact: {detail}"
        )));
    }
    Ok(())
}

pub(crate) fn nft_runtime_ready() -> Result<(), String> {
    let output = Command::new("nft")
        .arg("--version")
        .output()
        .map_err(|_| "nft executable is unavailable".to_string())?;
    if !output.status.success() {
        return Err("nft executable is unavailable".into());
    }
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|_| "kernel version is unavailable".to_string())?;
    let capability = manyfw_core::backend::NftRuntimeCapability {
        nf_tables: manyfw_core::backend::CapabilityState::Supported,
        nft_binary: manyfw_core::backend::CapabilityState::Supported,
        nft_version: Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        kernel_version: Some(kernel.trim().to_string()),
    };
    if let Some(reason) = capability.blocking_diagnostics().into_iter().next() {
        return Err(reason);
    }
    let ruleset = Command::new("nft")
        .args(["-j", "list", "ruleset"])
        .output()
        .map_err(|_| "nf_tables kernel capability could not be queried".to_string())?;
    if !ruleset.status.success() {
        let stderr = String::from_utf8_lossy(&ruleset.stderr).to_ascii_lowercase();
        if stderr.contains("operation not supported")
            || stderr.contains("not supported")
            || stderr.contains("unknown family")
        {
            return Err("nf_tables kernel support is unavailable".into());
        }
        return Err("nf_tables kernel support could not be verified".into());
    }
    if serde_json::from_slice::<serde_json::Value>(&ruleset.stdout).is_err() {
        return Err("nft JSON ruleset listing is unsupported or malformed".into());
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoverySupervisor {
    Systemd,
    OpenRc,
}

fn select_recovery_supervisor(
    systemd_runtime: bool,
    openrc_runtime: bool,
) -> Option<RecoverySupervisor> {
    if systemd_runtime {
        Some(RecoverySupervisor::Systemd)
    } else if openrc_runtime {
        Some(RecoverySupervisor::OpenRc)
    } else {
        None
    }
}

/// The child's stdout is dropped: `rc-service <name> status` prints a status
/// line, which must not reach this command's own stdout, where the report is
/// JSON.
fn command_succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

pub(crate) const RECOVERY_SUPERVISOR_REQUIRED: &str =
    "an enabled and active ManyFW recovery supervisor is required: run `sudo manyfw enable`";

pub(crate) fn recovery_supervisor_ready() -> bool {
    match select_recovery_supervisor(
        std::path::Path::new("/run/systemd/system").is_dir(),
        std::path::Path::new("/run/openrc/softlevel").is_file(),
    ) {
        Some(RecoverySupervisor::Systemd) => {
            command_succeeds(
                "systemctl",
                &["is-active", "--quiet", "manyfw-recovery.service"],
            ) && crate::service::recovery_enabled(
                &crate::service::LiveSystem,
                crate::service::ServiceManager::Systemd,
            ) == Ok(true)
        }
        Some(RecoverySupervisor::OpenRc) => {
            std::path::Path::new("/etc/runlevels/default/manyfw-recovery").exists()
                && command_succeeds("rc-service", &["manyfw-recovery", "status"])
        }
        None => false,
    }
}

pub(crate) const ROOT_REQUIRED: &str = "this command requires root and ManyFW never elevates itself: run it as `sudo manyfw <command>`. If sudo cannot find manyfw, install the root-owned system copy with `install.sh --system`";

fn running_executable_trust_violation() -> Option<String> {
    match std::env::current_exe() {
        Ok(executable) => executable_trust_violation(&executable, std::path::Path::new("/"), 0),
        Err(error) => Some(format!("cannot determine the running executable: {error}")),
    }
}

/// Root must not run firewall-changing commands from a ManyFW that an
/// unprivileged user could replace (for example a `~/.local/bin` install run
/// through sudo). This is setup hygiene, not a defence against a binary that
/// was already tampered with.
fn require_trusted_executable() -> TxResult<()> {
    match running_executable_trust_violation() {
        None => Ok(()),
        Some(violation) => Err(backend_error(&format!(
            "refusing to run as root from an executable other users could replace: {violation}. Install the root-owned system copy with `install.sh --system` and run `sudo manyfw <command>`"
        ))),
    }
}

/// Recovery and read-only root commands keep working from such an executable
/// so that a rollback is never withheld, but say so.
pub(crate) fn warn_if_untrusted_executable() {
    // SAFETY: geteuid reads the calling process' effective UID.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Some(violation) = running_executable_trust_violation() {
        eprintln!(
            "WARNING: running as root from an executable other users could replace: {violation}. Install the root-owned system copy with `install.sh --system`; Apply and confirm refuse to run from this one."
        );
    }
}
fn fingerprint(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
fn backend_error(message: &str) -> TransactionError {
    TransactionError::Backend(message.to_owned())
}
fn write_atomic(path: &str, data: Vec<u8>) -> TxResult<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // A leftover of a process that had this ID, in an earlier boot, is skipped.
    let (temp, mut file) = loop {
        let suffix = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = format!("{path}.tmp.{}.{suffix}", std::process::id());
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => break (temp, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(TransactionError::Store(error.to_string())),
        }
    };
    file.write_all(&data)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, path))
        .map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            TransactionError::Store(error.to_string())
        })?;
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| TransactionError::Store(error.to_string()))?;
    }
    Ok(())
}

fn recovery_directory_metadata(
    path: &std::path::Path,
    expected_uid: u32,
) -> TxResult<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != expected_uid {
        return Err(TransactionError::Store(
            "unsafe recovery-state directory".into(),
        ));
    }
    Ok(metadata)
}

fn secure_directory_owned_by(path: &std::path::Path, expected_uid: u32) -> TxResult<()> {
    use std::os::unix::fs::PermissionsExt;
    recovery_directory_metadata(path, expected_uid)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| TransactionError::Store(error.to_string()))
}

/// Reports whether foreign firewall rules differ from those the reviewed plan
/// observed. Kernel handles are ignored, so a reload of identical rules is not
/// drift. This is informational: Apply re-runs conflict analysis against the
/// live state at preflight and again under the transaction lock, and that
/// analysis is what refuses unsafe allows.
pub(crate) fn foreign_rules_drift(
    planned: &[manyfw_core::backend::ObservedFirewallRule],
    live: &[manyfw_core::backend::ObservedFirewallRule],
) -> bool {
    let normalize = |rules: &[manyfw_core::backend::ObservedFirewallRule]| {
        let mut values = rules
            .iter()
            .map(|rule| {
                let mut rule = rule.clone();
                rule.handle = None;
                serde_json::to_string(&rule).unwrap_or_default()
            })
            .collect::<Vec<_>>();
        values.sort();
        values
    };
    normalize(planned) != normalize(live)
}

fn reject_forward_allow(operation: &PlanOperation) -> TxResult<()> {
    if matches!(
        operation,
        PlanOperation::EnsureRule {
            path: manyfw_core::backend::PacketPath::Forward,
            action: Action::Allow,
            ..
        }
    ) {
        return Err(backend_error("FORWARD allows are unsupported"));
    }
    if matches!(
        operation,
        PlanOperation::SetManagedDefault {
            path: manyfw_core::backend::PacketPath::Forward,
            ..
        }
    ) {
        return Err(backend_error(
            "FORWARD base-chain policies are unsupported; only published-Docker drop rules are supported",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod coexistence_tests;
#[cfg(test)]
mod conflict_fixtures;
#[cfg(test)]
mod lockout_parity;
#[cfg(test)]
mod tailscale_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "nft_apply/docker_drop_tests.rs"]
pub(crate) mod tests_docker_drops;
#[cfg(test)]
mod tests_v2;
