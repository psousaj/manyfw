//! `manyfw status` (#68, ADR-0007 5.3): what is confirmed, and whether the
//! host still is what the confirmed plan assumes. Read-only. Whatever cannot
//! be observed is reported as unknown, never as healthy.

use super::boot_restore::{
    BootForecast, BootOutcome, BootResult, RESULT_FILE, RestoreBlock, RestoreRefusal,
    forecast_boot_restore, trusted_storage,
};
use super::forward_check::{
    Report as ForwardReport, SetHealth, check_source_sets_in, forward_check,
    stale_source_networks_in,
};
use super::host_state::RestoreCheck;
use super::source_links;
use super::{
    NftBackend, STORE, TransactionError, TxResult, admission, discover_live_docker, host_state,
    plan_has_docker_sources,
};
use crate::service::{self, System as _};
use manyfw_core::backend::{PacketPath, PlanOperation, ShadowedAllow};
use manyfw_core::transaction::{
    TransactionPlan, TransactionRecord, TransactionState, confirmation_sequence,
};
use manyfw_linux::executable_trust_violation;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

mod ssh;
use ssh::{SshEvidence, ssh_item};

/// The host, as `status` reads it. Every method only reads; an `Err` is
/// something that could not be observed.
pub(super) trait StatusProbe {
    /// The latest confirmed transaction and, when known, when it was
    /// confirmed (Unix seconds).
    fn confirmed(&self) -> Result<Option<(TransactionRecord, Option<u64>)>, String>;
    fn pending(&self) -> Result<Vec<(String, TransactionState)>, String>;
    /// The live `inet manyfw` table against `plan`.
    fn owned_table(&self, plan: Option<&TransactionPlan>) -> Result<TableState, String>;
    /// The recorded boot restore, `None` when none ever ran.
    fn boot_result(&self) -> Result<Option<BootResult>, String>;
    fn boot_id(&self) -> Result<String, String>;
    /// Whether manyfw-restore is enabled, so the policy returns after a boot.
    fn restore_enabled(&self) -> Result<bool, String>;
    fn docker_sync_running(&self) -> Result<bool, String>;
    fn source_sets(&self, plan: &TransactionPlan) -> Result<SetHealth, String>;
    /// This host's IPv4 addresses, as a derived NAT accept names them.
    fn host_addresses(&self) -> Result<Vec<ipnet::IpNet>, String>;
    /// Apply's admission of the confirmed plan against the live host.
    fn admission(&self, plan: &TransactionPlan) -> Result<(), AdmissionFailure>;
    /// The boot restore's admission of the confirmed plan against the live
    /// host: the allows it would find shadowed, or why it would refuse.
    fn boot_forecast(&self, plan: &TransactionPlan) -> Result<BootForecast, String>;
    /// Why a planned `docker:` source network no longer stands as planned,
    /// `None` when all do; an `Err` when that cannot be told.
    fn source_networks(&self, plan: &TransactionPlan) -> Result<Option<String>, String>;
    /// The source networks re-correlated in this boot after a reboot (#68),
    /// one line each.
    fn recorrelated_networks(&self, plan: &TransactionPlan) -> Vec<String>;
    /// Whether the recovery supervisor is running.
    fn recovery_running(&self) -> Result<bool, String>;
    /// Whether it is enabled, as Apply requires too.
    fn recovery_enabled(&self) -> Result<bool, String>;
    /// Whether the recovery storage makes the next boot's restore refuse.
    fn restore_check(&self) -> Result<RestoreCheck, String>;
    /// The `forward-check` report.
    fn publications(&self) -> ForwardReport;
    /// Why the restore would not run from the executable its unit starts,
    /// `None` when it would.
    fn restore_executable(&self) -> Option<String>;
    /// The listening sockets and who holds them.
    fn ssh_evidence(&self) -> Result<SshEvidence, String>;
}

/// Why the confirmed plan is not admitted now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AdmissionFailure {
    /// Apply would refuse it.
    Refused(String),
    /// It cannot be judged: evidence is missing.
    Unknown(String),
}

/// The evidence admission needed and could not get. A refusal made without it
/// cannot be told from a gap, so it is reported as unknown.
pub(super) fn admission_evidence_gaps(
    legacy_limitations: &[String],
    delivery: &manyfw_core::backend::LocalSources,
    docker: Option<&manyfw_core::docker::DockerDiscoveryResult>,
    links: Option<&super::LiveLinks>,
) -> Vec<String> {
    let mut gaps = Vec::new();
    if !legacy_limitations.is_empty() {
        gaps.push(format!(
            "iptables-legacy state is not fully readable: {}",
            legacy_limitations.join("; ")
        ));
    }
    if !delivery.unknown.is_empty() {
        gaps.push(format!(
            "this host's local addresses or routes are unknown: {}",
            delivery
                .unknown
                .iter()
                .map(|(_, reason)| reason.as_str())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if !delivery.unresolved.is_empty() {
        gaps.push(format!(
            "whether this host delivers these prefixes to itself cannot be told (encapsulated routes, or nexthop objects not expanded with `net.ipv4.nexthop_compat_mode=0`): {}",
            delivery
                .unresolved
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if docker
        .is_some_and(|docker| docker.outcome != manyfw_core::docker::CollectionOutcome::Complete)
    {
        gaps.push("Docker is not completely observed".into());
    }
    if let Some(Err(reason)) = links {
        gaps.push(format!("this namespace's links cannot be read: {reason}"));
    }
    gaps
}

/// Apply's answer, as `status` reports it: only an answer with all its
/// evidence is a refusal.
pub(super) fn classify_admission(
    result: TxResult<()>,
    gaps: Vec<String>,
) -> Result<(), AdmissionFailure> {
    match result {
        Ok(()) => Ok(()),
        // ManyFW's own storage, not the host, could not be read.
        Err(error @ TransactionError::Store(_)) => {
            Err(AdmissionFailure::Unknown(error.to_string()))
        }
        Err(error) if gaps.is_empty() => Err(AdmissionFailure::Refused(error.to_string())),
        Err(error) => Err(AdmissionFailure::Unknown(format!(
            "{error} (evidence is missing: {})",
            gaps.join("; ")
        ))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TableState {
    InSync,
    /// A marked table that is not the confirmed plan's.
    Differs,
    Missing,
    /// There is a table and no confirmed plan to compare it with.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Overall {
    Healthy,
    Degraded,
    Unknown,
    NoConfirmedPlan,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct PlanSummary {
    pub(crate) input_rules: usize,
    pub(crate) forward_rules: usize,
    pub(crate) output_rules: usize,
    pub(crate) nat_entries: usize,
    /// Default action by path and family, for example `input ipv4: deny`.
    pub(crate) defaults: Vec<String>,
    pub(crate) docker_sources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Confirmed {
    /// `confirmed`, `none`, or `unknown`.
    pub(crate) state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) transaction_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) confirmed_at_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) summary: Option<PlanSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Item {
    pub(crate) state: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) details: Vec<String>,
}

impl Item {
    fn new(state: &'static str) -> Self {
        Self {
            state,
            details: Vec::new(),
        }
    }

    fn with(state: &'static str, detail: impl Into<String>) -> Self {
        Self {
            state,
            details: vec![detail.into()],
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct StatusReport {
    pub(crate) version: u32,
    pub(crate) overall: Overall,
    pub(crate) confirmed_plan: Confirmed,
    /// `none`, `pending`, or `unknown`.
    pub(crate) pending_transaction: Item,
    pub(crate) owned_table: Item,
    /// `running`, `not_running`, `not_enabled` (running only), or `unknown`.
    pub(crate) recovery_supervisor: Item,
    /// The last boot restore: an outcome of this boot,
    /// `restored_with_shadowed_allows` (what happened then; it weighs only
    /// while `conflicts` is not `clear`), `superseded_by_later_confirmation`
    /// (a refused, failed, or shadowed one that no longer matters),
    /// `never_run`, `not_run_this_boot`, `not_enabled`, or
    /// `unknown`.
    pub(crate) boot_restore: Item,
    /// Whether the recovery storage makes the next boot's restore refuse:
    /// `none`, a [`RestoreBlock`] state, or `unknown`.
    pub(crate) restore_blocker: Item,
    /// `healthy`, `not_needed`, `not_running`, `unsynced`, `drifted`,
    /// `docker_source_replan_required`, or `unknown`.
    pub(crate) docker_sync: Item,
    /// The host addresses the plan's NAT accepts froze: `none`, `current`,
    /// `changed`, or `unknown`.
    pub(crate) nat_host_addresses: Item,
    /// Apply's admission of the confirmed plan now: `clear`, `refused`,
    /// `unknown`, or `not_checked`.
    pub(crate) conflicts: Item,
    /// SSH listeners the confirmed INPUT policy closes: `none`,
    /// `closed_by_policy`, `unknown`, or `not_checked`. A note only: closing
    /// SSH may be deliberate, so it does not count towards `overall`.
    pub(crate) ssh_access: Item,
    /// The `forward-check` report; absent without a confirmed plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) docker_publications: Option<ForwardReport>,
}

/// How one item counts towards [`Overall`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Grade {
    Good,
    Bad,
    Unknown,
}

fn grade(state: &str) -> Grade {
    match state {
        "confirmed" | "none" | "in_sync" | "restored" | "already_present" | "no_confirmed_plan"
        | "deferred_to_recovery" | "pending_next_boot" | "superseded_by_later_confirmation"
        | "running" | "not_needed" | "healthy" | "current" | "clear"
        // Only without a readable plan, which is itself graded.
        | "not_checked" => Grade::Good,
        "unknown" => Grade::Unknown,
        _ => Grade::Bad,
    }
}

/// A restore beside shadowed allows is what happened at boot. It counts
/// against the host only while the conflicts check of now does not show that
/// nothing shadows an allow of the confirmed plan.
fn boot_grade(boot_restore: &str, conflicts: &str) -> Grade {
    match (boot_restore, conflicts) {
        ("restored_with_shadowed_allows", "clear") => Grade::Good,
        _ => grade(boot_restore),
    }
}

/// What keeps the next boot's restore from restoring whatever rules it finds,
/// by the items that say so, or that this cannot be told; `None` when nothing
/// of ManyFW's own stands in the way.
fn next_boot_obstacle(
    enabled: &Result<bool, String>,
    blocker: &str,
    pending: &Result<Vec<(String, TransactionState)>, String>,
) -> Option<String> {
    // The restore first fails an Apply that never started. A failed rollback
    // stays until someone recovers it; any other may end before the reboot.
    let ids = |failed: bool| {
        pending
            .iter()
            .flatten()
            .filter(|(_, state)| {
                !matches!(
                    state,
                    TransactionState::Preflight | TransactionState::Checkpoint
                ) && (*state == TransactionState::RollbackFailure) == failed
            })
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let (failed, waiting) = (ids(true), ids(false));
    let stops = if matches!(enabled, Ok(false)) {
        Some("manyfw-restore is not enabled (see `boot restore`)".to_owned())
    } else if !matches!(blocker, "none" | "unknown") {
        Some(format!("see `restore blocker: {blocker}`"))
    } else if !failed.is_empty() {
        Some(format!(
            "it defers to the recovery supervisor while transaction {failed} is pending (see `pending transaction`)"
        ))
    } else {
        None
    };
    if let Some(stops) = stops {
        return Some(format!(
            "whatever the rules loaded, the next boot's restore will not restore the policy: {stops}"
        ));
    }
    if !waiting.is_empty() {
        return Some(format!(
            "if the host reboots while transaction {waiting} is still pending, the next boot's restore will not restore the policy: it defers to the recovery supervisor (see `pending transaction`)"
        ));
    }
    let untold = [
        ("boot restore", enabled.is_err()),
        ("restore blocker", blocker == "unknown"),
        ("pending transaction", pending.is_err()),
    ];
    untold
        .iter()
        .find(|(_, unknown)| *unknown)
        .map(|(item, _)| {
            format!(
                "whether the next boot's restore restores the policy cannot be told: see `{item}`"
            )
        })
}

/// What the next boot's restore would make of the rules that refuse an Apply
/// now, by the restore's own admission of them. The restore may run before the
/// network is up: where that changes the outcome, both are said.
fn next_boot_line(forecast: &Result<BootForecast, String>) -> String {
    let forecast = match forecast {
        Ok(forecast) => forecast,
        Err(error) => {
            return format!(
                "on the rules loaded now, what the next boot's restore would do cannot be told: {}",
                bounded_reason(error)
            );
        }
    };
    let outcome = |judged: &Result<Vec<ShadowedAllow>, String>| {
        match judged {
        Ok(shadowed) if !shadowed.is_empty() => (
            0,
            "would restore the policy with a warning, since only drops or rejects of allowed traffic stand in the way".to_owned(),
        ),
        Ok(_) => (
            1,
            "would restore it: it does not make that check".to_owned(),
        ),
        Err(reason) => (
            2,
            format!("would refuse to restore it: {}", bounded_reason(reason)),
        ),
    }
    };
    let (kind, configured) = outcome(&forecast.configured);
    let (early_kind, before_network) = outcome(&forecast.before_network);
    if kind == early_kind {
        return format!("on the rules loaded now, the next boot's restore {configured}");
    }
    format!(
        "on the rules loaded now, what the next boot's restore does depends on whether the host's addresses are configured when it runs: if they are, it {configured}; before the network is up, it {before_network}"
    )
}

/// The longest refusal reason a status line repeats.
const REASON_LIMIT: usize = 600;

fn bounded_reason(reason: &str) -> String {
    match reason.char_indices().nth(REASON_LIMIT) {
        Some((end, _)) => format!("{}...", &reason[..end]),
        None => reason.to_owned(),
    }
}

impl StatusReport {
    pub(crate) fn is_healthy(&self) -> bool {
        self.overall == Overall::Healthy
    }

    pub(crate) fn human(&self) -> String {
        let mut text = format!("ManyFW status: {}\n", label(self.overall));
        let confirmed = &self.confirmed_plan;
        let _ = writeln!(
            text,
            "confirmed plan: {}{}{}",
            confirmed.state,
            confirmed
                .transaction_id
                .as_ref()
                .map_or_else(String::new, |id| format!(" {id}")),
            confirmed
                .confirmed_at_unix
                .map_or_else(String::new, |at| format!(" (confirmed at unix {at})")),
        );
        if let Some(summary) = &confirmed.summary {
            let _ = writeln!(
                text,
                "  rules: input {}, forward {}, output {}; nat {}",
                summary.input_rules,
                summary.forward_rules,
                summary.output_rules,
                summary.nat_entries
            );
            for default in &summary.defaults {
                let _ = writeln!(text, "  default {default}");
            }
            for source in &summary.docker_sources {
                let _ = writeln!(text, "  docker source {source}");
            }
        }
        if let Some(detail) = &confirmed.detail {
            let _ = writeln!(text, "  {detail}");
        }
        for (name, item) in [
            ("pending transaction", &self.pending_transaction),
            ("inet manyfw", &self.owned_table),
            ("recovery supervisor", &self.recovery_supervisor),
            ("boot restore", &self.boot_restore),
            ("restore blocker", &self.restore_blocker),
            ("docker-sync", &self.docker_sync),
            ("NAT host addresses", &self.nat_host_addresses),
            ("conflicts", &self.conflicts),
            ("SSH access", &self.ssh_access),
        ] {
            let _ = writeln!(text, "{name}: {}", item.state);
            for detail in &item.details {
                let _ = writeln!(text, "  {detail}");
            }
        }
        if let Some(report) = &self.docker_publications {
            let value = serde_json::json!(report);
            let _ = writeln!(
                text,
                "docker publications: {}",
                value["status"].as_str().unwrap_or("unknown")
            );
            for detail in value["details"].as_array().into_iter().flatten() {
                let _ = writeln!(text, "  {}", detail.as_str().unwrap_or_default());
            }
        }
        text
    }
}

fn label(overall: Overall) -> &'static str {
    match overall {
        Overall::Healthy => "healthy",
        Overall::Degraded => "degraded",
        Overall::Unknown => "unknown",
        Overall::NoConfirmedPlan => "no confirmed plan",
    }
}

pub(crate) fn run_status() -> TxResult<StatusReport> {
    // The recovery storage is root's: without it every item would be unknown.
    NftBackend::require_privileged()?;
    Ok(status(&LiveProbe {
        root: Path::new(STORE),
        uid: 0,
    }))
}

pub(super) fn status<P: StatusProbe>(probe: &P) -> StatusReport {
    let confirmed = probe.confirmed();
    let unfinished = probe.pending();
    let pending = match &unfinished {
        Ok(pending) if pending.is_empty() => Item::new("none"),
        Ok(pending) => Item {
            state: "pending",
            details: pending
                .iter()
                .map(|(id, state)| format!("{id}: {state:?}"))
                .collect(),
        },
        Err(error) => Item::with("unknown", error.clone()),
    };
    let record = confirmed.as_ref().ok().and_then(Option::as_ref);
    let plan = record.map(|(record, _)| &record.plan);
    let owned_table = match probe.owned_table(plan) {
        Ok(TableState::InSync) => Item::new("in_sync"),
        Ok(TableState::Differs) => {
            Item::with("differs", "inet manyfw is not the confirmed plan's table")
        }
        Ok(TableState::Missing) if plan.is_some() => {
            Item::with("missing", "the confirmed policy is not on this host")
        }
        // No table and no plan is as it should be.
        Ok(TableState::Missing) => Item::new("none"),
        Ok(TableState::Unconfirmed) => Item::with(
            "unconfirmed",
            "inet manyfw exists without a confirmed plan to compare it with",
        ),
        Err(error) => Item::with("unknown", error),
    };
    let recovery_supervisor = supervisor_item(probe);
    let restore_blocker = restore_blocker_item(probe);
    // A confirmation made since the boot, now in place, settles what that
    // boot could not restore.
    let later_in_sync = record.and_then(|(record, _)| {
        (owned_table.state == "in_sync")
            .then(|| confirmation_sequence(record).ok().flatten())
            .flatten()
    });
    let boot_restore = boot_restore_item(probe, later_in_sync);
    let confirmed_plan = match &confirmed {
        Ok(Some((record, at))) => Confirmed {
            state: "confirmed",
            transaction_id: Some(record.plan.transaction_id.clone()),
            confirmed_at_unix: *at,
            summary: Some(summary(&record.plan)),
            detail: None,
        },
        Ok(None) => Confirmed {
            state: "none",
            transaction_id: None,
            confirmed_at_unix: None,
            summary: None,
            detail: None,
        },
        Err(error) => Confirmed {
            state: "unknown",
            transaction_id: None,
            confirmed_at_unix: None,
            summary: None,
            detail: Some(error.clone()),
        },
    };
    let no_plan = || match &confirmed {
        Err(_) => Item::with("unknown", "the confirmed plan cannot be read"),
        Ok(_) => Item::new("not_needed"),
    };
    let (docker_sync, nat_host_addresses, conflicts, docker_publications) = match plan {
        Some(plan) => (
            docker_sync_item(probe, plan),
            nat_item(probe, plan),
            match probe.admission(plan) {
                Ok(()) => Item::new("clear"),
                Err(AdmissionFailure::Refused(error)) => {
                    let mut item = Item::with(
                        "refused",
                        format!("Apply would refuse the confirmed plan now: {error}"),
                    );
                    item.details.push(
                        next_boot_obstacle(
                            &probe.restore_enabled(),
                            restore_blocker.state,
                            &unfinished,
                        )
                        .unwrap_or_else(|| next_boot_line(&probe.boot_forecast(plan))),
                    );
                    item
                }
                Err(AdmissionFailure::Unknown(error)) => Item::with(
                    "unknown",
                    format!(
                        "whether Apply would admit the confirmed plan now cannot be told: {error}"
                    ),
                ),
            },
            Some(probe.publications()),
        ),
        None => (no_plan(), no_plan(), Item::new("not_checked"), None),
    };
    let ssh_access = match plan {
        Some(plan) => ssh_item(plan, || probe.ssh_evidence()),
        None => Item::new("not_checked"),
    };
    let overall = match &confirmed {
        Ok(None) if pending.state == "none" && owned_table.state == "none" => {
            Overall::NoConfirmedPlan
        }
        _ => {
            let mut grades = vec![
                grade(confirmed_plan.state),
                grade(pending.state),
                grade(owned_table.state),
                grade(recovery_supervisor.state),
                boot_grade(boot_restore.state, conflicts.state),
                grade(restore_blocker.state),
                grade(docker_sync.state),
                grade(nat_host_addresses.state),
                grade(conflicts.state),
            ];
            if let Some(report) = &docker_publications {
                grades.push(match serde_json::json!(report)["status"].as_str() {
                    Some("in_sync" | "no_forward_rules") => Grade::Good,
                    Some("drifted") => Grade::Bad,
                    _ => Grade::Unknown,
                });
            }
            if confirmed.as_ref().is_ok_and(Option::is_none) {
                grades.push(Grade::Bad);
            }
            if grades.contains(&Grade::Bad) {
                Overall::Degraded
            } else if grades.contains(&Grade::Unknown) {
                Overall::Unknown
            } else {
                Overall::Healthy
            }
        }
    };
    StatusReport {
        version: 1,
        overall,
        confirmed_plan,
        pending_transaction: pending,
        owned_table,
        recovery_supervisor,
        boot_restore,
        restore_blocker,
        docker_sync,
        nat_host_addresses,
        conflicts,
        ssh_access,
        docker_publications,
    }
}

fn supervisor_item<P: StatusProbe>(probe: &P) -> Item {
    match probe.recovery_running() {
        Ok(true) => match probe.recovery_enabled() {
            Ok(true) => Item::new("running"),
            Ok(false) => Item::with(
                "not_enabled",
                "manyfw-recovery is running but not enabled: Apply refuses, and it does not start at the next boot (run `manyfw enable`)",
            ),
            Err(error) => Item::with("unknown", error),
        },
        Ok(false) => Item::with(
            "not_running",
            "manyfw-recovery is not running: an unconfirmed Apply would not be rolled back, and Apply refuses (run `manyfw enable`)",
        ),
        Err(error) => Item::with("unknown", error),
    }
}

/// What makes the next boot's restore refuse whatever rules it finds: the
/// recovery storage, or the executable its unit starts.
fn restore_blocker_item<P: StatusProbe>(probe: &P) -> Item {
    let stored = stored_blocker_item(probe);
    // Without an enabled restore nothing runs it; one that cannot be told is
    // `boot restore`'s to say.
    let violation = matches!(probe.restore_enabled(), Ok(true))
        .then(|| probe.restore_executable())
        .flatten();
    let Some(violation) = violation else {
        return stored;
    };
    let refuses = format!(
        "it refuses to run from {}: {violation}",
        service::INSTALLED_EXECUTABLE
    );
    let remedy = "reinstall the system copy (`install.sh`, without --user or --dir) so that only root can replace it";
    if matches!(stored.state, "none" | "unknown") {
        Item {
            state: "untrusted_executable",
            details: [refuses, remedy.into()]
                .into_iter()
                .chain(stored.details)
                .collect(),
        }
    } else {
        Item {
            state: stored.state,
            details: stored.details.into_iter().chain([refuses]).collect(),
        }
    }
}

fn stored_blocker_item<P: StatusProbe>(probe: &P) -> Item {
    match probe.restore_check() {
        Err(error) => Item::with("unknown", error),
        Ok(RestoreCheck {
            blocker: Some(RestoreRefusal { kind, reason }),
            ..
        }) => Item {
            state: RestoreBlock::state(kind),
            details: vec![reason, kind.remedy().into()],
        },
        Ok(check) => Item {
            state: "none",
            details: check
                .damaged
                .iter()
                .map(|id| {
                    format!(
                        "the confirmation order of transaction {id} is damaged; a later confirmation supersedes it"
                    )
                })
                .chain(check.loose_modes.iter().map(|file| {
                    format!(
                        "transaction record {file} is readable by others; its mode is tightened by the next boot restore or ManyFW command that writes"
                    )
                }))
                .collect(),
        },
    }
}

/// `later_in_sync` is the confirmation sequence of the confirmed plan when its
/// table is in place.
fn boot_restore_item<P: StatusProbe>(probe: &P, later_in_sync: Option<u64>) -> Item {
    let last = probe.boot_result();
    let recorded = match &last {
        Ok(Some(result)) => Some(format!(
            "last recorded: {}{}: {}",
            outcome_name(result.status),
            result
                .transaction_id
                .as_ref()
                .map_or_else(String::new, |id| format!(" {id}")),
            result.detail
        )),
        _ => None,
    };
    let item = |state, first: &str| Item {
        state,
        details: std::iter::once(first.to_owned())
            .filter(|first| !first.is_empty())
            .chain(recorded.clone())
            .collect(),
    };
    let history = |result: &BootResult| {
        result
            .shadowed_allows
            .iter()
            .map(|allow| format!("at boot: {}", allow.finding))
            .collect::<Vec<_>>()
    };
    let shadowed = |result: &BootResult| {
        Item {
        state: "restored_with_shadowed_allows",
        details: std::iter::once(
            "at boot the policy was restored while foreign rules dropped or rejected traffic its allows accept; `conflicts` says whether that still holds, and while it does, resolve them in their owning tool or plan and apply a policy without those allows".to_owned(),
        )
        .chain(history(result))
        .chain(recorded.clone())
        .collect(),
    }
    };
    match probe.restore_enabled() {
        Ok(true) => {}
        Ok(false) => {
            return item(
                "not_enabled",
                "manyfw-restore is not enabled: the policy will not return after a reboot (run `manyfw enable`)",
            );
        }
        Err(error) => return item("unknown", &error),
    }
    match (&last, probe.boot_id()) {
        (Err(error), _) => item("unknown", error),
        (Ok(None), _) => item("never_run", ""),
        (Ok(Some(result)), Ok(boot)) if !boot.is_empty() && result.boot_id == boot => {
            let superseded = (matches!(result.status, BootOutcome::Refused | BootOutcome::Failed)
                || !result.shadowed_allows.is_empty())
                && result
                    .confirmation_head
                    .zip(later_in_sync)
                    .is_some_and(|(then, now)| now > then);
            if superseded {
                item(
                    "superseded_by_later_confirmation",
                    "a policy was confirmed after this boot and is in place",
                )
            } else if !result.shadowed_allows.is_empty()
                && matches!(
                    result.status,
                    BootOutcome::Restored | BootOutcome::AlreadyPresent
                )
            {
                shadowed(result)
            } else {
                // A rerun that refused or deferred says so, with what the
                // restore of this boot found.
                let mut outcome = item(outcome_name(result.status), "");
                outcome.details.extend(history(result));
                outcome
            }
        }
        (Ok(Some(result)), Ok(boot)) if !boot.is_empty() && !result.boot_id.is_empty() => {
            item("not_run_this_boot", "")
        }
        _ => item("unknown", "the boot of the recorded result cannot be told"),
    }
}

fn outcome_name(outcome: BootOutcome) -> &'static str {
    match outcome {
        BootOutcome::Restored => "restored",
        BootOutcome::AlreadyPresent => "already_present",
        BootOutcome::NoConfirmedPlan => "no_confirmed_plan",
        BootOutcome::DeferredToRecovery => "deferred_to_recovery",
        BootOutcome::PendingNextBoot => "pending_next_boot",
        BootOutcome::Refused => "refused",
        BootOutcome::Failed => "failed",
    }
}

fn docker_sync_item<P: StatusProbe>(probe: &P, plan: &TransactionPlan) -> Item {
    if !plan_has_docker_sources(plan) {
        return Item::new("not_needed");
    }
    // Named on its own, running or not: only a new plan ends it. Its rules
    // match interface names, so it is not an admission conflict.
    let networks = probe.source_networks(plan);
    if let Ok(Some(reason)) = &networks {
        return Item::with(
            "docker_source_replan_required",
            format!(
                "{reason}: plan and apply again; until then docker-sync admits no container of it, and traffic allowed only from those containers is denied"
            ),
        );
    }
    let running = probe.docker_sync_running();
    let correlated = probe.recorrelated_networks(plan);
    let with_correlation = |mut item: Item| {
        item.details.extend(correlated.iter().cloned());
        item
    };
    if running == Ok(false) {
        return with_correlation(Item::with(
            "not_running",
            "manyfw-docker-sync is not running, so no docker: source is admitted (run `manyfw enable`)",
        ));
    }
    // Networks that cannot be judged are neither as planned nor proven
    // changed.
    if let Err(reason) = networks {
        return with_correlation(Item::with("unknown", reason));
    }
    let health = match probe.source_sets(plan) {
        Ok(SetHealth::Synced) => Item::new("healthy"),
        Ok(SetHealth::Drift(detail)) => Item::with("drifted", detail),
        Ok(SetHealth::Unsynced(detail)) => Item::with("unsynced", detail),
        Err(error) => Item::with("unknown", error),
    };
    with_correlation(match running {
        Err(error) if health.state == "healthy" => Item::with("unknown", error),
        _ => health,
    })
}

/// The host addresses the plan's derived NAT accepts name, frozen at
/// planning (#65 stage 4), against the live ones.
fn nat_item<P: StatusProbe>(probe: &P, plan: &TransactionPlan) -> Item {
    let mut planned = Vec::new();
    for operation in &plan.operations {
        let Some(PlanOperation::EnsureTranslationAccept {
            nat_id,
            original_local,
            original_destinations,
            redirect_targets,
            ..
        }) = &operation.planned_operation
        else {
            continue;
        };
        if *original_local {
            planned.push((nat_id, original_destinations.to_vec()));
        }
        if !redirect_targets.is_empty() {
            planned.push((nat_id, redirect_targets.to_vec()));
        }
    }
    if planned.is_empty() {
        return Item::new("none");
    }
    let live = match probe.host_addresses() {
        Ok(live) => live,
        Err(error) => return Item::with("unknown", error),
    };
    let render = |networks: &[ipnet::IpNet]| {
        networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let changed = planned
        .iter()
        .filter(|(_, planned)| *planned != live)
        .map(|(nat_id, planned)| {
            format!(
                "NAT entry {nat_id} froze {}, this host now has {}: plan and apply again",
                render(planned),
                render(&live)
            )
        })
        .collect::<BTreeSet<_>>();
    if changed.is_empty() {
        Item::with("current", render(&live))
    } else {
        Item {
            state: "changed",
            details: changed.into_iter().collect(),
        }
    }
}

fn summary(plan: &TransactionPlan) -> PlanSummary {
    let mut summary = PlanSummary::default();
    let path_name = |path: &PacketPath| match path {
        PacketPath::Input => "input",
        PacketPath::Forward => "forward",
        PacketPath::Output => "output",
    };
    let mut rules = BTreeMap::<&str, BTreeSet<&str>>::new();
    let mut translations = BTreeSet::new();
    let mut operations = Vec::new();
    for operation in &plan.operations {
        let Some(operation) = &operation.planned_operation else {
            continue;
        };
        operations.push(operation.clone());
        match operation {
            PlanOperation::EnsureRule { rule_id, path, .. } => {
                rules
                    .entry(path_name(path))
                    .or_default()
                    .insert(rule_id.as_str());
            }
            PlanOperation::SetManagedDefault {
                action,
                path,
                family,
                ..
            } => summary.defaults.push(format!(
                "{} {}: {}",
                path_name(path),
                format!("{family:?}").to_lowercase(),
                format!("{action:?}").to_lowercase()
            )),
            PlanOperation::EnsureTranslation { nat_id, .. } => {
                translations.insert(nat_id.as_str());
            }
            _ => {}
        }
    }
    let count = |path| rules.get(path).map_or(0, BTreeSet::len);
    summary.input_rules = count("input");
    summary.forward_rules = count("forward");
    summary.output_rules = count("output");
    summary.nat_entries = translations.len();
    summary.docker_sources = manyfw_core::backend::docker_source_sets(&operations)
        .into_iter()
        .map(|set| set.identity)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    summary
}

struct LiveProbe<'a> {
    root: &'a Path,
    uid: u32,
}

fn text<T>(result: TxResult<T>) -> Result<T, String> {
    result.map_err(|error| error.to_string())
}

impl LiveProbe<'_> {
    /// The confirmed record of `plan`.
    fn record(&self, plan: &TransactionPlan) -> Result<TransactionRecord, String> {
        text(host_state::confirmed_record_at(self.root, self.uid))?
            .filter(|record| record.plan.transaction_id == plan.transaction_id)
            .ok_or_else(|| "the confirmed transaction changed".to_owned())
    }

    fn source_links(
        &self,
        plan: &TransactionPlan,
        observation: &super::docker_sync::Observation,
    ) -> Result<manyfw_core::backend::SourceLinks, String> {
        Ok(source_links::live_source_links(
            &self.record(plan)?,
            observation,
        ))
    }
}

impl StatusProbe for LiveProbe<'_> {
    fn confirmed(&self) -> Result<Option<(TransactionRecord, Option<u64>)>, String> {
        let record = text(host_state::confirmed_record_at(self.root, self.uid))?;
        Ok(record.map(|record| {
            // Confirmation replaces the record file, so its time is that of
            // the confirmation (as `forward-check` orders records).
            let name = record
                .plan
                .transaction_id
                .bytes()
                .fold(String::new(), |mut name, byte| {
                    let _ = write!(name, "{byte:02x}");
                    name
                });
            let at = std::fs::metadata(self.root.join("transactions").join(name + ".json"))
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|since| since.as_secs());
            (record, at)
        }))
    }

    fn pending(&self) -> Result<Vec<(String, TransactionState)>, String> {
        if !text(trusted_storage(self.root, self.uid))? {
            return Ok(Vec::new());
        }
        let records = text(admission::read_transaction_records(
            &self.root.join("transactions"),
            self.uid,
            &mut Vec::new(),
        ))?;
        Ok(records
            .into_iter()
            .filter(super::boot_restore::is_pending)
            .map(|record| (record.plan.transaction_id, record.state))
            .collect())
    }

    fn owned_table(&self, plan: Option<&TransactionPlan>) -> Result<TableState, String> {
        text(NftBackend::require_ready())?;
        let listing = match NftBackend.owned_listing() {
            Err(TransactionError::OwnershipChanged) => {
                return Err(
                    "an inet manyfw table exists that ManyFW does not own or cannot verify".into(),
                );
            }
            other => text(other)?,
        };
        Ok(match (listing, plan) {
            (None, _) => TableState::Missing,
            (Some(_), None) => TableState::Unconfirmed,
            // The listing was read, so a mismatch is the table's, as in the
            // boot restore.
            (Some(listing), Some(plan)) => {
                match NftBackend::verify_interrupted_plan(plan, &listing) {
                    Ok(()) => TableState::InSync,
                    Err(_) => TableState::Differs,
                }
            }
        })
    }

    fn boot_result(&self) -> Result<Option<BootResult>, String> {
        if !text(trusted_storage(self.root, self.uid))? {
            return Ok(None);
        }
        match std::fs::read(self.root.join(RESULT_FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
                format!("the recorded boot-restore result is unreadable: {error}")
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn boot_id(&self) -> Result<String, String> {
        use manyfw_core::transaction::{Clock, LinuxClock};
        text(LinuxClock.now().map(|reading| reading.boot_id))
    }

    fn restore_enabled(&self) -> Result<bool, String> {
        let system = service::LiveSystem;
        let manager = system
            .manager()
            .ok_or("no supported service manager is running")?;
        service::unit_enabled(&system, manager, &service::RESTORE)
    }

    fn docker_sync_running(&self) -> Result<bool, String> {
        let system = service::LiveSystem;
        let manager = system
            .manager()
            .ok_or("no supported service manager is running")?;
        service::unit_active(&system, manager, &service::DOCKER_SYNC)
    }

    fn source_sets(&self, plan: &TransactionPlan) -> Result<SetHealth, String> {
        let observation = (discover_live_docker(), manyfw_linux::link_dumps());
        let source = self.source_links(plan, &observation)?;
        text(check_source_sets_in(
            plan,
            &source,
            &observation.0,
            &observation.1,
            NftBackend.owned_listing(),
        ))
    }

    fn host_addresses(&self) -> Result<Vec<ipnet::IpNet>, String> {
        let (_, addresses) = manyfw_linux::link_dumps()?;
        Ok(manyfw_core::backend::nat_local_ipv4(&addresses))
    }

    fn admission(&self, plan: &TransactionPlan) -> Result<(), AdmissionFailure> {
        text(NftBackend::require_ready()).map_err(AdmissionFailure::Unknown)?;
        let result = NftBackend.validate_plan(plan);
        if result.is_ok() {
            return Ok(());
        }
        // Only the evidence this plan's admission reads.
        // Docker and the links are read for destination NAT only.
        let translates = plan.operations.iter().any(|operation| {
            matches!(
                operation.planned_operation,
                Some(PlanOperation::EnsureTranslation {
                    chain: manyfw_core::NatChain::Dstnat,
                    ..
                })
            )
        });
        let legacy = super::capture(manyfw_linux::CaptureScope {
            nat: false,
            observation: false,
        })
        .map(|captured| captured.legacy().limitations)
        .unwrap_or_else(|error| vec![error.to_string()]);
        classify_admission(
            result,
            admission_evidence_gaps(
                &legacy,
                &manyfw_linux::local_delivery(),
                translates.then(discover_live_docker).as_ref(),
                translates.then(manyfw_linux::link_dumps).as_ref(),
            ),
        )
    }

    fn boot_forecast(&self, plan: &TransactionPlan) -> Result<BootForecast, String> {
        text(forecast_boot_restore(plan))
    }

    fn source_networks(&self, plan: &TransactionPlan) -> Result<Option<String>, String> {
        let observation = (discover_live_docker(), manyfw_linux::link_dumps());
        let source = self.source_links(plan, &observation)?;
        text(stale_source_networks_in(
            plan,
            &source,
            &observation.0,
            &observation.1,
        ))
    }

    fn recorrelated_networks(&self, plan: &TransactionPlan) -> Vec<String> {
        self.record(plan)
            .map(|record| source_links::recorded_lines(&record))
            .unwrap_or_default()
    }

    fn recovery_running(&self) -> Result<bool, String> {
        let system = service::LiveSystem;
        let manager = system
            .manager()
            .ok_or("no supported service manager is running")?;
        // Asked of the service manager, wherever its unit is installed.
        match manager {
            service::ServiceManager::Systemd => system.succeeds(
                "systemctl",
                &["is-active", "--quiet", "manyfw-recovery.service"],
            ),
            service::ServiceManager::OpenRc => {
                system.succeeds("rc-service", &[service::RECOVERY.name, "status"])
            }
        }
    }

    fn recovery_enabled(&self) -> Result<bool, String> {
        let system = service::LiveSystem;
        let manager = system
            .manager()
            .ok_or("no supported service manager is running")?;
        // The query Apply's own check makes.
        service::recovery_enabled(&system, manager)
    }

    fn restore_check(&self) -> Result<RestoreCheck, String> {
        text(host_state::restore_check_at(self.root, self.uid))
    }

    fn publications(&self) -> ForwardReport {
        forward_check()
    }

    fn restore_executable(&self) -> Option<String> {
        let installed = Path::new(service::INSTALLED_EXECUTABLE);
        // As the restore judges itself: by the file the path leads to.
        match std::fs::canonicalize(installed) {
            Ok(executable) => executable_trust_violation(&executable, Path::new("/"), 0),
            Err(error) => Some(format!("cannot inspect {}: {error}", installed.display())),
        }
    }

    fn ssh_evidence(&self) -> Result<SshEvidence, String> {
        ssh::live_evidence()
    }
}

#[cfg(test)]
mod tests;
