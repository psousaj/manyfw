use super::{
    ForwardDrift, LiveLinks, LiveRoutes, NftBackend, STORE, SourceSetCheck, TxResult,
    backend_error, check_allow_bridges, check_docker_drops, check_forward_docker_targets_with,
    check_forward_exemptions_in, check_source_set_networks_in, discover_live_docker,
    plan_has_docker_destinations, plan_has_docker_sources, plan_has_forward_rules,
    recovery_directory_metadata, source_links::live_source_links, verify_forward_nat,
};
use manyfw_core::backend::{SourceLinks, Unproven};
use manyfw_core::transaction::{
    TransactionError, TransactionPlan, TransactionRecord, latest_confirmed,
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

/// A report with the `status` serialized as `name`, for `status` tests.
#[cfg(test)]
pub(super) fn forward_report_for_tests(name: &str) -> Report {
    Report {
        status: match name {
            "in_sync" => Status::InSync,
            "drifted" => Status::Drifted,
            "no_forward_rules" => Status::NoForwardRules,
            _ => Status::Unknown,
        },
        details: Vec::new(),
    }
}

pub(crate) fn forward_check() -> Report {
    let confirmed =
        NftBackend::require_ready().and_then(|()| latest_confirmed_record(Path::new(STORE), 0));
    // The same record decides which ifindexes this boot's source bridges
    // have (#68).
    let record = confirmed.as_ref().ok().and_then(Clone::clone);
    let source = |observation: &super::docker_sync::Observation| {
        record.as_ref().map_or_else(SourceLinks::default, |record| {
            live_source_links(record, observation)
        })
    };
    // Who serves each `host:published` port now: information.
    let served = std::cell::RefCell::new(Vec::new());
    let mut report = check_confirmed_plan_and_sets(
        confirmed,
        |plan| NftBackend.verify_owned_rules(plan),
        |plan| {
            let observation = (discover_live_docker(), manyfw_linux::link_dumps());
            check_source_sets_in(
                plan,
                &source(&observation),
                &observation.0,
                &observation.1,
                NftBackend.owned_listing(),
            )
        },
        |plan| {
            reread_once(
                || {
                    served.borrow_mut().clear();
                    let observation = (discover_live_docker(), manyfw_linux::link_dumps());
                    check_forward_bindings(
                        plan,
                        &source(&observation),
                        &observation.0,
                        &observation.1,
                        &manyfw_linux::local_delivery(),
                        &manyfw_linux::route_dump,
                        |docker| {
                            // One capture for every publication's verification
                            // and translation search; an inconsistent one is
                            // unknown.
                            let captured = super::capture(manyfw_linux::CaptureScope {
                                nat: true,
                                observation: false,
                            })?;
                            if let Some(detail) = check_forward_docker_targets_with(
                                plan,
                                docker,
                                |mapping| verify_forward_nat(mapping, &captured),
                                ForwardDrift::Publication,
                            )? {
                                return Ok(Some(detail));
                            }
                            served.borrow_mut().extend(published_services(
                                plan,
                                docker,
                                &captured,
                                manyfw_linux::link_dumps,
                            )?);
                            let mut notes = Vec::new();
                            let drift = check_published_ports(
                                plan,
                                docker,
                                &captured,
                                manyfw_linux::link_dumps,
                                (
                                    manyfw_linux::local_addresses(),
                                    manyfw_linux::local_delivery(),
                                ),
                                &manyfw_linux::route_dump,
                                &mut notes,
                            );
                            served.borrow_mut().extend(notes);
                            drift
                        },
                    )
                },
                |found| matches!(found, Ok(None)),
            )
        },
    );
    report.details.extend(served.into_inner());
    report
}

/// Docker, the links, and the firewall are read one after another, so a
/// container recreated between those reads can look like drift. What does not
/// pass is read once more, whole, and the second result is the one reported.
pub(super) fn reread_once<T>(mut read: impl FnMut() -> T, passes: impl FnOnce(&T) -> bool) -> T {
    let first = read();
    if passes(&first) { first } else { read() }
}

/// [`manyfw_core::backend::published_services`] of `plan` on the live state.
fn published_services(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    captured: &manyfw_linux::CapturedFirewall,
    links: impl FnOnce() -> LiveLinks,
) -> TxResult<Vec<String>> {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    if !manyfw_core::backend::has_published_operations(&operations) {
        return Ok(Vec::new());
    }
    let (verified, _) = super::verified_published_dnats(&operations, captured, links)?;
    Ok(manyfw_core::backend::published_services(
        &operations,
        &verified,
        docker,
    ))
}

/// The `host:published` ports of `plan` on the live state: nothing but
/// Docker translates them, and whoever Docker translates them to is a
/// container. Foreign drops and rejects of what they allow, which only
/// restrict (a ban), are judged as the boot restore judges them: named in
/// `notes`, and no drift.
pub(super) fn check_published_ports(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    captured: &manyfw_linux::CapturedFirewall,
    links: impl FnOnce() -> LiveLinks,
    (sources, delivery): (
        manyfw_core::backend::LocalSources,
        manyfw_core::backend::LocalSources,
    ),
    routes: LiveRoutes<'_>,
    notes: &mut Vec<String>,
) -> TxResult<Option<String>> {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    if !manyfw_core::backend::has_published_operations(&operations) {
        return Ok(None);
    }
    if let Some(detail) = super::check_published_uplinks(&operations, routes)? {
        return Ok(Some(detail));
    }
    let links = links();
    let (verified, unverified) =
        super::verified_published_dnats(&operations, captured, || links.clone())?;
    // The published forwards, and the exemption their analysis reads which
    // ingress is the containers' from.
    let forwards = operations
        .iter()
        .filter(|operation| {
            manyfw_core::backend::is_published_forward(operation)
                || matches!(
                    operation,
                    manyfw_core::backend::PlanOperation::ForwardIngressExemption { .. }
                )
        })
        .cloned()
        .collect::<Vec<_>>();
    let listing = captured.listing().map_err(super::capture_error)?;
    let judged = super::judge_foreign_rules_for_restore(
        &listing,
        &forwards,
        &captured.legacy(),
        &captured.dumps(),
        Some(sources),
        Some(delivery),
        &verified,
    );
    match judged {
        Err(error) => {
            return Ok(Some(
                super::with_unverified_reasons(error, &unverified).to_string(),
            ));
        }
        Ok(shadowed) => {
            // As the boot restore: no such exception for a policy that
            // translates addresses. `forwards` hides the translations from
            // the judgement above.
            let translates = operations.iter().any(|operation| {
                matches!(
                    operation,
                    manyfw_core::backend::PlanOperation::EnsureTranslation { .. }
                )
            });
            if let Some(allow) = shadowed.first().filter(|_| translates) {
                return Ok(Some(format!(
                    "{} (the confirmed policy translates addresses (NAT), so a shadowed allow is drift)",
                    allow.finding
                )));
            }
            notes.extend(shadowed.iter().map(|allow| {
                format!(
                    "not drift, since it only refuses more: {} (`manyfw status` reports it as a conflict, and the next Apply refuses it)",
                    allow.finding
                )
            }));
        }
    }
    super::published_target_drift(&operations, docker, captured, || links)
}

/// Every binding the confirmed plan's FORWARD state depends on (#65
/// stage-2 audit), so `in_sync` is never reported for one it did not check:
/// the schema v2 exemption's container bridges and their links (ifindex
/// included), the bridges the v2 allows name, the schema v2 INPUT
/// derivation of `cidr:`/`zone:` destinations on live routes, then the
/// Docker publications (and, for allows, their translated targets).
fn check_forward_bindings(
    plan: &TransactionPlan,
    source: &SourceLinks,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    delivery: &manyfw_core::backend::LocalSources,
    routes: LiveRoutes<'_>,
    publications: impl FnOnce(&manyfw_core::docker::DockerDiscoveryResult) -> TxResult<Option<String>>,
) -> TxResult<Option<String>> {
    if let Some(detail) = check_forward_exemptions_in(plan, source, docker, links, routes)? {
        return Ok(Some(detail));
    }
    if let Some(detail) = check_allow_bridges(plan, docker, links)? {
        return Ok(Some(detail));
    }
    if let Some(detail) = check_docker_drops(plan, docker)? {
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
    routes: LiveRoutes<'_>,
) -> TxResult<Option<String>> {
    check_forward_bindings(
        plan,
        &SourceLinks::AsPlanned,
        docker,
        links,
        delivery,
        routes,
        |_| Ok(None),
    )
}

/// What the owned `docker:` source sets of a confirmed plan hold (#65
/// stage 5, ADR-0007 4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SetHealth {
    /// Every set holds what docker-sync would write now.
    Synced,
    /// A planned network was removed or recreated, or its bridge replaced:
    /// the confirmed plan is stale. Also a set that holds an address Docker
    /// does not justify (a stale admission).
    Drift(String),
    /// A set is flushed or not in sync: docker-sync is not running, has not
    /// caught up, or cannot admit anybody. Never reported as in sync;
    /// docker-sync's own health is `manyfw status`'s (#65 stage 8).
    Unsynced(String),
}

/// [`stale_source_networks_in`] in the boot of the Apply.
#[cfg(test)]
pub(super) fn stale_source_networks(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
) -> TxResult<Option<String>> {
    stale_source_networks_in(plan, &SourceLinks::AsPlanned, docker, links)
}

/// Why a planned `docker:` source network no longer stands as planned (its
/// ID, bridge name or ifindex, or subnets), `None` when all do; an error when
/// that cannot be observed or read. Such a plan admits no container of that
/// source: docker-sync withholds its sets.
pub(super) fn stale_source_networks_in(
    plan: &TransactionPlan,
    source: &SourceLinks,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
) -> TxResult<Option<String>> {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    let (interfaces, addresses) = links.as_ref().map_err(|reason| {
        backend_error(&format!("this namespace's links cannot be read: {reason}"))
    })?;
    if docker
        .networks
        .as_ref()
        .is_none_or(|networks| networks.outcome != manyfw_core::docker::CollectionOutcome::Complete)
    {
        return Err(backend_error("live Docker networks cannot be observed"));
    }
    // Any proven mismatch first; unreadable evidence only without one.
    let mut unreadable = None;
    for set in &manyfw_core::backend::docker_source_sets(&operations) {
        let named = |reason| format!("docker: source {}: {reason}", set.identity);
        match manyfw_core::backend::check_docker_source_networks_in(
            set, source, docker, interfaces, addresses,
        ) {
            Ok(()) => {}
            Err(Unproven::Mismatch(reason)) => return Ok(Some(named(reason))),
            Err(Unproven::EvidenceGap(reason)) => {
                unreadable.get_or_insert_with(|| named(reason));
            }
        }
    }
    match unreadable {
        Some(reason) => Err(backend_error(&reason)),
        None => Ok(None),
    }
}

/// [`check_source_sets_in`] in the boot of the Apply.
#[cfg(test)]
pub(super) fn check_source_sets(
    plan: &TransactionPlan,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    listing: TxResult<Option<serde_json::Value>>,
) -> TxResult<SetHealth> {
    check_source_sets_in(plan, &SourceLinks::AsPlanned, docker, links, listing)
}

/// Compares the live elements of the confirmed plan's owned `docker:`
/// source sets with what docker-sync would write for the live Docker
/// observation (the same decision, `docker_sync::desired_elements`).
pub(super) fn check_source_sets_in(
    plan: &TransactionPlan,
    source: &SourceLinks,
    docker: &manyfw_core::docker::DockerDiscoveryResult,
    links: &LiveLinks,
    listing: TxResult<Option<serde_json::Value>>,
) -> TxResult<SetHealth> {
    // Proven drift is drift; evidence Docker could not give is `unknown`.
    match check_source_set_networks_in(plan, source, docker, links)? {
        SourceSetCheck::Holds => {}
        SourceSetCheck::Drift(detail) => return Ok(SetHealth::Drift(detail)),
        SourceSetCheck::EvidenceGap(detail) => return Ok(SetHealth::Unsynced(detail)),
    }
    let listing = listing?.ok_or_else(|| backend_error("the ManyFW table is missing"))?;
    // The very listing the elements are read from must be the confirmed
    // plan's table: its declarations (every planned set, type, `flags
    // timeout`, and the timeout) and rules, elements aside. Another listing
    // than the one verified elsewhere (the table changed in between) is
    // `unknown`, never read as in sync.
    NftBackend::verify_interrupted_plan(plan, &listing).map_err(|error| {
        backend_error(&format!(
            "the live ManyFW table the docker: source sets were read from is not the confirmed plan's: {error}"
        ))
    })?;
    // An address counts if either set of its pair lists it.
    let pairs = super::docker_sync::source_pairs(&listing)?;
    // An element that outlives the timeout was written by someone else: drift.
    if let Some(reason) = super::docker_sync::over_timeout_element(&pairs) {
        return Ok(SetHealth::Drift(format!("docker: source sets: {reason}")));
    }
    let live = pairs
        .iter()
        .map(|(name, pair)| {
            (
                name.clone(),
                pair.a
                    .keys()
                    .chain(pair.b.keys())
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let (desired, notes) = super::docker_sync::desired_elements(
        &pairs,
        Some(plan),
        source,
        &(docker.clone(), links.clone()),
    );
    // An address a set holds that Docker does not justify (a container that
    // died or was readdressed, a flushed decision) is a stale admission, not
    // an availability gap: drift. Only when Docker's inspection can tell
    // absence from failure: a partial or unavailable observation (an
    // inspection that failed, a daemon that did not answer) shows a missing
    // container just as a vanished one does, so then it is `unknown`.
    let observed_completely = docker.outcome == manyfw_core::docker::CollectionOutcome::Complete
        && docker.networks.as_ref().is_some_and(|networks| {
            networks.outcome == manyfw_core::docker::CollectionOutcome::Complete
        });
    for (name, elements) in &live {
        let wanted = desired.get(name).cloned().unwrap_or_default();
        let unjustified = elements
            .difference(&wanted)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if !unjustified.is_empty() && !observed_completely {
            return Ok(SetHealth::Unsynced(format!(
                "docker: source set {name} holds {} that the current Docker observation ({:?}) does not show, but that observation cannot tell a container that is gone from one it failed to inspect; docker-sync health is reported by `manyfw status` (#65 stage 8)",
                unjustified.join(", "),
                docker.outcome
            )));
        }
        if !unjustified.is_empty() {
            return Ok(SetHealth::Drift(format!(
                "docker: source set {name} holds {} that Docker does not justify for the identity: a stale admission that expires on its own (docker-sync never deletes an element)",
                unjustified.join(", ")
            )));
        }
    }
    if let Some(flushed) = notes.iter().find(|note| note.starts_with("not renewing")) {
        return Ok(SetHealth::Unsynced(format!(
            "the docker: source sets are not being renewed ({flushed}); docker-sync health is reported by `manyfw status` (#65 stage 8)"
        )));
    }
    for (name, elements) in &live {
        let wanted = desired.get(name).cloned().unwrap_or_default();
        if *elements != wanted {
            let render = |addresses: &std::collections::BTreeSet<std::net::IpAddr>| {
                if addresses.is_empty() {
                    "nothing".to_owned()
                } else {
                    addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            };
            return Ok(SetHealth::Unsynced(format!(
                "docker: source set {name} holds {} while Docker shows {}: manyfw docker-sync has not synced it; its health is reported by `manyfw status` (#65 stage 8)",
                render(elements),
                render(&wanted)
            )));
        }
    }
    // Equal (or both empty) sets are in sync only against complete evidence:
    // a partial or unavailable observation (a container that failed
    // inspection, a daemon that did not answer) cannot show that nothing is
    // missing or shared, so it is `unknown`, never `Synced`. Proven drift
    // above is still reported as drift.
    if !observed_completely {
        return Ok(SetHealth::Unsynced(format!(
            "the current Docker observation ({:?}) is not complete, so the docker: source sets cannot be shown to be what Docker justifies; docker-sync health is reported by `manyfw status` (#65 stage 8)",
            docker.outcome
        )));
    }
    Ok(SetHealth::Synced)
}

/// The confirmed-plan check of a plan without `docker:` sources (tests).
#[cfg(test)]
pub(super) fn check_confirmed_plan(
    record: TxResult<Option<TransactionRecord>>,
    verify_owned: impl FnOnce(&TransactionPlan) -> TxResult<()>,
    check_targets: impl FnOnce(&TransactionPlan) -> TxResult<Option<String>>,
) -> Report {
    check_confirmed_plan_and_sets(
        record,
        verify_owned,
        |_| panic!("a plan without docker: sources reads no set"),
        check_targets,
    )
}

fn check_confirmed_plan_and_sets(
    record: TxResult<Option<TransactionRecord>>,
    verify_owned: impl FnOnce(&TransactionPlan) -> TxResult<()>,
    check_sets: impl FnOnce(&TransactionPlan) -> TxResult<SetHealth>,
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
    // The owned `docker:` source sets (#65 stage 5): never `in_sync` while
    // a set is flushed or unsynced.
    if plan_has_docker_sources(&record.plan) {
        match check_sets(&record.plan) {
            Ok(SetHealth::Synced) => {}
            Ok(SetHealth::Drift(detail)) => {
                return Report {
                    status: Status::Drifted,
                    details: vec![detail],
                };
            }
            Ok(SetHealth::Unsynced(detail)) => return Report::unknown(detail),
            Err(error) => return Report::unknown(error),
        }
    }
    if !plan_has_forward_rules(&record.plan) && !plan_has_docker_destinations(&record.plan) {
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

/// The transaction confirmed last (by confirmation order, never by a clock
/// or a file time), `None` when none is confirmed; an error when the storage
/// cannot be trusted or the order cannot be told.
pub(super) fn latest_confirmed_record(
    root: &Path,
    expected_uid: u32,
) -> TxResult<Option<TransactionRecord>> {
    let records = read_records_unrepaired(root, expected_uid)?;
    let Some(record) = latest_confirmed(&records).map_err(store_error)?.cloned() else {
        return Ok(None);
    };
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

/// Every transaction record under `root`, refusing unsafe files.
pub(super) fn read_records_unrepaired(
    root: &Path,
    expected_uid: u32,
) -> TxResult<Vec<TransactionRecord>> {
    read_records_noting(root, expected_uid, &mut Vec::new())
}

/// [`read_records_unrepaired`], naming in `loose_modes` the record files that
/// others can read. That is no refusal, here or at boot; a record others can
/// write is one in both.
pub(super) fn read_records_noting(
    root: &Path,
    expected_uid: u32,
    loose_modes: &mut Vec<String>,
) -> TxResult<Vec<TransactionRecord>> {
    let directory = root.join("transactions");
    for path in [root, directory.as_path()] {
        if recovery_directory_metadata(path, expected_uid)?.mode() & 0o7777 != 0o700 {
            return Err(store_error("recovery-state directory must have mode 0700"));
        }
    }

    let mut records = Vec::new();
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
        // and file checks without changing anything.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(store_error)?;
        let metadata = file.metadata().map_err(store_error)?;
        if !metadata.is_file() || metadata.uid() != expected_uid || metadata.nlink() != 1 {
            return Err(store_error("unsafe transaction record file"));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(store_error(format!(
                "unsafe transaction record file: {} is writable by group or others; inspect it, then `chmod 600` it",
                path.display()
            )));
        }
        if metadata.mode() & 0o077 != 0 {
            loose_modes.push(path.display().to_string());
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
        records.push(record);
    }
    Ok(records)
}

#[cfg(test)]
mod tests;
