//! `manyfw docker-sync --watch` (ADR-0007 4.6, #65 stage 5).
//!
//! Keeps the elements of ManyFW's owned `docker:` source sets
//! (`docker_src_<digest>_v4`/`_v6` in `inet manyfw`) equal to the addresses
//! of the identities' running containers on the planned networks, inside
//! the planned subnets. It follows Docker's event stream and resynchronises
//! on every event and periodically (a table Apply or rollback replaced, a
//! bridge deleted without an event).
//!
//! What it may write is fixed: a batch of `add element` and `delete
//! element` commands on owned `docker_src_*` sets the live, verified owned
//! table declares, and nothing else ([`validate_sync_document`]); emptying
//! a set ("flushing" it, ADR-0007 4.6) deletes its live elements, so no
//! `flush` command is ever submitted. Elements come
//! from a plan the live table verifies against (elements aside), recorded
//! under this build's recovery semantics; without one, or when Docker is
//! unreachable, the event stream breaks, a planned bridge disappears, or a
//! planned network is recreated, every set is flushed: nobody is admitted
//! (fail closed). Each step reads the live table, decides, and submits
//! under the transaction lock, so it never interleaves with a
//! transaction's checkpoint, apply, or rollback; when the lock is held it
//! retries shortly instead. Rollback and verification exclude the
//! elements, so a sync never makes the owned table look changed.

use super::{
    LiveLinks, NftBackend, OWNERSHIP_DOMAIN, STORE, TABLE, TxResult, backend_error,
    discover_live_docker, record_has_current_recovery_semantics, verify_owned_table_json,
};
use manyfw_core::backend::{AddressFamily, DockerSourceSet, SetElements};
use manyfw_core::transaction::{
    FileStore, TransactionError, TransactionPlan, TransactionRecord, TransactionStore,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

/// The transaction-lock owner docker-sync records.
pub(crate) const SYNC_OWNER: &str = "manyfw-docker-sync";
/// A full resynchronisation at least this often, events or not.
pub(crate) const RESYNC_INTERVAL: Duration = Duration::from_secs(10);
/// Retry after the transaction lock was held by someone else.
pub(crate) const BUSY_RETRY: Duration = Duration::from_secs(1);
/// Wait before reconnecting to an unreachable Docker.
pub(crate) const RECONNECT_BACKOFF: Duration = Duration::from_secs(5);

/// The elements of every owned `docker:` source set a verified owned-table
/// listing declares, by set name. A set whose elements are not plain
/// addresses of its family is refused (it is not a set docker-sync wrote).
pub(crate) fn source_set_elements(listing: &Value) -> TxResult<BTreeMap<String, BTreeSet<IpAddr>>> {
    let mut sets = BTreeMap::new();
    for set in listing["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("ManyFW JSON lacks nftables objects"))?
        .iter()
        .filter_map(|object| object.get("set"))
    {
        let name = set["name"].as_str().unwrap_or_default();
        let family = manyfw_core::backend::docker_source_set_family(name)
            .filter(|_| set["family"] == "inet" && set["table"] == TABLE)
            .ok_or_else(|| {
                backend_error("the owned table declares a set that is not a docker: source set")
            })?;
        let mut elements = BTreeSet::new();
        for element in set["elem"].as_array().into_iter().flatten() {
            let address = element
                .as_str()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .filter(|address| address.is_ipv4() == (family == AddressFamily::Ipv4))
                .ok_or_else(|| {
                    backend_error(&format!(
                        "set {name} holds an element that is not an address of its family"
                    ))
                })?;
            elements.insert(address);
        }
        if sets.insert(name.to_owned(), elements).is_some() {
            return Err(backend_error(&format!("set {name} is declared twice")));
        }
    }
    Ok(sets)
}

fn set_reference(name: &str) -> Value {
    json!({"family":"inet","table":TABLE,"name":name})
}

/// The one atomic batch that makes each live set hold its `desired`
/// elements: for every set whose elements differ, `delete element` of the
/// live elements it must lose, then `add element` of those it lacks. No
/// `flush`: emptying a set deletes its live elements, and a set changed
/// since it was read fails the whole batch (nft refuses to delete an
/// absent element). `None` when every set already holds them.
pub(crate) fn sync_document(
    live: &BTreeMap<String, BTreeSet<IpAddr>>,
    desired: &BTreeMap<String, BTreeSet<IpAddr>>,
) -> TxResult<Option<String>> {
    let mut commands = Vec::new();
    for (name, current) in live {
        let wanted = desired.get(name).cloned().unwrap_or_default();
        for (verb, elements) in [
            ("delete", current.difference(&wanted).collect::<Vec<_>>()),
            ("add", wanted.difference(current).collect::<Vec<_>>()),
        ] {
            if elements.is_empty() {
                continue;
            }
            let mut element = set_reference(name);
            element["elem"] = json!(elements.iter().map(ToString::to_string).collect::<Vec<_>>());
            commands.push(json!({ verb: {"element": element} }));
        }
    }
    if commands.is_empty() {
        return Ok(None);
    }
    let document = serde_json::to_string(&json!({"nftables":commands}))
        .map_err(|error| backend_error(&format!("cannot serialize nftables JSON: {error}")))?;
    validate_sync_document(&document, live)?;
    Ok(Some(document))
}

/// The guard on everything docker-sync submits: only `add element` and
/// `delete element` commands, each on an owned `docker:` source set of
/// `inet manyfw` that the live table declares (`live`), each element an
/// address of the set's family. Anything else (a flush, a set or rule
/// declaration, another table) refuses before nft runs.
pub(crate) fn validate_sync_document(
    document: &str,
    live: &BTreeMap<String, BTreeSet<IpAddr>>,
) -> TxResult<()> {
    let refused = || {
        backend_error(
            "a docker-sync batch may only add and delete elements of owned docker: source sets",
        )
    };
    let value: Value = serde_json::from_str(document).map_err(|_| refused())?;
    let commands = value
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("nftables"))
        .and_then(Value::as_array)
        .filter(|commands| !commands.is_empty())
        .ok_or_else(refused)?;
    for command in commands {
        let (verb, object) = command
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.iter().next())
            .ok_or_else(refused)?;
        let target = object
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("element"))
            .ok_or_else(refused)?;
        let name = target["name"].as_str().ok_or_else(refused)?;
        let family = manyfw_core::backend::docker_source_set_family(name)
            .filter(|_| {
                matches!(verb.as_str(), "add" | "delete")
                    && target["family"] == "inet"
                    && target["table"] == TABLE
                    && live.contains_key(name)
                    && target.as_object().is_some_and(|map| {
                        map.keys()
                            .all(|key| ["family", "table", "name", "elem"].contains(&key.as_str()))
                    })
            })
            .ok_or_else(refused)?;
        let elements = target["elem"]
            .as_array()
            .filter(|elements| !elements.is_empty())
            .ok_or_else(refused)?;
        if !elements.iter().all(|element| {
            element
                .as_str()
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|address| address.is_ipv4() == (family == AddressFamily::Ipv4))
        }) {
            return Err(refused());
        }
    }
    Ok(())
}

/// The plan whose layout the live owned table is, elements aside: a record
/// created under this build's recovery semantics whose plan the listing
/// verifies against. A set's name is the digest of its definition, so every
/// such plan defines the live sets the same way.
fn applied_plan(records: &[TransactionRecord], listing: &Value) -> Option<TransactionPlan> {
    records
        .iter()
        .filter(|record| record_has_current_recovery_semantics(record))
        .find(|record| NftBackend::verify_interrupted_plan(&record.plan, listing).is_ok())
        .map(|record| record.plan.clone())
}

/// What docker-sync knows of Docker for one step: the observation and this
/// namespace's links, or why nothing can be admitted.
pub(crate) type Observation =
    Result<(manyfw_core::docker::DockerDiscoveryResult, LiveLinks), String>;

/// The elements each live set should hold, with notes for the log: the
/// planned definition of a set (from the plan the live table verifies
/// against) and the observation decide; any doubt flushes it.
pub(crate) fn desired_elements(
    live: &BTreeMap<String, BTreeSet<IpAddr>>,
    plan: Option<&TransactionPlan>,
    observation: &Observation,
) -> (BTreeMap<String, BTreeSet<IpAddr>>, Vec<String>) {
    let mut notes = Vec::new();
    let mut desired = BTreeMap::new();
    let definitions = plan
        .map(|plan| {
            let operations = plan
                .operations
                .iter()
                .filter_map(|operation| operation.planned_operation.clone())
                .collect::<Vec<_>>();
            manyfw_core::backend::docker_source_sets(&operations)
                .into_iter()
                .map(|set| (set.name.clone(), set))
                .collect::<BTreeMap<_, DockerSourceSet>>()
        })
        .unwrap_or_default();
    for name in live.keys() {
        let elements = match (definitions.get(name), observation) {
            (_, Err(reason)) => {
                notes.push(format!("flushing {name}: {reason}"));
                BTreeSet::new()
            }
            (None, Ok(_)) => {
                notes.push(format!(
                    "flushing {name}: no transaction of this build's recovery semantics planned the live ManyFW table"
                ));
                BTreeSet::new()
            }
            (Some(_), Ok((_, Err(reason)))) => {
                notes.push(format!(
                    "flushing {name}: this namespace's links cannot be read: {reason}"
                ));
                BTreeSet::new()
            }
            (Some(set), Ok((docker, Ok((interfaces, addresses))))) => {
                match manyfw_core::backend::desired_set_elements(set, docker, interfaces, addresses)
                {
                    SetElements::Admit { elements, refused } => {
                        notes.extend(
                            refused
                                .into_iter()
                                .map(|refused| format!("not admitting {refused} into {name}")),
                        );
                        elements
                    }
                    SetElements::Flush { reason } => {
                        notes.push(format!("flushing {name}: {reason}"));
                        BTreeSet::new()
                    }
                }
            }
        };
        desired.insert(name.clone(), elements);
    }
    (desired, notes)
}

/// What docker-sync needs from the host; a fake drives the tests.
pub(crate) trait SyncHost {
    fn docker(&mut self) -> manyfw_core::docker::DockerDiscoveryResult;
    fn links(&mut self) -> LiveLinks;
    /// Takes the transaction lock without waiting: `Busy` when a
    /// transaction (or its nft batch) holds it.
    fn lock(&mut self) -> TxResult<()>;
    fn unlock(&mut self);
    /// The live, verified owned-table listing, elements included; `None`
    /// when the table does not exist.
    fn owned_listing(&mut self) -> TxResult<Option<Value>>;
    fn records(&mut self) -> TxResult<Vec<TransactionRecord>>;
    /// Submits a validated batch, under the lock.
    fn submit(&mut self, document: &str) -> TxResult<()>;
    fn log(&mut self, message: &str);
}

/// The result of one synchronisation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// The sets hold what they should (`written`: a batch was submitted).
    Synced { written: bool },
    /// The transaction lock was held; nothing was read or written.
    Busy,
    /// The step failed; nothing is known to be written.
    Failed(String),
}

/// One step: observe Docker (outside the lock: the daemon may be slow),
/// then under the transaction lock read the live owned table, decide, and
/// submit. `flush` (Docker unreachable, the event stream broken) empties
/// every set instead of observing Docker.
pub(crate) fn sync_once(host: &mut impl SyncHost, flush: Option<&str>) -> Step {
    let observation: Observation = match flush {
        Some(reason) => Err(reason.to_owned()),
        None => Ok((host.docker(), host.links())),
    };
    match host.lock() {
        Ok(()) => {}
        Err(TransactionError::Busy) => return Step::Busy,
        Err(error) => return Step::Failed(format!("cannot take the transaction lock: {error}")),
    }
    let result = sync_locked(host, &observation);
    host.unlock();
    match result {
        Ok(written) => Step::Synced { written },
        Err(error) => Step::Failed(error.to_string()),
    }
}

fn sync_locked(host: &mut impl SyncHost, observation: &Observation) -> TxResult<bool> {
    let Some(listing) = host.owned_listing()? else {
        return Ok(false);
    };
    verify_owned_table_json(&listing)?;
    let live = source_set_elements(&listing)?;
    if live.is_empty() {
        return Ok(false);
    }
    let records = host.records()?;
    let plan = applied_plan(&records, &listing);
    let (desired, notes) = desired_elements(&live, plan.as_ref(), observation);
    for note in &notes {
        host.log(note);
    }
    let Some(document) = sync_document(&live, &desired)? else {
        return Ok(false);
    };
    host.submit(&document)?;
    for (name, elements) in &desired {
        if live.get(name) != Some(elements) {
            host.log(&format!(
                "synced {name}: {}",
                if elements.is_empty() {
                    "empty (nobody admitted)".to_owned()
                } else {
                    elements
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ));
        }
    }
    Ok(true)
}

/// One reading of Docker's event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    /// Docker reported a container or network event.
    Activity,
    /// Nothing within the timeout.
    Idle,
    /// The stream ended or failed.
    Broken(String),
    /// Stop watching (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    Stop,
}

pub(crate) trait EventStream {
    fn next(&mut self, timeout: Duration) -> Event;
}

/// A subscription attempt to Docker's event stream.
pub(crate) enum Subscription {
    Stream(Box<dyn EventStream>),
    Unreachable(String),
    /// Stop watching (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    Stop,
}

/// Follows Docker: subscribe first, then resynchronise fully (so no event
/// between the two is missed), then on every event and at least every
/// [`RESYNC_INTERVAL`]. When Docker cannot be reached or the stream breaks,
/// every set is flushed before reconnecting. A step that found the lock
/// held is retried after [`BUSY_RETRY`].
pub(crate) fn watch(
    host: &mut impl SyncHost,
    mut subscribe: impl FnMut() -> Subscription,
    mut sleep: impl FnMut(Duration),
) {
    loop {
        let mut stream = match subscribe() {
            Subscription::Stop => return,
            Subscription::Unreachable(reason) => {
                let reason = format!("Docker is unreachable: {reason}");
                flush_until_done(host, &reason, &mut sleep);
                sleep(RECONNECT_BACKOFF);
                continue;
            }
            Subscription::Stream(stream) => stream,
        };
        let mut pending = true;
        loop {
            if pending {
                let step = sync_once(host, None);
                pending = report(host, step);
            }
            match stream.next(if pending { BUSY_RETRY } else { RESYNC_INTERVAL }) {
                Event::Stop => return,
                Event::Activity | Event::Idle => pending = true,
                Event::Broken(reason) => {
                    let reason = format!("the Docker event stream broke: {reason}");
                    flush_until_done(host, &reason, &mut sleep);
                    sleep(RECONNECT_BACKOFF);
                    break;
                }
            }
        }
    }
}

/// Logs a step; whether it must be retried.
fn report(host: &mut impl SyncHost, step: Step) -> bool {
    match step {
        Step::Synced { .. } => false,
        Step::Busy => true,
        Step::Failed(reason) => {
            host.log(&format!("docker-sync step failed: {reason}"));
            true
        }
    }
}

/// Flushes every set, retrying while the lock is held (a pending
/// transaction's own steps are short), at most a bounded number of times.
fn flush_until_done(host: &mut impl SyncHost, reason: &str, sleep: &mut impl FnMut(Duration)) {
    for _ in 0..30 {
        match sync_once(host, Some(reason)) {
            Step::Synced { .. } => return,
            step => {
                report(host, step);
                sleep(BUSY_RETRY);
            }
        }
    }
    host.log(&format!(
        "CRITICAL: could not flush the docker: source sets ({reason}); retrying after reconnecting"
    ));
}

/// The live host: Docker, links, the store's transaction lock, nft.
struct LiveHost {
    store: FileStore,
}

impl SyncHost for LiveHost {
    fn docker(&mut self) -> manyfw_core::docker::DockerDiscoveryResult {
        discover_live_docker()
    }
    fn links(&mut self) -> LiveLinks {
        manyfw_linux::link_dumps()
    }
    fn lock(&mut self) -> TxResult<()> {
        self.store
            .acquire_domain_exclusive(OWNERSHIP_DOMAIN, SYNC_OWNER)
    }
    fn unlock(&mut self) {
        self.store.release_domain(OWNERSHIP_DOMAIN, SYNC_OWNER);
    }
    fn owned_listing(&mut self) -> TxResult<Option<Value>> {
        NftBackend.owned_listing()
    }
    fn records(&mut self) -> TxResult<Vec<TransactionRecord>> {
        self.store.list()
    }
    fn submit(&mut self, document: &str) -> TxResult<()> {
        // The nft child inherits the lock this process holds (the
        // submission fence) until it exits.
        super::run_nft_json(document, OWNERSHIP_DOMAIN)
    }
    fn log(&mut self, message: &str) {
        eprintln!("{message}");
    }
}

struct LiveEvents(crate::docker_engine::DockerEvents);

impl EventStream for LiveEvents {
    fn next(&mut self, timeout: Duration) -> Event {
        match self.0.next(timeout) {
            crate::docker_engine::DockerActivity::Data => Event::Activity,
            crate::docker_engine::DockerActivity::Idle => Event::Idle,
            crate::docker_engine::DockerActivity::Ended(reason) => Event::Broken(reason),
        }
    }
}

/// `manyfw docker-sync --watch`: root in the enforcement environment (the
/// marked KVM guest until #65 stage 8), with a working nft; then follows
/// Docker until killed.
pub(crate) fn run_watch() -> TxResult<()> {
    NftBackend::require_guest()?;
    NftBackend::prepare_recovery_storage()?;
    let mut host = LiveHost {
        store: FileStore::new(std::path::Path::new(STORE).join("transactions")),
    };
    host.log("manyfw docker-sync: following Docker's events; the docker: source sets are flushed whenever Docker cannot be followed");
    watch(
        &mut host,
        || match crate::docker_engine::subscribe_docker_events() {
            Ok(events) => Subscription::Stream(Box::new(LiveEvents(events))),
            Err(reason) => Subscription::Unreachable(reason),
        },
        std::thread::sleep,
    );
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
