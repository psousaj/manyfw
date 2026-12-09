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
//!
//! Stale elements admit, so every way the service can end or fail empties
//! the sets (audit H1: availability, never exposure): SIGTERM and SIGINT
//! delete the elements before exit; `manyfw docker-sync --flush` is the
//! one-shot the init systems run after the service stopped or crashed
//! (systemd `ExecStopPost=`, OpenRC `stop_post`); a step that cannot even
//! read its inputs (records, Docker) decides an empty state, and after
//! [`FAILED_STEPS_BEFORE_EMERGENCY`] consecutive failed steps the readable
//! plain-address elements of every `docker_src_*` set are deleted whatever
//! the ownership check says. All of these write only `delete element`
//! of plain addresses on sets named `docker_src_<16 hex>_v4`/`_v6` of
//! `inet manyfw`, under the transaction lock, and never `flush`.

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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The transaction-lock owner docker-sync records.
pub(crate) const SYNC_OWNER: &str = "manyfw-docker-sync";
/// A full resynchronisation at least this often, events or not.
pub(crate) const RESYNC_INTERVAL: Duration = Duration::from_secs(10);
/// Retry after the transaction lock was held by someone else.
pub(crate) const BUSY_RETRY: Duration = Duration::from_secs(1);
/// Wait before reconnecting to an unreachable Docker.
pub(crate) const RECONNECT_BACKOFF: Duration = Duration::from_secs(5);
/// Consecutive failed steps after which every readable plain-address element
/// of the owned sets is deleted whatever the ownership check says.
pub(crate) const FAILED_STEPS_BEFORE_EMERGENCY: usize = 3;
/// A flush at exit or by `--flush` retries a held lock this many times,
/// [`BUSY_RETRY`] apart (a transaction's own steps are short).
pub(crate) const FLUSH_LOCK_ATTEMPTS: usize = 20;
/// The longest the live event wait goes without looking for a stop signal.
const STOP_POLL: Duration = Duration::from_secs(1);

/// The address one element of a listed owned set holds, as nft lists it: a
/// plain string, or (a set with `flags timeout`) `{"elem":{"val":...,
/// "timeout":...,"expires":...}}`. `None` for anything else (a prefix, a
/// range, another value) or an address of another family.
fn element_address(element: &Value, family: AddressFamily) -> Option<IpAddr> {
    let value = match element {
        Value::String(_) => element,
        Value::Object(fields) => fields
            .get("elem")
            .and_then(Value::as_object)
            .and_then(|elem| elem.get("val"))?,
        _ => return None,
    };
    value
        .as_str()?
        .parse::<IpAddr>()
        .ok()
        .filter(|address| address.is_ipv4() == (family == AddressFamily::Ipv4))
}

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
            let address = element_address(element, family).ok_or_else(|| {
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

/// Whether `set` (a listed `set` object) is declared exactly as Apply adds an
/// owned `docker:` source set of `family`: `inet manyfw`, the family's
/// address type, `flags timeout` with the fixed element timeout, and nothing
/// else but what nft adds to a listing (a handle and the elements).
pub(crate) fn owned_set_shape(set: &Value, family: AddressFamily) -> bool {
    set["family"] == "inet"
        && set["table"] == TABLE
        && set["type"] == super::layout_v2::source_set_type(family)
        && set["flags"] == json!(["timeout"])
        && set["timeout"] == json!(manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS)
        && set.as_object().is_some_and(|fields| {
            fields.keys().all(|key| {
                [
                    "family", "table", "name", "type", "handle", "flags", "timeout", "elem",
                ]
                .contains(&key.as_str())
            })
        })
}

/// Whether `value` mentions the set reference `@name` anywhere.
fn mentions_set(value: &Value, reference: &str) -> bool {
    mention_count(value, reference) > 0
}

/// How many times `value` mentions the set reference `@name`.
fn mention_count(value: &Value, reference: &str) -> usize {
    match value {
        Value::String(text) => usize::from(text == reference),
        Value::Array(items) => items
            .iter()
            .map(|item| mention_count(item, reference))
            .sum(),
        Value::Object(fields) => fields
            .values()
            .map(|item| mention_count(item, reference))
            .sum(),
        _ => 0,
    }
}

/// How many statements of `expr` are exactly the POSITIVE source-address
/// lookup `ip saddr @name` (`ip6 saddr @name` for a v6 set): `{"match":{
/// "op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":
/// "@name"}}`. A negated lookup, another field, another family's header, or
/// a reference nested anywhere else is not one.
fn positive_source_lookups(expr: &Value, name: &str, family: AddressFamily) -> usize {
    let header = if family == AddressFamily::Ipv4 {
        "ip"
    } else {
        "ip6"
    };
    expr.as_array()
        .into_iter()
        .flatten()
        .filter(|statement| {
            statement
                .as_object()
                .is_some_and(|fields| fields.len() == 1)
                && statement["match"].as_object().is_some_and(|matcher| {
                    matcher.len() == 3
                        && matcher["op"] == "=="
                        && matcher["right"] == format!("@{name}")
                        && matcher["left"] == json!({"payload":{"protocol":header,"field":"saddr"}})
                })
        })
        .count()
}

/// The owned sets' plain-address elements by set name, with a note for each
/// element left alone.
type FlushTargets = (BTreeMap<String, BTreeSet<IpAddr>>, Vec<String>);

/// What the flush paths (`--flush`, the stop and failure fallbacks) may
/// delete: the plain-address elements of the owned `docker:` source sets of
/// a listing of `inet manyfw`, by set name, with a note for each element left
/// alone. Ownership is required before anything is read for deletion, so a
/// listing that is not ManyFW's refuses (`Err`, with the reason) rather than
/// being flushed by name:
///
/// - the listing must be of the `inet manyfw` table carrying ManyFW's
///   ownership marker (exactly one such table object);
/// - each set named like an owned one is declared with the owned shape
///   ([`owned_set_shape`]);
/// - each such set is referenced by at least one rule and only by ManyFW's
///   own INPUT/FORWARD accepts (`manyfw-rule-v1-` comment, accept verdict).
///
/// A listing with no `docker_src_*` set has nothing to flush (`Ok`, empty),
/// whatever else it holds. It does not verify the rest of the table: the
/// fallback runs precisely when the full verification fails.
pub(crate) fn owned_flush_targets(listing: &Value) -> Result<FlushTargets, String> {
    let objects = listing["nftables"]
        .as_array()
        .ok_or_else(|| "the ManyFW table listing has no nftables objects".to_owned())?;
    let named_like_owned = |set: &Value| {
        set["name"]
            .as_str()
            .is_some_and(|name| name.starts_with(manyfw_core::backend::DOCKER_SOURCE_SET_PREFIX))
    };
    if !objects
        .iter()
        .filter_map(|object| object.get("set"))
        .any(named_like_owned)
    {
        return Ok((BTreeMap::new(), Vec::new()));
    }
    let tables = objects
        .iter()
        .filter_map(|object| object.get("table"))
        .collect::<Vec<_>>();
    let [table] = tables.as_slice() else {
        return Err("the listing does not hold exactly one table".to_owned());
    };
    if table["family"] != "inet"
        || table["name"] != TABLE
        || table["comment"] != super::TABLE_MARKER
    {
        return Err(format!(
            "the inet {TABLE} table does not carry ManyFW's ownership marker: its docker_src_* sets are not ManyFW's to empty"
        ));
    }
    let mut sets: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut notes = Vec::new();
    for set in objects
        .iter()
        .filter_map(|object| object.get("set"))
        .filter(|set| named_like_owned(set))
    {
        let name = set["name"].as_str().unwrap_or_default();
        let family = manyfw_core::backend::docker_source_set_family(name)
            .filter(|family| owned_set_shape(set, *family))
            .ok_or_else(|| {
                format!("set {name} is not declared with the owned shape (type, flags timeout)")
            })?;
        if sets.contains_key(name) {
            return Err(format!("set {name} is declared twice"));
        }
        let reference = format!("@{name}");
        let mut referenced = false;
        for rule in objects.iter().filter_map(|object| object.get("rule")) {
            if !mentions_set(&rule["expr"], &reference) {
                continue;
            }
            // One reference validator for every deletion path: the set is
            // referenced only as a positive same-family source-address
            // lookup (`ip saddr @set`, never negated, never another field)
            // in a ManyFW-owned accept: a set a drop uses, or a negated
            // match, is not a set whose emptying only narrows admissions.
            let positive_only = mention_count(&rule["expr"], &reference) == 1
                && positive_source_lookups(&rule["expr"], name, family) == 1;
            let owned_accept = positive_only
                && matches!(rule["chain"].as_str(), Some("input" | "forward"))
                && rule["family"] == "inet"
                && rule["table"] == TABLE
                && rule["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.starts_with("manyfw-rule-v1-"))
                && rule["expr"]
                    .as_array()
                    .and_then(|expr| expr.last())
                    .is_some_and(|verdict| *verdict == json!({"accept":null}));
            if !owned_accept {
                return Err(format!(
                    "set {name} is referenced by a rule that is not one of ManyFW's own INPUT/FORWARD accepts matching it only as a positive source address (`saddr @set`)"
                ));
            }
            referenced = true;
        }
        if !referenced {
            return Err(format!("set {name} is referenced by no ManyFW rule"));
        }
        let elements = sets.entry(name.to_owned()).or_default();
        for element in set["elem"].as_array().into_iter().flatten() {
            match element_address(element, family) {
                Some(address) => {
                    elements.insert(address);
                }
                None => notes.push(format!(
                    "set {name} holds an element that is not a plain address of its family; left in place"
                )),
            }
        }
    }
    Ok((sets, notes))
}

fn set_reference(name: &str) -> Value {
    json!({"family":"inet","table":TABLE,"name":name})
}

/// The `add element` value of an address: an explicit timeout (the set's
/// `flags timeout` makes the kernel expire it unless it is refreshed).
fn timed_element(address: &IpAddr, timeout: u32) -> Value {
    json!({"elem":{"val":address.to_string(),"timeout":timeout}})
}

/// The oldest an observation may be when its addresses are submitted: an
/// older one (a slow inspection, a lock waited for) is no basis to add or
/// refresh anything, so a container that went away while it was collected is
/// never admitted again.
pub(crate) const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(10);

/// The timeout of an element added from an observation that began `age`
/// ago: the fixed timeout less the age (rounded up to whole seconds), so a
/// lease never outlives the observation it came from by more than the fixed
/// timeout. `None` when the observation is too old, or the lease would be
/// empty.
pub(crate) fn lease_timeout(age: Duration) -> Option<u32> {
    if age > MAX_OBSERVATION_AGE {
        return None;
    }
    let fixed = manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS;
    let spent = u32::try_from(age.as_secs() + u64::from(age.subsec_nanos() > 0)).ok()?;
    fixed.checked_sub(spent).filter(|timeout| *timeout > 0)
}

/// The one atomic batch that makes each live set hold its `desired`
/// elements: for every set whose elements differ, `delete element` of the
/// live elements it must lose, then `add element` of those it lacks, each
/// with `lease` as its timeout ([`lease_timeout`]; `None` adds and refreshes
/// nothing, only deletes what is no longer wanted). With `refresh`, every live element that
/// stays is deleted and added again in the same batch, which restarts its
/// timeout (a refresh; the batch is atomic, so there is no instant at which
/// it is absent). No `flush`: emptying a set deletes its live elements, and a
/// set changed since it was read fails the whole batch (nft refuses to
/// delete an absent element). `None` when every set already holds them and
/// nothing is refreshed.
pub(crate) fn sync_document(
    live: &BTreeMap<String, BTreeSet<IpAddr>>,
    desired: &BTreeMap<String, BTreeSet<IpAddr>>,
    refresh: bool,
    lease: Option<u32>,
) -> TxResult<Option<String>> {
    let mut commands = Vec::new();
    for (name, current) in live {
        let wanted = desired.get(name).cloned().unwrap_or_default();
        let (lose, gain) = if lease.is_none() {
            // No lease to give: only what is no longer wanted goes.
            (
                current.difference(&wanted).copied().collect::<Vec<_>>(),
                Vec::new(),
            )
        } else if refresh {
            (
                current.iter().copied().collect::<Vec<_>>(),
                wanted.iter().copied().collect::<Vec<_>>(),
            )
        } else {
            (
                current.difference(&wanted).copied().collect::<Vec<_>>(),
                wanted.difference(current).copied().collect::<Vec<_>>(),
            )
        };
        if !lose.is_empty() {
            let mut element = set_reference(name);
            element["elem"] = json!(lose.iter().map(ToString::to_string).collect::<Vec<_>>());
            commands.push(json!({"delete": {"element": element}}));
        }
        if !gain.is_empty() {
            let mut element = set_reference(name);
            element["elem"] = json!(
                gain.iter()
                    .map(|address| timed_element(address, lease.unwrap_or_default()))
                    .collect::<Vec<_>>()
            );
            commands.push(json!({"add": {"element": element}}));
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
/// `inet manyfw` that the live table declares (`live`): a delete of plain
/// addresses of the set's family, an add of `{"elem":{"val":address,
/// "timeout":<1 to the fixed element timeout>}}` of the set's family. Anything
/// else (a flush, a set or rule declaration, another table, another
/// timeout) refuses before nft runs.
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
        let valid = |element: &Value| -> bool {
            if verb == "delete" {
                // A plain address.
                element.as_str().is_some() && element_address(element, family).is_some()
            } else {
                // `{"elem":{"val":address,"timeout":N}}`, exactly.
                element
                    .as_object()
                    .filter(|fields| fields.len() == 1)
                    .and_then(|fields| fields.get("elem"))
                    .and_then(Value::as_object)
                    .is_some_and(|elem| {
                        elem.len() == 2
                            && elem
                                .get("timeout")
                                .and_then(Value::as_u64)
                                .is_some_and(|timeout| {
                                    (1..=u64::from(
                                        manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS,
                                    ))
                                        .contains(&timeout)
                                })
                            && element_address(element, family).is_some()
                    })
            }
        };
        if !elements.iter().all(valid) {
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
    let operations = plan
        .map(|plan| {
            plan.operations
                .iter()
                .filter_map(|operation| operation.planned_operation.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let definitions = manyfw_core::backend::docker_source_sets(&operations)
        .into_iter()
        .map(|set| (set.name.clone(), set))
        .collect::<BTreeMap<_, DockerSourceSet>>();
    // The output interface exclusion each set's FORWARD allow was planned
    // with: a Docker bridge created since is not in it.
    let bounds = manyfw_core::backend::docker_source_forward_bounds(&operations);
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
                match manyfw_core::backend::desired_set_elements(
                    set,
                    docker,
                    interfaces,
                    addresses,
                    bounds.get(name).map_or(&[], Vec::as_slice),
                ) {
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
    /// The live `inet manyfw` listing as nft prints it, without the
    /// ownership check (the emergency flush reads set names and elements
    /// from it and acts on nothing else); `None` when the table does not
    /// exist.
    fn raw_listing(&mut self) -> TxResult<Option<Value>>;
    /// Whether SIGTERM or SIGINT arrived.
    fn stop_requested(&mut self) -> bool {
        false
    }
    /// Why this process should no longer run: the executable it runs is no
    /// longer the installed one (replaced by an upgrade, or removed). The
    /// watcher then empties the sets and exits so the init system starts the
    /// installed build: an old watcher must not keep writing leases under the
    /// semantics of a build that was replaced (a recovery-semantics handoff).
    fn executable_replaced(&mut self) -> Option<String> {
        None
    }
    /// A monotonic reading (time since an arbitrary start): when elements
    /// were last refreshed. A fake drives the tests.
    fn monotonic(&mut self) -> Duration;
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

/// When docker-sync last refreshed the elements of the owned sets, and
/// whether the lock was contended since: every element carries the fixed
/// kernel timeout ([`manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS`]),
/// so a watcher that is gone or blocked leaves nothing admitted for longer
/// than that, and a healthy one refreshes every element at least every
/// [`REFRESH_INTERVAL`] and immediately after it finally takes a lock that
/// was held against it.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Refresh {
    last: Option<Duration>,
    after_contention: bool,
}

/// Refresh at least this often (well inside the element timeout).
pub(crate) const REFRESH_INTERVAL: Duration =
    Duration::from_secs(manyfw_core::backend::DOCKER_SOURCE_REFRESH_SECS);

impl Refresh {
    /// Whether every element is due a refresh at `now`.
    pub(crate) fn due(&self, now: Duration) -> bool {
        self.after_contention
            || self
                .last
                .is_none_or(|last| now.saturating_sub(last) >= REFRESH_INTERVAL)
    }

    /// How long the event wait may last at `now`: the resync interval, but
    /// never past the next refresh.
    pub(crate) fn wait(&self, now: Duration) -> Duration {
        match self.last {
            Some(last) if !self.after_contention => RESYNC_INTERVAL
                .min(REFRESH_INTERVAL.saturating_sub(now.saturating_sub(last)))
                .max(Duration::from_millis(100)),
            _ => RESYNC_INTERVAL,
        }
    }

    /// The elements were refreshed (or there were none to refresh) at `now`.
    fn refreshed(&mut self, now: Duration) {
        self.last = Some(now);
        self.after_contention = false;
    }

    /// A new stream starts: every element is due.
    pub(crate) fn reset(&mut self) {
        self.last = None;
    }
}

/// One step: observe Docker (outside the lock: the daemon may be slow),
/// then under the transaction lock read the live owned table, decide, and
/// submit. `flush` (Docker unreachable, the event stream broken) empties
/// every set instead of observing Docker. The lock is taken without
/// waiting; the refresh decision is made once it is held.
pub(crate) fn sync_once(
    host: &mut impl SyncHost,
    flush: Option<&str>,
    refresh: &mut Refresh,
) -> Step {
    // The observation's clock starts here: it is what every lease is
    // anchored to, however long the collection and the wait for the lock
    // take.
    let observed_at = host.monotonic();
    let observation: Observation = match flush {
        Some(reason) => Err(reason.to_owned()),
        None => Ok((host.docker(), host.links())),
    };
    match host.lock() {
        Ok(()) => {}
        Err(TransactionError::Busy) => {
            refresh.after_contention = true;
            return Step::Busy;
        }
        Err(error) => return Step::Failed(format!("cannot take the transaction lock: {error}")),
    }
    let now = host.monotonic();
    let due = refresh.due(now);
    let result = sync_locked(host, &observation, due, observed_at);
    host.unlock();
    match result {
        Ok((written, leased)) => {
            // Refreshed means every element got a new lease from an
            // observation that began at `observed_at`: the next refresh is
            // due REFRESH_INTERVAL after it, so the time spent collecting
            // is part of the budget.
            if due && leased {
                refresh.refreshed(observed_at);
            }
            Step::Synced { written }
        }
        Err(TransactionError::Backend(message)) if message.starts_with("REFUSED: ") => {
            Step::Failed(message["REFUSED: ".len()..].to_owned())
        }
        Err(error) => Step::Failed(error.to_string()),
    }
}

/// One locked step: whether a batch was written, and whether the elements
/// that stay were given a new lease (an observation too old to lease from
/// gives none).
fn sync_locked(
    host: &mut impl SyncHost,
    observation: &Observation,
    refresh: bool,
    observed_at: Duration,
) -> TxResult<(bool, bool)> {
    let Some(listing) = host.owned_listing()? else {
        return Ok((false, true));
    };
    verify_owned_table_json(&listing)?;
    let live = source_set_elements(&listing)?;
    if live.is_empty() {
        return Ok((false, true));
    }
    // Every deletion path goes through the one reference validator, the
    // ordinary step included: the general ownership check accepts shapes
    // (a ManyFW drop that references the set) whose elements it must never
    // touch. Refused: nothing is submitted, whatever the desired state.
    if let Err(reason) = owned_flush_targets(&listing) {
        return Err(TransactionError::Backend(format!("REFUSED: {reason}")));
    }
    // Records that cannot be read plan nothing: every set is emptied (the
    // same as no plan of this build), never left as it was.
    let records = host.records().unwrap_or_else(|error| {
        host.log(&format!(
            "cannot read the transaction records ({error}): nothing can be admitted"
        ));
        Vec::new()
    });
    let plan = applied_plan(&records, &listing);
    let (desired, notes) = desired_elements(&live, plan.as_ref(), observation);
    for note in &notes {
        host.log(note);
    }
    // Leases are anchored to the observation: from one older than the bound
    // nothing is added or refreshed (a container that went away while it was
    // collected is never admitted again), and each element's timeout is the
    // fixed one less the observation's age. The age is read here, as late as
    // userspace can (after the listing, the verification, the validator, the
    // record scan, and the decision, immediately before the batch is built
    // and handed to nft), not when the lock was taken: those steps take time
    // too. What is left unbounded is the kernel's commit instant after nft has
    // the batch; the whole-second rounding up of the age is the only slack
    // against it.
    let age = host.monotonic().saturating_sub(observed_at);
    let lease = lease_timeout(age);
    if lease.is_none() && desired.values().any(|elements| !elements.is_empty()) {
        host.log(&format!(
            "the Docker observation is {} s old: adding and refreshing nothing from it",
            age.as_secs()
        ));
    }
    let Some(document) = sync_document(&live, &desired, refresh, lease)? else {
        return Ok((false, lease.is_some()));
    };
    host.submit(&document)?;
    // What was submitted, not what was wanted: the lines are read back from
    // the batch itself.
    for line in describe_submission(&document) {
        host.log(&line);
    }
    Ok((true, lease.is_some()))
}

/// One log line per element command of a submitted batch: the set, the verb
/// (`deleted` / `added`), the addresses, and the lease an add carries. Read
/// from the document handed to nft, so the log never shows a desired state
/// that was not (or only partly) submitted, such as a stale observation's
/// withheld adds.
pub(crate) fn describe_submission(document: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(document) else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for command in value["nftables"].as_array().into_iter().flatten() {
        let Some((verb, object)) = command.as_object().and_then(|fields| fields.iter().next())
        else {
            continue;
        };
        let element = &object["element"];
        let name = element["name"].as_str().unwrap_or("?");
        let mut timeouts = BTreeSet::new();
        let addresses = element["elem"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| {
                if let Some(timeout) = item["elem"]["timeout"].as_u64() {
                    timeouts.insert(timeout);
                }
                item["elem"]["val"].as_str().or_else(|| item.as_str())
            })
            .collect::<Vec<_>>();
        let lease = timeouts
            .iter()
            .map(|timeout| format!("(lease {timeout} s)"))
            .collect::<Vec<_>>()
            .join(" ");
        let lease = if lease.is_empty() {
            lease
        } else {
            format!(" {lease}")
        };
        lines.push(format!(
            "submitted {name}: {} {}{lease}",
            if verb == "delete" { "deleted" } else { "added" },
            addresses.join(", ")
        ));
    }
    lines
}

/// The emergency flush under the lock, held: deletes every readable
/// plain-address element of the owned `docker_src_*` sets of `inet manyfw`,
/// from the listing as nft prints it, with element deletes only, after
/// [`owned_flush_targets`] has established ownership (the marker, the owned
/// set shape, only ManyFW's own accepts referencing it); a listing that is
/// not provably ManyFW's is refused with nothing submitted. Returns how many
/// elements it deleted.
fn emergency_locked(host: &mut impl SyncHost) -> TxResult<usize> {
    let Some(listing) = host.raw_listing()? else {
        return Ok(0);
    };
    let (live, notes) = match owned_flush_targets(&listing) {
        Ok(targets) => targets,
        Err(reason) => return Err(TransactionError::Backend(format!("REFUSED: {reason}"))),
    };
    for note in &notes {
        host.log(note);
    }
    let deleted = live.values().map(BTreeSet::len).sum();
    let Some(document) = sync_document(&live, &BTreeMap::new(), false, None)? else {
        return Ok(0);
    };
    host.submit(&document)?;
    Ok(deleted)
}

/// What one emergency flush attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Flushed {
    /// Done: how many elements were deleted (none: nothing was admitted).
    Done(usize),
    /// The transaction lock was held; nothing was read or written.
    Busy,
    /// The lock cannot be taken at all (the recovery store is unusable):
    /// waiting changes nothing.
    NoLock(String),
    /// Reading or deleting failed (nft refused the batch, the listing was
    /// unreadable); a retry may succeed.
    Failed(String),
    /// The listing is not provably ManyFW's: nothing was submitted, and a
    /// retry changes nothing.
    Refused(String),
}

/// One emergency flush attempt: the transaction lock without waiting, then
/// [`emergency_locked`].
pub(crate) fn emergency_flush_once(host: &mut impl SyncHost) -> Flushed {
    match host.lock() {
        Ok(()) => {}
        Err(TransactionError::Busy) => return Flushed::Busy,
        Err(error) => return Flushed::NoLock(format!("cannot take the transaction lock: {error}")),
    }
    let result = emergency_locked(host);
    host.unlock();
    match result {
        Ok(deleted) => Flushed::Done(deleted),
        Err(TransactionError::Backend(message)) if message.starts_with("REFUSED: ") => {
            Flushed::Refused(message["REFUSED: ".len()..].to_owned())
        }
        Err(error) => Flushed::Failed(error.to_string()),
    }
}

/// Empties every owned set (the emergency flush): what a stop signal,
/// `--flush`, and a failed start run. A held lock is waited for
/// ([`FLUSH_LOCK_ATTEMPTS`] tries, [`BUSY_RETRY`] apart); a lock that cannot
/// be taken at all fails at once, and a failed read or batch is tried
/// [`FAILED_STEPS_BEFORE_EMERGENCY`] times. `Err` says why the sets could not
/// be emptied.
pub(crate) fn flush_sets(
    host: &mut impl SyncHost,
    why: &str,
    sleep: &mut impl FnMut(Duration),
) -> Result<(), String> {
    let mut last = "the transaction lock stayed held".to_owned();
    let mut failures = 0;
    for _ in 0..FLUSH_LOCK_ATTEMPTS {
        match emergency_flush_once(host) {
            Flushed::Done(deleted) => {
                host.log(&if deleted > 0 {
                    format!("emptied the docker: source sets ({why})")
                } else {
                    format!("the docker: source sets hold no element ({why})")
                });
                return Ok(());
            }
            Flushed::Busy => {}
            Flushed::NoLock(reason) | Flushed::Refused(reason) => {
                last = reason;
                break;
            }
            Flushed::Failed(reason) => {
                last = reason;
                failures += 1;
                if failures >= FAILED_STEPS_BEFORE_EMERGENCY {
                    break;
                }
            }
        }
        sleep(BUSY_RETRY);
    }
    Err(format!(
        "could not empty the docker: source sets ({why}): {last}"
    ))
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
/// held is retried after [`BUSY_RETRY`]. A step that failed is retried too,
/// and after [`FAILED_STEPS_BEFORE_EMERGENCY`] in a row the emergency flush
/// empties the sets whatever the ownership check says. A stop request
/// (SIGTERM, SIGINT) empties the sets, then returns.
pub(crate) fn watch(
    host: &mut impl SyncHost,
    mut subscribe: impl FnMut() -> Subscription,
    mut sleep: impl FnMut(Duration),
) -> Option<String> {
    let mut failed_steps = 0;
    let mut refresh = Refresh::default();
    loop {
        if let Some(reason) = host.executable_replaced() {
            return handoff(host, &mut sleep, reason);
        }
        if host.stop_requested() {
            stop(host, &mut sleep);
            return None;
        }
        let mut stream = match subscribe() {
            Subscription::Stop => return None,
            Subscription::Unreachable(reason) => {
                let reason = format!("Docker is unreachable: {reason}");
                flush_until_done(host, &reason, &mut sleep);
                sleep(RECONNECT_BACKOFF);
                continue;
            }
            Subscription::Stream(stream) => stream,
        };
        let mut pending = true;
        refresh.reset();
        loop {
            if let Some(reason) = host.executable_replaced() {
                return handoff(host, &mut sleep, reason);
            }
            if host.stop_requested() {
                stop(host, &mut sleep);
                return None;
            }
            if pending {
                let step = sync_once(host, None, &mut refresh);
                pending = report(host, step, &mut failed_steps);
            }
            let wait = if pending {
                BUSY_RETRY
            } else {
                refresh.wait(host.monotonic())
            };
            let event = stream.next(wait);
            if host.stop_requested() {
                stop(host, &mut sleep);
                return None;
            }
            match event {
                Event::Stop => return None,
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

/// The executable was replaced (an upgrade): the sets are emptied, and the
/// reason is returned so the process exits non-zero and the init system
/// starts the installed build, which refills them from a fresh observation.
fn handoff(
    host: &mut impl SyncHost,
    sleep: &mut impl FnMut(Duration),
    reason: String,
) -> Option<String> {
    host.log(&format!(
        "manyfw docker-sync: {reason}; emptying the docker: source sets and exiting so the installed build runs"
    ));
    if let Err(error) = flush_sets(host, "executable replaced", sleep) {
        host.log(&format!("CRITICAL: {error}"));
    }
    Some(reason)
}

/// A stop signal: the sets are emptied before the process exits (the init
/// systems' stop hooks run the same flush again after it is gone).
fn stop(host: &mut impl SyncHost, sleep: &mut impl FnMut(Duration)) {
    host.log("manyfw docker-sync: stop requested, emptying the docker: source sets before exiting");
    if let Err(reason) = flush_sets(host, "stop requested", sleep) {
        host.log(&format!("CRITICAL: {reason}"));
    }
}

/// Logs a step; whether it must be retried. A run of failed steps
/// ([`FAILED_STEPS_BEFORE_EMERGENCY`]) empties the sets through the
/// emergency flush.
fn report(host: &mut impl SyncHost, step: Step, failed_steps: &mut usize) -> bool {
    match step {
        Step::Synced { .. } => {
            *failed_steps = 0;
            false
        }
        Step::Busy => true,
        Step::Failed(reason) => {
            host.log(&format!("docker-sync step failed: {reason}"));
            *failed_steps += 1;
            if *failed_steps >= FAILED_STEPS_BEFORE_EMERGENCY {
                emergency(host, *failed_steps, &reason);
            }
            true
        }
    }
}

/// The emergency flush after a run of failed steps: one attempt, logged.
fn emergency(host: &mut impl SyncHost, failed_steps: usize, reason: &str) {
    match emergency_flush_once(host) {
        Flushed::Done(deleted) if deleted > 0 => host.log(&format!(
            "CRITICAL: {failed_steps} consecutive docker-sync steps failed ({reason}); emptied the docker: source sets without the ownership check"
        )),
        Flushed::Done(_) | Flushed::Busy => {}
        Flushed::NoLock(error) | Flushed::Failed(error) | Flushed::Refused(error) => host.log(&format!(
            "CRITICAL: {failed_steps} consecutive docker-sync steps failed ({reason}) and the emergency flush failed too: {error}"
        )),
    }
}

/// Flushes every set, retrying while the lock is held (a pending
/// transaction's own steps are short), at most a bounded number of times;
/// after [`FAILED_STEPS_BEFORE_EMERGENCY`] failed attempts through the
/// emergency flush instead. A stop request ends it (the stop flush follows).
fn flush_until_done(host: &mut impl SyncHost, reason: &str, sleep: &mut impl FnMut(Duration)) {
    let mut failed_steps = 0;
    for _ in 0..30 {
        if host.stop_requested() {
            return;
        }
        match sync_once(host, Some(reason), &mut Refresh::default()) {
            Step::Synced { .. } => return,
            step => {
                let failed = matches!(step, Step::Failed(_));
                report(host, step, &mut failed_steps);
                if failed
                    && failed_steps >= FAILED_STEPS_BEFORE_EMERGENCY
                    && matches!(emergency_flush_once(host), Flushed::Done(_))
                {
                    return;
                }
                sleep(BUSY_RETRY);
            }
        }
    }
    host.log(&format!(
        "CRITICAL: could not flush the docker: source sets ({reason}); retrying after reconnecting"
    ));
}

/// The (device, inode) of a file, following links.
fn file_identity(path: &std::path::Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).map(|metadata| (metadata.dev(), metadata.ino()))
}

/// Whether the executable a process runs is still the installed file: its
/// `/proc/self/exe` link target (the path it was started from, with
/// ` (deleted)` appended by the kernel once the file was unlinked), the
/// identity of the image it runs, and the identity of whatever the path is
/// now. An in-place `install` writes a new file and renames it over the path
/// (the old inode is unlinked), so either signal shows it. The recovery
/// worker's executable check is the model; this one only decides whether to
/// stop, never whether to trust.
pub(crate) fn executable_replacement(
    link_target: &std::path::Path,
    running: std::io::Result<(u64, u64)>,
    installed: std::io::Result<(u64, u64)>,
) -> Option<String> {
    let target = link_target.to_string_lossy();
    if let Some(path) = target.strip_suffix(" (deleted)") {
        return Some(format!(
            "the executable this process runs ({path}) was replaced or removed"
        ));
    }
    match (running, installed) {
        (Ok(running), Ok(installed)) if running == installed => None,
        (Ok(_), Ok(_)) => Some(format!(
            "the installed executable {target} is not the one this process runs (it was replaced)"
        )),
        (_, Err(error)) => Some(format!(
            "the installed executable {target} cannot be read ({error})"
        )),
        (Err(error), _) => Some(format!(
            "the executable this process runs cannot be identified ({error})"
        )),
    }
}

/// [`executable_replacement`] for this process.
fn this_executable_replaced() -> Option<String> {
    let link = std::fs::read_link("/proc/self/exe").ok()?;
    executable_replacement(
        &link,
        file_identity(std::path::Path::new("/proc/self/exe")),
        file_identity(&link),
    )
}

/// Set by SIGTERM and SIGINT: the watcher empties the sets and exits.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_signal: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Handles SIGTERM and SIGINT by recording them (nothing else happens in the
/// handler); no `SA_RESTART`, so a blocking wait ends early.
fn install_stop_handlers() {
    // SAFETY: the handler only stores an atomic; the sigaction struct is
    // zeroed and then fully initialised for the fields used.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        for signal in [libc::SIGTERM, libc::SIGINT] {
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

/// A sleep that ends early when a stop is requested.
fn interruptible_sleep(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !STOP.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

/// The live host: Docker, links, the store's transaction lock, nft.
struct LiveHost {
    store: FileStore,
}

impl LiveHost {
    fn new() -> Self {
        Self {
            store: FileStore::new(std::path::Path::new(STORE).join("transactions")),
        }
    }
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
    fn raw_listing(&mut self) -> TxResult<Option<Value>> {
        NftBackend.raw_table_listing()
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
    fn stop_requested(&mut self) -> bool {
        STOP.load(Ordering::SeqCst)
    }
    fn executable_replaced(&mut self) -> Option<String> {
        this_executable_replaced()
    }
    fn monotonic(&mut self) -> Duration {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed()
    }
}

struct LiveEvents(crate::docker_engine::DockerEvents);

impl EventStream for LiveEvents {
    /// Waits in slices of at most [`STOP_POLL`], so a stop signal is seen
    /// within a second whatever `timeout` is.
    fn next(&mut self, timeout: Duration) -> Event {
        let deadline = Instant::now() + timeout;
        loop {
            if STOP.load(Ordering::SeqCst) {
                return Event::Idle;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.0.next(remaining.min(STOP_POLL)) {
                crate::docker_engine::DockerActivity::Idle if remaining > STOP_POLL => {}
                crate::docker_engine::DockerActivity::Data => return Event::Activity,
                crate::docker_engine::DockerActivity::Idle => return Event::Idle,
                crate::docker_engine::DockerActivity::Ended(reason) => {
                    return Event::Broken(reason);
                }
            }
        }
    }
}

/// Runs `checks` (the environment gates of a writer: root, the marked KVM
/// guest, trusted recovery storage), and only when they pass does anything
/// else happen. A failed check is final: no lock is created or taken and no
/// batch is submitted (the kernel-enforced element timeout, not a writer
/// that failed its own gates, bounds what a stale element admits).
fn gated<T>(checks: impl FnOnce() -> TxResult<()>, writer: impl FnOnce() -> T) -> TxResult<T> {
    checks()?;
    Ok(writer())
}

/// The gates of `--watch`: root in the marked KVM guest with a working nft,
/// then the recovery storage created and secured.
fn watch_checks() -> TxResult<()> {
    NftBackend::require_guest()?;
    NftBackend::prepare_recovery_storage()
}

/// The gates of `--flush`: the same environment as `--watch`, and a recovery
/// store that already exists and is trusted (root-owned, mode 0700), checked
/// without creating or changing anything.
fn flush_checks() -> TxResult<()> {
    NftBackend::require_guest()?;
    NftBackend::verify_recovery_storage()
}

/// `manyfw docker-sync --watch`: root in the enforcement environment (the
/// marked KVM guest until #65 stage 8), with a working nft; then follows
/// Docker until stopped. SIGTERM and SIGINT empty the sets before exit. A
/// start that fails its gates exits without touching anything.
pub(crate) fn run_watch() -> TxResult<()> {
    gated(watch_checks, || {
        install_stop_handlers();
        let mut host = LiveHost::new();
        host.log("manyfw docker-sync: following Docker's events; the docker: source sets are flushed whenever Docker cannot be followed");
        watch(
            &mut host,
            || match crate::docker_engine::subscribe_docker_events() {
                Ok(events) => Subscription::Stream(Box::new(LiveEvents(events))),
                Err(reason) => Subscription::Unreachable(reason),
            },
            interruptible_sleep,
        )
    })?
    .map_or(Ok(()), |reason| Err(backend_error(&reason)))
}

/// `manyfw docker-sync --flush`: the one-shot the init systems run after
/// the service stopped or crashed (systemd `ExecStopPost=`, OpenRC
/// `stop_post`), best effort: the sets' element timeout is what bounds a
/// stale element if this cannot run. It passes the same environment gates as
/// `--watch` and finds the recovery store trusted before it takes the lock,
/// then deletes the plain-address elements of the owned `docker_src_*` sets
/// of `inet manyfw`, under the transaction lock, only after the table, the
/// set declarations, and the rules that reference them have been proved
/// ManyFW's ([`owned_flush_targets`]); anything ambiguous submits nothing and
/// exits non-zero.
pub(crate) fn run_flush() -> TxResult<()> {
    gated(flush_checks, || {
        let mut host = LiveHost::new();
        flush_sets(&mut host, "docker-sync --flush", &mut std::thread::sleep)
            .map_err(|reason| backend_error(&reason))
    })?
}

#[cfg(test)]
pub(crate) mod tests;
