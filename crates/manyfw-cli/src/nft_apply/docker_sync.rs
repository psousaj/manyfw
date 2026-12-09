//! `manyfw docker-sync --watch` (ADR-0007 4.6, #65 stage 5).
//!
//! Keeps the elements of ManyFW's owned `docker:` source set pairs
//! (`docker_src_<digest>_v4_a`/`_v4_b`, `_v6_a`/`_v6_b` in `inet manyfw`)
//! covering the addresses of the identities' running containers on the
//! planned networks, inside the planned subnets. It follows Docker's event
//! stream and looks again on every event and every [`STEP_INTERVAL`].
//!
//! **It only ever creates** (owner decision, 2026-12-09, tightened the same
//! day). The one command it may submit is `create element` (an add with
//! `NLM_F_EXCL`) with an explicit timeout, on an owned `docker_src_*` set the
//! live, verified owned table declares ([`validate_sync_document`]); no
//! `add`, no `delete`, no `flush`, no other object, on any path: no flush on a
//! stop signal, on a reconnect, on repeated failure or on drift, and no
//! `--flush` mode. A plain `add` of an element the set already holds is a
//! no-op before Linux 6.12 but updates its expiry from 6.12 (earlier or
//! later: nf_tables commit 4201f3938914), so it could shorten a foreign
//! element; a `create` of one fails with `EEXIST` on every kernel and the
//! batch, which is atomic, applies nothing. So nothing docker-sync does can
//! remove or shorten an element of a table that is not ManyFW's after all.
//! What it stops justifying simply expires: every element is created with a
//! timeout of at most the sets' fixed 30 seconds ([`lease_timeout`], anchored
//! to the observation it came from), and the kernel removes it when it runs
//! out.
//!
//! **Renewal is a create in the other set of the pair.** An address present
//! in neither set is created in one; present in exactly one with at most
//! [`RENEW_THRESHOLD`] seconds left, created in the other (where the listing
//! shows it absent); present in both, left alone ([`renewal_adds`]). It never
//! creates in a set whose listing holds the address, and an element that
//! expired but is not yet collected is no obstacle: the kernel's hash backend
//! treats an expired element as absent when it inserts (`nft_rhash_cmp`
//! rejects it), and `nft` does not list it. A batch the kernel refuses (an
//! address that appeared since the listing) is re-listed and tried once more
//! in the same step, never turned into an `add`.
//!
//! Elements come from a plan the live table verifies against (elements
//! aside), recorded under this build's recovery semantics; without one, or
//! when Docker cannot be observed, a planned bridge disappears, a planned
//! network is recreated, or a namespace is shared, the affected addresses are
//! simply not renewed. Each step reads the live table, decides, and submits
//! under the transaction lock, so it never interleaves with a transaction's
//! checkpoint, apply, or rollback; when the lock is held it retries shortly
//! instead (a step is short, and the lock is never waited for). Rollback and
//! verification exclude the elements, so a sync never makes the owned table
//! look changed.

use super::{
    LiveLinks, NFT_BATCH_FAILED, NftBackend, OWNERSHIP_DOMAIN, STORE, TABLE, TxResult,
    backend_error, discover_live_docker, record_has_current_recovery_semantics,
    verify_owned_table_json,
};
use manyfw_core::backend::{AddressFamily, DockerSourceSet, SetElements, SetSlot};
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
/// A step at least this often, events or not: well inside the renewal
/// threshold, which is well inside the element timeout.
pub(crate) const STEP_INTERVAL: Duration =
    Duration::from_secs(manyfw_core::backend::DOCKER_SOURCE_STEP_SECS);
/// An address held by one set only is added to the other when this many
/// seconds or fewer remain.
pub(crate) const RENEW_THRESHOLD: u32 = manyfw_core::backend::DOCKER_SOURCE_RENEW_THRESHOLD_SECS;
/// Retry after the transaction lock was held by someone else, or a step
/// failed.
pub(crate) const BUSY_RETRY: Duration = Duration::from_secs(1);
/// Wait before reconnecting to an unreachable Docker.
pub(crate) const RECONNECT_BACKOFF: Duration = Duration::from_secs(5);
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

/// The address and the remaining seconds one element of a listed owned set
/// holds, as nft lists it (`expires`; `None` when none is listed, which a
/// renewal reads as due). `None` for anything that is not an address of the
/// family.
fn element_state(element: &Value, family: AddressFamily) -> Option<(IpAddr, Option<u32>)> {
    let address = element_address(element, family)?;
    let expires = element
        .get("elem")
        .and_then(|elem| elem.get("expires"))
        .and_then(Value::as_u64)
        .map(|seconds| u32::try_from(seconds).unwrap_or(u32::MAX));
    Some((address, expires))
}

/// The addresses of one set of a pair, each with its remaining seconds.
pub(crate) type SetState = BTreeMap<IpAddr, Option<u32>>;

/// One owned pair as listed: its family and what each of its two sets holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LivePair {
    pub(crate) family: AddressFamily,
    pub(crate) a: SetState,
    pub(crate) b: SetState,
}

/// The owned `docker:` source set pairs a verified owned-table listing
/// declares, by the pair's base name (the plan's set name). A set whose
/// elements are not plain addresses of its family is refused (it is not a
/// set docker-sync wrote), and so is a pair that lacks one of its two sets.
pub(crate) fn source_pairs(listing: &Value) -> TxResult<BTreeMap<String, LivePair>> {
    let mut pairs: BTreeMap<String, (AddressFamily, [Option<SetState>; 2])> = BTreeMap::new();
    for set in listing["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("ManyFW JSON lacks nftables objects"))?
        .iter()
        .filter_map(|object| object.get("set"))
    {
        let name = set["name"].as_str().unwrap_or_default();
        let (base, slot) = manyfw_core::backend::docker_source_split_name(name)
            .filter(|_| set["family"] == "inet" && set["table"] == TABLE)
            .ok_or_else(|| {
                backend_error("the owned table declares a set that is not a docker: source set")
            })?;
        let family = manyfw_core::backend::docker_source_base_family(base)
            .expect("a split name has a base of a family");
        let mut elements = SetState::new();
        for element in set["elem"].as_array().into_iter().flatten() {
            let (address, expires) = element_state(element, family).ok_or_else(|| {
                backend_error(&format!(
                    "set {name} holds an element that is not an address of its family"
                ))
            })?;
            elements.insert(address, expires);
        }
        let entry = pairs
            .entry(base.to_owned())
            .or_insert((family, [None, None]));
        let place = &mut entry.1[usize::from(slot == SetSlot::B)];
        if place.replace(elements).is_some() {
            return Err(backend_error(&format!("set {name} is declared twice")));
        }
    }
    pairs
        .into_iter()
        .map(|(base, (family, [a, b]))| match (a, b) {
            (Some(a), Some(b)) => Ok((base, LivePair { family, a, b })),
            _ => Err(backend_error(&format!(
                "the pair {base} does not have both of its sets"
            ))),
        })
        .collect()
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

/// Every owned set reference in `value` (a string `@docker_src_…`).
fn owned_set_mentions(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) => {
            let owned = text
                .strip_prefix('@')
                .filter(|name| name.starts_with(manyfw_core::backend::DOCKER_SOURCE_SET_PREFIX));
            if let Some(name) = owned {
                found.push(name.to_owned());
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| owned_set_mentions(item, found)),
        Value::Object(fields) => fields
            .values()
            .for_each(|item| owned_set_mentions(item, found)),
        _ => {}
    }
}

/// `value` with every reference to a set of the pair `base` replaced by
/// `@base`, so the rules of the two sets can be compared.
fn normalised_reference(value: &Value, base: &str) -> Value {
    match value {
        Value::String(text) => {
            let matches = SetSlot::BOTH.iter().any(|slot| {
                *text
                    == format!(
                        "@{}",
                        manyfw_core::backend::docker_source_slot_name(base, *slot)
                    )
            });
            if matches {
                Value::String(format!("@{base}"))
            } else {
                value.clone()
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| normalised_reference(item, base))
                .collect(),
        ),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, item)| (key.clone(), normalised_reference(item, base)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The reference validator every write of docker-sync (and the checkpoint
/// grammar) goes through, on a listing of `inet manyfw`: whether the owned
/// sets it holds are ManyFW's to add to. Nothing is submitted when it
/// refuses (`Err`, with the reason). A listing with no `docker_src_*` set has
/// nothing to add to (`Ok`), whatever else it holds; the rest of the table is
/// verified separately.
///
/// - exactly one table object, `inet manyfw`, carrying ManyFW's ownership
///   marker;
/// - each set named like an owned one is declared with the owned shape
///   ([`owned_set_shape`]), once, and its pair is complete (both `_a` and
///   `_b` declared);
/// - each such set is referenced by at least one rule, and only by ManyFW's
///   own INPUT/FORWARD accepts (`manyfw-rule-v1-` comment, accept verdict),
///   each mentioning exactly one owned set, exactly once, as a positive
///   same-family source-address lookup (`ip saddr @set`, never negated,
///   never another field or header, never nested);
/// - the pair is symmetric: every such rule has exactly one twin, identical
///   but for the other set of the pair (same chain, comment and expression).
pub(crate) fn owned_pair_check(listing: &Value) -> Result<(), String> {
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
        return Ok(());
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
            "the inet {TABLE} table does not carry ManyFW's ownership marker: its docker_src_* sets are not ManyFW's to add to"
        ));
    }
    let mut declared = BTreeSet::new();
    for set in objects
        .iter()
        .filter_map(|object| object.get("set"))
        .filter(|set| named_like_owned(set))
    {
        let name = set["name"].as_str().unwrap_or_default();
        let family = manyfw_core::backend::docker_source_set_family(name)
            .filter(|family| owned_set_shape(set, *family))
            .ok_or_else(|| {
                format!(
                    "set {name} is not declared with the owned shape (a pair's `_a`/`_b` set, type, flags timeout)"
                )
            })?;
        if !declared.insert(name.to_owned()) {
            return Err(format!("set {name} is declared twice"));
        }
        let reference = format!("@{name}");
        let mut referenced = false;
        for rule in objects.iter().filter_map(|object| object.get("rule")) {
            if !mentions_set(&rule["expr"], &reference) {
                continue;
            }
            let mut mentions = Vec::new();
            owned_set_mentions(&rule["expr"], &mut mentions);
            let positive_only = mentions.len() == 1
                && mention_count(&rule["expr"], &reference) == 1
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
                    "set {name} is referenced by a rule that is not one of ManyFW's own INPUT/FORWARD accepts matching exactly one owned set only as a positive source address (`saddr @set`)"
                ));
            }
            referenced = true;
        }
        if !referenced {
            return Err(format!("set {name} is referenced by no ManyFW rule"));
        }
    }
    pair_symmetry(objects, &declared)
}

/// The pair rules: every declared set has its twin declared, and every rule
/// referencing a set has exactly one twin referencing the other set of the
/// pair (chain, comment and everything else equal).
pub(crate) fn pair_symmetry(objects: &[Value], declared: &BTreeSet<String>) -> Result<(), String> {
    for name in declared {
        let (base, slot) = manyfw_core::backend::docker_source_split_name(name)
            .ok_or_else(|| format!("set {name} is not an owned set"))?;
        let twin = manyfw_core::backend::docker_source_slot_name(base, slot.other());
        if !declared.contains(&twin) {
            return Err(format!("set {name} is declared without its twin {twin}"));
        }
    }
    // Per twin group, where each set's rule is in the listing.
    let mut groups: BTreeMap<String, [Vec<usize>; 2]> = BTreeMap::new();
    for (position, rule) in objects
        .iter()
        .enumerate()
        .filter_map(|(position, object)| object.get("rule").map(|rule| (position, rule)))
    {
        let mut mentions = Vec::new();
        owned_set_mentions(&rule["expr"], &mut mentions);
        let [name] = mentions.as_slice() else {
            if mentions.is_empty() {
                continue;
            }
            return Err("a rule references more than one owned set".to_owned());
        };
        let (base, slot) = manyfw_core::backend::docker_source_split_name(name)
            .ok_or_else(|| format!("a rule references {name}, which is not an owned set"))?;
        // The members of an interface-name set are listed in nft's order,
        // which carries no meaning: the twins are compared with them sorted
        // (as every canonical form holds them).
        let mut expr = normalised_reference(&rule["expr"], base);
        for statement in expr.as_array_mut().into_iter().flatten() {
            if let Some(matcher) = statement.get_mut("match") {
                super::sort_interface_set_members(matcher);
            }
        }
        let key = format!("{}|{}|{}|{expr}", rule["chain"], rule["comment"], base);
        groups.entry(key).or_default()[usize::from(slot == SetSlot::B)].push(position);
    }
    for (key, [a, b]) in groups {
        let label = key.split('|').take(2).collect::<Vec<_>>().join(" ");
        if a.len() != 1 || b.len() != 1 {
            return Err(format!(
                "a rule matching a source set pair is not emitted exactly once per set ({} for _a, {} for _b): {label}",
                a.len(),
                b.len()
            ));
        }
        // As emitted: the `_a` rule, then its `_b` twin directly after it (the
        // layout verification compares every chain in order, so an Apply
        // never produces anything else, and a checkpoint is held to it too).
        if b[0] != a[0] + 1 {
            return Err(format!(
                "the twins of a rule matching a source set pair are not adjacent, `_a` first: {label}"
            ));
        }
    }
    Ok(())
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
pub(crate) const MAX_OBSERVATION_AGE: Duration =
    Duration::from_secs(manyfw_core::backend::DOCKER_SOURCE_MAX_OBSERVATION_AGE_SECS as u64);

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

/// The elements docker-sync creates this step, by set name: each desired
/// address absent from both sets of its pair goes into one (`_a`); one held
/// by exactly one set with at most [`RENEW_THRESHOLD`] seconds left (or no
/// expiry listed) goes into the other; one held by both is left alone. An
/// address is never created in a set the listing shows it in (the kernel
/// would refuse the whole batch with `EEXIST`), and nothing is ever deleted: an address no longer desired is
/// not renewed and expires. `lease` of `None` (an observation too old to
/// lease from) adds nothing.
pub(crate) fn renewal_adds(
    pairs: &BTreeMap<String, LivePair>,
    desired: &BTreeMap<String, BTreeSet<IpAddr>>,
    lease: Option<u32>,
) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let mut adds: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    if lease.is_none() {
        return adds;
    }
    for (base, pair) in pairs {
        for address in desired.get(base).into_iter().flatten() {
            let into = match (pair.a.get(address), pair.b.get(address)) {
                (None, None) => Some(SetSlot::A),
                (Some(left), None) => left
                    .is_none_or(|left| left <= RENEW_THRESHOLD)
                    .then_some(SetSlot::B),
                (None, Some(left)) => left
                    .is_none_or(|left| left <= RENEW_THRESHOLD)
                    .then_some(SetSlot::A),
                (Some(_), Some(_)) => None,
            };
            if let Some(slot) = into {
                adds.entry(manyfw_core::backend::docker_source_slot_name(base, slot))
                    .or_default()
                    .insert(*address);
            }
        }
    }
    adds
}

/// The one atomic batch of this step: a `create element` per set that gains
/// addresses, each with `lease` as its timeout ([`lease_timeout`]). `None`
/// when there is nothing to create. Only ever `create` (an add that fails
/// with `EEXIST` rather than touching an element that exists): there is no
/// `add`, no delete and no flush in a batch docker-sync submits
/// ([`validate_sync_document`] refuses one).
pub(crate) fn sync_document(
    adds: &BTreeMap<String, BTreeSet<IpAddr>>,
    families: &BTreeMap<String, AddressFamily>,
    lease: Option<u32>,
) -> TxResult<Option<String>> {
    let Some(lease) = lease else {
        return Ok(None);
    };
    let mut commands = Vec::new();
    for (name, gain) in adds {
        if gain.is_empty() {
            continue;
        }
        let mut element = set_reference(name);
        element["elem"] = json!(
            gain.iter()
                .map(|address| timed_element(address, lease))
                .collect::<Vec<_>>()
        );
        commands.push(json!({"create": {"element": element}}));
    }
    if commands.is_empty() {
        return Ok(None);
    }
    let document = serde_json::to_string(&json!({"nftables":commands}))
        .map_err(|error| backend_error(&format!("cannot serialize nftables JSON: {error}")))?;
    validate_sync_document(&document, families)?;
    Ok(Some(document))
}

/// The guard on everything docker-sync submits: only `create element` commands,
/// each on an owned `docker:` source set of `inet manyfw` that the live table
/// declares (`families`: its set names and their address families), of
/// `{"elem":{"val":address,"timeout":<1 to the fixed element timeout>}}`
/// elements of the set's family. Anything else (an `add`, which would update
/// the expiry of an element that exists on Linux 6.12 and later; a delete, a
/// flush, a set or rule declaration, another table, another timeout, a plain
/// element without one) refuses before nft runs.
pub(crate) fn validate_sync_document(
    document: &str,
    families: &BTreeMap<String, AddressFamily>,
) -> TxResult<()> {
    let refused = || {
        backend_error(
            "a docker-sync batch may only create timed elements in owned docker: source sets",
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
        if verb != "create" {
            return Err(refused());
        }
        let target = object
            .as_object()
            .filter(|fields| fields.len() == 1)
            .and_then(|fields| fields.get("element"))
            .ok_or_else(refused)?;
        let name = target["name"].as_str().ok_or_else(refused)?;
        let family = families
            .get(name)
            .copied()
            .filter(|_| {
                target["family"] == "inet"
                    && target["table"] == TABLE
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
        // `{"elem":{"val":address,"timeout":N}}`, exactly.
        let valid = |element: &Value| -> bool {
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
        };
        if !elements.iter().all(valid) {
            return Err(refused());
        }
    }
    Ok(())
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
/// namespace's links (or why they are unavailable).
pub(crate) type Observation = (manyfw_core::docker::DockerDiscoveryResult, LiveLinks);

/// The addresses each live pair should hold, by the pair's base name, with
/// notes for the log: the planned definition of a pair (from the plan the
/// live table verifies against) and the observation decide; any doubt makes
/// the pair's desired set empty, which renews nothing (it deletes nothing:
/// what the pair holds expires on its own).
pub(crate) fn desired_elements(
    pairs: &BTreeMap<String, LivePair>,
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
    let (docker, links) = observation;
    for name in pairs.keys() {
        let elements = match (definitions.get(name), links) {
            (None, _) => {
                notes.push(format!(
                    "not renewing {name}: no transaction of this build's recovery semantics planned the live ManyFW table"
                ));
                BTreeSet::new()
            }
            (Some(_), Err(reason)) => {
                notes.push(format!(
                    "not renewing {name}: this namespace's links cannot be read: {reason}"
                ));
                BTreeSet::new()
            }
            (Some(set), Ok((interfaces, addresses))) => {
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
                    SetElements::Withhold { reason } => {
                        notes.push(format!("not renewing {name}: {reason}"));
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
    /// Whether SIGTERM or SIGINT arrived.
    fn stop_requested(&mut self) -> bool {
        false
    }
    /// Why this process should no longer run: the executable it runs is no
    /// longer the installed one (replaced by an upgrade, or removed). The
    /// watcher then exits so the init system starts the installed build: an
    /// old watcher must not keep writing leases under the semantics of a
    /// build that was replaced (a recovery-semantics handoff).
    fn executable_replaced(&mut self) -> Option<String> {
        None
    }
    /// A monotonic reading (time since an arbitrary start): when the
    /// observation began. A fake drives the tests.
    fn monotonic(&mut self) -> Duration;
    fn records(&mut self) -> TxResult<Vec<TransactionRecord>>;
    /// Submits a validated batch, under the lock.
    fn submit(&mut self, document: &str) -> TxResult<()>;
    fn log(&mut self, message: &str);
}

/// The result of one synchronisation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// The pairs hold what they should (`written`: a batch was submitted).
    Synced { written: bool },
    /// The transaction lock was held; nothing was read or written.
    Busy,
    /// The step failed; nothing is known to be written.
    Failed(String),
}

/// One step: observe Docker (outside the lock: the daemon may be slow), then
/// under the transaction lock read the live owned table, decide, and submit.
/// The lock is taken without waiting. The step returns `Step::Synced` with
/// the observation's start, which the watcher schedules the next step from.
pub(crate) fn sync_once(host: &mut impl SyncHost) -> Step {
    // The observation's clock starts here: it is what every lease is
    // anchored to, however long the collection and the wait for the lock
    // take.
    let observed_at = host.monotonic();
    let observation: Observation = (host.docker(), host.links());
    match host.lock() {
        Ok(()) => {}
        Err(TransactionError::Busy) => return Step::Busy,
        Err(error) => return Step::Failed(format!("cannot take the transaction lock: {error}")),
    }
    let result = sync_locked(host, &observation, observed_at);
    host.unlock();
    match result {
        Ok(written) => Step::Synced { written },
        Err(TransactionError::Backend(message)) if message.starts_with("REFUSED: ") => {
            Step::Failed(message["REFUSED: ".len()..].to_owned())
        }
        Err(error) => Step::Failed(error.to_string()),
    }
}

/// One locked step: whether a batch was written. A batch the kernel refuses
/// (a `create` of an element that exists: an address appeared since the
/// listing, or a foreign table replaced ManyFW's in the interval; `nft`'s own
/// error is not captured, so any refusal is treated alike) is re-listed and
/// tried once more, from the same observation (its age counts), and then fails
/// the step. Never an `add`, never a delete.
fn sync_locked(
    host: &mut impl SyncHost,
    observation: &Observation,
    observed_at: Duration,
) -> TxResult<bool> {
    match sync_pass(host, observation, observed_at) {
        Err(error)
            if matches!(error, TransactionError::Backend(_)) && submission_refused(&error) =>
        {
            host.log(&format!(
                "the kernel refused the batch ({error}); listing again and trying once more"
            ));
            sync_pass(host, observation, observed_at)
        }
        other => other,
    }
}

/// Whether `error` is `nft` refusing a submitted batch (not a refused guard or
/// an unreadable listing, which a second pass would repeat for nothing).
fn submission_refused(error: &TransactionError) -> bool {
    matches!(error, TransactionError::Backend(message) if message == NFT_BATCH_FAILED)
}

/// One listing, decision and submission.
fn sync_pass(
    host: &mut impl SyncHost,
    observation: &Observation,
    observed_at: Duration,
) -> TxResult<bool> {
    let Some(listing) = host.owned_listing()? else {
        return Ok(false);
    };
    verify_owned_table_json(&listing)?;
    let pairs = source_pairs(&listing)?;
    if pairs.is_empty() {
        return Ok(false);
    }
    // The one reference validator, before anything is written: the general
    // ownership check accepts shapes (a ManyFW drop that references a set)
    // whose elements must never be added to. Refused: nothing is submitted,
    // whatever the desired state.
    if let Err(reason) = owned_pair_check(&listing) {
        return Err(TransactionError::Backend(format!("REFUSED: {reason}")));
    }
    // Records that cannot be read plan nothing: nothing is renewed.
    let records = host.records().unwrap_or_else(|error| {
        host.log(&format!(
            "cannot read the transaction records ({error}): nothing is renewed"
        ));
        Vec::new()
    });
    let plan = applied_plan(&records, &listing);
    let (desired, notes) = desired_elements(&pairs, plan.as_ref(), observation);
    for note in &notes {
        host.log(note);
    }
    // Leases are anchored to the observation: from one older than the bound
    // nothing is added (a container that went away while it was collected is
    // never admitted again), and each element's timeout is the fixed one less
    // the observation's age. The age is read here, as late as userspace can
    // (after the listing, the verification, the validator, the record scan,
    // and the decision, immediately before the batch is built and handed to
    // nft), not when the lock was taken: those steps take time too. What is
    // left unbounded is the kernel's commit instant after nft has the batch;
    // the whole-second rounding up of the age is the only slack against it.
    let age = host.monotonic().saturating_sub(observed_at);
    let lease = lease_timeout(age);
    if lease.is_none() && desired.values().any(|elements| !elements.is_empty()) {
        host.log(&format!(
            "the Docker observation is {} s old: adding nothing from it",
            age.as_secs()
        ));
    }
    let adds = renewal_adds(&pairs, &desired, lease);
    let families = pairs
        .iter()
        .flat_map(|(base, pair)| {
            SetSlot::BOTH.map(|slot| {
                (
                    manyfw_core::backend::docker_source_slot_name(base, slot),
                    pair.family,
                )
            })
        })
        .collect::<BTreeMap<_, _>>();
    let Some(document) = sync_document(&adds, &families, lease)? else {
        return Ok(false);
    };
    host.submit(&document)?;
    // What was submitted, not what was wanted: the lines are read back from
    // the batch itself.
    for line in describe_submission(&document) {
        host.log(&line);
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

/// Follows Docker: subscribe first, then look at the pairs (so no event
/// between the two is missed), then on every event and at least every
/// [`STEP_INTERVAL`] after the previous observation began. When Docker cannot
/// be reached or the stream breaks, nothing is renewed (and nothing deleted:
/// what the pairs hold expires within the element timeout) until it can be
/// followed again. A step that found the lock held, or failed, is retried
/// after [`BUSY_RETRY`]. A stop request (SIGTERM, SIGINT) returns without
/// touching anything. A replaced executable returns its reason.
pub(crate) fn watch(
    host: &mut impl SyncHost,
    mut subscribe: impl FnMut() -> Subscription,
    mut sleep: impl FnMut(Duration),
) -> Option<String> {
    loop {
        if let Some(reason) = host.executable_replaced() {
            return handoff(host, reason);
        }
        if host.stop_requested() {
            stop(host);
            return None;
        }
        let mut stream = match subscribe() {
            Subscription::Stop => return None,
            Subscription::Unreachable(reason) => {
                host.log(&format!(
                    "Docker is unreachable ({reason}): nothing is renewed, so the docker: source sets expire within the element timeout"
                ));
                sleep(RECONNECT_BACKOFF);
                continue;
            }
            Subscription::Stream(stream) => stream,
        };
        let mut pending = true;
        let mut last_observation = None;
        loop {
            if let Some(reason) = host.executable_replaced() {
                return handoff(host, reason);
            }
            if host.stop_requested() {
                stop(host);
                return None;
            }
            if pending {
                let started = host.monotonic();
                let step = sync_once(host);
                pending = report(host, step);
                if !pending {
                    last_observation = Some(started);
                }
            }
            let wait = if pending {
                BUSY_RETRY
            } else {
                last_observation.map_or(STEP_INTERVAL, |started| {
                    STEP_INTERVAL
                        .saturating_sub(host.monotonic().saturating_sub(started))
                        .max(Duration::from_millis(100))
                })
            };
            let event = stream.next(wait);
            if host.stop_requested() {
                stop(host);
                return None;
            }
            match event {
                Event::Stop => return None,
                Event::Activity | Event::Idle => pending = true,
                Event::Broken(reason) => {
                    host.log(&format!(
                        "the Docker event stream broke ({reason}): nothing is renewed until it is followed again"
                    ));
                    sleep(RECONNECT_BACKOFF);
                    break;
                }
            }
        }
    }
}

/// The executable was replaced (an upgrade): the watcher returns the reason
/// so the process exits non-zero and the init system starts the installed
/// build. Nothing is deleted: the old build's elements expire on their own,
/// and the new build renews what it justifies.
fn handoff(host: &mut impl SyncHost, reason: String) -> Option<String> {
    host.log(&format!(
        "manyfw docker-sync: {reason}; exiting so the installed build runs (the elements already added expire on their own)"
    ));
    Some(reason)
}

/// A stop signal: the watcher returns; the elements already added expire on
/// their own within the element timeout.
fn stop(host: &mut impl SyncHost) {
    host.log("manyfw docker-sync: stop requested; the docker: source sets expire within the element timeout");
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

/// `manyfw docker-sync --watch`: root in the enforcement environment (the
/// marked KVM guest until #65 stage 8), with a working nft; then follows
/// Docker until stopped. A start that fails its gates exits without touching
/// anything; a stop signal exits without touching anything either (what the
/// sets hold expires on its own).
pub(crate) fn run_watch() -> TxResult<()> {
    gated(watch_checks, || {
        install_stop_handlers();
        let mut host = LiveHost::new();
        host.log("manyfw docker-sync: following Docker's events; it only adds timed elements to the docker: source sets, and what it stops justifying expires");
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

#[cfg(test)]
pub(crate) mod tests;
