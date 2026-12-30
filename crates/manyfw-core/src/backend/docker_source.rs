//! Schema v2 `docker:` sources (ADR-0007 4.6, #65 stage 5).
//!
//! A `docker:` identity used as a source is matched by an owned PAIR of
//! nftables sets per address family in `inet manyfw`
//! (`docker_src_<digest>_v4_a`/`_v4_b`, `_v6_a`/`_v6_b`; the plan's set name
//! is the pair's base, `docker_src_<digest>_v4`) and by the bridges of the
//! planned Docker networks (`iifname`). The rule is emitted twice, identical
//! but for the set (`saddr @…_a` / `saddr @…_b`), and also matches the
//! planned networks' subnets (`saddr`), so the pair can only narrow what the
//! reviewed plan admits. The declarations are owned state; the elements are
//! volatile, maintained by `manyfw docker-sync`, which only ever ADDS
//! addresses of the identity's running containers on the planned networks
//! and inside their subnets, with a timeout, and never deletes one: it
//! renews an address by adding it to the other set of the pair, and an
//! address it stops justifying is simply left to expire (owner decision,
//! 2026-12-09: no deletion path exists, so none can touch a foreign
//! element).
//!
//! A planned network is bound to its bridge's name and ifindex. Within the
//! boot the plan was applied in, the ifindex is authoritative: a link
//! replaced under the same name has another one. A reboot gives every link a
//! new ifindex, so in a later boot it proves nothing and the network's
//! identity is proven again from the rest of what the plan bound
//! ([`prove_docker_source_link`], [`SourceLinks`]; #68). The set keeps its
//! planned name, which is what the restored rules match.
//!
//! Everything here is pure: the planner, Apply's revalidation,
//! `forward-check`, `status`, and docker-sync share these decisions.

use super::{AddressFamily, BridgeLink, correlate_container_bridges};
use crate::docker;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;

/// Every owned `docker:` source set's name starts with this.
pub const DOCKER_SOURCE_SET_PREFIX: &str = "docker_src_";

/// The kernel-enforced lifetime of every element of an owned `docker:` source
/// set (`flags timeout`, #65 stage-5 audit): an element nobody renews
/// expires on its own, whatever happened to docker-sync or its stop hooks.
pub const DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS: u32 = 30;

/// docker-sync looks at the sets at least this often (seconds), events or
/// not (its step period; a Docker event brings a step sooner).
pub const DOCKER_SOURCE_STEP_SECS: u64 = 5;

/// The oldest a Docker observation may be when its addresses are submitted
/// (seconds): an older one (a slow inspection, a lock waited for) is no basis
/// to add anything, so a container that went away while it was collected is
/// never admitted again. Together with [`DOCKER_SOURCE_RENEW_THRESHOLD_SECS`]
/// it is what makes a healthy watcher gap-free: the shortest lease is
/// `timeout - age`, and both of the pair's renewal windows are at least half
/// of it.
pub const DOCKER_SOURCE_MAX_OBSERVATION_AGE_SECS: u32 = 5;

/// An address present in exactly one set of its pair is created in the other
/// (`create`, so never to a set that holds it) when its remaining time is at
/// most this (seconds). With a lease `L` (at least the element timeout less
/// [`DOCKER_SOURCE_MAX_OBSERVATION_AGE_SECS`]) and a threshold `T`, the step
/// that hands an address from one set to the other must land in a window `T`
/// seconds wide (from `L - T` after the first create to its expiry at `L`), and
/// the step that creates the first set's element again once it has expired in a window of at
/// least `L - T` (until the second set's expiry); both are at least 12
/// seconds wide at `T = 12`, `L >= 25`. A pair is gap-free for any gap
/// between two listings (the observation's collection included) of up to
/// `T` seconds less the whole-second rounding and the commit.
pub const DOCKER_SOURCE_RENEW_THRESHOLD_SECS: u32 = 12;

/// The two sets of an owned pair: renewal alternates between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetSlot {
    A,
    B,
}

impl SetSlot {
    pub const BOTH: [Self; 2] = [Self::A, Self::B];

    /// The name suffix of this slot's set.
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::A => "_a",
            Self::B => "_b",
        }
    }

    /// The other set of the pair.
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// The nft set name of a pair's `slot`: the plan's set name (the base) and
/// the slot's suffix.
pub fn docker_source_slot_name(base: &str, slot: SetSlot) -> String {
    format!("{base}{}", slot.suffix())
}

/// The base and slot of a well-formed owned set name
/// (`docker_src_<16 hex>_v4_a`, `..._v6_b`, ...); `None` for any other.
pub fn docker_source_split_name(name: &str) -> Option<(&str, SetSlot)> {
    let (base, slot) = if let Some(base) = name.strip_suffix("_a") {
        (base, SetSlot::A)
    } else {
        (name.strip_suffix("_b")?, SetSlot::B)
    };
    docker_source_base_family(base).map(|_| (base, slot))
}

/// The owned set of one `docker:` identity used as a source, for one
/// address family, with the networks the plan bound it to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DockerSourceSet {
    /// The pair's base name, `docker_src_<digest>_v4` or `_v6` (see
    /// [`docker_source_set_name`]); the nft sets are its `_a` and `_b`.
    pub name: String,
    /// The identity, `docker:<id>`.
    pub identity: String,
    pub family: AddressFamily,
    /// The planned Docker networks the identity's containers are on, in
    /// name order.
    pub networks: Vec<DockerSourceNetwork>,
}

/// One planned Docker network of a `docker:` source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DockerSourceNetwork {
    /// The Docker network name.
    pub name: String,
    /// Docker's ID of the network at planning: a network recreated under
    /// the same name, subnets, and bridge name has another one. Required of
    /// every new plan and every admission (a set without it is not well
    /// formed), but optional in storage: the records of builds before it
    /// (`chains-v9` history, terminal or not) must stay readable, and the
    /// recovery-semantics fence keeps them from being recovered or synced.
    #[serde(default)]
    pub id: String,
    /// Its bridge, as correlated with its link at planning (name and
    /// ifindex): a network deleted and recreated gets a new link.
    pub bridge: BridgeLink,
    /// Its IPAM subnets of the set's family: no element may lie outside
    /// them, and the rule matches them besides the set.
    pub subnets: Vec<ipnet::IpNet>,
}

impl DockerSourceSet {
    /// The names of the pair's two nft sets (`_a`, then `_b`).
    pub fn slot_names(&self) -> [String; 2] {
        SetSlot::BOTH.map(|slot| docker_source_slot_name(&self.name, slot))
    }

    /// The bridges of the planned networks, sorted, deduplicated.
    pub fn bridges(&self) -> Vec<String> {
        self.networks
            .iter()
            .map(|network| network.bridge.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The planned networks' subnets, sorted, deduplicated.
    pub fn subnets(&self) -> Vec<ipnet::IpNet> {
        self.networks
            .iter()
            .flat_map(|network| network.subnets.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether the set is internally consistent: its name is the digest of
    /// its identity, family, and networks; it names at least one network,
    /// each with a correlated bridge and subnets of the family.
    pub fn is_well_formed(&self) -> bool {
        !self.networks.is_empty()
            && self.identity.starts_with("docker:")
            && self.identity.len() > "docker:".len()
            && self
                .networks
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name)
            && self.networks.iter().all(|network| {
                !network.name.is_empty()
                    && !network.id.is_empty()
                    && network.bridge.ifindex > 0
                    && docker::valid_bridge_name(&network.bridge.name)
                    && !network.subnets.is_empty()
                    && network
                        .subnets
                        .iter()
                        .all(|subnet| family_of(&subnet.addr()) == self.family)
            })
            && self.name == docker_source_set_name(&self.identity, self.family, &self.networks)
    }
}

fn family_of(address: &IpAddr) -> AddressFamily {
    if address.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    }
}

/// `docker:<id>` for a selector written with or without the prefix.
pub fn docker_source_identity(selector: &str) -> String {
    format!(
        "docker:{}",
        selector.strip_prefix("docker:").unwrap_or(selector)
    )
}

/// The set pair's base name: `docker_src_`, the first 16 hex digits of the SHA-256 of
/// its identity, family, and networks (names, bridges and their ifindexes,
/// subnets), and `_v4` or `_v6`. A re-plan against other networks (a
/// network recreated, readdressed, or added) names another set.
pub fn docker_source_set_name(
    identity: &str,
    family: AddressFamily,
    networks: &[DockerSourceNetwork],
) -> String {
    let encoded = serde_json::to_string(&(identity, family, networks))
        .expect("docker source set key serializes");
    let digest = Sha256::digest(encoded.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = write!(hex, "{byte:02x}");
    }
    format!(
        "{DOCKER_SOURCE_SET_PREFIX}{hex}_{}",
        match family {
            AddressFamily::Ipv4 => "v4",
            AddressFamily::Ipv6 => "v6",
        }
    )
}

/// The family of a well-formed owned set name as nft knows it (a pair's
/// base, `docker_src_`, 16 lower-case hex digits and `_v4` or `_v6`, then the
/// slot's `_a` or `_b`); `None` for any other name, a bare base included (no
/// set of that name exists).
pub fn docker_source_set_family(name: &str) -> Option<AddressFamily> {
    docker_source_split_name(name).and_then(|(base, _)| docker_source_base_family(base))
}

/// The family of a well-formed pair base (`docker_src_`, 16 lower-case hex
/// digits, then `_v4` or `_v6`); `None` for any other name.
pub fn docker_source_base_family(name: &str) -> Option<AddressFamily> {
    let rest = name.strip_prefix(DOCKER_SOURCE_SET_PREFIX)?;
    let (digest, family) = rest.split_once('_')?;
    if digest.len() != 16
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    match family {
        "v4" => Some(AddressFamily::Ipv4),
        "v6" => Some(AddressFamily::Ipv6),
        _ => None,
    }
}

/// Whether `container` is a running container of `identity`.
fn runs_identity(container: &docker::ContainerObservation, identity: &str) -> bool {
    container.operational_status == docker::OperationalStatus::Running
        && container.lifecycle == docker::LifecycleState::Running
        && container
            .logical_identity
            .as_ref()
            .is_some_and(|observed| docker_source_identity(&observed.value) == identity)
}

/// The instances Docker reports an identity diagnostic for (ManyFW and
/// Compose labels naming different identities, one instance resolved to
/// conflicting ones, or returned twice): their identity is not established.
/// `anonymous` says a diagnostic of that kind names no instance, which
/// cannot be attributed to any container.
fn ambiguous_identity_instances(docker: &docker::DockerDiscoveryResult) -> (BTreeSet<&str>, bool) {
    let mut instances = BTreeSet::new();
    let mut anonymous = false;
    for diagnostic in docker.diagnostics.iter().filter(|diagnostic| {
        matches!(
            diagnostic.code,
            docker::DiagnosticCode::IdentityConflict
                | docker::DiagnosticCode::DuplicateLogicalIdentity
        )
    }) {
        match diagnostic.instance_id.as_deref() {
            Some(instance) => {
                instances.insert(instance);
            }
            None => anonymous = true,
        }
    }
    (instances, anonymous)
}

/// Why the observation cannot exclude a container sharing an admitted
/// container's network namespace: an inspection that failed (or a container
/// Docker returned malformed, or any other collection error) leaves a
/// container out of the namespace graph, and it may be the sharer; so does a
/// running or paused container whose network namespace could not be
/// identified (`netns_gap`: no pid, `/proc` unreadable, a process that is not
/// the container's). `None` when no container is unknown.
pub fn namespace_evidence_gap(docker: &docker::DockerDiscoveryResult) -> Option<String> {
    let diagnostic = docker.diagnostics.iter().find(|diagnostic| {
        matches!(
            diagnostic.code,
            docker::DiagnosticCode::InspectionFailed
                | docker::DiagnosticCode::MalformedContainer
                | docker::DiagnosticCode::CollectionError
                | docker::DiagnosticCode::TemporalInconsistency
        )
    });
    if let Some(diagnostic) = diagnostic {
        return Some(format!(
            "Docker could not observe every container ({:?}: {}), so a container that shares an admitted container's network namespace cannot be excluded",
            diagnostic.code, diagnostic.message
        ));
    }
    docker.containers.iter().find_map(|container| {
        container.netns_gap.as_ref().map(|reason| {
            format!(
                "the network namespace of container {} could not be identified ({reason}), so a container that shares an admitted container's network namespace cannot be excluded",
                container.instance.id
            )
        })
    })
}

/// Whether a container has (or may keep) a live network namespace: running,
/// restarting between runs, or paused (its processes, and so its namespace,
/// are still there). Created and stopped containers have none to share.
fn bears_namespace(container: &docker::ContainerObservation) -> bool {
    matches!(
        container.lifecycle,
        docker::LifecycleState::Running
            | docker::LifecycleState::Restarting
            | docker::LifecycleState::Paused
    )
}

/// The observed containers a `container:<target>` network mode can name,
/// resolved as Docker resolves a container reference: an exact container ID,
/// else an exact container name, else every container whose ID starts with
/// the target (a unique prefix is one container, an ambiguous one is all of
/// them: the sharer is then treated as sharing with each). Never a service
/// label or a replica key, which name no container. Empty when the target
/// names no observed container.
pub(super) fn resolve_container_target(
    target: &str,
    containers: &[&docker::ContainerObservation],
) -> Vec<usize> {
    let exact_id = containers
        .iter()
        .enumerate()
        .filter(|(_, container)| container.instance.id == target)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if !exact_id.is_empty() {
        return exact_id;
    }
    let by_name = containers
        .iter()
        .enumerate()
        .filter(|(_, container)| container.names.iter().any(|name| name == target))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if !by_name.is_empty() {
        return by_name;
    }
    if target.len() >= 4 {
        return containers
            .iter()
            .enumerate()
            .filter(|(_, container)| container.instance.id.starts_with(target))
            .map(|(index, _)| index)
            .collect();
    }
    Vec::new()
}

/// The running containers of `identity` whose network namespace another
/// container with a different, unresolved, or not established identity
/// shares (`--network container:<id or name>`, #65 stage-5 audit), by
/// instance ID, each with the reason. Such a container's packets leave under
/// an address the other container can also use, so an address-based
/// admission would admit the sharer: nothing of it is admitted, and a plan
/// refuses the source.
///
/// The namespace graph is built from every container that bears a namespace
/// (running, restarting, or paused: a paused container in the middle of a
/// chain still joins its ends) and the targets their `container:` mode names,
/// resolved as [`resolve_container_target`] says; an ambiguous target joins
/// the sharer to every candidate. A container whose identity Docker reports as
/// conflicting or duplicated counts as another identity everywhere in its
/// connected namespace, whatever label selected it.
///
/// Namespaces are grouped EXACTLY by the identity of the namespace itself
/// when the adapter read it (`netns`: device and inode of
/// `/proc/<pid>/ns/net`): Docker joins a `container:` target through the
/// target's process, so a chain web <- M (container:web) <- S (container:M)
/// leaves S in web's namespace after M stops, is renamed, or is removed, and
/// only the inode shows it. Containers with the same identity are sharers
/// whatever their `HostConfig` says (host-network containers excepted: the
/// host namespace says nothing). The network modes still add their edges
/// (they are all that an older snapshot has). Anything the two cannot settle
/// is an evidence gap, withheld for the containers of the identity it could
/// concern: a running, paused, or restarting sharer whose `container:` target
/// does not resolve to a container that currently holds a namespace
/// (unlisted, stopped, renamed, removed) AND whose own namespace is unknown
/// concerns every identity (unless it is restarting, with no process now) (one whose own is identified is placed exactly by
/// that identity); a sharer whose identified namespace differs from its
/// identified target's (Docker's claim and `/proc` disagree) concerns the
/// identity's containers in those two namespaces, and those whose own is
/// unknown. The observation's own gaps are [`namespace_evidence_gap`]'s.
pub fn shared_namespace_conflicts(
    identity: &str,
    docker: &docker::DockerDiscoveryResult,
) -> std::collections::BTreeMap<String, String> {
    let (mut conflicts, gaps) = namespace_analysis(identity, docker);
    for gap in &gaps {
        for container in docker
            .containers
            .iter()
            .filter(|container| runs_identity(container, identity) && gap.affects(container))
        {
            conflicts
                .entry(container.instance.id.clone())
                .or_insert_with(|| {
                    format!(
                        "{}, which may be container {}",
                        gap.reason, container.instance.id
                    )
                });
        }
    }
    conflicts
}

/// The evidence gap [`shared_namespace_conflicts`] folds into its result, on
/// its own: a sharer whose `container:` target is not a container that
/// currently holds a namespace, or whose namespace contradicts its target's.
/// Not a proven conflict: `forward-check` reports it `unknown`, Apply refuses
/// it.
pub fn shared_namespace_gap(
    identity: &str,
    docker: &docker::DockerDiscoveryResult,
) -> Option<String> {
    namespace_analysis(identity, docker)
        .1
        .into_iter()
        .next()
        .map(|gap| gap.reason)
}

/// The proven conflicts (a sharer of another or not established identity in
/// the connected namespace, an ambiguous identity) of
/// [`shared_namespace_conflicts`], without the evidence gap.
pub fn proven_shared_namespace_conflicts(
    identity: &str,
    docker: &docker::DockerDiscoveryResult,
) -> std::collections::BTreeMap<String, String> {
    namespace_analysis(identity, docker).0
}

/// Something the namespace graph cannot settle, and whose containers it could
/// concern. When the kernel's namespace identity of both ends is known the
/// grouping is exact, so such a finding concerns only the containers of the
/// identity in the affected namespaces (and those whose own namespace is
/// unknown); a finding about a container whose own namespace is unknown
/// concerns every identity.
struct NamespaceGap {
    reason: String,
    /// The namespaces the finding is about; `None`: any (host-wide).
    scope: Option<std::collections::BTreeSet<docker::NetnsIdentity>>,
}

impl NamespaceGap {
    /// Whether a container of the identity could be in the affected
    /// namespace: its own is unknown, or is one of the scope's.
    fn affects(&self, container: &docker::ContainerObservation) -> bool {
        match (&self.scope, container.netns) {
            (None, _) | (Some(_), None) => true,
            (Some(scope), Some(own)) => scope.contains(&own),
        }
    }
}

/// The namespace graph's findings: the proven conflicts by instance ID, and
/// the evidence gaps (a running sharer that may hold one of the identity's
/// containers) that concern this identity, in the order found.
fn namespace_analysis(
    identity: &str,
    docker: &docker::DockerDiscoveryResult,
) -> (
    std::collections::BTreeMap<String, String>,
    Vec<NamespaceGap>,
) {
    let all = docker.containers.iter().collect::<Vec<_>>();
    let bearing = all
        .iter()
        .copied()
        .filter(|container| bears_namespace(container))
        .collect::<Vec<_>>();
    let (ambiguous, anonymous) = ambiguous_identity_instances(docker);
    // Whether a container is established as a running container of this
    // identity (a conflicting one is not, whatever label selected it).
    let is_member = |container: &docker::ContainerObservation| {
        runs_identity(container, identity) && !ambiguous.contains(container.instance.id.as_str())
    };
    let describe = |container: &docker::ContainerObservation| {
        if ambiguous.contains(container.instance.id.as_str()) {
            "identity ambiguous".to_owned()
        } else {
            container
                .logical_identity
                .as_ref()
                .map_or("identity unresolved".to_owned(), |observed| {
                    observed.value.clone()
                })
        }
    };
    // Union-find over the namespace-bearing containers by "shares the
    // namespace of".
    let mut parent = (0..bearing.len()).collect::<Vec<_>>();
    fn root(parent: &mut [usize], mut index: usize) -> usize {
        while parent[index] != index {
            parent[index] = parent[parent[index]];
            index = parent[index];
        }
        index
    }
    // What the graph cannot settle (see the function's doc).
    let mut gaps: Vec<NamespaceGap> = Vec::new();
    for (index, container) in bearing.iter().enumerate() {
        let docker::NetworkMode::Container(target) = &container.network_mode else {
            continue;
        };
        let candidates = resolve_container_target(target, &all);
        // The candidates that currently hold a namespace; a target that
        // names no such container (unlisted, stopped, renamed, removed) is
        // missing evidence, never "joins nothing": the sharer may still sit
        // in that target's namespace through its own process.
        let holding = candidates
            .iter()
            .filter_map(|candidate| {
                bearing
                    .iter()
                    .position(|bearer| bearer.instance.id == all[*candidate].instance.id)
            })
            .collect::<Vec<_>>();
        if holding.is_empty() {
            // A sharer whose own namespace the kernel identified is placed
            // exactly by that identity (grouped below with whatever else is in
            // it, whatever its claim says): its claim settles nothing more.
            // One whose own is unknown may be anywhere: host-wide. A
            // restarting container (waiting between runs: no process, so no
            // namespace and no packet) is not that: it holds no namespace now
            // and sends nothing; when it runs again it is read again. Docker
            // also refuses to start a container that joins a target that is
            // not running, so it cannot rejoin an unresolved target's
            // namespace.
            let restarting_without_process = container.lifecycle
                == docker::LifecycleState::Restarting
                && container.netns.is_none()
                && container.netns_gap.is_none();
            if container.netns.is_none() && !restarting_without_process {
                gaps.push(NamespaceGap {
                    reason: format!(
                        "container {} is {} with network mode container:{target}, which is not a container that currently holds a network namespace (unlisted, stopped, renamed, or removed)",
                        container.instance.id,
                        match container.lifecycle {
                            docker::LifecycleState::Paused => "paused",
                            docker::LifecycleState::Restarting => "restarting",
                            _ => "running",
                        }
                    ),
                    scope: None,
                });
            }
            continue;
        }
        // A unique target is the one container; an ambiguous one may be any
        // of them, so the sharer is treated as sharing with all.
        for other in holding {
            // Docker's claim against the kernel's: a sharer that is not in
            // its target's namespace is not what the network mode says.
            // Both identified and different: the kernel's identities are the
            // truth and no edge is drawn from the claim; what disagrees
            // concerns only the two namespaces involved.
            if let (Some(own), Some(theirs)) = (container.netns, bearing[other].netns) {
                if own != theirs {
                    gaps.push(NamespaceGap {
                        reason: format!(
                            "container {} has network mode container:{target} but is not in the network namespace of container {} (Docker's claim and /proc disagree)",
                            container.instance.id, bearing[other].instance.id
                        ),
                        scope: Some(std::collections::BTreeSet::from([own, theirs])),
                    });
                    continue;
                }
            }
            let (left, right) = (root(&mut parent, index), root(&mut parent, other));
            parent[left] = right;
        }
    }
    // Containers in one namespace are sharers, whatever their network mode
    // says; a host-network container's namespace is the host's and says
    // nothing about the others.
    let mut by_namespace: std::collections::BTreeMap<docker::NetnsIdentity, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, container) in bearing.iter().enumerate() {
        if container.network_mode == docker::NetworkMode::Host {
            continue;
        }
        if let Some(identity) = container.netns {
            by_namespace.entry(identity).or_default().push(index);
        }
    }
    for members in by_namespace.values() {
        for pair in members.windows(2) {
            let (left, right) = (root(&mut parent, pair[0]), root(&mut parent, pair[1]));
            parent[left] = right;
        }
    }
    let mut conflicts = std::collections::BTreeMap::new();
    for (index, container) in bearing.iter().enumerate() {
        if !runs_identity(container, identity) {
            continue;
        }
        let id = &container.instance.id;
        if anonymous {
            conflicts.insert(
                id.clone(),
                format!(
                    "Docker reported an identity diagnostic for no instance, so the identity of container {id} is not established"
                ),
            );
            continue;
        }
        if ambiguous.contains(id.as_str()) {
            conflicts.insert(
                id.clone(),
                format!("container {id} has an ambiguous identity"),
            );
            continue;
        }
        let group = root(&mut parent, index);
        let sharer = (0..bearing.len()).find(|&other| {
            other != index && root(&mut parent, other) == group && !is_member(bearing[other])
        });
        if let Some(other) = sharer {
            conflicts.insert(
                id.clone(),
                format!(
                    "container {id} shares its network namespace with container {} ({})",
                    bearing[other].instance.id,
                    describe(bearing[other])
                ),
            );
        }
    }
    // Only what concerns a container of this identity (or, with none running,
    // a host-wide finding as before).
    let members = bearing
        .iter()
        .copied()
        .filter(|container| runs_identity(container, identity))
        .collect::<Vec<_>>();
    gaps.retain(|gap| gap.scope.is_none() || members.iter().any(|member| gap.affects(member)));
    (conflicts, gaps)
}

/// How a `docker:` source's FORWARD allow keeps its traffic off Docker's
/// bridges: the two forms the planner emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOutputBound {
    /// `oifname != { ... }`: every Docker bridge observed at planning is
    /// excluded; a bridge created since is not in the list.
    ExcludesBridges(Vec<String>),
    /// A destination zone's exact `oifname == { ... }`: only these output
    /// interfaces, planned disjoint from the Docker bridges; one of them
    /// being a Docker bridge now makes the allow container-to-container.
    OnlyOutputs(Vec<String>),
}

impl ForwardOutputBound {
    /// What the operator is told when `bridges` break the bound.
    pub fn violation(&self, bridges: &[String]) -> String {
        match self {
            Self::ExcludesBridges(_) => format!(
                "Docker bridge(s) {} appeared after planning and the allow's output interface exclusion does not list them: the plan is stale",
                bridges.join(", ")
            ),
            Self::OnlyOutputs(_) => format!(
                "Docker bridge(s) {} are now named by the destination zone's output interfaces of the allow, which was planned disjoint from Docker's bridges: the plan is stale",
                bridges.join(", ")
            ),
        }
    }
}

/// The Docker bridges `bound` no longer keeps the allow's traffic off:
/// those the observation shows that an exclusion list lacks, or those a
/// positive output list now names. `Err` when the bridge inventory cannot be
/// read completely.
pub fn forward_bound_violations(
    bound: &ForwardOutputBound,
    docker: &docker::DockerDiscoveryResult,
) -> Result<Vec<String>, String> {
    match bound {
        ForwardOutputBound::ExcludesBridges(planned) => unlisted_docker_bridges(planned, docker),
        ForwardOutputBound::OnlyOutputs(outputs) => {
            let bridges = docker
                .networks
                .as_ref()
                .ok_or_else(|| "Docker's networks are not observed".to_owned())?
                .bridges()?;
            Ok(outputs
                .iter()
                .filter(|name| bridges.contains(name))
                .cloned()
                .collect())
        }
    }
}

/// Every Docker bridge the observation shows that a plan's frozen output
/// interface exclusion (`oifname != { ... }` of a `docker:` source's FORWARD
/// allow) does not list. Such a bridge was created after planning: the
/// allow may match traffic routed onto it, and Docker's own isolation drop of
/// that traffic is not unconditional (published-port accepts and DOCKER-USER
/// come first), so the plan is stale. `Err` when the inventory is not
/// observed completely.
pub fn unlisted_docker_bridges(
    planned: &[String],
    docker: &docker::DockerDiscoveryResult,
) -> Result<Vec<String>, String> {
    let observed = docker
        .networks
        .as_ref()
        .ok_or_else(|| "Docker's networks are not observed".to_owned())?
        .bridges()?;
    Ok(observed
        .into_iter()
        .filter(|bridge| !planned.contains(bridge))
        .collect())
}

/// The one observed network named `name`, its bridge correlated with its
/// link (the planner's rule for container bridges, applied to this network
/// alone, so an unrelated network does not decide it).
fn correlated_network(
    networks: &docker::NetworkDiscovery,
    name: &str,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(docker::NetworkObservation, BridgeLink), String> {
    if networks.outcome != docker::CollectionOutcome::Complete {
        return Err(format!(
            "the Docker network observation is {:?}",
            networks.outcome
        ));
    }
    let matching = networks
        .networks
        .iter()
        .filter(|network| network.name == name)
        .collect::<Vec<_>>();
    let [network] = matching.as_slice() else {
        return Err(format!(
            "Docker network {name} is not observed exactly once (it may have been removed)"
        ));
    };
    if !matches!(network.bridge, docker::NetworkBridge::Interface(_)) {
        return Err(format!(
            "Docker network {name} has no host bridge (driver {}), so its containers' traffic cannot be matched by its bridge",
            network.driver
        ));
    }
    let only = docker::NetworkDiscovery {
        outcome: docker::CollectionOutcome::Complete,
        networks: vec![(*network).clone()],
    };
    let links = correlate_container_bridges(&only, interfaces, addresses)?;
    let [link] = links.as_slice() else {
        return Err(format!("Docker network {name} has no correlated bridge"));
    };
    if network.id.as_deref().is_none_or(str::is_empty) {
        return Err(format!(
            "the ID of Docker network {name} was not observed, so a recreated network cannot be told from this one"
        ));
    }
    Ok(((*network).clone(), link.clone()))
}

/// The owned sets of `selector` (a `docker:` source) for every family its
/// planned networks have subnets of, from the observation: every running
/// container of the identity, none in the host network namespace, each
/// attached only to bridge networks whose bridge correlates with its link
/// and whose subnets hold its address. `Err` says why the source cannot be
/// planned.
pub fn plan_docker_source_sets(
    selector: &str,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<Vec<DockerSourceSet>, String> {
    let identity = docker_source_identity(selector);
    let Some(networks) = docker.networks.as_ref() else {
        return Err("Docker's networks were not observed".into());
    };
    let containers = docker
        .containers
        .iter()
        .filter(|container| runs_identity(container, &identity))
        .collect::<Vec<_>>();
    if containers.is_empty() {
        return Err(format!(
            "no running container of {identity} is observed, so the networks its traffic comes from cannot be planned"
        ));
    }
    if let Some(reason) = shared_namespace_conflicts(&identity, docker)
        .into_values()
        .next()
    {
        return Err(format!(
            "{identity}: {reason}, so the sharer would be admitted with it (a network namespace shared with another identity is refused)"
        ));
    }
    let mut planned = std::collections::BTreeMap::new();
    for container in &containers {
        if super::network_namespace(container, &docker.containers) == super::NetworkNamespace::Host
        {
            return Err(format!(
                "a container of {identity} runs in the host network namespace: its traffic is this host's own and has no bridge to match; name host:self as the source instead"
            ));
        }
        // A container in another container's namespace (of this identity:
        // the conflict check above refused any other) uses that container's
        // attachments, which are planned from it.
        if matches!(container.network_mode, docker::NetworkMode::Container(_)) {
            continue;
        }
        if container.addresses.is_empty() {
            return Err(format!(
                "a running container of {identity} has no observed network address"
            ));
        }
        for attachment in &container.addresses {
            if !planned.contains_key(&attachment.network) {
                let correlated =
                    correlated_network(networks, &attachment.network, interfaces, addresses)
                        .map_err(|reason| format!("{identity}: {reason}"))?;
                planned.insert(attachment.network.clone(), correlated);
            }
            let (network, _) = &planned[&attachment.network];
            if !network
                .subnets
                .iter()
                .any(|subnet| subnet.contains(&attachment.address))
            {
                return Err(format!(
                    "{identity}: the address {} on Docker network {} is outside the network's subnets",
                    attachment.address, network.name
                ));
            }
        }
    }
    let mut sets = Vec::new();
    for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
        let networks = planned
            .iter()
            .filter_map(|(name, (network, link))| {
                let subnets = network
                    .subnets
                    .iter()
                    .filter(|subnet| family_of(&subnet.addr()) == family)
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                (!subnets.is_empty()).then(|| DockerSourceNetwork {
                    name: name.clone(),
                    id: network.id.clone().unwrap_or_default(),
                    bridge: link.clone(),
                    subnets,
                })
            })
            .collect::<Vec<_>>();
        if networks.is_empty() {
            continue;
        }
        sets.push(DockerSourceSet {
            name: docker_source_set_name(&identity, family, &networks),
            identity: identity.clone(),
            family,
            networks,
        });
    }
    if sets.is_empty() {
        return Err(format!(
            "the Docker networks of {identity} report no subnet, so no address can be admitted"
        ));
    }
    Ok(sets)
}

/// Which bridge ifindex is authoritative now for each planned `docker:`
/// source network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SourceLinks {
    /// The planned one: the plan was applied in this boot, or nothing shows
    /// that it was not.
    #[default]
    AsPlanned,
    /// The plan was applied in an earlier boot: by network name, the ifindex
    /// proven (or recorded) in this one, or why there is none. A network this
    /// does not name has none.
    Rebooted(BTreeMap<String, Result<u32, Unproven>>),
}

/// Why a source network is not proven to be the planned one. Either way its
/// sets are withheld; only a mismatch is proof that something differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unproven {
    /// Observed, and not what was planned (or recorded).
    Mismatch(String),
    /// What would tell could not be read or observed.
    EvidenceGap(String),
}

impl Unproven {
    pub fn into_reason(self) -> String {
        match self {
            Self::Mismatch(reason) | Self::EvidenceGap(reason) => reason,
        }
    }

    fn map(self, wording: impl FnOnce(String) -> String) -> Self {
        match self {
            Self::Mismatch(reason) => Self::Mismatch(wording(reason)),
            Self::EvidenceGap(reason) => Self::EvidenceGap(wording(reason)),
        }
    }
}

impl SourceLinks {
    /// The ifindex `planned`'s bridge must have now.
    pub fn ifindex(&self, planned: &DockerSourceNetwork) -> Result<u32, Unproven> {
        let refused = |reason: String| {
            format!(
                "the host rebooted since the plan was applied and Docker network {} is not proven to be the planned one: {reason}",
                planned.name
            )
        };
        match self {
            Self::AsPlanned => Ok(planned.bridge.ifindex),
            Self::Rebooted(links) => match links.get(&planned.name) {
                Some(Ok(ifindex)) => Ok(*ifindex),
                Some(Err(unproven)) => Err(unproven.clone().map(refused)),
                None => Err(Unproven::EvidenceGap(refused(
                    "it was not re-correlated".into(),
                ))),
            },
        }
    }
}

/// Proves, in a boot other than the one the plan was applied in, that the
/// live network `name` is the planned one, and returns its bridge's ifindex
/// (#68). All of this must hold against the planned `sets`:
///
/// - Docker's networks observed completely, `name` exactly once;
/// - the planned network ID, the `bridge` driver, the planned bridge name;
/// - exactly the planned subnets, in the families that have a planned set for
///   the network (as in the boot of the Apply): a family no rule uses has
///   none, and says nothing about the plan;
/// - exactly one link of that name, of kind `bridge`, holding every gateway
///   Docker reports for the network, of both families, with its subnet's
///   prefix (the planner's own correlation);
/// - no other Docker network naming that bridge, and no other link holding
///   one of those gateways.
///
/// Nothing observed ties a link to a network ID directly: for a bridge name
/// Docker did not derive from the ID, the gateway addresses are the tie, as at
/// planning. Anything missing or ambiguous refuses, with the reason.
pub fn prove_docker_source_link(
    sets: &[DockerSourceSet],
    name: &str,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<u32, Unproven> {
    use Unproven::{EvidenceGap, Mismatch};
    let planned = sets
        .iter()
        .flat_map(|set| {
            set.networks
                .iter()
                .map(move |network| (set.family, network))
        })
        .filter(|(_, network)| network.name == name)
        .collect::<Vec<_>>();
    let Some((_, first)) = planned.first() else {
        return Err(Mismatch(format!("Docker network {name} is not planned")));
    };
    if sets.iter().any(|set| !set.is_well_formed())
        || planned
            .iter()
            .any(|(_, network)| network.id != first.id || network.bridge != first.bridge)
    {
        return Err(Mismatch(format!(
            "the planned definitions of Docker network {name} are malformed or disagree"
        )));
    }
    if !matches!(
        docker.outcome,
        docker::CollectionOutcome::Complete | docker::CollectionOutcome::Partial
    ) {
        return Err(EvidenceGap(format!(
            "the Docker observation is {:?}",
            docker.outcome
        )));
    }
    let Some(networks) = docker.networks.as_ref() else {
        return Err(EvidenceGap("Docker's networks are not observed".into()));
    };
    let (network, link) = judged_network(networks, name, interfaces, addresses)?;
    check_network_id(first, &network).map_err(Mismatch)?;
    if network.driver != "bridge" {
        return Err(Mismatch(format!(
            "Docker network {name} has driver {}, not the planned bridge",
            network.driver
        )));
    }
    if link.name != first.bridge.name {
        return Err(Mismatch(format!(
            "the bridge of Docker network {name} is {}, not the planned {}",
            link.name, first.bridge.name
        )));
    }
    let subnets = planned
        .iter()
        .flat_map(|(_, network)| network.subnets.iter().copied())
        .collect::<BTreeSet<_>>();
    let live = network
        .subnets
        .iter()
        .filter(|subnet| {
            planned
                .iter()
                .any(|(family, _)| *family == family_of(&subnet.addr()))
        })
        .copied()
        .collect::<BTreeSet<_>>();
    if live != subnets {
        return Err(Mismatch(format!(
            "the subnets of Docker network {name} changed since planning"
        )));
    }
    if let Some(other) = networks.networks.iter().find(|other| {
        other.name != name
            && matches!(&other.bridge, docker::NetworkBridge::Interface(bridge) if *bridge == link.name)
    }) {
        return Err(Mismatch(format!(
            "Docker network {} names the bridge {} too",
            other.name, link.name
        )));
    }
    if let Some(shared) = addresses.iter().find(|address| {
        network.gateways.contains(&address.address) && address.interface_index != Some(link.ifindex)
    }) {
        return Err(Mismatch(format!(
            "gateway {} of Docker network {name} is held by another link too",
            shared.address
        )));
    }
    Ok(link.ifindex)
}

/// [`correlated_network`] for a planned network, with what was not observed
/// told from what differs: a network whose ID, or whose list, was not
/// observed is not thereby another one.
fn judged_network(
    networks: &docker::NetworkDiscovery,
    name: &str,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(docker::NetworkObservation, BridgeLink), Unproven> {
    let unobserved = networks.outcome != docker::CollectionOutcome::Complete
        || matches!(
            networks
                .networks
                .iter()
                .filter(|network| network.name == name)
                .collect::<Vec<_>>()
                .as_slice(),
            [network] if network.id.as_deref().is_none_or(str::is_empty)
        );
    correlated_network(networks, name, interfaces, addresses).map_err(if unobserved {
        Unproven::EvidenceGap
    } else {
        Unproven::Mismatch
    })
}

/// A network recreated under the same name, subnets and bridge has another ID.
fn check_network_id(
    planned: &DockerSourceNetwork,
    network: &docker::NetworkObservation,
) -> Result<(), String> {
    if network.id.as_deref() != Some(planned.id.as_str()) {
        return Err(format!(
            "Docker network {} has ID {} now, not the planned {}: the network was recreated",
            planned.name,
            network.id.as_deref().unwrap_or_default(),
            planned.id
        ));
    }
    Ok(())
}

/// Whether the planned networks of `set` still stand as planned: each
/// observed exactly once, its bridge the planned link (same name and
/// ifindex) correlated with it, and its subnets of the set's family the
/// planned ones. A network removed or recreated, or a bridge that
/// disappeared, is `Err` with the reason.
pub fn check_docker_source_networks(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(), String> {
    check_docker_source_networks_in(set, &SourceLinks::AsPlanned, docker, interfaces, addresses)
        .map_err(Unproven::into_reason)
}

/// [`check_docker_source_networks`] with the ifindexes `source` says are
/// authoritative now.
pub fn check_docker_source_networks_in(
    set: &DockerSourceSet,
    source: &SourceLinks,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<(), Unproven> {
    use Unproven::Mismatch;
    let Some(networks) = docker.networks.as_ref() else {
        return Err(Unproven::EvidenceGap(
            "Docker's networks are not observed".into(),
        ));
    };
    // Reported only when nothing is proven to differ.
    let mut gap = None;
    for planned in &set.networks {
        let (network, link) = match judged_network(networks, &planned.name, interfaces, addresses) {
            Ok(correlated) => correlated,
            Err(unproven @ Unproven::EvidenceGap(_)) => {
                gap.get_or_insert(unproven);
                continue;
            }
            Err(mismatch) => return Err(mismatch),
        };
        check_network_id(planned, &network).map_err(Mismatch)?;
        let ifindex = match source.ifindex(planned) {
            Ok(ifindex) => Some(ifindex),
            Err(unproven @ Unproven::EvidenceGap(_)) => {
                gap.get_or_insert(unproven);
                None
            }
            Err(mismatch) => return Err(mismatch),
        };
        if link.name != planned.bridge.name || ifindex.is_some_and(|index| link.ifindex != index) {
            let expected = ifindex.map_or_else(String::new, |index| format!(" (ifindex {index})"));
            return Err(Mismatch(format!(
                "the bridge of Docker network {} is {} (ifindex {}), not the planned {}{expected}: the network or its bridge was recreated",
                planned.name, link.name, link.ifindex, planned.bridge.name
            )));
        }
        let subnets = network
            .subnets
            .iter()
            .filter(|subnet| family_of(&subnet.addr()) == set.family)
            .copied()
            .collect::<BTreeSet<_>>();
        if subnets != planned.subnets.iter().copied().collect::<BTreeSet<_>>() {
            return Err(Mismatch(format!(
                "the subnets of Docker network {} changed since planning",
                planned.name
            )));
        }
    }
    gap.map_or(Ok(()), Err)
}

/// What a set should hold now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetElements {
    /// Exactly these addresses (possibly none: no container of the identity
    /// runs). `refused` names every address of a container of the identity
    /// that was not admitted because it lies outside the planned subnets.
    Admit {
        elements: BTreeSet<IpAddr>,
        refused: Vec<String>,
    },
    /// Nothing can be admitted, so nothing is renewed (what the pair holds
    /// expires on its own; nothing is deleted): the reason (Docker not
    /// observed completely, a planned network removed or recreated, a bridge
    /// gone).
    Withhold { reason: String },
}

/// The elements `set` should hold for the observation (see [`SetElements`]):
/// the addresses, on the planned networks, of the running containers of
/// the set's identity that lie inside the planned subnets of its family.
/// A container in the host network namespace contributes nothing.
///
/// `forward_bounds` are the output bounds of the set's FORWARD allows (one
/// per allow, either form): a Docker bridge one no longer holds off stops the
/// renewal of the set (see [`forward_bound_violations`]).
pub fn desired_set_elements(
    set: &DockerSourceSet,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
    forward_bounds: &[ForwardOutputBound],
) -> SetElements {
    desired_set_elements_in(
        set,
        &SourceLinks::AsPlanned,
        docker,
        interfaces,
        addresses,
        forward_bounds,
    )
}

/// [`desired_set_elements`] with the ifindexes `source` says are
/// authoritative now.
pub fn desired_set_elements_in(
    set: &DockerSourceSet,
    source: &SourceLinks,
    docker: &docker::DockerDiscoveryResult,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
    forward_bounds: &[ForwardOutputBound],
) -> SetElements {
    if !set.is_well_formed() {
        return SetElements::Withhold {
            reason: format!("set {} is not a well-formed docker: source set", set.name),
        };
    }
    // Only a complete enough observation admits: a failed inspection leaves
    // a container out of the namespace graph, and it may share an admitted
    // container's namespace, so nothing is admitted then (the lease it
    // would have renewed is allowed to run out).
    if !matches!(
        docker.outcome,
        docker::CollectionOutcome::Complete | docker::CollectionOutcome::Partial
    ) {
        return SetElements::Withhold {
            reason: format!("the Docker observation is {:?}", docker.outcome),
        };
    }
    if let Some(reason) = namespace_evidence_gap(docker) {
        return SetElements::Withhold { reason };
    }
    // A diagnostic that names no instance cannot be attributed to any
    // container: no identity is established.
    if ambiguous_identity_instances(docker).1 {
        return SetElements::Withhold {
            reason: "Docker reported an identity diagnostic for no instance".to_owned(),
        };
    }
    if let Err(unproven) =
        check_docker_source_networks_in(set, source, docker, interfaces, addresses)
    {
        return SetElements::Withhold {
            reason: unproven.into_reason(),
        };
    }
    for bound in forward_bounds {
        match forward_bound_violations(bound, docker) {
            Ok(violations) if violations.is_empty() => {}
            Ok(violations) => {
                return SetElements::Withhold {
                    reason: bound.violation(&violations),
                };
            }
            Err(reason) => return SetElements::Withhold { reason },
        }
    }
    let shared = shared_namespace_conflicts(&set.identity, docker);
    let mut elements = BTreeSet::new();
    let mut refused = Vec::new();
    for container in docker
        .containers
        .iter()
        .filter(|container| runs_identity(container, &set.identity))
        .filter(|container| container.network_mode != docker::NetworkMode::Host)
    {
        if let Some(reason) = shared.get(&container.instance.id) {
            refused.push(format!("{reason}: not admitted"));
            continue;
        }
        for attachment in &container.addresses {
            if family_of(&attachment.address) != set.family {
                continue;
            }
            let Some(network) = set
                .networks
                .iter()
                .find(|network| network.name == attachment.network)
            else {
                // Another network than the planned ones: not admitted (a
                // re-plan binds it).
                continue;
            };
            if network
                .subnets
                .iter()
                .any(|subnet| subnet.contains(&attachment.address))
            {
                elements.insert(attachment.address);
            } else {
                refused.push(format!(
                    "{} on Docker network {} is outside its planned subnets",
                    attachment.address, network.name
                ));
            }
        }
    }
    SetElements::Admit { elements, refused }
}

#[cfg(test)]
mod tests;
