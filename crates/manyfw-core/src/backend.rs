//! Typed, read-only firewall backend observations and deterministic planning.
//!
//! This module deliberately contains no process, shell, netlink, nftables, or
//! iptables client.  Adapters outside the core crate must turn their results
//! into these DTOs.  A plan is a review artifact; it is never an apply command.

use crate::{
    Action, InterfaceSelector, NormalizedPolicy, PortRange, PortScope, Protocol, Selector, docker,
    snapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

mod docker_source;
mod namespace;
mod published;
pub use docker_source::{
    DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS, DOCKER_SOURCE_MAX_OBSERVATION_AGE_SECS,
    DOCKER_SOURCE_RENEW_THRESHOLD_SECS, DOCKER_SOURCE_SET_PREFIX, DOCKER_SOURCE_STEP_SECS,
    DockerSourceNetwork, DockerSourceSet, ForwardOutputBound, SetElements, SetSlot, SourceLinks,
    Unproven, check_docker_source_networks, check_docker_source_networks_in, desired_set_elements,
    desired_set_elements_in, docker_source_base_family, docker_source_identity,
    docker_source_set_family, docker_source_set_name, docker_source_slot_name,
    docker_source_split_name, forward_bound_violations, namespace_evidence_gap,
    plan_docker_source_sets, prove_docker_source_link, proven_shared_namespace_conflicts,
    shared_namespace_conflicts, shared_namespace_gap, unlisted_docker_bridges,
};
pub use namespace::docker_drop_drift;
pub(crate) use namespace::{NetworkNamespace, network_namespace};
pub use published::{
    DEFAULT_DOCKER_BRIDGE, DOCKER_BRIDGE_PATTERNS, container_ingress_drift,
    default_route_interfaces, docker_star_excluded_sources, has_published_operations,
    is_published_forward, matches_docker_bridge_pattern, plan_container_ingress, port_in,
    published_every_address, published_services, published_target_refusal, published_uplink_drift,
    publishes_port,
};
mod paths;
pub use paths::{
    AddressType, BaseChainHook, Condition, ConntrackState, ForeignChain, ForeignRule,
    ForeignRuleset, LocalSources, MANAGED_INPUT_CHAIN_PRIORITY, RewriteField, RuleItem, Statement,
    TranslationKind, VerdictMapEntry, VerifiedDnat, always_local_delivery, destination_needs_input,
    fixed_ingress_interfaces, foreign_forward_obstacle, foreign_input_obstacle, normalize_protocol,
    plan_local_delivery, plan_local_sources,
};

pub const PLAN_VERSION: u32 = 1;
pub const MINIMUM_NFT_VERSION: (u32, u32, u32) = (1, 0, 9);
pub const MINIMUM_KERNEL_VERSION: (u32, u32, u32) = (5, 10, 0);
pub const MANAGED_DEFAULT_DENY_EXPLANATION: &str = "managed INPUT default-deny exceptions: established/related return traffic, loopback ingress, ICMPv6 neighbor discovery/router advertisements, and (IPv6) DHCPv6 server replies from link-local addresses";
pub const MANAGED_FORWARD_CHAIN_PRIORITY: i32 = -300;
/// Priority of ManyFW's owned `output` filter chain (ADR-0007 4.4): after
/// conntrack (-200), so `ct state` works, and before mangle (-150) and
/// dstnat (-100), so it sees the destination the process addressed.
pub const MANAGED_OUTPUT_CHAIN_PRIORITY: i32 = -180;
pub const MANAGED_OUTPUT_EXPLANATION: &str = "ManyFW OUTPUT rules use an independent accept-policy base chain at priority -180 (after conntrack, before mangle and dstnat): established/related traffic and traffic leaving through lo (every destination this host delivers locally) are accepted first, then the rules in priority order (first match); output is accepted unless a rule says otherwise, and default_action never applies to it. The rules match the destination the process addressed: a translation after the chain changes where a packet goes, not what the rule matched. A new deny applies to new connections; established connections survive until they close, and ManyFW never flushes conntrack";
pub const MANAGED_NAT_EXPLANATION: &str = "ManyFW NAT entries are rules of its own nat chains in inet manyfw: dstnat on prerouting at priority -110 and srcnat on postrouting at priority 90, before Docker's (-100 and 100); the kernel keeps a connection's first NAT mapping, so a later translation of the same connection does not apply. NAT is IPv4 only. Each dnat or redirect derives a filter accept of exactly the connections it translated (ct status dnat, the original destination and ports, the translated destination and port), on INPUT for a redirect or a target this host delivers, on FORWARD otherwise; it follows the explicit rules of its chain, so an explicit deny still wins, and precedes the defaults. ManyFW never changes the forwarding sysctls";
pub const IPTABLES_OBSERVATION_METADATA_LIMITATION: &str =
    "iptables-save does not expose reliable hook priority or chain ownership metadata";
pub const NFTABLES_OWNERSHIP_LIMITATION: &str =
    "nftables resource ownership is not independently attributable";
/// A family whose plan-time local sources are unknown while a planned allow
/// uses it (issue #63). The planner records it only where its conflict
/// analysis then used every allowed source of that family; Apply re-derives
/// the local sources live. `unknowns` carries its [`rendered`] text.
///
/// [`rendered`]: LocalSourceAdvisory::rendered
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSourceAdvisory {
    pub family: AddressFamily,
    pub reason: String,
}

impl LocalSourceAdvisory {
    /// The `unknowns` entry for this advisory.
    pub fn rendered(&self) -> String {
        format!(
            "plan-time {} local sources are unknown: {}; locally generated traffic is analysed for every allowed source, and Apply re-reads them live",
            match self.family {
                AddressFamily::Ipv4 => "IPv4",
                AddressFamily::Ipv6 => "IPv6",
            },
            self.reason
        )
    }
}

pub const FORWARD_DROP_HOST_ROUTES_LIMITATION: &str =
    "host route observations are partial; no Docker packet reachability is inferred";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRuntimeCapability {
    pub nf_tables: CapabilityState,
    pub nft_binary: CapabilityState,
    pub nft_version: Option<String>,
    pub kernel_version: Option<String>,
}

impl NftRuntimeCapability {
    pub fn summary(&self) -> String {
        format!(
            "nft runtime: nf_tables={:?}, nft_binary={:?}, nft_version={}, kernel_version={}",
            self.nf_tables,
            self.nft_binary,
            self.nft_version.as_deref().unwrap_or("unknown"),
            self.kernel_version.as_deref().unwrap_or("unknown")
        )
    }

    pub fn blocking_diagnostics(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.nf_tables != CapabilityState::Supported {
            errors.push(format!("nf_tables kernel support is {:?}", self.nf_tables));
        }
        if self.nft_binary != CapabilityState::Supported {
            errors.push(format!("nft executable is {:?}", self.nft_binary));
        } else if self
            .nft_version
            .as_deref()
            .and_then(parse_nft_version)
            .is_none_or(|version| version < MINIMUM_NFT_VERSION)
        {
            errors.push(format!(
                "nft version {:?} is missing, malformed or below {}.{}.{}",
                self.nft_version,
                MINIMUM_NFT_VERSION.0,
                MINIMUM_NFT_VERSION.1,
                MINIMUM_NFT_VERSION.2
            ));
        }
        if !self.kernel_version.as_deref().is_some_and(|value| {
            parse_kernel_version(value).is_some_and(|v| v >= MINIMUM_KERNEL_VERSION)
        }) {
            errors.push(format!(
                "kernel version {:?} is missing, malformed or below {}.{}.{}",
                self.kernel_version,
                MINIMUM_KERNEL_VERSION.0,
                MINIMUM_KERNEL_VERSION.1,
                MINIMUM_KERNEL_VERSION.2
            ));
        }
        errors
    }
}

fn parse_nft_version(version: &str) -> Option<(u32, u32, u32)> {
    version.split_whitespace().find_map(|part| {
        let value = part.strip_prefix('v').unwrap_or(part);
        let mut parts = value.split('.');
        let version = (
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        );
        parts.next().is_none().then_some(version)
    })
}

/// The leading `major.minor.patch` of a kernel release (`uname -r`). Each field
/// is its leading ASCII digits, and whatever follows the patch digits is a
/// suffix of the distribution or vendor: `6.12.48+deb13-cloud-amd64`,
/// `4.19.0+`, or further numeric fields (`6.18.58.1-microsoft-standard-WSL2`).
/// Reading a release says nothing about the host being supported.
fn parse_kernel_version(version: &str) -> Option<(u32, u32, u32)> {
    fn field(text: &str) -> Option<(u32, &str)> {
        let end = text
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(text.len());
        let (digits, rest) = text.split_at(end);
        Some((digits.parse().ok()?, rest))
    }
    let (major, rest) = field(version)?;
    let (minor, rest) = field(rest.strip_prefix('.')?)?;
    let (patch, _suffix) = field(rest.strip_prefix('.')?)?;
    Some((major, minor, patch))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    Nftables,
    Iptables,
    Ufw,
    Firewalld,
    Docker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    Unknown,
    NativeNftables,
    IptablesDocker,
    UfwManaged,
    FirewalldManaged,
    DockerManaged,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Supported,
    Unsupported,
    Unknown,
}

impl CapabilityState {
    fn is_supported(self) -> bool {
        self == Self::Supported
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketPath {
    Input,
    Forward,
    /// Locally generated traffic (schema v2 `host:` source, #65 stage 3),
    /// decided by ManyFW's `output` chain at
    /// [`MANAGED_OUTPUT_CHAIN_PRIORITY`].
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hook {
    Unknown,
    Input,
    Forward,
    Prerouting,
    Postrouting,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ownership {
    Manyfw,
    Docker,
    Ufw,
    Firewalld,
    Foreign,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookObservation {
    pub hook: Hook,
    pub priority: Option<i32>,
    pub present: CapabilityState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceObservation {
    pub name: String,
    pub ownership: Ownership,
    pub path: PacketPath,
    pub family: AddressFamily,
    pub hook: Option<Hook>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedRuleVerdict {
    Drop,
    /// A base-chain fallback, not an explicit packet-matching verdict.
    PolicyDrop,
    Reject,
    Accept,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleOverlap {
    Disjoint,
    Overlap,
    Unknown,
}

/// A conservative, normalized view of a foreign nftables rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedFirewallRule {
    pub family: AddressFamily,
    pub table: String,
    pub chain: String,
    pub hook: Hook,
    pub priority: Option<i32>,
    pub handle: Option<u64>,
    pub owner: Ownership,
    pub verdict: ObservedRuleVerdict,
    pub source_subnets: Vec<ipnet::IpNet>,
    pub destination_subnets: Vec<ipnet::IpNet>,
    pub protocol: Option<Protocol>,
    pub destination_ports: Vec<PortRange>,
    pub input_interfaces: Vec<String>,
    pub address_family: Option<AddressFamily>,
    /// False means an expression could not be proven equivalent to the
    /// supported predicate subset. Such a drop is a possible conflict.
    pub analyzable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendObservation {
    pub backend: BackendKind,
    pub mode: BackendMode,
    pub identity: String,
    pub version: Option<String>,
    pub generation: u64,
    pub hooks: Vec<HookObservation>,
    pub resources: Vec<ResourceObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ObservedFirewallRule>,
    /// Ordered, structured foreign rules for path analysis. When absent
    /// (older inputs), `rules` is lifted into it with rewrites unobserved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<ForeignRuleset>,
    pub limitations: Vec<String>,
    /// What the adapter proved about ManyFW's own `inet manyfw` table (#65
    /// stage 6, ADR-0007 3.2). `None` (every older input, and every producer
    /// that declares ownership resources itself) changes nothing; with it set
    /// the planner names ManyFW's INPUT chain itself, as it does the
    /// forward and output chains, and ManyFW's ownership of its table is no
    /// longer an unresolved limitation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned_table: Option<OwnedTableState>,
    /// Hooks on which the adapter proved this host has no `ip`, `ip6` or
    /// `inet` base chain besides ManyFW's own, and on which a capability
    /// probe accepted ManyFW's chain (#65 stage 6). Such a hook needs no
    /// foreign base chain as evidence: the planner places ManyFW's chain at
    /// its own priority. Empty (and omitted) for every older input. The
    /// planner honours an entry only while the structured ruleset is fully
    /// read and holds no base chain on that hook.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks_without_foreign_chains: Vec<Hook>,
}

/// The state of ManyFW's own table as the adapter verified it.
///
/// The adapter guarantees that no table named `manyfw` exists in any other
/// family (an `ip` table of that name would make the planner's per-family
/// resource names ambiguous), so every `manyfw/<chain>` resource of the
/// observation belongs to the `inet` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnedTableState {
    /// No `manyfw` table exists: ManyFW creates it exclusively at Apply
    /// (ADR-0007 3.2).
    Absent,
    /// The marked `inet manyfw` table exists and passed the ownership
    /// verification; these are its chains.
    Verified { chains: BTreeSet<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendObservationSet {
    pub observations: Vec<BackendObservation>,
    pub complete: CapabilityState,
    #[serde(default)]
    pub nft_runtime: Option<NftRuntimeCapability>,
    /// Collection status for each backend/address-family pair.
    #[serde(default)]
    pub family_completeness:
        std::collections::BTreeMap<(BackendKind, AddressFamily), CapabilityState>,
    /// Errors limited to a single backend/address-family observation.
    #[serde(default)]
    pub family_limitations: std::collections::BTreeMap<(BackendKind, AddressFamily), Vec<String>>,
    /// Set-wide failures; family-scoped diagnostics belong in family_limitations.
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend: BackendKind,
    pub mode: BackendMode,
    pub ipv4: CapabilityState,
    pub ipv6: CapabilityState,
    pub input_hook: CapabilityState,
    pub forward_hook: CapabilityState,
    pub hook_priorities: CapabilityState,
    pub interface_matching: CapabilityState,
    pub actions: CapabilityState,
    pub dnat_original_destination: CapabilityState,
    pub conntrack: CapabilityState,
    pub docker_user: CapabilityState,
    pub ownership_boundary: CapabilityState,
}

impl BackendObservationSet {
    /// Convert each observed manager into a planner input while carrying set-
    /// level collection failures into every candidate. This deliberately does
    /// not infer Docker mode or ownership from chain names.
    pub fn capability_observations(&self) -> Vec<BackendCapabilityObservation> {
        // `limitations` is set-wide; family-specific diagnostics live only in
        // `family_limitations`. Keep their provenance distinct even when text
        // happens to be identical.
        let global_limitations = self.limitations.clone();
        let unscoped_incomplete = self.complete != CapabilityState::Supported
            && (global_limitations.is_empty() && self.family_limitations.is_empty());
        self.observations
            .iter()
            .map(|observation| {
                let mut observation = observation.clone();
                let backend_complete = self.complete == CapabilityState::Supported
                    || self
                        .family_completeness
                        .iter()
                        .any(|((backend, _), state)| {
                            *backend == observation.backend && *state == CapabilityState::Supported
                        });
                if !global_limitations.is_empty() {
                    observation
                        .limitations
                        .extend(global_limitations.iter().cloned());
                }
                if unscoped_incomplete {
                    observation
                        .limitations
                        .push("backend observation collection is incomplete".into());
                }
                observation.limitations.sort();
                observation.limitations.dedup();
                let hook_state = |hook| {
                    if !backend_complete {
                        CapabilityState::Unknown
                    } else if observation.hooks.iter().any(|value| {
                        value.hook == hook && value.present == CapabilityState::Supported
                    }) || managed_hook_without_foreign_chains(&observation, hook)
                        .is_some()
                    {
                        CapabilityState::Supported
                    } else {
                        // No observed chain is not proof the kernel cannot
                        // support this hook.
                        CapabilityState::Unknown
                    }
                };
                // A hook with no foreign chain has ManyFW's own priority.
                let priorities_known = (!observation.hooks.is_empty()
                    || [
                        Hook::Input,
                        Hook::Forward,
                        Hook::Output,
                        Hook::Prerouting,
                        Hook::Postrouting,
                    ]
                    .iter()
                    .any(|hook| {
                        managed_hook_without_foreign_chains(&observation, *hook).is_some()
                    }))
                    && observation
                        .hooks
                        .iter()
                        .all(|value| value.priority.is_some());
                let family_state = |family| match self
                    .family_completeness
                    .get(&(observation.backend, family))
                {
                    Some(state) => *state,
                    None if self.complete != CapabilityState::Supported => CapabilityState::Unknown,
                    None if observation
                        .resources
                        .iter()
                        .any(|value| value.family == family) =>
                    {
                        CapabilityState::Supported
                    }
                    None => CapabilityState::Unknown,
                };
                let docker_user = if !backend_complete {
                    CapabilityState::Unknown
                } else if observation.resources.iter().any(|value| {
                    value.name.eq_ignore_ascii_case("DOCKER-USER")
                        && value.ownership == Ownership::Docker
                        && value.path == PacketPath::Forward
                        && value.hook == Some(Hook::Forward)
                }) {
                    CapabilityState::Supported
                } else {
                    CapabilityState::Unknown
                };
                let ownership_boundary = if !backend_complete
                    || observation.resources.is_empty()
                    || observation
                        .resources
                        .iter()
                        .any(|value| value.ownership == Ownership::Unknown)
                {
                    CapabilityState::Unknown
                } else if observation
                    .resources
                    .iter()
                    .any(|value| value.ownership == Ownership::Manyfw)
                {
                    CapabilityState::Supported
                } else {
                    CapabilityState::Unknown
                };
                BackendCapabilityObservation {
                    nft_runtime: self.nft_runtime.clone(),
                    family_limitations: self
                        .family_limitations
                        .iter()
                        .filter(|((backend, _), _)| *backend == observation.backend)
                        .flat_map(|((_, family), values)| {
                            values.iter().cloned().map(move |value| (*family, value))
                        })
                        .fold(
                            std::collections::BTreeMap::<AddressFamily, Vec<String>>::new(),
                            |mut acc, (family, value)| {
                                acc.entry(family).or_default().push(value);
                                acc
                            },
                        ),
                    capabilities: BackendCapabilities {
                        backend: observation.backend,
                        mode: observation.mode,
                        ipv4: family_state(AddressFamily::Ipv4),
                        ipv6: family_state(AddressFamily::Ipv6),
                        input_hook: hook_state(Hook::Input),
                        forward_hook: hook_state(Hook::Forward),
                        hook_priorities: if priorities_known {
                            CapabilityState::Supported
                        } else {
                            CapabilityState::Unknown
                        },
                        interface_matching: CapabilityState::Unknown,
                        actions: CapabilityState::Unknown,
                        dnat_original_destination: CapabilityState::Unknown,
                        conntrack: CapabilityState::Unknown,
                        docker_user,
                        ownership_boundary,
                    },
                    observation,
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendCapabilityObservation {
    pub observation: BackendObservation,
    pub capabilities: BackendCapabilities,
    #[serde(default)]
    pub family_limitations: std::collections::BTreeMap<AddressFamily, Vec<String>>,
    #[serde(default)]
    pub nft_runtime: Option<NftRuntimeCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerInput {
    pub policy: NormalizedPolicy,
    pub observation: snapshot::ObservationSnapshot,
    pub backend: BackendCapabilityObservation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preconditions {
    /// Non-cryptographic deterministic digest of the normalized policy,
    /// snapshot, backend observation, and capability state. It is a stale-plan
    /// comparison token, not an authenticity or security boundary.
    pub input_fingerprint: String,
    pub observation_generation: u64,
    pub backend_identity: String,
    pub backend_version: Option<String>,
    pub required_hooks: Vec<Hook>,
    pub required_priorities: Vec<i32>,
    pub policy_priorities: Vec<u32>,
    pub backend: BackendKind,
    pub mode: BackendMode,
    /// The required hooks whose evidence is "no foreign base chain on it"
    /// (see [`BackendObservation::hooks_without_foreign_chains`]) instead of
    /// an observed chain; their entry in `required_priorities` is ManyFW's
    /// own. Apply's live recheck accepts an absent base chain for exactly
    /// these hooks. Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks_without_foreign_chains: Vec<Hook>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipBoundary {
    pub resource: String,
    pub owner: Ownership,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanOperation {
    SetManagedDefault {
        action: Action,
        path: PacketPath,
        family: AddressFamily,
        managed_resource: Option<String>,
    },
    EnsureRule {
        rule_id: String,
        source: Selector,
        source_interfaces: Vec<InterfaceSelector>,
        /// Boxed only to keep the operation small; serialized as a list.
        source_subnets: Box<Vec<ipnet::IpNet>>,
        destination: Selector,
        priority: u32,
        requires_dnat_original_destination: bool,
        requires_conntrack: bool,
        path: PacketPath,
        family: AddressFamily,
        action: Action,
        protocol: Protocol,
        ports: PortScope,
        host_port: Option<u16>,
        container_port: Option<u16>,
        publication: Option<docker::PublicationMechanism>,
        container_targets: Box<Vec<docker::ContainerAddress>>,
        host_address: Box<Option<IpAddr>>,
        managed_resource: Option<String>,
        /// Schema v2 `cidr:`/`zone:` destination (#65 stage 2): its networks
        /// of this family, matched by destination address. Empty otherwise,
        /// and then omitted from JSON so v1 operations are unchanged.
        #[serde(default, skip_serializing_if = "boxed_vec_is_empty")]
        destination_subnets: Box<Vec<ipnet::IpNet>>,
        /// Schema v2 `zone:` destination on FORWARD: the zone's interfaces,
        /// matched by output interface. Never set on INPUT.
        #[serde(default, skip_serializing_if = "boxed_vec_is_empty")]
        destination_interfaces: Box<Vec<InterfaceSelector>>,
        /// Schema v2 FORWARD allow to a published Docker service: the input
        /// interfaces its verified DNAT excludes (`! -i B`, B the target
        /// network's bridge), matched `iifname != B`, so the allow's domain
        /// is the DNAT's. Empty otherwise, and then omitted from JSON.
        #[serde(default, skip_serializing_if = "boxed_vec_is_empty")]
        excluded_source_interfaces: Box<Vec<String>>,
        /// Schema v2 `docker:` source (ADR-0007 4.6, #65 stage 5): the owned
        /// set of this family whose elements `manyfw docker-sync` maintains,
        /// with the planned networks. The rule matches the networks'
        /// bridges (`source_interfaces`), their subnets (`source_subnets`),
        /// and the set. Absent otherwise, and then omitted from JSON.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_set: Option<Box<DockerSourceSet>>,
        /// Schema v2 `docker:` source on FORWARD (#65 stage 5, KVM run
        /// 47891106193): every Docker bridge observed at planning, matched
        /// `oifname != { ... }`, so the allow admits container egress only,
        /// never traffic routed onto a Docker bridge (container-to-container
        /// traffic, out of scope, which Docker isolates). Empty otherwise,
        /// and then omitted from JSON.
        #[serde(default, skip_serializing_if = "boxed_vec_is_empty")]
        excluded_destination_interfaces: Box<Vec<String>>,
    },
    /// Schema v2 connection state for one owned filter chain (ADR-0007 4.5),
    /// in RouterOS order: `ct state established,related accept`, then
    /// `ct state invalid drop`, then (INPUT) the loopback and ICMPv6
    /// neighbour-discovery exceptions, before the rules and the default. Its
    /// presence selects the v2 chain layout; a v1 plan never has one.
    ConnectionState {
        path: PacketPath,
        family: AddressFamily,
        managed_resource: Option<String>,
    },
    /// Schema v2 forward default exemption (ADR-0007 4.5): traffic arriving
    /// from an observed container network bridge, or `lo`, is accepted after
    /// the rules and before the forward default, so the default governs
    /// inbound forwarded traffic only.
    ForwardIngressExemption {
        family: AddressFamily,
        interfaces: Vec<String>,
        managed_resource: Option<String>,
        /// The link each exempted container bridge was correlated with at
        /// planning (name and ifindex): Apply, `apply --dry-run`, and
        /// `forward-check` refuse or report drift when the live link differs,
        /// so a bridge deleted and recreated under the same name is not
        /// exempted on its name alone. Empty when only `lo` is exempted.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bridge_links: Vec<BridgeLink>,
        /// Docker's bridges are admitted by name form
        /// ([`DOCKER_BRIDGE_PATTERNS`], links of kind `bridge`), besides the
        /// exact `interfaces`, so a network created later is covered and no
        /// link index is bound. `false` in older records, which name every
        /// bridge and its index.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        docker_bridges: bool,
    },
    /// A schema v2 `[[nat]]` entry (ADR-0007 4.7, #65 stage 4): rules of
    /// ManyFW's own `dstnat` (prerouting, priority -110) or `srcnat`
    /// (postrouting, priority 90) nat chain in `inet manyfw`, so ManyFW's
    /// translation runs before Docker's (-100 and 100). IPv4 only.
    EnsureTranslation {
        nat_id: String,
        chain: crate::NatChain,
        action: crate::NatAction,
        family: AddressFamily,
        source: Selector,
        /// A `zone:` source's interfaces, matched by input interface.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_interfaces: Vec<InterfaceSelector>,
        /// A `cidr:` or `zone:` source's networks.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_subnets: Vec<ipnet::IpNet>,
        destination: Selector,
        /// A dstnat to `host:self`: the destination is one this host
        /// delivers locally (`fib daddr type local`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        destination_local: bool,
        /// A `cidr:`/`zone:` destination's networks, or the one address of
        /// `host:local-address:<ip>`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        destination_subnets: Vec<ipnet::IpNet>,
        /// A srcnat `zone:` destination's interfaces, matched by output
        /// interface.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        destination_interfaces: Vec<InterfaceSelector>,
        /// `None`: every protocol (a srcnat entry only).
        protocol: Option<Protocol>,
        ports: PortScope,
        to_address: Option<std::net::Ipv4Addr>,
        to_port: Option<crate::PortRange>,
        priority: u32,
        managed_resource: Option<String>,
    },
    /// The filter accept a `dnat` or `redirect` entry derives for its
    /// translated tuple (ADR-0007 4.7), on INPUT (a redirect, or a dnat to
    /// a target this host delivers locally) or FORWARD (a dnat to another
    /// host). It matches only connections that entry translated: `ct status
    /// dnat`, the original destination (`ct original ip daddr`, when the
    /// entry names one) and ports (`ct original proto-dst`), and the
    /// translated destination and port. It follows the explicit rules of its
    /// chain and precedes the exemptions and defaults, so an explicit deny
    /// still wins and a deny default does not close the translation.
    EnsureTranslationAccept {
        nat_id: String,
        path: PacketPath,
        family: AddressFamily,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_interfaces: Vec<InterfaceSelector>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_subnets: Vec<ipnet::IpNet>,
        /// The entry's original destination networks: its `cidr:` or
        /// `host:local-address:`, for `host:self` this host's IPv4 addresses
        /// at planning (Apply rechecks them live), empty for `any`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        original_destinations: Vec<ipnet::IpNet>,
        /// The entry's destination is `host:self` (`original_destinations`
        /// are then this host's addresses).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        original_local: bool,
        protocol: Protocol,
        original_ports: Vec<crate::PortRange>,
        /// The dnat target; `None` for a redirect (delivered locally).
        to_address: Option<std::net::Ipv4Addr>,
        /// A redirect's translated destination: this host's IPv4 addresses
        /// at planning (an address of the input interface), which Apply
        /// rechecks live (#65 stage-4 audit, H2). Empty for a dnat.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        redirect_targets: Vec<ipnet::IpNet>,
        translated_ports: Vec<crate::PortRange>,
        priority: u32,
        managed_resource: Option<String>,
    },
    Diagnostic {
        code: String,
        detail: String,
    },
}

/// ManyFW's own nat chains (ADR-0007 4.7): `dstnat` on prerouting at -110
/// and `srcnat` on postrouting at 90, before Docker's -100 and 100.
pub const MANAGED_DSTNAT_CHAIN_PRIORITY: i32 = -110;
pub const MANAGED_SRCNAT_CHAIN_PRIORITY: i32 = 90;
/// A shifted `to_port` range is emitted one rule per port (nft maps a port
/// range to a range without keeping the offset); at most this many ports.
pub const MAX_SHIFTED_NAT_PORTS: u32 = 1024;

/// One emitted rule of an [`PlanOperation::EnsureTranslation`]: the
/// destination ports it matches and the port it translates to (`None`:
/// the port is kept). A shifted range (`8000-8010` to `9000-9010`) is one
/// rule per port; every other entry one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationRule {
    pub ports: PortScope,
    pub to_port: Option<u16>,
}

/// The emitted rules of a translation entry, in order; `None` for a
/// mapping this build does not emit (a shifted range of more than
/// [`MAX_SHIFTED_NAT_PORTS`] ports, or ranges that do not line up).
pub fn translation_rules(
    ports: &PortScope,
    to_port: Option<crate::PortRange>,
) -> Option<Vec<TranslationRule>> {
    let Some(to) = to_port else {
        return Some(vec![TranslationRule {
            ports: ports.clone(),
            to_port: None,
        }]);
    };
    if to.start == to.end {
        return Some(vec![TranslationRule {
            ports: ports.clone(),
            to_port: Some(to.start),
        }]);
    }
    let PortScope::Specific(ranges) = ports else {
        return None;
    };
    let [range] = ranges.as_slice() else {
        return None;
    };
    if range.end < range.start || to.end < to.start || range.end - range.start != to.end - to.start
    {
        return None;
    }
    // The identity mapping keeps the port.
    if *range == to {
        return Some(vec![TranslationRule {
            ports: ports.clone(),
            to_port: None,
        }]);
    }
    if u32::from(range.end - range.start) + 1 > MAX_SHIFTED_NAT_PORTS {
        return None;
    }
    Some(
        (range.start..=range.end)
            .zip(to.start..=to.end)
            .map(|(from, to)| TranslationRule {
                ports: PortScope::Specific(vec![crate::PortRange {
                    start: from,
                    end: from,
                }]),
                to_port: Some(to),
            })
            .collect(),
    )
}

/// The destination ports a translation produces for `ports` and `to_port`.
pub fn translated_ports(
    ports: &PortScope,
    to_port: Option<crate::PortRange>,
) -> Vec<crate::PortRange> {
    match (to_port, ports) {
        (Some(to), _) => vec![to],
        (None, PortScope::Specific(ranges)) => ranges.clone(),
        (None, _) => Vec::new(),
    }
}

/// One container bridge link, as correlated with its Docker network.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BridgeLink {
    pub name: String,
    pub ifindex: u32,
}

/// Correlates every bridge-driver Docker network with the link of its
/// bridge in this network namespace (#65 stage-2 audit): exactly one link of
/// that name, of kind `bridge`, holding each of the network's IPAM gateways
/// with that subnet's prefix length. The name alone is Docker's view; the
/// gateway addresses tie the link to that network. A network that reports no
/// gateway, an unresolved bridge, a missing or non-bridge link, or a gateway
/// the link does not hold is refused, with the reason.
pub fn correlate_container_bridges(
    networks: &docker::NetworkDiscovery,
    interfaces: &[crate::host::NetworkInterface],
    addresses: &[crate::host::InterfaceAddress],
) -> Result<Vec<BridgeLink>, String> {
    if networks.outcome != docker::CollectionOutcome::Complete {
        return Err(format!(
            "the Docker network observation is {:?}",
            networks.outcome
        ));
    }
    let mut links = BTreeSet::new();
    for network in &networks.networks {
        let name = match &network.bridge {
            docker::NetworkBridge::Interface(name) => name,
            docker::NetworkBridge::NotApplicable => continue,
            docker::NetworkBridge::Unresolved(reason) => {
                return Err(format!(
                    "the bridge of Docker network {} cannot be resolved: {reason}",
                    network.name
                ));
            }
        };
        let matching = interfaces
            .iter()
            .filter(|interface| interface.name == *name)
            .collect::<Vec<_>>();
        let [link] = matching.as_slice() else {
            return Err(format!(
                "Docker network {} names bridge {name}, which is not one link in this network namespace",
                network.name
            ));
        };
        if link.kind.as_deref() != Some("bridge") {
            return Err(format!(
                "Docker network {} names {name}, which is not a bridge link (kind {})",
                network.name,
                link.kind.as_deref().unwrap_or("unknown")
            ));
        }
        if network.gateways.is_empty() {
            return Err(format!(
                "Docker network {} reports no gateway, so its bridge {name} cannot be correlated with it",
                network.name
            ));
        }
        for gateway in &network.gateways {
            let prefixes = network
                .subnets
                .iter()
                .filter(|subnet| subnet.contains(gateway))
                .map(ipnet::IpNet::prefix_len)
                .collect::<BTreeSet<_>>();
            let held = addresses.iter().any(|address| {
                address.address == *gateway
                    && address.interface_index == Some(link.index)
                    && address
                        .prefix_length
                        .is_some_and(|prefix| prefixes.contains(&prefix))
            });
            if !held {
                return Err(format!(
                    "bridge {name} (ifindex {}) does not hold gateway {gateway} of Docker network {} with its subnet's prefix",
                    link.index, network.name
                ));
            }
        }
        links.insert(BridgeLink {
            name: name.clone(),
            ifindex: link.index,
        });
    }
    let links = links.into_iter().collect::<Vec<_>>();
    if links
        .iter()
        .map(|link| &link.name)
        .collect::<BTreeSet<_>>()
        .len()
        != links.len()
    {
        return Err("one bridge name maps to more than one link".into());
    }
    Ok(links)
}

/// Serde predicate for the boxed, optional lists of an operation.
#[allow(clippy::borrowed_box)]
fn boxed_vec_is_empty<T>(values: &Box<Vec<T>>) -> bool {
    values.is_empty()
}

/// A schema v2 path's destination match: networks and output interfaces.
type DestinationMatch = (Vec<ipnet::IpNet>, Vec<InterfaceSelector>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    Capability {
        name: String,
        state: CapabilityState,
    },
    Ownership {
        resource: String,
        owner: Ownership,
    },
    Unknown {
        detail: String,
    },
    MissingHook {
        hook: Hook,
    },
    MissingPriority {
        hook: Hook,
    },
    ObservationIncomplete {
        detail: String,
    },
    /// A policy schema v2 construct that a later stage of #65 (ADR-0007
    /// "Delivery") implements. Until then the planner blocks it, so a v2
    /// policy can never change what Apply does.
    NotYetSupported {
        stage: u32,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanApplicability {
    Applicable,
    Blocked { reasons: Vec<BlockReason> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticPlan {
    pub version: u32,
    pub applicability: PlanApplicability,
    pub operations: Vec<PlanOperation>,
    pub preconditions: Preconditions,
    pub ownership: Vec<OwnershipBoundary>,
    pub unknowns: Vec<String>,
    pub explanations: Vec<String>,
    /// Typed provenance for the `unknowns` entries that only name a family
    /// with unknown plan-time local sources (see [`LocalSourceAdvisory`]).
    /// Absent from plans without one, so their JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_source_advisories: Vec<LocalSourceAdvisory>,
    /// Every observed Docker publication a schema v2 FORWARD deny default
    /// closes (ADR-0007 4.5), with the allow rules that reopen it for their
    /// sources (empty: closed to forwarded traffic except from the exempted
    /// container bridges; see [`ClosureCoverage`]). Absent from plans without a
    /// FORWARD default, so their JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_default_closures: Vec<PublicationClosure>,
    /// Every explicit OUTPUT deny or reject that may cut DNS, NTP, or HTTP/
    /// HTTPS package and registry pulls (ADR-0007 4.8): warnings, never
    /// refusals. Absent from plans without one, so their JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_warnings: Vec<OutputCutWarning>,
    /// Warnings of the plan's NAT entries: a srcnat entry whose match covers
    /// connections this host originates (they cross postrouting too; #65
    /// stage-4 audit, L4), and a redirect or dnat whose derived accept cannot
    /// admit every connection to a port it keeps (see
    /// [`kept_port_warnings`]). Absent without one, so other plans' JSON is
    /// unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat_warnings: Vec<String>,
    /// Warnings of the INPUT default (owner decision, 2026-12-09): a deny
    /// default closes IPv6 INPUT even for a policy with no IPv6 INPUT allow,
    /// on a host that has IPv6 addresses (see [`input_default_warnings`]).
    /// Absent without one, so other plans' JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_warnings: Vec<String>,
}

/// A service an explicit OUTPUT deny may cut (ADR-0007 4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputService {
    /// TCP/UDP 53 to the nameservers in `/etc/resolv.conf`, or to any
    /// address when the stub resolver is local or the nameservers unknown.
    Dns,
    /// UDP 123.
    Ntp,
    /// TCP 80/443: HTTP/HTTPS package and registry pulls.
    PackagePulls,
    /// ICMPv6 to the destinations IPv6 neighbour discovery uses (link-local
    /// `fe80::/10`, the `ff02::/16` all-nodes, all-routers, and
    /// solicited-node groups): OUTPUT has no neighbour-discovery exception.
    NeighbourDiscovery,
}

/// One explicit OUTPUT deny (or reject) that may cut `service`, for the
/// families it is planned for. Reported before mutation by `plan`, the dry
/// run, and Apply (which recomputes it from the live `/etc/resolv.conf`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputCutWarning {
    pub rule_id: String,
    pub service: OutputService,
    pub families: Vec<AddressFamily>,
    /// Why, in words (what the rule matches, and the nameservers it was
    /// judged against for DNS).
    pub detail: String,
}

impl OutputCutWarning {
    /// One line for the operator.
    pub fn rendered(&self) -> String {
        format!(
            "output deny rule {} may cut {}: {}",
            self.rule_id,
            match self.service {
                OutputService::Dns => "DNS",
                OutputService::Ntp => "NTP",
                OutputService::PackagePulls => "HTTP/HTTPS package and registry pulls",
                OutputService::NeighbourDiscovery => "IPv6 neighbour discovery",
            },
            self.detail
        )
    }
}

/// Whether `ports` admits `port` for a transport rule.
fn ports_admit(ports: &PortScope, port: u16) -> bool {
    match ports {
        PortScope::Any => true,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| range.start <= port && port <= range.end),
        PortScope::NotApplicable => false,
    }
}

/// The ADR-0007 4.8 warnings for every explicit OUTPUT deny or reject in
/// `operations`, judged against `resolvers` (the observed
/// `/etc/resolv.conf`) and this host's `local` addresses (a nameserver on
/// one of them, or on loopback, is a local stub whose upstream servers may
/// be any address). A deny "may cut" a service when its own match covers
/// it; an earlier allow that shadows part of it is not subtracted.
pub fn output_cut_warnings(
    operations: &[PlanOperation],
    resolvers: &crate::host::ResolverObservation,
    local: &[IpAddr],
) -> Vec<OutputCutWarning> {
    use crate::host::ResolverObservation;
    use std::collections::BTreeMap;
    // Per rule and service, each family's own detail (a v4 and a v6
    // operation of one rule may cover different nameservers).
    let mut found = BTreeMap::<(String, OutputService), BTreeMap<AddressFamily, String>>::new();
    for operation in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            path: PacketPath::Output,
            action: Action::Deny | Action::Reject,
            family,
            protocol,
            ports,
            destination,
            destination_subnets,
            destination_interfaces,
            ..
        } = operation
        else {
            continue;
        };
        let what = match destination {
            Selector::Any => "any address".to_owned(),
            _ if !destination_subnets.is_empty() => destination_subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            _ if !destination_interfaces.is_empty() => format!(
                "any address routed out of {}",
                destination_interfaces
                    .iter()
                    .map(|interface| match interface {
                        InterfaceSelector::Exact(name) | InterfaceSelector::Glob(name) =>
                            name.as_str(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            // No other OUTPUT destination is planned (a `docker:` one is
            // refused); judged as any address.
            _ => "its destination".to_owned(),
        };
        let in_family = |address: &IpAddr| address.is_ipv4() == (*family == AddressFamily::Ipv4);
        // Whether the rule's destination may hold `address` (a zone of
        // interfaces only may route to any address).
        let may_hold = |address: &IpAddr| match destination {
            Selector::Any => true,
            _ if !destination_subnets.is_empty() => destination_subnets
                .iter()
                .any(|network| network.contains(address)),
            _ => true,
        };
        let mut record = |service, detail: String| {
            found
                .entry((rule_id.clone(), service))
                .or_default()
                .insert(*family, detail);
        };
        let transport = matches!(protocol, Protocol::Tcp | Protocol::Udp);
        if transport && ports_admit(ports, 53) {
            let protocol_name = if *protocol == Protocol::Tcp {
                "TCP"
            } else {
                "UDP"
            };
            let judged = match resolvers {
                ResolverObservation::Nameservers(servers) => {
                    let stub = if servers.is_empty() {
                        Some("/etc/resolv.conf lists no nameserver, so the resolver defaults to a local one (127.0.0.1)".to_owned())
                    } else {
                        servers
                            .iter()
                            .find(|server| server.is_loopback() || local.contains(server))
                            .map(|server| {
                                format!(
                                    "the stub resolver in /etc/resolv.conf ({server}) is local, so its upstream servers may be any address"
                                )
                            })
                    };
                    match stub {
                        Some(note) => Some(note),
                        None => {
                            let held = servers
                                .iter()
                                .filter(|server| in_family(server) && may_hold(server))
                                .map(ToString::to_string)
                                .collect::<Vec<_>>();
                            (!held.is_empty()).then(|| {
                                format!(
                                    "it covers the nameserver(s) {} of /etc/resolv.conf",
                                    held.join(", ")
                                )
                            })
                        }
                    }
                }
                ResolverObservation::Unreadable(reason) => Some(format!(
                    "/etc/resolv.conf could not be read ({reason}), so the nameservers may be any address"
                )),
                ResolverObservation::NotObserved => Some(
                    "/etc/resolv.conf was not observed, so the nameservers may be any address"
                        .to_owned(),
                ),
            };
            if let Some(note) = judged {
                record(
                    OutputService::Dns,
                    format!("it matches {protocol_name} port 53 to {what}; {note}"),
                );
            }
        }
        if *protocol == Protocol::Udp && ports_admit(ports, 123) {
            record(
                OutputService::Ntp,
                format!("it matches UDP port 123 to {what}"),
            );
        }
        // IPv6 neighbour discovery: router and neighbour solicitations go to
        // `ff02::/16` groups or link-local addresses, and advertisements and
        // unicast probes to link-local (or on-link) addresses. ManyFW's
        // output chain has no neighbour-discovery exception (its INPUT one
        // does not cover OUTPUT), so an ICMPv6 deny covering those
        // destinations may cut this host's IPv6 on the link (#65 stage-3
        // audit, N2). Reported, never refused: the operator wrote the deny.
        if *protocol == Protocol::Icmpv6 && *family == AddressFamily::Ipv6 {
            let discovery: [ipnet::IpNet; 2] = [
                "ff02::/16".parse().expect("valid network"),
                "fe80::/10".parse().expect("valid network"),
            ];
            let overlaps = |network: &ipnet::IpNet| {
                discovery.iter().any(|group| {
                    group.contains(&network.network()) || network.contains(&group.network())
                })
            };
            let covers = match destination {
                Selector::Any => true,
                _ if !destination_subnets.is_empty() => destination_subnets.iter().any(overlaps),
                // A zone of interfaces only, or anything else: any address.
                _ => true,
            };
            if covers {
                record(
                    OutputService::NeighbourDiscovery,
                    format!(
                        "it matches ICMPv6 to {what}, which covers the link-local and ff02::/16 destinations of neighbour and router solicitations and advertisements; ManyFW's OUTPUT chain has no neighbour-discovery exception, so this host may lose IPv6 connectivity on the link"
                    ),
                );
            }
        }
        if *protocol == Protocol::Tcp && (ports_admit(ports, 80) || ports_admit(ports, 443)) {
            record(
                OutputService::PackagePulls,
                format!(
                    "it matches TCP port {} to {what}",
                    match (ports_admit(ports, 80), ports_admit(ports, 443)) {
                        (true, true) => "80 and 443",
                        (true, false) => "80",
                        _ => "443",
                    }
                ),
            );
        }
    }
    found
        .into_iter()
        .map(|((rule_id, service), details)| {
            let distinct = details.values().collect::<BTreeSet<_>>();
            let detail = if distinct.len() == 1 {
                details.values().next().cloned().unwrap_or_default()
            } else {
                details
                    .iter()
                    .map(|(family, detail)| {
                        format!(
                            "{}: {detail}",
                            match family {
                                AddressFamily::Ipv4 => "IPv4",
                                AddressFamily::Ipv6 => "IPv6",
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            OutputCutWarning {
                rule_id,
                service,
                families: details.into_keys().collect(),
                detail,
            }
        })
        .collect()
}

/// One Docker publication a v2 FORWARD deny default closes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationClosure {
    /// The container's logical identity, or `container:<id>` without one.
    pub identity: String,
    pub family: AddressFamily,
    pub protocol: docker::TransportProtocol,
    /// The published host address (`None`: every address of the family).
    pub host_address: Option<IpAddr>,
    pub host_port: u16,
    pub container_port: u16,
    /// The allow rules that admit it for their sources, by effective first
    /// match: no covering deny precedes them.
    pub allowed_by: Vec<String>,
    /// What the first-match FORWARD rules leave of it.
    pub coverage: ClosureCoverage,
}

/// What the FORWARD rules leave of a publication the deny default closes.
///
/// The default closes *forwarded* traffic only, and never what the forward
/// exemption accepts: a publication stays reachable from the exempted
/// container bridges (containers of other Docker networks, and hairpin
/// connections from the container's own bridge when Docker translates
/// them), and from this host itself (locally generated traffic crosses
/// OUTPUT, never FORWARD). It is never "closed to every source".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureCoverage {
    /// No allow covers it: closed to forwarded traffic, except from the
    /// exempted container bridges (and traffic from this host).
    Closed,
    /// No allow covers it beyond the sources of `allowed_by`: closed to
    /// other forwarded traffic, with the same exceptions as `Closed`.
    Reopened,
    /// An allow that may cover it is preceded by a covering deny, or may
    /// not cover it (an interface pattern, an unresolved bridge): which
    /// sources still reach it is not proved.
    Uncertain { reason: String },
}

impl PublicationClosure {
    /// One line for the operator.
    pub fn rendered(&self) -> String {
        let protocol = match self.protocol {
            docker::TransportProtocol::Tcp => "tcp",
            docker::TransportProtocol::Udp => "udp",
        };
        let address = self.host_address.map_or_else(
            || {
                match self.family {
                    AddressFamily::Ipv4 => "0.0.0.0",
                    AddressFamily::Ipv6 => "[::]",
                }
                .to_owned()
            },
            |address| match address {
                IpAddr::V6(address) => format!("[{address}]"),
                IpAddr::V4(address) => address.to_string(),
            },
        );
        let state = match &self.coverage {
            ClosureCoverage::Closed => {
                "closed to forwarded traffic, except from the exempted container bridges (and traffic from this host)"
                    .to_owned()
            }
            ClosureCoverage::Reopened => format!(
                "closed to forwarded traffic, except from the sources of rule(s) {} and from the exempted container bridges (and traffic from this host)",
                self.allowed_by.join(", ")
            ),
            ClosureCoverage::Uncertain { reason } => format!(
                "coverage uncertain ({reason}){}",
                if self.allowed_by.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; reopened at least for the sources of rule(s) {}",
                        self.allowed_by.join(", ")
                    )
                }
            ),
        };
        format!(
            "{} {address}:{}/{protocol} (container port {}): {state}",
            self.identity, self.host_port, self.container_port
        )
    }
}

/// Whether a FORWARD rule matches a publication's forwarded traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Covers {
    Yes,
    Maybe,
    No,
}

/// Whether FORWARD `operation` matches the publication's translated
/// traffic: a `host:published` rule whose ports admit its host port (no
/// loopback publication), a Docker rule for that exact publication, or a `cidr:`/`zone:`
/// rule whose networks hold a container address, whose protocol and ports
/// admit the container port, and whose output interfaces (if any) include
/// the container's bridge (`bridges`; `None` when unresolved).
#[allow(clippy::too_many_arguments)]
fn rule_covers_publication(
    operation: &PlanOperation,
    family: AddressFamily,
    protocol: Protocol,
    host_address: Option<IpAddr>,
    host_port: u16,
    container_port: u16,
    targets: &[IpAddr],
    bridges: Option<&BTreeSet<String>>,
) -> Covers {
    let PlanOperation::EnsureRule {
        path: PacketPath::Forward,
        family: rule_family,
        protocol: rule_protocol,
        destination,
        host_port: rule_host_port,
        container_port: rule_container_port,
        host_address: rule_host_address,
        ports,
        destination_subnets,
        destination_interfaces,
        excluded_destination_interfaces,
        ..
    } = operation
    else {
        return Covers::No;
    };
    if *rule_family != family || *rule_protocol != protocol {
        return Covers::No;
    }
    if crate::is_host_published(destination) {
        let loopback = host_address.is_some_and(|address| address.is_loopback());
        return if !loopback && published::port_in(ports, host_port) {
            Covers::Yes
        } else {
            Covers::No
        };
    }
    // A rule that excludes the container's bridge as output interface (a
    // `docker:` source's, #65 stage 5) never reaches it; with the bridge
    // unresolved it may not.
    if !excluded_destination_interfaces.is_empty() {
        match bridges {
            Some(bridges)
                if bridges
                    .iter()
                    .any(|bridge| excluded_destination_interfaces.contains(bridge)) =>
            {
                return Covers::No;
            }
            None => return Covers::Maybe,
            Some(_) => {}
        }
    }
    if matches!(destination, Selector::Docker(_)) && destination_subnets.is_empty() {
        let same = *rule_host_port == Some(host_port)
            && *rule_container_port == Some(container_port)
            && (**rule_host_address).filter(|address| !address.is_unspecified()) == host_address;
        return if same { Covers::Yes } else { Covers::No };
    }
    if destination_subnets.is_empty()
        || !targets.iter().any(|target| {
            destination_subnets
                .iter()
                .any(|network| network.contains(target))
        })
    {
        return Covers::No;
    }
    let port_admitted = match ports {
        PortScope::Any => true,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| range.start <= container_port && container_port <= range.end),
        PortScope::NotApplicable => false,
    };
    if !port_admitted {
        return Covers::No;
    }
    if destination_interfaces.is_empty() {
        return Covers::Yes;
    }
    let Some(bridges) = bridges else {
        return Covers::Maybe;
    };
    if destination_interfaces.iter().any(
        |interface| matches!(interface, InterfaceSelector::Exact(name) if bridges.contains(name)),
    ) {
        Covers::Yes
    } else if destination_interfaces
        .iter()
        .any(|interface| matches!(interface, InterfaceSelector::Glob(_)))
    {
        Covers::Maybe
    } else {
        Covers::No
    }
}

/// The allows effective for one attachment of a publication (an allow that
/// covers it with no covering non-allow rule before it in `forward_rules`,
/// which are in emitted order), and the doubts: an allow a covering rule
/// precedes, or one that may not match it.
#[allow(clippy::too_many_arguments)]
fn attachment_coverage(
    forward_rules: &[&PlanOperation],
    family: AddressFamily,
    protocol: Protocol,
    host_address: Option<IpAddr>,
    host_port: u16,
    container_port: u16,
    addresses: &[IpAddr],
    bridges: Option<&BTreeSet<String>>,
) -> (BTreeSet<String>, Vec<String>) {
    let covering = forward_rules
        .iter()
        .filter_map(|operation| {
            let covers = rule_covers_publication(
                operation,
                family,
                protocol,
                host_address,
                host_port,
                container_port,
                addresses,
                bridges,
            );
            match operation {
                PlanOperation::EnsureRule {
                    rule_id, action, ..
                } if covers != Covers::No => Some((rule_id, *action, covers)),
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    let mut effective = BTreeSet::new();
    let mut doubtful = Vec::new();
    for (position, (rule_id, action, covers)) in covering.iter().enumerate() {
        if *action != Action::Allow {
            continue;
        }
        let preceding_deny = covering[..position]
            .iter()
            .find(|(_, other_action, _)| *other_action != Action::Allow);
        match (covers, preceding_deny) {
            (Covers::Yes, None) => {
                effective.insert((*rule_id).clone());
            }
            (_, Some((deny, ..))) => {
                doubtful.push(format!("rule {deny} precedes allow rule {rule_id}"))
            }
            (_, None) => doubtful.push(format!("allow rule {rule_id} may not match it")),
        }
    }
    (effective, doubtful)
}

/// The publications a v2 FORWARD deny default closes (see
/// [`PublicationClosure`]), by the effective first-match FORWARD rules;
/// empty without a FORWARD deny default. Apply recomputes it on live Docker
/// and refuses a plan whose list differs (a publication added after
/// planning, even on an unchanged bridge).
pub fn publication_closures(
    operations: &[PlanOperation],
    docker: &docker::DockerDiscoveryResult,
) -> Vec<PublicationClosure> {
    let closes = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::SetManagedDefault {
                action: Action::Deny,
                path: PacketPath::Forward,
                ..
            }
        )
    });
    if !closes {
        return Vec::new();
    }
    let mut forward_rules = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    // The order the layout emits them in: the plan's operation order
    // (priority, then rule id, then the rest of the key), so rules of equal
    // priority are first-match ordered exactly as written.
    forward_rules.sort_by_key(|operation| operation_sort_key(operation));
    let mut closures = Vec::new();
    for container in &docker.containers {
        if container.lifecycle != docker::LifecycleState::Running {
            continue;
        }
        let identity = container.logical_identity.as_ref().map_or_else(
            || format!("container:{}", container.instance.id),
            |identity| identity.value.clone(),
        );
        for endpoint in &container.observed_endpoints {
            if endpoint.network_mode == docker::NetworkMode::Host
                || endpoint.mechanism == docker::PublicationMechanism::UserlandProxy
            {
                continue;
            }
            // An endpoint of an unreported family is listed for each family
            // its host address allows.
            let families = match (endpoint.family, endpoint.host.address) {
                (docker::IpFamily::Ipv4, _) => vec![AddressFamily::Ipv4],
                (docker::IpFamily::Ipv6, _) => vec![AddressFamily::Ipv6],
                (docker::IpFamily::Unspecified, Some(address)) if address.is_ipv4() => {
                    vec![AddressFamily::Ipv4]
                }
                (docker::IpFamily::Unspecified, Some(_)) => vec![AddressFamily::Ipv6],
                (docker::IpFamily::Unspecified, None) => {
                    vec![AddressFamily::Ipv4, AddressFamily::Ipv6]
                }
            };
            let host_address = endpoint
                .host
                .address
                .filter(|address| !address.is_unspecified());
            let protocol = match endpoint.protocol {
                docker::TransportProtocol::Tcp => Protocol::Tcp,
                docker::TransportProtocol::Udp => Protocol::Udp,
            };
            for family in families {
                let in_family =
                    |address: &IpAddr| address.is_ipv4() == (family == AddressFamily::Ipv4);
                let targets = endpoint
                    .container_addresses
                    .iter()
                    .filter(|target| in_family(&target.address))
                    .collect::<Vec<_>>();
                // Each attachment (address and the bridge of its own
                // network) is evaluated on its own: a rule must hold the
                // address and name the bridge of the same attachment.
                let attachments = if targets.is_empty() {
                    vec![(
                        Vec::new(),
                        docker.networks.as_ref().map(|_| BTreeSet::new()),
                    )]
                } else {
                    targets
                        .iter()
                        .map(|target| {
                            (
                                vec![target.address],
                                docker.networks.as_ref().and_then(|networks| {
                                    networks
                                        .bridge_of(&target.network)
                                        .map(|bridge| BTreeSet::from([bridge]))
                                }),
                            )
                        })
                        .collect::<Vec<_>>()
                };
                let per_attachment = attachments
                    .iter()
                    .map(|(addresses, bridges)| {
                        attachment_coverage(
                            &forward_rules,
                            family,
                            protocol,
                            host_address,
                            endpoint.host.port,
                            endpoint.container_port,
                            addresses,
                            bridges.as_ref(),
                        )
                    })
                    .collect::<Vec<_>>();
                // Docker translates to one attachment; an allow effective
                // for only some of them may not match the translated one.
                let mut effective = per_attachment
                    .first()
                    .map(|(effective, _)| effective.clone())
                    .unwrap_or_default();
                for (other, _) in &per_attachment[1..] {
                    effective = effective.intersection(other).cloned().collect();
                }
                let mut doubtful = per_attachment
                    .iter()
                    .flat_map(|(_, doubtful)| doubtful.iter().cloned())
                    .collect::<BTreeSet<_>>();
                for (partial, _) in &per_attachment {
                    for rule_id in partial.difference(&effective) {
                        doubtful.insert(format!(
                            "allow rule {rule_id} covers only some of the container's network attachments"
                        ));
                    }
                }
                let doubtful = doubtful.into_iter().collect::<Vec<_>>();
                let allowed_by = effective.into_iter().collect::<Vec<_>>();
                let coverage = if !doubtful.is_empty() {
                    ClosureCoverage::Uncertain {
                        reason: doubtful.join("; "),
                    }
                } else if allowed_by.is_empty() {
                    ClosureCoverage::Closed
                } else {
                    ClosureCoverage::Reopened
                };
                closures.push(PublicationClosure {
                    identity: identity.clone(),
                    family,
                    protocol: endpoint.protocol,
                    host_address,
                    host_port: endpoint.host.port,
                    container_port: endpoint.container_port,
                    allowed_by,
                    coverage,
                });
            }
        }
    }
    closures.sort_by_key(|closure| format!("{closure:?}"));
    closures.dedup();
    closures
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDiagnostic {
    pub code: String,
    pub detail: String,
    /// Context that qualifies how the finding was reached (the
    /// unknown-local-sources reason), kept apart from `detail` so equal
    /// findings deduplicate whichever path produced them.
    pub notes: Vec<String>,
    /// What the finding is about.
    pub subject: ConflictSubject,
}

/// What a blocking finding is about. Every one blocks Apply, the dry run,
/// and `status`; only a boot restore tells them apart, and every subject but
/// [`ConflictSubject::ShadowedAllow`] refuses there too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictSubject {
    /// A foreign drop or reject, a drop policy included, reaches (definitely
    /// or possibly) traffic that an allow rule of the plan accepts. Such a
    /// rule can only make the host refuse more.
    ShadowedAllow {
        rule_id: String,
        /// Each foreign drop, or chain policy, the finding speaks of (the
        /// `ip` and `ip6` ones read the same) with the address family of the
        /// traffic (one `inet` statement sees both), and whether it reached
        /// that traffic without depending on a rewrite, a hook the analysis
        /// cannot place, or a host observation it lacks. A boot restore needs
        /// that of every one, from this path or another.
        statements: std::collections::BTreeMap<(usize, AddressFamily), bool>,
    },
    /// Anything else, an unknown effect included.
    Other,
}

/// An allow rule that foreign drops or rejects shadow, with the first
/// finding about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedAllow {
    pub rule: String,
    pub finding: String,
}

impl ConflictDiagnostic {
    /// The detail with its notes, as reported.
    pub fn rendered(&self) -> String {
        let mut text = self.detail.clone();
        for note in &self.notes {
            text.push_str(&format!(" [{note}]"));
        }
        text
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConflictAnalysis {
    pub blocking: Vec<ConflictDiagnostic>,
    pub informational: Vec<String>,
}

impl ConflictAnalysis {
    /// The allow rules that foreign drops or rejects shadow, when that is all
    /// that blocks: empty when nothing does, `None` when any finding is about
    /// anything else.
    pub fn only_shadowed_allows(&self) -> Option<Vec<ShadowedAllow>> {
        // The drops of each allow that stand on their own.
        let standing = self
            .blocking
            .iter()
            .filter_map(|finding| match &finding.subject {
                ConflictSubject::ShadowedAllow {
                    rule_id,
                    statements,
                } => Some(
                    statements
                        .iter()
                        .filter(|(_, stands)| **stands)
                        .map(move |(reached, _)| (rule_id.as_str(), *reached)),
                ),
                ConflictSubject::Other => None,
            })
            .flatten()
            .collect::<std::collections::BTreeSet<_>>();
        let mut shadowed: Vec<ShadowedAllow> = Vec::new();
        for finding in &self.blocking {
            let ConflictSubject::ShadowedAllow {
                rule_id,
                statements,
            } = &finding.subject
            else {
                return None;
            };
            if statements
                .keys()
                .any(|reached| !standing.contains(&(rule_id.as_str(), *reached)))
            {
                return None;
            }
            if !shadowed.iter().any(|allow| allow.rule == *rule_id) {
                shadowed.push(ShadowedAllow {
                    rule: rule_id.clone(),
                    finding: finding.rendered(),
                });
            }
        }
        shadowed.sort_by(|left, right| left.rule.cmp(&right.rule));
        Some(shadowed)
    }

    /// The refusal for the first blocking finding, carrying every distinct
    /// note of the analysis once, whichever finding sorts first.
    pub fn refusal(&self) -> Option<String> {
        let first = self.blocking.first()?;
        let mut notes = self
            .blocking
            .iter()
            .flat_map(|finding| finding.notes.iter())
            .collect::<Vec<_>>();
        notes.sort();
        notes.dedup();
        Some(
            ConflictDiagnostic {
                notes: notes.into_iter().cloned().collect(),
                ..first.clone()
            }
            .rendered(),
        )
    }
}

impl DiagnosticPlan {
    /// Whether an `unknowns` entry is exactly the rendering of one of this
    /// plan's typed local-source advisories for a family a planned allow
    /// uses. Any other text, whatever its wording, is a free-text unknown.
    pub(crate) fn is_local_source_advisory(&self, unknown: &str) -> bool {
        self.local_source_advisories.iter().any(|advisory| {
            advisory.rendered() == unknown
                && self.operations.iter().any(|operation| {
                    matches!(
                        operation,
                        PlanOperation::EnsureRule {
                            action: Action::Allow,
                            family,
                            ..
                        } if *family == advisory.family
                    )
                })
        })
    }

    /// Returns whether the exact normalized input represented by this plan is
    /// still present. Any policy, discovery, backend, or capability change
    /// invalidates the comparison token. Future application must additionally
    /// re-read critical backend state immediately before mutation.
    pub fn matches_input(&self, input: &PlannerInput) -> bool {
        self.preconditions.input_fingerprint == precondition_fingerprint(input)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Planner;

impl Planner {
    pub fn plan(input: &PlannerInput) -> DiagnosticPlan {
        plan(input)
    }
}

pub fn plan(input: &PlannerInput) -> DiagnosticPlan {
    let backend = &input.backend;
    let mut reasons = Vec::new();
    let mut unknowns = Vec::new();
    if backend.observation.backend == BackendKind::Nftables {
        match &backend.nft_runtime {
            Some(capability) => {
                for detail in capability.blocking_diagnostics() {
                    reasons.push(BlockReason::ObservationIncomplete { detail });
                }
            }
            None => reasons.push(BlockReason::ObservationIncomplete {
                detail: "nftables runtime capability was not observed".into(),
            }),
        }
    }
    let observation = &input.observation;
    let docker_snapshot = observation.docker();
    let host_snapshot = observation.host();
    let verified_forward_drop_plan = is_verified_forward_drop_plan(&input.policy, &docker_snapshot);
    // The historical carve-out from the chain-ordering gates (several
    // foreign priorities on a hook, a repeated priority, iptables-save's
    // missing priorities, unresolved foreign ownership) for a verified
    // drop-only Docker FORWARD plan is schema v1's. A schema v2 plan, allow
    // default and explicit drops included, keeps the gates unless its
    // foreign ruleset is fully read (`ordered_by_analysis`).
    let v1_ordering_carve_out = verified_forward_drop_plan && input.policy.version == 1;
    let policy_needs_docker = input.policy.rules.iter().any(|rule| {
        matches!(rule.destination, Selector::Docker(_))
            || matches!(rule.source, Selector::Docker(_))
    });
    // A `docker:` source is matched by identity: it keeps the strict Docker
    // gates. Any other consumer of Docker evidence reads publications,
    // addresses and networks, so a container with no identity (the only gap
    // of an otherwise complete observation) does not hide Docker from it, and
    // counts as an anonymous identity of its own. A policy that consumes no
    // Docker evidence at all skips the gates (#65 stage 6; owner decision
    // 2026-12-09, tiers 1 and 2).
    let docker_sources = input.policy.rules.iter().any(|rule| {
        matches!(rule.source, Selector::Docker(_)) && !crate::is_any_container(&rule.source)
    });
    if policy_needs_docker
        && !(if docker_sources {
            docker_snapshot.completeness == crate::docker::Completeness::Complete
                && docker_snapshot.outcome == crate::docker::CollectionOutcome::Complete
        } else {
            docker_complete_except_identities(&docker_snapshot)
        })
    {
        reasons.push(BlockReason::ObservationIncomplete {
            detail: "Docker observation is incomplete or unavailable".into(),
        });
        unknowns.push("Docker observation coverage is incomplete".into());
    }
    for (dimension, completeness, outcome) in [
        (
            "interfaces",
            host_snapshot.interfaces.completeness,
            host_snapshot.interfaces.outcome,
        ),
        (
            "addresses",
            host_snapshot.addresses.completeness,
            host_snapshot.addresses.outcome,
        ),
        (
            "listeners",
            host_snapshot.listeners.completeness,
            host_snapshot.listeners.outcome,
        ),
        (
            "routes",
            host_snapshot.routes.completeness,
            host_snapshot.routes.outcome,
        ),
    ] {
        let incomplete = completeness != crate::host::Completeness::Complete
            || outcome != crate::host::CollectionOutcome::Complete;
        let known_forward_route_limitations = dimension == "routes"
            && verified_forward_drop_plan
            && host_snapshot
                .routes
                .limitations
                .contains(&crate::host::Limitation::PolicyRoutingIncomplete)
            && host_snapshot.routes.limitations.iter().all(|limitation| {
                matches!(
                    limitation,
                    crate::host::Limitation::CurrentNamespaceOnly
                        | crate::host::Limitation::PolicyRoutingIncomplete
                        | crate::host::Limitation::UnsupportedDimension
                )
            });
        if incomplete && known_forward_route_limitations {
            unknowns.push(FORWARD_DROP_HOST_ROUTES_LIMITATION.into());
        } else if incomplete {
            reasons.push(BlockReason::ObservationIncomplete {
                detail: incomplete_host_detail(dimension, &host_snapshot),
            });
            unknowns.push(format!("host {dimension} coverage is incomplete"));
        }
    }
    // A published endpoint without an identity blocks only a policy with a
    // `docker:` source (matched by identity); every other policy reads it as
    // an anonymous identity, or never reads Docker at all.
    if docker_sources
        && docker_snapshot.containers.iter().any(|container| {
            !container.observed_endpoints.is_empty() && container.logical_identity.is_none()
        })
    {
        reasons.push(BlockReason::Unknown {
            detail: "an observed Docker endpoint has no resolved logical identity".into(),
        });
        unknowns.push("Docker endpoint identity is unresolved".into());
    }
    for rule in input
        .policy
        .rules
        .iter()
        .filter(|rule| matches!(rule.destination, Selector::Docker(_)))
    {
        let Selector::Docker(selector) = &rule.destination else {
            continue;
        };
        if !docker_snapshot.containers.iter().any(|container| {
            container.logical_identity.as_ref().is_some_and(|identity| {
                identity.value == *selector || identity.value == format!("docker:{selector}")
            })
        }) {
            reasons.push(BlockReason::Unknown {
                detail: format!("Docker target {selector} is unresolved"),
            });
            unknowns.push(format!("Docker target {selector} is unresolved"));
        }
    }
    block_v2_only_policy_constructs(&input.policy, &mut reasons, &mut unknowns);
    let mut ownership = backend
        .observation
        .resources
        .iter()
        .map(|r| {
            let own_chain = is_owned_table_resource(&backend.observation, r);
            OwnershipBoundary {
                resource: r.name.clone(),
                owner: if own_chain {
                    Ownership::Manyfw
                } else {
                    r.ownership
                },
                reason: if own_chain {
                    "a chain of the verified ManyFW-owned table".into()
                } else if r.ownership == Ownership::Manyfw {
                    "ownership is explicitly observed".into()
                } else {
                    "foreign resources are never rewritten".into()
                },
            }
        })
        .collect::<Vec<_>>();
    ownership.sort_by(|a, b| a.resource.cmp(&b.resource).then(a.owner.cmp(&b.owner)));

    if backend.capabilities.backend != backend.observation.backend
        || backend.capabilities.mode != backend.observation.mode
    {
        reasons.push(BlockReason::Unknown {
            detail: "capability identity does not match backend observation".into(),
        });
        unknowns.push("backend capability identity does not match observation".into());
    }
    if !backend_mode_matches_kind(backend.observation.backend, backend.observation.mode) {
        reasons.push(BlockReason::Unknown {
            detail: "backend kind and mode are an unsupported combination".into(),
        });
        unknowns.push("backend kind and mode combination is unknown".into());
    }
    require_capability(
        &mut reasons,
        &mut unknowns,
        "ownership_boundary",
        backend.capabilities.ownership_boundary,
    );
    require_capability(
        &mut reasons,
        &mut unknowns,
        "actions",
        backend.capabilities.actions,
    );
    require_capability(
        &mut reasons,
        &mut unknowns,
        "hook_priorities",
        backend.capabilities.hook_priorities,
    );
    require_capability(
        &mut reasons,
        &mut unknowns,
        "backend_observation",
        backend_observation_state(&backend.observation),
    );
    if backend
        .observation
        .hooks
        .iter()
        .any(|hook| hook.hook == Hook::Unknown || hook.present == CapabilityState::Unknown)
    {
        reasons.push(BlockReason::Unknown {
            detail: "backend observation contains an unknown hook".into(),
        });
        unknowns.push("backend hook semantics are unknown".into());
    }
    let mut operations = Vec::new();
    let mut required_hooks = BTreeSet::new();
    let mut required_priorities = BTreeSet::new();
    let mut policy_priorities = BTreeSet::new();
    // A schema v2 plan analysed on a fully read structured ruleset (every
    // statement of every rule read, nothing unanalysable: see
    // `ForeignRuleset::fully_read`, which Apply repeats on the live
    // listing): its conflict analysis places every foreign base chain by
    // hook and priority, with chains of the same or an unknown priority in
    // either order (`Position::may_precede`), and Apply repeats that
    // analysis live. Several chains on one hook, and iptables-save's missing
    // priority metadata (the iptables-nft chains are read from the nft
    // listing, with their priorities), are then ordered by the analysis
    // instead of refused here (#65 stage-2 audit, decision 2026-12-04). They
    // stay visible in the explanations. Every other plan, and any plan whose
    // ruleset holds an unreadable statement, keeps these gates.
    let ordered_by_analysis = input.policy.version == 2
        && backend
            .observation
            .ruleset
            .as_ref()
            .is_some_and(ForeignRuleset::fully_read);
    let mut ordering_notes = BTreeSet::new();
    for hook in [Hook::Input, Hook::Forward, Hook::Prerouting, Hook::Output] {
        let priorities = backend
            .observation
            .hooks
            .iter()
            .filter(|observation| observation.hook == hook)
            .filter_map(|observation| observation.priority)
            .collect::<BTreeSet<_>>();
        if priorities.len() > 1 && !v1_ordering_carve_out {
            if ordered_by_analysis {
                ordering_notes.insert(format!(
                    "foreign base chains at several priorities on the {hook:?} hook ({}) are ordered by the conflict analysis",
                    priorities
                        .iter()
                        .map(i32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            } else {
                reasons.push(BlockReason::Unknown {
                    detail: format!("conflicting priorities observed for {:?} hook", hook),
                });
                unknowns.push(format!("{:?} hook priority is conflicting", hook));
            }
        }
    }
    let v2 = input.policy.version == 2;
    // What this host delivers locally, by the rule Apply applies live: a v2
    // destination network that may be delivered here is also planned on
    // INPUT.
    let planning_local_delivery = paths::plan_local_delivery(&host_snapshot);
    for rule in &input.policy.rules {
        policy_priorities.insert(rule.priority);
        match v2_only_rule_shape(&input.policy, rule) {
            Some((Some(stage), detail)) => {
                reasons.push(BlockReason::NotYetSupported { stage, detail });
                continue;
            }
            Some((None, detail)) => {
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
                continue;
            }
            None => {}
        }
        if let Some(detail) = unresolved_v2_host(&input.policy, rule)
            .or_else(|| disjoint_family_detail(&input.policy, rule))
        {
            reasons.push(BlockReason::Unknown {
                detail: detail.clone(),
            });
            unknowns.push(detail);
            continue;
        }
        if let Some(detail) = intent_rule_refusal(&input.policy, rule, &host_snapshot) {
            reasons.push(BlockReason::Unknown {
                detail: detail.clone(),
            });
            unknowns.push(detail);
            continue;
        }
        // `docker:*`: any container, by the bridge it arrives from.
        let container_ingress = if crate::is_any_container(&rule.source) {
            match plan_container_ingress(&docker_snapshot, &host_snapshot) {
                Ok(exact) => Some(exact),
                Err(reason) => {
                    let detail = format!(
                        "rule {}: its docker:* source cannot be planned: {reason}",
                        rule.id
                    );
                    reasons.push(BlockReason::Unknown {
                        detail: detail.clone(),
                    });
                    unknowns.push(detail);
                    continue;
                }
            }
        } else {
            None
        };
        // Schema v2 `docker:` source (ADR-0007 4.6, #65 stage 5): allow
        // only, never to a `docker:` destination, matched through the owned
        // set of each family its planned networks have.
        let mut source_sets = std::collections::BTreeMap::<AddressFamily, DockerSourceSet>::new();
        let identity_source =
            matches!(rule.source, Selector::Docker(_)) && container_ingress.is_none();
        if let (Selector::Docker(selector), true) = (&rule.source, identity_source) {
            let planned = match v2_docker_source_refusal(rule) {
                Some(detail) => Err(detail),
                None => host_links(&host_snapshot)
                    .and_then(|(interfaces, addresses)| {
                        plan_docker_source_sets(selector, &docker_snapshot, interfaces, addresses)
                    })
                    .map_err(|reason| {
                        format!(
                            "rule {}: its docker: source cannot be planned: {reason}",
                            rule.id
                        )
                    }),
            };
            match planned {
                Ok(sets) => {
                    source_sets = sets.into_iter().map(|set| (set.family, set)).collect();
                }
                Err(detail) => {
                    reasons.push(BlockReason::Unknown {
                        detail: detail.clone(),
                    });
                    unknowns.push(detail);
                    continue;
                }
            }
        }
        // Destination matches of each path (schema v2 `cidr:`/`zone:`
        // destinations only); empty for every other path.
        let mut destinations: Vec<DestinationMatch> = Vec::new();
        let paths = match &rule.destination {
            // Locally generated traffic (#65 stage 3): OUTPUT only.
            _ if matches!(rule.source, Selector::Host(_)) => {
                let (paths, matches) = v2_output_paths(
                    &input.policy,
                    rule,
                    &host_snapshot,
                    &mut reasons,
                    &mut unknowns,
                );
                destinations = matches;
                paths
            }
            // ADR-0007 4.2: `any` is a destination only with a `host:`
            // source (validation refuses it; a hand-built input too).
            Selector::Any => {
                let detail = format!(
                    "rule {}: the bare selector any is a destination only with a host: source; name host:self or a specific destination",
                    rule.id
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
                Vec::new()
            }
            // `host:published`: the host port whoever serves it, so both the
            // traffic delivered here (a host program, docker-proxy) and the
            // forwarded connections Docker's DNAT makes of it. Containers'
            // forwarded traffic is admitted by the FORWARD default's
            // exemption already.
            destination if v2 && crate::is_host_published(destination) => {
                rule_families(&input.policy, rule)
                    .into_iter()
                    .flat_map(|family| {
                        let paths: &[PacketPath] = if container_ingress.is_some() {
                            &[PacketPath::Input]
                        } else {
                            &[PacketPath::Input, PacketPath::Forward]
                        };
                        paths
                            .iter()
                            .map(move |path| (family, *path, None, None, None, None, Vec::new()))
                    })
                    .collect()
            }
            Selector::Host(selector) if selector.starts_with("local-address:") => {
                let address = selector
                    .strip_prefix("local-address:")
                    .and_then(|value| value.parse::<IpAddr>().ok());
                // v1 keeps its check; v2 shares validation's unicast
                // predicate, so a hand-built v2 input cannot name the limited
                // broadcast address either.
                let usable = |address: &IpAddr| {
                    if input.policy.version >= 2 {
                        crate::policy_v2::is_unicast_local_address(*address)
                    } else {
                        !address.is_unspecified() && !address.is_multicast()
                    }
                };
                match address.filter(|address| {
                    usable(address)
                        && host_snapshot
                            .addresses
                            .records
                            .iter()
                            .any(|record| record.address == *address)
                        && rule_families(&input.policy, rule).contains(&if address.is_ipv4() {
                            AddressFamily::Ipv4
                        } else {
                            AddressFamily::Ipv6
                        })
                }) {
                    Some(address) => vec![(
                        if address.is_ipv4() {
                            AddressFamily::Ipv4
                        } else {
                            AddressFamily::Ipv6
                        },
                        PacketPath::Input,
                        None,
                        None,
                        None,
                        Some(address),
                        Vec::new(),
                    )],
                    None => {
                        let detail = format!(
                            "local Host address binding for rule {} is missing, invalid, or family-incompatible",
                            rule.id
                        );
                        reasons.push(BlockReason::Unknown {
                            detail: detail.clone(),
                        });
                        unknowns.push(detail);
                        Vec::new()
                    }
                }
            }
            Selector::Docker(selector) => {
                match docker_namespace_refusal(rule, selector, &docker_snapshot.containers, v2) {
                    Some(detail) => {
                        reasons.push(BlockReason::Unknown {
                            detail: detail.clone(),
                        });
                        unknowns.push(detail);
                        Vec::new()
                    }
                    None => {
                        let plan_paths = if v2 {
                            v2_docker_paths
                        } else {
                            docker_rule_paths
                        };
                        plan_paths(
                            rule,
                            selector,
                            &docker_snapshot.containers,
                            &rule_families(&input.policy, rule),
                            &mut reasons,
                            &mut unknowns,
                        )
                    }
                }
            }
            Selector::Cidr(_) | Selector::Zone(_) if v2 => {
                let (paths, matches) = v2_network_destination_paths(
                    &input.policy,
                    rule,
                    &planning_local_delivery,
                    &mut reasons,
                    &mut unknowns,
                );
                destinations = matches;
                paths
            }
            _ => {
                let families = rule_families(&input.policy, rule);
                if families.is_empty() {
                    reasons.push(BlockReason::Unknown {
                        detail: format!("address family for rule {} is unknown", rule.id),
                    });
                    unknowns.push(format!("address family for rule {} is unknown", rule.id));
                    vec![(
                        AddressFamily::Ipv4,
                        PacketPath::Input,
                        None,
                        None,
                        None,
                        None,
                        Vec::new(),
                    )]
                } else {
                    families
                        .into_iter()
                        .map(|family| {
                            (
                                family,
                                PacketPath::Input,
                                None,
                                None,
                                None,
                                None,
                                Vec::new(),
                            )
                        })
                        .collect()
                }
            }
        };
        if destinations.is_empty() {
            destinations = paths
                .iter()
                .map(|(_, path, _, _, publication, _, targets)| {
                    // A v2 FORWARD allow to a published service also names
                    // the container's bridge as its output interface: it
                    // admits nothing routed elsewhere, and the conflict
                    // analysis follows it through Docker's own FORWARD rules,
                    // which match that interface. A drop keeps v1's
                    // publication-only match, so a container moved to another
                    // network cannot escape it.
                    let interfaces = match (v2, &rule.destination, path, publication) {
                        (
                            true,
                            Selector::Docker(_),
                            PacketPath::Forward,
                            Some(docker::PublicationMechanism::Nat),
                        ) if rule.action == Action::Allow => {
                            container_bridges(&docker_snapshot, &host_snapshot, targets)
                        }
                        _ => Vec::new(),
                    };
                    (Vec::new(), interfaces)
                })
                .collect();
        }
        let mut planned_paths = paths.into_iter().zip(destinations).collect::<Vec<_>>();
        // A `docker:` source is planned for the families its networks have.
        if identity_source {
            planned_paths.retain(|((family, ..), _)| source_sets.contains_key(family));
            if planned_paths.is_empty() {
                let detail = format!(
                    "rule {}: the networks of its docker: source and its destination and protocol share no address family",
                    rule.id
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
                continue;
            }
        }
        for (
            (family, path, host_port, container_port, publication, host_address, targets),
            (destination_subnets, destination_interfaces),
        ) in planned_paths
        {
            let source_set = source_sets.get(&family).cloned();
            // A `docker:` source's FORWARD allow admits container egress
            // only: it excludes every Docker bridge as output interface
            // (traffic routed onto one is container-to-container, out of
            // scope; Docker's isolation drops it). A destination zone that
            // names output interfaces needs no exclusion, but naming a
            // Docker bridge there is refused.
            let excluded_destination_interfaces = if source_set.is_some()
                && path == PacketPath::Forward
            {
                match docker_bridge_names(&docker_snapshot) {
                    Ok(bridges) if destination_interfaces.is_empty() => bridges,
                    Ok(bridges) => {
                        if let Some(bridge) = destination_interfaces.iter().find(|interface| {
                            !matches!(interface, InterfaceSelector::Exact(name) if !bridges.contains(name))
                        }) {
                            let detail = format!(
                                "rule {}: a docker: source to output interface {} is container-to-container traffic (a Docker bridge, or a pattern that may match one), which is out of scope (ADR-0007)",
                                rule.id,
                                match bridge {
                                    InterfaceSelector::Exact(name) | InterfaceSelector::Glob(name) => name,
                                }
                            );
                            reasons.push(BlockReason::Unknown {
                                detail: detail.clone(),
                            });
                            unknowns.push(detail);
                            continue;
                        }
                        Vec::new()
                    }
                    Err(reason) => {
                        let detail = format!(
                            "rule {}: its docker: source cannot be planned: {reason}",
                            rule.id
                        );
                        reasons.push(BlockReason::Unknown {
                            detail: detail.clone(),
                        });
                        unknowns.push(detail);
                        continue;
                    }
                }
            } else {
                Vec::new()
            };
            // v1 keeps refusing every FORWARD allow; schema v2 plans allows
            // and drops there (ADR-0007 4.4), but not rejects.
            if path == PacketPath::Forward && rule.action != Action::Deny {
                let detail = if !v2 {
                    format!(
                        "FORWARD allows are unsupported for rule {}; only published-Docker drop rules are supported",
                        rule.id
                    )
                } else if rule.action == Action::Reject {
                    format!(
                        "rule {}: reject is unsupported on FORWARD; use deny",
                        rule.id
                    )
                } else {
                    String::new()
                };
                if !detail.is_empty() {
                    reasons.push(BlockReason::Unknown {
                        detail: detail.clone(),
                    });
                    unknowns.push(detail);
                    continue;
                }
            }
            // A v2 allow to a published service admits only connections
            // translated to its container and routed out of its bridge: an
            // allow whose bridge cannot be resolved is not planned.
            if v2
                && rule.action == Action::Allow
                && path == PacketPath::Forward
                && matches!(rule.destination, Selector::Docker(_))
                && publication == Some(docker::PublicationMechanism::Nat)
                && destination_interfaces.is_empty()
            {
                let detail = format!(
                    "rule {}: the bridge of the network(s) of {} cannot be resolved from Docker's networks, and a schema v2 allow to a published service matches it; rediscover with Docker's networks observed",
                    rule.id,
                    targets
                        .iter()
                        .map(|target| target.network.as_str())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
                continue;
            }
            let family_capability = match family {
                AddressFamily::Ipv4 => backend.capabilities.ipv4,
                AddressFamily::Ipv6 => backend.capabilities.ipv6,
            };
            require_capability(
                &mut reasons,
                &mut unknowns,
                if family == AddressFamily::Ipv4 {
                    "ipv4"
                } else {
                    "ipv6"
                },
                family_capability,
            );
            if let Some(limitations) = backend.family_limitations.get(&family) {
                for limitation in limitations {
                    reasons.push(BlockReason::ObservationIncomplete {
                        detail: limitation.clone(),
                    });
                    unknowns.push(limitation.clone());
                }
            }
            let hook = hook_for_path(path);
            required_hooks.insert(hook);
            // The OUTPUT hook has no capability of its own: its evidence is
            // the observed hook itself (a base chain on it, with its
            // priority), required below as for every hook.
            match path {
                PacketPath::Input => require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "input_hook",
                    backend.capabilities.input_hook,
                ),
                PacketPath::Forward => require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "forward_hook",
                    backend.capabilities.forward_hook,
                ),
                PacketPath::Output => {}
            }
            let observed_hook = backend.observation.hooks.iter().find(|h| h.hook == hook);
            match observed_hook {
                // No foreign base chain on the hook, proved by the adapter:
                // ManyFW's own chain is the one on it.
                None => match managed_hook_without_foreign_chains(&backend.observation, hook) {
                    Some(priority) => {
                        required_priorities.insert(priority);
                    }
                    None => reasons.push(BlockReason::MissingHook { hook }),
                },
                Some(h) if h.present == CapabilityState::Unknown => {
                    reasons.push(BlockReason::Capability {
                        name: format!("{:?}", hook),
                        state: CapabilityState::Unknown,
                    });
                    unknowns.push(format!("{:?} hook presence is unknown", hook));
                }
                Some(h) if h.present != CapabilityState::Supported => {
                    reasons.push(BlockReason::MissingHook { hook })
                }
                Some(h) if h.priority.is_none() => {
                    reasons.push(BlockReason::MissingPriority { hook })
                }
                Some(h) => {
                    required_priorities.insert(h.priority.unwrap_or_default());
                }
            }
            let uses_nat = publication == Some(docker::PublicationMechanism::Nat);
            if uses_nat {
                required_hooks.insert(Hook::Prerouting);
                match backend
                    .observation
                    .hooks
                    .iter()
                    .find(|h| h.hook == Hook::Prerouting)
                {
                    // Docker's NAT publication is itself a translation on this
                    // hook: "no foreign base chain" contradicts it, so the
                    // evidence of a bare hook is never accepted here.
                    None => reasons.push(BlockReason::MissingHook {
                        hook: Hook::Prerouting,
                    }),
                    Some(h) if h.present == CapabilityState::Unknown => {
                        reasons.push(BlockReason::Capability {
                            name: "prerouting_hook".into(),
                            state: CapabilityState::Unknown,
                        });
                        unknowns.push("prerouting hook presence is unknown".into());
                    }
                    Some(h) if h.present != CapabilityState::Supported => {
                        reasons.push(BlockReason::MissingHook {
                            hook: Hook::Prerouting,
                        });
                    }
                    Some(h) if h.priority.is_none() => reasons.push(BlockReason::MissingPriority {
                        hook: Hook::Prerouting,
                    }),
                    Some(h) => {
                        required_priorities.insert(h.priority.unwrap_or_default());
                    }
                }
            }
            // A published FORWARD allow matches `ct status dnat` and the
            // original destination port.
            let published_forward =
                path == PacketPath::Forward && crate::is_host_published(&rule.destination);
            if uses_nat || published_forward {
                require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "conntrack",
                    backend.capabilities.conntrack,
                );
            }
            if rule.uses_interface_selector(&input.policy)
                || !destination_interfaces.is_empty()
                || source_set.is_some()
                || container_ingress.is_some()
            {
                require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "interface_matching",
                    backend.capabilities.interface_matching,
                );
            }
            // A v2 allow to a published service excludes the input
            // interfaces its verified DNAT excludes (#65 stage-2 Opus audit).
            let excluded_source_interfaces = if input.policy.version == 2
                && rule.action == Action::Allow
                && path == PacketPath::Forward
                && publication == Some(docker::PublicationMechanism::Nat)
            {
                let planned_targets = targets
                    .iter()
                    .map(|target| target.address)
                    .collect::<BTreeSet<_>>();
                let planned_address = host_address.filter(|address| !address.is_unspecified());
                let exclusions = backend
                    .observation
                    .ruleset
                    .iter()
                    .flat_map(|ruleset| &ruleset.verified_dnat)
                    .filter(|verified| {
                        verified.family == family
                            && verified.protocol == rule.protocol
                            && Some(verified.host_port) == host_port
                            && Some(verified.container_port) == container_port
                            && verified.host_address == planned_address
                            && !verified.targets.is_empty()
                            && verified
                                .targets
                                .iter()
                                .all(|target| planned_targets.contains(target))
                    })
                    .map(|verified| {
                        verified
                            .excluded_ingress
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                    })
                    .collect::<BTreeSet<_>>();
                if exclusions.len() > 1 {
                    let detail = format!(
                        "allow rule {} matches a publication whose verified DNAT rules exclude different input interfaces ({exclusions:?}), so no one allow can match exactly what they translate",
                        rule.id
                    );
                    unknowns.push(detail.clone());
                    reasons.push(BlockReason::Unknown { detail });
                }
                exclusions.into_iter().next().unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            // A `docker:` source matches its planned networks' bridges and
            // subnets besides its set (ADR-0007 4.6): the set only narrows
            // what the plan admits, and the conflict analysis reads these
            // matches, a superset of every element docker-sync may add.
            let (source_interfaces, source_subnets) = match (&source_set, &container_ingress) {
                (Some(set), _) => (
                    set.bridges()
                        .into_iter()
                        .map(InterfaceSelector::Exact)
                        .collect::<Vec<_>>(),
                    set.subnets(),
                ),
                (None, Some(exact)) => (
                    exact
                        .iter()
                        .cloned()
                        .map(InterfaceSelector::Exact)
                        .chain(
                            DOCKER_BRIDGE_PATTERNS
                                .iter()
                                .map(|pattern| InterfaceSelector::Glob((*pattern).to_owned())),
                        )
                        .collect(),
                    Vec::new(),
                ),
                (None, None) => {
                    let interfaces = rule_source_interfaces(&input.policy, &rule.source);
                    let mut subnets = rule_source_subnets(&input.policy, &rule.source, family);
                    if crate::is_host_published(&rule.destination) {
                        let everyone = subnets.iter().any(|network| network.prefix_len() == 0);
                        // A source open to the internet with no narrower
                        // address is marked by the family's `/0` (see
                        // `published_every_address`); a private one by none.
                        if (everyone || (subnets.is_empty() && !interfaces.is_empty()))
                            && published::public_source(&input.policy, rule, &host_snapshot)
                                .is_some()
                        {
                            subnets = vec![every_network(family)];
                        } else if everyone {
                            subnets.clear();
                        }
                    }
                    (interfaces, subnets)
                }
            };
            if !excluded_source_interfaces.is_empty()
                && !source_interfaces.is_empty()
                && source_interfaces.iter().all(|selector| {
                    matches!(selector, InterfaceSelector::Exact(name)
                        if excluded_source_interfaces.contains(name))
                })
            {
                let detail = format!(
                    "allow rule {}: every source interface it names is excluded by the publication's DNAT (traffic arriving on {} is not translated), so it can admit nothing; remove the rule or name another source",
                    rule.id,
                    excluded_source_interfaces
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                unknowns.push(detail.clone());
                reasons.push(BlockReason::Unknown { detail });
            }
            operations.push(PlanOperation::EnsureRule {
                rule_id: rule.id.clone(),
                source: rule.source.clone(),
                source_interfaces,
                source_subnets: Box::new(source_subnets),
                destination: rule.destination.clone(),
                priority: rule.priority,
                requires_dnat_original_destination: false,
                requires_conntrack: uses_nat,
                path,
                family,
                action: rule.action,
                protocol: rule.protocol,
                ports: rule.ports.clone(),
                host_port,
                container_port,
                publication,
                container_targets: Box::new(targets),
                host_address: Box::new(host_address),
                managed_resource: managed_resource_for_scope(&backend.observation, path, family),
                destination_subnets: Box::new(destination_subnets),
                destination_interfaces: Box::new(destination_interfaces),
                excluded_source_interfaces: Box::new(
                    excluded_source_interfaces.into_iter().collect(),
                ),
                source_set: source_set.map(Box::new),
                excluded_destination_interfaces: Box::new(excluded_destination_interfaces),
            });
        }
    }
    // Schema v2 `[[nat]]` entries (ADR-0007 4.7, #65 stage 4).
    if v2 {
        plan_v2_nat(
            &input.policy,
            &docker_snapshot,
            &host_snapshot,
            backend,
            &planning_local_delivery,
            &mut operations,
            &mut required_hooks,
            &mut required_priorities,
            &mut reasons,
            &mut unknowns,
        );
    }
    // The adapter's typed owned-table state (#65 stage 6) with the ownership
    // boundary established: ManyFW's own chains are created (or are the
    // verified ones) and named by the plan, INPUT included.
    let owned_table_scope = backend.observation.owned_table.is_some()
        && backend.capabilities.ownership_boundary == CapabilityState::Supported;
    let mut managed_scopes = operations
        .iter()
        .filter_map(operation_scope)
        .collect::<BTreeSet<_>>();
    // The default governs INPUT here (and FORWARD below, for a v2 deny);
    // never OUTPUT, which is accepted unless a rule says otherwise
    // (ADR-0007 4.5, owner direction).
    managed_scopes.retain(|(path, _)| *path == PacketPath::Input);
    if managed_scopes.is_empty() {
        managed_scopes.extend(
            backend
                .observation
                .resources
                .iter()
                .filter(|resource| {
                    resource.path == PacketPath::Input
                        && resource.ownership == Ownership::Manyfw
                        && resource_supports_operation(
                            resource,
                            resource.path,
                            resource.family,
                            backend.observation.mode,
                        )
                })
                .map(|resource| (resource.path, resource.family)),
        );
    }
    // ManyFW's own INPUT chain (typed owned-table state) holds both
    // families, as an observed `manyfw/input` resource would.
    if managed_scopes.is_empty() && owned_table_scope {
        managed_scopes.extend([
            (PacketPath::Input, AddressFamily::Ipv4),
            (PacketPath::Input, AddressFamily::Ipv6),
        ]);
    }
    if input.policy.default_action == Action::Allow {
        managed_scopes.extend(operations.iter().filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                path: PacketPath::Forward | PacketPath::Output,
                family,
                ..
            }
            | PlanOperation::EnsureTranslation { family, .. }
            | PlanOperation::EnsureTranslationAccept { family, .. } => {
                Some((PacketPath::Input, *family))
            }
            _ => None,
        }));
    }
    if managed_scopes.is_empty() {
        reasons.push(BlockReason::Unknown {
            detail: "default action has no observed ManyFW-owned managed scope".into(),
        });
        unknowns.push("default action scope is unknown".into());
    }
    // Owner decision, 2026-12-09: a deny default closes INPUT for BOTH
    // address families, whatever the families of the policy's INPUT rules
    // (as the FORWARD default of a v2 deny always did): an IPv4-only policy
    // closes IPv6 INPUT too, in schema v1 and v2 alike. A family that is
    // added only by this rule must be one the host can enforce: the same
    // capability and family-limitation refusals a rule of that family meets
    // apply, so it is never silently skipped.
    // (Only once the INPUT scope itself is known: an unknown scope keeps its
    // own refusal above and plans no default.)
    if input.policy.default_action == Action::Deny && !managed_scopes.is_empty() {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            if !managed_scopes.insert((PacketPath::Input, family)) {
                continue;
            }
            let (name, capability) = match family {
                AddressFamily::Ipv4 => ("ipv4", backend.capabilities.ipv4),
                AddressFamily::Ipv6 => ("ipv6", backend.capabilities.ipv6),
            };
            require_capability(&mut reasons, &mut unknowns, name, capability);
            for limitation in backend
                .family_limitations
                .get(&family)
                .into_iter()
                .flatten()
            {
                reasons.push(BlockReason::ObservationIncomplete {
                    detail: limitation.clone(),
                });
                unknowns.push(limitation.clone());
            }
        }
    }
    // A default whose meaning this build does not plan (a hand-built v2
    // reject, or any default under an unsupported version) has no
    // operation; the plan is blocked (see `block_v2_only_policy_constructs`).
    // A v2 deny also gets its FORWARD default below.
    let plans_default = match input.policy.version {
        1 => true,
        2 => input.policy.default_action != Action::Reject,
        _ => false,
    };
    operations.extend(managed_scopes.into_iter().filter(|_| plans_default).map(
        |(path, family)| PlanOperation::SetManagedDefault {
            action: input.policy.default_action,
            path,
            family,
            managed_resource: managed_resource_for_scope(&backend.observation, path, family),
        },
    ));
    if verified_forward_drop_plan {
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let matching_defaults = operations
                .iter()
                .filter_map(|operation| match operation {
                    PlanOperation::SetManagedDefault {
                        action: Action::Allow,
                        path: PacketPath::Input,
                        family: operation_family,
                        managed_resource: Some(resource),
                    } if *operation_family == family => Some(resource),
                    _ => None,
                })
                .collect::<Vec<_>>();
            // Resource names may legitimately be reused between families
            // (for example, `manyfw/input` identifies one inet chain observed
            // once for IPv4 and once for IPv6). Check ownership in this exact
            // packet-path/family scope rather than counting name-only
            // OwnershipBoundary records across the whole backend.
            let owner_bound = if matching_defaults.len() == 1 {
                let resource = matching_defaults[0];
                let scoped_resources = backend
                    .observation
                    .resources
                    .iter()
                    .filter(|candidate| {
                        candidate.name == *resource
                            && candidate.path == PacketPath::Input
                            && candidate.family == family
                    })
                    .collect::<Vec<_>>();
                (scoped_resources.len() == 1 && scoped_resources[0].ownership == Ownership::Manyfw)
                    || (owned_table_scope
                        && managed_resource_for_scope(
                            &backend.observation,
                            PacketPath::Input,
                            family,
                        )
                        .as_deref()
                            == Some(resource.as_str()))
            } else {
                false
            };
            if !owner_bound {
                let detail = format!(
                    "verified Docker FORWARD drops require one owner-bound INPUT Allow scope for {family:?}"
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
            }
        }
    }
    if v2 {
        plan_v2_chain_state(
            &input.policy,
            &docker_snapshot,
            &host_snapshot,
            backend,
            &mut operations,
            &mut required_hooks,
            &mut required_priorities,
            &mut reasons,
            &mut unknowns,
        );
    }
    // A container with no identity is an anonymous identity of its own: the
    // FORWARD rules of a published service match connections by host port
    // and protocol, so one that publishes an overlapping tuple would be
    // matched by the rule too (#65 stage 6, tier 2).
    for detail in unidentified_publication_overlaps(&operations, &docker_snapshot) {
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
    }
    // Policy normalization normally orders rules, but the planner is also a
    // public seam and must not make its artifact depend on declaration order.
    // The typed operation remains the source of truth; the debug strings are
    // only deterministic sort keys, never commands or backend syntax.
    operations.sort_by_key(operation_sort_key);
    // Foreign INPUT base chains that refuse the plan and why, for the
    // plain-words reason after the loop; and those it may stand beside, for
    // the operator's notice.
    let mut foreign_input_chains = BTreeSet::new();
    let mut foreign_input_obstacles = BTreeSet::new();
    let mut coexisting_input_chains = BTreeSet::new();
    for resource in &backend.observation.resources {
        let matching_operations = operations
            .iter()
            .filter(|operation| {
                operation_scope(operation) == Some((resource.path, resource.family))
            })
            .collect::<Vec<_>>();
        // ManyFW's FORWARD operations are written in its own forward chain
        // (`manyfw-forward-*`), never into an observed foreign FORWARD
        // resource: v1 only for drops, schema v2 for every one of them.
        let drop_only_forward_scope = resource.path == PacketPath::Forward
            && !matching_operations.is_empty()
            && matching_operations.iter().all(|operation| {
                is_forward_drop_operation(operation)
                    || (v2 && is_owned_forward_operation(operation))
            });
        // A chain of the verified `inet manyfw` table is ManyFW's, whatever
        // the listing parser could say of a chain comment (#65 stage 6).
        let verified_own_chain = is_owned_table_resource(&backend.observation, resource);
        // A foreign INPUT base chain (ADR-0007, owner decision 2026-12-24):
        // ManyFW writes its INPUT operations in its own chain only, and the
        // conflict analysis below decides the allows. Its owner stays unknown.
        let input_chain = resource.path == PacketPath::Input && resource.hook == Some(Hook::Input);
        let input_obstacle = input_chain
            .then(|| {
                input_coexistence_obstacle(
                    input.policy.version,
                    owned_table_scope,
                    backend.observation.ruleset.as_ref(),
                    resource,
                )
            })
            .flatten();
        let coexisting_input = input_chain && input_obstacle.is_none();
        if coexisting_input
            && resource.ownership != Ownership::Manyfw
            && !verified_own_chain
            && !matching_operations.is_empty()
        {
            coexisting_input_chains.insert(resource.name.as_str());
        }
        if resource.ownership != Ownership::Manyfw
            && !verified_own_chain
            && !matching_operations.is_empty()
            && !drop_only_forward_scope
            && !coexisting_input
        {
            reasons.push(BlockReason::Ownership {
                resource: resource.name.clone(),
                owner: resource.ownership,
            });
        }
        if resource.ownership == Ownership::Unknown
            && !verified_own_chain
            && !drop_only_forward_scope
            && !coexisting_input
            && !matching_operations.is_empty()
        {
            unknowns.push(format!("ownership of {} is unknown", resource.name));
            reasons.push(BlockReason::Ownership {
                resource: resource.name.clone(),
                owner: Ownership::Unknown,
            });
            // An unverified `manyfw` table is not another manager's.
            if resource.path == PacketPath::Input && !resource.name.starts_with("manyfw") {
                foreign_input_chains.insert(resource.name.as_str());
                foreign_input_obstacles.extend(input_obstacle);
            }
        }
    }
    if !foreign_input_chains.is_empty() {
        reasons.push(BlockReason::Unknown {
            detail: foreign_input_refusal(
                &backend.observation,
                &foreign_input_chains,
                &foreign_input_obstacles,
            ),
        });
    }
    for operation in &operations {
        if let Some((path, family)) = operation_scope(operation) {
            let matches = backend
                .observation
                .resources
                .iter()
                .filter(|resource| {
                    resource.ownership == Ownership::Manyfw
                        && resource_supports_operation(
                            resource,
                            path,
                            family,
                            backend.observation.mode,
                        )
                })
                .count();
            // ManyFW's INPUT chain under the typed owned-table state, as
            // for the forward and output chains below.
            let new_input_chain = path == PacketPath::Input && owned_table_scope;
            let new_forward_chain = path == PacketPath::Forward
                && operations.iter().any(|operation| {
                    operation_scope(operation) == Some((path, family))
                        && (is_forward_drop_operation(operation)
                            || (v2 && is_owned_forward_operation(operation)))
                })
                && backend.capabilities.ownership_boundary == CapabilityState::Supported;
            let new_output_chain = path == PacketPath::Output
                && v2
                && operations.iter().any(|operation| {
                    operation_scope(operation) == Some((path, family))
                        && is_owned_output_operation(operation)
                })
                && backend.capabilities.ownership_boundary == CapabilityState::Supported;
            if matches == 0 && !new_input_chain && !new_forward_chain && !new_output_chain {
                reasons.push(BlockReason::Unknown {
                    detail: format!(
                        "no ManyFW-owned resource was observed for {:?} {:?}",
                        path, family
                    ),
                });
                unknowns.push(format!("ownership for {:?} {:?} is unknown", path, family));
            } else if matches > 1 {
                reasons.push(BlockReason::Unknown {
                    detail: format!("multiple ManyFW resources match {:?} {:?}", path, family),
                });
                unknowns.push(format!(
                    "managed resource for {:?} {:?} is ambiguous",
                    path, family
                ));
            }
        }
    }
    let owned_resource_observed = backend
        .observation
        .resources
        .iter()
        .any(|resource| resource.ownership == Ownership::Manyfw);
    let forward_drop_creates_owned_scope = (verified_forward_drop_plan || v2)
        && backend.capabilities.ownership_boundary == CapabilityState::Supported
        && operations.iter().any(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    path: PacketPath::Forward,
                    ..
                }
            ) || (v2
                && matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Output,
                        ..
                    } | PlanOperation::EnsureTranslation { .. }
                        | PlanOperation::EnsureTranslationAccept { .. }
                ))
        });
    if !(operations.is_empty()
        || owned_resource_observed
        || forward_drop_creates_owned_scope
        || owned_table_scope)
    {
        reasons.push(BlockReason::Unknown {
            detail: "no ManyFW-owned backend resource was observed".into(),
        });
        unknowns.push("backend ownership target is not observed".into());
    }
    for operation in &operations {
        let boundary_name = operation_managed_resource(operation).map(str::to_owned);
        if let Some(resource) = boundary_name {
            if !ownership
                .iter()
                .any(|boundary| boundary.resource == resource)
            {
                ownership.push(OwnershipBoundary {
                    resource,
                    owner: Ownership::Manyfw,
                    reason: "planned operation is scoped to the ManyFW ownership boundary".into(),
                });
            }
        }
    }
    let mut foreign_ruleset = backend
        .observation
        .ruleset
        .clone()
        .unwrap_or_else(|| ForeignRuleset::from_flat(&backend.observation.rules));
    // This host's local sources bound locally generated traffic per family,
    // by the rule Apply applies live (see `paths::plan_local_sources`),
    // also when the input already carries local sources.
    let sources = paths::plan_local_sources(&host_snapshot, foreign_ruleset.local_sources.as_ref());
    // Say so in the plan for every unknown family a planned allow uses.
    let mut local_source_advisories = Vec::new();
    for (family, reason) in &sources.unknown {
        let used = operations.iter().any(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    action: Action::Allow,
                    family: planned,
                    ..
                } if planned == family
            )
        });
        if used {
            let advisory = LocalSourceAdvisory {
                family: *family,
                reason: reason.clone(),
            };
            unknowns.push(advisory.rendered());
            local_source_advisories.push(advisory);
        }
    }
    foreign_ruleset.local_sources = Some(sources);
    // What this host delivers locally, by the rule Apply applies live.
    foreign_ruleset.local_delivery = Some(planning_local_delivery.clone());
    let verified_dnat = foreign_ruleset.verified_dnat.clone();
    // Every translation of a published port must reach a container.
    if let Some(detail) = published_target_refusal(
        &operations,
        &foreign_ruleset.verified_dnat,
        &docker_snapshot,
    ) {
        unknowns.push(detail.clone());
        reasons.push(BlockReason::Unknown { detail });
    }
    let conflict_analysis = analyze_foreign_state(
        &operations,
        &backend.observation.rules,
        Some(&foreign_ruleset),
    );
    // Foreign redirects that reach an INPUT allow from a port it does not
    // open: warnings, with the manager notice below.
    let rewritten_into_allows = paths::input_allow_rewrites(&operations, &foreign_ruleset);
    if let Some(detail) = foreign_forward_obstacle(&operations, &foreign_ruleset) {
        reasons.push(BlockReason::Unknown { detail });
    }
    for diagnostic in conflict_analysis.blocking {
        let detail = diagnostic.rendered();
        operations.push(PlanOperation::Diagnostic {
            code: diagnostic.code,
            detail: detail.clone(),
        });
        reasons.push(BlockReason::Unknown { detail });
    }
    if !v1_ordering_carve_out {
        let mut observed_priorities = BTreeSet::new();
        for hook in &backend.observation.hooks {
            if let Some(priority) = hook.priority {
                let repeated = !observed_priorities.insert((hook.hook, priority));
                if repeated && ordered_by_analysis {
                    ordering_notes.insert(format!(
                        "several foreign base chains on the {:?} hook at priority {priority} run in an unspecified order, which the conflict analysis takes in either order",
                        hook.hook
                    ));
                } else if repeated {
                    reasons.push(BlockReason::Unknown {
                        detail: format!(
                            "backend {:?} hook priority {priority} is conflicting",
                            hook.hook
                        ),
                    });
                    unknowns.push(format!(
                        "{:?} hook priority {priority} is conflicting",
                        hook.hook
                    ));
                }
            }
        }
    }
    for limitation in &backend.observation.limitations {
        // ManyFW's ownership of its own table was established by the adapter
        // (a verified marked table, or none in any family): the generic
        // "ownership is not attributable" limitation of an nft listing is
        // resolved for ManyFW's resources (#65 stage 6). Foreign resources
        // stay foreign; no other limitation is lifted.
        if limitation == NFTABLES_OWNERSHIP_LIMITATION && owned_table_scope {
            continue;
        }
        // A verified, drop-only Docker FORWARD plan is not weakened by
        // uncertainty about foreign ownership/priority metadata: foreign
        // drops only make the requested deny redundant, and accepts cannot
        // override ManyFW's terminal drop. Keep the uncertainty visible, but
        // do not make it a blocker. Malformed or otherwise unclassified
        // observation limitations remain fail-closed.
        if ordered_by_analysis && limitation == IPTABLES_OBSERVATION_METADATA_LIMITATION {
            ordering_notes.insert(
                "iptables-save shows no hook priorities: the iptables-nft chains are analysed from the nftables listing, with their priorities".into(),
            );
            continue;
        }
        let non_blocking_for_forward_drop = v1_ordering_carve_out
            && matches!(
                limitation.as_str(),
                IPTABLES_OBSERVATION_METADATA_LIMITATION | NFTABLES_OWNERSHIP_LIMITATION
            );
        if !non_blocking_for_forward_drop {
            reasons.push(BlockReason::ObservationIncomplete {
                detail: "backend observation has unresolved limitations".into(),
            });
        }
        unknowns.push(limitation.clone());
    }
    reasons.sort_by_key(reason_key);
    reasons.dedup();
    unknowns.sort();
    unknowns.dedup();
    ownership.dedup();
    let applicability = if reasons.is_empty() {
        PlanApplicability::Applicable
    } else {
        PlanApplicability::Blocked { reasons }
    };
    let mut explanations =
        vec!["plan generation is read-only and produces typed diagnostic operations".into()];
    explanations.push(match backend.observation.mode {
        BackendMode::IptablesDocker => {
            "Docker iptables mode is evaluated through observed FORWARD/DOCKER-USER boundaries"
                .into()
        }
        BackendMode::NativeNftables => {
            "native nftables mode is evaluated independently and does not require DOCKER-USER"
                .into()
        }
        _ => "backend mode is evaluated without an implicit manager fallback".into(),
    });
    let docker_paths = operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                destination: Selector::Docker(destination),
                publication:
                    Some(
                        mechanism @ (docker::PublicationMechanism::Nat
                        | docker::PublicationMechanism::UserlandProxy),
                    ),
                ..
            } => Some((destination.clone(), mechanism.clone())),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    for (destination, mechanism) in docker_paths {
        explanations.push(format!(
            "Docker destination {destination}: {}",
            docker::firewall_path_explanation(
                docker_snapshot.firewall_mode,
                &mechanism,
                docker_user_path_status(backend),
            )
        ));
    }
    if operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Deny,
                ..
            }
        )
    }) {
        explanations.push(format!(
            "ManyFW FORWARD deny rules use an independent accept-policy base chain at priority {} after an established/related exception",
            MANAGED_FORWARD_CHAIN_PRIORITY
        ));
    }
    if operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Output,
                ..
            }
        )
    }) {
        explanations.push(MANAGED_OUTPUT_EXPLANATION.into());
    }
    if operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::EnsureTranslation { .. }))
    {
        explanations.push(MANAGED_NAT_EXPLANATION.into());
        explanations.extend(operations.iter().filter_map(translation_summary));
    }
    explanations.extend(published::explanations(&operations, &verified_dnat));
    explanations.extend(published_services(
        &operations,
        &verified_dnat,
        &docker_snapshot,
    ));
    let source_sets = docker_source_sets(&operations);
    if !source_sets.is_empty() {
        explanations.push(MANAGED_DOCKER_SOURCE_EXPLANATION.into());
        explanations.extend(source_sets.iter().map(docker_source_summary));
    }
    if backend.observation.backend == BackendKind::Nftables {
        explanations.push(
            backend
                .nft_runtime
                .as_ref()
                .map(NftRuntimeCapability::summary)
                .unwrap_or_else(|| "nft runtime: capability observation unavailable".into()),
        );
    }
    if unknowns
        .iter()
        .any(|detail| detail == FORWARD_DROP_HOST_ROUTES_LIMITATION)
    {
        explanations.push(
            "a verified Docker NAT FORWARD deny does not infer packet reachability from incomplete host routes; route limitations remain visible and non-route or unknown-host limitations still block"
                .into(),
        );
    }
    if operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::SetManagedDefault {
                action: Action::Deny,
                path: PacketPath::Input,
                ..
            }
        )
    }) {
        explanations.push(MANAGED_DEFAULT_DENY_EXPLANATION.into());
    }
    if backend.observation.mode == BackendMode::IptablesDocker {
        explanations.push(
            "DOCKER-USER remains Docker-owned; it is observed as a path boundary, never a ManyFW write target"
                .into(),
        );
    }
    if matches!(applicability, PlanApplicability::Blocked { .. }) {
        explanations
            .push("applicability is blocked; proposed operations are not executable".into());
    }
    explanations
        .push("foreign manager resources are preserved and global atomicity is not assumed".into());
    explanations.extend(conflict_analysis.informational);
    explanations.extend(ordering_notes);
    let forward_default_closures = publication_closures(&operations, &docker_snapshot);
    let output_warnings = output_cut_warnings(
        &operations,
        &host_snapshot.resolvers,
        &host_snapshot
            .addresses
            .records
            .iter()
            .map(|record| record.address)
            .collect::<Vec<_>>(),
    );
    let mut nat_warnings = srcnat_host_warnings(&operations, &host_snapshot);
    nat_warnings.extend(kept_port_warnings(&operations));
    let mut input_warnings = input_default_warnings(&operations, &host_snapshot);
    input_warnings.extend(published::exposure_warnings(&input.policy, &host_snapshot));
    input_warnings.extend(published::shared_remainder_warnings(&operations));
    if policy_consumes_docker_evidence(&input.policy) {
        input_warnings.extend(host_network_notice(&docker_snapshot));
    }
    let mut coexistence = Vec::new();
    let mut managers = Vec::new();
    if !coexisting_input_chains.is_empty() {
        managers.push(named_managers(
            &backend.observation,
            &coexisting_input_chains,
        ));
    }
    if operations.iter().any(|operation| {
        operation_scope(operation).is_some_and(|(path, _)| path == PacketPath::Input)
    }) {
        managers.extend(legacy_input_chains(&backend.observation));
    }
    if !managers.is_empty() {
        coexistence.push(foreign_input_notice(
            &managers.join(", "),
            input.policy.default_action,
        ));
    }
    coexistence.extend(rewritten_into_allows);
    explanations.extend(coexistence.iter().cloned());
    input_warnings.extend(coexistence);
    // The required hooks that have no observed foreign chain and rest on the
    // adapter's evidence of a bare hook (a hook the planner refused the
    // evidence of was blocked above); Apply's live recheck needs them.
    let hooks_without_foreign_chains = required_hooks
        .iter()
        .copied()
        .filter(|hook| {
            !backend
                .observation
                .hooks
                .iter()
                .any(|observed| observed.hook == *hook)
                && managed_hook_without_foreign_chains(&backend.observation, *hook).is_some()
        })
        .collect::<Vec<_>>();
    DiagnosticPlan {
        local_source_advisories,
        forward_default_closures,
        output_warnings,
        nat_warnings,
        input_warnings,
        version: PLAN_VERSION,
        applicability,
        operations,
        preconditions: Preconditions {
            input_fingerprint: precondition_fingerprint(input),
            observation_generation: backend.observation.generation,
            backend_identity: backend.observation.identity.clone(),
            backend_version: backend.observation.version.clone(),
            required_hooks: required_hooks.into_iter().collect(),
            required_priorities: required_priorities.into_iter().collect(),
            policy_priorities: policy_priorities.into_iter().collect(),
            backend: backend.observation.backend,
            mode: backend.observation.mode,
            hooks_without_foreign_chains,
        },
        ownership,
        unknowns,
        explanations,
    }
}

/// Conflict analysis over flat rule observations only (lifted into a
/// structured ruleset whose rewrites are unobserved).
pub fn analyze_foreign_rules(
    operations: &[PlanOperation],
    foreign_rules: &[ObservedFirewallRule],
) -> ConflictAnalysis {
    analyze_foreign_state(operations, foreign_rules, None)
}

/// Blocking findings for planned allows come from the path analysis of
/// `ruleset` (or of `foreign_rules` lifted when it is absent); informational
/// notes for planned blocks come from the flat observations.
pub fn analyze_foreign_state(
    operations: &[PlanOperation],
    foreign_rules: &[ObservedFirewallRule],
    ruleset: Option<&ForeignRuleset>,
) -> ConflictAnalysis {
    let lifted;
    let ruleset = match ruleset {
        Some(ruleset) => ruleset,
        None => {
            lifted = ForeignRuleset::from_flat(foreign_rules);
            &lifted
        }
    };
    let mut analysis = block_rule_notes(operations, foreign_rules);
    analysis.blocking = paths::analyze_allows(operations, ruleset);
    analysis
        .blocking
        .extend(paths::analyze_deny_bypasses(operations, ruleset));
    // A ManyFW NAT entry collides with a foreign translation of its traffic
    // (#65 stage 4); Apply repeats this on the live listing.
    analysis
        .blocking
        .extend(paths::own_translation_collisions(operations, ruleset));
    // ManyFW's own dstnat may not translate the traffic of its own denies
    // (#65 stage-4 audit, H1).
    analysis
        .blocking
        .extend(paths::own_nat_deny_bypasses(operations, ruleset));
    analysis.blocking.sort_by(|left, right| {
        left.code
            .cmp(&right.code)
            .then(left.detail.cmp(&right.detail))
    });
    // Equal findings are one finding whatever their notes: merge the notes.
    let mut merged: Vec<ConflictDiagnostic> = Vec::new();
    for finding in std::mem::take(&mut analysis.blocking) {
        match merged.last_mut() {
            Some(last) if last.code == finding.code && last.detail == finding.detail => {
                merge_subject(&mut last.subject, finding.subject);
                last.notes.extend(finding.notes);
                last.notes.sort();
                last.notes.dedup();
            }
            _ => merged.push(finding),
        }
    }
    analysis.blocking = merged;
    analysis
}

/// The subject of findings that read the same: shadows of one allow rule keep
/// every statement, and each stands when any reach of it does. Anything else
/// mixed in is not a shadow.
fn merge_subject(kept: &mut ConflictSubject, other: ConflictSubject) {
    match (kept, other) {
        (
            ConflictSubject::ShadowedAllow {
                rule_id,
                statements,
            },
            ConflictSubject::ShadowedAllow {
                rule_id: other_rule,
                statements: other_statements,
            },
        ) if *rule_id == other_rule => {
            for (reached, stands) in other_statements {
                *statements.entry(reached).or_default() |= stands;
            }
        }
        (kept, other) => {
            if *kept != other {
                *kept = ConflictSubject::Other;
            }
        }
    }
}

fn block_rule_notes(
    operations: &[PlanOperation],
    foreign_rules: &[ObservedFirewallRule],
) -> ConflictAnalysis {
    let mut analysis = ConflictAnalysis::default();
    for operation in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            source_subnets,
            source_interfaces,
            host_address,
            family,
            path,
            action,
            protocol,
            ports,
            ..
        } = operation
        else {
            continue;
        };
        for foreign in foreign_rules {
            if foreign.owner == Ownership::Manyfw
                || foreign.family != *family
                || !foreign_hook_relevant(*path, foreign.hook)
                || !matches!(
                    foreign.verdict,
                    ObservedRuleVerdict::Drop
                        | ObservedRuleVerdict::PolicyDrop
                        | ObservedRuleVerdict::Reject
                        | ObservedRuleVerdict::Unknown
                )
            {
                continue;
            }
            let mut overlap = foreign_rule_overlap(
                foreign,
                *family,
                source_subnets,
                source_interfaces,
                host_address,
                *protocol,
                ports,
            );
            // A rule in a chain whose base-hook/jump provenance is unknown
            // cannot be ruled out as part of this packet path.
            if foreign.hook == Hook::Unknown && overlap == RuleOverlap::Overlap {
                overlap = RuleOverlap::Unknown;
            }
            if overlap == RuleOverlap::Disjoint {
                continue;
            }
            let location = format_foreign_rule(foreign);
            if *action != Action::Deny {
                continue;
            }
            if foreign.verdict == ObservedRuleVerdict::PolicyDrop {
                analysis.informational.push(format!(
                    "block rule {rule_id} may overlap {location}; the drop policy applies only to packets that reach the end of the base chain"
                ));
            } else if foreign.analyzable
                && foreign.verdict != ObservedRuleVerdict::Unknown
                && overlap == RuleOverlap::Overlap
            {
                analysis.informational.push(format!(
                    "redundant block rule {rule_id}: {location} already drops matching traffic"
                ));
            } else if !foreign.analyzable
                || foreign.verdict == ObservedRuleVerdict::Unknown
                || overlap == RuleOverlap::Unknown
            {
                analysis.informational.push(format!(
                    "block rule {rule_id} may overlap {location}; the foreign rule cannot be fully analyzed, but this uncertainty does not weaken the explicit ManyFW drop"
                ));
            }
        }
    }
    analysis.informational.sort();
    analysis.informational.dedup();
    analysis
}

fn foreign_hook_relevant(path: PacketPath, hook: Hook) -> bool {
    if path == PacketPath::Output {
        // Locally generated traffic crosses OUTPUT then POSTROUTING.
        return matches!(hook, Hook::Unknown | Hook::Output | Hook::Postrouting);
    }
    hook == Hook::Unknown
        || hook == Hook::Prerouting
        || hook == hook_for_path(path)
        || (path == PacketPath::Forward && hook == Hook::Postrouting)
}

fn hook_for_path(path: PacketPath) -> Hook {
    match path {
        PacketPath::Input => Hook::Input,
        PacketPath::Forward => Hook::Forward,
        PacketPath::Output => Hook::Output,
    }
}

fn foreign_rule_overlap(
    foreign: &ObservedFirewallRule,
    family: AddressFamily,
    source_subnets: &[ipnet::IpNet],
    source_interfaces: &[InterfaceSelector],
    host_address: &Option<IpAddr>,
    protocol: Protocol,
    ports: &PortScope,
) -> RuleOverlap {
    let mut unknown = !foreign.analyzable;
    // A foreign rule that may run in prerouting sees the packet before
    // destination NAT can rewrite its address and port, and before a VRF or
    // similar device can change its ingress interface for INPUT. Those
    // fields cannot rule such a rule out.
    let same_view = !matches!(foreign.hook, Hook::Prerouting | Hook::Unknown);
    if foreign
        .address_family
        .is_some_and(|observed| observed != family)
    {
        return RuleOverlap::Disjoint;
    }
    if foreign
        .protocol
        .is_some_and(|observed| observed != protocol)
    {
        return RuleOverlap::Disjoint;
    }
    if !foreign.source_subnets.is_empty() {
        if source_subnets.is_empty() {
            unknown = true;
        } else if !source_subnets.iter().any(|policy| {
            foreign.source_subnets.iter().any(|observed| {
                policy.contains(&observed.network()) || observed.contains(&policy.network())
            })
        }) {
            return RuleOverlap::Disjoint;
        }
    }
    if !foreign.destination_subnets.is_empty() {
        match host_address {
            Some(address)
                if foreign
                    .destination_subnets
                    .iter()
                    .any(|network| network.contains(address)) => {}
            Some(_) if same_view => return RuleOverlap::Disjoint,
            Some(_) | None => unknown = true,
        }
    }
    if !foreign.input_interfaces.is_empty() {
        // Prefix syntax in old or externally supplied observations, or a
        // set reference (`@name`), is not an exact interface name. Do not
        // use it to rule out an overlap.
        if source_interfaces.is_empty()
            || foreign
                .input_interfaces
                .iter()
                .any(|observed| observed.contains(['*', '+']) || observed.starts_with('@'))
        {
            unknown = true;
        } else if !source_interfaces.iter().any(|selector| {
            matches!(selector, InterfaceSelector::Exact(name)
                if foreign.input_interfaces.iter().any(|observed| observed == name))
        }) {
            // A glob may match the observed name; only exact names seen at
            // the same point can prove the interfaces differ.
            let all_exact = source_interfaces
                .iter()
                .all(|selector| matches!(selector, InterfaceSelector::Exact(_)));
            if same_view && all_exact {
                return RuleOverlap::Disjoint;
            }
            unknown = true;
        }
    }
    if !foreign.destination_ports.is_empty() {
        match ports {
            PortScope::Any => {}
            PortScope::Specific(policy_ports) => {
                if !policy_ports.iter().any(|policy| {
                    foreign.destination_ports.iter().any(|observed| {
                        policy.start <= observed.end && observed.start <= policy.end
                    })
                }) {
                    if same_view {
                        return RuleOverlap::Disjoint;
                    }
                    unknown = true;
                }
            }
            PortScope::NotApplicable => return RuleOverlap::Disjoint,
        }
    }
    if unknown {
        RuleOverlap::Unknown
    } else {
        RuleOverlap::Overlap
    }
}

fn format_foreign_rule(rule: &ObservedFirewallRule) -> String {
    let priority = rule
        .priority
        .map_or_else(|| "unknown".into(), |value| value.to_string());
    let handle = rule
        .handle
        .map_or_else(|| "unknown".into(), |value| value.to_string());
    let owner = match rule.owner {
        Ownership::Unknown => "unknown".into(),
        value => format!("{value:?}"),
    };
    let kind = if rule.verdict == ObservedRuleVerdict::PolicyDrop {
        "foreign drop policy"
    } else {
        "foreign rule"
    };
    format!(
        "{kind} table {} chain {} hook {:?} priority {} handle {} owner {}",
        rule.table, rule.chain, rule.hook, priority, handle, owner
    )
}

fn backend_observation_state(observation: &BackendObservation) -> CapabilityState {
    if observation.identity.is_empty() || observation.version.is_none() {
        CapabilityState::Unknown
    } else {
        CapabilityState::Supported
    }
}

fn is_verified_forward_drop_plan(
    policy: &NormalizedPolicy,
    docker: &docker::DockerDiscoveryResult,
) -> bool {
    policy.default_action == Action::Allow
        && !policy.rules.is_empty()
        && policy.rules.iter().all(|rule| {
            let Selector::Docker(selector) = &rule.destination else {
                return false;
            };
            rule.action == Action::Deny
                && docker.containers.iter().any(|container| {
                    let identity_matches =
                        container.logical_identity.as_ref().is_some_and(|identity| {
                            identity.value == *selector
                                || identity.value == format!("docker:{selector}")
                        });
                    identity_matches
                        && container.lifecycle == docker::LifecycleState::Running
                        && container.operational_status == docker::OperationalStatus::Running
                        && container.observed_endpoints.iter().any(|endpoint| {
                            endpoint.mechanism == docker::PublicationMechanism::Nat
                                && matches!(
                                    endpoint.network_mode,
                                    docker::NetworkMode::Bridge | docker::NetworkMode::Custom(_)
                                )
                                && endpoint.family != docker::IpFamily::Unspecified
                                && endpoint.host.address.is_some()
                                && endpoint.host.port != 0
                                && endpoint.container_port != 0
                                && !endpoint.container_addresses.is_empty()
                        })
                })
        })
}

fn backend_mode_matches_kind(kind: BackendKind, mode: BackendMode) -> bool {
    match mode {
        BackendMode::Unknown => false,
        BackendMode::NativeNftables => kind == BackendKind::Nftables,
        BackendMode::IptablesDocker => kind == BackendKind::Iptables,
        BackendMode::UfwManaged => kind == BackendKind::Ufw,
        BackendMode::FirewalldManaged => kind == BackendKind::Firewalld,
        BackendMode::DockerManaged => kind == BackendKind::Docker,
        BackendMode::Host => matches!(kind, BackendKind::Nftables | BackendKind::Iptables),
    }
}

/// The address families a rule can match: those of its protocol (ICMP is
/// IPv4, ICMPv6 IPv6, TCP and UDP both) intersected with those of its
/// source. A source that names subnets matches only their families: a zone
/// with IPv4 subnets alone has no IPv6 source at all, so an ICMPv6 rule from
/// it matches nothing, and must never become an IPv6 operation without a
/// source match (which would admit every IPv6 source). A source without
/// subnets (an interface-only zone, `any`) has no subnet constraint and
/// spans both families.
fn rule_families(policy: &NormalizedPolicy, rule: &crate::Rule) -> Vec<AddressFamily> {
    let family_of = |network: &ipnet::IpNet| {
        if network.addr().is_ipv6() {
            AddressFamily::Ipv6
        } else {
            AddressFamily::Ipv4
        }
    };
    let both = || BTreeSet::from([AddressFamily::Ipv4, AddressFamily::Ipv6]);
    let protocol = match rule.protocol {
        Protocol::Icmp => Some(BTreeSet::from([AddressFamily::Ipv4])),
        Protocol::Icmpv6 => Some(BTreeSet::from([AddressFamily::Ipv6])),
        Protocol::Tcp | Protocol::Udp => None,
    };
    let source = match &rule.source {
        Selector::Cidr(network) => Some(BTreeSet::from([family_of(network)])),
        Selector::Zone(name) => policy.zones.get(name).map(|zone| {
            if zone.subnets.is_empty() {
                both()
            } else {
                zone.subnets.iter().map(family_of).collect()
            }
        }),
        // Schema v2 `any`: every IPv4 and IPv6 address. A schema v2
        // `docker:` source (#65 stage 5) spans both here; its operations are
        // then kept for the families its planned networks have.
        Selector::Any | Selector::Docker(_) => Some(both()),
        Selector::Identity(_) | Selector::Host(_) => None,
    };
    let families = match (protocol, source) {
        (Some(protocol), Some(source)) => protocol.intersection(&source).copied().collect(),
        (Some(families), None) | (None, Some(families)) => families,
        (None, None) => BTreeSet::new(),
    };
    families.into_iter().collect()
}

/// Why a rule matches no address family, when its protocol and the subnets
/// of its source exclude each other (for example ICMPv6 from a zone with
/// IPv4 subnets only).
fn disjoint_family_detail(policy: &NormalizedPolicy, rule: &crate::Rule) -> Option<String> {
    let protocol = match rule.protocol {
        Protocol::Icmp => "icmp (IPv4)",
        Protocol::Icmpv6 => "icmpv6 (IPv6)",
        Protocol::Tcp | Protocol::Udp => return None,
    };
    let has_source_family = matches!(&rule.source, Selector::Cidr(_))
        || matches!(&rule.source, Selector::Zone(name) if policy.zones.get(name).is_some_and(|zone| !zone.subnets.is_empty()));
    (has_source_family && rule_families(policy, rule).is_empty()).then(|| {
        format!(
            "rule {}: protocol {protocol} and the subnets of its source share no address family, so it matches nothing; add a source subnet of that family or remove the rule",
            rule.id
        )
    })
}

fn rule_source_interfaces(policy: &NormalizedPolicy, source: &Selector) -> Vec<InterfaceSelector> {
    match source {
        Selector::Zone(name) => policy
            .zones
            .get(name)
            .map(|zone| zone.interfaces.clone())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Every address of `family`.
fn every_network(family: AddressFamily) -> ipnet::IpNet {
    let address = match family {
        AddressFamily::Ipv4 => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        AddressFamily::Ipv6 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    ipnet::IpNet::new(address, 0).expect("a /0 is a valid prefix")
}

fn rule_source_subnets(
    policy: &NormalizedPolicy,
    source: &Selector,
    family: AddressFamily,
) -> Vec<ipnet::IpNet> {
    let subnets = match source {
        Selector::Cidr(network) => vec![*network],
        Selector::Zone(name) => policy
            .zones
            .get(name)
            .map(|zone| zone.subnets.clone())
            .unwrap_or_default(),
        // A `host:local-address:<ip>` source (OUTPUT): that one address.
        Selector::Host(id) => id
            .strip_prefix(crate::policy_v2::HOST_LOCAL_ADDRESS_PREFIX)
            .and_then(|address| address.parse::<IpAddr>().ok())
            .map(|address| vec![ipnet::IpNet::from(address)])
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    subnets
        .into_iter()
        .filter(|network| match family {
            AddressFamily::Ipv4 => network.addr().is_ipv4(),
            AddressFamily::Ipv6 => network.addr().is_ipv6(),
        })
        .collect()
}

type RulePath = (
    AddressFamily,
    PacketPath,
    Option<u16>,
    Option<u16>,
    Option<docker::PublicationMechanism>,
    Option<IpAddr>,
    Vec<docker::ContainerAddress>,
);

/// Why a `docker:` destination cannot be planned from where its containers'
/// network namespaces are: one that cannot be told (either schema), or the
/// host's under schema v1, which plans no INPUT drop for it.
fn docker_namespace_refusal(
    rule: &crate::Rule,
    selector: &str,
    containers: &[docker::ContainerObservation],
    v2: bool,
) -> Option<String> {
    let name = selector.strip_prefix("docker:").unwrap_or(selector);
    if let Some(reason) = namespace::unplaced_replica(name, containers) {
        return Some(format!("rule {}: {reason}", rule.id));
    }
    (!v2 && namespace::runs_in_host_network(name, containers)).then(|| {
        format!(
            "rule {}: docker:{name} runs in the host network namespace, so it has no publication for this rule to match; name host:self (with the ports)",
            rule.id
        )
    })
}

/// Schema v2 `docker:` destinations (ADR-0007 4.4): FORWARD on each DNAT'd
/// publication, as in v1, and INPUT for the identity's host-network
/// containers, whose services listen on this host's own addresses.
fn v2_docker_paths(
    rule: &crate::Rule,
    selector: &str,
    containers: &[docker::ContainerObservation],
    source_families: &[AddressFamily],
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) -> Vec<RulePath> {
    let identity = |container: &&docker::ContainerObservation| {
        container.operational_status == docker::OperationalStatus::Running
            && container.lifecycle == docker::LifecycleState::Running
            && container.logical_identity.as_ref().is_some_and(|identity| {
                identity.value == selector || identity.value == format!("docker:{selector}")
            })
    };
    let name = selector.strip_prefix("docker:").unwrap_or(selector);
    let host_network = namespace::runs_in_host_network(name, containers);
    let published = containers
        .iter()
        .filter(identity)
        .any(|container| network_namespace(container, containers) != NetworkNamespace::Host);
    // A host-network container listens on this host's own addresses: an
    // allow to it would be a host-wide INPUT allow of those ports, and
    // nothing proves which of the host's listeners are the container's.
    // A drop there only closes more (it stays planned).
    if host_network && rule.action == Action::Allow {
        let detail = format!(
            "rule {}: docker:{} runs in the host network namespace, so an allow to it would admit those ports to every service of this host, with no evidence of which listeners are the container's; name host:self (with the ports) for an intentionally host-wide rule",
            rule.id,
            selector.strip_prefix("docker:").unwrap_or(selector)
        );
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
        return Vec::new();
    }
    let mut paths = if published || !host_network {
        docker_rule_paths(
            rule,
            selector,
            containers,
            source_families,
            reasons,
            unknowns,
        )
    } else {
        Vec::new()
    };
    if host_network {
        if source_families.is_empty() {
            let detail = format!("address family for rule {} is unknown", rule.id);
            reasons.push(BlockReason::Unknown {
                detail: detail.clone(),
            });
            unknowns.push(detail);
        }
        for family in source_families {
            paths.push((
                *family,
                PacketPath::Input,
                None,
                None,
                None,
                None,
                Vec::new(),
            ));
        }
    }
    paths
}

/// Schema v2 `cidr:`/`zone:` destinations (ADR-0007 4.3, 4.4): FORWARD for
/// each family the source and destination share, matched by the
/// destination's networks of that family and (FORWARD only) the zone's
/// interfaces; plus INPUT, matched by the destination networks, unless the
/// destination provably cannot be delivered locally (see
/// `paths::destination_needs_input`; Apply rechecks it on live routes). A
/// zone that lists only interfaces names every address, this host's own
/// among them, and INPUT cannot match an output interface: it is refused.
fn v2_network_destination_paths(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
    local_delivery: &LocalSources,
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) -> (Vec<RulePath>, Vec<DestinationMatch>) {
    let mut refuse = |detail: String| {
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
    };
    let (subnets, interfaces) = match &rule.destination {
        Selector::Cidr(network) => (vec![*network], Vec::new()),
        Selector::Zone(name) => match policy.zones.get(name) {
            Some(zone) if zone.subnets.is_empty() => {
                refuse(format!(
                    "rule {}: destination zone {name} lists only interfaces; it names every address, this host's own among them, and on INPUT an output interface cannot be matched (ADR-0007 4.3): add the zone's subnets, or name host:self for this host's services",
                    rule.id
                ));
                return (Vec::new(), Vec::new());
            }
            Some(zone) => (zone.subnets.clone(), zone.interfaces.clone()),
            None => {
                refuse(format!(
                    "rule {}: destination zone {name} is unknown",
                    rule.id
                ));
                return (Vec::new(), Vec::new());
            }
        },
        _ => return (Vec::new(), Vec::new()),
    };
    let mut paths = Vec::new();
    let mut matches = Vec::new();
    for family in rule_families(policy, rule) {
        let family_subnets = subnets
            .iter()
            .filter(|network| network.addr().is_ipv4() == (family == AddressFamily::Ipv4))
            .copied()
            .collect::<Vec<_>>();
        if family_subnets.is_empty() {
            continue;
        }
        paths.push((
            family,
            PacketPath::Forward,
            None,
            None,
            None,
            None,
            Vec::new(),
        ));
        matches.push((family_subnets.clone(), interfaces.clone()));
        if paths::destination_needs_input(&family_subnets, family, local_delivery) {
            paths.push((
                family,
                PacketPath::Input,
                None,
                None,
                None,
                None,
                Vec::new(),
            ));
            matches.push((family_subnets, Vec::new()));
        }
    }
    if paths.is_empty() {
        refuse(format!(
            "rule {}: its source and destination share no address family",
            rule.id
        ));
    }
    (paths, matches)
}

/// Schema v2 chain state (ADR-0007 4.5): with a deny default, a FORWARD
/// default per family preceded by the container-bridge/`lo` exemption, so
/// the default governs inbound forwarded traffic only; then the connection
/// state of every owned chain scope the plan uses.
#[allow(clippy::too_many_arguments)]
fn plan_v2_chain_state(
    policy: &NormalizedPolicy,
    docker: &docker::DockerDiscoveryResult,
    host: &crate::host::HostNetworkObservation,
    backend: &BackendCapabilityObservation,
    operations: &mut Vec<PlanOperation>,
    required_hooks: &mut BTreeSet<Hook>,
    required_priorities: &mut BTreeSet<i32>,
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) {
    if policy.default_action == Action::Deny {
        // With Docker's networks observed the exemption admits bridges by
        // name form; a host without Docker exempts `lo` alone.
        let networks_complete = docker
            .networks
            .as_ref()
            .is_some_and(|networks| networks.outcome == docker::CollectionOutcome::Complete);
        let ingress = if networks_complete {
            plan_container_ingress(docker, host).map(|exact| (exact, true))
        } else {
            forward_exemption_interfaces(docker, host)
                .map(|links| (links.into_iter().map(|link| link.name).collect(), false))
        };
        match ingress {
            Ok((exact, docker_bridges)) => {
                // The default closes every observed publication and lists
                // them (`publication_closures`), so it needs the
                // publications observed completely, `docker:` selector or
                // not: a failed inspection with healthy networks would hide
                // a container's publication. A host where Docker is
                // unavailable and no interface looks like a Docker bridge
                // (the exception of `forward_exemption_interfaces`, which
                // returns no bridge for it) has none.
                let networks_observed = docker.networks.as_ref().is_some_and(|networks| {
                    networks.outcome == docker::CollectionOutcome::Complete
                });
                if networks_observed && !docker_complete_except_identities(docker) {
                    reasons.push(BlockReason::ObservationIncomplete {
                        detail: "the FORWARD default closes Docker's published ports, but Docker's publications are not observed completely".into(),
                    });
                    unknowns.push("Docker publication coverage is incomplete".into());
                }
                required_hooks.insert(Hook::Forward);
                require_capability(
                    reasons,
                    unknowns,
                    "forward_hook",
                    backend.capabilities.forward_hook,
                );
                match backend
                    .observation
                    .hooks
                    .iter()
                    .find(|hook| hook.hook == Hook::Forward)
                {
                    Some(hook) if hook.present == CapabilityState::Supported => match hook.priority
                    {
                        Some(priority) => {
                            required_priorities.insert(priority);
                        }
                        None => reasons.push(BlockReason::MissingPriority {
                            hook: Hook::Forward,
                        }),
                    },
                    None => match managed_hook_without_foreign_chains(
                        &backend.observation,
                        Hook::Forward,
                    ) {
                        Some(priority) => {
                            required_priorities.insert(priority);
                        }
                        None => reasons.push(BlockReason::MissingHook {
                            hook: Hook::Forward,
                        }),
                    },
                    _ => reasons.push(BlockReason::MissingHook {
                        hook: Hook::Forward,
                    }),
                }
                let mut interfaces = exact.clone();
                interfaces.push("lo".into());
                interfaces.sort();
                interfaces.dedup();
                // The exemption matches ingress interfaces, like an explicit
                // interface rule.
                require_capability(
                    reasons,
                    unknowns,
                    "interface_matching",
                    backend.capabilities.interface_matching,
                );
                for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
                    require_capability(
                        reasons,
                        unknowns,
                        if family == AddressFamily::Ipv4 {
                            "ipv4"
                        } else {
                            "ipv6"
                        },
                        match family {
                            AddressFamily::Ipv4 => backend.capabilities.ipv4,
                            AddressFamily::Ipv6 => backend.capabilities.ipv6,
                        },
                    );
                    let managed_resource = managed_resource_for_scope(
                        &backend.observation,
                        PacketPath::Forward,
                        family,
                    );
                    operations.push(PlanOperation::ForwardIngressExemption {
                        family,
                        interfaces: interfaces.clone(),
                        managed_resource: managed_resource.clone(),
                        bridge_links: Vec::new(),
                        docker_bridges,
                    });
                    operations.push(PlanOperation::SetManagedDefault {
                        action: Action::Deny,
                        path: PacketPath::Forward,
                        family,
                        managed_resource,
                    });
                }
            }
            Err(reason) => {
                let detail = format!(
                    "a schema v2 deny default also closes inbound forwarded traffic, but its exemption for container traffic cannot be planned: {reason}"
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
            }
        }
    }
    let scopes = operations
        .iter()
        .filter_map(operation_scope)
        .collect::<BTreeSet<_>>();
    // Connection state matches conntrack states in every chain, the input
    // chain's loopback exception an ingress interface, and the output
    // chain's an output interface: the same capabilities an explicit rule
    // with those matches requires.
    if !scopes.is_empty() {
        require_capability(
            reasons,
            unknowns,
            "conntrack",
            backend.capabilities.conntrack,
        );
    }
    if scopes
        .iter()
        .any(|(path, _)| matches!(path, PacketPath::Input | PacketPath::Output))
    {
        require_capability(
            reasons,
            unknowns,
            "interface_matching",
            backend.capabilities.interface_matching,
        );
    }
    for (path, family) in scopes {
        operations.push(PlanOperation::ConnectionState {
            path,
            family,
            managed_resource: managed_resource_for_scope(&backend.observation, path, family),
        });
    }
}

/// Whether an interface name looks like a Docker bridge (`docker0`, or
/// `br-` and twelve hex digits). A host whose Docker is unavailable may
/// exempt only `lo` when no interface looks like one; Apply repeats the
/// check on live links.
pub fn looks_like_docker_bridge(name: &str) -> bool {
    name == "docker0"
        || name
            .strip_prefix("br-")
            .is_some_and(|id| id.len() == 12 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// The host snapshot's interfaces and addresses, when both are complete.
fn host_links(
    host: &crate::host::HostNetworkObservation,
) -> Result<
    (
        &[crate::host::NetworkInterface],
        &[crate::host::InterfaceAddress],
    ),
    String,
> {
    let complete = |completeness, outcome| {
        completeness == crate::host::Completeness::Complete
            && outcome == crate::host::CollectionOutcome::Complete
    };
    if !complete(host.interfaces.completeness, host.interfaces.outcome)
        || !complete(host.addresses.completeness, host.addresses.outcome)
    {
        return Err(
            "the host interface or address observation is incomplete, so Docker's bridges cannot be correlated with their links".into(),
        );
    }
    Ok((&host.interfaces.records, &host.addresses.records))
}

/// The bridges of the networks `targets` are on, when every one resolves
/// and its link correlates with its network; empty otherwise (the allow
/// is then refused).
fn container_bridges(
    docker: &docker::DockerDiscoveryResult,
    host: &crate::host::HostNetworkObservation,
    targets: &[docker::ContainerAddress],
) -> Vec<InterfaceSelector> {
    let Some(networks) = docker.networks.as_ref() else {
        return Vec::new();
    };
    let Ok(links) = host_links(host).and_then(|(interfaces, addresses)| {
        correlate_container_bridges(networks, interfaces, addresses)
    }) else {
        return Vec::new();
    };
    let bridges = targets
        .iter()
        .map(|target| {
            networks
                .bridge_of(&target.network)
                .filter(|bridge| links.iter().any(|link| link.name == *bridge))
        })
        .collect::<Option<BTreeSet<_>>>();
    bridges
        .map(|bridges| bridges.into_iter().map(InterfaceSelector::Exact).collect())
        .unwrap_or_default()
}

/// The ingress interfaces a v2 forward default exempts besides `lo`: every
/// observed Docker container bridge. Docker's networks must be observed
/// completely, each bridge resolved; only a host where Docker is unavailable
/// and no interface looks like a Docker bridge (`docker0`, `br-` and twelve
/// hex digits) counts as a host without Docker.
fn forward_exemption_interfaces(
    docker: &docker::DockerDiscoveryResult,
    host: &crate::host::HostNetworkObservation,
) -> Result<Vec<BridgeLink>, String> {
    if let Some(networks) = docker
        .networks
        .as_ref()
        .filter(|networks| networks.outcome == docker::CollectionOutcome::Complete)
    {
        return host_links(host).and_then(|(interfaces, addresses)| {
            correlate_container_bridges(networks, interfaces, addresses)
        });
    }
    let docker_unavailable = docker.outcome == docker::CollectionOutcome::Unavailable
        && docker
            .networks
            .as_ref()
            .is_none_or(|networks| networks.outcome == docker::CollectionOutcome::Unavailable);
    let interfaces_complete = host.interfaces.completeness == crate::host::Completeness::Complete
        && host.interfaces.outcome == crate::host::CollectionOutcome::Complete;
    if docker_unavailable
        && interfaces_complete
        && !host
            .interfaces
            .records
            .iter()
            .any(|interface| looks_like_docker_bridge(&interface.name))
    {
        return Ok(Vec::new());
    }
    Err(match &docker.networks {
        Some(networks) => format!(
            "the Docker network observation is {:?}, so the container bridges cannot be resolved",
            networks.outcome
        ),
        None => "Docker's networks were not observed, so the container bridges cannot be resolved"
            .into(),
    })
}

fn docker_rule_paths(
    rule: &crate::Rule,
    selector: &str,
    containers: &[docker::ContainerObservation],
    source_families: &[AddressFamily],
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) -> Vec<RulePath> {
    let mut endpoints = containers
        .iter()
        .filter(|container| {
            container.operational_status == docker::OperationalStatus::Running
                && container.lifecycle == docker::LifecycleState::Running
                && container.logical_identity.as_ref().is_some_and(|identity| {
                    identity.value == selector || identity.value == format!("docker:{selector}")
                })
        })
        .flat_map(|container| {
            container
                .observed_endpoints
                .iter()
                .filter(move |endpoint| endpoint.instance_id == container.instance.id)
        })
        .filter(|endpoint| {
            endpoint_protocol_matches(rule.protocol, endpoint.protocol)
                && rule_port_matches(rule, endpoint.container_port)
        })
        .cloned()
        .collect::<Vec<_>>();
    endpoints.sort_by_key(|endpoint| format!("{endpoint:?}"));
    endpoints.dedup();

    let mut paths = Vec::new();
    for endpoint in endpoints {
        let family = match endpoint.family {
            docker::IpFamily::Ipv4 => AddressFamily::Ipv4,
            docker::IpFamily::Ipv6 => AddressFamily::Ipv6,
            docker::IpFamily::Unspecified => {
                reasons.push(BlockReason::Unknown {
                    detail: format!("Docker endpoint family is unknown for rule {}", rule.id),
                });
                unknowns.push(format!(
                    "Docker endpoint family is unknown for rule {}",
                    rule.id
                ));
                continue;
            }
        };
        if !source_families.contains(&family) {
            continue;
        }
        let verified_nat_custom_network = endpoint.mechanism == docker::PublicationMechanism::Nat
            && matches!(endpoint.network_mode, docker::NetworkMode::Custom(_));
        // A failed verification is the cause to report, not the network mode.
        let unverified = matches!(endpoint.network_mode, docker::NetworkMode::Custom(_))
            && matches!(&endpoint.mechanism, docker::PublicationMechanism::Unknown(reason)
                if reason.starts_with(docker::UNVERIFIED_DNAT_PREFIX));
        if endpoint.network_mode != docker::NetworkMode::Bridge
            && !verified_nat_custom_network
            && !unverified
        {
            reasons.push(BlockReason::Unknown {
                detail: format!(
                    "Docker publication mode {:?} is not safely attributable for rule {}",
                    endpoint.network_mode, rule.id
                ),
            });
            unknowns.push(format!(
                "Docker publication network mode for rule {} is unsupported",
                rule.id
            ));
            continue;
        }
        let (path, mechanism) = match endpoint.mechanism {
            docker::PublicationMechanism::Nat => {
                (PacketPath::Forward, docker::PublicationMechanism::Nat)
            }
            docker::PublicationMechanism::UserlandProxy => (
                PacketPath::Input,
                docker::PublicationMechanism::UserlandProxy,
            ),
            docker::PublicationMechanism::Direct | docker::PublicationMechanism::Unknown(_) => {
                reasons.push(BlockReason::Unknown {
                    detail: format!(
                        "Docker publication mechanism {:?} is unsupported for rule {}",
                        endpoint.mechanism, rule.id
                    ),
                });
                unknowns.push(format!(
                    "Docker publication mechanism for rule {} is unsupported",
                    rule.id
                ));
                continue;
            }
        };
        let mut targets = endpoint.container_addresses;
        if mechanism == docker::PublicationMechanism::Nat {
            targets.retain(|target| match family {
                AddressFamily::Ipv4 => target.address.is_ipv4(),
                AddressFamily::Ipv6 => target.address.is_ipv6(),
            });
            if targets.is_empty() {
                let detail = format!(
                    "NAT publication for rule {} has no same-family observed container target",
                    rule.id
                );
                reasons.push(BlockReason::Unknown {
                    detail: detail.clone(),
                });
                unknowns.push(detail);
                continue;
            }
        }
        targets.sort_by_key(|target| format!("{target:?}"));
        targets.dedup();
        paths.push((
            family,
            path,
            Some(endpoint.host.port),
            Some(endpoint.container_port),
            Some(mechanism),
            endpoint.host.address,
            targets,
        ));
    }
    paths.sort_by_key(|path| format!("{path:?}"));
    if paths.is_empty() {
        let detail = format!(
            "no supported observed Docker publication matches rule {} and target {selector}",
            rule.id
        );
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
    }
    paths
}

fn endpoint_protocol_matches(
    rule_protocol: Protocol,
    endpoint_protocol: docker::TransportProtocol,
) -> bool {
    matches!(
        (rule_protocol, endpoint_protocol),
        (Protocol::Tcp, docker::TransportProtocol::Tcp)
            | (Protocol::Udp, docker::TransportProtocol::Udp)
    )
}

fn rule_port_matches(rule: &crate::Rule, port: u16) -> bool {
    match &rule.ports {
        PortScope::Any => true,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| range.start <= port && port <= range.end),
        PortScope::NotApplicable => false,
    }
}

/// The priority ManyFW's own base chain has on `hook`: input and forward
/// -300, output -180, dstnat (prerouting) -110, srcnat (postrouting) 90.
fn managed_hook_priority(hook: Hook) -> Option<i32> {
    match hook {
        Hook::Input => Some(MANAGED_INPUT_CHAIN_PRIORITY),
        Hook::Forward => Some(MANAGED_FORWARD_CHAIN_PRIORITY),
        Hook::Output => Some(MANAGED_OUTPUT_CHAIN_PRIORITY),
        Hook::Prerouting => Some(MANAGED_DSTNAT_CHAIN_PRIORITY),
        Hook::Postrouting => Some(MANAGED_SRCNAT_CHAIN_PRIORITY),
        Hook::Unknown => None,
    }
}

/// ManyFW's own priority on `hook` when the observation's evidence of a hook
/// with no foreign base chain holds (#65 stage 6), else `None`.
///
/// The adapter proves the evidence from the whole listing, the legacy tables
/// and a capability probe; the planner repeats what it can see and refuses
/// the evidence it contradicts: the ruleset must be fully read (every
/// statement read, nothing unanalysable, so a chain it could not read cannot
/// hide), no `ip`, `ip6` or `inet` base chain of it may sit on the hook, and
/// no hook observation of the same hook may exist (that chain is the
/// evidence, with its own priority).
fn managed_hook_without_foreign_chains(
    observation: &BackendObservation,
    hook: Hook,
) -> Option<i32> {
    if !observation.hooks_without_foreign_chains.contains(&hook)
        || observation
            .hooks
            .iter()
            .any(|observed| observed.hook == hook)
    {
        return None;
    }
    let ruleset = observation.ruleset.as_ref()?;
    if !ruleset.fully_read()
        || ruleset.chains.iter().any(|chain| {
            matches!(chain.family.as_str(), "ip" | "ip6" | "inet")
                && chain.base.as_ref().is_some_and(|base| base.hook == hook)
        })
    {
        return None;
    }
    managed_hook_priority(hook)
}

/// Whether `resource` is one of the chains of the verified `inet manyfw`
/// table (an observed `manyfw/<chain>` resource).
fn is_owned_table_resource(
    observation: &BackendObservation,
    resource: &ResourceObservation,
) -> bool {
    matches!(&observation.owned_table, Some(OwnedTableState::Verified { chains })
        if chains.iter().any(|chain| resource.name == format!("manyfw/{chain}")))
}

fn resource_supports_operation(
    resource: &ResourceObservation,
    path: PacketPath,
    family: AddressFamily,
    mode: BackendMode,
) -> bool {
    let expected_hook = hook_for_path(path);
    resource.path == path
        && resource.family == family
        && resource.hook == Some(expected_hook)
        && (resource.ownership == Ownership::Manyfw
            || (mode == BackendMode::IptablesDocker
                && path == PacketPath::Forward
                && resource.ownership == Ownership::Docker))
}

fn docker_user_path_status(backend: &BackendCapabilityObservation) -> &'static str {
    if backend.observation.resources.iter().any(|resource| {
        resource.name.eq_ignore_ascii_case("DOCKER-USER") && resource.path == PacketPath::Forward
    }) {
        "present in the firewall observation; ownership is not inferred from its name"
    } else if backend.observation.backend == BackendKind::Iptables
        && backend.capabilities.ipv4 == CapabilityState::Supported
        && backend.capabilities.ipv6 == CapabilityState::Supported
        && !backend
            .family_limitations
            .contains_key(&AddressFamily::Ipv4)
        && !backend
            .family_limitations
            .contains_key(&AddressFamily::Ipv6)
    {
        "absent from complete IPv4 and IPv6 iptables observations"
    } else {
        "unknown because the relevant firewall chains were not completely observed"
    }
}

fn operation_scope(operation: &PlanOperation) -> Option<(PacketPath, AddressFamily)> {
    match operation {
        PlanOperation::SetManagedDefault { path, family, .. }
        | PlanOperation::EnsureRule { path, family, .. }
        | PlanOperation::ConnectionState { path, family, .. } => Some((*path, *family)),
        PlanOperation::ForwardIngressExemption { family, .. } => {
            Some((PacketPath::Forward, *family))
        }
        PlanOperation::EnsureTranslationAccept { path, family, .. } => Some((*path, *family)),
        // ManyFW's nat chains have no connection state and no default.
        PlanOperation::EnsureTranslation { .. } | PlanOperation::Diagnostic { .. } => None,
    }
}

fn operation_managed_resource(operation: &PlanOperation) -> Option<&str> {
    match operation {
        PlanOperation::SetManagedDefault {
            managed_resource, ..
        }
        | PlanOperation::EnsureRule {
            managed_resource, ..
        }
        | PlanOperation::ConnectionState {
            managed_resource, ..
        }
        | PlanOperation::ForwardIngressExemption {
            managed_resource, ..
        }
        | PlanOperation::EnsureTranslation {
            managed_resource, ..
        }
        | PlanOperation::EnsureTranslationAccept {
            managed_resource, ..
        } => managed_resource.as_deref(),
        PlanOperation::Diagnostic { .. } => None,
    }
}

fn is_forward_drop_operation(operation: &PlanOperation) -> bool {
    matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Deny,
            ..
        }
    ) && operation_managed_resource(operation)
        .is_some_and(|managed| managed.starts_with("manyfw-forward-"))
}

/// The chain ManyFW creates for `path` when a plan needs it, named by its
/// managed resource (`manyfw-<chain>-v4`/`-v6`); `None` for INPUT, whose
/// resource is observed unless the observation carries the typed
/// [`OwnedTableState`] (see `managed_resource_for_scope`).
fn owned_chain_name(path: PacketPath) -> Option<&'static str> {
    match path {
        PacketPath::Input => None,
        PacketPath::Forward => Some("forward"),
        PacketPath::Output => Some("output"),
    }
}

/// An operation of ManyFW's own output chain (schema v2, #65 stage 3).
fn is_owned_output_operation(operation: &PlanOperation) -> bool {
    operation_scope(operation).is_some_and(|(path, _)| path == PacketPath::Output)
        && operation_managed_resource(operation)
            .is_some_and(|managed| managed.starts_with("manyfw-output-"))
}

/// An operation of ManyFW's own forward chain (any kind, schema v2).
fn is_owned_forward_operation(operation: &PlanOperation) -> bool {
    operation_scope(operation).is_some_and(|(path, _)| path == PacketPath::Forward)
        && operation_managed_resource(operation)
            .is_some_and(|managed| managed.starts_with("manyfw-forward-"))
}

fn managed_resource_for_scope(
    observation: &BackendObservation,
    path: PacketPath,
    family: AddressFamily,
) -> Option<String> {
    // ManyFW's own forward and output chains (`manyfw-forward-*`,
    // `manyfw-output-*`), created by the plan that needs them; with the
    // adapter's typed owned-table state (#65 stage 6) the input chain too.
    if let Some(chain) = owned_chain_name(path).or_else(|| {
        (path == PacketPath::Input && observation.owned_table.is_some()).then_some("input")
    }) {
        return Some(format!(
            "manyfw-{chain}-{}",
            match family {
                AddressFamily::Ipv4 => "v4",
                AddressFamily::Ipv6 => "v6",
            }
        ));
    }
    let mut matching = observation
        .resources
        .iter()
        .filter(|resource| {
            resource.ownership == Ownership::Manyfw
                && resource_supports_operation(resource, path, family, observation.mode)
        })
        .map(|resource| resource.name.clone())
        .collect::<Vec<_>>();
    matching.sort();
    matching.dedup();
    (matching.len() == 1).then(|| matching.remove(0))
}

/// Why this foreign INPUT base chain still blocks the plan; `None` when it may
/// stand beside ManyFW's own INPUT chain: a schema v2 policy, ManyFW's table
/// established, [`foreign_input_obstacle`] satisfied, and the chain one the
/// conflict analysis reads.
fn input_coexistence_obstacle(
    version: u32,
    owned_table_scope: bool,
    ruleset: Option<&ForeignRuleset>,
    resource: &ResourceObservation,
) -> Option<String> {
    if version != 2 {
        return Some(format!(
            "the policy is schema version {version}, and only a version = 2 policy can be applied there"
        ));
    }
    if !owned_table_scope {
        return Some("ManyFW's own INPUT chain is not established by this observation".into());
    }
    let Some(ruleset) = ruleset else {
        return Some("the foreign rules were not observed rule by rule".into());
    };
    if let Some(obstacle) = foreign_input_obstacle(ruleset) {
        return Some(obstacle);
    }
    let families: &[&str] = match resource.family {
        AddressFamily::Ipv4 => &["ip", "inet"],
        AddressFamily::Ipv6 => &["ip6", "inet"],
    };
    let analysed = ruleset.chains.iter().any(|chain| {
        families.contains(&chain.family.as_str())
            && resource.name == format!("{}/{}", chain.table, chain.name)
            && chain
                .base
                .as_ref()
                .is_some_and(|base| base.hook == Hook::Input)
    });
    (!analysed).then(|| format!("the conflict analysis does not read {}", resource.name))
}

/// The managers of `chains` as `<manager>: <table>/<chain>`. The name is a
/// hint read from table and chain names, never an ownership decision.
fn named_managers(observation: &BackendObservation, chains: &BTreeSet<&str>) -> String {
    // UFW's chains sit in the iptables `filter` table beside `INPUT`.
    let ufw = observation.ruleset.as_ref().is_some_and(|ruleset| {
        ruleset
            .chains
            .iter()
            .any(|chain| chain.name.starts_with("ufw-") || chain.name.starts_with("ufw6-"))
    });
    chains
        .iter()
        .map(|resource| {
            let manager = match resource.split_once('/') {
                Some(("firewalld", _)) => "firewalld",
                Some(("filter", "INPUT")) if ufw => "ufw",
                Some(("filter", "INPUT")) => "iptables",
                _ => "unrecognized manager",
            };
            format!("{manager}: {resource}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The iptables-legacy INPUT chains holding a rule or a drop policy, as
/// `iptables-legacy: <table>/INPUT`. The nftables listing does not show them,
/// so they are no resource of the plan; their rules are analysed like any
/// foreign rule.
fn legacy_input_chains(observation: &BackendObservation) -> BTreeSet<String> {
    observation
        .ruleset
        .iter()
        .flat_map(|ruleset| &ruleset.chains)
        .filter(|chain| {
            chain.source == "iptables-legacy"
                && chain.base.as_ref().is_some_and(|base| {
                    base.hook == Hook::Input && (base.policy_drop || !chain.rules.is_empty())
                })
        })
        .map(|chain| {
            let table = chain.table.rsplit('/').next().unwrap_or(&chain.table);
            format!("iptables-legacy: {table}/{}", chain.name)
        })
        .collect()
}

/// What the `Ownership` reason of a foreign INPUT chain means for the
/// operator, and why it could not be stood beside.
fn foreign_input_refusal(
    observation: &BackendObservation,
    chains: &BTreeSet<&str>,
    obstacles: &BTreeSet<String>,
) -> String {
    let named = named_managers(observation, chains);
    let why = obstacles.iter().cloned().collect::<Vec<_>>().join("; ");
    format!(
        "one-step Apply is not supported beside another manager's INPUT chain ({named}): {why}. Nothing was changed. Manage this host's INPUT rules with the tool that owns that chain; ManyFW's discover, audit and plan stay read-only here (docs/SPECIFICATION.md, one-step Apply preconditions)"
    )
}

/// What the operator must know of a plan that stands beside another
/// manager's INPUT chain. The KVM suite reads the start of the first sentence
/// and `deny default closes the ports they allow`.
fn foreign_input_notice(named: &str, default_action: Action) -> String {
    let closes = if default_action == Action::Deny {
        ", and the ManyFW deny default closes the ports they allow unless this policy allows them or they redirect them to a port it allows"
    } else {
        ""
    };
    format!(
        "this host also has INPUT rules ({named}) that ManyFW does not manage and never changes. Both sets of rules apply: what they drop stays closed{closes}. The management-path check simulates ManyFW's chains only. Nothing watches their rules: a later change that conflicts with this policy (even one narrow deny, or a fail2ban ban) makes `manyfw status` report a conflict. The next boot restore then restores beside rules that only drop or reject what an allow rule accepts, with a warning, and refuses the whole policy for anything else, so check `manyfw status` after changing them"
    )
}

/// The longest trigger text an incomplete-dimension refusal carries.
const HOST_DETAIL_BYTES: usize = 1024;

/// Why `host {dimension}` blocks the plan: the limitation kinds that can make
/// it incomplete and what the reader saw, bounded.
fn incomplete_host_detail(dimension: &str, host: &crate::host::HostNetworkObservation) -> String {
    use crate::host::{Dimension, Limitation};
    let (kind, limitations) = match dimension {
        "interfaces" => (Dimension::Interfaces, &host.interfaces.limitations),
        "addresses" => (Dimension::Addresses, &host.addresses.limitations),
        "listeners" => (Dimension::Listeners, &host.listeners.limitations),
        _ => (Dimension::Routes, &host.routes.limitations),
    };
    // Every observation states these; none makes a dimension incomplete.
    let limitations = limitations
        .iter()
        .filter(|limitation| {
            !matches!(
                limitation,
                Limitation::CurrentNamespaceOnly
                    | Limitation::PolicyRoutingIncomplete
                    | Limitation::ProcessOwnershipUnknown
                    | Limitation::TailscaleDaemonNotQueried
            )
        })
        .map(|limitation| format!("{limitation:?}"))
        .collect::<Vec<_>>();
    let mut parts = Vec::new();
    if !limitations.is_empty() {
        parts.push(format!("limitations: {}", limitations.join(", ")));
    }
    parts.extend(
        host.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.dimension == kind)
            .map(|diagnostic| diagnostic.message.clone()),
    );
    let summary = format!("host {dimension} observation is incomplete or unavailable");
    if parts.is_empty() {
        return summary;
    }
    let mut triggers = parts.join("; ");
    if triggers.len() > HOST_DETAIL_BYTES {
        let mut end = HOST_DETAIL_BYTES;
        while !triggers.is_char_boundary(end) {
            end -= 1;
        }
        triggers.truncate(end);
        triggers.push_str("...");
    }
    format!("{summary} ({triggers})")
}

/// The planner's operation order (and so the order the layout emits rules
/// in: priority, then rule id, then the rest of the key). Apply refuses a
/// schema v2 plan whose rule operations are not in this order.
pub fn operation_sort_key(operation: &PlanOperation) -> String {
    match operation {
        PlanOperation::SetManagedDefault {
            action,
            path,
            family,
            managed_resource,
        } => format!("2:{path:?}:{family:?}:{action:?}:{managed_resource:?}"),
        PlanOperation::EnsureRule {
            priority,
            rule_id,
            path,
            family,
            host_port,
            host_address,
            container_port,
            publication,
            managed_resource,
            ..
        } => format!(
            "1:{priority:010}:{rule_id}:{path:?}:{family:?}:{host_address:?}:{host_port:?}:{container_port:?}:{publication:?}:{managed_resource:?}"
        ),
        PlanOperation::ConnectionState {
            path,
            family,
            managed_resource,
        } => format!("0:{path:?}:{family:?}:{managed_resource:?}"),
        PlanOperation::ForwardIngressExemption {
            family,
            interfaces,
            managed_resource,
            ..
        } => format!("2:Forward:{family:?}:exemption:{interfaces:?}:{managed_resource:?}"),
        // A derived accept follows the explicit rules of its chain (`1:`)
        // and precedes the exemptions and defaults (`2:`); `~` sorts after
        // `:`. In NAT priority order, then by entry id.
        PlanOperation::EnsureTranslationAccept {
            nat_id,
            priority,
            path,
            family,
            managed_resource,
            ..
        } => format!("1~:{priority:010}:{nat_id}:{path:?}:{family:?}:{managed_resource:?}"),
        // The nat chains' rules, chain by chain (dstnat first), in NAT
        // priority order, then by entry id: the order the layout emits.
        PlanOperation::EnsureTranslation {
            nat_id,
            chain,
            priority,
            family,
            managed_resource,
            ..
        } => format!(
            "4:{}:{priority:010}:{nat_id}:{family:?}:{managed_resource:?}",
            match chain {
                crate::NatChain::Dstnat => 0,
                crate::NatChain::Srcnat => 1,
            }
        ),
        PlanOperation::Diagnostic { code, detail } => format!("3:{code}:{detail}"),
    }
}

fn precondition_fingerprint(input: &PlannerInput) -> String {
    let mut value = serde_json::to_value(input).expect("planner input serializes");
    sort_json_arrays(&mut value);
    let bytes = serde_json::to_vec(&value).expect("canonical planner input serializes");
    let hash = bytes.iter().fold(0xcbf29ce484222325_u64, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    });
    format!("fnv1a64:{hash:016x}")
}

fn sort_json_arrays(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(values) => {
            for item in values.iter_mut() {
                sort_json_arrays(item);
            }
            values.sort_by_cached_key(|item| {
                serde_json::to_string(item).expect("JSON value serializes")
            });
        }
        serde_json::Value::Object(values) => {
            for item in values.values_mut() {
                sort_json_arrays(item);
            }
        }
        _ => {}
    }
}

fn require_capability(
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
    name: &str,
    state: CapabilityState,
) {
    if !state.is_supported() {
        reasons.push(BlockReason::Capability {
            name: name.into(),
            state,
        });
    }
    if state == CapabilityState::Unknown {
        unknowns.push(format!("capability {name} is unknown"));
    }
}

fn reason_key(reason: &BlockReason) -> String {
    format!("{reason:?}")
}

/// Policy-level schema v2 constructs that #65 stage 1 parses but does not
/// plan (ADR-0007 "Delivery"). The planner is a public seam fed with JSON,
/// so these checks look at the shapes themselves, whatever the declared
/// version, except where only the v2 meaning differs from v1.
fn block_v2_only_policy_constructs(
    policy: &NormalizedPolicy,
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) {
    match policy.version {
        1 => {}
        2 => {
            // Under v2 a deny default also closes inbound forwarded traffic
            // (ADR-0007 4.1, 4.5). Planning it with v1's INPUT-only scope
            // would silently enforce less than the policy says.
            match policy.default_action {
                // A v2 deny also closes inbound forwarded traffic: its FORWARD
                // default is planned by `plan_v2_chain_state`.
                Action::Allow | Action::Deny => {}
                // Schema v2 validation never produces it: only a hand-built
                // planner input can carry it.
                Action::Reject => {
                    let detail = "schema v2 default_action = \"reject\" is invalid: schema v2 accepts only \"allow\" or \"deny\"".to_owned();
                    reasons.push(BlockReason::Unknown {
                        detail: detail.clone(),
                    });
                    unknowns.push(detail);
                }
            }
        }
        other => {
            let detail = format!("policy schema version {other} is unsupported");
            reasons.push(BlockReason::Unknown {
                detail: detail.clone(),
            });
            unknowns.push(detail);
        }
    }
    // NAT is planned for schema v2 (#65 stage 4); v1 has no nat chains,
    // and its validation never produces an entry.
    if policy.version != 2 {
        for entry in &policy.nat {
            let detail = format!("NAT entry {} requires policy schema version 2", entry.id);
            reasons.push(BlockReason::Unknown {
                detail: detail.clone(),
            });
            unknowns.push(detail);
        }
    }
}

/// The refusal of a rule shape this planner does not plan under the
/// policy's version: a shape a later #65 stage implements (`Some(stage)`),
/// or a schema v2 shape under a v1 label (`None`): v1 has no chain layout
/// for it, and planning it there would drop its destination match.
fn v2_only_rule_shape(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
) -> Option<(Option<u32>, String)> {
    if let Some((stage, detail)) = v2_only_selector_shape(&rule.id, &rule.source, &rule.destination)
    {
        return Some((Some(stage), detail));
    }
    if policy.version != 2 {
        if let Some(shape) = v2_schema_shape(&rule.source, &rule.destination) {
            return Some((
                None,
                format!("rule {}: {shape} requires policy schema version 2", rule.id),
            ));
        }
    }
    None
}

/// A selector shape only schema v2 plans (ADR-0007 4.4, #65 stage 2).
fn v2_schema_shape(source: &Selector, destination: &Selector) -> Option<&'static str> {
    match (source, destination) {
        (Selector::Host(_), _) => Some("a host: source (locally generated traffic, OUTPUT)"),
        (Selector::Docker(_), _) => Some("a docker: source"),
        (_, destination) if crate::is_host_published(destination) => {
            Some("a host:published destination")
        }
        (_, Selector::Any) => Some("an any destination"),
        (Selector::Any, _) => Some("an any source"),
        (_, Selector::Zone(_)) => Some("a zone: destination"),
        (_, Selector::Cidr(_)) => Some("a cidr: destination"),
        _ => None,
    }
}

/// Why `operation` needs the schema v2 chain layout (connection state, the
/// RouterOS order), when it does: a v1-layout plan (no `ConnectionState`
/// operation) must not carry it. A `cidr:`/`zone:` destination must also
/// carry its destination networks, or it would match every destination.
pub(crate) fn v2_layout_operation(operation: &PlanOperation) -> Option<String> {
    match operation {
        PlanOperation::EnsureRule {
            rule_id,
            source,
            destination,
            path,
            action,
            destination_subnets,
            destination_interfaces,
            ..
        } => {
            if let Some(shape) = v2_schema_shape(source, destination) {
                return Some(format!("rule {rule_id}: {shape}"));
            }
            if !destination_subnets.is_empty() || !destination_interfaces.is_empty() {
                return Some(format!("rule {rule_id}: a destination network match"));
            }
            if *path == PacketPath::Output {
                return Some(format!("rule {rule_id}: an OUTPUT rule"));
            }
            (*path == PacketPath::Forward && *action != Action::Deny)
                .then(|| format!("rule {rule_id}: a FORWARD {action:?}"))
        }
        PlanOperation::SetManagedDefault {
            path: PacketPath::Forward,
            ..
        } => Some("a FORWARD default".into()),
        PlanOperation::ForwardIngressExemption { .. } => Some("a FORWARD ingress exemption".into()),
        PlanOperation::ConnectionState { .. } => Some("connection state".into()),
        PlanOperation::EnsureTranslation { nat_id, .. } => {
            Some(format!("NAT entry {nat_id}: a translation"))
        }
        PlanOperation::EnsureTranslationAccept { nat_id, .. } => {
            Some(format!("NAT entry {nat_id}: its derived accept"))
        }
        PlanOperation::SetManagedDefault { .. } | PlanOperation::Diagnostic { .. } => None,
    }
}

/// A `cidr:`/`zone:` destination operation without its destination networks
/// would match every destination: never valid, whatever the layout.
pub(crate) fn missing_destination_match(operation: &PlanOperation) -> Option<String> {
    match operation {
        // On OUTPUT a destination zone of interfaces only is matched by
        // its output interfaces (ADR-0007 4.3).
        PlanOperation::EnsureRule {
            path: PacketPath::Output,
            destination: Selector::Zone(_),
            destination_subnets,
            destination_interfaces,
            ..
        } if !destination_subnets.is_empty() || !destination_interfaces.is_empty() => None,
        PlanOperation::EnsureRule {
            rule_id,
            destination: Selector::Cidr(_) | Selector::Zone(_),
            destination_subnets,
            ..
        } if destination_subnets.is_empty() => Some(format!(
            "rule {rule_id}: its cidr:/zone: destination carries no destination networks"
        )),
        _ => None,
    }
}

/// The OUTPUT shape rules (ADR-0007 4.2, 4.4; #65 stage 3) for a planned
/// operation, whatever produced it: a `host:` source is planned on OUTPUT
/// only, and OUTPUT carries only `host:` sources; an `any` destination
/// needs a `host:` source; a `host:` source never has a `host:`
/// destination (local to local); an OUTPUT rule to a `docker:` destination
/// is refused; an OUTPUT rule matches no ingress interface, no publication,
/// and no container target.
pub(crate) fn output_shape_violation(operation: &PlanOperation) -> Option<String> {
    let PlanOperation::EnsureRule {
        rule_id,
        source,
        destination,
        path,
        source_interfaces,
        excluded_source_interfaces,
        container_targets,
        host_port,
        container_port,
        publication,
        host_address,
        ..
    } = operation
    else {
        return None;
    };
    let host_source = matches!(source, Selector::Host(_));
    let output = *path == PacketPath::Output;
    let violation = if host_source && !output {
        "a host: source is planned on OUTPUT only"
    } else if output && !host_source {
        "an OUTPUT rule needs a host: source"
    } else if matches!(destination, Selector::Any) && !host_source {
        "an any destination needs a host: source"
    } else if host_source && matches!(destination, Selector::Host(_)) {
        "a host: source to a host: destination is local-to-local traffic"
    } else if output && matches!(destination, Selector::Docker(_)) {
        // Refused in stage 3 (#65 stage-3 audit, item 5), whatever produced
        // the plan: typed admission and transaction conversion run this too.
        "an OUTPUT rule to a docker: destination is refused (use a cidr: destination naming the Docker network's subnet)"
    } else if output
        && (!source_interfaces.is_empty()
            || !excluded_source_interfaces.is_empty()
            || host_port.is_some()
            || container_port.is_some()
            || publication.is_some()
            || host_address.is_some()
            || !container_targets.is_empty())
    {
        "an OUTPUT rule matches no ingress interface, no publication, and no container target"
    } else {
        return None;
    };
    Some(format!("rule {rule_id}: {violation}"))
}

/// The same guard for a planned operation, whatever produced it: transaction
/// conversion and execution validation run it too, so a plan carrying a
/// not-yet-supported shape can never become a transaction, even when it did
/// not come from this planner.
pub(crate) fn unsupported_operation_shape(operation: &PlanOperation) -> Option<(u32, String)> {
    match operation {
        PlanOperation::EnsureRule {
            rule_id,
            source,
            destination,
            ..
        } => v2_only_selector_shape(rule_id, source, destination),
        PlanOperation::SetManagedDefault { .. }
        | PlanOperation::ConnectionState { .. }
        | PlanOperation::ForwardIngressExemption { .. }
        | PlanOperation::Diagnostic { .. } => None,
        // Planned since #65 stage 4; their own shape checks are
        // `translation_shape_violation`.
        PlanOperation::EnsureTranslation { .. } | PlanOperation::EnsureTranslationAccept { .. } => {
            None
        }
    }
}

/// The selector shapes a later #65 stage implements. Since stage 5 none:
/// every schema v2 selector shape (stages 2 to 5) is planned, and the
/// remaining refusals are shape rules of their own (`v2_schema_shape`,
/// `output_shape_violation`, `docker_source_shape_violation`). The typed
/// `BlockReason::NotYetSupported` stays for a later stage that needs it.
fn v2_only_selector_shape(
    _rule_id: &str,
    _source: &Selector,
    _destination: &Selector,
) -> Option<(u32, String)> {
    None
}

/// Why a schema v2 rule with a `docker:` source cannot be planned whatever
/// Docker shows (ADR-0007 4.4, 4.6): only `allow` is accepted (a deny or
/// reject would miss the address a new or recreated container gets), and
/// container-to-container traffic (a `docker:` destination) is out of scope.
fn v2_docker_source_refusal(rule: &crate::Rule) -> Option<String> {
    if rule.action != Action::Allow {
        return Some(format!(
            "rule {}: a docker: source is allow-only (ADR-0007 4.6): a {} would miss the address a new or recreated container gets",
            rule.id,
            match rule.action {
                Action::Reject => "reject",
                _ => "deny",
            }
        ));
    }
    match rule.destination {
        Selector::Docker(_) => Some(format!(
            "rule {}: a docker: source to a docker: destination is container-to-container traffic, which is out of scope (ADR-0007)",
            rule.id
        )),
        Selector::Any => Some(format!(
            "rule {}: the bare selector any is a destination only with a host: source; name host:self or a specific destination",
            rule.id
        )),
        _ => None,
    }
}

/// The shape rules of a `docker:` source operation (ADR-0007 4.6, #65 stage
/// 5), whatever produced the plan: an INPUT or FORWARD allow, never to a
/// `docker:` or `any` destination, carrying a well-formed owned set of its
/// own family whose networks' bridges and subnets are exactly its source
/// interfaces and source networks, and no publication match. An operation
/// with any other source carries no set.
pub fn docker_source_shape_violation(operation: &PlanOperation) -> Option<String> {
    let PlanOperation::EnsureRule {
        rule_id,
        source,
        destination,
        path,
        family,
        action,
        source_interfaces,
        source_subnets,
        excluded_source_interfaces,
        publication,
        container_targets,
        host_port,
        container_port,
        source_set,
        destination_interfaces,
        excluded_destination_interfaces,
        ..
    } = operation
    else {
        return None;
    };
    // `docker:*` names no identity: it carries no set, like any other source.
    let (false, Selector::Docker(selector)) = (crate::is_any_container(source), source) else {
        return if source_set.is_some() {
            Some(format!(
                "rule {rule_id}: only a docker: source carries an owned source set"
            ))
        } else if !excluded_destination_interfaces.is_empty() {
            Some(format!(
                "rule {rule_id}: only a docker: source excludes output interfaces"
            ))
        } else {
            None
        };
    };
    // On FORWARD it excludes every Docker bridge as output interface, its
    // own included (a destination zone's output interfaces instead); on
    // INPUT there is no output interface.
    let exclusion_ok = match path {
        PacketPath::Forward => {
            let names = excluded_destination_interfaces
                .iter()
                .collect::<BTreeSet<_>>();
            if destination_interfaces.is_empty() {
                !excluded_destination_interfaces.is_empty()
                    && names.len() == excluded_destination_interfaces.len()
                    && excluded_destination_interfaces
                        .iter()
                        .all(|name| docker::valid_bridge_name(name))
                    && source_set.as_deref().is_some_and(|set| {
                        set.bridges().iter().all(|bridge| names.contains(bridge))
                    })
            } else {
                excluded_destination_interfaces.is_empty()
                    && source_set.as_deref().is_some_and(|set| {
                        destination_interfaces.iter().all(|interface| {
                            matches!(interface, InterfaceSelector::Exact(name)
                                if !set.bridges().contains(name))
                        })
                    })
            }
        }
        _ => excluded_destination_interfaces.is_empty(),
    };
    let violation = if *action != Action::Allow {
        "a docker: source is allow-only (ADR-0007 4.6)"
    } else if matches!(destination, Selector::Docker(_) | Selector::Any) {
        "a docker: source never has a docker: or any destination"
    } else if !matches!(path, PacketPath::Input | PacketPath::Forward) {
        "a docker: source is planned on INPUT or FORWARD only"
    } else if publication.is_some()
        || !container_targets.is_empty()
        || host_port.is_some()
        || container_port.is_some()
        || !excluded_source_interfaces.is_empty()
    {
        "a docker: source matches no publication"
    } else if !exclusion_ok {
        "a docker: source's FORWARD allow excludes every Docker bridge as output interface (container egress only)"
    } else {
        match source_set.as_deref() {
            None => "a docker: source carries its owned source set",
            Some(set)
                if !set.is_well_formed()
                    || set.family != *family
                    || set.identity != docker_source_identity(selector)
                    || source_subnets.as_slice() != set.subnets().as_slice()
                    || *source_interfaces
                        != set
                            .bridges()
                            .into_iter()
                            .map(InterfaceSelector::Exact)
                            .collect::<Vec<_>>() =>
            {
                "a docker: source's set, bridges, and subnets must be the planned ones"
            }
            Some(_) => return None,
        }
    };
    Some(format!("rule {rule_id}: {violation}"))
}

/// Every owned `docker:` source set the operations use, deduplicated, in
/// name order (ADR-0007 4.6): what Apply declares in `inet manyfw`, what
/// `manyfw docker-sync` maintains, and what Apply and the dry run list.
pub fn docker_source_sets(operations: &[PlanOperation]) -> Vec<DockerSourceSet> {
    operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                source_set: Some(set),
                ..
            } => Some((**set).clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The output bound of each FORWARD allow of each owned `docker:` source set,
/// by set name: a negative allow's frozen `oifname != { Docker bridges }`
/// list, or a destination zone allow's positive exact output interfaces
/// (planned disjoint from the Docker bridges). A set shared by several
/// allows (a zone and a CIDR) has one bound per allow; none that cannot be
/// read as either form is recorded (the typed admission refuses it first).
pub fn docker_source_forward_bounds(
    operations: &[PlanOperation],
) -> std::collections::BTreeMap<String, Vec<ForwardOutputBound>> {
    let mut bounds: std::collections::BTreeMap<String, Vec<ForwardOutputBound>> =
        std::collections::BTreeMap::new();
    for operation in operations {
        let PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            source_set: Some(set),
            excluded_destination_interfaces,
            destination_interfaces,
            ..
        } = operation
        else {
            continue;
        };
        let bound = if !excluded_destination_interfaces.is_empty() {
            ForwardOutputBound::ExcludesBridges((**excluded_destination_interfaces).clone())
        } else if !destination_interfaces.is_empty() {
            ForwardOutputBound::OnlyOutputs(
                destination_interfaces
                    .iter()
                    .map(|interface| match interface {
                        InterfaceSelector::Exact(name) | InterfaceSelector::Glob(name) => {
                            name.clone()
                        }
                    })
                    .collect(),
            )
        } else {
            continue;
        };
        let known = bounds.entry(set.name.clone()).or_default();
        if !known.contains(&bound) {
            known.push(bound);
        }
    }
    bounds
}

/// One line for the operator about an owned `docker:` source set.
pub fn docker_source_summary(set: &DockerSourceSet) -> String {
    format!(
        "docker: source {} ({}) is matched by owned set {} and {} (a pair: each of its accepts is emitted once per set) on Docker network(s) {} (bridge(s) {}; subnet(s) {}); manyfw docker-sync only creates timed elements in them (at most 30 seconds from the observation that justified each), renewing an address by creating it in the other set, and it admits nobody until docker-sync has created the containers' addresses",
        set.identity,
        match set.family {
            AddressFamily::Ipv4 => "IPv4",
            AddressFamily::Ipv6 => "IPv6",
        },
        docker_source_slot_name(&set.name, SetSlot::A),
        docker_source_slot_name(&set.name, SetSlot::B),
        set.networks
            .iter()
            .map(|network| network.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        set.networks
            .iter()
            .map(|network| format!("{} ifindex {}", network.bridge.name, network.bridge.ifindex))
            .collect::<Vec<_>>()
            .join(", "),
        set.subnets()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// Every Docker bridge name of the observation, sorted: the output
/// interfaces a `docker:` source's FORWARD allow excludes. `Err` when
/// Docker's networks are not observed completely or a bridge is unresolved.
fn docker_bridge_names(docker: &docker::DockerDiscoveryResult) -> Result<Vec<String>, String> {
    docker
        .networks
        .as_ref()
        .ok_or_else(|| "Docker's networks were not observed".to_owned())?
        .bridges()
}

/// What a plan with `docker:` sources says about them (ADR-0007 4.6).
pub const MANAGED_DOCKER_SOURCE_EXPLANATION: &str = "ManyFW docker: sources are allow-only rules matching the planned Docker networks' bridges (iifname), their subnets (saddr), and an owned PAIR of sets per identity and family in inet manyfw (saddr @docker_src_<digest>_v4_a and saddr @docker_src_<digest>_v4_b, `_v6_a`/`_v6_b` for IPv6; each accept is emitted once per set). Apply declares the sets empty; manyfw docker-sync only creates timed elements in them (an add that fails if the element exists), only addresses of the identity's running containers inside the planned subnets, renewing an address by creating it in the other set of the pair, and it never deletes or flushes anything. Every element carries a timeout of at most 30 seconds from the Docker observation that justified it and the kernel removes it when that runs out: an admission lasts up to 30 seconds after the last observation that justified it, including after the container died, Docker became unreachable or docker-sync stopped (docker-sync stops renewing whatever it cannot justify, and the kernel expires it), and a container started with an address freed within that window is admitted. The sets' declarations are owned state; their elements are excluded from the binding, the checkpoint, rollback, and verification";

/// Schema v2 resolves exactly `host:self` and `host:local-address:<ip>`
/// (ADR-0007 4.2); any other v2 host id is unresolved. v1 keeps planning
/// other host ids as before.
fn unresolved_v2_host(policy: &NormalizedPolicy, rule: &crate::Rule) -> Option<String> {
    if policy.version < 2 {
        return None;
    }
    [&rule.source, &rule.destination]
        .into_iter()
        .find_map(|selector| match selector {
            Selector::Host(id)
                if id != crate::policy_v2::HOST_SELF
                    && id != crate::policy_v2::HOST_PUBLISHED
                    && !id.starts_with(crate::policy_v2::HOST_LOCAL_ADDRESS_PREFIX) =>
            {
                Some(format!(
                    "rule {}: host selector host:{id} is unresolved; schema v2 resolves only host:self and host:local-address:<ip>",
                    rule.id
                ))
            }
            _ => None,
        })
}

/// Why an OUTPUT rule to a `docker:` destination is refused in stage 3 (#65
/// stage-3 audit, item 5; owner decision). Matching the identity's
/// containers by their current addresses fails open: a recreated container
/// gets another address, another container on the same network may reuse
/// the planned one (and is then admitted, or escapes a deny), a confirmed
/// exception is not revoked when that happens, and containers on several
/// networks would be matched as the cross product of their addresses and
/// bridges. A deny would also miss the container's publications, which this
/// host reaches through `lo`, accepted before the chain's rules.
pub(crate) const OUTPUT_DOCKER_REFUSAL: &str = "it would match the containers' current addresses, which a recreated container does not keep and another container on the same network may reuse, and a confirmed exception would not be revoked when that happens; for an intentional network-wide output rule, use a cidr: destination naming the Docker network's subnet instead";

/// Why a `host:published` or `docker:*` rule cannot be planned whatever the
/// ruleset holds: its shape (validation's, repeated for a hand-built input),
/// its source, or ports a source open to the internet may not be given.
fn intent_rule_refusal(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
    host: &crate::host::HostNetworkObservation,
) -> Option<String> {
    if policy.version != 2 {
        return None;
    }
    if let Some(detail) = crate::policy_v2::intent_shape_refusal(rule) {
        return Some(detail);
    }
    if !crate::is_host_published(&rule.destination) {
        return None;
    }
    if let Some(reason) = crate::policy_v2::published_source_refusal(&rule.source, &policy.zones) {
        return Some(format!("rule {}: {reason}", rule.id));
    }
    if let Some(detail) = outranked_deny_refusal(policy, rule, host) {
        return Some(detail);
    }
    if crate::listed_ports_only(&rule.ports) {
        return None;
    }
    published::public_source(policy, rule, host).map(|reason| {
        format!(
            "rule {}: {reason}, so it is open to the internet and host:published accepts only individually listed ports from it (no port_scope = \"any\", no ranges); list the ports, or name the sources' private subnets",
            rule.id
        )
    })
}

/// Why a deny before the `host:published` allow `rule` would not be obeyed:
/// its destination may hold an address of this host, and the forwarded
/// connection a published port makes names the container's instead. Unknown
/// addresses may be any.
fn outranked_deny_refusal(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
    host: &crate::host::HostNetworkObservation,
) -> Option<String> {
    let delivery = paths::plan_local_delivery(host);
    let families = rule_families(policy, rule);
    crate::policy_v2::network_denies(&policy.rules, &policy.zones, rule).find_map(
        |(deny, destinations)| {
            families.iter().find_map(|&family| {
                let destinations = destinations
                    .iter()
                    .filter(|network| network.addr().is_ipv4() == (family == AddressFamily::Ipv4))
                    .copied()
                    .collect::<Vec<_>>();
                if destinations.is_empty() {
                    return None;
                }
                let held = match delivery.of(family) {
                    // Loopback, multicast, and the limited broadcast are no
                    // destination a published rule matches.
                    Ok(local) => local
                        .into_iter()
                        .chain(delivery.unresolved(family))
                        .filter(|prefix| {
                            !crate::policy_v2::is_loopback_network(prefix)
                                && !paths::always_local_delivery(family).contains(prefix)
                        })
                        .find(|prefix| {
                            destinations.iter().any(|destination| {
                                destination.contains(&prefix.network())
                                    || prefix.contains(&destination.network())
                            })
                        })
                        .map(|prefix| format!("its destination holds {prefix}, an address of this host"))?,
                    Err(reason) => format!(
                        "whether its destination holds an address of this host cannot be told ({reason})"
                    ),
                };
                Some(format!(
                    "rule {}: deny rule {} cannot stop what it admits to host:published: {held}, and a published port is reached through FORWARD, where the deny sees the container's address and port; {}",
                    rule.id,
                    deny.id,
                    crate::policy_v2::DENY_BYPASS_HINT
                ))
            })
        },
    )
}

/// The OUTPUT paths of a schema v2 rule with a `host:` source (ADR-0007
/// 4.4, #65 stage 3): locally generated traffic, one operation per family
/// the protocol, the source, and the destination share, decided by
/// ManyFW's `output` chain. Each path carries its destination match:
///
/// - `any`: every address (no destination match);
/// - `cidr:`/`zone:`: the destination networks of the family and (zone) its
///   interfaces as output interfaces, ANDed (4.3); a zone of interfaces
///   only matches its output interfaces;
/// - `docker:`: refused, whatever the action ([`OUTPUT_DOCKER_REFUSAL`]).
///
/// A `host:` destination is local-to-local and refused.
fn v2_output_paths(
    policy: &NormalizedPolicy,
    rule: &crate::Rule,
    host: &crate::host::HostNetworkObservation,
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) -> (Vec<RulePath>, Vec<DestinationMatch>) {
    let mut refuse = |detail: String| {
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
    };
    let family_of = |address: &IpAddr| {
        if address.is_ipv4() {
            AddressFamily::Ipv4
        } else {
            AddressFamily::Ipv6
        }
    };
    let both = BTreeSet::from([AddressFamily::Ipv4, AddressFamily::Ipv6]);
    let mut families = match rule.protocol {
        Protocol::Icmp => BTreeSet::from([AddressFamily::Ipv4]),
        Protocol::Icmpv6 => BTreeSet::from([AddressFamily::Ipv6]),
        Protocol::Tcp | Protocol::Udp => both.clone(),
    };
    // A `host:local-address:<ip>` source is one observed address of this
    // host, matched by source address; `host:self` matches every source.
    if let Selector::Host(id) = &rule.source {
        if let Some(text) = id.strip_prefix(crate::policy_v2::HOST_LOCAL_ADDRESS_PREFIX) {
            let address = text.parse::<IpAddr>().ok().filter(|address| {
                crate::policy_v2::is_unicast_local_address(*address)
                    && host
                        .addresses
                        .records
                        .iter()
                        .any(|record| record.address == *address)
            });
            let Some(address) = address else {
                refuse(format!(
                    "local Host address binding for rule {} is missing, invalid, or family-incompatible",
                    rule.id
                ));
                return (Vec::new(), Vec::new());
            };
            families.retain(|family| *family == family_of(&address));
        }
    }
    let no_family = |refuse: &mut dyn FnMut(String)| {
        refuse(format!(
            "rule {}: its protocol, source, and destination share no address family, so it matches nothing",
            rule.id
        ));
    };
    let mut paths = Vec::new();
    let mut matches = Vec::new();
    match &rule.destination {
        Selector::Host(_) => {
            refuse(format!(
                "rule {}: a host: source to a host: destination is local-to-local traffic, which ManyFW does not plan (ADR-0007 4.4)",
                rule.id
            ));
        }
        Selector::Any => {
            for family in families {
                paths.push((
                    family,
                    PacketPath::Output,
                    None,
                    None,
                    None,
                    None,
                    Vec::new(),
                ));
                matches.push((Vec::new(), Vec::new()));
            }
        }
        Selector::Cidr(_) | Selector::Zone(_) => {
            let (subnets, interfaces) = match &rule.destination {
                Selector::Cidr(network) => (vec![*network], Vec::new()),
                Selector::Zone(name) => match policy.zones.get(name) {
                    Some(zone) => (zone.subnets.clone(), zone.interfaces.clone()),
                    None => {
                        refuse(format!(
                            "rule {}: destination zone {name} is unknown",
                            rule.id
                        ));
                        return (Vec::new(), Vec::new());
                    }
                },
                _ => unreachable!("matched above"),
            };
            if subnets.is_empty() && interfaces.is_empty() {
                refuse(format!(
                    "rule {}: its destination zone names neither interfaces nor subnets",
                    rule.id
                ));
                return (Vec::new(), Vec::new());
            }
            for family in families {
                let family_subnets = subnets
                    .iter()
                    .filter(|network| network.addr().is_ipv4() == (family == AddressFamily::Ipv4))
                    .copied()
                    .collect::<Vec<_>>();
                // A zone with subnets has only their families; one of
                // interfaces only spans both.
                if !subnets.is_empty() && family_subnets.is_empty() {
                    continue;
                }
                paths.push((
                    family,
                    PacketPath::Output,
                    None,
                    None,
                    None,
                    None,
                    Vec::new(),
                ));
                matches.push((family_subnets, interfaces.clone()));
            }
            if paths.is_empty() {
                no_family(&mut refuse);
            }
        }
        // Refused in stage 3 whatever the action (#65 stage-3 audit, item 5;
        // owner decision): see `OUTPUT_DOCKER_REFUSAL`.
        Selector::Docker(selector) => {
            refuse(format!(
                "rule {}: an OUTPUT {:?} to docker:{} is refused: {OUTPUT_DOCKER_REFUSAL}",
                rule.id,
                rule.action,
                selector.strip_prefix("docker:").unwrap_or(selector)
            ));
        }
        Selector::Identity(name) => {
            refuse(format!(
                "rule {}: identity selector identity:{name} is unresolved",
                rule.id
            ));
        }
    }
    if paths.is_empty() && matches!(rule.destination, Selector::Any) {
        no_family(&mut refuse);
    }
    (paths, matches)
}

/// The plan line of one NAT operation: the translation, or the accept it
/// derives (ADR-0007 4.7: the plan lists it).
pub fn translation_summary(operation: &PlanOperation) -> Option<String> {
    let ports = |ranges: &[crate::PortRange]| {
        ranges
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let protocol_name = |protocol: Protocol| match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Icmpv6 => "icmpv6",
    };
    match operation {
        PlanOperation::EnsureTranslation {
            nat_id,
            chain,
            action,
            source,
            destination,
            protocol,
            ports: scope,
            to_address,
            to_port,
            priority,
            ..
        } => {
            let chain_text = match chain {
                crate::NatChain::Dstnat => "dstnat (prerouting, priority -110)",
                crate::NatChain::Srcnat => "srcnat (postrouting, priority 90)",
            };
            let matched = match (protocol, scope) {
                (None, _) => "every protocol".to_owned(),
                (Some(protocol), PortScope::Specific(ranges)) => {
                    format!("{} port {}", protocol_name(*protocol), ports(ranges))
                }
                (Some(protocol), _) => protocol_name(*protocol).to_owned(),
            };
            let target = match (action, to_address, to_port) {
                (crate::NatAction::Masquerade, _, _) => {
                    "masquerade (an address of the output interface)".to_owned()
                }
                (crate::NatAction::Redirect, _, Some(port)) => {
                    format!("redirect to this host port {}", ports(&[*port]))
                }
                (crate::NatAction::Redirect, _, None) => {
                    "redirect to this host, same port".to_owned()
                }
                (action, Some(address), Some(port)) => format!(
                    "{} to {address} port {}",
                    crate::policy_v2::nat_action_name(*action),
                    ports(&[*port])
                ),
                (action, Some(address), None) => format!(
                    "{} to {address}",
                    crate::policy_v2::nat_action_name(*action)
                ),
                (action, None, _) => crate::policy_v2::nat_action_name(*action).to_owned(),
            };
            Some(format!(
                "NAT entry {nat_id} (priority {priority}) in ManyFW's {chain_text}: {matched} from {} to {}: {target}",
                selector_text(source),
                selector_text(destination)
            ))
        }
        PlanOperation::EnsureTranslationAccept {
            nat_id,
            path,
            protocol,
            source_subnets,
            original_ports,
            to_address,
            translated_ports,
            ..
        } => Some(format!(
            "NAT entry {nat_id} derives a {path:?} accept: connections it translated (ct status dnat, original {} port {}) from {} to {} port {}, after the {path:?} rules and before the default",
            protocol_name(*protocol),
            ports(original_ports),
            if source_subnets.is_empty() {
                "any source".to_owned()
            } else {
                source_subnets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            to_address.map_or_else(|| "this host".to_owned(), |address| address.to_string()),
            ports(translated_ports)
        )),
        _ => None,
    }
}

fn selector_text(selector: &Selector) -> String {
    match selector {
        Selector::Zone(name) => format!("zone:{name}"),
        Selector::Cidr(network) => format!("cidr:{network}"),
        Selector::Identity(name) => format!("identity:{name}"),
        Selector::Docker(name) => format!("docker:{name}"),
        Selector::Host(id) => format!("host:{id}"),
        Selector::Any => "any".to_owned(),
    }
}

/// The NAT shape rules (ADR-0007 4.7; #65 stage 4) for a planned
/// operation, whatever produced it: IPv4 only, a chain's own actions, the
/// selectors each chain accepts, a dstnat of listed TCP or UDP ports, a
/// target exactly where the action takes one, exact interfaces, and an
/// emittable port mapping; a derived accept on INPUT or FORWARD, of TCP or
/// UDP, with a target on FORWARD. Transaction conversion and execution
/// validation run it too.
pub(crate) fn translation_shape_violation(operation: &PlanOperation) -> Option<String> {
    let v4 = |networks: &[ipnet::IpNet]| networks.iter().all(|network| network.addr().is_ipv4());
    let exact = |interfaces: &[InterfaceSelector]| {
        interfaces
            .iter()
            .all(|interface| matches!(interface, InterfaceSelector::Exact(_)))
    };
    match operation {
        PlanOperation::EnsureTranslation {
            nat_id,
            chain,
            action,
            family,
            source,
            source_interfaces,
            source_subnets,
            destination,
            destination_local,
            destination_subnets,
            destination_interfaces,
            protocol,
            ports,
            to_address,
            to_port,
            ..
        } => {
            let dstnat = *chain == crate::NatChain::Dstnat;
            let action_ok = matches!(
                (chain, action),
                (
                    crate::NatChain::Dstnat,
                    crate::NatAction::Dnat | crate::NatAction::Redirect
                ) | (
                    crate::NatChain::Srcnat,
                    crate::NatAction::Snat | crate::NatAction::Masquerade
                )
            );
            let source_ok = match source {
                Selector::Any => source_subnets.is_empty() && source_interfaces.is_empty(),
                Selector::Cidr(_) => !source_subnets.is_empty() && source_interfaces.is_empty(),
                Selector::Zone(_) => !source_subnets.is_empty() || !source_interfaces.is_empty(),
                _ => false,
            };
            let destination_ok = match (dstnat, destination) {
                (_, Selector::Any) => {
                    destination_subnets.is_empty()
                        && destination_interfaces.is_empty()
                        && !destination_local
                }
                (_, Selector::Cidr(_)) => {
                    !destination_subnets.is_empty()
                        && destination_interfaces.is_empty()
                        && !destination_local
                }
                (true, Selector::Host(id)) if id == crate::policy_v2::HOST_SELF => {
                    *destination_local
                        && destination_subnets.is_empty()
                        && destination_interfaces.is_empty()
                }
                (true, Selector::Host(id)) => {
                    id.starts_with(crate::policy_v2::HOST_LOCAL_ADDRESS_PREFIX)
                        && !destination_local
                        && destination_subnets.len() == 1
                        && destination_subnets[0].prefix_len() == 32
                        && destination_interfaces.is_empty()
                }
                (false, Selector::Zone(_)) => {
                    (!destination_subnets.is_empty() || !destination_interfaces.is_empty())
                        && !destination_local
                }
                _ => false,
            };
            let protocol_ok = match protocol {
                Some(Protocol::Tcp | Protocol::Udp) => match ports {
                    PortScope::Specific(ranges) => {
                        !ranges.is_empty()
                            && ranges
                                .iter()
                                .all(|range| range.start > 0 && range.start <= range.end)
                    }
                    PortScope::Any => !dstnat,
                    PortScope::NotApplicable => false,
                },
                Some(Protocol::Icmp) => !dstnat && *ports == PortScope::NotApplicable,
                Some(Protocol::Icmpv6) => false,
                None => !dstnat && *ports == PortScope::NotApplicable,
            };
            let target_ok = match action {
                crate::NatAction::Dnat => to_address.is_some(),
                crate::NatAction::Snat => to_address.is_some() && to_port.is_none(),
                crate::NatAction::Redirect => to_address.is_none(),
                crate::NatAction::Masquerade => to_address.is_none() && to_port.is_none(),
            } && to_address.is_none_or(|address| {
                !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && !address.is_broadcast()
            });
            let valid = *family == AddressFamily::Ipv4
                && action_ok
                && source_ok
                && destination_ok
                && protocol_ok
                && target_ok
                && v4(source_subnets)
                && v4(destination_subnets)
                && exact(source_interfaces)
                && exact(destination_interfaces)
                && translation_rules(ports, *to_port).is_some();
            (!valid).then(|| {
                format!("NAT entry {nat_id}: not a translation this build plans (IPv4, the chain's own actions and selectors, a dstnat of listed TCP or UDP ports, a target exactly where its action takes one, exact interfaces, an emittable port mapping)")
            })
        }
        PlanOperation::EnsureTranslationAccept {
            nat_id,
            path,
            family,
            source_interfaces,
            source_subnets,
            original_destinations,
            original_local,
            protocol,
            original_ports,
            to_address,
            redirect_targets,
            translated_ports,
            ..
        } => {
            let valid = *family == AddressFamily::Ipv4
                && matches!(protocol, Protocol::Tcp | Protocol::Udp)
                && match path {
                    PacketPath::Forward => to_address.is_some(),
                    PacketPath::Input => true,
                    PacketPath::Output => false,
                }
                // `host:self` names this host's addresses (#65 stage-4
                // audit, H2); a redirect its delivery addresses, a dnat none.
                && (!*original_local || !original_destinations.is_empty())
                && (to_address.is_some() || !redirect_targets.is_empty())
                && (to_address.is_none() || redirect_targets.is_empty())
                && v4(redirect_targets)
                && !original_ports.is_empty()
                && !translated_ports.is_empty()
                && original_ports
                    .iter()
                    .chain(translated_ports)
                    .all(|range| range.start > 0 && range.start <= range.end)
                && v4(source_subnets)
                && v4(original_destinations)
                && exact(source_interfaces);
            (!valid).then(|| {
                format!("NAT entry {nat_id}: its derived accept is not one this build plans (IPv4 TCP or UDP, on INPUT, or on FORWARD to the dnat target)")
            })
        }
        _ => None,
    }
}

/// The srcnat entries whose match covers connections this host originates
/// (#65 stage-4 audit, L4): locally generated traffic crosses postrouting
/// too, so a source translation of it rewrites the source of the host's
/// own outbound and management connections. An entry covers them when it
/// names no input interface (locally generated packets have none) and its
/// source is `any` or holds one of this host's IPv4 addresses (every
/// address when they are not observed completely). A warning, not a
/// refusal: the operator wrote the entry.
pub fn srcnat_host_warnings(
    operations: &[PlanOperation],
    host: &crate::host::HostNetworkObservation,
) -> Vec<String> {
    let complete = host.addresses.completeness == crate::host::Completeness::Complete
        && host.addresses.outcome == crate::host::CollectionOutcome::Complete;
    let local = nat_local_ipv4(&host.addresses.records);
    operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureTranslation {
                nat_id,
                chain: crate::NatChain::Srcnat,
                action,
                source_interfaces,
                source_subnets,
                ..
            } if source_interfaces.is_empty()
                && (source_subnets.is_empty()
                    || !complete
                    || source_subnets.iter().any(|network| {
                        local.iter().any(|address| network.contains(&address.addr()))
                    })) =>
            {
                Some(format!(
                    "NAT entry {nat_id} ({}) also matches connections this host originates (its source {}): it rewrites the source of this host's own outbound and management connections it covers, which cross postrouting too; narrow its source or name an input interface if that is not intended",
                    crate::policy_v2::nat_action_name(*action),
                    if source_subnets.is_empty() {
                        "is any".to_owned()
                    } else if complete {
                        "holds an address of this host".to_owned()
                    } else {
                        "may hold an address of this host (its addresses are not observed completely)".to_owned()
                    }
                ))
            }
            _ => None,
        })
        .collect()
}

/// The `dnat` and `redirect` entries that keep a port open to fewer
/// connections than their derived INPUT accept suggests, under an IPv4 INPUT
/// deny or reject default. The kernel sets `ct status dnat` only when a
/// translation changes the connection's address or port (read from
/// `nf_nat_setup_info`), so a connection already addressed to the target, with
/// its port kept, is not matched by the accept. A warning, not a refusal, and
/// given whether or not an explicit allow covers the port.
pub fn kept_port_warnings(operations: &[PlanOperation]) -> Vec<String> {
    let closing = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                action: Action::Deny | Action::Reject,
                ..
            }
        )
    });
    if !closing {
        return Vec::new();
    }
    operations
        .iter()
        .filter_map(|operation| {
            let PlanOperation::EnsureTranslationAccept {
                nat_id,
                path: PacketPath::Input,
                original_destinations,
                original_ports,
                to_address,
                redirect_targets,
                translated_ports,
                ..
            } = operation
            else {
                return None;
            };
            let targets = match to_address {
                Some(address) => vec![IpAddr::V4(*address)],
                None => redirect_targets.iter().map(ipnet::IpNet::addr).collect(),
            };
            // A destination that cannot be the target is always changed.
            if !original_destinations.is_empty()
                && !targets.iter().any(|target| {
                    original_destinations
                        .iter()
                        .any(|network| network.contains(target))
                })
            {
                return None;
            }
            // The identity mapping keeps every port; one target port keeps
            // itself; a shifted range keeps none.
            let kept = if original_ports == translated_ports {
                original_ports.clone()
            } else {
                match translated_ports.as_slice() {
                    [one]
                        if one.start == one.end
                            && original_ports
                                .iter()
                                .any(|range| (range.start..=range.end).contains(&one.start)) =>
                    {
                        vec![*one]
                    }
                    _ => return None,
                }
            };
            let ports = kept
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
            let (action, target) = match to_address {
                Some(address) => ("dnat", address.to_string()),
                None => (
                    "redirect",
                    "the redirect's target, the primary address of its input interface".to_owned(),
                ),
            };
            Some(format!(
                "NAT entry {nat_id} ({action}) keeps port {ports}: a connection already addressed to {target} is not changed by it, so ct status dnat stays unset, its derived accept does not match, and the IPv4 INPUT default closes it unless an explicit allow covers it; a connection addressed elsewhere is delivered to the target, where the lockout check does not know what listens"
            ))
        })
        .collect()
}

/// The warning of an IPv6 INPUT default that no IPv6 allow opens (owner
/// decision, 2026-12-09): a deny default is planned for both families, so
/// an IPv4-only policy closes IPv6 INPUT, and an operator who reaches the
/// host over IPv6 would lose that path. Given when the plan holds the IPv6
/// INPUT deny default, no IPv6 INPUT allow, and the host has an IPv6 address
/// other than loopback and link-local (or its addresses are not observed
/// completely, so that is unknown).
pub fn input_default_warnings(
    operations: &[PlanOperation],
    host: &crate::host::HostNetworkObservation,
) -> Vec<String> {
    let default_v6 = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::SetManagedDefault {
                path: PacketPath::Input,
                family: AddressFamily::Ipv6,
                action: Action::Deny,
                ..
            }
        )
    });
    let allow_v6 = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Input,
                family: AddressFamily::Ipv6,
                action: Action::Allow,
                ..
            }
        )
    });
    if !default_v6 || allow_v6 {
        return Vec::new();
    }
    let complete = host.addresses.completeness == crate::host::Completeness::Complete
        && host.addresses.outcome == crate::host::CollectionOutcome::Complete;
    let has_ipv6 = host
        .addresses
        .records
        .iter()
        .any(|record| match record.address {
            IpAddr::V6(address) => {
                !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && (address.segments()[0] & 0xffc0) != 0xfe80
            }
            IpAddr::V4(_) => false,
        });
    if has_ipv6 || !complete {
        vec![INPUT_IPV6_CLOSED_WARNING.to_owned()]
    } else {
        Vec::new()
    }
}

/// The warning text of [`input_default_warnings`].
pub const INPUT_IPV6_CLOSED_WARNING: &str = "IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH if you reach this host over IPv6";

/// This host's IPv4 addresses a NAT entry's derived accept names (#65
/// stage-4 audit, H2): every observed IPv4 interface address except
/// loopback, unspecified, multicast, and the limited broadcast, as host
/// networks. The planner takes them from the host snapshot and Apply from
/// the live address dump, by this one rule.
pub fn nat_local_ipv4(addresses: &[crate::host::InterfaceAddress]) -> Vec<ipnet::IpNet> {
    let mut local = addresses
        .iter()
        .filter_map(|record| match record.address {
            IpAddr::V4(address)
                if !address.is_loopback()
                    && !address.is_unspecified()
                    && !address.is_multicast()
                    && !address.is_broadcast() =>
            {
                Some(ipnet::IpNet::from(IpAddr::V4(address)))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    local.sort();
    local.dedup();
    local
}

/// The FORWARD rules to a published Docker service whose host port,
/// protocol and address overlap a publication of a container with no
/// identity (an anonymous identity of its own, `container:<id>`): the rule
/// would match that container's connections too.
fn unidentified_publication_overlaps(
    operations: &[PlanOperation],
    docker: &docker::DockerDiscoveryResult,
) -> Vec<String> {
    let mut details = BTreeSet::new();
    for operation in operations {
        let PlanOperation::EnsureRule {
            rule_id,
            path: PacketPath::Forward,
            destination: Selector::Docker(_),
            publication: Some(docker::PublicationMechanism::Nat),
            host_port: Some(host_port),
            host_address,
            family,
            protocol,
            action,
            ..
        } = operation
        else {
            continue;
        };
        let planned_address = (**host_address).filter(|address| !address.is_unspecified());
        for container in docker.containers.iter().filter(|container| {
            container.logical_identity.is_none()
                && container.operational_status == docker::OperationalStatus::Running
        }) {
            let overlaps = container.observed_endpoints.iter().any(|endpoint| {
                endpoint_protocol_matches(*protocol, endpoint.protocol)
                    && endpoint.host.port == *host_port
                    && {
                        let endpoint_family = match endpoint.family {
                            docker::IpFamily::Ipv4 => Some(AddressFamily::Ipv4),
                            docker::IpFamily::Ipv6 => Some(AddressFamily::Ipv6),
                            docker::IpFamily::Unspecified => endpoint.host.address.map(|address| {
                                if address.is_ipv4() {
                                    AddressFamily::Ipv4
                                } else {
                                    AddressFamily::Ipv6
                                }
                            }),
                        };
                        // A family Docker did not report is not ruled out.
                        let in_family = |address: Option<IpAddr>, family: AddressFamily| {
                            address.is_none_or(|address| {
                                address.is_ipv4() == (family == AddressFamily::Ipv4)
                            })
                        };
                        endpoint_family.is_none_or(|endpoint_family| {
                            endpoint_family == *family
                                && in_family(endpoint.host.address, endpoint_family)
                                && match (planned_address, endpoint.host.address) {
                                    (Some(left), Some(right)) => left == right,
                                    _ => true,
                                }
                        })
                    }
            });
            if overlaps {
                details.insert(format!(
                    "rule {rule_id}: host port {host_port} is also published by an unidentified container (container:{}), which this {} rule would match as well; label that container or change its port",
                    container.instance.id,
                    match action {
                        Action::Allow => "allow",
                        Action::Deny => "deny",
                        Action::Reject => "reject",
                    }
                ));
            }
        }
    }
    details.into_iter().collect()
}

/// Whether the policy reads Docker evidence at all: a `docker:` selector, a
/// schema v2 deny default (the forward exemption's bridges and the closures
/// of the publications it closes), or a `[[nat]]` entry (the Docker
/// collision rule). Every other policy plans, and is applied, without
/// Docker.
pub fn policy_consumes_docker_evidence(policy: &NormalizedPolicy) -> bool {
    policy.rules.iter().any(|rule| {
        matches!(rule.destination, Selector::Docker(_))
            || matches!(rule.source, Selector::Docker(_))
    }) || (policy.version == 2 && policy.default_action == Action::Deny)
        || !policy.nat.is_empty()
}

/// Whether a Docker observation is complete enough for a consumer that reads
/// publications, container addresses, and networks but never identities:
/// complete, or partial only because some containers have no ManyFW or
/// Compose identity. First decided 2026-12-07 by the coordinator for the NAT
/// Docker rule ([`translation_docker_refusal`]); extended 2026-12-09 by the
/// owner (#65 stage 6, tier 2) to the planner's Docker gate, Apply's
/// revalidation, the deny-default closures, the FORWARD targets check, the
/// dry run, and forward-check. An unidentified container's publications and
/// addresses are read like any other's, as an anonymous identity of its own
/// (`container:<id>`): every failure to read them is a diagnostic of its own
/// (`InspectionFailed`, `MalformedContainer`, ...) that still refuses. So the
/// only diagnostics and limitations must be `IdentityUnresolved`, and the
/// networks must be observed completely. A `docker:` source keeps the strict
/// rule: it is matched by identity.
///
/// The one other limitation forgiven is the one host-network containers raise
/// (owner decision 2026-12-30): they publish nothing through Docker, so they
/// hide no publication, bridge, or container address. It must be fully
/// explained by the observation ([`host_network_gap_explained`]).
pub fn docker_complete_except_identities(docker: &docker::DockerDiscoveryResult) -> bool {
    // Whatever the outcome says, a collection with a gap other than
    // unidentified or host-network containers is not complete: a failed
    // network listing (a `NetworkDiscovery` that is not Complete), an
    // inspection failure, or any other limitation or diagnostic.
    let host_network_explained = host_network_gap_explained(docker);
    let only_identities = docker
        .diagnostics
        .iter()
        .all(|diagnostic| diagnostic.code == docker::DiagnosticCode::IdentityUnresolved)
        && docker
            .limitations
            .iter()
            .all(|limitation| match limitation {
                docker::Limitation::IdentityUnresolved => true,
                docker::Limitation::HostNetworkRequiresHostDiscovery => host_network_explained,
                _ => false,
            });
    if docker.outcome == docker::CollectionOutcome::Complete
        && docker.completeness == docker::Completeness::Complete
    {
        return only_identities
            && docker
                .networks
                .as_ref()
                .is_none_or(|networks| networks.outcome == docker::CollectionOutcome::Complete);
    }
    docker.outcome == docker::CollectionOutcome::Partial
        && docker.completeness == docker::Completeness::Partial
        && !docker.diagnostics.is_empty()
        && only_identities
        && docker
            .networks
            .as_ref()
            .is_some_and(|networks| networks.outcome == docker::CollectionOutcome::Complete)
}

/// Whether the observation's host-network limitation hides nothing a consumer
/// of publications, bridges, and container addresses reads: some container's
/// mode is exactly `host`, no container in the host's namespace has a
/// publication endpoint or an address of its own, and every container's
/// namespace can be told ([`network_namespace`]).
fn host_network_gap_explained(docker: &docker::DockerDiscoveryResult) -> bool {
    let mut host_network = false;
    for container in &docker.containers {
        match network_namespace(container, &docker.containers) {
            NetworkNamespace::Host => {
                if !container.observed_endpoints.is_empty() || !container.addresses.is_empty() {
                    return false;
                }
                host_network |= container.network_mode == docker::NetworkMode::Host;
            }
            NetworkNamespace::Own => {}
            NetworkNamespace::Unknown => return false,
        }
    }
    host_network
}

/// The plan notice naming the containers on the host's network (owner
/// decision 2026-12-30). It says which rules govern their ports and nothing
/// about which ports those are: ManyFW maps no listener to a container here.
fn host_network_notice(docker: &docker::DockerDiscoveryResult) -> Option<String> {
    let names = docker
        .containers
        .iter()
        .filter(|container| {
            network_namespace(container, &docker.containers) == NetworkNamespace::Host
                && container.operational_status != docker::OperationalStatus::Stopped
        })
        .map(|container| {
            container
                .names
                .first()
                .map(String::as_str)
                .or_else(|| {
                    container
                        .logical_identity
                        .as_ref()
                        .map(|identity| identity.value.as_str())
                })
                .unwrap_or(&container.instance.id)
                .escape_default()
                .to_string()
        })
        .collect::<BTreeSet<_>>();
    (!names.is_empty()).then(|| {
        format!(
            "containers on the host's network ({}): their ports are this host's ports, governed by host:self INPUT rules and by the default where no rule matches",
            names.into_iter().collect::<Vec<_>>().join(", ")
        )
    })
}

/// Why a dstnat entry collides with Docker (ADR-0007 4.7; #65 stage 4 and
/// its audit, M2 and L1), by one rule for the planner and Apply: a Docker
/// endpoint publishing an IPv4 port the entry matches, of its protocol,
/// whatever the mechanism (a userland-proxy publication without any DNAT
/// rule included), or a dnat target that is an observed container address
/// or in an observed Docker network's subnets. Docker must be observed
/// completely, or completely but for unidentified containers
/// ([`docker_complete_except_identities`]); otherwise only a host where
/// Docker is unavailable and none of whose interfaces (`interfaces`, `None`
/// when not observed completely) looks like a Docker bridge is free of it.
/// `None` for every other operation.
pub fn translation_docker_refusal(
    operation: &PlanOperation,
    docker: &docker::DockerDiscoveryResult,
    interfaces: Option<&[crate::host::NetworkInterface]>,
) -> Option<String> {
    let PlanOperation::EnsureTranslation {
        nat_id,
        chain: crate::NatChain::Dstnat,
        action,
        protocol,
        ports,
        to_address,
        ..
    } = operation
    else {
        return None;
    };
    if !docker_complete_except_identities(docker) {
        let unavailable = docker.outcome == docker::CollectionOutcome::Unavailable
            && docker
                .networks
                .as_ref()
                .is_none_or(|networks| networks.outcome == docker::CollectionOutcome::Unavailable);
        let no_bridge = interfaces.is_some_and(|interfaces| {
            !interfaces
                .iter()
                .any(|interface| looks_like_docker_bridge(&interface.name))
        });
        if unavailable && no_bridge {
            return None;
        }
        return Some(format!(
            "NAT entry {nat_id}: Docker is not observed completely ({:?}), so whether it publishes the entry's port{} cannot be established; only a host where Docker is unavailable and no interface looks like a Docker bridge is free of it",
            docker.outcome,
            if *action == crate::NatAction::Dnat {
                " or owns its target"
            } else {
                ""
            }
        ));
    }
    let identity = |container: &docker::ContainerObservation| {
        container
            .logical_identity
            .as_ref()
            .map_or(container.instance.id.clone(), |identity| {
                identity.value.clone()
            })
    };
    if let (Some(protocol), PortScope::Specific(ranges)) = (protocol, ports) {
        for container in &docker.containers {
            for endpoint in &container.observed_endpoints {
                let same_protocol = matches!(
                    (endpoint.protocol, protocol),
                    (docker::TransportProtocol::Tcp, Protocol::Tcp)
                        | (docker::TransportProtocol::Udp, Protocol::Udp)
                );
                if endpoint.family == docker::IpFamily::Ipv4
                    && same_protocol
                    && ranges
                        .iter()
                        .any(|range| (range.start..=range.end).contains(&endpoint.host.port))
                {
                    return Some(format!(
                        "NAT entry {nat_id}: Docker publishes {} port {} ({}); a ManyFW destination translation of the same protocol and port collides with it (ManyFW's would shadow it): remove the entry or the publication",
                        if *protocol == Protocol::Tcp {
                            "tcp"
                        } else {
                            "udp"
                        },
                        endpoint.host.port,
                        identity(container)
                    ));
                }
            }
        }
    }
    let address = IpAddr::V4((*to_address)?);
    for container in &docker.containers {
        // A published endpoint's addresses, and every network attachment
        // (#65 stage 5), published or not.
        if container.observed_endpoints.iter().any(|endpoint| {
            endpoint
                .container_addresses
                .iter()
                .any(|target| target.address == address)
        }) || container
            .addresses
            .iter()
            .any(|attachment| attachment.address == address)
        {
            return Some(format!(
                "NAT entry {nat_id}: its dnat target {address} is an observed container address ({}); a dstnat to a Docker container address is refused: publish the container with Docker instead",
                identity(container)
            ));
        }
    }
    match docker
        .networks
        .as_ref()
        .filter(|networks| networks.outcome == docker::CollectionOutcome::Complete)
    {
        Some(networks) => networks
            .networks
            .iter()
            .find(|network| {
                network
                    .subnets
                    .iter()
                    .any(|subnet| subnet.contains(&address))
            })
            .map(|network| {
                format!(
                    "NAT entry {nat_id}: its dnat target {address} is in Docker network {}'s subnet; a dstnat to a Docker container address is refused: publish the container with Docker instead",
                    network.name
                )
            }),
        None => Some(format!(
            "NAT entry {nat_id}: Docker's networks are not observed completely, so whether its dnat target {address} is a container address cannot be established"
        )),
    }
}

/// Schema v2 `[[nat]]` entries (ADR-0007 4.7, #65 stage 4): one
/// `EnsureTranslation` each, in ManyFW's own `dstnat` or `srcnat` chain,
/// and for each `dnat` or `redirect` the filter accept of its translated
/// tuple (`EnsureTranslationAccept`). Refused: a dstnat to a Docker
/// container address (use Docker's publish), a dnat to a target this host
/// does not deliver locally while IPv4 forwarding is off (ManyFW never
/// changes sysctls), a target whose locality is unknown, an unresolved
/// selector, and a port of a Docker publication. Collisions with foreign
/// translations are the conflict analysis's (`paths`), so Apply repeats
/// them live.
#[allow(clippy::too_many_arguments)]
fn plan_v2_nat(
    policy: &NormalizedPolicy,
    docker: &docker::DockerDiscoveryResult,
    host: &crate::host::HostNetworkObservation,
    backend: &BackendCapabilityObservation,
    local_delivery: &LocalSources,
    operations: &mut Vec<PlanOperation>,
    required_hooks: &mut BTreeSet<Hook>,
    required_priorities: &mut BTreeSet<i32>,
    reasons: &mut Vec<BlockReason>,
    unknowns: &mut Vec<String>,
) {
    if policy.nat.is_empty() {
        return;
    }
    fn refuse(reasons: &mut Vec<BlockReason>, unknowns: &mut Vec<String>, detail: String) {
        reasons.push(BlockReason::Unknown {
            detail: detail.clone(),
        });
        unknowns.push(detail);
    }
    let family = AddressFamily::Ipv4;
    // NAT is connection tracking; the derived accepts match `ct status`.
    require_capability(
        reasons,
        unknowns,
        "conntrack",
        backend.capabilities.conntrack,
    );
    require_capability(reasons, unknowns, "ipv4", backend.capabilities.ipv4);
    if let Some(limitations) = backend.family_limitations.get(&family) {
        for limitation in limitations {
            reasons.push(BlockReason::ObservationIncomplete {
                detail: limitation.clone(),
            });
            unknowns.push(limitation.clone());
        }
    }
    let mut hooks = BTreeSet::new();
    // This host's IPv4 addresses: the original destination a `host:self`
    // entry's accept names and a redirect's translated destination (#65
    // stage-4 audit, H2). Apply rechecks them live.
    let addresses_complete = host.addresses.completeness == crate::host::Completeness::Complete
        && host.addresses.outcome == crate::host::CollectionOutcome::Complete;
    let local_v4 = nat_local_ipv4(&host.addresses.records);
    let host_interfaces = (host.interfaces.completeness == crate::host::Completeness::Complete
        && host.interfaces.outcome == crate::host::CollectionOutcome::Complete)
        .then_some(host.interfaces.records.as_slice());
    for entry in &policy.nat {
        let dstnat = entry.chain == crate::NatChain::Dstnat;
        hooks.insert(if dstnat {
            Hook::Prerouting
        } else {
            Hook::Postrouting
        });
        let zone = |name: &str| policy.zones.get(name);
        // The source: its networks and (zone) its exact input interfaces.
        let (source_subnets, source_interfaces) = match &entry.source {
            Selector::Any => (Vec::new(), Vec::new()),
            Selector::Cidr(network) => (vec![*network], Vec::new()),
            Selector::Zone(name) => match zone(name) {
                Some(zone) => (zone.subnets.clone(), zone.interfaces.clone()),
                None => {
                    refuse(
                        reasons,
                        unknowns,
                        format!("NAT entry {}: source zone {name} is unknown", entry.id),
                    );
                    continue;
                }
            },
            other => {
                refuse(
                    reasons,
                    unknowns,
                    format!(
                        "NAT entry {}: source {} is not a NAT source (zone:, cidr:, any)",
                        entry.id,
                        selector_text(other)
                    ),
                );
                continue;
            }
        };
        let mut destination_local = false;
        let (destination_subnets, destination_interfaces) = match (&entry.destination, dstnat) {
            (Selector::Any, _) => (Vec::new(), Vec::new()),
            (Selector::Cidr(network), _) => (vec![*network], Vec::new()),
            (Selector::Host(id), true) if id == crate::policy_v2::HOST_SELF => {
                destination_local = true;
                (Vec::new(), Vec::new())
            }
            (Selector::Host(id), true) => {
                let address = id
                    .strip_prefix(crate::policy_v2::HOST_LOCAL_ADDRESS_PREFIX)
                    .and_then(|text| text.parse::<IpAddr>().ok())
                    .filter(|address| {
                        address.is_ipv4()
                            && crate::policy_v2::is_unicast_local_address(*address)
                            && host
                                .addresses
                                .records
                                .iter()
                                .any(|record| record.address == *address)
                    });
                match address {
                    Some(address) => (vec![ipnet::IpNet::from(address)], Vec::new()),
                    None => {
                        refuse(
                            reasons,
                            unknowns,
                            format!(
                                "NAT entry {}: destination host:{id} is unresolved; a dstnat destination is host:self or host:local-address:<an observed IPv4 address of this host>",
                                entry.id
                            ),
                        );
                        continue;
                    }
                }
            }
            (Selector::Zone(name), false) => match zone(name) {
                Some(zone) => (zone.subnets.clone(), zone.interfaces.clone()),
                None => {
                    refuse(
                        reasons,
                        unknowns,
                        format!("NAT entry {}: destination zone {name} is unknown", entry.id),
                    );
                    continue;
                }
            },
            (other, _) => {
                refuse(
                    reasons,
                    unknowns,
                    format!(
                        "NAT entry {}: destination {} is not valid for its chain",
                        entry.id,
                        selector_text(other)
                    ),
                );
                continue;
            }
        };
        if source_subnets
            .iter()
            .chain(&destination_subnets)
            .any(|network| !network.addr().is_ipv4())
        {
            refuse(
                reasons,
                unknowns,
                format!("NAT entry {}: NAT is IPv4-only in this release", entry.id),
            );
            continue;
        }
        if source_interfaces
            .iter()
            .chain(&destination_interfaces)
            .any(|interface| !matches!(interface, InterfaceSelector::Exact(_)))
        {
            refuse(
                reasons,
                unknowns,
                format!(
                    "NAT entry {}: its zone names an interface pattern; a NAT entry matches exact interface names",
                    entry.id
                ),
            );
            continue;
        }
        if !source_interfaces.is_empty() || !destination_interfaces.is_empty() {
            require_capability(
                reasons,
                unknowns,
                "interface_matching",
                backend.capabilities.interface_matching,
            );
        }
        if translation_rules(&entry.ports, entry.to_port).is_none() {
            refuse(
                reasons,
                unknowns,
                format!(
                    "NAT entry {}: its to_port maps a port range one to one, which ManyFW emits one rule per port, at most {MAX_SHIFTED_NAT_PORTS}; list fewer ports",
                    entry.id
                ),
            );
            continue;
        }
        let translation = PlanOperation::EnsureTranslation {
            nat_id: entry.id.clone(),
            chain: entry.chain,
            action: entry.action,
            family,
            source: entry.source.clone(),
            source_interfaces: source_interfaces.clone(),
            source_subnets: source_subnets.clone(),
            destination: entry.destination.clone(),
            destination_local,
            destination_subnets: destination_subnets.clone(),
            destination_interfaces,
            protocol: entry.protocol,
            ports: entry.ports.clone(),
            to_address: entry.to_address,
            to_port: entry.to_port,
            priority: entry.priority,
            managed_resource: Some(
                if dstnat {
                    "manyfw-dstnat-v4"
                } else {
                    "manyfw-srcnat-v4"
                }
                .into(),
            ),
        };
        // A Docker publication of the same protocol and port (whatever its
        // mechanism), or a container target: the rule Apply repeats live.
        if let Some(detail) = translation_docker_refusal(&translation, docker, host_interfaces) {
            refuse(reasons, unknowns, detail);
            continue;
        }
        // The addresses a `host:self` entry's or a redirect's accept names.
        let names_local = destination_local || entry.action == crate::NatAction::Redirect;
        if names_local && (!addresses_complete || local_v4.is_empty()) {
            refuse(
                reasons,
                unknowns,
                format!(
                    "NAT entry {}: its derived accept names this host's IPv4 addresses (the original destination of host:self, a redirect's delivery), which are not observed completely",
                    entry.id
                ),
            );
            continue;
        }
        // The path of the translated connections, for a dnat or redirect.
        let accept_path = match (entry.action, entry.to_address) {
            (crate::NatAction::Redirect, _) => Some(PacketPath::Input),
            (crate::NatAction::Dnat, Some(address)) => {
                let target = IpAddr::V4(address);
                match local_delivery.of(family) {
                    Ok(local) if local.iter().any(|network| network.contains(&target)) => {
                        Some(PacketPath::Input)
                    }
                    Ok(_) => {
                        if let Some(reason) =
                            host.forwarding.off_reason(crate::host::IpFamily::Ipv4)
                        {
                            refuse(
                                reasons,
                                unknowns,
                                format!(
                                    "NAT entry {}: its dnat target {address} is not delivered by this host, so the translated connections are forwarded, but IPv4 forwarding is not on ({reason}); ManyFW never changes sysctls: enable net.ipv4.ip_forward persistently (for example in /etc/sysctl.d/) or remove the entry",
                                    entry.id
                                ),
                            );
                            continue;
                        }
                        Some(PacketPath::Forward)
                    }
                    Err(reason) => {
                        refuse(
                            reasons,
                            unknowns,
                            format!(
                                "NAT entry {}: whether this host delivers its dnat target {address} locally is unknown ({reason}), so its derived accept cannot be placed",
                                entry.id
                            ),
                        );
                        continue;
                    }
                }
            }
            _ => None,
        };
        operations.push(translation);
        if let (Some(path), Some(protocol), PortScope::Specific(ranges)) =
            (accept_path, entry.protocol, &entry.ports)
        {
            if path == PacketPath::Forward {
                require_capability(
                    reasons,
                    unknowns,
                    "forward_hook",
                    backend.capabilities.forward_hook,
                );
                required_hooks.insert(Hook::Forward);
            } else {
                require_capability(
                    reasons,
                    unknowns,
                    "input_hook",
                    backend.capabilities.input_hook,
                );
                required_hooks.insert(Hook::Input);
            }
            operations.push(PlanOperation::EnsureTranslationAccept {
                nat_id: entry.id.clone(),
                path,
                family,
                source_interfaces,
                source_subnets,
                // `host:self`: this host's IPv4 addresses, exactly what the
                // analysis takes as the original destination.
                original_destinations: if destination_local {
                    local_v4.clone()
                } else {
                    destination_subnets
                },
                original_local: destination_local,
                protocol,
                original_ports: ranges.clone(),
                to_address: entry
                    .to_address
                    .filter(|_| entry.action == crate::NatAction::Dnat),
                redirect_targets: if entry.action == crate::NatAction::Redirect {
                    local_v4.clone()
                } else {
                    Vec::new()
                },
                translated_ports: translated_ports(&entry.ports, entry.to_port),
                priority: entry.priority,
                managed_resource: managed_resource_for_scope(&backend.observation, path, family),
            });
        }
    }
    // The nat hooks have no capability field: the observed hook (a base
    // chain on it with its priority) is their evidence, as for OUTPUT; the
    // admission of a new Apply rechecks it on the live listing.
    for hook in hooks {
        required_hooks.insert(hook);
        match backend.observation.hooks.iter().find(|h| h.hook == hook) {
            None => match managed_hook_without_foreign_chains(&backend.observation, hook) {
                Some(priority) => {
                    required_priorities.insert(priority);
                }
                None => reasons.push(BlockReason::MissingHook { hook }),
            },
            Some(h) if h.present == CapabilityState::Unknown => {
                reasons.push(BlockReason::Capability {
                    name: format!("{hook:?}"),
                    state: CapabilityState::Unknown,
                });
                unknowns.push(format!("{hook:?} hook presence is unknown"));
            }
            Some(h) if h.present != CapabilityState::Supported => {
                reasons.push(BlockReason::MissingHook { hook })
            }
            Some(h) => match h.priority {
                Some(priority) => {
                    required_priorities.insert(priority);
                }
                None => reasons.push(BlockReason::MissingPriority { hook }),
            },
        }
    }
}

trait RuleExtensions {
    fn uses_interface_selector(&self, policy: &NormalizedPolicy) -> bool;
}
impl RuleExtensions for crate::Rule {
    fn uses_interface_selector(&self, policy: &NormalizedPolicy) -> bool {
        matches!(&self.source, Selector::Zone(name) if policy
            .zones
            .get(name)
            .is_some_and(|zone| !zone.interfaces.is_empty()))
    }
}

#[cfg(test)]
mod tests;
