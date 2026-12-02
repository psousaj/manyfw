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

pub const PLAN_VERSION: u32 = 1;
pub const MINIMUM_NFT_VERSION: (u32, u32, u32) = (1, 0, 9);
pub const MINIMUM_KERNEL_VERSION: (u32, u32, u32) = (5, 10, 0);
pub const MANAGED_DEFAULT_DENY_EXPLANATION: &str = "managed INPUT default-deny exceptions: established/related return traffic, loopback ingress, and ICMPv6 neighbor discovery/router advertisements";
pub const MANAGED_FORWARD_CHAIN_PRIORITY: i32 = -300;
pub const IPTABLES_OBSERVATION_METADATA_LIMITATION: &str =
    "iptables-save does not expose reliable hook priority or chain ownership metadata";
pub const NFTABLES_OWNERSHIP_LIMITATION: &str =
    "nftables resource ownership is not independently attributable";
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
        } else if !self
            .nft_version
            .as_deref()
            .is_some_and(|value| parse_nft_version(value).is_some_and(|v| v >= MINIMUM_NFT_VERSION))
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

fn parse_kernel_version(version: &str) -> Option<(u32, u32, u32)> {
    let numeric = version.split_once('-').map_or(version, |(first, _)| first);
    let mut parts = numeric.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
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
    pub limitations: Vec<String>,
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
                    }) {
                        CapabilityState::Supported
                    } else {
                        // No observed chain is not proof the kernel cannot
                        // support this hook.
                        CapabilityState::Unknown
                    }
                };
                let priorities_known = !observation.hooks.is_empty()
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
        source_subnets: Vec<ipnet::IpNet>,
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
    },
    Diagnostic {
        code: String,
        detail: String,
    },
}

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDiagnostic {
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConflictAnalysis {
    pub blocking: Vec<ConflictDiagnostic>,
    pub informational: Vec<String>,
}

impl DiagnosticPlan {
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
    let policy_needs_docker = input
        .policy
        .rules
        .iter()
        .any(|rule| matches!(rule.destination, Selector::Docker(_)));
    if policy_needs_docker
        && (docker_snapshot.completeness != crate::docker::Completeness::Complete
            || docker_snapshot.outcome != crate::docker::CollectionOutcome::Complete)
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
                detail: format!("host {dimension} observation is incomplete or unavailable"),
            });
            unknowns.push(format!("host {dimension} coverage is incomplete"));
        }
    }
    if docker_snapshot.containers.iter().any(|container| {
        !container.observed_endpoints.is_empty() && container.logical_identity.is_none()
    }) {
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
    let mut ownership = backend
        .observation
        .resources
        .iter()
        .map(|r| OwnershipBoundary {
            resource: r.name.clone(),
            owner: r.ownership,
            reason: if r.ownership == Ownership::Manyfw {
                "ownership is explicitly observed".into()
            } else {
                "foreign resources are never rewritten".into()
            },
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
    for hook in [Hook::Input, Hook::Forward, Hook::Prerouting, Hook::Output] {
        let priorities = backend
            .observation
            .hooks
            .iter()
            .filter(|observation| observation.hook == hook)
            .filter_map(|observation| observation.priority)
            .collect::<BTreeSet<_>>();
        if priorities.len() > 1 && !verified_forward_drop_plan {
            reasons.push(BlockReason::Unknown {
                detail: format!("conflicting priorities observed for {:?} hook", hook),
            });
            unknowns.push(format!("{:?} hook priority is conflicting", hook));
        }
    }
    for rule in &input.policy.rules {
        policy_priorities.insert(rule.priority);
        let paths = match &rule.destination {
            Selector::Host(selector) if selector.starts_with("local-address:") => {
                let address = selector
                    .strip_prefix("local-address:")
                    .and_then(|value| value.parse::<IpAddr>().ok());
                match address.filter(|address| {
                    !address.is_unspecified()
                        && !address.is_multicast()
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
            Selector::Docker(selector) => docker_rule_paths(
                rule,
                selector,
                &docker_snapshot.containers,
                &rule_families(&input.policy, rule),
                &mut reasons,
                &mut unknowns,
            ),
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
        for (family, path, host_port, container_port, publication, host_address, targets) in paths {
            if path == PacketPath::Forward && rule.action != Action::Deny {
                let detail = format!(
                    "FORWARD allows are unsupported for rule {}; only published-Docker drop rules are supported",
                    rule.id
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
            let hook = match path {
                PacketPath::Input => Hook::Input,
                PacketPath::Forward => Hook::Forward,
            };
            required_hooks.insert(hook);
            let hook_state = match hook {
                Hook::Input => backend.capabilities.input_hook,
                Hook::Forward => backend.capabilities.forward_hook,
                _ => CapabilityState::Unsupported,
            };
            require_capability(
                &mut reasons,
                &mut unknowns,
                if path == PacketPath::Input {
                    "input_hook"
                } else {
                    "forward_hook"
                },
                hook_state,
            );
            let observed_hook = backend.observation.hooks.iter().find(|h| h.hook == hook);
            match observed_hook {
                None => reasons.push(BlockReason::MissingHook { hook }),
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
            if uses_nat {
                require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "conntrack",
                    backend.capabilities.conntrack,
                );
            }
            if rule.uses_interface_selector(&input.policy) {
                require_capability(
                    &mut reasons,
                    &mut unknowns,
                    "interface_matching",
                    backend.capabilities.interface_matching,
                );
            }
            operations.push(PlanOperation::EnsureRule {
                rule_id: rule.id.clone(),
                source: rule.source.clone(),
                source_interfaces: rule_source_interfaces(&input.policy, &rule.source),
                source_subnets: rule_source_subnets(&input.policy, &rule.source, family),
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
            });
        }
    }
    let mut managed_scopes = operations
        .iter()
        .filter_map(operation_scope)
        .collect::<BTreeSet<_>>();
    managed_scopes.retain(|(path, _)| *path != PacketPath::Forward);
    if managed_scopes.is_empty() {
        managed_scopes.extend(
            backend
                .observation
                .resources
                .iter()
                .filter(|resource| {
                    resource.path != PacketPath::Forward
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
    if input.policy.default_action == Action::Allow {
        managed_scopes.extend(operations.iter().filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                family,
                ..
            } => Some((PacketPath::Input, *family)),
            _ => None,
        }));
    }
    if managed_scopes.is_empty() {
        reasons.push(BlockReason::Unknown {
            detail: "default action has no observed ManyFW-owned managed scope".into(),
        });
        unknowns.push("default action scope is unknown".into());
    }
    operations.extend(managed_scopes.into_iter().map(|(path, family)| {
        PlanOperation::SetManagedDefault {
            action: input.policy.default_action,
            path,
            family,
            managed_resource: managed_resource_for_scope(&backend.observation, path, family),
        }
    }));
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
                scoped_resources.len() == 1 && scoped_resources[0].ownership == Ownership::Manyfw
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
    // Policy normalization normally orders rules, but the planner is also a
    // public seam and must not make its artifact depend on declaration order.
    // The typed operation remains the source of truth; the debug strings are
    // only deterministic sort keys, never commands or backend syntax.
    operations.sort_by_key(operation_sort_key);
    for resource in &backend.observation.resources {
        let matching_operations = operations
            .iter()
            .filter(|operation| {
                operation_scope(operation) == Some((resource.path, resource.family))
            })
            .collect::<Vec<_>>();
        let drop_only_forward_scope = resource.path == PacketPath::Forward
            && !matching_operations.is_empty()
            && matching_operations
                .iter()
                .all(|operation| is_forward_drop_operation(operation));
        if resource.ownership != Ownership::Manyfw
            && !matching_operations.is_empty()
            && !drop_only_forward_scope
        {
            reasons.push(BlockReason::Ownership {
                resource: resource.name.clone(),
                owner: resource.ownership,
            });
        }
        if resource.ownership == Ownership::Unknown
            && !drop_only_forward_scope
            && !matching_operations.is_empty()
        {
            unknowns.push(format!("ownership of {} is unknown", resource.name));
            reasons.push(BlockReason::Ownership {
                resource: resource.name.clone(),
                owner: Ownership::Unknown,
            });
        }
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
            let new_forward_chain = path == PacketPath::Forward
                && operations.iter().any(|operation| {
                    operation_scope(operation) == Some((path, family))
                        && is_forward_drop_operation(operation)
                })
                && backend.capabilities.ownership_boundary == CapabilityState::Supported;
            if matches == 0 && !new_forward_chain {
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
    if !operations.is_empty()
        && !backend
            .observation
            .resources
            .iter()
            .any(|resource| resource.ownership == Ownership::Manyfw)
        && !(verified_forward_drop_plan
            && backend.capabilities.ownership_boundary == CapabilityState::Supported
            && operations.iter().any(|operation| {
                matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        ..
                    }
                )
            }))
    {
        reasons.push(BlockReason::Unknown {
            detail: "no ManyFW-owned backend resource was observed".into(),
        });
        unknowns.push("backend ownership target is not observed".into());
    }
    for operation in &operations {
        let boundary_name = match operation {
            PlanOperation::EnsureRule {
                managed_resource, ..
            } => managed_resource.clone(),
            PlanOperation::SetManagedDefault {
                managed_resource, ..
            } => managed_resource.clone(),
            PlanOperation::Diagnostic { .. } => None,
        };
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
    let conflict_analysis = analyze_foreign_rules(&operations, &backend.observation.rules);
    for diagnostic in conflict_analysis.blocking {
        operations.push(PlanOperation::Diagnostic {
            code: diagnostic.code,
            detail: diagnostic.detail.clone(),
        });
        reasons.push(BlockReason::Unknown {
            detail: diagnostic.detail,
        });
    }
    if !verified_forward_drop_plan {
        let mut observed_priorities = BTreeSet::new();
        for hook in &backend.observation.hooks {
            if let Some(priority) = hook.priority {
                if !observed_priorities.insert((hook.hook, priority)) {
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
        // A verified, drop-only Docker FORWARD plan is not weakened by
        // uncertainty about foreign ownership/priority metadata: foreign
        // drops only make the requested deny redundant, and accepts cannot
        // override ManyFW's terminal drop. Keep the uncertainty visible, but
        // do not make it a blocker. Malformed or otherwise unclassified
        // observation limitations remain fail-closed.
        let non_blocking_for_forward_drop = verified_forward_drop_plan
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
    DiagnosticPlan {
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
        },
        ownership,
        unknowns,
        explanations,
    }
}

pub fn analyze_foreign_rules(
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
            if *action == Action::Allow {
                let (code, detail) = if foreign.analyzable
                    && foreign.verdict != ObservedRuleVerdict::Unknown
                    && overlap == RuleOverlap::Overlap
                {
                    (
                        "foreign_drop_conflict",
                        format!(
                            "allow rule {rule_id} conflicts with {location}; resolve the foreign rule in its owning tool before applying"
                        ),
                    )
                } else {
                    (
                        "foreign_drop_possible_conflict",
                        format!(
                            "allow rule {rule_id} may conflict with {location}; the foreign rule cannot be fully analyzed, so resolve it in its owning tool before applying"
                        ),
                    )
                };
                analysis.blocking.push(ConflictDiagnostic {
                    code: code.into(),
                    detail,
                });
            } else if *action == Action::Deny
                && foreign.analyzable
                && foreign.verdict != ObservedRuleVerdict::Unknown
                && overlap == RuleOverlap::Overlap
            {
                analysis.informational.push(format!(
                    "redundant block rule {rule_id}: {location} already drops matching traffic"
                ));
            } else if *action == Action::Deny
                && (!foreign.analyzable
                    || foreign.verdict == ObservedRuleVerdict::Unknown
                    || overlap == RuleOverlap::Unknown)
            {
                analysis.informational.push(format!(
                    "block rule {rule_id} may overlap {location}; the foreign rule cannot be fully analyzed, but this uncertainty does not weaken the explicit ManyFW drop"
                ));
            }
        }
    }
    analysis.blocking.sort_by(|left, right| {
        left.code
            .cmp(&right.code)
            .then(left.detail.cmp(&right.detail))
    });
    analysis.blocking.dedup();
    analysis.informational.sort();
    analysis.informational.dedup();
    analysis
}

fn foreign_hook_relevant(path: PacketPath, hook: Hook) -> bool {
    hook == Hook::Unknown
        || hook == Hook::Prerouting
        || hook == hook_for_path(path)
        || (path == PacketPath::Forward && hook == Hook::Postrouting)
}

fn hook_for_path(path: PacketPath) -> Hook {
    match path {
        PacketPath::Input => Hook::Input,
        PacketPath::Forward => Hook::Forward,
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
            Some(_) => return RuleOverlap::Disjoint,
            None => unknown = true,
        }
    }
    if !foreign.input_interfaces.is_empty() {
        if source_interfaces.is_empty() {
            unknown = true;
        } else if !source_interfaces.iter().any(|selector| {
            matches!(selector, InterfaceSelector::Exact(name)
                if foreign.input_interfaces.iter().any(|observed| observed == name))
        }) {
            return RuleOverlap::Disjoint;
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
                    return RuleOverlap::Disjoint;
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
    format!(
        "foreign rule table {} chain {} hook {:?} priority {} handle {} owner {}",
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

fn rule_families(policy: &NormalizedPolicy, rule: &crate::Rule) -> Vec<AddressFamily> {
    let mut families = BTreeSet::new();
    match rule.protocol {
        Protocol::Icmp => {
            families.insert(AddressFamily::Ipv4);
        }
        Protocol::Icmpv6 => {
            families.insert(AddressFamily::Ipv6);
        }
        Protocol::Tcp | Protocol::Udp => {}
    }
    if !families.is_empty() {
        return families.into_iter().collect();
    }
    match &rule.source {
        Selector::Cidr(network) => {
            families.insert(if network.addr().is_ipv6() {
                AddressFamily::Ipv6
            } else {
                AddressFamily::Ipv4
            });
        }
        Selector::Zone(name) => {
            if let Some(zone) = policy.zones.get(name) {
                for subnet in &zone.subnets {
                    families.insert(if subnet.addr().is_ipv6() {
                        AddressFamily::Ipv6
                    } else {
                        AddressFamily::Ipv4
                    });
                }
                if families.is_empty() {
                    families.insert(AddressFamily::Ipv4);
                    families.insert(AddressFamily::Ipv6);
                }
            }
        }
        Selector::Identity(_) | Selector::Docker(_) | Selector::Host(_) => {}
    }
    families.into_iter().collect()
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
        if endpoint.network_mode != docker::NetworkMode::Bridge && !verified_nat_custom_network {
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

fn resource_supports_operation(
    resource: &ResourceObservation,
    path: PacketPath,
    family: AddressFamily,
    mode: BackendMode,
) -> bool {
    let expected_hook = match path {
        PacketPath::Input => Hook::Input,
        PacketPath::Forward => Hook::Forward,
    };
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
        | PlanOperation::EnsureRule { path, family, .. } => Some((*path, *family)),
        PlanOperation::Diagnostic { .. } => None,
    }
}

fn operation_managed_resource(operation: &PlanOperation) -> Option<&str> {
    match operation {
        PlanOperation::SetManagedDefault {
            managed_resource, ..
        }
        | PlanOperation::EnsureRule {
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

fn managed_resource_for_scope(
    observation: &BackendObservation,
    path: PacketPath,
    family: AddressFamily,
) -> Option<String> {
    if path == PacketPath::Forward {
        return Some(format!(
            "manyfw-forward-{}",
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

fn operation_sort_key(operation: &PlanOperation) -> String {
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
mod tests {
    use super::*;
    use crate::{
        Action, InterfaceSelector, NormalizedPolicy, PortScope, Protocol, Rule, Selector, Zone,
    };
    use crate::{docker, host, snapshot};
    use std::collections::BTreeMap;

    fn snapshot() -> snapshot::ObservationSnapshot {
        let interval = docker::CollectionInterval {
            started_at: 1,
            finished_at: 2,
        };
        let docker = docker::DockerDiscoveryResult {
            collected_at: interval,
            outcome: docker::CollectionOutcome::Complete,
            completeness: docker::Completeness::Complete,
            firewall_mode: docker::DockerFirewallMode::Unknown,
            containers: Vec::new(),
            diagnostics: Vec::new(),
            provenance: docker::Provenance {
                source: "test".into(),
                operation: "fixture".into(),
            },
            limitations: Vec::new(),
        };
        fn dimension<T>(interval: host::CollectionInterval) -> host::DimensionObservation<T> {
            host::DimensionObservation {
                records: Vec::new(),
                alternative_records: Vec::new(),
                completeness: host::Completeness::Complete,
                outcome: host::CollectionOutcome::Complete,
                interval,
                provenance: Vec::new(),
                alternative_provenance: Vec::new(),
                limitations: Vec::new(),
            }
        }
        let hi = host::CollectionInterval {
            started_at: 1,
            finished_at: 2,
        };
        let host = host::HostNetworkObservation {
            namespace: host::NamespaceScope {
                kind: host::NamespaceKind::CurrentNetworkNamespace,
                description: "test".into(),
            },
            collected_at: hi,
            interfaces: dimension(hi),
            addresses: dimension(hi),
            listeners: dimension(hi),
            routes: dimension(hi),
            tailscale: dimension(hi),
            diagnostics: Vec::new(),
        };
        snapshot::ObservationSnapshot::compose(docker, host)
    }

    fn input(capability: CapabilityState) -> PlannerInput {
        let policy = NormalizedPolicy {
            version: 1,
            default_action: Action::Deny,
            zones: BTreeMap::from([(
                "lan".into(),
                Zone {
                    interfaces: vec![InterfaceSelector::Exact("eth0".into())],
                    subnets: Vec::new(),
                },
            )]),
            rules: vec![Rule {
                id: "r1".into(),
                source: Selector::Zone("lan".into()),
                destination: Selector::Host("service".into()),
                protocol: Protocol::Tcp,
                ports: PortScope::Any,
                action: Action::Allow,
                priority: 10,
            }],
        };
        let observation = BackendObservation {
            backend: BackendKind::Nftables,
            mode: BackendMode::NativeNftables,
            identity: "nftables".into(),
            version: Some("1".into()),
            generation: 7,
            hooks: vec![HookObservation {
                hook: Hook::Input,
                priority: Some(0),
                present: CapabilityState::Supported,
            }],
            resources: vec![
                ResourceObservation {
                    name: "manyfw-input-v4".into(),
                    ownership: Ownership::Manyfw,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv4,
                    hook: Some(Hook::Input),
                },
                ResourceObservation {
                    name: "manyfw-input-v6".into(),
                    ownership: Ownership::Manyfw,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv6,
                    hook: Some(Hook::Input),
                },
            ],
            rules: Vec::new(),
            limitations: Vec::new(),
        };
        let capabilities = BackendCapabilities {
            backend: BackendKind::Nftables,
            mode: BackendMode::NativeNftables,
            ipv4: capability,
            ipv6: capability,
            input_hook: capability,
            forward_hook: capability,
            hook_priorities: capability,
            interface_matching: capability,
            actions: capability,
            dnat_original_destination: capability,
            conntrack: capability,
            docker_user: capability,
            ownership_boundary: capability,
        };
        PlannerInput {
            policy,
            observation: snapshot(),
            backend: BackendCapabilityObservation {
                observation,
                capabilities,
                family_limitations: BTreeMap::new(),
                nft_runtime: Some(NftRuntimeCapability {
                    nf_tables: CapabilityState::Supported,
                    nft_binary: CapabilityState::Supported,
                    nft_version: Some("nftables v1.1.3 (stable)".into()),
                    kernel_version: Some("6.8.0".into()),
                }),
            },
        }
    }

    fn observed_drop_rule(family: AddressFamily, priority: i32) -> ObservedFirewallRule {
        ObservedFirewallRule {
            family,
            table: "filter".into(),
            chain: "INPUT".into(),
            hook: Hook::Input,
            priority: Some(priority),
            handle: Some(42),
            owner: Ownership::Unknown,
            verdict: ObservedRuleVerdict::Drop,
            source_subnets: vec!["192.0.2.128/25".parse().unwrap()],
            destination_subnets: Vec::new(),
            protocol: Some(Protocol::Tcp),
            destination_ports: vec![PortRange {
                start: 65434,
                end: 65434,
            }],
            input_interfaces: vec!["eth0".into()],
            address_family: None,
            analyzable: true,
        }
    }

    #[test]
    fn foreign_drop_blocks_allow_at_any_priority_with_actionable_location() {
        for priority in [-400, 1000] {
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy.zones.get_mut("lan").unwrap().subnets =
                vec!["192.0.2.0/24".parse().unwrap()];
            fixture.backend.observation.rules =
                vec![observed_drop_rule(AddressFamily::Ipv4, priority)];

            let plan = Planner::plan(&fixture);
            assert!(matches!(
                plan.applicability,
                PlanApplicability::Blocked { .. }
            ));
            let detail = plan
                .operations
                .iter()
                .find_map(|operation| match operation {
                    PlanOperation::Diagnostic { code, detail }
                        if code == "foreign_drop_conflict" =>
                    {
                        Some(detail)
                    }
                    _ => None,
                })
                .expect("allow/drop overlap is diagnosed");
            for expected in [
                "r1",
                "table filter",
                "chain INPUT",
                "hook Input",
                &format!("priority {priority}"),
                "handle 42",
                "owner unknown",
                "resolve the foreign rule in its owning tool",
            ] {
                assert!(detail.contains(expected), "{detail}");
            }
        }
    }

    #[test]
    fn unanalyzable_foreign_drop_is_a_blocking_possible_conflict() {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
        foreign.analyzable = false;
        fixture.backend.observation.rules = vec![foreign];

        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::Diagnostic { code, detail }
                if code == "foreign_drop_possible_conflict"
                    && detail.contains("cannot be fully analyzed")
        )));
    }

    #[test]
    fn foreign_drop_conflicts_cover_ipv4_and_ipv6_and_refuse_the_whole_plan() {
        for (family, subnet, foreign_subnet) in [
            (AddressFamily::Ipv4, "192.0.2.0/24", "192.0.2.128/25"),
            (AddressFamily::Ipv6, "2001:db8:1::/64", "2001:db8:1::/80"),
        ] {
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy.zones.get_mut("lan").unwrap().subnets = vec![subnet.parse().unwrap()];
            let mut second_rule = fixture.policy.rules[0].clone();
            second_rule.id = "r2".into();
            second_rule.priority = 20;
            fixture.policy.rules.push(second_rule);
            let mut foreign = observed_drop_rule(family, 500);
            foreign.source_subnets = vec![foreign_subnet.parse().unwrap()];
            fixture.backend.observation.rules = vec![foreign];

            let plan = Planner::plan(&fixture);
            assert!(matches!(
                plan.applicability,
                PlanApplicability::Blocked { .. }
            ));
            let planned_rules = plan
                .operations
                .iter()
                .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
                .count();
            assert_eq!(
                planned_rules, 2,
                "conflict must not delete unrelated operations"
            );
            assert!(plan.operations.iter().any(|operation| matches!(
                operation,
                PlanOperation::Diagnostic { code, .. } if code == "foreign_drop_conflict"
            )));
        }
    }

    #[test]
    fn unknown_foreign_hook_is_a_possible_conflict_not_a_clean_miss() {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
        foreign.hook = Hook::Unknown;
        fixture.backend.observation.rules = vec![foreign];

        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::Diagnostic { code, detail }
                if code == "foreign_drop_possible_conflict"
                    && detail.contains("hook Unknown")
        )));
    }

    #[test]
    fn prerouting_drop_conflicts_with_later_input_allow() {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, -200);
        foreign.hook = Hook::Prerouting;
        fixture.backend.observation.rules = vec![foreign];

        let plan = Planner::plan(&fixture);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::Diagnostic { code, detail }
                if code == "foreign_drop_conflict"
                    && detail.contains("hook Prerouting")
        )));
    }

    #[test]
    fn postrouting_drop_is_relevant_only_after_forward_allows() {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 100);
        foreign.hook = Hook::Postrouting;
        fixture.backend.observation.rules = vec![foreign.clone()];

        let input_plan = Planner::plan(&fixture);
        assert_eq!(input_plan.applicability, PlanApplicability::Applicable);

        let mut operations = input_plan.operations;
        let forward_allow = operations
            .iter_mut()
            .find(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
            .unwrap();
        if let PlanOperation::EnsureRule { path, .. } = forward_allow {
            *path = PacketPath::Forward;
        }
        let conflicts = analyze_foreign_rules(&operations, &[foreign]);
        assert_eq!(conflicts.blocking.len(), 1);
        assert_eq!(conflicts.blocking[0].code, "foreign_drop_conflict");
        assert!(conflicts.blocking[0].detail.contains("hook Postrouting"));
    }

    #[test]
    fn disjoint_foreign_drop_does_not_block_and_matching_block_is_informational() {
        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, 0);
        foreign.source_subnets = vec!["198.51.100.0/24".parse().unwrap()];
        fixture.backend.observation.rules = vec![foreign.clone()];
        assert_eq!(
            Planner::plan(&fixture).applicability,
            PlanApplicability::Applicable
        );

        fixture.policy.rules[0].action = Action::Deny;
        foreign.source_subnets = vec!["192.0.2.0/24".parse().unwrap()];
        fixture.backend.observation.rules = vec![foreign];
        let plan = Planner::plan(&fixture);
        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(
            plan.explanations
                .iter()
                .any(|line| line.contains("redundant block rule r1"))
        );
    }

    #[test]
    fn foreign_rules_change_the_planner_fingerprint() {
        let fixture = input(CapabilityState::Supported);
        let original = Planner::plan(&fixture);
        let mut changed = fixture;
        changed.backend.observation.rules = vec![observed_drop_rule(AddressFamily::Ipv4, 0)];
        let with_foreign_rule = Planner::plan(&changed);
        assert_ne!(
            original.preconditions.input_fingerprint,
            with_foreign_rule.preconditions.input_fingerprint
        );
    }

    #[test]
    fn observed_local_host_binding_is_exact_and_missing_binding_blocks() {
        for address in ["192.0.2.1", "fd24:0::1"] {
            let address: IpAddr = address.parse().unwrap();
            let mut fixture = input(CapabilityState::Supported);
            fixture.policy.rules[0].destination =
                Selector::Host(format!("local-address:{address}"));
            let unresolved = Planner::plan(&fixture);
            assert!(matches!(
                unresolved.applicability,
                PlanApplicability::Blocked { .. }
            ));
            let mut host = fixture.observation.host();
            host.addresses.records.push(host::InterfaceAddress {
                interface_index: None,
                interface_name: None,
                address,
                prefix_length: Some(if address.is_ipv4() { 24 } else { 64 }),
                scope: host::AddressScope::Global,
            });
            fixture.observation =
                snapshot::ObservationSnapshot::compose(fixture.observation.docker(), host);
            let resolved = Planner::plan(&fixture);
            assert_eq!(resolved.applicability, PlanApplicability::Applicable);
            let bindings = resolved
                .operations
                .iter()
                .filter_map(|operation| match operation {
                    PlanOperation::EnsureRule {
                        host_address,
                        family,
                        ..
                    } => Some((**host_address, *family)),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(
                bindings,
                vec![(
                    Some(address),
                    if address.is_ipv4() {
                        AddressFamily::Ipv4
                    } else {
                        AddressFamily::Ipv6
                    }
                )]
            );
            fixture.policy.rules[0].destination =
                Selector::Host("local-address:not-an-address".into());
            assert!(matches!(
                Planner::plan(&fixture).applicability,
                PlanApplicability::Blocked { .. }
            ));
        }
    }

    #[test]
    fn nft_runtime_capability_refuses_each_missing_or_old_component() {
        let mut fixture = input(CapabilityState::Supported);
        let healthy = fixture.backend.nft_runtime.clone().unwrap();
        assert!(healthy.blocking_diagnostics().is_empty());
        let healthy_plan = Planner::plan(&fixture);
        assert!(healthy_plan.explanations.iter().any(|line| {
            line.contains("nft_version=nftables v1.1.3")
                && line.contains("kernel_version=6.8.0")
                && line.contains("nf_tables=Supported")
        }));
        assert!(
            NftRuntimeCapability {
                nft_version: Some("nftables v1.0.9-rc1".into()),
                ..healthy.clone()
            }
            .blocking_diagnostics()
            .iter()
            .any(|message| message.contains("nft version"))
        );
        for (capability, expected) in [
            (
                NftRuntimeCapability {
                    nf_tables: CapabilityState::Unsupported,
                    ..healthy.clone()
                },
                "nf_tables",
            ),
            (
                NftRuntimeCapability {
                    nft_binary: CapabilityState::Unsupported,
                    ..healthy.clone()
                },
                "nft executable",
            ),
            (
                NftRuntimeCapability {
                    nft_version: Some("1.0.8".into()),
                    ..healthy.clone()
                },
                "nft version",
            ),
            (
                NftRuntimeCapability {
                    kernel_version: Some("5.9.0".into()),
                    ..healthy.clone()
                },
                "kernel version",
            ),
        ] {
            fixture.backend.nft_runtime = Some(capability);
            let plan = Planner::plan(&fixture);
            assert!(matches!(
                plan.applicability,
                PlanApplicability::Blocked { .. }
            ));
            assert!(format!("{:?}", plan.applicability).contains(expected));
            assert!(
                plan.explanations
                    .iter()
                    .any(|text| text.contains("nftables"))
            );
        }
        fixture.backend.nft_runtime = None;
        assert!(matches!(
            Planner::plan(&fixture).applicability,
            PlanApplicability::Blocked { .. }
        ));
    }

    fn attach_docker_endpoint(input: &mut PlannerInput, mechanism: docker::PublicationMechanism) {
        let mut docker_observation = input.observation.docker();
        docker_observation
            .containers
            .push(docker::ContainerObservation {
                logical_identity: Some(docker::LogicalIdentity {
                    value: "docker:web".into(),
                    source: docker::IdentitySource::ManyfwLabel,
                }),
                instance: docker::ContainerInstance {
                    id: "container-1".into(),
                    replica_key: "web".into(),
                },
                lifecycle: docker::LifecycleState::Running,
                operational_status: docker::OperationalStatus::Running,
                network_mode: docker::NetworkMode::Bridge,
                configured_publications: Vec::new(),
                observed_endpoints: vec![planner_endpoint(
                    docker::IpFamily::Ipv4,
                    mechanism,
                    "192.0.2.20",
                    18080,
                    8080,
                    "172.18.0.20",
                )],
            });
        input.observation =
            snapshot::ObservationSnapshot::compose(docker_observation, input.observation.host());
    }

    fn planner_golden_input(name: &str) -> PlannerInput {
        let mut input = input(if name == "unknown-capability" {
            CapabilityState::Unknown
        } else {
            CapabilityState::Supported
        });
        match name {
            "nft-runtime-missing-nf-tables" => {
                input.backend.nft_runtime.as_mut().unwrap().nf_tables =
                    CapabilityState::Unsupported;
            }
            "nft-runtime-missing-binary" => {
                input.backend.nft_runtime.as_mut().unwrap().nft_binary =
                    CapabilityState::Unsupported;
            }
            "nft-runtime-old" => {
                input.backend.nft_runtime.as_mut().unwrap().nft_version = Some("1.0.8".into());
            }
            "host-only" => {}
            "docker-iptables"
            | "docker-iptables-without-docker-user"
            | "docker-native-nftables"
            | "docker-unknown-firewall-mode"
            | "docker-userland-proxy" => {
                let iptables = name.starts_with("docker-iptables");
                let userland_proxy = name == "docker-userland-proxy";
                input.policy.rules[0].destination = Selector::Docker("web".into());
                if !userland_proxy {
                    input.policy.rules[0].action = Action::Deny;
                }
                let mut docker_observation = input.observation.docker();
                docker_observation.firewall_mode = match name {
                    "docker-iptables" | "docker-iptables-without-docker-user" => {
                        docker::DockerFirewallMode::Iptables
                    }
                    "docker-native-nftables" | "docker-userland-proxy" => {
                        docker::DockerFirewallMode::NativeNftables
                    }
                    _ => docker::DockerFirewallMode::Unknown,
                };
                docker_observation
                    .containers
                    .push(docker::ContainerObservation {
                        logical_identity: Some(docker::LogicalIdentity {
                            value: "docker:web".into(),
                            source: docker::IdentitySource::ManyfwLabel,
                        }),
                        instance: docker::ContainerInstance {
                            id: "container-1".into(),
                            replica_key: "web".into(),
                        },
                        lifecycle: docker::LifecycleState::Running,
                        operational_status: docker::OperationalStatus::Running,
                        network_mode: docker::NetworkMode::Bridge,
                        configured_publications: Vec::new(),
                        observed_endpoints: if userland_proxy {
                            vec![planner_endpoint(
                                docker::IpFamily::Ipv4,
                                docker::PublicationMechanism::UserlandProxy,
                                "192.0.2.20",
                                18080,
                                8080,
                                "172.18.0.20",
                            )]
                        } else {
                            vec![
                                planner_endpoint(
                                    docker::IpFamily::Ipv4,
                                    docker::PublicationMechanism::Nat,
                                    "192.0.2.20",
                                    18080,
                                    8080,
                                    "172.18.0.20",
                                ),
                                planner_endpoint(
                                    docker::IpFamily::Ipv6,
                                    docker::PublicationMechanism::Nat,
                                    "2001:db8::20",
                                    18443,
                                    8443,
                                    "2001:db8:1::20",
                                ),
                            ]
                        },
                    });
                input.observation = snapshot::ObservationSnapshot::compose(
                    docker_observation,
                    input.observation.host(),
                );
                let observation = &mut input.backend.observation;
                observation.backend = if iptables {
                    BackendKind::Iptables
                } else {
                    BackendKind::Nftables
                };
                observation.mode = if iptables {
                    BackendMode::IptablesDocker
                } else {
                    BackendMode::NativeNftables
                };
                input.backend.capabilities.backend = observation.backend;
                input.backend.capabilities.mode = observation.mode;
                if userland_proxy {
                    observation.hooks = vec![HookObservation {
                        hook: Hook::Input,
                        priority: Some(0),
                        present: CapabilityState::Supported,
                    }];
                    observation.resources = vec![ResourceObservation {
                        name: "manyfw-input-v4".into(),
                        ownership: Ownership::Manyfw,
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv4,
                        hook: Some(Hook::Input),
                    }];
                } else {
                    observation.hooks = vec![
                        HookObservation {
                            hook: Hook::Input,
                            priority: Some(-300),
                            present: CapabilityState::Supported,
                        },
                        HookObservation {
                            hook: Hook::Forward,
                            priority: Some(0),
                            present: CapabilityState::Supported,
                        },
                        HookObservation {
                            hook: Hook::Prerouting,
                            priority: Some(-100),
                            present: CapabilityState::Supported,
                        },
                    ];
                    observation.resources = vec![
                        ResourceObservation {
                            name: "manyfw-input-v4".into(),
                            ownership: Ownership::Manyfw,
                            path: PacketPath::Input,
                            family: AddressFamily::Ipv4,
                            hook: Some(Hook::Input),
                        },
                        ResourceObservation {
                            name: "manyfw-input-v6".into(),
                            ownership: Ownership::Manyfw,
                            path: PacketPath::Input,
                            family: AddressFamily::Ipv6,
                            hook: Some(Hook::Input),
                        },
                        ResourceObservation {
                            name: "manyfw-forward-v4".into(),
                            ownership: Ownership::Manyfw,
                            path: PacketPath::Forward,
                            family: AddressFamily::Ipv4,
                            hook: Some(Hook::Forward),
                        },
                        ResourceObservation {
                            name: "manyfw-forward-v6".into(),
                            ownership: Ownership::Manyfw,
                            path: PacketPath::Forward,
                            family: AddressFamily::Ipv6,
                            hook: Some(Hook::Forward),
                        },
                    ];
                }
                if iptables && name == "docker-iptables" {
                    observation.resources.extend([
                        ResourceObservation {
                            name: "DOCKER-USER".into(),
                            ownership: Ownership::Docker,
                            path: PacketPath::Forward,
                            family: AddressFamily::Ipv4,
                            hook: Some(Hook::Forward),
                        },
                        ResourceObservation {
                            name: "DOCKER-USER".into(),
                            ownership: Ownership::Docker,
                            path: PacketPath::Forward,
                            family: AddressFamily::Ipv6,
                            hook: Some(Hook::Forward),
                        },
                    ]);
                } else {
                    input.backend.capabilities.docker_user = CapabilityState::Unsupported;
                }
            }
            "mixed-managers" => {
                input
                    .backend
                    .observation
                    .resources
                    .push(ResourceObservation {
                        name: "ufw-user-input".into(),
                        ownership: Ownership::Ufw,
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv4,
                        hook: Some(Hook::Input),
                    });
            }
            "conflicting-hook-priorities" => {
                input.backend.observation.hooks.push(HookObservation {
                    hook: Hook::Input,
                    priority: Some(-10),
                    present: CapabilityState::Supported,
                });
            }
            "unknown-capability" => {}
            "foreign-drop-v4-before"
            | "foreign-drop-v4-after"
            | "foreign-drop-v6"
            | "foreign-drop-possible"
            | "foreign-drop-redundant" => {
                let is_v6 = name == "foreign-drop-v6";
                let subnet = if is_v6 {
                    "2001:db8:1::/64"
                } else {
                    "192.0.2.0/24"
                };
                let foreign_subnet = if is_v6 {
                    "2001:db8:1::/80"
                } else {
                    "192.0.2.128/25"
                };
                input.policy.zones.get_mut("lan").unwrap().subnets = vec![subnet.parse().unwrap()];
                let family = if is_v6 {
                    AddressFamily::Ipv6
                } else {
                    AddressFamily::Ipv4
                };
                let priority = if name == "foreign-drop-v4-before" {
                    -400
                } else if name == "foreign-drop-v4-after" {
                    1000
                } else {
                    0
                };
                let mut foreign = observed_drop_rule(family, priority);
                foreign.source_subnets = vec![foreign_subnet.parse().unwrap()];
                foreign.analyzable = name != "foreign-drop-possible";
                if name == "foreign-drop-redundant" {
                    input.policy.rules[0].action = Action::Deny;
                }
                input.backend.observation.rules = vec![foreign];
            }
            _ => panic!("unknown planner golden scenario {name}"),
        }
        input
    }

    fn planner_endpoint(
        family: docker::IpFamily,
        mechanism: docker::PublicationMechanism,
        host_address: &str,
        host_port: u16,
        container_port: u16,
        container_address: &str,
    ) -> docker::ObservedPublishedEndpoint {
        docker::ObservedPublishedEndpoint {
            instance_id: "container-1".into(),
            host: docker::HostBinding {
                address: Some(host_address.parse().unwrap()),
                port: host_port,
            },
            container_port,
            container_addresses: vec![docker::ContainerAddress {
                network: "bridge".into(),
                address: container_address.parse().unwrap(),
                provenance: docker::FieldProvenance::DockerInspection,
            }],
            protocol: docker::TransportProtocol::Tcp,
            family,
            network_mode: docker::NetworkMode::Bridge,
            mechanism,
            provenance: docker::FieldProvenance::PortBinding,
        }
    }

    #[test]
    fn unknown_capabilities_block_and_are_reported() {
        let result = Planner::plan(&input(CapabilityState::Unknown));
        assert!(matches!(
            result.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(!result.unknowns.is_empty());
    }

    #[test]
    fn deterministic_output_is_independent_of_repeated_generation() {
        let input = input(CapabilityState::Supported);
        let result = Planner::plan(&input);
        assert!(matches!(
            result.applicability,
            PlanApplicability::Applicable
        ));
        assert_eq!(result, Planner::plan(&input));
    }

    #[test]
    fn fingerprint_invalidates_on_policy_snapshot_backend_and_capability_changes() {
        let baseline = input(CapabilityState::Supported);
        let plan = Planner::plan(&baseline);
        assert!(plan.matches_input(&baseline));

        let mut changed = baseline.clone();
        changed.policy.default_action = Action::Reject;
        assert!(!plan.matches_input(&changed));

        let mut changed = baseline.clone();
        changed.backend.observation.generation += 1;
        assert!(!plan.matches_input(&changed));

        let mut changed = baseline.clone();
        let mut host = changed.observation.host();
        host.namespace.description = "different observation scope".into();
        changed.observation =
            snapshot::ObservationSnapshot::compose(changed.observation.docker(), host);
        assert!(!plan.matches_input(&changed));

        let mut changed = baseline.clone();
        changed.backend.capabilities.input_hook = CapabilityState::Unknown;
        assert!(!plan.matches_input(&changed));

        let mut changed = baseline;
        changed.backend.observation.resources[0].ownership = Ownership::Foreign;
        assert!(!plan.matches_input(&changed));
    }

    #[test]
    fn unsupported_capability_blocks_without_fallback() {
        let mut input = input(CapabilityState::Supported);
        input.backend.capabilities.input_hook = CapabilityState::Unsupported;
        let result = Planner::plan(&input);
        assert!(matches!(
            result.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            result
                .operations
                .iter()
                .any(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        );
    }

    #[test]
    fn unknown_hook_semantics_block_applicability() {
        let mut input = input(CapabilityState::Supported);
        input.backend.observation.hooks.push(HookObservation {
            hook: Hook::Unknown,
            priority: None,
            present: CapabilityState::Unknown,
        });
        let plan = Planner::plan(&input);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|value| value.contains("hook semantics"))
        );
    }

    #[test]
    fn observation_set_conversion_carries_partial_coverage_and_conservative_states() {
        let set = BackendObservationSet {
            observations: vec![BackendObservation {
                backend: BackendKind::Nftables,
                mode: BackendMode::Unknown,
                identity: "test".into(),
                version: None,
                generation: 0,
                hooks: vec![HookObservation {
                    hook: Hook::Input,
                    priority: Some(0),
                    present: CapabilityState::Supported,
                }],
                resources: vec![ResourceObservation {
                    name: "filter/input".into(),
                    ownership: Ownership::Unknown,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv4,
                    hook: Some(Hook::Input),
                }],
                rules: Vec::new(),
                limitations: vec![],
            }],
            complete: CapabilityState::Unknown,
            family_completeness: BTreeMap::from([
                (
                    (BackendKind::Nftables, AddressFamily::Ipv4),
                    CapabilityState::Supported,
                ),
                (
                    (BackendKind::Nftables, AddressFamily::Ipv6),
                    CapabilityState::Unknown,
                ),
            ]),
            family_limitations: BTreeMap::from([(
                (BackendKind::Nftables, AddressFamily::Ipv6),
                vec!["IPv6 source permission denied".into()],
            )]),
            limitations: Vec::new(),
            nft_runtime: None,
        };
        let candidate = set.capability_observations().pop().unwrap();
        assert_eq!(candidate.capabilities.ipv4, CapabilityState::Supported);
        assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
        assert_eq!(
            candidate.capabilities.input_hook,
            CapabilityState::Supported
        );
        assert_eq!(
            candidate.capabilities.ownership_boundary,
            CapabilityState::Unknown
        );
        assert_eq!(candidate.observation.mode, BackendMode::Unknown);
        assert!(candidate.observation.limitations.is_empty());
    }

    #[test]
    fn incomplete_collection_does_not_infer_family_support_from_partial_resources() {
        let set = BackendObservationSet {
            observations: vec![input(CapabilityState::Supported).backend.observation],
            complete: CapabilityState::Unknown,
            family_completeness: BTreeMap::new(),
            family_limitations: BTreeMap::new(),
            limitations: vec!["iptables IPv6 collection failed".into()],
            nft_runtime: None,
        };
        let candidate = set.capability_observations().pop().unwrap();
        assert_eq!(candidate.capabilities.ipv4, CapabilityState::Unknown);
        assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
    }

    #[test]
    fn same_text_in_global_and_family_limitations_keeps_global_blocker() {
        let detail = "IPv6 source permission denied".to_string();
        let set = BackendObservationSet {
            observations: vec![input(CapabilityState::Supported).backend.observation],
            complete: CapabilityState::Unknown,
            family_completeness: BTreeMap::from([(
                (BackendKind::Nftables, AddressFamily::Ipv4),
                CapabilityState::Supported,
            )]),
            family_limitations: BTreeMap::from([(
                (BackendKind::Nftables, AddressFamily::Ipv6),
                vec![detail.clone()],
            )]),
            limitations: vec![detail.clone()],
            nft_runtime: None,
        };
        let candidate = set.capability_observations().pop().unwrap();
        assert_eq!(candidate.observation.limitations, vec![detail]);
    }

    #[test]
    fn complete_observations_distinguish_supported_and_absent_hooks() {
        let set = BackendObservationSet {
            observations: vec![BackendObservation {
                backend: BackendKind::Iptables,
                mode: BackendMode::Unknown,
                identity: "iptables-save".into(),
                version: None,
                generation: 0,
                hooks: vec![HookObservation {
                    hook: Hook::Input,
                    priority: Some(0),
                    present: CapabilityState::Supported,
                }],
                resources: vec![ResourceObservation {
                    name: "INPUT".into(),
                    ownership: Ownership::Foreign,
                    path: PacketPath::Input,
                    family: AddressFamily::Ipv4,
                    hook: Some(Hook::Input),
                }],
                rules: Vec::new(),
                limitations: Vec::new(),
            }],
            complete: CapabilityState::Supported,
            family_completeness: BTreeMap::new(),
            family_limitations: BTreeMap::new(),
            limitations: Vec::new(),
            nft_runtime: None,
        };
        let capabilities = set.capability_observations().pop().unwrap().capabilities;
        assert_eq!(capabilities.input_hook, CapabilityState::Supported);
        assert_eq!(capabilities.forward_hook, CapabilityState::Unknown);
        assert_eq!(capabilities.hook_priorities, CapabilityState::Supported);
        assert_eq!(capabilities.docker_user, CapabilityState::Unknown);
        assert_eq!(capabilities.ownership_boundary, CapabilityState::Unknown);
    }

    #[test]
    fn docker_user_name_without_verified_owner_never_implies_usable_chain() {
        let mut candidate = input(CapabilityState::Supported).backend;
        candidate.observation.resources.push(ResourceObservation {
            name: "DOCKER-USER".into(),
            ownership: Ownership::Unknown,
            path: PacketPath::Forward,
            family: AddressFamily::Ipv4,
            hook: Some(Hook::Forward),
        });
        let set = BackendObservationSet {
            observations: vec![candidate.observation],
            complete: CapabilityState::Supported,
            family_completeness: BTreeMap::new(),
            family_limitations: BTreeMap::new(),
            limitations: Vec::new(),
            nft_runtime: None,
        };
        assert_eq!(
            set.capability_observations()[0].capabilities.docker_user,
            CapabilityState::Unknown
        );
    }

    #[test]
    fn unavailable_ipv6_observation_does_not_taint_ipv4_capability() {
        let mut set = BackendObservationSet {
            observations: vec![input(CapabilityState::Supported).backend.observation],
            complete: CapabilityState::Unknown,
            family_completeness: BTreeMap::from([
                (
                    (BackendKind::Nftables, AddressFamily::Ipv4),
                    CapabilityState::Supported,
                ),
                (
                    (BackendKind::Nftables, AddressFamily::Ipv6),
                    CapabilityState::Unknown,
                ),
            ]),
            family_limitations: BTreeMap::from([(
                (BackendKind::Nftables, AddressFamily::Ipv6),
                vec!["IPv6 source permission denied".into()],
            )]),
            limitations: Vec::new(),
            nft_runtime: input(CapabilityState::Supported).backend.nft_runtime,
        };
        set.observations[0]
            .resources
            .retain(|resource| resource.family == AddressFamily::Ipv4);
        let candidate = set.capability_observations().pop().unwrap();
        assert_eq!(candidate.capabilities.ipv4, CapabilityState::Supported);
        assert_eq!(candidate.capabilities.ipv6, CapabilityState::Unknown);
        assert!(candidate.observation.limitations.is_empty());
        assert!(
            candidate.family_limitations[&AddressFamily::Ipv6][0].contains("permission denied")
        );

        let mut fixture = input(CapabilityState::Supported);
        fixture.policy.zones.get_mut("lan").unwrap().subnets =
            vec!["192.0.2.0/24".parse().unwrap()];
        let mut candidate = candidate;
        candidate.capabilities.actions = CapabilityState::Supported;
        candidate.capabilities.interface_matching = CapabilityState::Supported;
        fixture.backend = candidate;
        assert_eq!(
            Planner::plan(&fixture).applicability,
            PlanApplicability::Applicable
        );
    }

    #[test]
    fn foreign_ownership_and_missing_priority_block() {
        let mut input = input(CapabilityState::Supported);
        input.backend.observation.hooks[0].priority = None;
        input
            .backend
            .observation
            .resources
            .push(ResourceObservation {
                name: "ufw-user-input".into(),
                ownership: Ownership::Ufw,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            });
        let result = Planner::plan(&input);
        let reasons = match result.applicability {
            PlanApplicability::Blocked { reasons } => reasons,
            PlanApplicability::Applicable => panic!("expected blocked plan"),
        };
        assert!(
            reasons
                .iter()
                .any(|reason| matches!(reason, BlockReason::MissingPriority { .. }))
        );
        assert!(reasons.iter().any(|reason| matches!(
            reason,
            BlockReason::Ownership {
                resource,
                owner: Ownership::Ufw
            } if resource == "ufw-user-input"
        )));
        assert!(
            result
                .ownership
                .iter()
                .any(|boundary| boundary.resource == "ufw-user-input"
                    && boundary.owner == Ownership::Ufw)
        );
    }

    #[test]
    fn host_rules_do_not_require_dnat_or_conntrack() {
        let mut input = input(CapabilityState::Supported);
        input.backend.capabilities.conntrack = CapabilityState::Unsupported;

        assert_eq!(
            Planner::plan(&input).applicability,
            PlanApplicability::Applicable
        );
    }

    #[test]
    fn default_action_without_rules_is_scoped_or_blocks_when_scope_is_unknown() {
        let mut input = input(CapabilityState::Supported);
        input.policy.rules.clear();
        let plan = Planner::plan(&input);
        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert_eq!(plan.operations.len(), 2);
        assert!(plan.operations.iter().all(|operation| matches!(
            operation,
            PlanOperation::SetManagedDefault {
                action: Action::Deny,
                managed_resource: Some(_),
                ..
            }
        )));
        let explanation = plan
            .explanations
            .iter()
            .find(|explanation| explanation.starts_with("managed INPUT default-deny exceptions:"))
            .expect("plan explicitly lists managed default-deny exceptions");
        assert!(explanation.contains("established/related"));
        assert!(explanation.contains("loopback ingress"));
        assert!(explanation.contains("ICMPv6 neighbor discovery/router advertisements"));

        input.backend.observation.resources.clear();
        let plan = Planner::plan(&input);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|unknown| unknown.contains("default action scope"))
        );
        assert!(plan.operations.is_empty());
    }

    #[test]
    fn native_nftables_docker_plan_requires_prerouting_but_not_docker_user() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.capabilities.docker_user = CapabilityState::Unsupported;
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        input.backend.observation.resources = vec![
            ResourceObservation {
                name: "manyfw-input-v4".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            },
            ResourceObservation {
                name: "manyfw-input-v6".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Input,
                family: AddressFamily::Ipv6,
                hook: Some(Hook::Input),
            },
            ResourceObservation {
                name: "manyfw-forward-v4".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Forward),
            },
            ResourceObservation {
                name: "manyfw-forward-v6".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv6,
                hook: Some(Hook::Forward),
            },
        ];

        let plan = Planner::plan(&input);
        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert_eq!(
            plan.preconditions.required_hooks,
            vec![Hook::Forward, Hook::Prerouting]
        );
        assert_eq!(plan.operations.len(), 3);
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Deny,
                ..
            }
        )));
        assert!(plan.operations.iter().all(|operation| {
            operation_scope(operation).is_none_or(|(path, _)| {
                path != PacketPath::Forward
                    || operation_managed_resource(operation)
                        .is_some_and(|name| name.starts_with("manyfw-forward-"))
            })
        }));
        assert!(plan.explanations.iter().any(|explanation| {
            explanation.contains("priority -300")
                && explanation.contains("established/related exception")
        }));
    }

    #[test]
    fn docker_nat_forward_allow_is_refused_with_drop_only_diagnostic() {
        let mut input = input(CapabilityState::Supported);
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Allow;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(plan.unknowns.iter().any(|detail| {
            detail.contains("FORWARD allows are unsupported")
                && detail.contains("published-Docker drop rules")
        }));
        assert!(!plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Allow,
                ..
            }
        )));
    }

    #[test]
    fn docker_forward_drop_retains_but_does_not_block_on_known_foreign_metadata_limits() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.limitations = vec![
            IPTABLES_OBSERVATION_METADATA_LIMITATION.into(),
            NFTABLES_OWNERSHIP_LIMITATION.into(),
        ];
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
        ]);

        let plan = Planner::plan(&input);

        assert_eq!(
            plan.applicability,
            PlanApplicability::Applicable,
            "unknowns: {:?}",
            plan.unknowns
        );
        assert!(
            input
                .backend
                .observation
                .limitations
                .iter()
                .all(|detail| plan.unknowns.contains(detail))
        );
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Deny,
                ..
            }
        )));
    }

    #[test]
    fn docker_forward_drop_preserves_only_known_host_route_limitations() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
        ]);
        let mut host = input.observation.host();
        host.routes.completeness = crate::host::Completeness::Partial;
        host.routes.outcome = crate::host::CollectionOutcome::Partial;
        host.routes.limitations = vec![
            crate::host::Limitation::CurrentNamespaceOnly,
            crate::host::Limitation::PolicyRoutingIncomplete,
            crate::host::Limitation::UnsupportedDimension,
        ];
        input.observation =
            crate::snapshot::ObservationSnapshot::compose(input.observation.docker(), host);

        let plan = Planner::plan(&input);

        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(
            plan.unknowns
                .contains(&FORWARD_DROP_HOST_ROUTES_LIMITATION.into())
        );
        assert!(plan.explanations.iter().any(|explanation| {
            explanation.contains("does not infer packet reachability from incomplete host routes")
        }));

        let mut unclassified = input.clone();
        let mut host = unclassified.observation.host();
        host.routes
            .limitations
            .push(crate::host::Limitation::MalformedSource);
        unclassified.observation =
            crate::snapshot::ObservationSnapshot::compose(unclassified.observation.docker(), host);
        let blocked = Planner::plan(&unclassified);
        assert!(matches!(
            blocked.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            blocked
                .unknowns
                .iter()
                .any(|detail| detail == "host routes coverage is incomplete")
        );

        fn mark_partial<T>(observation: &mut crate::host::DimensionObservation<T>) {
            observation.completeness = crate::host::Completeness::Partial;
            observation.outcome = crate::host::CollectionOutcome::Partial;
            observation.limitations = vec![crate::host::Limitation::MalformedSource];
        }
        for dimension in ["interfaces", "addresses", "listeners"] {
            let mut incomplete_host = input.clone();
            let mut host = incomplete_host.observation.host();
            match dimension {
                "interfaces" => mark_partial(&mut host.interfaces),
                "addresses" => mark_partial(&mut host.addresses),
                "listeners" => mark_partial(&mut host.listeners),
                _ => unreachable!(),
            }
            incomplete_host.observation = crate::snapshot::ObservationSnapshot::compose(
                incomplete_host.observation.docker(),
                host,
            );
            assert!(matches!(
                Planner::plan(&incomplete_host).applicability,
                PlanApplicability::Blocked { .. }
            ));
        }
    }

    #[test]
    fn docker_forward_drop_remains_blocked_by_malformed_backend_observation() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.limitations =
            vec!["nftables ruleset response was malformed".into()];
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
        ]);

        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| detail == "nftables ruleset response was malformed")
        );
    }

    #[test]
    fn docker_forward_drop_remains_blocked_by_unclassified_observation_limitations() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.limitations =
            vec!["unclassified nftables observation limitation".into()];
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
        ]);

        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| { detail == "unclassified nftables observation limitation" })
        );
    }

    #[test]
    fn docker_forward_drop_reports_but_does_not_block_on_an_unanalyzable_foreign_rule() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
        ]);
        let mut foreign = observed_drop_rule(AddressFamily::Ipv4, -200);
        foreign.chain = "foreign-forward".into();
        foreign.hook = Hook::Forward;
        foreign.analyzable = false;
        foreign.verdict = ObservedRuleVerdict::Unknown;
        foreign.destination_subnets.clear();
        foreign.destination_ports.clear();
        foreign.protocol = None;
        input.backend.observation.rules.push(foreign);

        let plan = Planner::plan(&input);

        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(plan.explanations.iter().any(|detail| {
            detail.contains("block rule r1 may overlap")
                && detail.contains("foreign-forward")
                && detail.contains("cannot be fully analyzed")
        }));
    }

    #[test]
    fn docker_forward_drop_is_blocked_by_an_unknown_hook() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Unknown,
                priority: None,
                present: CapabilityState::Unknown,
            },
        ]);

        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| detail == "backend hook semantics are unknown")
        );
    }

    #[test]
    fn docker_forward_drop_plan_refreshes_ip_without_changing_stable_identity() {
        let mut original = input(CapabilityState::Supported);
        original.policy.rules[0].destination = Selector::Docker("web".into());
        original.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut original, docker::PublicationMechanism::Nat);
        let original_plan = Planner::plan(&original);

        let mut refreshed = original.clone();
        let mut docker_snapshot = refreshed.observation.docker();
        docker_snapshot.containers[0].observed_endpoints[0].container_addresses[0].address =
            "172.18.0.99".parse().unwrap();
        refreshed.observation =
            snapshot::ObservationSnapshot::compose(docker_snapshot, refreshed.observation.host());
        let refreshed_plan = Planner::plan(&refreshed);

        let planned_destination = |plan: &DiagnosticPlan| {
            plan.operations
                .iter()
                .find_map(|operation| match operation {
                    PlanOperation::EnsureRule {
                        destination: Selector::Docker(identity),
                        container_targets,
                        path: PacketPath::Forward,
                        ..
                    } => Some((identity.clone(), container_targets[0].address)),
                    _ => None,
                })
        };
        assert_eq!(
            planned_destination(&original_plan),
            Some(("web".into(), "172.18.0.20".parse().unwrap()))
        );
        assert_eq!(
            planned_destination(&refreshed_plan),
            Some(("web".into(), "172.18.0.99".parse().unwrap()))
        );
        assert_ne!(
            original_plan.preconditions.input_fingerprint,
            refreshed_plan.preconditions.input_fingerprint,
            "an observed container address change invalidates the reviewed plan"
        );
    }

    #[test]
    fn docker_forward_drop_can_create_the_first_owned_forward_chain() {
        let mut input = input(CapabilityState::Supported);
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        input.backend.observation.resources.retain(|resource| {
            !(resource.path == PacketPath::Forward && resource.ownership == Ownership::Manyfw)
        });
        input
            .backend
            .observation
            .resources
            .push(ResourceObservation {
                name: "foreign/forward".into(),
                ownership: Ownership::Unknown,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Forward),
            });

        let plan = Planner::plan(&input);

        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(plan.ownership.iter().any(|boundary| {
            boundary.resource == "manyfw-forward-v4" && boundary.owner == Ownership::Manyfw
        }));
        assert!(plan.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Deny,
                managed_resource: Some(name),
                ..
            } if name == "manyfw-forward-v4"
        )));
        assert!(
            crate::transaction::TransactionPlan::from_diagnostic_plan(
                &plan,
                "mfw-test-forward-plan".into(),
                "nft:inet:input".into(),
                "test-fingerprint".into(),
                60,
            )
            .is_ok(),
            "an applicable plan must bind its operation to the owned resource"
        );
    }

    #[test]
    fn docker_forward_drop_without_an_owned_input_scope_is_blocked_before_conversion() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        input
            .backend
            .observation
            .resources
            .retain(|resource| resource.path == PacketPath::Forward);

        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") }),
            "unknowns: {:?}",
            plan.unknowns
        );
        assert!(
            crate::transaction::TransactionPlan::from_diagnostic_plan(
                &plan,
                "mfw-test-forward-plan".into(),
                "nft:inet:input".into(),
                "test-fingerprint".into(),
                60,
            )
            .is_err(),
            "a plan without an owner-bound INPUT default must not reach transaction conversion"
        );

        let mut partial_input = self::input(CapabilityState::Supported);
        partial_input.policy.default_action = Action::Allow;
        partial_input.policy.rules[0].destination = Selector::Docker("web".into());
        partial_input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut partial_input, docker::PublicationMechanism::Nat);
        partial_input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        partial_input
            .backend
            .observation
            .resources
            .retain(|resource| {
                resource.path == PacketPath::Forward
                    || (resource.path == PacketPath::Input
                        && resource.family == AddressFamily::Ipv4)
            });

        let partial_plan = Planner::plan(&partial_input);

        assert!(matches!(
            partial_plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            partial_plan
                .unknowns
                .iter()
                .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv6") })
        );
        assert!(
            crate::transaction::TransactionPlan::from_diagnostic_plan(
                &partial_plan,
                "mfw-test-forward-plan".into(),
                "nft:inet:input".into(),
                "test-fingerprint".into(),
                60,
            )
            .is_err(),
            "partial-family INPUT ownership must block before transaction conversion"
        );

        let mut conflicting_input = self::input(CapabilityState::Supported);
        conflicting_input.policy.default_action = Action::Allow;
        conflicting_input.policy.rules[0].destination = Selector::Docker("web".into());
        conflicting_input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut conflicting_input, docker::PublicationMechanism::Nat);
        conflicting_input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        let mut duplicate = conflicting_input
            .backend
            .observation
            .resources
            .iter()
            .find(|resource| {
                resource.path == PacketPath::Input && resource.family == AddressFamily::Ipv4
            })
            .expect("IPv4 INPUT resource")
            .clone();
        duplicate.ownership = Ownership::Unknown;
        conflicting_input
            .backend
            .observation
            .resources
            .push(duplicate);

        let conflicting_plan = Planner::plan(&conflicting_input);

        assert!(matches!(
            conflicting_plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            conflicting_plan
                .unknowns
                .iter()
                .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
        );
    }

    #[test]
    fn docker_forward_drop_accepts_one_shared_owned_input_chain_across_families() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        for resource in &mut input.backend.observation.resources {
            if resource.path == PacketPath::Input {
                resource.name = "manyfw/input".into();
            }
        }

        let plan = Planner::plan(&input);

        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        let input_defaults = plan
            .operations
            .iter()
            .filter_map(|operation| match operation {
                PlanOperation::SetManagedDefault {
                    action: Action::Allow,
                    path: PacketPath::Input,
                    family,
                    managed_resource: Some(resource),
                } => Some((*family, resource.as_str())),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            input_defaults,
            BTreeSet::from([
                (AddressFamily::Ipv4, "manyfw/input"),
                (AddressFamily::Ipv6, "manyfw/input"),
            ])
        );

        let mut ambiguous = input;
        ambiguous
            .backend
            .observation
            .resources
            .push(ResourceObservation {
                name: "manyfw/input".into(),
                ownership: Ownership::Unknown,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            });
        let ambiguous_plan = Planner::plan(&ambiguous);
        assert!(matches!(
            ambiguous_plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            ambiguous_plan
                .unknowns
                .iter()
                .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
        );
    }

    #[test]
    fn docker_forward_drop_rejects_ambiguous_input_ownership_within_a_family() {
        let mut input = input(CapabilityState::Supported);
        input.policy.default_action = Action::Allow;
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(-300),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        input
            .backend
            .observation
            .resources
            .push(ResourceObservation {
                name: "manyfw-input-v4".into(),
                ownership: Ownership::Unknown,
                path: PacketPath::Input,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Input),
            });

        let plan = Planner::plan(&input);

        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { .. }
        ));
        assert!(
            plan.unknowns
                .iter()
                .any(|detail| { detail.contains("owner-bound INPUT Allow scope for Ipv4") })
        );
    }

    #[test]
    fn unknown_docker_firewall_mode_is_reported_without_blocking_on_mode_alone() {
        let input = planner_golden_input("docker-unknown-firewall-mode");
        let plan = Planner::plan(&input);
        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(plan.explanations.iter().any(|explanation| {
            explanation.contains("Docker firewall mode is unknown")
                && explanation.contains("DOCKER-USER availability are not inferred")
        }));
    }

    #[test]
    fn planner_explains_each_distinct_docker_publication_path() {
        let mut input = planner_golden_input("docker-native-nftables");
        let mut docker = input.observation.docker();
        docker.containers[0]
            .observed_endpoints
            .push(planner_endpoint(
                docker::IpFamily::Ipv4,
                docker::PublicationMechanism::UserlandProxy,
                "192.0.2.20",
                18081,
                8081,
                "172.18.0.20",
            ));
        input.observation =
            snapshot::ObservationSnapshot::compose(docker, input.observation.host());

        let plan = Planner::plan(&input);
        assert!(plan.explanations.iter().any(|line| {
            line.contains("Docker destination web")
                && line.contains("published NAT path is DNAT then FORWARD")
        }));
        assert!(plan.explanations.iter().any(|line| {
            line.contains("Docker destination web")
                && line.contains("userland-proxy traffic traverses INPUT")
        }));
    }

    #[test]
    fn docker_plan_without_prerouting_is_blocked_without_fallback() {
        let mut input = input(CapabilityState::Supported);
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        input
            .backend
            .observation
            .hooks
            .retain(|hook| hook.hook != Hook::Prerouting);

        let plan = Planner::plan(&input);
        assert!(matches!(
            plan.applicability,
            PlanApplicability::Blocked { ref reasons }
                if reasons.iter().any(|reason| matches!(
                    reason,
                    BlockReason::MissingHook { hook: Hook::Prerouting }
                ))
        ));
        assert!(
            !plan
                .explanations
                .iter()
                .any(|line| { line.contains("independent ManyFW-owned insertion point") })
        );
    }

    #[test]
    fn docker_forward_drop_accepts_verified_nat_on_custom_bridge_networks() {
        let mut input = input(CapabilityState::Supported);
        input.policy.rules[0].destination = Selector::Docker("web".into());
        input.policy.rules[0].action = Action::Deny;
        attach_docker_endpoint(&mut input, docker::PublicationMechanism::Nat);
        let mut docker_observation = input.observation.docker();
        docker_observation.containers[0].observed_endpoints[0].network_mode =
            docker::NetworkMode::Custom("issue51-test-bridge".into());
        input.observation = crate::snapshot::ObservationSnapshot::compose(
            docker_observation,
            input.observation.host(),
        );
        input.backend.observation.backend = BackendKind::Iptables;
        input.backend.observation.mode = BackendMode::IptablesDocker;
        input.backend.capabilities.backend = BackendKind::Iptables;
        input.backend.capabilities.mode = BackendMode::IptablesDocker;
        input.backend.observation.hooks.extend([
            HookObservation {
                hook: Hook::Forward,
                priority: Some(0),
                present: CapabilityState::Supported,
            },
            HookObservation {
                hook: Hook::Prerouting,
                priority: Some(-100),
                present: CapabilityState::Supported,
            },
        ]);
        input.backend.observation.resources.extend([
            ResourceObservation {
                name: "manyfw-forward-v4".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Forward),
            },
            ResourceObservation {
                name: "manyfw-forward-v6".into(),
                ownership: Ownership::Manyfw,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv6,
                hook: Some(Hook::Forward),
            },
            ResourceObservation {
                name: "DOCKER-USER".into(),
                ownership: Ownership::Docker,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv4,
                hook: Some(Hook::Forward),
            },
            ResourceObservation {
                name: "DOCKER-USER".into(),
                ownership: Ownership::Docker,
                path: PacketPath::Forward,
                family: AddressFamily::Ipv6,
                hook: Some(Hook::Forward),
            },
        ]);

        let plan = Planner::plan(&input);
        assert_eq!(plan.applicability, PlanApplicability::Applicable);
        assert!(plan.ownership.iter().any(|boundary| {
            boundary.resource == "DOCKER-USER" && boundary.owner == Ownership::Docker
        }));
        assert!(
            plan.operations
                .iter()
                .any(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        );
    }

    #[test]
    fn planner_scenarios_match_versioned_golden_artifacts() {
        for name in [
            "host-only",
            "nft-runtime-missing-nf-tables",
            "nft-runtime-missing-binary",
            "nft-runtime-old",
            "docker-iptables",
            "docker-iptables-without-docker-user",
            "docker-native-nftables",
            "docker-unknown-firewall-mode",
            "docker-userland-proxy",
            "mixed-managers",
            "conflicting-hook-priorities",
            "unknown-capability",
            "foreign-drop-v4-before",
            "foreign-drop-v4-after",
            "foreign-drop-v6",
            "foreign-drop-possible",
            "foreign-drop-redundant",
        ] {
            let input = planner_golden_input(name);
            let plan = Planner::plan(&input);
            match name {
                "host-only"
                | "docker-iptables"
                | "docker-iptables-without-docker-user"
                | "docker-native-nftables"
                | "docker-unknown-firewall-mode"
                | "docker-userland-proxy"
                | "foreign-drop-redundant" => {
                    assert_eq!(plan.applicability, PlanApplicability::Applicable);
                }
                "mixed-managers"
                | "conflicting-hook-priorities"
                | "unknown-capability"
                | "nft-runtime-missing-nf-tables"
                | "nft-runtime-missing-binary"
                | "nft-runtime-old" => {
                    assert!(matches!(
                        plan.applicability,
                        PlanApplicability::Blocked { .. }
                    ));
                }
                "foreign-drop-v4-before"
                | "foreign-drop-v4-after"
                | "foreign-drop-v6"
                | "foreign-drop-possible" => {
                    assert!(matches!(
                        plan.applicability,
                        PlanApplicability::Blocked { .. }
                    ));
                }
                _ => unreachable!("scenario list is exhaustive"),
            }
            if name == "docker-native-nftables" {
                assert!(plan.operations.iter().any(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Forward,
                        family: AddressFamily::Ipv4,
                        requires_dnat_original_destination: false,
                        requires_conntrack: true,
                        host_port: Some(18080),
                        host_address,
                        container_port: Some(8080),
                        publication: Some(docker::PublicationMechanism::Nat),
                        container_targets,
                        ..
                    } if host_address.as_ref().is_some_and(|address| address.to_string() == "192.0.2.20")
                        && container_targets.iter().any(|target| target.address.to_string() == "172.18.0.20")
                        && container_targets.iter().all(|target| target.address.is_ipv4())
                )));
            }
            if name == "host-only" {
                assert!(plan.operations.iter().any(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        source_interfaces,
                        ..
                    } if source_interfaces == &[InterfaceSelector::Exact("eth0".into())]
                )));
            }
            if name == "docker-userland-proxy" {
                assert!(plan.operations.iter().any(|operation| matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        path: PacketPath::Input,
                        family: AddressFamily::Ipv4,
                        requires_dnat_original_destination: false,
                        requires_conntrack: false,
                        host_port: Some(18080),
                        host_address,
                        container_port: Some(8080),
                        publication: Some(docker::PublicationMechanism::UserlandProxy),
                        ..
                    } if host_address.as_ref().is_some_and(|address| address.to_string() == "192.0.2.20")
                )));
            }
            if name == "docker-iptables" {
                assert!(plan.explanations.iter().any(|line| {
                    line.contains("iptables")
                        && line.contains("DNAT then FORWARD")
                        && line.contains("DOCKER-USER")
                }));
            } else if name == "docker-native-nftables" {
                assert!(plan.explanations.iter().any(|line| {
                    line.contains("native nftables")
                        && line.contains("DNAT then FORWARD")
                        && line.contains("DOCKER-USER is absent")
                }));
            } else if name == "docker-unknown-firewall-mode" {
                assert!(plan.explanations.iter().any(|line| {
                    line.contains("Docker firewall mode is unknown")
                        && line.contains("DOCKER-USER availability are not inferred")
                }));
            }
            let actual = serde_json::to_string_pretty(&plan).unwrap() + "\n";
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/planner")
                .join(format!("{name}.json"));
            if std::env::var_os("UPDATE_PLANNER_GOLDENS").is_some() {
                std::fs::write(path, &actual).expect("write planner golden");
                continue;
            }
            let expected = match name {
                "host-only" => include_str!("../tests/golden/planner/host-only.json"),
                "nft-runtime-missing-nf-tables" => {
                    include_str!("../tests/golden/planner/nft-runtime-missing-nf-tables.json")
                }
                "nft-runtime-missing-binary" => {
                    include_str!("../tests/golden/planner/nft-runtime-missing-binary.json")
                }
                "nft-runtime-old" => include_str!("../tests/golden/planner/nft-runtime-old.json"),
                "docker-iptables" => {
                    include_str!("../tests/golden/planner/docker-iptables.json")
                }
                "docker-iptables-without-docker-user" => {
                    include_str!("../tests/golden/planner/docker-iptables-without-docker-user.json")
                }
                "docker-native-nftables" => {
                    include_str!("../tests/golden/planner/docker-native-nftables.json")
                }
                "docker-unknown-firewall-mode" => {
                    include_str!("../tests/golden/planner/docker-unknown-firewall-mode.json")
                }
                "docker-userland-proxy" => {
                    include_str!("../tests/golden/planner/docker-userland-proxy.json")
                }
                "mixed-managers" => {
                    include_str!("../tests/golden/planner/mixed-managers.json")
                }
                "conflicting-hook-priorities" => {
                    include_str!("../tests/golden/planner/conflicting-hook-priorities.json")
                }
                "unknown-capability" => {
                    include_str!("../tests/golden/planner/unknown-capability.json")
                }
                "foreign-drop-v4-before" => {
                    include_str!("../tests/golden/planner/foreign-drop-v4-before.json")
                }
                "foreign-drop-v4-after" => {
                    include_str!("../tests/golden/planner/foreign-drop-v4-after.json")
                }
                "foreign-drop-v6" => {
                    include_str!("../tests/golden/planner/foreign-drop-v6.json")
                }
                "foreign-drop-possible" => {
                    include_str!("../tests/golden/planner/foreign-drop-possible.json")
                }
                "foreign-drop-redundant" => {
                    include_str!("../tests/golden/planner/foreign-drop-redundant.json")
                }
                _ => unreachable!("scenario list is exhaustive"),
            };
            assert_eq!(actual, expected, "planner golden changed: {name}");
        }
    }

    #[test]
    fn plan_is_read_only_with_respect_to_input_fixture() {
        let input = input(CapabilityState::Supported);
        let before = input.clone();
        let _ = Planner::plan(&input);
        assert_eq!(input, before);
    }
}
