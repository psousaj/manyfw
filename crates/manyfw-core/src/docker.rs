//! Read-only, Docker-independent discovery DTOs and collection boundary.
//!
//! This module deliberately models the small allowlist of Docker facts that
//! ManyFW needs. It does not contain a Docker client and never exposes a raw
//! daemon response.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDiscoveryResult {
    pub collected_at: CollectionInterval,
    pub outcome: CollectionOutcome,
    pub completeness: Completeness,
    #[serde(default)]
    pub firewall_mode: DockerFirewallMode,
    pub containers: Vec<ContainerObservation>,
    pub diagnostics: Vec<DiscoveryDiagnostic>,
    pub provenance: Provenance,
    pub limitations: Vec<Limitation>,
    /// Docker networks and the host bridge interface of each, from network
    /// inspection (#65 stage 2). `None` when the transport does not observe
    /// networks; omitted from JSON then, so older snapshots are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub networks: Option<NetworkDiscovery>,
}

/// Docker's networks as observed, with their bridge resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDiscovery {
    pub outcome: CollectionOutcome,
    pub networks: Vec<NetworkObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkObservation {
    /// The network name (sanitized).
    pub name: String,
    /// Docker's network ID (sanitized), as inspection reports it: a network
    /// deleted and recreated under the same name, subnet, and bridge name
    /// has another one (#65 stage-5 audit). Older snapshots omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub driver: String,
    pub bridge: NetworkBridge,
    /// The network's IPAM subnets and gateways (#65 stage-2 audit): a
    /// bridge-driver network's gateway is an address of its bridge, which
    /// correlates the bridge link with this network. Older snapshots omit
    /// them, and then no bridge can be correlated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnets: Vec<ipnet::IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<IpAddr>,
}

/// The host interface a network's containers reach the host through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkBridge {
    /// A Linux bridge (driver `bridge`): `com.docker.network.bridge.name`,
    /// else `docker0` for the default `bridge` network, else
    /// `br-<first 12 characters of the network id>`.
    Interface(String),
    /// A driver whose containers have no host bridge on this host: `host`,
    /// `null`, `none`, `overlay` (its egress uses `docker_gwbridge`, itself a
    /// bridge network), `macvlan`, and `ipvlan`.
    NotApplicable,
    /// The bridge cannot be resolved (an unknown driver, a malformed id or
    /// name); a forward default must not be planned.
    Unresolved(String),
}

/// One network as a transport reports it, before resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRecord {
    pub name: String,
    pub id: String,
    pub driver: String,
    /// The `com.docker.network.bridge.name` option, when set.
    pub bridge_name_option: Option<String>,
    /// The IPAM configuration entries: (subnet, gateway), as reported.
    pub ipam: Vec<(Option<String>, Option<String>)>,
}

/// A Linux interface name ManyFW can match exactly.
pub fn valid_bridge_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Resolves the host bridge of one network (see [`NetworkBridge`]).
pub fn resolve_network(record: &NetworkRecord) -> NetworkObservation {
    let driver = record.driver.trim().to_ascii_lowercase();
    let bridge = match driver.as_str() {
        "bridge" => {
            let candidate = match record.bridge_name_option.as_deref() {
                Some(name) => Some(name.to_owned()),
                None if record.name == "bridge" => Some("docker0".to_owned()),
                None => {
                    let id = record.id.as_bytes();
                    (id.len() >= 12 && id[..12].iter().all(u8::is_ascii_hexdigit))
                        .then(|| format!("br-{}", &record.id[..12]))
                }
            };
            match candidate {
                Some(name) if valid_bridge_name(&name) => NetworkBridge::Interface(name),
                _ => NetworkBridge::Unresolved(
                    "its bridge interface name is missing or invalid".into(),
                ),
            }
        }
        "host" | "null" | "none" | "overlay" | "macvlan" | "ipvlan" => NetworkBridge::NotApplicable,
        _ => NetworkBridge::Unresolved(format!(
            "driver {:?} has no known host bridge",
            sanitize_token(&driver)
        )),
    };
    let mut subnets = Vec::new();
    let mut gateways = Vec::new();
    let mut malformed = false;
    for (subnet, gateway) in &record.ipam {
        if let Some(subnet) = subnet {
            match subnet.trim().parse::<ipnet::IpNet>() {
                Ok(network) => subnets.push(network),
                Err(_) => malformed = true,
            }
        }
        if let Some(gateway) = gateway {
            match gateway.trim().parse::<IpAddr>() {
                Ok(address) => gateways.push(address),
                Err(_) => malformed = true,
            }
        }
    }
    let bridge = match bridge {
        NetworkBridge::Interface(_) if malformed => NetworkBridge::Unresolved(
            "its IPAM configuration is malformed, so its bridge cannot be correlated".into(),
        ),
        bridge => bridge,
    };
    subnets.sort();
    subnets.dedup();
    gateways.sort();
    gateways.dedup();
    NetworkObservation {
        name: sanitize_token(&record.name),
        id: (!record.id.is_empty()).then(|| sanitize_token(&record.id)),
        driver: sanitize_token(&driver),
        bridge,
        subnets,
        gateways,
    }
}

impl NetworkDiscovery {
    /// The bridge interface of the network a container address names, when
    /// the observation is complete and resolves it.
    pub fn bridge_of(&self, network: &str) -> Option<String> {
        if self.outcome != CollectionOutcome::Complete {
            return None;
        }
        let name = sanitize_token(network);
        let mut matching = self
            .networks
            .iter()
            .filter(|observed| observed.name == name);
        match (matching.next(), matching.next()) {
            (
                Some(NetworkObservation {
                    bridge: NetworkBridge::Interface(bridge),
                    ..
                }),
                None,
            ) => Some(bridge.clone()),
            _ => None,
        }
    }

    /// Every resolved bridge, sorted; `Err` names the first network whose
    /// bridge cannot be resolved, or an incomplete observation.
    pub fn bridges(&self) -> Result<Vec<String>, String> {
        if self.outcome != CollectionOutcome::Complete {
            return Err(format!(
                "the Docker network observation is {:?}",
                self.outcome
            ));
        }
        let mut bridges = Vec::new();
        for network in &self.networks {
            match &network.bridge {
                NetworkBridge::Interface(name) => bridges.push(name.clone()),
                NetworkBridge::NotApplicable => {}
                NetworkBridge::Unresolved(reason) => {
                    return Err(format!(
                        "the bridge of Docker network {} cannot be resolved: {reason}",
                        network.name
                    ));
                }
            }
        }
        bridges.sort();
        bridges.dedup();
        Ok(bridges)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerFirewallMode {
    Iptables,
    NativeNftables,
    #[default]
    Unknown,
}

pub(crate) fn firewall_path_explanation(
    mode: DockerFirewallMode,
    mechanism: &PublicationMechanism,
    docker_user_status: &str,
) -> String {
    match (mode, mechanism) {
        (DockerFirewallMode::Iptables, PublicationMechanism::Nat) => format!(
            "Docker firewall mode is iptables; the published NAT path is DNAT then FORWARD; DOCKER-USER is {docker_user_status}"
        ),
        (DockerFirewallMode::NativeNftables, PublicationMechanism::Nat) => {
            "Docker firewall mode is native nftables; the published NAT path is DNAT then FORWARD; DOCKER-USER is absent in native nftables mode".into()
        }
        (DockerFirewallMode::Unknown, PublicationMechanism::Nat) => {
            "Docker firewall mode is unknown; the published NAT path and DOCKER-USER availability are not inferred".into()
        }
        (DockerFirewallMode::Iptables, PublicationMechanism::UserlandProxy) => format!(
            "Docker firewall mode is iptables; published userland-proxy traffic traverses INPUT, not DNAT/FORWARD; DOCKER-USER is {docker_user_status} but is not on this proxy path"
        ),
        (DockerFirewallMode::NativeNftables, PublicationMechanism::UserlandProxy) => {
            "Docker firewall mode is native nftables; published userland-proxy traffic traverses INPUT, not DNAT/FORWARD; DOCKER-USER is absent in native nftables mode".into()
        }
        (DockerFirewallMode::Unknown, PublicationMechanism::UserlandProxy) => {
            "Docker firewall mode is unknown; observed userland-proxy traffic traverses INPUT; DOCKER-USER availability is not inferred".into()
        }
        (_, PublicationMechanism::Direct | PublicationMechanism::Unknown(_)) => {
            "Docker firewall path is unknown for this publication mechanism".into()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInterval {
    pub started_at: u64,
    pub finished_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollectionOutcome {
    Complete,
    Partial,
    Unavailable,
    PermissionDenied,
    Malformed,
    Interrupted,
    TemporalInconsistency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Completeness {
    Complete,
    Partial,
    Unknown,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub operation: String,
}

/// The prefix of the reason an endpoint's publication mechanism stays
/// `Unknown` with when its DNAT could not be verified in the live rules. A
/// block reason shows it in place of the container's network mode.
pub const UNVERIFIED_DNAT_PREFIX: &str = "dnat unverified: ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Limitation {
    SocketUnavailable,
    PermissionDenied,
    InspectionFailed,
    MalformedContainer,
    CollectionInterrupted,
    TemporalInconsistency,
    UnknownPublicationMechanism,
    HostNetworkRequiresHostDiscovery,
    IdentityUnresolved,
    /// The transport lists no Docker networks, so no bridge or subnet can be
    /// resolved: never a `Complete` discovery (a transport that does not
    /// observe networks is a defect, not a quiet absence).
    NetworksNotObserved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDiagnostic {
    pub code: DiagnosticCode,
    pub message: String,
    pub instance_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticCode {
    DuplicateLogicalIdentity,
    IdentityConflict,
    IdentityUnresolved,
    MalformedContainer,
    InspectionFailed,
    TemporalInconsistency,
    CollectionError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerObservation {
    pub logical_identity: Option<LogicalIdentity>,
    pub instance: ContainerInstance,
    pub lifecycle: LifecycleState,
    pub operational_status: OperationalStatus,
    pub network_mode: NetworkMode,
    pub configured_publications: Vec<ConfiguredPublication>,
    pub observed_endpoints: Vec<ObservedPublishedEndpoint>,
    /// Every network attachment of the container (network name and
    /// address), published or not (#65 stage 5: a `docker:` source is
    /// matched by these addresses). Older snapshots omit it, and so does a
    /// container without one, so their JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<ContainerAddress>,
    /// Docker's names of the container (without the leading `/`), sorted:
    /// `--network container:<name>` may name a container by it (#65 stage-5
    /// re-audit). Never a service label or a replica key. Older snapshots
    /// omit it, and then a name target cannot be resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// The identity of the container's network namespace: the device and
    /// inode of `/proc/<State.Pid>/ns/net`, read as root in the initial pid
    /// namespace by the Docker adapter for a running or paused container
    /// (#65 stage-5 round-6 audit). Containers with the same identity share a
    /// namespace, whatever their `HostConfig` says: Docker joins a
    /// `container:` target through the target's process, so a sharer outlives
    /// the target's stopping, renaming, or removal in the same namespace.
    /// `None` when it was not collected (an older snapshot, a container with
    /// no namespace of its own); then only the network mode is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns: Option<NetnsIdentity>,
    /// Why the namespace of a running or paused container could not be
    /// identified (no pid, `/proc` unreadable, the process is not the
    /// container's, a changed start time): an evidence gap for every
    /// consumer that needs exact namespace sharing (`docker:` sources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_gap: Option<String>,
}

/// The identity of a network namespace: the device and inode of its nsfs
/// file (`stat` of `/proc/<pid>/ns/net`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetnsIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationalStatus {
    Running,
    Restarting,
    Paused,
    Stopped,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalIdentity {
    pub value: String,
    pub source: IdentitySource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentitySource {
    ManyfwLabel,
    ComposeLabels,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInstance {
    pub id: String,
    pub replica_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecycleState {
    Running,
    Restarting,
    Paused,
    Exited,
    Created,
    Dead,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    Bridge,
    Host,
    None,
    Container(String),
    Custom(String),
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredPublication {
    pub container_port: u16,
    pub protocol: TransportProtocol,
    #[serde(default)]
    pub host_bindings: Vec<ConfiguredHostBinding>,
    pub network_mode: NetworkMode,
    pub provenance: FieldProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredHostBinding {
    pub address: ConfiguredHostAddress,
    pub port: ConfiguredHostPort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfiguredHostAddress {
    Unspecified,
    Address(IpAddr),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfiguredHostPort {
    Dynamic,
    Port(u16),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPublishedEndpoint {
    pub instance_id: String,
    pub host: HostBinding,
    pub container_port: u16,
    #[serde(default)]
    pub container_addresses: Vec<ContainerAddress>,
    pub protocol: TransportProtocol,
    pub family: IpFamily,
    pub network_mode: NetworkMode,
    pub mechanism: PublicationMechanism,
    pub provenance: FieldProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerAddress {
    pub network: String,
    pub address: IpAddr,
    pub provenance: FieldProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PublicationMechanism {
    Nat,
    UserlandProxy,
    Direct,
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBinding {
    pub address: Option<IpAddr>,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldProvenance {
    ContainerConfiguration,
    PortBinding,
    DockerInspection,
}

/// The allowlisted input returned by a transport. A transport adapter may
/// decode a daemon response into this type, but it must not pass the response
/// itself through this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRecord {
    pub id: String,
    pub labels: IdentityLabels,
    pub state: String,
    pub network_mode: String,
    pub configured_ports: Vec<ConfiguredPortRecord>,
    pub bindings: Vec<BindingRecord>,
    pub observed_at: u64,
    /// Every network attachment the inspection reports (#65 stage 5).
    pub network_addresses: Vec<ContainerAddressRecord>,
    /// The container's names as Docker reports them (inspection and listing),
    /// with or without the leading `/`.
    pub names: Vec<String>,
    /// The network namespace identity the adapter read, and why it could not
    /// (see [`ContainerObservation::netns`]).
    pub netns: Option<NetnsIdentity>,
    pub netns_gap: Option<String>,
}

/// Labels allowlisted by the Docker adapter before they cross the core boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityLabels {
    pub manyfw_service_id: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredPortRecord {
    pub container_port: u16,
    pub protocol: String,
    pub host_bindings: Vec<ConfiguredHostBindingRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredHostBindingRecord {
    pub host_address: Option<String>,
    pub host_port: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingRecord {
    pub host_address: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    pub container_addresses: Vec<ContainerAddressRecord>,
    pub protocol: String,
    pub mechanism: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerAddressRecord {
    pub network: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerList {
    pub collected_at: u64,
    pub containers: Vec<ContainerRecord>,
    pub inspection_failures: Vec<InspectionFailure>,
    pub inspected_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionFailure {
    pub instance_id: String,
    pub kind: InspectionFailureKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionFailureKind {
    Failed,
    Unavailable,
    PermissionDenied,
    Interrupted,
    Timeout,
    Malformed,
}

pub trait DockerTransport: Send + Sync {
    fn list_containers(&self) -> Result<ContainerList, TransportError>;

    fn firewall_mode(&self) -> DockerFirewallMode {
        DockerFirewallMode::Unknown
    }

    /// Docker's networks; `None` when this transport does not observe them.
    fn list_networks(&self) -> Option<Result<Vec<NetworkRecord>, TransportError>> {
        None
    }
}

pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

pub trait ErrorConverter: Send + Sync {
    fn convert(&self, error: TransportError) -> CollectionOutcome;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Unavailable,
    PermissionDenied,
    Interrupted,
    Timeout,
    Malformed(String),
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortSelectorError {
    Unresolved,
    Ambiguous(Vec<String>),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultErrorConverter;

impl ErrorConverter for DefaultErrorConverter {
    fn convert(&self, error: TransportError) -> CollectionOutcome {
        match error {
            TransportError::Unavailable => CollectionOutcome::Unavailable,
            TransportError::PermissionDenied => CollectionOutcome::PermissionDenied,
            TransportError::Interrupted => CollectionOutcome::Interrupted,
            TransportError::Malformed(_) => CollectionOutcome::Malformed,
            TransportError::Timeout | TransportError::Other(_) => CollectionOutcome::Partial,
        }
    }
}

pub struct DockerDiscovery {
    transport: Arc<dyn DockerTransport>,
    clock: Arc<dyn Clock>,
    errors: Arc<dyn ErrorConverter>,
}

impl DockerDiscovery {
    pub fn new<T, C>(transport: T, clock: C) -> Self
    where
        T: DockerTransport + 'static,
        C: Clock + 'static,
    {
        Self::with_error_converter(transport, clock, DefaultErrorConverter)
    }

    pub fn with_error_converter<T, C, E>(transport: T, clock: C, errors: E) -> Self
    where
        T: DockerTransport + 'static,
        C: Clock + 'static,
        E: ErrorConverter + 'static,
    {
        Self {
            transport: Arc::new(transport),
            clock: Arc::new(clock),
            errors: Arc::new(errors),
        }
    }

    pub fn collect(&self) -> DockerDiscoveryResult {
        let started_at = self.clock.now();
        let list = self.transport.list_containers();
        let firewall_mode = self.transport.firewall_mode();
        let networks = self.transport.list_networks().map(|listed| match listed {
            Ok(records) => {
                let mut networks = records.iter().map(resolve_network).collect::<Vec<_>>();
                networks.sort_by(|left, right| {
                    (&left.name, &left.driver).cmp(&(&right.name, &right.driver))
                });
                NetworkDiscovery {
                    outcome: CollectionOutcome::Complete,
                    networks,
                }
            }
            Err(error) => NetworkDiscovery {
                outcome: self.errors.convert(error),
                networks: Vec::new(),
            },
        });
        let finished_at = self.clock.now();
        let interval = CollectionInterval {
            started_at,
            finished_at,
        };
        let list = match list {
            Ok(list) => list,
            Err(error) => {
                let outcome = self.errors.convert(error);
                return DockerDiscoveryResult {
                    collected_at: interval,
                    completeness: if outcome == CollectionOutcome::Unavailable {
                        Completeness::Unavailable
                    } else {
                        Completeness::Unknown
                    },
                    firewall_mode,
                    outcome,
                    containers: Vec::new(),
                    diagnostics: vec![DiscoveryDiagnostic {
                        code: DiagnosticCode::CollectionError,
                        message: format!(
                            "Docker container listing failed: {}",
                            transport_error_message(&outcome)
                        ),
                        instance_id: None,
                    }],
                    provenance: provenance("list"),
                    limitations: vec![limitation_for(outcome)],
                    networks,
                };
            }
        };

        let mut diagnostics = Vec::new();
        let mut observations = Vec::new();
        let mut temporal = finished_at < started_at
            || list.collected_at < started_at
            || list.collected_at > finished_at
            || list
                .inspected_at
                .is_some_and(|at| at < started_at || at > finished_at || at < list.collected_at);
        let inspection_failures = list.inspection_failures;
        // A discovery whose transport lists no networks is never complete:
        // bridges, subnets and network IDs are what `docker:` sources, forward
        // rules and Docker destinations are planned from (a regression that
        // dropped the live engine's listing once left outcome Complete and
        // `networks` absent, and every plan refused with "not observed").
        if networks.is_none() {
            diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::CollectionError,
                message: "Docker's networks were not observed (the transport lists none)".into(),
                instance_id: None,
            });
        }
        for failure in inspection_failures {
            let (code, message) = match failure.kind {
                InspectionFailureKind::Failed => (
                    DiagnosticCode::InspectionFailed,
                    "Docker inspection failed for an allowlisted instance",
                ),
                InspectionFailureKind::Unavailable => (
                    DiagnosticCode::InspectionFailed,
                    "Docker Engine became unavailable during container inspection",
                ),
                InspectionFailureKind::PermissionDenied => (
                    DiagnosticCode::InspectionFailed,
                    "permission denied while inspecting a Docker container",
                ),
                InspectionFailureKind::Interrupted => (
                    DiagnosticCode::InspectionFailed,
                    "Docker container inspection was interrupted",
                ),
                InspectionFailureKind::Timeout => (
                    DiagnosticCode::InspectionFailed,
                    "Docker container inspection timed out",
                ),
                InspectionFailureKind::Malformed => (
                    DiagnosticCode::MalformedContainer,
                    "Docker returned malformed data for an allowlisted instance",
                ),
            };
            diagnostics.push(DiscoveryDiagnostic {
                code,
                message: message.into(),
                instance_id: Some(sanitize_token(&failure.instance_id)),
            });
        }
        for record in list.containers {
            if record.id.is_empty()
                || record.observed_at < started_at
                || record.observed_at > finished_at
            {
                temporal |= record.observed_at != 0
                    && (record.observed_at < started_at || record.observed_at > finished_at);
            }
            if let Some(observation) = project(record, &mut diagnostics) {
                observations.push(observation);
            }
        }
        observations.sort_by_key(observation_key);
        let mut instances = BTreeMap::new();
        for observation in &observations {
            if let Some(previous) = instances.insert(
                observation.instance.id.clone(),
                observation
                    .logical_identity
                    .as_ref()
                    .map(|identity| identity.value.clone()),
            ) {
                if previous
                    == observation
                        .logical_identity
                        .as_ref()
                        .map(|i| i.value.clone())
                {
                    diagnostics.push(DiscoveryDiagnostic {
                        code: DiagnosticCode::DuplicateLogicalIdentity,
                        message: "container instance was returned more than once".into(),
                        instance_id: Some(observation.instance.id.clone()),
                    });
                } else {
                    diagnostics.push(DiscoveryDiagnostic {
                        code: DiagnosticCode::IdentityConflict,
                        message: "one container instance resolved to conflicting identities".into(),
                        instance_id: Some(observation.instance.id.clone()),
                    });
                }
            }
        }
        if temporal {
            diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::TemporalInconsistency,
                message: "Docker observations span an inconsistent collection interval".into(),
                instance_id: None,
            });
        }
        diagnostics.sort_by(|left, right| {
            format!("{:?}{:?}{:?}", left.code, left.instance_id, left.message).cmp(&format!(
                "{:?}{:?}{:?}",
                right.code, right.instance_id, right.message
            ))
        });
        let outcome = if temporal {
            CollectionOutcome::TemporalInconsistency
        } else if diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MalformedContainer)
        {
            CollectionOutcome::Malformed
        } else if diagnostics.is_empty() {
            CollectionOutcome::Complete
        } else {
            CollectionOutcome::Partial
        };
        let mut limitations = Vec::new();
        if temporal {
            limitations.push(Limitation::TemporalInconsistency);
        }
        if diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MalformedContainer)
        {
            limitations.push(Limitation::MalformedContainer);
        }
        if diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::InspectionFailed)
        {
            limitations.push(Limitation::InspectionFailed);
        }
        if networks.is_none() {
            limitations.push(Limitation::NetworksNotObserved);
        }
        if observations.iter().any(|o| o.logical_identity.is_none()) {
            limitations.push(Limitation::IdentityUnresolved);
        }
        if observations
            .iter()
            .any(|o| o.network_mode == NetworkMode::Host)
        {
            limitations.push(Limitation::HostNetworkRequiresHostDiscovery);
        }
        DockerDiscoveryResult {
            collected_at: interval,
            outcome,
            firewall_mode,
            completeness: if outcome == CollectionOutcome::Complete {
                Completeness::Complete
            } else {
                Completeness::Partial
            },
            containers: observations,
            diagnostics,
            provenance: provenance("list-and-project"),
            limitations,
            networks,
        }
    }

    /// Resolve a short service selector only when the observed scope has one
    /// matching logical identity. Ambiguity never falls back to an instance.
    pub fn resolve_short_selector(
        result: &DockerDiscoveryResult,
        short: &str,
    ) -> Result<String, ShortSelectorError> {
        let mut matches = BTreeMap::new();
        for observation in &result.containers {
            if let Some(identity) = &observation.logical_identity {
                let matches_short = identity.value == format!("docker:{short}")
                    || identity.value.ends_with(&format!("/{short}"));
                if matches_short {
                    matches.insert(identity.value.clone(), ());
                }
            }
        }
        match matches.len() {
            0 => Err(ShortSelectorError::Unresolved),
            1 => matches
                .into_keys()
                .next()
                .ok_or(ShortSelectorError::Unresolved),
            _ => Err(ShortSelectorError::Ambiguous(matches.into_keys().collect())),
        }
    }
}

fn project(
    record: ContainerRecord,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
) -> Option<ContainerObservation> {
    if record.id.is_empty()
        || record.id.len() > 128
        || record
            .id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::MalformedContainer,
            message: "container record has an invalid instance identifier".into(),
            instance_id: None,
        });
        return None;
    }
    if record
        .configured_ports
        .iter()
        .any(|port| port.container_port == 0 || protocol(&port.protocol).is_none())
        || record
            .bindings
            .iter()
            .any(|binding| !binding_is_valid(binding))
    {
        diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::MalformedContainer,
            message: "container contains an invalid port or address record".into(),
            instance_id: Some(record.id.clone()),
        });
    }
    let (logical_identity, replica_key) = identity(&record.labels, diagnostics, &record.id);
    let lifecycle = lifecycle(&record.state);
    let network_mode = network_mode(&record.network_mode);
    let mut configured_publications = record
        .configured_ports
        .into_iter()
        .filter_map(|port| configured(port, &network_mode, diagnostics, &record.id))
        .collect::<Vec<_>>();
    configured_publications.sort_by_key(|publication| {
        (
            publication.container_port,
            protocol_key(publication.protocol),
            format!("{:?}", publication.host_bindings),
        )
    });
    configured_publications.dedup();
    let mut observed_endpoints = record
        .bindings
        .into_iter()
        .filter_map(|binding| endpoint(&record.id, binding, &network_mode, diagnostics))
        .collect::<Vec<_>>();
    observed_endpoints.sort_by_key(endpoint_key);
    observed_endpoints.dedup();
    let addresses = attachment_addresses(record.network_addresses, &record.id, diagnostics);
    Some(ContainerObservation {
        logical_identity,
        instance: ContainerInstance {
            id: record.id,
            replica_key,
        },
        lifecycle,
        operational_status: operational_status(lifecycle),
        network_mode,
        configured_publications,
        observed_endpoints,
        addresses,
        names: container_names(&record.names),
        netns: record.netns,
        netns_gap: record.netns_gap.clone(),
    })
}

/// Docker's container names: the leading `/` removed, only names the adapter
/// can match exactly kept, sorted and deduplicated.
fn container_names(names: &[String]) -> Vec<String> {
    let mut names = names
        .iter()
        .map(|name| name.trim_start_matches('/'))
        .filter(|name| !name.contains('/') && valid_component(name))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names
}

/// A container's network attachments, sorted; an unparsable address is a
/// malformed container, as for a published endpoint's.
fn attachment_addresses(
    records: Vec<ContainerAddressRecord>,
    instance_id: &str,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
) -> Vec<ContainerAddress> {
    let mut addresses = Vec::new();
    for record in records {
        match record.address.parse::<IpAddr>() {
            Ok(address) => addresses.push(ContainerAddress {
                network: record.network,
                address,
                provenance: FieldProvenance::DockerInspection,
            }),
            Err(_) => diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::MalformedContainer,
                message: "container network attachment has an invalid IP address".into(),
                instance_id: Some(instance_id.into()),
            }),
        }
    }
    addresses.sort_by(|left, right| {
        left.network
            .cmp(&right.network)
            .then(left.address.cmp(&right.address))
    });
    addresses.dedup();
    addresses
}

fn identity(
    labels: &IdentityLabels,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
    instance_id: &str,
) -> (Option<LogicalIdentity>, String) {
    let label_identity = labels
        .manyfw_service_id
        .as_deref()
        .filter(|value| valid_component(value))
        .map(|value| (format!("docker:{value}"), value.to_owned()));
    let compose_identity = labels
        .compose_project
        .as_deref()
        .zip(labels.compose_service.as_deref())
        .filter(|(project, service)| valid_component(project) && valid_component(service))
        .map(|(project, service)| {
            let key = format!("{project}/{service}");
            (format!("docker:{key}"), key)
        });
    if let (Some(label), Some(compose)) = (&label_identity, &compose_identity) {
        if label.0 != compose.0 {
            diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::IdentityConflict,
                message: "ManyFW and Compose labels resolve to different logical identities".into(),
                instance_id: Some(instance_id.into()),
            });
        }
    }
    if let Some((value, key)) = label_identity {
        return (
            Some(LogicalIdentity {
                value,
                source: IdentitySource::ManyfwLabel,
            }),
            key,
        );
    }
    if let Some((value, key)) = compose_identity {
        return (
            Some(LogicalIdentity {
                value,
                source: IdentitySource::ComposeLabels,
            }),
            key,
        );
    }
    diagnostics.push(DiscoveryDiagnostic {
        code: DiagnosticCode::IdentityUnresolved,
        message: "container has no valid ManyFW or Compose service identity".into(),
        instance_id: Some(instance_id.into()),
    });
    (None, instance_id.into())
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && !value.contains("..")
}
fn lifecycle(value: &str) -> LifecycleState {
    match value.to_ascii_lowercase().as_str() {
        "running" => LifecycleState::Running,
        "restarting" => LifecycleState::Restarting,
        "paused" => LifecycleState::Paused,
        "exited" => LifecycleState::Exited,
        "created" => LifecycleState::Created,
        "dead" => LifecycleState::Dead,
        _ => LifecycleState::Unknown,
    }
}
fn network_mode(value: &str) -> NetworkMode {
    match value {
        "bridge" => NetworkMode::Bridge,
        "host" => NetworkMode::Host,
        "none" => NetworkMode::None,
        value if value.starts_with("container:") && valid_component(&value[10..]) => {
            NetworkMode::Container(value[10..].into())
        }
        "" => NetworkMode::Unknown(String::new()),
        value if valid_component(value) => NetworkMode::Custom(value.into()),
        value => NetworkMode::Unknown(sanitize_token(value)),
    }
}
fn configured(
    value: ConfiguredPortRecord,
    network_mode: &NetworkMode,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
    instance_id: &str,
) -> Option<ConfiguredPublication> {
    if value.container_port == 0 {
        return None;
    }
    let host_bindings = value
        .host_bindings
        .into_iter()
        .map(|binding| {
            let address = match binding.host_address.as_deref() {
                None | Some("") => ConfiguredHostAddress::Unspecified,
                Some(address) => match address.parse::<IpAddr>() {
                    Ok(address) => ConfiguredHostAddress::Address(address),
                    Err(_) => {
                        diagnostics.push(DiscoveryDiagnostic {
                            code: DiagnosticCode::MalformedContainer,
                            message: "configured Docker host binding has an invalid address".into(),
                            instance_id: Some(instance_id.into()),
                        });
                        ConfiguredHostAddress::Unknown
                    }
                },
            };
            let port = match binding.host_port.as_deref() {
                None | Some("") => ConfiguredHostPort::Dynamic,
                Some(port) => match port.parse::<u16>() {
                    Ok(port) if port != 0 => ConfiguredHostPort::Port(port),
                    _ => {
                        diagnostics.push(DiscoveryDiagnostic {
                            code: DiagnosticCode::MalformedContainer,
                            message: "configured Docker host binding has an invalid port".into(),
                            instance_id: Some(instance_id.into()),
                        });
                        ConfiguredHostPort::Unknown
                    }
                },
            };
            ConfiguredHostBinding { address, port }
        })
        .collect();
    Some(ConfiguredPublication {
        container_port: value.container_port,
        protocol: protocol(&value.protocol)?,
        host_bindings,
        network_mode: network_mode.clone(),
        provenance: FieldProvenance::ContainerConfiguration,
    })
}
fn endpoint(
    instance_id: &str,
    value: BindingRecord,
    network_mode: &NetworkMode,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
) -> Option<ObservedPublishedEndpoint> {
    if !binding_is_valid(&value) {
        return None;
    }
    let family = value
        .host_address
        .as_deref()
        .map_or(IpFamily::Unspecified, |v| {
            if v == "0.0.0.0" {
                IpFamily::Ipv4
            } else if v == "::" {
                IpFamily::Ipv6
            } else if let Ok(address) = v.parse::<IpAddr>() {
                if address.is_ipv4() {
                    IpFamily::Ipv4
                } else {
                    IpFamily::Ipv6
                }
            } else {
                IpFamily::Unspecified
            }
        });
    let address = value.host_address.as_deref().and_then(|v| {
        if v.is_empty() || v == "0.0.0.0" || v == "::" {
            None
        } else {
            v.parse().ok()
        }
    });
    let mut container_addresses = Vec::new();
    for address in value.container_addresses {
        match address.address.parse::<IpAddr>() {
            Ok(ip_address) => container_addresses.push(ContainerAddress {
                network: address.network,
                address: ip_address,
                provenance: FieldProvenance::DockerInspection,
            }),
            Err(_) => diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::MalformedContainer,
                message: "container network endpoint has an invalid IP address".into(),
                instance_id: Some(instance_id.into()),
            }),
        }
    }
    container_addresses.sort_by(|left, right| {
        left.network
            .cmp(&right.network)
            .then(left.address.cmp(&right.address))
    });
    container_addresses.dedup();
    Some(ObservedPublishedEndpoint {
        instance_id: instance_id.into(),
        host: HostBinding {
            address,
            port: value.host_port,
        },
        container_port: value.container_port,
        container_addresses,
        protocol: protocol(&value.protocol)?,
        family,
        network_mode: network_mode.clone(),
        mechanism: publication_mechanism(&value.mechanism),
        provenance: FieldProvenance::PortBinding,
    })
}
fn binding_is_valid(value: &BindingRecord) -> bool {
    value.host_port != 0
        && value.container_port != 0
        && protocol(&value.protocol).is_some()
        && value.host_address.as_deref().is_none_or(|address| {
            address.is_empty()
                || address == "0.0.0.0"
                || address == "::"
                || address.parse::<IpAddr>().is_ok()
        })
}
fn protocol(value: &str) -> Option<TransportProtocol> {
    match value.to_ascii_lowercase().as_str() {
        "tcp" => Some(TransportProtocol::Tcp),
        "udp" => Some(TransportProtocol::Udp),
        _ => None,
    }
}
fn operational_status(value: LifecycleState) -> OperationalStatus {
    match value {
        LifecycleState::Running => OperationalStatus::Running,
        LifecycleState::Restarting => OperationalStatus::Restarting,
        LifecycleState::Paused => OperationalStatus::Paused,
        LifecycleState::Exited | LifecycleState::Created | LifecycleState::Dead => {
            OperationalStatus::Stopped
        }
        LifecycleState::Unknown => OperationalStatus::Unknown,
    }
}
fn publication_mechanism(value: &str) -> PublicationMechanism {
    match value.to_ascii_lowercase().as_str() {
        "nat" | "dnat" => PublicationMechanism::Nat,
        "userland-proxy" | "proxy" => PublicationMechanism::UserlandProxy,
        "direct" => PublicationMechanism::Direct,
        value => PublicationMechanism::Unknown(sanitize_token(value)),
    }
}
fn protocol_key(value: TransportProtocol) -> u8 {
    match value {
        TransportProtocol::Tcp => 0,
        TransportProtocol::Udp => 1,
    }
}
fn endpoint_key(
    value: &ObservedPublishedEndpoint,
) -> (
    u16,
    u16,
    u8,
    IpFamily,
    Option<IpAddr>,
    PublicationMechanism,
    String,
) {
    (
        value.host.port,
        value.container_port,
        protocol_key(value.protocol),
        value.family,
        value.host.address,
        value.mechanism.clone(),
        format!("{:?}", value.container_addresses),
    )
}
fn observation_key(value: &ContainerObservation) -> (String, String) {
    (
        value
            .logical_identity
            .as_ref()
            .map(|v| v.value.clone())
            .unwrap_or_default(),
        value.instance.id.clone(),
    )
}
fn provenance(operation: &str) -> Provenance {
    Provenance {
        source: "docker-transport".into(),
        operation: operation.into(),
    }
}
fn limitation_for(outcome: CollectionOutcome) -> Limitation {
    match outcome {
        CollectionOutcome::Unavailable => Limitation::SocketUnavailable,
        CollectionOutcome::PermissionDenied => Limitation::PermissionDenied,
        CollectionOutcome::Interrupted => Limitation::CollectionInterrupted,
        CollectionOutcome::Malformed => Limitation::MalformedContainer,
        _ => Limitation::InspectionFailed,
    }
}

fn transport_error_message(outcome: &CollectionOutcome) -> &'static str {
    match outcome {
        CollectionOutcome::Unavailable => "socket unavailable",
        CollectionOutcome::PermissionDenied => "permission denied",
        CollectionOutcome::Interrupted => "collection interrupted",
        CollectionOutcome::Malformed => "malformed response",
        CollectionOutcome::TemporalInconsistency => "temporal inconsistency",
        CollectionOutcome::Partial => "partial collection; some Docker observations may be missing",
        CollectionOutcome::Complete => "complete",
    }
}

fn sanitize_token(value: &str) -> String {
    value
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | ':')
        })
        .take(128)
        .collect()
}

#[cfg(test)]
mod tests;
