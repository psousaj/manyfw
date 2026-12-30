//! Read-only host network discovery contracts and deterministic evidence
//! normalization. Concrete Linux I/O lives in the `manyfw-linux` adapter crate.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionInterval {
    pub started_at: u64,
    pub finished_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Completeness {
    Complete,
    Partial,
    Unknown,
    Unavailable,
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
    InconsistentSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub source: String,
    pub operation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Limitation {
    NetlinkUnavailable,
    SocketDiagnosticsUnavailable,
    ProcfsUnavailable,
    PermissionDenied,
    MalformedSource,
    CollectionInterrupted,
    TemporalInconsistency,
    SourceDivergence,
    InconsistentSnapshot,
    CurrentNamespaceOnly,
    InterfaceAssociationUnavailable,
    PolicyRoutingIncomplete,
    ProcessOwnershipUnknown,
    TailscaleDaemonNotQueried,
    NamespaceNotVerified,
    UnsupportedDimension,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDiagnostic {
    pub code: DiagnosticCode,
    pub message: String,
    pub dimension: Dimension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiagnosticCode {
    CollectionError,
    MalformedRecord,
    TemporalInconsistency,
    SourceDivergence,
    InconsistentSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Dimension {
    Interfaces,
    Addresses,
    Listeners,
    Routes,
    Tailscale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DimensionObservation<T> {
    pub records: Vec<T>,
    pub alternative_records: Vec<T>,
    pub completeness: Completeness,
    pub outcome: CollectionOutcome,
    pub interval: CollectionInterval,
    pub provenance: Vec<Provenance>,
    pub alternative_provenance: Vec<Provenance>,
    pub limitations: Vec<Limitation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNetworkObservation {
    pub namespace: NamespaceScope,
    pub collected_at: CollectionInterval,
    pub interfaces: DimensionObservation<NetworkInterface>,
    pub addresses: DimensionObservation<InterfaceAddress>,
    pub listeners: DimensionObservation<SocketListener>,
    pub routes: DimensionObservation<NetworkRoute>,
    pub tailscale: DimensionObservation<TailscaleObservation>,
    pub diagnostics: Vec<DiscoveryDiagnostic>,
    /// The `ip_nonlocal_bind` sysctls, read-only (issue #63). Absent from
    /// older snapshots and injected sources, which read as not observed.
    #[serde(
        default,
        skip_serializing_if = "NonlocalBindObservation::is_not_observed"
    )]
    pub nonlocal_bind: NonlocalBindObservation,
    /// The nameservers of `/etc/resolv.conf`, read-only (#65 stage 3): the
    /// DNS an explicit OUTPUT deny may cut (ADR-0007 4.8). Absent from older
    /// snapshots and injected sources, which read as not observed.
    #[serde(default, skip_serializing_if = "ResolverObservation::is_not_observed")]
    pub resolvers: ResolverObservation,
    /// The forwarding sysctls, read-only (#65 stage 4, ADR-0007 4.7): a
    /// `dnat` to a target this host does not deliver locally is blocked
    /// while its family's forwarding is off. ManyFW never changes them.
    /// Absent from older snapshots and injected sources, which read as not
    /// observed.
    #[serde(
        default,
        skip_serializing_if = "ForwardingObservation::is_not_observed"
    )]
    pub forwarding: ForwardingObservation,
}

/// `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`, as read (each
/// value an [`NonlocalBind`], the shape of one sysctl read). Only a value
/// of `1` establishes forwarding: anything else, an unreadable file, or a
/// snapshot without it, does not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardingObservation {
    pub ipv4: NonlocalBind,
    pub ipv6: NonlocalBind,
}

impl ForwardingObservation {
    pub const IPV4_PATH: &'static str = "/proc/sys/net/ipv4/ip_forward";
    pub const IPV6_PATH: &'static str = "/proc/sys/net/ipv6/conf/all/forwarding";

    /// Both sysctls through `read` (the file contents, or why not).
    pub fn read(read: &dyn Fn(&str) -> Result<String, String>) -> Self {
        let one = |path| match read(path) {
            Ok(value) => NonlocalBind::Value(value.trim().to_owned()),
            Err(error) => NonlocalBind::Unreadable(error),
        };
        Self {
            ipv4: one(Self::IPV4_PATH),
            ipv6: one(Self::IPV6_PATH),
        }
    }

    pub fn is_not_observed(&self) -> bool {
        self.ipv4 == NonlocalBind::NotObserved && self.ipv6 == NonlocalBind::NotObserved
    }

    /// Why forwarding of `family` is not established as on, or `None` when
    /// its sysctl reads `1`.
    pub fn off_reason(&self, family: IpFamily) -> Option<String> {
        let (path, value) = match family {
            IpFamily::Ipv4 => (Self::IPV4_PATH, &self.ipv4),
            IpFamily::Ipv6 => (Self::IPV6_PATH, &self.ipv6),
        };
        match value {
            NonlocalBind::Value(value) if value == "1" => None,
            NonlocalBind::Value(value) => Some(format!("{path} is {value}")),
            NonlocalBind::Unreadable(error) => Some(format!("{path} cannot be read: {error}")),
            NonlocalBind::NotObserved => Some(format!(
                "{path} was not observed (a host snapshot without it, such as one taken before #65 stage 4)"
            )),
        }
    }
}

/// `/etc/resolv.conf` as read for the OUTPUT warnings: its `nameserver`
/// addresses (an IPv6 zone index dropped), or why it could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolverObservation {
    /// Not part of this observation.
    #[default]
    NotObserved,
    /// The `nameserver` addresses in file order; empty when the file names
    /// none (the resolver library then uses a local one).
    Nameservers(Vec<IpAddr>),
    /// Why the read failed.
    Unreadable(String),
}

impl ResolverObservation {
    pub const PATH: &'static str = "/etc/resolv.conf";

    pub fn is_not_observed(&self) -> bool {
        *self == Self::NotObserved
    }

    /// The `nameserver` lines of a resolv.conf: comments (`#`, `;`) and
    /// other options ignored, as is an entry that is not an address (the
    /// resolver library skips it too).
    pub fn parse(contents: &str) -> Self {
        let servers = contents
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                (words.next()? == "nameserver").then_some(())?;
                let value = words.next()?;
                let address = value.split_once('%').map_or(value, |(address, _)| address);
                address.parse::<IpAddr>().ok()
            })
            .collect();
        Self::Nameservers(servers)
    }

    /// `/etc/resolv.conf` through `read` (the file contents, or why not).
    pub fn read(read: &dyn Fn(&str) -> Result<String, String>) -> Self {
        match read(Self::PATH) {
            Ok(contents) => Self::parse(&contents),
            Err(error) => Self::Unreadable(error),
        }
    }
}

/// One `ip_nonlocal_bind` sysctl as read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NonlocalBind {
    /// Not part of this observation.
    #[default]
    NotObserved,
    /// The value read, trimmed.
    Value(String),
    /// Why the read failed.
    Unreadable(String),
}

/// `net.ipv4.ip_nonlocal_bind` and `net.ipv6.ip_nonlocal_bind`. Unless a
/// family's reads `0`, any process may send from an address this host does
/// not hold, so that family's local sources are unknown (see
/// `backend::LocalSources`). Planner and Apply apply the same rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonlocalBindObservation {
    pub ipv4: NonlocalBind,
    pub ipv6: NonlocalBind,
}

impl NonlocalBindObservation {
    pub const IPV4_PATH: &'static str = "/proc/sys/net/ipv4/ip_nonlocal_bind";
    pub const IPV6_PATH: &'static str = "/proc/sys/net/ipv6/ip_nonlocal_bind";

    /// Both sysctls through `read` (the file contents, or why not).
    pub fn read(read: &dyn Fn(&str) -> Result<String, String>) -> Self {
        let one = |path| match read(path) {
            Ok(value) => NonlocalBind::Value(value.trim().to_owned()),
            Err(error) => NonlocalBind::Unreadable(error),
        };
        Self {
            ipv4: one(Self::IPV4_PATH),
            ipv6: one(Self::IPV6_PATH),
        }
    }

    pub fn is_not_observed(&self) -> bool {
        self.ipv4 == NonlocalBind::NotObserved && self.ipv6 == NonlocalBind::NotObserved
    }

    /// Why this family's local sources are unknown, or `None` when its
    /// non-local bind is off. A missing IPv6 file (IPv6 disabled at boot) is
    /// unknown for IPv6 only, never read as `0`.
    pub fn unknown_reason(&self, family: IpFamily) -> Option<String> {
        let (path, value) = match family {
            IpFamily::Ipv4 => (Self::IPV4_PATH, &self.ipv4),
            IpFamily::Ipv6 => (Self::IPV6_PATH, &self.ipv6),
        };
        match value {
            NonlocalBind::Value(value) if value == "0" => None,
            NonlocalBind::Value(value) => Some(format!("{path} is {value}")),
            NonlocalBind::Unreadable(error) => Some(format!("{path} cannot be read: {error}")),
            NonlocalBind::NotObserved => Some(format!(
                "{path} was not observed (a host snapshot without it, such as one taken before issue #63)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceScope {
    pub kind: NamespaceKind,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NamespaceKind {
    CurrentNetworkNamespace,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub index: u32,
    pub name: String,
    pub administrative_state: InterfaceState,
    pub operational_state: InterfaceState,
    /// The link kind (`IFLA_INFO_KIND`: `bridge`, `veth`, ...), when the
    /// source reports one; omitted otherwise, so older snapshots are
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The index of the link this one is enslaved to (`IFLA_MASTER`: a bridge,
    /// a VRF, a bond); omitted when it has none. Read by the netlink reader,
    /// the only source that reports a `kind`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterfaceState {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAddress {
    pub interface_index: Option<u32>,
    pub interface_name: Option<String>,
    pub address: IpAddr,
    pub prefix_length: Option<u8>,
    pub scope: AddressScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddressScope {
    Host,
    Link,
    Global,
    Universe,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketListener {
    pub protocol: TransportProtocol,
    pub family: IpFamily,
    pub address: IpAddr,
    pub wildcard: bool,
    pub port: u16,
    pub interface_index: Option<u32>,
    pub interface_name: Option<String>,
    pub owner: SocketOwner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketOwner {
    Process { pid: u32, name: String },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRoute {
    pub family: IpFamily,
    pub destination: IpAddr,
    pub prefix_length: u8,
    pub gateway: Option<IpAddr>,
    pub interface_index: Option<u32>,
    pub interface_name: Option<String>,
    pub table: Option<u32>,
    pub metric: Option<u32>,
    pub route_type: RouteType,
}

/// The kernel route type (`rtm_type`). `Other` is a type this observation
/// does not classify; a record with it marks its dimension partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteType {
    Unicast,
    Local,
    Broadcast,
    Unreachable,
    Prohibit,
    Blackhole,
    /// Delivered locally as anycast (IPv6 subnet-router and anycast
    /// addresses), sent as unicast.
    Anycast,
    Multicast,
    /// Continue the lookup with the next policy-routing rule.
    Throw,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleObservation {
    pub state: TailscaleState,
    pub interface_index: Option<u32>,
    pub interface_name: Option<String>,
    pub addresses: Vec<InterfaceAddress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TailscaleState {
    Absent,
    Present,
    PartiallyObservable,
}

/// A read-only source result with explicit provenance and coverage limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceData<T> {
    pub records: Vec<T>,
    pub alternative_records: Vec<T>,
    /// Source-specific reasons for partial or otherwise qualified data.
    pub limitations: Vec<Limitation>,
    pub interval: CollectionInterval,
    pub provenance: Provenance,
    pub alternative_provenance: Vec<Provenance>,
    pub divergent: bool,
    pub partial: bool,
    /// What the source could not state, naming the record; kept as
    /// diagnostics of its dimension, never read for a decision.
    pub details: Vec<String>,
}

pub trait InterfaceSource: Send + Sync {
    fn interfaces(&self) -> Result<SourceData<NetworkInterface>, HostSourceError>;
}
pub trait AddressSource: Send + Sync {
    fn addresses(&self) -> Result<SourceData<InterfaceAddress>, HostSourceError>;
}
pub trait ListenerSource: Send + Sync {
    fn listeners(&self) -> Result<SourceData<SocketListener>, HostSourceError>;
}
pub trait RouteSource: Send + Sync {
    fn routes(&self) -> Result<SourceData<NetworkRoute>, HostSourceError>;
}
pub trait TailscaleSource: Send + Sync {
    fn tailscale(&self) -> Result<SourceData<TailscaleObservation>, HostSourceError>;
}
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}
pub trait NamespaceSource: Send + Sync {
    fn is_current_network_namespace(&self) -> bool;
}
struct CurrentNamespace;
impl NamespaceSource for CurrentNamespace {
    fn is_current_network_namespace(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostSourceError {
    Unavailable,
    PermissionDenied,
    Malformed(String),
    Interrupted,
    Other(String),
    SourcesFailed {
        primary_limitation: Limitation,
        fallback: Box<HostSourceError>,
    },
}

pub struct HostSources {
    pub interfaces: Arc<dyn InterfaceSource>,
    pub addresses: Arc<dyn AddressSource>,
    pub listeners: Arc<dyn ListenerSource>,
    pub routes: Arc<dyn RouteSource>,
    pub tailscale: Arc<dyn TailscaleSource>,
    pub namespace: Arc<dyn NamespaceSource>,
}

pub struct HostDiscovery {
    sources: HostSources,
    clock: Arc<dyn Clock>,
}

impl HostDiscovery {
    pub fn new<S, C>(sources: S, clock: C) -> Self
    where
        S: Into<HostSources>,
        C: Clock + 'static,
    {
        Self {
            sources: sources.into(),
            clock: Arc::new(clock),
        }
    }

    pub fn collect(&self) -> HostNetworkObservation {
        let started_at = self.clock.now();
        let mut diagnostics = Vec::new();
        let namespace_is_current = self.sources.namespace.is_current_network_namespace();
        if !namespace_is_current {
            diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::CollectionError,
                message: "source is not observing the current network namespace".into(),
                dimension: Dimension::Interfaces,
            });
        }
        let interfaces = collect_dimension(
            Dimension::Interfaces,
            self.sources.interfaces.interfaces(),
            started_at,
            &mut diagnostics,
            sort_interfaces,
            Limitation::NetlinkUnavailable,
        );
        let addresses = collect_dimension(
            Dimension::Addresses,
            self.sources.addresses.addresses(),
            started_at,
            &mut diagnostics,
            sort_addresses,
            Limitation::NetlinkUnavailable,
        );
        let listeners = collect_dimension(
            Dimension::Listeners,
            self.sources.listeners.listeners(),
            started_at,
            &mut diagnostics,
            sort_listeners,
            Limitation::SocketDiagnosticsUnavailable,
        );
        let routes = collect_dimension(
            Dimension::Routes,
            self.sources.routes.routes(),
            started_at,
            &mut diagnostics,
            sort_routes,
            Limitation::NetlinkUnavailable,
        );
        let tailscale = collect_dimension(
            Dimension::Tailscale,
            self.sources.tailscale.tailscale(),
            started_at,
            &mut diagnostics,
            sort_tailscale,
            Limitation::ProcfsUnavailable,
        );
        let finished_at = self.clock.now();
        let interval = CollectionInterval {
            started_at,
            finished_at,
        };
        let mut result = HostNetworkObservation {
            namespace: NamespaceScope {
                kind: if namespace_is_current {
                    NamespaceKind::CurrentNetworkNamespace
                } else {
                    NamespaceKind::Unknown
                },
                description: if namespace_is_current {
                    "current network namespace only"
                } else {
                    "network namespace could not be verified"
                }
                .into(),
            },
            collected_at: interval,
            interfaces,
            addresses,
            listeners,
            routes,
            tailscale,
            diagnostics,
            nonlocal_bind: Default::default(),
            resolvers: Default::default(),
            forwarding: Default::default(),
        };
        add_namespace_limitation(&mut result.interfaces, namespace_is_current);
        add_namespace_limitation(&mut result.addresses, namespace_is_current);
        add_namespace_limitation(&mut result.listeners, namespace_is_current);
        add_namespace_limitation(&mut result.routes, namespace_is_current);
        add_namespace_limitation(&mut result.tailscale, namespace_is_current);
        result
            .tailscale
            .limitations
            .push(Limitation::TailscaleDaemonNotQueried);
        if result
            .listeners
            .records
            .iter()
            .any(|listener| listener.owner == SocketOwner::Unknown)
        {
            result
                .listeners
                .limitations
                .push(Limitation::ProcessOwnershipUnknown);
        }
        let has_tailscale_interface = result
            .interfaces
            .records
            .iter()
            .any(|interface| interface.name == "tailscale0");
        let tailscale_present = result
            .tailscale
            .records
            .iter()
            .any(|observation| matches!(observation.state, TailscaleState::Present));
        let tailscale_absent = result
            .tailscale
            .records
            .iter()
            .any(|observation| matches!(observation.state, TailscaleState::Absent));
        let tailscale_partial =
            result.tailscale.records.iter().any(|observation| {
                matches!(observation.state, TailscaleState::PartiallyObservable)
            });
        if tailscale_partial {
            result.tailscale.completeness = Completeness::Partial;
            result.tailscale.outcome = CollectionOutcome::Partial;
        }
        let interfaces_can_confirm_absence =
            result.interfaces.completeness == Completeness::Complete;
        let tailscale_has_no_explicit_state = result.tailscale.completeness
            == Completeness::Complete
            && result.tailscale.records.is_empty();
        if interfaces_can_confirm_absence
            && ((has_tailscale_interface && (tailscale_absent || tailscale_has_no_explicit_state))
                || (!has_tailscale_interface && tailscale_present))
        {
            result.diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::SourceDivergence,
                message: "Tailscale state diverges from interface observation".into(),
                dimension: Dimension::Tailscale,
            });
            result.tailscale.completeness = Completeness::Partial;
            result.tailscale.outcome = CollectionOutcome::Partial;
            result
                .tailscale
                .limitations
                .push(Limitation::SourceDivergence);
        }
        // A route dump describes destinations, but not policy-routing rules or
        // every rule-selection condition. It must never be presented as the
        // whole Linux routing decision.
        result
            .routes
            .limitations
            .push(Limitation::PolicyRoutingIncomplete);
        reconcile_interface_references(
            &result.interfaces,
            &mut result.addresses,
            Dimension::Addresses,
            "address",
            &mut result.diagnostics,
        );
        reconcile_interface_references(
            &result.interfaces,
            &mut result.listeners,
            Dimension::Listeners,
            "listener",
            &mut result.diagnostics,
        );
        reconcile_interface_references(
            &result.interfaces,
            &mut result.routes,
            Dimension::Routes,
            "route",
            &mut result.diagnostics,
        );
        let all_temporal = finished_at < started_at;
        let temporal = |interval: &CollectionInterval| {
            all_temporal
                || interval.finished_at < interval.started_at
                || interval.started_at < started_at
                || interval.finished_at > finished_at
        };
        for (dimension, interval) in [
            (Dimension::Interfaces, result.interfaces.interval),
            (Dimension::Addresses, result.addresses.interval),
            (Dimension::Listeners, result.listeners.interval),
            (Dimension::Routes, result.routes.interval),
            (Dimension::Tailscale, result.tailscale.interval),
        ] {
            if temporal(&interval) {
                result.diagnostics.push(DiscoveryDiagnostic {
                    code: DiagnosticCode::TemporalInconsistency,
                    message: "source observation has an invalid or out-of-window interval".into(),
                    dimension,
                });
                match dimension {
                    Dimension::Interfaces => mark_temporal(&mut result.interfaces),
                    Dimension::Addresses => mark_temporal(&mut result.addresses),
                    Dimension::Listeners => mark_temporal(&mut result.listeners),
                    Dimension::Routes => mark_temporal(&mut result.routes),
                    Dimension::Tailscale => mark_temporal(&mut result.tailscale),
                }
            }
        }
        normalize_dimension_metadata(&mut result.interfaces);
        normalize_dimension_metadata(&mut result.addresses);
        normalize_dimension_metadata(&mut result.listeners);
        normalize_dimension_metadata(&mut result.routes);
        normalize_dimension_metadata(&mut result.tailscale);
        result.diagnostics.sort_by(|a, b| {
            (a.dimension, a.code, &a.message).cmp(&(b.dimension, b.code, &b.message))
        });
        result.diagnostics.dedup();
        result
    }
}

fn mark_temporal<T>(dimension: &mut DimensionObservation<T>) {
    dimension.outcome = CollectionOutcome::TemporalInconsistency;
    dimension
        .limitations
        .push(Limitation::TemporalInconsistency);
}

fn add_namespace_limitation<T>(dimension: &mut DimensionObservation<T>, verified: bool) {
    dimension.limitations.push(if verified {
        Limitation::CurrentNamespaceOnly
    } else {
        Limitation::NamespaceNotVerified
    });
}

fn reconcile_interface_references<T>(
    interfaces: &DimensionObservation<NetworkInterface>,
    dimension: &mut DimensionObservation<T>,
    kind: Dimension,
    label: &str,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
) where
    T: InterfaceReference,
{
    if interfaces.completeness != Completeness::Complete {
        return;
    }
    let absent = dimension
        .records
        .iter()
        .filter(|record| {
            let (index, name) = record.interface_reference();
            (index.is_some() || name.is_some())
                && !interfaces.records.iter().any(|interface| {
                    index.is_none_or(|value| value == interface.index)
                        && name.is_none_or(|value| value == interface.name)
                })
        })
        .collect::<Vec<_>>();
    if let Some(first) = absent.first() {
        let more = match absent.len() {
            1 => String::new(),
            count => format!(" and {} more", count - 1),
        };
        diagnostics.push(DiscoveryDiagnostic {
            code: DiagnosticCode::SourceDivergence,
            message: sanitize(&format!(
                "{label} source references an interface absent from the interface source: {}{more}",
                first.describe()
            )),
            dimension: kind,
        });
        dimension.completeness = Completeness::Partial;
        dimension.outcome = CollectionOutcome::Partial;
        dimension.limitations.push(Limitation::SourceDivergence);
    }
}

trait InterfaceReference {
    fn interface_reference(&self) -> (Option<u32>, Option<&str>);
    /// The record and the interface it names, for a diagnostic.
    fn describe(&self) -> String {
        let (index, name) = self.interface_reference();
        match (index, name) {
            (Some(index), Some(name)) => format!("interface index {index} name {name}"),
            (Some(index), None) => format!("interface index {index}"),
            (None, Some(name)) => format!("interface name {name}"),
            (None, None) => "no interface".into(),
        }
    }
}

impl InterfaceReference for InterfaceAddress {
    fn interface_reference(&self) -> (Option<u32>, Option<&str>) {
        (self.interface_index, self.interface_name.as_deref())
    }
}

impl InterfaceReference for SocketListener {
    fn interface_reference(&self) -> (Option<u32>, Option<&str>) {
        (self.interface_index, self.interface_name.as_deref())
    }
}

impl InterfaceReference for NetworkRoute {
    fn interface_reference(&self) -> (Option<u32>, Option<&str>) {
        (self.interface_index, self.interface_name.as_deref())
    }
    fn describe(&self) -> String {
        let interface = match (self.interface_index, self.interface_name.as_deref()) {
            (Some(index), Some(name)) => format!("interface index {index} name {name}"),
            (Some(index), None) => format!("interface index {index}"),
            (None, Some(name)) => format!("interface name {name}"),
            (None, None) => "no interface".into(),
        };
        format!("{}/{} ({interface})", self.destination, self.prefix_length)
    }
}

fn normalize_dimension_metadata<T>(dimension: &mut DimensionObservation<T>) {
    dimension
        .provenance
        .sort_by(|a, b| (&a.source, &a.operation).cmp(&(&b.source, &b.operation)));
    dimension.provenance.dedup();
    dimension
        .alternative_provenance
        .sort_by(|a, b| (&a.source, &a.operation).cmp(&(&b.source, &b.operation)));
    dimension.alternative_provenance.dedup();
    dimension.limitations.sort();
    dimension.limitations.dedup();
}

impl<I, A, L, R, T> From<(I, A, L, R, T)> for HostSources
where
    I: InterfaceSource + 'static,
    A: AddressSource + 'static,
    L: ListenerSource + 'static,
    R: RouteSource + 'static,
    T: TailscaleSource + 'static,
{
    fn from(value: (I, A, L, R, T)) -> Self {
        Self {
            interfaces: Arc::new(value.0),
            addresses: Arc::new(value.1),
            listeners: Arc::new(value.2),
            routes: Arc::new(value.3),
            tailscale: Arc::new(value.4),
            namespace: Arc::new(CurrentNamespace),
        }
    }
}

fn collect_dimension<T, F>(
    dimension: Dimension,
    result: Result<SourceData<T>, HostSourceError>,
    started_at: u64,
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
    sort: F,
    unavailable_limitation: Limitation,
) -> DimensionObservation<T>
where
    F: Fn(&mut Vec<T>),
{
    match result {
        Ok(mut source) => {
            sort(&mut source.records);
            sort(&mut source.alternative_records);
            let interval = source.interval;
            if source.divergent {
                diagnostics.push(DiscoveryDiagnostic {
                    code: DiagnosticCode::InconsistentSnapshot,
                    message: "source returned an inconsistent snapshot; alternatives retained"
                        .into(),
                    dimension,
                });
            }
            for detail in &source.details {
                diagnostics.push(DiscoveryDiagnostic {
                    code: DiagnosticCode::CollectionError,
                    message: sanitize(detail),
                    dimension,
                });
            }
            let partial = source.partial;
            let mut limitations = source.limitations;
            if source.divergent {
                limitations.extend([
                    Limitation::InconsistentSnapshot,
                    Limitation::SourceDivergence,
                ]);
            } else if partial {
                if limitations.is_empty() {
                    limitations.push(unavailable_limitation);
                }
                limitations.push(Limitation::UnsupportedDimension);
            }
            DimensionObservation {
                records: source.records,
                alternative_records: source.alternative_records,
                completeness: if source.divergent || partial {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                },
                outcome: if source.divergent {
                    CollectionOutcome::InconsistentSnapshot
                } else if partial {
                    CollectionOutcome::Partial
                } else {
                    CollectionOutcome::Complete
                },
                interval,
                provenance: vec![source.provenance],
                alternative_provenance: source.alternative_provenance,
                limitations,
            }
        }
        Err(error) => {
            let (outcome, limitation) = error_kind(&error, unavailable_limitation);
            diagnostics.push(DiscoveryDiagnostic {
                code: DiagnosticCode::CollectionError,
                message: format!(
                    "{} source unavailable: {}",
                    dimension_name(dimension),
                    sanitize(&error_message(&error))
                ),
                dimension,
            });
            DimensionObservation {
                records: Vec::new(),
                alternative_records: Vec::new(),
                completeness: if outcome == CollectionOutcome::Unavailable {
                    Completeness::Unavailable
                } else {
                    Completeness::Unknown
                },
                outcome,
                interval: CollectionInterval {
                    started_at,
                    finished_at: started_at,
                },
                provenance: vec![Provenance {
                    source: source_name(dimension, &error),
                    operation: dimension_name(dimension).into(),
                }],
                alternative_provenance: Vec::new(),
                limitations: vec![limitation],
            }
        }
    }
}

fn error_kind(
    error: &HostSourceError,
    unavailable_limitation: Limitation,
) -> (CollectionOutcome, Limitation) {
    match error {
        HostSourceError::Unavailable => (CollectionOutcome::Unavailable, unavailable_limitation),
        HostSourceError::PermissionDenied => (
            CollectionOutcome::PermissionDenied,
            Limitation::PermissionDenied,
        ),
        HostSourceError::Malformed(_) => {
            (CollectionOutcome::Malformed, Limitation::MalformedSource)
        }
        HostSourceError::Interrupted => (
            CollectionOutcome::Interrupted,
            Limitation::CollectionInterrupted,
        ),
        HostSourceError::Other(_) => (CollectionOutcome::Partial, unavailable_limitation),
        HostSourceError::SourcesFailed {
            primary_limitation,
            fallback,
        } => {
            let (outcome, _) = error_kind(fallback, unavailable_limitation);
            (outcome, primary_limitation.clone())
        }
    }
}
fn source_name(dimension: Dimension, error: &HostSourceError) -> String {
    let source = match dimension {
        Dimension::Interfaces | Dimension::Addresses | Dimension::Routes => "netlink",
        Dimension::Listeners => "socket-diagnostics",
        Dimension::Tailscale => "netlink-or-procfs",
    };
    match error {
        HostSourceError::Unavailable | HostSourceError::Other(_) => source.into(),
        HostSourceError::PermissionDenied => format!("{source}-permission"),
        HostSourceError::Malformed(_) => format!("{source}-parser"),
        HostSourceError::Interrupted => source.into(),
        HostSourceError::SourcesFailed { .. } => source.into(),
    }
}
fn error_message(error: &HostSourceError) -> String {
    match error {
        HostSourceError::Unavailable => "unavailable".into(),
        HostSourceError::PermissionDenied => "permission denied".into(),
        HostSourceError::Malformed(value) => format!("malformed source ({value})"),
        HostSourceError::Interrupted => "interrupted".into(),
        HostSourceError::Other(value) => value.clone(),
        HostSourceError::SourcesFailed { fallback, .. } => error_message(fallback),
    }
}
fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}
fn dimension_name(dimension: Dimension) -> &'static str {
    match dimension {
        Dimension::Interfaces => "interface",
        Dimension::Addresses => "address",
        Dimension::Listeners => "socket",
        Dimension::Routes => "route",
        Dimension::Tailscale => "Tailscale",
    }
}

fn sort_interfaces(values: &mut Vec<NetworkInterface>) {
    values.sort_by_key(|value| (value.index, value.name.clone(), format!("{value:?}")));
    values.dedup();
}
fn sort_addresses(values: &mut Vec<InterfaceAddress>) {
    values.sort_by_key(|value| {
        (
            family(value.address),
            value.interface_index,
            value.address,
            value.prefix_length,
            format!("{value:?}"),
        )
    });
    values.dedup();
}
fn sort_listeners(values: &mut Vec<SocketListener>) {
    values.sort_by_key(|value| {
        (
            protocol(value.protocol),
            family(value.address),
            value.address,
            value.port,
            format!("{value:?}"),
        )
    });
    values.dedup();
}
fn sort_routes(values: &mut Vec<NetworkRoute>) {
    values.sort_by_key(|value| {
        (
            family(value.destination),
            value.destination,
            value.prefix_length,
            value.table,
            value.metric,
            format!("{value:?}"),
        )
    });
    values.dedup();
}
fn sort_tailscale(values: &mut Vec<TailscaleObservation>) {
    for value in values.iter_mut() {
        sort_addresses(&mut value.addresses);
    }
    values.sort_by_key(|value| format!("{value:?}"));
    values.dedup();
}
fn family(address: IpAddr) -> u8 {
    if address.is_ipv4() { 4 } else { 6 }
}
fn protocol(value: TransportProtocol) -> u8 {
    if matches!(value, TransportProtocol::Tcp) {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests;
