//! Read-only Linux network observation adapters for ManyFW. This crate owns
//! kernel/procfs I/O; `manyfw-core` contains only the domain and source seams.

mod firewall;
pub mod management;
mod netlink;
pub mod nft_probe;
mod procfs;
mod proved;
mod trust;

pub use firewall::{
    CaptureScope, CapturedFirewall, DockerNatEvidence, DockerNatMapping, FirewallObservationError,
    IptablesNftDumps, LegacyFirewallObservation, OwnTranslation, capture_firewall,
    conflicting_port_translations_captured, docker_dnat_candidates, docker_dnat_identity,
    legacy_observation_from_dump, nft_foreign_ruleset, observe_captured_firewall, observe_firewall,
    observe_iptables_nft_dumps, observe_legacy_firewall, parse_nft_rule_observations,
    verify_docker_nat_captured, verify_docker_nat_evidence_captured, verify_docker_nat_mapping,
};
pub use proved::{
    ObservedFacts, ProvedFacts, hooks_without_foreign_chains, live_hook_without_foreign_chains,
    project_observed_facts, project_proved_facts,
};
pub use trust::executable_trust_violation;

pub(crate) struct SourceDump<T> {
    pub records: Vec<T>,
    pub partial: bool,
    pub limitations: Vec<Limitation>,
    /// Why the dump is partial, for diagnostics only.
    pub details: Vec<String>,
    pub interval: CollectionInterval,
}

/// Injectable real-I/O boundary for Linux kernel discovery. Production uses
/// rtnetlink and Socket Diagnostics; tests can supply boundary-preserving
/// responses or source failures without touching the host.
pub trait LinuxKernelSource: Send + Sync {
    fn interfaces(&self) -> Result<host::SourceData<NetworkInterface>, HostSourceError>;
    fn addresses(&self) -> Result<host::SourceData<InterfaceAddress>, HostSourceError>;
    fn listeners(&self) -> Result<host::SourceData<SocketListener>, HostSourceError>;
    fn routes(&self) -> Result<host::SourceData<NetworkRoute>, HostSourceError>;
}

struct RtnetlinkKernelSource;

impl LinuxKernelSource for RtnetlinkKernelSource {
    fn interfaces(&self) -> Result<host::SourceData<NetworkInterface>, HostSourceError> {
        let dump = netlink::interfaces()?;
        let mut data = source_data(
            dump.records,
            "rtnetlink",
            "RTM_GETLINK",
            dump.partial,
            dump.limitations,
            dump.interval,
        );
        data.details = dump.details;
        Ok(data)
    }

    fn addresses(&self) -> Result<host::SourceData<InterfaceAddress>, HostSourceError> {
        let dump = netlink::addresses()?;
        let mut data = source_data(
            dump.records,
            "rtnetlink",
            "RTM_GETADDR",
            dump.partial,
            dump.limitations,
            dump.interval,
        );
        data.details = dump.details;
        Ok(data)
    }

    fn listeners(&self) -> Result<host::SourceData<SocketListener>, HostSourceError> {
        let dump = netlink::listeners()?;
        let mut data = source_data(
            dump.records,
            "sock_diag",
            "INET_DIAG dump for TCP/UDP IPv4/IPv6 sockets",
            dump.partial,
            dump.limitations,
            dump.interval,
        );
        data.details = dump.details;
        Ok(data)
    }

    fn routes(&self) -> Result<host::SourceData<NetworkRoute>, HostSourceError> {
        let dump = netlink::routes()?;
        let mut data = source_data(
            dump.records,
            "rtnetlink",
            "RTM_GETROUTE IPv4/IPv6",
            dump.partial,
            dump.limitations,
            dump.interval,
        );
        data.details = dump.details;
        Ok(data)
    }
}

use manyfw_core::host::{
    self, AddressSource, CollectionInterval, HostNetworkObservation, HostSourceError, HostSources,
    InterfaceAddress, InterfaceSource, Limitation, ListenerSource, NetworkInterface, NetworkRoute,
    Provenance, RouteSource, SocketListener, TailscaleObservation, TailscaleSource,
};
use std::{path::PathBuf, sync::Arc, time::SystemTime};

pub struct LinuxHostSources {
    sys_root: PathBuf,
    proc_root: PathBuf,
    kernel: Arc<dyn LinuxKernelSource>,
}

impl LinuxHostSources {
    pub fn new() -> Self {
        Self::with_roots("/sys/class/net", "/proc/net")
    }

    pub fn with_roots(sys_root: impl Into<PathBuf>, proc_root: impl Into<PathBuf>) -> Self {
        Self::with_kernel_source(RtnetlinkKernelSource, sys_root, proc_root)
    }

    pub fn with_kernel_source<K>(
        kernel: K,
        sys_root: impl Into<PathBuf>,
        proc_root: impl Into<PathBuf>,
    ) -> Self
    where
        K: LinuxKernelSource + 'static,
    {
        Self {
            sys_root: sys_root.into(),
            proc_root: proc_root.into(),
            kernel: Arc::new(kernel),
        }
    }
}

impl Default for LinuxHostSources {
    fn default() -> Self {
        Self::new()
    }
}

struct LinuxInterfaceSource {
    kernel: Arc<dyn LinuxKernelSource>,
    fallback: Arc<dyn InterfaceSource>,
}

impl InterfaceSource for LinuxInterfaceSource {
    fn interfaces(&self) -> Result<host::SourceData<NetworkInterface>, HostSourceError> {
        match self.kernel.interfaces() {
            Ok(data) => Ok(data),
            Err(error) => {
                let mut fallback = self.fallback.interfaces().map_err(|fallback| {
                    HostSourceError::SourcesFailed {
                        primary_limitation: limitation_for(
                            error.clone(),
                            Limitation::NetlinkUnavailable,
                        ),
                        fallback: Box::new(fallback),
                    }
                })?;
                fallback.partial = true;
                fallback.details.push(format!(
                    "RTM_GETLINK failed: {}",
                    netlink::describe_error(&error)
                ));
                fallback
                    .limitations
                    .extend(fallback_limitations(error, Limitation::NetlinkUnavailable));
                fallback.provenance.source = "sysfs-fallback".into();
                fallback.provenance.operation =
                    "read /sys/class/net after RTM_GETLINK failed".into();
                Ok(fallback)
            }
        }
    }
}

struct LinuxAddressSource {
    kernel: Arc<dyn LinuxKernelSource>,
    fallback: Arc<dyn AddressSource>,
    sys_root: PathBuf,
}

impl AddressSource for LinuxAddressSource {
    fn addresses(&self) -> Result<host::SourceData<InterfaceAddress>, HostSourceError> {
        match self.kernel.addresses() {
            Ok(data) => Ok(data),
            Err(error) => {
                let mut fallback = self.fallback.addresses().map_err(|fallback| {
                    HostSourceError::SourcesFailed {
                        primary_limitation: limitation_for(
                            error.clone(),
                            Limitation::NetlinkUnavailable,
                        ),
                        fallback: Box::new(fallback),
                    }
                })?;
                fallback.partial = true;
                fallback.details.push(format!(
                    "RTM_GETADDR failed: {}",
                    netlink::describe_error(&error)
                ));
                fallback
                    .limitations
                    .extend(fallback_limitations(error, Limitation::NetlinkUnavailable));
                fallback.provenance.source = "procfs-fallback".into();
                fallback.provenance.operation = "read procfs after RTM_GETADDR failed".into();
                attach_interface_names(&mut fallback.records, &self.sys_root);
                Ok(fallback)
            }
        }
    }
}

struct LinuxListenerSource {
    kernel: Arc<dyn LinuxKernelSource>,
    fallback: Arc<dyn ListenerSource>,
}

impl ListenerSource for LinuxListenerSource {
    fn listeners(&self) -> Result<host::SourceData<SocketListener>, HostSourceError> {
        match self.kernel.listeners() {
            Ok(data) => Ok(data),
            Err(error) => {
                let mut fallback = self.fallback.listeners().map_err(|fallback| {
                    HostSourceError::SourcesFailed {
                        primary_limitation: limitation_for(
                            error.clone(),
                            Limitation::SocketDiagnosticsUnavailable,
                        ),
                        fallback: Box::new(fallback),
                    }
                })?;
                fallback.partial = true;
                fallback.limitations.extend(fallback_limitations(
                    error,
                    Limitation::SocketDiagnosticsUnavailable,
                ));
                fallback.provenance.source = "procfs-fallback".into();
                fallback.provenance.operation =
                    "read procfs after socket diagnostics failed".into();
                Ok(fallback)
            }
        }
    }
}

struct LinuxRouteSource {
    kernel: Arc<dyn LinuxKernelSource>,
    fallback: Arc<dyn RouteSource>,
}

impl RouteSource for LinuxRouteSource {
    fn routes(&self) -> Result<host::SourceData<NetworkRoute>, HostSourceError> {
        match self.kernel.routes() {
            Ok(data) => Ok(data),
            Err(error) => {
                let mut fallback =
                    self.fallback
                        .routes()
                        .map_err(|fallback| HostSourceError::SourcesFailed {
                            primary_limitation: limitation_for(
                                error.clone(),
                                Limitation::NetlinkUnavailable,
                            ),
                            fallback: Box::new(fallback),
                        })?;
                fallback.partial = true;
                fallback.details.push(format!(
                    "RTM_GETROUTE failed: {}",
                    netlink::describe_error(&error)
                ));
                fallback
                    .limitations
                    .extend(fallback_limitations(error, Limitation::NetlinkUnavailable));
                fallback.provenance.source = "procfs-fallback".into();
                fallback.provenance.operation = "read procfs after RTM_GETROUTE failed".into();
                Ok(fallback)
            }
        }
    }
}

struct LinuxTailscaleSource {
    kernel: Arc<dyn LinuxKernelSource>,
    fallback: Arc<dyn TailscaleSource>,
}

impl TailscaleSource for LinuxTailscaleSource {
    fn tailscale(&self) -> Result<host::SourceData<TailscaleObservation>, HostSourceError> {
        match self.kernel.interfaces() {
            Ok(interfaces) => {
                let interface = interfaces
                    .records
                    .iter()
                    .find(|value| value.name == "tailscale0");
                let state = match (interface, interfaces.partial) {
                    (Some(_), false) => host::TailscaleState::Present,
                    (Some(_), true) => host::TailscaleState::PartiallyObservable,
                    (None, false) => host::TailscaleState::Absent,
                    (None, true) => host::TailscaleState::PartiallyObservable,
                };
                let records = vec![TailscaleObservation {
                    state,
                    interface_index: interface.map(|value| value.index),
                    interface_name: interface.map(|_| "tailscale0".into()),
                    addresses: Vec::new(),
                }];
                Ok(source_data(
                    records,
                    "rtnetlink",
                    "RTM_GETLINK check for tailscale0",
                    interfaces.partial,
                    interfaces.limitations,
                    interfaces.interval,
                ))
            }
            Err(error) => {
                let mut fallback = self.fallback.tailscale().map_err(|fallback| {
                    HostSourceError::SourcesFailed {
                        primary_limitation: limitation_for(
                            error.clone(),
                            Limitation::NetlinkUnavailable,
                        ),
                        fallback: Box::new(fallback),
                    }
                })?;
                fallback.provenance.source = "sysfs-fallback".into();
                fallback.provenance.operation =
                    "check /sys/class/net/tailscale0 after RTM_GETLINK failed".into();
                fallback.partial = true;
                fallback.limitations.push(Limitation::NetlinkUnavailable);
                for observation in &mut fallback.records {
                    observation.state = host::TailscaleState::PartiallyObservable;
                }
                Ok(fallback)
            }
        }
    }
}

fn limitation_for(error: HostSourceError, unavailable: Limitation) -> Limitation {
    match error {
        HostSourceError::PermissionDenied => Limitation::PermissionDenied,
        HostSourceError::Malformed(_) => Limitation::MalformedSource,
        HostSourceError::Interrupted => Limitation::CollectionInterrupted,
        HostSourceError::Unavailable
        | HostSourceError::Other(_)
        | HostSourceError::SourcesFailed { .. } => unavailable,
    }
}

impl From<LinuxHostSources> for HostSources {
    fn from(value: LinuxHostSources) -> Self {
        let fallback: HostSources =
            procfs::ProcfsHostSources::new(value.sys_root.clone(), value.proc_root.clone()).into();
        let kernel = value.kernel;
        (
            LinuxInterfaceSource {
                kernel: kernel.clone(),
                fallback: fallback.interfaces,
            },
            LinuxAddressSource {
                kernel: kernel.clone(),
                fallback: fallback.addresses,
                sys_root: value.sys_root.clone(),
            },
            LinuxListenerSource {
                kernel: kernel.clone(),
                fallback: fallback.listeners,
            },
            LinuxRouteSource {
                kernel: kernel.clone(),
                fallback: fallback.routes,
            },
            LinuxTailscaleSource {
                kernel,
                fallback: fallback.tailscale,
            },
        )
            .into()
    }
}

/// This host's local sources for the local-origin path of the conflict
/// analysis, read-only, per family: its addresses and the prefixes of routes
/// that may deliver locally (AnyIP) through rtnetlink. A family is unknown
/// (every source, with the reason) when the address dump fails or is
/// partial, its route dump fails or shows no local table, a route of it is
/// or may be encapsulated (the planner's route observation is partial then),
/// or its
/// `ip_nonlocal_bind` sysctl is not `0` or cannot be read: any process may
/// then send from an address this host does not hold.
pub fn local_addresses() -> manyfw_core::backend::LocalSources {
    let routes = netlink::local_routes().unwrap_or_else(|error| {
        let reason = format!("the route dumps failed: {error:?}");
        [Err(reason.clone()), Err(reason)]
    });
    local_sources(netlink::local_address_dump(), routes, &|path| {
        std::fs::read_to_string(path).map_err(|error| error.to_string())
    })
}

/// Linux's local routing table.
const RT_TABLE_LOCAL: u32 = 255;

/// [`local_addresses`] from already-read inputs.
fn local_sources(
    addresses: Result<Vec<InterfaceAddress>, String>,
    routes: [netlink::LocalRouteDump; 2],
    read: &dyn Fn(&str) -> Result<String, String>,
) -> manyfw_core::backend::LocalSources {
    use manyfw_core::backend::AddressFamily;
    let mut sources = manyfw_core::backend::LocalSources::default();
    // The same per-family rule the planner applies to the host snapshot.
    let nonlocal_bind = host::NonlocalBindObservation::read(read);
    for (family, routes) in [AddressFamily::Ipv4, AddressFamily::Ipv6]
        .into_iter()
        .zip(routes)
    {
        let ipv4 = family == AddressFamily::Ipv4;
        let mut reasons = Vec::new();
        reasons.extend(nonlocal_bind.unknown_reason(if ipv4 {
            host::IpFamily::Ipv4
        } else {
            host::IpFamily::Ipv6
        }));
        let mut networks = Vec::new();
        match &addresses {
            Ok(addresses) => networks.extend(
                addresses
                    .iter()
                    .filter(|record| record.address.is_ipv4() == ipv4)
                    .map(|record| ipnet::IpNet::from(record.address)),
            ),
            Err(reason) => reasons.push(reason.clone()),
        }
        match routes {
            Ok(routes) => {
                // A dump without the local table cannot tell that no AnyIP
                // route exists.
                if !routes.iter().any(|route| route.table == RT_TABLE_LOCAL) {
                    reasons.push("the route dump shows no local table".into());
                }
                reasons.extend(
                    routes
                        .iter()
                        .find(|route| route.encapsulated && !route.may_be_local)
                        .map(|route| {
                            format!(
                                "a route to {} that is encapsulated, or goes through a nexthop object the kernel does not expand (`net.ipv4.nexthop_compat_mode=0`), leaves what this host holds undecided",
                                route.destination.trunc()
                            )
                        }),
                );
                networks.extend(
                    routes
                        .iter()
                        .filter(|route| route.may_be_local)
                        .map(|route| route.destination.trunc()),
                );
            }
            Err(reason) => reasons.push(reason),
        }
        if reasons.is_empty() {
            sources.networks.extend(networks);
        } else {
            sources.unknown.push((family, reasons.join("; ")));
        }
    }
    sources.networks.sort();
    sources.networks.dedup();
    sources
}

/// This namespace's links (with their kinds) and addresses, read-only
/// through rtnetlink, for correlating Docker's container bridges with their
/// links. A failed or partial dump is an error: an unreadable link must not
/// pass for a missing one.
pub fn link_dumps() -> Result<(Vec<NetworkInterface>, Vec<InterfaceAddress>), String> {
    let links =
        netlink::interfaces().map_err(|error| format!("the link dump failed: {error:?}"))?;
    if links.partial || !links.limitations.is_empty() {
        return Err(format!(
            "the link dump is partial ({:?})",
            links.limitations
        ));
    }
    let addresses = netlink::local_address_dump()?;
    Ok((links.records, addresses))
}

/// This namespace's routes, read-only through rtnetlink, for telling an
/// uplink from a container bridge. A failed dump of either family is an
/// error: a missing default route would pass an uplink for a bridge. A route
/// with a detail this reader cannot state is listed (without an interface
/// when that is what it cannot state).
pub fn route_dump() -> Result<Vec<NetworkRoute>, String> {
    let routes = netlink::routes().map_err(|error| format!("the route dump failed: {error:?}"))?;
    if routes
        .limitations
        .iter()
        .any(|limitation| *limitation != host::Limitation::UnsupportedDimension)
    {
        return Err(format!(
            "the route dump is partial ({:?})",
            routes.limitations
        ));
    }
    Ok(routes.records)
}

/// What this host delivers to its own sockets, read-only, per family, by
/// the planner's rule (`plan_local_delivery`): its addresses, the prefixes
/// of routes that may deliver locally in any table, multicast, and (IPv4)
/// the limited broadcast. A family is unknown (every destination may be
/// local, with the reason) when the address dump fails or is partial, or
/// its route dump fails or shows no local table. A known family's prefixes
/// of routes that are or may be encapsulated are unresolved: neither local nor
/// known not to be.
pub fn local_delivery() -> manyfw_core::backend::LocalSources {
    let routes = netlink::local_routes().unwrap_or_else(|error| {
        let reason = format!("the route dumps failed: {error:?}");
        [Err(reason.clone()), Err(reason)]
    });
    let mut delivery = local_delivery_from(netlink::local_address_dump(), routes);
    // Positive evidence about each listed link: a failed or partial dump
    // lists fewer, which only keeps more undecided.
    delivery.fixed_ingress = netlink::interfaces()
        .map(|links| manyfw_core::backend::fixed_ingress_interfaces(&links.records))
        .unwrap_or_default();
    delivery
}

/// [`local_delivery`] from already-read inputs.
fn local_delivery_from(
    addresses: Result<Vec<InterfaceAddress>, String>,
    routes: [netlink::LocalRouteDump; 2],
) -> manyfw_core::backend::LocalSources {
    use manyfw_core::backend::AddressFamily;
    let mut delivery = manyfw_core::backend::LocalSources::default();
    for (family, routes) in [AddressFamily::Ipv4, AddressFamily::Ipv6]
        .into_iter()
        .zip(routes)
    {
        let ipv4 = family == AddressFamily::Ipv4;
        let mut reasons = Vec::new();
        let mut networks = manyfw_core::backend::always_local_delivery(family);
        match &addresses {
            Ok(addresses) => networks.extend(
                addresses
                    .iter()
                    .filter(|record| record.address.is_ipv4() == ipv4)
                    .map(|record| ipnet::IpNet::from(record.address)),
            ),
            Err(reason) => reasons.push(reason.clone()),
        }
        match routes {
            Ok(routes) => {
                if !routes.iter().any(|route| route.table == RT_TABLE_LOCAL) {
                    reasons.push("the route dump shows no local table".into());
                }
                networks.extend(
                    routes
                        .iter()
                        .filter(|route| route.delivers_locally)
                        .map(|route| route.destination.trunc()),
                );
                delivery.unresolved.extend(
                    routes
                        .iter()
                        .filter(|route| route.encapsulated && !route.delivers_locally)
                        .map(|route| route.destination.trunc()),
                );
            }
            Err(reason) => reasons.push(reason),
        }
        if reasons.is_empty() {
            delivery.networks.extend(networks);
        } else {
            delivery.unknown.push((family, reasons.join("; ")));
        }
    }
    delivery.networks.sort();
    delivery.networks.dedup();
    delivery.unresolved.sort();
    delivery.unresolved.dedup();
    delivery
}

pub fn collect() -> HostNetworkObservation {
    let mut observation = host::HostDiscovery::new(LinuxHostSources::new(), SystemClock).collect();
    // Read-only: the plan-time local sources use the same rule as Apply.
    observation.nonlocal_bind = host::NonlocalBindObservation::read(&|path| {
        std::fs::read_to_string(path).map_err(|error| error.to_string())
    });
    // Read-only: the DNS an explicit OUTPUT deny may cut (ADR-0007 4.8).
    observation.resolvers = resolvers();
    // Read-only: a forwarding dnat needs its family's forwarding on
    // (ADR-0007 4.7); ManyFW never changes these sysctls.
    observation.forwarding = forwarding();
    observation
}

/// The forwarding sysctls (`net.ipv4.ip_forward`,
/// `net.ipv6.conf.all.forwarding`), read-only. Apply reads them live for a
/// plan with a `dnat` to a target this host does not deliver locally.
pub fn forwarding() -> host::ForwardingObservation {
    host::ForwardingObservation::read(&|path| {
        std::fs::read_to_string(path).map_err(|error| error.to_string())
    })
}

/// The nameservers of `/etc/resolv.conf`, read-only (#65 stage 3), for the
/// OUTPUT warnings: Apply and the dry run read them live.
pub fn resolvers() -> host::ResolverObservation {
    host::ResolverObservation::read(&|path| {
        std::fs::read_to_string(path).map_err(|error| error.to_string())
    })
}

struct SystemClock;

impl host::Clock for SystemClock {
    fn now(&self) -> u64 {
        now_millis()
    }
}

pub(crate) fn source_data<T>(
    records: Vec<T>,
    source: &str,
    operation: &str,
    partial: bool,
    limitations: Vec<Limitation>,
    interval: CollectionInterval,
) -> host::SourceData<T> {
    host::SourceData {
        records,
        alternative_records: Vec::new(),
        limitations,
        interval,
        provenance: Provenance {
            source: source.into(),
            operation: operation.into(),
        },
        alternative_provenance: Vec::new(),
        divergent: false,
        partial,
        details: Vec::new(),
    }
}

fn attach_interface_names(records: &mut [InterfaceAddress], sys_root: &std::path::Path) {
    for record in records {
        if record.interface_name.is_some() {
            continue;
        }
        record.interface_name = record.interface_index.and_then(|index| {
            std::fs::read_dir(sys_root).ok()?.find_map(|entry| {
                let entry = entry.ok()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let observed_index = std::fs::read_to_string(entry.path().join("ifindex"))
                    .ok()?
                    .trim()
                    .parse::<u32>()
                    .ok()?;
                (observed_index == index).then_some(name)
            })
        });
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis() as u64)
}

fn fallback_limitations(error: HostSourceError, source_unavailable: Limitation) -> Vec<Limitation> {
    let mut limitations = vec![source_unavailable];
    match error {
        HostSourceError::PermissionDenied => limitations.push(Limitation::PermissionDenied),
        HostSourceError::Malformed(_) => limitations.push(Limitation::MalformedSource),
        HostSourceError::Interrupted => limitations.push(Limitation::CollectionInterrupted),
        HostSourceError::Unavailable
        | HostSourceError::Other(_)
        | HostSourceError::SourcesFailed { .. } => {}
    }
    limitations
}

#[cfg(test)]
mod tests;
