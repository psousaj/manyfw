//! Simulates a NEW inbound TCP connection to this host against ManyFW's
//! planned owned chains (ADR-0007 2.3). Pure: no operating-system access.
//!
//! Only what ManyFW itself would install is modelled, ManyFW's own `dstnat`
//! first, then its INPUT chain in the emitted order (first match, then the
//! family default, then the chain's `accept` policy). Foreign rules are not
//! consulted, so [`Outcome::Accepted`] never means the connection will reach
//! this host, only that the planned owned chains would not stop it.
//!
//! A derived NAT accept matches `ct status dnat`. In Linux
//! `nf_nat_setup_info` (`net/netfilter/nf_nat_core.c`) sets `IPS_DST_NAT` only
//! when the translation changes the connection's tuple, so a redirect or
//! `dnat` that keeps the port of a connection already addressed to its target
//! leaves it unset. A redirect's target is the first IPv4 address of the input
//! interface (`nf_nat_redirect_ipv4`), which drops the packet when that
//! interface has none. Both are modelled from reading the kernel source, not
//! yet evidenced on a real kernel.
//!
//! A translation to another address of this host is delivered there, where
//! nothing or another service may listen: an accepted connection stays
//! `Accepted` only when one wildcard socket serves both addresses
//! ([`ListeningSocket`]), and never without the sockets.

use crate::backend::{AddressFamily, PacketPath, PlanOperation, translation_rules};
use crate::{
    Action, InterfaceSelector, NatAction, NatChain, PortRange, PortScope, Protocol, Selector,
};
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

/// A TCP connection from `client` to this host's `local` address and port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewConnection {
    pub client: IpAddr,
    pub client_port: u16,
    pub local: IpAddr,
    pub local_port: u16,
}

/// An address an interface of this host holds. A slice of them lists each
/// interface's addresses in the kernel's order (that of a netlink dump): its
/// first IPv4 address is the one a redirect delivers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAddress {
    pub interface: String,
    pub address: IpAddr,
}

/// A listening TCP socket's local address (possibly a wildcard) and port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listener {
    pub address: IpAddr,
    pub port: u16,
}

/// A listening TCP socket of this host, of any process: what answers a
/// connection translated to another local address. A socket-activated server's
/// is held by the service manager, so none is told apart by its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListeningSocket {
    pub address: IpAddr,
    pub port: u16,
    /// `IPV6_V6ONLY` of an IPv6 socket, when read; a `[::]` socket serves
    /// IPv4 only when it is known to be off.
    pub v6_only: Option<bool>,
    /// Bound to a network device (`SO_BINDTODEVICE`): which connections it
    /// answers is not judged.
    pub device_bound: bool,
}

/// Which socket answers a connection dialled at one address and delivered to
/// another.
enum Answer {
    /// The one that answers the dialled address.
    Same,
    /// None listens there: a reset.
    Nothing,
    /// Only sockets bound to a network device listen there.
    DeviceBound,
    /// One that may not be the one serving the dialled address.
    Other,
}

impl ListeningSocket {
    /// Whether it is bound to `address`:`port` or the family's wildcard.
    fn serves(&self, address: IpAddr, port: u16) -> bool {
        let bound = self.address.to_canonical();
        self.port == port
            && (bound == address
                || (bound.is_unspecified()
                    && (bound.is_ipv4() == address.is_ipv4()
                        || (bound.is_ipv6() && self.v6_only == Some(false)))))
    }
}

/// `Same` only when a single wildcard socket is all that could answer either
/// address: then whatever answered `dialled` answers `address`, whichever
/// process holds it. A socket bound to one of them, or a second one
/// (`SO_REUSEPORT`), takes precedence or shares the port.
fn answered(listeners: &[ListeningSocket], dialled: IpAddr, address: IpAddr, port: u16) -> Answer {
    let mut new = listeners
        .iter()
        .filter(|listener| listener.serves(address, port))
        .peekable();
    if new.peek().is_none() {
        return Answer::Nothing;
    }
    if new.all(|listener| listener.device_bound) {
        return Answer::DeviceBound;
    }
    let either = listeners
        .iter()
        .filter(|listener| listener.serves(address, port) || listener.serves(dialled, port))
        .collect::<Vec<_>>();
    match either.as_slice() {
        [only] if only.address.to_canonical().is_unspecified() && !only.device_bound => {
            Answer::Same
        }
        _ => Answer::Other,
    }
}

/// What the planned owned chains would do to the connection. Every outcome
/// but `Accepted` is a lockout risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Accepted,
    Dropped,
    Rejected,
    /// ManyFW's own `dstnat` would forward it to another host.
    Diverted,
    /// The plan does not decide it from what is known.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub outcome: Outcome,
    /// The deciding rule or default, or why it is unknown.
    pub detail: String,
}

/// Simulates the first packet of `connection` against `operations`.
/// `listeners` are this host's listening TCP sockets as a successful dump
/// listed them (one that changes while it is read is not marked), or `None`.
pub fn simulate_new_connection<'a>(
    operations: impl IntoIterator<Item = &'a PlanOperation>,
    connection: NewConnection,
    addresses: &[HeldAddress],
    listeners: Option<&[ListeningSocket]>,
) -> Assessment {
    let operations = operations.into_iter().collect::<Vec<_>>();
    let packet = Packet {
        source: Source::Address(connection.client),
        ingress: ingress_of(connection, addresses),
        original: connection.local,
        destinations: vec![connection.local],
        port: connection.local_port,
        translated: Match::No,
        instead: None,
    };
    decide(possibilities(&operations, packet, addresses, listeners))
}

/// A listener, and one family of its connections that the planned owned
/// chains close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutListener {
    pub listener: Listener,
    pub family: AddressFamily,
}

/// The `listeners` that the planned owned chains would close to new
/// connections from every remote source, per family. A wildcard listener is
/// closed only when every non-loopback address of the family is; `[::]`
/// serves both families unless `IPV6_V6ONLY` is set, which is not known here,
/// so both are judged. Loopback listeners are never reported.
pub fn cut_listeners<'a>(
    operations: impl IntoIterator<Item = &'a PlanOperation>,
    listeners: &[Listener],
    addresses: &[HeldAddress],
) -> Vec<CutListener> {
    let operations = operations.into_iter().collect::<Vec<_>>();
    let closed = |listener: Listener, family: AddressFamily| {
        let reachable_at = listener_addresses(listener, family, addresses);
        !reachable_at.is_empty()
            && reachable_at.into_iter().all(|address| {
                let packet = Packet {
                    source: Source::AnyRemote,
                    ingress: Ingress::Unknown,
                    original: address,
                    destinations: vec![address],
                    port: listener.port,
                    translated: Match::No,
                    instead: None,
                };
                possibilities(&operations, packet, addresses, None)
                    .iter()
                    .all(|possible| {
                        matches!(
                            possible.outcome,
                            Outcome::Dropped | Outcome::Rejected | Outcome::Diverted
                        )
                    })
            })
    };
    listeners
        .iter()
        .flat_map(|listener| {
            [AddressFamily::Ipv4, AddressFamily::Ipv6].map(|family| CutListener {
                listener: *listener,
                family,
            })
        })
        .filter(|cut| closed(cut.listener, cut.family))
        .collect()
}

/// The addresses of `family` a remote client could reach `listener` at.
fn listener_addresses(
    listener: Listener,
    family: AddressFamily,
    addresses: &[HeldAddress],
) -> Vec<IpAddr> {
    let of_family = |address: &IpAddr| address.is_ipv4() == (family == AddressFamily::Ipv4);
    let bound = listener.address.to_canonical();
    if bound.is_loopback() {
        Vec::new()
    } else if !bound.is_unspecified() {
        Some(bound).filter(of_family).into_iter().collect()
    } else if bound.is_ipv4() && family != AddressFamily::Ipv4 {
        Vec::new()
    } else {
        addresses
            .iter()
            .map(|held| held.address)
            .filter(|address| of_family(address) && !address.is_loopback())
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Address(IpAddr),
    /// Every possible remote source at once.
    AnyRemote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ingress {
    Loopback,
    Interface(String),
    /// Not loopback, but which interface is not known.
    Unknown,
}

#[derive(Debug, Clone)]
struct Packet {
    source: Source,
    ingress: Ingress,
    /// The destination address before any translation.
    original: IpAddr,
    /// The addresses the destination may be (several only after a redirect
    /// whose address is not known).
    destinations: Vec<IpAddr>,
    port: u16,
    /// Whether a translation changed the tuple: what `ct status dnat` reads.
    translated: Match,
    /// What the chains accepting it would amount to, if not an accepted
    /// connection.
    instead: Option<Assessment>,
}

/// Whether a rule matches: ordered so that a conjunction is the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    No,
    Maybe,
    Yes,
}

impl From<bool> for Match {
    fn from(matches: bool) -> Self {
        if matches { Self::Yes } else { Self::No }
    }
}

/// A connection from this host, to itself, arrives on `lo`. Otherwise it is
/// taken to arrive on the one interface holding the destination address; an
/// address held by none, by several, or by `lo` leaves that unknown.
fn ingress_of(connection: NewConnection, addresses: &[HeldAddress]) -> Ingress {
    if connection.client.is_loopback()
        || addresses
            .iter()
            .any(|held| held.address == connection.client)
    {
        return Ingress::Loopback;
    }
    let holders = addresses
        .iter()
        .filter(|held| held.address == connection.local)
        .map(|held| held.interface.as_str())
        .collect::<BTreeSet<_>>();
    match holders.first() {
        Some(&name) if holders.len() == 1 && name != "lo" => Ingress::Interface(name.to_owned()),
        _ => Ingress::Unknown,
    }
}

fn assessment(outcome: Outcome, detail: impl Into<String>) -> Assessment {
    Assessment {
        outcome,
        detail: detail.into(),
    }
}

/// Every result the packet may have, one per undecided match.
fn possibilities(
    operations: &[&PlanOperation],
    packet: Packet,
    addresses: &[HeldAddress],
    listeners: Option<&[ListeningSocket]>,
) -> Vec<Assessment> {
    if operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::Diagnostic { .. }))
    {
        return vec![assessment(
            Outcome::Unknown,
            "the plan holds a diagnostic operation",
        )];
    }
    let mut results = Vec::new();
    for state in translate(operations, packet, addresses, listeners) {
        match state {
            Ok(packet) => {
                results.extend(filter(operations, &packet).into_iter().map(|one| {
                    match &packet.instead {
                        Some(instead) if one.outcome == Outcome::Accepted => instead.clone(),
                        _ => one,
                    }
                }));
            }
            Err(stopped) => results.push(stopped),
        }
    }
    results
}

/// ManyFW's own `dstnat` chain: first match. Connections on `lo` were
/// translated (or not) on their way out and never traverse it.
fn translate(
    operations: &[&PlanOperation],
    packet: Packet,
    addresses: &[HeldAddress],
    listeners: Option<&[ListeningSocket]>,
) -> Vec<Result<Packet, Assessment>> {
    let mut states = Vec::new();
    if packet.ingress != Ingress::Loopback && packet.original.is_ipv4() {
        for operation in operations {
            let PlanOperation::EnsureTranslation {
                nat_id,
                chain: NatChain::Dstnat,
                action,
                source_interfaces,
                source_subnets,
                destination_subnets,
                protocol,
                ports,
                to_address,
                to_port,
                ..
            } = operation
            else {
                continue;
            };
            let scope = source_match(source_subnets, packet.source)
                .min(interface_match(source_interfaces, &packet.ingress))
                .min(if destination_subnets.is_empty() {
                    Match::Yes
                } else {
                    address_match(destination_subnets, &packet.destinations)
                })
                .min(Match::from(*protocol == Some(Protocol::Tcp)));
            if scope == Match::No {
                continue;
            }
            let Some(emitted) = translation_rules(ports, *to_port) else {
                states.push(Err(assessment(
                    Outcome::Unknown,
                    format!("nat `{nat_id}` has a mapping this build does not emit"),
                )));
                continue;
            };
            for emitted in emitted {
                let matched = scope.min(port_match(&emitted.ports, packet.port));
                if matched == Match::No {
                    continue;
                }
                states.push(translated(
                    nat_id,
                    *action,
                    *to_address,
                    emitted.to_port,
                    &packet,
                    addresses,
                    listeners,
                ));
                if matched == Match::Yes {
                    return states;
                }
            }
        }
    }
    states.push(Ok(packet));
    states
}

fn translated(
    nat_id: &str,
    action: NatAction,
    to_address: Option<std::net::Ipv4Addr>,
    to_port: Option<u16>,
    packet: &Packet,
    addresses: &[HeldAddress],
    listeners: Option<&[ListeningSocket]>,
) -> Result<Packet, Assessment> {
    if let Some(port) = to_port.filter(|port| *port != packet.port) {
        return Err(assessment(
            Outcome::Unknown,
            format!("nat `{nat_id}` moves it to port {port}, and what answers there is not known"),
        ));
    }
    let destinations = match (action, to_address) {
        (NatAction::Dnat, Some(address)) => {
            let address = IpAddr::V4(address);
            if address.is_loopback() || !addresses.iter().any(|held| held.address == address) {
                return Err(assessment(
                    Outcome::Diverted,
                    format!("nat `{nat_id}` forwards it to {address}"),
                ));
            }
            vec![address]
        }
        (NatAction::Redirect, None) => redirect_candidates(packet, addresses).ok_or_else(|| {
            assessment(
                Outcome::Dropped,
                format!("nat `{nat_id}` redirects it, and its input interface has no IPv4 address"),
            )
        })?,
        _ => {
            return Err(assessment(
                Outcome::Unknown,
                format!("nat `{nat_id}` has an action this build does not emit"),
            ));
        }
    };
    // The port is kept (a moved one returned above), so the tuple changes
    // exactly when the address does.
    let kept = destinations
        .iter()
        .filter(|address| **address == packet.original)
        .count();
    let translated = if kept == 0 {
        Match::Yes
    } else if kept == destinations.len() {
        Match::No
    } else {
        Match::Maybe
    };
    let instead = if action == NatAction::Redirect && packet.ingress == Ingress::Unknown {
        Some(assessment(
            Outcome::Unknown,
            format!(
                "nat `{nat_id}` redirects it and its input interface is not known: a redirect drops a packet arriving on one without an IPv4 address"
            ),
        ))
    } else {
        // Only an unknown input interface gives several addresses.
        destinations
            .iter()
            .find(|address| **address != packet.original)
            .and_then(|address| {
                match listeners
                    .map(|listeners| answered(listeners, packet.original, *address, packet.port))
                {
                    Some(Answer::Same) => None,
                    Some(Answer::Nothing) => Some(assessment(
                        Outcome::Rejected,
                        format!(
                            "nat `{nat_id}` delivers it to {address}, and nothing listens on {address}:{}",
                            packet.port
                        ),
                    )),
                    Some(Answer::DeviceBound) => Some(assessment(
                        Outcome::Unknown,
                        format!(
                            "nat `{nat_id}` delivers it to {address}, where only a socket bound to a network device listens"
                        ),
                    )),
                    Some(Answer::Other) => Some(assessment(
                        Outcome::Unknown,
                        format!(
                            "nat `{nat_id}` delivers it to {address}, where a different listening socket than the one serving {}:{port} may answer on {address}:{port}: it cannot be told whether that is the management service",
                            packet.original,
                            port = packet.port
                        ),
                    )),
                    None => Some(assessment(
                        Outcome::Unknown,
                        format!(
                            "nat `{nat_id}` delivers it to {address}, and what listens there is not known"
                        ),
                    )),
                }
            })
    };
    Ok(Packet {
        destinations,
        translated,
        instead,
        ..packet.clone()
    })
}

/// The addresses a redirect may deliver to: the input interface's primary
/// IPv4 address, or, with the interface unknown, any of this host's and the
/// dialled one. `None` for a known interface without an IPv4 address.
fn redirect_candidates(packet: &Packet, addresses: &[HeldAddress]) -> Option<Vec<IpAddr>> {
    if let Ingress::Interface(name) = &packet.ingress {
        return addresses
            .iter()
            .find(|held| held.interface == *name && held.address.is_ipv4())
            .map(|primary| vec![primary.address]);
    }
    let mut candidates = addresses
        .iter()
        .filter(|held| held.address.is_ipv4() && !held.address.is_loopback())
        .map(|held| held.address)
        .chain(packet.destinations.iter().copied())
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    Some(candidates)
}

/// ManyFW's INPUT chain in emitted order. Connection-state and ICMPv6 rules
/// never match the first packet of a TCP connection.
fn filter(operations: &[&PlanOperation], packet: &Packet) -> Vec<Assessment> {
    let family = if packet.original.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    let version_two = operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::ConnectionState { .. }));
    let loopback = || assessment(Outcome::Accepted, "accepted by the loopback exception");
    // Version 2 accepts `lo` before the rules.
    if version_two && packet.ingress == Ingress::Loopback {
        return vec![loopback()];
    }
    let rules = operations.iter().filter_map(|operation| match operation {
        PlanOperation::EnsureRule {
            rule_id,
            path: PacketPath::Input,
            family: rule_family,
            action,
            ..
        } if *rule_family == family => Some((
            rule_match(operation, packet),
            match action {
                Action::Allow => Outcome::Accepted,
                Action::Deny => Outcome::Dropped,
                Action::Reject => Outcome::Rejected,
            },
            format!("rule `{rule_id}`"),
        )),
        _ => None,
    });
    // The derived NAT accepts follow every explicit rule.
    let accepts = operations.iter().filter_map(|operation| match operation {
        PlanOperation::EnsureTranslationAccept {
            nat_id,
            path: PacketPath::Input,
            family: rule_family,
            ..
        } if *rule_family == family => Some((
            accept_match(operation, packet),
            Outcome::Accepted,
            format!("the derived accept of nat `{nat_id}`"),
        )),
        _ => None,
    });
    let mut results = Vec::new();
    for (matched, outcome, name) in rules.chain(accepts) {
        if matched == Match::No {
            continue;
        }
        let verb = match outcome {
            Outcome::Accepted => "accepted",
            Outcome::Rejected => "rejected",
            _ => "dropped",
        };
        let detail = match matched {
            Match::Yes => format!("{verb} by {name}"),
            _ => format!("may be {verb} by {name}"),
        };
        results.push(assessment(outcome, detail));
        if matched == Match::Yes {
            return results;
        }
    }
    let default_of = |wanted: Option<AddressFamily>| {
        operations.iter().find_map(|operation| match operation {
            PlanOperation::SetManagedDefault {
                action,
                path: PacketPath::Input,
                family,
                ..
            } if wanted.is_none_or(|wanted| wanted == *family) && *action != Action::Allow => {
                Some(*action)
            }
            _ => None,
        })
    };
    // Version 1 adds its exceptions after the rules, when any family's
    // default closes INPUT.
    if !version_two && packet.ingress == Ingress::Loopback && default_of(None).is_some() {
        results.push(loopback());
        return results;
    }
    let label = if family == AddressFamily::Ipv4 {
        "IPv4"
    } else {
        "IPv6"
    };
    results.push(match default_of(Some(family)) {
        Some(Action::Reject) => assessment(
            Outcome::Rejected,
            format!("rejected by the managed {label} INPUT default"),
        ),
        Some(_) => assessment(
            Outcome::Dropped,
            format!("dropped by the managed {label} INPUT default"),
        ),
        None => assessment(
            Outcome::Accepted,
            "no managed rule or default stops it".to_owned(),
        ),
    });
    results
}

/// `Accepted` only if every possibility is; a mix that includes an accept or
/// an unknown is unknown; otherwise it is blocked either way.
fn decide(possible: Vec<Assessment>) -> Assessment {
    let accepted = possible
        .iter()
        .filter(|one| one.outcome == Outcome::Accepted)
        .count();
    let details = || {
        possible
            .iter()
            .map(|one| one.detail.as_str())
            .collect::<Vec<_>>()
            .join("; or ")
    };
    if accepted == possible.len() {
        return possible
            .into_iter()
            .next()
            .unwrap_or_else(|| assessment(Outcome::Unknown, "no result"));
    }
    if accepted > 0 || possible.iter().any(|one| one.outcome == Outcome::Unknown) {
        return assessment(Outcome::Unknown, details());
    }
    let detail = details();
    assessment(possible[0].outcome, detail)
}

fn source_match(subnets: &[IpNet], source: Source) -> Match {
    if subnets.is_empty() {
        return Match::Yes;
    }
    match source {
        Source::Address(address) => subnets.iter().any(|net| net.contains(&address)).into(),
        Source::AnyRemote if subnets.iter().any(|net| net.prefix_len() == 0) => Match::Yes,
        Source::AnyRemote => Match::Maybe,
    }
}

fn interface_match(selectors: &[InterfaceSelector], ingress: &Ingress) -> Match {
    if selectors.is_empty() {
        return Match::Yes;
    }
    let name = match ingress {
        Ingress::Loopback => "lo",
        Ingress::Interface(name) => name,
        // A connection that is not loopback never arrived on `lo`.
        Ingress::Unknown => {
            let only_loopback = selectors
                .iter()
                .all(|one| matches!(one, InterfaceSelector::Exact(name) if name == "lo"));
            return if only_loopback {
                Match::No
            } else {
                Match::Maybe
            };
        }
    };
    selectors
        .iter()
        .map(|selector| match selector {
            InterfaceSelector::Exact(exact) => Match::from(exact == name),
            InterfaceSelector::Glob(_) => Match::Maybe,
        })
        .max()
        .unwrap_or(Match::No)
}

fn address_match(networks: &[IpNet], addresses: &[IpAddr]) -> Match {
    let inside = addresses
        .iter()
        .filter(|address| networks.iter().any(|net| net.contains(*address)))
        .count();
    if inside == 0 {
        Match::No
    } else if inside == addresses.len() {
        Match::Yes
    } else {
        Match::Maybe
    }
}

fn port_match(ports: &PortScope, port: u16) -> Match {
    match ports {
        PortScope::Any => Match::Yes,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| (range.start..=range.end).contains(&port))
            .into(),
        PortScope::NotApplicable => Match::Maybe,
    }
}

/// An INPUT rule, matched as its nft expression is emitted.
fn rule_match(operation: &PlanOperation, packet: &Packet) -> Match {
    let PlanOperation::EnsureRule {
        source,
        source_interfaces,
        source_subnets,
        protocol,
        ports,
        host_address,
        destination_subnets,
        destination_interfaces,
        excluded_source_interfaces,
        source_set,
        ..
    } = operation
    else {
        return Match::No;
    };
    let destination = if !destination_subnets.is_empty() {
        address_match(destination_subnets, &packet.destinations)
    } else if let Some(address) = **host_address {
        let equal = packet
            .destinations
            .iter()
            .filter(|one| **one == address)
            .count();
        match equal {
            0 => Match::No,
            count if count == packet.destinations.len() => Match::Yes,
            _ => Match::Maybe,
        }
    } else {
        Match::Yes
    };
    // Set membership is not known here, nor is a shape INPUT never emits.
    let undecidable = source_set.is_some()
        || matches!(source, Selector::Docker(_))
        || !destination_interfaces.is_empty()
        || !excluded_source_interfaces.is_empty();
    source_match(source_subnets, packet.source)
        .min(interface_match(source_interfaces, &packet.ingress))
        .min(destination)
        .min(Match::from(*protocol == Protocol::Tcp))
        .min(port_match(ports, packet.port))
        .min(if undecidable {
            Match::Maybe
        } else {
            Match::Yes
        })
}

/// A derived NAT accept: it matches no more than the translation changed the
/// tuple (`ct status dnat`). A translation that changes the port is already
/// unknown, so only a kept port reaches it.
fn accept_match(operation: &PlanOperation, packet: &Packet) -> Match {
    let PlanOperation::EnsureTranslationAccept {
        source_interfaces,
        source_subnets,
        original_destinations,
        protocol,
        original_ports,
        to_address,
        redirect_targets,
        translated_ports,
        ..
    } = operation
    else {
        return Match::No;
    };
    let targets = match to_address {
        Some(address) => vec![IpNet::from(IpAddr::V4(*address))],
        None => redirect_targets.clone(),
    };
    let contains = |ranges: &[PortRange]| {
        ranges
            .iter()
            .any(|range| (range.start..=range.end).contains(&packet.port))
    };
    // A shifted range pairs different ports, never a kept one.
    let shifted = original_ports != translated_ports
        && !matches!(translated_ports.as_slice(), [one] if one.start == one.end);
    source_match(source_subnets, packet.source)
        .min(interface_match(source_interfaces, &packet.ingress))
        .min(if original_destinations.is_empty() {
            Match::Yes
        } else {
            address_match(original_destinations, &[packet.original])
        })
        .min(address_match(&targets, &packet.destinations))
        .min(packet.translated)
        .min(Match::from(
            *protocol == Protocol::Tcp
                && !shifted
                && contains(original_ports)
                && contains(translated_ports),
        ))
}
