use manyfw_core::host::{
    AddressScope, CollectionInterval, HostSourceError, InterfaceAddress, InterfaceState, IpFamily,
    Limitation, NetworkInterface, NetworkRoute, RouteType, SocketListener, SocketOwner,
    TransportProtocol,
};
use netlink_packet_core::Nla as _;
use netlink_packet_core_v07::{
    NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    address::{AddressAttribute, AddressScope as KernelAddressScope},
    link::{LinkAttribute, LinkFlags, LinkInfo, LinkMessage, State as KernelLinkState},
    route::{RouteAddress, RouteAttribute, RouteType as KernelRouteType},
};
use netlink_packet_sock_diag::{
    SockDiagMessage,
    constants::{AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP, TCP_LISTEN},
    inet::{
        ExtensionFlags, InetRequest, InetResponse, InetResponseHeader, SocketId, StateFlags,
        nlas::Nla,
    },
};
use netlink_sys::{
    Socket, SocketAddr,
    protocols::{NETLINK_ROUTE, NETLINK_SOCK_DIAG},
};
use rtnetlink::{RouteMessageBuilder, packet_core as route_netlink};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd as _,
    time::{Duration, Instant},
};

use crate::management::TcpSocket;
use crate::{SourceDump, now_millis};

/// The most details one dump names, so a host full of one unusual route
/// cannot flood an observation or a refusal.
const MAX_DETAILS: usize = 8;

fn bound_details(details: &mut Vec<String>) {
    if details.len() > MAX_DETAILS {
        let hidden = details.len() - MAX_DETAILS;
        details.truncate(MAX_DETAILS);
        details.push(format!("{hidden} more not shown"));
    }
}

/// What failed, for a diagnostic.
pub(crate) fn describe_error(error: &HostSourceError) -> String {
    match error {
        HostSourceError::Unavailable => "unavailable".into(),
        HostSourceError::PermissionDenied => "permission denied".into(),
        HostSourceError::Interrupted => "interrupted".into(),
        HostSourceError::Malformed(reason) | HostSourceError::Other(reason) => reason.clone(),
        HostSourceError::SourcesFailed { fallback, .. } => describe_error(fallback),
    }
}

fn record_dump<T>(
    records: Vec<T>,
    partial: bool,
    detail: &str,
    interval: CollectionInterval,
) -> SourceDump<T> {
    SourceDump {
        records,
        partial,
        limitations: if partial {
            vec![Limitation::MalformedSource]
        } else {
            Vec::new()
        },
        details: if partial {
            vec![detail.into()]
        } else {
            Vec::new()
        },
        interval,
    }
}

pub(crate) fn interfaces() -> Result<SourceDump<NetworkInterface>, HostSourceError> {
    let ((records, partial), interval) = timed(|| map_links(dump_links()?))?;
    Ok(record_dump(
        records,
        partial,
        "a link record had no name or no index",
        interval,
    ))
}

pub(crate) fn addresses() -> Result<SourceDump<InterfaceAddress>, HostSourceError> {
    let ((records, partial), interval) = timed(|| {
        let names = interface_names(&dump_links()?);
        let request = RouteNetlinkMessage::GetAddress(Default::default());
        let messages = dump(request)?
            .into_iter()
            .map(|reply| match reply {
                RouteNetlinkMessage::NewAddress(message) => Ok(message),
                _ => Err(unexpected_reply()),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(map_addresses(messages, &names))
    })?;
    Ok(record_dump(
        records,
        partial,
        "an address record had no address, an unknown family or scope, an invalid prefix, or no interface",
        interval,
    ))
}

pub(crate) fn routes() -> Result<SourceDump<NetworkRoute>, HostSourceError> {
    let ((routes, limitations, details), interval) = timed(|| {
        let names = interface_names(&dump_links()?);
        let mut routes = Vec::new();
        let mut completed_families = 0;
        let mut limitations = Vec::new();
        let mut details = Vec::new();
        let mut first_error = None;

        for (family, request) in [
            ("IPv4", RouteMessageBuilder::<Ipv4Addr>::new().build()),
            ("IPv6", RouteMessageBuilder::<Ipv6Addr>::new().build()),
        ] {
            let mut family_records = Vec::new();
            let mut family_error = None;
            match dump_routes(request) {
                Ok(messages) => {
                    for message in messages {
                        match map_route(message, &names) {
                            Ok((route, gaps)) => {
                                if !gaps.is_empty() {
                                    limitations.push(Limitation::UnsupportedDimension);
                                    details.push(route_detail(&route, &gaps));
                                }
                                family_records.push(route);
                            }
                            Err(error) => {
                                family_error = Some(HostSourceError::Malformed(format!(
                                    "malformed route record: {}",
                                    describe_error(&error)
                                )));
                                break;
                            }
                        }
                    }
                }
                Err(error) => family_error = Some(error),
            }
            if let Some(error) = family_error {
                limitations.push(match &error {
                    HostSourceError::Malformed(_) => Limitation::MalformedSource,
                    HostSourceError::Interrupted => Limitation::CollectionInterrupted,
                    _ => Limitation::NetlinkUnavailable,
                });
                // Ahead of the per-route details, which may be bounded away.
                details.insert(
                    0,
                    format!("{family} route dump failed: {}", describe_error(&error)),
                );
                first_error.get_or_insert(error);
            } else {
                completed_families += 1;
                routes.extend(family_records);
            }
        }

        if completed_families == 0 {
            return Err(first_error.unwrap_or(HostSourceError::Unavailable));
        }
        if completed_families < 2 {
            limitations.push(Limitation::NetlinkUnavailable);
        }
        limitations.sort();
        limitations.dedup();
        bound_details(&mut details);
        Ok((routes, limitations, details))
    })?;
    let partial = !limitations.is_empty();
    Ok(SourceDump {
        records: routes,
        partial,
        limitations,
        details,
        interval,
    })
}

/// Which route a gap is about, and why the record cannot state it.
fn route_detail(route: &NetworkRoute, gaps: &[String]) -> String {
    let family = match route.family {
        IpFamily::Ipv4 => "IPv4",
        IpFamily::Ipv6 => "IPv6",
    };
    let table = route
        .table
        .map_or_else(|| "unspecified".into(), |table| table.to_string());
    format!(
        "route {}/{} table {table} type {:?} ({family}): {}",
        route.destination,
        route.prefix_length,
        route.route_type,
        gaps.join(", ")
    )
}

/// What one route says about this host's local sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalRouteFact {
    pub(crate) destination: ipnet::IpNet,
    pub(crate) table: u32,
    /// Whether it may deliver locally: `local` or `anycast`, or a type this
    /// reader does not name (counted as local, which only widens the
    /// sources).
    pub(crate) may_be_local: bool,
    /// Whether it may deliver to this host's own sockets: `local`,
    /// `broadcast`, `anycast`, `multicast`, or a type this reader does not
    /// name (counted as delivering, which only widens local delivery).
    pub(crate) delivers_locally: bool,
    /// Whether the route encapsulates, or may: then its type does not say
    /// whether this host consumes its packets.
    pub(crate) encapsulated: bool,
}

/// One family's routes for the local sources, or why they are unknown.
pub(crate) type LocalRouteDump = Result<Vec<LocalRouteFact>, String>;

/// The IPv4 and IPv6 route dumps (every table: the request is not strict,
/// so the kernel ignores its table field), read only for which prefixes
/// deliver locally. Unlike [`routes`], an attribute that does not decide
/// that never makes a family unknown.
pub(crate) fn local_routes() -> Result<[LocalRouteDump; 2], HostSourceError> {
    let (dumps, _) = timed(|| {
        let mut dumps = Vec::new();
        for request in [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ] {
            let dump = match dump_routes(request) {
                Ok(messages) => messages.iter().map(local_route_fact).collect(),
                Err(error) => Err(format!("the route dump failed: {error:?}")),
            };
            dumps.push(dump);
        }
        Ok(dumps)
    })?;
    let [ipv4, ipv6]: [LocalRouteDump; 2] = dumps
        .try_into()
        .map_err(|_| HostSourceError::Malformed("route dumps".into()))?;
    Ok([ipv4, ipv6])
}

/// The local-delivery facts of one route: its type, table, and destination.
/// Every other attribute (preferred source, preference, cache information,
/// metrics, metric, gateways and next hops, output interface, expiry, realm,
/// marks) selects a path or a source among local addresses and never makes a
/// prefix local.
///
/// Encapsulation (seg6local, ILA) can make this host consume a packet of a
/// route that is not of type local, so it is reported: the delivery of such a
/// prefix is unresolved, neither local nor not (see
/// [`may_be_encapsulated`]). The route observation (`map_route`) marks the
/// same record partial, so no plan is made over it.
pub(crate) fn local_route_fact(
    message: &netlink_packet_route::route::RouteMessage,
) -> Result<LocalRouteFact, String> {
    let unspecified = match message.header.address_family {
        AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        other => return Err(format!("a route of address family {other:?}")),
    };
    let mut destination = unspecified;
    let mut table = u32::from(message.header.table);
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(value) => {
                destination = route_address(value)
                    .filter(|address| address.is_ipv4() == unspecified.is_ipv4())
                    .ok_or_else(|| format!("a route destination {value:?}"))?;
            }
            RouteAttribute::Table(value) => table = *value,
            _ => {}
        }
    }
    let prefix = message.header.destination_prefix_length;
    let destination = ipnet::IpNet::new(destination, prefix)
        .map_err(|_| format!("a route prefix length {prefix} for {destination}"))?;
    let may_be_local = !matches!(
        message.header.kind,
        KernelRouteType::Unicast
            | KernelRouteType::Broadcast
            | KernelRouteType::Multicast
            | KernelRouteType::BlackHole
            | KernelRouteType::Unreachable
            | KernelRouteType::Prohibit
            | KernelRouteType::Throw
    );
    let delivers_locally = !matches!(
        message.header.kind,
        KernelRouteType::Unicast
            | KernelRouteType::BlackHole
            | KernelRouteType::Unreachable
            | KernelRouteType::Prohibit
            | KernelRouteType::Throw
    );
    Ok(LocalRouteFact {
        destination,
        table,
        may_be_local,
        delivers_locally,
        encapsulated: may_be_encapsulated(message),
    })
}

/// The route or one of its next hops carries encapsulation, or it goes through
/// a nexthop object the record does not expand (`nexthop_compat_mode` off), so
/// that none can be ruled out.
fn may_be_encapsulated(message: &netlink_packet_route::route::RouteMessage) -> bool {
    let encapsulates = |attribute: &RouteAttribute| {
        matches!(
            attribute,
            RouteAttribute::EncapType(_) | RouteAttribute::Encap(_)
        )
    };
    let attributes = &message.attributes;
    attributes.iter().any(|attribute| match attribute {
        RouteAttribute::MultiPath(hops) => hops
            .iter()
            .any(|hop| hop.attributes.iter().any(encapsulates)),
        other => encapsulates(other),
    }) || (attributes
        .iter()
        .any(|attribute| matches!(attribute, RouteAttribute::NhId(_)))
        && !next_hop_stated_or_unused(message))
}

/// A route through a nexthop object states its next hop itself only while
/// `net.ipv4.nexthop_compat_mode` expands it into the record: `RTA_OIF` (with
/// the gateway and encapsulation) for one next hop, `RTA_MULTIPATH` for a
/// group, which is partial by its own name. A route that discards or passes on
/// needs none.
fn next_hop_stated_or_unused(message: &netlink_packet_route::route::RouteMessage) -> bool {
    matches!(
        message.header.kind,
        KernelRouteType::BlackHole
            | KernelRouteType::Unreachable
            | KernelRouteType::Prohibit
            | KernelRouteType::Throw
    ) || message.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            RouteAttribute::Oif(1..) | RouteAttribute::MultiPath(_)
        )
    })
}

/// This host's addresses, or why the dump is incomplete.
pub(crate) fn local_address_dump() -> Result<Vec<InterfaceAddress>, String> {
    let dump = addresses().map_err(|error| format!("the address dump failed: {error:?}"))?;
    if dump.partial || !dump.limitations.is_empty() {
        return Err(format!(
            "the address dump is partial ({:?}): a record had no address, an unknown family, an invalid prefix, or no interface",
            dump.limitations
        ));
    }
    Ok(dump.records)
}

pub(crate) fn listeners() -> Result<SourceDump<SocketListener>, HostSourceError> {
    let started_at = now_millis();
    let mut records = Vec::new();
    let mut completed_queries = 0;
    let mut first_error = None;
    for (family, protocol, state_filter) in [
        (AF_INET, IPPROTO_TCP, StateFlags::LISTEN),
        (AF_INET6, IPPROTO_TCP, StateFlags::LISTEN),
        (AF_INET, IPPROTO_UDP, StateFlags::all()),
        (AF_INET6, IPPROTO_UDP, StateFlags::all()),
    ] {
        match dump_sockets(family, protocol, state_filter, |response| {
            map_socket_response(response.header, family, protocol)
        }) {
            Ok(mut sockets) => {
                completed_queries += 1;
                records.append(&mut sockets);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if completed_queries == 0 {
        return Err(first_error.unwrap_or(HostSourceError::Unavailable));
    }
    let partial = completed_queries < 4;
    let finished_at = now_millis();
    Ok(SourceDump {
        records,
        partial,
        limitations: if partial {
            vec![Limitation::SocketDiagnosticsUnavailable]
        } else {
            Vec::new()
        },
        details: first_error
            .map(|error| vec![format!("a socket dump failed: {}", describe_error(&error))])
            .unwrap_or_default(),
        interval: CollectionInterval {
            started_at,
            finished_at,
        },
    })
}

fn dump_links() -> Result<Vec<LinkMessage>, HostSourceError> {
    let request = RouteNetlinkMessage::GetLink(Default::default());
    dump(request)?
        .into_iter()
        .map(|reply| match reply {
            RouteNetlinkMessage::NewLink(message) => Ok(message),
            _ => Err(unexpected_reply()),
        })
        .collect()
}

fn dump_routes(
    request: netlink_packet_route::route::RouteMessage,
) -> Result<Vec<netlink_packet_route::route::RouteMessage>, HostSourceError> {
    dump(RouteNetlinkMessage::GetRoute(request))?
        .into_iter()
        .map(|reply| match reply {
            RouteNetlinkMessage::NewRoute(message) => Ok(message),
            _ => Err(unexpected_reply()),
        })
        .collect()
}

fn unexpected_reply() -> HostSourceError {
    HostSourceError::Malformed("unexpected Netlink reply".into())
}

/// How often a dump that a concurrent change interrupted is read.
const DUMP_ATTEMPTS: u32 = 3;

/// A complete and consistent rtnetlink dump. The kernel marks one that a
/// concurrent change made inconsistent with `NLM_F_DUMP_INTR`, so the
/// replies are read with their headers. A dump still interrupted on the last
/// attempt is a failure.
fn dump(request: RouteNetlinkMessage) -> Result<Vec<RouteNetlinkMessage>, HostSourceError> {
    let deadline = Instant::now() + DUMP_DEADLINE;
    let mut attempt = 1;
    loop {
        match dump_once(request.clone(), deadline).and_then(dump_replies) {
            Err(HostSourceError::Interrupted)
                if attempt < DUMP_ATTEMPTS && Instant::now() < deadline =>
            {
                attempt += 1;
            }
            result => return result,
        }
    }
}

/// How long one receive of a dump may wait for the kernel.
const DUMP_RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one dump may take, its attempts together. A healthy one takes well
/// under a second; this is two unanswered receives, and Apply and the boot
/// restore read dumps with the transaction lock held.
const DUMP_DEADLINE: Duration = Duration::from_secs(10);

/// How long the next receive of a dump with `left` of its deadline may wait;
/// `None` once it is spent. Never zero, which `SO_RCVTIMEO` reads as none.
fn receive_wait(left: Duration) -> Option<Duration> {
    (left >= Duration::from_millis(1)).then(|| left.min(DUMP_RECEIVE_TIMEOUT))
}

/// Bounds the next receive on `socket`; past the deadline the dump is an
/// interrupted one.
fn bound_receive(socket: &Socket, deadline: Instant) -> Result<(), HostSourceError> {
    let wait = receive_wait(deadline.saturating_duration_since(Instant::now()))
        .ok_or(HostSourceError::Interrupted)?;
    set_receive_timeout(socket, wait)
}

/// A dump that lost messages (`ENOBUFS`) or whose next part did not come in
/// time (`EAGAIN`) is an interrupted one.
fn map_receive_error(error: io::Error) -> HostSourceError {
    if error.raw_os_error() == Some(libc::ENOBUFS) || error.kind() == io::ErrorKind::WouldBlock {
        HostSourceError::Interrupted
    } else {
        map_io_error(error)
    }
}

fn set_receive_timeout(socket: &Socket, timeout: Duration) -> Result<(), HostSourceError> {
    let value = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: the descriptor is open for the life of `socket`, and the value
    // and its length describe one `timeval` that outlives the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(map_io_error(io::Error::last_os_error()))
    }
}

/// One whole datagram of an rtnetlink dump. An interrupted dump is read
/// again, then is a failure.
fn receive_dump(socket: &Socket) -> Result<(Vec<u8>, SocketAddr), HostSourceError> {
    // Sized from a peek, so a long datagram is never cut short.
    socket.recv_from_full().map_err(map_receive_error)
}

/// One dump's replies off a socket of this process. It does not go through
/// netlink-proto (rtnetlink's connection), which logs and drops a message it
/// cannot decode and still delivers the `Done`: a lost route, address or
/// link would then read as a complete dump.
fn dump_once(
    request: RouteNetlinkMessage,
    deadline: Instant,
) -> Result<Vec<route_netlink::NetlinkMessage<RouteNetlinkMessage>>, HostSourceError> {
    const SEQUENCE: u32 = 1;
    let mut socket = Socket::new(NETLINK_ROUTE).map_err(map_io_error)?;
    socket.bind_auto().map_err(map_io_error)?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .map_err(map_io_error)?;
    let mut message = route_netlink::NetlinkMessage::from(request);
    message.header.flags = route_netlink::NLM_F_REQUEST | route_netlink::NLM_F_DUMP;
    message.header.sequence_number = SEQUENCE;
    message.finalize();
    let mut buffer = vec![0; message.buffer_len()];
    message.serialize(&mut buffer);
    socket.send(&buffer, 0).map_err(map_io_error)?;

    let mut replies = Vec::new();
    loop {
        bound_receive(&socket, deadline)?;
        let (datagram, sender) = receive_dump(&socket)?;
        // Only the kernel answers a dump.
        if sender.port_number() != 0 {
            continue;
        }
        if datagram.is_empty() {
            return Err(HostSourceError::Interrupted);
        }
        if decode_datagram(&datagram, SEQUENCE, &mut replies)? {
            return Ok(replies);
        }
    }
}

/// Appends one datagram's messages, `true` once the reply is complete
/// (`Done` or an error). Anything that cannot be read in full fails: the
/// dump it belongs to is missing something.
fn decode_datagram(
    datagram: &[u8],
    sequence: u32,
    replies: &mut Vec<route_netlink::NetlinkMessage<RouteNetlinkMessage>>,
) -> Result<bool, HostSourceError> {
    use route_netlink::NetlinkPayload;
    let mut offset = 0;
    while offset < datagram.len() {
        let rest = &datagram[offset..];
        let message = route_netlink::NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest)
            .map_err(|error| {
                let message_type = rest
                    .get(4..6)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map_or_else(
                        || "unreadable".into(),
                        |bytes| u16::from_ne_bytes(bytes).to_string(),
                    );
                let reason = error.to_string().chars().take(120).collect::<String>();
                HostSourceError::Malformed(format!(
                    "netlink message type {message_type} could not be decoded: {reason}"
                ))
            })?;
        if message.header.sequence_number != sequence {
            return Err(HostSourceError::Malformed(format!(
                "a netlink reply with sequence number {} answers no request",
                message.header.sequence_number
            )));
        }
        let length = message.header.length as usize;
        if length < 16 || length > rest.len() {
            return Err(HostSourceError::Malformed(format!(
                "netlink message of invalid length {length} could not be decoded"
            )));
        }
        let complete = matches!(
            message.payload,
            NetlinkPayload::Done(_) | NetlinkPayload::Error(_)
        );
        replies.push(message);
        if complete {
            return Ok(true);
        }
        offset += length.next_multiple_of(4);
    }
    Ok(false)
}

/// The objects of one dump's replies, which must end with its `Done`.
fn dump_replies(
    replies: Vec<route_netlink::NetlinkMessage<RouteNetlinkMessage>>,
) -> Result<Vec<RouteNetlinkMessage>, HostSourceError> {
    use route_netlink::NetlinkPayload;
    let mut objects = Vec::new();
    let mut complete = false;
    for reply in replies {
        // Set on a part of the dump or only on its `Done`.
        if reply.header.flags & route_netlink::NLM_F_DUMP_INTR != 0 {
            return Err(HostSourceError::Interrupted);
        }
        match reply.payload {
            NetlinkPayload::InnerMessage(object) => objects.push(object),
            NetlinkPayload::Done(done) if done.code != 0 => return Err(map_errno(done.code)),
            NetlinkPayload::Done(_) => complete = true,
            NetlinkPayload::Error(error) => {
                if let Some(code) = error.code {
                    return Err(map_errno(code.get()));
                }
            }
            NetlinkPayload::Noop => {}
            _ => return Err(HostSourceError::Interrupted),
        }
    }
    if complete {
        Ok(objects)
    } else {
        Err(HostSourceError::Interrupted)
    }
}

fn map_links(messages: Vec<LinkMessage>) -> Result<(Vec<NetworkInterface>, bool), HostSourceError> {
    let mut records = Vec::new();
    let mut partial = false;
    for message in messages {
        let name = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfName(value) => Some(value.clone()),
                _ => None,
            });
        let Some(name) = name else {
            partial = true;
            continue;
        };
        if message.header.index == 0 || name.is_empty() {
            partial = true;
            continue;
        }
        let operational_state = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::OperState(state) => Some(map_link_state(*state)),
                _ => None,
            });
        records.push(NetworkInterface {
            master: message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::Controller(index) if *index != 0 => Some(*index),
                    _ => None,
                }),
            index: message.header.index,
            name,
            administrative_state: if message.header.flags.contains(LinkFlags::Up) {
                InterfaceState::Up
            } else {
                InterfaceState::Down
            },
            operational_state: operational_state.unwrap_or(InterfaceState::Unknown),
            kind: message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::LinkInfo(infos) => infos.iter().find_map(|info| match info {
                        LinkInfo::Kind(kind) => Some(kind.to_string()),
                        _ => None,
                    }),
                    _ => None,
                }),
        });
    }
    Ok((records, partial))
}

fn map_link_state(state: KernelLinkState) -> InterfaceState {
    match state {
        KernelLinkState::Up => InterfaceState::Up,
        KernelLinkState::Down | KernelLinkState::LowerLayerDown | KernelLinkState::NotPresent => {
            InterfaceState::Down
        }
        KernelLinkState::Unknown | KernelLinkState::Testing | KernelLinkState::Dormant => {
            InterfaceState::Unknown
        }
        KernelLinkState::Other(_) => InterfaceState::Unknown,
        _ => InterfaceState::Unknown,
    }
}

fn interface_names(messages: &[LinkMessage]) -> BTreeMap<u32, String> {
    messages
        .iter()
        .filter_map(|message| {
            if message.header.index == 0 {
                return None;
            }
            message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    LinkAttribute::IfName(name) => Some((message.header.index, name.clone())),
                    _ => None,
                })
        })
        .collect()
}

fn map_addresses(
    messages: Vec<netlink_packet_route::address::AddressMessage>,
    names: &BTreeMap<u32, String>,
) -> (Vec<InterfaceAddress>, bool) {
    let mut records = Vec::new();
    let mut partial = false;
    for message in messages {
        let address = message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Local(value) => Some(*value),
                _ => None,
            })
            .or_else(|| {
                message
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        AddressAttribute::Address(value) => Some(*value),
                        _ => None,
                    })
            });
        let Some(address) = address else {
            partial = true;
            continue;
        };
        let family_matches = matches!(
            (message.header.family, address),
            (AddressFamily::Inet, IpAddr::V4(_)) | (AddressFamily::Inet6, IpAddr::V6(_))
        );
        let prefix_is_valid = match address {
            IpAddr::V4(_) => message.header.prefix_len <= 32,
            IpAddr::V6(_) => message.header.prefix_len <= 128,
        };
        let Some(scope) = address_scope(message.header.scope) else {
            partial = true;
            continue;
        };
        if message.header.index == 0 || !family_matches || !prefix_is_valid {
            partial = true;
            continue;
        }
        records.push(InterfaceAddress {
            interface_index: Some(message.header.index),
            interface_name: names.get(&message.header.index).cloned(),
            address,
            prefix_length: Some(message.header.prefix_len),
            scope,
        });
    }
    (records, partial)
}

pub(crate) fn map_route(
    message: netlink_packet_route::route::RouteMessage,
    names: &BTreeMap<u32, String>,
) -> Result<(NetworkRoute, Vec<String>), HostSourceError> {
    let family = match message.header.address_family {
        AddressFamily::Inet => IpFamily::Ipv4,
        AddressFamily::Inet6 => IpFamily::Ipv6,
        _ => {
            return Err(HostSourceError::Malformed(
                "unsupported route address family".into(),
            ));
        }
    };
    let mut destination = None;
    let mut gateway = None;
    let mut interface_index = None;
    let mut table = (message.header.table != 0).then_some(u32::from(message.header.table));
    let mut metric = None;
    // What the record cannot state; any entry marks the route partial.
    let mut gaps = Vec::new();
    // A TOS selector or a source prefix (source-specific routing) limits
    // which packets the route applies to; `NetworkRoute` cannot state it.
    if message.header.tos != 0 {
        gaps.push(format!("type of service {:#x}", message.header.tos));
    }
    if message.header.source_prefix_length != 0 {
        gaps.push(format!(
            "source prefix length {}",
            message.header.source_prefix_length
        ));
    }
    let next_hop_stated_or_unused = next_hop_stated_or_unused(&message);
    for attribute in message.attributes {
        match attribute {
            RouteAttribute::Destination(value) => {
                destination = route_address(&value);
                if destination.is_none() {
                    return Err(HostSourceError::Malformed(
                        "unsupported route destination address".into(),
                    ));
                }
            }
            RouteAttribute::Gateway(value) => {
                gateway = route_address(&value);
                if gateway.is_none() {
                    gaps.push("unreadable gateway (RTA_GATEWAY)".into());
                }
            }
            RouteAttribute::Oif(value) => {
                if value == 0 {
                    gaps.push("output interface index 0".into());
                } else {
                    interface_index = Some(value);
                }
            }
            RouteAttribute::Table(value) => table = Some(value),
            RouteAttribute::Priority(value) => metric = Some(value),
            // The ID names no path of its own and no consumer reads it.
            RouteAttribute::NhId(_) if next_hop_stated_or_unused => {}
            RouteAttribute::NhId(_) => gaps.push(format!(
                "attribute RTA_NH_ID ({}) without RTA_OIF: the next hop is not stated in the \
                 record (see net.ipv4.nexthop_compat_mode)",
                attribute.kind()
            )),
            // Never change the destination, table, type, gateway, output
            // interface or metric the record states, so no consumer's
            // decision depends on them (the soundness argument per attribute
            // is in docs/specs/issue-4-host-discovery.md): the preferred
            // source picks one of this host's own addresses for locally
            // generated traffic; the router preference, cache information
            // (use counters, expiry), expiry and metrics (MTU, hop limit,
            // congestion parameters) describe or rank the route without
            // selecting another path.
            RouteAttribute::PrefSource(_)
            | RouteAttribute::Preference(_)
            | RouteAttribute::CacheInfo(_)
            | RouteAttribute::Expires(_)
            | RouteAttribute::MulticastExpires(_)
            | RouteAttribute::Metrics(_) => {}
            // Every other attribute selects a path the record cannot state
            // (multipath next hops, a gateway of another
            // family, encapsulation, MPLS, a source prefix) or is a route-get
            // selector, a realm, multicast-forwarding statistics, or unknown:
            // the record is kept and its dimension marked partial, so no plan
            // is made over it. None of them is on an ordinary route's dump.
            // Encapsulation also leaves the live local delivery of the prefix
            // unresolved (`local_route_fact`).
            other => gaps.push(format!(
                "attribute {} ({})",
                route_attribute_name(other.kind()),
                other.kind()
            )),
        }
    }
    let destination = destination.unwrap_or(match family {
        IpFamily::Ipv4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpFamily::Ipv6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    let route_type = match message.header.kind {
        KernelRouteType::Unicast => RouteType::Unicast,
        KernelRouteType::Local => RouteType::Local,
        KernelRouteType::Broadcast => RouteType::Broadcast,
        KernelRouteType::Anycast => RouteType::Anycast,
        KernelRouteType::Multicast => RouteType::Multicast,
        KernelRouteType::BlackHole => RouteType::Blackhole,
        KernelRouteType::Unreachable => RouteType::Unreachable,
        KernelRouteType::Prohibit => RouteType::Prohibit,
        KernelRouteType::Throw => RouteType::Throw,
        // `unspec`, `nat`, `xresolve`, or a type this reader does not know.
        other => {
            gaps.push(format!("unclassified route type {other:?}"));
            RouteType::Other
        }
    };
    let interface_name = interface_index.and_then(|index| names.get(&index).cloned());
    Ok((
        NetworkRoute {
            family,
            destination,
            prefix_length: message.header.destination_prefix_length,
            gateway,
            interface_index,
            interface_name,
            table,
            metric,
            route_type,
        },
        gaps,
    ))
}

/// The `rtnetlink.h` name of a route attribute number.
fn route_attribute_name(kind: u16) -> &'static str {
    const NAMES: [&str; 32] = [
        "RTA_UNSPEC",
        "RTA_DST",
        "RTA_SRC",
        "RTA_IIF",
        "RTA_OIF",
        "RTA_GATEWAY",
        "RTA_PRIORITY",
        "RTA_PREFSRC",
        "RTA_METRICS",
        "RTA_MULTIPATH",
        "RTA_PROTOINFO",
        "RTA_FLOW",
        "RTA_CACHEINFO",
        "RTA_SESSION",
        "RTA_MP_ALGO",
        "RTA_TABLE",
        "RTA_MARK",
        "RTA_MFC_STATS",
        "RTA_VIA",
        "RTA_NEWDST",
        "RTA_PREF",
        "RTA_ENCAP_TYPE",
        "RTA_ENCAP",
        "RTA_EXPIRES",
        "RTA_PAD",
        "RTA_UID",
        "RTA_TTL_PROPAGATE",
        "RTA_IP_PROTO",
        "RTA_SPORT",
        "RTA_DPORT",
        "RTA_NH_ID",
        "RTA_FLOWLABEL",
    ];
    NAMES
        .get(usize::from(kind))
        .copied()
        .unwrap_or("RTA_UNKNOWN")
}

fn route_address(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(value) => Some(IpAddr::V4(*value)),
        RouteAddress::Inet6(value) => Some(IpAddr::V6(*value)),
        RouteAddress::Mpls(_) | RouteAddress::Other(_) => None,
        _ => None,
    }
}

fn address_scope(scope: KernelAddressScope) -> Option<AddressScope> {
    match scope {
        KernelAddressScope::Universe => Some(AddressScope::Universe),
        KernelAddressScope::Link => Some(AddressScope::Link),
        KernelAddressScope::Host => Some(AddressScope::Host),
        KernelAddressScope::Site | KernelAddressScope::Nowhere | KernelAddressScope::Other(_) => {
            Some(AddressScope::Unknown)
        }
        _ => Some(AddressScope::Unknown),
    }
}

/// Every TCP socket of both families in every state, with its tuple. Either
/// family's failure fails the whole read.
pub(crate) fn tcp_sockets() -> Result<Vec<TcpSocket>, HostSourceError> {
    let mut sockets = Vec::new();
    for family in [AF_INET, AF_INET6] {
        sockets.append(&mut dump_sockets(
            family,
            IPPROTO_TCP,
            StateFlags::all(),
            |response| Ok(Some(map_tcp_socket(response))),
        )?);
    }
    Ok(sockets)
}

fn map_tcp_socket(response: InetResponse) -> TcpSocket {
    let id = response.header.socket_id;
    TcpSocket {
        local: std::net::SocketAddr::new(id.source_address, id.source_port),
        peer: std::net::SocketAddr::new(id.destination_address, id.destination_port),
        listening: response.header.state == TCP_LISTEN,
        inode: response.header.inode,
        v6_only: response.nlas.iter().find_map(|nla| match nla {
            Nla::SkV6Only(v6_only) => Some(*v6_only),
            _ => None,
        }),
        // `idiag_if` is the socket's bound device.
        device_bound: id.interface_id != 0,
    }
}

/// One datagram of a socket diagnostic dump, within its deadline.
fn receive_sockets(
    socket: &Socket,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<usize, HostSourceError> {
    bound_receive(socket, deadline)?;
    socket
        .recv(&mut &mut buffer[..], 0)
        .map_err(map_receive_error)
}

fn dump_sockets<T>(
    family: u8,
    protocol: u8,
    states: StateFlags,
    map: impl Fn(InetResponse) -> Result<Option<T>, HostSourceError>,
) -> Result<Vec<T>, HostSourceError> {
    let mut socket = Socket::new(NETLINK_SOCK_DIAG).map_err(map_io_error)?;
    socket.bind_auto().map_err(map_io_error)?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .map_err(map_io_error)?;

    let socket_id = if family == AF_INET {
        SocketId::new_v4()
    } else {
        SocketId::new_v6()
    };
    let request = InetRequest {
        family,
        protocol,
        extensions: ExtensionFlags::empty(),
        states,
        socket_id,
    };
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    let mut packet = NetlinkMessage::new(header, SockDiagMessage::InetRequest(request).into());
    packet.finalize();
    let mut request_buffer = vec![0; packet.buffer_len()];
    packet.serialize(&mut request_buffer);
    socket.send(&request_buffer, 0).map_err(map_io_error)?;

    let mut listeners = Vec::new();
    let mut receive_buffer = vec![0; 65536];
    let deadline = Instant::now() + DUMP_DEADLINE;
    loop {
        let size = receive_sockets(&socket, &mut receive_buffer, deadline)?;
        if size == 0 {
            return Err(HostSourceError::Interrupted);
        }
        let mut offset = 0;
        while offset < size {
            let message =
                NetlinkMessage::<SockDiagMessage>::deserialize(&receive_buffer[offset..size])
                    .map_err(|_| {
                        HostSourceError::Malformed("malformed socket diagnostic response".into())
                    })?;
            let length = message.header.length as usize;
            if length == 0 || offset.saturating_add(length) > size {
                return Err(HostSourceError::Malformed(
                    "invalid socket diagnostic message length".into(),
                ));
            }
            match message.payload {
                NetlinkPayload::Noop => {}
                NetlinkPayload::Done(done) => {
                    if done.code != 0 {
                        return Err(map_errno(done.code));
                    }
                    return Ok(listeners);
                }
                NetlinkPayload::Error(error) => {
                    return Err(error.code.map(|code| map_errno(code.get())).unwrap_or_else(
                        || HostSourceError::Other("socket diagnostic request failed".into()),
                    ));
                }
                NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) => {
                    if let Some(listener) = map(*response)? {
                        listeners.push(listener);
                    }
                }
                NetlinkPayload::Overrun(_) => {
                    return Err(HostSourceError::Other(
                        "socket diagnostic response overrun".into(),
                    ));
                }
                NetlinkPayload::InnerMessage(_) => {
                    return Err(HostSourceError::Malformed(
                        "unexpected socket diagnostic response".into(),
                    ));
                }
                _ => {
                    return Err(HostSourceError::Malformed(
                        "unsupported socket diagnostic response".into(),
                    ));
                }
            }
            offset += length;
        }
    }
}

fn map_socket_response(
    response: InetResponseHeader,
    requested_family: u8,
    protocol: u8,
) -> Result<Option<SocketListener>, HostSourceError> {
    if response.family != requested_family {
        return Err(HostSourceError::Malformed(
            "socket diagnostics returned the wrong address family".into(),
        ));
    }
    if protocol == IPPROTO_TCP && response.state != TCP_LISTEN {
        return Ok(None);
    }
    let socket_id = response.socket_id;
    if socket_id.source_port == 0 {
        return Ok(None);
    }
    let transport = match protocol {
        IPPROTO_TCP => TransportProtocol::Tcp,
        IPPROTO_UDP => TransportProtocol::Udp,
        _ => {
            return Err(HostSourceError::Malformed(
                "unsupported socket protocol".into(),
            ));
        }
    };
    let family = match requested_family {
        AF_INET => IpFamily::Ipv4,
        AF_INET6 => IpFamily::Ipv6,
        _ => {
            return Err(HostSourceError::Malformed(
                "unsupported socket family".into(),
            ));
        }
    };
    if socket_id.source_address.is_ipv4() != (family == IpFamily::Ipv4) {
        return Err(HostSourceError::Malformed(
            "socket diagnostics address did not match its family".into(),
        ));
    }
    Ok(Some(SocketListener {
        protocol: transport,
        family,
        wildcard: socket_id.source_address.is_unspecified(),
        address: socket_id.source_address,
        port: socket_id.source_port,
        interface_index: None,
        interface_name: None,
        owner: SocketOwner::Unknown,
    }))
}

fn map_io_error(error: io::Error) -> HostSourceError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => HostSourceError::Unavailable,
        io::ErrorKind::PermissionDenied => HostSourceError::PermissionDenied,
        io::ErrorKind::Interrupted => HostSourceError::Interrupted,
        _ => HostSourceError::Other("read-only kernel query failed".into()),
    }
}

fn map_errno(code: i32) -> HostSourceError {
    let errno = code.saturating_abs();
    map_io_error(io::Error::from_raw_os_error(errno))
}

fn timed<T>(
    query: impl FnOnce() -> Result<T, HostSourceError>,
) -> Result<(T, CollectionInterval), HostSourceError> {
    let started_at = now_millis();
    let result = query()?;
    Ok((
        result,
        CollectionInterval {
            started_at,
            finished_at: now_millis(),
        },
    ))
}

#[cfg(test)]
mod tests;
