use futures_util::StreamExt;
use manyfw_core::host::{
    AddressScope, CollectionInterval, HostSourceError, InterfaceAddress, InterfaceState, IpFamily,
    Limitation, NetworkInterface, NetworkRoute, RouteType, SocketListener, SocketOwner,
    TransportProtocol,
};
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
    inet::{ExtensionFlags, InetRequest, InetResponseHeader, SocketId, StateFlags},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_SOCK_DIAG};
use rtnetlink::{Handle, RouteMessageBuilder, new_connection, packet_core as route_netlink};
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tokio::runtime::Builder;

use crate::management::TcpSocket;
use crate::{SourceDump, now_millis};

pub(crate) fn interfaces() -> Result<SourceDump<NetworkInterface>, HostSourceError> {
    let ((records, partial), interval) =
        run_rtnetlink(|handle| async move { map_links(dump_links(handle).await?) })?;
    Ok(SourceDump {
        records,
        partial,
        limitations: if partial {
            vec![Limitation::MalformedSource]
        } else {
            Vec::new()
        },
        interval,
    })
}

pub(crate) fn addresses() -> Result<SourceDump<InterfaceAddress>, HostSourceError> {
    let ((records, partial), interval) = run_rtnetlink(|handle| async move {
        let links = dump_links(handle.clone()).await?;
        let names = interface_names(&links);
        let request = RouteNetlinkMessage::GetAddress(Default::default());
        let messages = dump(handle, request)
            .await?
            .into_iter()
            .map(|reply| match reply {
                RouteNetlinkMessage::NewAddress(message) => Ok(message),
                _ => Err(unexpected_reply()),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(map_addresses(messages, &names))
    })?;
    Ok(SourceDump {
        records,
        partial,
        limitations: if partial {
            vec![Limitation::MalformedSource]
        } else {
            Vec::new()
        },
        interval,
    })
}

pub(crate) fn routes() -> Result<SourceDump<NetworkRoute>, HostSourceError> {
    let ((routes, limitations), interval) = run_rtnetlink(|handle| async move {
        let names = interface_names(&dump_links(handle.clone()).await?);
        let mut routes = Vec::new();
        let mut completed_families = 0;
        let mut limitations = Vec::new();
        let mut first_error = None;

        for request in [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ] {
            let mut family_records = Vec::new();
            let mut family_error = None;
            match dump_routes(handle.clone(), request).await {
                Ok(messages) => {
                    for message in messages {
                        match map_route(message, &names) {
                            Ok((route, incomplete)) => {
                                if incomplete {
                                    limitations.push(Limitation::UnsupportedDimension);
                                }
                                family_records.push(route);
                            }
                            Err(_) => {
                                family_error = Some(HostSourceError::Malformed(
                                    "malformed route record".into(),
                                ));
                                break;
                            }
                        }
                    }
                }
                Err(error) => family_error = Some(error),
            }
            if let Some(error) = family_error {
                limitations.push(if matches!(&error, HostSourceError::Malformed(_)) {
                    Limitation::MalformedSource
                } else {
                    Limitation::NetlinkUnavailable
                });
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
        Ok((routes, limitations))
    })?;
    let partial = !limitations.is_empty();
    Ok(SourceDump {
        records: routes,
        partial,
        limitations,
        interval,
    })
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
}

/// One family's routes for the local sources, or why they are unknown.
pub(crate) type LocalRouteDump = Result<Vec<LocalRouteFact>, String>;

/// The IPv4 and IPv6 route dumps (every table: the request is not strict,
/// so the kernel ignores its table field), read only for which prefixes
/// deliver locally. Unlike [`routes`], an attribute that does not decide
/// that never makes a family unknown.
pub(crate) fn local_routes() -> Result<[LocalRouteDump; 2], HostSourceError> {
    let (dumps, _) = run_rtnetlink(|handle| async move {
        let mut dumps = Vec::new();
        for request in [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ] {
            let dump = match dump_routes(handle.clone(), request).await {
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
/// metrics, metric, gateways and next hops, output interface, expiry,
/// encapsulation, realm, marks) selects a path or a source among local
/// addresses and never makes a prefix local.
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
        match dump_sockets(family, protocol, state_filter, |header| {
            map_socket_response(header, family, protocol)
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
        interval: CollectionInterval {
            started_at,
            finished_at,
        },
    })
}

async fn dump_links(handle: Handle) -> Result<Vec<LinkMessage>, HostSourceError> {
    let request = RouteNetlinkMessage::GetLink(Default::default());
    dump(handle, request)
        .await?
        .into_iter()
        .map(|reply| match reply {
            RouteNetlinkMessage::NewLink(message) => Ok(message),
            _ => Err(unexpected_reply()),
        })
        .collect()
}

async fn dump_routes(
    handle: Handle,
    request: netlink_packet_route::route::RouteMessage,
) -> Result<Vec<netlink_packet_route::route::RouteMessage>, HostSourceError> {
    dump(handle, RouteNetlinkMessage::GetRoute(request))
        .await?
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
/// concurrent change made inconsistent with `NLM_F_DUMP_INTR`, which
/// rtnetlink's own dump streams drop, so the replies are read with their
/// headers. A dump still interrupted on the last attempt is a failure.
async fn dump(
    mut handle: Handle,
    request: RouteNetlinkMessage,
) -> Result<Vec<RouteNetlinkMessage>, HostSourceError> {
    let mut attempt = 1;
    loop {
        let mut message = route_netlink::NetlinkMessage::from(request.clone());
        message.header.flags = route_netlink::NLM_F_REQUEST | route_netlink::NLM_F_DUMP;
        let replies = handle
            .request(message)
            .map_err(|_| HostSourceError::Other("Netlink request failed".into()))?
            .collect()
            .await;
        match dump_replies(replies) {
            Err(HostSourceError::Interrupted) if attempt < DUMP_ATTEMPTS => attempt += 1,
            result => return result,
        }
    }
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
) -> Result<(NetworkRoute, bool), HostSourceError> {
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
    // A TOS selector or a source prefix (source-specific routing) limits
    // which packets the route applies to; `NetworkRoute` cannot state it.
    let mut partial = message.header.tos != 0 || message.header.source_prefix_length != 0;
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
                partial |= gateway.is_none();
            }
            RouteAttribute::Oif(value) => {
                if value == 0 {
                    partial = true;
                } else {
                    interface_index = Some(value);
                }
            }
            RouteAttribute::Table(value) => table = Some(value),
            RouteAttribute::Priority(value) => metric = Some(value),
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
            // (multipath next hops, next-hop objects, a gateway of another
            // family, encapsulation, MPLS, a source prefix) or is a route-get
            // selector, a realm, multicast-forwarding statistics, or unknown:
            // the record is kept and its dimension marked partial.
            _ => partial = true,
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
        _ => {
            partial = true;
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
        partial,
    ))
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
            |header| Ok(Some(map_tcp_socket(header))),
        )?);
    }
    Ok(sockets)
}

fn map_tcp_socket(response: InetResponseHeader) -> TcpSocket {
    let id = response.socket_id;
    TcpSocket {
        local: std::net::SocketAddr::new(id.source_address, id.source_port),
        peer: std::net::SocketAddr::new(id.destination_address, id.destination_port),
        listening: response.state == TCP_LISTEN,
        inode: response.inode,
    }
}

fn dump_sockets<T>(
    family: u8,
    protocol: u8,
    states: StateFlags,
    map: impl Fn(InetResponseHeader) -> Result<Option<T>, HostSourceError>,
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
    loop {
        let size = socket
            .recv(&mut &mut receive_buffer[..], 0)
            .map_err(map_io_error)?;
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
                    let response = *response;
                    if let Some(listener) = map(response.header)? {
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

fn run_rtnetlink<T, F, Fut>(query: F) -> Result<(T, CollectionInterval), HostSourceError>
where
    F: FnOnce(Handle) -> Fut,
    Fut: Future<Output = Result<T, HostSourceError>>,
{
    let started_at = now_millis();
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(map_io_error)?;
    let (mut connection, handle, _) = runtime
        .block_on(async { new_connection() })
        .map_err(map_io_error)?;
    // `dump` reads each dump's `Done`; rtnetlink's own streams would fail on it.
    connection.set_forward_done(true);
    runtime.spawn(connection);
    let result = runtime.block_on(query(handle))?;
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
