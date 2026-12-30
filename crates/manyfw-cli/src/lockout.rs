//! Remote-management lockout protection (ADR-0007 section 2): the pre-mutation
//! check of the planned INPUT policy against the connection the command runs
//! over, the connections open when the change committed, and where a
//! confirmation may come from. Read-only.

use manyfw_core::backend::{AddressFamily, LocalSources, PlanOperation};
use manyfw_core::host::{InterfaceAddress, NetworkInterface};
use manyfw_core::lockout::{
    HeldAddress, Listener, ListeningSocket, NewConnection, Outcome, cut_listeners,
    simulate_new_connection,
};
use manyfw_linux::management::{self, Connection, Procfs, SockDiag};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[cfg(test)]
pub(crate) mod tests;

/// The flag that skips the pre-mutation check, and nothing else.
pub(crate) const OVERRIDE_FLAG: &str = "--allow-management-change";

/// Why a connection from this host itself shows nothing about the network.
const LOCAL_HOP: &str = "comes from this host itself (loopback, one of its own addresses, or one a local route delivers here): a local hop, such as `ssh localhost`, a forward over an older connection or a tunnel agent, does not prove the remote path";

/// An error, with the reason, when what this host delivers to itself cannot
/// be read for the client's family.
fn is_local_hop(
    connection: &Connection,
    addresses: &[HeldAddress],
    delivery: &LocalSources,
) -> Result<bool, String> {
    let client = connection.client.ip().to_canonical();
    if client.is_loopback()
        || addresses
            .iter()
            .any(|held| held.address.to_canonical() == client)
    {
        return Ok(true);
    }
    let family = if client.is_ipv4() {
        AddressFamily::Ipv4
    } else {
        AddressFamily::Ipv6
    };
    if let Some((_, reason)) = delivery.unknown.iter().find(|(gap, _)| *gap == family) {
        return Err(format!("cannot read this host's local routes: {reason}"));
    }
    if delivery
        .networks
        .iter()
        .any(|network| network.contains(&client))
    {
        return Ok(true);
    }
    match delivery
        .unresolved
        .iter()
        .find(|network| network.contains(&client))
    {
        Some(network) => Err(format!(
            "it cannot be told whether this host delivers {client} to itself: a route to {network} that is encapsulated, or goes through a nexthop object the kernel does not expand (`net.ipv4.nexthop_compat_mode=0`), covers it (only the physical or serial console, with `--console`, proves the path)"
        )),
        None => Ok(false),
    }
}

/// What this command can read about the connection it runs over.
pub(crate) trait Surroundings {
    fn management_connections(&self) -> Result<Vec<Connection>, String>;
    fn open_connections(&self) -> Result<Vec<Connection>, String>;
    fn remote_access_listeners(&self) -> Result<Vec<SocketAddr>, String>;
    fn held_addresses(&self) -> Result<Vec<HeldAddress>, String>;
    /// What this host delivers to its own sockets, by address and local route.
    fn local_delivery(&self) -> LocalSources;
    /// Every listening TCP socket, whatever process holds it.
    fn listening_sockets(&self) -> Result<Vec<ListeningSocket>, String>;
    /// The names of the VRF devices; an error when the links are not all read.
    fn vrf_devices(&self) -> Result<Vec<String>, String>;
    /// The controlling terminal's name when it is a console device.
    fn console_terminal(&self) -> Result<Option<String>, String>;
}

/// The live, read-only host.
pub(crate) struct Host;

impl Surroundings for Host {
    fn management_connections(&self) -> Result<Vec<Connection>, String> {
        management::management_connections(std::process::id(), &Procfs::new(), &SockDiag)
    }

    fn open_connections(&self) -> Result<Vec<Connection>, String> {
        management::open_connections(&SockDiag)
    }

    fn remote_access_listeners(&self) -> Result<Vec<SocketAddr>, String> {
        management::remote_access_listeners(&Procfs::new(), &SockDiag)
    }

    fn held_addresses(&self) -> Result<Vec<HeldAddress>, String> {
        let (links, addresses) = manyfw_linux::link_dumps()?;
        held_from(&links, addresses)
    }

    fn local_delivery(&self) -> LocalSources {
        manyfw_linux::local_delivery()
    }

    fn listening_sockets(&self) -> Result<Vec<ListeningSocket>, String> {
        management::listening_sockets(&SockDiag)
    }

    fn vrf_devices(&self) -> Result<Vec<String>, String> {
        let (links, _) = manyfw_linux::link_dumps()?;
        Ok(vrf_names(&links))
    }

    fn console_terminal(&self) -> Result<Option<String>, String> {
        management::console_terminal(std::process::id(), &Procfs::new())
    }
}

/// An interface can only be enslaved to a VRF that is itself a link of this
/// namespace.
fn vrf_names(links: &[NetworkInterface]) -> Vec<String> {
    links
        .iter()
        .filter(|link| link.kind.as_deref() == Some("vrf"))
        .map(|link| link.name.clone())
        .collect()
}

/// The sockets that judge a changed destination address, or why nothing
/// does. With a VRF, an address this host holds is not thereby delivered to
/// from the input interface, and which socket answers is not judged.
fn listener_evidence(surroundings: &dyn Surroundings) -> Result<Vec<ListeningSocket>, String> {
    let vrfs = surroundings
        .vrf_devices()
        .map_err(|error| format!("whether a VRF device is present cannot be read: {error}"))?;
    if !vrfs.is_empty() {
        return Err(format!(
            "this host has a VRF device ({}), so whether a translated address is delivered to this host is not judged: VRF is outside the model",
            vrfs.join(", ")
        ));
    }
    surroundings
        .listening_sockets()
        .map_err(|error| format!("the listening sockets cannot be read: {error}"))
}

/// The dumped addresses under their interfaces' names, in the dump's order:
/// an interface's first IPv4 address is its primary one.
fn held_from(
    links: &[NetworkInterface],
    addresses: Vec<InterfaceAddress>,
) -> Result<Vec<HeldAddress>, String> {
    addresses
        .into_iter()
        .map(|held| {
            let interface = held.interface_name.or_else(|| {
                links
                    .iter()
                    .find(|link| Some(link.index) == held.interface_index)
                    .map(|link| link.name.clone())
            });
            Ok(HeldAddress {
                interface: interface.ok_or_else(|| {
                    format!("the interface of address {} is unknown", held.address)
                })?,
                address: held.address,
            })
        })
        .collect()
}

/// The `management` field of Apply's and the dry run's reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ManagementReport {
    /// The connections this command runs over; empty when none was found.
    pub(crate) connections: Vec<SnapshotEntry>,
    /// `new_connection_accepted`, `overridden`, or `not_detected`.
    pub(crate) check: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagementCheck {
    pub(crate) report: ManagementReport,
    pub(crate) warnings: Vec<String>,
}

/// Refuses, before anything changes, a plan that would not accept a new
/// connection like the one this command runs over. With none found, warns
/// about SSH listeners the plan closes to every source.
pub(crate) fn check_management_path(
    operations: &[PlanOperation],
    surroundings: &dyn Surroundings,
    allow_change: bool,
) -> Result<ManagementCheck, String> {
    let mut warnings = Vec::new();
    // A failure to decide refuses like a cut, unless overridden.
    let refuse = |warnings: &mut Vec<String>, reason: String| -> Result<(), String> {
        if allow_change {
            warnings.push(format!(
                "management path: {reason} ({OVERRIDE_FLAG}: applying anyway)"
            ));
            Ok(())
        } else {
            Err(format!(
                "management path: {reason}. Nothing was changed; allow the connection in the policy, or pass {OVERRIDE_FLAG} if you have another way into this host"
            ))
        }
    };
    let connections = match surroundings.management_connections() {
        Ok(connections) => connections,
        Err(error) => {
            refuse(
                &mut warnings,
                format!("cannot determine the connection this command runs over: {error}"),
            )?;
            return Ok(ManagementCheck {
                report: ManagementReport {
                    connections: Vec::new(),
                    check: "overridden",
                },
                warnings,
            });
        }
    };
    let report = |check| ManagementReport {
        connections: connections.iter().map(SnapshotEntry::from).collect(),
        check,
    };
    if connections.is_empty() {
        warnings.extend(listener_warnings(operations, surroundings));
        return Ok(ManagementCheck {
            report: report("not_detected"),
            warnings,
        });
    }
    let mut refused = false;
    match surroundings.held_addresses() {
        Err(error) => {
            refused = true;
            refuse(
                &mut warnings,
                format!("cannot read this host's addresses: {error}"),
            )?;
        }
        Ok(addresses) => {
            let delivery = surroundings.local_delivery();
            // Plan-time evidence only; nothing of it is stored.
            let listeners = listener_evidence(surroundings);
            for connection in &connections {
                // The path behind a local hop is unknown, whatever `lo` accepts.
                let local_hop = match is_local_hop(connection, &addresses, &delivery) {
                    Ok(local_hop) => local_hop,
                    Err(error) => {
                        refused = true;
                        refuse(&mut warnings, error)?;
                        continue;
                    }
                };
                if local_hop {
                    refused = true;
                    refuse(
                        &mut warnings,
                        format!(
                            "it cannot be told whether the planned policy accepts a new remote connection: the connection from {} to {} {LOCAL_HOP}",
                            connection.client.ip(),
                            connection.local,
                        ),
                    )?;
                    warnings.extend(listener_warnings(operations, surroundings));
                    continue;
                }
                let assessment = simulate_new_connection(
                    operations,
                    NewConnection {
                        client: connection.client.ip(),
                        client_port: connection.client.port(),
                        local: connection.local.ip(),
                        local_port: connection.local.port(),
                    },
                    &addresses,
                    listeners.as_deref().ok(),
                );
                if assessment.outcome == Outcome::Accepted {
                    continue;
                }
                refused = true;
                let verdict = match assessment.outcome {
                    Outcome::Unknown => "it cannot be told whether the planned policy accepts",
                    _ => "the planned policy would cut",
                };
                let unread = match &listeners {
                    Err(why) if assessment.outcome == Outcome::Unknown => format!("; {why}"),
                    _ => String::new(),
                };
                refuse(
                    &mut warnings,
                    format!(
                        "{verdict} a new connection from {} to {} ({}{unread})",
                        connection.client.ip(),
                        connection.local,
                        assessment.detail
                    ),
                )?;
            }
        }
    }
    Ok(ManagementCheck {
        report: report(if refused {
            "overridden"
        } else {
            "new_connection_accepted"
        }),
        warnings,
    })
}

fn listener_warnings(operations: &[PlanOperation], surroundings: &dyn Surroundings) -> Vec<String> {
    let cut = surroundings
        .remote_access_listeners()
        .and_then(|listeners| {
            if listeners.is_empty() {
                return Ok(Vec::new());
            }
            let listeners = listeners
                .iter()
                .map(|listener| Listener {
                    address: listener.ip(),
                    port: listener.port(),
                })
                .collect::<Vec<_>>();
            Ok(cut_listeners(
                operations,
                &listeners,
                &surroundings.held_addresses()?,
            ))
        });
    match cut {
        Ok(cut) => cut
            .into_iter()
            .map(|cut| {
                format!(
                    "management path: the planned policy drops new {} connections from every source to the SSH listener on {}",
                    if cut.family == AddressFamily::Ipv4 {
                        "IPv4"
                    } else {
                        "IPv6"
                    },
                    SocketAddr::new(cut.listener.address, cut.listener.port)
                )
            })
            .collect(),
        Err(error) => vec![format!(
            "management path: cannot check this host's SSH listeners: {error}"
        )],
    }
}

/// The sidecar `<transaction>.connections`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u32,
    connections: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotEntry {
    pub(crate) client: SocketAddr,
    pub(crate) local: SocketAddr,
}

impl From<&Connection> for SnapshotEntry {
    fn from(connection: &Connection) -> Self {
        Self {
            client: connection.client,
            local: connection.local,
        }
    }
}

const SNAPSHOT_VERSION: u32 = 1;

/// Every non-listening TCP connection, as the sidecar stores it, together
/// with those `detected` before the change: a socket dump that skips the
/// caller's own socket must not let its session confirm.
pub(crate) fn connection_snapshot(
    surroundings: &dyn Surroundings,
    detected: &[SnapshotEntry],
) -> Result<String, String> {
    let mut connections = surroundings
        .open_connections()?
        .iter()
        .map(SnapshotEntry::from)
        .collect::<Vec<_>>();
    for entry in detected {
        if !connections.contains(entry) {
            connections.push(*entry);
        }
    }
    let snapshot = Snapshot {
        version: SNAPSHOT_VERSION,
        connections,
    };
    serde_json::to_string(&snapshot).map_err(|error| error.to_string())
}

/// Whether this command may confirm the change `snapshot` was taken after:
/// from a connection opened since, or, with `--console` and no connection at
/// all, from a console device.
pub(crate) fn check_confirmation_origin(
    surroundings: &dyn Surroundings,
    console: bool,
    snapshot: &str,
) -> Result<(), String> {
    const REOPEN: &str = "open a new SSH connection with `-o ControlPath=none` and run `manyfw confirm <transaction>` there; if that fails, do not confirm: the change rolls back at the deadline";
    let snapshot = serde_json::from_str::<Snapshot>(snapshot)
        .ok()
        .filter(|snapshot| snapshot.version == SNAPSHOT_VERSION)
        .ok_or_else(|| {
            "the record of the connections open when the change was applied is corrupt or of another version; do not confirm: the change rolls back at the deadline".to_owned()
        })?;
    let connections = surroundings.management_connections().map_err(|error| {
        format!("cannot determine the connection this command runs over: {error}; {REOPEN}")
    })?;
    if let Some(first) = connections.first() {
        let addresses = surroundings
            .held_addresses()
            .map_err(|error| format!("cannot read this host's addresses: {error}; {REOPEN}"))?;
        let delivery = surroundings.local_delivery();
        for hop in &connections {
            if !is_local_hop(hop, &addresses, &delivery)
                .map_err(|error| format!("{error}; {REOPEN}"))?
            {
                continue;
            }
            return Err(format!(
                "the connection {} -> {} {LOCAL_HOP}. Confirm over a new remote connection that reaches this host's SSH server directly, or on the physical or serial console with `manyfw confirm <transaction> --console`; otherwise do not confirm: the change rolls back at the deadline",
                hop.client, hop.local
            ));
        }
        if console {
            return Err(format!(
                "--console is only for the physical or serial console, but this command runs over the connection {} -> {}; {REOPEN}",
                first.client, first.local
            ));
        }
        return match connections
            .iter()
            .find(|connection| snapshot.connections.contains(&(*connection).into()))
        {
            None => Ok(()),
            Some(old) => Err(format!(
                "the connection {} -> {} was already open when the change was applied, so it does not show that the new rules let you in; {REOPEN}",
                old.client, old.local
            )),
        };
    }
    if !console {
        return Err(format!(
            "no connection this command runs over was found (a console login, a tmux or screen session, or a path that is not inbound TCP, such as Tailscale SSH, mosh, or a cloud agent); {REOPEN}, or, on the physical or serial console, run `manyfw confirm <transaction> --console`"
        ));
    }
    match surroundings.console_terminal() {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(format!(
            "--console needs a controlling terminal that is a console device (/dev/ttyN, /dev/ttyS*, /dev/ttyAMA*, /dev/hvc*), and this one is not: a pseudo-terminal (tmux, screen, or sudo's use_pty, the default of sudo-rs; log in as root on the console) or none. Otherwise {REOPEN}"
        )),
        Err(error) => Err(format!(
            "cannot determine the controlling terminal: {error}; {REOPEN}"
        )),
    }
}
