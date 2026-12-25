//! SSH ports the confirmed INPUT policy closes to every source in every family
//! SSH serves them (ADR-0007).
//! A note for the operator: with such a policy loaded, a new SSH connection to
//! that port already fails. A listener is named only when it is told to be
//! SSH's: its `sshd` or `dropbear` process, or an active `ssh.socket` or
//! `sshd.socket` for one `init` holds.

use super::Item;
use crate::lockout::{Host, Surroundings as _};
use crate::service::{self, System as _};
use manyfw_core::backend::{AddressFamily, PlanOperation};
use manyfw_core::lockout::{CutListener, HeldAddress, Listener, cut_listeners};
use manyfw_core::transaction::TransactionPlan;
use manyfw_core::{Action, NatAction, NatChain, PortScope, Protocol};
use manyfw_linux::management::{self, Procfs, ServedListener, SockDiag};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub(crate) struct SshEvidence {
    pub(crate) listeners: Vec<ServedListener>,
    pub(crate) addresses: Vec<HeldAddress>,
    /// Where an active `ssh.socket` or `sshd.socket` listens.
    pub(crate) sockets: Result<Vec<SocketAddr>, String>,
}

pub(super) fn live_evidence() -> Result<SshEvidence, String> {
    let system = service::LiveSystem;
    let sockets = match system.manager() {
        Some(service::ServiceManager::Systemd) => system
            .read_output(
                "systemctl",
                &[
                    "show",
                    "--property=ActiveState",
                    "--property=Listen",
                    "ssh.socket",
                    "sshd.socket",
                ],
                QUERY_TIMEOUT,
            )
            .map(|output| socket_listens(&output)),
        // No other supported manager activates services by socket.
        _ => Ok(Vec::new()),
    };
    Ok(SshEvidence {
        listeners: management::served_listeners(&Procfs::new(), &SockDiag)?,
        addresses: Host.held_addresses()?,
        sockets,
    })
}

/// The TCP addresses of the active units in `systemctl show` output, one
/// block of properties per unit.
pub(super) fn socket_listens(output: &str) -> Vec<SocketAddr> {
    output
        .split("\n\n")
        .filter(|unit| unit.lines().any(|line| line == "ActiveState=active"))
        .flat_map(str::lines)
        .filter_map(|line| {
            line.strip_prefix("Listen=")?
                .strip_suffix(" (Stream)")?
                .parse()
                .ok()
        })
        .collect()
}

pub(super) fn ssh_item(
    plan: &TransactionPlan,
    evidence: impl FnOnce() -> Result<SshEvidence, String>,
) -> Item {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.as_ref())
        .collect::<Vec<_>>();
    let denied = operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::SetManagedDefault {
                action,
                path: manyfw_core::backend::PacketPath::Input,
                family,
                ..
            } if *action != Action::Allow => Some(*family),
            _ => None,
        })
        .collect::<Vec<_>>();
    if denied.is_empty() {
        return Item::new("none");
    }
    let evidence = match evidence() {
        Ok(evidence) => evidence,
        Err(error) => {
            return Item::with(
                "unknown",
                format!(
                    "whether SSH listens on a port the confirmed policy closes cannot be told: {error}"
                ),
            );
        }
    };
    // What is or may be SSH's, by port: `Err` where that cannot be told.
    let mut ports = BTreeMap::<u16, Vec<(&ServedListener, Result<(), &String>)>>::new();
    for one in &evidence.listeners {
        let listener = SocketAddr::new(one.socket.address, one.socket.port);
        let told = if one.ssh_server {
            Ok(())
        } else if !one.init {
            continue;
        } else {
            match &evidence.sockets {
                Ok(sockets) if sockets.contains(&listener) => Ok(()),
                Ok(_) => continue,
                Err(error) => Err(error),
            }
        };
        ports.entry(one.socket.port).or_default().push((one, told));
    }
    let listeners = ports
        .values()
        .flatten()
        .map(|(one, _)| Listener {
            address: one.socket.address,
            port: one.socket.port,
        })
        .collect::<Vec<_>>();
    let cuts = cut_listeners(operations.iter().copied(), &listeners, &evidence.addresses);
    let mut closed = Vec::new();
    let mut untold = Vec::new();
    for (port, mut holders) in ports {
        // Several sockets can share one address and port.
        holders.sort_by_key(|(one, _)| one.socket.address);
        let mut lines = Vec::new();
        let mut open = false;
        for (one, told) in &holders {
            let address = one.socket.address;
            for family in served_families(address, one.socket.v6_only, &evidence.addresses) {
                let cut = CutListener {
                    listener: Listener { address, port },
                    family,
                };
                if !denied.contains(&family)
                    || !cuts.contains(&cut)
                    || translated_to(&operations, port, &evidence.addresses)
                {
                    open = true;
                    continue;
                }
                // A device-bound socket, and `[::]` for IPv4 unless it is
                // known to serve it, may be reached but are not named.
                let may_not_serve = one.socket.device_bound
                    || (family == AddressFamily::Ipv4
                        && address == IpAddr::from(Ipv6Addr::UNSPECIFIED)
                        && one.socket.v6_only != Some(false));
                if !may_not_serve {
                    lines.push((SocketAddr::new(address, port), family, *told));
                }
            }
        }
        // Reached on this port in some family: SSH is not closed there.
        if open {
            continue;
        }
        for (listener, family, told) in lines {
            let family = if family == AddressFamily::Ipv4 {
                "IPv4"
            } else {
                "IPv6"
            };
            let (details, line) = match told {
                Ok(()) => (
                    &mut closed,
                    format!(
                        "SSH listens on {listener}, and the confirmed policy blocks new {family} connections from every source to it while it is loaded, now and after a reboot: to reach SSH there, apply a policy that allows TCP port {port}"
                    ),
                ),
                Err(error) => (
                    &mut untold,
                    format!(
                        "whether the listener on {listener}, to which the confirmed policy blocks new {family} connections, is SSH's cannot be told: {error}"
                    ),
                ),
            };
            if !details.contains(&line) {
                details.push(line);
            }
        }
    }
    let state = if !closed.is_empty() {
        "closed_by_policy"
    } else if !untold.is_empty() {
        "unknown"
    } else {
        return Item::new("none");
    };
    closed.extend(untold);
    Item {
        state,
        details: closed,
    }
}

/// The families a listener bound to `address` may serve remote clients in. A
/// wildcard one does not count a family the host has only link-local addresses
/// in, unless it has no other address at all.
fn served_families(
    address: IpAddr,
    v6_only: Option<bool>,
    addresses: &[HeldAddress],
) -> Vec<AddressFamily> {
    let bound = address.to_canonical();
    let link_local = |address: IpAddr| match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    };
    let remote = || {
        addresses
            .iter()
            .map(|held| held.address)
            .filter(|address| !address.is_loopback())
    };
    let routable = remote().any(|address| !link_local(address));
    let held = |family: AddressFamily| {
        remote().any(|address| {
            address.is_ipv4() == (family == AddressFamily::Ipv4)
                && !(routable && link_local(address))
        })
    };
    [AddressFamily::Ipv4, AddressFamily::Ipv6]
        .into_iter()
        .filter(|family| {
            let ipv4 = *family == AddressFamily::Ipv4;
            if bound.is_loopback() {
                false
            } else if !bound.is_unspecified() {
                bound.is_ipv4() == ipv4
            } else if bound.is_ipv4() {
                ipv4 && held(*family)
            } else {
                (!ipv4 || v6_only != Some(true)) && held(*family)
            }
        })
        .collect()
}

/// Whether the plan's own translations bring another TCP port of this host to
/// `port`, so what listens there is reached without an allow of its own.
fn translated_to(operations: &[&PlanOperation], port: u16, addresses: &[HeldAddress]) -> bool {
    operations.iter().any(|operation| match operation {
        PlanOperation::EnsureTranslation {
            chain: NatChain::Dstnat,
            action,
            to_address,
            to_port: Some(to_port),
            protocol: Some(Protocol::Tcp),
            ports,
            ..
        } => {
            let from_another = match ports {
                PortScope::Specific(ranges) => ranges
                    .iter()
                    .any(|range| range.start != port || range.end != port),
                PortScope::Any => true,
                PortScope::NotApplicable => false,
            };
            from_another
                && (to_port.start..=to_port.end).contains(&port)
                && (*action == NatAction::Redirect
                    || to_address.is_some_and(|to| {
                        addresses.iter().any(|held| held.address == IpAddr::V4(to))
                    }))
        }
        _ => false,
    })
}
