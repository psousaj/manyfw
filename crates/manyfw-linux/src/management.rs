//! Read-only detection of the connection this process is managed over
//! (ADR-0007 2.1): the inbound TCP socket an ancestor process holds, from
//! `/proc` and a Socket Diagnostics dump. Every unreadable or unexpected
//! input is an error, never "no connection"; the one thing tolerated is a
//! process that exits while the listener scan walks all of them.

use manyfw_core::lockout::ListeningSocket;
use std::collections::{BTreeSet, HashSet};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::PathBuf;

#[cfg(test)]
mod tests;

/// One TCP socket of this network namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSocket {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub listening: bool,
    /// `0` for a socket no process holds yet (a pending handshake) or any
    /// more.
    pub inode: u32,
    /// `IPV6_V6ONLY`, which the kernel reports for a listening IPv6 socket.
    pub v6_only: Option<bool>,
    /// Bound to a network device.
    pub device_bound: bool,
}

/// The 4-tuple of a non-listening TCP socket, IPv4-mapped addresses as IPv4.
/// For an inbound connection, `client` is the remote end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Connection {
    pub client: SocketAddr,
    pub local: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStat {
    pub name: String,
    pub parent: u32,
    /// The controlling terminal's device number; `0` without one.
    pub terminal: u32,
}

/// Why a process could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessError {
    /// It exited.
    Gone(String),
    /// It could not be read or understood.
    Unreadable(String),
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gone(message) | Self::Unreadable(message) => formatter.write_str(message),
        }
    }
}

impl From<ProcessError> for String {
    fn from(error: ProcessError) -> Self {
        error.to_string()
    }
}

/// Injectable `/proc` (and terminal device) access.
pub trait ProcessSource {
    fn stat(&self, pid: u32) -> Result<ProcessStat, ProcessError>;
    /// The inodes of the sockets `pid` holds, in descriptor order.
    fn socket_inodes(&self, pid: u32) -> Result<Vec<u32>, ProcessError>;
    fn pids(&self) -> Result<Vec<u32>, String>;
    /// The device name (`tty1`, `ttyS0`) of a terminal device number, or
    /// `None` when there is no such device.
    fn terminal_name(&self, device: u32) -> Result<Option<String>, String>;
}

/// Injectable Socket Diagnostics access.
pub trait SocketSource {
    fn tcp_sockets(&self) -> Result<Vec<TcpSocket>, String>;
}

/// The live, read-only `INET_DIAG` dump of every TCP socket.
pub struct SockDiag;

impl SocketSource for SockDiag {
    fn tcp_sockets(&self) -> Result<Vec<TcpSocket>, String> {
        crate::netlink::tcp_sockets()
            .map_err(|error| format!("the socket diagnostic dump failed: {error:?}"))
    }
}

/// The inbound connections of the nearest process, this one or an ancestor
/// below `init`, that holds any: non-listening sockets whose local port has
/// a listener on this host. All of that process's inbound sockets count.
/// Empty when no such process exists (a console login, or a `tmux` or
/// `screen` server, which daemonizes away from the connection it was started
/// over).
pub fn management_connections(
    pid: u32,
    processes: &dyn ProcessSource,
    sockets: &dyn SocketSource,
) -> Result<Vec<Connection>, String> {
    let sockets = sockets.tcp_sockets()?;
    let listening_ports = sockets
        .iter()
        .filter(|socket| socket.listening)
        .map(|socket| socket.local.port())
        .collect::<BTreeSet<_>>();
    let mut visited = HashSet::new();
    let mut current = pid;
    while current != 0 && (current == pid || current != 1) && visited.insert(current) {
        let held = processes.socket_inodes(current)?;
        let inbound = held
            .iter()
            .filter(|inode| **inode != 0)
            .filter_map(|inode| {
                sockets.iter().find(|socket| {
                    !socket.listening
                        && socket.inode == *inode
                        && listening_ports.contains(&socket.local.port())
                })
            })
            .map(connection)
            .collect::<BTreeSet<_>>();
        if !inbound.is_empty() {
            return Ok(inbound.into_iter().collect());
        }
        current = processes.stat(current)?.parent;
    }
    Ok(Vec::new())
}

/// The 4-tuples of every non-listening TCP socket, sorted.
pub fn open_connections(sockets: &dyn SocketSource) -> Result<Vec<Connection>, String> {
    Ok(sockets
        .tcp_sockets()?
        .iter()
        .filter(|socket| !socket.listening)
        .map(connection)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// Every listening TCP socket of this network namespace, whatever process
/// holds it (a socket-activated server's is the service manager's).
pub fn listening_sockets(sockets: &dyn SocketSource) -> Result<Vec<ListeningSocket>, String> {
    Ok(sockets
        .tcp_sockets()?
        .iter()
        .filter(|socket| socket.listening)
        .map(|socket| ListeningSocket {
            address: socket.local.ip(),
            port: socket.local.port(),
            v6_only: socket.v6_only,
            device_bound: socket.device_bound,
        })
        .collect())
}

/// A listening TCP socket and whether an SSH server or `init` holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServedListener {
    pub socket: ListeningSocket,
    /// Held by an `sshd` or `dropbear` that serves: not the child of one, and
    /// holding no connected TCP socket. A session's forwarded port is not one.
    pub ssh_server: bool,
    /// Held by PID 1, as a socket-activated server's is before it starts.
    pub init: bool,
}

/// Every listening TCP socket of this network namespace with its holders.
pub fn served_listeners(
    processes: &dyn ProcessSource,
    sockets: &dyn SocketSource,
) -> Result<Vec<ServedListener>, String> {
    let sockets = sockets.tcp_sockets()?;
    let connected = sockets
        .iter()
        .filter(|socket| !socket.listening && socket.inode != 0)
        .map(|socket| socket.inode)
        .collect::<BTreeSet<_>>();
    let is_ssh = |name: &str| matches!(name, "sshd" | "dropbear");
    // A process may exit during the walk; anything else is an error.
    let stat = |pid| match processes.stat(pid) {
        Ok(stat) => Ok(Some(stat)),
        Err(ProcessError::Gone(_)) => Ok(None),
        Err(error) => Err(String::from(error)),
    };
    let inodes = |pid| match processes.socket_inodes(pid) {
        Ok(inodes) => Ok(inodes),
        Err(ProcessError::Gone(_)) => Ok(Vec::new()),
        Err(error) => Err(String::from(error)),
    };
    let mut served = BTreeSet::new();
    let mut init = BTreeSet::new();
    for pid in processes.pids()? {
        if pid == 1 {
            init.extend(inodes(pid)?);
            continue;
        }
        let Some(process) = stat(pid)?.filter(|process| is_ssh(&process.name)) else {
            continue;
        };
        let child_of_ssh =
            process.parent > 1 && stat(process.parent)?.is_some_and(|parent| is_ssh(&parent.name));
        if child_of_ssh {
            continue;
        }
        let held = inodes(pid)?;
        if !held.iter().any(|inode| connected.contains(inode)) {
            served.extend(held);
        }
    }
    Ok(sockets
        .iter()
        .filter(|socket| socket.listening)
        .map(|socket| ServedListener {
            socket: ListeningSocket {
                address: socket.local.ip(),
                port: socket.local.port(),
                v6_only: socket.v6_only,
                device_bound: socket.device_bound,
            },
            ssh_server: served.contains(&socket.inode),
            init: init.contains(&socket.inode),
        })
        .collect())
}

/// The listeners that serve remote access: every listener on port 22 (a
/// socket-activated SSH server's is held by `init`) and every listener of an
/// `sshd` or `dropbear` process.
pub fn remote_access_listeners(
    processes: &dyn ProcessSource,
    sockets: &dyn SocketSource,
) -> Result<Vec<SocketAddr>, String> {
    let sockets = sockets.tcp_sockets()?;
    let mut daemon_inodes = BTreeSet::new();
    for pid in processes.pids()? {
        // A process may exit during the walk; anything else is an error.
        let stat = match processes.stat(pid) {
            Ok(stat) => stat,
            Err(ProcessError::Gone(_)) => continue,
            Err(error) => return Err(error.into()),
        };
        if matches!(stat.name.as_str(), "sshd" | "dropbear") {
            match processes.socket_inodes(pid) {
                Ok(inodes) => daemon_inodes.extend(inodes),
                Err(ProcessError::Gone(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(sockets
        .iter()
        .filter(|socket| {
            socket.listening && (socket.local.port() == 22 || daemon_inodes.contains(&socket.inode))
        })
        .map(|socket| socket.local)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

/// The name of `pid`'s controlling terminal when it is a console device.
pub fn console_terminal(pid: u32, processes: &dyn ProcessSource) -> Result<Option<String>, String> {
    let device = processes.stat(pid)?.terminal;
    if device == 0 {
        return Ok(None);
    }
    Ok(processes
        .terminal_name(device)?
        .filter(|name| is_console_name(name)))
}

/// `ttyN` (N from 1), `ttyS*`, `ttyAMA*`, or `hvc*`. Never a pseudo-terminal.
pub fn is_console_name(name: &str) -> bool {
    let numbered = |prefix: &str| {
        name.strip_prefix(prefix)
            .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
    };
    numbered("tty").is_some_and(|number| !number.starts_with('0'))
        || numbered("ttyS").is_some()
        || numbered("ttyAMA").is_some()
        || numbered("hvc").is_some()
}

fn connection(socket: &TcpSocket) -> Connection {
    let canonical =
        |address: SocketAddr| SocketAddr::new(address.ip().to_canonical(), address.port());
    Connection {
        client: canonical(socket.peer),
        local: canonical(socket.local),
    }
}

/// The live `/proc` and `/sys`.
pub struct Procfs {
    proc_root: PathBuf,
    sys_root: PathBuf,
}

impl Procfs {
    pub fn new() -> Self {
        Self::with_roots("/proc", "/sys")
    }

    pub fn with_roots(proc_root: impl Into<PathBuf>, sys_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            sys_root: sys_root.into(),
        }
    }
}

impl Default for Procfs {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSource for Procfs {
    fn stat(&self, pid: u32) -> Result<ProcessStat, ProcessError> {
        let path = self.proc_root.join(format!("{pid}/stat"));
        let text = std::fs::read(&path).map_err(|error| process_error(&path, &error))?;
        parse_stat(&String::from_utf8_lossy(&text))
            .ok_or_else(|| ProcessError::Unreadable(format!("{} is malformed", path.display())))
    }

    fn socket_inodes(&self, pid: u32) -> Result<Vec<u32>, ProcessError> {
        let path = self.proc_root.join(format!("{pid}/fd"));
        let failed = |error: std::io::Error| process_error(&path, &error);
        let mut descriptors = Vec::new();
        for entry in std::fs::read_dir(&path).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let Some(number) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let target = match std::fs::read_link(entry.path()) {
                Ok(target) => target,
                // Closed during the walk.
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(failed(error)),
            };
            let inode = target
                .to_str()
                .and_then(|target| target.strip_prefix("socket:["))
                .and_then(|target| target.strip_suffix(']'))
                .and_then(|inode| inode.parse::<u32>().ok());
            descriptors.extend(inode.map(|inode| (number, inode)));
        }
        descriptors.sort_unstable();
        Ok(descriptors.into_iter().map(|(_, inode)| inode).collect())
    }

    fn pids(&self) -> Result<Vec<u32>, String> {
        let failed = |error| format!("cannot read {}: {error}", self.proc_root.display());
        let mut pids = Vec::new();
        for entry in std::fs::read_dir(&self.proc_root).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            pids.extend(name.to_str().and_then(|name| name.parse::<u32>().ok()));
        }
        pids.sort_unstable();
        Ok(pids)
    }

    fn terminal_name(&self, device: u32) -> Result<Option<String>, String> {
        let major = (device >> 8) & 0xfff;
        let minor = (device & 0xff) | ((device >> 12) & 0xf_ff00);
        let path = self.sys_root.join(format!("dev/char/{major}:{minor}"));
        match std::fs::read_link(&path) {
            Ok(target) => Ok(target
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("cannot read {}: {error}", path.display())),
        }
    }
}

/// An entry of an exited process is gone (`ENOENT`, or `ESRCH` while it is
/// being torn down).
fn process_error(path: &std::path::Path, error: &std::io::Error) -> ProcessError {
    let message = format!("cannot read {}: {error}", path.display());
    if error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH) {
        ProcessError::Gone(message)
    } else {
        ProcessError::Unreadable(message)
    }
}

/// `pid (comm) state ppid pgrp session tty_nr …`; `comm` may itself hold
/// parentheses and spaces.
fn parse_stat(text: &str) -> Option<ProcessStat> {
    let (_, rest) = text.split_once('(')?;
    let (name, fields) = rest.rsplit_once(')')?;
    let fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
    Some(ProcessStat {
        name: name.to_owned(),
        parent: fields.get(1)?.parse().ok()?,
        // Signed in the kernel's format.
        terminal: fields.get(4)?.parse::<i32>().ok()? as u32,
    })
}
