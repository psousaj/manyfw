use super::{
    Connection, ProcessError, ProcessSource, ProcessStat, Procfs, SocketSource, TcpSocket,
    console_terminal, is_console_name, listening_sockets, management_connections, open_connections,
    remote_access_listeners, served_listeners,
};
use manyfw_core::lockout::ListeningSocket;
use std::collections::BTreeMap;
use std::net::SocketAddr;

#[derive(Default)]
struct Processes {
    stats: BTreeMap<u32, ProcessStat>,
    inodes: BTreeMap<u32, Vec<u32>>,
    terminals: BTreeMap<u32, String>,
    /// Listed by `pids`, then failing with this error.
    stat_failures: BTreeMap<u32, ProcessError>,
    inode_failures: BTreeMap<u32, ProcessError>,
}

fn gone(pid: u32) -> ProcessError {
    ProcessError::Gone(format!("no process {pid}"))
}

impl Processes {
    fn with(mut self, pid: u32, name: &str, parent: u32, inodes: &[u32]) -> Self {
        self.stats.insert(
            pid,
            ProcessStat {
                name: name.into(),
                parent,
                terminal: 0,
            },
        );
        self.inodes.insert(pid, inodes.to_vec());
        self
    }
}

impl ProcessSource for Processes {
    fn stat(&self, pid: u32) -> Result<ProcessStat, ProcessError> {
        if let Some(error) = self.stat_failures.get(&pid) {
            return Err(error.clone());
        }
        self.stats.get(&pid).cloned().ok_or_else(|| gone(pid))
    }

    fn socket_inodes(&self, pid: u32) -> Result<Vec<u32>, ProcessError> {
        if let Some(error) = self.inode_failures.get(&pid) {
            return Err(error.clone());
        }
        self.inodes.get(&pid).cloned().ok_or_else(|| gone(pid))
    }

    fn pids(&self) -> Result<Vec<u32>, String> {
        Ok(self
            .stats
            .keys()
            .chain(self.stat_failures.keys())
            .copied()
            .collect())
    }

    fn terminal_name(&self, device: u32) -> Result<Option<String>, String> {
        Ok(self.terminals.get(&device).cloned())
    }
}

struct Sockets(Result<Vec<TcpSocket>, String>);

impl SocketSource for Sockets {
    fn tcp_sockets(&self) -> Result<Vec<TcpSocket>, String> {
        self.0.clone()
    }
}

fn address(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn listening(local: &str, inode: u32) -> TcpSocket {
    let local = address(local);
    let any = if local.is_ipv4() {
        address("0.0.0.0:0")
    } else {
        address("[::]:0")
    };
    TcpSocket {
        local,
        peer: any,
        listening: true,
        inode,
        v6_only: None,
        device_bound: false,
    }
}

fn connected(local: &str, peer: &str, inode: u32) -> TcpSocket {
    TcpSocket {
        local: address(local),
        peer: address(peer),
        listening: false,
        inode,
        v6_only: None,
        device_bound: false,
    }
}

fn connection(client: &str, local: &str) -> Connection {
    Connection {
        client: address(client),
        local: address(local),
    }
}

/// init, sshd, the per-connection sshd-session, a shell, the CLI.
fn ssh_tree() -> Processes {
    Processes::default()
        .with(1, "systemd", 0, &[])
        .with(10, "sshd", 1, &[100])
        .with(20, "sshd-session", 10, &[7, 200])
        .with(30, "bash", 20, &[])
        .with(40, "manyfw", 30, &[])
}

fn ssh_sockets() -> Sockets {
    Sockets(Ok(vec![
        listening("0.0.0.0:22", 100),
        connected("192.0.2.10:22", "203.0.113.5:50000", 200),
        connected("192.0.2.10:22", "203.0.113.9:40000", 300),
    ]))
}

#[test]
fn the_ancestor_sshd_session_socket_is_the_management_connection() {
    assert_eq!(
        management_connections(40, &ssh_tree(), &ssh_sockets()).unwrap(),
        [connection("203.0.113.5:50000", "192.0.2.10:22")]
    );
}

#[test]
fn no_ancestor_socket_is_no_management_connection() {
    // A console login, and a tmux or screen server: it was started under an
    // SSH connection but daemonized, so its ancestors hold no socket.
    let processes = Processes::default()
        .with(1, "systemd", 0, &[100])
        .with(50, "tmux: server", 1, &[])
        .with(60, "bash", 50, &[])
        .with(70, "manyfw", 60, &[]);
    assert_eq!(
        management_connections(70, &processes, &ssh_sockets()).unwrap(),
        []
    );
}

#[test]
fn init_is_not_an_ancestor_that_holds_the_connection() {
    let processes = Processes::default()
        .with(1, "systemd", 0, &[200])
        .with(70, "manyfw", 1, &[]);
    assert_eq!(
        management_connections(70, &processes, &ssh_sockets()).unwrap(),
        []
    );
}

#[test]
fn a_multiplexed_session_is_the_same_connection() {
    // `ControlMaster`: a second session of one connection is another shell
    // under the same sshd-session, so it reports the same tuple.
    let processes = ssh_tree()
        .with(31, "bash", 20, &[])
        .with(41, "manyfw", 31, &[]);
    assert_eq!(
        management_connections(41, &processes, &ssh_sockets()).unwrap(),
        management_connections(40, &processes, &ssh_sockets()).unwrap(),
    );
}

#[test]
fn only_sockets_on_a_listening_port_are_inbound() {
    // The nearest holder's outbound connection is skipped, and the walk goes
    // on to the ancestor that holds the inbound one.
    let processes = ssh_tree().with(30, "bash", 20, &[400]);
    let sockets = Sockets(Ok(vec![
        listening("[::]:22", 100),
        connected("192.0.2.10:45000", "198.51.100.1:443", 400),
        connected("[::ffff:192.0.2.10]:22", "[::ffff:203.0.113.5]:50000", 200),
    ]));
    // The IPv4-mapped tuple of a dual-stack listener is IPv4.
    assert_eq!(
        management_connections(40, &processes, &sockets).unwrap(),
        [connection("203.0.113.5:50000", "192.0.2.10:22")]
    );
}

#[test]
fn every_inbound_socket_of_the_nearest_holder_counts() {
    let processes = ssh_tree().with(20, "sshd-session", 10, &[200, 300]);
    assert_eq!(
        management_connections(40, &processes, &ssh_sockets()).unwrap(),
        [
            connection("203.0.113.5:50000", "192.0.2.10:22"),
            connection("203.0.113.9:40000", "192.0.2.10:22"),
        ]
    );
}

#[test]
fn an_unreadable_ancestor_or_socket_dump_is_an_error_not_no_connection() {
    let processes = Processes::default().with(40, "manyfw", 30, &[]);
    assert!(management_connections(40, &processes, &ssh_sockets()).is_err());
    let failed = Sockets(Err("sock_diag denied".into()));
    assert!(
        management_connections(40, &ssh_tree(), &failed)
            .unwrap_err()
            .contains("sock_diag denied")
    );
    assert!(open_connections(&failed).is_err());
}

#[test]
fn open_connections_are_every_non_listening_socket() {
    let mut sockets = ssh_sockets().0.unwrap();
    // A SYN_RECV request socket has no inode yet.
    sockets.push(connected("192.0.2.10:22", "203.0.113.7:1000", 0));
    assert_eq!(
        open_connections(&Sockets(Ok(sockets))).unwrap(),
        [
            connection("203.0.113.5:50000", "192.0.2.10:22"),
            connection("203.0.113.7:1000", "192.0.2.10:22"),
            connection("203.0.113.9:40000", "192.0.2.10:22"),
        ]
    );
}

#[test]
fn remote_access_listeners_are_port_22_and_ssh_daemons() {
    let processes = Processes::default()
        .with(1, "systemd", 0, &[100])
        .with(10, "dropbear", 1, &[101])
        .with(11, "nginx", 1, &[102]);
    let sockets = Sockets(Ok(vec![
        // Socket activation: init holds port 22.
        listening("0.0.0.0:22", 100),
        listening("[::]:2222", 101),
        listening("0.0.0.0:443", 102),
        connected("192.0.2.10:2222", "203.0.113.5:50000", 200),
    ]));
    assert_eq!(
        remote_access_listeners(&processes, &sockets).unwrap(),
        [address("0.0.0.0:22"), address("[::]:2222")]
    );
}

#[test]
fn the_listener_scan_tolerates_only_processes_that_exited() {
    let sockets = || {
        Sockets(Ok(vec![
            listening("0.0.0.0:22", 100),
            listening("[::]:2222", 101),
        ]))
    };
    let daemon = || Processes::default().with(10, "dropbear", 1, &[101]);
    // Exited between the listing and the read.
    let mut exited = daemon().with(11, "sshd", 1, &[]);
    exited.stat_failures.insert(12, gone(12));
    exited.inode_failures.insert(11, gone(11));
    assert_eq!(
        remote_access_listeners(&exited, &sockets()).unwrap(),
        [address("0.0.0.0:22"), address("[::]:2222")]
    );
    let denied = ProcessError::Unreadable("permission denied".into());
    let mut unreadable_stat = daemon();
    unreadable_stat.stat_failures.insert(12, denied.clone());
    let mut unreadable_fds = daemon();
    unreadable_fds.inode_failures.insert(10, denied);
    for processes in [unreadable_stat, unreadable_fds] {
        let error = remote_access_listeners(&processes, &sockets()).unwrap_err();
        assert!(error.contains("permission denied"), "{error}");
    }
}

#[test]
fn console_devices_are_virtual_serial_and_hypervisor_consoles_only() {
    for name in ["tty1", "tty63", "ttyS0", "ttyAMA0", "hvc0"] {
        assert!(is_console_name(name), "{name}");
    }
    for name in [
        "tty", "tty0", "pts/0", "0", "ttyUSB0", "ttyS", "hvcx", "console",
    ] {
        assert!(!is_console_name(name), "{name}");
    }
}

#[test]
fn the_controlling_terminal_is_a_console_only_when_its_device_is() {
    let mut processes = Processes::default().with(40, "manyfw", 1, &[]);
    assert_eq!(console_terminal(40, &processes), Ok(None), "no terminal");
    for (device, name, console) in [
        (1025, "tty1", true),
        (34816, "pts/0", false),
        (1088, "ttyS0", true),
    ] {
        processes.stats.get_mut(&40).unwrap().terminal = device;
        processes.terminals.insert(device, name.into());
        assert_eq!(
            console_terminal(40, &processes).unwrap().is_some(),
            console,
            "{name}"
        );
    }
}

#[test]
fn procfs_reads_the_parent_terminal_and_socket_descriptors() {
    let root = std::env::temp_dir().join(format!(
        "manyfw-management-{}-{}",
        std::process::id(),
        line!()
    ));
    let fd = root.join("proc/42/fd");
    std::fs::create_dir_all(&fd).unwrap();
    std::fs::create_dir_all(root.join("proc/self")).unwrap();
    std::fs::write(
        root.join("proc/42/stat"),
        "42 (a) name) ) S 7 42 42 34816 42 4194304\n",
    )
    .unwrap();
    for (name, target) in [
        ("10", "socket:[900]"),
        ("2", "socket:[800]"),
        ("3", "pipe:[5]"),
        ("4", "socket:[bad]"),
        ("junk", "socket:[1]"),
    ] {
        std::os::unix::fs::symlink(target, fd.join(name)).unwrap();
    }
    let dev = root.join("sys/dev/char");
    std::fs::create_dir_all(&dev).unwrap();
    std::os::unix::fs::symlink("../../devices/tty/ttyS1", dev.join("4:65")).unwrap();
    let procfs = Procfs::with_roots(root.join("proc"), root.join("sys"));
    assert_eq!(
        procfs.stat(42).unwrap(),
        ProcessStat {
            name: "a) name) ".into(),
            parent: 7,
            terminal: 34816,
        }
    );
    // Descriptor order, only sockets.
    assert_eq!(procfs.socket_inodes(42).unwrap(), [800, 900]);
    assert_eq!(procfs.pids().unwrap(), [42]);
    assert_eq!(
        procfs.terminal_name((4 << 8) | 65).unwrap().as_deref(),
        Some("ttyS1")
    );
    assert_eq!(procfs.terminal_name(34816).unwrap(), None);
    // Malformed or missing entries are errors.
    for stat in ["42 name S 7", "42 (x) S", "42 (x) S seven 1 1 0"] {
        std::fs::write(root.join("proc/42/stat"), stat).unwrap();
        assert!(procfs.stat(42).is_err(), "{stat}");
    }
    assert!(matches!(procfs.stat(43), Err(ProcessError::Gone(_))));
    assert!(matches!(
        procfs.socket_inodes(43),
        Err(ProcessError::Gone(_))
    ));
    std::fs::remove_dir_all(&root).unwrap();
}

/// Whatever process holds them, a service manager's for socket activation
/// included, with what decides which connections they answer.
#[test]
fn listening_sockets_are_every_listener_with_its_restrictions() {
    let sockets = Sockets(Ok(vec![
        TcpSocket {
            v6_only: Some(false),
            ..listening("[::]:22", 11)
        },
        TcpSocket {
            device_bound: true,
            ..listening("0.0.0.0:80", 12)
        },
        connected("10.0.0.1:22", "10.0.0.2:50000", 13),
    ]));
    assert_eq!(
        listening_sockets(&sockets).unwrap(),
        [
            ListeningSocket {
                address: "::".parse().unwrap(),
                port: 22,
                v6_only: Some(false),
                device_bound: false,
            },
            ListeningSocket {
                address: "0.0.0.0".parse().unwrap(),
                port: 80,
                v6_only: None,
                device_bound: true,
            },
        ]
    );
    let failed = Sockets(Err("the dump failed".into()));
    assert!(listening_sockets(&failed).is_err());
}

/// An SSH server is told by its process: a session's forwarded port and a
/// per-session child are not one. What only `init` holds is marked as such.
#[test]
fn served_listeners_say_which_ssh_server_or_init_holds_them() {
    let processes = Processes::default()
        .with(1, "systemd", 0, &[100])
        .with(10, "sshd", 1, &[101])
        // A session of an older OpenSSH: a child of the listener.
        .with(20, "sshd", 10, &[102, 200])
        // A forwarded port of a session whose parent exited.
        .with(30, "sshd", 999, &[103, 201])
        .with(40, "sshd-session", 10, &[104])
        .with(50, "dropbear", 1, &[105])
        .with(60, "nginx", 1, &[106]);
    let sockets = Sockets(Ok(vec![
        listening("0.0.0.0:22", 100),
        listening("0.0.0.0:2222", 101),
        listening("0.0.0.0:8001", 102),
        listening("0.0.0.0:8002", 103),
        listening("0.0.0.0:8003", 104),
        listening("0.0.0.0:2200", 105),
        listening("0.0.0.0:443", 106),
        connected("192.0.2.10:22", "203.0.113.5:50000", 200),
        connected("192.0.2.10:22", "203.0.113.9:40000", 201),
    ]));
    let served = served_listeners(&processes, &sockets)
        .unwrap()
        .into_iter()
        .map(|one| (one.socket.port, one.ssh_server, one.init))
        .collect::<Vec<_>>();
    assert_eq!(
        served,
        [
            (22, false, true),
            (2222, true, false),
            (8001, false, false),
            (8002, false, false),
            (8003, false, false),
            (2200, true, false),
            (443, false, false),
        ]
    );
    let mut unreadable =
        Processes::default()
            .with(1, "systemd", 0, &[])
            .with(10, "sshd", 1, &[101]);
    unreadable
        .inode_failures
        .insert(1, ProcessError::Unreadable("permission denied".into()));
    let error = served_listeners(&unreadable, &sockets).unwrap_err();
    assert!(error.contains("permission denied"), "{error}");
}
