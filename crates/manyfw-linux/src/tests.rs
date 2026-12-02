
use super::*;

struct FailedKernel(HostSourceError);
impl LinuxKernelSource for FailedKernel {
    fn interfaces(&self) -> Result<host::SourceData<NetworkInterface>, HostSourceError> {
        Err(self.0.clone())
    }
    fn addresses(&self) -> Result<host::SourceData<InterfaceAddress>, HostSourceError> {
        Err(self.0.clone())
    }
    fn listeners(&self) -> Result<host::SourceData<SocketListener>, HostSourceError> {
        Err(self.0.clone())
    }
    fn routes(&self) -> Result<host::SourceData<NetworkRoute>, HostSourceError> {
        Err(self.0.clone())
    }
}

#[test]
fn unavailable_netlink_uses_an_explicit_partial_sysfs_fallback() {
    let root = std::env::temp_dir().join(format!("manyfw-netlink-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(sys_root.join("lo")).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();
    std::fs::write(sys_root.join("lo/ifindex"), "1\n").unwrap();
    std::fs::write(sys_root.join("lo/flags"), "0x1\n").unwrap();
    std::fs::write(sys_root.join("lo/operstate"), "unknown\n").unwrap();

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root.clone(),
        proc_root.clone(),
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.interfaces.interfaces().unwrap();

    assert!(observation.partial);
    assert_eq!(observation.provenance.source, "sysfs-fallback");
    assert!(
        observation
            .limitations
            .contains(&Limitation::NetlinkUnavailable)
    );
    assert_eq!(observation.records[0].name, "lo");

    let denied_sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::PermissionDenied),
        sys_root.clone(),
        proc_root.clone(),
    );
    let host_sources: HostSources = denied_sources.into();
    let denied = host_sources.interfaces.interfaces().unwrap();
    assert!(denied.partial);
    assert!(denied.limitations.contains(&Limitation::PermissionDenied));

    let malformed_sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Malformed("fixture error".into())),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = malformed_sources.into();
    let malformed = host_sources.interfaces.interfaces().unwrap();
    assert!(malformed.partial);
    assert!(malformed.limitations.contains(&Limitation::MalformedSource));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_netlink_does_not_report_tailscale_absent_from_sysfs_alone() {
    let root = std::env::temp_dir().join(format!("manyfw-tailscale-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(&sys_root).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.tailscale.tailscale().unwrap();

    assert!(observation.partial);
    assert!(
        observation
            .limitations
            .contains(&Limitation::NetlinkUnavailable)
    );
    assert_eq!(
        observation.records[0].state,
        host::TailscaleState::PartiallyObservable
    );
}

#[test]
fn failed_primary_and_fallback_sources_preserve_primary_limitation() {
    let root = std::env::temp_dir().join(format!("manyfw-double-failure-{}", now_millis()));
    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        root.join("missing/sys/class/net"),
        root.join("missing/proc/net"),
    );
    let host_sources: HostSources = sources.into();
    let error = host_sources.interfaces.interfaces().unwrap_err();

    assert!(matches!(
        error,
        HostSourceError::SourcesFailed {
            primary_limitation: Limitation::NetlinkUnavailable,
            fallback: _
        }
    ));
}

#[test]
fn unavailable_socket_diagnostics_uses_an_explicit_procfs_fallback() {
    let root = std::env::temp_dir().join(format!("manyfw-sockdiag-fallback-{}", now_millis()));
    let sys_root = root.join("sys/class/net");
    let proc_root = root.join("proc/net");
    std::fs::create_dir_all(&sys_root).unwrap();
    std::fs::create_dir_all(&proc_root).unwrap();
    for file in ["tcp", "tcp6", "udp", "udp6"] {
        std::fs::write(
            proc_root.join(file),
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt\n",
        )
        .unwrap();
    }

    let sources = LinuxHostSources::with_kernel_source(
        FailedKernel(HostSourceError::Unavailable),
        sys_root,
        proc_root,
    );
    let host_sources: HostSources = sources.into();
    let observation = host_sources.listeners.listeners().unwrap();

    assert!(observation.partial);
    assert_eq!(observation.provenance.source, "procfs-fallback");
    assert!(
        observation
            .limitations
            .contains(&Limitation::SocketDiagnosticsUnavailable)
    );
    std::fs::remove_dir_all(root).unwrap();
}
