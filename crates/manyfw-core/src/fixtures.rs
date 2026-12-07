//! Test fixtures shared by unit tests, integration tests, and test harness
//! examples across the workspace.
//!
//! Compiled only for this crate's tests or with the `test-support` feature;
//! it is not part of the production API. Each builder returns a complete,
//! healthy observation; override individual fields with struct update syntax,
//! for example `DockerDiscoveryResult { containers, ..fixtures::docker_result() }`.

use crate::backend::{
    BackendCapabilities, BackendKind, BackendMode, CapabilityState, NftRuntimeCapability,
};
use crate::{docker, host, snapshot};

/// Default collection interval used by fixtures.
pub const STARTED_AT: u64 = 1;
pub const FINISHED_AT: u64 = 2;

/// A complete Docker observation with no containers and unknown firewall mode.
pub fn docker_result() -> docker::DockerDiscoveryResult {
    docker::DockerDiscoveryResult {
        collected_at: docker::CollectionInterval {
            started_at: STARTED_AT,
            finished_at: FINISHED_AT,
        },
        outcome: docker::CollectionOutcome::Complete,
        completeness: docker::Completeness::Complete,
        firewall_mode: docker::DockerFirewallMode::Unknown,
        containers: Vec::new(),
        diagnostics: Vec::new(),
        provenance: docker::Provenance {
            source: "test".into(),
            operation: "fixture".into(),
        },
        limitations: Vec::new(),
        networks: None,
    }
}

/// A complete host dimension holding `records`, without provenance.
pub fn host_dimension<T>(records: Vec<T>) -> host::DimensionObservation<T> {
    host::DimensionObservation {
        records,
        alternative_records: Vec::new(),
        completeness: host::Completeness::Complete,
        outcome: host::CollectionOutcome::Complete,
        interval: host_interval(),
        provenance: Vec::new(),
        alternative_provenance: Vec::new(),
        limitations: Vec::new(),
    }
}

/// A complete current-namespace host observation with every dimension empty.
pub fn host_observation() -> host::HostNetworkObservation {
    host::HostNetworkObservation {
        namespace: host::NamespaceScope {
            kind: host::NamespaceKind::CurrentNetworkNamespace,
            description: "test".into(),
        },
        collected_at: host_interval(),
        interfaces: host_dimension(Vec::new()),
        addresses: host_dimension(Vec::new()),
        listeners: host_dimension(Vec::new()),
        routes: host_dimension(Vec::new()),
        tailscale: host_dimension(Vec::new()),
        diagnostics: Vec::new(),
        nonlocal_bind: Default::default(),
        resolvers: Default::default(),
        forwarding: Default::default(),
    }
}

/// Complete, empty Docker and host observations composed into a snapshot.
pub fn empty_snapshot() -> snapshot::ObservationSnapshot {
    snapshot::ObservationSnapshot::compose(docker_result(), host_observation())
}

/// An nftables runtime that satisfies the minimum version gates.
pub fn healthy_nft_runtime() -> NftRuntimeCapability {
    NftRuntimeCapability {
        nf_tables: CapabilityState::Supported,
        nft_binary: CapabilityState::Supported,
        nft_version: Some("nftables v1.1.3 (stable)".into()),
        kernel_version: Some("6.8.0".into()),
    }
}

/// Native nftables capabilities with every capability set to `state`.
pub fn capabilities(state: CapabilityState) -> BackendCapabilities {
    BackendCapabilities {
        backend: BackendKind::Nftables,
        mode: BackendMode::NativeNftables,
        ipv4: state,
        ipv6: state,
        input_hook: state,
        forward_hook: state,
        hook_priorities: state,
        interface_matching: state,
        actions: state,
        dnat_original_destination: state,
        conntrack: state,
        docker_user: state,
        ownership_boundary: state,
    }
}

fn host_interval() -> host::CollectionInterval {
    host::CollectionInterval {
        started_at: STARTED_AT,
        finished_at: FINISHED_AT,
    }
}
