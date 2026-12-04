//! The planner-input projection of `docker-forward-bundle` (#51, #65 stage
//! 2): the policy it plans and the backend facts its live probes prove. The
//! binary gathers the live evidence; this module only turns it into the
//! planner input, so a regression can check that a producer's input is
//! applicable without a live host.

use manyfw_core::backend::{
    BackendCapabilityObservation, BackendMode, CapabilityState, Hook,
    NFTABLES_OWNERSHIP_LIMITATION, Ownership, VerifiedDnat,
};
use manyfw_core::{Action, NormalizedPolicy, PortRange, PortScope, Protocol, Rule, Selector};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// The schema v2 policy mode: management SSH on INPUT plus the published
/// service's FORWARD allow under a deny default.
#[derive(Debug, Clone, Copy)]
pub struct V2Allow {
    pub management_source: ipnet::IpNet,
    pub management_address: IpAddr,
}

/// What the live probes proved (all must hold for a fact to be projected).
#[derive(Debug, Clone, Default)]
pub struct ProvedFacts {
    /// The chains of the verified `inet manyfw` table (marker, chain shapes,
    /// rule comments), with no other family's `manyfw` table.
    pub owned_chains: BTreeSet<String>,
    /// `nft --check` accepted the FORWARD/conntrack constructs.
    pub forward_probe: bool,
    /// `nft --check` also accepted the schema v2 constructs, which match
    /// `iifname` and `oifname`.
    pub v2_probe: bool,
    /// The Docker DNAT rules the NAT verifier located in the listing.
    pub verified_dnat: Vec<VerifiedDnat>,
}

/// Projects the facts the harness proved onto the live backend observation;
/// every other limitation and capability stays as observed.
pub fn project_proved_facts(backend: &mut BackendCapabilityObservation, facts: &ProvedFacts) {
    backend.observation.mode = BackendMode::NativeNftables;
    backend.capabilities.mode = BackendMode::NativeNftables;
    for resource in &mut backend.observation.resources {
        if facts
            .owned_chains
            .iter()
            .any(|chain| resource.name == format!("manyfw/{chain}"))
        {
            resource.ownership = Ownership::Manyfw;
        }
    }
    if backend
        .observation
        .hooks
        .iter()
        .any(|hook| hook.hook == Hook::Input && hook.present == CapabilityState::Supported)
    {
        backend.capabilities.input_hook = CapabilityState::Supported;
    }
    if facts.forward_probe {
        backend.capabilities.ipv4 = CapabilityState::Supported;
        backend.capabilities.ipv6 = CapabilityState::Supported;
        backend.capabilities.forward_hook = CapabilityState::Supported;
        backend.capabilities.actions = CapabilityState::Supported;
        backend.capabilities.conntrack = CapabilityState::Supported;
        backend.capabilities.ownership_boundary = CapabilityState::Supported;
        backend.capabilities.hook_priorities = CapabilityState::Supported;
    }
    if facts.forward_probe && facts.v2_probe {
        // The v2 probe's rules match ingress and output interfaces.
        backend.capabilities.interface_matching = CapabilityState::Supported;
        // The owned table was verified by its marker and shape, and no other
        // family has a `manyfw` table: ManyFW's own resources are
        // attributable. Only this limitation is lifted; the rest stay.
        if !facts.owned_chains.is_empty() {
            backend
                .observation
                .limitations
                .retain(|limitation| limitation != NFTABLES_OWNERSHIP_LIMITATION);
        }
        if let Some(ruleset) = backend.observation.ruleset.as_mut() {
            ruleset.verified_dnat = facts.verified_dnat.clone();
        }
    }
}

/// The policy `docker-forward-bundle` plans: v1's published-service drop, or
/// (with `v2`) the schema v2 allow under a deny default.
pub fn policy(
    service_id: &str,
    source: ipnet::IpNet,
    container_port: u16,
    v2: Option<V2Allow>,
) -> NormalizedPolicy {
    match v2 {
        None => NormalizedPolicy {
            version: 1,
            default_action: Action::Allow,
            zones: BTreeMap::new(),
            rules: vec![Rule {
                id: "issue51-published-docker-drop".into(),
                source: Selector::Cidr(source),
                destination: Selector::Docker(service_id.into()),
                protocol: Protocol::Tcp,
                ports: PortScope::Any,
                action: Action::Deny,
                priority: 10,
            }],
            nat: Vec::new(),
        },
        Some(V2Allow {
            management_source,
            management_address,
        }) => {
            let port = |port: u16| {
                PortScope::Specific(vec![PortRange {
                    start: port,
                    end: port,
                }])
            };
            NormalizedPolicy {
                version: 2,
                default_action: Action::Deny,
                zones: BTreeMap::new(),
                rules: vec![
                    Rule {
                        id: "issue65-management-ssh".into(),
                        source: Selector::Cidr(management_source),
                        destination: Selector::Host(format!("local-address:{management_address}")),
                        protocol: Protocol::Tcp,
                        ports: port(22),
                        action: Action::Allow,
                        priority: 5,
                    },
                    Rule {
                        id: "issue65-published-docker-allow".into(),
                        source: Selector::Cidr(source),
                        destination: Selector::Docker(service_id.into()),
                        protocol: Protocol::Tcp,
                        ports: port(container_port),
                        action: Action::Allow,
                        priority: 10,
                    },
                ],
                nat: Vec::new(),
            }
        }
    }
}
