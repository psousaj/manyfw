//! The planner-input projection of `docker-forward-bundle` (#51, #65 stage
//! 2): the policy it plans and the backend facts its live probes prove. The
//! binary gathers the live evidence; this module only turns it into the
//! planner input, so a regression can check that a producer's input is
//! applicable without a live host.

use manyfw_core::{Action, NormalizedPolicy, PortRange, PortScope, Protocol, Rule, Selector};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The schema v2 policy mode: management SSH on INPUT plus the published
/// service's FORWARD allow under a deny default.
#[derive(Debug, Clone, Copy)]
pub struct V2Allow {
    pub management_source: ipnet::IpNet,
    pub management_address: IpAddr,
}

/// What the live probes proved, and the projection of those facts onto the
/// backend observation: the product's (`manyfw_linux`, #65 stage 6), which
/// the producers share with `manyfw plan --observe`.
pub use manyfw_linux::{ProvedFacts, project_proved_facts};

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
