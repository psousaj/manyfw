//! The planner-input projection of `output-deny-bundle` (#65 stage 3): a
//! schema v2 policy with an allow default whose only rule denies this
//! host's own TCP traffic to one destination network and port set. The
//! binary gathers the live evidence; this module only turns it into the
//! policy, so a regression can check a producer's input is applicable
//! without a live host.

use manyfw_core::{Action, NormalizedPolicy, PortRange, PortScope, Protocol, Rule, Selector};
use std::collections::BTreeMap;

/// The id of the one OUTPUT deny the policy holds.
pub const RULE_ID: &str = "issue65-output-deny";

/// `host:self` -> `cidr:<denied>` TCP `ports`, deny, under an allow default
/// (which never governs output; INPUT stays open, so management SSH is
/// untouched).
pub fn policy(denied: ipnet::IpNet, ports: &[u16]) -> NormalizedPolicy {
    NormalizedPolicy {
        version: 2,
        default_action: Action::Allow,
        zones: BTreeMap::new(),
        rules: vec![Rule {
            id: RULE_ID.into(),
            source: Selector::Host("self".into()),
            destination: Selector::Cidr(denied),
            protocol: Protocol::Tcp,
            ports: PortScope::Specific(
                ports
                    .iter()
                    .map(|port| PortRange {
                        start: *port,
                        end: *port,
                    })
                    .collect(),
            ),
            action: Action::Deny,
            priority: 10,
        }],
        nat: Vec::new(),
    }
}
