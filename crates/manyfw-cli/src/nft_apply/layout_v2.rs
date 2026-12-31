//! The schema v2 owned-table layout (#65 stage 2, ADR-0007 4.4 and 4.5).
//!
//! A plan carrying a `ConnectionState` operation uses this layout; every
//! other plan keeps the v1 layout and every v1 refusal (see
//! `validate_plan_structure_against`). Both chains of `inet manyfw` stay
//! `policy accept` base chains at priority -300. In RouterOS order:
//!
//! - input: established/related accept, invalid drop, loopback accept,
//!   ICMPv6 neighbour discovery accept (with an IPv6 input scope), the rules
//!   in priority order, then the family-scoped defaults;
//! - forward: established/related accept, invalid drop, the rules in priority
//!   order, the container-bridge/`lo` exemption and the family-scoped default
//!   of each family with a deny default;
//! - output (#65 stage 3, when the plan has an OUTPUT rule): a `policy
//!   accept` base chain at priority -180 holding established/related
//!   accept, `oifname "lo"` accept, then the rules in priority order (first
//!   match), and no default: output is accepted unless a rule says
//!   otherwise;
//! - dstnat and srcnat (#65 stage 4, when the plan has a `[[nat]]` entry
//!   of that chain): `policy accept` nat base chains on prerouting at -110
//!   and postrouting at 90 holding the entries' translations in planner
//!   order. The accept each `dnat` or `redirect` derives follows the rules
//!   of its chain (input or forward) and precedes the exemptions and the
//!   defaults.
//!
//! The rule list built here is the one source of truth for the apply batch,
//! for post-apply and interrupted-recovery verification, and for the
//! expected owned comments.

use super::{
    TABLE, TxResult, backend_error, compatible_forward_hook, compatible_input_hook,
    default_deny_exception_rules, expected_rule_expressions, fingerprint, valid_interface_name,
    valid_protocol_ports, verified_established_related_expression,
    verified_icmpv6_control_expression,
};
use manyfw_core::backend::{AddressFamily, PacketPath, PlanOperation};
use manyfw_core::transaction::{TransactionError, TransactionPlan};
use manyfw_core::{Action, InterfaceSelector, Protocol, Selector};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const INPUT_ESTABLISHED: &str = "manyfw-exception-v1-established-related";
pub(super) const INPUT_INVALID: &str = "manyfw-exception-v2-invalid";
pub(super) const INPUT_LOOPBACK: &str = "manyfw-exception-v1-loopback";
pub(super) const INPUT_ICMPV6: &str = "manyfw-exception-v1-icmpv6-control";
/// The DHCPv6 client accept of the IPv6 INPUT baseline (owner decision,
/// 2026-12-09; `chains-v12`): server replies from a link-local address, as
/// firewalld's `dhcpv6-client` does.
pub(super) const INPUT_DHCPV6: &str = "manyfw-exception-v1-dhcpv6-client";
pub(super) const FORWARD_ESTABLISHED: &str = "manyfw-forward-exception-v1-established-related";
pub(super) const FORWARD_INVALID: &str = "manyfw-forward-exception-v2-invalid";
pub(super) const EXEMPTION_PREFIX: &str = "manyfw-exemption-v2-";
pub(super) const OUTPUT_ESTABLISHED: &str = "manyfw-output-exception-v1-established-related";
pub(super) const OUTPUT_LOOPBACK: &str = "manyfw-output-exception-v1-loopback";
/// A rule of ManyFW's own nat chains (#65 stage 4).
pub(super) const NAT_RULE_PREFIX: &str = "manyfw-nat-v1-";
/// The filter accept a `dnat` or `redirect` entry derives.
pub(super) const NAT_ACCEPT_PREFIX: &str = "manyfw-nat-accept-v1-";
pub(super) const DSTNAT_CHAIN: &str = "dstnat";
pub(super) const SRCNAT_CHAIN: &str = "srcnat";
pub(super) const DSTNAT_PRIORITY: i32 = manyfw_core::backend::MANAGED_DSTNAT_CHAIN_PRIORITY;
pub(super) const SRCNAT_PRIORITY: i32 = manyfw_core::backend::MANAGED_SRCNAT_CHAIN_PRIORITY;

/// One rule ManyFW writes, in chain order.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct OwnedRule {
    pub(super) chain: &'static str,
    pub(super) comment: String,
    pub(super) expr: Value,
}

/// Whether `plan` uses the v2 layout.
pub(super) fn is_v2_plan(plan: &TransactionPlan) -> bool {
    plan.operations.iter().any(|operation| {
        matches!(
            operation.planned_operation,
            Some(PlanOperation::ConnectionState { .. })
        )
    })
}

fn typed(plan: &TransactionPlan) -> impl Iterator<Item = &PlanOperation> {
    plan.operations
        .iter()
        .filter_map(|operation| operation.planned_operation.as_ref())
}

/// Whether the v2 layout has a forward chain.
pub(super) fn has_forward_chain(plan: &TransactionPlan) -> bool {
    typed(plan).any(|operation| {
        matches!(
            operation,
            PlanOperation::ConnectionState {
                path: PacketPath::Forward,
                ..
            }
        )
    })
}

/// Whether the v2 layout has an output chain (#65 stage 3).
pub(super) fn has_output_chain(plan: &TransactionPlan) -> bool {
    typed(plan).any(|operation| {
        matches!(
            operation,
            PlanOperation::ConnectionState {
                path: PacketPath::Output,
                ..
            }
        )
    })
}

/// Whether the layout has ManyFW's `chain` nat chain (#65 stage 4).
pub(super) fn has_nat_chain(plan: &TransactionPlan, chain: manyfw_core::NatChain) -> bool {
    typed(plan).any(|operation| {
        matches!(operation, PlanOperation::EnsureTranslation { chain: planned, .. } if *planned == chain)
    })
}

/// The owned `docker:` source sets the layout declares (#65 stage 5,
/// ADR-0007 4.6), in name order: each well formed, one definition per name.
pub(super) fn source_sets(
    plan: &TransactionPlan,
) -> TxResult<Vec<manyfw_core::backend::DockerSourceSet>> {
    let operations = typed(plan).cloned().collect::<Vec<_>>();
    let sets = manyfw_core::backend::docker_source_sets(&operations);
    let names = sets
        .iter()
        .map(|set| set.name.as_str())
        .collect::<BTreeSet<_>>();
    if names.len() != sets.len() || sets.iter().any(|set| !set.is_well_formed()) {
        return Err(backend_error("unsupported typed operation"));
    }
    Ok(sets)
}

/// The nft type of an owned `docker:` source set of `family`.
pub(super) fn source_set_type(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4_addr",
        AddressFamily::Ipv6 => "ipv6_addr",
    }
}

/// The declarations of an owned `docker:` source set pair, as Apply adds
/// them: two sets (`_a`, then `_b`), empty (their elements are docker-sync's),
/// each `flags timeout` with the fixed element timeout, so the kernel expires
/// every element nobody renews (#65 stage-5 audit: a stale element is bounded
/// by it, whatever happened to docker-sync).
pub(super) fn source_set_declarations(set: &manyfw_core::backend::DockerSourceSet) -> Vec<Value> {
    set.slot_names()
        .iter()
        .map(|name| source_set_object(name, set.family))
        .collect()
}

/// The owned set object for `name`: also what a restore declares.
pub(super) fn source_set_object(name: &str, family: AddressFamily) -> Value {
    json!({
        "family":"inet",
        "table":TABLE,
        "name":name,
        "type":source_set_type(family),
        "flags":["timeout"],
        "timeout":manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS
    })
}

fn ipv4_value(network: &ipnet::IpNet) -> Value {
    if network.prefix_len() == 32 {
        json!(network.addr().to_string())
    } else {
        json!({"prefix":{"addr":network.network().to_string(),"len":network.prefix_len()}})
    }
}

fn one_or_set(mut values: Vec<Value>) -> Value {
    if values.len() == 1 {
        values.remove(0)
    } else {
        json!({"set":values})
    }
}

fn port_values(ranges: &[manyfw_core::PortRange]) -> Value {
    one_or_set(
        ranges
            .iter()
            .map(|range| {
                if range.start == range.end {
                    json!(range.start)
                } else {
                    json!({"range":[range.start,range.end]})
                }
            })
            .collect(),
    )
}

fn names_value(interfaces: &[InterfaceSelector]) -> TxResult<Value> {
    Ok(one_or_set(
        interfaces
            .iter()
            .map(|interface| match interface {
                InterfaceSelector::Exact(name) if valid_interface_name(name) => Ok(json!(name)),
                _ => Err(backend_error("unsupported typed operation")),
            })
            .collect::<TxResult<Vec<_>>>()?,
    ))
}

fn matcher(left: Value, right: Value) -> Value {
    json!({"match":{"op":"==","left":left,"right":right}})
}

fn transport_name(protocol: Protocol) -> TxResult<&'static str> {
    match protocol {
        Protocol::Tcp => Ok("tcp"),
        Protocol::Udp => Ok("udp"),
        _ => Err(backend_error("unsupported typed operation")),
    }
}

/// The emitted rules of a NAT entry (#65 stage 4), in order: `meta nfproto
/// ipv4`, its source networks and input interfaces, its destination (`fib
/// daddr type local` for `host:self`, its networks, a srcnat zone's output
/// interfaces), its protocol and ports, then the translation (`dnat ip to
/// A[:P]`, `redirect [to :P]`, `snat ip to A`, `masquerade`). A shifted
/// port range is one rule per port.
pub(super) fn translation_expressions(operation: &PlanOperation) -> TxResult<Vec<Value>> {
    let PlanOperation::EnsureTranslation {
        chain,
        action,
        family: AddressFamily::Ipv4,
        source_interfaces,
        source_subnets,
        destination_local,
        destination_subnets,
        destination_interfaces,
        protocol,
        ports,
        to_address,
        to_port,
        ..
    } = operation
    else {
        return Err(backend_error("unsupported typed operation"));
    };
    let unsupported = || backend_error("unsupported typed operation");
    let dstnat = *chain == manyfw_core::NatChain::Dstnat;
    let valid_action = match action {
        manyfw_core::NatAction::Dnat | manyfw_core::NatAction::Redirect => dstnat,
        manyfw_core::NatAction::Snat | manyfw_core::NatAction::Masquerade => !dstnat,
    };
    if !valid_action
        || source_subnets
            .iter()
            .chain(destination_subnets.iter())
            .any(|network| !network.addr().is_ipv4())
        || (dstnat && !destination_interfaces.is_empty())
        || (!dstnat && *destination_local)
    {
        return Err(unsupported());
    }
    let emitted =
        manyfw_core::backend::translation_rules(ports, *to_port).ok_or_else(unsupported)?;
    let mut rules = Vec::new();
    for emitted in emitted {
        let mut expressions = vec![matcher(json!({"meta":{"key":"nfproto"}}), json!("ipv4"))];
        if !source_subnets.is_empty() {
            expressions.push(matcher(
                json!({"payload":{"protocol":"ip","field":"saddr"}}),
                one_or_set(source_subnets.iter().map(ipv4_value).collect()),
            ));
        }
        if !source_interfaces.is_empty() {
            expressions.push(matcher(
                json!({"meta":{"key":"iifname"}}),
                names_value(source_interfaces)?,
            ));
        }
        if *destination_local {
            expressions.push(matcher(
                json!({"fib":{"result":"type","flags":["daddr"]}}),
                json!("local"),
            ));
        }
        if !destination_subnets.is_empty() {
            expressions.push(matcher(
                json!({"payload":{"protocol":"ip","field":"daddr"}}),
                one_or_set(destination_subnets.iter().map(ipv4_value).collect()),
            ));
        }
        if !destination_interfaces.is_empty() {
            expressions.push(matcher(
                json!({"meta":{"key":"oifname"}}),
                names_value(destination_interfaces)?,
            ));
        }
        match (protocol, &emitted.ports) {
            (None, manyfw_core::PortScope::NotApplicable) if !dstnat => {}
            (Some(Protocol::Icmp), manyfw_core::PortScope::NotApplicable) if !dstnat => {
                expressions.push(matcher(
                    json!({"payload":{"protocol":"ip","field":"protocol"}}),
                    json!("icmp"),
                ));
            }
            (Some(protocol @ (Protocol::Tcp | Protocol::Udp)), manyfw_core::PortScope::Any)
                if !dstnat =>
            {
                expressions.push(matcher(
                    json!({"meta":{"key":"l4proto"}}),
                    json!(transport_name(*protocol)?),
                ));
            }
            (
                Some(protocol @ (Protocol::Tcp | Protocol::Udp)),
                manyfw_core::PortScope::Specific(ranges),
            ) if !ranges.is_empty()
                && ranges
                    .iter()
                    .all(|range| range.start > 0 && range.start <= range.end) =>
            {
                expressions.push(matcher(
                    json!({"payload":{"protocol":transport_name(*protocol)?,"field":"dport"}}),
                    port_values(ranges),
                ));
            }
            _ => return Err(unsupported()),
        }
        let port = emitted.to_port;
        expressions.push(match (action, to_address) {
            (manyfw_core::NatAction::Dnat, Some(address)) => match port {
                Some(port) => {
                    json!({"dnat":{"family":"ip","addr":address.to_string(),"port":port}})
                }
                None => json!({"dnat":{"family":"ip","addr":address.to_string()}}),
            },
            (manyfw_core::NatAction::Redirect, None) => match port {
                Some(port) => json!({"redirect":{"port":port}}),
                None => json!({"redirect":null}),
            },
            (manyfw_core::NatAction::Snat, Some(address)) if port.is_none() => {
                json!({"snat":{"family":"ip","addr":address.to_string()}})
            }
            (manyfw_core::NatAction::Masquerade, None) if port.is_none() => {
                json!({"masquerade":null})
            }
            _ => return Err(unsupported()),
        });
        rules.push(json!(expressions));
    }
    Ok(rules)
}

/// The derived accept of a `dnat` or `redirect` entry (#65 stage 4), in the
/// rank order the checkpoint grammar enforces: its sources (or `meta
/// nfproto ipv4`), input interfaces, the original destination (`ct
/// original ip daddr`), the translated destination (`ip daddr`, a dnat
/// target), `ct status dnat`, the original ports (`ct original
/// proto-dst`), the translated ports, then accept.
pub(super) fn translation_accept_expressions(operation: &PlanOperation) -> TxResult<Vec<Value>> {
    let PlanOperation::EnsureTranslationAccept {
        path,
        family: AddressFamily::Ipv4,
        source_interfaces,
        source_subnets,
        original_destinations,
        original_local,
        protocol,
        original_ports,
        to_address,
        redirect_targets,
        translated_ports,
        ..
    } = operation
    else {
        return Err(backend_error("unsupported typed operation"));
    };
    let unsupported = || backend_error("unsupported typed operation");
    // The translated destination is always named (#65 stage-4 audit, H2):
    // a dnat's target, or the planned addresses a redirect delivers to; a
    // `host:self` entry's original destination is the planned addresses.
    let translated = match (to_address, redirect_targets.is_empty()) {
        (Some(address), true) => vec![ipnet::IpNet::from(std::net::IpAddr::V4(*address))],
        (None, false) if *path == PacketPath::Input => redirect_targets.clone(),
        _ => return Err(unsupported()),
    };
    if !matches!(path, PacketPath::Input | PacketPath::Forward)
        || (*original_local && original_destinations.is_empty())
        || redirect_targets
            .iter()
            .any(|network| !network.addr().is_ipv4())
        || original_ports.is_empty()
        || translated_ports.is_empty()
        || original_ports
            .iter()
            .chain(translated_ports.iter())
            .any(|range| range.start == 0 || range.start > range.end)
        || source_subnets
            .iter()
            .chain(original_destinations.iter())
            .any(|network| !network.addr().is_ipv4())
    {
        return Err(unsupported());
    }
    let transport = transport_name(*protocol)?;
    let pairs = accept_port_pairs(original_ports, translated_ports).ok_or_else(unsupported)?;
    let mut expressions = Vec::new();
    if source_subnets.is_empty() {
        expressions.push(matcher(json!({"meta":{"key":"nfproto"}}), json!("ipv4")));
    } else {
        expressions.push(matcher(
            json!({"payload":{"protocol":"ip","field":"saddr"}}),
            one_or_set(source_subnets.iter().map(ipv4_value).collect()),
        ));
    }
    if !source_interfaces.is_empty() {
        expressions.push(matcher(
            json!({"meta":{"key":"iifname"}}),
            names_value(source_interfaces)?,
        ));
    }
    if !original_destinations.is_empty() {
        expressions.push(matcher(
            json!({"ct":{"dir":"original","key":"ip daddr"}}),
            one_or_set(original_destinations.iter().map(ipv4_value).collect()),
        ));
    }
    expressions.push(matcher(
        json!({"payload":{"protocol":"ip","field":"daddr"}}),
        one_or_set(translated.iter().map(ipv4_value).collect()),
    ));
    expressions.push(json!({"match":{
        "op":"in",
        "left":{"ct":{"key":"status"}},
        "right":"dnat"
    }}));
    // One rule per original/translated port pair (#65 stage-4 audit, L3):
    // never the cross product of a shifted range.
    Ok(pairs
        .into_iter()
        .map(|(original, translated)| {
            let mut rule = expressions.clone();
            rule.push(matcher(
                json!({"ct":{"dir":"original","key":"proto-dst"}}),
                port_values(&original),
            ));
            rule.push(matcher(
                json!({"payload":{"protocol":transport,"field":"dport"}}),
                port_values(&translated),
            ));
            rule.push(json!({"accept":null}));
            json!(rule)
        })
        .collect())
}

/// The original and translated port sets a derived accept pairs, one rule
/// each: a port kept (each listed port or range with itself), every
/// original port to one target port, or a shifted range port by port (at
/// most `MAX_SHIFTED_NAT_PORTS`). `None` for any other mapping.
pub(super) fn accept_port_pairs(
    original: &[manyfw_core::PortRange],
    translated: &[manyfw_core::PortRange],
) -> Option<Vec<(Vec<manyfw_core::PortRange>, Vec<manyfw_core::PortRange>)>> {
    use manyfw_core::PortRange;
    if original.is_empty() || translated.is_empty() {
        return None;
    }
    if original == translated {
        return Some(
            original
                .iter()
                .map(|range| (vec![*range], vec![*range]))
                .collect(),
        );
    }
    match (original, translated) {
        (_, [target]) if target.start == target.end => {
            Some(vec![(original.to_vec(), vec![*target])])
        }
        ([from], [to])
            if from.start <= from.end
                && to.start <= to.end
                && from.end - from.start == to.end - to.start
                && u32::from(from.end - from.start)
                    < manyfw_core::backend::MAX_SHIFTED_NAT_PORTS =>
        {
            Some(
                (from.start..=from.end)
                    .zip(to.start..=to.end)
                    .map(|(a, b)| {
                        (
                            vec![PortRange { start: a, end: a }],
                            vec![PortRange { start: b, end: b }],
                        )
                    })
                    .collect(),
            )
        }
        _ => None,
    }
}

/// `oifname "lo" accept`: locally delivered traffic, which no OUTPUT rule
/// decides (ADR-0007 4.5).
pub(super) fn output_loopback_expression() -> Value {
    json!([
        {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lo"}},
        {"accept":null}
    ])
}

/// `ct state invalid drop`, as emitted.
pub(super) fn invalid_drop_expression() -> Value {
    json!([
        {"match":{
            "op":"in",
            "left":{"ct":{"key":"state"}},
            "right":"invalid"
        }},
        {"drop":null}
    ])
}

/// `ct state invalid drop` as emitted or as `nft --json list` may print it
/// (`==` instead of `in`, the flag alone or as a one-element set).
pub(super) fn verified_invalid_expression(expression: &Value) -> bool {
    let Some(expressions) = expression.as_array() else {
        return false;
    };
    if expressions.len() != 2 || expressions[1] != json!({"drop":null}) {
        return false;
    }
    let predicate = &expressions[0]["match"];
    predicate
        .as_object()
        .is_some_and(|fields| fields.len() == 3)
        && predicate["left"] == json!({"ct":{"key":"state"}})
        && matches!(predicate["op"].as_str(), Some("in" | "=="))
        && (predicate["right"] == "invalid" || predicate["right"] == json!({"set":["invalid"]}))
}

fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "ipv4",
        AddressFamily::Ipv6 => "ipv6",
    }
}

fn operation_comment(prefix: &str, operation: &PlanOperation) -> String {
    format!(
        "{prefix}{}",
        fingerprint(&serde_json::to_string(operation).unwrap_or_default())
    )
}

fn exemption_expression(family: AddressFamily, interfaces: &[String]) -> Value {
    let names = if interfaces.len() == 1 {
        json!(interfaces[0])
    } else {
        json!({"set":interfaces})
    };
    json!([
        {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":family_name(family)}},
        {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":names}},
        {"accept":null}
    ])
}

/// The exemption of the bridges Docker names otherwise: links of kind
/// `bridge` only.
fn named_bridge_exemption_expression(family: AddressFamily, bridges: &[String]) -> Value {
    let mut expression = exemption_expression(family, bridges);
    if let Some(statements) = expression.as_array_mut() {
        statements.insert(2, super::bridge_kind_match());
    }
    expression
}

/// The exemption of one Docker bridge name pattern: links of kind `bridge`
/// only.
fn pattern_exemption_expression(family: AddressFamily, pattern: &str) -> Value {
    let [name, kind] = super::bridge_pattern_matches(pattern);
    json!([
        {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":family_name(family)}},
        name,
        kind,
        {"accept":null}
    ])
}

/// The exemption as emitted or listed: its interface set compared as a set.
pub(super) fn verified_exemption_expression(actual: &Value, expected: &Value) -> bool {
    let (Some(actual), Some(expected)) = (actual.as_array(), expected.as_array()) else {
        return false;
    };
    let names = |value: &Value| -> Option<BTreeSet<String>> {
        let right = &value["match"]["right"];
        let listed = match right.as_str() {
            Some(name) => vec![name.to_owned()],
            None => right["set"]
                .as_array()?
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?,
        };
        let set = listed.iter().cloned().collect::<BTreeSet<_>>();
        (set.len() == listed.len()).then_some(set)
    };
    actual.len() >= 3
        && expected.len() == actual.len()
        && actual[0] == expected[0]
        && actual[2..] == expected[2..]
        && actual[1]["match"]["op"] == "=="
        && actual[1]["match"]["left"] == expected[1]["match"]["left"]
        && actual[1]["match"]
            .as_object()
            .is_some_and(|fields| fields.len() == 3)
        && names(&actual[1]).is_some()
        && names(&actual[1]) == names(&expected[1])
}

fn default_drop_expression(family: AddressFamily) -> Value {
    json!([
        {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":family_name(family)}},
        {"drop":null}
    ])
}

/// Every rule of the v2 layout, input chain first, each chain in order.
pub(super) fn owned_rules(plan: &TransactionPlan) -> TxResult<Vec<OwnedRule>> {
    let mut input_rules = Vec::new();
    let mut input_defaults = Vec::new();
    let mut forward_rules = Vec::new();
    let mut exemptions = Vec::new();
    let mut forward_defaults = Vec::new();
    let mut output_rules = Vec::new();
    let mut input_accepts = Vec::new();
    let mut forward_accepts = Vec::new();
    let mut dstnat_rules = Vec::new();
    let mut srcnat_rules = Vec::new();
    let mut ipv6_input = false;
    for operation in typed(plan) {
        match operation {
            PlanOperation::EnsureTranslation { chain, .. } => {
                let comment = operation_comment(NAT_RULE_PREFIX, operation);
                for expr in translation_expressions(operation)? {
                    let rule = (comment.clone(), expr);
                    match chain {
                        manyfw_core::NatChain::Dstnat => dstnat_rules.push(rule),
                        manyfw_core::NatChain::Srcnat => srcnat_rules.push(rule),
                    }
                }
            }
            PlanOperation::EnsureTranslationAccept { path, .. } => {
                let comment = operation_comment(NAT_ACCEPT_PREFIX, operation);
                for expr in translation_accept_expressions(operation)? {
                    let rule = (comment.clone(), expr);
                    match path {
                        PacketPath::Input => input_accepts.push(rule),
                        PacketPath::Forward => forward_accepts.push(rule),
                        PacketPath::Output => {
                            return Err(backend_error("unsupported typed operation"));
                        }
                    }
                }
            }
            PlanOperation::ConnectionState {
                path: PacketPath::Input,
                family,
                ..
            } => ipv6_input |= *family == AddressFamily::Ipv6,
            PlanOperation::ConnectionState { .. } => {}
            PlanOperation::EnsureRule { path, .. } => {
                // One rule, or for a `docker:` source's accept one per set
                // of its pair, adjacent, under the same comment.
                let comment = operation_comment("manyfw-rule-v1-", operation);
                for expression in expected_rule_expressions(operation)? {
                    let rule = (comment.clone(), expression);
                    match path {
                        PacketPath::Input => input_rules.push(rule),
                        PacketPath::Forward => forward_rules.push(rule),
                        PacketPath::Output => output_rules.push(rule),
                    }
                }
            }
            PlanOperation::SetManagedDefault {
                action: Action::Allow,
                ..
            } => {}
            PlanOperation::SetManagedDefault {
                action: Action::Deny,
                path,
                family,
                ..
            } => {
                let rule = (
                    operation_comment("manyfw-default-v1-", operation),
                    default_drop_expression(*family),
                );
                match path {
                    PacketPath::Input => input_defaults.push(rule),
                    PacketPath::Forward => forward_defaults.push(rule),
                    // `default_action` never governs output.
                    PacketPath::Output => return Err(backend_error("unsupported typed operation")),
                }
            }
            PlanOperation::ForwardIngressExemption {
                family,
                interfaces,
                docker_bridges,
                ..
            } => {
                let comment = operation_comment(EXEMPTION_PREFIX, operation);
                if *docker_bridges {
                    // `lo` is no bridge; Docker's named ones are.
                    let (loopback, bridges): (Vec<_>, Vec<_>) =
                        interfaces.iter().cloned().partition(|name| name == "lo");
                    if !loopback.is_empty() {
                        exemptions
                            .push((comment.clone(), exemption_expression(*family, &loopback)));
                    }
                    exemptions.push((
                        comment.clone(),
                        named_bridge_exemption_expression(*family, &bridges),
                    ));
                    exemptions.extend(
                        manyfw_core::backend::DOCKER_BRIDGE_PATTERNS
                            .into_iter()
                            .map(|pattern| {
                                (
                                    comment.clone(),
                                    pattern_exemption_expression(*family, pattern),
                                )
                            }),
                    );
                } else {
                    exemptions.push((comment, exemption_expression(*family, interfaces)));
                }
            }
            PlanOperation::SetManagedDefault {
                action: Action::Reject,
                ..
            }
            | PlanOperation::Diagnostic { .. } => {
                return Err(backend_error("unsupported typed operation"));
            }
        }
    }
    let exceptions = default_deny_exception_rules(ipv6_input)
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let exception = |comment: &'static str| -> TxResult<OwnedRule> {
        Ok(OwnedRule {
            chain: "input",
            comment: comment.to_owned(),
            expr: exceptions
                .get(comment)
                .cloned()
                .ok_or_else(|| backend_error("missing input exception"))?,
        })
    };
    let mut rules = vec![
        exception(INPUT_ESTABLISHED)?,
        OwnedRule {
            chain: "input",
            comment: INPUT_INVALID.into(),
            expr: invalid_drop_expression(),
        },
        exception(INPUT_LOOPBACK)?,
    ];
    if ipv6_input {
        rules.push(exception(INPUT_ICMPV6)?);
        rules.push(exception(INPUT_DHCPV6)?);
    }
    let chain_rules = |chain: &'static str, list: Vec<(String, Value)>| {
        list.into_iter()
            .map(move |(comment, expr)| OwnedRule {
                chain,
                comment,
                expr,
            })
            .collect::<Vec<_>>()
    };
    rules.extend(chain_rules("input", input_rules));
    rules.extend(chain_rules("input", input_accepts));
    rules.extend(chain_rules("input", input_defaults));
    if has_forward_chain(plan) {
        rules.push(OwnedRule {
            chain: "forward",
            comment: FORWARD_ESTABLISHED.into(),
            expr: super::forward_established_related_expression(),
        });
        rules.push(OwnedRule {
            chain: "forward",
            comment: FORWARD_INVALID.into(),
            expr: invalid_drop_expression(),
        });
        rules.extend(chain_rules("forward", forward_rules));
        rules.extend(chain_rules("forward", forward_accepts));
        rules.extend(chain_rules("forward", exemptions));
        rules.extend(chain_rules("forward", forward_defaults));
    } else if !forward_rules.is_empty()
        || !forward_accepts.is_empty()
        || !exemptions.is_empty()
        || !forward_defaults.is_empty()
    {
        return Err(backend_error(
            "FORWARD operations without FORWARD connection state",
        ));
    }
    if has_output_chain(plan) {
        rules.push(OwnedRule {
            chain: "output",
            comment: OUTPUT_ESTABLISHED.into(),
            expr: super::forward_established_related_expression(),
        });
        rules.push(OwnedRule {
            chain: "output",
            comment: OUTPUT_LOOPBACK.into(),
            expr: output_loopback_expression(),
        });
        rules.extend(chain_rules("output", output_rules));
    } else if !output_rules.is_empty() {
        return Err(backend_error(
            "OUTPUT operations without OUTPUT connection state",
        ));
    }
    rules.extend(chain_rules(DSTNAT_CHAIN, dstnat_rules));
    rules.extend(chain_rules(SRCNAT_CHAIN, srcnat_rules));
    Ok(rules)
}

/// Whether a listed rule is what the layout expects: exact expressions,
/// except the forms `nft --json list` canonicalizes.
pub(super) fn listed_rule_matches(actual: &Value, expected: &OwnedRule) -> bool {
    match expected.comment.as_str() {
        INPUT_ESTABLISHED | FORWARD_ESTABLISHED | OUTPUT_ESTABLISHED => {
            verified_established_related_expression(actual)
        }
        INPUT_INVALID | FORWARD_INVALID => verified_invalid_expression(actual),
        INPUT_ICMPV6 => verified_icmpv6_control_expression(actual),
        INPUT_DHCPV6 => super::verified_dhcpv6_client_expression(actual),
        comment if comment.starts_with(EXEMPTION_PREFIX) => {
            verified_exemption_expression(actual, &expected.expr)
        }
        _ => super::listed_expression_matches(actual, &expected.expr),
    }
}

/// Verifies a listed owned table holds exactly the v2 layout of `plan`, in
/// order, with the forward chain present exactly when the layout has one.
pub(super) fn verify_listing(plan: &TransactionPlan, state: &Value) -> TxResult<()> {
    let expected =
        owned_rules(plan).map_err(|_| TransactionError::PostApplyFingerprintUnavailable)?;
    let objects = state["nftables"]
        .as_array()
        .ok_or(TransactionError::OwnershipChanged)?;
    let listed_chain = |name: &str| objects.iter().any(|object| object["chain"]["name"] == name);
    if listed_chain("forward") != has_forward_chain(plan)
        || listed_chain("output") != has_output_chain(plan)
        || listed_chain(DSTNAT_CHAIN) != has_nat_chain(plan, manyfw_core::NatChain::Dstnat)
        || listed_chain(SRCNAT_CHAIN) != has_nat_chain(plan, manyfw_core::NatChain::Srcnat)
    {
        return Err(TransactionError::OwnershipChanged);
    }
    // The owned `docker:` source sets (#65 stage 5): exactly the planned
    // declarations (name and type); their elements are volatile and never
    // compared (ADR-0007 4.6).
    let planned_sets = source_sets(plan)
        .map_err(|_| TransactionError::PostApplyFingerprintUnavailable)?
        .iter()
        .flat_map(|set| {
            set.slot_names().map(|name| {
                (
                    name,
                    source_set_type(set.family).to_owned(),
                    json!(["timeout"]).to_string(),
                    manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS.to_string(),
                )
            })
        })
        .collect::<BTreeSet<_>>();
    let listed_sets = objects
        .iter()
        .filter_map(|object| object.get("set"))
        .map(|set| {
            (
                set["name"].as_str().unwrap_or_default().to_owned(),
                set["type"].as_str().unwrap_or_default().to_owned(),
                set["flags"].to_string(),
                set["timeout"].to_string(),
            )
        })
        .collect::<Vec<_>>();
    if listed_sets.len() != planned_sets.len()
        || listed_sets.into_iter().collect::<BTreeSet<_>>() != planned_sets
    {
        return Err(TransactionError::OwnershipChanged);
    }
    let actual = objects
        .iter()
        .filter_map(|object| object.get("rule"))
        .collect::<Vec<_>>();
    if actual.len() != expected.len() {
        return Err(TransactionError::OwnershipChanged);
    }
    // Rules of one chain are listed in order, chains in the order the table
    // lists them; compare chain by chain.
    for chain in ["input", "forward", "output", DSTNAT_CHAIN, SRCNAT_CHAIN] {
        let listed = actual
            .iter()
            .filter(|rule| rule["chain"] == chain)
            .collect::<Vec<_>>();
        let planned = expected
            .iter()
            .filter(|rule| rule.chain == chain)
            .collect::<Vec<_>>();
        if listed.len() != planned.len()
            || listed.iter().zip(&planned).any(|(listed, planned)| {
                listed["comment"].as_str() != Some(planned.comment.as_str())
                    || !listed_rule_matches(&listed["expr"], planned)
            })
        {
            return Err(TransactionError::OwnershipChanged);
        }
    }
    if actual.iter().any(|rule| {
        !matches!(
            rule["chain"].as_str(),
            Some("input" | "forward" | "output" | DSTNAT_CHAIN | SRCNAT_CHAIN)
        )
    }) {
        return Err(TransactionError::OwnershipChanged);
    }
    Ok(())
}

/// The base chains on the output hook (in an `ip`, `ip6`, or `inet` table)
/// of a live ruleset.
struct LiveOutputHook {
    /// One with a readable priority.
    placed: bool,
    /// One without (no integer `prio`).
    unplaced: bool,
    /// ManyFW's own is one of them.
    own: bool,
}

fn live_output_hook(ruleset: &Value) -> TxResult<LiveOutputHook> {
    live_hook(ruleset, "output")
}

/// The base chains on `hook` (in an `ip`, `ip6`, or `inet` table).
fn live_hook(ruleset: &Value, hook_name: &str) -> TxResult<LiveOutputHook> {
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?;
    let mut hook = LiveOutputHook {
        placed: false,
        unplaced: false,
        own: false,
    };
    for chain in entries.iter().filter_map(|entry| entry.get("chain")) {
        if chain["hook"] != hook_name
            || !matches!(chain["family"].as_str(), Some("ip" | "ip6" | "inet"))
        {
            continue;
        }
        if chain["prio"].as_i64().is_some() {
            hook.placed = true;
        } else {
            hook.unplaced = true;
        }
        hook.own |= chain["family"] == "inet" && chain["table"] == TABLE;
    }
    Ok(hook)
}

/// Whether the plan's hook evidence for `hook` is the adapter's proof that
/// no foreign base chain sits on it (#65 stage 6): the planner records such
/// hooks in its preconditions, which the transaction carries as the JSON
/// first entry. Only these hooks accept an absent base chain at Apply.
fn plan_relies_on_bare_hook(plan: &TransactionPlan, hook: manyfw_core::backend::Hook) -> bool {
    plan.preconditions.iter().any(|entry| {
        serde_json::from_str::<manyfw_core::backend::Preconditions>(entry)
            .is_ok_and(|preconditions| preconditions.hooks_without_foreign_chains.contains(&hook))
    })
}

/// The admission of a new Apply only, as for OUTPUT (#65 stage 4): the
/// planner admits NAT entries only with their hook observed (prerouting
/// for dstnat, postrouting for srcnat), and Apply rechecks it on the live
/// listing it binds. Recovery never runs it.
///
/// A plan whose hook evidence is "no foreign base chain on it" (#65 stage 6)
/// also meets it with no base chain live, but only while `bare` (the
/// planner's own predicate on the live capture: the nft listing AND
/// iptables-legacy, fully read) still holds for the hook; a base chain whose
/// priority cannot be read is still refused (it could run before or after
/// ManyFW's).
pub(super) fn require_live_nat_hooks(
    plan: &TransactionPlan,
    ruleset: &Value,
    bare: &dyn Fn(manyfw_core::backend::Hook) -> bool,
) -> TxResult<()> {
    for (chain, hook, planner_hook) in [
        (
            manyfw_core::NatChain::Dstnat,
            "prerouting",
            manyfw_core::backend::Hook::Prerouting,
        ),
        (
            manyfw_core::NatChain::Srcnat,
            "postrouting",
            manyfw_core::backend::Hook::Postrouting,
        ),
    ] {
        if !has_nat_chain(plan, chain) {
            continue;
        }
        let live = live_hook(ruleset, hook)?;
        if !live.unplaced
            && !live.placed
            && plan_relies_on_bare_hook(plan, planner_hook)
            && bare(planner_hook)
        {
            continue;
        }
        if !live.placed {
            return Err(backend_error(&format!(
                "{} base chain on the {hook} hook in the live ruleset, so the {hook} hook prerequisite of this plan's NAT entries is not established; rediscover and re-plan",
                if live.unplaced {
                    "no readable priority on any"
                } else {
                    "no"
                }
            )));
        }
    }
    Ok(())
}

/// Admission of a NEW Apply only (#65 stage-3 audit item 10, re-audit items
/// 1 and 6): the planner admits OUTPUT rules only with the output hook
/// observed, a base chain on it with its priority (there is no capability
/// field for it), and Apply rechecks that prerequisite on the live listing
/// it binds; a base chain on the hook whose priority cannot be read is no
/// such evidence. Recovery, rollback, and the recognition of an already
/// restored checkpoint never run it: after a reboot no foreign chain may
/// have recreated the hook, and restoring a valid checkpoint must not
/// depend on it.
pub(super) fn require_live_output_hook(
    plan: &TransactionPlan,
    ruleset: &Value,
    bare: &dyn Fn(manyfw_core::backend::Hook) -> bool,
) -> TxResult<()> {
    if !has_output_chain(plan) {
        return Ok(());
    }
    let hook = live_output_hook(ruleset)?;
    if hook.placed {
        return Ok(());
    }
    // The adapter's proof of no foreign base chain on the hook (#65 stage
    // 6): an absent base chain meets it while the proof still holds on the
    // live capture (iptables-legacy included), an unreadable one does not.
    if !hook.unplaced
        && plan_relies_on_bare_hook(plan, manyfw_core::backend::Hook::Output)
        && bare(manyfw_core::backend::Hook::Output)
    {
        return Ok(());
    }
    Err(backend_error(if hook.unplaced {
        "the base chains on the output hook in the live ruleset have no readable priority, so the OUTPUT hook prerequisite of this plan's OUTPUT rules is not established; rediscover and re-plan"
    } else {
        "no base chain on the output hook is observed in the live ruleset, so the OUTPUT hook prerequisite of this plan's OUTPUT rules is not met; rediscover and re-plan"
    }))
}

fn family_matches(network: &ipnet::IpNet, family: AddressFamily) -> bool {
    network.addr().is_ipv4() == (family == AddressFamily::Ipv4)
}

fn exact_interfaces(interfaces: &[InterfaceSelector]) -> bool {
    interfaces.iter().all(|interface| {
        matches!(interface, InterfaceSelector::Exact(name) if valid_interface_name(name))
    })
}

fn forward_resource(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "manyfw-forward-v4",
        AddressFamily::Ipv6 => "manyfw-forward-v6",
    }
}

fn output_resource(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "manyfw-output-v4",
        AddressFamily::Ipv6 => "manyfw-output-v6",
    }
}

/// An OUTPUT rule's `host:` source: `host:self` matches every source (no
/// source match), `host:local-address:<ip>` exactly that address.
fn output_source_ok(source: &Selector, subnets: &[ipnet::IpNet], family: AddressFamily) -> bool {
    let Selector::Host(id) = source else {
        return false;
    };
    if id == "self" {
        return subnets.is_empty();
    }
    let Some(address) = id
        .strip_prefix("local-address:")
        .and_then(|address| address.parse::<std::net::IpAddr>().ok())
    else {
        return false;
    };
    address.is_ipv4() == (family == AddressFamily::Ipv4) && subnets == [ipnet::IpNet::from(address)]
}

/// Structural validation of a v2-layout plan: every operation one this
/// layout writes, bound to its resource, with coherent connection state,
/// defaults, and exemptions. Foreign-conflict analysis is separate.
pub(super) fn validate_structure(
    plan: &TransactionPlan,
    ruleset: &Value,
    owned_present: bool,
) -> TxResult<Vec<PlanOperation>> {
    if plan.operations.is_empty() {
        return Err(backend_error("empty operation list"));
    }
    let has_own_input = compatible_input_hook(ruleset)?;
    let has_own_forward = compatible_forward_hook(ruleset)?;
    let has_own_output = live_output_hook(ruleset)?.own;
    if (has_own_input || has_own_forward || has_own_output) && !owned_present {
        return Err(TransactionError::OwnershipChanged);
    }
    let mut states = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    let mut input_defaults = BTreeMap::new();
    let mut forward_defaults = BTreeSet::new();
    let mut exemptions = BTreeSet::new();
    let unsupported = || backend_error("unsupported typed operation");
    for operation in &plan.operations {
        let typed = operation
            .planned_operation
            .as_ref()
            .ok_or(TransactionError::OwnershipChanged)?;
        let (path, family, managed) = match typed {
            PlanOperation::ConnectionState {
                path,
                family,
                managed_resource,
            } => {
                if !states.insert((*path, *family)) {
                    return Err(backend_error("duplicate connection-state operation"));
                }
                (*path, *family, managed_resource)
            }
            PlanOperation::SetManagedDefault {
                action,
                path,
                family,
                managed_resource,
            } => {
                match (path, action) {
                    (PacketPath::Input, Action::Allow | Action::Deny) => {
                        if input_defaults.insert(*family, *action).is_some() {
                            return Err(backend_error("duplicate input default operation"));
                        }
                    }
                    (PacketPath::Forward, Action::Deny) => {
                        if !forward_defaults.insert(*family) {
                            return Err(backend_error("duplicate forward default operation"));
                        }
                    }
                    _ => return Err(unsupported()),
                }
                scopes.insert((*path, *family));
                (*path, *family, managed_resource)
            }
            PlanOperation::ForwardIngressExemption {
                family,
                interfaces,
                managed_resource,
                bridge_links,
                docker_bridges,
            } => {
                // Bridges admitted by name form bind no link; otherwise every
                // exempted name but `lo` is a correlated bridge link.
                let bridges = interfaces
                    .iter()
                    .filter(|name| name.as_str() != "lo")
                    .collect::<BTreeSet<_>>();
                let bound = if *docker_bridges {
                    bridge_links.is_empty()
                        && interfaces
                            .iter()
                            .any(|name| name == manyfw_core::backend::DEFAULT_DOCKER_BRIDGE)
                } else {
                    bridges
                        == bridge_links
                            .iter()
                            .map(|link| &link.name)
                            .collect::<BTreeSet<_>>()
                        && bridge_links.len() == bridges.len()
                        && bridge_links.iter().all(|link| link.ifindex != 0)
                };
                if !bound {
                    return Err(unsupported());
                }
                if interfaces.is_empty()
                    || !interfaces.iter().all(|name| valid_interface_name(name))
                    || !interfaces.iter().any(|name| name == "lo")
                    || interfaces.iter().collect::<BTreeSet<_>>().len() != interfaces.len()
                    || !exemptions.insert(*family)
                {
                    return Err(unsupported());
                }
                scopes.insert((PacketPath::Forward, *family));
                (PacketPath::Forward, *family, managed_resource)
            }
            PlanOperation::EnsureRule {
                source,
                source_subnets,
                source_interfaces,
                destination,
                path,
                family,
                action,
                protocol,
                ports,
                host_port,
                container_port,
                host_address,
                requires_dnat_original_destination: false,
                requires_conntrack,
                publication,
                container_targets,
                managed_resource,
                destination_subnets,
                destination_interfaces,
                excluded_source_interfaces,
                ..
            } => {
                let source_ok = match (source, path) {
                    // Locally generated traffic (#65 stage 3): OUTPUT only.
                    (Selector::Host(_), PacketPath::Output) => {
                        source_interfaces.is_empty()
                            && output_source_ok(source, source_subnets, *family)
                    }
                    (_, PacketPath::Output) | (Selector::Host(_), _) => false,
                    // A `docker:` source (#65 stage 5): an allow on INPUT or
                    // FORWARD carrying its well-formed set, matched with its
                    // planned bridges and subnets.
                    (source, PacketPath::Input) if manyfw_core::is_any_container(source) => {
                        source_subnets.is_empty()
                            && *action == Action::Allow
                            && super::docker_ingress_names(source_interfaces).is_ok()
                    }
                    (source, _) if manyfw_core::is_any_container(source) => false,
                    (Selector::Docker(_), PacketPath::Input | PacketPath::Forward) => {
                        manyfw_core::backend::docker_source_shape_violation(typed).is_none()
                    }
                    (Selector::Any, _) => source_subnets.is_empty() && source_interfaces.is_empty(),
                    // A `/0` `host:published` source has no source match.
                    (Selector::Cidr(_) | Selector::Zone(_), _) => {
                        !source_subnets.is_empty()
                            || !source_interfaces.is_empty()
                            || manyfw_core::is_host_published(destination)
                    }
                    _ => false,
                };
                let common = source_ok
                    && (manyfw_core::is_any_container(source)
                        || exact_interfaces(source_interfaces))
                    && exact_interfaces(destination_interfaces)
                    && source_subnets
                        .iter()
                        .all(|network| family_matches(network, *family))
                    && destination_subnets
                        .iter()
                        .all(|network| family_matches(network, *family))
                    && host_address.as_ref().is_none_or(|address| {
                        address.is_ipv4() == (*family == AddressFamily::Ipv4)
                    })
                    && valid_protocol_ports(*protocol, ports, *family);
                let network_destination =
                    matches!(destination, Selector::Cidr(_) | Selector::Zone(_));
                let published = manyfw_core::is_host_published(destination);
                let shape = match path {
                    // `host:published`: a tcp/udp allow of host ports, on
                    // INPUT and FORWARD, matching no publication.
                    path if published => {
                        *path != PacketPath::Output
                            && *action == Action::Allow
                            && matches!(protocol, Protocol::Tcp | Protocol::Udp)
                            && destination_subnets.is_empty()
                            && destination_interfaces.is_empty()
                            && excluded_source_interfaces.is_empty()
                            && host_address.is_none()
                            && host_port.is_none()
                            && container_port.is_none()
                            && !requires_conntrack
                            && publication.is_none()
                            && container_targets.is_empty()
                            && (!source_subnets.is_empty()
                                || !source_interfaces.is_empty()
                                || manyfw_core::listed_ports_only(ports))
                    }
                    // ADR-0007 4.4 and 4.3 (#65 stage 3): `any` matches no
                    // destination; `cidr:` its networks; a zone its networks
                    // or output interfaces (or both). A `docker:`
                    // destination is refused in stage 3 (#65 stage-3 audit,
                    // item 5), whatever the operation carries.
                    PacketPath::Output => {
                        let destination_ok = match destination {
                            Selector::Any => {
                                destination_subnets.is_empty()
                                    && destination_interfaces.is_empty()
                                    && container_targets.is_empty()
                            }
                            Selector::Cidr(_) => {
                                !destination_subnets.is_empty()
                                    && destination_interfaces.is_empty()
                                    && container_targets.is_empty()
                            }
                            Selector::Zone(_) => {
                                (!destination_subnets.is_empty()
                                    || !destination_interfaces.is_empty())
                                    && container_targets.is_empty()
                            }
                            Selector::Docker(_) => false,
                            _ => false,
                        };
                        destination_ok
                            && matches!(action, Action::Allow | Action::Deny | Action::Reject)
                            && excluded_source_interfaces.is_empty()
                            && host_address.is_none()
                            && host_port.is_none()
                            && container_port.is_none()
                            && !requires_conntrack
                            && publication.is_none()
                    }
                    PacketPath::Input => {
                        let destination_ok = match destination {
                            Selector::Host(_) => destination_subnets.is_empty(),
                            // A host-network container listens on this host:
                            // only a drop is planned there (an allow would be
                            // host-wide, see the planner).
                            Selector::Docker(_) => {
                                *action == Action::Deny
                                    && destination_subnets.is_empty()
                                    && host_address.is_none()
                            }
                            Selector::Cidr(_) | Selector::Zone(_) => {
                                !destination_subnets.is_empty() && host_address.is_none()
                            }
                            _ => false,
                        };
                        destination_ok
                            && destination_interfaces.is_empty()
                            && host_port.is_none()
                            && container_port.is_none()
                            && !requires_conntrack
                            && publication.is_none()
                            && container_targets.is_empty()
                    }
                    PacketPath::Forward if network_destination => {
                        matches!(action, Action::Allow | Action::Deny)
                            && !destination_subnets.is_empty()
                            && host_address.is_none()
                            && host_port.is_none()
                            && container_port.is_none()
                            && !requires_conntrack
                            && publication.is_none()
                            && container_targets.is_empty()
                    }
                    PacketPath::Forward => {
                        matches!(destination, Selector::Docker(_))
                            && matches!(action, Action::Allow | Action::Deny)
                            // An allow must name the container's bridge; a
                            // drop never does.
                            && (if *action == Action::Allow {
                                !destination_interfaces.is_empty()
                            } else {
                                destination_interfaces.is_empty()
                            })
                            && destination_subnets.is_empty()
                            && matches!(protocol, Protocol::Tcp | Protocol::Udp)
                            && *requires_conntrack
                            && *publication == Some(manyfw_core::docker::PublicationMechanism::Nat)
                            && host_port.is_some_and(|port| port > 0)
                            && container_port.is_some_and(|port| port > 0)
                            && !container_targets.is_empty()
                            && container_targets.iter().all(|target| {
                                target.address.is_ipv4() == (*family == AddressFamily::Ipv4)
                            })
                    }
                };
                if !(common && shape) {
                    return Err(unsupported());
                }
                scopes.insert((*path, *family));
                (*path, *family, managed_resource)
            }
            // ManyFW's own nat chains (#65 stage 4): no connection state,
            // no default; each entry bound to its chain's resource.
            PlanOperation::EnsureTranslation {
                chain,
                family,
                managed_resource,
                ..
            } => {
                translation_expressions(typed)?;
                let expected = match chain {
                    manyfw_core::NatChain::Dstnat => "manyfw-dstnat-v4",
                    manyfw_core::NatChain::Srcnat => "manyfw-srcnat-v4",
                };
                if *family != AddressFamily::Ipv4
                    || managed_resource.as_deref() != Some(expected)
                    || operation.resource != expected
                {
                    return Err(TransactionError::OwnershipChanged);
                }
                continue;
            }
            PlanOperation::EnsureTranslationAccept {
                path,
                family,
                managed_resource,
                ..
            } => {
                translation_accept_expressions(typed)?;
                scopes.insert((*path, *family));
                (*path, *family, managed_resource)
            }
            PlanOperation::EnsureRule { .. } | PlanOperation::Diagnostic { .. } => {
                return Err(unsupported());
            }
        };
        let resource = managed
            .as_deref()
            .ok_or(TransactionError::OwnershipChanged)?;
        let in_owned_chain =
            resource.starts_with("manyfw-forward-") || resource.starts_with("manyfw-output-");
        if operation.resource != resource
            || (path == PacketPath::Forward && resource != forward_resource(family))
            || (path == PacketPath::Output && resource != output_resource(family))
            || (path == PacketPath::Input && in_owned_chain)
        {
            return Err(TransactionError::OwnershipChanged);
        }
    }
    if input_defaults.is_empty() {
        return Err(backend_error("plan must define an explicit input default"));
    }
    // The layout emits rules in plan order, and the reviewed closure list
    // assumes the planner's order: rule operations out of it are refused
    // (#65 stage-2 Opus audit, N2).
    let rule_keys = typed(plan)
        .filter(|operation| matches!(operation, PlanOperation::EnsureRule { .. }))
        .map(manyfw_core::backend::operation_sort_key)
        .collect::<Vec<_>>();
    if rule_keys.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(backend_error(
            "the schema v2 plan's rule operations are not in the planner's order (priority, then rule id); re-plan instead of editing the plan",
        ));
    }
    // The nat chains and the derived accepts are emitted in plan order
    // too: the planner's (chain, NAT priority, entry id).
    for kind in [0, 1] {
        let keys = typed(plan)
            .filter(|operation| match kind {
                0 => matches!(operation, PlanOperation::EnsureTranslation { .. }),
                _ => matches!(operation, PlanOperation::EnsureTranslationAccept { .. }),
            })
            .map(manyfw_core::backend::operation_sort_key)
            .collect::<Vec<_>>();
        if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(backend_error(
                "the schema v2 plan's NAT operations are not in the planner's order (chain, NAT priority, then entry id), or repeat one; re-plan instead of editing the plan",
            ));
        }
    }
    // A v2 deny default closes INPUT and FORWARD together: with any input
    // deny default, both families' FORWARD exemption and default; with an
    // allow default, neither.
    let both = BTreeSet::from([AddressFamily::Ipv4, AddressFamily::Ipv6]);
    let denies = input_defaults
        .values()
        .any(|action| *action == Action::Deny);
    let forward_tail = if denies { both } else { BTreeSet::new() };
    if forward_defaults != forward_tail || exemptions != forward_tail {
        return Err(backend_error(
            "a schema v2 deny default needs the FORWARD exemption and default of both families, and an allow default neither",
        ));
    }
    // Every chain scope runs with its connection state; a forward default
    // always has its exemption, and an exemption only exists with one.
    if !scopes.iter().all(|scope| states.contains(scope))
        || !states.iter().all(|scope| scopes.contains(scope))
        || forward_defaults != exemptions
    {
        return Err(backend_error(
            "the schema v2 connection state, FORWARD defaults, and exemptions are incoherent",
        ));
    }
    // One definition per owned `docker:` source set (#65 stage 5).
    source_sets(plan)?;
    Ok(typed(plan).cloned().collect())
}
