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
//!   otherwise.
//!
//! The rule list built here is the one source of truth for the apply batch,
//! for post-apply and interrupted-recovery verification, and for the
//! expected owned comments.

use super::{
    TABLE, TxResult, backend_error, compatible_forward_hook, compatible_input_hook,
    default_deny_exception_rules, expected_rule_expression, fingerprint, valid_interface_name,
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
pub(super) const FORWARD_ESTABLISHED: &str = "manyfw-forward-exception-v1-established-related";
pub(super) const FORWARD_INVALID: &str = "manyfw-forward-exception-v2-invalid";
pub(super) const EXEMPTION_PREFIX: &str = "manyfw-exemption-v2-";
pub(super) const OUTPUT_ESTABLISHED: &str = "manyfw-output-exception-v1-established-related";
pub(super) const OUTPUT_LOOPBACK: &str = "manyfw-output-exception-v1-loopback";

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
    actual.len() == 3
        && expected.len() == 3
        && actual[0] == expected[0]
        && actual[2] == expected[2]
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
    let mut ipv6_input = false;
    for operation in typed(plan) {
        match operation {
            PlanOperation::ConnectionState {
                path: PacketPath::Input,
                family,
                ..
            } => ipv6_input |= *family == AddressFamily::Ipv6,
            PlanOperation::ConnectionState { .. } => {}
            PlanOperation::EnsureRule { path, .. } => {
                let rule = (
                    operation_comment("manyfw-rule-v1-", operation),
                    expected_rule_expression(operation)?,
                );
                match path {
                    PacketPath::Input => input_rules.push(rule),
                    PacketPath::Forward => forward_rules.push(rule),
                    PacketPath::Output => output_rules.push(rule),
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
                family, interfaces, ..
            } => exemptions.push((
                operation_comment(EXEMPTION_PREFIX, operation),
                exemption_expression(*family, interfaces),
            )),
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
        rules.extend(chain_rules("forward", exemptions));
        rules.extend(chain_rules("forward", forward_defaults));
    } else if !forward_rules.is_empty() || !exemptions.is_empty() || !forward_defaults.is_empty() {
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
    for chain in ["input", "forward", "output"] {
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
    if actual
        .iter()
        .any(|rule| !matches!(rule["chain"].as_str(), Some("input" | "forward" | "output")))
    {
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
    let entries = ruleset["nftables"]
        .as_array()
        .ok_or_else(|| backend_error("nftables ruleset lacks object list"))?;
    let mut hook = LiveOutputHook {
        placed: false,
        unplaced: false,
        own: false,
    };
    for chain in entries.iter().filter_map(|entry| entry.get("chain")) {
        if chain["hook"] != "output"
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

/// Admission of a NEW Apply only (#65 stage-3 audit item 10, re-audit items
/// 1 and 6): the planner admits OUTPUT rules only with the output hook
/// observed, a base chain on it with its priority (there is no capability
/// field for it), and Apply rechecks that prerequisite on the live listing
/// it binds; a base chain on the hook whose priority cannot be read is no
/// such evidence. Recovery, rollback, and the recognition of an already
/// restored checkpoint never run it: after a reboot no foreign chain may
/// have recreated the hook, and restoring a valid checkpoint must not
/// depend on it.
pub(super) fn require_live_output_hook(plan: &TransactionPlan, ruleset: &Value) -> TxResult<()> {
    if !has_output_chain(plan) {
        return Ok(());
    }
    let hook = live_output_hook(ruleset)?;
    if hook.placed {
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
            } => {
                // Every exempted name but `lo` is a correlated bridge link.
                let bridges = interfaces
                    .iter()
                    .filter(|name| name.as_str() != "lo")
                    .collect::<BTreeSet<_>>();
                if bridges
                    != bridge_links
                        .iter()
                        .map(|link| &link.name)
                        .collect::<BTreeSet<_>>()
                    || bridge_links.len() != bridges.len()
                    || bridge_links.iter().any(|link| link.ifindex == 0)
                {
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
                    (Selector::Any, _) => source_subnets.is_empty() && source_interfaces.is_empty(),
                    (Selector::Cidr(_) | Selector::Zone(_), _) => {
                        !source_subnets.is_empty() || !source_interfaces.is_empty()
                    }
                    _ => false,
                };
                let common = source_ok
                    && exact_interfaces(source_interfaces)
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
                let shape = match path {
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
    Ok(typed(plan).cloned().collect())
}
