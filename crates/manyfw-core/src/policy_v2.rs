//! Policy schema version 2 (ADR-0007 section 4): parsing, validation and
//! normalization only.
//!
//! Schema v2 is inert in this release stage: the planner blocks every
//! construct v1 could not express (see `backend::v2_only_rule_shape`), so a
//! v2 policy never changes what Apply would do. This module reuses the v1
//! helpers for everything the two versions share.

use super::{
    Action, Diagnostic, DiagnosticCode, ErrorCode, InterfaceSelector, NatAction, NatChain, NatRule,
    NormalizedPolicy, Overlap, PolicyError, PortScope, Protocol, RawPort, RawRule, Rule, Schema,
    Selector, Severity, Validation, ValidationReport, Zone, analyze_rules, check_duplicate_ids,
    compare_port_scope, missing, normalize_ports, normalize_rule, normalize_zone_members,
    parse_port, parse_prefixed_selector, parse_protocol, ports_overlap, protocol_key, selector_key,
    selector_overlap, sort_diagnostics, sort_rules, validate_rule_id,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// The host id that names any address of this host.
pub(crate) const HOST_SELF: &str = "self";
/// The host id `host:published`: these host ports, whoever serves them.
pub(crate) const HOST_PUBLISHED: &str = "published";
/// The `docker:` id `docker:*`: any container on this host. `*` is not a
/// character a logical identity may hold, so it never names one.
pub(crate) const ANY_CONTAINER: &str = "*";

/// Whether `selector` is `host:published`: a destination that names host
/// ports, whoever serves them (a container behind DNAT, docker-proxy, or a
/// host program).
pub fn is_host_published(selector: &Selector) -> bool {
    matches!(selector, Selector::Host(id) if id == HOST_PUBLISHED)
}

/// Whether `selector` is `docker:*`, any container on this host: a source
/// matched by the bridge it arrives from, never by identity or address.
pub fn is_any_container(selector: &Selector) -> bool {
    matches!(selector, Selector::Docker(id) if id == ANY_CONTAINER)
}
/// The prefix of the host id that names one observed local address.
pub(crate) const HOST_LOCAL_ADDRESS_PREFIX: &str = "local-address:";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfigV2 {
    version: Option<u32>,
    default_action: Option<String>,
    #[serde(default)]
    zones: BTreeMap<String, RawZoneV2>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    nat: Vec<RawNat>,
    /// Read only to refuse it with a precise error: v2 removed `[services]`.
    #[serde(default)]
    services: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZoneV2 {
    #[serde(default)]
    interfaces: Vec<String>,
    #[serde(default)]
    subnets: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNat {
    id: Option<String>,
    chain: Option<String>,
    action: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    protocol: Option<String>,
    ports: Option<Vec<RawPort>>,
    port_scope: Option<String>,
    to_address: Option<String>,
    to_port: Option<RawPort>,
    priority: Option<u32>,
}

pub(crate) fn normalize(raw: RawConfigV2) -> Result<ValidationReport, PolicyError> {
    let version = raw.version.ok_or_else(|| missing("version"))?;
    if version != 2 {
        return Err(super::unsupported_schema());
    }
    if raw.services.is_some() {
        return Err(Validation {
            code: ErrorCode::UnsupportedSchema,
            message: "schema version 2 removed the deprecated [services] syntax; write each service as an explicit [[rules]] entry with id, source, destination, protocol, ports or port_scope, action and priority".into(),
        });
    }
    let default_action = match raw.default_action.as_deref() {
        None => return Err(missing("default_action")),
        Some("allow") => Action::Allow,
        Some("deny") => Action::Deny,
        Some(other) => {
            return Err(Validation {
                code: ErrorCode::InvalidDefaultAction,
                message: format!(
                    "unsupported default_action {other:?}; schema version 2 accepts \"allow\" or \"deny\""
                ),
            });
        }
    };

    let mut zones = BTreeMap::new();
    for (name, raw_zone) in raw.zones {
        zones.insert(name.clone(), normalize_zone(&name, raw_zone)?);
    }

    let mut rules = Vec::with_capacity(raw.rules.len());
    for raw_rule in raw.rules {
        reject_reserved_id(raw_rule.id.as_deref())?;
        rules.push(normalize_rule(raw_rule, &zones, Schema::V2)?);
    }
    let mut nat = Vec::with_capacity(raw.nat.len());
    for raw_nat in raw.nat {
        nat.push(normalize_nat(raw_nat, &zones)?);
    }
    check_duplicate_ids(&rules)?;
    check_nat_ids(&rules, &nat)?;
    sort_rules(&mut rules);
    sort_nat(&mut nat);

    let mut diagnostics = analyze_published(&rules, &zones)?;
    diagnostics.extend(analyze_rules(&rules)?);
    diagnostics.extend(analyze_nat(&nat)?);
    sort_diagnostics(&mut diagnostics);

    Ok(ValidationReport {
        policy: NormalizedPolicy {
            version,
            default_action,
            zones,
            rules,
            nat,
        },
        diagnostics,
    })
}

/// The non-blocking `Migration` diagnostic `manyfw check` adds for a v1
/// policy. It is not part of [`ValidationReport`], so the normalized v1
/// report and its serialized forms stay unchanged.
pub fn migration_diagnostic(policy: &NormalizedPolicy) -> Option<Diagnostic> {
    (policy.version == 1).then(|| Diagnostic {
        code: DiagnosticCode::Migration,
        severity: Severity::Info,
        message: "policy schema version 2 is defined (docs/SPECIFICATION.md, \"Schema version 2\"); this v1 policy keeps its current semantics. Under v2, default_action = \"deny\" also closes inbound forwarded traffic, including Docker-published ports, and [services] is removed. v2-only constructs are not enforceable yet (#65)".into(),
        location: Some("version".into()),
        rule_ids: Vec::new(),
    })
}

fn reject_reserved_id(id: Option<&str>) -> Result<(), PolicyError> {
    if id.is_some_and(|id| id.starts_with("legacy.")) {
        return Err(Validation {
            code: ErrorCode::InvalidRuleId,
            message: "the legacy. rule-id prefix is reserved for migrated services".into(),
        });
    }
    Ok(())
}

fn normalize_zone(name: &str, raw: RawZoneV2) -> Result<Zone, PolicyError> {
    if name.trim().is_empty() || (raw.interfaces.is_empty() && raw.subnets.is_empty()) {
        return Err(Validation {
            code: ErrorCode::InvalidZone,
            message: format!("zone {name:?} must declare at least one interface or subnet"),
        });
    }
    normalize_zone_members(name, raw.interfaces, raw.subnets)
}

/// Parses a v2 selector. Every typed selector is valid in both positions;
/// the position combinations v2 refuses are checked by [`validate_rule`].
pub(crate) fn parse_selector(
    value: &str,
    zones: &BTreeMap<String, Zone>,
) -> Result<Selector, PolicyError> {
    if value == "any" {
        return Ok(Selector::Any);
    }
    if !value.contains(':') {
        return Err(Validation {
            code: ErrorCode::InvalidSelector,
            message: format!(
                "selector {value:?} must use a qualified prefix or be the bare selector \"any\""
            ),
        });
    }
    match parse_prefixed_selector(value, zones)? {
        Selector::Host(id) => Ok(Selector::Host(canonical_host_id(&id)?)),
        selector => Ok(selector),
    }
}

/// `host:local-address:<ip>` must name a unicast address and is stored in
/// canonical form. `host:self` and any other id are kept as written: other
/// ids are structurally valid but the planner blocks them as unresolved.
fn canonical_host_id(id: &str) -> Result<String, PolicyError> {
    let Some(address) = id.strip_prefix(HOST_LOCAL_ADDRESS_PREFIX) else {
        return Ok(id.to_owned());
    };
    let parsed = address.parse::<IpAddr>().map_err(|_| Validation {
        code: ErrorCode::InvalidSelector,
        message: format!("host:local-address requires an IP address, got {address:?}"),
    })?;
    if !is_unicast_local_address(parsed) {
        return Err(Validation {
            code: ErrorCode::InvalidSelector,
            message: format!("host:local-address must name a unicast local address, got {parsed}"),
        });
    }
    Ok(format!("{HOST_LOCAL_ADDRESS_PREFIX}{parsed}"))
}

/// Whether `address` may be a v2 `host:local-address`: not unspecified,
/// multicast, or the IPv4 limited broadcast. Validation and the planner
/// share it, so a hand-built v2 planner input cannot name one either.
pub(crate) fn is_unicast_local_address(address: IpAddr) -> bool {
    let broadcast = matches!(address, IpAddr::V4(address) if address.is_broadcast());
    !address.is_unspecified() && !address.is_multicast() && !broadcast
}

/// Schema v2 rule checks beyond the shared v1 field validation (ADR-0007
/// sections 4.2, 4.4 and 4.6).
pub(crate) fn validate_rule(rule: &Rule) -> Result<(), PolicyError> {
    let position_error = |message: String| Validation {
        code: ErrorCode::InvalidSelectorPosition,
        message,
    };
    match (&rule.source, &rule.destination) {
        (Selector::Host(_), Selector::Host(_)) => {
            return Err(position_error(format!(
                "rule {:?}: a host: source to a host: destination is local-to-local traffic, which the policy refuses",
                rule.id
            )));
        }
        (Selector::Docker(_), Selector::Docker(_)) => {
            return Err(position_error(format!(
                "rule {:?}: container-to-container traffic (docker: source to docker: destination) is out of scope",
                rule.id
            )));
        }
        (source, Selector::Any) if !matches!(source, Selector::Host(_)) => {
            return Err(position_error(format!(
                "rule {:?}: the bare selector \"any\" is valid as a destination only with a host: source; name host:self or a specific destination instead",
                rule.id
            )));
        }
        _ => {}
    }
    if let Some(detail) = intent_shape_refusal(rule) {
        return Err(position_error(detail));
    }
    if matches!(rule.source, Selector::Docker(_)) && rule.action != Action::Allow {
        return Err(Validation {
            code: ErrorCode::InvalidAction,
            message: format!(
                "rule {:?}: a docker: source accepts only action = \"allow\"; a deny or reject could not cover a container's new address",
                rule.id
            ),
        });
    }
    if let Selector::Cidr(network) = &rule.destination {
        if rule.protocol == Protocol::Icmp && network.addr().is_ipv6() {
            return Err(Validation {
                code: ErrorCode::InvalidProtocol,
                message: "icmp requires an IPv4 CIDR destination".into(),
            });
        }
        if rule.protocol == Protocol::Icmpv6 && network.addr().is_ipv4() {
            return Err(Validation {
                code: ErrorCode::InvalidProtocol,
                message: "icmpv6 requires an IPv6 CIDR destination".into(),
            });
        }
    }
    if let (Selector::Cidr(source), Selector::Cidr(destination)) = (&rule.source, &rule.destination)
    {
        if source.addr().is_ipv4() != destination.addr().is_ipv4() {
            return Err(Validation {
                code: ErrorCode::InvalidCidr,
                message: format!(
                    "rule {:?}: source {source} and destination {destination} are different address families and can never match",
                    rule.id
                ),
            });
        }
    }
    Ok(())
}

/// Two allows one of which names `host:published` or `docker:*`.
pub(crate) fn is_intent_allow_pair(left: &Rule, right: &Rule) -> bool {
    let intent =
        |rule: &Rule| is_host_published(&rule.destination) || is_any_container(&rule.source);
    left.action == Action::Allow && right.action == Action::Allow && (intent(left) || intent(right))
}

/// Why a rule naming `host:published` or `docker:*` is not one of their
/// shapes, whatever its zones say. The planner repeats it on its input.
pub(crate) fn intent_shape_refusal(rule: &Rule) -> Option<String> {
    let allow_ports = |selector: &str| {
        if rule.action != Action::Allow {
            Some(format!(
                "rule {:?}: {selector} accepts only action = \"allow\"",
                rule.id
            ))
        } else if !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
            Some(format!(
                "rule {:?}: {selector} names ports; protocol must be \"tcp\" or \"udp\"",
                rule.id
            ))
        } else {
            None
        }
    };
    if is_host_published(&rule.source) {
        return Some(format!(
            "rule {:?}: host:published is only a destination",
            rule.id
        ));
    }
    if is_any_container(&rule.destination) {
        return Some(format!("rule {:?}: docker:* is only a source", rule.id));
    }
    if is_host_published(&rule.destination) {
        if let Some(detail) = allow_ports("host:published") {
            return Some(detail);
        }
    }
    if is_any_container(&rule.source) {
        if let Some(detail) = allow_ports("a docker:* source") {
            return Some(detail);
        }
        if !matches!(&rule.destination, Selector::Host(id) if id == HOST_SELF || id == HOST_PUBLISHED)
        {
            return Some(format!(
                "rule {:?}: a docker:* source is accepted only to host:self or host:published",
                rule.id
            ));
        }
    }
    None
}

/// Whether `ports` is every port: `port_scope = "any"` or the full range.
pub(crate) fn covers_every_port(ports: &PortScope) -> bool {
    match ports {
        PortScope::Any => true,
        PortScope::Specific(ranges) => ranges
            .iter()
            .any(|range| range.start <= 1 && range.end == u16::MAX),
        PortScope::NotApplicable => false,
    }
}

/// Why `source` cannot be the source of a `host:published` allow, whatever
/// the host looks like: it must name addresses or interfaces of its own, and
/// an interface pattern may match any of them. The planner repeats it on its
/// input.
pub(crate) fn published_source_refusal(
    source: &Selector,
    zones: &BTreeMap<String, Zone>,
) -> Option<String> {
    match source {
        Selector::Any | Selector::Cidr(_) => None,
        Selector::Docker(id) if id == ANY_CONTAINER => None,
        Selector::Zone(name) => {
            let Some(zone) = zones.get(name) else {
                return Some(format!("zone {name} is not defined"));
            };
            zone.interfaces
                .iter()
                .any(|interface| matches!(interface, InterfaceSelector::Glob(_)))
                .then(|| {
                    format!(
                        "zone {name} names an interface pattern, which may match the uplink; name the interfaces"
                    )
                })
        }
        Selector::Docker(_) | Selector::Host(_) | Selector::Identity(_) => {
            Some("only any, zone:, cidr: and docker:* sources are accepted".into())
        }
    }
}

/// Whether every address of `network` is private, link-local, carrier-grade
/// NAT (Tailscale's) or loopback space: none the internet routes to us.
pub fn is_private_network(network: &ipnet::IpNet) -> bool {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    ]
    .iter()
    .any(|private| {
        private
            .parse::<ipnet::IpNet>()
            .is_ok_and(|private| private.contains(network))
    })
}

/// Whether a `host:published` source is open to the internet, as far as its
/// addresses alone tell: `any`, or a `cidr:`/subnet-only zone holding a
/// public address. `None` for a zone of interfaces, which the host's default
/// routes decide.
pub(crate) fn public_by_address(source: &Selector, zones: &BTreeMap<String, Zone>) -> Option<bool> {
    match source {
        Selector::Any => Some(true),
        Selector::Cidr(network) => Some(!is_private_network(network)),
        Selector::Zone(name) => {
            let zone = zones.get(name)?;
            let private = !zone.subnets.is_empty() && zone.subnets.iter().all(is_private_network);
            if zone.interfaces.is_empty() {
                Some(!private)
            } else {
                private.then_some(false)
            }
        }
        _ => Some(false),
    }
}

/// Whether `ports` are individually listed ports only: no range, not every
/// port. All a source open to the internet may be given.
pub fn listed_ports_only(ports: &PortScope) -> bool {
    matches!(ports, PortScope::Specific(ranges)
        if !ranges.is_empty() && ranges.iter().all(|range| range.start == range.end))
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Icmpv6 => "icmpv6",
    }
}

/// The ports of `ports` as an operator reads them.
fn ports_list(ports: &PortScope) -> String {
    match ports {
        PortScope::Specific(ranges) => ranges
            .iter()
            .map(|range| {
                if range.start == range.end {
                    range.start.to_string()
                } else {
                    format!("{}-{}", range.start, range.end)
                }
            })
            .collect::<Vec<_>>()
            .join(", "),
        _ => "any".into(),
    }
}

/// What the operator is told about a `host:published` allow the internet
/// reaches.
pub(crate) fn public_warning(rule: &Rule, zones: &BTreeMap<String, Zone>) -> String {
    // A source naming no narrower address excludes CGNAT on IPv4.
    let every_address = match &rule.source {
        Selector::Any => true,
        Selector::Cidr(network) => network.prefix_len() == 0 && network.addr().is_ipv4(),
        Selector::Zone(name) => zones.get(name).is_some_and(|zone| {
            zone.subnets.is_empty()
                || zone
                    .subnets
                    .iter()
                    .any(|subnet| subnet.prefix_len() == 0 && subnet.addr().is_ipv4())
        }),
        _ => false,
    };
    format!(
        "rule {}: {} port(s) {} (source {}) are reachable from the internet, whoever serves them now or later: a container that later publishes one, or a program of this host that listens on one, becomes reachable too{}",
        rule.id,
        protocol_name(rule.protocol),
        ports_list(&rule.ports),
        selector_key(&rule.source),
        if every_address {
            "; this rule does not admit IPv4 sources in 100.64.0.0/10 (Tailscale's range), which need a rule of their own"
        } else {
            ""
        }
    )
}

/// What the operator is told about a `docker:*` allow of every port.
pub(crate) fn every_container_warning(rule: &Rule) -> Option<String> {
    (is_any_container(&rule.source) && covers_every_port(&rule.ports)).then(|| {
        format!(
            "rule {}: every container reaches every {} program listening on this host's non-loopback addresses, those installed later included",
            rule.id,
            protocol_name(rule.protocol)
        )
    })
}

/// Whether two sources are proven to share a packet, proven not to, or
/// neither (`None`), by their interfaces and subnets.
fn sources_overlap(
    deny: &Selector,
    allow: &Selector,
    zones: &BTreeMap<String, Zone>,
) -> Option<bool> {
    if deny == allow || *deny == Selector::Any || *allow == Selector::Any {
        return Some(true);
    }
    let members = |selector: &Selector| match selector {
        Selector::Zone(name) => zones
            .get(name)
            .map(|zone| (zone.interfaces.clone(), zone.subnets.clone())),
        Selector::Cidr(network) => Some((Vec::new(), vec![*network])),
        _ => None,
    };
    let (deny_interfaces, deny_subnets) = members(deny)?;
    let (allow_interfaces, allow_subnets) = members(allow)?;
    let interfaces = if deny_interfaces.is_empty() {
        Some(true)
    } else if allow_interfaces.is_empty() {
        None
    } else if deny_interfaces
        .iter()
        .any(|interface| allow_interfaces.contains(interface))
    {
        Some(true)
    } else {
        deny_interfaces
            .iter()
            .chain(&allow_interfaces)
            .all(|interface| matches!(interface, InterfaceSelector::Exact(_)))
            .then_some(false)
    };
    let subnets = if deny_subnets.is_empty() {
        Some(true)
    } else if allow_subnets.is_empty() {
        None
    } else {
        Some(deny_subnets.iter().any(|left| {
            allow_subnets
                .iter()
                .any(|right| left.contains(&right.network()) || right.contains(&left.network()))
        }))
    };
    match (interfaces, subnets) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

/// What an operator can do about a deny a published allow would outrank.
pub(crate) const DENY_BYPASS_HINT: &str = "give the allow the higher precedence, narrow the deny's sources, ports, or destination, or deny the container itself with destination = \"docker:<id>\"";

/// The denies of the ports `rule` allows that come before it.
fn outranking_denies<'a>(rules: &'a [Rule], rule: &'a Rule) -> impl Iterator<Item = &'a Rule> {
    rules.iter().filter(|deny| {
        deny.action != Action::Allow
            && deny.priority <= rule.priority
            && deny.protocol == rule.protocol
            && ports_overlap(&deny.ports, &rule.ports)
    })
}

/// The denies before the `host:published` allow `rule` that may share a
/// source with it and name their destination by address, with the networks
/// that could be this host's: a loopback one is never a published
/// destination. None for a `docker:*` allow, which forwards nothing.
pub(crate) fn network_denies<'a>(
    rules: &'a [Rule],
    zones: &'a BTreeMap<String, Zone>,
    rule: &'a Rule,
) -> impl Iterator<Item = (&'a Rule, Vec<ipnet::IpNet>)> {
    outranking_denies(rules, rule).filter_map(move |deny| {
        let networks = match &deny.destination {
            Selector::Cidr(network) => vec![*network],
            Selector::Zone(name) => zones.get(name)?.subnets.clone(),
            _ => return None,
        };
        let networks = networks
            .into_iter()
            .filter(|network| !is_loopback_network(network))
            .collect::<Vec<_>>();
        (!is_any_container(&rule.source)
            && !networks.is_empty()
            && sources_overlap(&deny.source, &rule.source, zones) != Some(false))
        .then_some((deny, networks))
    })
}

/// Whether every address of `network` is loopback.
pub(crate) fn is_loopback_network(network: &ipnet::IpNet) -> bool {
    network.network().is_loopback() && network.broadcast().is_loopback()
}

fn deny_overlap_warning(deny: &Rule, allow: &Rule, message: String) -> Diagnostic {
    Diagnostic {
        code: DiagnosticCode::UnknownOverlap,
        severity: Severity::Warning,
        message,
        location: Some(format!(
            "rules[id=\"{}\"],rules[id=\"{}\"]",
            deny.id, allow.id
        )),
        rule_ids: vec![deny.id.clone(), allow.id.clone()],
    }
}

/// The checks of `host:published` that need the zones: its sources, and the
/// denies to this host that it would not obey. Such a deny acts on INPUT
/// only, while a published port is reached through FORWARD.
fn analyze_published(
    rules: &[Rule],
    zones: &BTreeMap<String, Zone>,
) -> Result<Vec<Diagnostic>, PolicyError> {
    let mut diagnostics = Vec::new();
    for rule in rules {
        if let Some(message) = every_container_warning(rule) {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BroadPortScope,
                severity: Severity::Warning,
                message,
                location: Some(format!("rules[id=\"{}\"].port_scope", rule.id)),
                rule_ids: vec![rule.id.clone()],
            });
        }
    }
    for rule in rules
        .iter()
        .filter(|rule| is_host_published(&rule.destination))
    {
        if let Some(reason) = published_source_refusal(&rule.source, zones) {
            return Err(Validation {
                code: ErrorCode::InvalidSelectorPosition,
                message: format!(
                    "rule {:?}: {} is not a source of host:published: {reason}",
                    rule.id,
                    selector_key(&rule.source)
                ),
            });
        }
        if public_by_address(&rule.source, zones) == Some(true) {
            if !listed_ports_only(&rule.ports) {
                return Err(Validation {
                    code: ErrorCode::InvalidPortScope,
                    message: format!(
                        "rule {:?}: source {} is open to the internet, so host:published accepts only individually listed ports from it (no port_scope = \"any\", no ranges)",
                        rule.id,
                        selector_key(&rule.source)
                    ),
                });
            }
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BroadPortScope,
                severity: Severity::Warning,
                message: public_warning(rule, zones),
                location: Some(format!("rules[id=\"{}\"].source", rule.id)),
                rule_ids: vec![rule.id.clone()],
            });
        }
        let spoofable = match &rule.source {
            Selector::Cidr(_) => true,
            Selector::Zone(name) => zones
                .get(name)
                .is_some_and(|zone| zone.interfaces.is_empty()),
            _ => false,
        };
        if spoofable {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BroadPortScope,
                severity: Severity::Warning,
                message: "a host:published source matched by address alone can be spoofed on the uplink; name its interface in a zone".into(),
                location: Some(format!("rules[id=\"{}\"].source", rule.id)),
                rule_ids: vec![rule.id.clone()],
            });
        }
        for deny in outranking_denies(rules, rule) {
            if !matches!(&deny.destination, Selector::Host(id)
                if id == HOST_SELF || id.starts_with(HOST_LOCAL_ADDRESS_PREFIX))
            {
                continue;
            }
            let detail = format!(
                "deny rule {:?} acts on traffic delivered to this host only, so connections to a published container, which are forwarded, would still be admitted by rule {:?}; {}",
                deny.id, rule.id, DENY_BYPASS_HINT
            );
            match sources_overlap(&deny.source, &rule.source, zones) {
                // A `docker:*` allow forwards nothing (the FORWARD exemption
                // does), so only a proven overlap is refused for it.
                None if is_any_container(&rule.source) => {
                    diagnostics.push(deny_overlap_warning(
                        deny,
                        rule,
                        format!("if their sources overlap, {detail}"),
                    ));
                }
                Some(false) => {}
                Some(true) | None => {
                    return Err(Validation {
                        code: ErrorCode::Conflict,
                        message: detail,
                    });
                }
            }
        }
        for (deny, destinations) in network_denies(rules, zones, rule) {
            diagnostics.push(deny_overlap_warning(
                deny,
                rule,
                format!(
                    "if {} holds an address of this host, planning refuses: deny rule {:?} cannot stop what rule {:?} admits to a published container, which is forwarded and no longer names that address or port; {}",
                    destinations
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    deny.id,
                    rule.id,
                    DENY_BYPASS_HINT
                ),
            ));
        }
    }
    Ok(diagnostics)
}

fn nat_error(id: &str, message: impl std::fmt::Display) -> PolicyError {
    Validation {
        code: ErrorCode::InvalidNat,
        message: format!("nat[id={id:?}]: {message}"),
    }
}

pub(crate) fn nat_action_name(action: NatAction) -> &'static str {
    match action {
        NatAction::Dnat => "dnat",
        NatAction::Redirect => "redirect",
        NatAction::Snat => "snat",
        NatAction::Masquerade => "masquerade",
    }
}

fn normalize_nat(raw: RawNat, zones: &BTreeMap<String, Zone>) -> Result<NatRule, PolicyError> {
    let id = raw.id.ok_or_else(|| missing("nat[].id"))?;
    validate_rule_id(&id)?;
    reject_reserved_id(Some(&id))?;
    let chain_text = raw.chain.ok_or_else(|| missing("nat[].chain"))?;
    let action_text = raw.action.ok_or_else(|| missing("nat[].action"))?;
    let source_text = raw.source.ok_or_else(|| missing("nat[].source"))?;
    let destination_text = raw
        .destination
        .ok_or_else(|| missing("nat[].destination"))?;
    let priority = raw.priority.ok_or_else(|| missing("nat[].priority"))?;

    let chain = match chain_text.as_str() {
        "dstnat" => NatChain::Dstnat,
        "srcnat" => NatChain::Srcnat,
        other => {
            return Err(nat_error(
                &id,
                format!("unsupported chain {other:?}; expected \"dstnat\" or \"srcnat\""),
            ));
        }
    };
    let action = match (chain, action_text.as_str()) {
        (NatChain::Dstnat, "dnat") => NatAction::Dnat,
        (NatChain::Dstnat, "redirect") => NatAction::Redirect,
        (NatChain::Srcnat, "snat") => NatAction::Snat,
        (NatChain::Srcnat, "masquerade") => NatAction::Masquerade,
        (NatChain::Dstnat, other) => {
            return Err(nat_error(
                &id,
                format!("a dstnat entry accepts action \"dnat\" or \"redirect\", got {other:?}"),
            ));
        }
        (NatChain::Srcnat, other) => {
            return Err(nat_error(
                &id,
                format!("a srcnat entry accepts action \"snat\" or \"masquerade\", got {other:?}"),
            ));
        }
    };

    let source = parse_selector(&source_text, zones)?;
    let destination = parse_selector(&destination_text, zones)?;
    if !matches!(
        source,
        Selector::Zone(_) | Selector::Cidr(_) | Selector::Any
    ) {
        return Err(Validation {
            code: ErrorCode::InvalidSelectorPosition,
            message: format!(
                "nat[id={id:?}]: selector {:?} is not valid as a NAT source; allowed types: zone:, cidr:, any",
                selector_key(&source)
            ),
        });
    }
    let (destination_allowed, allowed) = match chain {
        // Prerouting has no output interface yet, so a dstnat destination
        // is an address: the host itself, a network, or any.
        NatChain::Dstnat => (
            matches!(
                destination,
                Selector::Host(_) | Selector::Cidr(_) | Selector::Any
            ),
            "host:, cidr:, any",
        ),
        // Locally delivered traffic never reaches postrouting.
        NatChain::Srcnat => (
            matches!(
                destination,
                Selector::Zone(_) | Selector::Cidr(_) | Selector::Any
            ),
            "zone:, cidr:, any",
        ),
    };
    if !destination_allowed || is_host_published(&destination) {
        return Err(Validation {
            code: ErrorCode::InvalidSelectorPosition,
            message: format!(
                "nat[id={id:?}]: selector {:?} is not valid as a {} destination; allowed types: {allowed}",
                selector_key(&destination),
                match chain {
                    NatChain::Dstnat => "dstnat",
                    NatChain::Srcnat => "srcnat",
                }
            ),
        });
    }
    require_ipv4_selector(&id, "source", &source, zones)?;
    require_ipv4_selector(&id, "destination", &destination, zones)?;

    let protocol = match raw.protocol.as_deref() {
        None if chain == NatChain::Dstnat => {
            return Err(Validation {
                code: ErrorCode::MissingField,
                message: format!(
                    "missing required field nat[].protocol: dstnat entry {id:?} needs protocol \"tcp\" or \"udp\""
                ),
            });
        }
        None => None,
        Some(text) => Some(parse_protocol(text)?),
    };
    match (chain, protocol) {
        (_, Some(Protocol::Icmpv6)) => {
            return Err(nat_error(
                &id,
                "NAT is IPv4-only in this release; protocol \"icmpv6\" is refused",
            ));
        }
        (NatChain::Dstnat, Some(Protocol::Icmp)) => {
            return Err(nat_error(
                &id,
                "a dstnat entry translates ports; protocol must be \"tcp\" or \"udp\"",
            ));
        }
        _ => {}
    }
    let ports = match protocol {
        None => {
            if raw.ports.is_some() || raw.port_scope.is_some() {
                return Err(Validation {
                    code: ErrorCode::InvalidPortScope,
                    message: format!(
                        "nat[id={id:?}]: an entry without protocol matches every protocol and accepts neither ports nor port_scope"
                    ),
                });
            }
            PortScope::NotApplicable
        }
        Some(protocol) => normalize_ports(raw.ports, raw.port_scope, protocol, false)?,
    };
    if chain == NatChain::Dstnat && !matches!(ports, PortScope::Specific(_)) {
        return Err(nat_error(
            &id,
            "a dstnat entry must list its ports; port_scope = \"any\" is refused",
        ));
    }

    let to_address = match (action, raw.to_address) {
        (NatAction::Dnat | NatAction::Snat, None) => {
            return Err(Validation {
                code: ErrorCode::MissingField,
                message: format!(
                    "missing required field nat[].to_address: {} entry {id:?} needs a target address",
                    nat_action_name(action)
                ),
            });
        }
        (NatAction::Dnat | NatAction::Snat, Some(text)) => {
            Some(parse_nat_address(&id, action, &text)?)
        }
        (NatAction::Redirect | NatAction::Masquerade, Some(_)) => {
            return Err(nat_error(
                &id,
                format!("{} does not accept to_address", nat_action_name(action)),
            ));
        }
        (NatAction::Redirect | NatAction::Masquerade, None) => None,
    };
    let to_port = match (action, raw.to_port) {
        (_, None) => None,
        (NatAction::Snat | NatAction::Masquerade, Some(_)) => {
            return Err(nat_error(
                &id,
                format!("{} does not accept to_port", nat_action_name(action)),
            ));
        }
        (NatAction::Dnat | NatAction::Redirect, Some(port)) => {
            let range = parse_port(port)?;
            if range.start != range.end {
                let one_to_one = matches!(&ports, PortScope::Specific(ranges)
                    if ranges.len() == 1
                        && ranges[0].end - ranges[0].start == range.end - range.start);
                if !one_to_one {
                    return Err(nat_error(
                        &id,
                        format!(
                            "to_port range {}-{} must have the same length as a single ports range, which it maps one to one",
                            range.start, range.end
                        ),
                    ));
                }
            }
            Some(range)
        }
    };

    Ok(NatRule {
        id,
        chain,
        action,
        source,
        destination,
        protocol,
        ports,
        to_address,
        to_port,
        priority,
    })
}

/// NAT is IPv4-only in this release (ADR-0007 section 4.7): a selector that
/// names an IPv6 network or address, or a zone listing an IPv6 subnet, is
/// refused rather than silently narrowed to its IPv4 part.
fn require_ipv4_selector(
    id: &str,
    field: &str,
    selector: &Selector,
    zones: &BTreeMap<String, Zone>,
) -> Result<(), PolicyError> {
    let ipv6 = match selector {
        Selector::Cidr(network) => network.addr().is_ipv6().then(|| network.to_string()),
        Selector::Host(host) => host
            .strip_prefix(HOST_LOCAL_ADDRESS_PREFIX)
            .and_then(|address| address.parse::<IpAddr>().ok())
            .filter(IpAddr::is_ipv6)
            .map(|address| address.to_string()),
        Selector::Zone(name) => zones.get(name).and_then(|zone| {
            zone.subnets
                .iter()
                .find(|subnet| subnet.addr().is_ipv6())
                .map(|subnet| format!("zone {name:?} subnet {subnet}"))
        }),
        _ => None,
    };
    match ipv6 {
        Some(what) => Err(nat_error(
            id,
            format!("NAT is IPv4-only in this release; {field} names IPv6 {what}"),
        )),
        None => Ok(()),
    }
}

fn parse_nat_address(id: &str, action: NatAction, text: &str) -> Result<Ipv4Addr, PolicyError> {
    let address = match text.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address,
        Ok(IpAddr::V6(_)) => {
            return Err(nat_error(
                id,
                format!("NAT is IPv4-only in this release; to_address {text:?} is IPv6"),
            ));
        }
        Err(_) => {
            return Err(nat_error(
                id,
                format!("to_address must be one IPv4 address, got {text:?}"),
            ));
        }
    };
    if address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_loopback()
    {
        let hint = if action == NatAction::Dnat && address.is_loopback() {
            "; use action = \"redirect\" to reach this host"
        } else {
            ""
        };
        return Err(nat_error(
            id,
            format!("to_address {address} must be a unicast, non-loopback address{hint}"),
        ));
    }
    Ok(address)
}

/// Rule and NAT ids share one namespace, so every id in a plan names
/// exactly one policy entry.
fn check_nat_ids(rules: &[Rule], nat: &[NatRule]) -> Result<(), PolicyError> {
    let mut ids = rules.iter().map(|rule| &rule.id).collect::<BTreeSet<_>>();
    for entry in nat {
        if !ids.insert(&entry.id) {
            return Err(Validation {
                code: ErrorCode::DuplicateRuleId,
                message: format!(
                    "duplicate id {:?}: [[rules]] and [[nat]] ids share one namespace",
                    entry.id
                ),
            });
        }
    }
    Ok(())
}

fn chain_key(chain: NatChain) -> u8 {
    match chain {
        NatChain::Dstnat => 0,
        NatChain::Srcnat => 1,
    }
}

fn nat_action_key(action: NatAction) -> u8 {
    match action {
        NatAction::Dnat => 0,
        NatAction::Redirect => 1,
        NatAction::Snat => 2,
        NatAction::Masquerade => 3,
    }
}

fn sort_nat(nat: &mut [NatRule]) {
    nat.sort_by(|left, right| {
        chain_key(left.chain)
            .cmp(&chain_key(right.chain))
            .then_with(|| left.priority.cmp(&right.priority))
            .then_with(|| selector_key(&left.source).cmp(&selector_key(&right.source)))
            .then_with(|| selector_key(&left.destination).cmp(&selector_key(&right.destination)))
            .then_with(|| {
                left.protocol
                    .map_or(u8::MAX, protocol_key)
                    .cmp(&right.protocol.map_or(u8::MAX, protocol_key))
            })
            .then_with(|| compare_port_scope(&left.ports, &right.ports))
            .then_with(|| nat_action_key(left.action).cmp(&nat_action_key(right.action)))
            .then_with(|| left.to_address.cmp(&right.to_address))
            .then_with(|| {
                left.to_port
                    .map(|range| (range.start, range.end))
                    .cmp(&right.to_port.map(|range| (range.start, range.end)))
            })
            .then_with(|| left.id.cmp(&right.id))
    });
}

/// How an entry maps a matched destination port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortMap {
    /// To `port + offset`: the port is kept (offset 0), or a `to_port` range
    /// maps a `ports` range one to one.
    Shift(i32),
    /// Every matched port to one port.
    To(u16),
}

fn port_map(entry: &NatRule) -> PortMap {
    match (entry.to_port, &entry.ports) {
        (None, _) => PortMap::Shift(0),
        (Some(range), _) if range.start == range.end => PortMap::To(range.start),
        // Validation admits a `to_port` range only with one `ports` range of
        // the same length.
        (Some(range), PortScope::Specific(ranges)) => {
            PortMap::Shift(i32::from(range.start) - i32::from(ranges[0].start))
        }
        (Some(range), _) => PortMap::Shift(i32::from(range.start)),
    }
}

/// The destination ports an entry matches; every port without a list.
fn matched_ports(entry: &NatRule) -> Vec<(u16, u16)> {
    match &entry.ports {
        PortScope::Specific(ranges) => ranges
            .iter()
            .map(|range| (range.start, range.end))
            .collect(),
        PortScope::Any | PortScope::NotApplicable => vec![(1, u16::MAX)],
    }
}

/// Whether two entries translate every port they both match the same way:
/// the same action and address, and the same effective port for each port
/// of the intersection (a one-to-one range mapping is compared per port, not
/// by its written `to_port`).
fn translations_agree(left: &NatRule, right: &NatRule) -> bool {
    if left.action != right.action || left.to_address != right.to_address {
        return false;
    }
    let (left_map, right_map) = (port_map(left), port_map(right));
    let right_ports = matched_ports(right);
    matched_ports(left)
        .into_iter()
        .all(|(left_start, left_end)| {
            right_ports.iter().all(|&(right_start, right_end)| {
                let start = left_start.max(right_start);
                let end = left_end.min(right_end);
                if start > end {
                    return true;
                }
                match (left_map, right_map) {
                    (PortMap::Shift(a), PortMap::Shift(b)) => a == b,
                    (PortMap::To(a), PortMap::To(b)) => a == b,
                    (PortMap::To(to), PortMap::Shift(offset))
                    | (PortMap::Shift(offset), PortMap::To(to)) => {
                        start == end && i32::from(start) + offset == i32::from(to)
                    }
                }
            })
        })
}

fn nat_ports_overlap(left: &NatRule, right: &NatRule) -> bool {
    match (left.protocol, right.protocol) {
        (Some(a), Some(b)) if a != b => false,
        (Some(_), Some(_)) => ports_overlap(&left.ports, &right.ports),
        // An entry without protocol matches every protocol and port.
        _ => true,
    }
}

fn nat_location(left: &NatRule, right: &NatRule) -> String {
    format!("nat[id=\"{}\"],nat[id=\"{}\"]", left.id, right.id)
}

/// Static analysis of NAT entries, mirroring the rule analysis: semantic
/// duplicates and proven same-priority overlaps with different translations
/// in one chain are errors; symbolic overlaps are reported as unknown.
fn analyze_nat(nat: &[NatRule]) -> Result<Vec<Diagnostic>, PolicyError> {
    let mut diagnostics = Vec::new();
    for (index, left) in nat.iter().enumerate() {
        if matches!(left.ports, PortScope::Any) {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BroadPortScope,
                severity: Severity::Warning,
                message: "any port scope is broad and requires runtime review".into(),
                location: Some(format!("nat[id=\"{}\"].port_scope", left.id)),
                rule_ids: vec![left.id.clone()],
            });
        }
        for right in nat.iter().skip(index + 1) {
            if left.chain != right.chain {
                continue;
            }
            if left.source == right.source
                && left.destination == right.destination
                && left.protocol == right.protocol
                && left.ports == right.ports
                && left.priority == right.priority
                // Same matches: equal effective translations (compared per
                // port, not as written) make the entries duplicates.
                && translations_agree(left, right)
            {
                return Err(Validation {
                    code: ErrorCode::DuplicateRule,
                    message: format!(
                        "NAT entries {:?} and {:?} are semantic duplicates",
                        left.id, right.id
                    ),
                });
            }
            if !nat_ports_overlap(left, right) {
                continue;
            }
            let overlap = match (
                selector_overlap(&left.source, &right.source),
                selector_overlap(&left.destination, &right.destination),
            ) {
                (Overlap::Disjoint, _) | (_, Overlap::Disjoint) => Overlap::Disjoint,
                (Overlap::Proven, Overlap::Proven) => Overlap::Proven,
                _ => Overlap::Unknown,
            };
            match overlap {
                Overlap::Proven
                    if left.priority == right.priority && !translations_agree(left, right) =>
                {
                    return Err(Validation {
                        code: ErrorCode::Conflict,
                        message: format!(
                            "NAT entries {:?} and {:?} overlap at priority {} with different translations",
                            left.id, right.id, left.priority
                        ),
                    });
                }
                Overlap::Unknown => diagnostics.push(Diagnostic {
                    code: DiagnosticCode::UnknownOverlap,
                    severity: Severity::Warning,
                    message: "symbolic selector overlap requires runtime resolution".into(),
                    location: Some(nat_location(left, right)),
                    rule_ids: vec![left.id.clone(), right.id.clone()],
                }),
                _ => {}
            }
        }
    }
    Ok(diagnostics)
}

#[cfg(test)]
mod tests;
