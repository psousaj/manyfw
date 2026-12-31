//! Pure policy parsing and canonical normalization. No privileged operations.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Display, Formatter};
use std::net::IpAddr;

pub mod audit;
pub mod backend;
pub mod docker;
pub mod explain;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod fixtures;
pub mod host;
pub mod lockout;
pub mod planner;
mod policy_v2;
pub mod snapshot;
pub mod transaction;

pub use policy_v2::{
    is_any_container, is_host_published, is_private_network, listed_ports_only,
    migration_diagnostic,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub policy: NormalizedPolicy,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedPolicy {
    pub version: u32,
    pub default_action: Action,
    pub zones: BTreeMap<String, Zone>,
    pub rules: Vec<Rule>,
    /// Schema v2 `[[nat]]` entries. Always empty for v1 and omitted from
    /// serialized output when empty, so v1 JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat: Vec<NatRule>,
}

/// A zone. In schema v1 `interfaces` is never empty; in schema v2 a zone
/// may list only `subnets` (at least one of the two is always present).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    pub interfaces: Vec<InterfaceSelector>,
    pub subnets: Vec<IpNet>,
}

/// A schema v2 `[[nat]]` entry (ADR-0007 section 4.7). IPv4-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatRule {
    pub id: String,
    pub chain: NatChain,
    pub action: NatAction,
    pub source: Selector,
    pub destination: Selector,
    /// `None` only for a srcnat entry that matches every protocol; its
    /// `ports` is then [`PortScope::NotApplicable`].
    pub protocol: Option<Protocol>,
    pub ports: PortScope,
    pub to_address: Option<std::net::Ipv4Addr>,
    pub to_port: Option<PortRange>,
    pub priority: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatChain {
    Dstnat,
    Srcnat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatAction {
    Dnat,
    Redirect,
    Snat,
    Masquerade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub source: Selector,
    pub destination: Selector,
    pub protocol: Protocol,
    pub ports: PortScope,
    pub action: Action,
    pub priority: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Selector {
    Zone(String),
    Cidr(IpNet),
    Identity(String),
    Docker(String),
    Host(String),
    /// Schema v2 bare `any`: every IPv4 and IPv6 address.
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterfaceSelector {
    Exact(String),
    Glob(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortScope {
    NotApplicable,
    Any,
    Specific(Vec<PortRange>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Deny,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub message: String,
    pub location: Option<String>,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticCode {
    LegacySyntax,
    Migration,
    BroadPortScope,
    Redundant,
    UnknownOverlap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidToml,
    MissingField,
    UnsupportedSchema,
    InvalidDefaultAction,
    InvalidZone,
    InvalidInterface,
    InvalidCidr,
    InvalidSelector,
    InvalidSelectorPosition,
    InvalidProtocol,
    InvalidPort,
    InvalidPortScope,
    InvalidAction,
    InvalidRuleId,
    DuplicateRuleId,
    DuplicateRule,
    Conflict,
    LegacyMigrationRequired,
    InvalidNat,
}

impl Display for ErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::InvalidToml => "InvalidToml",
            Self::MissingField => "MissingField",
            Self::UnsupportedSchema => "UnsupportedSchema",
            Self::InvalidDefaultAction => "InvalidDefaultAction",
            Self::InvalidZone => "InvalidZone",
            Self::InvalidInterface => "InvalidInterface",
            Self::InvalidCidr => "InvalidCidr",
            Self::InvalidSelector => "InvalidSelector",
            Self::InvalidSelectorPosition => "InvalidSelectorPosition",
            Self::InvalidProtocol => "InvalidProtocol",
            Self::InvalidPort => "InvalidPort",
            Self::InvalidPortScope => "InvalidPortScope",
            Self::InvalidAction => "InvalidAction",
            Self::InvalidRuleId => "InvalidRuleId",
            Self::DuplicateRuleId => "DuplicateRuleId",
            Self::DuplicateRule => "DuplicateRule",
            Self::Conflict => "Conflict",
            Self::LegacyMigrationRequired => "LegacyMigrationRequired",
            Self::InvalidNat => "InvalidNat",
        };
        f.write_str(value)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid TOML ({code}): {message}")]
    Parse { code: ErrorCode, message: String },
    #[error("invalid policy ({code}): {message}")]
    Validation { code: ErrorCode, message: String },
}

impl PolicyError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Parse { code, .. } | Self::Validation { code, .. } => *code,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    version: Option<u32>,
    default_action: Option<String>,
    #[serde(default)]
    zones: BTreeMap<String, RawZone>,
    #[serde(default)]
    rules: Vec<RawRule>,
    #[serde(default)]
    services: BTreeMap<String, RawService>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZone {
    interfaces: Vec<String>,
    #[serde(default)]
    subnets: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    ports: Option<Vec<RawPort>>,
    port_scope: Option<String>,
    protocol: Option<String>,
    action: Option<String>,
    priority: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    target: Option<String>,
    allow: Option<Vec<String>>,
    protocol: Option<String>,
    ports: Option<Vec<RawPort>>,
    port_scope: Option<String>,
    priority: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawPort {
    Number(i64),
    Range(String),
}

/// Schema version a rule is validated under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Schema {
    V1,
    V2,
}

pub fn parse_and_normalize(input: &str) -> Result<ValidationReport, PolicyError> {
    // Dispatch on the parsed top-level `version` before decoding the
    // version's fields: `version = 2` takes the v2 path, and any other
    // integer version is unsupported whatever else the document holds.
    // Every other input (`version = 1`, a missing or non-integer version,
    // malformed TOML) is parsed exactly as before, so v1 results and error
    // messages stay unchanged.
    match declared_version(input) {
        Some(2) => {
            let raw: policy_v2::RawConfigV2 = toml::from_str(input).map_err(toml_error)?;
            return policy_v2::normalize(raw);
        }
        Some(1) | None => {}
        Some(_) => return Err(unsupported_schema()),
    }
    let raw: RawConfig = toml::from_str(input).map_err(toml_error)?;
    normalize(raw)
}

/// The integer `version` of a well-formed TOML document.
fn declared_version(input: &str) -> Option<i64> {
    toml::from_str::<toml::Table>(input)
        .ok()
        .and_then(|table| table.get("version").and_then(toml::Value::as_integer))
}

fn unsupported_schema() -> PolicyError {
    Validation {
        code: ErrorCode::UnsupportedSchema,
        message: "only schema versions 1 and 2 are supported".into(),
    }
}

fn toml_error(error: toml::de::Error) -> PolicyError {
    PolicyError::Parse {
        code: ErrorCode::InvalidToml,
        message: error.to_string(),
    }
}

fn normalize(raw: RawConfig) -> Result<ValidationReport, PolicyError> {
    let version = raw.version.ok_or_else(|| missing("version"))?;
    if version != 1 {
        return Err(unsupported_schema());
    }
    let has_legacy = !raw.services.is_empty();
    let default_action = parse_action(raw.default_action.as_deref().ok_or_else(|| {
        if has_legacy {
            legacy_missing(&["default_action"])
        } else {
            missing("default_action")
        }
    })?)
    .map_err(|value| Validation {
        code: ErrorCode::InvalidDefaultAction,
        message: format!("unsupported default_action {value:?}"),
    })?;

    let mut zones = BTreeMap::new();
    for (name, raw_zone) in raw.zones {
        zones.insert(name.clone(), normalize_zone(&name, raw_zone)?);
    }

    let mut rules = Vec::with_capacity(raw.rules.len() + raw.services.len());
    for raw_rule in raw.rules {
        if raw_rule
            .id
            .as_deref()
            .is_some_and(|id| id.starts_with("legacy."))
        {
            return Err(Validation {
                code: ErrorCode::InvalidRuleId,
                message: "the legacy. rule-id prefix is reserved for migrated services".into(),
            });
        }
        rules.push(normalize_rule(raw_rule, &zones, Schema::V1)?);
    }
    let mut diagnostics = Vec::new();
    for (service_name, service) in raw.services {
        let missing_fields = legacy_missing_fields(&service);
        if !missing_fields.is_empty() {
            return Err(legacy_missing(&missing_fields));
        }
        let Some(target) = service.target else {
            return Err(legacy_missing(&["target"]));
        };
        let Some(protocol) = service.protocol else {
            return Err(legacy_missing(&["protocol"]));
        };
        let Some(priority) = service.priority else {
            return Err(legacy_missing(&["priority"]));
        };
        let Some(allow) = service.allow else {
            return Err(legacy_missing(&["allow"]));
        };
        if allow.is_empty() {
            return Err(legacy_missing(&["allow must contain at least one zone"]));
        }
        let ports = service.ports;
        let port_scope = service.port_scope;
        for zone in allow {
            if !zones.contains_key(&zone) {
                return Err(Validation {
                    code: ErrorCode::InvalidSelector,
                    message: format!("unknown legacy zone {zone:?} in service {service_name:?}"),
                });
            }
            let id = format!(
                "legacy.service.{}.zone.{}",
                legacy_id_component(&service_name),
                legacy_id_component(&zone)
            );
            validate_rule_id(&id)?;
            rules.push(normalize_rule(
                RawRule {
                    id: Some(id.clone()),
                    source: Some(format!("zone:{zone}")),
                    destination: Some(target.clone()),
                    ports: ports.clone(),
                    port_scope: port_scope.clone(),
                    protocol: Some(protocol.clone()),
                    action: Some("allow".into()),
                    priority: Some(priority),
                },
                &zones,
                Schema::V1,
            )?);
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::LegacySyntax,
                severity: Severity::Warning,
                message: format!("service {service_name:?} was migrated to an explicit rule"),
                location: Some(format!("services.{service_name}")),
                rule_ids: vec![id],
            });
        }
    }
    check_duplicate_ids(&rules)?;
    sort_rules(&mut rules);

    diagnostics.extend(analyze_rules(&rules)?);
    sort_diagnostics(&mut diagnostics);

    Ok(ValidationReport {
        policy: NormalizedPolicy {
            version,
            default_action,
            zones,
            rules,
            nat: Vec::new(),
        },
        diagnostics,
    })
}

fn sort_rules(rules: &mut [Rule]) {
    rules.sort_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| selector_key(&left.source).cmp(&selector_key(&right.source)))
            .then_with(|| selector_key(&left.destination).cmp(&selector_key(&right.destination)))
            .then_with(|| protocol_key(left.protocol).cmp(&protocol_key(right.protocol)))
            .then_with(|| compare_port_scope(&left.ports, &right.ports))
            .then_with(|| action_key(left.action).cmp(&action_key(right.action)))
            .then_with(|| left.id.cmp(&right.id))
    });
}

fn sort_diagnostics(diagnostics: &mut [Diagnostic]) {
    diagnostics.sort_by(|a, b| {
        format!("{:?}{:?}{:?}{}", a.code, a.rule_ids, a.location, a.message).cmp(&format!(
            "{:?}{:?}{:?}{}",
            b.code, b.rule_ids, b.location, b.message
        ))
    });
}

fn normalize_zone(name: &str, raw: RawZone) -> Result<Zone, PolicyError> {
    if name.trim().is_empty() || raw.interfaces.is_empty() {
        return Err(Validation {
            code: ErrorCode::InvalidZone,
            message: format!("zone {name:?} must declare at least one interface"),
        });
    }
    normalize_zone_members(name, raw.interfaces, raw.subnets)
}

/// Normalizes a zone's interfaces and subnets once its schema-specific
/// presence rules have been checked.
fn normalize_zone_members(
    name: &str,
    interfaces: Vec<String>,
    subnets: Vec<String>,
) -> Result<Zone, PolicyError> {
    let mut interfaces = interfaces
        .into_iter()
        .map(|value| normalize_interface(&value))
        .collect::<Result<Vec<_>, _>>()?;
    interfaces.sort_by(|left, right| interface_key(left).cmp(&interface_key(right)));
    interfaces.dedup();

    let mut subnets = subnets
        .into_iter()
        .map(|value| {
            parse_network(&value).map_err(|_| Validation {
                code: ErrorCode::InvalidCidr,
                message: format!("invalid CIDR or address {value:?} in zone {name}"),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    subnets.sort_by_key(ToString::to_string);
    subnets.dedup();

    Ok(Zone {
        interfaces,
        subnets,
    })
}

fn normalize_rule(
    raw: RawRule,
    zones: &BTreeMap<String, Zone>,
    schema: Schema,
) -> Result<Rule, PolicyError> {
    let id = raw.id.ok_or_else(|| missing("rules[].id"))?;
    validate_rule_id(&id)?;
    let source_text = raw.source.ok_or_else(|| missing("rules[].source"))?;
    let destination_text = raw
        .destination
        .ok_or_else(|| missing("rules[].destination"))?;
    let protocol_text = raw.protocol.ok_or_else(|| missing("rules[].protocol"))?;
    let action_text = raw.action.ok_or_else(|| missing("rules[].action"))?;
    let priority = raw.priority.ok_or_else(|| missing("rules[].priority"))?;
    let (source, destination) = match schema {
        Schema::V1 => (
            parse_selector(&source_text, Position::Source, zones)?,
            parse_selector(&destination_text, Position::Destination, zones)?,
        ),
        Schema::V2 => (
            policy_v2::parse_selector(&source_text, zones)?,
            policy_v2::parse_selector(&destination_text, zones)?,
        ),
    };
    let protocol = parse_protocol(&protocol_text)?;
    if matches!(protocol, Protocol::Icmp)
        && matches!(source, Selector::Cidr(network) if network.addr().is_ipv6())
    {
        return Err(Validation {
            code: ErrorCode::InvalidProtocol,
            message: "icmp requires an IPv4 CIDR source".into(),
        });
    }
    if matches!(protocol, Protocol::Icmpv6)
        && matches!(source, Selector::Cidr(network) if network.addr().is_ipv4())
    {
        return Err(Validation {
            code: ErrorCode::InvalidProtocol,
            message: "icmpv6 requires an IPv6 CIDR source".into(),
        });
    }
    let action = parse_action(&action_text).map_err(|_| Validation {
        code: ErrorCode::InvalidAction,
        message: format!("unsupported action {action_text:?}"),
    })?;
    // `host:published` tells individually listed ports from a range (the
    // internet may be given only the former).
    let listed = schema == Schema::V2 && is_host_published(&destination);
    let ports = normalize_ports(raw.ports, raw.port_scope, protocol, listed)?;

    let rule = Rule {
        id,
        source,
        destination,
        protocol,
        ports,
        action,
        priority,
    };
    if schema == Schema::V2 {
        policy_v2::validate_rule(&rule)?;
    }
    Ok(rule)
}

/// Parses a v1 selector and checks its v1 position.
fn parse_selector(
    value: &str,
    position: Position,
    zones: &BTreeMap<String, Zone>,
) -> Result<Selector, PolicyError> {
    let selector = parse_prefixed_selector(value, zones)?;
    if !position.allows(&selector) {
        let allowed = match position {
            Position::Source => "zone:, cidr:, identity:",
            Position::Destination => "identity:, docker:, host:",
        };
        let value = value.split_once(':').map_or(value, |(_, value)| value);
        return Err(Validation {
            code: ErrorCode::InvalidSelectorPosition,
            message: format!(
                "selector {value:?} is not valid as {}; allowed types: {allowed}",
                position.as_str()
            ),
        });
    }
    Ok(selector)
}

/// Parses a `<prefix>:<value>` selector into its typed form, without any
/// position check.
fn parse_prefixed_selector(
    value: &str,
    zones: &BTreeMap<String, Zone>,
) -> Result<Selector, PolicyError> {
    let (prefix, value) = value.split_once(':').ok_or_else(|| Validation {
        code: ErrorCode::InvalidSelector,
        message: format!("selector {value:?} must use a qualified prefix"),
    })?;
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(Validation {
            code: ErrorCode::InvalidSelector,
            message: "selector value must not be empty or contain whitespace".into(),
        });
    }
    let selector = match prefix {
        "zone" => {
            if !zones.contains_key(value) {
                return Err(Validation {
                    code: ErrorCode::InvalidSelector,
                    message: format!("unknown zone {value}"),
                });
            }
            Selector::Zone(value.into())
        }
        "cidr" => Selector::Cidr(parse_network(value).map_err(|_| Validation {
            code: ErrorCode::InvalidCidr,
            message: format!("invalid CIDR or address {value:?}"),
        })?),
        "identity" => Selector::Identity(value.into()),
        "docker" => Selector::Docker(value.into()),
        "host" => Selector::Host(value.into()),
        _ => {
            return Err(Validation {
                code: ErrorCode::InvalidSelector,
                message: format!("unknown selector prefix {prefix:?}"),
            });
        }
    };
    Ok(selector)
}

#[derive(Debug, Clone, Copy)]
enum Position {
    Source,
    Destination,
}

impl Position {
    fn allows(self, selector: &Selector) -> bool {
        match self {
            Self::Source => matches!(
                selector,
                Selector::Zone(_) | Selector::Cidr(_) | Selector::Identity(_)
            ),
            Self::Destination => matches!(
                selector,
                Selector::Identity(_) | Selector::Docker(_) | Selector::Host(_)
            ),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Destination => "destination",
        }
    }
}

fn normalize_ports(
    ports: Option<Vec<RawPort>>,
    port_scope: Option<String>,
    protocol: Protocol,
    keep_listed: bool,
) -> Result<PortScope, PolicyError> {
    if ports.is_some() && port_scope.is_some() {
        return Err(Validation {
            code: ErrorCode::InvalidPortScope,
            message: "ports and port_scope cannot both be present".into(),
        });
    }
    if matches!(protocol, Protocol::Icmp | Protocol::Icmpv6) {
        if ports.is_some() || port_scope.is_some() {
            return Err(Validation {
                code: ErrorCode::InvalidPortScope,
                message: "ICMP and ICMPv6 do not accept ports or port_scope".into(),
            });
        }
        return Ok(PortScope::NotApplicable);
    }
    match (ports, port_scope.as_deref()) {
        (Some(values), None) if !values.is_empty() => {
            // Adjacent ports stay apart when every one was listed: merged,
            // they would read as a written range.
            let listed = keep_listed
                && values
                    .iter()
                    .all(|value| matches!(value, RawPort::Number(_)));
            let mut ranges = values
                .into_iter()
                .map(parse_port)
                .collect::<Result<Vec<_>, _>>()?;
            ranges.sort_by_key(|range| (range.start, range.end));
            let mut normalized: Vec<PortRange> = Vec::new();
            for range in ranges {
                if let Some(previous) = normalized.last_mut() {
                    if u32::from(range.start) <= u32::from(previous.end) + u32::from(!listed) {
                        previous.end = previous.end.max(range.end);
                        continue;
                    }
                }
                normalized.push(range);
            }
            Ok(PortScope::Specific(normalized))
        }
        (Some(_), None) => Err(Validation {
            code: ErrorCode::InvalidPort,
            message: "ports must not be empty".into(),
        }),
        (None, Some("any")) => Ok(PortScope::Any),
        (None, Some(value)) => Err(Validation {
            code: ErrorCode::InvalidPortScope,
            message: format!("unsupported port_scope {value:?}"),
        }),
        (None, None) => Err(Validation {
            code: ErrorCode::MissingField,
            message: "TCP and UDP require ports or port_scope = \"any\"".into(),
        }),
        (Some(_), Some(_)) => unreachable!("ports and port_scope were rejected above"),
    }
}

fn parse_port(value: RawPort) -> Result<PortRange, PolicyError> {
    match value {
        RawPort::Number(number) if (1..=65_535).contains(&number) => {
            let value = number as u16;
            Ok(PortRange {
                start: value,
                end: value,
            })
        }
        RawPort::Number(number) => Err(Validation {
            code: ErrorCode::InvalidPort,
            message: format!("port {number} must be between 1 and 65535"),
        }),
        RawPort::Range(value) => {
            let (start, end) = value.split_once('-').ok_or_else(|| Validation {
                code: ErrorCode::InvalidPort,
                message: format!("invalid port range {value:?}"),
            })?;
            let start = parse_port_number(start, &value)?;
            let end = parse_port_number(end, &value)?;
            if start > end {
                return Err(Validation {
                    code: ErrorCode::InvalidPort,
                    message: format!("port range {value:?} is inverted"),
                });
            }
            Ok(PortRange { start, end })
        }
    }
}

fn parse_port_number(value: &str, range: &str) -> Result<u16, PolicyError> {
    let value = value.parse::<u32>().map_err(|_| Validation {
        code: ErrorCode::InvalidPort,
        message: format!("invalid port range {range:?}"),
    })?;
    if !(1..=65_535).contains(&value) {
        return Err(Validation {
            code: ErrorCode::InvalidPort,
            message: format!("port range {range:?} is outside 1..=65535"),
        });
    }
    Ok(value as u16)
}

fn parse_network(value: &str) -> Result<IpNet, ()> {
    if let Ok(network) = value.parse::<IpNet>() {
        return Ok(network.trunc());
    }
    let address = value.parse::<IpAddr>().map_err(|_| ())?;
    let prefix = if address.is_ipv4() { 32 } else { 128 };
    IpNet::new(address, prefix).map_err(|_| ())
}

fn normalize_interface(value: &str) -> Result<InterfaceSelector, PolicyError> {
    if value.is_empty()
        || value.len() > 128
        || value.chars().any(|character| {
            character.is_control() || character.is_whitespace() || character == '/'
        })
        || value.contains("..")
    {
        return Err(Validation {
            code: ErrorCode::InvalidInterface,
            message: format!("invalid interface selector {value:?}"),
        });
    }
    if value.contains('[') || value.contains(']') || value.contains('{') || value.contains('}') {
        return Err(Validation {
            code: ErrorCode::InvalidInterface,
            message: "only * and ? glob wildcards are supported".into(),
        });
    }
    if !value.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | '*' | '?')
    }) {
        return Err(Validation {
            code: ErrorCode::InvalidInterface,
            message: format!("invalid interface selector {value:?}"),
        });
    }
    if !value.contains('*') && !value.contains('?') && value.len() > 15 {
        return Err(Validation {
            code: ErrorCode::InvalidInterface,
            message: "exact interface selectors must be at most 15 bytes".into(),
        });
    }
    if value.contains('*') || value.contains('?') {
        Ok(InterfaceSelector::Glob(value.into()))
    } else {
        Ok(InterfaceSelector::Exact(value.into()))
    }
}

fn validate_rule_id(value: &str) -> Result<(), PolicyError> {
    let valid_start = value
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if value.is_empty()
        || value.len() > 128
        || !valid_start
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        return Err(Validation {
            code: ErrorCode::InvalidRuleId,
            message: format!("rule id {value:?} must match [a-z0-9][a-z0-9._-]*"),
        });
    }
    Ok(())
}

fn interface_key(value: &InterfaceSelector) -> (u8, &str) {
    match value {
        InterfaceSelector::Exact(value) => (0, value),
        InterfaceSelector::Glob(value) => (1, value),
    }
}

fn parse_protocol(value: &str) -> Result<Protocol, PolicyError> {
    match value {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "icmpv6" => Ok(Protocol::Icmpv6),
        _ => Err(Validation {
            code: ErrorCode::InvalidProtocol,
            message: format!("unsupported protocol {value:?}"),
        }),
    }
}

fn parse_action(value: &str) -> Result<Action, ()> {
    match value {
        "allow" => Ok(Action::Allow),
        "deny" => Ok(Action::Deny),
        "reject" => Ok(Action::Reject),
        _ => Err(()),
    }
}

fn missing(field: &str) -> PolicyError {
    Validation {
        code: ErrorCode::MissingField,
        message: format!("missing required field {field}"),
    }
}

fn legacy_missing_fields(service: &RawService) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if service.target.is_none() {
        fields.push("target");
    }
    if service.allow.is_none() {
        fields.push("allow");
    }
    if service.protocol.is_none() {
        fields.push("protocol");
    }
    if service.ports.is_none() && service.port_scope.is_none() {
        fields.push("ports or port_scope");
    }
    if service.ports.is_some() && service.port_scope.is_some() {
        fields.push("ports or port_scope (not both)");
    }
    if service.priority.is_none() {
        fields.push("priority");
    }
    fields
}

fn legacy_missing(fields: &[&str]) -> PolicyError {
    Validation {
        code: ErrorCode::LegacyMigrationRequired,
        message: format!(
            "legacy services require explicit fields: {}; suggested equivalent: [[rules]] with id, source = \"zone:<allow>\", destination = \"<target>\", protocol, ports or port_scope, action = \"allow\", and priority",
            fields.join(", ")
        ),
    }
}

fn legacy_id_component(value: &str) -> String {
    let simple = !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
        && !looks_like_encoded_component(value);
    if simple {
        value.to_owned()
    } else {
        let mut encoded = String::from("x");
        for byte in value.as_bytes() {
            encoded.push_str(&format!("{byte:02x}"));
        }
        encoded
    }
}

fn looks_like_encoded_component(value: &str) -> bool {
    let Some(hex) = value.strip_prefix('x') else {
        return false;
    };
    !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn check_duplicate_ids(rules: &[Rule]) -> Result<(), PolicyError> {
    let mut ids = std::collections::BTreeSet::new();
    for rule in rules {
        if !ids.insert(&rule.id) {
            return Err(Validation {
                code: ErrorCode::DuplicateRuleId,
                message: format!("duplicate rule id {:?}", rule.id),
            });
        }
    }
    Ok(())
}

fn selector_key(value: &Selector) -> String {
    match value {
        Selector::Zone(v) => format!("zone:{v}"),
        Selector::Cidr(v) => format!("cidr:{v}"),
        Selector::Identity(v) => format!("identity:{v}"),
        Selector::Docker(v) => format!("docker:{v}"),
        Selector::Host(v) => format!("host:{v}"),
        Selector::Any => "any".into(),
    }
}

fn protocol_key(value: Protocol) -> u8 {
    match value {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
        Protocol::Icmp => 2,
        Protocol::Icmpv6 => 3,
    }
}

fn action_key(value: Action) -> u8 {
    match value {
        Action::Allow => 0,
        Action::Deny => 1,
        Action::Reject => 2,
    }
}

fn compare_port_scope(left: &PortScope, right: &PortScope) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    match (left, right) {
        (PortScope::NotApplicable, PortScope::NotApplicable) | (PortScope::Any, PortScope::Any) => {
            Ordering::Equal
        }
        (PortScope::NotApplicable, _) | (PortScope::Any, PortScope::Specific(_)) => Ordering::Less,
        (PortScope::Specific(_), PortScope::NotApplicable | PortScope::Any) => Ordering::Greater,
        (PortScope::Specific(left), PortScope::Specific(right)) => left
            .iter()
            .map(|range| (range.start, range.end))
            .cmp(right.iter().map(|range| (range.start, range.end))),
        (PortScope::Any, PortScope::NotApplicable) => Ordering::Greater,
    }
}

fn analyze_rules(rules: &[Rule]) -> Result<Vec<Diagnostic>, PolicyError> {
    let mut diagnostics = Vec::new();
    for (index, left) in rules.iter().enumerate() {
        if matches!(left.ports, PortScope::Any) {
            diagnostics.push(Diagnostic {
                code: DiagnosticCode::BroadPortScope,
                severity: Severity::Warning,
                message: "any port scope is broad and requires runtime review".into(),
                location: Some(format!("rules[id=\"{}\"].port_scope", left.id)),
                rule_ids: vec![left.id.clone()],
            });
        }
        for right in rules.iter().skip(index + 1) {
            if equivalent_content(left, right) {
                return Err(Validation {
                    code: ErrorCode::DuplicateRule,
                    message: format!(
                        "rules {:?} and {:?} are semantic duplicates",
                        left.id, right.id
                    ),
                });
            }
            match overlap(left, right) {
                Overlap::Proven
                    if left.priority == right.priority && left.action != right.action =>
                {
                    return Err(Validation {
                        code: ErrorCode::Conflict,
                        message: format!(
                            "rules {:?} and {:?} conflict at priority {}",
                            left.id, right.id, left.priority
                        ),
                    });
                }
                Overlap::Proven
                    if left.action == right.action
                        && left.priority <= right.priority
                        && covers(left, right) =>
                {
                    diagnostics.push(Diagnostic {
                        code: DiagnosticCode::Redundant,
                        severity: Severity::Warning,
                        message: "rule is fully covered by an equal- or higher-precedence rule"
                            .into(),
                        location: Some(format!(
                            "rules[id=\"{}\"],rules[id=\"{}\"]",
                            left.id, right.id
                        )),
                        rule_ids: vec![left.id.clone(), right.id.clone()],
                    });
                }
                // First match cannot change what two allows admit, and
                // every `docker:*`/`host:published` pair is symbolic.
                Overlap::Unknown if !policy_v2::is_intent_allow_pair(left, right) => diagnostics
                    .push(Diagnostic {
                        code: DiagnosticCode::UnknownOverlap,
                        severity: Severity::Warning,
                        message: "symbolic selector overlap requires runtime resolution".into(),
                        location: Some(format!(
                            "rules[id=\"{}\"],rules[id=\"{}\"]",
                            left.id, right.id
                        )),
                        rule_ids: vec![left.id.clone(), right.id.clone()],
                    }),
                _ => {}
            }
        }
    }
    Ok(diagnostics)
}

fn equivalent_content(left: &Rule, right: &Rule) -> bool {
    left.source == right.source
        && left.destination == right.destination
        && left.protocol == right.protocol
        && left.ports == right.ports
        && left.action == right.action
        && left.priority == right.priority
}

#[derive(PartialEq, Eq)]
enum Overlap {
    Proven,
    Disjoint,
    Unknown,
}

fn overlap(left: &Rule, right: &Rule) -> Overlap {
    if left.protocol != right.protocol || !ports_overlap(&left.ports, &right.ports) {
        return Overlap::Disjoint;
    }
    match (
        selector_overlap(&left.source, &right.source),
        selector_overlap(&left.destination, &right.destination),
    ) {
        (Overlap::Disjoint, _) | (_, Overlap::Disjoint) => Overlap::Disjoint,
        (Overlap::Proven, Overlap::Proven) => Overlap::Proven,
        _ => Overlap::Unknown,
    }
}

fn selector_overlap(left: &Selector, right: &Selector) -> Overlap {
    match (left, right) {
        (Selector::Cidr(a), Selector::Cidr(b)) => {
            if a.network().is_ipv4() != b.network().is_ipv4() {
                Overlap::Disjoint
            } else if a.contains(&b.network()) || b.contains(&a.network()) {
                Overlap::Proven
            } else {
                Overlap::Disjoint
            }
        }
        (a, b) if a == b => Overlap::Proven,
        // Schema v2 `any` contains every address, so it overlaps any CIDR.
        // Symbolic selectors stay unknown: they may resolve to nothing.
        (Selector::Any, Selector::Cidr(_)) | (Selector::Cidr(_), Selector::Any) => Overlap::Proven,
        _ => Overlap::Unknown,
    }
}

fn covers(left: &Rule, right: &Rule) -> bool {
    selector_covers(&left.source, &right.source)
        && selector_covers(&left.destination, &right.destination)
        && port_covers(&left.ports, &right.ports)
}

fn selector_covers(left: &Selector, right: &Selector) -> bool {
    match (left, right) {
        (a, b) if a == b => true,
        (Selector::Cidr(a), Selector::Cidr(b)) => a.contains(&b.network()),
        (Selector::Any, Selector::Cidr(_)) => true,
        _ => false,
    }
}

fn port_covers(left: &PortScope, right: &PortScope) -> bool {
    match (left, right) {
        (PortScope::NotApplicable, PortScope::NotApplicable) => true,
        (PortScope::Any, PortScope::Any | PortScope::Specific(_)) => true,
        (PortScope::Specific(left), PortScope::Specific(right)) => right.iter().all(|range| {
            left.iter()
                .any(|candidate| candidate.start <= range.start && candidate.end >= range.end)
        }),
        _ => false,
    }
}

fn ports_overlap(left: &PortScope, right: &PortScope) -> bool {
    match (left, right) {
        (PortScope::NotApplicable, PortScope::NotApplicable) => true,
        (PortScope::Any, _) | (_, PortScope::Any) => true,
        (PortScope::Specific(a), PortScope::Specific(b)) => a
            .iter()
            .any(|x| b.iter().any(|y| x.start <= y.end && y.start <= x.end)),
        _ => false,
    }
}

use PolicyError::Validation;

#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
