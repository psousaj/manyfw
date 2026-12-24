//! Structured, ordered foreign rules for the core path analysis (#55).
//!
//! nft JSON is read rule by rule, keeping every statement in order. A rule
//! that holds an xtables expression shows only the extension's name there; in
//! an iptables-nft table it takes its matches and target from the matching
//! `iptables-save` dump when the whole table correlates, and otherwise stays
//! an unknown statement. iptables-legacy dumps are read with the same
//! `iptables-save` grammar, including their user chains.

use super::{
    NFT_LISTING_OBJECTS, XtOption, nft_priority, parse_legacy_network, parse_nat_target,
    parse_xt_options, single_arg,
};
use manyfw_core::PortRange;
use manyfw_core::backend::{
    AddressFamily, AddressType, BaseChainHook, Condition, ConntrackState, ForeignChain,
    ForeignRule, ForeignRuleset, Hook, RewriteField, RuleItem, Statement, TranslationKind,
    VerdictMapEntry, normalize_protocol,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// `iptables-save` dumps of the iptables-nft frontend, per family. Present
/// only when `iptables --version` names the `nf_tables` variant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IptablesNftDumps {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
}

/// xtables match extensions this analysis reads as read-only predicates.
/// `addrtype`, `conntrack`, `state`, `comment`, `limit`, and `mark` never set
/// hotdrop; `tcp`, `udp`, `icmp`, `icmp6`, and `multiport` set it only for a
/// truncated or malformed transport header, which conntrack classifies as
/// invalid (outside the analysed connection states). `rt` likewise sets it
/// only for a malformed or truncated IPv6 extension header, and `hl` never
/// (ADR-0007, owner decision 2026-12-24: UFW's default IPv6 rules use both).
/// Each is undecided, never "does not match".
const READ_ONLY_XT_MATCHES: &[&str] = &[
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "multiport",
    "conntrack",
    "state",
    "addrtype",
    "comment",
    "limit",
    "mark",
    "rt",
    "hl",
];

/// Tables the iptables-nft frontend creates.
const XTABLES_TABLES: &[&str] = &["filter", "nat", "mangle", "raw", "security"];

fn opaque(detail: impl Into<String>) -> RuleItem {
    RuleItem::Match(Condition::Opaque {
        detail: detail.into(),
    })
}

fn unknown(detail: impl Into<String>) -> RuleItem {
    RuleItem::Statement(Statement::Unknown {
        detail: detail.into(),
    })
}

// ---------------------------------------------------------------------------
// nft JSON

/// Structured view of an `nft -j list ruleset` document, ManyFW's own table
/// excluded.
pub fn nft_foreign_ruleset(
    document: &serde_json::Value,
    dumps: &IptablesNftDumps,
) -> ForeignRuleset {
    let mut ruleset = ForeignRuleset {
        statements_observed: true,
        ..ForeignRuleset::default()
    };
    let Some(entries) = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
    else {
        ruleset
            .unanalysable
            .push("the nftables listing has no object list".into());
        return ruleset;
    };
    let text = |value: &serde_json::Value, key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let owned = |family: &str, table: &str| family == "inet" && table == "manyfw";
    let mut chains: Vec<ForeignChain> = Vec::new();
    let mut chain_index: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut maps: BTreeMap<(String, String, String), serde_json::Value> = BTreeMap::new();
    let mut raw_rules: BTreeMap<usize, Vec<Vec<serde_json::Value>>> = BTreeMap::new();
    let mut unreadable = BTreeSet::new();
    // Maps first: a rule may name one listed after it.
    for object in entries.iter().filter_map(|entry| entry.get("map")) {
        if let (Some(family), Some(table), Some(name)) = (
            text(object, "family"),
            text(object, "table"),
            text(object, "name"),
        ) {
            maps.insert((family, table, name), object.clone());
        }
    }
    for entry in entries {
        let Some((kind, object)) = entry
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
        else {
            unreadable.insert("a listing entry is not a single listing object".to_owned());
            continue;
        };
        if !NFT_LISTING_OBJECTS.contains(&kind.as_str()) {
            unreadable.insert(format!("the listing holds an unexpected {kind} object"));
            continue;
        }
        let family = text(object, "family");
        let table = text(object, "table");
        match kind.as_str() {
            "chain" => {
                let (Some(family), Some(table), Some(name)) = (family, table, text(object, "name"))
                else {
                    unreadable.insert("a chain cannot be identified".into());
                    continue;
                };
                if owned(&family, &table) {
                    continue;
                }
                let hook = object.get("hook");
                if hook.is_some_and(|hook| !hook.is_null() && !hook.is_string()) {
                    unreadable.insert(format!(
                        "chain {family} {table} {name} has an unreadable hook"
                    ));
                    continue;
                }
                // A chain with a base chain's attributes (type, priority,
                // policy) but no hook is neither a user chain nor a base
                // chain we can place: it could be on any hook, so the
                // listing is not fully read.
                if hook.is_none_or(serde_json::Value::is_null)
                    && ["type", "prio", "policy"]
                        .iter()
                        .any(|attribute| object.get(*attribute).is_some())
                {
                    unreadable.insert(format!(
                        "chain {family} {table} {name} has base chain attributes but no hook"
                    ));
                    continue;
                }
                let base = hook
                    .and_then(serde_json::Value::as_str)
                    .map(|hook| BaseChainHook {
                        hook: super::nft_hook(hook),
                        priority: object
                            .get("prio")
                            .and_then(nft_priority)
                            .and_then(|value| i32::try_from(value).ok()),
                        policy_drop: object.get("policy").and_then(serde_json::Value::as_str)
                            == Some("drop"),
                        kind: object
                            .get("type")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned),
                    });
                let key = (family.clone(), table.clone(), name.clone());
                if chain_index.contains_key(&key) {
                    unreadable.insert(format!("chain {family} {table} {name} is declared twice"));
                    continue;
                }
                chain_index.insert(key, chains.len());
                chains.push(ForeignChain {
                    source: "nftables".into(),
                    family,
                    table,
                    name,
                    base,
                    rules: Vec::new(),
                });
            }
            "rule" => {
                let (Some(family), Some(table), Some(chain)) =
                    (family, table, text(object, "chain"))
                else {
                    unreadable.insert("a rule cannot be placed in a chain".into());
                    continue;
                };
                if owned(&family, &table) {
                    continue;
                }
                let Some(&index) = chain_index.get(&(family.clone(), table.clone(), chain.clone()))
                else {
                    unreadable.insert(format!(
                        "a rule is listed in undeclared chain {family} {table} {chain}"
                    ));
                    continue;
                };
                let handle = object.get("handle").and_then(serde_json::Value::as_u64);
                let expressions = object.get("expr").and_then(serde_json::Value::as_array);
                let items = match expressions {
                    Some(expressions)
                        if expressions.iter().all(|expression| {
                            expression
                                .as_object()
                                .is_some_and(|object| object.len() == 1)
                        }) =>
                    {
                        raw_rules
                            .entry(index)
                            .or_default()
                            .push(expressions.clone());
                        nft_rule_items(expressions, &family, &table, &maps)
                    }
                    _ => {
                        raw_rules.entry(index).or_default().push(Vec::new());
                        vec![unknown("an unreadable rule expression list")]
                    }
                };
                chains[index].rules.push(ForeignRule { handle, items });
            }
            // Elements listed on their own (not inside their set or map) are
            // not read; a lookup could see them.
            "element" => {
                unreadable.insert("the listing holds standalone set or map elements".into());
            }
            _ => {}
        }
    }
    // Families this model does not read (arp, bridge, netdev): any rule or
    // drop policy there may affect the allowed traffic.
    for chain in &chains {
        if !matches!(chain.family.as_str(), "ip" | "ip6" | "inet")
            && (!chain.rules.is_empty() || chain.base.as_ref().is_some_and(|base| base.policy_drop))
        {
            unreadable.insert(format!(
                "table {} {} is in a family this analysis does not read",
                chain.family, chain.table
            ));
        }
    }
    correlate_iptables_nft(&mut chains, &raw_rules, dumps);
    ruleset.chains = chains;
    ruleset.unanalysable = unreadable.into_iter().collect();
    ruleset
}

fn single_statement(expression: &serde_json::Value) -> Option<(&str, &serde_json::Value)> {
    expression
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.iter().next())
        .map(|(key, value)| (key.as_str(), value))
}

fn nft_rule_items(
    expressions: &[serde_json::Value],
    family: &str,
    table: &str,
    maps: &BTreeMap<(String, String, String), serde_json::Value>,
) -> Vec<RuleItem> {
    let mut items = Vec::new();
    for (index, expression) in expressions.iter().enumerate() {
        let last = index + 1 == expressions.len();
        let Some((key, value)) = single_statement(expression) else {
            items.push(unknown("an unreadable expression"));
            return items;
        };
        let statement = match key {
            "match" => {
                items.extend(nft_match(value));
                continue;
            }
            // Counting and logging leave the packet, its verdict, and
            // evaluation order as they are.
            "counter" | "log" => continue,
            // A set or map update may end the rule here (its embedded limit
            // is exceeded, or the element cannot be added), so what follows
            // it is conditional: undecided, never a no-op.
            "set" | "map" => {
                items.push(opaque(format!("nft {key} statement")));
                continue;
            }
            "limit" | "quota" | "meter" | "connlimit" => {
                items.push(opaque(key));
                continue;
            }
            "accept" => Statement::Accept,
            "drop" => Statement::Drop,
            "reject" => Statement::Reject,
            "return" => Statement::Return,
            "continue" => Statement::Continue,
            "jump" | "goto" => match value.get("target").and_then(serde_json::Value::as_str) {
                Some(target) if key == "jump" => Statement::Jump {
                    target: target.into(),
                },
                Some(target) => Statement::Goto {
                    target: target.into(),
                },
                None => Statement::Unknown {
                    detail: format!("a {key} without a readable target"),
                },
            },
            "vmap" if last => match nft_verdict_map(value, family, table, maps) {
                Some((prefix, statement)) => {
                    items.extend(prefix);
                    statement
                }
                None => Statement::Unknown {
                    detail: "a verdict map lookup".into(),
                },
            },
            "dnat" | "snat" | "masquerade" | "redirect" => nft_translation(key, value),
            "mangle" => nft_rewrite(value),
            "notrack" => Statement::Rewrite {
                field: RewriteField::Other,
                address: None,
                port: None,
                detail: "a notrack statement".into(),
            },
            "xt" => {
                let name = value
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unnamed");
                match value.get("type").and_then(serde_json::Value::as_str) {
                    Some("match") if READ_ONLY_XT_MATCHES.contains(&name) => {
                        items.push(opaque(format!("xt match {name}")));
                        continue;
                    }
                    Some(kind) => Statement::Unknown {
                        detail: format!("xt {kind} {name}"),
                    },
                    None => Statement::Unknown {
                        detail: format!("xt extension {name}"),
                    },
                }
            }
            other => Statement::Unknown {
                detail: format!("a {other} statement"),
            },
        };
        let terminal = !matches!(statement, Statement::Continue | Statement::Rewrite { .. });
        items.push(RuleItem::Statement(statement));
        if terminal {
            break;
        }
    }
    items
}

/// Literal string or number values. A named set (`@name`), a variable
/// (`$name`), or any expression is not a literal: `None`, so the match stays
/// opaque.
fn json_strings(value: &serde_json::Value) -> Option<Vec<String>> {
    let single = |value: &serde_json::Value| match value {
        serde_json::Value::String(text) if text.starts_with(['@', '$']) => None,
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    };
    if let Some(members) = value
        .get("set")
        .and_then(serde_json::Value::as_array)
        .or_else(|| value.as_array())
    {
        members.iter().map(single).collect()
    } else {
        single(value).map(|value| vec![value])
    }
}

fn json_network(value: &serde_json::Value) -> Option<ipnet::IpNet> {
    if let Some(text) = value.as_str() {
        if text.starts_with('@') {
            return None;
        }
        return text
            .parse()
            .ok()
            .or_else(|| text.parse::<IpAddr>().ok().map(ipnet::IpNet::from));
    }
    let prefix = value.get("prefix")?;
    let address: IpAddr = prefix.get("addr")?.as_str()?.parse().ok()?;
    let length: u8 = prefix.get("len")?.as_u64()?.try_into().ok()?;
    ipnet::IpNet::new(address, length).ok()
}

fn json_networks(value: &serde_json::Value) -> Option<Vec<ipnet::IpNet>> {
    match value.get("set").and_then(serde_json::Value::as_array) {
        Some(members) => members.iter().map(json_network).collect(),
        None => json_network(value).map(|network| vec![network]),
    }
}

fn json_port_range(value: &serde_json::Value) -> Option<PortRange> {
    if let Some(port) = value.as_u64() {
        let port = u16::try_from(port).ok()?;
        return Some(PortRange {
            start: port,
            end: port,
        });
    }
    let range = value.get("range")?.as_array()?;
    let start = u16::try_from(range.first()?.as_u64()?).ok()?;
    let end = u16::try_from(range.get(1)?.as_u64()?).ok()?;
    (start <= end).then_some(PortRange { start, end })
}

fn json_port_ranges(value: &serde_json::Value) -> Option<Vec<PortRange>> {
    match value.get("set").and_then(serde_json::Value::as_array) {
        Some(members) => members.iter().map(json_port_range).collect(),
        None => json_port_range(value).map(|range| vec![range]),
    }
}

fn conntrack_state(name: &str) -> Option<ConntrackState> {
    Some(match name.to_ascii_lowercase().as_str() {
        "new" => ConntrackState::New,
        "established" => ConntrackState::Established,
        "related" => ConntrackState::Related,
        "invalid" => ConntrackState::Invalid,
        "untracked" => ConntrackState::Untracked,
        _ => return None,
    })
}

/// A route type name `fib ... type` or `addrtype` can match; `None` for a
/// name that is not one (the match then stays opaque).
fn address_type(name: &str) -> Option<AddressType> {
    Some(match name.to_ascii_lowercase().as_str() {
        "local" => AddressType::Local,
        "broadcast" => AddressType::Broadcast,
        "multicast" => AddressType::Multicast,
        "unicast" => AddressType::Unicast,
        "unspec" | "anycast" | "blackhole" | "unreachable" | "prohibit" | "throw" | "nat"
        | "xresolve" => AddressType::Other,
        _ => return None,
    })
}

/// The key condition a match expression's left side and value describe.
fn nft_key_condition(
    left: &serde_json::Value,
    right: &serde_json::Value,
    negated: bool,
) -> Option<Vec<Condition>> {
    let meta = left
        .get("meta")
        .and_then(|meta| meta.get("key"))
        .and_then(serde_json::Value::as_str);
    if let Some(key) = meta {
        return match key {
            "nfproto" => {
                let family = match right.as_str()? {
                    "ipv4" => AddressFamily::Ipv4,
                    "ipv6" => AddressFamily::Ipv6,
                    _ => return None,
                };
                let family = match (family, negated) {
                    (family, false) => family,
                    (AddressFamily::Ipv4, true) => AddressFamily::Ipv6,
                    (AddressFamily::Ipv6, true) => AddressFamily::Ipv4,
                };
                Some(vec![Condition::Family(family)])
            }
            "l4proto" => Some(vec![Condition::Protocol {
                negated,
                protocols: json_strings(right)?,
            }]),
            "iifname" => {
                let names = json_strings(right)?;
                if names
                    .iter()
                    .any(|name| name.is_empty() || name.contains('*') || name.starts_with('@'))
                {
                    return None;
                }
                Some(vec![Condition::InputInterface { negated, names }])
            }
            "oifname" => {
                let names = json_strings(right)?;
                if names
                    .iter()
                    .any(|name| name.is_empty() || name.contains('*') || name.starts_with('@'))
                {
                    return None;
                }
                Some(vec![Condition::OutputInterface { negated, names }])
            }
            _ => None,
        };
    }
    if let Some(payload) = left.get("payload") {
        let protocol = payload
            .get("protocol")
            .and_then(serde_json::Value::as_str)?;
        let field = payload.get("field").and_then(serde_json::Value::as_str)?;
        return match (protocol, field) {
            ("ip" | "ip6", "saddr") => Some(vec![Condition::SourceAddress {
                negated,
                networks: json_networks(right)?,
            }]),
            ("ip" | "ip6", "daddr") => Some(vec![Condition::DestinationAddress {
                negated,
                networks: json_networks(right)?,
            }]),
            // `ip protocol` carries an implied IPv4 dependency in inet.
            ("ip", "protocol") => Some(vec![
                Condition::Family(AddressFamily::Ipv4),
                Condition::Protocol {
                    negated,
                    protocols: json_strings(right)?,
                },
            ]),
            (transport @ ("tcp" | "udp"), "dport") => Some(vec![
                Condition::Protocol {
                    negated: false,
                    protocols: vec![transport.into()],
                },
                Condition::DestinationPort {
                    negated,
                    ranges: json_port_ranges(right)?,
                },
            ]),
            _ => None,
        };
    }
    if left.get("ct").is_some_and(|ct| {
        ct.get("key").and_then(serde_json::Value::as_str) == Some("state")
            && ct.get("dir").is_none()
    }) {
        let states = json_strings(right)?
            .iter()
            .map(|name| conntrack_state(name))
            .collect::<Option<Vec<_>>>()?;
        return Some(vec![Condition::ConntrackState { negated, states }]);
    }
    if let Some(fib) = left.get("fib") {
        let flags = fib.get("flags").and_then(serde_json::Value::as_array)?;
        if fib.get("result").and_then(serde_json::Value::as_str) == Some("type")
            && flags.len() == 1
            && flags[0].as_str() == Some("daddr")
        {
            return Some(vec![Condition::DestinationType {
                negated,
                types: json_strings(right)?
                    .iter()
                    .map(|name| address_type(name))
                    .collect::<Option<Vec<_>>>()?,
            }]);
        }
    }
    None
}

/// The transport a payload match implies through nft's protocol dependency.
fn implied_protocol(left: &serde_json::Value) -> Option<&'static str> {
    let protocol = left
        .get("payload")?
        .get("protocol")
        .and_then(serde_json::Value::as_str)?;
    match protocol {
        "tcp" => Some("tcp"),
        "udp" => Some("udp"),
        "icmp" => Some("icmp"),
        "icmpv6" => Some("icmpv6"),
        _ => None,
    }
}

fn nft_match(value: &serde_json::Value) -> Vec<RuleItem> {
    let (Some(operator), Some(left), Some(right)) = (
        value.get("op").and_then(serde_json::Value::as_str),
        value.get("left"),
        value.get("right"),
    ) else {
        return vec![opaque("an unreadable match")];
    };
    let negated = match operator {
        "==" | "in" => false,
        "!=" => true,
        _ => {
            let mut items = Vec::new();
            if let Some(protocol) = implied_protocol(left) {
                items.push(RuleItem::Match(Condition::Protocol {
                    negated: false,
                    protocols: vec![protocol.into()],
                }));
            }
            items.push(opaque(format!("a match with operator {operator}")));
            return items;
        }
    };
    match nft_key_condition(left, right, negated) {
        Some(conditions) => conditions.into_iter().map(RuleItem::Match).collect(),
        None => {
            let mut items = Vec::new();
            if let Some(protocol) = implied_protocol(left) {
                items.push(RuleItem::Match(Condition::Protocol {
                    negated: false,
                    protocols: vec![protocol.into()],
                }));
            }
            items.push(opaque("a match outside the modelled predicates"));
            items
        }
    }
}

fn nft_verdict(value: &serde_json::Value) -> Option<Statement> {
    let (key, inner) = single_statement(value)?;
    Some(match key {
        "accept" => Statement::Accept,
        "drop" => Statement::Drop,
        "return" => Statement::Return,
        "continue" => Statement::Continue,
        "jump" => Statement::Jump {
            target: inner.get("target")?.as_str()?.into(),
        },
        "goto" => Statement::Goto {
            target: inner.get("target")?.as_str()?.into(),
        },
        _ => return None,
    })
}

/// A verdict map lookup with literal entries. Returns any condition the key
/// itself implies (a transport for a port key) and the lookup statement.
fn nft_verdict_map(
    value: &serde_json::Value,
    family: &str,
    table: &str,
    maps: &BTreeMap<(String, String, String), serde_json::Value>,
) -> Option<(Vec<RuleItem>, Statement)> {
    let key = value.get("key")?;
    let data = value.get("data")?;
    let elements = if let Some(name) = data.as_str().and_then(|name| name.strip_prefix('@')) {
        let map = maps.get(&(family.to_owned(), table.to_owned(), name.to_owned()))?;
        // Elements a rule or timeout can change are not a stable snapshot.
        // `constant` forbids changes after creation and `interval` changes
        // only how keys are stored (ranges, which the key parser reads
        // exactly or refuses); any other flag (`dynamic`, `timeout`) leaves
        // the lookup unknown.
        let flags = match map.get("flags") {
            None => Vec::new(),
            Some(serde_json::Value::String(flag)) => vec![flag.as_str()],
            Some(serde_json::Value::Array(flags)) => flags
                .iter()
                .map(serde_json::Value::as_str)
                .collect::<Option<Vec<_>>>()?,
            Some(_) => return None,
        };
        if flags
            .iter()
            .any(|flag| !matches!(*flag, "constant" | "interval"))
        {
            return None;
        }
        if map.get("map").and_then(serde_json::Value::as_str) != Some("verdict") {
            return None;
        }
        match map.get("elem") {
            None => Vec::new(),
            Some(elements) => elements.as_array()?.clone(),
        }
    } else {
        data.get("set")?.as_array()?.clone()
    };
    let output_interface = key
        .get("meta")
        .and_then(|meta| meta.get("key"))
        .and_then(serde_json::Value::as_str)
        == Some("oifname");
    let mut prefix = Vec::new();
    let mut entries = Vec::new();
    for element in &elements {
        let pair = element.as_array().filter(|pair| pair.len() == 2)?;
        let verdict = nft_verdict(&pair[1])?;
        if output_interface {
            // An exact name is an output-interface key (decided only on a
            // FORWARD allow's FORWARD and POSTROUTING chains); a pattern or
            // anything else stays opaque.
            let name = pair[0].as_str()?;
            let key = if name.is_empty() || name.contains('*') || name.starts_with('@') {
                Condition::Opaque {
                    detail: "output interface".into(),
                }
            } else {
                Condition::OutputInterface {
                    negated: false,
                    names: vec![name.to_owned()],
                }
            };
            entries.push(VerdictMapEntry { key, verdict });
            continue;
        }
        let conditions = nft_key_condition(key, &pair[0], false)?;
        let (implied, entry_key) = match conditions.as_slice() {
            [condition] => (None, condition.clone()),
            [implied @ Condition::Protocol { .. }, condition] => {
                (Some(implied.clone()), condition.clone())
            }
            _ => return None,
        };
        if let Some(implied) = implied {
            if prefix.is_empty() {
                prefix.push(RuleItem::Match(implied));
            }
        }
        entries.push(VerdictMapEntry {
            key: entry_key,
            verdict,
        });
    }
    Some((prefix, Statement::VerdictMap { entries }))
}

fn nft_translation(kind: &str, value: &serde_json::Value) -> Statement {
    let kind = match kind {
        "dnat" => TranslationKind::Dnat,
        "redirect" => TranslationKind::Redirect,
        "snat" => TranslationKind::Snat,
        _ => TranslationKind::Masquerade,
    };
    let address_value = value.get("addr");
    let port_value = value.get("port");
    let address = address_value
        .and_then(serde_json::Value::as_str)
        .and_then(|text| text.parse::<IpAddr>().ok());
    let port = port_value
        .and_then(serde_json::Value::as_u64)
        .and_then(|port| u16::try_from(port).ok());
    let literal = address_value.is_none_or(|_| address.is_some())
        && port_value.is_none_or(|_| port.is_some());
    // In an inet table `dnat ip to` / `snat ip6 to` translate only their own
    // family; another family's packet passes the statement unchanged.
    let family = match value.get("family").and_then(serde_json::Value::as_str) {
        Some("ip") => Some(AddressFamily::Ipv4),
        Some("ip6") => Some(AddressFamily::Ipv6),
        _ => address.map(|address| {
            if address.is_ipv4() {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            }
        }),
    };
    Statement::Translate {
        kind,
        family,
        address,
        port,
        literal,
    }
}

fn nft_rewrite(value: &serde_json::Value) -> Statement {
    let key = value.get("key");
    let field = key.and_then(|key| key.get("payload")).and_then(|payload| {
        Some((
            payload.get("protocol")?.as_str()?,
            payload.get("field")?.as_str()?,
        ))
    });
    let literal = value.get("value");
    let (field, address, port) = match field {
        Some(("ip" | "ip6", "saddr")) => (
            RewriteField::SourceAddress,
            literal
                .and_then(serde_json::Value::as_str)
                .and_then(|text| text.parse().ok()),
            None,
        ),
        Some(("ip" | "ip6", "daddr")) => (
            RewriteField::DestinationAddress,
            literal
                .and_then(serde_json::Value::as_str)
                .and_then(|text| text.parse().ok()),
            None,
        ),
        Some(("tcp" | "udp" | "th", "dport")) => (
            RewriteField::DestinationPort,
            None,
            literal
                .and_then(serde_json::Value::as_u64)
                .and_then(|port| u16::try_from(port).ok()),
        ),
        // A positively identified meta or conntrack key (a mark, a
        // priority, a conntrack mark, label, or zone): no address or port.
        None if key
            .and_then(|key| key.get("meta").or_else(|| key.get("ct")))
            .and_then(|object| object.get("key"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| IDENTIFIED_META_CT_WRITES.contains(&name)) =>
        {
            (RewriteField::Other, None, None)
        }
        // Any other target (another header field, a raw payload offset, an
        // extension header or TCP option, an unrecognised key) may change
        // anything, the addresses included: an unknown statement (#65
        // stage-3 re-audit, item 2).
        _ => {
            return Statement::Unknown {
                detail: "a write to a field this analysis does not identify".into(),
            };
        }
    };
    Statement::Rewrite {
        field,
        address,
        port,
        detail: "a packet or connection field rewrite".into(),
    }
}

/// The `meta` and `ct` keys a `mangle` statement may set that are neither
/// an address nor a port.
const IDENTIFIED_META_CT_WRITES: &[&str] = &[
    "mark",
    "priority",
    "nftrace",
    "pkttype",
    "secmark",
    "label",
    "zone",
    "event",
    "helper",
    "expiration",
];

// ---------------------------------------------------------------------------
// iptables-save

/// Hook and Netfilter priority of a built-in xtables chain.
fn xtables_hook(table: &str, chain: &str) -> Option<(Hook, i32)> {
    let hook = match chain {
        "PREROUTING" => Hook::Prerouting,
        "INPUT" => Hook::Input,
        "FORWARD" => Hook::Forward,
        "OUTPUT" => Hook::Output,
        "POSTROUTING" => Hook::Postrouting,
        _ => return None,
    };
    let allowed = match table {
        "filter" | "security" => matches!(hook, Hook::Input | Hook::Forward | Hook::Output),
        "raw" => matches!(hook, Hook::Prerouting | Hook::Output),
        "nat" => !matches!(hook, Hook::Forward),
        "mangle" => true,
        _ => false,
    };
    if !allowed {
        return None;
    }
    // NF_IP_PRI_* (include/uapi/linux/netfilter_ipv4.h).
    let priority = match (table, hook) {
        ("raw", _) => -300,
        ("mangle", _) => -150,
        ("nat", Hook::Prerouting | Hook::Output) => -100,
        ("nat", _) => 100,
        ("filter", _) => 0,
        ("security", _) => 50,
        _ => return None,
    };
    Some((hook, priority))
}

/// Parses every table of an `iptables-save` dump into chains. `table_name`
/// maps a table to the name the chains carry. Returns `None` for a dump that
/// does not parse.
pub(super) fn save_chains(
    contents: &str,
    family: AddressFamily,
    source: &str,
    table_name: &dyn Fn(&str) -> String,
) -> Option<Vec<ForeignChain>> {
    let family_name = match family {
        AddressFamily::Ipv4 => "ip",
        AddressFamily::Ipv6 => "ip6",
    };
    let mut chains: Vec<ForeignChain> = Vec::new();
    let mut table: Option<String> = None;
    let mut declared: BTreeMap<String, usize> = BTreeMap::new();
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('*') {
            if name.is_empty() || table.is_some() {
                return None;
            }
            table = Some(name.to_owned());
            declared.clear();
            continue;
        }
        if line == "COMMIT" {
            table.take()?;
            continue;
        }
        let current = table.as_deref()?;
        if let Some(declaration) = line.strip_prefix(':') {
            let mut fields = declaration.split_whitespace();
            let name = fields.next()?;
            let policy = fields.next()?;
            let base = match (xtables_hook(current, name), policy) {
                (Some((hook, priority)), "ACCEPT" | "DROP") => Some(BaseChainHook {
                    hook,
                    priority: Some(priority),
                    policy_drop: policy == "DROP",
                    // An xtables table's chains are of its own type.
                    kind: Some(if current == "nat" { "nat" } else { "filter" }.into()),
                }),
                (None, "-") => None,
                _ => return None,
            };
            if declared.contains_key(name) {
                return None;
            }
            declared.insert(name.to_owned(), chains.len());
            chains.push(ForeignChain {
                source: source.into(),
                family: family_name.into(),
                table: table_name(current),
                name: name.to_owned(),
                base,
                rules: Vec::new(),
            });
            continue;
        }
        let options = parse_xt_options(line)?;
        let (chain, items) = save_rule_items(&options, &declared)?;
        let index = *declared.get(&chain)?;
        chains[index].rules.push(ForeignRule {
            handle: None,
            items,
        });
    }
    table.is_none().then_some(chains)
}

fn save_networks(option: &XtOption) -> Option<Vec<ipnet::IpNet>> {
    single_arg(option)?
        .split(',')
        .map(parse_legacy_network)
        .collect()
}

fn save_port_ranges(value: &str) -> Option<Vec<PortRange>> {
    value
        .split(',')
        .map(|item| {
            let (start, end) = item.split_once(':').unwrap_or((item, item));
            let start = start.parse().ok()?;
            let end = end.parse().ok()?;
            (start <= end).then_some(PortRange { start, end })
        })
        .collect()
}

/// The chain and the evaluation-ordered items of one `-A` rule line.
fn save_rule_items(
    options: &[XtOption],
    declared: &BTreeMap<String, usize>,
) -> Option<(String, Vec<RuleItem>)> {
    let mut chain = None;
    let mut items = Vec::new();
    let mut module: Option<String> = None;
    let mut module_items: Vec<RuleItem> = Vec::new();
    let mut target: Option<(String, bool)> = None;
    let mut target_options: Vec<&XtOption> = Vec::new();
    let flush = |module: &mut Option<String>,
                 module_items: &mut Vec<RuleItem>,
                 items: &mut Vec<RuleItem>| {
        if module.take().is_some() {
            items.append(module_items);
        }
    };
    for option in options {
        if target.is_some() {
            target_options.push(option);
            continue;
        }
        let name = option.name.as_str();
        let negated = option.negated;
        match name {
            "-A" | "--append" => {
                chain = Some(single_arg(option)?.to_owned());
                continue;
            }
            "-m" | "--match" => {
                flush(&mut module, &mut module_items, &mut items);
                let extension = single_arg(option)?;
                if !READ_ONLY_XT_MATCHES.contains(&extension) {
                    items.push(unknown(format!("xt match {extension}")));
                    return Some((chain?, items));
                }
                // Undecided as a whole, options or not.
                if matches!(extension, "limit" | "mark" | "rt" | "hl") {
                    module_items.push(opaque(format!("xt match {extension}")));
                }
                module = Some(extension.to_owned());
                continue;
            }
            "-j" | "--jump" | "-g" | "--goto" => {
                flush(&mut module, &mut module_items, &mut items);
                target = Some((
                    single_arg(option)?.to_owned(),
                    name.starts_with("-g") || name == "--goto",
                ));
                continue;
            }
            _ => {}
        }
        if let Some(extension) = module.as_deref() {
            let item = match (extension, name) {
                ("comment", "--comment") | ("limit" | "mark" | "rt" | "hl", _) => None,
                ("tcp" | "udp", "--dport" | "--destination-port")
                | ("multiport", "--dports" | "--destination-ports") => {
                    Some(RuleItem::Match(Condition::DestinationPort {
                        negated,
                        ranges: save_port_ranges(single_arg(option)?)?,
                    }))
                }
                ("conntrack", "--ctstate") | ("state", "--state") => {
                    let states = single_arg(option)?
                        .split(',')
                        .map(conntrack_state)
                        .collect::<Option<Vec<_>>>();
                    Some(match states {
                        Some(states) => {
                            RuleItem::Match(Condition::ConntrackState { negated, states })
                        }
                        None => opaque("a conntrack state outside the modelled set"),
                    })
                }
                ("addrtype", "--dst-type") => Some(
                    match single_arg(option)?
                        .split(',')
                        .map(address_type)
                        .collect::<Option<Vec<_>>>()
                    {
                        Some(types) => {
                            RuleItem::Match(Condition::DestinationType { negated, types })
                        }
                        None => opaque("an address type outside the modelled set"),
                    },
                ),
                ("addrtype", "--limit-iface-in" | "--limit-iface-out") => {
                    // The type is then looked up in the interface's table.
                    module_items.retain(|item| {
                        !matches!(item, RuleItem::Match(Condition::DestinationType { .. }))
                    });
                    Some(opaque("xt match addrtype with an interface limit"))
                }
                _ => Some(opaque(format!("xt match {extension} option {name}"))),
            };
            module_items.extend(item);
            continue;
        }
        let item = match name {
            "-s" | "--source" => RuleItem::Match(Condition::SourceAddress {
                negated,
                networks: save_networks(option)?,
            }),
            "-d" | "--destination" => RuleItem::Match(Condition::DestinationAddress {
                negated,
                networks: save_networks(option)?,
            }),
            "-p" | "--protocol" => {
                let value = single_arg(option)?;
                if matches!(value, "all" | "0") {
                    if negated {
                        opaque("a negated protocol wildcard")
                    } else {
                        continue;
                    }
                } else {
                    RuleItem::Match(Condition::Protocol {
                        negated,
                        protocols: vec![normalize_protocol(value).unwrap_or(value).to_owned()],
                    })
                }
            }
            "-i" | "--in-interface" => {
                let value = single_arg(option)?;
                if value.contains('+') || value.is_empty() {
                    opaque("an input interface pattern")
                } else {
                    RuleItem::Match(Condition::InputInterface {
                        negated,
                        names: vec![value.to_owned()],
                    })
                }
            }
            "-o" | "--out-interface" => {
                let value = single_arg(option)?;
                if value.contains('+') || value.is_empty() {
                    opaque("an output interface pattern")
                } else {
                    RuleItem::Match(Condition::OutputInterface {
                        negated,
                        names: vec![value.to_owned()],
                    })
                }
            }
            "-f" | "--fragment" => opaque("a fragment match"),
            "-c" | "--set-counters" => continue,
            _ => unknown(format!("option {name}")),
        };
        let stop = matches!(item, RuleItem::Statement(_));
        items.push(item);
        if stop {
            return Some((chain?, items));
        }
    }
    flush(&mut module, &mut module_items, &mut items);
    if let Some((target, goto)) = target {
        items.push(RuleItem::Statement(save_target(
            &target,
            goto,
            &target_options,
            declared,
        )));
    }
    Some((chain?, items))
}

fn save_target(
    target: &str,
    goto: bool,
    options: &[&XtOption],
    declared: &BTreeMap<String, usize>,
) -> Statement {
    let option = |names: &[&str]| {
        options
            .iter()
            .find(|option| names.contains(&option.name.as_str()))
            .and_then(|option| single_arg(option))
    };
    if declared.contains_key(target) {
        return if goto {
            Statement::Goto {
                target: target.into(),
            }
        } else {
            Statement::Jump {
                target: target.into(),
            }
        };
    }
    if goto {
        return Statement::Unknown {
            detail: format!("a goto to undeclared chain {target}"),
        };
    }
    let translation = |kind, value: Option<&str>| {
        let parsed = value.and_then(|value| {
            parse_nat_target(value)
                .map(|(address, port)| (Some(address), Some(port)))
                .or_else(|| {
                    value
                        .parse::<IpAddr>()
                        .ok()
                        .map(|address| (Some(address), None))
                })
        });
        match (value, parsed) {
            (None, _) => Statement::Translate {
                kind,
                family: None,
                address: None,
                port: None,
                literal: true,
            },
            (Some(_), Some((address, port))) => Statement::Translate {
                kind,
                family: None,
                address,
                port,
                literal: true,
            },
            (Some(_), None) => Statement::Translate {
                kind,
                family: None,
                address: None,
                port: None,
                literal: false,
            },
        }
    };
    match target {
        "ACCEPT" => Statement::Accept,
        "DROP" => Statement::Drop,
        "REJECT" => Statement::Reject,
        "RETURN" => Statement::Return,
        "LOG" | "NFLOG" => Statement::Continue,
        "DNAT" => translation(TranslationKind::Dnat, option(&["--to-destination"])),
        "SNAT" => translation(TranslationKind::Snat, option(&["--to-source"])),
        "MASQUERADE" => Statement::Translate {
            kind: TranslationKind::Masquerade,
            family: None,
            address: None,
            port: None,
            literal: options.is_empty(),
        },
        "REDIRECT" => {
            let port = option(&["--to-ports"]).and_then(|value| value.parse::<u16>().ok());
            Statement::Translate {
                kind: TranslationKind::Redirect,
                family: None,
                address: None,
                port,
                literal: options.is_empty() || port.is_some(),
            }
        }
        "MARK" | "CONNMARK" | "TCPMSS" | "CT" | "DSCP" | "TOS" | "TTL" | "HL" => {
            Statement::Rewrite {
                field: RewriteField::Other,
                address: None,
                port: None,
                detail: format!("xt target {target}"),
            }
        }
        other => Statement::Unknown {
            detail: format!("xt target {other}"),
        },
    }
}

/// Structured iptables-legacy chains of one family's dump.
pub(super) fn legacy_chains(contents: &str, family: AddressFamily) -> Option<Vec<ForeignChain>> {
    save_chains(contents, family, "iptables-legacy", &|table| {
        format!("iptables-legacy/{table}")
    })
}

// ---------------------------------------------------------------------------
// iptables-nft correlation

/// Terminal kind and xtables match names of an nft rule.
fn nft_signature(expressions: &[serde_json::Value]) -> (String, BTreeSet<String>) {
    let mut terminal = String::new();
    let mut matches = BTreeSet::new();
    for expression in expressions {
        let Some((key, value)) = single_statement(expression) else {
            continue;
        };
        let name = || {
            value
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let kind = match key {
            "accept" => "ACCEPT".into(),
            "drop" => "DROP".into(),
            "reject" => "REJECT".into(),
            "return" => "RETURN".into(),
            "log" => "LOG".into(),
            "dnat" => "DNAT".into(),
            "snat" => "SNAT".into(),
            "masquerade" => "MASQUERADE".into(),
            "redirect" => "REDIRECT".into(),
            "queue" => "NFQUEUE".into(),
            "jump" | "goto" => format!(
                "{} {}",
                key.to_ascii_uppercase(),
                value
                    .get("target")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
            ),
            "xt" if value.get("type").and_then(serde_json::Value::as_str) == Some("target") => {
                name()
            }
            "xt" => {
                matches.insert(name());
                continue;
            }
            _ => continue,
        };
        terminal = kind;
    }
    (terminal, matches)
}

fn save_signature(
    options: &[XtOption],
    declared: &BTreeMap<String, usize>,
) -> (String, BTreeSet<String>) {
    let mut terminal = String::new();
    let mut modules = BTreeSet::new();
    for option in options {
        match option.name.as_str() {
            "-m" | "--match" => {
                if let Some(name) = single_arg(option) {
                    modules.insert(name.to_owned());
                }
            }
            name @ ("-j" | "--jump" | "-g" | "--goto") => {
                let target = single_arg(option).unwrap_or_default();
                terminal = if declared.contains_key(target) {
                    if name.starts_with("-g") || name == "--goto" {
                        format!("GOTO {target}")
                    } else {
                        format!("JUMP {target}")
                    }
                } else {
                    target.to_owned()
                };
            }
            _ => {}
        }
    }
    (terminal, modules)
}

/// Conditions both sides can state exactly, normalized for comparison.
fn comparable_conditions(items: &[RuleItem]) -> Vec<String> {
    let mut conditions = items
        .iter()
        .filter_map(|item| match item {
            RuleItem::Match(
                condition @ (Condition::SourceAddress { .. }
                | Condition::DestinationAddress { .. }
                | Condition::DestinationPort { .. }
                | Condition::InputInterface { .. }),
            ) => Some(format!("{condition:?}")),
            RuleItem::Match(Condition::Protocol { negated, protocols }) => Some(format!(
                "protocol {negated} {:?}",
                protocols
                    .iter()
                    .map(|value| normalize_protocol(value).unwrap_or(value).to_owned())
                    .collect::<BTreeSet<_>>()
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    conditions.sort();
    conditions.dedup();
    conditions
}

/// Gives every rule with an xtables expression in an iptables-nft table the
/// matches and target of its `iptables-save` line. A table is used only when
/// it correlates as a whole: the same chains, the same number of rules in
/// each, and at every position the same target, every nft xtables match
/// named in the line, and every exactly-read nft condition present in it.
fn correlate_iptables_nft(
    chains: &mut [ForeignChain],
    raw_rules: &BTreeMap<usize, Vec<Vec<serde_json::Value>>>,
    dumps: &IptablesNftDumps,
) {
    let mut tables: BTreeSet<(String, String)> = BTreeSet::new();
    for (index, chain) in chains.iter().enumerate() {
        let has_xt = raw_rules.get(&index).is_some_and(|rules| {
            rules
                .iter()
                .any(|rule| rule.iter().any(|expression| expression.get("xt").is_some()))
        });
        if has_xt
            && matches!(chain.family.as_str(), "ip" | "ip6")
            && XTABLES_TABLES.contains(&chain.table.as_str())
        {
            tables.insert((chain.family.clone(), chain.table.clone()));
        }
    }
    for (family, table) in tables {
        let (dump, address_family) = match family.as_str() {
            "ip" => (dumps.ipv4.as_deref(), AddressFamily::Ipv4),
            _ => (dumps.ipv6.as_deref(), AddressFamily::Ipv6),
        };
        let Some(dump) = dump else {
            continue;
        };
        let Some(saved) = save_table_lines(dump, &table) else {
            continue;
        };
        let Some(saved_chains) = save_chains(&saved.text, address_family, "nftables", &|name| {
            name.to_owned()
        }) else {
            continue;
        };
        let nft_indexes = chains
            .iter()
            .enumerate()
            .filter(|(_, chain)| chain.family == family && chain.table == table)
            .map(|(index, chain)| (chain.name.clone(), index))
            .collect::<BTreeMap<_, _>>();
        let saved_by_name = saved_chains
            .iter()
            .map(|chain| (chain.name.clone(), chain))
            .collect::<BTreeMap<_, _>>();
        // iptables-nft registers a built-in chain only once it is used, while
        // the dump may list it: a dump-only chain must be a built-in chain
        // with an accept policy and no rule, which filters nothing.
        let dump_only_is_inert = saved_by_name.iter().all(|(name, chain)| {
            nft_indexes.contains_key(name)
                || (chain.rules.is_empty()
                    && chain.base.as_ref().is_some_and(|base| !base.policy_drop))
        });
        if !dump_only_is_inert
            || nft_indexes
                .keys()
                .any(|name| !saved_by_name.contains_key(name))
        {
            continue;
        }
        let declared = saved_chains
            .iter()
            .enumerate()
            .map(|(index, chain)| (chain.name.clone(), index))
            .collect::<BTreeMap<_, _>>();
        let consistent = nft_indexes.iter().all(|(name, index)| {
            let nft_rules = raw_rules.get(index).map_or(&[][..], Vec::as_slice);
            let saved_lines = saved.rules.get(name).map_or(&[][..], Vec::as_slice);
            let saved_chain = saved_by_name[name];
            nft_rules.len() == saved_lines.len()
                && saved_chain.rules.len() == saved_lines.len()
                && nft_rules
                    .iter()
                    .zip(saved_lines)
                    .zip(&saved_chain.rules)
                    .zip(&chains[*index].rules)
                    .all(|(((expressions, options), saved_rule), nft_rule)| {
                        let (nft_terminal, xt_matches) = nft_signature(expressions);
                        let (saved_terminal, modules) = save_signature(options, &declared);
                        let nft_conditions = comparable_conditions(&nft_rule.items);
                        let saved_conditions = comparable_conditions(&saved_rule.items);
                        nft_terminal == saved_terminal
                            && xt_matches.is_subset(&modules)
                            && nft_conditions
                                .iter()
                                .all(|condition| saved_conditions.contains(condition))
                    })
        });
        if !consistent {
            continue;
        }
        for (name, index) in nft_indexes {
            let saved_chain = saved_by_name[&name];
            let raw = raw_rules.get(&index).map_or(&[][..], Vec::as_slice);
            for ((rule, saved_rule), expressions) in chains[index]
                .rules
                .iter_mut()
                .zip(&saved_chain.rules)
                .zip(raw)
            {
                if expressions
                    .iter()
                    .any(|expression| expression.get("xt").is_some())
                {
                    // Both describe the same rule: keep every native match
                    // nft shows and add the dump's matches and target. A
                    // match the dump omits still narrows the rule.
                    let native = expressions
                        .iter()
                        .filter(|expression| {
                            single_statement(expression).is_some_and(|(key, _)| {
                                matches!(key, "match" | "limit" | "quota" | "meter" | "connlimit")
                            })
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    let mut items = nft_rule_items(&native, "", "", &BTreeMap::new());
                    items.extend(saved_rule.items.iter().cloned());
                    rule.items = items;
                }
            }
        }
    }
}

struct SavedTable {
    /// The table's lines as a one-table dump.
    text: String,
    /// Parsed options of each rule line, per chain, in order.
    rules: BTreeMap<String, Vec<Vec<XtOption>>>,
}

fn save_table_lines(dump: &str, table: &str) -> Option<SavedTable> {
    let mut inside = false;
    let mut found = false;
    let mut text = String::new();
    let mut rules: BTreeMap<String, Vec<Vec<XtOption>>> = BTreeMap::new();
    for line in dump.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            inside = name == table;
            found |= inside;
        }
        if !inside {
            continue;
        }
        text.push_str(line);
        text.push('\n');
        if line == "COMMIT" {
            inside = false;
            continue;
        }
        if line.starts_with('*')
            || line.starts_with(':')
            || line.starts_with('#')
            || line.is_empty()
        {
            continue;
        }
        let options = parse_xt_options(line)?;
        let chain = options
            .iter()
            .find(|option| matches!(option.name.as_str(), "-A" | "--append"))
            .and_then(single_arg)?
            .to_owned();
        rules.entry(chain).or_default().push(options);
    }
    found.then_some(SavedTable { text, rules })
}
