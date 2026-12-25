//! The lockout check (ADR-0007 2.3) models the owned chains; this compares it
//! with an interpretation of the batch Apply actually submits, tuple by tuple,
//! for both layouts. A change of the emitted rules or their order that the
//! simulator does not follow fails here. An expression the interpreter does
//! not know fails too, so a new emitted form has to be taught to both.

use super::build_apply_document;
use crate::observe::tests::{Fake, captured_listing};
use manyfw_core::backend::{DiagnosticPlan, PlanOperation};
use manyfw_core::lockout::{
    HeldAddress, ListeningSocket, NewConnection, Outcome, simulate_new_connection,
};
use manyfw_core::transaction::TransactionPlan;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn host() -> Vec<HeldAddress> {
    [
        ("lo", "127.0.0.1"),
        ("lo", "::1"),
        ("eth0", "192.168.10.1"),
        ("eth0", "2001:db8:10::1"),
        // A secondary address, after the primary one as the kernel lists it.
        ("eth0", "192.168.10.2"),
        ("eth1", "203.0.113.10"),
        ("eth1", "2001:db8:1::10"),
        ("docker0", "172.17.0.1"),
    ]
    .map(|(interface, address)| HeldAddress {
        interface: interface.into(),
        address: ip(address),
    })
    .to_vec()
}

// ---------------------------------------------------------------------------
// The interpreter

#[derive(Debug, Clone)]
struct Packet {
    source: IpAddr,
    destination: IpAddr,
    port: u16,
    original_destination: IpAddr,
    original_port: u16,
    interface: String,
    dnat: bool,
}

struct Rules {
    input: Vec<Value>,
    dstnat: Vec<Value>,
    /// The `@set` references of all rules.
    sets: Vec<String>,
}

impl Rules {
    fn of(document: &str) -> Self {
        let document: Value = serde_json::from_str(document).unwrap();
        let chain = |name: &str| {
            document["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|command| command["add"].get("rule"))
                .filter(|rule| rule["chain"] == name)
                .map(|rule| rule["expr"].clone())
                .collect::<Vec<_>>()
        };
        let mut sets = BTreeSet::new();
        for expression in chain("input").iter().chain(&chain("dstnat")) {
            for one in expression.as_array().unwrap() {
                if let Some(name) = one["match"]["right"].as_str() {
                    if name.starts_with('@') {
                        sets.insert(name.to_owned());
                    }
                }
            }
        }
        Self {
            input: chain("input"),
            dstnat: chain("dstnat"),
            sets: sets.into_iter().collect(),
        }
    }
}

fn within(address: IpAddr, value: &Value) -> bool {
    if let Some(text) = value.as_str() {
        return ip(text) == address;
    }
    let prefix = &value["prefix"];
    let network: ipnet::IpNet = format!(
        "{}/{}",
        prefix["addr"].as_str().expect("an address or prefix"),
        prefix["len"]
    )
    .parse()
    .unwrap();
    network.contains(&address)
}

fn alternatives(value: &Value) -> Vec<&Value> {
    match value["set"].as_array() {
        Some(set) => set.iter().collect(),
        None => vec![value],
    }
}

fn port_in(port: u16, value: &Value) -> bool {
    alternatives(value)
        .iter()
        .any(|one| match one["range"].as_array() {
            Some(range) => {
                (range[0].as_u64().unwrap()..=range[1].as_u64().unwrap()).contains(&port.into())
            }
            None => one.as_u64().expect("a port") == u64::from(port),
        })
}

fn text_in(text: &str, value: &Value) -> bool {
    alternatives(value)
        .iter()
        .any(|one| one.as_str().expect("a name") == text)
}

/// Whether the new TCP connection `packet` satisfies one `match`, with the
/// listed `members` being the sets that hold its source.
fn matches(matched: &Value, packet: &Packet, held: &[HeldAddress], members: &[&str]) -> bool {
    let (left, right) = (&matched["left"], &matched["right"]);
    let v4 = packet.destination.is_ipv4();
    let holds = |name: &str| -> bool {
        if let Some(meta) = left["meta"]["key"].as_str() {
            return match meta {
                "nfproto" => text_in(if v4 { "ipv4" } else { "ipv6" }, right),
                "iifname" => text_in(&packet.interface, right),
                "l4proto" => text_in("tcp", right),
                other => panic!("unknown meta {other} in {name}"),
            };
        }
        if let Some(protocol) = left["payload"]["protocol"].as_str() {
            let field = left["payload"]["field"].as_str().unwrap();
            let address = |address: IpAddr| {
                if let Some(set) = right.as_str().filter(|set| set.starts_with('@')) {
                    return members.contains(&set);
                }
                alternatives(right).iter().any(|one| within(address, one))
            };
            return match (protocol, field) {
                ("ip", "saddr") => v4 && address(packet.source),
                ("ip", "daddr") => v4 && address(packet.destination),
                ("ip6", "saddr") => !v4 && address(packet.source),
                ("ip6", "daddr") => !v4 && address(packet.destination),
                ("tcp", "dport") => port_in(packet.port, right),
                ("udp" | "icmpv6", _) => false,
                other => panic!("unknown payload {other:?} in {name}"),
            };
        }
        if let Some(key) = left["ct"]["key"].as_str() {
            return match key {
                // The first packet is new.
                "state" => {
                    assert!(
                        ["established", "related", "invalid"]
                            .iter()
                            .any(|state| right.to_string().contains(state))
                            && !right.to_string().contains("new"),
                        "a connection state the interpreter does not know: {right}"
                    );
                    false
                }
                "status" => {
                    assert_eq!(right, "dnat");
                    packet.dnat
                }
                "ip daddr" => alternatives(right)
                    .iter()
                    .any(|one| within(packet.original_destination, one)),
                "proto-dst" => port_in(packet.original_port, right),
                other => panic!("unknown ct key {other} in {name}"),
            };
        }
        if left["fib"]["result"] == "type" {
            assert_eq!(right, "local");
            return held.iter().any(|one| one.address == packet.destination);
        }
        panic!("unknown match {name}")
    };
    let holds = holds(&matched.to_string());
    match matched["op"].as_str().unwrap() {
        "==" | "in" => holds,
        "!=" => !holds,
        other => panic!("unknown operator {other}"),
    }
}

/// The verdict object of the first rule that matches, if any.
fn first_match<'a>(
    chain: &'a [Value],
    packet: &Packet,
    held: &[HeldAddress],
    members: &[&str],
) -> Option<&'a Value> {
    chain.iter().find_map(|expression| {
        let expression = expression.as_array().unwrap();
        let (verdict, conditions) = expression.split_last().unwrap();
        conditions
            .iter()
            .all(|condition| {
                let matched = condition
                    .get("match")
                    .expect("only matches before a verdict");
                matches(matched, packet, held, members)
            })
            .then_some(verdict)
    })
}

fn filtered(rules: &Rules, packet: &Packet, held: &[HeldAddress], members: &[&str]) -> Outcome {
    match first_match(&rules.input, packet, held, members) {
        None => Outcome::Accepted,
        Some(verdict) if verdict.get("accept").is_some() => Outcome::Accepted,
        Some(verdict) if verdict.get("drop").is_some() => Outcome::Dropped,
        Some(verdict) if verdict.get("reject").is_some() => Outcome::Rejected,
        Some(verdict) => panic!("unknown verdict {verdict}"),
    }
}

/// What the stack answers an accepted connection dialled at `dialled` and
/// delivered to `address`, another one: accepted only if one wildcard socket,
/// bound to no device, is all that could answer either; a reset when nothing
/// listens on `address`; unknown otherwise, or without the sockets.
fn answered(
    listeners: Option<&[ListeningSocket]>,
    dialled: IpAddr,
    address: IpAddr,
    port: u16,
) -> Outcome {
    let Some(listeners) = listeners else {
        return Outcome::Unknown;
    };
    let wildcard = |one: &ListeningSocket, at: IpAddr| {
        (one.address == ip("0.0.0.0") && at.is_ipv4())
            || (one.address == ip("::") && (at.is_ipv6() || one.v6_only == Some(false)))
    };
    let serves = |one: &ListeningSocket, at: IpAddr| {
        one.port == port && (one.address == at || wildcard(one, at))
    };
    let new = listeners
        .iter()
        .filter(|one| serves(one, address))
        .collect::<Vec<_>>();
    let either = listeners
        .iter()
        .filter(|one| serves(one, address) || serves(one, dialled))
        .collect::<Vec<_>>();
    if new.is_empty() {
        Outcome::Rejected
    } else if either.len() == 1 && wildcard(either[0], address) && !either[0].device_bound {
        Outcome::Accepted
    } else {
        Outcome::Unknown
    }
}

/// Every outcome the connection could have, over set memberships and the
/// address a redirect picks. Rules that accept it at another address than the
/// one dialled leave the answer to what listens there.
fn interpret(
    rules: &Rules,
    packet: &Packet,
    held: &[HeldAddress],
    listeners: Option<&[ListeningSocket]>,
) -> BTreeSet<Outcome> {
    let mut outcomes = BTreeSet::new();
    for chosen in 0..(1_u32 << rules.sets.len()) {
        let members = rules
            .sets
            .iter()
            .enumerate()
            .filter(|(index, _)| chosen & (1 << index) != 0)
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>();
        let translation = (packet.interface != "lo")
            .then(|| first_match(&rules.dstnat, packet, held, &members))
            .flatten();
        let Some(translation) = translation else {
            outcomes.insert(filtered(rules, packet, held, &members));
            continue;
        };
        let (target, port) = if let Some(dnat) = translation.get("dnat") {
            (
                Some(ip(dnat["addr"].as_str().unwrap())),
                dnat["port"].as_u64(),
            )
        } else {
            let redirect = translation.get("redirect").expect("dnat or redirect");
            (None, redirect["port"].as_u64())
        };
        if port.is_some_and(|port| port != u64::from(packet.port)) {
            outcomes.insert(Outcome::Unknown);
            continue;
        }
        let destination = match target {
            Some(address) if !held.iter().any(|one| one.address == address) => {
                outcomes.insert(Outcome::Diverted);
                continue;
            }
            Some(address) => address,
            // A redirect takes the input interface's primary address.
            None => {
                held.iter()
                    .find(|one| one.interface == packet.interface && one.address.is_ipv4())
                    .expect("the input interface holds an IPv4 address")
                    .address
            }
        };
        // `nf_nat_setup_info` sets IPS_DST_NAT only when the tuple changes;
        // the port is kept here.
        let translated = Packet {
            destination,
            dnat: destination != packet.destination,
            ..packet.clone()
        };
        outcomes.insert(match filtered(rules, &translated, held, &members) {
            Outcome::Accepted if translated.dnat => {
                answered(listeners, packet.destination, destination, packet.port)
            }
            outcome => outcome,
        });
    }
    outcomes
}

// ---------------------------------------------------------------------------
// The tuples

/// Ports and source networks the rules name, and their neighbours.
fn mentioned(value: &Value, ports: &mut BTreeSet<u16>, addresses: &mut BTreeSet<IpAddr>) {
    match value {
        Value::Number(number) => {
            if let Some(port) = number.as_u64().and_then(|port| u16::try_from(port).ok()) {
                ports.extend([port.saturating_sub(1), port, port.saturating_add(1)]);
            }
        }
        Value::String(text) => addresses.extend(text.parse::<IpAddr>()),
        Value::Array(values) => values
            .iter()
            .for_each(|value| mentioned(value, ports, addresses)),
        Value::Object(fields) => {
            if let Some(prefix) = fields.get("prefix") {
                let address = ip(prefix["addr"].as_str().unwrap());
                addresses.insert(match address {
                    IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) | 1).into()),
                    IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) | 1).into()),
                });
            } else if !fields.contains_key("payload") {
                fields
                    .values()
                    .for_each(|value| mentioned(value, ports, addresses));
            }
        }
        _ => {}
    }
}

fn tuples(rules: &Rules, held: &[HeldAddress]) -> Vec<(NewConnection, String)> {
    let mut ports = BTreeSet::from([22, 80, 443, 9999]);
    let mut clients = BTreeSet::from([
        ip("198.18.0.9"),
        ip("192.168.10.77"),
        ip("2001:db8:ffff::9"),
        ip("2001:db8:10::77"),
    ]);
    for expression in rules.input.iter().chain(&rules.dstnat) {
        mentioned(expression, &mut ports, &mut clients);
    }
    ports.remove(&0);
    clients
        .retain(|client| !client.is_loopback() && !held.iter().any(|one| one.address == *client));
    let mut tuples = Vec::new();
    for local in held {
        let own = [local.address];
        let remote = clients
            .iter()
            .filter(|client| client.is_ipv4() == local.address.is_ipv4());
        // A loopback address is reached from this host only.
        let sources = if local.address.is_loopback() {
            own.iter().collect::<Vec<_>>()
        } else {
            remote.chain(own.iter()).collect()
        };
        for source in sources {
            for &port in &ports {
                let from_here = held.iter().any(|one| one.address == *source);
                tuples.push((
                    NewConnection {
                        client: *source,
                        client_port: 50000,
                        local: local.address,
                        local_port: port,
                    },
                    if from_here {
                        "lo".to_owned()
                    } else {
                        local.interface.clone()
                    },
                ));
            }
        }
    }
    tuples
}

/// Compares both over every tuple and returns the outcomes seen.
fn compare(
    name: &str,
    plan: &DiagnosticPlan,
    listeners: Option<&[ListeningSocket]>,
) -> BTreeSet<Outcome> {
    let transaction = TransactionPlan::from_diagnostic_plan(
        plan,
        "mfw-parity".into(),
        super::OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    )
    .unwrap_or_else(|error| panic!("{name}: {error}"));
    let document =
        build_apply_document(&transaction, None).unwrap_or_else(|error| panic!("{name}: {error}"));
    let rules = Rules::of(&document);
    let held = host();
    let mut seen = BTreeSet::new();
    for (connection, interface) in tuples(&rules, &held) {
        let packet = Packet {
            source: connection.client,
            destination: connection.local,
            port: connection.local_port,
            original_destination: connection.local,
            original_port: connection.local_port,
            interface,
            dnat: false,
        };
        let kernel = interpret(&rules, &packet, &held, listeners);
        let simulated =
            simulate_new_connection(&plan.operations, connection, &held, listeners).outcome;
        let agrees = if kernel == BTreeSet::from([Outcome::Accepted]) {
            simulated == Outcome::Accepted
        } else if kernel.contains(&Outcome::Unknown)
            || (kernel.len() > 1 && kernel.contains(&Outcome::Accepted))
        {
            simulated == Outcome::Unknown
        } else {
            kernel.contains(&simulated)
        };
        assert!(
            agrees,
            "{name}: {connection:?}: the emitted rules give {kernel:?}, the simulator {simulated:?}"
        );
        seen.insert(simulated);
    }
    seen
}

/// The socket sets the translations are judged against: not read, none, the
/// wildcards, one address only, an IPv6 wildcard of either kind, and only
/// device-bound ones.
fn listener_sets(rules: &[u16]) -> Vec<Option<Vec<ListeningSocket>>> {
    let on = |address: &str, v6_only, device_bound| {
        rules
            .iter()
            .map(|&port| ListeningSocket {
                address: ip(address),
                port,
                v6_only,
                device_bound,
            })
            .collect::<Vec<_>>()
    };
    vec![
        None,
        Some(Vec::new()),
        Some(on("0.0.0.0", None, false)),
        Some(on("192.168.10.1", None, false)),
        Some(on("203.0.113.10", None, false)),
        Some(on("::", Some(false), false)),
        Some(on("::", Some(true), false)),
        Some(on("0.0.0.0", None, true)),
        Some([on("0.0.0.0", None, false), on("192.168.10.1", None, false)].concat()),
        Some([on("0.0.0.0", None, false), on("203.0.113.10", None, false)].concat()),
        Some([on("0.0.0.0", None, false), on("0.0.0.0", None, true)].concat()),
    ]
}

/// [`compare`] against every socket set, returning every outcome seen.
fn compare_with_listeners(name: &str, plan: &DiagnosticPlan) -> BTreeSet<Outcome> {
    listener_sets(&[22, 80])
        .iter()
        .flat_map(|listeners| compare(name, plan, listeners.as_deref()))
        .collect()
}

// ---------------------------------------------------------------------------
// The table

fn planned(policy: &str) -> DiagnosticPlan {
    let mut fake = Fake::new(captured_listing(
        &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
    ));
    // A deny default needs Docker's networks observed, here none.
    fake.docker.networks = Some(manyfw_core::docker::NetworkDiscovery {
        outcome: manyfw_core::docker::CollectionOutcome::Complete,
        networks: Vec::new(),
    });
    let policy = manyfw_core::parse_and_normalize(policy)
        .unwrap_or_else(|error| panic!("{error:?}"))
        .policy;
    let bytes = crate::policy_bundle_bytes(&fake, policy).unwrap();
    without_advisories(crate::parse_apply_bundle(&bytes).unwrap().0.plan)
}

/// The conversion of a plan taken as given refuses the planner's advisories.
fn without_advisories(mut plan: DiagnosticPlan) -> DiagnosticPlan {
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    plan
}

fn replace(fields: &mut serde_json::Map<String, Value>, key: &str, value: Value) {
    if let Some(field) = fields.get_mut(key) {
        *field = value;
    }
}

/// A golden plan with `edit` applied to each of its translation operations.
fn edited(
    plan: &DiagnosticPlan,
    edit: impl Fn(&mut serde_json::Map<String, Value>),
) -> DiagnosticPlan {
    let mut plan = serde_json::to_value(plan).unwrap();
    for operation in plan["operations"].as_array_mut().unwrap() {
        for (kind, fields) in operation.as_object_mut().unwrap() {
            if kind.starts_with("EnsureTranslation") {
                edit(fields.as_object_mut().unwrap());
            }
        }
    }
    serde_json::from_value(plan).unwrap()
}

fn rule(id: &str, source: &str, ports: &str, action: &str, priority: u32) -> String {
    format!(
        "\n[[rules]]\nid = \"{id}\"\nsource = \"{source}\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = {ports}\naction = \"{action}\"\npriority = {priority}\n"
    )
}

/// Exceptions, zones with interfaces and subnets, both families, ranges, and
/// overlapping rules whose order decides.
fn policy(version: u32, default: &str) -> String {
    let mut text = format!(
        "version = {version}\ndefault_action = \"{default}\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n[zones.office]\ninterfaces = [\"eth1\"]\nsubnets = [\"198.51.100.0/24\", \"2001:db8:20::/48\"]\n\n[zones.dmz]\ninterfaces = [\"eth1\"]\nsubnets = [\"203.0.113.128/25\"]\n"
    );
    text += &rule("block-bad", "cidr:198.51.100.66", "[22]", "deny", 5);
    text += &rule("lan-ssh", "zone:lan", "[22]", "allow", 10);
    text += &rule("office", "zone:office", "[22, \"8000-8010\"]", "allow", 20);
    text += &rule("dmz", "zone:dmz", "[443]", "allow", 30);
    text += &rule("v6", "cidr:2001:db8:30::/48", "[2222]", "allow", 35);
    let everyone = if version == 1 { "zone:office" } else { "any" };
    text += &rule("no-web", everyone, "[80]", "deny", 40);
    text += &rule("refuse", "cidr:192.168.10.0/24", "[25]", "reject", 45);
    text
}

fn golden(text: &str) -> DiagnosticPlan {
    without_advisories(serde_json::from_str(text).unwrap())
}

macro_rules! golden {
    ($name:literal) => {
        (
            $name,
            golden(include_str!(concat!(
                "../../../manyfw-core/tests/golden/planner/",
                $name,
                ".json"
            ))),
        )
    };
}

/// The redirect golden as a translation of TCP port 80 arriving on `eth0`,
/// under `default`, with or without an explicit allow of port 80.
/// `target`: `None` for a redirect, else the dnat target; `to_port`: `None`
/// keeps the port.
fn translation_of_port_80(
    default: &str,
    allow: bool,
    target: Option<&str>,
    to_port: Option<u16>,
) -> DiagnosticPlan {
    let mut plan = serde_json::to_value(golden!("v2-nat-redirect-allow-default").1).unwrap();
    let local = json!([
        "172.17.0.1/32",
        "192.168.10.1/32",
        "192.168.10.2/32",
        "203.0.113.10/32"
    ]);
    let port = to_port.unwrap_or(80);
    let operations = plan["operations"].as_array_mut().unwrap();
    for operation in operations.iter_mut() {
        for (kind, fields) in operation.as_object_mut().unwrap() {
            let fields = fields.as_object_mut().unwrap();
            if kind == "SetManagedDefault" {
                replace(fields, "action", json!(default));
            }
            if !kind.starts_with("EnsureTranslation") {
                continue;
            }
            replace(fields, "original_destinations", local.clone());
            replace(
                fields,
                "redirect_targets",
                if target.is_some() {
                    json!([])
                } else {
                    local.clone()
                },
            );
            replace(
                fields,
                "action",
                json!(target.map_or("Redirect", |_| "Dnat")),
            );
            replace(fields, "to_address", json!(target));
            replace(
                fields,
                "to_port",
                to_port.map_or(Value::Null, |port| json!({"start":port,"end":port})),
            );
            replace(
                fields,
                "translated_ports",
                json!([{"start":port,"end":port}]),
            );
        }
    }
    if allow {
        operations.push(json!({"EnsureRule": {
            "rule_id": "direct",
            "source": "Any",
            "source_interfaces": [],
            "source_subnets": [],
            "destination": {"Host": "self"},
            "priority": 10,
            "requires_dnat_original_destination": false,
            "requires_conntrack": false,
            "path": "input",
            "family": "ipv4",
            "action": "Allow",
            "protocol": "Tcp",
            "ports": {"Specific": [{"start": 80, "end": 80}]},
            "host_port": null,
            "container_port": null,
            "publication": null,
            "container_targets": [],
            "host_address": null,
            "managed_resource": "manyfw-input-v4"
        }}));
    }
    serde_json::from_value(plan).unwrap()
}

/// Kept-port translations: the derived accept admits only the connections
/// whose tuple the translation changes.
#[test]
fn the_simulator_and_the_emitted_rules_agree_on_ct_status_dnat() {
    let to = |local: &str| NewConnection {
        client: ip("192.168.10.77"),
        client_port: 50000,
        local: ip(local),
        local_port: 80,
    };
    let (primary, secondary) = (to("192.168.10.1"), to("192.168.10.2"));
    // (target, to_port, connection, outcome under a deny default)
    let cases = [
        (None, None, primary, Outcome::Dropped),
        (None, None, secondary, Outcome::Unknown),
        (None, Some(3128), primary, Outcome::Unknown),
        (Some("192.168.10.1"), None, primary, Outcome::Dropped),
        (Some("192.168.10.1"), None, secondary, Outcome::Unknown),
        (Some("203.0.113.10"), None, primary, Outcome::Unknown),
        (Some("198.18.0.1"), None, primary, Outcome::Diverted),
    ];
    for (target, to_port, connection, denied) in cases {
        for (default, allow) in [
            ("Deny", false),
            ("Deny", true),
            ("Allow", false),
            ("Allow", true),
        ] {
            let name = format!(
                "{target:?} {to_port:?} {} {default} {allow}",
                connection.local
            );
            let plan = translation_of_port_80(default, allow, target, to_port);
            compare_with_listeners(&name, &plan);
            let expected = match denied {
                Outcome::Unknown | Outcome::Diverted => denied,
                _ if default == "Allow" || allow => Outcome::Accepted,
                _ => denied,
            };
            assert_eq!(
                simulate_new_connection(&plan.operations, connection, &host(), None).outcome,
                expected,
                "{name}"
            );
        }
    }
}

#[test]
fn the_simulator_agrees_with_the_emitted_rules_of_both_layouts() {
    let redirect = golden!("v2-nat-redirect-allow-default").1;
    let dnat = golden!("v2-nat-dnat-deny-default").1;
    let mut table: Vec<(&str, DiagnosticPlan)> = vec![
        ("v1 deny", planned(&policy(1, "deny"))),
        ("v1 allow", planned(&policy(1, "allow"))),
        ("v2 deny", planned(&policy(2, "deny"))),
        ("v2 allow", planned(&policy(2, "allow"))),
        (
            "redirect keeping the port",
            edited(&redirect, |fields| {
                replace(fields, "to_port", Value::Null);
                replace(fields, "translated_ports", json!([{"start":80,"end":80}]));
            }),
        ),
        (
            "dnat away",
            edited(&dnat, |fields| replace(fields, "protocol", json!("Tcp"))),
        ),
        (
            "dnat to this host",
            edited(&dnat, |fields| {
                replace(fields, "protocol", json!("Tcp"));
                replace(fields, "to_address", json!("192.168.10.1"));
                if fields.contains_key("original_ports") {
                    replace(fields, "path", json!("input"));
                }
            }),
        ),
        golden!("v2-nat-dnat-deny-default"),
        golden!("v2-nat-redirect-allow-default"),
        golden!("v2-docker-source-input-allow-default"),
        golden!("v2-docker-source-forward-deny-default"),
        golden!("v2-forward-cidr-deny-default"),
        golden!("v2-output-deny-allow-default"),
    ];
    let mut seen = BTreeSet::new();
    for (name, plan) in table.drain(..) {
        assert!(
            plan.operations
                .iter()
                .any(|operation| !matches!(operation, PlanOperation::Diagnostic { .. })),
            "{name}"
        );
        seen.extend(compare_with_listeners(name, &plan));
    }
    // Not vacuous: every verdict is exercised.
    assert_eq!(
        seen,
        BTreeSet::from([
            Outcome::Accepted,
            Outcome::Dropped,
            Outcome::Rejected,
            Outcome::Diverted,
            Outcome::Unknown,
        ])
    );
}
