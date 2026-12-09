//! What the harness producers prove live before projecting a fact: the
//! shape of the owned `inet manyfw` table, and an `nft --check` probe of the
//! exact chain and rule constructs a plan needs (which never commits).
//! Shared by `docker-forward-bundle` (#51, #65 stage 2) and
//! `output-deny-bundle` (#65 stage 3).

use std::collections::BTreeSet;
use std::process::{Command, Stdio};

/// Every object of the listing that belongs to `inet manyfw`: the table
/// itself and every object naming it as its table (chains, rules, sets,
/// maps, flowtables, elements, counters, quotas, ...). Kinds other than the
/// table, its chains, and its rules are then refused by
/// [`verify_owned_table`]; none is left out of the check.
pub fn owned_table_objects(ruleset: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({"nftables": ruleset
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.as_object().is_some_and(|fields| {
                fields.iter().any(|(kind, object)| {
                    object["family"] == "inet"
                        && (object["table"] == "manyfw"
                            || (kind == "table" && object["name"] == "manyfw"))
                })
            })
        })
        .cloned()
        .collect::<Vec<_>>()})
}

/// The chains of a verified `inet manyfw` listing: the marked table, its
/// `input` and `forward` chains at priority -300 and `output` chain at
/// -180 (#65 stage 3), all `policy accept` filter chains on their hooks,
/// and rules with ManyFW's comments. The CLI's own ownership verification
/// checks their expressions.
pub fn verify_owned_table(
    document: &serde_json::Value,
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let objects = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or("live ManyFW table JSON is malformed")?;
    let mut table_count = 0;
    let mut chain_counts = std::collections::BTreeMap::<&str, usize>::new();
    let mut rule_chains = BTreeSet::new();
    let mut chains = BTreeSet::new();
    for object in objects {
        if object.as_object().is_none_or(|fields| fields.len() != 1) {
            return Err("live ManyFW table contains an ambiguous object".into());
        }
        if let Some(table) = object.get("table") {
            table_count += 1;
            if table["family"] != "inet"
                || table["name"] != "manyfw"
                || table["comment"] != "manyfw-owner-v1"
                || !object_fields_are(table, &["family", "name", "comment", "handle"])
            {
                return Err("live ManyFW table failed ownership verification".into());
            }
        } else if let Some(chain) = object.get("chain") {
            // The nat chains (#65 stage 4) on prerouting at -110 and
            // postrouting at 90.
            let (name, hook, kind, priority) = match chain["name"].as_str() {
                Some("input") => ("input", "input", "filter", -300),
                Some("forward") => ("forward", "forward", "filter", -300),
                Some("output") => ("output", "output", "filter", -180),
                Some("dstnat") => ("dstnat", "prerouting", "nat", -110),
                Some("srcnat") => ("srcnat", "postrouting", "nat", 90),
                _ => return Err("live ManyFW table contains an unrecognized chain".into()),
            };
            *chain_counts.entry(name).or_default() += 1;
            if chain["family"] != "inet"
                || chain["table"] != "manyfw"
                || chain["hook"] != hook
                || chain["type"] != kind
                || chain["prio"].as_i64() != Some(priority)
                || chain["policy"] != "accept"
                || !object_fields_are(
                    chain,
                    &[
                        "family", "table", "name", "type", "hook", "prio", "policy", "handle",
                    ],
                )
            {
                return Err("live ManyFW chain failed ownership verification".into());
            }
            chains.insert(name.to_owned());
        } else if let Some(rule) = object.get("rule") {
            let comment = rule["comment"].as_str().unwrap_or_default();
            // Schema v2 tables (#65 stages 2 and 3) add the invalid drops,
            // the ingress exemptions, forward defaults, and the output
            // chain's accepts.
            let valid = match rule["chain"].as_str() {
                Some("input") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment.starts_with("manyfw-default-v1-")
                        || comment.starts_with("manyfw-exception-v1-")
                        || comment == "manyfw-exception-v2-invalid"
                        || comment.starts_with("manyfw-nat-accept-v1-")
                }
                Some("forward") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment.starts_with("manyfw-default-v1-")
                        || comment.starts_with("manyfw-exemption-v2-")
                        || comment == "manyfw-forward-exception-v1-established-related"
                        || comment == "manyfw-forward-exception-v2-invalid"
                        || comment.starts_with("manyfw-nat-accept-v1-")
                }
                Some("dstnat" | "srcnat") => comment.starts_with("manyfw-nat-v1-"),
                Some("output") => {
                    comment.starts_with("manyfw-rule-v1-")
                        || comment == "manyfw-output-exception-v1-established-related"
                        || comment == "manyfw-output-exception-v1-loopback"
                }
                _ => false,
            };
            if rule["family"] != "inet"
                || rule["table"] != "manyfw"
                || !valid
                || !object_fields_are(
                    rule,
                    &["family", "table", "chain", "comment", "expr", "handle"],
                )
            {
                return Err("live ManyFW rule failed ownership verification".into());
            }
            rule_chains.insert(rule["chain"].as_str().unwrap_or_default().to_owned());
        } else if let Some(set) = object.get("set") {
            // An owned `docker:` source set (#65 stage 5): its declaration
            // as Apply adds it; its elements are docker-sync's.
            let name = set["name"].as_str().unwrap_or_default();
            let family = manyfw_core::backend::docker_source_set_family(name);
            let expected_type = match family {
                Some(manyfw_core::backend::AddressFamily::Ipv4) => "ipv4_addr",
                Some(manyfw_core::backend::AddressFamily::Ipv6) => "ipv6_addr",
                None => return Err("live ManyFW table contains a set that is not ManyFW's".into()),
            };
            if set["family"] != "inet"
                || set["table"] != "manyfw"
                || set["type"] != expected_type
                // The kernel-enforced element lifetime (chains-v10, kept by v11).
                || set["flags"] != serde_json::json!(["timeout"])
                || set["timeout"]
                    != serde_json::json!(manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS)
                || !object_fields_are(
                    set,
                    &[
                        "family", "table", "name", "type", "handle", "flags", "timeout", "elem",
                    ],
                )
            {
                return Err("live ManyFW set failed ownership verification".into());
            }
        } else if object.get("metainfo").is_none() {
            return Err("live ManyFW table contains an unverified object type".into());
        }
    }
    if table_count != 1
        || chain_counts.get("input") != Some(&1)
        || chain_counts.values().any(|count| *count > 1)
        || !rule_chains.is_subset(&chains)
    {
        return Err("live ManyFW table has an unexpected owned-object shape".into());
    }
    Ok(chains)
}

fn object_fields_are(value: &serde_json::Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|field| allowed.contains(&field.as_str())))
}

/// Runs `nft --check` on the FORWARD/conntrack probe, plus the schema v2
/// constructs (`v2`) and the OUTPUT constructs (`output`, #65 stage 3), then
/// verifies the probe table was never created.
pub fn verify_nft_capabilities(v2: bool, output: bool) -> Result<(), Box<dyn std::error::Error>> {
    verify_nft_capabilities_with(v2, output, false)
}

/// [`verify_nft_capabilities`], plus the NAT constructs (#65 stage 4) with
/// `nat`.
pub fn verify_nft_capabilities_with(
    v2: bool,
    output: bool,
    nat: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    verify_nft_capabilities_for(v2, output, nat, false)
}

/// [`verify_nft_capabilities_with`], plus the `docker:` source constructs
/// (#65 stage 5) with `docker_sources`.
pub fn verify_nft_capabilities_for(
    v2: bool,
    output: bool,
    nat: bool,
    docker_sources: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let probe_table = format!("manyfw_issue51_probe_{}", std::process::id());
    let mut probe = forward_capability_probe(&probe_table);
    let commands = probe["nftables"]
        .as_array_mut()
        .ok_or("capability probe is malformed")?;
    if v2 {
        commands.extend(v2_capability_rules(&probe_table));
    }
    if output {
        commands.extend(output_capability_rules(&probe_table));
    }
    if nat {
        commands.extend(nat_capability_rules(&probe_table));
    }
    if docker_sources {
        commands.extend(docker_source_capability_rules(&probe_table));
    }
    let mut child = Command::new("nft")
        .args(["--check", "--json", "--file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    serde_json::to_writer(
        child
            .stdin
            .as_mut()
            .ok_or("nft capability probe stdin unavailable")?,
        &probe,
    )?;
    drop(child.stdin.take());
    let output_status = child.wait_with_output()?;
    if !output_status.status.success() {
        return Err(format!(
            "live nftables capability probe failed: {}",
            String::from_utf8_lossy(&output_status.stderr).trim()
        )
        .into());
    }
    let ruleset_output = Command::new("nft")
        .args(["--json", "list", "ruleset"])
        .output()?;
    if !ruleset_output.status.success() {
        return Err("nftables ruleset could not be verified after the check-only probe".into());
    }
    let ruleset: serde_json::Value = serde_json::from_slice(&ruleset_output.stdout)?;
    let probe_was_applied = ruleset
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("table"))
        .any(|table| table.get("name").and_then(serde_json::Value::as_str) == Some(&probe_table));
    if probe_was_applied {
        return Err("nft check-only capability probe unexpectedly changed the ruleset".into());
    }
    Ok(())
}

/// The FORWARD/conntrack constructs (#51): a forward chain at -300 with
/// connection state and publication drops of both families and protocols.
pub fn forward_capability_probe(probe_table: &str) -> serde_json::Value {
    serde_json::json!({
        "nftables": [
            {"add": {"table": {
                "family": "inet", "name": probe_table
            }}},
            {"add": {"chain": {
                "family": "inet", "table": probe_table,
                "name": "forward", "type": "filter",
                "hook": "forward", "prio": -300, "policy": "accept"
            }}},
            {"add": {"rule": {
                "family": "inet", "table": probe_table,
                "chain": "forward",
                "expr": [
                    {"match": {
                        "op": "in",
                        "left": {"ct": {"key": "state"}},
                        "right": ["established", "related"]
                    }},
                    {"accept": null}
                ]
            }}},
            {"add": {"rule": {
                "family": "inet", "table": probe_table,
                "chain": "forward",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                        "right": "198.18.51.1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                        "right": "192.0.2.1"
                    }},
                    {"match": {
                        "op": "in",
                        "left": {"ct": {"key": "status"}},
                        "right": "dnat"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"dir": "original", "key": "proto-dst"}},
                        "right": 18080
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": 8080
                    }},
                    {"drop": null}
                ]
            }}},
            {"add": {"rule": {
                "family": "inet", "table": probe_table,
                "chain": "forward",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip6", "field": "saddr"}},
                        "right": "2001:db8:51::1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip6", "field": "daddr"}},
                        "right": "2001:db8::1"
                    }},
                    {"match": {
                        "op": "in",
                        "left": {"ct": {"key": "status"}},
                        "right": "dnat"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"dir": "original", "key": "proto-dst"}},
                        "right": 18080
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"dir": "original", "key": "ip6 daddr"}},
                        "right": "2001:db8::80"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": 8080
                    }},
                    {"drop": null}
                ]
            }}},
            {"add": {"rule": {
                "family": "inet", "table": probe_table,
                "chain": "forward",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                        "right": "192.0.2.1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"key": "status"}},
                        "right": "dnat"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"dir": "original", "key": "proto-dst"}},
                        "right": 18080
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "udp", "field": "dport"}},
                        "right": 8080
                    }},
                    {"drop": null}
                ]
            }}},
            {"add": {"rule": {
                "family": "inet", "table": probe_table,
                "chain": "forward",
                "expr": [
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip6", "field": "daddr"}},
                        "right": "2001:db8::1"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"key": "status"}},
                        "right": "dnat"
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"ct": {"dir": "original", "key": "proto-dst"}},
                        "right": 18080
                    }},
                    {"match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "udp", "field": "dport"}},
                        "right": 8080
                    }},
                    {"drop": null}
                ]
            }}}
        ]
    })
}

/// The schema v2 constructs (#65 stage 2): the invalid drop, a FORWARD
/// accept naming an output interface, the ingress exemption, and a
/// family-scoped forward default.
pub fn v2_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let rule = |expr: serde_json::Value| {
        serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": "forward", "expr": expr
        }}})
    };
    vec![
        rule(serde_json::json!([
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}},
            {"drop": null}
        ])),
        // The v2 allow to a published service, as Apply writes it: the
        // translated container address and port, its bridge, the original
        // publication port.
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "198.18.51.2"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "172.31.66.10"}},
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "docker0"}},
            {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}},
            {"match": {"op": "==", "left": {"ct": {"dir": "original", "key": "proto-dst"}}, "right": 18080}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 8080}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}},
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": {"set": ["docker0", "lo"]}}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
            {"drop": null}
        ])),
    ]
}

/// The OUTPUT constructs (#65 stage 3), as Apply writes them: the output
/// chain at -180, its connection state and loopback accepts, and a
/// destination-network deny of a port set.
pub fn output_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let rule = |expr: serde_json::Value| {
        serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": "output", "expr": expr
        }}})
    };
    vec![
        serde_json::json!({"add": {"chain": {
            "family": "inet", "table": probe_table,
            "name": "output", "type": "filter",
            "hook": "output", "prio": -180, "policy": "accept"
        }}}),
        rule(serde_json::json!([
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "198.18.51.2"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [53, 18090]}}},
            {"drop": null}
        ])),
    ]
}

/// The NAT constructs (#65 stage 4), as Apply writes them: the dstnat chain
/// on prerouting at -110 with a dnat (keeping the port), a redirect to a
/// port, and a dnat of `fib daddr type local`; the srcnat chain on
/// postrouting at 90 with a masquerade and an snat; and a derived accept
/// (`ct status dnat`, the original destination and port, the translated
/// destination and port) in the forward chain.
pub fn nat_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let rule = |chain: &str, expr: serde_json::Value| {
        serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": chain, "expr": expr
        }}})
    };
    let chain = |name: &str, hook: &str, prio: i32| {
        serde_json::json!({"add": {"chain": {
            "family": "inet", "table": probe_table,
            "name": name, "type": "nat",
            "hook": hook, "prio": prio, "policy": "accept"
        }}})
    };
    vec![
        chain("dstnat", "prerouting", -110),
        chain("srcnat", "postrouting", 90),
        rule(
            "dstnat",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "198.18.51.1"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 27015}},
                {"dnat": {"family": "ip", "addr": "198.18.52.2"}}
            ]),
        ),
        rule(
            "dstnat",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                {"match": {"op": "==", "left": {"fib": {"result": "type", "flags": ["daddr"]}}, "right": "local"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18080}},
                {"redirect": {"port": 18081}}
            ]),
        ),
        rule(
            "dstnat",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18082}},
                {"dnat": {"family": "ip", "addr": "198.18.52.2", "port": 8080}}
            ]),
        ),
        rule(
            "srcnat",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "198.18.52.0", "len": 24}}}},
                {"masquerade": null}
            ]),
        ),
        rule(
            "srcnat",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "198.18.53.0", "len": 24}}}},
                {"snat": {"family": "ip", "addr": "198.18.51.1"}}
            ]),
        ),
        rule(
            "forward",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                {"match": {"op": "==", "left": {"ct": {"dir": "original", "key": "ip daddr"}}, "right": "198.18.51.1"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "198.18.52.2"}},
                {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}},
                {"match": {"op": "==", "left": {"ct": {"dir": "original", "key": "proto-dst"}}, "right": 27015}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 27015}},
                {"accept": null}
            ]),
        ),
    ]
}

/// The `docker:` source constructs (#65 stage 5, chains-v11), as Apply and
/// docker-sync write them: a PAIR of `ipv4_addr` sets and a pair of
/// `ipv6_addr` sets (`_a`/`_b`), a forward accept of the planned subnet
/// narrowed by each set of the pair (the accept emitted twice, identical but
/// for the set) and matched by the bridge, and docker-sync's only writes:
/// timed `create element`s (an add with NLM_F_EXCL, so an element that exists
/// is never updated), one per set of a pair. Never an `add` of an element, a
/// delete or a flush. The
/// sets carry `flags timeout` with the fixed element timeout, as Apply
/// declares them.
pub fn docker_source_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let set = |name: &str, kind: &str| {
        serde_json::json!({"add": {"set": {
            "family": "inet", "table": probe_table, "name": name, "type": kind,
            "flags": ["timeout"], "timeout": 30
        }}})
    };
    let v4 = [
        "docker_src_0123456789abcdef_v4_a",
        "docker_src_0123456789abcdef_v4_b",
    ];
    let v6 = [
        "docker_src_0123456789abcdef_v6_a",
        "docker_src_0123456789abcdef_v6_b",
    ];
    let mut commands = Vec::new();
    for name in v4 {
        commands.push(set(name, "ipv4_addr"));
    }
    for name in v6 {
        commands.push(set(name, "ipv6_addr"));
    }
    for name in v4 {
        commands.push(serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": "forward",
            "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "172.30.65.0", "len": 24}}}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": format!("@{name}")}},
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "mfw-src0"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "198.18.54.2"}},
                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": {"set": ["docker0", "mfw-src0"]}}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18102}},
                {"accept": null}
            ]
        }}}));
    }
    for name in v6 {
        commands.push(serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": "forward",
            "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": {"prefix": {"addr": "fd65::", "len": 64}}}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": format!("@{name}")}},
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "mfw-src0"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 18102}},
                {"accept": null}
            ]
        }}}));
    }
    for (name, address) in [
        (v4[0], "172.30.65.2"),
        (v4[1], "172.30.65.2"),
        (v6[0], "fd65::2"),
        (v6[1], "fd65::2"),
    ] {
        commands.push(serde_json::json!({"create": {"element": {
            "family": "inet", "table": probe_table, "name": name,
            "elem": [{"elem": {"val": address, "timeout": 30}}]
        }}}));
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::{
        docker_source_capability_rules, forward_capability_probe, nat_capability_rules,
        output_capability_rules, owned_table_objects, v2_capability_rules, verify_owned_table,
    };

    /// #65 stage-2 third audit: an object of `inet manyfw` other than its
    /// table, chains, and rules (a named set here) is passed to the owned
    /// table check and refused, before any ownership is projected.
    #[test]
    fn an_unexpected_owned_object_is_refused() {
        let listing = |extra: Vec<serde_json::Value>| {
            let mut entries = vec![
                serde_json::json!({"metainfo":{"version":"1.0.9"}}),
                serde_json::json!({"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}}),
                serde_json::json!({"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}}),
                serde_json::json!({"rule":{"family":"inet","table":"manyfw","chain":"input","handle":2,"comment":"manyfw-default-v1-x","expr":[{"drop":null}]}}),
                // Another table's set of the same name is not ManyFW's.
                serde_json::json!({"set":{"family":"inet","table":"other","name":"allowed","type":"ipv4_addr","handle":3}}),
            ];
            entries.extend(extra);
            serde_json::json!({ "nftables": entries })
        };
        let owned = owned_table_objects(&listing(Vec::new()));
        assert_eq!(owned["nftables"].as_array().unwrap().len(), 3);
        assert!(verify_owned_table(&owned).is_ok());
        for (kind, object) in [
            (
                "set",
                serde_json::json!({"family":"inet","table":"manyfw","name":"allowed","type":"ipv4_addr","handle":9}),
            ),
            (
                "map",
                serde_json::json!({"family":"inet","table":"manyfw","name":"jumps","type":"ifname","map":"verdict","handle":9}),
            ),
            (
                "flowtable",
                serde_json::json!({"family":"inet","table":"manyfw","name":"ft","hook":"ingress","prio":0,"dev":["eth0"],"handle":9}),
            ),
            (
                "element",
                serde_json::json!({"family":"inet","table":"manyfw","name":"allowed","elem":["10.0.0.1"]}),
            ),
        ] {
            let owned = owned_table_objects(&listing(vec![serde_json::json!({ kind: object })]));
            assert_eq!(owned["nftables"].as_array().unwrap().len(), 4, "{kind}");
            let error = verify_owned_table(&owned).unwrap_err();
            // Only ManyFW's own `docker:` source sets (#65 stage 5) are a
            // set it owns; any other set is refused by name.
            let expected = if kind == "set" {
                "a set that is not ManyFW's"
            } else {
                "unverified object type"
            };
            assert!(error.to_string().contains(expected), "{kind}: {error}");
        }
        // An owned `docker:` source set (#65 stage 5), its elements
        // included, is verified as Apply declares it; any other shape of it
        // is refused.
        let source_set = |fields: serde_json::Value| {
            let mut set = serde_json::json!({"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4_a","type":"ipv4_addr","handle":9,
                "flags":["timeout"],"timeout":30,
                "elem":[{"elem":{"val":"172.30.65.10","timeout":30,"expires":12}}]});
            for (key, value) in fields.as_object().unwrap() {
                set[key] = value.clone();
            }
            owned_table_objects(&listing(vec![serde_json::json!({ "set": set })]))
        };
        assert!(verify_owned_table(&source_set(serde_json::json!({}))).is_ok());
        // Without the timeout flag or value (a chains-v9 declaration).
        for removed in ["flags", "timeout"] {
            let mut set = serde_json::json!({"family":"inet","table":"manyfw",
                "name":"docker_src_0123456789abcdef_v4_a","type":"ipv4_addr","handle":9,
                "flags":["timeout"],"timeout":30});
            set.as_object_mut().unwrap().remove(removed);
            assert!(
                verify_owned_table(&owned_table_objects(&listing(vec![
                    serde_json::json!({ "set": set })
                ])))
                .is_err(),
                "{removed}"
            );
        }
        for bad in [
            serde_json::json!({"type":"ipv6_addr"}),
            serde_json::json!({"flags":["interval"]}),
            serde_json::json!({"flags":["timeout","interval"]}),
            serde_json::json!({"timeout":86400}),
            serde_json::json!({"size":65535}),
            serde_json::json!({"name":"docker_src_0123456789abcdef_v5_a"}),
            // A bare pair base is no set that exists, and a third slot is not a slot.
            serde_json::json!({"name":"docker_src_0123456789abcdef_v4"}),
            serde_json::json!({"name":"docker_src_0123456789abcdef_v4_c"}),
        ] {
            assert!(
                verify_owned_table(&source_set(bad.clone())).is_err(),
                "{bad}"
            );
        }
    }

    /// #65 stage 3: the output chain is verified at -180 only, with its own
    /// rules, and is reported among the owned chains.
    #[test]
    fn the_output_chain_is_verified_at_its_own_priority() {
        let listing = |priority: i64, comment: &str| {
            serde_json::json!({"nftables": [
                {"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}},
                {"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}},
                {"chain":{"family":"inet","table":"manyfw","name":"output","handle":2,"type":"filter","hook":"output","prio":priority,"policy":"accept"}},
                {"rule":{"family":"inet","table":"manyfw","chain":"output","handle":3,"comment":comment,"expr":[{"accept":null}]}}
            ]})
        };
        let chains =
            verify_owned_table(&listing(-180, "manyfw-output-exception-v1-loopback")).unwrap();
        assert!(chains.contains("output") && chains.contains("input"));
        assert!(verify_owned_table(&listing(-300, "manyfw-output-exception-v1-loopback")).is_err());
        assert!(verify_owned_table(&listing(-180, "manyfw-exemption-v2-x")).is_err());
    }

    #[test]
    fn nft_probes_cover_the_constructs_each_stage_writes() {
        let serialized =
            serde_json::to_string(&v2_capability_rules("manyfw_issue65_test_probe")).unwrap();
        for construct in [
            r#""right":"invalid""#,
            r#""key":"oifname""#,
            r#""accept":null"#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        let probe = forward_capability_probe("manyfw_issue51_test_probe");
        let serialized = serde_json::to_string(&probe).unwrap();
        assert!(serialized.contains(r#""key":"ip6 daddr""#));
        assert!(serialized.contains(r#""protocol":"udp""#));
        assert!(serialized.contains(r#""field":"dport""#));
        assert!(serialized.contains(r#""key":"proto-dst""#));
        let serialized =
            serde_json::to_string(&output_capability_rules("manyfw_issue65_test_probe")).unwrap();
        for construct in [
            r#""hook":"output""#,
            r#""prio":-180"#,
            r#""right":"lo""#,
            r#""established","related""#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        let serialized =
            serde_json::to_string(&nat_capability_rules("manyfw_issue65_test_probe")).unwrap();
        for construct in [
            r#""hook":"prerouting""#,
            r#""prio":-110"#,
            r#""hook":"postrouting""#,
            r#""prio":90"#,
            r#""dnat":{"addr":"198.18.52.2","family":"ip"}"#,
            r#""redirect":{"port":18081}"#,
            r#""masquerade":null"#,
            r#""snat":{"addr":"198.18.51.1","family":"ip"}"#,
            r#""fib":{"flags":["daddr"],"result":"type"}"#,
            r#""right":"dnat""#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        // #65 stage 5: both set types, the set-narrowed accept, and
        // docker-sync's timed element creates, one per set of a pair; never an add of an element, a delete, or a flush.
        let serialized =
            serde_json::to_string(&docker_source_capability_rules("manyfw_issue65_test_probe"))
                .unwrap();
        for construct in [
            r#""type":"ipv4_addr""#,
            r#""type":"ipv6_addr""#,
            r#""right":"@docker_src_0123456789abcdef_v4_a""#,
            r#""right":"@docker_src_0123456789abcdef_v4_b""#,
            r#""right":"@docker_src_0123456789abcdef_v6_a""#,
            r#""right":"@docker_src_0123456789abcdef_v6_b""#,
            r#""right":"mfw-src0""#,
            r#""op":"!=","right":{"set":["docker0","mfw-src0"]}"#,
            r#"{"create":{"element""#,
            // The owned sets' kernel-enforced element lifetime.
            r#""flags":["timeout"]"#,
            r#""timeout":30,"type":"ipv4_addr""#,
            r#""elem":[{"elem":{"timeout":30,"val":"172.30.65.2"}}]"#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        // docker-sync never deletes: no delete, no flush.
        assert!(!serialized.contains("flush"));
        assert!(!serialized.contains("delete"));
        // An element is created, never added (an add of an existing element
        // updates its expiry from Linux 6.12).
        assert!(!serialized.contains(r#"{"add":{"element""#));
    }

    /// #65 stage 4: the nat chains are verified at their own hooks and
    /// priorities, with their own rules only.
    #[test]
    fn the_nat_chains_are_verified_at_their_hooks_and_priorities() {
        let listing = |name: &str, hook: &str, priority: i64, comment: &str| {
            serde_json::json!({"nftables": [
                {"table":{"family":"inet","name":"manyfw","handle":7,"comment":"manyfw-owner-v1"}},
                {"chain":{"family":"inet","table":"manyfw","name":"input","handle":1,"type":"filter","hook":"input","prio":-300,"policy":"accept"}},
                {"chain":{"family":"inet","table":"manyfw","name":name,"handle":2,"type":"nat","hook":hook,"prio":priority,"policy":"accept"}},
                {"rule":{"family":"inet","table":"manyfw","chain":name,"handle":3,"comment":comment,"expr":[{"masquerade":null}]}}
            ]})
        };
        let chains =
            verify_owned_table(&listing("srcnat", "postrouting", 90, "manyfw-nat-v1-x")).unwrap();
        assert!(chains.contains("srcnat"));
        verify_owned_table(&listing("dstnat", "prerouting", -110, "manyfw-nat-v1-x")).unwrap();
        assert!(
            verify_owned_table(&listing("dstnat", "prerouting", -100, "manyfw-nat-v1-x")).is_err()
        );
        assert!(
            verify_owned_table(&listing("dstnat", "postrouting", -110, "manyfw-nat-v1-x")).is_err()
        );
        assert!(
            verify_owned_table(&listing("srcnat", "postrouting", 90, "manyfw-rule-v1-x")).is_err()
        );
    }
}
