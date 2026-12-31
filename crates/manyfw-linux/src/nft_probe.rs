//! Check-only probe of the exact nftables constructs ManyFW's chains and
//! rules need (#65 stage 6, ADR-0007 3.1): the capability evidence a planner
//! input rests on instead of a declared capability.
//!
//! Every probe is one `nft --check --json --file -` invocation with a fixed
//! argument vector: `nft` parses and evaluates the batch against the running
//! kernel and never commits it. The batch names one throwaway table,
//! `inet manyfw_probe_<digits>`, holds only `add` and `create` commands, and
//! after probing a listing proves that no such table exists. The adapter
//! never runs any other `nft` command here, and `nft --check` of a ManyFW
//! table is never a probe.
//!
//! The runner is injectable so tests assert the exact argument vector and
//! never run `nft`.

use std::io::Write;
use std::process::{Command, Stdio};

/// The name every probe table starts with, followed by digits only.
pub const PROBE_TABLE_PREFIX: &str = "manyfw_probe_";
/// The one argument vector of a probe: parse and evaluate, never commit.
pub const CHECK_ARGV: [&str; 4] = ["--check", "--json", "--file", "-"];
/// The one read after a probe: the whole ruleset, to prove no probe table
/// remains.
pub const LIST_ARGV: [&str; 3] = ["--json", "list", "ruleset"];

/// The probe table of this process: `manyfw_probe_<pid>`.
pub fn probe_table_name() -> String {
    format!("{PROBE_TABLE_PREFIX}{}", std::process::id())
}

/// Whether `name` is a probe table name: the prefix and at least one digit,
/// nothing else.
pub fn is_probe_table_name(name: &str) -> bool {
    name.strip_prefix(PROBE_TABLE_PREFIX).is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The constructs a probe covers. The forward chain and its conntrack and
/// publication rules (#51) are always probed: every other construct names a
/// rule of that chain or a chain of its own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeScope {
    /// ManyFW's input chain at -300 and its INPUT rules (#65 stage 6).
    pub input: bool,
    /// The schema v2 forward constructs (#65 stage 2).
    pub v2: bool,
    /// The output chain at -180 and its rules (#65 stage 3).
    pub output: bool,
    /// The dstnat and srcnat chains and their translations (#65 stage 4).
    pub nat: bool,
    /// The `docker:` source sets, their set-narrowed rules and element
    /// creates (#65 stage 5).
    pub docker_sources: bool,
    /// The `host:published` and `docker:*` INPUT accepts.
    pub published: bool,
}

/// The result of one `nft` invocation.
#[derive(Debug, Clone)]
pub struct NftOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Runs `nft` with `args` and `stdin`. Production runs the real binary;
/// tests record the arguments.
pub trait NftRunner {
    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<NftOutput, String>;
}

/// The real `nft` binary.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessNftRunner;

impl NftRunner for ProcessNftRunner {
    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<NftOutput, String> {
        let mut child = Command::new("nft")
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("cannot run nft: {error}"))?;
        if let Some(bytes) = stdin {
            child
                .stdin
                .as_mut()
                .ok_or("nft stdin unavailable")?
                .write_all(bytes)
                .map_err(|error| format!("cannot write the probe to nft: {error}"))?;
        }
        drop(child.stdin.take());
        let output = child
            .wait_with_output()
            .map_err(|error| format!("cannot wait for nft: {error}"))?;
        Ok(NftOutput {
            success: output.status.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

/// Why a probe failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeError(pub String);

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ProbeError {}

/// The probe batch of `scope` for `probe_table`.
pub fn probe_batch(probe_table: &str, scope: ProbeScope) -> serde_json::Value {
    let mut probe = forward_capability_probe(probe_table);
    let commands = probe["nftables"]
        .as_array_mut()
        .expect("the forward probe is a command list");
    if scope.input {
        commands.extend(input_capability_rules(probe_table));
    }
    if scope.v2 {
        commands.extend(v2_capability_rules(probe_table));
    }
    if scope.output {
        commands.extend(output_capability_rules(probe_table));
    }
    if scope.nat {
        commands.extend(nat_capability_rules(probe_table));
    }
    if scope.docker_sources {
        commands.extend(docker_source_capability_rules(probe_table));
    }
    if scope.published {
        commands.extend(published_capability_rules(probe_table));
    }
    probe
}

/// A probe batch may only create things in its own throwaway table: every
/// command an `add` or `create`, of an object of `inet probe_table`, and
/// never a flush, delete, insert, replace, or rename. Checked before every
/// `nft --check`, so a probe is incapable of naming anything else even
/// though `--check` never commits.
pub fn check_probe_batch(batch: &serde_json::Value, probe_table: &str) -> Result<(), ProbeError> {
    let refuse = |detail: &str| ProbeError(format!("the capability probe is malformed: {detail}"));
    if !is_probe_table_name(probe_table) {
        return Err(refuse("its table is not a manyfw_probe_<digits> table"));
    }
    let commands = batch
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| refuse("it has no command list"))?;
    if commands.is_empty() {
        return Err(refuse("it has no command"));
    }
    let mut table_creates = 0;
    for (index, command) in commands.iter().enumerate() {
        let object = command
            .as_object()
            .filter(|object| object.len() == 1)
            .ok_or_else(|| refuse("a command is not a single-key object"))?;
        let (operation, body) = object.iter().next().expect("one entry");
        if !matches!(operation.as_str(), "add" | "create") {
            return Err(refuse(&format!("it holds a {operation} command")));
        }
        let (entity, details) = body
            .as_object()
            .filter(|body| body.len() == 1)
            .and_then(|body| body.iter().next())
            .ok_or_else(|| refuse("a command names no single object"))?;
        // The probe table is created exclusively (`create table`, first: it
        // fails when the name exists) and never added; elements are created.
        if entity == "table" {
            if operation != "create" || index != 0 {
                return Err(refuse(
                    "its table must be created exclusively, as the first command, and never added",
                ));
            }
            table_creates += 1;
        } else if (entity == "element") != (operation == "create") {
            return Err(refuse(&format!(
                "a {operation} command of a {entity} (elements are created, everything else added)"
            )));
        }
        let own_table = if entity == "table" {
            details["name"] == probe_table
        } else {
            details["table"] == probe_table
        };
        if details["family"] != "inet" || !own_table {
            return Err(refuse("a command names an object outside its own table"));
        }
    }
    if table_creates != 1 {
        return Err(refuse("it must create its table exactly once"));
    }
    Ok(())
}

/// Probes `scope` with the real `nft` and this process' probe table.
pub fn verify_capabilities(scope: ProbeScope) -> Result<(), ProbeError> {
    verify_capabilities_with(&ProcessNftRunner, &probe_table_name(), scope)
}

/// Whether `listing` holds the `inet` table `probe_table` (the family is
/// compared too: a table of that name in another family is not ours).
fn listing_has_probe_table(listing: &NftOutput, probe_table: &str) -> Result<bool, ProbeError> {
    let unverifiable =
        || ProbeError("nftables ruleset could not be verified around the check-only probe".into());
    if !listing.success {
        return Err(unverifiable());
    }
    let entries = serde_json::from_slice::<serde_json::Value>(&listing.stdout)
        .ok()
        .and_then(|ruleset| ruleset.get("nftables").cloned())
        .and_then(|entries| entries.as_array().cloned())
        .ok_or_else(unverifiable)?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.get("table"))
        .any(|table| table["family"] == "inet" && table["name"] == probe_table))
}

/// Runs `nft --check` on the probe of `scope`, bracketed by two listings of
/// the ruleset. The probe creates its throwaway table exclusively, and:
///
/// - a table of that name and family already in the first listing is a
///   NAME COLLISION: refused before the check, and never cleaned up (it is
///   not ours, so it is never deleted or flushed);
/// - the table in the second listing, absent from the first, is a MUTATION
///   by a check that must never commit: an error whatever the check said;
/// - an unreadable listing, or a rejected check, is an error.
pub fn verify_capabilities_with(
    runner: &dyn NftRunner,
    probe_table: &str,
    scope: ProbeScope,
) -> Result<(), ProbeError> {
    let probe = probe_batch(probe_table, scope);
    check_probe_batch(&probe, probe_table)?;
    let bytes = serde_json::to_vec(&probe)
        .map_err(|error| ProbeError(format!("cannot encode the capability probe: {error}")))?;
    let unverifiable =
        || ProbeError("nftables ruleset could not be verified around the check-only probe".into());
    let before = runner
        .run(&LIST_ARGV, None)
        .map_err(|_| unverifiable())
        .and_then(|listing| listing_has_probe_table(&listing, probe_table))?;
    if before {
        return Err(ProbeError(format!(
            "an nftables table named {probe_table} already exists in the inet family: the capability probe will not reuse or remove a table it did not create"
        )));
    }
    let checked = runner.run(&CHECK_ARGV, Some(&bytes));
    let after = runner
        .run(&LIST_ARGV, None)
        .map_err(|_| unverifiable())
        .and_then(|listing| listing_has_probe_table(&listing, probe_table));
    if after == Ok(true) {
        return Err(ProbeError(
            "nft check-only capability probe unexpectedly changed the ruleset".into(),
        ));
    }
    let checked = checked.map_err(ProbeError)?;
    if !checked.success {
        return Err(ProbeError(format!(
            "live nftables capability probe failed: {}",
            String::from_utf8_lossy(&checked.stderr).trim()
        )));
    }
    after.map(|_| ()).map_err(|_| {
        ProbeError("nftables ruleset could not be verified after the check-only probe".into())
    })
}

/// ManyFW's input chain at -300 and the INPUT rules it writes: the
/// connection state accepts and the invalid drop, the loopback and ICMPv6
/// control exceptions, a rule matching source and destination addresses, an
/// interface and a port set (a range among them) for each family, an
/// ICMP rule, a reject, and the family-scoped default.
pub fn input_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let rule = |expr: serde_json::Value| {
        serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": "input", "expr": expr
        }}})
    };
    vec![
        serde_json::json!({"add": {"chain": {
            "family": "inet", "table": probe_table,
            "name": "input", "type": "filter",
            "hook": "input", "prio": -300, "policy": "accept"
        }}}),
        rule(serde_json::json!([
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}},
            {"drop": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "ipv6-icmp"}},
            {"match": {"op": "in", "left": {"payload": {"protocol": "icmpv6", "field": "type"}}, "right": {"set": [
                "nd-neighbor-solicit", "nd-neighbor-advert", "nd-router-solicit", "nd-router-advert"
            ]}}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "198.18.55.0", "len": 24}}}},
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "198.18.55.2"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, {"range": [8000, 8010]}]}}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": {"prefix": {"addr": "2001:db8:55::", "len": 64}}}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "daddr"}}, "right": "2001:db8:55::2"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 53}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "icmp"}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
            {"reject": {"type": "icmp", "expr": "port-unreachable"}}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
            {"drop": null}
        ])),
    ]
}

/// The FORWARD/conntrack constructs (#51): a forward chain at -300 with
/// connection state and publication drops of both families and protocols.
pub fn forward_capability_probe(probe_table: &str) -> serde_json::Value {
    serde_json::json!({
        "nftables": [
            // Exclusive: `create` fails when a table of that name exists, so
            // a probe never silently reuses (or checks against) one.
            {"create": {"table": {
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
        // A Docker bridge name pattern of the v2 ingress exemption.
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "br-0*"}},
            {"match": {"op": "==", "left": {"meta": {"key": "iifkind"}}, "right": "bridge"}},
            {"accept": null}
        ])),
        rule(serde_json::json!([
            {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
            {"drop": null}
        ])),
    ]
}

/// The `host:published` and `docker:*` accepts, as Apply writes them: the
/// local-destination route type and the loopback exclusions on INPUT and by
/// the original destination on FORWARD, and the CGNAT source exclusion
/// beside a bridge pattern.
pub fn published_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
    let rule = |chain: &str, expr: serde_json::Value| {
        serde_json::json!({"add": {"rule": {
            "family": "inet", "table": probe_table, "chain": chain, "expr": expr
        }}})
    };
    vec![
        rule(
            "input",
            serde_json::json!([
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                {"match": {"op": "==", "left": {"fib": {"result": "type", "flags": ["daddr"]}}, "right": "local"}},
                {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": "127.0.0.0", "len": 8}}}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [8201, {"range": [9000, 9010]}]}}},
                {"accept": null}
            ]),
        ),
        rule(
            "input",
            serde_json::json!([
                {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "100.64.0.0", "len": 10}}}},
                {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "br-0*"}},
                {"match": {"op": "==", "left": {"meta": {"key": "iifkind"}}, "right": "bridge"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                {"accept": null}
            ]),
        ),
        rule(
            "forward",
            serde_json::json!([
                {"match": {"op": "!=", "left": {"ct": {"dir": "original", "key": "ip daddr"}}, "right": {"prefix": {"addr": "127.0.0.0", "len": 8}}}},
                {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}},
                {"match": {"op": "==", "left": {"ct": {"dir": "original", "key": "proto-dst"}}, "right": {"set": [8201, {"range": [9000, 9010]}]}}},
                {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
                {"accept": null}
            ]),
        ),
        rule(
            "forward",
            serde_json::json!([
                {"match": {"op": "!=", "left": {"ct": {"dir": "original", "key": "ip6 daddr"}}, "right": "::1"}},
                {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}},
                {"accept": null}
            ]),
        ),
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
    use super::*;
    use std::cell::RefCell;

    /// One recorded invocation: the arguments and the stdin it was given.
    type Call = (Vec<String>, Option<Vec<u8>>);

    /// An `nft` that only records its invocations and answers from a script.
    struct Recorder {
        calls: RefCell<Vec<Call>>,
        check: Result<NftOutput, String>,
        /// The answers to the listings, in order (the last repeats).
        lists: Vec<Result<NftOutput, String>>,
        listed: RefCell<usize>,
    }

    fn output(success: bool, stdout: &[u8], stderr: &[u8]) -> NftOutput {
        NftOutput {
            success,
            stdout: stdout.to_vec(),
            stderr: stderr.to_vec(),
        }
    }

    fn recorder(check: Result<NftOutput, String>, list: Result<NftOutput, String>) -> Recorder {
        sequenced(check, vec![list])
    }

    fn sequenced(
        check: Result<NftOutput, String>,
        lists: Vec<Result<NftOutput, String>>,
    ) -> Recorder {
        Recorder {
            calls: RefCell::new(Vec::new()),
            check,
            lists,
            listed: RefCell::new(0),
        }
    }

    impl NftRunner for Recorder {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<NftOutput, String> {
            self.calls.borrow_mut().push((
                args.iter().map(|arg| (*arg).to_owned()).collect(),
                stdin.map(<[u8]>::to_vec),
            ));
            if args == CHECK_ARGV {
                self.check.clone()
            } else if args == LIST_ARGV {
                let mut listed = self.listed.borrow_mut();
                let answer = self.lists[(*listed).min(self.lists.len() - 1)].clone();
                *listed += 1;
                answer
            } else {
                panic!("the probe ran nft with {args:?}")
            }
        }
    }

    const EMPTY: &[u8] = br#"{"nftables":[{"metainfo":{"version":"1.0.9"}}]}"#;

    fn everything() -> ProbeScope {
        ProbeScope {
            input: true,
            v2: true,
            output: true,
            nat: true,
            docker_sources: true,
            published: true,
        }
    }

    #[test]
    fn a_probe_runs_only_nft_check_and_a_listing_and_never_commits() {
        for scope in [ProbeScope::default(), everything()] {
            let runner = recorder(Ok(output(true, b"", b"")), Ok(output(true, EMPTY, b"")));
            verify_capabilities_with(&runner, "manyfw_probe_4242", scope).unwrap();
            let calls = runner.calls.borrow();
            let argv = calls
                .iter()
                .map(|(args, _)| args.iter().map(String::as_str).collect::<Vec<_>>())
                .collect::<Vec<_>>();
            // Exactly the check (a batch on stdin, never a file name or a
            // bare commit), bracketed by the two listings that prove the
            // name was free before and the table never created after.
            assert_eq!(
                argv,
                vec![
                    vec!["--json", "list", "ruleset"],
                    vec!["--check", "--json", "--file", "-"],
                    vec!["--json", "list", "ruleset"]
                ]
            );
            assert!(calls[0].1.is_none() && calls[1].1.is_some() && calls[2].1.is_none());
            // The batch on stdin is the probe, nothing else.
            let sent: serde_json::Value =
                serde_json::from_slice(calls[1].1.as_ref().unwrap()).unwrap();
            assert_eq!(sent, probe_batch("manyfw_probe_4242", scope));
        }
    }

    /// The complete probe batch, as the KVM batch validator must accept it
    /// (`validate-production-nft-batches.py` reads this same file in its unit
    /// tests): one JSON line, tagged `CHECK-ONLY` by the test shim. Rerun with
    /// `UPDATE_GOLDENS=1` after changing a probe, and review the diff.
    #[test]
    fn the_complete_probe_batch_matches_the_golden_the_validator_accepts() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/nft-probe/all-scopes.json");
        let actual = format!(
            "{}\n",
            serde_json::to_string(&probe_batch("manyfw_probe_1234", everything())).unwrap()
        );
        if std::env::var_os("UPDATE_GOLDENS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &actual).unwrap();
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!(
                "read golden {}: {error}; create it with UPDATE_GOLDENS=1",
                path.display()
            )
        });
        assert_eq!(
            actual, expected,
            "the probe changed; rerun with UPDATE_GOLDENS=1 and review"
        );
    }

    #[test]
    fn every_probe_batch_creates_only_inside_its_own_probe_table() {
        for scope in [ProbeScope::default(), everything()] {
            let batch = probe_batch("manyfw_probe_7", scope);
            check_probe_batch(&batch, "manyfw_probe_7").unwrap();
            let text = batch.to_string();
            for forbidden in [
                "\"delete\"",
                "\"flush\"",
                "\"insert\"",
                "\"replace\"",
                "\"rename\"",
            ] {
                assert!(!text.contains(forbidden), "{forbidden}");
            }
            // Never ManyFW's own table.
            assert!(!text.contains("\"table\":\"manyfw\""));
            assert!(!text.contains("\"name\":\"manyfw\""));
        }
        // The checker refuses every way a batch could reach another object.
        let table = "manyfw_probe_7";
        let with = |command: serde_json::Value| {
            let mut batch = probe_batch(table, ProbeScope::default());
            batch["nftables"].as_array_mut().unwrap().push(command);
            batch
        };
        for (label, command) in [
            (
                "a flush",
                serde_json::json!({"flush": {"table": {"family": "inet", "name": table}}}),
            ),
            (
                "a delete",
                serde_json::json!({"delete": {"table": {"family": "inet", "name": table}}}),
            ),
            (
                "ManyFW's table",
                serde_json::json!({"add": {"table": {"family": "inet", "name": "manyfw"}}}),
            ),
            (
                "another table's chain",
                serde_json::json!({"add": {"chain": {"family": "inet", "table": "filter", "name": "input"}}}),
            ),
            (
                "another family",
                serde_json::json!({"add": {"table": {"family": "ip", "name": table}}}),
            ),
            (
                "two objects",
                serde_json::json!({"add": {"table": {"family": "inet", "name": table}, "chain": {"family": "inet", "table": table, "name": "x"}}}),
            ),
            ("not an object", serde_json::json!(["add"])),
        ] {
            assert!(check_probe_batch(&with(command), table).is_err(), "{label}");
        }
        // And every table name that is not manyfw_probe_<digits>.
        for name in [
            "manyfw",
            "manyfw_probe_",
            "manyfw_probe_1a",
            "other_7",
            "manyfw_probe_7 ",
        ] {
            assert!(!is_probe_table_name(name), "{name:?}");
            assert!(
                check_probe_batch(&probe_batch(name, ProbeScope::default()), name).is_err(),
                "{name:?}"
            );
        }
        assert!(is_probe_table_name(&probe_table_name()));
        assert!(is_probe_table_name("manyfw_probe_0123456789"));
    }

    /// The probe table is created exclusively (`create table`, first, once):
    /// the product's own guard refuses a batch that adds it, deletes it,
    /// creates it twice or not first, or has none, and an element must be
    /// created (never added); nothing of that is ever sent to nft.
    #[test]
    fn the_probe_table_is_created_exclusively_first_and_once() {
        let table = "manyfw_probe_7";
        check_probe_batch(&probe_batch(table, everything()), table).unwrap();
        let commands = |batch: &serde_json::Value| batch["nftables"].as_array().unwrap().clone();
        let batch_of = |commands: Vec<serde_json::Value>| serde_json::json!({"nftables": commands});
        let good = commands(&probe_batch(table, ProbeScope::default()));
        assert_eq!(good[0]["create"]["table"]["name"], table);
        let add_table = serde_json::json!({"add": {"table": {"family": "inet", "name": table}}});
        let create_table =
            serde_json::json!({"create": {"table": {"family": "inet", "name": table}}});
        let mut cases = Vec::new();
        // `add table` instead of the exclusive create.
        let mut added = good.clone();
        added[0] = add_table.clone();
        cases.push(("an add of the table", added));
        // Created twice, or created and added.
        for second in [create_table.clone(), add_table.clone()] {
            let mut twice = good.clone();
            twice.insert(1, second);
            cases.push(("the table twice", twice));
        }
        // Created after another command.
        let mut late = good.clone();
        late.swap(0, 1);
        cases.push(("a create that is not first", late));
        // No table command at all.
        cases.push(("no table", good[1..].to_vec()));
        // An element added (not created), a chain created.
        let mut element = good.clone();
        element.push(serde_json::json!({"add": {"element": {
            "family": "inet", "table": table, "name": "docker_src_0123456789abcdef_v4_a",
            "elem": []}}}));
        cases.push(("an element added", element));
        let mut created_chain = good.clone();
        created_chain.push(serde_json::json!({"create": {"chain": {
            "family": "inet", "table": table, "name": "x"}}}));
        cases.push(("a chain created", created_chain));
        for (label, commands) in cases {
            let batch = batch_of(commands);
            assert!(check_probe_batch(&batch, table).is_err(), "{label}");
        }
    }

    #[test]
    fn a_malformed_batch_is_never_sent_to_nft() {
        let runner = recorder(Ok(output(true, b"", b"")), Ok(output(true, EMPTY, b"")));
        assert!(verify_capabilities_with(&runner, "manyfw", everything()).is_err());
        assert!(runner.calls.borrow().is_empty());
    }

    #[test]
    fn a_rejected_check_or_an_unverifiable_listing_is_an_error() {
        let good = || Ok(output(true, EMPTY, b""));
        // nft rejected the constructs.
        let error = verify_capabilities_with(
            &recorder(Ok(output(false, b"", b"Error: unsupported\n")), good()),
            "manyfw_probe_1",
            everything(),
        )
        .unwrap_err();
        assert!(
            error
                .0
                .contains("capability probe failed: Error: unsupported")
        );
        // nft could not be run.
        assert!(
            verify_capabilities_with(
                &recorder(Err("cannot run nft".into()), good()),
                "manyfw_probe_1",
                everything()
            )
            .is_err()
        );
        // The listing fails, or is not a ruleset.
        for list in [
            Err("cannot run nft".to_owned()),
            Ok(output(false, b"", b"denied")),
            Ok(output(true, b"not json", b"")),
            Ok(output(true, br#"{"other":[]}"#, b"")),
        ] {
            let error = verify_capabilities_with(
                &recorder(Ok(output(true, b"", b"")), list),
                "manyfw_probe_1",
                everything(),
            )
            .unwrap_err();
            assert!(error.0.contains("could not be verified"), "{error}");
        }
    }

    #[test]
    fn a_probe_table_that_appears_is_a_mutation_whatever_the_check_said() {
        let listing =
            br#"{"nftables":[{"table":{"family":"inet","name":"manyfw_probe_1","handle":9}}]}"#;
        for check in [
            Ok(output(true, b"", b"")),
            Ok(output(false, b"", b"rejected")),
        ] {
            // Absent before, present after: the check committed something.
            let error = verify_capabilities_with(
                &sequenced(
                    check,
                    vec![Ok(output(true, EMPTY, b"")), Ok(output(true, listing, b""))],
                ),
                "manyfw_probe_1",
                everything(),
            )
            .unwrap_err();
            assert!(
                error.0.contains("unexpectedly changed the ruleset"),
                "{error}"
            );
        }
        // Another table of a similar name is not the probe's.
        let other =
            br#"{"nftables":[{"table":{"family":"inet","name":"manyfw_probe_2","handle":9}}]}"#;
        verify_capabilities_with(
            &recorder(Ok(output(true, b"", b"")), Ok(output(true, other, b""))),
            "manyfw_probe_1",
            everything(),
        )
        .unwrap();
        // Nor is a table of that name in another family: the family counts.
        let other_family =
            br#"{"nftables":[{"table":{"family":"ip","name":"manyfw_probe_1","handle":9}}]}"#;
        verify_capabilities_with(
            &recorder(
                Ok(output(true, b"", b"")),
                Ok(output(true, other_family, b"")),
            ),
            "manyfw_probe_1",
            everything(),
        )
        .unwrap();
    }

    /// A table of the probe's name and family that is already there is a
    /// name collision, not a mutation: refused before the check, and the
    /// probe never deletes, flushes or otherwise cleans up what it did not
    /// create (it only ever lists and checks).
    #[test]
    fn a_colliding_probe_table_is_refused_and_never_cleaned_up() {
        let listing =
            br#"{"nftables":[{"table":{"family":"inet","name":"manyfw_probe_1","handle":9}}]}"#;
        let runner = recorder(Ok(output(true, b"", b"")), Ok(output(true, listing, b"")));
        let error = verify_capabilities_with(&runner, "manyfw_probe_1", everything()).unwrap_err();
        assert!(error.0.contains("already exists"), "{error}");
        assert!(
            !error.0.contains("unexpectedly changed"),
            "a collision is not a mutation: {error}"
        );
        let calls = runner.calls.borrow();
        // Only the first listing ran: no check, and nothing that mutates.
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            ["--json", "list", "ruleset"].map(str::to_owned).to_vec()
        );
        // The probe's batch creates its table exclusively.
        let batch = probe_batch("manyfw_probe_1", everything()).to_string();
        assert!(batch.starts_with(
            r#"{"nftables":[{"create":{"table":{"family":"inet","name":"manyfw_probe_1"}}}"#
        ));
        assert!(!batch.contains(r#""add":{"table""#));
    }

    #[test]
    fn nft_probes_cover_the_constructs_each_stage_writes() {
        let serialized = serde_json::to_string(&v2_capability_rules("manyfw_probe_65")).unwrap();
        for construct in [
            r#""right":"invalid""#,
            r#""key":"oifname""#,
            r#""accept":null"#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        let probe = forward_capability_probe("manyfw_probe_51");
        let serialized = serde_json::to_string(&probe).unwrap();
        assert!(serialized.contains(r#""key":"ip6 daddr""#));
        assert!(serialized.contains(r#""protocol":"udp""#));
        assert!(serialized.contains(r#""field":"dport""#));
        assert!(serialized.contains(r#""key":"proto-dst""#));
        // #65 stage 6: ManyFW's input chain at -300 and the INPUT rules.
        let serialized = serde_json::to_string(&input_capability_rules("manyfw_probe_65")).unwrap();
        for construct in [
            r#""hook":"input""#,
            r#""prio":-300"#,
            r#""right":"lo""#,
            r#""right":"ipv6-icmp""#,
            r#""right":{"set":["nd-neighbor-solicit","nd-neighbor-advert","nd-router-solicit","nd-router-advert"]}"#,
            r#""right":"invalid""#,
            r#""established","related""#,
            r#""range":[8000,8010]"#,
            r#""reject":{"expr":"port-unreachable","type":"icmp"}"#,
            r#""prefix":{"addr":"2001:db8:55::","len":64}"#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        let serialized =
            serde_json::to_string(&output_capability_rules("manyfw_probe_65")).unwrap();
        for construct in [
            r#""hook":"output""#,
            r#""prio":-180"#,
            r#""right":"lo""#,
            r#""established","related""#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        let serialized = serde_json::to_string(&nat_capability_rules("manyfw_probe_65")).unwrap();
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
        let serialized =
            serde_json::to_string(&published_capability_rules("manyfw_probe_65")).unwrap();
        for construct in [
            r#""fib":{"flags":["daddr"],"result":"type"}"#,
            r#""key":"iifkind""#,
            r#""right":"br-0*""#,
            r#""key":"ip daddr""#,
            r#""key":"ip6 daddr""#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
        // #65 stage 5: both set types, the set-narrowed accept, and
        // docker-sync's timed element creates, one per set of a pair; never
        // an add of an element, a delete, or a flush.
        let serialized =
            serde_json::to_string(&docker_source_capability_rules("manyfw_probe_65")).unwrap();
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
        assert!(!serialized.contains("flush"));
        assert!(!serialized.contains("delete"));
        // An element is created, never added (an add of an existing element
        // updates its expiry from Linux 6.12).
        assert!(!serialized.contains(r#"{"add":{"element""#));
    }
}
