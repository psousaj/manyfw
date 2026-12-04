//! Build a live-observation-bound planner input for Issue #51's disposable-VM
//! published-port packet test. This is test tooling, not a production adapter.
//!
//! Usage: `docker-forward-bundle SNAPSHOT SERVICE SOURCE MODE EVIDENCE
//! [v2-allow MANAGEMENT_SOURCE MANAGEMENT_ADDRESS [HOST_PORT]]`. Without the optional
//! arguments the policy is v1's FORWARD drop. With `v2-allow` (#65 stage 2)
//! it is a schema v2 policy with a deny default: the published service is
//! allowed for SOURCE (a FORWARD allow under the forward default), and the
//! harness's management SSH (MANAGEMENT_SOURCE to MANAGEMENT_ADDRESS, TCP
//! 22) is allowed on INPUT, so the guest stays reachable. HOST_PORT (default
//! 18080) selects the publication; it may be published on every address
//! (`-p 18082:8080`, #65 stage-2 Opus audit), whose DNAT is then verified
//! with the target network's bridge as the ingress Docker excludes.

use manyfw_core::backend::{BackendKind, PlannerInput};
use manyfw_core::docker::{
    DockerFirewallMode, IpFamily, LifecycleState, OperationalStatus, PublicationMechanism,
    TransportProtocol,
};
use manyfw_test_harness::docker_forward::{self, ProvedFacts, V2Allow};
use std::{
    fs::File,
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let snapshot_path = args.next().ok_or("missing observation snapshot")?;
    let service_id = args.next().ok_or("missing stable Docker service id")?;
    let source: ipnet::IpNet = args.next().ok_or("missing client source CIDR")?.parse()?;
    let expected_mode = args.next().ok_or("missing expected Docker firewall mode")?;
    let path_evidence_path = args
        .next()
        .ok_or("missing verified DNAT evidence output path")?;
    let v2 = match args.next().as_deref() {
        None => None,
        Some("v2-allow") => {
            let management_source: ipnet::IpNet = args
                .next()
                .ok_or("missing management source CIDR")?
                .parse()?;
            let management_address: IpAddr = args
                .next()
                .ok_or("missing management host address")?
                .parse()?;
            Some(V2Allow {
                management_source,
                management_address,
            })
        }
        Some(other) => return Err(format!("unknown policy mode {other:?}").into()),
    };
    let host_port: u16 = match args.next() {
        Some(port) if v2.is_some() => port.parse()?,
        Some(_) => return Err("a host port is accepted only with v2-allow".into()),
        None => 18080,
    };
    let family = if source.addr().is_ipv4() {
        IpFamily::Ipv4
    } else {
        IpFamily::Ipv6
    };

    let snapshot: manyfw_core::snapshot::ObservationSnapshot =
        serde_json::from_reader(File::open(snapshot_path)?)?;
    let docker = snapshot.docker();
    let expected_mode_value = match expected_mode.as_str() {
        "iptables" => DockerFirewallMode::Iptables,
        "nftables" => DockerFirewallMode::NativeNftables,
        _ => return Err("expected mode must be iptables or nftables".into()),
    };
    if docker.firewall_mode != expected_mode_value {
        return Err(format!(
            "Docker firewall mode mismatch: expected {expected_mode_value:?}, observed {:?}",
            docker.firewall_mode
        )
        .into());
    }

    let identity = format!("docker:{service_id}");
    let container = docker
        .containers
        .iter()
        .find(|container| {
            container
                .logical_identity
                .as_ref()
                .is_some_and(|candidate| candidate.value == identity)
        })
        .ok_or("stable Docker service identity was not discovered")?;
    if container.lifecycle != LifecycleState::Running
        || container.operational_status != OperationalStatus::Running
    {
        return Err("discovered Docker service is not running".into());
    }
    let endpoint = container
        .observed_endpoints
        .iter()
        .find(|endpoint| {
            endpoint.family == family
                && endpoint.protocol == TransportProtocol::Tcp
                && endpoint.host.port == host_port
                && endpoint.container_port == 8080
        })
        .ok_or(format!(
            "published mapping TCP {host_port} -> container TCP 8080 was not discovered"
        ))?
        .clone();
    // A wildcard publication (every address) only for the v2 allow; v1's
    // drop keeps requiring a concrete host binding.
    let host_address = endpoint
        .host
        .address
        .filter(|address| !address.is_unspecified());
    if host_address.is_none() && v2.is_none() {
        return Err("published endpoint has no concrete host binding".into());
    }
    let targets = endpoint
        .container_addresses
        .iter()
        .filter(|target| target.address.is_ipv4() == (family == IpFamily::Ipv4))
        .map(|target| target.address)
        .collect::<Vec<IpAddr>>();
    if targets.is_empty() {
        return Err(
            format!("published endpoint has no observed {family:?} container target").into(),
        );
    }
    // One consistent capture (#65 stage-2 re-audit): the DNAT evidence, the
    // backend observation, the owned table, and the located DNAT identities
    // all come from the same listing and the dumps that line up with it.
    let captured = manyfw_linux::capture_firewall(manyfw_linux::CaptureScope {
        nat: true,
        observation: true,
    })
    .map_err(|error| std::io::Error::other(format!("firewall capture failed: {error:?}")))?;
    // A v2 allow names its target network's bridge, which Docker's DNAT
    // excludes as ingress; v1's drop names none.
    let own_bridge = if v2.is_some() {
        let networks = docker
            .networks
            .as_ref()
            .ok_or("schema v2 needs Docker's networks in the discovery snapshot")?;
        let bridges = endpoint
            .container_addresses
            .iter()
            .filter(|target| target.address.is_ipv4() == (family == IpFamily::Ipv4))
            .map(|target| networks.bridge_of(&target.network))
            .collect::<Option<std::collections::BTreeSet<_>>>()
            .ok_or("the published container's network bridge cannot be resolved")?;
        let [bridge] = bridges
            .into_iter()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "the published container's targets are not on exactly one bridge")?;
        Some(bridge)
    } else {
        None
    };
    let mapping = manyfw_linux::DockerNatMapping {
        host_address,
        host_port: endpoint.host.port,
        protocol: endpoint.protocol,
        container_port: endpoint.container_port,
        source_subnets: vec![source],
        targets: targets.clone(),
        own_bridge,
    };
    let verified_rule = verified_dnat_evidence(&mapping, &captured)?;
    // The Engine reports host bindings but cannot identify DNAT vs a proxy.
    // Only enrich this test planner input after the exact live nftables DNAT
    // rule has been verified above; production discovery remains conservative.
    let mut snapshot_value = serde_json::to_value(snapshot)?;
    let container = snapshot_value["docker"]["containers"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|container| container["logical_identity"]["value"].as_str() == Some(&identity))
        .ok_or("stable Docker service disappeared from planner snapshot")?;
    let endpoint_value = container["observed_endpoints"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .find(|candidate| {
            candidate["host"]["port"].as_u64() == Some(u64::from(endpoint.host.port))
                && candidate["container_port"].as_u64() == Some(u64::from(endpoint.container_port))
                && candidate["protocol"] == "Tcp"
                && candidate["family"]
                    == match family {
                        IpFamily::Ipv4 => "Ipv4",
                        IpFamily::Ipv6 => "Ipv6",
                        IpFamily::Unspecified => "Unspecified",
                    }
        })
        .ok_or("verified published endpoint disappeared from planner snapshot")?;
    endpoint_value["mechanism"] = serde_json::json!(PublicationMechanism::Nat);
    std::fs::write(
        path_evidence_path,
        serde_json::to_vec_pretty(&verified_rule)?,
    )?;
    let snapshot: manyfw_core::snapshot::ObservationSnapshot =
        serde_json::from_value(snapshot_value)?;

    let mut backend = manyfw_linux::observe_captured_firewall(&captured)
        .capability_observations()
        .into_iter()
        .find(|candidate| candidate.observation.backend == BackendKind::Nftables)
        .ok_or("live nftables backend observation is unavailable")?;
    if backend
        .nft_runtime
        .as_ref()
        .is_none_or(|runtime| !runtime.blocking_diagnostics().is_empty())
    {
        return Err("live nftables runtime capability is incomplete".into());
    }
    let ruleset = captured
        .listing()
        .map_err(|error| std::io::Error::other(format!("captured listing: {error:?}")))?;
    // Every `inet manyfw` object of the captured listing, whatever its
    // kind, is verified before any ownership is projected.
    let owned_chains = verify_owned_table(&owned_table_objects(&ruleset))?;
    let colliding_tables = ruleset
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("table"))
        .filter(|table| table.get("name").and_then(serde_json::Value::as_str) == Some("manyfw"))
        .any(|table| table.get("family").and_then(serde_json::Value::as_str) != Some("inet"));
    if colliding_tables {
        return Err("another nftables family has a table named manyfw".into());
    }
    // The current policy adds the FORWARD chain on first apply. Probe the
    // exact chain/rule constructs without mutation instead of requiring the
    // not-yet-created ManyFW chain to appear in discovery.
    verify_nft_forward_capabilities(v2.is_some())?;
    if v2.is_some() && snapshot.docker().networks.is_none() {
        return Err("schema v2 needs Docker's networks in the discovery snapshot".into());
    }
    // The verified DNAT rule, located in the listing the plan's analysis
    // reads, is the expected rewrite of the v2 allow (#65 stage-2 audit).
    let verified_dnat = if v2.is_some() {
        manyfw_linux::verify_docker_nat_captured(&mapping, &captured)
            .map_err(|error| std::io::Error::other(format!("DNAT location failed: {error:?}")))?
            .ok_or("the verified Docker DNAT rule cannot be located in the captured listing")?
    } else {
        Vec::new()
    };
    docker_forward::project_proved_facts(
        &mut backend,
        &ProvedFacts {
            owned_chains: owned_chains.clone(),
            forward_probe: true,
            v2_probe: v2.is_some(),
            verified_dnat,
        },
    );
    let policy = docker_forward::policy(&service_id, source, endpoint.container_port, v2);
    let input = PlannerInput {
        policy,
        observation: snapshot,
        backend,
    };
    // Ensure the checked live addresses were actually present in the input's
    // Docker observation; planner matching remains identity-based.
    if targets.iter().any(|target| {
        !input
            .observation
            .docker()
            .containers
            .iter()
            .flat_map(|container| &container.observed_endpoints)
            .flat_map(|endpoint| &endpoint.container_addresses)
            .any(|observed| observed.address == *target)
    }) {
        return Err("planner input lost the discovered container target".into());
    }
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &input)?;
    writeln!(stdout)?;
    Ok(())
}

fn verified_dnat_evidence(
    mapping: &manyfw_linux::DockerNatMapping,
    captured: &manyfw_linux::CapturedFirewall,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let evidence = manyfw_linux::verify_docker_nat_evidence_captured(mapping, captured)
        .map_err(|error| std::io::Error::other(format!("DNAT verification failed: {error:?}")))?;
    evidence
        .map(|evidence| match evidence {
            manyfw_linux::DockerNatEvidence::NftRules(rules) => {
                serde_json::json!({"source": "nft", "rules": rules})
            }
            manyfw_linux::DockerNatEvidence::IptablesSaveRules { program, rules } => {
                serde_json::json!({"source": program, "rules": rules})
            }
        })
        .ok_or_else(|| "no live DNAT rule verifies the published Docker mapping".into())
}

fn verify_nft_forward_capabilities(v2: bool) -> Result<(), Box<dyn std::error::Error>> {
    let probe_table = format!("manyfw_issue51_probe_{}", std::process::id());
    let mut probe = nft_forward_capability_probe(probe_table.clone());
    if v2 {
        probe["nftables"]
            .as_array_mut()
            .ok_or("capability probe is malformed")?
            .extend(nft_v2_capability_rules(&probe_table));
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
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "live nftables FORWARD/conntrack capability probe failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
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

fn nft_forward_capability_probe(probe_table: String) -> serde_json::Value {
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
fn nft_v2_capability_rules(probe_table: &str) -> Vec<serde_json::Value> {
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

/// Every object of the listing that belongs to `inet manyfw`: the table
/// itself and every object naming it as its table (chains, rules, sets,
/// maps, flowtables, elements, counters, quotas, ...). Kinds other than the
/// table, its two chains, and its rules are then refused by
/// [`verify_owned_table`]; none is left out of the check.
fn owned_table_objects(ruleset: &serde_json::Value) -> serde_json::Value {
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

fn verify_owned_table(
    document: &serde_json::Value,
) -> Result<std::collections::BTreeSet<String>, Box<dyn std::error::Error>> {
    let objects = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or("live ManyFW table JSON is malformed")?;
    let mut table_count = 0;
    let mut input_chain_count = 0;
    let mut forward_chain_count = 0;
    let mut forward_rule_count = 0;
    let mut chains = std::collections::BTreeSet::new();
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
            let (name, hook) = if chain["name"] == "input" {
                input_chain_count += 1;
                ("input", "input")
            } else if chain["name"] == "forward" {
                forward_chain_count += 1;
                ("forward", "forward")
            } else {
                return Err("live ManyFW table contains an unrecognized chain".into());
            };
            if chain["family"] != "inet"
                || chain["table"] != "manyfw"
                || chain["name"] != name
                || chain["hook"] != hook
                || chain["type"] != "filter"
                || chain["prio"].as_i64() != Some(-300)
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
            // Schema v2 tables (#65 stage 2) add the invalid drops, the
            // ingress exemptions, and forward defaults; the CLI's own
            // ownership verification checks their expressions.
            let valid_input = rule["chain"] == "input"
                && (comment.starts_with("manyfw-rule-v1-")
                    || comment.starts_with("manyfw-default-v1-")
                    || comment.starts_with("manyfw-exception-v1-")
                    || comment == "manyfw-exception-v2-invalid");
            let valid_forward = rule["chain"] == "forward"
                && (comment.starts_with("manyfw-rule-v1-")
                    || comment.starts_with("manyfw-default-v1-")
                    || comment.starts_with("manyfw-exemption-v2-")
                    || comment == "manyfw-forward-exception-v1-established-related"
                    || comment == "manyfw-forward-exception-v2-invalid");
            if rule["family"] != "inet"
                || rule["table"] != "manyfw"
                || !(valid_input || valid_forward)
                || !object_fields_are(
                    rule,
                    &["family", "table", "chain", "comment", "expr", "handle"],
                )
            {
                return Err("live ManyFW rule failed ownership verification".into());
            }
            if rule["chain"] == "forward" {
                forward_rule_count += 1;
            }
        } else if object.get("metainfo").is_none() {
            return Err("live ManyFW table contains an unverified object type".into());
        }
    }
    if table_count != 1
        || input_chain_count != 1
        || forward_chain_count > 1
        || (forward_rule_count > 0 && forward_chain_count != 1)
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

#[cfg(test)]
mod tests {
    use super::{
        nft_forward_capability_probe, nft_v2_capability_rules, owned_table_objects,
        verify_owned_table,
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
            assert!(
                error.to_string().contains("unverified object type"),
                "{kind}: {error}"
            );
        }
    }

    #[test]
    fn nft_v2_probe_covers_the_schema_v2_constructs() {
        let serialized =
            serde_json::to_string(&nft_v2_capability_rules("manyfw_issue65_test_probe")).unwrap();
        for construct in [
            r#""right":"invalid""#,
            r#""key":"oifname""#,
            r#""accept":null"#,
        ] {
            assert!(serialized.contains(construct), "{construct}");
        }
    }

    #[test]
    fn nft_forward_probe_covers_ipv6_original_destination_and_udp() {
        let probe = nft_forward_capability_probe("manyfw_issue51_test_probe".into());
        let serialized = serde_json::to_string(&probe).unwrap();
        assert!(serialized.contains(r#""key":"ip6 daddr""#));
        assert!(serialized.contains(r#""protocol":"udp""#));
        assert!(serialized.contains(r#""field":"dport""#));
        assert!(serialized.contains(r#""key":"proto-dst""#));
    }
}
