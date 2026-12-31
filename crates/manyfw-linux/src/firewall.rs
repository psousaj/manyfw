//! Read-only firewall state observation. The adapter invokes only fixed,
//! listing-only argv; it never evaluates a shell or accepts user arguments.

use manyfw_core::backend::{
    AddressFamily, BackendKind, BackendMode, BackendObservation, BackendObservationSet,
    CapabilityState, Hook, HookObservation, NFTABLES_OWNERSHIP_LIMITATION, NftRuntimeCapability,
    ObservedFirewallRule, ObservedRuleVerdict, Ownership, PacketPath, ResourceObservation,
};
use manyfw_core::docker::TransportProtocol;
use manyfw_core::{PortRange, Protocol};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::process::{Command, Output};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallObservationError {
    /// The sources of one capture disagree: the nftables listing changed
    /// while it was captured, or a frontend dump does not line up with it.
    Inconsistent {
        detail: String,
    },
    PermissionDenied,
    Unavailable {
        program: &'static str,
    },
    Failed {
        program: &'static str,
        code: Option<i32>,
    },
}

mod nat_correlation;
mod structured;
pub use structured::{IptablesNftDumps, nft_foreign_ruleset};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LegacyFirewallObservation {
    pub rules: Vec<ObservedFirewallRule>,
    /// The same rules as ordered chains, user chains included, for the path
    /// analysis.
    pub chains: Vec<manyfw_core::backend::ForeignChain>,
    pub limitations: Vec<String>,
    /// Readable legacy rules whose target can take a packet away from the
    /// forward hook (`TPROXY`, `NFQUEUE`, `QUEUE`), as `table chain TARGET`.
    pub diverting_targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerNatMapping {
    /// The bridge of the target's own network, verified by name and ifindex
    /// (a schema v2 allow's bridge), which Docker's rule may exclude as
    /// ingress (`! -i B`) even when B holds an address the publication is
    /// reachable on; `None` (drops, v1) admits only exclusions of interfaces
    /// the publication cannot be reached on.
    pub own_bridge: Option<String>,
    pub host_address: Option<IpAddr>,
    pub host_port: u16,
    pub protocol: TransportProtocol,
    pub container_port: u16,
    pub source_subnets: Vec<ipnet::IpNet>,
    pub targets: Vec<IpAddr>,
    /// Whether the link-local sources Docker's IPv6 translation skips
    /// (`! -s fe80::/10`, on every one) are decided without it: they reach
    /// INPUT at the host port. True for a publication verified for
    /// `host:published` and `docker:*`, whose INPUT half decides them; a
    /// `docker:<id>` allow or drop has none, so it proves that none of its
    /// sources is link-local.
    pub link_local_to_input: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerNatEvidence {
    NftRules(Vec<serde_json::Value>),
    IptablesSaveRules { program: String, rules: Vec<String> },
}

/// Verify a published Docker mapping against the active read-only ruleset.
/// nft JSON is authoritative for native nftables DNAT; iptables-save supplies
/// the target tuple for iptables-nft compatibility rules, whose nft JSON only
/// exposes an opaque xt target name.
/// A mapping is accepted only when each distinct planned target has a verified
/// active DNAT rule in the same backend's ruleset.
pub fn verify_docker_nat_mapping(
    mapping: &DockerNatMapping,
) -> Result<Option<DockerNatEvidence>, FirewallObservationError> {
    verify_docker_nat_mapping_with(mapping, &ProcessRunner)
}

fn verify_docker_nat_mapping_with(
    mapping: &DockerNatMapping,
    runner: &impl ReadOnlyRunner,
) -> Result<Option<DockerNatEvidence>, FirewallObservationError> {
    if !mapping_is_well_formed(mapping) {
        return Ok(None);
    }
    let nft = runner.run("nft", &["-j", "list", "ruleset"])?;
    let nft_document: serde_json::Value =
        serde_json::from_slice(&nft).map_err(|_| FirewallObservationError::Failed {
            program: "nft",
            code: None,
        })?;
    Ok(verify_docker_nat_document(mapping, &nft_document, runner)?.map(|(evidence, _)| evidence))
}

fn verify_docker_nat_identities_with(
    mapping: &DockerNatMapping,
    document: &serde_json::Value,
    runner: &impl ReadOnlyRunner,
) -> Result<Option<Vec<manyfw_core::backend::VerifiedDnat>>, FirewallObservationError> {
    if !mapping_is_well_formed(mapping) {
        return Ok(None);
    }
    Ok(verify_docker_nat_document(mapping, document, runner)?
        .and_then(|(evidence, saved)| docker_dnat_identity(document, &saved, mapping, &evidence))
        .filter(|identities| {
            // A wildcard publication is verified only by DNATs proven to
            // translate local destinations only.
            mapping.host_address.is_some() || identities.iter().all(|identity| identity.local_only)
        }))
}

fn mapping_is_well_formed(mapping: &DockerNatMapping) -> bool {
    let Some(target) = mapping.targets.first() else {
        return false;
    };
    let is_ipv4 = target.is_ipv4();
    !(mapping.host_port == 0
        || mapping.container_port == 0
        || mapping
            .targets
            .iter()
            .any(|target| target.is_ipv4() != is_ipv4)
        || mapping
            .source_subnets
            .iter()
            .any(|source| source.addr().is_ipv4() != is_ipv4)
        || mapping
            .host_address
            .is_some_and(|address| address.is_ipv4() != is_ipv4))
}

/// The verifier over a given listing: the evidence and the `iptables-save
/// -t nat` dump it read.
fn verify_docker_nat_document(
    mapping: &DockerNatMapping,
    nft_document: &serde_json::Value,
    runner: &impl ReadOnlyRunner,
) -> Result<Option<(DockerNatEvidence, String)>, FirewallObservationError> {
    let Some(target) = mapping.targets.first() else {
        return Ok(None);
    };
    let is_ipv4 = target.is_ipv4();
    let Some(nft_entries) = nft_document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(None);
    };
    let (family, nft_family) = if is_ipv4 {
        (AddressFamily::Ipv4, "ip")
    } else {
        (AddressFamily::Ipv6, "ip6")
    };
    // The selected iptables frontend need not see legacy hooks. An active
    // legacy NAT table makes this packet's ordering ambiguous.
    if runner
        .legacy_table_names(family)?
        .is_some_and(|tables| tables.iter().any(|table| table == "nat"))
    {
        return Ok(None);
    }
    let save_program = if is_ipv4 {
        "iptables-save"
    } else {
        "ip6tables-save"
    };
    let saved = nat_dump(runner, save_program)?;
    let saved = saved.as_str();
    let targets = mapping
        .targets
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let ingress_interfaces = docker_ingress_interfaces(mapping, runner).unwrap_or_default();
    // This host's addresses, for a v2 allow only (a mapping naming its own
    // bridge): drops and v1 keep refusing a wildcard publication behind a
    // drop they cannot prove disjoint, as before (#65 stage-2 re-audit). None
    // when unreadable: nothing is then proven disjoint from a wildcard
    // publication's local destination.
    let host_addresses = if mapping.own_bridge.is_some() {
        host_addresses(runner).unwrap_or_default()
    } else {
        Vec::new()
    };
    if nft_has_native_docker_state(nft_entries, nft_family) {
        // Never fall back from unresolved native Docker state, and do not
        // certify native evidence if xtables NAT is active or unreadable.
        // Only the nat table can reorder DNAT; xtables filter leftovers (for
        // example after switching Docker from its iptables backend) cannot.
        if !parse_iptables_legacy(saved.as_bytes(), family, &[])
            .is_some_and(|rules| rules.iter().all(|rule| !rule.table.ends_with("/nat")))
        {
            return Ok(None);
        }
        let nft_rules = targets
            .iter()
            .map(|target| {
                let mut target_mapping = mapping.clone();
                target_mapping.targets = vec![*target];
                nft_json_docker_dnat_with(
                    nft_document,
                    &target_mapping,
                    &ingress_interfaces,
                    &host_addresses,
                )
            })
            .collect::<Option<Vec<_>>>();
        return Ok(nft_rules.map(|rules| (DockerNatEvidence::NftRules(rules), saved.to_owned())));
    }

    if nft_has_competing_prerouting_nat(nft_entries, nft_family) {
        return Ok(None);
    }
    let local_destination = iptables_local_destination_exists(runner, mapping)?;
    let iptables_rules = targets
        .iter()
        .map(|target| {
            let mut target_mapping = mapping.clone();
            target_mapping.targets = vec![*target];
            iptables_save_docker_dnat(
                saved,
                &target_mapping,
                local_destination,
                &ingress_interfaces,
            )
        })
        .collect::<Option<Vec<_>>>();
    Ok(iptables_rules.map(|rules| {
        (
            DockerNatEvidence::IptablesSaveRules {
                program: save_program.into(),
                rules,
            },
            saved.to_owned(),
        )
    }))
}

/// An `iptables-save -c` line without its leading `[packets:bytes]`.
fn strip_save_counters(line: &str) -> &str {
    match line
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
    {
        Some((counters, rest))
            if counters.split_once(':').is_some_and(|(packets, bytes)| {
                packets.bytes().all(|byte| byte.is_ascii_digit())
                    && bytes.bytes().all(|byte| byte.is_ascii_digit())
            }) =>
        {
            rest.trim_start()
        }
        _ => line,
    }
}

/// The one nat dump of a family: the `*nat` section of the same
/// `iptables-save -c` read the frontend dumps and the observation use
/// (counters stripped), never a second `-t nat` read. A host proven to have
/// no iptables ([`iptables_proven_absent`]) has no rule in it: an empty dump.
/// Every other failure to read it is an error.
fn nat_dump<R: ReadOnlyRunner + ?Sized>(
    runner: &R,
    save_program: &'static str,
) -> Result<String, FirewallObservationError> {
    let dump = match runner.run(save_program, &["-c"]) {
        Err(FirewallObservationError::Unavailable { .. }) if iptables_proven_absent(runner) => {
            return Ok(String::new());
        }
        read => read?,
    };
    let dump = std::str::from_utf8(&dump).map_err(|_| FirewallObservationError::Failed {
        program: save_program,
        code: None,
    })?;
    Ok(nat_correlation::nat_section(dump))
}

/// Where each verified DNAT rule of `evidence` is in `document`: a native
/// rule by its own table, chain, and handle; an iptables-nft `DOCKER` rule by
/// its position among the dump's `-A DOCKER` lines, which must be the same
/// position in the listing's `nat DOCKER` chain (the same number of rules,
/// that one an xtables `DNAT`). The base chain is the prerouting base chain
/// the rule is in, or the one prerouting base chain of its table that jumps
/// to its chain; its priority places the translation. `None` when any rule
/// cannot be located this way.
pub fn docker_dnat_identity(
    document: &serde_json::Value,
    saved_nat: &str,
    mapping: &DockerNatMapping,
    evidence: &DockerNatEvidence,
) -> Option<Vec<manyfw_core::backend::VerifiedDnat>> {
    use manyfw_core::backend::VerifiedDnat;
    let entries = document.get("nftables")?.as_array()?;
    let is_ipv4 = mapping.targets.first()?.is_ipv4();
    let field = |object: &serde_json::Value, name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let chains = entries
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .collect::<Vec<_>>();
    let rules = entries
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .collect::<Vec<_>>();
    // The prerouting base chain that runs `chain` of `table`.
    let base_of = |family: &str, table: &str, chain: &str| -> Option<(String, i32)> {
        let prerouting = |candidate: &&&serde_json::Value| {
            field(candidate, "family").as_deref() == Some(family)
                && field(candidate, "table").as_deref() == Some(table)
                && field(candidate, "hook").as_deref() == Some("prerouting")
        };
        if let Some(own) = chains
            .iter()
            .filter(prerouting)
            .find(|candidate| field(candidate, "name").as_deref() == Some(chain))
        {
            return Some((
                chain.to_owned(),
                i32::try_from(nft_priority(own.get("prio")?)?).ok()?,
            ));
        }
        let jumping = chains
            .iter()
            .filter(prerouting)
            .filter(|candidate| {
                let name = field(candidate, "name");
                rules.iter().any(|rule| {
                    field(rule, "family").as_deref() == Some(family)
                        && field(rule, "table").as_deref() == Some(table)
                        && field(rule, "chain") == name
                        && rule
                            .get("expr")
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|expressions| {
                                expressions.iter().any(|expression| {
                                    ["jump", "goto"].iter().any(|transfer| {
                                        expression
                                            .pointer(&format!("/{transfer}/target"))
                                            .and_then(serde_json::Value::as_str)
                                            == Some(chain)
                                    })
                                })
                            })
                })
            })
            .collect::<Vec<_>>();
        let [base] = jumping.as_slice() else {
            return None;
        };
        Some((
            field(base, "name")?,
            i32::try_from(nft_priority(base.get("prio")?)?).ok()?,
        ))
    };
    let identity = |family: String,
                    table: String,
                    chain: String,
                    handle: u64,
                    target: IpAddr,
                    local_only: bool,
                    excluded_ingress: Vec<String>|
     -> Option<VerifiedDnat> {
        let (base_chain, priority) = base_of(&family, &table, &chain)?;
        Some(VerifiedDnat {
            table_family: family,
            table,
            chain,
            handle,
            base_chain,
            priority,
            family: if is_ipv4 {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            },
            protocol: match mapping.protocol {
                TransportProtocol::Tcp => manyfw_core::Protocol::Tcp,
                TransportProtocol::Udp => manyfw_core::Protocol::Udp,
            },
            host_address: mapping.host_address,
            host_port: mapping.host_port,
            targets: vec![target],
            container_port: mapping.container_port,
            local_only,
            excluded_ingress,
            bridge: None,
        })
    };
    let rule_target = |rule: &serde_json::Value| -> Option<IpAddr> {
        rule.get("expr")?.as_array()?.iter().find_map(|expression| {
            expression
                .pointer("/dnat/addr")
                .and_then(serde_json::Value::as_str)
                .and_then(|address| address.parse::<IpAddr>().ok())
        })
    };
    match evidence {
        DockerNatEvidence::NftRules(verified) => verified
            .iter()
            .map(|rule| {
                let (family, table, chain) = (
                    field(rule, "family")?,
                    field(rule, "table")?,
                    field(rule, "chain")?,
                );
                let local_only = rule
                    .get("expr")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|expressions| expressions.iter().any(nft_fib_daddr_local))
                    || nft_chain_local_only(entries, &family, &table, &chain);
                identity(
                    family,
                    table,
                    chain,
                    rule.get("handle")?.as_u64()?,
                    rule_target(rule)?,
                    local_only,
                    nft_excluded_ingress(rule),
                )
            })
            .collect(),
        DockerNatEvidence::IptablesSaveRules {
            rules: verified, ..
        } => {
            let family = if is_ipv4 { "ip" } else { "ip6" };
            // The dump is read against the listing only when both describe
            // the same nat rules: every predicate, in order.
            nat_correlation::correlate_nat(saved_nat, document, family).ok()?;
            // The nat table's `-A DOCKER` lines (a full dump names each
            // table; `-t nat` prints only nat), without counters.
            let mut table = "nat";
            let mut saved_docker = Vec::new();
            for line in saved_nat.lines().map(str::trim) {
                if let Some(name) = line.strip_prefix('*') {
                    table = name;
                    continue;
                }
                let line = strip_save_counters(line);
                if table == "nat" && line.starts_with("-A DOCKER ") {
                    saved_docker.push(line);
                }
            }
            let local_only = iptables_docker_local_only(saved_nat);
            let listed_docker = rules
                .iter()
                .filter(|rule| {
                    field(rule, "family").as_deref() == Some(family)
                        && field(rule, "table").as_deref() == Some("nat")
                        && field(rule, "chain").as_deref() == Some("DOCKER")
                })
                .collect::<Vec<_>>();
            if saved_docker.len() != listed_docker.len() {
                return None;
            }
            verified
                .iter()
                .map(|line| {
                    let positions = saved_docker
                        .iter()
                        .enumerate()
                        .filter(|(_, saved)| **saved == strip_save_counters(line.trim()))
                        .map(|(position, _)| position)
                        .collect::<Vec<_>>();
                    let [position] = positions.as_slice() else {
                        return None;
                    };
                    let rule = listed_docker[*position];
                    if !rule
                        .get("expr")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|expressions| {
                            expressions
                                .iter()
                                .filter_map(nft_translation_kind)
                                .collect::<Vec<_>>()
                                == ["DNAT target"]
                        })
                    {
                        return None;
                    }
                    let target = line
                        .split_whitespace()
                        .skip_while(|token| *token != "--to-destination")
                        .nth(1)
                        .and_then(parse_nat_target)
                        .map(|(address, _)| address)?;
                    identity(
                        family.to_owned(),
                        "nat".into(),
                        "DOCKER".into(),
                        rule.get("handle")?.as_u64()?,
                        target,
                        local_only,
                        iptables_excluded_ingress(line),
                    )
                })
                .collect()
        }
    }
}

fn nft_has_native_docker_state(entries: &[serde_json::Value], family: &str) -> bool {
    let is_docker_table = |object: &serde_json::Value, field: &str| {
        nft_may_apply_to_nat_family(object, family)
            && object.get(field).and_then(serde_json::Value::as_str) == Some("docker-bridges")
    };
    entries.iter().any(|entry| {
        entry
            .get("table")
            .is_some_and(|table| is_docker_table(table, "name"))
            || ["chain", "rule"].iter().any(|kind| {
                entry
                    .get(kind)
                    .is_some_and(|object| is_docker_table(object, "table"))
            })
    })
}

fn nft_has_competing_prerouting_nat(entries: &[serde_json::Value], family: &str) -> bool {
    // xtables NAT PREROUTING runs at the kernel's dstnat priority. At equal
    // priority registration order is not a reliable cross-backend proof.
    const IPTABLES_DSTNAT_PRIORITY: i64 = -100;
    entries
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .any(|chain| {
            let field = |name| chain.get(name).and_then(serde_json::Value::as_str);
            field("hook") == Some("prerouting")
            && nft_may_apply_to_nat_family(chain, family)
            && matches!(field("type"), Some("nat") | None)
            && chain.get("prio").and_then(nft_priority)
                .is_none_or(|priority| priority <= IPTABLES_DSTNAT_PRIORITY)
            // The conventional iptables-nft base chain is observed through
            // iptables-save; don't count the same chain as a second backend.
            && !(field("family") == Some(family)
                && field("table") == Some("nat")
                && field("name") == Some("PREROUTING")
                && field("type") == Some("nat")
                && chain.get("prio").and_then(nft_priority) == Some(IPTABLES_DSTNAT_PRIORITY))
        })
}

fn nft_may_apply_to_nat_family(object: &serde_json::Value, family: &str) -> bool {
    match object.get("family").and_then(serde_json::Value::as_str) {
        Some(observed @ ("ip" | "ip6")) => observed == family,
        Some("bridge" | "arp" | "netdev") => false,
        _ => true,
    }
}

fn iptables_local_destination_exists(
    runner: &impl ReadOnlyRunner,
    mapping: &DockerNatMapping,
) -> Result<bool, FirewallObservationError> {
    let output = match mapping.host_address {
        Some(address) => runner.run("ip", &["-j", "route", "get", &address.to_string()])?,
        None => runner.run("ip", &["-j", "address", "show"])?,
    };
    let document: serde_json::Value =
        serde_json::from_slice(&output).map_err(|_| FirewallObservationError::Failed {
            program: "ip",
            code: None,
        })?;
    match mapping.host_address {
        Some(expected) => Ok(document.as_array().into_iter().flatten().any(|route| {
            route.get("type").and_then(serde_json::Value::as_str) == Some("local")
                && route
                    .get("dst")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|destination| destination.parse::<IpAddr>().ok())
                    == Some(expected)
        })),
        None => {
            let expected_family = if mapping.targets[0].is_ipv4() {
                "inet"
            } else {
                "inet6"
            };
            Ok(document
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|link| link.get("addr_info").and_then(serde_json::Value::as_array))
                .flatten()
                .any(|address| {
                    address.get("family").and_then(serde_json::Value::as_str)
                        == Some(expected_family)
                        && address
                            .get("local")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|local| local.parse::<IpAddr>().ok())
                            .is_some_and(|local| {
                                local.is_ipv4() == mapping.targets[0].is_ipv4()
                                    && !local.is_unspecified()
                            })
                }))
        }
    }
}

/// Every destination this host delivers locally, as `fib daddr type local`
/// sees it: the addresses it holds (`ip -j address show`) and the prefixes
/// of its local routes, AnyIP included (`ip -j route show table local`, which
/// lists IPv4 only, and `ip -j -6 route show table local`). An error when any
/// of them cannot be read.
fn host_addresses(
    runner: &impl ReadOnlyRunner,
) -> Result<Vec<ipnet::IpNet>, FirewallObservationError> {
    let read = |args: &[&str]| -> Result<serde_json::Value, FirewallObservationError> {
        let output = runner.run("ip", args)?;
        serde_json::from_slice(&output).map_err(|_| FirewallObservationError::Failed {
            program: "ip",
            code: None,
        })
    };
    let addresses = read(&["-j", "address", "show"])?;
    let routes = read(&["-j", "route", "show", "table", "local"])?;
    let routes6 = read(&["-j", "-6", "route", "show", "table", "local"])?;
    let mut local = addresses
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|link| link.get("addr_info").and_then(serde_json::Value::as_array))
        .flatten()
        .filter_map(|address| address.get("local").and_then(serde_json::Value::as_str))
        .filter_map(|local| local.parse::<IpAddr>().ok())
        .map(ipnet::IpNet::from)
        .collect::<Vec<_>>();
    for route in routes
        .as_array()
        .into_iter()
        .flatten()
        .chain(routes6.as_array().into_iter().flatten())
    {
        if route.get("type").and_then(serde_json::Value::as_str) != Some("local") {
            continue;
        }
        let Some(destination) = route.get("dst").and_then(serde_json::Value::as_str) else {
            continue;
        };
        local.push(
            destination
                .parse::<ipnet::IpNet>()
                .ok()
                .or_else(|| destination.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
                .ok_or(FirewallObservationError::Failed {
                    program: "ip",
                    code: None,
                })?,
        );
    }
    Ok(local)
}

fn docker_ingress_interfaces(
    mapping: &DockerNatMapping,
    runner: &impl ReadOnlyRunner,
) -> Result<std::collections::BTreeSet<String>, FirewallObservationError> {
    let output = runner.run("ip", &["-j", "address", "show"])?;
    let document: serde_json::Value =
        serde_json::from_slice(&output).map_err(|_| FirewallObservationError::Failed {
            program: "ip",
            code: None,
        })?;
    let mut interfaces = std::collections::BTreeSet::new();
    for link in document.as_array().into_iter().flatten() {
        let Some(name) = link.get("ifname").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if name == "lo" {
            continue;
        }
        for address in link
            .get("addr_info")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(local) = address
                .get("local")
                .and_then(serde_json::Value::as_str)
                .and_then(|local| local.parse::<IpAddr>().ok())
            else {
                continue;
            };
            let matches = match mapping.host_address {
                Some(expected) => local == expected,
                None => local.is_ipv4() == mapping.targets[0].is_ipv4(),
            };
            if matches {
                interfaces.insert(name.to_owned());
            }
        }
    }
    Ok(interfaces)
}

/// A predecessor is harmless only if fully understood and either inert or
/// proven disjoint before its terminal statement.
fn nft_predecessor_cannot_shadow(
    expressions: &[serde_json::Value],
    expected_family: &str,
    expected_protocol: &str,
    mapping: &DockerNatMapping,
) -> bool {
    let mut disjoint = false;
    for (index, expression) in expressions.iter().enumerate() {
        if expression
            .as_object()
            .is_none_or(|object| object.len() != 1)
        {
            return false;
        }
        if expression.get("counter").is_some() {
            continue;
        }
        let Some(matcher) = expression.get("match") else {
            let known_terminal = expression.get("dnat").is_some_and(|dnat| {
                dnat.get("addr")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|addr| addr.parse::<IpAddr>().is_ok())
                    && dnat
                        .get("port")
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|port| u16::try_from(port).is_ok())
            }) || ["accept", "drop", "return"].iter().any(|verdict| {
                expression
                    .get(verdict)
                    .is_some_and(serde_json::Value::is_null)
            }) || ["jump", "goto"].iter().any(|transfer| {
                expression
                    .get(transfer)
                    .and_then(|value| value.get("target"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|target| !target.is_empty())
            });
            return disjoint && known_terminal && index + 1 == expressions.len();
        };
        let op = matcher.get("op").and_then(serde_json::Value::as_str);
        let right = matcher.get("right");
        let field = matcher
            .pointer("/left/payload/field")
            .and_then(serde_json::Value::as_str);
        let protocol = matcher
            .pointer("/left/payload/protocol")
            .and_then(serde_json::Value::as_str);
        let meta = matcher
            .pointer("/left/meta/key")
            .and_then(serde_json::Value::as_str);
        let port = right
            .and_then(serde_json::Value::as_u64)
            .and_then(|port| u16::try_from(port).ok());
        if op == Some("!=")
            && (meta == Some("iifname")
                && right
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| !name.is_empty() && !name.contains('*'))
                || matches!(protocol, Some("ip" | "ip6"))
                    && field == Some("saddr")
                    && right.and_then(parse_ip_network).is_some())
        {
            continue;
        }
        if op == Some("==") && protocol == Some("th") && field == Some("dport") {
            let Some(port) = port else { return false };
            disjoint |= port != mapping.host_port;
            continue;
        }
        let mut parsed = NftMatchState::default();
        if !parse_nft_match(matcher, &mut parsed) {
            return false;
        }
        disjoint |= match (protocol, field, meta) {
            (Some(protocol @ ("tcp" | "udp")), Some("dport"), _) => {
                protocol != expected_protocol || port.is_some_and(|port| port != mapping.host_port)
            }
            (Some(family), Some("daddr"), _) if family == expected_family => {
                mapping.host_address.is_some_and(|addr| {
                    parsed
                        .destination_subnets
                        .iter()
                        .all(|net| !net.contains(&addr))
                })
            }
            (_, _, Some("l4proto")) => right
                .and_then(serde_json::Value::as_str)
                .is_some_and(|protocol| protocol != expected_protocol),
            _ => false,
        };
    }
    true
}

/// Proof of disjointness for an iptables-save rule whose every token was
/// understood by the parser.
fn iptables_rule_provably_disjoint(
    destination: Option<&str>,
    protocol: Option<&str>,
    host_port: Option<u16>,
    expected_protocol: &str,
    mapping: &DockerNatMapping,
) -> bool {
    if protocol
        .is_some_and(|protocol| matches!(protocol, "tcp" | "udp") && protocol != expected_protocol)
    {
        return true;
    }
    if protocol == Some(expected_protocol)
        && host_port.is_some_and(|port| port != mapping.host_port)
    {
        return true;
    }
    match (destination, mapping.host_address) {
        (Some(value), Some(expected)) => value
            .parse::<ipnet::IpNet>()
            .ok()
            .or_else(|| value.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
            .is_some_and(|network| !network.contains(&expected)),
        _ => false,
    }
}

fn planned_sources_disjoint_from(mapping: &DockerNatMapping, excluded: ipnet::IpNet) -> bool {
    let Some(target) = mapping.targets.first() else {
        return false;
    };
    !mapping.source_subnets.is_empty()
        && excluded.addr().is_ipv4() == target.is_ipv4()
        && mapping.source_subnets.iter().all(|source| {
            source.addr().is_ipv4() == target.is_ipv4()
                && !excluded.contains(&source.addr())
                && !source.contains(&excluded.addr())
        })
}

/// Whether the translation of `mapping` may skip the sources in `excluded`
/// (`! -s`, `ip6 saddr !=`): none of its planned sources is among them, or
/// they are exactly the link-local ones and left to INPUT.
fn source_exclusion_admitted(mapping: &DockerNatMapping, excluded: ipnet::IpNet) -> bool {
    planned_sources_disjoint_from(mapping, excluded)
        || (mapping.link_local_to_input
            && mapping.targets.first().is_some_and(IpAddr::is_ipv6)
            && excluded == ipnet::IpNet::V6(LINK_LOCAL_V6))
}

const LINK_LOCAL_V6: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);

fn earlier_prerouting_chains_cannot_drop(
    document: &serde_json::Value,
    family: &str,
    mapping: &DockerNatMapping,
    docker_chain: &str,
    host_addresses: &[ipnet::IpNet],
) -> bool {
    let Some(entries) = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    let chains = entries
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .filter(|chain| {
            matches!(
                chain.get("family").and_then(serde_json::Value::as_str),
                Some(observed) if observed == family || observed == "inet"
            ) && chain.get("hook").and_then(serde_json::Value::as_str) == Some("prerouting")
        })
        .collect::<Vec<_>>();
    let Some(docker_priority) = chains
        .iter()
        .filter(|chain| {
            chain.get("family").and_then(serde_json::Value::as_str) == Some(family)
                && chain.get("table").and_then(serde_json::Value::as_str) == Some("docker-bridges")
                && chain.get("name").and_then(serde_json::Value::as_str) == Some(docker_chain)
        })
        .filter_map(|chain| nft_priority(chain.get("prio")?))
        .next()
    else {
        return false;
    };

    for chain in chains {
        if chain.get("family").and_then(serde_json::Value::as_str) == Some(family)
            && chain.get("table").and_then(serde_json::Value::as_str) == Some("docker-bridges")
            && chain.get("name").and_then(serde_json::Value::as_str) == Some(docker_chain)
        {
            continue;
        }
        let Some(priority) = chain.get("prio").and_then(nft_priority) else {
            return false;
        };
        if priority > docker_priority {
            continue;
        }
        if chain.get("policy").and_then(serde_json::Value::as_str) != Some("accept") {
            return false;
        }
        let Some(chain_name) = chain.get("name").and_then(serde_json::Value::as_str) else {
            return false;
        };
        for rule in entries
            .iter()
            .filter_map(|entry| entry.get("rule"))
            .filter(|rule| {
                matches!(
                    rule.get("family").and_then(serde_json::Value::as_str),
                    Some(observed) if observed == family || observed == "inet"
                ) && rule.get("table").and_then(serde_json::Value::as_str)
                    == chain.get("table").and_then(serde_json::Value::as_str)
                    && rule.get("chain").and_then(serde_json::Value::as_str) == Some(chain_name)
            })
        {
            let Some(expressions) = rule.get("expr").and_then(serde_json::Value::as_array) else {
                return false;
            };
            let has_drop = expressions.iter().any(|expression| {
                expression.get("drop").is_some() || expression.get("reject").is_some()
            });
            if has_drop {
                // The publication's original destination: its host address,
                // or (a wildcard publication, verified only with its
                // local-destination proof) one of this host's addresses. A
                // drop matching a literal destination outside it (Docker's
                // own direct-routing drop of the container address) never
                // sees the publication's traffic.
                let original_destination = |destination: IpAddr| match mapping.host_address {
                    Some(host) => destination == host,
                    None => {
                        host_addresses.is_empty()
                            || host_addresses
                                .iter()
                                .any(|network| network.contains(&destination))
                    }
                };
                let host_destination_is_disjoint = {
                    expressions.iter().any(|expression| {
                        let Some(matcher) = expression.get("match") else {
                            return false;
                        };
                        matcher.get("op").and_then(serde_json::Value::as_str) == Some("==")
                            && matcher
                                .pointer("/left/payload/protocol")
                                .and_then(serde_json::Value::as_str)
                                == Some(if family == "ip" { "ip" } else { "ip6" })
                            && matcher
                                .pointer("/left/payload/field")
                                .and_then(serde_json::Value::as_str)
                                == Some("daddr")
                            && matcher
                                .get("right")
                                .and_then(serde_json::Value::as_str)
                                .and_then(|value| value.parse::<IpAddr>().ok())
                                .is_some_and(|destination| !original_destination(destination))
                    })
                };
                if !host_destination_is_disjoint {
                    return false;
                }
            } else if expressions.iter().any(|expression| {
                expression.get("jump").is_some()
                    || expression.get("goto").is_some()
                    || expression.get("vmap").is_some()
                    || expression.get("dnat").is_some()
                    || expression.get("redirect").is_some()
                    || (expression.get("match").is_none()
                        && expression.get("counter").is_none()
                        && expression.get("accept").is_none())
            }) {
                return false;
            }
        }
    }
    true
}

fn nft_priority(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

/// [`nft_json_docker_dnat_with`] knowing none of this host's addresses.
#[cfg(test)]
fn nft_json_docker_dnat(
    document: &serde_json::Value,
    mapping: &DockerNatMapping,
    ingress_interfaces: &std::collections::BTreeSet<String>,
) -> Option<serde_json::Value> {
    nft_json_docker_dnat_with(document, mapping, ingress_interfaces, &[])
}

fn nft_json_docker_dnat_with(
    document: &serde_json::Value,
    mapping: &DockerNatMapping,
    ingress_interfaces: &std::collections::BTreeSet<String>,
    host_addresses: &[ipnet::IpNet],
) -> Option<serde_json::Value> {
    let expected_family = if mapping.targets[0].is_ipv4() {
        "ip"
    } else {
        "ip6"
    };
    let expected_protocol = match mapping.protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
    };
    let observed_hooked_chains = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("chain"))
        .filter(|chain| {
            chain.get("family").and_then(serde_json::Value::as_str) == Some(expected_family)
                && chain.get("table").and_then(serde_json::Value::as_str) == Some("docker-bridges")
                && chain.get("hook").and_then(serde_json::Value::as_str) == Some("prerouting")
                && chain.get("type").and_then(serde_json::Value::as_str) == Some("nat")
        })
        .filter_map(|chain| chain.get("name").and_then(serde_json::Value::as_str))
        .collect::<std::collections::BTreeSet<_>>();
    let hooked_chains = observed_hooked_chains
        .into_iter()
        .filter(|chain| {
            earlier_prerouting_chains_cannot_drop(
                document,
                expected_family,
                mapping,
                chain,
                host_addresses,
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    if hooked_chains.is_empty() {
        return None;
    }
    let nft_entries = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)?;
    let mut reachable_chains = hooked_chains.clone();
    for (index, entry) in nft_entries.iter().enumerate() {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        if rule.get("family").and_then(serde_json::Value::as_str) != Some(expected_family)
            || rule.get("table").and_then(serde_json::Value::as_str) != Some("docker-bridges")
            || !hooked_chains.contains(rule.get("chain").and_then(serde_json::Value::as_str)?)
        {
            continue;
        }
        let chain = rule.get("chain").and_then(serde_json::Value::as_str)?;
        if nft_entries[..index]
            .iter()
            .filter_map(|previous| previous.get("rule"))
            .any(|previous| {
                previous.get("family").and_then(serde_json::Value::as_str) == Some(expected_family)
                    && previous.get("table").and_then(serde_json::Value::as_str)
                        == Some("docker-bridges")
                    && previous.get("chain").and_then(serde_json::Value::as_str) == Some(chain)
                    && previous
                        .get("expr")
                        .and_then(serde_json::Value::as_array)
                        .is_none_or(|expressions| {
                            !nft_predecessor_cannot_shadow(
                                expressions,
                                expected_family,
                                expected_protocol,
                                mapping,
                            )
                        })
            })
        {
            continue;
        }
        let expressions = rule.get("expr").and_then(serde_json::Value::as_array)?;
        let mut local_destination = false;
        let mut jump_target = None;
        let mut supported = true;
        for expression in expressions {
            if let Some(matcher) = expression.get("match") {
                if matcher
                    .pointer("/left/fib/result")
                    .and_then(serde_json::Value::as_str)
                    == Some("type")
                    && matcher
                        .pointer("/left/fib/flags")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|flags| {
                            flags.iter().any(|flag| flag.as_str() == Some("daddr"))
                        })
                    && matcher.get("right").and_then(serde_json::Value::as_str) == Some("local")
                    && matcher.get("op").and_then(serde_json::Value::as_str) == Some("==")
                {
                    local_destination = true;
                } else {
                    supported = false;
                }
            } else if let Some(jump) = expression.get("jump") {
                jump_target = jump.get("target").and_then(serde_json::Value::as_str);
            } else if expression.get("counter").is_none() {
                supported = false;
            }
        }
        if supported && local_destination {
            if let Some(target) = jump_target {
                reachable_chains.insert(target);
            }
        }
    }
    let entries = nft_entries;
    entries.iter().enumerate().find_map(|(index, entry)| {
        let rule = entry.get("rule")?;
        if rule.get("family").and_then(serde_json::Value::as_str) != Some(expected_family) {
            return None;
        }
        if rule.get("table").and_then(serde_json::Value::as_str) != Some("docker-bridges")
            || !reachable_chains.contains(rule.get("chain").and_then(serde_json::Value::as_str)?)
        {
            return None;
        }
        let chain = rule.get("chain").and_then(serde_json::Value::as_str)?;
        if entries[..index]
            .iter()
            .filter_map(|previous| previous.get("rule"))
            .any(|previous| {
                previous.get("family").and_then(serde_json::Value::as_str) == Some(expected_family)
                    && previous.get("table").and_then(serde_json::Value::as_str)
                        == Some("docker-bridges")
                    && previous.get("chain").and_then(serde_json::Value::as_str) == Some(chain)
                    && previous
                        .get("expr")
                        .and_then(serde_json::Value::as_array)
                        .is_none_or(|expressions| {
                            !nft_predecessor_cannot_shadow(
                                expressions,
                                expected_family,
                                expected_protocol,
                                mapping,
                            )
                        })
            })
        {
            return None;
        }
        let expressions = rule.get("expr").and_then(serde_json::Value::as_array)?;
        // A wildcard publication must be translated for local destinations
        // only: every path to the rule's chain passes a `fib daddr type
        // local` guard, or the rule carries that match itself.
        let mut local_only =
            nft_chain_local_only(entries, expected_family, "docker-bridges", chain);
        let mut host_match = true;
        let mut host_predicate_seen = mapping.host_address.is_none();
        let mut protocol_match = false;
        let mut host_port_match = true;
        let mut host_port_predicate_seen = false;
        let mut target_match = true;
        let mut target_predicate_seen = false;
        let mut supported_predicates = true;
        for expression in expressions {
            if let Some(matcher) = expression.get("match") {
                let operator = matcher.get("op").and_then(serde_json::Value::as_str);
                if nft_fib_daddr_local(expression) {
                    local_only = true;
                    continue;
                }
                if matcher
                    .pointer("/left/meta/key")
                    .and_then(serde_json::Value::as_str)
                    == Some("iifname")
                    && operator == Some("!=")
                    && matcher
                        .get("right")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|interface| {
                            ingress_exclusion_admitted(interface, ingress_interfaces, mapping)
                        })
                {
                    continue;
                }
                if matcher
                    .pointer("/left/payload/protocol")
                    .and_then(serde_json::Value::as_str)
                    == Some("ip6")
                    && matcher
                        .pointer("/left/payload/field")
                        .and_then(serde_json::Value::as_str)
                        == Some("saddr")
                    && operator == Some("!=")
                    && matcher
                        .pointer("/right/prefix/addr")
                        .and_then(serde_json::Value::as_str)
                        == Some("fe80::")
                    && matcher
                        .pointer("/right/prefix/len")
                        .and_then(serde_json::Value::as_u64)
                        == Some(10)
                {
                    if !source_exclusion_admitted(mapping, LINK_LOCAL_V6.into()) {
                        supported_predicates = false;
                    }
                    continue;
                }
                if operator != Some("==") {
                    supported_predicates = false;
                    continue;
                }
                let Some(payload) = matcher.pointer("/left/payload") else {
                    supported_predicates = false;
                    continue;
                };
                let field = payload.get("field").and_then(serde_json::Value::as_str);
                let payload_protocol = payload.get("protocol").and_then(serde_json::Value::as_str);
                match (payload_protocol, field) {
                    (Some(family), Some("daddr")) if family == expected_family => {
                        let observed = matcher
                            .get("right")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|value| value.parse::<IpAddr>().ok());
                        host_match &= match mapping.host_address {
                            Some(expected) => observed == Some(expected),
                            None => observed.is_some_and(|address| address.is_unspecified()),
                        };
                        host_predicate_seen = true;
                    }
                    (Some(family), Some("dport")) if family == expected_protocol => {
                        host_port_match &= matcher.get("right").and_then(serde_json::Value::as_u64)
                            == Some(u64::from(mapping.host_port));
                        protocol_match = true;
                        host_port_predicate_seen = true;
                    }
                    _ => supported_predicates = false,
                }
                continue;
            }
            if let Some(dnat) = expression.get("dnat") {
                target_match &= dnat
                    .get("addr")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|value| value.parse::<IpAddr>().ok())
                    .is_some_and(|address| mapping.targets.contains(&address))
                    && dnat.get("port").and_then(serde_json::Value::as_u64)
                        == Some(u64::from(mapping.container_port));
                target_predicate_seen = true;
                continue;
            }
            if expression.get("counter").is_none() {
                supported_predicates = false;
            }
        }
        (supported_predicates
            && (mapping.host_address.is_some() || local_only)
            && host_match
            && host_predicate_seen
            && host_port_match
            && host_port_predicate_seen
            && target_match
            && target_predicate_seen
            && protocol_match)
            .then(|| rule.clone())
    })
}

/// Whether Docker's DNAT may exclude `interface` as ingress (`! -i B`,
/// `iifname != "B"`) and still translate every connection the publication
/// accepts: an exact name, with some other interface the publication is
/// reachable on, and either not one of those interfaces (excluding it
/// excludes nothing reachable) or the target network's own bridge, verified
/// by the caller (`mapping.own_bridge`, a v2 allow's bridge, whose allow
/// excludes it too). Patterns never are.
fn ingress_exclusion_admitted(
    interface: &str,
    ingress_interfaces: &std::collections::BTreeSet<String>,
    mapping: &DockerNatMapping,
) -> bool {
    !interface.is_empty()
        && !interface.contains(['*', '+'])
        && ingress_interfaces
            .iter()
            .any(|candidate| candidate != interface)
        && (!ingress_interfaces.contains(interface)
            || mapping.own_bridge.as_deref() == Some(interface))
}

/// The exact input interfaces an nft rule excludes (`iifname != "B"`).
fn nft_excluded_ingress(rule: &serde_json::Value) -> Vec<String> {
    rule.get("expr")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|expression| expression.get("match"))
        .filter(|matcher| {
            matcher.get("op").and_then(serde_json::Value::as_str) == Some("!=")
                && matcher
                    .pointer("/left/meta/key")
                    .and_then(serde_json::Value::as_str)
                    == Some("iifname")
        })
        .filter_map(|matcher| matcher.get("right").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The exact input interfaces an `iptables-save` rule excludes (`! -i B`).
fn iptables_excluded_ingress(line: &str) -> Vec<String> {
    let tokens = strip_save_counters(line.trim())
        .split_whitespace()
        .collect::<Vec<_>>();
    tokens
        .windows(3)
        .filter(|window| window[0] == "!" && matches!(window[1], "-i" | "--in-interface"))
        .map(|window| window[2].to_owned())
        .collect()
}

/// `fib daddr type local` (`==`): the match Docker guards its publication
/// DNAT with.
fn nft_fib_daddr_local(expression: &serde_json::Value) -> bool {
    let Some(matcher) = expression.get("match") else {
        return false;
    };
    matcher
        .pointer("/left/fib/result")
        .and_then(serde_json::Value::as_str)
        == Some("type")
        && matcher
            .pointer("/left/fib/flags")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|flags| flags.len() == 1 && flags[0].as_str() == Some("daddr"))
        && matcher.get("right").and_then(serde_json::Value::as_str) == Some("local")
        && matcher.get("op").and_then(serde_json::Value::as_str) == Some("==")
}

/// Whether every packet that reaches `chain` of `table` (`family`) has
/// passed `fib daddr type local`, over every control-flow transfer to it.
///
/// A base chain is entered by its hook, so it is never local-only. Every
/// other chain is local-only when it has at least one transfer and each one
/// is a top-level `jump` in a rule of the table, preceded in that rule only
/// by matches and counters, and either guarded by `fib daddr type local`
/// among those matches or made from a chain that is itself local-only
/// (recursively; a cycle proves nothing). A `goto`, a verdict map
/// (anonymous, or named: its map or element object names the chain), a
/// transfer after another statement, or any other object naming the chain
/// as a target is unaccounted, and the chain is not local-only.
fn nft_chain_local_only(
    entries: &[serde_json::Value],
    family: &str,
    table: &str,
    chain: &str,
) -> bool {
    nft_chain_local_only_from(
        entries,
        family,
        table,
        chain,
        &mut std::collections::BTreeSet::new(),
    )
}

fn nft_chain_local_only_from(
    entries: &[serde_json::Value],
    family: &str,
    table: &str,
    chain: &str,
    visiting: &mut std::collections::BTreeSet<String>,
) -> bool {
    if !visiting.insert(chain.to_owned()) {
        return false;
    }
    let proven = nft_transfers_local_only(entries, family, table, chain, visiting);
    visiting.remove(chain);
    proven
}

fn nft_transfers_local_only(
    entries: &[serde_json::Value],
    family: &str,
    table: &str,
    chain: &str,
    visiting: &mut std::collections::BTreeSet<String>,
) -> bool {
    let text = |object: &serde_json::Value, name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let in_table = |object: &serde_json::Value| {
        text(object, "family").as_deref() == Some(family)
            && text(object, "table").as_deref() == Some(table)
    };
    if entries
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .any(|candidate| {
            in_table(candidate)
                && text(candidate, "name").as_deref() == Some(chain)
                && candidate.get("hook").is_some()
        })
    {
        return false;
    }
    let mut transfers = 0_usize;
    for entry in entries {
        let Some((kind, object)) = entry.as_object().and_then(|entry| {
            let mut fields = entry.iter();
            match (fields.next(), fields.next()) {
                (Some(field), None) => Some(field),
                _ => None,
            }
        }) else {
            if nft_names_transfer_to(entry, chain) {
                return false;
            }
            continue;
        };
        // Jumps never leave their table; another table's objects may still
        // name a chain of the same name.
        if !in_table(object) || !nft_names_transfer_to(object, chain) {
            continue;
        }
        if kind != "rule" {
            return false;
        }
        let Some(expressions) = object.get("expr").and_then(serde_json::Value::as_array) else {
            return false;
        };
        let Some(position) = expressions
            .iter()
            .position(|expression| nft_names_transfer_to(expression, chain))
        else {
            return false;
        };
        let (prefix, rest) = expressions.split_at(position);
        let is_plain_jump = rest[0]
            .as_object()
            .is_some_and(|statement| statement.len() == 1)
            && rest[0]
                .pointer("/jump/target")
                .and_then(serde_json::Value::as_str)
                == Some(chain);
        if !is_plain_jump
            || rest[1..]
                .iter()
                .any(|expression| nft_names_transfer_to(expression, chain))
            || !prefix.iter().all(|expression| {
                expression
                    .as_object()
                    .is_some_and(|statement| statement.len() == 1)
                    && (expression.get("match").is_some() || expression.get("counter").is_some())
            })
        {
            return false;
        }
        let guarded = prefix.iter().any(nft_fib_daddr_local);
        if !guarded {
            let Some(source) = text(object, "chain") else {
                return false;
            };
            if !nft_chain_local_only_from(entries, family, table, &source, visiting) {
                return false;
            }
        }
        transfers += 1;
    }
    transfers > 0
}

/// Whether `value` names `chain` as a `jump` or `goto` target anywhere in
/// it (a statement, a verdict map's data, a map's elements).
fn nft_names_transfer_to(value: &serde_json::Value, chain: &str) -> bool {
    match value {
        serde_json::Value::Object(object) => object.iter().any(|(key, inner)| {
            (matches!(key.as_str(), "jump" | "goto")
                && inner.get("target").and_then(serde_json::Value::as_str) == Some(chain))
                || nft_names_transfer_to(inner, chain)
        }),
        serde_json::Value::Array(values) => values
            .iter()
            .any(|inner| nft_names_transfer_to(inner, chain)),
        _ => false,
    }
}

/// Whether, in an `iptables-save` nat dump, every transfer to `DOCKER`
/// translates local destinations only: each is a `-j DOCKER` from
/// `PREROUTING` or `OUTPUT` (the hooks Docker guards) carrying `-m addrtype
/// --dst-type LOCAL` without negation, and at least one is from
/// `PREROUTING`. A `goto`, a transfer from any other chain (an intermediate
/// user chain), or an unguarded or negated jump is unaccounted.
fn iptables_docker_local_only(saved_nat: &str) -> bool {
    let mut table = "nat";
    let mut prerouting = false;
    for line in saved_nat.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            table = name;
            continue;
        }
        if table != "nat" {
            continue;
        }
        let tokens = strip_save_counters(line)
            .split_whitespace()
            .collect::<Vec<_>>();
        if tokens.first() != Some(&"-A") {
            continue;
        }
        let transfers = tokens
            .windows(2)
            .filter(|pair| pair[1] == "DOCKER")
            .map(|pair| pair[0])
            .filter(|flag| matches!(*flag, "-j" | "--jump" | "-g" | "--goto"))
            .collect::<Vec<_>>();
        if transfers.is_empty() {
            continue;
        }
        let source = tokens.get(1).copied();
        let guarded = tokens
            .windows(3)
            .any(|window| window[0] != "!" && window[1] == "--dst-type" && window[2] == "LOCAL")
            && tokens
                .windows(2)
                .any(|pair| matches!(pair[0], "-m" | "--match") && pair[1] == "addrtype")
            && !tokens
                .windows(2)
                .any(|pair| pair[0] == "!" && pair[1] == "--dst-type");
        if transfers
            .iter()
            .any(|flag| !matches!(*flag, "-j" | "--jump"))
            || !matches!(source, Some("PREROUTING" | "OUTPUT"))
            || !guarded
        {
            return false;
        }
        prerouting |= source == Some("PREROUTING");
    }
    prerouting
}

fn iptables_save_docker_dnat(
    contents: &str,
    mapping: &DockerNatMapping,
    local_destination_verified: bool,
    ingress_interfaces: &std::collections::BTreeSet<String>,
) -> Option<String> {
    let expected_protocol = match mapping.protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
    };
    let mut declared_chains = std::collections::BTreeSet::new();
    for line in contents.lines() {
        if let Some(chain) = line
            .strip_prefix(':')
            .and_then(|line| line.split_whitespace().next())
        {
            declared_chains.insert(chain);
        }
    }
    if !declared_chains.contains("PREROUTING")
        || !declared_chains.contains("DOCKER")
        || !iptables_prerouting_path_admits(contents, mapping, local_destination_verified)
        || (mapping.host_address.is_none() && !iptables_docker_local_only(contents))
    {
        return None;
    }

    let mut shadowed = false;
    contents.lines().find_map(|line| {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.first() != Some(&"-A") || tokens.get(1) != Some(&"DOCKER") {
            return None;
        }
        let mut destination = None;
        let mut protocol = None;
        let mut host_port = None;
        let mut target = None;
        let mut jump = None;
        let mut predicates_supported = true;
        // An exclusion this publication does not admit (`! -i` another
        // network's bridge): the rule is not this publication's, but the
        // exclusion only narrows it, so the rest is still read and a
        // disjoint port or address still proves it cannot shadow.
        let mut foreign_exclusion = false;
        let mut index = 2;
        while index < tokens.len() {
            if tokens[index] == "!" {
                match tokens.get(index + 1).copied() {
                    Some("-i") => {
                        let Some(interface) = tokens.get(index + 2) else {
                            predicates_supported = false;
                            break;
                        };
                        foreign_exclusion |=
                            !ingress_exclusion_admitted(interface, ingress_interfaces, mapping);
                    }
                    Some("-s" | "--source") => {
                        let Some(excluded_source) = tokens
                            .get(index + 2)
                            .and_then(|value| value.parse::<ipnet::IpNet>().ok())
                        else {
                            predicates_supported = false;
                            break;
                        };
                        if !source_exclusion_admitted(mapping, excluded_source) {
                            predicates_supported = false;
                            break;
                        }
                    }
                    _ => {
                        predicates_supported = false;
                        break;
                    }
                }
                index += 3;
                continue;
            }
            let Some(value) = tokens.get(index + 1).copied() else {
                predicates_supported = false;
                break;
            };
            match tokens[index] {
                "-d" | "--destination" if destination.is_none() => destination = Some(value),
                "-p" | "--protocol" if protocol.is_none() => protocol = Some(value),
                "--dport" if host_port.is_none() => match value.parse::<u16>() {
                    Ok(port) => host_port = Some(port),
                    Err(_) => predicates_supported = false,
                },
                "-j" | "--jump" | "-g" | "--goto" if jump.is_none() => jump = Some(value),
                "--to-destination" if target.is_none() => target = Some(value),
                "-m" | "--match" if value == "tcp" || value == "udp" => {}
                "-i" | "--in-interface"
                    if !value.contains(['+', '*'])
                        && !ingress_interfaces.is_empty()
                        && ingress_interfaces
                            .iter()
                            .all(|candidate| candidate == value) => {}
                _ => predicates_supported = false,
            }
            index += 2;
        }
        let destination_matches = match (mapping.host_address, destination) {
            (Some(expected), Some(value)) => {
                value.parse::<IpAddr>().ok() == Some(expected)
                    || value.parse::<ipnet::IpNet>().is_ok_and(|network| {
                        network.addr() == expected
                            && network.prefix_len() == if expected.is_ipv4() { 32 } else { 128 }
                    })
            }
            (None, None) => true,
            (None, Some(value)) => value
                .parse::<ipnet::IpNet>()
                .is_ok_and(|network| network.addr().is_unspecified() && network.prefix_len() == 0),
            (Some(_), None) => false,
        };
        let target_matches = target
            .and_then(parse_nat_target)
            .is_some_and(|(address, port)| {
                mapping.targets.contains(&address) && port == mapping.container_port
            });
        let matches_mapping = predicates_supported
            && !foreign_exclusion
            && destination_matches
            && protocol == Some(expected_protocol)
            && host_port == Some(mapping.host_port)
            && jump == Some("DNAT")
            && target_matches;
        if matches_mapping {
            return (!shadowed).then(|| line.to_owned());
        }
        if !predicates_supported
            || ((jump.is_some() || foreign_exclusion)
                && !iptables_rule_provably_disjoint(
                    destination,
                    protocol,
                    host_port,
                    expected_protocol,
                    mapping,
                ))
        {
            // Any earlier jump, return, or verdict in the user chain may
            // shadow the matching DNAT entry for this packet, unless every
            // token parsed and a predicate proves it cannot match.
            shadowed = true;
        }
        None
    })
}

fn iptables_prerouting_path_admits(
    contents: &str,
    mapping: &DockerNatMapping,
    local_destination_verified: bool,
) -> bool {
    let mut saw_prior_rule = false;
    for line in contents.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.first() != Some(&"-A") || tokens.get(1) != Some(&"PREROUTING") {
            continue;
        }
        if iptables_prerouting_jump_admits(&tokens, mapping, local_destination_verified) {
            return !saw_prior_rule;
        }
        // Any preceding PREROUTING rule may have a terminal target or a
        // conditional transfer we cannot prove harmless for this publication.
        saw_prior_rule = true;
    }
    false
}

fn iptables_prerouting_jump_admits(
    tokens: &[&str],
    mapping: &DockerNatMapping,
    local_destination_verified: bool,
) -> bool {
    let expected_protocol = match mapping.protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
    };
    let mut jump_is_docker = false;
    let mut addrtype_module = false;
    let mut local_type_match = false;
    let mut index = 2;
    while index < tokens.len() {
        let token = tokens[index];
        if token == "!" {
            return false;
        }
        let Some(value) = tokens.get(index + 1).copied() else {
            return false;
        };
        match token {
            "-j" | "--jump" => jump_is_docker = value == "DOCKER",
            "-d" | "--destination" => {
                if !iptables_destination_matches(value, mapping) {
                    return false;
                }
            }
            "-p" | "--protocol" => {
                if value != expected_protocol {
                    return false;
                }
            }
            "--dport" => {
                if value.parse::<u16>().ok() != Some(mapping.host_port) {
                    return false;
                }
            }
            "-m" | "--match" => {
                if value == "addrtype" {
                    addrtype_module = true;
                } else if value != "tcp" && value != "udp" {
                    return false;
                }
            }
            "--dst-type" => {
                if !addrtype_module || value != "LOCAL" || !local_destination_verified {
                    return false;
                }
                local_type_match = true;
            }
            _ => return false,
        }
        index += 2;
    }
    // A wildcard publication must be translated for local destinations
    // only: its jump needs the `--dst-type LOCAL` guard Docker emits.
    jump_is_docker
        && (!addrtype_module || local_type_match)
        && (mapping.host_address.is_some() || local_type_match)
}

fn iptables_destination_matches(value: &str, mapping: &DockerNatMapping) -> bool {
    let network = value
        .parse::<ipnet::IpNet>()
        .ok()
        .or_else(|| value.parse::<IpAddr>().ok().map(ipnet::IpNet::from));
    match (mapping.host_address, network) {
        (Some(address), Some(network)) => network.contains(&address),
        (None, Some(network)) => network.addr().is_unspecified() && network.prefix_len() == 0,
        _ => false,
    }
}

/// An address and port from `--to-destination`. IPv6 must be bracketed to
/// carry a port (`[addr]:port`); an unbracketed IPv6 value is an address
/// only, so `fd00::1:8080` is never read as address `fd00::1`, port 8080.
/// Ranges and address-only values return `None`.
fn parse_nat_target(value: &str) -> Option<(IpAddr, u16)> {
    if let Some(bracketed) = value.strip_prefix('[') {
        let (address, port) = bracketed.split_once("]:")?;
        let address = address.parse::<std::net::Ipv6Addr>().ok()?;
        return Some((IpAddr::V6(address), port.parse().ok()?));
    }
    let (address, port) = value.rsplit_once(':')?;
    if address.contains(':') {
        return None;
    }
    let address = address.parse::<std::net::Ipv4Addr>().ok()?;
    Some((IpAddr::V4(address), port.parse().ok()?))
}

/// Every destination NAT of Docker's shape in `captured`'s Docker chains
/// (`iptables-save`'s nat `DOCKER` chain and the native `docker-bridges`
/// table), as the mapping that would verify it. Only candidates: each is
/// accepted only when [`verify_docker_nat_captured`] verifies it. Docker is
/// not asked, so a rule's target is not known to be a container's.
pub fn docker_dnat_candidates(
    captured: &CapturedFirewall,
) -> Result<Vec<DockerNatMapping>, FirewallObservationError> {
    let mut candidates = Vec::new();
    let mut add = |protocol: Option<&str>,
                   host_address: Option<IpAddr>,
                   host_port: Option<u16>,
                   target: Option<(IpAddr, u16)>,
                   excluded: Vec<String>| {
        let protocol = match protocol {
            Some("tcp") => TransportProtocol::Tcp,
            Some("udp") => TransportProtocol::Udp,
            _ => return,
        };
        let (Some(host_port), Some((target, container_port))) = (host_port, target) else {
            return;
        };
        let mapping = DockerNatMapping {
            own_bridge: match excluded.as_slice() {
                [bridge] => Some(bridge.clone()),
                _ => None,
            },
            host_address: host_address.filter(|address| !address.is_unspecified()),
            host_port,
            protocol,
            container_port,
            source_subnets: Vec::new(),
            targets: vec![target],
            link_local_to_input: true,
        };
        if !candidates.contains(&mapping) {
            candidates.push(mapping);
        }
    };
    for program in ["iptables-save", "ip6tables-save"] {
        let saved = nat_dump(captured, program)?;
        let mut table = "nat";
        for line in saved.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix('*') {
                table = name;
                continue;
            }
            let tokens = strip_save_counters(line)
                .split_whitespace()
                .collect::<Vec<_>>();
            if table != "nat" || tokens.get(..2) != Some(&["-A", "DOCKER"][..]) {
                continue;
            }
            let value = |flag: &str| {
                tokens
                    .windows(2)
                    .find(|pair| pair[0] == flag)
                    .map(|pair| pair[1])
            };
            add(
                value("-p"),
                value("-d")
                    .and_then(|address| address.parse::<ipnet::IpNet>().ok())
                    .map(|network| network.addr()),
                value("--dport").and_then(|port| port.parse().ok()),
                value("--to-destination").and_then(parse_nat_target),
                iptables_excluded_ingress(line),
            );
        }
    }
    let listing = captured.listing()?;
    for rule in listing
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("rule"))
        .filter(|rule| rule["table"].as_str() == Some("docker-bridges"))
    {
        let expressions = rule["expr"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let payload = |field: &str| {
            expressions.iter().find_map(|expression| {
                let matcher = expression.get("match")?;
                (matcher.pointer("/left/payload/field")?.as_str() == Some(field)).then(|| {
                    (
                        matcher
                            .pointer("/left/payload/protocol")
                            .and_then(serde_json::Value::as_str),
                        matcher.get("right"),
                    )
                })
            })
        };
        let dport = payload("dport");
        let daddr = payload("daddr");
        let target = expressions.iter().find_map(|expression| {
            let dnat = expression.get("dnat")?;
            Some((
                dnat.get("addr")?.as_str()?.parse::<IpAddr>().ok()?,
                u16::try_from(dnat.get("port")?.as_u64()?).ok()?,
            ))
        });
        add(
            dport.and_then(|(protocol, _)| protocol),
            daddr.and_then(|(_, right)| right?.as_str()?.parse::<IpAddr>().ok()),
            dport.and_then(|(_, right)| u16::try_from(right?.as_u64()?).ok()),
            target,
            nft_excluded_ingress(rule),
        );
    }
    Ok(candidates)
}

/// The verified DNAT occurrences located in one listing: native rules by
/// table, chain, and handle; iptables-nft rules also by their position in
/// their chain, as the frontend dump lists them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct VerifiedOccurrences {
    nft: std::collections::BTreeSet<(String, String, String, u64)>,
    saved: std::collections::BTreeSet<(String, usize)>,
    /// Exempt every single translation to the mapping's own target, by
    /// its target alone (the historical reading for publication drops).
    by_target: bool,
}

impl VerifiedOccurrences {
    pub(crate) fn locate(
        document: &serde_json::Value,
        verified: &[manyfw_core::backend::VerifiedDnat],
    ) -> Self {
        let mut occurrences = Self::default();
        let rules = document
            .get("nftables")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("rule"))
            .collect::<Vec<_>>();
        for identity in verified {
            occurrences.nft.insert((
                identity.table_family.clone(),
                identity.table.clone(),
                identity.chain.clone(),
                identity.handle,
            ));
            if identity.table == "nat" {
                let position = rules
                    .iter()
                    .filter(|rule| {
                        rule.get("family").and_then(serde_json::Value::as_str)
                            == Some(identity.table_family.as_str())
                            && rule.get("table").and_then(serde_json::Value::as_str) == Some("nat")
                            && rule.get("chain").and_then(serde_json::Value::as_str)
                                == Some(identity.chain.as_str())
                    })
                    .position(|rule| {
                        rule.get("handle").and_then(serde_json::Value::as_u64)
                            == Some(identity.handle)
                    });
                if let Some(position) = position {
                    occurrences.saved.insert((identity.chain.clone(), position));
                }
            }
        }
        occurrences
    }
}

/// Which translations to the mapping's own container target are the
/// publication's own, and so not conflicts.
#[derive(Debug, Clone, Copy)]
pub enum OwnTranslation<'a> {
    /// Only the verifier's located occurrences (schema v2 allows: another
    /// rule translating to the same target is another translation).
    Identity(&'a [manyfw_core::backend::VerifiedDnat]),
    /// Every single translation to the mapping's own target and port, by
    /// that target (publication drops, the historical reading: the drop
    /// covers the same service whichever manager translated to it).
    Target,
}

fn conflicting_port_translations_with(
    family: AddressFamily,
    mapping: &DockerNatMapping,
    own: OwnTranslation<'_>,
    runner: &impl ReadOnlyRunner,
) -> Result<Vec<String>, FirewallObservationError> {
    let nft = runner.run("nft", &["-j", "list", "ruleset"])?;
    let document: serde_json::Value =
        serde_json::from_slice(&nft).map_err(|_| FirewallObservationError::Failed {
            program: "nft",
            code: None,
        })?;
    let (save_program, legacy_program) = match family {
        AddressFamily::Ipv4 => ("iptables-save", "iptables-legacy-save"),
        AddressFamily::Ipv6 => ("ip6tables-save", "ip6tables-legacy-save"),
    };
    let saved = nat_dump(runner, save_program)?;
    let saved = saved.as_str();
    let mut occurrences = match own {
        OwnTranslation::Identity(verified) => VerifiedOccurrences::locate(&document, verified),
        OwnTranslation::Target => VerifiedOccurrences {
            by_target: true,
            ..VerifiedOccurrences::default()
        },
    };
    if occurrences.by_target {
        // Every nat rule position counts as the publication's own when it
        // translates to the mapping's target.
        let mut positions = BTreeMap::<String, usize>::new();
        for line in saved.lines().map(str::trim).map(strip_save_counters) {
            if let Some(chain) = line
                .strip_prefix("-A ")
                .and_then(|rest| rest.split_whitespace().next())
            {
                let position = positions.entry(chain.to_owned()).or_default();
                occurrences.saved.insert((chain.to_owned(), *position));
                *position += 1;
            }
        }
    }
    let mut conflicts = nft_translation_conflicts(
        &document,
        family,
        mapping,
        saved,
        save_program,
        &occurrences,
    );
    conflicts.extend(iptables_translation_conflicts(
        saved,
        save_program,
        mapping,
        &occurrences.saved,
    ));
    if runner
        .legacy_table_names(family)?
        .is_some_and(|tables| tables.iter().any(|table| table == "nat"))
    {
        let legacy = runner.run(legacy_program, &["-c"])?;
        let legacy =
            std::str::from_utf8(&legacy).map_err(|_| FirewallObservationError::Failed {
                program: legacy_program,
                code: None,
            })?;
        // A legacy rule is never Docker's verified mapping (an active
        // legacy nat table fails the verifier).
        conflicts.extend(iptables_translation_conflicts(
            legacy,
            legacy_program,
            mapping,
            &std::collections::BTreeSet::new(),
        ));
    }
    Ok(conflicts)
}

fn transport_name(protocol: TransportProtocol) -> &'static str {
    match protocol {
        TransportProtocol::Tcp => "tcp",
        TransportProtocol::Udp => "udp",
    }
}

/// The transport protocol a protocol match names, when it is one that
/// identifies the transport itself. Extension headers (hop-by-hop, routing,
/// fragment, ESP/AH, destination options, mobility), unknown names, and
/// named sets return `None`: they never prove the transport differs.
fn known_transport(value: &str) -> Option<&'static str> {
    Some(match value.to_ascii_lowercase().as_str() {
        "tcp" | "6" => "tcp",
        "udp" | "17" => "udp",
        "icmp" | "1" => "icmp",
        "icmpv6" | "ipv6-icmp" | "58" => "icmpv6",
        "sctp" | "132" => "sctp",
        "udplite" | "136" => "udplite",
        "dccp" | "33" => "dccp",
        "gre" | "47" => "gre",
        _ => return None,
    })
}

/// Translations visible in nft JSON. A native `dnat`/`redirect` is judged
/// from its own predicates. An xtables target (`DNAT`, `REDIRECT`,
/// `NETMAP`) shows only its opaque name there; in this family's iptables-nft
/// `nat` table it is judged from `saved` (the matching `iptables-save -t
/// nat` dump) only when it correlates with a rule in that dump (same chain
/// and position, same target, consistent protocol and port). Any other xt
/// translation conflicts.
fn nft_translation_conflicts(
    document: &serde_json::Value,
    family: AddressFamily,
    mapping: &DockerNatMapping,
    saved: &str,
    save_program: &str,
    verified: &VerifiedOccurrences,
) -> Vec<String> {
    let Some(entries) = document
        .get("nftables")
        .and_then(serde_json::Value::as_array)
    else {
        return vec!["nft ruleset listing has no object list".into()];
    };
    let frontend_family = match family {
        AddressFamily::Ipv4 => "ip",
        AddressFamily::Ipv6 => "ip6",
    };
    let saved_rules = saved_nat_translations(saved);
    let mut xt_position = BTreeMap::<String, usize>::new();
    let mut conflicts = Vec::new();
    for rule in entries.iter().filter_map(|entry| entry.get("rule")) {
        let field = |name| {
            rule.get(name)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
        };
        let (rule_family, table, chain) = (field("family"), field("table"), field("chain"));
        if rule_family == "inet" && table == "manyfw" {
            continue;
        }
        match (rule_family, family) {
            ("ip", AddressFamily::Ipv6) | ("ip6", AddressFamily::Ipv4) => continue,
            _ => {}
        }
        let Some(expressions) = rule.get("expr").and_then(serde_json::Value::as_array) else {
            // Without readable statements a translation cannot be ruled out.
            if nft_translation_kind(rule).is_some() {
                conflicts.push(format!(
                    "nft {rule_family} {table} {chain}: unreadable translation"
                ));
            }
            continue;
        };
        let kinds = expressions
            .iter()
            .filter_map(nft_translation_kind)
            .collect::<Vec<_>>();
        let Some(&kind) = kinds.first() else {
            continue;
        };
        if let Some(target) = kind.strip_suffix(" target") {
            let correlated =
                rule_family == frontend_family && table == "nat" && kinds.len() == 1 && {
                    let position = xt_position.entry(chain.to_owned()).or_default();
                    let candidate = saved_rules
                        .iter()
                        .filter(|saved| saved.chain == chain)
                        .nth(*position);
                    *position += 1;
                    candidate.is_some_and(|saved| {
                        saved.target == target && xt_predicates_consistent(expressions, saved)
                    })
                };
            if !correlated {
                conflicts.push(format!(
                    "nft {rule_family} {table} {chain}: {kind} with no corresponding rule in {save_program}"
                ));
            }
            continue;
        }
        let verified_rule = rule
            .get("handle")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|handle| {
                verified.nft.contains(&(
                    rule_family.to_owned(),
                    table.to_owned(),
                    chain.to_owned(),
                    handle,
                ))
            });
        if !nft_translation_may_apply(expressions, mapping, verified.by_target || verified_rule) {
            continue;
        }
        conflicts.push(format!("nft {rule_family} {table} {chain}: {kind}"));
    }
    conflicts
}

/// The xt rule's readable `tcp`/`udp dport` literal, if any, agrees with the
/// dump rule it is correlated with.
fn xt_predicates_consistent(expressions: &[serde_json::Value], saved: &SavedTranslation) -> bool {
    expressions.iter().all(|expression| {
        let Some(matcher) = expression.get("match") else {
            return true;
        };
        let protocol = matcher
            .pointer("/left/payload/protocol")
            .and_then(serde_json::Value::as_str);
        let field = matcher
            .pointer("/left/payload/field")
            .and_then(serde_json::Value::as_str);
        match (protocol, field) {
            (Some(transport @ ("tcp" | "udp")), Some("dport")) => {
                saved.protocol.as_deref() == Some(transport)
                    && matcher
                        .get("right")
                        .and_then(serde_json::Value::as_u64)
                        .is_none_or(|port| {
                            saved.dport.as_deref() == Some(port.to_string().as_str())
                        })
            }
            _ => true,
        }
    })
}

/// The translation statement in `value`, searched at any depth.
fn nft_translation_kind(value: &serde_json::Value) -> Option<&'static str> {
    match value {
        serde_json::Value::Object(map) => map.iter().find_map(|(key, nested)| match key.as_str() {
            "dnat" => Some("dnat"),
            "redirect" => Some("redirect"),
            "xt" => match nested.get("name").and_then(serde_json::Value::as_str) {
                Some("DNAT") => Some("DNAT target"),
                Some("REDIRECT") => Some("REDIRECT target"),
                Some("NETMAP") => Some("NETMAP target"),
                _ => None,
            },
            _ => nft_translation_kind(nested),
        }),
        serde_json::Value::Array(items) => items.iter().find_map(nft_translation_kind),
        _ => None,
    }
}

/// False only when the rule provably cannot translate the mapping's
/// connections, or is the NAT verifier's own occurrence of the mapping
/// (`verified_rule`: this rule, by identity) as a single translation to the
/// mapping's target. Another rule translating to the same target is not
/// exempt: it may translate other original destinations.
fn nft_translation_may_apply(
    expressions: &[serde_json::Value],
    mapping: &DockerNatMapping,
    verified_rule: bool,
) -> bool {
    let expected = transport_name(mapping.protocol);
    let mut translations = 0;
    let mut own_target = false;
    let mut excluded = false;
    let mut before_translation = true;
    for expression in expressions {
        let Some(object) = expression.as_object().filter(|object| object.len() == 1) else {
            return true;
        };
        if nft_translation_kind(expression).is_some() {
            translations += 1;
            before_translation = false;
            own_target = expression.get("dnat").is_some_and(|dnat| {
                dnat.get("addr")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|address| address.parse::<IpAddr>().ok())
                    .is_some_and(|address| mapping.targets.contains(&address))
                    && dnat.get("port").and_then(serde_json::Value::as_u64)
                        == Some(u64::from(mapping.container_port))
            });
            continue;
        }
        let Some(matcher) = object.get("match").filter(|_| before_translation) else {
            continue;
        };
        if !matches!(
            matcher.get("op").and_then(serde_json::Value::as_str),
            Some("==" | "in")
        ) {
            continue;
        }
        let right = matcher.get("right");
        let protocol = matcher
            .pointer("/left/payload/protocol")
            .and_then(serde_json::Value::as_str);
        let field = matcher
            .pointer("/left/payload/field")
            .and_then(serde_json::Value::as_str);
        let meta = matcher
            .pointer("/left/meta/key")
            .and_then(serde_json::Value::as_str);
        match (protocol, field, meta) {
            // A transport header match implies that transport: nft adds the
            // `meta l4proto`/`ip protocol` dependency for it.
            (Some(transport @ ("tcp" | "udp")), Some("dport"), _) => {
                excluded |= transport != expected
                    || right.is_some_and(|ports| nft_ports_exclude(ports, mapping.host_port));
            }
            (Some("th"), Some("dport"), _) => {
                excluded |= right.is_some_and(|ports| nft_ports_exclude(ports, mapping.host_port));
            }
            (Some(transport @ ("tcp" | "udp")), Some(_), _) => excluded |= transport != expected,
            // `ip protocol` and `meta l4proto` name the transport. `ip6
            // nexthdr` names only the first header after IPv6, which may be
            // an extension header in front of the transport: it never
            // excludes.
            (Some("ip"), Some("protocol"), _) | (_, _, Some("l4proto")) => {
                excluded |= right.is_some_and(|value| nft_protocols_exclude(value, expected));
            }
            _ => {}
        }
    }
    let only_own_translation = verified_rule && translations == 1 && own_target;
    !(excluded || only_own_translation)
}

/// True only when every listed port is known and none is `port`.
fn nft_ports_exclude(value: &serde_json::Value, port: u16) -> bool {
    let port = u64::from(port);
    let single = |value: &serde_json::Value| -> Option<bool> {
        if let Some(number) = value.as_u64() {
            return Some(number != port);
        }
        let range = value.get("range")?.as_array()?;
        let (start, end) = (range.first()?.as_u64()?, range.get(1)?.as_u64()?);
        Some(!(start..=end).contains(&port))
    };
    match value.get("set").and_then(serde_json::Value::as_array) {
        Some(members) => {
            !members.is_empty() && members.iter().all(|member| single(member).unwrap_or(false))
        }
        None => single(value).unwrap_or(false),
    }
}

/// True only when every listed protocol is a known transport and none is
/// `expected`.
fn nft_protocols_exclude(value: &serde_json::Value, expected: &str) -> bool {
    let single = |value: &serde_json::Value| -> Option<bool> {
        let name = match value {
            serde_json::Value::String(name) => name.clone(),
            serde_json::Value::Number(number) => number.as_u64()?.to_string(),
            _ => return None,
        };
        known_transport(&name).map(|transport| transport != expected)
    };
    match value.get("set").and_then(serde_json::Value::as_array) {
        Some(members) => {
            !members.is_empty() && members.iter().all(|member| single(member).unwrap_or(false))
        }
        None => single(value).unwrap_or(false),
    }
}

/// One option of an `iptables-save` rule with its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
struct XtOption {
    name: String,
    negated: bool,
    args: Vec<String>,
}

/// Parses a rule line into options, each consuming its own arguments, so a
/// value is never read as an option. Quoted tokens are always data (an
/// argument), never an option or a negation. A leading `[packets:bytes]`
/// counter is skipped. `!` negates the option that follows it, which is how
/// iptables-save prints every negation. Returns `None` for a line that does
/// not parse: an unterminated quote, a value with no option before it, or a
/// `!` not followed by an option.
fn parse_xt_options(line: &str) -> Option<Vec<XtOption>> {
    let mut tokens = tokenize_iptables_save_line(line)?.into_iter().peekable();
    if tokens
        .peek()
        .is_some_and(|(token, quoted)| !quoted && token.starts_with('[') && token.ends_with(']'))
    {
        tokens.next();
    }
    let is_option =
        |token: &str, quoted: bool| !quoted && token.len() > 1 && token.starts_with('-');
    let mut options: Vec<XtOption> = Vec::new();
    let mut pending_negation = false;
    for (token, quoted) in tokens {
        if !quoted && token == "!" {
            if pending_negation {
                return None;
            }
            pending_negation = true;
            continue;
        }
        if is_option(&token, quoted) {
            options.push(XtOption {
                name: token,
                negated: std::mem::take(&mut pending_negation),
                args: Vec::new(),
            });
            continue;
        }
        if pending_negation {
            return None;
        }
        options.last_mut()?.args.push(token);
    }
    (!pending_negation).then_some(options)
}

/// A destination-translation rule of a `nat` table dump.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedTranslation {
    chain: String,
    target: String,
    /// Known transport of an unnegated `-p`, if any.
    protocol: Option<String>,
    /// Unnegated destination port (list), if any.
    dport: Option<String>,
    options: Vec<XtOption>,
}

fn single_arg(option: &XtOption) -> Option<&str> {
    match option.args.as_slice() {
        [value] => Some(value.as_str()),
        _ => None,
    }
}

/// Parses one dump line; `Err(())` when it does not parse.
fn saved_translation(line: &str) -> Result<Option<SavedTranslation>, ()> {
    let options = parse_xt_options(line).ok_or(())?;
    let named = |names: &[&str]| {
        options
            .iter()
            .find(|option| names.contains(&option.name.as_str()))
    };
    let Some(target) = named(&["-j", "--jump"]).and_then(single_arg) else {
        return Ok(None);
    };
    if !matches!(target, "DNAT" | "REDIRECT" | "NETMAP") {
        return Ok(None);
    }
    let protocol = named(&["-p", "--protocol"])
        .filter(|option| !option.negated)
        .and_then(single_arg)
        .map(str::to_owned);
    let dport = named(&[
        "--dport",
        "--destination-port",
        "--dports",
        "--destination-ports",
    ])
    .filter(|option| !option.negated)
    .and_then(single_arg)
    .map(str::to_owned);
    Ok(Some(SavedTranslation {
        chain: named(&["-A", "--append"])
            .and_then(single_arg)
            .unwrap_or("unknown")
            .to_owned(),
        target: target.to_owned(),
        protocol: protocol
            .as_deref()
            .map(|value| known_transport(value).unwrap_or(value).to_owned()),
        dport,
        options,
    }))
}

/// The parseable translation rules of the `nat` table, in order.
fn saved_nat_translations(contents: &str) -> Vec<SavedTranslation> {
    let mut table = "nat";
    let mut rules = Vec::new();
    for line in contents.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            table = name;
            continue;
        }
        if table != "nat" || line.is_empty() || line.starts_with(['#', ':']) || line == "COMMIT" {
            continue;
        }
        if let Ok(Some(rule)) = saved_translation(line) {
            rules.push(rule);
        }
    }
    rules
}

/// `DNAT`, `REDIRECT`, and `NETMAP` rules of the `nat` table in an
/// `iptables-save` dump (with or without `[packets:bytes]` counters).
fn iptables_translation_conflicts(
    contents: &str,
    program: &str,
    mapping: &DockerNatMapping,
    verified_positions: &std::collections::BTreeSet<(String, usize)>,
) -> Vec<String> {
    let mut conflicts = Vec::new();
    // Each nat rule's position in its chain, as the listing orders them.
    let mut positions = BTreeMap::<String, usize>::new();
    // `iptables-save -t nat` prints only the nat table; a full dump names
    // each table before its rules.
    let mut table = "nat";
    for line in contents.lines().map(str::trim) {
        if line.starts_with('#') {
            if line.contains("incompatible") {
                conflicts.push(format!("{program}: a table it cannot represent ({line})"));
            }
            continue;
        }
        if let Some(name) = line.strip_prefix('*') {
            table = name;
            continue;
        }
        if table != "nat" || line.is_empty() || line.starts_with(':') || line == "COMMIT" {
            continue;
        }
        let verified = line
            .strip_prefix("-A ")
            .and_then(|rest| rest.split_whitespace().next())
            .is_some_and(|chain| {
                let position = positions.entry(chain.to_owned()).or_default();
                let at = *position;
                *position += 1;
                verified_positions.contains(&(chain.to_owned(), at))
            });
        match saved_translation(line) {
            Err(()) => {
                if ["DNAT", "REDIRECT", "NETMAP"]
                    .iter()
                    .any(|target| line.contains(target))
                {
                    conflicts.push(format!("{program} nat: unreadable rule {line}"));
                }
            }
            Ok(Some(rule)) if iptables_translation_may_apply(&rule, mapping, verified) => {
                conflicts.push(format!(
                    "{program} nat {}: {} target",
                    rule.chain, rule.target
                ));
            }
            Ok(_) => {}
        }
    }
    conflicts
}

fn iptables_translation_may_apply(
    rule: &SavedTranslation,
    mapping: &DockerNatMapping,
    verified: bool,
) -> bool {
    let expected = transport_name(mapping.protocol);
    // Only a known transport protocol excludes; `all`, an extension header,
    // or an unknown name does not.
    let protocol_excludes = rule
        .protocol
        .as_deref()
        .and_then(known_transport)
        .is_some_and(|transport| transport != expected);
    let port_excludes = rule
        .dport
        .as_deref()
        .is_some_and(|ports| iptables_ports_exclude(ports, mapping.host_port));
    // Exactly one `--to-destination`, an address and port of the mapping's
    // own target (the fields the NAT verifier reads).
    let destinations = rule
        .options
        .iter()
        .filter(|option| option.name == "--to-destination")
        .collect::<Vec<_>>();
    // Only at the verifier's own occurrence (by position).
    let own_target = verified
        && rule.target == "DNAT"
        && matches!(destinations.as_slice(), [destination]
        if !destination.negated
            && single_arg(destination).and_then(parse_nat_target).is_some_and(|(address, port)| {
                mapping.targets.contains(&address) && port == mapping.container_port
            }));
    !(protocol_excludes || port_excludes || own_target)
}

/// True only when every listed port or `a:b` range is known and none
/// contains `port` (comma lists are multiport syntax).
fn iptables_ports_exclude(value: &str, port: u16) -> bool {
    value.split(',').all(|item| {
        let (start, end) = item.split_once(':').unwrap_or((item, item));
        match (start.parse::<u16>(), end.parse::<u16>()) {
            (Ok(start), Ok(end)) => !(start..=end).contains(&port),
            _ => false,
        }
    })
}

/// Observe active xtables-legacy state using kernel table names and fixed
/// read-only save commands. Unknown active state is returned as a limitation.
pub fn observe_legacy_firewall() -> LegacyFirewallObservation {
    let (rules, chains, limitations, diverting_targets) = collect_iptables_legacy(&ProcessRunner);
    LegacyFirewallObservation {
        rules,
        chains,
        limitations,
        diverting_targets,
    }
}

/// The legacy observation one `iptables-legacy-save` dump yields, exactly as
/// [`observe_legacy_firewall`] reads it; `None` when the dump does not parse.
pub fn legacy_observation_from_dump(
    bytes: &[u8],
    family: AddressFamily,
    active_tables: &[String],
) -> Option<LegacyFirewallObservation> {
    let rules = parse_iptables_legacy(bytes, family, active_tables)?;
    let chains = structured::legacy_chains(std::str::from_utf8(bytes).ok()?, family)?;
    Some(LegacyFirewallObservation {
        rules,
        chains,
        limitations: Vec::new(),
        diverting_targets: legacy_diverting_targets(bytes),
    })
}

/// `iptables-save` and `ip6tables-save` dumps when those commands are the
/// iptables-nft frontend (their `--version` names `nf_tables`). They give
/// the parameters of xtables extensions that nft JSON shows only by name.
/// A family whose frontend is another variant, or whose dump cannot be read,
/// is absent: its xtables expressions then stay unknown.
pub fn observe_iptables_nft_dumps() -> IptablesNftDumps {
    iptables_nft_dumps(&ProcessRunner)
}

fn iptables_nft_dumps(runner: &dyn ReadOnlyRunner) -> IptablesNftDumps {
    // The variant of the save command itself decides: `iptables` and
    // `iptables-save` are separate alternatives on some distributions.
    let dump = |save: &'static str| {
        let variant = runner.run(save, &["--version"]).ok()?;
        if !String::from_utf8_lossy(&variant).contains("nf_tables") {
            return None;
        }
        String::from_utf8(runner.run(save, &["-c"]).ok()?).ok()
    };
    IptablesNftDumps {
        ipv4: dump("iptables-save"),
        ipv6: dump("ip6tables-save"),
    }
}

trait ReadOnlyRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError>;
    fn kernel_release(&self) -> Result<String, FirewallObservationError>;
    fn legacy_table_names(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        let _ = family;
        Ok(None)
    }
    /// Whether no iptables frontend is installed in the distribution
    /// directories, whatever `PATH` says. A runner that cannot tell answers
    /// `false`: absence has to be proven.
    fn xtables_tools_absent(&self) -> bool {
        false
    }
}

/// Where distributions install the iptables frontends.
const XTABLES_DIRECTORIES: [&str; 6] = [
    "/usr/sbin",
    "/sbin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
];

/// Every name an installed iptables has one of.
const XTABLES_TOOLS: [&str; 21] = [
    "iptables",
    "ip6tables",
    "iptables-save",
    "ip6tables-save",
    "iptables-nft-save",
    "ip6tables-nft-save",
    "iptables-legacy-save",
    "ip6tables-legacy-save",
    "xtables-nft-multi",
    "xtables-legacy-multi",
    "xtables-multi",
    "iptables-nft",
    "iptables-legacy",
    "ip6tables-nft",
    "ip6tables-legacy",
    "iptables-restore",
    "ip6tables-restore",
    "iptables-nft-restore",
    "iptables-legacy-restore",
    "ip6tables-nft-restore",
    "ip6tables-legacy-restore",
];

/// True only when every tool name is positively not there in every directory:
/// a lookup that fails for another reason proves nothing.
fn xtables_tools_absent_in(directories: &[&std::path::Path]) -> bool {
    directories.iter().all(|directory| {
        XTABLES_TOOLS.iter().all(|tool| {
            std::fs::symlink_metadata(directory.join(tool))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        })
    })
}

/// ADR-0007 D9: whether this host has no iptables at all, so no rules of it:
/// neither save command is there, no distribution directory holds a frontend
/// (a restricted `PATH` hides no installation), no legacy table is active,
/// and the listing was read and holds no xtables expression whose parameters
/// only a dump could give.
fn iptables_proven_absent(runner: &(impl ReadOnlyRunner + ?Sized)) -> bool {
    ["iptables-save", "ip6tables-save"].into_iter().all(|save| {
        matches!(
            runner.run(save, &["-c"]),
            Err(FirewallObservationError::Unavailable { .. })
        )
    }) && [AddressFamily::Ipv4, AddressFamily::Ipv6]
        .into_iter()
        .all(|family| match runner.legacy_table_names(family) {
            Ok(tables) => tables.is_none_or(|tables| tables.is_empty()),
            Err(_) => false,
        })
        && runner
            .run("nft", &["-j", "list", "ruleset"])
            .is_ok_and(|listing| {
                serde_json::from_slice::<serde_json::Value>(&listing)
                    .is_ok_and(|document| !holds_xt_expression(&document))
            })
        && runner.xtables_tools_absent()
}

/// What a failure to start `program` means. Only a program that is not there
/// (`NotFound`) is `Unavailable`: it has no rules to show. Any other failure
/// to start it (resource exhaustion, a text file busy, an argument list too
/// long, ...) says nothing about its absence, so it is a command failure that
/// limits the family it reads, never a silent "no iptables".
fn spawn_failure(error: &std::io::Error, program: &'static str) -> FirewallObservationError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => FirewallObservationError::PermissionDenied,
        std::io::ErrorKind::NotFound => FirewallObservationError::Unavailable { program },
        _ => FirewallObservationError::Failed {
            program,
            code: None,
        },
    }
}

struct ProcessRunner;

impl ReadOnlyRunner for ProcessRunner {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|error| spawn_failure(&error, program))?;
        checked_output(program, output)
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|release| release.trim().to_string())
            .map_err(|_| FirewallObservationError::Unavailable {
                program: "/proc/sys/kernel/osrelease",
            })
    }

    fn legacy_table_names(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        let path = match family {
            AddressFamily::Ipv4 => "/proc/net/ip_tables_names",
            AddressFamily::Ipv6 => "/proc/net/ip6_tables_names",
        };
        match std::fs::read_to_string(path) {
            Ok(contents) => Ok(Some(
                contents
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                Err(FirewallObservationError::PermissionDenied)
            }
            Err(_) => Err(FirewallObservationError::Unavailable { program: path }),
        }
    }

    fn xtables_tools_absent(&self) -> bool {
        xtables_tools_absent_in(&XTABLES_DIRECTORIES.map(std::path::Path::new))
    }
}

fn checked_output(
    program: &'static str,
    output: Output,
) -> Result<Vec<u8>, FirewallObservationError> {
    if output.status.success() {
        return Ok(output.stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if output.status.code() == Some(4)
        || stderr.contains("permission denied")
        || stderr.contains("operation not permitted")
    {
        return Err(FirewallObservationError::PermissionDenied);
    }
    Err(FirewallObservationError::Failed {
        program,
        code: output.status.code(),
    })
}

/// Inspect installed firewall managers without changing the current ruleset.
/// Missing or unparseable observations remain explicit and must not be read as
/// an empty ruleset or as support for any capability.
pub fn observe_firewall() -> BackendObservationSet {
    observe_with(&ProcessRunner)
}

/// Outputs captured from a host's read-only firewall commands, for planning
/// from a capture as `observe_firewall` plans from the live host: `nft` (the
/// `-j list ruleset` listing), `nft --version`, `iptables-save`,
/// `ip6tables-save`, `iptables`, `ip6tables` (their `--version`), `kernel`
/// (the release), and each family's legacy table names (`None`: no legacy
/// tables file). A missing output reads as an unavailable program.
///
/// A key is the exact invocation (`program arg ...`) or, for hand-made
/// captures, the program alone; an exact key wins. A capture read by
/// [`capture_firewall`] also records each failed invocation and lets the
/// non-firewall `ip` reads (addresses, route lookups) through to the live
/// host.
#[derive(Debug, Clone, Default)]
pub struct CapturedFirewall {
    pub outputs: BTreeMap<String, Vec<u8>>,
    pub legacy_tables: [Option<Vec<String>>; 2],
    pub failures: BTreeMap<String, FirewallObservationError>,
    pub live_ip: bool,
}

fn invocation(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

impl CapturedFirewall {
    /// The captured `nft -j list ruleset` listing.
    pub fn listing(&self) -> Result<serde_json::Value, FirewallObservationError> {
        let bytes = self.run("nft", &["-j", "list", "ruleset"])?;
        serde_json::from_slice(&bytes).map_err(|_| FirewallObservationError::Failed {
            program: "nft",
            code: None,
        })
    }

    /// Replaces the captured listing [`Self::listing`] returns.
    pub fn set_listing(&mut self, listing: Vec<u8>) {
        let key = invocation("nft", &["-j", "list", "ruleset"]);
        self.failures.remove(&key);
        self.outputs.insert(key, listing);
    }

    /// The iptables-nft frontend dumps of this capture.
    pub fn dumps(&self) -> IptablesNftDumps {
        iptables_nft_dumps(self)
    }

    /// Sets a family's legacy table-name read, as a capture records it: the
    /// table names (`None`: no table-names file), or the read's failure.
    pub fn set_legacy_table_names(
        &mut self,
        family: AddressFamily,
        read: Result<Option<Vec<String>>, FirewallObservationError>,
    ) {
        let slot = usize::from(family == AddressFamily::Ipv6);
        match read {
            Ok(tables) => {
                self.failures.remove(legacy_tables_key(family));
                self.legacy_tables[slot] = tables;
            }
            Err(failure) => {
                self.failures
                    .insert(legacy_tables_key(family).into(), failure);
            }
        }
    }

    /// Records whether the captured host has no iptables frontend installed
    /// anywhere a distribution puts one. Without this record the capture
    /// proves no absence.
    pub fn set_xtables_tools_absent(&mut self, absent: bool) {
        if absent {
            self.outputs
                .insert(XTABLES_TOOLS_ABSENT_KEY.into(), Vec::new());
        } else {
            self.outputs.remove(XTABLES_TOOLS_ABSENT_KEY);
        }
    }

    /// The iptables-legacy observation of this capture.
    pub fn legacy(&self) -> LegacyFirewallObservation {
        let (rules, chains, limitations, diverting_targets) = collect_iptables_legacy(self);
        LegacyFirewallObservation {
            rules,
            chains,
            limitations,
            diverting_targets,
        }
    }
}

impl ReadOnlyRunner for CapturedFirewall {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        let exact = invocation(program, args);
        let legacy_key = if program == "nft" && args.first() == Some(&"--version") {
            "nft --version".to_owned()
        } else {
            program.to_owned()
        };
        for key in [&exact, &legacy_key] {
            if let Some(output) = self.outputs.get(key) {
                return Ok(output.clone());
            }
            if let Some(failure) = self.failures.get(key) {
                return Err(failure.clone());
            }
        }
        if self.live_ip && program == "ip" {
            return ProcessRunner.run(program, args);
        }
        Err(FirewallObservationError::Unavailable { program })
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        self.outputs
            .get("kernel")
            .map(|release| String::from_utf8_lossy(release).trim().to_owned())
            .ok_or(FirewallObservationError::Unavailable {
                program: "/proc/sys/kernel/osrelease",
            })
    }

    fn legacy_table_names(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        // A read that failed is replayed as that failure, never as "no
        // legacy tables" (a genuinely absent file is `Ok(None)`).
        if let Some(failure) = self.failures.get(legacy_tables_key(family)) {
            return Err(failure.clone());
        }
        Ok(self.legacy_tables[usize::from(family == AddressFamily::Ipv6)].clone())
    }

    fn xtables_tools_absent(&self) -> bool {
        self.outputs.contains_key(XTABLES_TOOLS_ABSENT_KEY)
    }
}

/// The capture key that records [`ReadOnlyRunner::xtables_tools_absent`].
const XTABLES_TOOLS_ABSENT_KEY: &str = "xtables-tools absent";

/// The capture key of a family's failed legacy table-name read.
fn legacy_tables_key(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "legacy-tables ipv4",
        AddressFamily::Ipv6 => "legacy-tables ipv6",
    }
}

/// [`observe_firewall`] over captured outputs.
pub fn observe_captured_firewall(captured: &CapturedFirewall) -> BackendObservationSet {
    observe_with(captured)
}

/// Reads every firewall source once, through `inner`, and records it.
struct Recorder<'a> {
    inner: &'a dyn ReadOnlyRunner,
    captured: std::cell::RefCell<CapturedFirewall>,
    legacy_read: std::cell::RefCell<[bool; 2]>,
}

impl ReadOnlyRunner for Recorder<'_> {
    fn run(
        &self,
        program: &'static str,
        args: &[&str],
    ) -> Result<Vec<u8>, FirewallObservationError> {
        let key = invocation(program, args);
        {
            let captured = self.captured.borrow();
            if let Some(output) = captured.outputs.get(&key) {
                return Ok(output.clone());
            }
            if let Some(failure) = captured.failures.get(&key) {
                return Err(failure.clone());
            }
        }
        let result = self.inner.run(program, args);
        let mut captured = self.captured.borrow_mut();
        match &result {
            Ok(output) => {
                captured.outputs.insert(key, output.clone());
            }
            Err(failure) => {
                captured.failures.insert(key, failure.clone());
            }
        }
        result
    }

    fn kernel_release(&self) -> Result<String, FirewallObservationError> {
        let release = self.inner.kernel_release()?;
        self.captured
            .borrow_mut()
            .outputs
            .insert("kernel".into(), release.clone().into_bytes());
        Ok(release)
    }

    fn legacy_table_names(
        &self,
        family: AddressFamily,
    ) -> Result<Option<Vec<String>>, FirewallObservationError> {
        let slot = usize::from(family == AddressFamily::Ipv6);
        if self.legacy_read.borrow()[slot] {
            return self.captured.borrow().legacy_table_names(family);
        }
        let tables = self.inner.legacy_table_names(family);
        {
            let mut captured = self.captured.borrow_mut();
            match &tables {
                Ok(tables) => captured.legacy_tables[slot] = tables.clone(),
                Err(failure) => {
                    captured
                        .failures
                        .insert(legacy_tables_key(family).into(), failure.clone());
                }
            }
        }
        self.legacy_read.borrow_mut()[slot] = true;
        tables
    }

    fn xtables_tools_absent(&self) -> bool {
        let absent = self.inner.xtables_tools_absent();
        self.captured.borrow_mut().set_xtables_tools_absent(absent);
        absent
    }
}

/// One consistent capture of the firewall state (#65 stage-2 re-audit): the
/// nftables listing, the frontend and legacy dumps the observation, the NAT
/// verifier, and the translation search read, each read once. The listing
/// is read again last and must not have changed (counters aside), and each
/// iptables-nft frontend nat dump must line up with the listing's nat chains
/// (the same rules in each chain); otherwise the capture is inconsistent.
pub fn capture_firewall(scope: CaptureScope) -> Result<CapturedFirewall, FirewallObservationError> {
    capture_firewall_with(&ProcessRunner, scope)
}

/// What a capture reads besides the nftables listing, the iptables-legacy
/// state, and the iptables-nft frontend dumps (always read).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureScope {
    /// Each family's `iptables-save -t nat` and legacy table names, for the
    /// NAT verifier and the translation search (FORWARD rules).
    pub nat: bool,
    /// Everything [`observe_firewall`] reads (a planner input's backend).
    pub observation: bool,
}

fn capture_firewall_with(
    runner: &dyn ReadOnlyRunner,
    scope: CaptureScope,
) -> Result<CapturedFirewall, FirewallObservationError> {
    let recorder = Recorder {
        inner: runner,
        captured: std::cell::RefCell::new(CapturedFirewall::default()),
        legacy_read: std::cell::RefCell::new([false, false]),
    };
    let first = recorder.run("nft", &["-j", "list", "ruleset"])?;
    let legacy_first = collect_iptables_legacy(&recorder);
    let _ = iptables_nft_dumps(&recorder);
    if scope.observation {
        let _ = observe_with(&recorder);
    }
    if scope.nat {
        for (save, family) in [
            ("iptables-save", AddressFamily::Ipv4),
            ("ip6tables-save", AddressFamily::Ipv6),
        ] {
            let _ = recorder.run(save, &["-c"]);
            let _ = recorder.run(save, &["--version"]);
            let _ = recorder.legacy_table_names(family);
        }
        // What an empty nat dump on a host without iptables rests on.
        let _ = recorder.xtables_tools_absent();
    }
    let last = runner.run("nft", &["-j", "list", "ruleset"])?;
    if canonical_listing(&first).is_none() || canonical_listing(&first) != canonical_listing(&last)
    {
        return Err(FirewallObservationError::Inconsistent {
            detail: "the nftables ruleset changed while it was captured".into(),
        });
    }
    // The normalized iptables-legacy evidence (its structured rules and
    // chains, counters aside, and what could not be read) is sampled again
    // too: a bare-hook claim rests on it, and a legacy chain created while
    // the capture ran must not be missed (a cross-family audit item).
    if collect_iptables_legacy(runner) != legacy_first {
        return Err(FirewallObservationError::Inconsistent {
            detail: "the iptables-legacy state changed while it was captured".into(),
        });
    }
    // Each frontend dump is read again too: an in-place `iptables -R` can
    // keep the nft rule's handle while changing options the listing shows
    // only as an opaque `xt` expression, so only the dump itself shows it.
    // Its nat section, counters aside, must be unchanged.
    for save in ["iptables-save", "ip6tables-save"] {
        let Some(first) = recorder
            .captured
            .borrow()
            .outputs
            .get(&invocation(save, &["-c"]))
            .cloned()
        else {
            continue;
        };
        let again =
            runner
                .run(save, &["-c"])
                .map_err(|_| FirewallObservationError::Inconsistent {
                    detail: format!(
                        "the {save} dump could not be read again to confirm the capture"
                    ),
                })?;
        let section = |bytes: &[u8]| {
            std::str::from_utf8(bytes)
                .ok()
                .map(nat_correlation::nat_section)
        };
        if section(&first).is_none() || section(&first) != section(&again) {
            return Err(FirewallObservationError::Inconsistent {
                detail: format!("the {save} nat table changed while it was captured"),
            });
        }
    }
    let mut captured = recorder.captured.into_inner();
    captured.live_ip = true;
    let listing = captured.listing()?;
    for (save, nft_family) in [("iptables-save", "ip"), ("ip6tables-save", "ip6")] {
        let frontend = captured
            .run(save, &["--version"])
            .is_ok_and(|version| String::from_utf8_lossy(&version).contains("nf_tables"));
        if !frontend {
            continue;
        }
        let Ok(nat) = nat_dump(&captured, save) else {
            continue;
        };
        if let Err(detail) = nat_correlation::correlate_nat(&nat, &listing, nft_family) {
            return Err(FirewallObservationError::Inconsistent {
                detail: format!(
                    "the {save} nat dump does not describe the nftables listing's {nft_family} nat table: {detail}"
                ),
            });
        }
    }
    Ok(captured)
}

/// A listing without its volatile parts (counter values, what a quota has
/// used, `metainfo`, the
/// countdown of every timed element, and the elements of ManyFW's own
/// `docker:` source sets).
///
/// The elements of `inet manyfw`'s `docker_src_*` sets are volatile by
/// design: `manyfw docker-sync` creates timed elements on a schedule and the
/// kernel counts every one's `expires` down by the second, so two listings
/// of an untouched ruleset differ whenever a set holds an element (#65
/// stage-5 KVM run 48328154151: an Apply's capture was refused right after
/// docker-sync refilled a set). They are no firewall state any capture
/// consumer depends on (ownership, checkpoints and fingerprints all exclude
/// them), so they are dropped here and nowhere else: the set's declaration,
/// every rule, and every other table's sets (a foreign `docker_src_*` set
/// included) are still compared, their elements' countdowns apart.
fn canonical_listing(bytes: &[u8]) -> Option<serde_json::Value> {
    fn strip(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(object) => {
                if object.contains_key("val") {
                    object.remove("expires");
                }
                if let Some(set) = object
                    .get_mut("set")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    let owned = set.get("family").and_then(serde_json::Value::as_str)
                        == Some("inet")
                        && set.get("table").and_then(serde_json::Value::as_str) == Some("manyfw")
                        && set
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|name| {
                                name.starts_with(manyfw_core::backend::DOCKER_SOURCE_SET_PREFIX)
                            });
                    if owned {
                        set.remove("elem");
                    }
                }
                if let Some(counter) = object
                    .get_mut("counter")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    counter.remove("packets");
                    counter.remove("bytes");
                }
                if let Some(quota) = object
                    .get_mut("quota")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    quota.remove("used");
                    quota.remove("used_unit");
                }
                for nested in object.values_mut() {
                    strip(nested);
                }
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let entries = value.get_mut("nftables")?.as_array_mut()?;
    entries.retain(|entry| entry.get("metainfo").is_none());
    strip(&mut value);
    Some(value)
}

/// [`verify_docker_nat_mapping_in`] over one capture: the mapping verified
/// and located in the capture's listing, with its frontend dump.
pub fn verify_docker_nat_captured(
    mapping: &DockerNatMapping,
    captured: &CapturedFirewall,
) -> Result<Option<Vec<manyfw_core::backend::VerifiedDnat>>, FirewallObservationError> {
    verify_docker_nat_identities_with(mapping, &captured.listing()?, captured)
}

/// The verifier's evidence over one capture.
pub fn verify_docker_nat_evidence_captured(
    mapping: &DockerNatMapping,
    captured: &CapturedFirewall,
) -> Result<Option<DockerNatEvidence>, FirewallObservationError> {
    if !mapping_is_well_formed(mapping) {
        return Ok(None);
    }
    Ok(
        verify_docker_nat_document(mapping, &captured.listing()?, captured)?
            .map(|(evidence, _)| evidence),
    )
}

/// Destination translations (nft `dnat`/`redirect`, iptables `DNAT`,
/// `REDIRECT`, `NETMAP`) in one capture's readable ruleset that may apply to
/// the mapping's protocol and host port, other than the verifier's own
/// occurrences of the mapping (`verified`, by identity).
///
/// A FORWARD drop matches every connection translated to that original
/// port, whichever manager translated it, so each of these would be blocked
/// too. Only protocol and port predicates before the translation can rule a
/// rule out; a translation whose protocol or port cannot be read is
/// returned (unknown is not safe). Each entry names where it was found. The
/// listing and the dumps are the capture's; an unreadable source is an
/// error.
pub fn conflicting_port_translations_captured(
    family: AddressFamily,
    mapping: &DockerNatMapping,
    own: OwnTranslation<'_>,
    captured: &CapturedFirewall,
) -> Result<Vec<String>, FirewallObservationError> {
    conflicting_port_translations_with(family, mapping, own, captured)
}

fn observe_with(runner: &dyn ReadOnlyRunner) -> BackendObservationSet {
    let nft = runner.run("nft", &["-j", "list", "ruleset"]);
    let ip4 = runner.run("iptables-save", &["-c"]);
    let ip6 = runner.run("ip6tables-save", &["-c"]);
    let nft_version_result = runner.run("nft", &["--version"]);
    let nft_version = nft_version_result
        .as_ref()
        .ok()
        .and_then(|value| parse_version(value));
    let nft_binary = match nft_version_result {
        Ok(_) if nft_version.is_some() => CapabilityState::Supported,
        Err(FirewallObservationError::Unavailable { .. }) => CapabilityState::Unsupported,
        _ => CapabilityState::Unknown,
    };
    let kernel_version = runner.kernel_release().ok();
    let nft_runtime = Some(NftRuntimeCapability {
        nf_tables: if nft.is_ok() {
            CapabilityState::Supported
        } else {
            CapabilityState::Unknown
        },
        nft_binary,
        nft_version: nft_version.clone(),
        kernel_version,
    });
    let ip4_version = runner
        .run("iptables", &["--version"])
        .ok()
        .and_then(|value| parse_version(&value));
    let ip6_version = runner
        .run("ip6tables", &["--version"])
        .ok()
        .and_then(|value| parse_version(&value));
    let (legacy_rules, legacy_chains, mut limitations, _) = collect_iptables_legacy(runner);
    let dumps = iptables_nft_dumps(runner);
    let mut iptables_material = Vec::new();
    if let Ok(bytes) = &ip4 {
        iptables_material.extend_from_slice(b"ipv4\0");
        iptables_material.extend_from_slice(bytes);
    }
    if let Ok(bytes) = &ip6 {
        iptables_material.extend_from_slice(b"ipv6\0");
        iptables_material.extend_from_slice(bytes);
    }
    // ADR-0007 D9: a frontend that is not installed has no rules to show.
    let iptables_not_installed = iptables_proven_absent(runner);
    let mut observations = Vec::new();
    let mut collection_complete = limitations.is_empty();
    let mut family_completeness = BTreeMap::from([
        (
            (BackendKind::Iptables, AddressFamily::Ipv4),
            CapabilityState::Unknown,
        ),
        (
            (BackendKind::Iptables, AddressFamily::Ipv6),
            CapabilityState::Unknown,
        ),
    ]);
    let mut family_limitations = BTreeMap::new();

    match nft {
        Ok(bytes) => match parse_nftables(&bytes) {
            Some(mut value) => {
                value.rules.extend(legacy_rules);
                let mut ruleset = match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(document) => nft_foreign_ruleset(&document, &dumps),
                    Err(_) => manyfw_core::backend::ForeignRuleset {
                        unanalysable: vec!["the nftables listing is not JSON".into()],
                        ..Default::default()
                    },
                };
                ruleset.chains.extend(legacy_chains);
                value.ruleset = Some(ruleset);
                value.version = nft_version.clone();
                value.generation = ruleset_generation(&bytes);
                limitations.extend(value.limitations.iter().cloned());
                observations.push(value);
            }
            None => {
                collection_complete = false;
                limitations.push("nftables ruleset response was malformed".into());
            }
        },
        Err(error) => {
            collection_complete = false;
            limitations.push(format!(
                "nftables observation failed: {}",
                error_label(error)
            ));
        }
    }

    let mut iptables_observation: Option<BackendObservation> = None;
    for (program, family, result) in [
        ("iptables-save", AddressFamily::Ipv4, ip4),
        ("ip6tables-save", AddressFamily::Ipv6, ip6),
    ] {
        match result {
            Ok(bytes) => match parse_iptables(&bytes, family) {
                Some(value) => {
                    family_completeness.insert(
                        (BackendKind::Iptables, family),
                        if match family {
                            AddressFamily::Ipv4 => ip4_version.is_some(),
                            AddressFamily::Ipv6 => ip6_version.is_some(),
                        } {
                            CapabilityState::Supported
                        } else {
                            CapabilityState::Unknown
                        },
                    );
                    if match family {
                        AddressFamily::Ipv4 => ip4_version.is_none(),
                        AddressFamily::Ipv6 => ip6_version.is_none(),
                    } {
                        family_limitations
                            .entry((BackendKind::Iptables, family))
                            .or_insert_with(Vec::new)
                            .push("backend version is unknown".into());
                    }
                    let target = iptables_observation.get_or_insert_with(|| value.clone());
                    target.hooks.extend(value.hooks);
                    target.resources.extend(value.resources);
                    limitations.extend(value.limitations);
                }
                // A successful dump that holds no table at all (the
                // frontend printed only its header and trailer comments) is
                // an observed, empty family: a host with no iptables table
                // has nothing for it to show. A failed or unreadable dump
                // never reaches here (it is an `Err`), and any content that
                // does not parse stays malformed.
                None if iptables_dump_is_empty(&bytes) => {
                    let version_known = match family {
                        AddressFamily::Ipv4 => ip4_version.is_some(),
                        AddressFamily::Ipv6 => ip6_version.is_some(),
                    };
                    family_completeness.insert(
                        (BackendKind::Iptables, family),
                        if version_known {
                            CapabilityState::Supported
                        } else {
                            CapabilityState::Unknown
                        },
                    );
                    if !version_known {
                        family_limitations
                            .entry((BackendKind::Iptables, family))
                            .or_insert_with(Vec::new)
                            .push("backend version is unknown".into());
                    }
                }
                None => {
                    let limitation = format!("{program} response was malformed");
                    // The same family of the nftables candidate: the
                    // frontend's rules live in the nft listing, and a dump
                    // that cannot be read leaves that family's rules
                    // incompletely observed whichever candidate is chosen.
                    family_limitations
                        .entry((BackendKind::Nftables, family))
                        .or_insert_with(Vec::new)
                        .push(limitation.clone());
                    family_limitations
                        .entry((BackendKind::Iptables, family))
                        .or_insert_with(Vec::new)
                        .push(limitation);
                }
            },
            Err(error) => {
                let limitation = format!(
                    "{program} observation failed: {}",
                    error_label(error.clone())
                );
                // A frontend that is not installed has no rules to show; one
                // that failed to dump (permission, inconsistent capture, a
                // failing command) leaves the family's rules unobserved for
                // the nftables candidate too (H2 of the cross-family audit).
                if !matches!(error, FirewallObservationError::Unavailable { .. }) {
                    family_limitations
                        .entry((BackendKind::Nftables, family))
                        .or_insert_with(Vec::new)
                        .push(limitation.clone());
                }
                family_limitations
                    .entry((BackendKind::Iptables, family))
                    .or_insert_with(Vec::new)
                    .push(limitation);
            }
        }
    }
    if !iptables_not_installed
        && family_completeness
            .values()
            .all(|state| *state == CapabilityState::Unknown)
    {
        collection_complete = false;
        limitations.push("neither iptables address family was completely observed".into());
    }
    if let Some(mut value) = iptables_observation {
        value.version = match (&ip4_version, &ip6_version) {
            (Some(v4), Some(v6)) if v4 == v6 => Some(v4.clone()),
            (Some(v4), Some(v6)) => Some(format!("ipv4={v4};ipv6={v6}")),
            (Some(v4), None) => Some(format!("ipv4={v4};ipv6=unknown")),
            (None, Some(v6)) => Some(format!("ipv4=unknown;ipv6={v6}")),
            (None, None) => None,
        };
        value.generation = ruleset_generation(&iptables_material);
        value.hooks.sort_by_key(|hook| (hook.hook, hook.priority));
        value
            .resources
            .sort_by(|a, b| a.name.cmp(&b.name).then(a.family.cmp(&b.family)));
        observations.push(value);
    }
    observations.sort_by_key(|value| (value.backend, value.mode));
    BackendObservationSet {
        observations,
        nft_runtime,
        complete: if collection_complete {
            CapabilityState::Supported
        } else {
            CapabilityState::Unknown
        },
        family_completeness,
        family_limitations,
        limitations,
    }
}

/// Whether any statement in the listing is an xtables extension.
fn holds_xt_expression(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.contains_key("xt") || map.values().any(holds_xt_expression)
        }
        serde_json::Value::Array(items) => items.iter().any(holds_xt_expression),
        _ => false,
    }
}

fn ruleset_generation(bytes: &[u8]) -> u64 {
    let digest = Sha256::digest(bytes);
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .expect("SHA-256 digest has at least 8 bytes"),
    )
}

type LegacyCollection = (
    Vec<ObservedFirewallRule>,
    Vec<manyfw_core::backend::ForeignChain>,
    Vec<String>,
    Vec<String>,
);

fn collect_iptables_legacy(runner: &dyn ReadOnlyRunner) -> LegacyCollection {
    let mut rules = Vec::new();
    let mut chains = Vec::new();
    let mut limitations = Vec::new();
    let mut diverting = Vec::new();
    for (family, program) in [
        (AddressFamily::Ipv4, "iptables-legacy-save"),
        (AddressFamily::Ipv6, "ip6tables-legacy-save"),
    ] {
        let table_names = match runner.legacy_table_names(family) {
            Ok(None) => continue,
            Ok(Some(names)) if names.is_empty() => continue,
            Ok(Some(names)) => names,
            Err(error) => {
                limitations.push(format!(
                    "legacy {} table activity is unknown: {}",
                    family_label(family),
                    error_label(error)
                ));
                continue;
            }
        };
        match runner.run(program, &["-c"]) {
            Ok(bytes) => match (
                parse_iptables_legacy(&bytes, family, &table_names),
                std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| structured::legacy_chains(text, family)),
            ) {
                (Some(mut observed), Some(mut structured)) => {
                    rules.append(&mut observed);
                    chains.append(&mut structured);
                    diverting.extend(legacy_diverting_targets(&bytes));
                }
                _ => limitations.push(format!(
                    "{program} state is active but unreadable or unparseable"
                )),
            },
            Err(error) => limitations.push(format!(
                "active legacy {} rules could not be read: {}",
                family_label(family),
                error_label(error)
            )),
        }
    }
    (rules, chains, limitations, diverting)
}

/// `table chain TARGET` for every rule in an `iptables-save` dump whose
/// target can take a packet away from the forward hook.
fn legacy_diverting_targets(bytes: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut table = "unknown";
    let mut found = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            table = name;
            continue;
        }
        let Some(tokens) = tokenize_iptables_save_line(line) else {
            continue;
        };
        let tokens: Vec<&str> = tokens.iter().map(|(token, _)| token.as_str()).collect();
        let Some(chain) = tokens
            .iter()
            .position(|token| matches!(*token, "-A" | "--append"))
            .and_then(|index| tokens.get(index + 1))
        else {
            continue;
        };
        for pair in tokens.windows(2) {
            if matches!(pair[0], "-j" | "--jump") {
                let target = pair[1].to_ascii_uppercase();
                if matches!(target.as_str(), "TPROXY" | "NFQUEUE" | "QUEUE") {
                    found.push(format!("iptables-legacy/{table} {chain} {target}"));
                }
            }
        }
    }
    found
}

fn family_label(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "IPv4",
        AddressFamily::Ipv6 => "IPv6",
    }
}

fn parse_iptables_legacy(
    bytes: &[u8],
    family: AddressFamily,
    active_tables: &[String],
) -> Option<Vec<ObservedFirewallRule>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut current_table: Option<&str> = None;
    let mut seen_tables = std::collections::BTreeSet::new();
    let mut committed_tables = std::collections::BTreeSet::new();
    let mut rules = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(table) = line.strip_prefix('*') {
            if table.is_empty() || current_table.is_some() {
                return None;
            }
            current_table = Some(table);
            seen_tables.insert(table.to_owned());
            continue;
        }
        if line == "COMMIT" {
            let table = current_table.take()?;
            committed_tables.insert(table.to_owned());
            continue;
        }
        if let Some(chain) = line.strip_prefix(':') {
            let mut fields = chain.split_whitespace();
            let name = fields.next()?;
            let policy = fields.next()?;
            let table = current_table?;
            if policy == "DROP" {
                let hook = legacy_hook(name);
                rules.push(ObservedFirewallRule {
                    family,
                    table: format!("iptables-legacy/{table}"),
                    chain: name.to_owned(),
                    hook,
                    priority: None,
                    handle: None,
                    owner: Ownership::Unknown,
                    verdict: ObservedRuleVerdict::PolicyDrop,
                    source_subnets: Vec::new(),
                    destination_subnets: Vec::new(),
                    protocol: None,
                    destination_ports: Vec::new(),
                    input_interfaces: Vec::new(),
                    address_family: Some(family),
                    analyzable: hook != Hook::Unknown,
                });
            } else if !matches!(policy, "ACCEPT" | "-") {
                return None;
            }
            continue;
        }
        if line.starts_with('[') || line.starts_with("-A ") || line.starts_with("--append ") {
            let table = current_table?;
            // Quoted arguments (for example `--comment "a -s 10.0.0.0/8"`)
            // are single tokens; splitting them would invent predicates.
            let tokens = tokenize_iptables_save_line(line)?
                .into_iter()
                .filter(|(token, quoted)| {
                    *quoted
                        || !(token.starts_with('[') && token.ends_with(']') && token.contains(':'))
                })
                .map(|(token, _)| token)
                .collect::<Vec<_>>();
            let tokens = tokens.iter().map(String::as_str).collect::<Vec<_>>();
            rules.push(parse_iptables_legacy_rule(&tokens, table, family)?);
            continue;
        }
        return None;
    }
    if current_table.is_some()
        || active_tables
            .iter()
            .any(|table| !seen_tables.contains(table) || !committed_tables.contains(table))
    {
        return None;
    }
    Some(rules)
}

/// Splits an `iptables-save` rule line the way iptables-save quotes it:
/// double-quoted arguments may contain whitespace and `\"`/`\\` escapes.
/// Returns `None` for an unterminated quote so the dump fails closed.
fn tokenize_iptables_save_line(line: &str) -> Option<Vec<(String, bool)>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let Some(&first) = chars.peek() else {
            return Some(tokens);
        };
        let mut token = String::new();
        let mut quoted = false;
        if first == '"' {
            quoted = true;
            chars.next();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => token.push(chars.next()?),
                    other => token.push(other),
                }
            }
            if chars.peek().is_some_and(|c| !c.is_whitespace()) {
                return None;
            }
        } else {
            while let Some(c) = chars.next_if(|c| !c.is_whitespace()) {
                if c == '"' {
                    return None;
                }
                token.push(c);
            }
        }
        tokens.push((token, quoted));
    }
}

fn parse_iptables_legacy_rule(
    tokens: &[&str],
    table: &str,
    family: AddressFamily,
) -> Option<ObservedFirewallRule> {
    let append = tokens
        .iter()
        .position(|token| *token == "-A" || *token == "--append")?;
    let chain = *tokens.get(append + 1)?;
    let hook = legacy_hook(chain);
    let mut source_subnets = Vec::new();
    let mut destination_subnets = Vec::new();
    let mut protocol = None;
    let mut destination_ports = Vec::new();
    let mut input_interfaces = Vec::new();
    let mut verdict = ObservedRuleVerdict::Unknown;
    let mut analyzable = hook != Hook::Unknown;
    let mut saw_target = false;
    let mut negated = false;
    let mut comment_match = false;
    let mut saw_source = false;
    let mut saw_destination = false;
    let mut saw_protocol = false;
    let mut saw_destination_port = false;
    let mut saw_input_interface = false;
    let mut index = append + 2;

    while index < tokens.len() {
        let token = tokens[index];
        if token == "!" {
            negated = true;
            analyzable = false;
            index += 1;
            continue;
        }
        let next = tokens.get(index + 1).copied();
        match token {
            "-j" | "--jump" => {
                if saw_target {
                    return None;
                }
                let target = next?;
                verdict = match target.to_ascii_uppercase().as_str() {
                    "DROP" => ObservedRuleVerdict::Drop,
                    "REJECT" => ObservedRuleVerdict::Reject,
                    "ACCEPT" => ObservedRuleVerdict::Accept,
                    _ => ObservedRuleVerdict::Unknown,
                };
                if verdict == ObservedRuleVerdict::Unknown {
                    analyzable = false;
                }
                saw_target = true;
                index += 2;
            }
            "-s" | "--source" | "-d" | "--destination" => {
                let value = next?;
                let is_source = token == "-s" || token == "--source";
                let seen = if is_source {
                    &mut saw_source
                } else {
                    &mut saw_destination
                };
                if *seen {
                    analyzable = false;
                }
                *seen = true;
                let network = parse_legacy_network(value);
                if let Some(network) = network.filter(|network| {
                    matches!(
                        (family, network),
                        (AddressFamily::Ipv4, ipnet::IpNet::V4(_))
                            | (AddressFamily::Ipv6, ipnet::IpNet::V6(_))
                    )
                }) {
                    if !negated {
                        if is_source {
                            source_subnets.push(network);
                        } else {
                            destination_subnets.push(network);
                        }
                    }
                } else {
                    analyzable = false;
                }
                negated = false;
                index += 2;
            }
            "-p" | "--protocol" => {
                let value = next?;
                if saw_protocol {
                    analyzable = false;
                }
                saw_protocol = true;
                if !negated {
                    protocol = match value.to_ascii_lowercase().as_str() {
                        "tcp" | "6" => Some(Protocol::Tcp),
                        "udp" | "17" => Some(Protocol::Udp),
                        "icmp" | "1" if family == AddressFamily::Ipv4 => Some(Protocol::Icmp),
                        "icmpv6" | "ipv6-icmp" | "58" if family == AddressFamily::Ipv6 => {
                            Some(Protocol::Icmpv6)
                        }
                        "all" | "0" => None,
                        _ => {
                            analyzable = false;
                            None
                        }
                    };
                }
                negated = false;
                index += 2;
            }
            "--dport" | "--destination-port" => {
                let value = next?;
                if saw_destination_port {
                    analyzable = false;
                }
                saw_destination_port = true;
                if !negated {
                    if let Some(range) = parse_legacy_port_range(value) {
                        destination_ports.push(range);
                    } else {
                        analyzable = false;
                    }
                }
                negated = false;
                index += 2;
            }
            "-i" | "--in-interface" => {
                let value = next?;
                if saw_input_interface {
                    analyzable = false;
                }
                saw_input_interface = true;
                if !negated && !value.contains(['+', '*']) {
                    input_interfaces.push(value.to_owned());
                } else {
                    analyzable = false;
                }
                negated = false;
                index += 2;
            }
            "-m" | "--match" => {
                let module = next?;
                comment_match = module == "comment";
                if !matches!(
                    (module, protocol),
                    ("tcp", Some(Protocol::Tcp))
                        | ("udp", Some(Protocol::Udp))
                        | ("icmp", Some(Protocol::Icmp))
                        | ("icmp6", Some(Protocol::Icmpv6))
                        | ("comment", _)
                ) {
                    analyzable = false;
                }
                index += 2;
            }
            "--comment" if comment_match => {
                let _ = next?;
                index += 2;
            }
            _ => {
                // Extensions, inversion, and options outside the proven
                // predicate subset stay possible conflicts, never exact rules.
                analyzable = false;
                index += 1;
            }
        }
    }
    if !saw_target {
        return None;
    }
    Some(ObservedFirewallRule {
        family,
        table: format!("iptables-legacy/{table}"),
        chain: chain.to_owned(),
        hook,
        priority: None,
        handle: None,
        owner: Ownership::Unknown,
        verdict,
        source_subnets,
        destination_subnets,
        protocol,
        destination_ports,
        input_interfaces,
        address_family: Some(family),
        analyzable,
    })
}

fn legacy_hook(chain: &str) -> Hook {
    match chain {
        "PREROUTING" => Hook::Prerouting,
        "INPUT" => Hook::Input,
        "FORWARD" => Hook::Forward,
        "POSTROUTING" => Hook::Postrouting,
        _ => Hook::Unknown,
    }
}

fn parse_legacy_network(value: &str) -> Option<ipnet::IpNet> {
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<IpAddr>().ok().map(ipnet::IpNet::from))
}

fn parse_legacy_port_range(value: &str) -> Option<PortRange> {
    let (start, end) = value
        .split_once(':')
        .or_else(|| value.split_once('-'))
        .unwrap_or((value, value));
    let start = start.parse().ok()?;
    let end = end.parse().ok()?;
    (start <= end).then_some(PortRange { start, end })
}

fn parse_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.split_whitespace()
        .map(|part| {
            part.trim_matches(|character: char| {
                !character.is_ascii_alphanumeric() && character != '.' && character != '-'
            })
        })
        .find(|part| {
            part.starts_with('v')
                && part[1..]
                    .chars()
                    .next()
                    .is_some_and(|value| value.is_ascii_digit())
        })
        .map(str::to_owned)
}

fn error_label(error: FirewallObservationError) -> &'static str {
    match error {
        FirewallObservationError::PermissionDenied => "permission denied",
        FirewallObservationError::Inconsistent { .. } => "inconsistent capture",
        FirewallObservationError::Unavailable { .. } => "backend command unavailable",
        FirewallObservationError::Failed { .. } => "backend command failed",
    }
}

fn parse_nftables(bytes: &[u8]) -> Option<BackendObservation> {
    let document: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let entries = document.get("nftables")?.as_array()?;
    let mut hooks = Vec::new();
    let mut resources = Vec::new();
    let rules = parse_nftables_rules(entries);
    let mut limitations = vec![NFTABLES_OWNERSHIP_LIMITATION.into()];
    for entry in entries {
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        let name = chain.get("name")?.as_str()?;
        let table = chain
            .get("table")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        if let Some(hook_name) = chain.get("hook").and_then(serde_json::Value::as_str) {
            let hook = match hook_name {
                "input" => Hook::Input,
                "forward" => Hook::Forward,
                "prerouting" => Hook::Prerouting,
                "postrouting" => Hook::Postrouting,
                "output" => Hook::Output,
                _ => {
                    limitations.push(format!("unrecognized nftables hook {hook_name}"));
                    hooks.push(HookObservation {
                        hook: Hook::Unknown,
                        priority: None,
                        present: CapabilityState::Unknown,
                    });
                    continue;
                }
            };
            let priority = chain
                .get("prio")
                .and_then(serde_json::Value::as_i64)
                .and_then(|v| i32::try_from(v).ok());
            // The OUTPUT hook's evidence (it has no capability field) is a
            // base chain of an IP family on it, as Apply rechecks it: a
            // `bridge`, `arp`, or `netdev` chain named for the output hook
            // is not (#65 stage-3 audit, N1).
            let ip_family = matches!(
                chain.get("family").and_then(serde_json::Value::as_str),
                Some("ip" | "ip6" | "inet")
            );
            if hook != Hook::Output || ip_family {
                hooks.push(HookObservation {
                    hook,
                    priority,
                    present: CapabilityState::Supported,
                });
            }
            let families = match chain.get("family").and_then(serde_json::Value::as_str) {
                Some("ip") => vec![AddressFamily::Ipv4],
                Some("ip6") => vec![AddressFamily::Ipv6],
                Some("inet") => vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
                Some(family) => {
                    limitations.push(format!("unrecognized nftables address family {family}"));
                    Vec::new()
                }
                None => {
                    limitations.push("nftables base chain has no address family".into());
                    Vec::new()
                }
            };
            for family in families {
                resources.push(ResourceObservation {
                    name: format!("{table}/{name}"),
                    // User-controlled chain comments do not prove ownership.
                    ownership: Ownership::Unknown,
                    path: if hook == Hook::Input {
                        PacketPath::Input
                    } else {
                        PacketPath::Forward
                    },
                    family,
                    hook: Some(hook),
                });
            }
        }
    }
    resources.sort_by(|a, b| a.name.cmp(&b.name));
    hooks.sort_by_key(|h| (h.hook, h.priority));
    Some(BackendObservation {
        backend: BackendKind::Nftables,
        // Ruleset listing alone cannot determine Docker's selected firewall
        // mode or distinguish every competing manager.
        mode: BackendMode::Unknown,
        identity: "nftables-json-list".into(),
        version: None,
        generation: 0,
        hooks,
        resources,
        rules,
        ruleset: None,
        limitations,
        owned_table: None,
        hooks_without_foreign_chains: Vec::new(),
    })
}

/// Parses the conflict-relevant, conservative subset of an nftables listing.
/// Unknown expressions remain marked unanalyzable rather than being discarded.
pub fn parse_nft_rule_observations(bytes: &[u8]) -> Option<Vec<ObservedFirewallRule>> {
    let document: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let entries = document.get("nftables")?.as_array()?;
    Some(parse_nftables_rules(entries))
}

#[derive(Clone, Copy)]
struct ChainContext {
    hook: Hook,
    priority: Option<i32>,
}

fn nft_family(value: &str) -> Vec<AddressFamily> {
    match value {
        "ip" => vec![AddressFamily::Ipv4],
        "ip6" => vec![AddressFamily::Ipv6],
        "inet" => vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
        _ => Vec::new(),
    }
}

fn parse_nftables_rules(entries: &[serde_json::Value]) -> Vec<ObservedFirewallRule> {
    let mut chains = BTreeMap::new();
    for entry in entries {
        let Some(chain) = entry.get("chain") else {
            continue;
        };
        let (Some(family), Some(table), Some(name), Some(hook)) = (
            chain.get("family").and_then(serde_json::Value::as_str),
            chain.get("table").and_then(serde_json::Value::as_str),
            chain.get("name").and_then(serde_json::Value::as_str),
            chain.get("hook").and_then(serde_json::Value::as_str),
        ) else {
            continue;
        };
        let hook = nft_hook(hook);
        let priority = chain
            .get("prio")
            .and_then(serde_json::Value::as_i64)
            .and_then(|value| i32::try_from(value).ok());
        chains.insert(
            (family.to_owned(), table.to_owned(), name.to_owned()),
            ChainContext { hook, priority },
        );
    }
    let regular_chains = observe_regular_chains(entries, &chains);

    let mut rules = Vec::new();
    for entry in entries {
        if let Some(chain) = entry.get("chain") {
            if chain.get("policy").and_then(serde_json::Value::as_str) == Some("drop") {
                let family = chain.get("family").and_then(serde_json::Value::as_str);
                let table = chain
                    .get("table")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let name = chain
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let hook = chain
                    .get("hook")
                    .and_then(serde_json::Value::as_str)
                    .map(nft_hook)
                    .unwrap_or(Hook::Unknown);
                if table == "manyfw" && family == Some("inet") {
                    continue;
                }
                let mut families = family.map(nft_family).unwrap_or_default();
                if families.is_empty() {
                    // A malformed or unsupported family is not evidence that
                    // the base-chain drop cannot affect IP traffic.
                    families.extend([AddressFamily::Ipv4, AddressFamily::Ipv6]);
                }
                let identifying_state_known = family.is_some()
                    && chain
                        .get("table")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
                    && chain
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
                    && hook != Hook::Unknown;
                for address_family in families {
                    rules.push(ObservedFirewallRule {
                        family: address_family,
                        table: table.into(),
                        chain: name.into(),
                        hook,
                        priority: chain
                            .get("prio")
                            .and_then(serde_json::Value::as_i64)
                            .and_then(|value| i32::try_from(value).ok()),
                        handle: None,
                        owner: Ownership::Unknown,
                        verdict: ObservedRuleVerdict::PolicyDrop,
                        source_subnets: Vec::new(),
                        destination_subnets: Vec::new(),
                        protocol: None,
                        destination_ports: Vec::new(),
                        input_interfaces: Vec::new(),
                        address_family: None,
                        analyzable: identifying_state_known,
                    });
                }
            }
            continue;
        }
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        let family = rule.get("family").and_then(serde_json::Value::as_str);
        let table = rule.get("table").and_then(serde_json::Value::as_str);
        let chain = rule.get("chain").and_then(serde_json::Value::as_str);
        if family == Some("inet") && table == Some("manyfw") {
            continue;
        }
        let (Some(family), Some(table), Some(chain)) = (family, table, chain) else {
            rules.extend(unclassified_nft_rule(rule, family, table, chain));
            continue;
        };
        let key = (family.to_owned(), table.to_owned(), chain.to_owned());
        if let Some(context) = chains.get(&key) {
            let mut parsed = parse_nft_rule(
                rule,
                family,
                table,
                chain,
                context.hook,
                context.priority,
                &regular_chains.empty,
            );
            rules.append(&mut parsed);
            continue;
        }
        // A regular chain runs only when a base chain jumps into it. When
        // every way in is known, its rules belong to those hooks; anything
        // else keeps an unknown hook. The conditions on the way in are not
        // modelled, so a rule in a regular chain is never fully analyzable.
        let Some(entry_points) = regular_chains.entry_points.get(&key) else {
            let mut parsed = parse_nft_rule(
                rule,
                family,
                table,
                chain,
                Hook::Unknown,
                None,
                &regular_chains.empty,
            );
            for observed in &mut parsed {
                observed.analyzable = false;
            }
            rules.append(&mut parsed);
            continue;
        };
        for context in entry_points {
            let mut parsed = parse_nft_rule(
                rule,
                family,
                table,
                chain,
                context.hook,
                context.priority,
                &regular_chains.empty,
            );
            for observed in &mut parsed {
                observed.analyzable = false;
            }
            rules.append(&mut parsed);
        }
    }
    rules.sort_by(|left, right| {
        (
            left.family,
            &left.table,
            &left.chain,
            left.handle,
            left.verdict,
        )
            .cmp(&(
                right.family,
                &right.table,
                &right.chain,
                right.handle,
                right.verdict,
            ))
    });
    rules
}

type NftChainKey = (String, String, String);

/// Object kinds `nft --json list ruleset` emits as flat listing entries.
const NFT_LISTING_OBJECTS: &[&str] = &[
    "metainfo",
    "table",
    "chain",
    "rule",
    "set",
    "map",
    "element",
    "flowtable",
    "counter",
    "quota",
    "limit",
    "secmark",
    "synproxy",
    "ct helper",
    "ct timeout",
    "ct expectation",
];

#[derive(Default)]
struct RegularChains {
    /// Declared regular chains that hold no rule at all. Nothing is listed
    /// for a malformed or inconsistent listing.
    empty: BTreeSet<NftChainKey>,
    /// The hooks each regular chain provably runs on; see
    /// [`observe_regular_chains`]. Chains left out keep an unknown hook.
    entry_points: BTreeMap<NftChainKey, Vec<ChainContext>>,
}

/// Resolves, for each regular chain whose every entry is provably a jump or
/// goto path starting at base chains with known hooks, the distinct hooks it
/// runs on (priority kept only when all base chains of that hook agree).
///
/// A chain is left out, and so keeps an unknown hook, when no base chain
/// reaches it, when it can be entered from a chain whose own hook is unknown
/// (a base chain on an unrecognized hook, or an unreached chain), or when a
/// verdict held in a named set or map targets it (the lookup site is not
/// resolved). Nothing is resolved at all (the default value) when the listing
/// is malformed or inconsistent: a listing entry that is not a single
/// known listing object, a chain, rule, or transfer that cannot be placed, a rule whose
/// expression list is missing or holds anything but single-statement objects, a chain declared twice, a rule in an undeclared
/// chain, or a transfer to anything but a declared regular chain.
///
/// A chain reached from an output or postrouting base chain also keeps an
/// unknown hook: locally generated traffic crosses those hooks before it is
/// delivered to INPUT, which the per-path hook model does not represent.
fn observe_regular_chains(
    entries: &[serde_json::Value],
    base_chains: &BTreeMap<NftChainKey, ChainContext>,
) -> RegularChains {
    let text = |value: &serde_json::Value, key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mut edges: BTreeMap<NftChainKey, BTreeSet<String>> = BTreeMap::new();
    let mut unknown_entry: BTreeSet<NftChainKey> = BTreeSet::new();
    let mut declared: BTreeSet<NftChainKey> = BTreeSet::new();
    let mut all_chains: BTreeSet<NftChainKey> = BTreeSet::new();
    let mut rules_in_chain: BTreeSet<NftChainKey> = BTreeSet::new();
    for entry in entries {
        // One known listing object per entry: an entry holding several would
        // let one hide another, and anything else (a command envelope such
        // as `add`, an object kind this parser does not know) may carry
        // rules or chains it would not see.
        let listed = entry
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.keys().next())
            .is_some_and(|kind| NFT_LISTING_OBJECTS.contains(&kind.as_str()));
        if !listed {
            return RegularChains::default();
        }
        if let Some(chain) = entry.get("chain") {
            let identified = text(chain, "family").is_some()
                && text(chain, "table").is_some()
                && text(chain, "name").is_some();
            let hook_readable = chain
                .get("hook")
                .is_none_or(|hook| hook.is_null() || hook.is_string());
            if !identified || !hook_readable {
                return RegularChains::default();
            }
            if let (Some(family), Some(table), Some(name)) = (
                text(chain, "family"),
                text(chain, "table"),
                text(chain, "name"),
            ) {
                let key = (family, table, name);
                if !all_chains.insert(key.clone()) {
                    // Declared twice: which declaration holds is unknown.
                    return RegularChains::default();
                }
                if !base_chains.contains_key(&key) {
                    declared.insert(key);
                }
            }
            continue;
        }
        if let Some(rule) = entry.get("rule") {
            let (Some(family), Some(table), Some(chain)) = (
                text(rule, "family"),
                text(rule, "table"),
                text(rule, "chain"),
            ) else {
                return RegularChains::default();
            };
            let mut targets = BTreeSet::new();
            // Every statement must be a single-key object: anything else is
            // not a listing this parser can read unambiguously.
            let well_formed = rule
                .get("expr")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|expressions| {
                    expressions.iter().all(|expression| {
                        expression
                            .as_object()
                            .is_some_and(|statement| statement.len() == 1)
                    })
                });
            if !well_formed || !collect_nft_transfer_targets(rule, &mut targets) {
                return RegularChains::default();
            }
            let key = (family, table, chain);
            rules_in_chain.insert(key.clone());
            edges.entry(key).or_default().extend(targets);
            continue;
        }
        // Sets, maps, and any other object may hold verdicts whose lookup
        // site this parser does not resolve.
        for object in entry.as_object().into_iter().flat_map(|map| map.values()) {
            let mut targets = BTreeSet::new();
            if !collect_nft_transfer_targets(object, &mut targets) {
                return RegularChains::default();
            }
            if targets.is_empty() {
                continue;
            }
            let (Some(family), Some(table)) = (text(object, "family"), text(object, "table"))
            else {
                return RegularChains::default();
            };
            unknown_entry.extend(
                targets
                    .into_iter()
                    .map(|target| (family.clone(), table.clone(), target)),
            );
        }
    }

    // Narrowing needs a self-consistent listing: every rule sits in a
    // declared chain and every transfer targets a declared regular chain
    // (the kernel never lets a rule jump to a base chain).
    let consistent = edges.iter().all(|(source, targets)| {
        all_chains.contains(source)
            && targets.iter().all(|target| {
                declared.contains(&(source.0.clone(), source.1.clone(), target.clone()))
            })
    }) && unknown_entry.iter().all(|chain| declared.contains(chain));
    if !consistent {
        return RegularChains::default();
    }

    let reachable_from = |start: &NftChainKey| {
        let mut seen = BTreeSet::new();
        let mut pending = vec![start.clone()];
        while let Some(current) = pending.pop() {
            for target in edges.get(&current).into_iter().flatten() {
                let next = (current.0.clone(), current.1.clone(), target.clone());
                if !base_chains.contains_key(&next) && seen.insert(next.clone()) {
                    pending.push(next);
                }
            }
        }
        seen
    };
    let mut contexts: BTreeMap<NftChainKey, Vec<ChainContext>> = BTreeMap::new();
    for (base, context) in base_chains {
        for chain in reachable_from(base) {
            if matches!(
                context.hook,
                Hook::Unknown | Hook::Output | Hook::Postrouting
            ) {
                unknown_entry.insert(chain);
            } else {
                contexts.entry(chain).or_default().push(*context);
            }
        }
    }
    // A chain no base chain reaches has an unknown hook, and so does
    // everything it transfers to.
    unknown_entry.extend(
        declared
            .iter()
            .chain(edges.keys())
            .filter(|chain| !base_chains.contains_key(*chain) && !contexts.contains_key(*chain))
            .cloned(),
    );
    for start in unknown_entry.clone() {
        unknown_entry.extend(reachable_from(&start));
    }
    let entry_points = contexts
        .into_iter()
        .filter(|(chain, _)| !unknown_entry.contains(chain))
        .map(|(chain, reaching)| {
            let mut by_hook: BTreeMap<Hook, BTreeSet<Option<i32>>> = BTreeMap::new();
            for context in reaching {
                by_hook
                    .entry(context.hook)
                    .or_default()
                    .insert(context.priority);
            }
            let entry_points = by_hook
                .into_iter()
                .map(|(hook, priorities)| ChainContext {
                    hook,
                    priority: if priorities.len() == 1 {
                        priorities.into_iter().next().flatten()
                    } else {
                        None
                    },
                })
                .collect();
            (chain, entry_points)
        })
        .collect();
    let empty = declared
        .iter()
        .filter(|chain| !rules_in_chain.contains(*chain))
        .cloned()
        .collect();
    RegularChains {
        empty,
        entry_points,
    }
}

/// Collects every `jump`/`goto` target nested anywhere in `value` (including
/// inline verdict maps). Returns false when a transfer has no readable target.
fn collect_nft_transfer_targets(value: &serde_json::Value, targets: &mut BTreeSet<String>) -> bool {
    match value {
        serde_json::Value::Object(map) => map.iter().all(|(key, nested)| {
            if key == "jump" || key == "goto" {
                let Some(target) = nested.get("target").and_then(serde_json::Value::as_str) else {
                    return false;
                };
                targets.insert(target.to_owned());
                true
            } else {
                collect_nft_transfer_targets(nested, targets)
            }
        }),
        serde_json::Value::Array(items) => items
            .iter()
            .all(|nested| collect_nft_transfer_targets(nested, targets)),
        _ => true,
    }
}

fn unclassified_nft_rule(
    rule: &serde_json::Value,
    family: Option<&str>,
    table: Option<&str>,
    chain: Option<&str>,
) -> Vec<ObservedFirewallRule> {
    let mut families = family.map(nft_family).unwrap_or_default();
    if families.is_empty() {
        families.extend([AddressFamily::Ipv4, AddressFamily::Ipv6]);
    }
    families
        .into_iter()
        .map(|address_family| ObservedFirewallRule {
            family: address_family,
            table: table.unwrap_or("unknown").into(),
            chain: chain.unwrap_or("unknown").into(),
            hook: Hook::Unknown,
            priority: None,
            handle: rule.get("handle").and_then(serde_json::Value::as_u64),
            owner: Ownership::Unknown,
            verdict: ObservedRuleVerdict::Unknown,
            source_subnets: Vec::new(),
            destination_subnets: Vec::new(),
            protocol: None,
            destination_ports: Vec::new(),
            input_interfaces: Vec::new(),
            address_family: None,
            analyzable: false,
        })
        .collect()
}

fn nft_hook(value: &str) -> Hook {
    match value {
        "input" => Hook::Input,
        "forward" => Hook::Forward,
        "prerouting" => Hook::Prerouting,
        "postrouting" => Hook::Postrouting,
        "output" => Hook::Output,
        _ => Hook::Unknown,
    }
}

fn parse_nft_rule(
    rule: &serde_json::Value,
    family: &str,
    table: &str,
    chain: &str,
    hook: Hook,
    priority: Option<i32>,
    empty_chains: &BTreeSet<NftChainKey>,
) -> Vec<ObservedFirewallRule> {
    if nft_family(family).is_empty() {
        return unclassified_nft_rule(rule, Some(family), Some(table), Some(chain));
    }
    if is_transfer_to_empty_chain(rule, family, table, empty_chains) {
        return Vec::new();
    }
    let Some(expressions) = rule.get("expr").and_then(serde_json::Value::as_array) else {
        return nft_family(family)
            .into_iter()
            .map(|address_family| ObservedFirewallRule {
                family: address_family,
                table: table.into(),
                chain: chain.into(),
                hook,
                priority,
                handle: rule.get("handle").and_then(serde_json::Value::as_u64),
                owner: Ownership::Unknown,
                verdict: ObservedRuleVerdict::Unknown,
                source_subnets: Vec::new(),
                destination_subnets: Vec::new(),
                protocol: None,
                destination_ports: Vec::new(),
                input_interfaces: Vec::new(),
                address_family: None,
                analyzable: false,
            })
            .collect();
    };
    let mut verdict = ObservedRuleVerdict::Other;
    let mut matches = NftMatchState::default();
    let mut analyzable = true;
    for expression in expressions {
        if expression.get("counter").is_some() {
            continue;
        }
        if expression.get("masquerade").is_some()
            || expression.get("snat").is_some()
            || expression.get("dnat").is_some()
        {
            continue;
        }
        if let Some(value) = expression.get("drop") {
            if !value.is_null() {
                analyzable = false;
            }
            verdict = ObservedRuleVerdict::Drop;
            break;
        }
        if let Some(value) = expression.get("reject") {
            let _ = value;
            verdict = ObservedRuleVerdict::Reject;
            break;
        }
        if expression.get("accept").is_some() {
            verdict = ObservedRuleVerdict::Accept;
            break;
        }
        if expression.get("jump").is_some() || expression.get("goto").is_some() {
            verdict = ObservedRuleVerdict::Unknown;
            analyzable = false;
            break;
        }
        if let Some(matcher) = expression.get("match") {
            if !parse_nft_match(matcher, &mut matches) {
                analyzable = false;
            }
            continue;
        }
        analyzable = false;
        verdict = ObservedRuleVerdict::Unknown;
        break;
    }
    if verdict == ObservedRuleVerdict::Other && !analyzable {
        // Unsupported terminal statements (for example a verdict map) can
        // hide a drop even when no literal drop expression was recognized.
        verdict = ObservedRuleVerdict::Unknown;
    }
    if !matches!(
        verdict,
        ObservedRuleVerdict::Drop | ObservedRuleVerdict::Reject | ObservedRuleVerdict::Unknown
    ) {
        return Vec::new();
    }
    let families = nft_family(family);
    let handle = rule.get("handle").and_then(serde_json::Value::as_u64);
    families
        .into_iter()
        .map(|family| ObservedFirewallRule {
            family,
            table: table.into(),
            chain: chain.into(),
            hook,
            priority,
            handle,
            owner: Ownership::Unknown,
            verdict,
            source_subnets: matches.source_subnets.clone(),
            destination_subnets: matches.destination_subnets.clone(),
            protocol: matches.protocol,
            destination_ports: matches.destination_ports.clone(),
            input_interfaces: matches.input_interfaces.clone(),
            address_family: matches.address_family,
            analyzable,
        })
        .collect()
}

/// xtables match extensions verified never to drop a packet themselves.
/// An xtables match can set `hotdrop` (for example `hashlimit` when it cannot
/// allocate an entry), and nft_compat turns that into a drop. `addrtype` has
/// no hotdrop path in Linux 5.10 through 6.8 (net/netfilter/xt_addrtype.c).
const NON_DROPPING_XT_MATCHES: &[&str] = &["addrtype"];

/// True for a rule that does nothing to any packet: only plain counters and
/// the verified xtables match, ending in a `jump` to a chain that holds no
/// rule in the observed listing. Entering an empty chain by `jump` returns to
/// the next rule at once, so the rule changes neither the packet's contents,
/// nor its verdict, nor where evaluation continues, whatever it matches.
/// A `goto` is different (it returns to the caller's caller, skipping the
/// rest of the chain), and a native match may consult stateful objects, so
/// neither qualifies. Any other statement, extension, or target leaves the
/// rule to the ordinary analysis, where a transfer is a possible drop.
fn is_transfer_to_empty_chain(
    rule: &serde_json::Value,
    family: &str,
    table: &str,
    empty_chains: &BTreeSet<NftChainKey>,
) -> bool {
    let Some((transfer, predicates)) = rule
        .get("expr")
        .and_then(serde_json::Value::as_array)
        .and_then(|expressions| expressions.split_last())
    else {
        return false;
    };
    // The single `(name, value)` of a well-formed statement object.
    fn statement(expression: &serde_json::Value) -> Option<(&str, &serde_json::Value)> {
        expression
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|object| object.iter().next())
            .map(|(key, value)| (key.as_str(), value))
    }
    let targets_empty_chain = statement(transfer).is_some_and(|(key, value)| {
        key == "jump"
            && value
                .as_object()
                .filter(|object| object.len() == 1)
                .and_then(|object| object.get("target"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|target| {
                    empty_chains.contains(&(family.to_owned(), table.to_owned(), target.to_owned()))
                })
    });
    targets_empty_chain
        && predicates.iter().all(|expression| {
            statement(expression).is_some_and(|(key, value)| match key {
                // A bare counter; a named counter or quota reference is not.
                "counter" => value.as_object().is_some_and(|counter| {
                    counter
                        .keys()
                        .all(|field| field == "packets" || field == "bytes")
                }),
                "xt" => {
                    value.get("type").and_then(serde_json::Value::as_str) == Some("match")
                        && value
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|name| NON_DROPPING_XT_MATCHES.contains(&name))
                }
                _ => false,
            })
        })
}

#[derive(Default)]
struct NftMatchState {
    source_subnets: Vec<ipnet::IpNet>,
    destination_subnets: Vec<ipnet::IpNet>,
    protocol: Option<Protocol>,
    destination_ports: Vec<PortRange>,
    input_interfaces: Vec<String>,
    address_family: Option<AddressFamily>,
}

fn parse_nft_match(matcher: &serde_json::Value, state: &mut NftMatchState) -> bool {
    let (Some(operator), Some(left), Some(right)) = (
        matcher.get("op").and_then(serde_json::Value::as_str),
        matcher.get("left"),
        matcher.get("right"),
    ) else {
        return false;
    };
    if operator != "==" {
        return false;
    }
    if left
        .get("meta")
        .and_then(|value| value.get("key"))
        .and_then(serde_json::Value::as_str)
        == Some("iifname")
    {
        // `@name` is a set reference, not an interface called "@name": it is
        // kept so a change of set is still observed, but the core never reads
        // it as an exact name and the rule is not fully analyzable.
        return right
            .as_str()
            .filter(|value| !value.contains('*'))
            .is_some_and(|value| {
                state.input_interfaces.push(value.into());
                !value.starts_with('@')
            });
    }
    if left
        .get("meta")
        .and_then(|value| value.get("key"))
        .and_then(serde_json::Value::as_str)
        == Some("nfproto")
    {
        state.address_family = match right.as_str() {
            Some("ipv4") => Some(AddressFamily::Ipv4),
            Some("ipv6") => Some(AddressFamily::Ipv6),
            _ => return false,
        };
        return true;
    }
    if left
        .get("meta")
        .and_then(|value| value.get("key"))
        .and_then(serde_json::Value::as_str)
        == Some("l4proto")
    {
        state.protocol = match right.as_str() {
            Some("tcp") => Some(Protocol::Tcp),
            Some("udp") => Some(Protocol::Udp),
            Some("icmp") => Some(Protocol::Icmp),
            Some("ipv6-icmp") => Some(Protocol::Icmpv6),
            _ => return false,
        };
        return true;
    }
    let Some(payload) = left.get("payload") else {
        return false;
    };
    let (Some(payload_protocol), Some(field)) = (
        payload.get("protocol").and_then(serde_json::Value::as_str),
        payload.get("field").and_then(serde_json::Value::as_str),
    ) else {
        return false;
    };
    match (payload_protocol, field) {
        ("ip", "saddr") | ("ip6", "saddr") => {
            let Some(network) = parse_ip_network(right) else {
                return false;
            };
            state.source_subnets.push(network);
            true
        }
        ("ip", "daddr") | ("ip6", "daddr") => {
            let Some(network) = parse_ip_network(right) else {
                return false;
            };
            state.destination_subnets.push(network);
            true
        }
        ("tcp", "dport") | ("udp", "dport") => {
            let Some(port) = right.as_u64().and_then(|value| u16::try_from(value).ok()) else {
                return false;
            };
            state.destination_ports.push(PortRange {
                start: port,
                end: port,
            });
            let observed = if payload_protocol == "tcp" {
                Protocol::Tcp
            } else {
                Protocol::Udp
            };
            if state.protocol.is_some_and(|value| value != observed) {
                return false;
            }
            state.protocol = Some(observed);
            true
        }
        _ => false,
    }
}

fn parse_ip_network(value: &serde_json::Value) -> Option<ipnet::IpNet> {
    if let Some(address) = value.as_str() {
        if let Ok(network) = address.parse() {
            return Some(network);
        }
        let address: IpAddr = address.parse().ok()?;
        return Some(ipnet::IpNet::from(address));
    }
    let prefix = value.get("prefix")?;
    let address: IpAddr = prefix.get("addr")?.as_str()?.parse().ok()?;
    let length: u8 = prefix.get("len")?.as_u64()?.try_into().ok()?;
    ipnet::IpNet::new(address, length).ok()
}

/// Whether an `iptables-save` dump holds no table: valid UTF-8 of nothing
/// but blank lines and `#` comments (the header and trailer a frontend prints
/// around its tables), or nothing at all.
fn iptables_dump_is_empty(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.lines()
            .map(str::trim)
            .all(|line| line.is_empty() || line.starts_with('#'))
    })
}

fn parse_iptables(bytes: &[u8], family: AddressFamily) -> Option<BackendObservation> {
    let mut hooks = Vec::new();
    let mut resources = Vec::new();
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.starts_with("#") || !text.lines().any(|line| line == "COMMIT") {
        return None;
    }
    for line in text.lines() {
        if let Some(chain) = line.strip_prefix(":") {
            let name = chain.split_whitespace().next()?;
            let (hook, priority, path) = match name {
                "INPUT" => (Some(Hook::Input), None, PacketPath::Input),
                "FORWARD" => (Some(Hook::Forward), None, PacketPath::Forward),
                _ => (None, None, PacketPath::Forward),
            };
            if let Some(hook) = hook {
                hooks.push(HookObservation {
                    hook,
                    priority,
                    present: CapabilityState::Supported,
                });
            }
            resources.push(ResourceObservation {
                name: name.into(),
                ownership: Ownership::Unknown,
                path,
                family,
                hook,
            });
        }
    }
    if resources.is_empty() {
        return None;
    }
    resources.sort_by(|a, b| a.name.cmp(&b.name).then(a.family.cmp(&b.family)));
    hooks.sort_by_key(|h| (h.hook, h.priority));
    Some(BackendObservation {
        backend: BackendKind::Iptables,
        // iptables-save cannot prove which manager created a user chain or
        // whether Docker is running in iptables mode. Chain names alone are
        // insufficient evidence, so the planner must block Docker-specific use.
        mode: BackendMode::Unknown,
        identity: "iptables-save".into(),
        version: None,
        generation: 0,
        hooks,
        resources,
        rules: Vec::new(),
        ruleset: None,
        limitations: vec![
            "iptables-save does not expose reliable hook priority or chain ownership metadata"
                .into(),
        ],
        owned_table: None,
        hooks_without_foreign_chains: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
