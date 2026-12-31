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
use manyfw_test_harness::nft_probe;
use std::{fs::File, io::Write, net::IpAddr};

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
        link_local_to_input: false,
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
    let owned_chains = nft_probe::verify_owned_table(&nft_probe::owned_table_objects(&ruleset))?;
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
    nft_probe::verify_nft_capabilities(v2.is_some(), false)?;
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
