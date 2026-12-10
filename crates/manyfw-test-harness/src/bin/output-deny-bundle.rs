//! Build a live-observation-bound planner input for #65 stage 3's
//! disposable-VM OUTPUT deny test. This is test tooling, not a production
//! adapter.
//!
//! Usage: `output-deny-bundle SNAPSHOT DENIED_CIDR PORT[,PORT...]`. The
//! policy is schema v2 with an allow default and one rule: `host:self` ->
//! `cidr:DENIED_CIDR` TCP PORTs, deny. SNAPSHOT is `manyfw discover`'s
//! output (its host part carries the `/etc/resolv.conf` nameservers the
//! plan's DNS warning is judged against). The backend observation and the
//! owned table come from one consistent firewall capture; only facts an
//! `nft --check` probe of the exact constructs (FORWARD/conntrack, schema
//! v2, and the output chain) proves are projected.

use manyfw_core::backend::{BackendKind, PlannerInput};
use manyfw_test_harness::docker_forward::{self, ProvedFacts};
use manyfw_test_harness::{nft_probe, output_deny};
use std::{fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let snapshot_path = args.next().ok_or("missing observation snapshot")?;
    let denied: ipnet::IpNet = args.next().ok_or("missing denied CIDR")?.parse()?;
    let ports = args
        .next()
        .ok_or("missing port list")?
        .split(',')
        .map(str::parse::<u16>)
        .collect::<Result<Vec<_>, _>>()?;
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    if ports.is_empty() || ports.contains(&0) {
        return Err("ports must be non-zero".into());
    }
    let snapshot: manyfw_core::snapshot::ObservationSnapshot =
        serde_json::from_reader(File::open(snapshot_path)?)?;
    let captured = manyfw_linux::capture_firewall(manyfw_linux::CaptureScope {
        nat: false,
        observation: true,
    })
    .map_err(|error| std::io::Error::other(format!("firewall capture failed: {error:?}")))?;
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
    // The plan adds the output chain on first Apply: probe its exact
    // constructs without mutation instead of requiring the chain to exist.
    nft_probe::verify_nft_capabilities(true, true)?;
    docker_forward::project_proved_facts(
        &mut backend,
        &ProvedFacts {
            owned_chains,
            forward_probe: true,
            v2_probe: true,
            verified_dnat: Vec::new(),
        },
    );
    let input = PlannerInput {
        policy: output_deny::policy(denied, &ports),
        observation: snapshot,
        backend,
    };
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &input)?;
    writeln!(stdout)?;
    Ok(())
}
