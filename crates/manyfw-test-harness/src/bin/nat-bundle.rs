//! Build a live-observation-bound planner input for #65 stage 4's
//! disposable-VM NAT tests. This is test tooling, not a production adapter.
//!
//! Usage: `nat-bundle SNAPSHOT POLICY`. POLICY is a schema v2 policy file
//! (TOML, validated like `manyfw check`) holding `[[nat]]` entries; SNAPSHOT
//! is `manyfw discover`'s output (its host part carries the addresses,
//! routes, and forwarding sysctls the plan is judged against). The backend
//! observation and the owned table come from one consistent firewall
//! capture; only facts an `nft --check` probe of the exact constructs
//! (FORWARD/conntrack, schema v2, and the nat chains) proves are projected.

use manyfw_core::backend::{BackendKind, PlannerInput};
use manyfw_test_harness::docker_forward::{self, ProvedFacts};
use manyfw_test_harness::nft_probe;
use std::{fs::File, io::Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let snapshot_path = args.next().ok_or("missing observation snapshot")?;
    let policy_path = args.next().ok_or("missing policy file")?;
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    let report = manyfw_core::parse_and_normalize(&std::fs::read_to_string(policy_path)?)
        .map_err(|error| std::io::Error::other(format!("invalid policy: {error:?}")))?;
    if report.policy.version != 2 || report.policy.nat.is_empty() {
        return Err("the policy must be schema v2 with at least one [[nat]] entry".into());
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
    // The plan adds the nat chains on first Apply: probe their exact
    // constructs without mutation.
    nft_probe::verify_nft_capabilities_with(true, false, true)?;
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
        policy: report.policy,
        observation: snapshot,
        backend,
    };
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &input)?;
    writeln!(stdout)?;
    Ok(())
}
