//! Which ifindex each planned `docker:` source bridge has in this boot
//! (#68). One rule for docker-sync, `forward-check`, and `status`: in the
//! boot the plan was applied in, the planned one; in a later boot, the one
//! already accepted for this boot (recorded, or held by the watching
//! docker-sync), else the one [`prove_docker_source_link`] accepts. Only
//! docker-sync records a proof; until it has, the read-only commands count it
//! as missing evidence.

use super::{STORE, docker_sync::Observation};
use manyfw_core::backend::{DockerSourceNetwork, SourceLinks, Unproven, prove_docker_source_link};
use manyfw_core::transaction::{
    CORRELATION_REPAIR, CorrelatedNetwork, LinkCorrelation, TransactionPlan, TransactionRecord,
    apply_boot, read_link_correlation,
};
use std::collections::BTreeMap;
use std::path::Path;

/// What durable state says about the boots, read once.
pub(crate) struct BootEvidence {
    /// The kernel's boot ID now.
    pub(crate) boot: Result<String, String>,
    /// The record's re-correlation file, unverified.
    pub(crate) stored: Result<Option<LinkCorrelation>, String>,
    /// What this process already accepted for the record in this boot; empty
    /// for the read-only commands.
    pub(crate) held: Vec<CorrelatedNetwork>,
}

/// The networks a watching docker-sync accepted, by transaction and boot:
/// they stay authoritative if the file disappears. Lost with the process.
#[derive(Default)]
pub(crate) struct Held(BTreeMap<(String, String), BTreeMap<String, CorrelatedNetwork>>);

impl Held {
    pub(crate) fn get(&self, transaction: &str, boot: &str) -> Vec<CorrelatedNetwork> {
        self.0
            .get(&(transaction.to_owned(), boot.to_owned()))
            .map(|networks| networks.values().cloned().collect())
            .unwrap_or_default()
    }

    pub(crate) fn insert(&mut self, transaction: &str, boot: &str, networks: &[CorrelatedNetwork]) {
        if networks.is_empty() {
            return;
        }
        self.0
            .entry((transaction.to_owned(), boot.to_owned()))
            .or_default()
            .extend(
                networks
                    .iter()
                    .map(|network| (network.name.clone(), network.clone())),
            );
    }
}

#[derive(Default)]
pub(crate) struct Resolution {
    pub(crate) links: SourceLinks,
    /// This boot's correlated networks: the recorded ones, then the newly
    /// proven.
    pub(crate) correlated: Vec<CorrelatedNetwork>,
    /// The names in `correlated` that are not recorded yet.
    pub(crate) unrecorded: Vec<String>,
}

impl Resolution {
    /// A proof that could not be recorded is not used: the next step could
    /// otherwise accept yet another link within the same boot.
    pub(crate) fn discard_unrecorded(&mut self, reason: &str) {
        if let SourceLinks::Rebooted(links) = &mut self.links {
            for name in &self.unrecorded {
                links.insert(name.clone(), Err(Unproven::EvidenceGap(reason.to_owned())));
            }
        }
        self.correlated
            .retain(|network| !self.unrecorded.contains(&network.name));
        self.unrecorded.clear();
    }
}

/// The planned `docker:` source networks of `plan`, one per name.
fn planned_networks(
    plan: &TransactionPlan,
) -> (
    Vec<manyfw_core::backend::DockerSourceSet>,
    BTreeMap<String, DockerSourceNetwork>,
) {
    let operations = plan
        .operations
        .iter()
        .filter_map(|operation| operation.planned_operation.clone())
        .collect::<Vec<_>>();
    let sets = manyfw_core::backend::docker_source_sets(&operations);
    let networks = sets
        .iter()
        .flat_map(|set| set.networks.iter())
        .map(|network| (network.name.clone(), network.clone()))
        .collect();
    (sets, networks)
}

/// The ifindexes authoritative now for the source networks of `record`'s
/// plan. Anything that leaves it unclear refuses every network.
pub(crate) fn resolve(
    record: &TransactionRecord,
    evidence: &BootEvidence,
    observation: &Observation,
    unix_time: u64,
) -> Resolution {
    let (sets, planned) = planned_networks(&record.plan);
    if planned.is_empty() {
        return Resolution::default();
    }
    let refuse = |unproven: Unproven| Resolution {
        links: SourceLinks::Rebooted(
            planned
                .keys()
                .map(|name| (name.clone(), Err(unproven.clone())))
                .collect(),
        ),
        ..Resolution::default()
    };
    let gap = |reason: String| refuse(Unproven::EvidenceGap(reason));
    let applied = match apply_boot(record) {
        // No boot recorded (an earlier build): a reboot cannot be told from
        // a replaced link, so the planned ifindex stands.
        Ok(None) => return Resolution::default(),
        Ok(Some(boot)) => boot,
        Err(error) => return refuse(Unproven::Mismatch(error)),
    };
    let boot = match &evidence.boot {
        Ok(boot) if !boot.is_empty() => boot,
        Ok(_) => return gap("the kernel's boot ID is empty".into()),
        Err(error) => return gap(format!("the kernel's boot ID cannot be read: {error}")),
    };
    if *boot == applied {
        return Resolution::default();
    }
    let recorded = match &evidence.stored {
        Ok(None) => &[][..],
        Ok(Some(stored)) => match stored.verify(record) {
            Ok(()) if stored.boot_id == *boot => &stored.networks[..],
            // An earlier boot's: proven anew.
            Ok(()) => &[][..],
            Err(error) => return refuse(Unproven::Mismatch(error)),
        },
        Err(error) => return gap(error.clone()),
    };

    let (docker, links) = observation;
    let mut resolution = Resolution::default();
    let mut by_name = BTreeMap::new();
    for (name, network) in &planned {
        let stored = recorded.iter().find(|entry| entry.name == *name);
        let held = evidence.held.iter().find(|entry| entry.name == *name);
        let ifindex = match (stored, held) {
            (Some(stored), Some(held)) if stored.ifindex != held.ifindex => {
                Err(Unproven::Mismatch(format!(
                    "its re-correlation record says ifindex {}, not the {} accepted before: {CORRELATION_REPAIR}",
                    stored.ifindex, held.ifindex
                )))
            }
            (Some(entry), _) | (None, Some(entry)) => {
                if entry.id == network.id
                    && entry.bridge == network.bridge.name
                    && entry.planned_ifindex == network.bridge.ifindex
                {
                    resolution.correlated.push(entry.clone());
                    // Held only: the file is gone, so it is written again.
                    if stored.is_none() {
                        resolution.unrecorded.push(name.clone());
                    }
                    Ok(entry.ifindex)
                } else {
                    Err(Unproven::Mismatch(format!(
                        "its re-correlation record does not match the plan: {CORRELATION_REPAIR}"
                    )))
                }
            }
            (None, None) => match links {
                Err(error) => Err(Unproven::EvidenceGap(format!(
                    "this namespace's links cannot be read: {error}"
                ))),
                Ok((interfaces, addresses)) => prove_docker_source_link(
                    &sets, name, docker, interfaces, addresses,
                )
                .inspect(|ifindex| {
                    resolution.correlated.push(CorrelatedNetwork {
                        name: name.clone(),
                        id: network.id.clone(),
                        bridge: network.bridge.name.clone(),
                        planned_ifindex: network.bridge.ifindex,
                        ifindex: *ifindex,
                        unix_time,
                    });
                    resolution.unrecorded.push(name.clone());
                }),
            },
        };
        by_name.insert(name.clone(), ifindex);
    }
    // Saving would drop a refused entry, and the next step would prove its
    // network anew, at whatever link is there.
    let refused_entry = recorded
        .iter()
        .any(|entry| matches!(by_name.get(&entry.name), Some(Err(_))));
    resolution.links = SourceLinks::Rebooted(by_name);
    if refused_entry {
        resolution.discard_unrecorded(
            "nothing new is recorded while another network's re-correlation record is refused",
        );
    }
    resolution
}

pub(crate) fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(crate) fn boot_id() -> Result<String, String> {
    use manyfw_core::transaction::{Clock, LinuxClock};
    LinuxClock
        .now()
        .map(|reading| reading.boot_id)
        .map_err(|error| error.to_string())
}

fn live_evidence(record: &TransactionRecord) -> BootEvidence {
    BootEvidence {
        boot: boot_id(),
        stored: read_link_correlation(
            &Path::new(STORE).join("transactions"),
            &record.plan.transaction_id,
            0,
        ),
        held: Vec::new(),
    }
}

/// [`resolve`] against this host, for the read-only commands: nothing is
/// recorded.
pub(crate) fn live_source_links(
    record: &TransactionRecord,
    observation: &Observation,
) -> SourceLinks {
    read_only_links(record, &live_evidence(record), observation, unix_time())
}

/// [`resolve`] for a reader that records nothing: a proof docker-sync has not
/// recorded admits nothing yet, so it is missing evidence, never healthy.
pub(crate) fn read_only_links(
    record: &TransactionRecord,
    evidence: &BootEvidence,
    observation: &Observation,
    unix_time: u64,
) -> SourceLinks {
    let mut resolution = resolve(record, evidence, observation, unix_time);
    resolution.discard_unrecorded("the re-correlation is not recorded by docker-sync yet");
    resolution.links
}

/// What `status` says of the networks re-correlated and recorded in this
/// boot, one line each.
pub(crate) fn recorded_lines(record: &TransactionRecord) -> Vec<String> {
    let evidence = live_evidence(record);
    let (Ok(boot), Ok(Some(stored))) = (evidence.boot, evidence.stored) else {
        return Vec::new();
    };
    lines(record, &boot, &stored)
}

/// The lines of a correlation that is authoritative in `boot`.
pub(crate) fn lines(
    record: &TransactionRecord,
    boot: &str,
    stored: &LinkCorrelation,
) -> Vec<String> {
    let applied_earlier = matches!(apply_boot(record), Ok(Some(applied)) if applied != boot);
    if !applied_earlier || stored.boot_id != boot || stored.verify(record).is_err() {
        return Vec::new();
    }
    stored
        .networks
        .iter()
        .map(|network| {
            format!(
                "Docker network {} re-correlated after a reboot: bridge {} ifindex {} -> {} (boot {}, by {}, at unix time {})",
                network.name,
                network.bridge,
                network.planned_ifindex,
                network.ifindex,
                stored.boot_id,
                stored.writer,
                network.unix_time
            )
        })
        .collect()
}
