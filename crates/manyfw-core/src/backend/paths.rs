//! Path-sensitive conflict analysis for planned INPUT allows (issue #55).
//!
//! The firewall adapters turn every foreign ruleset they can read into an
//! ordered, structured [`ForeignRuleset`]. For each planned allow this module
//! follows the allowed traffic through every base chain on its path (rule
//! order, `jump`/`goto`/`return`, verdict maps), carrying an exact description
//! of the packets still under evaluation. A drop is reported only when some of
//! the allowed traffic can reach it; anything this model cannot decide keeps
//! the traffic (both outcomes are explored) and turns a finding into a
//! possible conflict. Statements that can change a packet are never ruled out
//! by later comparisons: see [`Statement`] and `docs/specs/nftables-by-default.md`
//! (conflict-analysis decisions) for the soundness arguments.

use super::{
    AddressFamily, ConflictDiagnostic, ConflictSubject, Hook, ObservedFirewallRule,
    ObservedRuleVerdict, PacketPath, PlanOperation,
};
use crate::{Action, InterfaceSelector, PortRange, PortScope, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// Priority of ManyFW's own input base chain; it decides the allow.
pub const MANAGED_INPUT_CHAIN_PRIORITY: i32 = -300;
/// Netfilter's source NAT priority (NF_IP_PRI_NAT_SRC).
const SRCNAT_PRIORITY: i32 = 100;
/// Netfilter's conntrack priority (NF_IP_PRI_CONNTRACK).
const CONNTRACK_PRIORITY: i32 = -200;
/// Bound on nested `jump`/`goto` (the kernel's own stack holds 16 levels).
const MAX_DEPTH: usize = 32;
/// Bound on packet-class evaluations per allow and path.
const MAX_STEPS: usize = 200_000;
/// Bound on the main pass's evaluations over all its widening rounds.
const MAX_MAIN_STEPS: usize = 4 * MAX_STEPS;
/// Prefixes a class may carry on one side. A longer complement of a list is
/// not carried: that side keeps the whole class.
const MAX_CLASS_PREFIXES: usize = 16_384;
/// Prefixes that one evaluation counts as one more step of [`MAX_STEPS`], so
/// that the bound holds for the work, not only for the number of evaluations.
const PREFIXES_PER_STEP: usize = 256;

#[cfg(test)]
thread_local! {
    /// Prefixes and port ranges the set arithmetic read, for the tests that
    /// bound it.
    static SET_WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn count_set_work(items: usize) {
    #[cfg(test)]
    SET_WORK.with(|work| work.set(work.get() + items as u64));
    #[cfg(not(test))]
    let _ = items;
}

/// Ordered, structured foreign firewall state for path analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignRuleset {
    /// True when every statement of every listed rule was observed. A flat
    /// projection (older planner inputs) omits rewriting statements, so it is
    /// false there: destination, port, and interface matches outside INPUT
    /// then never rule a rule out.
    pub statements_observed: bool,
    pub chains: Vec<ForeignChain>,
    /// Observation facts that make every allow a possible conflict (a
    /// malformed listing, a table in a family this model does not read).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanalysable: Vec<String>,
    /// This host's local sources, when observed (see [`LocalSources`] and
    /// [`LOCAL_ORIGIN_SOURCES_ONLY_LOCAL`]); `None` keeps every source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_sources: Option<LocalSources>,
    /// The destinations this host delivers to its own sockets, when observed
    /// completely (see [`plan_local_delivery`]): what an INPUT allow that
    /// names no destination (`host:self`) can be addressed to. A foreign
    /// rule that requires a destination address outside this set cannot
    /// concern such an allow. `None`, or a family that is unknown, keeps
    /// every destination possible. Omitted when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_delivery: Option<LocalSources>,
    /// The Docker DNAT rules the NAT verifier proved for published services
    /// in this same listing (#65 stage-2 audit): only these occurrences are
    /// the expected rewrite of a FORWARD allow to that publication, and their
    /// base chain's priority places the translation. Empty: no translation is
    /// expected, every one stays a rewrite.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_dnat: Vec<VerifiedDnat>,
}

/// One verified Docker DNAT rule: where it is in the listing, the base chain
/// that runs it, and the publication it translates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedDnat {
    /// Table family of the rule (`ip` or `ip6`).
    pub table_family: String,
    pub table: String,
    /// The chain holding the rule (a base chain, or a chain it jumps to).
    pub chain: String,
    /// The rule's kernel handle in the listing.
    pub handle: u64,
    /// The prerouting base chain that runs it, and that chain's priority.
    pub base_chain: String,
    pub priority: i32,
    pub family: AddressFamily,
    pub protocol: Protocol,
    /// The publication's host address (`None`: every local address).
    pub host_address: Option<IpAddr>,
    pub host_port: u16,
    pub targets: Vec<IpAddr>,
    pub container_port: u16,
    /// Proof that the rule translates locally destined traffic only (a
    /// `fib daddr type local` / `--dst-type LOCAL` guard on every path to it,
    /// as Docker emits). A publication that names no host address is
    /// expected only with it.
    #[serde(default)]
    pub local_only: bool,
    /// The exact input interfaces the rule excludes (Docker's `! -i B` /
    /// `iifname != "B"`, B the target network's bridge): traffic arriving on
    /// them is not translated. A v2 allow to the publication excludes the
    /// same interfaces, so its domain is the DNAT's (#65 stage-2 Opus audit).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_ingress: Vec<String>,
    /// The link whose subnet holds the targets, when known: where a
    /// `host:published` allow's forwarded connection leaves. Only that
    /// rule's probes read it; unknown keeps every output interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
}

/// This host's local sources: its addresses and the prefixes of routes that
/// deliver locally (AnyIP), for each family whose observation is complete
/// and allows no non-local bind. Locally generated traffic of such a family
/// is analysed with these sources only; a family in `unknown` keeps every
/// source, and the findings on its local-origin path say why.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSources {
    /// The local sources of every known family.
    pub networks: Vec<ipnet::IpNet>,
    /// Families whose local sources are unknown, each with the reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<(AddressFamily, String)>,
    /// Local delivery only: prefixes of a known family for which whether this
    /// host delivers them to itself cannot be told (an encapsulated route).
    /// Not in `networks`; a reader that must not miss a delivery counts them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<ipnet::IpNet>,
    /// Local delivery only: the interfaces nothing can move traffic onto
    /// between hooks (see [`fixed_ingress_interfaces`]).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fixed_ingress: BTreeSet<String>,
}

/// The observed `tun`, `wireguard`, and `bridge` links. A VRF or an ipvlan
/// device can take over another device's packets after PREROUTING, so the
/// ingress interface read there need not be the one the allow names; nothing
/// does that to one of these (ADR-0007, owner decision 2026-12-30). A link of
/// any other kind (a `vrf` among them), of no reported kind, enslaved to
/// another link (a VRF, a bridge), or not observed is not listed.
pub fn fixed_ingress_interfaces(links: &[crate::host::NetworkInterface]) -> BTreeSet<String> {
    links
        .iter()
        .filter(|link| {
            link.master.is_none()
                && matches!(link.kind.as_deref(), Some("tun" | "wireguard" | "bridge"))
        })
        .map(|link| link.name.clone())
        .collect()
}

impl From<Vec<ipnet::IpNet>> for LocalSources {
    /// Known sources for both families.
    fn from(networks: Vec<ipnet::IpNet>) -> Self {
        Self {
            networks,
            ..Self::default()
        }
    }
}

impl FromIterator<ipnet::IpNet> for LocalSources {
    /// Known sources for both families.
    fn from_iter<T: IntoIterator<Item = ipnet::IpNet>>(networks: T) -> Self {
        networks.into_iter().collect::<Vec<_>>().into()
    }
}

impl LocalSources {
    /// One family's local sources, or why they are unknown.
    pub fn of(&self, family: AddressFamily) -> Result<Vec<ipnet::IpNet>, String> {
        let reasons = self
            .unknown
            .iter()
            .filter(|(unknown, _)| *unknown == family)
            .map(|(_, reason)| reason.as_str())
            .collect::<Vec<_>>();
        if !reasons.is_empty() {
            return Err(reasons.join("; "));
        }
        Ok(self
            .networks
            .iter()
            .copied()
            .filter(|network| network_family(network) == family)
            .collect())
    }

    /// One family's [`unresolved`](Self::unresolved) prefixes.
    pub fn unresolved(&self, family: AddressFamily) -> impl Iterator<Item = ipnet::IpNet> + '_ {
        self.unresolved
            .iter()
            .copied()
            .filter(move |network| network_family(network) == family)
    }
}

/// Linux's local routing table.
const RT_TABLE_LOCAL: u32 = 255;

/// Plan-time local sources, per family, by the rule Apply applies to its
/// live reads (issue #63). A family is known only when the host snapshot's
/// addresses and routes are complete, every route record of that family is
/// well formed (its destination of that family, its prefix length at most 32
/// or 128; Apply's reader makes a family unknown on a malformed record too),
/// its routes include the local table (without it a dump cannot tell that no
/// AnyIP route exists: a procfs fallback, for example), and its
/// `ip_nonlocal_bind` was observed as `0`. Its sources are then its
/// addresses and the prefixes of routes that may deliver locally (`local`,
/// `anycast`, or unclassified) in any table (AnyIP). Every other family is
/// unknown, with each reason.
///
/// `supplied` is the planner input's own `local_sources` (a structured
/// ruleset that carries them; nothing in this repository supplies them).
/// Their networks are ignored: a supplied source must not count as held by
/// this host, since that would stop the rewrite fallback (a rewrite that can
/// produce an allowed source this host does not hold analyses every allowed
/// source). A family the input itself marks unknown is unknown.
pub fn plan_local_sources(
    host: &crate::host::HostNetworkObservation,
    supplied: Option<&LocalSources>,
) -> LocalSources {
    use crate::host::{CollectionOutcome, Completeness, IpFamily, RouteType};
    let complete = |completeness, outcome| {
        completeness == Completeness::Complete && outcome == CollectionOutcome::Complete
    };
    let addresses_complete = complete(host.addresses.completeness, host.addresses.outcome);
    let routes_complete = complete(host.routes.completeness, host.routes.outcome);
    let mut sources = LocalSources::default();
    for (family, host_family, name) in [
        (AddressFamily::Ipv4, IpFamily::Ipv4, "IPv4"),
        (AddressFamily::Ipv6, IpFamily::Ipv6, "IPv6"),
    ] {
        let ipv4 = family == AddressFamily::Ipv4;
        let mut reasons = Vec::new();
        if !addresses_complete {
            reasons.push("the host address observation is incomplete".to_owned());
        }
        if !routes_complete {
            reasons.push("the host route observation is incomplete".to_owned());
        }
        // Every record of this family is validated before any is used as
        // local-table evidence or for its type.
        let mut routes = Vec::new();
        for route in host
            .routes
            .records
            .iter()
            .filter(|route| route.family == host_family)
        {
            match ipnet::IpNet::new(route.destination, route.prefix_length) {
                Ok(network) if route.destination.is_ipv4() == ipv4 => {
                    routes.push((route, network));
                }
                _ => reasons.push(format!(
                    "a malformed {name} route record ({}/{})",
                    route.destination, route.prefix_length
                )),
            }
        }
        if routes_complete
            && !routes
                .iter()
                .any(|(route, _)| route.table == Some(RT_TABLE_LOCAL))
        {
            reasons.push("the host routes show no local table".to_owned());
        }
        let mut networks = host
            .addresses
            .records
            .iter()
            .filter(|record| record.address.is_ipv4() == ipv4)
            .map(|record| ipnet::IpNet::from(record.address))
            .collect::<Vec<_>>();
        networks.extend(
            routes
                .iter()
                .filter(|(route, _)| {
                    matches!(
                        route.route_type,
                        RouteType::Local | RouteType::Anycast | RouteType::Other
                    )
                })
                .map(|(_, network)| network.trunc()),
        );
        // Supplied networks are ignored: only the snapshot's evidence makes a
        // source this host's (a supplied one could otherwise stop the
        // rewrite fallback that analyses every allowed source).
        if let Some(Err(reason)) = supplied.map(|supplied| supplied.of(family)) {
            reasons.push(reason);
        }
        reasons.extend(host.nonlocal_bind.unknown_reason(host_family));
        if reasons.is_empty() {
            sources.networks.extend(networks);
        } else {
            sources.unknown.push((family, reasons.join("; ")));
        }
    }
    sources.networks = normalize_networks(sources.networks);
    sources
}

/// Destinations that are always delivered locally whatever the routes say:
/// multicast (delivered to joined groups without a local-table route in
/// IPv4), the IPv4 limited broadcast, and the IPv4 unspecified address
/// (`0.0.0.0`, which the kernel delivers to this host).
pub fn always_local_delivery(family: AddressFamily) -> Vec<ipnet::IpNet> {
    match family {
        AddressFamily::Ipv4 => vec![
            "0.0.0.0/32".parse().expect("valid network"),
            "224.0.0.0/4".parse().expect("valid network"),
            "255.255.255.255/32".parse().expect("valid network"),
        ],
        AddressFamily::Ipv6 => vec!["ff00::/8".parse().expect("valid network")],
    }
}

/// Plan-time local delivery, per family (#65 stage-2 audit): the
/// destinations this host may deliver to its own sockets, which INPUT
/// sees. A family is known only when the snapshot's addresses and routes are
/// complete, every route record of that family is well formed, and its
/// routes include the local table. Its destinations are then its addresses,
/// the prefixes of `local`, `broadcast`, `anycast`, `multicast`, and
/// unclassified routes in any table (AnyIP), multicast, and (IPv4) the
/// limited broadcast. Unknown otherwise: every destination may be local.
pub fn plan_local_delivery(host: &crate::host::HostNetworkObservation) -> LocalSources {
    use crate::host::{CollectionOutcome, Completeness, IpFamily, RouteType};
    let complete = |completeness, outcome| {
        completeness == Completeness::Complete && outcome == CollectionOutcome::Complete
    };
    let addresses_complete = complete(host.addresses.completeness, host.addresses.outcome);
    let routes_complete = complete(host.routes.completeness, host.routes.outcome);
    let mut delivery = LocalSources::default();
    for (family, host_family, name) in [
        (AddressFamily::Ipv4, IpFamily::Ipv4, "IPv4"),
        (AddressFamily::Ipv6, IpFamily::Ipv6, "IPv6"),
    ] {
        let ipv4 = family == AddressFamily::Ipv4;
        let mut reasons = Vec::new();
        if !addresses_complete {
            reasons.push("the host address observation is incomplete".to_owned());
        }
        if !routes_complete {
            reasons.push("the host route observation is incomplete".to_owned());
        }
        let mut networks = always_local_delivery(family);
        let mut local_table = false;
        for route in host
            .routes
            .records
            .iter()
            .filter(|route| route.family == host_family)
        {
            match ipnet::IpNet::new(route.destination, route.prefix_length) {
                Ok(network) if route.destination.is_ipv4() == ipv4 => {
                    local_table |= route.table == Some(RT_TABLE_LOCAL);
                    if matches!(
                        route.route_type,
                        RouteType::Local
                            | RouteType::Broadcast
                            | RouteType::Anycast
                            | RouteType::Multicast
                            | RouteType::Other
                    ) {
                        networks.push(network.trunc());
                    }
                }
                _ => reasons.push(format!(
                    "a malformed {name} route record ({}/{})",
                    route.destination, route.prefix_length
                )),
            }
        }
        if routes_complete && !local_table {
            reasons.push("the host routes show no local table".to_owned());
        }
        networks.extend(
            host.addresses
                .records
                .iter()
                .filter(|record| record.address.is_ipv4() == ipv4)
                .map(|record| ipnet::IpNet::from(record.address)),
        );
        if reasons.is_empty() {
            delivery.networks.extend(networks);
        } else {
            delivery.unknown.push((family, reasons.join("; ")));
        }
    }
    delivery.networks = normalize_networks(delivery.networks);
    delivery.fixed_ingress = fixed_ingress_interfaces(&host.interfaces.records);
    delivery
}

/// Whether a schema v2 `cidr:`/`zone:` destination of `family` may be
/// delivered to this host, so the rule is also planned on INPUT: when any
/// destination network overlaps a local delivery prefix, or local delivery
/// of the family is unknown. The planner and Apply (on live routes) decide
/// it with this one rule.
pub fn destination_needs_input(
    destination_subnets: &[ipnet::IpNet],
    family: AddressFamily,
    delivery: &LocalSources,
) -> bool {
    match delivery.of(family) {
        Ok(local) => local
            .into_iter()
            .chain(delivery.unresolved(family))
            .any(|delivered| {
                destination_subnets
                    .iter()
                    .filter(|destination| network_family(destination) == family)
                    .any(|destination| {
                        destination.contains(&delivered.network())
                            || delivered.contains(&destination.network())
                    })
            }),
        Err(_) => true,
    }
}

/// SCOPE DECISION CONFIRMED BY THE OWNER 2026-12-03 (issue #55, packet-verdicts
/// run 47208229015): locally generated traffic carries a source address this
/// host holds. A process can send from another address only through a
/// non-local bind (`IP_FREEBIND`, which needs no privilege, `IP_TRANSPARENT`,
/// raw sockets, or the `ip_nonlocal_bind` sysctl); such traffic is not the traffic an allow scoped to another host's
/// address admits. When the host's addresses are observed, the local-origin
/// path is analysed only for allowed sources among them and loopback; set to
/// `false` to analyse every allowed source there.
pub const LOCAL_ORIGIN_SOURCES_ONLY_LOCAL: bool = true;

/// Why another manager's INPUT base chain may not stand beside ManyFW's own
/// INPUT chain (ADR-0007, owner decision 2026-12-24); `None` when it may, or
/// when the nftables listing holds none. One decision of the planner and of
/// the live admission that Apply, the dry run, `status`, and the boot restore
/// share.
///
/// It may only where no verdict of ManyFW's chain can depend on the order of
/// the hook: every statement of the foreign ruleset is read (an unread rule is
/// never "no conflict"), and every foreign base chain on INPUT runs strictly
/// after ManyFW's, so none changes what its rules read. Whether an allow gets
/// past those chains is the conflict analysis's question, not this one.
pub fn foreign_input_obstacle(ruleset: &ForeignRuleset) -> Option<String> {
    let on_input = |chain: &&ForeignChain| {
        matches!(chain.family.as_str(), "ip" | "ip6" | "inet")
            && chain
                .base
                .as_ref()
                .is_some_and(|base| base.hook == Hook::Input)
    };
    if !ruleset
        .chains
        .iter()
        .filter(on_input)
        .any(|chain| chain.source == "nftables")
    {
        return None;
    }
    if !ruleset.statements_observed {
        return Some("the foreign rules' statements were not observed".into());
    }
    if !ruleset.fully_read() {
        let mut unread = ruleset.unreadable_statements();
        unread.extend(ruleset.unanalysable.iter().cloned());
        let more = match unread.len().saturating_sub(3) {
            0 => String::new(),
            count => format!("; and {count} more"),
        };
        unread.truncate(3);
        return Some(format!(
            "the foreign ruleset holds statements this analysis cannot read ({}{more})",
            unread.join("; ")
        ));
    }
    ruleset.chains.iter().filter(on_input).find_map(|chain| {
        let priority = chain.base.as_ref().and_then(|base| base.priority);
        if priority.is_some_and(|priority| priority > MANAGED_INPUT_CHAIN_PRIORITY) {
            return None;
        }
        let priority = priority.map_or_else(
            || "an unknown priority".to_owned(),
            |priority| format!("priority {priority}"),
        );
        Some(format!(
            "chain {} {} {} runs on INPUT at {priority}, not after ManyFW's chain ({MANAGED_INPUT_CHAIN_PRIORITY})",
            chain.family, chain.table, chain.name
        ))
    })
}

/// Why the foreign FORWARD base chains may not stand beside a plan's FORWARD
/// denies; `None` when they may. A schema v2 FORWARD deny or deny default is
/// analysed against PREROUTING only, so no foreign chain on FORWARD may run
/// at or before ManyFW's priority, where it could rewrite what the deny
/// matches. One decision of the planner and of the live admission.
pub fn foreign_forward_obstacle(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Option<String> {
    let v2 = operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::ConnectionState { .. }));
    let denies = operations.iter().any(|operation| {
        matches!(
            operation,
            PlanOperation::EnsureRule {
                path: PacketPath::Forward,
                action: Action::Deny | Action::Reject,
                ..
            } | PlanOperation::SetManagedDefault {
                path: PacketPath::Forward,
                action: Action::Deny,
                ..
            }
        )
    });
    if !(v2 && denies && ruleset.statements_observed) {
        return None;
    }
    ruleset.chains.iter().find_map(|chain| {
        let base = chain.base.as_ref().filter(|base| base.hook == Hook::Forward)?;
        if !matches!(chain.family.as_str(), "ip" | "ip6" | "inet") {
            return None;
        }
        let managed = managed_priority(Stage::Forward);
        if base.priority.is_some_and(|priority| priority > managed) {
            return None;
        }
        let priority = base.priority.map_or_else(
            || "an unknown priority".to_owned(),
            |priority| format!("priority {priority}"),
        );
        Some(format!(
            "a foreign FORWARD chain must run after ManyFW's: chain {} {} {} runs on FORWARD at {priority}, not after ManyFW's chain ({managed})",
            chain.family, chain.table, chain.name
        ))
    })
}

/// One chain. A base chain carries its hook; a regular chain runs only when
/// a rule transfers to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignChain {
    /// `nftables`, `iptables-legacy`, or `flat` (a lifted flat observation).
    pub source: String,
    /// Table family: `ip`, `ip6`, or `inet`.
    pub family: String,
    pub table: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<BaseChainHook>,
    pub rules: Vec<ForeignRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseChainHook {
    pub hook: Hook,
    pub priority: Option<i32>,
    pub policy_drop: bool,
    /// The chain type (`filter`, `nat`, `route`), when observed; `None`
    /// (a flat projection, an older input) is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignRule {
    pub handle: Option<u64>,
    /// Matches and statements in evaluation order.
    pub items: Vec<RuleItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleItem {
    Match(Condition),
    Statement(Statement),
}

/// A read-only predicate. None of these can drop or change a packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    Family(AddressFamily),
    /// Transport protocol names (`tcp`, `udp`, `icmp`, `icmpv6`, or other).
    Protocol {
        negated: bool,
        protocols: Vec<String>,
    },
    SourceAddress {
        negated: bool,
        networks: Vec<ipnet::IpNet>,
    },
    DestinationAddress {
        negated: bool,
        networks: Vec<ipnet::IpNet>,
    },
    /// Destination port of the transport named by a preceding `Protocol`.
    DestinationPort {
        negated: bool,
        ranges: Vec<PortRange>,
    },
    /// Exact input interface names.
    InputInterface {
        negated: bool,
        names: Vec<String>,
    },
    /// Exact output interface names. Decided only where a FORWARD allow's
    /// output interface is known (its FORWARD and POSTROUTING chains); it is
    /// opaque everywhere else, as before it was modelled.
    OutputInterface {
        negated: bool,
        names: Vec<String>,
    },
    /// An interface name match with a trailing wildcard (nft `en*`): the
    /// input or `output` interface is one of `names` or starts with one of
    /// `prefixes`.
    InterfacePattern {
        output: bool,
        negated: bool,
        names: Vec<String>,
        prefixes: Vec<String>,
        /// The prefixes come from set elements, which may instead be literal
        /// names ending in `*`: a name they cover is undecided.
        literal_possible: bool,
    },
    ConntrackState {
        negated: bool,
        states: Vec<ConntrackState>,
    },
    /// Route type of the destination in the local routing table.
    DestinationType {
        negated: bool,
        types: Vec<AddressType>,
    },
    /// A lookup in a foreign named set, read as the literal `condition` its
    /// elements make (a `SourceAddress`, `DestinationAddress`, `Protocol`,
    /// or `DestinationPort`); an empty list there is an empty set, which
    /// nothing is in. Only a listing of the live ruleset produces it, and only
    /// where the snapshot is safe to judge by: see the adapter's set rules.
    NamedSet {
        name: String,
        /// The set cannot be edited (`constant`). Any other one can change
        /// after this listing, so it never shields what a deny must hold
        /// against.
        constant: bool,
        /// Elements can expire: what matches may stop matching, so the whole
        /// class may also pass to what follows.
        expires: bool,
        condition: Box<Condition>,
    },
    /// A read-only predicate whose truth for the allowed traffic is unknown.
    Opaque {
        detail: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConntrackState {
    New,
    Established,
    Related,
    Invalid,
    Untracked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressType {
    Local,
    Broadcast,
    Multicast,
    Unicast,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationKind {
    Dnat,
    Redirect,
    Snat,
    Masquerade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteField {
    SourceAddress,
    DestinationAddress,
    DestinationPort,
    /// Mark, conntrack state or zone, or any other packet or connection field.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Statement {
    /// Changes neither the packet, nor its verdict, nor where evaluation
    /// continues (counter, log, comment).
    Continue,
    /// Writes only the packet or connection mark: no address, port,
    /// interface, or verdict, and evaluation continues. A later unread match
    /// may depend on it, and a policy route may select on the packet mark:
    /// this analysis does not follow that. Adapters emit it only for forms
    /// whose whole text is proven (ADR-0007, Tailscale's `CONNMARK` rules);
    /// every other mark write is a [`Statement::Rewrite`].
    Mark,
    Accept,
    Drop,
    Reject,
    Return,
    Jump {
        target: String,
    },
    Goto {
        target: String,
    },
    /// A lookup whose miss ends the rule; each entry's key is a condition.
    /// Adapters emit it only as the last item of a rule.
    VerdictMap {
        /// A named map without the `constant` flag: its entries can change
        /// after this listing.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        editable: bool,
        entries: Vec<VerdictMapEntry>,
    },
    /// Network address translation; terminal for its base chain.
    Translate {
        kind: TranslationKind,
        /// The one family it translates (`dnat ip to` in an inet table);
        /// `None` for every family of its table.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        family: Option<AddressFamily>,
        address: Option<IpAddr>,
        port: Option<u16>,
        /// False when the target comes from a map or expression.
        literal: bool,
    },
    /// Sets a packet or connection field and continues.
    Rewrite {
        field: RewriteField,
        address: Option<IpAddr>,
        port: Option<u16>,
        detail: String,
    },
    /// Anything else: its verdict and its effect on the packet are unknown.
    Unknown {
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictMapEntry {
    pub key: Condition,
    pub verdict: Statement,
}

impl ForeignChain {
    fn families(&self) -> Vec<AddressFamily> {
        match self.family.as_str() {
            "ip" => vec![AddressFamily::Ipv4],
            "ip6" => vec![AddressFamily::Ipv6],
            "inet" => vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
            _ => Vec::new(),
        }
    }

    /// The chain name as the operator knows it.
    pub fn display_name(&self) -> &str {
        if self.source == "flat" {
            self.name
                .rsplit_once('#')
                .map_or(&self.name, |(name, _)| name)
        } else {
            &self.name
        }
    }

    fn key(&self) -> ChainKey {
        (
            self.source.clone(),
            self.family.clone(),
            self.table.clone(),
            self.name.clone(),
        )
    }
}

type ChainKey = (String, String, String, String);

impl ForeignRuleset {
    /// Where the listing holds something the parser could not read (#65
    /// stage-2 re-audit): a statement of unknown effect (an unreadable
    /// expression list or expression, an unknown statement kind, an
    /// uncorrelated xtables target, an unreadable verdict map), or a match
    /// the parser could not read at all (its detail starts with "an
    /// unreadable"). A predicate that was read but is not modelled
    /// (`Condition::Opaque` otherwise) is taken both ways by the analysis
    /// and is not listed.
    pub fn unreadable_statements(&self) -> Vec<String> {
        let unreadable_item = |item: &RuleItem| {
            match item {
            RuleItem::Statement(Statement::Unknown { .. }) => true,
            RuleItem::Statement(Statement::VerdictMap { entries, .. }) => entries.iter().any(|entry| {
                matches!(entry.verdict, Statement::Unknown { .. })
                    || matches!(&entry.key, Condition::Opaque { detail } if detail.starts_with("an unreadable"))
            }),
            RuleItem::Match(Condition::Opaque { detail }) => detail.starts_with("an unreadable"),
            _ => false,
        }
        };
        let mut found = Vec::new();
        for chain in &self.chains {
            for (position, rule) in chain.rules.iter().enumerate() {
                if rule.items.iter().any(unreadable_item) {
                    found.push(format!(
                        "{} {} {} {} rule {}",
                        chain.source,
                        chain.family,
                        chain.table,
                        chain.name,
                        rule.handle
                            .map_or_else(|| format!("#{position}"), |handle| handle.to_string())
                    ));
                }
            }
        }
        found
    }

    /// Whether every statement of every listed rule was read: observed
    /// statements, nothing unanalysable, nothing unreadable.
    pub fn fully_read(&self) -> bool {
        self.statements_observed
            && self.unanalysable.is_empty()
            && self.unreadable_statements().is_empty()
    }

    /// Lifts flat rule observations (planner inputs that carry no structured
    /// ruleset) into one base chain per rule. Rewrites are not represented in
    /// such inputs, so the result keeps `statements_observed` false.
    pub fn from_flat(rules: &[ObservedFirewallRule]) -> Self {
        let mut chains = Vec::new();
        for (index, rule) in rules.iter().enumerate() {
            if rule.owner == super::Ownership::Manyfw {
                continue;
            }
            let family = match rule.family {
                AddressFamily::Ipv4 => "ip",
                AddressFamily::Ipv6 => "ip6",
            };
            let mut items = Vec::new();
            if let Some(observed) = rule.address_family {
                items.push(RuleItem::Match(Condition::Family(observed)));
            }
            if let Some(protocol) = rule.protocol {
                items.push(RuleItem::Match(Condition::Protocol {
                    negated: false,
                    protocols: vec![protocol_name(protocol).into()],
                }));
            }
            if !rule.source_subnets.is_empty() {
                items.push(RuleItem::Match(Condition::SourceAddress {
                    negated: false,
                    networks: rule.source_subnets.clone(),
                }));
            }
            if !rule.destination_subnets.is_empty() {
                items.push(RuleItem::Match(Condition::DestinationAddress {
                    negated: false,
                    networks: rule.destination_subnets.clone(),
                }));
            }
            if !rule.destination_ports.is_empty() {
                items.push(RuleItem::Match(Condition::DestinationPort {
                    negated: false,
                    ranges: rule.destination_ports.clone(),
                }));
            }
            if !rule.input_interfaces.is_empty() {
                let exact = rule
                    .input_interfaces
                    .iter()
                    .all(|name| !name.contains(['*', '+']) && !name.starts_with('@'));
                items.push(RuleItem::Match(if exact {
                    Condition::InputInterface {
                        negated: false,
                        names: rule.input_interfaces.clone(),
                    }
                } else {
                    Condition::Opaque {
                        detail: "interface pattern or set".into(),
                    }
                }));
            }
            if !rule.analyzable {
                items.push(RuleItem::Match(Condition::Opaque {
                    detail: "expression outside the analysed subset".into(),
                }));
            }
            let mut policy_drop = false;
            let statement = match rule.verdict {
                ObservedRuleVerdict::Drop => Statement::Drop,
                ObservedRuleVerdict::Reject => Statement::Reject,
                ObservedRuleVerdict::Unknown => Statement::Unknown {
                    detail: "a statement outside the analysed subset".into(),
                },
                // A drop policy has no predicate of its own; one whose base
                // chain could not be identified stays a possible drop.
                ObservedRuleVerdict::PolicyDrop if rule.analyzable => {
                    policy_drop = true;
                    items.clear();
                    Statement::Continue
                }
                ObservedRuleVerdict::PolicyDrop => {
                    items.retain(|item| !matches!(item, RuleItem::Match(Condition::Family(_))));
                    Statement::Drop
                }
                ObservedRuleVerdict::Accept | ObservedRuleVerdict::Other => continue,
            };
            let rules_in_chain = if policy_drop {
                Vec::new()
            } else {
                items.push(RuleItem::Statement(statement));
                vec![ForeignRule {
                    handle: rule.handle,
                    items,
                }]
            };
            chains.push(ForeignChain {
                source: "flat".into(),
                family: family.into(),
                table: rule.table.clone(),
                name: format!("{}#{index}", rule.chain),
                base: Some(BaseChainHook {
                    hook: rule.hook,
                    priority: rule.priority,
                    policy_drop,
                    kind: None,
                }),
                rules: rules_in_chain,
            });
        }
        Self {
            statements_observed: false,
            chains,
            unanalysable: Vec::new(),
            local_sources: None,
            local_delivery: None,
            verified_dnat: Vec::new(),
        }
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => "icmp",
        Protocol::Icmpv6 => "icmpv6",
    }
}

/// Normalizes a protocol name or number; `None` for names this model does
/// not know (which never equal one of the allow's protocols).
pub fn normalize_protocol(value: &str) -> Option<&'static str> {
    Some(match value.to_ascii_lowercase().as_str() {
        "tcp" | "6" => "tcp",
        "udp" | "17" => "udp",
        "icmp" | "1" => "icmp",
        "icmpv6" | "ipv6-icmp" | "icmp6" | "58" => "icmpv6",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Packet classes

const CT_NEW: u8 = 1;
const CT_ESTABLISHED: u8 = 2;
const CT_RELATED: u8 = 4;
const CT_INVALID: u8 = 8;
const CT_UNTRACKED: u8 = 16;
const TYPE_LOCAL: u8 = 1;
const TYPE_BROADCAST: u8 = 2;
const TYPE_MULTICAST: u8 = 4;
const TYPE_UNICAST: u8 = 8;
const TYPE_OTHER: u8 = 16;
const TYPE_ALL: u8 = 31;

fn ct_bit(state: ConntrackState) -> u8 {
    match state {
        ConntrackState::New => CT_NEW,
        ConntrackState::Established => CT_ESTABLISHED,
        ConntrackState::Related => CT_RELATED,
        ConntrackState::Invalid => CT_INVALID,
        ConntrackState::Untracked => CT_UNTRACKED,
    }
}

fn type_bit(value: AddressType) -> u8 {
    match value {
        AddressType::Local => TYPE_LOCAL,
        AddressType::Broadcast => TYPE_BROADCAST,
        AddressType::Multicast => TYPE_MULTICAST,
        AddressType::Unicast => TYPE_UNICAST,
        AddressType::Other => TYPE_OTHER,
    }
}

/// Interface names. An entry of `Only` ending in `*` stands for every name
/// with that prefix: only a `docker:*` allow's Docker bridge patterns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NameSet {
    Only(BTreeSet<String>),
    AllExcept(BTreeSet<String>),
}

/// Whether the `Only` entries `names` hold the exact `name`.
fn holds_name(names: &BTreeSet<String>, name: &str) -> bool {
    names.contains(name)
        || names
            .iter()
            .filter_map(|entry| entry.strip_suffix('*'))
            .any(|prefix| name.starts_with(prefix))
}

impl NameSet {
    fn split(&self, names: &BTreeSet<String>) -> (Option<NameSet>, Option<NameSet>) {
        match self {
            NameSet::Only(current) => {
                let inside = names
                    .iter()
                    .filter(|name| holds_name(current, name))
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let outside = current.difference(names).cloned().collect::<BTreeSet<_>>();
                (
                    (!inside.is_empty()).then_some(NameSet::Only(inside)),
                    (!outside.is_empty()).then_some(NameSet::Only(outside)),
                )
            }
            NameSet::AllExcept(excluded) => {
                let inside = names
                    .iter()
                    .filter(|name| !holds_name(excluded, name))
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let outside = excluded.union(names).cloned().collect::<BTreeSet<_>>();
                (
                    (!inside.is_empty()).then_some(NameSet::Only(inside)),
                    Some(NameSet::AllExcept(outside)),
                )
            }
        }
    }

    /// [`NameSet::split`] by exact names and name prefixes. `None` for an
    /// unbounded set split by a prefix (the matching names cannot be
    /// listed), and for a name covered by a prefix that may be a literal
    /// name instead (`literal_possible`).
    fn split_pattern(
        &self,
        names: &[String],
        prefixes: &[String],
        literal_possible: bool,
    ) -> Option<(Option<NameSet>, Option<NameSet>)> {
        if prefixes.is_empty() {
            return Some(self.split(&names.iter().cloned().collect()));
        }
        let NameSet::Only(current) = self else {
            return None;
        };
        let covered = |name: &String| prefixes.iter().any(|prefix| name.starts_with(prefix));
        if literal_possible
            && current
                .iter()
                .any(|name| covered(name) && !names.contains(name))
        {
            return None;
        }
        let mut inside = BTreeSet::new();
        let mut outside = BTreeSet::new();
        for entry in current {
            let Some(prefix) = entry.strip_suffix('*') else {
                if names.contains(entry) || covered(entry) {
                    inside.insert(entry.clone());
                } else {
                    outside.insert(entry.clone());
                }
                continue;
            };
            if covered(&prefix.to_owned()) {
                inside.insert(entry.clone());
                continue;
            }
            // A narrower foreign prefix or name takes only its part.
            inside.extend(
                prefixes
                    .iter()
                    .filter(|narrower| narrower.starts_with(prefix))
                    .map(|narrower| format!("{narrower}*")),
            );
            inside.extend(
                names
                    .iter()
                    .filter(|name| name.starts_with(prefix))
                    .cloned(),
            );
            outside.insert(entry.clone());
        }
        Some((
            (!inside.is_empty()).then_some(NameSet::Only(inside)),
            (!outside.is_empty()).then_some(NameSet::Only(outside)),
        ))
    }

    fn intersection(&self, other: &NameSet) -> Option<NameSet> {
        let result = match (self, other) {
            (NameSet::Only(left), NameSet::Only(right)) => {
                let mut both = BTreeSet::new();
                for (entries, others) in [(left, right), (right, left)] {
                    both.extend(
                        entries
                            .iter()
                            .filter(|entry| match entry.strip_suffix('*') {
                                None => holds_name(others, entry),
                                // The narrower of two nested prefixes.
                                Some(prefix) => others.iter().any(|other| {
                                    other
                                        .strip_suffix('*')
                                        .is_some_and(|wider| prefix.starts_with(wider))
                                }),
                            })
                            .cloned(),
                    );
                }
                NameSet::Only(both)
            }
            (NameSet::Only(only), NameSet::AllExcept(excluded))
            | (NameSet::AllExcept(excluded), NameSet::Only(only)) => NameSet::Only(
                only.iter()
                    .filter(|name| !holds_name(excluded, name))
                    .cloned()
                    .collect(),
            ),
            (NameSet::AllExcept(left), NameSet::AllExcept(right)) => {
                NameSet::AllExcept(left.union(right).cloned().collect())
            }
        };
        match &result {
            NameSet::Only(names) if names.is_empty() => None,
            _ => Some(result),
        }
    }

    fn intersects(&self, other: &NameSet) -> bool {
        match (self, other) {
            (NameSet::Only(_), NameSet::Only(_)) => self.intersection(other).is_some(),
            (NameSet::Only(only), NameSet::AllExcept(excluded))
            | (NameSet::AllExcept(excluded), NameSet::Only(only)) => {
                only.iter().any(|name| !holds_name(excluded, name))
            }
            (NameSet::AllExcept(_), NameSet::AllExcept(_)) => true,
        }
    }
}

/// A set of packets: the product of one value set per modelled dimension.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Class {
    saddr: Vec<ipnet::IpNet>,
    daddr: Vec<ipnet::IpNet>,
    ports: Vec<(u16, u16)>,
    iif: NameSet,
    /// Output interfaces; every interface unless a FORWARD allow names them.
    oif: NameSet,
    ct: u8,
    dtype: u8,
    /// Set once an unknown predicate or a widening narrowed this class: a
    /// finding it reaches is then a possible, not a proven, conflict.
    uncertain: bool,
    /// The doubt is not only an unread match: a rewritten field, a hook the
    /// model cannot place, or a host observation that is unknown. A drop such
    /// a class reaches is not one a boot restore may proceed beside.
    unproved: bool,
    /// A mark, state or similar was changed before: a later unread match may
    /// be decided by that change.
    marked: bool,
    /// Pre-image traffic a relevant rewrite has turned (possibly) into the
    /// allowed traffic: any drop it reaches before ManyFW's chain matters.
    converted: bool,
}

impl Class {
    fn uncertain(mut self) -> Self {
        self.uncertain = true;
        self
    }

    /// Uncertain because a match could not be decided.
    fn undecided(mut self) -> Self {
        self.uncertain = true;
        self.unproved |= self.marked;
        self
    }

    fn intersection(&self, other: &Class) -> Option<Class> {
        let saddr = intersect_networks(&self.saddr, &other.saddr);
        let daddr = intersect_networks(&self.daddr, &other.daddr);
        let ports = intersect_ports(&self.ports, &other.ports);
        let iif = self.iif.intersection(&other.iif)?;
        let oif = self.oif.intersection(&other.oif)?;
        let (ct, dtype) = (self.ct & other.ct, self.dtype & other.dtype);
        if saddr.is_empty() || daddr.is_empty() || ports.is_empty() || ct == 0 || dtype == 0 {
            return None;
        }
        Some(Class {
            saddr,
            daddr,
            ports,
            iif,
            oif,
            ct,
            dtype,
            uncertain: self.uncertain || other.uncertain,
            unproved: self.unproved || other.unproved,
            marked: self.marked || other.marked,
            converted: self.converted || other.converted,
        })
    }

    fn intersects(&self, other: &Class) -> bool {
        !intersect_networks(&self.saddr, &other.saddr).is_empty()
            && !intersect_networks(&self.daddr, &other.daddr).is_empty()
            && !intersect_ports(&self.ports, &other.ports).is_empty()
            && self.iif.intersects(&other.iif)
            && self.oif.intersects(&other.oif)
            && self.ct & other.ct != 0
            && self.dtype & other.dtype != 0
    }
}

fn any_network(family: AddressFamily) -> ipnet::IpNet {
    match family {
        AddressFamily::Ipv4 => "0.0.0.0/0".parse().expect("valid network"),
        AddressFamily::Ipv6 => "::/0".parse().expect("valid network"),
    }
}

fn network_family(network: &ipnet::IpNet) -> AddressFamily {
    match network {
        ipnet::IpNet::V4(_) => AddressFamily::Ipv4,
        ipnet::IpNet::V6(_) => AddressFamily::Ipv6,
    }
}

fn contains_network(outer: &ipnet::IpNet, inner: &ipnet::IpNet) -> bool {
    outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
}

/// The maximal prefixes of a list, sorted. Prefixes nest or are disjoint and
/// a containing one sorts first, so only the last kept one can contain the
/// next. Sets may hold thousands of elements: all three operations here stay
/// near linear.
fn normalize_networks(mut networks: Vec<ipnet::IpNet>) -> Vec<ipnet::IpNet> {
    count_set_work(networks.len());
    networks = networks.into_iter().map(|net| net.trunc()).collect();
    networks.sort();
    let mut kept: Vec<ipnet::IpNet> = Vec::with_capacity(networks.len());
    for network in networks {
        let covered = kept.last().is_some_and(|last| {
            network_family(last) == network_family(&network) && contains_network(last, &network)
        });
        if !covered {
            kept.push(network);
        }
    }
    kept
}

fn intersect_networks(left: &[ipnet::IpNet], right: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    let (left, right) = (
        normalize_networks(left.to_vec()),
        normalize_networks(right.to_vec()),
    );
    let mut result = Vec::new();
    let (mut i, mut j) = (0, 0);
    while let (Some(a), Some(b)) = (left.get(i), right.get(j)) {
        let same = network_family(a) == network_family(b);
        if same && contains_network(a, b) {
            result.push(*b);
            j += 1;
        } else if same && contains_network(b, a) {
            result.push(*a);
            i += 1;
        } else if a < b {
            i += 1;
        } else {
            j += 1;
        }
    }
    normalize_networks(result)
}

/// The maximal prefixes of `piece` outside `removed`, which lists, sorted,
/// the disjoint prefixes inside `piece`. `false` once `result` would pass
/// `limit`.
fn subtract_inside(
    piece: ipnet::IpNet,
    removed: &[ipnet::IpNet],
    limit: usize,
    result: &mut Vec<ipnet::IpNet>,
) -> bool {
    count_set_work(1);
    let Some(first) = removed.first() else {
        result.push(piece);
        return result.len() <= limit;
    };
    if contains_network(first, &piece) {
        return true;
    }
    let halves = piece
        .subnets(piece.prefix_len() + 1)
        .ok()
        .and_then(|mut halves| Some((halves.next()?, halves.next()?)));
    let Some((low, high)) = halves else {
        result.push(piece);
        return result.len() <= limit;
    };
    let split = removed.partition_point(|net| net.network() < high.network());
    subtract_inside(low, &removed[..split], limit, result)
        && subtract_inside(high, &removed[split..], limit, result)
}

/// `left` outside `right`; `None` when that takes more than `limit` prefixes.
fn subtract_networks_within(
    left: &[ipnet::IpNet],
    right: &[ipnet::IpNet],
    limit: usize,
) -> Option<Vec<ipnet::IpNet>> {
    let removed = normalize_networks(right.to_vec());
    let mut result = Vec::new();
    for piece in normalize_networks(left.to_vec()) {
        // A removed prefix covering the piece starts at or before it.
        let start = removed.partition_point(|net| net.network() < piece.network());
        let covered = removed[..removed.partition_point(|net| net.network() <= piece.network())]
            .last()
            .is_some_and(|net| {
                network_family(net) == network_family(&piece) && contains_network(net, &piece)
            });
        if covered {
            continue;
        }
        let end = removed.partition_point(|net| net.network() <= piece.broadcast());
        if !subtract_inside(piece, &removed[start..end], limit, &mut result) {
            return None;
        }
    }
    Some(normalize_networks(result))
}

fn subtract_networks(left: &[ipnet::IpNet], right: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    subtract_networks_within(left, right, usize::MAX).expect("no list is longer than usize::MAX")
}

fn normalize_ports(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    count_set_work(ranges.len());
    ranges.sort();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if u32::from(start) <= u32::from(last.1) + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn intersect_ports(left: &[(u16, u16)], right: &[(u16, u16)]) -> Vec<(u16, u16)> {
    let (left, right) = (
        normalize_ports(left.to_vec()),
        normalize_ports(right.to_vec()),
    );
    let mut result = Vec::new();
    let (mut i, mut j) = (0, 0);
    while let (Some(&(a, b)), Some(&(c, d))) = (left.get(i), right.get(j)) {
        let (start, end) = (a.max(c), b.min(d));
        if start <= end {
            result.push((start, end));
        }
        if b <= d {
            i += 1;
        } else {
            j += 1;
        }
    }
    result
}

fn subtract_ports(left: &[(u16, u16)], right: &[(u16, u16)]) -> Vec<(u16, u16)> {
    let removed = normalize_ports(right.to_vec());
    let mut result = Vec::new();
    let mut from = 0;
    for (a, b) in normalize_ports(left.to_vec()) {
        while removed.get(from).is_some_and(|&(_, d)| d < a) {
            from += 1;
        }
        // The first port of this range not yet removed or kept.
        let mut start = Some(a);
        for &(c, d) in removed[from..].iter().take_while(|&&(c, _)| c <= b) {
            if let Some(first) = start.filter(|&first| c > first) {
                result.push((first, c - 1));
            }
            start = d.checked_add(1).filter(|&next| next <= b);
        }
        if let Some(first) = start {
            result.push((first, b));
        }
    }
    result
}

// ---------------------------------------------------------------------------
// The allowed traffic

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// A base chain on a hook this model does not place.
    Unknown,
    Output,
    Postrouting,
    Prerouting,
    Forward,
    Input,
}

impl Stage {
    /// The hook whose base chains decide the allow (ManyFW's own chain is
    /// there): the ingress interface seen there is the one the allow names.
    fn decides(self) -> bool {
        matches!(self, Stage::Input | Stage::Forward)
    }
}

#[derive(Clone)]
struct Allow<'a> {
    rule_id: &'a str,
    /// False when the allow names an interface pattern: the class then
    /// holds every interface, more than the allow admits.
    interfaces_exact: bool,
    family: AddressFamily,
    protocol: Protocol,
    source_any: bool,
    destination_known: bool,
    /// The allow names no destination and what this host delivers to itself
    /// is unknown, so no destination match can be told apart from it.
    delivery_unknown: bool,
    /// The allowed traffic as the packet enters the stack: for a FORWARD
    /// allow to a published Docker service, the publication tuple before
    /// Docker's DNAT (the conntrack original the allow matches).
    initial: Class,
    /// For a FORWARD allow to a published Docker service: the same traffic
    /// after the publication's DNAT (container address and port, routed out
    /// of the container's bridge), what FORWARD and POSTROUTING see.
    translated: Option<Class>,
    /// That publication's DNAT (container addresses and port).
    expected_dnat: Option<(Vec<IpAddr>, u16)>,
    /// The traffic is a schema v2 FORWARD deny's, analysed only for what can
    /// carry it past the deny before FORWARD (see
    /// [`analyze_deny_bypasses`]): every ordinary allow finding is
    /// suppressed.
    bypass: bool,
    /// With `bypass`: the deny is an OUTPUT deny, analysed for what can
    /// change the destination the process addressed before ManyFW's output
    /// chain decides it (see [`analyze_deny_bypasses`]).
    output_bypass: bool,
    /// With `bypass`: not a deny but an INPUT allow, walked for the foreign
    /// redirects and DNATs that hand it connections addressed elsewhere (see
    /// [`input_allow_rewrites`]). Holds the traffic the allow itself opens.
    opened: Option<Box<Class>>,
    /// With `output_bypass`: the deny names output interfaces (a `zone:`
    /// destination with interfaces). Its walks start from every output
    /// interface (`initial.oif` is widened), so this records that it did.
    names_output_interfaces: bool,
    /// The occurrences of that DNAT the NAT verifier proved in this listing
    /// (see [`VerifiedDnat`]): the only rewrites such an allow expects, at
    /// their base chain's actual priority. Every other translation keeps its
    /// meaning, a translation to the same target included.
    verified_dnat: Vec<VerifiedDnat>,
    /// `verified_dnat` holds Docker translations of published ports that
    /// this allow leaves to FORWARD: an INPUT allow covering them
    /// (`host:published`, or a `host:self` beside one), and the sweep of a
    /// published FORWARD allow. They are expected on OUTPUT too.
    excuses_publications: bool,
    /// With `bypass`: a `host:published` FORWARD allow's sweep for every
    /// translation that could hand it a forwarded connection which is not
    /// one of `verified_dnat`.
    published_sweep: bool,
    /// The accept a ManyFW `dnat` or `redirect` entry derives (#65 stage
    /// 4): that entry's id. Its own rules in ManyFW's dstnat chain (at
    /// -110) are the one expected rewrite: chains before them see the
    /// original tuple (`initial`), later ones the translated tuple.
    own_translation: Option<&'a str>,
    /// A `docker:` source INPUT allow (#65 stage 5): it matches only its
    /// planned bridges, never `lo`, and locally generated traffic delivered
    /// to this host always arrives on `lo`, so the local-origin path cannot
    /// reach it (see `docs/specs/nftables-by-default.md`, decision 23).
    loopback_excluded: bool,
    /// An INPUT allow from a zone that lists both interfaces, all exact and
    /// none `lo`, and subnets of this family (owner decision, 2026-12-30).
    bounded_zone: bool,
}

impl<'a> Allow<'a> {
    fn from_operation(operation: &'a PlanOperation) -> Option<Self> {
        if let PlanOperation::EnsureTranslationAccept { .. } = operation {
            return Self::from_translation_accept(operation);
        }
        let PlanOperation::EnsureRule {
            rule_id,
            source_subnets,
            source_interfaces,
            host_address,
            family,
            protocol,
            ports,
            path,
            host_port,
            container_port,
            publication,
            container_targets,
            destination_subnets,
            destination_interfaces,
            excluded_source_interfaces,
            excluded_destination_interfaces,
            ..
        } = operation
        else {
            return None;
        };
        let forward = *path == PacketPath::Forward;
        // Locally generated traffic (#65 stage 3): its sources are this
        // host's (the local-origin scope decision), its destination is
        // never local (the output chain accepts traffic leaving through lo
        // before its rules), and its output interface is routed.
        let output = *path == PacketPath::Output;
        // A FORWARD allow to a published Docker service matches the
        // conntrack original of a translated connection.
        let publication = match (forward, publication, host_port, container_port) {
            (true, Some(crate::docker::PublicationMechanism::Nat), Some(host), Some(container)) => {
                Some((*host, *container))
            }
            _ => None,
        };
        let saddr = {
            let filtered = source_subnets
                .iter()
                .filter(|network| network_family(network) == *family)
                .copied()
                .collect::<Vec<_>>();
            if filtered.is_empty() {
                vec![any_network(*family)]
            } else {
                normalize_networks(filtered)
            }
        };
        // A `docker:*` allow, and a `host:published` one of every address,
        // exclude CGNAT (IPv4) sources.
        let saddr = if *family == AddressFamily::Ipv4
            && (matches!(
                operation,
                PlanOperation::EnsureRule { source, .. } if crate::is_any_container(source)
            ) || super::published_every_address(operation))
        {
            subtract_networks(&saddr, &[super::docker_star_excluded_sources()])
        } else {
            saddr
        };
        let source_any = saddr == vec![any_network(*family)];
        // An OUTPUT rule to a `docker:` destination is refused (#65 stage-3
        // audit, item 5): an OUTPUT rule carries no container target.
        let destinations = destination_subnets
            .iter()
            .filter(|network| network_family(network) == *family)
            .copied()
            .collect::<Vec<_>>();
        let daddr = match host_address.as_ref() {
            _ if !destinations.is_empty() => normalize_networks(destinations),
            Some(address) if (address.is_ipv4()) == (*family == AddressFamily::Ipv4) => {
                vec![ipnet::IpNet::from(*address)]
            }
            _ => vec![any_network(*family)],
        };
        let destination_known = host_address.is_some() || !destination_subnets.is_empty();
        let port_ranges = match ports {
            PortScope::Specific(ranges) if !ranges.is_empty() => normalize_ports(
                ranges
                    .iter()
                    .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                    .collect(),
            ),
            _ => vec![(0, u16::MAX)],
        };
        // A `docker:*` allow's Docker bridge patterns are modelled exactly, as
        // prefixes: its class holds no other interface.
        let any_container = matches!(
            operation,
            PlanOperation::EnsureRule { source, .. } if crate::is_any_container(source)
        );
        let interfaces_exact = any_container
            || source_interfaces
                .iter()
                .all(|selector| matches!(selector, InterfaceSelector::Exact(_)));
        let iif = if !source_interfaces.is_empty() && interfaces_exact {
            NameSet::Only(
                source_interfaces
                    .iter()
                    .map(|selector| match selector {
                        InterfaceSelector::Exact(name) | InterfaceSelector::Glob(name) => {
                            name.clone()
                        }
                    })
                    .collect(),
            )
        } else {
            NameSet::AllExcept(BTreeSet::new())
        };
        // A v2 allow to a published service excludes the input interfaces
        // its DNAT excludes (#65 stage-2 Opus audit): its traffic never
        // arrives on them. An allow naming only excluded interfaces has none.
        let excluded = excluded_source_interfaces
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let iif = if excluded.is_empty() {
            iif
        } else {
            match iif {
                NameSet::Only(names) => {
                    NameSet::Only(names.difference(&excluded).cloned().collect())
                }
                NameSet::AllExcept(names) => {
                    NameSet::AllExcept(names.union(&excluded).cloned().collect())
                }
            }
        };
        // A packet delivered to INPUT has a destination the local routing
        // table classifies as local, broadcast, or multicast. TCP accepts
        // only packets addressed to this host.
        let dtype = match host_address.as_ref() {
            // A published service's original destination is local.
            _ if publication.is_some() => TYPE_LOCAL,
            // Forwarded traffic is not addressed to this host (that traffic
            // takes INPUT, planned separately); neither is the locally
            // generated traffic an OUTPUT rule decides (local destinations
            // leave through lo, accepted before the rules).
            _ if forward || output => TYPE_ALL & !TYPE_LOCAL,
            Some(address) if address.is_multicast() => TYPE_MULTICAST,
            Some(_) => TYPE_LOCAL,
            None if *protocol == Protocol::Tcp => TYPE_LOCAL,
            None => TYPE_LOCAL | TYPE_BROADCAST | TYPE_MULTICAST,
        };
        // The output interfaces a FORWARD or OUTPUT allow names (a
        // destination zone's, or the container's bridge); every interface
        // else.
        let oif = if (forward || output)
            && !destination_interfaces.is_empty()
            && destination_interfaces
                .iter()
                .all(|selector| matches!(selector, InterfaceSelector::Exact(_)))
        {
            NameSet::Only(
                destination_interfaces
                    .iter()
                    .filter_map(|selector| match selector {
                        InterfaceSelector::Exact(name) => Some(name.clone()),
                        InterfaceSelector::Glob(_) => None,
                    })
                    .collect(),
            )
        } else if forward && !excluded_destination_interfaces.is_empty() {
            // A `docker:` source's FORWARD allow excludes every Docker
            // bridge as output interface (#65 stage 5): its traffic never
            // leaves through one, exactly as emitted (`oifname != {...}`).
            NameSet::AllExcept(excluded_destination_interfaces.iter().cloned().collect())
        } else {
            NameSet::AllExcept(BTreeSet::new())
        };
        let initial = Class {
            saddr,
            daddr,
            // A publication is matched by its host port.
            ports: match publication {
                Some((host, _)) => vec![(host, host)],
                None => port_ranges,
            },
            iif,
            oif,
            // Connection-tracked traffic of the connections the allow
            // admits; see the conntrack decision in the spec.
            ct: analysed_conntrack_states(*protocol),
            dtype,
            uncertain: false,
            unproved: false,
            marked: false,
            converted: false,
        };
        let targets = container_targets
            .iter()
            .map(|target| target.address)
            .filter(|address| address.is_ipv4() == (*family == AddressFamily::Ipv4))
            .collect::<Vec<_>>();
        let (translated, expected_dnat) = match publication {
            Some((_, container)) if !targets.is_empty() => (
                Some(Class {
                    daddr: normalize_networks(
                        targets
                            .iter()
                            .map(|address| ipnet::IpNet::from(*address))
                            .collect(),
                    ),
                    ports: vec![(container, container)],
                    dtype: TYPE_ALL & !TYPE_LOCAL,
                    ..initial.clone()
                }),
                Some((targets, container)),
            ),
            _ => (None, None),
        };
        Some(Self {
            rule_id,
            interfaces_exact,
            family: *family,
            protocol: *protocol,
            source_any,
            destination_known,
            delivery_unknown: false,
            initial,
            translated,
            expected_dnat,
            bypass: false,
            output_bypass: false,
            opened: None,
            names_output_interfaces: false,
            verified_dnat: Vec::new(),
            excuses_publications: false,
            published_sweep: false,
            own_translation: None,
            bounded_zone: matches!(
                operation,
                PlanOperation::EnsureRule {
                    source: crate::Selector::Zone(_),
                    path: PacketPath::Input,
                    ..
                }
            ) && !source_any
                && interfaces_exact
                && !source_interfaces.is_empty()
                && source_interfaces.iter().all(
                    |selector| matches!(selector, InterfaceSelector::Exact(name) if name != "lo"),
                ),
            // A `host:published` allow is never what admits looped-back
            // traffic: the input baseline accepts `lo` before the rules.
            loopback_excluded: any_container
                || matches!(
                    operation,
                    PlanOperation::EnsureRule { destination, .. }
                        if crate::is_host_published(destination)
                )
                || (matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        source: crate::Selector::Docker(_),
                        source_set: Some(_),
                        path: PacketPath::Input,
                        ..
                    }
                ) && interfaces_exact
                    && !source_interfaces.is_empty()
                    && source_interfaces.iter().all(
                        |selector| matches!(selector, InterfaceSelector::Exact(name) if name != "lo"),
                    )),
        })
    }

    /// The traffic of a NAT entry's derived accept (#65 stage 4): the
    /// connections the entry translated. Before ManyFW's dstnat chain they
    /// are the entry's original tuple (its sources and input interfaces,
    /// its original destination, its ports), after it the translated one
    /// (the target, or this host for a redirect, and the translated ports).
    fn from_translation_accept(operation: &'a PlanOperation) -> Option<Self> {
        let PlanOperation::EnsureTranslationAccept {
            nat_id,
            path,
            family,
            source_interfaces,
            source_subnets,
            original_destinations,
            original_local,
            protocol,
            original_ports,
            to_address,
            redirect_targets,
            translated_ports,
            ..
        } = operation
        else {
            return None;
        };
        let saddr = if source_subnets.is_empty() {
            vec![any_network(*family)]
        } else {
            normalize_networks(source_subnets.clone())
        };
        let source_any = saddr == vec![any_network(*family)];
        let interfaces_exact = source_interfaces
            .iter()
            .all(|selector| matches!(selector, InterfaceSelector::Exact(_)));
        let iif = if source_interfaces.is_empty() || !interfaces_exact {
            NameSet::AllExcept(BTreeSet::new())
        } else {
            NameSet::Only(
                source_interfaces
                    .iter()
                    .filter_map(|selector| match selector {
                        InterfaceSelector::Exact(name) => Some(name.clone()),
                        InterfaceSelector::Glob(_) => None,
                    })
                    .collect(),
            )
        };
        let ranges = |ports: &[PortRange]| {
            normalize_ports(
                ports
                    .iter()
                    .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                    .collect(),
            )
        };
        let initial = Class {
            saddr,
            daddr: if original_destinations.is_empty() {
                vec![any_network(*family)]
            } else {
                normalize_networks(original_destinations.clone())
            },
            ports: ranges(original_ports),
            iif,
            oif: NameSet::AllExcept(BTreeSet::new()),
            ct: analysed_conntrack_states(*protocol),
            // `host:self` matches local destinations; a `cidr:` or a
            // `host:local-address:` destination is matched by address.
            dtype: if *original_local {
                TYPE_LOCAL
            } else {
                TYPE_ALL
            },
            uncertain: false,
            unproved: false,
            marked: false,
            converted: false,
        };
        let input = *path == PacketPath::Input;
        let translated = Class {
            // A dnat's target; a redirect delivers to an address of the
            // input interface, one of the planned local addresses the
            // accept names (#65 stage-4 audit, H2).
            daddr: match to_address {
                Some(address) => vec![ipnet::IpNet::from(IpAddr::V4(*address))],
                None if !redirect_targets.is_empty() => {
                    normalize_networks(redirect_targets.clone())
                }
                None => vec![any_network(*family)],
            },
            ports: ranges(translated_ports),
            dtype: if input {
                TYPE_LOCAL
            } else {
                TYPE_ALL & !TYPE_LOCAL
            },
            ..initial.clone()
        };
        Some(Self {
            rule_id: nat_id,
            interfaces_exact,
            family: *family,
            protocol: *protocol,
            source_any,
            destination_known: !original_destinations.is_empty(),
            delivery_unknown: false,
            initial,
            translated: Some(translated),
            expected_dnat: None,
            bypass: false,
            output_bypass: false,
            opened: None,
            names_output_interfaces: false,
            verified_dnat: Vec::new(),
            excuses_publications: false,
            published_sweep: false,
            own_translation: Some(nat_id),
            loopback_excluded: false,
            bounded_zone: false,
        })
    }

    /// Whether locally generated traffic, which reaches this host looped
    /// back on `lo`, can never match this INPUT allow: a `docker:` source
    /// allow (decision 23), or a TCP allow from a zone with interfaces and
    /// subnets (`bounded_zone`) whose every interface is observed as a link
    /// that keeps its ingress (see [`fixed_ingress_interfaces`]). TCP only:
    /// the looped copy of a broadcast or multicast datagram arrives on the
    /// outgoing interface.
    fn excludes_local_origin(&self, delivery: Option<&LocalSources>) -> bool {
        self.loopback_excluded
            || (self.bounded_zone
                && self.protocol == Protocol::Tcp
                && matches!(&self.initial.iif, NameSet::Only(names)
                if !names.is_empty()
                    && delivery.is_some_and(|delivery| {
                        names.is_subset(&delivery.fixed_ingress)
                    })))
    }

    fn has_ports(&self) -> bool {
        matches!(self.protocol, Protocol::Tcp | Protocol::Udp)
    }

    fn intersects(&self, class: &Class) -> bool {
        let mut allowed = self.initial.clone();
        allowed.dtype = TYPE_ALL;
        allowed.intersects(class)
    }
}

/// Conntrack states of the TCP/UDP traffic an allow is analysed for.
///
/// SCOPE DECISION CONFIRMED BY THE OWNER 2026-12-03 (issue #55): a TCP or UDP allow
/// is analysed for the packets of the connections it admits (`new`,
/// `established`, `related`). A foreign drop of `invalid` packets (which
/// conntrack could not attach to a valid connection) or of `untracked` ones
/// (marked by a `notrack`/`CT --notrack` rule, which this analysis treats as
/// a rewrite) is therefore not a conflict. To include them, set this to
/// `ALL_CONNTRACK_STATES`; nothing else depends on the choice.
pub const TRANSPORT_CONNTRACK_SCOPE: u8 = CT_NEW | CT_ESTABLISHED | CT_RELATED;
/// Every conntrack state.
const ALL_CONNTRACK_STATES: u8 = CT_NEW | CT_ESTABLISHED | CT_RELATED | CT_INVALID | CT_UNTRACKED;

/// The conntrack states the allowed traffic may be in. An ICMP or ICMPv6
/// allow admits every message type, and conntrack leaves neighbour discovery
/// and multicast listener messages untracked and unmatched replies or errors
/// invalid, so those allows are analysed for all five states.
fn analysed_conntrack_states(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Tcp | Protocol::Udp => TRANSPORT_CONNTRACK_SCOPE,
        Protocol::Icmp | Protocol::Icmpv6 => ALL_CONNTRACK_STATES,
    }
}

// ---------------------------------------------------------------------------
// Evaluation

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The allowed traffic itself.
    Main,
    /// Traffic that a rewrite could turn into the allowed traffic.
    PreImage,
}

#[derive(Debug, Clone, Copy, Default)]
struct Taint {
    saddr: bool,
    daddr: bool,
    ports: bool,
    /// The output interface: on the OUTPUT path a destination or mark
    /// change after ManyFW's chain may reroute the packet (`ip_route_me_harder`),
    /// so later chains may see another output interface.
    oif: bool,
    /// A mark, state or similar that a later match may read.
    mark: bool,
}

#[derive(Debug, Clone)]
struct Position {
    /// Index of the hook along the analysed path.
    rank: usize,
    priority: Option<i32>,
    base: ChainKey,
    step: usize,
}

impl Position {
    /// Whether `self` may be evaluated before `other`. Base chains on the
    /// same hook and priority run in an unspecified order.
    fn may_precede(&self, other: &Position) -> bool {
        if self.rank != other.rank {
            return self.rank < other.rank;
        }
        let left = self.priority.unwrap_or(i32::MIN);
        let right = other.priority.unwrap_or(i32::MIN);
        if left != right {
            return left < right || self.priority.is_none() || other.priority.is_none();
        }
        if self.base != other.base {
            return true;
        }
        self.step < other.step
    }
}

struct Event {
    /// The statement's identity (its address in the ruleset; 0 for a drop
    /// policy).
    id: usize,
    position: Position,
    class: Class,
    location: String,
}

/// A field rewrite reached by pre-image traffic.
struct RewriteEvent {
    /// The statement's identity (its address in the ruleset).
    id: usize,
    position: Position,
    input: Class,
    output: Class,
    /// The fields it rewrites (source, destination and its type, port).
    fields: (bool, bool, bool),
    location: String,
}

impl RewriteEvent {
    /// `class` (within this rewrite's input) after the rewrite.
    fn apply(&self, class: &Class) -> Class {
        let mut result = class.clone();
        if self.fields.0 {
            result.saddr = self.output.saddr.clone();
        }
        if self.fields.1 {
            result.daddr = self.output.daddr.clone();
            result.dtype = self.output.dtype;
        }
        if self.fields.2 {
            result.ports = self.output.ports.clone();
        }
        result
    }
}

/// Bound on how many later rewrites a rewritten class is followed through
/// when deciding relevance; reaching it counts as relevant (fail closed).
const MAX_REWRITE_CHAIN: usize = 6;

/// Whether `class`, produced by event `from`, may become the allowed traffic
/// through the rewrites that may follow `from`.
/// Bound on the steps of the whole relevance search for one pass; reaching it
/// counts every remaining question as relevant (fail closed).
const MAX_RELEVANCE_STEPS: usize = 200_000;

fn may_become_allowed(
    allow: &Allow,
    events: &[RewriteEvent],
    from: usize,
    class: &Class,
    depth: usize,
    budget: &std::cell::Cell<usize>,
) -> bool {
    if allow.intersects(class) {
        return true;
    }
    if depth == 0 || budget.get() == 0 {
        return true;
    }
    budget.set(budget.get() - 1);
    events.iter().enumerate().any(|(next, event)| {
        next != from
            && events[from].position.may_precede(&event.position)
            && class.intersection(&event.input).is_some_and(|input| {
                may_become_allowed(allow, events, next, &event.apply(&input), depth - 1, budget)
            })
    })
}

/// Per event: whether its result may become the allowed traffic.
fn relevant_rewrites(allow: &Allow, events: &[RewriteEvent]) -> Vec<bool> {
    relevant_rewrites_within(allow, events, MAX_RELEVANCE_STEPS)
}

/// [`relevant_rewrites`] with a given search budget.
fn relevant_rewrites_within(allow: &Allow, events: &[RewriteEvent], steps: usize) -> Vec<bool> {
    let budget = std::cell::Cell::new(steps);
    (0..events.len())
        .map(|index| {
            may_become_allowed(
                allow,
                events,
                index,
                &events[index].output,
                MAX_REWRITE_CHAIN,
                &budget,
            )
        })
        .collect()
}

struct Exec<'a> {
    ruleset: &'a ForeignRuleset,
    chains: &'a BTreeMap<ChainKey, &'a ForeignChain>,
    allow: &'a Allow<'a>,
    mode: Mode,
    stage: Stage,
    /// The hook whose chains decide the allow (INPUT or FORWARD).
    decision: Stage,
    before_managed: bool,
    base: &'a ForeignChain,
    position: Position,
    steps: usize,
    exhausted: bool,
    taint: Taint,
    findings: Vec<ConflictDiagnostic>,
    drops: Vec<Event>,
    rewrites: Vec<RewriteEvent>,
    /// Rewrites (by identity) whose result may become the allowed traffic.
    relevant: &'a BTreeSet<usize>,
    /// This host's local sources, when known: what `masquerade` picks from.
    host_sources: Option<&'a Vec<ipnet::IpNet>>,
    /// The NAT entry of each rule of ManyFW's own nat chains.
    own_labels: &'a OwnLabels,
}

struct Outcome {
    steps: usize,
    exhausted: bool,
    taint: Taint,
    findings: Vec<ConflictDiagnostic>,
    drops: Vec<Event>,
    rewrites: Vec<RewriteEvent>,
}

#[derive(Default)]
struct Flow {
    next: Vec<Class>,
    returned: Vec<Class>,
}

/// How many addresses and ports the matches of a rule list.
fn listed_entries(rule: &ForeignRule) -> usize {
    rule.items
        .iter()
        .map(|item| {
            let RuleItem::Match(condition) = item else {
                return 0;
            };
            let condition = match condition {
                Condition::NamedSet { condition, .. } => condition,
                literal => literal,
            };
            match condition {
                Condition::SourceAddress { networks, .. }
                | Condition::DestinationAddress { networks, .. } => networks.len(),
                Condition::DestinationPort { ranges, .. } => ranges.len(),
                _ => 0,
            }
        })
        .sum()
}

/// What the named sets of a dropping rule matched of the class it drops: one
/// element is named, never the whole set.
fn set_notes(items: &[RuleItem], class: &Class) -> Vec<String> {
    let address = |net: &ipnet::IpNet| {
        if net.prefix_len() == net.max_prefix_len() {
            net.addr().to_string()
        } else {
            net.to_string()
        }
    };
    // One intersection with the whole list, never one per element: an element
    // is looked for only when the match is not negated.
    let note = |name: &str, what: &str, negated: bool, example: &dyn Fn() -> Option<String>| {
        if negated {
            return format!(" ({what} outside set {name})");
        }
        example().map_or_else(
            || format!(" ({what} in set {name})"),
            |example| format!(" ({what} in set {name}, for example {example})"),
        )
    };
    let first_address = |own: &[ipnet::IpNet], listed: &[ipnet::IpNet]| {
        intersect_networks(own, listed).first().map(address)
    };
    items
        .iter()
        .filter_map(|item| {
            let RuleItem::Match(Condition::NamedSet {
                name, condition, ..
            }) = item
            else {
                return None;
            };
            Some(match condition.as_ref() {
                Condition::SourceAddress { negated, networks } => {
                    note(name, "source address", *negated, &|| {
                        first_address(&class.saddr, networks)
                    })
                }
                Condition::DestinationAddress { negated, networks } => {
                    note(name, "destination address", *negated, &|| {
                        first_address(&class.daddr, networks)
                    })
                }
                Condition::DestinationPort { negated, ranges } => {
                    note(name, "destination port", *negated, &|| {
                        let listed = ranges
                            .iter()
                            .map(|range| (range.start, range.end))
                            .collect::<Vec<_>>();
                        intersect_ports(&class.ports, &listed)
                            .first()
                            .map(|&(start, end)| {
                                if start == end {
                                    start.to_string()
                                } else {
                                    format!("{start}-{end}")
                                }
                            })
                    })
                }
                Condition::Protocol { negated, .. } => note(name, "protocol", *negated, &|| None),
                _ => return None,
            })
        })
        .collect()
}

/// The classes without repeats, those that differ only in their ports joined:
/// the exact union of the same packets. An undecided match keeps the whole
/// class on both sides and a later port match splits only one of them, so
/// without the join the classes of an allow from an interface zone double at
/// every published port (`! -i <bridge> --dport <port>` on PREROUTING).
fn dedup(classes: Vec<Class>) -> Vec<Class> {
    let mut joined = BTreeMap::<Class, Vec<(u16, u16)>>::new();
    for mut class in classes {
        let ports = std::mem::take(&mut class.ports);
        joined.entry(class).or_default().extend(ports);
    }
    joined
        .into_iter()
        .map(|(class, ports)| Class {
            ports: normalize_ports(ports),
            ..class
        })
        .collect()
}

impl<'a> Exec<'a> {
    fn location(&self, chain: &ForeignChain, handle: Option<u64>) -> String {
        if chain.source == OWN_SOURCE {
            return own_location(chain, handle, self.own_labels);
        }
        let hook = self
            .base
            .base
            .as_ref()
            .map_or(Hook::Unknown, |base| base.hook);
        let priority = self
            .base
            .base
            .as_ref()
            .and_then(|base| base.priority)
            .map_or_else(|| "unknown".into(), |value| value.to_string());
        let handle = handle.map_or_else(|| "unknown".into(), |value| value.to_string());
        let mut text = format!(
            "foreign rule table {} chain {} hook {hook:?} priority {priority} handle {handle} owner unknown",
            chain.table,
            chain.display_name()
        );
        if chain.key() != self.base.key() {
            text.push_str(&format!(
                " (reached from base chain {} {})",
                self.base.table,
                self.base.display_name()
            ));
        }
        text
    }

    fn policy_location(&self) -> String {
        let base = self.base.base.as_ref();
        let priority = base
            .and_then(|base| base.priority)
            .map_or_else(|| "unknown".into(), |value| value.to_string());
        format!(
            "foreign drop policy table {} chain {} hook {:?} priority {priority} handle unknown owner unknown",
            self.base.table,
            self.base.display_name(),
            base.map_or(Hook::Unknown, |base| base.hook)
        )
    }

    fn finding(&mut self, definite: bool, detail: String) {
        self.finding_about(ConflictSubject::Other, definite, detail);
    }

    fn finding_about(&mut self, subject: ConflictSubject, definite: bool, detail: String) {
        if self.mode != Mode::Main || self.allow.bypass {
            return;
        }
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject,
            code: if definite {
                "foreign_drop_conflict".into()
            } else {
                "foreign_drop_possible_conflict".into()
            },
            detail,
        });
    }

    /// A redirect or DNAT of `class` that may turn it into traffic the
    /// INPUT allow opens (`opened`), from a port or address it does not.
    #[allow(clippy::too_many_arguments)]
    fn report_opened(
        &mut self,
        opened: &Class,
        location: &str,
        kind: TranslationKind,
        address: Option<IpAddr>,
        port: Option<u16>,
        literal: bool,
        class: &Class,
    ) {
        if self.mode != Mode::Main {
            return;
        }
        let new_address = address.filter(|_| literal && kind == TranslationKind::Dnat);
        if let Some(address) = new_address {
            // Another host's address is forwarded, not delivered here; an
            // allow naming a destination matches only that one.
            if !self.may_be_local(Some(address))
                || intersect_networks(&opened.daddr, &[ipnet::IpNet::from(address)]).is_empty()
            {
                return;
            }
        }
        let new_port = port.filter(|_| literal);
        // A redirect or DNAT without a port keeps the port.
        let kept = literal && port.is_none();
        let reaches = match new_port {
            Some(port) => !intersect_ports(&[(port, port)], &opened.ports).is_empty(),
            None => !literal || !intersect_ports(&class.ports, &opened.ports).is_empty(),
        };
        if !reaches {
            return;
        }
        let unopened = subtract_ports(&class.ports, &opened.ports);
        let original = if !kept && !unopened.is_empty() {
            if class.ports == [(0, u16::MAX)] {
                "any other port".to_owned()
            } else {
                ports_text(&unopened)
            }
        } else if self.allow.destination_known
            && !subtract_networks(&class.daddr, &opened.daddr).is_empty()
        {
            let ports = if kept {
                intersect_ports(&class.ports, &opened.ports)
            } else {
                class.ports.clone()
            };
            format!("{} on another address", ports_text(&ports))
        } else {
            return;
        };
        let (target, reached) = match (new_address, new_port) {
            _ if !literal => (
                "an unreadable target".to_owned(),
                "a port it allows".to_owned(),
            ),
            (Some(address), Some(port)) => {
                (format!("{address} port {port}"), format!("port {port}"))
            }
            (None, Some(port)) => (format!("port {port}"), format!("port {port}")),
            (address, None) => (
                address.map_or_else(|| "this host".to_owned(), |address| address.to_string()),
                ports_text(&intersect_ports(&class.ports, &opened.ports)),
            ),
        };
        let family = match self.allow.family {
            AddressFamily::Ipv4 => "IPv4",
            AddressFamily::Ipv6 => "IPv6",
        };
        let protocol = protocol_name(self.allow.protocol);
        let id = self.allow.rule_id;
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: OPENED_BY_REWRITE.into(),
            detail: format!(
                "{REDIRECTED_TRAFFIC}: {location} rewrites {family} {protocol} {original} to {target} before ManyFW's INPUT chain, which judges the rewritten connection, so traffic to {original} still reaches the service that allow rule {id} opens on {reached}, from the sources that rule allows. ManyFW does not manage that rule"
            ),
        });
    }

    /// A deny's traffic may reach `what` at `location` before FORWARD, which
    /// may deliver it to a local socket instead of forwarding it past the
    /// deny (#65 stage-2 Opus audit, H1).
    fn report_bypass(&mut self, location: &str, what: &str) {
        if self.mode != Mode::Main
            || !self.allow.bypass
            || !matches!(
                self.stage,
                Stage::Prerouting | Stage::Output | Stage::Unknown
            )
        {
            return;
        }
        let id = self.allow.rule_id;
        let detail = if self.allow.published_sweep {
            format!(
                "allow rule {id} may conflict with {location}: {what} may translate a connection to a published port elsewhere than a verified DNAT of Docker; resolve the foreign rule in its owning tool before applying"
            )
        } else if self.allow.output_bypass {
            format!(
                "deny rule {id} may be bypassed by {location}: {what} may change the destination the process addressed before ManyFW's OUTPUT chain decides it; resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying"
            )
        } else {
            format!(
                "deny rule {id} may be bypassed by {location}: {what} may deliver the denied traffic to a local socket before FORWARD; resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying"
            )
        };
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_bypass".into(),
            detail,
        });
    }

    /// An OUTPUT deny that names output interfaces matches the route chosen
    /// when ManyFW's chain runs; a destination or mark change after it may
    /// reroute the packet onto one of them (decision 16).
    fn output_deny_names_interfaces(&self) -> bool {
        self.allow.output_bypass && self.allow.names_output_interfaces
    }

    /// An OUTPUT deny restricted to a source (`host:local-address:`) matches
    /// the source the process chose: a source change before ManyFW's chain
    /// may make the denied traffic miss it (#65 stage-3 audit, item 1).
    fn report_source_bypass(&mut self, location: &str, what: &str) {
        if self.mode != Mode::Main
            || !self.allow.output_bypass
            || self.allow.source_any
            || !matches!(self.stage, Stage::Output | Stage::Unknown)
        {
            return;
        }
        let id = self.allow.rule_id;
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_bypass".into(),
            detail: format!(
                "deny rule {id} may be bypassed by {location}: {what} may change the source the process chose before ManyFW's OUTPUT chain decides it; resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying"
            ),
        });
    }

    /// After ManyFW's output chain the late pass walks every connection; a
    /// reroute there bypasses the deny only for traffic that, after the
    /// statement, may be the deny's: its destination and port (`daddr` and
    /// `ports` as the statement leaves them).
    fn may_become_denied(&self, daddr: &[ipnet::IpNet], ports: &[(u16, u16)]) -> bool {
        !intersect_networks(daddr, &self.allow.initial.daddr).is_empty()
            && (!self.allow.has_ports()
                || !intersect_ports(ports, &self.allow.initial.ports).is_empty())
    }

    fn report_reroute(&mut self, location: &str, what: &str) {
        if self.mode != Mode::Main || !self.output_deny_names_interfaces() {
            return;
        }
        let id = self.allow.rule_id;
        let detail = if self.before_managed {
            // #65 stage-3 re-audit, item 7: that ManyFW's chain at -180
            // matches the output interface of a reroute an earlier chain
            // triggered is not established; refused until proven.
            format!(
                "deny rule {id} may be bypassed by {location}: {what} may reroute the traffic before ManyFW's OUTPUT chain decides it, and that the chain then matches the rerouted output interface is not established; resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying"
            )
        } else {
            format!(
                "deny rule {id} may be bypassed by {location}: {what} may reroute the traffic after ManyFW's OUTPUT chain decided it, onto an output interface the deny names; resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying"
            )
        };
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_bypass".into(),
            detail,
        });
    }

    /// Whether a destination translated or rewritten to `address` (`None`:
    /// not known) may be one of this host's: a local address, a local route
    /// (AnyIP), loopback, or anything when the host's addresses are unknown.
    fn may_be_local(&self, address: Option<IpAddr>) -> bool {
        let Some(address) = address else {
            return true;
        };
        if address.is_loopback() || address.is_unspecified() {
            return true;
        }
        match self
            .ruleset
            .local_sources
            .as_ref()
            .map(|sources| sources.of(self.allow.family))
        {
            Some(Ok(local)) => local.iter().any(|network| network.contains(&address)),
            _ => true,
        }
    }

    /// Pre-image traffic a relevant rewrite turned into the allowed traffic
    /// reached a drop or unknown statement before ManyFW's chain.
    fn report_converted(&mut self, location: &str) {
        let id = self.allow.rule_id;
        self.findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_drop_possible_conflict".into(),
            detail: format!(
                "allow rule {id} may conflict with {location}: it may drop traffic an earlier rewrite turned into the allowed traffic; resolve it in its owning tool before applying"
            ),
        });
    }

    fn report_drop(&mut self, id: usize, class: &Class, location: String) {
        if self.mode == Mode::PreImage {
            if class.converted && self.before_managed {
                self.report_converted(&location);
            }
            self.drops.push(Event {
                id,
                position: self.position.clone(),
                class: class.clone(),
                location,
            });
            return;
        }
        // A policy drop (no statement) is its base chain's.
        let statement = if id == 0 {
            std::ptr::from_ref(self.base) as usize
        } else {
            id
        };
        let id = self.allow.rule_id;
        // The accept derived from a NAT entry is not an allow rule: with
        // ManyFW's translation in place a drop does not only refuse more.
        let subject = if self.allow.own_translation.is_none() {
            ConflictSubject::ShadowedAllow {
                rule_id: id.into(),
                statements: BTreeMap::from([((statement, self.allow.family), !class.unproved)]),
            }
        } else {
            ConflictSubject::Other
        };
        if class.uncertain {
            self.finding_about(
                subject,
                false,
                format!(
                    "allow rule {id} may conflict with {location}; the foreign rule cannot be fully analyzed, so resolve it in its owning tool before applying"
                ),
            );
        } else {
            self.finding_about(
                subject,
                true,
                format!(
                    "allow rule {id} conflicts with {location}; resolve the foreign rule in its owning tool before applying"
                ),
            );
        }
    }

    fn report_unknown(
        &mut self,
        statement: &Statement,
        class: &Class,
        location: String,
        detail: &str,
    ) {
        if self.mode == Mode::PreImage {
            if class.converted && self.before_managed {
                self.report_converted(&location);
            }
            // Each recorded event has its own step, so events of one rule
            // keep their order.
            self.position.step += 1;
            let id = std::ptr::from_ref(statement) as usize;
            self.drops.push(Event {
                id,
                position: self.position.clone(),
                class: class.clone(),
                location: location.clone(),
            });
            // Its effect is unknown: it may produce any traffic.
            let mut output = class.clone();
            output.saddr = vec![any_network(self.allow.family)];
            output.daddr = vec![any_network(self.allow.family)];
            output.ports = vec![(0, u16::MAX)];
            output.dtype = TYPE_ALL;
            self.rewrites.push(RewriteEvent {
                id,
                position: self.position.clone(),
                input: class.clone(),
                output,
                fields: (true, true, true),
                location,
            });
            return;
        }
        if self.allow.output_bypass && !self.before_managed {
            self.report_reroute(&location, &format!("{detail}, which cannot be analyzed,"));
        } else {
            if self.allow.output_bypass {
                self.report_reroute(&location, &format!("{detail}, which cannot be analyzed,"));
            }
            self.report_bypass(
                &location,
                &format!("{detail}, which cannot be analyzed (it may translate its destination),"),
            );
        }
        let id = self.allow.rule_id;
        self.finding(
            false,
            format!(
                "allow rule {id} may conflict with {location}: {detail} cannot be analyzed, so resolve it in its owning tool before applying"
            ),
        );
    }

    /// Whether this base chain may run before conntrack (priority -200 on
    /// PREROUTING and OUTPUT) has classified the packet: the state is then
    /// unknown to the chain.
    fn before_conntrack(&self) -> bool {
        match self.stage {
            Stage::Unknown => true,
            Stage::Prerouting | Stage::Output => self
                .position
                .priority
                .is_none_or(|priority| priority <= CONNTRACK_PRIORITY),
            _ => false,
        }
    }

    /// [`Self::split`] by an input or `output` interface name match.
    fn split_interface(
        &self,
        class: &Class,
        output: bool,
        negated: bool,
        names: &[String],
        prefixes: &[String],
        literal_possible: bool,
    ) -> (Option<Class>, Option<Class>) {
        let opaque = || {
            (
                Some(class.clone().undecided()),
                Some(class.clone().undecided()),
            )
        };
        let comparable = if output {
            // Only a FORWARD allow's FORWARD and POSTROUTING chains, and an
            // OUTPUT allow's OUTPUT and POSTROUTING chains, see the output
            // interface the allow is routed to; everywhere else it stays
            // opaque, as before it was modelled.
            (self.decision == Stage::Forward
                && matches!(self.stage, Stage::Forward | Stage::Postrouting))
                || (self.decision == Stage::Output
                    && matches!(self.stage, Stage::Output | Stage::Postrouting))
        } else {
            // Locally generated traffic has no ingress interface yet;
            // forwarded traffic keeps its own through POSTROUTING.
            self.stage.decides()
                || self.stage == Stage::Prerouting
                || (self.stage == Stage::Postrouting && self.decision == Stage::Forward)
        };
        if (names.is_empty() && prefixes.is_empty()) || !comparable {
            return opaque();
        }
        let listed = if output { &class.oif } else { &class.iif };
        let Some((inside, outside)) = listed.split_pattern(names, prefixes, literal_possible)
        else {
            return opaque();
        };
        let (matching, other) = if negated {
            (outside, inside)
        } else {
            (inside, outside)
        };
        if output {
            let with = |oif: Option<NameSet>| {
                oif.map(|oif| Class {
                    oif,
                    ..class.clone()
                })
            };
            return (with(matching), with(other));
        }
        if self.stage == Stage::Prerouting && !self.ingress_may_be_compared() {
            // Before routing, a VRF or similar device can still change the
            // ingress interface the allow names: a match proves an overlap
            // when every packet of the class matches, never a difference.
            return if matching.is_some() && other.is_none() {
                (Some(class.clone()), Some(class.clone().undecided()))
            } else {
                opaque()
            };
        }
        let exact = self.allow.interfaces_exact;
        let with = |iif: Option<NameSet>| {
            iif.map(|iif| Class {
                iif,
                uncertain: class.uncertain || !exact,
                ..class.clone()
            })
        };
        (with(matching), with(other))
    }

    /// Whether an ingress interface seen before routing is the one the allow
    /// decides on: it names none, or nothing can move traffic onto the ones
    /// it names (see [`fixed_ingress_interfaces`]).
    fn ingress_may_be_compared(&self) -> bool {
        let NameSet::Only(names) = &self.allow.initial.iif else {
            return self.allow.initial.iif == NameSet::AllExcept(BTreeSet::new());
        };
        self.ruleset
            .local_delivery
            .as_ref()
            // A Docker bridge pattern stands for bridges, which keep their
            // ingress.
            .is_some_and(|delivery| {
                names
                    .iter()
                    .filter(|name| !name.ends_with('*'))
                    .all(|name| delivery.fixed_ingress.contains(name))
            })
    }

    fn split(&self, condition: &Condition, class: &Class) -> (Option<Class>, Option<Class>) {
        let opaque = || {
            (
                Some(class.clone().undecided()),
                Some(class.clone().undecided()),
            )
        };
        // A match on a field another hook may still change: it proves an
        // overlap when every packet of the class matches, never a difference.
        let one_sided = |matching: bool, other: bool| {
            if matching && !other {
                (Some(class.clone()), Some(class.clone().undecided()))
            } else {
                opaque()
            }
        };
        let decided = |matches: bool| {
            if matches {
                (Some(class.clone()), None)
            } else {
                (None, Some(class.clone()))
            }
        };
        let observed = self.ruleset.statements_observed;
        match condition {
            Condition::Opaque { .. } => opaque(),
            // What could carry traffic past a deny is shielded only by
            // what cannot be edited later: removing an element would open
            // the deny without anything being asked.
            Condition::NamedSet {
                constant: false, ..
            } if self.allow.bypass => opaque(),
            Condition::NamedSet {
                expires, condition, ..
            } => {
                let (matching, other) = match condition.as_ref() {
                    // Nothing is in an empty set: its negation matches
                    // everything.
                    Condition::SourceAddress { negated, networks }
                    | Condition::DestinationAddress { negated, networks }
                        if networks.is_empty() =>
                    {
                        decided(*negated)
                    }
                    Condition::Protocol { negated, protocols } if protocols.is_empty() => {
                        decided(*negated)
                    }
                    Condition::DestinationPort { negated, ranges } if ranges.is_empty() => {
                        decided(*negated)
                    }
                    listed => self.split(listed, class),
                };
                if *expires {
                    (matching, Some(class.clone()))
                } else {
                    (matching, other)
                }
            }
            Condition::Family(family) => decided(*family == self.allow.family),
            Condition::Protocol { negated, protocols } => {
                // A named set or variable is not a literal protocol.
                if protocols.is_empty()
                    || protocols.iter().any(|value| value.starts_with(['@', '$']))
                {
                    return opaque();
                }
                let own = protocol_name(self.allow.protocol);
                let member = protocols
                    .iter()
                    .any(|value| normalize_protocol(value) == Some(own));
                decided(member != *negated)
            }
            Condition::SourceAddress { negated, networks } => {
                let (matching, other) = self.split_addresses(class, networks, *negated, true);
                // A flat observation does not show source translations. Where
                // the source this chain sees may differ from the one the
                // deciding hook sees because of an unseen srcnat (priority
                // 100), a source match proves no difference for an allow
                // that restricts the source: OUTPUT and POSTROUTING up to
                // srcnat before INPUT (locally generated traffic is
                // translated later), POSTROUTING from srcnat on after
                // FORWARD, the deciding hook after srcnat, and unplaced
                // chains.
                let priority = self.position.priority;
                let after_hidden_snat = match (self.stage, self.decision) {
                    (Stage::Unknown, _) => true,
                    // An OUTPUT rule sees the source the process chose,
                    // like every OUTPUT chain; POSTROUTING from srcnat on
                    // may see a translated one.
                    (Stage::Output, Stage::Output) => false,
                    (Stage::Postrouting, Stage::Output) => {
                        priority.is_none_or(|priority| priority >= SRCNAT_PRIORITY)
                    }
                    (Stage::Output, _) => true,
                    (Stage::Postrouting, Stage::Forward) => {
                        priority.is_none_or(|priority| priority >= SRCNAT_PRIORITY)
                    }
                    (Stage::Postrouting, _) => {
                        priority.is_none_or(|priority| priority <= SRCNAT_PRIORITY)
                    }
                    // At the srcnat priority itself the order is unspecified.
                    (Stage::Input | Stage::Forward, _) => {
                        priority.is_none_or(|priority| priority >= SRCNAT_PRIORITY)
                    }
                    (Stage::Prerouting, _) => false,
                };
                if !observed && !self.allow.source_any && after_hidden_snat {
                    return one_sided(matching.is_some(), other.is_some());
                }
                (matching, other)
            }
            Condition::DestinationAddress { negated, networks } => {
                let (matching, other) = self.split_addresses(class, networks, *negated, false);
                if !observed && self.stage != self.decision && self.allow.destination_known {
                    return one_sided(matching.is_some(), other.is_some());
                }
                (matching, other)
            }
            Condition::DestinationPort { negated, ranges } => {
                if ranges.is_empty() || !self.allow.has_ports() {
                    return opaque();
                }
                let listed = normalize_ports(
                    ranges
                        .iter()
                        .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                        .collect(),
                );
                let inside = intersect_ports(&class.ports, &listed);
                let outside = subtract_ports(&class.ports, &listed);
                let (matching, other) = if *negated {
                    (outside, inside)
                } else {
                    (inside, outside)
                };
                if !observed
                    && self.stage != self.decision
                    && self.allow.initial.ports != [(0, u16::MAX)]
                {
                    return one_sided(!matching.is_empty(), !other.is_empty());
                }
                let with = |ports: Vec<(u16, u16)>| {
                    (!ports.is_empty()).then(|| Class {
                        ports,
                        ..class.clone()
                    })
                };
                (with(matching), with(other))
            }
            Condition::InputInterface { negated, names } => {
                self.split_interface(class, false, *negated, names, &[], false)
            }
            Condition::OutputInterface { negated, names } => {
                self.split_interface(class, true, *negated, names, &[], false)
            }
            Condition::InterfacePattern {
                output,
                negated,
                names,
                prefixes,
                literal_possible,
            } => self.split_interface(class, *output, *negated, names, prefixes, *literal_possible),
            Condition::ConntrackState { negated, states } => {
                if states.is_empty() || self.before_conntrack() {
                    return opaque();
                }
                let mask = states.iter().fold(0, |mask, state| mask | ct_bit(*state));
                let (inside, outside) = (class.ct & mask, class.ct & !mask);
                let (matching, other) = if *negated {
                    (outside, inside)
                } else {
                    (inside, outside)
                };
                let with = |ct: u8| {
                    (ct != 0).then(|| Class {
                        ct,
                        ..class.clone()
                    })
                };
                (with(matching), with(other))
            }
            Condition::DestinationType { negated, types } => {
                if types.is_empty() || self.stage == Stage::Unknown {
                    return opaque();
                }
                let mask = types.iter().fold(0, |mask, value| mask | type_bit(*value));
                let (inside, outside) = (class.dtype & mask, class.dtype & !mask);
                let (matching, other) = if *negated {
                    (outside, inside)
                } else {
                    (inside, outside)
                };
                let with = |dtype: u8| {
                    (dtype != 0).then(|| Class {
                        dtype,
                        ..class.clone()
                    })
                };
                (with(matching), with(other))
            }
        }
    }

    fn split_addresses(
        &self,
        class: &Class,
        networks: &[ipnet::IpNet],
        negated: bool,
        source: bool,
    ) -> (Option<Class>, Option<Class>) {
        if networks.is_empty() {
            return (
                Some(class.clone().undecided()),
                Some(class.clone().undecided()),
            );
        }
        let families = networks.iter().map(network_family).collect::<BTreeSet<_>>();
        if families.len() > 1 {
            return (
                Some(class.clone().undecided()),
                Some(class.clone().undecided()),
            );
        }
        if !families.contains(&self.allow.family) {
            // The implied family dependency fails whatever the operator.
            return (None, Some(class.clone()));
        }
        let current = if source { &class.saddr } else { &class.daddr };
        let listed = normalize_networks(networks.to_vec());
        let inside = intersect_networks(current, &listed);
        // `None`: too many prefixes to carry, so that side keeps the whole
        // class.
        let outside = if inside.is_empty() {
            Some(current.clone())
        } else {
            subtract_networks_within(current, &listed, MAX_CLASS_PREFIXES)
        };
        let with = |set: Vec<ipnet::IpNet>| {
            if set.is_empty() {
                return None;
            }
            let narrowed = set != *current;
            let mut next = class.clone();
            if source {
                next.saddr = set;
            } else {
                next.daddr = set;
                // This host's destination addresses are not modelled when
                // the allow names none: a narrower destination match may or
                // may not concern this host.
                if narrowed && !self.allow.destination_known {
                    next.uncertain = true;
                    next.unproved |= self.allow.delivery_unknown;
                }
            }
            Some(next)
        };
        let outside = match outside {
            Some(outside) => with(outside),
            None => Some(class.clone().undecided()),
        };
        if negated {
            (outside, with(inside))
        } else {
            (with(inside), outside)
        }
    }

    fn run_chain(
        &mut self,
        chain: &'a ForeignChain,
        classes: Vec<Class>,
        depth: usize,
    ) -> Vec<Class> {
        let mut live = dedup(classes);
        let mut returned = Vec::new();
        for rule in &chain.rules {
            if live.is_empty() || self.exhausted {
                break;
            }
            let mut flow = Flow::default();
            let listed = listed_entries(rule);
            for class in live {
                self.position.step += 1;
                self.steps +=
                    1 + (listed + class.saddr.len() + class.daddr.len()) / PREFIXES_PER_STEP;
                if self.steps > MAX_STEPS {
                    self.exhausted = true;
                    break;
                }
                // A rule of matches and no-op statements changes neither the
                // packet nor where evaluation continues, whatever it matches.
                if rule.items.iter().all(|item| {
                    matches!(
                        item,
                        RuleItem::Match(_) | RuleItem::Statement(Statement::Continue)
                    )
                }) {
                    flow.next.push(class);
                    continue;
                }
                self.run_items(chain, rule, &rule.items, class, depth, &mut flow);
            }
            live = dedup(flow.next);
            returned.extend(flow.returned);
        }
        live.extend(returned);
        dedup(live)
    }

    fn run_items(
        &mut self,
        chain: &'a ForeignChain,
        rule: &'a ForeignRule,
        items: &'a [RuleItem],
        mut class: Class,
        depth: usize,
        flow: &mut Flow,
    ) {
        for item in items {
            match item {
                RuleItem::Match(condition) => {
                    let (matching, other) = self.split(condition, &class);
                    if let Some(other) = other {
                        flow.next.push(other);
                    }
                    match matching {
                        Some(matching) => class = matching,
                        None => return,
                    }
                }
                RuleItem::Statement(statement) => {
                    match self.run_statement(chain, rule, statement, class, depth, flow) {
                        Some(next) => class = next,
                        None => return,
                    }
                }
            }
        }
        flow.next.push(class);
    }

    /// Applies one statement; returns the class that continues within the
    /// rule, or `None` when evaluation of this rule ends for it.
    fn run_statement(
        &mut self,
        chain: &'a ForeignChain,
        rule: &'a ForeignRule,
        statement: &'a Statement,
        class: Class,
        depth: usize,
        flow: &mut Flow,
    ) -> Option<Class> {
        match statement {
            Statement::Continue => Some(class),
            Statement::Mark => {
                let mut next = class;
                next.marked = true;
                self.taint.mark = true;
                Some(next)
            }
            Statement::Accept => None,
            Statement::Drop | Statement::Reject => {
                let mut location = self.location(chain, rule.handle);
                for note in set_notes(&rule.items, &class) {
                    location.push_str(&note);
                }
                self.report_drop(std::ptr::from_ref(statement) as usize, &class, location);
                None
            }
            Statement::Return => {
                flow.returned.push(class);
                None
            }
            Statement::Jump { target } | Statement::Goto { target } => {
                let is_goto = matches!(statement, Statement::Goto { .. });
                let key = (
                    chain.source.clone(),
                    chain.family.clone(),
                    chain.table.clone(),
                    target.clone(),
                );
                let found = self
                    .chains
                    .get(&key)
                    .copied()
                    .filter(|found| found.base.is_none());
                let Some(target_chain) = found else {
                    let location = self.location(chain, rule.handle);
                    self.report_unknown(
                        statement,
                        &class,
                        location,
                        "a transfer to an unobserved chain",
                    );
                    self.continue_after_unknown(&class, flow);
                    return None;
                };
                if depth >= MAX_DEPTH {
                    let location = self.location(chain, rule.handle);
                    self.report_unknown(
                        statement,
                        &class,
                        location,
                        "a transfer chain deeper than the analysis bound",
                    );
                    self.continue_after_unknown(&class, flow);
                    return None;
                }
                let fallthrough = self.run_chain(target_chain, vec![class], depth + 1);
                if is_goto {
                    flow.returned.extend(fallthrough);
                } else {
                    flow.next.extend(fallthrough);
                }
                None
            }
            Statement::VerdictMap { editable, entries } => {
                // As with an editable set: an entry's verdict never shields
                // what a deny must hold against.
                if *editable && self.allow.bypass {
                    flow.next.push(class.clone().uncertain());
                }
                let mut remaining = Some(class);
                for entry in entries {
                    let Some(current) = remaining.take() else {
                        break;
                    };
                    let (matching, other) = self.split(&entry.key, &current);
                    remaining = other;
                    if let Some(matching) = matching {
                        // Each entry's verdict is a statement in its own right.
                        let continued =
                            self.run_statement(chain, rule, &entry.verdict, matching, depth, flow);
                        if let Some(continued) = continued {
                            // A non-terminal verdict (continue) resumes the rule.
                            flow.next.push(continued);
                        }
                    }
                }
                // A lookup miss ends the rule.
                if let Some(remaining) = remaining {
                    flow.next.push(remaining);
                }
                None
            }
            // Another family's packet passes the statement unchanged.
            Statement::Translate {
                family: Some(family),
                ..
            } if *family != self.allow.family => Some(class),
            Statement::Translate {
                kind,
                address,
                port,
                literal,
                ..
            } => self.run_translation(
                chain, rule, statement, *kind, *address, *port, *literal, class,
            ),
            Statement::Rewrite {
                field,
                address,
                port,
                detail,
            } => self.run_rewrite(
                chain, rule, statement, *field, *address, *port, detail, class,
            ),
            Statement::Unknown { detail } => {
                let location = self.location(chain, rule.handle);
                self.report_unknown(statement, &class, location, detail);
                self.continue_after_unknown(&class, flow);
                None
            }
        }
    }

    /// In the pre-image pass an unknown statement may also have done nothing
    /// to the traffic: it then continues with the next rule, where a later
    /// rewrite may still reach it. (The main pass already reported it.)
    fn continue_after_unknown(&self, class: &Class, flow: &mut Flow) {
        if self.mode == Mode::PreImage {
            flow.next.push(class.clone().uncertain());
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_translation(
        &mut self,
        chain: &'a ForeignChain,
        rule: &'a ForeignRule,
        statement: &'a Statement,
        kind: TranslationKind,
        address: Option<IpAddr>,
        port: Option<u16>,
        literal: bool,
        class: Class,
    ) -> Option<Class> {
        let location = self.location(chain, rule.handle);
        // The published service's own DNAT, to one of its container
        // addresses and its container port (the translation forward-check and
        // Apply verify live): the traffic leaves this base chain translated,
        // which is what the allow expects. In the pre-image pass it is not a
        // rewrite to follow: what it turns into the allowed traffic is the
        // publication traffic itself, which the main pass follows before it.
        // Only the occurrence the verifier proved, run from its own base
        // chain at its own priority, is that DNAT: another rule translating
        // to the same target (from another original destination, in another
        // chain, or at another priority) is not.
        // Docker's OUTPUT chain runs the same rule for this host's own
        // connections to a published port.
        let local_output = self.allow.excuses_publications && self.stage == Stage::Output;
        let verified = (self.stage == Stage::Prerouting || local_output)
            && kind == TranslationKind::Dnat
            && literal
            && chain.source == "nftables"
            && self.allow.verified_dnat.iter().any(|expected| {
                (expected.local_only || expected.host_address.is_some())
                    && expected.table_family == chain.family
                    && expected.table == chain.table
                    && expected.chain == chain.name
                    && rule.handle == Some(expected.handle)
                    && self.base.family == expected.table_family
                    && self.base.table == expected.table
                    && (local_output
                        || (self.base.name == expected.base_chain
                            && self.position.priority == Some(expected.priority)))
                    && address.is_some_and(|address| expected.targets.contains(&address))
                    && port == Some(expected.container_port)
            });
        // The derived accept's own entry, run from ManyFW's dstnat chain:
        // the translation it expects (its pre-image is its original tuple,
        // which the main pass follows before it).
        let own = self.stage == Stage::Prerouting
            && chain.source == OWN_SOURCE
            && self.allow.own_translation.is_some()
            && rule
                .handle
                .and_then(|handle| self.own_labels.get(&(chain.name.clone(), handle)))
                .map(String::as_str)
                == self.allow.own_translation;
        if verified || own {
            return None;
        }
        if self.allow.published_sweep {
            if matches!(kind, TranslationKind::Dnat | TranslationKind::Redirect) {
                let location = self.location(chain, rule.handle);
                let target = match (kind, address) {
                    (TranslationKind::Redirect, _) => "this host".to_owned(),
                    (_, Some(address)) if literal => address.to_string(),
                    _ => "an unobserved target".to_owned(),
                };
                let id = self.allow.rule_id;
                self.findings.push(ConflictDiagnostic {
                    notes: Vec::new(),
                    subject: ConflictSubject::Other,
                    code: "foreign_translation_published".into(),
                    detail: format!(
                        "allow rule {id} may conflict with {location}: it translates a connection to a published port to {target}, which is not a verified DNAT of Docker, so the rule would admit the forwarded connection to it; resolve the foreign rule in its owning tool before applying"
                    ),
                });
                self.taint.daddr = true;
                self.taint.ports = true;
            }
            return None;
        }
        if self.mode == Mode::PreImage {
            let mut output = class.clone();
            match kind {
                TranslationKind::Dnat | TranslationKind::Redirect => {
                    output.daddr = match (kind, address) {
                        (TranslationKind::Dnat, Some(address)) if literal => {
                            vec![ipnet::IpNet::from(address)]
                        }
                        _ => vec![any_network(self.allow.family)],
                    };
                    output.dtype = TYPE_ALL;
                    if let Some(port) = port.filter(|_| literal) {
                        output.ports = vec![(port, port)];
                    } else if port.is_some() || !literal {
                        output.ports = vec![(0, u16::MAX)];
                    }
                }
                TranslationKind::Snat => {
                    output.saddr = match address {
                        Some(address) if literal => vec![ipnet::IpNet::from(address)],
                        _ => vec![any_network(self.allow.family)],
                    };
                }
                // `masquerade` picks an address of the outgoing interface:
                // one of this host's, when they are known.
                TranslationKind::Masquerade => {
                    output.saddr = self
                        .host_sources
                        .cloned()
                        .unwrap_or_else(|| vec![any_network(self.allow.family)]);
                }
            }
            // NAT ends the base chain for the translated traffic.
            let destination = matches!(kind, TranslationKind::Dnat | TranslationKind::Redirect);
            self.position.step += 1;
            self.rewrites.push(RewriteEvent {
                id: std::ptr::from_ref(statement) as usize,
                position: self.position.clone(),
                input: class,
                output,
                fields: (!destination, destination, destination),
                location,
            });
            return None;
        }
        if let Some(opened) = self.allow.opened.as_deref() {
            if matches!(kind, TranslationKind::Dnat | TranslationKind::Redirect) {
                self.report_opened(opened, &location, kind, address, port, literal, &class);
                self.taint.daddr = true;
                self.taint.ports = true;
            }
            return None;
        }
        if self.allow.bypass {
            // An OUTPUT deny matches the destination the process addressed:
            // any destination translation before ManyFW's output chain
            // changes what it sees. A FORWARD deny is bypassed only by one
            // whose result may be local.
            let reported = match kind {
                TranslationKind::Redirect => true,
                TranslationKind::Dnat => {
                    self.allow.output_bypass || !literal || self.may_be_local(address)
                }
                TranslationKind::Snat | TranslationKind::Masquerade => false,
            };
            // After ManyFW's output chain a translation does not change what
            // the deny matched, but may reroute the packet (a source change
            // included: source-based routing). Before it, a source
            // translation changes the source a `host:local-address:` deny
            // matches.
            let source = matches!(kind, TranslationKind::Snat | TranslationKind::Masquerade);
            if self.allow.output_bypass && !self.before_managed {
                let daddr = match (kind, address) {
                    (TranslationKind::Dnat, Some(address)) if literal => {
                        vec![ipnet::IpNet::from(address)]
                    }
                    (TranslationKind::Snat | TranslationKind::Masquerade, _) => class.daddr.clone(),
                    _ => vec![any_network(self.allow.family)],
                };
                let ports = match (kind, port) {
                    (TranslationKind::Snat | TranslationKind::Masquerade, _) => class.ports.clone(),
                    (_, Some(port)) if literal => vec![(port, port)],
                    (_, None) if literal => class.ports.clone(),
                    _ => vec![(0, u16::MAX)],
                };
                if (reported || source) && self.may_become_denied(&daddr, &ports) {
                    self.report_reroute(&location, "an address translation");
                }
            } else if self.allow.output_bypass && source {
                self.report_source_bypass(&location, "a source address translation");
                self.report_reroute(&location, "a source address translation");
            } else if reported {
                let what = match (kind, address) {
                    (TranslationKind::Redirect, _) => "a redirect".to_owned(),
                    (_, Some(address)) if literal && self.allow.output_bypass => {
                        format!("a destination translation to {address}")
                    }
                    (_, Some(address)) if literal => {
                        format!("a destination translation to {address}, which may be local,")
                    }
                    _ => "a destination translation to an unobserved target".to_owned(),
                };
                self.report_bypass(&location, &what);
            }
            // NAT ends this base chain for the translated traffic, but every
            // later chain sees it with the translated field (a non-local
            // DNAT may still meet a later redirect): widen it for the
            // bypass loop's next round (#65 stage-2 re-audit, H-a).
            match kind {
                TranslationKind::Dnat | TranslationKind::Redirect => {
                    self.taint.daddr = true;
                    self.taint.ports = true;
                }
                TranslationKind::Snat | TranslationKind::Masquerade => self.taint.saddr = true,
            }
            return None;
        }
        let id = self.allow.rule_id;
        match kind {
            TranslationKind::Dnat | TranslationKind::Redirect => {
                if matches!(self.stage, Stage::Prerouting | Stage::Output) {
                    let target = match (address, port) {
                        (Some(address), Some(port)) => format!("{address} port {port}"),
                        (Some(address), None) => address.to_string(),
                        (None, Some(port)) => format!("port {port}"),
                        (None, None) => "an unobserved target".into(),
                    };
                    let definite = kind == TranslationKind::Dnat
                        && literal
                        && address.is_some()
                        && !class.uncertain;
                    self.finding(
                        definite,
                        format!(
                            "allow rule {id} {} {location}: it translates the allowed traffic to {target}, away from this allow's path; resolve the foreign rule in its owning tool before applying",
                            if definite { "conflicts with" } else { "may conflict with" }
                        ),
                    );
                } else {
                    self.report_rewrite(&location, "a destination translation");
                }
                None
            }
            TranslationKind::Snat | TranslationKind::Masquerade => {
                if self.before_managed && !self.allow.source_any {
                    self.report_rewrite(&location, "a source address translation");
                } else {
                    // The translated source stays inside an allow that does
                    // not restrict the source; later rules see an unknown one.
                    self.taint.saddr = true;
                }
                // Before POSTROUTING a source change on the OUTPUT path may
                // reroute the packet (source-based routing), possibly onto a
                // local route: fail closed, as for a source rewrite.
                if self.decision == Stage::Output && self.stage != Stage::Postrouting {
                    self.taint.oif = true;
                    self.finding(
                        false,
                        format!(
                            "allow rule {id} may conflict with {location}: a source address translation may reroute the allowed traffic, possibly onto a local route; resolve it in its owning tool before applying"
                        ),
                    );
                }
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_rewrite(
        &mut self,
        chain: &'a ForeignChain,
        rule: &'a ForeignRule,
        statement: &'a Statement,
        field: RewriteField,
        address: Option<IpAddr>,
        port: Option<u16>,
        detail: &str,
        class: Class,
    ) -> Option<Class> {
        let location = self.location(chain, rule.handle);
        let family = self.allow.family;
        if self.mode == Mode::PreImage {
            let mut output = class.clone();
            match field {
                RewriteField::SourceAddress => {
                    output.saddr = address.map_or_else(
                        || vec![any_network(family)],
                        |a| vec![ipnet::IpNet::from(a)],
                    );
                }
                RewriteField::DestinationAddress => {
                    output.daddr = address.map_or_else(
                        || vec![any_network(family)],
                        |a| vec![ipnet::IpNet::from(a)],
                    );
                    output.dtype = TYPE_ALL;
                }
                RewriteField::DestinationPort => {
                    output.ports = port.map_or_else(|| vec![(0, u16::MAX)], |p| vec![(p, p)]);
                }
                RewriteField::Other => {}
            }
            // Only a changed field can turn other traffic into the allowed
            // traffic; a changed mark or state leaves the fields as they are.
            if field == RewriteField::Other {
                return Some(class.uncertain());
            }
            let id = std::ptr::from_ref(statement) as usize;
            // Its own step: a later rewrite in the same rule follows it.
            self.position.step += 1;
            self.rewrites.push(RewriteEvent {
                id,
                position: self.position.clone(),
                input: class,
                output: output.clone(),
                fields: (
                    field == RewriteField::SourceAddress,
                    field == RewriteField::DestinationAddress,
                    field == RewriteField::DestinationPort,
                ),
                location,
            });
            let mut next = output.uncertain();
            next.converted |= self.relevant.contains(&id);
            return Some(next);
        }
        if self.allow.output_bypass {
            if self.before_managed {
                match field {
                    RewriteField::DestinationAddress | RewriteField::DestinationPort => {
                        self.report_bypass(&location, &format!("{detail}, a destination rewrite,"));
                    }
                    RewriteField::SourceAddress => {
                        self.report_source_bypass(
                            &location,
                            &format!("{detail}, a source rewrite,"),
                        );
                    }
                    RewriteField::Other => {}
                }
            }
            // The kernel reroutes a locally generated packet whose source,
            // destination, or mark changed (`ip_route_me_harder`); before
            // ManyFW's chain too (#65 stage-3 re-audit, item 7).
            let daddr = match (field, address) {
                (RewriteField::DestinationAddress, Some(address)) => {
                    vec![ipnet::IpNet::from(address)]
                }
                (RewriteField::DestinationAddress, None) => vec![any_network(family)],
                _ => class.daddr.clone(),
            };
            if route_changing(field)
                && (self.before_managed || self.may_become_denied(&daddr, &class.ports))
            {
                self.report_reroute(&location, &format!("{detail}, an address or mark change,"));
            }
        } else if field == RewriteField::DestinationAddress && self.may_be_local(address) {
            self.report_bypass(
                &location,
                &format!("{detail}, a destination rewrite that may make it local,"),
            );
        }
        let constrained = match field {
            RewriteField::SourceAddress => !self.allow.source_any,
            RewriteField::DestinationAddress => true,
            RewriteField::DestinationPort => true,
            RewriteField::Other => true,
        };
        // An OUTPUT allow's traffic is not local (the chain accepts what
        // leaves through lo before its rules). A source, destination, or
        // mark change on OUTPUT makes the kernel look the route up again,
        // and a policy rule may then select a local route for it (a
        // destination this host delivers to itself, or a mark-selected
        // `local` route as TPROXY uses): the packet would leave through lo,
        // then cross PREROUTING and INPUT, a path the allow does not decide.
        // No route evidence (policy rules, every table's local routes) is
        // observed to rule that out, so it fails closed (#65 stage-3 audits,
        // item 3). Before ManyFW's chain a constrained field is reported
        // below.
        if !self.allow.bypass
            && self.decision == Stage::Output
            && matches!(self.stage, Stage::Output | Stage::Unknown)
            && route_changing(field)
            && !(self.before_managed && constrained)
        {
            let id = self.allow.rule_id;
            self.finding(
                false,
                format!(
                    "allow rule {id} may conflict with {location}: {detail} may reroute the allowed traffic, possibly onto a local route (local delivery through lo, PREROUTING and INPUT, a path this allow does not decide); resolve it in its owning tool before applying"
                ),
            );
            return None;
        }
        // A deny's bypass analysis follows every rewrite instead of
        // reporting it: the rewritten field is widened for the rest of this
        // chain and, through the taint, for every chain of the loop's next
        // round, so a later translation of the rewritten traffic is still
        // found (#65 stage-2 re-audit, H-a).
        if self.before_managed && constrained && !self.allow.bypass {
            self.report_rewrite(&location, detail);
            return None;
        }
        let mut next = class.uncertain();
        if field == RewriteField::Other {
            next.marked = true;
            self.taint.mark = true;
        } else {
            next.unproved = true;
        }
        match field {
            RewriteField::SourceAddress => {
                self.taint.saddr = true;
                next.saddr = vec![any_network(family)];
            }
            RewriteField::DestinationAddress => {
                self.taint.daddr = true;
                next.daddr = vec![any_network(family)];
            }
            RewriteField::DestinationPort => {
                self.taint.ports = true;
                next.ports = vec![(0, u16::MAX)];
            }
            RewriteField::Other => {}
        }
        // On the OUTPUT path a source, destination, or mark change reroutes
        // the packet (source-based routing and policy routing included):
        // later chains may see another output interface.
        if self.decision == Stage::Output
            && matches!(
                field,
                RewriteField::SourceAddress
                    | RewriteField::DestinationAddress
                    | RewriteField::Other
            )
        {
            self.taint.oif = true;
            next.oif = NameSet::AllExcept(BTreeSet::new());
        }
        Some(next)
    }

    fn report_rewrite(&mut self, location: &str, detail: &str) {
        let id = self.allow.rule_id;
        self.finding(
            false,
            format!(
                "allow rule {id} may conflict with {location}: {detail} may change or divert the allowed traffic, and later rules are never compared against the original fields; resolve it in its owning tool before applying"
            ),
        );
    }
}

/// Whether a rewrite of `field` makes the kernel look a locally generated
/// packet's route up again (`ip_route_me_harder`: its source, destination,
/// mark, or TOS changed). `Other` is a positively identified non-address
/// field (a mark, a conntrack field, a TOS or DSCP target, ...), counted as
/// route-changing without telling them apart.
fn route_changing(field: RewriteField) -> bool {
    field != RewriteField::DestinationPort
}

fn stage_of(hook: Hook) -> Stage {
    match hook {
        Hook::Unknown => Stage::Unknown,
        Hook::Output => Stage::Output,
        Hook::Postrouting => Stage::Postrouting,
        Hook::Prerouting => Stage::Prerouting,
        Hook::Forward => Stage::Forward,
        Hook::Input => Stage::Input,
    }
}

/// The priority of ManyFW's own chain on the deciding hook: -300 for INPUT
/// and FORWARD, -180 for OUTPUT (ADR-0007 4.4).
fn managed_priority(decision: Stage) -> i32 {
    if decision == Stage::Output {
        super::MANAGED_OUTPUT_CHAIN_PRIORITY
    } else {
        MANAGED_INPUT_CHAIN_PRIORITY
    }
}

/// Whether a base chain runs before ManyFW's own chain decides the allow.
fn before_managed(stage: Stage, decision: Stage, priority: Option<i32>) -> bool {
    if stage == decision {
        priority.is_none_or(|value| value <= managed_priority(decision))
    } else {
        // Later hooks on a path are listed after the deciding hook.
        !matches!(stage, Stage::Postrouting if matches!(decision, Stage::Forward | Stage::Output))
    }
}

/// The hooks a packet of the allowed traffic crosses, in order. Traffic from
/// another host crosses PREROUTING then INPUT; locally generated traffic first
/// crosses OUTPUT and POSTROUTING, then is looped back through PREROUTING and
/// INPUT. Forwarded traffic crosses PREROUTING, FORWARD, and POSTROUTING.
/// Locally generated traffic an OUTPUT rule decides is not local (local
/// destinations leave through lo, accepted before the rules), so it crosses
/// OUTPUT then POSTROUTING only.
/// Chains on a hook this model does not place are put first on every path.
fn paths_for(path: PacketPath) -> Vec<Vec<Stage>> {
    match path {
        PacketPath::Input => vec![
            vec![Stage::Unknown, Stage::Prerouting, Stage::Input],
            vec![
                Stage::Unknown,
                Stage::Output,
                Stage::Postrouting,
                Stage::Prerouting,
                Stage::Input,
            ],
        ],
        PacketPath::Forward => vec![vec![
            Stage::Unknown,
            Stage::Prerouting,
            Stage::Forward,
            Stage::Postrouting,
        ]],
        PacketPath::Output => vec![vec![Stage::Unknown, Stage::Output, Stage::Postrouting]],
    }
}

/// The hook whose base chains decide an operation on `path`.
fn decision_stage(path: PacketPath) -> Stage {
    match path {
        PacketPath::Input => Stage::Input,
        PacketPath::Forward => Stage::Forward,
        PacketPath::Output => Stage::Output,
    }
}

/// `networks` of `family` but for loopback.
fn not_loopback(family: AddressFamily, networks: &[ipnet::IpNet]) -> Vec<ipnet::IpNet> {
    let loopback: ipnet::IpNet = match family {
        AddressFamily::Ipv4 => "127.0.0.0/8".parse().expect("valid network"),
        AddressFamily::Ipv6 => "::1/128".parse().expect("valid network"),
    };
    subtract_networks(networks, &[loopback])
}

/// Path-sensitive analysis of one planned allow. `excused` are the Docker
/// translations of published ports an INPUT allow leaves to FORWARD.
fn analyze_allow(
    operation: &PlanOperation,
    path: PacketPath,
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
    excused: Vec<VerifiedDnat>,
) -> Vec<ConflictDiagnostic> {
    let Some(mut allow) = Allow::from_operation(operation) else {
        return Vec::new();
    };
    // A publication that names no host address is translated only for a
    // local destination (Docker's DNAT matches the local address type), and
    // Apply refuses any other destination translation for its port and
    // protocol: when this host's addresses are known, the original
    // destination is one of them.
    // The verified occurrences of this publication's DNAT in this listing.
    if let (
        Some((targets, container_port)),
        PlanOperation::EnsureRule {
            protocol,
            host_port: Some(host_port),
            host_address,
            ..
        },
    ) = (allow.expected_dnat.as_ref(), operation)
    {
        let planned_address = (**host_address).filter(|address| !address.is_unspecified());
        allow.verified_dnat = ruleset
            .verified_dnat
            .iter()
            .filter(|expected| {
                expected.family == allow.family
                    && expected.protocol == *protocol
                    && expected.host_port == *host_port
                    && expected.container_port == *container_port
                    && expected.host_address == planned_address
                    && !expected.targets.is_empty()
                    && expected
                        .targets
                        .iter()
                        .all(|target| targets.contains(target))
            })
            .cloned()
            .collect();
    }
    // Only when every located DNAT proves it translates local destinations
    // only (otherwise the original destination may be any address).
    if allow.expected_dnat.is_some()
        && !allow.destination_known
        && !allow.verified_dnat.is_empty()
        && allow
            .verified_dnat
            .iter()
            .all(|expected| expected.local_only)
    {
        if let Some(Ok(local)) = ruleset
            .local_sources
            .as_ref()
            .map(|sources| sources.of(allow.family))
        {
            if !local.is_empty() {
                allow.initial.daddr = normalize_networks(local);
            }
        }
    }
    // An INPUT allow that names no destination (`host:self`) has no
    // destination match of its own: it accepts what reaches INPUT, that is,
    // what the local routing decision delivered to this host (local,
    // broadcast and multicast results; the emitted rule matches `fib daddr
    // type local` for TCP). When the host's deliverable destinations are
    // observed completely for this family (the host's addresses, local,
    // broadcast, anycast and AnyIP routes, multicast, the limited broadcast
    // and 0.0.0.0), the allow's traffic is addressed to one of them, so a
    // foreign rule that requires a destination address outside that set
    // (Docker's per-container `ip daddr <container>` raw drop) is disjoint
    // from it instead of "not modelled". It never applies to a NAT derived
    // accept (`own_translation`): its `initial` tuple is the PRE-translation
    // destination, which foreign prerouting rules before ManyFW's dstnat see
    // whatever the host delivers locally (a raw drop or a notrack on a
    // non-local address, an unanalysable statement), and a published
    // service's allow keeps its own proof (`expected_dnat`).
    // Residual: an address of such a rule that is added to this host later
    // would make the drop apply to host traffic; that only ever drops
    // (availability), and Apply analyses the live state again.
    if allow.expected_dnat.is_none()
        && allow.own_translation.is_none()
        && !allow.destination_known
        && path == PacketPath::Input
    {
        if let Some(delivery) = ruleset.local_delivery.as_ref() {
            allow.delivery_unknown = delivery.of(allow.family).is_err();
            if let Ok(mut reachable) = delivery.of(allow.family) {
                if !reachable.is_empty() {
                    reachable.extend(delivery.unresolved(allow.family));
                    allow.initial.daddr = normalize_networks(reachable);
                }
            }
        }
    }
    // A `host:published` allow never matches a loopback destination (its
    // emitted rules exclude them). An allow of named input interfaces other
    // than `lo` is reached by one only with `route_localnet`, and no rule
    // that diverts or drops it can then widen what the allow admits (it
    // admits only what reaches INPUT). So a loopback-only publication counts
    // against neither.
    let published = matches!(
        operation,
        PlanOperation::EnsureRule { destination, .. } if crate::is_host_published(destination)
    );
    if path == PacketPath::Input
        && !allow.destination_known
        && allow.own_translation.is_none()
        && (published
            || matches!(&allow.initial.iif, NameSet::Only(names) if !names.contains("lo")))
    {
        allow.initial.daddr = not_loopback(allow.family, &allow.initial.daddr);
    }
    if !excused.is_empty() {
        allow.verified_dnat = excused;
        allow.excuses_publications = true;
    }
    walk_allow(&allow, path, ruleset, own_labels)
}

/// The paths of one prepared allow through the foreign ruleset.
fn walk_allow(
    allow: &Allow,
    path: PacketPath,
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
) -> Vec<ConflictDiagnostic> {
    let decision = decision_stage(path);
    let mut findings = Vec::new();
    // A listing that cannot be read as a whole gives no path to follow.
    if !ruleset.unanalysable.is_empty() {
        for reason in &ruleset.unanalysable {
            findings.push(ConflictDiagnostic {
                notes: Vec::new(),
                subject: ConflictSubject::Other,
                code: "foreign_drop_possible_conflict".into(),
                detail: format!(
                    "allow rule {} may conflict with foreign firewall state: {reason}; resolve it in its owning tool before applying",
                    allow.rule_id
                ),
            });
        }
        return findings;
    }
    let chains = ruleset
        .chains
        .iter()
        .map(|chain| (chain.key(), chain))
        .collect::<BTreeMap<_, _>>();
    for stages in paths_for(path) {
        let local_origin = stages.contains(&Stage::Output);
        // A derived accept matches only connections ManyFW's dstnat chain
        // translated on PREROUTING: locally generated traffic never takes
        // that chain (NAT of locally generated traffic is out of scope).
        if local_origin && allow.own_translation.is_some() {
            continue;
        }
        // Locally generated traffic, looped back on `lo`, never matches an
        // allow limited to other links.
        if local_origin
            && decision == Stage::Input
            && allow.excludes_local_origin(ruleset.local_delivery.as_ref())
        {
            continue;
        }
        let path_findings = findings.len();
        // This host's local sources, which bound locally generated traffic
        // and what a `masquerade` can pick.
        let observed = match (&ruleset.local_sources, local_origin) {
            (Some(sources), true) if LOCAL_ORIGIN_SOURCES_ONLY_LOCAL => {
                Some(sources.of(allow.family))
            }
            _ => None,
        };
        let host_sources = match &observed {
            Some(Ok(addresses)) => {
                let mut held = addresses.clone();
                held.push(match allow.family {
                    AddressFamily::Ipv4 => "127.0.0.0/8".parse().expect("valid network"),
                    AddressFamily::Ipv6 => "::1/128".parse().expect("valid network"),
                });
                Some(normalize_networks(
                    held.into_iter()
                        .filter(|network| network_family(network) == allow.family)
                        .collect(),
                ))
            }
            _ => None,
        };
        // An OUTPUT allow that names no source (`host:self`) is emitted
        // without a source predicate: it accepts any source a local process
        // or the kernel may use (`::` during DAD, a raw socket's choice),
        // not only this host's addresses, so it is analysed for every source
        // (#65 stage-3 audit, item 9; owner decision).
        let unrestricted_sources = decision == Stage::Output && allow.source_any;
        let preimage_sources = if unrestricted_sources {
            vec![any_network(allow.family)]
        } else {
            host_sources
                .clone()
                .unwrap_or_else(|| vec![any_network(allow.family)])
        };
        let mut ordered = ruleset
            .chains
            .iter()
            .filter(|chain| chain.families().contains(&allow.family))
            .filter_map(|chain| {
                let base = chain.base.as_ref()?;
                let stage = stage_of(base.hook);
                let rank = stages.iter().position(|candidate| *candidate == stage)?;
                Some((rank, stage, base.priority, chain))
            })
            .collect::<Vec<_>>();
        ordered.sort_by(|left, right| {
            (left.0, left.2.unwrap_or(i32::MIN), left.3.key()).cmp(&(
                right.0,
                right.2.unwrap_or(i32::MIN),
                right.3.key(),
            ))
        });
        let unknown_sources = matches!(&observed, Some(Err(_))) && !unrestricted_sources;
        let exec = |mode: Mode,
                    index: usize,
                    steps: usize,
                    taint: Taint,
                    relevant: &BTreeSet<usize>,
                    sources: Option<&Vec<ipnet::IpNet>>| {
            let (rank, stage, priority, chain) = ordered[index];
            let mut exec = Exec {
                ruleset,
                chains: &chains,
                allow,
                mode,
                stage,
                decision,
                // A chain at ManyFW's priority, or of unknown priority or
                // hook, may run before or after it; for an allow "before" is
                // the stricter order (every rewrite it reaches is a finding
                // there, a widening after it), so it is evaluated that way.
                // A deny evaluates both (see `analyze_deny_bypass`).
                before_managed: before_managed(stage, decision, priority),
                base: chain,
                position: Position {
                    rank,
                    priority,
                    base: chain.key(),
                    step: 0,
                },
                steps,
                exhausted: false,
                taint,
                findings: Vec::new(),
                drops: Vec::new(),
                rewrites: Vec::new(),
                relevant,
                host_sources: host_sources.as_ref(),
                own_labels,
            };
            let start = match mode {
                Mode::Main => {
                    // A FORWARD allow to a published service: chains before
                    // the publication's DNAT see the publication tuple,
                    // chains after it the translated one, and a chain whose
                    // order relative to it is unknown (the same priority, an
                    // unknown priority or hook) sees both.
                    // The translation's place is the verified DNAT's base
                    // chain priority, never an assumed one; without a
                    // verified DNAT every PREROUTING chain sees both.
                    let mut verified_priorities = allow
                        .verified_dnat
                        .iter()
                        .map(|expected| expected.priority)
                        .collect::<BTreeSet<_>>();
                    // A derived accept's translation is ManyFW's own dstnat
                    // chain, at its fixed priority.
                    if allow.own_translation.is_some() {
                        verified_priorities.insert(super::MANAGED_DSTNAT_CHAIN_PRIORITY);
                    }
                    let is_verified_base = allow.verified_dnat.iter().any(|expected| {
                        chain.source == "nftables"
                            && chain.family == expected.table_family
                            && chain.table == expected.table
                            && chain.name == expected.base_chain
                            && priority == Some(expected.priority)
                    }) || (allow.own_translation.is_some()
                        && chain.source == OWN_SOURCE
                        && chain.name == OWN_DSTNAT);
                    let phases = match &allow.translated {
                        None => vec![allow.initial.clone()],
                        Some(translated) => match (stage, priority) {
                            (Stage::Forward | Stage::Postrouting | Stage::Input, _) => {
                                vec![translated.clone()]
                            }
                            (Stage::Prerouting, _) if is_verified_base => {
                                vec![allow.initial.clone()]
                            }
                            (Stage::Prerouting, Some(value))
                                if verified_priorities
                                    .first()
                                    .is_some_and(|first| value < *first) =>
                            {
                                vec![allow.initial.clone()]
                            }
                            (Stage::Prerouting, Some(value))
                                if verified_priorities.last().is_some_and(|last| value > *last) =>
                            {
                                vec![translated.clone()]
                            }
                            _ => vec![allow.initial.clone(), translated.clone()],
                        },
                    };
                    phases
                        .into_iter()
                        .map(|mut class| {
                            if let Some(sources) = sources {
                                class.saddr = sources.clone();
                            }
                            class.uncertain |= stage == Stage::Unknown;
                            // Without this host's sources every allowed one
                            // is taken for locally generated.
                            class.unproved |= stage == Stage::Unknown || unknown_sources;
                            class.marked |= exec.taint.mark;
                            class.unproved |= exec.taint.saddr
                                || exec.taint.daddr
                                || exec.taint.ports
                                || exec.taint.oif;
                            if exec.taint.saddr {
                                class.saddr = vec![any_network(allow.family)];
                                class.uncertain = true;
                            }
                            if exec.taint.daddr {
                                class.daddr = vec![any_network(allow.family)];
                                class.uncertain = true;
                            }
                            if exec.taint.ports {
                                class.ports = vec![(0, u16::MAX)];
                                class.uncertain = true;
                            }
                            if exec.taint.oif {
                                class.oif = NameSet::AllExcept(BTreeSet::new());
                                class.uncertain = true;
                            }
                            class
                        })
                        .collect::<Vec<_>>()
                }
                Mode::PreImage => {
                    let mut class = allow.initial.clone();
                    class.saddr = preimage_sources.clone();
                    class.daddr = vec![any_network(allow.family)];
                    class.ports = vec![(0, u16::MAX)];
                    class.dtype = TYPE_ALL;
                    class.uncertain |= stage == Stage::Unknown;
                    vec![class]
                }
            };
            let fallthrough = exec.run_chain(chain, start, 0);
            if chain.base.as_ref().is_some_and(|base| base.policy_drop) {
                for class in &fallthrough {
                    let location = exec.policy_location();
                    exec.report_drop(0, class, location);
                }
            }
            Outcome {
                steps: exec.steps,
                exhausted: exec.exhausted,
                taint: exec.taint,
                findings: exec.findings,
                drops: exec.drops,
                rewrites: exec.rewrites,
            }
        };
        // Traffic a rewrite before ManyFW's chain could turn into the allowed
        // traffic. First every field rewrite pre-image traffic reaches is
        // recorded; a rewrite is relevant when its result overlaps the
        // allowed traffic, or the input of a relevant rewrite it may precede
        // (a chain of rewrites). The pass is then repeated so traffic a
        // relevant rewrite converted makes any later drop a finding, and a
        // drop that may reach the input of a relevant rewrite before it is
        // one too.
        let count = ordered.len();
        let before = (0..count)
            .filter(|&index| {
                let (_, stage, priority, _) = ordered[index];
                before_managed(stage, decision, priority)
            })
            .collect::<Vec<_>>();
        let none = BTreeSet::new();
        let mut exhausted = false;
        let mut steps = 0;
        let mut first = Vec::new();
        for &index in &before {
            let done = exec(Mode::PreImage, index, steps, Taint::default(), &none, None);
            steps = done.steps;
            exhausted |= done.exhausted;
            first.extend(done.rewrites);
        }
        let relevant_events = relevant_rewrites(allow, &first);
        // The sources of the main pass. On the local path with this host's
        // sources known, the allowed traffic is generated locally only from
        // those among them, unless a source rewrite there (snat, masquerade,
        // a field set, or an unknown statement) can produce an allowed
        // source this host does not hold: then every allowed source.
        let held_sources = host_sources.as_ref().filter(|_| !unrestricted_sources);
        let main_sources = held_sources.and_then(|held| {
            let produces_allowed_source = first.iter().any(|event| {
                event.fields.0
                    && !subtract_networks(
                        &intersect_networks(&event.output.saddr, &allow.initial.saddr),
                        held,
                    )
                    .is_empty()
            });
            (!produces_allowed_source).then(|| intersect_networks(&allow.initial.saddr, held))
        });
        let run_main = !main_sources.as_ref().is_some_and(Vec::is_empty);
        if run_main {
            // The allowed traffic itself. A rewrite after ManyFW's chain widens
            // the rewritten field for every chain that may run after it: a later
            // hook, a higher priority, or the same priority (unordered); a chain
            // of unknown priority or hook receives every chain's widening. The
            // widening only grows, so this reaches a fixpoint.
            let may_follow = |from: usize, to: usize| {
                let (rank_from, stage_from, priority_from, chain_from) = ordered[from];
                let (rank_to, stage_to, priority_to, chain_to) = ordered[to];
                if chain_from.key() == chain_to.key() {
                    return false;
                }
                if priority_to.is_none() || stage_to == Stage::Unknown {
                    return true;
                }
                if priority_from.is_none() || stage_from == Stage::Unknown {
                    return true;
                }
                rank_from < rank_to || (rank_from == rank_to && priority_from <= priority_to)
            };
            let mut produced = vec![Taint::default(); count];
            let mut main_findings = Vec::new();
            // The widening fixpoint repeats the pass; its total work is bounded
            // too, and running out is a possible conflict.
            let mut total_steps = 0;
            for _ in 0..=(3 * count + 1) {
                let mut steps = 0;
                let mut changed = false;
                let mut round = Vec::new();
                for index in 0..count {
                    let mut taint = Taint::default();
                    for (from, produced) in produced.iter().enumerate() {
                        if may_follow(from, index) {
                            taint.saddr |= produced.saddr;
                            taint.daddr |= produced.daddr;
                            taint.ports |= produced.ports;
                            taint.oif |= produced.oif;
                            taint.mark |= produced.mark;
                        }
                    }
                    let done = exec(
                        Mode::Main,
                        index,
                        steps,
                        taint,
                        &none,
                        main_sources.as_ref(),
                    );
                    steps = done.steps;
                    exhausted |= done.exhausted;
                    let grown = Taint {
                        saddr: produced[index].saddr || done.taint.saddr,
                        daddr: produced[index].daddr || done.taint.daddr,
                        ports: produced[index].ports || done.taint.ports,
                        oif: produced[index].oif || done.taint.oif,
                        mark: produced[index].mark || done.taint.mark,
                    };
                    changed |= grown.saddr != produced[index].saddr
                        || grown.daddr != produced[index].daddr
                        || grown.ports != produced[index].ports
                        || grown.oif != produced[index].oif
                        || grown.mark != produced[index].mark;
                    produced[index] = grown;
                    round.extend(done.findings);
                }
                main_findings = round;
                total_steps += steps;
                if total_steps > MAX_MAIN_STEPS {
                    exhausted = true;
                    break;
                }
                if !changed {
                    break;
                }
            }
            findings.extend(main_findings);
        }
        let relevant = first
            .iter()
            .zip(&relevant_events)
            .filter(|(_, relevant)| **relevant)
            .map(|(event, _)| event.id)
            .collect::<BTreeSet<_>>();
        let mut drops = Vec::new();
        let mut rewrites = Vec::new();
        if !relevant.is_empty() {
            for &index in &before {
                let done = exec(
                    Mode::PreImage,
                    index,
                    steps,
                    Taint::default(),
                    &relevant,
                    None,
                );
                steps = done.steps;
                exhausted |= done.exhausted;
                findings.extend(done.findings);
                drops.extend(done.drops);
                rewrites.extend(done.rewrites);
            }
        }
        // Relevance is decided per reached rewrite, not per statement: the
        // same statement reached on another hook may not lead to the allow.
        let relevant_now = relevant_rewrites(allow, &rewrites);
        let rewrites = rewrites
            .into_iter()
            .zip(relevant_now)
            .filter_map(|(event, relevant)| relevant.then_some(event))
            .collect::<Vec<_>>();
        for rewrite in &rewrites {
            for drop in &drops {
                if drop.position.may_precede(&rewrite.position)
                    && drop.class.intersects(&rewrite.input)
                    // An unknown statement is recorded as both; it is not
                    // paired with itself.
                    && !(drop.id == rewrite.id
                        && drop.position.base == rewrite.position.base
                        && drop.position.step == rewrite.position.step)
                {
                    findings.push(ConflictDiagnostic {
                        notes: Vec::new(),
                        subject: ConflictSubject::Other,
                        code: "foreign_drop_possible_conflict".into(),
                        detail: format!(
                            "allow rule {} may conflict with {}: it may drop traffic that {} rewrites into the allowed traffic; resolve it in its owning tool before applying",
                            allow.rule_id, drop.location, rewrite.location
                        ),
                    });
                }
            }
        }
        if exhausted {
            findings.push(ConflictDiagnostic {
                notes: Vec::new(),
                subject: ConflictSubject::Other,
                code: "foreign_drop_possible_conflict".into(),
                detail: format!(
                    "allow rule {} may conflict with foreign rules: the path analysis exceeded its bound of {MAX_STEPS} evaluations; resolve the foreign rules in their owning tools before applying",
                    allow.rule_id
                ),
            });
        }
        // Say why the local-origin path kept every allowed source when this
        // host's local sources were observed but are unknown for the family.
        if let Some(Err(reason)) = &observed {
            let family = match allow.family {
                AddressFamily::Ipv4 => "IPv4",
                AddressFamily::Ipv6 => "IPv6",
            };
            for finding in &mut findings[path_findings..] {
                finding.notes.push(local_sources_note(family, reason));
            }
        }
    }
    findings
}

/// Blocking findings for every planned allow.
/// The note a finding of the local-origin path carries when the family's
/// local sources are unknown (`family` is `IPv4` or `IPv6`, `reason` the
/// family's reasons, as in its `LocalSourceAdvisory`). The packet suite
/// rebuilds it (`LOCAL_SOURCES_NOTE` in
/// tests/integration/kvm/guest/issue24-linux-packet-guest.py); a backend test
/// pins both.
pub(crate) fn local_sources_note(family: &str, reason: &str) -> String {
    format!(
        "locally generated traffic was analysed for every allowed source: this host's {family} local sources are unknown: {reason}"
    )
}

/// Findings for every schema v2 FORWARD deny to `cidr:`/`zone:`
/// destinations (#65 stage-2 Opus audit, H1): a foreign destination
/// translation before FORWARD whose result may be local (a `redirect`, a
/// `dnat` to one of this host's addresses or local routes, an unobserved
/// target, an unknown statement) delivers the denied traffic to a local
/// socket, past the deny. Each one the deny's traffic may reach, by the same
/// path model as an allow's, is blocking; one the traffic provably cannot
/// reach (another port, interface, or destination) is not. A FORWARD deny
/// sees forwarded traffic only, which crosses PREROUTING (and hooks this
/// model does not place) before FORWARD; OUTPUT carries locally generated
/// traffic, which never reaches FORWARD.
pub(super) fn analyze_deny_bypasses(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Vec<ConflictDiagnostic> {
    // ManyFW's own translations are on the deny's path too: a plan whose
    // own redirect (or dnat to a local target) bypasses its own FORWARD
    // deny is refused like a foreign one (#65 stage 4).
    let (ruleset, own_labels) = with_own_translations(ruleset, operations);
    let ruleset = &ruleset;
    let own_labels = &own_labels;
    let mut findings: Vec<ConflictDiagnostic> = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    action: Action::Deny | Action::Reject,
                    path: PacketPath::Forward,
                    destination: crate::Selector::Cidr(_) | crate::Selector::Zone(_),
                    ..
                } | PlanOperation::EnsureRule {
                    action: Action::Deny | Action::Reject,
                    path: PacketPath::Output,
                    ..
                }
            )
        })
        .flat_map(|operation| analyze_deny_bypass(operation, ruleset, own_labels))
        .collect();
    for finding in &mut findings {
        own_wording(finding);
    }
    findings
}

/// One deny's bypass analysis. A FORWARD deny walks PREROUTING (and
/// unplaced hooks); an OUTPUT deny (#65 stage 3) walks the OUTPUT chains
/// that may run before ManyFW's at -180 (and unplaced hooks), where any
/// destination translation or rewrite, unknown statement, or unresolvable
/// transfer changes the destination the process addressed before the deny
/// decides it. Chains after ManyFW's output chain do not change what it
/// matched (ADR-0007 4.4: it sees the destination the process addressed).
fn analyze_deny_bypass(
    operation: &PlanOperation,
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
) -> Vec<ConflictDiagnostic> {
    let Some(mut deny) = Allow::from_operation(operation) else {
        return Vec::new();
    };
    let output = matches!(
        operation,
        PlanOperation::EnsureRule {
            path: PacketPath::Output,
            ..
        }
    );
    deny.bypass = true;
    deny.output_bypass = output;
    // The owner-confirmed conntrack scope restricts what an *allow* is
    // analysed for; a deny decides packets in every state (ManyFW's chains
    // accept only established and related packets before their rules), so
    // its walks start from all five (#65 stage-3 audit, item 4).
    deny.initial.ct = ALL_CONNTRACK_STATES;
    // A deny naming output interfaces is walked from every output
    // interface: before a reroute the traffic may leave through another one
    // (#65 stage-3 re-audit, item 7).
    deny.names_output_interfaces =
        output && deny.initial.oif != NameSet::AllExcept(BTreeSet::new());
    if deny.names_output_interfaces {
        deny.initial.oif = NameSet::AllExcept(BTreeSet::new());
    }
    let deny = deny;
    let place = if output {
        "before ManyFW's OUTPUT chain"
    } else {
        "before FORWARD"
    };
    if !ruleset.unanalysable.is_empty() {
        return ruleset
            .unanalysable
            .iter()
            .map(|reason| ConflictDiagnostic {
                notes: Vec::new(),
                subject: ConflictSubject::Other,
                code: "foreign_translation_bypass".into(),
                detail: if output {
                    format!(
                        "deny rule {} may be bypassed: the foreign firewall state cannot be analysed ({reason}), so a change of the addressed destination {place} cannot be ruled out; resolve it in its owning tool before applying",
                        deny.rule_id
                    )
                } else {
                    format!(
                        "deny rule {} may be bypassed: the foreign firewall state cannot be analysed ({reason}), so a translation to a local socket {place} cannot be ruled out; resolve it in its owning tool before applying",
                        deny.rule_id
                    )
                },
            })
            .collect();
    }
    // A flat projection carries the foreign drops and rejects but none of
    // the statements (translations, rewrites) that could carry the denied
    // traffic past the deny: it is no evidence of their absence (#65
    // stage-3 re-audit, item 5).
    if !ruleset.statements_observed {
        return vec![ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_bypass".into(),
            detail: format!(
                "deny rule {} may be bypassed: the foreign rules were observed without their statements (a flat projection), so a {} {place} cannot be ruled out; discover with the structured ruleset before planning",
                deny.rule_id,
                if output {
                    "change of the addressed destination or source"
                } else {
                    "translation to a local socket"
                }
            ),
        }];
    }
    let (mut findings, exhausted) = walk_before_decision(&deny, ruleset, own_labels);
    if exhausted {
        findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_bypass".into(),
            detail: format!(
                "deny rule {} may be bypassed: the path analysis exceeded its bound of {MAX_STEPS} evaluations {place}; resolve the foreign rules in their owning tools before applying",
                deny.rule_id
            ),
        });
    }
    findings.sort_by(|left, right| left.detail.cmp(&right.detail));
    findings.dedup();
    findings
}

/// Walks the foreign chains that may run before ManyFW's chain decides
/// `deny` (PREROUTING, or OUTPUT for an OUTPUT deny, and unplaced hooks):
/// the findings, and whether the bound of evaluations was reached.
fn walk_before_decision(
    deny: &Allow,
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
) -> (Vec<ConflictDiagnostic>, bool) {
    let output = deny.output_bypass;
    let decision = if output {
        Stage::Output
    } else {
        Stage::Forward
    };
    let names_interfaces = deny.names_output_interfaces;
    let chains = ruleset
        .chains
        .iter()
        .map(|chain| (chain.key(), chain))
        .collect::<BTreeMap<_, _>>();
    let stages = if output {
        [Stage::Unknown, Stage::Output]
    } else {
        [Stage::Unknown, Stage::Prerouting]
    };
    let mut ordered = ruleset
        .chains
        .iter()
        .filter(|chain| chain.families().contains(&deny.family))
        .filter_map(|chain| {
            let base = chain.base.as_ref()?;
            let stage = stage_of(base.hook);
            let rank = stages.iter().position(|candidate| *candidate == stage)?;
            // An OUTPUT chain after ManyFW's (a higher priority) runs once
            // the deny has decided: it matters only to a deny that names
            // output interfaces, which a reroute there may bypass.
            (!output || names_interfaces || before_managed(stage, decision, base.priority))
                .then_some((rank, stage, base.priority, chain))
        })
        .collect::<Vec<_>>();
    ordered.sort_by(|left, right| {
        (left.0, left.2.unwrap_or(i32::MIN), left.3.key()).cmp(&(
            right.0,
            right.2.unwrap_or(i32::MIN),
            right.3.key(),
        ))
    });
    let none = BTreeSet::new();
    let mut findings = Vec::new();
    let mut exhausted = false;
    // A rewrite in any chain widens its field for every chain (an
    // over-approximation of their order); repeated until it no longer grows.
    let mut taint = Taint::default();
    let mut steps = 0;
    for _ in 0..=(3 * ordered.len() + 1) {
        let mut round = Vec::new();
        let mut produced = taint;
        // An OUTPUT chain whose order relative to ManyFW's is unspecified
        // (priority -180, an unknown priority or hook) is evaluated in both
        // orders: before it (a destination or source change bypasses the
        // deny), and after it (a reroute may move traffic the chain decided
        // on another interface onto a denied one). An earlier mark is never
        // proof of the final output interface (#65 stage-3 audit, item 2).
        let runs = ordered.iter().flat_map(|&(rank, stage, priority, chain)| {
            let orders: &[bool] = if !output {
                &[true]
            } else {
                match (stage, priority) {
                    (Stage::Output, Some(value)) if value < managed_priority(decision) => &[true],
                    (Stage::Output, Some(value)) if value > managed_priority(decision) => &[false],
                    _ if names_interfaces => &[true, false],
                    _ => &[true],
                }
            };
            orders
                .iter()
                .map(move |&early| (rank, stage, priority, chain, early))
        });
        for (rank, stage, priority, chain, early) in runs.collect::<Vec<_>>() {
            let mut exec = Exec {
                ruleset,
                chains: &chains,
                allow: deny,
                mode: Mode::Main,
                stage,
                decision,
                before_managed: early,
                base: chain,
                position: Position {
                    rank,
                    priority,
                    base: chain.key(),
                    step: 0,
                },
                steps,
                exhausted: false,
                taint,
                findings: Vec::new(),
                drops: Vec::new(),
                rewrites: Vec::new(),
                relevant: &none,
                host_sources: None,
                own_labels,
            };
            let mut class = deny.initial.clone();
            class.uncertain |= stage == Stage::Unknown;
            if taint.saddr {
                class.saddr = vec![any_network(deny.family)];
                class.uncertain = true;
            }
            if taint.daddr {
                class.daddr = vec![any_network(deny.family)];
                class.uncertain = true;
            }
            if taint.ports {
                class.ports = vec![(0, u16::MAX)];
                class.uncertain = true;
            }
            if taint.oif {
                class.oif = NameSet::AllExcept(BTreeSet::new());
                class.uncertain = true;
            }
            // After ManyFW's chain, the traffic a reroute could move onto a
            // denied interface is any connection of the deny's protocol and
            // source: it may have left through any interface (lo included,
            // to a local destination, which the chain accepts before its
            // rules), to any destination and port, which a translation there
            // may then change into the denied ones (#65 stage-3 re-audit,
            // item 4: a local-type-guarded DNAT).
            if !early {
                class.oif = NameSet::AllExcept(BTreeSet::new());
                class.daddr = vec![any_network(deny.family)];
                class.ports = vec![(0, u16::MAX)];
                class.dtype = TYPE_ALL;
                class.uncertain = true;
            }
            exec.run_chain(chain, vec![class], 0);
            steps = exec.steps;
            exhausted |= exec.exhausted;
            produced.saddr |= exec.taint.saddr;
            produced.daddr |= exec.taint.daddr;
            produced.ports |= exec.taint.ports;
            produced.oif |= exec.taint.oif;
            round.extend(exec.findings);
        }
        findings = round;
        let grown = produced.saddr != taint.saddr
            || produced.daddr != taint.daddr
            || produced.ports != taint.ports
            || produced.oif != taint.oif;
        taint = produced;
        if !grown || exhausted {
            break;
        }
    }
    (findings, exhausted)
}

/// The finding code of [`input_allow_rewrites`]' walk; never a refusal.
const OPENED_BY_REWRITE: &str = "input_rewrite_into_allow";

/// The start of each warning of [`input_allow_rewrites`].
const REDIRECTED_TRAFFIC: &str = "redirected traffic reaches an allowed port";

/// Warnings for the foreign redirects and DNATs that hand an INPUT allow
/// connections addressed to a port (or, for an allow naming one, an address)
/// it does not open. ManyFW's INPUT chain judges the rewritten connection, so
/// the traffic reaches only what the policy allows, from the allow's sources,
/// but by a port its deny default would otherwise close. A warning, never a
/// refusal; unread rules keep their own handling.
pub(super) fn input_allow_rewrites(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Vec<String> {
    if !ruleset.statements_observed {
        return Vec::new();
    }
    let own_labels = OwnLabels::new();
    let mut warnings = operations
        .iter()
        .filter(|operation| {
            matches!(
                operation,
                PlanOperation::EnsureRule {
                    action: Action::Allow,
                    path: PacketPath::Input,
                    ..
                }
            )
        })
        .filter_map(Allow::from_operation)
        .filter(Allow::has_ports)
        .flat_map(|mut allow| {
            // Any connection of the allow's sources, protocol, and input
            // interfaces, whatever it was addressed to; NAT sees new ones.
            allow.opened = Some(Box::new(allow.initial.clone()));
            allow.bypass = true;
            allow.initial.daddr = vec![any_network(allow.family)];
            allow.initial.ports = vec![(0, u16::MAX)];
            allow.initial.dtype = TYPE_ALL;
            allow.initial.ct = ct_bit(ConntrackState::New);
            let (findings, exhausted) = walk_before_decision(&allow, ruleset, &own_labels);
            let mut found = findings
                .into_iter()
                .filter(|finding| finding.code == OPENED_BY_REWRITE)
                .map(|finding| finding.detail)
                .collect::<Vec<_>>();
            if exhausted {
                found.push(format!(
                    "{REDIRECTED_TRAFFIC} possibly: the foreign PREROUTING rules exceed the analysis bound, so a redirect to a port allow rule {} opens cannot be ruled out",
                    allow.rule_id
                ));
            }
            found
        })
        .collect::<Vec<_>>();
    warnings.sort();
    warnings.dedup();
    warnings
}

/// `port 80`, `ports 80, 1000-2000`.
fn ports_text(ranges: &[(u16, u16)]) -> String {
    let listed = ranges
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    match ranges {
        [(start, end)] if start == end => format!("port {listed}"),
        _ => format!("ports {listed}"),
    }
}

/// A verified DNAT the `host:published` operations of `operations` name,
/// that translates local destinations only.
fn published_dnats<'a>(
    operation: &'a PlanOperation,
    ruleset: &'a ForeignRuleset,
) -> impl Iterator<Item = &'a VerifiedDnat> {
    ruleset.verified_dnat.iter().filter(move |dnat| {
        matches!(operation, PlanOperation::EnsureRule { family, protocol, ports, .. }
            if dnat.family == *family
                && dnat.protocol == *protocol
                && super::port_in(ports, dnat.host_port))
            && (dnat.local_only || dnat.host_address.is_some())
    })
}

/// Whether the published FORWARD allow `published` admits every forwarded
/// connection of the INPUT allow `input` to `port`: same family and
/// protocol, the port, every source, and no FORWARD deny or reject before it
/// that may match them.
fn published_covers(
    published: &PlanOperation,
    input: &PlanOperation,
    dnat: &VerifiedDnat,
    operations: &[PlanOperation],
) -> bool {
    let port = dnat.host_port;
    let (
        PlanOperation::EnsureRule {
            family,
            protocol,
            ports,
            source_interfaces,
            source_subnets,
            priority,
            ..
        },
        PlanOperation::EnsureRule {
            family: input_family,
            protocol: input_protocol,
            source_interfaces: input_interfaces,
            source_subnets: input_subnets,
            ..
        },
    ) = (published, input)
    else {
        return false;
    };
    let interfaces = source_interfaces.is_empty()
        || (!input_interfaces.is_empty()
            && input_interfaces
                .iter()
                .all(|interface| source_interfaces.contains(interface)));
    let subnets = if super::published_every_address(published) {
        // Every address of the family but, on IPv4, the CGNAT range: what an
        // allow of this host's ports keeps of it is warned about
        // (`shared_remainder_warnings`), and an allow of nothing else is not
        // served at all.
        let shared = super::docker_star_excluded_sources();
        *family != AddressFamily::Ipv4
            || input_subnets.is_empty()
            || !input_subnets.iter().all(|network| shared.contains(network))
    } else {
        source_subnets.is_empty()
            || (!input_subnets.is_empty()
                && input_subnets
                    .iter()
                    .all(|network| source_subnets.iter().any(|wider| wider.contains(network))))
    };
    let denied_first = operations.iter().any(|operation| {
        matches!(operation, PlanOperation::EnsureRule {
            path: PacketPath::Forward,
            action: Action::Deny | Action::Reject,
            family: deny_family,
            protocol: deny_protocol,
            priority: deny_priority,
            ..
        } if deny_family == family
            && deny_protocol == protocol
            && deny_priority <= priority)
            && may_drop_forwarded(operation, input, dnat)
    });
    super::is_published_forward(published)
        && family == input_family
        && protocol == input_protocol
        && super::port_in(ports, port)
        && interfaces
        && subnets
        && !denied_first
}

/// Whether the FORWARD drop `deny` may match a connection of `input`'s
/// sources that `dnat` translates. A drop of a publication matches the host
/// port; any other the container's address and port.
fn may_drop_forwarded(deny: &PlanOperation, input: &PlanOperation, dnat: &VerifiedDnat) -> bool {
    let (
        PlanOperation::EnsureRule {
            ports,
            host_port,
            source_interfaces,
            source_subnets,
            destination_subnets,
            ..
        },
        PlanOperation::EnsureRule {
            source_interfaces: input_interfaces,
            source_subnets: input_subnets,
            ..
        },
    ) = (deny, input)
    else {
        return true;
    };
    let exact = |interfaces: &[InterfaceSelector]| {
        !interfaces.is_empty()
            && interfaces
                .iter()
                .all(|interface| matches!(interface, InterfaceSelector::Exact(_)))
    };
    let other_interfaces = exact(source_interfaces)
        && exact(input_interfaces)
        && input_interfaces
            .iter()
            .all(|interface| !source_interfaces.contains(interface));
    let other_sources = !source_subnets.is_empty()
        && !input_subnets.is_empty()
        && !source_subnets.iter().any(|left| {
            input_subnets
                .iter()
                .any(|right| left.contains(&right.network()) || right.contains(&left.network()))
        });
    let matches_traffic = match host_port {
        Some(published) => *published == dnat.host_port,
        None => {
            super::port_in(ports, dnat.container_port)
                && (destination_subnets.is_empty()
                    || dnat.targets.iter().any(|target| {
                        destination_subnets
                            .iter()
                            .any(|network| network.contains(target))
                    }))
        }
    };
    !other_interfaces && !other_sources && matches_traffic
}

/// An allow that is not a published FORWARD one. An INPUT allow to this host
/// leaves Docker's translations of published ports to FORWARD where a
/// published allow (or the exemption, for `docker:*`) admits them there.
fn analyze_input_or_other(
    operation: &PlanOperation,
    path: PacketPath,
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
) -> Vec<ConflictDiagnostic> {
    let PlanOperation::EnsureRule {
        source,
        destination,
        ..
    } = operation
    else {
        return Vec::new();
    };
    let to_self = matches!(destination, crate::Selector::Host(id) if id == "self");
    let mut excused = Vec::new();
    let mut uncovered = BTreeSet::new();
    if path == PacketPath::Input && (crate::is_host_published(destination) || to_self) {
        for dnat in published_dnats(operation, ruleset) {
            if crate::is_host_published(destination)
                || crate::is_any_container(source)
                || operations
                    .iter()
                    .any(|published| published_covers(published, operation, dnat, operations))
            {
                excused.push(dnat.clone());
            } else {
                uncovered.insert(dnat.host_port);
            }
        }
    }
    let mut findings = analyze_allow(operation, path, ruleset, own_labels, excused);
    if !uncovered.is_empty() && !findings.is_empty() {
        let ports = uncovered
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        // The rules that already publish one of them.
        let publishing = operations
            .iter()
            .filter(|published| super::is_published_forward(published))
            .filter_map(|published| match (published, operation) {
                (
                    PlanOperation::EnsureRule {
                        rule_id,
                        family,
                        protocol,
                        ports,
                        ..
                    },
                    PlanOperation::EnsureRule {
                        family: own_family,
                        protocol: own_protocol,
                        ..
                    },
                ) if family == own_family
                    && protocol == own_protocol
                    && uncovered.iter().any(|&port| super::port_in(ports, port)) =>
                {
                    Some(rule_id.as_str())
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        for finding in &mut findings {
            finding.notes.push(if publishing.is_empty() {
                format!(
                    "Docker publishes port(s) {ports}: a rule with destination = \"host:published\", these ports (or port_scope = \"any\") and the same source admits their containers"
                )
            } else {
                format!(
                    "Docker publishes port(s) {ports}, and rule {publishing} does not admit all of this rule's sources to them (or a deny comes before it): add a host:published rule for the rest"
                )
            });
        }
    }
    findings
}

/// The input interfaces ManyFW's own FORWARD ingress exemption of `family`
/// accepts by Docker's bridge names and name form.
fn container_ingress(operations: &[PlanOperation], family: AddressFamily) -> BTreeSet<String> {
    operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::ForwardIngressExemption {
                family: exempted,
                interfaces,
                docker_bridges: true,
                ..
            } if *exempted == family => Some(interfaces),
            _ => None,
        })
        .flat_map(|interfaces| {
            interfaces
                .iter()
                .cloned()
                .chain(super::DOCKER_BRIDGE_PATTERNS.map(str::to_owned))
        })
        .collect()
}

/// A `host:published` FORWARD allow: no translation but Docker's may hand it
/// a connection, and each published container's forwarded connection is
/// followed as a `docker:` allow's would be.
fn analyze_published_forward(
    operation: &PlanOperation,
    path: PacketPath,
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
    own_labels: &OwnLabels,
) -> Vec<ConflictDiagnostic> {
    let Some(allow) = Allow::from_operation(operation) else {
        return Vec::new();
    };
    let dnats = published_dnats(operation, ruleset)
        .cloned()
        .collect::<Vec<_>>();
    let family = allow.family;
    let mut findings = Vec::new();
    let mut sweep = allow.clone();
    sweep.bypass = true;
    sweep.published_sweep = true;
    sweep.excuses_publications = true;
    sweep.verified_dnat = dnats.clone();
    sweep.initial.daddr = not_loopback(family, &[any_network(family)]);
    sweep.initial.dtype = TYPE_ALL;
    sweep.initial.ct = ct_bit(ConntrackState::New);
    let (swept, exhausted) = walk_before_decision(&sweep, ruleset, own_labels);
    findings.extend(swept);
    if exhausted {
        findings.push(ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "foreign_translation_published".into(),
            detail: format!(
                "allow rule {} may conflict with foreign PREROUTING rules: the analysis exceeded its bound, so another translation of a published port cannot be ruled out",
                allow.rule_id
            ),
        });
    }
    let local = ruleset
        .local_sources
        .as_ref()
        .and_then(|sources| sources.of(family).ok())
        .filter(|addresses| !addresses.is_empty());
    // An allow naming no input interface is followed from outside the
    // container bridges: what arrives from one is accepted by the exemption,
    // so what Docker drops there (an internal network's way out, isolation
    // between networks) is no part of what this allow opens.
    let containers = if allow.initial.iif == NameSet::AllExcept(BTreeSet::new()) {
        container_ingress(operations, family)
    } else {
        BTreeSet::new()
    };
    let mut probed = BTreeSet::new();
    for dnat in &dnats {
        // A loopback-only publication stays closed to remote sources.
        if dnat
            .host_address
            .is_some_and(|address| address.is_loopback())
        {
            continue;
        }
        if !probed.insert((
            dnat.host_address,
            dnat.host_port,
            dnat.targets.clone(),
            dnat.container_port,
        )) {
            continue;
        }
        let mut probe = allow.clone();
        probe.initial.daddr = match (dnat.host_address, &local) {
            (Some(address), _) => vec![ipnet::IpNet::from(address)],
            (None, Some(addresses)) => normalize_networks(addresses.clone()),
            (None, None) => vec![any_network(family)],
        };
        probe.initial.ports = vec![(dnat.host_port, dnat.host_port)];
        probe.initial.dtype = TYPE_LOCAL;
        // Traffic arriving on an interface the DNAT excludes is not
        // translated.
        let excluded = NameSet::AllExcept(
            dnat.excluded_ingress
                .iter()
                .chain(&containers)
                .cloned()
                .collect(),
        );
        let Some(iif) = probe.initial.iif.intersection(&excluded) else {
            continue;
        };
        probe.initial.iif = iif;
        let oif = dnat.bridge.as_ref().map_or_else(
            || NameSet::AllExcept(BTreeSet::new()),
            |bridge| NameSet::Only(BTreeSet::from([bridge.clone()])),
        );
        probe.translated = Some(Class {
            daddr: normalize_networks(
                dnat.targets
                    .iter()
                    .map(|target| ipnet::IpNet::from(*target))
                    .collect(),
            ),
            ports: vec![(dnat.container_port, dnat.container_port)],
            dtype: TYPE_ALL & !TYPE_LOCAL,
            oif,
            ..probe.initial.clone()
        });
        probe.expected_dnat = Some((dnat.targets.clone(), dnat.container_port));
        probe.verified_dnat = vec![dnat.clone()];
        findings.extend(walk_allow(&probe, path, ruleset, own_labels));
    }
    findings.sort_by(|left, right| (&left.code, &left.detail).cmp(&(&right.code, &right.detail)));
    findings.dedup_by(|left, right| left.code == right.code && left.detail == right.detail);
    findings
}

pub(super) fn analyze_allows(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Vec<ConflictDiagnostic> {
    // ManyFW's own translations (#65 stage 4) are exact, known rewrite
    // events: its nat chains join the analysed ruleset as they will be
    // written.
    let (ruleset, own_labels) = with_own_translations(ruleset, operations);
    let mut findings = operations
        .iter()
        .filter_map(|operation| match operation {
            PlanOperation::EnsureRule {
                action: Action::Allow,
                path,
                ..
            } if super::is_published_forward(operation) => Some(analyze_published_forward(
                operation,
                *path,
                operations,
                &ruleset,
                &own_labels,
            )),
            PlanOperation::EnsureRule {
                action: Action::Allow,
                path,
                ..
            } => Some(analyze_input_or_other(
                operation,
                *path,
                operations,
                &ruleset,
                &own_labels,
            )),
            PlanOperation::EnsureTranslationAccept { nat_id, path, .. } => Some(
                analyze_allow(operation, *path, &ruleset, &own_labels, Vec::new())
                    .into_iter()
                    .map(|mut finding| {
                        finding.detail = finding.detail.replacen(
                            &format!("allow rule {nat_id} "),
                            &format!("the accept derived from NAT entry {nat_id} "),
                            1,
                        );
                        finding
                    })
                    .collect(),
            ),
            _ => None,
        })
        .flatten()
        .collect::<Vec<_>>();
    for finding in &mut findings {
        own_wording(finding);
    }
    findings
}

// ---------------------------------------------------------------------------
// ManyFW's own translations (#65 stage 4)

/// The source of ManyFW's own nat chains in an analysed ruleset.
const OWN_SOURCE: &str = "manyfw";
const OWN_DSTNAT: &str = "dstnat";
const OWN_SRCNAT: &str = "srcnat";

/// The NAT entry of each rule of ManyFW's own nat chains, by chain name and
/// synthesized handle.
type OwnLabels = BTreeMap<(String, u64), String>;

/// ManyFW's own nat chains exactly as the layout writes them: `dstnat` on
/// prerouting at -110, `srcnat` on postrouting at 90, each entry's rules in
/// operation order (one per port of a shifted range), every rule its
/// matches then its translation.
fn own_nat_chains(operations: &[PlanOperation]) -> (Vec<ForeignChain>, OwnLabels) {
    let mut labels = OwnLabels::new();
    let mut chains = Vec::new();
    for (name, wanted, hook, priority) in [
        (
            OWN_DSTNAT,
            crate::NatChain::Dstnat,
            Hook::Prerouting,
            super::MANAGED_DSTNAT_CHAIN_PRIORITY,
        ),
        (
            OWN_SRCNAT,
            crate::NatChain::Srcnat,
            Hook::Postrouting,
            super::MANAGED_SRCNAT_CHAIN_PRIORITY,
        ),
    ] {
        let mut rules = Vec::new();
        for operation in operations {
            let PlanOperation::EnsureTranslation {
                nat_id,
                chain,
                action,
                source_interfaces,
                source_subnets,
                destination_local,
                destination_subnets,
                destination_interfaces,
                protocol,
                ports,
                to_address,
                to_port,
                ..
            } = operation
            else {
                continue;
            };
            if *chain != wanted {
                continue;
            }
            let names = |selectors: &[InterfaceSelector]| {
                selectors
                    .iter()
                    .map(|selector| match selector {
                        InterfaceSelector::Exact(name) | InterfaceSelector::Glob(name) => {
                            name.clone()
                        }
                    })
                    .collect::<Vec<_>>()
            };
            // An emittable mapping only (the shape guard refuses others);
            // one that is not stays a possible translation of every port.
            let emitted = super::translation_rules(ports, *to_port).unwrap_or_else(|| {
                vec![super::TranslationRule {
                    ports: PortScope::Any,
                    to_port: None,
                }]
            });
            for emitted in emitted {
                let mut items = vec![RuleItem::Match(Condition::Family(AddressFamily::Ipv4))];
                if let Some(protocol) = protocol {
                    items.push(RuleItem::Match(Condition::Protocol {
                        negated: false,
                        protocols: vec![protocol_name(*protocol).into()],
                    }));
                }
                if !source_subnets.is_empty() {
                    items.push(RuleItem::Match(Condition::SourceAddress {
                        negated: false,
                        networks: source_subnets.clone(),
                    }));
                }
                if !source_interfaces.is_empty() {
                    items.push(RuleItem::Match(Condition::InputInterface {
                        negated: false,
                        names: names(source_interfaces),
                    }));
                }
                if *destination_local {
                    items.push(RuleItem::Match(Condition::DestinationType {
                        negated: false,
                        types: vec![AddressType::Local],
                    }));
                }
                if !destination_subnets.is_empty() {
                    items.push(RuleItem::Match(Condition::DestinationAddress {
                        negated: false,
                        networks: destination_subnets.clone(),
                    }));
                }
                if !destination_interfaces.is_empty() {
                    items.push(RuleItem::Match(Condition::OutputInterface {
                        negated: false,
                        names: names(destination_interfaces),
                    }));
                }
                if let PortScope::Specific(ranges) = &emitted.ports {
                    items.push(RuleItem::Match(Condition::DestinationPort {
                        negated: false,
                        ranges: ranges.clone(),
                    }));
                }
                items.push(RuleItem::Statement(Statement::Translate {
                    kind: match action {
                        crate::NatAction::Dnat => TranslationKind::Dnat,
                        crate::NatAction::Redirect => TranslationKind::Redirect,
                        crate::NatAction::Snat => TranslationKind::Snat,
                        crate::NatAction::Masquerade => TranslationKind::Masquerade,
                    },
                    family: Some(AddressFamily::Ipv4),
                    address: to_address.map(IpAddr::V4),
                    port: emitted.to_port,
                    literal: true,
                }));
                let handle = rules.len() as u64 + 1;
                labels.insert((name.to_owned(), handle), nat_id.clone());
                rules.push(ForeignRule {
                    handle: Some(handle),
                    items,
                });
            }
        }
        if !rules.is_empty() {
            chains.push(ForeignChain {
                source: OWN_SOURCE.into(),
                family: "inet".into(),
                table: "manyfw".into(),
                name: name.into(),
                base: Some(BaseChainHook {
                    hook,
                    priority: Some(priority),
                    policy_drop: false,
                    kind: Some("nat".into()),
                }),
                rules,
            });
        }
    }
    (chains, labels)
}

/// `ruleset` with ManyFW's own nat chains of `operations` added.
fn with_own_translations(
    ruleset: &ForeignRuleset,
    operations: &[PlanOperation],
) -> (ForeignRuleset, OwnLabels) {
    let mut augmented = ruleset.clone();
    // A foreign listing never holds ManyFW's table; a planner input could
    // carry a chain under the same name, which would be ambiguous.
    augmented.chains.retain(|chain| chain.source != OWN_SOURCE);
    let (chains, labels) = own_nat_chains(operations);
    augmented.chains.extend(chains);
    (augmented, labels)
}

fn own_location(chain: &ForeignChain, handle: Option<u64>, labels: &OwnLabels) -> String {
    let entry = handle
        .and_then(|handle| labels.get(&(chain.name.clone(), handle)))
        .map_or("unknown", String::as_str);
    let (hook, priority) = chain
        .base
        .as_ref()
        .map_or((Hook::Unknown, None), |base| (base.hook, base.priority));
    format!(
        "ManyFW NAT entry {entry} (inet manyfw chain {} hook {hook:?} priority {})",
        chain.name,
        priority.map_or_else(|| "unknown".into(), |value: i32| value.to_string())
    )
}

/// A finding about ManyFW's own translation names the remedy in the policy,
/// not in another manager.
fn own_wording(finding: &mut ConflictDiagnostic) {
    if !finding.detail.contains("ManyFW NAT entry ") {
        return;
    }
    for (foreign, own) in [
        (
            "resolve the foreign rule in its owning tool, or make it provably disjoint from the denied traffic, before applying",
            "change the policy so that NAT entry is provably disjoint from the denied traffic",
        ),
        (
            "resolve the foreign rule in its owning tool before applying",
            "change the policy: its own NAT entry and this rule overlap",
        ),
        (
            "resolve it in its owning tool before applying",
            "change the policy: its own NAT entry and this rule overlap",
        ),
    ] {
        finding.detail = finding.detail.replace(foreign, own);
    }
}

/// Collisions of ManyFW's own translations with foreign ones (ADR-0007
/// 4.7, #65 stage 4), wherever the foreign ruleset can be read: a ManyFW
/// dstnat entry collides with any destination translation (`dnat`,
/// `redirect`, xtables `DNAT`/`REDIRECT`/`NETMAP`, in any chain, of any
/// manager) that may match the same protocol and port; a ManyFW srcnat
/// entry with any source translation (`snat`, `masquerade`) whose match may
/// overlap its own. Only predicates that provably exclude (family, a
/// protocol, a port, an address, an interface) rule a foreign rule out;
/// anything undecidable (an unknown statement, a transfer to an unobserved
/// chain, an unreadable listing, a flat projection) counts as a collision.
/// Docker's own DNAT of a published port is such a collision.
pub(super) fn own_translation_collisions(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Vec<ConflictDiagnostic> {
    let mut findings = Vec::new();
    let chains = ruleset
        .chains
        .iter()
        .map(|chain| (chain.key(), chain))
        .collect::<BTreeMap<_, _>>();
    for operation in operations {
        let PlanOperation::EnsureTranslation {
            nat_id,
            chain: nat_chain,
            source_interfaces,
            source_subnets,
            destination_subnets,
            destination_interfaces,
            protocol,
            ports,
            ..
        } = operation
        else {
            continue;
        };
        let dstnat = *nat_chain == crate::NatChain::Dstnat;
        let what = if dstnat {
            "a destination translation that may match the same protocol and port"
        } else {
            "a source translation whose match may overlap this entry's"
        };
        let finding = |location: String, detail: &str| ConflictDiagnostic {
            notes: Vec::new(),
            subject: ConflictSubject::Other,
            code: "own_translation_collision".into(),
            detail: format!(
                "NAT entry {nat_id} collides with {location}: {detail}; ManyFW's translation runs first and would shadow it, so resolve it in its owning tool, or remove the entry, before applying"
            ),
        };
        for reason in &ruleset.unanalysable {
            findings.push(finding(
                "foreign firewall state".into(),
                &format!("it cannot be analysed ({reason}), so a translation of the same traffic cannot be ruled out"),
            ));
        }
        if !ruleset.statements_observed {
            findings.push(finding(
                "foreign firewall state".into(),
                "the foreign rules were observed without their statements (a flat projection), so a translation of the same traffic cannot be ruled out",
            ));
            continue;
        }
        let own = OwnMatch {
            protocol: *protocol,
            ports: match ports {
                PortScope::Specific(ranges) => Some(normalize_ports(
                    ranges
                        .iter()
                        .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                        .collect(),
                )),
                _ => None,
            },
            saddr: if source_subnets.is_empty() {
                vec![any_network(AddressFamily::Ipv4)]
            } else {
                normalize_networks(source_subnets.clone())
            },
            daddr: if destination_subnets.is_empty() {
                vec![any_network(AddressFamily::Ipv4)]
            } else {
                normalize_networks(destination_subnets.clone())
            },
            iif: interface_set(source_interfaces),
            oif: interface_set(destination_interfaces),
            dstnat,
        };
        // A foreign nat base chain that runs at or before ManyFW's own on its
        // hook takes a connection's first NAT mapping (a lower priority), or
        // races ManyFW's (the same priority, an unspecified order), whatever
        // rules it holds now: refused even without a colliding rule (#65
        // stage-4 audit, M1). A chain whose type or priority is unknown
        // counts.
        let (own_hook, own_priority) = if dstnat {
            (Hook::Prerouting, super::MANAGED_DSTNAT_CHAIN_PRIORITY)
        } else {
            (Hook::Postrouting, super::MANAGED_SRCNAT_CHAIN_PRIORITY)
        };
        for chain in &ruleset.chains {
            if chain.source == OWN_SOURCE || !chain.families().contains(&AddressFamily::Ipv4) {
                continue;
            }
            let Some(base) = chain.base.as_ref() else {
                continue;
            };
            if base.hook != own_hook
                || base.kind.as_deref().is_some_and(|kind| kind != "nat")
                || base
                    .priority
                    .is_some_and(|priority| priority > own_priority)
            {
                continue;
            }
            findings.push(finding(
                format!(
                    "{} base chain table {} chain {} hook {:?} priority {}",
                    chain.source,
                    chain.table,
                    chain.display_name(),
                    base.hook,
                    base.priority
                        .map_or_else(|| "unknown".to_owned(), |priority| priority.to_string())
                ),
                &format!(
                    "a nat base chain (or one of unknown type or priority) at or before ManyFW's {} chain ({own_priority}): a translation it makes, now or later, would take the connection's first NAT mapping or race ManyFW's",
                    if dstnat { OWN_DSTNAT } else { OWN_SRCNAT }
                ),
            ));
        }
        for chain in &ruleset.chains {
            if chain.source == OWN_SOURCE || !chain.families().contains(&AddressFamily::Ipv4) {
                continue;
            }
            for (position, rule) in chain.rules.iter().enumerate() {
                let location = format!(
                    "{} rule table {} chain {} handle {}",
                    chain.source,
                    chain.table,
                    chain.display_name(),
                    rule.handle
                        .map_or_else(|| format!("#{position}"), |handle| handle.to_string())
                );
                let mut conditions = Vec::new();
                let mut rewritten = false;
                for item in &rule.items {
                    let statement = match item {
                        RuleItem::Match(condition) => {
                            if !rewritten {
                                conditions.push(condition);
                            }
                            continue;
                        }
                        RuleItem::Statement(statement) => statement,
                    };
                    let suspect = match statement {
                        Statement::Translate {
                            family: Some(family),
                            ..
                        } if *family != AddressFamily::Ipv4 => continue,
                        Statement::Translate { kind, .. } => {
                            let destination =
                                matches!(kind, TranslationKind::Dnat | TranslationKind::Redirect);
                            if destination != dstnat {
                                // NAT is terminal for its base chain.
                                break;
                            }
                            Some(what.to_owned())
                        }
                        Statement::Unknown { detail } => Some(format!(
                            "{detail}, which cannot be analysed (it may be a translation)"
                        )),
                        Statement::Jump { target } | Statement::Goto { target } => {
                            let key = (
                                chain.source.clone(),
                                chain.family.clone(),
                                chain.table.clone(),
                                target.clone(),
                            );
                            (!chains.contains_key(&key)).then(|| {
                                "a transfer to an unobserved chain (it may translate)".to_owned()
                            })
                        }
                        Statement::VerdictMap { entries, .. } => entries
                            .iter()
                            .any(|entry| match &entry.verdict {
                                Statement::Unknown { .. } => true,
                                Statement::Translate { kind, .. } => {
                                    matches!(
                                        kind,
                                        TranslationKind::Dnat | TranslationKind::Redirect
                                    ) == dstnat
                                }
                                Statement::Jump { target } | Statement::Goto { target } => !chains
                                    .contains_key(&(
                                        chain.source.clone(),
                                        chain.family.clone(),
                                        chain.table.clone(),
                                        target.clone(),
                                    )),
                                _ => false,
                            })
                            .then(|| "a verdict map that may translate".to_owned()),
                        Statement::Rewrite { .. } => {
                            // Later matches see rewritten fields: they never
                            // rule the rule out.
                            rewritten = true;
                            None
                        }
                        // Later address, port, and interface matches see the
                        // same fields, and a mark match is unread anyway.
                        Statement::Continue | Statement::Mark => None,
                        Statement::Accept
                        | Statement::Drop
                        | Statement::Reject
                        | Statement::Return => break,
                    };
                    let Some(detail) = suspect else {
                        continue;
                    };
                    if conditions
                        .iter()
                        .all(|condition| !own.excluded_by(condition))
                    {
                        findings.push(finding(location.clone(), &detail));
                    }
                    if matches!(
                        statement,
                        Statement::Translate { .. } | Statement::Unknown { .. }
                    ) {
                        break;
                    }
                }
            }
        }
    }
    findings.sort_by(|left, right| left.detail.cmp(&right.detail));
    findings.dedup();
    findings
}

/// ManyFW's own dstnat against its own denies (#65 stage-4 audit, H1): an
/// own `dnat` or `redirect` translates its traffic on PREROUTING, before
/// ManyFW's INPUT and FORWARD chains decide it, so a deny of the original
/// destination or port would no longer match. Refused whenever an entry's
/// original match (sources, input interfaces, destination, protocol, ports)
/// may overlap an own INPUT deny or reject, or an own FORWARD deny of a
/// destination network the entry diverts. A deny of the translated traffic
/// is not this finding: the derived accept follows the explicit rules, so
/// that deny wins. A FORWARD drop of a Docker publication matches the
/// conntrack original, which an own translation keeps, and is not diverted.
pub(super) fn own_nat_deny_bypasses(
    operations: &[PlanOperation],
    ruleset: &ForeignRuleset,
) -> Vec<ConflictDiagnostic> {
    let family = AddressFamily::Ipv4;
    // This host's local addresses (unknown: every address).
    let local = ruleset
        .local_sources
        .as_ref()
        .and_then(|sources| sources.of(family).ok())
        .filter(|local| !local.is_empty())
        .map_or_else(|| vec![any_network(family)], normalize_networks);
    let ports_of = |scope: &PortScope| match scope {
        PortScope::Specific(ranges) if !ranges.is_empty() => normalize_ports(
            ranges
                .iter()
                .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                .collect(),
        ),
        _ => vec![(0, u16::MAX)],
    };
    let sources = |subnets: &[ipnet::IpNet]| {
        let filtered = subnets
            .iter()
            .filter(|network| network_family(network) == family)
            .copied()
            .collect::<Vec<_>>();
        if filtered.is_empty() {
            vec![any_network(family)]
        } else {
            normalize_networks(filtered)
        }
    };
    let mut findings = Vec::new();
    for nat in operations {
        let PlanOperation::EnsureTranslation {
            nat_id,
            chain: crate::NatChain::Dstnat,
            source_interfaces: nat_interfaces,
            source_subnets: nat_sources,
            destination_local,
            destination_subnets: nat_destinations,
            protocol: Some(nat_protocol),
            ports: nat_ports,
            ..
        } = nat
        else {
            continue;
        };
        let nat_daddr = if *destination_local {
            local.clone()
        } else if nat_destinations.is_empty() {
            vec![any_network(family)]
        } else {
            normalize_networks(nat_destinations.clone())
        };
        for deny in operations {
            let PlanOperation::EnsureRule {
                rule_id,
                action: Action::Deny | Action::Reject,
                path: path @ (PacketPath::Input | PacketPath::Forward),
                family: AddressFamily::Ipv4,
                protocol,
                ports,
                source_subnets,
                source_interfaces,
                destination_subnets,
                host_address,
                ..
            } = deny
            else {
                continue;
            };
            if protocol != nat_protocol {
                continue;
            }
            let deny_daddr = match path {
                PacketPath::Input if !destination_subnets.is_empty() => {
                    normalize_networks(destination_subnets.to_vec())
                }
                PacketPath::Input => match host_address.as_ref() {
                    Some(address) if address.is_ipv4() => vec![ipnet::IpNet::from(*address)],
                    _ => local.clone(),
                },
                _ if !destination_subnets.is_empty() => {
                    normalize_networks(destination_subnets.to_vec())
                }
                // A publication drop matches the conntrack original.
                _ => continue,
            };
            let overlap = !intersect_networks(&nat_daddr, &deny_daddr).is_empty()
                && !intersect_ports(&ports_of(nat_ports), &ports_of(ports)).is_empty()
                && !intersect_networks(&sources(nat_sources), &sources(source_subnets)).is_empty()
                && interface_set(nat_interfaces).intersects(&interface_set(source_interfaces));
            if overlap {
                findings.push(ConflictDiagnostic {
                    notes: Vec::new(),
                    subject: ConflictSubject::Other,
                    code: "own_translation_bypass".into(),
                    detail: format!(
                        "deny rule {rule_id} ({path:?}) may be bypassed by ManyFW NAT entry {nat_id}: the entry translates traffic the deny names on PREROUTING, before ManyFW's {path:?} chain decides it, so the deny would see the translated destination instead; change the policy so that NAT entry is provably disjoint from the denied traffic"
                    ),
                });
            }
        }
    }
    findings
}

fn interface_set(selectors: &[InterfaceSelector]) -> NameSet {
    if selectors.is_empty()
        || selectors
            .iter()
            .any(|selector| !matches!(selector, InterfaceSelector::Exact(_)))
    {
        return NameSet::AllExcept(BTreeSet::new());
    }
    NameSet::Only(
        selectors
            .iter()
            .filter_map(|selector| match selector {
                InterfaceSelector::Exact(name) => Some(name.clone()),
                InterfaceSelector::Glob(_) => None,
            })
            .collect(),
    )
}

/// What one ManyFW NAT entry matches, for the collision search.
struct OwnMatch {
    protocol: Option<crate::Protocol>,
    /// `None`: every port.
    ports: Option<Vec<(u16, u16)>>,
    saddr: Vec<ipnet::IpNet>,
    daddr: Vec<ipnet::IpNet>,
    iif: NameSet,
    oif: NameSet,
    /// A dstnat entry collides by protocol and port only.
    dstnat: bool,
}

impl OwnMatch {
    /// Whether `condition` provably excludes every packet this entry
    /// matches. Anything it cannot decide excludes nothing.
    fn excluded_by(&self, condition: &Condition) -> bool {
        let addresses = |own: &[ipnet::IpNet], negated: bool, networks: &[ipnet::IpNet]| {
            if networks.is_empty() {
                return false;
            }
            let families = networks.iter().map(network_family).collect::<BTreeSet<_>>();
            if families.len() > 1 {
                return false;
            }
            if !families.contains(&AddressFamily::Ipv4) {
                // The implied IPv6 dependency fails whatever the operator.
                return true;
            }
            let listed = normalize_networks(networks.to_vec());
            if negated {
                subtract_networks(own, &listed).is_empty()
            } else {
                intersect_networks(own, &listed).is_empty()
            }
        };
        let names = |own: &NameSet, negated: bool, listed: &[String]| {
            if listed.is_empty() {
                return false;
            }
            let listed = listed.iter().cloned().collect::<BTreeSet<_>>();
            let (inside, outside) = own.split(&listed);
            if negated {
                outside.is_none()
            } else {
                inside.is_none()
            }
        };
        match condition {
            Condition::Family(family) => *family != AddressFamily::Ipv4,
            Condition::Protocol { negated, protocols } => {
                let Some(protocol) = self.protocol else {
                    return false;
                };
                if protocols.is_empty()
                    || protocols.iter().any(|value| value.starts_with(['@', '$']))
                {
                    return false;
                }
                let own = protocol_name(protocol);
                let member = protocols
                    .iter()
                    .any(|value| normalize_protocol(value) == Some(own));
                // Only known transports exclude: an unknown name or an
                // extension header may still be this protocol.
                let all_known = protocols
                    .iter()
                    .all(|value| normalize_protocol(value).is_some());
                if *negated {
                    member
                } else {
                    !member && all_known
                }
            }
            Condition::DestinationPort { negated, ranges } => {
                let Some(own) = &self.ports else {
                    return false;
                };
                if ranges.is_empty() {
                    return false;
                }
                let listed = normalize_ports(
                    ranges
                        .iter()
                        .map(|range| (range.start.min(range.end), range.start.max(range.end)))
                        .collect(),
                );
                if *negated {
                    subtract_ports(own, &listed).is_empty()
                } else {
                    intersect_ports(own, &listed).is_empty()
                }
            }
            // A dstnat entry collides with any translation of its protocol
            // and port, whatever addresses and interfaces either names; only
            // an address of the other family rules a rule out.
            Condition::SourceAddress { negated, networks } => {
                if self.dstnat {
                    return !networks.is_empty()
                        && networks.iter().all(|network| !network.addr().is_ipv4());
                }
                addresses(&self.saddr, *negated, networks)
            }
            Condition::DestinationAddress { negated, networks } => {
                if self.dstnat {
                    return !networks.is_empty()
                        && networks.iter().all(|network| !network.addr().is_ipv4());
                }
                addresses(&self.daddr, *negated, networks)
            }
            Condition::InputInterface {
                negated,
                names: listed,
            } => !self.dstnat && names(&self.iif, *negated, listed),
            Condition::OutputInterface {
                negated,
                names: listed,
            } => !self.dstnat && names(&self.oif, *negated, listed),
            Condition::InterfacePattern {
                output,
                negated,
                names: listed,
                prefixes,
                literal_possible,
            } => {
                let own = if *output { &self.oif } else { &self.iif };
                !self.dstnat
                    && own
                        .split_pattern(listed, prefixes, *literal_possible)
                        .is_some_and(|(inside, outside)| {
                            if *negated {
                                outside.is_none()
                            } else {
                                inside.is_none()
                            }
                        })
            }
            Condition::ConntrackState { .. }
            | Condition::DestinationType { .. }
            // Only drop, reject, accept, and return rules hold one, and those
            // end the walk that asks this.
            | Condition::NamedSet { .. }
            | Condition::Opaque { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod network_set_tests {
    use super::*;

    /// The addresses of a set inside 10.0.0.0/24, one bit each.
    fn bits(networks: &[ipnet::IpNet]) -> Vec<bool> {
        (0..=255_u8)
            .map(|host| {
                let address = IpAddr::from([10, 0, 0, host]);
                networks.iter().any(|net| net.contains(&address))
            })
            .collect()
    }

    /// The port sweeps agree with counting ports, and stay canonical.
    #[test]
    fn port_arithmetic_matches_brute_force() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        let held = |ranges: &[(u16, u16)]| {
            (0..=300_u16)
                .map(|port| ranges.iter().any(|&(a, b)| a <= port && port <= b))
                .collect::<Vec<_>>()
        };
        for _ in 0..2000 {
            let mut list = || {
                (0..next(12))
                    .map(|_| {
                        let start = u16::try_from(next(260)).unwrap();
                        (start, start + u16::try_from(next(20)).unwrap())
                    })
                    .collect::<Vec<_>>()
            };
            let (left, right) = (list(), list());
            let both = intersect_ports(&left, &right);
            let only = subtract_ports(&left, &right);
            let expected = held(&left).into_iter().zip(held(&right));
            assert_eq!(
                held(&both),
                expected.clone().map(|(a, b)| a && b).collect::<Vec<_>>(),
                "{left:?} & {right:?}"
            );
            assert_eq!(
                held(&only),
                expected.map(|(a, b)| a && !b).collect::<Vec<_>>(),
                "{left:?} - {right:?}"
            );
            assert_eq!(both, normalize_ports(both.clone()));
            assert_eq!(only, normalize_ports(only.clone()));
        }
    }

    /// The set arithmetic agrees with counting addresses, and its results are
    /// canonical: sorted, with no prefix inside another.
    #[test]
    fn network_arithmetic_matches_brute_force() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        for _ in 0..2000 {
            let mut list = || {
                (0..next(12))
                    .map(|_| {
                        let length = 24 + u8::try_from(next(9)).unwrap();
                        let host = u8::try_from(next(256)).unwrap();
                        ipnet::IpNet::new(IpAddr::from([10, 0, 0, host]), length)
                            .unwrap()
                            .trunc()
                    })
                    .collect::<Vec<_>>()
            };
            let (left, right) = (list(), list());
            let both = intersect_networks(&left, &right);
            let only = subtract_networks(&left, &right);
            let expected = bits(&left).into_iter().zip(bits(&right));
            assert_eq!(
                bits(&both),
                expected.clone().map(|(a, b)| a && b).collect::<Vec<_>>(),
                "{left:?} & {right:?}"
            );
            assert_eq!(
                bits(&only),
                expected.map(|(a, b)| a && !b).collect::<Vec<_>>(),
                "{left:?} - {right:?}"
            );
            for result in [&both, &only, &normalize_networks(left.clone())] {
                assert!(
                    result.windows(2).all(|pair| pair[0] < pair[1]),
                    "{result:?}"
                );
                assert!(
                    result.iter().all(|net| result
                        .iter()
                        .all(|other| other == net || !contains_network(other, net))),
                    "{result:?}"
                );
            }
        }
    }
}
