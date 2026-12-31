//! The planner-input projection of what live probes proved (#65 stage 2,
//! stage 6): the facts an adapter established about this host, turned into
//! the backend observation a plan rests on. The product observation
//! (`manyfw plan --observe`) and the KVM harness producers share it, so a
//! fact is projected one way only.
//!
//! The functions are pure: they read no host state, so a regression can check
//! that a producer's input is applicable without a live host.

use manyfw_core::backend::{
    BackendCapabilityObservation, BackendMode, BackendObservation, CapabilityState, ForeignRuleset,
    Hook, NFTABLES_OWNERSHIP_LIMITATION, OwnedTableState, Ownership, VerifiedDnat,
};
use std::collections::BTreeSet;

pub use crate::nft_probe::ProbeScope;

/// What the harness producers' live probes proved (all must hold for a fact
/// to be projected).
#[derive(Debug, Clone, Default)]
pub struct ProvedFacts {
    /// The chains of the verified `inet manyfw` table (marker, chain shapes,
    /// rule comments), with no other family's `manyfw` table.
    pub owned_chains: BTreeSet<String>,
    /// `nft --check` accepted the FORWARD/conntrack constructs.
    pub forward_probe: bool,
    /// `nft --check` also accepted the schema v2 constructs, which match
    /// `iifname` and `oifname`.
    pub v2_probe: bool,
    /// The Docker DNAT rules the NAT verifier located in the listing.
    pub verified_dnat: Vec<VerifiedDnat>,
}

/// Projects the facts a producer proved onto the live backend observation;
/// every other limitation and capability stays as observed.
pub fn project_proved_facts(backend: &mut BackendCapabilityObservation, facts: &ProvedFacts) {
    backend.observation.mode = BackendMode::NativeNftables;
    backend.capabilities.mode = BackendMode::NativeNftables;
    for resource in &mut backend.observation.resources {
        if facts
            .owned_chains
            .iter()
            .any(|chain| resource.name == format!("manyfw/{chain}"))
        {
            resource.ownership = Ownership::Manyfw;
        }
    }
    if backend
        .observation
        .hooks
        .iter()
        .any(|hook| hook.hook == Hook::Input && hook.present == CapabilityState::Supported)
    {
        backend.capabilities.input_hook = CapabilityState::Supported;
    }
    if facts.forward_probe {
        backend.capabilities.ipv4 = CapabilityState::Supported;
        backend.capabilities.ipv6 = CapabilityState::Supported;
        backend.capabilities.forward_hook = CapabilityState::Supported;
        backend.capabilities.actions = CapabilityState::Supported;
        backend.capabilities.conntrack = CapabilityState::Supported;
        backend.capabilities.ownership_boundary = CapabilityState::Supported;
        backend.capabilities.hook_priorities = CapabilityState::Supported;
    }
    if facts.forward_probe && facts.v2_probe {
        // The v2 probe's rules match ingress and output interfaces.
        backend.capabilities.interface_matching = CapabilityState::Supported;
        // The owned table was verified by its marker and shape, and no other
        // family has a `manyfw` table: ManyFW's own resources are
        // attributable. Only this limitation is lifted; the rest stay.
        if !facts.owned_chains.is_empty() {
            backend
                .observation
                .limitations
                .retain(|limitation| limitation != NFTABLES_OWNERSHIP_LIMITATION);
        }
        if let Some(ruleset) = backend.observation.ruleset.as_mut() {
            ruleset.verified_dnat = facts.verified_dnat.clone();
        }
    }
}

/// What the product observation proved about this host: the harness's facts,
/// the typed state of ManyFW's own table, and the hooks with no foreign base
/// chain (#65 stage 6).
#[derive(Debug, Clone)]
pub struct ObservedFacts {
    pub proved: ProvedFacts,
    /// `Absent` (no `manyfw` table in any family) or `Verified`.
    pub owned_table: OwnedTableState,
    /// The hooks proved to have no foreign base chain
    /// ([`hooks_without_foreign_chains`]).
    pub bare_hooks: Vec<Hook>,
    /// The INPUT probe was accepted. It writes ManyFW's input chain with a
    /// rule matching `iifname` exactly, the expression a schema v1 INPUT zone
    /// source with exact interfaces emits, so the interface-match capability
    /// of such a policy is proved by it (#65 stage 6, M5). A v1 policy can
    /// emit no other interface match (no destination interfaces, no source
    /// sets, no forward default, no NAT), so this broadens nothing of v1.
    pub input_probe: bool,
}

/// [`project_proved_facts`], plus the typed owned-table state and the hook
/// evidence. A hook with no foreign base chain also establishes the
/// capability of its input hook (the forward capability is the probe's).
pub fn project_observed_facts(backend: &mut BackendCapabilityObservation, facts: &ObservedFacts) {
    project_proved_facts(backend, &facts.proved);
    backend.observation.owned_table = Some(facts.owned_table.clone());
    backend.observation.hooks_without_foreign_chains = facts.bare_hooks.clone();
    if facts.bare_hooks.contains(&Hook::Input) {
        backend.capabilities.input_hook = CapabilityState::Supported;
    }
    // The accepted INPUT probe contains an `iifname` match: the capability a
    // v1 INPUT zone source needs, without the v2 probe.
    if facts.input_probe && facts.proved.forward_probe {
        backend.capabilities.interface_matching = CapabilityState::Supported;
    }
}

/// The hooks on which this host has no foreign base chain and on which a
/// capability probe accepted ManyFW's chain (#65 stage 6). A hook is listed
/// only when ALL of these hold:
///
/// 1. the nft listing was fully read (`ruleset.fully_read()`: every
///    statement read, nothing unanalysable, so no chain it could not read);
/// 2. the nft `listing` holds no `ip`, `ip6` or `inet` base chain on the
///    hook other than ManyFW's own verified `inet manyfw` chains, whatever
///    its priority (a chain with no readable priority counts);
/// 3. iptables-legacy is inactive, or readable (`legacy_readable`: the read
///    reported no limitation) and its structured chains (in the observation's
///    ruleset) hold no base chain on the hook;
/// 4. the capability probe accepted ManyFW's chain on that hook: `accepted`
///    covers the input chain for `Input`, the forward chain for `Forward`,
///    the output chain for `Output`, and the nat chains for `Prerouting`
///    (dstnat) and `Postrouting` (srcnat).
///
/// An observation with no structured ruleset has no evidence at all.
pub fn hooks_without_foreign_chains(
    observation: &BackendObservation,
    listing: &serde_json::Value,
    legacy_readable: bool,
    accepted: ProbeScope,
) -> Vec<Hook> {
    let Some(ruleset) = observation.ruleset.as_ref() else {
        return Vec::new();
    };
    [
        Hook::Input,
        Hook::Forward,
        Hook::Output,
        Hook::Prerouting,
        Hook::Postrouting,
    ]
    .into_iter()
    .filter(|hook| {
        let probed = match hook {
            Hook::Input => accepted.input,
            // The forward chain is the base of every probe.
            Hook::Forward => true,
            Hook::Output => accepted.output,
            Hook::Prerouting | Hook::Postrouting => accepted.nat,
            Hook::Unknown => false,
        };
        probed && live_hook_without_foreign_chains(listing, ruleset, legacy_readable, *hook)
    })
    .collect()
}

/// Conditions 1 to 3 of [`hooks_without_foreign_chains`] for one hook, on
/// one capture: the planner's predicate, and the one Apply repeats on the
/// live capture it binds (a plan that relies on a bare hook must meet the
/// same test live, in the nft listing AND in iptables-legacy, not a weaker
/// one). `ruleset` is the structured foreign ruleset of the capture
/// (iptables-legacy chains included) and `legacy_readable` that the legacy
/// read reported no limitation.
pub fn live_hook_without_foreign_chains(
    listing: &serde_json::Value,
    ruleset: &ForeignRuleset,
    legacy_readable: bool,
    hook: Hook,
) -> bool {
    if !ruleset.fully_read() || !legacy_readable {
        return false;
    }
    let Some(entries) = listing
        .get("nftables")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    !has_ip_base_chain(entries, hook) && !has_structured_base_chain(ruleset, hook)
}

/// The hook's name in an nft listing.
fn nft_hook_name(hook: Hook) -> &'static str {
    match hook {
        Hook::Input => "input",
        Hook::Forward => "forward",
        Hook::Output => "output",
        Hook::Prerouting => "prerouting",
        Hook::Postrouting => "postrouting",
        Hook::Unknown => "",
    }
}

/// Whether the listing holds a base chain of an IP family on `hook` other
/// than ManyFW's own `inet manyfw` chains. A chain whose hook is not a
/// string, or is missing or null while the chain has a base chain's type,
/// priority or policy, cannot be placed, so it counts for every hook.
fn has_ip_base_chain(entries: &[serde_json::Value], hook: Hook) -> bool {
    entries
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .any(|chain| {
            let ip_family = matches!(
                chain.get("family").and_then(serde_json::Value::as_str),
                Some("ip" | "ip6" | "inet")
            );
            let own = chain["family"] == "inet" && chain["table"] == "manyfw";
            let placed = match chain.get("hook") {
                // A user chain (no hook, none of a base chain's attributes)
                // is no base chain; one that has them is a base chain whose
                // hook cannot be read, so it counts for every hook.
                None | Some(serde_json::Value::Null) => {
                    if ["type", "prio", "policy"]
                        .iter()
                        .any(|attribute| chain.get(*attribute).is_some())
                    {
                        None
                    } else {
                        return false;
                    }
                }
                Some(value) => value.as_str().map(|name| name == nft_hook_name(hook)),
            };
            ip_family && !own && placed.unwrap_or(true)
        })
}

/// Whether the observation's structured chains (iptables-legacy included)
/// hold a base chain on `hook`.
fn has_structured_base_chain(ruleset: &ForeignRuleset, hook: Hook) -> bool {
    ruleset.chains.iter().any(|chain| {
        matches!(chain.family.as_str(), "ip" | "ip6" | "inet")
            && chain.base.as_ref().is_some_and(|base| base.hook == hook)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CapturedFirewall, observe_captured_firewall};
    use manyfw_core::backend::{
        BackendKind, BackendMode, PlanApplicability, PlanOperation, Planner, PlannerInput,
    };
    use serde_json::json;

    const ALL: [Hook; 5] = [
        Hook::Input,
        Hook::Forward,
        Hook::Output,
        Hook::Prerouting,
        Hook::Postrouting,
    ];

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

    /// A capture of a host whose firewall state is `listing`: nf_tables
    /// iptables frontends that hold no table (their dumps are only the
    /// header and trailer), no iptables-legacy tables.
    fn capture(listing: &serde_json::Value, legacy: Option<(&str, &str)>) -> CapturedFirewall {
        let dump: &[u8] = b"# Generated by iptables-save v1.8.10 (nf_tables)\n# Completed\n";
        let mut outputs = std::collections::BTreeMap::from(
            [
                ("nft", serde_json::to_vec(listing).unwrap()),
                (
                    "nft --version",
                    b"nftables v1.1.3 (Commodore Bullmoose #4)".to_vec(),
                ),
                ("iptables-save", dump.to_vec()),
                ("ip6tables-save", dump.to_vec()),
                ("iptables", b"iptables v1.8.10 (nf_tables)".to_vec()),
                ("ip6tables", b"ip6tables v1.8.10 (nf_tables)".to_vec()),
                ("kernel", b"6.8.0".to_vec()),
            ]
            .map(|(key, value)| (key.to_owned(), value)),
        );
        let mut legacy_tables = [None, None];
        if let Some((table, dump)) = legacy {
            outputs.insert("iptables-legacy-save -c".into(), dump.as_bytes().to_vec());
            legacy_tables[0] = Some(vec![table.to_owned()]);
        }
        CapturedFirewall {
            outputs,
            legacy_tables,
            ..Default::default()
        }
    }

    fn observe(captured: &CapturedFirewall) -> BackendCapabilityObservation {
        observe_captured_firewall(captured)
            .capability_observations()
            .into_iter()
            .find(|candidate| candidate.observation.backend == BackendKind::Nftables)
            .unwrap()
    }

    fn bare() -> serde_json::Value {
        json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]})
    }

    fn base_chain(
        family: &str,
        table: &str,
        hook: serde_json::Value,
        prio: serde_json::Value,
    ) -> serde_json::Value {
        json!([
            {"table": {"family": family, "name": table, "handle": 1}},
            {"chain": {"family": family, "table": table, "name": "base", "handle": 2,
                "type": "filter", "hook": hook, "prio": prio, "policy": "accept"}}
        ])
    }

    fn with(entries: serde_json::Value) -> serde_json::Value {
        let mut listing = bare();
        listing["nftables"]
            .as_array_mut()
            .unwrap()
            .extend(entries.as_array().unwrap().clone());
        listing
    }

    /// The hooks the rule lists for a listing, with every probe accepted and
    /// legacy readable.
    fn bare_hooks(listing: &serde_json::Value) -> Vec<Hook> {
        let backend = observe(&capture(listing, None));
        hooks_without_foreign_chains(&backend.observation, listing, true, everything())
    }

    #[test]
    fn a_bare_host_has_every_hook_without_foreign_chains() {
        assert_eq!(bare_hooks(&bare()), ALL.to_vec());
    }

    #[test]
    fn each_hook_needs_the_probe_of_its_chain() {
        let listing = bare();
        let backend = observe(&capture(&listing, None));
        let hooks =
            |accepted| hooks_without_foreign_chains(&backend.observation, &listing, true, accepted);
        // The forward chain is the base of every probe.
        assert_eq!(hooks(ProbeScope::default()), vec![Hook::Forward]);
        assert_eq!(
            hooks(ProbeScope {
                input: true,
                ..Default::default()
            }),
            vec![Hook::Input, Hook::Forward]
        );
        assert_eq!(
            hooks(ProbeScope {
                output: true,
                ..Default::default()
            }),
            vec![Hook::Forward, Hook::Output]
        );
        assert_eq!(
            hooks(ProbeScope {
                nat: true,
                ..Default::default()
            }),
            vec![Hook::Forward, Hook::Prerouting, Hook::Postrouting]
        );
        // v2 and docker sources prove rules of the forward chain only.
        assert_eq!(
            hooks(ProbeScope {
                v2: true,
                docker_sources: true,
                ..Default::default()
            }),
            vec![Hook::Forward]
        );
    }

    #[test]
    fn a_foreign_base_chain_removes_exactly_its_hook() {
        for (hook, name) in [
            (Hook::Input, "input"),
            (Hook::Forward, "forward"),
            (Hook::Output, "output"),
            (Hook::Prerouting, "prerouting"),
            (Hook::Postrouting, "postrouting"),
        ] {
            for family in ["ip", "ip6", "inet"] {
                // Readable priority, and a priority nft listed by name (a
                // priority the planner cannot place).
                for prio in [json!(0), json!(-100), json!("mangle"), json!(null)] {
                    let listing = with(base_chain(family, "site", json!(name), prio.clone()));
                    let expected = ALL
                        .iter()
                        .copied()
                        .filter(|other| *other != hook)
                        .collect::<Vec<_>>();
                    assert_eq!(bare_hooks(&listing), expected, "{family} {name} {prio}");
                }
            }
        }
    }

    #[test]
    fn manyfw_s_own_verified_chains_are_not_foreign() {
        let own = |hook: &str, name: &str, prio: i32, kind: &str| {
            json!({"chain": {"family": "inet", "table": "manyfw", "name": name, "handle": 3,
                "type": kind, "hook": hook, "prio": prio, "policy": "accept"}})
        };
        let listing = with(json!([
            {"table": {"family": "inet", "name": "manyfw", "handle": 1, "comment": "manyfw-owner-v1"}},
            own("input", "input", -300, "filter"),
            own("forward", "forward", -300, "filter"),
            own("output", "output", -180, "filter"),
            own("prerouting", "dstnat", -110, "nat"),
            own("postrouting", "srcnat", 90, "nat"),
        ]));
        assert_eq!(bare_hooks(&listing), ALL.to_vec());
        // Another table of the same name in another family is foreign.
        let foreign = with(json!([
            {"table": {"family": "ip", "name": "manyfw", "handle": 1}},
            {"chain": {"family": "ip", "table": "manyfw", "name": "input", "handle": 3,
                "type": "filter", "hook": "input", "prio": -300, "policy": "accept"}},
        ]));
        assert!(!bare_hooks(&foreign).contains(&Hook::Input));
    }

    #[test]
    fn chains_of_other_families_and_regular_chains_do_not_make_a_hook_busy() {
        // netdev and bridge base chains are not on the IP hooks; a regular
        // chain has no hook. None of them holds a rule or a drop policy, so
        // the listing is still fully read.
        let listing = with(json!([
            {"table": {"family": "bridge", "name": "br", "handle": 1}},
            {"chain": {"family": "bridge", "table": "br", "name": "base", "handle": 2,
                "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
            {"table": {"family": "inet", "name": "site", "handle": 3}},
            {"chain": {"family": "inet", "table": "site", "name": "regular", "handle": 4}},
        ]));
        let hooks = bare_hooks(&listing);
        assert_eq!(hooks, ALL.to_vec());
    }

    /// H4: a foreign chain that has a base chain's type, priority or policy
    /// but no readable hook may sit on any hook, so it is neither a user
    /// chain nor a placed base chain; each layer refuses it on its own.
    #[test]
    fn a_chain_with_base_attributes_but_no_hook_is_unreadable_never_a_user_chain() {
        let site = json!({"table": {"family": "ip", "name": "site", "handle": 1}});
        let chain = |extra: serde_json::Value| {
            let mut chain = json!({"family": "ip", "table": "site", "name": "c", "handle": 2});
            chain
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "chain": chain })
        };
        for (label, attributes) in [
            (
                "a missing hook",
                json!({"type": "filter", "prio": 0, "policy": "drop"}),
            ),
            (
                "a null hook",
                json!({"type": "filter", "hook": null, "prio": 0, "policy": "drop"}),
            ),
            ("a type alone", json!({"type": "filter"})),
            ("a priority alone", json!({"prio": -100})),
            ("a policy alone", json!({"policy": "accept"})),
            (
                "a null priority and policy",
                json!({"hook": null, "prio": null, "policy": null}),
            ),
        ] {
            let listing = with(json!([site, chain(attributes)]));
            let backend = observe(&capture(&listing, None));
            // The structured reader: the listing is not fully read.
            assert!(
                !backend.observation.ruleset.as_ref().unwrap().fully_read(),
                "{label}: the chain must make the listing unreadable"
            );
            assert!(bare_hooks(&listing).is_empty(), "{label}");
            // The predicate alone (a reader that missed it): the chain is on
            // every hook.
            let entries = listing["nftables"].as_array().unwrap();
            for hook in ALL {
                assert!(has_ip_base_chain(entries, hook), "{label}: {hook:?}");
            }
        }
        // A genuine regular chain has none of them: the host stays bare.
        let regular = with(json!([site, chain(json!({}))]));
        let backend = observe(&capture(&regular, None));
        assert!(backend.observation.ruleset.as_ref().unwrap().fully_read());
        assert_eq!(bare_hooks(&regular), ALL.to_vec());
        for hook in ALL {
            assert!(!has_ip_base_chain(
                regular["nftables"].as_array().unwrap(),
                hook
            ));
        }
        // ManyFW's own chains are not foreign, whatever they hold.
        let own = with(json!([
            {"table": {"family": "inet", "name": "manyfw", "handle": 1,
                "comment": "manyfw-owner-v1"}},
            {"chain": {"family": "inet", "table": "manyfw", "name": "c", "handle": 2,
                "type": "filter", "prio": 0, "policy": "drop"}},
        ]));
        assert!(!has_ip_base_chain(
            own["nftables"].as_array().unwrap(),
            Hook::Input
        ));
    }

    #[test]
    fn a_listing_that_is_not_fully_read_proves_nothing() {
        // An unreadable statement in a foreign regular chain.
        let unreadable = with(json!([
            {"table": {"family": "ip", "name": "site", "handle": 1}},
            {"chain": {"family": "ip", "table": "site", "name": "regular", "handle": 2}},
            {"rule": {"family": "ip", "table": "site", "chain": "regular", "handle": 3,
                "expr": [{"xt": {"type": "match", "name": "recent"}}, {"accept": null}]}},
        ]));
        let backend = observe(&capture(&unreadable, None));
        assert!(
            !backend.observation.ruleset.as_ref().unwrap().fully_read(),
            "the fixture must hold an unreadable statement"
        );
        assert!(
            hooks_without_foreign_chains(&backend.observation, &unreadable, true, everything())
                .is_empty()
        );
        // A table of a family the analysis does not read, with a rule.
        let arp = with(json!([
            {"table": {"family": "arp", "name": "filter", "handle": 1}},
            {"chain": {"family": "arp", "table": "filter", "name": "input", "handle": 2,
                "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
        ]));
        assert!(bare_hooks(&arp).is_empty());
        // No structured ruleset at all.
        let mut backend = observe(&capture(&bare(), None));
        backend.observation.ruleset = None;
        assert!(
            hooks_without_foreign_chains(&backend.observation, &bare(), true, everything())
                .is_empty()
        );
        // A listing that is not a ruleset.
        let backend = observe(&capture(&bare(), None));
        assert!(
            hooks_without_foreign_chains(
                &backend.observation,
                &json!({"other": []}),
                true,
                everything()
            )
            .is_empty()
        );
    }

    #[test]
    fn iptables_legacy_must_be_inactive_or_readable_without_a_table_on_the_hook() {
        let listing = bare();
        // Active and readable: its built-in chains are base chains.
        let dump =
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
        let captured = capture(&listing, Some(("filter", dump)));
        assert!(captured.legacy().limitations.is_empty());
        let backend = observe(&captured);
        assert_eq!(
            hooks_without_foreign_chains(&backend.observation, &listing, true, everything()),
            vec![Hook::Prerouting, Hook::Postrouting]
        );
        // Only a nat table: prerouting and postrouting are busy instead.
        let nat = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n";
        let captured = capture(&listing, Some(("nat", nat)));
        let backend = observe(&captured);
        assert_eq!(
            hooks_without_foreign_chains(&backend.observation, &listing, true, everything()),
            vec![Hook::Forward]
        );
        // Active but unreadable: the read says so, and nothing is proved.
        let mut unreadable = capture(&listing, Some(("filter", dump)));
        unreadable.outputs.remove("iptables-legacy-save -c");
        let limitations = unreadable.legacy().limitations;
        assert!(!limitations.is_empty(), "{limitations:?}");
        let backend = observe(&unreadable);
        assert!(
            hooks_without_foreign_chains(
                &backend.observation,
                &listing,
                limitations.is_empty(),
                everything()
            )
            .is_empty()
        );
    }

    /// The projection is what a producer or the product turns into a plan:
    /// a bare host with every probe accepted plans INPUT and OUTPUT rules,
    /// and takes none of that away without the facts.
    #[test]
    fn a_bare_host_projects_into_an_applicable_input() {
        let policy = manyfw_core::parse_and_normalize(
            "version = 2\ndefault_action = \"allow\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n[[rules]]\nid = \"ssh\"\nsource = \"zone:lan\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n\n[[rules]]\nid = \"no-smtp\"\nsource = \"host:self\"\ndestination = \"any\"\nprotocol = \"tcp\"\nports = [25]\naction = \"deny\"\npriority = 20\n",
        )
        .unwrap()
        .policy;
        let plan = |facts: &ObservedFacts| {
            let mut backend = observe(&capture(&bare(), None));
            project_observed_facts(&mut backend, facts);
            let input = PlannerInput {
                policy: policy.clone(),
                observation: manyfw_core::fixtures::empty_snapshot(),
                backend,
            };
            (Planner::plan(&input), input)
        };
        let backend = observe(&capture(&bare(), None));
        let facts = ObservedFacts {
            proved: ProvedFacts {
                forward_probe: true,
                v2_probe: true,
                ..Default::default()
            },
            owned_table: OwnedTableState::Absent,
            bare_hooks: hooks_without_foreign_chains(
                &backend.observation,
                &bare(),
                true,
                everything(),
            ),
            input_probe: true,
        };
        let (planned, input) = plan(&facts);
        assert_eq!(
            planned.applicability,
            PlanApplicability::Applicable,
            "{:?}",
            planned.unknowns
        );
        assert_eq!(input.backend.observation.mode, BackendMode::NativeNftables);
        assert!(planned.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule { path: manyfw_core::backend::PacketPath::Input, managed_resource: Some(name), .. }
                if name == "manyfw-input-v4"
        )));
        assert!(planned.operations.iter().any(|operation| matches!(
            operation,
            PlanOperation::EnsureRule {
                path: manyfw_core::backend::PacketPath::Output,
                ..
            }
        )));
        manyfw_core::transaction::TransactionPlan::from_planner_input(
            &input,
            "tx".into(),
            "domain".into(),
            "fingerprint".into(),
            10,
        )
        .unwrap();
        // Without the hook evidence the same host is refused as before.
        let (blocked, _) = plan(&ObservedFacts {
            bare_hooks: Vec::new(),
            ..facts.clone()
        });
        assert!(matches!(
            blocked.applicability,
            PlanApplicability::Blocked { .. }
        ));
        // Without the forward probe no capability is established.
        let (blocked, _) = plan(&ObservedFacts {
            proved: ProvedFacts::default(),
            ..facts.clone()
        });
        assert!(matches!(
            blocked.applicability,
            PlanApplicability::Blocked { .. }
        ));
        // The v1 projection of the same proved facts is what the harness
        // always produced: no typed state, no hook evidence.
        let mut harness = observe(&capture(&bare(), None));
        project_proved_facts(&mut harness, &facts.proved);
        assert!(harness.observation.owned_table.is_none());
        assert!(harness.observation.hooks_without_foreign_chains.is_empty());
    }
}
