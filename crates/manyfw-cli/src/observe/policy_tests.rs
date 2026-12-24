//! `plan --observe` and `apply -f <policy>` over injected sources: the one
//! pipeline of both (observe, enrich, plan, bind) and the file it reads.

use super::tests::{Fake, captured_listing};
use super::*;
use serde_json::json;

const POLICY: &str = "version = 2\ndefault_action = \"allow\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n[[rules]]\nid = \"ssh\"\nsource = \"zone:lan\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n\n[[rules]]\nid = \"no-smtp\"\nsource = \"host:self\"\ndestination = \"any\"\nprotocol = \"tcp\"\nports = [25]\naction = \"deny\"\npriority = 20\n";

fn policy() -> manyfw_core::NormalizedPolicy {
    manyfw_core::parse_and_normalize(POLICY).unwrap().policy
}

fn bare_fake() -> Fake {
    Fake::new(captured_listing(
        &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
    ))
}

#[test]
fn the_probe_scope_follows_what_the_policy_needs() {
    let scope = |text: &str| probe_scope(&manyfw_core::parse_and_normalize(text).unwrap().policy);
    // Every plan writes the input chain, and the forward chain is always probed.
    let v1 = scope("version = 1\ndefault_action = \"allow\"\n");
    assert_eq!(
        v1,
        ProbeScope {
            input: true,
            ..Default::default()
        }
    );
    assert_eq!(
        probe_scope(&policy()),
        ProbeScope {
            input: true,
            v2: true,
            output: true,
            ..Default::default()
        }
    );
    let nat = scope(
        "version = 2\ndefault_action = \"allow\"\n\n[[nat]]\nid = \"egress\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n",
    );
    assert!(nat.nat && nat.v2 && !nat.output && !nat.docker_sources);
}

#[test]
fn an_observed_policy_becomes_the_bundle_plan_input_prints_and_apply_runs() {
    let fake = bare_fake();
    let (bundle, reasons) = crate::plan_observe_output(&fake, policy(), false).unwrap();
    assert!(reasons.is_empty(), "{reasons:?}");
    // The owned state is read before anything else, and read once.
    assert_eq!(
        fake.calls(),
        [
            "is_root",
            "owned_state_binding",
            "capture",
            "probe",
            "docker",
            "host"
        ]
    );
    // The shape `plan --input` prints: input and plan, no binding.
    let object = bundle.as_object().unwrap();
    assert_eq!(
        object.keys().map(String::as_str).collect::<Vec<_>>(),
        ["input", "plan"]
    );
    assert_eq!(bundle["plan"]["applicability"], json!("Applicable"));
    assert_eq!(
        bundle["input"]["backend"]["observation"]["owned_table"],
        json!("absent")
    );
    // Unbound, Apply refuses it (it never binds implicitly)...
    let error = crate::parse_apply_bundle(&serde_json::to_vec(&bundle).unwrap())
        .err()
        .expect("an unbound bundle is refused");
    assert!(error.contains("lacks an owned-state binding"), "{error}");
    // ...and `plan --bind` binds it to the digest read before the observation.
    let (bound, _) = crate::plan_observe_output(&bare_fake(), policy(), true).unwrap();
    let (parsed, binding) =
        crate::parse_apply_bundle(&serde_json::to_vec(&bound).unwrap()).unwrap();
    assert_eq!(binding, "absent");
    assert_eq!(
        parsed.plan,
        serde_json::from_value(bound["plan"].clone()).unwrap()
    );
}

#[test]
fn the_in_memory_bundle_of_apply_passes_the_existing_admission() {
    let fake = bare_fake();
    let bytes = crate::policy_bundle_bytes(&fake, policy()).unwrap();
    // The binding comes from the read that preceded the observation.
    assert_eq!(
        &fake.calls()[..3],
        ["is_root", "owned_state_binding", "capture"]
    );
    let (bundle, binding) = crate::parse_apply_bundle(&bytes).unwrap();
    assert_eq!(binding, "absent");
    // It converts to the transaction Apply runs, exactly as a bundle file.
    manyfw_core::transaction::TransactionPlan::from_planner_input(
        &bundle.input,
        "mfw-test".into(),
        "domain".into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    // The same bytes a `plan --observe --bind` file holds.
    let (bound, _) = crate::plan_observe_output(&bare_fake(), policy(), true).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        bound
    );
}

#[test]
fn apply_reads_a_bundle_file_without_observing_and_a_policy_file_by_observing() {
    let fake = bare_fake();
    let bundle = crate::policy_bundle_bytes(&fake, policy()).unwrap();
    // A bundle (here with a byte-order mark and leading blanks) is never
    // observed: the sources are not touched.
    let untouched = bare_fake();
    let mut file = b"\xEF\xBB\xBF \n\t".to_vec();
    file.extend_from_slice(&bundle);
    let (_, binding, source) = crate::read_apply_input(&file, &untouched).unwrap();
    assert_eq!((binding.as_str(), source), ("absent", "bundle"));
    assert!(untouched.calls().is_empty());
    // A policy is.
    let observed = bare_fake();
    let (_, _, source) = crate::read_apply_input(POLICY.as_bytes(), &observed).unwrap();
    assert_eq!(source, "policy");
    assert_eq!(observed.calls().len(), 6);
}

#[test]
fn a_blocked_plan_is_reported_by_plan_and_refused_by_apply() {
    // A rule naming a Docker identity nobody runs: the plan is blocked.
    let blocked = manyfw_core::parse_and_normalize(&format!(
        "{POLICY}\n[[rules]]\nid = \"to-web\"\nsource = \"cidr:198.51.100.0/24\"\ndestination = \"docker:web\"\nprotocol = \"tcp\"\nports = [80]\naction = \"deny\"\npriority = 30\n"
    ))
    .unwrap()
    .policy;
    // `plan --observe` still emits the bundle, with the reasons.
    let (bundle, reasons) =
        crate::plan_observe_output(&bare_fake(), blocked.clone(), true).unwrap();
    assert!(!reasons.is_empty());
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("Docker target web is unresolved")),
        "{reasons:?}"
    );
    assert!(bundle["plan"]["applicability"]["Blocked"].is_object());
    assert!(bundle.get("owned_state_binding").is_some());
    // Apply refuses it, naming the planner, and nothing is bound.
    let error = crate::policy_bundle_bytes(&bare_fake(), blocked).unwrap_err();
    assert!(error.starts_with("planner refused: "), "{error}");
    assert!(error.contains("Docker target web is unresolved"), "{error}");
}

#[test]
fn every_refused_step_names_itself_and_never_emits_a_bundle() {
    // Not root: nothing is read, and the diagnostic carries the text.
    let mut fake = bare_fake();
    fake.root = false;
    let error = crate::plan_observe_output(&fake, policy(), true).unwrap_err();
    assert!(error.starts_with("observation: "), "{error}");
    assert!(error.contains(nft_apply::ROOT_REQUIRED));
    assert_eq!(fake.calls(), ["is_root"]);
    // The observation fails.
    let mut fake = bare_fake();
    fake.captured = Err(ObserveError("the firewall state cannot be captured".into()));
    let error = crate::policy_bundle_bytes(&fake, policy()).unwrap_err();
    assert_eq!(error, "observation: the firewall state cannot be captured");
    // The capability probe fails.
    let mut fake = bare_fake();
    fake.probe = Err(ObserveError(
        "live nftables capability probe failed: unsupported".into(),
    ));
    for error in [
        crate::policy_bundle_bytes(&fake, policy()).unwrap_err(),
        crate::plan_observe_output(&fake, policy(), false).unwrap_err(),
    ] {
        assert_eq!(
            error,
            "capability probe: live nftables capability probe failed: unsupported"
        );
    }
}

#[test]
fn a_file_that_is_neither_a_bundle_nor_a_policy_is_refused_with_both_errors() {
    use crate::{ApplyInput, classify_apply_input};
    let kind = |bytes: &[u8]| match classify_apply_input(bytes).unwrap() {
        ApplyInput::Bundle(_) => "bundle",
        ApplyInput::Policy(_) => "policy",
    };
    // A bundle starts with `{`, after a byte-order mark and blanks.
    assert_eq!(kind(b"{\"input\":1}"), "bundle");
    assert_eq!(kind(b"\xEF\xBB\xBF\r\n  {\"input\":1}"), "bundle");
    // Even a broken one: it is read as a bundle and refused as one.
    assert_eq!(kind(b"{ not json"), "bundle");
    // A TOML policy, with a comment first, a byte-order mark, or neither.
    let policy = "version = 1\ndefault_action = \"allow\"\n";
    assert_eq!(kind(policy.as_bytes()), "policy");
    assert_eq!(
        kind(format!("# my firewall\n\n{policy}").as_bytes()),
        "policy"
    );
    assert_eq!(
        kind(
            [b"\xEF\xBB\xBF".as_slice(), policy.as_bytes()]
                .concat()
                .as_slice()
        ),
        "policy"
    );
    assert_eq!(kind(format!("\n\n   {policy}").as_bytes()), "policy");
    // Neither: both readings are reported.
    for (label, bytes) in [
        ("empty", &b""[..]),
        ("blank", b"  \n\t\n"),
        ("a BOM only", b"\xEF\xBB\xBF"),
        ("a JSON array", b"[{\"input\":1}]"),
        ("a JSON string", b"\"hello\""),
        ("not a policy", b"hello = [world\n"),
        ("a policy with an unknown field", b"unexpected = true\n"),
        ("binary", &[0xff, 0xfe, 0x00][..]),
    ] {
        let Err(error) = classify_apply_input(bytes) else {
            panic!("{label} was not refused");
        };
        assert!(
            error.contains("neither a planner bundle nor a TOML policy")
                && error.contains("as a bundle: ")
                && error.contains("; as a policy: "),
            "{label}: {error}"
        );
    }
}

#[test]
fn operations_are_listed_by_owned_chain() {
    let nat = format!(
        "{POLICY}\n[[nat]]\nid = \"egress\"\nchain = \"srcnat\"\naction = \"masquerade\"\nsource = \"cidr:10.8.0.0/24\"\ndestination = \"any\"\npriority = 10\n"
    );
    let observed = plan_policy(
        &bare_fake(),
        manyfw_core::parse_and_normalize(&nat).unwrap().policy,
    )
    .unwrap();
    let chains = crate::operations_by_chain(&observed.plan);
    assert_eq!(
        chains.keys().copied().collect::<Vec<_>>(),
        ["input", "output", "srcnat"]
    );
    assert!(
        chains["input"].contains(&"rule ssh: allow (Ipv4)".to_owned()),
        "{chains:?}"
    );
    assert!(
        chains["input"]
            .iter()
            .any(|line| line.starts_with("connection state"))
    );
    assert!(
        chains["output"].contains(&"rule no-smtp: deny (Ipv6)".to_owned()),
        "{chains:?}"
    );
    assert_eq!(chains["srcnat"], ["translation egress"]);
    // A deny default is listed on the input chain it governs.
    let deny = manyfw_core::parse_and_normalize(
        &POLICY.replace("default_action = \"allow\"", "default_action = \"deny\""),
    )
    .unwrap()
    .policy;
    let denied = plan_policy(&bare_fake(), deny).unwrap();
    let chains = crate::operations_by_chain(&denied.plan);
    assert!(
        chains["input"]
            .iter()
            .any(|line| line.starts_with("default deny")),
        "{chains:?}"
    );
}

/// H2 (cross-family audit): an iptables frontend that FAILED to dump one
/// family leaves that family's rules unobserved, whichever backend candidate
/// the product selects. The other family's dump being empty and versioned
/// must not hide it, and the probe must not mark the family supported.
#[test]
fn a_failed_iptables_family_is_carried_into_the_product_candidate_both_pairings() {
    use manyfw_linux::FirewallObservationError;
    let bare = json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]});
    for (program, family) in [
        ("ip6tables-save", manyfw_core::backend::AddressFamily::Ipv6),
        ("iptables-save", manyfw_core::backend::AddressFamily::Ipv4),
    ] {
        let failed = |captured: &mut manyfw_linux::CapturedFirewall| {
            captured.outputs.remove(program);
            captured.failures.insert(
                program.to_owned(),
                FirewallObservationError::Failed {
                    program: if program == "iptables-save" {
                        "iptables-save"
                    } else {
                        "ip6tables-save"
                    },
                    code: Some(1),
                },
            );
        };
        let malformed = |captured: &mut manyfw_linux::CapturedFirewall| {
            captured
                .outputs
                .insert(program.to_owned(), b"*filter\nnot a dump\n".to_vec());
        };
        let denied = |captured: &mut manyfw_linux::CapturedFirewall| {
            captured.outputs.remove(program);
            captured.failures.insert(
                program.to_owned(),
                FirewallObservationError::PermissionDenied,
            );
        };
        for (label, spoil) in [
            ("failed", &failed as &dyn Fn(&mut _)),
            ("malformed", &malformed),
            ("permission denied", &denied),
        ] {
            let mut captured = captured_listing(&bare);
            spoil(&mut captured);
            let observed = plan_policy(&Fake::new(captured), policy()).unwrap();
            let carried = observed.input.backend.family_limitations.get(&family);
            assert!(
                carried.is_some_and(|limits| !limits.is_empty()),
                "{program} {label}: {:?}",
                observed.input.backend.family_limitations
            );
            // The other family is untouched.
            let other = match family {
                manyfw_core::backend::AddressFamily::Ipv4 => {
                    manyfw_core::backend::AddressFamily::Ipv6
                }
                manyfw_core::backend::AddressFamily::Ipv6 => {
                    manyfw_core::backend::AddressFamily::Ipv4
                }
            };
            assert!(
                !observed
                    .input
                    .backend
                    .family_limitations
                    .contains_key(&other),
                "{program} {label}"
            );
            // The plan is blocked for it, never silently applicable.
            assert!(
                !observed.refusal_reasons().is_empty(),
                "{program} {label}: the plan must be blocked"
            );
        }
        // An iptables frontend that is not installed has no rules to show:
        // nothing is carried and the host stays plannable.
        let mut captured = captured_listing(&bare);
        captured.outputs.remove(program);
        captured.failures.insert(
            program.to_owned(),
            FirewallObservationError::Unavailable {
                program: if program == "iptables-save" {
                    "iptables-save"
                } else {
                    "ip6tables-save"
                },
            },
        );
        let observed = plan_policy(&Fake::new(captured), policy()).unwrap();
        assert!(
            !observed
                .input
                .backend
                .family_limitations
                .contains_key(&family),
            "{program}: an absent frontend is no limitation"
        );
    }
    // Control: both dumps empty and versioned.
    let observed = plan_policy(&bare_fake(), policy()).unwrap();
    assert!(observed.input.backend.family_limitations.is_empty());
    assert!(observed.refusal_reasons().is_empty());
}

/// M5: a schema v1 policy whose INPUT zone source has exact interfaces needs
/// the interface-match capability, which the accepted INPUT probe (an
/// `iifname` match in ManyFW's input chain) proves; the v2 probe is not
/// needed for it, and a v1 policy gets nothing else from it.
#[test]
fn a_v1_input_zone_source_with_exact_interfaces_is_planned_on_the_input_probe() {
    let v1 = manyfw_core::parse_and_normalize(
        "version = 1\ndefault_action = \"deny\"\n\n[zones.lan]\ninterfaces = [\"eth0\"]\n\n[[rules]]\nid = \"ssh\"\nsource = \"zone:lan\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n",
    )
    .unwrap()
    .policy;
    let fake = bare_fake();
    // Only the INPUT probe (no v2 probe) is requested for a v1 policy.
    assert!(!probe_scope(&v1).v2 && probe_scope(&v1).input);
    let observed = plan_policy(&fake, v1.clone()).unwrap();
    assert_eq!(
        observed.input.backend.capabilities.interface_matching,
        manyfw_core::backend::CapabilityState::Supported
    );
    assert!(
        observed.refusal_reasons().is_empty(),
        "{:?}",
        observed.refusal_reasons()
    );
    assert!(matches!(
        observed.plan.applicability,
        manyfw_core::backend::PlanApplicability::Applicable
    ));
    // The capability is the probe's: without an accepted INPUT probe it
    // stays unknown (checked at the projection).
    let mut backend = observed.input.backend.clone();
    backend.capabilities.interface_matching = manyfw_core::backend::CapabilityState::Unknown;
    let mut facts = manyfw_linux::ObservedFacts {
        proved: manyfw_linux::ProvedFacts {
            forward_probe: true,
            ..Default::default()
        },
        owned_table: manyfw_core::backend::OwnedTableState::Absent,
        bare_hooks: Vec::new(),
        input_probe: false,
    };
    manyfw_linux::project_observed_facts(&mut backend, &facts);
    assert_eq!(
        backend.capabilities.interface_matching,
        manyfw_core::backend::CapabilityState::Unknown
    );
    facts.input_probe = true;
    manyfw_linux::project_observed_facts(&mut backend, &facts);
    assert_eq!(
        backend.capabilities.interface_matching,
        manyfw_core::backend::CapabilityState::Supported
    );
    // Without the forward probe (the base of every probe) nothing is proved.
    let mut backend = observed.input.backend.clone();
    backend.capabilities.interface_matching = manyfw_core::backend::CapabilityState::Unknown;
    facts.proved.forward_probe = false;
    manyfw_linux::project_observed_facts(&mut backend, &facts);
    assert_eq!(
        backend.capabilities.interface_matching,
        manyfw_core::backend::CapabilityState::Unknown
    );
}

/// An Alpine host with no iptables installed at all.
fn without_iptables(listing: &serde_json::Value) -> manyfw_linux::CapturedFirewall {
    let mut captured = captured_listing(listing);
    for program in ["iptables-save", "ip6tables-save", "iptables", "ip6tables"] {
        captured.outputs.remove(program);
    }
    captured.set_xtables_tools_absent(true);
    captured
}

/// ADR-0007 D9 end to end: a host without iptables is plannable; one that may
/// still hold xtables rules is not.
#[test]
fn a_host_without_iptables_is_plannable_unless_xtables_rules_may_exist() {
    let bare = json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]});
    let observed = plan_policy(&Fake::new(without_iptables(&bare)), policy()).unwrap();
    assert!(
        observed.refusal_reasons().is_empty(),
        "{:?}",
        observed.refusal_reasons()
    );
    assert!(
        !observed
            .plan
            .unknowns
            .iter()
            .any(|text| text.contains("iptables address family"))
    );

    // Not proven absent: the refusal of the first hosted KVM run.
    let mut unproven = without_iptables(&bare);
    unproven.set_xtables_tools_absent(false);
    let observed = plan_policy(&Fake::new(unproven), policy()).unwrap();
    assert!(
        observed
            .plan
            .unknowns
            .iter()
            .any(|text| text == "neither iptables address family was completely observed")
    );
    assert!(!observed.refusal_reasons().is_empty());

    // Rules iptables-nft left behind: unknown, as without a dump.
    let leftover = json!({"nftables": [
        {"metainfo": {"version": "1.1.3"}},
        {"table": {"family": "ip", "name": "filter"}},
        {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
        {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "handle": 2,
                  "expr": [{"xt": {"type": "match", "name": "conntrack"}}, {"drop": null}]}}
    ]});
    let observed = plan_policy(&Fake::new(without_iptables(&leftover)), policy()).unwrap();
    let reasons = format!("{:?}", observed.refusal_reasons());
    assert!(
        reasons.contains("may conflict with foreign rule"),
        "{reasons}"
    );
}

/// The real captures of UFW, firewalld and a hand-written drop chain: each is
/// refused with its owner reason and the plain-words reason.
#[test]
fn captured_foreign_input_chains_are_refused_in_plain_words() {
    use super::tests::{SHAPES, captured_shape};
    for (name, resource, manager) in [
        ("ufw-with-docker-iptables", "filter/INPUT", "ufw"),
        (
            "firewalld-with-docker-iptables",
            "firewalld/filter_INPUT",
            "firewalld",
        ),
        (
            "foreign-input-drop",
            "issue55_foreign/input",
            "unrecognized manager",
        ),
    ] {
        let shape = SHAPES.iter().find(|shape| shape.name == name).unwrap();
        let observed = plan_policy(&Fake::new(captured_shape(shape)), policy()).unwrap();
        let reasons = observed.refusal_reasons().join("; ");
        assert!(
            reasons.contains(&format!(
                "Ownership {{ resource: \"{resource}\", owner: Unknown }}"
            )),
            "{name}: {reasons}"
        );
        assert!(
            reasons
                .contains("one-step Apply is not supported beside another manager's INPUT chain ("),
            "{name}: {reasons}"
        );
        assert!(
            reasons.contains(&format!("{manager}: {resource}")),
            "{name}: {reasons}"
        );
    }
    // No foreign INPUT chain, no such reason.
    let observed = plan_policy(&bare_fake(), policy()).unwrap();
    assert!(observed.refusal_reasons().is_empty());
}
