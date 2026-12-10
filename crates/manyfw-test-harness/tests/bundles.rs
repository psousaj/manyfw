//! Every bundle the KVM suites generate with `input-apply-bundle` must reach
//! a guarded transaction. KVM run 47352271698 (packet-verdicts) failed with
//! "transaction is not in an applicable state": since issue #63 a plan names
//! unknown plan-time local-source families in `unknowns`, and the transaction
//! gate refused every plan with an unknown. These synthetic snapshots do not
//! observe the guest, so those families stay unknown (honestly: the planner
//! analysed every allowed source of them, and Apply re-derives the local
//! sources live); they must not keep the bundle from being applied.

use manyfw_core::backend::{DiagnosticPlan, PlanApplicability, Planner, PlannerInput};
use manyfw_core::transaction::{TransactionError, TransactionPlan};
use std::process::Command;

fn bundle(arguments: &[&str]) -> (PlannerInput, DiagnosticPlan) {
    let output = Command::new(env!("CARGO_BIN_EXE_input-apply-bundle"))
        .args(arguments)
        .env("MANYFW_TEST_NFT_VERSION", "1.0.9")
        .env("MANYFW_TEST_KERNEL_VERSION", "6.8.0")
        .output()
        .expect("input-apply-bundle runs");
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    (
        serde_json::from_value(value["input"].clone()).unwrap(),
        serde_json::from_value(value["plan"].clone()).unwrap(),
    )
}

/// Apply's conversion: the planner path, which recomputes the plan from the
/// input and sets aside only its own local-source advisories.
fn convert(input: &PlannerInput) -> Result<(TransactionPlan, DiagnosticPlan), TransactionError> {
    TransactionPlan::from_planner_input(
        input,
        "mfw-test".into(),
        "manyfw-test".into(),
        "fingerprint".into(),
        60,
    )
}

#[track_caller]
fn assert_applies(label: &str, input: &PlannerInput) -> DiagnosticPlan {
    let plan = Planner::plan(input);
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{label}: {:#?}",
        plan.unknowns
    );
    // Every unknown is the rendering of one of the planner's own typed
    // local-source advisories.
    let rendered = plan
        .local_source_advisories
        .iter()
        .map(|advisory| advisory.rendered())
        .collect::<Vec<_>>();
    assert!(
        plan.unknowns
            .iter()
            .all(|unknown| rendered.contains(unknown)),
        "{label}: {:#?}",
        plan.unknowns
    );
    match convert(input) {
        Ok((_, planned)) => assert_eq!(planned, plan, "{label}"),
        Err(error) => panic!(
            "{label}: {error}: {:?}",
            TransactionPlan::planner_refusal_reasons(input)
        ),
    }
    // The raw converter takes a plan as given: an advisory blocks it.
    if !plan.unknowns.is_empty() {
        assert!(
            matches!(
                TransactionPlan::from_diagnostic_plan(
                    &plan,
                    "mfw-test".into(),
                    "manyfw-test".into(),
                    "fingerprint".into(),
                    60,
                ),
                Err(TransactionError::InvalidState)
            ),
            "{label}"
        );
    }
    plan
}

#[test]
fn every_kvm_bundle_reaches_a_transaction() {
    // The modes production-recovery, apply-confirmation, openrc-recovery and
    // packet-verdicts generate. (`unsupported`, an interface pattern, also
    // reaches a transaction; Apply's backend validation refuses it.)
    for arguments in [
        &[][..],
        &["ipv6"],
        &["unsupported"],
        &["ssh", "10.0.2.2"],
        &["timeout"],
        &["host-binding-v4"],
        &["host-binding-v6"],
        &[
            "issue55-allow",
            "10.0.2.2/32",
            "22",
            "10.0.2.15",
            "-",
            "deny",
        ],
        &[
            "issue55-allow",
            "10.0.2.2/32",
            "18081",
            "10.0.2.15",
            "-",
            "allow",
        ],
        &[
            "issue55-allow",
            "10.0.2.2/32",
            "65436",
            "10.0.2.15",
            "-",
            "allow",
        ],
        &[
            "issue55-allow",
            "10.0.2.2/32",
            "22,65436",
            "10.0.2.15",
            "-",
            "deny",
        ],
    ] {
        let (input, plan) = bundle(arguments);
        assert_eq!(assert_applies(&format!("{arguments:?}"), &input), plan);
    }
}

#[test]
fn packet_suite_allow_bundles_reach_a_transaction() {
    // issue24-linux-packet-guest.py `bundle(action='Allow')` on the seed: the
    // plan of `legacy_active_refusal` and the suite's other allows, whose
    // Apply then analyses the target namespace's live rules (the m24
    // masquerade, the legacy drop) with its live local sources.
    let (seed, _) = bundle(&[]);
    for (protocol, subnet) in [
        (manyfw_core::Protocol::Tcp, "192.0.2.2/32"),
        (manyfw_core::Protocol::Udp, "192.0.2.2/32"),
        (manyfw_core::Protocol::Icmpv6, "fd24::2/128"),
    ] {
        let mut input = seed.clone();
        input.policy.default_action = manyfw_core::Action::Allow;
        input.policy.zones = std::collections::BTreeMap::from([(
            "peer".to_owned(),
            manyfw_core::Zone {
                interfaces: Vec::new(),
                subnets: vec![subnet.parse().unwrap()],
            },
        )]);
        let rule = &mut input.policy.rules[0];
        rule.id = "issue24-packet".into();
        rule.source = manyfw_core::Selector::Zone("peer".into());
        rule.protocol = protocol;
        rule.action = manyfw_core::Action::Allow;
        if matches!(protocol, manyfw_core::Protocol::Icmpv6) {
            rule.ports = manyfw_core::PortScope::NotApplicable;
        }
        let plan = assert_applies(&format!("{protocol:?} allow"), &input);
        // The unknown local sources are named, not hidden.
        assert!(
            !plan.local_source_advisories.is_empty(),
            "{:#?}",
            plan.unknowns
        );
    }
}

#[test]
fn production_recovery_legacy_allow_reaches_a_transaction() {
    // production-recovery `legacy_readable_nonconflicting_apply`: the
    // default seed's rule flipped to Allow, planned on the guest; Apply then
    // analyses the live legacy drop on tcp/65499 and must confirm.
    let (mut input, _) = bundle(&[]);
    assert_eq!(input.policy.rules.len(), 1);
    input.policy.rules[0].action = manyfw_core::Action::Allow;
    assert_applies("legacy readable allow", &input);
}

/// Bundles that `input-apply-bundle issue55-allow 10.0.2.2/32 <port>
/// 10.0.2.15 - <default>` generated at b54686e, the commit before policy
/// schema v2 (#65 stage 1). Their zone lists only subnets: a planner input
/// zone without interfaces matches by subnet only. v1 TOML cannot express
/// that zone, but hand-built planner inputs and the KVM harness bundles have
/// always used it, so this build must still plan and convert them unchanged.
#[test]
fn base_generated_v1_subnet_only_zone_bundles_still_convert() {
    for (label, fixture) in [
        (
            "deny default",
            include_str!("fixtures/base-v1-subnet-only-zone-deny.json"),
        ),
        (
            "allow default",
            include_str!("fixtures/base-v1-subnet-only-zone-allow.json"),
        ),
    ] {
        let value: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let input: PlannerInput = serde_json::from_value(value["input"].clone()).unwrap();
        let base_plan: DiagnosticPlan = serde_json::from_value(value["plan"].clone()).unwrap();
        assert_eq!(input.policy.version, 1, "{label}");
        let zone = &input.policy.zones["loopback"];
        assert!(
            zone.interfaces.is_empty() && !zone.subnets.is_empty(),
            "{label}"
        );
        // The v1 input serializes exactly as the base build wrote it, so its
        // input fingerprint is unchanged.
        assert_eq!(
            serde_json::to_value(&input).unwrap(),
            value["input"],
            "{label}"
        );
        // This build computes the base build's plan, byte for byte, with one
        // intended exception (owner decision, 2026-12-09): a deny default
        // closes INPUT for both families, so the plan of a v1 policy whose
        // rules name IPv4 subnets only gains the IPv6 INPUT default and
        // nothing else (the allow default has none, and is unchanged).
        let plan = Planner::plan(&input);
        let base_plan = if label == "deny default" {
            let mut expected = base_plan;
            // ...and the explanation of the default's exceptions names the
            // DHCPv6 server replies the IPv6 baseline now accepts (chains-v12).
            for explanation in &mut expected.explanations {
                if explanation.starts_with("managed INPUT default-deny exceptions:") {
                    *explanation = manyfw_core::backend::MANAGED_DEFAULT_DENY_EXPLANATION.into();
                }
            }
            expected
                .operations
                .push(manyfw_core::backend::PlanOperation::SetManagedDefault {
                    path: manyfw_core::backend::PacketPath::Input,
                    action: manyfw_core::Action::Deny,
                    family: manyfw_core::backend::AddressFamily::Ipv6,
                    managed_resource: Some("manyfw-input-v6".into()),
                });
            expected
        } else {
            assert_eq!(
                serde_json::to_value(&plan).unwrap(),
                value["plan"],
                "{label}"
            );
            base_plan
        };
        assert_eq!(plan, base_plan, "{label}");
        assert!(base_plan.matches_input(&input), "{label}");
        // ...and it still converts into a transaction whose rule matches by
        // subnet only.
        let (transaction, planned) =
            convert(&input).unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(planned, base_plan, "{label}");
        transaction.validate_for_execution().unwrap();
        assert!(
            transaction.operations.iter().any(|operation| matches!(
                &operation.planned_operation,
                Some(manyfw_core::backend::PlanOperation::EnsureRule {
                    source_interfaces,
                    source_subnets,
                    ..
                }) if source_interfaces.is_empty() && !source_subnets.is_empty()
            )),
            "{label}"
        );
    }
}
