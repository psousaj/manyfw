//! Every bundle the KVM suites generate with `input-apply-bundle` must reach
//! a guarded transaction. KVM run 47352271698 (packet-verdicts) failed with
//! "transaction is not in an applicable state": since issue #63 a plan names
//! unknown plan-time local-source families in `unknowns`, and the transaction
//! gate refused every plan with an unknown. These synthetic snapshots do not
//! observe the guest, so those families stay unknown (honestly: the planner
//! analysed every allowed source of them, and Apply re-derives the local
//! sources live); they must not keep the bundle from being applied.

use manyfw_core::backend::{
    DiagnosticPlan, PlanApplicability, Planner, PlannerInput, is_plan_time_local_sources_unknown,
};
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

fn convert(plan: &DiagnosticPlan) -> Result<TransactionPlan, TransactionError> {
    TransactionPlan::from_diagnostic_plan(
        plan,
        "mfw-test".into(),
        "manyfw-test".into(),
        "fingerprint".into(),
        60,
    )
}

#[track_caller]
fn assert_applies(label: &str, plan: &DiagnosticPlan) {
    assert_eq!(
        plan.applicability,
        PlanApplicability::Applicable,
        "{label}: {:#?}",
        plan.unknowns
    );
    assert!(
        plan.unknowns
            .iter()
            .all(|unknown| is_plan_time_local_sources_unknown(unknown)),
        "{label}: {:#?}",
        plan.unknowns
    );
    if let Err(error) = convert(plan) {
        panic!(
            "{label}: {error}: {:?}",
            TransactionPlan::refusal_reasons(plan)
        );
    }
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
        let (_, plan) = bundle(arguments);
        assert_applies(&format!("{arguments:?}"), &plan);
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
        let plan = Planner::plan(&input);
        assert_applies(&format!("{protocol:?} allow"), &plan);
        // The unknown local sources are named, not hidden.
        assert!(
            plan.unknowns
                .iter()
                .any(|unknown| is_plan_time_local_sources_unknown(unknown)),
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
    assert_applies("legacy readable allow", &Planner::plan(&input));
}
