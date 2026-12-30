//! `apply --dry-run`: every Apply admission check, read-only.
//!
//! The orchestration only sees the [`AdmissionProbe`] trait, whose methods
//! inspect state and never change it. It has no access to the transaction
//! runner, the durable store, the recovery arm, or the nft batch executor, so
//! a dry run cannot record a transaction, create storage, arm recovery, or
//! commit a ruleset change. The production probe lives in
//! `nft_apply::admission`.

use crate::lockout::{ManagementReport, Surroundings};
use manyfw_core::backend::ObservedFirewallRule;
use manyfw_core::docker::DockerDiscoveryResult;
use manyfw_core::transaction::{ChangeArtifact, Result as TxResult, TransactionPlan};

/// Transaction identity used only to build the in-memory plan; never stored.
const DRY_RUN_TRANSACTION_ID: &str = "mfw-dry-run";

/// Read-only probes for each Apply admission check.
pub(crate) trait AdmissionProbe {
    /// Root, trusted executable, nft runtime, active recovery supervisor.
    fn require_apply_ready(&self) -> TxResult<()>;
    /// Live Docker observation for FORWARD revalidation.
    fn live_docker(&self) -> Result<DockerDiscoveryResult, String>;
    /// Live foreign nftables and legacy rules (warnings only).
    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>>;
    /// Whole-ruleset fingerprint Apply binds the transaction to.
    fn transaction_fingerprint(&self) -> TxResult<String>;
    /// Existing recovery storage is safe, no recovery arm blocks new
    /// transactions, and no transaction in `ownership_domain` is pending or
    /// awaiting rollback remediation. Returns non-blocking warnings.
    fn check_recovery_state(&self, ownership_domain: &str) -> TxResult<Vec<String>>;
    /// FORWARD gate, structure/ownership, bypass hooks, live foreign-conflict
    /// and legacy analysis.
    fn validate_plan(&self, plan: &TransactionPlan) -> TxResult<()>;
    /// The plan's owned-state binding matches the live `inet manyfw` table.
    fn check_owned_state_binding(&self, plan: &TransactionPlan) -> TxResult<()>;
    /// The live `inet manyfw` table is one rollback could restore, as Apply
    /// requires before replacing it (its checkpoint).
    fn check_restorable_owned_table(&self) -> TxResult<()>;
    /// Live Docker FORWARD targets and DNAT mappings match the plan.
    fn validate_live_forward_targets(&self, plan: &TransactionPlan) -> TxResult<()>;
    /// Builds the nftables JSON change artifact Apply would submit.
    fn change_artifact(&self, plan: &TransactionPlan) -> TxResult<ChangeArtifact>;
    /// Validates the artifact with `nft --check`, which never commits.
    fn check_change_artifact(&self, artifact: &ChangeArtifact) -> TxResult<()>;
    /// The live `/etc/resolv.conf` (read-only), for the warnings of a plan
    /// with an OUTPUT deny (ADR-0007 4.8). Never called for other plans.
    fn live_resolvers(&self) -> manyfw_core::host::ResolverObservation;
    /// A policy observed and planned against this host (#65 stage 6): the
    /// bound bundle `apply -f <policy>` would run, read-only (the
    /// capability probe is `nft --check`, which never commits). Only
    /// called when the file is a policy.
    fn observed_bundle(&self, policy: &manyfw_core::NormalizedPolicy) -> Result<Vec<u8>, String>;
    /// The connection this command runs over (read-only).
    fn surroundings(&self) -> &dyn Surroundings;
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CheckResult {
    pub(crate) name: &'static str,
    pub(crate) status: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct DryRunReport {
    pub(crate) status: &'static str,
    pub(crate) warnings: Vec<String>,
    pub(crate) checks: Vec<CheckResult>,
    /// Where the plan came from: the `bundle` file, or the `policy`
    /// observed against this host.
    pub(crate) plan_source: &'static str,
    /// Every operation of the plan, by owned chain (ADR-0007 3.4).
    pub(crate) operations_by_chain: std::collections::BTreeMap<&'static str, Vec<String>>,
    /// The OUTPUT denies that may cut DNS, NTP, or package pulls (ADR-0007
    /// 4.8), judged against the live `/etc/resolv.conf`; absent without one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) output_warnings: Vec<manyfw_core::backend::OutputCutWarning>,
    /// The plan's NAT translations and the accepts they derive (#65 stage
    /// 4, ADR-0007 4.7); absent without a `[[nat]]` entry.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) translations: Vec<String>,
    /// The plan's owned `docker:` source sets and their identities (#65
    /// stage 5, ADR-0007 4.6); absent without a `docker:` source.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) docker_source_sets: Vec<manyfw_core::backend::DockerSourceSet>,
    /// The management-path check (ADR-0007 2.3).
    pub(crate) management: ManagementReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DryRunRefusal {
    pub(crate) check: &'static str,
    pub(crate) reason: String,
}

impl std::fmt::Display for DryRunRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Apply would refuse ({} check): {}",
            self.check, self.reason
        )
    }
}

impl std::error::Error for DryRunRefusal {}

struct Checks(Vec<CheckResult>);

impl Checks {
    fn run<T, E: std::fmt::Display>(
        &mut self,
        name: &'static str,
        result: Result<T, E>,
    ) -> Result<T, DryRunRefusal> {
        match result {
            Ok(value) => {
                self.0.push(CheckResult {
                    name,
                    status: "passed",
                });
                Ok(value)
            }
            Err(error) => Err(DryRunRefusal {
                check: name,
                reason: error.to_string(),
            }),
        }
    }

    fn not_applicable(&mut self, name: &'static str) {
        self.0.push(CheckResult {
            name,
            status: "not_applicable",
        });
    }
}

/// [`dry_run`] without `--allow-management-change`.
#[cfg(test)]
pub(crate) fn dry_run_apply<P: AdmissionProbe>(
    probe: &P,
    experimental: bool,
    timeout: u64,
    read_bundle: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Result<DryRunReport, DryRunRefusal> {
    dry_run(probe, experimental, timeout, false, read_bundle)
}

/// Runs Apply's admission checks in Apply's order and stops at the first
/// refusal. `read_bundle` runs only after the opt-in checks pass.
pub(crate) fn dry_run<P: AdmissionProbe>(
    probe: &P,
    experimental: bool,
    timeout: u64,
    allow_management_change: bool,
    read_bundle: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Result<DryRunReport, DryRunRefusal> {
    let mut checks = Checks(Vec::new());
    checks.run(
        "experimental_opt_in",
        crate::check_apply_opt_in(experimental, timeout),
    )?;
    checks.run("apply_environment", probe.require_apply_ready())?;
    let bytes = checks.run("bundle_readable", read_bundle())?;
    // A policy is observed and planned first (read-only); everything after
    // is the dry run of the bundle that produces, exactly as Apply runs it.
    let (bytes, plan_source) = match crate::classify_apply_input(&bytes) {
        Ok(crate::ApplyInput::Bundle(bundle)) => (bundle, "bundle"),
        Ok(crate::ApplyInput::Policy(policy)) => (
            checks.run("policy_observation", probe.observed_bundle(&policy))?,
            "policy",
        ),
        Err(reason) => {
            return Err(DryRunRefusal {
                check: "bundle_current",
                reason,
            });
        }
    };
    let (bundle, owned_state_binding) =
        checks.run("bundle_current", crate::parse_apply_bundle(&bytes))?;
    let has_forward_rules = crate::bundle_has_forward_rules(&bundle);
    let needs_docker = crate::bundle_needs_docker_revalidation(&bundle);
    if needs_docker {
        checks.run(
            "forward_docker_revalidation",
            probe
                .live_docker()
                .and_then(|current| crate::revalidate_forward_docker(&bundle, &current)),
        )?;
    } else {
        checks.not_applicable("forward_docker_revalidation");
    }
    let mut warnings =
        crate::apply_warnings(&bundle, probe.live_foreign_rules(), has_forward_rules);
    // Apply's OUTPUT warnings, from the live resolv.conf, only for a plan
    // with an OUTPUT deny or reject.
    let output_warnings = crate::bundle_output_warnings(&bundle, || probe.live_resolvers());
    warnings.extend(crate::output_warning_lines(&bundle, &output_warnings));
    let fingerprint = checks.run("ruleset_fingerprint", probe.transaction_fingerprint())?;
    let plan = checks.run(
        "transaction_plan",
        crate::bound_transaction_plan(
            &bundle,
            &owned_state_binding,
            DRY_RUN_TRANSACTION_ID.into(),
            fingerprint,
            timeout,
        )
        .and_then(|plan| plan.validate_for_execution().map(|()| plan)),
    )?;
    let management = checks.run(
        "management_path",
        crate::lockout::check_management_path(
            &bundle.plan.operations,
            probe.surroundings(),
            allow_management_change,
        ),
    )?;
    warnings.extend(management.warnings);
    warnings.extend(checks.run(
        "recovery_state",
        probe.check_recovery_state(&plan.ownership_domain),
    )?);
    checks.run("plan_admission", probe.validate_plan(&plan))?;
    checks.run(
        "owned_state_binding",
        probe.check_owned_state_binding(&plan),
    )?;
    checks.run(
        "restorable_owned_table",
        probe.check_restorable_owned_table(),
    )?;
    // A `docker:` source's networks are revalidated there too (#65 stage 5).
    if needs_docker || !crate::bundle_docker_source_sets(&bundle).is_empty() {
        checks.run(
            "forward_targets",
            probe.validate_live_forward_targets(&plan),
        )?;
    } else {
        checks.not_applicable("forward_targets");
    }
    let artifact = checks.run("change_artifact", probe.change_artifact(&plan))?;
    checks.run("nft_check", probe.check_change_artifact(&artifact))?;
    Ok(DryRunReport {
        status: "would_apply",
        warnings,
        checks: checks.0,
        plan_source,
        operations_by_chain: crate::operations_by_chain(&bundle.plan),
        output_warnings,
        translations: crate::bundle_translations(&bundle),
        docker_source_sets: crate::bundle_docker_source_sets(&bundle),
        management: management.report,
    })
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) mod unidentified_tests;
