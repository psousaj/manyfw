//! Durable, ownership-scoped transaction orchestration.
//!
//! This module deliberately has no firewall implementation.  A backend is an
//! injected capability and tests can provide a typed simulator.  The runner
//! persists every safety decision before moving on to the next stage.

use crate::backend::{
    DiagnosticPlan, Ownership, PlanApplicability, PlanOperation, Planner, PlannerInput,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs::File, os::fd::AsRawFd};

mod confirmation;
mod correlation;
mod unstarted;
pub use confirmation::{
    confirmation_sequence, latest_confirmed, newest_confirmation_sequence, save_confirmed,
    superseded_damaged_confirmations,
};
pub use correlation::{
    CORRELATION_REPAIR, CorrelatedNetwork, LinkCorrelation, apply_boot, read_link_correlation,
};
pub use unstarted::{fail_if_unstarted, fail_unstarted};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub type Result<T> = std::result::Result<T, TransactionError>;

/// Where a plan being converted comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provenance {
    /// Supplied by the caller (deserialized, or built by hand): every unknown
    /// is taken as it is.
    Unverified,
    /// Computed by the planner within this conversion
    /// ([`TransactionPlan::from_planner_input`]).
    Planner,
}

/// The plan's unknowns that keep it from being applied. Only a plan the
/// planner computed within the conversion may set aside its own typed
/// local-source advisories: the planner already analysed every allowed
/// source of such a family (fail closed), and Apply re-derives the local
/// sources live before mutation (owner decision 2026-12-04, issue #63). For
/// any other plan every unknown counts, advisories included.
fn blocking_unknowns(plan: &DiagnosticPlan, provenance: Provenance) -> Vec<&String> {
    plan.unknowns
        .iter()
        .filter(|unknown| {
            provenance == Provenance::Unverified || !plan.is_local_source_advisory(unknown)
        })
        .collect()
}

fn unknowns_are_limited_to_verified_forward_drop_exceptions(
    plan: &DiagnosticPlan,
    provenance: Provenance,
) -> bool {
    let unknowns = blocking_unknowns(plan, provenance);
    if unknowns.is_empty() {
        return true;
    }
    if !unknowns.iter().all(|limitation| {
        matches!(
            limitation.as_str(),
            crate::backend::IPTABLES_OBSERVATION_METADATA_LIMITATION
                | crate::backend::NFTABLES_OWNERSHIP_LIMITATION
                | crate::backend::FORWARD_DROP_HOST_ROUTES_LIMITATION
        )
    }) || plan.preconditions.backend != crate::backend::BackendKind::Nftables
        || plan.preconditions.mode != crate::backend::BackendMode::NativeNftables
        || !plan
            .preconditions
            .required_hooks
            .contains(&crate::backend::Hook::Forward)
        || !plan
            .preconditions
            .required_hooks
            .contains(&crate::backend::Hook::Prerouting)
        || !plan
            .preconditions
            .required_priorities
            .contains(&crate::backend::MANAGED_FORWARD_CHAIN_PRIORITY)
    {
        return false;
    }

    let mut forward_families = BTreeSet::new();
    for operation in &plan.operations {
        match operation {
            PlanOperation::EnsureRule {
                source_subnets,
                destination: crate::Selector::Docker(_),
                requires_dnat_original_destination: false,
                requires_conntrack: true,
                path: crate::backend::PacketPath::Forward,
                family,
                action: crate::Action::Deny,
                host_port: Some(_),
                container_port: Some(_),
                publication: Some(crate::docker::PublicationMechanism::Nat),
                container_targets,
                managed_resource: Some(_),
                ..
            } if !source_subnets.is_empty() && !container_targets.is_empty() => {
                forward_families.insert(*family);
            }
            PlanOperation::SetManagedDefault { .. } => {}
            _ => return false,
        }
    }

    let mut input_default_families = BTreeSet::new();
    let mut input_default_count = 0;
    let operations_are_scoped = plan.operations.iter().all(|operation| match operation {
        PlanOperation::EnsureRule { .. } => true,
        PlanOperation::SetManagedDefault {
            action: crate::Action::Allow,
            path: crate::backend::PacketPath::Input,
            family,
            managed_resource: Some(resource),
        } if plan.ownership.iter().any(|boundary| {
            boundary.resource == *resource && boundary.owner == Ownership::Manyfw
        }) =>
        {
            input_default_count += 1;
            input_default_families.insert(*family)
        }
        PlanOperation::SetManagedDefault { .. }
        | PlanOperation::ConnectionState { .. }
        | PlanOperation::ForwardIngressExemption { .. }
        | PlanOperation::EnsureTranslation { .. }
        | PlanOperation::EnsureTranslationAccept { .. }
        | PlanOperation::Diagnostic { .. } => false,
    });

    !forward_families.is_empty()
        && operations_are_scoped
        && input_default_count == 2
        && input_default_families
            == BTreeSet::from([
                crate::backend::AddressFamily::Ipv4,
                crate::backend::AddressFamily::Ipv6,
            ])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionPlan {
    pub transaction_id: String,
    pub ownership_domain: String,
    pub operations: Vec<Operation>,
    pub preconditions: Vec<String>,
    pub ownership_fingerprint: String,
    pub deadline_seconds: u64,
}

impl TransactionPlan {
    /// Why [`TransactionPlan::from_diagnostic_plan`] would refuse this plan as
    /// not applicable, for the operator: its block reasons, the unknowns that
    /// still block, and a missing ownership boundary. Empty when none of
    /// these applies.
    pub fn refusal_reasons(plan: &DiagnosticPlan) -> Vec<String> {
        Self::reasons(plan, Provenance::Unverified)
    }

    /// Why [`TransactionPlan::from_planner_input`] would refuse the plan the
    /// planner computes for `input`.
    pub fn planner_refusal_reasons(input: &PlannerInput) -> Vec<String> {
        Self::reasons(&Planner::plan(input), Provenance::Planner)
    }

    fn reasons(plan: &DiagnosticPlan, provenance: Provenance) -> Vec<String> {
        let mut reasons = Vec::new();
        if let PlanApplicability::Blocked { reasons: blocked } = &plan.applicability {
            reasons.extend(blocked.iter().map(|reason| match reason {
                crate::backend::BlockReason::Unknown { detail }
                | crate::backend::BlockReason::NotYetSupported { detail, .. } => {
                    format!("the plan is blocked: {detail}")
                }
                other => format!("the plan is blocked: {other:?}"),
            }));
        }
        if !unknowns_are_limited_to_verified_forward_drop_exceptions(plan, provenance) {
            reasons.extend(
                blocking_unknowns(plan, provenance)
                    .into_iter()
                    .map(|unknown| format!("the plan has an unresolved unknown: {unknown}")),
            );
        }
        if plan.ownership.is_empty() {
            reasons.push("the plan has no ownership boundary".into());
        }
        reasons.extend(
            unsupported_shapes(&plan.operations)
                .into_iter()
                .map(|detail| format!("the plan is blocked: {detail}")),
        );
        reasons
    }

    /// Convert an applicable, ownership-scoped planner result into the guarded
    /// transaction boundary.  The fingerprint is supplied by the caller's
    /// fresh observation; it is never inferred from a diagnostic plan. The
    /// plan is taken as given: every unknown blocks except the verified
    /// forward-drop limitations, local-source advisories included (only
    /// [`TransactionPlan::from_planner_input`] may set those aside).
    pub fn from_diagnostic_plan(
        plan: &DiagnosticPlan,
        transaction_id: String,
        ownership_domain: String,
        ownership_fingerprint: String,
        deadline_seconds: u64,
    ) -> Result<Self> {
        Self::convert(
            plan,
            Provenance::Unverified,
            transaction_id,
            ownership_domain,
            ownership_fingerprint,
            deadline_seconds,
        )
    }

    /// Plan `input` and convert the planner's own result. Its typed
    /// local-source advisories (families whose plan-time local sources are
    /// unknown and were analysed for every allowed source) do not block.
    /// Returns the plan with the transaction.
    pub fn from_planner_input(
        input: &PlannerInput,
        transaction_id: String,
        ownership_domain: String,
        ownership_fingerprint: String,
        deadline_seconds: u64,
    ) -> Result<(Self, DiagnosticPlan)> {
        let plan = Planner::plan(input);
        let transaction = Self::convert(
            &plan,
            Provenance::Planner,
            transaction_id,
            ownership_domain,
            ownership_fingerprint,
            deadline_seconds,
        )?;
        Ok((transaction, plan))
    }

    fn convert(
        plan: &DiagnosticPlan,
        provenance: Provenance,
        transaction_id: String,
        ownership_domain: String,
        ownership_fingerprint: String,
        deadline_seconds: u64,
    ) -> Result<Self> {
        if !matches!(plan.applicability, PlanApplicability::Applicable)
            || ownership_domain.is_empty()
            || ownership_fingerprint.is_empty()
            || !unknowns_are_limited_to_verified_forward_drop_exceptions(plan, provenance)
            || plan.ownership.is_empty()
        {
            return Err(TransactionError::InvalidState);
        }
        // Independent of the plan's applicability: a plan is taken as given
        // here, and one carrying a not-yet-supported shape never converts.
        refuse_unsupported_shapes(plan.operations.iter())?;
        for operation in &plan.operations {
            let resource = match operation {
                PlanOperation::EnsureRule {
                    managed_resource, ..
                } => managed_resource
                    .clone()
                    .ok_or(TransactionError::OwnershipChanged)?,
                PlanOperation::SetManagedDefault {
                    managed_resource, ..
                }
                | PlanOperation::ConnectionState {
                    managed_resource, ..
                }
                | PlanOperation::ForwardIngressExemption {
                    managed_resource, ..
                }
                | PlanOperation::EnsureTranslation {
                    managed_resource, ..
                }
                | PlanOperation::EnsureTranslationAccept {
                    managed_resource, ..
                } => managed_resource
                    .clone()
                    .ok_or(TransactionError::OwnershipChanged)?,
                PlanOperation::Diagnostic { .. } => continue,
            };
            let matching = plan
                .ownership
                .iter()
                .filter(|boundary| boundary.resource == resource)
                .collect::<Vec<_>>();
            if matching.len() != 1 || matching[0].owner != Ownership::Manyfw {
                return Err(TransactionError::OwnershipChanged);
            }
        }
        let operations = plan
            .operations
            .iter()
            .map(|operation| match operation {
                PlanOperation::EnsureRule {
                    rule_id,
                    managed_resource,
                    ..
                } => Ok(Operation {
                    resource: managed_resource
                        .clone()
                        .ok_or(TransactionError::OwnershipChanged)?,
                    description: format!("ensure planned ManyFW-owned rule {rule_id}"),
                    planned_operation: Some(operation.clone()),
                }),
                PlanOperation::SetManagedDefault {
                    action,
                    managed_resource,
                    ..
                } => Ok(Operation {
                    resource: managed_resource
                        .clone()
                        .ok_or(TransactionError::OwnershipChanged)?,
                    description: format!("set ManyFW-managed default action to {action:?}"),
                    planned_operation: Some(operation.clone()),
                }),
                PlanOperation::ConnectionState {
                    path,
                    managed_resource,
                    ..
                } => Ok(Operation {
                    resource: managed_resource
                        .clone()
                        .ok_or(TransactionError::OwnershipChanged)?,
                    description: format!(
                        "ensure ManyFW-owned {path:?} connection state (established/related accept, invalid drop)"
                    ),
                    planned_operation: Some(operation.clone()),
                }),
                PlanOperation::ForwardIngressExemption {
                    interfaces,
                    managed_resource,
                    ..
                } => Ok(Operation {
                    resource: managed_resource
                        .clone()
                        .ok_or(TransactionError::OwnershipChanged)?,
                    description: format!(
                        "accept forwarded traffic arriving from {} before the FORWARD default",
                        interfaces.join(", ")
                    ),
                    planned_operation: Some(operation.clone()),
                }),
                PlanOperation::EnsureTranslation {
                    managed_resource,
                    ..
                }
                | PlanOperation::EnsureTranslationAccept {
                    managed_resource,
                    ..
                } => Ok(Operation {
                    resource: managed_resource
                        .clone()
                        .ok_or(TransactionError::OwnershipChanged)?,
                    description: crate::backend::translation_summary(operation)
                        .unwrap_or_default(),
                    planned_operation: Some(operation.clone()),
                }),
                PlanOperation::Diagnostic { detail, .. } => {
                    Err(TransactionError::Backend(detail.clone()))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let preconditions = vec![
            serde_json::to_string(&plan.preconditions)
                .map_err(|error| TransactionError::Backend(error.to_string()))?,
        ];
        Ok(Self {
            transaction_id,
            ownership_domain,
            operations,
            preconditions,
            ownership_fingerprint,
            deadline_seconds,
        })
    }

    /// Validate that a new execution plan carries canonical typed planner
    /// operations and that each operation remains bound to the same
    /// ManyFW-owned resource. Legacy records remain readable for recovery, but
    /// cannot be started as new mutations.
    pub fn validate_for_execution(&self) -> Result<()> {
        if self.operations.is_empty() {
            return Err(TransactionError::InvalidState);
        }
        refuse_unsupported_shapes(
            self.operations
                .iter()
                .filter_map(|operation| operation.planned_operation.as_ref()),
        )?;
        for operation in &self.operations {
            let resource = match operation.planned_operation.as_ref() {
                Some(PlanOperation::EnsureRule {
                    managed_resource: Some(resource),
                    ..
                })
                | Some(PlanOperation::SetManagedDefault {
                    managed_resource: Some(resource),
                    ..
                })
                | Some(PlanOperation::ConnectionState {
                    managed_resource: Some(resource),
                    ..
                })
                | Some(PlanOperation::ForwardIngressExemption {
                    managed_resource: Some(resource),
                    ..
                })
                | Some(PlanOperation::EnsureTranslation {
                    managed_resource: Some(resource),
                    ..
                })
                | Some(PlanOperation::EnsureTranslationAccept {
                    managed_resource: Some(resource),
                    ..
                }) => resource,
                _ => return Err(TransactionError::OwnershipChanged),
            };
            if resource != &operation.resource {
                return Err(TransactionError::OwnershipChanged);
            }
        }
        Ok(())
    }
}

/// The refusals of every operation whose shape a later #65 stage implements
/// (see `backend::unsupported_operation_shape`), of a schema v2 shape in a
/// plan without the v2 chain layout, and of a `cidr:`/`zone:` destination
/// without its networks. Every path to a transaction runs it.
fn unsupported_shapes(operations: &[PlanOperation]) -> Vec<String> {
    let v2_layout = operations
        .iter()
        .any(|operation| matches!(operation, PlanOperation::ConnectionState { .. }));
    let mut refusals = Vec::new();
    for operation in operations {
        if let Some((_, detail)) = crate::backend::unsupported_operation_shape(operation) {
            refusals.push(detail);
        }
        if let Some(detail) = crate::backend::missing_destination_match(operation) {
            refusals.push(detail);
        }
        if let Some(detail) = crate::backend::output_shape_violation(operation) {
            refusals.push(detail);
        }
        if let Some(detail) = crate::backend::translation_shape_violation(operation) {
            refusals.push(detail);
        }
        if let Some(detail) = crate::backend::docker_source_shape_violation(operation) {
            refusals.push(detail);
        }
        if !v2_layout {
            if let Some(shape) = crate::backend::v2_layout_operation(operation) {
                refusals.push(format!(
                    "{shape} requires the schema v2 chain layout, which this plan does not have"
                ));
            }
        }
    }
    refusals
}

fn refuse_unsupported_shapes<'a>(
    operations: impl IntoIterator<Item = &'a PlanOperation>,
) -> Result<()> {
    let operations = operations.into_iter().cloned().collect::<Vec<_>>();
    match unsupported_shapes(&operations).into_iter().next() {
        Some(detail) => Err(TransactionError::Backend(format!(
            "the plan is blocked: {detail}"
        ))),
        None => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub resource: String,
    pub description: String,
    /// Exact canonical planner operation. Older durable transaction records
    /// did not persist typed operations; they remain readable for recovery,
    /// but a production apply backend must reject them for new mutation.
    #[serde(default)]
    pub planned_operation: Option<PlanOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub owned_resources: BTreeMap<String, String>,
    pub foreign_resources: BTreeSet<String>,
    pub owner_fingerprint: String,
    pub integrity: String,
}

impl Checkpoint {
    pub fn new(
        owned_resources: BTreeMap<String, String>,
        foreign_resources: BTreeSet<String>,
        owner_fingerprint: String,
    ) -> Self {
        let mut checkpoint = Self {
            owned_resources,
            foreign_resources,
            owner_fingerprint,
            integrity: String::new(),
        };
        checkpoint.integrity = checkpoint.calculate_integrity();
        checkpoint
    }

    pub fn is_intact(&self) -> bool {
        self.integrity == self.calculate_integrity()
    }

    fn calculate_integrity(&self) -> String {
        let mut hasher = Sha256::new();
        // BTree collections make this representation deterministic.
        hasher.update(
            serde_json::to_vec(&(
                &self.owned_resources,
                &self.foreign_resources,
                &self.owner_fingerprint,
            ))
            .unwrap_or_default(),
        );
        format!("{:x}", hasher.finalize())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    Preflight,
    Checkpoint,
    Applying,
    Verifying,
    Confirmation,
    Rollback,
    Confirmed,
    RolledBack,
    Abort,
    Failure,
    RollbackFailure,
}

impl TransactionState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Confirmed
                | Self::RolledBack
                | Self::Abort
                | Self::Failure
                | Self::RollbackFailure
        )
    }
    pub fn may_have_mutated(self) -> bool {
        matches!(
            self,
            Self::Applying
                | Self::Verifying
                | Self::Confirmation
                | Self::Rollback
                | Self::Confirmed
                | Self::RolledBack
                | Self::RollbackFailure
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub plan: TransactionPlan,
    pub state: TransactionState,
    pub checkpoint: Option<Checkpoint>,
    pub confirmation_token_hash: Option<String>,
    #[serde(default, deserialize_with = "deserialize_confirmation_deadline")]
    pub confirmed_deadline: Option<ConfirmationDeadline>,
    pub post_apply_fingerprint: Option<String>,
    pub progress: Vec<String>,
    pub diagnostics: Vec<String>,
}

/// The `progress` entry binding the connection snapshot taken after the
/// change committed (ADR-0007 2.2) to this record.
const CONNECTION_SNAPSHOT_PREFIX: &str = "connection_snapshot:";

fn connection_snapshot_entry(id: &str, snapshot: &str) -> String {
    format!(
        "{CONNECTION_SNAPSHOT_PREFIX}{}",
        token_hash(id, &format!("connections:{snapshot}"))
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeArtifact {
    pub format: String,
    pub version: u32,
    pub document: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmationToken(String);

impl std::fmt::Debug for ConfirmationToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ConfirmationToken([REDACTED])")
    }
}

impl ConfirmationToken {
    pub fn from_secret(token: String) -> Self {
        Self(token)
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl ConfirmationToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

pub trait TransactionStore: Send + Sync {
    fn save(&self, record: &TransactionRecord) -> Result<()>;
    fn load(&self, id: &str) -> Result<Option<TransactionRecord>>;
    fn list(&self) -> Result<Vec<TransactionRecord>>;
    /// Persist an adapter artifact adjacent to its durable transaction record.
    /// Stores that do not support artifacts fail closed when one is requested.
    fn save_change_artifact(&self, _id: &str, _artifact: &ChangeArtifact) -> Result<()> {
        Err(TransactionError::Store(
            "store does not support durable change artifacts".into(),
        ))
    }
    fn load_change_artifact(&self, _id: &str) -> Result<Option<ChangeArtifact>> {
        Err(TransactionError::Store(
            "store does not support durable change artifacts".into(),
        ))
    }
    /// Persist the connection snapshot of a committed change. Stores that do
    /// not support it fail closed, as for artifacts.
    fn save_connection_snapshot(&self, _id: &str, _snapshot: &str) -> Result<()> {
        Err(TransactionError::Store(
            "store does not support connection snapshots".into(),
        ))
    }
    fn load_connection_snapshot(&self, _id: &str) -> Result<Option<String>> {
        Err(TransactionError::Store(
            "store does not support connection snapshots".into(),
        ))
    }
    /// Makes the records already saved survive a crash; an error when that
    /// cannot be told. A store with nothing to flush succeeds.
    fn sync(&self) -> Result<()> {
        Ok(())
    }
    fn save_if_state(&self, record: &TransactionRecord, expected: TransactionState) -> Result<()> {
        let current = self
            .load(&record.plan.transaction_id)?
            .ok_or(TransactionError::InvalidState)?;
        if current.state != expected {
            return Err(TransactionError::InvalidState);
        }
        self.save(record)
    }
    fn acquire_domain(&self, _domain: &str, _owner: &str) -> Result<()> {
        Err(TransactionError::Store(
            "store does not provide domain locking".into(),
        ))
    }
    fn acquire_domain_exclusive(&self, _domain: &str, _owner: &str) -> Result<()> {
        Err(TransactionError::Store(
            "store does not provide exclusive domain locking".into(),
        ))
    }
    fn release_domain(&self, _domain: &str, _owner: &str) {}
}

impl<T: TransactionStore + ?Sized> TransactionStore for Arc<T> {
    fn save(&self, record: &TransactionRecord) -> Result<()> {
        (**self).save(record)
    }
    fn load(&self, id: &str) -> Result<Option<TransactionRecord>> {
        (**self).load(id)
    }
    fn list(&self) -> Result<Vec<TransactionRecord>> {
        (**self).list()
    }
    fn save_change_artifact(&self, id: &str, artifact: &ChangeArtifact) -> Result<()> {
        (**self).save_change_artifact(id, artifact)
    }
    fn load_change_artifact(&self, id: &str) -> Result<Option<ChangeArtifact>> {
        (**self).load_change_artifact(id)
    }
    fn save_connection_snapshot(&self, id: &str, snapshot: &str) -> Result<()> {
        (**self).save_connection_snapshot(id, snapshot)
    }
    fn load_connection_snapshot(&self, id: &str) -> Result<Option<String>> {
        (**self).load_connection_snapshot(id)
    }
    fn sync(&self) -> Result<()> {
        (**self).sync()
    }
    fn save_if_state(&self, record: &TransactionRecord, expected: TransactionState) -> Result<()> {
        (**self).save_if_state(record, expected)
    }
    fn acquire_domain(&self, domain: &str, owner: &str) -> Result<()> {
        (**self).acquire_domain(domain, owner)
    }
    fn acquire_domain_exclusive(&self, domain: &str, owner: &str) -> Result<()> {
        (**self).acquire_domain_exclusive(domain, owner)
    }
    fn release_domain(&self, domain: &str, owner: &str) {
        (**self).release_domain(domain, owner)
    }
}

#[derive(Debug, Default)]
pub struct MemoryStore {
    records: Mutex<BTreeMap<String, TransactionRecord>>,
    change_artifacts: Mutex<BTreeMap<String, ChangeArtifact>>,
    connection_snapshots: Mutex<BTreeMap<String, String>>,
    domains: Mutex<BTreeMap<String, String>>,
}

impl TransactionStore for MemoryStore {
    fn save_connection_snapshot(&self, id: &str, snapshot: &str) -> Result<()> {
        self.connection_snapshots
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .insert(id.to_owned(), snapshot.to_owned());
        Ok(())
    }
    fn load_connection_snapshot(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .connection_snapshots
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .get(id)
            .cloned())
    }
    fn save(&self, record: &TransactionRecord) -> Result<()> {
        self.records
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .insert(record.plan.transaction_id.clone(), record.clone());
        Ok(())
    }
    fn load(&self, id: &str) -> Result<Option<TransactionRecord>> {
        Ok(self
            .records
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .get(id)
            .cloned())
    }
    fn list(&self) -> Result<Vec<TransactionRecord>> {
        Ok(self
            .records
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .values()
            .cloned()
            .collect())
    }
    fn save_change_artifact(&self, id: &str, artifact: &ChangeArtifact) -> Result<()> {
        self.change_artifacts
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .insert(id.into(), artifact.clone());
        Ok(())
    }
    fn load_change_artifact(&self, id: &str) -> Result<Option<ChangeArtifact>> {
        Ok(self
            .change_artifacts
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?
            .get(id)
            .cloned())
    }
    fn acquire_domain(&self, domain: &str, owner: &str) -> Result<()> {
        let mut domains = self
            .domains
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?;
        match domains.get(domain) {
            Some(current) if current != owner => Err(TransactionError::Busy),
            Some(_) => Ok(()),
            None => {
                domains.insert(domain.into(), owner.into());
                Ok(())
            }
        }
    }
    fn acquire_domain_exclusive(&self, domain: &str, owner: &str) -> Result<()> {
        let mut domains = self
            .domains
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?;
        if domains.contains_key(domain) {
            return Err(TransactionError::Busy);
        }
        domains.insert(domain.into(), owner.into());
        Ok(())
    }
    fn save_if_state(&self, record: &TransactionRecord, expected: TransactionState) -> Result<()> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| TransactionError::Store("store lock poisoned".into()))?;
        if records
            .get(&record.plan.transaction_id)
            .is_some_and(|current| current.state == expected)
        {
            records.insert(record.plan.transaction_id.clone(), record.clone());
            Ok(())
        } else {
            Err(TransactionError::InvalidState)
        }
    }
    fn release_domain(&self, domain: &str, owner: &str) {
        if let Ok(mut domains) = self.domains.lock() {
            if domains.get(domain).is_some_and(|current| current == owner) {
                domains.remove(domain);
            }
        }
    }
}

/// A small atomic JSON store suitable for a supervisor's durable directory.
#[derive(Debug)]
pub struct FileStore {
    directory: PathBuf,
    domain_locks: Arc<Mutex<BTreeMap<String, HeldDomainLock>>>,
}

#[derive(Debug)]
struct HeldDomainLock {
    owner: String,
    acquisitions: usize,
    fence_key: u64,
    _file: File,
}

impl Drop for HeldDomainLock {
    fn drop(&mut self) {
        // Unregister before `_file` closes so the fence never hands a child
        // a descriptor whose lock this process has already given up.
        if let Ok(mut fences) = HELD_DOMAIN_LOCK_FENCES.lock() {
            fences.remove(&self.fence_key);
        }
    }
}

/// Close-on-exec duplicates of every transaction-domain lock this process
/// holds through a [`FileStore`], with the domain each locks. A duplicate
/// shares the locked open file description, so the `flock` stays held while
/// any copy is open.
static HELD_DOMAIN_LOCK_FENCES: Mutex<BTreeMap<u64, (String, File)>> = Mutex::new(BTreeMap::new());
static NEXT_FENCE_KEY: AtomicU64 = AtomicU64::new(0);

/// Transaction-scoped submission fence: the lock this process holds for one
/// transaction domain, to be inherited by the child that submits that
/// transaction's change (for example `nft`).
///
/// The child keeps the lock until it exits, so recovery, which must take the
/// same lock, waits (`Busy`) instead of judging the state while a submitted
/// batch can still commit. The child is also bound to the spawning thread's
/// life with `PR_SET_PDEATHSIG` (`SIGKILL`), so it cannot outlive the
/// submitting process by more than the kill delivery; spawn it from a thread
/// that lives for the whole transaction (ManyFW runs transactions on the
/// main thread), because the signal fires when that *thread* exits. The
/// signal reaches only that direct child: processes it starts in turn (for
/// example an `nft` wrapper's children) inherit the lock without the signal,
/// so recovery keeps waiting until the last of them has exited.
#[derive(Debug)]
pub struct SubmissionFence {
    files: Vec<File>,
}

impl SubmissionFence {
    /// Duplicates the lock this process holds for `domain`. Refuses when it
    /// holds none: a change is submitted only under its transaction lock.
    pub fn for_domain(domain: &str) -> Result<Self> {
        let fences = HELD_DOMAIN_LOCK_FENCES
            .lock()
            .map_err(|_| TransactionError::Store("domain lock fence table poisoned".into()))?;
        let files = fences
            .values()
            .filter(|(held, _)| held == domain)
            .map(|(_, file)| file.try_clone())
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        if files.is_empty() {
            return Err(TransactionError::Store(format!(
                "a change is submitted only under its transaction lock, and this process holds none for {domain}"
            )));
        }
        Ok(Self { files })
    }

    /// Raw descriptors of the duplicates; each is close-on-exec here.
    pub fn raw_fds(&self) -> Vec<std::os::fd::RawFd> {
        self.files.iter().map(AsRawFd::as_raw_fd).collect()
    }

    /// Prepares `command` to run as this transaction's submitter: its child
    /// inherits the fence (close-on-exec is cleared only in the forked
    /// child, so no other child of this process inherits the lock) and is
    /// killed when the spawning thread exits. If this process already died
    /// before the child armed that signal, the child refuses to start. Keep
    /// `self` alive until the child is spawned.
    pub fn configure_submitter(&self, command: &mut std::process::Command) {
        use std::os::unix::process::CommandExt;
        let descriptors = self.raw_fds();
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: the closure runs in the forked child before exec and calls
        // only prctl, getppid, and fcntl, which are async-signal-safe; it
        // allocates nothing.
        unsafe {
            command.pre_exec(move || {
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // The parent may have died between fork and prctl; the
                // child was then reparented and must not submit anything.
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                for descriptor in &descriptors {
                    let flags = libc::fcntl(*descriptor, libc::F_GETFD);
                    if flags < 0
                        || libc::fcntl(*descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
}

impl Clone for FileStore {
    fn clone(&self) -> Self {
        Self {
            directory: self.directory.clone(),
            domain_locks: Arc::clone(&self.domain_locks),
        }
    }
}

impl FileStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            domain_locks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    fn path(&self, id: &str) -> PathBuf {
        self.directory
            .join(format!("{}.json", safe_file_component(id)))
    }
    fn change_artifact_path(&self, id: &str) -> PathBuf {
        self.directory
            .join(format!("{}.artifact.json", safe_file_component(id)))
    }
    fn connection_snapshot_path(&self, id: &str) -> PathBuf {
        self.directory
            .join(format!("{}.connections", safe_file_component(id)))
    }

    /// Best effort: the record is already durable. `remove_file` removes a
    /// symlink itself, never its target.
    fn remove_connection_snapshot(&self, id: &str) {
        let path = self.connection_snapshot_path(id);
        if let Err(error) = fs::remove_file(&path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warning: cannot remove the connection snapshot {}: {error}",
                    path.display()
                );
            }
        }
    }

    fn acquire_domain_lock(&self, domain: &str, owner: &str, reentrant: bool) -> Result<()> {
        let mut held_locks = self
            .domain_locks
            .lock()
            .map_err(|_| TransactionError::Store("domain lock table poisoned".into()))?;
        if let Some(held) = held_locks.get(domain) {
            if reentrant && held.owner == owner {
                let held = held_locks.get_mut(domain).expect("lock was just observed");
                held.acquisitions += 1;
                return Ok(());
            }
            return Err(TransactionError::Busy);
        }

        let lock = self
            .directory
            .join(format!("{}.lock", safe_file_component(domain)));
        fs::create_dir_all(&self.directory).map_err(|e| TransactionError::Store(e.to_string()))?;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
        {
            return Err(TransactionError::Store(
                "unsafe transaction lock file".into(),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| TransactionError::Store(error.to_string()))?;
        }
        // SAFETY: flock only reads the valid descriptor owned by `file`; the
        // lock is released automatically when that descriptor closes/process exits.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Err(TransactionError::Busy);
            }
            return Err(TransactionError::Store(error.to_string()));
        }
        file.set_len(0)
            .and_then(|()| std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0)))
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        std::io::Write::write_all(
            &mut file,
            format!("{}:{}", std::process::id(), owner).as_bytes(),
        )
        .and_then(|()| file.sync_all())
        .map_err(|error| TransactionError::Store(error.to_string()))?;
        let fence = file
            .try_clone()
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        let fence_key = NEXT_FENCE_KEY.fetch_add(1, Ordering::Relaxed);
        HELD_DOMAIN_LOCK_FENCES
            .lock()
            .map_err(|_| TransactionError::Store("domain lock fence table poisoned".into()))?
            .insert(fence_key, (domain.to_owned(), fence));
        held_locks.insert(
            domain.into(),
            HeldDomainLock {
                owner: owner.into(),
                acquisitions: 1,
                fence_key,
                _file: file,
            },
        );
        Ok(())
    }
}

impl FileStore {
    /// [`TransactionStore::load_change_artifact`] for callers that must not
    /// write: the same file checks, without repairing a loose mode.
    pub fn load_change_artifact_unrepaired(&self, id: &str) -> Result<Option<ChangeArtifact>> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let owner = unsafe { libc::geteuid() };
        parse_artifact(read_secure_record_owned_by(
            &self.change_artifact_path(id),
            owner,
            false,
        )?)
    }
}

impl TransactionStore for FileStore {
    fn save(&self, record: &TransactionRecord) -> Result<()> {
        let path = self.path(&record.plan.transaction_id);
        let bytes = serde_json::to_vec_pretty(record)
            .map_err(|e| TransactionError::Store(e.to_string()))?;
        write_secure_file(&self.directory, &path, &record.plan.transaction_id, &bytes)?;
        // Only a pending confirmation reads the sidecar.
        if matches!(
            record.state,
            TransactionState::Confirmed | TransactionState::RolledBack | TransactionState::Failure
        ) {
            self.remove_connection_snapshot(&record.plan.transaction_id);
        }
        Ok(())
    }
    fn load(&self, id: &str) -> Result<Option<TransactionRecord>> {
        read_secure_record(&self.path(id))?
            .map(|bytes| {
                serde_json::from_slice(&bytes).map_err(|e| TransactionError::Store(e.to_string()))
            })
            .transpose()
    }
    fn list(&self) -> Result<Vec<TransactionRecord>> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(TransactionError::Store(e.to_string())),
        };
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| TransactionError::Store(error.to_string()))?;
            if entry
                .file_name()
                .to_string_lossy()
                .ends_with(".artifact.json")
                || entry
                    .path()
                    .extension()
                    .is_none_or(|extension| extension != "json")
            {
                continue;
            }
            let bytes = read_secure_record(&entry.path())?.ok_or_else(|| {
                TransactionError::Store("transaction record disappeared during listing".into())
            })?;
            let record = serde_json::from_slice(&bytes)
                .map_err(|error| TransactionError::Store(error.to_string()))?;
            records.push(record);
        }
        Ok(records)
    }
    fn save_connection_snapshot(&self, id: &str, snapshot: &str) -> Result<()> {
        write_secure_file(
            &self.directory,
            &self.connection_snapshot_path(id),
            id,
            snapshot.as_bytes(),
        )
    }
    fn load_connection_snapshot(&self, id: &str) -> Result<Option<String>> {
        read_secure_record(&self.connection_snapshot_path(id))?
            .map(|bytes| {
                String::from_utf8(bytes).map_err(|error| TransactionError::Store(error.to_string()))
            })
            .transpose()
    }
    fn save_change_artifact(&self, id: &str, artifact: &ChangeArtifact) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(artifact)
            .map_err(|error| TransactionError::Store(error.to_string()))?;
        write_secure_file(&self.directory, &self.change_artifact_path(id), id, &bytes)
    }
    fn sync(&self) -> Result<()> {
        sync_directory(&self.directory)
    }
    fn load_change_artifact(&self, id: &str) -> Result<Option<ChangeArtifact>> {
        parse_artifact(read_secure_record(&self.change_artifact_path(id))?)
    }
    fn acquire_domain(&self, domain: &str, owner: &str) -> Result<()> {
        self.acquire_domain_lock(domain, owner, true)
    }
    fn acquire_domain_exclusive(&self, domain: &str, owner: &str) -> Result<()> {
        self.acquire_domain_lock(domain, owner, false)
    }
    fn release_domain(&self, domain: &str, owner: &str) {
        if let Ok(mut held_locks) = self.domain_locks.lock() {
            if let Some(held) = held_locks
                .get_mut(domain)
                .filter(|held| held.owner == owner)
            {
                held.acquisitions = held.acquisitions.saturating_sub(1);
                if held.acquisitions == 0 {
                    held_locks.remove(domain);
                }
            }
        }
    }
}

fn write_secure_file(directory: &Path, path: &Path, id: &str, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::create_dir_all(directory).map_err(|error| TransactionError::Store(error.to_string()))?;
    let (temp, mut file) = loop {
        let suffix = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{}.{}.tmp", safe_file_component(id), suffix));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(TransactionError::Store(error.to_string())),
        }
    };
    if let Err(error) = std::io::Write::write_all(&mut file, bytes) {
        let _ = fs::remove_file(&temp);
        return Err(TransactionError::Store(error.to_string()));
    }
    if let Err(error) = file.sync_all() {
        let _ = fs::remove_file(&temp);
        return Err(TransactionError::Store(error.to_string()));
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(TransactionError::Store(error.to_string()));
    }
    sync_directory(directory)
}

fn sync_directory(directory: &Path) -> Result<()> {
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| TransactionError::Store(error.to_string()))
}

fn read_secure_record(path: &Path) -> Result<Option<Vec<u8>>> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    read_secure_record_owned_by(path, unsafe { libc::geteuid() }, true)
}

fn parse_artifact(bytes: Option<Vec<u8>>) -> Result<Option<ChangeArtifact>> {
    bytes
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|error| TransactionError::Store(error.to_string()))
        })
        .transpose()
}

fn read_secure_record_owned_by(path: &Path, owner: u32, repair: bool) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(TransactionError::Store(error.to_string())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.nlink() != 1 {
        return Err(TransactionError::Store(
            "unsafe transaction record file".into(),
        ));
    }
    if repair && metadata.permissions().mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| TransactionError::Store(error.to_string()))?;
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)
        .map_err(|error| TransactionError::Store(error.to_string()))?;
    Ok(Some(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationDeadline {
    /// Persisted for audit and cross-boot diagnosis, not used for same-boot expiry.
    pub wall_clock_deadline_seconds: u64,
    /// Compared only when `boot_id` matches, avoiding wall-clock adjustments.
    pub monotonic_deadline_seconds: u64,
    pub boot_id: String,
}

impl ConfirmationDeadline {
    fn after(reading: &ClockReading, duration_seconds: u64) -> Self {
        Self {
            wall_clock_deadline_seconds: reading
                .wall_clock_seconds
                .saturating_add(duration_seconds),
            monotonic_deadline_seconds: reading.monotonic_seconds.saturating_add(duration_seconds),
            boot_id: reading.boot_id.clone(),
        }
    }

    pub fn is_expired_at(&self, reading: &ClockReading) -> bool {
        self.boot_id.is_empty()
            || self.boot_id != reading.boot_id
            || reading.monotonic_seconds >= self.monotonic_deadline_seconds
    }
}

fn deserialize_confirmation_deadline<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<ConfirmationDeadline>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StoredDeadline {
        Current(ConfirmationDeadline),
        LegacyWallClock(u64),
    }

    Option::<StoredDeadline>::deserialize(deserializer).map(|stored| {
        stored.map(|deadline| match deadline {
            StoredDeadline::Current(deadline) => deadline,
            // Old records have no boot/monotonic identity. Expire them on recovery.
            StoredDeadline::LegacyWallClock(wall_clock_deadline_seconds) => ConfirmationDeadline {
                wall_clock_deadline_seconds,
                monotonic_deadline_seconds: 0,
                boot_id: String::new(),
            },
        })
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockReading {
    pub wall_clock_seconds: u64,
    pub monotonic_seconds: u64,
    pub boot_id: String,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Result<ClockReading>;
}

/// Read-only Linux clock source. The boot identifier scopes monotonic values
/// across reboots; if any source is unavailable, callers fail closed.
pub struct LinuxClock;

impl Clock for LinuxClock {
    fn now(&self) -> Result<ClockReading> {
        let wall_clock_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| TransactionError::Clock(error.to_string()))?
            .as_secs();
        let uptime = fs::read_to_string("/proc/uptime")
            .map_err(|error| TransactionError::Clock(error.to_string()))?;
        let monotonic_seconds = uptime
            .split_whitespace()
            .next()
            .and_then(|value| value.split('.').next())
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .ok_or_else(|| TransactionError::Clock("invalid /proc/uptime".into()))?;
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| TransactionError::Clock(error.to_string()))?
            .trim()
            .to_owned();
        if boot_id.is_empty() {
            return Err(TransactionError::Clock("empty Linux boot ID".into()));
        }
        Ok(ClockReading {
            wall_clock_seconds,
            monotonic_seconds,
            boot_id,
        })
    }
}
pub trait TokenSource: Send + Sync {
    fn token(&self) -> Result<String>;
}

pub struct OsTokenSource;
impl TokenSource for OsTokenSource {
    fn token(&self) -> Result<String> {
        let mut bytes = [0u8; 32];
        let mut file =
            fs::File::open("/dev/urandom").map_err(|e| TransactionError::Token(e.to_string()))?;
        std::io::Read::read_exact(&mut file, &mut bytes)
            .map_err(|e| TransactionError::Token(e.to_string()))?;
        let mut token = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(token, "{byte:02x}");
        }
        Ok(token)
    }
}

pub trait TransactionBackend: Send + Sync {
    /// Build the exact deterministic change artifact before a transaction can
    /// cross its mutation boundary. Read-only backends may return `None`.
    fn change_artifact(&self, _plan: &TransactionPlan) -> Result<Option<ChangeArtifact>> {
        Ok(None)
    }
    /// Apply a transaction record so an adapter can submit the persisted
    /// artifact byte-for-byte. Backends without artifacts retain the plan API.
    /// Return [`TransactionError::RefusedBeforeMutation`] only when the
    /// refusal provably happened before any change; every other error is
    /// treated as a possible partial change and recovered.
    ///
    /// `before_mutation` is the runner's last guard (the confirmation
    /// deadline). Call it after every read-only check and preparation step,
    /// immediately before submitting the first change, and return its error
    /// as a refusal before mutation: do not begin submission after observing
    /// expiry. This bounds when submission starts, not when a backend or the
    /// kernel finishes committing.
    fn apply_record(
        &self,
        record: &TransactionRecord,
        artifact: Option<&ChangeArtifact>,
        before_mutation: &dyn Fn() -> Result<()>,
    ) -> Result<ApplyReport> {
        if artifact.is_some() {
            return Err(TransactionError::Backend(
                "backend does not consume change artifacts".into(),
            ));
        }
        before_mutation()
            .map_err(|error| TransactionError::RefusedBeforeMutation(Box::new(error)))?;
        self.apply(&record.plan)
    }
    /// Where the state this backend owns stands, judged from that state
    /// alone. `None` (the default) means the backend has no owned-scope view,
    /// and the runner keeps its whole-state guards. When `Some`, foreign
    /// state plays no part in rolling back: the owned state is restored from
    /// the checkpoint whatever other managers did meanwhile; a change to the
    /// owned state itself refuses, and an owned state in a format the backend
    /// cannot verify needs operator confirmation. A read failure is returned
    /// as the error itself.
    fn owned_rollback_state(
        &self,
        _record: &TransactionRecord,
    ) -> Result<Option<OwnedRollbackState>> {
        Ok(None)
    }
    /// Restores the checkpoint after [`Self::owned_rollback_state`] reported
    /// [`OwnedRollbackState::AsApplied`]. A backend must build the restore
    /// from an observation that itself proves `AsApplied` (not from an
    /// earlier one), so state replaced after the classification refuses
    /// instead of being overwritten. The default delegates to `rollback`.
    fn rollback_owned(&self, _record: &TransactionRecord, checkpoint: &Checkpoint) -> Result<()> {
        self.rollback(checkpoint)
    }
    /// Restores the checkpoint only if the whole state still has the
    /// `expected` post-Apply fingerprint. A backend must compare and build
    /// the restore from the same observation, so state replaced after the
    /// comparison refuses instead of being deleted. The default compares
    /// and then delegates to `rollback`.
    fn rollback_if_fingerprint(
        &self,
        expected: &str,
        record: &TransactionRecord,
        checkpoint: &Checkpoint,
    ) -> Result<()> {
        if self.current_fingerprint(&record.plan.ownership_domain)? != expected {
            return Err(TransactionError::OwnershipChanged);
        }
        self.rollback(checkpoint)
    }
    /// `Some(reason)` when this record must not be rolled back without an
    /// operator, for example because it was created under recovery
    /// semantics this build does not share (a batch it submitted may still
    /// be outstanding and unfenced). Automatic recovery then refuses with
    /// [`TransactionError::RecoveryBlocked`]; the operator path
    /// ([`TransactionRunner::rollback_by_operator`]) is still allowed.
    fn automatic_recovery_blocked(&self, _record: &TransactionRecord) -> Option<String> {
        None
    }
    /// Exceptional reboot recovery. Return true only after validating the full
    /// record, persisted deadline/arm and a real boot change, restoring only
    /// absent owned resources, and verifying the scoped restored state. Foreign
    /// whole-ruleset equality is deliberately not required on this path.
    /// Unsupported backends must refuse authorization without mutation.
    fn restore_checkpoint_after_reboot(&self, _record: &TransactionRecord) -> Result<bool> {
        Ok(false)
    }
    fn preflight(&self, plan: &TransactionPlan) -> Result<()>;
    fn checkpoint(&self, plan: &TransactionPlan) -> Result<Checkpoint>;
    /// Arm independent recovery only after the durable checkpoint exists.
    fn arm_recovery(
        &self,
        _plan: &TransactionPlan,
        _checkpoint: &Checkpoint,
        _deadline: &ConfirmationDeadline,
    ) -> Result<()> {
        Ok(())
    }
    fn current_fingerprint(&self, domain: &str) -> Result<String>;
    /// Whether `current` names the state `expected` does, in whichever
    /// encoding this backend's fingerprints have had.
    fn state_is(&self, current: &str, expected: &str) -> bool {
        current == expected
    }
    /// Whether the live state, which is no longer `expected`, differs from it
    /// only in what this backend tolerates and admits `plan` again, both
    /// judged on one observation. Asked only before a change and before it is
    /// confirmed, never by recovery. The default tolerates nothing.
    fn readmits(&self, _plan: &TransactionPlan, _expected: &str) -> Result<bool> {
        Ok(false)
    }
    /// Whether the backend's owned state is already exactly at the checkpoint.
    /// Backends may recognize a safe no-op restoration even when unrelated
    /// foreign state changed, but must never mutate that foreign state.
    fn is_checkpoint_restored(
        &self,
        plan: &TransactionPlan,
        _checkpoint: &Checkpoint,
    ) -> Result<bool> {
        Ok(self.current_fingerprint(&plan.ownership_domain)? == plan.ownership_fingerprint)
    }
    fn apply(&self, plan: &TransactionPlan) -> Result<ApplyReport>;
    fn verify(&self, plan: &TransactionPlan) -> Result<()>;
    fn rollback(&self, checkpoint: &Checkpoint) -> Result<()>;
    /// Recover an interrupted apply only when the backend can prove that the
    /// current owned state is the complete state described by `plan`.
    /// Before any mutation, also validate checkpoint-bound foreign state;
    /// missing post-apply metadata does not waive concurrency preconditions.
    fn rollback_interrupted(
        &self,
        _plan: &TransactionPlan,
        _checkpoint: &Checkpoint,
    ) -> Result<()> {
        Err(TransactionError::PostApplyFingerprintUnavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub complete: bool,
    pub ownership_fingerprint: String,
    /// What other managers' state did between the last comparison before the
    /// change and `ownership_fingerprint`, which alone cannot say.
    pub foreign: ForeignMove,
}

/// What other managers' state did while a change was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignMove {
    Unchanged,
    /// Only in what the backend tolerates, and the plan was admitted again.
    Readmitted,
    /// Anything else: the change is rolled back. Says why when an admission
    /// could not be made.
    Changed(Option<String>),
}

/// Where a backend's owned state stands for a rollback; see
/// [`TransactionBackend::owned_rollback_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedRollbackState {
    /// Exactly the checkpoint: nothing to undo.
    AtCheckpoint,
    /// Exactly what this transaction applied: safe to restore.
    AsApplied,
    /// A state in the backend's own format that is neither: someone
    /// changed the owned state; refuse.
    Changed,
    /// The record describes owned state in a format this backend cannot
    /// reconstruct (an older, unsupported representation). Only an
    /// operator-confirmed rollback may proceed, through the whole-state
    /// guards with the recorded post-Apply fingerprint.
    Unsupported,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum TransactionError {
    #[error("confirmation refused: {0}")]
    ConfirmationRefused(String),
    /// The record is in place as confirmed, but writing it reported an error.
    #[error(
        "the transaction is confirmed, but the confirmation may not survive a crash or power loss: {0}"
    )]
    ConfirmationNotDurable(String),
    #[error("transaction is not in an applicable state")]
    InvalidState,
    #[error("transaction is already owned by another operation")]
    Busy,
    #[error("transaction deadline has expired")]
    Expired,
    #[error("confirmation token is invalid for this transaction")]
    InvalidToken,
    #[error("checkpoint integrity verification failed")]
    CorruptCheckpoint,
    #[error("ownership changed outside the transaction")]
    OwnershipChanged,
    #[error("post-apply ownership fingerprint was not durably recorded")]
    PostApplyFingerprintUnavailable,
    #[error("backend: {0}")]
    Backend(String),
    #[error("store: {0}")]
    Store(String),
    #[error("token source: {0}")]
    Token(String),
    #[error("clock source: {0}")]
    Clock(String),
    /// A backend refused in `apply_record` before changing anything. The
    /// runner unwraps it: the transaction fails with the inner error and no
    /// rollback is attempted, because there is nothing to roll back.
    #[error("{0}")]
    RefusedBeforeMutation(Box<TransactionError>),
    /// Automatic recovery must not touch this transaction; an operator has
    /// to check the stated condition and run the manual rollback.
    #[error("automatic recovery is blocked, operator action required: {0}")]
    RecoveryBlocked(String),
}

/// Starts the record diagnostic of why a changed state was not admitted
/// again. The reason may be that it could not be observed, so it does not say
/// what changed. Additive: the transaction's error stays
/// [`TransactionError::OwnershipChanged`]. A backend's `checkpoint` reports
/// such a reason as a [`TransactionError::Backend`] that starts with it.
pub const NOT_READMITTED: &str = "the changed ruleset was not admitted again: ";

/// The `progress` entry of a transaction during which another manager's state
/// moved and was admitted again.
pub const FOREIGN_READMITTED: &str = "foreign-readmitted-v1";

/// Prefix of the diagnostic that keeps the whole-state fingerprint observed
/// after a failed or ambiguous apply. It is evidence for the operator only,
/// never post-Apply proof.
pub const FAILED_APPLY_OBSERVATION: &str = "whole-state fingerprint observed after the failed apply (diagnostic only, not post-Apply proof): ";

#[derive(Debug, Default)]
struct DomainLocks(Mutex<BTreeMap<String, String>>);
impl DomainLocks {
    fn acquire(&self, domain: &str, transaction: &str) -> Result<bool> {
        let mut locks = self
            .0
            .lock()
            .map_err(|_| TransactionError::Store("lock poisoned".into()))?;
        match locks.get(domain) {
            Some(owner) if owner != transaction => Err(TransactionError::Busy),
            Some(_) => Ok(false),
            None => {
                locks.insert(domain.into(), transaction.into());
                Ok(true)
            }
        }
    }
    fn release(&self, domain: &str, transaction: &str) {
        if let Ok(mut locks) = self.0.lock() {
            if locks.get(domain).is_some_and(|owner| owner == transaction) {
                locks.remove(domain);
            }
        }
    }
}

/// Runs once the transaction has passed every pre-mutation check, as the
/// last thing before the backend submits its change (see
/// [`TransactionRunner::with_before_submit`]).
pub type BeforeSubmit = Box<dyn Fn() -> Result<()> + Send + Sync>;

/// Serializes the host state a later confirmation is judged against (see
/// [`TransactionRunner::with_committed_snapshot`]).
pub type CommittedSnapshot = Box<dyn Fn() -> Result<String> + Send + Sync>;

/// Judges a confirmation against the stored snapshot (see
/// [`TransactionRunner::with_confirmation_guard`]).
pub type ConfirmationGuard = Box<dyn Fn(&str) -> Result<()> + Send + Sync>;

pub struct TransactionRunner<B, S, C, T> {
    backend: B,
    store: S,
    clock: C,
    tokens: T,
    locks: Arc<DomainLocks>,
    before_submit: Option<BeforeSubmit>,
    committed_snapshot: Option<CommittedSnapshot>,
    confirmation_guard: Option<ConfirmationGuard>,
}

/// A recovery-only process boundary. It owns the durable store and backend
/// capabilities needed to resume transactions, but has no token source and
/// exposes no apply or confirmation operations. A host may launch this
/// component independently; this type does not install or supervise an OS
/// process itself.
pub struct RecoverySupervisor<B, S, C> {
    backend: B,
    store: S,
    clock: C,
    locks: Arc<DomainLocks>,
}

impl<B, S, C> RecoverySupervisor<B, S, C>
where
    B: TransactionBackend,
    S: TransactionStore,
    C: Clock,
{
    pub fn new(backend: B, store: S, clock: C) -> Self {
        Self {
            backend,
            store,
            clock,
            locks: Arc::new(DomainLocks::default()),
        }
    }

    /// Recover durable transactions that were interrupted before confirmation.
    pub fn recover(&self) -> Result<Vec<String>> {
        recover_pending(&self.backend, &self.store, &self.clock, &self.locks, true)
    }
}

impl<B, S, C, T> TransactionRunner<B, S, C, T>
where
    B: TransactionBackend,
    S: TransactionStore,
    C: Clock,
    T: TokenSource,
{
    pub fn new(backend: B, store: S, clock: C, tokens: T) -> Self {
        Self {
            backend,
            store,
            clock,
            tokens,
            locks: Arc::new(DomainLocks::default()),
            before_submit: None,
            committed_snapshot: None,
            confirmation_guard: None,
        }
    }

    /// Records host state right after the change commits, under the
    /// transaction lock; it is stored beside the record and bound to it. A
    /// failure rolls the change back.
    #[must_use]
    pub fn with_committed_snapshot(mut self, snapshot: CommittedSnapshot) -> Self {
        self.committed_snapshot = Some(snapshot);
        self
    }

    /// A last check of a confirmation, under the transaction lock and after
    /// every other check, against the verified snapshot. A missing, altered
    /// or unreadable snapshot refuses before the guard runs; a refusal leaves
    /// the transaction awaiting confirmation until its deadline.
    #[must_use]
    pub fn with_confirmation_guard(mut self, guard: ConfirmationGuard) -> Self {
        self.confirmation_guard = Some(guard);
        self
    }

    /// A notice that runs at the backend's last guard: after the persisted
    /// record, the checkpoint, the arming, the ownership recheck, the
    /// backend's own admission and revalidation and a confirmation deadline
    /// check have all passed (never for an Apply refused earlier). The
    /// deadline is then checked again, as the last guard before the first
    /// change is submitted, so a notice that blocks past it refuses the
    /// transaction after the notice ran. A notice error also refuses it.
    /// Both refusals happen before any mutation.
    #[must_use]
    pub fn with_before_submit(mut self, notice: BeforeSubmit) -> Self {
        self.before_submit = Some(notice);
        self
    }

    pub fn start(&self, plan: TransactionPlan) -> Result<ConfirmationToken> {
        if plan.transaction_id.is_empty()
            || plan.transaction_id.chars().any(char::is_control)
            || plan.ownership_domain.is_empty()
            || plan.ownership_fingerprint.is_empty()
        {
            return Err(TransactionError::InvalidState);
        }
        plan.validate_for_execution()?;
        let domain = plan.ownership_domain.clone();
        let transaction_id = plan.transaction_id.clone();
        let newly_acquired = self.locks.acquire(&domain, &plan.transaction_id)?;
        if !newly_acquired {
            return Err(TransactionError::Busy);
        }
        if let Err(error) = self.store.acquire_domain(&domain, &plan.transaction_id) {
            self.locks.release(&domain, &plan.transaction_id);
            return Err(error);
        }
        match self.store.load(&plan.transaction_id) {
            Ok(Some(_)) => {
                self.locks.release(&domain, &transaction_id);
                self.store.release_domain(&domain, &transaction_id);
                return Err(TransactionError::InvalidState);
            }
            Ok(None) => {}
            Err(error) => {
                self.locks.release(&domain, &transaction_id);
                self.store.release_domain(&domain, &transaction_id);
                return Err(error);
            }
        }
        match self.store.list() {
            Ok(records)
                if records.iter().any(|record| {
                    record.plan.ownership_domain == domain
                        && (!record.state.is_terminal()
                            || record.state == TransactionState::RollbackFailure)
                }) =>
            {
                self.locks.release(&domain, &transaction_id);
                self.store.release_domain(&domain, &transaction_id);
                return Err(TransactionError::Busy);
            }
            Ok(_) => {}
            Err(error) => {
                self.locks.release(&domain, &transaction_id);
                self.store.release_domain(&domain, &transaction_id);
                return Err(error);
            }
        }
        let result = self.start_locked(plan);
        if result.is_err() {
            self.locks.release(&domain, &transaction_id);
            self.store.release_domain(&domain, &transaction_id);
        }
        result
    }

    /// Whether the live `current` state still is `expected`, or differs from
    /// it only in what the backend tolerates and admits the plan again. An
    /// admission that cannot be made is a change, and why it could not is
    /// kept in `diagnostics`.
    fn still_admitted(
        &self,
        plan: &TransactionPlan,
        current: &str,
        expected: &str,
        diagnostics: &mut Vec<String>,
    ) -> bool {
        self.backend.state_is(current, expected)
            || self
                .backend
                .readmits(plan, expected)
                .unwrap_or_else(|error| {
                    diagnostics.push(sanitize(&format!("{NOT_READMITTED}{error}")));
                    false
                })
    }

    fn start_locked(&self, mut plan: TransactionPlan) -> Result<ConfirmationToken> {
        plan.deadline_seconds = plan.deadline_seconds.min(300);
        let mut record = TransactionRecord {
            plan,
            state: TransactionState::Preflight,
            checkpoint: None,
            confirmation_token_hash: None,
            confirmed_deadline: None,
            post_apply_fingerprint: None,
            progress: Vec::new(),
            diagnostics: Vec::new(),
        };
        if let Err(store_error) = self.store.save(&record) {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(store_error);
        }
        if let Err(error) = self.backend.preflight(&record.plan) {
            record.state = TransactionState::Failure;
            record.diagnostics.push(sanitize(&error.to_string()));
            self.store.save(&record)?;
            return Err(error);
        }
        let change_artifact = match self.backend.change_artifact(&record.plan) {
            Ok(artifact) => artifact,
            Err(error) => {
                record.state = TransactionState::Failure;
                record.diagnostics.push(sanitize(&error.to_string()));
                self.store.save(&record)?;
                return Err(error);
            }
        };
        if let Some(artifact) = change_artifact.as_ref() {
            if let Err(error) = self
                .store
                .save_change_artifact(&record.plan.transaction_id, artifact)
            {
                record.state = TransactionState::Failure;
                record.diagnostics.push(sanitize(&error.to_string()));
                self.store.save(&record)?;
                return Err(error);
            }
        }
        self.store.save(&record)?;
        record.state = TransactionState::Checkpoint;
        record.checkpoint = Some(match self.backend.checkpoint(&record.plan) {
            Ok(checkpoint) => checkpoint,
            Err(error) => {
                let error = match error {
                    TransactionError::Backend(reason) if reason.starts_with(NOT_READMITTED) => {
                        record.diagnostics.push(sanitize(&reason));
                        TransactionError::OwnershipChanged
                    }
                    other => other,
                };
                record.state = TransactionState::Failure;
                record.diagnostics.push(sanitize(&error.to_string()));
                let _ = self.store.save(&record);
                return Err(error);
            }
        });
        if !record
            .checkpoint
            .as_ref()
            .is_some_and(Checkpoint::is_intact)
        {
            record.state = TransactionState::Failure;
            self.store.save(&record)?;
            return Err(TransactionError::CorruptCheckpoint);
        }
        if record.checkpoint.as_ref().is_none_or(|checkpoint| {
            checkpoint.owner_fingerprint.is_empty()
                || checkpoint.owner_fingerprint != record.plan.ownership_fingerprint
        }) {
            return self.fail_before_mutation(record, TransactionError::OwnershipChanged);
        }
        let reading = match self.clock.now() {
            Ok(reading) => reading,
            Err(error) => return self.fail_before_mutation(record, error),
        };
        let deadline = ConfirmationDeadline::after(&reading, record.plan.deadline_seconds);
        record.confirmed_deadline = Some(deadline.clone());
        self.store.save(&record)?;
        if let Err(error) = self.backend.arm_recovery(
            &record.plan,
            record
                .checkpoint
                .as_ref()
                .ok_or(TransactionError::CorruptCheckpoint)?,
            &deadline,
        ) {
            record.state = TransactionState::Failure;
            record.diagnostics.push(sanitize(&error.to_string()));
            self.store.save(&record)?;
            return Err(error);
        }
        let current = match self
            .backend
            .current_fingerprint(&record.plan.ownership_domain)
        {
            Ok(value) => value,
            Err(error) => return self.fail_before_mutation(record, error),
        };
        if !self.still_admitted(
            &record.plan,
            &current,
            &record.plan.ownership_fingerprint,
            &mut record.diagnostics,
        ) {
            return self.fail_before_mutation(record, TransactionError::OwnershipChanged);
        }
        let persisted_artifact = if change_artifact.is_some() {
            match self.store.load_change_artifact(&record.plan.transaction_id) {
                Ok(Some(artifact)) => Some(artifact),
                Ok(None) => {
                    return self.fail_before_mutation(
                        record,
                        TransactionError::Store(
                            "durable change artifact disappeared before apply".into(),
                        ),
                    );
                }
                Err(error) => return self.fail_before_mutation(record, error),
            }
        } else {
            None
        };
        // Arming and live inspection consume the already persisted deadline.
        // Never extend that deadline or enter Applying with an expired arm.
        if let Err(error) = self.require_unexpired_deadline(&record) {
            return self.fail_before_mutation(record, error);
        }
        record.state = TransactionState::Applying;
        record.progress.push("apply_started".into());
        self.store.save(&record)?;
        // Durable persistence can itself stall. Recheck before handing over
        // to the backend, including boot/clock uncertainty. The backend's own
        // read-only revalidation takes time too, so it calls the same check
        // again immediately before its first change.
        if let Err(error) = self.require_unexpired_deadline(&record) {
            return self.fail_before_mutation(record, error);
        }
        let report = match self
            .backend
            .apply_record(&record, persisted_artifact.as_ref(), &|| {
                // An Apply that has already expired gets no notice.
                self.require_unexpired_deadline(&record)?;
                if let Some(notice) = &self.before_submit {
                    notice()?;
                }
                // The last guard: the notice can block for any time.
                self.require_unexpired_deadline(&record)
            }) {
            Ok(report) => report,
            // Nothing was changed: fail like any other pre-mutation refusal
            // instead of recording a post-apply state and rolling back a
            // mutation that never happened.
            Err(TransactionError::RefusedBeforeMutation(reason)) => {
                return self.fail_before_mutation(record, *reason);
            }
            Err(error) => {
                // What is live after a failed or ambiguous submission is not
                // proof of what this transaction applied: another manager may
                // own part of it. It is kept as a diagnostic only and never
                // becomes the post-Apply fingerprint, so it can never
                // authorize a rollback write.
                if let Ok(fingerprint) = self
                    .backend
                    .current_fingerprint(&record.plan.ownership_domain)
                {
                    record
                        .diagnostics
                        .push(format!("{FAILED_APPLY_OBSERVATION}{fingerprint}"));
                }
                return self.recover_record(record, error);
            }
        };
        record.post_apply_fingerprint = Some(report.ownership_fingerprint);
        if record
            .post_apply_fingerprint
            .as_ref()
            .is_none_or(String::is_empty)
        {
            return self.recover_record(record, TransactionError::OwnershipChanged);
        }
        match report.foreign {
            ForeignMove::Unchanged => {}
            ForeignMove::Readmitted => note_readmission(&mut record),
            ForeignMove::Changed(reason) => {
                if let Some(reason) = reason {
                    record
                        .diagnostics
                        .push(sanitize(&format!("{NOT_READMITTED}{reason}")));
                }
                return self.recover_record(record, TransactionError::OwnershipChanged);
            }
        }
        if let Some(capture) = &self.committed_snapshot {
            let id = record.plan.transaction_id.clone();
            match capture().and_then(|snapshot| {
                self.store.save_connection_snapshot(&id, &snapshot)?;
                Ok(connection_snapshot_entry(&id, &snapshot))
            }) {
                Ok(entry) => record.progress.push(entry),
                Err(error) => return self.recover_record(record, error),
            }
        }
        let applied = record.post_apply_fingerprint.clone().unwrap_or_default();
        match self
            .backend
            .current_fingerprint(&record.plan.ownership_domain)
        {
            Ok(current)
                if self.still_admitted(
                    &record.plan,
                    &current,
                    &applied,
                    &mut record.diagnostics,
                ) =>
            {
                if !self.backend.state_is(&current, &applied) {
                    note_readmission(&mut record);
                }
            }
            Ok(_) => return self.recover_record(record, TransactionError::OwnershipChanged),
            Err(error) => return self.recover_record(record, error),
        }
        if !report.complete {
            return self.recover_record(
                record,
                TransactionError::Backend("partial application".into()),
            );
        }
        record.state = TransactionState::Verifying;
        if let Err(error) = self.store.save(&record) {
            return self.recover_record(record, error);
        }
        if let Err(error) = self.backend.verify(&record.plan) {
            return self.recover_record(record, error);
        }
        // `verify` only reads, so what moved meanwhile is not what this
        // transaction applied: it is judged like any later change, and the
        // post-Apply fingerprint stays the one taken after the batch.
        match self
            .backend
            .current_fingerprint(&record.plan.ownership_domain)
        {
            Ok(current)
                if self.still_admitted(
                    &record.plan,
                    &current,
                    &applied,
                    &mut record.diagnostics,
                ) =>
            {
                if !self.backend.state_is(&current, &applied) {
                    note_readmission(&mut record);
                }
            }
            Ok(_) => return self.recover_record(record, TransactionError::OwnershipChanged),
            Err(error) => return self.recover_record(record, error),
        }
        let token = match self.tokens.token() {
            Ok(token) => token,
            Err(error) => return self.recover_record(record, error),
        };
        record.confirmation_token_hash = Some(token_hash(&record.plan.transaction_id, &token));
        record.state = TransactionState::Confirmation;
        if let Err(error) = self.store.save(&record) {
            return self.recover_record(record, error);
        }
        Ok(ConfirmationToken(token))
    }

    /// The snapshot stored for `record`, if it is the one the record binds.
    fn verified_connection_snapshot(&self, record: &TransactionRecord) -> Result<String> {
        let refused = |reason: &str| {
            TransactionError::ConfirmationRefused(format!(
                "the record of the connections open when the change was applied {reason}; it cannot be told whether this session predates the change. Do not confirm: the change rolls back at the deadline"
            ))
        };
        let id = &record.plan.transaction_id;
        let snapshot = match self.store.load_connection_snapshot(id) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Err(refused("is missing")),
            Err(error) => return Err(refused(&format!("cannot be read ({error})"))),
        };
        if !record
            .progress
            .contains(&connection_snapshot_entry(id, &snapshot))
        {
            return Err(refused("does not match the transaction record"));
        }
        Ok(snapshot)
    }

    fn require_unexpired_deadline(&self, record: &TransactionRecord) -> Result<()> {
        let deadline = record
            .confirmed_deadline
            .as_ref()
            .ok_or(TransactionError::Expired)?;
        let reading = self.clock.now()?;
        if deadline.is_expired_at(&reading) {
            return Err(TransactionError::Expired);
        }
        Ok(())
    }

    fn fail_before_mutation(
        &self,
        mut record: TransactionRecord,
        error: TransactionError,
    ) -> Result<ConfirmationToken> {
        record.state = TransactionState::Failure;
        record.diagnostics.push(sanitize(&error.to_string()));
        self.store.save(&record)?;
        Err(error)
    }
    fn recover_record(
        &self,
        mut record: TransactionRecord,
        error: TransactionError,
    ) -> Result<ConfirmationToken> {
        record.state = TransactionState::Rollback;
        record.diagnostics.push(sanitize(&error.to_string()));
        let persistence_error = self.store.save(&record).err();
        match rollback_record(
            &self.backend,
            &self.store,
            &mut record,
            RollbackAuthority::Automatic,
        ) {
            Ok(()) => {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.locks
                    .release(&record.plan.ownership_domain, &record.plan.transaction_id);
                Err(persistence_error.unwrap_or(error))
            }
            Err(rollback) => {
                record.state = TransactionState::RollbackFailure;
                push_rollback_diagnostic(&mut record, &rollback);
                let _ = self.store.save(&record);
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.locks
                    .release(&record.plan.ownership_domain, &record.plan.transaction_id);
                Err(rollback)
            }
        }
    }

    pub fn confirm(&self, id: &str, token: &ConfirmationToken) -> Result<()> {
        let mut record = self.store.load(id)?.ok_or(TransactionError::InvalidState)?;
        let lock_domain = record.plan.ownership_domain.clone();
        let lock_owner = record.plan.transaction_id.clone();
        self.locks
            .acquire(&record.plan.ownership_domain, &record.plan.transaction_id)?;
        let release_lock = |locks: &DomainLocks, record: &TransactionRecord| {
            locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
        };
        if let Err(error) = self
            .store
            .acquire_domain(&record.plan.ownership_domain, &record.plan.transaction_id)
        {
            release_lock(&self.locks, &record);
            return Err(error);
        }
        record = match self.store.load(id) {
            Ok(Some(record)) => record,
            Ok(None) => {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                release_lock(&self.locks, &record);
                return Err(TransactionError::InvalidState);
            }
            Err(error) => {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                release_lock(&self.locks, &record);
                return Err(error);
            }
        };
        if record.plan.transaction_id != id || record.plan.ownership_domain != lock_domain {
            self.store.release_domain(&lock_domain, &lock_owner);
            self.locks.release(&lock_domain, &lock_owner);
            return Err(TransactionError::InvalidState);
        }
        if record.state == TransactionState::Confirmed {
            // An earlier confirm may have warned that this is not durable.
            let synced = self
                .store
                .sync()
                .map_err(|error| TransactionError::ConfirmationNotDurable(error.to_string()));
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            release_lock(&self.locks, &record);
            return synced;
        }
        if record.state != TransactionState::Confirmation {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            release_lock(&self.locks, &record);
            return Err(TransactionError::InvalidState);
        }
        let Some(deadline) = record.confirmed_deadline.as_ref() else {
            let result = self
                .recover_record(record, TransactionError::Expired)
                .map(|_| ());
            return result;
        };
        let reading = match self.clock.now() {
            Ok(reading) => reading,
            Err(error) => {
                let result = self.recover_record(record, error).map(|_| ());
                return result;
            }
        };
        if deadline.is_expired_at(&reading) {
            let result = self
                .recover_record(record, TransactionError::Expired)
                .map(|_| ());
            return result;
        }
        let Some(expected) = record.post_apply_fingerprint.clone() else {
            let result = self
                .recover_record(record, TransactionError::PostApplyFingerprintUnavailable)
                .map(|_| ());
            return result;
        };
        match self
            .backend
            .current_fingerprint(&record.plan.ownership_domain)
        {
            Ok(current)
                if self.still_admitted(
                    &record.plan,
                    &current,
                    &expected,
                    &mut record.diagnostics,
                ) =>
            {
                // Admitting it again takes time.
                if let Err(error) = self.require_unexpired_deadline(&record) {
                    return self.recover_record(record, error).map(|_| ());
                }
                if !self.backend.state_is(&current, &expected) {
                    note_readmission(&mut record);
                }
            }
            Ok(_) => {
                let result = self
                    .recover_record(record, TransactionError::OwnershipChanged)
                    .map(|_| ());
                return result;
            }
            Err(error) => {
                let result = self.recover_record(record, error).map(|_| ());
                return result;
            }
        }
        if record.confirmation_token_hash.as_deref() != Some(token_hash(id, &token.0).as_str()) {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            release_lock(&self.locks, &record);
            return Err(TransactionError::InvalidToken);
        }
        if let Some(guard) = &self.confirmation_guard {
            let judged = self
                .verified_connection_snapshot(&record)
                .and_then(|snapshot| guard(&snapshot));
            // The guard takes time (`/proc`, a socket dump): the deadline may
            // have passed meanwhile.
            if let Err(error) = self.require_unexpired_deadline(&record) {
                return self.recover_record(record, error).map(|_| ());
            }
            if let Err(error) = judged {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                release_lock(&self.locks, &record);
                return Err(error);
            }
        }
        record.state = TransactionState::Confirmed;
        record.confirmation_token_hash = None;
        if let Err(mut error) = confirmation::save_confirmed(&self.store, &mut record) {
            // The write can fail after the record was replaced (the directory
            // sync): it is then confirmed, and nothing will roll it back.
            if matches!(
                self.store.load(id),
                Ok(Some(saved)) if saved.state == TransactionState::Confirmed
            ) {
                error = TransactionError::ConfirmationNotDurable(error.to_string());
            }
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            release_lock(&self.locks, &record);
            return Err(error);
        }
        release_lock(&self.locks, &record);
        self.store
            .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        self.store
            .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        Ok(())
    }

    pub fn abort(&self, id: &str) -> Result<()> {
        let mut record = self.store.load(id)?.ok_or(TransactionError::InvalidState)?;
        self.locks
            .acquire(&record.plan.ownership_domain, &record.plan.transaction_id)?;
        if let Err(error) = self
            .store
            .acquire_domain(&record.plan.ownership_domain, &record.plan.transaction_id)
        {
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(error);
        }
        if record.state.may_have_mutated() {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(TransactionError::InvalidState);
        }
        let previous_state = record.state;
        record.state = TransactionState::Abort;
        if let Err(error) = self.store.save_if_state(&record, previous_state) {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(error);
        }
        self.locks
            .release(&record.plan.ownership_domain, &record.plan.transaction_id);
        self.store
            .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        Ok(())
    }

    /// Resume recovery explicitly.  Calling this after a successful rollback
    /// is a no-op, which lets an interrupted supervisor retry safely. This
    /// is the automatic path: a record the backend blocks from automatic
    /// recovery is refused with [`TransactionError::RecoveryBlocked`].
    pub fn rollback(&self, id: &str) -> Result<()> {
        self.rollback_with(id, RollbackAuthority::Automatic)
    }

    /// The operator's explicit rollback (`recover --rollback`). It runs every
    /// guard the automatic path does, and additionally may proceed where the
    /// backend requires an operator: a record created under other recovery
    /// semantics, or owned state in a format the backend cannot verify, which
    /// then goes through the whole-state guards with its recorded post-Apply
    /// fingerprint.
    pub fn rollback_by_operator(&self, id: &str) -> Result<()> {
        self.rollback_with(id, RollbackAuthority::Operator)
    }

    fn rollback_with(&self, id: &str, authority: RollbackAuthority) -> Result<()> {
        let mut record = self.store.load(id)?.ok_or(TransactionError::InvalidState)?;
        let lock_domain = record.plan.ownership_domain.clone();
        let lock_owner = record.plan.transaction_id.clone();
        if record.state == TransactionState::RolledBack {
            return Ok(());
        }
        if !record.state.may_have_mutated() || record.state == TransactionState::Confirmed {
            return Err(TransactionError::InvalidState);
        }
        self.locks
            .acquire(&record.plan.ownership_domain, &record.plan.transaction_id)?;
        if let Err(error) = self
            .store
            .acquire_domain(&record.plan.ownership_domain, &record.plan.transaction_id)
        {
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(error);
        }
        record = match self.store.load(id) {
            Ok(Some(record)) => record,
            Ok(None) => {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.locks
                    .release(&record.plan.ownership_domain, &record.plan.transaction_id);
                return Err(TransactionError::InvalidState);
            }
            Err(error) => {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.locks
                    .release(&record.plan.ownership_domain, &record.plan.transaction_id);
                return Err(error);
            }
        };
        if record.plan.transaction_id != id || record.plan.ownership_domain != lock_domain {
            self.store.release_domain(&lock_domain, &lock_owner);
            self.locks.release(&lock_domain, &lock_owner);
            return Err(TransactionError::InvalidState);
        }
        if record.state == TransactionState::RolledBack {
            self.store.release_domain(&lock_domain, &lock_owner);
            self.locks.release(&lock_domain, &lock_owner);
            return Ok(());
        }
        if !record.state.may_have_mutated() || record.state == TransactionState::Confirmed {
            self.store.release_domain(&lock_domain, &lock_owner);
            self.locks.release(&lock_domain, &lock_owner);
            return Err(TransactionError::InvalidState);
        }
        let previous_state = record.state;
        record.state = TransactionState::Rollback;
        if let Err(error) = self.store.save_if_state(&record, previous_state) {
            self.store
                .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            self.locks
                .release(&record.plan.ownership_domain, &record.plan.transaction_id);
            return Err(error);
        }
        let result = rollback_record(&self.backend, &self.store, &mut record, authority);
        if result.is_err() {
            record.state = TransactionState::RollbackFailure;
            if let Err(rollback_error) = &result {
                push_rollback_diagnostic(&mut record, rollback_error);
            }
            if let Err(error) = self.store.save(&record) {
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.store
                    .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                self.locks
                    .release(&record.plan.ownership_domain, &record.plan.transaction_id);
                return Err(error);
            }
        }
        self.store
            .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        self.store
            .release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        self.locks
            .release(&record.plan.ownership_domain, &record.plan.transaction_id);
        result
    }

    pub fn recover(&self) -> Result<Vec<String>> {
        recover_pending(&self.backend, &self.store, &self.clock, &self.locks, false)
    }
}

fn recover_pending<B, S, C>(
    backend: &B,
    store: &S,
    clock: &C,
    locks: &DomainLocks,
    exclusive_domain_lock: bool,
) -> Result<Vec<String>>
where
    B: TransactionBackend,
    S: TransactionStore,
    C: Clock,
{
    let mut recovered = Vec::new();
    for mut record in store.list()? {
        if !matches!(
            record.state,
            TransactionState::Preflight
                | TransactionState::Checkpoint
                | TransactionState::Applying
                | TransactionState::Verifying
                | TransactionState::Confirmation
                | TransactionState::Rollback
                | TransactionState::RollbackFailure
        ) {
            continue;
        }
        if record.state == TransactionState::Confirmation {
            let expired = match record.confirmed_deadline.as_ref() {
                Some(deadline) => match clock.now() {
                    Ok(reading) => deadline.is_expired_at(&reading),
                    Err(error) => {
                        record.diagnostics.push(sanitize(&error.to_string()));
                        true
                    }
                },
                None => {
                    record
                        .diagnostics
                        .push("confirmation deadline missing; expiring conservatively".into());
                    true
                }
            };
            if !expired {
                continue;
            }
        }
        let newly_acquired =
            locks.acquire(&record.plan.ownership_domain, &record.plan.transaction_id)?;
        if exclusive_domain_lock && !newly_acquired {
            return Err(TransactionError::Busy);
        }
        let store_lock = if exclusive_domain_lock {
            store.acquire_domain_exclusive(
                &record.plan.ownership_domain,
                &record.plan.transaction_id,
            )
        } else {
            store.acquire_domain(&record.plan.ownership_domain, &record.plan.transaction_id)
        };
        if let Err(error) = store_lock {
            if newly_acquired {
                locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
            }
            return Err(error);
        }
        if matches!(
            record.state,
            TransactionState::Preflight | TransactionState::Checkpoint
        ) || (record.state == TransactionState::Applying
            && !record.progress.iter().any(|step| step == "apply_started"))
        {
            let previous_state = record.state;
            record.state = TransactionState::Failure;
            record.diagnostics.push("recovered before mutation".into());
            let result = store.save_if_state(&record, previous_state);
            locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
            store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            if !exclusive_domain_lock {
                store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            }
            result?;
            recovered.push(record.plan.transaction_id.clone());
            continue;
        }
        if record.state != TransactionState::Rollback {
            let previous_state = record.state;
            record.state = TransactionState::Rollback;
            if let Err(error) = store.save_if_state(&record, previous_state) {
                locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
                store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
                return Err(error);
            }
        }
        if let Err(rollback_error) =
            rollback_record(backend, store, &mut record, RollbackAuthority::Automatic)
        {
            record.state = TransactionState::RollbackFailure;
            push_rollback_diagnostic(&mut record, &rollback_error);
            let _ = store.save(&record);
            locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
            store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            if !exclusive_domain_lock {
                store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
            }
            return Err(rollback_error);
        }
        recovered.push(record.plan.transaction_id.clone());
        locks.release(&record.plan.ownership_domain, &record.plan.transaction_id);
        store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
        store.release_domain(&record.plan.ownership_domain, &record.plan.transaction_id);
    }
    Ok(recovered)
}

/// Who asked for a rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollbackAuthority {
    /// The runner's own recovery or the supervisor.
    Automatic,
    /// An operator's explicit `recover --rollback`.
    Operator,
}

fn rollback_record<B, S>(
    backend: &B,
    store: &S,
    record: &mut TransactionRecord,
    authority: RollbackAuthority,
) -> Result<()>
where
    B: TransactionBackend,
    S: TransactionStore,
{
    let checkpoint = record
        .checkpoint
        .as_ref()
        .ok_or(TransactionError::CorruptCheckpoint)?;
    if checkpoint.owner_fingerprint != record.plan.ownership_fingerprint {
        return Err(TransactionError::OwnershipChanged);
    }
    if !checkpoint.is_intact() {
        return Err(TransactionError::CorruptCheckpoint);
    }
    if authority == RollbackAuthority::Automatic {
        if let Some(reason) = backend.automatic_recovery_blocked(record) {
            return Err(TransactionError::RecoveryBlocked(reason));
        }
    }
    if backend.restore_checkpoint_after_reboot(record)? {
        record.state = TransactionState::RolledBack;
        store.save(record)?;
        return Ok(());
    }
    // Owned-scope rollback: decided from the backend's own state, so a
    // foreign change during the window (a container recreated, a manager
    // reload) no longer strands the unconfirmed change.
    match backend.owned_rollback_state(record)? {
        Some(OwnedRollbackState::AtCheckpoint) => {
            record.state = TransactionState::RolledBack;
            store.save(record)?;
            return Ok(());
        }
        Some(OwnedRollbackState::AsApplied) => {
            backend.rollback_owned(record, checkpoint)?;
            if backend.owned_rollback_state(record)? != Some(OwnedRollbackState::AtCheckpoint) {
                return Err(TransactionError::OwnershipChanged);
            }
            record.state = TransactionState::RolledBack;
            store.save(record)?;
            return Ok(());
        }
        Some(OwnedRollbackState::Changed) => return Err(TransactionError::OwnershipChanged),
        Some(OwnedRollbackState::Unsupported) if authority == RollbackAuthority::Automatic => {
            return Err(TransactionError::RecoveryBlocked(format!(
                "the owned state of transaction {} is in a format this build cannot verify; check that it is what that transaction applied, then run the manual rollback",
                record.plan.transaction_id
            )));
        }
        // Operator-confirmed: only the whole-state guards with a recorded
        // post-Apply fingerprint may authorize a write.
        Some(OwnedRollbackState::Unsupported) if record.post_apply_fingerprint.is_none() => {
            return Err(TransactionError::PostApplyFingerprintUnavailable);
        }
        Some(OwnedRollbackState::Unsupported) | None => {}
    }
    if backend.is_checkpoint_restored(&record.plan, checkpoint)? {
        record.state = TransactionState::RolledBack;
        store.save(record)?;
        return Ok(());
    }
    // Only a fingerprint recorded on the success path is post-Apply proof;
    // a failed apply never records one (see `FAILED_APPLY_OBSERVATION`).
    if let Some(expected) = record.post_apply_fingerprint.as_ref() {
        backend.rollback_if_fingerprint(expected, record, checkpoint)?;
    } else {
        backend.rollback_interrupted(&record.plan, checkpoint)?;
    }
    // Foreign set elements admitted since the plan leave the whole state other
    // than the plan's after a restore that worked: ManyFW's own state at the
    // checkpoint says so too.
    if !backend.state_is(
        &backend.current_fingerprint(&record.plan.ownership_domain)?,
        &record.plan.ownership_fingerprint,
    ) && backend.owned_rollback_state(record)? != Some(OwnedRollbackState::AtCheckpoint)
    {
        return Err(TransactionError::OwnershipChanged);
    }
    record.state = TransactionState::RolledBack;
    store.save(record)?;
    Ok(())
}

/// Records, once, that another manager's state moved while the change was
/// pending and was admitted again, so that `confirm` can say so.
fn note_readmission(record: &mut TransactionRecord) {
    if !record
        .progress
        .iter()
        .any(|step| step == FOREIGN_READMITTED)
    {
        record.progress.push(FOREIGN_READMITTED.into());
    }
}

fn token_hash(id: &str, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(id.as_bytes());
    h.update([0]);
    h.update(token.as_bytes());
    format!("{:x}", h.finalize())
}
fn sanitize(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

const MAX_ROLLBACK_DIAGNOSTICS: usize = 16;

fn push_rollback_diagnostic(record: &mut TransactionRecord, error: &TransactionError) {
    let diagnostic = sanitize(&error.to_string());
    if record.diagnostics.last() == Some(&diagnostic) {
        return;
    }
    while record.diagnostics.len() >= MAX_ROLLBACK_DIAGNOSTICS {
        record.diagnostics.remove(0);
    }
    record.diagnostics.push(diagnostic);
}

fn safe_file_component(value: &str) -> String {
    // Hex encoding avoids traversal and collisions (for example `a/b` and
    // `a_b` must not address the same durable record).
    if value.is_empty() {
        return "transaction".into();
    }
    let mut encoded = String::with_capacity(value.len() * 2);
    for byte in value.bytes() {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests;
