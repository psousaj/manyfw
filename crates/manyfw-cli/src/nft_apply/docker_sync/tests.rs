//! docker-sync (#65 stage 5, ADR-0007 4.6) against a fake host and a fake
//! Docker event stream: that it only ever submits timed `add element`s to the
//! owned set pairs (never a delete, on any path), renews an address by adding
//! it to the other set of its pair (identically on a kernel that ignores an
//! `add` of a present element and one that updates it), never leaves a
//! healthy container unadmitted, lets what it stops justifying expire within
//! 30 seconds of its last justifying observation, and reads and writes only
//! under the transaction lock.

use super::*;
use manyfw_core::docker::{
    CollectionOutcome, ContainerAddress, ContainerInstance, ContainerObservation, FieldProvenance,
    IdentitySource, LifecycleState, LogicalIdentity, NetworkBridge, NetworkDiscovery, NetworkMode,
    NetworkObservation, OperationalStatus,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const GOLDEN: &str = include_str!(
    "../../../../manyfw-core/tests/golden/planner/v2-docker-source-input-allow-default.json"
);
const BRIDGE: &str = "br-0123456789ab";

const FORWARD_GOLDEN: &str = include_str!(
    "../../../../manyfw-core/tests/golden/planner/v2-docker-source-forward-deny-default.json"
);

pub(crate) fn plan() -> TransactionPlan {
    plan_of(GOLDEN)
}

/// The transaction of a planner golden, as docker-sync reads it.
pub(crate) fn plan_of(golden: &str) -> TransactionPlan {
    plan_edited(golden, |_| {})
}

/// [`plan_of`] with the diagnostic plan edited first.
pub(crate) fn plan_edited(
    golden: &str,
    edit: impl FnOnce(&mut manyfw_core::backend::DiagnosticPlan),
) -> TransactionPlan {
    let mut plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(golden).unwrap();
    edit(&mut plan);
    plan.unknowns.clear();
    plan.local_source_advisories.clear();
    let mut transaction = TransactionPlan::from_diagnostic_plan(
        &plan,
        "mfw-sync".into(),
        OWNERSHIP_DOMAIN.into(),
        "fingerprint".into(),
        60,
    )
    .unwrap();
    transaction.preconditions.push(format!(
        "{}{}",
        super::super::RECOVERY_SEMANTICS_PRECONDITION_PREFIX,
        super::super::RECOVERY_SEMANTICS
    ));
    transaction
}

/// The FORWARD plan with its set-narrowed allow turned into a destination
/// zone's: the exact output interface `eth1` instead of the exclusion of
/// every Docker bridge (`with_cidr`: the original allow too, sharing the one
/// set).
pub(crate) fn zone_forward_plan(with_cidr: bool) -> TransactionPlan {
    plan_edited(FORWARD_GOLDEN, |plan| {
        use manyfw_core::backend::PlanOperation;
        let original = plan
            .operations
            .iter()
            .find(|operation| {
                matches!(
                    operation,
                    PlanOperation::EnsureRule {
                        source_set: Some(_),
                        path: manyfw_core::backend::PacketPath::Forward,
                        ..
                    }
                )
            })
            .cloned()
            .unwrap();
        for operation in &mut plan.operations {
            if let PlanOperation::EnsureRule {
                source_set: Some(_),
                path: manyfw_core::backend::PacketPath::Forward,
                excluded_destination_interfaces,
                destination_interfaces,
                ..
            } = operation
            {
                excluded_destination_interfaces.clear();
                **destination_interfaces =
                    vec![manyfw_core::InterfaceSelector::Exact("eth1".into())];
            }
        }
        if with_cidr {
            let mut second = original;
            if let PlanOperation::EnsureRule {
                rule_id,
                priority,
                destination_subnets,
                ..
            } = &mut second
            {
                *rule_id = "second-egress".into();
                *priority += 1;
                **destination_subnets = vec!["203.0.113.0/24".parse().unwrap()];
            }
            let at = plan
                .operations
                .iter()
                .position(|operation| {
                    matches!(
                        operation,
                        PlanOperation::EnsureRule {
                            source_set: Some(_),
                            path: manyfw_core::backend::PacketPath::Forward,
                            ..
                        }
                    )
                })
                .unwrap()
                + 1;
            plan.operations.insert(at, second);
        }
    })
}

fn record(plan: TransactionPlan) -> TransactionRecord {
    TransactionRecord {
        plan,
        state: manyfw_core::transaction::TransactionState::Confirmed,
        checkpoint: None,
        confirmation_token_hash: None,
        confirmed_deadline: None,
        post_apply_fingerprint: Some("after".into()),
        progress: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// The owned table as nft lists it after Apply: the batch's objects, the
/// set empty.
pub(crate) fn listing(plan: &TransactionPlan) -> Value {
    super::super::tests_v2::listed(plan)
}

pub(crate) fn container(identity: &str, id: &str, address: &str) -> ContainerObservation {
    ContainerObservation {
        netns: None,
        netns_gap: None,
        names: Vec::new(),
        logical_identity: Some(LogicalIdentity {
            value: identity.into(),
            source: IdentitySource::ManyfwLabel,
        }),
        instance: ContainerInstance {
            id: id.into(),
            replica_key: id.into(),
        },
        lifecycle: LifecycleState::Running,
        operational_status: OperationalStatus::Running,
        network_mode: NetworkMode::Custom("web_net".into()),
        configured_publications: Vec::new(),
        observed_endpoints: Vec::new(),
        addresses: vec![ContainerAddress {
            network: "web_net".into(),
            address: address.parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        }],
    }
}

pub(crate) fn docker(
    containers: Vec<ContainerObservation>,
) -> manyfw_core::docker::DockerDiscoveryResult {
    let mut docker = manyfw_core::fixtures::empty_snapshot().docker();
    docker.outcome = CollectionOutcome::Complete;
    docker.containers = containers;
    docker.networks = Some(NetworkDiscovery {
        outcome: CollectionOutcome::Complete,
        networks: vec![NetworkObservation {
            id: Some("web_net-id".into()),
            name: "web_net".into(),
            driver: "bridge".into(),
            bridge: NetworkBridge::Interface(BRIDGE.into()),
            subnets: vec!["172.21.0.0/16".parse().unwrap()],
            gateways: vec!["172.21.0.1".parse().unwrap()],
        }],
    });
    docker
}

pub(crate) fn links(index: u32) -> LiveLinks {
    Ok((
        vec![manyfw_core::host::NetworkInterface {
            master: None,
            index,
            name: BRIDGE.into(),
            administrative_state: manyfw_core::host::InterfaceState::Up,
            operational_state: manyfw_core::host::InterfaceState::Up,
            kind: Some("bridge".into()),
        }],
        vec![manyfw_core::host::InterfaceAddress {
            interface_index: Some(index),
            interface_name: Some(BRIDGE.into()),
            address: "172.21.0.1".parse().unwrap(),
            prefix_length: Some(16),
            scope: manyfw_core::host::AddressScope::Global,
        }],
    ))
}

const STEP: Duration = STEP_INTERVAL;

fn secs(value: u64) -> Duration {
    Duration::from_secs(value)
}

fn millis(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// A change of the fake kernel's state, run between a listing and a batch.
type KernelChange = Rc<dyn Fn(&mut State)>;

struct State {
    docker: manyfw_core::docker::DockerDiscoveryResult,
    links: LiveLinks,
    /// How many more lock attempts find the lock held.
    busy: usize,
    locked: bool,
    /// The owned table as Apply declares it, with no element: the kernel's
    /// elements are [`State::elements`].
    base: Option<Value>,
    records: Vec<TransactionRecord>,
    submitted: Vec<String>,
    logs: Vec<String>,
    lock_attempts: usize,
    /// The ownership check of the live table fails (a verified listing is
    /// unavailable).
    ownership_fails: bool,
    /// The transaction records cannot be read.
    records_fail: bool,
    /// The kernel's boot ID, and the stored re-correlation record.
    boot: Result<String, String>,
    correlation: Result<Option<LinkCorrelation>, String>,
    correlation_saves: usize,
    correlation_save_fails: bool,
    /// What this watcher process accepted (a restart empties it).
    held: source_links::Held,
    /// A stop signal arrived.
    stop: bool,
    /// Set once the installed executable is no longer the one running.
    exe_replaced: Option<String>,
    /// Every submission fails (nft refuses the batch).
    submit_fails: bool,
    /// What nft said when it refused (its first line of stderr), if anything.
    submit_error_detail: Option<String>,
    /// The lock cannot be taken at all (an unusable recovery store).
    lock_fails: bool,
    /// How long one Docker collection takes (the fake clock advances by it
    /// while the observation is being made).
    docker_delay: Duration,
    /// Time that passes between the listing and the batch, once.
    advance_before_submit: Option<Duration>,
    /// A change of the kernel's state between the listing and the batch (a
    /// foreign manager writing in that interval), run at every submission
    /// until cleared.
    before_submit: Option<KernelChange>,
    /// How long reading the live listing and scanning the transaction
    /// records each take (the fake clock advances by it).
    listing_delay: Duration,
    records_delay: Duration,
    /// Batches nft rolled back whole.
    rolled_back: usize,
    /// The monotonic clock the watcher reads, and the kernel's: elements
    /// added with a timeout expire when it passes their deadline.
    now: Duration,
    /// Each element the kernel still holds, by (set name, address): its
    /// deadline and the timeout it was added with, as it keeps them for a set
    /// with `flags timeout`. An element past its deadline stays here (it is
    /// "expired but not yet collected") until [`State::collect_garbage`]; it
    /// is invisible to listings and to an insert, as the kernel's hash backend
    /// treats an expired element as absent (`nft_rhash_cmp`).
    elements: BTreeMap<(String, IpAddr), (Duration, u64)>,
    /// When each live listing of the owned table was read (the fake clock).
    listing_times: Vec<Duration>,
    /// Batches the kernel refused because a `create` named an element the
    /// set already held (`EEXIST`): a healthy step never causes one.
    exists_refusals: usize,
}

impl State {
    /// Time passes: every element whose timeout ran out is expired (invisible
    /// to listings and inserts) whatever any process did; the kernel's garbage
    /// collector frees it later ([`State::collect_garbage`]).
    fn advance(&mut self, by: Duration) {
        self.now += by;
    }

    /// The kernel's garbage collector runs: expired elements are freed.
    fn collect_garbage(&mut self) {
        let now = self.now;
        self.elements.retain(|_, (deadline, _)| *deadline > now);
    }

    /// The elements that have not expired.
    fn live(&self) -> impl Iterator<Item = (&(String, IpAddr), &(Duration, u64))> {
        let now = self.now;
        self.elements
            .iter()
            .filter(move |(_, (deadline, _))| *deadline > now)
    }

    /// The table as nft lists it now: the declarations and rules, every set
    /// with its elements (`timeout`, and `expires` counting down in whole
    /// seconds).
    fn listing(&self) -> Option<Value> {
        let mut listing = self.base.clone()?;
        for object in listing["nftables"].as_array_mut().unwrap() {
            let Some(set) = object.get_mut("set") else {
                continue;
            };
            let name = set["name"].as_str().unwrap().to_owned();
            let held = self
                .live()
                .filter(|((set_name, _), _)| *set_name == name)
                .map(|((_, address), (deadline, timeout))| {
                    json!({"elem":{
                        "val":address.to_string(),
                        "timeout":timeout,
                        "expires":deadline.saturating_sub(self.now).as_secs()
                    }})
                })
                .collect::<Vec<_>>();
            if !held.is_empty() {
                set["elem"] = json!(held);
            }
        }
        Some(listing)
    }

    fn set_names(&self) -> Vec<String> {
        self.base.as_ref().map_or_else(Vec::new, |base| {
            base["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|object| object["set"]["name"].as_str().map(str::to_owned))
                .collect()
        })
    }
}

#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

impl Fake {
    fn new() -> Self {
        Self::with_plan(plan())
    }

    /// The same host with the FORWARD plan: its allow carries the frozen
    /// `oifname != { every Docker bridge }` exclusion.
    fn forward() -> Self {
        Self::with_plan(plan_of(FORWARD_GOLDEN))
    }

    fn with_plan(plan: TransactionPlan) -> Self {
        Self(Rc::new(RefCell::new(State {
            docker: docker(vec![
                container("docker:web", "c-web", "172.21.0.5"),
                container("docker:other", "c-other", "172.21.0.6"),
            ]),
            links: links(101),
            busy: 0,
            locked: false,
            base: Some(listing(&plan)),
            records: vec![record(plan)],
            submitted: Vec::new(),
            logs: Vec::new(),
            lock_attempts: 0,
            ownership_fails: false,
            records_fail: false,
            boot: Ok("boot-1".into()),
            correlation: Ok(None),
            correlation_saves: 0,
            correlation_save_fails: false,
            held: Default::default(),
            stop: false,
            exe_replaced: None,
            submit_fails: false,
            submit_error_detail: None,
            lock_fails: false,
            docker_delay: Duration::ZERO,
            advance_before_submit: None,
            before_submit: None,
            listing_delay: Duration::ZERO,
            records_delay: Duration::ZERO,
            rolled_back: 0,
            now: Duration::ZERO,
            elements: BTreeMap::new(),
            exists_refusals: 0,
            listing_times: Vec::new(),
        })))
    }

    /// The names of the pair's two sets (`_a`, `_b`).
    fn pair(&self) -> (String, String) {
        let names = self.0.borrow().set_names();
        assert_eq!(names.len(), 2, "one IPv4 pair: {names:?}");
        (names[0].clone(), names[1].clone())
    }

    fn in_set(&self, name: &str) -> BTreeSet<IpAddr> {
        self.0
            .borrow()
            .live()
            .map(|(key, _)| key)
            .filter(|(set, _)| set == name)
            .map(|(_, address)| *address)
            .collect()
    }

    /// What the `_a` set holds.
    fn a(&self) -> BTreeSet<IpAddr> {
        self.in_set(&self.pair().0)
    }

    /// What the `_b` set holds.
    fn b(&self) -> BTreeSet<IpAddr> {
        self.in_set(&self.pair().1)
    }

    /// The addresses either set holds: an address counts if listed in either.
    fn elements(&self) -> BTreeSet<IpAddr> {
        self.a().union(&self.b()).copied().collect()
    }

    /// The remaining seconds of `address` in `set`.
    fn remaining(&self, set: &str, address: &str) -> Option<Duration> {
        let state = self.0.borrow();
        state
            .live()
            .find(|(key, _)| **key == (set.to_owned(), address.parse().unwrap()))
            .map(|(_, (deadline, _))| deadline.saturating_sub(state.now))
    }

    /// Time passes (see [`State::advance`]).
    fn advance(&self, by: Duration) {
        self.0.borrow_mut().advance(by);
    }

    fn now(&self) -> Duration {
        self.0.borrow().now
    }

    fn logged(&self, text: &str) -> bool {
        self.0.borrow().logs.iter().any(|line| line.contains(text))
    }

    fn submitted(&self) -> usize {
        self.0.borrow().submitted.len()
    }

    /// One docker-sync step, now.
    fn sync(&self) -> Step {
        sync_once(&mut self.clone())
    }

    /// The listing as nft prints it now.
    fn listing(&self) -> Value {
        self.0.borrow().listing().unwrap()
    }

    /// Replaces the table's declarations and rules (a test tampers with it).
    fn edit_table(&self, edit: impl FnOnce(&mut Value)) {
        let mut state = self.0.borrow_mut();
        let mut base = state.base.clone().unwrap();
        edit(&mut base);
        state.base = Some(base);
    }
}

pub(crate) fn addresses(values: &[&str]) -> BTreeSet<IpAddr> {
    values.iter().map(|value| value.parse().unwrap()).collect()
}

impl SyncHost for Fake {
    fn docker(&mut self) -> manyfw_core::docker::DockerDiscoveryResult {
        // The observation is what Docker shows when the collection starts;
        // the clock moves on while it is made.
        let observed = self.0.borrow().docker.clone();
        let delay = self.0.borrow().docker_delay;
        self.0.borrow_mut().advance(delay);
        observed
    }
    fn links(&mut self) -> LiveLinks {
        self.0.borrow().links.clone()
    }
    fn lock(&mut self) -> TxResult<()> {
        let mut state = self.0.borrow_mut();
        state.lock_attempts += 1;
        assert!(!state.locked, "the lock is taken once at a time");
        if state.lock_fails {
            return Err(TransactionError::Store("Permission denied".into()));
        }
        if state.busy > 0 {
            state.busy -= 1;
            return Err(TransactionError::Busy);
        }
        state.locked = true;
        Ok(())
    }
    fn unlock(&mut self) {
        let mut state = self.0.borrow_mut();
        assert!(state.locked);
        state.locked = false;
    }
    fn owned_listing(&mut self) -> TxResult<Option<Value>> {
        let delay = self.0.borrow().listing_delay;
        self.0.borrow_mut().advance(delay);
        let now = self.0.borrow().now;
        self.0.borrow_mut().listing_times.push(now);
        let state = self.0.borrow();
        assert!(state.locked, "the owned table is read only under the lock");
        if state.ownership_fails {
            return Err(TransactionError::OwnershipChanged);
        }
        Ok(state.listing())
    }
    fn stop_requested(&mut self) -> bool {
        self.0.borrow().stop
    }
    fn executable_replaced(&mut self) -> Option<String> {
        self.0.borrow().exe_replaced.clone()
    }
    fn monotonic(&mut self) -> Duration {
        self.0.borrow().now
    }
    fn records(&mut self) -> TxResult<Vec<TransactionRecord>> {
        let delay = self.0.borrow().records_delay;
        self.0.borrow_mut().advance(delay);
        if self.0.borrow().records_fail {
            return Err(TransactionError::Store("records unreadable".into()));
        }
        Ok(self.0.borrow().records.clone())
    }
    fn boot_id(&mut self) -> Result<String, String> {
        self.0.borrow().boot.clone()
    }
    fn correlation(&mut self, _id: &str) -> Result<Option<LinkCorrelation>, String> {
        assert!(self.0.borrow().locked, "read only under the lock");
        self.0.borrow().correlation.clone()
    }
    fn save_correlation(&mut self, correlation: &LinkCorrelation) -> TxResult<()> {
        let mut state = self.0.borrow_mut();
        assert!(state.locked, "written only under the lock");
        if state.correlation_save_fails {
            return Err(TransactionError::Store("read-only file system".into()));
        }
        state.correlation_saves += 1;
        state.correlation = Ok(Some(correlation.clone()));
        Ok(())
    }
    fn held(&mut self, transaction: &str, boot: &str) -> Vec<CorrelatedNetwork> {
        self.0.borrow().held.get(transaction, boot)
    }
    fn hold(&mut self, transaction: &str, boot: &str, networks: &[CorrelatedNetwork]) {
        self.0.borrow_mut().held.insert(transaction, boot, networks);
    }
    fn submit(&mut self, document: &str) -> TxResult<()> {
        let mut state = self.0.borrow_mut();
        assert!(state.locked, "a batch is submitted only under the lock");
        if state.submit_fails {
            return Err(backend_error(&match &state.submit_error_detail {
                Some(detail) => format!("{NFT_BATCH_FAILED}: {detail}"),
                None => NFT_BATCH_FAILED.to_owned(),
            }));
        }
        // Time the kernel spends between the listing and the batch: an
        // element may expire in it, and a foreign manager may write.
        if let Some(by) = state.advance_before_submit.take() {
            state.advance(by);
        }
        if let Some(change) = state.before_submit.clone() {
            change(&mut state);
        }
        // Nothing docker-sync submits may delete or `add`: the guard has run
        // in `sync_document`; check it again on what reaches nft.
        assert!(
            !document.contains("delete")
                && !document.contains("flush")
                && !document.contains("\"add\""),
            "docker-sync submitted a deletion or an add: {document}"
        );
        let declared = state.set_names();
        let families = declared
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    manyfw_core::backend::docker_source_set_family(name).unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        validate_sync_document(document, &families).unwrap();
        let commands: Value = serde_json::from_str(document).unwrap();
        // A batch is atomic: applied to a copy, and a command naming a set
        // the table does not declare, or a `create` (an add with NLM_F_EXCL)
        // of an element the set holds, fails the whole batch with nothing
        // applied: EEXIST on every kernel, no update of the existing element's
        // expiry on any. An element past its deadline but not yet collected
        // is absent to an insert (it is replaced).
        let mut elements = state.elements.clone();
        let now = state.now;
        for command in commands["nftables"].as_array().unwrap() {
            let target = &command["create"]["element"];
            let name = target["name"].as_str().unwrap().to_owned();
            if !declared.contains(&name) {
                state.rolled_back += 1;
                return Err(backend_error(&format!(
                    "nft: Could not process rule: No such file or directory (set {name}); the batch was rolled back"
                )));
            }
            for element in target["elem"].as_array().unwrap() {
                let address: IpAddr = element["elem"]["val"].as_str().unwrap().parse().unwrap();
                let timeout = element["elem"]["timeout"].as_u64().unwrap();
                let held = elements
                    .get(&(name.clone(), address))
                    .is_some_and(|(deadline, _)| *deadline > now);
                if held {
                    state.rolled_back += 1;
                    state.exists_refusals += 1;
                    return Err(backend_error(NFT_BATCH_FAILED));
                }
                elements.insert(
                    (name.clone(), address),
                    (now + Duration::from_secs(timeout), timeout),
                );
            }
        }
        state.elements = elements;
        state.submitted.push(document.to_owned());
        Ok(())
    }
    fn log(&mut self, message: &str) {
        self.0.borrow_mut().logs.push(message.to_owned());
    }
}

/// One scripted reading: a change of the host, then the event.
type ScriptStep = (Box<dyn FnOnce(&mut State)>, Event);
type Script = VecDeque<ScriptStep>;

struct FakeStream {
    state: Rc<RefCell<State>>,
    script: Script,
    timeouts: Rc<RefCell<Vec<Duration>>>,
}

impl EventStream for FakeStream {
    fn next(&mut self, timeout: Duration) -> Event {
        self.timeouts.borrow_mut().push(timeout);
        match self.script.pop_front() {
            Some((change, event)) => {
                change(&mut self.state.borrow_mut());
                event
            }
            None => Event::Stop,
        }
    }
}

fn step(change: impl FnOnce(&mut State) + 'static, event: Event) -> ScriptStep {
    (Box::new(change), event)
}

/// Runs `watch` over `subscriptions`, each a script of a stream or an
/// unreachable Docker, then stops. Returns the stream timeouts asked for.
fn run(fake: &Fake, subscriptions: Vec<Result<Script, String>>) -> Vec<Duration> {
    let timeouts = Rc::new(RefCell::new(Vec::new()));
    let mut queue = VecDeque::from(subscriptions);
    let state = fake.0.clone();
    let recorded = timeouts.clone();
    let mut host = fake.clone();
    watch(
        &mut host,
        move || match queue.pop_front() {
            Some(Ok(script)) => Subscription::Stream(Box::new(FakeStream {
                state: state.clone(),
                script,
                timeouts: recorded.clone(),
            })),
            Some(Err(reason)) => Subscription::Unreachable(reason),
            None => Subscription::Stop,
        },
        |_| {},
    );
    timeouts.take()
}

/// The commands of every submitted batch, as (verb, object kind, set name).
fn submitted_commands(fake: &Fake) -> Vec<(String, String, String)> {
    let mut commands = Vec::new();
    for batch in &fake.0.borrow().submitted {
        let document: Value = serde_json::from_str(batch).unwrap();
        for command in document["nftables"].as_array().unwrap() {
            let (verb, object) = command.as_object().unwrap().iter().next().unwrap();
            let (kind, target) = object.as_object().unwrap().iter().next().unwrap();
            commands.push((
                verb.clone(),
                kind.clone(),
                target["name"].as_str().unwrap().to_owned(),
            ));
        }
    }
    commands
}

/// Everything docker-sync ever submitted is a timed `add element` to an
/// owned set: no delete, no flush, no replace, whatever the path.
fn assert_only_timed_adds(fake: &Fake) {
    for (verb, kind, name) in submitted_commands(fake) {
        assert_eq!(
            (verb.as_str(), kind.as_str()),
            ("create", "element"),
            "{name}"
        );
        assert!(manyfw_core::backend::docker_source_set_family(&name).is_some());
    }
    for batch in &fake.0.borrow().submitted {
        assert!(
            !batch.contains("delete") && !batch.contains("flush"),
            "{batch}"
        );
        let document: Value = serde_json::from_str(batch).unwrap();
        for command in document["nftables"].as_array().unwrap() {
            for element in command["create"]["element"]["elem"].as_array().unwrap() {
                let timeout = element["elem"]["timeout"].as_u64().unwrap();
                assert!((1..=30).contains(&timeout), "{batch}");
            }
        }
    }
    assert!(
        !batch_has_add(fake),
        "docker-sync submitted a plain add (it may update an element's expiry on Linux 6.12 and later)"
    );
    assert_eq!(
        fake.0.borrow().exists_refusals,
        0,
        "created an element in a set that held it"
    );
}

fn batch_has_add(fake: &Fake) -> bool {
    fake.0
        .borrow()
        .submitted
        .iter()
        .any(|batch| batch.contains("\"add\""))
}

// ---- What a step adds, and that it never deletes. ----

#[test]
fn it_adds_the_identity_s_addresses_to_one_set_on_start_with_the_full_lease() {
    let fake = Fake::new();
    assert!(fake.elements().is_empty(), "Apply declares both sets empty");
    run(&fake, vec![Ok(VecDeque::new())]);
    // docker:web's address only, never docker:other's, into `_a`, leased 30 s.
    let (a, b) = fake.pair();
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert!(fake.b().is_empty());
    assert_eq!(fake.remaining(&a, "172.21.0.5"), Some(secs(30)));
    assert_eq!(fake.remaining(&b, "172.21.0.5"), None);
    assert_eq!(fake.submitted(), 1);
    assert_only_timed_adds(&fake);
    // Idle resyncs with nothing due write nothing.
    run(&fake, vec![Ok(VecDeque::from([step(|_| {}, Event::Idle)]))]);
    assert_eq!(fake.submitted(), 1);
}

#[test]
fn a_container_that_goes_away_is_never_deleted_its_address_expires() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    // The container dies (die/destroy event): docker-sync does nothing to the
    // address, which the kernel removes at the end of its lease.
    fake.0
        .borrow_mut()
        .docker
        .containers
        .retain(|container| container.instance.id != "c-web");
    fake.advance(secs(2));
    assert!(matches!(fake.sync(), Step::Synced { written: false }));
    assert_eq!(fake.submitted(), 1, "no delete, nothing submitted");
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]), "left in place");
    // It is not renewed either, however near its end: it is not added to
    // the other set when it comes due.
    fake.advance(secs(18));
    assert!(matches!(fake.sync(), Step::Synced { written: false }));
    assert!(fake.b().is_empty());
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    fake.advance(secs(9));
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    fake.advance(secs(1));
    assert!(fake.elements().is_empty(), "expired at its lease's end");
    assert_only_timed_adds(&fake);
}

#[test]
fn a_recreated_or_readdressed_container_s_new_address_is_added_and_the_old_expires() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    run(
        &fake,
        vec![Ok(VecDeque::from([step(
            |state| {
                state.docker.containers[0] = container("docker:web", "c-web-2", "172.21.0.9");
            },
            Event::Activity,
        )]))],
    );
    // The new address is in at once; the old one is not touched.
    assert_eq!(fake.a(), addresses(&["172.21.0.5", "172.21.0.9"]));
    assert_only_timed_adds(&fake);
    fake.advance(secs(30));
    assert!(fake.elements().is_empty());
}

#[test]
fn an_address_outside_the_planned_subnets_is_refused() {
    let fake = Fake::new();
    fake.0.borrow_mut().docker.containers[0]
        .addresses
        .push(ContainerAddress {
            network: "web_net".into(),
            address: "10.99.0.5".parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        });
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(fake.logged(
        "not admitting 10.99.0.5 on Docker network web_net is outside its planned subnets"
    ));
}

// ---- Renewal: an add to the other set, never a re-add, never a delete. ----

fn pair_state(a: &[(&str, Option<u32>)], b: &[(&str, Option<u32>)]) -> LivePair {
    let state = |items: &[(&str, Option<u32>)]| {
        items
            .iter()
            .map(|(address, left)| (address.parse().unwrap(), *left))
            .collect::<SetState>()
    };
    LivePair {
        family: AddressFamily::Ipv4,
        a: state(a),
        b: state(b),
    }
}

fn adds_for(
    a: &[(&str, Option<u32>)],
    b: &[(&str, Option<u32>)],
    wanted: &[&str],
    lease: Option<u32>,
) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let base = "docker_src_0123456789abcdef_v4";
    renewal_adds(
        &BTreeMap::from([(base.to_owned(), pair_state(a, b))]),
        &BTreeMap::from([(base.to_owned(), addresses(wanted))]),
        lease,
    )
    .into_iter()
    .map(|(name, set)| (name.strip_prefix(base).unwrap().to_owned(), set))
    .collect()
}

#[test]
fn renewal_adds_to_the_set_that_does_not_hold_the_address_and_only_when_due() {
    let x = "172.21.0.5";
    let one = |slot: &str| BTreeMap::from([(slot.to_owned(), addresses(&[x]))]);
    let none = BTreeMap::new();
    // Held by neither: into `_a`.
    assert_eq!(adds_for(&[], &[], &[x], Some(30)), one("_a"));
    // Held by one with more than the threshold left: nothing.
    assert_eq!(adds_for(&[(x, Some(13))], &[], &[x], Some(30)), none);
    assert_eq!(adds_for(&[], &[(x, Some(30))], &[x], Some(30)), none);
    // At or below it: the other set, never the one that holds it.
    assert_eq!(adds_for(&[(x, Some(12))], &[], &[x], Some(30)), one("_b"));
    assert_eq!(adds_for(&[(x, Some(1))], &[], &[x], Some(30)), one("_b"));
    assert_eq!(adds_for(&[(x, Some(0))], &[], &[x], Some(30)), one("_b"));
    assert_eq!(adds_for(&[], &[(x, Some(12))], &[x], Some(30)), one("_a"));
    // No expiry listed: treated as due.
    assert_eq!(adds_for(&[(x, None)], &[], &[x], Some(30)), one("_b"));
    // Held by both: nothing, whatever remains.
    assert_eq!(
        adds_for(&[(x, Some(1))], &[(x, Some(2))], &[x], Some(30)),
        none
    );
    assert_eq!(
        adds_for(&[(x, Some(1))], &[(x, Some(1))], &[x], Some(30)),
        none
    );
    // Nothing desired (a doubt, a dead container): nothing, however near the
    // end; and what is held but not desired is never deleted.
    assert_eq!(adds_for(&[(x, Some(1))], &[], &[], Some(30)), none);
    // No lease (an observation too old): nothing is added.
    assert_eq!(adds_for(&[], &[], &[x], None), none);
    assert_eq!(adds_for(&[(x, Some(1))], &[], &[x], None), none);
    // Several addresses are decided one by one.
    let y = "172.21.0.9";
    let z = "172.21.0.11";
    assert_eq!(
        adds_for(
            &[(x, Some(3)), (y, Some(25))],
            &[(z, Some(2))],
            &[x, y, z, "172.21.0.12"],
            Some(20)
        ),
        BTreeMap::from([
            ("_a".to_owned(), addresses(&[z, "172.21.0.12"])),
            ("_b".to_owned(), addresses(&[x])),
        ])
    );
}

/// The renewal arithmetic is what keeps a healthy container admitted: the
/// threshold is at most half of the shortest lease (the element timeout less
/// the oldest admitted observation), so both renewal windows (the hand-over
/// from one set to the other, and the re-creation in the first set once it
/// expired) are at least the threshold wide.
#[test]
fn the_renewal_constants_leave_room_for_a_late_step() {
    let timeout = manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS;
    let shortest_lease = timeout - manyfw_core::backend::DOCKER_SOURCE_MAX_OBSERVATION_AGE_SECS;
    assert_eq!(MAX_OBSERVATION_AGE, secs(5));
    assert_eq!(lease_timeout(MAX_OBSERVATION_AGE), Some(shortest_lease));
    // Window 1: from `L - T` to `L`: T wide. Window 2: `L - T` wide.
    assert!(RENEW_THRESHOLD <= shortest_lease - RENEW_THRESHOLD);
    // A step period well inside the threshold, so a healthy watcher's period
    // (its collection time at most 5 s) leaves room for jitter.
    assert!(STEP.as_secs() * 2 < u64::from(RENEW_THRESHOLD));
}

/// What a simulation found.
struct Simulation {
    /// The instants at which the address was held by neither set (once it had
    /// been admitted).
    holes: Vec<Duration>,
    /// The longest time between two consecutive listings of the owned table:
    /// the interval the renewal windows are measured in.
    longest_listing_gap: Duration,
}

/// Drives `sync_once`, each step starting `gaps` seconds (cycled) after the
/// previous one started, or when the previous one ended if that took longer,
/// with the Docker collection taking `collections` (cycled; the listing 0.2 s
/// and the record scan 0.1 s on top), probing every half second whether the
/// address is held by either set.
fn simulate_with(collections: &[Duration], gaps: &[u64], horizon: Duration) -> Simulation {
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.listing_delay = millis(200);
        state.records_delay = millis(100);
    }
    let wanted: IpAddr = "172.21.0.5".parse().unwrap();
    let mut holes = Vec::new();
    let mut collections = collections.iter().cycle();
    let mut gaps = gaps.iter().cycle();
    let mut next_step = Duration::ZERO;
    let mut admitted_ever = false;
    while fake.now() < horizon {
        if fake.now() >= next_step {
            let started = fake.now();
            fake.0.borrow_mut().docker_delay = *collections.next().unwrap();
            assert!(matches!(fake.sync(), Step::Synced { .. }));
            next_step = started + secs(*gaps.next().unwrap());
        }
        fake.advance(millis(500));
        let held = fake.elements().contains(&wanted);
        admitted_ever |= held;
        if admitted_ever && !held {
            holes.push(fake.now());
        }
    }
    if !admitted_ever {
        // Docker too slow to admit anyone from: every instant is a hole.
        holes.push(Duration::ZERO);
    } else {
        assert_only_timed_adds(&fake);
    }
    let times = fake.0.borrow().listing_times.clone();
    let longest_listing_gap = times
        .windows(2)
        .map(|pair| pair[1] - pair[0])
        .max()
        .unwrap_or_default();
    Simulation {
        holes,
        longest_listing_gap,
    }
}

/// [`simulate_with`] for a constant collection time: the holes only.
fn simulate(collection: Duration, gaps: &[u64], horizon: Duration) -> Vec<Duration> {
    simulate_with(&[collection], gaps, horizon).holes
}

/// The documented condition, stated in the interval between the LISTINGS of
/// consecutive admitted steps (not between step starts: a slow collection
/// after a long start gap stretches the interval between listings): with the
/// shortest lease 25 s and the threshold 12 s, a healthy watcher whose
/// listings are at most `RENEW_THRESHOLD - 1` = 11 s apart (12 s less the
/// whole-second rounding of the listed expiry; the create's commit latency is
/// not modelled, a few milliseconds) never leaves an instant at which a
/// running container is held by neither set. Beyond it a hole can appear.
const LISTING_GAP_CONDITION: Duration = Duration::from_secs(RENEW_THRESHOLD as u64 - 1);

/// Every combination of (alternating) collection times and step-start gaps:
/// the condition on the listing interval holds exactly where it is claimed,
/// and a configuration that breaks it (a long start gap followed by a slow
/// collection) finds a hole.
#[test]
fn the_gap_free_condition_is_on_the_interval_between_listings() {
    let fast = millis(200);
    let slow = millis(4_700);
    let mut within = 0;
    let mut beyond = 0;
    let mut holes_beyond = 0;
    for collections in [
        vec![fast],
        vec![slow],
        vec![fast, slow],
        vec![slow, fast],
        vec![fast, fast, slow],
        vec![millis(2_500), slow, fast],
    ] {
        for gaps in [
            vec![5],
            vec![7],
            vec![11],
            vec![5, 11],
            vec![11, 5],
            vec![1, 11, 3, 11],
            vec![16],
            vec![11, 11, 16],
            vec![20],
        ] {
            let found = simulate_with(&collections, &gaps, secs(400));
            if found.longest_listing_gap <= LISTING_GAP_CONDITION {
                within += 1;
                assert!(
                    found.holes.is_empty(),
                    "collections {collections:?}, start gaps {gaps:?}, longest listing gap {:?}: {:?}",
                    found.longest_listing_gap,
                    found.holes
                );
            } else if found.longest_listing_gap >= secs(16) {
                beyond += 1;
                holes_beyond += usize::from(!found.holes.is_empty());
            }
        }
    }
    assert!(within >= 20, "the grid exercised the condition ({within})");
    assert!(beyond >= 10, "the grid exercised the breach ({beyond})");
    // Beyond the condition a hole is possible (it depends on the phase), and
    // the grid finds them: the bound is not slack by a whole lease.
    assert!(
        holes_beyond >= 5,
        "{holes_beyond} of {beyond} breaches found a hole"
    );
    // A fast collection, a long start gap, then a slow collection: start gaps
    // of 16 s with alternating collections put the listings 20 s apart (the
    // slow listing comes 4.5 s later in its step than the fast one): a hole.
    let found = simulate_with(&[fast, slow], &[16], secs(400));
    assert!(
        found.longest_listing_gap > LISTING_GAP_CONDITION,
        "{:?}",
        found.longest_listing_gap
    );
    assert!(!found.holes.is_empty(), "{:?}", found.longest_listing_gap);
    // Start gaps of 11 s alone do not decide it: with alternating collections
    // the listings are up to 15.5 s apart (beyond the condition: a hole is
    // possible, phase permitting), with a constant collection exactly 11 s.
    let found = simulate_with(&[fast, slow], &[11], secs(400));
    assert!(
        found.longest_listing_gap > LISTING_GAP_CONDITION,
        "{:?}",
        found.longest_listing_gap
    );
    // The same start gaps with a constant collection keep the listings 11 s
    // apart: within the condition.
    let found = simulate_with(&[slow], &[11], secs(400));
    assert!(found.longest_listing_gap <= LISTING_GAP_CONDITION);
    assert!(found.holes.is_empty());
    // And alternating collections at a steady cadence stay within it too.
    let found = simulate_with(&[fast, slow], &[5], secs(400));
    assert!(
        found.longest_listing_gap <= LISTING_GAP_CONDITION,
        "{:?}",
        found.longest_listing_gap
    );
    assert!(found.holes.is_empty());
}

/// The gap-freedom condition (SPEC, docker: sources) on the usual shapes:
/// for every Docker collection time whose observation is still admitted (the
/// collection, the listing and the record scan within `MAX_OBSERVATION_AGE`,
/// 5 s) and step starts up to 11 s apart with a CONSTANT collection time (so
/// the listings are as far apart as the starts), a healthy watcher never leaves
/// a running container unadmitted for an instant. The general statement, on
/// the interval between listings, is
/// `the_gap_free_condition_is_on_the_interval_between_listings`: the shortest
/// lease is `30 - 5 = 25` s and both renewal windows are at least 12 s wide.
#[test]
fn a_healthy_watcher_never_leaves_a_gap_for_any_collection_time_within_the_age_bound() {
    let steady = [STEP.as_secs()];
    // Gaps up to 11 s, early steps (events) among them.
    let jitter = [1, 5, 11, 2, 9, 5, 11, 3, 10, 5, 7, 11, 1, 1, 6];
    // Collections from instant to the slowest admitted (the 0.3 s of listing
    // and scan bring the age to 5.0 s).
    for collection in [0, 700, 2_000, 3_500, 4_700].map(millis) {
        for gaps in [&steady[..], &jitter[..], &[11][..]] {
            let holes = simulate(collection, gaps, secs(900));
            assert!(
                holes.is_empty(),
                "collection {collection:?}, gaps {gaps:?}: {holes:?}"
            );
        }
    }
}

/// Past the condition the cost is availability only, and it ends: steps
/// later than the renewal window leave a gap that the next step closes, and a Docker too slow for its observation to be admitted (a
/// collection past the age bound) admits nobody at all (fail closed).
#[test]
fn past_the_condition_the_cost_is_availability_only() {
    // Steps 15 s apart (the condition allows 11) leave a hole at the worst
    // phase, and one 22 s step in a 5 s cadence does too.
    for gaps in [&[16][..], &[5, 5, 22][..]] {
        let holes = simulate(millis(700), gaps, secs(400));
        assert!(!holes.is_empty(), "gaps {gaps:?} leave a hole");
        // The holes are bounded: the next step re-creates the address.
        assert!(holes.len() < 200, "{}", holes.len());
    }
    // The age bound: 4.7 s of collection is admitted, 4.8 s is not (the age
    // reaches 5.1 s at the batch).
    assert!(simulate(millis(4_700), &[5], secs(60)).is_empty());
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.docker_delay = millis(4_800);
        state.listing_delay = millis(200);
        state.records_delay = millis(100);
    }
    for _ in 0..10 {
        fake.sync();
        fake.advance(STEP);
    }
    assert!(
        fake.elements().is_empty(),
        "admitted from a too-old observation"
    );
    assert!(fake.0.borrow().submitted.is_empty());
}

/// An address whose container went away is gone from both sets by its last
/// justifying observation + 30 s, however it was spread over the pair.
#[test]
fn a_stale_address_is_gone_within_30_seconds_of_its_last_justifying_observation() {
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.docker_delay = millis(700);
        state.listing_delay = millis(200);
        state.records_delay = millis(100);
    }
    // A healthy minute: steps every 5 s, the address passes through both sets
    // of the pair.
    let mut last_justifying = Duration::ZERO;
    for _ in 0..16 {
        last_justifying = fake.now();
        fake.sync();
        fake.advance(STEP);
    }
    assert!(!fake.a().is_empty() || !fake.b().is_empty());
    // The container goes away; steps go on (they justify nothing).
    fake.0.borrow_mut().docker.containers.clear();
    let mut goneness = None;
    for _ in 0..80 {
        fake.sync();
        fake.advance(millis(500));
        if fake.elements().is_empty() && goneness.is_none() {
            goneness = Some(fake.now());
        }
    }
    let gone = goneness.expect("it expires");
    assert!(
        gone <= last_justifying + secs(30) + millis(500),
        "gone at {gone:?}, last justified at {last_justifying:?}"
    );
    assert_only_timed_adds(&fake);
}

// ---- Doubt stops the renewal; it deletes nothing. ----

/// Adds the web address with 10 s left at the moment `change` is applied and
/// asserts that the step after it neither adds nor deletes, and that the
/// address is gone when its lease runs out.
fn assert_not_renewed(label: &str, fake: Fake, change: impl FnOnce(&mut State)) {
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]), "{label}");
    fake.advance(secs(20));
    change(&mut fake.0.borrow_mut());
    let submitted = fake.submitted();
    assert!(
        matches!(fake.sync(), Step::Synced { written: false }),
        "{label}"
    );
    assert_eq!(
        fake.submitted(),
        submitted,
        "{label}: nothing added or deleted"
    );
    assert!(fake.b().is_empty(), "{label}: renewed");
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]), "{label}: deleted");
    assert_only_timed_adds(&fake);
    fake.advance(secs(10));
    assert!(
        fake.elements().is_empty(),
        "{label}: still admitted at its lease's end"
    );
}

#[test]
fn a_bridge_that_disappears_a_recreated_network_or_a_broken_observation_stops_the_renewal() {
    type Change = Box<dyn FnOnce(&mut State)>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "bridge gone",
            Box::new(|state| state.links = Ok((Vec::new(), Vec::new()))),
        ),
        (
            "network recreated",
            Box::new(|state| state.links = links(102)),
        ),
        (
            "network removed",
            Box::new(|state| state.docker.networks.as_mut().unwrap().networks.clear()),
        ),
        (
            "Docker unavailable",
            Box::new(|state| state.docker.outcome = CollectionOutcome::Unavailable),
        ),
        (
            "links unreadable",
            Box::new(|state| state.links = Err("netlink refused".into())),
        ),
    ];
    for (label, change) in cases {
        assert_not_renewed(label, Fake::new(), change);
    }
}

#[test]
fn without_a_plan_of_this_build_for_the_live_table_nothing_is_renewed_or_deleted() {
    assert_not_renewed("no plan", Fake::new(), |state| {
        state.records[0].plan.preconditions.retain(|entry| {
            !entry.starts_with(super::super::RECOVERY_SEMANTICS_PRECONDITION_PREFIX)
        });
    });
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.0.borrow_mut().records[0].plan.preconditions.clear();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(
        fake.logged(
            "no transaction of this build's recovery semantics planned the live ManyFW table"
        )
    );
    // No owned table: nothing to read or write.
    let fake = Fake::new();
    fake.0.borrow_mut().base = None;
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.0.borrow().submitted.is_empty());
}

#[test]
fn unreadable_records_renew_nothing_and_delete_nothing() {
    assert_not_renewed("records unreadable", Fake::new(), |state| {
        state.records_fail = true;
    });
    let fake = Fake::new();
    fake.0.borrow_mut().records_fail = true;
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty());
    assert!(fake.logged("cannot read the transaction records"));
}

#[test]
fn a_failed_inspection_stops_the_renewal_of_every_admission() {
    assert_not_renewed("failed inspection", Fake::new(), |state| {
        state.docker.outcome = CollectionOutcome::Partial;
        state
            .docker
            .diagnostics
            .push(manyfw_core::docker::DiscoveryDiagnostic {
                code: manyfw_core::docker::DiagnosticCode::InspectionFailed,
                message: "Docker inspection failed for an allowlisted instance".into(),
                instance_id: Some("c-sidecar".into()),
            });
    });
}

fn another_network(name: &str, bridge: &str, subnet: &str) -> NetworkObservation {
    NetworkObservation {
        id: Some(format!("{name}-id")),
        name: name.into(),
        driver: "bridge".into(),
        bridge: NetworkBridge::Interface(bridge.into()),
        subnets: vec![subnet.parse().unwrap()],
        gateways: vec![subnet.replace(".0.0/16", ".0.1").parse().unwrap()],
    }
}

/// A Docker bridge created after planning is not in the FORWARD allow's
/// frozen exclusion, and Docker's own isolation drop of traffic to it is not
/// unconditional: docker-sync stops renewing at its next step (the lease
/// bounds it). The bridges the plan lists are no drift, and an INPUT-only
/// plan has no exclusion.
#[test]
fn a_docker_bridge_created_after_planning_stops_the_renewal() {
    // docker0 and the planned bridge only: what the plan lists.
    let fake = Fake::forward();
    fake.0
        .borrow_mut()
        .docker
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(another_network("bridge", "docker0", "172.20.0.0/16"));
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(
        fake.elements(),
        addresses(&["172.21.0.5"]),
        "{:?}",
        fake.0.borrow().logs
    );
    assert!(!fake.logged("appeared after planning"));
    // A new network and bridge appear while the watcher runs.
    assert_not_renewed("late bridge", Fake::forward(), |state| {
        state
            .docker
            .networks
            .as_mut()
            .unwrap()
            .networks
            .push(another_network("late", "br-fedcba987654", "172.30.0.0/16"));
    });
    let fake = Fake::forward();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    fake.0
        .borrow_mut()
        .docker
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(another_network("late", "br-fedcba987654", "172.30.0.0/16"));
    fake.sync();
    assert!(fake.logged("Docker bridge(s) br-fedcba987654 appeared after planning"));
    assert!(fake.logged("the plan is stale"));
    // The INPUT-only plan has no FORWARD allow, so no exclusion to compare.
    let fake = Fake::new();
    fake.0
        .borrow_mut()
        .docker
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(another_network("late", "br-fedcba987654", "172.30.0.0/16"));
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
}

/// A sharer of another identity appearing after Apply stops the renewal of
/// the address at the next step; and a network recreated under the same name,
/// subnet, bridge name, and link (only its ID changed) does too.
#[test]
fn a_sharer_appearing_after_apply_or_a_recreated_network_stops_the_renewal() {
    assert_not_renewed("sharer", Fake::new(), |state| {
        let mut sidecar = container("docker:proxy", "c-proxy", "172.21.0.5");
        sidecar.addresses.clear();
        sidecar.network_mode = NetworkMode::Container("c-web".into());
        state.docker.containers.push(sidecar);
    });
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    let mut sidecar = container("docker:proxy", "c-proxy", "172.21.0.5");
    sidecar.addresses.clear();
    sidecar.network_mode = NetworkMode::Container("c-web".into());
    fake.0.borrow_mut().docker.containers.push(sidecar);
    fake.sync();
    assert!(fake.logged("shares its network namespace with container c-proxy (docker:proxy)"));
    assert_not_renewed("only the ID changed", Fake::new(), |state| {
        state.docker.networks.as_mut().unwrap().networks[0].id = Some("recreated-id".into());
    });
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    fake.0
        .borrow_mut()
        .docker
        .networks
        .as_mut()
        .unwrap()
        .networks[0]
        .id = Some("recreated-id".into());
    fake.sync();
    assert!(fake.logged("has ID recreated-id now, not the planned web_net-id"));
}

/// A FORWARD allow to a destination zone keeps its pair, and a zone that
/// names a Docker bridge stops the renewal of the pair.
#[test]
fn a_zone_forward_allow_keeps_its_pair_and_a_zone_naming_a_bridge_stops_its_renewal() {
    for with_cidr in [false, true] {
        let fake = Fake::with_plan(zone_forward_plan(with_cidr));
        fake.0
            .borrow_mut()
            .docker
            .networks
            .as_mut()
            .unwrap()
            .networks
            .push(another_network("bridge", "docker0", "172.20.0.0/16"));
        run(&fake, vec![Ok(VecDeque::new())]);
        assert_eq!(
            fake.elements(),
            addresses(&["172.21.0.5"]),
            "zone (with_cidr {with_cidr}): {:?}",
            fake.0.borrow().logs
        );
        // A new bridge: harmless to the positive zone form, but the CIDR
        // allow's frozen exclusion does not list it.
        fake.advance(secs(20));
        fake.0
            .borrow_mut()
            .docker
            .networks
            .as_mut()
            .unwrap()
            .networks
            .push(another_network("late", "br-fedcba987654", "172.30.0.0/16"));
        let submitted = fake.submitted();
        fake.sync();
        if with_cidr {
            assert_eq!(fake.submitted(), submitted, "not renewed");
            assert!(fake.b().is_empty());
            assert!(fake.logged("br-fedcba987654 appeared after planning"));
        } else {
            assert_eq!(
                fake.b(),
                addresses(&["172.21.0.5"]),
                "renewed into the twin"
            );
        }
        // A Docker network takes the zone's interface name: not renewed.
        let fake = Fake::with_plan(zone_forward_plan(with_cidr));
        fake.0
            .borrow_mut()
            .docker
            .networks
            .as_mut()
            .unwrap()
            .networks
            .push(another_network("eth", "eth1", "172.40.0.0/16"));
        run(&fake, vec![Ok(VecDeque::new())]);
        assert!(fake.elements().is_empty(), "with_cidr {with_cidr}");
        assert!(fake.logged("destination zone's output interfaces"));
    }
}

// ---- The lock, the gates, the stream, the stop: and no deletion anywhere. ----

#[test]
fn it_retries_while_a_transaction_holds_the_lock_and_never_reads_or_writes_without_it() {
    let fake = Fake::new();
    fake.0.borrow_mut().busy = 2;
    let timeouts = run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
        ]))],
    );
    // Two busy attempts (nothing read: the fake asserts the lock is held for
    // every read and write), each followed by a short wait, then the sync.
    assert_eq!(timeouts[..2], [BUSY_RETRY, BUSY_RETRY]);
    assert_eq!(timeouts[2], STEP);
    assert_eq!(fake.0.borrow().lock_attempts, 3);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(!fake.0.borrow().locked);
    assert_only_timed_adds(&fake);
}

/// docker-sync yields: it never waits for the lock, holds it for one short
/// step only, and after a long contention does one ordinary step, not a
/// flood. It cannot starve a transaction (the lock is released at every
/// step's end) or livelock with one (a Busy step writes nothing and the
/// next attempt is a second away).
#[test]
fn docker_sync_yields_the_lock_and_does_not_flood_after_contention() {
    let fake = Fake::new();
    fake.0.borrow_mut().busy = 30;
    let timeouts = run(
        &fake,
        vec![Ok((0..31).map(|_| step(|_| {}, Event::Idle)).collect())],
    );
    // Thirty contended attempts, the step that finally ran, and the next
    // Idle's step (a no-op).
    assert_eq!(fake.0.borrow().lock_attempts, 32);
    assert!(timeouts[..30].iter().all(|wait| *wait == BUSY_RETRY));
    // One step wrote once; the following Idle did not write again.
    assert_eq!(fake.submitted(), 1);
    assert!(!fake.0.borrow().locked);
    // While it is contended nothing is read or written: no batch before the
    // lock was finally taken (the fake asserts reads need the lock).
    assert_only_timed_adds(&fake);
}

#[test]
fn the_next_step_is_due_one_step_interval_after_the_observation_began() {
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = secs(1);
    let timeouts = run(&fake, vec![Ok(VecDeque::from([step(|_| {}, Event::Idle)]))]);
    // The collection's second is part of the period.
    assert_eq!(timeouts[0], STEP - secs(1));
    // Once past due, a short wait (never none: the stream must be polled).
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = secs(5);
    let timeouts = run(&fake, vec![Ok(VecDeque::from([step(|_| {}, Event::Idle)]))]);
    assert_eq!(timeouts[0], millis(100));
}

#[test]
fn the_batch_guard_admits_only_timed_creates_in_live_owned_sets() {
    let a = "docker_src_0123456789abcdef_v4_a";
    let b = "docker_src_0123456789abcdef_v4_b";
    let families = BTreeMap::from([
        (a.to_owned(), AddressFamily::Ipv4),
        (b.to_owned(), AddressFamily::Ipv4),
    ]);
    let timed = |address: &str| json!({"elem":{"val":address,"timeout":30}});
    let valid = json!({"nftables":[
        {"create":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}},
        {"create":{"element":{"family":"inet","table":"manyfw","name":b,"elem":[timed("172.21.0.9")]}}}
    ]});
    validate_sync_document(&valid.to_string(), &families).unwrap();
    let element = |fields: Value| json!({"nftables":[{"create":{"element":fields}}]});
    let on_set =
        |elem: Value| element(json!({"family":"inet","table":"manyfw","name":a,"elem":elem}));
    let deletions = [
        (
            "a plain add of a timed element (it updates an existing element's expiry from Linux 6.12)",
            json!({"nftables":[{"add":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}}]}),
        ),
        (
            "a plain add beside a valid create",
            json!({"nftables":[
                {"create":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}},
                {"add":{"element":{"family":"inet","table":"manyfw","name":b,"elem":[timed("172.21.0.9")]}}}
            ]}),
        ),
        (
            "an insert or a replace of an element",
            json!({"nftables":[{"insert":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}}]}),
        ),
        (
            "a delete of a plain address",
            json!({"nftables":[{"delete":{"element":{"family":"inet","table":"manyfw","name":a,"elem":["172.21.0.5"]}}}]}),
        ),
        (
            "a delete of a timed element",
            json!({"nftables":[{"delete":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}}]}),
        ),
        (
            "a delete beside a valid add",
            json!({"nftables":[
                {"create":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}},
                {"delete":{"element":{"family":"inet","table":"manyfw","name":b,"elem":["172.21.0.5"]}}}
            ]}),
        ),
        (
            "a set flush",
            json!({"nftables":[{"flush":{"set":{"family":"inet","table":"manyfw","name":a}}}]}),
        ),
        (
            "flushing the table",
            json!({"nftables":[{"flush":{"table":{"family":"inet","name":"manyfw"}}}]}),
        ),
        (
            "deleting the set",
            json!({"nftables":[{"delete":{"set":{"family":"inet","table":"manyfw","name":a}}}]}),
        ),
        (
            "replacing an element",
            json!({"nftables":[{"replace":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]}}}]}),
        ),
    ];
    for (label, document) in deletions {
        assert!(
            validate_sync_document(&document.to_string(), &families).is_err(),
            "{label}"
        );
    }
    for (label, document) in [
        (
            "another table",
            element(
                json!({"family":"inet","table":"filter","name":a,"elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "another family",
            element(json!({"family":"ip","table":"manyfw","name":a,"elem":[timed("172.21.0.5")]})),
        ),
        (
            "a set the table does not declare",
            element(
                json!({"family":"inet","table":"manyfw","name":"docker_src_fedcba9876543210_v4_a","elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "a pair base, which is no set",
            element(
                json!({"family":"inet","table":"manyfw","name":"docker_src_0123456789abcdef_v4","elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "a foreign set name",
            element(
                json!({"family":"inet","table":"manyfw","name":"allowed","elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "a prefix element",
            on_set(json!([{"prefix":{"addr":"172.21.0.0","len":16}}])),
        ),
        ("an IPv6 element", on_set(json!([timed("fd00::5")]))),
        ("an add of a plain address", on_set(json!(["172.21.0.5"]))),
        (
            "an add with a timeout past the fixed one",
            on_set(json!([{"elem":{"val":"172.21.0.5","timeout":31}}])),
        ),
        (
            "an add with a timeout of zero",
            on_set(json!([{"elem":{"val":"172.21.0.5","timeout":0}}])),
        ),
        (
            "an add with a huge timeout",
            on_set(json!([{"elem":{"val":"172.21.0.5","timeout":3600}}])),
        ),
        (
            "an add without a timeout",
            on_set(json!([{"elem":{"val":"172.21.0.5"}}])),
        ),
        (
            "an add with an expiry or a comment",
            on_set(json!([{"elem":{"val":"172.21.0.5","timeout":30,"comment":"x"}}])),
        ),
        (
            "a set-level timeout on the command",
            element(
                json!({"family":"inet","table":"manyfw","name":a,"elem":[timed("172.21.0.5")],"timeout":5}),
            ),
        ),
        (
            "no element",
            element(json!({"family":"inet","table":"manyfw","name":a,"elem":[]})),
        ),
        (
            "a rule",
            json!({"nftables":[{"add":{"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"accept":null}]}}}]}),
        ),
        (
            "a set declaration",
            json!({"nftables":[{"add":{"set":{"family":"inet","table":"manyfw","name":a,"type":"ipv4_addr"}}}]}),
        ),
        ("nothing", json!({"nftables":[]})),
    ] {
        assert!(
            validate_sync_document(&document.to_string(), &families).is_err(),
            "{label}"
        );
    }
    // What sync_document builds: one add per set that gains, each element
    // with the lease; nothing when there is nothing to add or no lease.
    let adds = BTreeMap::from([
        (a.to_owned(), addresses(&["172.21.0.7", "172.21.0.9"])),
        (b.to_owned(), addresses(&["172.21.0.5"])),
    ]);
    let timed_for = |address: &str| json!({"elem":{"val":address,"timeout":22}});
    let document: Value =
        serde_json::from_str(&sync_document(&adds, &families, Some(22)).unwrap().unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"nftables":[
            {"create":{"element":{"family":"inet","table":"manyfw","name":a,"elem":[timed_for("172.21.0.7"),timed_for("172.21.0.9")]}}},
            {"create":{"element":{"family":"inet","table":"manyfw","name":b,"elem":[timed_for("172.21.0.5")]}}}
        ]})
    );
    assert_eq!(sync_document(&adds, &families, None).unwrap(), None);
    assert_eq!(
        sync_document(&BTreeMap::new(), &families, Some(30)).unwrap(),
        None
    );
    // A lease past the fixed one never reaches nft.
    assert!(sync_document(&adds, &families, Some(31)).is_err());
}

/// No path deletes: a stop signal, an unreachable Docker, a broken stream,
/// repeated failures, and a replaced executable all submit nothing and leave
/// what is held to expire.
#[test]
fn no_path_deletes_a_stop_a_dead_docker_a_broken_stream_failures_or_an_upgrade() {
    let held = || {
        let fake = Fake::new();
        run(&fake, vec![Ok(VecDeque::new())]);
        assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
        fake
    };
    // A stop request.
    let fake = held();
    let submitted = fake.submitted();
    fake.0.borrow_mut().stop = true;
    assert_eq!(
        watch(&mut fake.clone(), || panic!("never subscribes"), |_| {}),
        None
    );
    assert_eq!(fake.submitted(), submitted);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert!(
        fake.logged("stop requested; the docker: source sets expire within the element timeout")
    );
    // A stop that arrives while the stream waits.
    let fake = held();
    let submitted = fake.submitted();
    run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|state| state.stop = true, Event::Idle),
            step(|state| state.docker.containers.clear(), Event::Activity),
        ]))],
    );
    assert_eq!(fake.submitted(), submitted);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    // An unreachable Docker, then a broken stream, then a healthy one.
    let fake = held();
    let submitted = fake.submitted();
    run(
        &fake,
        vec![
            Ok(VecDeque::from([step(|_| {}, Event::Broken("EOF".into()))])),
            Err("connection refused".into()),
            Ok(VecDeque::new()),
        ],
    );
    assert!(fake.logged(
        "the Docker event stream broke (EOF): nothing is renewed until it is followed again"
    ));
    assert!(fake.logged("Docker is unreachable (connection refused): nothing is renewed"));
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert_eq!(fake.submitted(), submitted, "no new element was due");
    assert_only_timed_adds(&fake);
    // Failed steps, however many: retried, never an emergency deletion.
    let fake = held();
    let submitted = fake.submitted();
    fake.0.borrow_mut().submit_fails = true;
    fake.advance(secs(20));
    let timeouts = run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
        ]))],
    );
    // A failing step is retried after a second, then after twice as long each
    // time (never more than MAX_RETRY_WAIT): no re-collecting every second.
    assert_eq!(timeouts[0], BUSY_RETRY, "{timeouts:?}");
    assert!(
        timeouts.windows(2).all(|pair| pair[0] <= pair[1]) && timeouts[1] > timeouts[0],
        "{timeouts:?}"
    );
    assert!(timeouts.iter().all(|wait| *wait <= MAX_RETRY_WAIT));
    assert_eq!(fake.submitted(), submitted);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]), "nothing deleted");
    assert!(fake.logged("docker-sync step failed: "));
    assert!(!fake.logged("CRITICAL"));
    // An upgrade: the replaced executable returns its reason, deletes nothing.
    let fake = held();
    let submitted = fake.submitted();
    fake.0.borrow_mut().exe_replaced = Some("the installed executable was replaced".into());
    let reason = watch(&mut fake.clone(), || panic!("never subscribes"), |_| {});
    assert_eq!(
        reason.as_deref(),
        Some("the installed executable was replaced")
    );
    assert_eq!(fake.submitted(), submitted);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert!(fake.logged("exiting so the installed build runs"));
}

/// An ownership check that fails (or a listing that cannot be read) is a
/// failed step: nothing is added or deleted.
#[test]
fn a_failed_ownership_check_or_lock_fails_the_step_and_writes_nothing() {
    let fake = Fake::new();
    fake.0.borrow_mut().ownership_fails = true;
    assert!(matches!(fake.sync(), Step::Failed(_)));
    assert!(fake.0.borrow().submitted.is_empty());
    let fake = Fake::new();
    fake.0.borrow_mut().lock_fails = true;
    assert!(
        matches!(fake.sync(), Step::Failed(reason) if reason.contains("cannot take the transaction lock"))
    );
    assert!(fake.0.borrow().submitted.is_empty());
    assert!(!fake.0.borrow().locked);
}

/// L2 of the stage-6 final audit: `--watch` renews the leases that admit
/// sources into the owned sets, so it refuses to run as root from an
/// executable other users could replace, as Apply and confirm do; the gates
/// run in order (root and nft, the executable, the storage) and a failed one
/// stops the rest.
#[test]
fn watch_refuses_an_executable_other_users_could_replace() {
    use std::cell::RefCell;
    let ran = RefCell::new(Vec::new());
    let gate = |name: &'static str, result: TxResult<()>| {
        let ran = &ran;
        move || {
            ran.borrow_mut().push(name);
            result
        }
    };
    let untrusted = || {
        Err(super::super::backend_error(
            "refusing to run as root from an executable other users could replace: /home/u/.local/bin/manyfw",
        ))
    };
    let result = watch_checks_in(
        gate("ready", Ok(())),
        gate("trusted", untrusted()),
        gate("storage", Ok(())),
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("executable other users could replace")
    );
    assert_eq!(*ran.borrow(), ["ready", "trusted"]);
    ran.borrow_mut().clear();
    // Not root: reported first, nothing else looked at.
    let result = watch_checks_in(
        gate(
            "ready",
            Err(super::super::backend_error("this command requires root")),
        ),
        gate("trusted", Ok(())),
        gate("storage", Ok(())),
    );
    assert!(result.is_err());
    assert_eq!(*ran.borrow(), ["ready"]);
    ran.borrow_mut().clear();
    watch_checks_in(
        gate("ready", Ok(())),
        gate("trusted", Ok(())),
        gate("storage", Ok(())),
    )
    .unwrap();
    assert_eq!(*ran.borrow(), ["ready", "trusted", "storage"]);
    // The real gate is wired to the shared check (the static guard).
    let source = include_str!("../docker_sync.rs");
    assert!(source.contains("super::require_trusted_executable,"));
}

/// A failed gate (not root, no working nft, an untrusted recovery store)
/// runs no writer, takes no lock, and submits nothing.
#[test]
fn a_failed_gate_runs_no_writer_takes_no_lock_and_submits_nothing() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.0.borrow_mut().lock_attempts = 0;
    let submitted = fake.submitted();
    let logs = fake.0.borrow().logs.len();
    for refusal in [
        "this command requires root",
        "nft executable is unavailable",
        "unsafe recovery-state directory",
    ] {
        let ran = std::cell::Cell::new(false);
        let result = gated(
            || Err(backend_error(refusal)),
            || {
                ran.set(true);
                fake.sync()
            },
        );
        assert!(result.unwrap_err().to_string().contains(refusal));
        assert!(!ran.get(), "{refusal}: the writer ran");
    }
    assert_eq!(fake.0.borrow().lock_attempts, 0);
    assert_eq!(fake.submitted(), submitted);
    assert_eq!(fake.0.borrow().logs.len(), logs);
    // Passing gates let the writer run.
    let result = gated(|| Ok(()), || fake.sync());
    assert!(matches!(result.unwrap(), Step::Synced { .. }));
}

// ---- The reference validator: one, on every write, and the pair is symmetric. ----

/// The pair's rules in a listing, as positions: the `_a` rule and its `_b`
/// twin of the first set-narrowed accept.
fn pair_rule_positions(listing: &Value) -> (usize, usize) {
    let positions = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, object)| {
            let mut found = Vec::new();
            owned_set_mentions(&object["rule"]["expr"], &mut found);
            !found.is_empty()
        })
        .map(|(position, _)| position)
        .collect::<Vec<_>>();
    (positions[0], positions[1])
}

/// How a set may be referenced by a rule that the general ownership check
/// still accepts but whose use is no narrowing: a ManyFW drop that uses it, a
/// negated lookup, another field, another family's header, a nested
/// reference, a second lookup.
type Tamper = Box<dyn Fn(&mut Value, &str)>;

fn tampered_references() -> Vec<(&'static str, Tamper)> {
    let lookup = |op: &str, protocol: &str, field: &str, name: &str| json!({"match":{"op":op,"left":{"payload":{"protocol":protocol,"field":field}},"right":format!("@{name}")}});
    let at = |rule: &mut Value, name: &str| -> usize {
        rule["rule"]["expr"]
            .as_array()
            .unwrap()
            .iter()
            .position(|item| item["match"]["right"] == format!("@{name}"))
            .unwrap()
    };
    vec![
        (
            "a drop",
            Box::new(|rule: &mut Value, _| {
                let last = rule["rule"]["expr"].as_array().unwrap().len() - 1;
                rule["rule"]["expr"][last] = json!({"drop":null});
            }),
        ),
        (
            "a negated lookup",
            Box::new(move |rule: &mut Value, name| {
                let position = at(rule, name);
                rule["rule"]["expr"][position]["match"]["op"] = json!("!=");
            }),
        ),
        (
            "a destination lookup",
            Box::new(move |rule: &mut Value, name| {
                let position = at(rule, name);
                rule["rule"]["expr"][position] = lookup("==", "ip", "daddr", name);
            }),
        ),
        (
            "another family's header",
            Box::new(move |rule: &mut Value, name| {
                let position = at(rule, name);
                rule["rule"]["expr"][position] = lookup("==", "ip6", "saddr", name);
            }),
        ),
        (
            "a second lookup",
            Box::new(move |rule: &mut Value, name| {
                let position = at(rule, name);
                let copy = rule["rule"]["expr"][position].clone();
                rule["rule"]["expr"]
                    .as_array_mut()
                    .unwrap()
                    .insert(position, copy);
            }),
        ),
        (
            "a nested reference",
            Box::new(move |rule: &mut Value, name| {
                let position = at(rule, name);
                rule["rule"]["expr"][position]["match"]["right"] =
                    json!({"set":[format!("@{name}")]});
            }),
        ),
    ]
}

/// One reference validator guards every write, the ordinary step included: a
/// set a ManyFW drop uses, or that a rule matches negated or by another
/// field, is never added to, though the general ownership check accepts the
/// rule.
#[test]
fn one_reference_validator_guards_every_write() {
    for (label, tamper) in tampered_references() {
        for (twin, slot) in [(0, "_a"), (1, "_b")] {
            let fake = Fake::forward();
            run(&fake, vec![Ok(VecDeque::new())]);
            assert_eq!(fake.elements(), addresses(&["172.21.0.5"]), "{label}");
            let submitted = fake.submitted();
            fake.edit_table(|base| {
                let positions = pair_rule_positions(base);
                let position = [positions.0, positions.1][twin];
                let name = format!("{}{slot}", "docker_src_");
                let reference = base["nftables"][position]["rule"]["expr"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|item| item["match"]["right"].as_str())
                    .filter(|value| value.starts_with("@docker_src_"))
                    .unwrap()
                    .trim_start_matches('@')
                    .to_owned();
                assert!(reference.starts_with(&name[..11]) && reference.ends_with(slot));
                tamper(&mut base["nftables"][position], &reference);
            });
            // The validator itself.
            assert!(owned_pair_check(&fake.listing()).is_err(), "{label} {slot}");
            // An ordinary step that would add: refused, nothing submitted.
            fake.advance(secs(20));
            assert!(
                matches!(fake.sync(), Step::Failed(_)),
                "{label} {slot}: ordinary step"
            );
            assert_eq!(fake.submitted(), submitted, "{label} {slot}");
        }
    }
    // The positive lookup of its own family is the one shape accepted.
    let fake = Fake::forward();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(owned_pair_check(&fake.listing()).is_ok());
}

/// The pair must be complete and symmetric: a missing twin set, a missing or
/// altered twin rule, a duplicated rule, or one rule naming both sets is
/// refused by the validator and writes nothing.
#[test]
fn the_pair_must_be_complete_and_symmetric() {
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "the _b set is not declared",
            Box::new(|base| {
                let objects = base["nftables"].as_array_mut().unwrap();
                objects.retain(|object| {
                    !object["set"]["name"]
                        .as_str()
                        .is_some_and(|name| name.ends_with("_b"))
                });
            }),
        ),
        (
            "the _b rule is missing",
            Box::new(|base| {
                let (_, b) = pair_rule_positions(base);
                base["nftables"].as_array_mut().unwrap().remove(b);
            }),
        ),
        (
            "the _a rule is missing",
            Box::new(|base| {
                let (a, _) = pair_rule_positions(base);
                base["nftables"].as_array_mut().unwrap().remove(a);
            }),
        ),
        (
            "the _b rule differs (another port)",
            Box::new(|base| {
                let (_, b) = pair_rule_positions(base);
                let expr = base["nftables"][b]["rule"]["expr"].as_array_mut().unwrap();
                let at = expr.len() - 2;
                expr[at]["match"]["right"] = json!(9);
            }),
        ),
        (
            "the _b rule has another comment",
            Box::new(|base| {
                let (_, b) = pair_rule_positions(base);
                base["nftables"][b]["rule"]["comment"] = json!("manyfw-rule-v1-other");
            }),
        ),
        (
            "the _a rule is duplicated",
            Box::new(|base| {
                let (a, _) = pair_rule_positions(base);
                let copy = base["nftables"][a].clone();
                base["nftables"].as_array_mut().unwrap().insert(a, copy);
            }),
        ),
        (
            "one rule names both sets",
            Box::new(|base| {
                let (a, b) = pair_rule_positions(base);
                let twin = base["nftables"][b]["rule"]["expr"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|item| {
                        item["match"]["right"]
                            .as_str()
                            .is_some_and(|value| value.starts_with("@docker_src_"))
                    })
                    .unwrap()
                    .clone();
                let expr = base["nftables"][a]["rule"]["expr"].as_array_mut().unwrap();
                expr.insert(1, twin);
            }),
        ),
        (
            "a set of the pair declared twice",
            Box::new(|base| {
                let position = base["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|object| object.get("set").is_some())
                    .unwrap();
                let copy = base["nftables"][position].clone();
                base["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .insert(position, copy);
            }),
        ),
        (
            "a v10 single set (no slot) beside the pair",
            Box::new(|base| {
                let position = base["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|object| object.get("set").is_some())
                    .unwrap();
                let mut set = base["nftables"][position].clone();
                let name = set["set"]["name"].as_str().unwrap().to_owned();
                set["set"]["name"] = json!(name.trim_end_matches("_a"));
                base["nftables"]
                    .as_array_mut()
                    .unwrap()
                    .insert(position, set);
            }),
        ),
    ];
    for (label, edit) in cases {
        let fake = Fake::new();
        run(&fake, vec![Ok(VecDeque::new())]);
        let submitted = fake.submitted();
        fake.edit_table(edit);
        // The validator, where the listing still verifies as ManyFW's.
        fake.advance(secs(20));
        let step = fake.sync();
        assert!(matches!(step, Step::Failed(_)), "{label}: {step:?}");
        assert_eq!(fake.submitted(), submitted, "{label}");
    }
    // A complete, symmetric pair passes.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(owned_pair_check(&fake.listing()).is_ok());
    let pairs = source_pairs(&fake.listing()).unwrap();
    assert_eq!(pairs.len(), 1);
}

#[test]
fn the_validator_refuses_a_table_that_is_not_manyfw_s() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    let mut listing = fake.listing();
    let position = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .position(|object| object.get("table").is_some())
        .unwrap();
    listing["nftables"][position]["table"]["comment"] = json!("someone else's");
    assert!(
        owned_pair_check(&listing)
            .unwrap_err()
            .contains("ownership marker")
    );
    // Two tables.
    let mut listing = fake.listing();
    let table = listing["nftables"][position].clone();
    listing["nftables"].as_array_mut().unwrap().push(table);
    assert!(owned_pair_check(&listing).is_err());
    // An untimed or retyped declaration.
    for edit in [
        (|set: &mut Value| {
            set.as_object_mut().unwrap().remove("flags");
        }) as fn(&mut Value),
        |set| set["timeout"] = json!(3600),
        |set| set["type"] = json!("ipv6_addr"),
    ] {
        let mut listing = fake.listing();
        let at = listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .position(|object| object.get("set").is_some())
            .unwrap();
        edit(&mut listing["nftables"][at]["set"]);
        assert!(owned_pair_check(&listing).is_err());
    }
    // A listing with no docker_src_* set has nothing to add to.
    let plain = json!({"nftables":[{"table":{"family":"inet","name":"manyfw","comment":"x"}}]});
    assert!(owned_pair_check(&plain).is_ok());
}

// ---- Leases: anchored to the observation, read as late as userspace can. ----

#[test]
fn a_lease_is_the_fixed_timeout_less_the_observations_age() {
    let ms = Duration::from_millis;
    assert_eq!(lease_timeout(Duration::ZERO), Some(30));
    assert_eq!(lease_timeout(ms(1)), Some(29));
    assert_eq!(lease_timeout(ms(3_300)), Some(26));
    assert_eq!(lease_timeout(MAX_OBSERVATION_AGE), Some(25));
    assert_eq!(lease_timeout(MAX_OBSERVATION_AGE + ms(1)), None);
    assert_eq!(lease_timeout(Duration::from_secs(300)), None);
}

/// The age of the observation is read as late as userspace can: a slow record
/// scan or listing after the lock was taken counts against the lease, and a
/// pair that starts empty is not filled from an observation that went stale
/// in the meantime (#65 stage-5 re-audit).
#[test]
fn the_observation_age_is_read_just_before_the_batch_not_at_the_lock() {
    // Initially empty, a 7 s record scan after the lock: stale (the bound is
    // 5 s), nothing added.
    let fake = Fake::new();
    fake.0.borrow_mut().records_delay = secs(7);
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty(), "added from a stale observation");
    assert!(fake.0.borrow().submitted.is_empty());
    assert!(fake.logged("old: adding nothing from it"));
    // A shorter scan (3 s): added, and the lease ends no later than the
    // observation + 30 s though the batch is submitted 3 s after it began.
    let fake = Fake::new();
    fake.0.borrow_mut().records_delay = secs(3);
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    let (a, _) = fake.pair();
    assert_eq!(fake.remaining(&a, "172.21.0.5"), Some(secs(27)));
    assert_eq!(fake.now(), secs(3));
    // The listing's own delay counts too.
    let fake = Fake::new();
    fake.0.borrow_mut().listing_delay = secs(7);
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty());
    // Both together, each below the bound alone: their sum is what counts.
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.listing_delay = secs(3);
        state.records_delay = secs(3);
    }
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty());
}

/// A stale observation never resurrects an expired admission: nothing is
/// added from one older than the bound, and a renewal from a slower one lasts
/// only to its observation + 30 s.
#[test]
fn a_stale_observation_never_resurrects_an_expired_admission() {
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = secs(4);
    fake.sync();
    let (a, _) = fake.pair();
    // Observation began at 0, the create landed at 4 with 26 s: gone at 30.
    assert_eq!(fake.remaining(&a, "172.21.0.5"), Some(secs(26)));
    fake.advance(secs(26));
    assert!(fake.elements().is_empty());
    // A collection that takes 6 s is too old to admit anyone from.
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = secs(6);
    fake.sync();
    assert!(fake.elements().is_empty());
    assert!(fake.0.borrow().submitted.is_empty());
}

/// An element expiring between the listing and the batch costs nothing: the
/// add names the other set, which never held the address.
#[test]
fn an_element_expiring_between_listing_and_submission_costs_nothing() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(28));
    // The listing shows 2 s left, so the renewal goes to `_b`; the original
    // expires before the batch lands.
    fake.0.borrow_mut().advance_before_submit = Some(secs(3));
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    assert_eq!(fake.a(), BTreeSet::new());
    assert_eq!(fake.b(), addresses(&["172.21.0.5"]));
    assert_eq!(fake.0.borrow().rolled_back, 0);
    assert_only_timed_adds(&fake);
}

#[test]
fn the_log_shows_what_was_submitted_not_what_was_desired() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.logged("submitted docker_src_"));
    assert!(fake.logged("added 172.21.0.5 (lease 30 s)"));
    assert!(!fake.logged("deleted"));
    // A stale observation's withheld add is never logged.
    let fake = Fake::new();
    fake.0.borrow_mut().records_delay = secs(15);
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(!fake.logged("submitted"));
    assert!(!fake.logged("172.21.0.5"));
    assert!(describe_submission("not json").is_empty());
    assert_eq!(
        describe_submission(
            r#"{"nftables":[{"add":{"element":{"family":"inet","table":"manyfw","name":"s","elem":[{"elem":{"val":"10.0.0.1","timeout":7}},{"elem":{"val":"10.0.0.2","timeout":7}}]}}}]}"#
        ),
        vec!["submitted s: added 10.0.0.1, 10.0.0.2 (lease 7 s)".to_owned()]
    );
}

// ---- Upgrade handoff: the running image against the installed file. ----

#[test]
fn the_executable_replacement_check_compares_the_running_image_to_the_installed_file() {
    use std::path::Path;
    let same = || Ok((1, 5));
    assert_eq!(
        executable_replacement(Path::new("/usr/sbin/manyfw"), same(), same()),
        None
    );
    assert!(
        executable_replacement(Path::new("/usr/sbin/manyfw (deleted)"), same(), same())
            .unwrap()
            .contains("replaced or removed")
    );
    // The path now names another inode: an upgrade renamed a new file over it.
    assert!(
        executable_replacement(Path::new("/usr/sbin/manyfw"), same(), Ok((1, 9)))
            .unwrap()
            .contains("was replaced")
    );
    assert!(executable_replacement(Path::new("/usr/sbin/manyfw"), same(), Ok((2, 5))).is_some());
    let unreadable = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert!(
        executable_replacement(Path::new("/usr/sbin/manyfw"), same(), unreadable())
            .unwrap()
            .contains("cannot be read")
    );
    assert!(
        executable_replacement(Path::new("/usr/sbin/manyfw"), unreadable(), same())
            .unwrap()
            .contains("cannot be identified")
    );
    // This test binary is the running image and its own path: not replaced.
    assert_eq!(this_executable_replaced(), None);
}

/// A replaced executable is noticed while the stream waits too, after the
/// step that was running, and nothing is deleted.
#[test]
fn a_replaced_executable_is_noticed_mid_stream() {
    let fake = Fake::new();
    let timeouts = Rc::new(RefCell::new(Vec::new()));
    let state = fake.0.clone();
    let mut queue = VecDeque::from([Ok::<Script, String>(VecDeque::from([
        step(
            |state| state.exe_replaced = Some("replaced mid-stream".into()),
            Event::Idle,
        ),
        step(|state| state.docker.containers.clear(), Event::Activity),
    ]))]);
    let reason = watch(
        &mut fake.clone(),
        move || match queue.pop_front() {
            Some(Ok(script)) => Subscription::Stream(Box::new(FakeStream {
                state: state.clone(),
                script,
                timeouts: timeouts.clone(),
            })),
            _ => Subscription::Stop,
        },
        |_| {},
    );
    assert_eq!(reason.as_deref(), Some("replaced mid-stream"));
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]), "nothing deleted");
    assert_only_timed_adds(&fake);
}

/// A live table that is not this build's (a `chains-v10` table with its one
/// untimed or unpaired set) is never written into: its set is not a pair.
#[test]
fn a_live_table_with_unpaired_sets_is_never_written_into() {
    let fake = Fake::new();
    fake.edit_table(|base| {
        let objects = base["nftables"].as_array_mut().unwrap();
        objects.retain(|object| {
            !object["set"]["name"]
                .as_str()
                .is_some_and(|name| name.ends_with("_b"))
        });
        for object in objects.iter_mut() {
            if let Some(name) = object["set"]["name"].as_str().map(str::to_owned) {
                object["set"]["name"] = json!(name.trim_end_matches("_a"));
            }
        }
    });
    let step = fake.sync();
    assert!(matches!(step, Step::Failed(_)), "{step:?}");
    assert!(fake.0.borrow().submitted.is_empty());
    assert!(fake.0.borrow().elements.is_empty());
}

// ---- `create`, not `add`: nothing that exists is ever updated (H1). ----

/// A `create` of an element a set already holds fails the whole batch with
/// `EEXIST` on every kernel and changes nothing: not the element's expiry
/// (a plain `add` would update it from Linux 6.12), and not the batch's other
/// elements (it is atomic). The step lists again and tries once more, and
/// what it then finds held it leaves alone.
#[test]
fn a_create_of_a_held_element_fails_the_whole_batch_and_shortens_nothing() {
    let fake = Fake::new();
    fake.0
        .borrow_mut()
        .docker
        .containers
        .push(container("docker:web", "c-web-2", "172.21.0.7"));
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.a(), addresses(&["172.21.0.5", "172.21.0.7"]));
    // Both are due at 10 s left: the batch creates both in `_b`. A foreign
    // manager replaced the table in the interval: its `_b` holds .5 for an
    // 30 s (nothing may shorten it).
    fake.advance(secs(20));
    let (_, b) = fake.pair();
    let foreign_deadline = fake.now() + secs(30);
    let planted = b.clone();
    fake.0.borrow_mut().before_submit = Some(Rc::new(move |state: &mut State| {
        state.elements.insert(
            (planted.clone(), "172.21.0.5".parse().unwrap()),
            (foreign_deadline, 30),
        );
    }));
    let submitted = fake.submitted();
    let step = fake.sync();
    assert!(matches!(step, Step::Synced { written: true }), "{step:?}");
    // The first pass was refused whole (nothing of it applied) ...
    assert_eq!(fake.0.borrow().exists_refusals, 1);
    assert!(fake.logged("the kernel refused the batch"));
    assert!(fake.logged("listing again and trying once more"));
    // ... the foreign element keeps its 30 s ...
    assert_eq!(
        fake.0.borrow().elements[&(b.clone(), "172.21.0.5".parse().unwrap())],
        (foreign_deadline, 30)
    );
    // ... and the second pass, which found .5 held by both sets, created only
    // .7 (the planted hook is a one-off in effect: the address is held now).
    assert_eq!(fake.submitted(), submitted + 1);
    assert_eq!(fake.b(), addresses(&["172.21.0.5", "172.21.0.7"]));
    assert_only_timed_adds_except_refused(&fake);
}

/// A batch the kernel refuses twice fails the step (retried a second later):
/// still no `add`, no delete, and every element that exists is as it was.
#[test]
fn a_batch_refused_twice_fails_the_step_and_never_becomes_an_add() {
    let fake = Fake::new();
    fake.0
        .borrow_mut()
        .docker
        .containers
        .push(container("docker:web", "c-web-2", "172.21.0.7"));
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    let (_, b) = fake.pair();
    let deadline = fake.now() + secs(30);
    let calls = Rc::new(std::cell::Cell::new(0));
    let counted = calls.clone();
    let planted = b.clone();
    // Each submission finds another address of the batch taken in `_b`.
    fake.0.borrow_mut().before_submit = Some(Rc::new(move |state: &mut State| {
        let address = if counted.get() == 0 {
            "172.21.0.5"
        } else {
            "172.21.0.7"
        };
        counted.set(counted.get() + 1);
        state
            .elements
            .insert((planted.clone(), address.parse().unwrap()), (deadline, 30));
    }));
    let submitted = fake.submitted();
    let step = fake.sync();
    assert!(
        matches!(&step, Step::Failed(reason) if reason.contains("nft JSON batch failed")),
        "{step:?}"
    );
    assert_eq!(calls.get(), 2, "one retry, no more");
    assert_eq!(fake.0.borrow().exists_refusals, 2);
    assert_eq!(fake.submitted(), submitted, "no batch was applied");
    for address in ["172.21.0.5", "172.21.0.7"] {
        assert_eq!(
            fake.0.borrow().elements[&(b.clone(), address.parse().unwrap())],
            (deadline, 30),
            "{address}"
        );
    }
    assert!(!batch_has_add(&fake));
}

/// An element that expired but is not yet collected is absent to a `create`
/// (the kernel's hash backend rejects an expired element when it looks for
/// the key to insert) and to a listing, so the renewal does not fail with a
/// spurious `EEXIST`.
#[test]
fn an_expired_element_not_yet_collected_is_no_obstacle_to_a_create() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    let (a, _) = fake.pair();
    // 31 s on: the element expired and is still in the kernel's hash.
    fake.advance(secs(31));
    assert_eq!(fake.0.borrow().elements.len(), 1, "expired, not collected");
    assert!(fake.elements().is_empty(), "invisible to a listing");
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    assert_eq!(fake.0.borrow().exists_refusals, 0, "no spurious EEXIST");
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert_eq!(fake.remaining(&a, "172.21.0.5"), Some(secs(30)));
    assert!(!fake.logged("the kernel refused the batch"));
    // The collector later frees only what is expired.
    fake.0.borrow_mut().collect_garbage();
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
}

/// Like [`assert_only_timed_adds`], for a fake that refused a batch (a
/// refused batch is rolled back, so it left no submitted batch).
fn assert_only_timed_adds_except_refused(fake: &Fake) {
    for (verb, kind, _) in submitted_commands(fake) {
        assert_eq!((verb.as_str(), kind.as_str()), ("create", "element"));
    }
    assert!(!batch_has_add(fake));
}

// ---- Retry, collection cost, and a foreign write into an owned set. ----

/// The wait after a failed step doubles from a second up to 10 s, and a
/// healthy step (or a busy lock) does not count: a persistently refused batch
/// does not make docker-sync collect Docker and list the table every second.
#[test]
fn repeated_failures_back_off_exponentially_up_to_ten_seconds() {
    let waits = (0..9).map(retry_wait).collect::<Vec<_>>();
    assert_eq!(
        waits,
        [1, 1, 2, 4, 8, 10, 10, 10, 10].map(secs),
        "{waits:?}"
    );
    assert_eq!(retry_wait(u32::MAX), MAX_RETRY_WAIT);
    // In the watcher: failing steps wait 1, 2, 4, 8, 10, 10 s; a success
    // resets the count, so the next failure waits a second again.
    let fake = Fake::new();
    fake.0.borrow_mut().submit_fails = true;
    let mut script = (0..6)
        .map(|_| step(|_| {}, Event::Idle))
        .collect::<VecDeque<_>>();
    script.push_back(step(|state| state.submit_fails = false, Event::Idle));
    script.push_back(step(
        |state| {
            // A new container, so the next step has something to create,
            // and a failing submission again.
            state
                .docker
                .containers
                .push(container("docker:web", "c-new", "172.21.0.8"));
            state.submit_fails = true;
        },
        Event::Activity,
    ));
    script.push_back(step(|_| {}, Event::Idle));
    let timeouts = run(&fake, vec![Ok(script)]);
    assert_eq!(
        timeouts[..7],
        [1, 2, 4, 8, 10, 10, 10].map(secs),
        "{timeouts:?}"
    );
    assert_eq!(timeouts[7], STEP, "a healthy step waits the step interval");
    assert_eq!(timeouts[8], BUSY_RETRY, "the count was reset: {timeouts:?}");
}

/// nft's own error is read into the log when it refuses a batch, and the step
/// is listed again once (the refusal text does not decide that).
#[test]
fn nft_s_error_is_logged_when_it_refuses_a_batch() {
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.submit_fails = true;
        state.submit_error_detail =
            Some("/dev/stdin:1:12-14: Error: Could not process rule: File exists".into());
    }
    let step = fake.sync();
    assert!(
        matches!(&step, Step::Failed(reason) if reason.contains("File exists")),
        "{step:?}"
    );
    assert!(fake.logged("the kernel refused the batch"));
    assert!(fake.logged("Could not process rule: File exists"));
    assert!(fake.logged("listing again and trying once more"));
    // Without a detail only the bare refusal is logged.
    let fake = Fake::new();
    fake.0.borrow_mut().submit_fails = true;
    assert!(matches!(fake.sync(), Step::Failed(_)));
    assert!(fake.logged("nft JSON batch failed"));
}

/// The collection's duration is logged every step, and a slow one (over 60%
/// of the age bound) warns; one past the bound admits nothing.
#[test]
fn the_collection_duration_is_logged_every_step_and_a_slow_one_warns() {
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = millis(700);
    fake.sync();
    assert!(fake.logged("docker-sync: collected Docker in 700 ms"));
    assert!(!fake.logged("WARNING"));
    fake.sync();
    let lines = fake
        .0
        .borrow()
        .logs
        .iter()
        .filter(|line| line.contains("collected Docker in"))
        .count();
    assert_eq!(lines, 2, "once per step");
    // 3.5 s: over 3 s (60% of 5 s): a warning, still admitted (within the bound).
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = millis(3_500);
    fake.sync();
    assert!(fake.logged("WARNING: the Docker collection took 3500 ms, over 3000 ms"));
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    // Exactly at the threshold: no warning.
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = SLOW_COLLECTION;
    fake.sync();
    assert!(!fake.logged("WARNING"));
    // Past the age bound: a warning and nothing admitted.
    let fake = Fake::new();
    fake.0.borrow_mut().docker_delay = millis(5_500);
    fake.sync();
    assert!(fake.logged("WARNING"));
    assert!(fake.elements().is_empty());
}

/// An element with more time left than the element timeout can only have been
/// written by someone else: docker-sync submits nothing (refused), and the
/// element is untouched. 30 s itself is fine, and so is no expiry listed.
#[test]
fn an_element_that_outlives_the_timeout_refuses_the_step() {
    for (address, left, refused) in [
        ("172.21.0.5", 3600u64, true),
        ("172.21.0.5", 31, true),
        ("172.21.0.5", 30, false),
        ("172.21.0.5", 5, false),
    ] {
        let fake = Fake::new();
        let (a, _) = fake.pair();
        // A foreign write into `_a`: a set element with `left` seconds.
        fake.0
            .borrow_mut()
            .elements
            .insert((a.clone(), address.parse().unwrap()), (secs(left), left));
        let submitted = fake.submitted();
        let step = fake.sync();
        if refused {
            assert!(
                matches!(&step, Step::Failed(reason)
                    if reason.contains("more than the 30 s element timeout")
                        && reason.contains(&a)),
                "{left}: {step:?}"
            );
            assert_eq!(fake.submitted(), submitted, "{left}: nothing submitted");
            assert_eq!(
                fake.0.borrow().elements[&(a.clone(), address.parse().unwrap())],
                (secs(left), left),
                "{left}: the foreign element is untouched"
            );
        } else {
            assert!(matches!(step, Step::Synced { .. }), "{left}: {step:?}");
        }
    }
    // The helper sees it in either set and ignores an unlisted expiry.
    let pair = |a: &[(&str, Option<u32>)], b: &[(&str, Option<u32>)]| {
        BTreeMap::from([(
            "docker_src_0123456789abcdef_v4".to_owned(),
            pair_state(a, b),
        )])
    };
    assert!(
        over_timeout_element(&pair(&[("10.0.0.1", Some(30))], &[("10.0.0.2", None)])).is_none()
    );
    let found = over_timeout_element(&pair(&[], &[("10.0.0.2", Some(31))])).unwrap();
    assert!(found.contains("10.0.0.2") && found.contains("_b") && found.contains("31 s"));
}

// ---- Exact network namespaces: the audit's chain, in docker-sync's listing. ----

/// The renewal of web's address stops (nothing deleted) when a sharer of
/// another identity sits in its namespace: by inode with no network-mode hint,
/// through a `container:` target that is no longer listed (docker-sync's
/// filtered listing omits a stopped middle container), through a target that
/// does not hold a namespace, and when a namespace could not be identified.
#[test]
fn a_sharer_in_web_s_namespace_stops_the_renewal_however_it_is_found() {
    use manyfw_core::docker::NetnsIdentity;
    let identified = |mut container: ContainerObservation, ino: u64| {
        container.netns = Some(NetnsIdentity { dev: 4, ino });
        container
    };
    let sidecar = |network_mode: NetworkMode| {
        let mut sidecar = container("docker:proxy", "c-proxy", "172.21.0.5");
        sidecar.addresses.clear();
        sidecar.network_mode = network_mode;
        sidecar
    };
    // 1. The same inode, a bridge network mode: no `container:` hint at all.
    assert_not_renewed("same inode, no hint", Fake::new(), move |state| {
        state.docker.containers[0] = identified(state.docker.containers[0].clone(), 4026532001);
        state.docker.containers.push(identified(
            sidecar(NetworkMode::Custom("web_net".into())),
            4026532001,
        ));
    });
    // 2. web <- M (container:web) <- S (container:M), M stopped: docker-sync's
    // filtered listing has web and S only. S's target does not resolve.
    assert_not_renewed("stopped middle of a chain", Fake::new(), move |state| {
        state.docker.containers[0] = identified(state.docker.containers[0].clone(), 4026532001);
        state.docker.containers.push(identified(
            sidecar(NetworkMode::Container("tools".into())),
            4026532001,
        ));
    });
    // 3. The target named by the sharer was renamed or removed: the same.
    assert_not_renewed("target renamed or removed", Fake::new(), move |state| {
        state
            .docker
            .containers
            .push(sidecar(NetworkMode::Container("old-name".into())));
    });
    // 4. A container whose namespace could not be identified.
    assert_not_renewed("unreadable namespace", Fake::new(), move |state| {
        let mut other = sidecar(NetworkMode::Custom("web_net".into()));
        other.netns_gap = Some("/proc/9/ns/net is unreadable (Permission denied)".into());
        state.docker.containers.push(other);
    });
    // The log says why.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    fake.0
        .borrow_mut()
        .docker
        .containers
        .push(sidecar(NetworkMode::Container("tools".into())));
    fake.sync();
    assert!(fake.logged("currently holds a network namespace"));
    // Control: a sharer in ANOTHER namespace, with a resolvable target that
    // holds one, is no conflict and web is renewed.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(20));
    {
        let mut state = fake.0.borrow_mut();
        state.docker.containers[0] = identified(state.docker.containers[0].clone(), 4026532001);
        state.docker.containers.push(identified(
            sidecar(NetworkMode::Custom("web_net".into())),
            4026532099,
        ));
    }
    fake.sync();
    assert_eq!(
        fake.b(),
        addresses(&["172.21.0.5"]),
        "renewed into the twin"
    );
}

// Re-correlation across a reboot (#68).

/// The record as `confirm` leaves it: confirmed in boot-1.
pub(crate) fn confirmed_record(plan: TransactionPlan) -> TransactionRecord {
    use manyfw_core::transaction::{MemoryStore, TransactionState, save_confirmed};
    let store = MemoryStore::default();
    let mut record = record(plan);
    record.state = TransactionState::Confirmation;
    record.confirmed_deadline = Some(manyfw_core::transaction::ConfirmationDeadline {
        wall_clock_deadline_seconds: 1,
        monotonic_deadline_seconds: 1,
        boot_id: "boot-1".into(),
    });
    store.save(&record).unwrap();
    record.state = TransactionState::Confirmed;
    save_confirmed(&store, &mut record).unwrap();
    record
}

/// The host after a reboot: boot-2, the confirmed table restored with empty
/// sets, the planned network unchanged, its bridge at ifindex 7.
fn rebooted() -> Fake {
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.records = vec![confirmed_record(plan())];
        state.boot = Ok("boot-2".into());
        state.links = links(7);
    }
    fake
}

fn assert_nothing_admitted(label: &str, fake: &Fake, reason: &str) {
    assert!(
        matches!(fake.sync(), Step::Synced { written: false }),
        "{label}"
    );
    assert!(fake.elements().is_empty(), "{label}");
    assert!(fake.logged(reason), "{label}: {:?}", fake.0.borrow().logs);
}

#[test]
fn after_a_reboot_the_unchanged_network_is_re_correlated_and_its_set_refilled() {
    let fake = rebooted();
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    assert_eq!(fake.a(), addresses(&["172.21.0.5"]));
    assert_only_timed_adds(&fake);
    let recorded = fake.0.borrow().correlation.clone().unwrap().unwrap();
    let record = fake.0.borrow().records[0].clone();
    assert_eq!(recorded.verify(&record), Ok(()));
    assert_eq!(recorded.boot_id, "boot-2");
    assert!(
        recorded.writer.starts_with("manyfw docker-sync "),
        "{}",
        recorded.writer
    );
    let [network] = recorded.networks.as_slice() else {
        panic!("{recorded:?}");
    };
    assert_eq!(
        (
            network.name.as_str(),
            network.planned_ifindex,
            network.ifindex
        ),
        ("web_net", 101, 7)
    );
    assert!(network.unix_time > 0);
    assert!(
        fake.logged("ifindex 101 -> 7"),
        "{:?}",
        fake.0.borrow().logs
    );
    // Again: the same elements, nothing recorded twice.
    assert!(matches!(fake.sync(), Step::Synced { written: false }));
    fake.advance(secs(20));
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    assert_eq!(fake.0.borrow().correlation_saves, 1);
    assert_eq!(fake.0.borrow().correlation, Ok(Some(recorded)));
}

#[test]
fn a_re_correlated_ifindex_is_authoritative_for_the_rest_of_that_boot() {
    let fake = rebooted();
    run(&fake, vec![Ok(VecDeque::new())]);
    // Past the lease of what was added above.
    fake.advance(secs(40));
    fake.0.borrow_mut().links = links(8);
    assert_nothing_admitted(
        "replaced again",
        &fake,
        "the network or its bridge was recreated",
    );
    // Nothing in this boot moves the record to the new link.
    assert_eq!(fake.0.borrow().correlation_saves, 1);
    // The next boot proves it anew.
    fake.advance(secs(20));
    fake.0.borrow_mut().boot = Ok("boot-3".into());
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    let recorded = fake.0.borrow().correlation.clone().unwrap().unwrap();
    assert_eq!(
        (recorded.boot_id.as_str(), recorded.networks[0].ifindex),
        ("boot-3", 8)
    );
}

#[test]
fn within_the_boot_of_the_apply_a_changed_ifindex_is_still_withheld() {
    let fake = rebooted();
    fake.0.borrow_mut().boot = Ok("boot-1".into());
    assert_nothing_admitted(
        "same boot",
        &fake,
        "the network or its bridge was recreated",
    );
    assert_eq!(fake.0.borrow().correlation_saves, 0);
}

/// An earlier build recorded no boot with the confirmation: a reboot cannot
/// be told from a replaced link, so it stays as it was.
#[test]
fn a_record_without_a_boot_identity_is_not_re_correlated() {
    let fake = rebooted();
    fake.0.borrow_mut().records = vec![record(plan())];
    assert_nothing_admitted("no boot", &fake, "the network or its bridge was recreated");
    assert_eq!(fake.0.borrow().correlation_saves, 0);
}

#[test]
fn after_a_reboot_doubt_admits_nothing_and_records_nothing() {
    type Change = Box<dyn FnOnce(&mut State)>;
    let cases: Vec<(&str, Change, &str)> = vec![
        (
            "bridge name reused by another network",
            Box::new(|state| {
                state.docker.networks.as_mut().unwrap().networks[0].id = Some("other-id".into())
            }),
            "other-id",
        ),
        (
            "same ID, other subnets",
            Box::new(|state| {
                state.docker.networks.as_mut().unwrap().networks[0].subnets =
                    vec!["172.21.0.0/24".parse().unwrap()]
            }),
            "does not hold gateway",
        ),
        (
            "not a bridge link",
            Box::new(|state| state.links.as_mut().unwrap().0[0].kind = Some("dummy".into())),
            "is not a bridge link",
        ),
        (
            "bridge without the gateway",
            Box::new(|state| state.links.as_mut().unwrap().1.clear()),
            "does not hold gateway",
        ),
        (
            "links unreadable",
            Box::new(|state| state.links = Err("netlink refused".into())),
            "netlink refused",
        ),
        (
            "Docker unavailable",
            Box::new(|state| state.docker.outcome = CollectionOutcome::Unavailable),
            "Unavailable",
        ),
        (
            "networks partly observed",
            Box::new(|state| {
                state.docker.networks.as_mut().unwrap().outcome = CollectionOutcome::Partial
            }),
            "Partial",
        ),
        (
            "boot unreadable",
            Box::new(|state| state.boot = Err("no /proc".into())),
            "no /proc",
        ),
        (
            "correlation record unreadable",
            Box::new(|state| state.correlation = Err("unsafe mode".into())),
            "unsafe mode",
        ),
        (
            "the recorded boot edited",
            Box::new(|state| {
                for entry in &mut state.records[0].progress {
                    *entry = entry.replace("boot-1", "boot-0");
                }
            }),
            "does not match its record",
        ),
        (
            "the record cannot be written",
            Box::new(|state| state.correlation_save_fails = true),
            "read-only file system",
        ),
    ];
    for (label, change, reason) in cases {
        let fake = rebooted();
        change(&mut fake.0.borrow_mut());
        assert_nothing_admitted(label, &fake, reason);
        assert_eq!(fake.0.borrow().correlation_saves, 0, "{label}");
    }
}

#[test]
fn a_tampered_correlation_record_is_refused_and_left_as_it_is() {
    let fake = rebooted();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(40));
    let mut tampered = fake.0.borrow().correlation.clone().unwrap().unwrap();
    tampered.networks[0].ifindex = 8;
    fake.0.borrow_mut().correlation = Ok(Some(tampered.clone()));
    fake.0.borrow_mut().links = links(8);
    assert_nothing_admitted("tampered", &fake, "does not match its transaction");
    assert_eq!(fake.0.borrow().correlation_saves, 1);
    assert_eq!(fake.0.borrow().correlation, Ok(Some(tampered)));
}

/// An Apply awaiting confirmation is what the live rules are: its planned
/// ifindex stands, whatever an older confirmed record would accept.
#[test]
fn an_unconfirmed_apply_of_the_live_table_is_not_re_correlated() {
    let fake = rebooted();
    let mut pending = record(plan());
    pending.plan.transaction_id = "mfw-pending".into();
    pending.state = manyfw_core::transaction::TransactionState::Confirmation;
    fake.0.borrow_mut().records.push(pending);
    assert_nothing_admitted("pending", &fake, "the network or its bridge was recreated");
    assert_eq!(fake.0.borrow().correlation_saves, 0);
}

/// Deleting the file does not let a running watcher accept another link.
#[test]
fn a_deleted_correlation_record_does_not_reopen_the_proof_for_a_running_watcher() {
    let fake = rebooted();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(40));
    fake.0.borrow_mut().correlation = Ok(None);
    fake.0.borrow_mut().links = links(8);
    assert_nothing_admitted("deleted", &fake, "the network or its bridge was recreated");
    assert_eq!(fake.a(), BTreeSet::new());
    // The accepted link is still admitted, and recorded again.
    fake.0.borrow_mut().links = links(7);
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
    let recorded = fake.0.borrow().correlation.clone().unwrap().unwrap();
    assert_eq!(recorded.networks[0].ifindex, 7);
}

/// The limit: a restarted watcher has nothing but the file.
#[test]
fn a_restarted_watcher_without_the_file_proves_the_current_link() {
    let fake = rebooted();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(40));
    fake.0.borrow_mut().correlation = Ok(None);
    fake.0.borrow_mut().held = Default::default();
    fake.0.borrow_mut().links = links(8);
    assert!(matches!(fake.sync(), Step::Synced { written: true }));
}

#[test]
fn an_empty_boot_id_admits_nothing() {
    let fake = rebooted();
    fake.0.borrow_mut().boot = Ok(String::new());
    assert_nothing_admitted("empty boot", &fake, "boot ID is empty");
}

/// The record docker-sync acts on is the one `latest_confirmed` selects, as
/// for the boot restore and `status`: with identical plans, an older record
/// never stands in for a newer one.
#[test]
fn only_the_latest_confirmed_record_is_re_correlated() {
    use manyfw_core::transaction::{MemoryStore, TransactionState, save_confirmed};
    // Two confirmations of one plan: the older in boot-1, the newer in this
    // boot, so the newer's planned ifindex stands.
    let newer = |older: &TransactionRecord| {
        let store = MemoryStore::default();
        store.save(older).unwrap();
        let mut newer = record(plan());
        newer.plan.transaction_id = "mfw-newer".into();
        newer.state = TransactionState::Confirmation;
        newer.confirmed_deadline = Some(manyfw_core::transaction::ConfirmationDeadline {
            wall_clock_deadline_seconds: 1,
            monotonic_deadline_seconds: 1,
            boot_id: "boot-2".into(),
        });
        store.save(&newer).unwrap();
        newer.state = TransactionState::Confirmed;
        save_confirmed(&store, &mut newer).unwrap();
        newer
    };
    for corrupt in [false, true] {
        let fake = rebooted();
        let older = fake.0.borrow().records[0].clone();
        let mut newer = newer(&older);
        if corrupt {
            for entry in &mut newer.progress {
                *entry = entry.replace("\"sequence\":2", "\"sequence\":9");
            }
            assert!(manyfw_core::transaction::confirmation_sequence(&newer).is_err());
        }
        fake.0.borrow_mut().records = vec![older, newer];
        assert_nothing_admitted(
            "latest",
            &fake,
            if corrupt {
                "confirmation order"
            } else {
                "the network or its bridge was recreated"
            },
        );
        assert_eq!(fake.0.borrow().correlation_saves, 0, "{corrupt}");
    }
}

#[test]
fn a_stored_entry_that_disagrees_with_the_plan_is_refused() {
    use crate::nft_apply::source_links::{BootEvidence, resolve};
    use manyfw_core::backend::Unproven;
    let record = confirmed_record(plan());
    let entry = CorrelatedNetwork {
        name: "web_net".into(),
        id: "web_net-id".into(),
        bridge: BRIDGE.into(),
        planned_ifindex: 101,
        ifindex: 7,
        unix_time: 1,
    };
    let judged = |entry: &CorrelatedNetwork| {
        let stored = LinkCorrelation::seal(&record, "boot-2", "w", vec![entry.clone()]).unwrap();
        let evidence = BootEvidence {
            boot: Ok("boot-2".into()),
            stored: Ok(Some(stored)),
            held: Vec::new(),
        };
        resolve(&record, &evidence, &(docker(Vec::new()), links(7)), 5).links
    };
    assert_eq!(
        judged(&entry),
        SourceLinks::Rebooted([("web_net".to_owned(), Ok(7))].into())
    );
    let edits: [fn(&mut CorrelatedNetwork); 3] = [
        |entry| entry.id = "other-id".into(),
        |entry| entry.bridge = "br-other".into(),
        |entry| entry.planned_ifindex = 100,
    ];
    for edit in edits {
        let mut wrong = entry.clone();
        edit(&mut wrong);
        let SourceLinks::Rebooted(links) = judged(&wrong) else {
            panic!("{wrong:?}");
        };
        assert!(
            matches!(&links["web_net"], Err(Unproven::Mismatch(reason)) if reason.contains("does not match the plan")),
            "{links:?}"
        );
    }
}

/// The plan, observation, and links (web's ifindex, db's bridge or none) of
/// a source on two networks.
fn two_networks() -> (
    TransactionPlan,
    manyfw_core::docker::DockerDiscoveryResult,
    impl Fn(u32, Option<u32>) -> LiveLinks,
) {
    use manyfw_core::backend::{PlanOperation, plan_docker_source_sets};
    let mut observed = docker(vec![container("docker:web", "c-web", "172.21.0.5")]);
    observed.containers[0]
        .addresses
        .push(manyfw_core::docker::ContainerAddress {
            network: "db_net".into(),
            address: "172.22.0.5".parse().unwrap(),
            provenance: FieldProvenance::DockerInspection,
        });
    observed
        .networks
        .as_mut()
        .unwrap()
        .networks
        .push(another_network("db_net", "br-db", "172.22.0.0/16"));
    let both = |web: u32, db: Option<u32>| -> LiveLinks {
        let (mut interfaces, mut addresses) = links(web).unwrap();
        if let Some(index) = db {
            let mut link = interfaces[0].clone();
            link.index = index;
            link.name = "br-db".into();
            interfaces.push(link);
            let mut address = addresses[0].clone();
            address.interface_index = Some(index);
            address.interface_name = Some("br-db".into());
            address.address = "172.22.0.1".parse().unwrap();
            addresses.push(address);
        }
        Ok((interfaces, addresses))
    };
    let (interfaces, addresses) = both(101, Some(102)).unwrap();
    let set = plan_docker_source_sets("web", &observed, &interfaces, &addresses)
        .unwrap()
        .remove(0);
    assert_eq!(set.networks.len(), 2, "{set:?}");
    let mut two = plan();
    for operation in &mut two.operations {
        if let Some(PlanOperation::EnsureRule {
            source_set: Some(planned),
            ..
        }) = &mut operation.planned_operation
        {
            **planned = set.clone();
        }
    }
    (two, observed, both)
}

/// A network that cannot be proven yet (its bridge not up) is proven and
/// recorded later in the same boot, next to the ones already recorded.
#[test]
fn a_second_network_is_proven_later_in_the_same_boot() {
    use crate::nft_apply::source_links::{BootEvidence, resolve};
    let (two, observed, both) = two_networks();
    let record = confirmed_record(two);
    let step = |stored: Option<LinkCorrelation>, live: LiveLinks| {
        let evidence = BootEvidence {
            boot: Ok("boot-2".into()),
            stored: Ok(stored),
            held: Vec::new(),
        };
        resolve(&record, &evidence, &(observed.clone(), live), 5)
    };
    let first = step(None, both(7, None));
    assert_eq!(first.unrecorded, ["web_net"]);
    let stored = LinkCorrelation::seal(&record, "boot-2", "w", first.correlated).unwrap();
    let second = step(Some(stored), both(7, Some(8)));
    assert_eq!(second.unrecorded, ["db_net"]);
    assert_eq!(
        second.links,
        SourceLinks::Rebooted([("db_net".to_owned(), Ok(8)), ("web_net".to_owned(), Ok(7))].into())
    );
    assert_eq!(second.correlated.len(), 2);
}

#[test]
fn a_file_that_contradicts_what_the_watcher_accepted_is_refused() {
    let fake = rebooted();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.advance(secs(40));
    let record = fake.0.borrow().records[0].clone();
    let mut networks = fake
        .0
        .borrow()
        .correlation
        .clone()
        .unwrap()
        .unwrap()
        .networks;
    networks[0].ifindex = 8;
    let other = LinkCorrelation::seal(&record, "boot-2", "w", networks).unwrap();
    fake.0.borrow_mut().correlation = Ok(Some(other));
    fake.0.borrow_mut().links = links(8);
    assert_nothing_admitted("contradicting", &fake, "accepted before");
    assert!(fake.logged("do not delete the re-correlation record"));
}

/// A stored entry that is refused stays in the file: nothing is saved while
/// one is, or the next step would prove that network anew and accept whatever
/// link is there. Another network proven in the same step is withheld.
#[test]
fn a_refused_entry_is_never_erased_by_proving_another_network() {
    use crate::nft_apply::source_links::{BootEvidence, resolve};
    use manyfw_core::backend::Unproven;
    let (two, observed, live) = two_networks();
    let record = confirmed_record(two);
    let refused = CorrelatedNetwork {
        name: "web_net".into(),
        id: "web_net-id".into(),
        bridge: BRIDGE.into(),
        planned_ifindex: 100,
        ifindex: 7,
        unix_time: 1,
    };
    let stored = LinkCorrelation::seal(&record, "boot-2", "w", vec![refused]).unwrap();
    let evidence = BootEvidence {
        boot: Ok("boot-2".into()),
        stored: Ok(Some(stored)),
        held: Vec::new(),
    };
    let resolution = resolve(&record, &evidence, &(observed, live(7, Some(8))), 5);
    // docker-sync saves only when something is unrecorded.
    assert!(
        resolution.unrecorded.is_empty(),
        "{:?}",
        resolution.unrecorded
    );
    assert!(
        resolution.correlated.is_empty(),
        "{:?}",
        resolution.correlated
    );
    let SourceLinks::Rebooted(links) = resolution.links else {
        panic!("not rebooted");
    };
    assert!(
        matches!(&links["web_net"], Err(Unproven::Mismatch(reason)) if reason.contains("does not match the plan")),
        "{links:?}"
    );
    assert!(
        matches!(&links["db_net"], Err(Unproven::EvidenceGap(reason)) if reason.contains("refused")),
        "{links:?}"
    );
}
