//! docker-sync (#65 stage 5, ADR-0007 4.6) against a fake host and a fake
//! Docker event stream: what it adds and deletes, when it flushes, that it
//! never writes anything but the owned sets' elements, and that it reads
//! and writes only under the transaction lock.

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
    let mut plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(golden).unwrap();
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

struct State {
    docker: manyfw_core::docker::DockerDiscoveryResult,
    links: LiveLinks,
    /// How many more lock attempts find the lock held.
    busy: usize,
    locked: bool,
    listing: Option<Value>,
    records: Vec<TransactionRecord>,
    submitted: Vec<String>,
    logs: Vec<String>,
    lock_attempts: usize,
    /// The ownership check of the live table fails (a verified listing is
    /// unavailable), while the raw listing still reads.
    ownership_fails: bool,
    /// The transaction records cannot be read.
    records_fail: bool,
    /// A stop signal arrived.
    stop: bool,
    /// Every submission fails (nft refuses the batch).
    submit_fails: bool,
    /// The lock cannot be taken at all (an unusable recovery store).
    lock_fails: bool,
    /// The monotonic clock the watcher reads, and the kernel's: elements
    /// added with a timeout expire when it passes their deadline.
    now: Duration,
    /// Each live element's expiry (set name and address), as the kernel keeps
    /// it for a set with `flags timeout`.
    expiry: BTreeMap<(String, String), Duration>,
}

impl State {
    /// Time passes: the kernel expires every element whose timeout ran out,
    /// whatever any process did.
    fn advance(&mut self, by: Duration) {
        self.now += by;
        let now = self.now;
        let gone = self
            .expiry
            .iter()
            .filter(|(_, deadline)| **deadline <= now)
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        for (set, address) in gone {
            self.expiry.remove(&(set.clone(), address.clone()));
            for object in self.listing.as_mut().unwrap()["nftables"]
                .as_array_mut()
                .unwrap()
            {
                let Some(fields) = object.get_mut("set") else {
                    continue;
                };
                if fields["name"] != set.as_str() {
                    continue;
                }
                let kept = fields["elem"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|element| {
                        element_address(element, AddressFamily::Ipv4)
                            .is_none_or(|value| value.to_string() != address)
                    })
                    .collect::<Vec<_>>();
                if kept.is_empty() {
                    fields.as_object_mut().unwrap().remove("elem");
                } else {
                    fields["elem"] = json!(kept);
                }
            }
        }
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
            listing: Some(listing(&plan)),
            records: vec![record(plan)],
            submitted: Vec::new(),
            logs: Vec::new(),
            lock_attempts: 0,
            ownership_fails: false,
            records_fail: false,
            stop: false,
            submit_fails: false,
            lock_fails: false,
            now: Duration::ZERO,
            expiry: BTreeMap::new(),
        })))
    }

    fn elements(&self) -> BTreeSet<IpAddr> {
        let state = self.0.borrow();
        let live = source_set_elements(state.listing.as_ref().unwrap()).unwrap();
        assert_eq!(live.len(), 1);
        live.into_values().next().unwrap()
    }

    /// Time passes (see [`State::advance`]).
    fn advance(&self, by: Duration) {
        self.0.borrow_mut().advance(by);
    }

    fn logged(&self, text: &str) -> bool {
        self.0.borrow().logs.iter().any(|line| line.contains(text))
    }
}

/// Every owned set's addresses of a listing, with no ownership check (the
/// fake nft's view of what a batch names).
fn lenient_elements(listing: &Value) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let mut sets = BTreeMap::new();
    for set in listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| object.get("set"))
        .filter(|set| set["table"] == "manyfw" && set["family"] == "inet")
    {
        let name = set["name"].as_str().unwrap().to_owned();
        let family = manyfw_core::backend::docker_source_set_family(&name);
        let Some(family) = family else { continue };
        sets.entry(name).or_insert_with(BTreeSet::new).extend(
            set["elem"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|element| element_address(element, family)),
        );
    }
    sets
}

pub(crate) fn addresses(values: &[&str]) -> BTreeSet<IpAddr> {
    values.iter().map(|value| value.parse().unwrap()).collect()
}

impl SyncHost for Fake {
    fn docker(&mut self) -> manyfw_core::docker::DockerDiscoveryResult {
        self.0.borrow().docker.clone()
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
        let state = self.0.borrow();
        assert!(state.locked, "the owned table is read only under the lock");
        if state.ownership_fails {
            return Err(TransactionError::OwnershipChanged);
        }
        Ok(state.listing.clone())
    }
    fn raw_listing(&mut self) -> TxResult<Option<Value>> {
        let state = self.0.borrow();
        assert!(state.locked, "the owned table is read only under the lock");
        Ok(state.listing.clone())
    }
    fn stop_requested(&mut self) -> bool {
        self.0.borrow().stop
    }
    fn monotonic(&mut self) -> Duration {
        self.0.borrow().now
    }
    fn records(&mut self) -> TxResult<Vec<TransactionRecord>> {
        if self.0.borrow().records_fail {
            return Err(TransactionError::Store("records unreadable".into()));
        }
        Ok(self.0.borrow().records.clone())
    }
    fn submit(&mut self, document: &str) -> TxResult<()> {
        let mut state = self.0.borrow_mut();
        assert!(state.locked, "a batch is submitted only under the lock");
        if state.submit_fails {
            return Err(backend_error("nft refused the batch"));
        }
        let live = lenient_elements(state.listing.as_ref().unwrap());
        // What nft would accept: the guard has already run in
        // `sync_document`; check it again on what reaches nft.
        validate_sync_document(document, &live).unwrap();
        let commands: Value = serde_json::from_str(document).unwrap();
        let mut deferred: Vec<((String, String), Option<Duration>)> = Vec::new();
        let mut listing = state.listing.take().unwrap();
        for command in commands["nftables"].as_array().unwrap() {
            let (verb, target) = command.as_object().unwrap().iter().next().unwrap();
            let target = &target["element"];
            for object in listing["nftables"].as_array_mut().unwrap() {
                let Some(set) = object.get_mut("set") else {
                    continue;
                };
                if set["name"] != target["name"]
                    || set["family"] != target["family"]
                    || set["table"] != target["table"]
                {
                    continue;
                }
                // Elements are kept as nft lists a set with `flags timeout`:
                // `{"elem":{"val":...,"timeout":...,"expires":...}}`; any
                // other element (a prefix) is carried along untouched.
                let mut current = set["elem"].as_array().cloned().unwrap_or_default();
                let now = state.now;
                for element in target["elem"].as_array().unwrap() {
                    let address = element_address(element, AddressFamily::Ipv4)
                        .or_else(|| element_address(element, AddressFamily::Ipv6))
                        .map(|address| address.to_string());
                    let position = current.iter().position(|value| {
                        address.is_some()
                            && element_address(value, AddressFamily::Ipv4)
                                .or_else(|| element_address(value, AddressFamily::Ipv6))
                                .map(|value| value.to_string())
                                == address
                    });
                    // nft refuses to delete an absent element or (in a
                    // batch) to add a present one twice: the batch fails.
                    let changed = if verb == "delete" {
                        assert!(element.is_string(), "a delete names a plain address");
                        position.map(|index| current.remove(index)).is_some()
                    } else if position.is_none() {
                        let timeout = element["elem"]["timeout"].as_u64().unwrap();
                        current.push(json!({"elem":{
                            "val":element["elem"]["val"],
                            "timeout":timeout,
                            "expires":timeout
                        }}));
                        true
                    } else {
                        false
                    };
                    assert!(changed, "{verb} of {target} does not match the live set");
                    if let Some(address) = address {
                        let key = (target["name"].as_str().unwrap().to_owned(), address);
                        if verb == "delete" {
                            deferred.push((key, None));
                        } else {
                            let timeout = element["elem"]["timeout"].as_u64().unwrap();
                            deferred.push((key, Some(now + Duration::from_secs(timeout))));
                        }
                    }
                }
                current.sort_by_key(ToString::to_string);
                if current.is_empty() {
                    set.as_object_mut().unwrap().remove("elem");
                } else {
                    set["elem"] = json!(current);
                }
            }
        }
        state.listing = Some(listing);
        for (key, deadline) in deferred {
            match deadline {
                Some(deadline) => {
                    state.expiry.insert(key, deadline);
                }
                None => {
                    state.expiry.remove(&key);
                }
            }
        }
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

#[test]
fn it_adds_the_identity_s_addresses_on_start_and_deletes_them_when_containers_die() {
    let fake = Fake::new();
    assert!(fake.elements().is_empty(), "Apply declares the set empty");
    run(
        &fake,
        vec![Ok(VecDeque::from([
            // The container dies (die/destroy): its address is deleted.
            step(
                |state| {
                    state
                        .docker
                        .containers
                        .retain(|container| container.instance.id != "c-web");
                },
                Event::Activity,
            ),
        ]))],
    );
    let state = fake.0.borrow();
    // On start: only docker:web's address, never docker:other's.
    assert_eq!(state.submitted.len(), 2);
    assert!(state.submitted[0].contains("172.21.0.5"));
    assert!(!state.submitted[0].contains("172.21.0.6"));
    drop(state);
    assert!(fake.elements().is_empty());
    assert!(fake.logged("empty (nobody admitted)"));
}

#[test]
fn a_recreated_or_readdressed_container_s_new_address_replaces_the_old() {
    let fake = Fake::new();
    run(
        &fake,
        vec![Ok(VecDeque::from([step(
            |state| {
                state.docker.containers[0] = container("docker:web", "c-web-2", "172.21.0.9");
            },
            Event::Activity,
        )]))],
    );
    assert_eq!(fake.elements(), addresses(&["172.21.0.9"]));
    // Nothing is written when nothing changed (an idle resync).
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::from([step(|_| {}, Event::Idle)]))]);
    assert_eq!(fake.0.borrow().submitted.len(), 1);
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

#[test]
fn a_bridge_that_disappears_a_recreated_network_or_a_broken_stream_flushes() {
    for (label, change) in [
        (
            "bridge gone",
            Box::new(|state: &mut State| state.links = Ok((Vec::new(), Vec::new())))
                as Box<dyn Fn(&mut State)>,
        ),
        (
            "network recreated",
            Box::new(|state: &mut State| state.links = links(102)),
        ),
        (
            "network removed",
            Box::new(|state: &mut State| {
                state.docker.networks.as_mut().unwrap().networks.clear();
            }),
        ),
        (
            "Docker unavailable",
            Box::new(|state: &mut State| state.docker.outcome = CollectionOutcome::Unavailable),
        ),
    ] {
        let fake = Fake::new();
        run(
            &fake,
            vec![Ok(VecDeque::from([step(
                move |state| change(state),
                Event::Idle,
            )]))],
        );
        assert!(fake.elements().is_empty(), "{label}");
        assert!(fake.logged("flushing docker_src_"), "{label}");
    }
    // The stream breaks: flushed before reconnecting; an unreachable Docker
    // on reconnection keeps it flushed; a later healthy stream refills it.
    let fake = Fake::new();
    let observed = Rc::new(RefCell::new(Vec::new()));
    let seen = observed.clone();
    run(
        &fake,
        vec![
            Ok(VecDeque::from([step(|_| {}, Event::Broken("EOF".into()))])),
            Err("connection refused".into()),
            Ok(VecDeque::from([step(
                move |state| {
                    // At the second stream's first wait, after its full sync.
                    seen.borrow_mut().push(state.logs.clone());
                },
                Event::Stop,
            )])),
        ],
    );
    assert!(fake.logged("flushing docker_src_"));
    assert!(fake.logged("the Docker event stream broke: EOF"));
    assert!(fake.logged("Docker is unreachable: connection refused"));
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    let submitted = fake.0.borrow().submitted.clone();
    // fill, empty (break), refill: an unreachable Docker on an already
    // empty set writes nothing.
    assert_eq!(submitted.len(), 3, "{submitted:?}");
    assert!(!submitted[1].contains("\"add\""));
    assert!(submitted.iter().all(|batch| !batch.contains("flush")));
    assert_eq!(observed.borrow().len(), 1);
}

#[test]
fn without_a_plan_of_this_build_for_the_live_table_every_set_is_flushed() {
    let fake = Fake::new();
    // First admit, then the only record is of another recovery semantics.
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    {
        let mut state = fake.0.borrow_mut();
        let record = &mut state.records[0];
        record.plan.preconditions.retain(|entry| {
            !entry.starts_with(super::super::RECOVERY_SEMANTICS_PRECONDITION_PREFIX)
        });
    }
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty());
    assert!(
        fake.logged(
            "no transaction of this build's recovery semantics planned the live ManyFW table"
        )
    );
    // No owned table: nothing to read or write.
    let fake = Fake::new();
    fake.0.borrow_mut().listing = None;
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.0.borrow().submitted.is_empty());
}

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
    // Two busy attempts (nothing read: the fake asserts the lock is held
    // for every read and write), each followed by a short wait, then the
    // sync.
    assert_eq!(timeouts[..2], [BUSY_RETRY, BUSY_RETRY]);
    assert_eq!(timeouts[2], RESYNC_INTERVAL);
    assert_eq!(fake.0.borrow().lock_attempts, 3);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(!fake.0.borrow().locked);
}

/// `{"elem":{"val":address,"timeout":30}}`: how every add names an element.
fn timed(address: &str) -> Value {
    json!({"elem":{"val":address,"timeout":30}})
}

#[test]
fn the_batch_guard_admits_only_element_writes_to_live_owned_sets() {
    let set = "docker_src_0123456789abcdef_v4";
    let live = BTreeMap::from([(set.to_owned(), addresses(&["172.21.0.5"]))]);
    let valid = json!({"nftables":[
        {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}},
        {"add":{"element":{"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.9")]}}}
    ]});
    validate_sync_document(&valid.to_string(), &live).unwrap();
    let element = |fields: Value| json!({"nftables":[{"add":{"element":fields}}]});
    let on_set =
        |elem: Value| element(json!({"family":"inet","table":"manyfw","name":set,"elem":elem}));
    for (label, document) in [
        (
            "another table",
            element(
                json!({"family":"inet","table":"filter","name":set,"elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "another family",
            element(
                json!({"family":"ip","table":"manyfw","name":set,"elem":[timed("172.21.0.5")]}),
            ),
        ),
        (
            "a set the table does not declare",
            element(
                json!({"family":"inet","table":"manyfw","name":"docker_src_fedcba9876543210_v4","elem":[timed("172.21.0.5")]}),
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
        // An add names its timeout, exactly the fixed one: a plain address
        // would depend on the set's default, any other value is not
        // docker-sync's.
        ("an add of a plain address", on_set(json!(["172.21.0.5"]))),
        (
            "an add with another timeout",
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
                json!({"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.5")],"timeout":5}),
            ),
        ),
        (
            "no element",
            element(json!({"family":"inet","table":"manyfw","name":set,"elem":[]})),
        ),
        (
            "a set flush",
            json!({"nftables":[{"flush":{"set":{"family":"inet","table":"manyfw","name":set}}}]}),
        ),
        (
            "a rule",
            json!({"nftables":[{"add":{"rule":{"family":"inet","table":"manyfw","chain":"input","expr":[{"accept":null}]}}}]}),
        ),
        (
            "a set declaration",
            json!({"nftables":[{"add":{"set":{"family":"inet","table":"manyfw","name":set,"type":"ipv4_addr"}}}]}),
        ),
        (
            "deleting the set",
            json!({"nftables":[{"delete":{"set":{"family":"inet","table":"manyfw","name":set}}}]}),
        ),
        (
            "flushing the table",
            json!({"nftables":[{"flush":{"table":{"family":"inet","name":"manyfw"}}}]}),
        ),
        (
            "replacing an element",
            json!({"nftables":[{"replace":{"element":{"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.5")]}}}]}),
        ),
        (
            "a delete naming a timed object",
            json!({"nftables":[{"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.5")]}}}]}),
        ),
        ("nothing", json!({"nftables":[]})),
    ] {
        assert!(
            validate_sync_document(&document.to_string(), &live).is_err(),
            "{label}"
        );
    }
    // What sync_document builds: the elements to lose, then those to gain,
    // each gained one with the fixed timeout.
    let desired = BTreeMap::from([(set.to_owned(), addresses(&["172.21.0.7", "172.21.0.9"]))]);
    let document: Value =
        serde_json::from_str(&sync_document(&live, &desired, false).unwrap().unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"nftables":[
            {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}},
            {"add":{"element":{"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.7"),timed("172.21.0.9")]}}}
        ]})
    );
    let emptied: Value = serde_json::from_str(
        &sync_document(&live, &BTreeMap::new(), false)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        emptied,
        json!({"nftables":[
            {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}}
        ]})
    );
    assert_eq!(sync_document(&desired, &desired, false).unwrap(), None);
    // A refresh deletes and adds every element again in one batch (the same
    // elements stay, their timeouts restart); with nothing desired it only
    // deletes.
    let same = BTreeMap::from([(set.to_owned(), addresses(&["172.21.0.5"]))]);
    let refreshed: Value =
        serde_json::from_str(&sync_document(&live, &same, true).unwrap().unwrap()).unwrap();
    assert_eq!(
        refreshed,
        json!({"nftables":[
            {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}},
            {"add":{"element":{"family":"inet","table":"manyfw","name":set,"elem":[timed("172.21.0.5")]}}}
        ]})
    );
    assert_eq!(
        sync_document(
            &BTreeMap::from([(set.to_owned(), addresses(&[]))]),
            &same,
            true
        )
        .unwrap()
        .map(|document| document.contains("\"delete\"")),
        Some(false)
    );
}

// ---- Audit H1: stale elements admit, so every way the service can end or
// fail empties the sets (availability, never exposure). ----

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

/// A stop signal (SIGTERM, SIGINT) deletes the elements before the watcher
/// returns, and nothing is synced after it.
#[test]
fn a_stop_request_empties_the_sets_before_the_watcher_exits() {
    let fake = Fake::new();
    run(
        &fake,
        vec![Ok(VecDeque::from([
            // Healthy first (filled by the start sync), then the signal
            // arrives while the stream waits.
            step(|state| state.stop = true, Event::Idle),
            // Never reached: the watcher is gone.
            step(|state| state.docker.containers.clear(), Event::Activity),
        ]))],
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("stop requested, emptying the docker: source sets before exiting"));
    assert!(fake.logged("emptied the docker: source sets (stop requested)"));
    // Filled once, emptied once; the idle event after the signal never
    // synced again.
    assert_eq!(fake.0.borrow().submitted.len(), 2);
    assert!(
        submitted_commands(&fake)
            .iter()
            .all(|(verb, kind, _)| matches!(verb.as_str(), "add" | "delete") && kind == "element")
    );
    // A signal before the first subscription: nothing subscribes, the sets
    // are emptied.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    fake.0.borrow_mut().stop = true;
    let mut host = fake.clone();
    watch(
        &mut host,
        || panic!("a stopped watcher never subscribes"),
        |_| {},
    );
    assert!(fake.elements().is_empty());
}

/// A stop that cannot empty the sets (the lock never frees) says so
/// loudly after a bounded wait; the init stop hooks run `--flush` after.
#[test]
fn a_stop_that_cannot_take_the_lock_logs_a_critical_and_stays_bounded() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    {
        let mut state = fake.0.borrow_mut();
        state.stop = true;
        state.busy = usize::MAX;
        state.lock_attempts = 0;
    }
    let mut host = fake.clone();
    watch(&mut host, || panic!("no subscription"), |_| {});
    assert_eq!(fake.0.borrow().lock_attempts, FLUSH_LOCK_ATTEMPTS);
    assert!(fake.logged("CRITICAL: could not empty the docker: source sets (stop requested)"));
    // Nothing was written without the lock.
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
}

/// `--flush`: element deletes of plain addresses of the owned sets only,
/// under the lock, whatever the ownership check says.
#[test]
fn the_flush_command_deletes_only_plain_elements_of_the_owned_sets() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    let owned = {
        let state = fake.0.borrow();
        lenient_elements(state.listing.as_ref().unwrap())
            .into_keys()
            .next()
            .unwrap()
    };
    {
        let mut state = fake.0.borrow_mut();
        // Ownership verification fails, the records are unreadable, and the
        // table also holds objects that are not ours: a set of another
        // name, and a same-named set in another table.
        state.ownership_fails = true;
        state.records_fail = true;
        let objects = state.listing.as_mut().unwrap()["nftables"]
            .as_array_mut()
            .unwrap();
        for object in objects.iter_mut() {
            if object["set"]["name"] == owned.as_str() {
                // A prefix is not a plain address: it is left in place.
                object["set"]["elem"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"prefix":{"addr":"172.21.1.0","len":24}}));
            }
        }
        objects.push(
            json!({"set":{"family":"inet","table":"manyfw","name":"allowed",
            "type":"ipv4_addr","elem":["192.0.2.1"]}}),
        );
    }
    let before = fake.0.borrow().submitted.len();
    let mut host = fake.clone();
    flush_sets(&mut host, "test", &mut |_| {}).unwrap();
    let state = fake.0.borrow();
    // One batch: delete element of the plain address of the owned set.
    assert_eq!(state.submitted.len(), before + 1);
    let document: Value = serde_json::from_str(state.submitted.last().unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"nftables":[{"delete":{"element":{
            "family":"inet","table":"manyfw","name":owned,"elem":["172.21.0.5"]}}}]})
    );
    assert!(!state.submitted.last().unwrap().contains("flush"));
    assert!(state.logs.iter().any(|line| {
        line.contains("holds an element that is not a plain address of its family; left in place")
    }));
    // Everything else is as it was.
    let set_elements = |table: &str, family: &str, name: &str| {
        state.listing.as_ref().unwrap()["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|object| {
                object["set"]["table"] == table
                    && object["set"]["family"] == family
                    && object["set"]["name"] == name
            })
            .map(|object| object["set"]["elem"].clone())
    };
    assert_eq!(
        set_elements("manyfw", "inet", "allowed"),
        Some(json!(["192.0.2.1"]))
    );
    assert_eq!(
        set_elements("manyfw", "inet", &owned),
        Some(json!([{"prefix":{"addr":"172.21.1.0","len":24}}]))
    );
    drop(state);
    // Again: no plain element is left, nothing is submitted.
    let before = fake.0.borrow().submitted.len();
    flush_sets(&mut host, "test", &mut |_| {}).unwrap();
    assert_eq!(fake.0.borrow().submitted.len(), before);
    assert!(fake.logged("hold no element (test)"));
    assert!(!fake.0.borrow().locked);
}

/// Ownership comes before any deletion (audit): a listing that is not
/// provably ManyFW's, however it is named, is refused with nothing submitted
/// and no retry, and the elements stay.
#[test]
fn the_flush_refuses_whatever_is_not_provably_owned_and_submits_nothing() {
    fn owned_rule(fake: &Fake) -> usize {
        let state = fake.0.borrow();
        let listing = state.listing.as_ref().unwrap();
        let reference = format!("@{}", lenient_elements(listing).into_keys().next().unwrap());
        listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .position(|object| mentions_set(&object["rule"]["expr"], &reference))
            .unwrap()
    }
    type Edit = Box<dyn Fn(&Fake, &mut Vec<Value>)>;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "an unmarked table of the same name (a replacement)",
            Box::new(|_, objects| {
                let table = objects
                    .iter_mut()
                    .find_map(|object| object.get_mut("table"))
                    .unwrap();
                table.as_object_mut().unwrap().remove("comment");
            }),
        ),
        (
            "a table marked by someone else",
            Box::new(|_, objects| {
                let table = objects
                    .iter_mut()
                    .find_map(|object| object.get_mut("table"))
                    .unwrap();
                table["comment"] = json!("other-tool");
            }),
        ),
        (
            "the set used by a drop",
            Box::new(|fake, objects| {
                let rule = owned_rule(fake);
                let last = objects[rule]["rule"]["expr"].as_array().unwrap().len() - 1;
                objects[rule]["rule"]["expr"][last] = json!({"drop":null});
            }),
        ),
        (
            "the set used by a rule without ManyFW's comment",
            Box::new(|fake, objects| {
                let rule = owned_rule(fake);
                objects[rule]["rule"]["comment"] = json!("someone-else");
            }),
        ),
        (
            "the set used by a rule of a chain that is not input or forward",
            Box::new(|fake, objects| {
                let rule = owned_rule(fake);
                objects[rule]["rule"]["chain"] = json!("output");
            }),
        ),
        (
            "a set without the timeout flag",
            Box::new(|_, objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set.as_object_mut().unwrap().remove("flags");
                    }
                }
            }),
        ),
        (
            "a set with another timeout",
            Box::new(|_, objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["timeout"] = json!(86400);
                    }
                }
            }),
        ),
        (
            "a set of the wrong type",
            Box::new(|_, objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["type"] = json!("ipv6_addr");
                    }
                }
            }),
        ),
        (
            "a set no rule references",
            Box::new(|_, objects| {
                objects.retain(|object| object.get("rule").is_none());
            }),
        ),
        (
            "a same-named set of another table",
            Box::new(|_, objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["table"] = json!("filter");
                    }
                }
            }),
        ),
        (
            "a set carrying a size or other field",
            Box::new(|_, objects| {
                for object in objects.iter_mut() {
                    if let Some(set) = object.get_mut("set") {
                        set["size"] = json!(65535);
                    }
                }
            }),
        ),
    ];
    for (label, edit) in cases {
        let fake = Fake::new();
        run(&fake, vec![Ok(VecDeque::new())]);
        assert_eq!(fake.elements(), addresses(&["172.21.0.5"]), "{label}");
        {
            let mut listing = fake.0.borrow().listing.clone().unwrap();
            edit(&fake, listing["nftables"].as_array_mut().unwrap());
            let mut state = fake.0.borrow_mut();
            state.listing = Some(listing);
            state.lock_attempts = 0;
        }
        let submitted = fake.0.borrow().submitted.len();
        let mut host = fake.clone();
        let error = flush_sets(&mut host, "test", &mut |_| {}).unwrap_err();
        assert_eq!(
            fake.0.borrow().submitted.len(),
            submitted,
            "{label}: {error}"
        );
        assert_eq!(fake.0.borrow().lock_attempts, 1, "{label}: never retried");
        assert!(!fake.0.borrow().locked, "{label}");
        assert!(
            error.contains("could not empty the docker: source sets"),
            "{label}: {error}"
        );
        assert!(!fake.logged("emptied the docker"), "{label}");
        // The emergency flush after failed steps refuses the same way.
        let before = fake.0.borrow().submitted.len();
        assert!(
            matches!(emergency_flush_once(&mut fake.clone()), Flushed::Refused(_)),
            "{label}"
        );
        assert_eq!(fake.0.borrow().submitted.len(), before, "{label}");
    }
    // A listing with no owned-named set has nothing to empty, whatever else
    // it holds: not an error, nothing submitted.
    let fake = Fake::new();
    {
        let mut state = fake.0.borrow_mut();
        state.listing = Some(json!({"nftables":[
            {"table":{"family":"inet","name":"manyfw"}},
            {"set":{"family":"inet","table":"manyfw","name":"allowed","type":"ipv4_addr"}}
        ]}));
    }
    flush_sets(&mut fake.clone(), "test", &mut |_| {}).unwrap();
    assert!(fake.0.borrow().submitted.is_empty());
}

#[test]
fn the_flush_command_retries_a_held_lock_a_bounded_number_of_times() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    // A transaction holds the lock briefly: retried, then emptied.
    {
        let mut state = fake.0.borrow_mut();
        state.busy = 3;
        state.lock_attempts = 0;
    }
    let sleeps = Rc::new(RefCell::new(Vec::new()));
    let recorded = sleeps.clone();
    let mut host = fake.clone();
    flush_sets(&mut host, "test", &mut |duration| {
        recorded.borrow_mut().push(duration);
    })
    .unwrap();
    assert!(fake.elements().is_empty());
    assert_eq!(fake.0.borrow().lock_attempts, 4);
    assert_eq!(sleeps.borrow().as_slice(), [BUSY_RETRY; 3]);
    // It never holds on forever: the lock stays held, an error.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    {
        let mut state = fake.0.borrow_mut();
        state.busy = usize::MAX;
        state.lock_attempts = 0;
    }
    let mut host = fake.clone();
    let error = flush_sets(&mut host, "test", &mut |_| {}).unwrap_err();
    assert!(
        error.contains("could not empty the docker: source sets (test)"),
        "{error}"
    );
    assert_eq!(fake.0.borrow().lock_attempts, FLUSH_LOCK_ATTEMPTS);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // nft refusing the batch is an error too (not silently a success), tried
    // a few times, not for as long as a held lock is waited for.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    {
        let mut state = fake.0.borrow_mut();
        state.submit_fails = true;
        state.lock_attempts = 0;
    }
    let mut host = fake.clone();
    assert!(flush_sets(&mut host, "test", &mut |_| {}).is_err());
    assert_eq!(fake.0.borrow().lock_attempts, FAILED_STEPS_BEFORE_EMERGENCY);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // A lock that cannot be taken at all (an unusable recovery store) fails
    // at once: waiting changes nothing, and nothing is written without it.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    {
        let mut state = fake.0.borrow_mut();
        state.lock_fails = true;
        state.lock_attempts = 0;
    }
    let slept = Rc::new(RefCell::new(0));
    let counted = slept.clone();
    let mut host = fake.clone();
    let error = flush_sets(&mut host, "test", &mut |_| *counted.borrow_mut() += 1).unwrap_err();
    assert!(
        error.contains("cannot take the transaction lock"),
        "{error}"
    );
    assert_eq!(fake.0.borrow().lock_attempts, 1);
    assert_eq!(*slept.borrow(), 0);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // No owned table: nothing to empty, and nothing submitted.
    let fake = Fake::new();
    fake.0.borrow_mut().listing = None;
    let mut host = fake.clone();
    flush_sets(&mut host, "test", &mut |_| {}).unwrap();
    assert!(fake.0.borrow().submitted.is_empty());
}

/// A failed gate (root, the marked guest, trusted recovery storage) is final:
/// the writer never runs, so no lock is taken or created and nothing is
/// submitted, for `--watch` and `--flush` alike (the element timeout, not a
/// writer that failed its own gates, bounds what stays admitted).
#[test]
fn a_failed_gate_runs_no_writer_takes_no_lock_and_submits_nothing() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    {
        let mut state = fake.0.borrow_mut();
        state.lock_attempts = 0;
    }
    let submitted = fake.0.borrow().submitted.len();
    let logs = fake.0.borrow().logs.len();
    for refusal in [
        "not a marked ManyFW disposable guest",
        "target is not a verified KVM guest",
        "unsafe recovery-state directory",
    ] {
        let ran = std::cell::Cell::new(false);
        let result = gated(
            || Err(backend_error(refusal)),
            || {
                ran.set(true);
                flush_sets(&mut fake.clone(), "test", &mut |_| {})
            },
        );
        assert!(result.unwrap_err().to_string().contains(refusal));
        assert!(!ran.get(), "{refusal}: the writer ran");
    }
    assert_eq!(fake.0.borrow().lock_attempts, 0);
    assert_eq!(fake.0.borrow().submitted.len(), submitted);
    assert_eq!(fake.0.borrow().logs.len(), logs);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // Passing gates let the writer run.
    let result = gated(
        || Ok(()),
        || flush_sets(&mut fake.clone(), "test", &mut |_| {}),
    );
    assert_eq!(result.unwrap(), Ok(()));
    assert!(fake.elements().is_empty());
}

/// `--flush` finds the recovery store trusted before it may take a lock,
/// reading only: nothing is created, no mode is changed, no lock file
/// appears, whatever is wrong.
#[test]
fn the_flush_gate_checks_the_recovery_store_without_creating_or_changing_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = std::env::temp_dir().join(format!("manyfw-flush-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    // SAFETY: geteuid reads the calling process' effective UID.
    let uid = unsafe { libc::geteuid() };
    let tree = |root: &std::path::Path| {
        let mut found = Vec::new();
        fn walk(path: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
                found.push(entry.path().to_string_lossy().into_owned());
                if entry.path().is_dir() {
                    walk(&entry.path(), found);
                }
            }
        }
        walk(root, &mut found);
        found.sort();
        found
    };
    // Missing: refused, and nothing is created.
    let root = base.join("var-lib-manyfw");
    assert!(NftBackend::verify_recovery_storage_at(&root, uid).is_err());
    assert!(!root.exists());
    // The root exists with a loose mode: refused, mode untouched, no
    // `transactions` directory made, no lock file.
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(NftBackend::verify_recovery_storage_at(&root, uid).is_err());
    assert_eq!(std::fs::metadata(&root).unwrap().mode() & 0o7777, 0o755);
    assert!(tree(&root).is_empty());
    // A trusted root without `transactions`: refused, nothing created.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(NftBackend::verify_recovery_storage_at(&root, uid).is_err());
    assert!(tree(&root).is_empty());
    // `transactions` with a loose mode: refused, mode untouched.
    let transactions = root.join("transactions");
    std::fs::create_dir(&transactions).unwrap();
    std::fs::set_permissions(&transactions, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(NftBackend::verify_recovery_storage_at(&root, uid).is_err());
    assert_eq!(
        std::fs::metadata(&transactions).unwrap().mode() & 0o7777,
        0o770
    );
    assert_eq!(tree(&root).len(), 1);
    // Another owner: refused.
    std::fs::set_permissions(&transactions, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(NftBackend::verify_recovery_storage_at(&root, uid.wrapping_add(1)).is_err());
    // A symlink in place of a directory: refused.
    let link = base.join("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    assert!(NftBackend::verify_recovery_storage_at(&link, uid).is_err());
    // Trusted: accepted, and still nothing created.
    NftBackend::verify_recovery_storage_at(&root, uid).unwrap();
    assert_eq!(tree(&root).len(), 1);
    let _ = std::fs::remove_dir_all(&base);
}

/// A step whose inputs cannot be read decides an empty state: unreadable
/// records empty the sets instead of failing the step with them filled.
#[test]
fn unreadable_records_empty_the_sets_rather_than_leave_them() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    fake.0.borrow_mut().records_fail = true;
    run(&fake, vec![Ok(VecDeque::new())]);
    assert!(fake.elements().is_empty());
    assert!(fake.logged("cannot read the transaction records"));
}

/// After three consecutive failed steps every readable plain element of the
/// owned sets is deleted even though the ownership check fails; fewer leave
/// them (a transient failure is retried first), and a healthy step resets
/// the count.
#[test]
fn three_consecutive_failed_steps_empty_the_sets_without_the_ownership_check() {
    // Two failed steps (the start sync and one retry): still filled.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    fake.0.borrow_mut().ownership_fails = true;
    run(&fake, vec![Ok(VecDeque::from([step(|_| {}, Event::Idle)]))]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(!fake.logged("CRITICAL"));
    // The third in a row: emptied through the emergency flush.
    run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
        ]))],
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("CRITICAL: 3 consecutive docker-sync steps failed"));
    assert!(fake.logged("emptied the docker: source sets without the ownership check"));
    assert!(
        submitted_commands(&fake)
            .iter()
            .skip(1)
            .all(|(verb, kind, _)| verb == "delete" && kind == "element")
    );
    // A healthy step in between resets the count.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|state| state.ownership_fails = true, Event::Idle),
            step(|state| state.ownership_fails = false, Event::Idle),
            step(|state| state.ownership_fails = true, Event::Idle),
            step(|_| {}, Event::Idle),
        ]))],
    );
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(!fake.logged("CRITICAL"));
    // A lock held by a transaction is not a failure: nothing is emptied.
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    {
        let mut state = fake.0.borrow_mut();
        state.ownership_fails = true;
        state.busy = 6;
    }
    run(
        &fake,
        vec![Ok(VecDeque::from([
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
            step(|_| {}, Event::Idle),
        ]))],
    );
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert!(!fake.logged("CRITICAL"));
}

/// Docker unreachable while the ownership check fails: the flush the
/// reconnect loop runs falls back to the emergency flush.
#[test]
fn an_unreachable_docker_with_a_failing_ownership_check_still_empties_the_sets() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    fake.0.borrow_mut().ownership_fails = true;
    run(&fake, vec![Err("connection refused".into())]);
    assert!(fake.elements().is_empty());
    assert!(
        fake.logged("Docker is unreachable: connection refused")
            || fake.logged("docker-sync step failed")
    );
    assert!(fake.logged("emptied the docker: source sets without the ownership check"));
}

// ---- Kernel-enforced element lifetime (audit): every element carries the
// fixed timeout, the watcher refreshes them well inside it, and whatever
// keeps the watcher (or its cleanup) from running, the kernel expires them.

const ELEMENT_TIMEOUT: Duration =
    Duration::from_secs(manyfw_core::backend::DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS as u64);

/// Every `add element` that reached nft carried exactly the fixed timeout.
fn assert_every_add_is_timed(fake: &Fake) {
    let mut adds = 0;
    for batch in &fake.0.borrow().submitted {
        let document: Value = serde_json::from_str(batch).unwrap();
        for command in document["nftables"].as_array().unwrap() {
            if let Some(add) = command.get("add") {
                for element in add["element"]["elem"].as_array().unwrap() {
                    assert_eq!(
                        element["elem"]["timeout"],
                        json!(ELEMENT_TIMEOUT.as_secs()),
                        "{batch}"
                    );
                    adds += 1;
                }
            }
        }
    }
    assert!(adds > 0, "no element was ever added");
}

/// The refresh decision is made once the lock is held, from a monotonic
/// clock: due at the refresh interval, at once after contention, and the
/// event wait never goes past the next refresh.
#[test]
fn the_refresh_decision_follows_the_clock_and_contention() {
    let second = Duration::from_secs;
    let mut refresh = Refresh::default();
    // Nothing refreshed yet: due, and the wait is the resync interval.
    assert!(refresh.due(second(0)));
    assert_eq!(refresh.wait(second(0)), RESYNC_INTERVAL);
    refresh.refreshed(second(100));
    assert!(!refresh.due(second(100)));
    assert!(!refresh.due(second(109)));
    assert!(refresh.due(second(110)));
    // The wait shrinks so the next step lands on the refresh, never later.
    assert_eq!(refresh.wait(second(100)), second(10));
    assert_eq!(refresh.wait(second(104)), second(6));
    assert!(refresh.wait(second(109)) <= second(1));
    // Always well inside the element timeout.
    assert!(REFRESH_INTERVAL * 2 < ELEMENT_TIMEOUT);
    // A lock held against the watcher makes the next step refresh at once.
    refresh.after_contention = true;
    assert!(refresh.due(second(101)));
    refresh.refreshed(second(101));
    assert!(!refresh.after_contention);
    assert!(!refresh.due(second(102)));
    // A new stream starts due.
    refresh.reset();
    assert!(refresh.due(second(102)));
}

/// A healthy watcher over minutes: every element is refreshed inside its
/// timeout, so the kernel never expires an admitted address, and the refresh
/// batches delete and add it again in one atomic batch.
#[test]
fn a_healthy_watcher_refreshes_every_element_before_the_kernel_expires_it() {
    let fake = Fake::new();
    let mut script = VecDeque::new();
    // 12 minutes of ten-second idle waits.
    for _ in 0..72 {
        script.push_back(step(
            |state| state.advance(Duration::from_secs(10)),
            Event::Idle,
        ));
    }
    let seen = Rc::new(RefCell::new(Vec::new()));
    // After every wait the address is still live (the kernel has not
    // expired it): checked inside the script, before the next step.
    let recorder = seen.clone();
    script.push_back(step(
        move |state| {
            let live = lenient_elements(state.listing.as_ref().unwrap());
            recorder
                .borrow_mut()
                .push(live.into_values().next().unwrap());
        },
        Event::Stop,
    ));
    run(&fake, vec![Ok(script)]);
    assert_eq!(seen.borrow().as_slice(), [addresses(&["172.21.0.5"])]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    assert_every_add_is_timed(&fake);
    // First fill, then one refresh (delete + add) per interval: never one per
    // event wait, never none.
    let refreshes = fake
        .0
        .borrow()
        .submitted
        .iter()
        .filter(|batch| batch.contains("\"delete\"") && batch.contains("\"add\""))
        .count();
    assert!((60..=74).contains(&refreshes), "{refreshes}");
    // Between refreshes nothing is written (events that arrive early are
    // not refreshes).
    let fake = Fake::new();
    let mut script = VecDeque::new();
    for _ in 0..8 {
        script.push_back(step(
            |state| state.advance(Duration::from_secs(1)),
            Event::Activity,
        ));
    }
    run(&fake, vec![Ok(script)]);
    assert_eq!(
        fake.0.borrow().submitted.len(),
        1,
        "fill only, no refresh yet"
    );
}

/// The regression the kernel timeout exists for: contention outlasts any
/// cleanup. The lock stays held against the watcher for longer than the
/// element timeout (a stuck transaction, a wedged process), so nothing can
/// refresh or flush, and the kernel expires every element on its own. The
/// elements were emitted with timeouts, and the watcher refreshes at once when
/// the lock frees.
#[test]
fn contention_that_outlasts_cleanup_leaves_nothing_admitted_past_the_timeout() {
    let fake = Fake::new();
    let admitted_during_contention = Rc::new(RefCell::new(Vec::new()));
    let log = admitted_during_contention.clone();
    let mut script = VecDeque::new();
    // Filled at the start. Then the lock is held for 45 s, in busy retries.
    script.push_back(step(
        |state| {
            state.busy = usize::MAX;
            state.advance(Duration::from_secs(5));
        },
        Event::Idle,
    ));
    for _ in 0..9 {
        let log = log.clone();
        script.push_back(step(
            move |state| {
                state.advance(Duration::from_secs(5));
                log.borrow_mut().push((
                    state.now,
                    lenient_elements(state.listing.as_ref().unwrap())
                        .into_values()
                        .next()
                        .unwrap(),
                ));
            },
            Event::Idle,
        ));
    }
    // The lock frees: the next step refills (it refreshes at once).
    script.push_back(step(|state| state.busy = 0, Event::Idle));
    run(&fake, vec![Ok(script)]);
    let log = admitted_during_contention.borrow();
    // While the lock was held and within the timeout of the last refresh,
    // the element was still there; once the timeout passed it was gone, with
    // no flush, no deletion, and no writer involved.
    assert!(
        log.iter()
            .filter(|(now, _)| *now < ELEMENT_TIMEOUT)
            .all(|(_, live)| *live == addresses(&["172.21.0.5"])),
        "{log:?}"
    );
    assert!(
        log.iter()
            .filter(|(now, _)| *now > ELEMENT_TIMEOUT + Duration::from_secs(1))
            .all(|(_, live)| live.is_empty()),
        "{log:?}"
    );
    assert!(log.iter().any(|(_, live)| live.is_empty()));
    assert_every_add_is_timed(&fake);
    // The watcher took the lock again and refilled the set at once.
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
}

/// A stop whose cleanup cannot take the lock (held for good) cannot empty the
/// sets, and does not need to: the elements expire within the timeout.
#[test]
fn a_stop_whose_cleanup_cannot_take_the_lock_still_leaves_the_sets_empty_after_the_timeout() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    {
        let mut state = fake.0.borrow_mut();
        state.stop = true;
        state.busy = usize::MAX;
    }
    let mut host = fake.clone();
    watch(
        &mut host,
        || panic!("a stopped watcher never subscribes"),
        |_| {},
    );
    assert!(fake.logged("CRITICAL: could not empty the docker: source sets (stop requested)"));
    // The cleanup failed: the element is still admitted for now...
    fake.advance(ELEMENT_TIMEOUT - Duration::from_secs(1));
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // ...and gone once its timeout runs out, with nobody having deleted it.
    fake.advance(Duration::from_secs(2));
    assert!(fake.elements().is_empty());
    assert_every_add_is_timed(&fake);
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
/// unconditional: docker-sync empties the set at its next step (within the
/// resync interval, and the element timeout bounds it besides). The bridges
/// the plan lists are no drift, and an INPUT-only plan has no exclusion.
#[test]
fn a_docker_bridge_created_after_planning_empties_the_set() {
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
    run(
        &fake,
        vec![Ok(VecDeque::from([step(
            |state| {
                state
                    .docker
                    .networks
                    .as_mut()
                    .unwrap()
                    .networks
                    .push(another_network("late", "br-fedcba987654", "172.30.0.0/16"));
            },
            Event::Idle,
        )]))],
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("Docker bridge(s) br-fedcba987654 appeared after planning"));
    assert!(fake.logged("the plan is stale"));
    // It stays empty while the bridge exists, and is refilled once a plan
    // that lists it is applied (here: the bridge is removed again).
    fake.0
        .borrow_mut()
        .docker
        .networks
        .as_mut()
        .unwrap()
        .networks
        .pop();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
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

/// A sharer of another identity appearing after Apply withholds the address
/// at the next step; and a network recreated under the same name, subnet,
/// bridge name, and link (only its ID changed) empties the set.
#[test]
fn a_sharer_appearing_after_apply_or_a_recreated_network_empties_the_set() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    run(
        &fake,
        vec![Ok(VecDeque::from([step(
            |state| {
                let mut sidecar = container("docker:proxy", "c-proxy", "172.21.0.5");
                sidecar.addresses.clear();
                sidecar.network_mode = NetworkMode::Container("c-web".into());
                state.docker.containers.push(sidecar);
            },
            Event::Activity,
        )]))],
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("shares its network namespace with container c-proxy (docker:proxy)"));
    // The sharer goes: the address is admitted again.
    fake.0
        .borrow_mut()
        .docker
        .containers
        .retain(|c| c.instance.id != "c-proxy");
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    // Only the ID changed.
    run(
        &fake,
        vec![Ok(VecDeque::from([step(
            |state| {
                state.docker.networks.as_mut().unwrap().networks[0].id =
                    Some("recreated-id".into());
            },
            Event::Idle,
        )]))],
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("has ID recreated-id now, not the planned web_net-id"));
}
