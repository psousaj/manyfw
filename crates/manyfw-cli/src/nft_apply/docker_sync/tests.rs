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

pub(crate) fn plan() -> TransactionPlan {
    let mut plan: manyfw_core::backend::DiagnosticPlan = serde_json::from_str(GOLDEN).unwrap();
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
    let document: Value =
        serde_json::from_str(&super::super::build_apply_document(plan, None).unwrap()).unwrap();
    let mut objects = Vec::new();
    for command in document["nftables"].as_array().unwrap() {
        if let Some(table) = command["create"].get("table") {
            let mut table = table.clone();
            table["handle"] = json!(9);
            objects.push(json!({ "table": table }));
        }
        for kind in ["chain", "set", "rule"] {
            if let Some(object) = command["add"].get(kind) {
                objects.push(json!({ kind: object }));
            }
        }
    }
    json!({ "nftables": objects })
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
}

#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

impl Fake {
    fn new() -> Self {
        let plan = plan();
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
        })))
    }

    fn elements(&self) -> BTreeSet<IpAddr> {
        let state = self.0.borrow();
        let live = source_set_elements(state.listing.as_ref().unwrap()).unwrap();
        assert_eq!(live.len(), 1);
        live.into_values().next().unwrap()
    }

    fn logged(&self, text: &str) -> bool {
        self.0.borrow().logs.iter().any(|line| line.contains(text))
    }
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
        let live = readable_source_set_elements(state.listing.as_ref().unwrap()).0;
        // What nft would accept: the guard has already run in
        // `sync_document`; check it again on what reaches nft.
        validate_sync_document(document, &live).unwrap();
        let commands: Value = serde_json::from_str(document).unwrap();
        let listing = state.listing.as_mut().unwrap();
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
                // Plain addresses are compared as text; any other element
                // (a prefix) is carried along untouched.
                let mut current = set["elem"].as_array().cloned().unwrap_or_default();
                for element in target["elem"].as_array().unwrap() {
                    // nft refuses to delete an absent element or (in a
                    // batch) to add a present one twice: the batch fails.
                    let position = current.iter().position(|value| value == element);
                    let changed = if verb == "delete" {
                        position.map(|index| current.remove(index)).is_some()
                    } else if position.is_none() {
                        current.push(element.clone());
                        true
                    } else {
                        false
                    };
                    assert!(changed, "{verb} of {target} does not match the live set");
                }
                current.sort_by_key(ToString::to_string);
                if current.is_empty() {
                    set.as_object_mut().unwrap().remove("elem");
                } else {
                    set["elem"] = json!(current);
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

#[test]
fn the_batch_guard_admits_only_element_writes_to_live_owned_sets() {
    let set = "docker_src_0123456789abcdef_v4";
    let live = BTreeMap::from([(set.to_owned(), addresses(&["172.21.0.5"]))]);
    let valid = json!({"nftables":[
        {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}},
        {"add":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.9"]}}}
    ]});
    validate_sync_document(&valid.to_string(), &live).unwrap();
    let element = |fields: Value| json!({"nftables":[{"add":{"element":fields}}]});
    for (label, document) in [
        (
            "another table",
            element(json!({"family":"inet","table":"filter","name":set,"elem":["172.21.0.5"]})),
        ),
        (
            "another family",
            element(json!({"family":"ip","table":"manyfw","name":set,"elem":["172.21.0.5"]})),
        ),
        (
            "a set the table does not declare",
            element(
                json!({"family":"inet","table":"manyfw","name":"docker_src_fedcba9876543210_v4","elem":["172.21.0.5"]}),
            ),
        ),
        (
            "a foreign set name",
            element(
                json!({"family":"inet","table":"manyfw","name":"allowed","elem":["172.21.0.5"]}),
            ),
        ),
        (
            "a prefix element",
            element(
                json!({"family":"inet","table":"manyfw","name":set,"elem":[{"prefix":{"addr":"172.21.0.0","len":16}}]}),
            ),
        ),
        (
            "an IPv6 element",
            element(json!({"family":"inet","table":"manyfw","name":set,"elem":["fd00::5"]})),
        ),
        (
            "an element timeout",
            element(
                json!({"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"],"timeout":5}),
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
            json!({"nftables":[{"replace":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}}]}),
        ),
        ("nothing", json!({"nftables":[]})),
    ] {
        assert!(
            validate_sync_document(&document.to_string(), &live).is_err(),
            "{label}"
        );
    }
    // What sync_document builds: the elements to lose, then those to gain.
    let desired = BTreeMap::from([(set.to_owned(), addresses(&["172.21.0.7", "172.21.0.9"]))]);
    let document: Value =
        serde_json::from_str(&sync_document(&live, &desired).unwrap().unwrap()).unwrap();
    assert_eq!(
        document,
        json!({"nftables":[
            {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}},
            {"add":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.7","172.21.0.9"]}}}
        ]})
    );
    let emptied: Value =
        serde_json::from_str(&sync_document(&live, &BTreeMap::new()).unwrap().unwrap()).unwrap();
    assert_eq!(
        emptied,
        json!({"nftables":[
            {"delete":{"element":{"family":"inet","table":"manyfw","name":set,"elem":["172.21.0.5"]}}}
        ]})
    );
    assert_eq!(sync_document(&desired, &desired).unwrap(), None);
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
        readable_source_set_elements(state.listing.as_ref().unwrap())
            .0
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
        objects.push(json!({"set":{"family":"inet","table":"other","name":owned,
            "type":"ipv4_addr","elem":["192.0.2.2"]}}));
        objects.push(json!({"set":{"family":"ip","table":"manyfw","name":owned,
            "type":"ipv4_addr","elem":["192.0.2.3"]}}));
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
        set_elements("other", "inet", &owned),
        Some(json!(["192.0.2.2"]))
    );
    assert_eq!(
        set_elements("manyfw", "ip", &owned),
        Some(json!(["192.0.2.3"]))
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

/// A start whose checks fail empties the sets before returning the failure.
#[test]
fn a_failed_start_empties_the_sets_before_it_fails() {
    let fake = Fake::new();
    run(&fake, vec![Ok(VecDeque::new())]);
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    let mut host = fake.clone();
    // Healthy checks touch nothing.
    start_or_empty(&mut host, || Ok(()), &mut |_| {}).unwrap();
    assert_eq!(fake.elements(), addresses(&["172.21.0.5"]));
    let error = start_or_empty(
        &mut host,
        || Err(backend_error("not a marked ManyFW disposable guest")),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not a marked ManyFW disposable guest")
    );
    assert!(fake.elements().is_empty());
    assert!(fake.logged("manyfw docker-sync cannot start"));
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
