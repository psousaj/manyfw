//! `apply` and `confirm` as they ship, over an injected host: a fake firewall
//! backend and surroundings, and a real `FileStore` in a temporary directory.

use super::{FakeSurroundings, connection, old_session};
use crate::command_host::CommandHost;
use crate::lockout::Surroundings;
use crate::observe::ObserveSources;
use crate::observe::tests::{Fake, captured_listing};
use manyfw_core::backend::ObservedFirewallRule;
use manyfw_core::transaction::{
    ApplyReport, Checkpoint, FileStore, ForeignMove, Result as TxResult, TransactionBackend,
    TransactionPlan, TransactionRecord, TransactionState, TransactionStore,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Everything the command asked of the host that reads or writes state.
type Calls = Arc<Mutex<Vec<&'static str>>>;

struct Backend {
    calls: Calls,
    state: Arc<Mutex<&'static str>>,
}

impl Backend {
    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
}

impl TransactionBackend for Backend {
    fn preflight(&self, _: &TransactionPlan) -> TxResult<()> {
        self.record("preflight");
        Ok(())
    }
    fn checkpoint(&self, _: &TransactionPlan) -> TxResult<Checkpoint> {
        self.record("checkpoint");
        Ok(Checkpoint::new(
            BTreeMap::new(),
            BTreeSet::new(),
            "before".into(),
        ))
    }
    fn current_fingerprint(&self, _: &str) -> TxResult<String> {
        Ok((*self.state.lock().unwrap()).to_owned())
    }
    fn apply(&self, _: &TransactionPlan) -> TxResult<ApplyReport> {
        self.record("apply");
        *self.state.lock().unwrap() = "after";
        Ok(ApplyReport {
            complete: true,
            ownership_fingerprint: "after".into(),
            foreign: ForeignMove::Unchanged,
        })
    }
    /// Any other state is one that moved in what may move.
    fn readmits(&self, _: &TransactionPlan, _: &str) -> TxResult<bool> {
        Ok(true)
    }
    fn verify(&self, _: &TransactionPlan) -> TxResult<()> {
        Ok(())
    }
    fn rollback(&self, _: &Checkpoint) -> TxResult<()> {
        self.record("rollback");
        *self.state.lock().unwrap() = "before";
        Ok(())
    }
}

struct Host {
    directory: PathBuf,
    calls: Calls,
    state: Arc<Mutex<&'static str>>,
    surroundings: FakeSurroundings,
}

impl Host {
    fn new(name: &str, surroundings: FakeSurroundings) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "manyfw-lockout-wiring-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Self {
            directory,
            calls: Arc::default(),
            state: Arc::new(Mutex::new("before")),
            surroundings,
        }
    }

    fn apply(&self, default_allow_from: &str, allow_change: bool) -> Result<Value, String> {
        let policy = self.directory.join("policy.toml");
        std::fs::write(
            &policy,
            format!(
                "version = 1\ndefault_action = \"deny\"\n\n[[rules]]\nid = \"ssh\"\nsource = \"cidr:{default_allow_from}\"\ndestination = \"host:self\"\nprotocol = \"tcp\"\nports = [22]\naction = \"allow\"\npriority = 10\n"
            ),
        )
        .unwrap();
        crate::run_apply_on(self, &policy, true, 60, allow_change)
            .map_err(|error| error.to_string())
    }

    fn confirm(&self, report: &Value, caller: FakeSurroundings) -> Result<bool, String> {
        let host = Self {
            directory: self.directory.clone(),
            calls: self.calls.clone(),
            state: self.state.clone(),
            surroundings: caller,
        };
        let token = report["confirmation_token"].as_str().unwrap().to_owned();
        crate::run_confirm_on(&host, transaction_id(report), false, || {
            Ok(format!("{token}\n"))
        })
        .map(|confirmed| confirmed.foreign_readmitted)
        .map_err(|error| error.to_string())
    }

    fn records(&self) -> Vec<TransactionRecord> {
        self.store().list().unwrap()
    }

    /// The connection sidecars in the store.
    fn sidecars(&self) -> usize {
        std::fs::read_dir(self.directory.join("transactions"))
            .unwrap()
            .filter(|entry| {
                let path = entry.as_ref().unwrap().path();
                path.extension().is_some_and(|one| one == "connections")
            })
            .count()
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // The confirming copy shares the directory; only the last check of a
        // test reads it, after every copy is gone.
        if Arc::strong_count(&self.calls) == 1 {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
}

fn transaction_id(report: &Value) -> &str {
    report["transaction_id"].as_str().unwrap()
}

impl CommandHost for Host {
    type Backend = Backend;

    fn require_apply_ready(&self) -> TxResult<()> {
        Ok(())
    }
    fn observe_sources(&self) -> Box<dyn ObserveSources + '_> {
        Box::new(Fake::new(captured_listing(
            &json!({"nftables": [{"metainfo": {"version": "1.1.3"}}]}),
        )))
    }
    fn backend(&self) -> Backend {
        Backend {
            calls: self.calls.clone(),
            state: self.state.clone(),
        }
    }
    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>> {
        Ok(Vec::new())
    }
    fn transaction_fingerprint(&self) -> TxResult<String> {
        Ok("before".into())
    }
    fn surroundings(&self) -> Arc<dyn Surroundings + Send + Sync> {
        Arc::new(self.surroundings.clone())
    }
    fn prepare_recovery_storage(&self) -> TxResult<()> {
        self.calls.lock().unwrap().push("prepare_recovery_storage");
        Ok(())
    }
    fn store(&self) -> FileStore {
        FileStore::new(self.directory.join("transactions"))
    }
}

/// Managed over `old_session`; the socket dump does not list it, so only the
/// detection before the change can put it in the snapshot.
fn over_ssh() -> FakeSurroundings {
    FakeSurroundings {
        management: Ok(vec![old_session()]),
        open: Ok(vec![connection("198.51.100.1:443", "192.0.2.10:40000")]),
        ..FakeSurroundings::default()
    }
}

fn from(connection_of: &str) -> FakeSurroundings {
    FakeSurroundings {
        management: Ok(vec![connection(connection_of, "192.0.2.10:22")]),
        ..FakeSurroundings::default()
    }
}

/// Allows the management client; `ELSEWHERE` does not.
const CLIENTS: &str = "203.0.113.0/24";
const ELSEWHERE: &str = "10.0.0.0/8";

#[test]
fn a_refused_apply_prepares_no_storage_and_touches_nothing() {
    for surroundings in [
        over_ssh(),
        FakeSurroundings {
            management: Err("cannot read /proc/7/fd".into()),
            ..FakeSurroundings::default()
        },
    ] {
        let host = Host::new("refused", surroundings);
        let error = host.apply(ELSEWHERE, false).unwrap_err();
        assert!(error.starts_with("management path:"), "{error}");
        assert_eq!(host.calls(), Vec::<&str>::new());
        assert!(!host.directory.join("transactions").exists());
    }
}

#[test]
fn the_override_applies_and_the_report_says_so() {
    let host = Host::new("override", over_ssh());
    let report = host.apply(ELSEWHERE, true).unwrap();
    assert_eq!(report["management"]["check"], "overridden");
    assert!(
        report["warnings"]
            .to_string()
            .contains("would cut a new connection"),
        "{report}"
    );
    assert_eq!(
        host.calls(),
        [
            "prepare_recovery_storage",
            "preflight",
            "checkpoint",
            "apply"
        ]
    );
    assert_eq!(host.records()[0].state, TransactionState::Confirmation);
}

#[test]
fn the_report_and_confirm_go_through_the_real_snapshot_and_guard() {
    let host = Host::new("confirm", over_ssh());
    let report = host.apply(CLIENTS, false).unwrap();
    assert_eq!(
        report["management"],
        json!({
            "connections": [{"client": "203.0.113.5:50000", "local": "192.0.2.10:22"}],
            "check": "new_connection_accepted"
        })
    );
    assert_eq!(host.sidecars(), 1);
    for (caller, reason) in [
        (from("203.0.113.5:50000"), "already open"),
        (from("192.0.2.10:50002"), "does not prove the remote path"),
        (FakeSurroundings::default(), "--console"),
    ] {
        let error = host.confirm(&report, caller).unwrap_err();
        assert!(
            error.starts_with("confirmation refused") && error.contains(reason),
            "{error}"
        );
        assert_eq!(host.records()[0].state, TransactionState::Confirmation);
    }
    host.confirm(&report, from("203.0.113.5:50002")).unwrap();
    assert_eq!(host.records()[0].state, TransactionState::Confirmed);
    assert_eq!(host.sidecars(), 0);
}

#[test]
fn a_snapshot_that_cannot_be_taken_rolls_the_change_back() {
    let host = Host::new(
        "no-snapshot",
        FakeSurroundings {
            open: Err("sock_diag denied".into()),
            ..over_ssh()
        },
    );
    let error = host.apply(CLIENTS, false).unwrap_err();
    assert!(error.contains("sock_diag denied"), "{error}");
    assert_eq!(host.records()[0].state, TransactionState::RolledBack);
    assert_eq!(host.calls().last(), Some(&"rollback"));
    assert_eq!(*host.state.lock().unwrap(), "before");
}

/// The store's own failure: the sidecar path is taken by a directory.
#[test]
fn a_snapshot_that_cannot_be_saved_rolls_the_change_back() {
    let host = Host::new("unsaved", over_ssh());
    let directory = host.directory.join("transactions");
    let blocker = Blocking {
        directory: directory.clone(),
        surroundings: host.surroundings.clone(),
    };
    let policy = host.directory.join("blocked.toml");
    std::fs::write(&policy, "version = 1\ndefault_action = \"allow\"\n").unwrap();
    let blocked = BlockingHost {
        host: &host,
        surroundings: blocker,
    };
    let error = crate::run_apply_on(&blocked, &policy, true, 60, false)
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("store:"), "{error}");
    assert_eq!(host.records()[0].state, TransactionState::RolledBack);
    assert_eq!(*host.state.lock().unwrap(), "before");
}

/// Makes the sidecar path a directory when the snapshot is taken: the record,
/// and so the transaction ID, exist by then.
#[derive(Clone)]
struct Blocking {
    directory: PathBuf,
    surroundings: FakeSurroundings,
}

impl Surroundings for Blocking {
    fn management_connections(&self) -> Result<Vec<manyfw_linux::management::Connection>, String> {
        self.surroundings.management_connections()
    }
    fn open_connections(&self) -> Result<Vec<manyfw_linux::management::Connection>, String> {
        for entry in std::fs::read_dir(&self.directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.to_string_lossy().into_owned();
            if name.ends_with(".json") && !name.ends_with(".artifact.json") {
                std::fs::create_dir(path.with_extension("connections")).unwrap();
            }
        }
        self.surroundings.open_connections()
    }
    fn remote_access_listeners(&self) -> Result<Vec<std::net::SocketAddr>, String> {
        self.surroundings.remote_access_listeners()
    }
    fn held_addresses(&self) -> Result<Vec<manyfw_core::lockout::HeldAddress>, String> {
        self.surroundings.held_addresses()
    }
    fn local_delivery(&self) -> manyfw_core::backend::LocalSources {
        self.surroundings.local_delivery()
    }
    fn listening_sockets(&self) -> Result<Vec<manyfw_core::lockout::ListeningSocket>, String> {
        self.surroundings.listening_sockets()
    }
    fn vrf_devices(&self) -> Result<Vec<String>, String> {
        self.surroundings.vrf_devices()
    }
    fn console_terminal(&self) -> Result<Option<String>, String> {
        self.surroundings.console_terminal()
    }
}

struct BlockingHost<'a> {
    host: &'a Host,
    surroundings: Blocking,
}

impl CommandHost for BlockingHost<'_> {
    type Backend = Backend;

    fn require_apply_ready(&self) -> TxResult<()> {
        Ok(())
    }
    fn observe_sources(&self) -> Box<dyn ObserveSources + '_> {
        self.host.observe_sources()
    }
    fn backend(&self) -> Backend {
        self.host.backend()
    }
    fn live_foreign_rules(&self) -> TxResult<Vec<ObservedFirewallRule>> {
        Ok(Vec::new())
    }
    fn transaction_fingerprint(&self) -> TxResult<String> {
        self.host.transaction_fingerprint()
    }
    fn surroundings(&self) -> Arc<dyn Surroundings + Send + Sync> {
        Arc::new(self.surroundings.clone())
    }
    fn prepare_recovery_storage(&self) -> TxResult<()> {
        Ok(())
    }
    fn store(&self) -> FileStore {
        self.host.store()
    }
}

/// `confirm` says when another manager's rules moved while the change waited
/// (audit 2, L6).
#[test]
fn confirm_says_that_a_moved_state_was_admitted_again() {
    for moved in [false, true] {
        let host = Host::new(&format!("readmitted-{moved}"), from("203.0.113.5:50000"));
        let report = host.apply("203.0.113.0/24", false).unwrap();
        if moved {
            *host.state.lock().unwrap() = "after and a ban";
        }
        let readmitted = host.confirm(&report, from("203.0.113.5:50002")).unwrap();
        assert_eq!(readmitted, moved);
    }
}
