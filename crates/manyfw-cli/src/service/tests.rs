//! `enable`/`disable` against a fake host: no service manager, file, or
//! firewall of this machine is touched.

use super::*;
use crate::nft_apply::{RestoreBlock, RestoreRefusal};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The environment and time limit of one inspection.
type Inspected = (Vec<(String, String)>, Duration);

struct Host {
    privileged: bool,
    manager: Option<ServiceManager>,
    executable: PathBuf,
    files: RefCell<BTreeMap<PathBuf, (String, u32)>>,
    /// Runlevel links of OpenRC.
    links: RefCell<BTreeSet<PathBuf>>,
    /// Commands run, and every change made, in order.
    log: Rc<RefCell<Vec<String>>>,
    /// Commands that fail.
    failing: Vec<&'static str>,
    pending: Vec<String>,
    docker_sync: Result<bool, String>,
    table: Result<bool, String>,
    /// Pending records that were interrupted before arming.
    unstarted: Vec<String>,
    failed_unstarted: std::cell::Cell<bool>,
    restore_blocker: Option<RestoreRefusal>,
    confirmed: bool,
    /// How often `is-active` of the recovery service still succeeds.
    active_answers: std::cell::Cell<usize>,
    lock_held_elsewhere: bool,
    /// Whether each pending check ran under the lock.
    checked_locked: RefCell<Vec<bool>>,
    /// What each run of the inspection command answers, in order; a run past
    /// the end finds no cycle.
    inspections: RefCell<VecDeque<Result<String, String>>>,
    inspected: RefCell<Vec<Inspected>>,
    /// What `systemctl show --property=UnitPath` prints.
    unit_paths: Result<String, String>,
    /// What `systemctl is-enabled` prints for an installed unit.
    enabled_answer: Result<String, String>,
    /// The units `is-enabled` was asked about.
    enabled_asked: RefCell<Vec<String>>,
}

struct Lock(Rc<RefCell<Vec<String>>>);

impl Drop for Lock {
    fn drop(&mut self) {
        self.0.borrow_mut().push("unlock".into());
    }
}

impl Host {
    fn new(manager: ServiceManager) -> Self {
        Self {
            privileged: true,
            manager: Some(manager),
            executable: INSTALLED_EXECUTABLE.into(),
            files: RefCell::default(),
            links: RefCell::default(),
            log: Rc::default(),
            failing: Vec::new(),
            pending: Vec::new(),
            docker_sync: Ok(false),
            table: Ok(true),
            unstarted: Vec::new(),
            failed_unstarted: std::cell::Cell::new(false),
            restore_blocker: None,
            confirmed: false,
            active_answers: std::cell::Cell::new(usize::MAX),
            lock_held_elsewhere: false,
            checked_locked: RefCell::default(),
            inspections: RefCell::default(),
            inspected: RefCell::default(),
            unit_paths: Ok(UNIT_PATHS.into()),
            enabled_answer: Ok("enabled\n".into()),
            enabled_asked: RefCell::default(),
        }
    }

    fn log(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }

    fn entries(&self) -> Vec<String> {
        self.log.borrow().clone()
    }

    fn file(&self, path: &str) -> Option<(String, u32)> {
        self.files.borrow().get(Path::new(path)).cloned()
    }

    fn put(&self, path: &str, content: &str) {
        self.files
            .borrow_mut()
            .insert(path.into(), (content.into(), 0o644));
    }

    fn assert_untouched(&self) {
        let entries = self.entries();
        assert!(
            entries
                .iter()
                .all(|entry| entry == "lock" || entry == "unlock"),
            "nothing may change: {entries:?}"
        );
    }
}

impl System for Host {
    fn require_privileged(&self) -> Result<(), String> {
        if self.privileged {
            Ok(())
        } else {
            Err("requires root".into())
        }
    }

    fn manager(&self) -> Option<ServiceManager> {
        self.manager
    }

    fn executable(&self) -> Result<PathBuf, String> {
        Ok(self.executable.clone())
    }

    fn read_file(&self, path: &Path) -> Result<Option<String>, String> {
        Ok(self
            .files
            .borrow()
            .get(path)
            .map(|(content, _)| content.clone()))
    }

    fn write_file(&self, path: &Path, contents: &str, mode: u32) -> Result<(), String> {
        self.log(format!("write {}", path.display()));
        self.files
            .borrow_mut()
            .insert(path.into(), (contents.into(), mode));
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        self.log(format!("remove {}", path.display()));
        self.files.borrow_mut().remove(path);
        Ok(())
    }

    fn exists(&self, path: &Path) -> bool {
        self.links.borrow().contains(path)
    }

    fn run(&self, program: &str, arguments: &[&str]) -> Result<(), String> {
        let command = format!("{program} {}", arguments.join(" "));
        self.log(command.clone());
        if command == "systemctl is-active --quiet manyfw-recovery.service" {
            let left = self.active_answers.get();
            if left == 0 {
                return Err(format!("`{command}` failed"));
            }
            self.active_answers.set(left - 1);
        }
        if self.failing.contains(&command.as_str()) {
            return Err(format!("`{command}` failed"));
        }
        if let ("rc-update", [verb, name, level]) = (program, arguments) {
            let link = Path::new("/etc/runlevels").join(level).join(name);
            if *verb == "add" {
                self.links.borrow_mut().insert(link);
            } else {
                self.links.borrow_mut().remove(&link);
            }
        }
        Ok(())
    }

    fn succeeds(&self, program: &str, arguments: &[&str]) -> Result<bool, String> {
        let command = format!("{program} {}", arguments.join(" "));
        Ok(!self.failing.contains(&command.as_str()))
    }

    fn answer(
        &self,
        program: &str,
        arguments: &[&str],
        _timeout: Duration,
    ) -> Result<String, String> {
        let ("systemctl", ["is-enabled", service]) = (program, arguments) else {
            panic!("unexpected query: {program} {arguments:?}");
        };
        // A real unit of ManyFW's, never an empty or misspelled name.
        assert!(
            UNITS
                .iter()
                .any(|unit| *service == format!("{}.service", unit.name)),
            "{service}"
        );
        self.enabled_asked.borrow_mut().push((*service).to_owned());
        self.enabled_answer.clone()
    }

    fn inspect(
        &self,
        program: &str,
        arguments: &[&str],
        environment: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<String, String> {
        self.log(format!("{program} {}", arguments.join(" ")));
        self.inspected.borrow_mut().push((
            environment
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            timeout,
        ));
        self.inspections
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Ok(analysis("")))
    }

    fn read_output(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<String, String> {
        self.log(format!("{program} {}", arguments.join(" ")));
        assert!(timeout > Duration::ZERO && timeout <= Duration::from_secs(30));
        self.unit_paths.clone()
    }

    fn prepare_storage(&self) -> Result<(), String> {
        self.log("prepare storage");
        Ok(())
    }

    fn record_restore_pending(&self) -> Result<(), String> {
        self.log("record restore pending");
        Ok(())
    }

    fn fail_unstarted(&self) -> Result<(), String> {
        self.failed_unstarted.set(true);
        Ok(())
    }

    fn restore_blocker(&self) -> Result<Option<RestoreRefusal>, String> {
        Ok(self.restore_blocker.clone())
    }

    fn has_confirmed_policy(&self) -> Result<bool, String> {
        Ok(self.confirmed)
    }

    fn pause(&self) {
        self.log("pause");
    }

    fn pending_transactions(&self) -> Result<Vec<String>, String> {
        let locked = self
            .entries()
            .iter()
            .rev()
            .find(|entry| *entry == "lock" || *entry == "unlock")
            .is_some_and(|entry| entry == "lock");
        self.checked_locked.borrow_mut().push(locked);
        if !self.failed_unstarted.get() {
            return Ok([&self.pending[..], &self.unstarted[..]].concat());
        }
        Ok(self.pending.clone())
    }

    fn needs_docker_sync(&self) -> Result<bool, String> {
        self.docker_sync.clone()
    }

    fn lock_transactions(&self) -> Result<Box<dyn std::any::Any>, String> {
        if self.lock_held_elsewhere {
            return Err("transaction is already owned by another operation".into());
        }
        self.log("lock");
        Ok(Box::new(Lock(Rc::clone(&self.log))))
    }

    fn remove_owned_table(&self) -> Result<bool, String> {
        self.log("delete inet manyfw");
        self.table.clone()
    }
}

fn states(report: &ServiceReport) -> Vec<(&str, &str)> {
    report
        .services
        .iter()
        .map(|service| (service.name, service.state))
        .collect()
}

const RECOVERY_SERVICE: &str = "/etc/systemd/system/manyfw-recovery.service";
const RESTORE_SERVICE: &str = "/etc/systemd/system/manyfw-restore.service";
const SYNC_SERVICE: &str = "/etc/systemd/system/manyfw-docker-sync.service";

/// What an operator must know of any ordering cycle before rebooting.
const UNREACHABLE: &str = "With or without ManyFW, the unit systemd skips can be the SSH server or the network, so the host can boot unreachable: fix the cycle or have console access before rebooting";

#[test]
fn enable_installs_the_embedded_systemd_units_and_only_enables_the_restore() {
    let host = Host::new(ServiceManager::Systemd);

    let report = enable(&host).unwrap();

    assert_eq!(report.status, "enabled");
    assert_eq!(report.service_manager, "systemd");
    assert_eq!(
        states(&report),
        [
            ("manyfw-recovery", "enabled_and_active"),
            ("manyfw-restore", "enabled_for_next_boot"),
        ]
    );
    assert_eq!(
        host.file(RECOVERY_SERVICE),
        Some((RECOVERY.systemd.into(), 0o644))
    );
    assert_eq!(
        host.file(RESTORE_SERVICE),
        Some((RESTORE.systemd.into(), 0o644))
    );
    assert_eq!(host.file(SYNC_SERVICE), None, "not needed, not installed");
    let mut expected = vec![
        "lock".to_owned(),
        "prepare storage".to_owned(),
        format!("write {RECOVERY_SERVICE}"),
        format!("write {RESTORE_SERVICE}"),
        "systemctl daemon-reload".into(),
    ];
    for verb in [
        "enable",
        "restart",
        "is-enabled --quiet",
        "is-active --quiet",
    ] {
        expected.push(format!("systemctl {verb} manyfw-recovery.service"));
    }
    // Active is re-checked over a short interval: a crashing worker is active
    // only for a moment after its restart.
    for _ in 0..4 {
        expected.push("pause".into());
        expected.push("systemctl is-active --quiet manyfw-recovery.service".into());
    }
    for verb in ["enable", "is-enabled --quiet"] {
        expected.push(format!("systemctl {verb} manyfw-restore.service"));
    }
    expected.push("record restore pending".into());
    expected.push("unlock".into());
    // Read-only and last: after the units are enabled, so that they are part
    // of the boot transaction, and without the transaction lock.
    expected.push(UNIT_PATH_QUERY.into());
    expected.push(VERIFY.into());
    assert_eq!(host.entries(), expected);
}

#[test]
fn enable_adds_docker_sync_only_when_the_confirmed_policy_needs_it() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.docker_sync = Ok(true);
    let report = enable(&host).unwrap();
    assert_eq!(
        states(&report)[2],
        ("manyfw-docker-sync", "enabled_and_active")
    );
    assert_eq!(
        host.file(SYNC_SERVICE),
        Some((DOCKER_SYNC.systemd.into(), 0o644))
    );

    // Unknown need is not "not needed".
    let mut host = Host::new(ServiceManager::Systemd);
    host.docker_sync = Err("store: unreadable".into());
    assert!(enable(&host).is_err());
    host.assert_untouched();
}

#[test]
fn enable_uses_openrc_runlevels_with_the_restore_in_boot() {
    let mut host = Host::new(ServiceManager::OpenRc);
    host.docker_sync = Ok(true);

    let report = enable(&host).unwrap();

    assert_eq!(report.service_manager, "openrc");
    assert_eq!(
        host.file("/etc/init.d/manyfw-restore"),
        Some((RESTORE.openrc.into(), 0o755))
    );
    let entries = host.entries();
    for command in [
        "rc-update add manyfw-recovery default",
        "rc-update add manyfw-restore boot",
        "rc-update add manyfw-docker-sync default",
    ] {
        assert!(entries.iter().any(|entry| entry == command), "{command}");
    }
    assert!(entries.iter().all(|entry| !entry.starts_with("systemctl")));

    // Idempotent: a second run adds no runlevel entry again, and a restore
    // that was already enabled is not recorded as newly pending.
    host.log.borrow_mut().clear();
    enable(&host).unwrap();
    assert!(host.entries().iter().all(|e| !e.starts_with("rc-update")));
    assert!(host.entries().iter().all(|e| e != "record restore pending"));
}

#[test]
fn enable_and_disable_refuse_without_privilege_or_a_known_service_manager() {
    let mut unprivileged = Host::new(ServiceManager::Systemd);
    unprivileged.privileged = false;
    let mut unknown = Host::new(ServiceManager::Systemd);
    unknown.manager = None;
    for (host, reason) in [
        (&unprivileged, "requires root"),
        (&unknown, "no supported service manager"),
    ] {
        for result in [enable(host), disable(host)] {
            let error = result.unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        assert!(host.entries().is_empty(), "{:?}", host.entries());
    }
    assert_eq!(detect_manager(false, false), None);
    assert_eq!(detect_manager(true, true), Some(ServiceManager::Systemd));
    assert_eq!(detect_manager(false, true), Some(ServiceManager::OpenRc));
}

#[test]
fn enable_refuses_an_executable_the_units_would_not_run() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.executable = "/usr/local/bin/manyfw".into();
    let error = enable(&host).unwrap_err();
    assert!(error.contains("/usr/bin/manyfw"), "{error}");
    host.assert_untouched();
}

#[test]
fn a_pending_transaction_refuses_both_commands() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.pending = vec!["mfw-9".into()];
    host.put(RECOVERY_SERVICE, RECOVERY.systemd);
    for result in [enable(&host), disable(&host)] {
        let error = result.unwrap_err();
        assert!(error.contains("mfw-9"), "{error}");
    }
    host.assert_untouched();
}

#[test]
fn a_partial_enable_fails_and_names_every_service() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.failing = vec!["systemctl is-enabled --quiet manyfw-restore.service"];

    let error = enable(&host).unwrap_err();

    assert!(error.contains("NOT fully enabled"), "{error}");
    assert!(
        error.contains("manyfw-recovery enabled_and_active"),
        "{error}"
    );
    assert!(error.contains("manyfw-restore failed"), "{error}");
    assert!(
        !host
            .entries()
            .contains(&"record restore pending".to_owned())
    );

    let mut host = Host::new(ServiceManager::Systemd);
    host.failing = vec!["systemctl daemon-reload"];
    assert!(enable(&host).is_err());
    assert!(
        host.entries()
            .iter()
            .all(|entry| !entry.starts_with("systemctl enable"))
    );
}

#[test]
fn enable_replaces_a_hand_installed_unit_but_never_a_foreign_one() {
    // The v0.5.0 unit, copied by hand: no marker.
    let by_hand = RECOVERY
        .systemd
        .lines()
        .filter(|line| !line.starts_with(UNIT_MARKER))
        .collect::<Vec<_>>()
        .join("\n");
    let host = Host::new(ServiceManager::Systemd);
    host.put(RECOVERY_SERVICE, &by_hand);
    let report = enable(&host).unwrap();
    assert!(report.notes.iter().any(|note| note.contains("by hand")));
    assert_eq!(host.file(RECOVERY_SERVICE).unwrap().0, RECOVERY.systemd);

    let host = Host::new(ServiceManager::Systemd);
    host.put(RESTORE_SERVICE, "[Service]\nExecStart=/bin/true\n");
    let error = enable(&host).unwrap_err();
    assert!(error.contains("is not ManyFW's"), "{error}");
    host.assert_untouched();
}

#[test]
fn disable_removes_only_marked_units_and_manyfws_table_under_the_lock() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.docker_sync = Ok(true);
    enable(&host).unwrap();
    host.put("/etc/systemd/system/nftables.service", "foreign");
    host.log.borrow_mut().clear();

    let report = disable(&host).unwrap();

    assert_eq!(report.status, "disabled");
    assert_eq!(
        states(&report),
        [
            ("manyfw-recovery", "removed"),
            ("manyfw-restore", "removed"),
            ("manyfw-docker-sync", "removed"),
        ]
    );
    assert_eq!(
        host.files.borrow().keys().collect::<Vec<_>>(),
        [Path::new("/etc/systemd/system/nftables.service")]
    );
    let entries = host.entries();
    assert_eq!(entries.first().map(String::as_str), Some("lock"));
    assert_eq!(entries.last().map(String::as_str), Some("unlock"));
    let position = |wanted: &str| entries.iter().position(|entry| entry == wanted).unwrap();
    assert!(
        position("systemctl stop manyfw-docker-sync.service") < position("delete inet manyfw"),
        "services stop before the table goes"
    );
    assert!(entries.iter().all(|entry| entry.contains("manyfw")
        || matches!(
            entry.as_str(),
            "lock" | "unlock" | "systemctl daemon-reload"
        )));
}

#[test]
fn disable_leaves_hand_installed_files_and_foreign_units() {
    let by_hand = "[Service]\nExecStart=/usr/bin/manyfw recover --watch\n";
    let host = Host::new(ServiceManager::Systemd);
    host.put(RECOVERY_SERVICE, by_hand);
    host.put(RESTORE_SERVICE, "[Service]\nExecStart=/bin/true\n");

    let report = disable(&host).unwrap();

    assert_eq!(host.file(RECOVERY_SERVICE).unwrap().0, by_hand);
    assert!(host.file(RESTORE_SERVICE).is_some());
    assert!(
        host.entries()
            .contains(&"systemctl stop manyfw-recovery.service".to_owned())
    );
    assert!(
        host.entries()
            .iter()
            .all(|entry| !entry.contains("manyfw-restore"))
    );
    assert!(report.notes.iter().any(|note| note.contains("untouched")));
}

#[test]
fn a_partial_disable_fails_and_keeps_the_unit_that_would_not_stop() {
    let mut host = Host::new(ServiceManager::OpenRc);
    enable(&host).unwrap();
    // The restore never ran in this boot: stopping it must not be attempted.
    host.failing = vec![
        "rc-service manyfw-recovery stop",
        "rc-service manyfw-restore status",
    ];
    host.table = Err("an inet manyfw table exists that ManyFW does not own".into());

    let error = disable(&host).unwrap_err();

    assert!(error.contains("NOT fully disabled"), "{error}");
    assert!(error.contains("manyfw-recovery"), "{error}");
    assert!(error.contains("does not own"), "{error}");
    assert!(host.file("/etc/init.d/manyfw-recovery").is_some());
    assert!(host.file("/etc/init.d/manyfw-restore").is_none());
    assert!(
        !host
            .entries()
            .contains(&"rc-service manyfw-restore stop".to_owned())
    );
}

/// What the binary installs is, byte for byte, what `packaging/` holds.
#[test]
fn the_embedded_units_are_the_packaged_files() {
    let packaging = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging");
    for unit in UNITS {
        for (manager, file) in [
            (
                ServiceManager::Systemd,
                format!("systemd/{}.service", unit.name),
            ),
            (ServiceManager::OpenRc, format!("openrc/{}", unit.name)),
        ] {
            let packaged = std::fs::read_to_string(packaging.join(&file)).unwrap();
            assert_eq!(unit.content(manager).0, packaged, "{file}");
            assert_eq!(unit.ownership(manager, &packaged), Ownership::Installed);
        }
    }
    let on_disk = |directory: &str| {
        std::fs::read_dir(packaging.join(directory))
            .unwrap()
            .count()
    };
    assert_eq!(on_disk("systemd"), UNITS.len());
    assert_eq!(on_disk("openrc"), UNITS.len());
}

/// The read-only queries `status` makes.
#[test]
fn unit_queries_report_only_installed_units_as_enabled_or_active() {
    let mut host = Host::new(ServiceManager::Systemd);
    assert_eq!(
        unit_enabled(&host, ServiceManager::Systemd, &RESTORE),
        Ok(false)
    );
    enable(&host).unwrap();
    assert_eq!(
        unit_enabled(&host, ServiceManager::Systemd, &RESTORE),
        Ok(true)
    );
    host.failing = vec!["systemctl is-active --quiet manyfw-recovery.service"];
    assert_eq!(
        unit_active(&host, ServiceManager::Systemd, &RECOVERY),
        Ok(false)
    );

    let host = Host::new(ServiceManager::OpenRc);
    enable(&host).unwrap();
    assert_eq!(
        unit_enabled(&host, ServiceManager::OpenRc, &RESTORE),
        Ok(true)
    );
    disable(&host).unwrap();
    assert_eq!(
        unit_enabled(&host, ServiceManager::OpenRc, &RESTORE),
        Ok(false)
    );
}

/// `is-enabled` exits zero for states that do not survive a reboot, so what
/// it prints is what counts; anything else it prints cannot be told.
#[test]
fn a_systemd_unit_is_enabled_only_when_systemctl_says_it_starts_at_boot() {
    let mut host = Host::new(ServiceManager::Systemd);
    enable(&host).unwrap();
    let mut answer = |answer: Result<&str, &str>| {
        host.enabled_answer = answer.map(str::to_owned).map_err(str::to_owned);
        unit_enabled(&host, ServiceManager::Systemd, &RESTORE)
    };
    assert_eq!(answer(Ok("enabled\n")), Ok(true));
    assert_eq!(
        host.enabled_asked.borrow().last().map(String::as_str),
        Some("manyfw-restore.service")
    );
    let mut answer = |answer: Result<&str, &str>| {
        host.enabled_answer = answer.map(str::to_owned).map_err(str::to_owned);
        unit_enabled(&host, ServiceManager::Systemd, &RESTORE)
    };
    for state in [
        "disabled",
        "masked",
        "not-found",
        "enabled-runtime",
        "linked",
        "linked-runtime",
        "bad",
        "transient",
    ] {
        assert_eq!(answer(Ok(&format!("{state}\n"))), Ok(false), "{state}");
    }
    // Nothing printed: an unreachable manager, or an older systemd that only
    // complains on stderr.
    for state in [
        "",
        "static",
        "indirect",
        "alias",
        "generated",
        "masked-runtime",
        "enabled?",
    ] {
        let error = answer(Ok(state)).unwrap_err();
        assert!(error.contains("is-enabled"), "{state}: {error}");
    }
    assert_eq!(
        answer(Err("`systemctl` was ended by a signal")),
        Err("`systemctl` was ended by a signal".into())
    );
}

/// `enable` records a restore as pending only when it was surely not enabled.
#[test]
fn enable_records_no_pending_restore_on_doubt() {
    for (state, recorded) in [
        ("disabled", true),
        ("enabled-runtime", true),
        ("static", false),
    ] {
        let mut host = Host::new(ServiceManager::Systemd);
        enable(&host).unwrap();
        host.log.borrow_mut().clear();
        host.enabled_answer = Ok(state.into());
        let report = enable(&host).unwrap();
        // A state that cannot be read is said, not swallowed.
        assert_eq!(
            report.notes.iter().any(|note| note.contains("is-enabled")),
            state == "static",
            "{state}: {:?}",
            report.notes
        );
        assert_eq!(
            host.entries()
                .iter()
                .any(|entry| entry == "record restore pending"),
            recorded,
            "{state}: {:?}",
            host.entries()
        );
    }
}

/// OpenRC orders only within a runlevel: an nftables service of the default
/// runlevel would flush the restored table.
#[test]
fn enable_warns_when_nftables_would_start_after_the_restore() {
    let host = Host::new(ServiceManager::OpenRc);
    host.links
        .borrow_mut()
        .insert("/etc/runlevels/default/nftables".into());
    let report = enable(&host).unwrap();
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("flush ruleset")),
        "{:?}",
        report.notes
    );
    let clean = enable(&Host::new(ServiceManager::OpenRc)).unwrap();
    assert!(clean.notes.iter().all(|note| !note.contains("flush")));
}

/// `enable` never changes the firewall: the restore unit is only enabled for
/// the next boot, never started, and nothing runs nft. Starting it would load
/// a stored plan with no confirmation deadline and no rollback.
#[test]
fn enable_never_starts_the_restore_unit_and_never_invokes_nft() {
    for manager in [ServiceManager::Systemd, ServiceManager::OpenRc] {
        for docker_sync in [false, true] {
            let mut host = Host::new(manager);
            host.docker_sync = Ok(docker_sync);
            // A first run and a repeat, as after an upgrade.
            enable(&host).unwrap();
            let report = enable(&host).unwrap();

            for entry in host.entries() {
                let words = entry.split(' ').collect::<Vec<_>>();
                let starts_restore = match words.as_slice() {
                    ["systemctl", verb, .., "manyfw-restore.service"] => {
                        !matches!(*verb, "enable" | "is-enabled") || words.contains(&"--now")
                    }
                    ["rc-service", "manyfw-restore", ..] => true,
                    _ => false,
                };
                assert!(!starts_restore, "{manager:?}: {entry}");
                assert!(
                    !matches!(words[0], "nft" | "delete"),
                    "{manager:?}: {entry}"
                );
            }
            assert!(
                states(&report).contains(&("manyfw-restore", "enabled_for_next_boot")),
                "{manager:?}"
            );
            assert!(
                report
                    .notes
                    .iter()
                    .any(|note| note.contains("next boot")
                        && note.contains("only by `manyfw apply`")),
                "{:?}",
                report.notes
            );
        }
    }
}

#[test]
fn a_worker_that_dies_after_its_restart_is_not_reported_active() {
    let host = Host::new(ServiceManager::Systemd);
    host.active_answers.set(2);
    let error = enable(&host).unwrap_err();
    assert!(error.contains("manyfw-recovery failed"), "{error}");
}

#[test]
fn an_apply_killed_before_arming_blocks_neither_command() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.unstarted = vec!["mfw-cut".into()];
    enable(&host).unwrap();
    host.failed_unstarted.set(false);
    disable(&host).unwrap();
}

#[test]
fn enable_says_when_the_boot_restore_would_refuse() {
    let mut host = Host::new(ServiceManager::Systemd);
    host.restore_blocker = Some(RestoreRefusal {
        kind: RestoreBlock::LatestConfirmationUnknown,
        reason: "cannot determine the latest confirmed transaction".into(),
    });

    let report = enable(&host).unwrap();

    // Named, with the reason and the remedy, and the units enabled anyway.
    assert_eq!(report.status, "enabled_restore_blocked");
    let blocker = report.restore_blocker.as_ref().unwrap();
    assert_eq!(blocker.state, "latest_confirmation_unknown");
    assert!(blocker.details[0].contains("cannot determine"));
    assert!(blocker.details[1].contains("manyfw confirm"));
    assert!(blocker.details[1].contains("manyfw status"));
    assert_eq!(
        states(&report),
        [
            ("manyfw-recovery", "enabled_and_active"),
            ("manyfw-restore", "enabled_for_next_boot"),
        ]
    );
    assert!(host.file(RESTORE_SERVICE).is_some());
    assert!(report.notes.iter().any(|note| note.contains("will REFUSE")));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["restore_blocker"]["state"],
        "latest_confirmation_unknown"
    );

    // A failure elsewhere does not hide it.
    host.failing = vec!["systemctl is-enabled --quiet manyfw-restore.service"];
    let error = enable(&host).unwrap_err();
    assert!(error.contains("latest_confirmation_unknown"), "{error}");

    let report = enable(&Host::new(ServiceManager::Systemd)).unwrap();
    assert_eq!(report.status, "enabled");
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("restore_blocker").is_none());
}

/// The status the `manyfw enable` process ends with: this test runs itself as
/// a child, which finishes an `enable` against a fake host.
#[test]
fn a_blocked_enable_ends_the_process_with_status_one() {
    const CHILD: &str = "MANYFW_TEST_ENABLE_EXIT";
    const NAME: &str = "service::tests::a_blocked_enable_ends_the_process_with_status_one";
    if let Ok(mode) = std::env::var(CHILD) {
        let mut host = Host::new(ServiceManager::Systemd);
        host.restore_blocker = (mode == "blocked").then(|| RestoreRefusal {
            kind: RestoreBlock::ConfirmedArtifactUnusable,
            reason: "why".into(),
        });
        if mode == "cycle" {
            host.inspections = RefCell::new([Ok(analysis(CYCLE_255))].into());
        }
        if mode == "dropped" {
            let lines = deleting(RESTORE_START, "other.service/stop");
            host.inspections = RefCell::new([Ok(analysis(&lines))].into());
        }
        finish_enable(&enable(&host).unwrap()).unwrap();
        return;
    }
    for (mode, code) in [("blocked", 1), ("cycle", 1), ("dropped", 1), ("clear", 0)] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, mode)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{mode}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.contains("ERROR: confirmed_artifact_unusable: why"),
            mode == "blocked",
            "{stderr}"
        );
        assert_eq!(
            stderr.contains("ERROR: restore_ordering_cycle: "),
            mode == "cycle",
            "{stderr}"
        );
        assert_eq!(
            stderr.contains("ERROR: restore_job_dropped: "),
            mode == "dropped",
            "{stderr}"
        );
    }
}

/// Every refusal the boot restore is known to make is named, with its remedy,
/// and makes the command exit non-zero with the units installed.
#[test]
fn enable_names_every_known_boot_restore_refusal() {
    for kind in [
        RestoreBlock::RecoverySemanticsMismatch,
        RestoreBlock::ConfirmedRecordUnusable,
        RestoreBlock::ConfirmedArtifactUnusable,
        RestoreBlock::RecoveryArmInvalid,
    ] {
        let mut host = Host::new(ServiceManager::Systemd);
        host.restore_blocker = Some(RestoreRefusal {
            kind,
            reason: "why".into(),
        });

        let report = enable(&host).unwrap();

        assert_eq!(report.status, "enabled_restore_blocked", "{kind:?}");
        let blocker = report.restore_blocker.unwrap();
        assert_eq!(blocker.state, kind.state());
        assert_eq!(blocker.details, ["why", kind.remedy()]);
        assert!(host.file(RESTORE_SERVICE).is_some());

        host.failing = vec!["systemctl is-enabled --quiet manyfw-restore.service"];
        let error = enable(&host).unwrap_err();
        assert!(
            error.contains(&format!("{}: why; {}", kind.state(), kind.remedy())),
            "{error}"
        );
    }
}

/// No Apply can start between the pending check and the restart of the
/// recovery supervisor.
#[test]
fn enable_holds_the_transaction_lock_from_the_pending_check_to_the_end() {
    let host = Host::new(ServiceManager::Systemd);
    enable(&host).unwrap();
    assert_eq!(*host.checked_locked.borrow(), [true]);
    let entries = host.entries();
    assert_eq!(entries.first().map(String::as_str), Some("lock"));
    // Only the read-only cycle check follows the unlock.
    assert_eq!(
        &entries[entries.len() - 3..],
        ["unlock", UNIT_PATH_QUERY, VERIFY]
    );
    assert_eq!(entries.iter().filter(|entry| *entry == "unlock").count(), 1);

    let mut host = Host::new(ServiceManager::Systemd);
    host.lock_held_elsewhere = true;
    let error = enable(&host).unwrap_err();
    assert!(error.contains("another operation"), "{error}");
    assert!(error.contains("nothing was changed"), "{error}");
    assert!(host.entries().is_empty(), "{:?}", host.entries());
}

/// A scratch directory for the live file writer.
struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("manyfw-service-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The live writer never writes through a symlink, in the unit's place or in
/// its temporary file's, and a linked unit is not read.
#[test]
fn the_live_file_access_never_follows_a_symlink() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new("symlink");
    let target = scratch.0.join("target");
    std::fs::write(&target, "untouched").unwrap();
    let unit = scratch.0.join("manyfw-recovery.service");

    symlink(&target, &unit).unwrap();
    let error = LiveSystem.read_file(&unit).unwrap_err();
    assert!(error.contains("not a regular file"), "{error}");
    LiveSystem.write_file(&unit, "unit", 0o644).unwrap();
    assert!(std::fs::symlink_metadata(&unit).unwrap().is_file());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");

    let temporary = unit.with_extension(format!("manyfw-tmp-{}", std::process::id()));
    symlink(&target, &temporary).unwrap();
    assert!(LiveSystem.write_file(&unit, "again", 0o644).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    assert_eq!(std::fs::read_to_string(&unit).unwrap(), "unit");
}

/// `enable` promises no restore when nothing is confirmed, and only that the
/// stored records are usable when something is.
#[test]
fn enable_says_what_the_next_boot_can_restore() {
    let next_boot = |confirmed| {
        let mut host = Host::new(ServiceManager::Systemd);
        host.confirmed = confirmed;
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled");
        report
            .notes
            .into_iter()
            .find(|note| note.contains("next boot"))
            .unwrap()
    };
    let none = next_boot(false);
    assert!(none.starts_with("no policy is confirmed yet: nothing will be restored"));
    assert!(none.contains("until a policy is applied and confirmed"));
    let stored = next_boot(true);
    assert!(stored.starts_with("the stored records of the latest confirmed policy are usable"));
    for checked in ["kernel versions", "the live table", "foreign rules"] {
        assert!(stored.contains(checked), "{checked}");
    }
    assert!(stored.contains("`manyfw status` after the boot"));
    for note in [none, stored] {
        assert!(note.contains("only by `manyfw apply`"), "{note}");
    }
}

const VERIFY: &str = "systemd-analyze verify --man=no default.target";
const UNIT_PATH_QUERY: &str = "systemctl show --property=UnitPath";

/// What `systemctl show --property=UnitPath` printed on a booted systemd 259.
const UNIT_PATHS: &str = "UnitPath=/etc/systemd/system.control \
/run/systemd/system.control /run/systemd/transient /run/systemd/generator.early \
/etc/systemd/system /etc/systemd/system.attached /run/systemd/system \
/run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system \
/usr/lib/systemd/system /run/systemd/generator.late\n";

/// The job `systemd-analyze verify` is about to create, logged before it tries.
const CREATING: &str = "graphical.target: Creating graphical.target/start job\n";

/// The job of the boot restore in the computed transaction.
const RESTORE_JOB: &str =
    "manyfw-restore.service: Installed new job manyfw-restore.service/start as 92\n";

/// The job of the recovery supervisor in the computed transaction.
const RECOVERY_JOB: &str =
    "manyfw-recovery.service: Installed new job manyfw-recovery.service/start as 93\n";

/// The job asked for, enqueued: the transaction was computed.
const ENQUEUED: &str = "graphical.target: Enqueued job graphical.target/start as 1\n";

/// What `systemd-analyze verify` writes to stderr with debug logging when it
/// computes the transaction: whatever it has to say, then the installed and
/// enqueued jobs.
fn analysis(lines: &str) -> String {
    format!("{CREATING}{lines}{RESTORE_JOB}{RECOVERY_JOB}{ENQUEUED}")
}

/// A computed transaction that has no job for the restore.
fn without_restore(lines: &str) -> String {
    format!("{CREATING}{lines}{RECOVERY_JOB}{ENQUEUED}")
}

/// The same when it cannot: systemd 255 and 259 log
/// `Failed to create %s/start: %s`.
fn failed_analysis(lines: &str, reason: &str) -> String {
    format!(
        "{CREATING}{lines}graphical.target: Failed to create graphical.target/start: {reason}\n"
    )
}

/// systemd 255's form, one line per member. The first and the last line are
/// the ones KVM run 51630276585 logged; the chain between them is a
/// reconstruction of the stock image's own cycle.
const CYCLE_255: &str = "\
network-pre.target: Found ordering cycle on manyfw-restore.service/start
network-pre.target: Found dependency on firewalld.service/start
network-pre.target: Found dependency on sysinit.target/start
network-pre.target: Found dependency on cloud-init.service/start
network-pre.target: Found dependency on network-pre.target/start
network-pre.target: Job manyfw-restore.service/start deleted to break ordering cycle starting with network-pre.target/start
";

/// The same stock image's cycle where systemd names no ManyFW unit.
const CYCLE_FOREIGN: &str = "\
network-pre.target: Found ordering cycle on firewalld.service/start
network-pre.target: Found dependency on sysinit.target/start
network-pre.target: Found dependency on cloud-init.service/start
network-pre.target: Found dependency on network-pre.target/start
network-pre.target: Job firewalld.service/start deleted to break ordering cycle starting with network-pre.target/start
";

/// systemd 259's form, one line per cycle, as it printed for test units.
const CYCLE_259: &str = "\
c.service: Found ordering cycle: a.service/start after manyfw-recovery.service/start after c.service/start - after a.service
c.service: Job a.service/start deleted to break ordering cycle starting with c.service/start
";

fn inspecting(inspections: impl IntoIterator<Item = Result<String, String>>) -> Host {
    let mut host = Host::new(ServiceManager::Systemd);
    host.inspections = RefCell::new(inspections.into_iter().collect());
    host
}

fn runs(host: &Host) -> usize {
    host.entries().iter().filter(|e| *e == VERIFY).count()
}

#[test]
fn enable_reports_a_boot_ordering_cycle_through_the_restore() {
    let host = inspecting([Ok(analysis(CYCLE_255))]);

    let report = enable(&host).unwrap();

    assert_eq!(report.status, "enabled_restore_blocked");
    assert!(report.restore_blocker.is_none(), "the storage is fine");
    let json = serde_json::to_value(&report).unwrap();
    let found = &json["restore_ordering_cycle"];
    assert_eq!(found["state"], "restore_ordering_cycle");
    assert_eq!(
        found["cycles"],
        serde_json::json!([{
            "members": [
                "manyfw-restore.service/start",
                "firewalld.service/start",
                "sysinit.target/start",
                "cloud-init.service/start",
                "network-pre.target/start",
            ],
            "deleted_jobs": ["manyfw-restore.service/start"],
        }])
    );
    let details = &report.restore_ordering_cycle.as_ref().unwrap().details;
    assert!(details[0].contains("deleted jobs: manyfw-restore.service/start"));
    for words in [
        "may skip the boot restore or another unit",
        "cannot fix a cycle between other units",
        UNREACHABLE,
        "journalctl -b | grep 'ordering cycle'",
        "not_run_this_boot",
    ] {
        assert!(details[1].contains(words), "{words}: {}", details[1]);
    }
    // Installed and enabled all the same.
    assert_eq!(
        states(&report)[1],
        ("manyfw-restore", "enabled_for_next_boot")
    );
    assert!(host.file(RESTORE_SERVICE).is_some());
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("may skip the restore at the next boot"))
    );
    assert_eq!(runs(&host), 1);
    let (environment, timeout) = host.inspected.borrow()[0].clone();
    assert!(environment.contains(&("SYSTEMD_LOG_LEVEL".into(), "debug".into())));
    assert!(environment.contains(&("SYSTEMD_LOG_TARGET".into(), "console".into())));
    assert!(timeout > Duration::ZERO && timeout <= Duration::from_secs(30));
}

/// Both formats, the recovery supervisor, and a storage refusal beside it.
#[test]
fn enable_reports_a_cycle_through_the_recovery_supervisor_beside_a_blocker() {
    let mut host = inspecting([Ok(analysis(CYCLE_259))]);
    host.restore_blocker = Some(RestoreRefusal {
        kind: RestoreBlock::RecoveryArmInvalid,
        reason: "why".into(),
    });

    let report = enable(&host).unwrap();

    assert_eq!(
        report.restore_blocker.as_ref().unwrap().state,
        "recovery_arm_invalid"
    );
    let cycle = &report.restore_ordering_cycle.as_ref().unwrap().cycles[0];
    assert_eq!(
        cycle.members,
        [
            "a.service/start",
            "manyfw-recovery.service/start",
            "c.service/start"
        ]
    );
    assert_eq!(cycle.deleted_jobs, ["a.service/start"]);
    assert!(report.notes.iter().any(|note| note.contains("will REFUSE")));
}

/// systemd reports one cycle at a time and picks which job to delete at
/// random: one run naming only other units does not clear ManyFW's.
#[test]
fn enable_looks_again_when_only_other_units_cycles_were_reported() {
    let host = inspecting([
        Ok(analysis(CYCLE_FOREIGN)),
        Ok(analysis(CYCLE_FOREIGN)),
        Ok(analysis(CYCLE_255)),
    ]);
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
    assert_eq!(report.restore_ordering_cycle.unwrap().cycles.len(), 1);
    assert_eq!(runs(&host), 3);
}

#[test]
fn a_cycle_between_other_units_is_noted_and_blocks_nothing() {
    let host = inspecting(std::iter::repeat_with(|| Ok(analysis(CYCLE_FOREIGN))).take(20));

    let report = enable(&host).unwrap();

    assert_eq!(report.status, "enabled");
    assert!(report.restore_ordering_cycle.is_none());
    assert_eq!(runs(&host), 8, "bounded");
    let note = report
        .notes
        .iter()
        .find(|note| note.contains("ordering cycle between other units"))
        .unwrap();
    assert!(note.contains("firewalld.service/start"), "{note}");
    assert!(note.contains("does not prove"), "{note}");
    assert!(note.contains(UNREACHABLE), "{note}");
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("restore_ordering_cycle").is_none());
}

#[test]
fn a_boot_without_a_cycle_is_clean_after_one_run() {
    // Unrelated warnings are not cycles.
    let warnings = analysis("foo.service: Command /nonexistent is not executable\n");
    for answer in [analysis(""), warnings] {
        let host = inspecting([Ok(answer)]);
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled");
        assert!(report.restore_ordering_cycle.is_none());
        assert!(report.notes.iter().all(|note| !note.contains("cycle")));
        assert_eq!(runs(&host), 1);
    }
}

#[test]
fn a_cycle_check_that_cannot_run_is_only_a_note() {
    let masked = failed_analysis(
        "graphical.target: Cannot add dependency job to transaction, deleting job graphical.target/start again: Unit a.service is masked.\n",
        "Unit a.service is masked.",
    );
    // Another unit's cycle does not hide that the computation failed.
    let cyclic = failed_analysis(
        "b.service: Found ordering cycle: a.service/start after b.service/start - after a.service\nb.service: Unable to break cycle starting with b.service/start\n",
        "Transaction order is cyclic. See system logs for details.",
    );
    for answer in [
        Err("cannot run systemd-analyze: No such file or directory".to_owned()),
        Err("`systemd-analyze` did not finish within 30s".to_owned()),
        Ok("\u{0}\u{1}not systemd".to_owned()),
        Ok(String::new()),
        Err("`systemd-analyze` was ended by a signal".to_owned()),
        Ok(masked),
        Ok(cyclic),
        // It stopped before it could enqueue the job.
        Ok(CREATING.to_owned()),
        // A success line beside a failure one is not a success.
        Ok(analysis(
            "graphical.target: Failed to create graphical.target/start: Unit a.service is masked.\n",
        )),
    ] {
        let host = inspecting([answer.clone()]);
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled", "{answer:?}");
        assert!(report.restore_ordering_cycle.is_none());
        assert!(
            report
                .notes
                .iter()
                .any(|note| note.contains("ordering cycle check could not run")),
            "{answer:?}: {:?}",
            report.notes
        );
        assert_eq!(runs(&host), 1);
    }
}

/// A cycle systemd cannot break fails the computation and still names the
/// restore.
#[test]
fn an_unbreakable_cycle_through_the_restore_is_reported() {
    let log = failed_analysis(
        "network-pre.target: Found ordering cycle: firewalld.service/start after manyfw-restore.service/start - after firewalld.service\nnetwork-pre.target: Unable to break cycle starting with network-pre.target/start\n",
        "Transaction order is cyclic. See system logs for details.",
    );
    let report = enable(&inspecting([Ok(log)])).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
}

const CYCLE_DOCKER_SYNC: &str = "\
manyfw-docker-sync.service: Found ordering cycle: docker.service/start after manyfw-docker-sync.service/start - after docker.service
manyfw-docker-sync.service: Job docker.service/start deleted to break ordering cycle starting with manyfw-docker-sync.service/start
";

/// docker-sync skipped at boot leaves `docker:` sources unadmitted; the
/// restore is not in that cycle, so nothing is blocked.
#[test]
fn a_cycle_through_docker_sync_alone_has_its_own_note() {
    let host = inspecting(std::iter::repeat_with(|| Ok(analysis(CYCLE_DOCKER_SYNC))).take(20));
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled");
    assert!(report.restore_ordering_cycle.is_none());
    assert_eq!(runs(&host), 8, "the restore may be in another cycle");
    let note = report
        .notes
        .iter()
        .find(|note| note.contains("ordering cycle through manyfw-docker-sync.service"))
        .unwrap();
    assert!(note.contains("docker.service/start"), "{note}");
    assert!(note.contains("`docker:` sources"), "{note}");
    assert!(
        report
            .notes
            .iter()
            .all(|note| !note.contains("between other units")),
        "{:?}",
        report.notes
    );

    // A later run naming the restore blocks, with every ManyFW cycle of it.
    let both = format!("{CYCLE_DOCKER_SYNC}{CYCLE_255}");
    let host = inspecting([Ok(analysis(CYCLE_DOCKER_SYNC)), Ok(analysis(&both))]);
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
    assert_eq!(report.restore_ordering_cycle.unwrap().cycles.len(), 2);
}

/// The notes of a report that contain `words`, and there must be one.
fn note_with<'a>(report: &'a ServiceReport, words: &str) -> &'a str {
    report
        .notes
        .iter()
        .find(|note| note.contains(words))
        .unwrap_or_else(|| panic!("{words}: {:?}", report.notes))
}

/// What the KVM suite fails a systemd guest for.
fn assert_no_forbidden_words(note: &str) {
    for words in [
        "ordering cycle check could not run",
        "the boot transaction does not include manyfw-restore.service",
    ] {
        assert!(!note.contains(words), "{note}");
    }
}

/// A later run that fails does not undo what an earlier one showed, and is
/// named.
#[test]
fn a_failed_later_run_keeps_the_foreign_cycle_note() {
    for (answer, why) in [
        (Err("boom".into()), "boom"),
        (
            Ok(CREATING.to_owned()),
            "did not report the boot transaction",
        ),
        (
            Ok(failed_analysis("", "Unit a.service is masked.")),
            "Unit a.service is masked.",
        ),
    ] {
        let host = inspecting([Ok(analysis(CYCLE_FOREIGN)), answer]);
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled");
        note_with(&report, "ordering cycle between other units");
        let stopped = note_with(&report, "stopped after 1 computed run(s) of at most 8");
        assert!(stopped.contains(why), "{stopped}");
        assert_no_forbidden_words(stopped);
        assert_eq!(runs(&host), 2);
    }
    // All runs made: nothing to say of one that stopped.
    let host = inspecting([Ok(analysis(CYCLE_FOREIGN))]);
    let report = enable(&host).unwrap();
    assert!(
        report
            .notes
            .iter()
            .all(|note| !note.contains("stopped after"))
    );
}

/// The count of a cycle note is of computed runs, cyclic or not.
#[test]
fn a_cycle_note_counts_the_computed_runs() {
    for cycles in [CYCLE_FOREIGN, CYCLE_DOCKER_SYNC] {
        // The other seven runs find no cycle.
        let host = inspecting([Ok(analysis(cycles))]);
        let report = enable(&host).unwrap();
        let note = note_with(&report, "ordering cycle");
        assert!(note.contains("by a cycle in 8 run(s)"), "{note}");
        assert_eq!(runs(&host), 8);
    }
}

const ABSENT: &str =
    "the boot transaction does not include manyfw-restore.service: it will not run at boot";

/// The last note says what the next boot does.
fn last_note(report: &ServiceReport) -> &str {
    report.notes.last().unwrap()
}

/// A computed transaction without the restore is its own finding, not a check
/// that could not run, and what it says about cycles is kept. The last note
/// then promises no restore.
#[test]
fn a_transaction_without_the_restore_says_it_will_not_run() {
    for (lines, seen) in [
        ("", "seen in 1 of 1 run(s)"),
        (CYCLE_FOREIGN, "seen in 8 of 8 run(s)"),
    ] {
        for confirmed in [false, true] {
            let answer = Ok(without_restore(lines));
            let mut host = inspecting(std::iter::repeat_with(|| answer.clone()).take(20));
            host.confirmed = confirmed;
            let report = enable(&host).unwrap();
            assert_eq!(report.status, "enabled");
            let said = |words: &str| report.notes.iter().filter(|n| n.contains(words)).count();
            assert_eq!(said(ABSENT), 1, "{:?}", report.notes);
            assert_eq!(said(seen), 1, "{:?}", report.notes);
            assert_eq!(said("could not run"), 0, "{:?}", report.notes);
            assert_eq!(
                said("ordering cycle between other units"),
                usize::from(!lines.is_empty()),
                "{:?}",
                report.notes
            );
            assert_eq!(runs(&host), if lines.is_empty() { 1 } else { 8 });
            let last = last_note(&report);
            assert!(
                last.contains("is not expected to run at the next boot"),
                "{last}"
            );
            assert!(!last.contains("still checks"), "{last}");
            assert_eq!(
                last.contains("no policy is confirmed yet"),
                !confirmed,
                "{last}"
            );
        }
    }
}

/// Seen in some runs only, it is worded as that.
#[test]
fn a_transaction_without_the_restore_in_some_runs_says_it_may_not_run() {
    let without = without_restore(CYCLE_FOREIGN);
    for first_lacks in [true, false] {
        let first = if first_lacks {
            without.clone()
        } else {
            analysis(CYCLE_FOREIGN)
        };
        let second = if first_lacks {
            analysis(CYCLE_FOREIGN)
        } else {
            without.clone()
        };
        let mut answers = vec![Ok(first), Ok(second)];
        answers.extend(std::iter::repeat_with(|| Ok(analysis(CYCLE_FOREIGN))).take(6));
        let mut host = inspecting(answers);
        host.confirmed = true;
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled");
        let note = report
            .notes
            .iter()
            .find(|note| {
                note.contains("the boot transaction does not include manyfw-restore.service")
            })
            .unwrap();
        assert!(note.contains("in 1 of 8 run(s)"), "{note}");
        assert!(note.contains("may not run at boot"), "{note}");
        assert!(!note.contains("will not run"), "{note}");
        let last = last_note(&report);
        assert!(last.contains("may not run at the next boot"), "{last}");
        assert!(!last.contains("not expected"), "{last}");
    }
}

/// A restore that is left out and whose storage would refuse it anyway: the
/// last note says both.
#[test]
fn an_absent_restore_beside_a_storage_refusal() {
    let mut host = inspecting([Ok(without_restore(""))]);
    host.restore_blocker = Some(RestoreRefusal {
        kind: RestoreBlock::RecoveryArmInvalid,
        reason: "why".into(),
    });
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
    let last = last_note(&report);
    assert!(
        last.contains("not expected to run at the next boot"),
        "{last}"
    );
    assert!(last.contains("would refuse"), "{last}");
}

fn deleting(job: &str, required: &str) -> String {
    let (unit, _) = job.split_once('/').unwrap();
    format!("{unit}: Deleting job {job} as dependency of job {required}\n")
}

const RESTORE_START: &str = "manyfw-restore.service/start";

/// Deleting a job takes the jobs that require it along. After a cycle's
/// deleted job, directly or through others, that is the cycle's doing.
/// `CYCLE_FOREIGN` deletes firewalld's job.
#[test]
fn a_restore_job_dropped_along_with_a_cycles_job_is_that_cycle() {
    let direct = deleting(RESTORE_START, "firewalld.service/start");
    let chain = format!(
        "{}{}",
        deleting("x.service/start", "firewalld.service/start"),
        deleting(RESTORE_START, "x.service/start"),
    );
    for lines in [direct, chain] {
        let log = format!("{CREATING}{CYCLE_FOREIGN}{lines}{ENQUEUED}");
        let report = enable(&inspecting([Ok(log)])).unwrap();
        assert_eq!(report.status, "enabled_restore_blocked", "{lines}");
        assert!(report.restore_job_dropped.is_none(), "{lines}");
        let cycles = report.restore_ordering_cycle.unwrap().cycles;
        assert_eq!(cycles.len(), 1);
        assert_eq!(
            cycles[0].deleted_jobs,
            ["firewalld.service/start", RESTORE_START],
            "{lines}"
        );
    }
}

/// Anything else that drops the job (systemd prints the same line when it
/// resolves conflicting jobs) blocks as what it is, not as a cycle.
#[test]
fn a_restore_job_dropped_for_another_reason_is_not_called_a_cycle() {
    let unrelated = deleting(RESTORE_START, "other.service/stop");
    let recovery = deleting("manyfw-recovery.service/start", "other.service/stop");
    for (lines, job) in [
        (unrelated.clone(), RESTORE_START),
        // Beside a cycle that did not delete what it depended on.
        (format!("{CYCLE_FOREIGN}{unrelated}"), RESTORE_START),
        (recovery, "manyfw-recovery.service/start"),
    ] {
        let log = format!("{CREATING}{lines}{ENQUEUED}");
        let report = enable(&inspecting([Ok(log)])).unwrap();
        assert_eq!(report.status, "enabled_restore_blocked", "{lines}");
        assert!(report.restore_ordering_cycle.is_none(), "{lines}");
        let json = serde_json::to_value(&report).unwrap();
        let dropped = &json["restore_job_dropped"];
        assert_eq!(dropped["state"], "restore_job_dropped");
        assert_eq!(dropped["jobs"], serde_json::json!([job]));
        let details = &report.restore_job_dropped.as_ref().unwrap().details;
        assert!(details[0].contains("other.service/stop"), "{}", details[0]);
        for detail in details {
            assert!(!detail.contains("through a ManyFW unit"), "{detail}");
        }
        assert!(details[1].contains("no ordering cycle"), "{}", details[1]);
        let last = last_note(&report);
        assert!(last.contains("see restore_job_dropped"), "{last}");
        assert!(!last.contains("ordering cycle runs"), "{last}");
    }

    // The cycles of the run that dropped it are noted, after earlier ones'.
    let docker_sync = format!("{CYCLE_DOCKER_SYNC}{unrelated}");
    let foreign = format!("{CYCLE_FOREIGN}{unrelated}");
    for (log, words, deleted) in [
        (
            foreign,
            "ordering cycle between other units",
            "firewalld.service/start",
        ),
        (
            docker_sync,
            "ordering cycle through manyfw-docker-sync.service",
            "docker.service/start",
        ),
    ] {
        let report = enable(&inspecting([Ok(analysis(&log))])).unwrap();
        let note = note_with(&report, words);
        assert!(note.contains(deleted), "{note}");
        assert!(note.contains("by a cycle in 1 run(s)"), "{note}");
    }

    // Both in one run: a cycle through the restore and another job's drop.
    let both = format!(
        "{CYCLE_255}{}",
        deleting("manyfw-recovery.service/start", "other.service/stop")
    );
    let report = enable(&inspecting([Ok(analysis(&both))])).unwrap();
    assert!(report.restore_ordering_cycle.is_some());
    assert!(report.restore_job_dropped.is_some());

    // Another unit dropped that way is not the restore's.
    let other = deleting("a.service/start", "b.service/start");
    let report = enable(&inspecting([Ok(analysis(&other))])).unwrap();
    assert_eq!(report.status, "enabled");
    assert!(report.restore_job_dropped.is_none());
    assert!(report.notes.iter().all(|note| !note.contains("cycle")));
}

#[test]
fn a_dropped_job_blocks_after_earlier_runs() {
    let unrelated = deleting(RESTORE_START, "other.service/stop");
    let host = inspecting([
        Ok(without_restore(CYCLE_FOREIGN)),
        Ok(analysis(CYCLE_FOREIGN)),
        Ok(analysis(&unrelated)),
    ]);
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
    assert!(report.restore_ordering_cycle.is_none());
    assert!(report.restore_job_dropped.is_some());
    assert_eq!(runs(&host), 3);
    let note = note_with(&report, "ordering cycle between other units");
    assert!(note.contains("by a cycle in 3 run(s)"), "{note}");
    // The blocking run is not one the restore's absence is counted over.
    let note = note_with(&report, "the boot transaction does not include");
    assert!(note.contains("in 1 of 2 run(s)"), "{note}");
}

/// Each cycle gets the jobs that went with its own deleted one.
#[test]
fn two_cycles_in_one_log_each_keep_their_own_dependents() {
    let cycle = |deleted: &str, start: &str| {
        format!(
            "{start}: Found ordering cycle on {deleted}/start\n{start}: Found dependency on {start}/start\n{start}: Job {deleted}/start deleted to break ordering cycle starting with {start}/start\n"
        )
    };
    let lines = format!(
        "{}{}{}{}",
        cycle("firewalld.service", "a.target"),
        deleting(RESTORE_START, "firewalld.service/start"),
        cycle("dbus.service", "b.target"),
        deleting("manyfw-recovery.service/start", "dbus.service/start"),
    );
    let report = enable(&inspecting([Ok(analysis(&lines))])).unwrap();
    assert!(report.restore_job_dropped.is_none());
    let cycles = report.restore_ordering_cycle.unwrap().cycles;
    let deleted: Vec<_> = cycles.iter().map(|cycle| &cycle.deleted_jobs).collect();
    assert_eq!(
        deleted,
        [
            &vec!["firewalld.service/start", RESTORE_START],
            &vec!["dbus.service/start", "manyfw-recovery.service/start"],
        ]
    );
}

/// The line systemd logs when it resolves conflicting jobs of a unit.
fn conflicting(unit: &str, deleted: &str) -> String {
    format!(
        "{unit}: Fixing conflicting jobs {unit}/start,{unit}/stop by deleting job {unit}/{deleted}\n"
    )
}

/// Conflict resolution removes a job itself, with no dependency line.
#[test]
fn a_boot_job_deleted_to_resolve_conflicting_jobs_blocks() {
    for unit in ["manyfw-restore.service", "manyfw-recovery.service"] {
        let log = format!("{CREATING}{}{ENQUEUED}", conflicting(unit, "start"));
        let report = enable(&inspecting([Ok(log)])).unwrap();
        assert_eq!(report.status, "enabled_restore_blocked", "{unit}");
        assert!(report.restore_ordering_cycle.is_none());
        let dropped = report.restore_job_dropped.unwrap();
        assert_eq!(dropped.jobs, [format!("{unit}/start")]);
        assert!(
            dropped.details[0].contains("conflicting jobs"),
            "{}",
            dropped.details[0]
        );
    }
    // A stop job, or another unit's job, is not the boot job.
    for lines in [
        conflicting("manyfw-restore.service", "stop"),
        conflicting("a.service", "start"),
    ] {
        let report = enable(&inspecting([Ok(analysis(&lines))])).unwrap();
        assert_eq!(report.status, "enabled", "{lines}");
        assert!(report.restore_job_dropped.is_none());
    }
}

/// Without the supervisor a pending transaction is not rolled back at boot:
/// said like the restore's absence, without changing the last note.
#[test]
fn a_transaction_without_the_supervisor_says_that_nothing_rolls_back_at_boot() {
    const SUPERVISOR: &str = "the boot transaction does not include manyfw-recovery.service";
    let without = format!("{CREATING}{RESTORE_JOB}{ENQUEUED}");
    let host = inspecting([Ok(without.clone())]);
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled");
    let note = note_with(&report, SUPERVISOR);
    assert!(note.contains("will not run at boot"), "{note}");
    assert!(
        note.contains("pending transaction is not rolled back"),
        "{note}"
    );
    assert!(note.contains("seen in 1 of 1 run(s)"), "{note}");
    assert_no_forbidden_words(note);
    assert!(last_note(&report).contains("no policy is confirmed yet"));
    assert!(!last_note(&report).contains("may not run"));

    let cyclic = format!("{CREATING}{CYCLE_FOREIGN}{RESTORE_JOB}{ENQUEUED}");
    let report = enable(&inspecting([Ok(cyclic)])).unwrap();
    let note = note_with(&report, SUPERVISOR);
    assert!(note.contains("in 1 of 8 run(s)"), "{note}");
    assert!(note.contains("may not run at boot"), "{note}");
    assert!(!note.contains("will not run"), "{note}");

    // Both absent: a note each.
    let neither = format!("{CREATING}{ENQUEUED}");
    let report = enable(&inspecting([Ok(neither)])).unwrap();
    note_with(&report, ABSENT);
    note_with(&report, SUPERVISOR);
}

/// What earlier runs showed is still said when a later one blocks.
#[test]
fn a_blocker_keeps_the_notes_of_earlier_runs() {
    for (earlier, words) in [
        (CYCLE_FOREIGN, "ordering cycle between other units"),
        (
            CYCLE_DOCKER_SYNC,
            "ordering cycle through manyfw-docker-sync.service",
        ),
    ] {
        let host = inspecting([Ok(analysis(earlier)), Ok(analysis(CYCLE_255))]);
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled_restore_blocked");
        let note = report
            .notes
            .iter()
            .find(|note| note.contains(words))
            .unwrap();
        assert!(note.contains("1 earlier run(s)"), "{note}");
    }
    let without = without_restore(CYCLE_FOREIGN);
    let report = enable(&inspecting([Ok(without), Ok(analysis(CYCLE_255))])).unwrap();
    let note = report
        .notes
        .iter()
        .find(|note| note.contains("the boot transaction does not include"))
        .unwrap();
    // A later run had it, so it is not said flatly.
    assert!(note.contains("may not run at boot"), "{note}");
}

/// PID 1's search path holds what its generators wrote. Handed to `verify`
/// with no trailing colon, which would append the test manager's own,
/// empty, generator directories.
#[test]
fn verify_reads_the_running_managers_unit_search_path() {
    let host = Host::new(ServiceManager::Systemd);
    enable(&host).unwrap();
    let (environment, _) = host.inspected.borrow()[0].clone();
    let path = &environment
        .iter()
        .find(|(name, _)| name == "SYSTEMD_UNIT_PATH")
        .unwrap()
        .1;
    let listed = UNIT_PATHS.trim_end().strip_prefix("UnitPath=").unwrap();
    assert_eq!(listed.split(' ').count(), 12);
    assert_eq!(path, &listed.replace(' ', ":"));
    assert!(!path.ends_with(':'));
}

#[test]
fn without_the_generated_units_in_the_search_path_nothing_is_cleared() {
    let without = UNIT_PATHS.replace("/run/systemd/generator ", "");
    let relative = UNIT_PATHS.replace("UnitPath=", "UnitPath=relative/directory ");
    let colon = UNIT_PATHS.replace("UnitPath=", "UnitPath=/etc/a:b ");
    // How systemctl prints a directory with a space in its name.
    let quoted = UNIT_PATHS.replace("UnitPath=", "UnitPath=\"/etc/a b\" ");
    for (answer, why) in [
        (
            Err("`systemctl` exited with exit status: 1".to_owned()),
            "it could not list the unit search path: `systemctl` exited",
        ),
        (Ok(String::new()), "unusable answer"),
        (
            Ok("Other=/run/systemd/generator\n".into()),
            "unusable answer",
        ),
        (Ok(format!("{UNIT_PATHS}{UNIT_PATHS}")), "unusable answer"),
        (
            Ok("UnitPath=\n".into()),
            "does not include /run/systemd/generator",
        ),
        (Ok(without), "does not include /run/systemd/generator"),
        (Ok(relative), "unusable directory"),
        (Ok(colon), "unusable directory"),
        (Ok(quoted), "unusable directory"),
    ] {
        let mut host = Host::new(ServiceManager::Systemd);
        host.unit_paths = answer;
        let report = enable(&host).unwrap();
        assert_eq!(report.status, "enabled");
        assert!(
            report.notes.iter().any(|note| {
                note.contains("ordering cycle check could not run") && note.contains(why)
            }),
            "{why}: {:?}",
            report.notes
        );
        assert_eq!(runs(&host), 0, "{why}");
    }
}

/// KVM run 51683574382, the stock image with firewalld (systemd 255): the
/// journal's lines, which systemd-analyze prints the same way once the
/// generated units are in its transaction. The boot before `enable`.
const STOCK_BEFORE_ENABLE: &str = "\
cloud-init.service: Found ordering cycle on systemd-networkd-wait-online.service/start
cloud-init.service: Found dependency on systemd-networkd.service/start
cloud-init.service: Found dependency on network-pre.target/start
cloud-init.service: Found dependency on firewalld.service/start
cloud-init.service: Found dependency on dbus.service/start
cloud-init.service: Found dependency on sysinit.target/start
cloud-init.service: Found dependency on cloud-init.service/start
cloud-init.service: Job systemd-networkd-wait-online.service/start deleted to break ordering cycle starting with cloud-init.service/start
";

/// The boot after it: systemd deleted firewalld, and the cycle runs through
/// the restore.
const STOCK_AFTER_ENABLE: &str = "\
manyfw-restore.service: Found ordering cycle on firewalld.service/start
manyfw-restore.service: Found dependency on dbus.service/start
manyfw-restore.service: Found dependency on sysinit.target/start
manyfw-restore.service: Found dependency on cloud-init.service/start
manyfw-restore.service: Found dependency on systemd-networkd-wait-online.service/start
manyfw-restore.service: Found dependency on systemd-networkd.service/start
manyfw-restore.service: Found dependency on network-pre.target/start
manyfw-restore.service: Found dependency on manyfw-restore.service/start
manyfw-restore.service: Job firewalld.service/start deleted to break ordering cycle starting with manyfw-restore.service/start
";

#[test]
fn the_stock_image_cycles_of_a_real_boot_are_judged() {
    let report = enable(&inspecting([Ok(analysis(STOCK_AFTER_ENABLE))])).unwrap();
    assert_eq!(report.status, "enabled_restore_blocked");
    let cycles = report.restore_ordering_cycle.unwrap().cycles;
    assert_eq!(cycles.len(), 1);
    assert_eq!(
        cycles[0].members,
        [
            "firewalld.service/start",
            "dbus.service/start",
            "sysinit.target/start",
            "cloud-init.service/start",
            "systemd-networkd-wait-online.service/start",
            "systemd-networkd.service/start",
            "network-pre.target/start",
            "manyfw-restore.service/start",
        ]
    );
    assert_eq!(cycles[0].deleted_jobs, ["firewalld.service/start"]);

    // The other cycle names no ManyFW unit, and is looked past.
    let host = inspecting(std::iter::repeat_with(|| Ok(analysis(STOCK_BEFORE_ENABLE))).take(20));
    let report = enable(&host).unwrap();
    assert_eq!(report.status, "enabled");
    assert_eq!(runs(&host), 8);
    assert!(
        report.notes.iter().any(|note| note.contains(
            "ordering cycle between other units (deleted jobs: systemd-networkd-wait-online.service/start)"
        )),
        "{:?}",
        report.notes
    );
    let host = inspecting([
        Ok(analysis(STOCK_BEFORE_ENABLE)),
        Ok(analysis(STOCK_AFTER_ENABLE)),
    ]);
    assert_eq!(enable(&host).unwrap().status, "enabled_restore_blocked");

    // Without systemd's unit prefix the lines read the same.
    let bare = STOCK_AFTER_ENABLE.replace("manyfw-restore.service: ", "");
    let report = enable(&inspecting([Ok(analysis(&bare))])).unwrap();
    assert_eq!(report.restore_ordering_cycle.unwrap().cycles, cycles);
}

#[test]
fn openrc_has_no_cycle_check() {
    let host = Host::new(ServiceManager::OpenRc);
    enable(&host).unwrap();
    assert!(host.inspected.borrow().is_empty());
}

#[test]
fn the_live_inspection_is_bounded() {
    let limit = Duration::from_secs(5);
    // The exit status is not judged: stderr is returned either way.
    let log = LiveSystem
        .inspect(
            "sh",
            &["-c", "echo \"$A\" >&2; exit 3"],
            &[("A", "seen")],
            limit,
        )
        .unwrap();
    assert_eq!(log, "seen\n");
    let error = LiveSystem
        .inspect("sleep", &["30"], &[], Duration::from_millis(100))
        .unwrap_err();
    assert!(error.contains("did not finish"), "{error}");
    let error = LiveSystem
        .inspect("manyfw-no-such-program", &[], &[], limit)
        .unwrap_err();
    assert!(error.contains("cannot run"), "{error}");
    // Closing stderr does not end the wait.
    let error = LiveSystem
        .inspect(
            "sh",
            &["-c", "exec 2>&-; exec sleep 30"],
            &[],
            Duration::from_millis(100),
        )
        .unwrap_err();
    assert!(error.contains("did not finish"), "{error}");
    let error = LiveSystem
        .inspect("sh", &["-c", "echo begun >&2; kill -KILL $$"], &[], limit)
        .unwrap_err();
    assert!(error.contains("ended by a signal"), "{error}");
    let print = ["-c", "printf 12345 >&2"];
    assert_eq!(
        inspect_limited(Stream::Stderr, "sh", &print, &[], limit, 5).unwrap(),
        "12345"
    );
    let error = inspect_limited(Stream::Stderr, "sh", &print, &[], limit, 4).unwrap_err();
    assert!(error.contains("more than 4 bytes"), "{error}");
    // A query is read from stdout, and only an answer that succeeded counts.
    let output = LiveSystem
        .read_output("sh", &["-c", "echo listed; echo noise >&2"], limit)
        .unwrap();
    assert_eq!(output, "listed\n");
    let error = LiveSystem
        .read_output("sh", &["-c", "echo listed; exit 1"], limit)
        .unwrap_err();
    assert!(error.contains("exited with"), "{error}");
}

/// Nothing of the caller's environment changes what either command reads, and
/// no unit file of its working directory joins the search path. The test runs
/// itself as a child, which carries such an environment.
#[test]
fn an_inspection_inherits_no_systemd_override() {
    const CHILD: &str = "MANYFW_TEST_INSPECTION_ENVIRONMENT";
    const NAME: &str = "service::tests::an_inspection_inherits_no_systemd_override";
    const INHERITED: [&str; 6] = [
        "SYSTEMD_UNIT_PATH",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "SYSTEMD_GENERATOR_PATH",
        "SYSTEMD_ENVIRONMENT_GENERATOR_PATH",
        "SYSTEMD_PROC_CMDLINE",
        "SYSTEMD_IN_INITRD",
    ];
    if std::env::var_os(CHILD).is_some() {
        let limit = Duration::from_secs(10);
        let script = ["-c", "pwd; env >&1"];
        let queried = LiveSystem.read_output("sh", &script, limit).unwrap();
        let inspected = LiveSystem
            .inspect(
                "sh",
                &["-c", "{ pwd; env; } >&2"],
                &[("SYSTEMD_UNIT_PATH", "/given")],
                limit,
            )
            .unwrap();
        for output in [&queried, &inspected] {
            assert_eq!(output.lines().next(), Some("/"), "{output}");
            for name in &INHERITED[1..] {
                assert!(!output.contains(name), "{name}: {output}");
            }
            assert!(!output.contains("/inherited"), "{output}");
        }
        assert!(!queried.contains("SYSTEMD_UNIT_PATH"), "{queried}");
        assert!(
            inspected.contains("SYSTEMD_UNIT_PATH=/given\n"),
            "{inspected}"
        );
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .envs(INHERITED.map(|name| (name, "/inherited")))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    // A renamed test would make the child run nothing and succeed.
    let ran = String::from_utf8_lossy(&output.stdout);
    assert!(
        ran.contains("running 1 test\n") && ran.contains("1 passed"),
        "{ran}"
    );
}

/// The bounded query of the boot restore: both streams and the exit status,
/// and a child killed at the timeout.
#[test]
fn a_bounded_query_reports_its_streams_and_is_killed_at_the_timeout() {
    let long = Duration::from_secs(10);
    let script = ["-c", "printf out; printf err >&2; exit 3"];
    assert_eq!(
        run_bounded("sh", &script, long).unwrap(),
        Ran::Exited {
            success: false,
            stdout: "out".into(),
            stderr: "err".into()
        }
    );
    assert!(matches!(
        run_bounded("sh", &["-c", "printf out"], long),
        Ok(Ran::Exited { success: true, .. })
    ));
    let started = Instant::now();
    // A grandchild holding the pipes open does not outlast the timeout either.
    for script in [
        "exec sleep 30",
        "sleep 30 & exit 0",
        "exec >&- 2>&-; exec sleep 30",
    ] {
        let timed_out = run_bounded("sh", &["-c", script], Duration::from_millis(200));
        assert_eq!(timed_out, Ok(Ran::TimedOut), "{script}");
    }
    assert!(started.elapsed() < long);
    let missing = run_bounded("manyfw-no-such-program", &[], long).unwrap_err();
    assert!(
        missing.starts_with("cannot run manyfw-no-such-program"),
        "{missing}"
    );
}

/// Apply and `status` ask whether recovery starts at the next boot wherever
/// its unit is installed, and judge what is printed (audit 2, L8).
#[test]
fn recovery_is_enabled_only_when_it_starts_at_the_next_boot() {
    // No file of ManyFW's own: a unit installed by hand elsewhere.
    let mut host = Host::new(ServiceManager::Systemd);
    for (state, enabled) in [
        ("enabled", Some(true)),
        ("enabled-runtime", Some(false)),
        ("linked", Some(false)),
        ("disabled", Some(false)),
        ("static", None),
        ("", None),
    ] {
        host.enabled_answer = Ok(format!("{state}\n"));
        let answer = recovery_enabled(&host, ServiceManager::Systemd);
        assert_eq!(answer.ok(), enabled, "{state}");
    }
    assert!(
        host.enabled_asked
            .borrow()
            .iter()
            .all(|service| service == "manyfw-recovery.service")
    );
    host.enabled_answer = Err("cannot run systemctl".into());
    assert!(recovery_enabled(&host, ServiceManager::Systemd).is_err());

    // OpenRC: the runlevel link, as before.
    let host = Host::new(ServiceManager::OpenRc);
    assert_eq!(recovery_enabled(&host, ServiceManager::OpenRc), Ok(false));
    host.links
        .borrow_mut()
        .insert("/etc/runlevels/default/manyfw-recovery".into());
    assert_eq!(recovery_enabled(&host, ServiceManager::OpenRc), Ok(true));
}
