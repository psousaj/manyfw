//! `enable`/`disable` against a fake host: no service manager, file, or
//! firewall of this machine is touched.

use super::*;
use crate::nft_apply::{RestoreBlock, RestoreRefusal};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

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
        finish_enable(&enable(&host).unwrap()).unwrap();
        return;
    }
    for (mode, code) in [("blocked", 1), ("clear", 0)] {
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
    assert_eq!(entries.last().map(String::as_str), Some("unlock"));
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
