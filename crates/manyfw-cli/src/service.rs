//! `manyfw enable` and `manyfw disable` (#68, ADR-0007 5.2 and 1.4): the only
//! commands that install, start, stop, or remove services. The units are the
//! files of `packaging/`, embedded so that they always match the build. Every
//! service-manager, filesystem, and ManyFW-state access goes through
//! [`System`], which tests replace.

mod cycle;

use crate::nft_apply::{self, RestoreRefusal};
use serde::Serialize;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The one executable the packaged units run.
pub(crate) const INSTALLED_EXECUTABLE: &str = "/usr/bin/manyfw";
/// The line that marks a unit file as installed by ManyFW.
const UNIT_MARKER: &str = "# manyfw-unit-v1";
/// A just-restarted service is looked at this many more times, this far
/// apart: a `Type=simple` worker that crashes on start is active for a moment.
const SETTLE_CHECKS: u32 = 4;
const SETTLE_INTERVAL: Duration = Duration::from_millis(500);
/// How long the service manager has to say whether a unit is enabled.
const ENABLED_TIMEOUT: Duration = Duration::from_secs(10);
/// How much of an inspection command's output is read.
const INSPECTION_LIMIT: u64 = 32 * 1024 * 1024;
/// How much of each stream of a bounded query is read.
const QUERY_LIMIT: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceManager {
    Systemd,
    OpenRc,
}

impl ServiceManager {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::OpenRc => "openrc",
        }
    }
}

pub(crate) struct Unit {
    pub(crate) name: &'static str,
    pub(crate) systemd: &'static str,
    pub(crate) openrc: &'static str,
    /// The OpenRC runlevel; systemd reads `[Install]` of the unit.
    runlevel: &'static str,
    /// The arguments of a unit of an earlier release, installed by hand and
    /// therefore without the marker.
    legacy_arguments: Option<&'static str>,
    /// `enable` only enables it, for the next boot. Starting it would load a
    /// stored plan into the kernel with no confirmation deadline and no
    /// rollback.
    next_boot_only: bool,
}

pub(crate) const RECOVERY: Unit = Unit {
    name: "manyfw-recovery",
    systemd: include_str!("../../../packaging/systemd/manyfw-recovery.service"),
    openrc: include_str!("../../../packaging/openrc/manyfw-recovery"),
    runlevel: "default",
    legacy_arguments: Some("recover --watch"),
    next_boot_only: false,
};

pub(crate) const RESTORE: Unit = Unit {
    name: "manyfw-restore",
    systemd: include_str!("../../../packaging/systemd/manyfw-restore.service"),
    openrc: include_str!("../../../packaging/openrc/manyfw-restore"),
    // `before net` only orders within the boot runlevel.
    runlevel: "boot",
    legacy_arguments: None,
    next_boot_only: true,
};

pub(crate) const DOCKER_SYNC: Unit = Unit {
    name: "manyfw-docker-sync",
    systemd: include_str!("../../../packaging/systemd/manyfw-docker-sync.service"),
    openrc: include_str!("../../../packaging/openrc/manyfw-docker-sync"),
    runlevel: "default",
    legacy_arguments: Some("docker-sync --watch"),
    next_boot_only: false,
};

/// In the order `enable` handles them.
pub(crate) const UNITS: [&Unit; 3] = [&RECOVERY, &RESTORE, &DOCKER_SYNC];

impl Unit {
    fn path(&self, manager: ServiceManager) -> PathBuf {
        match manager {
            ServiceManager::Systemd => {
                Path::new("/etc/systemd/system").join(format!("{}.service", self.name))
            }
            ServiceManager::OpenRc => Path::new("/etc/init.d").join(self.name),
        }
    }

    fn content(&self, manager: ServiceManager) -> (&'static str, u32) {
        match manager {
            ServiceManager::Systemd => (self.systemd, 0o644),
            ServiceManager::OpenRc => (self.openrc, 0o755),
        }
    }

    fn runlevel_link(&self) -> PathBuf {
        Path::new("/etc/runlevels")
            .join(self.runlevel)
            .join(self.name)
    }

    fn ownership(&self, manager: ServiceManager, content: &str) -> Ownership {
        let mut lines = content.lines().map(str::trim);
        if lines.clone().any(|line| line.starts_with(UNIT_MARKER)) {
            return Ownership::Installed;
        }
        let by_hand = self
            .legacy_arguments
            .is_some_and(|arguments| match manager {
                ServiceManager::Systemd => {
                    let exec = format!("ExecStart={INSTALLED_EXECUTABLE} {arguments}");
                    lines.any(|line| line == exec)
                }
                ServiceManager::OpenRc => {
                    let command = format!("command=\"{INSTALLED_EXECUTABLE}\"");
                    let arguments = format!("command_args_foreground=\"{arguments}\"");
                    content.lines().any(|line| line.trim() == command)
                        && content.lines().any(|line| line.trim() == arguments)
                }
            });
        if by_hand {
            Ownership::ByHand
        } else {
            Ownership::Foreign
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ownership {
    /// Carries the marker: `enable` rewrites it and `disable` removes it.
    Installed,
    /// ManyFW's unit of an earlier release, copied by hand: `enable` replaces
    /// it, `disable` stops it and leaves the file.
    ByHand,
    /// Not ManyFW's: never written, stopped, or removed.
    Foreign,
}

/// The host, as `enable` and `disable` see it.
pub(crate) trait System {
    /// Root, and an executable other users cannot replace.
    fn require_privileged(&self) -> Result<(), String>;
    /// The running service manager, `None` when it is neither supported one.
    fn manager(&self) -> Option<ServiceManager>;
    fn executable(&self) -> Result<PathBuf, String>;
    /// `None` when absent; an error for anything but a regular file.
    fn read_file(&self, path: &Path) -> Result<Option<String>, String>;
    fn write_file(&self, path: &Path, contents: &str, mode: u32) -> Result<(), String>;
    fn remove_file(&self, path: &Path) -> Result<(), String>;
    fn exists(&self, path: &Path) -> bool;
    /// Runs a service-manager command, failing unless it exits zero.
    fn run(&self, program: &str, arguments: &[&str]) -> Result<(), String>;
    /// Whether a query command exits zero; an error when it cannot run.
    fn succeeds(&self, program: &str, arguments: &[&str]) -> Result<bool, String>;
    /// Runs a query command for what it writes to stdout, whatever its exit
    /// code; an error when it cannot run, is ended by a signal, writes more
    /// than the query limit, or takes longer than `timeout`.
    fn answer(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<String, String>;
    /// Runs a query command for what it writes to stderr, whatever its exit
    /// code; an error when it cannot run, is ended by a signal, writes more
    /// than the read limit, or takes longer than `timeout`.
    fn inspect(
        &self,
        program: &str,
        arguments: &[&str],
        environment: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<String, String>;
    /// Runs a query command for what it writes to stdout; an error when it
    /// cannot run, exits non-zero, is ended by a signal, writes more than the
    /// query limit, or takes longer than `timeout`.
    fn read_output(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<String, String>;
    /// Creates ManyFW's private recovery storage, so that the boot restore
    /// can record its result from the first run.
    fn prepare_storage(&self) -> Result<(), String>;
    /// Records, for `status`, that the restore was enabled without running it.
    fn record_restore_pending(&self) -> Result<(), String>;
    /// Fails the records of Applys that stopped before they could have
    /// changed anything, so that they no longer count as pending.
    fn fail_unstarted(&self) -> Result<(), String>;
    /// Why the recovery storage makes the next boot's restore refuse, `None`
    /// when it does not.
    fn restore_blocker(&self) -> Result<Option<RestoreRefusal>, String>;
    /// Whether there is a confirmed policy to restore.
    fn has_confirmed_policy(&self) -> Result<bool, String>;
    /// Waits briefly between two looks at a just-restarted service.
    fn pause(&self);
    fn pending_transactions(&self) -> Result<Vec<String>, String>;
    fn needs_docker_sync(&self) -> Result<bool, String>;
    /// Holds the transaction lock until the returned value is dropped.
    fn lock_transactions(&self) -> Result<Box<dyn std::any::Any>, String>;
    /// Deletes ManyFW's own verified table; `false` when there is none.
    fn remove_owned_table(&self) -> Result<bool, String>;
}

#[derive(Debug, Serialize)]
pub(crate) struct ServiceState {
    pub(crate) name: &'static str,
    pub(crate) state: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct RestoreBlocker {
    pub(crate) state: &'static str,
    /// Why, then the remedy.
    pub(crate) details: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ServiceReport {
    /// `enabled`, `enabled_restore_blocked` (any of the three fields below),
    /// or `disabled`.
    pub(crate) status: &'static str,
    pub(crate) service_manager: &'static str,
    pub(crate) services: Vec<ServiceState>,
    /// Only `enable` sets it, and then exits non-zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) restore_blocker: Option<RestoreBlocker>,
    /// Only `enable` sets it, and then exits non-zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) restore_ordering_cycle: Option<cycle::OrderingCycleBlocker>,
    /// Only `enable` sets it, and then exits non-zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) restore_job_dropped: Option<cycle::DroppedJobBlocker>,
    pub(crate) notes: Vec<String>,
}

/// Prints what `enable` did and, when the next boot's restore is known to
/// refuse or systemd may skip it, ends the process with status 1: the services
/// are enabled, but the policy may not come back.
pub(crate) fn finish_enable(report: &ServiceReport) -> Result<(), serde_json::Error> {
    println!("{}", serde_json::to_string(report)?);
    let refusal = report
        .restore_blocker
        .as_ref()
        .map(|blocker| (blocker.state, &blocker.details));
    let cycle = report
        .restore_ordering_cycle
        .as_ref()
        .map(|blocker| (blocker.state, &blocker.details));
    let dropped = report
        .restore_job_dropped
        .as_ref()
        .map(|blocker| (blocker.state, &blocker.details));
    let mut blocked = false;
    for (state, details) in refusal.into_iter().chain(cycle).chain(dropped) {
        eprintln!(
            "ERROR: {state}: {}",
            crate::escape_terminal_text(&details.join("; "))
        );
        blocked = true;
    }
    if blocked {
        std::process::exit(1);
    }
    Ok(())
}

/// The checks both commands make before touching anything.
fn preconditions<S: System>(system: &S) -> Result<ServiceManager, String> {
    system.require_privileged()?;
    system.manager().ok_or_else(|| {
        "no supported service manager is running (systemd or OpenRC); nothing was changed".into()
    })
}

fn refuse_pending(pending: &[String]) -> Result<(), String> {
    if pending.is_empty() {
        return Ok(());
    }
    Err(format!(
        "transaction {} is pending or in rollback_failure: confirm it, or let the recovery supervisor finish it (it expires an unconfirmed one at its deadline; `manyfw recover --rollback <id>` after a rollback failure), then run this again; an Apply that is still preparing holds the transaction lock: wait for it; nothing was changed",
        pending.join(", ")
    ))
}

/// Installs the units of this build, then enables, starts, and verifies
/// manyfw-recovery and (when the confirmed policy has `docker:` sources)
/// manyfw-docker-sync, and enables manyfw-restore for the next boot without
/// starting it: `enable` never creates, replaces, or deletes `inet manyfw`.
/// Any step that fails makes the command fail, naming every service's state.
/// A boot restore known to refuse is reported in `restore_blocker`, and under
/// systemd an ordering cycle through ManyFW's units in
/// `restore_ordering_cycle`, with the units installed and enabled all the same.
///
/// The transaction lock is held from the pending check to the last service
/// change (the read-only cycle check runs without it), so no Apply
/// starts while the recovery supervisor is being restarted. Nothing waits for
/// it: every holder takes it without blocking, and the supervisor's start only
/// takes it for records that stopped before mutating, skipping them when held.
pub(crate) fn enable<S: System>(system: &S) -> Result<ServiceReport, String> {
    let manager = preconditions(system)?;
    let executable = system.executable()?;
    if executable != Path::new(INSTALLED_EXECUTABLE) {
        return Err(format!(
            "the services run {INSTALLED_EXECUTABLE}, but this is {}: install the system copy (`install.sh`, without --user or --dir) and run `sudo manyfw enable`; nothing was changed",
            executable.display()
        ));
    }
    // An Apply that stopped before it could change anything is not pending:
    // failed here too, because the supervisor that would fail it may be what
    // this command is about to start.
    system.fail_unstarted()?;
    let lock = system.lock_transactions().map_err(|error| {
        format!(
            "cannot take the transaction lock ({error}): an Apply or recovery step is running; wait for it and run this again; nothing was changed"
        )
    })?;
    refuse_pending(&system.pending_transactions()?)?;
    let docker_sync = system.needs_docker_sync()?;
    let blocker = system.restore_blocker()?;
    // With a blocker the storage need not be readable, and the note says more.
    let confirmed = blocker.is_none() && system.has_confirmed_policy()?;
    let wanted = UNITS
        .into_iter()
        .filter(|unit| unit.name != DOCKER_SYNC.name || docker_sync)
        .collect::<Vec<_>>();
    let mut notes = Vec::new();
    // Every file is checked before any is written.
    for unit in &wanted {
        let path = unit.path(manager);
        match system
            .read_file(&path)?
            .map(|content| unit.ownership(manager, &content))
        {
            Some(Ownership::Foreign) => {
                return Err(format!(
                    "{} exists and is not ManyFW's; move it aside and run `manyfw enable` again; nothing was changed",
                    path.display()
                ));
            }
            Some(Ownership::ByHand) => notes.push(format!(
                "replaced {}, which had been installed by hand",
                path.display()
            )),
            Some(Ownership::Installed) | None => {}
        }
    }
    if manager == ServiceManager::OpenRc
        && system.exists(Path::new("/etc/runlevels/default/nftables"))
    {
        notes.push(
            "nftables is in the default runlevel, so it starts after manyfw-restore and its `flush ruleset` would remove the restored table: move it to the boot runlevel"
                .into(),
        );
    }
    // Read before anything changes: only a newly enabled restore is recorded,
    // and on doubt it is not taken for new.
    let restore_was_enabled = unit_enabled(system, manager, &RESTORE).unwrap_or_else(|error| {
        notes.push(format!(
            "whether the boot restore was already enabled cannot be told: {error}"
        ));
        true
    });
    system.prepare_storage()?;
    for unit in &wanted {
        let (content, mode) = unit.content(manager);
        system.write_file(&unit.path(manager), content, mode)?;
    }
    if manager == ServiceManager::Systemd {
        system.run("systemctl", &["daemon-reload"])?;
    }
    let mut services = Vec::new();
    let mut failures = Vec::new();
    for unit in &wanted {
        match activate(system, manager, unit) {
            Ok(()) => {
                if unit.next_boot_only && !restore_was_enabled {
                    if let Err(error) = system.record_restore_pending() {
                        notes.push(format!(
                            "`manyfw status` will report the boot restore as not run until the next boot: {error}"
                        ));
                    }
                }
                services.push(ServiceState {
                    name: unit.name,
                    state: if unit.next_boot_only {
                        "enabled_for_next_boot"
                    } else {
                        "enabled_and_active"
                    },
                });
            }
            Err(error) => {
                failures.push(format!("{}: {error}", unit.name));
                services.push(ServiceState {
                    name: unit.name,
                    state: "failed",
                });
            }
        }
    }
    if !docker_sync {
        notes.push(
            "manyfw-docker-sync was left as it is: the confirmed policy has no docker: source; run `manyfw enable` again after confirming one that has"
                .into(),
        );
    }
    if !failures.is_empty() {
        let states = services
            .iter()
            .map(|service| format!("{} {}", service.name, service.state))
            .collect::<Vec<_>>()
            .join(", ");
        let refusal = blocker.map_or_else(String::new, |RestoreRefusal { kind, reason }| {
            format!("; {}: {reason}; {}", kind.state(), kind.remedy())
        });
        return Err(format!(
            "ManyFW is NOT fully enabled ({states}): {}; the unit files stay installed, see `manyfw status` and the service logs{refusal}",
            failures.join("; ")
        ));
    }
    // Read-only and possibly slow: docker-sync and the supervisor, just
    // started, must not wait for it.
    drop(lock);
    // After the units are enabled, so that they are in the boot transaction.
    // Only systemd: OpenRC deletes no job to break a dependency loop.
    let ordering = if manager == ServiceManager::Systemd {
        cycle::check(system)
    } else {
        cycle::Finding::default()
    };
    notes.extend(ordering.notes);
    let ordering_cycle = ordering.blocker;
    let job_dropped = ordering.dropped;
    let absent = ordering.restore_absent;
    let unconfirmed = if confirmed {
        ""
    } else {
        "; no policy is confirmed yet"
    };
    let next_boot = if blocker.is_some() && absent == cycle::Absent::EveryRun {
        "the units are installed and enabled, but the restore is not expected to run at the next boot, and would refuse if it did: this host would be left without ManyFW's policy (see restore_blocker)".to_owned()
    } else if blocker.is_some() {
        "the units are installed and enabled, but the restore at the next boot will REFUSE and leave this host without ManyFW's policy (see restore_blocker)".to_owned()
    } else if ordering_cycle.is_some() {
        "the units are installed and enabled, but an ordering cycle runs through a ManyFW unit: systemd may skip the restore at the next boot, or another unit (see restore_ordering_cycle)".to_owned()
    } else if job_dropped.is_some() {
        "the units are installed and enabled, but systemd drops the job of a ManyFW unit from the boot transaction: it may not run at the next boot (see restore_job_dropped)".to_owned()
    } else if absent == cycle::Absent::EveryRun {
        format!(
            "the units are installed and enabled, but the restore is not expected to run at the next boot, so nothing would restore a policy then (see the note above){unconfirmed}"
        )
    } else if absent == cycle::Absent::SomeRuns {
        format!(
            "the units are installed and enabled, but the restore may not run at the next boot (see the note above): after the boot check `manyfw status`{unconfirmed}"
        )
    } else if confirmed {
        "the stored records of the latest confirmed policy are usable; the restore at the next boot still checks this host (nft and kernel versions, the live table, foreign rules) and refuses what it cannot prove, except that it restores, with a warning, when the only obstacle is foreign rules that drop or reject what allow rules accept; `manyfw status` after the boot shows the result".to_owned()
    } else {
        "no policy is confirmed yet: nothing will be restored at the next boot until a policy is applied and confirmed".to_owned()
    };
    notes.push(format!(
        "{next_boot}; `enable` did not change inet manyfw, and the live policy is changed only by `manyfw apply`, with its confirmation deadline"
    ));
    Ok(ServiceReport {
        status: if blocker.is_none() && ordering_cycle.is_none() && job_dropped.is_none() {
            "enabled"
        } else {
            "enabled_restore_blocked"
        },
        service_manager: manager.name(),
        services,
        restore_blocker: blocker.map(|RestoreRefusal { kind, reason }| RestoreBlocker {
            state: kind.state(),
            details: vec![reason, kind.remedy().into()],
        }),
        restore_ordering_cycle: ordering_cycle,
        restore_job_dropped: job_dropped,
        notes,
    })
}

/// Enables one installed unit and, unless it is for the next boot only,
/// (re)starts it; then verifies. A restart puts this build in the running
/// supervisor, which Apply requires.
fn activate<S: System>(system: &S, manager: ServiceManager, unit: &Unit) -> Result<(), String> {
    match manager {
        ServiceManager::Systemd => {
            let service = format!("{}.service", unit.name);
            system.run("systemctl", &["enable", &service])?;
            if !unit.next_boot_only {
                system.run("systemctl", &["restart", &service])?;
            }
            system.run("systemctl", &["is-enabled", "--quiet", &service])?;
            if unit.next_boot_only {
                return Ok(());
            }
            let active = || system.run("systemctl", &["is-active", "--quiet", &service]);
            settled(system, active)
        }
        ServiceManager::OpenRc => {
            if !system.exists(&unit.runlevel_link()) {
                system.run("rc-update", &["add", unit.name, unit.runlevel])?;
            }
            if !unit.next_boot_only {
                system.run("rc-service", &[unit.name, "restart"])?;
            }
            if !system.exists(&unit.runlevel_link()) {
                return Err(format!("not in the {} runlevel", unit.runlevel));
            }
            if unit.next_boot_only {
                return Ok(());
            }
            settled(system, || system.run("rc-service", &[unit.name, "status"]))
        }
    }
}

/// `active` now and at each of the following looks.
fn settled<S: System>(system: &S, active: impl Fn() -> Result<(), String>) -> Result<(), String> {
    active()?;
    for _ in 0..SETTLE_CHECKS {
        system.pause();
        active()?;
    }
    Ok(())
}

fn stop<S: System>(system: &S, manager: ServiceManager, unit: &Unit) -> Result<(), String> {
    match manager {
        ServiceManager::Systemd => {
            let service = format!("{}.service", unit.name);
            system.run("systemctl", &["disable", &service])?;
            system.run("systemctl", &["stop", &service])
        }
        ServiceManager::OpenRc => {
            if system.exists(&unit.runlevel_link()) {
                system.run("rc-update", &["del", unit.name, unit.runlevel])?;
            }
            // The restore has usually not run since it was enabled, and there
            // is then nothing to stop.
            if unit.next_boot_only && !system.succeeds("rc-service", &[unit.name, "status"])? {
                return Ok(());
            }
            system.run("rc-service", &[unit.name, "stop"])
        }
    }
}

/// Whether the unit starts at the next boot, read-only. `is-enabled` exits
/// zero for states that do not (`enabled-runtime`), so what it prints is
/// judged; anything not listed here is an error.
pub(crate) fn unit_enabled<S: System>(
    system: &S,
    manager: ServiceManager,
    unit: &Unit,
) -> Result<bool, String> {
    if system.read_file(&unit.path(manager))?.is_none() {
        return Ok(false);
    }
    match manager {
        ServiceManager::Systemd => systemd_enabled(system, unit),
        ServiceManager::OpenRc => Ok(system.exists(&unit.runlevel_link())),
    }
}

/// Whether recovery starts at the next boot, wherever its unit is installed:
/// what Apply requires and `status` reports.
pub(crate) fn recovery_enabled<S: System>(
    system: &S,
    manager: ServiceManager,
) -> Result<bool, String> {
    match manager {
        ServiceManager::Systemd => systemd_enabled(system, &RECOVERY),
        ServiceManager::OpenRc => Ok(system.exists(&RECOVERY.runlevel_link())),
    }
}

fn systemd_enabled<S: System>(system: &S, unit: &Unit) -> Result<bool, String> {
    let service = format!("{}.service", unit.name);
    let answer = system.answer("systemctl", &["is-enabled", &service], ENABLED_TIMEOUT)?;
    match answer.lines().next().map_or("", str::trim) {
        "enabled" => Ok(true),
        "disabled" | "masked" | "not-found" | "enabled-runtime" | "linked" | "linked-runtime"
        | "bad" | "transient" => Ok(false),
        other => Err(format!(
            "`systemctl is-enabled {service}` did not say whether the unit starts at boot (it printed `{}`)",
            other.escape_default()
        )),
    }
}

/// Whether the unit is running, read-only.
pub(crate) fn unit_active<S: System>(
    system: &S,
    manager: ServiceManager,
    unit: &Unit,
) -> Result<bool, String> {
    if system.read_file(&unit.path(manager))?.is_none() {
        return Ok(false);
    }
    match manager {
        ServiceManager::Systemd => system.succeeds(
            "systemctl",
            &["is-active", "--quiet", &format!("{}.service", unit.name)],
        ),
        ServiceManager::OpenRc => system.succeeds("rc-service", &[unit.name, "status"]),
    }
}

/// Reverses `enable`: stops and disables ManyFW's services, deletes ManyFW's
/// own table, and removes the unit files ManyFW installed. Foreign state and
/// `/var/lib/manyfw` are left alone.
pub(crate) fn disable<S: System>(system: &S) -> Result<ServiceReport, String> {
    let manager = preconditions(system)?;
    // Before the lock is taken: an Apply killed before it changed anything
    // must not keep ManyFW from being removed.
    system.fail_unstarted()?;
    // Held to the end: no transaction can start while ManyFW is being removed.
    let _lock = system.lock_transactions()?;
    refuse_pending(&system.pending_transactions()?)?;
    let mut services = Vec::new();
    let mut notes = Vec::new();
    let mut failures = Vec::new();
    let mut removable = Vec::new();
    for unit in UNITS {
        let path = unit.path(manager);
        let ownership = match system.read_file(&path) {
            Ok(None) => {
                services.push(ServiceState {
                    name: unit.name,
                    state: "not_installed",
                });
                continue;
            }
            Ok(Some(content)) => unit.ownership(manager, &content),
            Err(error) => {
                failures.push(error);
                continue;
            }
        };
        if ownership == Ownership::Foreign {
            notes.push(format!(
                "{} is not ManyFW's and was left untouched",
                path.display()
            ));
            continue;
        }
        match stop(system, manager, unit) {
            Ok(()) if ownership == Ownership::Installed => removable.push((unit.name, path)),
            Ok(()) => {
                notes.push(format!(
                    "{} was installed by hand: stopped and disabled, and left in place",
                    path.display()
                ));
                services.push(ServiceState {
                    name: unit.name,
                    state: "disabled",
                });
            }
            Err(error) => {
                failures.push(format!("{}: {error}", unit.name));
                services.push(ServiceState {
                    name: unit.name,
                    state: "failed",
                });
            }
        }
    }
    match system.remove_owned_table() {
        Ok(true) => notes.push("deleted ManyFW's inet manyfw table".into()),
        Ok(false) => notes.push("there was no inet manyfw table".into()),
        Err(error) => failures.push(format!("inet manyfw was not deleted: {error}")),
    }
    for (name, path) in removable {
        match system.remove_file(&path) {
            Ok(()) => services.push(ServiceState {
                name,
                state: "removed",
            }),
            Err(error) => failures.push(error),
        }
    }
    if manager == ServiceManager::Systemd {
        if let Err(error) = system.run("systemctl", &["daemon-reload"]) {
            failures.push(error);
        }
    }
    if !failures.is_empty() {
        return Err(format!(
            "ManyFW is NOT fully disabled: {}; fix the cause and run `manyfw disable` again",
            failures.join("; ")
        ));
    }
    notes.push("this host is now exposed to whatever the other firewall managers allow".into());
    notes.push(
        "/var/lib/manyfw is kept; after a later `manyfw enable`, the next boot restores the latest confirmed policy"
            .into(),
    );
    Ok(ServiceReport {
        status: "disabled",
        service_manager: manager.name(),
        services,
        restore_blocker: None,
        restore_ordering_cycle: None,
        restore_job_dropped: None,
        notes,
    })
}

/// The service manager of the running system, by its runtime directory.
pub(crate) fn detect_manager(
    systemd_runtime: bool,
    openrc_runtime: bool,
) -> Option<ServiceManager> {
    if systemd_runtime {
        Some(ServiceManager::Systemd)
    } else if openrc_runtime {
        Some(ServiceManager::OpenRc)
    } else {
        None
    }
}

/// How a bounded query ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ran {
    Exited {
        success: bool,
        stdout: String,
        stderr: String,
    },
    /// Still running at the timeout, and killed.
    TimedOut,
}

/// Runs a read-only query command for what it writes, killing it after
/// `timeout`; an error when it cannot run or a stream cannot be read. Each
/// stream is cut at [`QUERY_LIMIT`] bytes.
pub(crate) fn run_bounded(
    program: &str,
    arguments: &[&str],
    timeout: Duration,
) -> Result<Ran, String> {
    let cannot = |error: std::io::Error| format!("cannot run {program}: {error}");
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(arguments)
        // The system bus of this host, whatever the caller's environment says.
        .env_remove("DBUS_SYSTEM_BUS_ADDRESS")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(cannot)?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let kill = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let mut streams = Vec::new();
    for stream in [stdout, stderr] {
        let left = deadline.saturating_duration_since(Instant::now());
        match stream.recv_timeout(left) {
            Ok(Ok(bytes)) => streams.push(String::from_utf8_lossy(&bytes).into_owned()),
            Ok(Err(error)) => {
                kill(&mut child);
                return Err(cannot(error));
            }
            Err(_) => {
                kill(&mut child);
                return Ok(Ran::TimedOut);
            }
        }
    }
    // It may have closed both and go on running.
    let status = loop {
        if let Some(status) = child.try_wait().map_err(cannot)? {
            break status;
        }
        if Instant::now() >= deadline {
            kill(&mut child);
            return Ok(Ran::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stderr = streams.pop().unwrap_or_default();
    Ok(Ran::Exited {
        success: status.success(),
        stdout: streams.pop().unwrap_or_default(),
        stderr,
    })
}

/// Reads `pipe` to its end, or to [`QUERY_LIMIT`], on its own thread.
fn drain(
    pipe: Option<impl std::io::Read + Send + 'static>,
) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.map_or(Ok(0), |pipe| pipe.take(QUERY_LIMIT).read_to_end(&mut bytes));
        // The receiver is gone after a timeout.
        let _ = sender.send(read.map(|_| bytes));
    });
    receiver
}

/// This host.
pub(crate) struct LiveSystem;

/// The stream an inspection reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    /// Of a command that must also exit zero.
    Stdout,
    /// Stdout, whatever the command exits with.
    Answer,
    Stderr,
}

/// [`System::inspect`] and [`System::read_output`] on this host, with at most
/// `limit` bytes of the stream read. The command inherits no `SYSTEMD_*`
/// variable, which would change the units, generators or command line it reads,
/// nor another system bus address, and starts in `/`, so that no unit file of the caller's directory is read.
fn inspect_limited(
    stream: Stream,
    program: &str,
    arguments: &[&str],
    environment: &[(&str, &str)],
    timeout: Duration,
    limit: u64,
) -> Result<String, String> {
    let cannot = |error: std::io::Error| format!("cannot run {program}: {error}");
    let unfinished = || format!("`{program}` did not finish within {timeout:?}");
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(program);
    // The system bus of this host, whatever the caller's environment says.
    command.env_remove("DBUS_SYSTEM_BUS_ADDRESS");
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"SYSTEMD_") {
            command.env_remove(name);
        }
    }
    let piped = |stderr: bool| {
        if stderr == (stream == Stream::Stderr) {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    let mut child = command
        .args(arguments)
        .envs(environment.iter().copied())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(piped(false))
        .stderr(piped(true))
        .spawn()
        .map_err(cannot)?;
    let pipe: Option<Box<dyn std::io::Read + Send>> = match stream {
        Stream::Stdout | Stream::Answer => child.stdout.take().map(|pipe| Box::new(pipe) as _),
        Stream::Stderr => child.stderr.take().map(|pipe| Box::new(pipe) as _),
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let read = pipe.map_or(Ok(0), |pipe| {
            // One byte past the limit tells a cut output from a whole one.
            pipe.take(limit.saturating_add(1)).read_to_end(&mut bytes)
        });
        // The receiver is gone after a timeout.
        let _ = sender.send(read.map(|_| bytes));
    });
    let kill = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let Ok(read) = receiver.recv_timeout(timeout) else {
        kill(&mut child);
        return Err(unfinished());
    };
    let bytes = match read {
        Ok(bytes) if bytes.len() as u64 <= limit => bytes,
        Ok(_) => {
            kill(&mut child);
            return Err(format!("`{program}` wrote more than {limit} bytes"));
        }
        Err(error) => {
            kill(&mut child);
            return Err(cannot(error));
        }
    };
    // It may have closed the stream and go on running.
    let status = loop {
        if let Some(status) = child.try_wait().map_err(cannot)? {
            break status;
        }
        if Instant::now() >= deadline {
            kill(&mut child);
            return Err(unfinished());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.code().is_none() {
        return Err(format!("`{program}` was ended by a signal"));
    }
    if stream == Stream::Stdout && !status.success() {
        return Err(format!("`{program}` exited with {status}"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl System for LiveSystem {
    fn require_privileged(&self) -> Result<(), String> {
        nft_apply::require_trusted_root().map_err(|error| error.to_string())
    }

    fn manager(&self) -> Option<ServiceManager> {
        detect_manager(
            Path::new("/run/systemd/system").is_dir(),
            Path::new("/run/openrc/softlevel").is_file(),
        )
    }

    fn executable(&self) -> Result<PathBuf, String> {
        std::env::current_exe()
            .map_err(|error| format!("cannot determine the running executable: {error}"))
    }

    fn read_file(&self, path: &Path) -> Result<Option<String>, String> {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("cannot inspect {}: {error}", path.display())),
            Ok(metadata) if !metadata.is_file() => Err(format!(
                "{} is not a regular file (a masked or linked unit?); it was left untouched",
                path.display()
            )),
            Ok(_) => std::fs::read_to_string(path)
                .map(Some)
                .map_err(|error| format!("cannot read {}: {error}", path.display())),
        }
    }

    fn write_file(&self, path: &Path, contents: &str, mode: u32) -> Result<(), String> {
        let temporary = path.with_extension(format!("manyfw-tmp-{}", std::process::id()));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)
            .and_then(|mut file| {
                file.write_all(contents.as_bytes())?;
                // The umask must not widen or narrow the mode.
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&temporary, path));
        written.map_err(|error| {
            let _ = std::fs::remove_file(&temporary);
            format!("cannot write {}: {error}", path.display())
        })
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        std::fs::remove_file(path)
            .map_err(|error| format!("cannot remove {}: {error}", path.display()))
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn run(&self, program: &str, arguments: &[&str]) -> Result<(), String> {
        let output = Command::new(program)
            .args(arguments)
            .output()
            .map_err(|error| format!("cannot run {program}: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        Err(format!(
            "`{program} {}` failed ({}){}",
            arguments.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .last()
                .map_or_else(String::new, |line| format!(": {line}"))
        ))
    }

    fn succeeds(&self, program: &str, arguments: &[&str]) -> Result<bool, String> {
        Command::new(program)
            .args(arguments)
            .output()
            .map(|output| output.status.success())
            .map_err(|error| format!("cannot run {program}: {error}"))
    }

    fn answer(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<String, String> {
        inspect_limited(
            Stream::Answer,
            program,
            arguments,
            &[],
            timeout,
            QUERY_LIMIT,
        )
    }

    fn inspect(
        &self,
        program: &str,
        arguments: &[&str],
        environment: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<String, String> {
        inspect_limited(
            Stream::Stderr,
            program,
            arguments,
            environment,
            timeout,
            INSPECTION_LIMIT,
        )
    }

    fn read_output(
        &self,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> Result<String, String> {
        inspect_limited(
            Stream::Stdout,
            program,
            arguments,
            &[],
            timeout,
            QUERY_LIMIT,
        )
    }

    fn prepare_storage(&self) -> Result<(), String> {
        nft_apply::NftBackend::prepare_recovery_storage().map_err(|error| error.to_string())
    }

    fn record_restore_pending(&self) -> Result<(), String> {
        nft_apply::record_restore_pending().map_err(|error| error.to_string())
    }

    fn fail_unstarted(&self) -> Result<(), String> {
        nft_apply::fail_unstarted_transactions()
            .map(drop)
            .map_err(|error| error.to_string())
    }

    fn restore_blocker(&self) -> Result<Option<RestoreRefusal>, String> {
        nft_apply::restore_refusal().map_err(|error| error.to_string())
    }

    fn has_confirmed_policy(&self) -> Result<bool, String> {
        nft_apply::has_confirmed_policy().map_err(|error| error.to_string())
    }

    fn pause(&self) {
        std::thread::sleep(SETTLE_INTERVAL);
    }

    fn pending_transactions(&self) -> Result<Vec<String>, String> {
        nft_apply::pending_transactions().map_err(|error| error.to_string())
    }

    fn needs_docker_sync(&self) -> Result<bool, String> {
        nft_apply::confirmed_needs().map_err(|error| error.to_string())
    }

    fn lock_transactions(&self) -> Result<Box<dyn std::any::Any>, String> {
        nft_apply::lock_transactions()
            .map(|lock| Box::new(lock) as Box<dyn std::any::Any>)
            .map_err(|error| error.to_string())
    }

    fn remove_owned_table(&self) -> Result<bool, String> {
        nft_apply::remove_owned_table().map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests;
