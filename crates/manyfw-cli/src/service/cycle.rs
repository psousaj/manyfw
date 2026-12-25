//! `enable`'s look at the next boot's ordering (#68). systemd breaks an
//! ordering cycle by deleting a job of its choosing, so a cycle through
//! `manyfw-restore` or `manyfw-recovery` can keep it from running. `systemd-analyze
//! verify` computes the default target's transaction in a manager of its own,
//! starting no unit, and reports the cycles it breaks.
//!
//! That manager looks for generated units in temporary directories of its own,
//! and a cycle through `cloud-init.target` exists only with what a generator
//! wrote. Running the generators there does not help: before the release that
//! exempts a test run, systemd forks them into a private `/tmp` when it runs as
//! root, and their units are lost (255; seen in KVM run 51688354305). So the
//! check is given the search path the running system manager reports (its
//! `UnitPath` property), which holds what its generators wrote at the last
//! daemon-reload, the one `enable` has just run. No unit generator is
//! started; `verify` does run the host's environment generators, as root like
//! `enable` itself.
//!
//! A boot job systemd deletes along with a cycle's deleted job belongs to that
//! cycle; deleted for anything else, including to resolve conflicting jobs, it
//! is reported as dropped, not as a cycle.
//!
//! Advisory: whatever cannot be read changes no result, and a failure of
//! `systemd-analyze` that neither its output, a signal nor the output's size
//! shows cannot be told from an answer.

use super::System;
use serde::Serialize;
use std::time::{Duration, Instant};

/// What an operator must know of any ordering cycle before rebooting: the job
/// systemd deletes to break it need not be a firewall's.
const UNREACHABLE: &str = "With or without ManyFW, the unit systemd skips can be the SSH server or the network, so the host can boot unreachable: fix the cycle or have console access before rebooting";

const PROGRAM: &str = "systemd-analyze";
const ARGUMENTS: [&str; 3] = ["verify", "--man=no", "default.target"];
const MANAGER: &str = "systemctl";
/// The system manager's own unit search path.
const UNIT_PATH_QUERY: [&str; 2] = ["show", "--property=UnitPath"];
/// Where PID 1's generators write; a search path without it lacks their units.
const GENERATED: &str = "/run/systemd/generator";
/// Debug logging makes systemd say which jobs it installed and enqueued, which
/// shows what was computed: the exit status does not (a cycle leaves it zero,
/// an unrelated warning makes it non-zero).
const ENVIRONMENT: [(&str, &str); 3] = [
    ("SYSTEMD_LOG_LEVEL", "debug"),
    ("SYSTEMD_LOG_TARGET", "console"),
    ("SYSTEMD_COLORS", "0"),
];
/// systemd reports the cycles one walk of its hash tables finds, in an order
/// that differs from run to run, and each deleted job hides the other cycles
/// through it. So a run naming only other units is repeated, this many in all.
const RUNS: usize = 8;
/// For all runs together.
const BUDGET: Duration = Duration::from_secs(30);
const RESTORE_UNIT: &str = "manyfw-restore.service";
const RECOVERY_UNIT: &str = "manyfw-recovery.service";
/// A cycle through one of these blocks.
const BOOT_UNITS: [&str; 2] = [RESTORE_UNIT, RECOVERY_UNIT];
/// Skipped at boot, it costs `docker:` sources their admission only.
const DOCKER_SYNC_UNIT: &str = "manyfw-docker-sync.service";

/// One cycle as systemd printed it, each job as `unit/type`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct OrderingCycle {
    pub(crate) members: Vec<String>,
    pub(crate) deleted_jobs: Vec<String>,
}

impl OrderingCycle {
    fn names(&self, unit: &str) -> bool {
        self.members
            .iter()
            .chain(&self.deleted_jobs)
            .any(|job| job.split('/').next() == Some(unit))
    }

    fn names_boot_unit(&self) -> bool {
        BOOT_UNITS.iter().any(|unit| self.names(unit))
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct OrderingCycleBlocker {
    pub(crate) state: &'static str,
    /// The cycles naming a ManyFW unit in the run that named the restore or
    /// the supervisor.
    pub(crate) cycles: Vec<OrderingCycle>,
    /// What systemd reported, then what it means.
    pub(crate) details: Vec<String>,
}

/// A boot job left out of the transaction with no ordering cycle behind it.
#[derive(Debug, Serialize)]
pub(crate) struct DroppedJobBlocker {
    pub(crate) state: &'static str,
    /// Each job as `unit/type`.
    pub(crate) jobs: Vec<String>,
    /// What systemd reported, then what it means.
    pub(crate) details: Vec<String>,
}

/// In how many computed transactions the restore had no job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Absent {
    #[default]
    Never,
    SomeRuns,
    EveryRun,
}

/// What the check has to say: nothing when the boot is clear.
#[derive(Default)]
pub(super) struct Finding {
    pub(super) notes: Vec<String>,
    pub(super) blocker: Option<OrderingCycleBlocker>,
    pub(super) dropped: Option<DroppedJobBlocker>,
    pub(super) restore_absent: Absent,
}

fn is_job(token: &str) -> bool {
    token.split_once('/').is_some_and(|(unit, job)| {
        unit.rsplit_once('.').is_some_and(|(name, kind)| {
            !name.is_empty()
                && matches!(
                    kind,
                    "service"
                        | "socket"
                        | "target"
                        | "mount"
                        | "automount"
                        | "path"
                        | "timer"
                        | "slice"
                        | "scope"
                        | "device"
                        | "swap"
                )
        }) && !job.is_empty()
            && job
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
    })
}

fn jobs(text: &str) -> impl Iterator<Item = &str> {
    text.split_whitespace()
        .map(|token| token.trim_end_matches([':', ',', ';', '.']))
        .filter(|token| is_job(token))
}

fn add(list: &mut Vec<String>, job: &str) {
    if !list.iter().any(|known| known == job) {
        list.push(job.to_owned());
    }
}

/// The job a line says was deleted because a job it requires was, and that job.
fn deletion(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line.split_once("Deleting job ")?;
    let (job, rest) = rest.split_once(" as dependency of job ")?;
    Some((job, rest.split_whitespace().next()?))
}

/// The job a line says was deleted to resolve conflicting jobs, and those.
/// No dependency line follows for the job itself.
fn conflict(line: &str) -> Option<(&str, &str)> {
    let (_, rest) = line.split_once("Fixing conflicting jobs ")?;
    let (conflicting, rest) = rest.split_once(" by deleting job ")?;
    Some((rest.split_whitespace().next()?, conflicting))
}

fn is_boot_start(job: &str) -> bool {
    BOOT_UNITS
        .iter()
        .any(|unit| job.strip_suffix("/start") == Some(unit))
}

/// Keeps the first reason seen for each job.
fn drop_job(dropped: &mut Vec<(String, String)>, job: &str, why: String) {
    if !dropped.iter().any(|(known, _)| known == job) {
        dropped.push((job.to_owned(), why));
    }
}

/// What one run reported.
#[derive(Default)]
struct Run {
    cycles: Vec<OrderingCycle>,
    /// Boot jobs deleted for a reason no cycle's deletion explains, each with
    /// what systemd said of it.
    dropped: Vec<(String, String)>,
}

/// systemd 255 prints one line per member (`Found ordering cycle on`, then
/// `Found dependency on`), later releases the whole chain on the `Found
/// ordering cycle:` line; both end with the deleted job, or with `Unable to
/// break cycle`. The jobs that require the deleted one follow it as `Deleting
/// job .../start as dependency of job ...`, a line systemd also prints when it
/// drops jobs for other reasons. A job it deletes to resolve conflicting jobs
/// has a line of its own (`Fixing conflicting jobs ... by deleting job ...`).
fn parse(log: &str) -> Run {
    let mut cycles: Vec<OrderingCycle> = Vec::new();
    let mut dropped: Vec<(String, String)> = Vec::new();
    let mut open = false;
    // The latest cycle systemd broke, and every job gone because of that.
    let mut broken = None::<usize>;
    let mut gone: Vec<String> = Vec::new();
    for line in log.lines() {
        if let Some((job, conflicting)) = conflict(line) {
            if is_boot_start(job) {
                let why = format!("deleted to resolve the conflicting jobs {conflicting}");
                drop_job(&mut dropped, job, why);
            }
            continue;
        }
        if let Some((job, required)) = deletion(line) {
            if gone.iter().any(|known| known == required) {
                add(&mut gone, job);
                let cycle = broken.and_then(|index| cycles.get_mut(index));
                if let Some(cycle) = cycle.filter(|_| is_boot_start(job)) {
                    add(&mut cycle.deleted_jobs, job);
                }
            } else if is_boot_start(job) {
                let why = format!("deleted as a dependency of {required}");
                drop_job(&mut dropped, job, why);
            }
            continue;
        }
        let found = line.find("Found ordering cycle");
        let member = found
            .or_else(|| line.find("Found dependency on "))
            .or_else(|| line.find("Unable to break cycle"));
        let deleted = line
            .find("deleted to break ordering cycle")
            .and_then(|end| line.get(..end))
            .and_then(|head| head.rfind("Job ").map(|start| &head[start..]));
        if member.is_none() && deleted.is_none() {
            continue;
        }
        if found.is_some() || !open {
            cycles.push(OrderingCycle::default());
            open = true;
        }
        let Some(cycle) = cycles.last_mut() else {
            continue;
        };
        if let Some(start) = member {
            for job in jobs(&line[start..]) {
                add(&mut cycle.members, job);
            }
            open = !line.contains("Unable to break cycle");
        }
        if let Some(text) = deleted {
            gone.clear();
            for job in jobs(text) {
                add(&mut cycle.deleted_jobs, job);
                add(&mut gone, job);
            }
            broken = Some(cycles.len() - 1);
            open = false;
        }
    }
    cycles.retain(|cycle| !cycle.members.is_empty() || !cycle.deleted_jobs.is_empty());
    Run { cycles, dropped }
}

/// The line that says a start job could not be created.
fn failure(log: &str) -> Option<&str> {
    log.lines().find(|line| {
        line.split_once("Failed to create ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|job| job.trim_end_matches(':').ends_with("/start"))
    })
}

/// Why this answer does not show a computed boot transaction. It does when
/// systemd enqueued the job it was asked for and failed to create none;
/// `Creating .../start job` is logged before it tries, so shows nothing.
fn unusable(answer: &Result<String, String>) -> Option<String> {
    let log = match answer {
        Ok(log) => log,
        Err(error) => return Some(error.clone()),
    };
    if let Some(line) = failure(log) {
        return Some(format!(
            "it could not compute the boot transaction: {}",
            line.trim()
        ));
    }
    let enqueued = |line: &str| line.contains("Enqueued job ") && line.contains("/start as ");
    (!log.lines().any(enqueued)).then(|| "it did not report the boot transaction".into())
}

/// The search path of the running system manager, as `verify` takes it: with
/// no trailing colon, which would append the temporary generator directories.
fn unit_path<S: System>(system: &S) -> Result<String, String> {
    let listed = system
        .read_output(MANAGER, &UNIT_PATH_QUERY, BUDGET)
        .map_err(|error| format!("it could not list the unit search path: {error}"))?;
    let query = format!("{MANAGER} {}", UNIT_PATH_QUERY.join(" "));
    let Some(value) = listed
        .strip_suffix('\n')
        .unwrap_or(&listed)
        .strip_prefix("UnitPath=")
        .filter(|value| !value.contains('\n'))
    else {
        let answer: String = listed.chars().take(200).collect();
        return Err(format!("`{query}` printed an unusable answer: {answer:?}"));
    };
    let directories: Vec<&str> = value.split(' ').filter(|path| !path.is_empty()).collect();
    // A quoted directory is one with a space or the like in its name.
    if let Some(directory) = directories
        .iter()
        .find(|path| !path.starts_with('/') || path.contains([':', '"', '\'', '\\']))
    {
        return Err(format!(
            "`{query}` printed an unusable directory: {directory:?}"
        ));
    }
    if !directories.contains(&GENERATED) {
        return Err(format!(
            "the unit search path of `{query}` does not include {GENERATED}"
        ));
    }
    Ok(directories.join(":"))
}

fn listed(jobs: &[String]) -> String {
    if jobs.is_empty() {
        "none".into()
    } else {
        jobs.join(", ")
    }
}

/// What the runs before a blocker, or all of them, showed.
#[derive(Default)]
struct Earlier {
    foreign: Vec<String>,
    docker_sync: Option<Vec<String>>,
    /// Whether any run reported a cycle.
    cyclic: bool,
    /// Runs whose cycles named no ManyFW unit, with or without cycles.
    runs: usize,
    /// Computed transactions, and those without the restore or the supervisor.
    computed: usize,
    without_restore: usize,
    without_recovery: usize,
    /// Why no further run was made.
    stopped: Option<String>,
}

impl Earlier {
    fn add(&mut self, cycles: &[OrderingCycle]) {
        self.runs += 1;
        for cycle in cycles {
            self.cyclic = true;
            let deleted = if cycle.names(DOCKER_SYNC_UNIT) {
                self.docker_sync.get_or_insert_default()
            } else {
                &mut self.foreign
            };
            for job in &cycle.deleted_jobs {
                add(deleted, job);
            }
        }
    }

    /// With `blocked`, a later run has named a ManyFW unit in a cycle or
    /// dropped its job; `in_cycle` for the former, which is not among `runs`.
    fn finding(self, blocked: bool, in_cycle: bool) -> Finding {
        let seen = |lacking: usize| match lacking {
            0 => Absent::Never,
            lacking if lacking == self.computed && !blocked => Absent::EveryRun,
            _ => Absent::SomeRuns,
        };
        let restore_absent = seen(self.without_restore);
        let computed = self.computed;
        let mut notes = Vec::new();
        let check = "`systemd-analyze verify default.target`";
        for (unit, lacking, every, some) in [
            (
                RESTORE_UNIT,
                self.without_restore,
                "it will not run at boot",
                "it may not run at boot",
            ),
            (
                RECOVERY_UNIT,
                self.without_recovery,
                "the recovery supervisor will not run at boot, so a pending transaction is not rolled back then",
                "the recovery supervisor may not run at boot, and then a pending transaction is not rolled back",
            ),
        ] {
            let advice = "check `systemctl get-default`, and after a boot `manyfw status`";
            match seen(lacking) {
                Absent::Never => {}
                Absent::EveryRun => notes.push(format!(
                    "{check}: the boot transaction does not include {unit}: {every} (seen in {lacking} of {computed} run(s)); {advice}"
                )),
                Absent::SomeRuns => notes.push(format!(
                    "{check}: in {lacking} of {computed} run(s) the boot transaction does not include {unit}: {some}; {advice}"
                )),
            }
        }
        let runs = self.runs;
        let kind = if in_cycle { "earlier run(s)" } else { "run(s)" };
        if let Some(deleted) = self.docker_sync {
            notes.push(format!(
                "{check} reports an ordering cycle through {DOCKER_SYNC_UNIT} (deleted jobs: {}); neither the boot restore nor the recovery supervisor was named by a cycle in {runs} {kind}. systemd picks the job it deletes at random, so a boot may skip docker-sync and leave `docker:` sources unadmitted until it runs: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`",
                listed(&deleted)
            ));
        } else if self.cyclic {
            notes.push(format!(
                "{check} reports an ordering cycle between other units (deleted jobs: {}); no ManyFW unit was named by a cycle in {runs} {kind}. systemd reports one cycle at a time and picks the job it deletes at random, so this does not prove that the boot restore is safe from it: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`. {UNREACHABLE}",
                listed(&self.foreign)
            ));
        }
        if let Some(why) = self.stopped {
            notes.push(format!(
                "{check} stopped after {computed} computed run(s) of at most {RUNS}: {why}. What the other runs would have reported is not known"
            ));
        }
        Finding {
            notes,
            restore_absent,
            ..Finding::default()
        }
    }
}

pub(super) fn check<S: System>(system: &S) -> Finding {
    let started = Instant::now();
    let path = match unit_path(system) {
        Ok(path) => path,
        Err(why) => return unavailable(&why),
    };
    let mut environment = ENVIRONMENT.to_vec();
    environment.push(("SYSTEMD_UNIT_PATH", &path));
    let lacks =
        |log: &str, unit: &str| !log.contains(&format!("Installed new job {unit}/start as "));
    let mut earlier = Earlier::default();
    for run in 0..RUNS {
        let Some(left) = BUDGET
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
        else {
            if run == 0 {
                return unavailable(&format!("it did not finish within {BUDGET:?}"));
            }
            earlier.stopped = Some(format!("the {BUDGET:?} for all runs ran out"));
            break;
        };
        let answer = system.inspect(PROGRAM, &ARGUMENTS, &environment, left);
        let Run { cycles, dropped } = answer.as_ref().map(|log| parse(log)).unwrap_or_default();
        // What names the restore counts even if the rest failed.
        let involved = cycles.iter().any(OrderingCycle::names_boot_unit);
        if involved || !dropped.is_empty() {
            // A run that only drops a job still says what its cycles were.
            if !involved {
                earlier.add(&cycles);
            }
            return Finding {
                blocker: involved.then(|| {
                    blocker(
                        cycles
                            .into_iter()
                            .filter(|cycle| {
                                cycle.names_boot_unit() || cycle.names(DOCKER_SYNC_UNIT)
                            })
                            .collect(),
                    )
                }),
                dropped: (!dropped.is_empty()).then(|| dropped_blocker(dropped)),
                ..earlier.finding(true, involved)
            };
        }
        if let Some(why) = unusable(&answer) {
            if run == 0 {
                return unavailable(&why);
            }
            earlier.stopped = Some(why);
            break;
        }
        // A usable answer is a log.
        let log = answer.unwrap_or_default();
        earlier.computed += 1;
        earlier.without_restore += usize::from(lacks(&log, RESTORE_UNIT));
        earlier.without_recovery += usize::from(lacks(&log, RECOVERY_UNIT));
        if run == 0 && cycles.is_empty() {
            break;
        }
        earlier.add(&cycles);
    }
    earlier.finding(false, false)
}

fn unavailable(why: &str) -> Finding {
    Finding {
        notes: vec![format!(
            "the boot ordering cycle check could not run ({why}); it is advisory and changes nothing: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`"
        )],
        ..Finding::default()
    }
}

fn blocker(cycles: Vec<OrderingCycle>) -> OrderingCycleBlocker {
    let reported = cycles
        .iter()
        .map(|cycle| {
            format!(
                "members: {}, deleted jobs: {}",
                listed(&cycle.members),
                listed(&cycle.deleted_jobs)
            )
        })
        .collect::<Vec<_>>()
        .join(" | ");
    OrderingCycleBlocker {
        state: "restore_ordering_cycle",
        details: vec![
            format!(
                "`systemd-analyze verify default.target` reports an ordering cycle through a ManyFW unit ({reported})"
            ),
            format!(
                "systemd breaks such a cycle at boot by deleting a job of its choosing, not always the same one: it may skip the boot restore or another unit of the cycle. ManyFW cannot fix a cycle between other units. {UNREACHABLE}. The units stay installed and enabled. See the cycle with `journalctl -b | grep 'ordering cycle'`; after a boot that skipped the restore, `manyfw status` reports boot_restore: not_run_this_boot"
            ),
        ],
        cycles,
    }
}

fn dropped_blocker(dropped: Vec<(String, String)>) -> DroppedJobBlocker {
    let reported = dropped
        .iter()
        .map(|(job, required)| format!("{job}, deleted as a dependency of {required}"))
        .collect::<Vec<_>>()
        .join(" | ");
    DroppedJobBlocker {
        state: "restore_job_dropped",
        details: vec![
            format!(
                "`systemd-analyze verify default.target` drops the job of a ManyFW unit from the boot transaction ({reported})"
            ),
            "systemd reported no ordering cycle for it. The units stay installed and enabled, but systemd may drop the job at boot too: after a boot check `manyfw status`, where boot_restore: not_run_this_boot says the restore did not run".into(),
        ],
        jobs: dropped.into_iter().map(|(job, _)| job).collect(),
    }
}
