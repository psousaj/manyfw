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
//! check is given the search path of the running system manager
//! (`systemd-analyze unit-paths`), which holds what its generators wrote at the
//! last daemon-reload, the one `enable` has just run. No unit generator is
//! started; `verify` does run the host's environment generators, as root like
//! `enable` itself.
//!
//! Advisory: whatever cannot be read changes no result, and a failure of
//! `systemd-analyze` that neither its output, a signal nor the output's size
//! shows cannot be told from an answer.

use super::System;
use serde::Serialize;
use std::time::{Duration, Instant};

const PROGRAM: &str = "systemd-analyze";
const ARGUMENTS: [&str; 3] = ["verify", "--man=no", "default.target"];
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
/// A cycle through one of these blocks.
const BOOT_UNITS: [&str; 2] = [RESTORE_UNIT, "manyfw-recovery.service"];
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

/// What the check has to say: nothing when the boot is clear.
#[derive(Default)]
pub(super) struct Finding {
    pub(super) notes: Vec<String>,
    pub(super) blocker: Option<OrderingCycleBlocker>,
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

/// The ManyFW boot job a line says was deleted along with a job it requires.
fn dropped(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("Deleting job ")?;
    let (job, _) = rest.split_once(" as dependency of job ")?;
    BOOT_UNITS
        .iter()
        .any(|unit| job.strip_suffix("/start") == Some(unit))
        .then_some(job)
}

/// The cycles of one run. systemd 255 prints one line per member (`Found
/// ordering cycle on`, then `Found dependency on`), later releases the whole
/// chain on the `Found ordering cycle:` line; both end with the deleted job,
/// or with `Unable to break cycle`. A boot job deleted along with that one
/// (`Deleting job .../start as dependency of job`) is deleted too.
fn parse(log: &str) -> Vec<OrderingCycle> {
    let mut cycles: Vec<OrderingCycle> = Vec::new();
    let mut open = false;
    for line in log.lines() {
        if let Some(job) = dropped(line) {
            if cycles.is_empty() {
                cycles.push(OrderingCycle::default());
            }
            if let Some(cycle) = cycles.last_mut() {
                add(&mut cycle.deleted_jobs, job);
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
            for job in jobs(text) {
                add(&mut cycle.deleted_jobs, job);
            }
            open = false;
        }
    }
    cycles.retain(|cycle| !cycle.members.is_empty() || !cycle.deleted_jobs.is_empty());
    cycles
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
        .read_output(PROGRAM, &["unit-paths"], BUDGET)
        .map_err(|error| format!("it could not list the unit search path: {error}"))?;
    let directories: Vec<&str> = listed.lines().collect();
    if let Some(line) = directories
        .iter()
        .find(|line| !line.starts_with('/') || line.contains(':'))
    {
        return Err(format!(
            "`{PROGRAM} unit-paths` printed an unusable line: {line:?}"
        ));
    }
    if !directories.contains(&GENERATED) {
        return Err(format!(
            "the unit search path of `{PROGRAM} unit-paths` does not include {GENERATED}"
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

pub(super) fn check<S: System>(system: &S) -> Finding {
    let started = Instant::now();
    let path = match unit_path(system) {
        Ok(path) => path,
        Err(why) => return unavailable(&why),
    };
    let mut environment = ENVIRONMENT.to_vec();
    environment.push(("SYSTEMD_UNIT_PATH", &path));
    let mut foreign: Vec<String> = Vec::new();
    let mut docker_sync: Option<Vec<String>> = None;
    let mut absent = false;
    let mut seen = 0;
    for run in 0..RUNS {
        let Some(left) = BUDGET
            .checked_sub(started.elapsed())
            .filter(|left| !left.is_zero())
        else {
            if run == 0 {
                return unavailable(&format!("it did not finish within {BUDGET:?}"));
            }
            break;
        };
        let answer = system.inspect(PROGRAM, &ARGUMENTS, &environment, left);
        let cycles = answer.as_ref().map(|log| parse(log)).unwrap_or_default();
        // What names the restore counts even if the rest failed.
        if cycles.iter().any(OrderingCycle::names_boot_unit) {
            return Finding {
                notes: Vec::new(),
                blocker: Some(blocker(
                    cycles
                        .into_iter()
                        .filter(|cycle| cycle.names_boot_unit() || cycle.names(DOCKER_SYNC_UNIT))
                        .collect(),
                )),
            };
        }
        if let Some(why) = unusable(&answer) {
            if run == 0 {
                return unavailable(&why);
            }
            break;
        }
        let installed = format!("Installed new job {RESTORE_UNIT}/start as ");
        absent |= answer.is_ok_and(|log| !log.contains(&installed));
        if run == 0 && cycles.is_empty() {
            break;
        }
        seen += 1;
        for cycle in &cycles {
            let deleted = if cycle.names(DOCKER_SYNC_UNIT) {
                docker_sync.get_or_insert_default()
            } else {
                &mut foreign
            };
            for job in &cycle.deleted_jobs {
                add(deleted, job);
            }
        }
    }
    let mut notes = Vec::new();
    if absent {
        notes.push(format!(
            "`systemd-analyze verify default.target`: the boot transaction does not include {RESTORE_UNIT}: it will not run at boot; check `systemctl get-default`, and after a boot `manyfw status`"
        ));
    }
    if let Some(deleted) = docker_sync {
        notes.push(format!(
            "`systemd-analyze verify default.target` reports an ordering cycle through {DOCKER_SYNC_UNIT} (deleted jobs: {}); neither the boot restore nor the recovery supervisor was named in {seen} run(s). systemd picks the job it deletes at random, so a boot may skip docker-sync and leave `docker:` sources unadmitted until it runs: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`",
            listed(&deleted)
        ));
    } else if seen > 0 {
        notes.push(format!(
            "`systemd-analyze verify default.target` reports an ordering cycle between other units (deleted jobs: {}); no ManyFW unit was named in {seen} run(s). systemd reports one cycle at a time and picks the job it deletes at random, so this does not prove that the boot restore is safe from it: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`",
            listed(&foreign)
        ));
    }
    Finding {
        notes,
        blocker: None,
    }
}

fn unavailable(why: &str) -> Finding {
    Finding {
        notes: vec![format!(
            "the boot ordering cycle check could not run ({why}); it is advisory and changes nothing: after a boot check `manyfw status` and `journalctl -b | grep 'ordering cycle'`"
        )],
        blocker: None,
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
            "systemd breaks such a cycle at boot by deleting a job of its choosing, not always the same one: it may skip the boot restore or another unit of the cycle. ManyFW cannot fix a cycle between other units. The units stay installed and enabled. See the cycle with `journalctl -b | grep 'ordering cycle'`; after a boot that skipped the restore, `manyfw status` reports boot_restore: not_run_this_boot".into(),
        ],
        cycles,
    }
}
