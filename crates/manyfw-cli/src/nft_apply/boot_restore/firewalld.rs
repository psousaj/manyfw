//! Beside firewalld the boot restore waits until firewalld says its rules are
//! loaded. `After=firewalld.service` is not that: the unit is `Type=dbus`, and
//! firewalld takes its bus name BEFORE it loads its rules (v2.1.1
//! `src/firewall/server/server.py` creates the `BusName`, then `FirewallD()`
//! runs `fw.start()`, and only then does the main loop run), so systemd calls
//! it started too early. A D-Bus call made while the rules load is answered
//! once they are loaded.
//!
//! A unit that is stopping, or has a job pending, is looked at again until it
//! has settled: its rules are about to change.
//!
//! Only firewalld is waited for. The oneshot units (nftables,
//! netfilter-persistent, iptables, UFW) finish once their rules are loaded,
//! and a daemon such as fail2ban adds bans at any time, so `status` is what
//! detects those. Under OpenRC nothing is waited for.
//!
//! Nothing here starts, reloads or changes firewalld: the queries are
//! `systemctl show` and one D-Bus property read without auto-activation.

use super::{BootHost, TxResult, backend_error};
use crate::service::{Ran, ServiceManager};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// For all queries together. firewalld usually starts in a few seconds; the
/// network waits for the restore, so the wait stays short of a minute, and is
/// longer than D-Bus' default call timeout of 25 s.
const DEADLINE: Duration = Duration::from_secs(30);
const PROGRAM: &str = "busctl";
const UNIT_STATE: [&str; 4] = [
    "show",
    "--property=ActiveState",
    "--property=Job",
    "firewalld.service",
];
const MANAGER: &str = "firewalld";
/// `state` of a wait that ended without RUNNING or FAILED.
const UNREPORTED: &str = "unreported";
const FAILED: &str = "FAILED";

/// One wait for a manager to report its rules loaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ManagerWait {
    pub(crate) manager: String,
    /// `RUNNING`, `FAILED`, or `unreported` (the restore then refused).
    pub(crate) state: String,
    pub(crate) waited_ms: u64,
}

/// What a result says of a firewalld that reported it could not load.
pub(super) fn failed_note(waited: &[ManagerWait]) -> Option<&'static str> {
    waited
        .iter()
        .any(|wait| wait.manager == MANAGER && wait.state == FAILED)
        .then_some(
            "firewalld reports that it failed to load its rules (state FAILED): the boot restore validated beside the rules that are loaded",
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    /// Up, with no job pending.
    Active,
    /// Its bus name may not be taken yet.
    Activating,
    /// `deactivating`, or with a job pending; `up` when it is running or
    /// starting all the same.
    Unsettled {
        state: &'static str,
        pending: bool,
        up: bool,
    },
    /// Down, with no job pending.
    NotRunning,
}

/// The first line-safe 200 characters of the last non-empty line.
fn last_line(text: &str) -> String {
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("no error message")
        .chars()
        .filter(|character| !character.is_control())
        .take(200)
        .collect()
}

fn unexpected(program: &str, output: &str) -> String {
    let output = output.trim_end().chars().take(200).collect::<String>();
    format!("unexpected {program} output {output:?}")
}

/// The standard output of a query that exited zero.
fn answered<H: BootHost>(
    host: &H,
    program: &str,
    arguments: &[&str],
    timeout: Duration,
) -> Result<Result<String, String>, String> {
    Ok(match host.run_bounded(program, arguments, timeout)? {
        Ran::Exited {
            success: true,
            stdout,
            ..
        } => Ok(stdout),
        Ran::Exited { stderr, .. } => Err(format!("{program} failed: {}", last_line(&stderr))),
        Ran::TimedOut => Err(format!(
            "{program} did not answer within {} s",
            DEADLINE.as_secs()
        )),
    })
}

fn unit_state<H: BootHost>(host: &H, timeout: Duration) -> Result<Unit, String> {
    let output = answered(host, "systemctl", &UNIT_STATE, timeout)??;
    let property = |name: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    // `systemctl show` prints an empty `Job=` for none: without the line, a
    // pending job cannot be ruled out.
    let (Some(state), Some(job)) = (property("ActiveState"), property("Job")) else {
        return Err(unexpected("systemctl", &output));
    };
    let Some(state) = [
        "active",
        "reloading",
        "refreshing",
        "activating",
        "deactivating",
        "inactive",
        "failed",
    ]
    .into_iter()
    .find(|known| *known == state) else {
        return Err(unexpected("systemctl", &output));
    };
    let pending = !job.is_empty();
    let up = matches!(state, "active" | "reloading" | "refreshing" | "activating");
    Ok(if pending || state == "deactivating" {
        Unit::Unsettled { state, pending, up }
    } else if state == "activating" {
        Unit::Activating
    } else if up {
        Unit::Active
    } else {
        Unit::NotRunning
    })
}

/// Asks a settled firewalld for its `state` until it is `RUNNING` or
/// `FAILED`; `None` when it stopped without having been up or starting here, so
/// it is not part of this boot. An error says why neither was learnt.
fn poll<H: BootHost>(
    host: &H,
    mut unit: Unit,
    remaining: impl Fn() -> Option<Duration>,
) -> Result<Option<&'static str>, String> {
    let deadline = DEADLINE.as_secs();
    // Whether it has been up, or starting: stopping then refuses.
    let mut seen_up = false;
    // What the latest answer was, for the refusal at the deadline.
    let mut last = None::<String>;
    let expired = |last: Option<String>| {
        last.map_or_else(
            || format!("it did not answer within {deadline} s"),
            |last| format!("{last} after {deadline} s"),
        )
    };
    loop {
        let Some(left) = remaining() else {
            return Err(expired(last));
        };
        seen_up |= matches!(
            unit,
            Unit::Active | Unit::Activating | Unit::Unsettled { up: true, .. }
        );
        if let Unit::Unsettled { state, pending, .. } = unit {
            let job = if pending { " with a job pending" } else { "" };
            last = Some(format!("firewalld.service was still {state}{job}"));
        } else {
            // `call`, not `get-property`: busctl honours `--timeout` and
            // `--auto-start` for `call` only. Its own timeout is past ours, so
            // only the kill at the deadline ends a call firewalld has queued.
            let timeout = format!("--timeout={}", left.as_secs() + 1);
            let arguments = [
                "--system",
                "--auto-start=no",
                &timeout,
                "call",
                "org.fedoraproject.FirewallD1",
                "/org/fedoraproject/FirewallD1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                "org.fedoraproject.FirewallD1",
                "state",
            ];
            match host.run_bounded(PROGRAM, &arguments, left)? {
                Ran::TimedOut => return Err(expired(last)),
                Ran::Exited {
                    success: true,
                    stdout,
                    ..
                } => match stdout.trim_end() {
                    "v s \"RUNNING\"" => return Ok(Some("RUNNING")),
                    "v s \"FAILED\"" => return Ok(Some(FAILED)),
                    "v s \"INIT\"" => last = Some("it still reported INIT".into()),
                    _ => return Err(unexpected(PROGRAM, &stdout)),
                },
                Ran::Exited { stderr, .. } => {
                    let error = format!("{PROGRAM} failed: {}", last_line(&stderr));
                    // The unit was looked at before this call: an active one had
                    // its bus name, so the error is no matter of timing.
                    if unit != Unit::Activating {
                        return Err(error);
                    }
                    last = Some(error);
                }
            }
        }
        host.pause();
        if let Some(left) = remaining() {
            unit = unit_state(host, left)?;
            if unit == Unit::NotRunning {
                if !seen_up {
                    return Ok(None);
                }
                return Err("firewalld.service stopped running while it was waited for".into());
            }
        }
    }
}

/// Returns once firewalld is not part of this boot, or has reported that it
/// is done loading (`RUNNING`, or `FAILED`: what is loaded is then all there
/// is). An error refuses the restore: the rules it validates beside cannot be
/// known to be loaded.
pub(super) fn wait<H: BootHost>(host: &H, waited: &mut Vec<ManagerWait>) -> TxResult<()> {
    if host.service_manager() != Some(ServiceManager::Systemd) {
        return Ok(());
    }
    let started = host.monotonic();
    let elapsed = || host.monotonic().saturating_sub(started);
    let remaining = || {
        DEADLINE
            .checked_sub(elapsed())
            .filter(|left| !left.is_zero())
    };
    let unit = unit_state(host, DEADLINE).map_err(|what| {
        backend_error(&format!(
            "cannot tell whether firewalld.service is part of this boot ({what}); the boot restore validates beside a running manager's rules and will not guess"
        ))
    })?;
    if unit == Unit::NotRunning {
        return Ok(());
    }
    let outcome = poll(host, unit, remaining);
    // Nothing is recorded of one that turned out not to be part of this boot.
    if outcome != Ok(None) {
        waited.push(ManagerWait {
            manager: MANAGER.into(),
            state: match outcome {
                Ok(Some(state)) => state,
                _ => UNREPORTED,
            }
            .into(),
            waited_ms: u64::try_from(elapsed().as_millis()).unwrap_or(u64::MAX),
        });
    }
    outcome.map(drop).map_err(|what| {
        backend_error(&format!(
            "firewalld has not reported that its rules are loaded ({what}); the boot restore validates beside its rules and will not guess"
        ))
    })
}
