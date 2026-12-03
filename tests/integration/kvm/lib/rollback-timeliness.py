#!/usr/bin/env python3
"""Measure automatic rollback timeliness from guest-side clock readings.

``watch`` runs inside the disposable guest (read-only: it only reads the
durable transaction record, /proc/uptime and the boot ID). It records each
observed state with the guest's /proc/uptime, the same monotonic source
ManyFW persists as ``confirmed_deadline.monotonic_deadline_seconds``.

``check`` runs on the harness host against that JSON. Rollback must be
observed no earlier than the persisted deadline and no later than the
deadline plus ROLLBACK_MARGIN_SECONDS. The margin is a fixed, unscaled
constant: MANYFW_KVM_TIME_SCALE scales observer patience only and must never
widen this bound. It covers the recovery worker's 0.5 s poll interval, the
guarded rollback itself (whole-ruleset reads, one atomic nft batch, owned
state verification and an fsynced record) and this watcher's 0.05 s poll.

usage: rollback-timeliness.py watch TRANSACTION_ID OUTPUT MAX_WAIT_SECONDS
       rollback-timeliness.py check WATCH_JSON
"""

import glob
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROLLBACK_MARGIN_SECONDS = 10.0
POLL_SECONDS = 0.05
STORE = "/var/lib/manyfw/transactions"
TERMINAL = {"rolled_back", "rollback_failure", "confirmed", "abort", "failure"}


def uptime():
    with open("/proc/uptime", encoding="ascii") as source:
        return float(source.read().split()[0])


def boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as source:
        return source.read().strip()


def load_record(transaction_id):
    for path in glob.glob(os.path.join(STORE, "*.json")):
        if path.endswith(".artifact.json"):
            continue
        try:
            with open(path, encoding="utf-8") as source:
                record = json.load(source)
        except (OSError, ValueError):
            continue
        plan = record.get("plan") if isinstance(record, dict) else None
        if isinstance(plan, dict) and plan.get("transaction_id") == transaction_id:
            return record
    return None


def write_atomically(output, document):
    output = Path(output)
    descriptor, name = tempfile.mkstemp(prefix=f".{output.name}.", dir=output.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            target.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
            target.flush()
            os.fsync(target.fileno())
        os.replace(name, output)
    finally:
        Path(name).unlink(missing_ok=True)


def watch(transaction_id, output, max_wait):
    started_boot = boot_id()
    started = uptime()
    transitions, deadline, plan_deadline = [], None, None
    last_state = None
    while uptime() - started < max_wait:
        record = load_record(transaction_id)
        now = uptime()
        if record is not None:
            state = str(record.get("state", "")).lower()
            if record.get("confirmed_deadline") is not None:
                deadline = record["confirmed_deadline"]
            plan_deadline = record["plan"].get("deadline_seconds")
            if state != last_state:
                transitions.append({"state": state, "uptime": now})
                last_state = state
            if state in TERMINAL:
                break
        time.sleep(POLL_SECONDS)
    write_atomically(output, {
        "transaction_id": transaction_id,
        "boot_id_start": started_boot,
        "boot_id_end": boot_id(),
        "watch_started_uptime": started,
        "poll_seconds": POLL_SECONDS,
        "plan_deadline_seconds": plan_deadline,
        "confirmed_deadline": deadline,
        "transitions": transitions,
    })
    return 0


def check(document):
    """Return a summary; raise ValueError when the rollback was not timely."""
    transitions = document.get("transitions") or []
    if not transitions:
        raise ValueError("watcher observed no transaction state")
    if transitions[0]["state"] != "confirmation":
        raise ValueError(
            "watcher did not observe the pending confirmation state first: "
            f"{transitions[0]['state']}")
    terminal = transitions[-1]
    if terminal["state"] != "rolled_back":
        raise ValueError(f"transaction did not reach rolled_back: {terminal['state']}")
    deadline = document.get("confirmed_deadline")
    if not isinstance(deadline, dict):
        raise ValueError("record has no persisted confirmation deadline")
    boot = document.get("boot_id_start")
    if not boot or boot != document.get("boot_id_end") or boot != deadline.get("boot_id"):
        raise ValueError("boot changed or deadline belongs to another boot")
    monotonic_deadline = deadline.get("monotonic_deadline_seconds")
    if type(monotonic_deadline) is not int or monotonic_deadline <= 0:
        raise ValueError("invalid persisted monotonic deadline")
    observed = float(terminal["uptime"])
    lateness = observed - monotonic_deadline
    if observed < monotonic_deadline:
        raise ValueError(f"rolled back {-lateness:.3f}s before the persisted deadline")
    if lateness > ROLLBACK_MARGIN_SECONDS:
        raise ValueError(
            f"rolled back {lateness:.3f}s after the deadline; "
            f"bound is {ROLLBACK_MARGIN_SECONDS:.1f}s")
    return {
        "transaction_id": document.get("transaction_id"),
        "monotonic_deadline_seconds": monotonic_deadline,
        "rolled_back_observed_uptime": observed,
        "lateness_seconds": round(lateness, 3),
        "margin_seconds": ROLLBACK_MARGIN_SECONDS,
        "margin_scaled": False,
        "watch_poll_seconds": document.get("poll_seconds"),
        "result": "Passed",
    }


def main(arguments):
    if len(arguments) == 4 and arguments[0] == "watch":
        return watch(arguments[1], arguments[2], float(arguments[3]))
    if len(arguments) == 2 and arguments[0] == "check":
        document = json.loads(Path(arguments[1]).read_text(encoding="utf-8"))
        try:
            summary = check(document)
        except (ValueError, KeyError, TypeError) as error:
            print(json.dumps({"result": "Failed", "reason": str(error),
                              "margin_seconds": ROLLBACK_MARGIN_SECONDS}))
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    raise SystemExit(__doc__)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
