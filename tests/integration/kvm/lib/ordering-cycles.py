#!/usr/bin/env python3
"""Judge the ordering cycles systemd reported in a boot (#69).

Usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL
       ordering-cycles.py enable STATUS REPORT BEFORE_JOURNAL BOOT_JOURNAL

The first form. Both files are `journalctl -b -o short-monotonic`. BASELINE_JOURNAL is a boot
with everything installed and no ManyFW unit; BOOT_JOURNAL the boot after
`manyfw enable`. Fails when a cycle line of BOOT_JOURNAL names a `manyfw-`
unit, or when one of its cycles (the set of member jobs and of deleted jobs)
was not on the baseline boot. Otherwise prints one line per cycle: each is the
guest's own, not ManyFW's. A cycle line of a form not known here is compared
word for word.

The second holds what `manyfw enable` said (exit STATUS, JSON REPORT) against
the boot after it, on a guest with a cycle of its own that ManyFW's units join.
Which job systemd deletes varies by boot, but a boot with a cycle through the
restore or the supervisor is one `enable` had to report, or say it could not
check. Prints one finding per line, or fails.
"""
import json
import re
import sys

# Only systemd reports cycles; a `sudo` line quoting these words is no report.
SYSTEMD = re.compile(r"\ssystemd\[\d+\]: (.*)$")
CYCLE = re.compile(r"ordering cycle|dependency cycle|cycle found|break cycle|found dependency on",
                   re.IGNORECASE)
UNIT = r"[^\s/]+\.(?:service|socket|target|mount|automount|path|timer|slice|scope|device|swap)"
JOB = rf"{UNIT}/[a-z-]+"
# The units a cycle through which `enable` reports.
REPORTABLE = {"manyfw-restore.service", "manyfw-recovery.service"}
# A unit of ManyFW's. Not every `manyfw-`: the guest's hostname starts so.
MANYFW = re.compile(rf"\bmanyfw-(?=[a-z-]+\.){UNIT}")
# The unit a message is filed under: where systemd happened to start looking.
PREFIX = re.compile(rf"^{UNIT}: ")
# systemd 255 (Ubuntu 24.04): one line per member.
HEAD = re.compile(rf"^Found ordering cycle on ({JOB})$")
MEMBER = re.compile(rf"^Found dependency on ({JOB})$")
# Later releases: every member on one line.
PATH = re.compile(rf"^Found ordering cycle: ({JOB}(?: (?:- )?after {JOB})+)$")
DELETED = re.compile(rf"^Job ({JOB}) deleted to break ordering cycle starting with {JOB}$")


def read(path):
    """The systemd messages of a journal; a journal without any is unusable."""
    with open(path, encoding="utf-8", errors="replace") as source:
        messages = [found.group(1) for found in map(SYSTEMD.search, source.read().splitlines())
                    if found]
    if not messages:
        raise ValueError(f"{path} holds no systemd message: it is not a boot journal")
    return messages


def cycles(messages):
    """The cycles as (members, deleted jobs, unknown lines), in order."""
    found, current = [], None

    def open_cycle():
        found.append((set(), set(), set()))
        return found[-1]

    for message in messages:
        if not CYCLE.search(message):
            continue
        text = PREFIX.sub("", message)
        if match := HEAD.match(text):
            current = open_cycle()
            current[0].add(match.group(1))
        elif match := PATH.match(text):
            current = open_cycle()
            current[0].update(re.findall(JOB, match.group(1)))
        elif match := MEMBER.match(text):
            current = current or open_cycle()
            current[0].add(match.group(1))
        elif match := DELETED.match(text):
            (current or open_cycle())[1].add(match.group(1))
            current = None
        else:
            (current or open_cycle())[2].add(text)
    return [tuple(frozenset(part) for part in cycle) for cycle in found]


def grouped(messages):
    """The cycle messages of each cycle, divided as `cycles` divides them."""
    found, current = [], None
    for message in messages:
        if not CYCLE.search(message):
            continue
        text = PREFIX.sub("", message)
        if current is None or HEAD.match(text) or PATH.match(text):
            current = []
            found.append(current)
        current.append(message)
        if DELETED.match(text):
            current = None
    return found


def named(cycle):
    """Every unit a cycle's messages name: members, search start, deleted job."""
    return {unit for message in cycle for unit in re.findall(UNIT, message)}


def foreign(units):
    return {unit for unit in units if not unit.startswith("manyfw-")}


def judge_enable(status, report, before, boot):
    """What `enable` said, held against the boots; one line per finding."""
    notes = report.get("notes", [])
    unchecked = any("ordering cycle check could not run" in note for note in notes)
    other = any("ordering cycle between other units" in note for note in notes)
    blocker = report.get("restore_ordering_cycle")
    through = [cycle for cycle in grouped(boot) if named(cycle) & REPORTABLE]
    lines = "\n".join(message for cycle in through for message in cycle)
    findings = []
    if blocker is not None:
        if status != 1 or report.get("status") != "enabled_restore_blocked" \
                or blocker.get("state") != "restore_ordering_cycle":
            raise ValueError(f"a reported cycle left exit status {status} and report {report}")
        members = {job.split("/")[0] for cycle in blocker["cycles"] for job in cycle["members"]}
        if not (members & REPORTABLE and foreign(members)):
            raise ValueError("the reported cycle does not name a ManyFW unit and another unit: "
                             f"{sorted(members)}")
        if through and not any(members & named(cycle) & REPORTABLE
                               and members & foreign(named(cycle)) for cycle in through):
            raise ValueError(f"the reported cycle ({sorted(members)}) is not the boot's:\n{lines}")
        findings.append("restore_ordering_cycle reported: " + ", ".join(sorted(members)))
        if not through:
            findings.append("enable_reported_cycle_boot_had_none")
    else:
        if status != 0:
            raise ValueError(f"enable exited {status} without reporting a cycle")
        if through and not unchecked:
            said = "only a cycle between other units" if other else "nothing"
            raise ValueError(f"enable_missed_cycle: enable said {said}, and the next boot has an "
                             f"ordering cycle through ManyFW's units:\n{lines}")
        if unchecked:
            findings.append("enable: the ordering cycle check could not run"
                            + (", and the boot had a cycle through ManyFW's units" if through else ""))
        elif other:
            findings.append("enable reported a cycle between other units")
        else:
            findings.append("no cycle through ManyFW's units in this boot, and enable reported none")
    if any(foreign(named(cycle)) == named(cycle) for cycle in grouped(before)):
        findings.append("the boot before enable had a cycle between other units; enable gave "
                        + ("the" if other else "no") + " `between other units` note (recorded)")
    return findings


def describe(cycle):
    members, deleted, unknown = (", ".join(sorted(part)) or "none" for part in cycle)
    return f"members: {members}; deleted jobs: {deleted}; other lines: {unknown}"


def judge(baseline, boot):
    """One description per cycle of `boot`, all of them the guest's own."""
    for message in boot:
        if CYCLE.search(message) and MANYFW.search(message):
            raise ValueError(f"an ordering cycle names a ManyFW unit: {message}")
    # A baseline that already had ManyFW would excuse ManyFW's own cycles.
    for message in baseline:
        if MANYFW.search(message):
            raise ValueError(f"the baseline boot is not one without ManyFW: {message}")
    known = set(cycles(baseline))
    after = cycles(boot)
    for cycle in after:
        if cycle not in known:
            before = " | ".join(map(describe, sorted(known, key=describe))) or "no cycle"
            raise ValueError("an ordering cycle that the boot before enable did not have "
                             f"({describe(cycle)}); that boot had: {before}")
    return [describe(cycle) for cycle in after]


def main(argv):
    if not (len(argv) == 2 or (len(argv) == 5 and argv[0] == "enable")):
        raise SystemExit("usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL | "
                         "enable STATUS REPORT BEFORE_JOURNAL BOOT_JOURNAL")
    try:
        if len(argv) == 2:
            found = judge(read(argv[0]), read(argv[1]))
        else:
            with open(argv[2], encoding="utf-8") as source:
                report = json.load(source)
            found = judge_enable(int(argv[1]), report, read(argv[3]), read(argv[4]))
        for line in found:
            print(line)
    except (OSError, ValueError) as reason:
        raise SystemExit(str(reason)) from reason


if __name__ == "__main__":
    main(sys.argv[1:])
