#!/usr/bin/env python3
"""Judge the ordering cycles systemd reported in a boot (#69).

Usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL
       ordering-cycles.py enable STATUS REPORT BOOT_JOURNAL
       ordering-cycles.py lost-ssh SERIAL_LOG

The first form. Both files are `journalctl -b -o short-monotonic`. BASELINE_JOURNAL is a boot
with everything installed and no ManyFW unit; BOOT_JOURNAL the boot after
`manyfw enable`. Fails when a cycle line of BOOT_JOURNAL names a `manyfw-`
unit, or when one of its cycles (the set of member jobs and of deleted jobs)
was not on the baseline boot. Otherwise prints one line per cycle: each is the
guest's own, not ManyFW's. A cycle line of a form not known here is compared
word for word.

The second judges what `manyfw enable` said (exit STATUS, JSON REPORT) on a
guest whose own units form an ordering cycle that ManyFW's units join: the
caller has seen it in the boot before. The ordering graph has it at every boot,
so `enable` must report it, whatever job systemd happens to delete. Its check is
known to work on this guest, so one that could not run fails, and so does a job
reported dropped for another reason. BOOT_JOURNAL, the boot after, adds one
rule: with a cycle through the restore or the supervisor there, a cycle between
other units is not enough. Prints one finding per line, or fails.

The third judges a boot that brought no SSH, by the serial log of that boot
alone. It fails unless systemd deleted a job SSH needs to break an ordering
cycle, and otherwise prints the finding.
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
# The units of the stock image's cycle, one of which a reported cycle must name.
STOCK = {"cloud-init.service", "dbus.service", "firewalld.service", "network-pre.target",
         "sysinit.target", "systemd-networkd-wait-online.service", "systemd-networkd.service"}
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
# Once a boot, on the serial console.
KERNEL = re.compile(r"\[ *0\.000000\] Linux version ")
ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Units without whose start this image takes no SSH login: its socket-activated
# server, its network, the targets they start under, and the end of the boot's
# refusal of logins.
SSH_NEEDS = {"ssh.socket", "ssh.service", "systemd-networkd.service", "systemd-networkd.socket",
             "systemd-user-sessions.service", "sockets.target", "basic.target", "sysinit.target"}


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


def judge_enable(status, report, boot):
    """What `enable` said; one line per finding, the verdict first."""
    notes = report.get("notes", [])
    dropped = report.get("restore_job_dropped")
    if dropped is not None:
        raise ValueError("restore_job_dropped: enable reports that systemd drops a job of "
                         "ManyFW's for a reason other than a cycle (a finding), exit status "
                         f"{status}: {json.dumps(dropped)}")
    unchecked = [note for note in notes if "ordering cycle check could not run" in note]
    if unchecked:
        raise ValueError(f"enable_check_could_not_run: {unchecked[0]}")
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
        if not (members & REPORTABLE and members & STOCK):
            raise ValueError("the reported cycle does not name a ManyFW unit and a unit of the "
                             f"image's cycle: {sorted(members)}")
        if through and not any(members & named(cycle) & REPORTABLE
                               and members & foreign(named(cycle)) for cycle in through):
            raise ValueError(f"the reported cycle ({sorted(members)}) is not the boot's:\n{lines}")
        findings.append("restore_ordering_cycle reported: " + ", ".join(sorted(members)))
        if not through:
            findings.append("enable_reported_cycle_boot_had_none")
    else:
        if status != 0:
            raise ValueError(f"enable exited {status} without reporting a cycle")
        if not other:
            raise ValueError("enable_missed_cycle: enable said nothing of an ordering cycle, and "
                             "this image's ordering graph has one"
                             + (f"; the next boot has one through ManyFW's units:\n{lines}"
                                if through else ""))
        if through:
            raise ValueError("enable_missed_cycle: enable said only a cycle between other units, "
                             f"and the next boot has one through ManyFW's units:\n{lines}")
        else:
            findings.append("enable reported a cycle between other units")
    if any("does not include manyfw-restore.service" in note for note in notes):
        findings.append("enable: the boot transaction does not include manyfw-restore.service "
                        "(recorded)")
    return findings


def foreign(units):
    return {unit for unit in units if not unit.startswith("manyfw-")}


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


def judge_lost_ssh(serial):
    """The finding for a boot without SSH whose own serial log explains it."""
    banners = len(KERNEL.findall(serial))
    if banners != 1:
        raise ValueError(f"the serial log of the boot holds {banners} kernel banners, not one")
    found = cycles([match.group(1) for match in
                    map(SYSTEMD.search, ESCAPE.sub("", serial).splitlines()) if match])
    deleted = sorted(set().union(*(jobs for _, jobs, _ in found)))
    lost = [job for job in deleted
            if job.endswith("/start") and job.split("/")[0] in SSH_NEEDS]
    if not lost:
        raise ValueError("no job SSH needs was deleted to break an ordering cycle (deleted "
                         f"jobs: {', '.join(deleted) or 'none'})")
    members = set().union(*(members for members, jobs, _ in found if jobs & set(lost)))
    ours = sorted(job.split("/")[0] for job in members if job.startswith("manyfw-"))
    firewalld = "yes" if "firewalld.service/start" in members else "no"
    return (f"boot_without_ssh_after_cycle: {', '.join(lost)}; ManyFW unit on the cycle: "
            f"{', '.join(ours) or 'none'}; closes through firewalld.service: {firewalld}; "
            f"every deleted job: {', '.join(deleted)}")


def main(argv):
    lost_ssh = len(argv) == 2 and argv[0] == "lost-ssh"
    if not (len(argv) == 2 or (len(argv) == 4 and argv[0] == "enable")):
        raise SystemExit("usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL | "
                         "enable STATUS REPORT BOOT_JOURNAL | lost-ssh SERIAL_LOG")
    try:
        if lost_ssh:
            with open(argv[1], encoding="utf-8", errors="replace") as source:
                found = [judge_lost_ssh(source.read())]
        elif len(argv) == 2:
            found = judge(read(argv[0]), read(argv[1]))
        else:
            with open(argv[2], encoding="utf-8") as source:
                report = json.load(source)
            found = judge_enable(int(argv[1]), report, read(argv[3]))
        for line in found:
            print(line)
    except (OSError, ValueError) as reason:
        raise SystemExit(str(reason)) from reason


if __name__ == "__main__":
    main(sys.argv[1:])
