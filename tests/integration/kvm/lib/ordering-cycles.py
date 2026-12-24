#!/usr/bin/env python3
"""Judge the ordering cycles systemd reported in a boot (#69).

Usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL

Both files are `journalctl -b -o short-monotonic`. BASELINE_JOURNAL is a boot
with everything installed and no ManyFW unit; BOOT_JOURNAL the boot after
`manyfw enable`. Fails when a cycle line of BOOT_JOURNAL names a `manyfw-`
unit, or when one of its cycles (the set of member jobs and of deleted jobs)
was not on the baseline boot. Otherwise prints one line per cycle: each is the
guest's own, not ManyFW's. A cycle line of a form not known here is compared
word for word.
"""
import re
import sys

# Only systemd reports cycles; a `sudo` line quoting these words is no report.
SYSTEMD = re.compile(r"\ssystemd\[\d+\]: (.*)$")
CYCLE = re.compile(r"ordering cycle|dependency cycle|cycle found|break cycle|found dependency on",
                   re.IGNORECASE)
UNIT = r"[^\s/]+\.(?:service|socket|target|mount|automount|path|timer|slice|scope|device|swap)"
JOB = rf"{UNIT}/[a-z-]+"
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
    if len(argv) != 2:
        raise SystemExit("usage: ordering-cycles.py BASELINE_JOURNAL BOOT_JOURNAL")
    try:
        for line in judge(read(argv[0]), read(argv[1])):
            print(line)
    except (OSError, ValueError) as reason:
        raise SystemExit(str(reason)) from reason


if __name__ == "__main__":
    main(sys.argv[1:])
