#!/usr/bin/env python3
"""Prove that an observed connection loss happened while a drop rule was listed.

A probe that merely took too long must not read as a loss (#70).

`record --pattern RE --out FILE --seconds N` runs IN THE GUEST as root: every
0.5 s it lists `inet manyfw` and appends one JSON sample {"time", "listed"},
`listed` being true when a line of the listing matches RE.

`check --window FILE --probes FILE --offset S --error S` runs on the host.
Probes are JSON lines {"start", "end", "ok"} in host time; `offset` is guest
time minus host time and `error` its uncertainty. A probe counts as a loss only
when it failed and ran wholly between the first sample that listed the rule and
the first later sample that did not. At least three consecutive losses, no
success while the rule was listed, and a success after its removal are required.
"""
import argparse
import json
import re
import subprocess
import sys
import time

REQUIRED_LOSSES = 3


def record(pattern, out, seconds):
    expression = re.compile(pattern)
    deadline = time.monotonic() + seconds
    with open(out, "a", encoding="utf-8") as sink:
        while time.monotonic() < deadline:
            # The distribution nft, never a harness shim on PATH.
            listing = subprocess.run(["/usr/sbin/nft", "-a", "list", "table", "inet", "manyfw"],
                                     capture_output=True, text=True, check=False).stdout
            listed = any(expression.search(line) for line in listing.splitlines())
            sink.write(json.dumps({"time": time.time(), "listed": listed}) + "\n")
            sink.flush()
            time.sleep(0.5)


def check(samples, probes, offset, error):
    """Returns a summary, or raises ValueError saying why nothing is proven."""
    listed = [i for i, sample in enumerate(samples) if sample["listed"]]
    if not listed:
        raise ValueError("the drop rule was never listed")
    if listed != list(range(listed[0], listed[-1] + 1)):
        raise ValueError("the drop rule was not listed contiguously")
    if listed[-1] + 1 >= len(samples):
        raise ValueError("the drop rule was never seen removed")
    first = samples[listed[0]]["time"]
    last_listed = samples[listed[-1]]["time"]
    removed = samples[listed[-1] + 1]["time"]
    losses, run, restored = 0, 0, False
    for probe in probes:
        start, end = probe["start"] + offset, probe["end"] + offset
        if probe["ok"]:
            if start >= first + error and end <= last_listed - error:
                raise ValueError("a new connection succeeded while the drop rule was listed")
            if end >= removed - error and losses >= REQUIRED_LOSSES:
                restored = True
            run = 0
        elif start >= first - error and end <= removed + error:
            run += 1
            losses = max(losses, run)
        else:
            run = 0
    if losses < REQUIRED_LOSSES:
        raise ValueError(
            f"only {losses} consecutive failed probes fall inside the listed window; "
            f"{REQUIRED_LOSSES} are required")
    if not restored:
        raise ValueError("no connection succeeded after the drop rule was removed")
    return {"listed_from": first, "removed_by": removed, "consecutive_losses": losses}


def _lines(path):
    with open(path, encoding="utf-8") as source:
        return [json.loads(line) for line in source if line.strip()]


def main(argv):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("record")
    command.add_argument("--pattern", required=True)
    command.add_argument("--out", required=True)
    command.add_argument("--seconds", type=float, required=True)
    command = commands.add_parser("check")
    command.add_argument("--window", required=True)
    command.add_argument("--probes", required=True)
    command.add_argument("--offset", type=float, required=True)
    command.add_argument("--error", type=float, required=True)
    args = parser.parse_args(argv)
    if args.command == "record":
        record(args.pattern, args.out, args.seconds)
        return
    try:
        summary = check(_lines(args.window), _lines(args.probes), args.offset, args.error)
    except ValueError as reason:
        raise SystemExit(f"loss not proven: {reason}") from reason
    print(json.dumps(summary))


if __name__ == "__main__":
    main(sys.argv[1:])
