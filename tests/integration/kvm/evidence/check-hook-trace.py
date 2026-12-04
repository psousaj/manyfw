#!/usr/bin/env python3
"""Checks an `nft monitor trace` capture of the schema v2 FORWARD scenario.

Hook traversal evidence (#65 stage 2), per probe: each traced packet is
associated with exactly one probe by its packet tuple (never by order or by
being "somewhere in the log"), and each probe needs a trace that ManyFW's
FORWARD chain decides with that probe's expected verdict:

- published: the planned source's connection to the published port, accepted
  by a ManyFW FORWARD rule (`manyfw-rule-v1-*`);
- egress: the container's connection to the planned source's listener,
  accepted by the FORWARD exemption (`manyfw-exemption-v2-*`) and arriving on
  the container bridge;
- peer: the peer container's connection to the service container, accepted
  by the exemption and arriving on the container bridge (the br_netfilter
  assumption).

No trace of a probe may be dropped by ManyFW. Reads the capture offline;
never runs a guest or firewall command.

With `--wildcard` (#65 stage-2 Opus audit: a publication on every address,
`-p PORT:8080`, whose Docker DNAT excludes the container's bridge as ingress):

- published: the planned source's connection to PORT is accepted by ManyFW's
  FORWARD allow (`manyfw-rule-v1-*`);
- excluded: the peer container's connection to PORT from the excluded bridge
  is traced, and none of its packets is accepted by that allow (the allow
  excludes the bridge, as Docker's DNAT does), whatever else decides it.

Usage: check-hook-trace.py TRACE BRIDGE PLANNED_SOURCE CONTAINER PEER
       check-hook-trace.py --wildcard TRACE PLANNED_SOURCE PEER PORT
"""

import re
import sys

PUBLISHED_PORT = 18080
CONTAINER_PORT = 8080
EGRESS_PORT = 18090

TRACE_ID = re.compile(r"\btrace id (\S+) ")
FIELDS = {
    "saddr": re.compile(r"\bip saddr (\S+)"),
    "daddr": re.compile(r"\bip daddr (\S+)"),
    "dport": re.compile(r"\btcp dport (\d+)"),
    "iif": re.compile(r'\biif "([^"]+)"'),
}
MANYFW_FORWARD_RULE = " inet manyfw forward rule "


def traces(lines):
    """Trace lines grouped by trace id, in order."""
    grouped = {}
    for line in lines:
        match = TRACE_ID.search(line)
        if match:
            grouped.setdefault(match.group(1), []).append(line)
    return grouped


def packet_fields(trace_lines):
    """The tuple of a trace: every `packet:` line's fields (a translated
    packet shows its new destination in later hooks)."""
    seen = {name: set() for name in FIELDS}
    for line in trace_lines:
        if " packet: " not in line:
            continue
        for name, pattern in FIELDS.items():
            match = pattern.search(line)
            if match:
                seen[name].add(match.group(1))
    return seen


def probe_of(fields, planned, container, peer):
    """The one probe a trace belongs to, or None."""
    saddr, daddr = fields["saddr"], fields["daddr"]
    dport = {int(port) for port in fields["dport"]}
    matches = []
    if saddr == {planned} and (PUBLISHED_PORT in dport or (container in daddr and CONTAINER_PORT in dport)):
        matches.append("published")
    if saddr == {container} and daddr == {planned} and dport == {EGRESS_PORT}:
        matches.append("egress")
    if saddr == {peer} and daddr == {container} and dport == {CONTAINER_PORT}:
        matches.append("peer")
    return matches[0] if len(matches) == 1 else None


def manyfw_verdicts(trace_lines):
    """ManyFW FORWARD rule verdicts of a trace: (comment, verdict) pairs."""
    verdicts = []
    for line in trace_lines:
        if MANYFW_FORWARD_RULE not in line:
            continue
        comment = re.search(r'comment "([^"]+)"', line)
        verdict = re.search(r"\(verdict (\w+)", line)
        if comment and verdict:
            verdicts.append((comment.group(1), verdict.group(1)))
    return verdicts


EXPECTED = {
    "published": ("manyfw-rule-v1-", False),
    "egress": ("manyfw-exemption-v2-", True),
    "peer": ("manyfw-exemption-v2-", True),
}


def check(lines, bridge, planned, container, peer):
    """Failures (empty when every probe is evidenced)."""
    by_probe = {probe: [] for probe in EXPECTED}
    for trace_lines in traces(lines).values():
        probe = probe_of(packet_fields(trace_lines), planned, container, peer)
        if probe:
            by_probe[probe].append(trace_lines)
    failures = []
    for probe, (prefix, bridged) in EXPECTED.items():
        decided = []
        for trace_lines in by_probe[probe]:
            verdicts = manyfw_verdicts(trace_lines)
            if any(verdict == "drop" for _, verdict in verdicts):
                failures.append(f"{probe}: a traced packet was dropped by ManyFW: {verdicts!r}")
            accepted = [comment for comment, verdict in verdicts if verdict == "accept"]
            if accepted and accepted[0].startswith(prefix):
                if bridged and bridge not in packet_fields(trace_lines)["iif"]:
                    continue
                decided.append(trace_lines)
        if not by_probe[probe]:
            failures.append(f"{probe}: no traced packet of this probe")
        elif not decided:
            where = f" arriving on {bridge}" if bridged else ""
            failures.append(
                f"{probe}: no traced packet{where} was accepted by a ManyFW FORWARD {prefix}* rule"
            )
    return failures


def check_wildcard(lines, planned, peer, port):
    """Failures of the wildcard-publication evidence (empty when it holds)."""
    published, excluded = [], []
    for trace_lines in traces(lines).values():
        fields = packet_fields(trace_lines)
        dports = {int(value) for value in fields["dport"]}
        if fields["saddr"] == {planned} and port in dports:
            published.append(trace_lines)
        elif fields["saddr"] == {peer} and port in dports:
            excluded.append(trace_lines)
    failures = []
    allow_prefix = EXPECTED["published"][0]
    accepted_by_allow = lambda trace_lines: any(
        verdict == "accept" and comment.startswith(allow_prefix)
        for comment, verdict in manyfw_verdicts(trace_lines)
    )
    if not published:
        failures.append("published: no traced packet of this probe")
    elif not any(accepted_by_allow(trace_lines) for trace_lines in published):
        failures.append(
            f"published: no traced packet was accepted by a ManyFW FORWARD {allow_prefix}* rule"
        )
    if not excluded:
        failures.append("excluded: no traced packet of the peer's connection")
    for trace_lines in excluded:
        if accepted_by_allow(trace_lines):
            failures.append(
                "excluded: a packet from the excluded bridge was accepted by the ManyFW allow"
            )
            break
    return failures


def main(argv):
    if len(argv) == 6 and argv[1] == "--wildcard":
        path, planned, peer, port = argv[2:]
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        failures = check_wildcard(lines, planned, peer, int(port))
        if failures:
            raise SystemExit("\n".join(failures))
        return
    if len(argv) != 6:
        raise SystemExit(__doc__.strip().splitlines()[-1])
    path, bridge, planned, container, peer = argv[1:]
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    failures = check(lines, bridge, planned, container, peer)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main(sys.argv)
