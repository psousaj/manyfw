#!/usr/bin/env python3
"""Checks an `nft monitor trace` capture of the schema v2 FORWARD scenario.

Hook traversal evidence (#65 stage 2), per probe: each traced packet is
associated with exactly one probe by its packet tuple (never by order or by
being "somewhere in the log"), and each probe needs a trace that ManyFW's
FORWARD chain decides with that probe's expected verdict:

- published: the planned source's connection to the published port, accepted
  by a ManyFW FORWARD rule (`manyfw-rule-v1-*`);
- egress: the container's connection to the planned source's listener
  (container to the planned source, `tcp dport 18090`, never from the
  service port 8080, which would be a reply to the published probe), routed
  to another host, so always through the IP hooks: accepted by the FORWARD
  exemption (`manyfw-exemption-v2-*`) and arriving on the container bridge;
- peer: the peer container's connection to the service container on the
  same bridge, which must have connected. Bridged traffic crosses the IP
  hooks only with bridge netfilter on (`br_netfilter` loaded and
  `net.bridge.bridge-nf-call-iptables` = 1; Docker in native nftables mode
  does not load it), and ManyFW does not assume it either way:
  - bridge netfilter on: it needs a trace accepted by the exemption,
    arriving on the bridge; no trace fails;
  - bridge netfilter off: without a trace it is recorded as delivered on the
    bridge, "not routed through IP hooks" (ManyFW neither blocks nor
    exempts it; container-to-container traffic is out of scope); a trace
    there is judged as with it on.

No traced packet of any probe may be dropped by ManyFW. Reads the capture
offline; never runs a guest or firewall command.

With `--wildcard` (#65 stage-2 Opus audit: a publication on every address,
`-p PORT:8080`, whose Docker DNAT excludes the container's bridge as ingress):

- published: the planned source's connection to PORT is accepted by ManyFW's
  FORWARD allow (`manyfw-rule-v1-*`);
- excluded: the peer container's connection to PORT from the excluded bridge
  is traced, and none of its packets is accepted by that allow (the allow
  excludes the bridge, as Docker's DNAT does), whatever else decides it.

Usage: check-hook-trace.py TRACE BRIDGE PLANNED_SOURCE CONTAINER PEER \\
           --bridge-netfilter=on|off --peer-connected=yes|no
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
    "sport": re.compile(r"\btcp sport (\d+)"),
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
    sport = {int(port) for port in fields["sport"]}
    # The egress probe's own tuple. A packet from the service port is a reply
    # of the published connection, never the egress probe.
    if (
        saddr == {container}
        and daddr == {planned}
        and dport == {EGRESS_PORT}
        and CONTAINER_PORT not in sport
    ):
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


def evaluate(lines, bridge, planned, container, peer, bridge_netfilter, peer_connected):
    """(failures, notes): failures empty when every probe is evidenced; notes
    say how the peer probe was judged."""
    by_probe = {probe: [] for probe in EXPECTED}
    for trace_lines in traces(lines).values():
        probe = probe_of(packet_fields(trace_lines), planned, container, peer)
        if probe:
            by_probe[probe].append(trace_lines)
    failures, notes = [], []
    if not peer_connected:
        failures.append("peer: the container-to-container probe did not connect")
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
            if probe == "peer" and not bridge_netfilter:
                notes.append(
                    "peer: not routed through IP hooks (bridge netfilter off): delivered on "
                    f"{bridge} without crossing ManyFW's chains"
                )
                continue
            failures.append(f"{probe}: no traced packet of this probe")
        elif not decided:
            where = f" arriving on {bridge}" if bridged else ""
            failures.append(
                f"{probe}: no traced packet{where} was accepted by a ManyFW FORWARD {prefix}* rule"
            )
        elif probe == "peer":
            notes.append(
                "peer: routed through IP hooks (bridge netfilter "
                + ("on" if bridge_netfilter else "off")
                + f"), accepted by the ManyFW exemption on {bridge}"
            )
    return failures, notes


def check(lines, bridge, planned, container, peer, bridge_netfilter=True, peer_connected=True):
    """Failures (empty when every probe is evidenced)."""
    return evaluate(lines, bridge, planned, container, peer, bridge_netfilter, peer_connected)[0]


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
    usage = "\n".join(__doc__.strip().splitlines()[-3:])
    if len(argv) != 8:
        raise SystemExit(usage)
    path, bridge, planned, container, peer = argv[1:6]
    options = dict(argument.split("=", 1) for argument in argv[6:] if "=" in argument)
    if (
        options.get("--bridge-netfilter") not in ("on", "off")
        or options.get("--peer-connected") not in ("yes", "no")
    ):
        raise SystemExit(usage)
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    failures, notes = evaluate(
        lines,
        bridge,
        planned,
        container,
        peer,
        options["--bridge-netfilter"] == "on",
        options["--peer-connected"] == "yes",
    )
    for note in notes:
        print(note)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main(sys.argv)
