#!/usr/bin/env python3
"""Evidence records of the VPS host suite (#69). Host side only.

`normalize MODE`      reads a raw guest snapshot (guest/vps-snapshot.py) on
                      stdin and prints the foreign state in canonical form.
`start DIR NAME`      records NAME as Failed ("did not complete") before it runs.
`finish DIR NAME RC`  writes NAME's record from what the scenario left in
                      DIR/scenarios/NAME. RC 0 is Passed, 77 NotApplicable,
                      anything else Failed; a Passed scenario with no recorded
                      check, or whose foreign state changed, is Failed.
`gate DIR ...`        writes DIR/gate.json from the records and the shard plan.

MODE `ordered` keeps the order of rules within each chain (same boot). MODE
`reboot` sorts them: after a boot the managers rebuild their own rules and the
order between independent ones is theirs, not ManyFW's.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import sys

_PLAN = pathlib.Path(__file__).resolve().with_name("vps_host_shards.py")
_spec = importlib.util.spec_from_file_location("vps_host_shards", _PLAN)
plan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plan)

NOT_APPLICABLE = 77
VOLATILE = {"handle", "packets", "bytes", "expires", "index"}
MODES = ("ordered", "reboot")


def _strip(value):
    if isinstance(value, dict):
        return {key: _strip(child) for key, child in value.items() if key not in VOLATILE}
    if isinstance(value, list):
        return [_strip(child) for child in value]
    return value


def _key(value):
    return json.dumps(value, sort_keys=True)


def normalize_nft(document, mode):
    """Foreign nftables objects by table and chain; ManyFW's own table excluded."""
    tables = {}
    for entry in document.get("nftables", []):
        kind, value = next(iter(entry.items()))
        if kind == "metainfo":
            continue
        name = value.get("name") if kind == "table" else value.get("table")
        if value.get("family") == "inet" and name == "manyfw":
            continue
        table = tables.setdefault(f"{value.get('family')} {name}",
                                  {"objects": [], "rules": {}})
        if kind == "rule":
            table["rules"].setdefault(value.get("chain"), []).append(_strip(value))
        else:
            table["objects"].append({kind: _strip(value)})
    for table in tables.values():
        for entry in table["objects"]:
            for body in entry.values():
                if isinstance(body.get("elem"), list):
                    body["elem"] = sorted(body["elem"], key=_key)
        table["objects"].sort(key=_key)
        if mode == "reboot":
            for chain, rules in table["rules"].items():
                table["rules"][chain] = sorted(rules, key=_key)
    return tables


def normalize_save(text, mode):
    """`iptables-save` output by table and chain, without counters or comments."""
    tables, current = {}, None
    for line in text.splitlines():
        line = re.sub(r"\[\d+:\d+\]", "", line).strip()
        if not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith("*"):
            current = tables.setdefault(line[1:], {"chains": [], "rules": {}})
        elif current is None:
            raise ValueError(f"iptables-save line outside a table: {line}")
        elif line.startswith(":"):
            current["chains"].append(line)
        else:
            current["rules"].setdefault(line.split()[1], []).append(line)
    for table in tables.values():
        table["chains"].sort()
        if mode == "reboot":
            for chain, rules in table["rules"].items():
                table["rules"][chain] = sorted(rules)
    return tables


def normalize(snapshot, mode):
    if mode not in MODES:
        raise ValueError(f"unknown normalization mode: {mode}")
    state = {"nftables": normalize_nft(snapshot["nft"], mode)}
    for name in ("iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy"):
        state[name] = normalize_save(snapshot.get(name, ""), mode)
    return state


def canonical(state):
    return json.dumps(state, sort_keys=True, indent=1) + "\n"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lines(path):
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()]


def _write_record(directory, record):
    target = directory / "records" / f"{record['scenario']}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def start(directory, name):
    _write_record(directory, {"scenario": name, "status": "Failed",
                              "reason": "did not complete", "checks": [],
                              "foreign_state": None, "details": []})


def finish(directory, name, code):
    scratch = directory / "scenarios" / name
    checks = _lines(scratch / "checks.txt")
    foreign = None
    before, after = scratch / "foreign-before.json", scratch / "foreign-after.json"
    if before.exists() and after.exists():
        foreign = {"before_sha256": _sha(before), "after_sha256": _sha(after),
                   "preserved": before.read_bytes() == after.read_bytes()}
    reason = None
    if code == NOT_APPLICABLE:
        status = "NotApplicable"
        reason = " ".join(_lines(scratch / "not-applicable.txt")) or None
        if reason is None:
            status, reason = "Failed", "NotApplicable without a reason"
    elif code != 0:
        status = "Failed"
        reason = "; ".join(_lines(scratch / "failure.txt")) or f"exit status {code}"
    elif not checks:
        status, reason = "Failed", "the scenario recorded no check"
    elif foreign is None:
        status, reason = "Failed", "no before and after foreign state was recorded"
    elif not foreign["preserved"]:
        status, reason = "Failed", "foreign firewall state changed"
    else:
        status = "Passed"
    _write_record(directory, {"scenario": name, "status": status, "reason": reason,
                              "checks": checks, "foreign_state": foreign,
                              "details": _lines(scratch / "details.txt")})
    return status


def gate(directory, shard, commit, clean, binary_sha, teardown):
    entry = plan.SHARDS[shard]
    statuses, reasons = {}, {}
    for name in entry["scenarios"]:
        record = directory / "records" / f"{name}.json"
        content = json.loads(record.read_text(encoding="utf-8")) if record.exists() else {}
        statuses[name] = content.get("status", "Failed")
        reasons[name] = content.get("reason")
    document = {"contract_version": plan.CONTRACT, "suite": plan.SUITE, "shard": shard,
                "candidate_commit": commit, "worktree_clean": clean,
                "binary_sha256": binary_sha, "binary_target": entry["target"],
                "teardown": teardown, "scenarios": statuses}
    (directory / "gate.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return all(status == "Passed"
               or (status == "NotApplicable" and plan.not_applicable_accepted(name, reasons[name]))
               for name, status in statuses.items())


def main(argv):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("normalize").add_argument("mode", choices=MODES)
    for name in ("start", "finish"):
        command = commands.add_parser(name)
        command.add_argument("directory", type=pathlib.Path)
        command.add_argument("scenario")
        if name == "finish":
            command.add_argument("code", type=int)
    command = commands.add_parser("gate")
    command.add_argument("directory", type=pathlib.Path)
    command.add_argument("shard", choices=sorted(plan.SHARDS))
    command.add_argument("commit")
    command.add_argument("clean", choices=("true", "false"))
    command.add_argument("binary_sha")
    command.add_argument("teardown", choices=("pending", "destroyed"))
    args = parser.parse_args(argv)
    if args.command == "normalize":
        sys.stdout.write(canonical(normalize(json.load(sys.stdin), args.mode)))
    elif args.command == "start":
        start(args.directory, args.scenario)
    elif args.command == "finish":
        print(finish(args.directory, args.scenario, args.code))
    else:
        if not gate(args.directory, args.shard, args.commit, args.clean == "true",
                    args.binary_sha, args.teardown):
            raise SystemExit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
