#!/usr/bin/env python3
"""Read-only evidence receipt of the VPS host suite (#69), not an authorization.

Usage: issue69-acceptance.py [--expected-commit SHA] EVIDENCE...

Each EVIDENCE is a shard's evidence directory (it holds `gate.json`) or a
directory holding `vps-host-*` ones (a downloaded artifact, or the evidence root
of a local `all` run). The receipt is printed and is passed only when every
shard of lib/vps_host_shards.py is present exactly once, comes from one commit
with a clean worktree (and `--expected-commit`, when given) and one binary per
target installed in its guest, destroyed that guest, and every scenario of the
shard is Passed with at least one check and unchanged foreign state.
NotApplicable passes only for a scenario the plan lists as able to end so, with
the recorded reason the plan accepts for it. SHA-256 receipts detect corruption; they do not authenticate producers.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import sys

_PLAN = pathlib.Path(__file__).resolve().parents[1] / "lib" / "vps_host_shards.py"
_spec = importlib.util.spec_from_file_location("vps_host_shards", _PLAN)
plan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plan)

TORN_DOWN = "Stopped and removed disposable guest state."


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(root, *parts):
    path = root
    require(not path.is_symlink(), f"symlink evidence: {path}")
    for part in parts:
        path = path / part
        require(not path.is_symlink(), f"symlink evidence: {path}")
    require(path.is_file(), f"missing evidence: {path}")
    return path.read_bytes()


def document(root, *parts):
    value = json.loads(read(root, *parts))
    require(isinstance(value, dict), f"not a JSON object: {root.joinpath(*parts)}")
    return value


def evidence_dirs(paths):
    found = []
    for path in paths:
        path = pathlib.Path(path)
        if (path / "gate.json").exists():
            found.append(path)
            continue
        runs = sorted(child for child in path.glob("vps-host-*") if child.is_dir())
        require(runs, f"no VPS host evidence in {path}")
        found.extend(runs)
    return found


def check_record(root, name, reported):
    record = document(root, "records", f"{name}.json")
    require(record.get("scenario") == name, f"record of another scenario: {root}/{name}")
    status = record.get("status")
    require(status == reported, f"gate and record disagree about {name}")
    if status == "NotApplicable":
        require(name in plan.OPTIONAL, f"required scenario is NotApplicable: {name}")
        require(bool(record.get("reason")), f"NotApplicable without a reason: {name}")
        require(plan.not_applicable_accepted(name, record["reason"]),
                f"NotApplicable for another reason than the plan accepts: {name}: "
                f"{record['reason']}")
        return status
    require(status == "Passed",
            f"scenario not Passed: {name} is {status}: {record.get('reason')}")
    require(bool(record.get("checks")), f"Passed scenario with no check: {name}")
    foreign = record.get("foreign_state")
    require(isinstance(foreign, dict) and foreign.get("preserved") is True,
            f"foreign state not preserved: {name}")
    for side in ("before", "after"):
        data = read(root, "scenarios", name, f"foreign-{side}.json")
        require(hashlib.sha256(data).hexdigest() == foreign.get(f"{side}_sha256"),
                f"foreign state {side} does not match its record: {name}")
    require(foreign["before_sha256"] == foreign["after_sha256"],
            f"foreign state changed: {name}")
    return status


def check_shard(root):
    """One shard's evidence; returns its gate and per-scenario statuses."""
    gate = document(root, "gate.json")
    require(gate.get("contract_version") == plan.CONTRACT, f"gate contract mismatch: {root}")
    require(gate.get("suite") == plan.SUITE, f"wrong suite: {root}")
    shard = gate.get("shard")
    require(shard in plan.SHARDS, f"unknown shard: {shard}")
    entry = plan.SHARDS[shard]
    require(gate.get("teardown") == "destroyed", f"guest not destroyed: {shard}")
    require(TORN_DOWN in read(root, "vm-down.log").decode("utf-8", errors="replace"),
            f"no successful teardown log: {shard}")
    require(gate.get("worktree_clean") is True,
            f"the candidate worktree was not clean: {shard}")
    commit, binary = gate.get("candidate_commit"), gate.get("binary_sha256")
    require(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", commit),
            f"invalid candidate commit: {shard}")
    require(isinstance(binary, str) and re.fullmatch("[0-9a-f]{64}", binary),
            f"invalid binary SHA-256: {shard}")
    require(gate.get("binary_target") == entry["target"], f"wrong binary target: {shard}")
    installed = read(root, "installed-binary.sha256").decode().split()
    require(installed == [binary, "/usr/bin/manyfw"],
            f"the binary installed in the guest is not the candidate: {shard}")
    metadata = dict(line.split("=", 1) for line in
                    read(root, "metadata.txt").decode("utf-8", errors="replace").splitlines()
                    if "=" in line)
    for key, expected in (("shard", shard), ("candidate_commit", commit),
                          ("binary_sha256", binary), ("guest_marker", "absent")):
        require(metadata.get(key) == expected, f"metadata {key} disagrees: {shard}")
    reported = gate.get("scenarios")
    require(isinstance(reported, dict) and set(reported) == set(entry["scenarios"]),
            f"the gate does not report exactly the scenarios of shard {shard}")
    records = {path.stem for path in (root / "records").glob("*.json")}
    require(records == set(entry["scenarios"]),
            f"the records are not exactly the scenarios of shard {shard}: "
            + ", ".join(sorted(records ^ set(entry["scenarios"]))))
    statuses = {name: check_record(root, name, reported[name])
                for name in entry["scenarios"]}
    return gate, statuses


def aggregate(paths, expected_commit=None):
    receipt = {"contract_version": plan.CONTRACT, "evidence_gates_passed": False,
               "blockers": []}
    try:
        shards, commits, binaries, not_applicable = {}, set(), {}, []
        for root in evidence_dirs(paths):
            gate, statuses = check_shard(root)
            shard = gate["shard"]
            require(shard not in shards, f"duplicate shard evidence: {shard}")
            shards[shard] = statuses
            commits.add(gate["candidate_commit"])
            binaries.setdefault(gate["binary_target"], set()).add(gate["binary_sha256"])
            not_applicable.extend(f"{shard}/{name}" for name, status in statuses.items()
                                  if status == "NotApplicable")
        missing = sorted(set(plan.SHARDS) - set(shards))
        require(not missing, "missing shard evidence: " + ", ".join(missing))
        require(len(commits) == 1,
                "shards come from different commits: " + ", ".join(sorted(commits)))
        commit = next(iter(commits))
        require(expected_commit is None or commit == expected_commit,
                "evidence is not from the expected commit")
        for target, values in sorted(binaries.items()):
            require(len(values) == 1, f"shards tested different {target} binaries")
        receipt.update(evidence_gates_passed=True, candidate_commit=commit,
                       binary_sha256={target: next(iter(values))
                                      for target, values in sorted(binaries.items())},
                       shards=sorted(shards), not_applicable=sorted(not_applicable))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        receipt["blockers"].append(str(error))
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--expected-commit")
    parser.add_argument("evidence", nargs="+", type=pathlib.Path)
    args = parser.parse_args(argv)
    receipt = aggregate(args.evidence, args.expected_commit)
    print(json.dumps(receipt, indent=2))
    return 0 if receipt["evidence_gates_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
