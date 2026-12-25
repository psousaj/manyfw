"""Offline tests of the VPS host evidence records and their validator (#69).

Nothing here runs a guest: shard evidence is built with the suite's own
recorder (lib/vps_evidence.py) in temporary directories.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
import tempfile
import unittest

KVM = pathlib.Path(__file__).resolve().parents[1]
COMMIT = "a" * 40
BINARIES = {"x86_64-unknown-linux-gnu": "1" * 64, "x86_64-unknown-linux-musl": "2" * 64}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


acceptance = load("issue69_acceptance", KVM / "evidence" / "issue69-acceptance.py")
evidence = load("vps_evidence", KVM / "lib" / "vps_evidence.py")
plan = acceptance.plan


def write_scenario(root, name, code=0, checks=("held",), before="state\n", after="state\n",
                   reason=None):
    scratch = root / "scenarios" / name
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "checks.txt").write_text("".join(f"{check}\n" for check in checks))
    if before is not None:
        (scratch / "foreign-before.json").write_text(before)
    if after is not None:
        (scratch / "foreign-after.json").write_text(after)
    if reason is not None:
        (scratch / "not-applicable.txt").write_text(reason + "\n")
    evidence.start(root, name)
    return evidence.finish(root, name, code)


def write_shard(base, shard, commit=COMMIT, binary=None, clean=True, teardown="destroyed",
                skip=(), scenarios=None):
    """One shard's evidence directory, as suites/vps-host.sh leaves it."""
    entry = plan.SHARDS[shard]
    binary = binary or BINARIES[entry["target"]]
    root = base / f"vps-host-{shard}-run"
    root.mkdir(parents=True)
    for name in entry["scenarios"]:
        if name not in skip:
            write_scenario(root, name, **(scenarios or {}).get(name, {}))
    evidence.gate(root, shard, commit, clean, binary, teardown)
    (root / "vm-down.log").write_text(acceptance.TORN_DOWN + " Evidence remains.\n")
    (root / "installed-binary.sha256").write_text(f"{binary}  /usr/bin/manyfw\n")
    (root / "metadata.txt").write_text(
        f"shard={shard}\ncandidate_commit={commit}\nbinary_sha256={binary}\n"
        "guest_marker=absent\nID=ubuntu\n")
    return root


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)

    def build(self, omit=(), **overrides):
        for shard in plan.SHARDS:
            if shard not in omit:
                write_shard(self.base, shard, **overrides.get(shard, {}))

    def receipt(self, expected=COMMIT):
        return acceptance.aggregate([self.base], expected)

    def assert_blocked(self, needle, expected=COMMIT):
        receipt = self.receipt(expected)
        self.assertFalse(receipt["evidence_gates_passed"], receipt)
        self.assertRegex(receipt["blockers"][0], needle)

    def test_every_shard_passed_is_accepted(self):
        self.build()
        receipt = self.receipt()
        self.assertEqual(receipt["blockers"], [])
        self.assertTrue(receipt["evidence_gates_passed"])
        self.assertEqual(receipt["candidate_commit"], COMMIT)
        self.assertEqual(receipt["binary_sha256"], BINARIES)
        self.assertEqual(receipt["shards"], sorted(plan.SHARDS))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(acceptance.main(["--expected-commit", COMMIT, str(self.base)]), 0)

    def test_shard_directories_may_be_passed_one_by_one(self):
        self.build()
        receipt = acceptance.aggregate(sorted(self.base.iterdir()), COMMIT)
        self.assertTrue(receipt["evidence_gates_passed"], receipt)

    def test_a_missing_shard_blocks(self):
        self.build(omit=("openrc",))
        self.assert_blocked("missing shard evidence: openrc")

    def test_a_duplicated_shard_blocks(self):
        self.build()
        shutil.copytree(self.base / "vps-host-ufw-run", self.base / "vps-host-ufw-again")
        self.assert_blocked("duplicate shard evidence: ufw")

    def test_no_evidence_blocks(self):
        self.assert_blocked("no VPS host evidence")

    def test_a_missing_scenario_blocks(self):
        self.build(boot={"skip": ("boot_status_after_flush",)})
        self.assert_blocked("records are not exactly|not Passed")

    def test_a_removed_record_blocks(self):
        self.build()
        (self.base / "vps-host-boot-run" / "records" / "boot_status_after_flush.json").unlink()
        self.assert_blocked("records are not exactly")

    def test_a_failed_scenario_blocks(self):
        self.build(core={"scenarios": {"lockout_confirm_tmux_refused": {"code": 1}}})
        self.assert_blocked("lockout_confirm_tmux_refused is Failed")

    def test_a_record_edited_to_passed_disagrees_with_the_gate(self):
        self.build(core={"scenarios": {"lockout_confirm_tmux_refused": {"code": 1}}})
        path = self.base / "vps-host-core-run" / "records" / "lockout_confirm_tmux_refused.json"
        record = json.loads(path.read_text())
        record["status"] = "Passed"
        path.write_text(json.dumps(record))
        self.assert_blocked("gate and record disagree")

    def test_not_applicable_blocks_a_required_scenario(self):
        self.build(console={"scenarios": {
            "lockout_console_serial_confirm": {"code": 77, "reason": "no console"}}})
        self.assert_blocked("required scenario is NotApplicable: lockout_console_serial_confirm")

    NO_PACKAGE = plan.OPTIONAL["lockout_dhcpv6_under_deny"] + "dnsmasq-base"

    def test_not_applicable_passes_only_with_the_accepted_reason(self):
        self.build(core={"scenarios": {
            "lockout_dhcpv6_under_deny": {"code": 77, "reason": self.NO_PACKAGE}}})
        receipt = self.receipt()
        self.assertTrue(receipt["evidence_gates_passed"], receipt)
        self.assertEqual(receipt["not_applicable"], ["core/lockout_dhcpv6_under_deny"])

    def test_not_applicable_for_another_reason_blocks(self):
        self.build(core={"scenarios": {
            "lockout_dhcpv6_under_deny": {"code": 77, "reason": "no DHCPv6 reply"}}})
        self.assert_blocked("another reason than the plan accepts: lockout_dhcpv6_under_deny")

    def test_the_shard_gate_agrees_about_the_reason(self):
        for reason, passed in ((self.NO_PACKAGE, True), ("no DHCPv6 reply", False)):
            with self.subTest(reason):
                root = write_shard(self.base / str(passed), "core", scenarios={
                    "lockout_dhcpv6_under_deny": {"code": 77, "reason": reason}})
                self.assertEqual(evidence.gate(root, "core", COMMIT, True, "1" * 64,
                                               "destroyed"), passed)

    def test_every_scenario_of_every_shard_is_required_unless_declared_optional(self):
        for shard, entry in plan.SHARDS.items():
            for name in entry["scenarios"]:
                with self.subTest(shard=shard, scenario=name):
                    base = self.base / f"{shard}-{name}"
                    reason = plan.OPTIONAL.get(name, "") + "could not run"
                    root = write_shard(base, shard, scenarios={
                        name: {"code": 77, "reason": reason}})
                    if name in plan.OPTIONAL:
                        self.assertEqual(acceptance.check_shard(root)[1][name], "NotApplicable")
                    else:
                        with self.assertRaisesRegex(ValueError, f"NotApplicable: {name}"):
                            acceptance.check_shard(root)
                    shutil.rmtree(base)

    def test_the_adr_0007_scenarios_are_required_of_their_shards(self):
        required = (
            ("boot", "boot_input_destination_cidr_after_reboot"),
            ("nat", "lockout_simulator_v1_pair"),
            ("openrc", "lockout_simulator_v1_pair"),
            ("docker", "docker_forward_default_after_reboot"),
            ("docker-nft", "docker_forward_default_after_reboot"),
            ("docker-nft", "docker_source_refilled_after_reboot"),
        )
        for shard, name in required:
            with self.subTest(shard=shard, scenario=name):
                self.assertNotIn(name, plan.OPTIONAL)
                root = write_shard(self.base / f"{shard}-{name}", shard, skip=(name,))
                with self.assertRaisesRegex(ValueError, f"records are not exactly.*{name}"):
                    acceptance.check_shard(root)

    def test_only_dhcpv6_may_be_not_applicable(self):
        self.assertEqual(list(plan.OPTIONAL), ["lockout_dhcpv6_under_deny"])

    def test_another_commit_blocks(self):
        self.build()
        self.assert_blocked("not from the expected commit", expected="b" * 40)

    def test_shards_from_different_commits_block(self):
        self.build(ufw={"commit": "b" * 40})
        self.assert_blocked("different commits")

    def test_different_binaries_of_one_target_block(self):
        self.build(ufw={"binary": "3" * 64})
        self.assert_blocked("different x86_64-unknown-linux-gnu binaries")

    def test_a_different_installed_binary_blocks(self):
        self.build()
        (self.base / "vps-host-ufw-run" / "installed-binary.sha256").write_text(
            "4" * 64 + "  /usr/bin/manyfw\n")
        self.assert_blocked("installed in the guest is not the candidate")

    def test_a_dirty_worktree_blocks(self):
        self.build(boot={"clean": False})
        self.assert_blocked("worktree was not clean")

    def test_a_guest_that_was_not_destroyed_blocks(self):
        self.build(docker={"teardown": "pending"})
        self.assert_blocked("guest not destroyed: docker")

    def test_a_guest_with_the_harness_marker_blocks(self):
        self.build()
        path = self.base / "vps-host-boot-run" / "metadata.txt"
        path.write_text(path.read_text().replace("guest_marker=absent", "guest_marker=present"))
        self.assert_blocked("metadata guest_marker disagrees")

    def test_edited_foreign_state_blocks(self):
        self.build()
        path = (self.base / "vps-host-boot-run" / "scenarios" / "boot_restore_after_reboot"
                / "foreign-after.json")
        path.write_text("other\n")
        self.assert_blocked("does not match its record")


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def record(self, **arguments):
        status = write_scenario(self.root, "scenario", **arguments)
        record = json.loads((self.root / "records" / "scenario.json").read_text())
        self.assertEqual(record["status"], status)
        return record

    def test_statuses(self):
        for arguments, status, reason in (
            ({}, "Passed", None),
            ({"code": 1}, "Failed", "exit status 1"),
            ({"checks": ()}, "Failed", "recorded no check"),
            ({"after": "changed\n"}, "Failed", "foreign firewall state changed"),
            ({"after": None}, "Failed", "no before and after"),
            ({"code": 77, "reason": "no server"}, "NotApplicable", "no server"),
            ({"code": 77}, "Failed", "without a reason"),
        ):
            with self.subTest(arguments=arguments):
                shutil.rmtree(self.root / "scenarios", ignore_errors=True)
                record = self.record(**arguments)
                self.assertEqual(record["status"], status)
                if reason is None:
                    self.assertIsNone(record["reason"])
                else:
                    self.assertIn(reason, record["reason"])

    def test_a_scenario_that_never_finished_is_failed(self):
        evidence.start(self.root, "scenario")
        record = json.loads((self.root / "records" / "scenario.json").read_text())
        self.assertEqual((record["status"], record["reason"]), ("Failed", "did not complete"))


def snapshot(rules, extra=()):
    nft = [{"metainfo": {"version": "1.0.9"}},
           {"table": {"family": "inet", "name": "other", "handle": 3}},
           {"chain": {"family": "inet", "table": "other", "name": "input", "handle": 1}},
           *({"rule": {"family": "inet", "table": "other", "chain": "input", "handle": index,
                       "expr": [{"counter": {"packets": index, "bytes": 1}}, {verdict: None}]}}
             for index, verdict in enumerate(rules)),
           *extra]
    return {"nft": {"nftables": nft},
            "iptables": "# Generated by iptables-save\n*filter\n:INPUT ACCEPT [1:2]\n"
                        + "".join(f"-A INPUT -p tcp --dport {port} -j ACCEPT\n"
                                  for port in range(len(rules))) + "COMMIT\n"}


class NormalizationTests(unittest.TestCase):
    def test_counters_handles_and_the_owned_table_are_not_foreign_state(self):
        owned = ({"table": {"family": "inet", "name": "manyfw", "handle": 9}},
                 {"chain": {"family": "inet", "table": "manyfw", "name": "input"}})
        first = snapshot(["accept", "drop"])
        second = snapshot(["accept", "drop"], extra=owned)
        for rule in second["nft"]["nftables"]:
            if "rule" in rule:
                rule["rule"]["handle"] += 40
                rule["rule"]["expr"][0]["counter"]["packets"] += 7
        second["iptables"] = second["iptables"].replace("[1:2]", "[5:6]")
        for mode in evidence.MODES:
            self.assertEqual(evidence.normalize(first, mode), evidence.normalize(second, mode))

    def test_rule_order_counts_on_one_boot_only(self):
        first, second = snapshot(["accept", "drop"]), snapshot(["drop", "accept"])
        self.assertNotEqual(evidence.normalize(first, "ordered"),
                            evidence.normalize(second, "ordered"))
        self.assertEqual(evidence.normalize(first, "reboot"),
                         evidence.normalize(second, "reboot"))

    def test_a_removed_foreign_rule_or_table_is_a_change(self):
        first = snapshot(["accept", "drop"])
        for other in (snapshot(["accept"]), {"nft": {"nftables": []}}):
            for mode in evidence.MODES:
                self.assertNotEqual(evidence.normalize(first, mode),
                                    evidence.normalize(other, mode))

    def test_unknown_input_is_refused(self):
        with self.assertRaises(ValueError):
            evidence.normalize(snapshot([]), "loose")
        with self.assertRaises(ValueError):
            evidence.normalize_save("-A INPUT -j ACCEPT\n", "ordered")


if __name__ == "__main__":
    unittest.main()
