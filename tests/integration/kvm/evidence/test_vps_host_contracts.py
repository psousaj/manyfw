"""Offline contracts of the VPS host suite (#69).

Nothing here runs a guest or touches a firewall: the plan, the shell libraries,
the registrations and the suite's host-side helpers are checked as text or run
against stand-ins.
"""
import ast
import importlib.util
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

KVM = pathlib.Path(__file__).resolve().parents[1]
ROOT = KVM.parents[2]
SUITE_PATH = KVM / "suites" / "vps-host.sh"
LIBRARIES = sorted((KVM / "lib").glob("vps-*.sh"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


plan = load("vps_host_shards", KVM / "lib" / "vps_host_shards.py")
shards = load("production_recovery_shards", KVM / "lib" / "production_recovery_shards.py")
window = load("rule_window", KVM / "lib" / "rule-window.py")


def scenario_bodies():
    """Every `scenario_<name>` function of the suite's libraries."""
    bodies = {}
    for path in LIBRARIES:
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"(?m)^scenario_([a-z0-9_]+)\(\) \{\n(.*?)^\}\n",
                                 text, re.DOTALL):
            if match.group(1) in bodies:
                raise AssertionError(f"scenario defined twice: {match.group(1)}")
            bodies[match.group(1)] = match.group(2)
    return bodies


class PlanTests(unittest.TestCase):
    def test_the_suite_and_the_plan_name_the_same_scenarios(self):
        bodies = scenario_bodies()
        self.assertEqual(sorted(bodies), plan.all_scenarios())
        self.assertLessEqual(set(plan.OPTIONAL), set(bodies))

    def test_every_scenario_records_foreign_state_and_a_check(self):
        helpers = ("ok ", "expect_refused_then_rolled_back", "expect_restored_before_network",
                   "expect_restore_refused", "expect_published_policy")
        for name, body in scenario_bodies().items():
            with self.subTest(name):
                self.assertIn("foreign_begin", body)
                self.assertTrue(any(helper in body for helper in helpers))

    def test_only_optional_scenarios_may_be_not_applicable(self):
        for name, body in scenario_bodies().items():
            with self.subTest(name):
                self.assertEqual("not_applicable " in body, name in plan.OPTIONAL)

    def test_every_shard_is_well_formed(self):
        self.assertEqual(plan.shard_names(),
                         ["core", "boot", "console", "nat", "docker", "docker-nft", "debian",
                          "ufw", "firewalld", "persistent", "openrc"])
        for name, entry in plan.SHARDS.items():
            with self.subTest(name):
                self.assertEqual(len(entry["scenarios"]), len(set(entry["scenarios"])))
                self.assertIn(entry["platform"], ("ubuntu", "debian", "alpine"))
                self.assertIn(entry["manager"], ("none", "docker", "docker-nftables", "ufw",
                                                 "firewalld", "iptables-persistent"))
                # `core` is the lockout shard; every other one runs the lifecycle.
                if name != "core":
                    self.assertIn("boot_enable_is_read_only", entry["scenarios"])
                    self.assertIn("boot_disable_removes_only_manyfw", entry["scenarios"])

    def test_the_command_line_serves_the_suite(self):
        def run(*arguments):
            return subprocess.run(
                [sys.executable, "-B", str(KVM / "lib" / "vps_host_shards.py"), *arguments],
                capture_output=True, text=True, check=False)
        self.assertEqual(run("names").stdout.split(), plan.shard_names())
        self.assertEqual(run("scenarios", "openrc").stdout.split(),
                         list(plan.SHARDS["openrc"]["scenarios"]))
        self.assertEqual(run("target", "openrc").stdout.strip(), "x86_64-unknown-linux-musl")
        for bad in (("scenarios", "nope"), ("platform",), ("frobnicate",), ()):
            self.assertNotEqual(run(*bad).returncode, 0, bad)


class RegistrationTests(unittest.TestCase):
    def test_run_suite_knows_the_suite_and_its_shards(self):
        text = (KVM / "run-suite.sh").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^suites=\([^)]* vps-host\)$")
        self.assertRegex(text, r"(?ms)^    vps-host\)\n.*?suites/vps-host\.sh\"")
        self.assertIn("export MANYFW_VPS_SHARD=$2", text)
        for args in (("vps-host", "bogus"), ("vps-host", "core", "boot")):
            result = subprocess.run(["bash", str(KVM / "run-suite.sh"), *args],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2, (args, result.stderr))
            self.assertIn("Usage", result.stderr)

    def test_the_workflow_runs_every_shard_and_gates_their_union(self):
        text = (ROOT / ".github" / "workflows" / "compatibility.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^          known=\([^)]* vps-host\)$")
        self.assertIn("tests/integration/kvm/evidence/issue69-acceptance.py", text)
        self.assertIn("pattern: kvm-evidence-vps-host-*-${{ github.sha }}", text)
        jobs = shards.matrix(["vps-host"])
        self.assertEqual(sorted(job["shard"] for job in jobs), sorted(plan.SHARDS))
        for job in jobs:
            self.assertEqual(job["job"], f"vps-host-{job['shard']}")
            self.assertEqual(job["suite"], "vps-host")


    def test_the_docs_name_every_shard_and_scenario(self):
        matrix = (ROOT / "docs" / "TEST-MATRIX.md").read_text(encoding="utf-8")
        section = matrix[matrix.index("## Issue #69:"):]
        for name in (*plan.shard_names(), *plan.all_scenarios()):
            self.assertIn(f"| `{name}` |", section, name)
        ci = (ROOT / "docs" / "CI-CD.md").read_text(encoding="utf-8")
        for text in ("kvm-evidence-vps-host-<shard>-<sha>", "kvm-vps-host-evidence",
                     "issue69-acceptance.py"):
            self.assertIn(text, ci)


class SyntaxTests(unittest.TestCase):
    def test_shell_scripts_parse(self):
        scripts = [SUITE_PATH, KVM / "run-suite.sh", KVM / "suites" / "openrc-recovery.sh",
                   KVM / "lib" / "vm-lib.sh", *LIBRARIES]
        for path in scripts:
            with self.subTest(path.name):
                result = subprocess.run(["bash", "-n", str(path)], capture_output=True,
                                        text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
        for path in sorted((KVM / "guest").glob("vps-*.sh")):
            with self.subTest(path.name):
                result = subprocess.run(["sh", "-n", str(path)], capture_output=True,
                                        text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_python_sources_parse(self):
        for directory in ("guest", "lib"):
            for path in sorted((KVM / directory).glob("*.py")):
                with self.subTest(path.name):
                    ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    def test_every_referenced_harness_file_exists(self):
        for path in (SUITE_PATH, *LIBRARIES):
            text = path.read_text(encoding="utf-8")
            for name in re.findall(r"\$G/([a-z0-9.-]+\.(?:sh|py))", text):
                self.assertTrue((KVM / "guest" / name).is_file() or (KVM / "lib" / name).is_file(),
                                f"{path.name}: {name}")
            for name in re.findall(r"\$(?:LIB|KVM_DIR/lib)/([a-z0-9_.-]+\.(?:sh|py))", text):
                self.assertTrue((KVM / "lib" / name).is_file(), f"{path.name}: {name}")

    def test_a_negated_check_is_never_left_to_errexit(self):
        # `! command` does not stop a `set -e` shell: it needs `|| die`.
        for path in (SUITE_PATH, *LIBRARIES):
            logical = path.read_text(encoding="utf-8").replace("\\\n", " ")
            for line in logical.splitlines():
                if line.lstrip().startswith("! "):
                    self.assertIn("||", line, path.name)


class ScenarioRunnerTests(unittest.TestCase):
    """The suite's own `run_scenario`, with stand-in scenarios."""

    def test_each_scenario_gets_its_own_record(self):
        suite = SUITE_PATH.read_text(encoding="utf-8")
        start = suite.index("run_scenario() {")
        runner = suite[start:suite.index("\n}\n", start) + 3]
        with tempfile.TemporaryDirectory() as directory:
            script = f"""set -euo pipefail
source {KVM / 'lib' / 'vps-common.sh'}
EVIDENCE_TOOL={KVM / 'lib' / 'vps_evidence.py'}
evidence={directory}
foreign_end() {{ echo state >"$scenario_dir/foreign-before.json"; echo state >"$scenario_dir/foreign-after.json"; }}
cleanup_scenario() {{ :; }}
{runner}
helper() {{ false; true; }}
scenario_broken() {{ ok first; helper; ok second; }}
scenario_refused() {{ ok first; die 'wrong answer'; }}
scenario_good() {{ ok held; }}
scenario_absent() {{ not_applicable 'nothing to test'; }}
for name in broken refused good absent; do run_scenario "$name"; done
"""
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                    check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            records = pathlib.Path(directory) / "records"
            statuses = {path.stem: path.read_text() for path in records.glob("*.json")}
        self.assertIn('"status": "Failed"', statuses["broken"])
        # errexit reaches into helpers: nothing after the failing command ran.
        self.assertIn(": false", statuses["broken"])
        self.assertNotIn('"second"', statuses["broken"])
        self.assertIn("wrong answer", statuses["refused"])
        self.assertIn('"status": "Passed"', statuses["good"])
        self.assertIn('"status": "NotApplicable"', statuses["absent"])


class RuleWindowTests(unittest.TestCase):
    SAMPLES = [{"time": 100.0 + i, "listed": 2 <= i <= 12} for i in range(16)]

    @staticmethod
    def probe(start, end, ok):
        return {"start": start, "end": end, "ok": ok}

    def losses(self, count):
        return [self.probe(103 + 2 * i, 104 + 2 * i, False) for i in range(count)]

    def check(self, probes, samples=None, offset=0.0, error=0.1):
        return window.check(samples or self.SAMPLES, probes, offset, error)

    def test_losses_while_listed_and_a_return_are_proof(self):
        summary = self.check(self.losses(3) + [self.probe(114, 114.5, True)])
        self.assertEqual(summary["consecutive_losses"], 3)

    def test_the_clock_offset_is_applied(self):
        probes = [self.probe(p["start"] - 50, p["end"] - 50, p["ok"])
                  for p in self.losses(3) + [self.probe(114, 114.5, True)]]
        self.assertEqual(self.check(probes, offset=50.0)["consecutive_losses"], 3)
        with self.assertRaises(ValueError):
            self.check(probes)

    def test_nothing_else_is_proof(self):
        restored = [self.probe(114, 114.5, True)]
        for why, probes, samples in (
            ("never listed", self.losses(3) + restored,
             [{"time": 100.0 + i, "listed": False} for i in range(16)]),
            ("never removed", self.losses(3) + restored, self.SAMPLES[:13]),
            ("two losses", self.losses(2) + restored, None),
            # A slow probe that ends long after the removal is no loss.
            ("slow probe", self.losses(2) + [self.probe(108, 130, False)] + restored, None),
            ("reachable while listed", [self.probe(105, 105.5, True)] + restored, None),
            ("never restored", self.losses(3), None),
        ):
            with self.subTest(why), self.assertRaises(ValueError):
                self.check(probes, samples)


class SerialConsoleTests(unittest.TestCase):
    """lib/serial-console.py against a scripted console on a Unix socket."""

    def test_it_logs_in_runs_the_script_and_redacts_the_password(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/serial.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)
            received = []

            def console():
                connection, _ = server.accept()
                stream = connection.makefile("rb", buffering=0)

                def line():
                    data = b""
                    while not data.endswith(b"\r"):
                        chunk = stream.read(1)
                        if not chunk:
                            break
                        data += chunk
                    received.append(data[:-1].decode())

                for reply in (b"guest login: ", b"Password: ", b"root@guest:~# ",
                              b"MFWCONSOLE> ", b"__MFW_EXIT:3__\r\n", b""):
                    line()
                    if reply == b"root@guest:~# ":
                        connection.sendall(b"s3cret\r\n")
                    if reply:
                        connection.sendall(reply)
                connection.close()

            worker = threading.Thread(target=console, daemon=True)
            worker.start()
            password = pathlib.Path(directory) / "password"
            password.write_text("s3cret\n")
            result = subprocess.run(
                [sys.executable, "-B", str(KVM / "lib" / "serial-console.py"), path,
                 str(password), "/run/script.sh", "20"],
                capture_output=True, text=True, check=False, timeout=40)
            worker.join(5)
            server.close()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertNotIn("s3cret", result.stdout)
        self.assertEqual(received[1:3], ["root", "s3cret"])
        self.assertIn("bash /run/script.sh;", received[4])


def bash(script, *, timeout=60):
    """A harness snippet with vps-common.sh sourced and no guest anywhere."""
    prelude = f"""set -euo pipefail
scaled() {{ printf '%s' "$1"; }}
source {KVM / 'lib' / 'vps-common.sh'}
"""
    return subprocess.run(["bash", "-c", prelude + script], capture_output=True, text=True,
                          check=False, timeout=timeout)


class HelperTests(unittest.TestCase):
    def test_a_transport_failure_is_not_the_expected_failure(self):
        for status, expected in ((1, 0), (3, 0), (0, 1)):
            result = bash(f"c() {{ return {status}; }}; if guest_fails c; then exit 0; else exit 1; fi")
            self.assertEqual(result.returncode, expected, (status, result.stderr))
        for status in (124, 127, 255):
            result = bash(f"c() {{ return {status}; }}; guest_fails c || true; echo survived")
            self.assertNotEqual(result.returncode, 0, status)
            self.assertNotIn("survived", result.stdout)

    def test_waits_end(self):
        result = bash("try_until 1 false && exit 9; try_until 5 true; wait_until 1 'x' false")
        self.assertEqual(result.returncode, 1)
        self.assertIn("timed out waiting for x", result.stderr)

    def test_an_unreadable_table_list_is_not_an_absent_table(self):
        for listing, passes in (("echo 'table inet other'", True),
                                ("echo 'table inet manyfw'", False),
                                ("return 255", False)):
            result = bash(f"groot() {{ {listing}; }}; expect_no_owned_table; echo held")
            self.assertEqual("held" in result.stdout, passes, (listing, result.stderr))

    def test_a_scenario_passes_only_when_simulator_and_connection_agree(self):
        for verdict, expected, probe, confirmed, passes in (
            ("accepted", "accepted", "true", 0, True),
            ("refused", "refused", "false", 0, True),
            # The simulator accepts what a real connection does not get.
            ("accepted", "accepted", "false", 0, False),
            ("refused", "refused", "true", 0, False),
            # Reached, but the change was no longer in force to confirm.
            ("accepted", "accepted", "true", 1, False),
            # "agree" pins neither outcome, only that both are the same.
            ("accepted", "agree", "true", 0, True),
            ("refused", "agree", "false", 0, True),
            ("accepted", "agree", "false", 0, False),
            ("refused", "agree", "true", 0, False),
        ):
            result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
note() {{ :; }}; wait_ssh() {{ :; }}; expect_applied() {{ APPLY_ID=x; }}; wait_state() {{ :; }}
dry_verdict() {{ VERDICT={verdict}; }}
session_rc() {{ echo {confirmed}; }}
run() {{ :; }}
scenario_dir=/nonexistent
simulate name policy {expected} run {probe}
echo held
""")
            self.assertEqual("held" in result.stdout, passes,
                             (verdict, expected, probe, confirmed, result.stderr))

    def test_a_dnat_to_another_local_address_needs_the_override(self):
        for verdict, connects, passes in (
            ("refused", "true", True),
            # The simulator must never accept a changed destination address.
            ("accepted", "true", False),
            ("refused", "false", False),
        ):
            with tempfile.TemporaryDirectory() as directory:
                result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
scenario_dir={directory}
ssh_source=10.0.2.2
groot() {{ :; }}; confirm_baseline() {{ :; }}; foreign_begin() {{ :; }}; wait_ssh() {{ :; }}
stage_policy() {{ cat >/dev/null; }}
dry_verdict() {{ VERDICT={verdict}; }}; expect_diagnostic() {{ :; }}
session() {{ echo "$*"; }}; expect_applied() {{ :; }}; expect_confirmed() {{ :; }}
harness_connects() {{ {connects}; }}
scenario_lockout_simulator_dnat_local
""")
            self.assertEqual(result.returncode == 0, passes, (verdict, connects, result.stderr))
            if passes:
                self.assertEqual(result.stdout.split("\n")[:2],
                                 ["apply local 60 --allow-management-change", "confirm"])

    def test_a_verdict_counts_only_while_the_drop_rule_stays_listed(self):
        # listed: the successive answers of "is the drop rule listed".
        for listed, probe, verdict in (
            ("0 0", "false", "refused"),
            ("0 0", "true", "accepted"),
            # Rolled back during the probe: the answer proves nothing.
            ("0 1", "true", None),
            ("1 1 1", "false", None),
        ):
            result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
answers=({listed})
asked=0
listed() {{ local status=${{answers[asked]:-1}}; asked=$((asked + 1)); return "$status"; }}
wait_until() {{ shift 2; "$@"; }}
probe_while_listed listed {probe}
echo "$ACTUAL"
""")
            self.assertEqual(result.stdout.strip() or None, verdict, (listed, probe, result.stderr))
            self.assertEqual(result.returncode == 0, verdict is not None, result.stderr)

    def test_source_sets_are_never_vacuously_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            def check(objects):
                listing = pathlib.Path(directory) / "listing.json"
                listing.write_text(json.dumps({"nftables": objects}))
                result = bash(f"""source {KVM / 'lib' / 'vps-docker.sh'}
scenario_dir={directory}
groot() {{ cat {listing}; }}
source_sets_hold 172.31.91.10 && echo holds
source_sets_empty && echo empty
true
""")
                return result.stdout.split()

            def a_set(elements):
                return {"set": {"name": "docker_src_0123456789abcdef_v4_a", "elem": elements}}

            timed = {"elem": {"val": "172.31.91.10", "timeout": 30}}
            self.assertEqual(check([a_set([timed])]), ["holds"])
            self.assertEqual(check([a_set([{"elem": {"val": "172.31.91.100"}}])]), [])
            self.assertEqual(check([a_set([])]), ["empty"])
            self.assertEqual(check([]), [])

    def test_the_cleanup_does_not_match_its_own_pkill(self):
        suite = SUITE_PATH.read_text(encoding="utf-8")
        start = suite.index("cleanup_scenario() (")
        body = suite[start:suite.index("\n)\n", start)]
        guest = body[body.index("groot sh -c '"):]
        self.assertIn("manyfw [a]pply", guest)
        self.assertIn("manyfw [c]onfirm", guest)
        self.assertIsNone(re.search(r"manyfw (apply|confirm)", guest))
        self.assertLess(guest.index("pkill -KILL"), guest.index("rm -f /usr/local/sbin/nft"))


class GuestHelperTests(unittest.TestCase):
    def test_the_nft_shim_reports_an_unsupported_version(self):
        with tempfile.TemporaryDirectory() as directory:
            fault = pathlib.Path(directory) / "fault"
            fault.write_text("old-version\n")
            text = (KVM / "guest" / "vps-nft-fault.sh").read_text(encoding="utf-8")
            shim = pathlib.Path(directory) / "nft"
            shim.write_text(text.replace("/run/mfw-vps/fault", str(fault)))
            result = subprocess.run(["sh", str(shim), "--version"], capture_output=True,
                                    text=True, check=False)
        self.assertEqual(result.stdout, "nftables v1.0.8 (Old Doc Yak)\n", result.stderr)

    def test_the_session_dry_run_applies_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            stub = base / "manyfw"
            stub.write_text(f'#!/bin/sh\necho "$*" >>{base}/calls\necho refusal >&2\nexit 1\n')
            stub.chmod(0o755)
            session = base / "session.sh"
            session.write_text((KVM / "guest" / "vps-session.sh").read_text(encoding="utf-8")
                               .replace("/run/mfw-vps/session", f"{base}/session"))
            result = subprocess.run(
                ["sh", str(session), "dry", "/policy.toml", "60"], capture_output=True, text=True,
                check=False, env={"PATH": f"{base}:/usr/bin:/bin"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((base / "session" / "dry.rc").read_text(), "1\n")
            self.assertEqual((base / "session" / "dry.err").read_text(), "refusal\n")
            self.assertEqual((base / "calls").read_text(),
                             "apply -f /policy.toml --experimental --dry-run --timeout 60\n")


class KeyboardTests(unittest.TestCase):
    """lib/qmp-type.py against a scripted QMP endpoint."""

    def test_it_types_stdin_as_key_strokes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/qmp.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            server.listen(1)
            strokes = []

            def qemu():
                connection, _ = server.accept()
                stream = connection.makefile("rwb", buffering=0)
                stream.write(b'{"QMP": {}}\r\n')
                for line in iter(stream.readline, b""):
                    request = json.loads(line)
                    if request["execute"] == "send-key":
                        strokes.append([key["data"] for key in request["arguments"]["keys"]])
                        stream.write(b'{"event": "RTC_CHANGE"}\r\n')
                    stream.write(b'{"return": {}}\r\n')
                connection.close()

            worker = threading.Thread(target=qemu, daemon=True)
            worker.start()
            result = subprocess.run(
                [sys.executable, "-B", str(KVM / "lib" / "qmp-type.py"), path],
                input="rA_ /.-9\n", capture_output=True, text=True, check=False, timeout=30)
            worker.join(5)
            server.close()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(strokes, [["r"], ["shift", "a"], ["shift", "minus"], ["spc"],
                                   ["slash"], ["dot"], ["minus"], ["9"], ["ret"]])

    def test_an_unknown_character_is_refused_before_any_key(self):
        result = subprocess.run(
            [sys.executable, "-B", str(KVM / "lib" / "qmp-type.py"), "/nonexistent"],
            input="ok!", capture_output=True, text=True, check=False, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no key for character '!'", result.stderr)


class ImageTests(unittest.TestCase):
    def test_the_debian_image_is_the_pinned_one(self):
        text = (KVM / "lib" / "images.env").read_text(encoding="utf-8")
        build = "https://cloud.debian.org/images/cloud/trixie/20261217-2695"
        for line in (
            "DEBIAN_IMAGE=debian-13-genericcloud-amd64-20261217-2695.qcow2",
            f"DEBIAN_URL={build}/debian-13-genericcloud-amd64-20261217-2695.qcow2",
            f"DEBIAN_SUMS_URL={build}/SHA512SUMS",
            "DEBIAN_SHA512=95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb"
            "82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42",
        ):
            self.assertIn(line + "\n", text)
        self.assertIn("ensure_debian_image",
                      (KVM / "fetch-images.sh").read_text(encoding="utf-8"))

    def test_a_cached_debian_image_with_another_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            images = pathlib.Path(directory) / "images"
            images.mkdir()
            (images / "debian-13-genericcloud-amd64-20261217-2695.qcow2").write_text("not it")
            result = subprocess.run(
                ["bash", "-c", f"source {KVM / 'lib' / 'vm-lib.sh'}; ensure_debian_image"],
                capture_output=True, text=True, check=False, timeout=30,
                env={"PATH": "/usr/bin:/bin", "MANYFW_VM_ROOT": directory})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not match its pinned SHA-512", result.stderr)


if __name__ == "__main__":
    unittest.main()
