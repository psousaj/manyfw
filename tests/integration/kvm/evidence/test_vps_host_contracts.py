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
import shutil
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
ordering = load("ordering_cycles", KVM / "lib" / "ordering-cycles.py")


# Shards whose manager owns an INPUT base chain: Apply stands beside it.
MANAGER_SHARDS = ("ufw", "firewalld", "persistent")


def shell_function(path, name):
    """The text of one shell function, to run it against stand-ins."""
    text = path.read_text(encoding="utf-8")
    # The closer of the opener: a guest script inside may end a line with `}`.
    match = (re.search(rf"(?ms)^{name}\(\) \{{\n.*?^\}}\n", text)
             or re.search(rf"(?ms)^{name}\(\) \(\n.*?^\)\n", text))
    if match is None:
        raise AssertionError(f"{path.name} has no function {name}")
    return match.group(0)


def stub_path(directory, stubs, real=()):
    """A PATH holding only stand-ins (shell scripts) and the named real tools."""
    bin_directory = pathlib.Path(directory) / "bin"
    bin_directory.mkdir()
    for name, body in stubs.items():
        stub = bin_directory / name
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    for name in real:
        (bin_directory / name).symlink_to(shutil.which(name))
    return str(bin_directory)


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

    def test_every_ordering_check_has_a_baseline_of_the_same_scenario(self):
        functions = {}
        for path in LIBRARIES:
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"(?m)^([a-z0-9_]+)\(\) \{\n(.*?)^\}\n", text, re.DOTALL):
                functions[match.group(1)] = re.sub(r"(?m)^\s*#.*$", "", match.group(2))

        def calls(body, names):
            found = [match.start() for name in names
                     for match in re.finditer(rf"(?<![\w-]){name}(?![\w-])", body)]
            return min(found, default=None)

        checks = {"expect_no_manyfw_ordering_cycle"}
        while True:
            callers = {name for name, body in functions.items()
                       if not name.startswith("scenario_") and calls(body, checks) is not None}
            if callers <= checks:
                break
            checks |= callers
        self.assertIn("expect_boot_order", checks)

        users = []
        for name, body in functions.items():
            if not name.startswith("scenario_"):
                continue
            used = calls(body, checks)
            if used is None:
                continue
            users.append(name)
            with self.subTest(name):
                recorded = calls(body, {"record_ordering_baseline"})
                self.assertIsNotNone(recorded, "checks the boot order without a baseline")
                self.assertLess(recorded, used)
                # The baseline boot has no ManyFW: it is removed, and not
                # enabled again before the recording.
                before = body[:recorded]
                removed = calls(before, {"remove_manyfw"})
                self.assertIsNotNone(removed, "the baseline boot may have ManyFW")
                self.assertIsNone(calls(before[removed:], {"reset_manyfw", "enable_manyfw",
                                                           "confirm_baseline"}))
        self.assertIn("scenario_manager_ufw_boot_restore_shadowed_allow", users)
        self.assertIn("scenario_manager_ufw_boot_restore_shadowed_dualstack", users)

    def test_every_scenario_records_foreign_state_and_a_check(self):
        helpers = ("ok ", "expect_refused_then_rolled_back", "expect_restored_before_network",
                   "expect_restore_refused", "expect_published_policy",
                   "expect_disable_removes_only_manyfw")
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
                          "ufw", "firewalld", "persistent", "iptables-services", "fail2ban",
                          "fail2ban-pending", "openrc", "openrc-nat"])
        for name, entry in plan.SHARDS.items():
            with self.subTest(name):
                self.assertEqual(len(entry["scenarios"]), len(set(entry["scenarios"])))
                self.assertIn(entry["platform"], ("ubuntu", "debian", "alma", "alpine"))
                self.assertIn(entry["manager"], ("none", "docker", "docker-nftables", "ufw",
                                                 "firewalld", "iptables-persistent",
                                                 "fail2ban", "iptables-services"))
                # `core` is the lockout shard; every other one runs the lifecycle.
                if name in MANAGER_SHARDS:
                    # The stock-image scenario is last: it undoes what made the
                    # firewalld guest a sound bed for the others.
                    ipv6 = ("manager_ipv6_allow_observed" if name == "persistent"
                            else "manager_ipv6_allow_refused")
                    extra = {
                        "firewalld": ("manager_stock_image_foreign_cycle",),
                        "ufw": ("manager_ufw_boot_restore_shadowed_allow",
                                "manager_ufw_boot_restore_shadowed_and_unread_refused",
                                "manager_ufw_boot_restore_shadowed_dualstack"),
                    }.get(name, ())
                    self.assertEqual(entry["scenarios"], (
                        "manager_enable_without_policy",
                        "manager_boot_ordering_without_policy",
                        "manager_disable_without_policy",
                        "manager_apply_beside_manager",
                        "manager_coexistence_survives_reboot",
                        "manager_shadowed_allow_refused",
                        "manager_unread_rule_refused",
                        "manager_changed_after_apply",
                        "manager_disable_after_coexistence",
                        ipv6,
                        *extra,
                    ))
                elif name == "iptables-services":
                    self.assertEqual(entry["scenarios"], (
                        "manager_enable_without_policy",
                        "manager_apply_beside_manager",
                        "manager_coexistence_survives_reboot",
                        "manager_disable_after_coexistence",
                    ))
                elif name != "core":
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
wait_until() {{ :; }}
dry_verdict() {{ VERDICT={verdict}; }}
session_rc() {{ echo {confirmed}; }}
run() {{ :; }}
scenario_dir=/nonexistent
simulate name policy {expected} run {probe}
echo held
""")
            self.assertEqual("held" in result.stdout, passes,
                             (verdict, expected, probe, confirmed, result.stderr))

    def test_a_refused_change_is_judged_only_once_it_is_over(self):
        common = KVM / 'lib' / 'vps-common.sh'
        # The poll from which Apply's result is readable, and the one from
        # which no transaction is live. `wait_ssh` got through at once.
        for readable, ended, judged in (
            (1, 3, "judged at poll 3"),
            (3, 1, "judged at poll 3"),
            (1, 999, None),
            (999, 1, None),
        ):
            result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
{shell_function(common, 'try_until')}
{shell_function(common, 'wait_until')}
scaled() {{ echo "$1"; }}; sleep() {{ SECONDS=$((SECONDS + 10)); }}
die() {{ echo "$*" >&2; exit 1; }}
SESSION=/session polls=0
groot() {{ polls=$((polls + 1)); ((polls >= {readable})); }}
no_pending_transaction() {{ ((polls >= {ended})); }}
note() {{ :; }}; wait_ssh() {{ :; }}; wait_state() {{ :; }}
expect_applied() {{ echo "judged at poll $polls"; APPLY_ID=x; }}
dry_verdict() {{ VERDICT=refused; }}; run() {{ :; }}; probe() {{ false; }}
simulate name policy refused run probe
""")
            self.assertEqual(result.returncode == 0, judged is not None, result.stderr)
            self.assertEqual(result.stdout.strip(), judged or "", (readable, ended))

    def test_a_dnat_to_a_listening_local_address_applies_without_the_override(self):
        for verdict, connects, diagnostic, passes in (
            ("accepted", "true", "", True),
            # The listener on the new address makes a refusal wrong.
            ("refused", "true", "", False),
            ("accepted", "false", "", False),
            ("accepted", "true", "what listens there is not known", False),
        ):
            with tempfile.TemporaryDirectory() as directory:
                pathlib.Path(directory, "local-dry-dry.json").write_text(json.dumps(
                    {"management": {"check": "new_connection_accepted",
                                    "warnings": [diagnostic]}}))
                result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
scenario_dir={directory}
ssh_source=10.0.2.2
groot() {{ :; }}; confirm_baseline() {{ :; }}; foreign_begin() {{ :; }}; wait_ssh() {{ :; }}
stage_policy() {{ cat >/dev/null; }}
dry_verdict() {{ VERDICT={verdict}; }}
session() {{ echo "$*"; }}; expect_applied() {{ :; }}; expect_confirmed() {{ :; }}
harness_connects() {{ {connects}; }}
scenario_lockout_simulator_dnat_local
""")
            self.assertEqual(result.returncode == 0, passes,
                             (verdict, connects, diagnostic, result.stderr))
            if passes:
                self.assertEqual(result.stdout.split("\n")[:2], ["apply local 60", "confirm"])

    def test_the_no_listener_dnat_needs_all_three_listener_verdicts(self):
        nothing = "nothing listens on 10.0.2.15:2200"
        other = ("a different listening socket than the one serving 198.18.51.1:2200 may "
                 "answer on 10.0.2.15:2200")

        def run(verdicts="accepted refused refused accepted", rc=1, ruleset=("r", "r"),
                listening="", said=(nothing, other)):
            with tempfile.TemporaryDirectory() as directory:
                for name, text in (("nolistener-dry-dry", said[0]),
                                   ("nolistener-apply-apply", said[0]),
                                   ("other-socket-dry-dry", said[1])):
                    pathlib.Path(directory, f"{name}.err").write_text(json.dumps(
                        {"status": "error", "diagnostic": f"management path: x ({text})"}) + "\n")
                result = bash(f"""source {KVM / 'lib' / 'vps-nat.sh'}
scenario_dir={directory} ssh_source=10.0.2.2 GUEST_USER=mfw PRIV=sudo G=/g
primary_interface() {{ echo eth0; }}; primary_address() {{ echo 10.0.2.15; }}
reset_manyfw() {{ :; }}; foreign_begin() {{ :; }}; alt_sshd_start() {{ echo "sshd $1"; }}
alt_peer() {{ :; }}; wait_until() {{ :; }}; not_listening_on() {{ [[ -z "{listening}" ]]; }}
stage_policy() {{ cat >{directory}/$1.toml; }}; groot() {{ :; }}
verdicts=({verdicts}); asked=0
dry_verdict() {{ VERDICT=${{verdicts[asked]}}; asked=$((asked + 1)); }}
alt_session() {{ :; }}
fetch_session() {{ echo {rc} >"$scenario_dir/$1-apply.rc"; }}
ruleset_bytes() {{ case $1 in *before*) echo {ruleset[0]} ;; *) echo {ruleset[1]} ;; esac >"$1"; }}
records_listing() {{ echo same >"$1"; }}
no_pending_transaction() {{ :; }}; expect_no_owned_table() {{ :; }}
scenario_lockout_simulator_dnat_no_listener
""")
                policies = [pathlib.Path(directory, f"{name}.toml") for name in ("altplain", "nolistener")]
                policies = [path.read_text() if path.exists() else "" for path in policies]
            return result.returncode == 0, result.stdout + result.stderr, policies

        passed, log, (plain, natted) = run()
        self.assertTrue(passed, log)
        self.assertEqual([line for line in log.split("\n") if line.startswith("sshd ")],
                         ["sshd 198.18.51.1", "sshd 0.0.0.0"])
        # The planner refuses an allow of host:self beside its own dnat.
        self.assertIn('id = "vps-alt"', plain)
        self.assertNotIn('id = "vps-alt"', natted)
        self.assertIn('to_address = "10.0.2.15"', natted)
        for why, arguments in (
            ("the control refused", {"verdicts": "refused refused refused accepted"}),
            ("accepted with nothing listening", {"verdicts": "accepted accepted refused accepted"}),
            ("accepted on another socket", {"verdicts": "accepted refused accepted accepted"}),
            ("refused on the wildcard", {"verdicts": "accepted refused refused refused"}),
            ("applied", {"rc": 0}),
            ("a ruleset change", {"ruleset": ("r", "s")}),
            ("something already listening", {"listening": "x"}),
            ("another reason", {"said": ("what listens there is not known", other)}),
            ("another reason on the other socket", {"said": (nothing, nothing)}),
        ):
            with self.subTest(why):
                self.assertFalse(run(**arguments)[0])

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
        # No `pkill -f` pattern of the script matches the script's own text.
        for pattern in re.findall(r'pkill (?:-[A-Z]+ )?-f "([^"]+)"', guest):
            self.assertIsNone(re.search(pattern, guest), pattern)
        self.assertIn("manyfw [a]pply", guest)
        self.assertIn("manyfw [c]onfirm", guest)
        self.assertIsNone(re.search(r"manyfw (apply|confirm)", guest))
        self.assertLess(guest.index("pkill -KILL"), guest.index("rm -f /usr/local/sbin/nft"))


class ForeignUnitTests(unittest.TestCase):
    """What `disable changed other services` compares."""

    def listing(self, units):
        with tempfile.TemporaryDirectory() as directory:
            units_file = pathlib.Path(directory) / "units"
            units_file.write_text("".join(f"{name} {state} enabled\n" for name, state in units))
            path = stub_path(directory, {"systemctl": f"cat {units_file}"},
                             real=("sh", "cat", "grep", "awk"))
            result = bash(f"""{shell_function(KVM / 'lib' / 'vps-boot.sh', 'foreign_units')}
systemd_guest() {{ :; }}
groot() {{ PATH={path} "$@"; }}
foreign_units {directory}/out
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            return (pathlib.Path(directory) / "out").read_text()

    def test_a_changed_session_scope_is_no_change(self):
        before = self.listing([("ssh.service", "enabled"), ("session-61.scope", "transient")])
        after = self.listing([("ssh.service", "enabled"), ("session-66.scope", "transient")])
        self.assertEqual(before, after)
        self.assertIn("ssh.service enabled", before)

    def test_every_persistent_foreign_unit_is_still_compared(self):
        for state in ("enabled", "disabled", "static", "masked", "generated",
                      "enabled-runtime", "alias", "indirect"):
            with self.subTest(state):
                self.assertIn(f"ufw.service {state}", self.listing([("ufw.service", state)]))
        self.assertNotEqual(self.listing([("ufw.service", "enabled")]),
                            self.listing([("ufw.service", "disabled")]))
        self.assertNotIn("manyfw-restore", self.listing([("manyfw-restore.service", "enabled")]))


class DnatCleanupTests(unittest.TestCase):
    """A confirmed dnat translates the harness's SSH to an address on mfw-addr."""

    def release(self, disable_status=0, pending=False):
        result = bash(f"""{shell_function(KVM / 'lib' / 'vps-nat.sh', 'release_dnat_address')}
try_until() {{ shift; "$@"; }}
no_pending_transaction() {{ {'false' if pending else 'true'}; }}
groot() {{
    printf 'CALL %s\\n' "$(printf '%s ' "$@" | tr '\\n' ' ')" >&2
    case "$*" in *'"$(cat /run/mfw-vps/disable.rc)" = 0'*) return {disable_status} ;; esac
}}
release_dnat_address
""")
        calls = [line for line in result.stderr.splitlines() if line.startswith("CALL ")]
        return result.returncode, calls

    def test_the_policy_is_removed_before_the_address_in_separate_guest_calls(self):
        status, calls = self.release()
        self.assertEqual(status, 0, calls)
        removal = [i for i, call in enumerate(calls) if "manyfw disable" in call]
        deletion = [i for i, call in enumerate(calls) if "ip link delete mfw-addr" in call]
        self.assertEqual((len(removal), len(deletion)), (1, 1), calls)
        self.assertLess(removal[0], deletion[0], calls)
        # The removal ends the translation of the connection that carries it.
        self.assertIn("nohup", calls[removal[0]])
        self.assertTrue(any("test -s /run/mfw-vps/disable.rc" in call
                            for call in calls[removal[0]:deletion[0]]), calls)

    def test_the_address_stays_while_the_policy_may(self):
        for arguments in ({"disable_status": 1}, {"pending": True}):
            with self.subTest(arguments):
                status, calls = self.release(**arguments)
                self.assertNotEqual(status, 0, calls)
                self.assertFalse([c for c in calls if "ip link delete" in c], calls)

    def test_the_cleanup_leaves_the_address_to_the_release(self):
        body = shell_function(SUITE_PATH, "cleanup_scenario")
        self.assertIn("[ -e /etc/mfw-vps/dnat-address ] || ip link delete mfw-addr", body)
        self.assertIn("release_dnat_address || exit 3", body)

    def test_the_openrc_boot_service_recreates_the_address_too(self):
        # Cut by hand: the init script's own `}` ends `shell_function` early.
        suite = SUITE_PATH.read_text(encoding="utf-8")
        service = suite[suite.index("#!/sbin/openrc-run"):suite.index("\nGUEST\n")]
        self.assertIn("[ ! -e /etc/mfw-vps/dnat-address ] || "
                      "sh /usr/local/lib/mfw-vps/vps-boot-state.sh net", service)

    def test_the_address_returns_at_boot_while_the_scenario_needs_it(self):
        scenario = scenario_bodies()["lockout_simulator_dnat_local"]
        self.assertLess(scenario.index("/etc/mfw-vps/dnat-address"),
                        scenario.index("confirm_baseline"))
        script = (KVM / "guest" / "vps-boot-state.sh").read_text(encoding="utf-8")
        for marked in (True, False):
            with self.subTest(marked), tempfile.TemporaryDirectory() as directory:
                marker = pathlib.Path(directory) / "dnat-address"
                if marked:
                    marker.touch()
                log = pathlib.Path(directory) / "log"
                # `ip netns list` names the client namespace: the state after
                # the first boot, where the rest of `net` does nothing.
                path = stub_path(directory, {
                    "ip": f'echo "$*" >>{log}\ncase "$*" in "netns list") echo vpsclient ;; '
                          '"link show mfw-addr") exit 1 ;; esac',
                }, real=("grep",))
                copy = pathlib.Path(directory) / "state.sh"
                copy.write_text(re.sub(r"(?m)^PATH=.*$", f"PATH={path}", script)
                                .replace("/etc/mfw-vps/dnat-address", str(marker)))
                result = subprocess.run(["/bin/sh", str(copy), "net"], capture_output=True,
                                        text=True, check=False, env={"PATH": path})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("address add 192.0.2.77/32 dev mfw-addr" in log.read_text(),
                                 marked, log.read_text())


class XtablesCleanupTests(unittest.TestCase):
    """The iptables rules of one boot scenario must leave no table behind."""

    def remove(self, tables="table inet vps_foreign", legacy=""):
        with tempfile.TemporaryDirectory() as directory:
            names = pathlib.Path(directory) / "ip_tables_names"
            names.write_text(legacy)
            path = stub_path(directory, {"nft": f"echo '{tables}'"}, real=("grep",))
            result = bash(f"""{shell_function(KVM / 'lib' / 'vps-boot.sh', 'remove_harness_xtables')}
reboot_guest() {{ echo REBOOT >&2; }}
groot() {{
    echo "CALL $1 $2 $3" >&2
    [[ $1 == sh ]] || return 0
    local script=${{3//\/usr\/sbin\/nft/nft}}
    PATH={path} /bin/sh -c "${{script//\/proc\/net\/ip_tables_names/{names}}}"
}}
remove_harness_xtables
""")
        return result.returncode, result.stderr

    def test_the_marker_goes_then_a_reboot_drops_both_tables(self):
        status, log = self.remove()
        self.assertEqual(status, 0, log)
        self.assertLess(log.index("CALL rm -f /etc/mfw-vps/iptables"), log.index("REBOOT"))
        self.assertLess(log.index("REBOOT"), log.index("CALL sh -c"))

    def test_a_surviving_table_is_reported(self):
        for arguments in ({"tables": "table ip filter"}, {"legacy": "filter\n"}):
            with self.subTest(arguments):
                status, log = self.remove(**arguments)
                self.assertNotEqual(status, 0, log)

    def test_the_cleanup_deletes_no_rule_and_an_unclean_guest_stops_the_shard(self):
        body = shell_function(SUITE_PATH, "cleanup_scenario")
        self.assertIn("remove_harness_xtables || exit 3", body)
        self.assertIn("ufw allow 22/tcp && ufw --force enable && rm -f /etc/mfw-vps/ufw-disabled' "
                      "|| exit 3", body)
        self.assertNotRegex(body, r"iptables(-legacy)? -[DFX]")
        runner = shell_function(SUITE_PATH, "run_scenario")
        self.assertRegex(runner, r"== 3")


def guest_scripts(function):
    """The multi-line scripts a provisioning function sends to the guest."""
    with tempfile.TemporaryDirectory() as directory:
        out = pathlib.Path(directory) / "script"
        result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
{shell_function(SUITE_PATH, function)}
evidence={directory}
run_id=test
vm_apt() {{ :; }}
start_alpine_guest() {{ :; }}
vm_ssh() {{
    local argument
    for argument; do [[ $argument != *$'\\n'* ]] || printf '%s\\n' "$argument" >>{out}; done
}}
{function}
""")
        if result.returncode:
            raise AssertionError(result.stderr)
        return out.read_text() if out.exists() else ""


class ProvisioningTests(unittest.TestCase):
    def test_persistent_keeps_the_packaged_unit_behind_its_aliases(self):
        script = guest_scripts("provision_iptables_persistent")
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            etc, usr, log = base / "etc", base / "usr", base / "log"
            etc.mkdir()
            usr.mkdir()
            packaged = usr / "netfilter-persistent.service"
            packaged.write_text("the packaged unit\n")
            for name in ("iptables", "ip6tables"):
                (etc / f"{name}.service").symlink_to(packaged)
            path = stub_path(directory, {
                "iptables": "exit 0",
                "netfilter-persistent": "exit 0",
                # systemd refuses to enable an alias name.
                "systemctl": f'echo "$*" >>{log}\ncase "$1" in enable) for unit; do '
                             f'[ ! -L "{etc}/$unit" ] || exit 1; done ;; esac',
            }, real=("mkdir", "rm", "grep"))
            result = subprocess.run(
                ["/bin/sh", "-c", script.replace("/etc/systemd/system", str(etc))
                 .replace("/usr/lib/systemd/system", str(usr))],
                capture_output=True, text=True, check=False, env={"PATH": path})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(packaged.read_text(), "the packaged unit\n")
            for name in ("iptables", "ip6tables"):
                unit = etc / f"{name}.service"
                self.assertFalse(unit.is_symlink(), name)
                self.assertIn(f"Harness stand-in for {name}.service", unit.read_text())
            calls = log.read_text().splitlines()
        self.assertIn("enable --now iptables.service ip6tables.service", calls)
        self.assertIn("restart netfilter-persistent.service", calls)
        self.assertIn("iptables -A INPUT -p tcp --dport 18080 -j ACCEPT\n"
                      "iptables -A INPUT -p tcp --dport 18081 -j DROP\n"
                      "netfilter-persistent save\n", script)
        self.assertFalse([c for c in calls
                          if c.startswith(("enable", "reenable")) and "netfilter" in c], calls)

class ShiftedIfindexTests(unittest.TestCase):
    def test_the_boot_state_takes_every_index_up_to_the_old_one(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "etc").mkdir()
            (base / "etc" / "pad").write_text("6\n")
            log = base / "log"
            path = stub_path(directory, {
                "ip": f'echo "$*" >>{log}\ncase "$*" in "link show "*) exit 1 ;; '
                      '"netns list") echo vpsclient ;; esac',
            }, real=("cat", "grep"))
            script = (KVM / "guest" / "vps-boot-state.sh").read_text()
            script = script.replace("/etc/mfw-vps/", f"{base}/etc/").replace(
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n", f"PATH={path}\n")
            run = subprocess.run(["/bin/sh", "-c", script, "sh", "net"],
                                 capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            added = [c for c in log.read_text().splitlines() if c.startswith("link add ")]
        self.assertEqual(added, [f"link add mfw-pad{n} type dummy" for n in range(6, 0, -1)])


class AlmaProvisioningTests(unittest.TestCase):
    def test_the_real_units_load_the_saved_rules_and_stay_the_packaged_ones(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            etc, log = base / "etc", base / "log"
            (etc / "sysconfig").mkdir(parents=True)
            sent, order = base / "script", base / "order"
            result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
{shell_function(SUITE_PATH, 'provision_alma')}
run_id=test
evidence={directory}
start_alma_guest() {{ :; }}
reboot_guest() {{ echo reboot >>{order}; }}
vm_ssh() {{
    case "$*" in *"dnf install"*) echo install >>{order} ;; *"systemctl enable"*) echo enable >>{order} ;; esac
    case "$*" in */usr/sbin/getenforce) echo "${{ENFORCE:-Enforcing}}" ;; esac
    local argument
    for argument; do [[ $argument != *$'\\n'* ]] || printf '%s\\n' "$argument" >>{sent}; done
}}
provision_alma
ENFORCE=Permissive
(provision_alma) && exit 9
true
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SELinux is not enforcing", result.stderr)
            # The install brings a kernel; only a boot into it has iptables' modules.
            self.assertEqual(order.read_text().split()[:3], ["install", "reboot", "enable"])
            script = sent.read_text()
            path = stub_path(directory, {
                "iptables": f'echo "iptables $*" >>{log}',
                "ip6tables": f'echo "ip6tables $*" >>{log}',
                "iptables-save": "echo saved4",
                "ip6tables-save": "echo saved6",
                "systemctl": f'echo "systemctl $*" >>{log}\ncase "$*" in '
                             '"show --value -p FragmentPath "*) '
                             'eval "u=\\${$#}"; echo "/usr/lib/systemd/system/$u" ;; '
                             '"cat firewalld.service") exit 1 ;; esac',
            }, real=("mkdir",))
            run = subprocess.run(
                ["/bin/sh", "-c", script.replace("/etc/", f"{etc}/")],
                capture_output=True, text=True, check=False, env={"PATH": path})
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual((etc / "sysconfig" / "iptables").read_text(), "saved4\n")
            self.assertEqual((etc / "sysconfig" / "ip6tables").read_text(), "saved6\n")
            for name in ("iptables", "ip6tables"):
                drop_in = etc / "systemd" / "system" / f"{name}.service.d" / "mfw-vps.conf"
                self.assertIn("ExecStartPre=/bin/sleep 3", drop_in.read_text())
                self.assertFalse((etc / "systemd" / "system" / f"{name}.service").exists())
            calls = log.read_text().splitlines()
        self.assertNotIn("systemctl disable --now firewalld", calls)
        self.assertLess(calls.index("iptables -F"),
                        calls.index("iptables -A INPUT -p tcp --dport 18080 -j ACCEPT"))
        self.assertIn("iptables -A INPUT -p tcp --dport 18081 -j DROP", calls)
        self.assertIn("systemctl restart iptables.service ip6tables.service", calls)


class AlpineProvisioningTests(unittest.TestCase):
    def test_alpine_is_proven_to_have_no_iptables_frontend(self):
        script = guest_scripts("provision_alpine")
        body = shell_function(SUITE_PATH, "provision_alpine")
        self.assertNotRegex(body, r"apk add[^\n]*iptables")
        script = script[script.index("PATH="):]
        for present in ((), ("iptables-save",), ("ip6tables-save",)):
            with self.subTest(present), tempfile.TemporaryDirectory() as directory:
                path = stub_path(directory, {name: "exit 0" for name in present})
                result = subprocess.run(
                    ["/bin/sh", "-c", re.sub(r"(?m)^PATH=\S+", f"PATH={path}", script)],
                    capture_output=True, text=True, check=False, env={"PATH": path})
                self.assertEqual(result.returncode == 0, not present, result.stdout)
                self.assertIn(f"{present[0]}: present" if present else "iptables-save: absent",
                              result.stdout)


class ForeignInputTests(unittest.TestCase):
    """lib/nft-input.py: what the fail2ban scenarios read of the real ruleset."""

    listing = {"nftables": [
        {"metainfo": {"version": "1"}},
        {"table": {"family": "inet", "name": "manyfw"}},
        {"chain": {"family": "inet", "table": "manyfw", "name": "input", "hook": "input",
                   "prio": -300, "policy": "drop"}},
        {"rule": {"family": "inet", "table": "manyfw", "chain": "input",
                  "expr": [{"match": {"right": "198.51.100.1"}}]}},
        {"table": {"family": "inet", "name": "f2b-table"}},
        {"chain": {"family": "inet", "table": "f2b-table", "name": "f2b-chain",
                   "hook": "input", "prio": -1, "policy": "accept"}},
        {"set": {"family": "inet", "table": "f2b-table", "name": "addr-set-sshd",
                 "elem": ["203.0.113.9"]}},
        {"rule": {"family": "ip", "table": "filter", "chain": "f2b-sshd",
                  "expr": [{"match": {"right": "203.0.113.10"}}, {"reject": None}]}},
    ]}

    def run_tool(self, *arguments, listing=None):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "listing.json"
            path.write_text(json.dumps(listing or self.listing))
            return subprocess.run(
                [sys.executable, "-I", str(KVM / "lib" / "nft-input.py"), *arguments, str(path)],
                capture_output=True, text=True, check=False)

    def test_only_foreign_input_base_chains_are_named(self):
        result = self.run_tool("chains")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout,
                         "inet f2b-table f2b-chain priority -1 policy accept\n")

    def test_a_ban_is_found_in_a_set_or_a_rule_and_never_in_manyfws_table(self):
        for address, status in (("203.0.113.9", 0), ("203.0.113.10", 0),
                                ("198.51.100.1", 1), ("203.0.113.1", 1)):
            with self.subTest(address):
                self.assertEqual(self.run_tool("holds", address).returncode, status)

    def test_an_unreadable_listing_is_no_answer(self):
        self.assertNotIn(self.run_tool("holds", "203.0.113.9", listing={"x": 1}).returncode, (0, 2))

    def test_only_an_accepting_filter_table_without_rules_is_empty(self):
        def table(family, policy="accept", *extra):
            return [{"table": {"family": family, "name": "filter"}},
                    {"chain": {"family": family, "table": "filter", "name": "INPUT",
                               "hook": "input", "prio": 0, "policy": policy}}, *extra]
        rule = {"rule": {"family": "ip", "table": "filter", "chain": "INPUT", "expr": []}}
        chain = {"chain": {"family": "ip", "table": "filter", "name": "f2b-sshd"}}
        held = {"set": {"family": "ip", "table": "filter", "name": "s"}}
        for name, entries, expected in (
            ("empty", table("ip"), "ip\n"),
            ("both", table("ip") + table("ip6"), "ip\nip6\n"),
            ("a rule", table("ip", "accept", rule) + table("ip6"), "ip6\n"),
            ("a chain of its own", table("ip", "accept", chain), ""),
            ("a set", table("ip", "accept", held), ""),
            ("drops by default", table("ip", "drop"), ""),
            ("none", [{"table": {"family": "inet", "name": "filter"}}], ""),
        ):
            with self.subTest(name):
                result = self.run_tool("empty-filters", listing={"nftables": entries})
                self.assertEqual((result.returncode, result.stdout), (0, expected), result.stderr)

    def test_the_empty_filter_is_dropped_before_the_boot_scenario_takes_its_state(self):
        body = scenario_bodies()["fail2ban_boot_restore_shadowed_allow"]
        self.assertLess(body.index("fail2ban_drop_empty_filter"), body.index("foreign_begin reboot"))
        listing = {"nftables": [{"table": {"family": "ip", "name": "filter"}}]}
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "ruleset.json"
            path.write_text(json.dumps(listing))
            result = bash(f"""source {KVM / 'lib' / 'vps-fail2ban.sh'}
scenario_dir={directory}
KVM_DIR={KVM}
die() {{ echo "$*" >&2; exit 1; }}
note() {{ :; }}
groot() {{ case "$*" in *"list ruleset") cat {path} ;; *) echo "$*" >>{directory}/calls ;; esac; }}
fail2ban_drop_empty_filter""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((pathlib.Path(directory) / "calls").read_text(),
                             "/usr/sbin/nft delete table ip filter\n")


class Fail2banRefusalTests(unittest.TestCase):
    """What the fail2ban scenarios accept as a refusal of an Apply."""

    def passes(self, call):
        return bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
source {KVM / 'lib' / 'vps-fail2ban.sh'}
{call}
""").returncode == 0

    def test_the_default_action_must_name_a_definite_conflict_and_the_banned_address(self):
        note = "(source address in set addr-set-sshd, for example 203.0.113.9)"
        definite = "planner refused: allow rule vps-anywhere conflicts with foreign rule x"
        for action, diagnostic, passes in (
            ("default", f"{definite} {note}", True),
            ("default", definite, False),
            ("default", f"{definite.replace('conflicts', 'may conflict')} {note}", False),
            ("default", f"{definite} {note.replace('203.0.113.9', '203.0.113.8')}", False),
            ("iptables-multiport", "planner refused: allow rule vps-anywhere may conflict with x", True),
        ):
            with self.subTest((action, diagnostic)):
                self.assertEqual(self.passes(f"""die() {{ exit 1; }}
F2B_ACTION={action}
fail2ban_definite '{diagnostic}'"""), passes)


class ShadowedRestoreTests(unittest.TestCase):
    """The helpers that read a restore beside shadowed allows, in the product's format."""

    finding = ("allow rule vps-anywhere conflicts with foreign rule table f2b-table chain "
               "f2b-chain handle 3 (source address in set addr-set-sshd, for example 203.0.113.9); "
               "resolve the foreign rule in its owning tool before applying")
    warning = ("foreign rules drop or reject traffic that these allow rules accept: vps-anywhere. "
               "The policy was restored, so those allows are not fully effective while the foreign "
               "rules stand; `manyfw status` names each")

    def record(self, **changed):
        record = {"status": "restored", "transaction_id": "tx", "boot_id": "b", "unix_time": 1,
                  "detail": f"recreated inet manyfw from the confirmed policy; WARNING: {self.warning}",
                  "confirmation_head": 1,
                  "shadowed_allows": [{"rule": "vps-anywhere", "finding": self.finding}]}
        record.update(changed)
        return {key: value for key, value in record.items() if value is not None}

    def run_helper(self, record, journal, call):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "boot-restore.json").write_text(json.dumps(record))
            (base / "journal").write_text(journal)
            return bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-boot.sh'}
scenario_dir={directory}
die() {{ echo "$*" >&2; exit 1; }}
ok() {{ :; }}
note() {{ :; }}
groot() {{ cat {directory}/journal; }}
{call}
""")

    def test_the_record_its_detail_and_the_journal_must_all_name_the_shadowed_allow(self):
        journal = f"WARNING: {self.warning}\n"
        note = "(source address in set addr-set-sshd, for example 203.0.113.9)"
        other = {"rule": "other", "finding": "allow rule other conflicts with x"}
        ours = {"rule": "vps-anywhere", "finding": self.finding}
        for name, record, text, passes in (
            ("as recorded", self.record(), journal, True),
            ("no field", self.record(shadowed_allows=None), journal, False),
            ("another allow too", self.record(shadowed_allows=[other, ours]), journal, False),
            ("another finding",
             self.record(shadowed_allows=[{"rule": "vps-anywhere", "finding": "x"}]), journal, False),
            ("detail without warning", self.record(detail="recreated inet manyfw"), journal, False),
            ("silent journal", self.record(), "restored\n", False),
            ("journal of another allow", self.record(), journal.replace("vps-anywhere", "x"), False),
        ):
            with self.subTest(name):
                result = self.run_helper(record, text,
                                         f"expect_restore_warning vps-anywhere '{note}'")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_restore_with_nothing_shadowed_records_and_warns_nothing(self):
        clear = self.record(shadowed_allows=None, detail="recreated inet manyfw")
        for name, record, passes in (
            ("clear", clear, True),
            ("an allow recorded", dict(clear, shadowed_allows=[]), False),
            ("warned", self.record(shadowed_allows=None), False),
        ):
            with self.subTest(name):
                result = self.run_helper(record, "", "expect_no_restore_warning")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_status_beside_a_shadow_says_what_the_next_boot_would_do(self):
        refused = "Apply would refuse the confirmed plan now: " + self.finding
        line = "on the rules loaded now, the next boot's restore "
        warns = line + ("would restore the policy with a warning, since only drops or rejects "
                        "of allowed traffic stand in the way")
        refuses = line + "would refuse to restore it"
        for name, extra, call, passes in (
            ("warns", [warns], "expect_status_shadowed shadowed 'allow rule '", True),
            ("refuses", [refuses], "expect_status_shadowed shadowed 'allow rule '", False),
            ("no line", [], "expect_status_shadowed shadowed 'allow rule '", False),
            ("unread", [refuses], 'status unread; expect_next_boot "$NEXT_BOOT_REFUSES"', True),
            ("unread with a reason", [refuses + ": unread statements"],
             'status unread; expect_next_boot "$NEXT_BOOT_REFUSES"', True),
            ("unread warned", [warns], 'status unread; expect_next_boot "$NEXT_BOOT_REFUSES"',
             False),
        ):
            report = {"overall": "degraded", "owned_table": {"state": "in_sync"},
                      "conflicts": {"state": "refused", "details": [refused, *extra]}}
            with self.subTest(name):
                result = self.run_helper({}, json.dumps(report), f"""
groot() {{ cat "$scenario_dir/journal"; return 1; }}
{call}""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_after_the_foreign_rule_status_is_healthy_and_keeps_the_boot_state(self):
        def report(overall, conflicts, restore, detail=f"at boot: {self.finding}"):
            return {"overall": overall, "conflicts": {"state": conflicts},
                    "boot_restore": {"state": restore, "details": [detail]}}
        kept = "restored_with_shadowed_allows"
        for name, status, code, passes in (
            ("healthy and kept", report("healthy", "clear", kept), 0, True),
            ("degraded", report("degraded", "clear", kept), 1, False),
            ("state dropped", report("healthy", "clear", "restored"), 0, False),
            ("still refused", report("healthy", "refused", kept), 0, False),
            ("findings dropped", report("healthy", "clear", kept, "last recorded"), 0, False),
        ):
            with self.subTest(name):
                result = self.run_helper({}, json.dumps(status), f"""
groot() {{ cat "$scenario_dir/journal"; return {code}; }}
expect_healthy_after_shadow removed""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_staged_bundle_keeps_its_name_and_a_policy_gets_toml(self):
        for name, path in (("any", "/var/tmp/vps-any.toml"),
                           ("planned-any.json", "/var/tmp/vps-planned-any.json")):
            with self.subTest(name):
                result = bash(f"""{shell_function(KVM / 'lib' / 'vps-common.sh', 'session')}
PRIV=sudo GUEST_USER=u G=/g
groot() {{ printf '%s\n' "$@"; }}
session apply {name} 60
""")
                self.assertIn(path, result.stdout.split(), result.stderr)


class UfwStateTests(unittest.TestCase):
    """The test bed of the scenario that enables UFW after the Apply."""

    def run_library(self, directory, call, stubs):
        return bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory}
die() {{ echo "$*" >&2; exit 1; }}
reboot_guest() {{ :; }}
groot() {{
{stubs}
}}
{call}
""")

    def test_an_enabled_ufw_must_drop_by_default_in_both_families(self):
        def chain(policy):
            return f"type filter hook input priority filter; policy {policy};"
        for name, ip, ip6, passes in (("both drop", "drop", "drop", True),
                                      ("IPv4 accepts", "accept", "drop", False),
                                      ("IPv6 accepts", "drop", "accept", False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = self.run_library(directory, "ufw_activate", f"""
case "$*" in
    *"chain ip filter"*) echo '{chain(ip)}' ;;
    *"chain ip6 filter"*) echo '{chain(ip6)}' ;;
esac""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_disabled_ufw_must_leave_no_filter_table(self):
        for name, status, table, passes in (
            ("gone", "inactive", "table inet vps_foreign", True),
            ("still active", "active", "table inet vps_foreign", False),
            ("IPv4 table left", "inactive", "table ip filter", False),
            ("IPv6 table left", "inactive", "table ip6 filter", False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = self.run_library(directory, "ufw_deactivate", f"""
case "$*" in
    "ufw status") echo 'Status: {status}' ;;
    *"list tables") echo '{table}' ;;
esac""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)


class ConfirmationWindowTests(unittest.TestCase):
    """What the fail2ban scenario does while a confirmation is pending."""

    def run_library(self, directory, call, stubs=""):
        return bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-fail2ban.sh'}
scenario_dir={directory}
KVM_DIR={KVM}
die() {{ echo "$*" >&2; exit 1; }}
note() {{ :; }}
{stubs}
{call}
""")

    def test_the_time_an_element_has_left_is_read_from_the_listing(self):
        listing = {"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {
            "family": "inet", "name": "banned", "table": "vps_timeout", "type": "ipv4_addr",
            "flags": ["timeout"],
            "elem": [{"elem": {"val": "203.0.113.50", "timeout": 3600, "expires": 3590}}]}}]}
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "set.json"
            path.write_text(json.dumps(listing))
            stubs = f"groot() {{ cat {path}; }}"
            self.assertEqual(self.run_library(directory, "timed_expires", stubs).stdout, "3590\n")
            for since, passes in ((3593, True), (3592, False), (3590, False)):
                with self.subTest(since):
                    result = self.run_library(directory, f"timed_ticked {since}", stubs)
                    self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_window_changes_no_foreign_state_at_apply_or_confirm(self):
        for name, moved, passes in (("untouched", "", True), ("apply", "apply", False),
                                    ("confirm", "confirm", False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = self.run_library(directory, f"""
echo start >"$scenario_dir/state"
snapshot_foreign() {{ cp "$scenario_dir/state" "$1"; }}
apply_policy() {{ [[ {moved or 'none'} != apply ]] || echo moved >"$scenario_dir/state"; }}
change() {{ echo banned >"$scenario_dir/state"; }}
confirm_new() {{ [[ {moved or 'none'} != confirm ]] || echo moved >"$scenario_dir/state"; }}
fail2ban_window w harness change""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_ban_and_an_unban_wait_for_the_address_they_name(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_library(directory, """fail2ban_ban 198.51.100.23
fail2ban_unban""", stubs="""groot() { echo "$*" >>"$scenario_dir/calls"; }
wait_until() { shift 2; echo "$*" >>"$scenario_dir/calls"; }""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((pathlib.Path(directory) / "calls").read_text().splitlines(), [
                "fail2ban-client set sshd banip 198.51.100.23",
                "fail2ban_holds 198.51.100.23",
                "fail2ban-client set sshd unbanip 203.0.113.9",
                "fail2ban_released 203.0.113.9",
            ])


class PendingBanTests(unittest.TestCase):
    """Bans that add rules, chains or tables while a confirmation is pending."""

    # `nft -s list table ip filter` as fail2ban 1.0.2 left it in run 51746310523.
    filter_table = """table ip filter {{
\tchain f2b-sshd {{
{rejects}\t\tcounter return
\t}}

\tchain INPUT {{
\t\ttype filter hook input priority filter; policy accept;
\t\tip protocol tcp tcp dport 22 counter {jump}
\t}}
}}"""

    def library(self, directory, call, stubs=""):
        return bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-manager.sh'}
source {KVM / 'lib' / 'vps-fail2ban.sh'}
scenario_dir={directory}
KVM_DIR={KVM}
die() {{ echo "$*" >&2; exit 1; }}
ok() {{ :; }}
note() {{ :; }}
{stubs}
{call}
""")

    def test_the_iptables_ban_is_a_chain_a_jump_and_a_reject_of_exactly_these(self):
        def reject(address):
            return f"\t\tip saddr {address} counter reject\n"
        first, second = "203.0.113.9", "198.51.100.23"
        for name, rejects, jump, wanted, passes in (
            ("first", reject(first), "jump f2b-sshd", '"$F2B_ADDRESS"', True),
            ("both", reject(first) + reject(second), "jump f2b-sshd",
             '"$F2B_ADDRESS" "$F2B_SECOND"', True),
            ("second missing", reject(first), "jump f2b-sshd",
             '"$F2B_ADDRESS" "$F2B_SECOND"', False),
            ("second left", reject(first) + reject(second), "jump f2b-sshd",
             '"$F2B_ADDRESS"', False),
            ("no jump", reject(first), "accept", '"$F2B_ADDRESS"', False),
            ("a drop", reject(first).replace("reject", "drop"), "jump f2b-sshd",
             '"$F2B_ADDRESS"', False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "filter.nft"
                path.write_text(self.filter_table.format(rejects=rejects, jump=jump))
                result = self.library(directory, f"expect_f2b_chain {wanted}",
                                      f"groot() {{ cat {path}; }}")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_table_the_ban_should_create_must_be_absent_before(self):
        for name, tables, passes in (("absent", "table inet vps_foreign", True),
                                     ("present", "table inet f2b-table", False),
                                     ("another family", "table ip f2b-table", True)):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                result = self.library(directory, "expect_no_table inet f2b-table",
                                      f"groot() {{ echo '{tables}'; }}")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_a_rollback_must_be_complete_and_leave_the_foreign_rules(self):
        for name, status, diagnostic, moved, passes in (
            ("rolled back", "1", "ownership changed outside the transaction", False, True),
            ("confirmed", "0", "ownership changed outside the transaction", False, False),
            ("deadline", "1", "confirmation deadline has expired", False, False),
            ("foreign touched", "1", "ownership changed outside the transaction", True, False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                base = pathlib.Path(directory)
                (base / "w-confirm.rc").write_text(status + "\n")
                (base / "w-confirm.err").write_text(
                    json.dumps({"status": "error", "diagnostic": diagnostic}) + "\n")
                (base / "w-changed.json").write_text("changed\n")
                after = "other" if moved else "changed"
                result = self.library(directory, "APPLY_ID=tx; fail2ban_rolled_back w previous", f"""
wait_state() {{ :; }}
snapshot_foreign() {{ echo {after} >"$1"; }}
owned_table() {{ :; }}
expect_same_owned_table() {{ :; }}
expect_healthy() {{ :; }}
expect_status() {{ :; }}
vm_ssh() {{ :; }}""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def run_scenario(self, name, diagnostic, verdict="accepted"):
        with tempfile.TemporaryDirectory() as directory:
            return self.library(directory, f"scenario_{name}", f"""
for f in fail2ban_clean fail2ban_pending_start fail2ban_window fail2ban_confirmed \\
    fail2ban_unban expect_no_table expect_f2b_table expect_f2b_chain foreign_begin \\
    stage_policy confirm_baseline owned_table expect_healthy; do
    eval "$f() {{ :; }}"
done
policy_allow() {{ :; }}
groot() {{ :; }}
BASELINE_ID=previous
fail2ban_rolled_back() {{ F2B_DIAGNOSTIC='{diagnostic}'; }}
fail2ban_dry() {{ F2B_VERDICT={verdict}; F2B_DIAGNOSTIC=; }}""")

    def test_a_reaching_ban_and_the_control_are_told_apart_by_their_refusals(self):
        foreign = "ownership changed outside the transaction"
        reached = (f"{foreign}; the changed ruleset was not admitted again: backend: "
                   "allow rule vps-anywhere conflicts with foreign rule x")
        for name, scenario, diagnostic, verdict, passes in (
            ("reached", "fail2ban_pending_ban_reaches_allow", reached, "accepted", True),
            ("rolled back unjudged", "fail2ban_pending_ban_reaches_allow", foreign,
             "accepted", False),
            ("control", "fail2ban_pending_foreign_accept", foreign, "accepted", True),
            ("control judged", "fail2ban_pending_foreign_accept", reached, "accepted", False),
            ("control not admitted", "fail2ban_pending_foreign_accept", foreign, "refused", False),
        ):
            with self.subTest(name):
                result = self.run_scenario(scenario, diagnostic, verdict)
                self.assertEqual(result.returncode == 0, passes, result.stderr)


def closed_ssh(listener="0.0.0.0:2222", family="IPv4", port=2222):
    """The product's line for one listener (`status/ssh.rs`)."""
    return (f"SSH listens on {listener}, and the confirmed policy blocks new {family} connections "
            "from every source to it while it is loaded, now and after a reboot: to reach SSH "
            f"there, apply a policy that allows TCP port {port}")


class ClosedSshPortTests(unittest.TestCase):
    """What the boot shard reads of `status` beside an SSH listener it closes."""

    closed = {"state": "closed_by_policy", "details": [closed_ssh()]}

    def library(self, directory, call, stubs=""):
        return bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-boot.sh'}
scenario_dir={directory}
G=/g
die() {{ echo "$*" >&2; exit 1; }}
{stubs}
{call}
""")

    def test_the_item_is_exactly_that_of_the_closed_listener_or_none(self):
        closed = self.closed
        for name, item, wanted, noted in (
            ("closed", closed, "2222", True),
            ("closed, expected none", closed, "none", False),
            ("another port", closed, "2200", False),
            ("22 too", {**closed, "details": [closed_ssh(),
                                              closed_ssh("0.0.0.0:22", port=22)]}, "2222", False),
            ("22 over IPv6 too", {**closed, "details": [
                closed_ssh(), closed_ssh("[::]:22", "IPv6", 22)]}, "2222", False),
            ("another family", {**closed, "details": [closed_ssh(family="IPv6")]}, "2222", False),
            ("another state", {**closed, "state": "unknown"}, "2222", False),
            ("none", {"state": "none"}, "none", True),
            ("none, expected closed", {"state": "none"}, "2222", False),
            ("none with details", {"state": "none", "details": []}, "none", False),
            ("unknown", {"state": "unknown", "details": ["x"]}, "none", False),
            ("no item", None, "none", False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "status.json"
                path.write_text(json.dumps({} if item is None else {"ssh_access": item}))
                result = self.library(directory, f"ssh_port_noted {wanted} {path}")
                self.assertEqual(result.returncode, 0 if noted else 1, result.stderr)

    def test_a_closed_listener_must_be_an_sshd_dropped_and_noted(self):
        sshd = 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=9,fd=3))'
        only_init = 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("systemd",pid=1,fd=3))'
        for name, listener, client, item, passes in (
            ("as required", sshd, "echo timed out; return 1", self.closed, True),
            ("held by init only", only_init, "echo timed out; return 1", self.closed, False),
            ("admitted", sshd, "return 0", self.closed, False),
            ("refused, not dropped", sshd, "echo refused; return 1", self.closed, False),
            ("nothing said", sshd, "echo timed out; return 1", {"state": "none"}, False),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "report.json"
                path.write_text(json.dumps({"ssh_access": item}))
                result = self.library(directory, "expect_closed_ssh_listener x", f"""
ok() {{ :; }}
vm_ssh() {{ :; }}
expect_healthy() {{ STATUS_FILE={path}; }}
groot() {{
    case "$*" in
        "ss "*) echo '{listener}' ;;
        "ip netns exec "*) {client} ;;
    esac
}}""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_the_socket_keeps_its_marker_until_it_is_restored(self):
        for name, restart, passes in (("restarted", "true", True), ("failed", "false", False)):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                base = pathlib.Path(directory)
                (base / "marker").touch()
                (base / "dropin").touch()
                path = stub_path(directory, {
                    "systemctl": f'echo "$*" >>{base}/calls\n'
                                 f'[ "$1 $2" != "restart ssh.socket" ] || {restart}',
                }, real=("rm",))
                result = self.library(directory, "ssh_socket_restore", f"""
SSH_SOCKET_DROPIN={base}/dropin SSH_SOCKET_MARKER={base}/marker
groot() {{ PATH={path} /bin/sh -c "$3"; }}""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)
                self.assertFalse((base / "dropin").exists())
                self.assertEqual((base / "marker").exists(), not passes)
                calls = (base / "calls").read_text().splitlines()
                self.assertEqual(calls[:3], ["daemon-reload", "stop ssh.service",
                                             "restart ssh.socket"])
                # Port 22 is not left without a server.
                self.assertEqual("start ssh.service" in calls, not passes)

    def test_the_cleanup_restores_the_socket_or_stops_the_shard(self):
        body = shell_function(SUITE_PATH, "cleanup_scenario")
        self.assertIn('if groot test -e "$SSH_SOCKET_MARKER"; then\n'
                      "        ssh_socket_restore && wait_ssh || exit 3", body)

    def test_the_probe_reads_the_greeting_it_is_told_to_expect(self):
        for greeting, prefix, passes in ((b"ok", (), True), (b"SSH-2.0-x\r\n", ("SSH-",), True),
                                         (b"SSH-2.0-x\r\n", (), False), (b"ok", ("SSH-",), False)):
            with self.subTest((greeting, prefix)), socket.socket() as server:
                server.bind(("127.0.0.1", 0))
                server.listen()
                server.settimeout(10)

                def serve():
                    connection, _ = server.accept()
                    with connection:
                        connection.sendall(greeting)

                thread = threading.Thread(target=serve)
                thread.start()
                result = subprocess.run(
                    [sys.executable, "-I", str(KVM / "guest" / "vps-connect.py"), "127.0.0.1",
                     "127.0.0.1", str(server.getsockname()[1]), *prefix],
                    capture_output=True, text=True, check=False)
                thread.join()
                self.assertEqual(result.returncode == 0, passes, result.stdout)


class DiagnosticsTests(unittest.TestCase):
    def test_the_network_capture_is_read_only_bounded_and_best_effort(self):
        with tempfile.TemporaryDirectory() as directory:
            result = bash(f"""vm_ssh_bounded() {{
    local bound=$1
    shift
    echo "$bound $*" >>{directory}/calls
    cat >/dev/null
    [[ "$*" != *nexthop* ]] || return 1
    echo captured
}}
capture_network {directory}/network
echo survived
""")
            self.assertIn("survived", result.stdout, result.stderr)
            calls = (pathlib.Path(directory) / "calls").read_text().splitlines()
            files = sorted(p.name for p in (pathlib.Path(directory) / "network").iterdir()
                           if not p.name.endswith(".err"))
        self.assertEqual([call.split(" ", 1)[1] for call in calls], [
            "true",
            "sudo ip -d -j -4 route show table all",
            "sudo ip -d -j -6 route show table all",
            "sudo ip -d nexthop",
            "sudo ip rule",
            "sudo ip -6 rule",
            "sudo ip -d -j addr",
            "sudo manyfw discover -F json",
        ])
        self.assertEqual(files, ["address.json", "discover.json", "nexthop.txt", "route4.json",
                                 "route6.json", "rule4.txt", "rule6.txt"])

    def test_it_runs_after_provisioning_and_on_each_failure(self):
        suite = SUITE_PATH.read_text(encoding="utf-8")
        self.assertLess(suite.index("\ninstall_boot_state\n"),
                        suite.index('capture_network "$evidence/network-provisioned"'))
        with tempfile.TemporaryDirectory() as directory:
            result = bash(f"""EVIDENCE_TOOL={KVM / 'lib' / 'vps_evidence.py'}
evidence={directory}
foreign_end() {{ :; }}
cleanup_scenario() {{ return "${{CLEANUP:-0}}"; }}
capture_network() {{ echo "$1" >>{directory}/captured; return 1; }}
{shell_function(SUITE_PATH, 'run_scenario')}
scenario_broken() {{ die no; }}
scenario_absent() {{ not_applicable 'nothing to test'; }}
run_scenario broken
run_scenario absent
CLEANUP=1 run_scenario absent
echo between
CLEANUP=3 run_scenario absent
echo after
""")
            captured = (pathlib.Path(directory) / "captured").read_text().split()
        self.assertEqual(captured, [f"{directory}/scenarios/broken/network"])
        self.assertIn("between", result.stdout, result.stderr)
        self.assertNotIn("after", result.stdout.split())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not clean", result.stderr)


def refusal(diagnostic):
    return json.dumps({"status": "error", "diagnostic": diagnostic})


class ManagerScenarioTests(unittest.TestCase):
    """The coexistence contract of the shards where a manager owns INPUT."""

    UNREAD = ("planner refused: Ownership { resource: \"filter/INPUT\", owner: Unknown }; "
              "one-step Apply is not supported beside another manager's INPUT chain "
              "(ufw: filter/INPUT): the foreign ruleset holds statements this analysis cannot "
              "read (xt match recent). Nothing was changed.")
    CONFLICT = ("planner refused: allow rule vps-shadowed may conflict with foreign rule table "
                "ip filter chain INPUT")

    def check(self, function, diagnostic, argument):
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "d").write_text(diagnostic)
            result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory}
{function} "$(cat {directory}/d)" '{argument}'
""")
        return result.returncode == 0

    def test_a_conflict_refusal_names_the_rule_and_no_ownership(self):
        self.assertTrue(self.check("conflict_refusal", self.CONFLICT, "vps-shadowed"))
        self.assertTrue(self.check("conflict_refusal",
                                   self.CONFLICT.replace("may conflict", "conflicts"),
                                   "vps-shadowed"))
        for diagnostic in ("planner refused: management path: cut",
                           self.CONFLICT.replace("vps-shadowed", "other"),
                           f"{self.CONFLICT}; Ownership {{ resource: \"x\" }}"):
            self.assertFalse(self.check("conflict_refusal", diagnostic, "vps-shadowed"), diagnostic)

    def test_an_unread_refusal_names_the_chain_and_the_reason(self):
        self.assertTrue(self.check("unread_refusal", self.UNREAD, "ufw: filter/INPUT"))
        for diagnostic, chain in (
            (self.UNREAD, "firewalld: firewalld/filter_INPUT"),
            (self.UNREAD.replace("statements this analysis cannot read", "other"),
             "ufw: filter/INPUT"),
            (self.CONFLICT, "ufw: filter/INPUT"),
        ):
            self.assertFalse(self.check("unread_refusal", diagnostic, chain), (diagnostic, chain))

    def test_the_notice_must_name_the_manager_and_the_closed_ports(self):
        notice = ("this host also has INPUT rules (ufw: filter/INPUT) that ManyFW does not "
                  "manage and never changes. Both sets of rules apply: what they drop stays "
                  "closed, and the ManyFW deny default closes the ports they allow that this "
                  "policy does not.")

        def run(status, warnings):
            with tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory, "report")
                path.write_text(json.dumps({"status": status, "warnings": warnings}))
                result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
would_apply_notice {path} 'ufw: filter/INPUT'
""")
            return result.returncode, result.stdout

        self.assertEqual(run("would_apply", ["other", notice]), (0, notice + "\n"))
        for status, warnings in (
            ("error", [notice]),
            ("would_apply", []),
            ("would_apply", [notice, notice]),
            ("would_apply", [notice.replace("ufw:", "iptables:")]),
            ("would_apply", [notice.split(", and")[0]]),
        ):
            self.assertNotEqual(run(status, warnings)[0], 0, (status, warnings))

    def refused(self, rc=1, diagnostic=None, records=("a", "a"), ruleset=("r", "r"),
                pending=False):
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "report").write_text(
                "review line\n" + refusal(diagnostic or self.CONFLICT) + "\n")
            result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory}
ruleset_bytes() {{ case $1 in *before*) echo {ruleset[0]} ;; *) echo {ruleset[1]} ;; esac >"$1"; }}
records_listing() {{ case $1 in *before*) echo {records[0]} ;; *) echo {records[1]} ;; esac >"$1"; }}
session() {{ :; }}
fetch_session() {{ cp {directory}/report "$scenario_dir/$1-$1.err"; echo {rc} >"$scenario_dir/$1-$1.rc"; }}
no_pending_transaction() {{ {'false' if pending else 'true'}; }}
expect_no_owned_table() {{ :; }}; vm_ssh() {{ :; }}
expect_refused_beside policy conflict_refusal vps-shadowed
""")
        return result.returncode == 0, result.stderr

    def test_both_phases_must_be_refused_and_change_nothing(self):
        passed, log = self.refused()
        self.assertTrue(passed, log)
        for why, arguments in (
            ("applied", {"rc": 0}),
            ("another refusal", {"diagnostic": "planner refused: management path: cut"}),
            ("not the planner", {"diagnostic": self.CONFLICT.replace("planner refused: ", "")}),
            ("a record", {"records": ("a", "b")}),
            ("a pending transaction", {"pending": True}),
            ("a ruleset change", {"ruleset": ("r", "s")}),
        ):
            with self.subTest(why):
                self.assertFalse(self.refused(**arguments)[0])

    def test_the_lifecycle_scenarios_apply_nothing(self):
        bodies = scenario_bodies()
        for name in ("manager_enable_without_policy", "manager_boot_ordering_without_policy",
                     "manager_disable_without_policy", "manager_stock_image_foreign_cycle"):
            with self.subTest(name):
                for helper in ("apply_beside_manager", "apply_policy", "confirm_new", "session"):
                    self.assertNotIn(helper, bodies[name])

    def test_provisioning_gives_every_manager_the_ports_the_probes_use(self):
        suite = SUITE_PATH.read_text(encoding="utf-8")
        self.assertIn('ufw allow "$MANAGER_PORT/tcp"', suite)
        self.assertIn('--add-port="$MANAGER_PORT/tcp"', suite)
        persistent = shell_function(SUITE_PATH, "provision_iptables_persistent")
        self.assertIn('"$MANAGER_PORT"\' -j ACCEPT', persistent)
        self.assertIn('"$DROPPED_PORT"\' -j DROP', persistent)
        self.assertLess(persistent.index("-j DROP"), persistent.index("netfilter-persistent save"))

    def test_ordering_requires_a_boot_restore_with_nothing_to_restore(self):
        for status, boot, passes in (("no_confirmed_plan", "now", True),
                                     ("no_confirmed_plan", "earlier", False),
                                     ("pending_next_boot", "now", False),
                                     ("restored", "now", False)):
            with tempfile.TemporaryDirectory() as directory:
                result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory} manager=ufw
remove_manyfw() {{ :; }}; foreign_begin() {{ :; }}; enable_manyfw() {{ :; }}
record_ordering_baseline() {{ :; }}
reboot_guest() {{ :; }}; expect_boot_order() {{ echo ordered; }}; expect_no_owned_table() {{ :; }}
boot_result() {{ echo '{{"status": "{status}", "boot_id": "{boot}"}}' >"$1"; }}
boot_id() {{ echo now; }}
status() {{ :; }}
expect_status() {{ echo "$1=$2"; }}
scenario_manager_boot_ordering_without_policy
""")
            self.assertEqual(result.returncode == 0, passes, (status, boot, result.stderr))
            if passes:
                for line in ("ordered", "boot_restore.state=no_confirmed_plan",
                             "overall=no_confirmed_plan", "owned_table.state=none"):
                    self.assertIn(line, result.stdout.split())

    def test_the_pre_enable_state_is_what_the_reboot_is_compared_with(self):
        body = scenario_bodies()["manager_boot_ordering_without_policy"]
        self.assertLess(body.index("remove_manyfw"), body.index("record_ordering_baseline"))
        self.assertLess(body.index("record_ordering_baseline"), body.index("foreign_begin reboot"))
        self.assertLess(body.index("foreign_begin reboot"), body.index("enable_manyfw"))


CYCLE_LINE = ("[   5.1] manyfw-kvm systemd[1]: sysinit.target: Found ordering cycle on "
              "cloud-init.service/start")
DELETED_RESTORE = ("[   5.1] manyfw-kvm systemd[1]: network-pre.target: Job "
                   "manyfw-restore.service/start deleted to break ordering cycle starting with "
                   "network-pre.target/start")
QUIET_LINE = "[   5.1] manyfw-kvm systemd[1]: Reached target network.target - Network."
# The cycle of the boot after `enable` in run 51683574382, shortened.
OURS_CYCLE = "\n".join(f"[   4.9] manyfw-kvm systemd[1]: manyfw-restore.service: {text}" for text in (
    "Found ordering cycle on firewalld.service/start",
    "Found dependency on cloud-init.service/start",
    "Found dependency on manyfw-restore.service/start",
    "Job firewalld.service/start deleted to break ordering cycle starting with "
    "manyfw-restore.service/start"))
OTHER_NOTE = ("`systemd-analyze verify default.target` reports an ordering cycle between other "
              "units (deleted jobs: cloud-init.service/start)")


def reported_cycle(*units):
    return {"status": "enabled_restore_blocked", "notes": [],
            "restore_ordering_cycle": {"state": "restore_ordering_cycle", "details": [],
                                       "cycles": [{"members": [f"{unit}/start" for unit in units],
                                                   "deleted_jobs": []}]}}


# `enable`'s report of a cycle through the restore and the stock image's units.
REPORTED_CYCLE = reported_cycle("manyfw-restore.service", "cloud-init.service")


class FirewalldBootTests(unittest.TestCase):
    """The stock image's foreign cycle: kept out of one bed, observed on the other."""

    def provision(self, journal, active="true"):
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "journal").write_text(journal + "\n")
            result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
evidence={directory}
{shell_function(SUITE_PATH, 'provision_firewalld')}
vm_apt() {{ :; }}; vm_ssh() {{ :; }}
reboot_guest() {{ echo REBOOT >&2; }}
groot() {{
    case $1 in
        journalctl) cat {directory}/journal ;;
        touch) echo "TOUCH $2" >&2 ;;
        systemctl) {active} ;;
    esac
}}
provision_firewalld
""")
        return result.returncode == 0, result.stderr

    def test_provisioning_disables_cloud_init_before_the_reboot(self):
        passed, log = self.provision(QUIET_LINE)
        self.assertTrue(passed, log)
        self.assertLess(log.index("TOUCH /etc/cloud/cloud-init.disabled"), log.index("REBOOT"))

    def test_provisioning_fails_with_the_lines_of_any_cycle(self):
        passed, log = self.provision(f"{QUIET_LINE}\n{CYCLE_LINE}")
        self.assertFalse(passed)
        self.assertIn(CYCLE_LINE, log)

    def test_an_unreadable_journal_or_a_stopped_firewalld_fails_it(self):
        for journal, active in (("", "true"), ("-- No entries --", "true"), (QUIET_LINE, "false")):
            with self.subTest(journal=journal, active=active):
                self.assertFalse(self.provision(journal, active)[0])

    def test_the_ordering_scenario_refuses_a_baseline_with_a_cycle(self):
        for manager, line, passes in (("firewalld", QUIET_LINE, True),
                                      ("firewalld", CYCLE_LINE, False),
                                      ("ufw", CYCLE_LINE, True)):
            with tempfile.TemporaryDirectory() as directory:
                result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory} manager={manager}
remove_manyfw() {{ :; }}; foreign_begin() {{ echo BEGIN; }}; enable_manyfw() {{ exit 0; }}
record_ordering_baseline() {{ echo '{line}' >{directory}/baseline-journal.txt; }}
scenario_manager_boot_ordering_without_policy
""")
            self.assertEqual(result.returncode == 0, passes, (manager, line, result.stderr))
            self.assertEqual("BEGIN" in result.stdout, passes)

    def stock(self, journal, record, state, boot_ids=("enabled", "after"), rc=1,
              overall="no_confirmed_plan", enable=None, enable_rc=0, before=CYCLE_LINE,
              lost=0):
        """One run of the stock-image scenario against a scripted guest: `before`
        is the journal of the boot before `enable`, `journal` of the one after."""
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "before").write_text(before + "\n")
            (base / "journal").write_text(journal + "\n")
            (base / "record").write_text(json.dumps(
                {"status": record[0], "boot_id": record[1]}))
            (base / "report").write_text(json.dumps(
                {"overall": overall, "boot_restore": {"state": state},
                 "owned_table": {"state": "none"}}))
            (base / "boots").write_text("\n".join((boot_ids[0], boot_ids[1], boot_ids[1])) + "\n")
            (base / "enabled").write_text(json.dumps(
                {"status": "enabled", "notes": [OTHER_NOTE]} if enable is None else enable))
            result = bash(f"""source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory} KVM_DIR={KVM}
remove_manyfw() {{ :; }}; foreign_begin() {{ :; }}; unit_state_checks() {{ :; }}
reboot_stock_guest() {{ LOST_BOOTS={lost}; }}; expect_no_owned_table() {{ :; }}
boot_id() {{ head -n 1 {directory}/boots; sed -i 1d {directory}/boots; }}
boot_result() {{ cp {directory}/record "$1"; }}
status() {{ STATUS_FILE={directory}/report; STATUS_RC={rc}; }}
groot() {{
    case "$1 ${{2:-}}" in
        "journalctl "*)
            if [[ -e {directory}/before ]]; then
                cat {directory}/before; rm {directory}/before
            else
                cat {directory}/journal
            fi ;;
        "systemctl is-active") echo inactive; return 3 ;;
        "manyfw enable")
            cat {directory}/enabled
            [[ {enable_rc} == 0 ]] || echo 'ERROR: restore_ordering_cycle: x' >&2
            return {enable_rc} ;;
    esac
}}
scenario_manager_stock_image_foreign_cycle
""")
            details = (base / "details.txt").read_text() if (base / "details.txt").exists() else ""
        return result.returncode == 0, details + result.stderr

    def test_both_outcomes_of_the_foreign_cycle_pass_and_are_recorded(self):
        passed, log = self.stock(f"{CYCLE_LINE}\n{DELETED_RESTORE}",
                                 ("pending_next_boot", "enabled"), "not_run_this_boot",
                                 enable=REPORTED_CYCLE, enable_rc=1)
        self.assertTrue(passed, log)
        self.assertIn("restore_ordering_cycle reported:", log)
        self.assertIn("restore branch: systemd deleted manyfw-restore.service", log)
        self.assertIn("firewalld.service after the reboot: inactive", log)
        passed, log = self.stock(CYCLE_LINE, ("no_confirmed_plan", "after"), "no_confirmed_plan")
        self.assertTrue(passed, log)
        self.assertIn("restore branch: the restore ran", log)

    def test_a_status_that_hides_a_deleted_restore_fails(self):
        dropped = f"{CYCLE_LINE}\n{DELETED_RESTORE}"
        # `enable` said so, so each case fails on what is under test.
        reported = {"enable": REPORTED_CYCLE, "enable_rc": 1}
        for why, arguments, said in (
            ("status says it ran", (dropped, ("pending_next_boot", "enabled"),
                                    "no_confirmed_plan"), reported),
            ("the record says it ran", (dropped, ("no_confirmed_plan", "after"),
                                        "not_run_this_boot"), reported),
            ("did not run, and nothing deleted it", (QUIET_LINE, ("pending_next_boot", "enabled"),
                                                     "not_run_this_boot"), {}),
            ("a result of an earlier boot", (QUIET_LINE, ("no_confirmed_plan", "enabled"),
                                             "no_confirmed_plan"), {}),
        ):
            with self.subTest(why):
                self.assertFalse(self.stock(*arguments, **said)[0])
        ran = (QUIET_LINE, ("no_confirmed_plan", "after"), "no_confirmed_plan")
        self.assertTrue(self.stock(*ran)[0])
        arguments = (dropped, ("pending_next_boot", "enabled"), "not_run_this_boot")
        self.assertTrue(self.stock(*arguments, **reported)[0])
        self.assertFalse(self.stock(*arguments, overall="healthy", **reported)[0])
        self.assertFalse(self.stock(*arguments, rc=0, **reported)[0])

    def test_a_boot_without_ssh_may_have_run_the_restore_the_judged_boot_dropped(self):
        dropped = f"{CYCLE_LINE}\n{DELETED_RESTORE}"
        reported = {"enable": REPORTED_CYCLE, "enable_rc": 1}
        for why, record, lost, passes in (
            ("what enable left", ("pending_next_boot", "enabled"), 1, True),
            ("a lost boot's restore", ("no_confirmed_plan", "lost"), 1, True),
            ("no boot was lost", ("no_confirmed_plan", "lost"), 0, False),
            ("the judged boot's own", ("no_confirmed_plan", "after"), 1, False),
            ("the boot of enable", ("no_confirmed_plan", "enabled"), 1, False),
            ("another result", ("restored", "lost"), 1, False),
        ):
            with self.subTest(why):
                passed, log = self.stock(dropped, record, "not_run_this_boot", lost=lost,
                                         **reported)
                self.assertEqual(passed, passes, log)

    def test_the_boot_before_enable_must_have_the_images_cycle(self):
        arguments = (QUIET_LINE, ("no_confirmed_plan", "after"), "no_confirmed_plan")
        passed, log = self.stock(*arguments, before=QUIET_LINE)
        self.assertFalse(passed, log)
        self.assertIn("stock_image_has_no_cycle", log)
        self.assertNotIn("enable exited", log)

    def test_enable_must_report_the_images_cycle_whatever_the_next_boot_shows(self):
        def noted(*notes):
            return {"enable": {"status": "enabled", "notes": list(notes)}}

        silent = noted()
        other = noted(OTHER_NOTE)
        unchecked = noted("the boot ordering cycle check could not run (unit-paths: no answer)")
        job_dropped = {"enable": {"status": "enabled_restore_blocked", "notes": [],
                                  "restore_job_dropped": {"state": "restore_job_dropped",
                                                          "jobs": ["manyfw-restore.service/start"],
                                                          "details": []}}, "enable_rc": 1}
        absent = "the boot transaction does not include manyfw-restore.service: it will not run at boot"
        ran = (("no_confirmed_plan", "after"), "no_confirmed_plan")
        dropped = (("pending_next_boot", "enabled"), "not_run_this_boot")
        # Run 51683574382: the cycle through the restore, firewalld's job deleted.
        missed = OURS_CYCLE
        recovery = OURS_CYCLE.replace("manyfw-restore", "manyfw-recovery")
        reported = {"enable": REPORTED_CYCLE, "enable_rc": 1}

        def cycle(*units):
            return {"enable": reported_cycle(*units), "enable_rc": 1}

        for why, journal, state, arguments, passes, said in (
            # Run 51688354305: exit 0, no note, a next boot with a foreign cycle.
            ("silent, the boot's cycle foreign", CYCLE_LINE, ran, silent, False,
             "enable_missed_cycle: enable said nothing"),
            ("silent, no cycle after", QUIET_LINE, ran, silent, False,
             "enable_missed_cycle: enable said nothing"),
            ("silent, ours after", missed, ran, silent, False, "through ManyFW's units"),
            ("only the restore's absence", QUIET_LINE, ran, noted(absent), False,
             "enable_missed_cycle"),
            ("blocker", missed, ran, reported, True, "restore_ordering_cycle reported:"),
            ("blocker, the boot had none", QUIET_LINE, ran, reported, True,
             "enable_reported_cycle_boot_had_none"),
            ("blocker, the boot's is foreign", CYCLE_LINE, ran, reported, True,
             "enable_reported_cycle_boot_had_none"),
            ("other units, foreign after", CYCLE_LINE, ran, other, True,
             "enable reported a cycle between other units"),
            ("other units, no cycle after", QUIET_LINE, ran, other, True,
             "enable reported a cycle between other units"),
            ("other units and the restore's absence", QUIET_LINE, ran, noted(OTHER_NOTE, absent),
             True, "does not include manyfw-restore.service (recorded)"),
            ("could not run", CYCLE_LINE, ran, unchecked, False, "enable_check_could_not_run"),
            ("could not run, ours after", missed, ran, unchecked, False,
             "enable_check_could_not_run"),
            ("a dropped job", QUIET_LINE, ran, job_dropped, False,
             "restore_job_dropped: enable reports"),
            ("other units, ours after", missed, ran, other, False,
             "said only a cycle between other units"),
            ("other units, the supervisor after", recovery, ran, other, False,
             "said only a cycle between other units"),
            ("other units, the restore only the deleted job",
             f"{CYCLE_LINE}\n{DELETED_RESTORE}", dropped, other, False, "enable_missed_cycle"),
            ("another ManyFW unit than the boot's", recovery, ran, reported, False,
             "is not the boot's"),
            ("another foreign unit than the boot's", missed, ran,
             cycle("manyfw-restore.service", "systemd-networkd.service"), False,
             "is not the boot's"),
            ("no unit of the image's cycle", QUIET_LINE, ran,
             cycle("manyfw-restore.service", "x.service"), False, "of the image's cycle"),
            ("no ManyFW member", QUIET_LINE, ran, cycle("cloud-init.service"), False,
             "does not name a ManyFW unit"),
            ("only the ManyFW member", QUIET_LINE, ran, cycle("manyfw-restore.service"), False,
             "does not name a ManyFW unit and a unit"),
            ("an exit status without a report", QUIET_LINE, ran,
             {**other, "enable_rc": 1}, False, "without reporting a cycle"),
            ("a report with exit 0", missed, ran, {"enable": REPORTED_CYCLE}, False,
             "left exit status 0"),
        ):
            with self.subTest(why):
                passed, log = self.stock(journal, *state, **arguments)
                self.assertEqual(passed, passes, log)
                self.assertIn(said, log)


class EnableReportTests(unittest.TestCase):
    def check(self, report, systemd=True):
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "report").write_text(json.dumps(report))
            result = bash(f"""scenario_dir={directory}
systemd_guest() {{ {'true' if systemd else 'false'}; }}
expect_no_enable_cycle {directory}/report
""")
            details = pathlib.Path(directory, "details.txt")
            return result.returncode == 0, details.read_text() if details.exists() else ""

    def test_a_guest_without_a_foreign_cycle_must_report_none(self):
        self.assertEqual(self.check({"status": "enabled", "notes": ["x"]}), (True, ""))
        passed, details = self.check({"status": "enabled", "notes": [OTHER_NOTE]})
        self.assertTrue(passed)
        self.assertIn(OTHER_NOTE, details)
        self.assertFalse(self.check(REPORTED_CYCLE)[0])
        self.assertFalse(self.check({"status": "enabled_restore_blocked", "notes": [],
                                     "restore_job_dropped": {"jobs": []}})[0])
        absent = "the boot transaction does not include manyfw-restore.service"
        for note in (f"`x`: {absent}: it will not run at boot", f"in 1 of 3 runs {absent}",
                     absent.replace("manyfw-restore", "manyfw-recovery")):
            with self.subTest(note):
                self.assertFalse(self.check({"status": "enabled", "notes": [note]})[0])
        unchecked = "the boot ordering cycle check could not run (no systemd-analyze)"
        report = {"status": "enabled", "notes": [unchecked]}
        self.assertFalse(self.check(report)[0])
        # OpenRC runs no check.
        self.assertTrue(self.check(report, systemd=False)[0])


class Dhcpv6ProbeTests(unittest.TestCase):
    def run_probes(self, mode):
        """`udp_probes` after an exchange whose client script flushed mfw-dh0."""
        with tempfile.TemporaryDirectory() as directory:
            pathlib.Path(directory, "addresses").write_text("fe80::c\n")
            result = bash(f"""source {KVM / 'lib' / 'vps-lockout.sh'}
scenario_dir={directory} G=/g SERVER=fe80::5 CLIENT=fe80::c
held={directory}/addresses
try_until() {{ shift; "$@"; }}
groot() {{
    case "$*" in
        "ip -6 -o addr show dev mfw-dh0") sed 's|.*|1: mfw-dh0 inet6 &/64 scope global|' $held ;;
        "ip -6 address flush dev mfw-dh0 scope global") sed -i '/^2001:/d' $held ;;
        "ip -6 address add "*) echo "${{5%/64}}" >>$held ;;
        "ip -n vpsdhcp -6 neigh flush dev mfw-dh1") ;;
        "ip -n vpsdhcp -6 neigh show"*)
            [[ {mode} == unresolved ]] && echo FAILED || echo lladdr aa:bb REACHABLE ;;
        "sh -c "*" recv "*)
            local address=${{3#*recv }}
            address=${{address%% *}}
            if [[ {mode} != dead-receiver ]] && grep -qx "$address" $held; then
                [[ {mode} == dropped ]] && printf 'ready\\nnothing\\n' >{directory}/udp.out \
                    || printf 'ready\\nreceived fe80::5 547\\n' >{directory}/udp.out
            else
                echo 'OSError: [Errno 99] Cannot assign requested address' >{directory}/udp.out
            fi ;;
        "cat /run/mfw-vps/udp.out") cat {directory}/udp.out ;;
        "ip netns exec vpsdhcp python3 "*) ;;
        *) echo "unexpected: $*" >&2; return 1 ;;
    esac
}}
udp_probes without-table received received received received
""")
            left = pathlib.Path(directory, "addresses").read_text()
        return result.returncode == 0, result.stderr, left

    def test_the_global_destination_is_set_for_the_probes_and_removed(self):
        passed, log, left = self.run_probes("delivered")
        self.assertTrue(passed, log)
        self.assertEqual(left, "fe80::c\n")

    def test_a_broken_bed_is_not_a_verdict(self):
        for mode, said in (("dead-receiver", "test bed: the receiver of the without-table-reply "
                                             "probe did not start: OSError"),
                           ("unresolved", "test bed: the namespace did not resolve")):
            with self.subTest(mode):
                passed, log, _left = self.run_probes(mode)
                self.assertFalse(passed)
                self.assertIn(said, log)
        passed, log, _left = self.run_probes("dropped")
        self.assertFalse(passed)
        self.assertNotIn("test bed", log)
        self.assertIn("ended", log)


class DockerSyncJournalTests(unittest.TestCase):
    def test_only_this_scenarios_journal_is_measured(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = pathlib.Path(directory, "journal")
            journal.write_text("docker-sync: collected Docker in 3002 ms\n")
            result = bash(f"""source {KVM / 'lib' / 'vps-docker.sh'}
groot() {{
    case "$*" in
        "journalctl -n 1 --show-cursor"*)
            printf 'x\\n-- cursor: s=1;i=%s\\n' "$(wc -l <{journal})" ;;
        "journalctl -u manyfw-docker-sync.service --after-cursor=s=1;i="*)
            local at=${{4##*i=}}
            tail -n "+$((at + 1))" {journal} ;;
        *) return 1 ;;
    esac
}}
mark_docker_sync_journal
echo 'docker-sync: collected Docker in 20 ms' >>{journal}
collections
""")
        self.assertEqual((result.returncode, result.stdout),
                         (0, "docker-sync: collected Docker in 20 ms\n"), result.stderr)
        source = (KVM / "lib" / "vps-docker.sh").read_text()
        self.assertNotIn("manyfw-docker-sync.service -b", source)


# `manyfw status` on the Debian guest after its reboot in run 51630276585.
DOCKER0_DRIFT = {
    "version": 1, "overall": "degraded",
    "confirmed_plan": {
        "state": "confirmed", "transaction_id": "mfw-e655f421f7974912fe8161ec",
        "confirmed_at_unix": 1798132040,
        "summary": {"input_rules": 1, "forward_rules": 0, "output_rules": 0, "nat_entries": 0,
                    "defaults": ["forward ipv4: deny", "forward ipv6: deny", "input ipv4: deny",
                                 "input ipv6: deny"], "docker_sources": []}},
    "pending_transaction": {"state": "none"}, "owned_table": {"state": "in_sync"},
    "recovery_supervisor": {"state": "running"},
    "boot_restore": {"state": "restored", "details": [
        "last recorded: restored mfw-e655f421f7974912fe8161ec: recreated inet manyfw from the "
        "confirmed policy"]},
    "restore_blocker": {"state": "none"}, "docker_sync": {"state": "not_needed"},
    "nat_host_addresses": {"state": "none"}, "conflicts": {"state": "clear"},
    # Added to the report after that run.
    "ssh_access": {"state": "none"},
    "docker_publications": {"status": "drifted", "details": [
        "Docker's container bridges or their links changed since planning (planned docker0 "
        "(ifindex 3), live docker0 (ifindex 5)); a FORWARD default would cut the containers of a "
        "bridge it does not exempt, or exempt a replaced link. Rediscover, re-plan, bind, and "
        "Apply"]},
}


class RebootStatusTests(unittest.TestCase):
    """`boot_restore_after_reboot`: healthy, or only the documented docker0 limit."""

    def reboot(self, report, manager="docker", ifindexes=("3", "5"), probe="print-timeout",
               remedy="healthy"):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "report").write_text(json.dumps(report))
            (base / "boot").write_text(json.dumps(
                {"status": "restored", "transaction_id": "mfw-e655f421f7974912fe8161ec"}))
            (base / "indexes").write_text("\n".join(ifindexes) + "\n")
            client = {"print-timeout": "echo timed out; return 1", "answers": "return 0",
                      "unreachable": "echo No route to host; return 1"}[probe]
            functions = "\n".join(
                shell_function(KVM / "lib" / "vps-boot.sh", name)
                for name in ("docker_guest", "expect_only_renumbered_docker0",
                             "scenario_boot_restore_after_reboot", "expect_boot_restored"))
            result = bash(f"""scenario_dir={directory} manager={manager} G=/g
{functions}
bridge_ifindex() {{ head -n 1 {directory}/indexes; sed -i 1d {directory}/indexes; }}
confirm_baseline() {{ BASELINE_ID=mfw-e655f421f7974912fe8161ec; APPLY_ID=$BASELINE_ID; }}
owned_table() {{ echo table >"$1"; }}; foreign_begin() {{ :; }}; reboot_guest() {{ :; }}
boot_result() {{ cp {directory}/boot "$1"; }}
expect_restored_before_network() {{ :; }}; start_listener() {{ :; }}; vm_ssh() {{ :; }}
status() {{ STATUS_FILE={directory}/report
    STATUS_RC=$([[ "$(json_get "$STATUS_FILE" overall)" == healthy ]] && echo 0 || echo 1); }}
groot() {{ if [[ "$1 ${{2:-}}" == "ip netns" ]]; then {client}; fi; }}
apply_policy() {{ echo REPLAN; }}; confirm_new() {{ :; }}; expect_confirmed() {{ :; }}
expect_healthy() {{ [[ {remedy} == healthy ]] || die 'still degraded'; }}
scenario_boot_restore_after_reboot
""")
            details = (base / "details.txt").read_text() if (base / "details.txt").exists() else ""
        return result.returncode == 0, result.stdout + details + result.stderr

    @staticmethod
    def changed(**items):
        return {**json.loads(json.dumps(DOCKER0_DRIFT)), **items}

    def test_the_real_report_of_the_debian_guest_takes_the_docker0_branch(self):
        passed, log = self.reboot(DOCKER0_DRIFT)
        self.assertTrue(passed, log)
        self.assertIn("REPLAN", log)
        self.assertIn("docker0 ifindex planned 3, live 5", log)
        self.assertIn("status branch: degraded only by the renumbered docker0", log)

    def test_a_healthy_report_needs_no_new_plan(self):
        healthy = self.changed(overall="healthy",
                               docker_publications={"status": "no_forward_rules", "details": []})
        for manager, ifindexes in (("docker", ("3", "3")), ("none", ())):
            with self.subTest(manager):
                passed, log = self.reboot(healthy, manager=manager, ifindexes=ifindexes)
                self.assertTrue(passed, log)
                self.assertNotIn("REPLAN", log)
                self.assertIn("status branch: healthy", log)

    def test_the_limit_is_accepted_only_when_it_is_all_that_is_wrong(self):
        summary = json.loads(json.dumps(DOCKER0_DRIFT["confirmed_plan"]))
        summary["summary"]["defaults"] = ["input ipv4: deny"]
        detail = DOCKER0_DRIFT["docker_publications"]["details"][0]
        for why, report, arguments in (
            ("no Docker in the guest", DOCKER0_DRIFT, {"manager": "none"}),
            ("docker0 kept its ifindex", DOCKER0_DRIFT, {"ifindexes": ("3", "3")}),
            ("other indexes than the guest's", DOCKER0_DRIFT, {"ifindexes": ("3", "7")}),
            ("another bridge", self.changed(docker_publications={
                "status": "drifted", "details": [detail.replace("docker0", "br-1")]}), {}),
            ("a second detail", self.changed(docker_publications={
                "status": "drifted", "details": [detail, "more"]}), {}),
            ("unknown publications", self.changed(docker_publications={
                "status": "unknown", "details": [detail]}), {}),
            ("another bad item", self.changed(conflicts={"state": "refused"}), {}),
            ("a closed SSH port", self.changed(ssh_access={"state": "closed_by_policy",
                                                           "details": ["x"]}), {}),
            ("an item this check does not know", self.changed(novel={"state": "bad"}), {}),
            ("no FORWARD default deny", self.changed(confirmed_plan=summary), {}),
            ("another transaction", self.changed(confirmed_plan={
                **DOCKER0_DRIFT["confirmed_plan"], "transaction_id": "mfw-other"}), {}),
            ("the client is admitted", DOCKER0_DRIFT, {"probe": "answers"}),
            ("the client path is down", DOCKER0_DRIFT, {"probe": "unreachable"}),
            ("the new plan does not help", DOCKER0_DRIFT, {"remedy": "degraded"}),
        ):
            with self.subTest(why):
                passed, log = self.reboot(report, **arguments)
                self.assertFalse(passed, log)


class OrderingCycleTests(unittest.TestCase):
    """Cycles of the guest's own are accepted only as the boot before enable had them."""

    # The members of the cycle run 51624455707 logged beside firewalld.
    MEMBERS = ("systemd-networkd.service", "network-pre.target", "firewalld.service",
               "dbus.service", "basic.target", "sockets.target", "lxd-installer.socket",
               "sysinit.target", "cloud-init.service")
    WAIT = "systemd-networkd-wait-online.service"

    @staticmethod
    def journal(*messages, identifier="systemd[1]"):
        # The guest's hostname starts with `manyfw-`, and systemd says so.
        lines = ("Hostname set to <manyfw-kvm>.", *messages)
        return "".join(f"[    5.1] manyfw-kvm {identifier}: {line}\n" for line in lines)

    def multiline(self, members=MEMBERS, deleted=WAIT, filed="cloud-init.service"):
        """systemd 255: one line per member."""
        return [f"{filed}: Found ordering cycle on {self.WAIT}/start",
                *(f"{filed}: Found dependency on {name}/start" for name in members),
                f"{filed}: Job {deleted}/start deleted to break ordering cycle "
                f"starting with {filed}/start"]

    def judge(self, baseline, boot):
        with tempfile.TemporaryDirectory() as directory:
            paths = [pathlib.Path(directory) / name for name in ("baseline", "boot")]
            for path, text in zip(paths, (baseline, boot)):
                path.write_text(text)
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(KVM / "lib" / "ordering-cycles.py"),
                 *map(str, paths)], capture_output=True, text=True, check=False)
        return result.returncode == 0, result.stdout + result.stderr

    def test_a_boot_without_a_cycle_passes(self):
        self.assertEqual(self.judge(self.journal(), self.journal()), (True, ""))
        # A cycle the baseline had may be gone after enable.
        self.assertEqual(self.judge(self.journal(*self.multiline()), self.journal()), (True, ""))

    def test_the_same_foreign_cycle_passes_and_is_reported(self):
        # Found from another unit and walked in another order: the same cycle.
        passed, output = self.judge(
            self.journal(*self.multiline()),
            self.journal(*self.multiline(members=self.MEMBERS[::-1], filed="basic.target")))
        self.assertTrue(passed, output)
        for name in (*self.MEMBERS, self.WAIT, "deleted jobs: " + self.WAIT):
            self.assertIn(name, output)

    def test_a_new_or_different_cycle_fails(self):
        baseline = self.journal(*self.multiline())
        for why, before, after in (
            ("no baseline cycle", self.journal(), baseline),
            ("another member", baseline,
             self.journal(*self.multiline(members=(*self.MEMBERS, "other.service")))),
            ("a member less", baseline,
             self.journal(*self.multiline(members=self.MEMBERS[1:]))),
            ("another deleted job", baseline,
             self.journal(*self.multiline(deleted="dbus.service"))),
            ("a second cycle", baseline,
             self.journal(*self.multiline(), *self.multiline(deleted="dbus.service"))),
        ):
            with self.subTest(why):
                passed, output = self.judge(before, after)
                self.assertFalse(passed, output)
                self.assertIn("did not have", output)

    def test_a_cycle_naming_a_manyfw_unit_fails_whatever_the_baseline_had(self):
        for line in ("cloud-init.service: Found dependency on manyfw-restore.service/start",
                     "manyfw-recovery.service: Found ordering cycle on basic.target/start",
                     "cloud-init.service: Job manyfw-docker-sync.service/start deleted to break "
                     "ordering cycle starting with cloud-init.service/start",
                     "Found ordering cycle: a.service/start after manyfw-restore.service/start "
                     "- after a.service/start"):
            with self.subTest(line):
                journal = self.journal(*self.multiline(), line)
                passed, output = self.judge(self.journal(*self.multiline()), journal)
                self.assertFalse(passed, output)
                self.assertIn("names a ManyFW unit", output)

    def test_the_one_line_form_is_compared_by_its_members(self):
        def one_line(*names):
            path = " after ".join(f"{name}/start" for name in (*names, names[0]))
            head, _, last = path.rpartition(" after ")
            return f"{names[0]}: Found ordering cycle: {head} - after {last}"
        first = one_line("a.service", "b.target", "c.socket")
        same = one_line("b.target", "c.socket", "a.service")
        passed, output = self.judge(self.journal(first), self.journal(same))
        self.assertTrue(passed, output)
        self.assertIn("members: a.service/start, b.target/start, c.socket/start", output)
        self.assertFalse(self.judge(self.journal(first),
                                    self.journal(one_line("a.service", "b.target")))[0])

    def test_an_unknown_cycle_line_is_compared_word_for_word(self):
        known = self.journal("x.service: Ordering cycle found, skipping y.service")
        self.assertTrue(self.judge(known, known)[0])
        other = self.journal("x.service: Ordering cycle found, skipping z.service")
        self.assertFalse(self.judge(known, other)[0])
        self.assertFalse(self.judge(self.journal(), other)[0])

    def test_only_systemd_reports_a_cycle(self):
        quoted = self.journal("COMMAND=/usr/bin/grep 'ordering cycle' manyfw-restore.service",
                              identifier="sudo[9]")
        self.assertTrue(self.judge(self.journal(), self.journal() + quoted)[0])

    def test_a_useless_baseline_is_refused(self):
        passed, output = self.judge("", self.journal())
        self.assertFalse(passed)
        self.assertIn("not a boot journal", output)
        passed, output = self.judge(
            self.journal("Started manyfw-recovery.service - ManyFW."), self.journal())
        self.assertFalse(passed)
        self.assertIn("not one without ManyFW", output)

    def test_the_scenario_fails_or_records_the_foreign_cycle(self):
        body = shell_function(KVM / "lib" / "vps-boot.sh", "expect_no_manyfw_ordering_cycle")
        foreign = self.journal(*self.multiline())
        for baseline, passes in ((foreign, True), (self.journal(), False)):
            with tempfile.TemporaryDirectory() as directory:
                pathlib.Path(directory, "baseline-journal.txt").write_text(baseline)
                pathlib.Path(directory, "journal.txt").write_text(foreign)
                result = bash(f"""KVM_DIR={KVM} scenario_dir={directory}
{body}
expect_no_manyfw_ordering_cycle
""")
                written = {path.name: path.read_text() for path in
                           pathlib.Path(directory).glob("*.txt")}
            self.assertEqual(result.returncode == 0, passes, result.stderr)
            if passes:
                self.assertIn("also on the boot before enable: members:", written["details.txt"])
                self.assertIn("no ordering cycle names a ManyFW unit", written["checks.txt"])
            else:
                self.assertIn("systemd reports an ordering cycle", written["failure.txt"])
                self.assertNotIn("checks.txt", written)

    def test_both_ordering_scenarios_take_the_baseline_before_enable(self):
        body = scenario_bodies()["boot_ordering_no_cycle"]
        order = [body.index(step) for step in (
            "remove_manyfw", "systemctl enable nftables.service", "record_ordering_baseline",
            "confirm_baseline", "foreign_begin reboot", "reboot_guest", "expect_boot_order")]
        self.assertEqual(order, sorted(order))
        # The baseline reboot loads the harness's nftables table; adding it at
        # run time too would leave a second rule the next boot does not have.
        self.assertNotIn("nft add", body)
        record = shell_function(KVM / "lib" / "vps-boot.sh", "record_ordering_baseline")
        self.assertNotIn("manyfw ", record)
        for platform, expected in (("ubuntu", ["reboot", "journal"]), ("alpine", [])):
            with tempfile.TemporaryDirectory() as directory:
                result = bash(f"""platform={platform} scenario_dir={directory}
{record}
reboot_guest() {{ echo reboot; }}
groot() {{ echo journal >&2; }}
record_ordering_baseline
""")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split(), expected[:1])


# Trimmed from the serial log of the boot without SSH of run 51732705301.
BANNER = "manyfw-kvm login: [    0.000000] Linux version 6.8.0-147-generic (buildd) #147-Ubuntu\r\n"


def serial_cycle(search, job, *members):
    """systemd's lines on the serial console for one cycle it breaks at `job`."""
    lines = [f"Found ordering cycle on {job}/start",
             *(f"Found dependency on {name}/start" for name in members),
             f"Job {job}/start deleted to break ordering cycle starting with {search}/start"]
    return "".join(f"[    4.3] systemd[1]: {search}: {line}\r\n" for line in lines) + (
        f"[\x1b[0;1;31m SKIP \x1b[0m] Ordering cycle found, skipping {job}\r\n")


IMAGE_CHAIN = ("sysinit.target", "cloud-init.service", "systemd-networkd.service",
               "network-pre.target", "manyfw-restore.service", "firewalld.service",
               "basic.target", "sockets.target")
SOCKET_DELETED = (BANNER + serial_cycle("sockets.target", "iscsid.socket", *IMAGE_CHAIN)
                  + serial_cycle("sockets.target", "ssh.socket", *IMAGE_CHAIN)
                  + "[  OK  ] Reached target network-online.target - Network is Online.\r\n")
UNRELATED_HANG = (BANNER + "[    4.3] systemd[1]: Reached target network.target - Network.\r\n"
                  "[   30.0] INFO: task jbd2 blocked for more than 120 seconds.\r\n")
UNRELATED_JOB = BANNER + serial_cycle("sysinit.target", "cloud-init.service",
                                      "systemd-networkd.service", "network-pre.target")


class BootWithoutSshTests(unittest.TestCase):
    """A boot of the stock image that lost SSH to its own ordering cycle."""

    def judge(self, serial):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "serial.log"
            path.write_bytes(serial.encode())
            return subprocess.run(
                [sys.executable, "-I", "-B", str(KVM / "lib" / "ordering-cycles.py"), "lost-ssh",
                 str(path)], capture_output=True, text=True, check=False)

    def test_a_deleted_job_ssh_needs_is_the_finding(self):
        result = self.judge(SOCKET_DELETED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            "boot_without_ssh_after_cycle: ssh.socket/start; ManyFW unit on the cycle: "
            "manyfw-restore.service; closes through firewalld.service: yes; every deleted job: "
            "iscsid.socket/start, ssh.socket/start\n")
        without = BANNER + serial_cycle("sockets.target", "systemd-networkd.service",
                                        "cloud-init.service", "network-pre.target")
        result = self.judge(without)
        self.assertIn("ManyFW unit on the cycle: none; closes through firewalld.service: no",
                      result.stdout, result.stderr)

    def test_no_other_boot_is_explained(self):
        for why, serial, said in (
            ("a hang", UNRELATED_HANG, "deleted jobs: none"),
            ("an unrelated job", UNRELATED_JOB, "deleted jobs: cloud-init.service/start"),
            ("a cycle only found", SOCKET_DELETED.replace("deleted to break", "kept despite"),
             "deleted jobs: none"),
            ("no kernel", SOCKET_DELETED.replace(BANNER, ""), "holds 0 kernel banners"),
            ("two boots", SOCKET_DELETED + SOCKET_DELETED, "holds 2 kernel banners"),
        ):
            with self.subTest(why):
                result = self.judge(serial)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(said, result.stderr)

    def reboot(self, boots, answers, enable=None, call="reboot_stock_guest enabled 1",
               earlier=""):
        """One reboot against a scripted guest: each reset appends the next of
        `boots` to the serial log, and `answers` says, wait by wait, whether SSH
        came back."""
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "serial.log").write_bytes(earlier.encode())
            for number, serial in enumerate(boots, 1):
                (base / f"next{number}").write_bytes(serial.encode())
            (base / "answers").write_text("".join(f"{int(not answer)}\n" for answer in answers))
            (base / "enable.json").write_text(json.dumps(
                REPORTED_CYCLE if enable is None else enable))
            result = bash(f"""source {KVM / 'lib' / 'vps-common.sh'}
source {KVM / 'lib' / 'vps-manager.sh'}
scenario_dir={directory} CURRENT_DIR={directory} KVM_DIR={KVM}
die() {{ echo "$*" >&2; exit 1; }}
note() {{ echo "$*"; }}
groot() {{ :; }}; boot_id() {{ echo old; }}; finish_boot() {{ echo BOOTED; }}
reset_guest() {{
    echo x >>{directory}/resets
    local next={directory}/next$(wc -l <{directory}/resets)
    [[ ! -e $next ]] || cat $next >>{directory}/serial.log
}}
new_boot_within() {{
    local answer=$(head -n 1 {directory}/answers)
    sed -i 1d {directory}/answers
    echo "WAIT $1"
    return "${{answer:-1}}"
}}
{call}
echo "LOST $LOST_BOOTS"
""")
            resets = base / "resets"
            count = len(resets.read_text().split()) if resets.exists() else 0
        return result.returncode == 0, result.stdout, result.stderr, count

    def test_a_boot_without_ssh_after_a_cycle_is_recorded_and_reset_again(self):
        passed, out, err, resets = self.reboot([SOCKET_DELETED, ""], (False, True))
        self.assertTrue(passed, err)
        self.assertEqual(resets, 2)
        self.assertIn("enabled, boot 1: boot_without_ssh_after_cycle: ssh.socket/start", out)
        self.assertIn("BOOTED", out)
        self.assertIn("LOST 1", out)
        passed, out, err, resets = self.reboot([""], (True,))
        self.assertEqual((passed, resets), (True, 1), err)
        self.assertIn("LOST 0", out)

    def test_the_boots_are_bounded(self):
        passed, _, err, resets = self.reboot([SOCKET_DELETED] * 5, (False,) * 8)
        self.assertEqual((passed, resets), (False, 4), err)
        self.assertIn("boot_without_ssh_after_cycle: none of 4 boots answered SSH", err)

    def test_any_other_boot_without_ssh_gets_the_full_wait_and_fails(self):
        for why, serial, earlier in (
            ("a hang", UNRELATED_HANG, ""),
            ("an unrelated job", UNRELATED_JOB, ""),
            # Only this boot's serial log is read.
            ("an earlier boot's cycle", UNRELATED_HANG, SOCKET_DELETED),
            ("no boot at all", "", SOCKET_DELETED),
        ):
            with self.subTest(why):
                passed, out, err, resets = self.reboot([serial], (False, False), earlier=earlier)
                self.assertEqual((passed, resets), (False, 1), err)
                self.assertIn("did not come back with a new boot ID", err)
                self.assertEqual(re.findall(r"WAIT (\d+)", out), ["80", "70"])
        passed, out, err, _ = self.reboot([UNRELATED_HANG], (False, True))
        self.assertTrue(passed, err)
        self.assertIn("LOST 0", out)

    def test_after_enable_a_lost_boot_must_be_one_enable_reported(self):
        silent = {"status": "enabled", "notes": []}
        passed, _, err, resets = self.reboot([SOCKET_DELETED, ""], (False, True), enable=silent,
                                             call="reboot_stock_guest enabled 0")
        self.assertEqual((passed, resets), (False, 1), err)
        self.assertIn("enable_missed_cycle", err)
        # Before `enable` there is no report to ask.
        passed, _, err, _ = self.reboot([SOCKET_DELETED, ""], (False, True), enable=silent,
                                        call="reboot_stock_guest pre-enable")
        self.assertTrue(passed, err)

    def test_only_the_stock_image_scenario_may_lose_ssh(self):
        users = [name for name, body in scenario_bodies().items() if "reboot_stock_guest" in body]
        self.assertEqual(users, ["manager_stock_image_foreign_cycle"])
        self.assertNotIn("reboot_guest\n", scenario_bodies()[users[0]])
        strict = shell_function(KVM / "lib" / "vps-common.sh", "reboot_guest")
        self.assertIn("new_boot_within 150", strict)
        self.assertNotIn("lost-ssh", strict)


class DebianNexthopTests(unittest.TestCase):
    def test_the_shard_keeps_a_default_route_with_a_nexthop_id(self):
        function = shell_function(KVM / "lib" / "vps-docker.sh", "default_route_has_nexthop_id")
        for routes, passes in (
            ('[{"dst":"default","nhid":7,"gateway":"fe80::2"}]', True),
            ('[{"dst":"default","gateway":"fe80::2"}]', False),
            ("[]", False),
            ("", False),
        ):
            with tempfile.TemporaryDirectory() as directory:
                result = bash(f"""scenario_dir={directory}
{function}
groot() {{ printf '%s' '{routes}'; }}
default_route_has_nexthop_id
""")
            self.assertEqual(result.returncode == 0, passes, (routes, result.stderr))
        body = scenario_bodies()["debian_kernel_and_nft_versions"]
        self.assertLess(body.index("default_route_has_nexthop_id"), body.index("session dry"))
        self.assertIn("wait_until", body)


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


class SessionOutputTests(unittest.TestCase):
    """The guest session reads manyfw's stdout as one JSON document, nothing skipped."""

    REPORT = '{"transaction_id": "tx-1", "confirmation_token": "SECRET"}'
    # What OpenRC's `rc-service status` printed there in run 51624455707.
    CHATTER = " * status: started"

    def session(self, mode, stdout):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "output").write_text(stdout)
            stub = base / "manyfw"
            stub.write_text(f"#!/bin/sh\ncat {base}/output\n")
            stub.chmod(0o755)
            script = base / "session.sh"
            script.write_text((KVM / "guest" / "vps-session.sh").read_text(encoding="utf-8")
                              .replace("/run/mfw-vps/session", f"{base}/session"))
            result = subprocess.run(
                ["sh", str(script), mode, "/policy.toml", "60"], capture_output=True, text=True,
                check=False, env={"PATH": f"{base}:/usr/bin:/bin"})
            kept = {path.name: path.read_text() for path in (base / "session").iterdir()}
        return result, kept

    def test_one_json_document_is_accepted(self):
        result, kept = self.session("apply", self.REPORT + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(kept["token"], "SECRET\n")
        self.assertNotIn("SECRET", kept["apply.json"])
        result, kept = self.session("dry", self.REPORT + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(kept["dry.rc"], "0\n")

    def test_anything_else_on_stdout_fails_and_keeps_no_token(self):
        for mode, command in (("apply", "manyfw apply"), ("dry", "manyfw apply --dry-run")):
            for stdout in (f"{self.CHATTER}\n{self.REPORT}\n",
                           f"{self.REPORT}\n{self.CHATTER}\n"):
                with self.subTest(mode=mode, stdout=stdout):
                    result, kept = self.session(mode, stdout)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{command} wrote something other than one JSON document",
                                  result.stderr)
                    self.assertNotIn("SECRET", result.stderr)
                    self.assertNotIn(f"{mode}.json", kept)
                    self.assertNotIn("token", kept)


class LiveRestoreTests(unittest.TestCase):
    """guest/vps-live-restore.py puts /etc/docker/daemon.json back as it was."""

    def test_on_keeps_the_settings_and_off_restores_the_file(self):
        script = load("vps_live_restore", KVM / "guest" / "vps-live-restore.py")
        for original in (None, '{"firewall-backend":"nftables"}\n'):
            with self.subTest(original), tempfile.TemporaryDirectory() as directory:
                script.CONFIG = pathlib.Path(directory) / "docker" / "daemon.json"
                script.SAVED = pathlib.Path(directory) / "vps" / "saved"
                if original is not None:
                    script.CONFIG.parent.mkdir()
                    script.CONFIG.write_text(original)
                script.main("on")
                # A second `on` must not take the changed file for the original.
                script.main("on")
                expected = {**json.loads(original or "{}"), "live-restore": True}
                self.assertEqual(json.loads(script.CONFIG.read_text()), expected)
                script.main("off")
                script.main("off")
                self.assertEqual(script.CONFIG.read_text() if script.CONFIG.exists() else None,
                                 original)
                self.assertFalse(script.SAVED.exists())

    def test_the_cleanup_turns_it_off_again(self):
        body = shell_function(SUITE_PATH, "cleanup_scenario")
        self.assertLess(body.index("docker-daemon.json.saved"), body.index("vps-live-restore.py off"))
        self.assertIn("systemctl restart docker.service", body)


class UdpProbeTests(unittest.TestCase):
    """guest/vps-udp.py on the loopback: a verdict either way."""

    def probe(self, send):
        script = str(KVM / "guest" / "vps-udp.py")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", 0))
            port = probe.getsockname()[1]
        receiver = subprocess.Popen(
            [sys.executable, "-I", script, "recv", "::1", "lo", str(port), "5" if send else "0.3"],
            stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(receiver.stdout.readline(), "ready\n")
            if send:
                subprocess.run([sys.executable, "-I", script, "send", "::1", "0", "::1",
                                str(port), "lo"], check=True, timeout=30)
            return receiver.communicate(timeout=30)[0], receiver.returncode
        finally:
            receiver.kill()
            receiver.stdout.close()

    def test_it_reports_what_arrived_or_that_nothing_did(self):
        output, status = self.probe(send=True)
        self.assertRegex(output, r"^received ::1 \d+\n$")
        self.assertEqual(status, 0)
        self.assertEqual(self.probe(send=False), ("nothing\n", 0))


class UnreadRuleTests(unittest.TestCase):
    """guest/vps-unread-rule.sh against stand-in managers."""

    def run_script(self, directory, *arguments):
        script = (KVM / "guest" / "vps-unread-rule.sh").read_text(encoding="utf-8")
        script = script.replace("/etc/mfw-vps", f"{directory}/mfw").replace(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin", ":")
        return subprocess.run(["/bin/sh", "-c", script, "sh", *arguments], capture_output=True,
                              text=True, check=False, env={"PATH": f"{directory}/bin"})

    def stubs(self, directory, remove_works=True):
        state = pathlib.Path(directory) / "rule"
        add = f"echo '-A x -p tcp -m tcp --dport 2222 -m recent --set --name mfw-vps' >{state}"
        drop = f"rm -f {state}" if remove_works else ":"
        calls = pathlib.Path(directory) / "calls"
        stub_path(directory, {
            "iptables-save": f"cat {state} 2>/dev/null; true",
            "ip6tables-save": "true",
            "ufw": f'echo "ufw $*" >>{calls}; case $1 in limit) {add} ;; delete) {drop} ;; esac',
            "firewall-cmd": f'echo "firewall-cmd $*" >>{calls}; case " $* " in '
                            f'*" --add-rule "*) {add} ;; *" --remove-rule "*) {drop} ;; esac',
            "iptables": f'echo "iptables $*" >>{calls}; case $1 in -A) {add} ;; -D) {drop} ;; '
                        f'-S) echo "-P INPUT ACCEPT"; cat {state} 2>/dev/null | sed "s/-A x/-A INPUT/"; true ;; esac',
            "ip6tables": "true",
            "netfilter-persistent": f'echo "netfilter-persistent $*" >>{calls}',
        }, real=("mkdir", "rm", "cat", "grep", "cut", "sort", "sed"))
        return calls

    def test_each_manager_adds_and_removes_its_rule_persistently(self):
        for manager, expected in (
            ("ufw", ("ufw limit 2222/tcp", "ufw delete limit 2222/tcp")),
            ("firewalld", ("--permanent --direct --add-rule", "--permanent --direct --remove-rule",
                           "firewall-cmd --reload")),
            ("iptables-persistent", ("-A INPUT", "iptables -D INPUT 1\n",
                                     "netfilter-persistent save")),
        ):
            with self.subTest(manager), tempfile.TemporaryDirectory() as directory:
                calls = self.stubs(directory)
                added = self.run_script(directory, "add", manager)
                self.assertEqual(added.returncode, 0, added.stderr)
                removed = self.run_script(directory, "remove")
                self.assertEqual(removed.returncode, 0, removed.stderr)
                log = calls.read_text()
                for text in expected:
                    self.assertIn(text, log)
                self.assertFalse((pathlib.Path(directory) / "mfw" / "unread-rule").exists())
                # A second removal, and one with nothing added, do nothing.
                self.assertEqual(self.run_script(directory, "remove").returncode, 0)

    def test_a_rule_that_stays_loaded_fails_the_removal_and_keeps_the_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            self.stubs(directory, remove_works=False)
            self.assertEqual(self.run_script(directory, "add", "ufw").returncode, 0)
            self.assertNotEqual(self.run_script(directory, "remove").returncode, 0)
            self.assertTrue((pathlib.Path(directory) / "mfw" / "unread-rule").exists())

    def test_every_copy_is_deleted_by_position_in_both_families(self):
        others = ("-A INPUT -p tcp -m tcp --dport 18080 -j ACCEPT",
                  "-A INPUT -p tcp -m tcp --dport 18081 -j DROP")
        ours = ("-A INPUT -p tcp -m tcp --dport 2222 -m recent --set --name mfw-vps "
                "--mask 255.255.255.255 --rsource")
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            # As the reloaded rule of run 51683574382: only a position deletes it.
            family = (f'table={directory}/{{0}}; case $1 in -S) echo "-P INPUT ACCEPT"; cat "$table" ;; '
                      '-D) case $3 in *[!0-9]*) exit 1 ;; esac; sed -i "$3d" "$table" ;; esac')
            (base / "iptables").write_text("\n".join((others[0], ours, others[1], ours)) + "\n")
            (base / "ip6tables").write_text(ours + "\n")
            (base / "mfw").mkdir()
            (base / "mfw" / "unread-rule").write_text("iptables-persistent\n")
            stub_path(directory, {
                "iptables": family.format("iptables"), "ip6tables": family.format("ip6tables"),
                "iptables-save": f"cat {directory}/iptables",
                "ip6tables-save": f"cat {directory}/ip6tables",
                "netfilter-persistent": "true",
            }, real=("rm", "cat", "grep", "cut", "sort", "sed"))
            removed = self.run_script(directory, "remove")
            self.assertEqual(removed.returncode, 0, removed.stderr)
            self.assertEqual((base / "iptables").read_text().split("\n")[:-1], list(others))
            self.assertEqual((base / "ip6tables").read_text(), "")

    def test_the_cleanup_removes_it(self):
        body = shell_function(SUITE_PATH, "cleanup_scenario")
        self.assertIn('vps-unread-rule.sh" remove || exit 3', body)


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
    def test_the_alma_image_is_a_dated_vault_build_that_the_cache_holds(self):
        text = (KVM / "lib" / "images.env").read_text(encoding="utf-8")
        build = "https://vault.almalinux.org/10.2/cloud/x86_64/images"
        name = "AlmaLinux-10-GenericCloud-10.2-20261109.0.x86_64.qcow2"
        for line in (
            f"ALMA_IMAGE={name}",
            f"ALMA_URL={build}/{name}",
            f"ALMA_SUMS_URL={build}/CHECKSUM",
            "ALMA_SHA256=0c3261d2b2d6ac47b4786bb4f0e96706b885caad760e653aac11276de283f3e3",
        ):
            self.assertIn(line + "\n", text)
        self.assertIn("ensure_alma_image",
                      (KVM / "fetch-images.sh").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            images = pathlib.Path(directory) / "images"
            images.mkdir()
            (images / name).write_text("not it")
            result = subprocess.run(
                ["bash", "-c", f"source {KVM / 'lib' / 'vm-lib.sh'}; ensure_alma_image"],
                capture_output=True, text=True, check=False, timeout=30,
                env={"PATH": "/usr/bin:/bin", "MANYFW_VM_ROOT": directory})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not match its pinned SHA-256", result.stderr)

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
