"""Offline checks that KVM harness CLI calls stay within the CLI's contract."""

import importlib.util
import json
import pathlib
import re
import unittest

KVM = pathlib.Path(__file__).resolve().parents[1]
MAX_TIMEOUT = 300  # `manyfw apply --timeout` accepts 1-300 seconds.

REVIEW = (
    "review: confirm: confirm only from a NEW connection opened after Apply\n"
    "warning: IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH "
    "if you reach this host over IPv6\n"
)
DIAGNOSTIC = {"status": "error", "stage": "apply_or_recovery", "diagnostic": "backend: refused"}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HarnessContractTests(unittest.TestCase):
    def test_apply_timeouts_are_within_cli_bounds(self) -> None:
        patterns = (
            re.compile(r"apply_plan\s+\S+\s+(\d+)"),
            re.compile(r"--timeout[\s=]+(\d+)"),
        )
        offenders = []
        for path in sorted(KVM.rglob("*")):
            if path.suffix not in {".sh", ".py"} or path.name.startswith("test_"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for pattern in patterns:
                    for match in pattern.finditer(line):
                        value = int(match.group(1))
                        if not 1 <= value <= MAX_TIMEOUT:
                            offenders.append(f"{path.relative_to(KVM)}:{number}: {value}")
        self.assertEqual(offenders, [], "Apply timeouts outside 1-300 s")


class ApplyStreamContractTests(unittest.TestCase):
    """What the product writes and what the harness reads (KVM run
    48438977300: Apply's human review lines preceded the structured
    diagnostic and broke a consumer that read all of stderr as JSON).

    The contract (docs/SPECIFICATION.md): stdout is one pure JSON report on
    success; on stderr, human lines (review, warnings) may precede, and a
    refusal ends with exactly one structured JSON diagnostic as the LAST
    non-empty line. Every consumer reads that line, never the whole stream."""

    def modules(self):
        return (
            load("packet_guest", KVM / "guest" / "issue24-linux-packet-guest.py"),
            load("acceptance", KVM / "evidence" / "issue24-acceptance.py"),
        )

    def test_the_diagnostic_is_the_last_non_empty_stderr_line(self) -> None:
        for module in self.modules():
            with self.subTest(module.__name__):
                one = json.dumps(DIAGNOSTIC)
                self.assertEqual(module.diagnostic_of(one), "backend: refused")
                self.assertEqual(module.diagnostic_of(one + "\n"), "backend: refused")
                self.assertEqual(module.diagnostic_of(REVIEW + one + "\n\n"), "backend: refused")
                # A structured warning line before it is not the diagnostic.
                structured = json.dumps({"output_warnings": []})
                self.assertEqual(
                    module.diagnostic_of(REVIEW + structured + "\n" + one),
                    "backend: refused",
                )
                # No diagnostic: nothing is invented from a review.
                with self.assertRaises(ValueError):
                    module.diagnostic_of(REVIEW)
                self.assertFalse(module.diagnostic_of("") or "")

    def test_no_consumer_reads_the_whole_of_stderr_as_the_diagnostic(self) -> None:
        offenders = []
        pattern = re.compile(r"json\.loads\(.*(error|stderr).*\)\s*\[\s*['\"]diagnostic")
        for path in sorted(KVM.rglob("*")):
            if path.suffix not in {".sh", ".py"} or path.name.startswith("test_"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if pattern.search(line):
                    offenders.append(f"{path.relative_to(KVM)}:{number}")
        self.assertEqual(offenders, [], "reads all of stderr as the diagnostic JSON")

    def test_the_acceptance_gate_accepts_a_refusal_whose_stderr_has_review_lines(self) -> None:
        acceptance = self.modules()[1]
        diagnostic = (
            "backend: allow rule issue24-packet conflicts with foreign rule table "
            "iptables-legacy/filter chain INPUT; resolve the foreign rule in its owning tool"
        )
        stderr = REVIEW + json.dumps({"status": "error", "stage": "x", "diagnostic": diagnostic})
        self.assertEqual(acceptance.diagnostic_of(stderr), diagnostic)

    def test_apply_output_consumers_read_stdout_only_for_the_report(self) -> None:
        helper = (KVM / "lib" / "redacted-apply.py").read_text(encoding="utf-8")
        # The helper parses the report from stdout alone and requires nothing
        # but the object there; stderr is passed through untouched.
        self.assertIn("result.stdout", helper)
        self.assertNotIn("json.loads(result.stderr", helper)
        self.assertIn("unexpected text after apply JSON", helper)
        for path in sorted(KVM.rglob("*.sh")):
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), 1):
                # `X=$(... manyfw apply ... 2>&1)` captured and then fed to a
                # JSON parser would mix the review into the report.
                if "manyfw apply" in line and "2>&1" in line and "json.loads" in line:
                    self.fail(f"{path.relative_to(KVM)}:{number}: stderr merged into parsed JSON")

    def test_a_probe_that_must_detect_a_loss_has_a_hard_ceiling(self) -> None:
        library = (KVM / "lib" / "vm-lib.sh").read_text(encoding="utf-8")
        bounded = library[library.index("vm_ssh_bounded() {"):]
        bounded = bounded[:bounded.index("\n}\n")]
        self.assertIn("timeout --kill-after=", bounded)
        self.assertIn("ssh_options", bounded)
        suite = (KVM / "suites" / "openrc-recovery.sh").read_text(encoding="utf-8")
        loop = suite[suite.index("ssh_lost=no"):suite.index("real firewall-induced SSH loss")]
        self.assertIn("vm_ssh_bounded", loop)
        self.assertNotIn("vm_ssh true", loop)

    def test_packet_runs_confirm_over_a_second_connection(self) -> None:
        # `manyfw confirm` refuses the connection that ran Apply (#67).
        library = (KVM / "lib" / "docker-forward.sh").read_text(encoding="utf-8")
        runner = library[library.index("issue51_run_forward_packet() {"):]
        runner = runner[:runner.index("\n}\n")]
        self.assertIn("issue51-forward-packet --confirm", runner)
        outside = library.replace(runner, "")
        self.assertNotIn("sudo /usr/local/bin/issue51-forward-packet", outside)
        guest = (KVM / "guest" / "docker-forward-packet.py").read_text(encoding="utf-8")
        self.assertIn('"already open" not in refused.stderr', guest)
        self.assertIn('state != "confirmation"', guest)

    def test_detached_applies_do_not_depend_on_the_ancestor_walk(self) -> None:
        # A parent exiting mid-walk would refuse Apply (#67).
        for name in (
            "suites/production-recovery.sh",
            "suites/openrc-recovery.sh",
            "lib/docker-forward-recovery.sh",
        ):
            text = (KVM / name).read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), 1):
                detached = "nohup" in line and (
                    "manyfw apply" in line or "issue24-redacted-apply /" in line
                    or "issue24-redacted-apply --" in line
                )
                if detached:
                    self.assertIn(
                        "--allow-management-change", line, f"{name}:{number}"
                    )


if __name__ == "__main__":
    unittest.main()
