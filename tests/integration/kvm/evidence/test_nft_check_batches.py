"""The check-only capability probe in the KVM batch archive (#65 stage 6).

The product observation probes capabilities with `nft --check`, which never
commits. The test shim tags the archived copy of such a batch and the batch
validator accepts a tagged batch only for the throwaway
`inet manyfw_probe_<digits>` table. Synthetic input only: the shim is run
against a fake `nft` in a temporary directory and no firewall command runs.
"""
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SHIM = HERE.parent / "lib" / "nft-test-shim.sh"
GOLDEN = ROOT / "crates" / "manyfw-linux" / "tests" / "golden" / "nft-probe" / "all-scopes.json"

spec = importlib.util.spec_from_file_location(
    "nft_batch_evidence", HERE / "validate-production-nft-batches.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

TAG = "CHECK-ONLY "
PROBE = "manyfw_probe_4242"
# One real ManyFW transaction: an archive of probes alone has none.
PRODUCTION = json.dumps({"nftables": [
    {"create": {"table": {"family": "inet", "name": "manyfw"}}},
    {"add": {"rule": {"family": "inet", "table": "manyfw", "chain": "input",
                      "expr": [{"drop": None}]}}},
]})


def line(commands):
    return json.dumps({"nftables": commands})


def tagged(commands):
    return TAG + line(commands)


def table(name=PROBE, family="inet"):
    return {"add": {"table": {"family": family, "name": name}}}


def chain(**fields):
    details = {"family": "inet", "table": PROBE, "name": "forward", "type": "filter",
               "hook": "forward", "prio": -300, "policy": "accept"}
    details.update(fields)
    return {"add": {"chain": details}}


def rule(**fields):
    details = {"family": "inet", "table": PROBE, "chain": "forward", "expr": [{"accept": None}]}
    details.update(fields)
    return {"add": {"rule": details}}


def validate(*lines):
    evidence.validate("\n".join(lines))


class CheckOnlyBatchValidationTests(unittest.TestCase):
    def test_the_real_probe_batch_is_accepted_when_tagged(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        self.assertTrue(probe.startswith('{"nftables":[{"add":{"table":{"family":"inet","name":"manyfw_probe_'))
        validate(TAG + probe, PRODUCTION)
        # The tag is what carries it: the same batch untagged mutates a
        # table that is not ManyFW's.
        with self.assertRaisesRegex(
                ValueError, "mutates outside inet manyfw|invalid nftables operation"):
            validate(probe, PRODUCTION)

    def test_a_probe_alone_is_no_manyfw_transaction(self):
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            validate(tagged([table(), chain(), rule()]))

    def test_creates_and_deletes_of_the_probe_table_are_accepted(self):
        validate(tagged([table(), chain(), rule()]), PRODUCTION)
        validate(tagged([table(), {"delete": {"table": {"family": "inet", "name": PROBE}}}]),
                 PRODUCTION)
        validate(tagged([{"create": {"table": {"family": "inet", "name": PROBE}}}]), PRODUCTION)
        for digits in ("0", "7", "4194304", "0123456789"):
            name = f"manyfw_probe_{digits}"
            validate(tagged([table(name), chain(table=name)]), PRODUCTION)

    def test_the_tag_carries_nothing_but_the_probe_table(self):
        for label, batch in {
            "ManyFW's own table": [table("manyfw")],
            "a rule of ManyFW's table": [rule(table="manyfw")],
            "a foreign table": [table("filter")],
            "a foreign table's chain": [chain(table="filter")],
            "a probe table in another family": [table(family="ip")],
            "a chain in another family": [chain(family="ip")],
            "no digits": [table("manyfw_probe_")],
            "non-digits": [table("manyfw_probe_1a")],
            "a suffixed name": [table("manyfw_probe_12_x")],
            "a prefixed name": [table("x_manyfw_probe_12")],
            "a trailing space": [table("manyfw_probe_12 ")],
            "a probe name for a rule": [rule(table="manyfw_probe_x")],
            "the probe and ManyFW's table": [table(), table("manyfw")],
            "two probe tables": [table(), table("manyfw_probe_5")],
            "a probe table and a foreign one": [table(), chain(table="filter")],
        }.items():
            with self.subTest(label), self.assertRaises(ValueError):
                validate(tagged(batch), PRODUCTION)

    def test_the_tag_cannot_carry_a_flush_a_handle_delete_or_an_element_write(self):
        element = {"family": "inet", "table": PROBE, "name": "docker_src_0123456789abcdef_v4_a",
                   "elem": [{"elem": {"val": "172.30.65.2", "timeout": 30}}]}
        for label, batch, message in (
            ("a flush of the table", [{"flush": {"table": {"family": "inet", "name": PROBE}}}],
             "flush operation"),
            ("a flush of a chain", [table(), {"flush": {"chain": {
                "family": "inet", "table": PROBE, "name": "forward"}}}], "flush operation"),
            ("a delete by handle", [{"delete": {"table": {"family": "inet", "handle": 7}}}],
             "invalid check-only operation"),
            ("a delete of a chain", [{"delete": {"chain": {
                "family": "inet", "table": PROBE, "name": "forward"}}}],
             "invalid check-only operation"),
            ("an add of an element", [table(), {"add": {"element": element}}],
             "invalid check-only operation"),
            ("a delete of an element", [table(), {"delete": {"element": element}}],
             "invalid check-only operation"),
            ("an insert", [{"insert": {"rule": {
                "family": "inet", "table": PROBE, "chain": "forward", "expr": [{"drop": None}]}}}],
             "invalid check-only operation"),
            ("a replace", [{"replace": {"rule": {
                "family": "inet", "table": PROBE, "chain": "forward", "expr": [{"drop": None}]}}}],
             "invalid check-only operation"),
            ("an ingress chain", [chain(hook="ingress")], "invalid check-only operation"),
            ("a chain that drops", [chain(policy="drop")], "invalid check-only operation"),
            ("a route chain", [chain(type="route")], "invalid check-only operation"),
            ("an empty rule", [rule(expr=[])], "invalid check-only operation"),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, message):
                validate(tagged(batch), PRODUCTION)

    def test_a_malformed_tagged_line_is_refused(self):
        for label, text in {
            "lowercase tag": "check-only " + line([table()]),
            "no space after the tag": "CHECK-ONLY" + line([table()]),
            "a doubled tag": TAG + TAG + line([table()]),
            "a tag with no batch": TAG,
            "another envelope": TAG + json.dumps({"nftables": [table()], "other": 1}),
            "no commands": TAG + line([]),
            "not a list": TAG + json.dumps({"nftables": {"add": 1}}),
        }.items():
            with self.subTest(label), self.assertRaises(ValueError):
                validate(text, PRODUCTION)

    def test_an_untagged_probe_batch_is_a_mutation_outside_manyfw(self):
        for batch in ([table()], [table(), chain(), rule()], [chain()]):
            with self.subTest(batch), self.assertRaises(ValueError):
                validate(line(batch), PRODUCTION)

    def test_production_batches_are_validated_as_before(self):
        validate(PRODUCTION)
        for bad in (
            [{"create": {"table": {"family": "inet", "name": "manyfw"}}},
             {"add": {"rule": {"family": "inet", "table": PROBE, "chain": "x",
                               "expr": [{"drop": None}]}}}],
            [{"create": {"table": {"family": "inet", "name": "manyfw"}}}, table(PROBE)],
        ):
            with self.subTest(bad), self.assertRaises(ValueError):
                validate(line(bad))


class ShimTests(unittest.TestCase):
    """Runs the real shim script against a fake `nft` with its paths
    redirected into a temporary directory."""

    def setUp(self):
        self.addCleanup(self._cleanup)
        self._directory = tempfile.TemporaryDirectory(prefix="manyfw-shim-test-")
        base = pathlib.Path(self._directory.name)
        self.run_dir = base / "run"
        self.log_dir = base / "log"
        self.calls = base / "nft-calls"
        fake = base / "nft"
        fake.write_text(
            "#!/bin/sh\n"
            f'printf \'%s\\n\' "$*" >>"{self.calls}"\n'
            "exit 0\n", encoding="utf-8")
        fake.chmod(0o755)
        text = SHIM.read_text(encoding="utf-8")
        self.assertIn("real_nft=/usr/sbin/nft", text)
        text = (text.replace("real_nft=/usr/sbin/nft", f"real_nft={fake}")
                .replace("/run/manyfw-issue24", str(self.run_dir))
                .replace("/var/log/manyfw-issue24", str(self.log_dir)))
        self.shim = base / "nft-test-shim.sh"
        self.shim.write_text(text, encoding="utf-8")
        self.base = base

    def _cleanup(self):
        self._directory.cleanup()

    def archive(self):
        path = self.log_dir / "production-batches.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def run_shim(self, args, batch=None):
        # The shim decides it was called by ManyFW from its parent's command
        # line: the parent here is a shell whose arguments name this path.
        completed = subprocess.run(
            ["bash", "-c", 'bash "$0" "$@"; exit $?', str(self.shim), *args],
            input=batch, capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_a_check_only_batch_on_stdin_is_archived_tagged(self):
        probe = line([table(), chain(), rule()])
        for args in (["--check", "--json", "--file", "-"], ["-c", "--json", "--file", "-"],
                     ["--json", "--check", "-f", "-"]):
            with self.subTest(args):
                self.run_shim(args, probe)
        archive = self.archive().splitlines()
        self.assertEqual([entry for entry in archive if entry.strip()],
                         [TAG + probe] * 3)
        # The real nft received --check and a batch file in place of stdin.
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertTrue("--check" in call or "-c " in call, call)
            self.assertNotIn(" - ", call + " ")

    def test_a_check_only_batch_from_a_file_is_archived_tagged(self):
        probe = line([table()])
        batch = self.base / "probe.json"
        batch.write_text(probe, encoding="utf-8")
        self.run_shim(["--check", "--json", "--file", str(batch)])
        self.assertEqual([entry for entry in self.archive().splitlines() if entry.strip()],
                         [TAG + probe])

    def test_every_other_batch_is_archived_untagged(self):
        self.run_shim(["--json", "--file", "-"], PRODUCTION)
        self.run_shim(["list", "ruleset"])
        self.assertEqual([entry for entry in self.archive().splitlines() if entry.strip()],
                         [PRODUCTION])

    def test_the_archive_the_shim_writes_passes_the_validator(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        self.run_shim(["--check", "--json", "--file", "-"], probe)
        self.run_shim(["--json", "--file", "-"], PRODUCTION)
        evidence.validate(self.archive())
        # Without the tag the same archive is refused.
        with self.assertRaises(ValueError):
            evidence.validate(probe + "\n" + PRODUCTION)

    def test_a_flush_is_still_refused_whatever_the_tag(self):
        completed = subprocess.run(
            ["bash", "-c", 'bash "$0" "$@"; exit $?', str(self.shim), "--check", "--json",
             "--file", "-"],
            input=line([{"flush": {"table": {"family": "inet", "name": PROBE}}}]),
            capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(completed.returncode, 44, completed.stderr)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
