"""The check-only batches in the KVM batch archive (#65 stage 6).

An `nft --check` never commits. Two callers make one: the product observation's
capability probe (it names only the throwaway `inet manyfw_probe_<digits>`
table) and `apply --dry-run` (it validates the real change to `inet manyfw`).
The test shim tags the archived copy of each by what it names (`CHECK-PROBE `
or `CHECK-OWNED `); the batch validator judges each against its own grammar,
counts neither as a ManyFW transaction, and refuses a batch that is not what
its tag says. Synthetic input only: the shim is run against a fake `nft` in a
temporary directory and no firewall command runs.
"""
import importlib.util
import json
import os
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

PROBE_TAG = "CHECK-PROBE "
OWNED_TAG = "CHECK-OWNED "
PROBE = "manyfw_probe_4242"
# One real ManyFW transaction: an archive of checks alone has none.
PRODUCTION = json.dumps({"nftables": [
    {"create": {"table": {"family": "inet", "name": "manyfw"}}},
    {"add": {"rule": {"family": "inet", "table": "manyfw", "chain": "input",
                      "expr": [{"drop": None}]}}},
]})


def line(commands):
    return json.dumps({"nftables": commands})


def probe_line(commands):
    return PROBE_TAG + line(commands)


def owned_line(commands):
    return OWNED_TAG + line(commands)


def table(name=PROBE, family="inet", verb=None):
    """A probe table is created exclusively; ManyFW's and others' are added."""
    verb = verb or ("create" if name.startswith("manyfw_probe_") else "add")
    return {verb: {"table": {"family": family, "name": name}}}


def chain(**fields):
    details = {"family": "inet", "table": PROBE, "name": "forward", "type": "filter",
               "hook": "forward", "prio": -300, "policy": "accept"}
    details.update(fields)
    return {"add": {"chain": details}}


def rule(**fields):
    details = {"family": "inet", "table": PROBE, "chain": "forward", "expr": [{"accept": None}]}
    details.update(fields)
    return {"add": {"rule": details}}


def owned_chain(**fields):
    return chain(**{"table": "manyfw", "name": "input", "hook": "input", **fields})


def owned_rule(**fields):
    return rule(**{"table": "manyfw", "chain": "input", **fields})


def validate(*lines):
    evidence.validate("\n".join(lines))


class ProbeBatchValidationTests(unittest.TestCase):
    def test_the_real_probe_batch_is_accepted_when_tagged(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        self.assertTrue(probe.startswith('{"nftables":[{"'))
        self.assertIn('"manyfw_probe_', probe)
        validate(PROBE_TAG + probe, PRODUCTION)
        # The tag is what carries it: the same batch untagged mutates a
        # table that is not ManyFW's, and tagged as owned it is no ManyFW batch.
        with self.assertRaisesRegex(
                ValueError, "mutates outside inet manyfw|invalid nftables operation"):
            validate(probe, PRODUCTION)
        with self.assertRaisesRegex(ValueError, "invalid check-only operation"):
            validate(OWNED_TAG + probe, PRODUCTION)

    def test_a_probe_alone_is_no_manyfw_transaction(self):
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            validate(probe_line([table(), chain(), rule()]))

    def test_the_probe_creates_its_table_exclusively_and_first(self):
        validate(probe_line([table(), chain(), rule()]), PRODUCTION)
        for digits in ("0", "7", "4194304", "0123456789"):
            name = f"manyfw_probe_{digits}"
            validate(probe_line([table(name), chain(table=name)]), PRODUCTION)

    def test_the_probe_never_adds_or_deletes_its_table_or_creates_it_twice(self):
        for label, batch in {
            "an add of the table": [table(verb="add"), chain(), rule()],
            "an add of the table alone": [table(verb="add")],
            "a delete of the table": [table(), {"delete": {"table": {
                "family": "inet", "name": PROBE}}}],
            "a delete of the table alone": [{"delete": {"table": {
                "family": "inet", "name": PROBE}}}],
            "a create that is not first": [chain(), table(), rule()],
            "no table command": [chain(), rule()],
            "the table created twice": [table(), table()],
            "created, then added again": [table(), table(verb="add")],
        }.items():
            with self.subTest(label), self.assertRaisesRegex(
                    ValueError, "invalid check-only operation"):
                validate(probe_line(batch), PRODUCTION)

    def test_a_probe_tag_carries_nothing_but_the_probe_table(self):
        for label, batch in {
            "ManyFW's own table": [table("manyfw")],
            "a rule of ManyFW's table": [table(), rule(table="manyfw")],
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
                validate(probe_line(batch), PRODUCTION)

    def test_a_probe_cannot_flush_delete_by_handle_or_write_an_element(self):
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
                validate(probe_line(batch), PRODUCTION)


class OwnedCheckValidationTests(unittest.TestCase):
    """The change `apply --dry-run` validates with `nft --check`."""

    DRY_RUN = [table("manyfw"), owned_chain(prio=-300), owned_rule()]

    def test_an_owned_check_is_accepted_and_is_no_transaction(self):
        validate(owned_line(self.DRY_RUN), PRODUCTION)
        replacing = [{"delete": {"table": {"family": "inet", "handle": 7}}}] + self.DRY_RUN
        validate(owned_line(replacing), PRODUCTION)
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            validate(owned_line(self.DRY_RUN))
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            validate(owned_line(replacing), owned_line(self.DRY_RUN))

    def test_a_probe_an_owned_check_and_a_transaction_together_pass(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        validate(PROBE_TAG + probe, owned_line(self.DRY_RUN), PRODUCTION)
        validate(owned_line(self.DRY_RUN), PROBE_TAG + probe, PRODUCTION, PROBE_TAG + probe)

    def test_checks_alone_never_pass_for_a_transaction(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            validate(PROBE_TAG + probe, owned_line(self.DRY_RUN))

    def test_an_owned_check_obeys_every_production_rule(self):
        element = {"family": "inet", "table": "manyfw", "name": "docker_src_0123456789abcdef_v4_a",
                   "elem": [{"elem": {"val": "172.30.65.2", "timeout": 30}}]}
        for label, batch, message in (
            ("a flush of ManyFW's table",
             [{"flush": {"table": {"family": "inet", "name": "manyfw"}}}], "flush operation"),
            ("a flush of a ManyFW chain", [table("manyfw"), {"flush": {"chain": {
                "family": "inet", "table": "manyfw", "name": "input"}}}], "flush operation"),
            ("a foreign table", [table("filter")], "invalid check-only operation"),
            ("ManyFW's table and a foreign one", [table("manyfw"), table("filter")],
             "invalid check-only operation"),
            ("ManyFW's table and a foreign chain",
             [table("manyfw"), chain(table="filter")], "invalid check-only operation"),
            ("ManyFW's table in another family", [table("manyfw", family="ip")],
             "invalid check-only operation"),
            ("a probe table", [table()], "invalid check-only operation"),
            ("ManyFW's table and a probe table", [table("manyfw"), table()],
             "invalid check-only operation"),
            ("a handle delete that is not first",
             [table("manyfw"), {"delete": {"table": {"family": "inet", "handle": 7}}}],
             "invalid check-only operation"),
            ("a delete of a chain", [{"delete": {"chain": {
                "family": "inet", "table": "manyfw", "name": "input"}}}],
             "invalid check-only operation"),
            ("an add of an element", [table("manyfw"), {"add": {"element": element}}],
             "invalid check-only operation"),
            ("an ingress chain", [table("manyfw"), owned_chain(hook="ingress")],
             "invalid check-only operation"),
            ("a chain that drops", [table("manyfw"), owned_chain(policy="drop")],
             "invalid check-only operation"),
            ("an empty rule", [table("manyfw"), owned_rule(expr=[])],
             "invalid check-only operation"),
            ("an insert", [{"insert": {"rule": {
                "family": "inet", "table": "manyfw", "chain": "input", "expr": [{"drop": None}]}}}],
             "invalid check-only operation"),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, message):
                validate(owned_line(batch), PRODUCTION)


class TagGrammarTests(unittest.TestCase):
    def test_a_batch_is_never_accepted_under_the_other_tag(self):
        probe = [table(), chain(), rule()]
        owned = [table("manyfw"), owned_chain(prio=-300), owned_rule()]
        with self.assertRaises(ValueError):
            validate(owned_line(probe), PRODUCTION)
        with self.assertRaises(ValueError):
            validate(probe_line(owned), PRODUCTION)

    def test_a_malformed_tagged_line_is_refused(self):
        for label, text in {
            "lowercase tag": "check-probe " + line([table()]),
            "the old tag": "CHECK-ONLY " + line([table()]),
            "no space after the tag": "CHECK-PROBE" + line([table()]),
            "a doubled tag": PROBE_TAG + PROBE_TAG + line([table()]),
            "two tags": OWNED_TAG + PROBE_TAG + line([table()]),
            "a tag with no batch": PROBE_TAG,
            "another envelope": PROBE_TAG + json.dumps({"nftables": [table()], "other": 1}),
            "no commands": OWNED_TAG + line([]),
            "not a list": PROBE_TAG + json.dumps({"nftables": {"add": 1}}),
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
        # The fake records its arguments and the size of the batch file it
        # was given (a truncated batch is smaller).
        fake.write_text(
            "#!/bin/sh\n"
            f'printf \'%s\\n\' "$*" >>"{self.calls}"\n'
            'prev=""\n'
            'for arg in "$@"; do\n'
            f'  if [ "$prev" = "--file" ] || [ "$prev" = "-f" ]; then wc -c <"$arg" >>"{self.calls}.sizes"; fi\n'
            '  prev="$arg"\n'
            "done\n"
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
        # A `flock` that records which file each lock is taken on (fd 9),
        # then runs the real one.
        bin_dir = base / "bin"
        bin_dir.mkdir()
        self.locks = base / "flock-targets"
        wrapper = bin_dir / "flock"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'readlink /proc/$$/fd/9 >>"{self.locks}"\n'
            f'exec {subprocess.check_output(["which", "flock"], text=True).strip()} "$@"\n',
            encoding="utf-8")
        wrapper.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")

    def _cleanup(self):
        self._directory.cleanup()

    def archive(self):
        path = self.log_dir / "production-batches.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def command(self, args):
        # The shim decides it was called by ManyFW from its parent's command
        # line: the parent here is a shell whose arguments name this path.
        return ["bash", "-c", 'bash "$0" "$@"; exit $?', str(self.shim), *args]

    def run_shim(self, args, batch=None):
        completed = subprocess.run(
            self.command(args), input=batch, capture_output=True, text=True, check=False,
            timeout=30, env=self.env)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def records(self):
        return [entry for entry in self.archive().splitlines() if entry.strip()]

    def test_a_probe_on_stdin_is_archived_tagged_as_a_probe(self):
        probe = line([table(), chain(), rule()])
        for args in (["--check", "--json", "--file", "-"], ["-c", "--json", "--file", "-"],
                     ["--json", "--check", "-f", "-"]):
            with self.subTest(args):
                self.run_shim(args, probe)
        self.assertEqual(self.records(), [PROBE_TAG + probe] * 3)
        # The real nft received --check and a batch file in place of stdin.
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertTrue("--check" in call or "-c " in call, call)
            self.assertNotIn(" - ", call + " ")

    def test_a_dry_run_of_the_real_change_is_archived_tagged_as_owned(self):
        change = line([table("manyfw"), owned_chain(prio=-300), owned_rule()])
        self.run_shim(["--check", "--json", "--file", "-"], change)
        self.assertEqual(self.records(), [OWNED_TAG + change])

    def test_a_check_only_batch_from_a_file_is_archived_tagged(self):
        probe = line([table()])
        batch = self.base / "probe.json"
        batch.write_text(probe, encoding="utf-8")
        self.run_shim(["--check", "--json", "--file", str(batch)])
        self.assertEqual(self.records(), [PROBE_TAG + probe])

    def test_every_other_batch_is_archived_untagged(self):
        self.run_shim(["--json", "--file", "-"], PRODUCTION)
        self.run_shim(["list", "ruleset"])
        self.assertEqual(self.records(), [PRODUCTION])

    def test_the_archive_the_shim_writes_passes_the_validator(self):
        probe = GOLDEN.read_text(encoding="utf-8").strip()
        change = line([table("manyfw"), owned_chain(prio=-300), owned_rule()])
        self.run_shim(["--check", "--json", "--file", "-"], probe)
        self.run_shim(["--check", "--json", "--file", "-"], change)
        self.run_shim(["--json", "--file", "-"], PRODUCTION)
        evidence.validate(self.archive())
        # Without the tags the same archive is refused.
        with self.assertRaises(ValueError):
            evidence.validate(probe + "\n" + PRODUCTION)
        # Checks alone are no transaction.
        checks_only = [entry for entry in self.records() if entry != PRODUCTION]
        with self.assertRaisesRegex(ValueError, "no ManyFW table operation"):
            evidence.validate("\n".join(checks_only))

    def test_a_flush_on_the_command_line_is_logged_as_one_locked_record_per_log(self):
        completed = subprocess.run(
            self.command(["flush", "ruleset"]), capture_output=True, text=True,
            check=False, timeout=30, env=self.env)
        self.assertEqual(completed.returncode, 44, completed.stderr)
        self.assertEqual(self.archive(), "flush flush ruleset\n")
        self.assertEqual((self.run_dir / "manyfw-batches.log").read_text(),
                         "flush flush ruleset\n")
        targets = sorted(pathlib.Path(t).name for t in self.locks.read_text().split())
        self.assertEqual(targets, ["manyfw-batches.log", "production-batches.log"])
        self.assertFalse(self.calls.exists())

    def test_a_flush_is_still_refused_whatever_the_tag(self):
        completed = subprocess.run(
            self.command(["--check", "--json", "--file", "-"]),
            input=line([{"flush": {"table": {"family": "inet", "name": PROBE}}}]),
            capture_output=True, text=True, check=False, timeout=30, env=self.env)
        self.assertEqual(completed.returncode, 44, completed.stderr)
        self.assertFalse(self.calls.exists())

    def test_every_record_is_appended_under_the_lock_of_each_log(self):
        # The tag, the payload and the newline are one append, taken under
        # the lock of the log it goes to: a ManyFW caller writes three logs.
        self.run_shim(["--check", "--json", "--file", "-"], line([table()]))
        self.run_shim(["--json", "--file", "-"], PRODUCTION)
        targets = self.locks.read_text(encoding="utf-8").split()
        names = sorted(pathlib.Path(target).name for target in targets)
        self.assertEqual(names, sorted(["batches.log", "manyfw-batches.log",
                                        "production-batches.log"] * 2), targets)
        for entry in self.records():
            self.assertEqual(entry, entry.strip())

    FAULTS = ("delay-apply", "delay-apply-inline", "truncate-apply", "fail-after-commit",
              "fail-rollback", "fail-after-rollback-commit", "pause-verification",
              "pause-after-commit")

    def arm_every_fault(self):
        self.run_dir.mkdir(parents=True, exist_ok=True)
        for name in self.FAULTS:
            (self.run_dir / name).write_text("1\n", encoding="utf-8")

    def test_no_fault_is_ever_injected_into_a_check_only_call(self):
        # The change `apply --dry-run` validates (it creates the owned table and
        # deletes the verified one), and the capability probe, both with every
        # fault armed: they run as given, consume nothing, and never fail.
        owned = line([{"delete": {"table": {"family": "inet", "handle": 7}}},
                      table("manyfw"), owned_chain(prio=-300), owned_rule()])
        probe = line([table(), chain(), rule()])
        for label, batch in (("the owned change", owned), ("the probe", probe)):
            with self.subTest(label):
                self.arm_every_fault()
                for sizes in (pathlib.Path(f"{self.calls}.sizes"),):
                    sizes.unlink(missing_ok=True)
                self.run_shim(["--check", "--json", "--file", "-"], batch)
                # The fake saw the whole batch, once.
                sizes = pathlib.Path(f"{self.calls}.sizes").read_text().split()
                self.assertEqual(sizes, [str(len(batch.encode()))], sizes)
                # Every marker is still armed for the designated submission.
                for name in self.FAULTS:
                    self.assertTrue((self.run_dir / name).exists(), name)
                for marker in ("apply-batch-shim", "apply-batch-handed-off",
                               "apply-batch-committed", "pause-verification-armed",
                               "apply-committed"):
                    self.assertFalse((self.run_dir / marker).exists(), marker)

    def test_the_same_faults_still_fire_on_a_real_submission(self):
        # The control: without --check the armed truncation fires on the owned
        # change (so the test above would notice a fault leaking into checks).
        owned = line([table("manyfw"), owned_chain(prio=-300), owned_rule()])
        self.arm_every_fault()
        completed = subprocess.run(
            self.command(["--json", "--file", "-"]), input=owned, capture_output=True,
            text=True, check=False, timeout=30, env=self.env)
        self.assertEqual(completed.returncode, 46, completed.stderr)
        sizes = pathlib.Path(f"{self.calls}.sizes").read_text().split()
        self.assertEqual(sizes, [str(len(owned.encode()) // 2)])

    def test_overlapping_writers_never_interleave_their_records(self):
        # Large records, so that a write in several pieces would interleave.
        writers = 12
        padding = "x" * 150_000
        batches = []
        for number in range(writers):
            commands = [table("manyfw"), owned_chain(prio=-300),
                        owned_rule(comment=f"{number}:{padding}")]
            batches.append(line(commands))
        processes = [
            subprocess.Popen(self.command(["--json", "--file", "-"]), stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env=self.env)
            for _ in batches
        ]
        for process, batch in zip(processes, batches):
            process.stdin.write(batch)
            process.stdin.close()
        for process in processes:
            self.assertEqual(process.wait(timeout=60), 0, process.stderr.read())
            process.stdout.close()
            process.stderr.close()
        archived = self.records()
        self.assertEqual(len(archived), writers)
        self.assertEqual(sorted(archived), sorted(batches))
        # Every record is one whole, valid batch.
        evidence.validate("\n".join(archived))
        # The same holds for every log the shim keeps.
        for log in (self.run_dir / "batches.log", self.run_dir / "manyfw-batches.log"):
            self.assertEqual(sorted(entry for entry in log.read_text().splitlines() if entry.strip()),
                             sorted(batches), log.name)


if __name__ == "__main__":
    unittest.main()
