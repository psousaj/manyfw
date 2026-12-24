"""Regression tests for the repository's small, least-privilege CI workflow set."""

from pathlib import Path
import re
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"

sys.path.insert(0, str(ROOT / "scripts"))
import release_version  # noqa: E402


def workflow_job(workflow: str, name: str) -> list[str]:
    """Return one top-level job's YAML lines, excluding following jobs."""
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    start = next(
        (index for index, line in enumerate(lines) if line == f"  {name}:"),
        None,
    )
    if start is None:
        raise AssertionError(f"{workflow} is missing job {name!r}")

    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index].startswith("  ")
            and not lines[index].startswith("    ")
            and lines[index].strip()
        ),
        len(lines),
    )
    return lines[start + 1 : end]


def top_level_job_condition(workflow: str, name: str) -> str:
    for line in workflow_job(workflow, name):
        if line.startswith("    if:"):
            return line.removeprefix("    if:").strip()
    return ""


def workflow_job_names(workflow: str) -> list[str]:
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    jobs_start = next(
        (index for index, line in enumerate(lines) if line == "jobs:"), None
    )
    if jobs_start is None:
        raise AssertionError(f"{workflow} is missing a jobs section")

    names = []
    for line in lines[jobs_start + 1 :]:
        if line and not line.startswith(" "):
            break
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            names.append(line[2:-1])
    return names


def permission_grants(lines: list[str], indentation: int) -> list[tuple[str, str]]:
    grants = []
    prefix = " " * indentation
    for index, line in enumerate(lines):
        if not line.startswith(f"{prefix}permissions:"):
            continue
        inline = line.removeprefix(f"{prefix}permissions:").strip()
        if inline:
            grants.append(("*", inline))
            continue
        for child in lines[index + 1 :]:
            if child.strip() and len(child) - len(child.lstrip()) <= indentation:
                break
            match = re.match(rf"^ {{{indentation + 2}}}([a-z-]+):\s*([a-z-]+)\s*$", child)
            if match:
                grants.append((match.group(1), match.group(2)))
    return grants


class WorkflowContractTests(unittest.TestCase):
    def test_repository_has_only_the_three_documented_workflows(self) -> None:
        paths = set(WORKFLOWS.glob("*.yml")) | set(WORKFLOWS.glob("*.yaml"))
        self.assertEqual(
            {path.name for path in paths},
            {"ci.yml", "compatibility.yml", "release.yml"},
        )

    def test_kvm_suites_run_only_on_manual_dispatch_with_read_permissions(self) -> None:
        for job_name in ("kvm-images", "kvm-suites", "kvm-production-recovery-evidence",
                         "kvm-vps-host-evidence"):
            condition = top_level_job_condition("compatibility.yml", job_name)
            self.assertIn("github.event_name == 'workflow_dispatch'", condition, job_name)
            self.assertIn("inputs.kvm_suites != ''", condition, job_name)
        job = "\n".join(workflow_job("compatibility.yml", "kvm-suites"))
        self.assertIn("runs-on: ubuntu-24.04", job)
        self.assertNotIn("self-hosted", job)
        self.assertIn("tests/integration/kvm/run-suite.sh", job)
        # Suite names reach the shell only through the validated matrix.
        self.assertNotIn("${{ inputs.kvm_suites }}", job)
        for job_name in ("build", "host-namespace-smoke", "planner-namespace-smoke"):
            self.assertIn(
                "inputs.kvm_suites == ''",
                top_level_job_condition("compatibility.yml", job_name),
                job_name,
            )

    def test_production_recovery_runs_as_shards_accepted_only_as_their_union(self) -> None:
        source = (WORKFLOWS / "compatibility.yml").read_text(encoding="utf-8")
        # The matrix is the shard plan's expansion of the requested suites: one
        # entry per suite and one per production recovery shard.
        validate = "\n".join(workflow_job("compatibility.yml", "validate-inputs"))
        self.assertIn("tests/integration/kvm/lib/production_recovery_shards.py matrix", validate)
        job = "\n".join(workflow_job("compatibility.yml", "kvm-suites"))
        self.assertIn(
            "include: ${{ fromJSON(needs.validate-inputs.outputs.kvm_matrix) }}", job
        )
        # Entry fields reach the shell only through env, never interpolated.
        self.assertIn("SHARD: ${{ matrix.shard }}", job)
        self.assertIn('run-suite.sh "$SUITE" ${SHARD:+"$SHARD"}', job)
        self.assertNotIn("run: tests/integration/kvm/run-suite.sh ${{", job)
        # One evidence artifact per shard, bound to the commit.
        self.assertIn("name: kvm-evidence-${{ matrix.job }}-${{ github.sha }}", job)
        self.assertEqual(source.count("kvm-evidence-${{ matrix.job }}"), 1)
        # Fresh guest per job, and no cache write races between shards.
        self.assertIn("key: ${{ matrix.suite }}", job)
        self.assertIn("save-if: ${{ matrix.shard == '' || matrix.shard == 'core' }}", job)
        # The gate runs even when a shard job failed or never ran, takes every
        # shard artifact of this commit, and fails on a missing or foreign one.
        gate = "\n".join(workflow_job("compatibility.yml", "kvm-production-recovery-evidence"))
        condition = top_level_job_condition("compatibility.yml", "kvm-production-recovery-evidence")
        self.assertTrue(condition.startswith("always() &&"), condition)
        self.assertIn("needs.validate-inputs.outputs.production_recovery == 'true'", condition)
        self.assertIn("needs: [validate-inputs, kvm-suites]", gate)
        self.assertIn("pattern: kvm-evidence-production-recovery-*-${{ github.sha }}", gate)
        self.assertIn('--recovery-only --expected-commit "$GITHUB_SHA"', gate)
        self.assertIn("tests/integration/kvm/evidence/issue24-acceptance.py", gate)
        self.assertIn("contents: read", gate)
        self.assertNotIn("self-hosted", gate)
        # The receipt's artifact name cannot match the shard pattern it consumes.
        self.assertIn("name: kvm-receipt-production-recovery-${{ github.sha }}", gate)

    def test_vps_host_runs_as_shards_accepted_only_as_their_union(self) -> None:
        validate = "\n".join(workflow_job("compatibility.yml", "validate-inputs"))
        self.assertIn("vps_host: ${{ steps.kvm.outputs.vps_host }}", validate)
        name = "kvm-vps-host-evidence"
        gate = "\n".join(workflow_job("compatibility.yml", name))
        condition = top_level_job_condition("compatibility.yml", name)
        self.assertTrue(condition.startswith("always() &&"), condition)
        self.assertIn("needs.validate-inputs.outputs.vps_host == 'true'", condition)
        self.assertIn("needs: [validate-inputs, kvm-suites]", gate)
        self.assertIn("pattern: kvm-evidence-vps-host-*-${{ github.sha }}", gate)
        self.assertIn('--expected-commit "$GITHUB_SHA"', gate)
        self.assertIn("tests/integration/kvm/evidence/issue69-acceptance.py", gate)
        self.assertEqual(
            permission_grants(workflow_job("compatibility.yml", name), indentation=4),
            [("contents", "read")],
        )
        # The receipt's artifact name cannot match the shard pattern it consumes.
        self.assertIn("name: kvm-receipt-vps-host-${{ github.sha }}", gate)

    def test_no_workflow_uses_a_self_hosted_runner_or_is_callable(self) -> None:
        # Privileged evidence comes only from the disposable-KVM suites on
        # ephemeral hosted runners; nothing runs on a persistent machine.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            source = path.read_text(encoding="utf-8")
            self.assertNotIn("self-hosted", source, path.name)
            self.assertNotRegex(source, r"(?m)^  workflow_call:", path.name)
        dispatch_inputs = re.findall(
            r"(?m)^      ([a-z_]+):$",
            (WORKFLOWS / "compatibility.yml").read_text(encoding="utf-8").split("jobs:")[0],
        )
        self.assertEqual(dispatch_inputs, ["kvm_suites"])

    def test_compatibility_matrix_is_deferred_on_pull_requests(self) -> None:
        source = (WORKFLOWS / "compatibility.yml").read_text(encoding="utf-8")
        self.assertRegex(source, r"(?m)^  pull_request:\s*(?:#.*)?$")
        for job in ("build", "distro-smoke", "integration-contracts"):
            condition = top_level_job_condition("compatibility.yml", job)
            self.assertIn("github.event_name != 'pull_request'", condition, job)

        # The lightweight, read-only namespace check remains available on PRs.
        condition = top_level_job_condition("compatibility.yml", "host-namespace-smoke")
        self.assertNotIn("github.event_name != 'pull_request'", condition)

    def test_ci_runs_when_any_workflow_file_changes(self) -> None:
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('      - ".github/workflows/**"', ci)

    def test_release_publishes_only_from_main_when_the_version_rises(self) -> None:
        release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertRegex(release, r"(?m)^  push:\n    branches: \[main\]\n  workflow_dispatch:\n")
        # No paths filter: GitHub skips path filters past 300 changed files.
        self.assertNotRegex(release, r"(?m)^    paths")
        self.assertNotRegex(release, r"(?m)^  (pull_request|pull_request_target|schedule):")
        validate = "\n".join(workflow_job("release.yml", "validate"))
        self.assertIn('[[ "$EVENT_REF" == refs/heads/main ]]', validate)
        self.assertIn('git show "$EVENT_BEFORE:Cargo.toml" > "$previous_manifest"', validate)
        self.assertIn(
            'python3 scripts/release_version.py decide "$EVENT_NAME" "$previous_manifest" '
            'Cargo.toml "$latest_version"',
            validate,
        )
        self.assertIn('if [[ "$proceed" != true ]]; then', validate)
        self.assertIn('python3 scripts/release_version.py latest-tag', validate)
        early_exit = validate[validate.index('if [[ "$proceed" != true ]]; then') :]
        early_exit = early_exit[: early_exit.index("exit 0")]
        self.assertIn('echo "should_release=false"', early_exit)
        for key in ("version", "bump", "proceed"):
            self.assertIn(f"sed -n 's/^{key}=//p' <<<\"$decision\"", validate)
        for job in ("build", "smoke", "publish"):
            self.assertEqual(
                top_level_job_condition("release.yml", job),
                "needs.validate.outputs.should_release == 'true'",
            )

    def test_locked_workspace_packages_match_the_manifest_version(self) -> None:
        version = release_version.tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))[
            "workspace"
        ]["package"]["version"]
        lock = release_version.tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        locked = {package["name"]: package["version"] for package in lock["package"]}
        for package in ("manyfw", "manyfw-core", "manyfw-linux"):
            self.assertEqual(locked.get(package), version, package)

    def test_actions_are_pinned_to_full_commit_shas(self) -> None:
        reference = re.compile(r"^[^\s@]+@[0-9a-f]{40}(?:\s+#.*)?$")
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for line_number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if "uses:" not in line:
                    continue
                use = line.split("uses:", maxsplit=1)[1].strip()
                self.assertRegex(
                    use,
                    reference,
                    f"{path.name}:{line_number} must pin an action to a full SHA",
                )

    def test_publish_is_the_only_job_with_write_permission(self) -> None:
        workflows = sorted(WORKFLOWS.glob("*.yml"))
        expected_publish_grant = False
        for path in workflows:
            lines = path.read_text(encoding="utf-8").splitlines()
            jobs_start = next(index for index, line in enumerate(lines) if line == "jobs:")
            root_permissions = permission_grants(lines[:jobs_start], indentation=0)
            self.assertTrue(root_permissions, path.name)
            self.assertTrue(
                all(value == "read" for _, value in root_permissions),
                f"{path.name} must keep workflow-level permissions read-only",
            )

            for job in workflow_job_names(path.name):
                grants = permission_grants(workflow_job(path.name, job), indentation=4)
                for permission, value in grants:
                    if value in {"write", "write-all"}:
                        if (path.name, job, permission, value) == (
                            "release.yml",
                            "publish",
                            "contents",
                            "write",
                        ):
                            expected_publish_grant = True
                        self.assertEqual(
                            (path.name, job, permission, value),
                            ("release.yml", "publish", "contents", "write"),
                        )
        self.assertTrue(expected_publish_grant, "release publish must have contents: write")


def manifest(version_line: str, extra: str = "") -> str:
    return f'[workspace]\nmembers = ["a"]\n\n[workspace.package]\n{version_line}\nedition = "2024"\n{extra}'


class ReleaseVersionTest(unittest.TestCase):
    def test_classifies_major_minor_patch_and_unchanged(self) -> None:
        for previous, current, kind in (
            ("0.4.0", "1.0.0", "major"),
            ("0.4.0", "0.5.0", "minor"),
            ("0.4.0", "0.4.1", "patch"),
            ("0.4.9", "0.4.10", "patch"),
            ("0.9.0", "0.10.0", "minor"),
            ("0.4.9223372036854775807", "0.4.9223372036854775808", "patch"),
            ("0.4.0", "0.4.0", "unchanged"),
            ("", "0.1.0", "major"),
        ):
            with self.subTest(previous=previous, current=current):
                self.assertEqual(release_version.bump(previous, current), kind)

    def test_refuses_lower_or_unstable_versions(self) -> None:
        for previous, current in (
            ("0.4.0", "0.3.9"),
            ("1.0.0", "0.9.9"),
            ("0.4.1", "0.4.0"),
            ("0.4.0", "0.5.0-rc.1"),
            ("0.4.0", "0.5"),
            ("0.4.0", "0.05.0"),
            ("garbage", "0.5.0"),
        ):
            with self.subTest(previous=previous, current=current):
                with self.assertRaises(release_version.ReleaseError):
                    release_version.bump(previous, current)

    def test_reads_the_exact_workspace_package_version_key(self) -> None:
        cases = (
            'version = "1.2.3"',
            "version = '1.2.3'",
            'version = "1.2.3" # release',
        )
        for line in cases:
            with self.subTest(line=line):
                text = manifest(line, '  [workspace.metadata]\n  version = "0.3.0"\n')
                self.assertEqual(release_version.cargo_version(text), "1.2.3")
        with self.assertRaises(release_version.ReleaseError):
            release_version.cargo_version('[package]\nversion = "1.2.3"\n')

    def test_push_publishes_only_a_raised_version(self) -> None:
        old = manifest('version = "0.4.0"')
        decide = release_version.decide
        # A formatting-only edit is not a bump.
        unchanged = decide("push", old, manifest("version = '0.4.0' # same"), "0.3.0")
        self.assertEqual((unchanged["proceed"], unchanged["bump"]), ("false", "unchanged"))
        for new, kind in (("0.4.1", "patch"), ("0.5.0", "minor"), ("1.0.0", "major")):
            with self.subTest(new=new):
                result = decide("push", old, manifest(f'version = "{new}"'), "0.4.0")
                self.assertEqual(result, {"version": new, "bump": kind, "proceed": "true"})
        with self.assertRaises(release_version.ReleaseError):
            decide("push", manifest('version = "0.5.0"'), old, "0.3.0")
        with self.assertRaises(release_version.ReleaseError):
            decide("push", None, old, "0.3.0")

    def test_dispatch_publishes_the_current_version_not_below_the_latest_tag(self) -> None:
        current = manifest('version = "0.4.0"')
        result = release_version.decide("workflow_dispatch", None, current, "0.3.0")
        self.assertEqual(result, {"version": "0.4.0", "bump": "minor", "proceed": "true"})
        with self.assertRaises(release_version.ReleaseError):
            release_version.decide("workflow_dispatch", None, current, "0.5.0")
        with self.assertRaises(release_version.ReleaseError):
            release_version.decide("pull_request", None, current, "0.3.0")

    def test_latest_tag_survives_non_utf8_tag_names(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "release_version.py"), "latest-tag"],
            input=b"v0.3.0\nv-note-\xff\nv0.9.0\xc2\xa0\n",
            capture_output=True,
            check=False,
        )
        self.assertEqual((result.returncode, result.stdout), (0, b"0.3.0\n"), result.stderr)

    def run_cli(self, *args: str, stdin: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "release_version.py"), *args],
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_prints_the_lines_the_workflow_reads(self) -> None:
        result = self.run_cli("decide", "workflow_dispatch", "", "-", "0.3.0", stdin=manifest('version = "0.4.0"'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["version=0.4.0", "bump=minor", "proceed=true"])
        refused = self.run_cli("decide", "workflow_dispatch", "", "-", "0.5.0", stdin=manifest('version = "0.4.0"'))
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(refused.stdout, "")
        result = self.run_cli("cargo-version", "-", stdin=manifest('version = "2.0.1"'))
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "2.0.1"), result.stderr)

    def test_latest_tag_ignores_noncanonical_tags(self) -> None:
        tags = ["v0.3.0", "v0.3.01", "v0.10.0-rc.1", "v0.2.0", "release-9.9.9", "v0.9.0"]
        self.assertEqual(release_version.latest_tag(tags), "0.9.0")
        self.assertEqual(release_version.latest_tag(["v0.3.01"]), "")
        result = self.run_cli("latest-tag", stdin="v0.3.0\nv0.3.01\nv0.10.0\n")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "0.10.0"), result.stderr)
        # Unicode whitespace and line separators are part of the tag name.
        for noise in ("v0.9.0\u00a0", " v0.9.0", "v0.9.0\r", "v0.9.0\u2028v0.8.0", "v0.9.0\x85"):
            with self.subTest(noise=noise):
                result = self.run_cli("latest-tag", stdin=f"v0.3.0\n{noise}\n")
                self.assertEqual((result.returncode, result.stdout), (0, "0.3.0\n"), result.stderr)
        # A noncanonical tag no longer blocks dispatching v0.4.0.
        latest = release_version.latest_tag(["v0.3.0", "v0.3.01"])
        current = manifest('version = "0.4.0"')
        self.assertEqual(release_version.decide("workflow_dispatch", None, current, latest)["proceed"], "true")

if __name__ == "__main__":
    unittest.main()
