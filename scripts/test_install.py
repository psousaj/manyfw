"""Offline contract tests for the release installer."""

from __future__ import annotations

import hashlib
import io
import os
import pty
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install.sh"


class InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.install_dir = self.root / "bin"
        self.install_dir.mkdir()
        self.fixtures = self.root / "release-assets"
        self.fixtures.mkdir()
        self.fake_bin = self.root / "fake-bin"
        self.fake_bin.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.system_dir = self.root / "system-bin"
        self.system_dir.mkdir()
        self.calls = self.root / "calls.log"
        self.calls.write_text("", encoding="utf-8")
        self._write_fake_commands()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def env(self, **extra: str) -> dict[str, str]:
        return {
            **os.environ,
            "PATH": f"{self.fake_bin}:{os.environ['PATH']}",
            "MANYFW_INSTALL_DIR": str(self.install_dir),
            "MANYFW_SYSTEM_DIR": str(self.system_dir),
            "MANYFW_RELEASE_FIXTURES": str(self.fixtures),
            "MANYFW_TEST_CALLS": str(self.calls),
            "HOME": str(self.home),
            "TERM": "xterm-256color",
            **extra,
        }

    def env_without_install_dir(self, **extra: str) -> dict[str, str]:
        env = self.env(**extra)
        del env["MANYFW_INSTALL_DIR"]
        env.pop("XDG_BIN_HOME", None)
        return env

    def run_default(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(INSTALLER), *args],
            env=self.env_without_install_dir(**env),
            text=True,
            capture_output=True,
            check=False,
        )

    def logged_calls(self, command: str) -> list[str]:
        return [
            line.split(" ", 1)[1] if " " in line else ""
            for line in self.calls.read_text(encoding="utf-8").splitlines()
            if line.split(" ", 1)[0] == command
        ]

    def run_installer(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(INSTALLER), *args],
            env=self.env(**env),
            text=True,
            capture_output=True,
            check=False,
        )

    def prepare_release(self, version: str = "1.2.3", *, valid_checksum: bool = True) -> None:
        target = "x86_64-unknown-linux-gnu"
        archive_name = f"manyfw-{target}-{version}.tar.gz"
        executable = self.root / "manyfw"
        executable.write_text(
            f"#!/bin/sh\nprintf 'manyfw {version}\\n'\n", encoding="utf-8"
        )
        executable.chmod(0o755)

        with tarfile.open(self.fixtures / archive_name, "w:gz") as archive:
            directory = tarfile.TarInfo("./")
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
            for name, data, mode in (
                ("./manyfw", executable.read_bytes(), 0o755),
                ("./README.md", b"test readme\n", 0o644),
                ("./LICENSE", b"test license\n", 0o644),
            ):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = mode
                archive.addfile(entry, io.BytesIO(data))

        digest = hashlib.sha256((self.fixtures / archive_name).read_bytes()).hexdigest()
        if not valid_checksum:
            digest = "0" * 64
        (self.fixtures / f"{archive_name}.sha256").write_text(
            f"{digest}  {archive_name}\n", encoding="utf-8"
        )
        # `latest` resolves through the release page redirect.
        (self.fixtures / "latest-tag").write_text(f"v{version}", encoding="utf-8")

    def _write_fake_commands(self) -> None:
        commands = {
            "uname": """#!/bin/sh
case "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 2 ;; esac
""",
            "ldd": "#!/bin/sh\necho 'ldd (GNU libc) 2.39'\n",
            "nft": """#!/bin/sh
echo "nft $*" >>"$MANYFW_TEST_CALLS"
[ "$1" = "--version" ] && { echo 'nftables v1.1.3'; exit 0; }
exit 1
""",
            "curl": """#!/usr/bin/env python3
import os, pathlib, shutil, sys
args=sys.argv[1:]
url=args[-1]
fixtures=pathlib.Path(os.environ['MANYFW_RELEASE_FIXTURES'])
with open(os.environ['MANYFW_TEST_CALLS'], 'a') as log:
    log.write('curl ' + url + '\\n')
if not url.startswith('https://github.com/psousaj/manyfw/releases/'):
    print('unexpected URL: ' + url, file=sys.stderr); sys.exit(22)
if '--write-out' in args:
    tag=fixtures/'latest-tag'
    if not tag.is_file():
        sys.exit(22)
    sys.stdout.write('https://github.com/psousaj/manyfw/releases/tag/' + tag.read_text().strip())
    sys.exit(0)
out=args[args.index('--output')+1]
source=fixtures/url.rsplit('/',1)[-1]
if not source.is_file():
    print('missing offline fixture: '+str(source), file=sys.stderr); sys.exit(22)
shutil.copyfile(source, out)
""",
            # Records every escalation, then runs the command without the
            # ownership flags an unprivileged test cannot honour.
            "sudo": """#!/usr/bin/env python3
import os, sys
args=sys.argv[1:]
with open(os.environ['MANYFW_TEST_CALLS'], 'a') as log:
    log.write('sudo ' + ' '.join(args) + '\\n')
clean=[]
skip=False
for arg in args:
    if skip:
        skip=False; continue
    if arg in ('-o', '-g'):
        skip=True; continue
    clean.append(arg)
# Root's command lookup uses its own PATH (sudo's secure_path), not the user's.
if clean[0] == 'sh' and 'MANYFW_TEST_ROOT_PATH' in os.environ:
    os.execve('/bin/sh', clean, {**os.environ, 'PATH': os.environ['MANYFW_TEST_ROOT_PATH']})
os.execvp(clean[0], clean)
""",
        }
        for name, content in commands.items():
            path = self.fake_bin / name
            path.write_text(content, encoding="utf-8")
            path.chmod(0o755)

    def test_help_documents_install_upgrade_and_uninstall(self) -> None:
        result = self.run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--uninstall", result.stdout)
        self.assertIn("MANYFW_INSTALL_DIR", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)

    def test_uninstall_removes_only_manyfw_and_preserves_other_files(self) -> None:
        binary = self.install_dir / "manyfw"
        binary.write_text("#!/bin/sh\necho 'manyfw 0.3.0'\n", encoding="utf-8")
        binary.chmod(0o755)
        neighbor = self.install_dir / "manyfw.conf"
        neighbor.write_text("keep me\n", encoding="utf-8")

        result = self.run_installer("--uninstall")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(binary.exists())
        self.assertEqual(neighbor.read_text(encoding="utf-8"), "keep me\n")
        self.assertTrue(self.install_dir.is_dir())
        self.assertIn("0.3.0", result.stdout)

    def test_uninstall_is_idempotent(self) -> None:
        result = self.run_installer("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already absent", result.stdout.lower())

    def test_uninstall_refuses_symlinks_and_unrecognized_files(self) -> None:
        target = self.install_dir / "manyfw"
        other = self.root / "not-manyfw"
        other.write_text("do not remove\n", encoding="utf-8")
        target.symlink_to(other)

        result = self.run_installer("--uninstall")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr.lower())
        self.assertTrue(target.is_symlink())
        self.assertEqual(other.read_text(encoding="utf-8"), "do not remove\n")

    def test_install_and_upgrade_report_progress_and_replace_verified_binary(self) -> None:
        self.prepare_release()
        result = self.run_installer("1.2.3")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            subprocess.check_output([str(self.install_dir / "manyfw"), "--version"], text=True).strip(),
            "manyfw 1.2.3",
        )
        self.assertIn("[1/", result.stdout)
        self.assertIn("Installed manyfw 1.2.3", result.stdout)

        self.prepare_release("1.2.4")
        result = self.run_installer("1.2.4")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Updating ManyFW 1.2.3", result.stdout)
        self.assertEqual(
            subprocess.check_output([str(self.install_dir / "manyfw"), "--version"], text=True).strip(),
            "manyfw 1.2.4",
        )

    def test_install_warns_when_nftables_is_unavailable_without_blocking(self) -> None:
        self.prepare_release()
        (self.fake_bin / "nft").write_text("#!/bin/sh\nexit 127\n", encoding="utf-8")

        result = self.run_installer("1.2.3")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("nftables required", result.stdout.lower())
        self.assertTrue((self.install_dir / "manyfw").is_file())

    def test_install_never_reads_firewall_state(self) -> None:
        self.prepare_release()
        result = self.run_installer("1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("nftables required", result.stdout.lower())
        self.assertEqual(self.logged_calls("nft"), ["--version"])

    def test_user_install_is_local_and_never_uses_sudo(self) -> None:
        self.prepare_release()
        result = self.run_default("1.2.3", "--user")

        self.assertEqual(result.returncode, 0, result.stderr)
        installed = self.home / ".local" / "bin" / "manyfw"
        self.assertEqual(
            subprocess.check_output([str(installed), "--version"], text=True).strip(),
            "manyfw 1.2.3",
        )
        self.assertEqual(self.logged_calls("sudo"), [])
        self.assertFalse((self.system_dir / "manyfw").exists())
        self.assertIn("not in PATH", result.stdout)
        self.assertIn("rerun this installer without --user", result.stdout)
        self.assertIn("'sudo manyfw' will not find this copy", result.stdout)

    def test_unwritable_user_directory_fails_without_sudo(self) -> None:
        self.prepare_release()
        locked = self.root / "locked"
        locked.mkdir()
        locked.chmod(0o555)
        try:
            result = self.run_default("1.2.3", "--dir", str(locked))
        finally:
            locked.chmod(0o755)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot write", result.stderr.lower())
        self.assertEqual(self.logged_calls("sudo"), [])
        self.assertFalse((locked / "manyfw").exists())

    def test_default_install_is_system_wide_with_sudo_only_after_verification(self) -> None:
        self.prepare_release()
        result = self.run_default("1.2.3")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            subprocess.check_output(
                [str(self.system_dir / "manyfw"), "--version"], text=True
            ).strip(),
            "manyfw 1.2.3",
        )
        escalations = self.logged_calls("sudo")
        self.assertEqual(len(escalations), 3, escalations)
        self.assertTrue(escalations[0].startswith("install -o root -g root -m 0755 "))
        self.assertTrue(escalations[1].startswith("mv -f -- "))
        self.assertEqual(escalations[2], "sh -c command -v manyfw")
        self.assertFalse((self.home / ".local" / "bin" / "manyfw").exists())

        # Nothing was escalated before the download and its verification.
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        first_sudo = next(i for i, call in enumerate(calls) if call.startswith("sudo "))
        self.assertTrue(
            all(call.startswith("sudo ") for call in calls[first_sudo:]),
            calls,
        )
        self.assertTrue(any(call.startswith("curl ") for call in calls[:first_sudo]), calls)

        # --system states the default explicitly.
        result = self.run_default("--system", "--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.system_dir / "manyfw").exists())
        self.assertTrue(self.logged_calls("sudo")[-1].startswith("rm -- "))

    def test_bad_checksum_never_reaches_sudo_in_the_default_install(self) -> None:
        self.prepare_release(valid_checksum=False)
        result = self.run_default("1.2.3")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.logged_calls("sudo"), [])
        self.assertFalse((self.system_dir / "manyfw").exists())

    def test_default_install_without_root_or_sudo_fails_before_downloading(self) -> None:
        self.prepare_release()
        (self.fake_bin / "sudo").unlink()
        tools = self.root / "tools-without-sudo"
        tools.mkdir()
        for name in ("bash", "curl", "tar", "sha256sum", "install", "uname", "awk",
                     "mktemp", "grep", "id", "ldd", "cat", "rm", "mv", "mkdir", "env",
                     "python3", "sh"):
            found = shutil.which(name, path=f"{self.fake_bin}:{os.environ['PATH']}")
            if found:
                (tools / name).symlink_to(found)
        result = self.run_default("1.2.3", PATH=str(tools))

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("needs root and sudo was not found", result.stderr)
        self.assertIn("--user", result.stderr)
        self.assertEqual(self.logged_calls("curl"), [])

    def test_system_install_reports_which_manyfw_root_resolves(self) -> None:
        self.prepare_release()
        system = str(self.system_dir / "manyfw")
        shadow_dir = self.root / "older-root-bin"
        shadow_dir.mkdir()

        found = self.run_default(
            "1.2.3", MANYFW_TEST_ROOT_PATH=f"{self.system_dir}:/usr/bin:/bin"
        )
        self.assertEqual(found.returncode, 0, found.stderr)
        self.assertIn(f"As root, manyfw resolves to {system}", found.stdout)
        self.assertIn("sudo manyfw", found.stdout)
        self.assertNotIn("shadows", found.stdout)

        # A stale copy earlier in root's PATH would win over the new install.
        shadow = shadow_dir / "manyfw"
        shadow.write_text("#!/bin/sh\necho 'manyfw 0.3.0'\n", encoding="utf-8")
        shadow.chmod(0o755)
        shadowed = self.run_default(
            "1.2.3",
            MANYFW_TEST_ROOT_PATH=f"{shadow_dir}:{self.system_dir}:/usr/bin:/bin",
        )
        self.assertEqual(shadowed.returncode, 0, shadowed.stderr)
        self.assertIn(f"resolves to {shadow}, which shadows {system}", shadowed.stdout)
        self.assertIn(f"sudo {system}", shadowed.stdout)

        missing = self.run_default("1.2.3", MANYFW_TEST_ROOT_PATH="/usr/bin:/bin")
        self.assertEqual(missing.returncode, 0, missing.stderr)
        self.assertIn("root does not find manyfw in its PATH", missing.stdout)
        self.assertIn(f"sudo {system}", missing.stdout)

    def test_install_scopes_cannot_be_combined(self) -> None:
        for flags in (
            ("--system", "--dir", str(self.install_dir)),
            ("--system", "--user"),
            ("--user", "--dir", str(self.install_dir)),
        ):
            result = self.run_default(*flags)
            self.assertNotEqual(result.returncode, 0, flags)
            self.assertIn("cannot be combined", result.stderr)

    def test_latest_resolves_through_the_release_redirect_without_the_api(self) -> None:
        self.prepare_release("2.0.1")
        result = self.run_installer()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Installed manyfw 2.0.1", result.stdout)
        urls = self.logged_calls("curl")
        self.assertEqual(urls[0], "https://github.com/psousaj/manyfw/releases/latest")
        self.assertTrue(all("api.github.com" not in url for url in urls), urls)

    def test_script_needs_no_jq_and_only_runs_from_main(self) -> None:
        source = INSTALLER.read_text(encoding="utf-8")
        self.assertFalse("jq" in source, "installer must not depend on jq")
        self.assertFalse("api.github.com" in source, "installer must not use the API")
        # A truncated `curl | bash` download must execute nothing: every
        # top-level statement is an assignment, a function, or the final call.
        lines = source.splitlines()
        self.assertEqual(lines[-1], 'main "$@"')
        inside_function = False
        for line in lines:
            if inside_function:
                inside_function = line != "}"
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(r"^[a-z_]+\(\) \{", line):
                inside_function = not line.rstrip().endswith("}")
                continue
            allowed = (
                line == "set -euo pipefail"
                or line == 'main "$@"'
                or re.match(r"^[A-Z_]+=", line) is not None
            )
            self.assertTrue(allowed, f"top-level statement outside main: {line!r}")

    def test_bad_checksum_keeps_existing_install_untouched(self) -> None:
        self.prepare_release("1.2.3", valid_checksum=False)
        target = self.install_dir / "manyfw"
        target.write_text("#!/bin/sh\necho 'manyfw 0.3.0'\n", encoding="utf-8")
        target.chmod(0o755)

        result = self.run_installer("1.2.3")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sha-256 verification", result.stderr.lower())
        self.assertEqual(
            subprocess.check_output([str(target), "--version"], text=True).strip(), "manyfw 0.3.0"
        )

    def test_non_manyfw_file_is_never_overwritten(self) -> None:
        self.prepare_release()
        target = self.install_dir / "manyfw"
        target.write_text("important unrelated file\n", encoding="utf-8")

        result = self.run_installer("latest")

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "important unrelated file\n")

    def test_terminal_output_uses_color_but_no_color_disables_it(self) -> None:
        result = self.run_installer("--uninstall", NO_COLOR="")
        self.assertNotIn("\x1b[", result.stdout)

        master, slave = pty.openpty()
        process = subprocess.Popen(
            ["bash", str(INSTALLER), "--uninstall"],
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=slave,
        )
        os.close(slave)
        output = bytearray()
        try:
            while True:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output.extend(chunk)
        finally:
            os.close(master)
        self.assertEqual(process.wait(), 0)
        self.assertNotEqual(output, b"")


if __name__ == "__main__":
    unittest.main()
