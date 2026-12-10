"""Runs the real `vm_apt` of lib/vm-lib.sh against a stubbed guest.

The guest's apt fails now and then while the Ubuntu mirrors sync ("File has
unexpected size ... Mirror sync in progress?"): a retried command must
succeed, and one that keeps failing must still fail the run, never be ignored.
"""
import pathlib
import re
import subprocess
import tempfile
import unittest

LIBRARY = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'vm-lib.sh'


def vm_apt_source():
    text = LIBRARY.read_text(encoding='utf-8')
    match = re.search(r'^vm_apt\(\) \{\n.*?\n\}\n', text[text.index('vm_apt() {'):], re.S | re.M)
    assert match
    return match.group(0)


def run(failures, attempts='3', *apt_args):
    """Runs `vm_apt` with a guest that fails its first `failures` calls."""
    with tempfile.TemporaryDirectory() as directory:
        counter = pathlib.Path(directory) / 'calls'
        counter.write_text('')
        script = f'''
set -euo pipefail
sleeps=()
sleep() {{ echo "slept $1" >&2; }}
vm_ssh() {{
    echo "$*" >>"{counter}"
    (( $(wc -l <"{counter}") > {failures} ))
}}
{vm_apt_source()}
export MANYFW_APT_ATTEMPTS={attempts}
status=0
vm_apt {' '.join(apt_args) or 'update'} || status=$?
echo "status $status"
'''
        done = subprocess.run(['bash', '-c', script], capture_output=True, text=True, check=False)
        return done, counter.read_text().splitlines()


class VmAptTests(unittest.TestCase):
    def test_a_command_that_works_is_run_once(self):
        done, calls = run(0)
        self.assertIn('status 0', done.stdout)
        self.assertEqual(len(calls), 1)
        # Under sudo with a fixed frontend, and apt's own retries.
        self.assertIn('sudo env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 update', calls[0])

    def test_a_mirror_sync_failure_is_retried_with_backoff(self):
        done, calls = run(2, '3', 'install', '-y', 'nftables')
        self.assertIn('status 0', done.stdout)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(call.endswith('install -y nftables') for call in calls))
        self.assertIn('slept 5', done.stderr)
        self.assertIn('slept 20', done.stderr)
        self.assertEqual(done.stderr.count('retrying'), 2)

    def test_a_final_failure_is_never_ignored(self):
        done, calls = run(99)
        self.assertEqual(len(calls), 3)
        self.assertNotIn('status 0', done.stdout)
        self.assertRegex(done.stdout, r'status [1-9]')
        self.assertIn('failed in the guest after 3 attempts', done.stderr)

    def test_the_attempts_are_bounded_and_configurable(self):
        done, calls = run(99, '1')
        self.assertEqual(len(calls), 1)
        self.assertRegex(done.stdout, r'status [1-9]')

    def test_no_guest_apt_call_bypasses_the_retry(self):
        root = LIBRARY.parents[1]
        offenders = []
        for path in list(root.rglob('*.sh')):
            if path == LIBRARY:
                continue
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith('#'):
                    continue
                if 'apt-get' in stripped and 'vm_apt' not in stripped:
                    offenders.append(f'{path.relative_to(root)}:{number}: {stripped}')
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
