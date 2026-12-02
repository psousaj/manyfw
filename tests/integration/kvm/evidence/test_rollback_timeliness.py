"""Offline tests for the guest-clock rollback timeliness checker."""
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

LIBRARY = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'rollback-timeliness.py'
spec = importlib.util.spec_from_file_location('rollback_timeliness', LIBRARY)
timeliness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timeliness)


def watch(rolled_back_at, deadline=1000, first='confirmation', boot='boot-a', end_boot=None,
          terminal='rolled_back'):
    return {
        'transaction_id': 'mfw-test',
        'boot_id_start': boot,
        'boot_id_end': end_boot or boot,
        'watch_started_uptime': deadline - 40.0,
        'poll_seconds': 0.05,
        'plan_deadline_seconds': 45,
        'confirmed_deadline': {'wall_clock_deadline_seconds': 1_700_000_000,
                               'monotonic_deadline_seconds': deadline, 'boot_id': 'boot-a'},
        'transitions': [{'state': first, 'uptime': deadline - 39.5},
                        {'state': 'rollback', 'uptime': rolled_back_at - 0.2},
                        {'state': terminal, 'uptime': rolled_back_at}],
    }


class RollbackTimelinessTests(unittest.TestCase):
    def test_margin_is_fixed_and_unscaled(self):
        self.assertEqual(timeliness.ROLLBACK_MARGIN_SECONDS, 10.0)
        source = LIBRARY.read_text(encoding='utf-8')
        self.assertNotIn('MANYFW_KVM_TIME_SCALE', source.replace(
            'MANYFW_KVM_TIME_SCALE scales observer patience only', ''))

    def test_timely_rollback_passes(self):
        summary = timeliness.check(watch(1001.25))
        self.assertEqual(summary['result'], 'Passed')
        self.assertEqual(summary['lateness_seconds'], 1.25)
        self.assertFalse(summary['margin_scaled'])

    def test_boundary_at_deadline_plus_margin_passes(self):
        self.assertEqual(timeliness.check(watch(1010.0))['result'], 'Passed')

    def test_late_rollback_fails(self):
        with self.assertRaisesRegex(ValueError, 'after the deadline'):
            timeliness.check(watch(1010.01))

    def test_early_rollback_fails(self):
        with self.assertRaisesRegex(ValueError, 'before the persisted deadline'):
            timeliness.check(watch(999.9))

    def test_unobserved_pending_state_fails(self):
        with self.assertRaisesRegex(ValueError, 'pending confirmation state'):
            timeliness.check(watch(1001.0, first='rollback'))

    def test_non_rolled_back_terminal_fails(self):
        with self.assertRaisesRegex(ValueError, 'did not reach rolled_back'):
            timeliness.check(watch(1001.0, terminal='rollback_failure'))

    def test_boot_change_fails(self):
        with self.assertRaisesRegex(ValueError, 'boot'):
            timeliness.check(watch(1001.0, end_boot='boot-b'))
        with self.assertRaisesRegex(ValueError, 'boot'):
            timeliness.check(watch(1001.0, boot='boot-c'))

    def test_missing_or_invalid_deadline_fails(self):
        document = watch(1001.0)
        document['confirmed_deadline'] = None
        with self.assertRaisesRegex(ValueError, 'no persisted confirmation deadline'):
            timeliness.check(document)
        document = watch(1001.0)
        document['confirmed_deadline']['monotonic_deadline_seconds'] = 1000.0
        with self.assertRaisesRegex(ValueError, 'invalid persisted monotonic deadline'):
            timeliness.check(document)

    def test_cli_check_reports_failure_with_nonzero_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'watch.json'
            path.write_text(json.dumps(watch(1030.0)))
            result = subprocess.run([sys.executable, '-I', str(LIBRARY), 'check', str(path)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)['result'], 'Failed')
            path.write_text(json.dumps(watch(1002.0)))
            result = subprocess.run([sys.executable, '-I', str(LIBRARY), 'check', str(path)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == '__main__':
    unittest.main()
