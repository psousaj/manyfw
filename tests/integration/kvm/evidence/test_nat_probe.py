"""Offline tests for the NAT scenarios' connection probe and its
classification (#65 stage 4)."""
import importlib.util
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

LIBRARY = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'nat-probe.py'
spec = importlib.util.spec_from_file_location('nat_probe', LIBRARY)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

ADDRESS, PORT = '198.18.51.1', 18095


def line(connect, response=None, address=ADDRESS, port=PORT, **extra):
    return json.dumps({'address': address, 'port': port, 'connect': connect,
                       'response': response, **extra}) + '\n'


class ClassificationTests(unittest.TestCase):
    def proved(self, expectation, output, returncode=0):
        return probe.classify(expectation, output, returncode, ADDRESS, PORT)[0]

    def test_an_answer_is_proved_only_with_its_exact_data(self):
        expected = 'answered:backend 198.18.52.2'
        self.assertTrue(self.proved(expected, line('established', 'backend 198.18.52.2')))
        for output in [
            line('established', 'backend 198.18.52.3'),
            line('established', None),
            line('refused'),
            line('timeout'),
        ]:
            with self.subTest(output=output):
                self.assertFalse(self.proved(expected, output))

    def test_closed_is_a_refusal_or_a_timeout_only(self):
        self.assertTrue(self.proved('closed', line('refused')))
        self.assertTrue(self.proved('closed', line('timeout')))
        for output in [
            line('established', 'anything'),
            line('established', None),
            line('error', error='OSError', errno=101),
        ]:
            with self.subTest(output=output):
                self.assertFalse(self.proved('closed', output))

    def test_refused_and_dropped_are_told_apart(self):
        # A filter that drops times out; an open host with no listener
        # refuses. `closed` accepts either, so it cannot prove a drop.
        self.assertTrue(self.proved('refused', line('refused')))
        self.assertTrue(self.proved('dropped', line('timeout')))
        for expectation, wrong in (('refused', 'timeout'), ('dropped', 'refused')):
            with self.subTest(expectation):
                self.assertFalse(self.proved(expectation, line(wrong)))
        for expectation in ('refused', 'dropped'):
            for output in (line('established', 'x'), line('error', error='OSError', errno=101)):
                with self.subTest((expectation, output)):
                    self.assertFalse(self.proved(expectation, output))
            self.assertFalse(self.proved(expectation, line('refused'), returncode=1))

    def test_unusable_evidence_proves_nothing(self):
        for output, returncode in [
            (line('refused'), 255),
            ('', 0),
            (line('refused') * 2, 0),
            ('not json\n', 0),
            (line('refused', address='198.18.51.9'), 0),
            (line('refused', port=1), 0),
        ]:
            with self.subTest(output=output, returncode=returncode):
                self.assertFalse(self.proved('closed', output, returncode))
        self.assertFalse(self.proved('unknown', line('refused')))


class GuestProgramTests(unittest.TestCase):
    """The guest program, run locally against real sockets."""

    def run_program(self, port, *extra, address='127.0.0.1'):
        result = subprocess.run(
            [sys.executable, '-I', '-c', probe.GUEST_PROGRAM, address, str(port), '2', *extra],
            capture_output=True, text=True, check=False, timeout=20)
        return result.returncode, result.stdout

    def test_an_answering_listener_and_a_closed_port(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen()
        port = server.getsockname()[1]

        def answer():
            connection, _ = server.accept()
            connection.sendall(b'backend 127.0.0.1\n')
            connection.close()

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        code, output = self.run_program(port, '127.0.0.1')
        thread.join(5)
        server.close()
        self.assertEqual(code, 0)
        self.assertTrue(probe.classify('answered:backend 127.0.0.1', output, 0,
                                       '127.0.0.1', port)[0], output)
        code, output = self.run_program(port)
        self.assertTrue(probe.classify('closed', output, code, '127.0.0.1', port)[0], output)

    def test_an_ipv6_address_is_probed_over_ipv6(self):
        try:
            server = socket.socket(socket.AF_INET6)
            server.bind(('::1', 0))
        except OSError:
            self.skipTest('no IPv6 loopback')
        server.listen()
        port = server.getsockname()[1]

        def answer():
            connection, _ = server.accept()
            connection.sendall(b'backend ::1\n')
            connection.close()

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        code, output = self.run_program(port, '::1', address='::1')
        thread.join(5)
        server.close()
        self.assertEqual(code, 0, output)
        self.assertTrue(probe.classify('answered:backend ::1', output, 0, '::1', port)[0], output)
        # Nothing listens now: the kernel refuses, which is not a drop.
        code, output = self.run_program(port, '::1', address='::1')
        self.assertTrue(probe.classify('refused', output, code, '::1', port)[0], output)
        self.assertFalse(probe.classify('dropped', output, code, '::1', port)[0], output)

    def test_the_command_line_classifies_a_result_file(self):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
            handle.write(line('refused'))
        command = [sys.executable, '-I', str(LIBRARY), 'classify', 'closed', handle.name,
                   '0', ADDRESS, str(PORT)]
        self.assertEqual(subprocess.run(command, capture_output=True, check=False).returncode, 0)
        command[4] = 'answered:x'
        self.assertEqual(subprocess.run(command, capture_output=True, check=False).returncode, 1)
        pathlib.Path(handle.name).unlink()


if __name__ == '__main__':
    unittest.main()
