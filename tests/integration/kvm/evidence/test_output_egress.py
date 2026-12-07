"""Offline tests for the OUTPUT egress probe and its classification (#65
stage-3 audit, item 8)."""
import importlib.util
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

LIBRARY = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'output-egress.py'
spec = importlib.util.spec_from_file_location('output_egress', LIBRARY)
egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(egress)

ADDRESS, PORT = '198.18.51.2', 18090


def line(connect, response=None, address=ADDRESS, port=PORT, **extra):
    return json.dumps({'address': address, 'port': port, 'connect': connect,
                       'response': response, **extra}) + '\n'


class ClassificationTests(unittest.TestCase):
    def proved(self, expectation, output, returncode=0, address=ADDRESS, port=PORT):
        return egress.classify(expectation, output, returncode, address, port)[0]

    def test_only_a_connect_timeout_proves_a_deny(self):
        self.assertTrue(self.proved('denied', line('timeout')))
        for output in [
            line('established', 'expected'),
            # Connected, then the read timed out: the SYN was not dropped.
            line('established', 'timeout'),
            line('established', 'unexpected'),
            line('established', 'error', error='ConnectionResetError'),
            line('error', error='ConnectionRefusedError', errno=111),
            line('error', error='PermissionError', errno=1),
            line('error', error='OSError', errno=101),
        ]:
            self.assertFalse(self.proved('denied', output), output)

    def test_reachable_needs_the_listeners_response(self):
        self.assertTrue(self.proved('reachable', line('established', 'expected')))
        for output in [line('established', 'timeout'), line('established', 'unexpected'),
                       line('timeout'), line('error', error='ConnectionRefusedError')]:
            self.assertFalse(self.proved('reachable', output), output)

    def test_failures_and_unusable_output_prove_nothing(self):
        for expectation in egress.EXPECTATIONS:
            # An SSH or helper failure, even with a plausible line.
            self.assertFalse(self.proved(expectation, line('timeout'), returncode=255))
            self.assertFalse(self.proved(expectation, line('established', 'expected'),
                                         returncode=1))
            for output in ['', '\n', 'not json\n', '[1]\n',
                           line('timeout') + line('timeout')]:
                self.assertFalse(self.proved(expectation, output), repr(output))
            # Evidence of another destination.
            self.assertFalse(self.proved(expectation, line('timeout', address='198.18.51.3')))
            self.assertFalse(self.proved(expectation, line('timeout', port=18091)))
        self.assertFalse(egress.classify('open', line('timeout'), 0, ADDRESS, PORT)[0])

    def test_the_command_line_exit_status_follows_the_classification(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'probe.json'
            path.write_text(line('established', 'timeout'), encoding='utf-8')

            def run(*arguments):
                return subprocess.run([sys.executable, '-I', str(LIBRARY), *arguments],
                                      capture_output=True, text=True, check=False)

            denied = run('classify', 'denied', str(path), '0', ADDRESS, str(PORT))
            self.assertEqual(denied.returncode, 1, denied.stderr)
            self.assertIn('established', denied.stderr)
            path.write_text(line('timeout'), encoding='utf-8')
            self.assertEqual(run('classify', 'denied', str(path), '0', ADDRESS,
                                 str(PORT)).returncode, 0)
            self.assertEqual(run('classify', 'denied', str(path), '255', ADDRESS,
                                 str(PORT)).returncode, 1)
            missing = run('classify', 'denied', str(path) + '.missing', '0', ADDRESS, str(PORT))
            self.assertEqual(missing.returncode, 1)
            program = run('program')
            self.assertEqual(program.returncode, 0)
            self.assertEqual(program.stdout, egress.GUEST_PROGRAM)


class GuestProgramTests(unittest.TestCase):
    """The guest program against local listeners: its line keeps the connect
    stage apart from the response stage."""

    def listener(self, respond):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen()
        self.addCleanup(server.close)
        accepted = []

        def serve():
            try:
                client, _ = server.accept()
            except OSError:
                return
            accepted.append(client)
            if respond:
                client.sendall(b'output\n')
                client.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(lambda: [client.close() for client in accepted])
        return server.getsockname()[1]

    def probe(self, port, timeout='0.5'):
        completed = subprocess.run(
            [sys.executable, '-I', '-c', egress.GUEST_PROGRAM, '127.0.0.1', str(port), timeout],
            capture_output=True, text=True, check=False, timeout=30)
        return completed.stdout, completed.returncode

    def test_an_answering_listener_is_reachable_and_not_denied(self):
        output, returncode = self.probe(self.listener(respond=True))
        result = json.loads(output)
        self.assertEqual((result['connect'], result['response']), ('established', 'expected'))
        self.assertTrue(egress.classify('reachable', output, returncode, '127.0.0.1',
                                        result['port'])[0])
        self.assertFalse(egress.classify('denied', output, returncode, '127.0.0.1',
                                         result['port'])[0])

    def test_a_silent_listener_is_a_read_timeout_never_a_deny(self):
        output, returncode = self.probe(self.listener(respond=False))
        result = json.loads(output)
        self.assertEqual((result['connect'], result['response']), ('established', 'timeout'))
        self.assertFalse(egress.classify('denied', output, returncode, '127.0.0.1',
                                         result['port'])[0])

    def test_a_refused_connection_is_never_a_deny(self):
        closed = socket.socket()
        closed.bind(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()
        output, returncode = self.probe(port)
        result = json.loads(output)
        self.assertEqual(result['connect'], 'error')
        self.assertEqual(result['error'], 'ConnectionRefusedError')
        self.assertFalse(egress.classify('denied', output, returncode, '127.0.0.1', port)[0])


if __name__ == '__main__':
    unittest.main()
