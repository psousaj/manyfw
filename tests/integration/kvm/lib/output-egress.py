#!/usr/bin/env python3
"""Egress probe of the schema v2 OUTPUT scenarios (#65 stage 3).

`program` prints the guest program: run in the guest as
`python3 -c PROGRAM ADDRESS PORT TIMEOUT`, it opens one TCP connection from
the guest itself (locally generated traffic, OUTPUT) and prints one JSON
line that keeps the connect stage apart from the response stage.

`classify EXPECTATION RESULT_FILE RC ADDRESS PORT` judges that line, with
the exit status of the SSH command that ran it, and exits 0 only when the
evidence proves EXPECTATION:

- `denied`: the connect stage timed out (no SYN-ACK arrived: the SYN was
  dropped). A connection that was established, whatever happened to its
  response, a refusal by the peer, and any other connect error are not a
  proof of the OUTPUT drop.
- `reachable`: the connection was established and the listener's response
  arrived.

A failed SSH or helper command, an empty, malformed, or repeated output, or
an output for another address or port proves nothing and fails.
"""
import json
import sys

GUEST_PROGRAM = r'''import errno, json, socket, sys
address, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
result = {"address": address, "port": port, "connect": None, "response": None}
family = socket.AF_INET6 if ":" in address else socket.AF_INET
sock = socket.socket(family, socket.SOCK_STREAM)
sock.settimeout(timeout)
try:
    try:
        sock.connect((address, port))
    except socket.timeout:
        result["connect"] = "timeout"
    except OSError as error:
        if error.errno == errno.ETIMEDOUT:
            result["connect"] = "timeout"
        else:
            result["connect"] = "error"
            result["error"] = type(error).__name__
            result["errno"] = error.errno
    else:
        result["connect"] = "established"
        try:
            data = sock.recv(16)
            result["response"] = "expected" if data == b"output\n" else "unexpected"
        except socket.timeout:
            result["response"] = "timeout"
        except OSError as error:
            result["response"] = "error"
            result["error"] = type(error).__name__
finally:
    sock.close()
print(json.dumps(result, sort_keys=True))
'''

EXPECTATIONS = ('denied', 'reachable')


def classify(expectation, output, returncode, address, port):
    """Returns `(proved, reason)` for one probe's stdout and exit status."""
    if expectation not in EXPECTATIONS:
        return False, f'unknown expectation {expectation!r}'
    if returncode != 0:
        return False, f'the probe command failed with exit status {returncode}'
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        return False, 'the probe printed nothing'
    if len(lines) != 1:
        return False, f'the probe printed {len(lines)} lines, expected one'
    try:
        result = json.loads(lines[0])
    except json.JSONDecodeError as error:
        return False, f'the probe output is not JSON: {error}'
    if not isinstance(result, dict):
        return False, 'the probe output is not a JSON object'
    if result.get('address') != address or result.get('port') != port:
        return False, (f'the probe reports {result.get("address")!r}:{result.get("port")!r}, '
                       f'not {address}:{port}')
    connect, response = result.get('connect'), result.get('response')
    if expectation == 'denied':
        if connect == 'timeout':
            return True, 'the connect stage timed out (no SYN-ACK)'
        if connect == 'established':
            return False, f'the connection was established (response: {response})'
        return False, (f'connect stage outcome {connect!r} ({result.get("error")}) '
                       'is not an OUTPUT drop')
    if connect == 'established' and response == 'expected':
        return True, 'the connection was established and the listener answered'
    return False, f'connect {connect!r}, response {response!r} ({result.get("error")})'


def main(argv):
    if argv[1:] == ['program']:
        sys.stdout.write(GUEST_PROGRAM)
        return 0
    if len(argv) == 7 and argv[1] == 'classify':
        _, _, expectation, path, returncode, address, port = argv
        try:
            with open(path, encoding='utf-8') as handle:
                output = handle.read()
            returncode, port = int(returncode), int(port)
        except (OSError, ValueError) as error:
            print(f'cannot read the probe evidence: {error}', file=sys.stderr)
            return 1
        proved, reason = classify(expectation, output, returncode, address, port)
        print(reason, file=sys.stderr)
        return 0 if proved else 1
    print('usage: output-egress.py program | classify denied|reachable RESULT RC ADDRESS PORT',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
