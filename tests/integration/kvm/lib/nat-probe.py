#!/usr/bin/env python3
"""Connection probe of the schema v2 NAT scenarios (#65 stage 4).

`program` prints the guest program: run in a namespace of the guest as
`python3 -c PROGRAM ADDRESS PORT TIMEOUT [SOURCE]`, it opens one TCP
connection (from SOURCE when given) and prints one JSON line keeping the
connect stage apart from the response.

`classify EXPECTATION RESULT_FILE RC ADDRESS PORT` judges that line, with
the exit status of the SSH command that ran it, and exits 0 only when the
evidence proves EXPECTATION:

- `answered:<data>`: the connection was established and the listener's
  answer was exactly `<data>` (the scenario's listeners name the address
  they were reached on, or the peer they saw).
- `closed`: nothing answered: the connect stage was refused (no listener
  where the untranslated connection arrives) or timed out (no route back).
- `refused`: the connect stage was refused, which proves the SYN reached the
  host's stack and nothing listens (a packet filter that drops times out).
- `dropped`: the connect stage timed out, which proves nothing answered at
  all (a filter dropped the SYN), and is distinct from a refusal.

An ADDRESS containing a colon is an IPv6 address (the probe then uses an
AF_INET6 socket); otherwise the probe is IPv4 as before.

A failed SSH or helper command, an empty, malformed, or repeated output, or
an output for another address or port proves nothing and fails.
"""
import json
import sys

GUEST_PROGRAM = r'''import errno, json, socket, sys
address, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
source = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else None
result = {"address": address, "port": port, "connect": None, "response": None}
sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(timeout)
try:
    try:
        if source:
            sock.bind((source, 0))
        sock.connect((address, port))
    except socket.timeout:
        result["connect"] = "timeout"
    except OSError as error:
        if error.errno == errno.ETIMEDOUT:
            result["connect"] = "timeout"
        elif error.errno == errno.ECONNREFUSED:
            result["connect"] = "refused"
        else:
            result["connect"] = "error"
            result["error"] = type(error).__name__
            result["errno"] = error.errno
    else:
        result["connect"] = "established"
        try:
            result["response"] = sock.recv(128).decode(errors="replace").strip()
        except OSError as error:
            result["response"] = None
            result["error"] = type(error).__name__
finally:
    sock.close()
print(json.dumps(result, sort_keys=True))
'''


def classify(expectation, output, returncode, address, port):
    """(proved, reason) for EXPECTATION from the probe's output."""
    if returncode != 0:
        return False, f"the probe command failed with status {returncode}"
    lines = [line for line in output.splitlines() if line.strip()]
    if len(lines) != 1:
        return False, f"expected one result line, got {len(lines)}"
    try:
        result = json.loads(lines[0])
    except json.JSONDecodeError as error:
        return False, f"the result is not JSON: {error}"
    if not isinstance(result, dict):
        return False, "the result is not an object"
    if result.get("address") != address or result.get("port") != port:
        return False, f"the result is for {result.get('address')}:{result.get('port')}"
    connect = result.get("connect")
    if expectation == "closed":
        if connect in ("refused", "timeout"):
            return True, f"nothing answered ({connect})"
        return False, f"expected no answer, got connect={connect!r}"
    if expectation == "refused":
        if connect == "refused":
            return True, "the connection was refused"
        return False, f"expected a refusal, got connect={connect!r}"
    if expectation == "dropped":
        if connect == "timeout":
            return True, "the connection timed out (dropped)"
        return False, f"expected a timeout, got connect={connect!r}"
    if expectation.startswith("answered:"):
        expected = expectation[len("answered:"):]
        if connect != "established":
            return False, f"expected an answer, got connect={connect!r}"
        if result.get("response") != expected:
            return False, f"expected {expected!r}, got {result.get('response')!r}"
        return True, f"answered {expected!r}"
    return False, f"unknown expectation {expectation!r}"


def main(argv):
    if argv[1:] == ["program"]:
        sys.stdout.write(GUEST_PROGRAM)
        return 0
    if len(argv) == 7 and argv[1] == "classify":
        expectation, path, returncode, address, port = argv[2:]
        try:
            with open(path, encoding="utf-8") as handle:
                output = handle.read()
            code, number = int(returncode), int(port)
        except (OSError, ValueError) as error:
            print(f"unusable evidence: {error}", file=sys.stderr)
            return 1
        proved, reason = classify(expectation, output, code, address, number)
        print(reason, file=sys.stderr)
        return 0 if proved else 1
    print("usage: nat-probe.py program | classify EXPECTATION FILE RC ADDRESS PORT",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
