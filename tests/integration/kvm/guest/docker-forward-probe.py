#!/usr/bin/env python3
"""Probe one published Docker port from the disposable guest's client namespace.

Read-only with respect to firewall state: it only opens TCP connections from
the test-owned ``issue51-client`` namespace inside the disposable KVM guest.

usage: docker-forward-probe.py reachable ADDRESS SOURCE READINESS_SECONDS [PORT]
       docker-forward-probe.py dropped ADDRESS SOURCE [PORT]

PORT is the published host port (default 18080).

``reachable`` retries a new connection plus one request/reply exchange until
the (caller-scaled) readiness deadline. ``dropped`` requires every one of a
fixed number of new connection attempts to time out silently; that fixed
"nothing happens" window is intentionally not scaled.
"""

import json
import os
import socket
import sys
import time

NAMESPACE = "issue51-client"
PORT = 18080
DROP_ATTEMPTS = 2
DROP_CONNECT_TIMEOUT = 3.0


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def exchange(address, source, timeout, port=PORT):
    with socket.socket(family(address), socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.bind((source, 0))
        connection.connect((address, port))
        connection.sendall(b"probe\n")
        response = bytearray()
        while not response.endswith(b"\n"):
            chunk = connection.recv(64)
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > 64:
                break
        if bytes(response) != b"reply\n":
            raise RuntimeError(f"unexpected published-port reply: {bytes(response)!r}")


def reachable(address, source, readiness, port=PORT):
    deadline = time.monotonic() + readiness
    attempts, last_error = 0, None
    while time.monotonic() < deadline:
        attempts += 1
        try:
            exchange(address, source, 3, port)
            return {"result": "reachable", "attempts": attempts}
        except OSError as error:
            last_error = f"{type(error).__name__}: {error}"
        except RuntimeError as error:
            last_error = str(error)
        time.sleep(0.25)
    return {"result": "unreachable", "attempts": attempts, "last_error": last_error}


def dropped(address, source, port=PORT):
    outcomes = []
    for _ in range(DROP_ATTEMPTS):
        try:
            exchange(address, source, DROP_CONNECT_TIMEOUT, port)
            outcomes.append("connected")
        except socket.timeout:
            outcomes.append("timed-out")
        except OSError as error:
            # A refusal or reset is not a silent drop.
            outcomes.append(f"{type(error).__name__}: {error}")
        except RuntimeError as error:
            outcomes.append(str(error))
    result = "dropped" if all(item == "timed-out" for item in outcomes) else "not-dropped"
    return {"result": result, "attempts": outcomes}


def main():
    arguments = sys.argv[1:]
    if not arguments or arguments[0] not in ("reachable", "dropped"):
        raise SystemExit(__doc__)
    mode = arguments[0]
    if (mode == "reachable" and len(arguments) not in (4, 5)) or (
        mode == "dropped" and len(arguments) not in (3, 4)
    ):
        raise SystemExit(__doc__)
    if os.environ.get("ISSUE51_PROBE_IN_NAMESPACE") != "1":
        os.execvp("ip", ["ip", "netns", "exec", NAMESPACE, "env",
                         "ISSUE51_PROBE_IN_NAMESPACE=1", sys.executable, "-I",
                         os.path.abspath(__file__), *arguments])
    address, source = arguments[1], arguments[2]
    if mode == "reachable":
        port = int(arguments[4]) if len(arguments) == 5 else PORT
        report = reachable(address, source, float(arguments[3]), port)
        expected = "reachable"
    else:
        port = int(arguments[3]) if len(arguments) == 4 else PORT
        report = dropped(address, source, port)
        expected = "dropped"
    report.update(mode=mode, address=address, port=port, source=source)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["result"] == expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
