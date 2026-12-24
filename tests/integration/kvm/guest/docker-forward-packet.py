#!/usr/bin/env python3
"""Exercise a real published Docker FORWARD drop in a disposable KVM guest.

`manyfw confirm` refuses the connection that ran Apply, so the run is two SSH
connections: this scenario (Apply, packet checks) and, while its packet client
stays alive, `--confirm` from a new one.
"""

import glob
import json
import os
import pathlib
import select
import subprocess
import sys
import time

# Root-only: it holds the confirmation token until `--confirm` used it.
HANDOFF = pathlib.Path("/run/manyfw-issue24/packet-confirm.json")


CLIENT = r"""
import socket, sys, time
address, source = sys.argv[1:]
deadline = time.monotonic() + 30
while True:
    if time.monotonic() >= deadline:
        raise TimeoutError("published-port connection readiness deadline expired")
    try:
        connection = socket.create_connection(
            (address, 18080), timeout=2, source_address=(source, 0)
        )
        break
    except OSError:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise
        time.sleep(min(0.25, remaining))
if time.monotonic() >= deadline:
    connection.close()
    raise TimeoutError("published-port connection established after readiness deadline")
stream = connection.makefile("rwb", buffering=0)
stream.write(b"before\n")
if stream.readline() != b"reply\n":
    raise SystemExit("initial published-port response failed")
print("ESTABLISHED", flush=True)
for command in sys.stdin:
    if command.strip() == "after":
        stream.write(b"after\n")
        if stream.readline() != b"reply\n":
            raise SystemExit("existing flow did not receive its reply")
        print("REPLY", flush=True)
    elif command.strip() == "close":
        break
connection.close()
"""

NEW_FLOW = r"""
import socket
import sys
connection = socket.create_connection(
    (sys.argv[1], 18080), timeout=2, source_address=(sys.argv[2], 0)
)
connection.close()
raise SystemExit("a new published-port flow was not dropped")
"""

OUTSIDE_SOURCE_FLOW = r"""
import socket
import sys
import time
import select
address, source = sys.argv[1:]
deadline = time.monotonic() + 30
while True:
    if time.monotonic() >= deadline:
        raise TimeoutError("outside-source connection retry deadline expired")
    try:
        connection = socket.create_connection(
            (address, 18080), timeout=3, source_address=(source, 0)
        )
        break
    except OSError:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise
        time.sleep(min(0.25, remaining))
if time.monotonic() >= deadline:
    connection.close()
    raise TimeoutError("outside-source connection established after retry deadline")
with connection:
    connection.sendall(b"outside-source\n")
    connection.shutdown(socket.SHUT_WR)
    reply_deadline = time.monotonic() + 5
    response = bytearray()
    while True:
        remaining = reply_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("outside-source reply deadline expired")
        connection.settimeout(remaining)
        chunk = connection.recv(1024)
        if not chunk:
            break
        response.extend(chunk)
        if len(response) > 1024:
            raise RuntimeError("outside-source response exceeded the line limit")
    if bytes(response) != b"reply\n":
        raise SystemExit(f"unexpected outside-source response: {response!r}")
"""


def checked(command, **kwargs):
    result = subprocess.run(command, text=True, **kwargs)
    if result.returncode:
        raise RuntimeError(
            f"command failed ({result.returncode}): {command!r}\n"
            f"stdout: {result.stdout or ''}\nstderr: {result.stderr or ''}"
        )
    return result


def read_line(process, timeout):
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    if not ready:
        if process.poll() is not None:
            raise RuntimeError(
                f"packet client exited with status {process.returncode}: "
                f"{process.stderr.read().strip()}"
            )
        raise TimeoutError("timed out waiting for the persistent published-port client")
    line = process.stdout.readline()
    if not line and process.poll() is not None:
        raise RuntimeError(
            f"packet client exited with status {process.returncode}: "
            f"{process.stderr.read().strip()}"
        )
    return line.strip()


def transaction_state(transaction_id):
    for path in glob.glob("/var/lib/manyfw/transactions/*.json"):
        try:
            with open(path, encoding="utf-8") as record_file:
                record = json.load(record_file)
        except (OSError, ValueError):
            continue
        if not isinstance(record, dict):
            continue
        if record.get("plan", {}).get("transaction_id") == transaction_id:
            return str(record.get("state", ""))
    return "missing"


def hand_over_confirmation(transaction_id, token):
    """Assert this session cannot confirm, then wait for one that can."""
    refused = subprocess.run(
        ["manyfw", "confirm", transaction_id],
        input=token + "\n",
        text=True,
        capture_output=True,
        timeout=20,
    )
    if refused.returncode == 0 or "already open" not in refused.stderr:
        raise RuntimeError(
            "the session that ran Apply was not refused: "
            f"status={refused.returncode}, stderr={refused.stderr.strip()}"
        )
    state = transaction_state(transaction_id)
    if state != "confirmation":
        raise RuntimeError(f"a refused confirmation left the transaction {state!r}")
    # `/run` is emptied by the reboots some scenarios go through.
    HANDOFF.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = HANDOFF.with_suffix(".tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handoff_file:
        json.dump({"transaction_id": transaction_id, "token": token}, handoff_file)
    os.replace(temporary, HANDOFF)
    # Within Apply's 60-second confirmation window.
    deadline = time.monotonic() + 55
    try:
        while HANDOFF.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("no second connection confirmed the transaction")
            time.sleep(0.25)
    finally:
        HANDOFF.unlink(missing_ok=True)
    state = transaction_state(transaction_id)
    if state != "confirmed":
        raise RuntimeError(f"the second connection left the transaction {state!r}")


def confirm_from_this_connection():
    handoff = json.loads(HANDOFF.read_text(encoding="utf-8"))
    confirmed = checked(
        ["manyfw", "confirm", handoff["transaction_id"]],
        input=handoff["token"] + "\n",
        capture_output=True,
        timeout=20,
    )
    HANDOFF.unlink()
    print(confirmed.stdout.strip())


def main():
    if sys.argv[1:] == ["--confirm"]:
        confirm_from_this_connection()
        return
    if len(sys.argv) != 5:
        raise SystemExit(
            "usage: docker-forward-packet.py <planner-bundle> "
            "<published-host-address> <planned-source-address> <outside-source-address>"
        )
    plan = pathlib.Path(sys.argv[1])
    client = subprocess.Popen(
        [
            "ip",
            "netns",
            "exec",
            "issue51-client",
            "python3",
            "-u",
            "-c",
            CLIENT,
            sys.argv[2],
            sys.argv[3],
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        if read_line(client, 40) != "ESTABLISHED":
            raise RuntimeError("persistent client failed before establishing the published flow")

        # Apply requires a bound bundle. Operators bind at review time
        # (`plan --input X --bind`); this harness binds just before Apply on
        # purpose because the scenario treats the current owned state as reviewed.
        bound = plan.with_name(plan.stem + "-bound.json")
        checked(
            ["manyfw", "bind", "--file", str(plan), "--output", str(bound)],
            capture_output=True,
            timeout=30,
        )
        applied = checked(
            ["manyfw", "apply", "--experimental", "--timeout", "60", "--file", str(bound)],
            capture_output=True,
            timeout=90,
        )
        result = json.loads(applied.stdout)
        hand_over_confirmation(result["transaction_id"], result["confirmation_token"])

        client.stdin.write("after\n")
        client.stdin.flush()
        if read_line(client, 10) != "REPLY":
            raise RuntimeError("the existing conntrack flow did not receive its post-apply reply")

        blocked = subprocess.run(
            [
                "ip",
                "netns",
                "exec",
                "issue51-client",
                "python3",
                "-c",
                NEW_FLOW,
                sys.argv[2],
                sys.argv[3],
            ],
            text=True,
            capture_output=True,
        )
        if blocked.returncode == 0 or "timed out" not in blocked.stderr.lower():
            raise RuntimeError(
                "new published-port flow was not silently dropped: "
                f"status={blocked.returncode}, stderr={blocked.stderr.strip()}"
            )
        client.stdin.write("close\n")
        client.stdin.flush()
        client.wait(timeout=5)
        if client.returncode != 0:
            raise RuntimeError(f"persistent client failed: {client.stderr.read()}")

        outside_source = checked(
            [
                "ip",
                "netns",
                "exec",
                "issue51-client",
                "python3",
                "-c",
                OUTSIDE_SOURCE_FLOW,
                sys.argv[2],
                sys.argv[4],
            ],
            capture_output=True,
            timeout=45,
        )
        print(
            json.dumps(
                {
                    "same_session_confirm": "refused_pending",
                    "new_flow": "dropped",
                    "existing_flow_reply": "passed",
                    "outside_source_flow": "passed",
                    "outside_source_stdout": outside_source.stdout.strip(),
                }
            )
        )
    finally:
        if client.poll() is None:
            client.kill()
            client.wait()


if __name__ == "__main__":
    main()
