#!/usr/bin/env python3
"""GUEST ONLY (#69): `SOURCE HOST PORT [PREFIX]`, one TCP connection from SOURCE.

Exit 0 only when the server's answer starts with PREFIX ("ok" without it;
"SSH-" for an SSH server)."""
import socket
import sys

source, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
expected = sys.argv[4].encode() if len(sys.argv) > 4 else b"ok"
try:
    with socket.create_connection((host, port), timeout=5, source_address=(source, 0)) as connection:
        connection.settimeout(5)
        answer = b""
        while len(answer) < len(expected):
            chunk = connection.recv(len(expected) - len(answer))
            if not chunk:
                break
            answer += chunk
except OSError as error:
    print(error)
    sys.exit(1)
sys.exit(0 if answer == expected else 1)
