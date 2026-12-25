#!/usr/bin/env python3
"""GUEST ONLY (#69): `SOURCE HOST PORT`, one TCP connection from SOURCE.

Exit 0 only when the server answered "ok"."""
import socket
import sys

source, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    with socket.create_connection((host, port), timeout=5, source_address=(source, 0)) as connection:
        connection.settimeout(5)
        answer = connection.recv(2)
except OSError as error:
    print(error)
    sys.exit(1)
sys.exit(0 if answer == b"ok" else 1)
