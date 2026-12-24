#!/usr/bin/env python3
"""GUEST ONLY (#69): `PORT [ADDRESS]`, answer "ok" to every TCP connection.

Without ADDRESS it listens on every IPv4 address."""
import socket
import sys

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((sys.argv[2] if len(sys.argv) > 2 else "0.0.0.0", int(sys.argv[1])))
server.listen()
while True:
    connection, _ = server.accept()
    with connection:
        try:
            connection.sendall(b"ok")
        except OSError:
            pass
