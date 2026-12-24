#!/usr/bin/env python3
"""GUEST ONLY (#69): `PORT`, answer "ok" to every TCP connection."""
import socket
import sys

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", int(sys.argv[1])))
server.listen()
while True:
    connection, _ = server.accept()
    with connection:
        try:
            connection.sendall(b"ok")
        except OSError:
            pass
