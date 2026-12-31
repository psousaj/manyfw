#!/usr/bin/env python3
"""GUEST ONLY: `PORT`, answer "ok" to every TCP connection, IPv4 and IPv6.

The published-port scenario also runs it inside its containers."""
import socket
import sys

server = socket.socket(socket.AF_INET6)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
server.bind(("::", int(sys.argv[1])))
server.listen()
while True:
    connection, _ = server.accept()
    with connection:
        try:
            connection.sendall(b"ok")
        except OSError:
            pass
