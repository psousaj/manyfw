#!/usr/bin/env python3
"""GUEST ONLY (published-port scenario).

`serve PORT` answers "ok" to every UDP datagram, IPv4 and IPv6.
`probe SOURCE HOST PORT` sends one from SOURCE and exits 0 when "ok" is back.

The scenario also runs `serve` inside a container."""
import socket
import sys

if sys.argv[1] == "serve":
    server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    server.bind(("::", int(sys.argv[2])))
    while True:
        _, peer = server.recvfrom(64)
        server.sendto(b"ok", peer)

source, host, port = sys.argv[2], sys.argv[3], int(sys.argv[4])
family = socket.AF_INET6 if ":" in host else socket.AF_INET
client = socket.socket(family, socket.SOCK_DGRAM)
client.settimeout(3)
client.bind((source, 0))
try:
    client.connect((host, port))
    client.send(b"?")
    answer = client.recv(64)
except OSError as error:
    print(error)
    sys.exit(1)
sys.exit(0 if answer == b"ok" else 1)
