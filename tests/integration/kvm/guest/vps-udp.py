#!/usr/bin/env python3
"""GUEST ONLY (#69): one UDP delivery probe over IPv6.

recv ADDRESS INTERFACE PORT SECONDS
    Bind ADDRESS (a link-local one on INTERFACE), print `ready`, then
    `received PEER SPORT` for the first datagram, or `nothing` after SECONDS.
send SOURCE SPORT DESTINATION DPORT INTERFACE
    Send three datagrams from SOURCE:SPORT out of INTERFACE.
Exit status 0 once it ran, whatever arrived; anything else is a broken probe.
"""
import ipaddress
import socket
import sys
import time


def scope(address, interface):
    return socket.if_nametoindex(interface) if ipaddress.ip_address(address).is_link_local else 0


def open_socket(address, port, interface):
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port, 0, scope(address, interface)))
    return sock


def receive(address, interface, port, seconds):
    with open_socket(address, int(port), interface) as sock:
        sock.settimeout(float(seconds))
        print("ready", flush=True)
        try:
            _data, peer = sock.recvfrom(4096)
        except socket.timeout:
            print("nothing", flush=True)
            return
        print(f"received {peer[0]} {peer[1]}", flush=True)


def send(source, sport, destination, dport, interface):
    with open_socket(source, int(sport), interface) as sock:
        for _attempt in range(3):
            sock.sendto(b"mfw-vps", (destination, int(dport), 0, scope(destination, interface)))
            time.sleep(0.3)


def main(argv):
    if len(argv) == 5 and argv[0] == "recv":
        receive(*argv[1:])
    elif len(argv) == 6 and argv[0] == "send":
        send(*argv[1:])
    else:
        sys.exit("usage: vps-udp.py recv ADDRESS INTERFACE PORT SECONDS | "
                 "send SOURCE SPORT DESTINATION DPORT INTERFACE")


if __name__ == "__main__":
    main(sys.argv[1:])
