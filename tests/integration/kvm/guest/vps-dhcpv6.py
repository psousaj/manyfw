#!/usr/bin/env python3
"""GUEST ONLY (#69): one DHCPv6 Information-Request on INTERFACE.

Exit 0: a Reply arrived on udp/546 from a link-local server port. Exit 1: none
arrived. Exit 2: the request could not be sent (another client holds the port).
A reply to a multicast request matches no conntrack entry, so under a deny
default only ManyFW's DHCPv6 exception admits it.
"""
import os
import socket
import struct
import sys

SERVERS = "ff02::1:2"


def link_local(interface):
    with open("/proc/net/if_inet6", encoding="utf-8") as source:
        for line in source:
            address, _index, _prefix, scope, _flags, name = line.split()
            if name == interface and scope == "20":
                return socket.inet_ntop(socket.AF_INET6, bytes.fromhex(address))
    raise OSError(f"{interface} has no IPv6 link-local address")


def main(interface):
    index = socket.if_nametoindex(interface)
    with open(f"/sys/class/net/{interface}/address", encoding="utf-8") as source:
        mac = bytes.fromhex(source.read().strip().replace(":", ""))
    client = struct.pack("!HH", 3, 1) + mac
    transaction = os.urandom(3)
    request = (b"\x0b" + transaction
               + struct.pack("!HH", 1, len(client)) + client
               + struct.pack("!HHH", 8, 2, 0)
               + struct.pack("!HHH", 6, 2, 23))
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((link_local(interface), 546, 0, index))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    except OSError as error:
        print(f"cannot bind the DHCPv6 client port: {error}", file=sys.stderr)
        return 2
    sock.settimeout(3)
    for _attempt in range(3):
        sock.sendto(request, (SERVERS, 547, 0, index))
        try:
            while True:
                reply, peer = sock.recvfrom(4096)
                if reply[:1] == b"\x07" and reply[1:4] == transaction and peer[1] == 547 \
                        and peer[0].startswith("fe80:"):
                    print(f"reply from {peer[0]}")
                    return 0
        except socket.timeout:
            continue
    print("no DHCPv6 reply")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
