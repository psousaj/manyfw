#!/bin/sh
# GUEST ONLY (#69): the harness's state that must exist again after every boot.
# Usage: vps-boot-state.sh net|foreign
#   net      a client network namespace "vpsclient" on a veth pair (the second
#            remote address, IPv4 and IPv6); before Docker, so that a published
#            address on it exists when containers start. /etc/mfw-vps/pad adds
#            an interface first, which shifts later interface indexes.
#   foreign  a foreign nftables table that ManyFW must preserve, and, with
#            /etc/mfw-vps/iptables, one iptables-nft and one iptables-legacy
#            rule present when the boot restore runs.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case $1 in
    net)
        if [ -e /etc/mfw-vps/pad ]; then
            ip link show mfw-pad >/dev/null 2>&1 || ip link add mfw-pad type dummy
        fi
        ip netns list | grep -q '^vpsclient' && exit 0
        sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.forwarding=1
        ip netns add vpsclient
        ip link add mfw-vps0c type veth peer name mfw-vps0p
        ip link set mfw-vps0p netns vpsclient
        ip address add 198.18.51.1/24 dev mfw-vps0c
        ip -6 address add 2001:db8:77::1/64 dev mfw-vps0c nodad
        ip link set mfw-vps0c up
        ip -n vpsclient address add 198.18.51.2/24 dev mfw-vps0p
        ip -n vpsclient address add 198.18.51.3/24 dev mfw-vps0p
        ip -n vpsclient -6 address add 2001:db8:77::2/64 dev mfw-vps0p nodad
        ip -n vpsclient link set lo up
        ip -n vpsclient link set mfw-vps0p up
        ;;
    foreign)
        nft list table inet vps_foreign >/dev/null 2>&1 || {
            nft add table inet vps_foreign
            nft add chain inet vps_foreign preserved
            nft add rule inet vps_foreign preserved counter comment '"vps-foreign"'
        }
        if [ -e /etc/mfw-vps/iptables ]; then
            iptables -C INPUT -p tcp --dport 18099 -j ACCEPT 2>/dev/null \
                || iptables -A INPUT -p tcp --dport 18099 -j ACCEPT
            iptables-legacy -C INPUT -p tcp --dport 18098 -j ACCEPT 2>/dev/null \
                || iptables-legacy -A INPUT -p tcp --dport 18098 -j ACCEPT
        fi
        ;;
    *) exit 2 ;;
esac
