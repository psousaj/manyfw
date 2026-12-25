#!/bin/sh
# GUEST ONLY (#69): the harness's state that must exist again after every boot.
# Usage: vps-boot-state.sh net|foreign
#   net      a client network namespace "vpsclient" on a veth pair (the second
#            remote address, IPv4 and IPv6); before Docker, so that a published
#            address on it exists when containers start. /etc/mfw-vps/pad
#            holds how many interfaces to add first: every later interface
#            gets an index above that number.
#            /etc/mfw-vps/dnat-address holds 192.0.2.77 on mfw-addr, which a
#            confirmed dnat of the harness's SSH needs at every boot.
#   foreign  a foreign nftables table that ManyFW must preserve; with
#            /etc/mfw-vps/f2b.nft that table of fail2ban's, so that it is loaded
#            before the boot restore; and, with
#            /etc/mfw-vps/iptables, one iptables-nft and one iptables-legacy
#            rule present when the boot restore runs.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case $1 in
    net)
        if [ -e /etc/mfw-vps/pad ]; then
            pad=$(cat /etc/mfw-vps/pad)
            while [ "$pad" -gt 0 ]; do
                ip link show "mfw-pad$pad" >/dev/null 2>&1 || ip link add "mfw-pad$pad" type dummy
                pad=$((pad - 1))
            done
        fi
        if [ -e /etc/mfw-vps/dnat-address ] && ! ip link show mfw-addr >/dev/null 2>&1; then
            ip link add mfw-addr type dummy
            ip address add 192.0.2.77/32 dev mfw-addr
            ip link set mfw-addr up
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
        if [ -e /etc/mfw-vps/f2b.nft ] && ! nft list table inet f2b-table >/dev/null 2>&1; then
            nft -f /etc/mfw-vps/f2b.nft
        fi
        if [ -e /etc/mfw-vps/iptables ]; then
            iptables -C INPUT -p tcp --dport 18099 -j ACCEPT 2>/dev/null \
                || iptables -A INPUT -p tcp --dport 18099 -j ACCEPT
            iptables-legacy -C INPUT -p tcp --dport 18098 -j ACCEPT 2>/dev/null \
                || iptables-legacy -A INPUT -p tcp --dport 18098 -j ACCEPT
        fi
        ;;
    *) exit 2 ;;
esac
