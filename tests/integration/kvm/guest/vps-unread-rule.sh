#!/bin/sh
# GUEST ONLY (#69): `add MANAGER` or `remove`, one rule with xtables `recent`,
# which the conflict analysis does not read, added to the manager through its
# own command line and made persistent. `remove` does nothing when there is
# none, and fails while the rule is still loaded.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
marker=/etc/mfw-vps/unread-rule

# Expanded unquoted on purpose: the words of one iptables rule.
match='-p tcp --dport 2222 -m recent --name mfw-vps --set'

loaded() {
    rules=$(iptables-save && ip6tables-save) || exit 1
    printf '%s\n' "$rules" | grep -q -- '--dport 2222 .*-m recent'
}

case $1 in
    add)
        mkdir -p /etc/mfw-vps
        printf '%s\n' "$2" >"$marker"
        case $2 in
            ufw) ufw limit 2222/tcp ;;
            firewalld)
                # shellcheck disable=SC2086
                firewall-cmd --permanent --direct --add-rule ipv4 filter INPUT 0 $match
                firewall-cmd --reload
                ;;
            iptables-persistent)
                # shellcheck disable=SC2086
                iptables -A INPUT $match
                netfilter-persistent save
                ;;
            *) exit 2 ;;
        esac
        loaded || { echo 'the rule is not loaded after adding it' >&2; exit 1; }
        ;;
    remove)
        [ -e "$marker" ] || exit 0
        case $(cat "$marker") in
            ufw) ufw delete limit 2222/tcp || true ;;
            firewalld)
                # shellcheck disable=SC2086
                firewall-cmd --permanent --direct --remove-rule ipv4 filter INPUT 0 $match || true
                firewall-cmd --reload
                ;;
            iptables-persistent)
                # shellcheck disable=SC2086
                iptables -D INPUT $match || true
                netfilter-persistent save
                ;;
        esac
        ! loaded || { echo 'the rule is still loaded' >&2; exit 1; }
        rm -f "$marker"
        ;;
    *) exit 2 ;;
esac
