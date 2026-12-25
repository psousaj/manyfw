#!/bin/sh
# GUEST ONLY, fault scenarios only (#69): installed as /usr/local/sbin/nft, which
# the CLI started through sudo finds first. ManyFW's services never see it
# (their PATH holds distribution directories only). /run/mfw-vps/fault selects:
#   hang-unstarted  block while a transaction record is in preflight or
#                   checkpoint, so that the harness can kill Apply there.
#   block-snapshot  once a record is applying, put a directory where its
#                   connection snapshot goes, so that writing it fails.
#   old-version     report nft 1.0.8, below the supported minimum.
#   hang-confirm    block the ruleset listing `manyfw confirm` takes before it
#                   records anything, so that the harness can kill it there.
fault=$(cat /run/mfw-vps/fault 2>/dev/null)
case $fault in
    hang-unstarted)
        if grep -Eqs '"state": *"(preflight|checkpoint)"' /var/lib/manyfw/transactions/*.json; then
            : >/run/mfw-vps/hung
            while [ "$(cat /run/mfw-vps/fault 2>/dev/null)" = hang-unstarted ]; do
                sleep 0.2
            done
        fi
        ;;
    block-snapshot)
        for record in /var/lib/manyfw/transactions/*.json; do
            case $record in *.artifact.json) continue ;; esac
            if grep -Eqs '"state": *"applying"' "$record"; then
                mkdir -p "${record%.json}.connections"
            fi
        done
        ;;
    old-version)
        if [ "${1:-}" = --version ]; then
            echo 'nftables v1.0.8 (Old Doc Yak)'
            exit 0
        fi
        ;;
    hang-confirm)
        if [ "$*" = '--json list ruleset' ] \
            && tr '\0' ' ' <"/proc/$PPID/cmdline" | grep -q 'manyfw confirm '; then
            : >/run/mfw-vps/hung
            while [ "$(cat /run/mfw-vps/fault 2>/dev/null)" = hang-confirm ]; do
                sleep 0.2
            done
        fi
        ;;
esac
exec /usr/sbin/nft "$@"
