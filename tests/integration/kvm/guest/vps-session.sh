#!/bin/sh
# GUEST ONLY (#69): the operator's `manyfw apply -f` and `manyfw confirm`,
# run as root inside one SSH session. The confirmation token stays in the guest.
#
# Usage: vps-session.sh MODE [POLICY TIMEOUT [apply flags...]]
#   apply     apply only.
#   dry       `apply --dry-run` only, leaving dry.rc, dry.json and dry.err.
#   same      apply, then confirm from this same session.
#   console   apply, then `confirm --console` from this same session.
#   tmux      apply, then confirm inside a tmux session started from this one.
#   screen    apply, then confirm inside a screen session started from this one.
#   hop       apply, then confirm over `ssh localhost` from this session.
#   override  apply a plan that cuts this session's address, confirm here (old.*),
#             then confirm and disable over new connections from the netns client.
#   confirm [--console]   confirm the last applied transaction from the caller.
# Every outcome is left in $dir (apply.rc, apply.json without the token,
# apply.err, confirm.rc, confirm.out, confirm.err) for the harness to read.
# Env: MFW_PRIV (sudo|doas) and MFW_USER, for the modes that open connections.
set -u
umask 077
dir=/run/mfw-vps/session
mode=$1
shift

confirm() {
    # confirm NAME [--console]
    name=$1
    shift
    manyfw confirm "$(cat "$dir/id")" "$@" <"$dir/token" >"$dir/$name.out" 2>"$dir/$name.err"
    echo $? >"$dir/$name.rc"
}

# The harness reads stdout FILE as one JSON document, as an operator's script
# would. Anything else on it fails here, by name: nothing is skipped. The file
# may hold the confirmation token, so it is removed and only a line that is not
# JSON is shown.
one_json_document() {
    python3 -I - "$1" "$2" <<'PY'
import json, os, sys
path, command = sys.argv[1:]
with open(path, encoding="utf-8", errors="replace") as source:
    text = source.read()
try:
    json.loads(text)
except ValueError:
    first = text.split("\n", 1)[0]
    shown = "(starts like JSON)" if first.startswith("{") else repr(first[:80])
    os.unlink(path)
    sys.exit(f"{command} wrote something other than one JSON document on stdout; first line: {shown}")
PY
}

netns_ssh() {
    ip netns exec vpsclient ssh -i "/home/$MFW_USER/.ssh/mfw-vps" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 "$MFW_USER@2001:db8:77::1" "$@"
}

if [ "$mode" = confirm ]; then
    confirm confirm "$@"
    exit 0
fi

policy=$1
timeout=$2
shift 2
rm -rf "$dir"
mkdir -p "$dir"
if [ "$mode" = dry ]; then
    manyfw apply -f "$policy" --experimental --dry-run --timeout "$timeout" "$@" \
        >"$dir/dry.json" 2>"$dir/dry.err"
    rc=$?
    echo "$rc" >"$dir/dry.rc"
    [ "$rc" != 0 ] || one_json_document "$dir/dry.json" 'manyfw apply --dry-run' || exit 1
    exit 0
fi
manyfw apply -f "$policy" --experimental --timeout "$timeout" "$@" \
    >"$dir/apply.json" 2>"$dir/apply.err"
rc=$?
echo "$rc" >"$dir/apply.rc"
[ "$rc" = 0 ] || exit 0
one_json_document "$dir/apply.json" 'manyfw apply' || exit 1
python3 -I - "$dir" <<'PY' || exit 1
import json, os, sys
directory = sys.argv[1]
with open(directory + "/apply.json", encoding="utf-8") as source:
    report = json.load(source)
token = report.pop("confirmation_token")
descriptor = os.open(directory + "/token", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(descriptor, (token + "\n").encode())
os.close(descriptor)
with open(directory + "/id", "w", encoding="utf-8") as sink:
    sink.write(report["transaction_id"] + "\n")
with open(directory + "/apply.json", "w", encoding="utf-8") as sink:
    json.dump(report, sink, indent=2)
PY

# A command for a detached terminal session, which outlives this script.
detached="manyfw confirm $(cat "$dir/id") <$dir/token >$dir/confirm.out 2>$dir/confirm.err; echo \$? >$dir/confirm.rc"

await_confirm() {
    i=0
    while [ ! -s "$dir/confirm.rc" ] && [ "$i" -lt 600 ]; do
        i=$((i + 1))
        sleep 0.2
    done
}

case $mode in
    apply) ;;
    same) confirm confirm ;;
    console) confirm confirm --console ;;
    tmux)
        tmux -L mfw-vps kill-server >/dev/null 2>&1
        tmux -L mfw-vps new-session -d "$detached" || exit 1
        await_confirm
        ;;
    screen)
        screen -S mfw-vps -X quit >/dev/null 2>&1
        screen -S mfw-vps -dm sh -c "$detached" || exit 1
        await_confirm
        ;;
    hop)
        ssh -i "/home/$MFW_USER/.ssh/mfw-vps" -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "$MFW_USER@localhost" \
            "$MFW_PRIV manyfw confirm $(cat "$dir/id")" \
            <"$dir/token" >"$dir/confirm.out" 2>"$dir/confirm.err"
        echo $? >"$dir/confirm.rc"
        ;;
    override)
        confirm old
        netns_ssh "$MFW_PRIV /usr/local/lib/mfw-vps/vps-session.sh confirm" \
            >"$dir/alternative.log" 2>&1
        # The plan in force refuses the harness: remove it over the same path
        # so that the harness gets its connection back.
        netns_ssh "$MFW_PRIV manyfw disable" >"$dir/disable.log" 2>&1
        ;;
    *) exit 2 ;;
esac
exit 0
