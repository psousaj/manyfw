# shellcheck shell=bash
# Helpers of suites/vps-host.sh (#69). Sourced after vm-lib.sh; relies on the
# suite's globals (platform, manager, evidence, ssh_source, PRIV) and, inside a
# scenario, on scenario_dir. Every change happens in the disposable guest,
# through vm_ssh.
#
# A scenario runs in its own subshell under `set -e`. Its helpers report a
# failed expectation with `die`; `ok` names each expectation that held, and a
# scenario that records none is not accepted.

G=/usr/local/lib/mfw-vps
SESSION=/run/mfw-vps/session

die() {
    printf 'error: %s\n' "$*" >&2
    if [[ -n "${scenario_dir:-}" && -d "$scenario_dir" ]]; then
        printf '%s\n' "$*" >>"$scenario_dir/failure.txt"
    fi
    exit 1
}
ok() { printf '%s\n' "$1" >>"$scenario_dir/checks.txt"; }
note() { printf '%s\n' "$1" >>"$scenario_dir/details.txt"; }
not_applicable() {
    printf '%s\n' "$1" >"$scenario_dir/not-applicable.txt"
    exit 77
}

# vm_ssh replaces a leading `sudo` with doas on Alpine.
groot() { vm_ssh sudo "$@"; }
systemd_guest() { [[ "$platform" != alpine ]]; }
# A guest command that must fail. A transport failure (ssh 255, a timeout, a
# command that could not run) is not the command failing: a bare `! groot ...`
# would take it for one and pass.
guest_fails() {
    local status=0
    "$@" || status=$?
    case $status in
        0) return 1 ;;
        124 | 126 | 127 | 137 | 255) die "cannot tell whether this failed (status $status): $*" ;;
    esac
    return 0
}
now() { date +%s.%N; }
json_get() {
    # json_get FILE KEY[.KEY...]
    python3 -I -c 'import json,sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
for key in sys.argv[2].split("."):
    value = value[int(key)] if isinstance(value, list) else value[key]
print(value if isinstance(value, str) else json.dumps(value))' "$1" "$2"
}

# --- waiting, always bounded -------------------------------------------------

# Bounds are wall-clock: counting attempts would multiply the time one attempt
# takes (10 s against a silent guest) by the number of attempts.
wait_ssh() {
    local deadline=$((SECONDS + $(scaled 120)))
    while :; do
        vm_ssh_bounded 10 true >/dev/null 2>&1 && return 0
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

# try_until SECONDS COMMAND...: 1 when it never succeeded.
try_until() {
    local deadline=$((SECONDS + $(scaled "$1")))
    shift
    while :; do
        "$@" >/dev/null 2>&1 && return 0
        ((SECONDS < deadline)) || return 1
        sleep 1
    done
}

# wait_until SECONDS DESCRIPTION COMMAND...
wait_until() {
    local seconds=$1 what=$2
    shift 2
    try_until "$seconds" "$@" || die "timed out waiting for $what"
}

boot_id() { vm_ssh_bounded 10 cat /proc/sys/kernel/random/boot_id; }

systemd_booted() {
    local state
    state=$(vm_ssh sh -c "timeout $(scaled 60) systemctl is-system-running --wait; true") || return 1
    [[ -z "${scenario_dir:-}" ]] || printf '%s\n' "$state" >"$scenario_dir/system-state.txt"
    [[ "$state" == running || "$state" == degraded ]]
}

# The default runlevel is current, nothing is starting, and the openrc process
# that runs it has ended: between two services `starting` is briefly empty.
openrc_booted() {
    vm_ssh sh -c '[ "$(cat /run/openrc/softlevel)" = default ] && [ -z "$(ls -A /run/openrc/starting 2>/dev/null)" ] && ! pidof openrc >/dev/null'
}

# A power-cycle through QMP.
reset_guest() {
    python3 -B "$KVM_DIR/lib/qmp-reset.py" "$CURRENT_DIR/qmp.sock" >>"$evidence/qmp-reset.log" \
        || die 'QMP refused the reset'
}

# new_boot_within SECONDS OLD_BOOT_ID: whether SSH answers from another boot.
new_boot_within() {
    local deadline=$((SECONDS + $(scaled "$1"))) new
    while ((SECONDS < deadline)); do
        new=$(boot_id 2>/dev/null || true)
        [[ -n "$new" && "$new" != "$2" ]] && return 0
        sleep 2
    done
    return 1
}

# Guest writes are synced first.
reboot_guest() {
    local old
    groot sync
    old=$(boot_id) || die 'cannot read the boot ID before the reset'
    reset_guest
    if ! new_boot_within 150 "$old"; then
        tail -100 "$CURRENT_DIR/serial.log" >&2 || true
        die 'the guest did not come back with a new boot ID after the reset'
    fi
    finish_boot
}

finish_boot() {
    # Wait for the boot to finish: the services under test start during it.
    if systemd_guest; then
        wait_until 180 'systemd to finish booting (see system-state.txt)' systemd_booted
    else
        wait_until 120 'OpenRC to finish the default runlevel' openrc_booted
    fi
    wait_ssh || die 'SSH did not stay reachable after the reboot'
}

# --- ManyFW lifecycle, as an operator ----------------------------------------

enable_manyfw() {
    groot manyfw enable >"$scenario_dir/$1-enable.json" 2>"$scenario_dir/$1-enable.err" \
        || die "manyfw enable failed: $(tail -1 "$scenario_dir/$1-enable.err")"
    expect_no_enable_cycle "$scenario_dir/$1-enable.json"
}
# No guest but the stock-image firewalld one has a boot ordering cycle through
# ManyFW's units (#68), so `enable` must report no blocker: no such cycle and no
# job systemd drops for another reason. On systemd guests its check must have
# run and found the restore and the supervisor in the boot transaction; OpenRC
# has no such check.
# A cycle between other units is noted.
expect_no_enable_cycle() {
    local notes checked=no
    ! systemd_guest || checked=yes
    notes=$(python3 -I -c 'import json,sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
for blocker in ("restore_ordering_cycle", "restore_job_dropped"):
    assert blocker not in report, f"{blocker}: {report[blocker]}"
for text in report.get("notes", []):
    assert "the boot transaction does not include manyfw-" not in text, text
    assert sys.argv[2] == "no" or "ordering cycle check could not run" not in text, text
    if "ordering cycle check could not run" in text or "ordering cycle between other units" in text:
        print(text)' "$1" "$checked") \
        || die "enable reports a boot problem, or did not check, on this guest: $(cat "$1")"
    [[ -z "$notes" ]] || note "enable: $notes"
}

no_pending_transaction() {
    groot sh -c '! grep -Eqs "\"state\": *\"(applying|verifying|confirmation|rollback)\"" /var/lib/manyfw/transactions/*.json'
}

# Harness cleanup between scenarios, not a product path: no ManyFW unit, table
# or transaction history.
remove_manyfw() {
    wait_until 120 'the pending transaction of an earlier scenario to end' no_pending_transaction
    groot sh -c 'rm -f /usr/local/sbin/nft /run/mfw-vps/fault /run/mfw-vps/hung
manyfw disable >/dev/null 2>&1 || true
rm -rf /var/lib/manyfw /run/mfw-vps/session
/usr/sbin/nft delete table inet manyfw 2>/dev/null || true'
}
# Every scenario that applies starts enabled and otherwise clean.
reset_manyfw() {
    remove_manyfw
    enable_manyfw reset
}

# --- policies ----------------------------------------------------------------

policy_header() { printf 'version = 2\ndefault_action = "deny"\n\n'; }
# policy_rule ID SOURCE DESTINATION PORT ACTION PRIORITY
policy_rule() {
    printf '[[rules]]\nid = "%s"\nsource = "%s"\ndestination = "%s"\nprotocol = "tcp"\nports = [%s]\naction = "%s"\npriority = %s\n\n' "$@"
}
# The harness's SSH kept, and nothing else.
policy_allow() {
    policy_header
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
}
# SSH from any address, and nothing else: a foreign drop of one address on
# port 22 shadows part of this allow.
policy_any_source() {
    policy_header
    policy_rule vps-anywhere cidr:0.0.0.0/0 host:self 22 allow 5
}
# The harness's SSH cut.
policy_cut() {
    policy_header
    policy_rule vps-cut "cidr:$ssh_source/32" host:self 22 deny 5
}

# stage_policy NAME <<<TEXT: records it and copies it to the guest.
stage_policy() {
    cat >"$scenario_dir/$1.toml"
    vm_scp_to "$scenario_dir/$1.toml" "/var/tmp/vps-$1.toml" >/dev/null
}

# --- apply and confirm -------------------------------------------------------

# session MODE [POLICY_NAME TIMEOUT [flags...]], in one SSH session, as root.
session() {
    local mode=$1
    shift
    if [[ "$mode" != confirm ]]; then
        local policy=$1 timeout=$2
        shift 2
        # A name ending in .json is a staged planner bundle.
        [[ "$policy" == *.json ]] || policy+=.toml
        set -- "/var/tmp/vps-$policy" "$timeout" "$@"
    fi
    groot env "MFW_PRIV=$PRIV" "MFW_USER=$GUEST_USER" "$G/vps-session.sh" "$mode" "$@"
}

# Copies the session's outcome as NAME-* into the scenario's evidence.
fetch_session() {
    local name=$1 file
    for file in apply.rc apply.json apply.err confirm.rc confirm.out confirm.err \
        old.rc old.out old.err alternative.log disable.log dry.rc dry.json dry.err; do
        groot cat "$SESSION/$file" >"$scenario_dir/$name-$file" 2>/dev/null \
            || rm -f -- "$scenario_dir/$name-$file"
    done
}
session_rc() { cat "$scenario_dir/$1-$2.rc" 2>/dev/null || echo missing; }

# Fetches NAME and requires Apply to have succeeded; sets APPLY_ID.
expect_applied() {
    local name=$1
    fetch_session "$name"
    [[ "$(session_rc "$name" apply)" == 0 ]] \
        || die "apply failed ($name): $(tail -1 "$scenario_dir/$name-apply.err" 2>/dev/null)"
    APPLY_ID=$(json_get "$scenario_dir/$name-apply.json" transaction_id)
}

# apply_policy NAME POLICY_NAME TIMEOUT [flags...], over its own connection.
apply_policy() {
    local name=$1
    shift
    session apply "$@"
    expect_applied "$name"
}

# Confirms the last Apply over a NEW SSH connection (vm_ssh never multiplexes).
confirm_new() {
    local name=$1
    shift
    session confirm "$@"
    fetch_session "$name"
}

expect_confirmed() {
    local name=$1
    [[ "$(session_rc "$name" confirm)" == 0 ]] \
        || die "confirm was refused ($name): $(tail -1 "$scenario_dir/$name-confirm.err" 2>/dev/null)"
    wait_state confirmed 15 "$APPLY_ID"
}

# A refusal ends stderr with one JSON diagnostic; nothing else is parsed.
expect_diagnostic() {
    local file=$1 needle=$2
    python3 -I -c 'import json,sys
lines = [line for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
report = json.loads(lines[-1])
assert report["status"] == "error", report
assert sys.argv[2] in report["diagnostic"], report["diagnostic"]' "$file" "$needle" \
        || die "the refusal is not the expected one (wanted: $needle): $(tail -1 "$file" 2>/dev/null)"
}

expect_refused_confirm() {
    local name=$1 needle=$2 phase=${3:-confirm}
    [[ "$(session_rc "$name" "$phase")" =~ ^[1-9][0-9]*$ ]] \
        || die "confirm was not refused ($name): status $(session_rc "$name" "$phase")"
    expect_diagnostic "$scenario_dir/$name-$phase.err" "$needle"
}

# Refused, left pending, and rolled back at its deadline with nothing left.
expect_refused_then_rolled_back() {
    local name=$1 needle=$2
    expect_applied "$name"
    expect_refused_confirm "$name" "$needle"
    ok "confirm refused: $needle"
    expect_state "$APPLY_ID" confirmation
    ok 'the refused confirm left the transaction pending'
    wait_state rolled_back 120 "$APPLY_ID"
    expect_no_owned_table
    ok 'the unconfirmed transaction rolled back at its deadline'
}

wait_state() {
    groot python3 -I "$G/wait-transaction.py" "$1" "$(scaled "$2")" "$3" >/dev/null \
        || die "transaction $3 did not reach $1"
}

record_state() {
    groot python3 -I -c 'import glob,json,sys
for path in glob.glob("/var/lib/manyfw/transactions/*.json"):
    record = json.load(open(path))
    if record.get("plan", {}).get("transaction_id") == sys.argv[1]:
        print(record["state"])' "$1"
}
expect_state() {
    local state
    state=$(record_state "$1")
    [[ "$state" == "$2" ]] || die "transaction $1 is '$state', expected '$2'"
}

# An allow-only policy, applied and confirmed from a new connection. It starts
# from a clean state, whatever an earlier failed scenario left.
confirm_baseline() {
    reset_manyfw
    policy_allow | stage_policy baseline
    apply_policy baseline baseline 90
    confirm_new baseline
    expect_confirmed baseline
    BASELINE_ID=$APPLY_ID
}

# --- observations ------------------------------------------------------------

# snapshot_foreign FILE MODE (ordered|reboot): everything but ManyFW's table.
snapshot_foreign() {
    groot python3 -I "$G/vps-snapshot.py" >"$1.raw" || die 'cannot snapshot the foreign state'
    python3 -B "$KVM_DIR/lib/vps_evidence.py" normalize "$2" <"$1.raw" >"$1" \
        || die 'cannot normalize the foreign state'
}
# The runner takes the matching "after" snapshot when the scenario succeeds.
foreign_begin() {
    printf '%s\n' "${1:-ordered}" >"$scenario_dir/foreign-mode"
    snapshot_foreign "$scenario_dir/foreign-before.json" "${1:-ordered}"
}
foreign_end() {
    [[ -f "$scenario_dir/foreign-mode" ]] || return 0
    snapshot_foreign "$scenario_dir/foreign-after.json" "$(cat "$scenario_dir/foreign-mode")"
}

owned_table() {
    groot /usr/sbin/nft --json list table inet manyfw >"$1.raw" || die 'there is no inet manyfw table'
    python3 -I -c 'import json,sys
def clean(value):
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()
                if k not in ("handle", "packets", "bytes", "expires", "elem")}
    return [clean(v) for v in value] if isinstance(value, list) else value
objects = json.load(sys.stdin)["nftables"]
print(json.dumps([clean(o) for o in objects if "metainfo" not in o], indent=1, sort_keys=True))' \
        <"$1.raw" >"$1"
}
expect_same_owned_table() {
    cmp -s "$1" "$2" || die "the owned table differs: $(diff "$1" "$2" | head -20 | tr '\n' ' ')"
}
expect_no_owned_table() {
    local tables
    tables=$(groot /usr/sbin/nft list tables) || die 'cannot list the nftables tables'
    ! grep -qx 'table inet manyfw' <<<"$tables" || die 'an inet manyfw table is present'
}

# The whole ruleset without counters, byte for byte.
ruleset_bytes() { groot /usr/sbin/nft -s list ruleset >"$1" || die 'cannot list the ruleset'; }

records_listing() {
    groot sh -c 'cd /var/lib/manyfw 2>/dev/null || exit 0
find transactions arm -type f -exec sha256sum {} + 2>/dev/null | sort -k2
exit 0' >"$1"
}

# status NAME: writes NAME-status.json and sets STATUS_RC.
status() {
    STATUS_FILE="$scenario_dir/$1-status.json"
    STATUS_RC=0
    groot manyfw status -F json >"$STATUS_FILE" 2>"$scenario_dir/$1-status.err" || STATUS_RC=$?
    python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))["overall"]' "$STATUS_FILE" \
        || die "status printed no report: $(tail -1 "$scenario_dir/$1-status.err")"
}
# expect_status KEY VALUE (for example owned_table.state missing)
expect_status() {
    local actual
    actual=$(json_get "$STATUS_FILE" "$1")
    [[ "$actual" == "$2" ]] || die "status $1 is '$actual', expected '$2' ($(cat "$STATUS_FILE"))"
}
expect_healthy() {
    status "$1"
    expect_status overall healthy
    [[ "$STATUS_RC" == 0 ]] || die "a healthy status exited $STATUS_RC"
}

boot_result() {
    groot cat /var/lib/manyfw/boot-restore.json >"$1" || die 'there is no boot restore result'
}

# --- diagnostics -------------------------------------------------------------

# capture_network DIR: what the guest's network is and what ManyFW discovers of
# it, so that a refusal can be diagnosed from the evidence. Read-only, bounded
# and best effort: it never fails a scenario, and a command the guest lacks
# (nexthop objects) leaves only its error.
capture_network() {
    local directory=$1 name command
    mkdir -p -- "$directory" || return 0
    vm_ssh_bounded 10 true >/dev/null 2>&1 </dev/null \
        || { echo 'capture_network: the guest is unreachable'; return 0; }
    while read -r name command; do
        # Split into words on purpose.
        # shellcheck disable=SC2086
        vm_ssh_bounded 60 sudo $command >"$directory/$name" 2>"$directory/$name.err" </dev/null || true
    done <<'COMMANDS'
route4.json ip -d -j -4 route show table all
route6.json ip -d -j -6 route show table all
nexthop.txt ip -d nexthop
rule4.txt ip rule
rule6.txt ip -6 rule
address.json ip -d -j addr
discover.json manyfw discover -F json
COMMANDS
}

# --- guest services of a scenario --------------------------------------------

listening() { [[ -n "$(groot ss -Hltn "sport = :$1")" ]]; }
# A TCP server on PORT answering "ok", until the next boot or the cleanup.
start_listener() {
    groot sh -c "nohup python3 -I $G/vps-listen.py $1 >/dev/null 2>&1 </dev/null &"
    wait_until 30 "the harness listener on port $1" listening "$1"
}
