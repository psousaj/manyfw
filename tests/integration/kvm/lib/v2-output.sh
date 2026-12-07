# shellcheck shell=bash
# Schema v2 OUTPUT scenarios (#65 stage 3) for production-recovery.sh.
# Sourced after lib/docker-forward.sh, lib/docker-forward-recovery.sh, and
# lib/v2-forward.sh; relies on the suite's globals (evidence, KVM_DIR, ...)
# and helpers (vm_ssh, vm_scp_to, mark, die, apply_plan, confirm_apply,
# wait_state, save_apply, assert_same_json_ignoring_counters,
# assert_foreign_rules_preserved, ...) and on the seam3_*/issue51_* helpers,
# resolved when these functions run. Every mutation happens in the
# disposable guest.
#
# A v2 policy with an allow default and one rule: this host may not open
# TCP connections to 198.18.51.2 (the client namespace) on ports 53 and
# 18090. The guest's own egress to that address on 18091, to 198.18.51.3 on
# 18090, and its SSH management keep working; the DNS-cut warning appears in
# the plan and in Apply's output (the deny covers TCP 53 and the guest's
# resolver is the local systemd-resolved stub); a pending Apply rolls back at
# its deadline and egress is restored; once the deny is confirmed, a
# replacement left pending rolls back to it, output chain included, and the
# deny is in force again.

v2_output_denied=198.18.51.2
v2_output_other=198.18.51.3
v2_output_port=18090
v2_output_other_port=18091
v2_output_pid=/run/manyfw-issue24/issue65-output.pid
# Serves both ports on every address of the client namespace.
v2_output_listener_program='import socket, threading
def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen()
    while True:
        c, _ = s.accept()
        c.sendall(b"output\n")
        c.close()
threads = [threading.Thread(target=serve, args=(port,), daemon=True) for port in (18090, 18091)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()'

# Stops the listener this library started, by its recorded PID, only while
# that PID still runs it.
v2_output_stop_listener() {
    vm_ssh sudo bash -c 'pid_file=$1
[[ -s "$pid_file" ]] || exit 0
pid=$(<"$pid_file")
if [[ "$pid" =~ ^[0-9]+$ ]] && tr "\0" " " <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "issue65-output-listener"; then
    kill "$pid"
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then echo "output listener $pid did not stop" >&2; exit 1; fi
fi
rm -f "$pid_file"' _ "$v2_output_pid"
}

v2_output_start_listener() {
    v2_output_stop_listener || die "a previous output listener did not stop"
    vm_ssh sudo bash -c 'nohup ip netns exec issue51-client python3 -c "$1" issue65-output-listener >/run/manyfw-issue24/issue65-output.log 2>&1 </dev/null &
echo "$!" >"$2"' _ "$v2_output_listener_program" "$v2_output_pid"
    local ready=no
    for _ in $(seq 1 "$(scaled 10)"); do
        if vm_ssh sudo ip netns exec issue51-client python3 -c \
            "import socket; [socket.create_connection(('$v2_output_denied',p),1).close() for p in ($v2_output_port,$v2_output_other_port)]" \
            >/dev/null 2>&1; then
            ready=yes
            break
        fi
        sleep 1
    done
    if [[ "$ready" != yes ]]; then
        vm_ssh sudo cat /run/manyfw-issue24/issue65-output.log >"$evidence/issue65-output-listener.log" 2>&1 || true
        die "the output listener did not accept connections"
    fi
}

# The egress probe and its classification (lib/output-egress.py, tested
# offline by evidence/test_output_egress.py): the guest program keeps the
# connect stage apart from the response stage; the classifier accepts a
# deny only as a connect-stage timeout (no SYN-ACK), reachability only as an
# established connection with the listener's answer, and proves nothing
# from a failed SSH or helper command or an unusable output.
v2_output_egress_helper="$KVM_DIR/lib/output-egress.py"

# Connects from the guest itself (locally generated traffic, OUTPUT) and
# keeps the probe's line, its stderr, and the SSH command's exit status.
v2_output_connect() {
    local name=$1 address=$2 port=$3 program rc=0
    program=$(python3 -I "$v2_output_egress_helper" program) \
        || die "the egress probe program is unavailable: $name"
    vm_ssh sudo python3 -I -c "$program" "$address" "$port" "$(scaled 3)" \
        >"$evidence/$name.json" 2>"$evidence/$name.stderr" || rc=$?
    printf '%s\n' "$rc" >"$evidence/$name.rc"
}

# Probes, then requires `expectation` (denied or reachable) to be proved.
v2_output_expect() {
    local expectation=$1 name=$2 address=$3 port=$4
    v2_output_connect "$name" "$address" "$port"
    python3 -I "$v2_output_egress_helper" classify "$expectation" "$evidence/$name.json" \
        "$(<"$evidence/$name.rc")" "$address" "$port" 2>"$evidence/$name.verdict" \
        || die "egress to $address:$port is not proved $expectation: $name ($(<"$evidence/$name.verdict"))"
}

v2_output_assert_reachable() {
    v2_output_expect reachable "$@"
}

# A drop on OUTPUT: the SYN never leaves, so the connect stage times out.
v2_output_assert_denied() {
    v2_output_expect denied "$@"
}

# What must hold while the deny is in force, and what must not change.
v2_output_probe_denied() {
    local name=$1
    v2_output_assert_denied "$name-denied" "$v2_output_denied" "$v2_output_port"
    v2_output_assert_reachable "$name-other-port" "$v2_output_denied" "$v2_output_other_port"
    v2_output_assert_reachable "$name-other-address" "$v2_output_other" "$v2_output_port"
    # Management over a new SSH connection (replies cross OUTPUT as
    # established traffic).
    vm_ssh true || die "SSH management did not keep working under the OUTPUT deny: $name"
}

v2_output_probe_open() {
    local name=$1
    v2_output_assert_reachable "$name-denied-port" "$v2_output_denied" "$v2_output_port"
    v2_output_assert_reachable "$name-other-port" "$v2_output_denied" "$v2_output_other_port"
    v2_output_assert_reachable "$name-other-address" "$v2_output_other" "$v2_output_port"
}

v2_output_plan() {
    local name=$1
    vm_ssh sudo manyfw discover --output /tmp/issue65-output-observation.json
    vm_ssh sudo cat /etc/resolv.conf >"$evidence/$name-resolv.conf" 2>&1 || true
    vm_ssh sudo /usr/local/bin/output-deny-bundle /tmp/issue65-output-observation.json \
        "$v2_output_denied/32" "53,$v2_output_port" >"$evidence/$name-input.json"
    vm_scp_to "$evidence/$name-input.json" /tmp/issue65-output-input.json
    vm_ssh sudo manyfw plan --input /tmp/issue65-output-input.json >"$evidence/$name-plan.json"
    python3 - "$evidence/$name-plan.json" "$v2_output_denied" <<'PY' \
        || die "the OUTPUT deny plan is not the expected one: $name"
import json, sys
plan = json.load(open(sys.argv[1], encoding="utf-8"))["plan"]
if plan["applicability"] != "Applicable":
    raise SystemExit(f"the OUTPUT deny plan is not applicable: {plan['applicability']}")
operations = plan["operations"]
rules = [op["EnsureRule"] for op in operations if "EnsureRule" in op]
if len(rules) != 1:
    raise SystemExit(f"expected one OUTPUT deny, got {rules!r}")
rule, = rules
expected = {"rule_id": "issue65-output-deny", "path": "output", "family": "ipv4",
            "action": "Deny", "source": {"Host": "self"},
            "destination_subnets": [f"{sys.argv[2]}/32"],
            "managed_resource": "manyfw-output-v4"}
for key, value in expected.items():
    if rule.get(key) != value:
        raise SystemExit(f"unexpected OUTPUT rule {key}: {rule.get(key)!r}")
states = sorted((s["path"], s["family"]) for s in
                (op["ConnectionState"] for op in operations if "ConnectionState" in op))
if ("output", "ipv4") not in states:
    raise SystemExit(f"no OUTPUT connection state: {states!r}")
if any(op["SetManagedDefault"]["path"] == "output"
       for op in operations if "SetManagedDefault" in op):
    raise SystemExit("default_action must never govern OUTPUT")
warnings = plan.get("output_warnings", [])
if not any(w["rule_id"] == "issue65-output-deny" and w["service"] == "dns" for w in warnings):
    raise SystemExit(f"the plan does not warn that the deny may cut DNS: {warnings!r}")
PY
    vm_scp_to "$evidence/$name-plan.json" "/tmp/issue65-plan-$name.json"
}

# The Apply output names the DNS cut, typed and in its warnings.
v2_output_assert_apply_warns() {
    local file=$1 name=$2
    python3 - "$file" <<'PY' || die "Apply did not report the DNS-cut warning: $name"
import json, sys
output = json.load(open(sys.argv[1], encoding="utf-8"))
typed = output.get("output_warnings", [])
if not any(w["rule_id"] == "issue65-output-deny" and w["service"] == "dns" for w in typed):
    raise SystemExit(f"no typed DNS warning: {typed!r}")
lines = output.get("warnings", [])
if not any("may cut DNS" in line for line in lines):
    raise SystemExit(f"no DNS warning line: {lines!r}")
if not any("The recovery path needs no network" in line for line in lines):
    raise SystemExit(f"no recovery note: {lines!r}")
if "OUTPUT" not in output.get("composition", ""):
    raise SystemExit(f"composition does not name OUTPUT: {output.get('composition')!r}")
PY
}

v2_output_assert_owned_layout() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "owned table lacks the schema v2 output layout: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
chains = [e["chain"] for e in entries if isinstance(e, dict) and "chain" in e]
output = [c for c in chains if c.get("name") == "output"]
if len(output) != 1 or output[0].get("hook") != "output" or output[0].get("prio") != -180 \
        or output[0].get("policy") != "accept":
    raise SystemExit(f"output chain missing or misplaced: {output!r}")
rules = [e["rule"]["comment"] for e in entries
         if isinstance(e, dict) and "rule" in e and e["rule"].get("chain") == "output"]
if rules[:2] != ["manyfw-output-exception-v1-established-related",
                 "manyfw-output-exception-v1-loopback"] or len(rules) != 3 \
        or not rules[2].startswith("manyfw-rule-v1-"):
    raise SystemExit(f"output chain rules are not the emitted layout: {rules!r}")
PY
}

v2_output_deny_scenario() {
    local name=v2-output-deny output transaction_id pending_id token
    seam3_begin v2_output_timeout_rollback "$name"
    issue51_setup_client_namespace
    v2_output_start_listener
    v2_output_probe_open "$name-before"
    v2_output_plan "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"

    # Timeout rollback: the unconfirmed deny is in force, then the deadline
    # restores the checkpoint (the confirmed v1 baseline) and egress.
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 30)
    save_apply "$name-pending-apply" "$output"
    v2_output_assert_apply_warns "$evidence/$name-pending-apply.json" "$name"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-pending.json"
    v2_output_assert_owned_layout "$evidence/$name-pending.json" "$name"
    v2_output_probe_denied "$name-pending"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-rolled-back.json" \
        || die "the timeout rollback did not restore the checkpoint exactly: $name"
    v2_output_probe_open "$name-after-rollback"
    mark v2_output_timeout_rollback Passed

    # Confirmed: the warning again, the deny in force before and after a
    # confirmation over a new SSH connection, foreign state untouched.
    current_stage=v2_output_deny_with_warning
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 60)
    save_apply "$name-apply" "$output"
    v2_output_assert_apply_warns "$evidence/$name-apply.json" "$name"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    v2_output_probe_denied "$name-unconfirmed"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_output_probe_denied "$name-confirmed"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    v2_output_assert_owned_layout "$evidence/$name-confirmed.json" "$name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "the OUTPUT deny Apply changed foreign nftables state: $name"
    mark v2_output_deny_with_warning Passed

    # The confirmed OUTPUT deny is now the checkpoint: a replacement (the
    # suite's v1 baseline plan, which has no output chain) left unconfirmed
    # lifts the deny while pending, and at its deadline the checkpoint,
    # output chain included, is restored exactly and the deny is in force
    # again (#65 stage-3 audit, item 12).
    current_stage=v2_output_checkpoint_rollback
    output=$(apply_plan /tmp/issue24-plan-v4.json 30)
    save_apply "$name-replacement-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-pending.json"
    python3 - "$evidence/$name-replacement-pending.json" <<'PY' \
        || die "the pending replacement still carries an output chain: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
if any(isinstance(e, dict) and e.get("chain", {}).get("name") == "output" for e in entries):
    raise SystemExit("output chain present while the replacement is pending")
PY
    v2_output_probe_open "$name-replacement-pending"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-confirmed.json" \
        "$evidence/$name-replacement-rolled-back.json" \
        || die "the rollback did not restore the checkpoint with its output chain exactly: $name"
    v2_output_assert_owned_layout "$evidence/$name-replacement-rolled-back.json" "$name"
    v2_output_probe_denied "$name-replacement-rolled-back"
    mark v2_output_checkpoint_rollback Passed

    # Back to the suite's confirmed v1 baseline plan: egress open again.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_output_probe_open "$name-after-baseline"
    v2_output_stop_listener || die "the output listener did not stop: $name"
    seam3_end
}
