# shellcheck shell=bash
# Schema v2 FORWARD scenarios (#65 stage 2) for production-recovery.sh.
# Sourced after lib/docker-forward.sh and lib/docker-forward-recovery.sh;
# relies on the suite's globals and helpers (evidence, vm_ssh, mark, die,
# apply_plan, confirm_apply, wait_state, reboot_guest, save_apply, ...) and on
# the seam3_* helpers, resolved when these functions run. Every mutation
# happens in the disposable guest; container addresses use the test-only
# subnet 172.31.66.0/24.
#
# A v2 policy with a deny default: the published service is allowed for the
# planned source only (a FORWARD allow under the v2 forward default), the
# harness's own SSH is allowed on INPUT, and every other inbound forwarded
# connection is dropped by the forward default. Container egress and
# container-to-container traffic arrive from the container bridge, which the
# forward default exempts, so they keep working.

v2_egress_port=18090
v2_listener_program='import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("198.18.51.2",18090))
s.listen()
while True:
 c,_=s.accept()
 c.sendall(b"egress\n")
 c.close()'

# The management peer and guest address SSH uses (QEMU user networking).
v2_management_address() {
    vm_ssh ip -j -4 route get 10.0.2.2 \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["prefsrc"])'
}
# Plans the v2 allow for the publication on HOST_PORT (default 18080; the
# wildcard scenario publishes 18082 on every address).
v2_plan_from_live_docker() {
    local mode=$1 evidence_name=$2 host_port=${3:-18080} management
    management=$(v2_management_address)
    [[ -n "$management" ]] || die "cannot resolve the guest's management address: $evidence_name"
    vm_ssh sudo manyfw discover --output /tmp/issue65-observation.json
    vm_ssh sudo /usr/local/bin/docker-forward-bundle \
        /tmp/issue65-observation.json issue51-web "$seam3_planned_source/32" "$mode" \
        "/tmp/$evidence_name-verified-dnat-rule.json" v2-allow 10.0.2.2/32 "$management" \
        "$host_port" >"$evidence/$evidence_name-input.json"
    vm_ssh sudo cat "/tmp/$evidence_name-verified-dnat-rule.json" \
        >"$evidence/$evidence_name-verified-dnat-rule.json"
    vm_scp_to "$evidence/$evidence_name-input.json" /tmp/issue65-planner-input.json
    vm_ssh sudo manyfw plan --input /tmp/issue65-planner-input.json \
        >"$evidence/$evidence_name-plan.json"
    python3 - "$evidence/$evidence_name-plan.json" "$host_port" <<'PY'
import json, re, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
host_port = int(sys.argv[2])
plan = bundle["plan"]
if plan["applicability"] != "Applicable":
    raise SystemExit(f"v2 planner input was not applicable: {plan['applicability']}")
operations = plan["operations"]
kinds = lambda name: [op[name] for op in operations if name in op]
forward = [rule for rule in kinds("EnsureRule") if rule["path"] == "forward"]
if len(forward) != 1:
    raise SystemExit(f"expected one FORWARD allow, got {forward!r}")
allow, = forward
expected = {"action": "Allow", "publication": "Nat", "host_port": host_port,
            "container_port": 8080, "requires_conntrack": True}
for key, value in expected.items():
    if allow.get(key) != value:
        raise SystemExit(f"unexpected FORWARD allow {key}: {allow.get(key)!r}")
bridges = [interface["Exact"] for interface in allow.get("destination_interfaces", [])]
# The default network's bridge for the wildcard publication; a user-defined
# network's otherwise.
expected_prefix = "docker0" if host_port != 18080 else "br-"
if len(bridges) != 1 or not bridges[0].startswith(expected_prefix):
    raise SystemExit(f"FORWARD allow does not name the container's bridge: {bridges!r}")
# Its domain is the verified DNAT's: Docker excludes the container's bridge as
# ingress, and so does the allow.
if allow.get("excluded_source_interfaces") != bridges:
    raise SystemExit(
        f"FORWARD allow does not exclude its DNAT's ingress bridge: {allow.get('excluded_source_interfaces')!r}")
# Docker's bridges are exempted by name form, binding no link index: a bridge
# Docker named (br- and twelve hex digits) is covered without being listed.
by_form = re.fullmatch(r"br-[0-9a-f]{12}", bridges[0]) is not None
exemptions = kinds("ForwardIngressExemption")
if len(exemptions) != 2 or any(
        e.get("docker_bridges") is not True or e.get("bridge_links")
        or not {"lo", "docker0"} <= set(e["interfaces"])
        or not (by_form or bridges[0] in e["interfaces"])
        for e in exemptions):
    raise SystemExit(f"forward default exemption lacks lo or does not cover the container bridge: {exemptions!r}")
defaults = [d for d in kinds("SetManagedDefault") if d["path"] == "forward"]
if sorted(d["family"] for d in defaults) != ["ipv4", "ipv6"] or any(d["action"] != "Deny" for d in defaults):
    raise SystemExit(f"expected a FORWARD deny default per family: {defaults!r}")
states = sorted((s["path"], s["family"]) for s in kinds("ConnectionState"))
if ("forward", "ipv4") not in states or ("input", "ipv4") not in states:
    raise SystemExit(f"connection state missing: {states!r}")
PY
    vm_scp_to "$evidence/$evidence_name-plan.json" "/tmp/issue65-plan-$evidence_name.json"
}
# The peer carries its own ManyFW identity: the guest is a fully identified
# Docker host, as discovery requires before a plan that consumes Docker
# (KVM run 47427430224: an unlabelled peer made discovery Partial).
v2_start_peer() {
    local network=$1 address=$2 name=$3
    vm_ssh sudo docker run --detach --restart=no --name issue65-peer \
        --label com.manyfw.service-id=issue65-peer \
        --network "$network" --ip "$address" python:3.12-alpine sleep infinity \
        >"$evidence/$name-peer-id.txt"
}
v2_listener_pid=/run/manyfw-issue24/issue65-egress.pid
# Stops the listener this library started, by its recorded PID, only while
# that PID still runs the listener (never by a pattern, which would also
# match the stopping shell's own command line).
v2_stop_egress_listener() {
    vm_ssh sudo bash -c 'pid_file=$1
[[ -s "$pid_file" ]] || exit 0
pid=$(<"$pid_file")
if [[ "$pid" =~ ^[0-9]+$ ]] && tr "\0" " " <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "issue65-egress-listener"; then
    kill "$pid"
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then echo "egress listener $pid did not stop" >&2; exit 1; fi
fi
rm -f "$pid_file"' _ "$v2_listener_pid"
}
# Starts the listener in the client namespace, records its PID, and waits
# until it accepts connections.
v2_start_egress_listener() {
    v2_stop_egress_listener || die "a previous egress listener did not stop"
    vm_ssh sudo bash -c 'nohup ip netns exec issue51-client python3 -c "$1" issue65-egress-listener >/run/manyfw-issue24/issue65-egress.log 2>&1 </dev/null &
echo "$!" >"$2"' _ "$v2_listener_program" "$v2_listener_pid"
    local ready=no
    for _ in $(seq 1 "$(scaled 10)"); do
        if vm_ssh sudo ip netns exec issue51-client python3 -c \
            "import socket; socket.create_connection(('$seam3_planned_source',$v2_egress_port),1).close()" \
            >/dev/null 2>&1; then
            ready=yes
            break
        fi
        sleep 1
    done
    if [[ "$ready" != yes ]]; then
        vm_ssh sudo cat /run/manyfw-issue24/issue65-egress.log >"$evidence/issue65-egress-listener.log" 2>&1 || true
        die "the egress listener did not accept connections"
    fi
}
# Container egress: the container opens a connection to the client namespace
# (through its bridge, FORWARD, and Docker's masquerade).
v2_assert_egress() {
    local name=$1
    vm_ssh sudo docker exec issue51-forward python3 -c \
        "import socket; c=socket.create_connection(('$seam3_planned_source',$v2_egress_port),5); assert c.recv(16)==b'egress\\n'" \
        >"$evidence/$name.txt" 2>&1 \
        || die "container egress did not work: $name"
}
# Container to container on the same network (bridged, FORWARD with
# br_netfilter): the peer reaches the service container directly.
v2_assert_container_to_container() {
    local name=$1 address=$2
    vm_ssh sudo docker exec issue65-peer python3 -c \
        "import socket; c=socket.create_connection(('$address',8080),5); c.sendall(b'x\\n'); assert c.recv(16)==b'reply\\n'" \
        >"$evidence/$name.txt" 2>&1 \
        || die "container-to-container traffic did not work: $name"
}
v2_assert_owned_layout() {
    local snapshot=$1 bridge=$2 name=$3
    python3 - "$snapshot" "$bridge" <<'PY' || die "owned table lacks the schema v2 forward layout: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
rules = [e["rule"] for e in entries if isinstance(e, dict) and "rule" in e]
forward = [r["comment"] for r in rules if r.get("chain") == "forward"]
if forward[:2] != ["manyfw-forward-exception-v1-established-related",
                   "manyfw-forward-exception-v2-invalid"]:
    raise SystemExit(f"forward chain does not start with its connection state: {forward!r}")
if not any(c.startswith("manyfw-exemption-v2-") for c in forward):
    raise SystemExit("forward chain has no ingress exemption")
if not any(c.startswith("manyfw-default-v1-") for c in forward):
    raise SystemExit("forward chain has no default")
if sys.argv[2] not in json.dumps(rules):
    raise SystemExit("owned rules do not name the container bridge")
PY
}
v2_container_bridge() {
    python3 - "$1" <<'PY'
import json, sys
plan = json.load(open(sys.argv[1], encoding="utf-8"))["plan"]
for operation in plan["operations"]:
    rule = operation.get("EnsureRule")
    if rule and rule["path"] == "forward":
        print(rule["destination_interfaces"][0]["Exact"])
        break
PY
}
v2_probe_policy() {
    local name=$1
    seam3_probe "$name-planned-reachable" reachable "$seam3_planned_source" \
        || die "the v2 FORWARD allow did not admit the planned source: $name"
    seam3_probe "$name-outside-dropped" dropped "$seam3_outside_source" \
        || die "the v2 forward default did not close the published port for another source: $name"
}

v2_trace_pid=/run/manyfw-issue24/issue65-trace.pid
v2_trace_log=/run/manyfw-issue24/issue65-trace.log
# The guest's bridge netfilter, recorded for each Docker mode: whether
# br_netfilter is loaded and both bridge-nf-call sysctls (absent without the
# module). Prints `on` when bridged IPv4 traffic crosses the IP hooks
# (bridge-nf-call-iptables is 1), `off` otherwise. ManyFW assumes neither.
v2_bridge_netfilter() {
    local name=$1
    vm_ssh sudo bash -c 'loaded=no
[[ -d /sys/module/br_netfilter ]] && loaded=yes
v4=absent
[[ -r /proc/sys/net/bridge/bridge-nf-call-iptables ]] && v4=$(</proc/sys/net/bridge/bridge-nf-call-iptables)
v6=absent
[[ -r /proc/sys/net/bridge/bridge-nf-call-ip6tables ]] && v6=$(</proc/sys/net/bridge/bridge-nf-call-ip6tables)
printf "br_netfilter_loaded=%s\nbridge_nf_call_iptables=%s\nbridge_nf_call_ip6tables=%s\n" "$loaded" "$v4" "$v6"' \
        >"$evidence/$name-bridge-netfilter.txt" \
        || die "cannot read the guest's bridge netfilter state: $name"
    if grep -qx 'bridge_nf_call_iptables=1' "$evidence/$name-bridge-netfilter.txt"; then
        printf 'on\n'
    else
        printf 'off\n'
    fi
}

# Hook traversal, evidenced (not only connectivity), per probe: a
# harness-only table marks each probe's own packet tuple with nftrace (the
# published connection from the planned source, the container's egress to the
# planned source's listener, the peer's connection to the service container),
# `nft monitor trace` records the chains and rules each traced packet
# crosses, and evidence/check-hook-trace.py associates every trace with its
# probe by tuple and requires that probe's own ManyFW FORWARD verdict: the
# allow rule for the published service, and the exemption arriving on the
# container bridge for egress (routed, so always through the IP hooks).
# Container-to-container traffic on one bridge crosses the IP hooks only with
# bridge netfilter on, which ManyFW does not assume (Docker in native
# nftables mode does not load br_netfilter; KVM run 47433417009): with it on
# the exemption must accept the peer's probe; with it off a connected probe
# without a trace is recorded as delivered on the bridge, not routed through
# IP hooks. The table is removed before any later Apply: its nftrace
# statements would be unreadable to the conflict analysis.
v2_trace_hook_traversal() {
    local name=$1 bridge=$2 address=$3 peer=$4 bridge_netfilter
    vm_ssh sudo nft -f - <<TRACE
add table inet issue65_trace
add chain inet issue65_trace pre { type filter hook prerouting priority -500; policy accept; }
add rule inet issue65_trace pre ip saddr $seam3_planned_source tcp dport 18080 meta nftrace set 1
add rule inet issue65_trace pre ip saddr $address ip daddr $seam3_planned_source tcp dport $v2_egress_port meta nftrace set 1
add rule inet issue65_trace pre ip saddr $peer ip daddr $address tcp dport 8080 meta nftrace set 1
TRACE
    vm_ssh sudo bash -c 'nohup timeout 60 nft monitor trace >"$1" 2>&1 </dev/null &
echo "$!" >"$2"' _ "$v2_trace_log" "$v2_trace_pid"
    sleep 1
    seam3_probe "$name-traced-planned-reachable" reachable "$seam3_planned_source" \
        || die "the traced published probe was not admitted: $name"
    v2_assert_egress "$name-traced-egress"
    # The peer's probe must connect (it dies here otherwise); whether it
    # crossed the IP hooks depends on the guest's bridge netfilter.
    v2_assert_container_to_container "$name-traced-c2c" "$address"
    bridge_netfilter=$(v2_bridge_netfilter "$name")
    sleep 1
    vm_ssh sudo bash -c 'pid=$(<"$1"); if [[ "$pid" =~ ^[0-9]+$ ]] && tr "\0" " " <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "nft monitor trace"; then kill "$pid"; fi; rm -f "$1"' \
        _ "$v2_trace_pid" || true
    vm_ssh sudo cat "$v2_trace_log" >"$evidence/$name-hook-trace.txt"
    vm_ssh sudo nft delete table inet issue65_trace
    python3 -B "$KVM_DIR/evidence/check-hook-trace.py" "$evidence/$name-hook-trace.txt" \
        "$bridge" "$seam3_planned_source" "$address" "$peer" \
        "--bridge-netfilter=$bridge_netfilter" --peer-connected=yes \
        >"$evidence/$name-hook-trace-check.txt" 2>&1 \
        || die "the trace does not show ManyFW's FORWARD chain deciding each probe: $name ($(cat "$evidence/$name-hook-trace-check.txt"))"
    if vm_ssh sudo nft list table inet issue65_trace >/dev/null 2>&1; then
        die "the harness trace table was not removed: $name"
    fi
}

v2_wildcard_port=18082
# The address a container got on the default `bridge` network (docker0).
v2_default_bridge_address() {
    local container=$1 name=$2 observed=""
    for _ in $(seq 1 "$(scaled 20)"); do
        observed=$(vm_ssh sudo docker inspect --format \
            '{{if .State.Running}}{{.NetworkSettings.Networks.bridge.IPAddress}}{{end}}' \
            "$container" 2>/dev/null || true)
        [[ "$observed" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && break
        sleep 1
    done
    printf '%s\n' "$observed" >"$evidence/$name-$container-address.txt"
    [[ "$observed" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || die "$container has no address on the default bridge: $name"
    printf '%s\n' "$observed"
}

# #65 stage-2 Opus audit, wildcard allows (`docker run -p 18082:8080`, no host
# address): the service publishes on every address from the default bridge,
# whose Docker DNAT excludes docker0 as ingress. The v2 allow (deny default)
# excludes docker0 too: it admits the planned source, while a peer container
# on docker0 connecting to the published port is never accepted by it (the
# trace shows what decides that connection instead).
v2_wildcard_allow_scenario() {
    local mode=$1 name="v2-wildcard-allow-$1" output transaction_id token address peer gateway
    seam3_begin "v2_wildcard_docker_allow_$mode" "$name"
    issue51_setup_client_namespace
    vm_ssh sudo docker run --detach --restart=no --name issue51-forward \
        --label com.manyfw.service-id=issue51-web \
        --publish "$v2_wildcard_port:8080" python:3.12-alpine \
        python3 -u -c "$seam3_container_program" >"$evidence/$name-container-id.txt"
    vm_ssh sudo docker run --detach --restart=no --name issue65-peer \
        --label com.manyfw.service-id=issue65-peer \
        python:3.12-alpine sleep infinity >"$evidence/$name-peer-id.txt"
    address=$(v2_default_bridge_address issue51-forward "$name")
    peer=$(v2_default_bridge_address issue65-peer "$name")
    # Recorded for the mode; the peer here reaches a host address, which
    # crosses the IP hooks either way.
    v2_bridge_netfilter "$name" >/dev/null
    gateway=$(vm_ssh sudo docker network inspect bridge \
        --format '{{(index .IPAM.Config 0).Gateway}}')
    [[ "$gateway" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || die "the default bridge has no gateway address: $name"
    vm_ssh sudo /usr/local/bin/issue51-forward-probe reachable \
        "$seam3_published_address" "$seam3_planned_source" "$(scaled 30)" "$v2_wildcard_port" \
        >"$evidence/$name-before-reachable.json" \
        || die "the wildcard publication is unreachable before Apply: $name"
    v2_plan_from_live_docker "$mode" "$name" "$v2_wildcard_port"
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 60)
    save_apply "$name-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    python3 - "$evidence/$name-confirmed.json" <<'PY' \
        || die "the applied allow does not exclude docker0 as ingress: $name"
import json, sys
rules = [e["rule"] for e in json.load(open(sys.argv[1], encoding="utf-8"))["nftables"]
         if isinstance(e, dict) and "rule" in e]
if not any(r.get("chain") == "forward"
           and {"match": {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": "docker0"}}
           in r.get("expr", []) for r in rules):
    raise SystemExit("no forward rule excludes docker0")
PY
    vm_ssh sudo /usr/local/bin/issue51-forward-probe reachable \
        "$seam3_published_address" "$seam3_planned_source" "$(scaled 30)" "$v2_wildcard_port" \
        >"$evidence/$name-planned-reachable.json" \
        || die "the wildcard v2 allow did not admit the planned source: $name"
    vm_ssh sudo /usr/local/bin/issue51-forward-probe dropped \
        "$seam3_published_address" "$seam3_outside_source" "$v2_wildcard_port" \
        >"$evidence/$name-outside-dropped.json" \
        || die "the forward default did not close the wildcard publication for another source: $name"
    # The trace: the planned source's connection, and the docker0 peer's
    # connection to the published port on the host's docker0 address.
    vm_ssh sudo nft -f - <<TRACE
add table inet issue65_trace
add chain inet issue65_trace pre { type filter hook prerouting priority -500; policy accept; }
add rule inet issue65_trace pre ip saddr $seam3_planned_source tcp dport $v2_wildcard_port meta nftrace set 1
add rule inet issue65_trace pre ip saddr $peer tcp dport $v2_wildcard_port meta nftrace set 1
TRACE
    vm_ssh sudo bash -c 'nohup timeout 60 nft monitor trace >"$1" 2>&1 </dev/null &
echo "$!" >"$2"' _ "$v2_trace_log" "$v2_trace_pid"
    sleep 1
    vm_ssh sudo /usr/local/bin/issue51-forward-probe reachable \
        "$seam3_published_address" "$seam3_planned_source" "$(scaled 30)" "$v2_wildcard_port" \
        >"$evidence/$name-traced-planned-reachable.json" \
        || die "the traced wildcard probe was not admitted: $name"
    # Whether the peer's connection succeeds is not this scenario's claim
    # (the INPUT default decides a connection Docker did not translate);
    # only that the ManyFW allow never accepts it.
    vm_ssh sudo docker exec issue65-peer python3 -c \
        "import socket
try:
    socket.create_connection(('$gateway',$v2_wildcard_port),3).close(); print('connected')
except OSError as error:
    print(type(error).__name__)" >"$evidence/$name-excluded-peer.txt" 2>&1 || true
    sleep 1
    vm_ssh sudo bash -c 'pid=$(<"$1"); if [[ "$pid" =~ ^[0-9]+$ ]] && tr "\0" " " <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "nft monitor trace"; then kill "$pid"; fi; rm -f "$1"' \
        _ "$v2_trace_pid" || true
    vm_ssh sudo cat "$v2_trace_log" >"$evidence/$name-hook-trace.txt"
    vm_ssh sudo nft delete table inet issue65_trace
    python3 -B "$KVM_DIR/evidence/check-hook-trace.py" --wildcard "$evidence/$name-hook-trace.txt" \
        "$seam3_planned_source" "$peer" "$v2_wildcard_port" \
        >"$evidence/$name-hook-trace-check.txt" 2>&1 \
        || die "the trace does not show the wildcard allow excluding docker0: $name ($(cat "$evidence/$name-hook-trace-check.txt"))"
    printf 'service=%s\npeer=%s\ngateway=%s\n' "$address" "$peer" "$gateway" \
        >"$evidence/$name-addresses.txt"
    mark "v2_wildcard_docker_allow_$mode" Passed
    vm_ssh sudo docker rm --force issue65-peer issue51-forward >/dev/null
    # Back to the suite's confirmed v1 baseline plan.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    issue51_clear_owned_forward_drops
    seam3_end
}

v2_forward_default_scenario() {
    local mode=$1 name="v2-forward-default-$1" network="v2-fd-$1"
    local address=172.31.66.10 peer=172.31.66.11 output transaction_id token bridge
    local pending_id old_boot new_boot
    seam3_begin "v2_forward_default_docker_allow_$mode" "$name"
    issue51_setup_client_namespace
    seam3_start_container "$network" 172.31.66.0/24 "$address" "$name"
    v2_start_peer "$network" "$peer" "$name"
    v2_start_egress_listener
    # Positive controls before Apply.
    seam3_probe "$name-before-planned-reachable" reachable "$seam3_planned_source" \
        || die "published port unreachable before Apply: $name"
    seam3_probe "$name-before-outside-reachable" reachable "$seam3_outside_source" \
        || die "published port unreachable for the outside source before Apply: $name"
    v2_assert_egress "$name-before-egress"
    v2_assert_container_to_container "$name-before-c2c" "$address"

    v2_plan_from_live_docker "$mode" "$name"
    bridge=$(v2_container_bridge "$evidence/$name-plan.json")
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name" before
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 60)
    save_apply "$name-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    # Effective before confirmation, reached over a new SSH connection.
    v2_probe_policy "$name-pending"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_probe_policy "$name-confirmed"
    v2_assert_egress "$name-confirmed-egress"
    v2_assert_container_to_container "$name-confirmed-c2c" "$address"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    v2_assert_owned_layout "$evidence/$name-confirmed.json" "$bridge" "$name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "the v2 Apply changed foreign nftables state: $name"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    v2_trace_hook_traversal "$name" "$bridge" "$address" "$peer"
    mark "v2_forward_default_docker_allow_$mode" Passed

    # Forward-chain rollback: an unconfirmed v1 plan replaces the confirmed v2
    # table and rolls back at its deadline to exactly that v2 table, which is
    # effective again.
    current_stage="v2_forward_default_rollback_$mode"
    output=$(apply_plan /tmp/issue24-plan-v4.json 30)
    save_apply "$name-replacement-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replaced.json"
    seam3_assert_owned_tables_differ "$evidence/$name-confirmed.json" \
        "$evidence/$name-replaced.json" \
        "the replacement Apply did not change the owned table; the rollback would be vacuous: $name"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-confirmed.json" \
        "$evidence/$name-rolled-back.json" \
        || die "the rollback did not restore the v2 forward chain exactly: $name"
    v2_probe_policy "$name-after-rollback"
    v2_assert_egress "$name-after-rollback-egress"
    mark "v2_forward_default_rollback_$mode" Passed

    # Reboot during a pending Apply: recovery restores the v2 checkpoint,
    # forward chain included, and it is effective once Docker is back.
    current_stage="v2_forward_default_reboot_restore_$mode"
    output=$(apply_plan /tmp/issue24-plan-v4.json 300)
    save_apply "$name-pending-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    old_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    reboot_guest
    new_boot=$(vm_ssh sudo cat /proc/sys/kernel/random/boot_id)
    [[ "$old_boot" != "$new_boot" ]] || die "v2 reboot restore did not change boot ID: $name"
    printf '%s\n%s\n' "$old_boot" "$new_boot" >"$evidence/$name-boot-ids.txt"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_capture_record "$pending_id" "$evidence/$name-record.json"
    seam3_owned_table_snapshot "$evidence/$name-after-reboot.json"
    assert_same_json_ignoring_counters "$evidence/$name-confirmed.json" \
        "$evidence/$name-after-reboot.json" \
        || die "reboot recovery did not exactly restore the v2 checkpoint: $name"
    issue51_setup_client_namespace
    seam3_reapply_native_forward_baseline
    local docker_ready=no
    for _ in $(seq 1 "$(scaled 60)"); do
        if vm_ssh sudo docker info >/dev/null 2>&1; then docker_ready=yes; break; fi
        sleep 1
    done
    if [[ "$docker_ready" != yes ]]; then
        seam3_capture_docker_diagnostics "$name"
        die "Docker daemon did not become ready after reboot: $name"
    fi
    vm_ssh sudo docker start issue51-forward issue65-peer \
        >"$evidence/$name-docker-start-after-reboot.txt" 2>&1 \
        || { seam3_capture_docker_diagnostics "$name"; die "Docker could not restart the containers after reboot: $name"; }
    seam3_wait_container_address "$network" "$address" "$name-after-reboot"
    v2_start_egress_listener
    v2_probe_policy "$name-after-reboot"
    v2_assert_egress "$name-after-reboot-egress"
    v2_assert_container_to_container "$name-after-reboot-c2c" "$address"
    mark "v2_forward_default_reboot_restore_$mode" Passed

    v2_stop_egress_listener || die "the egress listener did not stop: $name"
    vm_ssh sudo docker rm --force issue65-peer >/dev/null
    seam3_remove_container "$network"
    # Later scenarios must not start under this v2 table (its INPUT and
    # FORWARD defaults): return to the suite's confirmed v1 baseline plan.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    issue51_clear_owned_forward_drops
    seam3_end
}
