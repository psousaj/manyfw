# shellcheck shell=bash
# Docker FORWARD drop scenarios (#51) for production-recovery.sh.
# Sourced by that suite; relies on its globals (evidence, current_stage, ...)
# and helpers (vm_ssh, mark, save_status, assert_foreign_rules_preserved, ...),
# which are resolved when these functions are called, not when sourced.

issue51_collect_failure_diagnostics() {
    local name=$1
    if [[ -n "$issue51_capture_pid" ]]; then
        vm_ssh sudo bash -c \
            'if [[ -s "$1" ]]; then pid=$(cat "$1"); kill -INT "$pid" 2>/dev/null || true; for _ in $(seq 1 30); do state=$(ps -o stat= -p "$pid" || true); [[ -z "$state" || "$state" == Z* ]] && exit 0; sleep 0.1; done; kill -TERM "$pid" 2>/dev/null || true; for _ in $(seq 1 20); do state=$(ps -o stat= -p "$pid" || true); [[ -z "$state" || "$state" == Z* ]] && exit 0; sleep 0.1; done; kill -KILL "$pid" 2>/dev/null || true; exit 1; fi' \
            _ "$issue51_capture_pid" >/dev/null 2>&1 || true
        if [[ ! -e "$evidence/$name-packet-capture.log" ]]; then
            capture_remote_evidence "$issue51_capture_log" \
                "$evidence/$name-packet-capture.log" || true
        fi
    fi
    if [[ ! -e "$evidence/$name-container-inspect.json" ]]; then
        vm_ssh sudo docker inspect issue51-forward \
            >"$evidence/$name-container-inspect.json" 2>&1 || true
    fi
    if [[ ! -e "$evidence/$name-container.log" ]]; then
        vm_ssh sudo docker logs issue51-forward \
            >"$evidence/$name-container.log" 2>&1 || true
    fi
    if [[ ! -e "$evidence/$name-network-state.txt" ]]; then
        vm_ssh sudo bash -c \
            'ip -details address; ip route; ip -6 route; ip netns exec issue51-client ip -details address; ip netns exec issue51-client ip route; ip netns exec issue51-client ip -6 route' \
            >"$evidence/$name-network-state.txt" 2>&1 || true
    fi
    if [[ ! -e "$evidence/$name-ruleset-on-failure.txt" ]]; then
        vm_ssh sudo nft -a list ruleset \
            >"$evidence/$name-ruleset-on-failure.txt" 2>&1 || true
    fi
    if [[ ! -e "$evidence/$name-conntrack.txt" ]]; then
        vm_ssh sudo conntrack -L -p tcp \
            >"$evidence/$name-conntrack.txt" 2>&1 || true
    fi
}
issue51_setup_client_namespace() {
    # Docker requires forwarding enabled before creating an IPv6-enabled bridge.
    # Set this explicitly in the disposable guest, including after test reboots.
    vm_ssh sudo sysctl -w net.ipv6.conf.all.forwarding=1 \
        net.ipv6.conf.default.forwarding=1 >/dev/null
    vm_ssh sudo ip netns delete issue51-client >/dev/null 2>&1 || true
    vm_ssh sudo ip link delete mfw-host >/dev/null 2>&1 || true
    vm_ssh sudo ip netns add issue51-client
    vm_ssh sudo ip link add mfw-host type veth peer name mfw-peer
    vm_ssh sudo ip link set mfw-peer netns issue51-client
    vm_ssh sudo ip address add 198.18.51.1/24 dev mfw-host
    # Docker binds published IPv6 ports immediately after the veth is raised;
    # skip DAD so the test endpoint is usable before the container is started.
    vm_ssh sudo ip -6 address add 2001:db8:51::1/64 dev mfw-host nodad
    vm_ssh sudo ip link set mfw-host up
    vm_ssh sudo ip -n issue51-client address add 198.18.51.2/24 dev mfw-peer
    vm_ssh sudo ip -n issue51-client address add 198.18.51.3/24 dev mfw-peer
    vm_ssh sudo ip -n issue51-client -6 address add 2001:db8:51::2/64 dev mfw-peer nodad
    vm_ssh sudo ip -n issue51-client -6 address add 2001:db8:51::3/64 dev mfw-peer nodad
    vm_ssh sudo ip -n issue51-client link set lo up
    vm_ssh sudo ip -n issue51-client link set mfw-peer up
}
issue51_start_container() {
    local network=$1
    vm_ssh sudo docker network create --ipv6 --subnet fd00:51:1::/64 \
        "$network" >"$evidence/$network-id.txt"
    vm_ssh sudo docker run --detach --restart=no --name issue51-forward \
        --label com.manyfw.service-id=issue51-web \
        --network "$network" --publish 198.18.51.1:18080:8080 \
        --publish '[2001:db8:51::1]:18080:8080' python:3.12-alpine \
        python3 -u -c 'import socket
s=socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0)
s.bind(("::",8080))
s.listen()
while True:
 c,_=s.accept()
 with c:
  pending=bytearray()
  while True:
   data=c.recv(1024)
   if not data: break
   pending.extend(data)
   while b"\n" in pending:
    _, _, pending = pending.partition(b"\n")
    c.sendall(b"reply\n")' \
        >"$evidence/$network-container-id.txt"
}
issue51_stop_container() {
    local network=$1
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    vm_ssh sudo docker network rm "$network" >/dev/null
}
# Optional fourth argument: the planned source CIDR (default: the family's
# planned test source).
issue51_plan_from_live_docker() {
    local mode=$1 evidence_name=$2 family=${3:-ipv4} source=${4:-}
    if [[ -n "$source" ]]; then
        :
    elif [[ "$family" == ipv6 ]]; then
        source=2001:db8:51::2/128
    else
        source=198.18.51.2/32
    fi
    vm_ssh sudo manyfw discover --output /tmp/issue51-observation.json
    vm_ssh sudo /usr/local/bin/docker-forward-bundle \
        /tmp/issue51-observation.json issue51-web "$source" "$mode" \
        "/tmp/$evidence_name-verified-dnat-rule.json" \
        >"$evidence/$evidence_name-input.json"
    vm_ssh sudo cat "/tmp/$evidence_name-verified-dnat-rule.json" \
        >"$evidence/$evidence_name-verified-dnat-rule.json"
    vm_scp_to "$evidence/$evidence_name-input.json" /tmp/issue51-planner-input.json
    vm_ssh sudo manyfw plan --diagnostic-input /tmp/issue51-planner-input.json \
        >"$evidence/$evidence_name-plan.json"
    python3 - "$evidence/$evidence_name-plan.json" "$mode" "$family" "$source" <<'PY'
import json, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
plan = bundle["plan"]
if plan["applicability"] != "Applicable":
    raise SystemExit(f"live Docker planner input was not applicable: {plan['applicability']}")
rules = [op["EnsureRule"] for op in plan["operations"] if "EnsureRule" in op]
if len(rules) != 1:
    raise SystemExit(f"expected one explicit Docker drop, got {len(rules)}")
rule, = rules
expected = {
    "path": "forward", "family": sys.argv[3], "action": "Deny",
    "publication": "Nat", "host_port": 18080, "container_port": 8080,
    "requires_conntrack": True, "requires_dnat_original_destination": False,
}
for key, value in expected.items():
    if rule.get(key) != value:
        raise SystemExit(f"unexpected FORWARD operation {key}: {rule.get(key)!r}")
expected_source = {"Cidr": sys.argv[4]}
if rule.get("source") != expected_source:
    raise SystemExit(f"FORWARD source selector broadened or changed: {rule.get('source')!r}")
if rule.get("source_subnets") != [sys.argv[4]]:
    raise SystemExit(
        f"FORWARD source subnet scope broadened or changed: {rule.get('source_subnets')!r}"
    )
if rule["destination"] != {"Docker": "issue51-web"} or not rule["container_targets"]:
    raise SystemExit("FORWARD rule lost stable Docker identity or live target addresses")
docker_mode_explanation = {
    "iptables": "Docker firewall mode is iptables",
    "nftables": "Docker firewall mode is native nftables",
}[sys.argv[2]]
if not any(docker_mode_explanation in explanation for explanation in plan["explanations"]):
    raise SystemExit("plan omitted the observed Docker firewall-mode explanation")
PY
    vm_scp_to "$evidence/$evidence_name-plan.json" "/tmp/issue51-plan-$evidence_name.json"
}
# Runs the guest packet scenario. Apply and its confirmation are two SSH
# connections, because `manyfw confirm` refuses the one that ran Apply: the
# scenario asserts that refusal, keeps its packet client alive, and waits for
# the `--confirm` call below.
issue51_run_forward_packet() {
    local plan=$1 address=$2 planned_source=$3 outside_source=$4
    local result=$5 errors=$6 confirmation=$7
    local handoff=/run/manyfw-issue24/packet-confirm.json
    local attempt session status=0 confirm_status=0
    vm_ssh sudo rm -f "$handoff"
    vm_ssh sudo /usr/local/bin/issue51-forward-packet \
        "$plan" "$address" "$planned_source" "$outside_source" \
        >"$result" 2>"$errors" &
    session=$!
    for attempt in $(seq 1 "$(scaled 180)"); do
        if vm_ssh sudo test -s "$handoff"; then
            vm_ssh sudo /usr/local/bin/issue51-forward-packet --confirm \
                >"$confirmation" 2>&1 || confirm_status=$?
            break
        fi
        kill -0 "$session" 2>/dev/null || break
        sleep 1
    done
    wait "$session" || status=$?
    [[ $status != 0 ]] || status=$confirm_status
    return "$status"
}
issue51_apply_forward_packet_plan() {
    local mode=$1 name=$2 family=${3:-ipv4}
    local address=198.18.51.1 planned_source=198.18.51.2 outside_source=198.18.51.3
    local capture_log="/run/manyfw-issue24/$name-packet-capture.log"
    local capture_pid="/run/manyfw-issue24/$name-packet-capture.pid"
    local packet_status=0 capture_stop_status=0 capture_complete=0
    if [[ "$family" == ipv6 ]]; then
        address=2001:db8:51::1
        planned_source=2001:db8:51::2
        outside_source=2001:db8:51::3
    fi
    issue51_plan_from_live_docker "$mode" "$name" "$family"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"
    if [[ "$mode" == nftables ]]; then
        vm_ssh sudo bash -c \
            'set -euo pipefail; rm -f "$1" "$2"; nohup tcpdump -ni any -nn -l "tcp port 18080 or tcp port 8080" >"$1" 2>&1 </dev/null & pid=$!; printf "%s\n" "$pid" >"$2"; for _ in $(seq 1 "$3"); do kill -0 "$pid" 2>/dev/null || { cat "$1"; exit 1; }; grep -F "listening on" "$1" >/dev/null && exit 0; sleep 0.1; done; cat "$1"; exit 1' \
            _ "$capture_log" "$capture_pid" "$(scaled 30)"
    fi
    set +e
    issue51_run_forward_packet \
        "/tmp/issue51-plan-$name.json" "$address" "$planned_source" "$outside_source" \
        "$evidence/$name-packet-result.json" "$evidence/$name-packet-error.txt" \
        "$evidence/$name-packet-confirm.txt"
    packet_status=$?
    set -e
    if [[ "$mode" == nftables ]]; then
        vm_ssh sudo bash -c \
            'set -euo pipefail; pid=$(cat "$1"); kill -INT "$pid"; for _ in $(seq 1 30); do state=$(ps -o stat= -p "$pid" || true); [[ -z "$state" || "$state" == Z* ]] && exit 0; sleep 0.1; done; kill -TERM "$pid" 2>/dev/null || true; for _ in $(seq 1 20); do state=$(ps -o stat= -p "$pid" || true); [[ -z "$state" || "$state" == Z* ]] && exit 0; sleep 0.1; done; kill -KILL "$pid" 2>/dev/null || true; exit 1' \
            _ "$capture_pid" >/dev/null 2>&1 || capture_stop_status=$?
        if capture_remote_evidence "$capture_log" "$evidence/$name-packet-capture.log"; then
            grep -F 'packets captured' "$evidence/$name-packet-capture.log" >/dev/null \
                && capture_complete=1
        fi
        if [[ "$capture_stop_status" -ne 0 || "$capture_complete" != 1 ]]; then
            printf 'tcpdump did not produce a finalized capture (stop_status=%s)\n' \
                "$capture_stop_status" >"$evidence/$name-packet-capture-error.txt"
            [[ "$packet_status" -ne 0 ]] || return 1
        fi
        if [[ "$packet_status" -ne 0 ]]; then
            vm_ssh sudo docker inspect issue51-forward \
                >"$evidence/$name-container-inspect.json" 2>&1 || true
            vm_ssh sudo docker logs issue51-forward \
                >"$evidence/$name-container.log" 2>&1 || true
            vm_ssh sudo bash -c \
                'ip -details address; ip route; ip -6 route; ip netns exec issue51-client ip -details address; ip netns exec issue51-client ip route; ip netns exec issue51-client ip -6 route' \
                >"$evidence/$name-network-state.txt" 2>&1 || true
            vm_ssh sudo nft -a list ruleset \
                >"$evidence/$name-ruleset-on-failure.txt" 2>&1 || true
            vm_ssh sudo bash -c \
                'if command -v conntrack >/dev/null; then conntrack -L -p tcp 2>&1; else echo "conntrack command unavailable"; fi' \
                >"$evidence/$name-conntrack.txt" 2>&1 || true
        fi
    fi
    return "$packet_status"
}

issue51_snapshot_iptables() {
    local name=$1 phase=$2
    vm_ssh sudo iptables-save >"$evidence/$name-$phase-iptables-v4.rules"
    vm_ssh sudo ip6tables-save >"$evidence/$name-$phase-iptables-v6.rules"
}
issue51_assert_iptables_unchanged() {
    local name=$1
    compare_iptables_policy "$evidence/$name-before-iptables-v4.rules" \
        "$evidence/$name-after-iptables-v4.rules" \
        || die "ManyFW FORWARD operation changed foreign IPv4 iptables state: $name"
    compare_iptables_policy "$evidence/$name-before-iptables-v6.rules" \
        "$evidence/$name-after-iptables-v6.rules" \
        || die "ManyFW FORWARD operation changed foreign IPv6 iptables state: $name"
}
issue51_prepare_native_docker_forward_baseline() {
    local ipv4_policy ipv6_policy
    ipv4_policy=$(vm_ssh sudo iptables -S FORWARD \
        | awk '$1 == "-P" && $2 == "FORWARD" {print $3}')
    ipv6_policy=$(vm_ssh sudo ip6tables -S FORWARD \
        | awk '$1 == "-P" && $2 == "FORWARD" {print $3}')
    [[ "$ipv4_policy" == ACCEPT || "$ipv4_policy" == DROP ]] \
        || die "cannot identify native Docker test IPv4 FORWARD policy: $ipv4_policy"
    [[ "$ipv6_policy" == ACCEPT || "$ipv6_policy" == DROP ]] \
        || die "cannot identify native Docker test IPv6 FORWARD policy: $ipv6_policy"
    docker_native_forward_policy_v4=$ipv4_policy
    docker_native_forward_policy_v6=$ipv6_policy
    docker_native_forward_policy_saved=yes
    {
        printf 'ipv4_original_policy=%s\n' "$ipv4_policy"
        printf 'ipv6_original_policy=%s\n' "$ipv6_policy"
        printf 'temporary_test_policy=ACCEPT\n'
        printf '%s\n' \
            'reason=remove stale iptables-backend forwarding default left by switching this disposable guest to Docker native nftables mode; restored after native-mode packet scenarios'
    } >"$evidence/docker-native-forward-test-baseline.txt"
    vm_ssh sudo iptables -P FORWARD ACCEPT
    vm_ssh sudo ip6tables -P FORWARD ACCEPT
}
issue51_observed_forward_policy() {
    local tool=$1
    case "$tool" in
        iptables|ip6tables) ;;
        *) return 2 ;;
    esac
    vm_ssh sudo "$tool" -S FORWARD \
        | awk '$1 == "-P" && $2 == "FORWARD" {print $3}'
}
issue51_restore_native_docker_forward_baseline() {
    [[ "$docker_native_forward_policy_saved" == yes ]] || return 0
    local status=0 ipv4_restore_status=0 ipv6_restore_status=0
    local ipv4_observation_status=0 ipv6_observation_status=0
    local actual_v4 actual_v6
    vm_ssh sudo iptables -P FORWARD "$docker_native_forward_policy_v4" \
        || { ipv4_restore_status=$?; status=1; }
    vm_ssh sudo ip6tables -P FORWARD "$docker_native_forward_policy_v6" \
        || { ipv6_restore_status=$?; status=1; }
    actual_v4=$(issue51_observed_forward_policy iptables) \
        || { ipv4_observation_status=$?; actual_v4=unavailable; status=1; }
    actual_v6=$(issue51_observed_forward_policy ip6tables) \
        || { ipv6_observation_status=$?; actual_v6=unavailable; status=1; }
    [[ -n "$actual_v4" ]] || { actual_v4=missing; status=1; }
    [[ -n "$actual_v6" ]] || { actual_v6=missing; status=1; }
    [[ "$actual_v4" == "$docker_native_forward_policy_v4" ]] || status=1
    [[ "$actual_v6" == "$docker_native_forward_policy_v6" ]] || status=1
    {
        printf 'ipv4_restore_command_status=%s\n' "$ipv4_restore_status"
        printf 'ipv6_restore_command_status=%s\n' "$ipv6_restore_status"
        printf 'ipv4_observation_command_status=%s\n' "$ipv4_observation_status"
        printf 'ipv6_observation_command_status=%s\n' "$ipv6_observation_status"
        printf 'restored_ipv4_policy=%s\nrestored_ipv6_policy=%s\n' \
            "$actual_v4" "$actual_v6"
    } >>"$evidence/docker-native-forward-test-baseline.txt" || status=1
    [[ "$status" == 0 ]] || return 1
    docker_native_forward_policy_saved=no
}
# FORWARD drops match the publication, so a drop confirmed by an earlier
# scenario would still cover this scenario's published port. Start every
# FORWARD scenario without a ManyFW forward chain, keeping the rest of the
# ManyFW table: the planner-input generator requires an observed owned table.
# This is harness-only cleanup of the disposable guest's ManyFW forward chain,
# outside any transaction. It calls the real binary (/usr/sbin/nft, the shim's
# own `real_nft`) for the check and the flush/delete: it deliberately bypasses
# the fault-injecting shim at /usr/local/sbin/nft, which refuses every flush
# by design and must stay that way for ManyFW's own batches.
issue51_clear_owned_forward_drops() {
    vm_ssh sudo bash -c 'real_nft=/usr/sbin/nft; if "$real_nft" list chain inet manyfw forward >/dev/null 2>&1; then "$real_nft" flush chain inet manyfw forward && "$real_nft" delete chain inet manyfw forward; fi'
}
issue51_run_docker_packet_scenario() {
    local mode=$1 name=$2 network=$3 family=${4:-ipv4}
    issue51_clear_owned_forward_drops
    set -E
    issue51_diagnostic_name=$name
    issue51_capture_log="/run/manyfw-issue24/$name-packet-capture.log"
    issue51_capture_pid="/run/manyfw-issue24/$name-packet-capture.pid"
    issue51_setup_client_namespace
    issue51_start_container "$network"
    issue51_snapshot_iptables "$name" before
    issue51_apply_forward_packet_plan "$mode" "$name" "$family"
    issue51_snapshot_iptables "$name" after
    issue51_assert_iptables_unchanged "$name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "ManyFW FORWARD drop changed foreign nftables state: $name"
    issue51_stop_container "$network"
    issue51_diagnostic_name=""
    issue51_capture_log=""
    issue51_capture_pid=""
    set +E
}
issue51_run_ip_change_scenario() {
    local mode=$1 name=$2 network_a=issue24-ip-a network_b=issue24-ip-b
    local docker_ip_a docker_ip_b stale_apply_output stale_apply_status
    current_stage=$name
    issue51_clear_owned_forward_drops
    set -E
    issue51_diagnostic_name=$name
    vm_ssh sudo docker network create "$network_a" >"$evidence/$name-network-a.txt"
    vm_ssh sudo docker network create "$network_b" >"$evidence/$name-network-b.txt"
    issue51_setup_client_namespace
    vm_ssh sudo docker run --detach --restart=no --name issue51-forward \
        --label com.manyfw.service-id=issue51-web --network "$network_a" \
        --publish 198.18.51.1:18080:8080 python:3.12-alpine python3 -u -c \
        'import socket
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("0.0.0.0",8080))
s.listen()
while True:
 c,_=s.accept()
 with c:
  pending=bytearray()
  while True:
   data=c.recv(1024)
   if not data: break
   pending.extend(data)
   while b"\n" in pending:
    _, _, pending = pending.partition(b"\n")
    c.sendall(b"reply\n")' \
        >"$evidence/$name-container-id.txt"
    docker_ip_a=$(vm_ssh sudo docker inspect --format \
        "{{(index .NetworkSettings.Networks \"$network_a\").IPAddress}}" issue51-forward)
    [[ -n "$docker_ip_a" ]] || die "Docker did not assign the initial address: $name"
    printf '%s\n' "$docker_ip_a" >"$evidence/$name-ip-before.txt"
    issue51_plan_from_live_docker "$mode" "$name-before"
    vm_ssh sudo nft --json list ruleset \
        >"$evidence/$name-ruleset-before.json"
    issue51_snapshot_iptables "$name-initial" before
    issue51_run_forward_packet \
        "/tmp/issue51-plan-$name-before.json" 198.18.51.1 \
        198.18.51.2 198.18.51.3 \
        "$evidence/$name-initial-packet.json" "$evidence/$name-initial-packet-error.txt" \
        "$evidence/$name-initial-packet-confirm.txt"
    issue51_snapshot_iptables "$name-initial" after
    issue51_assert_iptables_unchanged "$name-initial"
    vm_ssh sudo docker network disconnect "$network_a" issue51-forward
    vm_ssh sudo docker network connect "$network_b" issue51-forward
    docker_ip_b=$(vm_ssh sudo docker inspect --format \
        "{{(index .NetworkSettings.Networks \"$network_b\").IPAddress}}" issue51-forward)
    [[ -n "$docker_ip_b" && "$docker_ip_b" != "$docker_ip_a" ]] \
        || die "Docker container IP did not change: before=$docker_ip_a after=$docker_ip_b"
    printf '%s\n' "$docker_ip_b" >"$evidence/$name-ip-after-change.txt"
    vm_ssh sudo docker inspect --format '{{.State.Running}}' issue51-forward \
        | grep -Fx true >"$evidence/$name-container-running-after-ip-change.txt" \
        || die "Docker container stopped during IP change: $name"
    # The confirmed drop matches the publication, not the old address, so it
    # still covers the container after the IP change, for the planned source
    # only.
    seam3_probe "$name-after-ip-change-dropped" dropped 198.18.51.2 \
        || die "confirmed FORWARD drop stopped covering the readdressed container: $name"
    seam3_probe "$name-after-ip-change-outside-reachable" reachable 198.18.51.3 \
        || die "confirmed FORWARD drop broadened after the IP change: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-stale-before.json"
    issue51_snapshot_iptables "$name-stale-plan" before
    # Bind against the current owned table so the refusal under test is the
    # live Docker revalidation, not the stale owned-state binding.
    vm_ssh sudo manyfw bind --file "/tmp/issue51-plan-$name-before.json" \
        --output "/tmp/issue51-plan-$name-before-bound.json"
    set +e
    stale_apply_output=$(vm_ssh sudo manyfw apply --experimental --timeout 60 \
        --file "/tmp/issue51-plan-$name-before-bound.json" 2>&1)
    stale_apply_status=$?
    set -e
    if [[ "$stale_apply_status" -ne 0 ]]; then
        save_status "$name-stale-apply-output" "$stale_apply_output"
    else
        printf 'stale apply unexpectedly returned success; confirmation output redacted\n' \
            >"$evidence/$name-stale-plan-unexpected-success.txt"
    fi
    [[ "$stale_apply_status" -ne 0 ]] \
        || die "stale Docker FORWARD plan accepted after container IP changed: $name"
    grep -F 'changed since planning' <<<"$stale_apply_output" \
        >"$evidence/$name-stale-plan-refusal.txt" \
        || die "stale Docker refusal did not identify changed Docker state: $name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-stale-after.json"
    issue51_snapshot_iptables "$name-stale-plan" after
    issue51_assert_iptables_unchanged "$name-stale-plan"
    assert_same_json_ignoring_counters "$evidence/$name-stale-before.json" \
        "$evidence/$name-stale-after.json" \
        || die "stale Docker plan refusal mutated nftables state: $name"
    issue51_plan_from_live_docker "$mode" "$name-after"
    # The refreshed Apply below starts from a live flow, which the still
    # effective drop would refuse to open.
    issue51_clear_owned_forward_drops
    issue51_snapshot_iptables "$name-refresh" before
    vm_ssh sudo nft --json list ruleset \
        >"$evidence/$name-ruleset-before-refresh.json"
    # Plans are copied to the guest's /tmp; this host-side check must read the
    # host evidence copies written by issue51_plan_from_live_docker.
    python3 - "$evidence/$name-before-plan.json" \
        "$evidence/$name-after-plan.json" "$docker_ip_a" "$docker_ip_b" <<'PY'
import json, sys
before, after = [json.load(open(path, encoding="utf-8")) for path in sys.argv[1:3]]
old, new = sys.argv[3:5]
targets = lambda bundle: {
    target["address"]
    for operation in bundle["plan"]["operations"]
    for target in operation.get("EnsureRule", {}).get("container_targets", [])
}
if old not in targets(before) or new not in targets(after) or old in targets(after):
    raise SystemExit("stable-identity plan did not reconcile the changed container target")
PY
    issue51_apply_forward_packet_plan "$mode" "$name-after"
    issue51_snapshot_iptables "$name-refresh" after
    issue51_assert_iptables_unchanged "$name-refresh"
    vm_ssh sudo nft --json list table inet manyfw \
        >"$evidence/$name-owned-table-after.json"
    python3 - "$evidence/$name-owned-table-after.json" "$docker_ip_a" "$docker_ip_b" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
text = json.dumps(data)
# Drops match the publication, so no container address is rendered.
if sys.argv[2] in text or sys.argv[3] in text or "18080" not in text:
    raise SystemExit("ManyFW owned FORWARD state is not bound to the publication only")
PY
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after-apply.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before-refresh.json" \
        "$evidence/$name-ruleset-after-apply.json" \
        || die "ManyFW changed foreign nftables state after IP change: $name"
    vm_ssh sudo docker rm --force issue51-forward >/dev/null
    vm_ssh sudo docker network rm "$network_a" "$network_b" \
        >"$evidence/$name-networks-removed.txt"
    mark "docker_forward_ip_change_$mode" Passed
    issue51_diagnostic_name=""
    issue51_capture_log=""
    issue51_capture_pid=""
    set +E
}
