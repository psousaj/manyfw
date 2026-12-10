# shellcheck shell=bash
# Schema v2 NAT scenarios (#65 stage 4, ADR-0007 4.7) for
# production-recovery.sh. Sourced after lib/docker-forward.sh,
# lib/docker-forward-recovery.sh, lib/v2-forward.sh, and lib/v2-output.sh;
# relies on the suite's globals (evidence, KVM_DIR, ...) and helpers (vm_ssh,
# vm_scp_to, mark, die, scaled, apply_plan, confirm_apply, wait_state,
# save_apply, assert_same_json_ignoring_counters,
# assert_foreign_rules_preserved, ...) and on the seam3_*/issue51_* helpers,
# resolved when these functions run. Every mutation happens in the
# disposable guest. Docker runs in iptables mode here, with the suite's v1
# baseline plan confirmed.
#
# Topology: the client namespace (issue51-client: 198.18.51.2 and .3 behind
# the guest's mfw-host 198.18.51.1) and a backend namespace
# (issue65-nat-backend: 198.18.52.2 and .3 behind the guest's mfw-nat-host
# 198.18.52.1, default route through the guest). The client has no route to
# 198.18.52.0/24.
#
# One schema v2 policy (allow default) with three [[nat]] entries:
# - issue65-dnat: tcp 18095 from 198.18.51.2 to 198.18.51.1 -> 198.18.52.2
#   (forwarded: a FORWARD accept is derived);
# - issue65-redirect: tcp 18096 from 198.18.51.0/24 to this host -> local
#   port 18097 (an INPUT accept is derived);
# - issue65-masquerade: 198.18.52.0/24 to 198.18.51.0/24, masquerade.
# Docker's iptables FORWARD policy drops forwarded traffic; the scenario
# admits the two forwarded flows in DOCKER-USER first, as an operator must
# (the plan refuses the derived accept otherwise).

v2_nat_backend_ns=issue65-nat-backend
v2_nat_client_ns=issue51-client
v2_nat_host=198.18.51.1
v2_nat_client=198.18.51.2
v2_nat_other_client=198.18.51.3
v2_nat_backend=198.18.52.2
v2_nat_shadow_backend=198.18.52.3
v2_nat_dnat_port=18095
v2_nat_redirect_port=18096
v2_nat_redirect_target=18097
v2_nat_masquerade_port=18094
v2_nat_docker_port=18098
v2_nat_foreign_port=18099
v2_nat_pid_dir=/run/manyfw-issue24
# DOCKER-USER accepts the scenario inserts (and deletes), one per line.
v2_nat_docker_user_rules=(
    "-d $v2_nat_backend/32 -p tcp --dport $v2_nat_dnat_port -j ACCEPT"
    "-d $v2_nat_shadow_backend/32 -p tcp --dport $v2_nat_dnat_port -j ACCEPT"
    "-s 198.18.52.0/24 -d 198.18.51.0/24 -j ACCEPT"
    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)

# A TCP server answering every connection with `<label> <address>`: the
# local address it was reached on (`local`) or the peer's (`peer`).
v2_nat_listener_program='import socket, sys, threading
label, side, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen()
while True:
    c, peer = s.accept()
    address = c.getsockname()[0] if side == "local" else peer[0]
    c.sendall(f"{label} {address}\n".encode())
    c.close()'

# The connection probe and its classification (lib/nat-probe.py, tested
# offline by evidence/test_nat_probe.py): an answer is proved only with the
# listener's exact data, a closed connection only by a refusal or a
# connect-stage timeout; a failed SSH or helper command proves nothing.
v2_nat_probe_helper="$KVM_DIR/lib/nat-probe.py"

# Starts a listener (`name` marks its command line) in `namespace` (empty:
# the guest itself) and waits until it accepts on `address`.
v2_nat_start_listener() {
    local name=$1 namespace=$2 label=$3 side=$4 port=$5 address=$6 ready=no
    v2_nat_stop_listener "$name" || die "a previous $name listener did not stop"
    vm_ssh sudo bash -c 'namespace=$1 program=$2 name=$3 pid_file=$4; shift 4
if [[ -n "$namespace" ]]; then
    nohup ip netns exec "$namespace" python3 -c "$program" "$@" "$name" >"$pid_file.log" 2>&1 </dev/null &
else
    nohup python3 -c "$program" "$@" "$name" >"$pid_file.log" 2>&1 </dev/null &
fi
echo "$!" >"$pid_file"' _ "$namespace" "$v2_nat_listener_program" "$name" \
        "$v2_nat_pid_dir/$name.pid" "$label" "$side" "$port"
    for _ in $(seq 1 "$(scaled 10)"); do
        if v2_nat_exec "$namespace" python3 -c \
            "import socket; socket.create_connection(('$address',$port),1).close()" \
            >/dev/null 2>&1; then
            ready=yes
            break
        fi
        sleep 1
    done
    [[ "$ready" == yes ]] || die "the $name listener did not accept connections"
}

# Stops a listener this library started, by its recorded PID, only while
# that PID still runs it.
v2_nat_stop_listener() {
    vm_ssh sudo bash -c 'pid_file=$1 name=$2
[[ -s "$pid_file" ]] || exit 0
pid=$(<"$pid_file")
if [[ "$pid" =~ ^[0-9]+$ ]] && tr "\0" " " <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "$name"; then
    kill "$pid"
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then echo "listener $pid did not stop" >&2; exit 1; fi
fi
rm -f "$pid_file"' _ "$v2_nat_pid_dir/$1.pid" "$1"
}

# Runs a command in `namespace` (empty: the guest itself).
v2_nat_exec() {
    local namespace=$1
    shift
    if [[ -n "$namespace" ]]; then
        vm_ssh sudo ip netns exec "$namespace" "$@"
    else
        vm_ssh sudo "$@"
    fi
}

# One connection from `namespace` (optionally from `source`): the probe's
# line, its stderr, and the SSH command's exit status.
v2_nat_connect() {
    local name=$1 namespace=$2 address=$3 port=$4 source=${5:-} program rc=0
    program=$(python3 -I "$v2_nat_probe_helper" program) \
        || die "the NAT probe program is unavailable: $name"
    v2_nat_exec "$namespace" python3 -I -c "$program" "$address" "$port" "$(scaled 3)" \
        "$source" >"$evidence/$name.json" 2>"$evidence/$name.stderr" || rc=$?
    printf '%s\n' "$rc" >"$evidence/$name.rc"
}

# Probes, then requires `expectation` (`answered:<data>` or `closed`) to be
# proved.
v2_nat_expect() {
    local expectation=$1 name=$2 namespace=$3 address=$4 port=$5
    shift 2
    v2_nat_connect "$name" "$@"
    python3 -I "$v2_nat_probe_helper" classify "$expectation" "$evidence/$name.json" \
        "$(<"$evidence/$name.rc")" "$address" "$port" 2>"$evidence/$name.verdict" \
        || die "the connection to $address:$port is not proved $expectation from ${namespace:-the guest}: $name ($(<"$evidence/$name.verdict"))"
}

v2_nat_setup() {
    issue51_setup_client_namespace
    vm_ssh sudo ip netns delete "$v2_nat_backend_ns" >/dev/null 2>&1 || true
    vm_ssh sudo ip link delete mfw-nat-host >/dev/null 2>&1 || true
    vm_ssh sudo ip netns add "$v2_nat_backend_ns"
    vm_ssh sudo ip link add mfw-nat-host type veth peer name mfw-nat-peer
    vm_ssh sudo ip link set mfw-nat-peer netns "$v2_nat_backend_ns"
    vm_ssh sudo ip address add 198.18.52.1/24 dev mfw-nat-host
    vm_ssh sudo ip link set mfw-nat-host up
    vm_ssh sudo ip -n "$v2_nat_backend_ns" address add "$v2_nat_backend/24" dev mfw-nat-peer
    vm_ssh sudo ip -n "$v2_nat_backend_ns" address add "$v2_nat_shadow_backend/24" dev mfw-nat-peer
    vm_ssh sudo ip -n "$v2_nat_backend_ns" link set lo up
    vm_ssh sudo ip -n "$v2_nat_backend_ns" link set mfw-nat-peer up
    vm_ssh sudo ip -n "$v2_nat_backend_ns" route add default via 198.18.52.1
    # ManyFW never changes sysctls; this disposable guest records the IPv4
    # forwarding the dnat needs (Docker in iptables mode turns it on).
    vm_ssh sudo sysctl -n net.ipv4.ip_forward >"$evidence/v2-nat-ip-forward.txt"
    [[ "$(<"$evidence/v2-nat-ip-forward.txt")" == 1 ]] \
        || die "net.ipv4.ip_forward is not 1 in the guest; the forwarding dnat would be blocked"
    local rule
    for rule in "${v2_nat_docker_user_rules[@]}"; do
        # shellcheck disable=SC2086
        vm_ssh sudo iptables -I DOCKER-USER 1 $rule
    done
    vm_ssh sudo iptables-save >"$evidence/v2-nat-iptables-with-docker-user.txt"
    v2_nat_start_listener issue65-nat-backend "$v2_nat_backend_ns" backend local \
        "$v2_nat_dnat_port" "$v2_nat_backend"
    v2_nat_start_listener issue65-nat-redirected "" redirected local \
        "$v2_nat_redirect_target" 127.0.0.1
    v2_nat_start_listener issue65-nat-peer "$v2_nat_client_ns" client peer \
        "$v2_nat_masquerade_port" "$v2_nat_client"
}

v2_nat_teardown() {
    local rule
    v2_nat_stop_listener issue65-nat-backend || die "the backend listener did not stop"
    v2_nat_stop_listener issue65-nat-redirected || die "the redirect listener did not stop"
    v2_nat_stop_listener issue65-nat-peer || die "the peer listener did not stop"
    for rule in "${v2_nat_docker_user_rules[@]}"; do
        # shellcheck disable=SC2086
        vm_ssh sudo iptables -D DOCKER-USER $rule
    done
    vm_ssh sudo bash -c 'for table in issue65_shadow issue65_foreign issue65_early; do nft delete table ip "$table" 2>/dev/null || true; done'
    vm_ssh sudo docker rm --force issue65-nat-published >/dev/null 2>&1 || true
    vm_ssh sudo ip netns delete "$v2_nat_backend_ns" >/dev/null 2>&1 || true
    vm_ssh sudo ip link delete mfw-nat-host >/dev/null 2>&1 || true
}

# Writes a policy, then plans it from a fresh observation (nat-bundle).
v2_nat_plan() {
    local name=$1 policy=$2
    printf '%s' "$policy" >"$evidence/$name-policy.toml"
    vm_scp_to "$evidence/$name-policy.toml" "/tmp/issue65-$name-policy.toml"
    vm_ssh sudo manyfw discover --output "/tmp/issue65-$name-observation.json"
    vm_ssh sudo /usr/local/bin/nat-bundle "/tmp/issue65-$name-observation.json" \
        "/tmp/issue65-$name-policy.toml" >"$evidence/$name-input.json"
    vm_scp_to "$evidence/$name-input.json" "/tmp/issue65-$name-input.json"
    vm_ssh sudo manyfw plan --input "/tmp/issue65-$name-input.json" >"$evidence/$name-plan.json"
    vm_scp_to "$evidence/$name-plan.json" "/tmp/issue65-plan-$name.json"
}

v2_nat_dnat_entry() {
    local id=$1 port=$2
    printf '[[nat]]\nid = "%s"\nchain = "dstnat"\naction = "dnat"\nsource = "cidr:%s/32"\ndestination = "host:local-address:%s"\nprotocol = "tcp"\nports = [%s]\nto_address = "%s"\nto_port = %s\npriority = 10\n' \
        "$id" "$v2_nat_client" "$v2_nat_host" "$port" "$v2_nat_backend" "$v2_nat_dnat_port"
}

v2_nat_policy() {
    printf 'version = 2\ndefault_action = "allow"\n\n'
    v2_nat_dnat_entry issue65-dnat "$v2_nat_dnat_port"
    printf '\n[[nat]]\nid = "issue65-redirect"\nchain = "dstnat"\naction = "redirect"\nsource = "cidr:198.18.51.0/24"\ndestination = "host:self"\nprotocol = "tcp"\nports = [%s]\nto_port = %s\npriority = 20\n' \
        "$v2_nat_redirect_port" "$v2_nat_redirect_target"
    printf '\n[[nat]]\nid = "issue65-masquerade"\nchain = "srcnat"\naction = "masquerade"\nsource = "cidr:198.18.52.0/24"\ndestination = "cidr:198.18.51.0/24"\npriority = 10\n'
}

# The NAT plan is applicable, lists the translations and the accepts they
# derive (FORWARD for the dnat, INPUT for the redirect), and its nat
# operations are bound to ManyFW's nat chains.
v2_nat_assert_plan() {
    local name=$1
    python3 - "$evidence/$name-plan.json" <<'PY' || die "the NAT plan is not the expected one: $name"
import json, sys
plan = json.load(open(sys.argv[1], encoding="utf-8"))["plan"]
if plan["applicability"] != "Applicable":
    raise SystemExit(f"the NAT plan is not applicable: {plan['applicability']}")
operations = plan["operations"]
translations = {op["EnsureTranslation"]["nat_id"]: op["EnsureTranslation"]
                for op in operations if "EnsureTranslation" in op}
accepts = {op["EnsureTranslationAccept"]["nat_id"]: op["EnsureTranslationAccept"]
           for op in operations if "EnsureTranslationAccept" in op}
expected = {"issue65-dnat": "manyfw-dstnat-v4", "issue65-redirect": "manyfw-dstnat-v4",
            "issue65-masquerade": "manyfw-srcnat-v4"}
if {key: value["managed_resource"] for key, value in translations.items()} != expected:
    raise SystemExit(f"unexpected translations: {translations!r}")
if {key: value["path"] for key, value in accepts.items()} != \
        {"issue65-dnat": "forward", "issue65-redirect": "input"}:
    raise SystemExit(f"unexpected derived accepts: {accepts!r}")
if accepts["issue65-dnat"]["to_address"] != "198.18.52.2":
    raise SystemExit(f"the dnat's accept does not name its target: {accepts!r}")
if not any(line.startswith("ManyFW NAT entries are rules of its own nat chains")
           for line in plan["explanations"]):
    raise SystemExit("the plan does not explain ManyFW's nat chains")
listed = [line for line in plan["explanations"] if line.startswith("NAT entry ")]
if len(listed) != 5:
    raise SystemExit(f"the plan does not list each translation and accept: {listed!r}")
PY
}

# Apply's output lists the translations and the accepts they derive.
v2_nat_assert_apply_lists() {
    local file=$1 name=$2
    python3 - "$file" <<'PY' || die "Apply did not list the translations: $name"
import json, sys
output = json.load(open(sys.argv[1], encoding="utf-8"))
lines = output.get("translations", [])
if len(lines) != 5 or not all(line.startswith("NAT entry issue65-") for line in lines):
    raise SystemExit(f"unexpected translations: {lines!r}")
PY
}

# The owned table holds ManyFW's nat chains at -110 and 90 with the
# entries' translations, and the derived accepts in input and forward.
v2_nat_assert_owned_layout() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "owned table lacks the NAT layout: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
chains = {e["chain"]["name"]: e["chain"] for e in entries if isinstance(e, dict) and "chain" in e}
for name, hook, prio in (("dstnat", "prerouting", -110), ("srcnat", "postrouting", 90)):
    chain = chains.get(name, {})
    if (chain.get("type"), chain.get("hook"), chain.get("prio"), chain.get("policy")) != \
            ("nat", hook, prio, "accept"):
        raise SystemExit(f"{name} chain missing or misplaced: {chain!r}")
rules = [e["rule"] for e in entries if isinstance(e, dict) and "rule" in e]
def comments(chain, prefix):
    return [r for r in rules if r["chain"] == chain and r.get("comment", "").startswith(prefix)]
if len(comments("dstnat", "manyfw-nat-v1-")) != 2 or len(comments("srcnat", "manyfw-nat-v1-")) != 1:
    raise SystemExit("the nat chains do not hold the entries' translations")
for chain in ("forward", "input"):
    accepts = comments(chain, "manyfw-nat-accept-v1-")
    if len(accepts) != 1 or not any(
            item.get("match", {}).get("left") == {"ct": {"key": "status"}}
            for item in accepts[0]["expr"]):
        raise SystemExit(f"the {chain} chain lacks the derived accept: {accepts!r}")
PY
}

v2_nat_assert_no_nat_chains() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "nat chains present where none are planned: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
if any(isinstance(e, dict) and e.get("chain", {}).get("name") in ("dstnat", "srcnat")
       for e in entries):
    raise SystemExit("nat chain present")
PY
}

# What holds while the NAT plan is in force.
v2_nat_probe_active() {
    local name=$1
    # The dnat, from its planned source, reaches the backend's address.
    v2_nat_expect "answered:backend $v2_nat_backend" "$name-dnat" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_dnat_port" "$v2_nat_client"
    # From another source it is not translated (nothing listens there).
    v2_nat_expect closed "$name-dnat-other-source" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_dnat_port" "$v2_nat_other_client"
    # The redirect reaches the local port.
    v2_nat_expect "answered:redirected $v2_nat_host" "$name-redirect" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_redirect_port"
    # The masquerade: the client sees the guest's address, and can answer.
    v2_nat_expect "answered:client $v2_nat_host" "$name-masquerade" "$v2_nat_backend_ns" \
        "$v2_nat_client" "$v2_nat_masquerade_port"
    vm_ssh true || die "SSH management did not keep working under the NAT plan: $name"
}

# What holds without it.
v2_nat_probe_inactive() {
    local name=$1
    v2_nat_expect closed "$name-dnat" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_dnat_port" "$v2_nat_client"
    v2_nat_expect closed "$name-redirect" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_redirect_port"
    # Untranslated, the client's answer has no route back to 198.18.52.2.
    v2_nat_expect closed "$name-masquerade" "$v2_nat_backend_ns" \
        "$v2_nat_client" "$v2_nat_masquerade_port"
}

# Apply of `name`'s plan must be refused before any change, naming
# `expected`; the owned table stays exactly as it was.
v2_nat_expect_refusal() {
    local name=$1 expected=$2 status=0
    seam3_owned_table_snapshot "$evidence/$name-owned-before.json"
    apply_plan "/tmp/issue65-plan-$name.json" 60 >"$evidence/$name-refusal.txt" 2>&1 \
        || status=$?
    [[ "$status" -ne 0 ]] || die "Apply accepted the NAT plan $name that must be refused"
    grep -F -- "$expected" "$evidence/$name-refusal.txt" >/dev/null \
        || die "the refusal of $name does not name: $expected"
    seam3_owned_table_snapshot "$evidence/$name-owned-after.json"
    assert_same_json_ignoring_counters "$evidence/$name-owned-before.json" \
        "$evidence/$name-owned-after.json" \
        || die "the refused NAT plan $name changed the ManyFW table"
}

# A foreign nft dnat of tcp `port` at prerouting -100 (Docker's dstnat
# priority) to the shadow backend, with a counter.
v2_nat_add_foreign_dnat() {
    local table=$1 port=$2
    vm_ssh sudo nft -f - <<EOF
table ip $table {
    chain pre {
        type nat hook prerouting priority -100; policy accept;
        tcp dport $port counter dnat to $v2_nat_shadow_backend:$v2_nat_dnat_port
    }
}
EOF
}

v2_nat_foreign_counter() {
    vm_ssh sudo nft --json list chain ip "$1" pre | python3 -c '
import json, sys
rules = [e["rule"] for e in json.load(sys.stdin)["nftables"] if "rule" in e]
print(sum(item["counter"]["packets"] for rule in rules for item in rule["expr"] if "counter" in item))'
}

v2_nat_scenario() {
    local name=v2-nat output transaction_id pending_id token
    seam3_begin v2_nat_refuses_docker_publish_collision "$name"
    v2_nat_setup
    v2_nat_probe_inactive "$name-before"

    # Refusal on collision with a Docker publish: planned before the
    # container publishes the port, Apply finds Docker's DNAT of it live.
    v2_nat_plan v2-nat-docker "$(printf 'version = 2\ndefault_action = "allow"\n\n'; v2_nat_dnat_entry issue65-docker "$v2_nat_docker_port")"
    python3 - "$evidence/v2-nat-docker-plan.json" <<'PY' || die "the Docker-collision plan was not applicable before the publication"
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["plan"]["applicability"] == "Applicable"
PY
    # Labelled like every KVM container, so live Docker is observed
    # completely; Apply's Docker rule (which runs before the conflict
    # analysis) then names the publication.
    vm_ssh sudo docker run --detach --restart=no --name issue65-nat-published \
        --label com.manyfw.service-id=issue65-nat-published \
        --publish "$v2_nat_docker_port:8080" python:3.12-alpine python3 -m http.server 8080 \
        >"$evidence/v2-nat-docker-container-id.txt"
    v2_nat_expect_refusal v2-nat-docker "NAT entry issue65-docker: Docker publishes tcp port $v2_nat_docker_port"
    # Planned with the publication present, it is blocked.
    v2_nat_plan v2-nat-docker-replanned "$(printf 'version = 2\ndefault_action = "allow"\n\n'; v2_nat_dnat_entry issue65-docker "$v2_nat_docker_port")"
    grep -F "Docker publishes tcp port $v2_nat_docker_port" "$evidence/v2-nat-docker-replanned-plan.json" >/dev/null \
        || die "the plan does not refuse a dnat of a Docker-published port"
    vm_ssh sudo docker rm --force issue65-nat-published >/dev/null
    mark v2_nat_refuses_docker_publish_collision Passed

    # Refusal on collision with a foreign nft dnat of the same port.
    current_stage=v2_nat_refuses_foreign_dnat_collision
    v2_nat_plan v2-nat-foreign "$(printf 'version = 2\ndefault_action = "allow"\n\n'; v2_nat_dnat_entry issue65-foreign "$v2_nat_foreign_port")"
    v2_nat_add_foreign_dnat issue65_foreign "$v2_nat_foreign_port"
    v2_nat_expect_refusal v2-nat-foreign "table issue65_foreign chain pre"
    vm_ssh sudo nft delete table ip issue65_foreign
    # An empty foreign nat chain before ManyFW's (prerouting -150) refuses
    # the same plan too: whatever it translates later would take the first
    # mapping (#65 stage-4 audit, M1).
    vm_ssh sudo nft -f - <<'EOF'
table ip issue65_early {
    chain pre {
        type nat hook prerouting priority -150; policy accept;
    }
}
EOF
    v2_nat_expect_refusal v2-nat-foreign "table issue65_early chain pre"
    vm_ssh sudo nft delete table ip issue65_early
    mark v2_nat_refuses_foreign_dnat_collision Passed

    # The control of the first-mapping proof: a foreign dnat of the dnat's
    # port at -100, alone, translates to the shadow backend and counts.
    current_stage=v2_nat_first_mapping_wins
    v2_nat_add_foreign_dnat issue65_shadow "$v2_nat_dnat_port"
    v2_nat_expect "answered:backend $v2_nat_shadow_backend" "$name-shadow-control" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_dnat_port" "$v2_nat_client"
    [[ "$(v2_nat_foreign_counter issue65_shadow)" -gt 0 ]] \
        || die "the foreign dnat did not count the control connection"
    vm_ssh sudo nft delete table ip issue65_shadow

    # The NAT plan (planned without any colliding translation).
    current_stage=v2_nat_timeout_rollback
    v2_nat_plan "$name" "$(v2_nat_policy)"
    v2_nat_assert_plan "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"

    # Timeout rollback: the unconfirmed translations are in force, then the
    # deadline restores the checkpoint (the v1 baseline, no nat chains).
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 30)
    save_apply "$name-pending-apply" "$output"
    v2_nat_assert_apply_lists "$evidence/$name-pending-apply.json" "$name"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-pending.json"
    v2_nat_assert_owned_layout "$evidence/$name-pending.json" "$name"
    v2_nat_probe_active "$name-pending"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-rolled-back.json" \
        || die "the timeout rollback did not restore the checkpoint exactly: $name"
    v2_nat_assert_no_nat_chains "$evidence/$name-rolled-back.json" "$name"
    v2_nat_probe_inactive "$name-after-rollback"
    mark v2_nat_timeout_rollback Passed

    # Confirmed over a new SSH connection: dnat to the backend namespace
    # from its planned source (the derived FORWARD accept present), the
    # redirect to a local port, the masquerade of the backend subnet.
    current_stage=v2_nat_dnat_redirect_masquerade
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 60)
    save_apply "$name-apply" "$output"
    v2_nat_assert_apply_lists "$evidence/$name-apply.json" "$name"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    v2_nat_probe_active "$name-unconfirmed"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_nat_probe_active "$name-confirmed"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    v2_nat_assert_owned_layout "$evidence/$name-confirmed.json" "$name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "the NAT Apply changed foreign nftables state: $name"
    mark v2_nat_dnat_redirect_masquerade Passed

    # ADR-0007 4.7's kernel assumption: a foreign translation of the same
    # connection added later at -100 does not apply, because ManyFW's at
    # -110 set up the connection's mapping first. The connection reaches
    # ManyFW's target, and the foreign rule never counts it.
    current_stage=v2_nat_first_mapping_wins
    v2_nat_add_foreign_dnat issue65_shadow "$v2_nat_dnat_port"
    v2_nat_expect "answered:backend $v2_nat_backend" "$name-shadowed" "$v2_nat_client_ns" \
        "$v2_nat_host" "$v2_nat_dnat_port" "$v2_nat_client"
    v2_nat_foreign_counter issue65_shadow >"$evidence/$name-shadow-counter.txt"
    [[ "$(<"$evidence/$name-shadow-counter.txt")" == 0 ]] \
        || die "the foreign dnat at -100 translated a connection ManyFW's -110 dnat had mapped"
    vm_ssh sudo nft delete table ip issue65_shadow
    mark v2_nat_first_mapping_wins Passed

    # The confirmed NAT plan is now the checkpoint: the suite's v1 baseline
    # left unconfirmed removes the nat chains while pending, and at its
    # deadline the checkpoint, nat chains and derived accepts included, is
    # restored exactly and the translations work again.
    current_stage=v2_nat_checkpoint_rollback
    output=$(apply_plan /tmp/issue24-plan-v4.json 30)
    save_apply "$name-replacement-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-pending.json"
    v2_nat_assert_no_nat_chains "$evidence/$name-replacement-pending.json" "$name"
    v2_nat_probe_inactive "$name-replacement-pending"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-confirmed.json" \
        "$evidence/$name-replacement-rolled-back.json" \
        || die "the rollback did not restore the checkpoint with its nat chains exactly: $name"
    v2_nat_assert_owned_layout "$evidence/$name-replacement-rolled-back.json" "$name"
    v2_nat_probe_active "$name-replacement-rolled-back"
    mark v2_nat_checkpoint_rollback Passed

    # Back to the suite's confirmed v1 baseline plan, then clean up.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_nat_probe_inactive "$name-after-baseline"
    v2_nat_teardown
    seam3_end
}
