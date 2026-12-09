# shellcheck shell=bash
# Schema v2 `docker:` sources (#65 stage 5, ADR-0007 4.6) for
# production-recovery.sh. Sourced after lib/docker-forward.sh,
# lib/docker-forward-recovery.sh, lib/v2-forward.sh, lib/v2-output.sh, and
# lib/v2-nat.sh; relies on the suite's globals (evidence, KVM_DIR, ...) and
# helpers (vm_ssh, vm_scp_to, mark, die, scaled, apply_plan, confirm_apply,
# wait_state, save_apply, assert_same_json_ignoring_counters,
# assert_foreign_rules_preserved, ...), on the seam3_* helpers, and on
# lib/v2-nat.sh's listener and probe helpers (v2_nat_start_listener,
# v2_nat_stop_listener, v2_nat_exec, v2_nat_probe_helper), resolved when
# these functions run. Every mutation happens in the disposable guest.
# Docker runs in iptables mode here, with the suite's v1 baseline plan
# confirmed; the scenario turns on Docker's live-restore for its daemon-stop
# step and restores the daemon configuration afterwards.
#
# Topology: the Docker network issue65-src (172.30.65.0/24 on the bridge
# mfw-src0, gateway 172.30.65.1) with two labelled containers, the allowed
# identity docker:issue65-src-allowed (172.30.65.10) and another one,
# docker:issue65-src-other (172.30.65.11); a listener of the guest on
# 172.30.65.1:18101 naming the peer it saw; and a backend namespace
# (issue65-src-backend: 198.18.54.2 behind the guest's mfw-src-host
# 198.18.54.1) listening on 18102, reached by container egress through
# FORWARD (Docker masquerades it to 198.18.54.1).
#
# One schema v2 policy (allow default): the allowed identity to the host
# service (INPUT) and to the backend (FORWARD), then a deny of the whole
# network for each, so another container on the same network is denied.
# The probes run in the containers' network namespaces from the guest
# (nsenter), so they also work while dockerd is stopped.
#
# Stale elements admit, so the service's own end is a scenario too (audit
# H1): `systemctl stop` (SIGTERM: the watcher deletes the elements, then
# ExecStopPost runs `docker-sync --flush`) and SIGKILL of the main process
# (the watcher cannot run anything: only ExecStopPost empties the set; the
# scenario holds Restart= off with a runtime drop-in so the empty set can be
# observed before systemd would start it again).

v2_src_network=issue65-src
v2_src_bridge=mfw-src0
v2_src_subnet=172.30.65.0/24
v2_src_gateway=172.30.65.1
v2_src_allowed=issue65-src-allowed
v2_src_other=issue65-src-other
v2_src_reuse=issue65-src-reuse
v2_src_allowed_address=172.30.65.10
v2_src_other_address=172.30.65.11
v2_src_readdressed=172.30.65.77
v2_src_host_port=18101
v2_src_backend_ns=issue65-src-backend
v2_src_backend=198.18.54.2
v2_src_backend_host=198.18.54.1
v2_src_backend_port=18102
v2_src_image=python:3.12-alpine
# Whether this library changed Docker's daemon configuration (the suite's
# cleanup restores it).
v2_src_daemon_touched=no
v2_src_daemon_existed=no

# Starts a labelled, idle container on the scenario network at `address`.
v2_src_run() {
    local name=$1 identity=$2 address=$3
    vm_ssh sudo docker rm --force "$name" >/dev/null 2>&1 || true
    vm_ssh sudo docker run --detach --restart=no --name "$name" \
        --label "com.manyfw.service-id=$identity" \
        --network "$v2_src_network" --ip "$address" \
        "$v2_src_image" python3 -c 'import time; time.sleep(10**9)' \
        >"$evidence/v2-docker-source-$name-id.txt"
}

# The PID of a running container (its network namespace is the probe's).
v2_src_pid() {
    local pid
    pid=$(vm_ssh sudo docker inspect --format '{{.State.Pid}}' "$1") \
        || die "cannot read the PID of container $1"
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die "container $1 has no running PID"
    printf '%s' "$pid"
}

# One connection from the network namespace of PID `pid`, judged like
# lib/v2-nat.sh's probes: `answered:<data>` or `closed` must be proved.
v2_src_expect() {
    local expectation=$1 name=$2 pid=$3 address=$4 port=$5 program rc=0
    program=$(python3 -I "$v2_nat_probe_helper" program) \
        || die "the connection probe program is unavailable: $name"
    vm_ssh sudo nsenter "--net=/proc/$pid/ns/net" python3 -I -c "$program" \
        "$address" "$port" "$(scaled 3)" "" \
        >"$evidence/$name.json" 2>"$evidence/$name.stderr" || rc=$?
    printf '%s\n' "$rc" >"$evidence/$name.rc"
    python3 -I "$v2_nat_probe_helper" classify "$expectation" "$evidence/$name.json" \
        "$rc" "$address" "$port" 2>"$evidence/$name.verdict" \
        || die "the connection to $address:$port is not proved $expectation: $name ($(<"$evidence/$name.verdict"))"
}

# The elements of the owned docker: source set, sorted, one per line.
v2_src_elements() {
    vm_ssh sudo nft --json list table inet manyfw | python3 -c '
import json, sys
sets = [e["set"] for e in json.load(sys.stdin)["nftables"] if "set" in e]
if len(sets) != 1 or not sets[0]["name"].startswith("docker_src_"):
    raise SystemExit(f"expected one docker: source set, found {sets!r}")
# A set with flags timeout lists each element as an object with its
# timeout and the time left; a plain string is accepted as well.
for element in sorted(e["elem"]["val"] if isinstance(e, dict) else e
                      for e in sets[0].get("elem", [])):
    print(element)'
}

# Waits (bounded) until the set holds exactly `expected` (space-separated,
# empty: nothing), as docker-sync keeps it.
v2_src_wait_elements() {
    v2_src_wait_elements_within "$1" "$2" "$(scaled 40)"
}

# As above, for at most `limit` seconds (the kernel-enforced expiry: the
# element timeout plus a margin, with nothing else able to empty the set).
v2_src_wait_elements_within() {
    local name=$1 expected=$2 limit=$3 actual=
    expected=$(tr ' ' '\n' <<<"$expected" | sed '/^$/d' | sort)
    for _ in $(seq 1 "$limit"); do
        actual=$(v2_src_elements) || die "the owned docker: source set cannot be read: $name"
        [[ "$actual" == "$expected" ]] && break
        sleep 1
    done
    printf '%s\n' "$actual" >"$evidence/$name-elements.txt"
    [[ "$actual" == "$expected" ]] \
        || die "docker-sync did not bring the set to [$expected] (holds [$actual]): $name"
}

v2_src_setup() {
    local saved
    # Docker's live-restore keeps the containers running while dockerd is
    # stopped (the daemon-stop step).
    if vm_ssh sudo test -e /etc/docker/daemon.json; then
        v2_src_daemon_existed=yes
        vm_ssh sudo cp -p /etc/docker/daemon.json /tmp/issue65-src-daemon.json.saved
    fi
    v2_src_daemon_touched=yes
    saved=$(vm_ssh sudo bash -c 'cat /etc/docker/daemon.json 2>/dev/null || printf "{}"')
    printf '%s' "$saved" | python3 -c '
import json, sys
config = json.load(sys.stdin)
config["live-restore"] = True
print(json.dumps(config))' >"$evidence/v2-docker-source-daemon.json"
    vm_scp_to "$evidence/v2-docker-source-daemon.json" /tmp/issue65-src-daemon.json
    vm_ssh sudo install -m 0644 /tmp/issue65-src-daemon.json /etc/docker/daemon.json
    vm_ssh sudo systemctl restart docker
    vm_ssh sudo docker info --format '{{.LiveRestoreEnabled}}' >"$evidence/v2-docker-source-live-restore.txt"
    [[ "$(<"$evidence/v2-docker-source-live-restore.txt")" == true ]] \
        || die "Docker's live-restore did not take effect"
    vm_ssh sudo docker network rm "$v2_src_network" >/dev/null 2>&1 || true
    vm_ssh sudo docker network create --driver bridge --subnet "$v2_src_subnet" \
        --gateway "$v2_src_gateway" --opt "com.docker.network.bridge.name=$v2_src_bridge" \
        "$v2_src_network" >"$evidence/v2-docker-source-network-id.txt"
    v2_src_run "$v2_src_allowed" "$v2_src_allowed" "$v2_src_allowed_address"
    v2_src_run "$v2_src_other" "$v2_src_other" "$v2_src_other_address"
    vm_ssh sudo ip netns delete "$v2_src_backend_ns" >/dev/null 2>&1 || true
    vm_ssh sudo ip link delete mfw-src-host >/dev/null 2>&1 || true
    vm_ssh sudo ip netns add "$v2_src_backend_ns"
    vm_ssh sudo ip link add mfw-src-host type veth peer name mfw-src-peer
    vm_ssh sudo ip link set mfw-src-peer netns "$v2_src_backend_ns"
    vm_ssh sudo ip address add "$v2_src_backend_host/24" dev mfw-src-host
    vm_ssh sudo ip link set mfw-src-host up
    vm_ssh sudo ip -n "$v2_src_backend_ns" address add "$v2_src_backend/24" dev mfw-src-peer
    vm_ssh sudo ip -n "$v2_src_backend_ns" link set lo up
    vm_ssh sudo ip -n "$v2_src_backend_ns" link set mfw-src-peer up
    vm_ssh sudo ip -n "$v2_src_backend_ns" route add default via "$v2_src_backend_host"
    v2_nat_start_listener issue65-src-host "" host peer "$v2_src_host_port" "$v2_src_gateway"
    v2_nat_start_listener issue65-src-backend "$v2_src_backend_ns" backend peer \
        "$v2_src_backend_port" "$v2_src_backend"
    # docker-sync runs as its own service (installed by the suite, started
    # here; `manyfw enable` installs it from #65 stage 8).
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    vm_ssh sudo systemctl is-active --quiet manyfw-docker-sync.service \
        || die "the docker-sync service did not start"
}

v2_src_teardown() {
    vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager \
        >"$evidence/v2-docker-source-docker-sync.log" 2>&1 || true
    vm_ssh sudo systemctl stop manyfw-docker-sync.service
    v2_nat_stop_listener issue65-src-host || die "the host listener did not stop"
    v2_nat_stop_listener issue65-src-backend || die "the backend listener did not stop"
    vm_ssh sudo docker rm --force "$v2_src_allowed" "$v2_src_other" "$v2_src_reuse" >/dev/null 2>&1 || true
    vm_ssh sudo docker network rm "$v2_src_network" >/dev/null
    vm_ssh sudo ip netns delete "$v2_src_backend_ns" >/dev/null 2>&1 || true
    vm_ssh sudo ip link delete mfw-src-host >/dev/null 2>&1 || true
    v2_src_restore_daemon
}

# Restores Docker's daemon configuration (also the suite's cleanup).
v2_src_restore_daemon() {
    [[ "$v2_src_daemon_touched" == yes ]] || return 0
    if [[ "$v2_src_daemon_existed" == yes ]]; then
        vm_ssh sudo cp -p /tmp/issue65-src-daemon.json.saved /etc/docker/daemon.json || return
    else
        vm_ssh sudo rm -f /etc/docker/daemon.json || return
    fi
    vm_ssh sudo systemctl start docker.socket docker.service || return
    vm_ssh sudo systemctl restart docker || return
    v2_src_daemon_touched=no
}

# Writes the policy, then plans it from a fresh observation
# (docker-source-bundle).
v2_src_plan() {
    local name=$1
    v2_src_policy >"$evidence/$name-policy.toml"
    vm_scp_to "$evidence/$name-policy.toml" "/tmp/issue65-$name-policy.toml"
    vm_ssh sudo manyfw discover --output "/tmp/issue65-$name-observation.json"
    vm_ssh sudo /usr/local/bin/docker-source-bundle "/tmp/issue65-$name-observation.json" \
        "/tmp/issue65-$name-policy.toml" >"$evidence/$name-input.json"
    vm_scp_to "$evidence/$name-input.json" "/tmp/issue65-$name-input.json"
    vm_ssh sudo manyfw plan --input "/tmp/issue65-$name-input.json" >"$evidence/$name-plan.json"
    vm_scp_to "$evidence/$name-plan.json" "/tmp/issue65-plan-$name.json"
}

v2_src_policy() {
    printf 'version = 2\ndefault_action = "allow"\n\n'
    printf '[[rules]]\nid = "issue65-src-host"\nsource = "docker:%s"\ndestination = "host:local-address:%s"\nprotocol = "tcp"\nports = [%s]\naction = "allow"\npriority = 10\n\n' \
        "$v2_src_allowed" "$v2_src_gateway" "$v2_src_host_port"
    printf '[[rules]]\nid = "issue65-src-host-others"\nsource = "cidr:%s"\ndestination = "host:local-address:%s"\nprotocol = "tcp"\nports = [%s]\naction = "deny"\npriority = 20\n\n' \
        "$v2_src_subnet" "$v2_src_gateway" "$v2_src_host_port"
    printf '[[rules]]\nid = "issue65-src-egress"\nsource = "docker:%s"\ndestination = "cidr:%s/32"\nprotocol = "tcp"\nports = [%s]\naction = "allow"\npriority = 30\n\n' \
        "$v2_src_allowed" "$v2_src_backend" "$v2_src_backend_port"
    printf '[[rules]]\nid = "issue65-src-egress-others"\nsource = "cidr:%s"\ndestination = "cidr:%s/32"\nprotocol = "tcp"\nports = [%s]\naction = "deny"\npriority = 40\n' \
        "$v2_src_subnet" "$v2_src_backend" "$v2_src_backend_port"
}

# The plan is applicable; the docker: source is an INPUT and a FORWARD
# allow, each matching the network's bridge, its subnet, and one owned set
# for the identity; the plan explains the set.
v2_src_assert_plan() {
    local name=$1
    python3 - "$evidence/$name-plan.json" "$v2_src_bridge" "$v2_src_subnet" <<'PY' || die "the docker: source plan is not the expected one: $name"
import json, sys
plan = json.load(open(sys.argv[1], encoding="utf-8"))["plan"]
bridge, subnet = sys.argv[2], sys.argv[3]
if plan["applicability"] != "Applicable":
    raise SystemExit(f"the plan is not applicable: {plan['applicability']}")
rules = [op["EnsureRule"] for op in plan["operations"] if "EnsureRule" in op]
sources = [rule for rule in rules if "Docker" in rule["source"]]
paths = sorted((rule["rule_id"], rule["path"]) for rule in sources)
if paths != [("issue65-src-egress", "forward"), ("issue65-src-host", "input")]:
    raise SystemExit(f"unexpected docker: source operations: {paths!r}")
names = set()
for rule in sources:
    source_set = rule.get("source_set") or {}
    names.add(source_set.get("name"))
    if (rule["action"], rule["source_interfaces"], rule["source_subnets"],
            source_set.get("identity"), source_set.get("family")) != \
            ("Allow", [{"Exact": bridge}], [subnet], "docker:issue65-src-allowed", "ipv4"):
        raise SystemExit(f"unexpected docker: source match: {rule!r}")
# KVM run 47891106193: the FORWARD allow admits container egress only, so it
# excludes every Docker bridge (the scenario network's and docker0 among
# them) as output interface; INPUT has no output interface.
for rule in sources:
    excluded = rule.get("excluded_destination_interfaces", [])
    if rule["path"] == "forward":
        if bridge not in excluded or "docker0" not in excluded or sorted(set(excluded)) != sorted(excluded):
            raise SystemExit(f"the FORWARD allow does not exclude the Docker bridges: {excluded!r}")
    elif excluded:
        raise SystemExit(f"the INPUT allow excludes output interfaces: {excluded!r}")
if len(names) != 1 or not next(iter(names)).startswith("docker_src_") \
        or not next(iter(names)).endswith("_v4"):
    raise SystemExit(f"expected one IPv4 owned set: {names!r}")
if not any(line.startswith("docker: source docker:issue65-src-allowed (IPv4) is matched by owned set")
           for line in plan["explanations"]):
    raise SystemExit("the plan does not name the owned set")
PY
}

# Apply's output lists the owned set and its identity.
v2_src_assert_apply_lists() {
    local file=$1 name=$2
    python3 - "$file" <<'PY' || die "Apply did not list the docker: source set: $name"
import json, sys
sets = json.load(open(sys.argv[1], encoding="utf-8")).get("docker_source_sets", [])
if len(sets) != 1 or sets[0]["identity"] != "docker:issue65-src-allowed" \
        or not sets[0]["name"].startswith("docker_src_"):
    raise SystemExit(f"unexpected docker_source_sets: {sets!r}")
PY
}

# The owned table declares the set (ipv4_addr, no flags) and its input and
# forward rules match it.
v2_src_assert_owned_layout() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "owned table lacks the docker: source layout: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
sets = [e["set"] for e in entries if isinstance(e, dict) and "set" in e]
if len(sets) != 1 or sets[0].get("type") != "ipv4_addr" \
        or not sets[0]["name"].startswith("docker_src_") \
        or sets[0].get("flags") != ["timeout"] or sets[0].get("timeout") != 30:
    raise SystemExit(f"unexpected sets (the owned shape is ipv4_addr, flags timeout, timeout 30): {sets!r}")
reference = "@" + sets[0]["name"]
chains = sorted(e["rule"]["chain"] for e in entries if isinstance(e, dict) and "rule" in e
                and any(item.get("match", {}).get("right") == reference
                        for item in e["rule"]["expr"]))
if chains != ["forward", "input"]:
    raise SystemExit(f"the set is not matched by one input and one forward rule: {chains!r}")
# The forward rule excludes the Docker bridges as output interface (and the
# input rule matches no output interface).
for entry in entries:
    if not (isinstance(entry, dict) and "rule" in entry):
        continue
    rule = entry["rule"]
    if not any(item.get("match", {}).get("right") == reference for item in rule["expr"]):
        continue
    exclusions = [item["match"]["right"] for item in rule["expr"]
                  if item.get("match", {}).get("op") == "!="
                  and item["match"].get("left") == {"meta": {"key": "oifname"}}]
    if rule["chain"] == "forward":
        names = exclusions[0] if len(exclusions) == 1 else None
        names = names["set"] if isinstance(names, dict) else [names]
        if "docker0" not in names:
            raise SystemExit(f"the forward rule does not exclude the Docker bridges: {exclusions!r}")
    elif exclusions:
        raise SystemExit(f"the input rule excludes output interfaces: {exclusions!r}")
PY
}

v2_src_assert_no_sets() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "a docker: source set is present where none is planned: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
if any(isinstance(e, dict) and "set" in e for e in entries):
    raise SystemExit("set present")
PY
}

# Two owned-table listings are the same owned state, the elements of the
# docker: source sets excluded (ADR-0007 4.6: they are volatile).
v2_src_assert_same_declarations() {
    python3 - "$1" "$2" <<'PY'
import json, sys
def normalized(path):
    def clean(value):
        if isinstance(value, dict):
            cleaned = {k: clean(v) for k, v in value.items() if k not in {"handle", "packets", "bytes"}}
            if str(cleaned.get("name", "")).startswith("docker_src_"):
                cleaned.pop("elem", None)
            return cleaned
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value
    return clean(json.load(open(path, encoding="utf-8")))
assert normalized(sys.argv[1]) == normalized(sys.argv[2]), "owned state differs beyond set elements"
PY
}

# What holds while the plan is in force and docker-sync has synced:
# the allowed container reaches the host service and the backend, the
# other container on the same network reaches neither.
v2_src_probe_active() {
    local name=$1 allowed other
    allowed=$(v2_src_pid "$v2_src_allowed")
    other=$(v2_src_pid "$v2_src_other")
    v2_src_expect "answered:host $(v2_src_address "$v2_src_allowed")" "$name-allowed-host" \
        "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-other-host" "$other" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect "answered:backend $v2_src_backend_host" "$name-allowed-backend" \
        "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_expect closed "$name-other-backend" "$other" "$v2_src_backend" "$v2_src_backend_port"
    vm_ssh true || die "SSH management did not keep working under the docker: source plan: $name"
}

# The current address of a scenario container on its network.
v2_src_address() {
    vm_ssh sudo docker inspect --format \
        "{{(index .NetworkSettings.Networks \"$v2_src_network\").IPAddress}}" "$1"
}

# Whether the recent journal of the docker-sync service holds `text`
# (waited for briefly: the journal lags the process), kept as evidence.
v2_src_journal_has() {
    local name=$1 text=$2
    for _ in $(seq 1 "$(scaled 10)"); do
        # A journal that cannot be read is no evidence either way: fail the
        # scenario instead of reading it as "the text is absent".
        vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager \
            --output=cat --lines=200 >"$evidence/$name-docker-sync.log" 2>&1 \
            || die "the docker-sync journal cannot be read: $name"
        grep -qF -- "$text" "$evidence/$name-docker-sync.log" && return 0
        sleep 1
    done
    return 1
}

# Waits until the killed writer is really gone: the unit has no main process
# and is no longer active or starting. Until then a refresh may still land,
# so no lease sampled before is the last one.
v2_src_wait_writer_gone() {
    local name=$1 pid='' state=''
    for _ in $(seq 1 "$(scaled 20)"); do
        pid=$(vm_ssh systemctl show --property=MainPID --value manyfw-docker-sync.service) \
            || die "cannot read the docker-sync main process: $name"
        state=$(vm_ssh systemctl show --property=ActiveState --value manyfw-docker-sync.service) \
            || die "cannot read the docker-sync state: $name"
        if [[ "$pid" == 0 && "$state" != active && "$state" != activating ]]; then
            printf 'MainPID=%s ActiveState=%s\n' "$pid" "$state" >"$evidence/$name-writer-gone.txt"
            return 0
        fi
        sleep 0.5
    done
    die "the killed docker-sync writer did not exit (MainPID=$pid, $state): $name"
}

# The longest remaining lease among the set's live elements and the guest's
# monotonic seconds (/proc/uptime), read in one guest call so both describe
# the same instant, whatever the SSH round trip costs. Taken only after the
# writer is confirmed gone: nothing can refresh a lease after it.
v2_src_lease_and_uptime() {
    vm_ssh sudo python3 -c '
import json, subprocess, sys
listing = json.loads(subprocess.run(
    ["nft", "--json", "list", "table", "inet", "manyfw"],
    check=True, capture_output=True, text=True).stdout)
sets = [e["set"] for e in listing["nftables"] if "set" in e]
if len(sets) != 1:
    raise SystemExit(f"expected one docker: source set, found {sets!r}")
left = [e["elem"]["expires"] for e in sets[0].get("elem", [])
        if isinstance(e, dict) and "expires" in e.get("elem", {})]
if not left:
    raise SystemExit("no live element with an expiry")
uptime = open("/proc/uptime", encoding="ascii").read().split()[0]
print(max(left), uptime)'
}

# Holds systemd from restarting the service (a runtime drop-in), so the set
# a killed watcher leaves can be observed; the suite's cleanup removes it.
v2_src_disable_restart() {
    vm_ssh sudo install -d -m 0755 /run/systemd/system/manyfw-docker-sync.service.d || return
    vm_ssh sudo bash -c "printf '[Service]\nRestart=no\n' >/run/systemd/system/manyfw-docker-sync.service.d/issue65-no-restart.conf" || return
    vm_ssh sudo systemctl daemon-reload
}

# Masks the unit's ExecStopPost= (a runtime drop-in), so nothing that runs
# when the main process dies can empty the set: only the kernel can.
v2_src_disable_stop_post() {
    vm_ssh sudo install -d -m 0755 /run/systemd/system/manyfw-docker-sync.service.d || return
    vm_ssh sudo bash -c "printf '[Service]\nExecStopPost=\n' >/run/systemd/system/manyfw-docker-sync.service.d/issue65-no-stop-post.conf" || return
    vm_ssh sudo systemctl daemon-reload
}

v2_src_allow_restart() {
    vm_ssh sudo rm -f /run/systemd/system/manyfw-docker-sync.service.d/issue65-no-restart.conf \
        /run/systemd/system/manyfw-docker-sync.service.d/issue65-no-stop-post.conf || return
    vm_ssh sudo systemctl daemon-reload
}

v2_docker_source_scenario() {
    local name=v2-docker-source output transaction_id pending_id token allowed since result lease killed_at empty_at
    seam3_begin v2_docker_source_timeout_rollback "$name"
    v2_src_setup
    v2_src_plan "$name"
    v2_src_assert_plan "$name"
    seam3_owned_table_snapshot "$evidence/$name-checkpoint-before.json"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-before.json"

    # Timeout rollback: the unconfirmed plan is in force once docker-sync
    # fills its set, then the deadline restores the checkpoint (the v1
    # baseline: no set) exactly.
    # A long deadline: docker-sync fills the set within its 10 s resync,
    # then four probes run, before the deadline rolls back.
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 120)
    save_apply "$name-pending-apply" "$output"
    v2_src_assert_apply_lists "$evidence/$name-pending-apply.json" "$name"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-pending.json"
    v2_src_assert_owned_layout "$evidence/$name-pending.json" "$name"
    v2_src_wait_elements "$name-pending" "$v2_src_allowed_address"
    v2_src_probe_active "$name-pending"
    wait_state rolled_back 150 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-rolled-back.json"
    assert_same_json_ignoring_counters "$evidence/$name-checkpoint-before.json" \
        "$evidence/$name-rolled-back.json" \
        || die "the timeout rollback did not restore the checkpoint exactly: $name"
    v2_src_assert_no_sets "$evidence/$name-rolled-back.json" "$name"
    mark v2_docker_source_timeout_rollback Passed

    # Confirmed over a new SSH connection: the right container is allowed to
    # the host service (INPUT) and the backend (FORWARD), another container
    # on the same network is denied both.
    current_stage=v2_docker_source_allow_and_deny
    output=$(apply_plan "/tmp/issue65-plan-$name.json" 60)
    save_apply "$name-apply" "$output"
    v2_src_assert_apply_lists "$evidence/$name-apply.json" "$name"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    v2_src_wait_elements "$name-unconfirmed" "$v2_src_allowed_address"
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_src_probe_active "$name-confirmed"
    seam3_owned_table_snapshot "$evidence/$name-confirmed.json"
    v2_src_assert_owned_layout "$evidence/$name-confirmed.json" "$name"
    vm_ssh sudo nft --json list ruleset >"$evidence/$name-ruleset-after.json"
    assert_foreign_rules_preserved "$evidence/$name-ruleset-before.json" \
        "$evidence/$name-ruleset-after.json" \
        || die "the docker: source Apply changed foreign nftables state: $name"
    mark v2_docker_source_allow_and_deny Passed

    # Recreate, address reuse, readdress: the dead container's address is
    # deleted, a container of another identity reusing it is denied, and
    # the recreated container's new address is synced.
    current_stage=v2_docker_source_recreate_readdress_reuse
    vm_ssh sudo docker rm --force "$v2_src_allowed" >/dev/null
    v2_src_wait_elements "$name-after-removal" ""
    v2_src_run "$v2_src_reuse" "$v2_src_reuse" "$v2_src_allowed_address"
    v2_src_wait_elements "$name-reused" ""
    v2_src_expect closed "$name-reuse-host" "$(v2_src_pid "$v2_src_reuse")" \
        "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-reuse-backend" "$(v2_src_pid "$v2_src_reuse")" \
        "$v2_src_backend" "$v2_src_backend_port"
    vm_ssh sudo docker rm --force "$v2_src_reuse" >/dev/null
    v2_src_run "$v2_src_allowed" "$v2_src_allowed" "$v2_src_readdressed"
    v2_src_wait_elements "$name-readdressed" "$v2_src_readdressed"
    v2_src_probe_active "$name-readdressed"
    mark v2_docker_source_recreate_readdress_reuse Passed

    # The Docker daemon stops (its containers kept by live-restore): the
    # event stream breaks and docker-sync empties the set, so the allowed
    # container is denied; Docker back, the set is refilled.
    current_stage=v2_docker_source_daemon_stop_flushes
    allowed=$(v2_src_pid "$v2_src_allowed")
    vm_ssh sudo systemctl stop docker.socket docker.service
    v2_src_wait_elements "$name-daemon-stopped" ""
    v2_src_expect closed "$name-daemon-stopped-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-daemon-stopped-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    vm_ssh sudo systemctl is-active --quiet manyfw-docker-sync.service \
        || die "docker-sync stopped with Docker instead of keeping the set empty"
    vm_ssh sudo systemctl start docker.socket docker.service
    v2_src_wait_elements "$name-daemon-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-daemon-restarted"
    mark v2_docker_source_daemon_stop_flushes Passed

    # The synchroniser service stops (audit H1: a stale element keeps
    # admitting): SIGTERM makes the watcher delete the elements before it
    # exits and ExecStopPost runs the element-only flush, so nothing stays
    # admitted and the allowed container is denied both destinations;
    # started again, the set is refilled.
    current_stage=v2_docker_source_service_stop_flushes
    vm_ssh sudo systemctl stop manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-stopped" ""
    if vm_ssh sudo systemctl is-active --quiet manyfw-docker-sync.service; then
        die "the docker-sync service is active after systemctl stop"
    fi
    allowed=$(v2_src_pid "$v2_src_allowed")
    v2_src_expect closed "$name-service-stopped-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-service-stopped-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_journal_has "$name-service-stopped" "emptied the docker: source sets (stop requested)" \
        || die "the stopped watcher did not report emptying the sets on SIGTERM: $name"
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-service-restarted"
    mark v2_docker_source_service_stop_flushes Passed

    # The watcher is killed (SIGKILL: it can run nothing): the unit's
    # ExecStopPost flush empties the set. Restart= is held off so the empty
    # set is observable; the service result must be `signal`, and the
    # journal must show the flush (not the watcher's SIGTERM path).
    current_stage=v2_docker_source_service_kill_flushes
    v2_src_disable_restart || die "cannot hold the docker-sync service from restarting"
    vm_ssh sudo systemctl kill --signal=SIGKILL --kill-whom=main manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-killed" ""
    result=$(vm_ssh systemctl show --property=Result --value manyfw-docker-sync.service) \
        || die "cannot read the docker-sync service result"
    printf '%s\n' "$result" >"$evidence/$name-service-killed-result.txt"
    [[ "$result" == signal ]] \
        || die "the docker-sync service was not killed by a signal (result: $result): $name"
    v2_src_journal_has "$name-service-killed" "emptied the docker: source sets (docker-sync --flush)" \
        || die "ExecStopPost did not report emptying the sets after SIGKILL: $name"
    allowed=$(v2_src_pid "$v2_src_allowed")
    v2_src_expect closed "$name-service-killed-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-service-killed-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_allow_restart || die "cannot restore the docker-sync service restart policy"
    vm_ssh sudo systemctl reset-failed manyfw-docker-sync.service || true
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-killed-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-service-killed-restarted"
    mark v2_docker_source_service_kill_flushes Passed

    # The kernel-enforced lifetime (audit): with the unit's ExecStopPost=
    # masked and Restart= held off, a killed watcher leaves nothing that can
    # empty the set, and every element still expires on its own within the
    # element timeout (30 s) plus a margin. No flush runs (the journal has
    # none since the kill), and the allowed container is then denied.
    current_stage=v2_docker_source_service_kill_expires_without_flush
    v2_src_disable_restart || die "cannot hold the docker-sync service from restarting"
    v2_src_disable_stop_post || die "cannot mask the docker-sync ExecStopPost"
    v2_src_wait_elements "$name-service-expiry-filled" "$v2_src_readdressed"
    since=$(vm_ssh date '+%Y-%m-%d %H:%M:%S') || die "cannot read the guest clock"
    vm_ssh sudo systemctl kill --signal=SIGKILL --kill-whom=main manyfw-docker-sync.service
    # The writer must be gone before the lease is sampled: until it is, a
    # refresh may still land and the sample would not be the last lease. One
    # guest call then reads the remaining lease and the guest's clock.
    v2_src_wait_writer_gone "$name-service-expired"
    sample=$(v2_src_lease_and_uptime) \
        || die "cannot sample the remaining lease and the guest clock: $name"
    printf '%s\n' "$sample" >"$evidence/$name-service-expired-sample.txt"
    lease=${sample%% *}
    killed_at=${sample##* }
    v2_src_wait_elements_within "$name-service-expired" "" "$(scaled 50)"
    empty_at=$(vm_ssh cat /proc/uptime | cut -d' ' -f1) || die "cannot read the guest uptime: $name"
    # The set emptied by itself, when the last lease ran out: no earlier (a
    # flush would be faster), and no later than that lease plus a small
    # margin, and never past the fixed element timeout plus the margin. The
    # guest's own clock measures it; the numbers are evidence.
    python3 - "$lease" "$killed_at" "$empty_at" \
        >"$evidence/$name-service-expired-timing.json" <<'PY' \
        || die "the set did not expire when its last lease ran out: $name ($(<"$evidence/$name-service-expired-timing.json"))"
import json, sys
lease, killed, empty = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
elapsed = empty - killed
margin, fixed = 6.0, 30.0
result = {"last_lease_seconds": lease, "elapsed_seconds": round(elapsed, 3),
          "margin_seconds": margin, "fixed_timeout_seconds": fixed}
print(json.dumps(result))
if not (lease - 3.0 <= elapsed <= lease + margin and elapsed <= fixed + margin):
    sys.exit(1)
PY
    result=$(vm_ssh systemctl show --property=Result --value manyfw-docker-sync.service) \
        || die "cannot read the docker-sync service result"
    [[ "$result" == signal ]] \
        || die "the docker-sync service was not killed by a signal (result: $result): $name"
    vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager --output=cat \
        --since "$since" >"$evidence/$name-service-expired-docker-sync.log" 2>&1 \
        || die "the docker-sync journal cannot be read: $name"
    if grep -qF -e "emptied the docker: source sets" -e "docker-sync --flush" \
        "$evidence/$name-service-expired-docker-sync.log"; then
        die "a flush ran after the kill; the set did not expire by itself: $name"
    fi
    allowed=$(v2_src_pid "$v2_src_allowed")
    v2_src_expect closed "$name-service-expired-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-service-expired-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_allow_restart || die "cannot restore the docker-sync service units"
    vm_ssh sudo systemctl reset-failed manyfw-docker-sync.service || true
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-expired-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-service-expired-restarted"
    mark v2_docker_source_service_kill_expires_without_flush Passed

    # The confirmed plan is now the checkpoint: the suite's v1 baseline left
    # unconfirmed removes the set while pending; at its deadline the
    # checkpoint is restored with the set declared (empty: the checkpoint
    # never holds elements), and docker-sync refills it.
    current_stage=v2_docker_source_checkpoint_rollback
    seam3_owned_table_snapshot "$evidence/$name-before-replacement.json"
    output=$(apply_plan /tmp/issue24-plan-v4.json 30)
    save_apply "$name-replacement-apply" "$output"
    pending_id=$(seam3_json_field "$output" transaction_id)
    wait_state confirmation 10 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-pending.json"
    v2_src_assert_no_sets "$evidence/$name-replacement-pending.json" "$name"
    wait_state rolled_back 60 "$pending_id" >/dev/null
    seam3_owned_table_snapshot "$evidence/$name-replacement-rolled-back.json"
    v2_src_assert_same_declarations "$evidence/$name-before-replacement.json" \
        "$evidence/$name-replacement-rolled-back.json" \
        || die "the rollback did not restore the checkpoint with its set declaration: $name"
    v2_src_assert_owned_layout "$evidence/$name-replacement-rolled-back.json" "$name"
    v2_src_wait_elements "$name-replacement-refilled" "$v2_src_readdressed"
    v2_src_probe_active "$name-replacement-rolled-back"
    mark v2_docker_source_checkpoint_rollback Passed

    # Back to the suite's confirmed v1 baseline plan, then clean up.
    output=$(apply_plan /tmp/issue24-plan-v4.json 60)
    save_apply "$name-baseline-apply" "$output"
    transaction_id=$(seam3_json_field "$output" transaction_id)
    token=$(seam3_json_field "$output" confirmation_token)
    confirm_apply "$transaction_id" "$token" >"$evidence/$name-baseline-confirm.json"
    wait_state confirmed 10 "$transaction_id" >/dev/null
    v2_src_teardown
    seam3_end
}
