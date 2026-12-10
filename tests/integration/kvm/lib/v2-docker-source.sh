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
# H1), and since the owner decision of 2026-12-09 nothing deletes an element:
# docker-sync only CREATES timed elements (an add with NLM_F_EXCL), alternating between the two sets of
# an owned pair, and what it stops justifying expires on its own within the
# element timeout. `systemctl stop` (SIGTERM) and SIGKILL of the main
# process (the scenario holds Restart= off with a runtime drop-in so the
# expiry can be observed before systemd would start it again) both leave the
# kernel to empty the pair; the scenario measures it against the remaining
# lease sampled after the writer is confirmed gone. A healthy watcher keeps
# the allowed container admitted without a gap while it renews across the
# pair (a probe at least every 2 s for more than 60 s, zero failures), and no
# docker-sync batch or journal line deletes anything.

v2_src_network=issue65-src
v2_src_bridge=mfw-src0
v2_src_subnet=172.30.65.0/24
v2_src_gateway=172.30.65.1
v2_src_allowed=issue65-src-allowed
v2_src_other=issue65-src-other
# The namespace chain scenario: M joins the allowed container's namespace
# (the same identity), S joins M's (another identity).
v2_src_chain_middle=issue65-src-chain-middle
v2_src_chain_sidecar=issue65-src-chain-sidecar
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

# The addresses held by either set of the owned docker: source pair, sorted,
# one per line (an address counts if listed in either: docker-sync renews by
# adding it to the other set).
v2_src_elements() {
    vm_ssh sudo nft --json list table inet manyfw | python3 -c '
import json, sys
sets = [e["set"] for e in json.load(sys.stdin)["nftables"] if "set" in e]
names = sorted(s["name"] for s in sets)
if len(sets) != 2 or not names[0].startswith("docker_src_") \
        or names[0][:-2] != names[1][:-2] or [n[-2:] for n in names] != ["_a", "_b"]:
    raise SystemExit(f"expected one docker: source set pair, found {names!r}")
# A set with flags timeout lists each element as an object with its
# timeout and the time left; a plain string is accepted as well.
held = {e["elem"]["val"] if isinstance(e, dict) else e
        for s in sets for e in s.get("elem", [])}
for element in sorted(held):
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
    vm_ssh sudo docker rm --force "$v2_src_chain_sidecar" "$v2_src_chain_middle" \
        "$v2_src_allowed" "$v2_src_other" "$v2_src_reuse" >/dev/null 2>&1 || true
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

v2_src_assert_owned_layout() {
    local snapshot=$1 name=$2
    python3 - "$snapshot" <<'PY' || die "owned table lacks the docker: source layout: $name"
import json, sys
entries = json.load(open(sys.argv[1], encoding="utf-8")).get("nftables", [])
sets = [e["set"] for e in entries if isinstance(e, dict) and "set" in e]
names = sorted(s["name"] for s in sets)
if len(sets) != 2 or not names[0].startswith("docker_src_") \
        or names[0][:-2] != names[1][:-2] or [n[-2:] for n in names] != ["_a", "_b"]:
    raise SystemExit(f"expected one owned set pair (_a, _b): {names!r}")
for owned in sets:
    if owned.get("type") != "ipv4_addr" or owned.get("flags") != ["timeout"] \
            or owned.get("timeout") != 30:
        raise SystemExit(f"unexpected set (the owned shape is ipv4_addr, flags timeout, timeout 30): {owned!r}")
references = {"@" + name: name[-1] for name in names}
matched = {}
for entry in entries:
    if not (isinstance(entry, dict) and "rule" in entry):
        continue
    rule = entry["rule"]
    # A match's `right` is a string (a set reference such as "@name") or a
    # JSON object (set, prefix, range, ...): an object is never a set
    # reference, and cannot be looked up in a dict (it is unhashable).
    hits = [item["match"]["right"] for item in rule["expr"]
            if isinstance(item.get("match", {}).get("right"), str)
            and item["match"]["right"] in references]
    if not hits:
        continue
    if len(hits) != 1:
        raise SystemExit(f"a rule matches more than one set of the pair: {hits!r}")
    matched.setdefault(rule["chain"], []).append(references[hits[0]])
    # The forward rule excludes the Docker bridges as output interface (and
    # the input rule matches no output interface).
    exclusions = [item["match"]["right"] for item in rule["expr"]
                  if item.get("match", {}).get("op") == "!="
                  and item["match"].get("left") == {"meta": {"key": "oifname"}}]
    if rule["chain"] == "forward":
        names_out = exclusions[0] if len(exclusions) == 1 else None
        names_out = names_out.get("set", []) if isinstance(names_out, dict) else [names_out]
        if "docker0" not in names_out:
            raise SystemExit(f"the forward rule does not exclude the Docker bridges: {exclusions!r}")
    elif exclusions:
        raise SystemExit(f"the input rule excludes output interfaces: {exclusions!r}")
# Every source accept is emitted twice: one rule per set of the pair, in
# each of the input and forward chains.
if {chain: sorted(slots) for chain, slots in matched.items()} != \
        {"forward": ["a", "b"], "input": ["a", "b"]}:
    raise SystemExit(f"the pair is not matched by one input and one forward rule per set: {matched!r}")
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

# docker-sync logs "docker-sync: collected Docker in N ms" every step (and a
# WARNING above 3 s, 60% of the 5 s age bound of an observation). Saves the
# steps' count, minimum, median and maximum of one journal as evidence: the
# real-host margin against that bound. Fails when the log has no such line.
v2_src_collection_durations() {
    python3 - "$1" "$2" <<'PY'
import json, re, statistics, sys
text = open(sys.argv[1], encoding="utf-8").read()
millis = [int(m) for m in re.findall(r"docker-sync: collected Docker in ([0-9]+) ms", text)]
if not millis:
    raise SystemExit("no collection duration is logged")
summary = {"steps": len(millis), "min_ms": min(millis), "median_ms": statistics.median(millis),
           "max_ms": max(millis), "warning_threshold_ms": 3000, "age_bound_ms": 5000}
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(summary, target, indent=2)
    target.write("\n")
PY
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

# The longest remaining lease among the pair's live elements and the guest's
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
if len(sets) != 2:
    raise SystemExit(f"expected one docker: source set pair, found {sets!r}")
left = [e["elem"]["expires"] for s in sets for e in s.get("elem", [])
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

v2_src_allow_restart() {
    vm_ssh sudo rm -f /run/systemd/system/manyfw-docker-sync.service.d/issue65-no-restart.conf || return
    vm_ssh sudo systemctl daemon-reload
}

# Probes the allowed container's connection to the host service every 0.5 s
# for `seconds` seconds from inside its network namespace, in one guest
# call (so the probe rate does not depend on SSH round trips), and fails the
# scenario on a single failed attempt, a probe gap over 2 s, or fewer than
# half the possible attempts: the healthy watcher must keep the container
# admitted without a gap while it renews across the pair.
v2_src_probe_continuously() {
    local name=$1 seconds=$2 pid=$3 address=$4
    vm_ssh sudo nsenter "--net=/proc/$pid/ns/net" python3 -I -c '
import json, socket, sys, time
host, port, seconds, own = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
expected = f"host {own}"
attempts, failures, longest_gap = 0, [], 0.0
start = last = time.monotonic()
while time.monotonic() - start < seconds:
    attempted = time.monotonic()
    longest_gap = max(longest_gap, attempted - last)
    last = attempted
    attempts += 1
    try:
        with socket.create_connection((host, port), timeout=1.5) as connection:
            data = connection.recv(256).decode("ascii", "replace").strip()
        if not data.startswith(expected):
            failures.append([round(attempted - start, 2), f"unexpected answer {data!r}"])
    except OSError as error:
        failures.append([round(attempted - start, 2), str(error)])
    time.sleep(max(0.0, 0.5 - (time.monotonic() - attempted)))
print(json.dumps({"attempts": attempts, "failures": failures,
                  "longest_gap_seconds": round(longest_gap, 3),
                  "duration_seconds": round(time.monotonic() - start, 1)}))
' "$v2_src_gateway" "$v2_src_host_port" "$seconds" "$address" \
        >"$evidence/$name-continuous-probe.json" 2>"$evidence/$name-continuous-probe.stderr" \
        || die "the continuous probe could not run: $name ($(<"$evidence/$name-continuous-probe.stderr"))"
    python3 - "$evidence/$name-continuous-probe.json" "$seconds" <<'PY' \
        || die "the allowed container was not admitted continuously: $name ($(<"$evidence/$name-continuous-probe.json"))"
import json, sys
result = json.load(open(sys.argv[1], encoding="utf-8"))
seconds = float(sys.argv[2])
if result["failures"] or result["longest_gap_seconds"] > 2.0 or result["attempts"] < seconds / 2 \
        or result["duration_seconds"] < seconds:
    sys.exit(1)
PY
}

# Starts an idle, labelled container in the network namespace of `target`
# (`--network container:<target>`: Docker joins the target's process).
v2_src_run_in_namespace_of() {
    local name=$1 identity=$2 target=$3
    vm_ssh sudo docker rm --force "$name" >/dev/null 2>&1 || true
    vm_ssh sudo docker run --detach --restart=no --name "$name" \
        --label "com.manyfw.service-id=$identity" --network "container:$target" \
        "$v2_src_image" python3 -c 'import time; time.sleep(10**9)' \
        >"$evidence/v2-docker-source-$name-id.txt"
}

# Records that the namespace identity was read on this guest: the guest's own
# stat of the namespace files, the cgroup line format the verification reads
# (the process cgroup names the full container ID), and manyfw's discovery
# JSON, whose `netns` of both containers must be the same device and inode
# the kernel reports (they share one namespace) with no `netns_gap`.
v2_src_record_namespace_identity() {
    local name=$1 web=$2 sidecar=$3 web_pid=$4 sidecar_pid=$5 web_id sidecar_id who pid id
    web_id=$(vm_ssh sudo docker inspect --format '{{.Id}}' "$web") || die "cannot read the ID of $web"
    sidecar_id=$(vm_ssh sudo docker inspect --format '{{.Id}}' "$sidecar") || die "cannot read the ID of $sidecar"
    for who in web sidecar; do
        if [[ "$who" == web ]]; then pid=$web_pid id=$web_id; else pid=$sidecar_pid id=$sidecar_id; fi
        vm_ssh sudo cat "/proc/$pid/cgroup" >"$evidence/$name-$who-cgroup.txt" \
            || die "cannot read the cgroup of the $who process: $name"
        vm_ssh sudo stat -L -c '%d %i' "/proc/$pid/ns/net" >"$evidence/$name-$who-ns-net.txt" \
            || die "cannot stat the network namespace of the $who process: $name"
        grep -qF -- "$id" "$evidence/$name-$who-cgroup.txt" \
            || die "the cgroup of the $who process does not name the full container ID on this guest: $name"
    done
    [[ "$(<"$evidence/$name-web-ns-net.txt")" == "$(<"$evidence/$name-sidecar-ns-net.txt")" ]] \
        || die "the sidecar is not in the allowed container's network namespace: $name"
    vm_ssh sudo manyfw discover --output "/tmp/issue65-$name-observation.json" \
        || die "manyfw discovery failed: $name"
    vm_ssh sudo cat "/tmp/issue65-$name-observation.json" >"$evidence/$name-observation.json" \
        || die "cannot read the discovery output: $name"
    python3 - "$evidence/$name-observation.json" "$web_id" "$sidecar_id" \
        "$evidence/$name-web-ns-net.txt" "$evidence/$name-namespace-identity.json" <<'PY' \
        || die "discovery did not identify the shared network namespace of both containers: $name"
import json, pathlib, sys
containers = json.load(open(sys.argv[1], encoding="utf-8"))["docker"]["containers"]
found = {}
for label, container_id in (("web", sys.argv[2]), ("sidecar", sys.argv[3])):
    matches = [c for c in containers if c["instance"]["id"] in (container_id, container_id[:12])
               or container_id.startswith(c["instance"]["id"])]
    if len(matches) != 1:
        raise SystemExit(f"{label}: expected one discovered container, found {len(matches)}")
    found[label] = matches[0]
    if matches[0].get("netns_gap"):
        raise SystemExit(f"{label}: the namespace could not be identified: {matches[0]['netns_gap']}")
    if not isinstance(matches[0].get("netns"), dict):
        raise SystemExit(f"{label}: discovery shows no netns")
if found["web"]["netns"] != found["sidecar"]["netns"]:
    raise SystemExit(f"web and sidecar differ: {found['web']['netns']} {found['sidecar']['netns']}")
kernel_dev, kernel_ino = (int(v) for v in pathlib.Path(sys.argv[4]).read_text().split())
if found["web"]["netns"].get("ino") != kernel_ino:
    raise SystemExit(f"discovery inode {found['web']['netns']} is not the kernel's {kernel_ino}")
json.dump({"web": {"names": found["web"].get("names"), "netns": found["web"]["netns"]},
           "sidecar": {"names": found["sidecar"].get("names"), "netns": found["sidecar"]["netns"]},
           "kernel": {"dev": kernel_dev, "ino": kernel_ino}},
          open(sys.argv[5], "w", encoding="utf-8"), indent=2)
PY
}

# `manyfw forward-check` must not report the pair as in sync (it is `unknown`
# or `drifted`, exit status 1) while docker-sync withholds an address.
v2_src_forward_check_not_in_sync() {
    local name=$1 rc=0
    vm_ssh sudo manyfw forward-check >"$evidence/$name.json" 2>"$evidence/$name.err" || rc=$?
    printf '%s\n' "$rc" >"$evidence/$name.exit-status.txt"
    python3 - "$evidence/$name.json" "$rc" <<'PY' \
        || die "forward-check reported the pair as in sync (or not at all) while an address is withheld: $name"
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
if report.get("status") not in ("unknown", "drifted") or sys.argv[2] != "1":
    raise SystemExit(f"forward-check status {report.get('status')!r}, exit {sys.argv[2]}: {report.get('details')!r}")
PY
}

# The round-6 chain: web <- M (`container:web`, the same identity) <- S
# (`container:M`, another identity), then M stops. S stays in web's namespace
# (its process holds it), which only the inode shows: docker-sync must stop
# renewing web's address (nothing is deleted: the pair expires on its own),
# web's connections to the allowed destinations are denied, and
# `forward-check` is not in sync. With S and M removed, web is admitted again.
v2_src_namespace_chain() {
    local name=$1 web=$2 address=$3 web_pid sidecar_pid since seen=no
    web_pid=$(v2_src_pid "$web")
    v2_src_wait_elements "$name-before" "$address"
    v2_src_expect "answered:host $address" "$name-before-host" "$web_pid" "$v2_src_gateway" "$v2_src_host_port"
    since=$(vm_ssh date '+%Y-%m-%d %H:%M:%S') || die "cannot read the guest clock"
    v2_src_run_in_namespace_of "$v2_src_chain_middle" "$web" "$web"
    v2_src_run_in_namespace_of "$v2_src_chain_sidecar" "issue65-src-chain-sidecar" "$v2_src_chain_middle"
    sidecar_pid=$(v2_src_pid "$v2_src_chain_sidecar")
    v2_src_record_namespace_identity "$name-identity" "$web" "$v2_src_chain_sidecar" "$web_pid" "$sidecar_pid"
    vm_ssh sudo docker stop --time 1 "$v2_src_chain_middle" >/dev/null \
        || die "cannot stop the middle container: $name"
    # docker-sync says why it stops renewing (the namespace), then the pair
    # empties by expiry within the element timeout plus a margin.
    for _ in $(seq 1 "$(scaled 30)"); do
        vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager --output=cat \
            --since "$since" >"$evidence/$name-docker-sync.log" 2>&1 \
            || die "the docker-sync journal cannot be read: $name"
        if grep -qE 'not (renewing|admitting) .*network namespace' "$evidence/$name-docker-sync.log"; then
            seen=yes
            break
        fi
        sleep 1
    done
    [[ "$seen" == yes ]] \
        || die "docker-sync did not report the shared network namespace as the reason it withholds web: $name"
    v2_src_wait_elements_within "$name-withheld" "" "$(scaled 50)"
    v2_src_expect closed "$name-withheld-host" "$web_pid" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-withheld-backend" "$web_pid" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_forward_check_not_in_sync "$name-forward-check"
    # Removing the sidecars returns web to its own namespace alone.
    vm_ssh sudo docker rm --force "$v2_src_chain_sidecar" "$v2_src_chain_middle" >/dev/null \
        || die "cannot remove the chain containers: $name"
    v2_src_wait_elements "$name-readmitted" "$address"
    v2_src_probe_active "$name-readmitted"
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
    # A long deadline: docker-sync fills the set within its 5 s step,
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
    # not renewed and expires within the element timeout (nothing deletes
    # it), a container of another identity reusing it once it is gone is
    # denied, and the recreated container's new address is synced.
    current_stage=v2_docker_source_recreate_readdress_reuse
    vm_ssh sudo docker rm --force "$v2_src_allowed" >/dev/null
    v2_src_wait_elements_within "$name-after-removal" "" "$(scaled 50)"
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
    # event stream breaks and docker-sync renews nothing (it deletes nothing
    # either), so the pair expires on its own within the element timeout
    # and the allowed container is then denied; Docker back, the pair is
    # refilled.
    current_stage=v2_docker_source_daemon_stop_expires
    allowed=$(v2_src_pid "$v2_src_allowed")
    vm_ssh sudo systemctl stop docker.socket docker.service
    v2_src_wait_elements_within "$name-daemon-stopped" "" "$(scaled 50)"
    v2_src_expect closed "$name-daemon-stopped-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-daemon-stopped-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    vm_ssh sudo systemctl is-active --quiet manyfw-docker-sync.service \
        || die "docker-sync stopped with Docker instead of staying up without renewing"
    vm_ssh sudo systemctl start docker.socket docker.service
    v2_src_wait_elements "$name-daemon-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-daemon-restarted"
    mark v2_docker_source_daemon_stop_expires Passed

    # The synchroniser service stops (audit H1: a stale element keeps
    # admitting): SIGTERM makes the watcher exit without touching the sets
    # (there is no flush and no stop hook), so what it added expires on its
    # own within the element timeout and the allowed container is then
    # denied both destinations; started again, the pair is refilled.
    current_stage=v2_docker_source_service_stop_expires
    vm_ssh sudo systemctl stop manyfw-docker-sync.service
    if vm_ssh sudo systemctl is-active --quiet manyfw-docker-sync.service; then
        die "the docker-sync service is active after systemctl stop"
    fi
    v2_src_wait_elements_within "$name-service-stopped" "" "$(scaled 50)"
    allowed=$(v2_src_pid "$v2_src_allowed")
    v2_src_expect closed "$name-service-stopped-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-service-stopped-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_journal_has "$name-service-stopped" "stop requested; the docker: source sets expire within the element timeout" \
        || die "the stopped watcher did not report leaving the sets to expire: $name"
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-service-restarted"
    mark v2_docker_source_service_stop_expires Passed

    # The kernel-enforced lifetime (audit): the watcher is killed (SIGKILL:
    # it can run nothing) with Restart= held off, so nothing at all can
    # touch the pair, and every element expires on its own. The service
    # result must be `signal`; with the writer confirmed gone, one guest
    # call samples the longest remaining lease and the guest's clock, and the
    # pair must empty when that lease runs out: no earlier, and no later
    # than it plus a small margin, never past the fixed element timeout plus
    # the margin. No flush exists (the journal since the kill has no line
    # about emptying anything), and the allowed container is then denied.
    current_stage=v2_docker_source_service_kill_expires
    v2_src_disable_restart || die "cannot hold the docker-sync service from restarting"
    v2_src_wait_elements "$name-service-expiry-filled" "$v2_src_readdressed"
    since=$(vm_ssh date '+%Y-%m-%d %H:%M:%S') || die "cannot read the guest clock"
    vm_ssh sudo systemctl kill --signal=SIGKILL --kill-whom=main manyfw-docker-sync.service
    # The writer must be gone before the lease is sampled: until it is, a
    # renewal may still land and the sample would not be the last lease. One
    # guest call then reads the remaining lease and the guest's clock.
    v2_src_wait_writer_gone "$name-service-expired"
    sample=$(v2_src_lease_and_uptime) \
        || die "cannot sample the remaining lease and the guest clock: $name"
    printf '%s\n' "$sample" >"$evidence/$name-service-expired-sample.txt"
    lease=${sample%% *}
    killed_at=${sample##* }
    v2_src_wait_elements_within "$name-service-expired" "" "$(scaled 50)"
    empty_at=$(vm_ssh cat /proc/uptime | cut -d' ' -f1) || die "cannot read the guest uptime: $name"
    # The pair emptied by itself, when the last lease ran out: no earlier,
    # and no later than that lease plus a small margin, and never past the
    # fixed element timeout plus the margin. The guest's own clock measures
    # it; the numbers are evidence.
    python3 - "$lease" "$killed_at" "$empty_at" \
        >"$evidence/$name-service-expired-timing.json" <<'PY' \
        || die "the pair did not expire when its last lease ran out: $name ($(<"$evidence/$name-service-expired-timing.json"))"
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
    if grep -qiE -e "emptied|flush|deleted" "$evidence/$name-service-expired-docker-sync.log"; then
        die "something emptied or deleted after the kill; the pair did not expire by itself: $name"
    fi
    allowed=$(v2_src_pid "$v2_src_allowed")
    v2_src_expect closed "$name-service-expired-host" "$allowed" "$v2_src_gateway" "$v2_src_host_port"
    v2_src_expect closed "$name-service-expired-backend" "$allowed" "$v2_src_backend" "$v2_src_backend_port"
    v2_src_allow_restart || die "cannot restore the docker-sync service restart policy"
    vm_ssh sudo systemctl reset-failed manyfw-docker-sync.service || true
    vm_ssh sudo systemctl start manyfw-docker-sync.service
    v2_src_wait_elements "$name-service-expired-restarted" "$v2_src_readdressed"
    v2_src_probe_active "$name-service-expired-restarted"
    mark v2_docker_source_service_kill_expires Passed

    # A healthy watcher keeps the allowed container admitted without a gap
    # on the guest's real kernel: renewal is a create in the other set of the
    # pair (never a delete, never an add), so a refresh gap would show as
    # a failed probe. More than 60 s (two renewal rounds and more), a probe
    # every 0.5 s from inside the container, zero failures. The journal must
    # show creates in both sets of the pair (the alternation really happened).
    current_stage=v2_docker_source_healthy_watcher_continuous
    allowed=$(v2_src_pid "$v2_src_allowed")
    since=$(vm_ssh date '+%Y-%m-%d %H:%M:%S') || die "cannot read the guest clock"
    v2_src_probe_continuously "$name-healthy" "$(scaled 70)" "$allowed" "$v2_src_readdressed"
    vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager --output=cat \
        --since "$since" >"$evidence/$name-healthy-docker-sync.log" 2>&1 \
        || die "the docker-sync journal cannot be read: $name"
    for slot in _a _b; do
        grep -qE "submitted docker_src_[0-9a-f]{16}_v4${slot}: added $v2_src_readdressed" \
            "$evidence/$name-healthy-docker-sync.log" \
            || die "no renewal reached the $slot set during the healthy window: $name"
    done
    # The collection of Docker is most of an observation's age (the bound is
    # 5 s): a healthy watcher on this guest never warns of a slow one, and the
    # durations it logged every step are kept as the real-host margin.
    if grep -qF 'docker-sync: WARNING: the Docker collection took' \
            "$evidence/$name-healthy-docker-sync.log"; then
        die "docker-sync warned of a slow Docker collection during the healthy window: $name"
    fi
    v2_src_collection_durations "$evidence/$name-healthy-docker-sync.log" \
        "$evidence/$name-healthy-collection-durations.json" \
        || die "docker-sync logged no Docker collection duration during the healthy window: $name"
    # The service's OWN journal (not a command run from the shell) shows no
    # namespace gap while the allowed container is admitted: the service reads
    # /proc/<pid>/ns/net under its packaged capability set (CAP_NET_ADMIN and
    # CAP_SYS_PTRACE, owner decision 2026-12-09), so a unit that could not
    # read the namespaces would withhold everything with this text instead.
    if grep -qE 'could not be identified|not (renewing|admitting) .*network namespace' \
            "$evidence/$name-healthy-docker-sync.log"; then
        die "the docker-sync service reported a network namespace it could not identify or share while admitting the allowed container: $name"
    fi
    caps=$(vm_ssh systemctl show --property=AmbientCapabilities --value manyfw-docker-sync.service) \
        || die "cannot read the docker-sync unit's capabilities"
    [[ "$(tr ' ' '\n' <<<"$caps" | sort | tr '\n' ' ')" == "cap_net_admin cap_sys_ptrace " ]] \
        || die "the docker-sync unit's ambient capabilities are not exactly CAP_NET_ADMIN and CAP_SYS_PTRACE ($caps): $name"
    mark v2_docker_source_healthy_watcher_continuous Passed

    # Nothing ever deletes (owner decision, 2026-12-09): the unit has no
    # stop hook, `docker-sync --flush` is not a mode, and neither the whole
    # journal of the service nor any archived nft batch holds a delete of an
    # element (the production batch archive is also validated to hold none).
    current_stage=v2_docker_source_never_deletes
    hook=$(vm_ssh systemctl show --property=ExecStopPost --value manyfw-docker-sync.service) \
        || die "cannot read the docker-sync stop hooks"
    [[ -z "$hook" ]] || die "the docker-sync unit has a stop hook ($hook): $name"
    if vm_ssh sudo /usr/bin/manyfw docker-sync --flush >"$evidence/$name-flush-mode.txt" 2>&1; then
        die "docker-sync --flush exists: $name"
    fi
    vm_ssh sudo journalctl -u manyfw-docker-sync.service --no-pager --output=cat \
        >"$evidence/$name-docker-sync-full.log" 2>&1 \
        || die "the docker-sync journal cannot be read: $name"
    if grep -qiE -e "deleted|emptied|emptying|flush" "$evidence/$name-docker-sync-full.log"; then
        die "the docker-sync journal reports a deletion or a flush: $name"
    fi
    grep -qE "submitted docker_src_[0-9a-f]{16}_v4_[ab]: added " "$evidence/$name-docker-sync-full.log" \
        || die "the docker-sync journal shows no submitted add (the check proves nothing): $name"
    # Informational: the collection durations of the whole scenario (daemon
    # stops and restarts included); only the healthy window above is asserted.
    v2_src_collection_durations "$evidence/$name-docker-sync-full.log" \
        "$evidence/$name-collection-durations.json" \
        || die "the docker-sync journal logs no Docker collection duration: $name"
    mark v2_docker_source_never_deletes Passed

    # Exact network namespaces (stage-5 round-6 audit): a sidecar of another
    # identity that outlives its target stays in web's namespace, and only the
    # namespace inode shows it. Run after the never-deletes check, which reads
    # the whole journal, so its withhold lines are not part of that evidence.
    current_stage=v2_docker_source_namespace_chain_withheld
    v2_src_namespace_chain "$name-namespace-chain" "$v2_src_allowed" "$v2_src_readdressed"
    mark v2_docker_source_namespace_chain_withheld Passed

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
