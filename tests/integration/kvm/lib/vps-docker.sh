# shellcheck shell=bash
# Docker scenarios of suites/vps-host.sh (#69, ADR-0007 4.6 and 5): boot with
# published ports and `docker:` sources, and docker-sync on a busy host. The
# guest has Docker Engine (vm-up.sh) and the python:3.12-alpine image.

VPS_SERVER='import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 8080))
s.listen()
while True:
    connection, _ = s.accept()
    connection.sendall(b"ok")
    connection.close()'

docker_clean() {
    groot sh -c 'docker ps -aq --filter label=mfw-vps | xargs -r docker rm --force >/dev/null
docker network ls -q --filter label=mfw-vps | xargs -r docker network rm >/dev/null
rm -f /etc/mfw-vps/pad; ip link delete mfw-pad 2>/dev/null || true'
}

vps_network() {
    groot docker network create --label mfw-vps --subnet "$2" \
        -o "com.docker.network.bridge.name=$3" "$1" >/dev/null
}
vps_container() {
    # vps_container NAME NETWORK ADDRESS SERVICE_ID [docker run arguments...]
    local name=$1 network=$2 address=$3 identity=$4
    shift 4
    groot docker run --detach --restart=always --name "$name" --label mfw-vps \
        --label "com.manyfw.service-id=$identity" --network "$network" --ip "$address" "$@" >/dev/null
}

published_probe() { groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" "$1" 198.18.51.1 18080; }
expect_published_policy() {
    wait_until 60 "the published port to answer its planned source ($1)" published_probe 198.18.51.2
    ! published_probe 198.18.51.3 >"$scenario_dir/$1-outside.txt" 2>&1 \
        || die "the published port answers a source the policy does not allow ($1)"
    ok "$1: the published port answers the planned source only"
}

scenario_docker_published_allow_after_reboot() {
    docker_clean
    reset_manyfw
    vps_network vpsweb 172.31.90.0/24 mfw-vps0
    vps_container vps-web vpsweb 172.31.90.10 vps-web --publish 198.18.51.1:18080:8080 \
        python:3.12-alpine python3 -u -c "$VPS_SERVER"
    wait_until 60 'the published server from the planned source' published_probe 198.18.51.2
    wait_until 30 'the published server from the other source' published_probe 198.18.51.3
    ok 'both sources reach the published port before any policy'
    {
        policy_allow
        policy_rule vps-web cidr:198.18.51.2/32 docker:vps-web 8080 allow 10
    } | stage_policy web
    apply_policy apply web 90
    confirm_new confirm
    expect_confirmed confirm
    foreign_begin reboot
    expect_published_policy confirmed
    reboot_guest
    wait_until 90 'Docker after the reboot' groot docker info
    expect_boot_restored
    expect_published_policy rebooted
}

docker_sync_state() {
    status sync >/dev/null 2>&1
    [[ "$(json_get "$STATUS_FILE" docker_sync.state)" == "$1" ]]
}

source_policy() {
    policy_allow
    policy_rule vps-src docker:vps-src host:local-address:172.31.91.1 18101 allow 10
}

# The documented behaviour after a boot (ADR-0007 stage 8 note): a changed
# bridge index keeps the source closed until a new plan and Apply. A dummy
# interface created before Docker at boot forces the change.
scenario_docker_source_after_reboot() {
    local before after
    docker_clean
    reset_manyfw
    vps_network vpssrc 172.31.91.0/24 mfw-vps1
    vps_container vps-src vpssrc 172.31.91.10 vps-src python:3.12-alpine sleep 86400
    source_policy | stage_policy source
    apply_policy apply source 90
    confirm_new confirm
    expect_confirmed confirm
    enable_manyfw with-docker-sync
    wait_until 90 'docker-sync to fill the source sets' docker_sync_state healthy
    ok 'docker-sync covers the confirmed docker: source'
    before=$(groot cat /sys/class/net/mfw-vps1/ifindex)
    groot sh -c 'mkdir -p /etc/mfw-vps && touch /etc/mfw-vps/pad'
    foreign_begin reboot
    reboot_guest
    wait_until 90 'Docker after the reboot' groot docker info
    after=$(groot cat /sys/class/net/mfw-vps1/ifindex)
    note "bridge ifindex before $before, after $after"
    [[ "$before" != "$after" ]] || die 'precondition: the bridge ifindex did not change'
    expect_boot_restored
    wait_until 60 'status to require a new plan' docker_sync_state docker_source_replan_required
    expect_status overall degraded
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 while the source needs a new plan'
    ok 'a changed bridge ifindex is reported as docker_source_replan_required'
    apply_policy replan source 90
    confirm_new replan-confirm
    expect_confirmed replan-confirm
    wait_until 90 'docker-sync after the new plan' docker_sync_state healthy
    ok 'a new plan and Apply covers the source again'
}

collections() {
    groot sh -c "journalctl -u manyfw-docker-sync.service -b --no-pager -o cat | grep 'docker-sync: ' || true"
}
five_collections() { (($(collections | grep -c 'collected Docker in') >= 5)); }

scenario_docker_sync_busy_collection() {
    local network container count
    docker_clean
    reset_manyfw
    vps_network vpssrc 172.31.91.0/24 mfw-vps1
    vps_container vps-src vpssrc 172.31.91.10 vps-src python:3.12-alpine sleep 86400
    for network in 1 2 3 4 5 6 7 8; do
        vps_network "vpsbusy$network" "172.31.$((100 + network)).0/24" "mfw-busy$network"
        for container in 1 2 3 4 5; do
            vps_container "vps-busy-$network-$container" "vpsbusy$network" \
                "172.31.$((100 + network)).$((10 + container))" "vps-busy-$network-$container" \
                python:3.12-alpine sleep 86400
        done
    done
    count=$(groot sh -c 'docker ps -q | wc -l')
    source_policy | stage_policy source
    apply_policy apply source 120
    confirm_new confirm
    expect_confirmed confirm
    enable_manyfw with-docker-sync
    foreign_begin
    wait_until 90 'five docker-sync collections' five_collections
    collections >"$scenario_dir/docker-sync.log"
    python3 -I - "$scenario_dir/docker-sync.log" "$count" >"$scenario_dir/collection.json" <<'PY' \
        || die "docker-sync collection exceeded its margin: $(cat "$scenario_dir/collection.json")"
import json, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
times = [int(value) for value in re.findall(r"collected Docker in (\d+) ms", text)]
# 3000 ms is where docker-sync itself warns; an observation older than 5 s
# admits nothing.
summary = {"containers": int(sys.argv[2]), "networks": 9, "collections": len(times),
           "max_ms": max(times), "margin_ms": 3000 - max(times),
           "warnings": text.count("WARNING")}
print(json.dumps(summary))
sys.exit(0 if summary["margin_ms"] > 0 and not summary["warnings"] else 1)
PY
    note "collection time: $(cat "$scenario_dir/collection.json")"
    ok 'docker-sync collected a busy host within its warning threshold'
    wait_until 60 'docker-sync to cover the source on a busy host' docker_sync_state healthy
    ok 'the docker: source is covered on a busy host'
}
