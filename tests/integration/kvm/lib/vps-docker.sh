# shellcheck shell=bash
# Docker scenarios of suites/vps-host.sh (#69, ADR-0007 4.6 and 5): boot with
# published ports and `docker:` sources, and docker-sync on a busy host. The
# guest has Docker Engine and the python:3.12-alpine image.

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
rm -f /etc/mfw-vps/pad; for link in /sys/class/net/mfw-pad*; do [ ! -e "$link" ] || ip link delete "${link##*/}"; done'
}

# Docker's native nftables backend, with the forwarding it requires persisted,
# and a reboot so that nothing of the iptables backend (its FORWARD DROP
# policy) stays behind. Writes the driver Docker reports to FILE.
switch_docker_to_nftables() {
    local backend
    groot sh -c 'set -e
printf "%s\n" "{\"firewall-backend\":\"nftables\"}" >/etc/docker/daemon.json
printf "%s\n" net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.forwarding=1 >/etc/sysctl.d/99-mfw-vps-forwarding.conf
sysctl -q -p /etc/sysctl.d/99-mfw-vps-forwarding.conf'
    reboot_guest
    wait_until 90 'Docker with the nftables backend' groot docker info
    backend=$(groot docker info --format '{{.FirewallBackend.Driver}}')
    [[ "$backend" == nftables ]] || die "Docker did not report the nftables firewall backend: $backend"
    printf '%s\n' "$backend" >"$1"
}

# Turns Docker's live-restore on, so that its containers keep running while
# dockerd is stopped; cleanup_scenario turns it off again. reset-failed also
# clears the start rate limit of the units.
enable_docker_live_restore() {
    groot python3 -I "$G/vps-live-restore.py" on
    groot sh -c 'systemctl reset-failed docker.service docker.socket && systemctl restart docker.service'
    wait_until 90 'Docker with live-restore' groot docker info
    [[ "$(groot docker info --format '{{.LiveRestoreEnabled}}')" == true ]] \
        || die "Docker's live-restore did not take effect"
}

# vps_network NAME SUBNET BRIDGE [docker network create arguments...]
vps_network() {
    local name=$1 subnet=$2 bridge=$3
    shift 3
    groot docker network create --label mfw-vps --subnet "$subnet" \
        -o "com.docker.network.bridge.name=$bridge" "$@" "$name" >/dev/null
}
vps_container() {
    # vps_container NAME NETWORK ADDRESS SERVICE_ID [docker run arguments...]
    local name=$1 network=$2 address=$3 identity=$4
    shift 4
    groot docker run --detach --restart=always --name "$name" --label mfw-vps \
        --label "com.manyfw.service-id=$identity" --network "$network" --ip "$address" "$@" >/dev/null
}

# published_probe SOURCE [PORT]
published_probe() { groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" "$1" 198.18.51.1 "${2:-18080}"; }
expect_published_policy() {
    wait_until 60 "the published port to answer its planned source ($1)" published_probe 198.18.51.2
    guest_fails published_probe 198.18.51.3 >"$scenario_dir/$1-outside.txt" 2>&1 \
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

# container_answers CONTAINER ADDRESS PORT: the server there answers "ok".
container_answers() {
    groot docker exec "$1" python3 -c \
        'import socket,sys; c=socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5); c.settimeout(5); sys.exit(0 if c.recv(2) == b"ok" else 1)' \
        "$2" "$3"
}

egress_listening() { [[ -n "$(groot ip netns exec vpsclient ss -Hltn 'sport = :18090')" ]]; }
# A server in the client namespace, which the containers reach by forwarding.
start_egress_listener() {
    groot sh -c "nohup ip netns exec vpsclient python3 -I $G/vps-listen.py 18090 >/dev/null 2>&1 </dev/null &"
    wait_until 30 'the egress listener in the client namespace' egress_listening
}

# What a deny default must and must not close: the allowed publication answers
# the client, the other publication does not, and container egress and
# container-to-container traffic work.
expect_forward_default_policy() {
    local stage=$1
    wait_until 60 "the allowed published port from outside ($stage)" published_probe 198.18.51.2 18080
    # The closed publication's server answers its bridge neighbour, so the
    # refusal from outside is the policy's.
    wait_until 60 "the server behind the closed port ($stage)" container_answers vps-peer 172.31.93.11 8080
    guest_fails published_probe 198.18.51.2 18081 >"$scenario_dir/$stage-closed.txt" 2>&1 \
        || die "the publication no rule allows answers from outside ($stage)"
    ok "$stage: the allowed publication answers from outside and the other one does not"
    wait_until 30 "container egress ($stage)" container_answers vps-web 198.18.51.2 18090
    ok "$stage: container egress works"
    wait_until 30 "container-to-container traffic ($stage)" container_answers vps-peer 172.31.93.10 8080
    ok "$stage: containers on one network reach each other"
}

# ADR-0007 6: a published-port allow under the FORWARD default deny, with
# egress and container-to-container traffic unaffected, before and after boot.
scenario_docker_forward_default_after_reboot() {
    local backend
    docker_clean
    reset_manyfw
    vps_network vpsweb 172.31.93.0/24 mfw-vps3
    vps_container vps-web vpsweb 172.31.93.10 vps-web --publish 198.18.51.1:18080:8080 \
        python:3.12-alpine python3 -u -c "$VPS_SERVER"
    vps_container vps-closed vpsweb 172.31.93.11 vps-closed --publish 198.18.51.1:18081:8080 \
        python:3.12-alpine python3 -u -c "$VPS_SERVER"
    vps_container vps-peer vpsweb 172.31.93.12 vps-peer python:3.12-alpine sleep 86400
    backend=$(groot docker info --format '{{.FirewallBackend.Driver}}')
    note "Docker firewall backend: $backend"
    case "$manager:$backend" in
        docker-nftables:nftables | docker:iptables*) ;;
        *) die "Docker runs the $backend firewall backend in a $manager guest" ;;
    esac
    start_egress_listener
    wait_until 60 'the first publication before any policy' published_probe 198.18.51.2 18080
    wait_until 30 'the second publication before any policy' published_probe 198.18.51.2 18081
    wait_until 30 'container egress before any policy' container_answers vps-web 198.18.51.2 18090
    wait_until 30 'container-to-container traffic before any policy' container_answers vps-peer 172.31.93.10 8080
    ok 'both publications, egress and container-to-container traffic work before any policy'
    {
        policy_allow
        policy_rule vps-web cidr:198.18.51.2/32 docker:vps-web 8080 allow 10
    } | stage_policy forward
    apply_policy apply forward 90
    confirm_new confirm
    expect_confirmed confirm
    groot /usr/sbin/nft list chain inet manyfw forward >"$scenario_dir/forward-chain.nft" \
        || die 'the confirmed table has no forward chain'
    grep -q 'meta nfproto ipv4 drop' "$scenario_dir/forward-chain.nft" \
        && grep -q 'mfw-vps3' "$scenario_dir/forward-chain.nft" \
        || die 'the forward chain has no default deny or does not name the container bridge'
    ok 'the FORWARD default deny is in force and names the container bridge'
    foreign_begin reboot
    expect_forward_default_policy confirmed
    reboot_guest
    wait_until 90 'Docker after the reboot' groot docker info
    expect_boot_restored
    start_egress_listener
    expect_forward_default_policy rebooted
}

# Polled right after a boot and against a degraded host, so it never dies: one
# failed `status` is an attempt that did not match.
docker_sync_state() {
    local report="$scenario_dir/sync-status.json"
    groot manyfw status -F json >"$report" 2>"$scenario_dir/sync-status.err"
    [[ "$(json_get "$report" docker_sync.state 2>/dev/null)" == "$1" ]]
}

# A deny default, for the busy host: FORWARD is closed and every bridge is
# exempted by its planned link.
source_deny_policy() {
    policy_allow
    policy_rule vps-src docker:vps-src host:local-address:172.31.91.1 18101 allow 10
}

# No FORWARD default deny (`default_action = "allow"`): these scenarios judge
# the source set. The explicit denies close the port to everything the set does
# not admit.
source_policy() {
    printf 'version = 2\ndefault_action = "allow"\n\n'
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
    policy_rule vps-src docker:vps-src host:local-address:172.31.91.1 18101 allow 10
    policy_rule vps-src-others cidr:172.31.91.0/24 host:local-address:172.31.91.1 18101 deny 20
    policy_rule vps-other cidr:172.31.92.0/24 host:local-address:172.31.91.1 18101 deny 21
}

# container_connects CONTAINER ADDRESS PORT
container_connects() {
    groot docker exec "$1" python3 -c \
        'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5).close()' \
        "$2" "$3"
}

# A stopped container could not connect either, which would prove nothing.
expect_container_denied() {
    [[ "$(groot docker inspect --format '{{.State.Running}}' "$1")" == true ]] \
        || die "the container $1 is not running; its refusal would prove nothing"
    guest_fails container_connects "$@" >"$scenario_dir/denied-$1.txt" 2>&1 \
        || die "the container $1 reached $2:$3"
}

# "SET ADDRESS" per element of the owned docker: source sets; fails when the
# table has no such set, so that an empty answer is never vacuous.
source_set_elements() {
    local listing="$scenario_dir/source-sets.json"
    groot /usr/sbin/nft --json list table inet manyfw >"$listing" || return 1
    python3 -I -c 'import json,sys
objects = json.load(open(sys.argv[1]))["nftables"]
sets = [o["set"] for o in objects if "set" in o and o["set"]["name"].startswith("docker_src_")]
if not sets:
    sys.exit("the table has no docker: source set")
for one in sets:
    for element in one.get("elem", []):
        value = element["elem"]["val"] if isinstance(element, dict) else element
        print(one["name"], value)' "$listing"
}
source_sets_hold() {
    local elements
    elements=$(source_set_elements) || return 1
    grep -q " ${1//./\\.}\$" <<<"$elements"
}
source_sets_empty() {
    local elements
    elements=$(source_set_elements) || return 1
    [[ -z "$elements" ]]
}

# The journal is of the whole boot: what earlier scenarios, and their cleanup
# restarting Docker, made docker-sync log is not this scenario's. Marked while
# no docker-sync of this scenario runs yet.
mark_docker_sync_journal() {
    DOCKER_SYNC_CURSOR=$(groot journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p') \
        || die 'cannot read the journal cursor'
    [[ -n "$DOCKER_SYNC_CURSOR" ]] || die 'the journal named no cursor'
}
# What docker-sync logged since the mark.
docker_sync_journal() {
    groot journalctl -u manyfw-docker-sync.service --after-cursor="$DOCKER_SYNC_CURSOR" --no-pager -o cat
}

# vps-src (the planned identity) and vps-other (another network), a host
# listener on the source network's gateway, and the confirmed source policy
# with docker-sync covering it. Arguments go to the creation of vps-src's
# network. Sets APPLY_ID.
confirm_source_policy() {
    docker_clean
    reset_manyfw
    vps_network vpssrc 172.31.91.0/24 mfw-vps1 "$@"
    vps_network vpsother 172.31.92.0/24 mfw-vps2
    vps_container vps-src vpssrc 172.31.91.10 vps-src python:3.12-alpine sleep 86400
    vps_container vps-other vpsother 172.31.92.10 vps-other python:3.12-alpine sleep 86400
    start_listener 18101
    wait_until 30 'the source container to reach the host before any policy' \
        container_connects vps-src 172.31.91.1 18101
    wait_until 30 'the other container to reach the host before any policy' \
        container_connects vps-other 172.31.91.1 18101
    source_policy | stage_policy source
    mark_docker_sync_journal
    apply_policy apply source 90
    confirm_new confirm
    expect_confirmed confirm
    enable_manyfw with-docker-sync
    wait_until 90 'docker-sync to fill the source sets' docker_sync_state healthy
    wait_until 60 'the source set to hold the container address' source_sets_hold 172.31.91.10
}

# As many interfaces as the bridge's ifindex are created before Docker at boot, so
# that the bridge cannot get the same one again, whatever order Docker creates its
# bridges in (one interface was not enough: run 51740925990 gave 6 twice).
# Sets IFINDEX_BEFORE and IFINDEX_AFTER.
reboot_with_shifted_ifindex() {
    IFINDEX_BEFORE=$(groot cat /sys/class/net/mfw-vps1/ifindex)
    [[ "$IFINDEX_BEFORE" =~ ^[1-9][0-9]*$ ]] || die 'cannot read the ifindex of the source bridge'
    groot sh -c "mkdir -p /etc/mfw-vps && echo $IFINDEX_BEFORE >/etc/mfw-vps/pad"
    reboot_guest
    wait_until 90 'Docker after the reboot' groot docker info
    wait_until 60 'the source bridge after the reboot' groot test -e /sys/class/net/mfw-vps1
    IFINDEX_AFTER=$(groot cat /sys/class/net/mfw-vps1/ifindex)
    note "bridge ifindex before $IFINDEX_BEFORE, after $IFINDEX_AFTER"
    [[ "$IFINDEX_BEFORE" != "$IFINDEX_AFTER" ]] \
        || die 'precondition: the bridge ifindex did not change across the reboot'
}

# Recorded, never a gate: the product documents as unmeasured whether Docker's
# default bridge network keeps its ID across a daemon restart and a reboot.
observe_default_bridge() {
    local id
    id=$(groot docker network inspect bridge --format '{{.Id}}' 2>/dev/null) || id=unreadable
    note "default bridge network ID at $1: $id"
}

# status names the re-correlation of the source bridge to its new ifindex.
expect_recorrelation() {
    status recorrelated
    python3 -I -c 'import json,re,sys
pattern = re.compile(rf"ifindex {sys.argv[2]} -> {sys.argv[3]}(?!\d)")
details = json.load(open(sys.argv[1]))["docker_sync"].get("details", [])
sys.exit(0 if any("re-correlated after a reboot" in line and pattern.search(line)
                  for line in details) else 1)' \
        "$STATUS_FILE" "$IFINDEX_BEFORE" "$IFINDEX_AFTER" \
        || die "status names no re-correlation of ifindex $IFINDEX_BEFORE -> $IFINDEX_AFTER: $(cat "$STATUS_FILE")"
    ok "status reports the re-correlation ifindex $IFINDEX_BEFORE -> $IFINDEX_AFTER"
}

# The documented behaviour after a boot with an unchanged network (same ID,
# name, subnets and bridge): the plan is re-correlated to the new ifindex.
scenario_docker_source_refilled_after_reboot() {
    local identity correlation stored
    observe_default_bridge start
    groot systemctl restart docker
    observe_default_bridge 'after a daemon restart'
    confirm_source_policy
    note "Docker firewall backend: $(groot docker info --format '{{.FirewallBackend.Driver}}')"
    wait_until 30 'the source container to reach the host under the policy' \
        container_connects vps-src 172.31.91.1 18101
    expect_container_denied vps-other 172.31.91.1 18101
    ok 'before the reboot the filled set admits its container and another network is denied'
    identity=$(groot docker network inspect vpssrc --format \
        '{{.Id}} {{.Name}} {{index .Options "com.docker.network.bridge.name"}} {{range .IPAM.Config}}{{.Subnet}}{{end}}')
    foreign_begin reboot
    reboot_with_shifted_ifindex
    observe_default_bridge 'after a reboot'
    [[ "$(groot docker network inspect vpssrc --format \
        '{{.Id}} {{.Name}} {{index .Options "com.docker.network.bridge.name"}} {{range .IPAM.Config}}{{.Subnet}}{{end}}')" == "$identity" ]] \
        || die 'precondition: the source network is not the one the plan saw'
    expect_boot_restored
    start_listener 18101
    # No new plan. Docker may still be bringing bridges up, so this is polled.
    wait_until 90 'docker-sync to be healthy without a new plan' docker_sync_state healthy
    ok 'docker-sync is healthy after a changed bridge ifindex, with no new plan'
    expect_recorrelation
    wait_until 60 'the source set to hold the container address again' source_sets_hold 172.31.91.10
    wait_until 30 'the source container to reach the host again' \
        container_connects vps-src 172.31.91.1 18101
    expect_container_denied vps-other 172.31.91.1 18101
    ok 'the source set admits its container, and another network stays denied'
    correlation="/var/lib/manyfw/transactions/$(python3 -c 'import sys; print(sys.argv[1].encode().hex())' "$APPLY_ID").correlation"
    stored=$(groot stat --format='%u %a %F' "$correlation") || die "there is no $correlation"
    [[ "$stored" == '0 600 regular file' || "$stored" == '0 600 regular empty file' ]] \
        || die "the correlation record is not a root-owned 0600 regular file: $stored"
    ok 'the correlation record is root-owned, 0600 and no symlink'
    expect_healthy refilled
    ok 'status is healthy'
}

# The network is closed: no element, no traffic, and status says why.
# A source network with an IPv4 and an IPv6 subnet under rules of IPv4 only:
# the plan's family is proven after a reboot and the set refills, with no new
# plan (SECURITY, `docker:` source bridges after a reboot).
SOURCE_SUBNET6=fd00:6d66:7791::/64
dualstack_identity() {
    groot docker network inspect vpssrc --format \
        '{{.Id}} {{.Name}} {{index .Options "com.docker.network.bridge.name"}} {{range .IPAM.Config}}{{.Subnet}} {{.Gateway}} {{end}}'
}
scenario_docker_source_dualstack_refilled_after_reboot() {
    local identity address
    confirm_source_policy --ipv6 --subnet "$SOURCE_SUBNET6"
    address=$(groot docker inspect vps-src \
        --format '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}')
    [[ "$address" == fd00:6d66:7791:* ]] \
        || die "test bed: the source container has no address of the IPv6 subnet: '$address'"
    identity=$(dualstack_identity)
    [[ "$identity" == *"$SOURCE_SUBNET6"* ]] || die "test bed: the network is not dual-stack: $identity"
    groot ip -6 -o address show dev mfw-vps1 scope global >"$scenario_dir/bridge-ipv6.txt"
    grep -q 'fd00:6d66:7791:' "$scenario_dir/bridge-ipv6.txt" \
        || die 'test bed: the bridge holds no address of the IPv6 subnet'
    note "source sets before the reboot: $(source_set_elements | tr '\n' ' ')"
    wait_until 30 'the source container to reach the host under the policy' \
        container_connects vps-src 172.31.91.1 18101
    expect_container_denied vps-other 172.31.91.1 18101
    ok 'a dual-stack source network is admitted under an IPv4 rule'
    foreign_begin reboot
    reboot_with_shifted_ifindex
    [[ "$(dualstack_identity)" == "$identity" ]] \
        || die 'precondition: the source network is not the one the plan saw'
    expect_boot_restored
    start_listener 18101
    wait_until 90 'docker-sync to be healthy without a new plan' docker_sync_state healthy
    wait_until 60 'the source set to hold the container address again' source_sets_hold 172.31.91.10
    wait_until 30 'the source container to reach the host again' \
        container_connects vps-src 172.31.91.1 18101
    expect_container_denied vps-other 172.31.91.1 18101
    ok 'the set refilled after the reboot, and another network stays denied'
    note "source sets after the reboot: $(source_set_elements | tr '\n' ' ')"
    expect_recorrelation
    expect_healthy refilled
    [[ "$(json_get "$STATUS_FILE" confirmed_plan.transaction_id)" == "$APPLY_ID" ]] \
        || die 'the confirmed plan is not the one made before the reboot'
    ok 'status is healthy on the plan made before the reboot: no new plan'
}

expect_source_closed() {
    local _
    wait_until 60 'status to require a new plan' docker_sync_state docker_source_replan_required
    wait_until 60 'the leases of the old network to expire' source_sets_empty
    # Longer than a whole element lease (30 s): nothing is renewed.
    for _ in 1 2 3 4 5 6 7 8; do
        sleep 5
        source_sets_empty || die "the source set of a recreated network was filled ($1)"
    done
    status "$1"
    expect_status docker_sync.state docker_source_replan_required
    expect_status overall degraded
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 while the source needs a new plan'
    expect_container_denied vps-src 172.31.91.1 18101
}

# The same name, subnet and bridge, but another network ID: nothing may carry
# the confirmed plan over to it, before or after a reboot.
scenario_docker_source_replan_after_recreate() {
    local old new
    confirm_source_policy
    reboot_with_shifted_ifindex
    expect_boot_restored
    start_listener 18101
    wait_until 90 'docker-sync to cover the source after the reboot' docker_sync_state healthy
    wait_until 60 'the source set to be filled after the reboot' source_sets_hold 172.31.91.10
    old=$(groot docker network inspect vpssrc --format '{{.Id}}')
    groot docker rm --force vps-src >/dev/null
    groot docker network rm vpssrc >/dev/null
    vps_network vpssrc 172.31.91.0/24 mfw-vps1
    vps_container vps-src vpssrc 172.31.91.10 vps-src python:3.12-alpine sleep 86400
    new=$(groot docker network inspect vpssrc --format '{{.Id}}')
    [[ -n "$new" && "$new" != "$old" ]] || die 'precondition: the network ID did not change'
    # Docker's own rules for the new network are the scenario's change.
    foreign_begin reboot
    expect_source_closed recreated
    ok 'a recreated network is withheld, denied and reported as replan_required'
    reboot_guest
    wait_until 90 'Docker after the second reboot' groot docker info
    expect_boot_restored
    start_listener 18101
    expect_source_closed rebooted
    ok 'it stays closed after another reboot'
    apply_policy replan source 90
    confirm_new replan-confirm
    expect_confirmed replan-confirm
    wait_until 90 'docker-sync after the new plan' docker_sync_state healthy
    wait_until 60 'the source set after the new plan' source_sets_hold 172.31.91.10
    wait_until 30 'the source container after the new plan' \
        container_connects vps-src 172.31.91.1 18101
    expect_healthy replanned
    ok 'a new plan, Apply and confirm from a new connection cover the source again'
}

# A connection from the container's own namespace and address to the source
# port. It needs no dockerd, only the container that live-restore keeps.
namespace_connects() {
    groot nsenter "--net=/proc/$1/ns/net" python3 -I "$G/vps-connect.py" "$2" 172.31.91.1 18101
}

# A removed container's address leaves the set, another container that takes it
# is not admitted, and the identity's recreated container is admitted at its new
# address. ADR-0007 4.6: the sets admit by address, so an address freed within
# a lease (30 s) is admitted until it expires; the reuse here comes after that.
scenario_docker_source_readdress_and_reuse() {
    local _ elements
    confirm_source_policy
    wait_until 30 'the source container to reach the host under the policy' \
        container_connects vps-src 172.31.91.1 18101
    groot docker rm --force vps-src >/dev/null
    wait_until 50 'the address of the removed container to expire' source_sets_empty
    ok "the removed container's address expired from the source set"
    vps_container vps-reuse vpssrc 172.31.91.10 vps-reuse python:3.12-alpine sleep 86400
    vps_container vps-src vpssrc 172.31.91.77 vps-src python:3.12-alpine sleep 86400
    # Docker's own rules for the new containers are the scenario's change.
    foreign_begin
    wait_until 90 'docker-sync to add the new address' source_sets_hold 172.31.91.77
    wait_until 30 'the recreated container to reach the host' \
        container_connects vps-src 172.31.91.1 18101
    ok 'the recreated container is admitted at its new address'
    start_listener 18102
    wait_until 30 'the reusing container to reach a port no rule restricts' \
        container_connects vps-reuse 172.31.91.1 18102
    # Longer than a whole element lease: nothing adds the old address back.
    for _ in 1 2 3 4 5 6 7 8; do
        sleep 5
        elements=$(source_set_elements) || die 'cannot read the source sets'
        ! grep -q ' 172\.31\.91\.10$' <<<"$elements" \
            || die "the reused address is in the source set: $elements"
        grep -q ' 172\.31\.91\.77$' <<<"$elements" \
            || die "the new address left the source set: $elements"
    done
    expect_container_denied vps-reuse 172.31.91.1 18101
    ok 'the old address, now of a container that is no source, is not admitted'
    expect_healthy readdressed
    ok 'status is healthy'
}

# Docker stopped (dockerd and its socket; live-restore keeps the container):
# SPECIFICATION and SECURITY say docker-sync renews nothing and deletes
# nothing, so the admissions expire within the element timeout, and `status`
# cannot tell whether a source network is the planned one (`docker_sync:
# unknown`, never healthy). Docker back, the sets are filled again.
scenario_docker_source_daemon_stop() {
    local pid
    docker_clean
    enable_docker_live_restore
    confirm_source_policy
    note "Docker firewall backend: $(groot docker info --format '{{.FirewallBackend.Driver}}')"
    pid=$(groot docker inspect --format '{{.State.Pid}}' vps-src)
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die 'the source container has no running PID'
    wait_until 30 'the source container to reach the host from its namespace' \
        namespace_connects "$pid" 172.31.91.10
    groot systemctl stop docker.socket docker.service
    guest_fails groot systemctl is-active --quiet docker.service || die 'Docker is still running'
    groot test -e "/proc/$pid/ns/net" || die 'live-restore did not keep the source container running'
    snapshot_foreign "$scenario_dir/daemon-down-before.json" ordered
    wait_until 50 'the source set to empty with Docker stopped' source_sets_empty
    ok 'with Docker stopped the admissions expired'
    status daemon-down
    expect_status docker_sync.state unknown
    expect_status overall unknown
    [[ "$STATUS_RC" != 0 ]] || die 'status exits 0 while Docker is stopped'
    groot systemctl is-active --quiet manyfw-docker-sync.service \
        || die 'docker-sync stopped with Docker instead of staying up without renewing'
    ok 'status reports docker_sync unknown, never healthy, and docker-sync stays active'
    groot test -e "/proc/$pid/ns/net" || die 'the source container ended; its refusal would prove nothing'
    guest_fails namespace_connects "$pid" 172.31.91.10 >"$scenario_dir/denied-daemon-down.txt" 2>&1 \
        || die 'the source container reached the host with Docker stopped'
    # A dropped SYN times out; a namespace or path that is down fails another way.
    grep -q 'timed out' "$scenario_dir/denied-daemon-down.txt" \
        || die "the refusal is not a drop: $(cat "$scenario_dir/denied-daemon-down.txt")"
    ok 'the still running source container is denied'
    docker_sync_journal >"$scenario_dir/docker-sync-daemon-down.log" \
        || die 'cannot read the docker-sync journal'
    snapshot_foreign "$scenario_dir/daemon-down-after.json" ordered
    cmp -s "$scenario_dir/daemon-down-before.json" "$scenario_dir/daemon-down-after.json" \
        || die 'foreign firewall state changed while Docker was stopped'
    ok 'the foreign state is unchanged while Docker was stopped'
    groot sh -c 'systemctl reset-failed docker.service docker.socket && systemctl start docker.socket docker.service'
    wait_until 90 'Docker to answer again' groot docker info
    # A starting daemon rewrites its own rules: the comparison starts here.
    foreign_begin
    wait_until 90 'docker-sync to be healthy with Docker back' docker_sync_state healthy
    wait_until 60 'the source set to be filled again' source_sets_hold 172.31.91.10
    wait_until 30 'the source container to reach the host again' \
        namespace_connects "$pid" 172.31.91.10
    expect_container_denied vps-other 172.31.91.1 18101
    expect_healthy restarted
    ok 'Docker back: the sets are filled, the container admitted and status healthy'
}

collections() { docker_sync_journal | grep 'docker-sync: ' || true; }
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
    source_deny_policy | stage_policy source
    mark_docker_sync_journal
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

# Debian 13 (#69): Docker's native nftables backend for the `docker:` source
# scenarios that follow in this shard.
scenario_debian_docker_nftables_backend() {
    local tables
    docker_clean
    remove_manyfw
    switch_docker_to_nftables "$scenario_dir/docker-firewall-backend.txt"
    # The backend switch and its reboot changed Docker's state on purpose.
    foreign_begin
    tables=$(groot /usr/sbin/nft list tables) || die 'cannot list the nftables tables'
    grep -qx 'table ip docker-bridges' <<<"$tables" \
        || die "Docker has no native nftables table: $tables"
    ok 'Docker runs its native nftables backend'
}

# Debian 13 (#69): the kernel the `create element` choice is about (from 6.12
# an `add` of a held element updates its expiry), and whether Apply accepts it.
# The IPv6 default route of this guest, from a router advertisement, goes through
# a nexthop object (systemd-networkd on Debian 13); ManyFW once refused to apply
# on such a route (run 51624455707), so the shard must keep having one.
default_route_has_nexthop_id() {
    groot ip -j -6 route show default >"$scenario_dir/default-route6.json" || return 1
    python3 -I -c 'import json,sys
routes = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if any("nhid" in route for route in routes) else 1)' "$scenario_dir/default-route6.json"
}

scenario_debian_kernel_and_nft_versions() {
    local release version
    reset_manyfw
    foreign_begin
    release=$(vm_ssh uname -r)
    version=$(groot /usr/sbin/nft --version)
    note "uname -r: $release"
    note "nft --version: $version"
    python3 -I -c 'import re,sys
found = re.match(r"(\d+)\.(\d+)", sys.argv[1])
sys.exit(0 if found and tuple(map(int, found.groups())) >= (6, 12) else 1)' "$release" \
        || die "the Debian guest runs kernel $release, older than 6.12"
    ok "kernel $release is 6.12 or newer; $version"
    wait_until 30 'an IPv6 default route with a nexthop ID (nhid), the host shape this shard covers (see default-route6.json)' \
        default_route_has_nexthop_id
    note "IPv6 default route: $(tr -d '\n' <"$scenario_dir/default-route6.json")"
    ok 'the IPv6 default route goes through a nexthop object (nhid)'
    policy_allow | stage_policy allow
    session dry allow 60
    fetch_session dry
    [[ "$(session_rc dry dry)" == 0 ]] \
        || die "Apply's checks refuse this Debian host: $(tail -1 "$scenario_dir/dry-dry.err")"
    ok 'apply --dry-run accepts this kernel and nft'
}

# docker-sync's only command is `create element`: on this kernel and nft the
# journal names the addition, the set holds it, and it admits the container.
scenario_debian_docker_source_create_element() {
    confirm_source_policy
    foreign_begin
    collections >"$scenario_dir/docker-sync.log"
    docker_sync_journal >"$scenario_dir/docker-sync-journal.log" \
        || die 'cannot read the docker-sync journal'
    grep -qE 'submitted docker_src_[0-9a-f]{16}_v4_[ab]: added 172\.31\.91\.10' \
        "$scenario_dir/docker-sync-journal.log" \
        || die 'docker-sync logged no submitted create of the container address'
    ok 'docker-sync submitted a create element batch for the container address'
    wait_until 30 'the source container to reach the host' container_connects vps-src 172.31.91.1 18101
    expect_container_denied vps-other 172.31.91.1 18101
    ok 'the set admits its container and another network stays denied'
    # Past one element lease: renewal by create in the twin set keeps it.
    sleep 40
    source_sets_hold 172.31.91.10 || die 'the address was not renewed past its lease'
    wait_until 30 'the source container after a renewal' container_connects vps-src 172.31.91.1 18101
    expect_healthy renewed
    ok 'the address is still held and status healthy after more than one lease'
}

# --- published ports by intent: no re-apply for Docker's lifecycle -----------

# vps_intent_network NAME INDEX: a dual-stack network whose bridge Docker names
# itself (`br-` and twelve hex digits), as an orchestrator creates them.
vps_intent_network() {
    local name=$1 index=$2
    shift 2
    groot docker network create --label mfw-vps --ipv6 --subnet "172.31.$index.0/24" \
        --subnet "fd00:6d66:77$index::/64" "$@" "$name" >/dev/null
}
# vps_intent_server NAME NETWORK PORT: a dual-stack server published on every
# host address.
vps_intent_server() {
    groot docker run --detach --restart=always --name "$1" --label mfw-vps \
        --label "com.manyfw.service-id=$1" --network "$2" --publish "$3:8080" \
        python:3.12-alpine python3 -u -c "$(cat "$KVM_DIR/guest/vps-listen-dual.py")" 8080 >/dev/null
}

# vps_intent_udp NAME NETWORK PORT: a dual-stack UDP server published on every
# host address.
vps_intent_udp() {
    groot docker run --detach --restart=always --name "$1" --label mfw-vps \
        --label "com.manyfw.service-id=$1" --network "$2" --publish "$3:8080/udp" \
        python:3.12-alpine python3 -u -c "$(cat "$KVM_DIR/guest/vps-udp-service.py")" serve 8080 >/dev/null
}
# udp_service_probe SOURCE HOST PORT, from the client namespace.
udp_service_probe() { groot ip netns exec vpsclient python3 -I "$G/vps-udp-service.py" probe "$1" "$2" "$3"; }
# expect_intent_udp STAGE PORT: the allowed source only, IPv4 and IPv6.
expect_intent_udp() {
    wait_until 60 "UDP port $2 over IPv4 from the allowed source ($1)" udp_service_probe 198.18.51.2 198.18.51.1 "$2"
    wait_until 60 "UDP port $2 over IPv6 from the allowed source ($1)" udp_service_probe 2001:db8:77::2 2001:db8:77::1 "$2"
    guest_fails udp_service_probe 198.18.51.3 198.18.51.1 "$2" >"$scenario_dir/$1-udp-other4.txt" 2>&1 \
        || die "UDP port $2 answers a source no rule allows over IPv4 ($1)"
    guest_fails udp_service_probe 2001:db8:77::3 2001:db8:77::1 "$2" >"$scenario_dir/$1-udp-other6.txt" 2>&1 \
        || die "UDP port $2 answers a source no rule allows over IPv6 ($1)"
    ok "$1: UDP port $2 answers the allowed source only, IPv4 and IPv6"
}

# vps_public_proxy NAME NETWORK: a dual-stack server publishing 80 and 443.
vps_public_proxy() {
    groot docker run --detach --restart=always --name "$1" --label mfw-vps \
        --label "com.manyfw.service-id=$1" --network "$2" --publish 80:8080 --publish 443:8080 \
        python:3.12-alpine python3 -u -c "$(cat "$KVM_DIR/guest/vps-listen-dual.py")" 8080 >/dev/null
}
# expect_public_ports STAGE: 80 and 443 answer every source, IPv4 and IPv6.
expect_public_ports() {
    local port host
    for port in 80 443; do
        for host in 2 3; do
            wait_until 60 "public port $port over IPv4 from 198.18.51.$host ($1)" \
                client_probe "198.18.51.$host" 198.18.51.1 "$port"
            wait_until 60 "public port $port over IPv6 from 2001:db8:77::$host ($1)" \
                client_probe "2001:db8:77::$host" 2001:db8:77::1 "$port"
        done
    done
    ok "$1: ports 80 and 443 answer every source, IPv4 and IPv6"
}

# A host program on PORT over IPv4 and IPv6, until the next boot or the cleanup.
start_dual_host_listener() {
    groot sh -c "nohup python3 -I $G/vps-listen-dual.py $1 >/dev/null 2>&1 </dev/null &"
    wait_until 30 "the harness listener on port $1" listening "$1"
}

# client_probe SOURCE HOST PORT, from the client namespace.
client_probe() { groot ip netns exec vpsclient python3 -I "$G/vps-connect.py" "$1" "$2" "$3"; }
# The client's second IPv6 address, which no rule names; gone after a reboot.
add_other_client_address() {
    groot ip -n vpsclient -6 address replace 2001:db8:77::3/64 dev mfw-vps0p nodad
}
start_dual_listener() {
    groot sh -c "nohup ip netns exec vpsclient python3 -I $G/vps-listen-dual.py 18091 >/dev/null 2>&1 </dev/null &"
}

# expect_intent_port STAGE PORT: the allowed source only, IPv4 and IPv6.
expect_intent_port() {
    wait_until 60 "port $2 over IPv4 from the allowed source ($1)" client_probe 198.18.51.2 198.18.51.1 "$2"
    wait_until 60 "port $2 over IPv6 from the allowed source ($1)" client_probe 2001:db8:77::2 2001:db8:77::1 "$2"
    guest_fails client_probe 198.18.51.3 198.18.51.1 "$2" >"$scenario_dir/$1-$2-other4.txt" 2>&1 \
        || die "port $2 answers a source no rule allows over IPv4 ($1)"
    guest_fails client_probe 2001:db8:77::3 2001:db8:77::1 "$2" >"$scenario_dir/$1-$2-other6.txt" 2>&1 \
        || die "port $2 answers a source no rule allows over IPv6 ($1)"
    ok "$1: port $2 answers the allowed source only, IPv4 and IPv6"
}

# expect_container_paths STAGE CONTAINER GATEWAY: egress, another published
# service through the host's own address, and the port `docker:*` allows.
expect_container_paths() {
    wait_until 60 "egress over IPv4 ($1, $2)" container_answers "$2" 198.18.51.2 18090
    wait_until 60 "egress over IPv6 ($1, $2)" container_answers "$2" 2001:db8:77::2 18091
    wait_until 60 "a published service through the host's IPv4 address ($1, $2)" \
        container_answers "$2" 198.18.51.1 18080
    wait_until 60 "the host port containers may reach ($1, $2)" container_connects "$2" "$3" 18101
    ok "$1: $2 has egress, reaches a published service through the host's address and the allowed host port"
}

expect_forward_check_in_sync() {
    local report="$scenario_dir/$1-forward-check.json" rc=0
    groot manyfw forward-check >"$report" 2>"$scenario_dir/$1-forward-check.err" || rc=$?
    [[ "$rc" == 0 && "$(json_get "$report" status)" == in_sync ]] \
        || die "forward-check is not in sync ($1): $(cat "$report")"
}
# expect_drift STAGE NEEDLE: forward-check reports drift saying NEEDLE, and
# status is not healthy.
expect_drift() {
    local report="$scenario_dir/$1-forward-check.json" rc=0
    groot manyfw forward-check >"$report" 2>"$scenario_dir/$1-forward-check.err" || rc=$?
    [[ "$rc" == 1 && "$(json_get "$report" status)" == drifted ]] \
        || die "forward-check does not report drift ($1): $(cat "$report")"
    grep -qF -- "$2" "$report" || die "the drift does not say $2 ($1): $(cat "$report")"
    status "$1"
    [[ "$(json_get "$STATUS_FILE" overall)" != healthy ]] \
        || die "status is healthy beside the drift ($1)"
    ok "$1: forward-check reports the drift"
}

# Read-only commands only: `status` and `forward-check`.
expect_no_reapply_needed() {
    expect_healthy "$1"
    expect_forward_check_in_sync "$1"
    ok "$1: status is healthy and forward-check in_sync"
}

# Intent by zone and `docker:*`: no bridge name, subnet, or container
# identity, and no published port but those opened to everyone.
intent_policy() {
    printf 'version = 2\ndefault_action = "deny"\n\n[zones.clients]\ninterfaces = ["mfw-vps0c"]\nsubnets = ["198.18.51.2/32", "2001:db8:77::2/128"]\n\n'
    policy_rule vps-management "cidr:$ssh_source/32" host:self 22 allow 5
    printf '[[rules]]\nid = "%s"\nsource = "zone:clients"\ndestination = "%s"\nprotocol = "tcp"\nport_scope = "any"\naction = "allow"\npriority = %s\n\n' \
        clients-host host:self 10 clients-published host:published 20
    printf '[[rules]]\nid = "clients-udp"\nsource = "zone:clients"\ndestination = "host:published"\nprotocol = "udp"\nport_scope = "any"\naction = "allow"\npriority = 21\n\n'
    policy_rule containers-host 'docker:*' host:self 18101 allow 30
    # Listed ports, adjacent ones included; nothing publishes 81.
    policy_rule public-web any host:published '80, 81, 443' allow 25
}

# One Apply and confirm; then Docker's lifecycle with no further ManyFW command
# but `status` and `forward-check`: a new network with a service on a new port,
# a new name and address in a recreated network, a paused container, a Docker
# restart, a reboot, a network created after the reboot, and a host program on
# the port of a removed container. Another manager's translation and a bridge
# that is not Docker's are drift until they are gone.
scenario_docker_published_intent_without_reapply() {
    local transaction
    docker_clean
    reset_manyfw
    add_other_client_address
    vps_intent_network vpsfirst 95
    vps_intent_server vps-first vpsfirst 18080
    vps_intent_udp vps-udp vpsfirst 18086
    # A bridge Docker is told to name itself, dual-stack too.
    vps_network vpspeer 172.31.94.0/24 mfw-vps6 --ipv6 --subnet fd00:6d66:7794::/64
    vps_container vps-peer vpspeer 172.31.94.10 vps-peer python:3.12-alpine sleep 86400
    start_egress_listener
    start_dual_listener
    start_listener 18101
    start_listener 18102
    # Positive controls, before any policy.
    wait_until 60 'the published port over IPv4' client_probe 198.18.51.3 198.18.51.1 18080
    wait_until 60 'the published port over IPv6' client_probe 2001:db8:77::3 2001:db8:77::1 18080
    wait_until 60 'the published UDP port over IPv4' udp_service_probe 198.18.51.3 198.18.51.1 18086
    wait_until 60 'the published UDP port over IPv6' udp_service_probe 2001:db8:77::3 2001:db8:77::1 18086
    wait_until 60 'the host port no rule allows containers' container_connects vps-peer 172.31.94.1 18102
    expect_container_paths before-policy vps-peer 172.31.94.1

    intent_policy | stage_policy intent
    apply_policy apply intent 90
    transaction=$APPLY_ID
    confirm_new confirm
    expect_confirmed confirm
    expect_intent_port confirmed 18080
    expect_intent_udp confirmed 18086
    expect_container_paths confirmed vps-peer 172.31.94.1
    expect_container_denied vps-peer 172.31.94.1 18102
    ok 'a container is refused a host port docker:* does not name'
    grep -qF 'tcp port(s) 80, 81, 443 (source any) are reachable from the internet' \
        "$scenario_dir/apply-apply.err" || die 'Apply did not name the public ports'

    # A proxy on the public ports appears, then moves to another network.
    vps_intent_network vpsproxy 96
    vps_public_proxy vps-proxy vpsproxy
    expect_public_ports proxy
    expect_no_reapply_needed proxy
    groot docker rm --force vps-proxy >/dev/null
    vps_public_proxy vps-proxy-next vpsfirst
    expect_public_ports moved-proxy
    expect_no_reapply_needed moved-proxy
    # Docker's drops around an internal network are not the public rules', and
    # its containers still have no way out.
    vps_intent_network vpsinternal 93 --internal
    vps_container vps-isolated vpsinternal 172.31.93.10 vps-isolated python:3.12-alpine sleep 86400
    expect_public_ports internal-network
    expect_no_reapply_needed internal-network
    expect_container_denied vps-isolated 198.18.51.2 18090
    expect_container_denied vps-isolated 2001:db8:77::2 18091
    ok 'a container of an internal network has no egress, IPv4 or IPv6'

    groot docker pause vps-first >/dev/null
    expect_no_reapply_needed paused
    groot docker unpause vps-first >/dev/null
    expect_intent_port unpaused 18080

    vps_intent_network vpslater 97
    vps_intent_server vps-later vpslater 18082
    expect_intent_port new-network 18082
    expect_container_paths new-network vps-later 172.31.97.1
    expect_no_reapply_needed new-network

    groot docker rm --force vps-later >/dev/null
    groot docker network rm vpslater >/dev/null
    expect_no_reapply_needed removed-network
    vps_intent_network vpslater 98
    vps_intent_server vps-renamed vpslater 18082
    groot systemctl restart docker
    wait_until 90 'Docker after its restart' groot docker info
    expect_intent_port redeployed 18082
    expect_intent_port redeployed 18080
    expect_intent_udp redeployed 18086
    expect_container_paths redeployed vps-renamed 172.31.98.1
    expect_no_reapply_needed redeployed

    reboot_guest
    wait_until 90 'Docker after the reboot' groot docker info
    expect_boot_restored
    add_other_client_address
    start_egress_listener
    start_dual_listener
    start_listener 18101
    start_listener 18102
    expect_intent_port rebooted 18080
    expect_intent_port rebooted 18082
    expect_intent_udp rebooted 18086
    expect_container_paths rebooted vps-renamed 172.31.98.1
    expect_container_denied vps-renamed 172.31.98.1 18102
    expect_public_ports rebooted
    vps_intent_network vpsnew 99
    vps_intent_server vps-new vpsnew 18083
    expect_intent_port after-reboot-network 18083
    expect_container_paths after-reboot-network vps-new 172.31.99.1
    expect_no_reapply_needed rebooted

    # Another manager's translation of a published port, after Docker's own in
    # the hook so that no packet takes it, and a bridge of Docker's name form
    # that is not Docker's: each is drift until it is gone.
    groot sh -c '/usr/sbin/nft add table ip vps_dnat
/usr/sbin/nft add chain ip vps_dnat pre "{ type nat hook prerouting priority -90; policy accept; }"
/usr/sbin/nft add rule ip vps_dnat pre tcp dport 18080 dnat to 192.0.2.99:8080'
    expect_drift foreign-dnat 'translat'
    groot /usr/sbin/nft delete table ip vps_dnat
    expect_no_reapply_needed foreign-dnat-removed
    groot ip link add br-0000feed type bridge
    expect_drift foreign-bridge br-0000feed
    groot ip link delete br-0000feed
    expect_no_reapply_needed foreign-bridge-removed

    # The same port served by a host program once its container is gone.
    groot docker rm --force vps-new >/dev/null
    start_dual_host_listener 18083
    wait_until 60 'a host program on the published port over IPv4' client_probe 198.18.51.2 198.18.51.1 18083
    wait_until 60 'a host program on the published port over IPv6' client_probe 2001:db8:77::2 2001:db8:77::1 18083
    guest_fails client_probe 198.18.51.3 198.18.51.1 18083 >"$scenario_dir/host-program-other4.txt" 2>&1 \
        || die 'the host program answers a source no rule allows over IPv4'
    guest_fails client_probe 2001:db8:77::3 2001:db8:77::1 18083 >"$scenario_dir/host-program-other6.txt" 2>&1 \
        || die 'the host program answers a source no rule allows over IPv6'
    ok 'a host program on the port answers the allowed source only, IPv4 and IPv6'
    # A public port is public whoever serves it.
    groot docker rm --force vps-proxy-next >/dev/null
    start_dual_host_listener 80
    wait_until 60 'a host program on a public port over IPv4' client_probe 198.18.51.3 198.18.51.1 80
    wait_until 60 'a host program on a public port over IPv6' client_probe 2001:db8:77::3 2001:db8:77::1 80
    ok 'a host program on a public port answers every source, IPv4 and IPv6'
    # Docker's changes are the scenario's; what follows only reads.
    foreign_begin
    expect_no_reapply_needed host-program
    # One Apply carried the policy through everything above.
    status one-apply
    expect_status confirmed_plan.transaction_id "$transaction"
    ok 'the confirmed transaction is still the only Apply'
}
