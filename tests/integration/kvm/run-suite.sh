#!/usr/bin/env bash
# Run one disposable-KVM suite end to end: build, create the guest the suite
# expects, run it, and destroy the guest. Used by CI and for local runs.
#
# Usage: tests/integration/kvm/run-suite.sh <suite> [shard]
# Suites: docker-discovery apply-confirmation planner packet-verdicts
#         production-recovery openrc-recovery vps-host
# production-recovery and vps-host have shards
# (lib/production_recovery_shards.py, lib/vps_host_shards.py): CI runs each on
# its own fresh guest, and the evidence of all of them together is the suite's
# evidence. Without a shard production-recovery runs every stage in one guest
# and vps-host runs its shards one after another, each on a fresh guest.
# Evidence is written under $MANYFW_VM_ROOT/evidence. Set MANYFW_KEEP_VM=1 to
# keep a failed guest for diagnosis. Never point this at a development host:
# every mutation happens inside the QEMU/KVM guest it creates.
set -euo pipefail

KVM=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(git -C "$KVM" rev-parse --show-toplevel)
VM_ROOT=${MANYFW_VM_ROOT:-${XDG_CACHE_HOME:-"$HOME/.cache"}/manyfw-integration}
export MANYFW_VM_ROOT=$VM_ROOT

suites=(docker-discovery apply-confirmation planner packet-verdicts production-recovery openrc-recovery vps-host)
usage() {
    printf 'Usage: %s <%s> [production-recovery or vps-host shard]\n' "$0" "$(IFS='|'; echo "${suites[*]}")" >&2
    exit 2
}
(( $# >= 1 && $# <= 2 )) || usage
suite=$1
[[ " ${suites[*]} " == *" $suite "* ]] || usage
if (( $# == 2 )); then
    if [[ "$suite" == vps-host ]]; then
        python3 -B "$KVM/lib/vps_host_shards.py" scenarios "$2" >/dev/null || usage
        export MANYFW_VPS_SHARD=$2
    else
        [[ "$suite" == production-recovery ]] || usage
        python3 -B "$KVM/lib/production_recovery_shards.py" stages "$2" >/dev/null || usage
        export MANYFW_RECOVERY_SHARD=$2
    fi
fi

prebuild_pid=
teardown() {
    local status=$?
    if [[ -n "$prebuild_pid" ]] && kill -0 "$prebuild_pid" 2>/dev/null; then
        kill "$prebuild_pid" 2>/dev/null || true
    fi
    if [[ -e "$VM_ROOT/current" && "${MANYFW_KEEP_VM:-0}" != 1 ]]; then
        "$KVM/vm-down.sh" || status=1
    fi
    exit "$status"
}
trap teardown EXIT

build_cli() {
    cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --locked --release -p manyfw
}

case $suite in
    docker-discovery)
        build_cli
        "$KVM/vm-up.sh"
        "$KVM/suites/docker-discovery.sh"
        ;;
    apply-confirmation)
        build_cli
        "$KVM/vm-up.sh"
        "$KVM/suites/apply-confirmation.sh"
        ;;
    planner)
        "$KVM/planner-vm-up.sh"
        "$KVM/suites/planner.sh"
        ;;
    packet-verdicts)
        build_cli
        "$KVM/suites/packet-verdicts.sh" --provision
        ;;
    production-recovery)
        # Reboot scenarios drive the guest through QMP. The suite builds its
        # own release CLI and bundle tools with the very commands below; they
        # run here first, while the guest boots and installs Docker (about a
        # minute in which this host only waits), so the suite's builds find
        # them current. The suite still builds, hashes and verifies them.
        mkdir -p -- "$VM_ROOT/tmp"
        (
            export TMPDIR="$VM_ROOT/tmp"
            manifest=$REPO_ROOT/Cargo.toml
            cargo build --manifest-path "$manifest" --locked --quiet --release -p manyfw
            for bin in docker-forward-bundle output-deny-bundle nat-bundle docker-source-bundle; do
                cargo build --manifest-path "$manifest" --locked --quiet --release \
                    -p manyfw-test-harness --bin "$bin"
            done
        ) >"$VM_ROOT/tmp/prebuild.log" 2>&1 &
        prebuild_pid=$!
        MANYFW_VM_QMP=1 "$KVM/vm-up.sh"
        wait "$prebuild_pid" || { cat "$VM_ROOT/tmp/prebuild.log" >&2; exit 1; }
        prebuild_pid=
        "$KVM/suites/production-recovery.sh"
        ;;
    openrc-recovery)
        # Creates and destroys its own Alpine/OpenRC guest and static binary.
        "$KVM/suites/openrc-recovery.sh"
        ;;
    vps-host)
        # Builds its own binaries and creates and destroys one guest per shard.
        "$KVM/suites/vps-host.sh"
        ;;
esac
