#!/usr/bin/env bash
# Run one disposable-KVM suite end to end: build, create the guest the suite
# expects, run it, and destroy the guest. Used by CI and for local runs.
#
# Usage: tests/integration/kvm/run-suite.sh <suite>
# Suites: docker-discovery apply-confirmation planner packet-verdicts
#         production-recovery openrc-recovery
# Evidence is written under $MANYFW_VM_ROOT/evidence. Set MANYFW_KEEP_VM=1 to
# keep a failed guest for diagnosis. Never point this at a development host:
# every mutation happens inside the QEMU/KVM guest it creates.
set -euo pipefail

KVM=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(git -C "$KVM" rev-parse --show-toplevel)
VM_ROOT=${MANYFW_VM_ROOT:-${XDG_CACHE_HOME:-"$HOME/.cache"}/manyfw-integration}
export MANYFW_VM_ROOT=$VM_ROOT

suites=(docker-discovery apply-confirmation planner packet-verdicts production-recovery openrc-recovery)
usage() {
    printf 'Usage: %s <%s>\n' "$0" "$(IFS='|'; echo "${suites[*]}")" >&2
    exit 2
}
(( $# == 1 )) || usage
suite=$1
[[ " ${suites[*]} " == *" $suite "* ]] || usage

teardown() {
    local status=$?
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
        # own release CLI (with the opt-in FORWARD feature) and bundle tool.
        MANYFW_VM_QMP=1 "$KVM/vm-up.sh"
        "$KVM/suites/production-recovery.sh"
        ;;
    openrc-recovery)
        # Creates and destroys its own Alpine/OpenRC guest and static binary.
        "$KVM/suites/openrc-recovery.sh"
        ;;
esac
