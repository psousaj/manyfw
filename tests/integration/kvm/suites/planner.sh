#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=vm-lib.sh
source "$SCRIPT_DIR/../lib/vm-lib.sh"
check_host_prerequisites
[[ -f "$CURRENT_DIR/.manyfw-owned" && -f "$CURRENT_DIR/run-id" ]] \
    || die 'no harness-owned planner guest; run planner-vm-up.sh first'
pid=$(cat "$CURRENT_DIR/qemu.pid")
vm_pid_matches "$pid" || die 'refusing to test against a guest without verified KVM/user-network isolation'
run_id=$(cat "$CURRENT_DIR/run-id")
[[ "$(vm_ssh systemd-detect-virt)" == kvm ]] || die 'SSH target is not a KVM guest'
[[ "$(vm_ssh sudo cat /etc/manyfw-disposable-vm)" == "$run_id" ]] \
    || die 'guest marker does not match the owned VM state'
guest_cap_eff=$(vm_ssh sudo awk '/^CapEff:/ { print $2 }' /proc/self/status)
[[ "$guest_cap_eff" =~ ^[[:xdigit:]]+$ ]] \
    || die "could not read guest root CapEff: $guest_cap_eff"
(( (16#$guest_cap_eff & (1 << 12)) != 0 )) \
    || die "guest root lacks effective CAP_NET_ADMIN (CapEff=$guest_cap_eff); refusing privileged tests"

# Ask Cargo where it put the test executable; its build-dir layout varies
# between Cargo versions, so never search target/ for it.
binary=$(cargo test --locked -p manyfw-core --test planner_netns --no-run \
    --message-format=json \
    | python3 -c 'import json, sys
paths = [m["executable"] for m in map(json.loads, sys.stdin)
         if m.get("reason") == "compiler-artifact" and m.get("executable")
         and m["target"]["name"] == "planner_netns"]
print(paths[-1] if paths else "")')
[[ -n "$binary" && -x "$binary" ]] || die 'planner_netns test executable was not built'
guest_binary=/tmp/manyfw-planner-netns-test
vm_scp_to "$binary" "$guest_binary"
vm_ssh sudo chmod 0755 "$guest_binary"

evidence="$EVIDENCE_ROOT/$run_id/planner"
mkdir -p -m 0700 -- "$evidence"
{
    printf 'base_commit=%s\n' "$(git -C "$REPO_ROOT" rev-parse HEAD)"
    printf 'worktree_status=%s\n' "$(git -C "$REPO_ROOT" status --porcelain | tr '\n' ';')"
    printf 'source_diff_sha256=%s\n' "$(git -C "$REPO_ROOT" diff HEAD | sha256sum | awk '{print $1}')"
    printf 'test_binary_sha256=%s\n' "$(sha256sum "$binary" | awk '{print $1}')"
    printf 'execution_context=disposable-qemu-kvm-guest\n'
    printf 'guest_run_id=%s\n' "$run_id"
    printf 'guest_CapEff_hex=%s\n' "$guest_cap_eff"
    printf 'required_capabilities=CAP_NET_ADMIN\n'
    printf 'CAP_NET_RAW=not-required (tests use TCP/UDP sockets, not raw sockets)\n'
} >"$evidence/metadata.txt"
set +e
vm_ssh sudo env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    MANYFW_EXPECTED_GUEST_MARKER="$run_id" \
    "$guest_binary" --ignored --nocapture \
    2>&1 | tee "$evidence/test.log"
status=${PIPESTATUS[0]}
set -e
if [[ $status -ne 0 ]]; then
    printf 'Planner KVM integration failed (exit %s); evidence retained at %s\n' \
        "$status" "$evidence" >&2
    exit "$status"
fi
printf 'Planner KVM evidence: %s\n' "$evidence"
