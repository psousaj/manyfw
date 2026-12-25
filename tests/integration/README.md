# Integration tests

Everything that exercises ManyFW beyond `cargo test` lives under this directory:

| Path | What it holds |
| --- | --- |
| `namespace/` | Read-only checks in a disposable Docker network namespace (`--network none`); run in CI. |
| `kvm/vm-up.sh`, `kvm/vm-down.sh`, `kvm/planner-vm-up.sh` | Create and destroy the disposable QEMU/KVM guest. |
| `kvm/suites/` | Suite entry points, named by feature. |
| `kvm/lib/` | Host-side helpers sourced or copied by the suites. |
| `kvm/guest/` | Programs copied into and run inside the guest. |
| `kvm/evidence/` | Evidence validators and their offline unit tests. |

Run any suite end to end (build, guest creation, suite, teardown) with
`tests/integration/kvm/run-suite.sh <suite>`; CI uses the same entry point
(see `docs/CI-CD.md`). The long `production-recovery` suite also takes a shard,
`run-suite.sh production-recovery <shard>`: CI runs its shards in parallel, each
on its own guest, and accepts the suite only as the union of all of them (plan:
`kvm/lib/production_recovery_shards.py`; names with
`python3 -B tests/integration/kvm/lib/production_recovery_shards.py names`).
Without a shard it runs every stage in one guest. Set `MANYFW_KEEP_VM=1` to keep a failed guest, and
`MANYFW_KVM_TIME_SCALE=<n>` to give a slow host n times more patience when
waiting for expected states (deadlines are never scaled).
`tests/integration/kvm/fetch-images.sh` pre-downloads the pinned base images
from `kvm/lib/images.env` into `$MANYFW_VM_ROOT/images`.

Offline validator tests run without a VM:
`python3 -B -m unittest discover -s tests/integration/kvm/evidence -p 'test_*.py'`.

Guest-side install names such as `/tmp/issue24-linux-packet-guest.py`,
`/usr/local/sbin/issue24-*` (including `issue24-rollback-timeliness`), and
`/usr/local/bin/issue51-forward-probe` are part of the versioned evidence
contract and are intentionally unchanged. The production recovery contract is
`issue24-linux-packets-v4`; its offline tests are
`kvm/evidence/test_issue24_acceptance.py` and `kvm/evidence/test_rollback_timeliness.py`.

## Disposable Docker integration (issue #3)

These checks exercise the real Docker Engine adapter and CLI against containers
inside a disposable Ubuntu 24.04 KVM guest. They do not use the host Docker
socket, namespace, firewall, routes, or interfaces. The QEMU user network has
one SSH forward bound to `127.0.0.1`; the guest has its own overlay-backed
`/var/lib/docker` and firewall namespace.

## Test harness binaries

Helpers that generate planner bundles or probe packet verdicts live in the
`crates/manyfw-test-harness` crate (`publish = false`), not in the product
crates. It is excluded from `default-members`, so release builds never pull in
its `manyfw-core/test-support` dependency; `--workspace` builds still compile it.

| Binary | Used by |
| --- | --- |
| `input-apply-bundle` | INPUT apply, packet, recovery, and OpenRC KVM suites |
| `docker-forward-bundle` | Docker FORWARD drop scenarios in the production KVM suite |
| `planner-namespace-probe` | `tests/integration/namespace/planner-readonly.sh` |

## Requirements and commands

On an x86_64 Linux/WSL2 host install QEMU, KVM, OpenSSH, `curl`, `python3`,
`iproute2`, `jq`, and `git`. The runner can download `cloud-image-utils` and
`genisoimage` into its external cache if `cloud-localds` is not installed.
KVM is mandatory; the harness intentionally has no TCG fallback. Configure
`MANYFW_VM_ROOT` to move images, keys, VM runtime state, and evidence outside
the repository (default: `$XDG_CACHE_HOME/manyfw-integration`, or
`$HOME/.cache/manyfw-integration`).

```sh
cargo build --release -p manyfw --locked
tests/integration/kvm/vm-up.sh
tests/integration/kvm/suites/docker-discovery.sh
tests/integration/kvm/vm-down.sh
```

`vm-up.sh` downloads the official Ubuntu cloud image and verifies its pinned
SHA-256 before making an immutable cached base and a disposable qcow2 overlay.
Cloud-init creates a dedicated SSH key and guest identity, then the script
installs Docker Engine from Docker's official Ubuntu repository **inside the
guest**. `docker-discovery.sh` refuses to run unless the QEMU process arguments, guest
marker, KVM virtualization, guest-local Unix socket, Docker root, and explicit
`DOCKER_HOST` all match. It uploads the release binary, runs
`tests/integration/kvm/guest/docker-discovery.py`, and retrieves structured output and
logs. A failing run preserves the guest and evidence for diagnosis. Run
`vm-down.sh` only after reviewing/retaining any desired failure evidence; it
will stop only the process whose PID and QEMU isolation arguments match this
harness and removes the disposable overlay, key, and state.

The suite creates/removes containers only inside this guest. It exercises real
Compose and ManyFW identity labels, replicas, ambiguity, TCP/UDP IPv4
publications, IPv6 where Docker supports it, bridge communication, host
networking, configured-only ports, lifecycle changes, removal, deterministic
discovery, and firewall-read-only behavior. The suite reports IPv6 as
unsupported if the guest kernel or Docker does not support the attempted
binding; it never counts that as an IPv6 pass. Captured evidence lives under
`$MANYFW_VM_ROOT/evidence/<guest-run-id>` and is not committed by default.

No firewall mutation is performed by ManyFW or the harness. Docker's own
container lifecycle operations necessarily create/remove Docker-owned guest
networking state; this is isolated to the disposable guest.

## VPS-like host suite (issue #69)

`kvm/run-suite.sh vps-host [shard]` creates SSH-only guests from the pinned
images, installs ManyFW as `/usr/bin/manyfw`, removes the harness's guest
marker and drives apply, confirm, `enable`, reboots and `disable` as an
operator does. It changes firewalls inside those guests only. Its accepted
receipt is run 51643647738 on `c95d87d`, and covers that commit only; see the
[test matrix](../../docs/TEST-MATRIX.md#issue-69-vps-like-host-suite-vps-host).

- Shards and scenarios: `kvm/lib/vps_host_shards.py`. Each scenario is a
  `scenario_<name>` function in `kvm/lib/vps-{lockout,boot,docker,nat,manager}.sh`;
  add it to both, or the offline contract fails.
- Guests: the pinned Ubuntu, Debian 13 and Alpine images of `kvm/lib/images.env`.
  The `console` guest also has a virtio console (`hvc0`); its `tty1` scenario types
  on the VM keyboard through QMP (`kvm/lib/qmp-type.py`).
- A guest command that must fail goes through `guest_fails`, never a bare
  `! groot ...`, which an SSH failure would satisfy. Bound every wait with
  `wait_until` or `try_until`. Stage files that must survive a reboot outside
  `/tmp`.
- A scenario runs in its own `set -e` subshell, records what held with `ok`,
  and takes the foreign state with `foreign_begin`. A failure does not stop the
  others.
- Evidence: `$MANYFW_VM_ROOT/evidence/vps-host-<shard>-<run>/`, one record per
  scenario under `records/`, its log under `scenarios/<name>/`, and
  `gate.json`. The guest is always destroyed, so diagnose from the evidence.
- Offline: `python3 -B -m unittest discover -s tests/integration/kvm/evidence -p 'test_*.py'`.

## Planner packet-verdict and no-mutation check (issue #7)

The planner's privileged contract test runs only inside a separate KVM guest.
It builds a host-only typed plan, creates two temporary network namespaces in
the guest, and translates that plan's explicit allow and scoped default-deny
operations into a test-only nftables verdict fixture. Allowed and unmatched TCP
probes must match those operations; the fixture also verifies established/
related replies, loopback ingress, and IPv6 neighbor discovery are accepted
before default drops. The production `kvm/suites/packet-verdicts.sh` suite
separately exercises those three behaviors through the actual Apply adapter
with default deny enabled. Both suites snapshot state within their isolated
scope and never touch the development host firewall or the pre-existing Docker
test guest.

```sh
MANYFW_VM_ROOT=/tmp/manyfw-planner-issue7 \
  tests/integration/kvm/planner-vm-up.sh
MANYFW_VM_ROOT=/tmp/manyfw-planner-issue7 \
  tests/integration/kvm/suites/planner.sh
MANYFW_VM_ROOT=/tmp/manyfw-planner-issue7 \
  tests/integration/kvm/vm-down.sh
```

The ignored test `crates/manyfw-core/tests/planner_netns.rs` requires root and
`CAP_NET_ADMIN`, so the runner builds it locally and copies only that test
executable into the verified KVM guest. The test itself checks KVM virtualization
and the exact disposable-guest marker before privileged setup; its two named
namespaces and nftables table are guest-local and removed with the test. The
guest provisioning and runner check and record the effective capability set of
guest root before executing the tests. Missing
`CAP_NET_ADMIN` is a hard failure, not a skipped/pass result. Both ignored tests
are executed by the verified guest runner. They use normal TCP/UDP sockets,
not raw sockets, so `CAP_NET_RAW` is neither provisioned nor needed. The result
is `NotApplicable` when KVM or required host tools are unavailable; the guest
test refuses to proceed outside the verified guest. Guest namespaces and nft
state are test-owned and cleaned up by Rust drop guards; the guest itself is
removed by `vm-down.sh` after evidence has been retained.

## Privilege-dependent test inventory

| Test | Privileged execution context | Scope / status |
| --- | --- | --- |
| `typed_plan_matches_isolated_packet_verdicts_and_does_not_mutate_rules` | Root process in disposable QEMU/KVM guest | `CAP_NET_ADMIN`; ignored by ordinary `cargo test`; run through `kvm/suites/planner.sh`. |
| `docker_native_nat_plan_matches_real_forwarded_packets_without_planning_mutation` | Root process in disposable QEMU/KVM guest | `CAP_NET_ADMIN`; ignored by ordinary `cargo test`; run through `kvm/suites/planner.sh`. |
| `tests/integration/namespace/planner-readonly.sh` | Dedicated nested Docker container on the CI/local runner | `--network none`; `NET_ADMIN` is container-only and planner child drops it; no host network mode. |
| `tests/integration/namespace/host-discovery.sh` fixture setup | Dedicated nested Docker container on the CI/local runner | `--network none`; `NET_ADMIN` is container-only; baseline discovery container has all capabilities dropped. |

The Docker-based namespace checks are ordinary compatibility/release workflow
steps rather than Rust tests skipped by Cargo. The two Rust integration tests
above are the only `#[ignore]` cases in the workspace specifically gated on
`CAP_NET_ADMIN`.
