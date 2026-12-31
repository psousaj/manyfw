# Recovery test matrix and release evidence

Statuses are intentionally explicit:

- **Passed**: the scenario executed and its assertions succeeded.
- **Failed**: the scenario executed and an assertion or safety check failed.
- **Skipped**: the scenario was deliberately not selected by the runner.
- **NotApplicable**: the required environment or capability was unavailable.

`NotApplicable` is not approval. A release that enables enforcement requires
all critical VM scenarios to be **Passed**; any `NotApplicable` or `Skipped`
critical scenario blocks release approval.

## Local fixture evidence (not the latest production-code VM gate)

| Scenario | Status | Evidence |
| --- | --- | --- |
| Timeout and automatic rollback | Passed | `cargo test -p manyfw-core --test recovery_matrix` |
| Durable restart and recovery fixture | Passed | `cargo test -p manyfw-core --test recovery_matrix` |
| Partial apply rollback | Passed | `cargo test -p manyfw-core --test recovery_matrix` |
| Rollback failure terminal evidence | Passed | `cargo test -p manyfw-core --test recovery_matrix` |
| Independent recovery supervisor resumes durable pending transaction without runner | Passed | `independent_supervisor_recovers_durable_transaction_without_runner` uses `FileStore`, a simulated dead-process lock owner, and an injected backend; confirms deadline wait/expiry, rollback, and idempotent repeat recovery |
| Independent recovery supervisor retries a durable rollback failure without the runner | Passed | `independent_supervisor_retries_transient_rollback_failure` records `RollbackFailure`, restores backend availability, then verifies supervisor retry reaches `RolledBack` and subsequent recovery is a no-op |
| Rollback-failure persistence error remains recoverable without allowing a conflicting transaction | Passed | `rollback_failure_persistence_error_keeps_record_recoverable_without_lock_leak` injects a failed terminal-state write, proves the unresolved durable record blocks a new transaction, then proves an independent supervisor can recover it |
| Reboot, unavailable clock, or legacy wall-only deadline expires conservatively | Passed | `reboot_expires_confirmation_even_when_wall_clock_moves_backwards`; `unavailable_clock_rolls_back_pending_confirmation_and_sanitizes_error`; `legacy_wall_only_deadline_deserializes_as_expired`; `linux_clock_reads_boot_scoped_monotonic_time` |
| Concurrent recovery supervisors serialize by ownership domain | Passed | `concurrent_supervisor_recovery_is_exclusive_across_instances` blocks one recovery in the backend and verifies the second returns `Busy` |
| Unresolved durable transaction reserves its ownership domain after process lock release | Passed | `pending_record_reserves_domain_after_process_lock_is_released` rejects a new transaction ID until recovery resolves the existing record |
| Terminal confirmation releases its durable ownership-domain lock | Passed | `confirming_file_store_transaction_releases_domain_for_next_transaction` confirms a FileStore transaction and then starts another transaction in the same domain |
| Same-runner recovery releases both transaction and recovery lock acquisitions | Passed | `runner_recovery_releases_original_and_recovery_domain_locks` recovers an expired confirmation through the initiating runner and starts a subsequent transaction |
| Explicit rollback releases both transaction and rollback lock acquisitions | Passed | `explicit_rollback_releases_original_and_operation_domain_locks` rolls back through the initiating runner and starts a subsequent transaction |
| Failed rollback reserves ownership domain for administrative recovery | Passed | `rollback_failure_keeps_domain_reserved_for_administrative_recovery` persists `RollbackFailure` and rejects a subsequent transaction in that domain |
| Crash after mutation before post-apply fingerprint persistence | Passed | `crash_after_mutation_without_fingerprint_is_visible_and_fails_closed` records `RollbackFailure` and leaves divergent backend state untouched rather than blindly restoring |
| SSH loss | NotApplicable | Requires disposable VM/network namespace |
| Reboot during backend mutation | NotApplicable | Requires disposable VM |
| Docker, UFW, firewalld, Tailscale privileged matrix | NotApplicable | Requires dedicated privileged lab |
| CLI kill, supervisor failure, concurrent manager change | NotApplicable | Requires disposable VM |
| Successful confirmation, wrong token, expired token, ownership divergence | NotApplicable | Requires disposable VM |
| Corrupt checkpoint and partial rollback | NotApplicable | Requires disposable VM |
| Reboot before apply, during apply, verify, confirmation | NotApplicable | Requires disposable VM |
| IPv4/IPv6 backend matrix | NotApplicable | Requires disposable VM |
| No-global-flush invariant | NotApplicable | Requires disposable VM and backend adapters |
| Test-only QEMU firewall recovery: SSH interruption, failed/interrupted apply, reboot, recovery-process death, and partial rollback across nftables/iptables | Passed (10 scenarios) | `scripts/integration/recovery-vm-test.sh` (removed 2026-12-02; see the historical section below); run `mfw-recovery-20261107T152556Z-370956`, candidate `worktree:0d34a682ac5efaa55da2c07e22fd6a2cede0569dfae5dba5add9ed7bb5547afe`; archived reports and guest artifacts: [`docs/validation/issue-24-recovery/mfw-recovery-20261107T152556Z-370956`](validation/issue-24-recovery/mfw-recovery-20261107T152556Z-370956) |
| Historical planner INPUT explicit-allow/default-deny verdict and nftables no-mutation check | Passed (one IPv4 host case only; superseded by expanded #7 evidence below) | `mfw-planner-20261107T044427Z-154011/planner/test.log` in operator-local evidence archive |

The fixture tests use injected test-only backend observations and stores. They
do not modify the development host or simulate a production backend. The
planner packet test translates typed plan operations in a test fixture,
configures nftables only inside a separate KVM guest, and checks that planning
leaves that namespace's ruleset unchanged.

## Issue #7 isolated planner acceptance

The final #7 KVM run executes two ignored privileged tests only inside the
verified disposable Ubuntu guest. The host INPUT matrix checks real IPv4 and
IPv6 TCP packets for matching allow, default deny, explicit higher-priority
deny over a lower-priority allow, lower-priority deny losing to an earlier
allow, and out-of-zone source denial. It also checks exact source-interface and
family-specific source-subnet operations, reverse declaration order producing
the identical deterministic plan, explicit blocking on conflicting observed
hook priorities, and no change to the target namespace nftables ruleset from
either applicable or blocked plan generation.

The Docker-native fixture exercises the planner's actual typed native-nftables
Docker publication operation through a real three-namespace IPv4 path: client
to published host address/port, DNAT to the observed container target/port,
conntrack original-destination matching, FORWARD acceptance, established
return traffic, and a separately published but unallowed port denied by the
managed default. Planning leaves the router namespace ruleset byte-for-byte
equivalent as parsed nftables JSON. The test-only adapter installs test rules
inside the disposable guest; it is not a production backend or a Docker-daemon
integration claim. Docker-iptables/foreign-manager plans remain blocked in the
versioned goldens and are never executed as firewall changes by this test.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Host INPUT packet outcomes | Passed: 8 direct probes across IPv4/IPv6, source match/mismatch, default verdict and explicit priority ordering | `mfw-planner-20261108T205258Z-893457/planner/test.log` in operator-local evidence archive |
| Native Docker DNAT/FORWARD packet outcomes | Passed: published TCP/18080 accepted to observed TCP/8080 target; TCP/18081 mapping denied | Same `test.log` |
| Conflict/block and read-only planning | Passed: conflicting hook priorities block; applicable and blocked plans preserve namespace rulesets | Same `test.log` |
| Source and binary binding | Base `5c041a2c29437da96028cd56c09e36b3f84f68e9`, source diff digest and test binary digest in adjacent `metadata.txt` | Adjacent `metadata.txt` |
| Guest teardown | Passed; harness reports stopped/removed and no current guest state remains | `mfw-planner-20261108T205258Z-893457/vm-down.log` in operator-local evidence archive |

### CAP_NET_ADMIN runner verification (2026-11-09)

The reusable planner guest harness now installs its test tools in the disposable
Ubuntu KVM guest, checks the guest root process's effective `CAP_NET_ADMIN`
bit from `/proc/self/status`, and records the capability mask with the test
binary/source digests. It fails before running the tests if that bit is absent.
No `CAP_NET_ADMIN` or unrestricted sudo was granted to WSL. The probes use
ordinary TCP sockets; `CAP_NET_RAW` is not required or provisioned. An initial
guest run passed the dual-stack host test but exposed a stale Docker-native
fixture declaring `docker_mode=Unsupported`; that run was not counted as a
passing suite. After the fixture declared the tested native mode as supported,
the complete final run passed 2/2 tests.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Effective guest capability | Passed; `CapEff=000001ffffffffff`, including bit 12 (`CAP_NET_ADMIN`) | `mfw-planner-20261109T160117Z-323514/planner/metadata.txt` in operator-local evidence archive |
| Host INPUT packet outcomes | Passed: 8 real TCP probes across IPv4/IPv6; allow/deny, precedence, and source mismatch; ruleset unchanged by planning | Same run's `planner/test.log` |
| Native Docker DNAT/FORWARD outcomes | Passed: real packet to published TCP/18080 allowed to observed target; TCP/18081 denied; planning leaves ruleset unchanged | Same run's `planner/test.log` |
| Source and binary binding | Base `16f9b81f698ce2cda1ddb09d788081f46c20766f`; source diff SHA-256 `1ffeb6138f88b2ce7cb2a664dbcd2b19c8565e474a13e8f35446da99c599795b`; test binary SHA-256 `fa6b6d579d897ce382b2f86e8ec1c9f06b495312f43d0e752d89d58474a7230c` | Same run's `planner/metadata.txt` |
| Guest teardown | Passed; disposable VM state removed after evidence collection | `mfw-planner-20261109T160117Z-323514/vm-down.log` in operator-local evidence archive |

Eight checked-in planner golden plans continue to cover host-only, Docker
iptables with/without observed `DOCKER-USER`, native nftables DNAT/FORWARD,
userland-proxy INPUT, mixed managers, unknown capability, and conflicting hook
priorities. Unit tests assert deterministic canonical operations and structured
diagnostics, while policy tests cover conflicts, overlap, redundancy and
unsupported/unknown semantics. The isolated suite complements rather than
replaces those goldens; it does not claim live Docker-daemon integration or
general enforcement authorization.

## Issue #24 historical generic Linux evidence

The 2026-11-08 candidate for the owner-reconciled generic Linux contract used two
disposable Ubuntu 24.04.5 KVM guests and the same release CLI. Packet run
`issue24-linux-packet-1794162697-855068` passed 104/104 required cases, including
real packet outcomes, IPv6/TCP and IPv4/UDP external accept/drop composition at
both relative priorities, and flowtable refusal
before mutation. Recovery run `mfw-20261108T153526Z-812910` passed all 32 named
critical scenarios and `harness_completion`. Both guests were destroyed.

| Gate | Status | Evidence |
| --- | --- | --- |
| Generic Linux INPUT packet contract | Passed (104/104); packet gate eligible, not release eligible | Historical run `issue24-linux-packet-1794162697-855068`, operator-local evidence archive |
| Production-code recovery | Passed (32 critical + harness completion); recovery eligible, not release eligible | Historical run `issue24-production-mfw-20261108T153526Z-812910`, operator-local evidence archive |
| Combined evidence aggregate | `evidence_gates_passed: true`; acceptance and production authorization remain false in this evidence-only receipt | `acceptance-20261108-final-104.json`, operator-local evidence archive |
| Standards / Spec / Architecture-Security review | Clean for the bounded experimental subset | Disposition recorded in ADR-0005 |
| Separate Tailscale compatibility | Pending; not claimed Passed or covered by generic acceptance | [`issue-24-linux-enforcement.md`](specs/issue-24-linux-enforcement.md) |

### Candidate-bound generic Linux rerun (2026-11-09)

After the packet harness was corrected to install the real packaged recovery
unit and run it inside the packet target namespace, both mandatory suites were
rerun against source commit `bf8f27e2176a3f45bd228e0efc489097b23f78d8` and the
same release CLI (SHA-256
`108554723cf38ecbb42afa300131533825cb9c10331c49cfbacf8850f372cc31`). The
packet suite passed all 104 cases (`packet_eligible: true`); the production
recovery matrix passed all 33 critical scenarios plus `harness_completion`
(`recovery_eligible: true`). Both disposable guests were destroyed. The
evidence-only aggregate has `evidence_gates_passed: true`, but keeps
`generic_linux_accepted: false` and `production_authorized: false`. The separate
technical source/runtime review is clean; the aggregate verifier's review field
is still pending because it records producer evidence only. Tailscale remains
NotApplicable and unclaimed.

| Gate | Result | Candidate-bound evidence |
| --- | --- | --- |
| Generic Linux INPUT packets | Passed 104/104; complete; `packet_eligible: true` | Run `issue24-linux-packet-1794236897-292749`, operator-local evidence archive (`gate.json`, `evidence.json`, `commit.txt`, `source-manifest.json`, `SHA256SUMS`) |
| Production systemd recovery | Passed all 33 critical scenarios and harness completion; `recovery_eligible: true` | Run `issue24-production-mfw-20261109T150817Z-292756`, operator-local evidence archive (`issue24-release-gate.json`, `status.tsv`, `metadata.txt`, `source-manifest.json`) |
| Source/binary binding | Candidate commit `bf8f27e2176a3f45bd228e0efc489097b23f78d8`; production source manifest matched across runs; CLI SHA-256 `108554723cf38ecbb42afa300131533825cb9c10331c49cfbacf8850f372cc31` | Both evidence directories' manifests and binary receipts |
| Combined evidence receipt | `evidence_gates_passed: true`; acceptance and production authorization remain false; the producer-only verifier's `source_runtime_review` field stays pending | Run `acceptance-bf8f27e.json`, operator-local evidence archive |
| Dedicated source/runtime review | Clean; bounded experimental scope; not owner authorization | Review disposition in [`ADR-0005`](adr/0005-scoped-experimental-nftables-apply.md#candidate-sourceruntime-review-2026-11-09) |

These runs supersede the earlier-candidate packet/recovery claims above only for
the tested generic scope. They do not confer release approval, production
authorization, or Tailscale compatibility.

### Current-source supervisor-retry runtime follow-up (2026-11-08)

A fresh disposable Ubuntu 24.04.5 KVM recovery run exercised the current
production CLI and independent systemd worker after the durable rollback retry
change. All 32 critical scenarios plus harness completion passed; teardown was
verified. The `rollback_failure_and_retry` case injected one real nftables
rollback command failure, observed durable `RollbackFailure`, removed the
test-only failure trigger, and verified that the independent worker—not a
manual CLI command—restored the scoped ManyFW table and removed the recovery
arm. The journal records both the critical failed attempt and the successful
worker retry. The source manifest bound 151 files to the run, and the binary
SHA-256 was `a9713fe876f796f18b7301c1277185a6bd95f1eab21f957ffb9af5bd0c46fc90`.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Production supervisor rollback retry | Passed: 32/32 critical scenarios and harness completion; retry happens automatically after a transient real nftables failure | Run `issue24-production-mfw-20261108T213653Z-912010`, operator-local evidence archive |
| Source and binary binding | Candidate base `57eb17b0bad317a2ae7e21d84aae7b8cd7b3fa23`; candidate worktree digest and 151-source manifest in metadata; binary SHA-256 recorded above | Same evidence directory |
| Actual worker evidence | Failure and later independent retry success are both in `rollback-retry-worker.log`; terminal state, table removal and arm cleanup are asserted by the harness | Same evidence directory |
| Guest teardown | Passed; disposable QEMU guest destroyed | `vm-down.log` in the evidence directory |

This follow-up does not rewrite the earlier #24 run or its separate
`tailscale_interoperability: NotApplicable` result, does not claim Tailscale
compatibility, and leaves production authorization false.

### Parent #8 current-candidate acceptance follow-up (2026-11-08)

The current #8 candidate reran both mandatory generic Linux evidence suites
against the exact worktree and release CLI. The packet suite passed 104/104
cases; the production recovery suite passed all 33 critical scenarios plus
harness completion, including real firewall-induced SSH loss/recovery and the
new Docker container IP-change case. The Docker case moved a live BusyBox
container between distinct real bridge subnets (`172.18.0.2` to `172.19.0.2`),
then applied and confirmed a ManyFW transaction against the stable post-change
state while verifying foreign nftables state remained unchanged. The adjacent
Docker-native backend transition separately restarted Docker and exercised
ManyFW coexistence. Both KVM guests were destroyed.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Generic INPUT packet suite | Passed 104/104; `packet_eligible: true`; complete evidence; no missing coverage or cleanup failures | Historical run `issue24-linux-packet-1794176951-939864`, operator-local evidence archive |
| Production CLI/recovery/Docker lifecycle suite | Passed 33/33 critical scenarios plus harness completion; `recovery_eligible: true`; Docker IP changed and foreign firewall objects preserved | Historical run `issue24-production-mfw-20261108T222218Z-936929`, operator-local evidence archive |
| Candidate and release binary | Base commit `0f5a4221bd607ebfdc6f523c52f4b83007065ace`; worktree SHA-256 `32d3f4b94a49629a167da3148f9a6c1b9d74edb6c01d287b75713dbacb0da174`; CLI SHA-256 `7a58dbf51ecc0d5759e19be11cd887d5d4f18651816501f6e607b52ea42b8968` | Recovery `metadata.txt`; packet `commit.txt`, `worktree.patch`, `artifacts.sha256` |
| Source manifest | 151 source files matched exactly for both runs | Each evidence directory's `source-manifest.json` |
| Tailscale / production gate | Tailscale remains separately pending and not claimed; release eligibility and production authorization remain false | Both machine gate receipts and `docs/specs/issue-24-linux-enforcement.md` |

These runs supplement, and do not rewrite, the earlier immutable #24 evidence.
They provide evidence for #8 generic requirements only for the recorded isolated
Ubuntu/KVM environment and tested scope. OpenRC acceptance is recorded below.
They do not establish Tailscale
interoperability, universal manager behavior, zero lockout risk, or production
authorization.

## Parent #8 OpenRC supervisor acceptance (2026-11-09)

The production recovery harness ran the static ManyFW CLI in an official Alpine
3.23.8 BIOS cloud-init guest under QEMU/KVM, with loopback-only host forwarding
and no systemd runtime. It exercises the explicitly installed OpenRC
`supervise-daemon` service, real nftables state, independent worker respawn,
post-commit CLI SIGKILL recovery, externally observed SSH loss and recovery,
pending-transaction reboot recovery, and same-boot foreign table preservation.
It captures a candidate source manifest, worktree digest, CLI binary digest,
guest identity, QEMU command line, transaction state, recovery logs, and
effective nftables state. The guest was destroyed after evidence collection.
The same final candidate was also rerun through the full Ubuntu/systemd
production recovery matrix; this provides the IPv4/IPv6, Docker restart/IP-change,
UFW/firewalld, and manager-concurrency coverage outside the focused OpenRC
supervisor scenarios. Tailscale remains separately pending by explicit scope.

| Evidence | Result | Artifact |
| --- | --- | --- |
| OpenRC production recovery | Passed; `RUN_OK`; real marked ManyFW nftables mutation recovered after CLI SIGKILL, actual SSH interruption recovered, pending confirmation rolled back after reboot, foreign table preserved in same-boot recovery | Run `issue8-openrc-mfw-openrc-20261109T044055Z-23612`, operator-local evidence archive |
| Candidate binding | Base `0f5a4221bd607ebfdc6f523c52f4b83007065ace`; code/worktree SHA-256 `24b28b6daa92ada7311da207fe43453d882332ddf6358482eb51ff9a958ffe54`; static CLI SHA-256 `bdb1050c48c03930adfaa34432707808bcd7ae1f31ee574305ac2ac3c3b48986` | `candidate-binding.txt`, `source-manifest.json`, `manyfw-binary.sha256` in evidence directory; manifest covers implementation/repository sources and excludes documentation |
| Current systemd production recovery matrix | Passed all 33 critical scenarios plus harness completion, including IPv4/IPv6, Docker IP change and native/iptables modes, UFW/firewalld, manager divergence, SSH loss, reboot, and no-global-flush; Tailscale remains separately NotApplicable | Run `issue24-production-mfw-20261109T044758Z-26881`, operator-local evidence archive; base `0f5a4221bd607ebfdc6f523c52f4b83007065ace`, worktree SHA-256 `f9e1df29d80724c27aea1e10447bb0eb4d54146cb62815f9664afdd12a08cc08`, CLI SHA-256 `bdb1050c48c03930adfaa34432707808bcd7ae1f31ee574305ac2ac3c3b48986` |
| Scope | OpenRC and systemd are bounded experimental integrations; unknown service managers refuse. The VM's reboot resets kernel nftables state, so foreign table preservation is asserted during same-boot rollback, not across reboot. No universal Linux, Tailscale, or production support claim. | OpenRC guest logs and `docs/specs/issue-8-guarded-apply.md` |

This supplies the missing non-systemd supervisor acceptance for the named
OpenRC integration. It does not satisfy unrelated release gates or authorize
production/development-host mutation.

### v0.4.0 candidate OpenRC revalidation (2026-11-09)

The updated candidate was rebuilt as a static x86_64 musl binary with Rust
1.85.0 and rerun through the production OpenRC/QEMU integration harness. This
focused run revalidated KVM guest detection, explicit Apply, recovery after CLI
termination, SSH-loss recovery, pending-transaction reboot handling, foreign
table preservation, and guest teardown against the v0.4.0 binary. It passed
(`RUN_OK`); no guest remains active. This is focused OpenRC regression evidence,
not a rerun of the full generic 104-case packet suite or 33-scenario systemd
recovery matrix, which remain the separately recorded prior candidate evidence.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Candidate source and static binary | Base `eb17c6d660b13392c6ee1010208b47b894bdde33`; worktree digest `76f87720847d9adb6f55d239e868438be82b975a97f2c84123b57b289de0c754`; CLI SHA-256 `0b7e027ee14f9cfbd5a3b9e59f5e4b81b9ddacbd4a374f4dd82cf94db681e767` | Run `issue8-openrc-mfw-openrc-20261109T143258Z-269861`, operator-local evidence archive (`candidate-binding.txt`, `source-manifest.json`, `manyfw-binary.sha256`) |
| OpenRC Apply/recovery | `RUN_OK`; real KVM guest, OpenRC init, nftables mutation/recovery and foreign-table preservation | Same run's guest evidence and `result.txt` |
| Teardown | Passed; disposable guest stopped and marked state removed | Same run's `vm-down.log`; no active VM remains |

### v0.4.0 recovery-storage hardening candidate revalidation (2026-11-09)

The transaction-store and recovery-directory hardening candidate was rebuilt by
each integration harness from the captured worktree before guest installation.
Both harnesses now verify the tested binary against that fresh build and check
the source manifest's contents and inventory after build and runtime. The
systemd guest completed all 33 critical recovery scenarios and harness
completion; the OpenRC guest completed its real recovery scenarios, including
SSH loss/recovery and reboot recovery. Both disposable guests were destroyed.
These are experimental isolated-guest results only; release eligibility and
production authorization remain false.

| Evidence | Result | Artifact |
| --- | --- | --- |
| Systemd production recovery | Passed all 33 critical scenarios plus harness completion; `recovery_eligible: true`; `release_eligible: false`; Tailscale `NotApplicable` | Run `issue24-production-mfw-20261109T201050Z-454886`; `issue24-release-gate.json`, `status.tsv`, `metadata.txt`, `source-manifest.json`, and `vm-down.log` in operator-local evidence archive |
| Systemd candidate binding | Base `219dd805ed77f099e4247649ca872b3b68a32343`; worktree SHA-256 `25125777677ad0bb89180ecd801c281a8f29135425929f2271ecc942308616ea`; GNU CLI SHA-256 `354cd53b360cb602a6b64938d9267c7652ab3bc5d9a531ad3a1c55c0d3aec7af`; manifest contains 222 source files | Same run's `metadata.txt`, `source-manifest.json`, and installed-binary receipt |
| Manual rollback while supervisor inactive | Passed in `corrupt_checkpoint_refusal_and_retry`: the harness stops the systemd recovery service, repairs the deliberately tampered checkpoint, invokes `manyfw recover --rollback`, and asserts `RolledBack` with the ManyFW table absent per the empty checkpoint before restarting the service | Same run's `status.tsv`, `corrupt-checkpoint-before.json`, `corrupt-checkpoint-after-refusal.json`, and `corrupt-checkpoint-repair-retry.json` |
| OpenRC production recovery | Passed; `RUN_OK`; actual SSH loss was observed after ManyFW's drop rule, recovery restored connectivity, reboot recovery completed, and foreign nftables state was preserved | Run `issue8-openrc-mfw-openrc-20261109T202112Z-462225`; `result.txt`, `ssh-loss-observed.txt`, transaction/recovery artifacts, and `vm-down.log` in operator-local evidence archive |
| OpenRC candidate binding | Same base; implementation worktree SHA-256 `802dafb3c2d4b068682fd19f49f8eac569ec86db183c08b8e64d1e138f0d8e72`; static musl CLI SHA-256 `3fd8bf100f38b7eab918cec29321f5dc7f81768bd410ec767c74f9295c7e6825`; manifest contains 167 source files | Same run's `candidate-binding.txt`, `source-manifest.json`, `manyfw-binary.sha256`, and `vm-down.log` |
| Failed candidate-bound OpenRC attempt | Not passed: all SSH probes remained reachable, so the required real firewall-induced management loss was not demonstrated; candidate binding was recorded and the guest was destroyed | Run `issue8-openrc-mfw-openrc-20261109T201749Z-459582`; retain `ssh-loss-probes.log` and `vm-down.log` as failed-attempt history |
| Earlier incomplete systemd attempt | Not counted: run `issue24-production-mfw-20261109T200309Z-450511` stopped during evidence collection (`o: command not found`) after six scenarios; its release gate remained incomplete and the guest was destroyed. The subsequent run above completed the entire matrix. | Same run's `status.tsv`, `issue24-release-gate.json`, and `vm-down.log` |
| Earlier OpenRC candidate reports | The earlier `RUN_OK` at `issue8-openrc-mfw-openrc-20261109T194224Z-438156` used a pre-existing static CLI (`0b7e027ee14f9cfbd5a3b9e59f5e4b81b9ddacbd4a374f4dd82cf94db681e767`) rather than a harness-verified fresh build of this candidate. It is not counted for the recovery-storage hardening candidate. Earlier evidence for its own recorded candidate remains historical. | Earlier run's `candidate-binding.txt`, `manyfw-binary.sha256`, and `result.txt` |

The passing runs bind the exact pre-documentation worktree state listed above;
the evidence-record edits in this section were made afterward and do not alter
the reviewed implementation or tested binaries. Neither run authorizes
production operation or mutation of the development host.

### Earlier immutable #24 generic candidate (not the current #8 candidate)

The earlier #24 candidate was HEAD
`a002a08fa512fe7248c6913e123d97b478974c07`, with CLI SHA-256
`3bb96e125889e00a3735217f71e74e3f3c40dc43525fdf87d1c05643f16e5f76`. Its
acceptance was limited to its tested experimental INPUT operation/composition
subset. Other offload, unobservable and bypass paths remain unsupported/unknown;
OUTPUT, FORWARD, arbitrary destination CIDRs, Docker publication, and Tailscale
interoperability were not covered. The later #8 Docker container-IP lifecycle
check above verifies a real Docker IP change and foreign-state preservation; it
does not test Docker publication/forwarding enforcement. No production or
development-host operation is authorized. The evidence aggregate validates
producer data only and cannot self-assert review or approval.

## Historical #24 production-code KVM candidate evidence

### Historical contract reconciliation (superseded by final evidence above)

At the time of the immutable candidate below, the [issue #24 Linux enforcement
contract](specs/issue-24-linux-enforcement.md) defined a generic packet/recovery
acceptance and separate local Tailscale compatibility contract. The packet and
review gates were then pending; the run below retains its original statuses
and false release gate. The final evidence and review are recorded above. No
Tailscale scenario has been relabeled or specialized coverage discarded.

| New contract (status at historical candidate) | Status then | Evidence then required |
| --- | --- | --- |
| Generic Linux INPUT packet semantics and external accept/drop composition | Pending | Fresh candidate-bound real CLI/worker packet suite covering the linked contract |
| Expanded operation/composition architecture/security review | Pending | Dedicated source-and-runtime review after remediation |
| Local Tailscale compatibility, including disconnect/change recovery | NotApplicable (historical); new validation pending | Authorized disposable tailnet and real external peer; see separate linked contract |

### Immutable historical candidate

Final retention run `mfw-20261107T234657Z-576778` used a disposable Ubuntu 24.04.5 LTS
KVM guest. Evidence directory:
run `issue24-production-mfw-20261107T234657Z-576778` in the operator-local
evidence archive (`metadata.txt`, `README.md`, `status.tsv`, and
`issue24-release-gate.json`).

- Candidate HEAD: `a002a08fa512fe7248c6913e123d97b478974c07`.
- Tested worktree SHA-256: `20631b7b68bdec08aee94d2e192b67760c7d4654756e255ca606823ec436b505`.
- Tested CLI SHA-256: `ba6a585bb00b1e665a2d58e8d690bcf30ecd6c865bad88a427e0e422df2a3de9`.

This is **worktree-bound evidence captured before this documentation update**,
not evidence that the tested changes were committed at the candidate HEAD.
It supersedes earlier failed candidates for this candidate assessment; it does
not erase their failures or turn fixture evidence into production-code evidence.

Counting `critical_scenarios` in the machine gate, excluding the separate
`harness_completion` entry, gives **32 Passed**, **1 NotApplicable**, and no
Failed or Skipped named scenarios. `harness_completion` is separately **Passed**.
Both Docker iptables and native nftables passed, along with UFW/firewalld
refusal, IPv4/IPv6, recovery/reboot/checkpoint/token cases, manager concurrency
and divergence, SSH loss, and the no-global-or-table-flush invariant.
These results are limited to the recorded guest environment and package versions.

This supersedes the pending final retention validation: persistent
`/var/log/manyfw-issue24/production-batches.log`, archived as
`production-nft-batches.txt`, retains pre-reboot batches and the exclusive
checkpoint restoration at lines 115–117 (`create table`, then explicit chain
and checkpoint rule). Guest destruction was verified. The CLI digest is
unchanged from the preceding historical run. At that time, final
source-and-runtime review and new packet evidence remained pending; the final
review and evidence are recorded in the current section above.

The sole historical gate blocker is `tailscale_interoperability: NotApplicable`: no
authorized disposable tailnet credentials or external peer were available.
`release_eligible` is **false**. The preceding source-only remediation review was clean,
but that historical gate was **not clean** while its required environment and
evidence were missing. At that time, generic acceptance awaited the new packet
suite and review; those gates are now complete for the bounded experimental
INPUT contract as documented above. The historical failure and false release
gate are unchanged. Issue #24 was subsequently closed after the generic/Tailscale
contract reconciliation; this older report remains immutable. At the time of
this run, #8 was not ready to start before its #7 prerequisites were verified.
Those prerequisites are now complete, and the separate current #8 acceptance
follow-up is recorded above. No production approval, production deployment, or
development-host firewall mutation is implied.

The production nftables batch is atomic. Its partial-apply scenario tests
truncated-input refusal without partial kernel state; ambiguous post-commit
apply/rollback errors and retry are separate scenarios. It does not establish
production partial in-kernel execution or inherit the fixture's partial rollback
claim.

## Disposable VM fixture execution (historical scope)

The removed fixture harness provisioned a fresh QEMU/KVM Ubuntu
guest using the existing cloud-image harness. It installs nftables and
iptables only inside that disposable guest. The test-only fixture creates its
own uniquely named nftables table or iptables/ip6tables chains, then inserts
an SSH drop rule to cause an externally observed SSH interruption. A guest
systemd timer, independent of the fixture's apply process and any ManyFW
process, restores only that owned test scope when its deadline expires or the
guest boot ID changes. Scenarios include interrupted and failed apply for both
backends, QEMU reset during an active interrupted apply, a killed recovery
process, and a partial IPv4/IPv6 rollback followed by retry.

The fixture is not a ManyFW backend, does not model production checkpoint or
ownership logic, and does not authorize production firewall mutation. It uses
systemd because this test guest provides it; this does not establish that a
production supervisor can rely on systemd. It validates test-fixture behavior
only. Docker's legacy/native modes, Tailscale, UFW/firewalld coexistence,
concurrent external-manager changes, and real ManyFW CLI/supervisor failure
were unvalidated by this fixture. See the latest production-code candidate
section above for subsequent evidence, the historical Tailscale blocker and
the current generic/specialized contract separation.

The ten-scenario validator is deliberately a **fixture-gate validator**, not
the full issue #24 or enforcement-release gate. It does not cover a ManyFW
apply CLI or production supervisor, confirmation/token/checkpoint behavior,
manager coexistence, or the listed Docker/Tailscale/UFW/firewalld cases. Those
remain outside this fixture's coverage; the latest production-code candidate
gate above records their subsequent status. Before #23 can implement production mutation, reviewers must approve
the OS-supervisor deployment contract and ownership/capability boundaries;
this VM fixture does not choose or authorize them.

The fixture harness and its gate validator were removed on 2026-12-02,
superseded by the production-code `kvm/suites/production-recovery.sh` suite.
The archived run above remains historical evidence; to inspect the removed
harness, use the repository history before that date
(`tests/integration/kvm/suites/recovery-fixture-gate.sh`,
`recovery-fixture.sh`, `scripts/validate-recovery-gate.py`).

The separate self-hosted recovery runner (`scripts/run-qemu-recovery.sh`, its
report validator, and the `privileged-recovery` and `candidate-gate` workflow
jobs) was removed on 2026-12-03. It was never connected to a runner or to the
release workflow; the disposable-KVM suites replaced it.

## Release gate

Enforcement evidence comes from the disposable-KVM suites, which bind each
artifact to the candidate SHA. The recovery suite's gate fails closed when any
critical scenario is `Failed`, `Skipped`, or `NotApplicable`. The release
workflow does not run these suites or infer eligibility from build or smoke
success. No workflow in this repository applies host firewall rules.

### Production recovery shards

The `production-recovery` suite takes one 36.6 minute job when run as a single
guest (KVM run 48314833973: setup 0.5 min, guest boot and Docker 1 min, build 2
min, scenarios 33 min), so CI runs it as parallel shards, each a separate job on
its own fresh disposable guest. The shard plan is
`tests/integration/kvm/lib/production_recovery_shards.py`, read by the suite
(which stages a guest runs, and which marks its release gate reports), by the
workflow matrix, and by `issue24-acceptance.py`; the contract tests
(`test_production_recovery_shards.py`) pin that the shards partition the
suite's critical list exactly, that every stage runs and keeps the suite's
order, and that the shards agree with the suite and the gate.

| Shard | Scenarios | Covers |
| --- | --- | --- |
| `core` | 27 + `no_global_or_table_flush` | The issue #24 baseline: reboots (before Apply, during Applying, Verifying and confirmation, pending, non-empty checkpoint), partial and ambiguous commits, CLI and submitter kill, SSH loss, supervisor retry and loss, corrupt checkpoint/store, arm mismatch/missing/orphan, wrong and expired token, wall-clock rollback, confirmation, IPv4/IPv6 loopback |
| `docker-forward-rollback` | 9 + `no_global_or_table_flush` | Docker's native nftables mode (`docker_native_nftables`): FORWARD packet drops v4/v6, IP change, timeout rollback and CLI kill; then Docker's iptables mode: timeout rollback, so `rollback_timeliness` (which states that both timeout rollbacks met the guest-clock bound) is owned by the guest that ran both |
| `docker-forward-recovery` | 20 + `no_global_or_table_flush` | Docker iptables baseline (`docker_iptables`, `docker_forward_drop_iptables`); native nftables mode: container churn, `forward-check` drift, reboot restore, schema v2 FORWARD default and wildcard; iptables mode: IP change, drift, schema v2 FORWARD default and wildcard |
| `v2-output-nat-coexistence` | 22 + `no_global_or_table_flush` | Schema v2 OUTPUT and NAT, issue #55 conflict analysis (Docker published port, foreign drop, UFW, firewalld), external-manager divergence, readable iptables-legacy, UFW and firewalld coexistence and reload |
| `v2-docker-source` | 10 + `no_global_or_table_flush` | Schema v2 `docker:` sources and docker-sync: timeout and checkpoint rollback, recreate/readdress/reuse, daemon stop, service stop and kill expiry, the healthy-watcher minute-long probe, never-deletes, and the namespace chain (about a minute more, so this shard runs about as long as `core`) |
| `observed-apply` | 5 + `no_global_or_table_flush` | Observed Apply (#65 stage 6): the product observes the host itself, with a policy file and no harness bundle builder. A bare host (Docker disabled and the guest rebooted, so the ruleset is empty) for `plan -f --observe`, `apply -f` with a confirmation and a rollback at the deadline, and `apply -f --dry-run`; then a `docker run -p` published service in Docker's iptables and (inside the native bracket) native nftables modes, with an unlabelled publishing container. About 6 minutes. It starts from a fresh guest with no baseline plan, because its bare-host scenarios need an empty ruleset |

Every scenario and assertion runs exactly as in the single-guest suite
(`run-suite.sh production-recovery` without a shard still runs every stage in
one guest). A shard sets up inside its own guest everything its scenarios need:
a fresh guest with Docker, the candidate binary, the recovery supervisor and
the nft shim, then (for every shard but `core` and `observed-apply`) an Apply and confirmation of the
suite's v1 baseline plan, which the monolithic run's earlier scenarios leave in
place and the later ones plan against or restore; the three shards that use
Docker's native nftables mode each switch to it and restore it themselves
(`docker_native_nftables` is marked by one of them). `no_global_or_table_flush`
is marked by every shard, because each guest's own nft batch log is validated.
Scenario order inside a shard is the suite's order, and the plan keeps together
what depends on it (`rollback_timeliness` with both timeout rollbacks; a
`native-*` stage with its Docker-mode bracket).

Evidence is assembled per shard and accepted only as a union. Each shard's
artifact is `kvm-evidence-production-recovery-<shard>-<sha>`, holding its own
`status.tsv`, `issue24-release-gate.json` (which names its `shard` and reports
exactly the marks it owns), `metadata.txt` (`recovery_shard`, commit, binary
hash), `source-manifest.json`, `installed-binary.sha256` and `vm-down.log`.
`issue24-acceptance.py` takes the evidence directory of every shard
(`RECOVERY_DIR... PACKET_DIR OUTPUT_JSON`, or `--recovery-only` for the
recovery suite alone) and passes only when all of these hold: every shard of the
plan is present once (an unsharded run stands alone and is never mixed with
shards); each shard's guest was destroyed, its gate is `recovery_eligible`, and
every mark it owns is `Passed` in both `status.tsv` and the gate; the shards
together own every scenario the contract requires; all shards report the same
candidate commit (and the one given with `--expected-commit`), the same binary
hash, the same production source manifest, and an installed guest binary equal
to it. A missing, failed, incomplete or foreign-commit shard blocks the receipt.
The workflow's `kvm-production-recovery-evidence` job runs
`issue24-acceptance.py --recovery-only --expected-commit "$GITHUB_SHA"` over the
shard artifacts of the run (even when a shard job failed or never started) and
keeps its receipt as `kvm-receipt-production-recovery-<sha>`. Offline coverage:
`AcceptanceTests.test_sharded_recovery_evidence_is_accepted_as_a_complete_union`
and its siblings in `test_issue24_acceptance.py`.

Measured breakdown of run 48314833973 (one job, 36.6 min; UTC, from the job
log's timestamps and the timestamps inside the evidence; the suite did not
record per-scenario times): runner setup 0.5 min; guest boot 0.3 min; Docker
provisioning in the guest 0.7 min; release builds and install 1.9 min; issue #24
baseline scenarios 6.8 min; Docker iptables and non-empty reboot 0.8 min;
native-nftables mode with the Seam 3 scenarios 9.8 min (the CLI-kill one 3.3
min of it, which is mostly its fixed delay) and the iptables ones 3.2 min;
schema v2 OUTPUT and NAT about 4.2 min; `docker:` sources 6.2 min (expiry waits
of up to 150 s each, and the 70-second continuous probe); issue #55, manager
divergence, iptables-legacy, UFW and firewalld 1.6 min; evidence upload 5 s.
Image pulls cost 3 s (`python:3.12-alpine`, once). Expected wall time of the
sharded suite is the longest shard, about 7.5 min of scenarios plus about 3 min
of setup, so about 10 to 11 min, against 36.6.

## nftables-only backend final candidate evidence (2026-12-03)

Candidate `6fffc212c220089ed8cc38f09417bb96602f13bf`, default build, hosted-runner run
[47027899729](https://github.com/psousaj/manyfw/actions/runs/47027899729) (`kvm_suites=all`). Every firewall mutation happened inside a nested
disposable KVM guest. This is the acceptance evidence for the ADR-0005
amendment and ADR-0006; it is not production authorization.

| Suite | Result | Artifact digest (SHA-256) |
| --- | --- | --- |
| `planner` | Passed | `88feab0b170d96e6303ab17e845042ce5312127e6711c36673805ccfe4862e71` |
| `docker-discovery` | Passed, 14 scenarios, Docker 29.10.1 | `b35ec0d21c04e1e450091a84bb40a5efc181897536c3492bfe12f22c27da14df` |
| `apply-confirmation` | Passed: confirmation, timeout rollback, stale-plan refusal, stale owned-state binding refusal, recovery-unavailable refusal | `15f76ad9988affb4230b0012c2198c0b435e79302e15e81ab7852dbb50405cfd` |
| `packet-verdicts` | 108/108 cases, `packet_eligible: true`, contract `issue24-linux-packets-v5`, no missing coverage | `a593e2c79722011edcf750b7212645b4189f97eca9c62d1b06c268eeeb615393` |
| `production-recovery` | 54 Passed, 1 NotApplicable (Tailscale), `recovery_eligible: true`, no blocking scenario, contract `issue24-linux-packets-v4` | `08df60c9cadd8eb129154703cd623369b509be32007a8cf48df3e68aef195ef8` |
| `openrc-recovery` | `RUN_OK` (Alpine guest) | `f0e40e64f7ef398e06feff439cb6443e4195c6fb12cc66ef1925a42273f21056` |

Coexistence covered by these suites, per manager:

| Manager | Evidence |
| --- | --- |
| UFW over iptables-nft | `ufw_coexistence`, `ufw_reload_preserves_manyfw` (recovery); `iptables-nft-v4-*`, `iptables-nft-v6-*` (packet) |
| firewalld, nftables backend | `firewalld_coexistence`, `firewalld_reload_preserves_manyfw` (recovery), with ManyFW's input chain at priority -300 |
| iptables-legacy active | `iptables-legacy-active-refusal` (packet: conflicting drop refused before mutation); `legacy_readable_nonconflicting_apply` (recovery: non-conflicting rules allow Apply) |
| Docker, iptables mode | `docker_iptables`, `docker_forward_drop_iptables`, `docker_forward_timeout_rollback_iptables`, `docker_forward_ip_change_iptables`, `forward_check_detects_drift_iptables` |
| Docker, native nftables mode | `docker_native_nftables`, `docker_forward_drop_native_nftables`, `docker_forward_timeout_rollback_nftables`, `docker_forward_cli_kill_rollback_nftables`, `docker_forward_reboot_restore_nftables`, `docker_forward_container_churn_nftables`, `docker_forward_ip_change_nftables`, `forward_check_detects_drift_nftables` |
| Tailscale | `NotApplicable`; tracked in [#42](https://github.com/psousaj/manyfw/issues/42) |

Manager state preservation does not prove vendor packet-path compatibility or
reachability. The intermediate run 47023482810 (`ef78fc5`, recovery suite
only, feature-gated build) is not acceptance evidence.

## Review-driven recovery scenarios (added 2026-12-02)

The 2026-12-02 Architecture/Security review required FORWARD recovery and
coexistence evidence before the ADR-0005 amendment and ADR-0006 could be
accepted. `kvm/suites/production-recovery.sh` (recovery contract
`issue24-linux-packets-v4`; older `v2`/`v3` reports no longer validate) adds
these critical scenarios. All passed on the final candidate above, with the
behavior recorded in this table; the behavior that changed afterwards is
recorded separately below, with its own candidate evidence.

| Scenario | Docker mode | Proved on `6fffc21` |
| --- | --- | --- |
| `docker_forward_timeout_rollback` | native nftables, iptables | Unconfirmed FORWARD drop rolls back; published port reachable again |
| `rollback_timeliness` | n/a | Rollback lands between the persisted monotonic deadline and a fixed 10 s margin; `MANYFW_KVM_TIME_SCALE` never widens it |
| `docker_forward_cli_kill_rollback` | native nftables | Killed CLI after the batch; independent recovery restores a FORWARD-bearing checkpoint |
| `docker_forward_reboot_restore` | native nftables | Reboot before confirmation restores a checkpoint that contains the forward chain, and the drop is effective again |
| `docker_forward_container_churn` | native nftables | Container recreation during the window yields `rollback_failure`; operator path `recover --rollback` after remediation restores owned state without touching Docker state |
| `forward_check_detects_drift` | native nftables, iptables | `in_sync`, then `drifted` after a network move without re-plan, then `in_sync` after re-plan, bind, and Apply |
| `ufw_reload_preserves_manyfw`, `firewalld_reload_preserves_manyfw` | n/a | Manager reload leaves `inet manyfw` unchanged and a ManyFW deny still holds |
| `legacy_readable_nonconflicting_apply` | n/a | Readable, non-conflicting iptables-legacy rules allow Apply |

### Behavior after the #56 decisions (proved on `9ae15a3`)

The owner decisions of 2026-12-03 (#56: drops match the publication;
rollback decided from the ManyFW table alone) and the hardening that
followed (#57, #58) change what these scenarios assert. All passed on
candidate `9ae15a3` (squash-merged to `main` as `1a36da4`, the v0.4.0
release source): six-suite run
[47164894662](https://github.com/psousaj/manyfw/actions/runs/47164894662)
and a repeated openrc-recovery run
[47168918365](https://github.com/psousaj/manyfw/actions/runs/47168918365).
An earlier run on `5b18ed8` saw the OpenRC worker crash-loop once after the
reboot with an empty log; the cause was not identified, it did not recur on
`bf0bf8d` or `9ae15a3`, and the reboot check below now fails with full
supervisor diagnostics if it does.

| Scenario | Docker mode | Proved |
| --- | --- | --- |
| `docker_forward_cli_kill_rollback` | native nftables | The checkpoint holds a confirmed, disjoint FORWARD drop (the outside source on the same publication), effective before Apply. The killed CLI's batch is held past the deadline: until it commits the transaction stays `applying` and the owned table is unchanged (the outstanding submission holds the transaction lock). The shim delays only this CLI's apply batch, once (it consumes the delay file), and hands it to the real nft from a subshell the CLI's death signal does not reach; the scenario kills the CLI only once the shim reports the hand-off (`apply-batch-handed-off`), asserts the shim (the CLI's direct nft child) dies with the CLI while the hand-off subshell lives on or has committed, and waits on the shim's `apply-batch-committed` marker rather than polling the table. The hand-off subshell writes to a file, not the dead CLI's pipes. After it commits, the worker restores the checkpoint, the seeded drop is present and effective again, and the planned source is reachable. Once scenario setup started removing the forward chain (`7e13c60`), the earlier form of this case proved only the restoration of its absence. |
| `docker_forward_container_churn` | native nftables | The drop keeps covering the recreated container; the deadline rollback ends `rolled_back`, restores the owned checkpoint, and leaves Docker's churned nftables and IPv4/IPv6 iptables state exactly as Docker left it. |
| `forward_check_detects_drift` | native nftables, iptables | After a network move without re-plan the drop still holds for the planned source only, the owned table is unchanged, and `forward-check` stays `in_sync`; removing the publication is `drifted`; recreating the container behind it is `in_sync` and dropped again. |
| `cli_kill_after_batch` | n/a | The CLI is killed once the shim reports the hand-off; the shim (the CLI's direct nft child) dies with it, the hand-off commits, and recovery restores the checkpoint after the deadline. |
| `cli_kill_before_commit_kills_submitter` (new, critical) | n/a | The shim holds the batch in-process, with no child and no hand-off (`delay-apply-inline`). Killing the CLI kills the shim (`PR_SET_PDEATHSIG`); the batch never commits (no commit marker, no commit-log line for that shim), the owned table stays at the checkpoint, and the record reaches `rolled_back` soon after the deadline because nothing holds the transaction lock. |
| OpenRC reboot (`RUN_OK`) | n/a | After the QMP reset (preceded by `sync`), one `manyfw recover --watch` process with the same PID across four scaled samples, not only `rc-service status`; a failure keeps the OpenRC service state, `rc-status -a`, processes, recovery log, and the last 256 KiB of `/var/log/messages`. |
| `concurrent_external_manager_divergence` | n/a | A foreign table added during the window does not stop the rollback; a change to the ManyFW table refuses it (`rollback_failure`). With the worker stopped, undoing that change and running `recover --rollback` restores the checkpoint, proving the operator path; the worker is restarted afterwards. |

Scenario cleanup that removes a ManyFW forward chain between scenarios calls
`/usr/sbin/nft` directly: the fault-injecting shim refuses every flush, by
design (run 47146164435 at `7e13c60` failed there with exit 44).

## Issue #55 conflict-analysis scenarios

`kvm/suites/production-recovery.sh` adds these critical scenarios (required
by `kvm/evidence/issue24-acceptance.py` as `ISSUE55_RECOVERY`; the recovery
contract label stays `issue24-linux-packets-v4`, and a report without them
fails acceptance). All passed in KVM run 47245246082 on candidate `af6fb0c`
(Ubuntu 24.04 guest; all six suites, packet-verdicts included) and again in
run 47250152268 on `00ff24b`, where firewalld is stopped during the UFW phase
so the UFW scenarios and capture have UFW alone. Each allow
comes from the SSH peer (10.0.2.2) to the guest's own address (10.0.2.15); the
SSH-port allows use a ManyFW default deny, so a new SSH connection after
Apply proves the allow is effective before it is confirmed.

| Scenario | Proves | Status |
| --- | --- | --- |
| `issue55_docker_published_allow_applies` | Docker in iptables mode with a published port (`--publish 18081:8080`, DNAT verified in the nat section of `iptables-save -c`): an INPUT allow on another port (tcp/22) applies, a new SSH connection passes it under default deny, and foreign nftables and Docker iptables state are unchanged | Passed (47245246082, `af6fb0c`) |
| `issue55_docker_published_port_allow_refused` | An allow for the published port itself is refused before mutation (`translates the allowed traffic to`), owned table unchanged | Passed (47245246082, `af6fb0c`) |
| `issue55_foreign_drop_refuses_allow` | A guest listener on tcp/65436 is reached from the host through a temporary QEMU `hostfwd` (the guest sees the SSH peer as source). With a foreign `inet` input chain dropping tcp/65436 (the listener confirmed still listening) the connection is refused or times out, and the allow for it is refused before mutation (`conflicts with foreign rule table issue55_foreign chain input hook Input priority 0`), owned table unchanged; after the foreign table is removed the same allow applies under a ManyFW default deny (the bundle allows tcp/22 and tcp/65436 from the SSH peer, so SSH stays allowed) and the listener is reached before confirmation, so the allow itself admits the traffic | Passed (47245246082, `af6fb0c`) |
| `issue55_ufw_permitted_allow_applies` | UFW active over iptables-nft (`default deny incoming`, `allow 22/tcp`): an allow UFW also permits applies and a new SSH connection passes it under default deny. | Passed (47245246082, `af6fb0c`) |
| `issue55_ufw_dropped_allow_refused` | On the same UFW host an allow for tcp/65436 is refused before mutation by UFW's INPUT drop policy (`conflicts with foreign drop policy table filter chain INPUT hook Input priority 0`), owned table unchanged | Passed (47245246082, `af6fb0c`) |
| `issue55_firewalld_permitted_allow_applies` | After the refused allow (issue #63 order): firewalld active (nftables backend, zone `public` with `ssh`, Docker's iptables rules present): an allow firewalld also permits (tcp/22) applies and a new SSH connection passes it under default deny | Passed (47245246082, `af6fb0c`) |
| `issue55_firewalld_dropped_allow_refused` | Runs before the permitted allow, while the ManyFW table holds the default-allow coexistence plan (issue #63). Positive control in the same guest state: with firewalld stopped (its table gone), the guest listener on tcp/65436 is reached from the SSH peer; firewalld is started again, its default zone and zone `public` (with `ssh`) are unchanged across the restart, the listener is confirmed still listening, and it is no longer reachable (firewalld rejects it; every probe's curl exit code and error are recorded in `issue55-reachability.log`, and a negative probe counts as blocked only on a refused (exit 7), timed-out (28), or closed-without-reply (52, 56, how a guest reject appears through QEMU's `hostfwd`) connection; an HTTP error or any other outcome is inconclusive). An allow for it is then refused before mutation as a possible conflict naming `table firewalld chain`, `hook Input priority 10 handle` and the cannot-be-fully-analyzed resolution text; owned table unchanged | Passed without the control (47245246082, `af6fb0c`); with the control: Passed (47371307305, `1ff9b6f`) |

IPv6 and ICMP allows are not exercised on the guest (not cheap in this
suite); they are covered locally only.

**Real captures.** The suite saves, with stable names, exactly what the
conflict analysis consumes on each host shape. Those of run 47245246082 are
committed (the UFW capture from run 47250152268, UFW alone) as fixtures in `crates/manyfw-cli/src/nft_apply/fixtures/conflicts/captured/`
(provenance in the README there):
`issue55-capture-<shape>-ruleset.json` (`nft --json list ruleset`),
`-iptables-save-v4.txt` and `-ip6tables-save-v6.txt` (`iptables-save -c`,
`ip6tables-save -c`), `-save-versions.txt` (`iptables-save --version`,
`ip6tables-save --version`), `-legacy-tables-v4.txt` /
`-legacy-tables-v6.txt` (`/proc/net/ip*_tables_names`),
`-iptables-legacy-save-v4.txt` / `-ip6tables-legacy-save-v6.txt` (when
legacy tables are active), and `-addresses.json` (`ip -j address`). Shapes:
`docker-iptables-published`, `docker-nftables-published`,
`foreign-input-drop`, `ufw-with-docker-iptables`,
`firewalld-with-docker-iptables`, and `legacy-active` (taken in the existing
`legacy_readable_nonconflicting_apply` scenario, whose mark is unchanged).

Local, unprivileged coverage of the same shapes is in
`crates/manyfw-cli/src/nft_apply/conflict_fixtures/captured.rs` (planner and
Apply validation over the real captures: every allow above, with the same
outcome and refusal text, using the captured addresses as the host's local
sources), `crates/manyfw-cli/src/nft_apply/conflict_fixtures.rs` (the
synthesized rulesets in `nft_apply/fixtures/conflicts/`, for shapes the
captures lack) and `crates/manyfw-core/src/backend/paths/tests.rs`.


## Issue #65 stage 2: schema v2 INPUT and FORWARD (development evidence on `a17d536`)

**Development evidence (2026-12-07):** all six suites passed on `a17d536`
(run [47832348314](https://github.com/psousaj/manyfw/actions/runs/47832348314)),
including every scenario below in both Docker modes. `869b873` changed only
the analysis (unit-tested), and stage 3 bumped the recovery semantics to
`chains-v5`, so acceptance still needed the final candidate run (since done:
run 48446287139 on `1d0ee88`, recorded in ADR-0007, and
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`).

ADR-0007 requires candidate-bound KVM evidence for every stage. Stage 2
(chain derivation, FORWARD allows and default, connection state) adds the
scenarios below. They are registered (`issue24-acceptance.py`:
`V2_FORWARD_RECOVERY` and the packet case `routed-destination-cidr-forward-allow`;
the contract labels stay `issue24-linux-packets-v5`/`-v4`, and a report
without them fails acceptance). They passed with the later stages in KVM run
48420781855 (12856be) and run 48424360921 (b06c1a2), all suites and all six
production-recovery shards; an earlier candidate's pass does not satisfy
acceptance. The changes after b06c1a2 (below) have run since: 48446287139 on
`1d0ee88` and [run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`.

| Scenario | Suite | Proves | Status |
| --- | --- | --- | --- |
| `routed-destination-cidr-forward-allow` | packet-verdicts (`m24target` routed namespace) | A v2 `zone:` (192.0.2.2/32) to `cidr:198.51.100.0/24` TCP 65434 FORWARD allow under the v2 deny default: the allowed flow is routed (and masqueraded by the namespace's own NAT); another source, UDP, and another port are dropped by the forward default; INPUT left open still admits; rollback restores the checkpoint and every positive control | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_forward_default_docker_allow_{nftables,iptables}` | production-recovery | A v2 policy (deny default; management SSH from 10.0.2.2 allowed on INPUT; the published service allowed for 198.18.51.2): the planned source reaches the published port, 198.18.51.3 is dropped by the forward default, before and after confirmation over new SSH connections; container egress (container to the client namespace) and container-to-container traffic on the same network keep working; the owned forward chain has the v2 layout and names the container bridge; foreign nftables and iptables state unchanged | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_forward_default_rollback_{nftables,iptables}` | production-recovery | An unconfirmed v1 plan replaces the confirmed v2 table (its checkpoint passes the v2 restore grammar) and rolls back at its deadline to exactly that table, which is effective again | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_forward_default_reboot_restore_{nftables,iptables}` | production-recovery | Reboot during a pending Apply restores the v2 checkpoint exactly, forward chain included; once Docker and the containers are back the allow, the default, egress, and container-to-container traffic hold | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |

Local coverage: planner (`crates/manyfw-core/src/backend/tests.rs`, `v2_*`
and the goldens `v2-forward-cidr-deny-default`,
`v2-docker-allow-deny-default`), the v2 owned-table layout and Apply/
forward-check revalidation (`crates/manyfw-cli/src/nft_apply/tests_v2.rs`),
forward-path conflict analysis over the captured Docker, UFW, and firewalld
rulesets (`conflict_fixtures.rs`, `v2_*`), dry-run parity
(`crates/manyfw-cli/src/dry_run/tests.rs`), Docker network discovery
(`crates/manyfw-core/src/docker/tests.rs`,
`crates/manyfw-cli/src/docker_engine/tests.rs`), and the `docker-forward-bundle`
producer per Docker mode over the captured hosts
(`crates/manyfw-test-harness/tests/docker_forward_producer.rs`).

The audit fixes change the schema v2 owned-table layout, so the stage-2
recovery semantics were `publication-v1+fence-v1+chains-v4` (stage 2 before the
audit, cd30296, was `chains-v2`; 53200fe was `chains-v3`, before a v2 allow could
exclude its DNAT's ingress bridge; stage 3 made it `chains-v5`, below): evidence from runs of earlier builds, such as
KVM runs 47397801725 and 47427430224, does not cover this layout, and their
pending records are not recovered automatically by it
(`recovery_semantics_mark_the_stage_two_audit_boundary`).

Stage-2 audit regressions (2026-12-04), each with negative tests:

| Finding | Tests |
| --- | --- |
| Host-network `docker:` allow refused | `v2_docker_allow_to_a_host_network_container_is_refused`, `v2_structure_refuses_an_input_allow_to_a_docker_destination` |
| Published allow matches the translated target, needs its bridge; drift refuses | `v2_docker_allow_matches_its_translated_target_not_the_bridge_alone`, `v2_docker_allow_drift_refuses_apply_and_is_forward_check_drift`, `v2_docker_allow_is_a_forward_allow_naming_the_container_bridge` |
| Expected DNAT by verified identity and priority | `v2_another_dnat_to_the_same_target_is_not_the_expected_rewrite`, `v2_same_target_dnat_from_a_nonlocal_original_destination_is_refused`, `v2_dnat_priority_is_the_verified_base_chain_priority`, `dockers_own_mapping_for_the_publication_does_not_conflict` (`manyfw-linux`) |
| Bridge exemption correlated with links, ifindex bound, live `lo`-only check | `v2_forward_exemption_requires_each_bridge_to_correlate_with_its_link`, `apply_revalidates_the_planned_container_bridges_and_their_links` |
| Protocol and source families intersected | `protocol_and_source_families_are_intersected_before_planning` |
| INPUT derivation from local delivery, rechecked at Apply | `v2_input_derivation_follows_local_delivery_not_local_sources`, `apply_refuses_a_plan_whose_input_derivation_is_stale`, `local_delivery_adds_broadcast_multicast_and_anycast_to_the_local_sources` (`manyfw-linux`) |
| Producer projects only proved facts (per Docker mode) | `v2_allow_producer_inputs_are_applicable_in_both_docker_modes`, `v2_allow_producer_inputs_need_every_proved_fact`, `a_leftover_iptables_forward_drop_policy_still_refuses_the_native_allow`, `v1_plans_keep_the_hook_priority_gates` |
| v2 checkpoint grammar order and default pairs | `v2_checkpoint_grammar_enforces_the_emitted_order_and_default_pairs` |
| Network revalidation by consumption | `network_only_drift_refuses_only_plans_that_consume_networks` |
| forward-check verifies v2 bindings | `forward_check_verifies_the_v2_bindings` |
| Capabilities of generated operations | `v2_generated_operations_require_conntrack_and_interface_matching` |
| Publications a deny default closes | `v2_deny_default_lists_the_publications_it_closes` |

Stage-2 re-audit regressions (2026-12-04), each with negative tests:

| Finding | Tests |
| --- | --- |
| Wildcard DNAT needs a local-destination-only proof | `local_destination_proof::*` (`manyfw-linux`: guarded child chain accepted, unguarded direct base-chain rule and unguarded extra jump refused, iptables `--dst-type LOCAL`), `v2_a_wildcard_dnat_without_its_local_destination_proof_is_not_expected` |
| NAT verification and translation search on one capture | `single_capture::*` (`manyfw-linux`: listing changed between reads, a nat dump that no longer lines up, replay without further firewall reads) |
| Unreadable statements keep the chain-ordering gates | `an_unreadable_rule_keeps_the_gates_for_a_deny_only_v2_plan`, `unreadable_statements_are_not_opaque_predicates`, `apply_refuses_unordered_foreign_chains_on_an_unreadable_live_ruleset` |
| v1 ICMPv6-from-IPv4-only-zone refusal (documented exception) | `v1_icmpv6_from_an_ipv4_only_zone_is_refused_as_a_safety_exception` |
| Drops keep the same-target reading; v2 allows are strict | `same_target_translations_refuse_allows_but_not_drops`, `by_target_and_identity_readings_differ_only_for_same_target_rules` |
| Whole deny layout in v2 checkpoints | `v2_checkpoint_grammar_requires_the_whole_deny_layout` |
| Live network attachment of allow targets | `v2_docker_allow_drift_refuses_apply_and_is_forward_check_drift` |
| Closures by first-match rules; publication inventory at Apply | `closures_follow_the_effective_first_match_forward_rules`, `a_publication_added_after_planning_refuses_a_default_only_plan` |
| Foreign-drift warning only for plans that observed foreign rules | `foreign_drift_is_reported_only_for_plans_that_observed_foreign_rules` |

`v2_forward_default_docker_allow_{nftables,iptables}` also records hook
traversal per probe: a harness-only `issue65_trace` table marks each probe's
own packet tuple with nftrace (the planned source to the published port,
the container's egress to the planned source's listener, the peer to the
service container), and `evidence/check-hook-trace.py` reads
`<name>-hook-trace.txt` (`nft monitor trace`), associates each trace with
its probe by tuple, and requires that probe's own verdict: the published
service accepted by ManyFW's FORWARD allow rule, and egress (its own tuple,
container to the planned source's port 18090, never a reply from the
service port; routed, so always through the IP hooks) accepted by the
exemption arriving on the container bridge. The peer's container-to-container
probe on the same bridge must connect, and is judged by the guest's bridge
netfilter, recorded per Docker mode in `<name>-bridge-netfilter.txt`
(`br_netfilter` loaded, `bridge-nf-call-iptables`/`-ip6tables`): with it on,
a trace accepted by the exemption is required (none fails); with it off, a
probe without a trace is recorded as "not routed through IP hooks" (a trace
there is judged as with it on). No probe packet may be dropped by ManyFW.
Its result, with that judgement, is `<name>-hook-trace-check.txt`;
`test_hook_trace.py` covers the checker, every combination of the setting
and a peer trace included. KVM run 47433417009 (99509e5, native nftables
mode) showed bridge netfilter off: the peer's probe connected without
crossing the IP hooks.

Stage-2 third audit regressions (2026-12-04):

| Finding | Tests |
| --- | --- |
| A failed legacy table-name read replays as a failure | `a_failed_legacy_table_read_is_replayed_as_a_failure`, `a_denied_legacy_table_read_refuses_apply_and_is_unknown_to_forward_check` |
| The wildcard proof covers every transfer, recursively | `every_indirect_transfer_to_the_dnat_chain_must_be_accounted_for`, `every_iptables_transfer_to_docker_must_be_a_guarded_hook_jump`, `v2_an_unaccounted_transfer_to_the_wildcard_dnat_chain_is_not_verified` |
| One nat dump, correlated by ordered predicates | `nat_correlation::*` (the six real captures and the Tailscale and Docker fixture correlate, packet-mark matches included in both families; equal-count replacement, reordering, changed guard, chains in one view only, a changed mark value, mask or negation refused), `a_dump_that_does_not_line_up_with_the_listing_is_an_inconsistent_capture`, `a_real_docker_iptables_host_is_captured_consistently`, `iptables_wildcard_publications_need_the_local_address_type_guard` |
| An input deny default needs the whole FORWARD tail | `v2_checkpoint_grammar_requires_the_whole_deny_layout`, `v2_typed_admission_requires_the_forward_tail_of_a_deny_default` |
| Drop-only ordering carve-out is v1's | `an_unreadable_rule_keeps_the_gates_for_a_v2_allow_default_drop_plan` |
| Closure list bound into backend admission | `the_closure_inventory_is_revalidated_inside_backend_admission` |
| Closures per attachment, in emitted order | `closures_use_one_attachment_at_a_time_and_the_emitted_rule_order` |
| A publication behind another network's `DOCKER` DNAT verifies; one that may be shadowed does not | `iptables_nft_dnat_verification_reads_past_another_networks_bridge_exclusion` |
| Published ports do not double the analysed classes of an interface-zone allow | `published_ports_do_not_double_the_classes_of_an_interface_zone_allow` |
| Tailscale and Docker host (offline fixture): a tailnet policy, a `docker:` source and a published-service allow are planned and admitted, by Apply's and the boot restore's admission, also beside an uplink guard on `en*`/`eth*`; another `CONNMARK` form, a guard that may drop an allow, or a tunnel not observed refuses | `tailscale_tests::*` |
| A publication of a container on two networks is the address its DNAT names (allow, drop, closure list, revalidation); a foreign, second or unreadable translation refuses with its cause; a move to the other network is drift | `tailscale_tests::a_publication_on_several_networks_is_the_address_its_dnat_names`, `tailscale_tests::an_unproven_publication_target_refuses_with_its_cause` |
| A TCP allow from a zone with subnets on proven bridge, tun or wireguard links ignores OUTPUT translation and masquerade, at planning, Apply and the boot restore; UDP, `cidr:`, no subnet, `lo`, an unproven or enslaved link, and a PREROUTING or INPUT rule on the link still refuse | `a_tcp_zone_allow_on_fixed_links_is_not_on_the_locally_generated_path`, `tailscale_tests::a_bridge_zone_*`, `tailscale_tests::the_boot_restore_judges_a_bridge_zone_by_what_it_observes` |
| Only Tailscale's two `CONNMARK` rules are mark writes, in both families: dump line, listed shape, chain, table, priority, position and count | `tailscale_marks_and_interface_patterns::*`, `a_proven_mark_write_is_not_reported` |
| `-m connmark` is undecided in both families | `a_connmark_match_never_clears_an_allow` |
| Interface wildcards: prefix, escaped literal, anything else unread; disjoint only from names that cannot match | `a_trailing_asterisk_is_a_prefix_and_an_escaped_one_is_literal`, `an_interface_prefix_is_disjoint_only_from_names_it_cannot_match` |
| A set's unescaped `*` may be literal: certain outside the prefix, undecided inside, for `==` and `!=` | `a_set_element_that_may_be_literal_is_undecided_inside_its_prefix` |
| Before routing, interfaces differ only for observed `tun`, `wireguard` or `bridge` links with no master | `an_ingress_interface_before_routing_is_disjoint_only_for_fixed_links`, `only_tun_wireguard_and_bridge_links_keep_their_ingress`, `a_links_master_is_reported` |
| Host-network containers alone leave Docker's publications observed: deny default planned with a named notice; every other gap beside them refuses, at planning and Apply; `docker:` rules naming them refused (v2 drop on INPUT); the INPUT default governs their ports; no NAT refusal | `host_network_containers::*`, `the_deny_default_closures_are_revalidated_with_a_host_network_container` |
| A `container:` chain into a host container is on the host; an untellable namespace refuses; paused, restarting and unnamed states count; the notice names sharers | `a_replica_in_a_host_containers_namespace_is_on_the_host`, `a_container_network_that_cannot_be_followed_refuses_the_rule`, `a_host_replica_that_may_run_is_on_the_host`, `the_host_network_notice_names_the_containers_sharing_it` |
| A `docker:` drop on INPUT revalidates live Docker (early, final, dry run); a replica moved into or out of the host namespace is drift for Apply and `forward-check` | `tests_docker_drops::*`, `a_drop_planned_on_input_revalidates_docker_before_apply` |
| An IPv6 publication of a container on several networks is the address its `ip6` DNAT names | `an_ipv6_publication_on_several_networks_is_the_address_its_dnat_names` |
| Docker's dual-stack TCP and UDP publications in its iptables and native nftables forms plan, are admitted, pass the restore judgement and `forward-check`, with `ip6 saddr != fe80::/10` on every translation; a foreign translation (of link-local sources too), any other source exclusion, and a `docker:` allow that may have link-local sources refuse; an internal network is not drift | `tailscale_tests::docker_ipv6::*` |
| Joining classes that differ only in ports is their exact union | `dedup_joins_the_exact_union_of_ports`, `dedup_keeps_classes_that_differ_in_anything_but_ports`, `a_later_drop_sees_the_joined_ports` |
| A wildcard publication behind a foreign exclusion stays shadowed by what is not provably disjoint | `a_wildcard_publication_behind_a_foreign_exclusion_stays_shadowed` |
| The producer verifies every owned object | `an_unexpected_owned_object_is_refused` |

Stage-2 Opus audit regressions (2026-12-04):

| Finding | Tests |
| --- | --- |
| H1: a local translation before FORWARD bypasses a v2 `cidr:`/`zone:` deny | `a_local_destination_translation_before_forward_bypasses_a_cidr_deny` (transparent proxy, DNAT to a local address / AnyIP route / loopback, unknown local addresses, NETMAP, legacy, through a jump; another port or destination network admitted; another interface refused, VRF), `v2_a_transparent_proxy_before_forward_refuses_a_cidr_deny` (iptables-nft `REDIRECT` at Apply) |
| N1: the dump read again at the end of the capture | `a_dump_that_changes_between_reads_is_an_inconsistent_capture` (in-place replacement refused, counter-only change admitted) |
| N2: v2 rule operations in planner order | `v2_rule_operations_out_of_planner_order_are_refused` |
| N3: the verifier's reason in the refusal | `the_verifier_reason_is_carried_into_the_refusal` |
| Wildcard allows: the DNAT's excluded ingress bridge | `wildcard_allow::*` (`manyfw-linux`: the real captures verify for an allow in both modes and stay unverified for a drop or another bridge; excluding the uplink or another network's bridge refused; unknown local routes keep the native wildcard unverified), `the_v2_allow_excludes_the_ingress_its_dnat_excludes_in_both_modes`, `an_allow_from_only_the_excluded_bridge_is_refused`, `v2_allow_excluding_its_bridge_is_emitted_and_restorable`, `a_live_dnat_excluding_other_ingress_than_the_allow_is_drift`, `v2_wildcard_allow_excluding_its_bridge_passes_the_real_iptables_host` |

Stage-2 re-audit of 99509e5 (2026-12-07):

| Finding | Tests |
| --- | --- |
| H-a: a rewrite before FORWARD, then a local translation | `a_rewrite_then_a_local_translation_bypasses_a_cidr_deny` (`ip daddr set` then a redirect, `tcp dport set` then a redirect, a non-local `dnat` then a redirect: refused; the rewrites alone admitted) |
| H2: closures never "closed to every source" | `closures_follow_the_effective_first_match_forward_rules`, the closure-list planner test (`closed to forwarded traffic, except from the exempted container bridges (and traffic from this host)`) |
| N-a: IPv6 local routes | `unknown_local_destinations_keep_the_native_wildcard_unverified` (either local table unread) |
| N-b: drops keep refusing a wildcard behind Docker's raw drop | `only_an_allow_proves_the_raw_drop_disjoint_for_a_wildcard` |
| An unidentified container alone no longer blocks a v2 plan (owner decision 2026-12-09); any other gap does | `an_unidentified_container_alone_no_longer_blocks_a_v2_plan` (the outcome from Docker discovery itself); core: `a_policy_that_consumes_no_docker_evidence_ignores_an_unidentified_container`, `a_docker_destination_rule_reads_an_unidentified_container_as_an_anonymous_identity`, `an_unidentified_container_overlapping_a_rule_s_publication_refuses_the_plan`; cli: `dry_run/unidentified_tests.rs` (closures, Apply's and the dry run's revalidation, `docker:` source stays strict), `forward_check/tests.rs` (FORWARD targets, `forward-check`) |

`v2_wildcard_docker_allow_{nftables,iptables}` (production-recovery):
the service publishes `-p 18082:8080` on every address from the default
bridge, a labelled peer runs on docker0, and the v2 allow (deny default)
must name and exclude docker0 (plan and applied table); the planned source
reaches the publication, another source is dropped, and
`check-hook-trace.py --wildcard` requires the planned source's traced
connection accepted by the allow and the peer's traced connection from
docker0 never accepted by it (`test_hook_trace.py`, `WildcardTraceTests`).
KVM run 47427430224 blocked the v2 scenario because its peer container had
no ManyFW identity (discovery `Partial`, `IdentityUnresolved`): the harness
now labels it (`com.manyfw.service-id=issue65-peer`).

`expired_token_refused` (production-recovery): KVM run 47407740598 failed
there because Apply with a fixed 2 s deadline expired inside Apply itself on
the hosted runner. The deadline is now the smallest that covers Apply on the
runner: the preceding wrong-token Apply's measured wall time (bind and SSH
included), rounded up, plus `scaled 2`, at least `scaled 3`; both Apply
durations and the deadline are recorded in `apply-duration.txt`. Apply also
does less inside the deadline window: the persisted plan is admitted once
there (it was admitted twice), the recovery-arm acknowledgement is polled
every 20 ms instead of 100 ms, and plans without a FORWARD chain skip Docker
discovery and link reads in preflight.

Residual risks the KVM runs must address: `br_netfilter` is not assumed.
Container traffic routed off its bridge (egress) reaches the IP forward hook
with the bridge as `iifname` and is exempted there; container-to-container
traffic on one bridge reaches the IP hooks only with bridge netfilter on (then
also exempted, the bridge as `iifname`), and otherwise is delivered on the
bridge without crossing them, so ManyFW neither blocks nor exempts it, which
is consistent with container-to-container traffic being out of scope (KVM
run 47433417009, native nftables mode: bridge netfilter off); Docker networks created after planning lose their
egress until re-plan (fail closed, Apply refuses changed bridges); a live
host route observation that is incomplete blocks a v2 plan (no v1
forward-drop exception applies); a Docker network whose bridge holds no
gateway (`com.docker.network.bridge.inhibit_ipv4`) blocks the forward
default (fail closed); the captured native-mode host carried a leftover
iptables-nft `filter FORWARD` drop policy, which refuses a v2 allow unless
the suite's test baseline (policy ACCEPT) is in place.

## Issue #65 stage 3: schema v2 OUTPUT (development evidence on `66e0ed3`)

**Development evidence (2026-12-07):** all six suites passed on `66e0ed3`
(run [47859579428](https://github.com/psousaj/manyfw/actions/runs/47859579428)),
including the three v2 OUTPUT marks and the stage-2 scenarios under
`chains-v5`. Later commits change recovery semantics again, so acceptance
still needed the final candidate run (since done: 48446287139 on `1d0ee88` and
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`).

Stage 3 (`host:` sources and `any` destinations on OUTPUT, the owned output
chain at -180, the 4.8 warnings) adds the scenarios below. They are registered
(`issue24-acceptance.py`: `V2_OUTPUT_RECOVERY`; critical in
`production-recovery.sh`; marked by `lib/v2-output.sh`, which the suite sources
and runs after the iptables-mode v2 FORWARD scenarios). No candidate had
evidence for them then; they passed since, latest in
[run 51688354305](#run-51688354305-0a5bf24-passed) on `0a5bf24`, which passed
every suite.

KVM run 47845070654 (7399e14) passed every scenario up to and including
`v2_wildcard_docker_allow_iptables`, then failed at the first OUTPUT Apply
(`apply_plan /tmp/issue65-plan-v2-output-deny.json 30`) with `{"diagnostic":
"ownership changed outside the transaction","stage":"apply_or_recovery"}`;
the plan was applicable and the bundle bound to the live owned table (the
confirmed v1 baseline). Root cause (reproduced locally against the form
nft lists; the run kept no transaction record to confirm the failing step):
the OUTPUT deny is emitted as `meta
nfproto ipv4 ip daddr 198.18.51.2 tcp dport { 53, 18090 } drop`; in an inet
table the `ip daddr` match already implies the family, so nft lists the rule
without the `meta nfproto` match, and post-apply verification
(`verify_owned_rules` -> `verify_interrupted_plan`) compared the listed
expressions exactly, refused its own table as changed, and recovered. The
rollback classification used the same comparison, so it could not prove the
table as applied either. Every owned rule with a destination match and no
source match has that form (stage-2 FORWARD and INPUT `cidr:`/`zone:`
destinations from `any` too); no earlier KVM scenario applied one (their v2
allows came from a `cidr:` source, emitted as `ip saddr` without `meta
nfproto`). Fix: every verification path accepts the emitted expressions and,
besides them, exactly those without a leading `meta nfproto` match that a
later `ip`/`ip6` header match of its family implies
(`listed_expression_matches`); the test listing simulates nft's form
(`owned_rules_listed_without_their_family_dependency_verify_and_restore`,
which fails without the fix, as do `output_listings_verify_restore_and_bind`
and the stage-2 `v2_listing_verifies_restores_and_binds`). The producer and
the bundle binding were not involved.

| Scenario | Suite | Proves | Status |
| --- | --- | --- | --- |
| `v2_output_timeout_rollback` | production-recovery | `output-deny-bundle` plans a v2 policy (allow default) whose one rule denies `host:self` -> `cidr:198.18.51.2/32` TCP 53 and 18090: the plan is applicable, plans the deny on OUTPUT only (no OUTPUT default) and warns that it may cut DNS (the guest's resolver is the local stub); an unconfirmed Apply reports the warning (typed and in its warnings, with the recovery note), installs the output chain at -180 in its emitted layout, makes the guest's connection to 198.18.51.2:18090 time out at its connect stage while 198.18.51.2:18091, 198.18.51.3:18090 (connected, answered), and a new SSH connection keep working; at the deadline the checkpoint (the confirmed v1 baseline) is restored exactly and egress to 198.18.51.2:18090 works again | Failed on 7399e14 (run 47845070654, verification of nft's listed form; fixed); Passed (KVM run 51643647738 on c95d87d) |
| `v2_output_deny_with_warning` | production-recovery | The same plan applied again reports the warning, is in force before and after a confirmation over a new SSH connection with the same egress verdicts, and leaves foreign nftables state unchanged | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_output_checkpoint_rollback` | production-recovery | With that deny confirmed (the checkpoint now holds the output chain), a replacement (the suite's v1 baseline plan, no output chain) left unconfirmed lifts it while pending (no output chain listed, egress to 198.18.51.2:18090 answered); at its deadline the confirmed table, output chain included, is restored exactly, keeps the emitted layout, and the deny is in force again (connect-stage timeout); the suite then returns to its v1 baseline and egress is open again | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |

Egress verdicts come from `lib/output-egress.py` (tested offline by
`evidence/test_output_egress.py`): the guest program reports the connect
stage apart from the response stage; a deny is proved only by a
connect-stage timeout (no SYN-ACK), reachability only by an established
connection with the listener's answer; a failed SSH or helper command, an
empty, malformed, or repeated line, a line for another address or port, a
refusal by the peer, any other connect error, and an established connection
whose read timed out prove nothing and fail the scenario.

The stage-3 re-audit (after dbbea02, KVM run 47853079293 in progress at the
time) changes no scenario above. It moves the live output-hook check to the
admission of a new Apply only (the changed-boot restore of a v1 checkpoint
no longer needs a recreated output hook:
`changed_boot_restore_does_not_need_a_live_output_hook`), and tightens the
OUTPUT analysis (route-changing writes, `mangle` target identification, flat
projections, the late reroute pass); the scenarios' policy (a `cidr:` deny
naming no interface, planned from the structured capture) is admitted as
before.

Local coverage: planner (`crates/manyfw-core/src/backend/tests/output.rs`
and the goldens `v2-output-deny-allow-default`, `v2-output-zone-deny-default`,
and the refusal golden `v2-output-docker-refused`), the output path analysis
(`crates/manyfw-core/src/backend/paths/tests/output.rs`, the stage-3 audit
regressions included), the output chain's layout, verification of the
emitted and of nft's listed form, checkpoint grammar, typed admission (the
live output hook included) and the refusal of OUTPUT `docker:` rules
(`crates/manyfw-cli/src/nft_apply/tests_v2/output.rs`), the real captures
of Docker in both modes, UFW with Docker, and firewalld with Docker
(`v2_output_https_on_the_real_captures`: a `host:self` OUTPUT allow and
deny of TCP 443 to `cidr:203.0.113.0/24` admitted on all four; IPv6 denies
admitted on all four; IPv6 allows admitted on both Docker captures, on
firewalld only to a global `cidr:` (its `filter_OUTPUT` rejects `::/96`,
`::ffff:0:0/96`, and 6to4, so `any` and those ranges are refused), and on
UFW to nothing (its type 0 routing header drop is unreadable)), the
synthesized Docker native-nftables, UFW, and firewalld fixtures with
injected foreign rules
(`v2_output_rules_are_analysed_on_the_output_path_of_the_synthesized_hosts`),
the bridge-family output chain that is no output-hook evidence
(`only_ip_family_chains_observe_the_output_hook`), the neighbour-discovery
warning (`an_output_icmpv6_deny_covering_neighbour_discovery_warns`), the
dry run (`output_dry_run_reports_the_cuts_judged_against_the_live_resolv_conf`,
`an_output_rule_to_docker_is_refused_with_its_container_observed`), Apply's
stderr warnings before the transaction starts
(`output_warnings_are_flushed_before_apply_starts_even_when_it_fails`), the
transaction shape guards
(`no_output_shape_becomes_a_transaction_outside_its_layout`), and the
`output-deny-bundle` producer over the captured Docker hosts in both modes
(`output_deny_producer_inputs_are_applicable_in_both_docker_modes`).

Owned tables with an output chain are recovery semantics
`publication-v1+fence-v1+chains-v5`; `chains-v4` records (869b873, the
stage-2 head) are not recovered automatically by this build
(`recovery_semantics_mark_the_stage_two_audit_boundary`), and the stage-2
scenarios above must run again on this candidate (they have since:
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d` ran the whole `production-recovery` suite).

## Issue #65 stage 4: schema v2 NAT (KVM evidence: runs 48420781855 and 48424360921)

Stage 4 (`[[nat]]` entries as ManyFW's own `dstnat` at -110 and `srcnat` at
90 nat chains, the accepts each dnat or redirect derives, collisions with
foreign translations, the forwarding sysctl) adds the scenarios below. They
are registered (`issue24-acceptance.py`: `V2_NAT_RECOVERY`; critical in
`production-recovery.sh`; marked by `lib/v2-nat.sh`, which the suite sources
and runs after the OUTPUT scenarios, with Docker in iptables mode and the
v1 baseline plan confirmed). The planner input comes from the new
`nat-bundle` producer (a policy file, the live observation, and an `nft
--check` probe of the exact NAT constructs, `nat_capability_rules`),
built, recorded (`nat_bundle_sha256`), and installed with the candidate.
They passed in KVM runs 48420781855 (12856be) and 48424360921 (b06c1a2). Earlier,
KVM run 47873651960 ran fc21b42,
the stage-4 commit before its audit; the audit's fixes below (owned-table
grammar, derived accepts naming the planned addresses, the early nat chain
refusal, Apply's Docker rule) change what that run proves, so the scenarios
must run again on the fixed candidate. KVM run 47880361782 (1664ae5) passed
everything through the stage-3 OUTPUT scenarios and failed
`v2_nat_refuses_docker_publish_collision` (an unlabelled container; see its
row); the local test
`an_unidentified_container_alone_does_not_hide_docker_from_the_nat_rule`
and the Apply test `a_new_apply_repeats_the_docker_rule_for_every_dstnat`
cover the NAT Docker rule's reading of such a container.

Topology: the client namespace (`198.18.51.2`, `.3` behind the guest's
`198.18.51.1`) and a backend namespace (`198.18.52.2`, `.3` behind the
guest's `198.18.52.1`; the client has no route to it). The policy (allow
default): `issue65-dnat` tcp 18095 from `198.18.51.2/32` to
`host:local-address:198.18.51.1` -> `198.18.52.2:18095` (a FORWARD accept is
derived); `issue65-redirect` tcp 18096 from `198.18.51.0/24` to
`host:self` -> local port 18097 (an INPUT accept); `issue65-masquerade`
`198.18.52.0/24` to `198.18.51.0/24`. Docker's iptables `FORWARD` drop
policy would refuse the forwarded flows (the plan's analysis says so), so
the scenario first accepts them in `DOCKER-USER`, as an operator must, and
deletes those rules at the end.

| Scenario | Suite | Proves | Status |
| --- | --- | --- | --- |
| `v2_nat_refuses_docker_publish_collision` | production-recovery | A dnat of tcp 18098, planned (applicable) before a labelled container (`com.manyfw.service-id=issue65-nat-published`) publishes 18098, is refused by Apply once it does: Apply's Docker rule on live Docker, which runs before the conflict analysis, names the publication (`NAT entry issue65-docker: Docker publishes tcp port 18098`), before any change: the owned table is unchanged; planned with the publication present it is blocked (`Docker publishes tcp port 18098`). KVM run 47880361782 (1664ae5) failed it: the container was unlabelled, so live Docker was Partial and Apply refused for that instead | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_nat_refuses_foreign_dnat_collision` | production-recovery | A dnat of tcp 18099, planned before a foreign `ip issue65_foreign` nat prerouting -100 dnat of tcp 18099 exists, is refused by Apply once it does, naming that chain, before any change: the owned table is unchanged; then an empty foreign nat chain at prerouting -150 (`ip issue65_early`) refuses the same plan the same way (stage-4 audit, M1) | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_nat_timeout_rollback` | production-recovery | The NAT plan is applicable and lists every translation and derived accept; an unconfirmed Apply lists them (`translations`), installs `dstnat` (prerouting -110) and `srcnat` (postrouting 90) with the entries' rules and the derived accepts in input and forward; while pending: the client `198.18.51.2` reaches the backend (`backend 198.18.52.2`), `198.18.51.3` is not translated (refused), the redirect answers on the local port, the backend reaches the client masqueraded (`client 198.18.51.1`), SSH management works; at the deadline the checkpoint (the v1 baseline, no nat chains) is restored exactly and nothing answers | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_nat_dnat_redirect_masquerade` | production-recovery | The same plan applied again holds the same verdicts before and after a confirmation over a new SSH connection, keeps the emitted layout, and leaves foreign nftables state unchanged | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_nat_first_mapping_wins` | production-recovery | ADR-0007 4.7's kernel assumption: a foreign `ip issue65_shadow` nat prerouting -100 dnat of tcp 18095 to `198.18.52.3`, alone, translates the client's connection (`backend 198.18.52.3`, its counter > 0); added while ManyFW's -110 dnat is in force, the connection reaches `198.18.52.2` and the foreign rule's counter stays 0 | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_nat_checkpoint_rollback` | production-recovery | With the NAT plan confirmed (the checkpoint now holds the nat chains), the v1 baseline left unconfirmed removes them while pending (nothing answers); at its deadline the confirmed table, nat chains and derived accepts included, is restored exactly, keeps the emitted layout, and every translation works again; the suite then returns to its v1 baseline | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |

Connection verdicts come from `lib/nat-probe.py` (tested offline by
`evidence/test_nat_probe.py`): an answer is proved only by an established
connection with the listener's exact data (each listener names the address
it was reached on, or the peer it saw); `closed` only by a refusal or a
connect-stage timeout; a failed SSH or helper command, an empty, malformed,
or repeated line, or a line for another address or port proves nothing.
The production batch validator accepts ManyFW's nat chains only at
prerouting -110 and postrouting 90 (`test_accepts_the_owned_nat_chains_only_at_their_hooks_and_priorities`).

Local coverage: planner (`crates/manyfw-core/src/backend/tests/nat.rs` and
the goldens `v2-nat-dnat-deny-default`, `v2-nat-redirect-allow-default`,
`v2-nat-srcnat`: dnat, redirect, snat, masquerade; the forwarding-sysctl
block; Docker container targets and published ports; the nat hooks; own
NAT as exact rewrite events of own allows and overlapping entries; own
redirect past an own FORWARD deny; the derived accept on its original and
translated tuples; collisions with foreign destination and source
translations, undecidable ones, flat and unanalysable rulesets; the shape
guard; shifted port ranges), the apply document, verification of the
emitted and nft's listed forms, rollback recreating the nat chains, the
checkpoint grammar and its order, typed admission, the live nat hooks, a
stale or unforwardable dnat target, and live Docker targets
(`crates/manyfw-cli/src/nft_apply/tests_v2/nat.rs`), the real captures
(`v2_nat_on_the_real_captures`,
`v2_nat_collides_with_a_foreign_nft_dnat_on_a_real_capture`), the dry run's
and Apply's `translations` (`apply_output_lists_translations_and_their_derived_accepts`),
and the harness probe and owned-table check
(`the_nat_chains_are_verified_at_their_hooks_and_priorities`).

The stage-4 audit (same-family, after fc21b42) adds local negative tests
for each finding: an own dstnat overlapping an own deny of its original
traffic (three scenarios: an INPUT deny and a redirect, a FORWARD deny and a
dnat diverting its network, an INPUT deny and a forwarding dnat) refused,
disjoint ones (a deny of the translated port, another protocol, another
network) admitted
(`an_own_dstnat_that_overlaps_an_own_deny_of_its_original_traffic_is_refused`);
the derived accept naming this host's planned addresses for `host:self`
and redirects (`a_redirect_derives_an_input_accept_and_a_local_dnat_target_too`,
`a_local_entrys_accept_needs_this_hosts_addresses_observed`, the apply
document test) and Apply's live recheck of them
(`a_new_apply_refuses_stale_local_addresses_of_a_derived_accept`); port
pairs, never the cross product
(`a_derived_accept_binds_port_pairs_not_their_cross_product`); a foreign nat
chain at or before ManyFW's
(`a_foreign_nat_chain_at_or_before_manyfws_own_is_refused`); Apply's Docker
rule for every dstnat, a redirect-only plan, a userland-proxy publication,
partial Docker, and unavailable Docker with a Docker-looking link
(`a_new_apply_repeats_the_docker_rule_for_every_dstnat`); the ownership
check and grammar reading NAT shapes and the accept's destination
(`the_ownership_check_reads_nat_rule_shapes`); and the srcnat warning and
the conntrack note (`a_srcnat_covering_this_hosts_own_connections_warns`,
`apply_warns_about_srcnat_of_host_traffic_and_live_nat_mappings`).

Owned tables with nat chains are recovery semantics
`publication-v1+fence-v1+chains-v7` (`chains-v6` was fc21b42, before the
stage-4 audit, whose records are not recovered automatically either);
`chains-v5` records (eeacc74, the
stage-3 head) are not recovered automatically by this build, and the stage
2 and 3 scenarios above must run again on this candidate (they have since:
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d` ran the whole `production-recovery` suite).

## Issue #65 stage 5: schema v2 `docker:` sources (KVM evidence: runs 48420781855 and 48424360921)

Stage 5 (`docker:` identities as sources, matched by an owned set per
identity and family in `inet manyfw`, `docker_src_<digest>_v4`/`_v6`, and
the planned networks' bridges and subnets; `manyfw docker-sync --watch`
maintaining the sets' elements) adds the scenarios below. They are
registered (`issue24-acceptance.py`: `V2_DOCKER_SOURCE_RECOVERY`; critical in
`production-recovery.sh`; marked by `lib/v2-docker-source.sh`, which the
suite sources and runs after the NAT scenarios, with Docker in iptables mode
and the v1 baseline plan confirmed). The planner input comes from the new
`docker-source-bundle` producer (a policy file, the live observation, and an
`nft --check` probe of the exact constructs: both set types, a
set-narrowed accept, an element add and delete;
`docker_source_capability_rules`), built, recorded
(`docker_source_bundle_sha256`), and installed with the candidate. The
harness installs the packaged `manyfw-docker-sync.service` (with a test
drop-in routing its nft through the shim, so its element batches are
recorded and validated with the rest); the scenario starts it and stops it.
They passed in KVM runs 48420781855 (12856be) and 48424360921 (b06c1a2). Run 47891106193 (09db78d) ran the
first scenario in Docker iptables mode and was Blocked by Docker's isolation
drop of the other bridge, which the `docker:` source's FORWARD allow now
avoids by excluding every Docker bridge as output interface (`chains-v9`;
`v2_docker_source_egress_from_a_second_bridge_on_the_real_captures`,
`v2_docker_source_egress_still_meets_genuinely_matching_foreign_drops`); the
plan and layout assertions of the scenario check the exclusion.

Topology: the Docker network `issue65-src` (`172.30.65.0/24` on the bridge
`mfw-src0`, gateway `172.30.65.1`), the containers `docker:issue65-src-allowed`
(`172.30.65.10`) and `docker:issue65-src-other` (`172.30.65.11`), a guest
listener on `172.30.65.1:18101` naming the peer it saw, and a backend
namespace (`198.18.54.2` behind the guest's `198.18.54.1`) listening on
18102. The policy (allow default): the allowed identity to
`host:local-address:172.30.65.1` tcp 18101 (INPUT) and to
`cidr:198.18.54.2/32` tcp 18102 (FORWARD), each followed by a deny of the
whole `172.30.65.0/24` to the same destination. The probes run in the
containers' network namespaces from the guest (`nsenter`, so they also run
while dockerd is stopped) with `lib/nat-probe.py`'s program and verdicts.
The scenario turns on Docker's `live-restore` (restored afterwards, and by
the suite's cleanup) so the containers survive the daemon stop.

| Scenario | Suite | Proves | Status |
| --- | --- | --- | --- |
| `v2_docker_source_timeout_rollback` | production-recovery | The plan is applicable with the docker: source on INPUT and FORWARD, each matching `mfw-src0`, `172.30.65.0/24`, and one IPv4 owned set of `docker:issue65-src-allowed`, and explains the set; an unconfirmed Apply lists it (`docker_source_sets`) and declares it (`ipv4_addr`, no flags) with an input and a forward rule matching it; docker-sync fills it with `172.30.65.10`; while pending the allowed container reaches the host service and the backend, the other container on the same network neither; at the deadline the checkpoint (the v1 baseline, no set) is restored exactly | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_allow_and_deny` | production-recovery | The same verdicts after a confirmation over a new SSH connection, the emitted layout kept, foreign nftables state unchanged | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_recreate_readdress_reuse` | production-recovery | The allowed container removed: docker-sync deletes its address; a container of another identity reusing `172.30.65.10` stays out of the set and is denied both destinations; the identity recreated at `172.30.65.77`: the set holds only the new address and the verdicts hold again | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_daemon_stop_expires` | production-recovery | Docker stopped (`docker.socket` and `docker.service`; its containers kept by live-restore): docker-sync stays active but renews nothing and deletes nothing, so the pair empties on its own within the element timeout (the wait is 50 s at most) and the allowed container is then denied both destinations; Docker started again: the pair is refilled and the verdicts hold | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_service_stop_expires` | production-recovery | `systemctl stop manyfw-docker-sync` (SIGTERM): the watcher exits without touching the pair (the journal says the sets expire within the element timeout; there is no flush and no stop hook), the pair empties by expiry and the allowed container is then denied both destinations; the service started again: the pair is refilled and the verdicts hold | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_service_kill_expires` | production-recovery | SIGKILL of the service's main process with `Restart=` held off by a runtime drop-in: the unit's result is `signal`; once the writer is confirmed gone (`MainPID` 0, not active), one guest call samples the longest remaining lease across the pair and the guest's monotonic time, and the pair empties by itself when that lease runs out (no earlier than lease − 3 s, no later than lease + 6 s, never past 36 s), with no line about emptying, flushing, or deleting in the journal since the kill; the allowed container is then denied both destinations; restart policy restored, service started: the pair is refilled | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_healthy_watcher_continuous` | production-recovery | A healthy watcher keeps the allowed container admitted without a gap on the guest's real kernel: for more than 60 s (`scaled 70`) a probe from inside the container to the host service every 0.5 s (never over 2 s apart) with zero failures, while the journal shows renewals reaching both the `_a` and the `_b` set; the service's own journal of that window holds no `could not be identified` or network-namespace withhold line (the packaged unit's `CAP_SYS_PTRACE` reads the namespaces), the unit's ambient capabilities are exactly `cap_net_admin cap_sys_ptrace`, and it holds no `docker-sync: WARNING: the Docker collection took` line (a Docker collection over 3 s, 60% of the 5 s age bound, which would admit nothing), and the `docker-sync: collected Docker in N ms` lines docker-sync logs every step are kept as `v2-docker-source-healthy-collection-durations.json` (steps, minimum, median, maximum: the real-host margin; the whole scenario's are in `v2-docker-source-collection-durations.json`, informational) | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_never_deletes` | production-recovery | The unit has no `ExecStopPost=`, `docker-sync --flush` is a usage error, and neither the whole journal of the service nor (by the production batch validator) any archived nft batch holds a delete, an emptying, or a flush; the journal does show submitted adds (the check can see one) | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_namespace_chain_withheld` | production-recovery | With docker-sync healthy and the allowed container (web) admitted, M (`--network container:<web>`, web's identity label) and S (`--network container:<M>`, another identity label) are started and M is stopped: S stays in web's namespace, which only the namespace inode shows. docker-sync's journal says why it stops renewing (`not renewing`/`not admitting` ... `network namespace`), the pair empties by expiry (within the 50 s wait: the lease plus a margin; nothing is deleted), web's connections to the allowed host service and backend are denied, and `forward-check` is `unknown` or `drifted` (exit 1), never in sync. Evidence that the identity was read on this guest: `manyfw discover` JSON with the same `netns` (device and inode, no `netns_gap`) for web and S, equal to the guest's own `stat -L` of `/proc/<pid>/ns/net` (inode compared), and each process's `/proc/<pid>/cgroup` line, which must name the full container ID (`...-identity-*-cgroup.txt`, `-ns-net.txt`, `-namespace-identity.json`). With S and M removed web is admitted again and the probes hold | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `v2_docker_source_checkpoint_rollback` | production-recovery | With the plan confirmed (the checkpoint now declares the set), the v1 baseline left unconfirmed removes the set while pending; at its deadline the confirmed table is restored with the set declared and its rules, equal to the confirmed listing with the set's elements excluded (the checkpoint never holds them), and docker-sync refills it; the suite then returns to its v1 baseline | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `observed_plan_bare_host_hooks_absent` | production-recovery (`observed-apply`) | Docker disabled and the guest rebooted, the ruleset, iptables, iptables-legacy table names and interfaces asserted empty (established if not); `sudo manyfw plan -f POLICY --observe --experimental` plans INPUT, OUTPUT, NAT and the forward default with `hooks_without_foreign_chains` recorded for all five hooks, `owned_table` absent and INPUT named `manyfw-input-v4/v6`; the ruleset is unchanged, no transaction or arm record changed, no `manyfw_probe_*` table remains, and the shim archived a CHECK-PROBE batch | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `observed_apply_bare_host_confirm_and_rollback` | production-recovery (`observed-apply`) | On that bare host `apply -f POLICY --experimental` reports `plan_source: policy` and its operations by chain, and its stderr (captured) holds the `review:` block (header, INPUT and OUTPUT operations, in one run) and not the confirmation token (the same for the second Apply and the Docker scenarios, with the closure of the unlabelled container); the allowed port answers its source only, the other port and source are closed (positive controls first), and a new SSH connection works, pending and confirmed; the owned table has the five base chains; a second Apply left unconfirmed is in force, then rolls back at its deadline to the confirmed table exactly | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `observed_plan_dry_run_is_read_only` | production-recovery (`observed-apply`) | With the confirmed bare-host policy in force, `apply -f POLICY --dry-run` reports `would_apply` from the policy (`policy_observation` first, `nft_check` passed); the normalized ruleset, the owned table and the transaction and arm records are unchanged, no probe table remains, and the shim archived a CHECK-PROBE and a CHECK-OWNED batch | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `observed_apply_docker_published_allow_iptables` / `_nftables` | production-recovery (`observed-apply`; the nftables one in Docker's native bracket) | A `docker run -p` labelled service allowed by a v2 rule through `apply -f POLICY` (no bundle builder), beside an UNLABELLED publishing container: the plan lists it as `container:<id>` closed, the allowed port is reachable from the planned source only, the unlabelled one from nobody (positive controls first), Docker's iptables and foreign nftables state unchanged | Passed (KVM run 48420781855 on 12856be; run 48424360921 on b06c1a2) |
| `host:self` beside Docker's per-container raw drops (local-delivery rule) | cargo | KVM run 48409859852 on the real Docker captures: `a_host_self_allow_passes_dockers_per_container_raw_drops_on_the_real_captures` (both Docker captures pass with the host's local delivery; refused without it, with an incomplete observation, when the container address equals a host address or an AnyIP route covers it, and for a drop with no destination restriction), `derived_docker_raw_drop_is_disjoint_from_allows_without_a_destination`, `v2_docker_sources_on_the_real_captures` (`docker:` to `host:self`), and at the planner/analysis `a_host_self_allow_is_planned_beside_dockers_per_container_raw_drops`, `a_host_self_allow_is_disjoint_from_a_drop_of_addresses_this_host_does_not_deliver`, `a_host_self_allow_still_meets_a_drop_that_can_reach_this_host`, `the_host_delivery_set_never_narrows_a_forward_allow`, `a_nat_derived_accept_is_never_narrowed_by_the_hosts_local_delivery` (redirect and local-target dnat, destination `any`, beside a raw drop, a notrack and an unknown statement), `the_unspecified_ipv4_address_is_always_delivered_locally`; both-family deny default (owner decision 2026-12-09): `an_ipv4_only_deny_policy_closes_ipv6_input_with_the_whole_baseline`, `an_ipv6_rule_does_not_change_the_both_families_default`, `an_allow_default_plans_no_input_default_for_either_family`, `a_family_the_host_cannot_enforce_is_refused_not_skipped`, `the_ipv6_closed_warning_is_given_only_when_it_can_matter`, `a_schema_v1_ipv4_only_deny_policy_closes_ipv6_input_too`, `apply_repeats_the_plans_ipv6_input_closed_warning`, `a_bundle_planned_before_the_ipv6_input_default_is_refused_as_stale`; no guest requirement: `no_guest_marker_is_needed_only_the_opt_in_and_root`, `the_product_and_its_packaging_have_no_guest_gate` |

Stage-6 final audit (after b06c1a2; the KVM re-run it needed has happened:
48446287139 on `1d0ee88` and [run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`; neither shows a
DHCPv6 reply accepted under a deny default): the IPv6
INPUT baseline's DHCPv6 accept (`chains-v12`, M1): `managed_default_deny_exceptions_precede_family_drops`,
`dhcpv6_client_expression_verification_rejects_every_widening`,
`reboot_checkpoint_accepts_the_dhcpv6_exception_only_as_emitted`,
`v2_checkpoint_grammar_admits_the_dhcpv6_accept_only_as_emitted` (an earlier build's table without it is still
restorable; a wider prefix, another port, another verdict, a misplaced or
control-less accept is refused), `recovery_semantics_mark_the_stage_two_audit_boundary`
(`chains-v11` is not current), `test_the_dhcpv6_exception_is_verified_exactly_and_required` (the issue-24 evidence
validator); confirm from a new connection (H1): `the_operator_is_told_where_to_confirm_from_and_a_bundle_shows_the_ipv6_warning`
(`confirm --help`, both reviews, the report's `confirm_instructions`, the bundle's IPv6 warning before the start, L1),
the apply-report golden, and in `test_observed_plan.py` the review and report checks; `watch_refuses_an_executable_other_users_could_replace` (L2).

KVM run 48438977300 (907be98) follow-up (the KVM re-run it needed has happened: 48446287139 on
`1d0ee88` and [run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`): a bundle Apply's review is
printed at the runner's last guard, never ahead of a refusal
(`the_before_submit_notice_runs_once_at_the_last_guard_and_never_for_a_refusal`,
`a_bundle_review_is_written_only_at_the_last_guard_and_a_policy_review_before_the_start`,
`a_refused_command_ends_stderr_with_one_json_diagnostic_and_prints_no_review`); the harness reads the
diagnostic from the last non-empty stderr line and the report from stdout
(`test_harness_contracts.py::ApplyStreamContractTests`), and the OpenRC firewall-loss probe has a hard
ceiling (`vm_ssh_bounded`; root cause: an attempt that began just before the rule landed stalled until the
rollback and read as reachable).

Stage-6 re-audit follow-ups (local coverage): `plan_observe_needs_the_experimental_opt_in_before_it_observes_anything` and `plan_observe_argument_matrix` (the gate of `plan --observe`), `the_probe_table_is_created_exclusively_first_and_once` and, in `test_nft_check_batches.py`, `test_the_probe_creates_its_table_exclusively_and_first` / `test_the_probe_never_adds_or_deletes_its_table_or_creates_it_twice` (probe grammar), `test_no_fault_is_ever_injected_into_a_check_only_call` with its control `test_the_same_faults_still_fire_on_a_real_submission` and `test_a_flush_on_the_command_line_is_logged_as_one_locked_record_per_log` (shim), `ContainerIdTests`, `ReviewAndTableNameTests` and `DryRunOrderTests` in `test_observed_plan.py` (helper), and `only_a_missing_program_is_unavailable_and_other_spawn_errors_limit_the_family`.

The `observed-apply` judgements are `lib/observed-plan.py`, tested offline by
`evidence/test_observed_plan.py`; the shim and validator by
`evidence/test_nft_check_batches.py` (probe, owned-change and production
grammars, mislabelled batches, a probe + owned dry run + real transaction
archive, checks alone, overlapping writers). Local coverage of the stage-6
cross-family audit: `a_chain_with_base_attributes_but_no_hook_is_unreadable_never_a_user_chain`
(H4), `a_failed_iptables_family_is_carried_into_the_product_candidate_both_pairings`
(H2), `a_bare_output_hook_is_refused_live_for_a_legacy_only_chain_on_it` and
`a_bare_nat_hook_is_refused_live_for_a_legacy_only_chain_on_it` (H3),
`an_anonymous_overlapping_publication_is_drift_in_every_mode_and_for_allows` (H1),
`a_deny_default_needs_publication_completeness_without_any_docker_selector` (M1),
`a_complete_collection_with_a_gap_is_not_complete_except_identities` (M2),
`a_policy_review_is_flushed_before_apply_starts_and_never_holds_the_token` (M3),
`a_v1_input_zone_source_with_exact_interfaces_is_planned_on_the_input_probe` (M5),
`apply_s_report_for_an_old_bundle_differs_from_before_by_two_additive_fields` (a),
`iptables_legacy_state_that_changes_during_a_capture_is_inconsistent` (b),
`a_colliding_probe_table_is_refused_and_never_cleaned_up` and
`a_probe_table_that_appears_is_a_mutation_whatever_the_check_said` (c).

The service marks cover audit H1 (a stale element admits) under the owner
decision of 2026-12-09 that nothing deletes an element: the stop, the kill,
and the daemon stop all leave the pair to expire, the kill measured against
the lease sampled after the writer is gone (the OpenRC respawn is not run by
the KVM suite, whose OpenRC guest has no Docker). The production batch
validator accepts the owned set pairs' declarations (`docker_src_<16 hex>_v4_a`/
`_v4_b`, `_v6_a`/`_v6_b`) and only timed element adds (1 to 30 s), and refuses
every delete, flush, replace, bare base name, third slot, and other shape
(`test_accepts_only_the_owned_docker_source_set_pairs_and_timed_element_adds`);
the contract test pins the packaged units' lack of any deletion hook
(`test_the_packaged_docker_sync_units_have_no_deletion_hook`), the
scenario's registration, producer, unit, probes, waits, ordering of the
writer-gone check before the lease sample, the pair layout assertion, the
continuous probe, and the no-delete journal check
(`test_v2_docker_source_scenarios_are_required_critical_and_marked`).

Local coverage for the tightening of the owner decision (`create` instead of
`add`, the age bound and threshold, adjacent twins, the discovery format):
`a_create_of_a_held_element_fails_the_whole_batch_and_shortens_nothing`
(the fake kernel refuses a create of a held element whole with EEXIST, and the
planted foreign element keeps its hour), `a_batch_refused_twice_fails_the_step_and_never_becomes_an_add`,
`an_expired_element_not_yet_collected_is_no_obstacle_to_a_create`, the batch
guard refusing a plain `add`, an `insert`, and an `add` beside a valid
`create` (`the_batch_guard_admits_only_timed_creates_in_live_owned_sets`), the
nft probe's `create element` and its absence of any element `add`, the KVM
batch validator accepting only `create` for an element
(`test_accepts_only_the_owned_docker_source_set_pairs_and_timed_element_creates`),
the exact gap-freedom condition (`a_healthy_watcher_never_leaves_a_gap_for_any_collection_time_within_the_age_bound`:
collections of 0 to 4.7 s, steady steps and jitter up to 11 s;
`past_the_condition_the_cost_is_availability_only`: holes at 15 s between steps
and one 22 s step, none for an observation the age bound refuses, which admits
nobody; `the_renewal_constants_leave_room_for_a_late_step`), the twins being
adjacent in the live verification, the checkpoint grammar, docker-sync's
validator, and the restore
(`the_twins_of_a_pair_are_adjacent_a_first_in_every_reader`), and container
names changing the input fingerprint and nothing a plan emits
(`container_names_change_the_input_fingerprint_and_nothing_emitted`, beside the
network IDs' test). Discovery JSON and input fingerprints gain container names
(when a container has any), network IDs, and the namespace identity (`netns`:
the device and inode of `/proc/<State.Pid>/ns/net`, read for every running or
paused container and verified by the process cgroup naming the full container
ID and an unchanged start time; `netns_gap` says why one could not be read; a
`container:` target that is unresolved or stopped is an evidence gap, never
"joins nothing"): an observation format change, not policy behaviour; a bundle
built before an upgrade is stale against live discovery and must be re-planned.

The gap-free condition is stated on the interval between the LISTINGS of
consecutive admitted steps, not on the step period or the step starts: the
shortest lease is 25 s (the 30 s element timeout less the 5 s age bound), the
renewal threshold 12 s, so a healthy watcher whose consecutive admitted
listings are at most 11 s apart (`RENEW_THRESHOLD` less the whole-second
rounding of a listed expiry; the create's commit latency of a few milliseconds
is not modelled) never leaves an instant at which a running container is held
by neither set. A slow collection after a long start gap stretches that
interval (the listing is taken after the collection), so the collection time
is part of it. The steady step period is 5 s, but lock contention (a step
retries after 1 s instead of waiting for the lock), the wait after a failed
step (1, 1, 2, 4, 8, then 10 s, reset by a success), and the 5 s backoff
before reconnecting to an unreachable Docker can stretch the interval past
11 s: that costs availability only, never an element's safety, because an
unrenewed element expires on its own at its lease and nothing is ever
admitted from an observation older than the age bound. docker-sync logs the
duration of its Docker collection every step and warns above 3 s. Unit tests,
run by `bash scripts/verify.sh` (`cargo test --workspace`):

| Test | Where | Proves |
| --- | --- | --- |
| `the_gap_free_condition_is_on_the_interval_between_listings` | `crates/manyfw-cli/src/nft_apply/docker_sync/tests.rs` | Over a grid of alternating collection times (0.2 to 4.7 s) and step-start gaps, no hole where the longest listing interval is at most 11 s, and a hole found beyond it (a 16 s start gap with alternating collections lists 20 s apart) |
| `the_sync_collection_skips_the_firewall_mode_and_inspects_only_active_containers` | `crates/manyfw-cli/src/docker_engine/tests.rs` | docker-sync's own Docker collection asks for no firewall mode and inspects only what can hold an address (running, paused, restarting, or naming no state); exited, created, dead and removing containers are ignored however many there are, while the planner's and Apply's discovery keeps asking for the mode and inspecting everything |
| `the_sync_collection_inspects_concurrently_within_the_bound` | `docker_engine/tests.rs` | Inspections run concurrently, never more than the bound at once, and every result stays in its container's place |
| `a_slow_or_failing_sync_inspection_is_an_evidence_gap_never_an_absence` | `docker_engine/tests.rs` | A slow or failing inspection is an `InspectionFailed` diagnostic and a Partial collection (nothing renewed from it, nothing deleted), never an absence |
| `the_sync_collection_budget_turns_late_inspections_into_gaps` | `docker_engine/tests.rs` | The whole collection has a budget: inspections not started in time are timeouts (gaps), so a slow Docker costs a step's admissions, never an observation older than the age bound |
| `a_container_that_changes_state_within_the_step_is_never_admitted_from_stale_data` | `docker_engine/tests.rs` | A container listed as exited is skipped (admitted by the next step from a fresh observation), and one listed as running that exited before its inspection is projected from that inspection (not running) |
| `an_element_that_outlives_the_timeout_refuses_the_step` | `docker_sync/tests.rs` | An element with more than the 30 s timeout left (3600 s, 31 s) can only have been written by someone else: the step submits nothing (refused) and the element is untouched; 30 s and 5 s are fine |
| `an_element_that_outlives_the_timeout_is_drift_in_forward_check` | `crates/manyfw-cli/src/nft_apply/forward_check/tests.rs` | `forward-check` reports such an element as `drifted`, whatever Docker shows; 30 s and an element with no expiry listed are fine |
| `repeated_failures_back_off_exponentially_up_to_ten_seconds` | `docker_sync/tests.rs` | After repeated failed steps the wait is 1, 1, 2, 4, 8, then 10 s at most, and a success resets it |
| `nft_s_error_is_logged_when_it_refuses_a_batch` | `docker_sync/tests.rs` | nft's own error text is logged when it refuses a batch, and the step lists again once |
| `the_collection_duration_is_logged_every_step_and_a_slow_one_warns` | `docker_sync/tests.rs` | `docker-sync: collected Docker in N ms` once per step; a `WARNING` above 3 s (still admitted within the 5 s age bound) and none at exactly 3 s; past the age bound a warning and nothing admitted |

Exact network namespaces (stage-5 round-6 audit): two containers are sharers when
their namespaces have the same device and inode, whatever their network modes say,
because Docker joins a `container:` target through the target's process and so a
sharer outlives the target's stopping, renaming or removal in the same namespace.
Local tests run by `bash scripts/verify.sh`:

| Test | Where | Proves |
| --- | --- | --- |
| `containers_in_one_namespace_are_sharers_without_any_network_mode_hint` | `crates/manyfw-core/src/backend/docker_source/tests.rs` | Two containers with one inode are sharers though both claim a bridge network: web of one identity and a sidecar of another are refused and withheld; different inodes are not sharers |
| `a_sharer_that_outlives_its_target_stays_in_the_namespace_the_inode_shows` | `docker_source/tests.rs` | web <- M (`container:web`) <- S (`container:M`, another identity), then M stops (gone from the listing, renamed, or removed): S stays in web's namespace and every variant withholds web |
| `a_container_whose_namespace_could_not_be_identified_is_an_evidence_gap` | `docker_source/tests.rs` | A running or paused container with a `netns_gap` is a gap for the whole observation: docker-sync withholds, Apply's admission refuses and `forward-check` says `unknown`, as for an uninspectable container |
| `a_sharer_in_web_s_namespace_stops_the_renewal_however_it_is_found` | `crates/manyfw-cli/src/nft_apply/docker_sync/tests.rs` | Web's renewal stops (nothing deleted) for a sharer found by inode with no network-mode hint, through a `container:` target no longer listed, through a target that holds no namespace, and when a namespace could not be identified |
| `the_namespace_identity_is_the_inode_of_the_process_namespace` | `crates/manyfw-cli/src/docker_engine/tests.rs` | The identity is the device and inode of the process namespace: equal for containers whose processes share one, different otherwise, with no reference to any network mode |
| `an_unreadable_or_mismatched_process_is_a_gap_never_an_identity` | `docker_engine/tests.rs` | No pid, an unreadable `/proc`, a process that is not the container's (a reused pid: the cgroup does not name the full ID) and a changing start time each give a reason, never an identity |
| `both_collection_paths_attach_the_namespace_identity` | `docker_engine/tests.rs` | The planner's and Apply's discovery and docker-sync's collection attach `netns` to every running or paused container and a reason for one that could not be identified; restarting, stopped and host-networked containers are not asked; the collection stays Complete |
| `the_sync_budget_covers_the_network_listing` | `docker_engine/tests.rs` | docker-sync's deadline covers the network listing: it gets what is left of the container collection's budget (at most the per-call bound), and a collection that used it all lists no networks (a gap) |
| `every_worker_owns_its_state_and_drops_it` | `docker_engine/tests.rs` | Each inspection worker builds its own state and drops it when done, with no thread-local left behind, and no more workers than the bound |
| `the_live_engine_lists_networks_in_both_collection_modes` | `docker_engine/tests.rs` | The REAL engine (`LocalDockerEngine` over a Unix socket, against a fake daemon that records what it serves), in the planner's discovery and in docker-sync's collection, asks the daemon for `/networks` and the discovery carries `networks` (Complete, bridges resolved, serialized): the regression of KVM run 48360787398 (live discovery `Complete` without `networks`); mutating the engine to return no listing fails it |
| `an_engine_that_lists_no_networks_is_partial_never_complete` | `docker_engine/tests.rs` | An API that observes no networks yields a Partial discovery with a diagnostic and `NetworksNotObserved`, in both modes (`DockerEngineApi::list_networks` has no default) |
| `a_transport_that_lists_no_networks_is_never_a_complete_discovery` | `crates/manyfw-core/src/docker/tests.rs` | The core rule: no `networks` means Partial, a diagnostic and the limitation; with the listing it is Complete |
| `an_inspection_without_a_state_is_malformed_in_both_modes` | `docker_engine/tests.rs` | No `State`, no `Status`, or an empty one is a Malformed inspection (a gap), never completed from the listing |
| `the_cgroup_must_name_the_container_by_a_whole_path_component` | `docker_engine/tests.rs` | `/docker/<id>` and `docker-<id>.scope` match as whole components; a substring, a short ID, another container's ID or an ID in the controller field do not |
| `a_gap_concerns_only_the_identities_that_could_share_the_affected_namespace` | `docker_source/tests.rs` | An unresolved target with the sharer's own namespace identified concerns nothing of web's (in web's namespace it is a proven sharer by inode); a sharer with an unknown own namespace is host-wide; a contradicted claim withholds only the identities in the two namespaces involved and those with an unknown own; an unidentified container is host-wide |
| `a_restarting_sharer_with_a_removed_target_blocks_nobody_until_it_runs` | `docker_source/tests.rs` | A crash-looping (restarting, no process) sidecar whose `container:` target was removed raises no gap and web is admitted; once running or paused with an unknown namespace it is a host-wide gap again; a restarting one whose target resolves keeps its claim edge |
| `docker_sync_holds_exactly_net_admin_and_sys_ptrace` | `crates/manyfw-cli/tests/packaging_units.rs` | The packaged unit's bounding and ambient sets are exactly `CAP_NET_ADMIN CAP_SYS_PTRACE` (owner decision, 2026-12-09), with `NoNewPrivileges`, root, and no stop hook; the recovery unit keeps `CAP_NET_ADMIN` alone; the checker refuses a deny list, a missing or repeated key |
| `test_vm_apt.py` | `tests/integration/kvm/evidence/` | The guest's apt retry (`vm_apt`: 3 attempts, 5 s then 20 s backoff, `Acquire::Retries=3`) retries a mirror-sync failure, never ignores a final failure, and no shell script calls `apt-get` outside it |

Local coverage for the owner decision (pairs, add-only docker-sync, `chains-v11`):
`crates/manyfw-cli/src/nft_apply/docker_sync/tests.rs` against a fake host
whose kernel models the pre-6.12 semantics (an `add` of a present element
succeeds and changes nothing; `refresh_on_add` models 6.12+) and counts every
add that named a held element: renewal adds to the other set only when due
(`renewal_adds_to_the_set_that_does_not_hold_the_address_and_only_when_due`),
a healthy watcher never leaves an instant held by neither set
(`a_healthy_watcher_never_leaves_a_gap_for_any_collection_time_within_the_age_bound`,
above), a step later than the bound costs availability only
(`past_the_condition_the_cost_is_availability_only`), a stale address is
gone from both sets by its last justifying observation + 30 s
(`a_stale_address_is_gone_within_30_seconds_of_its_last_justifying_observation`),
nothing is ever deleted on a container's death, a stop, a dead Docker, a
broken stream, repeated failures, or an upgrade
(`a_container_that_goes_away_is_never_deleted_its_address_expires`,
`no_path_deletes_a_stop_a_dead_docker_a_broken_stream_failures_or_an_upgrade`,
which also asserts the fake kernel never saw a delete), drift, an evidence
gap, a recreated network, a new bridge, a sharer, a failed inspection,
unreadable records, and a plan-less table each stop the renewal without a
delete (`assert_not_renewed` cases), the batch guard refusing every delete,
flush, replace, bare base, and timeout outside 1 to 30
(`the_batch_guard_admits_only_timed_adds_to_live_owned_sets`), one reference
validator guarding every write on both sets of the pair and the pair being
complete and symmetric (`one_reference_validator_guards_every_write`,
`the_pair_must_be_complete_and_symmetric`: a missing twin set, a missing or
altered or duplicated twin rule, one rule naming both sets, a set declared
twice, a `chains-v10` single set beside the pair), the late lease
(`the_observation_age_is_read_just_before_the_batch_not_at_the_lock`,
`a_stale_observation_never_resurrects_an_expired_admission`), an element
expiring between listing and submission costing nothing, docker-sync
yielding the lock without a flood after contention
(`docker_sync_yields_the_lock_and_does_not_flood_after_contention`), the log
reading the submitted batch, the upgrade handoff
(`a_replaced_executable_is_noticed_mid_stream`, the executable-replacement
check), and a table with unpaired sets never written into. The layout and
the readers (`crates/manyfw-cli/src/nft_apply/tests_v2/docker_source.rs`):
two declarations before every rule, the accept emitted twice under one
comment, and the plan verification, the checkpoint grammar, the restore, and
the ownership check all requiring the complete symmetric pair
(`every_reader_requires_the_pair_to_be_complete_and_symmetric`). The firewall
capture (`crates/manyfw-linux/src/firewall/tests.rs`,
`owned_source_set_elements_are_volatile_and_nothing_else_is`: a ticking
`expires`, an added or an expired element is the same capture, while a
foreign table's identically named set, another set of ManyFW's table, the
declaration, and the rules are still compared; `crates/manyfw-cli/src/nft_apply/tests.rs`,
`a_capture_is_retried_a_bounded_number_of_times_and_never_used_inconsistent`:
three attempts, never an inconsistent one used, other failures not retried)
and `apply`'s bounded `Busy` retry (`retry_while_busy`). The command
(`docker_sync_requires_watch_and_the_enforcement_environment_and_has_no_flush`)
and the harness probe (`nft_probes_cover_the_constructs_each_stage_writes`:
the pair, the accept per set, timed adds, no delete) complete it.

The remaining paragraphs of this section list the coverage of the earlier
designs; the tests that named the removed flush, fallback, stop-hook, and
refresh behaviours were replaced by the ones above.

Local coverage for the stage-5 re-audit of 810b34b
(`crates/manyfw-cli/src/nft_apply/docker_sync/tests.rs`, `forward_check/tests.rs`,
`crates/manyfw-core/src/backend/docker_source/tests.rs`): the observation age
is read just before the batch (a 15 s record or listing delay adds nothing to
an initially empty set, an 8 s one leases to observation + 30 s);
`container:` targets resolve by ID, name and ID prefix, never by label, with a
paused intermediate node and an unplaced sharer withholding; an inspection
failure is `unknown` in `forward-check` for empty and filled sets and a refusal
in Apply, while proven drift stays drift; a watcher whose executable was
replaced returns non-zero without touching the sets (and the inode/` (deleted)`
check itself); the log shows the submitted batch.

Local coverage: planner (`crates/manyfw-core/src/backend/tests/docker_source.rs`
and the goldens `v2-docker-source-input-allow-default`,
`v2-docker-source-forward-deny-default`: INPUT to a host service, FORWARD to
a remote network and FORWARD plus INPUT to a locally delivered one; the set's
digest name; hand-built deny, reject, and container-to-container refusals;
host-network, stopped, unbridged, misaddressed, and partially observed
sources refused; unidentified containers keep blocking; a v1 label; forged
sets never converting; the conflict analysis reading the planned subnet as
the source, and decision 23, which of the other sources only the bridge zones
of the 2026-12-30 owner decision share), the shared sync
decision (`crates/manyfw-core/src/backend/docker_source/tests.rs`: replicas
admitted, other identities and stopped containers not, readdressing,
addresses outside the planned subnets or networks refused, a removed or
recreated network, a vanished bridge, unavailable Docker emptying the set),
the CLI layout (`crates/manyfw-cli/src/nft_apply/tests_v2/docker_source.rs`:
the set declared empty before its rules; the rule's subnet, set, and bridge;
elements excluded from the binding, the checkpoint, the restore, rollback's
classification, and the fingerprints, while a foreign set's elements still
count; set differences as ownership changes; the checkpoint grammar; typed
admission; Apply's live network revalidation, also without FORWARD rules),
docker-sync (the owner-decision coverage above replaces the earlier flush,
fallback, and refresh tests; the bridge, sharer, ID, zone-bound, namespace,
and evidence tests of the earlier audits remain, now asserting that the
renewal stops instead of the set being emptied: `a_docker_bridge_created_after_planning_stops_the_renewal`,
`a_sharer_appearing_after_apply_or_a_recreated_network_stops_the_renewal`,
`a_zone_forward_allow_keeps_its_pair_and_a_zone_naming_a_bridge_stops_its_renewal`,
`a_failed_inspection_stops_the_renewal_of_every_admission`), at
Apply's admission (`a_new_apply_refuses_a_new_bridge_a_changed_network_id_and_a_shared_namespace`),
in `forward-check` (`forward_check_reports_drift_for_a_new_bridge_a_sharer_and_a_recreated_network`,
`forward_check_verifies_the_exact_listing_it_reads_the_elements_from`,
`an_inspection_failure_is_unknown_to_forward_check_and_a_refusal_to_apply`:
`unknown` for a partial or unavailable Docker, for empty and filled sets), in
the planner (`a_shared_namespace_or_an_unobserved_network_id_refuses_the_source`,
`a_container_target_is_an_id_or_a_name_never_a_label_or_replica_key`,
`a_paused_intermediate_node_stays_in_the_namespace_graph`), on the real
capture with an earlier foreign accept hiding the new bridge from the
analysis
(`v2_a_new_bridge_with_an_earlier_foreign_accept_passes_the_analysis_but_not_the_inventory`),
the checkpoint grammar requiring the destination and the exclusion (or the
zone's exact output match) on both twins, with its removal fixtures refused by
validation and restore, interface-name set order normalized in the binding,
checkpoint, restore, fingerprints, and the pair's symmetry comparison, and a
pre-stage-5 snapshot not stale against live discovery
(`a_pre_stage_5_snapshot_is_not_stale_against_the_new_fields_unless_a_docker_source_uses_them`);
both forward output bounds through the planner, Apply, docker-sync, and
forward-check (`the_planned_forward_allows_yield_a_bound_in_their_own_form`,
`the_two_forward_output_bounds_are_checked_in_their_own_form`,
`a_new_apply_reads_a_zone_bound_and_refuses_an_unobserved_container`,
`forward_check_reads_both_output_bounds_in_their_own_form`); forward-check
needing complete evidence before in sync
(`forward_check_needs_complete_docker_evidence_before_it_reports_synced`); a
fresh bundle's network IDs changing only the input fingerprint
(`network_ids_change_the_input_fingerprint_and_nothing_emitted`), 
`manyfw confirm`'s bounded Busy retry
(`confirm_retries_a_busy_lock_for_a_bounded_time_and_never_past_the_deadline`),
instances with identity diagnostics not admitted
(`an_instance_with_an_identity_conflict_or_duplicate_diagnostic_is_not_admitted`),
`forward-check` reporting `drifted` for an address Docker does not justify,
and the stage-5 FORWARD exclusion (planner, typed admission, listing
verification, checkpoint grammar, the real captures),
`forward-check` never reporting `in_sync` for an unsynced or emptied set
(`forward_check_never_reports_in_sync_while_a_docker_source_set_is_unrenewed_or_unsynced`),
the real captures (`v2_docker_sources_on_the_real_captures`), Docker
discovery's attachments (`every_network_attachment_is_projected_published_or_not`),
the command's gate (`docker_sync_requires_watch_and_the_enforcement_environment_and_has_no_flush`),
and the harness probe and owned-table check (`nft_probes_cover_the_constructs_each_stage_writes`,
`an_unexpected_owned_object_is_refused`: only ManyFW's own `docker_src_*`
sets are accepted in `inet manyfw`).

Owned tables with `docker:` source sets are recovery semantics
`publication-v1+fence-v1+chains-v11`; `chains-v10` records (one set per
source), `chains-v9` records (the sets without
`flags timeout`), `chains-v8` records (1573ec9 and
09db78d, before the output-interface exclusion) and `chains-v7` records
(1664ae5, the stage-4 head) are not recovered automatically by this build,
and the stage 2 to 4 scenarios above must run again on this candidate (they
have since: [run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`).

## Issue #67: remote-management lockout protection (ADR-0007 section 2)

The `cargo` and `python3` rows are unit and fixture tests on injected `/proc`,
sock_diag, terminal and backend data. The rows that name `vps-host` scenarios
([#69](https://github.com/psousaj/manyfw/issues/69)) passed in
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d` and again in
[run 51688354305](#run-51688354305-0a5bf24-passed) on `0a5bf24`, in disposable
KVM guests only, not on a real host.

| Scenario | Status | Evidence |
| --- | --- | --- |
| New-connection simulation: first match, defaults, loopback per layout, ambiguous interface, ManyFW `dstnat`, listener cuts per family | Passed | `cargo test -p manyfw-core --locked --offline lockout` |
| Snapshot bound to the record; refused or altered sidecar; owner, link and mode checks; deadline passing during the guard; sidecar removal; failed snapshot rolls back | Passed | `cargo test -p manyfw-core --locked --offline transaction` |
| Management connection detection, listener scan errors, console device names | Passed | `cargo test -p manyfw-linux --locked --offline management` |
| Refusal, override, local hops, confirmation origin; simulator against the emitted v1 and v2 rules; `apply` and `confirm` wiring with a fake host and a real `FileStore` | Passed | `cargo test -p manyfw --locked --offline lockout` |
| A client only a local route delivers here is a local hop; unreadable local routes of its family refuse | Passed | `cargo test -p manyfw --locked --offline a_client_a_local_route_delivers_here_is_a_local_hop` |
| `confirm` whose write fails after the record was replaced reports uncertain durability, not a rollback | Passed | `cargo test -p manyfw-core --locked --offline not_synced_says_so`; `cargo test -p manyfw --locked --offline unsynced_confirmation` |
| A changed destination address, or a redirect with unknown ingress, is never accepted | Passed | `cargo test -p manyfw-core --locked --offline lockout`; `cargo test -p manyfw --locked --offline lockout_parity` |
| An interface's addresses keep the netlink dump's order | Passed | `cargo test -p manyfw-linux --locked --offline kernel_dump_order`; `cargo test -p manyfw --locked --offline dump_order` |
| A netlink dump marked interrupted, or without its `Done`, is not accepted | Passed | `cargo test -p manyfw-linux --locked --offline marked_interrupted` |
| Dry-run refusal before the change artifact, and the listener warning | Passed | `cargo test -p manyfw --locked --offline management` |
| KVM harness: confirmation over a second SSH connection, `--allow-management-change` in detached applies (offline contract only) | Passed | `python3 -B -m unittest discover -s tests/integration/kvm/evidence -p 'test_*.py'` |
| Detection over OpenSSH and Dropbear, through `sudo`, IPv4, IPv6, dual-stack, `ssh.socket` | Passed | KVM run 51643647738: `lockout_management_detected_through_sudo` (recorded `ssh.socket` and `ssh.service` active), `lockout_ipv6_management`, `lockout_dropbear_detection` |
| Confirm refused from the applying session, a ControlMaster session, `tmux`/`screen` and a local hop; accepted from a new connection; refusal leaves it pending until rollback | Passed | KVM run 51643647738: `lockout_confirm_same_session_refused`, `lockout_confirm_controlmaster_refused`, `lockout_confirm_tmux_refused`, `lockout_confirm_screen_refused`, `lockout_confirm_local_hop_refused`, `lockout_confirm_new_connection` |
| Lockout plan refused with ruleset unchanged and no record; override applies and the old session still cannot confirm | Passed | KVM run 51643647738: `lockout_plan_cut_refused`, `lockout_override_old_session_refused` |
| `--console` on `ttyS0`, `tty1`, `hvc`; refused over SSH and under `sudo` `use_pty` | Passed | KVM run 51643647738 (`console` job): `lockout_console_serial_confirm`, `lockout_console_tty1_confirm`, `lockout_console_hvc_confirm`, `lockout_console_over_ssh_refused` |
| Snapshot failure rolls back; tampered sidecar refuses | Passed | KVM run 51643647738: `lockout_snapshot_failure_rolls_back`, `lockout_tampered_snapshot_refused` |
| Simulator verdicts against real new connections (v1, v2, redirect, dnat, multi-homed), systemd and OpenRC | Passed | KVM run 51643647738: `lockout_simulator_redirect_port_kept`, `lockout_simulator_redirect_port_moved`, `lockout_simulator_dnat_local`, `lockout_simulator_dnat_diverted`, `lockout_simulator_multihomed` (Ubuntu, v2), `lockout_simulator_v1_pair` (v1, Ubuntu and OpenRC). On OpenRC only the v1 pair runs. `lockout_simulator_dnat_local` expected a refusal in that run; run 51688354305 accepted it without the override, and ran `lockout_simulator_dnat_no_listener`'s three verdicts |

## Issue #68: boot restore, enable/disable and status (unit fakes; KVM run 51643647738)

The `cargo` rows exercise no reboot, service manager or live firewall: they come
from fakes, a temporary directory and the embedded unit files. The cases that
need a booted guest are `vps-host` scenarios
([#69](https://github.com/psousaj/manyfw/issues/69)); they passed in
[run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d` and again in
[run 51688354305](#run-51688354305-0a5bf24-passed) on `0a5bf24`, in disposable
KVM guests only, not on a real host.

| Scenario | Status | Evidence |
| --- | --- | --- |
| Boot restore: exclusive create of the confirmed table, refusals, pending transaction left to recovery, Apply that never mutated failed first, held lock | Passed | `cargo test -p manyfw --locked --offline boot_restore` |
| Beside firewalld under systemd the restore waits for `RUNNING` or `FAILED` before admission (30 s in all) and otherwise refuses without mutating; a unit `deactivating` or with a job pending is looked at until it settles and refuses at the deadline, naming the state seen; one seen up or starting that then stops refuses, job pending or not; one first seen stopping, or down with a job pending, that ends down is left out; an answer without the `ActiveState` and `Job` lines refuses; no query with a pending transaction, without firewalld or under OpenRC; `status` grades the refusal; old records stay readable. Fake `systemctl`/`busctl`. **Run 51693426249 covered** only the wait that ends in `RUNNING`; run 51720893851 repeated it with the `Job` line required. **Neither covered** a stopping, restarting, `FAILED` or silent firewalld, the refusal of one that stops or the deadline text | Passed | `cargo test -p manyfw --locked --offline boot_restore`; `... a_bounded_query`; `... unreported_firewalld`; KVM run 51693426249: `manager_coexistence_survives_reboot` (`waited_ms` 173, restored), `manager_changed_after_apply` (205, refused); KVM run 51720893851: the same (289 and 299) |
| Confirmation order whatever the clock and file times say, earlier builds' records, altered or repeated numbers | Passed | `cargo test -p manyfw-core --locked --offline transaction::tests::boot` |
| Interrupted `Preflight`/`Checkpoint` records: failed only with the lock free; later states untouched | Passed | `cargo test -p manyfw-core --locked --offline transaction::tests::boot` |
| `enable`/`disable` steps, ownership of unit files, symlinks, the lock wait, the owned-table delete | Passed | `cargo test -p manyfw --locked --offline service`; `cargo test -p manyfw --locked --offline host_state` |
| `status` items and grading, including supervisor, `docker:` re-plan, evidence gaps and a superseded refused boot | Passed | `cargo test -p manyfw --locked --offline status` |
| Damaged confirmation stamps: superseded only by a later confirmation that saw them; repaired record; equal sequences; exhausted sequence | Passed | `cargo test -p manyfw-core --locked --offline transaction::tests::boot` |
| `enable` exits non-zero with `restore_blocker`, holds the lock from the pending check; `status` names the blocker and a not-enabled supervisor | Passed | `cargo test -p manyfw --locked --offline service`; `cargo test -p manyfw --locked --offline status`; `cargo test -p manyfw --locked --offline restore_order` |
| Every refusal the recovery storage decides (orphaned arm, order, missing fingerprint or checkpoint, other semantics, missing, truncated or altered artifact) is named by the verdict `enable` and `status` share with the boot restore, word for word and writing nothing; fresh storage and a superseded damaged record block nothing | Passed | `cargo test -p manyfw --locked --offline boot_restore`; `cargo test -p manyfw-core --locked --offline read_only_load` |
| Each blocker makes `enable` report `enabled_restore_blocked` (the process exits 1, run as a child against a fake host) and `status` degraded | Passed | `cargo test -p manyfw --locked --offline ends_the_process`; `cargo test -p manyfw --locked --offline boot_restore_refusal` |
| Malformed or mismatched arms of finished transactions do not block the restore, one that cannot be read refuses; the atomic writer survives leftovers and removes its own | Passed | `cargo test -p manyfw --locked --offline boot_restore` |
| A finished transaction's arm is kept until its record is synced; one that matches its record blocks nothing while kept | Passed | `cargo test -p manyfw --locked --offline arm_is_kept`; `cargo test -p manyfw --locked --offline kept_arm` |
| A repeated `confirm` syncs before reporting success; a stamped record that is not `Confirmed` leaves the order unknown until a later confirmation names it | Passed | `cargo test -p manyfw-core --locked --offline transaction::tests::boot` |
| The recovery worker's own pass fails unstarted records with a free lock only | Passed | `cargo test -p manyfw --locked --offline recovery_worker_pass` |
| Unit and OpenRC script contents and ordering | Passed | `cargo test -p manyfw --locked --offline --test packaging_units` |
| An unreadable or malformed recovery arm rolls back its own transaction and not the worker; another pending one is still rolled back; an arm removed since it was listed does nothing | Passed | `cargo test -p manyfw --locked --offline unreadable_recovery_arm` |
| The recovery supervisor is restarted without a limit (`StartLimitIntervalSec=0`, OpenRC `respawn_max=0`) | Passed | `cargo test -p manyfw --locked --offline restarted_without_a_limit` |
| `enable` promises no restore with nothing confirmed, and only usable stored records otherwise | Passed | `cargo test -p manyfw --locked --offline next_boot_can_restore` |
| A record others can read is restored and named by `status`, keeping its mode on read-only paths; one others can write is refused by the verdict and the boot restore | Passed | `cargo test -p manyfw --locked --offline by_others`; `... loose_record_modes`; `... without_repairing_permissions` |
| The supervisor probe drops only the child's stdout | Passed | `cargo test -p manyfw --locked --offline supervisor_probe` |
| An rtnetlink dump receive that times out is an interrupted dump (retried, then a failure) | Passed | `cargo test -p manyfw-linux --locked --offline times_out` |
| `enable` reports `restore_ordering_cycle` (exit 1) for a cycle naming the restore or the supervisor, in systemd 255's and 259's forms, including their jobs deleted along with the cycle's deleted job; such a job deleted for anything else, or to resolve conflicting jobs, reports `restore_job_dropped` (exit 1); docker-sync and foreign cycles only note it after bounded repeats, counting computed runs, and earlier runs' notes are kept beside a blocker; a later run that fails is named; a missing, slow, signalled or oversized `systemd-analyze`, or one that shows no computed transaction, only notes it, as does a `UnitPath` that cannot be read, is unusable or lacks `/run/systemd/generator`; a transaction without the restore or the supervisor notes that it will not (every run) or may not (some) run; without the restore the last note promises none; `verify` gets the `UnitPath` directories with no trailing colon; both commands inherit no `SYSTEMD_*` variable or `DBUS_SYSTEM_BUS_ADDRESS` and start in `/`; OpenRC runs none. Injected output. Runs 51683574382 and 51688354305 (systemd 255) showed `enable` missing the stock image's cycles. **Run 51693426249 covered** a `restore_ordering_cycle` report on the stock firewalld image, as root on 255, with the search path from `systemd-analyze unit-paths`. **Run 51720893851 covered** the same with the `UnitPath` source. **Neither covered** `restore_job_dropped`, the absence of either unit, the could-not-run paths or a failed later run | Passed | `cargo test -p manyfw --locked --offline service::`; KVM run 51693426249: `manager_stock_image_foreign_cycle` (the earlier path source); KVM run 51720893851: the same (`UnitPath`) |
| `docker:` source re-correlation proof: unchanged network at a new ifindex (IPv4, IPv6-only, dual-stack); refused for another ID, driver, bridge or subnets, a non-bridge link, a missing or duplicated gateway, incomplete observation, a default `bridge` with another ID; the new index then authoritative; missing evidence told from a mismatch | Passed | `cargo test -p manyfw-core --locked --offline docker_source` |
| After a reboot a dual-stack network the plan uses in one family (IPv4 or IPv6) is proven; a changed subnet of that family, or a gateway of either off the bridge, refuses | Passed | `cargo test -p manyfw-core --locked --offline used_by_one_family` |
| A network whose ID or list was not observed is a gap to the same-boot check, as to the proof; a mismatch elsewhere stays one | Passed | `cargo test -p manyfw-core --locked --offline unobserved_network` |
| A proven but unrecorded re-correlation is `unknown` to `status` and `forward-check`; a refused stored entry is never erased by another proof | Passed | `cargo test -p manyfw --locked --offline has_not_recorded`; `cargo test -p manyfw --locked --offline never_erased` |
| Recovery arm read errors wait for the confirmation deadline (also without a clock), malformed content does not; a rollback failure with a bad arm is reported once; a failed lookup is not a missing arm; a failed acknowledgement neither ends the pass nor blocks its retry | Passed | `cargo test -p manyfw --locked --offline arm_`; `cargo test -p manyfw --locked --offline failed_acknowledgement` |
| Boot of the Apply recorded by `confirm`; correlation record digest, ownership, mode, hard link and symlink refusals | Passed | `cargo test -p manyfw-core --locked --offline transaction` |
| docker-sync refills after a reboot and records first, idempotent; same-boot change, record of an earlier build, pending Apply, doubt, empty boot ID, unwritable or tampered record, entry disagreeing with the plan, damaged newer confirmation admit nothing; a deleted record keeps the accepted link while the watcher runs (a restarted one proves anew); a second network proven later | Passed | `cargo test -p manyfw --locked --offline docker_sync` |
| `forward-check` exemption and source networks under the same rule; unreadable evidence `unknown`, mismatch drift; `status` grading and detail | Passed | `cargo test -p manyfw --locked --offline reboot`; `cargo test -p manyfw --locked --offline status` |
| Reboot restore on Ubuntu 24.04, Debian 13 and Alpine | Passed | KVM run 51643647738: `boot_restore_after_reboot` (Ubuntu 24.04, Debian 13, Alpine; Debian 13 by the documented `docker0` branch), `boot_input_destination_cidr_after_reboot` (Ubuntu 24.04) |
| Ordering against nftables, netfilter-persistent, iptables, UFW and firewalld services at boot | Passed | KVM run 51643647738: `boot_ordering_no_cycle` (nftables) and `manager_boot_ordering_without_policy` (netfilter-persistent, UFW, firewalld, with no confirmed policy; harness stand-in units in place of the `iptables.service` and `ip6tables.service` aliases that Ubuntu's netfilter-persistent package creates, so real units of those names are not covered). It shows unit order only: for firewalld that is not the order of its rules (run 51683574382); run 51688354305 ran the restore's wait for `RUNNING` |
| Restore unit capabilities with iptables-nft and iptables-legacy | Passed | KVM run 51643647738: `boot_restore_iptables_capabilities` |
| Reboot with Docker in both firewall modes, `docker:` sources and changed bridge ifindex | Passed | KVM run 51643647738: `docker_published_allow_after_reboot` and `docker_source_refilled_after_reboot` (iptables and nftables modes), `docker_forward_default_after_reboot` (iptables and nftables modes), `docker_source_replan_after_recreate` (iptables mode only in that run; native nftables and Debian 13 passed in run 51688354305) |
| Reboot with NAT entries and changed host addresses | Passed | KVM run 51643647738: `boot_nat_restore_after_reboot`, `boot_nat_restore_after_address_change`; `boot_status_after_address_change` grades a changed address without a reboot |
| Reboot during preflight, checkpoint and a pending confirmation | Passed | KVM run 51643647738: `boot_unstarted_apply_does_not_block_restore` (Apply killed before its first change, then reboot), `boot_pending_reboot_recovery` |
| Boot refusals leave the host as found | Passed | KVM run 51643647738: `boot_refusal_foreign_table`, `boot_refusal_damaged_artifact` |
| `enable`/`disable` lifecycle on systemd and OpenRC; ruleset unchanged across `enable` | Passed | KVM run 51643647738: `boot_enable_is_read_only`, `boot_disable_removes_only_manyfw` |

## Issue #69: VPS-like host suite (`vps-host`)

**Accepted run: [run 51796052408](#run-51796052408-3921427-passed) on
`3921427`**, repeated in full by [run 52795346907](#run-52795346907-9297714-passed)
for v0.6.1 and, with one scenario more, by
[run 52877045829](#run-52877045829-98f21eb-passed) for v0.7.0: fifteen shards,
145 scenario records (147 for v0.7.0), all `Passed`. It repeated every scenario of
[run 51746310523](#run-51746310523-0aa7b87-passed),
[run 51720893851](#run-51720893851-5b307e3-passed),
[run 51688354305](#run-51688354305-0a5bf24-passed) and
[run 51693426249](#run-51693426249-bc0e849-passed), which most `Passed` rows
below cite. A run covers its own commit only, in KVM guests only. The earlier passed runs are 51635156964
(`1925010`) and [run 51643647738](#run-51643647738-c95d87d-passed) on `c95d87d`.
Runs [51608494230](#run-51608494230-611b47c-gate-failed),
[51624455707](#run-51624455707-82b23b4-gate-failed),
[51630276585](#run-51630276585-c2ef7d9-gate-failed) and
[51683574382](#run-51683574382-4380d0b-gate-failed) failed the gate. The offline
tests exercise only the plan, the records, the validator and the harness's
helpers against stand-ins.

Each shard runs on its own fresh guest built from a pinned image with
cloud-init, one NIC and SSH-only management through a forwarded port. ManyFW is
installed as `/usr/bin/manyfw` and set up with `manyfw enable`; the harness
removes its guest marker before the first scenario. The plan is
`tests/integration/kvm/lib/vps_host_shards.py`; the images are pinned in
`tests/integration/kvm/lib/images.env`. The Debian 13 image (kernel 6.12) is
`debian-13-genericcloud-amd64-20261217-2695.qcow2` from
`https://cloud.debian.org/images/cloud/trixie/20261217-2695/`, verified against
its pinned SHA-512 before every use.

| Shard | Guest and contents |
| --- | --- |
| `core` | Ubuntu 24.04, no foreign manager: remote-management lockout (#67), DHCPv6 under a deny default, the nft version gate, a killed confirm |
| `boot` | Ubuntu 24.04, no foreign manager: boot restore, lifecycle, status (#68), a destination-CIDR allow on INPUT across a reboot |
| `console` | Ubuntu 24.04 with a virtio console added: `confirm --console` on `ttyS0`, `tty1` and `hvc0`, refused over SSH and under `sudo` `use_pty` |
| `nat` | Ubuntu 24.04, no foreign manager: the lockout simulator against real connections (v2 and v1), NAT entries across reboots |
| `docker` | Ubuntu 24.04 with Docker Engine (iptables backend): published ports and FORWARD default deny, `docker:` sources (reboot, recreate, readdress, reuse, Docker stopped), docker-sync |
| `docker-nft` | Ubuntu 24.04 with Docker Engine's native nftables backend: published port and FORWARD default deny across a reboot, `docker:` sources (reboot, recreate, readdress, reuse, Docker stopped), `enable`/`disable` |
| `debian` | Debian 13 with Docker Engine: core lifecycle, kernel and nft versions, an IPv6 default route through a nexthop object, docker-sync's `create element`; then Docker switched to its native nftables backend for the `docker:` source recreate, readdress, reuse and Docker-stopped scenarios |
| `ufw` | Ubuntu 24.04 with UFW enabled, SSH and TCP 18080 allowed: lifecycle and boot ordering with no confirmed policy, then one-step Apply beside UFW's INPUT chain, its refusals, a later change of its rules and `disable`; the boot restore beside a deny that shadows an allow, alone and with an unread rule, and beside the deny defaults of both families of a UFW enabled after the Apply |
| `firewalld` | Ubuntu 24.04 with firewalld (SSH and TCP 18080 in the public zone), cloud-init disabled for later boots: the same; then the stock image, cloud-init enabled again, with its own ordering cycle |
| `persistent` | Ubuntu 24.04 with netfilter-persistent, saved INPUT rules (ACCEPT TCP 18080, DROP TCP 18081) and stand-in `iptables.service`/`ip6tables.service`: the same, with an IPv6 allow recorded and not judged |
| `iptables-services` | AlmaLinux 10.2 (dated vault image `AlmaLinux-10-GenericCloud-10.2-20261109.0`, pinned SHA-256), SELinux enforcing (asserted), the distribution's own `iptables.service`/`ip6tables.service` from `iptables-nft-services` with the `persistent` shard's saved IPv4 rules and none for IPv6: `enable`, Apply beside them, a reboot, `disable` |
| `fail2ban` | Ubuntu 24.04 with its own `fail2ban` package and sshd jail, no other manager: the distribution's ban action, then `iptables-multiport`, with real rules; bans while a confirmation is pending; the boot restore with fail2ban's table loaded before it (below) |
| `fail2ban-pending` | The same guest as `fail2ban`: bans that add rules, a chain or a table while a confirmation is pending, and a foreign `accept` as the control (below). Its own shard because `fail2ban` has no deadline room left |
| `openrc` | Alpine/OpenRC, no foreign manager and no iptables frontend (asserted): lifecycle, lockout (the v1 simulator pair included) and reboot |
| `openrc-nat` | The same guest: the simulator against real connections for a `redirect` that keeps the port, one that moves it, and a `dnat` of SSH to another local address. Its own shard because `openrc` has no deadline room left |

Every scenario writes one record, `records/<scenario>.json`, with the checks
that held and the SHA-256 of the foreign firewall state (everything but
`inet manyfw`) before and after it. A scenario is `Passed` only with at least
one check and identical foreign state; across a reboot the order of rules
within a chain is not compared. `evidence/issue69-acceptance.py` accepts the
suite only with every shard from one clean commit, one binary per target and
each guest destroyed. Every scenario is required. The one exception:
`lockout_dhcpv6_under_deny` may be `NotApplicable` only when the guest's
repositories offer no `dnsmasq-base` or `isc-dhcp-client` package, and the
validator accepts no other recorded reason. Each shard also records
the guest's routes, nexthops, rules, addresses and `manyfw discover` output
after provisioning and after each failed scenario, which gates nothing.

On a host where another manager owns an INPUT base chain (UFW, firewalld,
netfilter-persistent with saved rules), one-step Apply stands beside it only on
the conditions of the [security model](SECURITY.md) and the
[CLI contract](SPECIFICATION.md#cli-contract) (owner decision, 2026-12-24,
ADR-0007): the `manager_*` scenarios cover ADR-0007 section 6's UFW and
firewalld variants as **coexistence**; they passed in
[run 51688354305](#run-51688354305-0a5bf24-passed). The harness source's SSH is
accepted by every manager, and each accepts TCP 18080, which no policy here
allows, and drops TCP 18081. Probes of 18080 come from the client namespace.

| Scenario | What it requires |
| --- | --- |
| `manager_apply_beside_manager` | 18080 reachable before Apply; the dry run `would_apply` with the notice naming the manager and saying a deny default closes its ports, and Apply prints it as `warning:`; confirm over a new connection; then 18080 dropped, SSH accepted, the manager's rules unchanged, `status` `healthy` |
| `manager_coexistence_survives_reboot` | the same Apply, then a reboot: the restore `restored` the same table after the manager with no warning of a shadowed allow, no ordering cycle of ManyFW's, 18080 still dropped, SSH accepted, `healthy` |
| `manager_shadowed_allow_refused` | an allow of 18081 refused (dry run and Apply) as `conflicts with` or `may conflict with`, with no ownership reason; no transaction, record or table, ruleset byte-identical |
| `manager_unread_rule_refused` | a rule with xtables `recent`, added through the manager (`ufw limit 2222/tcp`, a firewalld direct rule, an iptables rule saved by netfilter-persistent): refused with `statements this analysis cannot read`, nothing changed; removed, the policy applies |
| `manager_changed_after_apply` | with a confirmed policy, the same rule added: `status` `degraded` with `conflicts: refused` and the next boot's restore `would refuse to restore it`; after a reboot the restore `refused`, no ManyFW table, the manager active with the rules it had; removed, Apply and confirm return `healthy` |
| `manager_ipv6_allow_refused` (ufw, firewalld) | the SSH allow plus an IPv6 SSH allow refused as a (possible) conflict; the diagnostic is recorded |
| `manager_ufw_boot_restore_shadowed_allow` (ufw) | with an any-source SSH allow confirmed and `healthy`, `ufw insert 1 deny from 203.0.113.9`: `status` `degraded` with `conflicts: refused`, saying that the next boot's restore would restore the policy with a warning; after a reboot the restore `restored` the same table and records and warns that `vps-anywhere` is shadowed, 18080 (allowed by UFW, not by ManyFW) is dropped, SSH works, `status` stays `degraded` and `refused` with `boot_restore: restored_with_shadowed_allows`, UFW's rules unchanged; the deny deleted, `healthy` with `boot_restore` still saying so |
| `manager_ufw_boot_restore_shadowed_and_unread_refused` (ufw) | the same deny plus the `recent` rule: `status` says the next boot's restore would refuse to restore it; after a reboot the restore `refused` with `statements this analysis cannot read` and no `shadowed_allows`, no ManyFW table, UFW's rules unchanged, SSH works |
| `manager_ufw_boot_restore_shadowed_dualstack` (ufw) | UFW disabled and the guest rebooted, so that no `ip filter` or `ip6 filter` table is left: SSH from the harness source and TCP 18082, which UFW never opens, from `any` (both families) confirmed and `healthy`. Then UFW enabled, SSH allowed first, `IPV6=yes`, deny incoming; both INPUT chains must drop by default, or the test bed changed. `status` `degraded` with `conflicts: refused`, saying the next boot's restore would restore the policy with a warning; after a reboot the restore `restored` the same table and records and warns that `vps-dual` alone is shadowed, 18080 is dropped, SSH works, `status` `degraded` with `boot_restore: restored_with_shadowed_allows`, UFW's rules unchanged |
| `manager_ipv6_allow_observed` (persistent) | the same policy's dry run: the outcome is recorded and not judged (the product did not test it), and nothing changes |
| `manager_disable_after_coexistence` | `disable` removes only ManyFW's units and table: the ruleset is byte-identical to the one before Apply and 18080 is reachable again |

The other `manager_*` scenarios apply nothing: `enable`
leaves the ruleset byte-identical; after a reboot the restore runs after the manager, finds no
confirmed plan (`status` says `no_confirmed_plan`) and leaves the ruleset as it
was before `enable`; `disable` removes only ManyFW's units.

The `fail2ban` shard loads the distribution's sshd jail and bans the
documentation address `203.0.113.9`; the harness's source is in the jail's
`ignoreip`. `fail2ban_default_action` keeps the distribution's ban action, which
must be nftables (a named set in `inet f2b-table`), and
`fail2ban_iptables_action` sets `iptables-multiport`. Both start from a confirmed
allow of SSH from the harness source, start fail2ban, and then take the same
phases: before any ban, banned, after a reboot with a remembered ban, after
`unbanip`, and after a ban of 15 s expired. Every phase saves the real ruleset
(`nft -s`, `nft --json`, `iptables-save`, jail status) and dry-runs two policies:
an SSH allow from `0.0.0.0/0` and one from the harness source only. Before the
first ban the scenario also plans a bound bundle of each policy, bans, and then
applies them.

The expected results are those of the owner's decision to read foreign named set
elements, and [run 51746310523](#run-51746310523-0aa7b87-passed) met them. Run 51720893851,
before it, saw the `nftables` action refuse both allows from the first ban on,
also after `unbanip` and after expiry ([below](#run-51720893851-5b307e3-passed)).

| Gated | Recorded and not judged |
| --- | --- |
| while an address is banned, the allow from anywhere is refused (dry run and Apply), nothing written; with the `nftables` action as a definite `conflicts with` | whether fail2ban has a chain before any ban; the jail's default action and version |
| in every phase the allow from the harness source applies, and `status` is `healthy` with `conflicts: clear`; with no ban the allow from anywhere applies too | |
| with the `nftables` action the conflict names the set and the address: `(source address in set addr-set-sshd, for example 203.0.113.9)` | |
| planned before the ban, applied after it: the allow from anywhere is refused as that conflict and writes nothing; the harness-only bundle applies and confirms | |
| after the reboot the restore `restored` the confirmed table, records no `shadowed_allows` and warns of none | its start time against fail2ban's, and whether the ban came back |
| Apply and `disable` leave fail2ban's rules unchanged; the harness source can always open a new SSH connection | |

`fail2ban_confirm_window`, without a reboot, changes foreign sets while a
confirmation is pending, with the `nftables` action. Each case takes an Apply,
the change, and a `confirm` over a new connection, and neither Apply nor
`confirm` may change foreign state.

| While pending | Required |
| --- | --- |
| harness-only allow, with `203.0.113.9` already banned: a ban of `198.51.100.23`, then, in another Apply, its unban | confirmed, the table in the kernel, `healthy` |
| allow from anywhere, the set empty: a ban of `203.0.113.9` | `confirm` refused, not for the deadline (the diagnostic is recorded); the transaction `rolled_back`, the previously confirmed table back and still the confirmed one, `healthy`, SSH works |
| harness-only allow beside the harness's own `flags timeout` set holding `203.0.113.50` with `timeout 1h` in a drop of port 22 at priority 0: at least 3 s of the element's timeout pass | confirmed and `healthy` |

The `fail2ban-pending` shard changes more than elements while a confirmation is
pending. A change made only of objects that can only drop or reject (rules,
chains holding only those and `return`, jumps to them, plain sets, and a table
and accept-policy filter base chain holding nothing else) is judged by the live
admission; any other foreign change rolls back. Each window is an Apply, the
change and a `confirm` over a new connection, from a confirmed allow of SSH from
the harness source; neither Apply, `confirm` nor a rollback may change foreign
state. Each scenario first asserts that the table its change creates is absent,
and after the change that the ban made it; a failure of either is a changed test
bed, not a product result.

| Scenario | While pending | Required |
| --- | --- | --- |
| `fail2ban_pending_new_table` | harness-only allow, the `nftables` action, no `inet f2b-table`: the first ban of `203.0.113.9` creates the table, its set, chain and rule | confirmed and `healthy` |
| `fail2ban_pending_iptables_bans` | harness-only allow, `iptables-multiport`, no `ip filter` table: the first ban (chain, jump, reject), then in another Apply a ban of `198.51.100.23`, then in a third its unban | each confirmed and `healthy` |
| `fail2ban_pending_ban_reaches_allow` | allow from anywhere, `iptables-multiport`, no `ip filter` table: the first ban of `203.0.113.9` | `confirm` refused as a (possible) conflict of `vps-anywhere`, `rolled_back`, the previous confirmed table back, `healthy` (also after the unban), SSH works |
| `fail2ban_pending_foreign_accept` | harness-only allow: a table of the harness's own with one `accept` of `203.0.113.9` on an accept-policy INPUT chain | `confirm` refused as `ownership changed outside the transaction` with no conflict, `rolled_back` to the previous table, although a dry run of the same policy beside that table `would_apply` |

`boot_status_ssh_port_closed` (`boot`) confirms an allow of port 22 from the
harness and then adds an SSH listener on port 2222, which no rule allows: first
an `sshd` of its own, then `ssh.socket` with a further `ListenStream`, the
service restarted so that `sshd` holds both sockets. Each time an SSH greeting
is read on 2222 from the guest itself, a connection from the client namespace is
dropped, a new connection to 22 works, `status` stays `healthy` (exit 0) and its
`ssh_access` is `closed_by_policy` with one detail, that of `0.0.0.0:2222` over
IPv4: nothing of port 22, whose `[::]` listener serves only the family the
policy has no allow for. Without the extra listener `ssh_access` is `none` with
no details. The expected item is defined in one place (`ssh_port_noted`,
`lib/vps-boot.sh`). The `ssh.socket` drop-in is a runtime one (`/run`), and the
runner restores the socket after a scenario that failed before doing so, or
stops the shard. A port held by systemd alone, before `sshd` first starts, is
not exercised.

`fail2ban_boot_restore_shadowed_allow` puts fail2ban's rules in the kernel
before the restore, which the shard's start order never does: it saves
`inet f2b-table` as the distribution's action made it with the ban, stops
fail2ban, confirms the allow from anywhere, and has the harness's boot-state
unit load that table before `manyfw-restore.service` (asserted from the unit
times). After the reboot the restore must be `restored` with the shadow
recorded and warned (below), a port no rule allows must be dropped and SSH must
work. `status` must be `degraded` with `conflicts: refused` naming the set and
the address, and `boot_restore: restored_with_shadowed_allows` with that
finding; the table must be as before. With it removed, `status` must be
`healthy` with `conflicts: clear` while `boot_restore` still says
`restored_with_shadowed_allows`, with what was shadowed as `at boot:`.

A restore beside a shadowed allow is read as
[the CLI contract](SPECIFICATION.md#cli-contract) records it, by the helpers in
`lib/vps-boot.sh`: `boot-restore.json` keeps `status: restored`; its
`shadowed_allows` holds `vps-anywhere` alone, with the finding; its `detail`
and the restore unit's journal carry `WARNING: foreign rules drop or reject
traffic that these allow rules accept: vps-anywhere.` A boot restore that
shadows nothing, a refusal included, has no `shadowed_allows`. A policy with
NAT entries beside a shadowed allow, which must refuse, is not exercised in a
guest.

`manager_boot_ordering_without_policy`, `manager_coexistence_survives_reboot`
and the other boot-order checks compare unit times. `ufw.service` and
`netfilter-persistent.service` are oneshot units, active once their rules are
loaded. `firewalld.service` is `Type=dbus`: it is active once firewalld has its
bus name, which it takes before loading its rules, so for firewalld unit order
does **not** show that the rules preceded the restore. The coexistence and
changed-rules scenarios keep the journals of the restore and the manager of that
boot (`*-restore-order.txt`) and judge nothing from them; the refusal of
`manager_changed_after_apply` is what shows that the restore saw the whole
ruleset.

The unread rule of netfilter-persistent is removed by its position in
`iptables -S` and `ip6tables -S`, every copy, then saved.

`boot_ordering_no_cycle` and `manager_boot_ordering_without_policy` reboot once
with everything installed and no ManyFW unit, before `enable`, and keep that
boot's journal. After the next boot, an ordering-cycle line naming a `manyfw-`
unit fails the scenario, and so does a cycle whose member jobs or deleted jobs
differ from every cycle of the earlier boot (`lib/ordering-cycles.py`). A cycle
that was there before is recorded in the scenario's details. Any cycle that
`systemd-analyze verify` reports fails as before. OpenRC has no such comparison:
any dependency cycle in `rc.log` fails.

The stock Ubuntu 24.04 cloud image with firewalld has an ordering cycle of its
own, broken by deleting a job that varies by boot. The `firewalld` shard
therefore disables cloud-init after provisioning (`/etc/cloud/cloud-init.disabled`),
reboots, and fails provisioning if that boot logs any cycle or does not start
firewalld; `manager_boot_ordering_without_policy` requires the same of its
earlier boot. The last scenario, `manager_stock_image_foreign_cycle`, enables
cloud-init again and reboots after `enable`: if systemd deleted
`manyfw-restore.service`, `status` must say `boot_restore: not_run_this_boot`;
otherwise the restore must have run and found nothing. The image's ordering
graph has that cycle at every boot, so the scenario judges `enable` against it
and not against the job systemd happens to delete. The boot before `enable` must
log an ordering cycle; one that does not is a changed test bed
(`stock_image_has_no_cycle`) and fails. `enable` must then say one of two
things: `restore_ordering_cycle` (exit 1, status `enabled_restore_blocked`, the
units installed and enabled, members naming a ManyFW unit and at least one of
`cloud-init.service`, `dbus.service`, `firewalld.service`, `network-pre.target`,
`sysinit.target`, `systemd-networkd-wait-online.service` and
`systemd-networkd.service`); or a cycle between other units (exit 0). Its check
works on this image (run 51693426249), so one that could not run fails as
`enable_check_could_not_run`, and `restore_job_dropped` fails by that name as a
finding. Exit 0 with neither of the two answers fails as
`enable_missed_cycle`, whatever the next boot logs. When the next boot logs a
cycle in which `manyfw-restore.service` or `manyfw-recovery.service` is a member,
the search start or the deleted job, a cycle between other units is not enough,
and a reported cycle must share that ManyFW unit and another unit with it. A
report followed by a boot with no such cycle passes and is recorded as
`enable_reported_cycle_boot_had_none`. The note that the boot transaction does
not include `manyfw-restore.service` is recorded and is neither of the two. The
scenario also records the cycle
lines, what `systemctl show` answers for firewalld's `ActiveState` and `Job` and
for `UnitPath` (raw, gating nothing; the shard records the same after
provisioning), which branch ran and whether firewalld started. With no confirmed policy
the overall status is `no_confirmed_plan` in both branches, so only the
`boot_restore` item tells them apart.

The job deleted to break that cycle can also be one SSH needs, so that a boot
brings no SSH (run 51732705301: `ssh.socket`). Only this scenario's two resets
allow that, and only when the serial log of that boot alone shows systemd
deleting `ssh.socket`, `ssh.service`, `systemd-networkd.service` or `.socket`,
`systemd-user-sessions.service`, `sockets.target`, `basic.target` or
`sysinit.target` to break an ordering cycle. The boot is recorded as
`boot_without_ssh_after_cycle`, with the jobs, the ManyFW units on that cycle and
whether it closes through `firewalld.service`, and the guest is reset again, four
boots in all at most. Any other boot without SSH fails as for every reboot, as
does a fourth such boot. After `enable` each such boot is judged like the next
boot above, so one `enable` did not report fails as `enable_missed_cycle`. The
scenario judges the first boot that answers; a `boot-restore.json` of a boot
without SSH, whose restore ran, is accepted beside a restore deleted on the
judged one. At CI's time scale 3 a boot without SSH is given up after 240 s
(any other after the usual 450 s), which adds at most 30 minutes to the shard's
job of 60.

`boot_encapsulated_route` adds a foreign INPUT drop for `198.51.100.5` port 22
beside a confirmed SSH allow (`status` must stay `healthy`: this host does not
hold that address), then `ip route add 198.51.100.0/24 encap ip` through an
external-mode VXLAN device of its own. `status` must then say `conflicts:
unknown`, naming the prefix as one that cannot be told, and `unknown` overall.
With the drop removed and the route kept, the dry run and Apply must be refused
by the planner (`host routes observation is incomplete or unavailable`, naming
the prefix) with nothing changed; what `status` says then is recorded. With the
route removed `status` must be `healthy` and the dry run `would_apply`. The
route never covers the harness's address. A `dnat` target or a destination
network in the prefix, an encapsulated default route, `seg6` and MPLS
encapsulation, and a boot with such a route are not exercised.

`boot_restore_after_reboot` requires a `healthy` status after the reboot, in a
Docker guest too: Docker's bridges are exempted by name form, so a `docker0`
that the reboot renumbered is no drift. Runs up to 52795346907 accepted a
`degraded` status for that one item; the scenario with the exception removed
has not run in KVM.

`debian_kernel_and_nft_versions` also fails unless the IPv6 default route
carries a nexthop ID (`nhid`), so the shard keeps covering that host shape. The
guest session fails when `manyfw apply` writes anything but one JSON document to
stdout.

The `docker_source_*` scenarios record, without gating on it, whether Docker's
default `bridge` network keeps its ID across a daemon restart and a reboot.
They use a policy with no FORWARD default deny: with one, an exempted
non-source bridge whose ifindex changed keeps `status` degraded until a new
plan.

`lockout_dhcpv6_under_deny` needs nothing from the outer network. A network
namespace on a veth pair is the upstream link: `dnsmasq` serves stateful DHCPv6
there and `dhclient -6` on the host end runs Solicit to Reply, so the server
answers from a link-local address, udp/547 to udp/546. With no ManyFW table the
exchange must complete and four probe datagrams from the namespace must arrive
(a test bed that does not work fails the scenario). Under a confirmed deny
default with no DHCPv6 rule in the policy, the table must hold exactly
`ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`, a new exchange must
complete, and of the probes only the link-local 547 to 546 one may arrive:
another destination port, another source port and a global source are dropped.
Ubuntu's `dhclient` script flushes the permanent global addresses of its
interface before an exchange, so the global destination is added for the probes
and removed after them. Each probe requires that destination to be usable, the
receiver to be listening and the namespace to resolve the address anew; a bed
that fails one says `test bed`, and only a datagram's verdict is judged of the
product. The namespace, the veth pair and the lease files are then removed. It covers
DHCPv6 replies on a test link, not SLAAC, prefix delegation, a renewal by the
image's own network manager, or an Alpine or Debian guest.

`docker_source_dualstack_refilled_after_reboot` gives the source network an
IPv4 and an IPv6 subnet, under the same IPv4-only rules, and reboots with a
shifted bridge ifindex: docker-sync must refill the set with the IPv4 address,
`status` must name the re-correlation and be `healthy`, and the confirmed
transaction must still be the one made before the reboot. The sets' elements
are recorded. It does not cover a rule that uses IPv6, a changed subnet, or the
native nftables backend.

`docker_source_readdress_and_reuse` removes the source container, waits for its
address to expire, then starts another container (not a source) at that address
and recreates the source at another one. The old address must stay out of the set
for 40 s (longer than a lease) and be denied, the new one admitted. The reuse
comes after the expiry on purpose: SECURITY documents that an address taken
within a lease is admitted.

`docker_source_daemon_stop` stops `docker.socket` and `docker.service` with
Docker's `live-restore` on (restored by the scenario's cleanup), so the source
container keeps running. As SPECIFICATION and SECURITY document, docker-sync
renews and deletes nothing: the sets must empty on their own, the container must
then be denied by a drop, `status` must report `docker_sync: unknown` and overall
`unknown` with a non-zero exit, and docker-sync must stay active. With Docker
started again the sets are filled, the container is admitted and `status` is
`healthy`. It does not measure the lease (production-recovery's
`v2_docker_source_service_kill_expires` does).

`docker_sync_busy_collection` and `debian_docker_source_create_element` read
docker-sync's journal only from a cursor taken before the scenario's own Apply:
the journal of the boot also holds earlier scenarios', and the collections made
while their cleanup restarted Docker. The 3000 ms margin is unchanged.

`debian_docker_nftables_backend` removes ManyFW and the containers, switches the
Debian guest's Docker to the native nftables backend with a reboot and requires
Docker's `docker-bridges` table; the three `docker_source_*` scenarios after it
run on that backend.

`docker_forward_default_after_reboot` allows one of two published ports under
the FORWARD default deny and, before and after a reboot, requires the allowed
one to answer the client namespace, the other one not to, and container egress
and container-to-container traffic to work. `lockout_simulator_v1_pair`
applies a plan that keeps a management peer and one that cuts it: the dry run's
verdict must equal what a new connection from that peer gets, the cutting plan
must be refused without `--allow-management-change`, and with it a verdict
counts only while the drop rule stays listed.

`lockout_simulator_dnat_local` dnats SSH to another address this host holds.
The simulator reads the listening sockets and SSH listens on the wildcard, so
the dry run must judge a new connection accepted and say nothing `not known`,
Apply must succeed without the override, and a new connection to the dialled
address must be accepted and confirm the transaction.

`lockout_simulator_dnat_no_listener` needs an address with no listener, which
the system's SSH (listening everywhere) does not leave on port 22. It starts a
second sshd on 198.18.51.1:2200 alone and leaves the system's SSH untouched.
The client's connections to it are dnatted to the guest's primary address, port
2200. As in `dnat_local`, the NAT policy has no allow for that traffic: the
derived accept admits it, and the planner refuses an allow of `host:self` beside
its own `dnat` as a conflict. The control, with an allow and no NAT entry, must
be judged accepted. With the NAT entry the dry run must be refused with
`nothing listens on <address>:2200`, and Apply without the override refused with
no transaction, record, table or ruleset change. With a listener of its own on
that address the dry run must still refuse (`a different listening socket than
the one serving 198.18.51.1:2200 may answer on <address>:2200`). With the second
sshd restarted on the one wildcard socket `0.0.0.0:2200`, which serves both
addresses, the same plan must be judged accepted. The override and the delivered
connection are not exercised.

`manyfw enable` samples `systemd-analyze verify default.target` for a boot
ordering cycle through ManyFW's units (#68). Every systemd guest's `enable` in
this suite, the stock-image scenario apart, must report neither
`restore_ordering_cycle` nor `restore_job_dropped`, no note that the boot
transaction does not include `manyfw-restore.service`, and no check that could
not run; a cycle between other units is recorded in the scenario's details.
OpenRC has no such check.

The worst-case sum of confirmation deadlines (every Apply's `--timeout`) stays
under 30 minutes in every shard, within the 60-minute job limit: `core` 29.5,
`boot` 28, `nat` 25, `openrc` 23.75, `debian` 21.75, `console` 17.5, `docker`
17, `ufw` 16.5, `docker-nft` 13.5, `firewalld` 12, `fail2ban` 28,
`fail2ban-pending` 16.5, `persistent` 11, `openrc-nat` 10.5, and
`iptables-services` 4.5.

| Scenario | Shards | Status | Evidence |
| --- | --- | --- | --- |
| `boot_disable_removes_only_manyfw` | boot, console, nat, docker, docker-nft, debian, fail2ban, fail2ban-pending, openrc, openrc-nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed`; on `fail2ban` and `openrc-nat`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed); on `fail2ban-pending`, added after it: [run 51796052408](#run-51796052408-3921427-passed) |
| `boot_enable_is_read_only` | boot, console, nat, docker, docker-nft, debian, fail2ban, fail2ban-pending, openrc, openrc-nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed`; on `fail2ban` and `openrc-nat`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed); on `fail2ban-pending`, added after it: [run 51796052408](#run-51796052408-3921427-passed) |
| `boot_encapsulated_route` | boot | Passed | [run 51720893851](#run-51720893851-5b307e3-passed): record `Passed` |
| `boot_input_destination_cidr_after_reboot` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_nat_restore_after_address_change` | nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_nat_restore_after_reboot` | nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_ordering_no_cycle` | boot, debian, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `boot_pending_reboot_recovery` | boot, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `boot_refusal_damaged_artifact` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_refusal_foreign_table` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_restore_after_reboot` | boot, debian, openrc | Passed | [run 52877045829](#run-52877045829-98f21eb-passed): every listed shard's record is `Passed`; it requires `healthy` for a renumbered `docker0`, which earlier runs accepted as `degraded` |
| `boot_restore_iptables_capabilities` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_status_after_address_change` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_status_after_flush` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `boot_status_ssh_port_closed` | boot | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed` |
| `boot_unstarted_apply_does_not_block_restore` | boot | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `debian_docker_nftables_backend` | debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `debian_docker_source_create_element` | debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `debian_kernel_and_nft_versions` | debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `docker_forward_default_after_reboot` | docker, docker-nft | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_published_intent_without_reapply` | docker, docker-nft | Passed | [run 52877045829](#run-52877045829-98f21eb-passed): every listed shard's record is `Passed`; one Apply and confirm (naming the public ports 80, 81 and 443), a TCP and a UDP service for the allowed source only over IPv4 and IPv6, a container refused a host port no rule names, a proxy on 80 and 443 that answers every source and moves to another network, an internal network without egress, a paused and resumed container, new default-named dual-stack networks and services on new ports, a removed and recreated network, a Docker restart, a reboot, a foreign translation and a bridge that is not Docker's reported as drift and then removed, and host programs on freed ports over IPv4 and IPv6; `forward-check` in_sync, `status` healthy and the confirmed transaction unchanged, with no further ManyFW command |
| `docker_published_allow_after_reboot` | docker, docker-nft | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_source_daemon_stop` | docker, docker-nft, debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_source_dualstack_refilled_after_reboot` | docker | Passed | [run 51720893851](#run-51720893851-5b307e3-passed): record `Passed` |
| `docker_source_readdress_and_reuse` | docker, docker-nft, debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_source_refilled_after_reboot` | docker, docker-nft | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_source_replan_after_recreate` | docker, docker-nft, debian | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `docker_sync_busy_collection` | docker | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `fail2ban_boot_restore_shadowed_allow` | fail2ban | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed` |
| `fail2ban_confirm_window` | fail2ban | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed`, foreign state unchanged by the rollback included |
| `fail2ban_default_action` | fail2ban | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed`, under the gates above |
| `fail2ban_iptables_action` | fail2ban | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed`, under the gates above |
| `fail2ban_pending_ban_reaches_allow` | fail2ban-pending | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed` |
| `fail2ban_pending_foreign_accept` | fail2ban-pending | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed` |
| `fail2ban_pending_iptables_bans` | fail2ban-pending | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed` |
| `fail2ban_pending_new_table` | fail2ban-pending | Passed | [run 51796052408](#run-51796052408-3921427-passed): record `Passed` |
| `lockout_confirm_controlmaster_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_confirm_local_hop_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_confirm_new_connection` | core, debian, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `lockout_confirm_same_session_refused` | core, debian, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `lockout_confirm_screen_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_confirm_sigkill_keeps_pending` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_confirm_tmux_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_console_hvc_confirm` | console | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_console_over_ssh_refused` | console | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_console_serial_confirm` | console | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_console_tty1_confirm` | console | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_dhcpv6_under_deny` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed`; not `NotApplicable`: the exchange completed under the deny default |
| `lockout_dropbear_detection` | openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_ipv6_management` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_management_detected_through_sudo` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_nft_older_than_minimum_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_override_old_session_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_plan_cut_refused` | core, debian, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `lockout_simulator_dnat_diverted` | nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_simulator_dnat_local` | nat, openrc-nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed`; accepted without the override; on `openrc-nat`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `lockout_simulator_dnat_no_listener` | nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_simulator_multihomed` | nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_simulator_redirect_port_kept` | nat, openrc-nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed`; on `openrc-nat`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `lockout_simulator_redirect_port_moved` | nat, openrc-nat | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed`; on `openrc-nat`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `lockout_simulator_v1_pair` | nat, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `lockout_snapshot_failure_rolls_back` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_tampered_snapshot_refused` | core | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed` |
| `lockout_timeout_rollback_restores_ssh` | core, debian, openrc | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_apply_beside_manager` | ufw, firewalld, persistent, iptables-services | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed`; on `iptables-services`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `manager_changed_after_apply` | ufw, firewalld, persistent | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): every listed shard's record is `Passed`, the forecast of `status` included |
| `manager_coexistence_survives_reboot` | ufw, firewalld, persistent, iptables-services | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): every listed shard's record is `Passed`, with no warning of a shadowed allow |
| `manager_disable_after_coexistence` | ufw, firewalld, persistent, iptables-services | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed`; on `iptables-services`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `manager_ipv6_allow_observed` | persistent | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): record `Passed`; observed: the dry run says `would_apply` (no saved IPv6 rules) |
| `manager_ipv6_allow_refused` | ufw, firewalld | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_shadowed_allow_refused` | ufw, firewalld, persistent | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_ufw_boot_restore_shadowed_allow` | ufw | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed` |
| `manager_ufw_boot_restore_shadowed_and_unread_refused` | ufw | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed` |
| `manager_ufw_boot_restore_shadowed_dualstack` | ufw | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed` |
| `manager_unread_rule_refused` | ufw, firewalld, persistent | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_boot_ordering_without_policy` | ufw, firewalld, persistent | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_disable_without_policy` | ufw, firewalld, persistent | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed` |
| `manager_enable_without_policy` | ufw, firewalld, persistent, iptables-services | Passed | [run 51688354305](#run-51688354305-0a5bf24-passed): every listed shard's record is `Passed`; on `iptables-services`, added after it: [run 51720893851](#run-51720893851-5b307e3-passed) |
| `manager_stock_image_foreign_cycle` | firewalld | Passed | [run 51746310523](#run-51746310523-0aa7b87-passed): record `Passed`; `enable` reported the cycle (`restore_ordering_cycle`, exit 1), and the boot after it kept SSH, so the extra reset was not needed. In run 51732705301 that boot had no SSH |

Not covered by this suite, and still open:

- The lockout simulator on OpenRC beyond the v1 pair and `openrc-nat`'s three
  cases, which have no result yet: the multi-homed, diverted-`dnat` and
  no-listener cases run on Ubuntu only.
- The netfilter-persistent aliases as booted: on Ubuntu 24.04 they are its own
  unit, and the `persistent` shard replaces them with stand-ins.
- Real `iptables.service`/`ip6tables.service` beyond `iptables-services`'s four
  scenarios, and with no result yet: the package's default rules (a catch-all
  REJECT, `-m state`), saved IPv6 rules, refusals, a later change of the rules,
  RHEL 9 and other RHEL-family distributions.
- Beside UFW, firewalld or netfilter-persistent: a rollback at the deadline, a
  lockout refusal and Docker beside those managers are not covered, nor are an
  early (at or before -300) foreign chain, a change between planning and Apply,
  a firewalld that does not reach `RUNNING`, or a restart of the manager after
  the restore (unit evidence only, where there is any).
- fail2ban with another firewall manager or with Docker, its `allports` and
  other ban actions, bans of IPv6 addresses, and a policy that allows a port no
  jail watches.
- netfilter-persistent with saved IPv6 rules: the guest saves none, so its IPv6
  observation says nothing of a host that has them.
- A published port and the FORWARD default on Debian's native nftables backend.
- A `dnat` to an address with no listener is judged on a second sshd's port
  2200 only, not on the system's SSH port 22, and without the override.
- `enable`'s boot ordering cycle report, on any guest: it is unit evidence only.
  In runs 51683574382 and 51688354305 `enable` reported nothing on the stock
  image, whose ordering graph has a cycle at every boot.
- The other new rule shapes of ADR-0007 section 6 are production-recovery and
  packet-verdicts scenarios, not repeated here.
- ADR-0007 section 6 refusals without authorization, with another machine-id,
  in a container or in a non-initial namespace: dropped with host authorization
  by the owner decision of 2026-12-09.
- DHCPv6 under a deny default is shown on the `core` guest's own test link only
  (`dnsmasq` and `dhclient`), not with `systemd-networkd`'s client or a
  provider's server.
- Any real VPS or provider host: every run is in KVM guests.
- Kernels other than the guests' (Ubuntu 24.04's, Debian 13's 6.12,
  AlmaLinux 10.2's and Alpine's).

### Run 52877045829 (98f21eb): passed

Candidate `98f21ebae1dc417d3ef72e2ab09397df88c7c4d9`, hosted-runner run
[52877045829](https://github.com/psousaj/manyfw/actions/runs/52877045829),
`kvm_suites=all`. Every suite passed, both evidence gates included, with 147
`vps-host` records, all `Passed`, in disposable KVM guests only. The commit
after it changes Markdown and raises the version to 0.7.0, with no other code
change. Reviewed here: the job results, the status of the 147 records and the
checks of `docker_published_intent_without_reapply`.

What it adds, with Docker's iptables and native nftables backends: after one
Apply and confirm, new networks and services, a redeploy, a removed network, a
paused container, a Docker restart and a reboot leave the allowed source, the
egress and the host port of containers working over IPv4 and IPv6, `status`
healthy and `forward-check` in_sync, with that Apply still the only one. A
foreign translation and a bridge that is not Docker's are reported as drift.

It does **not** show Tailscale's rules on a real kernel, or any real host. The
runs before it failed:
[52847166059](https://github.com/psousaj/manyfw/actions/runs/52847166059) on
`7aac63b`, because Docker's IPv6 publications were not verified (fixed) and a
harness function was defined twice;
[52827433334](https://github.com/psousaj/manyfw/actions/runs/52827433334) on
`6933278`, on harness errors alone.

### Run 52795346907 (9297714): passed

Candidate `92977149f2ec0800762ed33167f852d7953732eb`, hosted-runner run
[52795346907](https://github.com/psousaj/manyfw/actions/runs/52795346907),
`kvm_suites=all`. Every suite passed, both evidence gates included, with 145
`vps-host` records, all `Passed`, in disposable KVM guests only. The commit
after it changes Markdown and raises the version to 0.6.1, with no other code
change. Reviewed here: the job results and the status of the 145 records.

It shows no regression. It does **not** show Tailscale's rules, containers on
several networks or host-network containers on a real kernel: those have offline
fixtures only. The run before it,
[52788394647](https://github.com/psousaj/manyfw/actions/runs/52788394647) on
`a250da4`, failed `lockout_simulator_redirect_port_moved` on `openrc-nat`: the
harness read Apply's result while the refused change was still live. It now
waits for the change to end; why one connection got through is unproven.

### Run 51796052408 (3921427): passed

Candidate `3921427479c8f5c4d97776144827b0f9a84ca07e`, hosted-runner run
[51796052408](https://github.com/psousaj/manyfw/actions/runs/51796052408),
`kvm_suites=all`. Every suite passed, both evidence gates included, in
disposable KVM guests only; this is not production authorization. The commits
after it change Markdown and raise the version to 0.6.0, with no other code
change, so the released binaries are not the ones hashed below.

The `vps-host` receipt has `evidence_gates_passed: true`, no blockers and
`not_applicable: []`; the production-recovery receipt has no blockers. Reviewed
here: both receipts, the status of the 145 records of the fifteen shards, and
the evidence named below; of the other suites only the result. The binaries are:

- `x86_64-unknown-linux-gnu`: `9cc4bc963a04fd986b767968386fdb7e1512c351d76fdcf6d19084e614b0623e`
- `x86_64-unknown-linux-musl`: `0bffc58340c565429f86c7cd0699fa3b79111b5e19e9ce73fa3ddf00084b5d1b`

What it adds:

- **Bans that add rules between Apply and `confirm`** (`fail2ban-pending`
  shard). The first `nftables` ban, which creates fail2ban's table, and with
  `iptables-multiport` the first ban, a second one and an unban, all confirm. A
  ban that reaches the allow does not: the confirmed table comes back.
- **A foreign `accept` added in that window still rolls the change back**,
  although the policy would be admitted beside it.
- **The note of a closed SSH port**: `status` stays healthy and names port 2222
  alone, for an `sshd` of its own and for `ssh.socket`, and stops when the
  listener is gone.

What it does **not** show: a foreign change during the batch itself or during
`verify`; a changed quota limit; an untrusted `/usr/bin/manyfw`; an SSH port only
systemd holds, before `sshd` first starts; an SSH port open in one address
family only through NAT; and what [run 51746310523](#run-51746310523-0aa7b87-passed)
lists, except bans that add rules. [Run 51793548752](https://github.com/psousaj/manyfw/actions/runs/51793548752)
on `b0579ce` passed every suite too; the repair of the SSH note after it made
this one necessary.

### Run 51746310523 (0aa7b87): passed

Candidate `0aa7b87b363ab8a4181f0231d45516adc39c825e`, hosted-runner run
[51746310523](https://github.com/psousaj/manyfw/actions/runs/51746310523),
`kvm_suites=all`. Every suite passed, both evidence gates included, in
disposable KVM guests only; this is not production authorization. The commit
after it changes Markdown only.

The `vps-host` receipt has `evidence_gates_passed: true`, no blockers and
`not_applicable: []`; the production-recovery receipt has no blockers. Reviewed
here: both receipts, the status of the 138 records of the fourteen shards, and
the evidence named below; of the other suites only the result. The binaries are:

- `x86_64-unknown-linux-gnu`: `7fa2b572a481e79ab4a522e50fe65ee9a3c6770ba7cbabd59696d94ee25b0d14`
- `x86_64-unknown-linux-musl`: `d5eb09fcdd66bcef77043889f22df6af618425c4280c62e92545f97b155958ef`

What it adds:

- **fail2ban's named set is read.** With either ban action:

  | State | Allow from anywhere | Allow from the harness only |
  | --- | --- | --- |
  | No ban yet | applies | applies |
  | One address banned, not the harness; also after a reboot | refused | applies |
  | Unbanned, and after expiry | applies | applies |

- **Bans between Apply and `confirm`** (`fail2ban_confirm_window`): a ban and an
  unban of another address, and a timed element that only aged, confirm; a ban
  that reaches the allow does not, and the confirmed table comes back.
- **A boot restore beside a shadowed allow** restores with the warning: with
  fail2ban's table loaded 7 ms before the restore started, beside a UFW deny,
  and beside UFW's deny defaults for an allow of both families. With an unread
  statement as well, it refuses.
- **What `status` said of the next boot is what the reboot then did**, in those
  four scenarios and in `manager_changed_after_apply`.

What it does **not** show: a policy with NAT entries beside a shadowed allow; a
ban that adds a rule or creates fail2ban's table while a confirmation is
pending; the refusal to forecast (restore not enabled, blocked or deferring, or
an `inet manyfw` that is not the confirmed plan's); one family's proven drop
beside the other's doubt; a change during `verify`; and what
[run 51720893851](#run-51720893851-5b307e3-passed) lists, except a boot restore
that finds fail2ban's rules loaded.

The runs before it, on the same branch:

| Run | Candidate | Result |
| --- | --- | --- |
| 51732705301 (`vps-host` only) | `e001531` | failed: `status` forecast a refusal where the reboot restored; two harness defects; the stock firewalld image came up without SSH after systemd broke its ordering cycle |
| 51737472389 | `45f49d0` | failed: the repair of the forecast had no effect on a live capture |
| 51740925990 | `3969938` | failed: the Docker bridge got the same ifindex after the reboot, a precondition of the harness, which now prevents it |
| 51743436365 | `944450f` | passed; superseded by the repairs of the third review |

### Run 51720893851 (5b307e3): passed

Candidate `5b307e3849b404410bfb29f59e34030c37374b6d`, hosted-runner run
[51720893851](https://github.com/psousaj/manyfw/actions/runs/51720893851),
`kvm_suites=all`. Every suite passed, both evidence gates included, in
disposable KVM guests only; this is not production authorization. The commit
after it changes Markdown only.

The `vps-host` receipt has `evidence_gates_passed: true`, no blockers and
`not_applicable: []`; the production-recovery receipt has no blockers. Reviewed
here: both receipts, the status of the 133 records of the fourteen shards, and
the evidence named below; of the other suites only the result. The binaries are:

- `x86_64-unknown-linux-gnu`: `b0b555578984d6d2e1e9f9e2b85d4b9a786775ff5f481565d50bb4401e9256be`
- `x86_64-unknown-linux-musl`: `b2e3eb83cf82dde494e0e4f47043cacd0f586bb7b897900c82e47cff0182524e`

What it adds:

- **The distribution's fail2ban on Ubuntu 24.04** (`fail2ban` shard; its default
  ban action there is `nftables`). Before any ban fail2ban has no INPUT chain and
  Apply works. fail2ban's rules were unchanged by Apply and `disable`, and SSH
  from the harness kept working. Recorded, not gated: what the allow restricted
  to the harness gets.

  | State | `nftables`: allow from anywhere / harness only | `iptables-multiport`: the same |
  | --- | --- | --- |
  | No ban yet | applies / applies | applies / applies |
  | One address banned, not the harness | refused / **refused** | refused / applies |
  | Unbanned, and after expiry | **refused / refused** | applies / applies |

  These results predate the reading of named sets and the boot restore beside a
  shadowed allow (2026-12-25).
  With `nftables` the ban set's elements are not read, so its rule stays a
  possible conflict even when the set is empty, and `status` reports `conflicts:
  refused` for the live policy. **The boot restore restored in both cases**: it
  started about 4 s before fail2ban was active, so there was no ban rule to judge.
- **Real `iptables.service` and `ip6tables.service`** (`iptables-services` shard:
  AlmaLinux 10.2, SELinux enforcing, no denial logged): `enable`, Apply beside
  them, a reboot with the restore after both units, `disable`.
- **An encapsulated route** (`boot_encapsulated_route`): the planner refuses and
  names it; with a foreign drop inside that prefix `status` says the conflict
  cannot be told, and with the route alone it stays healthy.
- **A dual-stack Docker network used in one family**: refilled after a reboot,
  no new plan.
- **The simulator on OpenRC** for `dnat` to a local address and for redirects
  that keep or move the port (`openrc-nat` shard).
- **`enable`'s cycle check reading PID 1's `UnitPath`** and **the firewalld wait
  requiring the `Job` line**, both on systemd 255: the stock image's cycle was
  reported, and `RUNNING` came after 289 ms (restored) and 299 ms (refused for
  the unread statement).
- **docker-sync margin**: 41 containers, 9 networks, 5 collections, the longest
  176 ms, 2824 ms under the warning.

What it does **not** show: `restore_job_dropped` or a missing supervisor on a
guest; a firewalld that is stopping, restarting, `FAILED` or silent at boot; a
boot restore that finds fail2ban's rules already loaded; and what
[run 51693426249](#run-51693426249-bc0e849-passed) lists otherwise.

A rehearsal of the `vps-host` suite, run 51718927041 on `fa1132d`, passed every
shard but `iptables-services`, which failed before any scenario: installing the
package brought a newer kernel holding iptables' modules, and the guest was still
running the old one. The harness now boots into it first.

### Run 51693426249 (bc0e849): passed

Candidate `bc0e8490d3be4745f4a7b4b66ef9b834ee80985d`, hosted-runner run
[51693426249](https://github.com/psousaj/manyfw/actions/runs/51693426249),
`kvm_suites=all`. Every suite passed, both evidence gates included, in
disposable KVM guests only; this is not production authorization. The commits
after it change Markdown only.

The `vps-host` receipt has `evidence_gates_passed: true`, no blockers and
`not_applicable: []`. Reviewed here: that receipt, the status of the 118 records
of the eleven shards (the counts and scenarios of
[run 51688354305](#run-51688354305-0a5bf24-passed), all `Passed`), and the
evidence named below; of the other suites only the result. The binaries are:

- `x86_64-unknown-linux-gnu`: `5dd30a8ec199425dac5516d80505422153f13a26eb683a0e28e2b3fcd9461d47`
- `x86_64-unknown-linux-musl`: `dc1738921c216e7eb3c4e04a0658703a81a2deb47fef3cdcd65d16455aa608ac`

What it adds to run 51688354305:

- **The ordering-cycle report**, on systemd 255 as root.
  `manager_stock_image_foreign_cycle`: the boot before `enable` logged a cycle;
  `enable` exited 1 with `enabled_restore_blocked` and one
  `restore_ordering_cycle` whose members include `manyfw-restore.service`,
  `cloud-init.service`, `firewalld.service` and `network-pre.target`, the units
  left enabled. The next boot broke its cycles by deleting other jobs, so the
  restore and firewalld both ran. No other guest's `enable` carried a cycle note.
- **The firewalld wait with the `ActiveState` and `Job` query**: `RUNNING` after
  173 ms (`manager_coexistence_survives_reboot`, restored) and 205 ms
  (`manager_changed_after_apply`, refused for the unread statement).
- **docker-sync margin**: 41 containers, 9 networks, 5 collections, the longest
  125 ms, 2875 ms under the warning.

What it does **not** show: a boot that skipped the restore after `enable`
reported a cycle; that `enable` finds a cycle every time (it samples); a
firewalld that is stopping, restarting, `FAILED` or silent at boot; and what run
51688354305 lists, except the ordering-cycle report.

### Run 51688354305 (0a5bf24): passed

Candidate `0a5bf24b8ce968d4b77bcfd3688aab9f58e98c14`, hosted-runner run
[51688354305](https://github.com/psousaj/manyfw/actions/runs/51688354305). Every
suite passed, both evidence gates included. Every firewall mutation happened
inside a disposable KVM guest; this is not production authorization, and it
covers this commit only.

The `vps-host` receipt has contract `issue69-vps-v1`, `evidence_gates_passed:
true`, no blockers and `not_applicable: []`. It names the binaries
`x86_64-unknown-linux-gnu`
`a2293163356e68f74f4518199390c91252d240906bffa31976b37a9834524acb` and
`x86_64-unknown-linux-musl`
`acf3cbe8460e5dabb3ec3623b0d40ac3a6a6947fadeb71b66f1d35fcc7af5d52`. Reviewed
here: that receipt, the 118 records of the eleven shards, all `Passed` with
no reason, and the evidence of the scenarios named below; of the other suites
only the result.

| Shard | Records | Scenarios `Passed` |
| --- | --- | --- |
| `core` | 16 | `lockout_confirm_controlmaster_refused`, `lockout_confirm_local_hop_refused`, `lockout_confirm_new_connection`, `lockout_confirm_same_session_refused`, `lockout_confirm_screen_refused`, `lockout_confirm_sigkill_keeps_pending`, `lockout_confirm_tmux_refused`, `lockout_dhcpv6_under_deny`, `lockout_ipv6_management`, `lockout_management_detected_through_sudo`, `lockout_nft_older_than_minimum_refused`, `lockout_override_old_session_refused`, `lockout_plan_cut_refused`, `lockout_snapshot_failure_rolls_back`, `lockout_tampered_snapshot_refused`, `lockout_timeout_rollback_restores_ssh` |
| `boot` | 12 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `boot_input_destination_cidr_after_reboot`, `boot_ordering_no_cycle`, `boot_pending_reboot_recovery`, `boot_refusal_damaged_artifact`, `boot_refusal_foreign_table`, `boot_restore_after_reboot`, `boot_restore_iptables_capabilities`, `boot_status_after_address_change`, `boot_status_after_flush`, `boot_unstarted_apply_does_not_block_restore` |
| `console` | 6 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `lockout_console_hvc_confirm`, `lockout_console_over_ssh_refused`, `lockout_console_serial_confirm`, `lockout_console_tty1_confirm` |
| `nat` | 11 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `boot_nat_restore_after_address_change`, `boot_nat_restore_after_reboot`, `lockout_simulator_dnat_diverted`, `lockout_simulator_dnat_local`, `lockout_simulator_dnat_no_listener`, `lockout_simulator_multihomed`, `lockout_simulator_redirect_port_kept`, `lockout_simulator_redirect_port_moved`, `lockout_simulator_v1_pair` |
| `docker` | 9 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `docker_forward_default_after_reboot`, `docker_published_allow_after_reboot`, `docker_source_daemon_stop`, `docker_source_readdress_and_reuse`, `docker_source_refilled_after_reboot`, `docker_source_replan_after_recreate`, `docker_sync_busy_collection` |
| `docker-nft` | 8 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `docker_forward_default_after_reboot`, `docker_published_allow_after_reboot`, `docker_source_daemon_stop`, `docker_source_readdress_and_reuse`, `docker_source_refilled_after_reboot`, `docker_source_replan_after_recreate` |
| `debian` | 14 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `boot_ordering_no_cycle`, `boot_restore_after_reboot`, `debian_docker_nftables_backend`, `debian_docker_source_create_element`, `debian_kernel_and_nft_versions`, `docker_source_daemon_stop`, `docker_source_readdress_and_reuse`, `docker_source_replan_after_recreate`, `lockout_confirm_new_connection`, `lockout_confirm_same_session_refused`, `lockout_plan_cut_refused`, `lockout_timeout_rollback_restores_ssh` |
| `ufw` | 10 | `manager_apply_beside_manager`, `manager_boot_ordering_without_policy`, `manager_changed_after_apply`, `manager_coexistence_survives_reboot`, `manager_disable_after_coexistence`, `manager_disable_without_policy`, `manager_enable_without_policy`, `manager_ipv6_allow_refused`, `manager_shadowed_allow_refused`, `manager_unread_rule_refused` |
| `firewalld` | 11 | `manager_apply_beside_manager`, `manager_boot_ordering_without_policy`, `manager_changed_after_apply`, `manager_coexistence_survives_reboot`, `manager_disable_after_coexistence`, `manager_disable_without_policy`, `manager_enable_without_policy`, `manager_ipv6_allow_refused`, `manager_shadowed_allow_refused`, `manager_stock_image_foreign_cycle`, `manager_unread_rule_refused` |
| `persistent` | 10 | `manager_apply_beside_manager`, `manager_boot_ordering_without_policy`, `manager_changed_after_apply`, `manager_coexistence_survives_reboot`, `manager_disable_after_coexistence`, `manager_disable_without_policy`, `manager_enable_without_policy`, `manager_ipv6_allow_observed`, `manager_shadowed_allow_refused`, `manager_unread_rule_refused` |
| `openrc` | 11 | `boot_disable_removes_only_manyfw`, `boot_enable_is_read_only`, `boot_ordering_no_cycle`, `boot_pending_reboot_recovery`, `boot_restore_after_reboot`, `lockout_confirm_new_connection`, `lockout_confirm_same_session_refused`, `lockout_dropbear_detection`, `lockout_plan_cut_refused`, `lockout_simulator_v1_pair`, `lockout_timeout_rollback_restores_ssh` |

What the evidence shows:

- **Coexistence.** Beside UFW, firewalld and netfilter-persistent: a one-step
  Apply and confirm (`manager_apply_beside_manager`), the restore after a reboot
  (`manager_coexistence_survives_reboot`), refusal of a shadowed allow and of an
  unread rule (`manager_shadowed_allow_refused`, `manager_unread_rule_refused`),
  a rule added after Apply degrading `status` and refusing the boot restore
  without a ManyFW table (`manager_changed_after_apply`), and `disable` leaving
  the ruleset as before Apply (`manager_disable_after_coexistence`).
- **IPv6 allow.** Refused beside UFW and firewalld (`manager_ipv6_allow_refused`,
  `conflict_refusal vps-management-v6`). Beside netfilter-persistent
  `manager_ipv6_allow_observed` recorded `would_apply`, the notice naming
  `iptables: filter/INPUT` only; the guest saves no IPv6 rules, and nothing was
  applied.
- **firewalld wait.** `boot-restore.json` of
  `manager_coexistence_survives_reboot` has `waited_for` firewalld `RUNNING`,
  `waited_ms` 302, and `restored`; `changed-boot-restore.json` of
  `manager_changed_after_apply` has `RUNNING`, 333, and `refused` for the unread
  statement in `ip filter INPUT`. The restore waits for that report instead of
  racing firewalld's rule loading, as it did in run 51683574382.
- **DHCPv6.** `lockout_dhcpv6_under_deny` passed, with these checks: with no
  ManyFW table the exchange completes and all four probe datagrams arrive; the
  confirmed deny table accepts only link-local UDP sport 547 to dport 546; under
  the deny default, with no DHCPv6 rule of the policy, the exchange completes;
  another port, another source port and a global source are dropped.
- **Listener verdicts.** `lockout_simulator_dnat_no_listener`: with nothing on
  `10.0.2.15:2200` refused (dry run, and Apply without the override); with a
  socket of its own there refused (`a different listening socket than the one
  serving 198.18.51.1:2200`); with one wildcard socket serving both addresses
  accepted by the dry run. `lockout_simulator_dnat_local` was accepted without
  the override and confirmed over the new path.
- **`docker:` sources** with the native nftables backend (`docker-nft`):
  re-correlation after a reboot, recreate, readdress and reuse, Docker stopped.
  On Debian 13 switched to that backend (`debian_docker_nftables_backend`):
  recreate, readdress and reuse, Docker stopped.
- **docker-sync margin.** `docker_sync_busy_collection` (iptables backend): 41
  containers on 9 networks, 5 collections, the longest 194 ms, 2806 ms under the
  3000 ms warning, no warning.

What it does **not** show:

- **The ordering-cycle report.** `manager_stock_image_foreign_cycle` passed, and
  its check did not detect the cycle. The boot before `enable` had one, `enable`
  exited 0 with no cycle note, and the boot after had one too, broken by deleting
  `cloud-init.service`'s job, naming no ManyFW unit, so the gate of that commit
  accepted the silence. Cause, found after the run: on systemd 255,
  `systemd-analyze verify --generators=yes` run as root loses the generators'
  output, so cloud-init is not in the computed transaction. No `enable` of the
  run carried a cycle report or note. The scenario now fails on this.
- Audit repairs that no scenario reaches stay unit evidence: the per-family
  re-correlation of a dual-stack source network (the suite's networks are IPv4),
  an unrecorded or refused re-correlation entry, recovery arm read errors, a
  failed acknowledgement, encapsulated routes, a netlink dump that stalls,
  listener cases beyond one other socket and one IPv4 wildcard socket, and a
  firewalld wait that fails or times out.

### Run 51643647738 (c95d87d): passed

Candidate `c95d87d4acaf6d8327e209244bdfeb49bf44cf3c`, manually dispatched
`compatibility.yml`, hosted-runner run [51643647738](https://github.com/psousaj/manyfw/actions/runs/51643647738)
(`kvm_suites=all`). Every firewall mutation happened inside a disposable KVM
guest. This is the acceptance evidence for #67, #68, #69 and the #70 harness
timing; it is not production authorization.

| Suite | Result |
| --- | --- |
| `docker-discovery` | Passed |
| `apply-confirmation` | Passed |
| `planner` | Passed |
| `packet-verdicts` | Passed |
| `openrc-recovery` | Passed; its firewall-loss probe counts a failed connection only while the drop rule is listed (`lib/rule-window.py`, #70) |
| `production-recovery` | Passed, all six shards and the union gate: `recovery_evidence_gates_passed: true`, no blockers |
| `vps-host` | Passed, all eleven shards and the `KVM vps-host evidence (all shards)` gate: contract `issue69-vps-v1`, `evidence_gates_passed: true`, no blockers, `not_applicable: ["core/lockout_dhcpv6_under_deny"]` |

The `vps-host` receipt names the binaries: `x86_64-unknown-linux-gnu`
`86d1d3ee1d1819329a8633a06d49b43c330a94a92b25304e3ded1f1a3684ef72`,
`x86_64-unknown-linux-musl`
`89d3916042207a99323ae352e750a239651075dcee6b77d57732dd58b2f05ded`.
Reviewed here: the two receipts and the evidence of the `core`, `debian` and
`firewalld` shards. For the other eight `vps-host` shards only the job results
and the receipt were read: every required scenario of each passed
(`vps_host_shards.py` lists them).

- **`debian`** (kernel `6.12.122+deb13-cloud-amd64`, nftables 1.1.3).
  `boot_restore_after_reboot` took the documented `docker_publications:
  drifted` branch: `docker0` was planned at ifindex 3 and live at 5, the
  restore ran before networking, every other `status` item was good, a new SSH
  connection was accepted and a client no rule allows was dropped, and a new
  plan, Apply and confirm returned `status` to `healthy`. The IPv6 default
  route carried a nexthop ID and the shard applied, so neither the partial-route
  refusal nor the `raw PREROUTING` conflicts of run 51624455707 recurred.
- **`firewalld`.** The boot with cloud-init disabled after provisioning, and
  the boots before and after `enable` in
  `manager_boot_ordering_without_policy`, logged no ordering cycle and started
  firewalld. In `manager_stock_image_foreign_cycle`, with cloud-init enabled
  again, the boots before and after `enable` each had a cycle and systemd
  deleted the start job of `cloud-init.service`: `manyfw-restore` was not
  dropped, it ran and found nothing to restore, and `firewalld.service` was
  active. Run 51630276585 shows that another boot can choose otherwise.
- **`core`.** `lockout_dhcpv6_under_deny` is `NotApplicable`: the guest network
  answered no DHCPv6 Information-Request with no ManyFW table.

### Run 51608494230 (611b47c): gate failed

The first run of the suite, on a hosted KVM runner, from commit `611b47c` with
a clean worktree. Every guest was destroyed, the acceptance receipt is not
passed and **this is no release evidence**. It predates the `manager_*`
scenarios and the suite repairs that followed it.

| Shard | Result | Scenarios that passed in it |
| --- | --- | --- |
| `core` | every required scenario passed; `lockout_dhcpv6_under_deny` `NotApplicable` | `lockout_confirm_controlmaster_refused`, `lockout_confirm_local_hop_refused`, `lockout_confirm_new_connection`, `lockout_confirm_same_session_refused`, `lockout_confirm_screen_refused`, `lockout_confirm_sigkill_keeps_pending`, `lockout_confirm_tmux_refused`, `lockout_ipv6_management`, `lockout_management_detected_through_sudo`, `lockout_nft_older_than_minimum_refused`, `lockout_override_old_session_refused`, `lockout_plan_cut_refused`, `lockout_snapshot_failure_rolls_back`, `lockout_tampered_snapshot_refused`, `lockout_timeout_rollback_restores_ssh` |
| `console` | failed | `boot_enable_is_read_only`, `lockout_console_over_ssh_refused`, `lockout_console_serial_confirm`, `lockout_console_tty1_confirm`, `lockout_console_hvc_confirm` |
| `boot` | failed | `boot_enable_is_read_only`, `boot_restore_after_reboot`, `boot_ordering_no_cycle`, `boot_pending_reboot_recovery`, `boot_unstarted_apply_does_not_block_restore`, `boot_refusal_foreign_table`, `boot_refusal_damaged_artifact`, `boot_status_after_flush`, `boot_status_after_address_change`, `boot_restore_iptables_capabilities` |
| `docker` | failed | `boot_enable_is_read_only`, `docker_published_allow_after_reboot`, `docker_forward_default_after_reboot`, `docker_source_refilled_after_reboot`, `docker_source_replan_after_recreate`, `docker_sync_busy_collection` |
| `docker-nft` | failed | `boot_enable_is_read_only`, `docker_published_allow_after_reboot`, `docker_forward_default_after_reboot`, `docker_source_refilled_after_reboot` |
| `nat` | failed; the guest was lost after the fourth scenario | `boot_enable_is_read_only`, `lockout_simulator_redirect_port_kept`, `lockout_simulator_redirect_port_moved`, `lockout_simulator_dnat_local` |
| `debian`, `ufw`, `firewalld`, `openrc` | failed | none |
| `persistent` | failed in provisioning | none |

Observed in the passing scenarios:

- The DHCPv6 control request got no reply with no ManyFW table, so
  `lockout_dhcpv6_under_deny` is no coverage.
- `status` reported the re-correlation of the `docker:` source after a reboot
  with the bridge's interface index changed from 19 to 6 (`docker`) and from 19
  to 7 (`docker-nft`).
- For the redirect that keeps the port, the simulator said refused and a real
  new connection was refused.
- `confirm --console` was accepted as root on `ttyS0`, `tty1` and `hvc0`.

### Run 51624455707 (82b23b4): gate failed

The second run, on hosted KVM runners, from commit `82b23b4`. All the other
(pre-existing) suites passed. The `vps-host` gate failed because of the
`firewalld`, `debian` and `openrc` shards, so **this is no release evidence**.

The jobs of `core`, `boot`, `console`, `nat`, `docker`, `docker-nft`, `ufw` and
`persistent` succeeded, which means every required scenario of those shards
passed (`vps_host_shards.py` lists them; their logs and records were not
reviewed here). The three failed shards each destroyed their guest and, from
their records:

| Shard | Records | Cause |
| --- | --- | --- |
| `firewalld` | `manager_enable_without_policy`, `manager_apply_refused_foreign_input`, `manager_disable_without_policy` `Passed`; `manager_boot_ordering_without_policy` `Failed` | the harness failed on any ordering cycle; the one logged names no ManyFW unit |
| `debian` | all ten `Failed` | Apply and its dry run refused the host routes: `route ::/0 table 254 type Unicast (IPv6): attribute RTA_NH_ID (30)` |
| `openrc` | all eleven `Failed` | `manyfw apply` wrote ` * status: started` to stdout before its JSON |

- **OpenRC, a product defect.** `recovery_supervisor_ready` runs `rc-service
  manyfw-recovery status` with the CLI's own stdout
  (`crates/manyfw-cli/src/nft_apply.rs`), so `apply` and `apply --dry-run` put
  OpenRC's status line before the report (by the code, `confirm` too). The dry
  run of
  `lockout_simulator_v1_pair` shows the line followed by a `would_apply` report
  with every check passed. The harness skips nothing on stdout; the product now
  captures the probe's output. The `openrc` shard passed with that fix in run
  51630276585 and in [run 51643647738](#run-51643647738-c95d87d-passed).
- **Debian.** systemd-networkd installs the route-advertisement default route
  through a nexthop object (`nhid` in the guest's `ip -j -6 route`). The later
  refusals also list Docker's `raw PREROUTING` drops as possible conflicts
  "because the host route observation is incomplete". That they disappear with
  complete routes is shown by [run 51643647738](#run-51643647738-c95d87d-passed): the `debian` shard applied.
- **firewalld with cloud-init.** The boot after `enable` logged the cycle
  `cloud-init.service`, `systemd-networkd-wait-online.service`,
  `systemd-networkd.service`, `network-pre.target`, `firewalld.service`,
  `dbus.service`, `basic.target`, `sockets.target`, `lxd-installer.socket`,
  `sysinit.target`, and deleted the start job of
  `systemd-networkd-wait-online.service`. It is treated as a property of the
  Ubuntu 24.04 cloud image with firewalld, not an effect of ManyFW. This run has
  no boot of that guest with firewalld and without ManyFW (firewalld was
  installed without a reboot), so **the run itself does not show that**: the
  scenario was then changed to take that boot and require the same cycle on it
  (changed again after run 51630276585, as above).

After the run the suite gained the two checks above, the nexthop assertion and
the stdout check of the guest session, which only changes how a failing Apply or
dry run is reported. Later runs booted all of this; see [run 51643647738](#run-51643647738-c95d87d-passed).

### Run 51630276585 (c2ef7d9): gate failed

The third run, on hosted KVM runners, from commit `c2ef7d9`. Every
pre-existing suite passed. The jobs of `core`, `boot`, `console`, `nat`,
`docker`, `docker-nft`, `ufw`, `persistent` and `openrc` succeeded, so every
required scenario of those shards passed, `openrc`'s eleven for the first time.
The `vps-host` gate failed on `debian` and `firewalld`, one scenario each, so
**this is no release evidence**. Only the `debian`, `firewalld` and `docker`
artifacts were reviewed here.

| Shard | Failed scenario | Cause |
| --- | --- | --- |
| `debian` | `boot_restore_after_reboot` | `status` was `degraded` by one item: `docker_publications: drifted`, `docker0` planned at ifindex 3 and live at 5. The restore, the table, the conflicts and the other items were good. This is the documented limit; the scenario wrongly required `healthy` of a Docker guest |
| `firewalld` | `manager_boot_ordering_without_policy` | the recorded boot result was still `enable`'s `pending_next_boot`: systemd deleted `manyfw-restore.service`, and then `firewalld.service`, to break an ordering cycle through `network-pre.target` |

- **The cycle is the image's.** The boot of that guest before `enable` already
  had it, through `cloud-init.service`, which systemd deleted then. The restore
  lies on it after `enable` through `Before=network-pre.target` and
  `After=firewalld.service`, and systemd chose other jobs to delete.
- **Docker's default `bridge` network** had ID `45187464…` at the start of the
  `docker` shard's source scenario, `9e5eb7d1…` after a daemon restart and
  `d55ae2ad…` after a reboot.
- Every `debian` scenario but the failed one was recorded `Passed`, those on
  the nexthop-object default route included; the failed job makes none of them
  accepted evidence.

After the run the `debian` cause changed `boot_restore_after_reboot`, and the
`firewalld` cause the shard's provisioning, the ordering scenario and a new
last scenario, described above. All of it ran in [run 51643647738](#run-51643647738-c95d87d-passed).

### Run 51683574382 (4380d0b): gate failed

Candidate `4380d0ba8c16912c57557eb2566055a7d09a4204`, the first hosted run of
the coexistence, native-nftables `docker:` source, DHCPv6 test bed, `enable`
cycle report and listener verdict scenarios. Every pre-existing suite passed.
The jobs of `boot`, `console`, `openrc`, `debian`, `docker-nft` and `ufw`
succeeded, so every required scenario of those shards passed (their artifacts
were not reviewed). `core`, `nat`, `docker`, `firewalld` and `persistent` failed
one scenario each, their other executed scenarios `Passed`, and the gate is
`evidence_gates_passed: false`: **this is no release evidence**. The artifacts
of the five failed shards were reviewed.

| Shard | Failed scenario | Cause |
| --- | --- | --- |
| `core` | `lockout_dhcpv6_under_deny` | Test bed. `dhclient`'s script flushed the static global address of the test link before the exchange, so the receiver of the global-source precondition probe could not bind. With no ManyFW table the exchange and the three link-local probes passed; nothing under the deny default ran |
| `nat` | `lockout_simulator_dnat_no_listener` | Harness policy. The planner refused an allow of `host:self` beside the policy's own `dnat` of the same traffic as a conflict. The control passed |
| `docker` | `docker_sync_busy_collection` | Harness measurement. It read the journal of the whole boot; the 3002 ms collection and its WARNING were logged while the cleanup of `docker_source_daemon_stop` restarted Docker, before this scenario began |
| `firewalld` | `manager_changed_after_apply` | **Product.** The boot restore restored instead of refusing: `firewalld.service` is `Type=dbus` and was started before firewalld had loaded its rules. So `manager_coexistence_survives_reboot`, which passed, does not show a restore validated beside firewalld's rules either |
| `persistent` | `manager_changed_after_apply` | Harness. Every product assertion passed; then `iptables -D` with the words that had added the rule did not match the rule netfilter-persistent had loaded again. `manager_disable_after_coexistence` and `manager_ipv6_allow_observed` did not run |

One more **product** defect passed the gate of its scenario:
`manager_stock_image_foreign_cycle` recorded `enable_missed_cycle`. `enable`
exited 0 and said nothing of any cycle, and the next boot had one through
`manyfw-restore.service`, broken by deleting `firewalld.service`'s job. The
scenario failed only if systemd dropped the restore; it now fails on this.

Passed for the first time:

| Shard | Scenarios |
| --- | --- |
| `docker` | `docker_source_readdress_and_reuse`, `docker_source_daemon_stop` |
| `docker-nft` (job succeeded) | those two, `docker_source_replan_after_recreate` |
| `debian` (job succeeded) | those three, `debian_docker_nftables_backend` |
| `ufw` (job succeeded) | `manager_apply_beside_manager`, `manager_coexistence_survives_reboot`, `manager_shadowed_allow_refused`, `manager_unread_rule_refused`, `manager_changed_after_apply`, `manager_disable_after_coexistence`, `manager_ipv6_allow_refused` |
| `firewalld` | `manager_apply_beside_manager`, `manager_coexistence_survives_reboot` (see above), `manager_shadowed_allow_refused`, `manager_unread_rule_refused`, `manager_disable_after_coexistence`, `manager_ipv6_allow_refused` |
| `persistent` | `manager_apply_beside_manager`, `manager_coexistence_survives_reboot`, `manager_shadowed_allow_refused`, `manager_unread_rule_refused` |

`lockout_simulator_dnat_local` (`nat`) passed with its changed expectation,
accepted without the override. `core` and `nat` had no other new scenario that
passed.

## Issue #69: product defects found while writing the suite

Found by reading the code against the KVM scenarios. The `cargo` rows are unit
and fixture evidence; guest evidence for the fixes is
[run 51643647738](#run-51643647738-c95d87d-passed) (the `debian` kernel release passed the runtime gate; four
numeric fields are unit-tested only).

| Scenario | Status | Evidence |
| --- | --- | --- |
| Distribution and vendor kernel releases (`6.12.48+deb13-cloud-amd64`, four numeric fields) pass the runtime gate; old and malformed ones are refused (WSL is not thereby a supported enforcement host) | Passed | `cargo test -p manyfw-core --locked --offline kernel_releases`; `cargo test -p manyfw-core --locked --offline the_runtime_gate` |
| `nft --version` lines of Debian 13, Alpine and Ubuntu 24.04 are read | Passed | `cargo test -p manyfw-core --locked --offline nft_version_lines` |
| The simulation counts a derived accept only when the translation changes the tuple: redirect to the primary or a secondary address, `dnat` to the dialled or another address, unknown interface, explicit allow, both defaults | Passed | `cargo test -p manyfw-core --locked --offline lockout` |
| The same cases against an interpretation of the emitted batch that sets `ct status dnat` only on a changed tuple | Passed | `cargo test -p manyfw --locked --offline lockout_parity` |
| Plan warning for a kept-port translation under an IPv4 INPUT deny default | Passed | `cargo test -p manyfw-core --locked --offline kept_port` |
| A kept-port translation to another local address is accepted only when one wildcard socket serves both addresses; a socket of its own, several, device-bound ones, none, an unreadable dump and a VRF device (links unread included) are not accepted; `IPV6_V6ONLY`, the bound device and the `vrf` link kind are mapped from netlink. A booted guest ran one socket of its own and one IPv4 wildcard socket only | Passed | `cargo test -p manyfw-core --locked --offline lockout`; `cargo test -p manyfw --locked --offline lockout`; `cargo test -p manyfw-linux --locked --offline listening`; `cargo test -p manyfw-linux --locked --offline v6only`; `cargo test -p manyfw-linux --locked --offline vrf`; KVM run 51688354305: `lockout_simulator_dnat_no_listener` |
| Every dump receive, rtnetlink and `sock_diag`, is bounded by 5 s and by the dump's 10 s deadline; expiry and `ENOBUFS` are an interrupted dump. No kernel that stalls has run it | Passed (unit) | `cargo test -p manyfw-linux --locked --offline dump` |
| A real kernel leaves `ct status dnat` unset for a translation that changes nothing | Passed | KVM run 51643647738: `lockout_simulator_redirect_port_kept` (`nat` job succeeded; the scenario requires the simulation and a real connection to agree, and its record was not reviewed). Both said refused in run 51608494230, whose gate failed |

## First hosted `vps-host` run (51608494230, 611b47c): product fixes

The `cargo` rows are unit and fixture evidence. In guests, the Alpine `openrc`
shard, which asserts no iptables frontend, passed in [run 51643647738](#run-51643647738-c95d87d-passed); the
undecodable-message and partial-route diagnostics were not provoked in a guest.

| Scenario | Status | Evidence |
| --- | --- | --- |
| A host with no iptables installed is a complete observation and plannable; one failed family, a tool outside `PATH`, active or unreadable legacy tables, leftover xtables expressions, and a capture without the record stay blocked | Passed | `cargo test -p manyfw-linux --locked --offline without_iptables`; `... may_have_xtables`; `... fixed_location`; `... xtables_tools_are_absent`; `cargo test -p manyfw --locked --offline without_iptables` |
| An rtnetlink message that cannot be decoded (short, overrunning attribute, bad length, foreign sequence number) fails its dump | Passed | `cargo test -p manyfw-linux --locked --offline undecodable` |
| Every condition that marks a route partial names itself; details are bounded and become host diagnostics, as does an absent interface | Passed | `cargo test -p manyfw-linux --locked --offline says_why`; `... route_details`; `cargo test -p manyfw-core --locked --offline partial_source_details` |
| The planner's incomplete-dimension refusal names each limitation kind and the trigger, bounded | Passed | `cargo test -p manyfw-core --locked --offline names_the_kind` |
| The Debian 13 guest's partial-route trigger | NotApplicable | named by run 51624455707: `RTA_NH_ID` (see the next section) |
| Where a foreign INPUT base chain still refuses, the reasons name ufw, firewalld, iptables or an unrecognized manager and why. The unconditional refusal this row recorded was lifted on 2026-12-24 ([below](#one-step-apply-beside-another-managers-input-chain-adr-0007-2026-12-24)) | Passed | `cargo test -p manyfw-core --locked --offline names_the_manager` |
| The unconditional refusal on the UFW and firewalld guests (behavior before 2026-12-24) | Passed | run 51624455707: `manager_apply_refused_foreign_input`, which requires the `Ownership` reason and the new text; the `ufw` job succeeded, and the failed `firewalld` job recorded the scenario `Passed`. Both shards passed in KVM run 51643647738 |

## Second hosted KVM run (51624455707, 82b23b4): next-hop object routes

The `cargo` rows are unit evidence with hand-built route messages; the last row
is guest evidence.

| Scenario | Status | Evidence |
| --- | --- | --- |
| An IPv4 or IPv6 default route with `RTA_NH_ID`, gateway and output interface is complete and reads as the same route without the ID | Passed | `cargo test -p manyfw-linux --locked --offline states_its_next_hop` |
| `RTA_NH_ID` without `RTA_OIF` (compat mode off) is partial and says the next hop is not stated | Passed | `cargo test -p manyfw-linux --locked --offline states_no_next_hop` |
| With `RTA_NH_ID`, a group (`RTA_MULTIPATH`), encapsulation and `RTA_VIA` stay partial | Passed | `cargo test -p manyfw-linux --locked --offline keeps_every_other_gap` |
| An encapsulated route (route, next hop, or unexpanded nexthop object) leaves its prefix unresolved in the live local delivery and its family's local sources unknown; lockout check, `confirm`, dnat target, INPUT derivation, conflict analysis and `status` treat it as undecided, other addresses as before. No booted guest has an encapsulated route | Passed (unit) | `cargo test -p manyfw-linux --locked --offline encapsulated`; `cargo test -p manyfw-core --locked --offline unresolved_prefix`; `cargo test -p manyfw --locked --offline encapsulated`; `... input_derivation`; `... evidence_gaps` |
| A blackhole, unreachable, prohibit or throw route with `RTA_NH_ID` reads as without it | Passed | `cargo test -p manyfw-linux --locked --offline discarding_route` |
| The Debian 13 guest (systemd-networkd RA default route through a nexthop object) is complete and plannable | Passed | KVM run 51643647738: `debian_kernel_and_nft_versions` (the IPv6 default route has an `nhid`; `apply --dry-run` accepted) and the `debian` shard applied. Groups, encapsulation, `RTA_VIA` and compat mode off stay unit evidence |

## One-step Apply beside another manager's INPUT chain (ADR-0007, 2026-12-24)

The `cargo` rows are unit and fixture evidence; the KVM rows are
[run 51688354305](#run-51688354305-0a5bf24-passed) on `0a5bf24`. One independent
source-review audit of `431d4dc..7931709` found no fail-open path in the
exemption; its findings are repaired or recorded
([ADR-0007](adr/0007-host-enforcement.md)), and the repairs are not re-audited.
The `vps-host` manager shards (`ufw`, `firewalld`, `persistent`) carry the
coexistence scenarios.

The rows about shadowed allows and named sets are the owner's decision of
2026-12-25 (ADR-0007), as are those about foreign changes that only restrict.
Independent source reviews: five of the work and a closing one of the repairs,
whose own small repairs are not re-reviewed. KVM evidence in [run 51796052408](#run-51796052408-3921427-passed).
The fail2ban results of [run 51720893851](#run-51720893851-5b307e3-passed)
predate it.

| Scenario | Status | Evidence |
| --- | --- | --- |
| An IPv4 SSH allow with a deny default plans, passes the live admission and names the manager: captured UFW and firewalld listings (with and without ManyFW's table), built iptables-nft and hand-written listings | Passed | `cargo test -p manyfw --locked --offline coexistence` |
| Refused: a shadowed allow, an IPv6 allow on UFW and on firewalld, an unread statement, a chain at or before -300, schema v1 | Passed | `cargo test -p manyfw --locked --offline coexistence` |
| Refused: no owned-table scope, statements not observed, unanalysable listing objects, an unknown priority | Passed | `cargo test -p manyfw-core --locked --offline stood_beside` |
| The live admission refuses a foreign ruleset changed to conflict, to unread, or to a chain before ManyFW's | Passed | `cargo test -p manyfw --locked --offline live_admission_refuses` |
| The boot-restore admission accepts the unchanged UFW host; once UFW no longer accepts the allowed port it restores beside it and names the allow, which Apply refuses | Passed | `cargo test -p manyfw --locked --offline boot_admission_beside` |
| `rt` and `hl` are read as undecided; `recent` stays unread | Passed | `cargo test -p manyfw-linux --locked --offline rt_and_hl` |
| A `set` or `map` update is undecided: the accept behind it is a possible conflict, and a redirect behind it is still seen by a FORWARD deny | Passed | `cargo test -p manyfw-linux --locked --offline set_and_map`; `cargo test -p manyfw --locked --offline behind_a_set_update` |
| A foreign redirect or local DNAT into an allowed port warns (firewalld forward-port hand-made on the captured listing); one to a closed port does not; the notice wording | Passed | `cargo test -p manyfw --locked --offline warned_about`; `... claims_no_more` |
| A deny ahead of UFW's accept, or a fail2ban ban of an allowed source, shadows the allow: Apply refuses and the boot restore restores beside it; a deny behind the accept and an empty ban set shadow nothing | Passed | `cargo test -p manyfw --locked --offline narrow_foreign_deny` |
| Only a drop or reject of allowed traffic is a shadowed allow; rewrites, unread statements, unobserved jumps and unanalysable tables are not | Passed | `cargo test -p manyfw-core --locked --offline only_drops_and_rejects` |
| Restore beside shadowed allows: additive record, `status`, refusal for every other obstacle and for NAT policies | Passed | `cargo test -p manyfw --locked --offline shadowed` |
| A set or verdict map without `constant` never proves a FORWARD or OUTPUT deny unbypassed | Passed | `cargo test -p manyfw-core --locked --offline editable_set_or_map`; `cargo test -p manyfw-linux --locked --offline only_a_constant_set_or_map` |
| Large sets cost a bounded number of operations | Passed | `cargo test -p manyfw-core --locked --offline large_sets_cost`; `cargo test -p manyfw-core --locked --offline fragmented_complement`; `cargo test -p manyfw-core --locked --offline port_arithmetic_matches` |
| The boot exemption needs the whole foreign ruleset read and a shadow that depends on no rewrite, unplaced hook or unknown host observation | Passed | `cargo test -p manyfw-core --locked --offline shadow_in_doubt`; `cargo test -p manyfw-core --locked --offline shadow_that_depends`; `cargo test -p manyfw --locked --offline boot_admission_refuses_everything` |
| A boot restore run again that refuses or defers keeps the recorded shadowed allows | Passed | `cargo test -p manyfw --locked --offline judges_nothing`; `cargo test -p manyfw --locked --offline refused_rerun` |
| With `conflicts: refused`, `status` says what the next boot restore would do on the rules loaded now | Passed | `cargo test -p manyfw --locked --offline refused_conflict_says` |
| That forecast is the restore's own admission of the live rules without ManyFW's table; where it depends on the host's addresses being up it gives both outcomes | Passed | `cargo test -p manyfw --locked --offline the_forecast_judges_the_rules`; `cargo test -p manyfw --locked --offline a_forecast_that_depends_on_the_addresses` |
| The forecast takes away only the confirmed plan's own table; any other `inet manyfw` leaves it untold | Passed | `cargo test -p manyfw --locked --offline a_forecast_takes_away_only` |
| `status` promises no restore while the restore is not enabled, blocked, or would defer to a pending transaction | Passed | `cargo test -p manyfw --locked --offline promises_no_restore_that_will_not_happen` |
| Cycle reports say that the unit systemd skips can be the SSH server or the network | Passed | `cargo test -p manyfw --locked --offline enable_reports_a_boot_ordering_cycle`; `cargo test -p manyfw --locked --offline cycle_between_other_units` |
| Elements of foreign sets that move between Apply's captures or before `confirm` are admitted again from one capture; a refusal or a late answer keeps the rollback; map elements still count as a change | Passed | `cargo test -p manyfw-core --locked --offline readmits_it`; `cargo test -p manyfw-core --locked --offline readmission_that_outlasts`; `cargo test -p manyfw --locked --offline readmitted` |
| An element's countdown is not a change; a fingerprint written by an older build confirms only on an unchanged ruleset | Passed | `cargo test -p manyfw-linux --locked --offline countdown_is_not_a_change`; `cargo test -p manyfw --locked --offline ticking_element`; `cargo test -p manyfw --locked --offline older_fingerprint` |
| A drop in both address families is one shadowed allow and does not block the boot restore; a mix with anything else does, and one family's proven drop never covers the other's doubt | Passed | `cargo test -p manyfw-core --locked --offline equal_shadows_of_both_families`; `cargo test -p manyfw --locked --offline default_drop_of_both_families` |
| A foreign change that lands while Apply verifies is judged, not recorded as the expected state | Passed | `cargo test -p manyfw-core --locked --offline moved_during_verify` |
| A refused readmission says why | Passed | `cargo test -p manyfw-core --locked --offline readmits_it`; `cargo test -p manyfw --locked --offline ownership_change_says`; `cargo test -p manyfw-core --locked --offline a_checkpoint_that_is_not_readmitted` |
| A restore that leaves ManyFW's own state at the checkpoint is a rollback, whatever foreign elements did | Passed | `cargo test -p manyfw-core --locked --offline left_the_owned_state` |
| Docker's and firewalld's captured maps, editable or not, refuse no FORWARD or OUTPUT deny | Passed | `cargo test -p manyfw --locked --offline refuses_no_deny`; `cargo test -p manyfw --locked --offline an_editable_map_of_docker_or_firewalld` |
| Named sets are read by type; changed, unreadable or oversized sets stay undecided | Passed | `cargo test -p manyfw-linux --locked --offline named_set` |
| While a transaction is pending, a foreign change that can only drop or reject is judged; one that could let more through is not admitted | Passed | `cargo test -p manyfw --locked --offline a_ban_that_only_restricts`; `cargo test -p manyfw --locked --offline any_change_that_could_allow_more` |
| What the comparison leaves out never hides a rule that could let more through, on generated rulesets too | Passed | `cargo test -p manyfw --locked --offline stripping_never_hides`; `cargo test -p manyfw --locked --offline stripping_only_ever_accepts_more`; `cargo test -p manyfw --locked --offline a_chain_is_removed_only_when`; `cargo test -p manyfw --locked --offline a_declaration_is_removed_only_when`; `cargo test -p manyfw --locked --offline an_unexpected_xt_object_stays` |
| A foreign change across the Apply batch is judged, not taken as the expected state | Passed | `cargo test -p manyfw --locked --offline a_foreign_change_across_the_batch`; `cargo test -p manyfw-core --locked --offline a_foreign_move_across_the_change`; `cargo test -p manyfw --locked --offline a_checkpoint_is_bound_to_the_plan` |
| A foreign quota's limit is state, its use and the counters are not; a record of the earlier format is judged whole | Passed | `cargo test -p manyfw --locked --offline a_quota_limit_is_state`; `cargo test -p manyfw --locked --offline counter_values_are_no_state`; `cargo test -p manyfw-linux --locked --offline what_a_quota_has_used`; `cargo test -p manyfw --locked --offline a_record_of_the_earlier_format` |
| `confirm` says that foreign rules changed and were judged again | Passed | `cargo test -p manyfw --locked --offline confirm_says_that_a_moved_state` |
| `status` notes an SSH port the confirmed policy closes in every family it is served in, without degrading | Passed | `cargo test -p manyfw --locked --offline an_ssh_port_the_confirmed_policy_closes`; `cargo test -p manyfw --locked --offline a_port_open_in_one_family`; `cargo test -p manyfw --locked --offline a_port_closed_in_every_family`; `cargo test -p manyfw --locked --offline only_a_tcp_translation`; `cargo test -p manyfw --locked --offline a_link_local_address_alone`; `cargo test -p manyfw --locked --offline a_socket_activated_ssh_port`; `cargo test -p manyfw-linux --locked --offline served_listeners` |
| A unit counts as enabled only when it starts at the next boot; doubt is said | Passed | `cargo test -p manyfw --locked --offline a_systemd_unit_is_enabled_only_when`; `cargo test -p manyfw --locked --offline recovery_is_enabled_only_when`; `cargo test -p manyfw --locked --offline enable_records_no_pending_restore` |
| An untrusted `/usr/bin/manyfw` blocks the restore for `status` | Passed | `cargo test -p manyfw --locked --offline an_untrusted_restore_executable` |
| Sets are judged element by element, including 4096 elements | Passed | `cargo test -p manyfw-core --locked --offline named_set` |
| An expiring element does not shield later rules | Passed | `cargo test -p manyfw-core --locked --offline expiring` |
| A fail2ban ban refuses only the allows it overlaps | Passed | `cargo test -p manyfw --locked --offline fail2ban_ban_refuses` |
| FORWARD allow and deny, OUTPUT deny, srcnat, redirect and dnat on the captured UFW and firewalld hosts | Passed | `cargo test -p manyfw --locked --offline forward_output_and_nat` |
| A foreign FORWARD chain at or before -300 refuses a v2 FORWARD deny or deny default, at planning and live | Passed | `cargo test -p manyfw --locked --offline foreign_forward_chain` |
| iptables-legacy INPUT rules are named; a `ufw limit` ruleset (hand-made from ufw's output) is refused; `mangle` and `nat` INPUT chains; `inet` input at -310; netfilter-persistent with both families | Passed | `cargo test -p manyfw --locked --offline coexistence` |
| Apply, confirm and a new SSH connection beside UFW, firewalld and netfilter-persistent | Passed | KVM run 51688354305: `manager_apply_beside_manager` |
| Refusal of a shadowed allow and of an unread rule on those guests | Passed | KVM run 51688354305: `manager_shadowed_allow_refused`, `manager_unread_rule_refused`; an IPv6 allow on UFW and firewalld: `manager_ipv6_allow_refused` |
| Boot restore, `status` and `disable` beside those managers, the manager's ruleset unchanged | Passed | KVM run 51688354305: `manager_coexistence_survives_reboot`, `manager_changed_after_apply`, `manager_disable_after_coexistence` |
