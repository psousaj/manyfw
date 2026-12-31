# Roadmap and release gates

The latest published release is **v0.7.0**: published ports and Docker networks
without a new Apply. v0.6.1 brought planning on hosts with Tailscale and Docker,
and v0.6.0 boot restore, lockout protection and Apply beside other
firewall managers. v0.5.0, Experimental Host Enforcement
([#65](https://github.com/psousaj/manyfw/issues/65), ADR-0007), first ran Apply
on real hosts behind `--experimental`. v0.4.0 (Experimental Guarded Enforcement)
ran Apply only in marked disposable KVM guests. The
[v0.2.0 GitHub Release](https://github.com/psousaj/manyfw/releases/tag/v0.2.0)
was published on 2026-11-05 from commit `07cbf3e`, and the
[v0.3.0 release](https://github.com/psousaj/manyfw/releases/tag/v0.3.0) was
subsequently published and verified by its
[release workflow](https://github.com/psousaj/manyfw/actions/runs/42154037087).

The original issue title prefixes denote roadmap stages, not GitHub milestone
objects: M0 foundations (#1 then #2); M1 discovery (#3 and #4 can proceed in
parallel once interfaces settle, then #5 audit, then #6 Explain); M2 planning
(#7); M3 guarded enforcement (#8, after a reviewed safety gate). Use the
current release gates below rather than restarting the original queue.

## v0.1.0 — Read-only scaffold
- [x] Cargo workspace with one CLI binary
- [x] TOML parser, simple validation and unit tests
- [x] `check`, policy-summary `plan`, CI baseline
- [x] CI confirmed green on GitHub (PR #27 checks)
- [x] Cargo.lock checked in after reproducible build

## v0.2.0 — Discovery and audit (released)
- [x] End-to-end observation of Docker publishers and host network state
  - [x] Read-only host interfaces, addresses, listeners, and routes for the current namespace
  - [x] Netlink/Socket Diagnostics primary sources with explicit sysfs/procfs fallback limitations
  - [x] Disposable network-namespace discovery smoke test (`tests/integration/namespace/host-discovery.sh`)
  - [x] Docker observation DTOs, stable metadata identity, and endpoint normalization
- [x] Concrete read-only Docker API transport and CLI snapshot collection
- [x] Live Docker/host discovery, audit, and Explain smoke-tested with real local observations ([evidence](validation/v0.2.0-discovery.md))
- [x] Resolve Docker service identity from explicit/Compose metadata in the observation boundary
- [x] Explain uncertainty and audit coverage explicitly
- [x] No privileged firewall writes; discovery reads only and audit/explain use snapshots
- [x] PR compatibility CI runs disposable host-namespace and distro smoke gates for stacked feature PRs
- [x] Publish `v0.2.0` with four Linux artifacts (x86_64/aarch64, GNU/musl), SHA-256 checksums, and packaged-artifact smoke tests ([release](https://github.com/psousaj/manyfw/releases/tag/v0.2.0))

## v0.3.0 — Read-only Planner (published; remains read-only)
- [x] Backend capability interface and firewall backend feasibility checks
- [x] Deterministic effective-rule plan and policy conflict diagnostics
- [x] Complete backend observation and applicability contract ([#20](https://github.com/psousaj/manyfw/issues/20), closed)
- [x] Complete deterministic backend planning contract ([#21](https://github.com/psousaj/manyfw/issues/21), closed)
- [x] Complete isolated planner integration evidence for host INPUT and native Docker DNAT/FORWARD semantics ([#7](https://github.com/psousaj/manyfw/issues/7), [evidence](TEST-MATRIX.md#issue-7-isolated-planner-acceptance))
- [x] Prove applicable, blocked, and conflicting-priority planning does not mutate observed kernel rules in disposable namespaces/VMs ([#7 evidence](TEST-MATRIX.md#issue-7-isolated-planner-acceptance))
- [x] Publish and verify `v0.3.0` ([release](https://github.com/psousaj/manyfw/releases/tag/v0.3.0); [workflow](https://github.com/psousaj/manyfw/actions/runs/42154037087))

Release publication passed artifact build, checksum, and packaged smoke-test
gates. v0.3.0 remains read-only and does not include or authorize
`apply`; the bounded loopback UDP verdict fixture is not evidence of external
reachability or complete behavior for every firewall manager and packet path.

## v0.7.0 — Published ports and Docker networks without a new Apply (published)

[PR #76](https://github.com/psousaj/manyfw/pull/76); decisions and accepted
risks in [ADR-0007](adr/0007-host-enforcement.md). KVM guest evidence is in
[run 52877045829](TEST-MATRIX.md#run-52877045829-98f21eb-passed); none is from a
real host, and the guests run no Tailscale.

- [x] `destination = "host:published"`: host ports, whoever serves them
- [x] `source = "docker:*"`: any container of this host
- [x] Docker networks created after Apply keep their egress
- [ ] Docker's native nftables backend beside Tailscale in iptables mode: its
  publications are not verified, so planning refuses these rules

## v0.6.1 — Tailscale and Docker hosts (published)

[PR #75](https://github.com/psousaj/manyfw/pull/75); decisions and limits in
[ADR-0007](adr/0007-host-enforcement.md#2026-12-30-tailscale-and-docker-hosts).
The KVM guests run no Tailscale: that part has offline fixtures only
([run 52795346907](TEST-MATRIX.md#run-52795346907-9297714-passed) covers regressions).

- [x] Tailscale's packet marks and iptables 1.8.11's native `mark` listing
- [x] Published containers on several Docker networks
- [x] Host-network containers no longer block a deny default
- [x] Allows to a published service that follow the container to a new address (v0.7.0, `host:published`)

## v0.6.0 — Boot restore, lockout protection and coexistence (published)

KVM guest evidence for all of it is in [run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed); none is from a real host.

- [x] Automatic lockout protection ([#67](https://github.com/psousaj/manyfw/issues/67))
- [x] Boot restore, `enable`/`disable`/`status` ([#68](https://github.com/psousaj/manyfw/issues/68))
- [x] VPS-like KVM evidence suite ([#69](https://github.com/psousaj/manyfw/issues/69))
- [x] One-step Apply beside UFW, firewalld and other INPUT filters (ADR-0007)
- [x] Foreign nftables sets read by element, such as fail2ban's bans (ADR-0007)
- [x] Boot restore with a warning beside foreign rules that only drop allowed traffic (ADR-0007)
- [x] Bans between Apply and `confirm` judged instead of rolled back (ADR-0007)
- [x] `status` notes an SSH port the confirmed policy closes (ADR-0007)

## v0.5.0 — Experimental Host Enforcement (published)

Delivered by [#65](https://github.com/psousaj/manyfw/issues/65) in
[PR #71](https://github.com/psousaj/manyfw/pull/71) (ADR-0007, accepted by the
owner on 2026-12-10). Released from `main` with candidate KVM evidence on the
merge commit (every suite, all six production-recovery shards and the union
gate green) and a clean final Architecture/Security audit (same-family, under
an owner-approved exception).

- [x] Policy schema v2: RouterOS-style selectors, INPUT/FORWARD/OUTPUT, IPv4 NAT in ManyFW's own chains
- [x] `docker:` sources through owned timed set pairs kept add-only by `manyfw docker-sync`
- [x] One-step `plan -f POLICY --observe` and `apply -f POLICY` with `--dry-run`
- [x] Apply on real hosts behind `--experimental` (owner decision, 2026-12-09)
- [x] Deny default closes INPUT for IPv4 and IPv6 (DHCPv6 client accepted)

## v0.4.0 — Experimental Guarded Enforcement (published)

The owner approved publishing v0.4.0 with the experimental scope on
2026-12-03. The unchecked items below were not release gates for that scope:
host enforcement outside disposable guests (later allowed by owner decision,
2026-12-09), including owned-chain
reconciliation with Docker and confirmation for real remote changes, and
interface-specific (Tailscale) validation. Both follow-ups were closed as not
planned by owner decision (2026-12-03): a firewall must close the gaps between
interfaces regardless of which interface it is, so no interface gets its own
validation pipeline ([#54](https://github.com/psousaj/manyfw/issues/54),
[#42](https://github.com/psousaj/manyfw/issues/42)). The completed work
validates only the named experimental subset; it does not imply complete Linux
enforcement or authorize production enforcement.

- [ ] Owned-chain isolation and reconciliation with Docker
- [x] Durable transaction state machine, checkpoint model, and confirmation-token primitives (fixture-tested)
- [x] Independent rollback supervisor outside the applying CLI process for the supported, explicitly installed systemd and OpenRC integrations; unknown service managers remain unsupported
- [ ] Require confirmation for real remote firewall changes
- [x] Local recovery fixtures cover timeout, restart, partial apply, and rollback failure
- [x] Test-only QEMU recovery gate: 10 real firewall mutation and recovery scenarios, with candidate-bound evidence ([#24 fixture evidence](validation/issue-24-recovery/mfw-recovery-20261107T152556Z-370956))
- [x] Implement the scoped experimental nftables Apply from #23, with dedicated architecture/security review and real disposable-KVM confirmation/timeout evidence ([validation](validation/issue-23/issue23-mfw-20261107T174332Z-427044/)); it remains non-production and opt-in. GitHub #23 is closed.
- [x] Complete issue #24 Milestone B against the production CLI/supervisor from #23: successful apply/confirmation, CLI/supervisor/network interruption, timeout, partial mutation, recovery ownership/concurrency, and deterministic restoration ([final evidence](TEST-MATRIX.md#issue-24-final-generic-linux-evidence))
- [x] Complete and review the bounded generic #24 Linux packet/recovery contract: exact INPUT selectors and verdict composition, corrupt checkpoint, ownership divergence, Docker modes, UFW/firewalld, manager concurrency, no-global-flush verification, and flowtable refusal ([contract](specs/issue-24-linux-enforcement.md), [evidence](TEST-MATRIX.md#issue-24-final-generic-linux-evidence))
- [ ] ~~Separately complete the local Tailscale compatibility contract~~ — not planned (owner decision 2026-12-03, #42): no interface-specific validation; Tailscale is not claimed and is treated like any other interface
- [x] Issue #8 bounded generic Linux guarded-apply acceptance; systemd packet/recovery/Docker IP-change evidence and OpenRC recovery evidence are recorded in [ADR-0005](adr/0005-scoped-experimental-nftables-apply.md#parent-8-openrc-supervisor-follow-up-2026-11-09) and the [test matrix](TEST-MATRIX.md#parent-8-openrc-supervisor-acceptance-2026-11-09). Verified systemd and OpenRC are supported experimental integrations; unknown service managers refuse Apply. This does not authorize production or expand support to unknown supervisors.

v0.4.0 is published by a manual dispatch, since its version merged before the
release workflow published on version bumps; later version bumps publish when
merged to `main` (see [CI-CD](CI-CD.md#release-process)). Normal CI and
compatibility build/smoke results are not privileged packet or recovery
evidence; the candidate-bound KVM evidence for the release source is in the
[test matrix](TEST-MATRIX.md#behavior-after-the-56-decisions-proved-on-9ae15a3).

Final generic #24 evidence (2026-11-08) uses candidate HEAD
`a002a08fa512fe7248c6913e123d97b478974c07` and CLI SHA-256
`3bb96e125889e00a3735217f71e74e3f3c40dc43525fdf87d1c05643f16e5f76`.
The packet suite passed **104/104** cases, including observed flowtable
pre-mutation refusal; the production-code recovery suite passed **32 critical
scenarios plus harness completion**. Both disposable guests were destroyed.
The evidence aggregate reports `evidence_gates_passed: true`; dedicated
Standards, Spec, and Architecture/Security reviews are clean. The bounded #24
generic Linux contract is recorded as accepted in ADR-0005. Tailscale remains
separately pending and is not claimed supported; production remains
unauthorized. Evidence paths and scope limits are in the [test matrix](TEST-MATRIX.md#issue-24-final-generic-linux-evidence).

Issue #7's M2 planner acceptance is complete and closed after actual disposable
KVM packet-verdict evidence and clean review. #8 bounded generic guarded-apply
acceptance is complete with current-candidate evidence for systemd behavior,
Docker IP change, and OpenRC recovery. The separately installed OpenRC
integration demonstrates independent recovery in a non-systemd environment;
this does not imply support for unknown managers or universal init-system
portability, or authorize production or development-host firewall mutation.

The generic #24 acceptance and its required review are complete for the bounded
experimental scope; the specialized Tailscale contract remains pending and no
production authorization is granted. Issue #24 is closed in GitHub. Issue #7 is
closed with the isolated planner acceptance recorded in the test matrix. Issue
#8 is closed for its bounded generic Linux acceptance after isolated systemd and
OpenRC validation; its formal completion is recorded in GitHub and the test
matrix. Verified systemd and OpenRC are supported experimental integrations;
unknown supervisors remain unsupported. No interface-specific (Tailscale)
contract is planned (#42 closed), and production authorization remains false.

### nftables-only backend (ADR-0006; accepted 2026-12-03, experimental scope)

- [x] Record minimum `nft`/kernel versions with sources and accept ADR-0006
- [x] Mandatory nftables capability detection; install-time "nftables required" warning; no fallback
- [x] Allow-vs-foreign-drop conflict analysis in `plan`, whole-plan refusal in `apply`
- [x] Legacy (xtables) rule detection: analyse readable rules, otherwise `unknown` and refuse
- [x] Managed default-deny exceptions (established/related, loopback, ICMPv6 ND/RA)
- [x] Exclusive table creation and nftables JSON apply/checkpoint/restore artifacts
- [x] FORWARD drop-only rules for published Docker destinations with Docker firewall-mode explanation
- [x] Disposable-KVM coexistence evidence for UFW, firewalld, legacy-active hosts, and both Docker modes ([evidence](TEST-MATRIX.md#nftables-only-backend-final-candidate-evidence-2026-12-03))
- [x] Re-run the full packet suite on the final candidate and complete the Goal Architecture/Security review ([record](adr/0005-scoped-experimental-nftables-apply.md#amendment-acceptance-2026-12-03))

Accepted for disposable KVM guests as technical self-review (the guest
restriction was lifted by owner decision on 2026-12-09; ADR-0007). Open
follow-ups: conflict-analysis limits
([#55](https://github.com/psousaj/manyfw/issues/55)), Apply hardening
([#56](https://github.com/psousaj/manyfw/issues/56)), and host enforcement
with ufw-like quick rules ([#54](https://github.com/psousaj/manyfw/issues/54)).

Implementation contract: [nftables-by-default spec](specs/nftables-by-default.md).
Keep Apply experimental and opt-in (`--experimental`). By owner decision of
2026-12-09 it may run on a real host (ADR-0007); that is not a production claim.
ADR-0007 stage 7, the automatic refusal of plans and confirmations that cut the
management connection ([#67](https://github.com/psousaj/manyfw/issues/67)), and
stage 8, boot restore with `enable`/`disable` and `status`
([#68](https://github.com/psousaj/manyfw/issues/68); host authorization was
dropped by the owner), are implemented. Their KVM evidence
([#69](https://github.com/psousaj/manyfw/issues/69)) is
[run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed) on `3921427`: disposable
guests only, no real host.

## Later
- [ ] Daemon watching Docker events; reconciliation after container changes
- [x] Release workflow configured for x86_64/aarch64 GNU/musl archives with SHA-256 checksums
- [x] Publish and verify the first tagged release ([v0.2.0](https://github.com/psousaj/manyfw/releases/tag/v0.2.0))
- [ ] SBOM and signed release artifacts
- [ ] Podman, WireGuard, multi-host and optional dashboard after correctness
