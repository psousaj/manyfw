# CI/CD and compatibility policy

ManyFW is Linux-specific. The CI/CD surface intentionally has three
workflows:

| Workflow | Responsibility | Fast PR path? |
| --- | --- | --- |
| `ci.yml` | fmt, clippy, workspace tests, docs, fixtures, line-coverage gate, dependency audit | Yes |
| `compatibility.yml` | GNU/musl builds, Linux architecture matrix, distro/binary smoke tests, disposable host-namespace discovery | Main, scheduled, manual, relevant PRs |
| `release.yml` | Detect a raised Cargo workspace version, package/checksum/smoke artifacts, create an annotated tag and GitHub Release | Runs on every push to `main` and publishes only when the push raised the `Cargo.toml` workspace version; manual dispatch from `main` |

Privileged packet and recovery evidence comes only from the disposable-KVM
suites in `compatibility.yml`, run by manual dispatch with the `kvm_suites`
input on ephemeral GitHub-hosted runners. No workflow uses a self-hosted
runner, and the earlier optional self-hosted recovery path and
candidate-evidence gate were removed on 2026-12-03.

## Evidence vocabulary

- **Build** means Cargo produced a binary for the named Rust target. It does
  not prove that the target can execute on this host.
- **Smoke test** executes the generated binary with `--version` and a read-only
  policy check. The distro matrix runs these checks against the actual uploaded
  binary, not a fresh source build.
- **Integration test** exercises ManyFW components and fixtures together. It
  does not claim that a kernel firewall was changed.
- **System/VM test** validates kernel, namespace, privileged networking, or
  manager behavior. Those remain separate release evidence and are not implied
  by container smoke tests.

## Build matrix

| Target | Runner strategy | Validation |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | Native GitHub-hosted x86_64 | Build and execute |
| `x86_64-unknown-linux-musl` | Native GitHub-hosted x86_64 | Build and execute |
| `aarch64-unknown-linux-gnu` | Native ARM64 runner | Build and execute |
| `aarch64-unknown-linux-musl` | Native ARM64 runner | Build and execute |

The compatibility workflow uses native ARM64 runners rather than pretending
that cross-compilation is runtime validation. If ARM64 hosted capacity is
unavailable, that matrix leg is not silently converted into support: the job
must remain visible as unavailable or fail according to GitHub runner
availability.

The distro smoke matrix currently covers Ubuntu, Debian, Fedora, Alpine, and
Arch container images. This validates userspace and dynamic-linking behavior;
it does not validate a different host kernel. nftables, iptables, Docker
networking, IPv4/IPv6, and Tailscale privileged behavior remain system/VM
coverage and are not claimed by this workflow.

Pull requests run the isolated namespace smoke checks, not the compatibility
build or distro artifact matrix. The complete four-target architecture matrix
and five-distribution smoke matrix run on `main`, schedule, or normal manual
dispatch.

Normal compatibility runs also execute `tests/integration/namespace/host-discovery.sh` in a disposable
Docker container with `--network none`, no Docker socket, no capabilities, and a
read-only root filesystem. This tests live host-source collection in an isolated
network namespace; it does not inspect or mutate firewall rules. The image is
pulled explicitly by CI and is never downloaded implicitly by the test script.

A manual dispatch with `kvm_suites` runs only the requested disposable-KVM
suites and intentionally suppresses the normal matrix jobs. Run a separate
manual dispatch without that input when full compatibility coverage is
required.

## Release process

1. Change `[workspace.package].version` in the root `Cargo.toml`; both crates
   inherit this version. Update and commit `Cargo.lock` with the change.
2. Open and merge the version bump through normal PR checks. **Merging it
   publishes**: complete the evidence gate described at the end of this section before
   merging.
3. `release.yml` runs on every push to `main` (no path filter, which GitHub
   skips past 300 changed files). `scripts/release_version.py` reads the TOML
   key `workspace.package.version` from `Cargo.toml` and from the previous
   `main` commit (`github.event.before`) and classifies the change as `major`,
   `minor`, or `patch` by numeric comparison, so a formatting-only edit is not
   a bump. A first push or a previous SHA GitHub can no longer serve (after a
   force push) fails closed; publish that version by manual dispatch. A push
   that does not change the version (including dependency or lint edits in
   `Cargo.toml`) stops after this check; a lower version fails. The version
   must also not be lower than the latest stable `vX.Y.Z` tag (noncanonical
   tags such as `v0.3.01` are ignored).
4. For a raised version whose `vX.Y.Z` tag/release is absent, it validates the
   workspace and runs the full four-target Linux build and artifact smoke
   matrix.
5. Only after all builds, checksums, and native-runner smoke tests pass does the
   workflow create an annotated `vX.Y.Z` tag at that exact commit and publish
   the GitHub Release with the archives and SHA-256 files.

The first successful run published `v0.2.0` from commit `07cbf3e`; see the
[release](https://github.com/psousaj/manyfw/releases/tag/v0.2.0) and its
[successful workflow run](https://github.com/psousaj/manyfw/actions/runs/42066292818).
A manual dispatch from `main` publishes the current version when it is still
unreleased, for example a version merged before this trigger existed or a
push that was no longer the `main` tip when its run started (the workflow
refuses stale commits rather than publishing them). A push at an already
released version is not a publication trigger. The tag and release are
created in the same workflow run so publication does not depend on a tag-push
event from `GITHUB_TOKEN` (which would not trigger another workflow). The
workflow rejects stale main-branch commits, non-increasing versions, and
attempts to move an existing tag. Version numbers must use stable `X.Y.Z` form;
prereleases are not published by this workflow.

The release installer at `scripts/install.sh` detects Linux architecture and
GNU versus musl libc, selects the matching release archive, verifies its
SHA-256 checksum and binary version, then installs one root-owned `manyfw`
in `/usr/bin`, the path the packaged recovery services run and where
`sudo manyfw` finds it. Everything up to and including verification runs as
the invoking user; `sudo` is used only afterwards, to copy the verified binary
and to ask which `manyfw` root's command lookup resolves. It warns when root
finds none or when a stale copy earlier in root's `PATH` (for example in
`/usr/local/bin`) shadows the new one, and fails before downloading when
neither root nor `sudo` is available. `--user` (`~/.local/bin`) and
`--dir`/`MANYFW_INSTALL_DIR` install without `sudo` and never escalate: a
directory they cannot write to is an error. Those copies serve the read-only
commands only; `sudo` does not search them and privileged experimental
commands refuse a user-replaceable executable. `latest` is resolved through the release page redirect,
so the installer needs neither the rate-limited API nor `jq`. Re-running it
updates an existing recognized ManyFW binary; unrelated files and symlinks
are never overwritten. `--uninstall` removes only that executable from the
selected location, preserving services, configuration, transaction state, and
firewall rules. The installer fails closed for unsupported platforms or
missing release assets, runs entirely from a final `main` call so a truncated
download executes nothing, and performs no firewall operations (it only asks
`nft` for its version). Offline installer contract tests run with
`python3 -m unittest scripts.test_install`.

The release workflow has `contents: write` only on its publish job. It does
not publish an artifact if a build, checksum, or final smoke test fails.

Conventional CI and compatibility jobs do not execute privileged firewall
recovery. The bounded #8/#24 generic packet and recovery suites have separate
disposable-QEMU/KVM evidence recorded in `docs/TEST-MATRIX.md`; Tailscale remains
pending in #42. Each KVM suite uploads candidate-SHA-bound evidence (the recovery
suite one artifact per shard, accepted only as the union of all of them), and
each recovery guest's own release gate fails closed on any critical scenario it
owns that is not `Passed`. `release.yml` does not itself run the
privileged packet/recovery suites or infer release eligibility from ordinary
build/smoke success. Before merging a version bump (or dispatching a
publication), the owner must review the candidate-bound packet and recovery
evidence and complete the separate gates. A published experimental binary still does not
authorize production or development-host operation.

## Local verification

Run `bash scripts/verify.sh` with Bash, Python 3.11 or newer and a preinstalled Rust
toolchain (including rustfmt and Clippy) with the locked dependencies already
cached. The script fails on the first failing check. It checks shell syntax,
formatting and workflow contracts, runs the installer and recovery-validator
fixtures, then runs Clippy, workspace tests (including doctests), a locked
build, and CLI policy fixture checks. Cargo compilation is offline. The
builds and fixtures write generated artifacts and temporary files, not source
or the lockfile. No Docker, VM, live firewall, or credentials are needed.

Run `bash scripts/verify.sh --static` when compilation or fixture writes are
out of scope. It still needs Bash, Python 3.11 or newer, and Cargo with rustfmt. It checks
the wrapper script syntax, workflow contracts, and workspace formatting; it does not satisfy the full local gate. The workflows
remain the source of truth for hosted checks:

- CI runs the Rust toolchain matrix, focused unit and fixture jobs, and the
  dependency audit separately. The audit requires the advisory database and
  is not part of the offline wrapper.
- Compatibility and release run the applicable isolated namespace and
  build/artifact matrices. For authorized local namespace or guest runs, use
  the [integration commands](../tests/integration/README.md) and the
  [recovery matrix](TEST-MATRIX.md), not the local wrapper. The recovery matrix
  identifies separately invoked evidence validators and their inputs.
- When changing the issue #24 acceptance harness, run
  `python3 -B -m unittest discover -s tests/integration/kvm/evidence -p 'test_*.py'` for
  offline evidence-contract coverage. This uses disposable fixtures and is not
  guest evidence; see the [issue #24 contract](specs/issue-24-linux-enforcement.md).
- Apply, recovery, and coexistence changes require the applicable
  [security gates](SECURITY.md#applyrollback-design-gate) in addition to local
  verification. Review dependency-direction and adapter boundaries against
  the [architecture](ARCHITECTURE.md) explicitly; there is no dedicated
  architecture linter.

### Coverage

`bash scripts/coverage.sh` measures region and line coverage of the shipped
crates with `cargo-llvm-cov` (install it with
`cargo install cargo-llvm-cov --locked --version 0.9.2` and add the
`llvm-tools-preview` rustup component). It excludes test modules, integration
tests, shared fixtures, and the test-harness crate, writes
`target/coverage/summary.txt` and `lcov.info` (`--html` adds an HTML report),
and fails when line coverage is below `MANYFW_COVERAGE_MIN_LINES` (78% by
default; the baseline when introduced was 79.16%). The CI `coverage` job runs
the same script, posts the summary to the job page, and uploads the reports as
the `coverage` artifact. Privileged KVM-only tests stay ignored, so coverage
reflects unprivileged unit, integration, and fixture tests only. Raise the
minimum as coverage grows; never lower it to make a change pass.

### Disposable-KVM suites on GitHub-hosted runners

Dispatch `compatibility.yml` manually with `kvm_suites` set to `all` or a
comma-separated subset (`docker-discovery`, `apply-confirmation`, `planner`,
`packet-verdicts`, `production-recovery`, `openrc-recovery`, `vps-host`). Each suite runs
in its own `ubuntu-24.04` job (pinned: a rolling `ubuntu-latest` image once
shipped without Ubuntu apt sources) that enables `/dev/kvm`, runs
`tests/integration/kvm/run-suite.sh <suite> [shard]`, and uploads
`kvm-evidence-<job>-<sha>`. The normal compatibility jobs are skipped for
such a dispatch. A preceding `kvm-images` job downloads the pinned Ubuntu and
Alpine base images once (`tests/integration/kvm/fetch-images.sh`) and caches
them with `actions/cache`, keyed on `tests/integration/kvm/lib/images.env`;
suites re-verify each digest before using a cached copy, and fall back to
downloading on a cache miss. That verification is unchanged, and guest package
installs inside the VMs are not cached. The production recovery evidence
contract is `issue24-linux-packets-v4`; its `rollback_timeliness` scenario
requires rollback within the persisted monotonic deadline plus a fixed 10 s
margin that the time scale never widens. Suite jobs set
`MANYFW_KVM_TIME_SCALE=3`, which multiplies only observer patience (state
polling, SSH connect/retry budgets, guest boot), never transaction deadlines or
"nothing happens for N seconds" checks. Jobs time out after 60 minutes. The
run uses the dispatched ref, so dispatch it on the candidate branch. Evidence
still needs the candidate-bound gates and review in
[ADR-0005](adr/0005-scoped-experimental-nftables-apply.md#hosted-runner-execution-environment-2026-12-02)
before it counts. With the GitHub CLI:
`gh workflow run compatibility.yml --ref <branch> -f kvm_suites=all`.

#### Production recovery runs as parallel shards

`production-recovery` is the one long suite: as a single guest it took 36.6
minutes (run 48314833973; the other suites take 2 to 7), so it is split into
six shards, one matrix job each (`KVM production-recovery-<shard>`), every one
on its own fresh disposable guest with the prerequisites its scenarios need set
up inside that guest (no state crosses shards). `kvm_suites=production-recovery`
and `kvm_suites=all` both run all six; there is no way to dispatch a subset of
them, because the suite is accepted only as the union. The plan (shards, the
stages each runs, and the scenario marks each owns) is
`tests/integration/kvm/lib/production_recovery_shards.py`, read by the suite, by
the workflow matrix (`validate-inputs` expands the requested suites with its
`matrix` command) and by the acceptance gate, and pinned against the suite's
critical list by `test_production_recovery_shards.py`. The shards, their
contents, the measured timing of the single-guest run, and the expected wall
time (about 10 to 11 minutes, the longest shard) are in the
[test matrix](TEST-MATRIX.md#production-recovery-shards). Running
`run-suite.sh production-recovery` without a shard, as local runs do, still
runs every stage in one guest.

Each shard uploads its own artifact, `kvm-evidence-production-recovery-<shard>-<sha>`
(its `issue24-production-<run>` directory: `status.tsv`, the release gate that
names the shard and the marks it owns, `metadata.txt`, the source manifest,
`vm-down.log`, ...). The `kvm-production-recovery-evidence` job then downloads
every `kvm-evidence-production-recovery-*-<sha>` artifact of the run and runs

```sh
python3 tests/integration/kvm/evidence/issue24-acceptance.py \
  --recovery-only --expected-commit "$GITHUB_SHA" shard-evidence/*/
```

which fails the job unless every shard of the plan is present exactly once,
destroyed its guest, passed every mark it owns, and came from the dispatched
commit with the same binary and source manifest, and the shards together own
every scenario the contract requires. It runs even when a shard job failed or
never started, so a missing or failed shard is a red workflow, never a silent
gap, and keeps its receipt as `kvm-receipt-production-recovery-<sha>`. The
packet suite and the acceptance review stay separate: pass every shard's
directory to the full gate,
`issue24-acceptance.py [--expected-commit SHA] RECOVERY_DIR... PACKET_DIR OUTPUT_JSON`
(a downloaded artifact root holding one `issue24-production-*` directory is
accepted as is). Offline tests of the plan and of the union rules:
`python3 -B -m unittest discover -s tests/integration/kvm/evidence -p 'test_*.py'`.

Speed-ups that were measured and adopted or rejected (run 48314833973):

- Adopted: the release builds of the production suite start while the guest
  boots and installs Docker (`run-suite.sh`), about a minute in which the host
  only waited; the suite still builds, hashes and verifies the same binaries
  with the same commands. The shards share one Rust cache key and only the
  `core` shard saves it.
- Not adopted: building the binary once in a separate job and sharing it as an
  artifact. The five builds run in parallel, so it would shorten no wall time
  (the shards would wait for the build job) and would add a transfer between
  the build and the evidence that names `binary_sha256`; each shard keeps
  testing a binary it built and hashed itself.
- Not adopted: caching Docker image pulls or guest packages. The only image is
  `python:3.12-alpine`, whose pull took 3 s; guest packages are part of the
  fresh-guest baseline.
- Unchanged: the CLI-kill scenario's fixed 60 s (scaled 180 s) hold of the
  delayed batch and the `docker:` source scenarios' expiry waits and 70 s
  probe are scenario semantics, not setup; they set the floor of the two
  longest shards.

#### VPS host suite (#69)

`vps-host` is the VPS-like evidence for host enforcement: SSH-only guests on
which ManyFW is installed and enabled as an operator would. Its latest passed
run is 51688354305 on `0a5bf24`, and covers that commit only; the
[test matrix](TEST-MATRIX.md#run-51688354305-0a5bf24-passed) says what it ran and
what it does not show (`enable`'s boot ordering cycle report among it), and lists
the earlier runs.
It always runs as its fifteen
shards (`core`, `boot`, `console`, `nat`, `docker`, `docker-nft`, `debian`, `ufw`, `firewalld`,
`persistent`, `iptables-services`, `fail2ban`,
`fail2ban-pending`, `openrc`, `openrc-nat`), one job and one fresh guest each, named
`KVM vps-host-<shard>`, within the same 60-minute limit; the image cache key
covers the Ubuntu, Alpine, Debian and AlmaLinux pins of `lib/images.env`. The
plan is `tests/integration/kvm/lib/vps_host_shards.py`, described in the
[test matrix](TEST-MATRIX.md#issue-69-vps-like-host-suite-vps-host). Dispatch
it alone with
`gh workflow run compatibility.yml --ref <branch> -f kvm_suites=vps-host`.

The `ufw`, `firewalld` and `persistent` shards require a successful one-step
Apply beside another manager's INPUT chain, and its refusals (owner decision,
2026-12-24, [ADR-0007](adr/0007-host-enforcement.md)). `nat`'s
`lockout_simulator_dnat_local` and `_no_listener` require the lockout
simulator to read listening sockets (#67). On the stock firewalld image `enable`
must report that image's boot ordering cycle; on every other guest it must report
none through a ManyFW unit (#68).

Each shard uploads `kvm-evidence-vps-host-<shard>-<sha>`. The
`kvm-vps-host-evidence` job downloads them all and runs

```sh
python3 tests/integration/kvm/evidence/issue69-acceptance.py \
  --expected-commit "$GITHUB_SHA" shard-evidence/*/
```

which fails unless every shard is present once, from the dispatched commit with
a clean worktree and one binary per target installed in its guest, destroyed
its guest, and passed every required scenario with unchanged foreign state. It
runs even when a shard job failed, and keeps `kvm-receipt-vps-host-<sha>`.

`lockout_dhcpv6_under_deny` builds its own DHCPv6 server and link inside the
guest, so it depends on no DHCPv6 from the runner or QEMU; it installs
`dnsmasq-base` and `isc-dhcp-client` in the `core` guest from the Ubuntu
repositories. A failed install fails the scenario; only a repository with no
such package may end it `NotApplicable`
([test matrix](TEST-MATRIX.md#issue-69-vps-like-host-suite-vps-host)).

Locally, on an authorized KVM runner only,
`tests/integration/kvm/run-suite.sh vps-host [shard]` runs one shard, or all fifteen
one after another. It needs the `x86_64-unknown-linux-musl` target for the
`openrc` and `openrc-nat` shards.

### KVM runner fallback

The POS00191 development host may expose `/dev/kvm` but fail an open or ioctl
with `ENODEV` and expose no `vmx`/`svm` CPU flags. This does not waive required
guest evidence and is not grounds to use TCG. For an authorized guest run,
verify the dedicated WSL runner via `ssh jose@psousaj`: check usable KVM, CPU
flags, QEMU, and Docker. Sync the exact candidate to a separate directory such
as `~/projects/manyfw-<task>-candidate` without using or overwriting the
runner's primary ManyFW checkout. Follow the linked integration commands on
that runner; recheck it after resuming a session or context compaction. Keep
ordinary builds and tests local where possible. Firewall mutation tests never
run against the development host.

## Historical local and hosted evidence

Validated locally:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- disposable read-only network-namespace discovery with
  `MANYFW_HOST_TEST_IMAGE=postgres:17.4 bash tests/integration/namespace/host-discovery.sh`

Validated by the v0.2.0 GitHub Actions release run:

- GitHub Actions release workflow, including release-source validation
- Native x86_64 and aarch64 builds for GNU and musl
- Packaged-artifact smoke tests, checksum verification, and GitHub Release publication

Validated by the [v0.2.0 compatibility workflow run](https://github.com/psousaj/manyfw/actions/runs/42066292439):

- Native ARM64 build jobs
- Ubuntu, Debian, Fedora, Alpine, and Arch artifact smoke tests
- Read-only host discovery in a disposable network namespace

Not validated by these conventional workflows:

- Destructive firewall mutation or privileged kernel/VM recovery scenarios from issue #24
- Docker nftables/iptables integration requiring privileged isolation

## Scope boundary

The repository contains policy parsing, discovery, audit, explanation, planning,
backend capability, and transaction components from the staged roadmap. The
conventional CI workflows exercise the read-only and fixture paths together;
they do not present the privileged transaction paths as host or VM enforcement
validation. The privileged evidence contract is isolated behind explicit
compatibility inputs and remains unavailable until its external controller and
runner isolation are reviewed.
