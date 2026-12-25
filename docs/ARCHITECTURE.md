# Architecture

ManyFW's architectural target is a **Linux firewall policy enforcement system**
using Linux kernel firewall mechanisms while preserving resources owned by
other components, not a framework requiring an integration with each product.
The current released CLI is read-only; this checkout's opt-in experimental
adapter (`--experimental`) no longer requires a disposable KVM guest (owner
decision, 2026-12-09; ADR-0007). It claims no protection for a host or for an
unsupported packet path.

## Initial components

- **Core**: policy parsing/normalization, sanitized observation contracts, snapshot composition, audit, explain, and deterministic planning; no Docker client or firewall writes.
- **CLI**: one executable. `check` validates policy, `discover` collects a snapshot, `audit` and `explain` consume saved snapshots, and `plan` summarizes policy intent.
- **Docker adapter**: the CLI uses Bollard for read-only `list`/`inspect` operations over a local Unix socket and projects only allowlisted fields. `manyfw docker-sync --watch` (#65 stage 5, a separate service) also reads Docker's event stream over the same socket (hyper, no new dependency) as a resynchronisation trigger only; it writes nothing but the elements of ManyFW's owned `docker:` source sets and, after a reboot, the re-correlation record beside the transaction (#68), both under the transaction lock (see the [specification](SPECIFICATION.md#docker-sources-adr-0007-46-65-stage-5)).
- **Linux host adapter**: the separate `manyfw-linux` crate uses Netlink for interfaces, addresses, and routes, and Socket Diagnostics for TCP/UDP sockets. Read-only sysfs/procfs fallbacks are explicitly partial; the core contains only typed source contracts and normalization. For the lockout protection (ADR-0007 §2) `manyfw_linux::management` reads process ancestry and socket descriptors from `/proc`, a TCP Socket Diagnostics dump and the controlling terminal behind injectable sources; `manyfw_core::lockout` is the pure new-connection evaluator, and the transaction runner holds the post-commit snapshot and the confirmation guard. `apply` and `confirm` take their host operations from the CLI's `CommandHost`, so tests run the shipped wiring.
- **Backends**: typed capability/feasibility planning in the core. nftables is the only enforcement backend ([ADR-0006](adr/0006-nftables-only-enforcement-backend.md)); iptables (legacy or nft compatibility) is observed only and never written, with no fallback. The Linux adapter collects nftables and iptables listings using fixed, read-only invocations, and its capability probe (`manyfw_linux::nft_probe`, #65 stage 6) is the one other command it may run: `nft --check --json --file -` (fixed argument vector, never a commit) on a batch that creates only inside a throwaway `inet manyfw_probe_<digits>` table, followed by a listing that proves no probe table remains; the CLI's product observation (`observe`) and the KVM harness share it, and the KVM test shim and batch validator accept a tagged check-only batch only for that table; active xtables-legacy tables are detected through kernel table-name files and their `*-legacy-save` output is merged into conflict analysis. The adapter turns these listings into ordered, structured chains; the core follows each planned allow through them along its packet path (`backend::paths`, see the [conflict-analysis decisions](specs/nftables-by-default.md#conflict-analysis-path-model-and-decisions-issue-55)). Collection failures and unverified mode/ownership remain unknown. ADR-0005 accepted a narrowly scoped nftables host-input adapter for explicitly opted-in experimental use, which it restricted to disposable isolated QEMU/KVM guests; the owner decision of 2026-12-09 (ADR-0007) lifts that restriction, so the experimental, opt-in adapter may run on a real host. Nothing here claims production readiness.
- **Transaction runner**: durable state-machine primitives and an independently supervised recovery worker retain wall-clock metadata and use boot-scoped monotonic deadlines; a boot change expires pending confirmation conservatively. ADR-0005 supplies a narrowly scoped experimental apply command with explicitly installed systemd or OpenRC service integration (since the owner decision of 2026-12-09 not limited to disposable guests; neither is claimed production-ready). `manyfw enable` is the one command that installs services; its `manyfw-restore` oneshot recreates the confirmed table at boot, and `manyfw status` re-checks the host against it (#68). Service-manager, filesystem and firewall access of these commands sit behind injected adapters in `manyfw-cli`; the core is unchanged. The owner-accepted v0.4.0 trust boundary treats unrestricted root as trusted and does not require a cryptographic identity per supervisor invocation. A root-authorized manual rollback remains available with the supervisor inactive, subject to all durable state, ownership, integrity, concurrency, and resource-verification guards; it does not replace the active supervisor required before Apply or for unattended recovery.

## Integration constraints

The owner-approved technology-agnostic Linux target and exact supported-path
acceptance live in [issue #24's contract](specs/issue-24-linux-enforcement.md).
Within supported INPUT composition, deny must prevail over external accepts;
allow cannot override external drops. Under ADR-0006 a detected or possible
foreign drop against a planned allow is reported by `plan` and refuses the
whole Apply; ManyFW never edits foreign rules to resolve it. The expanded packet suite and dedicated
runtime review are recorded in ADR-0005 for the bounded experimental subset;
the historical clean-input-hook approval alone did not cover this change.
The experimental adapter (ADR-0007) now plans and applies, behind `--experimental`:
INPUT rules, OUTPUT rules, FORWARD allows and drops, connection state, NAT
(schema v2) and `docker:` sources, with a deny default that closes INPUT and
FORWARD for both address families; its evidence is the KVM scenarios recorded in
the test matrix, and ADR-0005's review covers its original INPUT subset. The
experimental adapter supports explicitly installed, verified systemd and OpenRC
recovery integrations. It refuses unknown
service managers and does not claim universal Linux portability.

Docker iptables mode may use DOCKER-USER, while Docker's experimental native nftables mode does not create it. Different hook priorities and packet paths require separate test coverage. Docker port publishing may use NAT, forwarding, or userland proxies. An `INPUT` chain alone cannot protect forwarded traffic. Published Docker DNAT traffic can be protected by the experimental ManyFW-owned FORWARD chain at priority −300 (drops, and in schema v2 allows and a deny default); Docker-owned chains are observed but are not an insertion-point prerequisite or ManyFW write target.

Operator note: Docker's native nftables backend does not enable IP forwarding itself and refuses to start when `net.ipv4.ip_forward` (and, for IPv6 publications, `net.ipv6.conf.all.forwarding`) is disabled. Persist these sysctls on the host, for example in `/etc/sysctl.d/`, so dockerd starts after a reboot; a runtime `sysctl -w` does not survive it. ManyFW never changes these sysctls; they are host prerequisites of that Docker mode.

Observing Docker-owned DOCKER-USER does not grant ManyFW write ownership.

Service identity must not depend on changing container IPs; use Docker metadata, labels and publish mappings and reconcile on events. Conntrack original-destination matching is a possible backend mechanism, not the service identity model.

**Do not modify external managers' owned chains**, flush global tables, assume hook order, or claim that a static scan proves remote exposure. Require IPv4/IPv6 coverage and provide uncertainty when upstream rules cannot be inspected.

## Executable

A Cargo workspace with library crates still produces one CLI binary. Fully static musl releases, memory budget and cross-platform matrix remain unverified goals.
