# ManyFW

ManyFW is a Rust workspace with one CLI for observing and explaining Linux,
container, and private-network firewall policy without taking over other managers' rules.

## Map

- [Security model](docs/SECURITY.md): read first for privileges, firewall ownership, backend observation, Apply, recovery, or deployment. It owns the experimental approval and review rules and the real-host residual risks.
- [Architecture](docs/ARCHITECTURE.md): read for component boundaries, new dependencies, or Docker/Linux integration.
- [Specification](docs/SPECIFICATION.md): read for policy schema, CLI contracts, or behavior changes; see [Explain](docs/EXPLAIN.md) for output consumers.
- [Domain guide](docs/agents/domain.md): read when using or changing policy terminology or considering an ADR. It points to the glossary and decisions.
- [Roadmap](docs/ROADMAP.md): read when choosing milestone work or assessing release eligibility.
- [Issue tracker](docs/agents/issue-tracker.md): read for issue scope, triage, or issue branch and PR conventions.
- [Contribution conventions](docs/agents/conventions.md): read when changing behavior or adding an adapter.

## Verify

Run `bash scripts/verify.sh` for local verification. Use `bash scripts/verify.sh --static`
when compilation or test fixture writes are out of scope; it is not a full pass.
[CI, integration and KVM runner guidance](docs/CI-CD.md) explains prerequisites,
which checks run separately, and how to gather privileged evidence when authorized.

## Hard rules

- The product's opt-in enforcement is experimental (`--experimental`) and, by
  owner decision of 2026-12-09, may run on real hosts; operators run it, not
  agents. v0.3.0 and earlier are read-only. Agents never run `apply`,
  `plan --observe`, `docker-sync`, `nft`, `iptables` or `docker` on a
  development or WSL host, never mutate its firewall, and never claim this
  checkout protects a host.
- Never rewrite or flush foreign firewall state. Unsupported or unknown
  reachability is not safe; address binding alone cannot establish safety.
- Record discrepancies between a request and the documented contracts.
  Preserve the safety gates and change the tracker only with authorization.

## Workflow

- Scale ceremony to risk: implement small fixes directly, plan bounded work internally,
  use a lean spec for multi-module work, and obtain approval before breaking,
  irreversible, or security-sensitive decisions. Follow the security model for
  separately required reviews and evidence.
- Investigate before asking. Ask only if business intent cannot be inferred,
  plausible readings materially differ, a consequential decision is unapproved,
  or a required permission or resource is missing.
- Run verification before calling work done. Fix failures without weakening checks;
  report any required checks you could not run.
- Commit each verified block separately, staging only that block's changes,
  unless the task calls for leaving changes uncommitted.
- Push, open or merge a PR, deploy, or publish only on request, after verification
  and explicit confirmation at the end.
