# nftables is the only enforcement backend

**Status: Accepted (2026-12-03) for the experimental disposable-KVM scope
only.** Owner-approved direction on 2026-11-21; implementation, isolated KVM
evidence on candidate `6fffc21`, and the Goal Architecture/Security review
required by the [security gate](../SECURITY.md#applyrollback-design-gate) are
recorded in
[ADR-0005, Amendment acceptance](0005-scoped-experimental-nftables-apply.md#amendment-acceptance-2026-12-03),
together with the review limits (technical self-review, final round by the
implementer's model family) and the accepted residual risks. ADR-0004
and the amended ADR-0005 remain in force. This does not authorize production
or development-host mutation. Implementation contract:
[nftables-by-default spec](../specs/nftables-by-default.md).

## Context

Netfilter is the kernel framework; iptables and nftables are user-space
frontends. Since the iptables-nft compatibility layer and native nftables
managers (firewalld, Docker's native mode) became common, nftables is the
interface that can express ManyFW's owned-table model with atomic batch
updates. Multiple base chains may attach to the same hook: `accept` ends only
the current base chain, while `drop` is final across all of them. Rules loaded
through iptables-legacy run on the same hooks but are invisible to
`nft list ruleset`.

Earlier documents left room for an iptables execution backend. Keeping two
write backends would double the review and evidence surface for no capability
nftables lacks.

## Decision

1. **Single write backend.** ManyFW writes only through nftables, only inside
   its marked `inet manyfw` table. iptables (legacy or nft compatibility) is
   observed, never written. There is no fallback.
2. **Capability is mandatory.** Missing nf_tables support, a missing `nft`
   binary, or an `nft`/kernel below the minimum versions blocks Apply. The
   installer warns "nftables required" when it cannot find them; runtime
   detection is authoritative.
3. **Minimum versions.** The experimental runtime compatibility gate requires
   nftables userspace **1.0.9** and Linux kernel **5.10.0**. nftables 1.0.8
   added JSON table and chain comments; 1.0.9 added the explicit JSON-input
   mode. Kernel 5.10 is the selected minimum supported LTS baseline, not the
   feature floor; nftables' hook matrix records the `inet` filter family
   support at this baseline. Sources: [nftables 1.0.8 release notes](https://www.netfilter.org/projects/nftables/files/changes-nftables-1.0.8.txt),
   [nftables 1.0.9 release notes](https://www.netfilter.org/projects/nftables/files/changes-nftables-1.0.9.txt),
   [nftables kernel update matrix](https://wiki.nftables.org/wiki-nftables/index.php/List_of_updates_since_Linux_kernel_3.13),
   [NVD CVE-2023-31248](https://nvd.nist.gov/vuln/detail/CVE-2023-31248),
   and [NVD CVE-2024-1086](https://nvd.nist.gov/vuln/detail/CVE-2024-1086).
   Kernel fixes land at branch-specific patch levels. A kernel version floor
   cannot establish vendor backport status or guarantee absence of unpatched
   CVEs; these are compatibility gates, not a security certification. Runtime
   capability must still be queried and unknown state blocks Apply.
4. **Asymmetric verdict guarantee.** A ManyFW block is guaranteed. A ManyFW
   allow is guaranteed only within ManyFW's table. ManyFW never edits,
   removes, flushes, or reorders foreign objects to make an allow win.
5. **Conflict refusal.** Plan reports any foreign rule that drops traffic a
   ManyFW allow targets (owner, table, chain, hook, priority when known).
   Unanalysable foreign rules are possible conflicts. Either outcome makes the
   whole plan non-applicable; Apply never applies a subset. The analysis is
   repeated against the live state at pre-mutation revalidation and again
   under the transaction lock; that live re-analysis, not the bundle's
   recorded observation, is the gate for foreign state. Foreign rule drift
   since planning that does not create a conflict is reported as an Apply
   warning. ManyFW-owned state is stricter: a bundle is bound to the
   `inet manyfw` state it was reviewed against (`manyfw bind`), and Apply
   refuses under the lock if that owned state changed, so a bundle bound
   before a newer ManyFW transaction cannot overwrite it. The binding is
   taken at bind time; it does not date the planner input itself.
6. **iptables-legacy.** Detected via kernel legacy table names and fixed
   read-only `*-legacy-save` invocations where present. Readable rules join
   the conflict analysis; unreadable or unparseable state is `unknown` and
   blocks Apply.
7. **JSON apply format.** Apply, checkpoint, and restore use nftables JSON.
   Each transaction stores its JSON document as a versioned change artifact,
   enabling future historical rollback.
8. **Exclusive creation and identity-bound replacement.** First Apply creates
   the table exclusively and fails if it already exists. Replacement and
   rollback delete the owned table only by the kernel handle of the verified,
   marked table in the same atomic batch, so a table recreated by another
   manager in between makes the batch fail instead of being deleted.

## Consequences

- One backend to test and review; iptables-specific enforcement milestones are
  removed from the roadmap.
- Some operators will see more refusals (legacy hosts, foreign drops). This is
  intended: an unprovable allow is never reported as applied.
- The support matrix must include firewalld (nftables backend), UFW over
  iptables-nft, hosts with iptables-legacy rules, and Docker in both firewall
  modes, all in disposable KVM before any support claim.
- Netlink-native submission without `nft` would need its own ADR.
