# Spec: nftables as the only enforcement backend, with conflict-aware Apply

Status: implemented and accepted on 2026-12-03 for the experimental
disposable-KVM scope, including the FORWARD drop-only extension. The
candidate-bound KVM evidence and the Architecture/Security review required by
the [security gate](../SECURITY.md#applyrollback-design-gate) are recorded in
[ADR-0005](../adr/0005-scoped-experimental-nftables-apply.md#amendment-acceptance-2026-12-03).
Governing decisions: [ADR-0006](../adr/0006-nftables-only-enforcement-backend.md)
and the amendment to [ADR-0005](../adr/0005-scoped-experimental-nftables-apply.md).
Where the text below says "proposed" or "candidate" it describes the scope as
specified before that acceptance.
Research basis: [PR #43 investigation](../research/pr-43-investigation.md).

## Problem Statement

An operator who writes a ManyFW policy expects the rules ManyFW reports as
applied to actually decide packet fate. Today the experimental Apply can
mislead them in several ways:

- An allow written by ManyFW is reported as applied even when another manager
  (UFW, firewalld, Docker, iptables-legacy) drops the same traffic later in the
  same hook. In Netfilter an `accept` only ends the current base chain; a
  `drop` anywhere is final. The operator believes a port is open when it is not.
- Rules loaded through iptables-legacy are invisible to `nft list ruleset` but
  still filter packets, so ManyFW cannot see conflicts at all on such hosts.
- The managed default deny drops everything for a family without exempting
  established/related return traffic, loopback, or ICMPv6 neighbor discovery,
  which can cut a host off and contradicts "defaults apply only to managed
  scope".
- Traffic to published Docker containers takes the FORWARD path after DNAT, so
  INPUT rules never protect it; ManyFW cannot currently express a block there.
- The backend direction is ambiguous: documents still mention iptables as a
  potential execution backend, and the first-apply path can merge into a
  pre-existing table instead of failing.
- The apply format is text, which is hard to version per change for a future
  historical rollback.

## Solution

nftables becomes the single, mandatory enforcement backend. ManyFW owns only
its marked `inet manyfw` table and never edits, flushes, or reorders anything
else. Verdict guarantees are explicit and asymmetric:

- A ManyFW **block** is guaranteed: a drop in ManyFW's chain is final.
- A ManyFW **allow** is guaranteed only inside ManyFW's table. When ManyFW
  detects a foreign rule that would drop traffic its allow is meant to admit,
  `plan` reports the conflict (which rule, which owner, which hook), and
  `apply` refuses the whole plan with the same explanation. The operator
  resolves it in the owning tool and re-runs.
- When a foreign rule cannot be analysed with confidence, it is treated as a
  possible conflict and blocks, never as "no conflict".

Capability is detected, never assumed: no nf_tables support or no `nft`
binary blocks Apply; active iptables-legacy rules are analysed if they can be
read and otherwise make the result `unknown` and block Apply. Installation
warns that nftables is required. Apply uses `nft` JSON input, producing a
versionable artifact per transaction. The managed default deny keeps return
traffic, loopback and ICMPv6 neighbor discovery working. The proposed FORWARD
candidate lets operators block traffic to published Docker containers with
explicit drop rules only, and ManyFW explains which Docker firewall mode is in
effect. FORWARD drops became an accepted experimental scope only after the
evidence and review gates above passed.

## User Stories

1. As an operator, I want ManyFW to use nftables as its only write backend, so that its behavior is predictable on every supported host.
2. As an operator, I want the installer to warn me that nftables is required, so that I know before installing whether my host is suitable.
3. As an operator, I want Apply to refuse with a clear reason when the kernel lacks nf_tables, so that ManyFW never pretends to enforce something it cannot write.
4. As an operator, I want Apply to refuse with a clear reason when the `nft` binary is missing or below the minimum supported version, so that I know exactly what to install or upgrade.
5. As an operator, I want `plan` to show the detected nftables capability and version, so that I can verify the backend before applying.
6. As an operator, I want ManyFW never to fall back to iptables, so that a missing capability never results in a different, unreviewed enforcement path.
7. As an operator, I want `plan` to tell me when one of my allows is dropped by another manager's rule, so that I don't believe a port is open when it is not.
8. As an operator, I want the conflict message to name the foreign table, chain, hook, priority, and owning tool when known, so that I can find and fix the conflicting rule quickly.
9. As an operator, I want `apply` to refuse the entire plan when any allow conflicts with a foreign drop, so that the firewall never ends up in a half-applied state I didn't review.
10. As an operator, I want the refusal to suggest resolving the conflict in the owning tool (edit or remove the foreign rule), so that I know the next step.
11. As an operator, I want ManyFW never to modify, delete, or reorder another manager's rules to make my allow win, so that ManyFW never breaks Docker, UFW or firewalld.
12. As an operator, I want my blocks to take effect regardless of what other managers accept, so that deny intent is always enforced.
13. As an operator, I want blocks that are redundant with an existing foreign drop to be reported as informational, not as conflicts, so that I'm not asked to fix something that is already consistent.
14. As an operator, I want foreign rules that ManyFW cannot fully analyse (marks, dynamic sets, conditional jumps, unknown expressions) to be reported as possible conflicts that block my allows, so that uncertainty is never reported as safety.
15. As an operator, I want ManyFW to detect active iptables-legacy rules, so that invisible rules can't silently override my policy.
16. As an operator, I want readable iptables-legacy rules to be analysed with the same conflict rules as nftables rules, so that legacy hosts get the same clear conflict reports.
17. As an operator, I want unreadable or unanalysable iptables-legacy state to make the result `unknown` and block Apply, so that ManyFW never claims a verdict it cannot prove.
18. As an operator, I want rules managed via iptables-nft to be treated as foreign nftables tables that are read-only to ManyFW, so that compatibility-layer users are handled correctly.
19. As an operator, I want the managed default deny to keep established/related return traffic working, so that enabling it does not break my outbound connections.
20. As an operator, I want the managed default deny to keep loopback traffic working, so that local services keep working.
21. As an operator, I want the managed default deny to keep ICMPv6 neighbor discovery and router advertisements working, so that IPv6 connectivity is not lost.
22. As an operator, I want these default-deny exceptions to be visible in `plan`, so that I understand exactly what the default allows.
23. As an operator, I want first-time Apply to fail if a `manyfw` table already exists without valid ownership, so that ManyFW never merges into an object it does not own.
24. As an operator, I want each Apply to produce a JSON ruleset artifact stored with the transaction, so that every change is versioned and auditable.
25. As an operator, I want the checkpoint and rollback to work from the same JSON representation, so that future historical rollback can reuse these artifacts.
26. As an operator, I want to block traffic to a published Docker container using a FORWARD drop rule, so that a container port that bypasses INPUT can still be closed.
27. As an operator, I want ManyFW to refuse any FORWARD allow or FORWARD base-chain drop policy, so that ManyFW never blocks traffic Docker legitimately forwards.
28. As an operator, I want FORWARD drops to apply after established/related return traffic is accepted in ManyFW's chain, so that existing container replies aren't cut unexpectedly.
29. As an operator, I want FORWARD rules to be planned from stable Docker identity and publish mappings rather than hand-written container IPs, and to be told when applied rules no longer match the live containers, so that a container restart or IP change never silently leaves a published port open. (Automatic reconciliation after container changes is a later roadmap item; until then a change requires re-plan, bind, and Apply.)
30. As an operator, I want ManyFW to detect whether Docker runs in iptables or native nftables firewall mode, so that the explanation of the packet path is accurate.
31. As an operator, I want an informational warning describing the Docker mode and packet path when FORWARD rules are planned, so that I understand why the block works the same in both modes.
32. As an operator, I want unknown Docker firewall mode to be reported as unknown, so that ManyFW doesn't explain a path it hasn't verified.
33. As an operator, I want ManyFW never to write to DOCKER-USER or Docker-owned nftables tables, so that Docker's own management keeps working.
34. As an operator, I want IPv4 and IPv6 to be covered equally for INPUT and FORWARD rules, so that a family is never silently left open.
35. As an operator, I want the chain priority of ManyFW's input chain to remain fixed and documented, so that its position relative to other managers is predictable.
36. As an operator, I want ManyFW to keep its rules after UFW or firewalld reload, or detect and report divergence if they are affected, so that I'm never misled after another tool reloads.
37. As an operator, I want flowtables and other bypass paths to keep refusing Apply, so that traffic that skips hooks is never claimed protected.
38. As an operator, I want conflict detection to re-run at pre-mutation revalidation, so that a foreign rule added between plan and apply is still caught.
39. As an operator, I want Apply to re-check foreign conflicts against the live state and to refuse a bundle whose ManyFW-owned state changed since it was bound, so that a stale plan can neither hide a new conflict nor overwrite a newer ManyFW transaction.
40. As a maintainer, I want the documentation to state that iptables is observed only and never written, so that contributors don't add an iptables execution path.
41. As a maintainer, I want the roadmap to contain no iptables enforcement milestone, so that the project direction is unambiguous.
42. As a maintainer, I want minimum kernel and `nft` versions recorded with the reason, so that support claims are traceable.
43. As a maintainer, I want KVM evidence for UFW and firewalld coexistence before any support claim, so that support is backed by real packet tests.
44. As a reviewer, I want all of this to remain inside the experimental, disposable-KVM-only authorization, so that no production claim is implied.

## Implementation Decisions

- **Backend policy (ADR-0006).** nftables is the only enforcement backend. iptables (legacy or nft compatibility) is observed only. There is no fallback. Missing nf_tables or `nft`, or an `nft` below the minimum version, is a hard capability failure that blocks Apply.
- **Capability observation.** The read-only Linux firewall observation records nf_tables query status, `nft` availability/version, and kernel version. Planner input carries these values; missing or unknown capability remains blocking. `plan --diagnostic-input` (`plan --input`) reports the supplied observation and does not independently query or mutate the live firewall. `plan --file POLICY --observe --experimental` (#65 stage 6) is the one-step alternative: it reads the live state itself (root, read-only, in a disposable guest like Apply, plus an `nft --check` capability probe that never commits) and plans the policy against it; the capabilities it establishes are the probe's, not declared.
- **Minimum versions.** The runtime compatibility gate currently requires `nft` 1.0.9 and Linux 5.10.0; rationale and security limitations are recorded in ADR-0006. These version floors do not prove vendor patch status or absence of unpatched CVEs.
- **Install-time warning.** The installer checks that the `nft` tool runs (`nft --version`) and prints a prominent "nftables required" warning when it does not. It never reads firewall state and cannot reliably probe kernel nf_tables support without privilege, so kernel support is left to runtime detection, which is authoritative. It does not install nftables or block installation.
- **Verdict model.** The final verdict of a hook is the conjunction across all base chains: accept is non-final per base chain, drop is final. ManyFW's block is guaranteed; ManyFW's allow is guaranteed only within its own table. ManyFW never mutates foreign objects to change that.
- **Conflict analysis in the core planner.** The planner compares each planned allow against observed foreign rules on the same family and any hook on its packet path that could drop the traffic, at any priority. This includes prerouting before INPUT/FORWARD and postrouting after FORWARD; unrelated hooks such as postrouting for INPUT are not treated as conflicts. The first terminal verdict in a rule controls. Missing rule identity, unsupported address families, unknown hooks, or unanalysable expressions remain possible conflicts rather than disappearing from analysis. Outcomes per allow: no conflict proven, conflict (with foreign table/chain/hook/priority/handle/owner when attributable), or possible conflict (analysis incomplete). Conflicts and possible conflicts are blocking diagnostics. Redundant blocks are informational.
- **Path analysis of allows (issue #55).** Each planned allow is followed through every foreign base chain on its packet path, in rule order, through `jump`, `goto`, `return`, and verdict maps; see [Conflict analysis: path model and decisions](#conflict-analysis-path-model-and-decisions-issue-55) for the model, the decision on each of the eight limits recorded in #55, their soundness arguments, and what remains. It replaces the earlier per-rule comparison, in which every rule in a regular chain was a possible conflict and `dnat`, `snat`, and `masquerade` were skipped. Planned blocks keep the per-rule informational notes.
- **Whole-plan refusal.** Any blocking conflict makes the entire plan non-applicable. Apply never applies a subset. The same analysis runs again against the live state at pre-mutation revalidation and under the transaction lock; foreign drift that creates no conflict is an Apply warning. Bundles are bound to the ManyFW-owned table state (`manyfw bind`) and Apply refuses under the lock if that owned state changed.
- **Legacy detection.** Detect iptables-legacy activity via `/proc/net/ip_tables_names` and `/proc/net/ip6_tables_names`, then use `iptables-legacy-save -c` and `ip6tables-legacy-save -c` with fixed read-only argument vectors. Readable rules are normalized with their family, table, chain/hook, verdict and supported packet predicates, and join the same conflict analysis as nftables rules. Unsupported predicates remain possible conflicts; an active but unreadable or malformed dump yields `unknown` and blocks Apply. No active kernel legacy table names means no legacy diagnostic.
- **Default deny shape.** The managed default deny is rendered after explicit exceptions in ManyFW's own chain: established/related, loopback ingress, ICMPv6 neighbor discovery/router advertisement, and (with an IPv6 default, owner decision 2026-12-09) the DHCPv6 client accept `ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`. Exceptions are shown in plan output. The base-chain policy remains accept; deny is expressed as family-matched rules.
- **Table creation.** First Apply creates the table exclusively and fails if it already exists; existing tables follow the current ownership-marker verification.
- **JSON apply format.** The adapter emits nftables JSON for apply, checkpoint, and restore. The JSON document is stored with the transaction record as the versioned change artifact. Reads continue using `nft -j list`. Text-script paths are removed once JSON parity is verified.
- **Proposed FORWARD drops.** The candidate FORWARD operation supports drop-only rules in a ManyFW-owned `inet` base chain on the forward hook at fixed priority `-300`, with accept policy. It accepts established/related first, then applies drops matched on the original destination of a connection Docker translated: `ct status dnat`, the `ct original` host address when the publication names one, the host port, and the protocol. The publication comes from Docker stable identity and publish mappings; the container address is not matched (owner decision 2026-12-03, superseding the 2026-12-02 binding to observed container targets), so a drop keeps covering a recreated or readdressed container. Apply still requires the planned container targets to match live Docker. `manyfw forward-check` reports, read-only, a publication that moved, disappeared, or now serves another identity; then re-plan, bind, and Apply. Docker-owned chains, including `DOCKER-USER`, are observed but not written or required as an insertion point. FORWARD allow rules and FORWARD default-drop policies are refused. FORWARD execution was enabled in default builds only for the final candidate, whose candidate-bound disposable-KVM evidence and separate Architecture/Security review are recorded in ADR-0005.
- **Asymmetric FORWARD applicability.** For a verified, explicit schema v1 drop-only plan (a schema v2 plan, allow default and explicit drops included, keeps the ordering gates unless its foreign ruleset is fully read: #65 stage-2 third audit) targeting an observed Docker NAT publication, uncertainty limited to foreign chain ownership or priority metadata does not itself block applicability: an unknown foreign drop can only make the requested drop redundant, and a foreign accept cannot override ManyFW's terminal drop. This holds for packets that reach ManyFW's forward chain. A foreign rule can divert them first: a `tproxy` in prerouting delivers the published traffic locally, so the proxy's own connection leaves through OUTPUT, and a `queue` hands the verdict to a user-space program whose decision this analysis cannot see. A plan with FORWARD drops is therefore refused while any foreign nftables rule uses `tproxy` or `queue`, or the iptables-nft `TPROXY` or `NFQUEUE` target, or a readable iptables-legacy rule uses the `TPROXY`, `NFQUEUE`, or `QUEUE` target, wherever that rule sits. Userland-proxy publications remain a named limit of the FORWARD drop. Those limitations remain visible in plan diagnostics. Unanalysable foreign rule expressions remain preserved in rule observations and diagnostics; they do not become a global observation-incomplete blocker for this deny-only plan. Incomplete host interface, address, or listener observations still block. The host route collector's specific `CurrentNamespaceOnly`, `PolicyRoutingIncomplete`, and `UnsupportedDimension` limitations may remain visible without blocking this deny-only plan because the plan does not use route observations to claim reachability or infer a packet path; malformed/unavailable route observations and every other unclassified observation limitation still block. The plan also requires owner-bound INPUT default-Allow scopes for both address families; it does not implicitly create INPUT scopes to accompany a FORWARD rule, so a missing/unknown INPUT ownership scope blocks before transaction conversion. Unknown hooks, malformed or incomplete ruleset data, unknown runtime capability, unresolved publication identity/mapping, and unsupported packet paths block. Apply independently revalidates the complete live nftables state, flowtable absence, ownership boundary, and exact publication target before mutation. This is not a claim that traffic outside the verified published path is controlled, nor a reachability guarantee.
- **Docker mode detection.** The Docker adapter reads Docker Engine `GET /info` `FirewallBackend.Driver` using the API version advertised by that daemon and reports iptables, native nftables, or unknown; absent, unsupported, malformed, or unrecognized data stays unknown. This is informational and never by itself blocks planning. A published NAT endpoint follows DNAT then FORWARD, where a ManyFW-owned drop has the same effect in either Docker mode. In iptables mode DOCKER-USER is mentioned only when its observed presence/absence is known; its name alone does not prove ownership. Native nftables mode does not provide DOCKER-USER. Userland-proxy publications traverse host INPUT instead of the DNAT/FORWARD path. Unknown mode is reported without inferring an unverified Docker path. ManyFW never writes DOCKER-USER or Docker-owned tables. Native mode also needs persisted forwarding: Docker's native nftables backend does not enable IP forwarding itself and refuses to start when `net.ipv4.ip_forward` (and, for IPv6 publications, `net.ipv6.conf.all.forwarding`) is disabled. Persist these sysctls on the host, for example in `/etc/sysctl.d/`, so dockerd starts after a reboot; a runtime `sysctl -w` does not survive it. ManyFW never changes these sysctls; they are host prerequisites of that Docker mode.
- **Input priority.** The input chain keeps priority −300. Behavior after UFW/firewalld reload is validated in KVM.
- **Out-of-hook bypass.** Flowtable refusal and existing unsupported-path refusals remain.

## Conflict analysis: path model and decisions (issue #55)

Owner decision of 2026-12-03: limits 1-4 (possible false "no conflict") fail
closed; limits 5-8 (unnecessary refusals) are modelled for their common
non-dropping shapes; no interface is special, so interface names are only
ever compared as names. Uncertainty is never reported as safety: a finding
on a path that crossed anything this model cannot decide is a blocking
possible conflict.

Two scope decisions below were **confirmed by the owner (2026-12-03)**; each is one
named constant in `crates/manyfw-core/src/backend/paths.rs`, so it can be
flipped in one place: `TRANSPORT_CONNTRACK_SCOPE` (the conntrack states of
TCP/UDP allows) and `LOCAL_ORIGIN_SOURCES_ONLY_LOCAL` (the sources of locally
generated traffic).

### The model

- **Input.** The adapter turns `nft -j list ruleset` (ManyFW's own table
  excluded) and every readable iptables-legacy dump into ordered chains: each
  rule is its matches and statements in evaluation order. Apply reads the
  same live state again before mutation, together with this host's local
  sources (below; rtnetlink addresses and routes and the
  `ip_nonlocal_bind` sysctls, read-only). A listing that is not a single readable object
  list, a chain declared twice, a rule in an undeclared chain, set or map
  elements listed outside their set or map, or a table in a family this
  model does not read (`arp`, `bridge`, `netdev`) gives no path to follow:
  every allow is a possible conflict.
- **Traffic.** An allow is a set of packets: its family and protocol, its
  source networks, its destination address when the rule names one (any
  address otherwise), its ports, its exact ingress interfaces (any when it
  names none or a pattern; a pattern also makes every finding possible), its
  conntrack states (below), and destination route types `local` (TCP) or
  `local`, `broadcast`, `multicast` (UDP, ICMP).
- **Conntrack states.** An ICMP or ICMPv6 allow admits every message type,
  and conntrack leaves neighbour discovery and multicast listener messages
  (ICMPv6 types 130-136 and 143) untracked and unmatched replies or errors
  invalid, so those allows are analysed in all five states. *Scope decision,
  confirmed by the owner (2026-12-03):* a TCP or UDP allow is analysed for the
  packets of the connections it admits (`new`, `established`, `related`); a
  drop of `invalid` packets (conntrack could not attach them to a valid
  connection) or of `untracked` ones (marked by a `notrack` or `CT
  --notrack` rule, itself a rewrite here, or by a module outside this
  observation) is not a conflict for it (`TRANSPORT_CONNTRACK_SCOPE`).
- **Paths.** Traffic from another host crosses PREROUTING then INPUT;
  locally generated traffic crosses OUTPUT, POSTROUTING, and then, looped
  back, PREROUTING and INPUT. Each base chain on a path is evaluated on its
  own (an `accept` ends only its own base chain). Chains on a hook this model
  cannot place are on every path and make every finding possible. *Scope
  decision, confirmed by the owner (2026-12-03):* locally generated traffic carries a
  source address this host holds; sending from another one needs a
  non-local bind (`IP_FREEBIND`, which any process may set on its own
  socket, or `IP_TRANSPARENT`, raw sockets, `ip_nonlocal_bind`), which is not the traffic an allow scoped to another host's address
  admits. This host's local sources are its addresses, the prefixes of
  routes that may deliver locally in any table (`local`, `anycast`, or a
  type the reader does not name; AnyIP), and loopback. Apply reads them per
  family: from routes it takes only the type, table, destination and
  prefix (a preferred source, preference, cache information, metrics, next
  hops and the like select a path and never make a prefix local, so they
  never make a family unknown). A family is unknown when the address dump
  fails or is partial, its route dump fails, holds a malformed record, or
  shows no local table, or its `ip_nonlocal_bind` sysctl does not read `0`
  (a missing `net.ipv6.ip_nonlocal_bind`, as when IPv6 is disabled at boot,
  is unknown for IPv6 only, never read as `0`). Every finding on the
  local-origin path of an unknown family carries the reason as a note
  (`[locally generated traffic was analysed for every allowed source: this
  host's IPv4 local sources are unknown: ...]`); a finding equal to one from
  the remote path is the same finding with that note, and Apply's refusal
  carries every note of the analysis once, whichever finding it reports
  (issue #63). The planner derives
  them per family by the same rule (`paths::plan_local_sources`): a family
  is known only when the snapshot's addresses and routes are complete, every
  route record of that family is well formed (its destination of that
  family, its prefix length at most 32 or 128, as Apply's reader requires),
  its routes include the local table, and the `ip_nonlocal_bind` sysctl the
  host snapshot records read-only for it reads `0`; its sources are then its
  addresses and its `local`, `anycast` and unclassified route prefixes. A
  snapshot without the sysctls (taken before issue #63, or a diagnostic
  input that omits them) leaves both families unknown. Local sources a
  planner input already carries (nothing in this repository supplies them)
  are ignored except that a family the input marks unknown is unknown: a
  supplied source counted as this host's could stop the rewrite fallback
  below and hide a conflict. The plan's `unknowns` name every unknown family
  a planned allow uses (`plan-time IPv4 local sources are unknown:
  <reasons>`), whatever made it unknown, and the plan records each as a
  typed advisory (`local_source_advisories`: family and reasons) that only
  the planner produces, where its conflict analysis used every allowed
  source of that family. *Owner decision (2026-12-04):* such an advisory
  does not keep the plan from being applied, unlike every other unknown:
  that family was analysed for every allowed source (fail closed), and
  Apply re-reads all of it live. Only planner provenance grants that
  exception: Apply converts the plan with
  `TransactionPlan::from_planner_input`, which computes the plan from the
  bundle's input itself and sets aside an `unknowns` entry only when it is
  exactly the rendering of one of that plan's typed advisories for a family
  a planned allow uses. The raw `TransactionPlan::from_diagnostic_plan`
  takes a plan as given, so every unknown blocks it, advisories included
  (only the verified forward-drop limitations do not). Bind and Apply also
  recompute the whole plan from the bundle's input and compare it, so a
  bundle whose advisories are missing (written before the field) or forged
  is refused as stale. (Before this decision every allow plan
  from a snapshot without the evidence, such as the KVM harness bundles,
  was refused as "transaction is not in an applicable state"; packet-verdicts
  run 47352271698. Apply's refusal of a plan it cannot apply now lists the
  plan's block reasons and blocking unknowns.) When they are known, the local-origin path's allowed traffic is
  analysed only for the allowed sources among them, and that analysis is
  skipped when there is none; but when a source rewrite on that path
  (`snat`, `masquerade`, a field set, or an unknown statement) can produce
  an allowed source this host does not hold, for every allowed source. Its pre-image passes always
  run, with the local sources. When a family's local sources are not known,
  every allowed source of it is analysed (`LOCAL_ORIGIN_SOURCES_ONLY_LOCAL`).
  Packet-verdicts run 47238659502 still refused the suite's allow: the host
  observation's route reader then marked every route with such an attribute
  partial, so every live Linux route dump was partial and the target's
  local sources were unknown. Apply reads them with the reader above; the
  host reader now also reads real dumps completely (route record
  completeness in `docs/specs/issue-4-host-discovery.md`), so the planner
  can use them too.
- **Evaluation.** The traffic is carried rule by rule and split exactly on
  every modelled match: protocol, source and destination networks,
  destination ports, input interface names, conntrack state, and destination
  route type (`fib daddr type`, xtables `addrtype --dst-type` without an
  interface limit). Only literal values are compared, and the elements of the
  [named sets the security model lists](../SECURITY.md#foreign-named-sets)
  (2026-12-25): any other named set (`@name`), a variable, an expression, or a
  route type name outside the kernel's set leaves the match opaque. `ip protocol` carries its implied IPv4 dependency
  in an inet table. A conntrack-state match in a chain that may run before
  conntrack (PREROUTING or OUTPUT at priority -200 or lower, an unknown
  priority, or an unplaced hook) is opaque. A match outside that set is
  read-only but undecided: both outcomes are followed and the traffic
  becomes uncertain. `accept` removes traffic; `return` hands it back to the
  caller; `jump` and `goto` follow the target (a `goto` returns to the
  caller's caller, so one from a base chain falls through to its policy); a
  verdict map with literal elements, inline or in a named map whose flags
  are at most `constant` and `interval`, is split by key, and a lookup miss
  ends the rule; a policy drop applies to whatever reaches the end of a base
  chain. A drop or reject that some traffic reaches is a conflict when the
  traffic is certain and a possible conflict otherwise. Nesting deeper than
  32 levels, a transfer to an unobserved or base chain, more than 200 000
  evaluations per allow and path in one pass (800 000 over the repeated
  passes of the allowed traffic), and more than 200 000 steps of the
  rewrite-relevance search (each remaining rewrite then counts as relevant)
  are possible conflicts.
- **Statements.** Counters, logging, and comments change nothing. A set or map
  update is an undecided match: it may end the rule (its embedded limit
  exceeded, or the element not added). Every other statement either rewrites (`dnat`, `redirect`,
  `snat`, `masquerade`, field or mark set, `notrack`, xtables `DNAT`, `SNAT`,
  `MASQUERADE`, `REDIRECT`, `MARK`, `CONNMARK`, `TCPMSS`, `CT`) or is unknown
  (`queue`, `tproxy`, `dup`, `fwd`, `synproxy`, flow offload, an unverified
  xtables extension, a verdict map with other flags, anything
  unrecognized); an unknown statement the traffic reaches is a possible
  conflict. A NAT statement that names a family (`dnat ip to` in an inet
  table) translates only that family; a packet of the other family passes it
  unchanged and continues with the rest of the chain.
- **xtables parameters.** nft JSON shows an xtables extension only by name.
  In an iptables-nft table (`ip`/`ip6` `filter`, `nat`, `mangle`, `raw`,
  `security`) a rule holding one keeps every native match nft shows and adds
  the matches and target of its `iptables-save -c` line (both describe the
  same rule, so their conjunction is exact; a match the line omits still
  narrows it). The line is used only when the save command is the nf_tables
  variant (`iptables-save --version`) and the whole table correlates: the
  same chains (the dump may also list an empty, accept-policy built-in chain
  iptables-nft has not registered), the same number of rules in each, and at
  every position the same target, every nft extension named by the line, and
  every exactly read nft condition present in it. Otherwise the extension
  stays unknown (fail closed). The two reads are separate; a change between
  them fails correlation in practice, and a change after both is the same
  window every read-then-act check has.

### Decisions

| # | Limit | Decision |
| --- | --- | --- |
| 1 | Packet-field rewrites | Fail closed (below) |
| 2 | Local-origin traffic | Fail closed: OUTPUT and POSTROUTING are on the path of every INPUT allow whose sources may be local |
| 3 | `dnat`, `snat`, `masquerade` skipped | Fail closed: analysed as rewrites; a destination translation of the allowed traffic is a conflict |
| 4 | Single traversal, re-injection | Documented limit (below) |
| 5 | Docker published ports, iptables mode | Modelled |
| 6 | Any jump into a non-empty chain | Modelled |
| 7 | iptables-legacy user chains | Modelled |
| 8 | Unmodelled statements (`log`, `limit`, `xt`) | Modelled for the verified shapes; the rest stay unknown |

**1. Rewrites (fail closed).** Let ManyFW's own chain (input, priority
-300) be the point that decides the allow. (a) A rewrite the allowed traffic
reaches before that point refuses the allow unless it is a source
translation and the allow does not restrict the source: the packet may leave
the allow or be routed elsewhere, and no later rule is compared against the
original fields. (b) A rewrite after that point cannot undo the accept; the
rewritten field is unknown, never the original value, in the rest of its
chain and in every base chain that may run after it: a later hook, a higher
priority, the same priority (base chains with equal priority run in an
unspecified order, both ways), and every chain whose priority or hook is
unknown (which also widens every other chain). Every finding there is
possible. (c) Every field rewrite that traffic which is not the allowed
traffic reaches before that point is recorded with what it reads and what
it produces; a `masquerade` produces one of this host's local sources when
they are known (any source otherwise), and several rewrites in one rule are
ordered events of their own, so a field set followed by a second set or a
translation chains. A rewrite is relevant when what it produces, followed through
the rewrites that may run after it (up to six; reaching the bound counts as
relevant), may become the allowed traffic. A drop or unknown statement that
may reach the input of a relevant rewrite before it refuses the allow (each
event is identified by its statement and step, so rules printed with the
same location, such as handle-less iptables-legacy rules, are still paired;
an unknown statement, recorded as both, is not paired with itself), and
so does one that traffic a relevant rewrite has already turned into the
allowed traffic reaches later in the same chain. Soundness: a packet's
fields change only through a statement; by induction along the path order,
while no reachable rewrite has applied, each comparison sees the values the
allow names; (a) refuses the first reachable one; (c) covers packets whose
earlier values differed, through any chain of rewrites; (b) compares nothing
against stale values in any chain that may follow. The example in #55 (drop
on 8443, later 8443 rewritten to the allowed 443) is refused by (c), and so
are a drop on 8443 before `8443 -> 9000` then `DNAT 9000 -> 443`, a drop on
443 after `accept 443; 8443 -> 443` in one chain, and an OUTPUT drop on a
source a later POSTROUTING SNAT turns into the allowed one.

**2. Local-origin traffic (fail closed).** Including OUTPUT and POSTROUTING
for every INPUT allow whose sources may be this host's is the sound option:
locally generated traffic to a local address crosses both before it is
looped back. Refusing whenever those chains hold a possible drop would also
refuse Docker's nat OUTPUT jump, which drops nothing. Ingress-interface
matches are undecided there (there is none yet). The sources follow the
owner-confirmed scope decision above. Packet-verdicts run 47208229015 refused the
suite's allow from the peer `192.0.2.2` because of the target namespace's
routed masquerade (`ip saddr 192.0.2.0/24 ip daddr 198.51.100.0/24`); no
address of that namespace is `192.0.2.2`, so no allowed traffic is local
there, and the refusal was an over-refusal this decision removes.

**3. NAT statements (fail closed).** A `dnat`/`redirect` of the allowed
traffic in PREROUTING or OUTPUT routes it away from this allow: a conflict
when its target is a literal address and the traffic is certain, a possible
conflict otherwise. `snat`/`masquerade` follow decision 1.

**4. Single traversal (documented limit).** A packet forwarded and
re-injected into the same namespace (a veth pair between VRFs) is a second
traversal whose earlier FORWARD and POSTROUTING steps are not followed, and
the destination route type is taken from the local routing table. Following
re-injection needs the namespace's device topology and policy routing, which
the observation does not collect; failing closed would put every FORWARD
rule on every INPUT path and refuse every allow on a Docker host. Hosts with
VRF devices, AnyIP routes outside the local table, or looped veth pairs are
outside the supported scope. A PREROUTING interface match proves the traffic
differs only when every interface the allow names is an observed `tun`,
`wireguard`, or `bridge` link with no master (owner decision, 2026-12-30; a VRF can change the ingress
interface of others), and otherwise proves an overlap only when the allow
names no interface or all of it matches. A trailing `*` in an nft interface
name is a prefix and `\*` a literal asterisk; an allow naming no interface
is never disjoint from a prefix.

**5. Docker, iptables mode (modelled).** Derived from moby's
`iptabler`/`nftabler` goldens and the KVM capture. The nat `PREROUTING` and
`OUTPUT` jumps into `DOCKER` (with `addrtype --dst-type LOCAL` read from the
dump) are followed; each `DOCKER` rule `! -i <bridge> -p tcp --dport <host
port> -j DNAT --to-destination <container>:<port>` is disjoint from an allow
on another port and a conflict for the published port (the traffic leaves
INPUT). The per-container raw `PREROUTING` drop (`-d <container> ! -i
<bridge> -j DROP`; no port) matches the container address, so it is
disjoint from an allow bound to a host address. For an allow that names no
destination (`host:self`) it is disjoint too when the host's deliverable
destinations (its addresses, the local table's local, broadcast, anycast and
AnyIP routes, multicast and the limited broadcast: `plan_local_delivery`,
read live by Apply) are observed completely for the family and the container
address is none of them: an INPUT allow is addressed to this host, so a drop
that requires another destination cannot concern it (KVM run 48409859852:
the drop refused every `host:self` allow, SSH included, on a Docker native
nftables host). A container address that is one of the host's, an incomplete
observation, and a drop with no destination restriction still refuse. The
residual: an address of such a drop that is added to this host later would
make the drop apply to host traffic; it only ever drops (availability),
never admits, and Apply analyses the live state again. A FORWARD or OUTPUT
allow is not narrowed. The `POSTROUTING` masquerade of the bridge subnet is a source
translation (decision 1). Docker's filter drops are reachable only from
FORWARD. Native nftables mode has the same shapes in `ip docker-bridges`
with static named verdict maps.

**6. Jumps (modelled).** A transfer is followed instead of being a possible
drop. Soundness: the kernel enters a regular chain only through a `jump` or
`goto` verdict, and every verdict source in a table (rules, inline maps,
named maps whose elements cannot change: no flags, or only `constant` and
`interval`, which change how keys are stored, and the key parser reads each
key exactly or refuses) is in the listing; a lookup in a map with any other
flag is unknown, and elements listed outside their map make the listing
unanalysable. A chain nothing transfers to never runs. This is what lets an
allow UFW or firewalld also permits pass: UFW's `ufw-not-local` returns
every local, multicast, and broadcast destination, and its `ufw-user-input`
accept ends INPUT for that traffic before the drop policy.

**7. iptables-legacy user chains (modelled).** Legacy dumps are read with
the same `iptables-save` grammar into chains, built-in chains with their
Netfilter hook and priority (raw -300, mangle -150, nat -100/100, filter 0,
security 50), and followed like nftables chains.

**8. Statements (modelled where verified).** `log`, `counter`, `NFLOG`, and
comments change nothing. `limit`, `quota`, `meter`, and nftables `set` and
`map` updates are undecided matches (an update ends the rule when its embedded
limit is exceeded or the element cannot be added; corrected 2026-12-24). xtables matches `addrtype`, `conntrack`, `state`,
`comment`, `limit`, `mark`, `connmark`, and `hl` never hotdrop; `tcp`, `udp`, `icmp`,
`icmp6`, `multiport`, and `rt` hotdrop only a truncated or malformed header
(`rt` and `hl`, both undecided, since the owner decision of 2026-12-24), which
conntrack classifies `invalid` (outside the TCP/UDP scope above; an ICMP
allow is analysed in every state, and those matches carry the protocol
dependency the allow's own protocol decides). A rule made only of matches
and no-op statements is skipped whatever it matches. Tailscale's two
`CONNMARK` rules, proven from the correlated dump, write only marks
([ADR-0007](../adr/0007-host-enforcement.md#2026-12-30-tailscale-and-docker-hosts));
every other `CONNMARK` rule is a rewrite.

### Schema v2 FORWARD allows (#65 stage 2)

Schema v2 plans FORWARD allows (ADR-0007 4.4). Each is analysed on the
forward path (PREROUTING, FORWARD, POSTROUTING, and unplaced chains first),
decided by ManyFW's forward chain at priority -300, with decisions 1-8
unchanged. Four further decisions apply to FORWARD allows only; INPUT
allows, and therefore every v1 plan, are analysed exactly as before.

| # | Limit | Decision |
| --- | --- | --- |
| 9 | Docker's DNAT of a published service | Modelled: the one expected rewrite of an allow to that publication |
| 10 | Output interface | Modelled on FORWARD and POSTROUTING for FORWARD allows; opaque elsewhere, as before |
| 11 | A publication that names no host address | Its original destination is this host's local addresses when they are known |
| 12 | Forwarded destination type | Never local (that traffic takes INPUT, planned separately) |
| 13 | A local translation before a v2 `cidr:`/`zone:` FORWARD deny | Fail closed: refused unless provably disjoint from the denied traffic |
| 14 | Docker's DNAT excluding the target's bridge as ingress | Modelled: the v2 allow excludes the same interface |

**9. The verified Docker DNAT (modelled, by identity).** A v2 allow to a
published Docker service matches the conntrack original of a translated
connection (`ct status dnat`, `ct original` host address when the
publication names one, `ct original proto-dst`) and the translated
destination (the container addresses and port), so the allowed traffic has
two forms: the publication tuple before Docker's DNAT, and the container
tuple after it (routed out of the container's bridge). Apply runs the NAT
verifier against the very listing the analysis reads and locates each
verified DNAT rule in it (`VerifiedDnat`): a native rule by its table, chain,
and handle; an iptables-nft `DOCKER` rule by its position among the
frontend dump's nat `-A DOCKER` lines, which must be the same position in
the listing's `nat DOCKER` chain (the same number of rules, that one an
xtables `DNAT`). Each also names the prerouting base chain that runs it
(the chain itself, or the one prerouting base chain of its table that jumps
to it) and that chain's actual priority. Only those occurrences, run from
that base chain at that priority, are the expected rewrite: the traffic
leaves the chain translated without a finding, and in the pre-image pass it
is not a rewrite to follow. Every other translation keeps decisions 1 and 3,
a translation to the same container target included (another chain, another
original destination, another priority): it refuses (`translates the allowed
traffic to ...`). Without a located identity even Docker's own DNAT refuses
(fail closed); an opaque xtables `DNAT` without the iptables-nft dump cannot
be located either. The translation's place is the verified base chain's
priority, never an assumed dstnat priority: PREROUTING chains below it see
the publication tuple, above it the container tuple, that base chain itself
the publication tuple, and a chain at the same or an unknown priority both;
FORWARD and POSTROUTING see the container tuple; with no located identity
every PREROUTING chain sees both. Soundness: the main pass follows the
publication tuple through every chain before the located DNAT and the
container tuple through every chain after it, and a chain whose order
relative to it is unknown sees both; that DNAT's pre-image is the
publication traffic itself (it keeps the source and turns exactly the
publication tuple into the container tuple), which the main pass already
follows, so skipping it as a rewrite loses no packet. Apply's search for
other translations of the published port and protocol
(`conflicting_port_translations_captured`, over the same capture as the
verifier) reads them by verdict (owner decision, #65 stage-2 re-audit): for
a v2 *allow* only the located occurrences are exempt, so another rule
translating to the same target is another translation and refuses; for a
*drop* (v1 and v2 alike) every translation to the publication's own
container target and port is exempt, as before stage 2, since the drop
covers that same service whichever manager translated to it.

**10. Output interface (modelled for FORWARD allows).** `oifname` and
iptables `-o` are read as an output-interface condition (patterns and sets
stay opaque). For a FORWARD allow the class carries its output interfaces:
the destination zone's interfaces, or the container's bridge for a
published service (the v2 allow names it, and so matches it, so the class
is exact); every interface otherwise. The condition is decided only on
FORWARD and POSTROUTING of a FORWARD allow, where the routed output
interface exists; on every other chain and for every INPUT allow it stays
opaque (both branches, possible findings), exactly as before it was
modelled, so no v1 result changes. This is what lets an allow to a
published service pass Docker's iptables `DOCKER` chain (`-d <container>
! -i <bridge> -o <bridge> ... -j ACCEPT` then `! -i <bridge> -o <bridge>
-j DROP`) and native mode's `oifname` verdict map. The planner and
Apply refuse a v2 allow whose bridge does not resolve and correlate with its
link; an operation that names none (a hand-built plan) would meet the
FORWARD policy drop for the other interfaces here and be refused too.

**11. Local original destination (modelled).** Docker translates a
publication only for a local destination (`--dst-type LOCAL`, `fib daddr
type local`), and Apply refuses any other destination translation for the
publication's protocol and host port. When this host's local addresses are
known (Apply reads them live; the planner when the snapshot proves them),
the original destination of a publication that names no host address is one
of them, so Docker's per-container raw drop of the container address is
disjoint from it. Unknown local addresses keep every address (fail closed).

**12. Forwarded destination type.** A FORWARD allow's traffic is routed,
so its destination type is never local; a v2 destination that may hold one
of this host's local sources is also planned on INPUT, where decisions 1-8
analyse it as any INPUT allow.

**13. Local translation past a FORWARD deny (fail closed; #65 stage-2 Opus
audit, H1).** A v2 FORWARD deny (or reject) to a `cidr:`/`zone:`
destination is decided on FORWARD; a foreign destination translation before
it whose result is local delivers the denied traffic to a local socket
instead (a transparent proxy: `iptables -t nat -A PREROUTING -i lan0 -p tcp
--dport 80 -j REDIRECT --to-ports 3128`). The deny's traffic (its sources,
input interfaces, destination networks, ports, a non-local destination type)
is walked through PREROUTING (and chains on hooks the model does not place)
by the same path model as an allow's, main pass only, every allow finding
suppressed; a rewrite (a destination address or port set, a source
translation, a non-local `dnat`) is followed rather than reported, widening
its field for the rest of its chain and, on the next round, for every chain,
until the widening stops growing (so `ip daddr set` or `tcp dport set`
followed by a redirect of the rewritten traffic is refused, and the same
rewrite alone is not). Each
statement that traffic may reach is refused when its result may be local: a
`redirect` (native, xtables, legacy), a `dnat` to one of this host's
addresses or local (AnyIP) routes, to loopback, or to an unobserved target,
a destination-address rewrite that may be local, and every unknown
statement or unresolvable transfer (NETMAP, an uncorrelated xtables target:
its target is unknown, so it counts as local). A `dnat` to another host
forwards the traffic and is not this finding. Unknown local addresses make
every `dnat` count as local. Provably disjoint translations (another port or
protocol, another destination network, a local destination type, as
Docker's own DNAT is) are admitted; an input interface is not disjoint
before routing (a VRF can change it, decision 1's rule for allows, narrowed
on 2026-12-30 for allows that name only `tun`, `wireguard`, or `bridge`
links), so a redirect on another interface is still refused for a deny that
names none of those. OUTPUT carries locally
generated traffic, which never reaches FORWARD. A FORWARD deny *default*
leaves redirected traffic to the INPUT deny default of the same layout.

**14. The DNAT's excluded ingress (modelled; #65 stage-2 Opus audit).**
Docker's DNAT excludes the target network's own bridge as ingress (`! -i
docker0`, `iifname != "docker0"`): a container on it reaching the published
port is not translated. That bridge holds an address of the family, so for a
publication on every address (`docker run -p 8080:80`) the exclusion used to
leave the mapping unverified. The verifier now admits an exact excluded name
when it is not an interface the publication is reachable on (as before), or
when it is the target network's own bridge passed by a v2 allow (its bridge,
verified by name and ifindex) and some other interface still reaches the
publication; patterns never. Drops pass no bridge, so v1 and drops are
unchanged. The located DNAT records what it excludes (`VerifiedDnat.
excluded_ingress`); the planner copies it into the allow
(`excluded_source_interfaces`), which the layout emits as `meta iifname !=
B` (only on a v2 FORWARD allow to a published service, only its own bridge),
so the allow's domain is the DNAT's; the analysis gives the allow's traffic
every input interface but B. Apply and `forward-check` refuse (drift) a live
DNAT excluding other interfaces than the reviewed allow, and the planner
refuses an allow whose source interfaces are all excluded (it admits
nothing). Docker lists one DNAT per publication, so an earlier `DOCKER`
rule may exclude another network's bridge: it is not this publication's,
and it shadows it only when its protocol, port, and address are not
provably disjoint (the native listing was already read so). A wildcard
publication still needs its local-destination proof,
and a drop matching only a literal destination this host does not deliver
locally (Docker's direct-routing drop of the container address) is disjoint
from its traffic only when this host's addresses and local routes are known.

Negative tests (`crates/manyfw-cli/src/nft_apply/conflict_fixtures.rs`,
`v2_*`): a FORWARD drop of the translated traffic, a raw drop of the
publication before the DNAT, a DNAT to another container, a missing
bridge, a missing iptables-nft dump, and a routed allow under UFW's or
Docker's FORWARD drop policy each refuse; so do another rule translating
to the same container target (from the same or a non-local original
destination), Docker's own DNAT without a located identity, and a filter
between Docker's nonstandard nat priority (-50) and the dstnat priority
(-100) that drops the publication tuple. Docker's own iptables and native
nftables rules admit the allow. `manyfw-linux` tests locate the identities
(native handle, iptables-nft position) and exempt only them from the
translation search.

### Schema v2 OUTPUT (#65 stage 3)

Schema v2 plans OUTPUT rules for `host:` sources (ADR-0007 4.4), decided by
ManyFW's `output` chain at priority **-180** (after conntrack, before mangle
and dstnat). Its traffic is locally generated and not local: the chain
accepts every packet leaving through `lo` (every destination this host
delivers to itself) before its rules. Decisions 1-8 apply unchanged;
decisions 15-17 apply to OUTPUT operations only, and decision 18 to every
deny's bypass analysis (FORWARD denies included, a stricter stage-2
result); INPUT and FORWARD allow analyses, and therefore every v1 result,
are unchanged. The #65 stage-3 audit tightened 15-17 and added 18; its
re-audit tightened them again (route-changing writes, the identification of
rewrite targets, the evidence a deny needs).

A deny's bypass walk needs foreign rules whose statements were observed: a
flat projection (`statements_observed` false) carries the drops and rejects
but none of the translations and rewrites the walk looks for, so a deny
planned from one (OUTPUT or FORWARD) is refused for insufficient evidence
(re-audit item 5). The nftables reader turns a `mangle` statement into a
rewrite only when it identifies its target: an address or a destination
port, or a `meta` or `ct` key (a mark, a priority, a conntrack mark, label,
or zone). Any other target (another header field such as the DSCP, a raw
payload offset, an extension header or TCP option) is an unknown statement
(re-audit item 2). A route-changing write is a source or destination
change, or a write of an identified non-address field (a mark changes the
policy route; the others are counted with it); a destination port rewrite
is not.

| # | Limit | Decision |
| --- | --- | --- |
| 15 | The output path of an OUTPUT allow | Modelled: OUTPUT then POSTROUTING, decided at -180; every source for `host:self`; a route-changing write on OUTPUT refuses it |
| 16 | A destination or source change before an OUTPUT deny | Fail closed: refused unless provably disjoint; ties evaluated in both orders |
| 17 | Rerouting around ManyFW's output chain | Fail closed: an interface deny is refused by a reachable route-changing write before, at, or after -180 |
| 18 | The conntrack state of a deny's traffic | Every state: the owner's conntrack scope restricts allows only |

**15. The output path (modelled).** An OUTPUT allow's traffic crosses
OUTPUT, then POSTROUTING (`paths_for(Output)`; chains on hooks the model does
not place first, as everywhere), and is decided by ManyFW's chain on OUTPUT
at -180: an OUTPUT chain at -180 or lower, or of unknown priority, runs
before it (decision 1a: a rewrite there refuses the allow; for an allow,
"before" is the stricter of the two orders a tie allows, so a tie is
evaluated that way), every later one and POSTROUTING after it (decision 1b:
a rewrite there widens its field). The traffic is the allow's protocol,
ports, destination networks, output interfaces when it names them,
conntrack scope, and destination route types other than `local`. Its
sources: a `host:self` allow is emitted without a source match, so it is
analysed for every source of its family (owner decision, audit item 9: a
raw socket's choice, or `::` during duplicate address detection, is not one
of this host's addresses); a `host:local-address:` allow for its address.
A drop or reject anywhere on the path refuses it: an `accept` in ManyFW's
chain ends only that chain. A `dnat`/`redirect` of its traffic on OUTPUT
refuses it (decision 3), and so does any route-changing write of its
traffic on OUTPUT, before or after -180 (audit and re-audit item 3): the
kernel looks the route up again, and a policy route may then be `local`
for the new destination, or for the unchanged one under a mark-selected
table (TPROXY's `local default dev lo` setup); the packet would leave
through `lo`, then cross PREROUTING and INPUT, a path this allow does not
decide. Neither the policy rules nor every table's local routes are
observed, so nothing rules that out; a rewrite to a known non-local address
is refused too. On POSTROUTING no route lookup follows a write. Soundness:
locally generated non-local traffic reaches only the OUTPUT and POSTROUTING
hooks unless a route lookup after a write on OUTPUT makes it local, which is
refused; every base chain on them is placed by hook and priority with
ManyFW's at -180, and decisions 1-8 hold for any deciding chain. Docker's
nat OUTPUT jump is guarded by the local destination type (`--dst-type
LOCAL`, `fib daddr type local`), which the allowed traffic never has, so it
never refuses an OUTPUT allow. The output interface is decided on OUTPUT and
POSTROUTING for OUTPUT operations (it is opaque on every other chain, as
before); the source address is the one the process chose up to the srcnat
priority 100 on POSTROUTING. An OUTPUT rule to a `docker:` destination is
refused by the planner (audit item 5), so none is analysed.

**16. A destination or source change before the deny (fail closed).** An
OUTPUT rule matches the destination the process addressed (ADR-0007 4.4
places the chain before dstnat for that reason), and a `host:local-address:`
rule the source it chose. What may run before ManyFW's chain (OUTPUT at
priority -180 or lower, an unknown priority, an unplaced hook) can change
them first: an OUTPUT deny's traffic is walked through those chains by the
path model (main pass, every allow finding suppressed, a rewrite followed
and widened round after round as for decision 13), and each statement it
may reach that changes the destination is refused
(`foreign_translation_bypass`): a destination translation to any target, a
`redirect`, a destination address or port rewrite, an unknown statement
(`queue`, NETMAP, an uncorrelated xtables target), or an unresolvable
transfer. For a deny restricted to a source (`host:local-address:`), a
source rewrite or translation of its traffic is refused too ("may change
the source the process chose"; audit item 1); a `host:self` deny matches
every source and is not concerned. One provably disjoint from the denied
traffic (another port, protocol, destination network) is admitted. A chain
at -180 itself, or of unknown priority or hook, may run before or after
ManyFW's: it is evaluated in both orders (audit item 2), as here and as in
decision 17. A translation *after* the chain (Docker's nat OUTPUT at -100,
a foreign dstnat) is not a finding: it changes where an allowed packet goes,
never what the deny matched, and a connection to a published port on one of
this host's addresses leaves through `lo`, which no OUTPUT rule decides.
The exception is decision 17. A listing that cannot be read as a whole
refuses every OUTPUT deny. Soundness: by induction along the chains that
may run before -180 in any of their possible orders, the deny sees the
addressed destination and the chosen source unless one of the refused
statements may have run on its traffic; the widening covers a rewrite whose
result a later chain translates again.

**17. Rerouting (fail closed).** The kernel reroutes a locally generated
packet whose source, destination, or mark changed after routing
(`ip_route_me_harder`: policy routing by source or mark included). Such a
change (`ip saddr set`, `ip daddr set`, `meta mark set`, a destination or
source translation, a write of another identified non-address field, an
unknown statement) may move the packet to another output interface:

- For an allow, such a write on OUTPUT is refused (decision 15). One on
  POSTROUTING reroutes nothing; the output interface is still widened for
  the rest of that chain and every chain that may follow.
- A deny that names output interfaces (a `zone:` destination with
  interfaces) matches the output interface ManyFW's chain sees. Before or at
  -180 (and in a chain of unknown priority or hook), a route-changing write
  its traffic may reach is refused: that the -180 chain then matches the
  rerouted interface is a kernel assumption no evidence in this repository
  establishes (re-audit item 7; the simplest sound choice until the KVM
  suite proves it). Those walks start from every output interface, so a
  write that matches the interface the traffic was first routed out of is
  reached. After -180 (and at -180 or of unknown priority or hook, in their
  later order), the walk covers every connection of the deny's protocol and
  source, to any destination, port, and destination type, through any
  interface (`lo` included: a connection to this host is accepted by the
  chain before its rules, and a local-type-guarded DNAT after it, Docker's
  nat OUTPUT, reroutes it onto a bridge; re-audit item 4); each route-
  changing write, translation, or unknown statement there whose result may
  be the deny's traffic (its destination and port after the statement) is
  refused ("may reroute the traffic"). A mark of another port's traffic, or
  a DNAT to another port, is not. On Docker hosts that makes every deny
  naming the bridge of a published container's network a refusal.

Soundness: an output interface changes after routing only through a
reroute, which only those writes trigger; every chain that may run before
ManyFW's is walked from every interface, and every one that may run after
it from every connection whose rewritten result may be denied.

**18. Every conntrack state for a deny (fail closed).** The owner-confirmed
conntrack scope (`TRANSPORT_CONNTRACK_SCOPE`: new, established, related)
bounds what an *allow* is analysed for. ManyFW's chains accept only
established and related packets before their rules, so a deny decides
`invalid` and `untracked` packets too: every deny's bypass walk (FORWARD and
OUTPUT) starts from all five states (audit item 4). A rewrite or
translation guarded by `ct state untracked` (after a `notrack`) or
`invalid` is therefore a finding for a deny whose traffic it may reach.

Negative tests (`crates/manyfw-core/src/backend/paths/tests/output.rs`,
`crates/manyfw-cli/src/nft_apply/conflict_fixtures.rs`,
`v2_output_rules_are_analysed_on_the_output_path_of_the_synthesized_hosts`,
on Docker's synthesized native-nftables fixture with injected rules): an
OUTPUT drop before or after -180 and a POSTROUTING drop refuse an allow
(not its deny); drops on PREROUTING, INPUT, FORWARD, another port or network,
or a local destination type do not; a drop of a source this host does not
hold refuses a `host:self` allow (an IPv6 drop of `::` included) and not a
`host:local-address:` one; an interface the allow does not name is
disjoint; a mark set or a source rewrite on OUTPUT refuses the allow
outright (with an INPUT drop: the mark-selected local route), one on
POSTROUTING does not, nor one of another port's traffic; a raw OUTPUT rewrite, an OUTPUT DNAT of the allowed traffic,
and a mangle rewrite to a local, loopback, unknown, or known non-local
destination refuse; Docker's nat OUTPUT jump does not. A
destination translation, a port rewrite, a redirect at -180, and a `queue`
before the chain refuse a deny; a source rewrite at -300, at -180, or of
unknown priority refuses a `host:local-address:` deny and not a `host:self`
one; the same DNAT at -100, a redirect on PREROUTING, one of another port,
and a foreign drop do not; an unanalysable listing does; a mark set on
mangle, a source rewrite on mangle, a DNAT at -100 to the denied port, an
unknown statement after the chain, a mark or source rewrite at -300, -200,
-180 or of unknown priority (even one that marks only traffic routed out of
another interface), and a local-type-guarded DNAT at -100 (Docker's shape)
refuse a deny naming output interfaces and no other deny, while a DNAT to
another port or a mark of another port's traffic after the chain do not; a
`mangle` of a raw payload offset, the IP DSCP, or an extension header,
parsed from nft JSON, refuses any OUTPUT deny, and a `meta mark` or `ct
mark` write only one naming interfaces
(`output_mangle_statements_are_parsed_then_judged_for_output_denies`); a
flat projection refuses every deny
(`an_output_deny_from_a_flat_projection_reports_insufficient_evidence`); an
`untracked`-guarded port rewrite at -190 refuses a UDP OUTPUT deny (not the
allow of the same traffic), and an `untracked`-guarded redirect on
PREROUTING a FORWARD deny.

Real captures (`v2_output_https_on_the_real_captures`, KVM run 47245246082:
Docker in iptables mode, Docker in native nftables mode, UFW with Docker,
firewalld with Docker), for a `host:self` OUTPUT rule of TCP 443: an allow
and a deny to the remote IPv4 `cidr:203.0.113.0/24` are admitted on all
four; an IPv6 deny to `cidr:2001:db8:5::/48`, `any`, `::ffff:0:0/96`, or
`2002::/16` is admitted on all four; an IPv6 allow to those four
destinations is admitted on both Docker captures; on firewalld it is
admitted to `2001:db8:5::/48` and refused to `any`, `::ffff:0:0/96`, and
`2002::/16`, which its `filter_OUTPUT` rejects (`::/96`, `::ffff:0:0/96`,
6to4 ranges); on UFW it is refused to every destination, because
`ufw6-before-output` drops packets with a type 0 routing header through an
`rt` match this analysis cannot read (a possible conflict for all IPv6
traffic). The synthesized Docker native-nftables, UFW, and firewalld
fixtures
(`v2_output_rules_are_analysed_on_the_output_path_of_the_synthesized_hosts`)
admit the IPv4 allow and deny of HTTPS to `cidr:203.0.113.0/24` and carry
the drop, rewrite, and translation negatives above that need injected
foreign rules.

### Schema v2 NAT (#65 stage 4)

Schema v2 `[[nat]]` entries (ADR-0007 4.7; IPv4 only) are rules of
ManyFW's own nat chains: `dstnat` on prerouting at -110 and `srcnat` on
postrouting at 90. Each dnat or redirect derives a filter accept of the
connections it translated (`docs/SPECIFICATION.md`, NAT). Decisions 1-18
apply unchanged; decisions 19-22 govern ManyFW's own translations.

| # | Limit | Decision |
| --- | --- | --- |
| 19 | ManyFW's own translations | Modelled exactly: its nat chains join the analysed ruleset as written |
| 20 | The derived accept's traffic | Modelled: its own entry is its one expected rewrite (decision 9's model) |
| 21 | Collision with a foreign translation, or a foreign nat chain at or before ManyFW's | Fail closed: refused when the foreign match may overlap, undecidable overlaps; an early nat chain refuses whatever it holds |
| 22 | Own NAT past an own deny | Fail closed: an own dstnat overlapping an own INPUT deny, or an own FORWARD deny of the destination it diverts, refuses |

**19. Own translations (modelled exactly).** For every planned operation
set, the analysis adds ManyFW's nat chains to the foreign ruleset exactly
as the layout writes them (the same rules, in the same order, a shifted
port range one rule per port, each its matches then a literal translation
of family IPv4), as an `inet manyfw` chain on prerouting at -110 and one on
postrouting at 90 (a chain of that name a planner input carries is
replaced). Every decision then treats them as any translation: an own
dstnat that translates the traffic of an own INPUT or FORWARD allow is a
conflict (decision 3; `ManyFW NAT entry <id>` is named, the remedy is the
policy), an own srcnat a source translation (decision 1; `masquerade`
produces one of this host's local sources when they are known, as for a
foreign one). Soundness: the analysed chains are the written ones, so the
model of every other decision holds for them as for any observed chain.

**20. The derived accept (modelled, as decision 9).** A derived accept's
traffic is its entry's match before ManyFW's dstnat chain (the sources and
input interfaces, the original destination: the entry's networks, for
`host:self` this host's IPv4 addresses observed at planning, every address
for `any`, the original ports, the local destination type for
`host:self`) and the translated tuple after it (the dnat target, a
redirect's delivery: the same planned addresses, and the translated ports;
a redirect's or a local target's destination is local, a forwarded one's
never). The emitted accept names exactly these destinations (`ct original
ip daddr`, `ip daddr`; #65 stage-4 audit, H2), and Apply rechecks the
planned addresses live, so the analysed traffic is the admitted traffic;
its ports are bound pair by pair (one rule per pair; the class keeps the
port sets, a sound over-approximation). Its own entry's rules, run from ManyFW's dstnat
chain on prerouting, are its one expected rewrite: chains before -110 see
the original tuple, chains after it, FORWARD, INPUT, and POSTROUTING the
translated one, a chain at -110 or of unknown priority both. Only the
remote path is analysed: the accept matches `ct status dnat` connections
ManyFW's prerouting chain translated, which locally generated traffic never
takes (NAT of locally generated traffic is out of scope). Every other
translation keeps decisions 1 and 3; in particular an earlier own entry
whose match overlaps diverts part of the accept's traffic and refuses it.
Soundness: the argument of decision 9, with the expected rewrite at a
known priority (-110, never assumed), its pre-image the original tuple the
main pass follows, and the accept never admitting a destination outside
the analysed ones.

**21. Collisions (fail closed).** A dstnat entry collides with every
foreign destination translation (`dnat`, `redirect`, xtables `DNAT`,
`REDIRECT`, `NETMAP` read through a correlated dump) that may match its
protocol and a port of its own, in any chain on any hook (Docker's OUTPUT
DNAT included), whatever addresses or interfaces either names: only a
family, protocol, or destination port match that provably excludes them
rules a rule out. A srcnat entry collides with every foreign `snat` or
`masquerade` whose match may overlap its own: the family, protocol, port,
source and destination addresses, and input and output interfaces are
compared; any other match overlaps. The matches considered are those of the
rule before its statement (after a field rewrite in the rule, later matches
never rule it out); a transfer into the rule's chain is not subtracted (a
sound over-approximation). An unknown statement, a verdict map with one, a
transfer to an unobserved chain, an unreadable listing, and a flat
projection count as collisions (`own_translation_collision`). A foreign
nat base chain on prerouting at a priority at or below -110 (a dstnat
entry), or on postrouting at or below 90 (a srcnat entry), collides
whatever rules it holds (owner decision, #65 stage-4 audit, M1): a lower
priority takes the connection's first NAT mapping, an equal one runs in an
unspecified order, and a rule added there later would win silently; a
chain whose type (read from the listing; an xtables table's chains are its
table's type) or priority is unknown counts. Soundness: ManyFW's
translation runs first and wins against every later chain, so any foreign
translation that may see the same connection would be shadowed, and no
earlier one is admitted; refusing every one that is not provably disjoint
never admits a shadowed one or a race.

Docker's publications are the same kind of collision, read from Docker
rather than the ruleset (the NAT Docker rule, planner and Apply: a dstnat
of a port Docker publishes, whatever the mechanism, or to a container
address or Docker network). It needs Docker observed completely, except
that a gap of unidentified containers alone (only `IdentityUnresolved`
diagnostics and limitations, networks observed completely) does not count
(decided 2026-12-07 by the coordinator under the owner's delegation).
Soundness: the rule reads publications, container addresses, and networks,
never identities; an unidentified container's are read like any other's,
and every failure to read them is a diagnostic of its own that still
refuses, so the containers the rule checks are every container there is.
Host-network containers are no gap either (owner decision, 2026-12-30,
[ADR-0007](../adr/0007-host-enforcement.md#2026-12-30-tailscale-and-docker-hosts)):
they publish nothing and have no container address. The rule reads no host
listener, theirs or any other process's.

**22. Own NAT past an own deny (fail closed; owner decision, #65 stage-4
audit, H1).** ManyFW's dstnat chain runs on PREROUTING, before its INPUT
and FORWARD chains decide: a deny of the original destination or port
would see the translated one, and the derived accept would admit the
traffic. A plan is refused (`own_translation_bypass`) when a dstnat
entry's original match (its sources, input interfaces, destination:
`host:self` this host's local sources, every address when unknown;
protocol; ports) may overlap an own INPUT deny or reject (its sources,
interfaces, destination: networks, its address, or this host's local
sources; protocol; ports), or an own FORWARD deny of a destination network
the entry diverts. A deny of the translated traffic is not refused: it
precedes the derived accept and wins. A FORWARD drop of a Docker
publication matches the conntrack original, which an own translation
keeps, and is not diverted. The deny-bypass walk of decision 13 also
includes ManyFW's own dstnat chain (an own redirect, or dnat to a local
address, of a FORWARD deny's traffic is reported there too). Soundness:
every packet a ManyFW deny names that ManyFW's own translation may change
before the deny is in an overlapping entry's match; refusing every
overlapping pair leaves each admitted deny to see its traffic unchanged by
ManyFW.

Negative tests (`crates/manyfw-core/src/backend/tests/nat.rs`,
`crates/manyfw-cli/src/nft_apply/conflict_fixtures.rs`): a foreign drop of
the translated tuple on FORWARD, a raw drop of the original tuple at -300,
and a foreign FORWARD drop policy refuse a derived accept, while a drop of
the original tuple at -100, of another target, or of another port do not;
an own dnat of an own INPUT allow's port and two overlapping own dstnat
entries refuse; an own redirect of an own INPUT deny's port, an own dnat
diverting an own FORWARD deny's network, and an own dnat of an own INPUT
deny's port refuse, while a deny of the translated port, of another
protocol, or of another network do not; a foreign nat chain at prerouting
-150 or -110 (or of unknown type at -300) refuses a dstnat entry and one at
postrouting 50 or 90 a srcnat entry, one at -100 or 100, a filter chain at
-300, or one on the other hook do not; a `host:self` redirect refuses
without this host's addresses observed completely, and a raw drop of
another address is disjoint from its original destination; a foreign dnat or redirect of the same protocol and port,
an opaque port match, and an unknown statement collide with a dstnat
entry, another port, protocol, or family does not; an overlapping,
negated-but-not-covering, undecidable, or unrestricted foreign masquerade
collides with a srcnat entry, Docker's masquerade of its own subnet does
not; a flat projection and an unanalysable listing collide; an own
redirect of a FORWARD deny's traffic refuses the plan, of another port it
does not.

Real captures (`v2_nat_on_the_real_captures`, KVM run 47245246082): a
dstnat of Docker's published tcp 18081 collides with Docker's own DNAT on
both Docker captures (iptables-nft, read through the dump, and native
nftables) and with nothing on the others; a dstnat of another port collides
with nothing anywhere; a masquerade of a VPN subnet is admitted on all six
and one of every source collides with Docker's masquerade; the accept of a
forwarding dnat meets the captured `filter FORWARD` drop policy (and on
firewalld the `DOCKER` chain's drop) and is refused until that traffic is
accepted in `DOCKER-USER`; a redirect's INPUT accept is admitted except on
UFW (its INPUT drop policy) and firewalld (its undecided input policies).
`v2_nat_collides_with_a_foreign_nft_dnat_on_a_real_capture` injects a
foreign nft dnat of the entry's port into the native-nftables capture.

### Schema v2 `docker:` sources (#65 stage 5)

A schema v2 rule from a `docker:` identity (ADR-0007 4.6; allow-only) is
planned on INPUT (to a `host:` destination) or FORWARD (to a `cidr:`/`zone:`
one, plus INPUT where the destination may be delivered locally, as every
`cidr:`/`zone:` destination). Its match is the planned networks' bridges
(`iifname`), their subnets (`saddr`), and an owned set whose elements
docker-sync maintains (`saddr @docker_src_…`). Decisions 1-22 apply
unchanged, and the analysis takes the source as the planned subnets and
bridges: every element docker-sync may add lies inside them, so that class
is a sound superset of the admitted traffic (a foreign drop of any address
of the subnet refuses the allow, though no container holds it yet).

| # | Limit | Decision |
| --- | --- | --- |
| 23 | Locally generated traffic and a `docker:` source INPUT allow | Modelled: the local-origin path cannot reach it |

**23. A `docker:` source's local-origin path (modelled).** Decision 2 puts
OUTPUT and POSTROUTING on the path of every INPUT allow whose sources may be
this host's: a planned Docker subnet always holds the bridge's gateway, an
address of this host, so Docker's own masquerade of the subnet on
POSTROUTING refused every such allow on every captured Docker host (decision
1, the local path's source translation). A `docker:` source INPUT allow
matches only its planned bridges by exact name, never `lo`, and locally
generated traffic delivered to this host is looped back through `lo`: its
INPUT ingress interface is `lo`, so the allow never matches it and the
local-origin path is not analysed for it. The remote path (PREROUTING, then
INPUT, arriving on the bridge) is analysed as for any allow. Soundness: a
packet a local process sends to a local address takes the local route, whose
device is the loopback device, and is received with that device as its
input interface; VRF devices, which change that, are outside the supported
scope (decision 4). The refinement was scoped to `docker:` sources (the shape
this stage adds). *Owner decision, 2026-12-30:* it also holds for a TCP allow
from a zone with subnets whose every interface is an exact name, not `lo`,
observed as a `bridge`, `tun`, or `wireguard` link with no master (ADR-0007);
every other `zone:` keeps decision 2.

Real captures (`v2_docker_sources_on_the_real_captures`, KVM run
47245246082, docker0's `172.17.0.0/16` as the source): Docker's masquerade
no longer refuses an INPUT allow; one to `host:self` passes Docker's
per-container raw PREROUTING drop (disjoint once the host's local delivery is
known, below) and still meets UFW's INPUT policy; one to the guest's
`host:local-address:` passes every Docker capture; container egress to a
remote network passes the iptables captures and meets the native capture's
iptables-nft FORWARD drop policy.

KVM run 47891106193 (a second Docker bridge `mfw-src0` next to `docker0`)
refused container egress: Docker's `-A DOCKER ! -i docker0 -o docker0 -j DROP`
matches traffic in from `mfw-src0` out through `docker0`, and an allow that
left the output interface open could match it. The FORWARD allow of a
`docker:` source now excludes every Docker bridge as output interface
(`oifname != { ... }`), which the analysis reads as the allow's output
interfaces (`v2_docker_source_egress_from_a_second_bridge_on_the_real_captures`,
with Docker's rules for the second bridge added to the real iptables
captures): container egress passes, the unexcluded shape is refused with
that drop, and a foreign drop on the uplink, on the bridge as input
interface, or on the destination still refuses
(`v2_docker_source_egress_still_meets_genuinely_matching_foreign_drops`).

### What remains

- Decision 4: re-injection and local delivery outside the local routing
  table are not modelled.
- The two owner-confirmed scope decisions above: a foreign drop of `invalid`
  or `untracked` TCP/UDP packets, and traffic sent from a non-local (non-host) source
  address, are outside the analysis of an allow (a deny's bypass analysis
  covers every conntrack state, decision 18; a `host:self` OUTPUT allow
  every source, decision 15).
- Unmodelled read-only matches (`ct status`, `fib` other than the
  destination type, `meta mark`, set lookups, `oifname`, ICMP types, source
  ports, `ip6 nexthdr`) are undecided, so a drop or reject behind them is a
  possible conflict: firewalld's IPv6 reverse-path filter refuses every IPv6
  allow, and its final reject is possible, not proven.
- Unverified xtables extensions (`recent`, `hashlimit`, `rt`, `hl`, ...) are
  unknown: UFW's ip6tables `-m rt --rt-type 0 -j DROP` refuses every IPv6
  allow on a UFW host (confirmed on the real UFW capture, whose ICMPv6
  accepts also use `hl`).
- Without the iptables-nft dump, or when it does not correlate, xtables
  extensions are unknown: Docker's DNAT targets and UFW's matches then
  refuse.
- An allow that names no destination address is a possible conflict with
  any foreign drop on a specific destination that this host may deliver to
  (or when its local delivery is not observed completely); Docker's
  per-container raw drop of a container address is disjoint from it, and
  loopback-sourced traffic is not tied to the loopback device, so
  an allow from `127.0.0.1` that names no interface reaches UFW's and
  firewalld's later drops.
- Source translation on the local path refuses an allow whose restricted
  source overlaps the translated subnet and includes an address of this host
  (an allow from Docker's bridge subnet, which holds `172.17.0.1`), except a
  `docker:` source INPUT allow (decision 23).
- Older planner inputs carry flat rule observations only; they are lifted
  into one base chain per rule with rewrites unobserved. Destination, port,
  and interface matches outside the deciding hook never rule a rule out, and
  neither does a source match where an unseen source translation may have
  run first: OUTPUT, POSTROUTING up to the srcnat priority 100 before INPUT
  (from it on after FORWARD), the deciding hook after priority 100, and
  unplaced hooks. Apply always analyses the structured live state.

Proved in KVM run 47245246082 on candidate `af6fb0c` (Ubuntu 24.04 guest):
every issue #55 scenario in `docs/TEST-MATRIX.md` passed, and the real
captures of its six host shapes are fixtures
(`crates/manyfw-cli/src/nft_apply/fixtures/conflicts/captured/`) on which
the planner and Apply validation reproduce each scenario's outcome and
refusal text. No real listing was unanalysable, and every match in them is
either read exactly or one of the undecided kinds listed below: `ct status`,
the `fib` reverse-path check, `meta nfproto`, `meta l4proto` against a set,
ICMP and ICMPv6 types, UDP source ports, native `limit`, output interfaces,
and the unverified `rt` and `hl` matches.

Measured with `cargo test -p manyfw measure_realistic_allows -- --ignored
--nocapture` over 6 synthesized and 6 captured rulesets x 11 realistic
allows (each fixture host holding its documented or captured addresses):
78 of 132 refused, 44 of the 66 on synthesized and 34 of the 66 on captured
rulesets. (Before the captures, 7 synthesized rulesets x 10 allows: the
earlier analysis refused 66 of 70 and this one 45, and no allow the earlier
analysis admitted was refused.) On the captured hosts, by first reported
cause: 3 translations of the published port (correct conflicts); 5 proven
drops by UFW's INPUT policy; 9 possible drops on the firewalld host, behind
its undecided `ct status dnat` accept or its IPv6 reverse-path filter; 2
possible drops on the UFW host for allows that name no destination; 9
possible drops on the Docker hosts, its per-container raw drop for allows
that name no destination (measured before the local-delivery rule above,
which makes that drop disjoint); 2 UFW IPv6 allows behind the unverified `rt`
match; and 4 bridge-subnet allows refused by source translation on the
local path (decision 1), the only refusals a fail-closed decision causes
alone. Without a correlating iptables-nft dump, the pre-image check also
refuses every allow on an iptables-mode Docker host, because its DNAT
targets are then unknown.

## Testing Decisions

- Good tests assert externally observable behavior: plan diagnostics and applicability, the exact JSON document ManyFW would submit, refusal reasons, and real packet verdicts. They do not assert private helpers or intermediate structures.
- **Seam 1 — core planner (primary).** The pure planner, given a policy, an observation snapshot, and backend capability observations, returns a diagnostic plan. Cover: allow vs foreign drop on the packet path, including earlier prerouting and later FORWARD postrouting hooks, at lower and higher priorities; allow vs unanalysable or incompletely identified foreign rule (possible conflict); redundant block (info); legacy readable/unreadable; missing nf_tables, missing or old `nft`, whole-plan non-applicability when one rule conflicts, fingerprint change on foreign conflict-state change, default-deny exceptions in the plan, FORWARD drop planning, FORWARD allow refusal, Docker mode iptables/nftables/unknown explanations, IPv4 and IPv6. Versioned planner goldens cover lower/higher priority, possible conflict, redundant block, and both families. Parser tests cover first-terminal-verdict ordering, malformed rule identity, unsupported address families, and legacy xtables rules.
- **Seam 2 — nftables adapter.** Given a plan and an injected observed ruleset, verify the emitted JSON document (exclusive create, owned objects only, exception ordering, FORWARD chain shape), preflight refusals, and checkpoint/restore round-trips, without touching the kernel. Prior art: the adapter's existing unit tests for scoped checkpoint scripts, compatible foreign input hooks, and deterministic port rendering, plus CLI integration tests.
- **Seam 3 — disposable KVM packet/recovery suite.** Real verdicts for: ManyFW drop vs foreign accept, ManyFW allow vs foreign drop refused before mutation, legacy-active host refusal, default-deny exceptions preserving return/loopback/ND traffic, FORWARD drop to a published container in Docker iptables and native nftables modes, container IP change, UFW and firewalld reload coexistence, rollback from JSON artifacts. Prior art: the issue #24 packet suite and recovery matrix. Never run against the development host.
- Standard gates: format, clippy with denied warnings, and workspace tests stay green.

## Out of Scope

- Making a ManyFW allow override a foreign drop by modifying, removing, or reordering foreign rules.
- Any iptables execution backend or fallback.
- FORWARD allow rules, FORWARD default-drop policies, ManyFW NAT enforcement, OUTPUT enforcement (as scoped here; schema v2 plans them since #65 stages 2-4, decisions 9-22).
- Writing to DOCKER-USER or Docker-owned nftables tables.
- Historical (multi-version) rollback UX; this spec only produces the versioned JSON artifacts it will need.
- Tailscale support (tracked separately) and production authorization.
- Netlink-native rule submission without `nft`.

## Further Notes

- All enforcement stays opt-in, experimental, and restricted to verified
  disposable KVM guests. Follow the [security gate](../SECURITY.md#applyrollback-design-gate)
  for the separate architecture/security review.
- Housekeeping on the same PR: remove the accidentally committed graph output directory and ignore it; re-run the full packet suite on the final candidate. README/AGENTS version wording was aligned with the published v0.4.0 in the release-preparation PR.
