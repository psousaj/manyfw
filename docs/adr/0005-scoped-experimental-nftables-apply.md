# Scoped experimental nftables Apply

**Status: Accepted for the reviewed, explicitly isolated experimental
implementation only.** Project-owner governance authorization is defined in the
[security gate](../SECURITY.md#applyrollback-design-gate); the required Goal Architecture/Security Review was completed as a
separate phase after implementation and remediation on 2026-11-08. Evidence and
disposition are recorded below. This is not independent review, production
authorization, or authorization to mutate the development/WSL host. ADR-0004
remains in force.

## Amendment — nftables-only backend and conflict refusal (2026-11-21; accepted 2026-12-03)

Owner decisions recorded in [ADR-0006](0006-nftables-only-enforcement-backend.md)
and the [nftables-by-default spec](../specs/nftables-by-default.md) amend this
ADR. The items below are enabled in the experimental disposable-KVM scope:
candidate-bound KVM evidence and the post-remediation Architecture/Security
review are recorded under
[Amendment acceptance](#amendment-acceptance-2026-12-03). This remains
technical self-review, not independent review, and authorizes neither
production nor development/WSL host mutation.

- **Shared input hook is the target.** Foreign filter base chains on the input
  hook are compatible; the historical clean-hook-only decision stays
  superseded. Compatibility now additionally requires conflict analysis.
- **Allow vs foreign drop refuses.** Allow never overrides foreign drop (as
  already stated). Instead of only documenting it, plan reports each conflict
  or possible conflict and Apply refuses the whole plan before mutation.
- **iptables-legacy** rules are foreign: analysed when readable, otherwise
  `unknown` and blocking.
- **Default deny exceptions.** The managed default deny is preceded in the
  owned chain by established/related, loopback ingress, and ICMPv6 neighbor
  discovery/router advertisement accepts.
- **FORWARD drop-only.** A new owned forward-hook chain at fixed priority
  `-300` (accept policy) carries only drop rules for published Docker
  destinations, after an established/related accept. FORWARD allow rules and
  FORWARD default-drop policies remain unsupported. Docker firewall mode is
  detected for explanation only; no DOCKER-USER or Docker-owned table is
  written. This reverses the
  "OUTPUT/FORWARD unsupported" limit for FORWARD drops only. While its
  evidence was gathered the candidate was compiled in only with an
  `experimental-forward` Cargo feature; that gate was removed for the final
  candidate, whose default build applies FORWARD drops. Owner decision
  (2026-12-02): applied drops were bound to the container targets observed at
  Apply. Superseded by owner decision (2026-12-03, #56): a drop matches the
  original destination of a connection Docker translated (`ct status dnat`,
  the `ct original` host address when the publication names one, host port,
  and protocol), not the container address, so it survives container
  recreation and readdressing. Apply still requires the planned container
  targets to match live Docker; the read-only `manyfw forward-check` reports
  a publication that moved, disappeared, or now serves another identity.
  `ct status dnat` does not identify the translating manager, so such a drop
  also matches any other destination translation to the same port. Owner
  decision (2026-12-03, #56, audit of #58): refuse concurrent DNAT. For any
  FORWARD drop, with or without a host address, Apply and its dry run refuse
  while the readable ruleset (foreign nftables tables, the iptables-nft
  `nat` table, an active iptables-legacy `nat` table) holds a `dnat`,
  `redirect`, `DNAT`, `REDIRECT`, or `NETMAP` translation for the same
  protocol and port other than Docker's own mapping for that publication; a
  translation whose protocol or port cannot be read refuses. Residual risk:
  a translation added after Apply is matched by the drop and is caught only
  by `manyfw forward-check`, which reports it as drift. Bundles with FORWARD
  operations record these semantics in their binding
  (`forward_match = "publication-v1"`); a FORWARD bundle bound without it,
  under the earlier container-address semantics, is refused and must be
  re-planned and bound.
  Owner decision (2026-12-03, #56): rollback is decided from the ManyFW table
  alone. When it is exactly what the transaction applied it is restored to
  the checkpoint whatever other managers changed during the window, and
  their state is left as they made it; only a change to the ManyFW table
  itself refuses, as does an unreadable table. Only a record whose owned
  state this build cannot reconstruct (created by an earlier ManyFW) may use
  the whole-ruleset fallback, only on the operator's manual rollback, and
  only with a post-Apply fingerprint recorded on the success path. Owner
  decision (2026-12-03, #58 re-audit): no cross-version recovery is built;
  upgrades, including from v0.4.0 to any later build, must be quiescent. Apply refuses
  a recovery worker of another build, and automatic recovery does not touch
  a pending record created under other recovery semantics.
- **Exclusive creation and JSON.** First Apply creates the table exclusively;
  apply, checkpoint, and restore move to nftables JSON. Replacement and
  rollback delete the owned table only by its verified kernel handle.
- **Owned-state binding.** Owner decision (2026-12-02): bundles are bound to
  the reviewed `inet manyfw` state with the read-only `manyfw bind`; Apply
  refuses under the transaction lock when that owned state changed. Foreign
  drift that creates no conflict stays a warning; the live conflict
  re-analysis is the gate for foreign state.

## Context and constraints

### Owner reconciliation — expanded target, reviewed

The owner now requires technology-agnostic Linux deny authority against
external accept, while allow cannot override external drop. The exact expanded
INPUT operation/composition target, unsupported OUTPUT/FORWARD and reject
caveats, generic packet acceptance, and separately retained local Tailscale
compatibility contract are specified in
[issue #24](../specs/issue-24-linux-enforcement.md).
This is a material change from the clean-input-hook-only implementation
reviewed below. The expanded subset now has fresh candidate-bound packet and
recovery evidence plus a dedicated post-remediation source/runtime review, all
recorded below. Acceptance is limited to the exact tested scope and does not
authorize production or development-host operation. A verified explicit
supervisor integration is required; systemd and OpenRC are supported by the
bounded implementation, while unknown service managers refuse Apply.

External Tailscale access is removed from generic acceptance, not from local
compatibility tracking. All historical review findings and evidence remain
unchanged; the historical Tailscale NotApplicable result is not Passed. The
new generic contract is accepted only for its tested INPUT subset. Tailscale
remains pending separately, and #8's own dependency gates remain applicable.

Issue #23 calls for experimental Apply with an applicable plan, successful
pre-mutation revalidation, ManyFW-only ownership, end-to-end checkpoint/apply/
verification/confirmation/timeout/rollback, and no test/default-command
mutation of the development host. Issue #8 adds durable scoped recovery,
independent supervision, explicit confirmation, serialized ownership domains,
failure visibility, and disposable-VM evidence. ADR-0004 requires a durable
ownership-scoped transaction independently supervised from the CLI. The
architecture explicitly forbids assuming hook order or modifying external
managers' chains; the planner is diagnostic and planning remains read-only.

Issue #24 Milestone A is fixture evidence only. It neither validates ManyFW's
production code nor approves an adapter.

## Original #23 clean-hook-only experimental decision (historical; superseded)

The decision below records the initial clean-input-hook-only design and its
review; it is retained as historical context, not the current supported
contract. The owner-reconciled expanded #24 INPUT operation/composition scope
and its review/evidence are authoritative for the bounded experimental
implementation and are recorded in the later “Expanded #24 generic Linux
review and evidence” section. The historical empty-hook and systemd-only
restrictions below must not be read as current requirements.

### Backend and supported operations

- Start with exactly one backend in the production code: native nftables. Do
  not add an iptables execution backend in this scope. This describes code, not
  production deployment authorization.
- Restrict operations to host `input` rules/defaults that can be translated
  exactly from canonical typed planner operations to an nftables `inet` table.
  The initial allowlist is: input `SetManagedDefault` with a concrete
  `Allow`/`Deny` action and a verified IPv4/IPv6 owned scope; and input
  `EnsureRule` with source CIDR/subnets, a `Host` destination (the input hook
  itself establishes local-host delivery; no symbolic service-to-address
  mapping is claimed), exact TCP/UDP/ICMP protocol/port semantics, and
  `Allow`/`Deny`/`Reject`.
  Reject forwarding, NAT, Docker destinations/publications, unresolved
  selectors, interface globs, unsupported protocol/port semantics, unknown
  capabilities, and any planner operation not on this list. No approximation
  or fallback is permitted.
- The planner's `Applicable` status is necessary, not sufficient. The backend
  must independently validate plan version, operation fields/order, required
  capabilities, live kernel state and ownership immediately before the
  transaction. Unknown, stale, incomplete, or unsupported state blocks before
  mutation.

### Ownership and packet semantics

- ManyFW owns only a dedicated, reserved nftables `inet` table and chains it
  creates, with an unambiguous ownership marker and schema/version metadata.
  The marker is not proof by name alone: an existing table, malformed marker,
  unexpected object, or ownership mismatch is a hard refusal. Never adopt an
  existing unmarked table.
- Creation, replacement, cleanup, checkpoint, and rollback may address only
  verified objects inside that table. Replacement uses nftables' atomic batch
  semantics where available; cleanup removes only the verified ManyFW table
  after checking its identity and expected state. Never flush/replace the
  global ruleset, another table, another manager's chain, or Docker resources.
- An `inet` input base chain participates in the same hook as other managers.
  A dedicated table does **not** imply isolation: nftables evaluates base
  chains by hook priority and a terminal `accept` in one base chain does not
  prevent later base chains from dropping; a `drop` is terminal. Therefore do
  not model this as an overriding policy or claim a global default verdict.
  The adapter creates its owned base chain at a fixed reviewed priority and
  inspects all relevant input base chains, family/hook/type,
  priority, policy and verdict-producing rules, including Docker and
  UFW/firewalld-owned state when present. For the initial implementation,
  reject any pre-existing input base chain or unknown/incomplete inspection;
  this intentionally supports only a clean input hook. Reject conflicting or
  ambiguous priority/composition rather than infer it. It must not change
  another chain's priority or verdict to make the plan work. A matching
  `accept` is only an accept at ManyFW's hook point and cannot override later
  drops; output and diagnostics must not promise global reachability.
- No ownership is granted over Docker-created tables/chains, DOCKER-USER,
  forwarding/NAT paths, or changing container addresses. A host-input rule is
  not claimed to control published/forwarded container traffic. Docker
  iptables/native-nftables, UFW/firewalld, Tailscale, and other-manager
  interactions stay unsupported unless separately observed, reviewed, and
  tested for the exact operation.
- Checkpoint only the exact ManyFW-owned objects plus integrity/correlation
  metadata. Record external state needed for preconditions, but never restore
  it. Before rollback, compare current owned-object identity/content against
  the transaction's expected post-apply fingerprint; on divergence, do not
  overwrite, retain a critical recovery record, and require operator action.

### Independent recovery contract

- Mechanism: a separately executed ManyFW recovery worker launched and
  supervised by a persistent systemd service/timer integration. The operator
  explicitly installs/enables the supplied unit; the CLI never silently
  installs or enables it. The first implementation supports only a verified
  systemd environment; all other service-manager environments refuse Apply.
  The CLI must not silently install or enable a service. The worker must not
  share the CLI process lifetime and must recover pending durable transactions
  after CLI exit, SSH loss and reboot.
- Before firewall mutation, persist an immutable, integrity-checked,
  transaction-bound recovery record and scoped checkpoint; ask the worker to
  arm it; then query the worker and verify matching transaction ID, ownership
  domain, checkpoint digest, boot/deadline data, and armed state. Any failure,
  timeout, mismatch, or worker unavailability prevents mutation.
- Each record carries an unguessable transaction/correlation ID, exact owned
  resource set, pre/post fingerprints, checkpoint digest, creation boot ID,
  conservative bounded deadline, state and evidence. Durable inter-process
  locking serializes a single active transaction per ownership domain across
  CLI and worker processes. A conflicting transaction is refused.
- The worker owns recovery of the recorded transaction, not arbitrary host
  firewall state. On deadline, reboot/clock uncertainty, or lost initiating
  process, it revalidates the record and current scoped state and restores only
  the checkpointed ManyFW objects if ownership/fingerprint checks pass. If
  they do not, it makes no destructive change and records critical failure.
  Recovery is idempotent and retryable; corrupt/missing state or rollback
  failure remains visibly unresolved and blocks further writes in that domain.
- Disarm is permitted only after the transaction-bound explicit confirmation
  token is validated, live post-apply owned state is verified, and durable
  `Confirmed` evidence is committed. The worker acknowledges disarm for that
  exact correlation ID; a lost acknowledgement leaves recovery armed (safe
  timeout rollback), never silently disarmed. Tokens are never logged.

### Atomicity, privileges and CLI

- Apply is separately opt-in (experimental flag/environment gate), disabled
  by default, and unavailable unless explicit operator authorization, required
  privileges, a supported kernel/nftables interface, complete observations,
  verified ownership, and a healthy armed recovery worker are all present.
- Use nftables batch transactions for the reviewed owned-table changes; this
  only offers atomicity within the kernel batch, not across managers or the
  worker's persistence. Persist each state transition and treat any uncertain
  result as potentially partial: keep recovery armed, inspect actual state,
  then verify or roll back using the ownership/fingerprint rules. Never report
  an intermediate state as success.
- No production code may shell-interpolate plan input. Use a typed nftables
  interface or safely encoded netlink/batch operations. Unsupported API or
  kernel behavior is a hard error. Diagnostics are structured and sanitized;
  include transaction/correlation IDs and stage without confirmation tokens.
- Apply must not run by default, during `plan`/`audit`/`discover`, or on the
  development host as an integration test. Destructive integration runs are
  restricted to disposable QEMU/KVM guests with verified guest identity and
  deterministic teardown. The WSL development host is never a mutation test
  target.

## Dedicated Architecture/Security Review record

| Topic | Assessment / unresolved condition |
| --- | --- |
| Allowed operations | **Blocking finding resolved by scope restriction:** only exact input operations enumerated above; reject unhandled fields/variants before arming. Planner applicability alone never authorizes execution. |
| Ownership isolation | Dedicated `inet` table plus marker/schema, exact object set and fingerprints; refuse pre-existing or divergent ownership. Rollback deletes/restores only exact verified table objects. |
| Hook priorities/verdicts | Same-hook priority order, accept non-final and drop terminal are explicit. Fixed priority is used only if the input hook is otherwise empty; any pre-existing base chain/incomplete observation blocks. No foreign chain is altered. |
| Docker interoperability | Docker forwarding/NAT chains are outside input path; no forwarding operations are supported. Preserve and fingerprint foreign state before/after tests. Any Docker input-hook chain makes Apply unsupported. No DOCKER-USER assumption. |
| Independent recovery | Separate systemd-managed process; explicit operator installation; apply requires active/readiness handshake and transaction-bound arm acknowledgment before backend write. Unsupported/non-systemd environments refuse. Reboot and timeout recovery require durable state and enabled boot service. |
| Atomicity/partial failure | nftables batches are atomic only within kernel transaction; durable file state is not atomic with kernel. Ambiguous outcomes retain recovery armed and reconcile actual scoped state; no intermediate success. |
| Concurrency | FileStore interprocess domain locking serializes ManyFW; re-read live table immediately before mutation and compare exact fingerprints. External race after revalidation is residual, mitigated by narrowly scoped atomic operations and rollback divergence checks. |
| Privileges | CLI opt-in; process/service requires explicit privilege. No implicit escalation, service installation, or host fallback. Integration safety requires verified guest marker and KVM identity. |
| Failure/rollback | Restore only checkpointed ManyFW table after expected-state comparison. Corrupt state, foreign/divergent changes, or rollback failure is critical and blocks; availability failure cannot be promised away. |
| QEMU/KVM testability | Existing harness provisions disposable Ubuntu KVM guest and independently observes SSH/firewall. Extend for real ManyFW CLI and worker; test fixture evidence is not substituted. |

Residual risks include races with managers that do not honor ManyFW's lock,
external state changing between observation and kernel batch, storage/kernel
failure, and unsupported manager semantics. These risks require conservative
refusal and scoped divergence handling; they cannot be advertised away.

## Review findings and disposition

1. **Blocking:** an owned table alone does not isolate verdict semantics, and
   `accept` is not globally final. **Resolved:** supported scope is host input
   only, requires an otherwise empty input hook, fixes priority, rejects any
   pre-existing input base chain, and treats `accept` as local only.
2. **Blocking:** default actions and arbitrary typed rules can alter unrelated
   traffic or misrepresent selectors. **Resolved:** exact operation allowlist
   and reject-unknown translation are mandatory.
3. **Blocking:** fixture recovery does not arm recovery for the production CLI.
   **Resolved architecturally:** apply must require an enabled systemd worker,
   durable scoped record, and correlated arm/readiness handshake before writes;
   implementation and guest evidence remain acceptance requirements.
4. **Non-blocking residual:** an external manager can race after revalidation;
   no global atomicity is claimed. Detect divergence, avoid foreign restoration,
   and surface critical status.
5. **Non-blocking residual:** kernel/storage/service-manager failure can make
   restoration unavailable. The bounded recovery attempt and unresolved
   transaction remain visible; no zero-lockout claim is permitted.

The review phase was separate from implementation and compared this design to
`AGENTS.md`, `docs/SECURITY.md`, `docs/ARCHITECTURE.md`, ADR-0004, issue #23's
acceptance criteria, issue #8, and the existing QEMU harness contract. The
project owner explicitly authorized Goal-based review for this isolated
experimental scope. All blocking design findings above are resolved by the
bounded operation/environment restrictions. The project owner authorized the
Goal-based governance policy in the current instruction; the Goal agent
records this dedicated technical review as clean for the stated architecture.
At the time of this architecture decision, implementation still required a
post-implementation security review and real guest tests. Those gates are
recorded in the Post-implementation Architecture/Security Review below.

## Consequences

### Owner-accepted supervisor identity boundary (2026-11-09)

**Status: accepted architectural limitation, not an unresolved security
finding.** The project owner accepts the residual trust boundary for experimental
v0.4.0: unrestricted root authority belongs to the operating system trusted
computing base, and a process already possessing unrestricted root privileges
is outside the untrusted-adversary model. ManyFW does not require a cryptographic
identity unique to each supervisor invocation. Transaction IDs and integrity-
bound recovery arms identify and bind transaction state; they are not claimed to
authenticate an individual supervisor process. No per-invocation identity
infrastructure should be introduced solely to address this accepted limitation.

This decision does not waive protection from unauthorized non-root callers,
secure durable state, tamper detection, cross-process locking, checkpoint
integrity, actual owned-resource rollback verification, foreign-resource
preservation, fail-closed behavior, or independent recovery during interrupted
Apply. Apply continues to require root, the marked KVM environment, and an
active explicitly installed supervisor with the existing transaction-bound
arming handshake. Unattended interrupted-Apply, deadline, and reboot recovery
continue to depend on the independent service being available and enabled.

The implementation already permits the guarded manual `recover --rollback`
path while the supervisor is stopped. It requires root and the marked KVM
environment and retains secure storage preparation, transaction locking,
transaction-state and checkpoint-integrity validation, ownership/fingerprint
checks, scoped rollback, and post-rollback resource verification. The production
systemd KVM matrix stops the supervisor before repairing a deliberately
corrupted checkpoint and successfully performs the explicit guarded retry;
this is recorded as
`corrupt_checkpoint_refusal_and_retry` in `TEST-MATRIX.md`. No production stub
or alternate recovery path was added for this decision.

#### Review findings and disposition

The separate post-remediation Standards, Spec, and Architecture/Security
reviews found no remaining findings for this decision. Initial documentation
reconciliation identified stale empty-hook/systemd-only wording in the old ADR
and CLI specification, ambiguous use of “production backend,” and acceptance
language that needed an explicit bounded-experimental qualifier. Remediation
marked the old ADR section historical and superseded, aligned the current CLI
specification with the reviewed Issue #24 composition contract, clarified that
“production code” does not authorize production operation, and bounded the
acceptance language. No runtime behavior or privilege boundary was changed.

The security review verified the Apply readiness gate, root-only manual rollback
path, transaction/checkpoint guards, exact ManyFW resource restoration, and
supervisor recovery behavior. Runtime evidence includes the candidate-bound
systemd matrix with all 33 critical scenarios plus harness completion passed;
`corrupt_checkpoint_refusal_and_retry` specifically passes with the service
stopped during the explicit manual retry. The separately recorded OpenRC KVM
recovery run also passed with teardown verified. Details, source/binary
bindings, and release-gate dispositions are in `TEST-MATRIX.md`. This is Goal
technical self-review under the owner-authorized isolated-KVM policy, not
independent review, release approval, or production authorization.

### Issue #24 nonempty reboot recovery remediation (reviewed candidate)

The real disposable-KVM failure reported during #24 found an absent
`inet manyfw` table after reboot with a nonempty checkpoint. Ordinary rollback
refused because the whole-ruleset fingerprint included foreign state rebuilt
independently by other managers. Replaying that foreign state is not permitted.

The remediation adds a default-refusing transaction-backend hook receiving the
full persisted record, including its boot-scoped deadline. Only the nftables
backend authorizes the exception, after checking an actual nonempty boot-ID
change, checkpoint integrity and pre-state binding, matching durable arm fields,
and a currently supported plan/clean input hook. It accepts only a bounded
single-owned-table listing grammar, with no includes, foreign references,
extra objects, command escape, or unreviewed verdicts. Unsupported checkpoint
formats refuse rather than fall back to arbitrary script execution.

An absent table is recreated using a create-only atomic owned-table batch;
current whole-ruleset/absence checks precede submission. A racing table creator
causes refusal. Exact owned-state verification follows before durable success.
An already exact checkpoint is a no-op for interrupted-success retry; any other
present table is refused. No foreign object is restored, deleted, or rewritten.
The core accepts the hook's scoped verified success without comparing foreign
whole-ruleset state to the previous boot. Other rollback paths keep their
existing whole-ruleset guards; a same-boot disappearance cannot authorize this
exception. External managers may still race after the last observation; there
is no cross-manager atomicity or global reachability claim.

Tests cover scoped core completion, default refusal/divergence, corruption,
boot/deadline/arm binding, foreign input hooks, and restricted checkpoint text.
These were initially unprivileged tests, not new VM evidence. This material
recovery change required a dedicated architecture/security reassessment and
fresh real disposable-KVM validation, recorded below; the earlier #23 review
does not approve it by inheritance. No production or development-host
operational scope is expanded.

The subsequent review was **not clean**: interrupted rollback accepted a changed
base-chain policy/type, and foreign forwarding/NAT divergence could be detected
only after an owned-table rollback write when no post-apply fingerprint existed.
Remediation now validates the full supported table/chain structure (filter type,
accept policy, exact hook/priority/identity, and no unknown object fields) and
persists a versioned owned-state-excluded foreign fingerprint inside checkpoint
integrity metadata. Ordinary interrupted recovery compares that fingerprint
against the current ruleset before invoking any rollback write, together with
exact owned rule expressions. Missing legacy metadata and mismatches refuse;
the final whole-ruleset restoration check remains in place. Regression tests
assert zero mutation on changed chain policy and foreign forwarding/NAT changes,
even with an otherwise exact interrupted owned state. This does not broaden or
change the separately authorized reboot exception. At that stage, fresh
dedicated review and disposable-KVM validation were still pending; the
subsequent candidate assessment is recorded below.

Read-only diagnosis of retained KVM run `mfw-20261107T231740Z-563179`
identified another nonempty-reboot failure in transaction
`mfw-6d2b7bb7a90a01b36358e4ce`. The host verified the QEMU PID/overlay/KVM
isolation, run marker, and SSH port before guest reads. The guest executable
matched the tested local release (SHA-256
`a8b41afad2483aefe5ac008f6636e2bceea7c7cb3736b2b1c06164e69a1683c3`).
The persisted arm matched the checkpoint/deadline and the current boot ID
differed. On nftables 1.0.9, the live owned chain and IPv4 checkpoint rule had
been recreated, but both textual and JSON listings lacked the table ownership
comment. The failing batch first exclusively created an **empty unmarked
table**, then replayed a table declaration containing the marker; replay did
not update the existing table's comment. Post-write ownership verification
therefore correctly refused the resulting unmarked table.

The correction exclusively creates the complete validated checkpoint table in
one declaration (`create table inet manyfw { ... }`), so the marker is supplied
at creation rather than assumed to update an existing table. A regression
using the exact retained checkpoint listing failed against the former
two-declaration batch and passes with the corrected batch. No guest recovery,
firewall mutation, service changes, or deployment was performed during this
diagnosis. The retained unmarked table remains a refusal, not an object to
adopt automatically. At that stage, fresh isolated mutation/reboot validation
and dedicated review remained required; a passing batch-construction test is
not kernel recovery evidence.

The next real KVM run, `mfw-20261107T232732Z-568005`, falsified the nested
`create table { chain ... }` correction: retained transaction
`mfw-c0fe8c72d8685896d650ac90` failed with a marked but otherwise empty
`inet manyfw` table. Text and JSON confirmed no chain or rules. The bundled
nftables 1.0.9 primary man page documents separate table, chain, and rule
commands; a nested configuration listing is not a reliable command body for
exclusive creation in that version.

The current correction validates the bounded checkpoint listing first, then
emits `create table inet manyfw { comment "manyfw-owner-v1"; }`, followed by
explicit `add chain` and ordered `add rule` commands in the same nftables
batch. The exact retained IPv4 checkpoint (port 65434) is preserved, not
replaced with the interrupted IPv6 plan (port 65435). Exclusivity and all
existing reboot/arm/integrity/input-hook/concurrency gates remain unchanged.

Real kernel syntax/semantics were tested in that retained, externally verified
KVM guest (PID 568059, SSH 43862), using the actual Rust-generated batch with
only the distinct test-owned table name and table marker substituted:
`manyfw_issue24_syntax_568005` / `manyfw-issue24-syntax-568005`. nftables
`--check` passed, applying the batch created the marker, exact
filter/input/-300/accept chain, and exact checkpoint rule expressions/comment.
A second exclusive create was refused and left the test table unchanged.
After deleting only that verified marked test table, the normalized complete
ruleset equaled its pre-test value; the original failed transaction table and
foreign objects were unchanged. The temporary batch-output instrumentation
was removed from the unit test after collecting the generated batch.

This is real kernel validation of the explicit batch, not a full production
supervisor reboot/recovery rerun. The failed transaction and its marked empty
table were not recovered or adopted. End-to-end disposable-KVM reboot evidence
and dedicated review were still pending at that stage.

The subsequent inspected run `mfw-20261107T233747Z-573265` supports the
nonempty-checkpoint reboot remediation using the production CLI and recovery
worker. Its worktree-bound candidate evidence is recorded in
[`docs/TEST-MATRIX.md`](../TEST-MATRIX.md). Dedicated source and runtime
architecture/security review found no code findings for this remediation.
This assessment does not erase the failed candidates above or establish a new
Accepted scope.

At that historical candidate, full #24 acceptance was considered blocked by
missing Tailscale interoperability evidence: its gate records that scenario as
`NotApplicable` and `release_eligible` as false. The owner-reconciled generic
contract and final disposition are recorded in the new review section below.
Final evidence-retention review additionally found that `/run` batch logs were lost
across boots. The harness now retains them in persistent
`/var/log/manyfw-issue24/production-batches.log`. Final retention run
`mfw-20261107T234657Z-576778` supersedes the pending retention validation.
Its archived `production-nft-batches.txt` retains pre-reboot batches and the
exclusive checkpoint restoration at lines 115–117: marked `create table`,
explicit `add chain`, then the original IPv4 checkpoint rule. Guest destruction
was verified. Metadata binds this run to worktree SHA-256
`20631b7b68bdec08aee94d2e192b67760c7d4654756e255ca606823ec436b505`
and unchanged CLI SHA-256
`ba6a585bb00b1e665a2d58e8d690bcf30ecd6c865bad88a427e0e422df2a3de9`,
not a committed implementation at candidate HEAD. The gate records 32 named
Passed scenarios plus Passed harness completion; Tailscale remains the sole
NotApplicable blocker and `release_eligible` remains false. Evidence location
is recorded in the [test matrix](../TEST-MATRIX.md#latest-24-production-code-kvm-candidate-evidence).
At that historical point, source-and-runtime review remained pending; the
evidence update alone recorded no new review approval or accepted operational
scope. This candidate assessment is superseded by the final generic review
record below.

This approves at most the experimental subset explicitly accepted above. It
does not complete #24 Milestone B or parent issue #8, establish production
readiness, authorize mutation on the WSL/development host, authorize deployment
or operations outside disposable isolated QEMU/KVM guests, or waive any release
gate. No iptables backend or forwarding/Docker/UFW/firewalld/Tailscale support
is implied.

## Post-implementation Architecture/Security Review

Dedicated Goal self-review completed 2026-11-07 after implementation and
remediation. This is technical self-review under the owner-authorized policy,
not independent review. The implementation was checked against this ADR,
`AGENTS.md`, `docs/SECURITY.md`, the #23 acceptance criteria, and the actual
isolated guest run documented in
[`docs/validation/issue-23/issue23-mfw-20261107T174332Z-427044/`](../validation/issue-23/issue23-mfw-20261107T174332Z-427044/).

| Review area | Evidence and disposition |
| --- | --- |
| Ownership / trust | Only a dedicated marked `inet manyfw` table is created, replaced, verified, and restored. Existing input base chains, malformed ownership, unsupported objects, and unmarked tables refuse. Guest harness identity is checked outside the guest before CLI deployment. |
| Privilege / authorization | Apply requires explicit `--experimental`, root, KVM guest detection, the disposable-guest marker, and a separately installed active systemd worker. No host fallback or automatic service installation exists. |
| Exact plan semantics | A blocking review finding identified that translating one-family defaults into an `inet` base-chain policy could affect the other address family. Resolved by using an accept base-chain policy and explicit family-matched fallback rules for each planned deny default. The post-fix live guest test passed. |
| Applied-state verification | A blocking review finding identified that marker-only verification did not prove the emitted rules matched the reviewed plan. Resolved by validating the exact expected set of rule comments derived from typed operations, including per-family default rules; unexpected/missing rules fail verification and retain recovery. |
| Recovery / failure | The durable transaction, checkpoint, inter-process ownership lock, arm acknowledgement, deadline worker, confirmation, and fingerprint-guarded rollback are integrated. A real unconfirmed apply was recovered by the separate service; a real confirmation succeeded. |
| Atomicity / interoperability | nftables batch changes are scoped to the ManyFW table. Foreign iptables state and nftables objects outside that table were normalized and compared before/after; both were unchanged. A live Docker service remained active. No global flush or foreign-chain operation is used. |
| Concurrency / lifecycle | ManyFW ownership-domain operations use durable file locking; rollback checks the expected post-apply fingerprint. External-manager races remain a documented residual, detected as divergence where observable and never resolved by restoring foreign state. |
| Failure and unsupported cases | Real unsupported-plan and stopped-supervisor invocations were refused before mutation. Unsupported hooks, managers, protocols, paths, and system managers remain fail-closed. |

**Post-remediation result: technically clean for the bounded #23 experimental
scope.** Evidence includes a real loopback listener blocked by nftables, token
confirmation, deadline rollback with exact owned-table restoration, unchanged
foreign state, refusal paths, and preserved Docker/service health. Formatting,
workspace Clippy with warnings denied, workspace tests, and the real KVM
integration script passed. This review does not satisfy independent review
where separately required and does not approve production or non-disposable
operation. CLI/supervisor interruption, reboot, partial-mutation recovery,
manager matrix, and related scenarios remain #24 Milestone B/#8 acceptance
items; no release claim is made for them.

## Expanded #24 generic Linux review and evidence (2026-11-08)

The owner-reconciled generic Linux contract in
[`docs/specs/issue-24-linux-enforcement.md`](../specs/issue-24-linux-enforcement.md)
was reviewed separately against final source and real disposable-KVM runtime
evidence. Standards review and Spec review were clean. The dedicated Goal
Architecture/Security review was clean for the exact operation and composition
subset below. This is technical self-review under owner-authorized governance,
not independent review.

| Evidence | Result |
| --- | --- |
| Packet run `issue24-linux-packet-1794162697-855068` | 104/104 required cases passed; includes eight real IPv6/TCP and IPv4/UDP composition scenarios across both verdict orders and priorities, plus flowtable pre-mutation refusal; `packet_eligible: true`; guest destroyed. |
| Recovery run `mfw-20261108T153526Z-812910` | 32 critical scenarios and `harness_completion` passed; `recovery_eligible: true`; guest destroyed. |
| Candidate | HEAD `a002a08fa512fe7248c6913e123d97b478974c07`; binary SHA-256 `3bb96e125889e00a3735217f71e74e3f3c40dc43525fdf87d1c05643f16e5f76`; both suites used that binary. |
| Aggregate evidence receipt | `acceptance-20261108-final-104.json` in the operator-local evidence archive: `evidence_gates_passed: true`; `generic_linux_accepted: false` and `production_authorized: false` by design. It verifies evidence only and cannot self-assert review or approval. |

The accepted scope is limited to the tested native-nftables INPUT operations,
selectors, families, verdict composition, and recovery behavior. Observed
nftables flowtables refuse before mutation. Other device/kernel offload,
unobservable, or bypass paths remain unsupported/unknown and are not claimed
controlled. OUTPUT, FORWARD, arbitrary destination CIDRs, Docker publication,
and Tailscale interoperability are not supported by this acceptance. The
Tailscale contract remains separate and pending. This decision is not a
production release gate, deployment authorization, or claim of host protection.

## Durable rollback retry reassessment (2026-11-08)

After the #22 review found that a durable `RollbackFailure` was not retried by
the independent recovery path, the core supervisor and actual systemd worker
were updated to retry only when the persisted transaction-bound recovery arm
matches. Retries are throttled; every retry still passes through the existing
checkpoint, ownership, and expected-state guards. A failed retry leaves the
critical record and arm in place and emits a critical diagnostic. The worker
never reports recovery until scoped restoration is verified.

The fresh KVM run
`mfw-20261108T213653Z-912010` passed all 32 critical recovery scenarios and
harness completion with the current release CLI (SHA-256
`a9713fe876f796f18b7301c1277185a6bd95f1eab21f957ffb9af5bd0c46fc90`), exact
151-file source-manifest binding, and verified guest destruction. In the
rollback-retry scenario, the guest's real nftables command shim injected one
rollback failure, then the independent systemd worker restored the scoped
ManyFW table after the test trigger was removed; no CLI retry was issued. Its
journal records both the failed attempt and successful retry. Standards, Spec,
and dedicated Goal Architecture/Security reassessments are clean for this
reviewed subset. At that time this updated no production authorization and did
not expand Docker, UFW, firewalld, Tailscale, non-systemd, OUTPUT, or FORWARD
support. The separately reviewed OpenRC follow-up is recorded below.

## Parent #8 bounded-candidate evidence and review (2026-11-08)

The owner-reconciled #8 generic connectivity-loss criterion is covered by the
real externally observed firewall-induced SSH interruption and independent
recovery scenario. Tailscale disconnect/interoperability remains a separate
pending compatibility contract; this review does not claim Tailscale support.
The fresh #8 candidate also exercised a real Docker container moving from
`172.18.0.2` to `172.19.0.2` across distinct bridge subnets, verified it stayed
running, then applied and confirmed a ManyFW transaction while comparing
foreign nftables state before and after. Docker daemon restart and coexistence
were exercised separately during the native-backend transition. Docker
publication/forwarding enforcement remains unsupported and was not tested by
the IP-change case.

| Acceptance evidence | Result |
| --- | --- |
| Generic real packet semantics | 104/104 packet scenarios passed in disposable KVM; no missing coverage or cleanup failures. |
| Production CLI recovery | 33/33 critical recovery scenarios and harness completion passed, including SSH loss, interruption, reboot, rollback retry, Docker modes, concurrent manager divergence, UFW/firewalld, and no-global/table flush. |
| Docker lifecycle | Actual container IP changed `172.18.0.2` → `172.19.0.2`; container remained running; ManyFW apply/confirmation passed; foreign nftables state was unchanged. Daemon restart/coexistence passed separately. |
| Candidate binding | Base `0f5a4221bd607ebfdc6f523c52f4b83007065ace`; worktree SHA-256 `32d3f4b94a49629a167da3148f9a6c1b9d74edb6c01d287b75713dbacb0da174`; CLI SHA-256 `7a58dbf51ecc0d5759e19be11cd887d5d4f18651816501f6e607b52ea42b8968`. Both 151-file manifests included the production recovery suite, recorded at its then-path `scripts/integration/issue24-production-vm-test.sh` (now `tests/integration/kvm/suites/production-recovery.sh`), and matched that test-time version exactly. The script hash in the recovery manifest is `c885eb1ab6e74c69e5d909dd0c496a9fa6c6ae6afd7a87a47e085747b69cdfb0`; current script hash is unchanged. Subsequent edits to ROADMAP, TEST-MATRIX, this ADR and the #8 spec are documentation-only. |
| Guest boundaries | Both disposable KVM guests verified destroyed after evidence collection. No development/WSL or production firewall was mutated. |
| Review | Standards, Spec, and dedicated Goal Architecture/Security reviews are clean for this bounded #8 acceptance. This is technical self-review under owner-authorized isolated-KVM governance, not independent review. |

The current candidate's bounded KVM evidence and reviews are complete, but
**parent #8 acceptance remains incomplete**: the formal #8 contract requires
an independent supervisor without assuming systemd in the general architecture,
and at that candidate the experimental implementation intentionally required
verified systemd and refused non-systemd Apply. This documented exception did
not satisfy the parent's portability criterion at that time. The later OpenRC
implementation and acceptance are assessed separately below. Historical #24
evidence remains unchanged.
The generic release receipt still reports `release_eligible: false`, and
production authorization remains false. This disposition does not expand
supported operation paths, establish Docker publication or Tailscale
interoperability, promise zero lockout, or authorize deployment.

## Parent #8 OpenRC supervisor follow-up (2026-11-09)

The implementation adds a separately packaged OpenRC `supervise-daemon`
integration alongside systemd. Apply selects only verified systemd or OpenRC
runtime, checks that the selected service is enabled and active, and refuses
unknown service managers. Installation remains explicit; no universal init
system support or automatic service installation is claimed.

The disposable Alpine 3.23.8/OpenRC KVM run is documented in
[`TEST-MATRIX.md`](../TEST-MATRIX.md#parent-8-openrc-supervisor-acceptance-2026-11-09).
It ran the static candidate CLI and real nftables on an isolated guest and
verified worker respawn, post-commit CLI SIGKILL recovery, externally observed
SSH loss/recovery, pending transaction reboot recovery, and same-boot foreign
table preservation. The archived evidence binds base, code-source manifest,
worktree digest, and CLI hash; the guest was destroyed. Kernel nftables state
does not survive guest reboot, so foreign-table preservation is asserted only
for same-boot rollback scenarios.

The same base, implementation sources and binary were also rerun through the
Ubuntu/systemd production recovery matrix: 33 critical scenarios plus harness
completion passed, including IPv4/IPv6, Docker modes and IP change, UFW,
firewalld, external manager divergence, reboot, SSH loss and no-global-flush.
The test-time full-worktree digest and machine gate are archived in the test
matrix; only the evidence-record documentation was updated afterward.
Tailscale remains separately pending and is not claimed.

This implements the parent's non-systemd supervisor requirement for the tested
OpenRC integration. The generic Linux path remains bounded to the named
integrations; unknown service managers, Tailscale interoperability, production
deployment, and development-host firewall mutation remain unsupported or
unauthorized. This technical review is a dedicated Goal self-review under the
owner-authorized isolated-KVM policy, not independent review.

## Candidate source/runtime review (2026-11-09)

A dedicated post-remediation source/runtime review was completed against
production-source candidate `bf8f27e2176a3f45bd228e0efc489097b23f78d8`. The
current branch head adds only evidence documentation after that candidate; the
production source inventory is unchanged. The review found no blocking or
actionable findings for this bounded experimental scope and covered ownership
and trust boundaries, privilege gates, failure/recovery, concurrency,
interoperability, unsupported paths, and isolated runtime evidence.

The review checked the candidate-bound 104/104 packet run and 33-critical-case
systemd recovery run listed in `TEST-MATRIX.md`, both using the same CLI digest
and destroyed disposable guests. It is technical self-review under the
project's owner-authorized isolated-KVM governance, not independent review,
project-owner authorization, or production approval. The evidence verifier
receipt continues to report its own `source_runtime_review: pending` because
that producer-only tool does not consume review dispositions. The separate
review disposition is recorded here; generic acceptance and production
authorization remain false.

## Recovery-store hardening candidate review (2026-11-09)

The transaction `FileStore` now rejects symlinked, non-regular, wrong-owner, or
hard-linked record/lock files, creates private files, and tightens overly broad
file permissions. The CLI validates the fixed root-owned mode-`0700` recovery
directories before confirmation and explicit rollback access. This protects the
durable recovery records from substitution or disclosure while retaining the
documented trusted-parent-directory boundary for the generic core store.

The Task 1 candidate was reviewed against base
`219dd805ed77f099e4247649ca872b3b68a32343`. Standards and specification reviews
were clean. A dedicated architecture/security review found no actionable
findings and covered trust/ownership boundaries, privilege checks,
failure/recovery, concurrency, interoperability, unsupported cases, and real
isolated runtime evidence. This is Goal technical self-review under the
project-specific owner-authorized disposable-KVM governance, not independent
review or production approval.

Candidate-bound production recovery passed in both verified disposable guests:
the systemd matrix passed all 33 critical scenarios plus harness completion
(`recovery_eligible: true`; `release_eligible: false`), and the OpenRC run passed
with real SSH loss/recovery, reboot recovery, and foreign-table preservation.
The exact artifacts, source manifests, worktree/binary digests, teardown
receipts, and failed-attempt history are recorded in `TEST-MATRIX.md`. An
OpenRC attempt that did not observe SSH loss is explicitly not counted; an
earlier successful OpenRC run using an unverified pre-existing binary is also
not evidence for this candidate. These runs validate only the bounded
experimental recovery behavior in the named isolated guests. They do not
establish generic packet acceptance, production authorization, or permission
to mutate the development host.

## Hosted-runner execution environment (2026-12-02)

The project owner authorized GitHub-hosted, ephemeral `ubuntu-latest` runners
as an additional host for the existing disposable QEMU/KVM guests. The
`kvm-suites` job in `compatibility.yml` runs only on manual
`workflow_dispatch` with an allowlisted `kvm_suites` input, uses read-only
repository permissions, and calls `tests/integration/kvm/run-suite.sh`. The
runner host receives only QEMU packages and a udev rule granting `/dev/kvm`
access; every firewall mutation still happens inside the nested guest each
suite creates and destroys.

This changes the execution environment, so under the
[security gate](../SECURITY.md#applyrollback-design-gate) evidence produced
there counts only after it passes the existing candidate-bound evidence gates
and review. The 2026-12-03 amendment acceptance below is the first acceptance
that rests on hosted-runner evidence. Nested-virtualization timing may differ from the WSL KVM runner. It
does not authorize development/WSL host or production mutation. The unused
self-hosted `privileged-recovery` path was removed on 2026-12-03; hosted
runners are the only CI execution environment for these suites.

## Amendment acceptance (2026-12-03)

**Owner authorization.** The project owner approved the direction on
2026-11-21 (ADR-0006), decided on 2026-12-02 that FORWARD drops are bound to
the container targets observed at Apply and that bundles are bound to the
reviewed owned state, authorized GitHub-hosted runners as the KVM execution
environment, and directed that this amendment and ADR-0006 be marked Accepted
for the experimental scope once the final evidence run and the
post-remediation review were clean.

**Candidate.** Commit `6fffc212c220089ed8cc38f09417bb96602f13bf`, default build. The
`experimental-forward` Cargo feature that gated FORWARD Apply while evidence
was gathered was removed in `3c3195a`, before the v0.4.0 release, so that
the evidence below comes from the build that would ship. Guests: Ubuntu
24.04.5 LTS (nftables 1.0.9, kernel 6.8.0-147, Docker 29.10.1) and Alpine for
OpenRC.

**Evidence.** Hosted-runner run [47027899729](https://github.com/psousaj/manyfw/actions/runs/47027899729), manual dispatch with
`kvm_suites=all`, every firewall mutation inside a nested disposable KVM
guest:

| Suite | Result | Artifact digest (SHA-256) |
| --- | --- | --- |
| `planner` | Passed | `88feab0b170d96e6303ab17e845042ce5312127e6711c36673805ccfe4862e71` |
| `docker-discovery` | Passed, 14 scenarios, Docker 29.10.1 | `b35ec0d21c04e1e450091a84bb40a5efc181897536c3492bfe12f22c27da14df` |
| `apply-confirmation` | Passed: confirmation, timeout rollback, stale-plan refusal, stale owned-state binding refusal, recovery-unavailable refusal | `15f76ad9988affb4230b0012c2198c0b435e79302e15e81ab7852dbb50405cfd` |
| `packet-verdicts` | 108/108 cases, `packet_eligible: true`, contract `issue24-linux-packets-v5`, no missing coverage | `a593e2c79722011edcf750b7212645b4189f97eca9c62d1b06c268eeeb615393` |
| `production-recovery` | 54 Passed, 1 NotApplicable (Tailscale), `recovery_eligible: true`, no blocking scenario, contract `issue24-linux-packets-v4` | `08df60c9cadd8eb129154703cd623369b509be32007a8cf48df3e68aef195ef8` |
| `openrc-recovery` | `RUN_OK` (Alpine guest) | `f0e40e64f7ef398e06feff439cb6443e4195c6fb12cc66ef1925a42273f21056` |

The recovery suite covers, for a bound FORWARD drop in both Docker firewall
modes: effective drop for the planned source only, deadline rollback with the
published port reachable again, CLI SIGKILL after the batch, reboot restoring
a checkpoint that contains the forward chain, container recreation during the
confirmation window, and `forward-check` in sync, drifted, in sync. It also
covers UFW and firewalld reloads leaving `inet manyfw` and its verdict intact,
and Apply with readable non-conflicting iptables-legacy rules. The packet
suite covers default-deny exceptions (return traffic, loopback, ICMPv6
neighbor discovery), allow against foreign drop refused before mutation,
iptables-nft and iptables-legacy coexistence, and flowtable refusal. Earlier
runs on intermediate commits are not acceptance evidence.

**Review record.**

1. 2026-12-02, at `c08271c`: Architecture/Security review by two reviewer
   agents (Claude Opus and OpenAI). Findings remediated in `b8cfec4`
   (fail closed on unparsed or cross-backend NAT predecessors), `8c9e9a3`
   (owned-state binding, delete by verified kernel handle, live bypass-hook
   refusal), `d442f6f` (`forward-check`), `71e7daa` (KVM scenarios), and
   `5fcb149` (bind at review time, `apply --dry-run`).
2. Conflict analysis change `ef78fc5`: audited by an OpenAI reviewer agent, a
   different model family from the implementer, in six rounds. Five rounds
   were not approved, each with a concrete counter-example; the change was
   narrowed until the sixth round signed off for rule-local soundness within
   the limits listed in [SECURITY.md](../SECURITY.md).
3. 2026-12-03, at `3c3195a`: post-remediation review by a Claude Opus reviewer
   agent. Verdict not clean: a refusal raised by Apply's read-only
   revalidation was recorded as a possible mutation and could leave the
   domain in a retried `rollback_failure`; and these documents still said
   FORWARD was not enabled. Remediated in `6fffc21` and in this record.
4. 2026-12-03, at `6fffc21`: re-check by the same reviewer. Verdict clean for
   the experimental disposable-KVM scope, conditional on the six-suite run
   above passing and on this wording; both hold.

The final post-remediation review (items 3 and 4) was performed by an agent of
the same model family as the implementer. The OpenAI reviewer was unavailable
for that round because of a provider usage limit, so there is no cross-family
confirmation of the final candidate as a whole. All of this is technical
self-review under the [security gate](../SECURITY.md#applyrollback-design-gate),
not independent review. The reviews were static; the tests and KVM runs were
executed by the implementer, not by the reviewers.

**Residual risks accepted for the experimental scope.**

- Foreign changes during the confirmation window (Docker container churn,
  fail2ban, a firewalld reload) make automatic rollback refuse. The
  transaction stays a critical `rollback_failure` with the unconfirmed
  ruleset in place until the foreign state is restored by hand or the guest
  is rebuilt. With FORWARD drops this is the most likely way to strand a
  machine. (Addressed after this acceptance by owner decision 2026-12-03,
  #56: rollback is decided from the ManyFW table alone, and only a change to
  that table refuses.)
- FORWARD drops match the container addresses seen at Apply. Recreating a
  container or changing its address leaves the published port unprotected
  until re-plan, bind, and Apply; `forward-check` reports it but cannot detect
  a container recreated with an identical mapping. (Addressed after this
  acceptance by the 2026-12-03 decision above: drops now match the
  publication; see #56. That leaves its own residual risk: a destination
  translation to the same port added after Apply is matched too, and only
  `forward-check` reports it.)
- Some traffic to a published port never reaches ManyFW's forward chain:
  userland-proxy publications (INPUT), a foreign `tproxy` in prerouting, a
  foreign `queue` in an earlier forward chain, and connections established
  before Apply.
- A commit can land after the confirmation deadline, because the backend's
  read-only revalidation runs after the last deadline check; the supervisor
  rolls back once the CLI releases the lock.
- If saving the `failure` record itself fails, recovery takes the
  conservative interrupted-apply path and can end in a spurious
  `rollback_failure`.
- The owned-state binding is taken at bind time, not when the planner input
  was observed.
- Helper programs are found through `PATH`; the executable trust check reads
  path metadata and covers only the `manyfw` binary. Both are setup hygiene,
  not tamper defence.
- The conflict-analysis limits in [SECURITY.md](../SECURITY.md): one
  traversal of the hooks, field rewrites, skipped NAT statements,
  output/postrouting base chains, snapshot emptiness, and the `addrtype`
  kernel-source check covering Linux 5.10 to 6.8.
- Tailscale interoperability is not validated
  ([#42](https://github.com/psousaj/manyfw/issues/42)). Owner decision
  (2026-12-03): no interface gets its own validation pipeline; #42 and the
  per-interface host-enforcement plan (#54) are closed as not planned.
  Tailscale is treated like any other interface and its rules like any other
  foreign rules; no Tailscale support is claimed.

Follow-ups are tracked in
[#55](https://github.com/psousaj/manyfw/issues/55) (conflict-analysis limits)
and [#56](https://github.com/psousaj/manyfw/issues/56) (Apply hardening, done).
Host enforcement outside disposable guests stays unauthorized and would need
its own ADR, evidence, and independent review.

## Hardening follow-up decisions (#56, 2026-12-03)

Every item the 2026-12-03 review left in
[#56](https://github.com/psousaj/manyfw/issues/56) has a recorded decision.
All stay inside the experimental disposable-KVM scope.

| Item | Decision |
| --- | --- |
| Commit after the confirmation deadline | Implemented (#57): the deadline is checked after preparing the nft batch, immediately before releasing it to `nft`; it bounds when submission starts, not when the kernel commits. |
| Diversion past FORWARD drops | Implemented (#57, #58): FORWARD drops are refused while a foreign nftables `tproxy`/`queue` statement, an iptables-nft `TPROXY`/`NFQUEUE` target, or a readable iptables-legacy `TPROXY`/`NFQUEUE`/`QUEUE` rule exists. |
| Drop-only forward chain | Implemented (#57): the owned-table check and the checkpoint grammar reject anything but drops (and the established/related exception) in the owned forward chain. |
| Executable on a user-served filesystem | Implemented (#57): the `manyfw` executable check refuses FUSE. |
| Restorable checkpoints | Implemented (#58): Apply refuses to replace an owned table that rollback could not restore, and the live check verifies the forward exception expression. |
| Escape from `rollback_failure` after foreign churn; failed save of the `failure` record | Implemented (#58), owner decision: rollback is decided from the ManyFW table alone; only a change to that table refuses. |
| FORWARD drops that survive container churn | Implemented (#58), owner decision: drops match the publication, not the container address. |
| Helper programs through `PATH` | Implemented for the recovery supervisor (#58): the packaged services restrict `PATH` to distribution directories, and the worker acknowledges a transaction only after its own `nft` runs. A trust rule for helpers the CLI resolves was tried in #57 and removed (it broke multicall binaries and could strand recovery); the CLI keeps requiring a trusted `PATH` from root, as a documented limit in [SECURITY.md](../SECURITY.md). |
| Owned-state binding dates the bind, not the observation | Moved to [#54](https://github.com/psousaj/manyfw/issues/54), owner decision: the end-user command there observes, plans, and binds in one step, which removes the gap by construction. Until then the planner input is produced by the harness only, and the documented limit stands. |
| Concurrent DNAT on a published port | Implemented (#58), owner decision after the #58 audit: FORWARD Apply refuses while another destination translation for the drop's protocol and port is readable; one added later is reported by `forward-check` as drift (the residual risk above). |

### Remediation of the #58 security audit (2026-12-03)

The #58 security audit found blocking issues in the recovery and FORWARD
changes above. The remediations, all within the experimental scope:

- An `nft` child that outlived its CLI could commit after recovery accepted
  the checkpoint. Every batch now runs in a child that inherits the
  transaction lock (a close-on-exec duplicate cleared only in that child)
  and holds it until it exits; submission refuses without the lock, and
  recovery stays pending (`Busy`) while the lock is held.
- Owned-scope rollback verified one listing and deleted the handle of
  another. The restore is now built from a listing that itself proves "as
  applied", using that listing's handle.
- The whole-ruleset fallback was unreachable for nftables: any unproven
  table counted as changed. Unproven and unreadable tables now fall back to
  the whole-ruleset guards; owned-table comparison uses the binding's
  canonical form.
- An already-bound FORWARD bundle could install the publication-wide drop
  it was not reviewed as; bindings now version the FORWARD semantics.
- `forward-check` compared IPv4 and IPv6 wildcards as equal and verified the
  planned rather than the live publication; overlap is now per family and
  verification uses the observed address and container port.
- `apply --dry-run` could report `would_apply` for an owned table Apply
  refuses to checkpoint; both now run the same restorable-table check.
- The recovery worker skipped an expired request while its own nft was not
  ready; expiry is now handled before the readiness-gated acknowledgement.

A second, cross-family audit of those remediations was not clean. Its
findings and remediations:

- A failed or ambiguous submission recorded the live whole-ruleset
  fingerprint as post-Apply proof, so the fallback could delete another
  manager's marked table. That observation is now a diagnostic only; a
  table in this build's format that is not what was applied refuses, and
  the fallback is limited to unsupported historical records, on the
  operator's path, with a success-path fingerprint.
- The fallback compared one listing and deleted the handle of another. It
  now compares and builds the restore from one listing.
- The DNAT scanner treated `ip6 nexthdr` as the transport, scanned xtables
  tokens as overlapping pairs (so quoted comments and values could read as
  options), read an unbracketed IPv6 target as address and port, assumed
  every nft-visible xtables target was in the iptables-save dump, and
  rejected Docker targets with fields the verifier accepts. All fixed: only
  transport-naming matches exclude, options consume their arguments and
  quotes are data, IPv6 needs brackets for a port, an xt target counts
  unless it correlates with the dump, and the own-target exemption reads
  the verifier's fields.
- Mixed versions: the worker's acknowledgement carries its recovery
  semantics, version, and executable digest, which Apply requires to match;
  records carry their semantics, and automatic recovery leaves a record
  without them to the operator.
- A hung submitter could outlive its CLI. The `nft` child is now killed
  with the spawning thread (`PR_SET_PDEATHSIG`). That bounds only the
  direct child; descendants it starts (an `nft` wrapper's children) are not
  signalled but inherit the transaction lock, so recovery waits for them.
  The worker reports an
  expired transaction whose lock stays held over 60 s.
- `forward-check` reported drift for an identity planned on two host
  addresses; it now checks each drop against the planned publication set.
- The KVM CLI-kill delay could hit rollback batches and was observed by
  polling. It is now one-shot for the CLI's apply batch, which the shim
  commits from a subshell the death signal does not reach and marks at its
  boundary.

These change the recovery path, so they needed the post-remediation review and
fresh candidate-bound KVM evidence the [security gate](../SECURITY.md#applyrollback-design-gate)
requires. Both were met on candidate `9ae15a3` (merged as `1a36da4`): all six
KVM suites passed (run 47164894662, openrc-recovery repeated in 47168918365;
results in the [test matrix](../TEST-MATRIX.md)). Two cross-family audits
(OpenAI) found the defects fixed above; the final pass was a same-family
audit (Claude) with no product defects, its harness findings fixed in
`9ae15a3`. **Owner exception (2026-12-03):** a cross-family pass on the
final head could not run (provider usage limit), and the owner accepted the
same-family audit as this change's independent-audit gate. The behavior is
accepted within the experimental scope and published in v0.4.0.

