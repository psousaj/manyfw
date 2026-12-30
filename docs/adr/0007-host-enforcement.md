# Host enforcement: Apply on authorized real hosts with a RouterOS-style policy

**Status: Accepted (owner decision, 2026-12-10).** Proposed 2026-12-04. Tracks [#65](https://github.com/psousaj/manyfw/issues/65).
Accepted with the KVM evidence of run 48446287139 on `1d0ee88` (every suite,
all six production-recovery shards and the union gate green) and a clean final
Architecture/Security audit by a same-family reviewer under the owner-approved
exception (the cross-family reviewer was unavailable). Deferred by owner
decision and tracked as follow-up issues: automatic lockout protection (§2 /
stage 7; implemented since by #67, see §2), boot restore with
`enable`/`disable`/`status`, the VPS-like KVM
suite, and the deadline check after the bundle review. Release through the
version-bump trigger (#59) follows the merge.
Note (2026-12-24): the list above is the 2026-12-10 state. Since then #67, #68,
the #69 suite (written, never executed) and the deadline check (#70) have been
implemented. #67 and #68 each had one independent audit and one independent
re-audit of its repairs at d86cef5 (source review only); the fixes made after
that re-audit are not audited, and no KVM evidence exists for #67, #68 or #69.
Note (2026-12-24, accepted run): the KVM and later audit statements above are
superseded; see [the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).
Once accepted, this ADR replaces the guest-only *scope* of
[ADR-0005](0005-scoped-experimental-nftables-apply.md). It keeps every
transaction, recovery, ownership and conflict mechanism of ADR-0004, ADR-0005
and ADR-0006. It also amends [ADR-0001](0001-versioned-policy-schema.md) with
policy schema version 2.

Acceptance requires all of the following:

- the decisions recorded below (taken 2026-12-04 under the owner's delegation);
- candidate-bound KVM evidence for every stage (section 6);
- an independent Architecture/Security audit, cross-family or covered by an
  owner-approved exception;
- release through the version-bump trigger (#59).

Until then, Apply stays limited to marked disposable KVM guests.
**Superseded by the owner decision of 2026-12-09, recorded at the end of this
ADR: nothing requires a marked disposable guest any more.**

## Context

v0.4.0 Apply refuses to run outside a marked disposable KVM guest.
`NftBackend::require_guest_environment` (`crates/manyfw-cli/src/nft_apply.rs`)
requires `/etc/manyfw-disposable-vm` and a KVM CPUID signature. The packaged
systemd recovery service carries the same condition
(`ConditionPathExists=/etc/manyfw-disposable-vm`). The guest gate is used by
Apply and confirm (`require_isolated_guest`), recovery, `forward-check` and
the dry-run probe.

Only the test harness produces a planner input. In `crates/manyfw-test-harness`,
`input-apply-bundle` declares ManyFW-owned input resources that do not exist
yet, and `docker-forward-bundle` forces capabilities to `Supported` after its
own probes. The owned-state binding therefore dates the bind, not the
observation (ADR-0005 residual risk, #56 → #54 → #65).

The enforceable model is narrow: INPUT rules from `zone:`/`cidr:` sources to
`host:` destinations; a managed INPUT default; and FORWARD *drops* only, for
published Docker destinations. Selector positions are source-only for
`zone:`/`cidr:` and destination-only for `docker:`/`host:`
(`docs/SPECIFICATION.md`). OUTPUT, NAT, FORWARD allows and FORWARD defaults
are refused (`validate_plan_structure_against`).

Owner direction for #65 (2026-12-04):

- **Model.** RouterOS-inspired, declarative in ManyFW's idiom, accurate.
- **OUTPUT.** In scope. Output is accepted unless a rule says otherwise, and
  `default_action` (deny|allow) governs inbound and forwarded traffic only.
- **NAT.** In scope (dstnat, srcnat, masquerade), written only in ManyFW's
  table. A collision with a foreign translation refuses.
- **Container-to-container traffic.** Out of scope.
- **Interfaces.** Interface-agnostic.
- **Delivery.** One PR built in verified stages.

## Decision

### 1. Host authorization replaces the guest marker

1.1 **The operator authorizes a host explicitly** with
`sudo manyfw enable --acknowledge-host-enforcement`. It writes
`/etc/manyfw/host-authorization.toml`:

```toml
version = 1
machine_id_sha256 = "<sha256 of /etc/machine-id, else /var/lib/dbus/machine-id>"
authorized_at = "<RFC 3339>"
manyfw_version = "<version that wrote it>"
acknowledgement = "ManyFW may change this host's firewall in its own nftables table; recovery restores only that table"
```

The file and every directory up to `/` must be root-owned, regular (not
symlinks) and not writable by group or others, the same check as
`manyfw_linux::executable_trust_violation`.

When neither machine-id exists, `enable` refuses and says how to create one
(`systemd-machine-id-setup` or `dbus-uuidgen --ensure=/etc/machine-id`);
ManyFW never writes the host's identity itself.

`enable` also refuses when the process is not in the initial network
namespace (`/proc/self/ns/net` differs from `/proc/1/ns/net`), or when a
container marker is present (`/.dockerenv`, `/run/.containerenv`, or
`container=` in pid 1's environment). Firewalling a container's own namespace
is out of scope.

1.2 **The gate.** `require_guest_environment` becomes
`require_enforcement_environment`. It requires root plus either the existing
marked KVM guest (harness and evidence path, unchanged) or a valid host
authorization whose machine-id digest matches the live one, so a cloned image
or a copied file does not carry authorization. This is a consent artifact, not
a defence against root (root stays trusted, as in the ADR-0005 supervisor
boundary).

The gate applies to Apply, the dry run, `confirm`, `recover`, `forward-check`
and the new `status`. Recovery keeps its existing rule: it only warns about an
untrusted executable, so a rollback is never withheld.

1.3 **Everything else stays mandatory, unchanged:**

- effective root, and ManyFW never elevates itself;
- a root-owned executable no other user can replace, not on FUSE;
- an enabled, active recovery supervisor (systemd or OpenRC) whose
  acknowledgement matches this build's semantics, version and executable
  digest;
- writes only to the marked `inet manyfw` table: exclusive creation, and
  delete only by verified kernel handle;
- no flush, rewrite or reorder of foreign state;
- whole-plan refusal on any conflict or possible conflict (#55 analysis,
  re-run live before mutation and under the lock);
- an owned-state binding;
- a confirmation deadline (1–300 s) with independent rollback on crash, SSH
  loss or reboot;
- quiescent upgrades. The new chain and set shapes are a new recovery
  semantics value (`…+host-v1`). Records from v0.4.0 are left to
  `recover --rollback`, and Apply refuses a worker of another build.

1.4 **`manyfw disable`** reverses `enable`. It refuses while any transaction
is pending or in `rollback_failure`. Under the transaction lock it deletes only
the verified marked `inet manyfw` table, by kernel handle; it stops and
disables the ManyFW services, removes the unit files ManyFW installed
(identified by a marker line), and removes the authorization. It keeps
`/var/lib/manyfw` for audit, and prints that this opens the host to whatever
the foreign managers allow.

1.5 **Production support starts only at acceptance.** Host enforcement becomes
supported only after the section 6 gates pass on the release candidate and the
owner accepts this ADR.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): on an authorized host the authorization file is the opt-in, and
`--experimental` stays accepted as a deprecated no-op that prints a warning.
On a marked guest, nothing changes.

### 2. Remote-management lockout protection

**Implemented (2026-12-23, #67).** It was deferred from the stage-6 branch (owner decision, 2026-12-09; see the final-audit decisions at the end of this ADR). Unproven: there is no real-kernel KVM evidence (#69); an independent audit of the first implementation found no critical or high defect, and the repairs made after it have not been audited; the tests run on injected `/proc`, sock_diag and terminal data.
Note (2026-12-24): those repairs were re-audited at d86cef5 (source review only); the fixes made after that re-audit are not audited.
Note (2026-12-24, accepted run): real-kernel evidence exists now, and the audit
history went further; see [the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

Choices made at implementation, where this section is silent or narrower than
the code:

- 2.1: every inbound socket of the nearest holding process is a management
  connection (not only the first), so each must pass both checks. The walk
  includes the command itself and stops before `init`.
- 2.2: a missing, altered or unreadable sidecar, or failed detection, refuses
  in every path, `--console` included. A snapshot that cannot be taken or
  stored rolls the change back at once. The sidecar's digest is a `progress`
  entry of the record; the recovery semantics are unchanged.
- 2.3: an unknown or failed detection refuses like a drop. A translation of the
  connection to another port is unknown. "sshd/dropbear listeners" are
  listeners of those processes and every listener on port 22 (socket
  activation).
- Local hops (audit of the implementation, coordinator decision, 2026-12-23):
  a management connection whose client is loopback or an address this host
  holds is refused at confirmation and undecided before Apply, because
  `ssh localhost`, a forward over an old `ControlMaster` or a relay agent opens
  a new one over an old path. This narrows 2.2's "absent from the snapshot".
  Operators who reach `sshd` only through a tunnel agent on the host need
  `--allow-management-change` and the console path.
- 2.2 as implemented also keeps the management connections detected before the
  change in the sidecar, rechecks the deadline after the guard, and removes the
  sidecar when the transaction ends.
- Not addressed: a relay with an address of its own (a container, a jump
  host) is judged by that address.

2.1 **The management connection.** The caller's management connection is the
inbound TCP connection held by its nearest process ancestor. ManyFW walks
`/proc/<pid>/stat` parent links from the CLI, reads each ancestor's
`/proc/<pid>/fd` socket inodes, matches them against a read-only sock_diag dump
of non-listening TCP sockets, and keeps the first socket whose local port has a
listening socket on this host. This finds OpenSSH (`sshd`/`sshd-session`) and
Dropbear sessions without naming them.

2.2 **Confirmation must come over a new connection.** Right after its nft batch
commits, still under the transaction lock, Apply records the 4-tuples of every
non-listening TCP socket, SYN_RECV included, in a root-only sidecar
`/var/lib/manyfw/transactions/<id>.connections` bound into the record's
integrity.

`manyfw confirm <id>` refuses unless one of these holds:

- **New connection.** The caller's management connection is absent from that
  set, so its first SYN traversed the applied ruleset. The refusal names the
  connection and tells the operator to open a new SSH connection with
  multiplexing disabled (`-o ControlPath=none`), because a ControlMaster
  session reuses the old connection.
- **Console.** The caller has no management connection and passes `--console`.
  `--console` refuses when a management connection is detected.

The rule is set membership against a post-commit snapshot: it needs no
conntrack timestamps and can be unit-tested on injected `/proc` and sock_diag
data.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): the `--console` escape exists, because a host managed only through a
serial or cloud console could otherwise never confirm. It is narrowed beyond
the absent management connection: the caller's controlling terminal must be a
console device (a virtual console `/dev/ttyN`, a serial `/dev/ttyS*`,
`/dev/ttyAMA*`, or a hypervisor console `/dev/hvc*`), never a pseudo-terminal
(`/dev/pts/*`). A tmux or screen session started over the old SSH connection
runs on a pseudo-terminal and is refused. Residual risk: a console session
opened before Apply can still confirm; that is an operator at the console.

2.3 **Pre-mutation lockout refusal.** When a management connection is
detected, the dry run and Apply simulate a *new* connection with its tuple
(client address to local address and port, TCP; ingress interface = the
interface holding the local address, unknown when ambiguous and the plan
matches interfaces) against ManyFW's planned owned chains, with ManyFW's own
dstnat applied first, using a pure evaluator in `manyfw-core` over the typed
operations (priority order, first match, then the default).

A drop, reject or unknown result refuses before any mutation, unless the
operator passes `--allow-management-change`. That flag only skips this check:
the new-connection confirmation still applies, so a wrong override rolls back
at the deadline. When no connection is detected but sshd/dropbear listeners
are observed, dropping new connections to them from every source is a warning.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): the override exists, for operators who move management to a bastion
within the same change; the new-connection confirmation still applies.

### 3. One-step end-user command

3.1 **The policy-driven commands.**

```
sudo manyfw apply -f manyfw.toml --experimental [--dry-run] [-t N] [--allow-management-change]
sudo manyfw plan  -f manyfw.toml --observe --experimental [--bind]
```

`apply -f` accepts either a bound planner bundle (JSON object) or a TOML
policy, told apart by parsing; anything else is refused. With a policy,
`apply` in one process:

1. reads the owned-table digest (`live_owned_state_binding`);
2. observes Docker, the host (`manyfw_linux::collect`) and the backend
   (`manyfw_linux::observe_firewall`);
3. establishes capabilities from live evidence instead of declaring them: the
   nft runtime gate (≥ 1.0.9, kernel ≥ 5.10); an `nft --check` probe of the
   exact chain and rule constructs the plan needs, which never commits; and
   publication mechanisms upgraded to NAT only after
   `manyfw_linux::verify_docker_nat_mapping` verifies the live DNAT;
4. plans, binds and prints the reviewable plan;
5. runs the existing transaction.

The owned state is read before the observation and re-checked under the lock,
so the binding dates the observation.

3.2 **Absent owned table.** The planner gets a typed "owned table absent:
ManyFW creates it exclusively" state, replacing the fake ownership resources
the harness declares today.

3.3 **Review workflows stay.** `plan --input [--bind]`, `bind`,
`apply -f <bundle>` and `apply --dry-run` stay unchanged;
`plan -f … --observe --bind` is the reviewable form of the one-step command.

3.4 **Apply's output before confirmation** includes every operation by chain;
warnings (output cuts, published ports a default deny closes, NAT
derivations); and the confirmation instructions (new connection).

### 4. Policy model (schema version 2)

4.1 **Schema version.** Decided (2026-12-04, coordinator, under the owner's delegation to decide): `version = 2`. Under v2, `default_action = "deny"` also
closes inbound *forwarded* traffic, including Docker-published ports. That
silently changes what an existing valid v1 policy does, and the schema contract
and ADR-0001 require a version for breaking configuration changes. Under the
recommendation, `version = 1` keeps its exact current semantics and refusals;
`manyfw check` adds a `Migration` diagnostic pointing to v2; v2 removes the
deprecated `[services]` syntax; and v2 restricts `default_action` to `allow` or
`deny`.

4.2 **Selectors and positions (v2).**

| Selector | Source | Destination |
| --- | --- | --- |
| `zone:` | yes | yes (new) |
| `cidr:` | yes | yes (new) |
| `identity:` | yes | yes (unresolvable → blocked, unchanged) |
| `docker:` | yes (new, allow only; 4.6) | yes |
| `host:` | yes (new: traffic from the host itself) | yes |
| `any` (new) | yes | only with a `host:` source |

- `any` is a reserved bare selector meaning every IPv4 and IPv6 address.
- `host:` resolves to exactly two forms: `host:self` (any address of this
  host; the hook decides locality) and `host:local-address:<ip>` (an observed
  local address). Any other host id is blocked as unresolved; harness fixtures
  change from `host:local-host` to `host:self`.
- A "service on the host" is `host:self` plus the rule's protocol and ports.

4.3 **Named groups.** Zones are the interface lists *and* the address lists:
in v2, `interfaces` becomes optional; a zone needs at least one of
`interfaces` or `subnets`; the two are ANDed. A destination zone matches
`oifname` (FORWARD and OUTPUT) and `daddr` (all chains). On INPUT, a
destination zone that only lists interfaces is refused: name `host:` instead.

4.4 **Chain derivation.** The policy never names chains. The planner emits one
typed operation per chain the packet can take.

| Source \ Destination | `host:` | `docker:` | `cidr:`/`zone:` | `any` |
| --- | --- | --- | --- | --- |
| `zone:`/`cidr:`/`any` | input | forward on the DNAT'd publication (`ct status dnat` + `ct original` tuple); input for host-network containers | forward, plus input when the destination may contain a local source | refused (name `host:self` or a destination) |
| `docker:` | input | refused (container-to-container, out of scope) | forward (container egress) | refused |
| `host:` | refused (local to local) | output | output | output |

`PacketPath` gains `Output`. Input and forward keep priority -300. The new
`output` filter chain runs at priority **-180**: after conntrack (-200), so
`ct state` works, and before mangle (-150) and dstnat (-100), so it sees the
destination the process addressed.

4.5 **Connection state and defaults (RouterOS order).** Every owned filter
chain starts with `ct state established,related accept`; the input and forward
chains then have `ct state invalid drop`. The input chain keeps its loopback
and ICMPv6 ND/RA exceptions, then the rules in priority order (first match
wins), then the family-scoped default.

The forward chain applies `default_action` only to *inbound* forwarded traffic
and first accepts traffic arriving from a container network bridge observed by
Docker discovery. Docker discovery gains each network's bridge name; a host
with Docker whose bridges cannot be resolved refuses a forward default.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): "forwarded traffic" for `default_action` means traffic whose ingress
interface is not an observed container bridge, nor `lo`. It mirrors RouterOS's "drop all from WAN not
DSTNATed" without breaking container networking; a non-container bridge
(libvirt, LXD, WireGuard) counts as inbound.

Interpretations recorded by #65 stage 2 (2026-12-04, implementation; for
the stage review):

- The container-bridge/`lo` accept is part of the default: it follows the
  rules and precedes the default drop, so an explicit rule can still
  restrict container traffic routed off its bridge ("first accepts" read as
  "before the default"); same-bridge traffic only where bridge netfilter
  presents it, which is incidental and never protection (note of
  2026-12-07 below).
- 4.3: a destination zone that lists only interfaces names every address,
  this host's own among them, so it always needs the INPUT derivation, where
  it is refused; such a zone cannot be a destination at all.
- 4.4: a FORWARD *allow* to a published service also matches the
  container's bridge as its output interface (so the conflict analysis can
  follow Docker's own `-o <bridge>` FORWARD rules); a *drop* does not, so a
  container moved to another network cannot escape it.
- Bridges come from Docker's network listing (the same objects `docker
  network inspect` returns); Apply refuses when the live bridges differ from
  the planned ones.

Decisions and interpretations from the stage-2 adversarial audit
(2026-12-04; owner decisions marked as such):

- 4.4, owner decision ([extended
  2026-12-30](#2026-12-30-tailscale-and-docker-hosts)): a `docker:` *allow* to
  a host-network container is
  refused (an INPUT allow there would be host-wide with no listener
  ownership evidence); `host:self` with the ports is the explicit way to
  write a host-wide rule. A drop to such a container stays on INPUT.
- 4.4: a FORWARD allow to a published service requires a resolved bridge and
  also matches the verified translated destination (container address and
  port), so it admits only its own container's connections; plan-to-Apply
  drift of the target or bridge refuses.
- 4.4, owner decision: `cidr:`/`zone:` destinations are planned on INPUT
  unless they provably cannot be delivered locally (local, broadcast,
  anycast, multicast routes, multicast, the limited broadcast; unknown
  delivery plans INPUT); Apply rechecks on live routes and refuses a stale
  plan.
- 4.5: the forward exemption names only bridges correlated with their links
  (kind `bridge`, the network's gateway held with its prefix), and the plan
  binds each link's ifindex; a replaced link is refused at Apply and is
  `forward-check` drift. The plan (and Apply) list every publication the
  deny default closes, with the allows that reopen it.
- Delivery (decided at the owner's request): plans of this schema whose
  foreign ruleset is fully observed are not refused because several
  foreign chains share a hook, nor for iptables-save's missing priority
  metadata; their conflict analysis orders the chains and Apply repeats it
  live. Other plans keep these gates.

Decisions from the stage-2 re-audit (2026-12-04; owner decisions marked):

- Owner decision, v1 exception to "v1 keeps its refusals exactly": a v1
  ICMPv6 rule from a zone whose subnets are IPv4 only is refused, as in v2.
  Reason: the earlier v1 operation matched only the zone's interface for
  IPv6 and admitted every IPv6 source on it, more than the policy names
  (over-admission). The refusal and its message are pinned by a v1
  regression test.
- Owner decision: publication drops (v1, and v2 drops alike) keep the
  historical reading of another manager's translation to the publication's
  own container target: the same service, not a conflict. v2 allows admit
  only Docker's verified, located DNAT.
- "Fully observed" means fully read: an unreadable statement anywhere keeps
  the chain-ordering gates, also for deny-only plans, and Apply repeats the
  test on the live listing.
- A wildcard publication (no host address) is verified only through a
  local-destination-only DNAT path (Docker's `fib daddr type local` /
  `--dst-type LOCAL` guard).

Decisions from the stage-2 third audit (2026-12-04):

- The local-destination proof covers every control-flow transfer to the
  DNAT's chain, recursively; a `goto`, a verdict map, or an unguarded
  intermediate path leaves a wildcard mapping unverified, in Apply's final
  check and in `forward-check`.
- One nat dump per family (the `*nat` section of the single
  `iptables-save -c` read) feeds every consumer, and it must match the
  nftables listing rule by rule and predicate by predicate, not by counts.
  KVM run 47414055784 showed the count comparison refusing a genuine
  Docker host: `iptables-save` declares built-in nat chains iptables-nft
  never created. Only such an empty, accepting built-in chain may be
  missing from the listing.
- A failed capture read replays as that failure, never as an empty state.
- A v2 deny default is one layout across INPUT and FORWARD, in the
  checkpoint grammar and in typed admission.
- The drop-only carve-out from the chain-ordering gates is schema v1's.
- The reviewed closure list is bound into the transaction and compared with
  the backend's final Docker observation; closures are computed per network
  attachment, in emitted rule order.

Decisions from the stage-2 Opus audit (2026-12-04; owner decisions marked):

- Owner decision (fix, not a named limit): a v2 FORWARD deny to `cidr:`/
  `zone:` destinations is refused while a foreign translation before
  FORWARD whose result may be local (redirect, dnat to a local address or
  route, an unknown target) may reach its traffic. Interface disjointness
  is not proven before routing (VRF), so only port, protocol, destination,
  and destination-type disjointness admit such a translation. (Narrowed on
  [2026-12-30](#2026-12-30-tailscale-and-docker-hosts) for links nothing can
  move traffic onto.)
- Owner decision (product requirement: `docker run -p 8080:80` on a VPS must
  be allowable): Docker's exclusion of the target network's bridge as
  ingress is admitted for a v2 allow that excludes the same bridge (`meta
  iifname != B`); drops and v1 are unchanged. Recovery semantics
  `chains-v4`.
- The capture re-reads each `iptables-save -c` and requires its nat section
  unchanged; a v2 plan's rule operations must be in planner order; the
  verifier's reason travels with an allow's refusal.
- Owner-requested evaluation: an unidentified Docker container keeps making
  discovery Partial and blocks plans that consume Docker. Relaxing it
  needs the "identity unresolved only" case separated from every other
  cause of Partial and argued per consumer (planner, Apply's publication
  and closure revalidation, the dry-run, forward-check); it is a design
  change of its own. The KVM harness labels its peer container instead.

Note (2026-12-07, KVM run 47433417009): `br_netfilter` is not assumed. On a
guest with Docker in native nftables mode bridge netfilter is off, and
container-to-container traffic on one bridge was delivered on the bridge
without crossing the IP hooks: ManyFW's FORWARD chain neither blocks nor
exempts it. That is consistent with container-to-container traffic being out
of scope (the `docker:`-to-`docker:` row above). The forward exemption
covers container traffic routed off its bridge. What it or a v2 rule does to
same-bridge traffic where bridge netfilter presents it to the IP hooks is
incidental, never documented or relied on as protection. The KVM evidence records
the setting per Docker mode and judges the container-to-container probe by
it.

The output chain accepts `oifname "lo"` and established/related traffic, then
runs the explicit rules, with chain policy `accept`. A new deny applies to
*new* connections; established connections survive until they close, and
ManyFW never flushes conntrack. The plan states this.

4.6 **`docker:` as a source** uses owned nftables sets. A bridge-interface
match was rejected because one bridge carries every container on that network.
Each referenced identity gets a PAIR of per-family sets in `inet manyfw`
(`docker_src_<digest>_v4_a`/`_v4_b` and `_v6_a`/`_v6_b`; owner decision
2026-12-09, below, replaced the one set of the first design); the rule is
emitted twice, identical but for the set, and matches the observed bridge(s)
by `iifname` and `saddr` by `@set`.

A new `manyfw docker-sync --watch` service follows Docker's event stream and
may only ADD timed elements to those sets, never an address outside the
subnets of the planned networks, and never deletes one (owner decision
2026-12-09, below; the earlier text here said it flushed the sets when it
could not follow Docker). If Docker is unreachable, the event stream breaks,
a planned bridge disappears, or the network is recreated, it stops renewing
what it can no longer justify and the kernel expires it within the element
timeout (fail closed: nobody new is admitted, and nobody stays admitted for
longer than 30 seconds after the last observation that justified them). The
sets' declarations are part of the owned state, their elements are volatile:
the binding, checkpoint, rollback and verification exclude the elements of
these sets only. Conflict analysis treats the source as the planned networks'
subnets, a sound superset.

Only `allow` is accepted, because only that direction fails closed under
churn; a `deny` from a `docker:` source is refused, since a new container
address would escape it.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): the separate sync service and the allow-only restriction are accepted.
The alternative, populating at Apply only, fails open when Docker reuses an
address.

4.7 **NAT.** A new `[[nat]]` array:

```toml
[[nat]]
id = "game"
chain = "dstnat"              # dstnat | srcnat
action = "dnat"               # dstnat: dnat|redirect ; srcnat: snat|masquerade
source = "any"
destination = "host:local-address:203.0.113.10"
protocol = "udp"
ports = [27015]
to_address = "10.8.0.2"       # dnat/snat
to_port = 27015               # dnat/redirect
priority = 10
```

- **Chains.** Written only in `inet manyfw`: a `nat` chain on prerouting at
  priority **-110** (dstnat) and one on postrouting at **90** (srcnat). The
  kernel keeps the first NAT mapping, so ManyFW's translation runs before
  Docker's (-100 and 100) and always does what it says.
- **Targets.** A dstnat to a Docker container address is refused: use Docker's
  publish.
- **Derived accept.** Each dnat or redirect derives the matching filter accept
  for its translated tuple (forward or input); the plan lists it.
- **Conflict analysis.** ManyFW's own translations become exact, known rewrite
  events in `paths.rs`.
- **Collisions refuse:** another destination translation for the same protocol
  and port anywhere readable (generalizing
  `manyfw_linux::conflicting_port_translations`), and a foreign snat or
  masquerade whose match may overlap a ManyFW srcnat (undecidable counts as
  overlap).
- **Forwarding sysctls.** A dnat to a non-local target with the family's
  forwarding sysctl off is blocked. The host snapshot records
  `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` read-only; ManyFW
  never changes sysctls.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): NAT is IPv4-only in this release, and IPv6 `[[nat]]` entries are
refused; IPv6 NAT is uncommon on VPS hosts and doubles the evidence surface.

4.8 **OUTPUT warnings.** An explicit output deny is reported before mutation
(plan, dry run, Apply output) when it may cut DNS (TCP/UDP 53 to the
nameservers in `/etc/resolv.conf`, or to any address when the stub is local),
NTP (UDP 123), or HTTP/HTTPS package and registry pulls (TCP 80/443). The
recovery path needs no network. These are warnings, not refusals: the operator
wrote the deny.

Interpretations recorded by #65 stage 3 (2026-12-07, implementation; for
the stage review; revised the same day after the stage-3 audit). Owner
decisions given for this stage (output accepted unless a rule says
otherwise, `default_action` never governs output, the 4.8 warnings with a
read-only resolv.conf source; after the audit, OUTPUT `docker:` destinations
refused and `host:self` allows analysed for every source) are implemented as
written; these readings were needed beyond them:

- 4.4, `docker:` destination on OUTPUT: refused in stage 3 whatever the
  action (owner decision after the stage-3 audit, superseding the allow this
  note first recorded). Matching the identity's containers by their current
  addresses fails open: a recreated container gets another address, another
  container on the same bridge may reuse the planned one, a confirmed
  exception is not revoked when that happens, and containers on several
  networks would be matched as the cross product of their addresses and
  bridges; a deny would also miss their publications, reached through `lo`.
  An intentional network-wide output rule names the Docker network's subnet
  with a `cidr:` destination.
- 4.4, "sees the destination the process addressed": OUTPUT rules match the
  addressed destination (and a `host:local-address:` rule the chosen
  source); a translation after the chain changes where a packet goes, not
  what a rule matched, and is not a finding for a deny. The #55 analysis
  refuses an OUTPUT deny when something that may run before the chain
  (OUTPUT at priority -180 or lower, -180 itself, unknown priority or hook)
  may change that destination or, for a `host:local-address:` deny, that
  source; or, for a deny naming output interfaces, when a source,
  destination, or mark change may reroute traffic onto them: after the
  chain (walked from every connection whose rewritten result may be denied,
  local destinations included), and before or at it (that the -180 chain
  matches the rerouted interface is not established; refused until the KVM
  suite proves it, owner decision after the re-audit). Chains whose order is
  unspecified are evaluated in both orders. A deny needs observed
  statements: one planned from a flat projection is refused. It refuses an
  OUTPUT allow, on the OUTPUT then POSTROUTING path, for a drop anywhere on
  it, a destination translation of its traffic, a rewrite before -180, or
  any source, destination, or mark change of its traffic on OUTPUT (a policy
  route may then be local, and no route evidence rules that out). A
  `host:self` allow is analysed for every source (owner decision: its rule
  has no source match). Every deny's analysis covers all conntrack states;
  the owner's conntrack scope bounds allows only
  (`docs/specs/nftables-by-default.md`, decisions 15-18).
- 4.3: a destination zone of interfaces only is accepted on OUTPUT, matched
  by `oifname` alone (only INPUT refuses it). `host:local-address:<ip>` as a
  source matches `saddr` exactly that observed address; `host:self` matches
  every source. OUTPUT `reject` is accepted (FORWARD's restriction to `deny`
  is FORWARD's).
- 4.4 hook evidence: OUTPUT has no capability field; the observed hook (a
  base chain on it with its priority) is its evidence, so a host with no
  base chain on the output hook is blocked (`MissingHook`), as FORWARD is
  until stage 6 establishes capabilities live. The admission of a new Apply
  rechecks it on the live listing it binds (a base chain with a readable
  priority); recovery, rollback, and the changed-boot restore never do.
- 4.5: under an allow default, the families of OUTPUT rules get their INPUT
  default as FORWARD rules' do; the output chain is created only for a plan
  with an OUTPUT rule.
- 4.8: a deny "may cut" a service when its own match covers it (an earlier
  allow is not subtracted); a nameserver on loopback or on one of the host's
  addresses, or a resolv.conf naming none (the resolver library then uses
  127.0.0.1), is a local stub (any address); an unreadable or unobserved
  resolv.conf is any address. Apply and the dry run judge against the live
  file and the planned host's addresses, reading it only for a plan with an
  OUTPUT deny or reject; Apply prints the warnings to stderr, flushed, before
  the transaction starts. An ICMPv6 deny covering neighbour discovery's
  destinations (`any`, `ff02::/16`, link-local) is warned about the same way
  (the output chain has no neighbour-discovery exception), never refused.
- Recovery semantics `chains-v5`: owned tables may carry the output chain;
  `chains-v4` records are not this build's to recover automatically.

Interpretations recorded by #65 stage 4 (2026-12-07, implementation; for
the stage review). The fixed decisions of 4.7 (IPv4 only; the two nat
chains at -110 and 90; no dstnat to a container address; derived accepts;
own translations as exact rewrite events; collisions refuse; the forwarding
sysctl) are implemented as written; these readings were needed beyond them:

- Operations: each entry is a typed `EnsureTranslation` (resources
  `manyfw-dstnat-v4`/`manyfw-srcnat-v4`), and each dnat or redirect also an
  `EnsureTranslationAccept`, which the plan lists (its explanations, and
  Apply's and the dry run's `translations`). Selectors become matches as
  for rules: a `zone:` source its subnets (`ip saddr`) and exact interfaces
  (`iifname`), a srcnat `zone:` destination its subnets and interfaces
  (`oifname`), `host:self` `fib daddr type local`, `host:local-address:<ip>`
  that observed address; a zone naming an interface pattern is refused.
- Derived accept: it matches only connections a dnat translated (`ct status
  dnat`), the entry's original destination when it names one (`ct original
  ip daddr`) and ports (`ct original proto-dst`), its sources and input
  interfaces, and the translated destination (the target, `ip daddr`, for a
  dnat) and ports. It is on INPUT for a redirect or a target this host
  delivers locally (by the plan-time local delivery; unknown delivery is
  refused), on FORWARD otherwise. Placement: after the explicit rules of its
  chain and before the exemptions and defaults, so an explicit deny of the
  translated traffic still wins and a deny default does not close it.
- Ports: a shifted `to_port` range (`8000-8010` to `9000-9010`) is emitted
  one rule per port (nft maps a port range to a range without keeping the
  offset), at most 1024 ports; the identity mapping keeps the port.
- Own translations in the analysis: ManyFW's nat chains join the analysed
  ruleset exactly as written, as a chain on prerouting at -110 and one on
  postrouting at 90; findings name them (`ManyFW NAT entry <id>`) and the
  remedy is the policy. A derived accept is analysed like an allow whose
  one expected rewrite is its own entry (decision 9's model): chains before
  -110 see the original tuple, later ones the translated tuple; it is
  analysed on the remote path only (locally generated traffic never takes
  ManyFW's dstnat chain). Consequently an own dstnat that translates the
  traffic of an own allow, and two own dstnat entries whose matches overlap
  (the earlier diverts part of the later one's traffic), are refused.
- Collisions: a dstnat entry collides with any readable foreign destination
  translation (`dnat`, `redirect`, xtables `DNAT`/`REDIRECT`/`NETMAP`, in any
  chain or hook) that may match its protocol and port, whatever addresses
  either names; a srcnat entry with any foreign `snat`/`masquerade` whose
  match may overlap its own (family, protocol, port, addresses, interfaces
  are compared; anything else overlaps). An unknown statement, a transfer to
  an unobserved chain, an unreadable listing, or a flat projection counts as
  a collision. The planner also refuses a dstnat of a port an observed Docker
  endpoint publishes; Apply relies on the live listing (Docker's DNAT).
- Docker container address: an observed container address or any address in
  an observed Docker network's subnets; with Docker's networks not observed
  completely, only a host where Docker is unavailable and no interface looks
  like a Docker bridge rules it out (the forward exemption's rule). Apply
  rechecks live Docker networks.
- Forwarding sysctls: the host snapshot records `net.ipv4.ip_forward` and
  `net.ipv6.conf.all.forwarding` read-only (`forwarding`; absent from older
  snapshots, which read as not observed); only `1` is on. Apply rereads them
  and the target's local delivery live and refuses a stale plan.
- Own NAT and own denies: a ManyFW redirect, or dnat to a local address, whose
  match may overlap a ManyFW FORWARD deny's traffic is refused (decision 13
  applied to ManyFW's own chain). A dnat to another host is not that finding
  (as for foreign ones). INPUT denies keep the pre-existing named limit.
- Hooks: like OUTPUT, the nat hooks have no capability field; a plan with a
  dstnat (srcnat) entry needs an observed `ip`/`ip6`/`inet` base chain on
  prerouting (postrouting) with its priority, and a new Apply rechecks it
  live. A host with no foreign nat chain is therefore blocked until stage 6
  establishes capabilities live.
- The kernel assumption that a connection's first NAT mapping wins
  (`nf_nat_inet_fn` skips later nat chains of the hook once the mapping is
  set up) is proved by KVM scenario `v2_nat_first_mapping_wins` (pending: a
  foreign -100 dnat of the same port, effective alone, translates nothing
  while ManyFW's -110 dnat is in force).
  Note (2026-12-24, accepted run): no longer pending; see [the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).
- Recovery semantics `chains-v6`: owned tables may carry the nat chains and
  derived accepts; `chains-v5` records are not this build's to recover
  automatically.

Decisions from the stage-4 audit (2026-12-07; owner decisions marked):

- H1, owner decision (refuse): ManyFW's dstnat runs before its own INPUT and
  FORWARD chains, so it could carry traffic past an own deny of its original
  destination or port. A plan is refused when a dstnat entry's original
  match (sources, input interfaces, destination, protocol, ports) may
  overlap an own INPUT deny or reject, or an own FORWARD deny of a
  destination network the entry diverts (this replaces the narrower
  "own redirect past an own FORWARD deny" reading above). A deny of the
  translated traffic is not refused: it precedes the derived accept and
  wins, so "an explicit deny still wins" holds for every plan admitted.
- H2: a derived accept names the destinations the analysis assumes: a
  `host:self` entry's original destination is this host's IPv4 addresses
  observed at planning (`ct original ip daddr { ... }`), and a redirect's
  translated destination the same addresses (`ip daddr { ... }`); a dnat's
  target is named as before. Apply rereads the addresses live and refuses
  a stale plan. L3: original and translated ports are bound pair by pair (a
  shifted range one accept rule per port; a kept port or range with itself;
  every original port to one target), never their cross product.
- M1, owner decision (refuse): a foreign nat base chain on prerouting at a
  priority at or below -110 (lower takes the first mapping; equal is an
  unspecified order) refuses a plan with a dstnat entry, and one on
  postrouting at or below 90 a plan with a srcnat entry, even without a
  colliding rule yet; a chain of unknown type or priority there counts.
  Chain types are read from the listing (`BaseChainHook.kind`; xtables
  tables by their table).
- M2 and L1: Apply repeats the planner's Docker rule for every dstnat entry,
  a redirect-only plan included, on live Docker and live links: no live
  publication of its protocol and port (a userland-proxy one included, as
  with `iptables: false`), no dnat target in a container address or Docker
  network, and Docker observed completely unless it is unavailable and no
  interface looks like a Docker bridge (the same rule as at planning).
- L2: the checkpoint grammar requires a derived accept's translated
  destination (`ip daddr`), and the ownership check reads every NAT rule's
  and derived accept's shape and digest as the grammar does.
- L4: a rollback (or a later Apply) removes ManyFW's translations for new
  connections only; connections already translated keep their conntrack
  mapping until they end (ManyFW never flushes conntrack): Apply says so. A
  srcnat entry also translates connections this host originates when its
  match covers them (no input interface named, a source of `any` or one
  holding an address of this host): the plan carries a typed warning
  (`nat_warnings`), which Apply and the dry run repeat; never a refusal.
- Recovery semantics `chains-v7`: the derived accepts' shape changed;
  `chains-v6` records (fc21b42) are not this build's to recover
  automatically.

Decided 2026-12-07 by the coordinator under the owner's delegation, after
KVM run 47880361782 (1664ae5): Apply refused a dnat with "Docker is not
observed completely (Partial)" because the only container on the guest had
no identity label, which makes Docker discovery Partial. For the NAT Docker
rule alone (`translation_docker_refusal`, planner and Apply), an
observation whose only diagnostics and limitations are `IdentityUnresolved`
and whose networks are observed completely counts as complete
(`docker_complete_except_identities`): the rule reads publications,
container addresses, and networks, never identities, and the unidentified
container's are still checked. Every other gap (inspection failure,
malformed container, temporal inconsistency, another limitation, networks
partly or not observed, Docker unavailable with a Docker-looking bridge)
still refuses, and every other consumer keeps its completeness rule; the
planner's plan-wide gate on a published endpoint without identity is
unchanged (the owner relaxed it on 2026-12-09, below). The rule's container-address check also
reads each container's network attachments (#65 stage 5), not only its
published endpoints'. The KVM scenario labels its publishing container and
expects the rule's refusal (`Docker publishes tcp port`), which Apply
reports before the conflict analysis.

**Owner decision, 2026-12-09 (#65 stage 6): unlabelled containers, tiers 1 and
2.** The 2026-12-07 exception above (an observation that is partial only
because some containers have no ManyFW or Compose identity counts as
complete) is generalized and the plan-wide gate on a published endpoint
without identity is narrowed:

- *Tier 1.* A policy that consumes no Docker evidence (no `docker:` selector,
  no schema v2 deny default or exemption, no `[[nat]]` entry) skips the
  planner's Docker gates altogether, so an unidentified container, published
  or not, never holds back an INPUT or OUTPUT plan.
- *Tier 2.* `docker_complete_for_translations` becomes
  `docker_complete_except_identities` and is the completeness rule of every
  consumer that reads publications, container addresses and networks, never
  identities: the planner's Docker gate for a `docker:` destination, Apply's
  revalidation of the publications and targets (including the deny-default
  closures), the FORWARD targets check, the dry run, and `forward-check`.
  Such a container is an anonymous identity of its own: it appears in the
  closures as `container:<id>`, it counts as a different identity in the
  overlap checks of `forward-check`, and the planner refuses a FORWARD rule
  to a published service whose host port, protocol and address overlap one of
  its publications (the rule would match its connections too).
- A policy with a `docker:` source keeps the strict rule: its set is matched
  by identity (and by network namespace), so an unidentified container stays
  an evidence gap there, in the planner and in every revalidation.
- Every other gap still refuses: an inspection failure, a malformed
  container, a temporal inconsistency, networks not observed,
  host-network discovery, another limitation, and a namespace gap (the last
  is read only by `docker:` sources).

Interpretations recorded by #65 stage 5 (2026-12-07, implementation; for
the stage review). The fixed decisions of 4.6 (per-identity, per-family
owned sets `docker_src_<digest>_v4`/`_v6` in `inet manyfw`; the rule
matching the bridges by `iifname` and `saddr` by `@set`; allow only;
`manyfw docker-sync --watch` adding and deleting only elements, never an
address outside the planned subnets, and emptying the sets when Docker is
unreachable, its stream breaks, a planned bridge disappears, or the network
is recreated; declarations owned, elements excluded from the binding,
checkpoint, rollback, and verification; the planned subnets as the conflict
analysis's source) are implemented as written; these readings were needed
beyond them:

- Planned networks: every network a running container of the identity is
  attached to, each observed once with a bridge correlated with its link
  (4.5's rule applied to that network alone, so an unrelated network never
  decides it), every address inside its network's subnets. No running
  container, a host-network container (no bridge), an unbridged network, or
  a partial network observation refuses the rule; an unidentified container
  with a published endpoint keeps blocking (current planner rule; stage 6
  revisits it). Docker discovery records every container's network
  attachments (omitted when empty, so older snapshots are unchanged).
- The digest: the first 16 hex digits of the SHA-256 of the identity, the
  family, and the planned networks (name, bridge name and ifindex,
  subnets). A set's name therefore determines its whole definition, and a
  network recreated (new bridge link) or readdressed names another set at
  the next plan.
- The rule also matches the planned subnets (`saddr <subnets>` before
  `saddr @set`): the set can only narrow what the reviewed plan admits, so
  even a wrong element cannot admit an address outside them, and the
  analysed superset is the rule's own static match. Containers on several
  planned networks are matched by the union of bridges and subnets (one
  rule per family); cross-network spoofing is no wider than same-bridge
  spoofing, which any address-based rule has (residual risk).
- 4.4 `cidr:`/`zone:` destinations: FORWARD (container egress), plus INPUT
  where the destination may be delivered to this host, as stage 2's owner
  decision plans every `cidr:`/`zone:` destination (Apply's stale-derivation
  check requires the INPUT operation, and without it the rule would admit
  less than it names). A destination that cannot be delivered locally is
  FORWARD only, the table's row.
- (Superseded by the owner decision of 2026-12-09 below: docker-sync never
  deletes or flushes anything.) "Flushes the sets" is implemented as deleting
  every live element in one atomic batch: docker-sync submits only `add element` and `delete element`
  commands, never `flush` (the invariant the KVM shim and batch validator
  enforce for every ManyFW batch is kept), and a set changed since it was
  read fails the whole batch. It also empties the sets when the links
  cannot be read or no transaction of this build's recovery semantics
  planned the live table (elements come only from a plan the live table
  verifies against, elements aside).
- Serialisation: each docker-sync step observes Docker and the links
  outside the lock, then reads the owned table, decides, and submits under
  the transaction lock (the same exclusive, non-waiting domain lock;
  `Busy` is retried after 1 second, nothing read or written). A pending
  transaction's table is synced too (its record is this build's and the
  table verifies against its plan), so the operator can test before
  confirming; rollback and recovery compare canonical forms without
  elements, so a sync never makes the table look changed. docker-sync also
  looks again at least every 5 seconds (it was 10 before the owner decision of
  2026-12-09), which notices a table Apply or
  rollback replaced and a bridge deleted without an event.
- Conflict analysis, decision 23 (`docs/specs/nftables-by-default.md`): a
  `docker:` source INPUT allow matches only its bridges, never `lo`, and
  locally generated traffic delivered to this host arrives on `lo`, so the
  local-origin path is not analysed for it; without this, Docker's own
  masquerade of the subnet (which holds the host's gateway address)
  refused the shape on every captured Docker host. Scoped to `docker:`
  sources; other allows keep decision 2, but for the zones of the owner
  decision of 2026-12-30 below.
- Apply (and its dry run, and the submission's last revalidation) rechecks
  every planned network on live Docker and links, also for a plan without
  FORWARD rules; a change is a stale plan, and `forward-check` drift.
  `forward-check` reports `unknown`, never `in_sync`, while a set is
  emptied or differs from what docker-sync would write now (stage 8 adds
  docker-sync's health to `status`).
- Container egress only (2026-12-09, KVM run 47891106193, Docker iptables
  mode): the scenario's allow `docker:` to `cidr:` was refused because it
  left the output interface open, so Docker's isolation drop of the other
  bridge (`-A DOCKER ! -i docker0 -o docker0 -j DROP`, from the container's
  bridge `mfw-src0` out through `docker0`) was a conflict the allow could
  match. A `docker:` source's FORWARD allow therefore also matches
  `oifname != { every Docker bridge the planner observed }` (the planned
  ones included), emitted after the destination. Container egress leaves
  through the uplink, so the allow loses no traffic it names; traffic routed
  onto a Docker bridge is container-to-container, out of scope, which
  Docker's isolation drops, so the analysis (which reads the exclusion as
  the allow's output interfaces) no longer meets those drops, while a drop
  an egress packet really meets (the uplink as output interface, the
  container's bridge as input interface, the destination) still refuses.
  A destination zone that names a Docker bridge as output interface (or a
  pattern that may match one) is refused for a `docker:` source; its other
  output interfaces need no exclusion. A bridge created after planning is
  not in the list; that is detected, not assumed harmless (see "A Docker
  bridge created after planning" below: Docker's drop of traffic to it is
  not unconditional). The shape is checked by typed admission, the emitter, the verification
  of the listing (nft may list the names in another order), and the checkpoint
  grammar (a FORWARD accept narrowed by an owned set, after the destination).
- Stale elements (audit H1, 2026-12-09; High). An owned set's elements are
  admissions, so an element that outlives its container admits whoever takes
  the address, for as long as it stays. The audit found nothing emptied them
  while docker-sync was stopped, crashed, or its steps kept failing.
  (Superseded in full by the owner decision of 2026-12-09 below: every flush,
  stop hook, `--flush` mode, and deleting fallback described in this bullet
  was removed; the elements expire by themselves.) Decided
  (owner delegation, coordinator): every way the service ends or fails
  empties the sets, with the same writes as before (`delete element` of
  plain addresses of `docker_src_<16 hex>_v4`/`_v6` in `inet manyfw`, under
  the transaction lock, never `nft flush`):
  - SIGTERM and SIGINT make the watcher delete the elements before it exits
    (the event wait wakes at least once a second to see the signal).
  - `manyfw docker-sync --flush` is the one-shot for the init systems:
    root only, no marker and no ownership check (removing admissions is
    always safe, and it must still work on a host whose marker or table
    changed), a bounded wait for a held lock (20 tries, one second apart,
    never silently skipped: it exits non-zero when it could not), and it
    leaves anything that is not a plain address of the set's family in
    place. (Superseded in part: it now needs root, the marked guest, a
    trusted recovery store, and a proof of ownership, below.) systemd runs it as `ExecStopPost=`; OpenRC as `stop_post`. (The
    first version of this decision ran it without any gate and also after a
    start whose checks failed; the ownership and gate decisions below
    replace both.)
  - A step that cannot read its inputs decides an empty state: unreadable
    transaction records, or no plan of this build for the live table, empty
    the sets rather than fail the step with them filled. After three
    consecutive failed steps (and in the reconnect flush when its own steps
    fail) the readable plain-address elements of every `docker_src_*` set
    are deleted even when the full ownership verification fails. A held
    lock is not a failure.
  - `flags timeout` as a dead-man's switch was considered and not adopted
    on 2026-12-09 (it adds set flags to the owned grammar, and a refresh
    that races a busy lock would drop valid admissions); it is **adopted**
    by the decision below, which supersedes this note.
  - Elements also skip any container instance with an `IdentityConflict` or
    `DuplicateLogicalIdentity` diagnostic (its identity is not
    established); a diagnostic that names no instance admits nothing.
    `manyfw confirm` waits up to five seconds, never past the deadline, for
    a lock docker-sync's step holds. `forward-check` reports `drifted`, not
    `unknown`, while a set holds an address Docker does not justify.
- Kernel-enforced element lifetime (2026-12-09, cross-family audit of
  109868d; coordinator under the owner's delegation; supersedes the
  "considered, not adopted" note above). A stop whose cleanup cannot take
  the lock (contention, a wedged holder), a flush that fails its gates, or
  any end of the service the hooks do not see left stale elements
  indefinitely. The owned sets are therefore declared `flags timeout` with a
  set timeout of 30 s, and every element is added with `timeout 30`
  explicitly (`{"elem":{"val":<address>,"timeout":30}}`). docker-sync
  refreshes every element at least every 10 s (a refresh deletes and adds
  the element again in one atomic batch, so its timeout restarts and it is
  never absent) and immediately after it takes a lock that was contended; the
  event wait is shortened so the next step lands on the refresh. The kernel
  expires what nobody refreshes, whatever the watcher, its stop hooks, or
  the lock did: a stale element admits until at most the element timeout
  after the last Docker observation that justified it (leases are anchored
  to the observation, see the re-audit decision below).
  The stop and flush hooks stay as best effort (they empty the sets
  at once). Ownership grammar: the declaration, restore, the ownership
  check, the plan verification, the checkpoint grammar, the nft probe, and
  the KVM batch validator all require `flags timeout` and the fixed timeout,
  and an add naming another timeout, none, or a plain address is refused by
  docker-sync's own guard and the validator. The canonical form still
  excludes the elements (and so their expiry): the binding, checkpoint,
  rollback, and verification never see them, nft's `{"elem":{"val":...,
  "timeout":...,"expires":...}}` listing form is read like a plain address.
  A transaction (or any holder) that keeps the lock for longer than the
  timeout makes the sets expire: an availability loss of allowed containers
  for as long as the lock is held and until the next refresh, never an
  exposure. Recovery semantics `chains-v10`.
- Ownership before any deletion (same audit). `--flush` and the failure
  fallback select sets by name, so a replacement table of the same name
  could have had its same-named sets emptied. They now submit nothing unless
  the listing proves the sets ManyFW's: the `inet manyfw` table carries the
  ownership marker, each `docker_src_*` set is declared with the owned shape
  (type, `flags timeout`, the timeout, no other field), and each is
  referenced, and only, by ManyFW's own INPUT/FORWARD accepts (a
  `manyfw-rule-v1-` comment and an accept verdict). Anything else is
  refused with the reason and zero submissions: `--flush` exits non-zero
  without a retry; the watcher logs it, submits nothing and tries again on its
  next step (counted toward the three failed steps).
  A listing with no `docker_src_*` set has nothing to empty.
- Re-audit of 143c1b3 (2026-12-09, coordinator decisions). (1) One reference
  validator guards every deletion path, the ordinary watcher step included
  (the general ownership check accepts a ManyFW FORWARD drop that references
  a set): a set is referenced only as a positive same-family source-address
  lookup, once per rule, in a ManyFW accept. (2) Investigated whether an
  element write can be bound to the listed table: the libnftables-json
  `element` object carries family, table, set name, and elements only (the
  table and set `handle` are input for `delete` of those objects), and the
  kernel's `NFNL_BATCH_GENID` batch generation check is supplied by the `nft`
  process from its own cache after our listing (a netlink-native submitter
  would be needed, out of scope). No kernel-checked binding exists for the
  nftables versions supported; the interval between a validated listing and
  the commit (milliseconds, under ManyFW's lock which a foreign manager does
  not take) is therefore a recorded residual: a replacement table's same-
  named set can receive an `add`; a delete or refresh fails the whole batch
  unless that set holds the same element; at most the element timeout. The
  fallback deletes only after the shared validator passes on a fresh listing,
  and otherwise relies on lease expiry. Sources: libnftables-json(5)
  (ELEMENT, TABLE, SET objects), the kernel nftables netlink spec
  (`batch-attrs: genid`), nftables internals (generation id). (3) Namespace
  evidence: any failed inspection, malformed container, or collection error
  leaves an unknown container, so nothing is admitted or renewed; identity
  conflicts propagate through the connected namespace; a `container:` target
  must identify exactly one container. (4) Leases are anchored to the
  observation (below). (5) The network id is optional in storage so `chains-
  v9` history stays readable (still fenced by the semantics); required for
  new plans. The v9-to-v10 handoff: v10 never writes into an untimed v9 set;
  the operator drains the v9 watcher, verifies ownership (marker, sets only
  referenced by ManyFW accepts) before removing the v9 table, re-plans and
  applies with v10. (6) The planner's
  two output-bound forms are kept (negative bridge list, positive zone
  outputs) and checked in their own form. (7) forward-check needs complete
  Docker evidence before `in_sync`. (8) Observation-anchored leases: the
  element timeout is 30 s less the age of the observation (from when it
  began), from an observation older than 10 s (5 s since the tightening
  below) nothing is added or refreshed (created or renewed),
  and the refresh is scheduled from the observation's start; a stale
  admission is never resurrected, and a stale element admits until at most 30
  s after the last observation that justified it. Network IDs in discovery
  change a fresh bundle's input fingerprint and nothing a plan emits (tested
  for v1 and v2 scenarios).
- Failed gates are final (same audit). `--watch` and `--flush` both need
  root, the marked KVM guest, and (for `--flush`, read only; for `--watch`,
  created and secured) a trusted recovery store (root-owned, mode 0700)
  before anything else: when one fails no lock file is created or taken and
  nothing is submitted (the reverse of the earlier "flush before exiting on
  a failed start", which could write from a process that failed its own
  gates). The element timeout covers those cases.
- A Docker bridge created after planning (same audit): the FORWARD allow's
  `oifname != { ... }` is frozen at planning, and Docker's own isolation
  drop of traffic to a new bridge is not unconditional (published-port
  accepts and DOCKER-USER precede it), so the conflict analysis cannot
  vouch for it. The full observed bridge inventory is compared with the
  planned exclusion at Apply's final admission (a stale plan), at every
  docker-sync step (the allow's addresses are no longer renewed and the plan named
  stale, in the log), and by `forward-check` (`drifted`). The detection
  window is at most the step interval (5 s) from the bridge's creation, and
  the element timeout bounds it besides (docker-sync stops renewing the
  allow's addresses, which expire within 30 s; nothing is emptied, see the
  owner decision below).
- Shared network namespaces (same audit; decision: refuse). A container with
  `--network container:<id>` sends packets under the address of the
  container whose namespace it shares, so an address-based admission admits
  it too. If any running container shares an admitted identity's namespace
  with a different or unresolved identity (resolved through the observed
  containers, transitively), the plan refuses the source; if the target is
  not observed at all the identity's container is refused too. A same-
  identity sharer is no conflict and contributes no address of its own.
  docker-sync withholds the affected containers' addresses (a sharer that
  appears after Apply included), Apply's final admission refuses, and
  `forward-check` reports `drifted`.
- The Docker network ID is bound into each planned network (and so into the
  set's name): a network recreated under the same name, subnets, bridge
  name, and link (a reused ifindex) has another ID, so Apply refuses, docker-sync
  stops renewing the addresses (nothing is emptied), and `forward-check`
  reports `drifted`. A network whose
  ID was not observed cannot be planned or admitted.
- Recovery semantics `chains-v10` (superseded by `chains-v11`, owner decision
  below: a pair of sets): an owned set carries `flags timeout` and
  the fixed timeout (above); `chains-v9` builds declare it without them and
  their records are not this build's to recover automatically. Earlier:
- Recovery semantics `chains-v9`: owned tables may declare the sets and
  their rules may match them, and a `docker:` source's FORWARD accept
  excludes every Docker bridge as output interface (below); `chains-v8`
  (1573ec9, 09db78d) and `chains-v7` records (1664ae5) are not this build's
  to recover automatically.

### 5. Supported hosts and packaging

5.1 **Supported hosts:** Linux x86_64 or aarch64 with systemd or OpenRC;
nftables ≥ 1.0.9 and kernel ≥ 5.10 (ADR-0006, unchanged); the initial network
namespace; not a container. Examples: Ubuntu 24.04, Debian 13, Alpine ≥ 3.19.
Debian 12 and Ubuntu 22.04 ship older nft and are refused by the existing
runtime gate.

5.2 **Install flow.** `install.sh` stays binary-only. `manyfw enable` installs
the unit files embedded in the binary (so the unit always matches the build),
then enables, starts and verifies `manyfw-recovery`, `manyfw-docker-sync`
(only when the policy needs it) and `manyfw-restore` (5.3). Unit conditions
become an OR of the guest marker and the host authorization, with the OpenRC
equivalent. This replaces ADR-0005's "the CLI never installs a service" with
"the CLI installs services only in the explicit `enable` command".

Note (2026-12-23): as implemented, `enable` never starts `manyfw-restore`, and
there is no host authorization: see the [stage 8 note](#stage-8-note-boot-restore-enabledisable-and-status-2026-12-23-68).

Decided (2026-12-04, coordinator, under the owner's delegation to decide): `enable` installs the units, so the unit always matches the running
build; the rejected alternative was shipping units in the release archive with
an installer `--with-services`.

5.3 **The confirmed policy survives reboot.** A oneshot
`manyfw recover --boot-restore` runs before network-pre (OpenRC: `before
net`). When no transaction is pending, it exclusively recreates `inet manyfw`
from the latest confirmed transaction's stored JSON artifact after integrity
checks; a pending transaction keeps the existing reboot-recovery path. Foreign
managers load later, so `manyfw status` (read-only) re-runs the conflict
analysis against the confirmed plan, reports Docker publication drift (it
absorbs `forward-check`), docker-sync health and the boot-restore result.

Decided (2026-12-04, coordinator, under the owner's delegation to decide): boot persistence is in this release; without it a rebooted VPS is
silently unprotected.

### 6. Evidence and review gates

All mutation happens in disposable KVM guests (hosted runners).

**VPS-like images:** Ubuntu 24.04 cloud with systemd, Debian 13 cloud, Alpine
cloud with OpenRC, each with cloud-init, one NIC and SSH-only management,
running without the guest marker so the host-authorization path is exercised.
Variants: none, Docker (iptables and native nftables modes), UFW, firewalld.

**Required scenarios:**

- **Lifecycle:** enable/disable; refusal without authorization, with a
  mismatched machine-id, in a container, or in a non-initial namespace.
- **Confirmation and lockout:** one-step apply confirmed from a new SSH
  connection; confirmation refused from the old session and through a
  ControlMaster connection; the console path; lockout refusal; the override
  plus confirmation from an allowed alternative source.
- **Rollback and reboot:** timeout rollback restoring SSH; SIGKILL and reboot
  during confirmation; reboot after confirmation (boot restore).
- **Foreign state:** preserved, by normalized before/after comparison.
- **Version gate:** refusal on an nft older than 1.0.9.
- **New rule shapes:** destination CIDR (forward and input); Docker-published
  allow under a forward default deny in both Docker modes, with container
  egress and container-to-container traffic unaffected; `docker:` source
  (right container allowed, others denied, after recreate/readdress, address
  reuse, daemon stop); output deny with its warning; dstnat, redirect and
  masquerade, with refusal on collision with Docker and with a foreign nft
  dnat; rollback of each new chain or set from its checkpoint.
- **Existing suites** stay green on the same candidate binary.

**Review:** every stage reviewed; a final independent audit of the whole
candidate, cross-family or covered by an owner-approved exception; release via
version bump (0.5.0, #59).

## Alternatives considered

- **Keep guest-only and add a `--i-know` flag.** Rejected: no host binding, no
  recorded consent.
- **Authorization by environment variable or CLI flag only.** Rejected: no
  durable record, and recovery could not tell an authorized host.
- **Confirm by conntrack entry age.** Rejected: `nf_conntrack_timestamp` is off
  by default, and ManyFW never changes sysctls.
- **Confirm by the `SSH_CONNECTION` variable.** Rejected: sudo's `env_reset`
  drops it.
- **Confirm by process start time.** Rejected: a SYN that arrived before the
  commit but was accepted later passes.
- **Stay on schema v1.** Rejected: it silently changes existing policies.
- **NAT after Docker's priorities.** Rejected: a later foreign translation
  would silently shadow ManyFW's.
- **Implicit `docker:` source through the bridge interface.** Rejected: too
  broad.
- **OUTPUT at priority -300.** Rejected: conntrack state is unavailable before
  -200 on output.

## Consequences

- New user-facing surface: `enable`, `disable`, `status`,
  `docker-sync --watch`/`--flush`, `recover --boot-restore`; `apply -f <policy>`,
  `plan --observe`, `confirm --console`, `--allow-management-change`; schema
  v2; three ManyFW services.
- Owned state grows (input, forward and output filter chains, dstnat and
  srcnat chains, source sets). The checkpoint grammar, restore document,
  `verify_owned_table_json`, `verify_interrupted_plan` and the binding
  canonical form widen. That is a recovery-semantics change: a new
  `RECOVERY_SEMANTICS` value, quiescent upgrade from v0.4.0, and the full
  recovery suite again.
- The #55 analysis gains the output path, forward allows (with the verified
  Docker DNAT as an expected rewrite), and ManyFW's own NAT rewrites as exact
  events.
- A v2 `default_action = "deny"` closes Docker-published ports unless the
  policy allows them, which is the accurate result `ufw deny` fails to give.
  The plan lists every publication it closes.
- `forward-check` becomes part of `status`; the old command stays as an alias.
- SECURITY, AGENTS, ARCHITECTURE, SPECIFICATION, ROADMAP, README, EXPLAIN and
  TEST-MATRIX are updated together. The AGENTS hard rule keeps forbidding
  *agents* from mutating development, WSL or production hosts; operator use
  on authorized hosts is the product.

## Residual risks

- Root is trusted; the authorization file and machine-id express consent and
  are not tamper-proof.
- A console session opened before Apply can confirm with `--console`.
- Established connections survive a new deny until they close (schema v2; a
  schema v1 explicit INPUT deny precedes the accept and stalls them).
- Units that bring networking up before `manyfw-restore` are not covered.
- Foreign drops added after Apply can make an allow ineffective; only `status`
  reports it.
- Docker address reuse: from a container's death (or Docker becoming
  unreachable, or docker-sync stopping) until the last lease that justified
  its address ends, up to 30 s, another container that takes the freed
  address on the same planned network is admitted, because the set matches
  addresses. This is the kernel-enforced window below, not a brief gap
  before docker-sync processes an event.
- docker-sync failing (or a late step) stops the renewal of the addresses
  concerned, which the kernel then expires within 30 s, cutting allowed
  container-to-host flows (availability, never exposure). Nothing is flushed.
- An admission lasts up to 30 s after the last Docker observation that
  justified it (audit H1, the kernel-enforced lifetime decision and the owner
  decision, 4.6): the owned sets are `flags timeout`, docker-sync creates
  every element with a lease of at most 30 s anchored to that observation and
  renews each address by creating it in the other set of its pair when 12 s or
  fewer remain (checking every 5 s), and the kernel expires what nobody
  renews whatever happened to the watcher or the transaction lock. There are
  no stop hooks and no deletion path. Container-to-host flows an allow admits
  are cut for as long as the lock is held against docker-sync beyond that
  timeout (availability, never exposure).
- Re-audit of 810b34b (2026-12-09). (1) The observation's age is read as late
  as userspace can, immediately before the batch is built, not at the lock;
  the commit instant after `nft` has the batch is unbounded and the ceil of
  the age is the only slack. (2) `container:<target>` resolves by exact ID,
  exact name, then ID prefix (>= 4), never by service label or replica key;
  paused and restarting containers stay in the namespace graph; an unplaced
  running sharer withholds the identity (round 6 removed the "unless
  provably not ours" exception). (3) One
  check distinguishes drift (Apply refuses, `forward-check` drifted) from an
  evidence gap (Apply refuses, `forward-check` unknown). (4) Upgrades stop the
  watcher first; a watcher whose executable was replaced exits non-zero
  (inode/` (deleted)` check; since the owner decision below it empties
  nothing). (5) docker-sync logs the
  batch it submitted, not the desired state. (6) The KVM lease evidence
  confirms the writer exited, then samples the remaining lease and the guest
  clock in one guest call.
- **Owner decision, 2026-12-09: docker-sync never deletes; every source is a
  pair of sets** (the owner's decision, not delegated; resolves the residual
  of the foreign-table listing-to-commit interval left open by the re-audits;
  recovery semantics `chains-v11`).
  - *Why.* The residual (below) was that a delete or a flush chosen from a
    listing could land on a replacement table the listing did not describe.
    Making `add` the only command removes every path that can delete or
    shorten a foreign element. A refresh then cannot be delete-and-add, and
    re-adding a present element is not a refresh on every kernel, as the
    investigation recorded:
    - *Timeout update.* Pablo Neira Ayuso's series "nf_tables: support for
      updating set element timeout" (2024-08-07, nf-next; the net-next pull
      of 2024-09-05; Linux 6.12) lets `add element x y { 1.2.3.4 timeout 30s }`
      update an existing element's timeout and expiry. Before it, the kernel
      ignores changes to the timeout of an element that exists: the `add`
      succeeds and does nothing (reviewer Phil Sutter's note in the series
      thread; Ubuntu's kernel team lists the commit 4201f3938914 as absent from
      its jammy and noble kernels). nft needs no change (a plain `add` carries
      no `NLM_F_EXCL`). Distro kernels (not all re-checked): Debian 12 6.1
      (nft 1.0.6, checked), Ubuntu 22.04 5.15 (nft 1.0.2), Ubuntu 24.04 6.8
      (nft 1.0.9), none with it; Debian 13 6.12 (nft 1.1.3) and Alpine 3.21+
      (6.12 LTS) have it.
    - *An add-only design on one set* would therefore renew only on 6.12+,
      and silently not at all before it. Hence the pair: renewal is an add to
      the other set of the pair, which works the same on every kernel, and the
      design never adds to a set that already holds the address.
    - *A timed add into a set without `flags timeout`* is rejected by the
      kernel (`EINVAL` for an element timeout on a set that lacks
      `NFT_SET_TIMEOUT`); the batch is atomic, so nothing is applied.
    - *A kernel-checked binding of the batch to the listed table does not
      exist through libnftables-json:* element objects carry only family,
      table, and set name; a table or set `handle` is input for deleting the
      table or set itself; the batch `genid` (`NFNL_BATCH_GENID`, readable with
      `NFT_MSG_GETGEN`) is computed by the `nft` process from its own cache after
      our listing; and the table `owner` flag (Linux 5.12) with `persist` (6.9)
      binds a table to one long-lived netlink socket, not to short-lived `nft`
      subprocesses, and would lock recovery's other processes out. Only a
      netlink-native client could bind a batch to a genid, and netlink-native
      submission is out of scope.
  - *The pair.* Each source is `docker_src_<digest>_v4_a`/`_b` (and `_v6_a`/`_b`),
    both `flags timeout`, `timeout 30`; every docker-source accept is emitted
    twice, identical but for the set (`saddr @…_a`, `saddr @…_b`), so an
    address in either set is admitted. The plan, the digest, and the stored
    operations name the pair by its base; the typed admission, the layout,
    the plan verification, the checkpoint grammar (a complete, symmetric
    pair: both sets declared, each such rule with exactly one twin), the
    ownership check, the restore, the nft probe, the KVM batch validator, and
    `forward-check` (an address counts if either set lists it) all read the
    pair.
  - *Add-only renewal* (tightened to `create`, below). For each desired
    address: held by neither set, create in `_a`; held by exactly one with at
    most 12 s left (or no expiry listed; 15 s before the tightening below),
    create in the other; held by both, nothing. Never in a set whose
    listing holds the address.
    The lease is `min(30, observation start + 30 − now)` read late, as `now`,
    immediately before the batch; nothing is added from an observation older
    than 5 s (10 s before the tightening). Step period 5 s (events bring steps
    sooner), threshold 12 s, proved with a fake clock: a healthy watcher whose
    steps are late by up to 11 s never leaves an instant at which a running
    container is held by neither set, and a stale address is gone from both
    sets by its last justifying observation + 30 s. A step later than the
    renewal margin (a wedged Docker, a lock held over about 12 s) can leave a
    gap until the next step re-adds the address: availability for the allowed
    container only, fail closed, documented.
  - *Every deletion path is removed*: the SIGTERM/SIGINT flush, the
    three-failure fallback deletes, the reconnect flush, the drift "empty the
    sets" decisions (drift, an evidence gap, a new bridge, a network ID, a
    shared namespace now mean docker-sync stops renewing those addresses, and
    they expire at most 30 s after their last justifying observation), the
    `manyfw docker-sync --flush` mode (unreleased; `--watch` is now required),
    systemd's `ExecStopPost=` and OpenRC's `stop_post`. The batch guard, the KVM
    batch validator, and the fake nft all refuse a `delete` of an element
    outright. The one reference validator still guards every write.
  - *Residual, stated plainly.* There is no kernel-checked binding between the
    listing and the submission. In that interval (milliseconds, under
    ManyFW's lock but not the foreign manager's) a same-named replacement set
    with `flags timeout` could receive one batch of timed adds, lasting at
    most 30 s; a replacement set without `flags timeout` rejects the whole
    batch (`EINVAL`, atomic). No foreign element is ever deleted or shortened
    by docker-sync.
  - *Related fix (KVM run 48328154151 on 810b34b).* In
    `v2_docker_source_checkpoint_rollback`, an Apply right after docker-sync
    refilled the set failed with "the nftables ruleset changed while it was
    captured". Root cause: the capture's consistency check compared two
    `nft -j list ruleset` listings with counters stripped only, and a timed
    element's `expires` counts down by the second (and docker-sync writes
    elements), so any capture taken while an owned set held an element failed
    whenever a second boundary or a write fell between the two reads.
    Apply and recovery already capture under the transaction lock, so the
    watcher's writes could not interleave there; `forward-check` captures
    without it. Fix: the elements of ManyFW's own `docker_src_*` sets in
    `inet manyfw` are volatile by design (excluded from every other canonical
    form) and are dropped from the capture comparison only (declarations,
    rules, every other table and set are compared whole, and a foreign
    `docker_src_*` set is not exempt); an inconsistent capture is re-read up
    to three times and never used, and one that keeps changing is refused;
    `apply` retries a `Busy` start (before any change) against docker-sync's
    short step for at most 5 s. docker-sync takes the lock without waiting
    and releases it at every step's end, the recovery worker polls it, and a
    contended step is retried one second later without a flood, so it cannot
    starve a deadline-driven rollback or livelock with Apply.
- **Tightening of the owner decision (2026-12-09; coordinator under the
  owner's delegation, same-family audit of 4c50b63).** They tighten the
  decision above, they do not change it.
  - *`create`, not `add` (H1).* On Linux 6.12 and later (nf_tables commit
    4201f3938914) a plain `add` of an element a timed set already holds
    updates its expiry, earlier or later, so "docker-sync never shortens a
    foreign element" was false there. docker-sync now submits only `create
    element` (libnftables-json `{"create": {"element": ...}}`, valid for any
    `ADD_OBJECT` including `ELEMENT`: libnftables-json(5), nft 1.0.6 and
    later, "identical to add, but returns an error if the object already
    exists"; nft sets `NLM_F_EXCL`). The kernel returns `EEXIST` for it when
    the element exists and the batch, being atomic, applies nothing; read in
    `nf_tables_api.c` at 5.15, 6.1, 6.8 and 6.12: with `NLM_F_EXCL` the
    existing-element branch keeps `-EEXIST` (without it, 6.1 and earlier
    return success and 6.12 updates the timeout and expiry). An expired
    element not yet collected is no obstacle: the timeout-capable hash backend
    (`nft_set_rhash_type`, the only hash backend with `NFT_SET_TIMEOUT`;
    pipapo and rbtree need `interval`) rejects an expired element in
    `nft_rhash_cmp` when it looks for the key to insert (`nft_set_elem_expired`
    on 5.15 and 6.1, `__nft_set_elem_expired` with the transaction timestamp on
    6.8 and 6.12), and nft's dump skips expired elements, so neither listing
    nor create sees a conflict. Because nft's own error is not captured, any
    refused batch is listed again and tried once more in the same step, never
    turned into an `add`; a second refusal fails the step. The guard, the
    fake kernel (it models `EEXIST`, atomic rollback and expired-not-collected
    elements), the nft probe, and the KVM batch validator (which now accepts
    `create` and refuses every `add` of an element) all enforce it. Residual,
    narrowed: a replacement set that holds any address of the batch receives
    nothing and no element of it is changed; one that holds none can receive
    the batch's timed creates for at most 30 s.
  - *Plain statement of the window (H2).* An admission lasts up to 30 s after
    the last observation that justified it, including after the container
    dies, Docker becomes unreachable, or docker-sync stops; a container
    started with a freed address within that window is admitted. The plan
    explanation, Apply's warning, SECURITY.md and the specification say so.
  - *Gap-freedom (N1).* The renewal threshold and the oldest admitted
    observation are chosen together: `MAX_OBSERVATION_AGE` 5 s (was 10 s) and
    `T` 12 s (was 15 s), so the shortest lease is 25 s and both renewal
    windows (hand-over to the other set; creation again in the first set once
    it expired) are at least 12 s wide. The condition is on the interval
    between the LISTINGS of consecutive admitted steps, not between step
    starts (a slow collection after a long start gap stretches it): a healthy
    watcher is gap-free while that interval is at most 11 s (12 s less the
    whole-second rounding of the listed expiry; the commit latency of the
    create, milliseconds, is not modelled). Lock contention, the retry after a
    failed step (a second, doubling to 10 s) and the reconnect backoff (5 s)
    stretch the interval and can open a gap: availability only, never
    exposure. A Docker too slow for its observation to be admitted admits
    nobody (fail closed). Proved by the fake-clock simulation over a grid of
    alternating collection times (0.2 s and 4.7 s) and start gaps, asserting
    the implication on the measured longest listing interval; the
    specification states it.
  - *Collection cost and hardening (round 5).* docker-sync has its own
    Docker collection (the planner's and Apply's discovery is untouched): no
    firewall-mode probe, only containers that can hold an address are listed
    (a status filter at Docker) and inspected, concurrently (8 at a time)
    with a 2 s per-call and a 3 s whole bound, so the 5 s age bound is
    reachable on a busy host with many exited containers; an inspection that
    fails or times out is an evidence gap, never an absence, and a container
    listed as exited is not observed, so one that restarts within the step is
    admitted from the next, fresh observation. The collection's duration is
    logged every step (warning above 3 s). A refused batch logs nft's first
    stderr line and the step backs off 1, 2, 4, 8, 10 s. An element in an owned
    set with more than 30 s left can only be a foreign write: docker-sync
    refuses its step (nothing submitted) and `forward-check` reports
    `drifted`.
  - *Adjacent twins (N4).* The checkpoint grammar and docker-sync's validator
    require the `_b` twin directly after its `_a` rule (the live listing
    verification already compared every chain in order).
  - *Discovery format (N6).* `ContainerObservation.names` and each network's ID
    are serialized and bound into the input fingerprint; no emitted rule
    changes (tested for every v1 and v2 scenario).
- **Exact network-namespace grouping (round 6; coordinator under the
  owner's delegation, 2026-12-09).** A same-family audit found that web <- M
  (`container:web`) <- S (`container:M`, another identity) leaves S in web's
  namespace after M stops, because Docker joins a `container:` target through
  the target's process: the full discovery treated the stopped M as "joins
  nothing", and docker-sync's filtered listing (no stopped containers) made M
  unresolved and then provably "not ours", so web was admitted; a renamed or
  removed target behaved the same. The old test asserting that result was
  wrong and is inverted. Decided: (1) the Docker adapter reads the device and
  inode of `/proc/<State.Pid>/ns/net` for every running or paused container
  with its own namespace (a host-network container's says nothing, a
  restarting one holds none now), as root in the initial pid namespace, in
  both docker-sync's collection and the planner's, Apply's and forward-check's
  discovery; core stays pure and receives it in the observation
  (`netns`, or the reason it could not be read, `netns_gap`). Containers with
  one identity are sharers whatever their network modes say. The pid can be
  reused between Docker's inspection and the read, so the process must still be
  the container's (its cgroup names the container's full ID, and its start
  time is unchanged across the read); pid 0, an unreadable `/proc`, a foreign
  process or a changed start time is an evidence gap (nothing admitted or
  renewed, Apply refuses, forward-check `unknown`). A restarting container
  with pid 0 holds no namespace and is not a gap: its sharers hold the
  namespace through their own processes and are read (a deliberate narrowing
  of "pid 0 is a gap" so one crash-looping container does not withhold every
  `docker:` source on a host). (2) Whatever the namespaces say, any running,
  paused, or restarting sharer whose `container:` target does not resolve to a
  container that currently holds a namespace (unlisted, stopped, renamed,
  removed) is an evidence gap, and so is a sharer whose namespace differs from
  its target's; `unresolved_target_is_excluded` is deleted, so a full ID or
  reported names no longer prove a target "not ours". (3) docker-sync's 3 s
  collection budget covers the container listing, the inspections and the
  network listing (link dumps are local netlink reads outside it); each worker
  owns and drops its engine (no thread-local). A root writer's over-long
  element in an owned set stops renewals until it expires: fail closed.
  Discovery JSON and input fingerprints gain `netns`/`netns_gap` (an
  observation format change; emitted rules unchanged, tested with every
  container in one namespace and with reasons set).
- **CAP_SYS_PTRACE for docker-sync (owner decision, 2026-12-09).** Reading
  `/proc/<pid>/ns/net` is checked by the kernel's `ptrace_may_access` with
  `PTRACE_MODE_READ_FSCREDS`, whose capability-subset check refuses a caller
  whose permitted capabilities are not a superset of the target's: the
  capabilities of an ordinary root container (Docker's defaults: `CAP_CHOWN`,
  `CAP_NET_RAW`, `CAP_SETUID`, ...) are not a subset of `CAP_NET_ADMIN`, so a
  root process with only `CAP_NET_ADMIN` is refused for essentially EVERY
  container (a container of another uid or a user namespace additionally by its
  uid; rootless Docker is not plannable by `docker:` sources anyway). Every
  container was a namespace gap and nothing was admitted under the packaged
  unit (the audit's H-B). Decided: grant `CAP_SYS_PTRACE`
  in `CapabilityBoundingSet` and `AmbientCapabilities` of
  `manyfw-docker-sync.service`, exactly `CAP_NET_ADMIN CAP_SYS_PTRACE` (pinned
  by `crates/manyfw-cli/tests/packaging_units.rs`), used only for the namespace
  reads (the service never attaches to, signals, or traces a process).
  Rationale: docker-sync already holds Docker API access, which is
  root-equivalent (a container can be started with the host's filesystem and
  namespaces), so the capability gives an attacker who controls docker-sync
  nothing it does not have, while without it the exact namespace grouping
  cannot work. The KVM `v2-docker-source` shard asserts the unit's ambient set
  and that the SERVICE's own journal shows no namespace gap while the allowed
  container is admitted. Also decided (round 7): only processes Docker
  reports are read; a non-container joiner (`nsenter`, `setns`) needs root or
  `CAP_SYS_ADMIN` and is in the trusted base. Once both ends are identified
  the grouping is exact, so the gap is scoped: a sharer with an identified
  namespace is placed by it whatever its unresolved or contradicted claim says,
  a contradicted claim withholds only the identities in the two namespaces
  involved (and those with an unknown own), and a container or sharer whose own
  namespace is unknown still withholds host-wide, except a restarting sharer with
  no process, which holds no namespace and is read again once it runs (round 8:
  a crash-looping sidecar with a removed target blocks no other identity). An
  inspection without
  `State.Status` is malformed. The cgroup check matches a whole path component
  (`<id>` or `docker-<id>.scope`). The docker: sources need a root
  observation; a non-root one emits `netns_gap`s. A discovery whose transport
  lists no networks is `Partial` (`NetworksNotObserved`), never `Complete`: the
  round-6 refactor had dropped the live engine's network listing, leaving
  `Complete` without `networks` (KVM run 48360787398), and the engine API
  now has no default for the listing.
- A foreign translation added later on a ManyFW NAT port is shadowed by
  ManyFW and visible only through `status`.
- Cloud security groups, upstream NAT, re-injection/VRF (#55 decision 4) and
  offload paths stay outside the model.

## Out of scope

Container-to-container traffic; per-interface validation pipelines (#42/#54
closed); IPv6 NAT; NAT of locally generated
traffic; address groups as a separate type; `reject` as a default; ICMP type
filters; rate limits; netlink-native submission; multi-host, Podman,
Kubernetes; unknown init systems.

## Delivery

One pull request, in stages, each its own verified commit (owner decision,
2026-12-04): 0 ADR and spec; 1 schema v2 (inert); 2 chain derivation, FORWARD
allows and default, connection state; 3 OUTPUT; 4 NAT; 5 `docker:` source and
docker-sync; 6 live observation and the one-step command; 7 lockout
protection; 8 host authorization, enable/disable, boot restore, status (first
commit that enables the host path, after lockout protection); 9 VPS KVM suite;
10 docs consolidation; 11 candidate run, audit, release.

## Stage 6 note: live observation and the one-step command (2026-12-09)

Stage 6 makes the product observe the host itself, so that a policy file is
planned and applied in one step (`plan -f POLICY --observe`, `apply -f POLICY`)
without a harness bundle builder. The earlier notes above that say a hook "is
blocked until stage 6 establishes capabilities live" describe the state before
this stage and are left as written; this note records what stage 6 decided.
D1 is the owner's decision; D2 to D9 were decided by the coordinator under the
owner's delegation. Everything stays inside the experimental, disposable-KVM
authorization (`apply` needs `--experimental`): this note claims no host
protection.

- **D1 (owner). Unlabelled containers.** Tiers 1 and 2, recorded above under
  "Owner decision, 2026-12-09 (#65 stage 6): unlabelled containers".
- **D2. A hook with no foreign base chain is proved, not assumed.** A hook is
  recorded in `hooks_without_foreign_chains` only when all four hold: the
  nftables listing was fully read; it holds no `ip`, `ip6` or `inet` base
  chain on the hook other than ManyFW's own (a chain with a base chain's type,
  priority or policy and no readable hook counts for every hook); iptables-legacy
  is inactive or readable and its structured chains hold none; and the
  capability probe accepted ManyFW's chain on that hook. The planner places
  ManyFW's chain at its own priority on such a hook and records it in the
  plan's preconditions. Apply accepts "no base chain on the hook" for exactly
  those hooks, and only while the SAME predicate (nftables AND iptables-legacy,
  fully read) still holds on the live capture it binds; recovery, rollback and
  the changed-boot restore never run that recheck. The legacy evidence is
  sampled again in the capture's consistency pass. A Docker NAT publication is
  never admitted on a bare prerouting hook: it is itself a translation on it.
- **D3. The probe lives in `manyfw-linux` and only checks.** The capability probe
  is `nft --check --json --file -` of a batch that creates one throwaway
  `inet manyfw_probe_<digits>` table exclusively (`create table`), bracketed by
  two listings: a table of that name and family already present is a name
  collision, refused before the check and never cleaned up (it is not ours);
  one that appears afterwards is a mutation by a check that must never commit.
  The probe's batch is a fixed grammar (add/create of objects of its own table,
  no flush, delete, insert, replace or rename), checked before every run.
- **D4. The probe is per feature.** Its scope follows the policy: the INPUT
  chain always (and its `iifname` match, which is the interface-match
  capability of a schema v1 INPUT zone source), the v2 constructs for a v2
  policy, the output chain for a `host:` source, the nat chains for a `[[nat]]`
  entry, the owned sets for a `docker:` source. A construct nobody writes is
  never probed.
- **D5. Docker DNAT is verified in two passes on one capture.** A scratch plan
  sets every unknown bridged or custom endpoint to NAT and derives Apply's own
  mappings; each mapping is verified against the same capture Apply's verifier
  reads. An endpoint becomes NAT only if all its mappings verify; otherwise it
  stays `Unknown("dnat unverified: ...")`. A wildcard drop never verifies (a
  drop cannot name the bridge Docker's DNAT excludes), as in Apply.
- **D6. CLI details.** `plan -f POLICY --observe --experimental [--bind]` is
  read-only, needs root, and (decision of 2026-12-09, coordinator under the
  owner's delegation: its probe runs `nft --check`, which can load kernel
  modules) has Apply's gate until stage 8 authorizes hosts, `--experimental` and
  a marked disposable guest, checked before it observes anything (`plan
  --input` stays ungated); it prints the bundle `plan --input` prints (a blocked plan exits 0 with
  the reasons on stderr). `apply -f FILE` takes a planner bundle (first
  non-blank byte `{`, after a BOM) or a TOML policy; anything else is refused
  with both parse errors. A policy is observed, planned and bound in memory
  (the owned-state binding is read BEFORE the observation), then runs the same
  admission and Apply path as a bundle. For a policy the review (operations by
  chain, the closed publications, the warnings) is printed and flushed to
  stderr BEFORE the transaction starts; the confirmation token exists only
  after the start. Diagnostics are prefixed `observation:`, `capability probe:`
  or `planner refused:`. `apply --dry-run` of a policy adds a
  `policy_observation` check first. The Apply and dry-run reports gain two
  additive fields, `plan_source` and `operations_by_chain`; byte-identity covers
  planner artifacts and emitted rules, not the CLI's JSON reports (an old-bundle
  report golden shows exactly those two additions).
- **D7. The harness builders stay until stage 9/10.** `docker-forward-bundle`
  and its siblings remain as test tooling and as the parity reference
  (`the_product_facts_equal_the_harness_facts_on_every_captured_host`); the
  new KVM shard uses none of them. Their removal belongs to the suite
  consolidation.
- **D8. A new KVM shard, `observed-apply`.** Five marks: `plan -f --observe` on
  a bare host (hooks absent, nothing changed, no probe table left); `apply -f`
  on it with a confirmation and a rollback at the deadline; `apply -f
  --dry-run` read-only; a `docker run -p` published service allowed under the
  forward default beside an unlabelled publishing container, in Docker's
  iptables mode and (inside the native bracket) native nftables mode. Each
  scenario establishes and asserts its precondition. The test nft shim tags the
  archived `--check` batches by what they name (`CHECK-PROBE` for the probe,
  `CHECK-OWNED` for the dry run's change), the batch validator judges each
  against its own grammar and counts neither as a transaction, and each archive
  record is one append under a lock.
- **D9. Typed owned-table state, and what counts as an observed-empty family.**
  The backend observation carries `owned_table`: `Absent` (no `manyfw` table in
  any family) or `Verified { chains }`; the planner then names ManyFW's INPUT
  chain itself (`manyfw-input-v4` and `manyfw-input-v6`, where an observed
  resource would be `manyfw/input`; the difference is intended) and the ownership
  of ManyFW's own table is no unresolved limitation. A SUCCESSFUL
  `iptables-save` dump holding no table (only comments) is an observed-empty
  family when the frontend version is known; a failed, unavailable-version,
  malformed or unreadable dump is not. A frontend that FAILED (permission,
  inconsistent capture, a failing command, a malformed dump) leaves that
  family's rules unobserved for the nftables candidate too, and blocks plans in
  it; a frontend that is not installed has no rules to show and limits nothing.

Cross-family audit of stage 6 (2026-12-09), decisions recorded with their
fixes: a FORWARD rule's overlap with any other identity's publication,
anonymous included, is checked before the drift mode is chosen, in the final
Apply and in `forward-check`, for allows and drops; a v2 deny default closes
and lists every observed publication, so it needs publications observed
completely with or without a `docker:` selector (the Docker-unavailable /
no-bridge exception is kept); `docker_complete_except_identities` checks the
required dimensions (a failed network listing, host-network discovery, every
other limitation or diagnostic) on its complete fast path too; the schema v1
INPUT zone source with exact interfaces is planned on the accepted INPUT
probe.

**Follow-up, KVM run 48409859852 (2026-12-09, coordinator under the owner's
delegation): `host:self` beside Docker's per-container raw drops.** The shard's
native-nftables scenario blocked its own plan: Docker's native backend lists
`ip daddr <container> iifname != <bridge> drop` per container in
`raw-PREROUTING` (-300), and the path analysis called every such drop a
"possible conflict" with an INPUT allow that names no destination
(`host:self`, SSH included), because `split_addresses` marked any narrower
destination match "uncertain" while the allow's destination addresses were not
modelled. That is the old known limit ("host:self refused on Docker
native-nftables hosts", and `docker:` sources to `host:self`), which would have
blocked every `host:self` allow on a real Docker nftables host. The rule now:
an INPUT allow that names no destination is delivered to this host, so when
the host's deliverable destinations (`plan_local_delivery`: its addresses, the
local table's local/broadcast/anycast/AnyIP routes, multicast, the limited
broadcast; read live by Apply with `local_delivery`) are observed completely
for the family, its destination is one of them, and a foreign rule that
requires a destination outside that set is disjoint from it. The INPUT
`host:self` allow has no destination match of its own: it accepts what reaches
INPUT, that is, what the local routing decision delivered to this host (local,
broadcast and multicast results), which that set covers (it also holds
`0.0.0.0`, which the kernel delivers locally). The narrowing is an INPUT
allow's only: a NAT derived accept (a redirect or a dnat to a local address
with `destination = "any"`) is never narrowed, because its tuple is the
PRE-translation destination that foreign prerouting rules before ManyFW's
dstnat (a raw drop or a notrack on a non-local address, an unanalysable
statement) see whatever the host delivers locally (found by the audit of
32ccb4d). The rule applies to schema v1 bundles too: a v1 planner artifact can
change from refused to applicable in exactly this case (a `host:self` allow
beside a drop of addresses the host does not deliver to); the rules ManyFW
emits are unchanged. Still refused: a container address that is one of the
host's (or covered by an AnyIP route), an incomplete observation, a drop with no
destination restriction, and any FORWARD or OUTPUT allow (not narrowed).
Residual: an address of such a drop that is later added to the host would make
the drop apply to host traffic; it only ever drops (availability), never
admits, and Apply analyses the live state again.

## Owner decision, 2026-12-09: no guest requirement; supersedes the stage-8 ordering

Explicit owner decision, overriding this ADR's earlier ordering (host
authorization, enable/disable and boot restore at stage 8 before any real-host
use) and the "marked disposable KVM guest" restriction of ADR-0005: **nothing in
the product may require a marked disposable KVM guest.** Everything runs on a
real host; `--experimental` stays as the opt-in where it exists (`apply`,
`plan --observe`). Removed from the product: the `/etc/manyfw-disposable-vm`
marker check and the KVM CPU check (`require_guest_environment`,
`require_guest`, `require_isolated_guest`, now `require_privileged`,
`require_ready`, `require_apply_ready`), for Apply (bundle and policy), the dry
run, `plan --observe`, `confirm`, the recovery worker and `recover --rollback`,
`docker-sync` and `forward-check`, and the `ConditionPathExists` of the
packaged systemd units. The dry run's `isolated_guest` check is now
`apply_environment`, and Apply's report says `"environment": "host"`. Kept,
unchanged: root (ManyFW never elevates itself), `--experimental`, the
root-owned executable, the active recovery supervisor for Apply, the
transaction lock, the confirmation token with its deadline and automatic
rollback (the lockout protection), every observation, analysis and admission
check, and the recovery semantics. `plan --observe` needs `--experimental` and
root (it is read-only and needs no supervisor). The KVM harness keeps its own
marker for its own bookkeeping, and the test-only ignored tests keep their own
guest checks; only product code lost the gate. The residual risks are stated in
the [security model](../SECURITY.md#host-enforcement-on-real-hosts). Agents
still never run any of it on a development or WSL host (AGENTS.md).

## Owner decision, 2026-12-09: a deny default closes INPUT for both families

Explicit owner decision: with `default_action = "deny"` the INPUT default is
planned for IPv4 **and** IPv6 always, whatever the families of the policy's
INPUT rules (as the FORWARD default of a v2 deny already was). An IPv4-only
policy therefore closes IPv6 INPUT. Before, the INPUT default followed the
families of the INPUT rules (an IPv4-only policy left IPv6 INPUT unrestricted,
found when the KVM bare-host scenario planned IPv4 only). This supersedes the
4.5 wording that the INPUT default follows the rules' families for a deny
default (the allow-default wording, where the families of OUTPUT rules get
their INPUT default, is unchanged).

- **Both schemas.** Schema v1 had the same hole (a v1 policy whose rules name
  IPv4 subnets only planned an IPv4 default), so the rule applies to v1 and
  v2 alike. A v1 plan of such a policy gains exactly one operation, the IPv6
  `SetManagedDefault`; the emitted v1 rules change only by that default (its
  ICMPv6 neighbour-discovery exceptions included). The "base build" v1 fixture
  of the deny default is updated to that one addition (its allow-default twin
  is unchanged).
- **The baseline follows.** The v2 layout's connection state (established/
  related accept, invalid drop, loopback accept, ICMPv6 neighbour discovery) is
  planned for each family that has a default, so IPv6 loopback and established
  IPv6 traffic keep working. The layout grammar (and RECOVERY_SEMANTICS) is
  unchanged: it already requires one default and one connection state per
  family that has one.
- **Capabilities.** A family only the default adds meets the refusals a rule of
  that family meets (`ipv6` capability unsupported or unknown, a limitation of
  the IPv6 observation): the plan is blocked, never silently narrowed.
- **Warning.** `plan.input_warnings` (absent without one): "IPv6 INPUT is
  closed by the deny default; add an IPv6 rule for SSH if you reach this host
  over IPv6", when the plan holds the IPv6 INPUT deny default and no IPv6
  INPUT allow and the host has an IPv6 address other than loopback or link-local
  (or its addresses are not observed completely). `plan --observe` prints it,
  Apply and the dry run repeat it in `warnings`.
- **Existing bundles.** A bundle an earlier build planned for an IPv4-only deny
  policy no longer equals the plan of its input, so Apply refuses it as stale
  (re-plan; the confirmation protocol is unchanged).
- **Evidence.** The KVM bare-host scenario's policy is IPv4-only on purpose; its
  packet checks prove an IPv6 SYN to the allowed and to the other port is
  dropped (a timeout, against the refusal an open host gives before the
  policy). These scenarios passed in KVM run 48424360921 (b06c1a2), and stages
  2 to 6 in run 48420781855 (12856be); the changes of the final-audit round
  below (DHCPv6 baseline, confirm guidance) need a re-run.
  Note (2026-12-24, accepted run): that re-run happened; see [the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

## Owner decisions, 2026-12-09: the stage-6 final audit

The final audit of the stage-6 branch (a same-family review the owner approved
as the final gate) was not clean; the owner decided:

- **H1: the lockout protection (§2, stage 7) is deferred, and the residual is
  documented strongly now.** §2.1-2.4 (the management connection, confirmation
  only over a new connection, and the refusal of plans that drop the management
  connection) are **not implemented**; a follow-up issue tracks the automatic
  refusal. Confirming from the SSH session that ran Apply survives through
  `ct state established` (schema v2) and ends the deadline's rollback, so the lockout is
  permanent until the console. ManyFW does not check where a confirmation comes
  from. Instead, the operator is told: `confirm --help`, Apply's stderr review
  (`review: confirm: ...`, bundle and policy), the report's
  `confirm_instructions`, the README and the security model say to confirm only
  from a NEW connection opened after Apply (`ssh -o ControlPath=none -o
  ControlMaster=no <host>`), never from the session that ran Apply, a tmux or
  screen inside it, or a ControlMaster. The report gained that one additive
  field (the golden is updated).
- **H2: there is no boot restore.** A confirmed policy lives in the kernel only
  and disappears at reboot; until stage 8 (boot restore, `enable`/`status`)
  exists the operator re-applies after every boot. A reboot while a transaction
  is pending still restores the checkpoint. The documents no longer imply that a
  confirmed policy persists.
- **M1: the IPv6 INPUT baseline of a deny default accepts DHCPv6.** In both
  layouts, right after the ICMPv6 neighbour-discovery accept:
  `manyfw-exception-v1-dhcpv6-client` = `ip6 saddr fe80::/10 udp sport 547
  udp dport 546 accept` (a server's reply from a link-local source to the
  client port; firewalld's `dhcpv6-client` has the same intent), emitted
  exactly when the IPv6 default is. The layout, the live verification, the
  checkpoint grammar (the v2 order: at most one, only after the ICMPv6 accept;
  the v1 grammar: its exact expression), the restore and the plan explanation
  know it; a checkpoint of a table that lacks it (an earlier build's) is still
  restored as it was, so a rollback is never refused for that. This changes the
  owned layout: **`RECOVERY_SEMANTICS` is `chains-v12`** (a `chains-v11`
  record's applied state is not this build's to verify, and its upgrade is
  quiescent as before). Goldens updated: the 22 planner goldens of the
  `managed INPUT default-deny exceptions` explanation line and the "base build"
  v1 deny fixture's expectation (nothing else; the emitted plan operations are
  unchanged, the rule is emitted from the existing IPv6 default).
- **L1/L2.** A bundle Apply prints the plan's IPv6-closed warning (and the
  confirm guidance) to stderr before the batch commits, as the policy review
  does. `docker-sync --watch` refuses to run as root from an executable other
  users could replace, the check Apply and confirm make (its other gates are
  root with a working nft and the trusted recovery storage).
- **L3: residual.** Section 1.1's refusals (`enable` refuses a container or a
  non-initial network namespace, a missing machine-id) went away with host
  authorization. Nothing now checks that ManyFW runs in the host's initial
  network namespace: run inside a container or another namespace, it would
  observe and write that namespace's tables only.

## Stage 8 note: boot restore, enable/disable and status (2026-12-23, #68)

Sections 1.4, 5.2 and 5.3 are implemented **without host authorization**, per
the owner decision of 2026-12-09: there is no authorization file, marker or
acknowledgement flag, and the unit files have no environment condition. The
gates are root, the root-owned executable, and the trusted recovery storage.
Unproven: **no real boot has been tested** (KVM evidence is #69), and the change
has had no independent audit.
Note (2026-12-24): since then #68 had one independent audit and one independent
re-audit of its repairs at d86cef5 (source review only). The fixes made after
the re-audit are not audited: a later confirmation supersedes damaged
confirmation stamps, `enable` exits 1 when the restore is known to refuse and
holds the transaction lock, and bad recovery arms of finished transactions no
longer refuse the boot restore
([security model](../SECURITY.md#services-boot-restore-and-status)).
Note (2026-12-24, later): the repairs after that re-audit (32d9f95), the
kernel-release and lockout-simulation fix (7009706) and the Rust 1.85 build fix
(8f0795a) then had one independent source-review audit. The repairs made from it
are **not re-audited**: the storage judgement `enable`, `status` and the boot
restore share, further kernel release forms, the arm kept until its record is
synced, the sync of a repeated `confirm`, the refusal of a stamped record that
is not confirmed or an arm that cannot be read, the simulation of changed
destinations and unknown redirect ingress, the interrupted netlink dumps, and
the documentation corrections that go with them. There is no KVM evidence for
any of it.
Note (2026-12-24, final audit): those repairs (6c9a100), the nft-only host and
route refusal change (ce51cc5) and the next-hop object and supervisor probe fix
(382ba02) had one independent source-review audit, which found no fail-open
path. The repairs made from it are **not re-audited**: the supervisor's handling
of an unreadable arm and its unlimited restart, the `enable` notes, the record
mode rule shared by `status` and the boot restore, the supervisor probe's
stderr, the further iptables binary names, the netlink receive timeout, and the
documentation corrections that go with them.
Note (2026-12-24, accepted run): guests have booted this and KVM evidence exists;
see [the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

**Deviation from 5.2 (coordinator decision, 2026-12-23):** `enable` enables,
starts and verifies `manyfw-recovery` and, when needed, `manyfw-docker-sync`,
but only **enables** `manyfw-restore` for the next boot; it never starts or
restarts it. Starting it would change the firewall at once from a stored plan,
with no confirmation deadline and no rollback: the lockout class the product
otherwise guards with a deadline. 5.2's literal "starts" predates that
analysis. Nothing in `enable` creates, replaces or deletes `inet manyfw`. So
that `status` does not report the boot of the `enable` as unrestored, `enable`
records `pending_next_boot` when it newly enables the service.

Decided while implementing, where this ADR was silent (coordinator or
implementer, open to the owner):

- The restore rebuilds the batch from the confirmed plan and requires the stored
  artifact to equal it apart from the delete-by-handle of the table it replaced,
  because a kernel handle means nothing after a reboot.
- At boot it runs the structure and ownership checks, the forwarding-bypass
  refusals and the foreign conflict analysis. It does not run the checks that
  need the network or Docker, nor the base-chain prerequisites of a new Apply.
- Any pending or `rollback_failure` record that may have changed something
  defers the restore. One in `Preflight` or `Checkpoint` whose lock is free
  never mutated: the restore, the recovery supervisor, `enable` and `disable`
  record it as `failure`.
- "Latest confirmed" is a sequence number `confirm` writes under the
  transaction lock; records of earlier builds are used only when their order
  is unambiguous.
- A `docker:` source whose network or bridge ifindex changed across a boot
  stays refused (fail closed) until a new plan: `status` names it
  `docker_source_replan_required`. Correlating it again without a re-plan is
  not implemented. (Superseded by the note of 2026-12-24 below.)
- A confirmed table that is already present is a success without a change.
- `manyfw-restore` holds `CAP_NET_ADMIN` and `CAP_NET_RAW` (the latter for
  iptables-legacy), and is ordered after the managers that load before the
  network, since `nftables.service` flushes the ruleset when it starts.
- Unit ownership is a `# manyfw-unit-v1` marker line. `enable` also replaces a
  unit of an earlier release installed by hand; `disable` stops it and leaves
  the file.
- `enable` requires the executable to be `/usr/bin/manyfw`, the path the units
  run, and refuses while a transaction is pending, since it restarts the
  recovery supervisor.
- `disable` deletes the table by kernel handle and keeps `/var/lib/manyfw`, so
  after a later `enable` the next boot restores the confirmed policy.

### 2026-12-24: re-correlating `docker:` source bridges after a reboot (#68)

The ifindex in a planned bridge detects a link replaced under the same name
within a boot. A reboot renumbers every link, so a changed index alone forced a
re-plan after boot with nothing else changed.

**Decision.** Within the boot of the Apply nothing changes. In a later boot
(boot ID against the one `confirm` now records, digest-bound, as an
`apply-boot-v1:` entry) a network is accepted when its Docker ID, driver,
bridge name, subnet set (of each family the plan uses, see the last note below)
and live gateway-holding bridge link all match and
nothing else claims the bridge or its gateways. docker-sync records the new
ifindex beside the transaction before using it; it is authoritative for that
boot. The rule, its limits and the record are in the
[security model](../SECURITY.md#docker-source-bridges-after-a-reboot). Planned
set names and rules are kept: the rules match bridges by name.

**Rejected.** Ignoring the ifindex after a boot, or matching name and subnets
only (a recreated network would be accepted); rewriting the plan or the set
names (the confirmed artifact and the boot restore depend on them); trusting a
record's `confirmed_deadline.boot_id` directly (nothing binds it to the
record); special-casing the default `bridge` network by name; extending the
new index to exempted bridges that are no source network (nothing identifies
them).

No recovery-semantics change: earlier builds ignore the new entry and file and
keep refusing. Records confirmed by earlier builds are not re-correlated.

**Audit.** An independent audit of the first version found no critical or high
defect. Repaired from it: docker-sync no longer falls back to an older record
when the confirmation order is damaged; unreadable evidence is `unknown`, not
drift; a running docker-sync keeps what it accepted even if the file is deleted.
The repairs have not been audited again.

**Not proven.** No real boot has run this (KVM `docker_source_after_reboot`
pending).
Note (2026-12-24, accepted run): a KVM guest has rebooted it since; see
[the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

### 2026-12-24: distribution suffixes in the kernel release (#69)

The runtime gate read the kernel release up to its first `-` only, so Debian
13's `6.12.48+deb13-cloud-amd64` was malformed and a host that 5.1 names as
supported was refused. The gate now reads the leading `major.minor.patch`, each
field its leading digits, and ignores the suffix after the patch digits,
further numeric fields included (`6.18.58.1-microsoft-standard-WSL2`, some
stable and vendor releases). A release with fewer than three fields is still
refused. The minimum (5.10) is unchanged. Reading a release says nothing about
WSL being a supported enforcement host. Found by reading; no guest has run it.
Note (2026-12-24, accepted run): a Debian 13 guest has run it since; see
[the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

### 2026-12-24: a translation that changes nothing is not `ct status dnat` (#69)

The management-path simulation (2.3) treated every kept-port `dnat` or
`redirect` to this host as translated, so it could answer "accepted" through the
derived accept alone. `nf_nat_setup_info` sets `IPS_DST_NAT` only when the new
tuple differs from the current one, so a connection already addressed to the
target keeps its port and address, the accept does not match and a deny default
drops it.

**Decision.** The simulation counts a derived accept only when the translation
provably changes the tuple: a `dnat` to another address than the one dialled, or
a redirect whose target, the input interface's first IPv4 address
(`nf_nat_redirect_ipv4`), is another one. With the input interface unknown the
accept is never counted as certain, which under a deny default refuses without
`--allow-management-change`. Amended the same day after an audit: a changed
destination address, and a redirect with the input interface unknown, are never
counted as accepted, whatever the rules and the default say, since no listening
address is read and the kernel drops a redirected packet on an interface without
an IPv4 address. The plan adds a `nat_warnings` entry for such an
entry under an IPv4 INPUT deny default. The emitted rules and the recovery
semantics are unchanged.

**Not proven.** The kernel behaviour is read from its source; no real kernel has
run it (KVM `lockout_simulator_redirect_port_kept`, which now requires only that
the simulation and a real connection agree).
Note (2026-12-24, accepted run): that scenario passed; see
[the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).

### 2026-12-24: the one-step path refuses UFW and firewalld hosts (#69)

The first hosted `vps-host` run (51608494230, 611b47c) refused every apply of
section 6's UFW and firewalld variants before any change:
`Ownership { resource: "filter/INPUT", owner: Unknown }` and
`Ownership { resource: "firewalld/filter_INPUT", owner: Unknown }`. The cause
is general: the planner blocks an operation that shares path and family with a
resource that is not ManyFW's, the adapter reads every foreign base chain as
`Unknown`, and every plan carries an INPUT default. FORWARD is exempt, because
ManyFW's FORWARD operations are written only in its own chains; INPUT has no
such exemption. No document said so.

**Decision (coordinator, conservative).** The refusal stays. The reasons now
also say in plain words that one-step Apply is not supported beside another
manager's INPUT chain, and SECURITY, the specification and the README say the
same.

**Open owner decision.** Exempting INPUT as FORWARD is exempted (ManyFW writes
only its own input chain) would make one-step Apply work beside these managers.
Its risk: safety would then rest on the conflict analysis and its live repeat
alone, including its modelled limits, on the path that decides whether the host
stays reachable. It needs a separate reviewed change. Until then section 6's
UFW and firewalld apply scenarios can only assert the refusal.

### 2026-12-24: a route through a nexthop object that states its next hop (#67, #69)

The second hosted KVM run (51624455707, 82b23b4) named why every Apply on the
Debian 13 guest refused: `route ::/0 table 254 type Unicast (IPv6): attribute
RTA_NH_ID (30)`. systemd-networkd installs the router-advertisement default
route through a nexthop object, the normal case on current systemd hosts.

In Linux v6.12 (`rt6_fill_node` in `net/ipv6/route.c`; `fib_dump_info` and
`fib_nexthop_info` in `net/ipv4/fib_semantics.c`) such a record carries
`RTA_NH_ID`, typed `blackhole` for a blackhole nexthop, and only while
`net.ipv4.nexthop_compat_mode` is on (the default) also the next hop:
`RTA_GATEWAY` or `RTA_VIA`, `RTA_OIF` and any encapsulation for one next hop,
`RTA_MULTIPATH` for a group.

**Decision.** `RTA_NH_ID` does not mark a route partial when the record has
`RTA_OIF` with a non-zero index, or its type discards or passes on. Every
other attribute keeps its treatment, so groups, gateways of another family and
encapsulation stay partial. Without `RTA_OIF` any other type stays partial.
The sysctl is not read: each record says what it states. No consumer reads
the ID, and the local sources and local delivery come from type, table and
destination alone.
Note (2026-12-24, bab0e91): no longer alone; see
[the audit of 431d4dc..71b8388](#2026-12-24-the-audit-of-431d4dc71b8388-67-68).

**Not proven.** The kernel behaviour is read from its source and the rule is
tested on hand-built messages; no KVM run has it.
Note (2026-12-24, accepted run): a KVM run has it since; see
[the accepted KVM run](#2026-12-24-the-accepted-kvm-run-67-68-69-70).


### 2026-12-24: two facts about boot from the third hosted run (#69)

Run 51630276585 (c2ef7d9) failed its gate on one scenario each of two shards.
Neither needs a product change to be recorded; both are limits.

- **A foreign ordering cycle.** The stock Ubuntu 24.04 cloud image with
  firewalld has a cycle through `network-pre.target` by way of cloud-init,
  present before `manyfw enable`. On a boot after it, systemd deleted
  `manyfw-restore.service` and then `firewalld.service` to break it. The restore
  lies on that cycle through `Before=network-pre.target` and
  `After=firewalld.service`; on other boots systemd deleted other jobs.
- **Docker's default `bridge` network changes its ID** at a daemon restart and
  at a reboot (measured in the `docker` shard). So the `docker0` exemption of a
  FORWARD default cannot be re-correlated across boots, and `status` reports
  `docker_publications: drifted` when its ifindex changed, until a new plan.

The [security model](../SECURITY.md#services-boot-restore-and-status) states
both. No decision above changes.

### 2026-12-24: the accepted KVM run (#67, #68, #69, #70)

The manually dispatched `compatibility.yml` run [51643647738](https://github.com/psousaj/manyfw/actions/runs/51643647738)
(`kvm_suites=all`) on `c95d87d` passed every suite, all six production-recovery
shards and their gate, and all eleven `vps-host` shards and their gate
(`issue69-vps-v1`, no blockers). The
[test matrix](../TEST-MATRIX.md#run-51643647738-c95d87d-passed) records it. It
supersedes the statements above that #67, #68 and #69 have no KVM evidence or
that no guest has booted or run these changes:

- **boot restore and lockout protection:** the `vps-host` reboot and lockout
  scenarios on Ubuntu 24.04, Debian 13 (6.12) and Alpine guests;
- **`docker:` re-correlation:** `docker_source_refilled_after_reboot` (the
  scenario called `docker_source_after_reboot` above), both Docker modes on
  Ubuntu 24.04;
- **kernel release:** the Debian 13 guest's `6.12.122+deb13-cloud-amd64`; four
  numeric fields stay unit-tested only;
- **kept-port translation:** `lockout_simulator_redirect_port_kept`;
- **nexthop object:** the Debian 13 guest's IPv6 default route; groups,
  encapsulation, `RTA_VIA` and compat mode off stay unit-tested only;
- **`docker0` limit:** the Debian 13 guest took it (ifindex 3 to 5) and a new
  plan returned `status` to healthy;
- **4.7 and the stage-6 final audit:** `v2_nat_first_mapping_wins` and the re-run
  for the DHCPv6 baseline and confirm guidance (also in run 48446287139).

Still not shown: a DHCPv6 reply under a deny default
(`lockout_dhcpv6_under_deny` is `NotApplicable`: the guest network answers no
DHCPv6 request); one-step Apply beside UFW, firewalld or netfilter-persistent,
covered only as the documented refusal; `docker:` sources after a recreate, a
readdress or a daemon stop in Docker's native nftables mode, and that mode on
Debian; real `iptables.service` units (stand-ins); the simulator on OpenRC beyond
the v1 pair; any real VPS or provider host; kernels other than the guests'.

Audit state (independent source reviews): #67, #68 and the Docker
re-correlation each had an audit; repairs were re-audited (d86cef5, then
32d9f95, 7009706 and 8f0795a; no re-audit of the re-correlation repairs is
recorded); 6c9a100, ce51cc5 and 382ba02 had a final audit
that found no fail-open path. The repairs of that final audit (`c95d87d`) are
**not re-audited**; they ran in this KVM run. Enforcement stays experimental and
opt-in; no decision above changes.

### 2026-12-24: repairs after the audit of the re-correlation (#68)

An independent source-review audit of `c95d87d` and of the re-correlation
repairs found no fail-open path, one medium and four low defects. Repaired:
the cross-boot proof compared every subnet of a network, so a dual-stack
network the rules use in one family only was refused after every reboot; it
now compares the planned families, as the same-boot check does, and still
requires every gateway of both families on the one link. A proof docker-sync
has not recorded is `unknown` to `status` and `forward-check`; nothing is
recorded while a stored entry is refused; the recovery worker waits for the
confirmation deadline on an arm read error. The rules are in the
[security model](../SECURITY.md#docker-source-bridges-after-a-reboot). No plan
format, emitted rule or recovery semantics changed. **These repairs are not
re-audited**, and no KVM run has them.

## Owner decision, 2026-12-24: one-step Apply beside another manager's INPUT chain (#69)

**Owner decision** (the repository owner, 2026-12-24): lift the refusal of the
one-step Apply path beside another manager's INPUT base chain (UFW, firewalld,
netfilter-persistent, a hand-written chain), as FORWARD already is exempted.
This relaxes a safety gate: security-sensitive, L2. It supersedes the sentences
of this ADR and of the security model that called it an open owner decision.
**It has no KVM evidence yet.** One independent source-review audit of
`431d4dc..7931709` found no fail-open path in the exemption; its findings
(M1–M4, L1–L5) are repaired or recorded [below](#audit-of-431d4dc7931709-and-repairs),
and the repairs are not re-audited.

### Behaviour

ManyFW still writes only to its own table. It never writes to, flushes,
reorders or claims a foreign chain, and no ownership is inferred from a name: a
foreign chain stays `owner: Unknown`. A foreign INPUT base chain no longer
blocks a plan *by ownership alone* when **all** of these hold:

1. the policy is schema version 2 (version 1 keeps its refusals, 4.1);
2. ManyFW's own table is established (typed owned-table state with the
   ownership boundary supported), so every INPUT operation is written in
   ManyFW's own chain;
3. the foreign ruleset is fully read (`ForeignRuleset::fully_read`): every
   statement of every listed rule, in every family and hook;
4. every foreign base chain on the INPUT hook has a readable priority strictly
   after ManyFW's (-300);
5. the chain that would block is one the conflict analysis reads.

Otherwise the plan is refused as before, with the `Ownership` reason and the
plain-words reason, which now also says which condition failed. Beside a chain
that passes, the plan carries a notice naming the manager in `input_warnings`
(`plan --observe`, the Apply review, the dry run and Apply reports): that
manager's rules stay, and ManyFW does not manage them.

One decision, `foreign_input_obstacle` (conditions 3 and 4), is read by the
planner and by the live admission that Apply, the dry run, `status` and the
boot restore share (schema v2 plans). The planner adds conditions 1, 2 and 5.
The live admission does not evaluate ownership, before or after this change.
Recovery and rollback run neither.

UFW's `rt` and `hl` matches are now read as **undecided** read-only matches
(as `limit` and `mark`): `ip6t_rt` and `xt_hl` change no packet, and `rt` drops
by itself (hotdrop) only a packet whose extension headers are malformed, as
`tcp` does for a truncated header. An undecided match is never "does not
match": a drop behind it stays a possible conflict for every allow that reaches
it. `recent` and `hashlimit` (`ufw limit`) stay unread and therefore refuse.
Because `rt` and `hl` were unread before, a UFW ruleset was not fully read; it
now is ([full reach](#full-reach-of-this-decision)).

### Why hook order does not matter under these conditions

For one hook, a packet passes only if no base chain drops it: `accept` ends
only the current chain, `drop` is final. Therefore:

- A ManyFW drop or deny default is final whatever runs before or after it. A
  foreign accept cannot undo it.
- A ManyFW accept is effective only if every other chain accepts too. That is
  what the conflict analysis proves for each allow, and refuses otherwise.
- Order can change a *verdict* only when a chain that runs first changes what
  ManyFW's rules read (addresses, ports, ingress interface, conntrack state).
  On INPUT, condition 4 puts every foreign chain after ManyFW's chain, so
  nothing on INPUT runs first. A chain at -300 or earlier, or of unknown
  priority, stays refused.
- A foreign chain after ManyFW's may still change the packet; the analysis
  already widens the changed field for the chains that follow it.
- Two *foreign* chains at one priority run in an unspecified order; the analysis
  takes both orders. ManyFW's chain at -300 is never tied with them, so the
  "priority is conflicting" refusals protected nothing here once every
  statement is read. They stay for rulesets that are not fully read.

A foreign DNAT, redirect, `notrack` or mark rewrite in PREROUTING runs before
ManyFW's INPUT chain whatever the priorities. Allows are analysed against it.
ManyFW's chain judges the rewritten connection, so a redirect or local DNAT
cannot deliver anything the policy does not allow on the rewritten tuple; it
can make an allowed port reachable by another one, past the deny default, and
denied traffic reach another port (the named limit of the
[security model](../SECURITY.md#threat-boundaries)). Before this decision such
a host with a foreign INPUT chain was refused outright, so the limit now
applies to more hosts. A plan whose INPUT allow a readable redirect or DNAT
reaches from another port (or, for an allow naming a destination, another
address) carries a warning beside the notice: `redirected traffic reaches an
allowed port: ...`. It is a warning, not a refusal: the service reached is one
the policy allows from that same source, which a redirect or DNAT does not
rewrite. An explicit INPUT `deny` of the original port stays subject to the
redirect-past-deny limit.

### What safety rests on

1. The conflict analysis of the planned allows, and its live repeat at Apply
   before mutation and under the lock, with the whole-ruleset fingerprint check
   against the bundle's binding.
2. The confirmation over a new connection.
3. The deadline rollback.

The management-path simulation (§2.3) judges ManyFW's own chains only. A
foreign manager's rules are outside it; a drop there that would cut the
management path is only refused by the conflict analysis (for an allow the
policy names) and otherwise caught by 2 and 3.

A manager that changes its rules after Apply is not detected by anything that
runs by itself. `manyfw status` (`conflicts`), the next Apply and the next boot
restore re-run the analysis. **A boot restore that refuses restores nothing**:
the host has the manager's rules only, so ports that manager allows and ManyFW
closed are open again, as are Docker-published ports only ManyFW's FORWARD
default closed. One narrow change is enough: a deny that takes effect before
the manager's accept of an allowed port (`ufw insert 1 deny from <address>` or
`ufw prepend`; a `ufw deny from` appended behind the accept changes nothing for
that port), or fail2ban's nftables table, which stays a possible conflict for
the jailed port even after its bans expire, because its set is not read element
by element. The notice says so. The boot restore runs after the nftables,
netfilter-persistent, iptables, UFW and firewalld units and judges only what is
loaded then.

A host that applied before such a chain existed: the live admission already
required a fully read ruleset wherever a hook holds more than one base chain
(`refuse_unordered_foreign_chains`, in Apply and the boot restore). New with
this decision is the priority condition: an INPUT chain added later at or
before -300 makes `status` report a conflict and the boot restore refuse, even
where the conflict analysis alone would have passed.

A restarted `nftables.service` whose configuration starts with `flush ruleset`
(the stock one) deletes ManyFW's table on a hand-written host.

### Exclusions

No writing to foreign chains, no "manager chains are owned", no relaxation for
an unreadable ruleset, no change to the emitted rules or to recovery semantics.

On a default UFW or firewalld host an **IPv6** allow is still refused (the `rt`
drop, firewalld's reverse-path drop): use an IPv4-only policy there. A deny
default then closes IPv6 INPUT, with the existing warning, and SSH over IPv6
cannot be allowed by ManyFW on that host.

### Tests

Unit tests on the captured UFW and firewalld listings (KVM run 47245246082)
and on built iptables-nft and nftables listings: an IPv4 SSH allow with a deny
default plans and passes the live admission and the boot-restore admission; a
shadowed allow, an IPv6 allow on UFW and on firewalld, an unread statement, a
chain at or before -300, no owned table and schema v1 refuse; the live
admission refuses a ruleset changed to conflict; the plan names the manager.
No KVM scenario has run.

### Full reach of this decision

Every plan carries an INPUT default, so the INPUT ownership block also stopped
every v2 FORWARD, OUTPUT and NAT rule on UFW, firewalld and iptables hosts.
Lifting it opens those for all three. Reading `rt` and `hl` additionally lets a
UFW ruleset be fully read, which lifts on such a host the refusals for several
priorities on one hook, repeated priorities (`ip` and `ip6` both at 0
included), the iptables-save metadata limitation, the bare-hook evidence
limits and the live ordering check.

The owner asked for coexistence beside these managers. The coordinator accepted
this wider reach on the auditor's judgement that each lift is sound (an
undecided match is explored both ways and excludes nothing in the NAT collision
search). The owner has not approved the reach separately.

On the captured UFW and firewalld hosts, a FORWARD deny, an OUTPUT deny, a
srcnat entry and a redirect to the open SSH port plan; a FORWARD allow and a
dnat to a forwarded host are refused by the managers' FORWARD policy and
Docker's drops.

A schema v2 FORWARD deny is checked against PREROUTING only, so a foreign
FORWARD chain before ManyFW's could rewrite what the deny matches. A v2 plan
with a FORWARD deny or deny default is therefore refused unless every foreign
`ip`, `ip6` or `inet` base chain on FORWARD has a readable priority strictly
after -300 (`foreign_forward_obstacle`, planner and live admission). Every
FORWARD chain of the captured Docker (both backends), UFW, firewalld and
iptables hosts runs at 0 or later.

### Audit of 431d4dc..7931709 and repairs

One independent source-review audit; no critical or high finding, no path where
the exemption lets a foreign rule undo a ManyFW drop or admits a foreign INPUT
chain at or before -300. The repairs below are not re-audited.

- **M1.** A `set` or `map` statement was read as a no-op, but a dynamic update
  ends the rule when its embedded limit is exceeded or the element cannot be
  added. Each is now an undecided match. No capture in this repository holds
  one.
- **M2.** The warning and the reworded notice above.
- **M3.** The trigger is stated in the notice and the security model; the
  behaviour is unchanged.
- **M4.** The full reach and the FORWARD condition above.
- **L1.** Only the priority condition is new in the live admission.
- **L2.** iptables-legacy INPUT rules get the notice, named
  `iptables-legacy: <table>/INPUT`. A host whose only INPUT rules are legacy
  ones and that has no ManyFW table yet is refused as before
  (`MissingHook { hook: Input }`).
- **L3, L5.** `flush ruleset` and fail2ban, above.

### Open owner decision: boot restore with a shadowed allow

Restoring at boot with a loud warning when the **only** obstacle is a shadowed
allow would always leave the host tighter than not restoring. Unread rulesets,
early chains and forwarding diversions would still refuse. **Resolved by the
[2026-12-25 decision](#owner-decision-2026-12-25-named-sets-and-boot-restore-beside-a-shadowed-allow).**

### 2026-12-24: the listening sockets answer a changed destination address (#67)

Since the amendment above, a `dnat` or redirect that keeps the port and changes
the destination address was always undecided, so moving SSH to another address
needed `--allow-management-change` even with `sshd` on the wildcard.

**Decision.** Dry run and Apply read the listening TCP sockets through the same
socket-diagnostic source as the management detection. An accepted connection
dialled at D:P and translated to address A, port P, is accepted only if one
listening socket serves both: a wildcard of the family on P (`[::]` covers IPv4
only with `IPV6_V6ONLY` read as off), bound to no device, with no other socket
bound to D, A or the wildcard. A socket list without one on A:P is a cut; a
different or device-bound socket, an unreadable list, and a host with a VRF
device stay undecided. A moved port and a redirect with no known input
interface stay undecided.

**Why the same socket.** The socket that answered the management connection on
D:P is the one that will answer on A:P, so nothing has to be proven about which
process owns it, and socket activation (Ubuntu 24.04 `ssh.socket`, held by
`systemd`) works. Accepting any listener on A:P would accept another service
there, and confirmation does not catch that: it proves reachability over
whatever path the operator dials, not that the translated path reaches `sshd`.
**Rejected:** matching the socket owner to the daemon or its service manager.

The sockets are plan-time evidence: the `.connections` sidecar and the
transaction record are unchanged, so a transaction pending across an upgrade
confirms as before. No real kernel has run this.

### 2026-12-24: the audit of 431d4dc..71b8388 (#67, #68)

One independent source-review audit of `431d4dc..71b8388` found no critical or
high defect. Its findings M1–M3 and L1–L5 are repaired. The repairs are **not
re-audited**, and neither the range nor the repairs has KVM evidence.

**Encapsulated routes (the rule of bab0e91).** The live reads of local
addresses and delivery now also read encapsulation: a prefix of an encapsulated
route, or of a nexthop object the record does not expand, is neither local nor
known not to be, and its family's local sources are unknown.

**Decisions.** A changed destination address is not judged on a host with a VRF
device (a held address need not be delivered to from the input interface), and
needs one socket serving both addresses (the note above). `enable` counts a
boot transaction as computed only with systemd's enqueued job and no `Failed to
create <unit>/start`; a signal, cut output or a run that does not end is "could
not run". A cycle through `manyfw-docker-sync` alone is a note, not a blocker:
skipped, it costs `docker:` sources their admission, which fails closed.

**Known limit.** Nexthop objects are not resolved, so under
`net.ipv4.nexthop_compat_mode=0` routes through them stay unresolved, a default
route making every remote client undecided. Reading them with
`RTM_GETNEXTHOP` would lift it; it is not implemented.

### 2026-12-24: the boot restore did not wait for firewalld's rules (#68, #69)

**Defect.** KVM run 51683574382, `firewalld` shard,
`manager_changed_after_apply`: with a confirmed policy and a permanent firewalld
direct rule the analysis cannot read, `status` refused it before the reboot, but
at boot `Started firewalld.service`, `Starting manyfw-restore.service` and
`restored` were logged within one second. The restore had validated a host on
which firewalld's rules did not exist yet. Section 5's
`After=firewalld.service` alone was insufficient: the unit is `Type=dbus`, and
firewalld v2.1.1 `src/firewall/server/server.py` takes its bus name before
`FirewallD()` (`firewalld.py`) runs `fw.start()`, with the main loop starting
only afterwards.

**Fix.** Under systemd, with `firewalld.service` active or activating, the boot
restore reads firewalld's D-Bus `state` before admission, for at most 30 s; a
call made while the rules load is answered after them. No `RUNNING` or `FAILED`
refuses the restore ([contract](../SPECIFICATION.md#cli-contract),
[security model](../SECURITY.md#services-boot-restore-and-status)). `busctl
call ... Properties.Get` rather than `get-property`, because busctl documents
`--timeout` and `--auto-start` for `call` only. Recovery of a pending
transaction is decided before the wait and never waits. OpenRC does not wait.
Not changed: the recovery supervisor's boot rollback (no conflict analysis;
unit not ordered after firewalld), docker-sync (reads no foreign rules) and
`enable` (operator-run; judges recovery storage only).

**Not audited, and no KVM evidence yet.**

### 2026-12-24: the ordering-cycle check reads the running manager's unit paths (#68)

Run 51688354305 (`0a5bf24`, systemd 255) passed, and its artifacts show that
`verify --generators=yes`, added by `f86451e`, did not help: the stock image
with firewalld had an ordering cycle on the boot before and on the boot after
`enable`, and `enable` reported a clean transaction that held the restore.

Cause, from systemd's source. A test run makes temporary generator directories
under `/tmp`. In v255 `manager_run_generators` forks the generators with a
private `/tmp` for the system manager, test run or not
(`src/core/manager.c`, `is_dir("/tmp") > 0` adds `FORK_PRIVATE_TMP`): as root
the units are written where the parent never sees them. v259 adds
`&& !MANAGER_IS_TEST_RUN(m)`. The local reproduction of `f86451e` ran
unprivileged on 259, where the mount namespace cannot be made and the
generators run unsandboxed, so it could not show this.

The check no longer depends on generators run by the test manager. It asks
`systemd-analyze unit-paths` for the search path, which holds
`/run/systemd/generator*` with what PID 1's generators wrote at the
daemon-reload `enable` has just run, and hands it to `verify` as
`SYSTEMD_UNIT_PATH` with no trailing colon. No unit generator runs any more.
Reproduced on 259 with synthetic units: a unit reachable only through a
directory standing for `/run/systemd/generator.early` is absent, and the
boot clean, without that directory in the path; with it the cycle is found.
**Neither root nor systemd 255 has run it.** A computed transaction without the
restore is now a finding of its own, and a restore job deleted as a dependency
of another blocks as one deleted to break a cycle.

### 2026-12-24: a stopping firewalld was taken for an absent one (#68)

A source review of `f86451e` and `89e26b2` found no critical, high or medium
defect. L1: a firewalld `deactivating`, or `inactive` with a start job queued,
read as not part of the boot, so the restore validated beside rules about to
change. The restore now reads `ActiveState` and `Job` together and waits,
within the same 30 s, for a unit that is `deactivating` or has any job pending
to settle. `inactive` or `failed` with no job is still not waited for. L2,
**not repaired**: firewalld is not looked at again after it reported `RUNNING`,
so a restart or reload that begins between that answer and the submission of
the restore's batch is validated against the earlier rules. L3 (the cycle check
and a transaction without the restore) is repaired by the entry above. Run
51688354305 ran the wait of `89e26b2`; these repairs have no KVM evidence and
are not reviewed.

### 2026-12-24: accepted KVM run on `bc0e849` (#67, #68, #69)

KVM [run 51693426249](../TEST-MATRIX.md#run-51693426249-bc0e849-passed) passed
every suite and both evidence gates. It supersedes the statements above that
these had no KVM evidence: one-step Apply beside UFW, firewalld and
netfilter-persistent; the DHCPv6 exchange under a deny default; `docker:`
sources in Docker's native nftables mode, on Debian too; the same-socket rule
for a changed destination address; the wait for firewalld ending in `RUNNING`;
and the ordering-cycle check, which on the stock image with firewalld (systemd
255, as root) reported `restore_ordering_cycle` through `manyfw-restore`.

Still unit evidence only: a firewalld that is stopping, restarting, `FAILED` or
silent; encapsulated routes; netlink dump deadlines; recovery-arm read errors;
and the per-family re-correlation of a dual-stack Docker network.

`bc0e849` had one independent source review: no critical, high or medium
defect and no fail-open path. Its lows, **not repaired** because each would
change code after the accepted run:

- with a boot transaction that lacks the restore, `enable` says so and still
  prints the note of what the restore will check at the next boot;
- a restore job systemd drops for a reason other than a cycle is reported as an
  ordering cycle (the exit status is right, the diagnosis is not);
- a firewalld first seen up with a job pending, then stopped with none, is left
  out rather than refused: it has stopped, so it is loading nothing;
- one with a queued start is described at the deadline as stopping, restarting
  or reloading;
- `unit-paths` computes the default system search path and does not ask PID 1,
  so a manager started with a custom path is not followed.

### 2026-12-25: lows of the accepted run's review repaired (#68)

Of the lows listed under [the accepted KVM run on `bc0e849`](#2026-12-24-accepted-kvm-run-on-bc0e849-67-68-69),
all five are now repaired. **No KVM evidence.** One independent source review
of `c566922..d8ebbb6` found no critical, high or medium defect and no
enforcement fail-open; it confirmed from systemd 255's source that `systemctl
show` prints an empty `Job=` and prints `UnitPath` space-separated, with odd
directories quoted. Its lows are repaired, as below. **Those repairs are not
re-reviewed.**

- A transaction without the restore: the last note no longer says what the
  restore will check, and the note says whether every computed run or only some
  lacked it.
- A restore or supervisor job systemd drops for something other than a cycle's
  deleted job is reported as `restore_job_dropped`, with exit 1, not as an
  ordering cycle.
- A firewalld seen up with a job pending and then stopped refuses, like any unit
  seen up.
- The refusal at the deadline names the `ActiveState` seen and any pending job.
- The cycle check takes its search path from PID 1's `UnitPath` property
  (`systemctl show`), not from `systemd-analyze unit-paths`, which the accepted
  run used. On 259 the two listed the same twelve directories in the same
  order, and `UnitPath` kept one that did not exist. No guest has run it: a
  failure to read it is a check that could not run, which exits 0.

Also: an answer of `systemctl show` without the `Job` line now refuses the
restore (259 prints `Job=` for a unit with none; the review read the same in
255's source); earlier runs' cycle notes are kept beside a blocker; and the
refusal for unread statements gives them as the reason before naming the hooks
left unordered.

Repaired after that review:

- A restore or supervisor job that conflict resolution removes itself
  (`Fixing conflicting jobs ... by deleting job`, with no dependency line) is
  `restore_job_dropped`. The wording is that of 259's library; 255's is not
  checked here.
- A transaction without `manyfw-recovery.service/start` is noted like one
  without the restore. It does not fire for a supervisor already running: on 259
  `verify` installed a start job for all 15 services that were running and
  wanted by a boot target.
- A run that only drops a job keeps its cycles in the notes; cycle notes count
  computed runs; and a later run that cannot be used is named.

### 2026-12-25: accepted KVM run on `5b307e3` (#67, #68, #69)

KVM [run 51720893851](../TEST-MATRIX.md#run-51720893851-5b307e3-passed)
passed every suite and both evidence gates, with the repairs of the previous note
in it. It supersedes "No KVM evidence" there for the `UnitPath` search path and
the required `Job` line, both on systemd 255, and the earlier unit-evidence-only
statements for encapsulated routes and for the per-family re-correlation of a
dual-stack Docker network. `restore_job_dropped`, the note for a missing
supervisor and a firewalld that stops keep unit evidence only.

**fail2ban, measured on Ubuntu 24.04, whose default ban action is `nftables`.**
From the first ban on, Apply refuses any allow of the jailed port, including one
restricted to an address that is not banned, and still does after the unban or
the expiry; `status` reports `conflicts: refused`. With `iptables-multiport` only
an allow that covers the banned address is refused, and only during the ban. The
boot restore restored in both cases, because fail2ban became active about 4 s
after it started: the refusal at boot described above needs its rules to be
loaded first, which was not observed.

**Open owner decision.** Reading the elements of a foreign set would make the
restricted allow and the empty set provable. An allow from anywhere would still
be refused during a ban, which is the shadowed-allow question already open above.
**Both are resolved by the decision below.**

## Owner decision, 2026-12-25: named sets, and boot restore beside a shadowed allow

The owner decided both open questions. Not independently reviewed; no KVM or
real-host evidence yet. It supersedes "A boot restore that refuses restores
nothing" above for a shadowed allow, and "its set is not read element by
element" for the set types below.

### Named sets

**Decision.** A drop, reject, accept or return rule that looks up a foreign
named set is judged by its elements
([rules](../SECURITY.md#foreign-named-sets)). A restricted allow disjoint from
the elements is proven; an empty set matches nothing; an overlap is a definite
conflict that names the set and one element. Apply, the dry run, `status` and
the boot restore share it, and Apply's repeat judges the live elements. No
emitted rule changes.

**Stability.** A set with no timeout that no rule changes is trusted as a named
verdict map is, for an `accept` and a `!=` too, although userspace can edit it
(fail2ban's set has no flags). A set whose elements can expire is read only in a
positive drop or reject, and the whole class passes on to later rules, since an
expired element no longer shields them. A set a rule changes, or `dynamic`, is
undecided: the traffic itself can change it.

**Rejected.** Reading sets only for drops (a `!= @allowed` drop, common in
hand-written rulesets, would stay a conflict while verdict maps are already
trusted); reading sets the packet path fills, as a snapshot (the next packet can
change the answer); interface, concatenated and `ipset` sets (not read by the
key parser).

**Bound and cost.** 4096 entries per set. The network set arithmetic became near
linear. Elements now appear in the plan's foreign ruleset. A ban between plan
and Apply does not invalidate a bundle, which binds ManyFW's own table; one
between Apply's fingerprint and its checkpoint refused before mutation, as any
foreign change does (superseded by the audit repairs below: it is admitted
again).

### Boot restore beside a shadowed allow

**Decision.** At boot only, when every blocking finding is a foreign drop or
reject (a drop policy included; certain or undecided) that reaches what an allow
rule accepts, and every other gate passes, the confirmed policy is restored with
a warning ([contract](../SECURITY.md#services-boot-restore-and-status)). Each
finding carries a typed subject; anything not marked a shadowed allow refuses,
so a new kind of finding refuses by default.

**Why sound.** Those foreign rules only refuse packets, and ManyFW's restored
table only refuses more than no table. A finding whose undecided part is a
rewrite, a jump to an unread chain or an unknown statement is a different
finding and refuses.

**Narrowed beyond the decision.** A policy with NAT entries has no exception:
its redirect or DNAT changes where packets go, which is not only tighter. The
drop of a NAT entry's derived accept refuses too.

**Record and status.** `boot-restore.json` keeps `status: restored`, so an older
reader reads it, and adds `shadowed_allows`. The unit exits 0: a failed unit
would say nothing was restored. `status` keeps showing
`restored_with_shadowed_allows` and what was shadowed for that boot, but it
degrades the report only while the current `conflicts` check is not `clear`:
once the foreign rule is gone the live policy is fully effective, and a check
that cannot be run proves nothing. A later confirmation in place supersedes it.

**Rejected.** A new `status` value (an older binary would not read the record);
a non-zero exit; leaving Apply or `confirm` to warn instead of refuse (not asked,
and at Apply the operator can fix the conflict); refusing only when the shadowed
allow is a management path (management cannot be judged at boot: there is no
connection to judge).

**Named limit.** Restoring can cut a path that refusing would have left: `sshd`
moved after confirmation to a port only the other manager allows, while that
manager drops an allowed port. Lockout protection does not run at boot.

### The audit and its repairs

One independent source audit of `fd48d39..538b56d` found no critical or high
issue and no fail-open in the boot exception. It found one conditional path in
set reading and two availability problems. Repaired, not re-audited, no KVM
evidence:

- **A set userspace can edit proved a deny was not bypassed.** `ip saddr @x
  return` ahead of a redirect admitted a FORWARD deny, and removing the element
  later opened it. In the analysis of a deny, a lookup in a set or named map
  without `constant` never shields. Named verdict maps had the same shape
  before this branch and are covered.
- **Set elements rolled a pending change back.** `confirm` compares a
  whole-ruleset fingerprint, so a fail2ban ban or unban, or a timed element's
  countdown, rolled the change back. Countdowns no longer count. Moved elements
  of foreign sets are admitted again on one capture, before the batch, after it
  and at `confirm`. **Rejected:** excluding set elements from the fingerprint
  without judging them (a ban of the operator's source would be confirmed). A
  fingerprint recorded by an older build still names an unchanged ruleset
  without timed elements; anything else rolls such a transaction back.
- **Large sets cost about 30 million operations for one finding.** The cost is
  bounded, and an evaluation that reads many prefixes counts as more steps of
  the analysis bound. **No `TimeoutStartSec`:** a `oneshot` unit has none, and
  adding one would kill the restore and leave the host without the policy.
- **The boot exception was wider than its text.** It now needs the whole
  foreign ruleset read, and each shadow to stand without a rewrite, an unplaced
  hook or a missing host observation; the finding carries that in its type.
- A rerun in the same boot keeps the record of the shadowed allows; a set that
  counts elements it does not list, and an update of an unnamed set, stay
  undecided.

### The review of the repairs

A focused independent review of the repairs found no new fail-open. Repaired
after it, not re-audited, no KVM evidence of their own:

- **A change during verification was confirmed unjudged** (already so before
  this branch). The post-Apply fingerprint was read again after `verify`, which
  only reads, and compared with nothing. The one taken after the batch stays;
  a later move is admitted again or rolls back, then and at `confirm`.
- **A default-deny host with both families refused every boot restore beside a
  dual-family allow.** The `ip` and `ip6` chains read the same in a finding, and
  merging them lost the shadow. A merged finding keeps each statement and
  whether it stands, so one family's standing drop never covers the other's
  doubt. The text is unchanged.
- **An operator's rollback could report failure after a restore that worked**,
  where set elements had been admitted since the plan. ManyFW's state being
  back at the checkpoint is accepted too.
- **The reason of a refused admission was lost.** It is recorded and printed.
- **Not changed:** reading the ruleset has no time limit. The fingerprint reads
  that precede any admission have none either, and the existing bounded runners
  cut output at sizes a large ruleset exceeds.

### The forecast that always refused

KVM, on both guests: `status` said the next boot restore would refuse, and the
reboot restored. The forecast ran the restore's admission on the running host's
listing, ManyFW's table included, and that admission is for a host without it
(the restore leaves a present table alone before it admits anything), so it
refused every time the table was loaded, and `status` dropped the reason. The
restore was not affected. The forecast now removes ManyFW's table from the
capture, judges it both with the current addresses and with loopback alone, and
keeps the reason. The unit test had faked the admission; it now goes through it.

### A skipped unit can be SSH

KVM run 51732705301 on `e001531`, stock Ubuntu 24.04 cloud image with
firewalld: the boot after `enable` deleted `ssh.socket` among others to break
its cycles, and the guest came up without SSH. The boot before `enable` logged
the cycle with no ManyFW unit (`sysinit.target`, `cloud-init.service`,
networkd, `network-pre.target`, `firewalld.service`, `polkit.service`,
`basic.target`, `sockets.target`). `enable`'s cycle report and note now say
that the skipped unit can be the SSH server or the network.

**The unit's ordering stays.** `Before=network-pre.target` is what leaves no
window without the policy, and `After=` each firewall manager is what keeps a
`flush ruleset` from removing the table and lets the admission read the foreign
rules. Dropping them would not remove the image's cycle. A cycle that ManyFW
closes needs a unit of one of those names ordered after the network
([security model](../SECURITY.md#services-boot-restore-and-status)), and
`enable` reports it.

### Review of `b633745..944450f`

An independent review found no fail-open and nothing critical or high. Repaired
after it, not re-reviewed, no KVM evidence of their own:

- **`status` promised a restore that would not run**, with the restore not
  enabled, blocked by the recovery storage, or deferring to a pending
  transaction. It says so instead, or that it cannot be told.
- **The forecast took away any `inet manyfw` table**, one the restore would
  refuse included. It takes away only the confirmed plan's.
- **One family's proven drop covered the other's doubt** where both are reached
  by one `inet` statement, so the boot restore could restore beside a drop whose
  effect on one family it could not tell. A shadow is now kept per statement and
  family.
- **A readmission that could not capture blamed moved set elements**, and
  `checkpoint` dropped the reason. The reason reads `the changed ruleset was not
  admitted again`, at `checkpoint` too.
- **Documented, not changed:** `recover --rollback` of a record with other
  recovery semantics can be refused while foreign set elements differ
  ([security model](../SECURITY.md#services-boot-restore-and-status)).

### Accepted KVM run on `0aa7b87`

KVM [run 51746310523](../TEST-MATRIX.md#run-51746310523-0aa7b87-passed)
passed every suite and both evidence gates, with everything in this decision and
its repairs in it. It supersedes the "no KVM evidence" statements of this
decision for fail2ban's named set with and without a ban, foreign elements that
move before `confirm`, the boot restore beside a shadowed allow (fail2ban's
table loaded first, a UFW deny, UFW's defaults in both families), its refusal
with an unread statement as well, and the forecast of `status`. Unit evidence
only: the NAT refusal at boot, the `constant` rule for denies, a change during
`verify`, a forecast that cannot be told or a restore that will not run, and one
family's drop beside the other's doubt. The repairs after the third review
remain not re-reviewed. Guests only, no real host.

## Owner decision, 2026-12-25: a foreign change that only restricts

A ban that adds a rule, or a jail's first one, rolled back a pending
transaction. The owner asked for the safest design that does not: a change
proceeds only when **both** all that moved is foreign set elements and objects
that [can only drop or reject](../SPECIFICATION.md#restrict-only-objects),
**and** the live admission passes on that same capture. It is a new fingerprint
format, `restrict-v1:`, so earlier records keep their meaning.

The invariant: every object left out either drops a packet or leaves its
evaluation going as it would without it. A `return` can skip a later `accept`,
so it goes only with a chain that holds nothing else; `goto` skips the rest of
its caller, so it is never left out.

Rejected:

- **Admit any foreign change that passes admission.** Admission reads the state
  it judges, not what moved: an added `accept`, a translation or a removed
  control it does not model would be confirmed unnoticed.
- **Admit every `xt` match, since the verdict is still a drop.** True of the
  packet, but `recent`, `set` and the like keep or edit state. `multiport` is
  what fail2ban needs.
- **Strip any empty or unfamiliar object.** Anything not read exactly stays.

Accepted with it: removing a drop or reject is admitted like removing a set
element, and a set declaration that only such rules read may change.

Not reviewed independently. No KVM evidence yet.

## 2026-12-25: `status` notes an SSH port the confirmed policy closes

`ssh_access` in `status` names the listeners of an SSH port that the confirmed
INPUT policy, with a deny default, blocks for every source in every address
family SSH serves that port in. It reuses #67's cut-listener judgement. A port
reached in one family is not named: with the common IPv4-only allow and sshd on
`0.0.0.0` and `[::]`, SSH works, and Apply and `plan --observe` already warn
about the missing IPv6 allow. It is a note: it changes neither `overall` nor the exit code, because
closing SSH may be deliberate. SSH is told by process (`sshd`, `dropbear`) or,
for a socket only PID 1 holds, by an active `ssh.socket`/`sshd.socket`; port 22
alone is not evidence. It prefers silence to a false note: partial allows count
as allowed, as does a port ManyFW's own NAT brings another to. It also corrects
the named limit of the boot restore beside a shadowed allow, which read as if a
moved `sshd` were reachable until the reboot. No KVM evidence yet.

## 2026-12-25: fourth source review (`944450f..0aa7b87`)

No fail-open and nothing above low. Repaired, not re-reviewed:

- `status` took `systemctl is-enabled` exiting zero for enabled, which
  `enabled-runtime` does too though it is gone after a reboot. It now judges the
  printed state.
- The next-boot line was firm for any pending transaction. It is conditional
  unless a rollback failed.
- The forecast ignored the restore's refusal to run from an executable other
  users could replace. It now judges `/usr/bin/manyfw`.
- Tests of the `checkpoint` error, of one family's doubt about a chain's drop
  policy, and of a forecast beside a `docker:` table with elements.

**Known limit, unchanged:** for one rule with INPUT and FORWARD operations, the
proof that a foreign drop stands is pooled across the two hooks. It concerns
extra drops only.

## 2026-12-25: audit of the restrict-only change (`b39850c`, `e5af99c`)

No fail-open in what the fingerprint leaves out. Repaired, **not re-reviewed**,
no KVM evidence:

- **A change during the batch was never judged** (medium). The post-Apply
  fingerprint was the first listing after it. The checkpoint now holds the
  digests of the foreign objects alone, of a listing that is the plan's state,
  and the post-Apply listing is compared with them: ManyFW's table is left out,
  so its own batch cannot differ. What stays unseen is a change made and undone
  between those two listings, and what the listing omits.
- **A quota's limit was invisible** (medium, predates this work): every `bytes`
  and `packets` was removed. Only counters' values and quotas' `used` are now.
  A record of main or v0.5.0 on a host with a quota no longer matches and rolls
  back; keeping a second canonical form for it was not worth its code.
- `sets-v1:`, which no release and no `main` build wrote, is gone.
- Lows: an unexpected `xt` object panicked; the named-set lookup was quadratic;
  a readmission is now said at `confirm`; `status` and Apply's gate took
  `enabled-runtime` for enabled for the recovery supervisor (predates the
  change); an untrusted `/usr/bin/manyfw` was told only beside a refused
  conflict; `enable` swallowed an unreadable enabled state.
- Documented, not changed: stateful statements after an added drop, and what
  still rolls back (a rule added through firewalld, the first `ipset` ban,
  extensions other than `multiport`).

## 2026-12-25: closing review (`e5af99c..6c60614`)

No fail-open and nothing above low; the ten audit findings are closed.

- Repaired: the `ssh_access` note was hidden by a translation that is not TCP or
  does not bring another port, and by a family the host has only a link-local
  address in.
- Documented, not changed: the comparison listing and the admitted capture are
  separate reads. A ban that comes and goes in step with them can be confirmed
  unjudged. Only drop or reject objects and set elements can differ, so nothing
  opens, and `status` still reports the conflict while the ban is loaded.

## 2026-12-25: accepted KVM run on `3921427`

KVM [run 51796052408](../TEST-MATRIX.md#run-51796052408-3921427-passed)
passed every suite and both evidence gates. It supersedes "no KVM evidence" in
the sections since the run on `0aa7b87` for bans that add rules while a change is
pending (confirmed, or rolled back where they reach an allow), a foreign `accept`
that is still refused, and the note of a closed SSH port. The closing review
covered what those sections call not reviewed; only its own repairs are not
re-reviewed. Unit evidence only: a foreign change during the batch, a quota's
limit, an untrusted executable, and the states `status` says it cannot tell.
Guests only, no real host.

## 2026-12-30: Tailscale and Docker hosts

A real Ubuntu 26.04 host (iptables 1.8.11 nf_tables, nft 1.1.6) running
Tailscale in iptables mode and Docker 29 could not be planned. Offline fixtures
reduced from its capture cover what follows; no KVM run and no real host has.

### Owner decision, 2026-12-30: Tailscale's two `CONNMARK` rules

Exactly these two are admitted, in both families:

```
-A PREROUTING -m conntrack --ctstate RELATED,ESTABLISHED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000
-A OUTPUT -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000
```

The listing hides the arguments, so both views must agree: the
`iptables-save` line, option for option, at the rule's position in a table
that correlates as a whole, and the listed expressions, on the `mangle` base
chain of that hook at priority -150. Such a rule is read as a mark write
(`Statement::Mark`): not a rewrite to refuse, but a later unread match on
that traffic may be decided by it. No dump, no correlation, or any other
argument, predicate, mask, chain, or table refuses as before, and so does
iptables-legacy, which has no listing to correlate.

**Residual.** `--restore-mark` changes the packet mark of established and
related packets before routing. A policy rule that selects on that mark
(`ip rule ... fwmark`) may route them differently from the new packets of the
same connection. The analysis does not follow this: it does not claim that
the routing of established traffic, forwarded traffic included, is unchanged.

### `connmark` is a read match

`-m connmark` is read as an undecided match, like `mark` and the `rt` and
`hl` of 2026-12-24: it changes nothing and never drops by itself. It has the
same reach: a ruleset using it is now fully read where it was not, which
lifts the refusals that follow from an unread ruleset for the planner, Apply,
the dry run, `status`, and the boot restore, foreign INPUT coexistence
(condition 3) included. A drop behind it stays a possible conflict.

### Interface wildcards, and the ingress interface before routing

A trailing `*` in an nft `iifname` or `oifname` match is read as a name
prefix; `\*` is a literal asterisk; any other asterisk, wildcard map keys,
and named `ifname` sets stay unread. Nothing proves that nft escapes a
literal asterisk inside an anonymous set, so there an unescaped `*` is read
either way: a name outside the prefix certainly does not match, a name inside
it is undecided, for `==` and `!=`.

**Owner decision, 2026-12-30.** This narrows a rule recorded above
(interfaces are never disjoint before routing), so that a guard on
`en*`/`eth*` in PREROUTING does not refuse tailnet allows. The rule exists
because a VRF, or an ipvlan device, can take over another device's packets
after PREROUTING. Nothing does that to a `tun`, `wireguard`, or `bridge` link
with no master, so where every interface an allow names is observed to be one
of these, a match on another name before routing is disjoint. A link of
another or unreported kind (a `vrf` among them), one enslaved to another link
(`IFLA_MASTER`: a VRF, a bridge, a bond), or one not observed is compared as
before. The evidence is read with the addresses and routes, at planning,
Apply, `status`, and the boot restore: a tunnel that does not exist yet at
boot proves nothing.

### A published service of a container on several networks

Docker reports every attachment of a container for each port binding and
installs one DNAT, to one of those addresses. Requiring a DNAT to each made
every such publication unattributable. For a publication with two or more
candidate addresses of its family, each on a network of its own, the DNAT now
decides the target: exactly one
candidate must pass the full verification (DNAT shape, ingress exclusion of
that network's bridge, local destination), and no other destination translation
of its protocol and port may lead elsewhere. The other addresses are then not
publications: no rule targets them and nothing is refused for them. Zero, more
than one, another translation, or unreadable evidence keep every address and
the reason (`dnat unverified: ...`), and whatever needs the publication
refuses. The planner, Apply, the dry run, `forward-check` and `status` narrow
over live rules through one function, so a DNAT that moves to another network
is drift. `discover`, `audit` and docker-sync's source sets still list every
attachment.

**Residual.** A publication bound to one specific host address cannot be
verified from the captured evidence, on one network or several, as before. A
schema v2 drop of a publication whose DNAT excludes the target bridge stays
refused, as before.

### Owner decision, 2026-12-30: a bridge zone is not on the locally generated path

Containers on a Docker bridge reach this host's own ports (SSH, a published
port served by Docker's userland proxy) with addresses that change at each
redeploy. A zone of the bridge and its subnet names them without docker-sync,
and was refused for Docker's `nat OUTPUT` translation and the `POSTROUTING`
masquerades. Those act on locally generated traffic only, which arrives on
`lo`. Owner approved: the locally generated path is not analysed for an INPUT
allow only when all of these hold:

- the protocol is TCP (the looped-back copy of a broadcast or multicast
  datagram arrives on the outgoing interface);
- the source is a zone that lists interfaces and subnets of the rule's family;
- every interface is an exact name, not `lo`, observed as a `bridge`, `tun`,
  or `wireguard` link with no master.

Every other allow keeps decision 2: UDP, `cidr:`, a zone without subnets or
with a pattern, a link unobserved, of another kind, or enslaved (a VRF among
them). PREROUTING and INPUT are analysed as before, so a DNAT or drop that
applies to the bridge's traffic still refuses. The evidence is read at
planning, Apply, `status`, and the boot restore.

**Residual.** The zone admits every container of that network, and any it
later gains, not only the ones that need the ports. The bridge is named
`br-<network id>`: a recreated network has another name, and the allow stops
matching until a new plan. At boot the bridge does not exist yet, so the
restore then has no proof: it accepts the allow only while no loaded rule
stands against it on the locally generated path, which is so before Docker
starts.

### Documented limit: a published-service allow is pinned to one address

**Owner decision, 2026-12-30: documented, a follow-up is planned.** An allow
to a `docker:` destination matches the container addresses observed at
planning. After a redeploy or a reboot that gives the container another
address, the published port is **closed** to the allowed sources until a new
plan and Apply. It never opens to another container. `status` and
`forward-check` report the drift; docker-sync repairs `docker:` sources only.

### Documented limit: IPv4 exit-node forwarding

A FORWARD allow from the tailnet to IPv4 public destinations is refused beside
a FORWARD drop policy: Tailscale's `ts-forward` accepts by setting a packet
mark and then matching it, and the analysis follows no mark values. Not
implemented. Accepting `tailscale0` in `DOCKER-USER` is no workaround: it
skips the mark that `ts-postrouting` masquerades on.

### Owner decision, 2026-12-30: host-network containers publish nothing

A container with `network_mode: host` publishes nothing through Docker, so
`HostNetworkRequiresHostDiscovery` no longer makes Docker's observation
incomplete. It is forgiven only when the observation explains it fully: some
container's mode is exactly `host`, no container in the host's namespace has
a publication endpoint or an address, and every container's namespace can be
told (below). A failed inspection or network listing, any other diagnostic or
limitation, or (beside a host-network container) a namespace that cannot be
told still refuses. An observation with no host-network container is judged
as before.

**Whose namespace.** A container is in the host's when its mode is `host`, or
its `container:` chain, followed through every observed container, stopped
ones included, reaches one that is. Its namespace cannot be told when its
mode is unread, or the chain does not resolve, comes back to itself, or
links two containers whose `/proc` namespaces differ. A `docker:` rule, of
either schema and action, is refused when a container of its identity cannot
be told. A replica counts unless it is exited, created, or dead: a paused,
restarting, or unnamed state gets the drop, or the refusal, of a running one.

**Reach.** The one predicate decides it for the planner's Docker gate, the
deny-default closures, the NAT Docker rule, Apply's and the dry run's
revalidations, and the publication checks of `forward-check`, and so of
`status`, which therefore accept this limitation too. docker-sync and
`docker:` sources never counted limitations and are unchanged. A `docker:`
rule naming a container in the host's namespace is still refused as an allow
(2026-12-04), its schema v2 drop stays on INPUT, and schema v1, which plans
no such drop, refuses either action. A plan that reads Docker names these
containers in a notice.

**A `docker:` drop on any path is bound to live Docker.** The INPUT drop of a
host-network container matches no publication, so a redeployment can leave it
covering nothing. Apply's two revalidations and the dry run compare the live
containers for it as for a FORWARD drop. Apply's final check and
`forward-check` also report drift when a replica runs in the host's namespace
and the rule has no INPUT drop, or when a rule with an INPUT operation names
a publication that no operation of it covers; a namespace that cannot be told
is refused, and `forward-check` `unknown`. Confirm, rollback, recovery, and
the boot restore read no Docker for it.

**Residual.** ManyFW maps no listener to these containers. Their ports are
this host's ports: under a deny default they close unless a `host:self` rule
allows them, including ports that were reachable before. A dstnat entry on
such a port is not detected, as for any other host process.


## Owner decision, 2026-12-30: published ports by intent, and Docker bridges created after Apply

**Requirement.** "ManyFW must be simple. If creating a Docker network or
bringing up a new service makes me re-apply or review policies, it is wrong."
With a policy that states intent by zone, no ordinary Docker lifecycle event
may need a policy edit, plan, Apply, or confirm, or make `forward-check`,
`status`, or the boot restore report drift, a conflict, or a refusal. The
contract and what still needs a re-apply are in
[SPECIFICATION](../SPECIFICATION.md#published-ports-and-docker-lifecycle-hostpublished-docker);
the residual risks are in
[SECURITY](../SECURITY.md#published-ports-and-containers-by-name-form).

**`host:published`.** A destination naming HOST ports, whoever serves them
(accepted: any container published there later, and a host program when none
is). `docker:` destinations stay pinned. Per family: an INPUT accept
(`fib daddr type local`, not loopback) and a FORWARD accept (`ct status dnat`,
the original destination not loopback, the original port). The kernel matches
no target: RFC 1918, `br-*`, and `fib` target matches are each unsound (a
container network may use any address) or harmful (they miss a new one). The
target is judged in user space instead: every Docker-shaped DNAT of a
published port is read from the capture and verified without Docker (Apply,
`status`, the boot restore), and `plan --observe`, `apply`,
`apply --dry-run`, and `forward-check` also require each target to be a
running container publishing that port. A DNAT that cannot be verified is
excused nowhere. A foreign translation of the port therefore refuses at Apply
and is drift when added later. `port_scope = "any"` keeps the INPUT half: it
means every host port, and docker-proxy (IPv6 on an IPv4-only network) needs
it.

**A wide `host:self` beside it.** Docker's DNAT of a port N takes a
connection away from `host:self`, which the conflict analysis refuses. It is
excused only when one `host:published` allow covers the same family,
protocol, port N, and all of the wide rule's sources with no FORWARD deny
ahead of it; otherwise the plan is refused and suggests that rule. A `docker:*`
INPUT allow excuses the same verified DNAT.

**Published allows are followed from outside.** The input baseline accepts
`lo` before any rule, so a published INPUT allow is not analysed on the
looped-back path (a masquerade there would make its source unknown). A
published FORWARD allow naming no input interface is analysed without the
ingress interfaces the plan's exemption accepts: Docker's drops on traffic
from an internal or isolated bridge would otherwise refuse every public
source on a host that has one, and creating one would read as drift. Both only
narrow what is analysed to what the allow can decide; the emitted rules and
the sweep for foreign translations are unchanged.

**Loopback destinations.** For a `host:published` INPUT allow, and one whose
interfaces are all exact names other than `lo`, the analysis leaves `127.0.0.0/8` and `::1` out, so a
publication bound to loopback does not force the policy to split its ports.
The emitted rules are unchanged. This needs no `route_localnet` observation:
the removal only changes which translations of an INPUT allow are reported,
never what is accepted. A packet for a loopback address that some rule
translates is translated before ManyFW's chains whatever ManyFW analyses, and
then travels the FORWARD path, where ManyFW's own forward rules and default
decide it (its own sweep); one that is not translated reaches this host, which
the allow says it may. The `host:published` rules match no loopback
destination at all.

**Sources open to the internet** (owner decision, 2026-12-30, after the first
round). `host:published` may be given to `any`, `/0`, a public CIDR, or the
uplink, but only with individually listed ports: no `port_scope = "any"`, no
ranges. Accepted risk: a container, or a host program, that later takes such a
port is public; the plan and Apply name the ports. Routes not observed
completely make an interface-only zone an uplink. A source naming no narrower
address excludes IPv4 `100.64.0.0/10`, as `docker:*` does, or a Tailscale
host's `ts-input` drop would refuse it; such sources never come from the
internet. It is not analysed on the looped-back path, which the `lo`
exemption decides. `any` emits no interface or source match. The FORWARD half
pins the original port and excludes loopback, but the kernel cannot tell there
that the original destination was this host's, so another manager's DNAT of a
published port would pass it; plan and Apply refuse one, `forward-check`
reports one added later. An interface that gains a default route after Apply
on a rule with more than listed ports is refused at Apply and is drift.

**`docker:*`.** A source for any container of this host, `allow` of `tcp` or
`udp` with exact ports, ranges, or `port_scope = "any"` (owner decision; with
a warning that every container then reaches every program listening on the
host's non-loopback addresses) to `host:self` or `host:published`, on INPUT
only,
matched by ingress bridge, without sets, `docker-sync`, or timeouts, never a
loopback destination. On IPv4 it
excludes `100.64.0.0/10`: Tailscale drops those sources arriving on any other
interface, so without the exclusion the allow would be refused on a tailnet
host as dropped for part of its sources.

**Docker bridges created after Apply.** Under a v2 deny default the FORWARD
ingress exemption, and `docker:*`, admit `docker0`, the custom bridge names
Docker lists, and sixteen patterns `br-0*` to `br-f*`, each with
`meta iifkind bridge` (named bridges included); no link index is bound. nft matches only a trailing
`*`, so this is the narrowest form without a set maintained at run time; it
also matches any other bridge named `br-` and one hexadecimal digit. Planning
refuses such a link that is neither Docker's nor named `br-` and 12 hex
digits, and any admitted link carrying a main-table default route;
`forward-check` reports them as drift. Older records (`bridge_links`, no
`docker_bridges`) keep the earlier behaviour until replaced.

**Recovery semantics** `publication-v1+fence-v1+chains-v13`: a `chains-v12`
record is not this build's to restore, so the boot restore refuses it until
one plan, Apply, and confirm. A downgrade needs the new rules removed and an
Apply first.

**Repairs after an independent audit** (no unconditional false admission
found; contract in the specification):

- A deny with a `cidr:`/`zone:` destination that may hold this host's address
  does not stop a published connection, which FORWARD sees translated:
  planning refuses it before a `host:published` allow.
- A `host:published` allow of every address leaves out IPv4 `100.64.0.0/10`;
  a `host:self` allow beside it is covered anyway, with a warning naming the
  ports, so creating a container is never a refusal for that range.
- A nat dump of a host proven to have no iptables (D9's proof) is empty
  everywhere; any other read failure stops the planner as it stops Apply.
- A paused container serves its ports.
- A main-table route shorter than `/8` or `/16`, outside private space, is a
  default route. Other tables are not counted (documented limit).
- The reboot checkpoint requires the loopback exclusions, the CGNAT exclusion
  where the grammar can tell it is due, and listed ports for a source open to
  the internet. An uplink zone reads as any interface zone there; its
  checkpoint rests on the record's digest.
- A check that does not pass is read once more before it is reported; a
  foreign drop or reject of published traffic is judged by `forward-check` as
  by the boot restore (named, not drift).

**Messages.** A missing recovery supervisor now names `sudo manyfw enable`
(`plan --observe` notes it), and `confirm` says that Tailscale SSH is not
recognised as a new connection and that `sudo` with `use_pty` hides the
console.

**Evidence.** Unit and fixture tests with invented captures
(`tailscale_tests.rs`). The KVM scenario
`docker_published_intent_without_reapply` is written and not run; no
independent review yet.
