# Security model

**v0.4.0 adds only the opt-in experimental adapter documented in ADR-0005,**
which that release restricted to disposable isolated QEMU/KVM guests; v0.3.0
and earlier have no privileged enforcement. Owner decision, 2026-12-09: the
product no longer requires a marked disposable guest. Host enforcement is
experimental and opt-in (`--experimental`) on real hosts; see
[Host enforcement on real hosts](#host-enforcement-on-real-hosts).
The ordinary CLI validates local policy and analyzes supplied observation
snapshots. `discover` performs read-only Docker Engine and host-network
collection; it does not inspect or modify firewall state.

Publishing v0.4.0 was not operational authorization. Since the owner
decision of 2026-12-09 an operator may run the experimental enforcement on a
real host; agents and this repository's tests never run it on a development or
WSL host, and nothing here is a claim that this checkout protects a host.

Backend observation is separate from `discover`. Linux firewall listings use
fixed read-only argument vectors (`nft -j list ruleset`, `iptables-save -c`,
`ip6tables-save -c`, and, only when kernel legacy table names are present,
`iptables-legacy-save -c` / `ip6tables-legacy-save -c`, plus `iptables-save
--version` / `ip6tables-save --version` to tell the nf_tables frontend
apart); `/proc/net` legacy table-name reads and the rtnetlink address dump
Apply reads for the conflict analysis are also read-only. No shell is invoked. Missing tools,
permission failures, partial families, and unrecognized active state remain
unknown and block applicability. The one exception (ADR-0007 D9) is a host with
no iptables at all, such as a default Alpine: both save commands are not found,
no legacy table is active and its table-names files are readable or absent, and
the nftables listing holds no xtables expression. That kernel-side evidence
decides. As an additional condition, no iptables binary (`iptables`,
`ip6tables`, their `-nft`, `-legacy`, `-save` and `-restore` names, or a
multi-call binary) is in `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`,
`/usr/local/sbin` or `/usr/local/bin` (so a restricted `PATH` hides no
installation). Then nftables alone is observed. Rules iptables-nft left in the
kernel after an uninstall still block: no dump can give their parameters.
Two limits. FORWARD rules (drop or allow) for published Docker ports are still
refused on such a host, even with Docker's nftables backend, because the
publication's NAT verification and translation search read `iptables-save`.
Legacy `ebtables` and `arptables` rules are not observed, on this host or on one
with iptables (native nftables `arp` and `bridge` rules are in the listing).
Readable iptables-legacy rules are merged into foreign-rule conflict analysis;
the adapter never writes through either iptables frontend.
Chain names and comments alone do not establish ownership or Docker mode.
Conflict analysis follows each planned allow through every foreign base
chain on its packet path (PREROUTING and INPUT for traffic from other hosts;
OUTPUT, POSTROUTING, PREROUTING, and INPUT for locally generated traffic,
which is left out for a `docker:` source allow and for a TCP allow from a zone
with subnets whose interfaces are all `bridge`, `tun`, or `wireguard` links
with no master, since it arrives on `lo`; such a zone admits every container
of a named Docker bridge; owner decision 2026-12-30) in
rule order, through `jump`, `goto`, `return`, and verdict maps, carrying the
allowed traffic and splitting it exactly on the modelled matches; only
literal values and the elements of the
[named sets read below](#foreign-named-sets) are compared (a variable, an
expression, or any other set leaves a match undecided), and a conntrack-state
match in a chain that may run before conntrack is undecided. A drop
some of the traffic reaches refuses the plan; anything the model cannot
decide is followed both ways and makes the finding a possible conflict,
never safety. A statement that can change the packet (NAT, field or mark
rewrites) and that the allowed traffic reaches before ManyFW's chain refuses
the plan, except a source translation for an allow that does not restrict
the source; a rewrite that could turn other traffic into the allowed traffic
refuses the plan when a drop may reach that traffic first, through any
chain of rewrites; a rewrite after ManyFW's chain makes the field unknown
in every chain that may run after it, including chains of equal or unknown
priority; no rule is ever compared against a field's value from before a
rewrite. The exception is Tailscale's two
`CONNMARK` rules, proven word for word from a correlated dump (owner decision
of 2026-12-30): they write only marks. `--restore-mark` changes the packet
mark of established and related packets before routing, so a policy rule on
that mark may route them differently, which is not analysed
([ADR-0007](adr/0007-host-enforcement.md#2026-12-30-tailscale-and-docker-hosts)).
Unknown statements,
unverified xtables extensions, dynamic verdict maps, and a malformed or
inconsistent listing refuse every allow they may affect. In iptables-nft
tables, xtables parameters come from the `iptables-save -c` dump only when
the whole table correlates with the nft listing. Readable iptables-legacy
user chains are followed the same way. The model and its soundness
arguments are in the [nftables-by-default spec](specs/nftables-by-default.md#conflict-analysis-path-model-and-decisions-issue-55).
Two scope decisions were **confirmed by the owner (2026-12-03)**, each one constant in
`crates/manyfw-core/src/backend/paths.rs`: a TCP or UDP allow is analysed
for the `new`, `established`, and `related` packets of the connections it
admits, so a foreign drop of `invalid` or `untracked` packets does not refuse
it (`TRANSPORT_CONNTRACK_SCOPE`; ICMP and ICMPv6 allows are analysed in every
state, since conntrack leaves neighbour discovery untracked and unmatched
errors invalid); and locally generated traffic is analysed only with the
allowed sources among this host's local sources (its addresses, routes
that may deliver locally such as AnyIP, loopback), for each family whose
addresses and routes are completely observed and whose `ip_nonlocal_bind` is
off (Apply reads it live; the host snapshot records it read-only so the
planner applies the same rule, and a snapshot without it leaves the family
unknown; a plan naming such an unknown family is still applicable, since
that family was analysed for every allowed source, owner decision
2026-12-04: only Apply's planner path, which computes the plan itself,
sets aside the planner's own typed local-source advisory for a family a
planned allow uses; a plan converted as given, and every other plan
unknown, any free-text one included, blocks Apply); an unknown family keeps every source and its refusals say why, since a local
process sends from another address only through a non-local bind
(`IP_FREEBIND` needs no privilege); a source rewrite on that path that can
produce an allowed source the host does not hold restores every allowed
source (`LOCAL_ORIGIN_SOURCES_ONLY_LOCAL`).
Host route observations are complete when every route attribute is either
represented or one that no consumer's decision depends on (preferred
source, router preference, cache information, expiry, metrics; owner
decision 2026-12-04, argued per attribute in
[issue-4-host-discovery.md](specs/issue-4-host-discovery.md#route-record-completeness)).
A route through a nexthop object (`RTA_NH_ID`) is accepted only when the
record states the next hop itself (`RTA_OIF`, the kernel's
`net.ipv4.nexthop_compat_mode` expansion) or its type discards or passes on
(`blackhole`, `unreachable`, `prohibit`, `throw`); with compat mode off any
other such route stays partial.
Path-selecting attributes (multipath next hops, nexthop groups included,
encapsulation, source-specific or TOS routes) and unclassified route types
still mark them partial, which blocks every plan except a verified Docker NAT
FORWARD drop.
The refusal names the limitation and the route or dump behind it. An rtnetlink
message that cannot be decoded fails its whole dump (routes, addresses and
links are read off the adapter's own socket, since netlink-proto would drop the
message and report the dump complete).
No plan derives a packet path from routes, and policy-routing rules remain
unobserved (`PolicyRoutingIncomplete`).
The live reads of Apply's repeat, the lockout check, `confirm`, the boot
restore, `status` and `forward-check` use only route types and destinations,
and an encapsulated route (seg6local, ILA) can make this host consume packets
of a prefix that is not `local`. Such a prefix (of a route, of one of its next
hops, or of a nexthop object the record does not expand) is neither local nor
known not to be: a client, `dnat` target or destination network it covers is
undecided, a foreign drop requiring an address in it stays a possible
conflict, and its family's local sources are unknown, as they are to the
planner. **Limit:** an encapsulated default route covers every address. The
planner already refuses every plan there except a verified Docker NAT FORWARD
drop; that one now also needs `--allow-management-change` and `confirm
--console` at the console. The same applies without any encapsulation under
`net.ipv4.nexthop_compat_mode=0`: a route through a nexthop object is then not
expanded and its prefix is unresolved, so with such a default route every
remote client is undecided and no SSH connection can confirm. Nexthop objects
are not resolved.
An interface seen before routing is compared with an allow's only where every
interface the allow names is observed to be a `tun`, `wireguard`, or `bridge`
link with no master, which no VRF or ipvlan device moves traffic onto (owner
decision of 2026-12-30; same ADR section). IPv4 exit-node forwarding through Tailscale
is refused beside a FORWARD drop policy: the analysis follows no mark values.
What remains: a packet is judged within one traversal of the hooks and the
destination route type comes from the local routing table, so re-injection
(veth pairs between VRFs), VRF devices, and local delivery through routes
outside the local table are outside the model; undecided matches (`ct
status`, `fib` reverse-path checks, marks, set lookups, output interfaces,
and the xtables `rt` and `hl` matches) and unread extensions (`recent`,
`hashlimit`) leave a drop behind them a possible conflict, which refuses every
IPv6 allow on a default UFW or firewalld host; without a correlating iptables-nft dump xtables rules are
unknown; an allow that names no destination address (`host:self`) is delivered to this
host, so a foreign drop that requires a destination address outside this
host's deliverable set (its addresses, local, broadcast, anycast and AnyIP
routes, multicast, the limited broadcast; observed completely, per family)
is disjoint from it (Docker's per-container `raw` PREROUTING drops no longer
refuse an SSH allow), while one that can reach that set, a drop with no
destination restriction, or an unknown set still conflicts: the residual is
an address of such a drop that is added to this host later, which makes the
drop apply to host traffic (it only ever drops, never admits, and Apply
analyses the live state again); and planner inputs that carry only
flat rule observations are analysed without rewrites, so destinations,
ports, and interfaces outside INPUT never rule a rule out there, and neither
do sources where an unseen source translation may have run first (OUTPUT,
POSTROUTING, INPUT after priority 100, unplaced hooks). Apply always
analyses the structured live state.
Under schema v1, a FORWARD allow is rejected by pre-mutation validation
even when presented in a stale or crafted plan. Schema v2 (#65 stage 2)
plans FORWARD allows, experimental and only in the
v2 layout (a plan carrying connection state). Pre-mutation validation
admits one only as that layout writes it: a published-service allow
naming its correlated container bridge and its verified translated
target, or a `cidr:`/`zone:` allow naming its destination networks. A v1
plan, or a v2 operation outside that layout, is still rejected. Schema v2
OUTPUT rules (#65 stage 3) are admitted the same way, only from a `host:`
source and only in the v2 layout's own output chain (priority -180,
established/related and `lo` accepted first, no default: output is accepted
unless a rule says otherwise), and only while the live listing a new
Apply binds shows a base chain with a readable priority on the output hook
(recovery and rollback never require it); every OUTPUT rule to a `docker:` destination
is refused (matching a container by address fails open on recreation or
address reuse; use a `cidr:` destination naming the network's subnet).
Conflict analysis follows an OUTPUT allow through OUTPUT and POSTROUTING
for every source a `host:self` rule admits, and refuses an OUTPUT deny,
analysed in every conntrack state, when a foreign statement before
ManyFW's chain (or at its priority) may change the destination its traffic
addressed or, for a `host:local-address:` deny, its source, or, for a
deny naming output interfaces, when a write before, at, or after the chain
may reroute traffic onto them; a deny planned from rules observed without
their statements (a flat projection) is refused, and an OUTPUT allow is
refused by any route-changing write of its traffic on OUTPUT.
Apply prints the OUTPUT warnings to stderr before the transaction starts.
Observed Apply (#65 stage 6; experimental, opt-in):
`plan -f POLICY --observe` and `apply -f POLICY` observe the host themselves.
Because the observation runs `nft --check`, which can load kernel modules,
`plan --observe` has Apply's opt-in: it needs `--experimental` and root,
checked before anything is observed (it is read-only and needs no recovery
supervisor); `plan --input` (offline) stays ungated.
The only process that runs `nft --check` is ManyFW, for two purposes: the
capability probe (a batch that creates one throwaway `inet manyfw_probe_<digits>`
table, never committed; a table of that name already present is refused and
never touched) and `apply --dry-run`'s validation of the change. Neither can
mutate. A hook (INPUT, OUTPUT, prerouting, postrouting) with no foreign base
chain is accepted as the place for ManyFW's chain only on a four-part proof: the
nftables listing fully read with no `ip`, `ip6` or `inet` base chain on it (a
chain with base attributes and no readable hook counts for every hook),
iptables-legacy inactive or readable with none on it, and the probe having
accepted ManyFW's chain there. Apply repeats that same proof on the live capture
it binds, in nftables and in iptables-legacy, and refuses a plan that relied on a
bare hook when a foreign chain has appeared; recovery never repeats it. A failed
iptables frontend dump leaves its family unobserved and blocks plans in it. For
a policy, the review of what Apply is about to do is shown before the
transaction starts.
Schema v2 `[[nat]]` entries (#65 stage 4, IPv4 only) are written only in the
v2 layout's own nat chains of `inet manyfw` (`dstnat` on prerouting at -110,
`srcnat` on postrouting at 90, before Docker's -100 and 100); each `dnat` or
`redirect` derives a filter accept of exactly the connections it translated
(`ct status dnat`, the original destination and ports, the translated
destination and port), after the explicit rules of its chain, so an
explicit deny still wins. Planner and Apply refuse a collision with any
readable foreign translation of the same protocol and port (dstnat) or of an
overlapping match (srcnat), undecidable counting as a collision; a dstnat to
a Docker container address (use Docker's publish); a `dnat` forwarding to
another host while `net.ipv4.ip_forward` is not `1` (read-only: ManyFW never
changes sysctls); a foreign nat chain at or before ManyFW's (prerouting
-110, postrouting 90), even empty; and a plan whose own dstnat may
translate traffic its own INPUT deny, or its own FORWARD deny of the
diverted destination, names (the translation would run before that deny).
A derived accept names the destinations the analysis assumes (a
`host:self` entry's and a redirect's are this host's planned addresses,
rechecked live) and binds ports pair by pair. Apply repeats the Docker
rule (publications of any mechanism, container targets) for every dstnat;
that rule needs Docker observed completely, a gap of unidentified
containers alone excepted (it never reads identities, and their
publications and addresses are still checked; every other gap refuses).
Since the owner decision of 2026-12-09 (#65 stage 6) that exception is
shared by every consumer that reads publications, addresses and networks and
never identities: the planner's Docker gate, Apply's and the dry run's
revalidation, the deny-default closures, the FORWARD targets check, and
`forward-check`. An unidentified container counts there as an anonymous
identity of its own (`container:<id>` in the closures); one that publishes a
host port, protocol and address a FORWARD rule to a published service also
matches refuses the plan, and as drift in `forward-check`. A policy that
consumes no Docker evidence at all (no `docker:` selector, no v2 deny
default, no NAT) is not held back by Docker's identity gaps. Every other gap
(an inspection failure, a malformed container, a temporal inconsistency,
networks not observed) still refuses. Host-network containers are not such a
gap (owner decision, 2026-12-30): they publish nothing through Docker. Their
limitation is accepted only when fully explained: none has a publication
endpoint or an address, and every other container's network mode was read, a
`container:` one naming an observed container. ManyFW maps no listener to
them: their ports are this host's ports under `host:self` and the default, a
`docker:` allow naming one is refused, and a dstnat entry on a port one of
them listens on is not detected (as for any host process).
ManyFW's own translations are exact rewrite events of the conflict analysis.
Schema v2 `docker:` sources (#65 stage 5, ADR-0007 4.6) are allow-only (a
deny or reject would miss a new container address) and never to a `docker:`
destination. Each identity gets an owned PAIR of sets per family in `inet manyfw`
(`docker_src_<digest>_v4_a`/`_v4_b`, `_v6_a`/`_v6_b`, the digest binding
identity, family, and the planned networks with their bridge links), declared
empty by Apply; the rule is emitted twice (once per set of the pair,
identical but for the set) and matches the planned networks' bridges
(`iifname`), their subnets (`saddr`), and the set, so the pair can only
narrow what the reviewed plan admits, and the conflict analysis reads the
subnets and bridges, a superset of every element. `manyfw docker-sync --watch`
is the only writer of the elements: root with a working nft and an executable
other users cannot replace (the check Apply and confirm make), it submits **only `create element` with a timeout** (an add with `NLM_F_EXCL`)
in the owned sets the live, verified table declares (a guard refuses anything
else before nft runs: no `add`, no delete, no flush, no replace), only addresses of the identity's running
containers on the planned networks inside the planned subnets, taken from a
plan of this build's recovery semantics the live table verifies against. It
reads, decides, and writes under the transaction lock (retrying while a
transaction holds it), so it never interleaves with a checkpoint, an apply,
or a rollback. **It never deletes an element, on any path** (owner decision,
2026-12-09): no flush on a stop signal, a reconnect, repeated failures, or
drift, no init stop hook, and no `docker-sync --flush`. When Docker is
unreachable, its event stream breaks, a planned bridge disappears, a planned
network is recreated, or anything else is in doubt, it stops renewing the
addresses concerned and the kernel expires them: every element carries a
timeout of at most 30 s anchored to the Docker observation it came from, in
sets declared `flags timeout` (30 s). It renews an address by creating it in the
other set of its pair (never in a set that holds it). It uses `create`, not
`add`, because a plain `add` of an element a timed set holds updates its
expiry from Linux 6.12 (earlier or later): a `create` of an existing element
fails with `EEXIST` on every kernel and the atomic batch applies nothing. Because it
only creates, nothing it does can remove, update, or shorten an element of a table that is
not ManyFW's after all. The binding, the checkpoint, rollback, the firewall
capture consistency check, and every verification exclude exactly these sets'
elements (one canonical form); a restored checkpoint declares the sets empty.
A host-network container cannot be a
source (no bridge), and an unidentified container keeps blocking a policy
with a `docker:` source (matched by identity: the decision of 2026-12-09
above relaxes it for no other rule than the ones that never read identities).

## Published ports, and containers by name form

Owner decisions, 2026-12-30 (ADR-0007; contract in
[SPECIFICATION](SPECIFICATION.md#published-ports-and-docker-lifecycle-hostpublished-docker)):
a policy states intent, and no Docker lifecycle event needs a re-apply. What
that admits, stated plainly:

- `host:published` admits its source to the named host ports **whoever serves
  them**: any container published there later, docker-proxy, or a host program.
  With `port_scope = "any"` that is every listening host program (loopback
  excluded) from that source. The kernel matches no container: a translation to
  something else is refused at Apply and reported as drift by `forward-check`
  only when someone runs it. The FORWARD half cannot tell that a translated
  connection was addressed to this host, so such a translation also covers
  transit and LAN destinations.
- A public source (`any`, a public CIDR, the uplink) takes listed ports only,
  and those are public whoever serves them now or later.
- The FORWARD default's ingress exemption, and `docker:*`, admit `docker0`,
  Docker's custom bridge names, and **every link of kind `bridge` whose name
  starts `br-` and one hexadecimal digit** (nft wildcards only trail), which is
  wider than Docker's `br-` and 12 hex digits: `br-ex`, `br-cam`, `br-dmz`
  match. Creating one needs root. Planning refuses, and `forward-check`
  reports, such a link that is not Docker's, or any admitted link with a
  main-table default route; between such a link's creation and that report it
  is admitted as a container bridge. Nothing is admitted from any other
  interface.
- Which interface is an uplink is read from the main table only (a `/0`, or a
  route shorter than `/8` or `/16` outside private space). A host whose
  Internet path is in another table alone (policy routing, a VPN's own table)
  is not seen as having an uplink there, so a zone of that interface counts as
  private and takes ranges and `port_scope = "any"`.
- `docker:*` trusts every container, including one added later, for the ports
  it names, whatever source address it sends (Docker grants `CAP_NET_RAW`).
  With every port, a compromised container reaches every program listening on
  the host's non-loopback addresses. IPv4 sources in `100.64.0.0/10` are
  excluded.
- A published port is never admitted to a loopback destination, so a
  publication bound to `127.0.0.1` stays closed to other hosts even with
  `route_localnet`.
- A `zone:` of an exact interface with subnets, or a `cidr:`, as a
  `host:published` source is matched by address, which any uplink can spoof
  when the zone's interface does not bound it.

## Threat boundaries

- Docker socket grants high privilege; use read-only operations where possible and document trust boundary.
- Firewall state may be controlled by Docker, nftables, iptables, UFW, firewalld and panels concurrently. Never flush or rewrite foreign rules.
- Restrict Tailscale traffic using verified ingress interface (and optional peer identity in a future integration), not solely the shared CGNAT range `100.64.0.0/10`.
- IPv4 and IPv6, host-network containers, routed traffic, NAT and proxies must be accounted for.
- An audit finding describes observable policy and potential exposure, not a guaranteed internet reachability test.
- Named limit (pre-existing): an INPUT deny (schema v1, or v2 to a `cidr:` destination this host delivers locally) **and the INPUT deny default** are decided after PREROUTING, on the rewritten connection. A foreign `redirect` (or `dnat` to a local address) of denied traffic to another local port can deliver it to that port's listener, and one to a port the policy allows keeps the original port reachable, from the sources that port is allowed from. A plan warns (`redirected traffic reaches an allowed port: ...`) when a readable one reaches an INPUT allow; it does not refuse. Only schema v2 FORWARD denies to `cidr:`/`zone:` destinations are analysed for, and refused under, such translations; resolve them in their owning tool.
- OUTPUT rules (schema v2) match the destination a local process addressed: traffic this host delivers to itself leaves through `lo` and is never decided by them (a published container port reached on a local address included), a translation after ManyFW's output chain changes where a packet goes but not what a rule matched, and a new deny does not cut established connections (ManyFW never flushes conntrack). An OUTPUT deny that may cut DNS, NTP, or package pulls is a warning, never a refusal; recovery needs no network.
- ManyFW's NAT (schema v2) does not cut existing connections: a rollback or a later Apply removes a translation for new connections only, and a connection already translated keeps its conntrack mapping until it ends (ManyFW never flushes conntrack). A srcnat entry whose match covers this host's own connections (no input interface named; a source of `any` or holding a host address) rewrites their source too, management connections included: a typed plan warning, never a refusal.
- ManyFW's NAT (schema v2) runs first: a foreign translation of the same connection added after Apply in a later chain is shadowed by it (the kernel keeps a connection's first NAT mapping; KVM scenario `v2_nat_first_mapping_wins`); a foreign nat chain added after Apply at or before ManyFW's priority (-110, 90) would take or race the mapping instead. Apply refuses both shapes, but once added later only a later plan or `status` reports them. A derived accept admits only connections ManyFW's dstnat chain translated; NAT of locally generated traffic is out of scope. Overlapping own dstnat entries are refused, because the earlier one diverts part of the later one's traffic.
- **docker-sync holds `CAP_SYS_PTRACE` (owner decision, 2026-12-09):** `manyfw-docker-sync.service` has `CAP_NET_ADMIN` (it writes the owned sets) and `CAP_SYS_PTRACE`, in both `CapabilityBoundingSet` and `AmbientCapabilities`, exactly those two (pinned by `crates/manyfw-cli/tests/packaging_units.rs`). `CAP_SYS_PTRACE` is used only to read `/proc/<pid>/ns/net`, and it is needed for essentially every container, not only those of another uid: the kernel's `ptrace_may_access` (`PTRACE_MODE_READ_FSCREDS`) also refuses a caller whose permitted capabilities are not a superset of the target's, and the capabilities of an ordinary root container (Docker's defaults: `CAP_CHOWN`, `CAP_NET_RAW`, `CAP_SETUID`, ...) are not a subset of `CAP_NET_ADMIN`; a container of another uid or a user namespace is refused for the same reason and for its uid (rootless Docker is not plannable by `docker:` sources anyway). docker-sync never attaches to, signals, or traces a process. The grant is accepted because docker-sync already has Docker API access (root-equivalent: a container can be started with the host's filesystem and namespaces), so the capability widens nothing an attacker who controls docker-sync does not already have; without it essentially every container is a namespace gap and nothing is admitted. The OpenRC service has no capability bounding and runs as root as before.
- `docker:` sources (schema v2) admit by address: from a container's death (or Docker becoming unreachable, or docker-sync stopping) until the last lease that justified its address ends, up to 30 seconds, another container that takes the freed address on a planned network is admitted, and a container on a planned network that spoofs an admitted address (Docker grants `CAP_NET_RAW`) is admitted like any address-based rule; the planned subnets and bridges bound both. Elements are admissions, so their lifetime is enforced by the kernel (audit): the owned set pairs are declared `flags timeout` with a 30-second timeout, and docker-sync creates every element with a lease anchored to the Docker observation it came from (the fixed 30 seconds less the observation's age, rounded up; nothing is created from an observation older than 5 seconds), renewing each address by creating it in the other set of its pair when 12 seconds or fewer remain (checking every 5 seconds), and it never deletes or flushes anything (owner decision, 2026-12-09). **Stated plainly: an admission lasts up to 30 seconds after the last Docker observation that justified it, including after the container died, after Docker became unreachable, and after docker-sync stopped, crashed, or was upgraded; and a container started with an address freed within that window is admitted, because the set matches addresses.** Nothing shortens that window: docker-sync stops renewing what it cannot justify and the kernel expires it, there is no stop hook, and a slow collection or a long wait for the lock never extends a lease (a stale observation creates nothing). Every write passes one validator on a fresh listing: the table carries the ownership marker, each `docker_src_*` set has the owned declaration, the pair is complete and symmetric (each source accept emitted exactly once per set, the twins adjacent, `_a` first), and every rule that mentions a set is a ManyFW `manyfw-rule-v1` INPUT/FORWARD accept that mentions exactly one owned set, once, as a positive same-family source-address match (`ip saddr @set` / `ip6 saddr @set`, never negated, never another field or a nested reference); a drop, a negated or destination match, or anything else refuses with nothing submitted. `--watch` needs root with a working nft, an executable other users cannot replace, and a trusted recovery store (it runs those gates, not Apply's: no recovery supervisor check, and no environment restriction; a failed gate creates and takes no lock and submits nothing). A watcher late by more than the renewal margin (a wedged Docker, a lock held for over about 11 seconds, or a Docker whose collection takes longer than 5 seconds, which admits nobody) can leave a running container unadmitted until its next step: availability, never exposure. **Residual (stated plainly):** the validator reads a listing, and an `nft` batch cannot be bound to the table that was listed: libnftables-json addresses an element by family, table, and set name only (a table or set `handle` is accepted in `delete` of the table or set itself, not of elements), the kernel's batch generation check (`NFNL_BATCH_GENID`) is computed by the `nft` process from its own cache after the listing, so it protects only the interval inside that process, and the table `owner`/`persist` flags bind a table to one long-lived netlink socket, which short-lived `nft` subprocesses are not (and `persist` needs Linux 6.9). If a foreign manager replaces `inet manyfw` between ManyFW's listing under the transaction lock and nft's commit (milliseconds, with the lock held by ManyFW but not by the foreign manager), a same-named set of the replacement that has `flags timeout` can receive one batch of timed `create element`s of addresses ManyFW had decided to admit, but only if it holds none of the batch's addresses (a `create` of an element that exists fails the whole batch with `EEXIST`, so a replacement set holding any address in the batch receives nothing and none of its elements is updated or shortened); what can land changes a foreign policy by those addresses for at most the element timeout (30 seconds, then the kernel removes them) and is not an exposure ManyFW introduces on its own tables, and it is not prevented. A replacement set without `flags timeout` rejects the whole batch (a timed `create` into it is `EINVAL`; the batch is atomic). No foreign element is ever deleted, updated, or shortened by docker-sync: it has no delete, no flush, no `add`, and a `create` changes nothing that exists. The loss when the service is down, or a holder keeps the lock past the timeout, is availability for the allowed containers, never an exposure. A Docker bridge created after planning, a container of another or unresolved identity sharing an admitted container's network namespace, and a network recreated under the same name, subnets, bridge name, and link (its Docker ID differs) are detected at Apply's final admission, at every docker-sync step (the addresses concerned are no longer renewed; the window is at most the 5-second step, bounded by the lease besides), and by `forward-check` (`drifted`); a shared namespace is refused at planning. `forward-check` reports `drifted` while a set holds an address Docker does not justify and `unknown` while a set lacks an address docker-sync would create now (and `drifted` for an element of an owned set with more than 30 seconds left, which only a foreign write can have put there; docker-sync refuses its step for it); docker-sync's own health is `manyfw status`'s (#65 stage 8). docker-sync's own Docker collection is narrower and bounded so the 5-second age bound holds on busy hosts: no firewall-mode probe, only containers that can hold an address are inspected (running, paused, restarting), concurrently (8 at a time) with a 2-second per-call and a 3-second whole-collection bound; any inspection that fails or times out is an evidence gap (nothing is admitted or renewed from that observation), never an absence, and the collection's duration is logged every step with a warning above 3 seconds. A refused batch is logged with nft's own error line and, after repeated refusals, retried with a doubling wait up to 10 seconds. Shared network namespaces are identified exactly, by the inode of each running or paused container's `/proc/<pid>/ns/net` (read as root, with the process checked to still be the container's by cgroup and start time): Docker joins a `container:` target through the target's process, so a sharer stays in a namespace after its target stops, is renamed, or is removed; containers in one namespace are sharers whatever their `HostConfig` says. Anything not settled withholds addresses: a container whose own namespace is unreadable or unverifiable (or a sharer with unknown own namespace whose `container:` target is not a container currently holding a namespace) withholds every identity host-wide, because it may be anywhere; once both ends are identified the grouping is exact, so a sharer with an identified namespace is placed by it whatever its claim says, and a claim the kernel contradicts withholds only the identity's containers in the two namespaces involved (and those whose own is unknown). Only processes Docker reports (each container's `State.Pid`) are read: a non-container process that joined a container's namespace (`nsenter`, `setns`) needs root or `CAP_SYS_ADMIN` and is in the trusted base (root is not treated as an adversary, above). The `/proc` reading needs a root observation: `CAP_SYS_PTRACE` (see the next item) for docker-sync, root for `discover`, `plan --observe` and `forward-check`; a non-root observation carries a namespace gap for every running container, so a `docker:` source is neither applied nor admitted from it (Apply refuses, docker-sync withholds). Residual: a writer with root can put an element with more than 30 seconds left into an owned set; docker-sync then stops renewing until it expires (fail closed) and never deletes or shortens it.
- Container-to-container traffic on one Docker bridge is out of scope and not protected: it reaches ManyFW's chains only when bridge netfilter (`br_netfilter`) presents it to the IP hooks, which ManyFW does not assume (Docker in native nftables mode does not load it). Whatever a v2 rule or the forward exemption does to it there is incidental, never a protection.

### Foreign named sets

A drop, reject, accept, or return rule that looks up a named set is judged by
the set's elements (owner decision, 2026-12-25, ADR-0007), so a fail2ban ban
refuses only the allows it overlaps, and an empty set none. A finding names the
set and one element. Read: `ipv4_addr` and `ipv6_addr` (addresses, prefixes,
ranges), `inet_service` and `inet_proto` sets, flags at most `constant`,
`interval` and `timeout`, a `counter` statement, up to 4096 entries (a range
counts as the prefixes covering it). Undecided, so a possible conflict: a set
any rule of its table adds to, updates or deletes from (the traffic itself can
change it), a `dynamic` set, any other type, flag, statement or key,
concatenations, interface sets, `ipset`, a set that counts elements it does
not list, any set of a table where a rule updates a set it does not name, and a
lookup in a rule that does anything besides decide (a jump, a translation, a
mark). The analysis work is bounded by the elements it reads, not only by the
number of rules.

**A set is a snapshot.** fail2ban's set has no flags, yet userspace adds and
removes elements at any time: a set without a timeout is trusted like a named
verdict map, so an element removed later from a set that an `accept` or a `!=`
relies on, or an element added later to a dropped set, is judged only by the
next `status`, Apply or boot restore. Where elements can expire (a `timeout`
flag, set or element), the set is read only in a positive drop or reject, and
the traffic it matches is still followed past that rule.

**A set never proves a deny.** For a FORWARD or OUTPUT deny, what would shield
a later redirect or rewrite (a `return`, `accept` or `drop` ahead of it) must be
beyond editing: a set or named verdict map without the `constant` flag leaves
the question undecided, so removing one element cannot open a deny unasked.

### Experimental supervisor trust boundary

For the experimental v0.4.0 scope, the operating system's unrestricted root
authority is part of the trusted computing base. A process already possessing
unrestricted root privileges is not treated as an untrusted adversary; this
threat model does not promise protection from hostile root processes. A unique
cryptographic identity for every supervisor invocation is not required. The
absence of that identity is an owner-accepted architectural limitation, not an
unresolved security finding. Do not add per-invocation identity infrastructure
solely to address this accepted boundary.

This acceptance does not weaken non-root authorization or transaction
protection. Apply remains gated on effective root, `--experimental`, an active
explicitly installed recovery supervisor, and the existing durable
transaction/arm protocol. OS-enforced ownership, restrictive file
permissions, process privileges, and applicable service authorization remain
the controls. Transaction identity and recovery-arm binding continue to scope
each transaction; they are not represented as cryptographic supervisor-process
identity.

ManyFW never elevates itself: privilege is always the operator's explicit act
(`sudo manyfw …`). The helper programs it runs (`nft`, `systemctl` or
`rc-service`, the `iptables*-save` readers, `ip`) are found through `PATH`.
The packaged recovery services set that `PATH` to distribution directories
only (`/usr/sbin:/usr/bin:/sbin:/bin`), and the recovery worker acknowledges a
transaction only after its own `nft` runs, so Apply never proceeds on a
transaction the worker could not roll back. For the CLI, root must supply a
trusted `PATH`, such as sudo's default `secure_path`; the executable check
below covers only the `manyfw` binary, and also refuses one on a FUSE
filesystem, because a user process decides the ownership it reports. The KVM
harness widens the service `PATH` through an explicit, test-only drop-in so
its `nft` shim records every batch. A command run without root reports that first, before any
environment refusal, and says how to obtain it. Root must not run a ManyFW
that an unprivileged user could replace, such as a `~/.local/bin` install run
through sudo. Apply, `apply --dry-run`, and confirm therefore refuse unless the
running executable and every directory from its parent up to `/` are
root-owned and not writable by group or others (no sticky-bit exception); the
installer's default system install produces such a copy in `/usr/bin`. Recovery
(`recover --watch`, `recover --rollback`) and the read-only root commands
(`bind`, `plan --bind`, `forward-check`) only print a warning in that
situation, so a rollback is never withheld. This is setup hygiene: it prevents
establishing a privileged workflow on a replaceable binary. It is not a
defence against an executable that was already tampered with, which would not
check itself.

An authorized root operator may invoke `recover --rollback` while the recovery
supervisor is inactive. That path still requires root,
prepares/validates protected recovery storage, serializes transaction access,
verifies transaction/checkpoint integrity and ownership/fingerprint guards,
restores only ManyFW-owned resources, and verifies the resulting state. This
manual recovery path does not replace independent supervisor recovery: Apply
still requires the active supervisor, and unattended interrupted-Apply,
timeout, and reboot recovery retain their existing supervisor requirements.

## Remote-management lockout protection

ADR-0007 §2. A session the new rules would cut may survive on its established
connection, so confirming from it would end the automatic rollback while every
new connection is refused. Under schema v2 it survives (`ct state
established,related` is accepted first). Under schema v1 only what the deny
default alone would cut survives: the explicit INPUT rules are emitted before
that accept, so an explicit deny also stalls the running session. Three
read-only checks close the lockout:

- **Detection.** The *management connection* is the inbound TCP connection held
  by the nearest process among the command and its ancestors below `init`:
  `/proc/<pid>/fd` socket inodes matched against a `sock_diag` dump of
  non-listening sockets whose local port has a listener. All inbound sockets of
  that process count. IPv4-mapped IPv6 tuples are IPv4. An unreadable `/proc`
  entry of the command or an ancestor, or a failed dump, is an error, not "no
  connection"; a held socket the dump does not list is not seen.
- **Before any change**, the dry run and Apply simulate a *new* connection with
  the same client address, local address and port against the planned owned
  chains (ManyFW's `dstnat` first, then INPUT: first match, then the family
  default). A drop, reject, forward to another host, or anything the plan does
  not decide (an ambiguous input interface it matches on, a `docker:` source
  set, a translation to another port, or to another address unless one socket
  serves both, below) refuses, and nothing is changed. A
  management connection that is a **local hop** (below) is undecided too.
  `--allow-management-change` skips this check only. With no management
  connection, a plan that drops new connections from every source to an SSH
  listener (port 22, or one of `sshd`/`dropbear`) is a warning, per IP family;
  a `[::]` listener is judged for both.
- **At confirmation.** Right after the batch commits, under the transaction
  lock, Apply stores every non-listening TCP 4-tuple (`SYN_RECV` included),
  and the management connections detected before the change, in the root-only
  `<transaction>.connections` sidecar, whose digest the transaction record
  holds. `manyfw confirm` refuses, under that lock, unless the management
  connection is absent from it and is not a local hop; or there is no
  management connection, `--console` is given, and the controlling terminal is
  a console device (`/dev/ttyN`, `/dev/ttyS*`, `/dev/ttyAMA*`, `/dev/hvc*`).
  `--console` refuses when a management connection is detected. The deadline is
  checked again after this. The sidecar is removed once the transaction is
  confirmed, rolled back or failed (best effort; a failure is a warning) and
  kept while it is pending or its rollback failed.
- **Local hops.** A management connection whose client is a loopback address,
  an address this host holds or one a local route delivers to it (AnyIP)
  (IPv4, IPv6, IPv4-mapped) does not prove the
  remote path: `ssh localhost`, a forward over an older `ControlMaster` or a
  relay agent on this host opens a *new* such connection over an *old* network
  path. `confirm` refuses it, and Apply treats it as undecided. **If you reach
  `sshd` only through a tunnel or relay agent on this host**, Apply needs
  `--allow-management-change` and you confirm at the physical or serial console
  with `--console`; without console access the change rolls back.

Every failure is closed: if the snapshot cannot be taken or stored, Apply rolls
the change back at once; a missing, altered or unreadable sidecar (also a
transaction an earlier build started) or failed detection refuses the
confirmation, and the deadline rolls the change back. A refused confirmation
changes nothing, so it can be repeated from another connection within the
deadline.

What this does **not** cover:

- **Another manager's rules.** The simulation judges ManyFW's own chains. Beside
  another manager's INPUT chain it says nothing about that manager's verdict: a
  drop there is refused by the conflict analysis only for traffic the policy
  allows. The backstop is the confirmation over a new connection and the
  deadline rollback.
- **Relays with their own address.** The check sees the socket an ancestor
  process holds, not the path behind it. A relay in a container or another
  network namespace on this host, or on another machine (a jump host, a VPN
  gateway), presents an address this host does not hold; a new connection from
  it over an old path is accepted.
- **Other network namespaces.** A session socket in another network namespace
  than the command's is not in the dump and reads as no connection: no
  pre-mutation check, and `confirm` refuses without `--console`.
- **Hairpin NAT.** A connection from this host to a public address that only
  an upstream NAT holds (a cloud elastic IP, a home router) can come back with
  an address this host neither holds nor routes locally. It is not recognised
  as a local hop.
- **Unreadable local routes.** When the addresses or routes of the client's
  family cannot be read (a netlink dump of links, addresses or routes that the
  kernel marks interrupted by a concurrent change, `NLM_F_DUMP_INTR`, three
  times in a row included), Apply treats the connection as undecided and `confirm`
  refuses. A `local` route in any table counts, so a TPROXY setup with
  `local default` makes every client of that family a local hop.
- **A kernel that does not answer a dump.** Each rtnetlink or socket-diagnostic
  dump waits at most 5 s for a reply and 10 s in all, its attempts together,
  then is a failure, never a partial result reported complete; a command that
  reads several dumps can wait for each in turn, with the transaction lock held
  in Apply and the boot restore. A table too large to read in 10 s fails the
  same way. **Limit:** the bound is on waiting for a reply; a system call
  blocked inside the kernel is not interrupted.
- **Translated ports and addresses.** The simulation dials the address and port
  the socket has on this host, which are those after any translation on the way
  in; the ones the client dialled are not recovered (conntrack is not read). A
  client that reaches `sshd` through a redirect or `dnat` from another port or
  address is judged on the translated one. So a plan that **removes or changes
  the translation the running connection came through** can pass the check
  while a new connection to the dialled address or port no longer reaches
  `sshd`. Only confirming from a new connection to that dialled address and
  port catches that: it cannot be opened, and the change rolls back at the
  deadline.
- **What NAT translates.** The derived accept of a `dnat` or `redirect` matches
  `ct status dnat`, which the kernel sets only when the translation changes the
  tuple (`nf_nat_setup_info`). The simulation counts the accept only then: a
  kept-port translation of a connection already addressed to its target is
  judged by the explicit rules and the default. A translation that keeps the
  port and changes the destination address is counted as accepted only if, as
  well, **one listening socket serves both addresses**: a wildcard socket of
  that family on the port (`[::]` serves IPv4 only with `IPV6_V6ONLY` read as
  off), not bound to a network device, with no other socket bound to either
  address or to the wildcard. Whatever answers the connection now then answers
  the translated one, whichever process holds it (a socket-activated `sshd`'s
  is held by `systemd`). A socket of its own on the new address may be another
  service, so it is undecided, as are an unreadable socket dump and only
  device-bound sockets on the new address; none listed there is a cut. This
  matters because confirming proves only the path the operator dials, not that
  the translated path reaches `sshd`. The sockets are read at dry run and
  Apply, not stored or checked again; a socket dump that changes while it is
  read is not marked, and steering by `sk_lookup`, `TPROXY` or a `SO_REUSEPORT`
  program is not read. On a host with a VRF device, or whose links are not all read,
  a changed address is never counted as accepted: an address held in another
  VRF is not delivered to from the input interface, and VRF is outside the
  model. A redirect's target is
  taken to be the first IPv4 address the netlink dump lists for the input
  interface (`nf_nat_redirect_ipv4`), which drops the packet when that
  interface has none; with the interface unknown, a redirected connection is
  never counted as accepted. These rules come from reading the kernel source.
  In KVM run [51643647738](TEST-MATRIX.md#run-51643647738-c95d87d-passed) on `c95d87d` the `nat` scenarios compared the
  simulation with real new connections (redirects that keep and move the port,
  `dnat` to another address, a multi-homed guest, a schema v1 pair); an input
  interface without an IPv4 address and an unknown input interface have not run
  on a real kernel.
- **Paths without an inbound TCP socket** (mosh, a cloud provider's session
  agent, Tailscale SSH) and commands run from `tmux`, `screen`, `nohup`, a
  service or automation that no longer descends from the connection: there is
  **no pre-mutation check** for them, only the listener warning. Confirm from a
  new SSH connection or the console.
- `--console` trusts the controlling terminal. A console session opened before
  Apply can confirm, and root can satisfy it deliberately from a remote session
  by detaching a command onto a virtual terminal (`openvt`). `sudo` with
  `use_pty` runs the command on a pseudo-terminal and is refused: log in as
  root on the console.
- The simulation takes the interface holding the destination address as the
  input interface; asymmetric or policy routing can deliver elsewhere. Foreign
  rules are not simulated (the conflict analysis governs them), and a new
  connection that works proves the path for that client only.
- Root can rewrite the record and its sidecar; this protects an operator from
  a mistake, not the host from root.
- Unit tests run on injected `/proc`, `sock_diag` and terminal data. Real-kernel
  evidence is KVM run [51643647738](TEST-MATRIX.md#run-51643647738-c95d87d-passed) on `c95d87d`
  ([#69](https://github.com/psousaj/manyfw/issues/69)), in disposable guests
  only, not on a real host.
- **Audit history** (independent reviews of source only). #67, #68 and the
  Docker re-correlation each had an audit; the one of #67 found no critical or
  high defect in the first implementation. The repairs were re-audited: those
  of #67 and #68 at d86cef5, then 32d9f95, 7009706 and 8f0795a (no re-audit of
  the re-correlation repairs is recorded). 6c9a100,
  ce51cc5 and 382ba02 had a final audit that found no fail-open path. The
  repairs of that final audit (c95d87d) ran in the accepted KVM run; they and
  the re-correlation repairs then had one independent audit, which found no
  fail-open path. The repairs made from that one (per-family subnet
  comparison, unrecorded and refused re-correlations, recovery arm read errors)
  are **not re-audited**; the subnet comparison has KVM evidence (run
  51720893851), the rest unit evidence only. One independent audit of
  431d4dc..71b8388 (the ordering-cycle check, encapsulated routes, listening
  sockets and dump deadlines, as they then were) found no critical or high
  defect; its findings M1–M3 and L1–L5 are repaired. Those repairs were **not
  re-audited** then. f86451e (generators in the cycle check) and 89e26b2 (the
  wait for firewalld) then had one independent source review: no critical, high
  or medium defect; of its lows, L1 (a stopping or restarting firewalld read as
  absent) and L3 (a boot transaction without the restore) are repaired, and L2
  (no second look at firewalld after it reported) is recorded. KVM run
  51688354305 then showed the reviewed cycle check finding nothing. bc0e849 (the
  cycle check over the system unit paths, and the repair of L1) had one
  independent source review: no critical, high or medium defect, no fail-open
  path; its lows are recorded in ADR-0007. It ran in the accepted KVM
  [run 51693426249](TEST-MATRIX.md#run-51693426249-bc0e849-passed). Of the
  repairs above that run exercised the listening-socket rule and the cycle
  check, and run 51720893851 encapsulated routes; dump deadlines have unit
  evidence only. The
  lows recorded for bc0e849 were repaired afterwards (ADR-0007, 2026-12-25).
  One independent source review of c566922..d8ebbb6 found no critical, high or
  medium defect and no enforcement fail-open; its lows are repaired too, and
  **those repairs are not re-reviewed**. The changes
  since bc0e849 ran in the accepted KVM [run 51720893851](TEST-MATRIX.md#run-51720893851-5b307e3-passed),
  which exercised the `UnitPath` search path and the required `Job` line, not
  `restore_job_dropped` or a firewalld that stops. The reading of foreign named
  sets and the boot restore beside a shadowed allow (ADR-0007, 2026-12-25) had
  three independent source reviews: no critical or high finding. Repairing the
  third's showed that the exception could restore beside a drop still in doubt
  for one address family. The findings are repaired or recorded. Later work and
  repairs had a fourth review, an audit and a closing review (below). All of it ran in
  the accepted KVM [run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed).

## Host enforcement on real hosts

**Owner decision, 2026-12-09.** Nothing in the product requires a marked
disposable KVM guest any more: the `/etc/manyfw-disposable-vm` marker, the KVM
CPU check and the systemd units' `ConditionPathExists` are gone, for Apply
(bundle and policy), `apply --dry-run`, `plan --observe`, `confirm`, recovery
and `recover --rollback`, `docker-sync` and `forward-check`. Host enforcement
is experimental and opt-in: `--experimental` stays on `apply` and
`plan --observe`, and what protected the guest case is unchanged: root (ManyFW
never elevates itself), a root-owned executable others cannot replace, an
enabled (not merely `enabled-runtime`) and active recovery supervisor, the transaction lock, the one-time
confirmation token with its deadline and **automatic rollback** (including
after a crash, lost SSH or reboot), the owned-state binding, the live
conflict analysis and admission checks, and the recovery semantics. The
confirmation deadline with automatic rollback is the lockout protection.
`confirm` refuses a confirmation over a connection it can tell was already open
or is a local hop; what it cannot tell is listed in
[Remote-management lockout protection](#remote-management-lockout-protection).

A deny default closes INPUT for **both** IPv4 and IPv6 whatever the families
of the policy's rules (owner decision, 2026-12-09): an IPv4-only policy cuts
IPv6, including an SSH session over IPv6. ManyFW warns when the plan has no
IPv6 INPUT allow and the host has IPv6 addresses ("IPv6 INPUT is closed by the
deny default; add an IPv6 rule for SSH if you reach this host over IPv6"); add
an IPv6 rule for the management path before applying. The IPv6 INPUT baseline
of a deny default is established/related, loopback, ICMPv6 neighbour discovery
and router advertisements, and **DHCPv6 server replies** (`ip6 saddr fe80::/10
udp sport 547 udp dport 546`, owner decision 2026-12-09, as firewalld's
`dhcpv6-client`): a host that takes its IPv6 address by DHCPv6 keeps it. That
accept admits packets from any link-local source to the client port, nothing
else (no other port, no global source), including on-link containers on a Docker
bridge; it runs before the policy's own rules, so like the ICMPv6 exceptions it
overrides an explicit deny of UDP 546 from link-local sources.

Residual risks, stated plainly. It is experimental software on a machine you
may care about:
- **Lockout protection is narrow.** It judges the connection this command runs
  over and ManyFW's own chains, nothing else; its limits are listed in
  [Remote-management lockout protection](#remote-management-lockout-protection).
- **One-step Apply beside another manager's INPUT chain** (UFW, firewalld,
  iptables-nft or your own ruleset; owner decision, 2026-12-24, ADR-0007). KVM
  [run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed) ran it beside UFW,
  firewalld, netfilter-persistent, AlmaLinux's iptables units and fail2ban, in
  guests only. One independent
  source-review audit of
  `431d4dc..7931709` found no fail-open path in the exemption; its findings are
  repaired or recorded in ADR-0007, and the repairs are not re-audited. ManyFW
  writes only its own table: that manager's rules stay, both sets apply, and a
  ManyFW deny default closes the ports the manager allows and the policy does
  not, except those the manager redirects to an allowed port (named limit,
  above). The plan says so and names the manager (a hint read from table and
  chain names, never an ownership decision). Such a plan applies only when all
  of these hold, and is refused with nothing changed otherwise
  ([preconditions](SPECIFICATION.md#cli-contract)):
  - the policy is `version = 2` and ManyFW's own table is established;
  - every statement of the whole foreign ruleset is read, in every family and
    hook (`ufw limit`, which uses `recent`, is not, nor are `queue`, `tproxy`
    or `synproxy`; an nftables `set` or `map` update is undecided, so what
    follows it in a rule is never assumed to run);
  - every foreign base chain on INPUT runs after ManyFW's priority (-300), and,
    for a FORWARD deny or deny default, every one on FORWARD too;
  - the conflict analysis proves every allow past those chains. On a default
    UFW or firewalld host no IPv6 allow can be proven: use an IPv4-only policy,
    whose deny default also closes IPv6 INPUT, SSH over IPv6 included.

  Safety there rests on that analysis and its repeat on the live ruleset at
  Apply, the confirmation over a new connection, and the deadline rollback.
- **A ban while a change waits for `confirm` is judged, not rolled back** (owner
  decision, 2026-12-25, [ADR-0007](adr/0007-host-enforcement.md)). Between
  Apply's fingerprint and `confirm`, a change proceeds only when both hold: all
  that moved is the elements of foreign sets (never of maps) and foreign objects
  that [can only drop or reject](SPECIFICATION.md#restrict-only-objects), and
  the live admission passes on that same capture. A ban that reaches an allow
  ends the change; so does every other change, an added `accept`, a translation,
  a mark, a `log`, a policy, ManyFW's own table and a `flush ruleset` included.
  A timed element's countdown is never a change. What this means:
  - an unban, and any other removal of a drop or reject, is admitted the same
    way: it loosens the other manager's rules, never ManyFW's policy;
  - a dropped packet never reaches what would have counted it: a drop added
    ahead of a rule that records addresses changes what that rule learns from
    then on, a later foreign block included, and one ahead of a `limit`,
    `quota`, `ct count` or `numgen` statement changes what those later decide,
    so another packet may be accepted that was not before;
  - an `iptables-nft` rule is listed with its extensions by name only. One whose
    only extension is `multiport` (fail2ban's `iptables-multiport`) is admitted;
    any other (`-m comment`, `recent`, `set` for `ipset`, a `LOG` target) rolls
    the change back, as does an `nft` that lists an extension without its name;
  - so these still roll back: a ban that adds a rule through firewalld (its
    table holds `nat` chains, so nothing of it is left out; elements added to
    one of its existing sets are elements), the first ban of an `ipset`-based
    action (it adds an `-m set` rule), and any `iptables` extension other than
    `multiport`;
  - the fingerprint does not cover `ipset` contents, iptables-legacy tables, or
    the options of an opaque xt match or target, so a change to those alone goes
    unnoticed between Apply and `confirm`;
  - recovery of an Apply that was interrupted before its post-Apply fingerprint
    was stored still refuses when anything foreign moved, a ban included.

  A foreign change that lands while the batch runs is judged the same way, from
  the foreign objects alone before and after it; one made and undone between two
  listings is not seen. The compared listing and the capture that is admitted
  again are separate reads, so a ban that comes and goes in step with them can
  be confirmed without having been judged. Only drop or reject objects and set
  elements can differ that way, so nothing opens, and `status` still reports the
  conflict while such a ban is loaded.

  A pending transaction is meant to be finished by the build that started it. An
  older build does not read `restrict-v1:`: its `confirm` rolls such a
  transaction back and its Apply refuses such a bundle before any change. A
  record of main or v0.5.0 holds the whole ruleset's fingerprint, and this build
  compares it only with the unchanged ruleset; where a quota is listed the two
  builds no longer agree on that form, so it rolls back.
- **That manager's rules can change after Apply, and nothing watches them.**
  `manyfw status` (`conflicts`), the next Apply and the next boot restore
  re-run the checks above, so run `manyfw status` after changing that manager.
  A new drop or reject of allowed traffic (`ufw insert 1 deny from
  <address>`, a fail2ban ban of a source an allow names) makes `status` report
  a conflict and the next Apply refuse; the
  [boot restore](#services-boot-restore-and-status) restores beside it with a
  warning. A change the analysis cannot read, or one that could rewrite or
  divert allowed traffic, still makes the boot restore refuse the whole
  policy, and the host then has the manager's rules only: ports it allows that
  ManyFW closed are open again, as are Docker-published ports only ManyFW's
  FORWARD default closed. Restarting an `nftables.service` whose configuration
  starts with `flush ruleset` deletes ManyFW's table.
- A plan that drops your management path is in force from the start of the
  transaction until it rolls back (the deadline, at most 300 s) or, once
  confirmed, until you remove it. Keep console access for remote hosts and do not
  stop the recovery supervisor while a transaction is pending.
- **A confirmed policy lives in the kernel only and disappears at reboot.** It
  returns only through the `manyfw-restore` service that `manyfw enable`
  installs (below). A reboot while a transaction is pending restores the
  checkpoint (the state before Apply), as documented under recovery.
- The conflict analysis refuses what it cannot prove safe, but it assumes one
  traversal of the hooks and local delivery through the local routing table; it
  does not model VRF, re-injected traffic, cloud security groups or upstream
  NAT, and an allow is only as good as the other managers let it be.
- Evidence is from disposable KVM guests, not from a real VPS or provider host.
  KVM [run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed) on `3921427`
  passed every suite, all six production-recovery shards and all fifteen
  `vps-host` shards (#67, #68, #69). Its DHCPv6 exchange under a deny default ran
  on a test link inside the guest. Real hosts differ (other distributions, managers,
  kernels, Docker versions). v0.5.0 published host enforcement; the lockout
  protection (#67), boot restore with `enable`/`disable`/`status` (#68) and the
  VPS-like suite (#69) came with v0.6.0.
- The refusals of ADR-0007 §1.1 for a Docker container or a non-initial network
  namespace went away with host authorization: ManyFW assumes it runs in the
  host's initial network namespace, as root, on the host it observes. Run inside a
  container or another namespace it would observe and write that namespace's
  tables only, and nothing checks it.
- Rollback restores ManyFW's own table to its checkpoint; it cannot undo what a
  foreign manager did meanwhile, and connections established under a
  temporary rule are not reset.
- Agents and this repository's tests never run Apply, `plan --observe`,
  `docker-sync` or any firewall or Docker command on a development or WSL
  host; operators run them on their own hosts.


## Services, boot restore and status

`manyfw enable` is the only command that installs services. It needs root, the
root-owned executable at `/usr/bin/manyfw` (the path the units run), a running
systemd or OpenRC, and no pending transaction. It writes the unit files built
into the binary, overwriting only files that carry ManyFW's marker line or are
ManyFW's earlier hand-installed units. It enables, restarts and verifies
`manyfw-recovery` and, when needed, `manyfw-docker-sync` (looking again over
the following two seconds, so that a worker that crashes on start is not
reported active); `manyfw-restore` it only enables, and verifies that it is
enabled. **`enable` never creates,
replaces or deletes `inet manyfw`**: starting the restore would load a stored
plan into a running host with no confirmation deadline and no rollback, which is
the lockout the deadline exists to prevent. Any failure is reported and nothing
is claimed enabled. `enable` holds the transaction lock from its pending check
until its services are verified, releasing it before the read-only
ordering-cycle check; the supervisor it restarts takes that lock without waiting and tries
again later, and whatever does wait for it (`confirm`, Apply's start, `enable`,
`disable`, the boot restore) gives up after a bounded time, so none of them can
deadlock on it. Neither service manager gives up restarting that supervisor,
which holds the only deadline rollback (`StartLimitIntervalSec=0`; OpenRC
`respawn_max=0`), and a recovery arm it cannot read or parse is handled for its
own transaction only, while the others are still served. A malformed one rolls
back (or aborts) it at once. A read error may pass, so the arm is read again
and the transaction is rolled back at its confirmation deadline, never later
(if the clock cannot be read either: at the deadline's wall-clock time, or
after the error has lasted the whole window). A rollback failure whose arm
cannot be used is reported once, with
`manyfw recover --rollback <transaction>`, and is not retried while the arm
stays so. An acknowledgement that cannot be written is tried again on later
passes and does not stop them. `enable` rewrites the unit files it installed, so an upgraded host gets
a changed unit when it runs `enable` again. When the recovery storage already
shows that the next boot's restore will refuse, `enable` still installs and
enables the units, but reports `enabled_restore_blocked` with a named
`restore_blocker` and its remedy, and exits 1; `status` reports the same and is
not healthy. Both run the boot restore's own storage checks, writing nothing, so
they cannot drift from it. The three judge a record file's mode alike: one that
others can only read is used (`status` names it, and it is tightened to 0600
later); one that others can write is refused. Every command that writes, and the
supervisor's pass, tightens either to 0600 as it reads it (`enable` before its
storage check), so `status` and the boot restore report that refusal only while
nothing has. The barrier against other users is the root-owned `0700` recovery
directories, which all of them require
([blocker states](SPECIFICATION.md#cli-contract), [upgrading from
v0.5.0](#upgrading-from-v050)). What the restore decides from the running host
(nft, the live table, admission) is not predicted. `manyfw disable` refuses
while a transaction is pending or in `rollback_failure`, holds the transaction
lock (waiting about ten seconds for it), stops and disables ManyFW's services, deletes only the verified marked
`inet manyfw` table by its kernel handle, and removes only marked unit files. It
keeps `/var/lib/manyfw`. There is no `--experimental` on either: the opt-in was
Apply's, and both act only on a policy an operator already confirmed.

**Transactions that never mutated.** `Preflight` and `Checkpoint` are recorded
before the recovery request is armed, and nothing is submitted to nft before
`Applying` is recorded. A live Apply holds the transaction lock throughout, so a
record in one of those two states whose lock is free belongs to a dead Apply:
the recovery supervisor, the boot restore, `enable` and `disable` record it as
`failure` ("recovered before mutation") and it blocks nothing. Every later state
may have mutated and stays on the recovery path.

**Which policy is "latest confirmed".** `confirm`, under the transaction lock,
stamps the record with the next confirmation sequence number, bound to its ID,
checkpoint and post-Apply fingerprint; no clock or file time takes part, so a
stepped clock or a restored backup changes nothing. Records confirmed by earlier
builds have no number. One such record alone is usable; a numbered confirmation
is newer than the unnumbered ones that existed when it was made. Anything else
(several unnumbered records and nothing newer, an unnumbered one that appeared
afterwards, as after a downgrade, a repeated or altered number) is refused by the
boot restore, `status` and `forward-check`, until a policy is applied and
confirmed again. A new confirmation names, inside its bound stamp, every
confirmed record that then had no number or a damaged one (altered, unreadable
or doubled): they were confirmed before it, so it supersedes them, and `status`
and the boot restore report the damaged ones. A damaged record that no valid
stamp names could be the newest and is still refused. A stamped record that is
no longer `confirmed` (the digest does not cover the state) is refused the same
way until a later confirmation names it. A record file that cannot
be read or parsed at all is not covered: it refuses everything, `confirm`
included, until it is moved out of the recovery storage. docker-sync selects
the same way (an unfinished Apply of the live table aside) and renews nothing
when the order cannot be told. When the confirmed
record is in place but syncing it to disk fails, `confirm` reports
`confirmed_durability_uncertain`: it is confirmed and nothing rolls it back now,
but a crash or power loss could bring back the pending record, which recovery
then rolls back. Running `confirm` again syncs that directory, and reports the
same while it cannot. That rollback, after a boot, needs the transaction's recovery
arm, so the arm of a finished transaction is removed only after the transaction
directory syncs, and is kept while it does not (one that matches its record
blocks nothing; a malformed or mismatched one still makes Apply refuse until the
supervisor retires it); a sync that
reports success after an earlier one failed is trusted. A pending record that
returns without its arm and had replaced a table cannot be rolled back:
it stays in `rollback_failure`, the boot restore defers to it, Apply reports
busy and `recover --rollback` fails too, until an operator has inspected
`inet manyfw` and moved the record out of the recovery storage. The digest detects corruption and editing mistakes, not a
writer with root: deleting the newest record makes the previous one current.

**Boot restore** (`manyfw recover --boot-restore`, run by `manyfw-restore`
before `network-pre.target`, OpenRC `before net`) submits one atomic batch that
exclusively creates `inet manyfw`; it deletes and flushes nothing. Its gates are
root, the root-owned executable, the private root-owned recovery storage, the
transaction lock (waiting about ten seconds for it) and the nft runtime check.
It refuses, leaving the host as
found and the unit failed, when the confirmed record or artifact is missing,
unreadable or does not match its integrity binding, when the artifact is not
what this build generates for the plan, when the record's recovery semantics are
another build's, when a table of that name exists that is not the confirmed
one, and when the foreign ruleset now loaded would make Apply refuse the plan
(forwarding bypasses, the conflict analysis, and, beside another manager's
INPUT or FORWARD chains, that the ruleset is fully read and they run after
ManyFW's).

**One exception, at boot only** (owner decision, 2026-12-25, ADR-0007): when
the only obstacle is that foreign rules, all read, drop or reject (or may,
where a match is undecided) traffic that allow rules of the policy accept, the
policy is restored. Every statement of the whole foreign ruleset must be read,
and each such drop must stand without a rewrite (an address or port only the
widening reaches, or a mark a later unread match may read), a hook the analysis
cannot place, and a host observation it lacks (unknown local sources for a drop
only locally generated traffic reaches, unknown local delivery for a match on
the destination). Restoring then only refuses more than not restoring would.
The unit does not fail; it prints a `WARNING`, the record keeps `restored` and
adds `shadowed_allows` (rule id and finding), and `manyfw status` reports
`boot_restore: restored_with_shadowed_allows` with what was shadowed at boot.
That is history: it degrades the report only while the current `conflicts`
check is not `clear`, so once the foreign rule is gone `status` is healthy
again. A later run in the same boot that refuses or defers keeps the record of
them. While `conflicts` is refused, `status` also says what the next boot
restore would make of the rules loaded now. Everything else refuses as before,
one such obstacle
beside a shadowed allow included: an unread statement or ruleset, a jump to a
chain not observed, a rewrite, translation or possible diversion, a foreign
chain where Apply refuses it, incomplete host observations, unproved `docker:`
sources, and the accept derived from a NAT entry. A policy with `[[nat]]`
entries has no exception. Apply, the dry run and `confirm` are unchanged and
refuse a shadowed allow. **Named limit:** restoring is tighter than not restoring. An
operator who, after confirmation, moves `sshd` to a port the policy does not
allow has already closed it to new connections, before any reboot, while the
policy is loaded; the restore brings that back, where not restoring would leave
the port to the other manager's rules. `manyfw status` notes such a port
([`ssh_access`](SPECIFICATION.md#ssh-ports-the-confirmed-policy-closes)) and
does not count it against the host's health. Lockout protection does not run at
boot, and nothing checks after Apply. Use the console, or Apply a policy that
allows the port. It judges the rules loaded when it runs: it is ordered after the nftables,
netfilter-persistent, iptables, UFW and firewalld units, and rules another
service loads later are not judged at boot. Unit ordering is all that list
claims, and for firewalld it is not enough: `firewalld.service` is `Type=dbus`
and firewalld takes its bus name before it loads its rules, so systemd calls it
started too early. Under systemd, when `firewalld.service` is active or
activating, the restore therefore also asks firewalld for its D-Bus `state`
(`busctl`, without auto-activation; it starts and changes nothing) before it
validates, for at most 30 seconds altogether. A unit that is `deactivating` or
has a job pending (`systemctl show`, `ActiveState` and `Job`) is looked at
again, within the same 30 seconds, until it has settled; one that was stopping
and ends `inactive` or `failed` with no job is not part of this boot. `RUNNING`
proceeds. `FAILED`
(firewalld could not load its rules) is validated beside what is loaded, and the
result says so. Anything else refuses the restore with `firewalld has not
reported that its rules are loaded (...)`: no answer in time, no `busctl`,
unreadable output, a D-Bus error from an active unit, a unit still starting,
stopping, restarting or reloading at the deadline, or one that stops after it
was seen up or starting. A unit state `systemctl` cannot tell refuses too, an
answer without both the `ActiveState` and the `Job` line included. A
restart or reload that begins after firewalld reported `RUNNING` is not looked
for again: that window, until the restore's batch is submitted, is narrow and
known, and `status` judges the running host. That
refusal, like every other, leaves the host without ManyFW's policy that boot;
validating beside a half-loaded manager is the unknown that is not treated as
safe. The network comes up that much later on such a boot. Only firewalld is
waited for: oneshot units finish after loading, and a daemon such as fail2ban
adds bans at any time, which `status` detects when they reach an allow. **OpenRC does not wait for
firewalld**: the restore can validate before firewalld's rules are loaded and
restore where it should refuse; `status` then reports `conflicts: refused`
after boot, so run it. While any transaction is
pending or in `rollback_failure` it changes nothing and leaves it to the
recovery supervisor. A malformed or mismatched recovery arm left by a finished
transaction is only warned about; an orphaned one, one that cannot be read, or
one of an unfinished transaction, refuses. The recovery of a pending
transaction never waits for firewalld.

### Upgrading from v0.5.0

v0.5.0 recorded no confirmation order, so two or more policies confirmed by it
leave the next boot nothing to restore. Before the first reboot:

1. With no pending transaction, install the new binary.
2. `sudo manyfw enable`. With `enabled_restore_blocked` and exit 1 it has
   installed the services all the same; go on.
3. `sudo manyfw apply -f <policy> --experimental`.
4. `sudo manyfw confirm <transaction-id>` from a new connection.
5. `sudo manyfw status` until it reports healthy, with `restore_blocker: none`.
6. Only then reboot.

A policy confirmed by a build before v0.5.0 has other recovery semantics, so the
boot restore refuses it too (`recovery_semantics_mismatch`): the same steps
apply.

Residual risks, stated plainly:

- **The boot exception and the reading of named sets have KVM guest evidence
  only** ([run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed)), none
  from a real host; policies with NAT are not exercised there. One independent source audit of `fd48d39..538b56d`
  found no critical or high issue, and a focused review of its repairs found no
  new fail-open. That review's findings are repaired
  ([ADR-0007](adr/0007-host-enforcement.md)), and those later repairs are not
  re-audited. A further independent review of `b633745..944450f` found no
  fail-open and nothing critical or high, and a fourth, of `944450f..0aa7b87`,
  no fail-open and nothing above low; the repairs of the latter's findings were
  part of the audit that follows. An audit of the change that judges restrict-only objects
  found no fail-open in what is left out, but two medium gaps beside it: a
  foreign change landing during the batch became the expected state unjudged,
  and a named quota's changed limit was invisible. The second, and the panic on
  an unexpected `xt` object, predate or sit beside that change; both are repaired,
  with unit evidence only. The closing review of
  e5af99c..6c60614 found no fail-open and nothing above low: its two lows about
  the `ssh_access` note are repaired (**not re-reviewed**), and the one about the timing of the
  admitted capture is documented above. A command that hangs while ManyFW reads the ruleset (`nft`,
  `iptables-save`) is not timed out: it holds the transaction lock past the
  deadline, and the rollback waits until it ends.
- **A manual rollback of another build's record can be refused while ban lists
  change.** Where this build cannot verify the `inet manyfw` table of a record
  with other recovery semantics as either what it applied or its checkpoint,
  `recover --rollback` writes only while the whole ruleset is the one recorded
  after the Apply. It therefore refuses while the elements of foreign sets
  differ from the recorded ones, as under fail2ban. Where the checkpoint had no
  ManyFW table, deleting `inet manyfw` by hand after inspecting it lets the next
  run record the rollback; where it had one, nothing does that for the operator.
- **What `status` says of the next boot is a forecast**, from the rules,
  addresses, records and services as they are when it runs. A table, ruleset or
  unit that only the next boot loads is not in it.
- **Boot evidence is from KVM guests only.** KVM
  [run 51796052408](TEST-MATRIX.md#run-51796052408-3921427-passed) on `3921427` accepted the
  reboot scenarios on Ubuntu 24.04, Debian 13, AlmaLinux 10.2 and Alpine guests
  ([#69](https://github.com/psousaj/manyfw/issues/69)). No real VPS or provider
  host has run them, nor other kernels or images. Beside UFW,
  firewalld, netfilter-persistent and AlmaLinux's own `iptables.service` the boot
  restored a confirmed policy; beside the first three it refused it after an
  unreadable rule was added. For the
  audits, see the
  [audit history](#remote-management-lockout-protection).
- **A refusal at boot leaves the host without ManyFW's policy**, including its
  deny defaults. Nothing retries it. Run `manyfw status` after a boot.
- **An ordering cycle can leave the host unreachable, with or without
  ManyFW.** The unit systemd deletes to break one need not be a firewall's: it
  can be the SSH server or the network. Measured on the stock Ubuntu 24.04
  cloud image with firewalld (KVM run 51732705301, on `b633745`): the boot
  after `enable` broke its cycles by deleting `ssh.socket`, `dbus.socket`,
  `polkit.service`, `iscsid.socket` and others, and the guest came up without
  SSH. The cycle is the image's own (`cloud-init.service` runs before
  `sysinit.target` and `firewalld.service` before `network-pre.target`), logged
  on the boot before `enable` with no ManyFW unit in it. ManyFW's restore then
  sits on the path too. Fix such a cycle, or have console access, before
  rebooting.
- **ManyFW's ordering can itself close a cycle** on a host that has none, only
  where a unit the restore runs after (`nftables`, `netfilter-persistent`,
  `iptables`, `ip6tables`, `ufw`, `firewalld`) is ordered after the network and
  is not ordered before `network-pre.target`, as a hand-written unit of one of
  those names may be. The units of `ufw`, `netfilter-persistent`, `nftables`
  and `firewalld` in Ubuntu 26.04, and Fedora's `iptables.service`, are ordered
  before it. `systemd-analyze verify` (systemd 259) on those Ubuntu units with
  modelled cloud-init and networkd units showed no cycle with ufw,
  netfilter-persistent and nftables, with or without ManyFW; a unit named
  `iptables.service` ordered `After=network.target` had a cycle only with it.
  `enable` reports a cycle through its units.
- **An ordering cycle of the host's own can keep the restore from running.**
  Where a boot already has a cycle through `network-pre.target` (observed: the
  stock Ubuntu 24.04 cloud image with firewalld and cloud-init), systemd breaks
  it by deleting a job of its choosing: `manyfw-restore`, firewalld or another
  unit, not the same one at every boot (runs 51624455707 and 51630276585; in the
  latter, one boot after `enable` ran neither the restore nor firewalld; in run
  51643647738 systemd deleted cloud-init's job, and both ran). The
  cycle is there without ManyFW, the restore's ordering puts it on it too, and
  ManyFW cannot repair it. After `enable` and a reboot, check
  `journalctl -b | grep 'ordering cycle'` and `manyfw status`:
  `boot_restore: not_run_this_boot` says the restore did not run. With a
  confirmed policy that is `degraded`; with none, the overall line stays
  `no confirmed plan`. Under systemd `enable` looks for such a cycle with
  `systemd-analyze verify default.target` and, when one names `manyfw-restore`
  or `manyfw-recovery`, or deletes its job along with another, reports
  `restore_ordering_cycle` and exits 1; a job of either that systemd drops for
  another reason (with a job no cycle deleted, or to resolve conflicting jobs)
  reports `restore_job_dropped` and exits 1 too
  ([contract](SPECIFICATION.md#cli-contract)). That check is advisory and a
  prediction: systemd reports one cycle at a time in a random order, so it runs
  up to eight times and may still miss ManyFW's; it reads the units as of the
  last daemon-reload, which `enable` has just run, not as the next boot will
  generate and load them. A check that cannot run is only a note. So is a
  transaction without `manyfw-restore` (the restore will not, or may not, run at
  boot) or without `manyfw-recovery` (a pending transaction is not, or may not
  be, rolled back at boot), with exit 0; and `status` does not run the check. A
  failure of `systemd-analyze` that neither its output, a signal nor the
  output's size shows reads as an answer. **What this executes:** `systemctl
  show --property=UnitPath`, then `systemd-analyze
  verify` with that search path, the running manager's own, so that it reads
  what that manager's generators wrote. Neither starts a unit or a unit
  generator; `verify` runs the host's systemd environment generators with
  `enable`'s root privileges. (The test
  manager's own generated directories are no substitute: as root, systemd 255
  runs generators into a private `/tmp` and their units are lost.) OpenRC
  deletes no job to break a dependency loop, so there is no check there.
- **The restore checks less than Apply.** The network and Docker are not up, so
  routes to targets, forwarding, Docker identities and bridges, and the
  base-chain prerequisites of a new Apply are not checked; a plan gone stale
  there is restored as confirmed. The conflict analysis does run, but with the
  addresses and routes this host has before its network is configured, usually
  little more than loopback: a foreign rule that only matters for an address or
  route that appears later is not found, so the restore can admit what Apply
  would refuse once the host is up. `manyfw status` checks the running host.
- **No confirmation deadline.** The restore brings back a policy an operator
  confirmed. If the host's addresses changed since, it can lock you out: keep
  console access. The same holds in the running system if an operator starts
  `manyfw-restore` by hand or runs `recover --boot-restore`; starting or
  isolating `multi-user.target` on a running systemd host, or re-entering an
  OpenRC runlevel, may start it too.
- **Another manager can still remove it.** `flush ruleset` removes the table. The
  restore is ordered after nftables, netfilter-persistent, iptables/ip6tables,
  UFW and firewalld,
  but restarting `nftables.service` later removes it. OpenRC orders services
  only within a runlevel, so an `nftables` service in the `default` runlevel
  starts after the restore and removes the table: keep it in `boot` (`enable`
  warns).
- **A policy with `docker:` sources needs a new plan and Apply after a reboot
  when a source network cannot be proven to be the planned one** (next
  section). Their sets come back empty; `status` reports
  `docker_source_replan_required`, and traffic allowed only from those
  containers is denied until a new plan is applied and confirmed. ManyFW's rules
  match bridges by name, so the other rules still apply.
- **An allow to a published Docker service is pinned to the container's
  address** (documented limit, owner decision 2026-12-30; follow-up planned).
  After a redeploy or reboot that gives it another one, the port is closed to
  the allowed sources until a new plan and Apply. `status` and `forward-check`
  report the drift.

## `docker:` source bridges after a reboot

A plan binds each `docker:` source network's bridge by name **and ifindex**.
The ifindex is there for one threat: within a boot, a link deleted and another
created under the same name (by Docker or by anyone with `CAP_NET_ADMIN`) has a
new index, while ManyFW's rules, which match the name, would accept it. The
kernel assigns indexes anew at every boot, so across a reboot the planned one
says nothing either way.

**Rule.** Within the boot of the Apply the planned ifindex stays authoritative,
exactly as before. `confirm` records that boot (the kernel's boot ID) in the
transaction. In a later boot, a planned network is accepted only when all of
this holds; anything missing, ambiguous or unobservable withholds its sets:

- Docker's networks are observed completely and hold the name exactly once;
- the network ID, the `bridge` driver and the bridge name are the planned ones;
- in each address family the plan's rules use for the network, its subnets are
  exactly the planned ones, as in the boot of the Apply; the plan records
  nothing of an unused family, whose subnets admit nothing;
- exactly one link has that name, it is of kind `bridge`, and it holds every
  gateway address Docker reports, of both families, with its subnet's prefix
  (at least one);
- no other link holds one of those gateways, and no other Docker network names
  that bridge.

docker-sync writes the accepted ifindex to
`/var/lib/manyfw/transactions/<hex of the transaction ID>.correlation` (who,
when, which boot, planned and new ifindex) **before** it admits anything by it;
if it cannot write it, it admits nothing. While a stored entry is refused it
writes nothing, so that the entry is not erased, and admits no newly proven
network. For the rest of that boot the accepted
index is authoritative: another change is withheld. The file is mode 0600,
written atomically and fsynced, read only as a single-link regular file of root
without following symlinks, and bound by a digest to the transaction and its
checkpoint; an altered or unreadable one withholds every source network of that
transaction. **Do not delete it to clear that: plan and apply again.** A running
docker-sync also keeps what it accepted in memory, so it refuses another link
even if the file disappears, and writes the file again for the accepted one. A
restarted docker-sync (crash, upgrade, service restart), `forward-check` and
`status` have only the file: without it they prove the current link anew.

docker-sync, `forward-check` (including the FORWARD default's exemption of a
source network's bridge) and `status` apply this one rule; only docker-sync
writes. What differs is reported as drift or `docker_source_replan_required`;
what cannot be read (boot ID, the file, links, Docker's networks or a network's
ID, or a proof that cannot be written) withholds the same way but is `unknown`,
never drift and never healthy. So is, for `forward-check` and `status`, a
network they can prove but docker-sync has not recorded yet (between a boot and
its first successful step, or while it cannot write). Set names, rules and the plan are unchanged.

**What it proves, and what it does not.** It repeats the correlation planning
made and adds Docker's network ID. No kernel attribute ties a link to a Docker
network, and Docker's answers are believed:

- **the first proof in each boot trusts the link that is there then.** The
  window runs from the reboot until docker-sync first succeeds, however long
  that takes (service not enabled or failing, Docker down, the proof or its
  record refused). Only after it does the ifindex catch a replaced link;
- **for a custom bridge name, only the gateway addresses tie the link to the
  network.** A bridge of that name holding them, made by anyone with
  `CAP_NET_ADMIN` or by the host's own network configuration (for example one
  that also enslaves a LAN port), is accepted as Docker's, and hosts on it can
  then send from the admitted addresses;
- the ports enslaved to the bridge are not inspected (nor are they at planning);
- the digest is unkeyed. A writer with root, in the trusted base, can forge the
  record, or delete it so that the current boot is proven again;
- reboots have run this only in KVM guests, never on a real host: run
  [51643647738](TEST-MATRIX.md#run-51643647738-c95d87d-passed) re-correlated a source network after a reboot
  in both Docker modes on Ubuntu 24.04 (`docker_source_refilled_after_reboot`).

**Still needs a new plan:** a recreated network (other ID), changed subnets of
a family the plan uses, a changed bridge name, a bridge without the gateway, any ambiguity, a transaction
confirmed by an earlier build (no recorded boot: apply and confirm once), and an
altered correlation record. Docker's default `bridge` network got a new ID at a
daemon restart and again at a reboot (KVM run 51630276585, Ubuntu 24.04 guest,
iptables backend): expect a new one at every daemon restart and reboot. ManyFW
does not special-case it, so a source on it is then refused.

A schema v2 FORWARD default also exempts container bridges by name form
(owner decision, 2026-12-30; [below](#published-ports-and-containers-by-name-form)),
binding no ifindex, so a reboot or a recreated network is no drift. A table of
an earlier build bound each exempted link (usually `docker0`) and reported
`docker_publications: drifted` when its index changed across a boot (Debian 13
guest, run 51643647738); such a record is not this build's to restore: plan,
Apply and confirm again after the upgrade.

## Apply/rollback design gate

Experimental architecture/security approval for implementations developed and
verified in disposable isolated QEMU/KVM guests may be performed
by the Goal agent through a dedicated review phase, as explicitly authorized
by the project owner. The phase must be separate from implementation and cover
ownership and trust boundaries, privileges, failure and recovery, concurrency,
interoperability, unsupported cases, and real isolated testing appropriate to
the change. Document evidence, findings, remediation, and a clean
post-remediation review before marking an experimental ADR Accepted. It is
technical self-review, not independent review. The project owner is the
project's architecture and experimental-scope approval authority; record both
the owner's authorization and the review evidence in the applicable ADR.

This approval path is limited to the explicitly approved experiment. It does
not permit agents or the repository's tests to mutate the WSL/development
host, unrestricted operations, or bypassing mandatory security/integration
tests. (The product itself may enforce on a real host under the owner decision
below; an operator, not an agent, runs it there.) Operation outside the experimental, opt-in scope (no `--experimental` gate, a
different privilege model) requires separate project-owner authorization and
independent architecture/security review.
Material changes to the reviewed operation subset, resource ownership,
privileges, recovery supervisor, or environment invalidate the experimental
approval. Reassess material architecture changes and complete the new review
before enabling changed behavior. Test-only recovery is not production-code
recovery validation.

ADR-0005 records the review of the bounded experimental implementation; the
owner decision of 2026-12-09 (above) lifts its restriction to disposable
guests for the experimental, opt-in enforcement only. No claim of production
readiness or of protection is made.

The transaction `FileStore` opens record and lock files without following
symlinks, verifies that they are regular files owned by the effective user,
and creates or tightens their permissions to owner-only. Callers must still
provide a trusted transaction directory; the experimental CLI additionally
requires the fixed recovery directories to be root-owned and mode `0700` before
the supervisor or apply path accesses them. The generic core store is not an
authorization mechanism and must not be pointed at an attacker-writable
directory.

Privileged changes require explicit permission for isolated integration testing.
Never run firewall mutation tests on the development host. Do not merge a
privileged backend PR without reviewed isolated integration evidence.
Privileged implementation must only ship after authorized network namespace/VM
integration tests demonstrate:

1. `validate` and deterministic `plan` with capability detection.
2. Immutable checkpoint and durable rollback supervisor **outside the applying CLI process**; not merely an in-memory snapshot.
3. Automatic rollback on expired confirmation deadline, process crash or lost SSH without relying on a foreground shell.
4. Atomic updates within backend guarantees; no promise of global atomicity across managers.
5. No unapproved opening of new ingress; reject partial backend support.
6. Tests for remote SSH, Docker legacy and native nftables, IPv6 and concurrent rule modifications, plus the generic packet-verdict contract in [issue #24](specs/issue-24-linux-enforcement.md).
7. Under [ADR-0006](adr/0006-nftables-only-enforcement-backend.md): coexistence evidence for firewalld (nftables backend), UFW over iptables-nft, hosts with active iptables-legacy rules, and refusal of allows conflicting with foreign drops, before any support claim.

No interface-specific contract is kept: by owner decision (2026-12-03, #42
closed) Tailscale and every other interface are treated alike, and ManyFW
makes no Tailscale support claim.
Historical reports keep their original false gate. The bounded experimental
deny-authority and exact INPUT selector/composition scope passed fresh
packet/recovery evidence and a dedicated review, as recorded in ADR-0005. This
approval is limited to the bounded experimental scope; allow never overrides
foreign drop, and unsupported/bypassed paths cannot be claimed protected. The
bounded experimental integrations verify systemd or OpenRC; unknown supervisors
refuse Apply. This is not universal Linux portability. The enforcement is
experimental on real hosts (owner decision, 2026-12-09), not production-ready.
Observed nftables flowtables are rejected before mutation because they may
bypass INPUT; other kernel/device offload or unobservable paths remain unknown
unless independently excluded or measured.

The recovery matrix is tracked in [`TEST-MATRIX.md`](TEST-MATRIX.md). Local
fixture coverage may proceed without privileges, but missing VM or privileged
scenarios remain `NotApplicable` and block enforcement release approval.

Report vulnerabilities privately using GitHub security advisories once enabled; avoid posting exploitable details in public issues.
